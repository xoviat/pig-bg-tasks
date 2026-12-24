//! Port of `internal/bg/bg.go` — job registry, job model, log paths, and the
//! lifetime counters/sweeps. Pure state; behavior lives in `lifecycle`.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::time::Instant;

use crate::bg::glock;
use crate::bg::handle::Handle;
use crate::bg::port::SdkPort;
use crate::bg::{MAX_CONCURRENT_JOBS, RECENT_TERMINAL_KEEP};

/// JobStatus mirrors the reference (`timed_out` reserved, no producer in v1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JobStatus {
    Running,
    Completed,
    Failed,
    Killed,
    TimedOut,
}

impl JobStatus {
    /// Terminal = final.
    pub fn terminal(&self) -> bool {
        !matches!(self, JobStatus::Running)
    }

    /// Wire value (parity with the reference's string statuses).
    pub fn as_str(&self) -> &'static str {
        match self {
            JobStatus::Running => "running",
            JobStatus::Completed => "completed",
            JobStatus::Failed => "failed",
            JobStatus::Killed => "killed",
            JobStatus::TimedOut => "timed_out",
        }
    }
}

impl std::fmt::Display for JobStatus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Why a foreground command moved to the background.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BackgroundReason {
    Manual,
    Timeout,
    Steer,
}

impl BackgroundReason {
    pub fn as_str(&self) -> &'static str {
        match self {
            BackgroundReason::Manual => "manual",
            BackgroundReason::Timeout => "timeout",
            BackgroundReason::Steer => "steer",
        }
    }
}

/// Mutable job state guarded per job (Go guarded `Notified` via the registry
/// mutex; a per-job mutex gives the same mutual exclusion without holding the
/// registry during notification latches).
struct JobState {
    status: JobStatus,
    exit_code: Option<i32>,
    notified: bool,
    is_backgrounded: bool,
    /// When a foreground command was backgrounded (manual/timeout/steer).
    /// `None` = launched as a background task (`run_in_background`) or still
    /// foreground — exactly the distinction the hung-task check needs.
    promoted_at: Option<Instant>,
    /// Exactly-once latch for the "still running after 10m" notification
    /// (independent of the completion latch `notified`).
    hung_notified: bool,
    stop_reason: String,
}

/// One tracked command.
pub struct Job {
    pub id: String,
    pub name: String,
    /// Display form (already human-readable).
    pub command: String,
    pub log_path: String,
    pub tool_call_id: String,
    pub start_time: Instant,
    pub pid: u32,
    pub handle: Option<Arc<dyn Handle>>,
    state: Mutex<JobState>,
    done: Mutex<bool>,
    done_cv: Condvar,
    /// Keeps the event-driven output-cap listener alive while running.
    /// Terminal transition drops it; recent-job retention keeps no pump
    /// callback alive.
    output_subscription: Mutex<Option<crate::bg::output::LogSubscription>>,
}

impl Job {
    pub fn status(&self) -> JobStatus {
        glock(&self.state).status
    }

    pub fn exit_code(&self) -> Option<i32> {
        glock(&self.state).exit_code
    }

    pub fn notified(&self) -> bool {
        glock(&self.state).notified
    }

    pub fn set_notified(&self) {
        glock(&self.state).notified = true;
    }

    /// Atomic check-and-set for the exactly-once notification latch:
    /// returns true iff this call performed the transition.
    pub fn try_latch_notified(&self) -> bool {
        let mut st = glock(&self.state);
        if st.notified {
            return false;
        }
        st.notified = true;
        true
    }

    pub fn is_backgrounded(&self) -> bool {
        glock(&self.state).is_backgrounded
    }

    /// When this job was backgrounded from the foreground; `None` when it
    /// was launched as a background task (or never backgrounded at all).
    pub fn promoted_at(&self) -> Option<Instant> {
        glock(&self.state).promoted_at
    }

    /// Record the promotion instant (first call wins, like the terminal
    /// flip — a repeated promotion cannot reset the hung-check clock).
    pub fn mark_promoted(&self) {
        let mut st = glock(&self.state);
        if st.promoted_at.is_none() {
            st.promoted_at = Some(Instant::now());
        }
    }

    /// Atomic check-and-set for the hung-task notification latch: returns
    /// true iff this call performed the transition.
    pub fn try_latch_hung_notified(&self) -> bool {
        let mut st = glock(&self.state);
        if st.hung_notified {
            return false;
        }
        st.hung_notified = true;
        true
    }

    /// Whether the hung-task notification was already surfaced (or lost).
    pub fn hung_notified(&self) -> bool {
        glock(&self.state).hung_notified
    }

    pub fn set_backgrounded(&self, v: bool) {
        glock(&self.state).is_backgrounded = v;
    }

    pub fn stop_reason(&self) -> String {
        glock(&self.state).stop_reason.clone()
    }

    pub fn set_stop_reason(&self, reason: &str) {
        glock(&self.state).stop_reason = reason.to_string();
    }

    pub fn is_terminal(&self) -> bool {
        self.status().terminal()
    }

    /// Flip to a final state ONCE (later marks are no-ops) and resolve the
    /// done broadcast. Returns true iff this call performed the flip.
    pub fn mark_terminal(&self, status: JobStatus, exit_code: Option<i32>) -> bool {
        {
            let mut st = glock(&self.state);
            if st.status.terminal() {
                return false;
            }
            st.status = status;
            st.exit_code = exit_code;
        }
        glock(&self.output_subscription).take();
        {
            let mut d = match self.done.lock() {
                Ok(d) => d,
                Err(p) => p.into_inner(),
            };
            *d = true;
            self.done_cv.notify_all();
        }
        // This task just stopped: this session may be idle now. The link's
        // `watch-tasks` subscribers hear about it (a no-op without a link
        // or a subscriber), and so does the event-bus listener (a no-op
        // without one). Called with NO lock held — the busy-state read
        // locks the registry, and no path may hold a job-state lock while
        // waiting for the registry's (lock order: registry → job state).
        crate::link::server::broadcast_busy();
        crate::bg::status::notify();
        true
    }

    pub fn is_done(&self) -> bool {
        *glock(&self.done)
    }

    pub(crate) fn set_output_subscription(&self, subscription: crate::bg::output::LogSubscription) {
        *glock(&self.output_subscription) = Some(subscription);
        // A fast process may have exited while its listener was being
        // installed. mark_terminal could not clear a listener that did not
        // exist yet, so close that race here.
        if self.is_done() {
            glock(&self.output_subscription).take();
        }
    }

    /// Block until the job reaches a terminal state (broadcast — any number
    /// of waiters).
    pub fn wait_done(&self) {
        let mut d = match self.done.lock() {
            Ok(d) => d,
            Err(p) => p.into_inner(),
        };
        while !*d {
            d = match self.done_cv.wait(d) {
                Ok(d) => d,
                Err(p) => p.into_inner(),
            };
        }
    }

    /// Age in whole milliseconds.
    pub fn age_ms(&self) -> u128 {
        self.start_time.elapsed().as_millis()
    }
}

/// Lets Ctrl+Shift+B / the timeout timer / steering flip a running
/// foreground command into the background.
pub struct ForegroundSlot {
    pub request_pause: Box<dyn Fn(BackgroundReason) + Send + Sync>,
}

impl ForegroundSlot {
    pub fn new<F: Fn(BackgroundReason) + Send + Sync + 'static>(f: F) -> Self {
        ForegroundSlot {
            request_pause: Box::new(f),
        }
    }
}

struct RegInner {
    jobs: HashMap<String, Arc<Job>>,
    foreground: HashMap<String, Arc<ForegroundSlot>>,
    recent_terminal: Vec<Arc<Job>>,
    completed_count: u32,
    failed_count: u32,
    killed_count: u32,
    total_started: u32,
    /// Slots reserved by [`Registry::reserve_job_slot`] and not yet
    /// consumed by [`Registry::new_running_job_reserved`]: a job that has
    /// reserved but not yet registered (convergence, spec build, spawn)
    /// counts against the cap exactly like a running one, and the
    /// reservation is rolled back when the guard drops.
    reserved: usize,
    non_interactive: bool,
    notifier: Option<Arc<dyn SdkPort>>,
}

/// `(running, terminal-still-in-map, recent ring)` — what
/// [`Registry::snapshot`] returns (map order, like the reference's
/// iteration). A named type because the triple is wide enough to trip
/// clippy's type-complexity gate.
pub type Snapshot = (Vec<Arc<Job>>, Vec<Arc<Job>>, Vec<Arc<Job>>);

/// The single source of truth. Cheap to clone (`Clone` shares the state) so
/// watcher threads can hold their own handle to the same registry.
#[derive(Clone)]
pub struct Registry {
    inner: Arc<Mutex<RegInner>>,
}

/// A reserved running-job slot — the RAII half of
/// [`Registry::reserve_job_slot`]. Dropping it without registering a job
/// rolls the reservation back (every error path between "slot taken" and
/// "job spawned" releases the cap slot automatically); handing it to
/// [`Registry::new_running_job_reserved`] consumes it atomically with
/// the registration.
pub struct JobSlot {
    reg: Registry,
    /// Cleared under the registry lock when the slot becomes a job — only
    /// then does the drop stop rolling back.
    live: bool,
}

impl Drop for JobSlot {
    fn drop(&mut self) {
        if self.live {
            let mut g = self.reg.lock();
            g.reserved = g.reserved.saturating_sub(1);
        }
    }
}

impl Registry {
    pub fn new() -> Self {
        Registry {
            inner: Arc::new(Mutex::new(RegInner {
                jobs: HashMap::new(),
                foreground: HashMap::new(),
                recent_terminal: Vec::new(),
                completed_count: 0,
                failed_count: 0,
                killed_count: 0,
                total_started: 0,
                reserved: 0,
                non_interactive: false,
                notifier: None,
            })),
        }
    }

    /// The process registry (Go `bg.Default()`).
    pub fn shared() -> &'static Registry {
        static SHARED: OnceLock<Registry> = OnceLock::new();
        SHARED.get_or_init(Registry::new)
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, RegInner> {
        glock(&self.inner)
    }

    /// Retain a context usable after its handler returns (SDK D19). Called at
    /// session_start and on every tool call so the newest session drives
    /// notifications.
    pub fn set_notifier(&self, port: Arc<dyn SdkPort>) {
        self.lock().notifier = Some(port);
    }

    pub fn notifier(&self) -> Option<Arc<dyn SdkPort>> {
        self.lock().notifier.clone()
    }

    /// No UI to background FOR (print/RPC/headless — from session_start's
    /// HasUI).
    pub fn is_non_interactive(&self) -> bool {
        self.lock().non_interactive
    }

    pub fn set_non_interactive(&self, v: bool) {
        self.lock().non_interactive = v;
    }

    pub fn foreground_present(&self, tool_call_id: &str) -> bool {
        self.lock().foreground.contains_key(tool_call_id)
    }

    /// Mint `bash-` + 8 uniform base36 chars (unguessable, collision-checked
    /// against the live registry).
    pub fn new_job_id(&self) -> String {
        const ALPHABET: &[u8] = b"0123456789abcdefghijklmnopqrstuvwxyz";
        loop {
            let mut b = [0u8; 8];
            if getrandom::fill(&mut b).is_err() {
                // crypto failure: fall back to time+pid (still unique in-process)
                let t = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.subsec_nanos())
                    .unwrap_or(0);
                return format!("bash-{t:08x}");
            }
            let mut id = String::from("bash-");
            for byte in b {
                id.push(ALPHABET[byte as usize % ALPHABET.len()] as char);
            }
            if !self.lock().jobs.contains_key(&id) {
                return id;
            }
        }
    }

    /// Build and register a fresh running job without cap accounting.
    /// Test-only: production paths must reserve first and register through
    /// [`Self::new_running_job_reserved`], so a new caller cannot
    /// accidentally bypass the 32-job invariant.
    #[cfg(test)]
    #[allow(clippy::too_many_arguments)]
    pub fn new_running_job(
        &self,
        id: &str,
        command: &str,
        handle: Option<Arc<dyn Handle>>,
        log_path: &str,
        tool_call_id: &str,
        name: &str,
        backgrounded: bool,
    ) -> Arc<Job> {
        let job = Self::make_job(
            id,
            command,
            handle,
            log_path,
            tool_call_id,
            name,
            backgrounded,
        );
        self.lock().jobs.insert(job.id.clone(), job.clone());
        self.announce_started();
        job
    }

    /// [`Self::new_running_job`] for a caller holding a reservation: the
    /// reservation leaves AND the job enters the map in ONE registry
    /// critical section, so the count never dips (nobody can slip past
    /// the cap through the gap, and nobody sees a phantom free slot). The
    /// slot's drop-rollback is disarmed under that same lock — from here
    /// the JOB is the count.
    #[allow(clippy::too_many_arguments)]
    pub fn new_running_job_reserved(
        &self,
        mut slot: JobSlot,
        id: &str,
        command: &str,
        handle: Option<Arc<dyn Handle>>,
        log_path: &str,
        tool_call_id: &str,
        name: &str,
        backgrounded: bool,
    ) -> Arc<Job> {
        let job = Self::make_job(
            id,
            command,
            handle,
            log_path,
            tool_call_id,
            name,
            backgrounded,
        );
        {
            let mut g = self.lock();
            debug_assert!(
                Arc::ptr_eq(&slot.reg.inner, &self.inner),
                "job slot reserved on a different registry"
            );
            slot.live = false; // consumed HERE — the drop no longer rolls back
            g.reserved = g.reserved.saturating_sub(1);
            g.jobs.insert(job.id.clone(), job.clone());
        }
        self.announce_started();
        job
    }

    /// Build the job value (no registration — the caller's critical
    /// section does that, with or without a reservation).
    #[allow(clippy::too_many_arguments)]
    fn make_job(
        id: &str,
        command: &str,
        handle: Option<Arc<dyn Handle>>,
        log_path: &str,
        tool_call_id: &str,
        name: &str,
        backgrounded: bool,
    ) -> Arc<Job> {
        let pid = handle.as_ref().map(|h| h.pid()).unwrap_or(0);
        Arc::new(Job {
            id: id.to_string(),
            name: name.to_string(),
            command: command.to_string(),
            log_path: log_path.to_string(),
            tool_call_id: tool_call_id.to_string(),
            start_time: Instant::now(),
            pid,
            handle,
            state: Mutex::new(JobState {
                status: JobStatus::Running,
                exit_code: None,
                notified: false,
                is_backgrounded: backgrounded,
                promoted_at: None,
                hung_notified: false,
                stop_reason: String::new(),
            }),
            done: Mutex::new(false),
            done_cv: Condvar::new(),
            output_subscription: Mutex::new(None),
        })
    }

    /// A task just started: this session may be busy now — the link's
    /// `watch-tasks` subscribers hear about it (a no-op without a link
    /// or a subscriber), and so does the event-bus listener (a no-op
    /// without one). Called with the registry guard already released: the
    /// busy-state read takes one (lock order: registry → job state).
    fn announce_started(&self) {
        crate::link::server::broadcast_busy();
        crate::bg::status::notify();
    }

    /// Atomically take one running-job slot: the cap check and the
    /// reservation happen under the registry lock, so two concurrent
    /// callers can never both pass a stale check (the old
    /// check-then-act). The guard releases the reservation on EVERY path
    /// that does not hand it to [`Self::new_running_job_reserved`] — a
    /// refused convergence, a spec that will not build, a spawn error —
    /// simply by dropping, and the consumption happens atomically with
    /// the registration. Foreground AND background jobs both count (both
    /// register in the map), and so does a reservation itself: a job
    /// reserved-but-not-yet-spawned already owns its place.
    pub fn reserve_job_slot(&self) -> Result<JobSlot, String> {
        let mut g = self.lock();
        let running = g.jobs.values().filter(|j| !j.is_terminal()).count();
        if running + g.reserved >= MAX_CONCURRENT_JOBS {
            return Err(format!(
                "Max concurrent jobs ({MAX_CONCURRENT_JOBS}) reached (foreground and \
                 background both count). Stop or wait for existing jobs before starting \
                 new ones."
            ));
        }
        g.reserved += 1;
        Ok(JobSlot {
            reg: self.clone(),
            live: true,
        })
    }

    /// Promotion only — foreground jobs are not "started" until they move to
    /// the background.
    pub fn mark_started(&self) {
        self.lock().total_started += 1;
    }

    /// Live map first, then the recent-terminal ring.
    pub fn find_job(&self, id: &str) -> Option<Arc<Job>> {
        let g = self.lock();
        if let Some(j) = g.jobs.get(id) {
            return Some(j.clone());
        }
        g.recent_terminal.iter().rev().find(|j| j.id == id).cloned()
    }

    /// Evict a terminal job from the live map into the ring; update lifetime
    /// counters. No-op when the job is not (or no longer) in the map.
    pub fn forget(&self, job: &Arc<Job>) {
        let mut g = self.lock();
        if g.jobs.remove(&job.id).is_none() {
            return;
        }
        match job.status() {
            JobStatus::Completed => g.completed_count += 1,
            JobStatus::Failed => g.failed_count += 1,
            JobStatus::Killed | JobStatus::TimedOut => g.killed_count += 1,
            JobStatus::Running => {}
        }
        g.recent_terminal.push(job.clone());
        if g.recent_terminal.len() > RECENT_TERMINAL_KEEP {
            g.recent_terminal.remove(0);
        }
    }

    pub fn set_foreground(&self, tool_call_id: &str, slot: ForegroundSlot) {
        self.lock()
            .foreground
            .insert(tool_call_id.to_string(), Arc::new(slot));
    }

    /// Drop the slot (idempotent).
    pub fn remove_foreground(&self, tool_call_id: &str) {
        self.lock().foreground.remove(tool_call_id);
    }

    /// Mark a terminal job's outcome as already known (suppresses the
    /// completion notification) and run the lazy eviction sweep.
    /// `bg_output` / `bg_stop` call this before returning the outcome.
    pub fn latch_terminal(&self, job: &Arc<Job>) {
        if !job.is_terminal() {
            return;
        }
        job.set_notified();
        self.sweep_notified_terminal();
    }

    /// Evict terminal jobs whose outcome was already surfaced (lazy sweep
    /// run by `bg_list`).
    pub fn sweep_notified_terminal(&self) {
        let evict: Vec<Arc<Job>> = {
            let g = self.lock();
            g.jobs
                .values()
                .filter(|j| j.is_terminal() && j.notified())
                .cloned()
                .collect()
        };
        for j in evict {
            self.forget(&j);
        }
    }

    /// (running, terminal-still-in-map, recent ring) — map order, like the
    /// reference's iteration.
    pub fn snapshot(&self) -> Snapshot {
        let g = self.lock();
        let mut running = Vec::new();
        let mut terminal_in_map = Vec::new();
        for j in g.jobs.values() {
            if j.is_terminal() {
                terminal_in_map.push(j.clone());
            } else {
                running.push(j.clone());
            }
        }
        (running, terminal_in_map, g.recent_terminal.clone())
    }

    /// Lifetime completed/failed+killed plus backgrounded-running.
    pub fn counters(&self) -> (u32, u32, u32) {
        let g = self.lock();
        let running_bg = g
            .jobs
            .values()
            .filter(|j| !j.is_terminal() && j.is_backgrounded())
            .count() as u32;
        (
            running_bg,
            g.completed_count,
            g.failed_count + g.killed_count,
        )
    }

    /// Drain every registered foreground slot (used by `/bg` and steering).
    pub(crate) fn take_foreground_slots(&self) -> Vec<Arc<ForegroundSlot>> {
        let mut g = self.lock();
        g.foreground.drain().map(|(_, s)| s).collect()
    }
}

impl Default for Registry {
    fn default() -> Self {
        Registry::new()
    }
}

/// `%TEMP%\pi-bg-tasks` on Windows (inside the sandbox grant, so a confined
/// child can write its own log).
pub fn log_dir() -> PathBuf {
    std::env::temp_dir().join("pi-bg-tasks")
}

/// Map a task id to its log file.
pub fn log_path_for(id: &str) -> PathBuf {
    log_dir().join(format!("{id}.log"))
}

/// Delete logs older than 24h (session_start housekeeping).
pub fn sweep_stale_logs(now: std::time::SystemTime) -> usize {
    use crate::bg::STALE_LOG_MAX_AGE_SECS;
    let dir = log_dir();
    let Ok(entries) = std::fs::read_dir(&dir) else {
        return 0;
    };
    let mut removed = 0;
    for e in entries.flatten() {
        let name = e.file_name();
        let Some(name) = name.to_str() else { continue };
        if e.file_type().map(|t| t.is_dir()).unwrap_or(true) || !name.ends_with(".log") {
            continue;
        }
        let Ok(meta) = e.metadata() else { continue };
        let Ok(modified) = meta.modified() else {
            continue;
        };
        let age = now.duration_since(modified).unwrap_or_default();
        if age.as_secs() > STALE_LOG_MAX_AGE_SECS && std::fs::remove_file(e.path()).is_ok() {
            removed += 1;
        }
    }
    removed
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bg::handle::Exit;
    use crate::bg::mock::MockHandle;

    #[test]
    fn job_id_shape_and_uniqueness() {
        let r = Registry::new();
        let mut seen = std::collections::HashSet::new();
        for _ in 0..500 {
            let id = r.new_job_id();
            assert_eq!(id.len(), 13, "{id}"); // "bash-" + 8 base36
            assert!(id.starts_with("bash-"));
            assert!(id[5..].chars().all(|c| c.is_ascii_alphanumeric()), "{id}");
            assert!(seen.insert(id), "collision");
        }
    }

    #[test]
    fn mark_terminal_is_first_wins() {
        let r = Registry::new();
        let j = r.new_running_job("bash-t1", "echo hi", None, "/tmp/x.log", "tc", "", false);
        assert!(j.mark_terminal(JobStatus::Completed, Some(0)));
        assert!(!j.mark_terminal(JobStatus::Failed, Some(3)));
        assert_eq!(j.status(), JobStatus::Completed);
        assert_eq!(j.exit_code(), Some(0));
        assert!(j.is_done());
        j.wait_done(); // must not block after the flip
    }

    #[test]
    fn forget_counters_and_recent_ring_cap() {
        let r = Registry::new();
        for i in 0..(RECENT_TERMINAL_KEEP + 5) {
            let id = format!("bash-r{i:02}");
            let j = r.new_running_job(&id, "cmd", None, "/tmp/x.log", "tc", "", false);
            j.mark_terminal(JobStatus::Completed, Some(0));
            r.forget(&j);
        }
        let (_, terminal, recent) = r.snapshot();
        assert!(terminal.is_empty());
        assert_eq!(recent.len(), RECENT_TERMINAL_KEEP);
        let (_, done, failed) = r.counters();
        assert_eq!(done, (RECENT_TERMINAL_KEEP + 5) as u32);
        assert_eq!(failed, 0);
        // find still resolves from the ring
        assert!(r.find_job("bash-r00").is_none()); // aged out
        assert!(r.find_job("bash-r24").is_some());
    }

    /// The cap is 32, it counts reservations exactly like running jobs,
    /// and consuming a reservation into a job leaves no gap in the count
    /// (the old check-then-act let two callers both pass a stale check).
    #[test]
    fn concurrency_cap_counts_jobs_and_reservations() {
        let r = Registry::new();
        assert_eq!(MAX_CONCURRENT_JOBS, 32);
        let mut held: Vec<JobSlot> = (0..MAX_CONCURRENT_JOBS)
            .map(|_| r.reserve_job_slot().expect("within the cap"))
            .collect();
        let err = match r.reserve_job_slot() {
            Ok(_) => panic!("one past the cap must refuse"),
            Err(e) => e,
        };
        assert!(err.contains("(32)"), "{err}");
        assert!(err.contains("foreground and background"), "{err}");

        // Consuming a reservation into a running job: same count, no dip
        // (31 reservations + 1 registered job is still the full cap).
        let slot = held.pop().expect("one to consume");
        let job =
            r.new_running_job_reserved(slot, "bash-cap1", "x", None, "/tmp/x.log", "", "", true);
        assert!(r.reserve_job_slot().is_err(), "31 held + 1 registered = 32");

        // The job finishing frees exactly its slot; so does dropping the
        // remaining reservations (the rollback every error path takes).
        job.mark_terminal(JobStatus::Completed, Some(0));
        let freed = r.reserve_job_slot().expect("a finished job frees its slot");
        assert!(
            r.reserve_job_slot().is_err(),
            "back to 32: 31 held + this one"
        );
        drop(held);
        drop(freed);
        let all_back: Vec<JobSlot> = (0..MAX_CONCURRENT_JOBS)
            .map(|_| r.reserve_job_slot().expect("everything rolled back"))
            .collect();
        drop(all_back);
    }

    /// RAII rollback: a reservation released on an error path (a drop)
    /// frees the cap slot immediately — no manual bookkeeping, no leak.
    #[test]
    fn a_dropped_reservation_rolls_back_immediately() {
        let r = Registry::new();
        let keep = r.reserve_job_slot().expect("reserved");
        {
            let _early_return = r.reserve_job_slot().expect("reserved");
            // leaves scope here — exactly what every `?`/`return` in the
            // bash tool does between reserving and spawning
        }
        drop(keep);
        let all: Vec<JobSlot> = (0..MAX_CONCURRENT_JOBS)
            .map(|_| r.reserve_job_slot().expect("rolled back"))
            .collect();
        drop(all);
        assert!(
            r.reserve_job_slot().is_ok(),
            "no reservation leaked through the rollback"
        );
    }

    /// PARALLEL reservation + rollback: 48 threads storm 10 free slots
    /// while 22 are held. Exactly the 10 free slots are handed out (each
    /// winner keeps its slot), one more is refused, and once every guard
    /// drops — winners and holders alike — the whole cap is free again.
    /// No thread can observe a stale count: the check and the increment
    /// are one critical section.
    #[test]
    fn parallel_reservations_never_exceed_the_cap() {
        use std::sync::mpsc;
        let r = Registry::new();
        let held: Vec<JobSlot> = (0..22)
            .map(|_| r.reserve_job_slot().expect("held"))
            .collect();
        let (tx, rx) = mpsc::channel::<JobSlot>();
        let storm: Vec<_> = (0..48)
            .map(|_| {
                let r = r.clone();
                let tx = tx.clone();
                std::thread::spawn(move || {
                    if let Ok(slot) = r.reserve_job_slot() {
                        let _ = tx.send(slot); // keep it — the slot is won, not released
                    }
                })
            })
            .collect();
        drop(tx);
        for t in storm {
            t.join().expect("storm thread");
        }
        let won: Vec<JobSlot> = rx.try_iter().collect();
        assert_eq!(won.len(), 10, "exactly the free slots are handed out");
        assert!(
            r.reserve_job_slot().is_err(),
            "22 held + 10 won = the full cap"
        );
        drop(won);
        drop(held);
        let all: Vec<JobSlot> = (0..MAX_CONCURRENT_JOBS)
            .map(|_| r.reserve_job_slot().expect("the storm rolled back cleanly"))
            .collect();
        drop(all);
    }

    #[test]
    fn latch_and_sweep_evicts_only_notified_terminal() {
        let r = Registry::new();
        let done_j = r.new_running_job("bash-d1", "x", None, "/tmp/x.log", "", "", false);
        done_j.mark_terminal(JobStatus::Killed, None);
        r.latch_terminal(&done_j);
        assert!(r.find_job("bash-d1").is_some()); // in recent ring
        let (_, terminal, _) = r.snapshot();
        assert!(terminal.is_empty()); // evicted from live map

        let run_j = r.new_running_job("bash-r1", "x", None, "/tmp/x.log", "", "", false);
        r.latch_terminal(&run_j); // not terminal → no latch, no sweep effect
        assert!(!run_j.notified());
        assert!(r.find_job("bash-r1").is_some());
    }

    impl Registry {
        #[allow(dead_code)]
        fn running_count(&self) -> usize {
            let g = self.lock();
            g.jobs.values().filter(|j| !j.is_terminal()).count()
        }
    }

    #[test]
    fn exit_handle_contract() {
        let h = MockHandle::running();
        assert!(h.try_wait().is_none());
        h.kill();
        let e = h.wait();
        assert!(e.killed);
        assert_eq!(e.code, 1);
        // second kill cannot resurrect
        h.finish(Exit::code(0));
        assert!(h.wait().killed);
    }
}
