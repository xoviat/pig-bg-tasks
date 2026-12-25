//! Port of `internal/proc` — one spawn with log output and tree-kill
//! semantics, two backends behind one [`crate::bg::Handle`] implementation:
//!
//! - **confined**: `mxc_sdk::v1::spawn(ContainerRequest)` — stdout/stderr
//!   arrive as pipes, so two pump threads append them to the log file (plan
//!   §4: kernel-copy → userspace-copy divergence, same bytes);
//! - **bare** (`danger-full-access`): `std::process` with `CREATE_NO_WINDOW`
//!   and piped output feeding the same log/event pumps as confined jobs.
//!
//! Every spawn joins (or falls back around) a `KILL_ON_JOB_CLOSE` job object,
//! so `bg_stop` / session shutdown / a hard extension death take the whole
//! tree with them. Job/process handles are deliberately **never closed**
//! (Go parity: handles stay open until process exit — closing a job at
//! eviction time would kill lingering grandchildren of an already-completed
//! task, which today's behavior does not do).
//!
//! Exit production is event-driven on both backends. Bare children move
//! into a blocking `Child::wait` thread. A confined watcher waits for the
//! OS process-exit notification WITHOUT holding the mxc mutex, then calls
//! `MxcProcess::wait` to reap and run the backend's normal cleanup. Kill
//! therefore stays concurrent with wait without a `try_wait` polling loop.
//!
//! **Startup handshake + bounded retry (Windows bash inside mxc):** a probed
//! spec carries a [`StartupProbe`] — bash prints its marker on stderr *before*
//! the payload, the marker-aware stderr pump scrubs it and publishes
//! readiness, and [`Handle::start_confined`] retries ONLY a pre-marker
//! `0xC0000142` (`STATUS_DLL_INIT_FAILED`) exit, up to `max_attempts` fresh
//! spawns. Spending that whole budget fails the spawn with a message that
//! names the minimum Git Bash this extension is tested with (there is no
//! pre-flight shell gate — see [`crate::runner::shell`]). Once the marker is
//! observed the payload has run and must never be
//! run again automatically, so a terminal exit always drains both output
//! pumps BEFORE readiness is classified (drain-before-classify), and an
//! unknown readiness is never retried. Unprobed specs — everything outside a
//! confined Windows `bash.exe` spawn — keep the original single-attempt,
//! never-wait behavior byte for byte.
//!
//! **Cross-platform note:** the `windows` crate and job-object machinery are
//! `#[cfg(windows)]`-gated. On Unix the bare backend puts the child in its
//! own process group (`process_group(0)`) and `kill(-pgid, SIGKILL)` takes
//! the whole tree — the POSIX analogue of KILL_ON_JOB_CLOSE. mxc-sdk is
//! cross-platform: confinement goes through the host's `Containment::Process`
//! backend (ProcessContainer on Windows, Bubblewrap on Linux, Seatbelt on
//! macOS).

use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::bg::{Exit, ExitState, Handle as TaskHandle};
use mxc_sdk::v1::{ContainerRequest, MxcProcess, SpawnOptions};

use crate::runner::request;

fn g<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// `STATUS_DLL_INIT_FAILED` (`0xC0000142`) as the signed `i32` a Windows
/// exit carries it in — the ONLY status the startup retry accepts.
pub const DLL_INIT_FAILED: i32 = 0xC000_0142u32 as i32;

/// The same status for telemetry (hex, no payload, no environment).
const DLL_INIT_FAILED_HEX: &str = "0xC0000142";

/// Bounded wait for a PROBED attempt's handshake. The marker comes from a
/// bash builtin executed before the payload, so a healthy start publishes it
/// within a few hundred milliseconds of process creation; the budget only
/// bounds a start whose instrumentation never arrives (then the attempt is
/// killed and reported — see [`Handle::start_confined`]). An UNPROBED spawn
/// never waits at all.
#[cfg(not(test))]
const STARTUP_TIMEOUT: Duration = Duration::from_secs(5);
/// Unit tests script their attempts, so the budget is shrunk to keep the
/// timeout test fast. Production builds take the 5 s value above.
#[cfg(test)]
const STARTUP_TIMEOUT: Duration = Duration::from_millis(600);

/// How long a terminal exit waits for both output pumps to finish before the
/// attempt is classified anyway (the bounded half of drain-before-classify).
/// A lingering grandchild can hold a pipe open after the root exits; when
/// that happens readiness is UNKNOWN, and unknown readiness is never retried
/// (at-most-once beats recovery).
const DRAIN_TIMEOUT: Duration = Duration::from_secs(2);

/// One job's pre-start handshake — see the module note. The marker is a
/// correctness token, not a security secret, but it IS unique per job (job
/// id + randomness): one job's marker must never satisfy another's.
#[derive(Clone)]
pub struct StartupProbe {
    /// The exact byte sequence bash writes to stderr before the payload.
    pub marker: Vec<u8>,
    /// Published by the marker-aware stderr pump once the marker has been
    /// seen (and scrubbed out of the log).
    pub ready: Arc<AtomicBool>,
    /// Total attempts including the first (production value: 3).
    pub max_attempts: u32,
    /// The current attempt's event channel. Shared by clones so the pump
    /// can announce readiness even if the marker arrives before the spawn
    /// loop starts its bounded receive.
    ready_tx: Arc<Mutex<Option<std::sync::mpsc::Sender<Observed>>>>,
}

impl StartupProbe {
    pub fn new(marker: Vec<u8>, max_attempts: u32) -> Self {
        Self {
            marker,
            ready: Arc::new(AtomicBool::new(false)),
            max_attempts: max_attempts.max(1),
            ready_tx: Arc::new(Mutex::new(None)),
        }
    }

    /// Handshake readiness. `SeqCst`: written by the stderr pump thread,
    /// read by the spawn loop and by drain-before-classify.
    pub fn is_ready(&self) -> bool {
        self.ready.load(Ordering::SeqCst)
    }

    pub fn set_ready(&self, ready: bool) {
        self.ready.store(ready, Ordering::SeqCst);
        if ready {
            if let Some(tx) = g(&self.ready_tx).take() {
                let _ = tx.send(Observed::Ready);
            }
        }
    }

    /// Send readiness now or as soon as the marker pump publishes it.
    /// The second check under the mutex closes the set-before-register
    /// race without any readiness polling.
    fn on_ready(&self, tx: std::sync::mpsc::Sender<Observed>) {
        let mut slot = g(&self.ready_tx);
        if self.is_ready() {
            drop(slot);
            let _ = tx.send(Observed::Ready);
            return;
        }
        *slot = Some(tx.clone());
        if self.is_ready() {
            *slot = None;
            drop(slot);
            let _ = tx.send(Observed::Ready);
        }
    }
}

/// One spawn.
pub struct Spec {
    pub argv: Vec<String>,
    pub cwd: String,
    /// Extra env pairs merged over the inherited env (LC pins applied here).
    pub env_extra: Vec<(String, String)>,
    /// stdout+stderr target (created/truncated).
    pub log_path: String,
    /// `Some` = confined spawn through MXC; `None` = bare.
    pub request: Option<ContainerRequest>,
    /// `Some` = pre-start handshake + bounded retry. Set only by
    /// `src/ext/bash.rs::build_spec`, only for a confined Windows
    /// `bash.exe` host job; `None` for every other spawn (bare, WSL,
    /// PowerShell, non-bash shells, tests) — which then take exactly one
    /// attempt and never wait.
    pub startup: Option<StartupProbe>,
    /// Files this job OWNS and must delete once it exits: the
    /// long-command payload script written by
    /// [`crate::runner::payload::move_payload_into_script`] (the spawn
    /// runs `bash <file>` instead of `bash -c <payload>` past the
    /// platform's command-line/argument ceiling — Windows and Linux).
    /// Empty for every other job. `Handle::start`
    /// removes them when the spawn fails, and on success a thread waits for
    /// the terminal exit before unlinking — the file must outlive every
    /// attempt of the job (a startup-retry re-reads it) and die with it.
    pub cleanup: Vec<PathBuf>,
}

/// Kernel handle wrapper (Windows). Safety: `HANDLE`s are process-wide
/// integer-like values; `TerminateJobObject`/`TerminateProcess` are safe to
/// invoke from any thread — Go shares the same handles across goroutines.
/// Never closed (see module doc).
#[cfg(windows)]
#[derive(Clone, Copy)]
struct RawHandle(windows::Win32::Foundation::HANDLE);
#[cfg(windows)]
unsafe impl Send for RawHandle {}
#[cfg(windows)]
unsafe impl Sync for RawHandle {}

enum Inner {
    Bare {
        /// Fallback kill when the job attach is refused.
        #[cfg(windows)]
        term: RawHandle,
        #[cfg(windows)]
        job: Option<RawHandle>,
    },
    Mxc {
        proc: Arc<Mutex<MxcProcess>>,
    },
    /// Test-only: a scripted attempt with no real process (see
    /// `testbench`). Compiled out of production builds.
    #[cfg(test)]
    Scripted,
}

/// A running spawn implementing [`crate::bg::Handle`].
pub struct Handle {
    pid: u32,
    killed: Arc<AtomicBool>,
    exit: Arc<ExitState>,
    pumps: Pumps,
    inner: Inner,
}

impl TaskHandle for Handle {
    fn pid(&self) -> u32 {
        self.pid
    }

    /// Whole tree: job object when attached, direct process otherwise.
    /// Windows has no SIGTERM — this IS the stop.
    fn kill(&self) {
        self.killed.store(true, Ordering::SeqCst);
        kill_tree(&self.inner, self.pid);
    }

    /// Block until terminal (broadcast-safe; many waiters).
    fn wait(&self) -> Exit {
        self.exit.wait()
    }

    fn try_wait(&self) -> Option<Exit> {
        self.exit.get()
    }

    fn wait_timeout(&self, timeout: Duration) -> Option<Exit> {
        self.exit.wait_timeout(timeout)
    }
}

enum Poll {
    Exited(i32),
    Err(String),
}

/// Whole tree for a spawn: job object when attached, direct process
/// otherwise. Windows has no SIGTERM — this IS the stop. Shared by
/// [`Handle::kill`] and by the startup-timeout path. (On Windows the
/// branches terminate by handle, so `pid` is only needed by the POSIX one.)
#[cfg_attr(windows, allow(unused_variables))]
fn kill_tree(inner: &Inner, pid: u32) {
    match inner {
        #[cfg(windows)]
        Inner::Bare { term, job } => unsafe {
            if let Some(job) = job {
                let _ = windows::Win32::System::JobObjects::TerminateJobObject(job.0, 1);
            } else {
                let _ = windows::Win32::System::Threading::TerminateProcess(term.0, 1);
            }
        },
        #[cfg(not(windows))]
        Inner::Bare { .. } => {
            // Whole tree: the child leads its own process group (see
            // `start_bare`), so the negative pid reaches grandchildren;
            // the direct pid is the fallback (group already gone). The
            // Child itself belongs to the blocking wait thread, not here.
            unsafe {
                libc::kill(-(pid as i32), libc::SIGKILL);
                libc::kill(pid as i32, libc::SIGKILL);
            }
        }
        Inner::Mxc { proc } => {
            let mut p = g(proc);
            let _ = p.kill();
        }
        #[cfg(test)]
        Inner::Scripted => testbench::record_kill(),
    }
}

impl Handle {
    /// Wait for both output pumps to reach EOF, up to `timeout`. Used by
    /// output relays after process death; waits on a condvar, never polls.
    pub fn drain_output(&self, timeout: Duration) -> bool {
        self.pumps.drain(timeout)
    }

    /// Spawn the command (the one spawn entry point).
    pub fn start(mut spec: Spec) -> Result<Handle, String> {
        let cleanup = std::mem::take(&mut spec.cleanup);
        if spec.argv.is_empty() {
            remove_cleanup(&cleanup);
            return Err("proc: empty argv".to_string());
        }
        if let Err(e) = ensure_dir(&spec.log_path) {
            remove_cleanup(&cleanup);
            return Err(e);
        }
        let started = match spec.request.take() {
            Some(request) => Self::start_confined(spec, request),
            None => Self::start_bare(spec),
        };
        match started {
            Ok(h) => {
                spawn_cleanup(h.exit.clone(), cleanup);
                Ok(h)
            }
            Err(e) => {
                // A spawn that never started will never publish an exit —
                // the owned files are removed here instead.
                remove_cleanup(&cleanup);
                Err(e)
            }
        }
    }

    fn start_bare(spec: Spec) -> Result<Handle, String> {
        // Both backends use append-mode pump writers: no stream can
        // overwrite another stream's log bytes, and every appended chunk
        // also feeds the event-driven log subscribers.
        let _ = File::create(&spec.log_path).map_err(|e| format!("proc: open log: {e}"))?;

        let mut cmd = Command::new(&spec.argv[0]);
        cmd.args(&spec.argv[1..])
            .current_dir(&spec.cwd)
            .env_clear()
            .envs(request::bare_env(&spec.env_extra))
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            const CREATE_NO_WINDOW: u32 = 0x0800_0000;
            cmd.creation_flags(CREATE_NO_WINDOW);
        }
        #[cfg(not(windows))]
        {
            use std::os::unix::process::CommandExt;
            // Own process group: kill(-pgid) in `Handle::kill` then takes the
            // whole tree (grandchildren included) — the POSIX analogue of the
            // Windows KILL_ON_JOB_CLOSE job.
            cmd.process_group(0);
        }
        let mut child = cmd.spawn().map_err(|e| format!("proc: start: {e}"))?;
        let pid = child.id();
        let stdout = child
            .stdout
            .take()
            .map(|s| Box::new(s) as Box<dyn Read + Send>);
        let stderr = child
            .stderr
            .take()
            .map(|s| Box::new(s) as Box<dyn Read + Send>);

        let killed = Arc::new(AtomicBool::new(false));
        let exit = Arc::new(ExitState::new());
        spawn_watcher(WatchKind::Bare(child), killed.clone(), exit.clone());
        #[cfg(windows)]
        let inner = {
            let job = unsafe { attach_pid(pid) }.map(RawHandle);
            let term = unsafe { open_process_for_terminate(pid) }
                .map(RawHandle)
                .map_err(|e| format!("proc: open process: {e}"))?;
            Inner::Bare { term, job }
        };
        #[cfg(not(windows))]
        let inner = Inner::Bare {};
        let mut started = Started {
            pid,
            stdout,
            stderr,
            killed,
            exit,
            pumps: Pumps::default(),
            inner,
        };
        if let Err(e) = start_pumps(&mut started, &spec.log_path, None) {
            started.kill();
            return Err(e);
        }
        Ok(started.into_handle())
    }

    /// The confined spawn: one fresh `ContainerRequest` spawn per attempt,
    /// plus the bounded startup retry for a probed job (module note). The
    /// state machine lives HERE — below both the foreground and the
    /// background caller — so a retried job is indistinguishable from a
    /// first-try one, and it never engages for an unprobed spec.
    fn start_confined(spec: Spec, request: ContainerRequest) -> Result<Handle, String> {
        let log_path = spec.log_path.clone();
        let max_attempts = spec
            .startup
            .as_ref()
            .map(|p| p.max_attempts.max(1))
            .unwrap_or(1);
        let mut attempt: u32 = 0;

        loop {
            attempt += 1;
            let probe = spec.startup.clone();
            if let Some(p) = &probe {
                // Fresh handshake state per attempt: a previous attempt's
                // pump must never be able to satisfy this one.
                p.set_ready(false);
            }

            // Every attempt is a NEW spawn — a fresh process/container
            // layout, never a half-initialized one.
            let mut started = spawn_attempt(&request)?;
            // No observable stderr → no handshake is possible. Never wait
            // for a marker that cannot arrive (the startup timeout would
            // kill a healthy job): fall back to one plain attempt.
            let probe = if started.stderr.is_some() {
                probe
            } else {
                None
            };
            // Fresh final log for THIS attempt, then the pumps (two
            // O_APPEND handles so concurrent streams cannot tear).
            let _ = File::create(&log_path);
            let pumps = match start_pumps(&mut started, &log_path, probe.clone()) {
                Ok(p) => p,
                Err(e) => {
                    // Never leave a spawned-but-unowned process behind.
                    started.kill();
                    return Err(e);
                }
            };

            // Unprobed: the original behavior — hand the job over at once and
            // let the pumps stream in the background. This is every spawn
            // outside a confined Windows `bash.exe` job.
            let Some(probe) = probe else {
                return Ok(started.into_handle());
            };

            // Two real events race on one channel: marker readiness from
            // the stderr pump, and terminal exit from the ExitState. The
            // only timeout is the startup deadline itself — no 20 ms loop.
            let (observed_tx, observed_rx) = std::sync::mpsc::channel();
            probe.on_ready(observed_tx.clone());
            let exit_cell = started.exit.clone();
            std::thread::spawn(move || {
                let _ = observed_tx.send(Observed::Exit(exit_cell.wait()));
            });
            let observed = observed_rx
                .recv_timeout(STARTUP_TIMEOUT)
                .unwrap_or(Observed::Timeout);

            match observed {
                // Still running AND handshaken: the payload may be mid-flight,
                // so hand the job over now (the pumps keep streaming; their
                // handles detach with this scope).
                Observed::Ready => return Ok(started.into_handle()),

                Observed::Exit(exit) => {
                    // Readiness already published: the payload ran, so this
                    // exit is terminal — hand it over at once (the pump
                    // finishes flushing on its own).
                    if probe.is_ready() {
                        return Ok(started.into_handle());
                    }
                    // Drain BEFORE classifying — the order is load-bearing:
                    // a fast command can have printed the marker and run its
                    // payload while the exit watcher won the race, and
                    // classifying from a half-drained pump would re-run it.
                    if !pumps.drain(DRAIN_TIMEOUT) {
                        // Readiness UNKNOWN (some pipe is still open, e.g. a
                        // lingering grandchild): unknown is never retried.
                        return Ok(started.into_handle());
                    }
                    if !retryable(&exit, probe.is_ready(), attempt, max_attempts) {
                        // `retryable` is false with a clean `0xC0000142` for
                        // exactly one reason left — readiness (checked
                        // again: the drain above may have just published
                        // it), an error, a kill and any other status all
                        // return Ok below — the attempt budget is spent.
                        // Bash never started, so the payload never ran:
                        // fail HERE and name the fix (the minimum Git Bash
                        // this extension is tested with) rather than hand
                        // back a bare status.
                        if !probe.is_ready()
                            && exit.err.is_none()
                            && !exit.killed
                            && exit.code == DLL_INIT_FAILED
                        {
                            return Err(exhausted_startup_error(max_attempts));
                        }
                        return Ok(started.into_handle());
                    }
                    // Pre-marker `0xC0000142`: keep this attempt's evidence
                    // aside, then start clean (fresh log, fresh spawn).
                    archive_failed_attempt(&log_path, attempt);
                    trace_retry(&log_path, attempt, attempt + 1, started.pid, &exit);
                    continue;
                }

                Observed::Timeout => {
                    // No handshake within the budget: kill the tree, drain
                    // what it produced and fail loudly rather than leak an
                    // unregistered (possibly still running) job. Never a
                    // retry — the payload may already have run.
                    started.kill();
                    let _ = pumps.drain(DRAIN_TIMEOUT);
                    return Err(format!(
                        "proc: startup handshake timed out after {}ms \
                         (attempt {attempt}/{max_attempts}); the command was killed \
                         before its handshake",
                        STARTUP_TIMEOUT.as_millis()
                    ));
                }
            }
        }
    }
}

/// Delete a job's owned files — best effort, never fails a spawn (a file
/// that survives is swept by age on the next write).
fn remove_cleanup(files: &[PathBuf]) {
    for f in files {
        let _ = std::fs::remove_file(f);
    }
}

/// Unlink a job's owned files once its terminal exit is published. The
/// thread lives exactly as long as the job: it wakes on the same
/// [`ExitState`] every waiter uses, so a finish, a kill and a session
/// teardown all reach it.
fn spawn_cleanup(exit: Arc<ExitState>, files: Vec<PathBuf>) {
    if files.is_empty() {
        return;
    }
    std::thread::spawn(move || {
        let _ = exit.wait();
        remove_cleanup(&files);
    });
}

/// One spawned confined attempt, before it is accepted as the job's
/// [`Handle`]: the output pipes are still ours to pump and the terminal state
/// is still ours to classify (the retry loop above).
struct Started {
    pid: u32,
    stdout: Option<Box<dyn Read + Send>>,
    stderr: Option<Box<dyn Read + Send>>,
    killed: Arc<AtomicBool>,
    exit: Arc<ExitState>,
    pumps: Pumps,
    inner: Inner,
}

impl Started {
    /// Accept this attempt as the job's handle.
    fn into_handle(self) -> Handle {
        Handle {
            pid: self.pid,
            killed: self.killed,
            exit: self.exit,
            pumps: self.pumps,
            inner: self.inner,
        }
    }

    /// Stop this attempt's tree (startup-timeout path).
    fn kill(&self) {
        self.killed.store(true, Ordering::SeqCst);
        kill_tree(&self.inner, self.pid);
    }
}

/// What a probed attempt ran into first.
enum Observed {
    /// The marker was seen: the payload has (started to) run.
    Ready,
    /// The process reached a terminal state.
    Exit(Exit),
    /// No handshake within [`STARTUP_TIMEOUT`].
    Timeout,
}

/// Fresh spawn for ONE attempt: a new `ContainerRequest` spawn (hence a
/// fresh process/container layout), its pipes taken up front, and the normal
/// PID/killed/exit state wired to a watcher.
fn spawn_attempt(request: &ContainerRequest) -> Result<Started, String> {
    #[cfg(test)]
    {
        if let Some(scripted) = testbench::spawn(request) {
            return scripted;
        }
    }
    let mut proc = mxc_sdk::v1::spawn(request.clone(), SpawnOptions::default())
        .map_err(|e| format!("proc: spawn: {e}"))?;
    let pid = proc.id();
    let stdout = proc.take_stdout();
    let stderr = proc.take_stderr();
    let killed = Arc::new(AtomicBool::new(false));
    let exit = Arc::new(ExitState::new());
    #[cfg(windows)]
    let wait = match unsafe { open_process_for_wait(pid) } {
        Ok(handle) => RawHandle(handle),
        Err(e) => {
            let _ = proc.kill();
            return Err(format!("proc: open process for wait: {e}"));
        }
    };
    let proc = Arc::new(Mutex::new(proc));
    spawn_watcher(
        WatchKind::Mxc {
            proc: proc.clone(),
            #[cfg(not(windows))]
            pid,
            #[cfg(windows)]
            wait,
        },
        killed.clone(),
        exit.clone(),
    );
    Ok(Started {
        pid,
        stdout,
        stderr,
        killed,
        exit,
        pumps: Pumps::default(),
        inner: Inner::Mxc { proc },
    })
}

/// Start an attempt's two output pumps. stderr carries the probe when the
/// job has one: it scrubs the marker out of the log and publishes
/// readiness. Returns the completion gate the retry loop drains before it
/// classifies a terminal exit.
fn start_pumps(
    started: &mut Started,
    log_path: &str,
    probe: Option<StartupProbe>,
) -> Result<Pumps, String> {
    let out_file = open_append(log_path)?;
    let err_file = open_append(log_path)?;
    let pumps = Pumps::new(started.stdout.is_none(), started.stderr.is_none());
    // One write-plus-publish critical section per job keeps subscriber
    // order identical to append order across the two pump threads.
    let write_lock = Arc::new(Mutex::new(()));
    if let Some(mut stream) = started.stdout.take() {
        let done = pumps.clone();
        let log_path = log_path.to_string();
        let write_lock = write_lock.clone();
        std::thread::spawn(move || {
            pump(&mut stream, out_file, &log_path, write_lock);
            done.finish_stdout();
        });
    }
    if let Some(mut stream) = started.stderr.take() {
        let done = pumps.clone();
        let log_path = log_path.to_string();
        std::thread::spawn(move || {
            match probe {
                Some(p) => pump_handshake(&mut stream, err_file, p, &log_path, write_lock),
                None => pump(&mut stream, err_file, &log_path, write_lock),
            }
            done.finish_stderr();
        });
    }
    started.pumps = pumps.clone();
    Ok(pumps)
}

/// Completion gate for an attempt's output pumps. Pump threads publish
/// EOF to this condition variable; retry classification and output relays
/// wait here instead of checking atomic flags on a timer.
#[derive(Clone)]
struct Pumps {
    state: Arc<(Mutex<PumpProgress>, std::sync::Condvar)>,
}

struct PumpProgress {
    stdout_done: bool,
    stderr_done: bool,
}

impl Default for Pumps {
    fn default() -> Self {
        Self::new(true, true)
    }
}

impl Pumps {
    fn new(stdout_done: bool, stderr_done: bool) -> Self {
        Self {
            state: Arc::new((
                Mutex::new(PumpProgress {
                    stdout_done,
                    stderr_done,
                }),
                std::sync::Condvar::new(),
            )),
        }
    }

    fn finish_stdout(&self) {
        let (lock, cv) = &*self.state;
        g(lock).stdout_done = true;
        cv.notify_all();
    }

    fn finish_stderr(&self) {
        let (lock, cv) = &*self.state;
        g(lock).stderr_done = true;
        cv.notify_all();
    }

    /// Bounded drain: `true` when BOTH pumps finished within `timeout`.
    /// Pump threads outliving the window are detached — they keep streaming
    /// to the log exactly as an unprobed spawn does — and the caller must
    /// then treat readiness as unknown (never retry).
    fn drain(&self, timeout: Duration) -> bool {
        let deadline = Instant::now() + timeout;
        let (lock, cv) = &*self.state;
        let mut state = g(lock);
        loop {
            if state.stdout_done && state.stderr_done {
                return true;
            }
            let now = Instant::now();
            if now >= deadline {
                return false;
            }
            let (next, _) = cv
                .wait_timeout(state, deadline - now)
                .unwrap_or_else(|p| p.into_inner());
            state = next;
        }
    }
}

/// The ONLY retryable outcome: the process died with `0xC0000142` BEFORE the
/// handshake (so the payload never ran), nobody killed it, nothing went wrong
/// at the spawn level, and the attempt budget still has room. Everything
/// else — any other status, an `Err`, an explicit kill, `ready`, an
/// exhausted budget — is terminal.
fn retryable(exit: &Exit, ready: bool, attempt: u32, max_attempts: u32) -> bool {
    !ready
        && exit.err.is_none()
        && !exit.killed
        && exit.code == DLL_INIT_FAILED
        && attempt < max_attempts
}

/// The failure the bounded retry reports when every attempt died with the
/// pre-marker `0xC0000142`: bash never started inside mxc, so the payload
/// never ran (fail-closed — there is no handle to hand over). The
/// actionable cause is named HERE instead of in a pre-flight shell gate:
/// the usual reason a shell dies during DLL init is one older than the
/// minimum this extension is tested with.
fn exhausted_startup_error(max_attempts: u32) -> String {
    format!(
        "proc: bash never started inside the sandbox: all {max_attempts} attempts exited with \
         STATUS_DLL_INIT_FAILED (0xC0000142) before the handshake marker; the command was NOT \
         executed. This is the MSYS DLL-init failure, and its usual cause is a shell older than \
         the minimum this extension is tested with: Git for Windows {} or newer (Git Bash is the \
         tested and supported shell on Windows) — upgrade with `winget upgrade Git.Git` and \
         retry.",
        crate::runner::shell::MIN_GIT_BASH_VERSION
    )
}

/// Move a failed attempt's CLOSED log aside (`<log>.startup-failure-<n>.log`)
/// so the next attempt starts from a clean final log and the accepted
/// attempt's log never carries a failed attempt's bytes (the mxc launcher's
/// `STATUS_DLL_INIT_FAILED` diagnostic included). Best effort: losing the
/// archive must never lose the retry.
fn archive_failed_attempt(log_path: &str, attempt: u32) {
    let dest = format!("{log_path}.startup-failure-{attempt}.log");
    if let Err(e) = std::fs::rename(log_path, &dest) {
        crate::bg::dbg::trace(serde_json::json!({
            "phase": "startup_retry_archive_failed", "log": log_path,
            "attempt": attempt, "err": e.to_string()
        }));
    }
}

/// One debug line per retry: job/log id, attempt, pid, signed + hex status.
/// No payload, no environment.
fn trace_retry(log_path: &str, attempt: u32, next_attempt: u32, pid: u32, exit: &Exit) {
    crate::bg::dbg::trace(serde_json::json!({
        "phase": "startup_retry", "log": log_path, "attempt": attempt,
        "next_attempt": next_attempt, "pid": pid, "code": exit.code,
        "status": DLL_INIT_FAILED_HEX
    }));
}

enum WatchKind {
    Bare(Child),
    Mxc {
        proc: Arc<Mutex<MxcProcess>>,
        #[cfg(not(windows))]
        pid: u32,
        #[cfg(windows)]
        wait: RawHandle,
    },
}

/// Wait for the OS's process-exit notification without reaping the child
/// and without holding the mxc mutex. `waitid(WNOWAIT)` is the POSIX
/// equivalent of Windows' process-handle wait: it observes death but leaves
/// the terminal status for `MxcProcess::wait` to consume and clean up.
#[cfg(not(windows))]
fn wait_for_process_exit(pid: u32) -> std::io::Result<()> {
    loop {
        let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
        let result = unsafe {
            libc::waitid(
                libc::P_PID,
                pid as libc::id_t,
                &mut info,
                libc::WEXITED | libc::WNOWAIT,
            )
        };
        if result == 0 {
            return Ok(());
        }
        let error = std::io::Error::last_os_error();
        if error.kind() != std::io::ErrorKind::Interrupted {
            return Err(error);
        }
    }
}

#[cfg(windows)]
fn wait_for_process_exit(wait: RawHandle) -> std::io::Result<()> {
    use windows::Win32::System::Threading::{WaitForSingleObject, INFINITE};
    let result = unsafe { WaitForSingleObject(wait.0, INFINITE) };
    if result == windows::Win32::Foundation::WAIT_OBJECT_0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

/// Reap through mxc AFTER the OS says the process died. The mutex is only
/// held for this terminal cleanup, never while idle-waiting, so `kill()`
/// remains able to take it and terminate the process.
fn wait_mxc(proc: &Arc<Mutex<MxcProcess>>, waited: std::io::Result<()>) -> Poll {
    if let Err(e) = waited {
        // A notification failure is unusual (the platforms above provide
        // these waits). The blocking reaper is still the authoritative
        // terminal path; do not invent an exit or abandon the live child.
        crate::bg::dbg::trace(serde_json::json!({
            "phase": "process_exit_notification_failed", "err": e.to_string()
        }));
    }
    let mut p = g(proc);
    match p.wait() {
        Ok(mxc_sdk::v1::WaitResult::Exited(code)) => Poll::Exited(code),
        Ok(mxc_sdk::v1::WaitResult::TimedOut) => Poll::Exited(-1),
        Err(e) => Poll::Err(e.to_string()),
    }
}

/// Sole publisher of the exit cell. Every idle watcher sleeps in an OS or
/// std blocking wait — there is no timer and no nonblocking probe loop.
fn spawn_watcher(kind: WatchKind, killed: Arc<AtomicBool>, exit: Arc<ExitState>) {
    std::thread::spawn(move || {
        let poll = match kind {
            WatchKind::Bare(mut child) => match child.wait() {
                Ok(status) => Poll::Exited(status.code().unwrap_or(-1)),
                Err(e) => Poll::Err(e.to_string()),
            },
            WatchKind::Mxc {
                proc,
                #[cfg(not(windows))]
                pid,
                #[cfg(windows)]
                wait,
            } => {
                #[cfg(windows)]
                let waited = wait_for_process_exit(wait);
                #[cfg(not(windows))]
                let waited = wait_for_process_exit(pid);
                wait_mxc(&proc, waited)
            }
        };
        match poll {
            Poll::Exited(code) => exit.set(Exit {
                code,
                killed: killed.load(Ordering::SeqCst),
                err: None,
            }),
            Poll::Err(e) => exit.set(Exit {
                code: -1,
                killed: killed.load(Ordering::SeqCst),
                err: Some(e),
            }),
        }
    });
}

fn ensure_dir(log_path: &str) -> Result<(), String> {
    if let Some(dir) = std::path::Path::new(log_path).parent() {
        if !dir.as_os_str().is_empty() {
            std::fs::create_dir_all(dir).map_err(|e| format!("proc: mkdir log dir: {e}"))?;
        }
    }
    Ok(())
}

fn open_append(path: &str) -> Result<File, String> {
    OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .map_err(|e| format!("proc: open log append: {e}"))
}

fn pump(stream: &mut dyn Read, mut file: File, log_path: &str, write_lock: Arc<Mutex<()>>) {
    let mut buf = [0u8; 16 * 1024];
    loop {
        let n = match stream.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(n) => n,
        };
        let _guard = g(&write_lock);
        if file.write_all(&buf[..n]).is_err() {
            break;
        }
        crate::bg::output::publish_log(log_path, &buf[..n]);
    }
    let _ = file.flush();
}

/// The handshake stderr pump: strips the FIRST exact marker out of the log
/// (publishing readiness the moment it does) and streams everything else —
/// chunk by chunk, never line-buffered, so partial stderr lines keep
/// streaming. After readiness every byte passes through unchanged,
/// including later text that merely resembles the marker.
fn pump_handshake(
    stream: &mut dyn Read,
    mut file: File,
    probe: StartupProbe,
    log_path: &str,
    write_lock: Arc<Mutex<()>>,
) {
    let mut scrub = Scrubber::with_probe(probe);
    let mut buf = [0u8; 16 * 1024];
    let mut out: Vec<u8> = Vec::with_capacity(buf.len());
    loop {
        let n = match stream.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(n) => n,
        };
        out.clear();
        scrub.feed(&buf[..n], &mut out);
        if !out.is_empty() {
            let _guard = g(&write_lock);
            if file.write_all(&out).is_ok() {
                crate::bg::output::publish_log(log_path, &out);
            }
        }
    }
    // A marker that never completed before EOF is real output: flush it.
    out.clear();
    scrub.finish(&mut out);
    if !out.is_empty() {
        let _guard = g(&write_lock);
        if file.write_all(&out).is_ok() {
            crate::bg::output::publish_log(log_path, &out);
        }
    }
    let _ = file.flush();
}

/// Marker state machine behind [`pump_handshake`]: retains only what can
/// still become the marker, so a chunk boundary never truncates unrelated
/// stderr and the retained bytes stay bounded by the marker length.
struct Scrubber {
    marker: Vec<u8>,
    pending: Vec<u8>,
    found: bool,
    ready: Arc<AtomicBool>,
    ready_tx: Arc<Mutex<Option<std::sync::mpsc::Sender<Observed>>>>,
}

impl Scrubber {
    #[cfg(test)]
    fn new(marker: Vec<u8>, ready: Arc<AtomicBool>) -> Self {
        Self {
            marker,
            pending: Vec::new(),
            found: false,
            ready,
            ready_tx: Arc::new(Mutex::new(None)),
        }
    }

    fn with_probe(probe: StartupProbe) -> Self {
        Self {
            marker: probe.marker,
            pending: Vec::new(),
            found: false,
            ready: probe.ready,
            ready_tx: probe.ready_tx,
        }
    }

    fn publish_ready(&self) {
        self.ready.store(true, Ordering::SeqCst);
        if let Some(tx) = g(&self.ready_tx).take() {
            let _ = tx.send(Observed::Ready);
        }
    }

    /// Consume `input`; append to `out` every byte that is safe to write
    /// now. Sets readiness when the first complete marker is removed.
    fn feed(&mut self, input: &[u8], out: &mut Vec<u8>) {
        if self.found {
            out.extend_from_slice(input);
            return;
        }
        if self.marker.is_empty() {
            // Degenerate marker: nothing to wait for, nothing to remove.
            self.found = true;
            self.publish_ready();
            out.extend_from_slice(input);
            return;
        }
        self.pending.extend_from_slice(input);
        if let Some(i) = find_bytes(&self.pending, &self.marker) {
            out.extend_from_slice(&self.pending[..i]);
            out.extend_from_slice(&self.pending[i + self.marker.len()..]);
            self.pending.clear();
            self.found = true;
            self.publish_ready();
            return;
        }
        // No complete marker yet: keep only the longest suffix that could
        // still turn into one, stream the rest.
        let keep = partial_suffix_len(&self.pending, &self.marker);
        let cut = self.pending.len() - keep;
        if cut > 0 {
            out.extend_from_slice(&self.pending[..cut]);
            self.pending.drain(..cut);
        }
    }

    /// EOF: retained bytes never formed a marker — they are real output and
    /// must reach the log.
    fn finish(&mut self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.pending);
        self.pending.clear();
    }
}

/// First occurrence of `needle` in `haystack`.
fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

/// Length of the longest suffix of `buf` that is a PROPER prefix of
/// `marker` — always `< marker.len()`, because a complete marker is matched
/// first. This is what keeps a marker split across reads from being written
/// out (and from truncating the bytes around it).
fn partial_suffix_len(buf: &[u8], marker: &[u8]) -> usize {
    let max = buf.len().min(marker.len().saturating_sub(1));
    (0..=max)
        .rev()
        .find(|&k| buf.ends_with(&marker[..k]))
        .unwrap_or(0)
}

/// Put the child (by pid) in a `KILL_ON_JOB_CLOSE` job; `None` when the
/// host refuses (nested jobs older than Win8, access denied) — callers keep
/// working with the direct-process fallback.
#[cfg(windows)]
unsafe fn attach_pid(pid: u32) -> Option<windows::Win32::Foundation::HANDLE> {
    use windows::Win32::Foundation::CloseHandle;
    use windows::Win32::System::JobObjects::{
        AssignProcessToJobObject, CreateJobObjectW, JobObjectExtendedLimitInformation,
        SetInformationJobObject, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
        JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
    };
    use windows::Win32::System::Threading::{OpenProcess, PROCESS_SET_QUOTA, PROCESS_TERMINATE};
    if pid == 0 {
        return None;
    }
    let job = CreateJobObjectW(None, None).ok()?;
    let mut info = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
    info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    if SetInformationJobObject(
        job,
        JobObjectExtendedLimitInformation,
        &info as *const _ as *const _,
        std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
    )
    .is_err()
    {
        let _ = CloseHandle(job);
        return None;
    }
    let proc = match OpenProcess(PROCESS_SET_QUOTA | PROCESS_TERMINATE, false, pid) {
        Ok(p) => p,
        Err(_) => {
            let _ = CloseHandle(job);
            return None;
        }
    };
    if AssignProcessToJobObject(job, proc).is_err() {
        let _ = CloseHandle(proc);
        let _ = CloseHandle(job);
        return None;
    }
    let _ = CloseHandle(proc);
    Some(job)
}

#[cfg(windows)]
unsafe fn open_process_for_terminate(
    pid: u32,
) -> Result<windows::Win32::Foundation::HANDLE, String> {
    use windows::Win32::System::Threading::{OpenProcess, PROCESS_SYNCHRONIZE, PROCESS_TERMINATE};
    OpenProcess(PROCESS_TERMINATE | PROCESS_SYNCHRONIZE, false, pid).map_err(|e| e.to_string())
}

#[cfg(windows)]
unsafe fn open_process_for_wait(pid: u32) -> Result<windows::Win32::Foundation::HANDLE, String> {
    use windows::Win32::System::Threading::{OpenProcess, PROCESS_SYNCHRONIZE};
    OpenProcess(PROCESS_SYNCHRONIZE, false, pid).map_err(|e| e.to_string())
}

#[cfg(test)]
pub(crate) mod testbench {
    //! Test-only spawn adapter for the retry state machine: a scripted
    //! sequence of attempts, installed for the duration of one test (the
    //! guard's lock keeps two scripted tests from sharing a script). It is
    //! compiled in ONLY under `cfg(test)` — there is deliberately no
    //! environment-variable fault switch in the production spawn path.

    use super::*;
    use std::collections::VecDeque;
    use std::sync::atomic::AtomicUsize;

    /// One scripted attempt.
    #[derive(Default)]
    pub(crate) struct Attempt {
        /// Bytes the stdout pump gets (EOF right after).
        pub stdout: Vec<u8>,
        /// Bytes the stderr pump gets (EOF right after) — where a handshake
        /// marker would arrive in production.
        pub stderr: Vec<u8>,
        /// Delay before the stderr reader hands over its first chunk (lets a
        /// test win the exit-vs-marker race deterministically).
        pub stderr_delay: Duration,
        /// Terminal exit to publish as `(code, delay)`; `None` = the attempt
        /// never exits on its own (so the startup timeout fires).
        pub exit: Option<(i32, Duration)>,
        /// Deliver no stderr pipe at all (the probe must disarm).
        pub omit_stderr: bool,
    }

    impl Attempt {
        /// Dies immediately with `0xC0000142` and no output — the pre-marker
        /// failure this whole feature exists for.
        pub(crate) fn failed() -> Self {
            Self {
                exit: Some((DLL_INIT_FAILED, Duration::ZERO)),
                ..Default::default()
            }
        }

        /// Runs until killed (no terminal exit of its own).
        pub(crate) fn running() -> Self {
            Self::default()
        }
    }

    static PLAN: Mutex<Option<VecDeque<Attempt>>> = Mutex::new(None);
    static SER: Mutex<()> = Mutex::new(());
    static KILLS: AtomicUsize = AtomicUsize::new(0);

    /// Install a scripted sequence; dropping the guard uninstalls it.
    pub(crate) fn install(plan: Vec<Attempt>) -> ScriptGuard {
        let guard = serialize();
        *g(&PLAN) = Some(plan.into_iter().collect());
        KILLS.store(0, Ordering::SeqCst);
        guard
    }

    /// Serialize against every scripted test: a REAL spawn (the end-to-end
    /// handshake test) must not run while a script is installed — it would
    /// consume a scripted attempt instead of spawning.
    pub(crate) fn serialize() -> ScriptGuard {
        ScriptGuard {
            _ser: SER.lock().unwrap_or_else(|e| e.into_inner()),
        }
    }

    pub(crate) struct ScriptGuard {
        _ser: std::sync::MutexGuard<'static, ()>,
    }

    impl Drop for ScriptGuard {
        fn drop(&mut self) {
            *g(&PLAN) = None;
        }
    }

    /// Attempts the script still has left (a retry that never happened keeps
    /// its entry).
    pub(crate) fn remaining() -> usize {
        g(&PLAN).as_ref().map(|p| p.len()).unwrap_or(0)
    }

    /// How many times the loop killed an attempt (the startup-timeout path).
    pub(crate) fn kills() -> usize {
        KILLS.load(Ordering::SeqCst)
    }

    pub(crate) fn record_kill() {
        KILLS.fetch_add(1, Ordering::SeqCst);
    }

    /// Called from `spawn_attempt` (test builds only) INSTEAD of mxc: `None`
    /// = no script installed → the real spawn.
    pub(super) fn spawn(_request: &ContainerRequest) -> Option<Result<Started, String>> {
        let mut plan = g(&PLAN);
        let plan = plan.as_mut()?;
        let attempt = plan.pop_front().expect("testbench: script exhausted");
        Some(build(attempt))
    }

    fn build(a: Attempt) -> Result<Started, String> {
        let killed = Arc::new(AtomicBool::new(false));
        let exit = Arc::new(ExitState::new());
        if let Some((code, delay)) = a.exit {
            let k = killed.clone();
            let e = exit.clone();
            std::thread::spawn(move || {
                if !delay.is_zero() {
                    std::thread::sleep(delay);
                }
                e.set(Exit {
                    code,
                    killed: k.load(Ordering::SeqCst),
                    err: None,
                });
            });
        }
        let stdout: Box<dyn Read + Send> = Box::new(Delayed::new(a.stdout, Duration::ZERO));
        let stderr: Option<Box<dyn Read + Send>> = if a.omit_stderr {
            None
        } else {
            Some(Box::new(Delayed::new(a.stderr, a.stderr_delay)))
        };
        Ok(Started {
            pid: 4242,
            stdout: Some(stdout),
            stderr,
            killed,
            exit,
            pumps: Pumps::default(),
            inner: Inner::Scripted,
        })
    }

    /// Hands over its bytes (then EOF), optionally after one delay — enough
    /// to make pump-vs-exit ordering deterministic in a test.
    struct Delayed {
        inner: std::io::Cursor<Vec<u8>>,
        delay: Option<Duration>,
    }

    impl Delayed {
        fn new(bytes: Vec<u8>, delay: Duration) -> Self {
            Self {
                inner: std::io::Cursor::new(bytes),
                delay: (!delay.is_zero()).then_some(delay),
            }
        }
    }

    impl Read for Delayed {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            if let Some(d) = self.delay.take() {
                std::thread::sleep(d);
            }
            self.inner.read(buf)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bare_spec(argv: &[&str], log: &std::path::Path) -> Spec {
        Spec {
            argv: argv.iter().map(|s| s.to_string()).collect(),
            cwd: std::env::temp_dir().to_string_lossy().into_owned(),
            env_extra: vec![],
            log_path: log.to_string_lossy().into_owned(),
            request: None,
            startup: None,
            cleanup: vec![],
        }
    }

    #[test]
    fn empty_argv_rejected() {
        let err = match Handle::start(bare_spec(
            &[],
            std::path::Path::new("C:\\temp\\nope\\x.log"),
        )) {
            Err(e) => e,
            Ok(_) => panic!("empty argv must be rejected"),
        };
        assert_eq!(err, "proc: empty argv");
    }

    #[cfg(windows)]
    #[test]
    fn bare_echo_writes_log_and_exit_zero() {
        let log = std::env::temp_dir().join("pi-proc-echo.log");
        let (tx, rx) = std::sync::mpsc::channel::<Vec<u8>>();
        let subscription = crate::bg::output::subscribe_log(&log.to_string_lossy(), move |bytes| {
            let _ = tx.send(bytes.to_vec());
        });
        let h = Handle::start(bare_spec(&["cmd.exe", "/c", "echo PROC_OK"], &log)).expect("spawn");
        let e = h.wait();
        assert_eq!(e.code, 0, "{e:?}");
        assert!(!e.killed);
        assert!(h.drain_output(Duration::from_secs(2)));
        let body = std::fs::read_to_string(&log).unwrap();
        assert!(body.contains("PROC_OK"), "{body:?}");
        let event = rx
            .recv_timeout(Duration::from_secs(2))
            .expect("output event");
        assert!(String::from_utf8_lossy(&event).contains("PROC_OK"));
        drop(subscription);
        let _ = std::fs::remove_file(&log);
    }

    #[cfg(windows)]
    #[test]
    fn bare_exit_code_roundtrip() {
        let log = std::env::temp_dir().join("pi-proc-code.log");
        let h = Handle::start(bare_spec(&["cmd.exe", "/c", "exit 7"], &log)).expect("spawn");
        let e = h.wait();
        assert_eq!(e.code, 7, "{e:?}");
        let _ = std::fs::remove_file(&log);
    }

    /// A job's owned files (the Windows long-command payload script) die
    /// WITH the job: unlinked once its terminal exit is published, and
    /// immediately when the spawn never started at all.
    #[cfg(windows)]
    #[test]
    fn cleanup_files_go_with_the_job() {
        let dir = std::env::temp_dir().join("pi-proc-cleanup");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("dir");
        let log = dir.join("job.log");

        // A started job: the file must outlive the spawn (bash reads it)
        // and go once the exit cell is published.
        let payload = dir.join("payload.sh");
        std::fs::write(&payload, b"echo hi").expect("write payload");
        let mut spec = bare_spec(&["cmd.exe", "/c", "exit 0"], &log);
        spec.cleanup.push(payload.clone());
        let h = Handle::start(spec).expect("spawn");
        let e = h.wait();
        assert_eq!(e.code, 0, "{e:?}");
        // the unlink runs on its own thread off the same exit cell
        let deadline = Instant::now() + Duration::from_secs(2);
        while payload.exists() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(
            !payload.exists(),
            "the payload script must be gone with the job"
        );

        // A spawn that never started will never publish an exit: its files
        // are removed on the error path instead (empty argv here).
        let orphan = dir.join("orphan.sh");
        std::fs::write(&orphan, b"echo never").expect("write orphan");
        let mut bad = bare_spec(&[], &log);
        bad.cleanup.push(orphan.clone());
        assert!(Handle::start(bad).is_err(), "empty argv must be rejected");
        assert!(!orphan.exists(), "a failed start cleans up too");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(windows)]
    #[test]
    fn log_dir_created() {
        let log = std::env::temp_dir()
            .join("pi-proc-nested")
            .join("deep")
            .join("x.log");
        let h = Handle::start(bare_spec(&["cmd.exe", "/c", "echo nested"], &log)).expect("spawn");
        let _ = h.wait();
        assert!(log.is_file());
        let _ = std::fs::remove_file(&log);
    }

    /// Both ping-based tests count PING.EXE on the host — one serializing
    /// lock (parallel runs cross-talked: observed flake).
    #[cfg(windows)]
    static PING_MU: Mutex<()> = Mutex::new(());

    #[cfg(unix)]
    #[test]
    fn bare_echo_writes_log_and_exit_zero_unix() {
        let log = std::env::temp_dir().join("pi-proc-echo-unix.log");
        let (tx, rx) = std::sync::mpsc::channel::<Vec<u8>>();
        let subscription = crate::bg::output::subscribe_log(&log.to_string_lossy(), move |bytes| {
            let _ = tx.send(bytes.to_vec());
        });
        let h = Handle::start(bare_spec(&["/bin/sh", "-c", "echo PROC_OK"], &log)).expect("spawn");
        let e = h.wait();
        assert_eq!(e.code, 0, "{e:?}");
        assert!(!e.killed);
        assert!(h.drain_output(Duration::from_secs(2)));
        let body = std::fs::read_to_string(&log).unwrap();
        assert!(body.contains("PROC_OK"), "{body:?}");
        let event = rx
            .recv_timeout(Duration::from_secs(2))
            .expect("output event");
        assert!(String::from_utf8_lossy(&event).contains("PROC_OK"));
        drop(subscription);
        let _ = std::fs::remove_file(&log);
    }

    #[cfg(unix)]
    #[test]
    fn bare_exit_code_roundtrip_unix() {
        let log = std::env::temp_dir().join("pi-proc-code-unix.log");
        let h = Handle::start(bare_spec(&["/bin/sh", "-c", "exit 7"], &log)).expect("spawn");
        let e = h.wait();
        assert_eq!(e.code, 7, "{e:?}");
        let _ = std::fs::remove_file(&log);
    }

    /// Whole-tree kill on Unix: `sh` backgrounds a `sleep` grandchild; the
    /// kill must take the group (sh + sleep), and the group must be gone
    /// afterwards (`kill(-pgid, 0)` → ESRCH), promptly, with a blocked
    /// waiter returning — the bg_stop shape.
    #[cfg(unix)]
    #[test]
    fn kill_takes_whole_tree_unix() {
        let log = std::env::temp_dir().join("pi-proc-kill-unix.log");
        let h =
            Handle::start(bare_spec(&["/bin/sh", "-c", "sleep 30 & wait"], &log)).expect("spawn");
        let pid = h.pid();
        std::thread::sleep(Duration::from_millis(600));
        assert!(h.try_wait().is_none(), "still running");

        let t = std::time::Instant::now();
        std::thread::scope(|s| {
            s.spawn(|| {
                let e = h.wait();
                assert!(e.killed, "waiter: {e:?}");
            });
            std::thread::sleep(Duration::from_millis(300));
            h.kill();
        });
        let e = h.wait();
        assert!(e.killed, "{e:?}");
        assert!(t.elapsed() < Duration::from_secs(5), "kill+wait too slow");

        // no leftovers: the group (grandchild included) must disappear
        let mut gone = unsafe { libc::kill(-(pid as i32), 0) } != 0;
        for _ in 0..50 {
            if gone {
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
            gone = unsafe { libc::kill(-(pid as i32), 0) } != 0;
        }
        assert!(gone, "process group {pid} still alive after kill");
        let _ = std::fs::remove_file(&log);
    }

    #[cfg(windows)]
    #[test]
    fn kill_takes_whole_tree_while_a_waiter_blocks() {
        let _lock = PING_MU.lock().unwrap_or_else(|e| e.into_inner());
        let baseline = count_named("PING.EXE");
        let log = std::env::temp_dir().join("pi-proc-kill.log");
        let h = Handle::start(bare_spec(
            &["cmd.exe", "/c", "ping -n 30 127.0.0.1 > nul"],
            &log,
        ))
        .expect("spawn");
        std::thread::sleep(Duration::from_millis(1200));
        let mid = count_named("PING.EXE");
        assert!(
            mid > baseline,
            "grandchild ping never started (baseline {baseline}, now {mid}); tasklist: {}",
            tasklist_raw("PING.EXE")
        );
        assert!(h.try_wait().is_none(), "still running");

        // The bg pattern: a waiter blocked in wait() while bg_stop kills —
        // both sides must return promptly (blocking wait, no long lock).
        let t = std::time::Instant::now();
        std::thread::scope(|s| {
            s.spawn(|| {
                let e = h.wait();
                assert!(e.killed, "waiter: {e:?}");
            });
            std::thread::sleep(Duration::from_millis(300));
            h.kill();
        });
        let e = h.wait();
        assert!(e.killed, "{e:?}");
        assert!(t.elapsed() < Duration::from_secs(5), "kill+wait too slow");

        // no leftovers: the job took cmd AND ping
        let mut after = count_named("PING.EXE");
        for _ in 0..10 {
            if after <= baseline {
                break;
            }
            std::thread::sleep(Duration::from_millis(300));
            after = count_named("PING.EXE");
        }
        assert!(
            after <= baseline,
            "orphaned ping survives (baseline {baseline}, after {after}); tasklist: {}",
            tasklist_raw("PING.EXE")
        );
        let _ = std::fs::remove_file(&log);
    }

    #[cfg(windows)]
    fn tasklist_raw(name: &str) -> String {
        let out = Command::new("tasklist")
            .args(["/FI", &format!("IMAGENAME eq {name}")])
            .output()
            .expect("tasklist");
        String::from_utf8_lossy(&out.stdout).into_owned()
    }

    #[cfg(windows)]
    fn count_named(name: &str) -> usize {
        tasklist_raw(name)
            .to_lowercase()
            .matches(&name.to_lowercase())
            .count()
    }

    // ---- startup handshake + bounded retry -----------------------------

    /// The token → marker bytes the payload's `printf` emits.
    fn marker(tok: &str) -> Vec<u8> {
        let mut m = vec![0x1e];
        m.extend_from_slice(b"PIG_BASH_READY:");
        m.extend_from_slice(tok.as_bytes());
        m.extend_from_slice(&[0x1e, b'\n']);
        m
    }

    /// A confined spec carrying a probed handshake (what
    /// `src/ext/bash.rs::build_spec` produces for a Windows bash job).
    fn probe_spec(log: &std::path::Path, marker: Vec<u8>) -> Spec {
        Spec {
            argv: vec!["bash".into(), "-c".into(), "echo hi".into()],
            cwd: std::env::temp_dir().to_string_lossy().into_owned(),
            env_extra: vec![],
            log_path: log.to_string_lossy().into_owned(),
            request: Some(ContainerRequest::new("bash -c \"echo hi\"".to_string())),
            startup: Some(StartupProbe::new(marker, 3)),
            cleanup: vec![],
        }
    }

    /// A fresh log dir per test (the log + its archives live inside it).
    fn log_dir(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(name);
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("log dir");
        dir
    }

    #[test]
    fn signed_dll_init_failed_status() {
        // 0xC0000142 (STATUS_DLL_INIT_FAILED) as the signed i32 an exit code
        // is carried in.
        assert_eq!(DLL_INIT_FAILED, -1_073_741_502);
        assert_eq!(DLL_INIT_FAILED as u32, 0xC000_0142);
        assert_eq!(format!("{:#x}", DLL_INIT_FAILED as u32), "0xc0000142");
    }

    #[test]
    fn retry_predicate_matches_only_a_pre_marker_dll_init_failed() {
        let dll = Exit::code(DLL_INIT_FAILED);
        assert!(retryable(&dll, false, 1, 3), "the one retryable shape");
        assert!(retryable(&dll, false, 2, 3), "the last allowed attempt");
        // post-marker: the payload ran, never again
        assert!(!retryable(&dll, true, 1, 3), "ready is terminal");
        // budget
        assert!(!retryable(&dll, false, 3, 3), "budget exhausted");
        // every other terminal state
        assert!(!retryable(&Exit::code(0), false, 1, 3));
        assert!(!retryable(&Exit::code(1), false, 1, 3));
        assert!(!retryable(&Exit::code(-1), false, 1, 3));
        assert!(
            !retryable(&Exit::killed(DLL_INIT_FAILED), false, 1, 3),
            "explicit kill"
        );
        assert!(
            !retryable(&Exit::errored("spawn broke"), false, 1, 3),
            "Err results"
        );
    }

    /// Feed `input` one byte at a time (every possible chunk boundary) and
    /// return what reaches the log.
    fn scrub_bytewise(marker: &[u8], input: &[u8]) -> (Vec<u8>, bool) {
        let ready = Arc::new(AtomicBool::new(false));
        let mut s = Scrubber::new(marker.to_vec(), ready.clone());
        let mut out = Vec::new();
        for b in input {
            s.feed(std::slice::from_ref(b), &mut out);
        }
        s.finish(&mut out);
        (out, ready.load(Ordering::SeqCst))
    }

    #[test]
    fn marker_scrubber_survives_a_split_at_every_byte() {
        let m = marker("bg-42-deadbeef");
        let input = b"head\x1ePIG_BASH_READY:bg-42-deadbeef\x1e\nbody line\ntail";
        let (out, ready) = scrub_bytewise(&m, input);
        assert!(ready, "the marker must publish readiness");
        assert_eq!(
            out, b"headbody line\ntail",
            "only the marker is removed: {:?}",
            out
        );
    }

    #[test]
    fn marker_scrubber_removes_only_the_first_marker_and_keeps_the_rest() {
        let m = marker("tok");
        let mut input = Vec::new();
        input.extend_from_slice(b"before ");
        input.extend(&m);
        input.extend_from_slice(b" between ");
        input.extend(&m);
        input.extend_from_slice(b" after");
        let (out, ready) = scrub_bytewise(&m, &input);
        assert!(ready);
        assert_eq!(
            out,
            b"before  between \x1ePIG_BASH_READY:tok\x1e\n after".to_vec(),
            "bytes around the marker survive; only the FIRST marker goes"
        );
    }

    #[test]
    fn marker_scrubber_keeps_a_partial_marker_at_a_chunk_boundary() {
        let m = marker("tok");
        // a chunk ends exactly inside the marker: the retained prefix must
        // not be written out early, and the unrelated bytes around it must
        // not be truncated
        let cut = m.len() - 3;
        let input = [b"noise ".as_slice(), &m[..cut]].concat();
        let ready = Arc::new(AtomicBool::new(false));
        let mut s = Scrubber::new(m.clone(), ready.clone());
        let mut out = Vec::new();
        s.feed(&input, &mut out);
        assert_eq!(
            out, b"noise ",
            "only the non-marker bytes stream: {:?}",
            out
        );
        assert!(
            !ready.load(Ordering::SeqCst),
            "incomplete marker is not readiness"
        );
        // the rest arrives: now the marker completes and is removed
        s.feed(&m[cut..], &mut out);
        assert!(ready.load(Ordering::SeqCst));
        assert_eq!(
            out, b"noise ",
            "the completed marker never reaches the log: {:?}",
            out
        );
        // and an UNFINISHED marker at EOF is real output
        s.feed(b"tail", &mut out);
        s.finish(&mut out);
        assert_eq!(out, b"noise tail");
        assert!(ready.load(Ordering::SeqCst), "readiness is not revoked");
    }

    #[test]
    fn marker_scrubber_passes_marker_like_bytes_through_after_readiness() {
        let m = marker("tok");
        let mut input = m.clone();
        input.extend_from_slice(b"echo \x1ePIG_BASH_READY:tok\x1e\n");
        let (out, ready) = scrub_bytewise(&m, &input);
        assert!(ready);
        assert_eq!(
            out,
            b"echo \x1ePIG_BASH_READY:tok\x1e\n".to_vec(),
            "post-readiness bytes pass through unchanged"
        );
    }

    /// The whole budget spent on the pre-marker `0xC0000142`: three fresh
    /// attempts, then the spawn FAILS with the message that names the
    /// minimum Git Bash (the failure is reported where it happens, not as a
    /// bare status handed to a caller).
    #[test]
    fn pre_marker_dll_failure_spends_the_budget_and_names_the_minimum() {
        let _g = testbench::install(vec![
            testbench::Attempt::failed(),
            testbench::Attempt::failed(),
            testbench::Attempt::failed(),
        ]);
        let dir = log_dir("pi-proc-retry-budget");
        let log = dir.join("job.log");
        // `match`, not `expect_err`: `Handle` carries no `Debug` (and needs
        // none to prove the refusal).
        let err = match Handle::start(probe_spec(&log, marker("bg-1"))) {
            Ok(_) => panic!("a spent budget must fail the spawn"),
            Err(e) => e,
        };
        assert!(err.contains("0xC0000142"), "{err}");
        assert!(
            err.contains(crate::runner::shell::MIN_GIT_BASH_VERSION),
            "the minimum Git Bash is named in the failure: {err}"
        );
        assert!(err.contains("NOT executed"), "fail-closed wording: {err}");
        assert_eq!(testbench::remaining(), 0, "three attempts, exactly");
        // the two failed attempts' evidence is archived, not discarded
        assert!(
            dir.join("job.log.startup-failure-1.log").is_file(),
            "attempt 1 archived"
        );
        assert!(
            dir.join("job.log.startup-failure-2.log").is_file(),
            "attempt 2 archived"
        );
        // the last attempt's own (empty) log stays put
        let body = std::fs::read_to_string(&log).unwrap_or_default();
        assert!(
            body.is_empty(),
            "the last attempt's log must be its own: {body:?}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn post_marker_dll_failure_is_returned_and_never_retried() {
        let _g = testbench::install(vec![
            testbench::Attempt {
                stderr: marker("bg-2"),
                exit: Some((DLL_INIT_FAILED, Duration::from_millis(250))),
                ..Default::default()
            },
            testbench::Attempt::failed(), // only reachable if we retried
        ]);
        let dir = log_dir("pi-proc-retry-post");
        let log = dir.join("job.log");
        let h = Handle::start(probe_spec(&log, marker("bg-2"))).expect("start");
        let e = h.wait();
        assert_eq!(e.code, DLL_INIT_FAILED, "{e:?}");
        assert_eq!(
            testbench::remaining(),
            1,
            "the payload ran: never a second attempt"
        );
        assert!(
            !dir.join("job.log.startup-failure-1.log").is_file(),
            "nothing archived"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn terminal_exit_drains_queued_marker_bytes_before_classifying() {
        // The exit wins the race; the marker reaches the stderr pump 200 ms
        // LATER. A classifier that read readiness without draining would see
        // ready=false and re-run a payload that already ran.
        let mut err = b"early ".to_vec();
        err.extend(&marker("bg-3"));
        err.extend_from_slice(b"late\n");
        let _g = testbench::install(vec![
            testbench::Attempt {
                stderr: err,
                stderr_delay: Duration::from_millis(200),
                exit: Some((DLL_INIT_FAILED, Duration::ZERO)),
                ..Default::default()
            },
            testbench::Attempt::failed(),
        ]);
        let dir = log_dir("pi-proc-retry-drain");
        let log = dir.join("job.log");
        let h = Handle::start(probe_spec(&log, marker("bg-3"))).expect("start");
        let e = h.wait();
        assert_eq!(e.code, DLL_INIT_FAILED, "{e:?}");
        assert_eq!(
            testbench::remaining(),
            1,
            "drained readiness wins: no re-run"
        );
        // the queued bytes were drained into the log, marker stripped
        let body = std::fs::read_to_string(&log).unwrap_or_default();
        assert!(body.contains("early late"), "drained output: {body:?}");
        assert!(
            !body.contains("PIG_BASH_READY"),
            "marker scrubbed: {body:?}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn startup_timeout_kills_and_reports_without_retrying() {
        let _g = testbench::install(vec![
            testbench::Attempt::running(),
            testbench::Attempt::failed(), // a timeout must never reach it
        ]);
        let dir = log_dir("pi-proc-retry-timeout");
        let log = dir.join("job.log");
        let started = Instant::now();
        let err = match Handle::start(probe_spec(&log, marker("bg-4"))) {
            Ok(_) => panic!("no handshake within the budget must be a startup error"),
            Err(e) => e,
        };
        assert!(err.contains("startup handshake timed out"), "{err}");
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "bounded: {:?}",
            started.elapsed()
        );
        assert_eq!(testbench::kills(), 1, "the unhandshaken process is killed");
        assert_eq!(
            testbench::remaining(),
            1,
            "a startup timeout is never retried"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn readiness_hands_over_a_still_running_attempt_without_waiting_for_exit() {
        let _g = testbench::install(vec![testbench::Attempt {
            stderr: marker("bg-ready-running"),
            exit: None, // healthy long-running payload: no Exit event
            ..Default::default()
        }]);
        let dir = log_dir("pi-proc-ready-running");
        let log = dir.join("job.log");
        let started = Instant::now();
        let h = Handle::start(probe_spec(&log, marker("bg-ready-running")))
            .expect("readiness, not process exit, accepts the attempt");
        assert!(
            started.elapsed() < STARTUP_TIMEOUT,
            "the marker must wake the startup channel before the deadline"
        );
        assert!(h.try_wait().is_none(), "the payload is still running");
        assert_eq!(testbench::kills(), 0, "a ready job is not timed out");
        h.kill();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn an_unobservable_stderr_disarms_the_probe() {
        // No stderr pipe → no handshake is possible; waiting for a marker
        // that cannot arrive would kill a healthy job at the timeout.
        let _g = testbench::install(vec![testbench::Attempt {
            omit_stderr: true,
            ..Default::default()
        }]);
        let dir = log_dir("pi-proc-retry-nostderr");
        let log = dir.join("job.log");
        let started = Instant::now();
        let h = Handle::start(probe_spec(&log, marker("bg-5"))).expect("start");
        assert!(
            started.elapsed() < Duration::from_millis(500),
            "no wait without a probe"
        );
        assert_eq!(testbench::kills(), 0, "never killed for a missing marker");
        h.kill();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn an_unprobed_spec_never_waits() {
        // Everything outside a Windows bash job: one attempt, no handshake
        // wait, byte-for-byte the old behavior.
        let _g = testbench::install(vec![testbench::Attempt::running()]);
        let dir = log_dir("pi-proc-retry-unprobed");
        let log = dir.join("job.log");
        let mut spec = probe_spec(&log, marker("bg-6"));
        spec.startup = None;
        let started = Instant::now();
        let h = Handle::start(spec).expect("start");
        assert!(
            started.elapsed() < Duration::from_millis(500),
            "unprobed returns at once"
        );
        assert_eq!(testbench::kills(), 0);
        h.kill();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn two_pre_start_failures_then_success_recover() {
        let ok = testbench::Attempt {
            stdout: b"RECOVERED\n".to_vec(),
            exit: Some((0, Duration::ZERO)),
            ..Default::default()
        };
        let _g = testbench::install(vec![
            testbench::Attempt::failed(),
            testbench::Attempt::failed(),
            ok,
        ]);
        let dir = log_dir("pi-proc-retry-recover");
        let log = dir.join("job.log");
        let h = Handle::start(probe_spec(&log, marker("bg-7"))).expect("start");
        let e = h.wait();
        assert_eq!(e.code, 0, "recovered: {e:?}");
        assert_eq!(testbench::remaining(), 0, "two failures, then the success");
        assert!(
            dir.join("job.log.startup-failure-1.log").is_file(),
            "attempt 1 archived"
        );
        assert!(
            dir.join("job.log.startup-failure-2.log").is_file(),
            "attempt 2 archived"
        );
        // the accepted attempt's log holds ONLY its own output
        let body = std::fs::read_to_string(&log).unwrap_or_default();
        assert_eq!(
            body, "RECOVERED\n",
            "no failed-attempt bytes leak forward: {body:?}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The bash path a probed Windows job would take, or `None` when this
    /// machine cannot run the handshake at all (no shell, or a shell that
    /// is not a `bash.exe`) — a test then skips instead of failing, because
    /// the probe only exists for confined Windows `bash.exe` spawns.
    #[cfg(windows)]
    fn bash_or_skip() -> Option<String> {
        let shell = crate::runner::shell::resolve().ok()?;
        crate::runner::shell::is_bash_exe(&shell).then_some(shell)
    }

    /// End-to-end on a Windows host that has a `bash.exe`: the payload's own
    /// `printf` must produce exactly our marker bytes, the pump must scrub
    /// them, and the job must be returned handshaken. Skipped (not failed)
    /// without a `bash.exe` or without a working mxc backend — the probe only
    /// exists for confined Windows bash spawns.
    #[cfg(windows)]
    #[test]
    fn bash_handshake_end_to_end() {
        // No scripted attempt may be in flight while this spawns for real.
        let _lock = testbench::serialize();
        let Some(shell) = bash_or_skip() else {
            eprintln!("SKIP: no bash.exe available on this host");
            return;
        };
        let dir = log_dir("pi-proc-retry-e2e");
        let cwd = dir.to_string_lossy().into_owned();
        let log = dir.join("job.log");
        let tok = format!("e2e-{}", std::process::id());
        let payload =
            format!("printf '\\036PIG_BASH_READY:{tok}\\036\\n' >&2 || exit 96; echo E2E_OK");
        let argv = vec![shell, "-c".into(), payload];
        let roots = vec![cwd.clone()];
        let req = request::build_request(&argv, &cwd, &[], &roots);
        let probe = StartupProbe::new(marker(&tok), 3);
        let spec = Spec {
            argv,
            cwd,
            env_extra: vec![],
            log_path: log.to_string_lossy().into_owned(),
            request: Some(req),
            startup: Some(probe.clone()),
            cleanup: vec![],
        };
        let started = Instant::now();
        let h = match Handle::start(spec) {
            Ok(h) => h,
            Err(e) => {
                eprintln!("SKIP: confined spawn unavailable: {e}");
                let _ = std::fs::remove_dir_all(&dir);
                return;
            }
        };
        assert!(probe.is_ready(), "the real printf must satisfy the probe");
        let e = h.wait();
        assert_eq!(e.code, 0, "{e:?}");
        assert!(
            started.elapsed() < STARTUP_TIMEOUT + DRAIN_TIMEOUT,
            "handshake must arrive inside the budget: {:?}",
            started.elapsed()
        );
        let body = std::fs::read_to_string(&log).unwrap_or_default();
        assert!(body.contains("E2E_OK"), "{body:?}");
        assert!(
            !body.contains("PIG_BASH_READY"),
            "the marker never reaches the log: {body:?}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Doc integration case 2: output and a NONZERO status after the
    /// handshake — returned as-is, never retried, marker scrubbed, in both
    /// confined modes (read-only and workspace-write).
    #[cfg(windows)]
    #[test]
    fn bash_handshake_keeps_a_nonzero_status_and_never_retries() {
        let _lock = testbench::serialize();
        let Some(shell) = bash_or_skip() else {
            eprintln!("SKIP: no bash.exe available on this host");
            return;
        };
        for mode in [
            crate::policy::Mode::Readonly,
            crate::policy::Mode::WorkspaceWrite,
        ] {
            let dir = log_dir(&format!("pi-proc-once-{}", mode.as_str()));
            let cwd = dir.to_string_lossy().into_owned();
            let log = dir.join("job.log");
            let tok = format!("once-{}-{}", mode.as_str(), std::process::id());
            let payload = format!(
                "printf '\\036PIG_BASH_READY:{tok}\\036\\n' >&2 || exit 96; echo ONCE_OK; exit 7"
            );
            let argv = vec![shell.clone(), "-c".into(), payload];
            let roots = crate::policy::writable_roots(mode, &cwd, &[]);
            let req = request::build_request(&argv, &cwd, &[], &roots);
            let probe = StartupProbe::new(marker(&tok), 3);
            let spec = Spec {
                argv,
                cwd,
                env_extra: vec![],
                log_path: log.to_string_lossy().into_owned(),
                request: Some(req),
                startup: Some(probe.clone()),
                cleanup: vec![],
            };
            let h = match Handle::start(spec) {
                Ok(h) => h,
                Err(e) => {
                    eprintln!("SKIP: confined spawn unavailable ({mode:?}): {e}");
                    let _ = std::fs::remove_dir_all(&dir);
                    return;
                }
            };
            let e = h.wait();
            assert_eq!(e.code, 7, "{mode:?}: status after the handshake: {e:?}");
            assert!(probe.is_ready(), "{mode:?}: handshaken");
            let body = std::fs::read_to_string(&log).unwrap_or_default();
            assert_eq!(
                body.matches("ONCE_OK").count(),
                1,
                "{mode:?}: the payload ran exactly once: {body:?}"
            );
            assert!(
                !body.contains("PIG_BASH_READY"),
                "{mode:?}: marker scrubbed: {body:?}"
            );
            // An archive exists only when an attempt died BEFORE the marker
            // — the documented, safe retry (the transient MSYS
            // `0xC0000142` a Git Bash spawn can hit). What
            // must never happen is a retry AFTER the payload ran, so the
            // archived attempt must not carry the payload's output.
            let archive = dir.join("job.log.startup-failure-1.log");
            if archive.is_file() {
                let archived = std::fs::read_to_string(&archive).unwrap_or_default();
                assert!(
                    !archived.contains("ONCE_OK"),
                    "{mode:?}: the payload ran in an attempt that was then retried: {archived:?}"
                );
            }
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    /// Doc integration case 6: a large immediate payload on BOTH streams —
    /// no pipe deadlock, no lost bytes, marker still scrubbed.
    #[cfg(windows)]
    #[test]
    fn bash_handshake_survives_a_large_payload() {
        let _lock = testbench::serialize();
        let Some(shell) = bash_or_skip() else {
            eprintln!("SKIP: no bash.exe available on this host");
            return;
        };
        let dir = log_dir("pi-proc-large");
        let cwd = dir.to_string_lossy().into_owned();
        let log = dir.join("job.log");
        let tok = format!("large-{}", std::process::id());
        // pure bash builtins: 256 KiB of 'q' on EACH stream
        const REPS: u32 = 256;
        const CHARS: usize = 1024;
        let payload = format!(
            "printf '\\036PIG_BASH_READY:{tok}\\036\\n' >&2 || exit 96; \
             s=$(printf 'q%.0s' {{1..{CHARS}}}); \
             for ((i=0;i<{REPS};i++)); do printf '%s' \"$s\"; done; \
             for ((i=0;i<{REPS};i++)); do printf '%s' \"$s\" >&2; done"
        );
        let argv = vec![shell, "-c".into(), payload];
        let roots = crate::policy::writable_roots(crate::policy::Mode::WorkspaceWrite, &cwd, &[]);
        let req = request::build_request(&argv, &cwd, &[], &roots);
        let probe = StartupProbe::new(marker(&tok), 3);
        let spec = Spec {
            argv,
            cwd,
            env_extra: vec![],
            log_path: log.to_string_lossy().into_owned(),
            request: Some(req),
            startup: Some(probe.clone()),
            cleanup: vec![],
        };
        let started = Instant::now();
        let h = match Handle::start(spec) {
            Ok(h) => h,
            Err(e) => {
                eprintln!("SKIP: confined spawn unavailable: {e}");
                let _ = std::fs::remove_dir_all(&dir);
                return;
            }
        };
        let e = h.wait();
        assert_eq!(e.code, 0, "{e:?}");
        assert!(probe.is_ready(), "handshaken");
        let body = std::fs::read(&log).unwrap();
        let want = REPS as usize * CHARS;
        assert_eq!(
            body.iter().filter(|&&b| b == b'q').count(),
            want * 2,
            "every byte of both streams reaches the log"
        );
        let m = marker(&tok);
        assert!(
            !body.windows(m.len()).any(|w| w == m),
            "the marker never reaches the log"
        );
        assert!(
            started.elapsed() < Duration::from_secs(30),
            "no pipe deadlock: {:?}",
            started.elapsed()
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
