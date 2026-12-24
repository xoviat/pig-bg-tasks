//! The busy-status seam: who to tell when this session's task-busy state
//! flips. [`crate::bg::registry`] fires it from the same two places it
//! fires the link's `broadcast_busy()` — a task starts, a task stops — and
//! always with no lock held (the read below takes the registry's; the
//! lock order registry → job state must keep holding).
//!
//! Two sinks exist: the link's `op:"watch-tasks"` (deprecated — see
//! [`crate::link::server`]) and the extension's event-bus endpoints
//! (`src/ext/events.rs`). This module is the SDK-free middle half: it owns
//! the **flip** rule — one notification mutex serializes the live registry
//! read, the last-value compare-and-advance and the listener handoff, so
//! two flips can never apply stale values out of order — and hands the
//! value to whichever listener the extension installed.
//! `pig-bg-tasks-core` must stay pig-sdk-free (it is compiled from source
//! inside WSL), so the event bus itself lives in the extension crate.
//!
//! A listener is called **inline on the task's start/exit path**, so it
//! must return promptly: the extension's only listener publishes to its
//! own emitter thread (a condvar hand-off — never a host RPC, never a
//! foreign listener) and returns. It runs with the notification mutex
//! held, so it must never call back into this module (that would be a
//! self-deadlock); every other reader just waits out one prompt call.

use std::sync::{Arc, Mutex};

use crate::bg::registry::Registry;

/// What a listener is told: the busy state that just became current (the
/// value that flipped). Called inline from the registry's start/exit path
/// — **it must not block** (see the module note); a listener may ignore the
/// value and read the live registry instead — the flip is the trigger, the
/// payload is the listener's call.
pub type BusyListener = Arc<dyn Fn(bool) + Send + Sync>;

fn g<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// The one flip state, behind the one lock: the listener and the last value
/// it was told. Holding this across the registry read *and* the handoff is
/// what makes the flip atomic — a start notification and an exit
/// notification can never interleave into "applied the older value last".
struct NotifyState {
    listener: Option<BusyListener>,
    last: Option<bool>,
}

static NOTIFY: Mutex<NotifyState> = Mutex::new(NotifyState {
    listener: None,
    last: None,
});

/// Install (`Some`) or clear (`None`) the listener. Clearing also resets the
/// remembered state, so the next listener starts from the truth instead of
/// inheriting a value it was never shown.
pub fn set_listener(listener: Option<BusyListener>) {
    let mut s = g(&NOTIFY);
    s.listener = listener;
    s.last = None;
}

/// The registry's flip sites call this. Without a listener it costs one
/// mutex read — no registry lock, no state to remember.
pub fn notify() {
    notify_read(is_busy);
}

/// [`notify`] with the busy state already read — the seam a test drives
/// without touching the process-wide registry.
pub fn notify_with(busy: bool) {
    notify_read(|| busy);
}

/// The flip in ONE critical section: read the live state, compare against
/// the last value (advancing it), and hand off to the listener — all under
/// the notification mutex, in that order. A concurrent caller cannot start
/// its read until the previous flip's handoff has finished, so the value
/// applied is always the newest read, never a stale one racing ahead of a
/// later transition.
///
/// `read` runs with the mutex held; it must be prompt (the production
/// reader is one registry snapshot). Without a listener the read is never
/// taken — a listenerless call costs the one mutex read above.
fn notify_read(read: impl FnOnce() -> bool) {
    let mut state = g(&NOTIFY);
    let Some(listener) = state.listener.clone() else {
        return; // no listener ⇒ no read, no state
    };
    let busy = read();
    if !flipped(&mut state.last, busy) {
        return; // no flip, no call
    }
    // The listener runs with the notification mutex held and must not be
    // able to take the registry's start/exit path down with it: a panic is
    // contained here and traced, never unwound into the caller (and never
    // out of this frame, so the mutex is not poisoned either).
    let panicked =
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| listener(busy))).is_err();
    if panicked {
        crate::bg::dbg::trace(serde_json::json!({
            "phase": "status_listener_panicked", "busy": busy
        }));
    }
}

/// The flip rule in one place: `true` when `busy` differs from the last
/// value seen (which then advances). A pure function over the CALLER's
/// `last` so the rule can be tested without the process-global state.
fn flipped(last: &mut Option<bool>, busy: bool) -> bool {
    if *last == Some(busy) {
        return false; // no flip, no call
    }
    *last = Some(busy);
    true
}

/// `busy` = at least one task in the registry runs (background AND
/// foreground calls register there) — the same read the link's `tasks_busy`
/// closure performs.
pub fn is_busy() -> bool {
    let (running, _, _) = Registry::shared().snapshot();
    !running.is_empty()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::mpsc;

    /// The listener is process-global while these run: serialize against
    /// each other.
    static TEST_MU: Mutex<()> = Mutex::new(());

    // …and record per THREAD: another test starting a job on ITS thread
    // can reach this listener (it reads the process-wide registry), and
    // only this thread's calls are under test here.
    thread_local! {
        static SEEN: RefCell<Vec<bool>> = const { RefCell::new(Vec::new()) };
    }

    /// Clears the listener (and the remembered state) on the way out, so a
    /// failed assertion cannot leave a listener behind for the next test.
    struct Guard;
    impl Drop for Guard {
        fn drop(&mut self) {
            set_listener(None);
            SEEN.with(|s| s.borrow_mut().clear());
        }
    }

    fn recorder() -> BusyListener {
        Arc::new(|busy| SEEN.with(|s| s.borrow_mut().push(busy)))
    }

    fn seen() -> Vec<bool> {
        SEEN.with(|s| s.borrow().clone())
    }

    #[test]
    fn the_flip_rule_arms_once_per_change() {
        // Driven over a LOCAL `last`: deterministic, no process-global
        // state and no other test's job in the way.
        let mut last = None;
        assert!(
            flipped(&mut last, true),
            "the first value always earns a call"
        );
        assert!(!flipped(&mut last, true), "same state: quiet, not dead");
        assert!(flipped(&mut last, false), "the way back earns one too");
        assert!(!flipped(&mut last, false));
        assert_eq!(last, Some(false), "the newest value is remembered");
    }

    /// The wiring: a listener installed on the seam hears the next value
    /// on the installing thread. Every assertion uses `true` because the
    /// listener is process-global — another core test starting a job on
    /// ITS thread reaches it too (it reads the process-wide registry, which
    /// is empty in this suite, so such a call only ever brings `false`) —
    /// and installing resets the remembered state, so a fresh listener is
    /// never at the mercy of what anyone else did before.
    #[test]
    fn an_installed_listener_hears_the_next_flip() {
        let _t = g(&TEST_MU);
        let _guard = Guard;
        set_listener(Some(recorder()));
        notify_with(true);
        assert_eq!(seen(), vec![true], "one call, on this thread");
        // reinstalling forgets the remembered state: the fresh listener is
        // told the current value instead of inheriting a `last` it never
        // saw
        set_listener(Some(recorder()));
        notify_with(true);
        assert_eq!(seen(), vec![true, true], "a reinstall starts the rule over");
    }

    #[test]
    fn no_listener_returns_before_reading_the_registry() {
        let _t = g(&TEST_MU);
        let _guard = Guard;
        set_listener(None);
        let reads = AtomicUsize::new(0);
        notify_read(|| {
            reads.fetch_add(1, Ordering::SeqCst);
            true
        });
        assert_eq!(reads.load(Ordering::SeqCst), 0, "no listener ⇒ no read");
        assert!(g(&NOTIFY).last.is_none(), "no listener ⇒ no state");
        notify_with(true); // still no listener: nothing is read, nothing is kept
        assert!(
            g(&NOTIFY).last.is_none(),
            "a listenerless call remembers nothing"
        );
        assert!(seen().is_empty(), "a cleared listener hears nothing");
    }

    #[test]
    fn a_panicking_listener_is_contained() {
        let _t = g(&TEST_MU);
        let _guard = Guard;
        set_listener(Some(Arc::new(|_| panic!("listener boom"))));
        notify_with(true); // must return, not unwind into the registry
        notify_with(false); // …and the flip rule still advances
        assert!(
            !NOTIFY.is_poisoned(),
            "the containment must not poison the flip state"
        );
    }

    /// THE regression this lock exists for: a second notification must not
    /// start its live read while the first is still mid-read-and-handoff,
    /// so two flips can never apply their values out of order (which used
    /// to let a stale start/exit read overwrite a newer one and suppress
    /// the next real transition). Deterministic: the first read blocks on
    /// a channel the test controls, and the second caller is asserted to
    /// make no progress until the first is released.
    #[test]
    fn a_flip_read_is_serialized_with_its_handoff() {
        let _t = g(&TEST_MU);
        let _guard = Guard;
        // A SHARED recorder: the listener runs on the two spawned threads,
        // and the listener is process-global, so other tests' flips may
        // land in it too — the assertions below are on ORDER, not on the
        // exact contents.
        let seq = Arc::new(Mutex::new(Vec::<bool>::new()));
        set_listener(Some({
            let seq = seq.clone();
            Arc::new(move |busy: bool| seq.lock().unwrap_or_else(|e| e.into_inner()).push(busy))
        }));

        let (entered_tx, entered_rx) = mpsc::channel::<()>();
        let (release_tx, release_rx) = mpsc::channel::<()>();

        // First flip: its read reports "busy" but parks until the test lets
        // it finish — parked INSIDE the critical section.
        let t1 = std::thread::spawn(move || {
            notify_read(move || {
                entered_tx.send(()).expect("signal the read");
                release_rx.recv().expect("released");
                true
            });
        });
        entered_rx
            .recv_timeout(std::time::Duration::from_secs(2))
            .expect("first read entered");

        // Second flip: reports "not busy" (the state changed while the
        // first read was parked). It must wait for the whole first flip.
        let second_read_started = Arc::new(AtomicBool::new(false));
        let t2 = {
            let started = second_read_started.clone();
            std::thread::spawn(move || {
                notify_read(|| {
                    started.store(true, Ordering::SeqCst);
                    false
                });
            })
        };
        std::thread::sleep(std::time::Duration::from_millis(150));
        assert!(
            !second_read_started.load(Ordering::SeqCst),
            "a concurrent flip must not overtake the one in flight"
        );

        release_tx.send(()).expect("release the first read");
        t1.join().expect("first flip");
        t2.join().expect("second flip");

        // Order is the order the reads were allowed to finish: the busy
        // flip is applied before the not-busy one, and the remembered value
        // is the LAST one applied — never a stale value racing ahead of a
        // later transition. (A third test's flip may interleave — it only
        // ever writes `false` here, so it cannot break either invariant.)
        let applied = seq.lock().unwrap_or_else(|e| e.into_inner()).clone();
        let busy_at = applied
            .iter()
            .position(|&b| b)
            .expect("the busy flip landed");
        let idle_at = applied
            .iter()
            .rposition(|&b| !b)
            .expect("the idle flip landed");
        assert!(busy_at < idle_at, "flips apply in read order: {applied:?}");
        assert_eq!(
            applied.last(),
            Some(&false),
            "the newest value wins: {applied:?}"
        );
        assert_eq!(
            g(&NOTIFY).last,
            Some(false),
            "the remembered state is the last read"
        );
    }

    /// The same serialization keeps a listenerless caller out of the
    /// registry: while a flip is in flight, `set_listener(None)` waits for
    /// it instead of tearing the state out from under the handoff.
    #[test]
    fn clearing_the_listener_waits_out_an_in_flight_flip() {
        let _t = g(&TEST_MU);
        let _guard = Guard;
        set_listener(Some(recorder()));
        let (entered_tx, entered_rx) = mpsc::channel::<()>();
        let (release_tx, release_rx) = mpsc::channel::<()>();
        let t = std::thread::spawn(move || {
            notify_read(move || {
                entered_tx.send(()).expect("signal");
                release_rx.recv().expect("released");
                true
            });
        });
        entered_rx
            .recv_timeout(std::time::Duration::from_secs(2))
            .expect("read entered");
        let cleared = Arc::new(AtomicBool::new(false));
        let clearer = {
            let cleared = cleared.clone();
            std::thread::spawn(move || {
                set_listener(None);
                cleared.store(true, Ordering::SeqCst);
            })
        };
        std::thread::sleep(std::time::Duration::from_millis(100));
        assert!(
            !cleared.load(Ordering::SeqCst),
            "the flip is still in flight"
        );
        release_tx.send(()).expect("release");
        t.join().expect("flip");
        clearer.join().expect("clear");
        assert!(
            cleared.load(Ordering::SeqCst),
            "and the clear lands afterwards"
        );
    }
}
