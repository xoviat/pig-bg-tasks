//! The busy-status seam: who to tell when this session's task-busy state
//! flips. [`crate::bg::registry`] fires it from the same two places it
//! fires the link's `broadcast_busy()` — a task starts, a task stops — and
//! always with no lock held (the read below takes the registry's; the
//! lock order registry → job state must keep holding).
//!
//! Two sinks exist: the link's `op:"watch-tasks"` (deprecated — see
//! [`crate::link::server`]) and the extension's event-bus endpoints
//! (`src/ext/events.rs`). This module is the SDK-free middle half: it owns
//! the **flip** rule — the state is read outside every lock, a listenerless
//! call costs one mutex read (installing one starts the rule over), and
//! only a change earns a call — and hands the value to whichever listener
//! the extension installed. `pig-bg-tasks-core` must stay pig-sdk-free (it
//! is compiled from source inside WSL), so the event bus itself lives in
//! the extension crate.
//!
//! A listener is called **inline on the task's start/exit path**, so it
//! must return promptly: the extension's only listener publishes to its
//! own emitter thread (a condvar hand-off — never a host RPC, never a
//! foreign listener) and returns.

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

static LISTENER: Mutex<Option<BusyListener>> = Mutex::new(None);
static LAST: Mutex<Option<bool>> = Mutex::new(None);

/// Install (`Some`) or clear (`None`) the listener. Clearing also resets the
/// remembered state, so the next listener starts from the truth instead of
/// inheriting a value it was never shown.
pub fn set_listener(listener: Option<BusyListener>) {
    *g(&LISTENER) = listener;
    *g(&LAST) = None;
}

/// The registry's flip sites call this. Without a listener it costs one
/// mutex read — no registry lock, no state to remember.
pub fn notify() {
    if g(&LISTENER).is_none() {
        return;
    }
    notify_with(is_busy());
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

/// [`notify`] with the busy state already read — the seam a test drives
/// without touching the process-wide registry.
pub fn notify_with(busy: bool) {
    {
        let mut last = g(&LAST);
        if !flipped(&mut last, busy) {
            return;
        }
    }
    let Some(listener) = g(&LISTENER).clone() else {
        return;
    };
    // The listener runs with no lock held and must not be able to take the
    // registry's start/exit path down with it: a panic is contained here
    // and traced, never unwound into the caller.
    let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| listener(busy))).is_err();
    if panicked {
        crate::bg::dbg::trace(serde_json::json!({
            "phase": "status_listener_panicked", "busy": busy
        }));
    }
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
        assert!(flipped(&mut last, true), "the first value always earns a call");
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
        notify();
        // `notify` bailed before `notify_with`, so nothing was remembered
        assert!(g(&LAST).is_none(), "no listener ⇒ no state");
        notify_with(true); // remembered, but nothing to call
        assert!(g(&LAST).is_some());
        assert!(seen().is_empty(), "a cleared listener hears nothing");
    }

    #[test]
    fn a_panicking_listener_is_contained() {
        let _t = g(&TEST_MU);
        let _guard = Guard;
        set_listener(Some(Arc::new(|_| panic!("listener boom"))));
        notify_with(true); // must return, not unwind into the registry
        notify_with(false); // …and the flip rule still advances
    }
}
