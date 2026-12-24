//! The status event bus — the SUPPORTED way for another extension to
//! observe this session's task busy state, and the replacement for the
//! link's `op:"watch-tasks"` (deprecated, still served).
//!
//! `pi.events` is shared with every other realm of the session, so any
//! extension — node, python, rust, host or child — can listen with no
//! socket, no protocol version and no parent/child relationship:
//!
//! ```js
//! // receive: flips as they happen, plus the status asked for below
//! pi.events.on('pig-bg-tasks:status', (_ctx, e) => setBusy(e.busy));
//! // request: ask for the current status (answered on the same channel)
//! pi.events.emit('pig-bg-tasks:status.request', {});
//! ```
//!
//! There are **two endpoints** because the bus is fire-and-forget — `emit`
//! returns no value, so a request can only be answered *as another event*:
//!
//! - **`pig-bg-tasks:status`** (SEND — we emit): a busy/not-busy status as
//!   it changes, the session's initial status, and the answer to a
//!   request;
//! - **`pig-bg-tasks:status.request`** (RECEIVE — we `on`): another
//!   extension asks for the current status; we answer on the send endpoint.
//!
//! One payload shape for all of them, read live from the registry so `busy`
//! and `running` always come from the same snapshot:
//!
//! ```json
//! {"event":"status","busy":true,"running":2,"session":"<id>",
//!  "cause":"flip"|"request"|"session-start","ts":"<rfc3339>"}
//! ```
//!
//! **The bus never blocks this plugin.** Nothing here runs a host RPC on a
//! path the plugin owns: [`publish`] hands a reason to ONE emitter thread
//! (a mutex-guarded *latest-wins* slot — no queue — and a condvar) and
//! returns, and only that thread calls `events.emit`. So a task's
//! start/exit path, `session_start` and the request handler all cost a
//! couple of lock ops, whatever a foreign listener does. The price of
//! latest-wins is coalescing: two flips the emitter has not reached yet are
//! reported as the state they ended at — a status is a state, not a log, so
//! the newest value is the truthful answer either way.
//!
//! Like `dbg::trace`, an emission NEVER fails the caller: a bus error is
//! traced (`event_bus_emit_failed`) and the job that triggered it is
//! untouched.

use std::io;
use std::sync::{Arc, Condvar, Mutex, MutexGuard};

use pig_sdk::{Context, Subscription};
use serde_json::{Value, json};

use crate::bg::registry::Registry;

/// The SEND endpoint: statuses as this session's busy state changes.
pub const STATUS_CHANNEL: &str = "pig-bg-tasks:status";

/// The RECEIVE endpoint: "give me the current status" from another
/// extension, answered on [`STATUS_CHANNEL`].
pub const REQUEST_CHANNEL: &str = "pig-bg-tasks:status.request";

/// `cause` values: a busy-state change, a reply to a request, the
/// session's initial status.
pub const CAUSE_FLIP: &str = "flip";
pub const CAUSE_REQUEST: &str = "request";
pub const CAUSE_SESSION_START: &str = "session-start";

fn g<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// The one payload shape every emission carries.
pub fn payload(busy: bool, running: usize, session: &str, cause: &str) -> Value {
    json!({
        "event": "status",
        "busy": busy,
        "running": running,
        "session": session,
        "cause": cause,
        "ts": crate::bg::dbg::now_rfc3339(),
    })
}

/// This session's current status, read live from the registry (one
/// snapshot: `busy` is derived from the same `running` list it reports).
pub fn current(ctx: &Context, cause: &str) -> Value {
    let (running, _, _) = Registry::shared().snapshot();
    payload(
        !running.is_empty(),
        running.len(),
        &ctx.get_session_id().unwrap_or_default(),
        cause,
    )
}

/// Emit the current status on [`STATUS_CHANNEL`]. Never fails the caller —
/// the trace is the only thing a bus failure costs (same contract as
/// `dbg::trace`). This is the emitter thread's job; everything else goes
/// through [`publish`].
pub fn emit(ctx: &Context, cause: &str) {
    let data = current(ctx, cause);
    let outcome = ctx.events().emit(STATUS_CHANNEL, data.clone());
    let record = match outcome {
        Ok(()) => json!({
            "phase": "event_bus_status", "channel": STATUS_CHANNEL, "cause": cause,
            "busy": data["busy"], "running": data["running"], "session": data["session"]
        }),
        Err(e) => json!({
            "phase": "event_bus_emit_failed", "channel": STATUS_CHANNEL, "cause": cause,
            "err": e.to_string()
        }),
    };
    crate::bg::dbg::trace(record);
}

/// What the emitter thread runs for one emission — the ONLY place a host
/// RPC happens. `install` sets it (capturing the session's `Context`);
/// tests substitute a slow stand-in to prove the publish path never waits.
type Deliver = Arc<dyn Fn(&'static str) + Send + Sync>;

static DELIVER: Mutex<Option<Deliver>> = Mutex::new(None);

/// The hand-off: one pending emission (latest wins — no queue), whether the
/// bus is armed for this session, and whether the emitter thread exists.
struct Hand {
    pending: Option<&'static str>,
    armed: bool,
    started: bool,
}

static HAND: Mutex<Hand> = Mutex::new(Hand {
    pending: None,
    armed: false,
    started: false,
});
static WAKE: Condvar = Condvar::new();

/// Hand one emission to the emitter thread and return at once — the whole
/// cost of publishing, on ANY path (a task's start/exit, `session_start`,
/// the request handler): take the lock, remember the reason, wake the
/// thread. Nothing here waits on a listener, a socket or the emitter.
///
/// Latest wins: a reason the emitter has not reached yet is overwritten by
/// the next one (a status is a state — the newest reason is the truthful
/// answer, and a request that lands behind a flip still gets a status).
pub fn publish(cause: &'static str) {
    // Lock order: never hold `HAND` while taking `DELIVER`.
    let deliverable = g(&DELIVER).is_some();
    {
        let mut hand = g(&HAND);
        if !hand.armed || !deliverable {
            return; // no session, or the bus is down: nothing to tell
        }
        hand.pending = Some(cause);
    }
    if claim_worker() {
        std::thread::spawn(worker_loop);
    }
    WAKE.notify_one();
}

/// Claim the emitter thread if it does not exist yet: the flag is set
/// under the lock, so exactly one caller ever wins and exactly one thread
/// runs, whether the first emission comes from `install` or from a test.
fn claim_worker() -> bool {
    let mut hand = g(&HAND);
    if hand.started {
        return false;
    }
    hand.started = true;
    true
}

/// Ensure the one emitter thread exists (once per process; it idles on the
/// condvar between emissions and is stopped only by the process going
/// away — [`uninstall`] merely disarms the bus, so the last flips of a
/// shutdown are still delivered).
fn start_worker() {
    if claim_worker() {
        std::thread::spawn(worker_loop);
    }
}

/// The emitter: take the newest pending reason, deliver it OFF every
/// plugin path, repeat. A panicking delivery is contained (traced) so one
/// bad moment cannot kill the bus for the rest of the session.
fn worker_loop() {
    loop {
        let cause = {
            let mut hand = g(&HAND);
            loop {
                if let Some(cause) = hand.pending.take() {
                    break cause;
                }
                hand = match WAKE.wait(hand) {
                    Ok(h) => h,
                    Err(p) => p.into_inner(),
                };
            }
        };
        let Some(deliver) = g(&DELIVER).clone() else {
            continue; // disarmed between the take and the delivery
        };
        let panicked =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| deliver(cause))).is_err();
        if panicked {
            crate::bg::dbg::trace(json!({
                "phase": "event_bus_delivery_panicked", "cause": cause
            }));
        }
    }
}

/// The core seam's listener: a busy-state flip → one hand-off. It never
/// emits (the emitter thread does), so the task's start/exit path that
/// fires it is never held by a listener — see [`publish`]. The value the
/// seam passes is only the trigger: the payload is read fresh when the
/// emission is delivered.
pub fn busy_listener() -> crate::bg::status::BusyListener {
    Arc::new(|_busy: bool| publish(CAUSE_FLIP))
}

/// Register the RECEIVE endpoint: any emit on [`REQUEST_CHANNEL`] is
/// answered with a status on [`STATUS_CHANNEL`] (`cause:"request"`), from
/// the emitter thread — the handler itself only publishes, so a requester
/// is never held by another extension's status listener either.
///
/// A requester subscribes to [`STATUS_CHANNEL`] FIRST, then emits the
/// request — the bus has no return value, the answer is the event it hears
/// back.
pub fn on_request_endpoint(ctx: &Context) -> io::Result<Subscription> {
    ctx.events().on(REQUEST_CHANNEL, |_reply_ctx, _request| {
        publish(CAUSE_REQUEST);
        Ok(())
    })
}

/// The receive endpoint's subscription, held until [`uninstall`].
static REQUEST_SUB: Mutex<Option<Subscription>> = Mutex::new(None);

/// Wire both endpoints for this session: arm the emitter with this
/// session's `Context`, start it, register the receive endpoint, install
/// the flip listener on the core seam, and publish one status right away —
/// a subscriber that arrives before the first task is not blind. Called
/// from `session_start`; safe to call again (the previous subscription is
/// replaced).
pub fn install(ctx: &Context) {
    let session_ctx = ctx.clone();
    *g(&DELIVER) = Some(Arc::new(move |cause| emit(&session_ctx, cause)));
    start_worker();
    match on_request_endpoint(ctx) {
        Ok(sub) => *g(&REQUEST_SUB) = Some(sub),
        Err(e) => crate::bg::dbg::trace(json!({
            "phase": "event_bus_on_failed", "channel": REQUEST_CHANNEL, "err": e.to_string()
        })),
    }
    crate::bg::status::set_listener(Some(busy_listener()));
    g(&HAND).armed = true;
    publish(CAUSE_SESSION_START);
}

/// Disarm the bus for this session: no new emission is accepted, the flip
/// listener is removed and the receive endpoint unsubscribed. Whatever is
/// still pending — the last flips of the kill loop above — is delivered
/// first. Called from `session_shutdown` AFTER the running tasks are
/// killed, so those final flips are not lost.
pub fn uninstall() {
    crate::bg::status::set_listener(None);
    g(&HAND).armed = false;
    if let Some(sub) = g(&REQUEST_SUB).take() {
        sub.unsubscribe();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc;
    use std::time::{Duration, Instant};

    /// The emitter thread and the hand-off are process-global: serialize
    /// against each other.
    static TEST_MU: Mutex<()> = Mutex::new(());

    /// Rearms nothing and leaves no state behind, so a failed assertion
    /// cannot leak a listener, an arm flag or a delivery into the next
    /// test. The emitter thread itself is process-lifetime (started once).
    struct Guard;
    impl Drop for Guard {
        fn drop(&mut self) {
            crate::bg::status::set_listener(None);
            g(&HAND).armed = false;
            g(&HAND).pending = None;
            *g(&DELIVER) = None;
        }
    }

    /// Poll `done` until it holds, or fail after `2s` (deliveries run on
    /// the emitter thread, never on the caller's).
    fn wait_for(what: &str, done: impl Fn() -> bool) {
        let deadline = Instant::now() + Duration::from_secs(2);
        while !done() {
            assert!(Instant::now() < deadline, "timed out waiting for {what}");
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    #[test]
    fn the_endpoints_are_the_documented_channels() {
        assert_eq!(STATUS_CHANNEL, "pig-bg-tasks:status");
        assert_eq!(REQUEST_CHANNEL, "pig-bg-tasks:status.request");
        // the send endpoint is a prefix of the receive one only by
        // coincidence — they must never collapse into one channel
        assert_ne!(STATUS_CHANNEL, REQUEST_CHANNEL);
    }

    #[test]
    fn every_cause_carries_the_one_payload_shape() {
        for cause in [CAUSE_FLIP, CAUSE_REQUEST, CAUSE_SESSION_START] {
            let p = payload(true, 2, "sess-1", cause);
            assert_eq!(p["event"], "status", "{cause}");
            assert_eq!(p["busy"], true, "{cause}");
            assert_eq!(p["running"], 2, "{cause}");
            assert_eq!(p["session"], "sess-1", "{cause}");
            assert_eq!(p["cause"], cause, "{cause}");
            assert!(
                p["ts"].as_str().is_some_and(|ts| !ts.is_empty()),
                "{cause}: an RFC3339 timestamp travels with every status"
            );
        }
        let idle = payload(false, 0, "", CAUSE_SESSION_START);
        assert_eq!(idle["busy"], false);
        assert_eq!(idle["running"], 0);
        assert_eq!(idle["session"], "", "a session-less caller still gets a status");
    }

    /// `busy` is DERIVED from the `running` list in the same snapshot, so
    /// the two can never disagree in one payload.
    #[test]
    fn busy_is_derived_from_the_running_list() {
        let (running, _, _) = Registry::shared().snapshot();
        let p = payload(!running.is_empty(), running.len(), "sess", CAUSE_FLIP);
        assert_eq!(
            p["busy"],
            p["running"].as_u64().unwrap_or(0) > 0,
            "busy ⇔ running > 0 in one payload"
        );
    }

    /// THE contract: publishing never waits for a delivery. A listener
    /// that blocks for 300 ms must not hold the caller — this is the task
    /// start/exit path, `session_start` and the request handler.
    #[test]
    fn publish_returns_before_the_delivery_does() {
        let _t = g(&TEST_MU);
        let _guard = Guard;
        let sink = Arc::new(Mutex::new(Vec::new()));
        *g(&DELIVER) = Some(Arc::new({
            let sink = sink.clone();
            move |cause: &'static str| {
                std::thread::sleep(Duration::from_millis(300));
                sink.lock().unwrap().push(cause);
            }
        }));
        g(&HAND).armed = true;

        let started = Instant::now();
        publish(CAUSE_FLIP);
        let elapsed = started.elapsed();
        assert!(
            elapsed < Duration::from_millis(100),
            "the publish path must not wait for a delivery: {elapsed:?}"
        );
        // …and the emission still arrives, on the emitter thread
        wait_for("the delivery", || sink.lock().unwrap().contains(&CAUSE_FLIP));
    }

    /// No queue: the pending slot holds ONE reason, so a reason the emitter
    /// has not reached yet is replaced by the newest. Two flips behind a
    /// slow delivery collapse into the state they ended at — and a request
    /// behind them still gets its status.
    #[test]
    fn pending_is_latest_wins_not_a_queue() {
        let _t = g(&TEST_MU);
        let _guard = Guard;
        // A gate the TEST controls: the emitter blocks inside the delivery
        // until it is released, so the pending slot can only be read after
        // that — which is exactly the window under test.
        let (gate_tx, gate_rx) = mpsc::channel::<()>();
        let gate = Arc::new(Mutex::new(gate_rx));
        let (rec_tx, rec_rx) = mpsc::channel::<&'static str>();
        *g(&DELIVER) = Some(Arc::new({
            let gate = gate.clone();
            move |cause| {
                let _ = rec_tx.send(cause);
                let _ = gate.lock().unwrap().recv(); // hold the emitter here
            }
        }));
        g(&HAND).armed = true;

        publish(CAUSE_SESSION_START);
        // the emitter is now inside that delivery: it recorded the cause
        // and is waiting on the gate
        let first = rec_rx.recv_timeout(Duration::from_secs(2)).expect("first delivery");
        assert_eq!(first, CAUSE_SESSION_START);

        // two more reasons while it is held: the older one is overwritten
        publish(CAUSE_FLIP);
        publish(CAUSE_REQUEST);
        let _ = gate_tx.send(()); // release the first delivery
        let second = rec_rx.recv_timeout(Duration::from_secs(2)).expect("second delivery");
        assert_eq!(second, CAUSE_REQUEST, "the newest reason wins; the flip coalesced");

        // …and nothing else was queued behind it: the emitter is inside
        // the second delivery (already recorded, now gated)
        assert!(
            rec_rx.recv_timeout(Duration::from_millis(150)).is_err(),
            "one slot, not a queue: no third delivery"
        );
        // release the second delivery so the emitter is idle again for the
        // next test (dropping `gate_tx` would do it; explicit is clearer)
        let _ = gate_tx.send(());
    }

    /// The bus is armed by `install` and disarmed by `uninstall`: after
    /// disarming, a publish is refused — while whatever was already
    /// pending (the shutdown kill loop's last flip) is still delivered.
    #[test]
    fn uninstall_refuses_new_work_but_drains_the_last_one() {
        let _t = g(&TEST_MU);
        let _guard = Guard;
        // Gate the emitter so a flip can sit pending ACROSS the disarm
        let (gate_tx, gate_rx) = mpsc::channel::<()>();
        let gate = Arc::new(Mutex::new(gate_rx));
        let (rec_tx, rec_rx) = mpsc::channel::<&'static str>();
        *g(&DELIVER) = Some(Arc::new({
            let gate = gate.clone();
            move |cause| {
                let _ = rec_tx.send(cause);
                let _ = gate.lock().unwrap().recv();
            }
        }));
        g(&HAND).armed = true;

        publish(CAUSE_SESSION_START);
        let first = rec_rx.recv_timeout(Duration::from_secs(2)).expect("first delivery");
        assert_eq!(first, CAUSE_SESSION_START); // the emitter is now gated

        publish(CAUSE_FLIP); // pending — the kill loop's last flip
        // what `uninstall` does: disarm (the listener/subscription teardown
        // is not observable from here)
        g(&HAND).armed = false;
        publish(CAUSE_REQUEST); // refused: the bus is down
        let _ = gate_tx.send(()); // release the emitter

        let second = rec_rx.recv_timeout(Duration::from_secs(2)).expect("the pending flip lands");
        assert_eq!(second, CAUSE_FLIP, "uninstall drains what was already pending");
        assert!(
            rec_rx.recv_timeout(Duration::from_millis(150)).is_err(),
            "and nothing new arrives after it"
        );
    }
}
