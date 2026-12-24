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
//!
//! **Lifecycle.** `session_start` arms the bus and registers the receive
//! endpoint; a re-install closes the previous endpoint FIRST (the SDK's
//! `Subscription` has no `Drop` — a leaked handler would answer every
//! request twice), and `session_shutdown`'s [`uninstall`] removes every
//! handler (flip listener + receive endpoint), **drains** the emissions
//! that are pending or in flight (bounded — see [`uninstall`]), and only
//! then releases the retained `Context`.

use std::io;
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use pig_sdk::{Context, Subscription};
use serde_json::{json, Value};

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

/// What the bus wiring needs from a registered receive endpoint: close it.
/// The SDK's `Subscription` has no `Drop` unsubscribe, so every swap and
/// `uninstall` must close the previous handler explicitly — a reinstall
/// that skipped it would leave the old handler registered (and answering
/// every request) for the rest of the process. Tests drive the same
/// lifecycle with a counting stand-in, because a real `Subscription`'s
/// closed state is not observable from this crate.
trait Endpoint: Send + 'static {
    fn close(self: Box<Self>);
}

impl Endpoint for Subscription {
    fn close(self: Box<Self>) {
        (*self).unsubscribe();
    }
}

/// The receive endpoint's registration, held until [`uninstall`].
static REQUEST_SUB: Mutex<Option<Box<dyn Endpoint>>> = Mutex::new(None);

/// Close the currently registered receive endpoint, if any (idempotent:
/// the slot is emptied first, so no handler can be closed twice).
fn close_request_endpoint() {
    let old = g(&REQUEST_SUB).take();
    if let Some(old) = old {
        old.close();
    }
}

/// Swap in a freshly registered endpoint: the previous handler is closed
/// FIRST (never two live at once — a request must not be answered twice),
/// then the new one takes the slot. A `None` from `register` (a failed
/// registration) leaves no handler behind; the failure is traced.
fn replace_request_endpoint(register: impl FnOnce() -> Option<Box<dyn Endpoint>>) {
    close_request_endpoint();
    if let Some(endpoint) = register() {
        *g(&REQUEST_SUB) = Some(endpoint);
    }
}

/// The hand-off: one pending emission (latest wins — no queue), whether the
/// bus is armed for this session, whether the emitter thread exists, and
/// whether a delivery is running right now (`in_flight` is set in the same
/// critical section that takes `pending`, so [`uninstall`]'s drain can
/// never observe "nothing pending" while a delivery it must wait for is
/// between the take and the hand-off).
struct Hand {
    pending: Option<&'static str>,
    armed: bool,
    started: bool,
    in_flight: bool,
}

static HAND: Mutex<Hand> = Mutex::new(Hand {
    pending: None,
    armed: false,
    started: false,
    in_flight: false,
});
static WAKE: Condvar = Condvar::new();
/// Signalled whenever a delivery finishes — what [`uninstall`]'s bounded
/// drain waits on.
static DRAIN: Condvar = Condvar::new();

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
/// away — [`uninstall`] disarms the bus, drains what is pending or in
/// flight, and releases the session's `Context`).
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
        // Taking `pending` and raising `in_flight` are ONE critical
        // section, so the drain below sees a delivery from its start to
        // its end — never a gap where the emission looks abandoned.
        let cause = {
            let mut hand = g(&HAND);
            loop {
                if let Some(cause) = hand.pending.take() {
                    hand.in_flight = true;
                    break cause;
                }
                hand = match WAKE.wait(hand) {
                    Ok(h) => h,
                    Err(p) => p.into_inner(),
                };
            }
        };
        // Clone OUT of the lock: a `match` on `g(&DELIVER).clone()`
        // would keep the mutex guard alive for the whole delivery (a
        // scrutinee temporary lives until the end of the match), blocking
        // `publish` and `uninstall` behind a foreign listener.
        let deliver = g(&DELIVER).clone();
        match deliver {
            Some(deliver) => {
                // A panicking delivery is contained (traced) so one bad
                // moment cannot kill the bus for the rest of the session.
                let panicked =
                    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| deliver(cause)))
                        .is_err();
                if panicked {
                    crate::bg::dbg::trace(json!({
                        "phase": "event_bus_delivery_panicked", "cause": cause
                    }));
                }
            }
            None => {
                // Disarmed and drained past this emission (or a test reset
                // the bus): nothing retains a `Context` to deliver with.
                crate::bg::dbg::trace(json!({
                    "phase": "event_bus_delivery_dropped", "cause": cause
                }));
            }
        }
        // Release the in-flight claim and wake the drain in every case.
        g(&HAND).in_flight = false;
        DRAIN.notify_all();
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

/// Wire both endpoints for this session: arm the emitter with this
/// session's `Context`, start it, register the receive endpoint (closing
/// the previous handler first — a reinstall never leaves two live),
/// install the flip listener on the core seam, and publish one status
/// right away — a subscriber that arrives before the first task is not
/// blind. Called from `session_start`; safe to call again.
pub fn install(ctx: &Context) {
    let session_ctx = ctx.clone();
    *g(&DELIVER) = Some(Arc::new(move |cause| emit(&session_ctx, cause)));
    start_worker();
    replace_request_endpoint(|| match on_request_endpoint(ctx) {
        Ok(sub) => Some(Box::new(sub)),
        Err(e) => {
            crate::bg::dbg::trace(json!({
                "phase": "event_bus_on_failed", "channel": REQUEST_CHANNEL, "err": e.to_string()
            }));
            None
        }
    });
    crate::bg::status::set_listener(Some(busy_listener()));
    g(&HAND).armed = true;
    publish(CAUSE_SESSION_START);
}

/// How long [`uninstall`] waits for the bus to go quiet. The emissions of
/// a shutdown are a couple of host emits — milliseconds normally; the
/// bound exists only so a foreign listener that never returns cannot hang
/// `session_shutdown` forever.
const DRAIN_TIMEOUT: Duration = Duration::from_secs(2);

/// Disarm the bus for this session — the whole shutdown contract:
///
/// 1. **no new work**: the flip listener is removed and the receive
///    endpoint unsubscribed (both handlers, so nothing answers or
///    publishes afterwards);
/// 2. **bounded drain**: whatever is pending or already in flight — the
///    kill loop's last flips — is delivered before anything is released
///    ([`drain_emissions`]);
/// 3. **release**: the retained `Context` is dropped, so the session's
///    context is not pinned by this module any more.
///
/// The drain is BOUNDED ([`DRAIN_TIMEOUT`]): if a listener blocks past
/// it, `uninstall` returns anyway — best-effort past the bound, and the
/// delivery in flight keeps its own `Arc` clone of the context until it
/// returns. Called from `session_shutdown` AFTER the running tasks are
/// killed, so those final flips are not lost.
pub fn uninstall() {
    uninstall_within(DRAIN_TIMEOUT);
}

/// [`uninstall`] with an explicit drain budget (tests shrink it).
fn uninstall_within(timeout: Duration) {
    // 1. Disarm first: after this, `publish` refuses every new emission
    //    (the armed check happens under `HAND`, so no publish can slip a
    //    new `pending` in behind the drain's back).
    crate::bg::status::set_listener(None);
    close_request_endpoint();
    g(&HAND).armed = false;
    // 2. Acknowledge the emissions that are pending AND the one in
    //    flight, then 3. release the retained context.
    let drained = drain_emissions(timeout);
    *g(&DELIVER) = None;
    if !drained {
        crate::bg::dbg::trace(json!({
            "phase": "event_bus_drain_timeout", "timeout_ms": timeout.as_millis()
        }));
    }
}

/// Wait (bounded) for the emitter to go quiet: no emission pending and
/// none in flight. `false` = the budget ran out — the caller releases the
/// bus anyway (a blocked foreign listener must not hang shutdown), and an
/// emission the worker has not taken yet is then dropped with the
/// released `Context` (traced as `event_bus_delivery_dropped`).
fn drain_emissions(timeout: Duration) -> bool {
    let deadline = Instant::now() + timeout;
    let mut hand = g(&HAND);
    loop {
        if hand.pending.is_none() && !hand.in_flight {
            return true;
        }
        let now = Instant::now();
        if now >= deadline {
            return false;
        }
        let (h, _) = DRAIN
            .wait_timeout(hand, deadline - now)
            .unwrap_or_else(|p| p.into_inner());
        hand = h;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::mpsc;
    use std::time::{Duration, Instant};

    /// The emitter thread and the hand-off are process-global: serialize
    /// against each other.
    static TEST_MU: Mutex<()> = Mutex::new(());

    /// Rearms nothing and leaves no state behind, so a failed assertion
    /// cannot leak a listener, an arm flag, a delivery or a registered
    /// endpoint into the next test. The emitter thread itself is
    /// process-lifetime (started once).
    struct Guard;
    impl Drop for Guard {
        fn drop(&mut self) {
            crate::bg::status::set_listener(None);
            close_request_endpoint();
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
        assert_eq!(
            idle["session"], "",
            "a session-less caller still gets a status"
        );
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
        wait_for("the delivery", || {
            sink.lock().unwrap().contains(&CAUSE_FLIP)
        });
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
        let first = rec_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("first delivery");
        assert_eq!(first, CAUSE_SESSION_START);

        // two more reasons while it is held: the older one is overwritten
        publish(CAUSE_FLIP);
        publish(CAUSE_REQUEST);
        let _ = gate_tx.send(()); // release the first delivery
        let second = rec_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("second delivery");
        assert_eq!(
            second, CAUSE_REQUEST,
            "the newest reason wins; the flip coalesced"
        );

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

    /// THE shutdown contract: an emission pending across the disarm AND
    /// the delivery already in flight are BOTH acknowledged before
    /// `uninstall` returns, only then is the retained `Context` released —
    /// and everything published afterwards is refused.
    #[test]
    fn uninstall_drains_pending_and_in_flight_then_releases_the_context() {
        let _t = g(&TEST_MU);
        let _guard = Guard;
        // The emitter is held INSIDE a delivery (a gated foreign listener).
        // A flag, not a token: EVERY delivery waits on it until the test
        // opens it (a channel token would be consumed by the first one).
        let gate_closed = Arc::new(AtomicBool::new(true));
        let (rec_tx, rec_rx) = mpsc::channel::<&'static str>();
        *g(&DELIVER) = Some(Arc::new({
            let gate_closed = gate_closed.clone();
            move |cause| {
                let _ = rec_tx.send(cause);
                while gate_closed.load(Ordering::SeqCst) {
                    std::thread::sleep(Duration::from_millis(5));
                }
            }
        }));
        g(&HAND).armed = true;

        publish(CAUSE_SESSION_START);
        let first = rec_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("first delivery");
        assert_eq!(first, CAUSE_SESSION_START); // the emitter is now in flight

        publish(CAUSE_FLIP); // pending across the shutdown — the kill loop's last flip
                             // …and the gate opens only AFTER `uninstall` has started waiting,
                             // so the drain really waits for both emissions.
        let releaser = {
            let gate_closed = gate_closed.clone();
            std::thread::spawn(move || {
                std::thread::sleep(Duration::from_millis(150));
                gate_closed.store(false, Ordering::SeqCst);
            })
        };

        let started = Instant::now();
        uninstall_within(Duration::from_secs(2));
        let elapsed = started.elapsed();
        releaser.join().expect("releaser");

        // Both emissions landed before `uninstall` returned — no sender of
        // the recorder is left, so the channel then reports the disconnect.
        let mut got = vec![first];
        while let Ok(cause) = rec_rx.recv_timeout(Duration::from_millis(200)) {
            got.push(cause);
        }
        assert_eq!(
            got,
            vec![CAUSE_SESSION_START, CAUSE_FLIP],
            "the pending flip is delivered with the in-flight one"
        );
        assert!(
            elapsed < Duration::from_secs(2),
            "drained well within the bound: {elapsed:?}"
        );

        // The retained context is released, and the bus refuses everything
        // afterwards (post-uninstall publish = no-op).
        assert!(
            g(&DELIVER).is_none(),
            "the session's Context is not retained"
        );
        publish(CAUSE_REQUEST);
        std::thread::sleep(Duration::from_millis(100));
        assert_eq!(
            g(&HAND).pending,
            None,
            "a post-uninstall publish is refused"
        );
        assert!(!g(&HAND).in_flight, "…and never starts a delivery");
    }

    /// The bound: a foreign listener that never returns delays shutdown by
    /// the drain budget and no longer — `uninstall` still releases the
    /// context and still refuses new work, and the emitter survives.
    #[test]
    fn uninstall_is_bounded_by_a_listener_that_never_returns() {
        let _t = g(&TEST_MU);
        let _guard = Guard;
        let gate_closed = Arc::new(AtomicBool::new(true));
        let (rec_tx, rec_rx) = mpsc::channel::<&'static str>();
        *g(&DELIVER) = Some(Arc::new({
            let gate_closed = gate_closed.clone();
            move |cause| {
                let _ = rec_tx.send(cause);
                while gate_closed.load(Ordering::SeqCst) {
                    // a foreign listener that never returns
                    std::thread::sleep(Duration::from_millis(5));
                }
            }
        }));
        g(&HAND).armed = true;

        publish(CAUSE_SESSION_START);
        let first = rec_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("in flight");
        assert_eq!(first, CAUSE_SESSION_START);

        let started = Instant::now();
        uninstall_within(Duration::from_millis(250));
        let elapsed = started.elapsed();
        assert!(
            elapsed >= Duration::from_millis(200),
            "the drain really waits for the bound: {elapsed:?}"
        );
        assert!(
            elapsed < Duration::from_secs(2),
            "and gives up at the bound: {elapsed:?}"
        );
        assert!(g(&DELIVER).is_none(), "the context is released even so");
        publish(CAUSE_FLIP); // refused: the bus is down

        // Let the hung delivery finish so the emitter is idle again for
        // the next test — and prove nothing new was delivered after the
        // bound expired.
        gate_closed.store(false, Ordering::SeqCst);
        wait_for("the emitter to go idle", || !g(&HAND).in_flight);
        assert!(rec_rx.try_recv().is_err(), "no emission after the disarm");
    }

    /// Endpoint lifecycle: a reinstall closes the previous handler EXACTLY
    /// once before the new one registers (never two live — a request must
    /// not be answered twice), a failed registration leaves nothing
    /// behind, and closing is idempotent. Driven through the same
    /// [`replace_request_endpoint`] `install` and `uninstall` use, with a
    /// counting stand-in (a real `Subscription`'s state is not observable
    /// from this crate — see [`Endpoint`]).
    #[test]
    fn every_reinstall_and_uninstall_closes_the_previous_handler_once() {
        let _t = g(&TEST_MU);
        let _guard = Guard;

        struct Counted(Arc<AtomicUsize>);
        impl Endpoint for Counted {
            fn close(self: Box<Self>) {
                self.0.fetch_add(1, Ordering::SeqCst);
            }
        }
        let counted = || {
            let closes = Arc::new(AtomicUsize::new(0));
            (Counted(closes.clone()), closes)
        };
        let (first, first_closes) = counted();
        let (second, second_closes) = counted();

        // first wiring: nothing closed yet
        replace_request_endpoint(|| Some(Box::new(first)));
        assert_eq!(first_closes.load(Ordering::SeqCst), 0);

        // reinstall: the old handler goes BEFORE the new one registers
        replace_request_endpoint(|| Some(Box::new(second)));
        assert_eq!(
            first_closes.load(Ordering::SeqCst),
            1,
            "the previous handler is unsubscribed"
        );
        assert_eq!(
            second_closes.load(Ordering::SeqCst),
            0,
            "the new one is live"
        );

        // a failed registration (the `Err` path `install` maps to `None`)
        // still closes the old handler and leaves no slot behind
        replace_request_endpoint(|| None);
        assert_eq!(second_closes.load(Ordering::SeqCst), 1);
        assert!(
            g(&REQUEST_SUB).is_none(),
            "no handler survives a failed registration"
        );

        // idempotent: closing again never closes twice
        close_request_endpoint();
        close_request_endpoint();
        assert_eq!(
            second_closes.load(Ordering::SeqCst),
            1,
            "never closed twice"
        );
    }
}
