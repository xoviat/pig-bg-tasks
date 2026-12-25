//! pig-bg-tasks Rust extension — single extension crate (RUST-PLAN §5);
//! the engine lives in `pig-bg-tasks-core` (see [`pig_bg_tasks_core`]).
//!
//! The pig factory: [`new_extension`] builds the combined extension (the
//! composed shell tools — `bash` everywhere, `powershell` on Windows —
//! each = bg layer × sandbox layer, plus task tools, `/sandbox`-family
//! commands, notifications and session wiring). Pig owns
//! the entry point (`Extension::run` is called by the host loader — the E7
//! scaffold pattern: factory only, no `main`).

pub mod ext;

// The engine (policy, runner, bg jobs, link, escalation, classification,
// wsl) is pig-sdk-free and re-exported here, so every `crate::policy::…`
// path in the extension layer — and every `pig_bg_tasks::…` path in the
// tests — keeps resolving to the ONE definition.
pub use pig_bg_tasks_core::{bg, classify, escalate, link, policy, runner, wsl};

/// The conventional factory entry point.
pub fn new_extension() -> pig_sdk::Extension {
    ext::build()
}
