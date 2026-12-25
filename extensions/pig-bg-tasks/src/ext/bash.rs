//! Port of `internal/tools/bash.go` — the composed shell tools: bg
//! semantics (run_in_background, quick window, auto-background, steering,
//! notifications) × sandbox semantics (modes, escalation, confinement,
//! denial classification). One definition and one execute path PER TOOL —
//! every spawn is confined exactly like every other.
//!
//! Two tools share that path and differ only in [`Flavor`]: `bash`
//! (every platform, with the `run_in_wsl` parameter only where WSL is
//! detected) and `powershell` (Windows only, no `run_in_wsl`).

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::bg::registry::{ForegroundSlot, JobSlot, Registry};
use crate::bg::{lifecycle, output, ui, BackgroundReason, Handle as _};
use crate::policy::{config::Config, Mode};
use crate::runner::converge::{Engine, State as ConvergeState};
use crate::runner::proc::{self, Spec};
use crate::runner::{payload, powershell, request, select, shell, ErrUnavailable};
use pig_sdk::{Context, ToolDefinition, ToolResult};
use serde_json::{json, Value};

use crate::ext::resolve::{
    config_for, escalation_notes, install_notifier, resolve_call, strip_escalation_placeholders,
    ResolvedCall,
};

pub const NO_WAIT_HINT: &str = "next_step: You will be automatically notified when it completes — do NOT wait, poll, or call bg_output to wait on it; continue with your current work.";

const SANDBOX_NOTE: &str = "Sandbox: confined to the current mode; workspace-write already allows the workspace, the temp dir, and the default home dirs (~/go, ~/.cargo, ~/.rustup, and on Windows ~/AppData/Local/Packages). Unless retrying a denial, omit these fields or send JSON null.";

const ENV_REDIRECT_GUIDELINE: &str = "Never work around the sandbox by relocating global cache/data directories into the workspace — no environment-variable overrides (XDG_CACHE_HOME, XDG_DATA_HOME, HOME, UV_CACHE_DIR, PIP_CACHE_DIR, npm_config_cache, PNPM_HOME, YARN_CACHE_FOLDER, CARGO_HOME, GOPATH, ...), no cache-relocating tool flags (--cache-dir, --store-dir, --cache), and no config files that do the same — unless the user explicitly asked for exactly that relocation. Run tools unmodified — including on the escalated retry: when their real global write is denied, retry that same call with escalation rather than adding a relocation.";

const ESCALATION_GUIDELINE: &str = "When a sandbox denial marker appears, you may retry the exact same call once with sandbox_permissions (the narrowest wider mode that suffices) plus justification; the user is asked to approve and may attach a reason when denying. Never send escalation fields before a denial — such requests are ignored and the call runs confined. If denied or unavailable, stop and explain instead of working around it.";

const BG_GUIDELINE1_TAIL: &str =
    " with run_in_background=true when a command is expected to run for a long time (dev servers, watchers, long builds). Foreground timeouts above 5 minutes (300 s) are refused — a long-running command must start in the background.";
const BG_GUIDELINE2: &str = "After starting a background command, do NOT wait on it or poll its output — you will be automatically notified when it completes; continue with other work or return control to the user.";
const BG_GUIDELINE3_BASH: &str = "Never block the turn with a bare `sleep N` or a long foreground polling loop. If a readiness gate is truly unavoidable (e.g. wait for a server to print READY before running tests), use a bounded foreground poll with a short timeout (e.g. `timeout 30 bash -c 'until grep -q READY log; do sleep 0.5; done'`) — it auto-backgrounds at the timeout and you will be notified.";
const BG_GUIDELINE3_PS: &str = "Never block the turn with a bare `Start-Sleep -Seconds N` or a long foreground polling loop. If a readiness gate is truly unavoidable (e.g. wait for a server to print READY before running tests), use a bounded foreground poll with a short timeout — it auto-backgrounds at the timeout and you will be notified.";
const BG_GUIDELINE4: &str = "Check background task status with bg_list; read a task's output with bg_output (a non-blocking snapshot); stop one with bg_stop.";

/// The foreground timeout cap: a call WITHOUT `run_in_background` may not
/// ask for more than 5 minutes of foreground waiting. Above this the tool
/// refuses (fail-closed, nothing executes) and points at
/// `run_in_background=true` — a foreground block this long stalls the turn.
pub const MAX_FOREGROUND_TIMEOUT_SECS: u64 = 5 * 60;

/// Which shell a composed shell-tool call runs under. There is ONE
/// definition builder and ONE execute path for both tools — everything
/// else (bg semantics × sandbox semantics) is shared — and the flavor
/// decides the shell resolution, the spawn argv, and which parameters
/// exist at all.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Flavor {
    /// The `bash` tool: every platform (a `bash.exe` on Windows).
    Bash,
    /// The `powershell` tool: Windows only — registered under `cfg(windows)`
    /// in `src/ext/mod.rs`.
    PowerShell,
}

impl Flavor {
    /// The registered tool name (also what the prompt calls it).
    fn tool_name(self) -> &'static str {
        match self {
            Flavor::Bash => "bash",
            Flavor::PowerShell => "powershell",
        }
    }

    /// The model-facing label.
    fn label(self) -> &'static str {
        match self {
            Flavor::Bash => "Bash (sandboxed)",
            Flavor::PowerShell => "PowerShell (sandboxed)",
        }
    }

    /// `run_in_wsl` is a bash option; the PowerShell tool has none.
    fn allows_wsl(self) -> bool {
        matches!(self, Flavor::Bash)
    }

    /// Whether the `run_in_wsl` parameter is OFFERED in the schema: bash
    /// only, and only on a host where WSL is detected — the fast
    /// path + registry probe of [`crate::wsl::detected`]. A parameter that
    /// arrives anyway still refuses fail-closed (see [`wsl_requested`]).
    fn has_wsl(self) -> bool {
        self.allows_wsl() && crate::wsl::detected()
    }

    /// The payload shape this tool's oversized commands take.
    fn payload_shape(self) -> payload::PayloadShape {
        match self {
            Flavor::Bash => payload::PayloadShape::Bash,
            Flavor::PowerShell => payload::PayloadShape::PowerShell,
        }
    }
}

/// The composed bash tool (every platform).
pub fn bash_definition() -> ToolDefinition {
    definition(Flavor::Bash)
}

/// The composed PowerShell tool — same options and behavior as `bash`,
/// except it has no `run_in_wsl`. Registered on Windows only.
pub fn powershell_definition() -> ToolDefinition {
    definition(Flavor::PowerShell)
}

/// ONE builder for both tools: identical options, guidelines and execute
/// path, with the flavor's shell, description, and (bash only, and only
/// where WSL is detected) `run_in_wsl` parameter.
fn definition(flavor: Flavor) -> ToolDefinition {
    let log_dir = std::env::temp_dir().join("pi-bg-tasks");
    let mut def = ToolDefinition::new(
        flavor.tool_name(),
        flavor.label(),
        description(flavor),
        parameters(flavor, &log_dir),
        move |ctx: &Context, params: Value| execute(ctx, params, flavor),
    );
    def.prompt_snippet = Some(
        "Run shell commands; long-running commands auto-background, or use run_in_background=true"
            .into(),
    );
    def.prompt_guidelines = vec![
        format!("Use {}{BG_GUIDELINE1_TAIL}", flavor.tool_name()),
        BG_GUIDELINE2.into(),
        match flavor {
            Flavor::Bash => BG_GUIDELINE3_BASH,
            Flavor::PowerShell => BG_GUIDELINE3_PS,
        }
        .into(),
        BG_GUIDELINE4.into(),
        ENV_REDIRECT_GUIDELINE.into(),
        ESCALATION_GUIDELINE.into(),
    ];
    def.prepare_arguments = Some(Box::new(strip_escalation_placeholders));
    def
}

/// The tool description — the same shape for both, with the WSL sentence
/// present only where the parameter is (see [`Flavor::has_wsl`]).
fn description(flavor: Flavor) -> String {
    let what = match flavor {
        Flavor::Bash => "Run a bash command.",
        Flavor::PowerShell => "Run a PowerShell command (Windows only).",
    };
    let wsl = if flavor.has_wsl() {
        " Set run_in_wsl=true to run the command inside Windows Subsystem for Linux under the same \
         sandbox policy (Windows hosts only)."
    } else {
        ""
    };
    format!(
        "{what} Long-running commands auto-background after the timeout. \
         Set run_in_background=true to start in the background immediately (foreground timeouts \
         above 5 minutes are refused).{wsl} \
         Use Ctrl+Shift+B or /bg to manually background a running command.\n\n{SANDBOX_NOTE}"
    )
}

/// The parameters: identical for both tools except `run_in_wsl`, which is
/// bash-only and only offered where WSL is detected.
fn parameters(flavor: Flavor, log_dir: &std::path::Path) -> Value {
    let mut properties = serde_json::Map::new();
    properties.insert(
        "command".into(),
        json!({"type": "string", "description": "Shell command to run"}),
    );
    properties.insert(
        "timeout".into(),
        json!({"type": "number", "description": format!("Timeout in seconds (default: 45). Foreground calls (no run_in_background) are refused above {MAX_FOREGROUND_TIMEOUT_SECS} s (5 minutes) — use run_in_background=true for longer runs. A foreground command past the timeout auto-backgrounds instead of dying.")}),
    );
    properties.insert(
        "run_in_background".into(),
        json!({"type": "boolean", "description": format!("Set to true to run this command in the background immediately. Output is saved to {}/<taskId>.log.", log_dir.display())}),
    );
    if flavor.has_wsl() {
        properties.insert(
            "run_in_wsl".into(),
            json!({"type": "boolean", "description": "Windows only: run this command inside WSL (Windows Subsystem for Linux) under the SAME sandbox policy — mxc applies it inside the distro, so there is still exactly one confinement. First use installs the toolchain (and, for danger-full-access, a passwordless sudo so `sudo apt-get install` works in the job) and compiles the plugin's WSL runner from source INSIDE the job (that setup counts as part of the job time and dies with the job). Refused when WSL is not detected on this host."}),
        );
    }
    properties.insert(
        "description".into(),
        json!({"type": "string", "description": "Short description of what this command does"}),
    );
    properties.insert(
        "sandbox_permissions".into(),
        json!({
            "anyOf": [{"const": "workspace-write"}, {"const": "danger-full-access"}, {"type": "null"}],
            "description": "Escalation: ONLY valid when retrying a command that just returned a sandbox denial. Narrowest wider mode that suffices; requires justification."
        }),
    );
    properties.insert(
        "justification".into(),
        json!({
            "anyOf": [{"type": "string"}, {"type": "null"}],
            "description": "One-sentence reason for the escalation; shown to the user in the approval prompt."
        }),
    );
    json!({"type": "object", "properties": properties})
}

/// The `run_in_wsl` parameter, per flavor. It is a bash option that the
/// schema offers only where WSL is detected; the PowerShell tool has no
/// such option, so one that arrives is REFUSED rather than silently
/// ignored — a stale or foreign parameter must never change (or appear to
/// change) what runs.
fn wsl_requested(flavor: Flavor, params: &Value) -> Result<bool, String> {
    let asked = params
        .get("run_in_wsl")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    if flavor.allows_wsl() {
        return Ok(asked);
    }
    if asked {
        return Err(
            "REFUSED: run_in_wsl is a bash option; the powershell tool runs PowerShell on this \
             Windows host and has no WSL parameter — the command was NOT executed. Use the bash \
             tool with run_in_wsl=true for a command inside WSL."
                .to_string(),
        );
    }
    Ok(false)
}

/// The composed execute path — one for both flavors.
fn execute(ctx: &Context, params: Value, flavor: Flavor) -> ToolResult {
    let command = params
        .get("command")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    if lifecycle::is_blank_command(&command) {
        return ToolResult::Error("Command is empty.".to_string());
    }
    let cwd = ctx.cwd().to_string();
    if let Err(e) = lifecycle::require_existing_cwd(&cwd) {
        return ToolResult::Error(e);
    }
    let reg = Registry::shared();
    let port = install_notifier(ctx);
    // ONE registry critical section takes the cap slot (the old
    // check-then-act let two concurrent calls both pass a stale check and
    // spawn past the cap). Foreground AND background both count, and the
    // guard rolls the slot back on every path below that refuses or
    // fails; registration consumes it atomically with the spawn's job.
    let slot = match reg.reserve_job_slot() {
        Ok(slot) => slot,
        Err(e) => {
            crate::bg::dbg::trace(json!({
                "phase": "refused", "reason": "concurrency_cap", "cwd": cwd
            }));
            return ToolResult::Error(e);
        }
    };
    let cfg = config_for(ctx);

    let run_bg = params
        .get("run_in_background")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let wsl = match wsl_requested(flavor, &params) {
        Ok(w) => w,
        Err(e) => {
            // Fail-closed like every other refusal: the slot reservation
            // above is dropped, nothing converges, nothing spawns.
            crate::bg::dbg::trace(json!({
                "phase": "refused", "reason": "wsl_option_not_available",
                "tool": flavor.tool_name(), "cwd": cwd
            }));
            return ToolResult::Error(e);
        }
    };
    let desc = params
        .get("description")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let timeout_ms = params
        .get("timeout")
        .and_then(Value::as_f64)
        .filter(|v| *v > 0.0)
        .map(|v| (v * 1000.0) as u64)
        .unwrap_or(crate::bg::DEFAULT_TIMEOUT_MS);

    // Foreground timeout cap — checked BEFORE resolve_call so a refused call
    // consumes nothing (no denial-ledger entry, no spawn, no convergence).
    if let Err(e) = check_foreground_timeout(run_bg, timeout_ms) {
        crate::bg::dbg::trace(json!({
            "phase": "refused", "reason": "foreground_timeout_too_long",
            "timeout_ms": timeout_ms, "cwd": cwd
        }));
        return ToolResult::Error(e);
    }

    // `wsl` is a Windows-host feature and only offered where WSL is
    // DETECTED — refused BEFORE resolve_call, like the timeout cap, so a
    // refused call consumes nothing (no ledger entry, no convergence, no
    // spawn).
    if wsl && !crate::wsl::detected() {
        crate::bg::dbg::trace(json!({
            "phase": "refused", "reason": "wsl_unsupported", "cwd": cwd
        }));
        return ToolResult::Error(crate::wsl::unsupported_error());
    }

    let rc = match resolve_call(ctx, &params, &cfg, &command) {
        Ok(rc) => rc,
        Err(e) => return ToolResult::Error(e), // fail-closed: nothing executed
    };

    let id = reg.new_job_id();
    let log_path = crate::bg::registry::log_path_for(&id)
        .to_string_lossy()
        .into_owned();
    let session_id = ctx.get_session_id().unwrap_or_default(); // ledger writes at classify time

    // Bind to the newest epoch and converge synchronously — the wait is part
    // of the command's total duration (background-task composition unchanged:
    // quick-window/auto-background timers start after spawn). No stale-policy
    // window; causal failure = fail-closed.
    let state = ConvergeState {
        mode: rc.mode,
        workspace: crate::policy::canonical(&cwd),
        temp: std::env::temp_dir().to_string_lossy().into_owned(),
        extras: cfg.extra_writable_dirs.clone(),
    };
    let converged = match Engine::shared().bind(state) {
        Ok(s) => s,
        Err(err) => {
            crate::bg::dbg::trace(json!({
                "phase": "converge_failed", "id": id, "mode": rc.mode.as_str(), "err": err
            }));
            return ToolResult::Error(format!(
                "SANDBOX_UNAVAILABLE ({}): sandbox convergence failed before the command ran: {err} \
                 — the command was NOT executed (fail-closed; the error carries the real cause)",
                rc.mode
            ));
        }
    };

    // One confinement, two places: a `wsl` job spawns `wsl.exe` bare and the
    // policy is applied inside the distro by the plugin's own runner (built
    // from source in the job); every other job takes the host-side request.
    let spec = match if wsl {
        crate::wsl::build_spec(&rc.mode, &cwd, &command, &log_path, &converged, &id)
    } else {
        build_spec(flavor, &rc.mode, &cwd, &command, &log_path, &converged, &id)
    } {
        Ok(s) => s,
        Err(e) => {
            crate::bg::dbg::trace(json!({
                "phase": "refused", "id": id, "mode": rc.mode.as_str(), "cwd": cwd,
                "tool": flavor.tool_name(), "wsl": wsl, "err": e
            }));
            return ToolResult::Error(e); // fail-closed: confined construction refuses
        }
    };
    crate::bg::dbg::trace(json!({
        "phase": "start", "id": id, "mode": rc.mode.as_str(),
        "confined": crate::policy::is_confined(rc.mode),
        "epoch": Engine::shared().snapshot().epoch,
        "tool": flavor.tool_name(),
        "shell": spec.argv[0], "bg": run_bg, "wsl": wsl, "cwd": cwd, "log": log_path
    }));

    let notes = escalation_notes(&rc);
    let tcid = ctx.tool_call_id().unwrap_or("").to_string();

    if run_bg {
        let h = match proc::Handle::start(spec) {
            Ok(h) => h,
            Err(e) => {
                crate::bg::dbg::trace(
                    json!({"phase": "start_error", "id": id, "bg": true, "err": e}),
                );
                return ToolResult::Error(format!(
                    "failed to start background command: {e}{}",
                    start_hint(wsl)
                ));
            }
        };
        let job = reg.new_running_job_reserved(
            slot,
            &id,
            &command,
            Some(Arc::new(h)),
            &log_path,
            &tcid,
            &desc,
            true,
        );
        lifecycle::start_background_job(reg, &job, true);
        let text = format!(
            "Command running in background with ID: {id}. Output is being written to: {log_path}\n{NO_WAIT_HINT}"
        );
        return ToolResult::Text(with_notes(&text, &notes));
    }

    run_foreground(
        ctx,
        reg,
        &port,
        slot,
        spec,
        rc,
        id,
        command,
        log_path,
        timeout_ms,
        &cfg,
        &session_id,
        &tcid,
        wsl,
    )
}

/// Extra context on a failed start: a `wsl` job's spawn IS `wsl.exe`, so a
/// start failure usually means WSL itself is missing.
fn start_hint(wsl: bool) -> &'static str {
    if wsl {
        " (run_in_wsl=true: the spawn is `wsl.exe` — is WSL installed with a registered distro? \
         check `wsl -l -v`)"
    } else {
        ""
    }
}

/// Fail-closed gate for the 5-minute foreground timeout cap. Background
/// calls are exempt (they never block the turn), so is any foreground call
/// at or under the cap — the cap bites only on an explicit over-long ask.
fn check_foreground_timeout(run_bg: bool, timeout_ms: u64) -> Result<(), String> {
    if run_bg || timeout_ms <= MAX_FOREGROUND_TIMEOUT_SECS * 1000 {
        return Ok(());
    }
    Err(format!(
        "REFUSED: a foreground command may not use a timeout longer than {MAX_FOREGROUND_TIMEOUT_SECS}s \
         (5 minutes); the command was NOT executed. Use run_in_background=true for commands expected \
         to run longer than that (you will be notified when it completes), or pass timeout <= \
         {MAX_FOREGROUND_TIMEOUT_SECS}."
    ))
}

fn with_notes(text: &str, notes: &str) -> String {
    if notes.is_empty() {
        text.to_string()
    } else {
        format!("{text}\n{notes}")
    }
}

/// Startup attempts for a probed job: the initial spawn plus two retries
/// (docs/MSYS_DLL_INIT_RETRY.md §3).
const STARTUP_MAX_ATTEMPTS: u32 = 3;

/// Assemble the spawn for `flavor`: that flavor's resolved shell and
/// argv, the log path, and — for confined modes — the bound epoch's
/// policy. No host work, never blocks (convergence already happened).
/// Every failure REFUSES the command (fail-closed, never bare).
///
/// `job_id` seeds the startup handshake token for the eligible (Windows Git
/// Bash, confined) case and names the payload script when an over-long
/// command moves into a file; it is unused otherwise.
fn build_spec(
    flavor: Flavor,
    mode: &Mode,
    cwd: &str,
    command: &str,
    log_path: &str,
    converged: &ConvergeState,
    job_id: &str,
) -> Result<Spec, String> {
    let mut spec = match flavor {
        Flavor::Bash => bash_spec(mode, cwd, command, log_path)?,
        Flavor::PowerShell => powershell_spec(mode, cwd, command, log_path)?,
    };
    if !crate::policy::is_confined(*mode) {
        // danger-full-access: bare (explicit escape hatch) — but a bare
        // Windows spawn still builds its own CreateProcess line from argv,
        // and a bare LINUX spawn passes `bash -c <payload>` as one execve
        // argument, so both ceilings apply to it exactly as they do to a
        // confined one.
        payload::move_payload_into_script_shaped(&mut spec, job_id, flavor.payload_shape())?;
        return Ok(spec);
    }
    if select(0).kind == crate::runner::Kind::Unavailable {
        return Err(ErrUnavailable {
            detail: String::new(),
        }
        .to_string());
    }

    // Pre-start handshake + bounded retry for a confined Windows bash job —
    // the ONLY place that decides eligibility (docs/MSYS_DLL_INIT_RETRY.md):
    // the confined (mxc) branch we are already in, `[shell, -c, payload]`
    // shape, and a `bash.exe` on Windows. That is exactly what
    // `apply_startup_handshake` gates on, so a no-op here covers everything
    // else — bare, WSL, PowerShell, non-Windows hosts, any other shell —
    // which keep the plain payload and a single attempt. The request below
    // is built from the INSTRUMENTED argv.
    apply_startup_handshake(&mut spec, job_id);

    // The payload is final now (handshake prefix included): past the
    // platform's command-line/argument ceiling it moves into a script
    // file, and the request below is built from the rewritten
    // `[shell, <file>]` / `powershell … -File <file>` argv.
    payload::move_payload_into_script_shaped(&mut spec, job_id, flavor.payload_shape())?;

    let roots = crate::policy::writable_roots(*mode, &converged.workspace, &converged.extras);
    let mut req = request::build_request(&spec.argv, cwd, &spec.env_extra, &roots);
    // A confined job must be able to READ its own payload script. On
    // Windows/macOS the broad system root already covers it; on Linux the
    // broad-read list deliberately excludes `/tmp`, so the file gets an
    // explicit read-only grant (unless a write root already covers it —
    // `grant_script_read` checks both).
    if let Some(script) = spec.cleanup.first() {
        payload::grant_script_read(&mut req, script);
    }
    spec.request = Some(req);
    Ok(spec)
}

/// The bash spawn: the resolved shell (a `bash.exe` on Windows) with its
/// `-c` payload.
fn bash_spec(mode: &Mode, cwd: &str, command: &str, log_path: &str) -> Result<Spec, String> {
    let shell = match shell::resolve() {
        Ok(s) => s,
        Err(e) => {
            if crate::policy::is_confined(*mode) {
                return Err(ErrUnavailable { detail: e }.to_string());
            }
            return Err(e);
        }
    };
    Ok(Spec {
        argv: vec![shell, "-c".to_string(), command.to_string()],
        cwd: cwd.to_string(),
        env_extra: credential_env(*mode),
        log_path: log_path.to_string(),
        request: None,
        startup: None,
        cleanup: Vec::new(),
    })
}

/// The PowerShell spawn: the resolved PowerShell, its flags, and the
/// `-Command` payload with the exit-code shim already appended (see
/// [`powershell::payload`]). Same fail-closed rule as bash: a confined
/// job whose shell cannot resolve is `SANDBOX_UNAVAILABLE`, never bare.
fn powershell_spec(mode: &Mode, cwd: &str, command: &str, log_path: &str) -> Result<Spec, String> {
    let exe = match powershell::resolve() {
        Ok(p) => p,
        Err(e) => {
            if crate::policy::is_confined(*mode) {
                return Err(ErrUnavailable { detail: e }.to_string());
            }
            return Err(e);
        }
    };
    Ok(Spec {
        argv: powershell::argv(&exe, command),
        cwd: cwd.to_string(),
        env_extra: credential_env(*mode),
        log_path: log_path.to_string(),
        request: None,
        startup: None,
        cleanup: Vec::new(),
    })
}

/// The gh-CLI fix, shared by both flavors (gh behaves the same from either
/// shell): MXC blocks wincred in-container (ERROR_ACCESS_DENIED on every
/// CredRead), so gh sends no token → 401. Inject GH_TOKEN (host env, else
/// host-side keyring read) for workspace-write ONLY — read-only stays
/// tokenless; danger-full-access runs bare where wincred works natively
/// (no injection needed).
fn credential_env(mode: Mode) -> Vec<(String, String)> {
    if mode == Mode::WorkspaceWrite {
        crate::runner::creds::gh_token_env()
    } else {
        Vec::new()
    }
}

/// Is this the shell the MSYS `0xC0000142` startup retry exists for? Just
/// "a `bash.exe`, on Windows" — the call site is already the confined (mxc)
/// branch, so those two are the whole condition
/// ([`shell::is_bash_exe`](crate::runner::shell::is_bash_exe)). Nothing
/// about which bash it is or how old: a shell that cannot start is caught
/// by the retry itself, and exhausting it reports the minimum Git Bash
/// ([`shell::MIN_GIT_BASH_VERSION`](crate::runner::shell::MIN_GIT_BASH_VERSION)).
fn startup_probe_eligible(shell_path: &str) -> bool {
    shell::is_bash_exe(shell_path)
}

/// Apply the production MSYS startup handshake to a caller-built spec:
/// instrument `argv[2]` with the marker, attach the probe
/// ([`STARTUP_MAX_ATTEMPTS`] fresh attempts on a pre-marker
/// `0xC0000142`), and suppress the pre-marker startup hooks.
///
/// Returns `false` and leaves `spec` untouched when it is not a
/// `[shell, -c, payload]` line or not a Windows `bash.exe` — the shape
/// gate IS the flavor gate (PowerShell's argv never matches), so callers
/// apply it unconditionally. Build the confined request FROM `spec.argv`
/// AFTER this, so the request's command carries the instrumented payload.
///
/// Exposed so tests that assemble a spec by hand are exactly as resilient
/// as the tool: a transient `0xC0000142` inside mxc is retried the same
/// way in both, and a suite must never be flakier than what it tests.
pub fn apply_startup_handshake(spec: &mut Spec, job_id: &str) -> bool {
    if spec.argv.len() != 3 || spec.argv[1] != "-c" || !startup_probe_eligible(&spec.argv[0]) {
        return false;
    }
    let token = startup_token(job_id);
    let payload = instrumented_payload(&token, &spec.argv[2]);
    spec.argv[2] = payload;
    spec.startup = Some(proc::StartupProbe::new(
        startup_marker(&token),
        STARTUP_MAX_ATTEMPTS,
    ));
    // At-most-once: an inherited `BASH_ENV`/`ENV` hook would run BEFORE
    // the marker (bash sources it for a noninteractive shell), so a
    // retry could execute it twice. Empty values suppress the hooks for
    // this automation shell — the payload itself never needs them, and
    // no blind pre-marker retry may coexist with an arbitrary startup
    // hook that runs first.
    spec.env_extra.push(("BASH_ENV".to_string(), String::new()));
    spec.env_extra.push(("ENV".to_string(), String::new()));
    true
}

/// The payload prefix: a bash-builtin-only handshake on stderr, then the
/// original payload on the SAME line (payload line numbers unchanged).
///
/// - `printf` and `>&2` are builtins: no external MSYS process, so it runs
///   even inside the DLL-init-failure window this exists for;
/// - the marker goes to stderr, not to a file: read-only mode needs no new
///   writable path and no policy exception;
/// - `|| exit 96`: without a marker the payload must not run (a payload
///   that ran without a handshake can never be retried safely).
fn instrumented_payload(token: &str, command: &str) -> String {
    format!("printf '\\036PIG_BASH_READY:{token}\\036\\n' >&2 || exit 96; {command}")
}

/// The exact bytes the payload's `printf` writes: RS + `PIG_BASH_READY:` +
/// token + RS + newline. `\036` (ASCII RS) does not occur in ordinary
/// output, and the job-unique token keeps one job's marker from satisfying
/// another's.
fn startup_marker(token: &str) -> Vec<u8> {
    let mut m = Vec::with_capacity(32 + token.len());
    m.push(0x1e);
    m.extend_from_slice(b"PIG_BASH_READY:");
    m.extend_from_slice(token.as_bytes());
    m.push(0x1e);
    m.push(b'\n');
    m
}

/// A shell-safe handshake token unique per JOB (not per machine or per
/// extension process): the sanitized job id plus randomness. The marker is a
/// correctness token, not a security secret.
fn startup_token(job_id: &str) -> String {
    let mut b = [0u8; 8];
    let rand = if getrandom::fill(&mut b).is_ok() {
        u64::from_le_bytes(b)
    } else {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(0)
    };
    let mut id = String::with_capacity(job_id.len());
    for c in job_id.chars() {
        id.push(
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') {
                c
            } else {
                '_'
            },
        );
    }
    format!("{id}-{rand:016x}")
}

#[allow(clippy::too_many_arguments)]
fn run_foreground(
    ctx: &Context,
    reg: &Registry,
    port: &Arc<dyn crate::bg::SdkPort>,
    slot: JobSlot,
    spec: Spec,
    rc: ResolvedCall,
    id: String,
    command: String,
    log_path: String,
    timeout_ms: u64,
    cfg: &Config,
    session_id: &str,
    tcid: &str,
    wsl: bool,
) -> ToolResult {
    // Subscribe before spawn so early bytes are retained for the quick
    // window. The worker stays blocked until output, Start, or Stop — no
    // one-second file-tail loop.
    let streamer = {
        let ctx2 = ctx.clone();
        output::start_stream(
            log_path.clone(),
            Some(move |tail: &str| {
                let _ = ctx2.on_update(ToolResult::Json(json!({
                    "content": [{"type": "text", "text": tail}]
                })));
            }),
        )
    };
    let h = match proc::Handle::start(spec) {
        Ok(h) => h,
        Err(e) => {
            // the spawn never started: dropping `slot` rolls the cap
            // reservation back (every error path does)
            crate::bg::dbg::trace(json!({"phase": "start_error", "id": id, "bg": false, "err": e}));
            return ToolResult::Error(format!("failed to start command: {e}{}", start_hint(wsl)));
        }
    };
    let handle: Arc<proc::Handle> = Arc::new(h);
    // The reservation becomes the job's place in the count — atomically
    // with the registration, so the cap never sees a gap.
    let job = reg.new_running_job_reserved(
        slot,
        &id,
        &command,
        Some(handle.clone() as Arc<dyn crate::bg::Handle>),
        &log_path,
        tcid,
        "",
        false,
    );

    // One channel carries every asynchronous state change. Blocking on it
    // replaces the old 50 ms exit/pause/cancellation polling loop.
    enum ForegroundEvent {
        Exit(crate::bg::Exit),
        Pause(BackgroundReason),
        Cancel,
    }
    let (event_tx, event_rx) = std::sync::mpsc::channel();
    let pause_pending = Arc::new(AtomicBool::new(false));
    {
        let pending = pause_pending.clone();
        let tx = event_tx.clone();
        reg.set_foreground(
            tcid,
            ForegroundSlot::new(move |r: BackgroundReason| {
                pending.store(true, Ordering::SeqCst);
                let _ = tx.send(ForegroundEvent::Pause(r));
            }),
        );
    }
    std::thread::spawn({
        let handle = handle.clone();
        let tx = event_tx.clone();
        move || {
            let _ = tx.send(ForegroundEvent::Exit(handle.wait()));
        }
    });
    // ProviderSignal exposes a real cancellation subscription. Keep its
    // guard for the whole foreground wait; an already-cancelled signal
    // publishes immediately.
    let _cancel_subscription = ctx.signal().map(|signal| {
        signal.subscribe(Arc::new({
            let tx = event_tx.clone();
            move || {
                let _ = tx.send(ForegroundEvent::Cancel);
            }
        }))
    });
    if ctx_cancelled(ctx) {
        let _ = event_tx.send(ForegroundEvent::Cancel);
    }

    let started = Instant::now();
    let quick_end = started + Duration::from_millis(crate::bg::QUICK_COMPLETION_MS);
    let deadline = started + Duration::from_millis(timeout_ms);
    let mut streaming = false;
    let mut hinted = false;
    #[allow(unused_assignments)] // every loop exit path assigns before break
    let mut outcome: Option<Result<String, String>> = None;

    loop {
        let now = Instant::now();
        // Quick-completion window elapsed: enable the already-subscribed
        // output worker and show the hint. This is a one-shot deadline.
        if !streaming && now >= quick_end {
            streaming = true;
            streamer.start();
            ui::show_background_hint(port.as_ref());
            hinted = true;
            continue;
        }
        // Auto-background timer — every session, print/RPC included: a
        // non-interactive caller gets exactly the interactive behavior.
        // Sending the pause onto the same channel keeps promotion ordering
        // explicit.
        if !pause_pending.load(Ordering::SeqCst) && now >= deadline {
            pause_pending.store(true, Ordering::SeqCst);
            let _ = event_tx.send(ForegroundEvent::Pause(BackgroundReason::Timeout));
        }

        let next_deadline = if !streaming {
            Some(quick_end)
        } else if !pause_pending.load(Ordering::SeqCst) {
            Some(deadline)
        } else {
            None
        };
        let event = match next_deadline {
            Some(at) => event_rx.recv_timeout(at.saturating_duration_since(Instant::now())),
            None => event_rx
                .recv()
                .map_err(|_| std::sync::mpsc::RecvTimeoutError::Disconnected),
        };
        match event {
            Ok(ForegroundEvent::Exit(e)) => {
                lifecycle::finish_foreground_job(reg, &job, e.clone());
                outcome = Some(finish_foreground(&rc, &e, &log_path, session_id, cfg, wsl));
                break;
            }
            Ok(ForegroundEvent::Pause(reason)) => {
                // Preserve the old loop's exit-first rule: if death and a
                // pause race, finish the foreground command rather than
                // manufacturing a background completion notification.
                if let Some(e) = handle.try_wait() {
                    lifecycle::finish_foreground_job(reg, &job, e.clone());
                    outcome = Some(finish_foreground(&rc, &e, &log_path, session_id, cfg, wsl));
                    break;
                }
                lifecycle::promote_to_background(reg, tcid, &job, true);
                let head = match reason {
                    BackgroundReason::Manual => {
                        format!("Command was manually backgrounded by user with ID: {id}.")
                    }
                    BackgroundReason::Steer => format!(
                        "Command was moved to the background with ID: {id} because the user sent a message while it was running."
                    ),
                    BackgroundReason::Timeout => {
                        format!("Command auto-backgrounded after {}s with ID: {id}.", timeout_ms / 1000)
                    }
                };
                let text = format!("{head} Output is being written to: {log_path}\n{NO_WAIT_HINT}");
                outcome = Some(Ok(with_notes(&text, &escalation_notes(&rc))));
                break;
            }
            Ok(ForegroundEvent::Cancel) => {
                // A queued pause deliberately wins: the process must
                // survive into the background.
                if !pause_pending.load(Ordering::SeqCst) {
                    handle.kill();
                }
            }
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                outcome = Some(Err("internal: foreground event channel closed".to_string()));
                break;
            }
        }
    }

    // Deferred cleanup: stop the output worker, clear the hint, and release
    // the foreground slot on every exit path.
    drop(streamer);
    if hinted {
        ui::clear_background_hint(port.as_ref());
    }
    reg.remove_foreground(tcid);

    match outcome {
        Some(Ok(s)) => ToolResult::Text(s),
        Some(Err(e)) => ToolResult::Error(e),
        None => ToolResult::Error("internal: foreground loop ended without a result".to_string()),
    }
}

/// Run-level cancellation (Esc / turn abort) — the `ctx.Done()` equivalent:
/// the run's signal, falling back to request-level cancellation.
fn ctx_cancelled(ctx: &Context) -> bool {
    ctx.signal().map(|s| s.is_cancelled()).unwrap_or(false) || ctx.is_cancelled()
}

/// Classify and shape the result (Go reference `finishForeground` merged
/// with sandbox ops classification — classification reads the merged
/// stdout+stderr log tail instead of a piped stderr; documented divergence).
fn finish_foreground(
    rc: &ResolvedCall,
    e: &crate::bg::Exit,
    log_path: &str,
    session_id: &str,
    _cfg: &Config,
    wsl: bool,
) -> Result<String, String> {
    let mut output = output::read_bounded_tail(log_path, crate::bg::OUTPUT_PREVIEW_CHARS as i64);
    let notes = escalation_notes(rc);

    if crate::policy::is_confined(rc.mode) && !e.killed && e.code != 0 && e.code != -1 {
        let code = e.code;
        // Runner failure first: the command NEVER RAN (init fatal). The rule
        // set follows the job: a `wsl` job's runner is the in-WSL
        // `pig-wsl-runner`, whose fail-closed messages differ from the
        // Windows host runner's cygwin/msys fatals.
        let rules = if wsl {
            &crate::classify::WSL_RULES
        } else {
            &crate::classify::WINDOWS_RULES
        };
        if let Some(fatal) = crate::classify::runner_failure(Some(code), &output, rules) {
            crate::bg::dbg::trace(json!({
                "phase": "runner_failure", "code": code, "fatal": fatal, "log": log_path
            }));
            // No host work on the tool path beyond the synchronous heal: the
            // next bind re-validates under a fresh epoch (runner-failure
            // heal parity).
            Engine::shared().invalidate();
            return Err(format!(
                "SANDBOX_UNAVAILABLE ({}): sandbox runner failed before the command ran: {fatal} \
                 The command was NOT executed — the sandbox re-converges on the next call; \
                 retry the same command.",
                rc.mode
            ));
        }
        // Real denial: record it (arms the denial-first gate) + annotate.
        if crate::classify::denial(Some(code), &output, crate::classify::DENIAL_SIGNATURES) {
            crate::bg::dbg::trace(json!({"phase": "denial", "code": code, "log": log_path}));
            if !session_id.is_empty() {
                crate::escalate::ledger::record(session_id, crate::escalate::ledger::Kind::Command);
            }
            output.push('\n');
            output.push_str(&crate::escalate::denial_marker(rc.mode));
            output.push('\n');
            output.push_str(crate::escalate::escalation_hint_marker());
        }
    }

    // Deliberate kill (Esc, or job teardown): never an error result.
    if e.killed {
        return Ok(with_notes(&output_or_no_output(&output), &notes));
    }
    if e.code != 0 && e.code != -1 {
        if output == "(no output yet)" || output.is_empty() {
            return Err(format!("Command exited with code {}", e.code));
        }
        return Err(with_notes(&output, &notes));
    }
    if e.code == -1 {
        return Err("command failed to run".to_string());
    }
    Ok(with_notes(&output_or_no_output(&output), &notes))
}

fn output_or_no_output(output: &str) -> String {
    if output.is_empty() || output == "(no output yet)" {
        "(no output)".to_string()
    } else {
        output.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // ---- The two definitions ----------------------------------------

    /// The WSL parameter is offered only where WSL is DETECTED: the bash
    /// schema carries `run_in_wsl` (and its description promises it) iff
    /// the path + registry probe says this host has WSL. One signal, both
    /// places — a schema that offered it while the execute path refused
    /// (or hid it while the path accepted it) would be a lie to the model.
    #[test]
    fn bash_schema_offers_run_in_wsl_exactly_when_wsl_is_detected() {
        let def = bash_definition();
        let props = def
            .parameters
            .get("properties")
            .and_then(Value::as_object)
            .expect("an object schema");
        let detected = crate::wsl::detected();
        assert_eq!(
            props.contains_key("run_in_wsl"),
            detected,
            "the parameter appears exactly where WSL is detected"
        );
        assert_eq!(
            def.description.contains("run_in_wsl=true"),
            detected,
            "the description mentions the parameter exactly where it exists"
        );
        // the shared options are always there
        for key in [
            "command",
            "timeout",
            "run_in_background",
            "description",
            "sandbox_permissions",
            "justification",
        ] {
            assert!(props.contains_key(key), "{key} is a bash option");
        }
    }

    /// The PowerShell tool is `bash` minus `run_in_wsl`: the same options
    /// and guidelines, a description that never promises WSL, and the same
    /// argument preparation.
    #[test]
    fn powershell_definition_is_bash_minus_the_wsl_option() {
        let bash = bash_definition();
        let ps = powershell_definition();
        assert_eq!(ps.name, "powershell");
        assert_eq!(ps.label, "PowerShell (sandboxed)");
        let keys = |def: &ToolDefinition| {
            let mut ks: Vec<String> = def
                .parameters
                .get("properties")
                .and_then(Value::as_object)
                .expect("an object schema")
                .keys()
                .cloned()
                .collect();
            ks.sort();
            ks
        };
        let mut bash_keys = keys(&bash);
        bash_keys.retain(|k| k != "run_in_wsl");
        assert_eq!(
            keys(&ps),
            bash_keys,
            "the same options as bash, minus run_in_wsl"
        );
        assert!(
            !ps.description.contains("run_in_wsl"),
            "no WSL promise: {}",
            ps.description
        );
        assert_eq!(
            ps.prompt_guidelines.len(),
            bash.prompt_guidelines.len(),
            "the same guideline set"
        );
        assert!(ps
            .prompt_guidelines
            .iter()
            .all(|g| !g.contains("run_in_wsl")));
        assert_eq!(
            ps.prepare_arguments.is_some(),
            bash.prepare_arguments.is_some(),
            "placeholder stripping applies to both"
        );
    }

    /// `run_in_wsl` belongs to bash: the PowerShell tool REFUSES it rather
    /// than silently ignoring it (a stale or foreign parameter must never
    /// appear to work), and bash passes it through to the detection gate.
    #[test]
    fn run_in_wsl_is_a_bash_option_only() {
        assert!(!wsl_requested(Flavor::Bash, &json!({})).unwrap());
        assert!(wsl_requested(Flavor::Bash, &json!({"run_in_wsl": true})).unwrap());
        assert!(!wsl_requested(Flavor::Bash, &json!({"run_in_wsl": false})).unwrap());
        // absent (or false) is not a refusal — only an ASKED WSL run is
        assert!(!wsl_requested(Flavor::PowerShell, &json!({})).unwrap());
        assert!(!wsl_requested(Flavor::PowerShell, &json!({"run_in_wsl": false})).unwrap());
        let err = wsl_requested(Flavor::PowerShell, &json!({"run_in_wsl": true})).unwrap_err();
        assert!(err.starts_with("REFUSED"), "{err}");
        assert!(err.contains("powershell"), "{err}");
        assert!(err.contains("bash"), "{err}");
        assert!(err.contains("NOT executed"), "{err}");
    }

    // ---- End to end (Windows) ---------------------------------------

    /// A bare (`danger-full-access`) spec for `flavor` — machine-class
    /// tests skip on a host that cannot build one.
    #[cfg(windows)]
    fn bare_spec(
        flavor: Flavor,
        command: &str,
        log: &std::path::Path,
        job: &str,
    ) -> Result<Spec, String> {
        let cwd = std::env::current_dir()
            .expect("cwd")
            .to_string_lossy()
            .into_owned();
        let state = ConvergeState {
            mode: Mode::DangerFullAccess,
            workspace: crate::policy::canonical(&cwd),
            temp: std::env::temp_dir().to_string_lossy().into_owned(),
            extras: vec![],
        };
        build_spec(
            flavor,
            &Mode::DangerFullAccess,
            &cwd,
            command,
            &log.to_string_lossy(),
            &state,
            job,
        )
    }

    /// End to end: a PowerShell command runs, its output lands in the job
    /// log, the flags ride the argv, and the spec carries NO Git-Bash
    /// startup probe (that retry exists for `bash.exe` only).
    #[cfg(windows)]
    #[test]
    fn powershell_runs_and_streams_its_output() {
        use crate::bg::Handle as _;
        let log = std::env::temp_dir().join("pi-powershell-e2e.log");
        let spec = bare_spec(Flavor::PowerShell, "Write-Output PS_E2E_OK", &log, "ps-e2e")
            .expect("spec builds");
        assert!(
            spec.startup.is_none(),
            "only a Windows bash job probes startup"
        );
        assert_eq!(
            spec.argv[5], "-Command",
            "flags first, then -Command: {:?}",
            spec.argv
        );
        assert!(
            spec.argv[1..5]
                .iter()
                .all(|f| powershell::FLAGS.contains(&f.as_str())),
            "the documented flags: {:?}",
            spec.argv
        );
        let h = proc::Handle::start(spec).expect("spawn");
        let exit = h.wait();
        assert_eq!(exit.code, 0, "{exit:?}");
        let body = std::fs::read_to_string(&log).unwrap_or_default();
        assert!(body.contains("PS_E2E_OK"), "payload output: {body:?}");
        let _ = std::fs::remove_file(&log);
    }

    /// The exit-code shim: bash reports a failing native command's REAL
    /// code, and PowerShell must not collapse it to 1 — `cmd /c exit 5`
    /// reports 5, a failed cmdlet reports 1, a success reports 0.
    #[cfg(windows)]
    #[test]
    fn powershell_reports_the_exit_codes_bash_would() {
        use crate::bg::Handle as _;
        let run = |command: &str, job: &str| -> i32 {
            let log = std::env::temp_dir().join(format!("pi-powershell-{job}.log"));
            let spec = bare_spec(Flavor::PowerShell, command, &log, job).expect("spec builds");
            let h = proc::Handle::start(spec).expect("spawn");
            let exit = h.wait();
            let _ = std::fs::remove_file(&log);
            exit.code
        };
        assert_eq!(run("Write-Output ok", "rc-ok"), 0, "a success is 0");
        assert_eq!(
            run("cmd /c exit 5", "rc-native"),
            5,
            "a native code survives the shim"
        );
        assert_eq!(
            run("Get-Item C:\\no-such-pig-test-path", "rc-cmdlet"),
            1,
            "a failed cmdlet is 1"
        );
        assert_eq!(
            run("exit 7", "rc-explicit"),
            7,
            "an explicit exit N is untouched by the shim"
        );
    }

    /// Past the platform ceiling the PowerShell payload moves into a
    /// `.ps1` and the spawn becomes `powershell … -File <file>`; the file
    /// runs, its output lands in the log, and it dies with the job.
    #[cfg(windows)]
    #[test]
    fn powershell_over_long_payload_runs_from_its_ps1_file() {
        use crate::bg::Handle as _;
        let command = format!("{}Write-Output 'PS_FILE_OK'", "# pad\n".repeat(20_000));
        let log = std::env::temp_dir().join("pi-powershell-longcmd.log");
        let spec = bare_spec(Flavor::PowerShell, &command, &log, "ps-long").expect("spec builds");
        assert_eq!(
            spec.argv.len(),
            7,
            "exe + four flags + -File + path: {:?}",
            spec.argv
        );
        assert_eq!(spec.argv[5], "-File", "the script form: {:?}", spec.argv);
        assert!(
            spec.argv[6].ends_with(".ps1"),
            "a PowerShell script: {}",
            spec.argv[6]
        );
        let script = spec.cleanup[0].clone();
        assert!(
            script.is_file(),
            "the payload script exists before the spawn"
        );

        let h = proc::Handle::start(spec).expect("spawn");
        let exit = h.wait();
        assert_eq!(exit.code, 0, "the script payload must run: {exit:?}");
        let body = std::fs::read_to_string(&log).unwrap_or_default();
        assert!(body.contains("PS_FILE_OK"), "payload output: {body:?}");

        // the file dies with the job (its own exit cell, best-effort)
        let deadline = Instant::now() + Duration::from_secs(2);
        while script.exists() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(!script.exists(), "the payload script is gone with the job");
        let _ = std::fs::remove_file(&log);
    }

    /// End to end, CONFINED: a PowerShell job takes the same request path
    /// as bash. Skipped — not failed — when this host cannot build or
    /// start one (no `bash.exe`, no working mxc backend): the machine-class
    /// style of the smoke matrix.
    #[cfg(windows)]
    #[test]
    fn powershell_runs_under_the_confined_request() {
        use crate::bg::Handle as _;
        let cwd = std::env::current_dir()
            .expect("cwd")
            .to_string_lossy()
            .into_owned();
        let log = std::env::temp_dir().join("pi-powershell-confined.log");
        let state = ConvergeState {
            mode: Mode::WorkspaceWrite,
            workspace: crate::policy::canonical(&cwd),
            temp: std::env::temp_dir().to_string_lossy().into_owned(),
            extras: vec![],
        };
        let spec = match build_spec(
            Flavor::PowerShell,
            &Mode::WorkspaceWrite,
            &cwd,
            "Write-Output PS_CONF_OK",
            &log.to_string_lossy(),
            &state,
            "ps-conf",
        ) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("SKIP: no shell/runner on this host: {e}");
                return;
            }
        };
        let req = spec.request.as_ref().expect("confined request");
        assert!(
            req.command.contains("-Command"),
            "the confined line carries the command: {}",
            req.command
        );
        let h = match proc::Handle::start(spec) {
            Ok(h) => h,
            Err(e) => {
                eprintln!("SKIP: no working confined runner on this host: {e}");
                return;
            }
        };
        let exit = h.wait();
        assert_eq!(
            exit.code, 0,
            "the confined PowerShell job must run: {exit:?}"
        );
        let body = std::fs::read_to_string(&log).unwrap_or_default();
        assert!(body.contains("PS_CONF_OK"), "payload output: {body:?}");
        let _ = std::fs::remove_file(&log);
    }

    /// GH_TOKEN injection is scoped to workspace-write: read-only spawns
    /// stay tokenless, and danger-full-access (bare) needs no injection
    /// because wincred is readable outside the container.
    /// The 5-minute cap refuses an over-long FOREGROUND timeout, allows the
    /// cap itself and anything under it, and never touches background calls.
    #[test]
    fn foreground_timeout_above_five_minutes_is_refused() {
        let cap_ms = MAX_FOREGROUND_TIMEOUT_SECS * 1000;
        // over the cap → refused, with an actionable message
        let err = check_foreground_timeout(false, cap_ms + 1).expect_err("301s must refuse");
        assert!(err.contains("REFUSED"), "{err}");
        assert!(err.contains("run_in_background=true"), "{err}");
        // at or under the cap → allowed (boundary inclusive)
        assert!(
            check_foreground_timeout(false, cap_ms).is_ok(),
            "exactly 300s allowed"
        );
        assert!(
            check_foreground_timeout(false, 45_000).is_ok(),
            "default 45s allowed"
        );
        // background is exempt at any timeout
        assert!(
            check_foreground_timeout(true, u64::MAX).is_ok(),
            "background exempt"
        );
    }

    #[test]
    fn gh_token_injection_is_workspace_write_only() {
        // Machine-class claim: building a spec needs a shell this host's
        // extension accepts (on Windows: a resolvable `bash.exe`).
        if let Err(e) = shell::resolve() {
            eprintln!("SKIP: no shell/runner on this host: {e}");
            return;
        }
        let _t = crate::runner::creds::ENV_TEST_MU
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        std::env::set_var("GH_TOKEN", "gate-test-token");
        let state = |mode: Mode| ConvergeState {
            mode,
            workspace: crate::policy::canonical(r"C:\ws"),
            temp: std::env::temp_dir().to_string_lossy().into_owned(),
            extras: vec![],
        };
        let build = |mode: Mode| {
            build_spec(
                Flavor::Bash,
                &mode,
                r"C:\ws",
                "echo hi",
                "gate-test.log",
                &state(mode),
                "bg-gate",
            )
            .expect("spec builds")
        };

        let ww = build(Mode::WorkspaceWrite);
        assert!(
            ww.env_extra
                .iter()
                .any(|(k, v)| k == "GH_TOKEN" && v == "gate-test-token"),
            "workspace-write carries the token: {:?}",
            ww.env_extra
        );

        let ro = build(Mode::Readonly);
        assert!(
            !ro.env_extra.iter().any(|(k, _)| k == "GH_TOKEN"),
            "read-only must stay tokenless"
        );

        let df = build(Mode::DangerFullAccess);
        assert!(
            !df.env_extra.iter().any(|(k, _)| k == "GH_TOKEN"),
            "bare needs no injection (wincred works natively)"
        );

        std::env::remove_var("GH_TOKEN");
    }

    // ---- MSYS startup handshake (docs/MSYS_DLL_INIT_RETRY.md) ----------

    /// Eligibility is exactly "a `bash.exe` on Windows": the handshake is
    /// instrumented for any Windows bash spawn, and NOTHING about which
    /// bash it is or how old decides it — a shell that cannot start is what
    /// the retry reports (naming the minimum Git Bash). The WSL launcher
    /// never reaches here: shell resolution refuses it with its own error
    /// (see `runner::shell`).
    #[cfg(windows)]
    #[test]
    fn only_a_windows_bash_exe_is_handshake_eligible() {
        // Git for Windows, in any of its layouts
        assert!(startup_probe_eligible(r"C:\Program Files\Git\bin\bash.exe"));
        assert!(startup_probe_eligible(
            r"C:\Program Files\Git\usr\bin\bash.exe"
        ));
        assert!(startup_probe_eligible(
            r"C:\Program Files\Git\mingw64\bin\bash.exe"
        ));
        // other MSYS-family shells are equally eligible — there is no
        // structural gate anymore
        assert!(startup_probe_eligible(r"C:\msys64\usr\bin\bash.exe"));
        assert!(startup_probe_eligible(r"C:\cygwin64\bin\bash.exe"));
        // not bash, or not a Windows executable
        assert!(!startup_probe_eligible(r"C:\Program Files\Git\cmd\git.exe"));
        assert!(!startup_probe_eligible(r"C:\tools\brush.exe"));
        assert!(!startup_probe_eligible(r"C:\tools\zsh.exe"));
        assert!(
            !startup_probe_eligible("/usr/bin/bash"),
            "a Unix path is never eligible"
        );
    }

    #[cfg(not(windows))]
    #[test]
    fn non_windows_hosts_never_use_the_msys_handshake() {
        assert!(!startup_probe_eligible("/bin/bash"));
        assert!(!startup_probe_eligible(
            r"C:\Program Files\Git\bin\bash.exe"
        ));
    }

    /// `apply_startup_handshake` is safe to call unconditionally: it acts
    /// only on a `[shell, -c, payload]` line whose shell is a Windows
    /// `bash.exe` — the shape gate, which PowerShell's argv and Unix paths
    /// never pass — and then it instruments the payload, attaches the probe
    /// with the full attempt budget, and suppresses the pre-marker hooks.
    #[test]
    fn startup_handshake_is_shape_gated_and_instruments_the_payload() {
        let spec_of = |argv: &[&str]| Spec {
            argv: argv.iter().map(|s| (*s).to_string()).collect(),
            cwd: "/".to_string(),
            env_extra: Vec::new(),
            log_path: "/tmp/pi-handshake.log".to_string(),
            request: None,
            startup: None,
            cleanup: Vec::new(),
        };

        // PowerShell's line: untouched — that is what makes the call
        // unconditional in the spec builder and in the smoke suite
        let mut ps = spec_of(&["powershell.exe", "-NoProfile", "-Command", "x"]);
        assert!(!apply_startup_handshake(&mut ps, "job-ps"));
        assert!(ps.startup.is_none());
        assert_eq!(ps.argv[3], "x");
        assert!(!ps.env_extra.iter().any(|(k, _)| k == "BASH_ENV"));

        // a Unix bash path is never eligible
        let mut unix = spec_of(&["/bin/bash", "-c", "x"]);
        assert!(!apply_startup_handshake(&mut unix, "job-unix"));
        assert!(unix.startup.is_none());
        assert_eq!(unix.argv[2], "x");

        // not a `-c` line at all (short-circuits before any indexing)
        let mut odd = spec_of(&["bash.exe", "-c"]);
        assert!(!apply_startup_handshake(&mut odd, "job-odd"));
        assert!(odd.startup.is_none());

        // the eligible line: instrumented, probed, hooks suppressed
        #[cfg(windows)]
        {
            let mut ok = spec_of(&[r"C:\Program Files\Git\bin\bash.exe", "-c", "echo hi"]);
            assert!(apply_startup_handshake(&mut ok, "job-ok"));
            let payload = &ok.argv[2];
            assert!(
                payload.starts_with("printf '\\036PIG_BASH_READY:job-ok-"),
                "{payload}"
            );
            assert!(payload.ends_with("; echo hi"), "{payload}");
            let probe = ok.startup.as_ref().expect("probe attached");
            assert_eq!(probe.max_attempts, STARTUP_MAX_ATTEMPTS);
            let tok = payload
                .split("PIG_BASH_READY:")
                .nth(1)
                .and_then(|s| s.split("\\036").next())
                .expect("token in payload");
            assert_eq!(
                probe.marker,
                startup_marker(tok),
                "the probe waits for exactly this payload's marker"
            );
            for hook in ["BASH_ENV", "ENV"] {
                assert!(
                    ok.env_extra.iter().any(|(k, v)| k == hook && v.is_empty()),
                    "{hook} suppressed"
                );
            }
        }
    }

    #[test]
    fn handshake_payload_is_a_builtin_prefix_on_the_same_line() {
        let tok = "bg-7-0123456789abcdef";
        assert_eq!(
            instrumented_payload(tok, "echo hi"),
            "printf '\\036PIG_BASH_READY:bg-7-0123456789abcdef\\036\\n' >&2 || exit 96; echo hi"
        );
        // multi-line payloads keep their line numbers (prefix is one line)
        let multi = instrumented_payload(tok, "echo one\necho two");
        assert_eq!(multi.matches('\n').count(), 1, "no line added: {multi:?}");
        assert!(multi.ends_with("; echo one\necho two"));
        // the marker the pump must find is exactly what printf emits
        assert_eq!(
            startup_marker(tok),
            b"\x1ePIG_BASH_READY:bg-7-0123456789abcdef\x1e\n".to_vec()
        );
    }

    #[test]
    fn handshake_tokens_are_shell_safe_and_job_unique() {
        let a = startup_token("bg-42");
        let b = startup_token("bg-42");
        assert!(a.starts_with("bg-42-"), "{a}");
        assert_ne!(a, b, "two jobs never share a token");
        assert!(
            a.chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.')),
            "shell-safe: {a}"
        );
        // an odd job id still yields a shell-safe token (single quotes only)
        let odd = startup_token("job id/with'quote");
        assert!(
            odd.chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.')),
            "{odd}"
        );
        assert!(odd.starts_with("job_id_with_quote-"), "{odd}");
    }

    /// The full wiring for the eligible case: instrumented payload carried by
    /// the REQUEST (not just the spec), a matching probe, and the pre-marker
    /// startup hooks suppressed. Skipped — not failed — when this machine
    /// has no `bash.exe` or no resolvable shell.
    #[test]
    fn confined_bash_job_gets_the_probe_and_the_instrumented_request() {
        if !cfg!(windows) {
            return; // the handshake exists for Windows bash spawns only
        }
        let Ok(shell) = shell::resolve() else {
            eprintln!("SKIP: no shell resolved");
            return;
        };
        if !startup_probe_eligible(&shell) {
            eprintln!("SKIP: no bash.exe on this host ({shell})");
            return;
        }
        let state = ConvergeState {
            mode: Mode::WorkspaceWrite,
            workspace: crate::policy::canonical(r"C:\ws"),
            temp: std::env::temp_dir().to_string_lossy().into_owned(),
            extras: vec![],
        };
        let spec = build_spec(
            Flavor::Bash,
            &Mode::WorkspaceWrite,
            r"C:\ws",
            "echo hi",
            "probe-wire.log",
            &state,
            "bg-99",
        )
        .expect("spec builds");

        let probe = spec
            .startup
            .as_ref()
            .expect("a Windows bash job must carry the probe");
        assert_eq!(
            probe.max_attempts, STARTUP_MAX_ATTEMPTS,
            "initial attempt + two retries"
        );

        let payload = &spec.argv[2];
        assert!(
            payload.starts_with("printf '\\036PIG_BASH_READY:"),
            "builtin handshake prefix: {payload}"
        );
        assert!(
            payload.ends_with("; echo hi"),
            "payload preserved: {payload}"
        );
        assert!(spec.cleanup.is_empty(), "a payload that fits owns no file");

        // the probe's marker is exactly the bytes the payload will emit
        let tok = payload
            .split("PIG_BASH_READY:")
            .nth(1)
            .and_then(|s| s.split("\\036").next())
            .expect("token in payload");
        assert!(tok.starts_with("bg-99-"), "job-unique token: {tok}");
        assert_eq!(probe.marker, startup_marker(tok));

        // the request (what actually spawns) carries the instrumented argv
        let req = spec.request.expect("confined request");
        assert!(
            req.command.contains("PIG_BASH_READY"),
            "request built after instrumentation: {}",
            req.command
        );
        assert!(req.command.contains("echo hi"), "payload intact");

        // pre-marker startup hooks are suppressed for this job
        for hook in ["BASH_ENV", "ENV"] {
            assert!(
                spec.env_extra
                    .iter()
                    .any(|(k, v)| k == hook && v.is_empty()),
                "{hook} must be suppressed: {:?}",
                spec.env_extra
            );
        }
    }

    /// The ineligible cases keep the plain payload and no probe — the retry
    /// machinery must stay invisible to them.
    #[test]
    fn ineligible_jobs_keep_the_plain_payload() {
        // Machine-class claim: a spec needs a shell this host accepts.
        if let Err(e) = shell::resolve() {
            eprintln!("SKIP: no shell/runner on this host: {e}");
            return;
        }
        let state = |mode: Mode| ConvergeState {
            mode,
            workspace: crate::policy::canonical(r"C:\ws"),
            temp: std::env::temp_dir().to_string_lossy().into_owned(),
            extras: vec![],
        };
        // danger-full-access is bare: no probe, no instrumentation
        let bare = build_spec(
            Flavor::Bash,
            &Mode::DangerFullAccess,
            r"C:\ws",
            "echo hi",
            "ineligible-bare.log",
            &state(Mode::DangerFullAccess),
            "bg-bare",
        )
        .expect("spec builds");
        assert!(bare.startup.is_none(), "bare never probes");
        assert_eq!(bare.argv[2], "echo hi", "payload untouched");
        assert!(bare.request.is_none(), "bare takes no request");
        assert!(bare.cleanup.is_empty(), "a payload that fits owns no file");
        assert!(
            !bare.env_extra.iter().any(|(k, _)| k == "BASH_ENV"),
            "no hook suppression without a probe"
        );
    }

    /// Past the Windows command-line ceiling the payload moves into a
    /// script file and the spawn becomes `bash <file>` — for BOTH spawn
    /// shapes. The file carries exactly the bytes `-c` would have run (the
    /// startup-handshake prefix included), the request is rebuilt from the
    /// rewritten argv, and the file is registered for cleanup.
    #[cfg(windows)]
    #[test]
    fn over_long_payload_moves_into_a_script_file() {
        // Machine-class claim: a spec needs a shell this host accepts.
        if let Err(e) = shell::resolve() {
            eprintln!("SKIP: no shell/runner on this host: {e}");
            return;
        }
        let state = |mode: Mode| ConvergeState {
            mode,
            workspace: crate::policy::canonical(r"C:\ws"),
            temp: std::env::temp_dir().to_string_lossy().into_owned(),
            extras: vec![],
        };
        // 45,000 chars — comfortably over the trigger
        let huge = "echo long-line ".repeat(3_000);
        assert!(
            huge.encode_utf16().count() > request::WINDOWS_CMDLINE_TRIGGER,
            "the test payload must overflow the ceiling"
        );

        // bare (danger-full-access): the payload leaves the command line,
        // the shell stays, and nothing else about the spec changes
        let bare = build_spec(
            Flavor::Bash,
            &Mode::DangerFullAccess,
            r"C:\ws",
            &huge,
            "long-bare.log",
            &state(Mode::DangerFullAccess),
            "../long job/bare",
        )
        .expect("spec builds");
        assert_eq!(
            bare.argv.len(),
            2,
            "the payload left the command line: {:?}",
            bare.argv
        );
        assert!(bare.request.is_none(), "a bare job still takes no request");
        assert_eq!(bare.cleanup.len(), 1, "exactly one owned file");
        let path = bare.cleanup[0].clone();
        assert_eq!(
            bare.argv[1],
            path.to_string_lossy().replace('\\', "/"),
            "argv points at the script, in the form bash opens"
        );
        assert!(
            path.starts_with(payload::script_dir()),
            "inside the scripts dir: {}",
            path.display()
        );
        assert_eq!(
            path.file_name().unwrap().to_string_lossy(),
            ".._long_job_bare.sh",
            "the job id only ever becomes a file name"
        );
        let body = std::fs::read_to_string(&path).expect("payload script readable");
        assert_eq!(
            body, huge,
            "the file carries exactly what -c would have run"
        );
        let _ = std::fs::remove_file(&path);

        // confined: the request is rebuilt from the rewritten argv, so the
        // line that reaches CreateProcessW is short again
        let conf = build_spec(
            Flavor::Bash,
            &Mode::WorkspaceWrite,
            r"C:\ws",
            &huge,
            "long-conf.log",
            &state(Mode::WorkspaceWrite),
            "bg-long-conf",
        )
        .expect("spec builds");
        assert_eq!(
            conf.argv.len(),
            2,
            "the payload left the command line: {:?}",
            conf.argv
        );
        assert!(
            conf.startup.is_none() || startup_probe_eligible(&conf.argv[0]),
            "probe shape intact"
        );
        let req = conf.request.as_ref().expect("confined request");
        assert!(
            req.command.contains(".sh"),
            "the request runs the script: {}",
            req.command
        );
        assert!(
            request::command_line(&conf.argv).encode_utf16().count()
                < request::WINDOWS_CMDLINE_TRIGGER,
            "the joined line is short again: {}",
            conf.argv[1]
        );
        let cpath = conf.cleanup[0].clone();
        assert_eq!(conf.argv[1], cpath.to_string_lossy().replace('\\', "/"));
        let body = std::fs::read_to_string(&cpath).expect("payload script readable");
        if startup_probe_eligible(&conf.argv[0]) {
            assert!(conf.startup.is_some(), "the probe travels with the job");
            assert!(
                body.starts_with("printf '\\036PIG_BASH_READY:"),
                "the file carries the instrumented payload: {:?}",
                &body[..body.len().min(64)]
            );
        } else {
            assert_eq!(body, huge, "plain payload otherwise");
        }
        let _ = std::fs::remove_file(&cpath);
    }

    /// End to end: an over-long payload really RUNS from its script file —
    /// the shell opens the forward-slash path, executes the bytes `-c`
    /// would have executed, and the file is gone once the job exits.
    #[cfg(any(windows, target_os = "linux"))]
    #[test]
    fn over_long_payload_runs_from_its_script_file() {
        use crate::bg::Handle as _;
        // Machine-class claim: a spec needs a shell this host accepts.
        if let Err(e) = shell::resolve() {
            eprintln!("SKIP: no shell/runner on this host: {e}");
            return;
        }
        // ~180 KiB of comments (no output) + the one line that proves it ran:
        // over both the Windows and Linux triggers; nothing else changes.
        let command = format!("{}echo SCRIPT_FILE_OK", "# pad\n".repeat(20_000));
        let cwd = std::env::current_dir()
            .expect("cwd")
            .to_string_lossy()
            .into_owned();
        let log = std::env::temp_dir().join("pi-bash-longcmd.log");
        let state = ConvergeState {
            mode: Mode::DangerFullAccess,
            workspace: crate::policy::canonical(&cwd),
            temp: std::env::temp_dir().to_string_lossy().into_owned(),
            extras: vec![],
        };
        let spec = build_spec(
            Flavor::Bash,
            &Mode::DangerFullAccess,
            &cwd,
            &command,
            &log.to_string_lossy(),
            &state,
            "long-run",
        )
        .expect("spec builds");
        assert_eq!(
            spec.argv.len(),
            2,
            "the payload left the command line: {:?}",
            spec.argv
        );
        let script = spec.cleanup[0].clone();
        assert!(
            script.is_file(),
            "the payload script exists before the spawn"
        );

        let h = proc::Handle::start(spec).expect("spawn");
        let exit = h.wait();
        assert_eq!(exit.code, 0, "the script payload must run: {exit:?}");
        let body = std::fs::read_to_string(&log).unwrap_or_default();
        assert!(body.contains("SCRIPT_FILE_OK"), "payload output: {body:?}");

        // and the file dies with the job (its own exit cell, best-effort)
        let deadline = Instant::now() + Duration::from_secs(2);
        while script.exists() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(!script.exists(), "the payload script is gone with the job");
        let _ = std::fs::remove_file(&log);
    }

    /// End to end, CONFINED and READ-ONLY: an over-long payload runs from
    /// its script file under the real request. Read-only is the
    /// interesting half — on Linux the broad-read list deliberately
    /// excludes `/tmp` (where the script lives), so only the explicit
    /// file grant (`payload::grant_script_read`) lets the confined child
    /// open it. Skipped with a notice when this host has no shell or no
    /// working mxc backend (the smoke matrix's machine-class style).
    #[cfg(any(windows, target_os = "linux"))]
    #[test]
    fn over_long_confined_readonly_payload_runs() {
        use crate::bg::Handle as _;
        // ~140 KiB: over BOTH ceilings (the Windows joined line and
        // Linux's per-argument MAX_ARG_STRLEN)
        let command = format!("{}echo SCRIPT_RO_OK", "# pad\n".repeat(20_000));
        let cwd = std::env::current_dir()
            .expect("cwd")
            .to_string_lossy()
            .into_owned();
        let log = std::env::temp_dir().join("pi-bash-longcmd-ro.log");
        let state = ConvergeState {
            mode: Mode::Readonly,
            workspace: crate::policy::canonical(&cwd),
            temp: std::env::temp_dir().to_string_lossy().into_owned(),
            extras: vec![],
        };
        let spec = match build_spec(
            Flavor::Bash,
            &Mode::Readonly,
            &cwd,
            &command,
            &log.to_string_lossy(),
            &state,
            "long-ro",
        ) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("SKIP: no shell/runner on this host: {e}");
                return;
            }
        };
        assert_eq!(
            spec.argv.len(),
            2,
            "the payload left the command line: {:?}",
            spec.argv
        );
        let script = spec.cleanup[0].clone();
        assert!(
            script.is_file(),
            "the payload script exists before the spawn"
        );

        // The request must let the confined child READ the script: either
        // an existing root covers it (Windows `C:\`) or the explicit
        // read-only file grant does (Linux read-only: `/tmp` is not in
        // the broad-read list).
        let req = spec.request.as_ref().expect("confined request");
        let fs = req.filesystem.as_ref().expect("fs policy");
        let script_s = script.to_string_lossy().replace('\\', "/");
        let covers = |root: &String| {
            let root = root.replace('\\', "/");
            script_s == root
                || (script_s.starts_with(&root)
                    && (root.ends_with('/') || script_s[root.len()..].starts_with('/')))
        };
        assert!(
            fs.readonly_paths
                .iter()
                .chain(fs.readwrite_paths.iter())
                .any(covers),
            "the request must grant read access to the script: {script_s} (ro: {:?}, rw: {:?})",
            fs.readonly_paths,
            fs.readwrite_paths
        );

        let h = match proc::Handle::start(spec) {
            Ok(h) => h,
            Err(e) => {
                // machine-class: no working confined runner here (mxc /
                // bwrap missing) — the smoke matrix skips the same way
                eprintln!("SKIP: no working confined runner on this host: {e}");
                return;
            }
        };
        let exit = h.wait();
        let body = std::fs::read_to_string(&log).unwrap_or_default();
        assert_eq!(
            exit.code, 0,
            "the confined read-only job must run its script file: {exit:?} log={body}"
        );
        assert!(body.contains("SCRIPT_RO_OK"), "payload output: {body:?}");

        // cleanup lifecycle: the file dies with the job
        let deadline = Instant::now() + Duration::from_secs(2);
        while script.exists() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(!script.exists(), "the payload script is gone with the job");
        let _ = std::fs::remove_file(&log);
    }
}
