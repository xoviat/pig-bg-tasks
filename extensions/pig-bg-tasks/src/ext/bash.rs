//! Port of `internal/tools/bash.go` — the composed bash tool: bg semantics
//! (run_in_background, quick window, auto-background, steering,
//! notifications) × sandbox semantics (modes, escalation, confinement,
//! denial classification). One definition, one execute path — every spawn
//! is confined exactly like every other.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::bg::registry::{ForegroundSlot, Registry};
use crate::bg::{lifecycle, output, ui, BackgroundReason, Handle as _};
use pig_sdk::{Context, ToolDefinition, ToolResult};
use crate::policy::{config::Config, Mode};
use crate::runner::converge::{Engine, State as ConvergeState};
use crate::runner::proc::{self, Spec};
use crate::runner::{ErrUnavailable, request, select, shell};
use serde_json::{Value, json};

use crate::ext::resolve::{config_for, escalation_notes, install_notifier, resolve_call, strip_escalation_placeholders, ResolvedCall};

pub const NO_WAIT_HINT: &str = "next_step: You will be automatically notified when it completes — do NOT wait, poll, or call bg_output to wait on it; continue with your current work.";

const SANDBOX_NOTE: &str = "Sandbox: confined to the current mode; workspace-write already allows the workspace, the temp dir, and the default home dirs (~/go, ~/.cargo, ~/.rustup, and on Windows ~/AppData/Local/Packages). Unless retrying a denial, omit these fields or send JSON null.";

const ENV_REDIRECT_GUIDELINE: &str = "Never work around the sandbox by relocating global cache/data directories into the workspace — no environment-variable overrides (XDG_CACHE_HOME, XDG_DATA_HOME, HOME, UV_CACHE_DIR, PIP_CACHE_DIR, npm_config_cache, PNPM_HOME, YARN_CACHE_FOLDER, CARGO_HOME, GOPATH, ...), no cache-relocating tool flags (--cache-dir, --store-dir, --cache), and no config files that do the same — unless the user explicitly asked for exactly that relocation. Run tools unmodified — including on the escalated retry: when their real global write is denied, retry that same call with escalation rather than adding a relocation.";

const ESCALATION_GUIDELINE: &str = "When a sandbox denial marker appears, you may retry the exact same call once with sandbox_permissions (the narrowest wider mode that suffices) plus justification; the user is asked to approve and may attach a reason when denying. Never send escalation fields before a denial — such requests are ignored and the call runs confined. If denied or unavailable, stop and explain instead of working around it.";

const BG_GUIDELINE1: &str =
    "Use bash with run_in_background=true when a command is expected to run for a long time (dev servers, watchers, long builds). Foreground timeouts above 5 minutes (300 s) are refused — a long-running command must start in the background.";
const BG_GUIDELINE2: &str = "After starting a background command, do NOT wait on it or poll its output — you will be automatically notified when it completes; continue with other work or return control to the user.";
const BG_GUIDELINE3: &str = "Never block the turn with a bare `sleep N` or a long foreground polling loop. If a readiness gate is truly unavoidable (e.g. wait for a server to print READY before running tests), use a bounded foreground poll with a short timeout (e.g. `timeout 30 bash -c 'until grep -q READY log; do sleep 0.5; done'`) — it auto-backgrounds at the timeout and you will be notified.";
const BG_GUIDELINE4: &str = "Check background task status with bg_list; read a task's output with bg_output (a non-blocking snapshot); stop one with bg_stop.";

/// The foreground timeout cap: a call WITHOUT `run_in_background` may not
/// ask for more than 5 minutes of foreground waiting. Above this the tool
/// refuses (fail-closed, nothing executes) and points at
/// `run_in_background=true` — a foreground block this long stalls the turn,
/// and in print/RPC mode there is no auto-background to save it.
pub const MAX_FOREGROUND_TIMEOUT_SECS: u64 = 5 * 60;

/// The single composed bash tool.
pub fn bash_definition() -> ToolDefinition {
    let log_dir = std::env::temp_dir().join("pi-bg-tasks");
    let mut def = ToolDefinition::new(
        "bash",
        "Bash (sandboxed)",
        format!(
            "Run a bash command. Long-running commands auto-background after the timeout. \
             Set run_in_background=true to start in the background immediately (foreground timeouts \
             above 5 minutes are refused). \
             Set run_in_wsl=true to run the command inside Windows Subsystem for Linux under the same \
             sandbox policy (Windows hosts only). \
             Use Ctrl+Shift+B or /bg to manually background a running command.\n\n{SANDBOX_NOTE}"
        ),
        json!({
            "type": "object",
            "properties": {
                "command": {"type": "string", "description": "Shell command to run"},
                "timeout": {"type": "number", "description": format!("Timeout in seconds (default: 45). Foreground calls (no run_in_background) are refused above {MAX_FOREGROUND_TIMEOUT_SECS} s (5 minutes) — use run_in_background=true for longer runs. A foreground command past the timeout auto-backgrounds instead of dying.")},
                "run_in_background": {"type": "boolean", "description": format!("Set to true to run this command in the background immediately. Output is saved to {}/<taskId>.log.", log_dir.display())},
                "run_in_wsl": {"type": "boolean", "description": "Windows only: run this command inside WSL (Windows Subsystem for Linux) under the SAME sandbox policy — mxc applies it inside the distro, so there is still exactly one confinement. First use installs the toolchain (and, for danger-full-access, a passwordless sudo so `sudo apt-get install` works in the job) and compiles the plugin's WSL runner from source INSIDE the job (that setup counts as part of the job time and dies with the job). Refused on non-Windows hosts."},
                "description": {"type": "string", "description": "Short description of what this command does"},
                "sandbox_permissions": {
                    "anyOf": [{"const": "workspace-write"}, {"const": "danger-full-access"}, {"type": "null"}],
                    "description": "Escalation: ONLY valid when retrying a command that just returned a sandbox denial. Narrowest wider mode that suffices; requires justification."
                },
                "justification": {
                    "anyOf": [{"type": "string"}, {"type": "null"}],
                    "description": "One-sentence reason for the escalation; shown to the user in the approval prompt."
                }
            }
        }),
        bash_execute,
    );
    def.prompt_snippet = Some(
        "Run shell commands; long-running commands auto-background, or use run_in_background=true"
            .into(),
    );
    def.prompt_guidelines = vec![
        BG_GUIDELINE1.into(),
        BG_GUIDELINE2.into(),
        BG_GUIDELINE3.into(),
        BG_GUIDELINE4.into(),
        ENV_REDIRECT_GUIDELINE.into(),
        ESCALATION_GUIDELINE.into(),
    ];
    def.prepare_arguments = Some(Box::new(strip_escalation_placeholders));
    def
}

/// The composed execute path.
fn bash_execute(ctx: &Context, params: Value) -> ToolResult {
    let command = params.get("command").and_then(Value::as_str).unwrap_or("").to_string();
    if lifecycle::is_blank_command(&command) {
        return ToolResult::Error("Command is empty.".to_string());
    }
    let cwd = ctx.cwd().to_string();
    if let Err(e) = lifecycle::require_existing_cwd(&cwd) {
        return ToolResult::Error(e);
    }
    let reg = Registry::shared();
    let port = install_notifier(ctx);
    if let Err(e) = lifecycle::assert_job_slot(reg) {
        return ToolResult::Error(e);
    }
    let cfg = config_for(ctx);

    let run_bg = params.get("run_in_background").and_then(Value::as_bool).unwrap_or(false);
    let wsl = params.get("run_in_wsl").and_then(Value::as_bool).unwrap_or(false);
    let desc = params.get("description").and_then(Value::as_str).unwrap_or("").to_string();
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

    // `wsl` is a Windows-host feature — refused BEFORE resolve_call, like the
    // timeout cap, so a refused call consumes nothing (no ledger entry, no
    // convergence, no spawn).
    if wsl && !crate::wsl::supported() {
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
    let log_path = crate::bg::registry::log_path_for(&id).to_string_lossy().into_owned();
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
        build_spec(&rc.mode, &cwd, &command, &log_path, &converged, &id)
    } {
        Ok(s) => s,
        Err(e) => {
            crate::bg::dbg::trace(json!({
                "phase": "refused", "id": id, "mode": rc.mode.as_str(), "cwd": cwd,
                "wsl": wsl, "err": e
            }));
            return ToolResult::Error(e); // fail-closed: confined construction refuses
        }
    };
    crate::bg::dbg::trace(json!({
        "phase": "start", "id": id, "mode": rc.mode.as_str(),
        "confined": crate::policy::is_confined(rc.mode),
        "epoch": Engine::shared().snapshot().epoch,
        "shell": spec.argv[0], "bg": run_bg, "wsl": wsl, "cwd": cwd, "log": log_path
    }));

    let notes = escalation_notes(&rc);
    let tcid = ctx.tool_call_id().unwrap_or("").to_string();

    if run_bg {
        let h = match proc::Handle::start(spec) {
            Ok(h) => h,
            Err(e) => {
                crate::bg::dbg::trace(json!({"phase": "start_error", "id": id, "bg": true, "err": e}));
                return ToolResult::Error(format!(
                    "failed to start background command: {e}{}",
                    start_hint(wsl)
                ));
            }
        };
        let job =
            reg.new_running_job(&id, &command, Some(Arc::new(h)), &log_path, &tcid, &desc, true);
        lifecycle::start_background_job(reg, &job, true);
        let text = format!(
            "Command running in background with ID: {id}. Output is being written to: {log_path}\n{NO_WAIT_HINT}"
        );
        return ToolResult::Text(with_notes(&text, &notes));
    }

    run_foreground(
        ctx, reg, &port, spec, rc, id, command, log_path, timeout_ms, &cfg, &session_id, &tcid,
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

/// Assemble the spawn: resolved shell, log path, and — for confined modes —
/// the bound epoch's policy. No host work, never blocks (convergence already
/// happened). Every failure REFUSES the command (fail-closed, never bare).
///
/// `job_id` seeds the startup handshake token for the eligible (Windows Git
/// Bash, confined) case and names the payload script when an over-long
/// command moves into a file; it is unused otherwise.
fn build_spec(
    mode: &Mode,
    cwd: &str,
    command: &str,
    log_path: &str,
    converged: &ConvergeState,
    job_id: &str,
) -> Result<Spec, String> {
    let shell = match shell::resolve() {
        Ok(s) => s,
        Err(e) => {
            if crate::policy::is_confined(*mode) {
                return Err(ErrUnavailable { detail: e }.to_string());
            }
            return Err(e);
        }
    };
    let mut spec = Spec {
        argv: vec![shell, "-c".to_string(), command.to_string()],
        cwd: cwd.to_string(),
        // gh-CLI fix: MXC blocks wincred in-container (ERROR_ACCESS_DENIED on
        // every CredRead), so gh sends no token → 401. Inject GH_TOKEN (host
        // env, else host-side keyring read) for workspace-write ONLY —
        // read-only stays tokenless; danger-full-access runs bare where
        // wincred works natively (no injection needed).
        env_extra: if *mode == Mode::WorkspaceWrite {
            crate::runner::creds::gh_token_env()
        } else {
            Vec::new()
        },
        log_path: log_path.to_string(),
        request: None,
        startup: None,
        cleanup: Vec::new(),
    };
    if !crate::policy::is_confined(*mode) {
        // danger-full-access: bare (explicit escape hatch) — but a bare
        // Windows spawn still builds its own CreateProcess line from argv,
        // so the command-line ceiling applies to it exactly as it does to a
        // confined one.
        move_payload_into_script(&mut spec, job_id)?;
        return Ok(spec);
    }
    if select(0).kind == crate::runner::Kind::Unavailable {
        return Err(ErrUnavailable { detail: String::new() }.to_string());
    }

    // Pre-start handshake + bounded retry for a Windows Git Bash job — the
    // ONLY place that decides eligibility (docs/MSYS_DLL_INIT_RETRY.md):
    // confined host spawn, `[shell, -c, payload]` shape (this is exactly the
    // argv built above), and this host's Git Bash. Everything else — bare,
    // WSL, non-Windows hosts, any other shell — keeps the plain payload and
    // a single attempt.
    if startup_probe_eligible(&spec.argv[0]) {
        let token = startup_token(job_id);
        // The request must be built from the INSTRUMENTED argv, so the
        // payload changes before `build_request` below.
        spec.argv[2] = instrumented_payload(&token, command);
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
    }

    // The payload is final now (handshake prefix included): past the
    // Windows command-line ceiling it moves into a script file, and the
    // request below is built from the rewritten `[shell, <file>]` argv.
    move_payload_into_script(&mut spec, job_id)?;

    let roots = crate::policy::writable_roots(*mode, &converged.workspace, &converged.extras);
    spec.request = Some(request::build_request(&spec.argv, cwd, &spec.env_extra, &roots));
    Ok(spec)
}

/// Where an over-long payload lives for the duration of its job: the
/// extension's own log dir, in a `scripts` subdirectory — a sibling of the
/// job logs, inside the sandbox grant, so a confined child can read it.
fn script_dir() -> std::path::PathBuf {
    crate::bg::registry::log_dir().join("scripts")
}

/// Job id → file-name stem: alphanumerics plus `-`, `_`, `.`, everything
/// else an `_`, and a stem that is all dots (or empty) collapses to
/// `payload` — a job id must never steer the script out of [`script_dir`].
fn script_stem(job_id: &str) -> String {
    let mut out = String::with_capacity(job_id.len());
    for c in job_id.chars() {
        out.push(if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') {
            c
        } else {
            '_'
        });
    }
    if out.trim_matches('.').is_empty() {
        "payload".to_string()
    } else {
        out
    }
}

/// Windows only: when the joined command line would brush against
/// `CreateProcessW`'s 32,767-unit ceiling ([`request::windows_cmdline_over_limit`]),
/// move the payload into a script file and run `bash <file>` instead of
/// `bash -c <payload>` — only the payload is over-long, so the file route
/// costs one short argument. Applied to BOTH spawn shapes (the bare backend
/// builds its own CreateProcess line from argv), and AFTER the startup
/// handshake has instrumented the payload, so the file carries exactly the
/// bytes `-c` would have carried: the marker prefix, the `|| exit 96` guard
/// and the payload's line numbering are unchanged.
///
/// Written fail-closed (a write error REFUSES the command, nothing spawns)
/// and registered on `spec.cleanup`: `proc::Handle::start` removes it when
/// the spawn fails, and an exit-waiting thread removes it when the job ends
/// (it must outlive every startup-retry attempt of that job). Divergence
/// from `-c`: `$0` is the script path, not `bash`.
fn move_payload_into_script(spec: &mut Spec, job_id: &str) -> Result<(), String> {
    if !cfg!(windows) {
        return Ok(()); // the ceiling is a Windows CreateProcess rule
    }
    if spec.argv.len() != 3 || spec.argv[1] != "-c" {
        return Ok(()); // not a `-c` payload — nothing to move (defensive)
    }
    if !request::windows_cmdline_over_limit(&spec.argv) {
        return Ok(()); // the line fits: keep `bash -c <payload>` untouched
    }
    let dir = script_dir();
    std::fs::create_dir_all(&dir)
        .map_err(|e| format!("long command: cannot create {}: {e}", dir.display()))?;
    sweep_stale_scripts(&dir);
    let path = dir.join(format!("{}.sh", script_stem(job_id)));
    std::fs::write(&path, spec.argv[2].as_bytes())
        .map_err(|e| format!("long command: cannot write {}: {e}", path.display()))?;
    let shell = spec.argv[0].clone();
    // Forward slashes: Git Bash's POSIX layer and a native Windows parser
    // both open `C:/…`, so no MSYS argv path conversion is depended on.
    let shown = path.to_string_lossy().replace('\\', "/");
    spec.argv = vec![shell, shown];
    spec.cleanup.push(path);
    crate::bg::dbg::trace(json!({
        "phase": "payload_to_script", "script": spec.argv[1],
        "line_units": request::command_line(&spec.argv).encode_utf16().count()
    }));
    Ok(())
}

/// Best-effort removal of payload scripts whose job never got to consume
/// them (the extension died before its exit hook could run). Same window as
/// stale logs.
fn sweep_stale_scripts(dir: &std::path::Path) {
    use crate::bg::STALE_LOG_MAX_AGE_SECS;
    let Ok(entries) = std::fs::read_dir(dir) else { return };
    let now = std::time::SystemTime::now();
    for entry in entries.flatten() {
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("sh") {
            continue;
        }
        let old = entry
            .metadata()
            .and_then(|m| m.modified())
            .ok()
            .and_then(|t| now.duration_since(t).ok())
            .map(|d| d.as_secs() >= STALE_LOG_MAX_AGE_SECS)
            .unwrap_or(false);
        if old {
            let _ = std::fs::remove_file(&path);
        }
    }
}

/// Is this the shell the MSYS `0xC0000142` startup retry exists for? A
/// Windows host AND Git for Windows' `bash.exe` — a `bash.exe` under a
/// directory named `git` (the standard `Git\{bin,usr\bin,mingw64\bin}`
/// layout wherever the install lives). MSYS2, Cygwin, the WSL alias and
/// `brush.exe` never match, so the handshake is instrumented only where the
/// observed failure (and the builtins it needs) actually apply.
fn startup_probe_eligible(shell_path: &str) -> bool {
    if !cfg!(windows) {
        return false; // the failure and this whole retry are Windows-only
    }
    let n = shell_path.replace('/', "\\").to_lowercase();
    n.ends_with("\\bash.exe") && n.split('\\').any(|part| part == "git")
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
        id.push(if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') {
            c
        } else {
            '_'
        });
    }
    format!("{id}-{rand:016x}")
}

#[allow(clippy::too_many_arguments)]
fn run_foreground(
    ctx: &Context,
    reg: &Registry,
    port: &Arc<dyn crate::bg::SdkPort>,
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
    let h = match proc::Handle::start(spec) {
        Ok(h) => h,
        Err(e) => {
            crate::bg::dbg::trace(json!({"phase": "start_error", "id": id, "bg": false, "err": e}));
            return ToolResult::Error(format!("failed to start command: {e}{}", start_hint(wsl)));
        }
    };
    let handle: Arc<proc::Handle> = Arc::new(h);
    let job = reg.new_running_job(
        &id,
        &command,
        Some(handle.clone() as Arc<dyn crate::bg::Handle>),
        &log_path,
        tcid,
        "",
        false,
    );

    // Foreground slot: Ctrl+Shift+B / timeout / steering flip to background.
    let pause_pending = Arc::new(AtomicBool::new(false));
    let (pause_tx, pause_rx) = std::sync::mpsc::channel::<BackgroundReason>();
    let timeout_tx = pause_tx.clone();
    let slot_tx = Arc::new(Mutex::new(Some(pause_tx)));
    {
        let pending = pause_pending.clone();
        reg.set_foreground(tcid, ForegroundSlot::new(move |r: BackgroundReason| {
            pending.store(true, Ordering::SeqCst);
            if let Some(tx) = slot_tx.lock().unwrap().as_ref() {
                let _ = tx.send(r);
            }
        }));
    }

    let started = Instant::now();
    let quick_end = started + Duration::from_millis(crate::bg::QUICK_COMPLETION_MS);
    let deadline = started + Duration::from_millis(timeout_ms);
    let interactive = !reg.is_non_interactive();
    let mut streaming = false;
    let mut hinted = false;
    let mut streamer: Option<crate::bg::output::Streamer> = None;
    #[allow(unused_assignments)] // every loop exit path assigns before break
    let mut outcome: Option<Result<String, String>> = None;

    loop {
        // Exit?
        if let Some(e) = handle.try_wait() {
            lifecycle::finish_foreground_job(reg, &job, e.clone());
            outcome = Some(finish_foreground(&rc, &e, &log_path, session_id, cfg, wsl));
            break;
        }
        // Pause request (manual / steer / timeout)?
        match pause_rx.try_recv() {
            Ok(reason) => {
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
                let text =
                    format!("{head} Output is being written to: {log_path}\n{NO_WAIT_HINT}");
                outcome = Some(Ok(with_notes(&text, &escalation_notes(&rc))));
                break;
            }
            Err(std::sync::mpsc::TryRecvError::Empty) => {}
            Err(std::sync::mpsc::TryRecvError::Disconnected) => {}
        }
        // Genuine cancel (Esc / turn abort) kills the tree — unless a pause
        // was requested, in which case the process must survive into the
        // background (the queued reason handles the promotion).
        if !pause_pending.load(Ordering::SeqCst) && ctx_cancelled(ctx) {
            handle.kill();
        }
        // Auto-background timer (interactive sessions only — there is nobody
        // to background FOR in print/RPC mode, so the command simply runs out).
        if interactive
            && !pause_pending.load(Ordering::SeqCst)
            && Instant::now() >= deadline
        {
            pause_pending.store(true, Ordering::SeqCst);
            let _ = timeout_tx.send(BackgroundReason::Timeout);
        }
        // Quick-completion window elapsed: stream progress + show the hint.
        if !streaming && Instant::now() >= quick_end {
            streaming = true;
            ui::show_background_hint(port.as_ref());
            hinted = true;
            let ctx2 = ctx.clone();
            streamer = Some(output::start_stream(
                log_path.clone(),
                Duration::from_secs(1),
                Some(move |tail: &str| {
                    let _ = ctx2.on_update(ToolResult::Json(json!({
                        "content": [{"type": "text", "text": tail}]
                    })));
                }),
            ));
        }
        std::thread::sleep(Duration::from_millis(50));
    }

    // Deferred cleanup (Go's defers): stop the poller, clear the hint,
    // release the foreground slot (all exit paths — including the quick
    // window, where Go leaked the slot).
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
    let mut output =
        output::read_bounded_tail(log_path, crate::bg::OUTPUT_PREVIEW_CHARS as i64);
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
        assert!(check_foreground_timeout(false, cap_ms).is_ok(), "exactly 300s allowed");
        assert!(check_foreground_timeout(false, 45_000).is_ok(), "default 45s allowed");
        // background is exempt at any timeout
        assert!(check_foreground_timeout(true, u64::MAX).is_ok(), "background exempt");
    }

    #[test]
    fn gh_token_injection_is_workspace_write_only() {
        let _t =
            crate::runner::creds::ENV_TEST_MU.lock().unwrap_or_else(|e| e.into_inner());
        std::env::set_var("GH_TOKEN", "gate-test-token");
        let state = |mode: Mode| ConvergeState {
            mode,
            workspace: crate::policy::canonical(r"C:\ws"),
            temp: std::env::temp_dir().to_string_lossy().into_owned(),
            extras: vec![],
        };
        let build = |mode: Mode| {
            build_spec(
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

    /// Only Git for Windows' `bash.exe` is eligible: the handshake is
    /// instrumented for the shell whose `0xC0000142` startup failure this
    /// retries, and for no other host/shell combination.
    #[test]
    fn only_windows_git_bash_is_handshake_eligible() {
        // the Git for Windows layouts, wherever the install lives
        assert!(startup_probe_eligible(r"C:\Program Files\Git\bin\bash.exe"));
        assert!(startup_probe_eligible(r"C:\Program Files\Git\usr\bin\bash.exe"));
        assert!(startup_probe_eligible(r"C:\Users\x\AppData\Local\Programs\Git\bin\bash.exe"));
        assert!(startup_probe_eligible("D:/tools/Git/mingw64/bin/bash.exe"));
        // other bash implementations
        assert!(!startup_probe_eligible(r"C:\msys64\usr\bin\bash.exe"), "MSYS2 ≠ Git Bash");
        assert!(!startup_probe_eligible(r"C:\cygwin64\bin\bash.exe"), "Cygwin ≠ Git Bash");
        assert!(!startup_probe_eligible(r"C:\Windows\System32\bash.exe"), "WSL alias");
        assert!(!startup_probe_eligible(r"C:\Program Files\Git\cmd\git.exe"), "not bash");
        assert!(!startup_probe_eligible(r"C:\bin\brush.exe"), "not bash");
        assert!(!startup_probe_eligible("/usr/bin/bash"), "a Unix path is never eligible");
        // a `git` FILE component must not count (only a directory)
        assert!(!startup_probe_eligible(r"C:\tools\git.exe\bash.exe"));
        // and the gate itself is Windows-only, whatever the path says
        if !cfg!(windows) {
            assert!(!startup_probe_eligible(r"C:\Program Files\Git\bin\bash.exe"));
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
            a.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.')),
            "shell-safe: {a}"
        );
        // an odd job id still yields a shell-safe token (single quotes only)
        let odd = startup_token("job id/with'quote");
        assert!(
            odd.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.')),
            "{odd}"
        );
        assert!(odd.starts_with("job_id_with_quote-"), "{odd}");
    }

    /// The full wiring for the eligible case: instrumented payload carried by
    /// the REQUEST (not just the spec), a matching probe, and the pre-marker
    /// startup hooks suppressed. Skipped — not failed — when this machine
    /// has no Git Bash or no resolvable shell.
    #[test]
    fn confined_git_bash_job_gets_the_probe_and_the_instrumented_request() {
        if !cfg!(windows) {
            return; // the handshake exists for Windows Git Bash only
        }
        let Ok(shell) = shell::resolve() else {
            eprintln!("SKIP: no shell resolved");
            return;
        };
        if !startup_probe_eligible(&shell) {
            eprintln!("SKIP: Git Bash not installed ({shell})");
            return;
        }
        let state = ConvergeState {
            mode: Mode::WorkspaceWrite,
            workspace: crate::policy::canonical(r"C:\ws"),
            temp: std::env::temp_dir().to_string_lossy().into_owned(),
            extras: vec![],
        };
        let spec = build_spec(
            &Mode::WorkspaceWrite,
            r"C:\ws",
            "echo hi",
            "probe-wire.log",
            &state,
            "bg-99",
        )
        .expect("spec builds");

        let probe = spec.startup.as_ref().expect("Git Bash job must carry the probe");
        assert_eq!(probe.max_attempts, STARTUP_MAX_ATTEMPTS, "initial attempt + two retries");

        let payload = &spec.argv[2];
        assert!(
            payload.starts_with("printf '\\036PIG_BASH_READY:"),
            "builtin handshake prefix: {payload}"
        );
        assert!(payload.ends_with("; echo hi"), "payload preserved: {payload}");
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
        assert!(req.command.contains("PIG_BASH_READY"), "request built after instrumentation: {}", req.command);
        assert!(req.command.contains("echo hi"), "payload intact");

        // pre-marker startup hooks are suppressed for this job
        for hook in ["BASH_ENV", "ENV"] {
            assert!(
                spec.env_extra.iter().any(|(k, v)| k == hook && v.is_empty()),
                "{hook} must be suppressed: {:?}",
                spec.env_extra
            );
        }
    }

    /// The ineligible cases keep the plain payload and no probe — the retry
    /// machinery must stay invisible to them.
    #[test]
    fn ineligible_jobs_keep_the_plain_payload() {
        let state = |mode: Mode| ConvergeState {
            mode,
            workspace: crate::policy::canonical(r"C:\ws"),
            temp: std::env::temp_dir().to_string_lossy().into_owned(),
            extras: vec![],
        };
        // danger-full-access is bare: no probe, no instrumentation
        let bare = build_spec(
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

    /// A job id can never steer its payload script out of [`script_dir`]:
    /// separators become `_`, and an all-dots (or empty) stem collapses.
    #[test]
    fn script_names_never_escape_the_scripts_dir() {
        assert_eq!(script_stem("bg-42"), "bg-42");
        assert_eq!(script_stem("../long job/bare"), ".._long_job_bare");
        assert_eq!(script_stem("a\\b/c"), "a_b_c");
        assert_eq!(script_stem(".."), "payload");
        assert_eq!(script_stem("..."), "payload");
        assert_eq!(script_stem(""), "payload");
        assert!(!script_stem("../../etc/passwd").contains('/'), "no separators survive");
        assert!(!script_stem("..").contains(".."), "no dot-dot survives");
    }

    /// Past the Windows command-line ceiling the payload moves into a
    /// script file and the spawn becomes `bash <file>` — for BOTH spawn
    /// shapes. The file carries exactly the bytes `-c` would have run (the
    /// startup-handshake prefix included), the request is rebuilt from the
    /// rewritten argv, and the file is registered for cleanup.
    #[cfg(windows)]
    #[test]
    fn over_long_payload_moves_into_a_script_file() {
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
            &Mode::DangerFullAccess,
            r"C:\ws",
            &huge,
            "long-bare.log",
            &state(Mode::DangerFullAccess),
            "../long job/bare",
        )
        .expect("spec builds");
        assert_eq!(bare.argv.len(), 2, "the payload left the command line: {:?}", bare.argv);
        assert!(bare.request.is_none(), "a bare job still takes no request");
        assert_eq!(bare.cleanup.len(), 1, "exactly one owned file");
        let path = bare.cleanup[0].clone();
        assert_eq!(
            bare.argv[1],
            path.to_string_lossy().replace('\\', "/"),
            "argv points at the script, in the form bash opens"
        );
        assert!(path.starts_with(script_dir()), "inside the scripts dir: {}", path.display());
        assert_eq!(
            path.file_name().unwrap().to_string_lossy(),
            ".._long_job_bare.sh",
            "the job id only ever becomes a file name"
        );
        let body = std::fs::read_to_string(&path).expect("payload script readable");
        assert_eq!(body, huge, "the file carries exactly what -c would have run");
        let _ = std::fs::remove_file(&path);

        // confined: the request is rebuilt from the rewritten argv, so the
        // line that reaches CreateProcessW is short again
        let conf = build_spec(
            &Mode::WorkspaceWrite,
            r"C:\ws",
            &huge,
            "long-conf.log",
            &state(Mode::WorkspaceWrite),
            "bg-long-conf",
        )
        .expect("spec builds");
        assert_eq!(conf.argv.len(), 2, "the payload left the command line: {:?}", conf.argv);
        assert!(conf.startup.is_none() || startup_probe_eligible(&conf.argv[0]), "probe shape intact");
        let req = conf.request.as_ref().expect("confined request");
        assert!(req.command.contains(".sh"), "the request runs the script: {}", req.command);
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
    #[cfg(windows)]
    #[test]
    fn over_long_payload_runs_from_its_script_file() {
        use crate::bg::Handle as _;
        // ~36 KiB of comments (no output) + the one line that proves it ran:
        // comfortably over the trigger, and nothing else about it changes
        let command = format!("{}echo SCRIPT_FILE_OK", "# pad\n".repeat(6_000));
        let cwd = std::env::current_dir().expect("cwd").to_string_lossy().into_owned();
        let log = std::env::temp_dir().join("pi-bash-longcmd.log");
        let state = ConvergeState {
            mode: Mode::DangerFullAccess,
            workspace: crate::policy::canonical(&cwd),
            temp: std::env::temp_dir().to_string_lossy().into_owned(),
            extras: vec![],
        };
        let spec = build_spec(
            &Mode::DangerFullAccess,
            &cwd,
            &command,
            &log.to_string_lossy(),
            &state,
            "long-run",
        )
        .expect("spec builds");
        assert_eq!(spec.argv.len(), 2, "the payload left the command line: {:?}", spec.argv);
        let script = spec.cleanup[0].clone();
        assert!(script.is_file(), "the payload script exists before the spawn");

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
}
