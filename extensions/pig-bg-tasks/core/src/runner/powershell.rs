//! PowerShell resolution for the `powershell` tool — the Windows
//! counterpart of [`shell`] for bash: one deterministic candidate order,
//! one refusal naming it, cached per process, and NO spawn (a stat per
//! candidate), so resolving never blocks a call.
//!
//! Order — first existing file wins:
//!
//! 1. `powershell.exe` on `PATH`;
//! 2. `%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe` —
//!    Windows PowerShell 5.1 ships with Windows, so the tool still resolves
//!    when `PATH` has been rewritten;
//! 3. `pwsh.exe` on `PATH` — PowerShell 7, only if 5.1 is missing.
//!
//! The system Windows PowerShell is preferred on purpose: it is the one
//! present on every Windows host, so the tool's documented semantics (the
//! exit-code shim in [`payload`], `-Command` parsing) behave identically
//! everywhere. `pwsh` is the fallback, not the default.
//!
//! The `powershell` TOOL is registered on Windows only (`src/ext/mod.rs`);
//! this module compiles everywhere so a non-Windows build stays honest
//! about the refusal.

use std::path::Path;
use std::sync::Mutex;

/// The refusal when no PowerShell resolves — every candidate named, so the
/// fix (what to install) is obvious.
pub const ERR_UNAVAILABLE: &str = "PowerShell could not be found (powershell.exe on PATH, then \
                                   %SystemRoot%\\System32\\WindowsPowerShell\\v1.0\\powershell.exe, \
                                   then pwsh.exe on PATH) — the powershell tool is unavailable on \
                                   this host";

/// The flags every `powershell` job carries, always BEFORE `-Command`
/// (everything after `-Command` is read as the command itself):
///
/// - `-NoProfile`: a profile can print, prompt or change behavior — a job
///   must run what the caller wrote, not the machine's startup;
/// - `-NonInteractive`: a prompt would otherwise block the turn forever;
///   with it, a prompt fails the command instead of hanging it;
/// - `-ExecutionPolicy Bypass`: process-scoped only (the machine and user
///   policies are never touched), so the oversized-payload `.ps1` runs
///   unsigned — the default policy on Windows clients is `Restricted`.
pub const FLAGS: &[&str] = &[
    "-NoProfile",
    "-NonInteractive",
    "-ExecutionPolicy",
    "Bypass",
];

/// The exit-code shim appended to every payload on its OWN line (a line of
/// its own, so a trailing `# comment` in the command cannot swallow it).
///
/// Windows PowerShell reports `0` on success, `1` on a cmdlet error or an
/// unknown command, and the explicit code of an `exit N` — but a failing
/// NATIVE command collapses to `1`. Bash reports the real code, so the
/// shim preserves it when there is one and falls back to `1` otherwise:
///
/// - `$?` false and `$LASTEXITCODE` non-zero → that code (a failing
///   `git push` still reports 128);
/// - `$?` false with no (or zero) `$LASTEXITCODE` → `1` — a failed cmdlet
///   after an earlier successful native command must not inherit that
///   stale `0`;
/// - `$?` true → no `exit`, the process ends `0`.
///
/// A command that calls `exit N` itself never reaches the shim.
pub const EXIT_SHIM: &str =
    "if (-not $?) { if ($LASTEXITCODE) { exit $LASTEXITCODE } else { exit 1 } }";

/// The `-Command` payload: the command, then [`EXIT_SHIM`] on its own
/// line. This exact string is what runs — inline (`-Command`) or from the
/// oversized-payload `.ps1`, so both paths report exit codes alike.
pub fn payload(command: &str) -> String {
    format!("{command}\n{EXIT_SHIM}")
}

/// The spawn line: `<exe> <flags…> -Command <payload>` (flags first — see
/// [`FLAGS`]).
pub fn argv(exe: &str, command: &str) -> Vec<String> {
    let mut argv = vec![exe.to_string()];
    argv.extend(FLAGS.iter().map(|f| (*f).to_string()));
    argv.push("-Command".to_string());
    argv.push(payload(command));
    argv
}

static RESOLVED: Mutex<Option<String>> = Mutex::new(None);

fn g<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// Resolve the PowerShell for a `powershell` job (cached; order in the
/// module doc). Failures are NOT cached — a host that gains a PowerShell
/// mid-session must not be locked out of the tool by one early miss.
pub fn resolve() -> Result<String, String> {
    if let Some(p) = g(&RESOLVED).clone() {
        return Ok(p);
    }
    if !cfg!(windows) {
        return Err(ERR_UNAVAILABLE.to_string());
    }
    for candidate in candidates() {
        if Path::new(&candidate).is_file() {
            let abs = crate::policy::canonical(&candidate);
            *g(&RESOLVED) = Some(abs.clone());
            return Ok(abs);
        }
    }
    Err(ERR_UNAVAILABLE.to_string())
}

/// The candidates in resolution order (see the module doc).
fn candidates() -> Vec<String> {
    let mut out = Vec::new();
    if let Some(p) = exe_on_path("powershell") {
        out.push(p);
    }
    if let Ok(root) = std::env::var("SystemRoot") {
        out.push(
            Path::new(&root)
                .join("System32")
                .join("WindowsPowerShell")
                .join("v1.0")
                .join("powershell.exe")
                .to_string_lossy()
                .into_owned(),
        );
    }
    if let Some(p) = exe_on_path("pwsh") {
        out.push(p);
    }
    out
}

/// `<name>.exe` on `PATH` — an `.exe` ONLY: PATHEXT also lists `.BAT` and
/// `.CMD`, and a batch file cannot be the target of the CreateProcess line
/// this tool builds. `is_file` follows a WindowsApps execution alias, so a
/// dangling alias (the app removed) never resolves.
fn exe_on_path(name: &str) -> Option<String> {
    let path = std::env::var("PATH").ok()?;
    std::env::split_paths(&path)
        .map(|dir| dir.join(format!("{name}.exe")))
        .find(|p| p.is_file())
        .map(|p| p.to_string_lossy().into_owned())
}

/// Tests only (mirrors [`crate::runner::shell::reset_shell_cache`]).
pub fn reset_cache_for_test() {
    *g(&RESOLVED) = None;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolve_finds_powershell_on_windows_or_fails_cleanly() {
        reset_cache_for_test();
        if cfg!(windows) {
            let p = resolve().expect("Windows always ships a PowerShell");
            assert!(Path::new(&p).is_file(), "the resolved path exists: {p}");
            let lower = p.to_ascii_lowercase();
            assert!(
                lower.ends_with("powershell.exe") || lower.ends_with("pwsh.exe"),
                "an actual PowerShell executable: {p}"
            );
            // cached: the same answer, no second walk of the candidates
            assert_eq!(resolve().unwrap(), p);
        } else {
            let e = resolve().expect_err("no PowerShell off Windows");
            assert_eq!(e, ERR_UNAVAILABLE, "the refusal names every candidate");
        }
        reset_cache_for_test();
    }

    /// The spawn shape: flags before `-Command` (powershell.exe reads
    /// everything after `-Command` as the command), the payload last, and
    /// the exit-code shim on its own line.
    #[test]
    fn argv_puts_the_flags_before_the_command_and_appends_the_shim() {
        let line = argv(
            r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
            "exit 3",
        );
        // exe + four flags + `-Command` + payload
        assert_eq!(line.len(), 7, "{line:?}");
        assert!(
            line[1..5].iter().all(|f| FLAGS.contains(&f.as_str())),
            "{line:?}"
        );
        assert_eq!(line[5], "-Command", "{line:?}");
        assert_eq!(
            line[6],
            format!("exit 3\n{EXIT_SHIM}"),
            "the shim rides the payload on its own line"
        );
        // a trailing comment in the command cannot swallow the shim
        let commented = argv("powershell", "Write-Output hi # note");
        assert!(
            commented[6].ends_with(&format!("# note\n{EXIT_SHIM}")),
            "{}",
            commented[6]
        );
    }
}
