//! Port of `internal/runner`'s shell resolution — parity with pi core's
//! documented order, adapted per host: the configured `shellPath` setting
//! first on every platform; on Unix `bash` on PATH first (this tool's
//! payloads are bash scripts — a non-bash `$SHELL` must not silently become
//! the engine), the fixed `/bin`/`/usr/local/bin` locations, then `$SHELL`
//! last. On Windows **Git Bash is the only accepted shell**: every candidate
//! (`shellPath`, `$SHELL`, the standard Git for Windows locations, `bash` on
//! PATH) must resolve to a Git for Windows `bash.exe`, and it must be at
//! least [`crate::runner::gitbash::MIN_GIT_BASH_VERSION`] — both gates live
//! in the candidate loop below and are checked once per resolved path.
//! Cached per process.

use std::path::Path;
use std::sync::Mutex;

use crate::runner::ERR_SHELL_UNAVAILABLE;

static CONFIGURED: Mutex<String> = Mutex::new(String::new());
static RESOLVED: Mutex<Option<String>> = Mutex::new(None);

fn g<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// Record the configured bash (settings' `shellPath`) and invalidate the
/// cache. Empty returns to default resolution.
pub fn set_configured_shell(p: &str) {
    let mut c = g(&CONFIGURED);
    *c = p.to_string();
    drop(c);
    *g(&RESOLVED) = None;
}

/// The configured `shellPath` override ("" = none).
pub fn configured_shell() -> String {
    g(&CONFIGURED).clone()
}

/// Find the bash to run (cached; per-host order above).
pub fn resolve() -> Result<String, String> {
    if let Some(p) = g(&RESOLVED).clone() {
        return Ok(p);
    }
    let mut candidates: Vec<String> = Vec::new();
    let configured = configured_shell();
    if !configured.is_empty() {
        // Explicit user choice wins outright — on Windows it still has to BE
        // Git Bash (enforced in the candidate loop: a non-Git-Bash
        // shellPath is an error, not a fallback trigger).
        candidates.push(configured.clone());
    }
    if cfg!(windows) {
        if let Ok(s) = std::env::var("SHELL") {
            if !s.is_empty() {
                candidates.push(s);
            }
        }
        // Git for Windows standard locations BEFORE PATH, so a PATH hit can
        // never shadow Git Bash.
        let prog_files =
            std::env::var("ProgramFiles").unwrap_or_else(|_| "C:\\Program Files".to_string());
        let local = std::env::var("LocalAppData").unwrap_or_default();
        for base in [prog_files.as_str(), local.as_str()] {
            if base.is_empty() {
                continue;
            }
            for rel in [
                "Git\\bin\\bash.exe",
                "Git\\usr\\bin\\bash.exe",
                "Git\\mingw64\\bin\\bash.exe",
            ] {
                candidates.push(format!("{base}\\{rel}"));
            }
        }
        if let Some(p) = look_path("bash") {
            candidates.push(p);
        }
    } else {
        if let Some(p) = look_path("bash") {
            candidates.push(p);
        }
        for fixed in ["/bin/bash", "/usr/local/bin/bash"] {
            candidates.push(fixed.to_string());
        }
        if let Ok(s) = std::env::var("SHELL") {
            if !s.is_empty() {
                candidates.push(s);
            }
        }
    }
    for c in candidates {
        let p = Path::new(&c);
        if p.is_file() {
            #[cfg(windows)]
            {
                // Git Bash is the ONLY supported Windows shell: a shellPath
                // that names another shell is an error the user must fix,
                // while a `$SHELL`/PATH accident is skipped in favor of the
                // standard Git for Windows locations below it in the order.
                if !crate::runner::gitbash::is_git_bash(&c) {
                    if c == configured {
                        return Err(crate::runner::gitbash::git_bash_required(&c));
                    }
                    continue;
                }
                // …and it must be new enough. Enforced here — the single
                // choke point every spawn, the status line and the sandbox
                // verdict chain resolve through (verdict cached per path).
                crate::runner::gitbash::require(&c)?;
            }
            // Go: EvalSymlinks-else-Clean shape, but dunce-cleaned (no `\\?\`
            // prefix in user-visible shell paths).
            let abs = crate::policy::canonical(&c);
            *g(&RESOLVED) = Some(abs.clone());
            return Ok(abs);
        }
    }
    Err(ERR_SHELL_UNAVAILABLE.to_string())
}

/// `exec.LookPath("bash")` (PATH-only; PATHEXT-aware on Windows, executable
/// bit required on Unix).
fn look_path(name: &str) -> Option<String> {
    let path = std::env::var("PATH").ok()?;
    #[cfg(windows)]
    {
        let exts: Vec<String> = std::env::var("PATHEXT")
            .unwrap_or_else(|_| ".COM;.EXE;.BAT;.CMD".into())
            .split(';')
            .filter(|s| !s.is_empty())
            .map(|s| s.to_string())
            .collect();
        for dir in std::env::split_paths(&path) {
            let base = dir.join(name);
            if base.is_file() {
                return Some(base.to_string_lossy().into_owned());
            }
            for ext in &exts {
                let cand = dir.join(format!("{name}{ext}"));
                if cand.is_file() {
                    return Some(cand.to_string_lossy().into_owned());
                }
                // case-insensitive ext on Windows filesystems is free; try lower
                let cand = dir.join(format!("{name}{}", ext.to_lowercase()));
                if cand.is_file() {
                    return Some(cand.to_string_lossy().into_owned());
                }
            }
        }
        None
    }
    #[cfg(not(windows))]
    {
        for dir in std::env::split_paths(&path) {
            let base = dir.join(name);
            if is_executable_file(&base) {
                return Some(base.to_string_lossy().into_owned());
            }
        }
        None
    }
}

/// Unix: a PATH hit must be an executable file (the shell is spawned
/// directly, so a non-executable `bash` would fail at spawn).
#[cfg(not(windows))]
fn is_executable_file(p: &std::path::Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    p.is_file()
        && p.metadata()
            .map(|m| m.permissions().mode() & 0o111 != 0)
            .unwrap_or(false)
}

/// Tests only.
pub fn reset_shell_cache() {
    *g(&RESOLVED) = None;
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    static ENV_MU: Mutex<()> = Mutex::new(());

    /// Unix parity: an existing configured path wins outright, and a
    /// configured-but-missing path falls through to the next candidate.
    /// Windows has its own rule — `shellPath` must name Git Bash.
    #[cfg(not(windows))]
    #[test]
    fn configured_shell_wins_over_everything() {
        let _t = ENV_MU.lock().unwrap_or_else(|e| e.into_inner());
        reset_shell_cache();
        // parity: every candidate is stat'd — the configured path must exist
        let dir = std::env::temp_dir().join("pi-shell-cfg");
        std::fs::create_dir_all(&dir).unwrap();
        let exe = dir.join("bash.exe");
        std::fs::write(&exe, b"MZ").unwrap();
        set_configured_shell(&exe.to_string_lossy());
        let got = resolve().unwrap();
        assert!(got.replace('\\', "/").ends_with("bash.exe"), "{got}");
        assert!(
            !got.contains("\\\\?\\"),
            "no verbatim prefix in shell paths: {got}"
        );
        // a configured-but-missing path falls through to the next candidate
        // (Go parity: candidates are stat-gated)
        set_configured_shell("C:\\custom\\bash.exe");
        match resolve() {
            Ok(p) => assert_ne!(
                p.to_lowercase(),
                "c:\\custom\\bash.exe",
                "missing file wins"
            ),
            Err(e) => assert_eq!(e, ERR_SHELL_UNAVAILABLE),
        }
        set_configured_shell("");
        reset_shell_cache();
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Windows: an explicit `shellPath` that is not Git Bash is refused —
    /// Git Bash is the only supported shell there, so a wrong shellPath is an
    /// error to fix rather than a fallback trigger. A configured-but-missing
    /// path still falls through (candidates stay stat-gated).
    #[cfg(windows)]
    #[test]
    fn configured_shell_must_be_git_bash() {
        use crate::runner::gitbash::MIN_GIT_BASH_VERSION;
        let _t = ENV_MU.lock().unwrap_or_else(|e| e.into_inner());
        reset_shell_cache();
        let dir = std::env::temp_dir().join("pi-shell-cfg");
        std::fs::create_dir_all(&dir).unwrap();
        let exe = dir.join("bash.exe");
        std::fs::write(&exe, b"MZ").unwrap();
        set_configured_shell(&exe.to_string_lossy());
        let err = resolve().unwrap_err();
        assert!(err.contains("not Git Bash"), "{err}");
        assert!(err.contains(MIN_GIT_BASH_VERSION), "{err}");

        set_configured_shell("C:\\custom\\missing\\bash.exe");
        match resolve() {
            Ok(p) => assert_ne!(
                p.to_lowercase(),
                "c:\\custom\\missing\\bash.exe",
                "missing file wins"
            ),
            Err(e) => assert!(
                e == ERR_SHELL_UNAVAILABLE || e.contains(MIN_GIT_BASH_VERSION),
                "clean failure: {e}"
            ),
        }
        set_configured_shell("");
        reset_shell_cache();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn resolve_finds_something_on_this_host_or_fails_cleanly() {
        use crate::runner::gitbash::MIN_GIT_BASH_VERSION;
        let _t = ENV_MU.lock().unwrap_or_else(|e| e.into_inner());
        reset_shell_cache();
        set_configured_shell("");
        match resolve() {
            Ok(p) => assert!(!p.is_empty()),
            // no shell, no Git Bash, or a Git Bash below the minimum: all of
            // them fail cleanly with a message that says which
            Err(e) => assert!(
                e == ERR_SHELL_UNAVAILABLE || e.contains(MIN_GIT_BASH_VERSION),
                "clean failure: {e}"
            ),
        }
    }

    #[cfg(windows)]
    #[test]
    fn look_path_finds_cmd() {
        let got = look_path("cmd");
        assert!(got.is_some(), "cmd.exe must be on PATH on Windows");
        assert!(got.unwrap().to_lowercase().ends_with("cmd.exe"));
    }
}
