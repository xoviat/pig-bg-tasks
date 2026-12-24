//! Windows shell gate — Git Bash (Git for Windows) is the only shell this
//! extension runs on Windows, and it has a minimum version.
//!
//! Two checks, both resolved through the same predicate:
//!
//! - [`is_git_bash`] — *is this Git for Windows' `bash.exe`?* Structural, not
//!   path-name based: the install root above `bash.exe` ships `cmd\git.exe`
//!   (Git for Windows' launcher). MSYS2, Cygwin, the WSL alias and every other
//!   Windows shell have no `cmd\git.exe`, so they can never pass.
//! - [`require`] — *is it new enough?* The install's own `git.exe` is asked
//!   for its version once per shell path (cached per process) and the answer
//!   is compared against [`MIN_GIT_BASH_VERSION`]. A missing, wedged or
//!   unparseable answer refuses the shell too: the version gate can only pass
//!   on evidence.
//!
//! Both are Windows gates; on Unix they exist for the tests and for
//! [`crate::runner::shell`]'s compiled-out Windows branch. No polling: the
//! probe is one spawn, and its worker thread hands the result back over a
//! channel with a deadline.
//!
//! The gate sits in **host shell resolution**, so it covers every command
//! that runs on the Windows host — confined and bare alike — and nothing
//! else. `run_in_wsl=true` jobs never resolve a host shell (`wsl.exe` starts
//! them), so they are deliberately not subject to it.

use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::Duration;

/// The minimum accepted Git for Windows release on Windows hosts.
pub const MIN_GIT_BASH_VERSION: &str = "2.98.0-rc0.windows.1";

/// One `git --version` probe may block shell resolution for at most this
/// long (deadline wait on a channel — not a poll loop).
const PROBE_TIMEOUT: Duration = Duration::from_secs(5);

/// The last verdict per shell path — `resolve()` can be called by every
/// spawn, the `/sandbox` status line and the sandbox verdict chain, and the
/// probe behind a verdict must not run more than once.
static VERDICT: Mutex<Option<(String, Result<(), String>)>> = Mutex::new(None);

fn g<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// A parsed Git for Windows version: `X.Y.Z` plus an optional `-rcN`/`.rcN`
/// prerelease marker. The `.windows.N` suffix identifies the packaging and
/// never takes part in the comparison.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Version {
    pub major: u64,
    pub minor: u64,
    pub patch: u64,
    pub rc: Option<u64>,
}

impl Version {
    /// Parse `git --version` output (a bare version token, the whole line, or
    /// the `git version X` form). `None` = unrecognizable — the caller must
    /// treat that as "cannot verify", never as "new enough".
    pub fn parse(raw: &str) -> Option<Version> {
        let first = raw.lines().next()?.trim();
        let lower = first.to_ascii_lowercase();
        let rest = lower
            .strip_prefix("git version")
            .map(str::trim)
            .unwrap_or(&lower);
        let token = rest.split_whitespace().next()?;
        let mut s = token.to_string();

        // Git for Windows packaging suffix: ".windows.N" — not a comparison
        // component (2.98.0.windows.2 and 2.98.0.windows.1 are the same
        // release).
        if let Some(i) = s.find(".windows.") {
            let tail = &s[i + ".windows.".len()..];
            if !tail.is_empty() && tail.bytes().all(|b| b.is_ascii_digit()) {
                s.truncate(i);
            }
        }

        // Prerelease marker: "-rcN" (release-candidate form) or ".rcN" (the
        // form `git --version` prints for `2.98.0-rc0.windows.1` builds).
        let mut rc = None;
        let marker = s.find("-rc").or_else(|| s.find(".rc"));
        if let Some(i) = marker {
            let tail = &s[i + 3..];
            let digits: String = tail.chars().take_while(|c| c.is_ascii_digit()).collect();
            if digits.is_empty() || digits.len() != tail.len() {
                return None; // "-rc" with no number, or junk after it
            }
            rc = Some(digits.parse::<u64>().ok()?);
            s.truncate(i);
        }

        let mut parts = s.split('.');
        let major = parts.next()?.parse::<u64>().ok()?;
        let minor = parts.next()?.parse::<u64>().ok()?;
        let patch = match parts.next() {
            Some(p) => p.parse::<u64>().ok()?,
            None => 0,
        };
        if parts.next().is_some() {
            return None; // more segments than a version has
        }
        Some(Version {
            major,
            minor,
            patch,
            rc,
        })
    }

    /// `self >= min`. A release outranks every prerelease of the same
    /// `X.Y.Z`, and a higher `X.Y.Z` outranks any prerelease of a lower one.
    pub fn at_least(self, min: Version) -> bool {
        use std::cmp::Ordering;
        match (self.major, self.minor, self.patch).cmp(&(min.major, min.minor, min.patch)) {
            Ordering::Greater => true,
            Ordering::Less => false,
            Ordering::Equal => match (self.rc, min.rc) {
                (None, _) => true,        // release ≥ any prerelease
                (Some(_), None) => false, // prerelease < release
                (Some(a), Some(b)) => a >= b,
            },
        }
    }
}

/// Is this Git for Windows' `bash.exe`?
///
/// `bash.exe` plus an install root above it carrying `cmd\git.exe` — the
/// launcher Git for Windows ships and MSYS2/Cygwin/WSL do not. The check is
/// deliberately structural: it must work for a Git root at any path, and it
/// must reject `C:\msys64\usr\bin\bash.exe` even though that layout also has
/// a `usr\bin\git.exe`.
pub fn is_git_bash(shell_path: &str) -> bool {
    let p = Path::new(shell_path);
    let Some(name) = p.file_name() else {
        return false;
    };
    if !name.to_string_lossy().eq_ignore_ascii_case("bash.exe") {
        return false;
    }
    p.ancestors()
        .take(6)
        .filter(|a| !a.as_os_str().is_empty())
        .any(|a| a.join("cmd").join("git.exe").is_file())
}

/// The install's `git.exe`: nearest-first search from `bash.exe`'s directory
/// up to the install root (`mingw64\bin`, `cmd`, `usr\bin`, `bin`).
pub fn git_exe_for(shell_path: &str) -> Option<PathBuf> {
    let mut dir = Path::new(shell_path).parent();
    let mut levels = 0usize;
    while let Some(d) = dir {
        if levels > 5 {
            break;
        }
        for rel in [
            "mingw64/bin/git.exe",
            "cmd/git.exe",
            "usr/bin/git.exe",
            "bin/git.exe",
        ] {
            let p = d.join(rel);
            if p.is_file() {
                return Some(p);
            }
        }
        dir = d.parent();
        levels += 1;
    }
    None
}

/// The version token that installation's `git --version` prints
/// (`2.98.0.rc0.windows.1`), or `None` when it cannot be read in time.
///
/// One spawn on a worker thread; the caller waits on the channel with
/// [`PROBE_TIMEOUT`], so a wedged `git.exe` costs a refusal, not a hang.
pub fn probe_version(shell_path: &str) -> Option<String> {
    let exe = git_exe_for(shell_path)?;
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let out = std::process::Command::new(&exe)
            .arg("--version")
            .output()
            .ok()
            .filter(|o| o.status.success());
        let token = out.as_ref().and_then(|o| {
            let text = String::from_utf8_lossy(&o.stdout);
            let first = text.lines().next()?.trim();
            let lower = first.to_ascii_lowercase();
            let rest = lower
                .strip_prefix("git version")
                .map(str::trim)
                .unwrap_or(&lower);
            rest.split_whitespace().next().map(str::to_string)
        });
        let _ = tx.send(token);
    });
    rx.recv_timeout(PROBE_TIMEOUT).unwrap_or_default()
}

/// The refusal for a shell that is not Git Bash at all.
pub fn git_bash_required(shell_path: &str) -> String {
    format!(
        "REFUSED: {shell_path} is not Git Bash — Git for Windows {MIN_GIT_BASH_VERSION} or newer \
         is the only supported shell on Windows (set shellPath to a Git for Windows `bash.exe`). \
         The command was NOT executed."
    )
}

/// The Windows shell gate: Git Bash, at or above the minimum version.
/// Cached per shell path, so every later resolution is a single mutex read.
pub fn require(shell_path: &str) -> Result<(), String> {
    if let Some((p, v)) = g(&VERDICT).clone() {
        if p == shell_path {
            return v;
        }
    }
    let verdict = verdict(shell_path);
    *g(&VERDICT) = Some((shell_path.to_string(), verdict.clone()));
    verdict
}

fn verdict(shell_path: &str) -> Result<(), String> {
    if !is_git_bash(shell_path) {
        return Err(git_bash_required(shell_path));
    }
    let min =
        Version::parse(MIN_GIT_BASH_VERSION).expect("MIN_GIT_BASH_VERSION is a valid version");
    let Some(found) = probe_version(shell_path) else {
        return Err(format!(
            "REFUSED: Git Bash at {shell_path} could not be verified against the minimum required \
             {MIN_GIT_BASH_VERSION} (`git --version` from that installation reported nothing in \
             time). The command was NOT executed. Repair or upgrade Git for Windows."
        ));
    };
    let Some(v) = Version::parse(&found) else {
        return Err(format!(
            "REFUSED: Git Bash at {shell_path} reports an unrecognized version ({found}) and could \
             not be verified against the minimum required {MIN_GIT_BASH_VERSION}. The command was \
             NOT executed. Upgrade Git for Windows."
        ));
    };
    if v.at_least(min) {
        Ok(())
    } else {
        Err(format!(
            "REFUSED: Git Bash at {shell_path} reports git version {found}, below the minimum \
             required {MIN_GIT_BASH_VERSION} on Windows. The command was NOT executed. Upgrade Git \
             for Windows to {MIN_GIT_BASH_VERSION} or newer."
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_both_rc_spellings_and_the_windows_suffix() {
        let min = Version::parse(MIN_GIT_BASH_VERSION).unwrap();
        assert_eq!(
            min,
            Version {
                major: 2,
                minor: 98,
                patch: 0,
                rc: Some(0)
            }
        );
        // what `git --version` actually prints on a Git for Windows rc0 build
        let printed = Version::parse("git version 2.98.0.rc0.windows.1").unwrap();
        assert_eq!(printed, min, "`.rcN` and `-rcN` are the same prerelease");
        assert_eq!(
            Version::parse("git version 2.98.0-rc1.windows.1")
                .unwrap()
                .rc,
            Some(1)
        );
        // the packaging suffix never outranks or underranks a release
        let release = Version::parse("2.98.0.windows.2").unwrap();
        assert_eq!(release.rc, None);
        assert!(release.at_least(min));
        assert!(!Version::parse("2.51.0.windows.1").unwrap().at_least(min));
        assert!(!Version::parse("2.97.1").unwrap().at_least(min));
    }

    #[test]
    fn unrecognizable_versions_stay_unrecognizable() {
        for junk in [
            "",
            "git version",
            "nonsense",
            "2.98.0-rc",
            "2.98.0-rc1x",
            "1.2.3.4.5",
        ] {
            assert!(
                Version::parse(junk).is_none(),
                "{junk:?} must not parse (it can never prove a version)"
            );
        }
    }

    #[test]
    fn ordering_is_semver_shaped() {
        let min = Version::parse(MIN_GIT_BASH_VERSION).unwrap();
        let older = Version {
            major: 2,
            minor: 97,
            patch: 9,
            rc: Some(9),
        };
        assert!(!older.at_least(min));
        let same_rc = min;
        assert!(same_rc.at_least(min));
        let newer_rc = Version { rc: Some(1), ..min };
        assert!(newer_rc.at_least(min));
        let next_triplet = Version {
            major: 2,
            minor: 99,
            patch: 0,
            rc: None,
        };
        assert!(next_triplet.at_least(min));
        let old_prerelease_of_min = Version {
            rc: Some(0),
            major: 2,
            minor: 97,
            patch: 0,
        };
        assert!(!old_prerelease_of_min.at_least(min));
    }

    /// Build a fake install root and assert the structural predicates on it.
    fn fake_git_root(tag: &str) -> PathBuf {
        let root = std::env::temp_dir().join(format!("pi-gitbash-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("cmd")).unwrap();
        std::fs::write(root.join("cmd").join("git.exe"), b"MZ").unwrap();
        std::fs::create_dir_all(root.join("bin")).unwrap();
        std::fs::write(root.join("bin").join("bash.exe"), b"MZ").unwrap();
        root
    }

    #[test]
    fn git_bash_detection_is_structural() {
        let base = std::env::temp_dir().join(format!("pi-gitbash-detect-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let mk = |rel: &str| {
            let p = base.join(rel);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(&p, b"MZ").unwrap();
            p.to_string_lossy().into_owned()
        };
        let in_git = |rel: &str| mk(&format!("Git/{rel}"));
        // a Git for Windows install: cmd\git.exe in the root above every one
        // of its bash.exe layouts, wherever the install lives
        mk("Git/cmd/git.exe");
        assert!(is_git_bash(&in_git("bin/bash.exe")));
        assert!(is_git_bash(&in_git("usr/bin/bash.exe")));
        assert!(is_git_bash(&in_git("mingw64/bin/bash.exe")));
        // other Windows shells: their OWN roots, no cmd\git.exe above them
        assert!(
            !is_git_bash(&mk("msys64/usr/bin/bash.exe")),
            "MSYS2 ≠ Git Bash"
        );
        assert!(
            !is_git_bash(&mk("cygwin64/bin/bash.exe")),
            "Cygwin ≠ Git Bash"
        );
        assert!(!is_git_bash(r"C:\Windows\System32\bash.exe"), "WSL alias");
        // not bash at all
        assert!(!is_git_bash(&mk("Git/cmd/git.exe")));
        assert!(!is_git_bash(&mk("Git/bin/brush.exe")), "not bash");
        assert!(
            !is_git_bash("/usr/bin/bash"),
            "a Unix path is never Git Bash"
        );
        // a `git` FILE component must not count (only a cmd\git.exe DIRECTORY)
        assert!(!is_git_bash(&mk("git.exe/bash.exe")));
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn git_exe_is_found_in_the_install() {
        let root = fake_git_root("exe");
        let bash = root.join("bin/bash.exe").to_string_lossy().into_owned();
        let git = git_exe_for(&bash).expect("cmd/git.exe is in the root above bin/");
        assert!(git.ends_with(Path::new("cmd").join("git.exe")), "{git:?}");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn a_shell_that_is_not_git_bash_is_refused() {
        let err = require(r"C:\msys64\usr\bin\bash.exe").unwrap_err();
        assert!(err.contains("not Git Bash"), "{err}");
        assert!(err.contains(MIN_GIT_BASH_VERSION), "{err}");
    }

    #[test]
    fn an_unverifiable_git_bash_is_refused_too() {
        // a Git layout whose git.exe cannot report a version: the gate only
        // passes on evidence, so this must refuse rather than assume.
        let root = fake_git_root("unverifiable");
        let bash = root.join("bin/bash.exe").to_string_lossy().into_owned();
        let err = require(&bash).unwrap_err();
        assert!(err.contains("could not be verified"), "{err}");
        assert!(err.contains(MIN_GIT_BASH_VERSION), "{err}");
        // and the verdict is cached: the same path never probes twice
        assert_eq!(require(&bash), Err(err));
        let _ = std::fs::remove_dir_all(&root);
    }
}
