//! Long-command payload scripts — ONE definition shared by the host
//! extension (`src/ext/bash.rs`) and the in-WSL runner
//! (`bin/pig_wsl_runner.rs`): when a command's payload cannot cross the
//! platform's single-argument ceiling, it moves into a file and the spawn
//! becomes `bash <file>` instead of `bash -c <payload>` (or
//! `powershell … -File <file>` instead of `-Command <payload>`) — one
//! short argument, everything else (shell, flags, env, request, cwd,
//! handshake) unchanged. Which of those it is, is the shape: see
//! [`PayloadShape`].
//!
//! Ceilings ([`over_ceiling`]): Windows `CreateProcessW`'s 32,767-unit
//! line ([`request::windows_cmdline_over_limit`], both spawn shapes — the
//! bare backend builds its own line from argv) and Linux's
//! `MAX_ARG_STRLEN` per-argument E2BIG limit
//! ([`request::linux_cmdline_over_limit`] — native Linux bare/confined
//! AND the WSL guest, where `bash -c <payload>` fails past ~128 KiB).
//! Other platforms keep the payload inline.
//!
//! The file is written fail-closed (a write error REFUSES the command,
//! nothing spawns), EXCLUSIVELY (`create_new` — never truncates a file
//! another job may be running), mode `0600` on Unix (a confined child
//! reads it as the same user; nothing else should), and registered on
//! `Spec.cleanup`: `proc::Handle::start` removes it when the spawn fails
//! and an exit-waiting thread removes it when the job ends (it must
//! outlive every startup-retry attempt of that job).
//!
//! Divergence from `-c`: `$0` is the script path, not `bash`.

use std::io::Write;
use std::path::{Path, PathBuf};

use mxc_sdk::v1::ContainerRequest;
use serde_json::json;

use crate::runner::proc::Spec;
use crate::runner::request;

/// The two payload shapes the host runs: the bash `-c` line (the `bash`
/// tool and the in-WSL runner) and the PowerShell `-Command` line (the
/// Windows-only `powershell` tool). The shape decides the script
/// extension, whether the file needs a BOM, and what the script-file
/// spawn looks like — the move itself is one code path for both.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PayloadShape {
    Bash,
    PowerShell,
}

impl PayloadShape {
    /// Short name for telemetry.
    pub fn name(&self) -> &'static str {
        match self {
            PayloadShape::Bash => "bash",
            PayloadShape::PowerShell => "powershell",
        }
    }

    /// The script-file extension this shape runs from.
    pub fn extension(&self) -> &'static str {
        match self {
            PayloadShape::Bash => "sh",
            PayloadShape::PowerShell => "ps1",
        }
    }

    /// The exact bytes the file carries. Windows PowerShell 5.1 reads a
    /// BOM-less `.ps1` as the ANSI code page — any non-ASCII payload would
    /// be mangled or fail to parse — so the PowerShell shape writes a
    /// UTF-8 BOM (pwsh accepts a BOM too). The bash shape stays byte-for-
    /// byte identical to what `-c` would have run, and an INLINE payload
    /// (`-Command` on the command line) is never BOM-prefixed.
    pub fn file_body(&self, payload: &str) -> String {
        match self {
            PayloadShape::Bash => payload.to_string(),
            PayloadShape::PowerShell => format!("\u{feff}{payload}"),
        }
    }

    /// The argv index of the payload for this shape, or `None` when
    /// `argv` is not this shape's payload line — then the move leaves the
    /// spec alone (defensive: an unexpected shape must never be rewritten
    /// into something the shell would misread).
    fn payload_index(&self, argv: &[String]) -> Option<usize> {
        match self {
            PayloadShape::Bash => (argv.len() == 3 && argv[1] == "-c").then_some(2),
            PayloadShape::PowerShell => {
                (argv.len() >= 3 && argv[argv.len() - 2] == "-Command").then(|| argv.len() - 1)
            }
        }
    }

    /// The script invocation: everything up to the flag that introduced
    /// the payload, plus this shape's way of naming the file — `bash`
    /// takes the file bare (its `-c` is gone), PowerShell replaces
    /// `-Command` with `-File` (`-File` must be the last parameter).
    fn script_argv(&self, script: &str) -> Vec<String> {
        match self {
            PayloadShape::Bash => vec![script.to_string()],
            PayloadShape::PowerShell => vec!["-File".to_string(), script.to_string()],
        }
    }
}

/// Where an over-long payload lives for the duration of its job: the
/// extension's own log dir, in a `scripts` subdirectory — a sibling of the
/// job logs, inside the sandbox grant, so a confined child can read it.
/// (Inside the WSL guest this is the GUEST's temp dir — the runner runs
/// there — and the guest's read-only modes need the explicit grant
/// [`grant_script_read`] adds; `/tmp` is not in the broad-read list.)
pub fn script_dir() -> PathBuf {
    crate::bg::registry::log_dir().join("scripts")
}

/// Job id → file-name stem: alphanumerics plus `-`, `_`, `.`, everything
/// else an `_`, and a stem that is all dots (or empty) collapses to
/// `payload` — a job id must never steer the script out of [`script_dir`].
pub fn script_stem(job_id: &str) -> String {
    let mut out = String::with_capacity(job_id.len());
    for c in job_id.chars() {
        out.push(
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') {
                c
            } else {
                '_'
            },
        );
    }
    if out.trim_matches('.').is_empty() {
        "payload".to_string()
    } else {
        out
    }
}

/// Write `payload` to a fresh file under [`script_dir`] and return its
/// path — the bash shape ([`write_script_shaped`] for PowerShell).
pub fn write_script(job_id: &str, payload: &str) -> Result<PathBuf, String> {
    write_script_shaped(job_id, payload, PayloadShape::Bash)
}

/// Write `payload` to a fresh file for `shape` (extension and BOM come
/// from [`PayloadShape::file_body`]) and return its path. The stem is the
/// sanitized job id; if that name is already taken (a leftover this
/// session's sweep has not reached yet), a random suffix picks a name
/// nobody else holds — `create_new` decides, so two writers can never
/// truncate or interleave into one file.
pub fn write_script_shaped(
    job_id: &str,
    payload: &str,
    shape: PayloadShape,
) -> Result<PathBuf, String> {
    // Keep the original opportunistic cleanup as well as the session-start
    // sweep: an orphaned script need not wait for the next extension run.
    sweep_stale_scripts();
    let dir = script_dir();
    std::fs::create_dir_all(&dir)
        .map_err(|e| format!("long command: cannot create {}: {e}", dir.display()))?;
    let stem = script_stem(job_id);
    let ext = shape.extension();
    let body = shape.file_body(payload);
    let mut last_err = None;
    for attempt in 0..5 {
        let path = if attempt == 0 {
            dir.join(format!("{stem}.{ext}"))
        } else {
            let mut b = [0u8; 4];
            let rand = if getrandom::fill(&mut b).is_ok() {
                u32::from_le_bytes(b)
            } else {
                std::process::id().wrapping_add(attempt)
            };
            dir.join(format!("{stem}-{rand:08x}.{ext}"))
        };
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        // Set the permissions AT CREATION, not in a later chmod window:
        // another local user must never see a newly visible payload with
        // the process umask's more permissive default mode.
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        match options.open(&path) {
            Ok(mut f) => {
                if let Err(e) = f.write_all(body.as_bytes()) {
                    // Nothing spawned, so Spec.cleanup does not own this
                    // file yet. Do not leave a partial script for a later
                    // collision or the 24 h sweep.
                    drop(f);
                    let _ = std::fs::remove_file(&path);
                    return Err(format!(
                        "long command: cannot write {}: {e}",
                        path.display()
                    ));
                }
                return Ok(path);
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                last_err = Some(format!(
                    "long command: cannot write {}: {e}",
                    path.display()
                ));
            }
            Err(e) => {
                return Err(format!(
                    "long command: cannot write {}: {e}",
                    path.display()
                ));
            }
        }
    }
    Err(last_err.unwrap_or_else(|| "long command: cannot write a payload script".to_string()))
}

/// Does this platform's single-argument/command-line ceiling reject
/// `argv` as it stands? Windows measures the joined line in UTF-16 units,
/// Linux the POSIX-joined line in bytes ([`request::linux_cmdline_over_limit`]);
/// macOS (and any other host) has no such per-argument ceiling in force
/// here and keeps the payload inline.
pub fn over_ceiling(argv: &[String]) -> bool {
    if cfg!(windows) {
        request::windows_cmdline_over_limit(argv)
    } else if cfg!(target_os = "linux") {
        request::linux_cmdline_over_limit(argv)
    } else {
        false
    }
}

/// Move an over-long `-c` payload into a script file and rewrite `spec`
/// to `bash <file>` — the bash shape of
/// [`move_payload_into_script_shaped`] (the in-WSL runner and every bash
/// job go through here).
pub fn move_payload_into_script(spec: &mut Spec, job_id: &str) -> Result<(), String> {
    move_payload_into_script_shaped(spec, job_id, PayloadShape::Bash)
}

/// Move an over-long payload into a script file for `shape` and rewrite
/// the spec from `<flag> <payload>` to that shape's script invocation
/// (`bash <file>`, `powershell … -File <file>`) — one short argument,
/// everything else (shell, flags, env, request, cwd, handshake)
/// unchanged. Applied to BOTH spawn shapes (bare and confined) and AFTER
/// the startup handshake has instrumented the payload, so the file
/// carries exactly the bytes the inline form would have carried: the
/// marker prefix, the `|| exit 96` guard and the payload's line numbering
/// are unchanged. A payload that fits — or an argv that is not this
/// shape's payload line — is untouched.
pub fn move_payload_into_script_shaped(
    spec: &mut Spec,
    job_id: &str,
    shape: PayloadShape,
) -> Result<(), String> {
    let Some(index) = shape.payload_index(&spec.argv) else {
        return Ok(()); // not this shape's payload line — nothing to move
    };
    if !over_ceiling(&spec.argv) {
        return Ok(()); // the line fits: keep the inline payload untouched
    }
    let path = write_script_shaped(job_id, &spec.argv[index], shape)?;
    // Everything up to the flag that introduced the payload stays; that
    // flag and the payload become the script invocation. Forward slashes
    // on Windows: Git Bash's POSIX layer and a native Windows parser both
    // open `C:/…`, so no MSYS argv path conversion is depended on (native
    // POSIX paths are already `/`-shaped).
    let shown = path.to_string_lossy().replace('\\', "/");
    let mut argv: Vec<String> = spec.argv[..index - 1].to_vec();
    argv.extend(shape.script_argv(&shown));
    spec.argv = argv;
    spec.cleanup.push(path);
    crate::bg::dbg::trace(json!({
        "phase": "payload_to_script",
        "script": spec.argv[spec.argv.len() - 1],
        "shape": shape.name(),
        "line_units_utf16": request::command_line(&spec.argv).encode_utf16().count(),
        "line_bytes_posix": request::command_line_posix(&spec.argv).len(),
        "cleanup": spec.cleanup.len(),
    }));
    Ok(())
}

/// A confined job must be able to READ its own payload script: add the
/// file to the request's read-only grants — unless an existing grant
/// already covers it (the Windows `C:\` root does; workspace-write's temp
/// root does; Linux `read-only` does NOT, because `/tmp` is not in the
/// broad-read list and a script file is not a directory the list could
/// contain). Pure path arithmetic — no filesystem probing, so it is
/// equally valid on the host and inside the WSL guest.
pub fn grant_script_read(req: &mut ContainerRequest, script: &Path) {
    let Some(fs) = req.filesystem.as_mut() else {
        return;
    };
    let path = script.to_string_lossy().replace('\\', "/");
    let covered = |root: &str| {
        let root = root.replace('\\', "/");
        path == root
            || (path.starts_with(&root)
                && (root.ends_with('/') || path[root.len()..].starts_with('/')))
    };
    if fs.readwrite_paths.iter().any(|r| covered(r)) || fs.readonly_paths.iter().any(|r| covered(r))
    {
        return; // an existing grant already covers the file
    }
    fs.readonly_paths
        .push(script.to_string_lossy().into_owned());
}

/// Best-effort removal of payload scripts whose job never got to consume
/// them (the extension died before its exit hook could run). Same window
/// as stale logs; `session_start` runs it alongside them, and the write
/// path sweeps again before each new script.
pub fn sweep_stale_scripts() -> usize {
    sweep_stale_scripts_in(&script_dir())
}

/// [`sweep_stale_scripts`] for an explicit directory (tests).
pub fn sweep_stale_scripts_in(dir: &Path) -> usize {
    use crate::bg::STALE_LOG_MAX_AGE_SECS;
    let Ok(entries) = std::fs::read_dir(dir) else {
        return 0;
    };
    let now = std::time::SystemTime::now();
    let mut removed = 0;
    for entry in entries.flatten() {
        let path = entry.path();
        // Both payload shapes: `.sh` (bash) and `.ps1` (PowerShell).
        match path.extension().and_then(|e| e.to_str()) {
            Some("sh") | Some("ps1") => {}
            _ => continue,
        }
        let old = entry
            .metadata()
            .and_then(|m| m.modified())
            .ok()
            .and_then(|t| now.duration_since(t).ok())
            .map(|d| d.as_secs() >= STALE_LOG_MAX_AGE_SECS)
            .unwrap_or(false);
        if old && std::fs::remove_file(&path).is_ok() {
            removed += 1;
        }
    }
    removed
}

#[cfg(test)]
mod tests {
    use super::*;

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
        assert!(
            !script_stem("../../etc/passwd").contains('/'),
            "no separators survive"
        );
        assert!(!script_stem("..").contains(".."), "no dot-dot survives");
    }

    /// Exclusive creation: a second write for the same job id NEVER
    /// truncates the first file (another job may be executing it) — it
    /// lands on a fresh name instead.
    #[test]
    fn two_writes_for_one_job_id_never_clobber() {
        let first = write_script("pi-payload-excl", "first payload").expect("write");
        let body = std::fs::read_to_string(&first).expect("readable");
        assert_eq!(body, "first payload");
        let second = write_script("pi-payload-excl", "second payload").expect("write");
        assert_ne!(first, second, "the taken name is never reused");
        assert_eq!(
            std::fs::read_to_string(&first).unwrap(),
            "first payload",
            "untouched"
        );
        assert_eq!(std::fs::read_to_string(&second).unwrap(), "second payload");
        let _ = std::fs::remove_file(first);
        let _ = std::fs::remove_file(second);
    }

    /// A payload script is owner-only where it is shared with a Linux
    /// confinement (0600 — the confined child is the same user; nobody
    /// else gets the payload).
    #[cfg(unix)]
    #[test]
    fn payload_scripts_are_owner_only_on_unix() {
        use std::os::unix::fs::PermissionsExt;
        let path = write_script("pi-payload-perms", "echo hi").expect("write");
        let mode = std::fs::metadata(&path).expect("meta").permissions().mode() & 0o777;
        assert_eq!(
            mode, 0o600,
            "restrictive Unix permissions on a shared script"
        );
        let _ = std::fs::remove_file(path);
    }

    /// The `session_start` sweep: an aged payload script goes, a fresh one
    /// stays (same 24 h window as the logs).
    #[test]
    fn stale_scripts_are_swept_by_age() {
        // A private directory: `write_script` sweeps the REAL script dir on
        // every write, so a parallel test in this binary could delete the
        // aged file out from under this assertion.
        let dir = std::env::temp_dir().join(format!("pi-sweep-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("dir");
        let fresh = dir.join("pi-sweep-fresh.sh");
        let aged = dir.join("pi-sweep-aged.sh");
        let aged_ps = dir.join("pi-sweep-aged.ps1");
        std::fs::write(&fresh, b"echo fresh").expect("write");
        std::fs::write(&aged, b"echo aged").expect("write");
        std::fs::write(&aged_ps, b"Write-Output aged").expect("write");
        // back-date the aged files past the retention window
        let back = std::time::SystemTime::now() - std::time::Duration::from_secs(25 * 60 * 60);
        for path in [&aged, &aged_ps] {
            let f = std::fs::OpenOptions::new()
                .write(true)
                .open(path)
                .expect("open");
            f.set_modified(back).expect("set mtime");
            drop(f);
        }
        let removed = sweep_stale_scripts_in(&dir);
        assert!(removed >= 1, "the aged script must be swept: {removed}");
        assert!(!aged.exists(), "gone: {}", aged.display());
        assert!(
            !aged_ps.exists(),
            "the PowerShell shape is swept too: {}",
            aged_ps.display()
        );
        assert!(fresh.exists(), "a fresh script survives the sweep");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The full move on a platform with a ceiling: the payload leaves the
    /// command line, the file carries exactly what `-c` would have run,
    /// and it is registered on `Spec.cleanup` (the `Handle::start`
    /// lifecycle — unlink on a failed spawn, unlink at the job's exit).
    #[cfg(any(windows, target_os = "linux"))]
    #[test]
    fn over_long_payload_moves_into_a_script_file() {
        let huge = format!("{}echo PAYLOAD_OK", "# pad\n".repeat(20_000)); // ~140 KiB: over both ceilings
        let mut spec = Spec {
            argv: vec!["/bin/bash".to_string(), "-c".to_string(), huge.clone()],
            cwd: "/".to_string(),
            env_extra: vec![],
            log_path: "/tmp/pi-payload-move.log".to_string(),
            request: None,
            startup: None,
            cleanup: Vec::new(),
        };
        move_payload_into_script(&mut spec, "pi-payload-move").expect("move");
        assert_eq!(
            spec.argv.len(),
            2,
            "the payload left the command line: {:?}",
            spec.argv
        );
        assert_eq!(spec.cleanup.len(), 1, "exactly one owned file");
        let path = spec.cleanup[0].clone();
        assert!(
            path.starts_with(script_dir()),
            "inside the scripts dir: {}",
            path.display()
        );
        assert_eq!(spec.argv[1], path.to_string_lossy().replace('\\', "/"));
        assert_eq!(
            std::fs::read_to_string(&path).expect("script readable"),
            huge
        );
        // a payload that fits owns nothing
        let mut fits = spec;
        fits.argv = vec![
            "/bin/bash".to_string(),
            "-c".to_string(),
            "echo hi".to_string(),
        ];
        fits.cleanup.clear();
        move_payload_into_script(&mut fits, "pi-payload-fit").expect("no move");
        assert_eq!(fits.argv.len(), 3, "an ordinary payload stays inline");
        assert!(fits.cleanup.is_empty());
        let _ = std::fs::remove_file(path);
    }

    /// The PowerShell shape of the move: the payload leaves the command
    /// line, the spawn becomes `powershell … -File <file>`, the file is a
    /// `.ps1` carrying a UTF-8 BOM (Windows PowerShell 5.1 reads a BOM-less
    /// script as the ANSI code page) and then exactly the payload, and the
    /// spec owns the file.
    #[cfg(any(windows, target_os = "linux"))]
    #[test]
    fn over_long_powershell_payload_moves_into_a_bom_ps1() {
        let huge = format!("{}Write-Output 'ok'", "# pad\n".repeat(20_000)); // ~140 KiB
        let argv = |payload: &str| {
            vec![
                r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe".to_string(),
                "-NoProfile".to_string(),
                "-NonInteractive".to_string(),
                "-ExecutionPolicy".to_string(),
                "Bypass".to_string(),
                "-Command".to_string(),
                payload.to_string(),
            ]
        };
        let spec_of = |payload: &str| Spec {
            argv: argv(payload),
            cwd: "/".to_string(),
            env_extra: Vec::new(),
            log_path: "/tmp/pi-payload-ps.log".to_string(),
            request: None,
            startup: None,
            cleanup: Vec::new(),
        };

        // over the ceiling: `-Command <payload>` becomes `-File <path>`
        let mut spec = spec_of(&huge);
        move_payload_into_script_shaped(&mut spec, "pi-payload-ps", PayloadShape::PowerShell)
            .expect("move");
        assert_eq!(
            spec.argv.len(),
            7,
            "exe + four flags + -File + path: {:?}",
            spec.argv
        );
        assert_eq!(spec.argv[5], "-File", "-Command is replaced by -File");
        assert!(
            spec.argv[6].ends_with(".ps1"),
            "PowerShell runs .ps1 files: {}",
            spec.argv[6]
        );
        assert_eq!(spec.cleanup.len(), 1, "the spec owns the file");
        let path = spec.cleanup[0].clone();
        assert_eq!(
            path.file_name().unwrap().to_string_lossy(),
            "pi-payload-ps.ps1",
            "the job id names the file, with this shape's extension"
        );
        let body = std::fs::read(&path).expect("script readable");
        assert!(
            body.starts_with(&[0xEF, 0xBB, 0xBF]),
            "UTF-8 BOM first: {:02x?}",
            &body[..body.len().min(3)]
        );
        let text = String::from_utf8(body[3..].to_vec()).expect("payload is UTF-8 after the BOM");
        assert_eq!(text, huge, "the file carries exactly the payload");
        let _ = std::fs::remove_file(&path);

        // a payload that fits stays inline
        let mut fits = spec_of("Write-Output 'ok'");
        move_payload_into_script_shaped(&mut fits, "pi-payload-ps-fit", PayloadShape::PowerShell)
            .expect("no move");
        assert_eq!(fits.argv.len(), 7, "an ordinary payload stays inline");
        assert_eq!(fits.argv[5], "-Command");
        assert!(fits.cleanup.is_empty());
    }

    /// A shape mismatch never rewrites an argv: each shape moves only ITS
    /// payload line, so an unexpected argv is left for the caller to fail
    /// on rather than silently turned into something else.
    #[test]
    fn only_the_matching_shape_moves_a_payload() {
        let spec_of = |argv: Vec<String>| Spec {
            argv,
            cwd: "/".to_string(),
            env_extra: Vec::new(),
            log_path: "/tmp/pi-payload-shape.log".to_string(),
            request: None,
            startup: None,
            cleanup: Vec::new(),
        };
        // a bash line is not a PowerShell line (and vice versa), and the
        // payloads here are OVER every ceiling — so an argv that stayed
        // untouched proves the shape gate, not a payload that merely fits
        let huge = "a".repeat(200_000);
        let bash = vec!["/bin/bash".to_string(), "-c".to_string(), huge.clone()];
        let mut as_ps = spec_of(bash.clone());
        move_payload_into_script_shaped(&mut as_ps, "pi-shape-1", PayloadShape::PowerShell)
            .expect("untouched");
        assert_eq!(as_ps.argv, bash, "the bash line is not rewritten");
        assert!(as_ps.cleanup.is_empty());

        let ps = vec!["powershell.exe".to_string(), "-Command".to_string(), huge];
        let mut as_bash = spec_of(ps.clone());
        move_payload_into_script_shaped(&mut as_bash, "pi-shape-2", PayloadShape::Bash)
            .expect("untouched");
        assert_eq!(as_bash.argv, ps, "the PowerShell line is not rewritten");
        assert!(as_bash.cleanup.is_empty());
    }

    /// The read-only grant: added only when no existing grant covers the
    /// file (string path arithmetic — no filesystem probing).
    #[test]
    fn script_read_grant_is_added_only_when_needed() {
        let build = |roots: &[&str]| {
            let argv = vec!["/bin/bash".to_string(), "-c".to_string(), "x".to_string()];
            let write_roots: Vec<String> = roots.iter().map(|r| (*r).to_string()).collect();
            request::build_request_for(request::Target::Linux, &argv, "/ws", &[], &write_roots)
        };
        // nothing covers it → the file grant lands
        let mut req = build(&[]);
        grant_script_read(&mut req, Path::new("/tmp/pi-bg-tasks/scripts/job.sh"));
        assert_eq!(
            req.filesystem
                .as_ref()
                .unwrap()
                .readonly_paths
                .last()
                .map(String::as_str),
            Some("/tmp/pi-bg-tasks/scripts/job.sh"),
            "an uncovered script gets an explicit read-only grant"
        );
        // a read-only root covers it → no duplicate grant
        let mut req = build(&[]);
        {
            let fs = req.filesystem.as_mut().unwrap();
            fs.readonly_paths = vec!["/tmp".to_string()];
        }
        grant_script_read(&mut req, Path::new("/tmp/pi-bg-tasks/scripts/job.sh"));
        assert_eq!(
            req.filesystem.as_ref().unwrap().readonly_paths.len(),
            1,
            "covered by the broad-read list already: {:?}",
            req.filesystem.as_ref().unwrap().readonly_paths
        );
        // a WRITE root covers it → no read-only grant either
        let mut req = build(&["/tmp/pi-bg-tasks"]);
        grant_script_read(&mut req, Path::new("/tmp/pi-bg-tasks/scripts/job.sh"));
        assert!(
            req.filesystem
                .as_ref()
                .unwrap()
                .readonly_paths
                .iter()
                .all(|r| !r.contains("scripts")),
            "workspace-write's temp root already grants it"
        );
        // a sibling prefix must NOT count as coverage
        let mut req = build(&["/tmp/pi-bg-tasks-other"]);
        grant_script_read(&mut req, Path::new("/tmp/pi-bg-tasks/scripts/job.sh"));
        assert_eq!(
            req.filesystem
                .as_ref()
                .unwrap()
                .readonly_paths
                .last()
                .map(String::as_str),
            Some("/tmp/pi-bg-tasks/scripts/job.sh"),
            "/tmp/pi-bg-tasks-other does not cover /tmp/pi-bg-tasks/…"
        );
    }
}
