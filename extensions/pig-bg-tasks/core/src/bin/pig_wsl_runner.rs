//! The plugin's WSL-side runner — `pig-wsl-runner`.
//!
//! Built **from source inside the distro** by the job bootstrap (nothing
//! binary ships with the package), then `exec`'d with the job payload. It is
//! the single confinement of a `wsl` job: the host spawned `wsl.exe` bare,
//! and this process builds the very same [`request::build_request_for`] the
//! host would have built — [`Target::Linux`] — and spawns through the very
//! same [`proc::Handle`], so mxc resolves to Bubblewrap with the same mode,
//! the same write roots (already translated by the host) and the same
//! classification-relevant output.
//!
//! Output: the command's stdout/stderr is pumped from the spawn's log file
//! to this process's stdout as it grows, so the host-side job log — which
//! `wsl.exe` feeds — streams exactly as a native job does. The exit code is
//! the command's, propagated verbatim so `finish_foreground` classifies it
//! (denial signatures, runner-failure rules) like any other job.
//!
//! Usage: `pig-wsl-runner <payload.json>` (the bootstrap passes the path
//! and drops `PIG_WSL_PAYLOAD` from the environment).

use std::fs::File;
use std::io::{Read, Seek, SeekFrom, Write};
use std::time::Duration;

use pig_bg_tasks_core::bg::Handle as _;
use pig_bg_tasks_core::policy::{self, Mode};
use pig_bg_tasks_core::runner::proc::{self, Spec};
use pig_bg_tasks_core::runner::request::{self, Target};
use pig_bg_tasks_core::wsl::PAYLOAD_VERSION;
use serde_json::Value;

/// Poll interval for the exit check and the log tail (the host side uses
/// the same 50 ms cadence).
const POLL_MS: u64 = 50;

fn main() {
    // Cache smoke: the bootstrap execs a cached release binary only after
    // this answers, so a binary the distro can no longer run (a glibc bump,
    // a half-copied file) falls through to a rebuild instead of dying.
    if std::env::args().nth(1).as_deref() == Some("--version") {
        println!("pig-wsl-runner {}", env!("CARGO_PKG_VERSION"));
        return;
    }
    let path = match payload_path() {
        Ok(p) => p,
        Err(e) => die(&e, 2),
    };
    let payload = match read_payload(&path) {
        Ok(p) => p,
        Err(e) => die(&e, 2),
    };
    std::process::exit(run(&payload));
}

/// Where the payload is: argv[1] (the bootstrap's hand-over) or the env
/// (a manual run / a debug session inside the distro).
fn payload_path() -> Result<String, String> {
    std::env::args()
        .nth(1)
        .or_else(|| std::env::var("PIG_WSL_PAYLOAD").ok())
        .filter(|p| !p.is_empty())
        .ok_or_else(|| {
            "[pig-wsl] payload: no payload path (expected argv[1] or PIG_WSL_PAYLOAD)".to_string()
        })
}

/// Read and unlink the one-shot payload. Everything missing or malformed is
/// fail-closed: an unknown schema version, an unknown mode or a lost command
/// must never degrade into running something broader than asked.
fn read_payload(path: &str) -> Result<Job, String> {
    let raw = std::fs::read_to_string(path)
        .map_err(|e| format!("[pig-wsl] payload: cannot read {path}: {e}"))?;
    let _ = std::fs::remove_file(path);
    let v: Value = serde_json::from_str(&raw)
        .map_err(|e| format!("[pig-wsl] payload: invalid JSON: {e}"))?;
    let version = v.get("version").and_then(Value::as_u64);
    if version != Some(PAYLOAD_VERSION) {
        return Err(format!(
            "[pig-wsl] payload: unsupported version {version:?} (expected {PAYLOAD_VERSION})"
        ));
    }
    let mode = v
        .get("mode")
        .and_then(Value::as_str)
        .ok_or_else(|| "[pig-wsl] payload: mode is missing".to_string())?
        .to_string();
    let command = v
        .get("command")
        .and_then(Value::as_str)
        .filter(|c| !c.trim().is_empty())
        .ok_or_else(|| "[pig-wsl] payload: command is missing".to_string())?
        .to_string();
    let cwd = v
        .get("cwd")
        .and_then(Value::as_str)
        .ok_or_else(|| "[pig-wsl] payload: cwd is missing".to_string())?
        .to_string();
    let mut write_roots = Vec::new();
    if let Some(roots) = v.get("write_roots").and_then(Value::as_array) {
        for r in roots {
            let r = r
                .as_str()
                .ok_or_else(|| "[pig-wsl] payload: write_roots entries must be strings".to_string())?;
            write_roots.push(r.to_string());
        }
    }
    Ok(Job {
        job: v.get("job").and_then(Value::as_str).unwrap_or("wsl").to_string(),
        mode,
        command,
        cwd,
        write_roots,
    })
}

struct Job {
    job: String,
    mode: String,
    command: String,
    cwd: String,
    write_roots: Vec<String>,
}

/// One job: resolve the mode and roots, build the request, spawn through the
/// shared path, stream, propagate the exit code. Returns the process exit
/// code (never panics — a panic inside WSL would read as a bare failure).
fn run(job: &Job) -> i32 {
    let Some(mode) = policy::parse_mode(&job.mode) else {
        eprintln!("[pig-wsl] payload: unknown mode {:?}", job.mode);
        return 2;
    };
    let roots = write_roots(mode, &job.write_roots);

    // Same shell order the host uses (bash first: these payloads are bash
    // scripts) — resolved inside the distro, where it is `/bin/bash`.
    let shell = match crate_shell() {
        Ok(s) => s,
        Err(e) => {
            // Fail-closed: never fall back to running the command bare.
            eprintln!("SANDBOX_UNAVAILABLE: {e}");
            return 127;
        }
    };
    let argv = vec![shell, "-c".to_string(), job.command.clone()];

    let request = if policy::is_confined(mode) {
        Some(request::build_request_for(
            Target::Linux,
            &argv,
            &job.cwd,
            &[],
            &roots,
        ))
    } else {
        None // danger-full-access: bare, exactly as on the host
    };

    let log_path = std::env::temp_dir()
        .join(format!("pig-wsl-{}.log", sanitize(&job.job)))
        .to_string_lossy()
        .into_owned();
    let spec = Spec {
        argv,
        cwd: job.cwd.clone(),
        env_extra: Vec::new(), // the job's env (GH_TOKEN, PATH, …) inherits
        log_path: log_path.clone(),
        request,
    };
    let handle = match proc::Handle::start(spec) {
        Ok(h) => h,
        Err(e) => {
            eprintln!("[pig-wsl] spawn failed: {e}");
            return 3;
        }
    };

    // Stream the spawn's log to stdout as it grows (the host tails the job
    // log, which is this stdout relayed by wsl.exe), then propagate.
    let mut file = File::open(&log_path).ok();
    let mut pos = 0u64;
    let exit = loop {
        if let Some(e) = handle.try_wait() {
            break e;
        }
        pos = pump(file.as_mut(), pos);
        std::thread::sleep(Duration::from_millis(POLL_MS));
    };
    pump(file.as_mut(), pos);
    drop(file);
    let _ = std::fs::remove_file(&log_path);
    if exit.code < 0 {
        127 // spawn/wait failure: never a success
    } else {
        exit.code.min(255)
    }
}

/// The write roots the command gets: what the host computed for the mode
/// (workspace, host temp, extras — all translated) plus this distro's own
/// temp, which is the WSL-side analogue of the host `%TEMP%` the policy
/// always grants.
fn write_roots(mode: Mode, host_roots: &[String]) -> Vec<String> {
    if mode != Mode::WorkspaceWrite {
        return Vec::new(); // read-only / danger: no roots (parity)
    }
    let mut out = host_roots.to_vec();
    let tmp = std::env::temp_dir().to_string_lossy().into_owned();
    if !out.iter().any(|r| r == &tmp) {
        out.push(tmp);
    }
    out
}

/// Shell resolution, mirroring the host's fail-closed wording.
fn crate_shell() -> Result<String, String> {
    pig_bg_tasks_core::runner::shell::resolve()
        .map_err(|e| format!("no usable sandbox runner on this host: {e}"))
}

/// Copy whatever is new in the log to stdout; returns the new offset.
fn pump(file: Option<&mut File>, pos: u64) -> u64 {
    let Some(f) = file else { return pos };
    if f.seek(SeekFrom::Start(pos)).is_err() {
        return pos;
    }
    let mut pos = pos;
    let mut buf = [0u8; 8192];
    let stdout = std::io::stdout();
    loop {
        match f.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                pos += n as u64;
                let mut out = stdout.lock();
                if out.write_all(&buf[..n]).is_err() {
                    break; // reader gone (host teardown) — keep waiting for exit
                }
                let _ = out.flush();
            }
            Err(_) => break,
        }
    }
    pos
}

/// The job id only names a temp log — keep it filename-safe.
fn sanitize(job: &str) -> String {
    let s: String = job
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
        .take(32)
        .collect();
    if s.is_empty() { "job".to_string() } else { s }
}

/// Print a fail-closed message and exit (nothing ran).
fn die(msg: &str, code: i32) -> ! {
    eprintln!("{msg}");
    std::process::exit(code)
}
