//! End-to-end `wsl` jobs — the REAL spawn path, not a unit seam:
//! `wsl.exe` → the generated bootstrap (toolchain check, cached
//! from-source build) → `pig-wsl-runner` → mxc's Bubblewrap backend.
//!
//! These tests are `#[ignore]`d because the first run compiles the runner
//! inside the distro (minutes; apt/rustup may also run). Run them explicitly:
//!
//! ```text
//! cargo test --test wsl_job -- --ignored --nocapture
//! ```
//!
//! They skip with a notice when the host has no WSL distro, matching the
//! smoke matrix's machine-class-claim style.

#![cfg(windows)]

use std::path::Path;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use pig_bg_tasks::bg::Handle as _;
use pig_bg_tasks::policy::{self, Mode};
use pig_bg_tasks::runner::converge::State as ConvergeState;
use pig_bg_tasks::runner::proc;
use pig_bg_tasks::wsl;

/// The first run compiles inside the distro; a second job must not race it.
static JOB_MU: Mutex<()> = Mutex::new(());

fn wsl_present() -> bool {
    std::process::Command::new("wsl.exe")
        .args(["-l", "-q"])
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

/// `false` = no distro here, print the notice and move on.
fn have_wsl() -> bool {
    if wsl_present() {
        return true;
    }
    eprintln!("SKIP: no WSL distro registered on this host");
    false
}

fn spec_for(job_id: &str, command: &str, log: &Path) -> proc::Spec {
    spec_for_mode(job_id, command, log, Mode::WorkspaceWrite)
}

fn spec_for_mode(job_id: &str, command: &str, log: &Path, mode: Mode) -> proc::Spec {
    let ws = std::env::temp_dir().join("pig-wsl-job-ws");
    std::fs::create_dir_all(&ws).expect("workspace dir");
    let ws_s = ws.to_string_lossy().into_owned();
    let cwd = std::env::current_dir()
        .unwrap()
        .to_string_lossy()
        .into_owned();
    let converged = ConvergeState {
        mode,
        workspace: policy::canonical(&ws_s),
        temp: std::env::temp_dir().to_string_lossy().into_owned(),
        extras: vec![],
    };
    wsl::build_spec(
        &mode,
        &cwd,
        command,
        &log.to_string_lossy(),
        &converged,
        job_id,
    )
    .expect("wsl spec builds")
}

/// The command runs inside the distro, confined by the plugin's own runner:
/// the write root accepts, everything outside it (and `/etc`) refuses, the
/// output streams back through the job log, and the runner consumes its
/// payload.
#[test]
#[ignore = "first run compiles pig-wsl-runner inside the distro (minutes)"]
fn wsl_job_confines_the_command_inside_the_distro() {
    if !have_wsl() {
        return;
    }
    let _t = JOB_MU.lock().unwrap_or_else(|e| e.into_inner());
    let ws = std::env::temp_dir().join("pig-wsl-job-ws");
    let _ = std::fs::remove_dir_all(&ws);
    std::fs::create_dir_all(&ws).expect("workspace dir");
    let log = std::env::temp_dir().join("pig-wsl-job.log");
    let _ = std::fs::remove_file(&log);

    let command = {
        // The command text must carry the DISTRO's view of the workspace —
        // exactly what `wsl::build_spec` puts in the payload.
        let ws_lnx = wsl::translate_path(&ws.to_string_lossy()).expect("workspace maps into WSL");
        format!(
            "echo WSL_JOB_OK; \
             mkdir -p {ws}/sub && echo written > {ws}/sub/f && echo WRITE_OK; \
             (echo x > /etc/pig_wsl_denied) 2>&1 || echo RO_DENIED_OK; \
             touch {ws}/../../outside_denied 2>&1 || echo OUTSIDE_DENIED_OK; \
             echo temp_root=$(test -w /tmp && echo yes || echo no); \
             (echo t >/dev/null) && echo DEVNULL_OK || echo DEVNULL_FAIL; \
             case \"$HOME\" in /home/*|/root) echo HOME_OK ;; *) echo HOME_BAD=$HOME ;; esac; \
             command -v cargo >/dev/null && echo CARGO_ON_PATH || echo CARGO_MISSING; \
             touch \"$HOME/.cargo/.pig-wsl-wtest\" && echo CARGO_RW && rm -f \"$HOME/.cargo/.pig-wsl-wtest\"",
            ws = ws_lnx
        )
    };
    let spec = spec_for("wsljob1", &command, &log);
    assert!(
        spec.request.is_none(),
        "the host side stays bare: one confinement, in WSL"
    );
    assert_eq!(spec.argv[0], "wsl.exe");

    let h = proc::Handle::start(spec).expect("spawn the wsl job");
    let exit = h.wait(); // first run: apt check + rustup check + cargo build
    let out = std::fs::read_to_string(&log).unwrap_or_default();

    assert_eq!(exit.code, 0, "job failed (code {}):\n{out}", exit.code);
    assert!(out.contains("WSL_JOB_OK"), "command never ran:\n{out}");
    assert!(out.contains("WRITE_OK"), "write root not writable:\n{out}");
    assert!(out.contains("RO_DENIED_OK"), "/etc not read-only:\n{out}");
    assert!(
        out.contains("OUTSIDE_DENIED_OK"),
        "outside the root not read-only:\n{out}"
    );
    assert!(
        out.contains("temp_root=yes"),
        "distro temp must be writable:\n{out}"
    );
    // The guest contracts: /dev/null writable (no `readonlyPaths: ["/"]`
    // covering it — mxc#2039), HOME = the distro's real home (mxc defaults
    // it to the working directory), cargo on PATH (the bootstrap's fast
    // path used to skip the export) and $HOME/.cargo a write root.
    assert!(out.contains("DEVNULL_OK"), "/dev/null not writable:\n{out}");
    assert!(
        out.contains("HOME_OK") && !out.contains("HOME_BAD"),
        "HOME must be the distro home, not the cwd:\n{out}"
    );
    assert!(
        out.contains("CARGO_ON_PATH"),
        "cargo not on the job PATH:\n{out}"
    );
    assert!(
        out.contains("CARGO_RW"),
        "$HOME/.cargo must be a write root:\n{out}"
    );
    assert!(
        ws.join("sub").join("f").is_file(),
        "the write root really accepted the file"
    );
    assert!(
        !ws.join("..").join("..").join("outside_denied").exists(),
        "a write outside the root must not have landed"
    );
    assert!(
        !wsl::wsl_dir().join("wsljob1.json").exists(),
        "the runner must unlink its payload"
    );
}

/// Aborting the job (bg_stop / Esc / turn abort) takes the whole tree with
/// it: the Windows job object kills `wsl.exe`, whose WSL session teardown
/// must kill the bootstrap, the runner and the confined command.
#[test]
#[ignore = "first run compiles pig-wsl-runner inside the distro (minutes)"]
fn aborting_a_wsl_job_kills_the_whole_tree() {
    if !have_wsl() {
        return;
    }
    let _t = JOB_MU.lock().unwrap_or_else(|e| e.into_inner());
    // A distinctive sleep so the survivor check cannot trip over anything
    // else running in the distro.
    let marker = format!("pig-wsl-kill-{}", std::process::id());
    let log = std::env::temp_dir().join("pig-wsl-kill.log");
    let _ = std::fs::remove_file(&log);
    let command = format!("sleep 297 # {marker}");
    let spec = spec_for("wslkill1", &command, &log);

    let h = proc::Handle::start(spec).expect("spawn the wsl job");
    // Give the bootstrap + runner time to reach the command.
    let deadline = Instant::now() + Duration::from_secs(120);
    loop {
        if h.try_wait().is_some() {
            panic!("the job exited before it could be aborted:\n{}", read(&log));
        }
        if read(&log).contains(&marker) || Instant::now() >= deadline {
            break;
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    assert!(
        !h.try_wait().is_some(),
        "job must still be running:\n{}",
        read(&log)
    );

    h.kill();
    let exit = h.wait();
    assert!(exit.killed, "kill must be reported: {exit:?}");

    // Nothing matching the marker (the shell) or the distinctive sleep may
    // survive inside the distro. `grep -v pgrep` drops the probe's own line:
    // its command line necessarily contains the pattern it searches for.
    let survivors = std::process::Command::new("wsl.exe")
        .args([
            "--",
            "sh",
            "-c",
            &format!("pgrep -af '{marker}|sleep 297' | grep -v pgrep || true"),
        ])
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
        .unwrap_or_default();
    assert!(
        !survivors.contains(&marker) && !survivors.contains("sleep 297"),
        "survivors inside WSL: {survivors}"
    );
}

/// The setup cost is paid **once per extension version**: a job may build
/// (and publishes into the content-addressed cache), but the next job with
/// the same sources must run the cached release binary — no cargo at all.
/// The first of the two jobs primes the cache whichever way the tests are
/// scheduled, so this assertion is order-independent.
#[test]
#[ignore = "first job of a version compiles pig-wsl-runner inside the distro (minutes)"]
fn the_second_job_of_a_version_runs_the_cached_release_binary() {
    if !have_wsl() {
        return;
    }
    let _t = JOB_MU.lock().unwrap_or_else(|e| e.into_inner());

    let prime = std::env::temp_dir().join("pig-wsl-cache-1.log");
    let _ = std::fs::remove_file(&prime);
    let h = proc::Handle::start(spec_for("wslcache1", "echo PRIME_OK", &prime))
        .expect("spawn the priming job");
    let exit = h.wait();
    assert_eq!(exit.code, 0, "priming job failed:\n{}", read(&prime));

    let second = std::env::temp_dir().join("pig-wsl-cache-2.log");
    let _ = std::fs::remove_file(&second);
    let h = proc::Handle::start(spec_for("wslcache2", "echo CACHED_OK", &second))
        .expect("spawn the second job");
    let exit = h.wait();
    let out = read(&second);
    assert_eq!(exit.code, 0, "second job failed:\n{out}");
    assert!(out.contains("CACHED_OK"), "command never ran:\n{out}");
    assert!(
        out.contains("using the cached release runner"),
        "the second job must run the cached release binary:\n{out}"
    );
    assert!(
        !out.contains("compiling the release pig-wsl-runner"),
        "no build on the second job of the same version:\n{out}"
    );
    assert!(
        !out.contains("apt-get") && !out.contains("rustup"),
        "no toolchain work on a cache hit:\n{out}"
    );
}

/// The guest fallback is exercised through the REAL wsl.exe/bootstrap path
/// in both confined modes and in danger-full-access (the guest's bare
/// spawn). `$0` proves the payload ran as `bash <file>`, not inline.
#[test]
#[ignore = "first run compiles pig-wsl-runner inside the distro (minutes)"]
fn over_long_wsl_jobs_run_from_guest_scripts_in_every_mode() {
    if !have_wsl() {
        return;
    }
    let _t = JOB_MU.lock().unwrap_or_else(|e| e.into_inner());

    for (name, mode) in [
        ("ro", Mode::Readonly),
        ("ww", Mode::WorkspaceWrite),
        ("bare", Mode::DangerFullAccess),
    ] {
        // ~180 KiB: beyond the guest's conservative 112 KiB trigger. The
        // host payload already travels as JSON, so this specifically tests
        // the shared conversion inside pig-wsl-runner.
        let command = format!(
            "{}case \"$0\" in *.sh) echo WSL_LONG_SCRIPT_OK ;; \
             *) echo \"WSL_LONG_INLINE_BAD=$0\"; exit 97 ;; esac; \
             echo WSL_LONG_JOB_OK",
            "# pad\n".repeat(20_000)
        );
        let job_id = format!("wsllong{name}");
        let log = std::env::temp_dir().join(format!("pig-wsl-long-{name}.log"));
        let _ = std::fs::remove_file(&log);
        let spec = spec_for_mode(&job_id, &command, &log, mode);
        let h = proc::Handle::start(spec).expect("spawn the over-long wsl job");
        let exit = h.wait();
        let out = read(&log);
        assert_eq!(
            exit.code, 0,
            "{name} over-long job failed (code {}):\n{out}",
            exit.code
        );
        assert!(
            out.contains("WSL_LONG_SCRIPT_OK") && out.contains("WSL_LONG_JOB_OK"),
            "{name} payload did not run from its guest script:\n{out}"
        );
        assert!(
            !out.contains("WSL_LONG_INLINE_BAD"),
            "{name} payload stayed inline despite its size:\n{out}"
        );
        let _ = std::fs::remove_file(&log);
    }
}

fn read(log: &Path) -> String {
    std::fs::read_to_string(log).unwrap_or_default()
}
