//! `wsl` bash jobs — the Windows side of the `run_in_wsl=true` parameter.
//!
//! One spawn on the host, **bare**: `wsl.exe -- sh <bootstrap>`, with the
//! job payload in `PIG_WSL_PAYLOAD`. There is exactly ONE confinement and it
//! lives inside WSL — everything up to the runner (the bootstrap, the apt
//! and rustup installs, the cargo build) is deliberately unconfined, and the
//! runner applies the very same [`crate::runner::request`] policy through
//! mxc's Bubblewrap backend ([`crate::runner::proc`],
//! [`Target::Linux`](crate::runner::request::Target::Linux)).
//!
//! The whole sequence is part of the job: install and compile time counts
//! against the call's timeout (auto-background included), every step is
//! written to the job log, and it all dies with the job's tree kill — the
//! Windows job object takes `wsl.exe`, whose WSL session teardown takes the
//! bootstrap, the cargo build and the runner (verified: a deep WSL tree
//! disappears when the Windows-side client is terminated).
//!
//! Distro selection: `PIG_WSL_DISTRO` names one (`wsl.exe -d <name>`),
//! otherwise the default distro. Inside the distro the bootstrap re-enters
//! `wsl.exe -u root` for the package install and for provisioning the
//! passwordless sudo a `danger-full-access` job needs (the default user
//! normally has a passworded sudo, and a job has no tty to answer it).

use std::path::{Path, PathBuf};

use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::policy::Mode;
use crate::runner::converge::State as ConvergeState;
use crate::runner::proc::Spec;

/// Env override for the distro a `wsl` job runs in (empty = default distro).
pub const DISTRO_ENV: &str = "PIG_WSL_DISTRO";

/// Payload schema version — the runner refuses anything else (fail-closed).
pub const PAYLOAD_VERSION: u64 = 1;

/// Everything a first run must install inside the distro: the C toolchain
/// cargo needs to link, and mxc's Bubblewrap runtime dependencies (bwrap
/// itself, slirp4netns for egress, iptables for the in-namespace firewall,
/// uidmap for the rootless user namespace, curl + CA certs for rustup).
pub const APT_PACKAGES: &str = "build-essential pkg-config libssl-dev curl ca-certificates \
                                bubblewrap slirp4netns iptables uidmap";

/// Is `wsl` available as a job target? Windows-only: the job spawns
/// `wsl.exe` and translates paths into `/mnt/<drive>/…`.
pub fn supported() -> bool {
    cfg!(windows)
}

/// The fail-closed refusal for a non-Windows host (consumes nothing: no
/// resolve_call, no convergence, no spawn).
pub fn unsupported_error() -> String {
    "REFUSED: run_in_wsl=true runs the command inside Windows Subsystem for Linux and is only \
     available on a Windows host; the command was NOT executed."
        .to_string()
}

/// Translate a host path into the form the distro sees: `C:\ws\repo` →
/// `/mnt/c/ws/repo`, `\\wsl.localhost\Ubuntu\home\u` → `/home/u`. Anything
/// that has no WSL mapping (a UNC network share, a device path) is refused —
/// fail-closed, because a root the distro cannot see would silently widen or
/// drop part of the policy.
pub fn translate_path(p: &str) -> Result<String, String> {
    let raw = p.trim();
    if raw.is_empty() {
        return Err("wsl: empty path".to_string());
    }
    // Already a Linux path (defensive: the caller may pass one).
    if raw.starts_with('/') {
        return Ok(raw.to_string());
    }
    let mut norm = raw.replace('\\', "/");
    // Extended-length prefix (\\?\C:\…) — strip before matching.
    if let Some(rest) = norm.strip_prefix("//?/") {
        norm = rest.to_string();
    }
    // \\wsl.localhost\<distro>\rest and \\wsl$\<distro>\rest → /rest: the
    // distro segment names the machine, not a path inside it.
    for prefix in ["//wsl.localhost/", "//wsl$/"] {
        if let Some(rest) = strip_prefix_ci(&norm, prefix) {
            let (distro, path) = match rest.split_once('/') {
                Some((d, p)) => (d, p),
                None => (rest, ""),
            };
            // The path only means what it says in ITS distro — refuse a
            // mapping into a different one rather than widen/drop a root.
            if let Ok(want) = std::env::var(DISTRO_ENV) {
                let want = want.trim();
                if !want.is_empty() && !want.eq_ignore_ascii_case(distro) {
                    return Err(format!(
                        "wsl: path {raw:?} belongs to distro {distro:?} but this job runs in \
                         {want:?}; the command was NOT executed"
                    ));
                }
            }
            return Ok(if path.is_empty() {
                "/".to_string()
            } else {
                format!("/{path}")
            });
        }
    }
    // X:\rest or X:/rest → /mnt/<lowercase drive>/rest.
    let b = norm.as_bytes();
    if b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':' {
        let drive = (b[0] as char).to_ascii_lowercase();
        let rest = norm[2..].trim_start_matches('/');
        return Ok(if rest.is_empty() {
            format!("/mnt/{drive}")
        } else {
            format!("/mnt/{drive}/{rest}")
        });
    }
    Err(format!(
        "wsl: path {raw:?} has no mapping inside WSL (only local drives and \
         \\\\wsl.localhost\\<distro>\\… paths map into a distro); the command was NOT executed"
    ))
}

/// Case-insensitive prefix strip (Windows paths are case-insensitive:
/// `c:\ws` and `C:\WS` are the same place).
fn strip_prefix_ci<'a>(haystack: &'a str, prefix: &str) -> Option<&'a str> {
    if haystack.len() >= prefix.len() && haystack[..prefix.len()].eq_ignore_ascii_case(prefix) {
        Some(&haystack[prefix.len()..])
    } else {
        None
    }
}

/// This crate's source directory as pig built it (baked at cell-build time).
/// The runner is compiled from here inside WSL, so the directory must still
/// exist at runtime — it does for both install shapes (the npm package under
/// `<agentDir>/npm/node_modules/…` and a source checkout).
pub fn runner_dir() -> Result<PathBuf, String> {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    if !dir.join("Cargo.toml").is_file() {
        return Err(format!(
            "wsl: the extension source at {} is no longer on disk — reinstall the package \
             (the wsl job builds the runner from source and cannot start without it)",
            dir.display()
        ));
    }
    Ok(dir)
}

/// Where the job's generated files live: the extension's own log dir, so
/// `bg_output`'s log path and the wsl artifacts sit side by side.
pub fn wsl_dir() -> PathBuf {
    crate::bg::registry::log_dir().join("wsl")
}

/// The PiG config root the extension runs under: `PIG_HOME`, else the parent
/// of the host's `agentDir`, else `<home>/.pig` — the same resolution the
/// host applies (see `PIG_EXT_HOST_INFO`).
fn config_root() -> PathBuf {
    if let Ok(home) = std::env::var("PIG_HOME") {
        if !home.is_empty() {
            return PathBuf::from(home);
        }
    }
    if let Ok(raw) = std::env::var("PIG_EXT_HOST_INFO") {
        if let Ok(v) = serde_json::from_str::<Value>(&raw) {
            if let Some(agent) = v
                .get("agentDir")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
            {
                if let Some(parent) = Path::new(agent).parent() {
                    return parent.to_path_buf();
                }
            }
        }
    }
    crate::policy::home_dir().join(".pig")
}

/// The cache root for the in-WSL release binaries: pig's own cache tree
/// (`<configRoot>/cache/…`), this plugin's namespace inside it — mirroring
/// how pig keys its cell artifacts by source content.
pub fn runner_cache_base() -> PathBuf {
    config_root()
        .join("cache")
        .join("pig-bg-tasks")
        .join("wsl-runner")
}

/// Content hash of everything that builds the runner — `Cargo.toml`,
/// `Cargo.lock` and every `src/**/*.rs`. Identical sources (i.e. one
/// extension version) give one key, so the setup cost is paid once: the
/// first job of a version builds and publishes, every later job hits the
/// cache. Content, not mtime — a fresh checkout or an npm reinstall of the
/// same version reuses the same entry.
pub fn runner_cache_key() -> Result<String, String> {
    let dir = runner_dir()?;
    let mut inputs = vec![dir.join("Cargo.toml"), dir.join("Cargo.lock")];
    collect_rust_sources(&dir.join("src"), &mut inputs)?;
    inputs.sort();
    let mut h = Sha256::new();
    for file in &inputs {
        let rel = file.strip_prefix(&dir).unwrap_or(file);
        h.update(rel.to_string_lossy().as_bytes());
        h.update([0u8]);
        let body =
            std::fs::read(file).map_err(|e| format!("wsl: cannot hash {}: {e}", file.display()))?;
        h.update(&body);
        h.update([0u8]);
    }
    Ok(crate::link::hex_encode(h.finalize().as_ref()))
}

/// Every `*.rs` under `dir`, recursively (sorted by the caller).
fn collect_rust_sources(dir: &Path, out: &mut Vec<PathBuf>) -> Result<(), String> {
    let entries =
        std::fs::read_dir(dir).map_err(|e| format!("wsl: cannot read {}: {e}", dir.display()))?;
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            collect_rust_sources(&path, out)?;
        } else if path.extension().and_then(|e| e.to_str()) == Some("rs") {
            out.push(path);
        }
    }
    Ok(())
}

/// Build the WSL job: bare `wsl.exe` spawn carrying the payload and the
/// bootstrap (both written to [`wsl_dir`]). Mirrors the host `build_spec`
/// shape, minus the host-side `ContainerRequest` — the confinement happens
/// on the other side of `wsl.exe`.
pub fn build_spec(
    mode: &Mode,
    cwd: &str,
    command: &str,
    log_path: &str,
    converged: &ConvergeState,
    job_id: &str,
) -> Result<Spec, String> {
    if !supported() {
        return Err(unsupported_error());
    }
    let runner_lnx = translate_path(&runner_dir()?.to_string_lossy())?;
    let cwd_lnx = translate_path(cwd)?;
    let mut roots_lnx = Vec::new();
    for root in crate::policy::writable_roots(*mode, &converged.workspace, &converged.extras) {
        roots_lnx.push(translate_path(&root)?);
    }
    let payload = json!({
        "version": PAYLOAD_VERSION,
        "job": job_id,
        "command": command,
        "cwd": cwd_lnx,
        "mode": mode.as_str(),
        "write_roots": roots_lnx,
    });
    let payload_lnx = translate_path(&write_payload(job_id, &payload)?.to_string_lossy())?;
    let bootstrap_lnx = translate_path(&write_bootstrap()?.to_string_lossy())?;

    let mut argv = vec!["wsl.exe".to_string()];
    if let Ok(distro) = std::env::var(DISTRO_ENV) {
        let distro = distro.trim();
        if !distro.is_empty() {
            argv.push("-d".to_string());
            argv.push(distro.to_string());
        }
    }
    argv.push("--".to_string());
    argv.push("sh".to_string());
    argv.push(bootstrap_lnx);

    // Same gh pass-through the host gives workspace-write confined spawns
    // (wincred is unreadable in the distro; the pair rides the process env,
    // not the payload file).
    let mut env_extra = vec![
        ("PIG_WSL_PAYLOAD".to_string(), payload_lnx),
        ("PIG_WSL_RUNNER_DIR".to_string(), runner_lnx),
        // Content-addressed cache for the release binary: base + key (the
        // bootstrap appends `/<distro>/<key>`), so the build cost is paid
        // once per extension version — that version's first job — and every
        // later job execs the cached release build without touching cargo.
        (
            "PIG_WSL_CACHE_BASE".to_string(),
            translate_path(&runner_cache_base().to_string_lossy())?,
        ),
        ("PIG_WSL_CACHE_KEY".to_string(), runner_cache_key()?),
    ];
    if *mode == Mode::WorkspaceWrite {
        env_extra.extend(crate::runner::creds::gh_token_env());
    }
    // WSL forwards only PATH and the variables `WSLENV` names into the
    // distro — the payload path, the runner dir and any injected credential
    // have to be listed explicitly (`/u` = share Windows → Linux, no path
    // translation: these values are already Linux paths / plain secrets).
    // The host's own WSLENV entries are kept.
    env_extra.push(("WSLENV".to_string(), wslenv_for(&env_extra)));
    Ok(Spec {
        argv,
        cwd: cwd.to_string(),
        env_extra,
        log_path: log_path.to_string(),
        request: None, // ONE confinement, and it is inside WSL
        // No startup probe: the MSYS `0xC0000142` retry is a Windows HOST
        // Git Bash concern (docs/MSYS_DLL_INIT_RETRY.md); a `wsl` job's
        // spawn is `wsl.exe`, and the in-distro runner is a Linux spawn.
        startup: None,
        // No host-side payload file either: the command already rides the
        // JSON payload (never the wsl.exe command line), and the runner
        // unlinks it right after reading it.
        cleanup: Vec::new(),
    })
}

/// The `WSLENV` value for a job: the host's own entries (kept, so a user's
/// `WT_SESSION`-style sharing still works) plus every variable this job
/// needs on the Linux side, flagged `/u` (Windows → Linux, no path
/// translation). Deduplicated, so a re-issued value never doubles up.
fn wslenv_for(env_extra: &[(String, String)]) -> String {
    let mut out: Vec<String> = Vec::new();
    let mut push = |entry: String| {
        if !out.contains(&entry) {
            out.push(entry);
        }
    };
    for entry in std::env::var("WSLENV").unwrap_or_default().split(':') {
        if !entry.is_empty() {
            push(entry.to_string());
        }
    }
    for (key, _) in env_extra {
        if key != "WSLENV" {
            push(format!("{key}/u"));
        }
    }
    out.join(":")
}

/// Write the per-job payload JSON (removed by the runner right after it is
/// read) and sweep payloads older than the log-retention window.
fn write_payload(job_id: &str, payload: &Value) -> Result<PathBuf, String> {
    let dir = wsl_dir();
    std::fs::create_dir_all(&dir)
        .map_err(|e| format!("wsl: cannot create {}: {e}", dir.display()))?;
    sweep_payloads(&dir);
    let path = dir.join(format!("{job_id}.json"));
    let body = serde_json::to_string_pretty(payload)
        .map_err(|e| format!("wsl: cannot serialise the job payload: {e}"))?;
    std::fs::write(&path, body)
        .map_err(|e| format!("wsl: cannot write {}: {e}", path.display()))?;
    Ok(path)
}

/// Best-effort removal of payloads a job never got to consume (the job was
/// aborted before the runner started). Same window as stale logs.
fn sweep_payloads(dir: &std::path::Path) {
    use crate::bg::STALE_LOG_MAX_AGE_SECS;
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    let now = std::time::SystemTime::now();
    for entry in entries.flatten() {
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("json") {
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

/// Write the shared bootstrap (content-addressed: rewritten only when the
/// script itself changes, so concurrent jobs never truncate each other's
/// copy mid-execution — `sh` has already read what it needs either way).
fn write_bootstrap() -> Result<PathBuf, String> {
    let dir = wsl_dir();
    std::fs::create_dir_all(&dir)
        .map_err(|e| format!("wsl: cannot create {}: {e}", dir.display()))?;
    let path = dir.join("bootstrap.sh");
    let want = bootstrap_script();
    match std::fs::read_to_string(&path) {
        Ok(have) if have == want => {}
        _ => std::fs::write(&path, want)
            .map_err(|e| format!("wsl: cannot write {}: {e}", path.display()))?,
    }
    Ok(path)
}

/// The script `wsl.exe` runs inside the distro — verify/provision what the
/// job needs (runtime deps, passwordless sudo for danger-full-access jobs,
/// cargo on PATH), compile the runner unless the cache is fresh, hand over.
/// The dependency guards run BEFORE the cache fast path: the cache is
/// shared between distros, so a hit can serve a binary to a distro that
/// has none of the runtime. Runs unconfined by design (see the module doc);
/// every line of its output lands in the job log. The package list comes
/// from [`APT_PACKAGES`] (one definition — the script is a template, so the
/// install list cannot drift from what the docs and tests claim).
pub fn bootstrap_script() -> String {
    BOOTSTRAP.replace("@APT_PACKAGES@", APT_PACKAGES)
}

const BOOTSTRAP: &str = r#"#!/bin/sh
# pig-bg-tasks wsl job bootstrap (generated by core/src/wsl.rs).
#
# Unconfined on purpose: this is the job's setup phase, and the ONE
# confinement starts when the runner below execs. Everything here is part of
# the job — its clock, its log, and its kill tree (the Windows job object
# takes wsl.exe, whose session teardown takes this shell, apt, rustup and
# cargo).
set -eu

: "${PIG_WSL_RUNNER_DIR:?pig-wsl: PIG_WSL_RUNNER_DIR is not set}"
: "${PIG_WSL_PAYLOAD:?pig-wsl: PIG_WSL_PAYLOAD is not set}"
PAYLOAD=$PIG_WSL_PAYLOAD

if command -v wsl.exe >/dev/null 2>&1; then
  WSL_EXE=wsl.exe
else
  WSL_EXE=/mnt/c/Windows/System32/wsl.exe
fi

# Root shell in the SAME distro: the default user's sudo needs a password,
# while `wsl -u root` does not. Used for the package install and the
# sudoers provisioning below.
if [ -n "${WSL_DISTRO_NAME:-}" ]; then
  as_root() { "$WSL_EXE" -d "$WSL_DISTRO_NAME" -u root -- "$@"; }
else
  as_root() { "$WSL_EXE" -u root -- "$@"; }
fi

# 0. Dependency guards — BEFORE the fast path. The content-addressed cache
#    lives on the Windows side and is SHARED between distros, so a cache hit
#    can hand this distro a runnable binary while it has none of the runtime
#    the job itself needs: mxc's Bubblewrap backend (bwrap, slirp4netns,
#    iptables, uidmap) for any confined mode, and cargo for the command the
#    caller is about to run (`cargo install/check/build`). The fast path
#    below skips every later step, so the guards have to precede it. Each
#    check costs milliseconds; an install runs only when something is
#    actually missing.

# 0a. Everything compiling needs, plus mxc's Bubblewrap runtime.
if ! command -v cc >/dev/null 2>&1 \
 || ! command -v bwrap >/dev/null 2>&1 \
 || ! command -v slirp4netns >/dev/null 2>&1 \
 || ! command -v iptables >/dev/null 2>&1 \
 || ! pkg-config --exists openssl 2>/dev/null; then
  echo "[pig-wsl] installing the build toolchain and mxc runtime deps (root)..."
  as_root sh -c 'export DEBIAN_FRONTEND=noninteractive; apt-get update -qq && apt-get install -y -qq @APT_PACKAGES@'
fi

# 0b. Passwordless sudo for the invoking user — ONLY for danger-full-access
#     jobs, which run the command unconfined as this user: `sudo apt-get
#     install` must work without a password that can never arrive (a job has
#     no tty, and a distro's default user has a passworded sudo). The live
#     `sudo -n true` probe makes this idempotent and self-healing — no
#     marker file to go stale. The grant is built HERE (a native shell may
#     quote freely) and only a plain, quote-free `install` crosses the
#     nested `wsl.exe` transport: a MULTI-LINE `sh -c` script rides through
#     wsl.exe with its double quotes turned literal and its trailing
#     arguments dropped, so every inner command must be one line of bare
#     tokens (paths here are mktemp/sanitized — no spaces). sudoers.d names
#     may not contain `.` or `~`; the username is already restricted to
#     [A-Za-z0-9_-] above.
PIG_SUDO_USER=$(id -un | tr -cd 'A-Za-z0-9_-')
if grep -q '"mode": "danger-full-access"' "$PAYLOAD" \
  && [ -n "$PIG_SUDO_USER" ] \
  && command -v sudo >/dev/null 2>&1 \
  && ! sudo -n true 2>/dev/null; then
  echo "[pig-wsl] provisioning passwordless sudo for $PIG_SUDO_USER (danger-full-access)..."
  PIG_SUDOERS_TMP=$(mktemp /tmp/pig-wsl-sudoers.XXXXXX)
  printf '%s ALL=(ALL) NOPASSWD:ALL\n' "$PIG_SUDO_USER" > "$PIG_SUDOERS_TMP"
  chmod 0440 "$PIG_SUDOERS_TMP"
  if as_root visudo -cf "$PIG_SUDOERS_TMP" >/dev/null 2>&1 \
    && as_root install -m 0440 "$PIG_SUDOERS_TMP" "/etc/sudoers.d/pig-wsl-$PIG_SUDO_USER"; then
    :
  else
    echo "[pig-wsl] warning: could not provision passwordless sudo — sudo/apt in this job will fail" >&2
  fi
  rm -f "$PIG_SUDOERS_TMP"
fi

# 0c. Rust — cargo must be on the JOB's PATH (the command the caller is
#     about to run may be `cargo install/check/build`), not merely present
#     for the runner build below. The check looks at the LINUX cargo first:
#     the distro's converted Windows PATH also carries ~/.cargo/bin, but
#     only cargo.EXE lives there, and `command -v cargo` must not be
#     satisfied by it (nor should every job re-run rustup).
if [ ! -x "$HOME/.cargo/bin/cargo" ] && ! command -v cargo >/dev/null 2>&1; then
  echo "[pig-wsl] installing Rust (rustup, minimal profile)..."
  curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal --no-modify-path \
    || echo "[pig-wsl] warning: rustup install failed — cargo will be unavailable in this job" >&2
fi
if [ -f "$HOME/.cargo/env" ]; then
  # shellcheck disable=SC1091
  . "$HOME/.cargo/env"
fi
export PATH="$HOME/.cargo/bin:$PATH"

# 1. Fast path — the cached RELEASE binary for exactly these sources in this
#    distro (content-addressed: one key per extension version). A hit skips
#    ONLY the runner build: the guards above (runtime deps, sudo, cargo on
#    PATH) still ran, because the shared cache can serve a binary to a
#    distro that has none of them. The BUILD cost is paid once, on the
#    version's first job; every later job execs the release build.
#    `--version` is the liveness smoke: a binary this distro can no longer
#    run (a glibc bump, a half-copied file) falls through to a rebuild.
if [ -n "${PIG_WSL_CACHE_BASE:-}" ] && [ -n "${PIG_WSL_CACHE_KEY:-}" ] && [ -n "${WSL_DISTRO_NAME:-}" ]; then
  CACHED="$PIG_WSL_CACHE_BASE/$WSL_DISTRO_NAME/$PIG_WSL_CACHE_KEY/pig-wsl-runner"
  if [ -x "$CACHED" ] && "$CACHED" --version >/dev/null 2>&1; then
    echo "[pig-wsl] using the cached release runner (key $PIG_WSL_CACHE_KEY)"
    unset PIG_WSL_PAYLOAD PIG_WSL_RUNNER_DIR PIG_WSL_CACHE_BASE PIG_WSL_CACHE_KEY
    exec "$CACHED" "$PAYLOAD"
  fi
fi

# 2. Compile the RELEASE runner from source. No binaries ship with the
#    package — this IS the distribution. Two caches: cargo's own
#    incremental build (a changed source recompiles in place) and the
#    content-addressed publish below (what later jobs actually run).
#    `--target $HOST_TRIPLE` keeps the distro's artifacts in their own
#    subdirectory: the source tree is shared with Windows, whose cargo
#    also writes target/….
cd "$PIG_WSL_RUNNER_DIR"
command -v cargo >/dev/null 2>&1 || {
  echo "[pig-wsl] cargo is unavailable and the runner cache missed — cannot build the runner" >&2
  exit 1
}
if touch .pig-wsl-write-test 2>/dev/null; then
  rm -f .pig-wsl-write-test
  TARGET_DIR=target
else
  # Read-only install (system-wide package): build in the user's cache.
  TARGET_DIR="$HOME/.cache/pig-bg-tasks/wsl-target"
  export CARGO_TARGET_DIR="$TARGET_DIR"
fi
HOST_TRIPLE=$(rustc -vV | sed -n 's/^host: //p')
[ -n "$HOST_TRIPLE" ] || HOST_TRIPLE=x86_64-unknown-linux-gnu
BIN="$TARGET_DIR/$HOST_TRIPLE/release/pig-wsl-runner"
# Freshness is the CONTENT key, not mtimes: a checkout that restores older
# timestamps must not make a stale binary look current. The key is recorded
# next to the binary after a successful build.
KEY_FILE="$TARGET_DIR/$HOST_TRIPLE/release/.pig-wsl-key"
if [ ! -x "$BIN" ] || [ "$(cat "$KEY_FILE" 2>/dev/null)" != "${PIG_WSL_CACHE_KEY:-}" ]; then
  echo "[pig-wsl] compiling the release pig-wsl-runner from source (first job of this version; later jobs use the cache)..."
  cargo build --release --bin pig-wsl-runner --target "$HOST_TRIPLE"
  [ -n "${PIG_WSL_CACHE_KEY:-}" ] && printf '%s\n' "$PIG_WSL_CACHE_KEY" > "$KEY_FILE" 2>/dev/null || true
fi
[ -x "$BIN" ] || { echo "[pig-wsl] the build did not produce $BIN" >&2; exit 1; }

# 3. Publish into the content-addressed cache — stripped (symbols are pure
#    weight for a binary we only exec) and written atomically, so a
#    concurrent job sees either the old entry or the complete new one. Both
#    `strip` and `cp` drop the exec bit on this filesystem, and a
#    non-executable entry would never pass the fast path's `-x` test — so
#    chmod explicitly on both sides. The cache keeps the newest three keys:
#    older extension versions are dropped.
if [ -n "${PIG_WSL_CACHE_BASE:-}" ] && [ -n "${PIG_WSL_CACHE_KEY:-}" ] && [ -n "${WSL_DISTRO_NAME:-}" ]; then
  CACHE_PARENT="$PIG_WSL_CACHE_BASE/$WSL_DISTRO_NAME"
  CACHE_DIR="$CACHE_PARENT/$PIG_WSL_CACHE_KEY"
  if mkdir -p "$CACHE_DIR" 2>/dev/null; then
    strip "$BIN" 2>/dev/null || true
    chmod +x "$BIN" 2>/dev/null || true
    if cp -f "$BIN" "$CACHE_DIR/pig-wsl-runner.tmp.$$" 2>/dev/null; then
      mv -f "$CACHE_DIR/pig-wsl-runner.tmp.$$" "$CACHE_DIR/pig-wsl-runner"
      chmod +x "$CACHE_DIR/pig-wsl-runner" 2>/dev/null || true
    else
      rm -f "$CACHE_DIR/pig-wsl-runner.tmp.$$"
    fi
    ls -1t "$CACHE_PARENT" 2>/dev/null | tail -n +4 | while read -r old; do
      if [ -n "$old" ]; then rm -rf "$CACHE_PARENT/$old"; fi
    done
  fi
fi

# 4. Hand over: the runner reads the payload, unlinks it, and applies the
#    policy (mxc → Bubblewrap) around the command.
unset PIG_WSL_PAYLOAD PIG_WSL_RUNNER_DIR PIG_WSL_CACHE_BASE PIG_WSL_CACHE_KEY
exec "$BIN" "$PAYLOAD"
"#;

#[cfg(test)]
mod tests {
    use super::*;

    fn state(mode: Mode) -> ConvergeState {
        ConvergeState {
            mode,
            workspace: if cfg!(windows) {
                r"C:\ws\repo".into()
            } else {
                "/ws/repo".into()
            },
            temp: std::env::temp_dir().to_string_lossy().into_owned(),
            extras: vec![],
        }
    }

    #[test]
    fn drive_paths_map_into_mnt() {
        assert_eq!(translate_path(r"C:\ws\repo").unwrap(), "/mnt/c/ws/repo");
        assert_eq!(translate_path("c:/ws").unwrap(), "/mnt/c/ws");
        assert_eq!(translate_path(r"C:\").unwrap(), "/mnt/c");
        assert_eq!(translate_path(r"\\?\D:\a\b").unwrap(), "/mnt/d/a/b");
    }

    #[test]
    fn wsl_unc_paths_map_to_their_root() {
        assert_eq!(
            translate_path(r"\\wsl.localhost\Ubuntu\home\u\repo").unwrap(),
            "/home/u/repo"
        );
        assert_eq!(translate_path(r"\\wsl$\Ubuntu\tmp").unwrap(), "/tmp");
        // case-insensitive prefix, as Windows paths are
        assert_eq!(
            translate_path(r"\\WSL.LOCALHOST\Ubuntu\home").unwrap(),
            "/home"
        );
    }

    #[test]
    fn already_linux_paths_pass_through() {
        assert_eq!(translate_path("/mnt/c/ws").unwrap(), "/mnt/c/ws");
    }

    #[test]
    fn unmappable_paths_are_refused() {
        let err = translate_path(r"\\fileserver\share\repo").unwrap_err();
        assert!(err.contains("no mapping inside WSL"), "{err}");
        assert!(translate_path("").is_err());
        assert!(translate_path("CON:").is_err());
    }

    #[test]
    fn bootstrap_installs_builds_and_hands_over() {
        let s = bootstrap_script();
        // Dependency guards come BEFORE the fast path: the release cache is
        // shared between distros, so a hit may serve a binary to a distro
        // with no bwrap (confined jobs would fail) and no cargo (the job's
        // own `cargo install/check/build` would fail). Only the runner BUILD
        // is skipped by a hit.
        let apt = s.find("apt-get install").expect("apt step");
        let sudo_guard = s.find("sudo -n true").expect("sudo guard");
        let rust = s.find("rustup.rs").expect("rust step");
        let path_export = s
            .find(r#"export PATH="$HOME/.cargo/bin:$PATH""#)
            .expect("cargo PATH export");
        let fast = s.find("# 1. Fast path").expect("cache fast path");
        let build = s
            .find("cargo build --release --bin pig-wsl-runner")
            .expect("runner build");
        assert!(apt < fast && sudo_guard < fast && rust < fast && path_export < fast,
            "every dependency guard must run before the cache fast path: {apt} {sudo_guard} {rust} {path_export} vs {fast}");
        assert!(fast < build, "a cache hit must skip only the runner build");
        assert!(s.contains("PIG_WSL_CACHE_BASE"), "{s}");
        assert!(s.contains("--version"), "a cache hit is smoke-tested: {s}");
        // installs everything compiling needs (as root, only when missing)
        assert!(s.contains("apt-get install"), "{s}");
        assert!(s.contains("-u root"), "{s}");
        // installs rust when cargo is absent, and puts cargo on the JOB's PATH
        // (the cache fast path execs before any later export could happen)
        assert!(s.contains(r#"[ ! -x "$HOME/.cargo/bin/cargo" ]"#), "{s}");
        assert!(
            path_export < fast,
            "cargo must be on PATH before the fast-path exec: {s}"
        );
        // danger-full-access jobs get a working passwordless sudo (no tty in
        // a job): live probe, root-provisioned, visudo-validated, mode-gated
        assert!(
            s.contains("\"mode\": \"danger-full-access\""),
            "sudo provisioning is gated on the danger payload: {s}"
        );
        assert!(s.contains("NOPASSWD:ALL"), "{s}");
        assert!(
            s.contains("visudo -cf"),
            "the grant is validated before install: {s}"
        );
        assert!(s.contains("/etc/sudoers.d/pig-wsl-"), "{s}");
        // RELEASE binary, from source, freshness keyed on the CONTENT key
        // (not mtimes), published atomically, exec bit restored on both sides
        assert!(
            s.contains(".pig-wsl-key"),
            "freshness is content-keyed: {s}"
        );
        assert!(
            !s.contains("-newer"),
            "mtime freshness cannot disagree with the content key: {s}"
        );
        assert!(s.contains("pig-wsl-runner.tmp.$$"), "atomic publish: {s}");
        assert!(
            s.matches("chmod +x").count() >= 2,
            "strip/cp drop the exec bit — both sides must be fixed: {s}"
        );
        assert!(
            s.contains("using the cached release runner"),
            "a cache hit is visible in the job log: {s}"
        );
        // the install list is the ONE definition (template substitution)
        assert!(
            !s.contains("@APT_PACKAGES@"),
            "the template must be substituted: {s}"
        );
        assert!(s.contains(APT_PACKAGES), "{s}");
        // hands over to the runner with the payload, dropping every job var
        assert!(s.contains(r#"exec "$BIN" "$PAYLOAD""#), "{s}");
        assert!(
            s.contains(
                "unset PIG_WSL_PAYLOAD PIG_WSL_RUNNER_DIR PIG_WSL_CACHE_BASE PIG_WSL_CACHE_KEY"
            ),
            "{s}"
        );
    }

    /// The cache key is content-addressed and deterministic: same sources,
    /// same key (that is what makes "once per extension version" true), and
    /// it covers every Rust source plus both manifests.
    #[test]
    fn cache_key_is_content_addressed_and_stable() {
        let key = runner_cache_key().expect("key computes");
        assert_eq!(key.len(), 64, "sha256 hex: {key}");
        assert!(key.chars().all(|c| c.is_ascii_hexdigit()), "{key}");
        assert_eq!(key, runner_cache_key().unwrap(), "deterministic");
        // every source is an input
        let dir = runner_dir().expect("runner dir");
        let mut inputs = vec![dir.join("Cargo.toml"), dir.join("Cargo.lock")];
        collect_rust_sources(&dir.join("src"), &mut inputs).expect("walk");
        assert!(
            inputs.len() > 20,
            "expected the whole source tree: {}",
            inputs.len()
        );
        assert!(
            inputs.iter().any(|p| p.ends_with("bin/pig_wsl_runner.rs")),
            "{inputs:?}"
        );
    }

    /// The cache lives in pig's own cache tree, in this plugin's namespace.
    #[test]
    fn cache_base_sits_under_the_config_root() {
        let base = runner_cache_base();
        let s = base.to_string_lossy();
        assert!(s.contains("pig-bg-tasks"), "{s}");
        assert!(
            s.ends_with("wsl-runner") || s.ends_with("wsl-runner\\"),
            "{s}"
        );
        // config root resolution never produces a bare relative path
        assert!(base.is_absolute(), "{s}");
    }

    /// The payload carries the policy (mode, translated roots, translated
    /// cwd) and the command; the job spawns `wsl.exe -- sh <bootstrap>` bare.
    #[cfg(windows)]
    #[test]
    fn spec_shape_translates_the_policy_for_the_distro() {
        let cwd = std::env::current_dir().unwrap();
        let cwd = cwd.to_string_lossy().into_owned();
        let converged = state(Mode::WorkspaceWrite);
        let spec = build_spec(
            &Mode::WorkspaceWrite,
            &cwd,
            "echo hi > out.txt",
            r"C:\temp\job.log",
            &converged,
            "testjob1",
        )
        .expect("spec builds");
        assert!(
            spec.request.is_none(),
            "the host side stays bare — one confinement, in WSL"
        );
        assert_eq!(spec.argv[0], "wsl.exe");
        assert!(spec.argv.contains(&"--".to_string()));
        assert!(
            spec.argv.iter().any(|a| a.ends_with("bootstrap.sh")),
            "{:?}",
            spec.argv
        );
        let payload = spec
            .env_extra
            .iter()
            .find(|(k, _)| k == "PIG_WSL_PAYLOAD")
            .map(|(_, v)| v.clone())
            .expect("payload env");
        assert!(
            payload.starts_with("/mnt/"),
            "payload path translated: {payload}"
        );
        let host_payload = {
            let host = payload.replace("/mnt/c/", r"C:\").replace('/', r"\");
            std::path::PathBuf::from(host)
        };
        let body = std::fs::read_to_string(&host_payload).expect("payload readable");
        let v: Value = serde_json::from_str(&body).expect("valid json");
        assert_eq!(v["version"], PAYLOAD_VERSION);
        assert_eq!(v["command"], "echo hi > out.txt");
        assert_eq!(v["mode"], "workspace-write");
        let roots = v["write_roots"].as_array().expect("roots");
        assert!(!roots.is_empty(), "workspace + temp roots ride along");
        for r in roots {
            assert!(r.as_str().unwrap().starts_with('/'), "translated: {r}");
        }
        assert!(
            v["cwd"].as_str().unwrap().starts_with('/'),
            "cwd translated"
        );
        // WSL forwards only PATH + WSLENV-listed variables into the distro:
        // everything the bootstrap and the runner need must be listed.
        let wslenv = spec
            .env_extra
            .iter()
            .find(|(k, _)| k == "WSLENV")
            .map(|(_, v)| v.clone())
            .expect("WSLENV must be set");
        assert!(wslenv.contains("PIG_WSL_PAYLOAD/u"), "{wslenv}");
        assert!(wslenv.contains("PIG_WSL_RUNNER_DIR/u"), "{wslenv}");
        assert!(wslenv.contains("PIG_WSL_CACHE_BASE/u"), "{wslenv}");
        assert!(wslenv.contains("PIG_WSL_CACHE_KEY/u"), "{wslenv}");
        let key = spec
            .env_extra
            .iter()
            .find(|(k, _)| k == "PIG_WSL_CACHE_KEY")
            .map(|(_, v)| v.clone())
            .expect("cache key");
        assert_eq!(key, runner_cache_key().unwrap(), "key travels with the job");
        let _ = std::fs::remove_file(&host_payload);
    }

    /// A non-Windows host refuses the parameter before anything happens.
    #[cfg(not(windows))]
    #[test]
    fn non_windows_host_refuses_the_parameter() {
        // `match`, not `unwrap_err`: the Ok type is `Spec`, which carries
        // no `Debug` (and needs none to prove the refusal).
        let err = match build_spec(
            &Mode::WorkspaceWrite,
            "/ws",
            "echo hi",
            "/tmp/job.log",
            &state(Mode::WorkspaceWrite),
            "testjob2",
        ) {
            Ok(_) => panic!("a non-Windows host must refuse run_in_wsl"),
            Err(e) => e,
        };
        assert!(err.starts_with("REFUSED"), "{err}");
        assert!(err.contains("Windows Subsystem for Linux"), "{err}");
    }
}
