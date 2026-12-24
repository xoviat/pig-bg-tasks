//! `ContainerRequest` build from the converged policy (plan §4 mechanism
//! mapping row 1) + host command-line quoting for the SDK's single-string
//! `command` field: Windows `CommandLineToArgvW` rules on Windows (mxc feeds
//! ProcessContainer a `CreateProcess` line), POSIX `/bin/sh -c` rules on
//! Unix (mxc feeds Bubblewrap/Seatbelt `sh -c` — `mxc_common::cmdline`).

use std::sync::Mutex;

use mxc_sdk::v1::{
    ContainerRequest, Containment, FilesystemPolicy, NetworkAction, NetworkEgressPolicy,
    NetworkIngressPolicy, NetworkPolicy, UiPolicy,
};

/// The userland applets dir (settings `userlandDir`, or the drop-in
/// `<configHome>/agent/userland`), prepended to the child PATH in both
/// confined and bare spawns. Busybox applets supply `sed`/`grep`/`awk`/… where
/// brush has no built-in sed. Cached per process, like the configured shell.
static USERLAND: Mutex<String> = Mutex::new(String::new());

/// The agent `bin` dir (the extension API's `get_agent_dir()` + `/bin`),
/// prepended ahead of the userland applets in both confined and bare
/// spawns. It holds PiG's downloaded helpers (`rg`, `fd`), which the host
/// PATH does not carry, so shell commands resolve them. Cached per
/// process, like the configured shell.
static HELPERS: Mutex<String> = Mutex::new(String::new());

fn g<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// Record the userland dir ("" = none) — called from session_start.
pub fn set_userland_dir(p: &str) {
    *g(&USERLAND) = p.to_string();
}

/// The configured userland dir ("" = none).
pub fn userland_dir() -> String {
    g(&USERLAND).clone()
}

/// Record the agent `bin` dir ("" = none) — called from session_start.
pub fn set_helpers_dir(p: &str) {
    *g(&HELPERS) = p.to_string();
}

/// The configured agent `bin` dir ("" = none).
pub fn helpers_dir() -> String {
    g(&HELPERS).clone()
}

/// `PATH` separator for this platform: `;` on Windows, `:` on POSIX.
pub const PATH_SEP: char = if cfg!(windows) { ';' } else { ':' };

/// `userland;path` (empty base → just the userland dir).
fn prepend_path(userland: &str, path_val: &str) -> String {
    if path_val.is_empty() {
        userland.to_string()
    } else {
        format!("{userland}{PATH_SEP}{path_val}")
    }
}

/// The PATH a spawn gets over `base`: agent `bin` helpers first, then the
/// userland applets, then `base` — each empty dir drops out. Used by both
/// spawn paths so confined and bare children resolve helpers identically.
fn child_path(base: &str) -> String {
    let mut p = base.to_string();
    // prepend order is reversed: userland lands directly over `base`, the
    // helpers ahead of it — final order helpers;userland;base
    for dir in [userland_dir(), helpers_dir()] {
        if !dir.is_empty() {
            p = prepend_path(&dir, &p);
        }
    }
    p
}

/// Operational rule (memo E4/E5): broad read of the system root — `C:\` on
/// Windows (0.16 s measured; makes profile/system reads work on T3-class
/// tiers, harmless ambient on T1), `/` on Unix hosts EXCEPT Linux (the
/// mxc filesystem policy ro-binds it either way; a Linux host takes
/// [`LINUX_GUEST_READONLY_ROOTS`] instead — see [`readonly_roots`]).
#[cfg(windows)]
pub const READONLY_ROOT: &str = "C:\\";
#[cfg(not(windows))]
pub const READONLY_ROOT: &str = "/";

/// Where a request will be enforced. Everything backend-specific follows
/// the TARGET rather than the host compiling this code: the `wsl` jobs build
/// a [`Target::Linux`] request on a Windows host and apply it inside the
/// distro, where mxc resolves to Bubblewrap.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Target {
    /// This host (Windows → ProcessContainer, macOS → Seatbelt, Linux →
    /// Bubblewrap): host command-line quoting, [`READONLY_ROOT`] (the
    /// explicit [`LINUX_GUEST_READONLY_ROOTS`] list on a Linux host — one
    /// construction with [`Target::Linux`]), the agent-helper PATH prepend,
    /// and — on a Linux host — Bubblewrap's deny-only ingress.
    Host,
    /// A Linux guest (today: inside WSL): POSIX `/bin/sh -c` quoting, the
    /// explicit [`LINUX_GUEST_READONLY_ROOTS`] (never `/` — a policy mount
    /// at the root covers the sandbox's writable `/dev`, mxc#2039),
    /// deny-only ingress (Bubblewrap refuses any inbound-accepting
    /// posture), and no host-side helper PATH prepend (those directories
    /// are Windows paths).
    Linux,
}

/// The Linux guest's broad-read roots — the `Target::Linux` counterpart of
/// [`READONLY_ROOT`], minus `/` itself: mxc's Bubblewrap backend emits
/// policy mounts after its standard virtual filesystems, so a
/// `readonlyPaths: ["/"]` entry re-binds the root over the sandbox's
/// writable `/dev` and every write to `/dev/null` fails with
/// `Permission denied` (microsoft/mxc#2039).
///
/// The backend's deny-by-default baseline already covers `/bin`, `/sbin`,
/// `/lib*`, `/usr/{bin,sbin,lib*,libexec,share}` and `/etc` (plus the DNS
/// stub-resolver dirs); this list adds the rest of the tree a workload
/// legitimately reads, keeping the broad READ the old `readonlyPaths:
/// ["/"]` granted. Deny-by-default means anything NOT listed is invisible
/// — a new entry belongs here whenever a read outside them shows up.
///
/// The list is a maximum, not a promise: [`filter_accessible`] drops
/// entries the invoking user cannot actually read (`/root` under mode 700
/// for a normal user) or that do not exist on this distro, because mxc
/// refuses a grant it cannot delegate to the sandbox.
pub const LINUX_GUEST_READONLY_ROOTS: &[&str] = &[
    "/home",
    "/boot",
    "/media",
    "/mnt",
    "/opt",
    "/root",
    "/run",
    "/srv",
    "/snap",
    "/sys",
    "/usr/local",
    "/var",
];

/// The read-only roots a request gets for `target`: the broad host root on
/// this host ([`READONLY_ROOT`]), the explicit guest list in a Linux guest
/// ([`LINUX_GUEST_READONLY_ROOTS`]) — and, on a NATIVE Linux host, that
/// same list: Bubblewrap resolves `Target::Host` there exactly as it does
/// a Linux guest, so a `readonlyPaths: ["/"]` entry would re-bind the
/// root over the sandbox's writable `/dev` (microsoft/mxc#2039) just the
/// same. One construction for both Linux shapes.
pub fn readonly_roots(target: Target) -> Vec<&'static str> {
    match target {
        Target::Host if cfg!(target_os = "linux") => LINUX_GUEST_READONLY_ROOTS.to_vec(),
        Target::Host => vec![READONLY_ROOT],
        Target::Linux => LINUX_GUEST_READONLY_ROOTS.to_vec(),
    }
}

/// Drop the roots the invoking user cannot actually read or that do not
/// exist — mxc refuses a grant it cannot delegate to the sandbox ("the
/// invoking user does not have read access, so it cannot be delegated to
/// the sandbox"; `/root` under mode 700 for a normal user is the common
/// one), and a strict bind of a missing source would fail the spawn. The
/// deny-by-default baseline still covers the system dirs, so nothing
/// readable is lost by narrowing here.
///
/// A FILE is checked by OPENING it: `read_dir` on a file fails with
/// `ENOTDIR`, and a filter built on it would silently drop a valid
/// read-only grant for a payload-script file.
pub fn filter_accessible(paths: Vec<String>) -> Vec<String> {
    fn readable(p: &str) -> bool {
        let Ok(meta) = std::fs::metadata(p) else {
            return false;
        };
        if meta.is_dir() {
            std::fs::read_dir(p).is_ok()
        } else {
            std::fs::File::open(p).is_ok()
        }
    }
    let mut dropped = Vec::new();
    let kept: Vec<String> = paths
        .into_iter()
        .filter(|p| {
            let ok = readable(p);
            if !ok {
                dropped.push(p.clone());
            }
            ok
        })
        .collect();
    if !dropped.is_empty() {
        crate::bg::dbg::trace(serde_json::json!({
            "phase": "readonly_roots_narrowed",
            "dropped": dropped,
        }));
    }
    kept
}

/// Build the confined spawn request for `argv` on THIS host with the
/// epoch's write roots ([`Target::Host`]).
pub fn build_request(
    argv: &[String],
    cwd: &str,
    env_extra: &[(String, String)],
    write_roots: &[String],
) -> ContainerRequest {
    build_request_for(Target::Host, argv, cwd, env_extra, write_roots)
}

/// Build the confined spawn request for `argv` under `target`'s rules.
///
/// - filesystem: `write_roots` read-write + the target's read-only roots
///   ([`readonly_roots`]; E4/E5 rule). On a Linux host the read-only list
///   is narrowed to what the invoking user can really read
///   ([`filter_accessible`]) — the list is evaluated where its paths exist
///   (the WSL guest builds its request inside the distro; a non-Linux host
///   never has these roots to filter);
/// - network: always allowed (README product posture — srt-win parity),
///   except that a Linux guest takes Bubblewrap's deny-only ingress;
/// - UI: enabled (`ui.disable=false`) — cmd/powershell/brush console init
///   needs win32k on this host (E8 quirk);
/// - env: supplied entries layer over the inherited default (E8 quirk:
///   `inherit_default_environment` is required for PATH), with the LC pins
///   (Go `proc.mergeEnv`: LC_ALL neutralized, LC_MESSAGES=C so denial text
///   stays classifiable);
/// - timeout: `0` = no backend timeout (schema §process.timeout) — the bg
///   layer's auto-background and the tool's own timers govern;
/// - cwd: explicit (E8 quirk: backend default is not the caller's dir).
pub fn build_request_for(
    target: Target,
    argv: &[String],
    cwd: &str,
    env_extra: &[(String, String)],
    write_roots: &[String],
) -> ContainerRequest {
    let mut req = ContainerRequest::new(command_line_for(target, argv));
    req.containment = Containment::Process;
    let mut readonly: Vec<String> = readonly_roots(target)
        .iter()
        .map(|r| (*r).to_string())
        .collect();
    // The accessibility filter runs where these roots actually exist (a
    // Linux host — native or the WSL guest): `/root` the user cannot read,
    // a path this distro lacks, and never `read_dir` on a FILE (that would
    // drop a valid payload-script grant).
    if cfg!(target_os = "linux") {
        readonly = filter_accessible(readonly);
    }
    req.filesystem = Some(FilesystemPolicy {
        readwrite_paths: write_roots.to_vec(),
        readonly_paths: readonly,
        denied_paths: vec![],
        clear_policy_on_exit: Some(true),
    });
    // Bubblewrap (the Linux backend — e.g. mxc running inside WSL) refuses
    // any inbound-accepting posture: slirp has no route in and the schema
    // carries no port list to forward, so ingress is deny-only there (both
    // fields must be deny). Windows (ProcessContainer) and macOS (Seatbelt)
    // keep allow/allow — the README product posture. A native Linux host
    // hits the same Bubblewrap rule.
    let deny_ingress = target == Target::Linux || cfg!(target_os = "linux");
    let ingress_action = if deny_ingress {
        NetworkAction::Deny
    } else {
        NetworkAction::Allow
    };
    req.network = Some(NetworkPolicy {
        egress: Some(NetworkEgressPolicy {
            default: Some(NetworkAction::Allow),
            ..Default::default()
        }),
        ingress: Some(NetworkIngressPolicy {
            default: Some(ingress_action),
            host_loopback: Some(ingress_action),
        }),
        ..Default::default()
    });
    req.ui = Some(UiPolicy {
        disable: false,
        ..UiPolicy::default()
    });
    req.timeout_ms = Some(0);
    req.working_directory = Some(cwd.to_string());
    let mut env: Vec<(String, String)> = env_extra
        .iter()
        .filter(|(k, _)| {
            !k.eq_ignore_ascii_case("LC_ALL") && !k.eq_ignore_ascii_case("LC_MESSAGES")
        })
        .cloned()
        .collect();
    env.push(("LC_ALL".to_string(), String::new()));
    env.push(("LC_MESSAGES".to_string(), "C".to_string()));
    // Agent helpers + userland applets first on PATH (resolve order:
    // `<agentDir>/bin`, applets, then inherited host). An env_extra PATH
    // (callers today pass none) stays the base — child_path prepends to it
    // instead of being replaced. Host-side dirs only: a Linux guest's PATH
    // must not carry Windows helper directories.
    if target == Target::Host && (!userland_dir().is_empty() || !helpers_dir().is_empty()) {
        let idx = env.iter().position(|(k, _)| k.eq_ignore_ascii_case("PATH"));
        match idx {
            Some(i) => {
                let base = env[i].1.clone();
                env[i].1 = child_path(&base);
            }
            None => {
                let host = std::env::var("PATH").unwrap_or_default();
                env.push(("PATH".to_string(), child_path(&host)));
            }
        }
    }
    req.environment = Some(env);
    req.inherit_default_environment = Some(true);
    req
}

/// Join argv into one command line (SDK `command` is a single string),
/// quoted for the parser this host's backend feeds it to — see
/// [`command_line_windows`] / [`command_line_posix`].
pub fn command_line(argv: &[String]) -> String {
    command_line_for(Target::Host, argv)
}

/// Windows `CreateProcessW`'s hard ceiling on ONE command line: 32,767
/// UTF-16 code units **including** the terminating NUL, so the widest line
/// that can ever spawn is 32,766 units. It reaches every Windows spawn:
/// the confined backend widens our joined line into `CreateProcessW`
/// verbatim (mxc `base_container_runner`: `to_wide(&request.script_code)`)
/// and the bare backend builds its own line from argv — past the ceiling
/// neither ever gets as far as running anything.
pub const WINDOWS_CMDLINE_LIMIT: usize = 32_766;

/// Headroom kept below [`WINDOWS_CMDLINE_LIMIT`]: a payload whose joined
/// line crosses [`WINDOWS_CMDLINE_TRIGGER`] moves into a script file (the
/// spawn becomes `bash <file>` instead of `bash -c <payload>`), so a line
/// that only just fits — plus any quoting or backend wrapping around it —
/// never reaches the ceiling itself.
pub const WINDOWS_CMDLINE_HEADROOM: usize = 1_024;

/// The joined-line length at which an over-long payload is rerouted into a
/// script file — [`WINDOWS_CMDLINE_LIMIT`] minus [`WINDOWS_CMDLINE_HEADROOM`].
pub const WINDOWS_CMDLINE_TRIGGER: usize = WINDOWS_CMDLINE_LIMIT - WINDOWS_CMDLINE_HEADROOM;

/// Does `argv`'s Windows command line cross [`WINDOWS_CMDLINE_TRIGGER`]?
/// Measured AFTER quoting, in UTF-16 code units (the unit `CreateProcessW`
/// counts) — the joined line is exactly what the platform sees.
pub fn windows_cmdline_over_limit(argv: &[String]) -> bool {
    command_line_windows(argv).encode_utf16().count() > WINDOWS_CMDLINE_TRIGGER
}

/// Linux's hard ceiling on ONE argument to `execve`: `MAX_ARG_STRLEN`,
/// 128 KiB on every current kernel (`fs/exec.c`). It reaches every Linux
/// spawn — the confined backend runs our joined line as the single
/// argument of `/bin/sh -c`, the bare backend passes `bash -c <payload>`
/// verbatim — and past it the spawn fails with `E2BIG` before the command
/// runs. (`ARG_MAX` alone is NOT sufficient: that is the whole-env
/// budget, not the per-argument one.)
pub const LINUX_MAX_ARG_STRLEN: usize = 128 * 1024;

/// Headroom kept below [`LINUX_MAX_ARG_STRLEN`]: the payload is measured
/// as the JOINED, POSIX-QUOTED line (quoting only ever grows it, and the
/// backend wraps it once more), so a payload whose line crosses
/// [`LINUX_CMDLINE_TRIGGER`] moves into a script file and the line that
/// must fit is only `bash <file>`.
pub const LINUX_CMDLINE_HEADROOM: usize = 16 * 1024;

/// The joined-line length (bytes, after POSIX quoting) at which an
/// over-long payload is rerouted into a script file —
/// [`LINUX_MAX_ARG_STRLEN`] minus [`LINUX_CMDLINE_HEADROOM`] (112 KiB).
pub const LINUX_CMDLINE_TRIGGER: usize = LINUX_MAX_ARG_STRLEN - LINUX_CMDLINE_HEADROOM;

/// Does `argv`'s POSIX command line cross [`LINUX_CMDLINE_TRIGGER`]?
/// Measured in BYTES after quoting — the unit the kernel counts — so a
/// non-ASCII payload (one char, many bytes) can never slip under a
/// character-counting check.
pub fn linux_cmdline_over_limit(argv: &[String]) -> bool {
    command_line_posix(argv).len() > LINUX_CMDLINE_TRIGGER
}

/// Join argv under `target`'s parser: Windows `CommandLineToArgvW` rules
/// for [`Target::Host`] on Windows, POSIX `/bin/sh -c` rules for a Linux
/// guest (mxc maps the Bubblewrap backend to PosixShell — see
/// [`command_line_posix`]).
pub fn command_line_for(target: Target, argv: &[String]) -> String {
    match target {
        Target::Linux => command_line_posix(argv),
        // Host rules follow the host OS (Windows → CommandLineToArgvW,
        // otherwise POSIX) — dispatch directly so this never calls back into
        // `command_line`.
        Target::Host if cfg!(windows) => command_line_windows(argv),
        Target::Host => command_line_posix(argv),
    }
}

/// Join argv under Windows rules: standard MSVC/`CommandLineToArgvW`
/// quoting — args with spaces or quotes are wrapped; backslashes before a
/// quote (or at the end of a quoted arg) are doubled; `"` is escaped as
/// `\"`. (Always compiled so the parity tests run on every host.)
pub fn command_line_windows(argv: &[String]) -> String {
    argv.iter()
        .map(|a| quote_arg(a))
        .collect::<Vec<_>>()
        .join(" ")
}

/// Join argv under POSIX rules for `/bin/sh -c`: single quotes around
/// anything that is not a plain shell-safe token (`'` → `'\''`), mirroring
/// mxc's `append_posix_shell` so argv data never becomes shell syntax
/// (`$`, backticks, `;`, `*`, … stay literal).
pub fn command_line_posix(argv: &[String]) -> String {
    argv.iter()
        .map(|a| quote_arg_posix(a))
        .collect::<Vec<_>>()
        .join(" ")
}

fn quote_arg_posix(a: &str) -> String {
    if !a.is_empty()
        && a.bytes().all(|b| {
            matches!(
                b,
                b'a'..=b'z'
                    | b'A'..=b'Z'
                    | b'0'..=b'9'
                    | b'_'
                    | b'@'
                    | b'%'
                    | b'+'
                    | b'='
                    | b':'
                    | b','
                    | b'.'
                    | b'/'
                    | b'-'
            )
        })
    {
        return a.to_string();
    }
    let mut out = String::from("'");
    for c in a.chars() {
        if c == '\'' {
            out.push_str("'\\''");
        } else {
            out.push(c);
        }
    }
    out.push('\'');
    out
}

fn quote_arg(a: &str) -> String {
    let needs_quotes = a.is_empty() || a.contains([' ', '\t', '\n', '\r', '"']);
    if !needs_quotes {
        return a.to_string();
    }
    let mut out = String::from('"');
    let mut backslashes = 0usize;
    for c in a.chars() {
        match c {
            '\\' => backslashes += 1,
            '"' => {
                out.push_str(&"\\".repeat(backslashes * 2 + 1));
                out.push('"');
                backslashes = 0;
            }
            _ => {
                out.push_str(&"\\".repeat(backslashes));
                backslashes = 0;
                out.push(c);
            }
        }
    }
    out.push_str(&"\\".repeat(backslashes * 2));
    out.push('"');
    out
}

/// The bare (`danger-full-access`) spawn environment — Go `proc.mergeEnv`:
/// inherit the parent, drop `LC_ALL`/`LC_MESSAGES` (LC_ALL would override
/// LC_MESSAGES and hide denial text from classification), apply `extra`
/// last-wins (case-insensitive key), pin `LC_MESSAGES=C`.
///
/// Non-UTF-8 env pairs (possible on Unix) are skipped rather than panic —
/// the spec type carries `String` pairs only.
pub fn bare_env(extra: &[(String, String)]) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = Vec::new();
    for (k, v) in std::env::vars_os() {
        let (Some(k), Some(v)) = (k.to_str(), v.to_str()) else {
            continue;
        };
        let lk = k.to_lowercase();
        if lk == "lc_all" || lk == "lc_messages" {
            continue;
        }
        out.push((k.to_string(), v.to_string()));
    }
    for (k, v) in extra {
        if k.to_lowercase() == "lc_all" {
            continue;
        }
        let lk = k.to_lowercase();
        out.retain(|(ek, _)| ek.to_lowercase() != lk);
        out.push((k.clone(), v.clone()));
    }
    out.retain(|(k, _)| !k.eq_ignore_ascii_case("lc_messages"));
    out.push(("LC_MESSAGES".to_string(), "C".to_string()));
    // Same prepend as the confined path: agent helpers and applets before
    // the inherited PATH.
    if !userland_dir().is_empty() || !helpers_dir().is_empty() {
        let idx = out.iter().position(|(k, _)| k.eq_ignore_ascii_case("PATH"));
        match idx {
            Some(i) => {
                let base = out[i].1.clone();
                out[i].1 = child_path(&base);
            }
            None => out.push(("PATH".to_string(), child_path(""))),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Serializes the USERLAND-mutating tests with the env-reading ones.
    static TEST_MU: Mutex<()> = Mutex::new(());

    fn args(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn quoting_basics() {
        // Windows rules (the parity suite) — exercised on every host.
        assert_eq!(
            command_line_windows(&args(&["cmd.exe", "/c", "echo", "hi"])),
            "cmd.exe /c echo hi"
        );
        assert_eq!(
            command_line_windows(&args(&["C:\\Program Files\\a\\brush.exe", "-c", "echo hi"])),
            "\"C:\\Program Files\\a\\brush.exe\" -c \"echo hi\""
        );
        assert_eq!(command_line_windows(&args(&[""])), "\"\"");
        // embedded quote
        assert_eq!(quote_arg(r#"say "hi""#), r#""say \"hi\"""#);
        // no metachars → no quotes: backslashes are literal outside quotes
        // (CommandLineToArgvW treats them specially only before a quote)
        assert_eq!(quote_arg("C:\\dir\\"), "C:\\dir\\");
        // inside quotes: trailing backslashes double
        assert_eq!(
            quote_arg("C:\\dir with space\\"),
            "\"C:\\dir with space\\\\\""
        );
        // backslash before an embedded quote
        assert_eq!(quote_arg(r#"a\"b"#), r#""a\\\"b""#);
    }

    #[test]
    fn quoting_posix_basics() {
        // Unix rules: the command string reaches `/bin/sh -c` (mxc maps the
        // Bubblewrap/Seatbelt backends to PosixShell), so shell metacharacters
        // must never leak unquoted.
        assert_eq!(
            command_line_posix(&args(&["/bin/bash", "-c", "echo hi"])),
            "/bin/bash -c 'echo hi'"
        );
        assert_eq!(command_line_posix(&args(&[""])), "''");
        assert_eq!(quote_arg_posix("plain-token_1.2/3"), "plain-token_1.2/3");
        assert_eq!(quote_arg_posix("a b"), "'a b'");
        assert_eq!(quote_arg_posix("it's"), "'it'\\''s'");
        assert_eq!(quote_arg_posix("$(rm -rf /)"), "'$(rm -rf /)'");
        assert_eq!(quote_arg_posix("a;rm -rf b"), "'a;rm -rf b'");
        assert_eq!(quote_arg_posix("`whoami`"), "'`whoami`'");
        assert_eq!(quote_arg_posix("*"), "'*'");
    }

    /// The reroute trigger: a normal command never trips it, the exact
    /// threshold stays inline, one unit over it does not.
    #[test]
    fn windows_cmdline_trigger_fires_only_over_the_threshold() {
        let shell = r"C:\Program Files\Git\bin\bash.exe";
        let short = args(&[shell, "-c", "echo hi"]);
        assert!(
            !windows_cmdline_over_limit(&short),
            "an ordinary payload stays inline"
        );
        // the rendered prefix — the shell path carries spaces, so it is
        // QUOTED: measure the real join instead of guessing it
        let prefix = command_line_windows(&args(&[shell, "-c", ""])).len() - 2; // − the `""` an empty payload renders as
        assert!(
            prefix < WINDOWS_CMDLINE_TRIGGER,
            "the prefix alone must fit"
        );
        let at = "a".repeat(WINDOWS_CMDLINE_TRIGGER - prefix);
        assert_eq!(
            command_line_windows(&args(&[shell, "-c", &at]))
                .encode_utf16()
                .count(),
            WINDOWS_CMDLINE_TRIGGER,
            "exactly at the trigger is still inline"
        );
        assert!(
            !windows_cmdline_over_limit(&args(&[shell, "-c", &at])),
            "at the trigger: no"
        );
        let over = "a".repeat(WINDOWS_CMDLINE_TRIGGER - prefix + 1);
        assert!(
            windows_cmdline_over_limit(&args(&[shell, "-c", &over])),
            "one unit over: yes"
        );
        // the platform counts UTF-16 units, not chars: an astral char is one
        // char but two units, so a char-counting check would miss this line
        let emoji = "😀";
        let n = WINDOWS_CMDLINE_TRIGGER - prefix + 1;
        let s = emoji.repeat(n);
        assert!(
            s.chars().count() < WINDOWS_CMDLINE_TRIGGER,
            "char count stays under"
        );
        assert!(
            windows_cmdline_over_limit(&args(&[shell, "-c", &s])),
            "utf16 units over: yes"
        );
    }

    /// The Linux reroute trigger: measured in BYTES after POSIX quoting,
    /// exactly at the threshold stays inline, one byte over moves — and a
    /// non-ASCII payload whose CHAR count is far below the trigger still
    /// trips it (the kernel counts bytes, not chars).
    #[test]
    fn linux_arg_trigger_fires_over_the_threshold_in_bytes() {
        let shell = "/usr/bin/bash";
        // the rendered prefix — measure the real join, never guess it
        let prefix = command_line_posix(&args(&[shell, "-c", ""])).len() - 2; // − the `''` an empty payload renders as
        assert!(prefix < LINUX_CMDLINE_TRIGGER, "the prefix alone must fit");
        let at = "a".repeat(LINUX_CMDLINE_TRIGGER - prefix);
        assert_eq!(
            command_line_posix(&args(&[shell, "-c", &at])).len(),
            LINUX_CMDLINE_TRIGGER,
            "exactly at the trigger is still inline"
        );
        assert!(
            !linux_cmdline_over_limit(&args(&[shell, "-c", &at])),
            "at the trigger: no"
        );
        let over = "a".repeat(LINUX_CMDLINE_TRIGGER - prefix + 1);
        assert!(
            linux_cmdline_over_limit(&args(&[shell, "-c", &over])),
            "one byte over: yes"
        );
        // an ordinary command never trips it
        assert!(!linux_cmdline_over_limit(&args(&[shell, "-c", "echo hi"])));
        // `é` is one char, two bytes, and never shell-safe (so it is always
        // quoted): a payload with HALF the trigger's worth of chars has
        // twice that in bytes and must still move into a script file.
        let n = LINUX_CMDLINE_TRIGGER / 2;
        let non_ascii = "é".repeat(n);
        let line = command_line_posix(&args(&[shell, "-c", &non_ascii]));
        assert!(
            line.chars().count() < LINUX_CMDLINE_TRIGGER,
            "char count stays under: {}",
            line.chars().count()
        );
        assert!(
            linux_cmdline_over_limit(&args(&[shell, "-c", &non_ascii])),
            "byte count is what the kernel enforces"
        );
        // the ceiling and its headroom are definitional: the kernel's
        // 128 KiB constant above, minus 16 KiB of headroom
    }

    /// The accessibility filter: a readable FILE grant survives (it is
    /// checked by opening — `read_dir` on a file fails with ENOTDIR and
    /// must never drop a payload-script grant), missing paths are dropped.
    #[test]
    fn accessibility_filter_keeps_files_and_drops_missing_paths() {
        let dir = std::env::temp_dir().join("pi-req-filter");
        std::fs::create_dir_all(&dir).expect("dir");
        let file = dir.join("payload.sh");
        std::fs::write(&file, b"echo hi").expect("file");
        let missing = dir.join("no-such-file.sh");
        let missing_dir = dir.join("no-such-dir");
        // the property the WSL guest's read-only grants depend on
        assert!(
            std::fs::read_dir(&file).is_err(),
            "read_dir on a file fails — the filter must not be built on it"
        );
        let kept = filter_accessible(vec![
            file.to_string_lossy().into_owned(),
            missing.to_string_lossy().into_owned(),
            missing_dir.to_string_lossy().into_owned(),
            dir.to_string_lossy().into_owned(),
        ]);
        assert!(
            kept.contains(&file.to_string_lossy().into_owned()),
            "the file grant survives"
        );
        assert!(
            kept.contains(&dir.to_string_lossy().into_owned()),
            "a readable dir survives"
        );
        assert_eq!(kept.len(), 2, "missing paths are dropped: {kept:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// One construction for both Linux shapes: a native Linux host takes
    /// the same broad-read list as a Linux guest (never `/`), every other
    /// host keeps its own system root.
    #[test]
    fn native_linux_hosts_share_the_guest_readonly_construction() {
        let host = readonly_roots(Target::Host);
        if cfg!(target_os = "linux") {
            assert_eq!(
                host, LINUX_GUEST_READONLY_ROOTS,
                "unified with the guest list"
            );
            assert!(!host.contains(&"/"), "never `/` on Bubblewrap");
        } else {
            assert_eq!(
                host,
                vec![READONLY_ROOT],
                "Windows/macOS keep the system root"
            );
        }
        assert_eq!(readonly_roots(Target::Linux), LINUX_GUEST_READONLY_ROOTS);
    }

    #[test]
    fn command_line_dispatches_to_host_rules() {
        let a = args(&["a b", "c"]);
        if cfg!(windows) {
            assert_eq!(command_line(&a), command_line_windows(&a));
        } else {
            assert_eq!(command_line(&a), command_line_posix(&a));
        }
    }

    /// A Linux-guest request (the `wsl` jobs build this on Windows and apply
    /// it inside the distro): POSIX quoting, `/` read-only, deny-only
    /// ingress, and no Windows helper directories on PATH.
    #[test]
    fn linux_target_request_shape() {
        let _t = TEST_MU.lock().unwrap_or_else(|e| e.into_inner());
        set_userland_dir(r"C:\ubin");
        set_helpers_dir(r"C:\agent\bin");
        let roots = vec!["/mnt/c/ws".to_string(), "/tmp".to_string()];
        let req = build_request_for(
            Target::Linux,
            &args(&["/bin/bash", "-c", "echo hi"]),
            "/mnt/c/ws",
            &[("FOO".into(), "bar".into())],
            &roots,
        );
        assert_eq!(
            req.command, "/bin/bash -c 'echo hi'",
            "POSIX quoting: Bubblewrap parses through /bin/sh -c"
        );
        assert_eq!(req.working_directory.as_deref(), Some("/mnt/c/ws"));
        let fs = req.filesystem.expect("fs");
        // The guest gets the explicit broad-read list, never `/` (on a
        // Linux host the list is additionally narrowed to what this
        // machine can really read — see `filter_accessible` tests).
        assert!(
            fs.readonly_paths
                .iter()
                .all(|r| LINUX_GUEST_READONLY_ROOTS.contains(&r.as_str())),
            "only entries of the guest list: {:?}",
            fs.readonly_paths
        );
        if !cfg!(target_os = "linux") {
            assert_eq!(
                fs.readonly_paths,
                LINUX_GUEST_READONLY_ROOTS
                    .iter()
                    .map(|r| (*r).to_string())
                    .collect::<Vec<_>>(),
                "a non-Linux host has nothing to filter"
            );
        }
        assert!(
            !fs.readonly_paths.iter().any(|r| r == "/"),
            "a policy mount at / would cover the sandbox's writable /dev (mxc#2039): {:?}",
            fs.readonly_paths
        );
        assert_eq!(fs.readwrite_paths, roots);
        let net = req.network.expect("net");
        assert_eq!(net.egress.unwrap().default, Some(NetworkAction::Allow));
        let ing = net.ingress.expect("ingress");
        assert_eq!(
            ing.default,
            Some(NetworkAction::Deny),
            "Bubblewrap is deny-only inbound"
        );
        assert_eq!(ing.host_loopback, Some(NetworkAction::Deny));
        let env = req.environment.expect("env");
        assert!(
            !env.iter().any(|(k, _)| k.eq_ignore_ascii_case("path")),
            "Windows helper dirs must not leak into a Linux guest: {env:?}"
        );
        assert!(env.contains(&("FOO".into(), "bar".into())));
        assert!(env.contains(&("LC_MESSAGES".into(), "C".into())));
        set_userland_dir("");
        set_helpers_dir("");
    }

    #[test]
    fn request_shape() {
        let _t = TEST_MU.lock().unwrap_or_else(|e| e.into_inner());
        set_userland_dir("");
        let roots = vec!["C:\\ws".to_string(), "C:\\Temp".to_string()];
        let req = build_request(
            &args(&["C:\\bin\\brush.exe", "-c", "echo hi"]),
            "C:\\ws",
            &[("FOO".into(), "bar".into())],
            &roots,
        );
        assert_eq!(
            req.command,
            if cfg!(windows) {
                "C:\\bin\\brush.exe -c \"echo hi\""
            } else {
                // POSIX rules: backslashes are not shell-safe, so the
                // shell path is single-quoted too (never a bare `\` in
                // front of the parser)
                "'C:\\bin\\brush.exe' -c 'echo hi'"
            },
            "quoting follows the host backend's parser"
        );
        assert_eq!(req.working_directory.as_deref(), Some("C:\\ws"));
        assert_eq!(req.timeout_ms, Some(0), "0 = no backend timeout");
        assert!(matches!(req.containment, Containment::Process));
        let fs = req.filesystem.expect("fs");
        assert_eq!(fs.readwrite_paths, roots);
        if cfg!(target_os = "linux") {
            // Native Linux takes the same broad-read construction as a
            // Linux guest (never `/`), narrowed to what this machine can
            // really read — the mxc#2039-safe behaviour, unified.
            assert!(
                !fs.readonly_paths.iter().any(|r| r == "/"),
                "native Linux must not ro-bind / over the writable /dev: {:?}",
                fs.readonly_paths
            );
            assert!(
                fs.readonly_paths
                    .iter()
                    .all(|r| LINUX_GUEST_READONLY_ROOTS.contains(&r.as_str())),
                "the unified guest/host list: {:?}",
                fs.readonly_paths
            );
            assert!(
                !fs.readonly_paths.iter().any(|r| r == "/root"),
                "an unreadable root is filtered out: {:?}",
                fs.readonly_paths
            );
        } else {
            assert_eq!(fs.readonly_paths, vec![READONLY_ROOT.to_string()]);
        }
        assert!(fs.denied_paths.is_empty());
        assert_eq!(fs.clear_policy_on_exit, Some(true));
        let ui = req.ui.expect("ui");
        assert!(!ui.disable, "console init needs win32k (E8 quirk)");
        let net = req.network.expect("net");
        assert_eq!(net.egress.unwrap().default, Some(NetworkAction::Allow));
        let ing = net.ingress.unwrap();
        // Ingress posture follows the host backend: Bubblewrap (Linux, e.g.
        // mxc inside WSL) accepts deny only; Windows/macOS allow.
        let (want_default, want_loopback) = if cfg!(target_os = "linux") {
            (NetworkAction::Deny, NetworkAction::Deny)
        } else {
            (NetworkAction::Allow, NetworkAction::Allow)
        };
        assert_eq!(ing.default, Some(want_default));
        assert_eq!(ing.host_loopback, Some(want_loopback));
        assert_eq!(
            req.inherit_default_environment,
            Some(true),
            "PATH needs inherit (E8)"
        );
        let env = req.environment.expect("env");
        assert!(env.contains(&("FOO".into(), "bar".into())));
        assert!(env.contains(&("LC_MESSAGES".into(), "C".into())));
        assert!(env.contains(&("LC_ALL".into(), String::new())));
    }

    #[test]
    fn bare_env_parity() {
        let _t = TEST_MU.lock().unwrap_or_else(|e| e.into_inner());
        set_userland_dir("");
        let env = bare_env(&[("FOO".into(), "1".into()), ("lc_all".into(), "X".into())]);
        assert!(env.iter().any(|(k, _)| k == "FOO"));
        assert!(env.iter().any(|(k, v)| k == "LC_MESSAGES" && v == "C"));
        assert!(
            !env.iter().any(|(k, _)| k.eq_ignore_ascii_case("lc_all")),
            "LC_ALL always dropped"
        );
        // last-wins: overriding an inherited key replaces it once
        let env = bare_env(&[("Path".into(), "rewritten".into())]);
        let path_count = env
            .iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case("path"))
            .count();
        assert_eq!(path_count, 1, "extras replace, not append");
        assert_eq!(
            env.iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("path"))
                .unwrap()
                .1,
            "rewritten"
        );
    }

    #[test]
    fn userland_prepends_to_child_path() {
        let _t = TEST_MU.lock().unwrap_or_else(|e| e.into_inner());
        set_userland_dir(r"C:\ubin");
        let host = std::env::var("PATH").unwrap_or_default();

        // confined: PATH = userland first, then the full host PATH
        let req = build_request(
            &args(&["brush.exe", "-c", "x"]),
            "C:\\ws",
            &[],
            &[r"C:\ws".into()],
        );
        let env = req.environment.expect("env");
        let path = env
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("PATH"))
            .expect("PATH");
        assert_eq!(
            path.1,
            format!("C:\\ubin{PATH_SEP}{host}"),
            "userland precedes host PATH"
        );

        // env_extra-carried PATH stays the base — prepend, don't replace
        let req2 = build_request(
            &args(&["brush.exe"]),
            "C:\\ws",
            &[("PATH".into(), "D:\\only".into())],
            &[],
        );
        let env2 = req2.environment.expect("env");
        let p2 = env2
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("PATH"))
            .unwrap();
        assert_eq!(p2.1, format!("C:\\ubin{PATH_SEP}D:\\only"));

        // bare: inherited PATH gets the prepend, exactly one PATH key
        let envb = bare_env(&[]);
        let paths: Vec<_> = envb
            .iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case("path"))
            .collect();
        assert_eq!(paths.len(), 1);
        assert!(
            paths[0].1.starts_with(&format!("C:\\ubin{PATH_SEP}")),
            "{}",
            paths[0].1
        );

        // reset: no residue
        set_userland_dir("");
        let pc = bare_env(&[])
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("path"))
            .unwrap()
            .1
            .clone();
        assert!(!pc.starts_with(&format!("C:\\ubin{PATH_SEP}")), "{pc}");
    }

    /// The agent `bin` dir (extension API `get_agent_dir()` + `/bin`) leads
    /// the child PATH in BOTH spawn paths, ahead of the userland applets,
    /// and resets to nothing like the userland seam does.
    #[test]
    fn agent_bin_prepends_to_child_path() {
        let _t = TEST_MU.lock().unwrap_or_else(|e| e.into_inner());
        set_userland_dir(r"C:\ubin");
        set_helpers_dir(r"C:\agent\bin");
        let host = std::env::var("PATH").unwrap_or_default();

        // confined: helpers;userland;host
        let req = build_request(
            &args(&["brush.exe", "-c", "x"]),
            "C:\\ws",
            &[],
            &[r"C:\ws".into()],
        );
        let env = req.environment.expect("env");
        let path = env
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("PATH"))
            .expect("PATH");
        assert_eq!(
            path.1,
            format!("C:\\agent\\bin{PATH_SEP}C:\\ubin{PATH_SEP}{host}")
        );

        // bare: same order, exactly one PATH key
        let envb = bare_env(&[]);
        let paths: Vec<_> = envb
            .iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case("path"))
            .collect();
        assert_eq!(paths.len(), 1);
        assert!(
            paths[0]
                .1
                .starts_with(&format!("C:\\agent\\bin{PATH_SEP}C:\\ubin{PATH_SEP}")),
            "{}",
            paths[0].1
        );

        // reset: no residue
        set_userland_dir("");
        set_helpers_dir("");
        let pc = bare_env(&[])
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("path"))
            .unwrap()
            .1
            .clone();
        assert!(
            !pc.starts_with(&format!("C:\\agent\\bin{PATH_SEP}")),
            "{pc}"
        );
    }
}
