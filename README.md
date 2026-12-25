# pig-bg-tasks

Background bash jobs for PiG, written in Rust, with an optional [mxc](https://github.com/microsoft/mxc)
permission sandbox. It is a port of [`pi-bg-tasks`](https://www.npmjs.com/package/pi-bg-tasks)
([source](https://github.com/cyzlmh/pi-extensions/tree/main/pi-bg-tasks)) with sandbox policy,
denial-first escalation, WSL execution, and event-driven process supervision added.

## Highlights

- **Two composed shell tools** — `bash` everywhere (with `run_in_wsl` only where WSL is detected)
  and `powershell` on Windows — sharing one foreground/background execution path, sandbox
  permissions, and Windows→WSL jobs.
- **Three permission modes:** `read-only`, `workspace-write`, and an explicit
  `danger-full-access` escape hatch.
- **Background-job lifecycle:** timeout or manual backgrounding, completion notifications,
  hung-task reminders, output logs, and whole-tree termination.
- **Event-driven idle behavior:** process exit, output, cancellation, and status changes arrive as
  events rather than periodic polling loops.
- **Cross-platform long commands:** oversized payloads run from temporary script files instead of
  failing at Windows or Linux argument limits.
- **Extension status API:** other extensions can observe busy state through `pi.events`.

**Scope:** bash and PowerShell execution only. File write/edit tools belong to a separate
permission-system extension. There is **no outbound network isolation**. The threat model is
protection against accidental writes by a non-malicious model, not adversarial sandbox escape.

### Platform support

| Platform | Execution and confinement | Validation |
|---|---|---|
| Windows | ProcessContainer; Git Bash (tested minimum v2.98.0-rc0.windows.1); PowerShell 5.1 (`pwsh` fallback); job-object tree kill | Smoke matrix and WSL integration |
| Linux | Bubblewrap; native bash; process-group tree kill | Native Linux suites and real WSL integration tests |
| macOS | Seatbelt; native bash; process-group tree kill | Verified by inspection |

The bare path is used only for `danger-full-access`. Confined jobs use the same
`Containment::Process` request shape on every host.

## Install

```bash
# Install from npm. First use builds a runtime cell and requires Rust/Cargo.
pig install npm:pig-bg-tasks

# From this repository root: build and validate the package without registering it.
pig install . --validate-only --json

# Run the local extension without loading ambient extensions.
PIG_HOME=<scratch-home> pig -ne -e "$(pwd)/extensions/pig-bg-tasks" -p
```

Use `-ne` during local development so the npm `pi-bg-tasks` extension does not register the same
tool names. Warm the cell with `--validate-only` before timed runs; a cold build can take several
minutes.

**Windows requirement:** Git for Windows **v2.98.0-rc0.windows.1** or newer. Git Bash is the only
shell this extension is tested and officially supported with there — nothing gates on it before a
spawn, but a shell that cannot start is reported with that minimum version — see
[Windows Git Bash](#windows-git-bash).

## Tools and job behavior

| Tool | Behavior |
|---|---|
| `bash` | Runs a command with background, timeout, and sandbox parameters, plus `run_in_wsl` where WSL is detected (Windows only). |
| `powershell` | Windows only. The same options and behavior as `bash`, for PowerShell, without `run_in_wsl`. |
| `bg_list` | Lists running jobs first, followed by recent terminal jobs. |
| `bg_output` | Returns job metadata, the last 32 KiB of output, and the log path. |
| `bg_stop` | Terminates the whole process tree and waits for the real exit, with a bounded grace period. |

Commands: `/sandbox [mode]`, `/bg`, and `/bg-tasks`.
Shortcut: `Ctrl+Shift+B` backgrounds a running foreground command. Steering a message while a
command runs also backgrounds it.

### The `powershell` tool (Windows)

`powershell` is registered on Windows only and shares `bash`'s options, guidelines and execute
path — background, timeout, quick window, auto-background, steering, notifications, sandbox modes,
denial-first escalation and classification — except that it has no `run_in_wsl` (a stray one is
refused fail-closed, never silently ignored).

- **Shell:** Windows PowerShell 5.1 first — `powershell.exe` on `PATH`, then
  `%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe` — with `pwsh.exe` on `PATH` as the
  fallback when 5.1 is absent. Resolution is a stat per candidate (no process spawn) and the
  resolved path is shown by `/sandbox`. The system PowerShell is preferred so the tool behaves
  identically on every Windows host.
- **Invocation:** `-NoProfile -NonInteractive -ExecutionPolicy Bypass -Command <payload>` — a
  profile cannot print or prompt (a prompt would block the turn), and the process-scoped execution
  policy lets the oversized-payload `.ps1` run unsigned without touching the machine or user
  policy. The flags always precede `-Command`, which must be the last parameter.
- **Exit codes:** the payload ends with a shim on its own line, so a failing native command
  reports its real code (what `bash` reports) instead of collapsing to `1`, a failed cmdlet or
  unknown command reports `1`, and an explicit `exit N` in the command is untouched.
- **Fail-closed:** a host with no PowerShell refuses the call before anything runs —
  `SANDBOX_UNAVAILABLE` for a confined job, exactly like a host with no `bash`.

### Foreground and concurrency rules

- The quick-completion window is **2 seconds**; longer foreground commands begin live progress
  updates.
- The default timeout is **45 seconds**, after which the command moves to the background — in
  every mode: print/RPC sessions behave exactly like interactive ones.
- A foreground timeout above **300 seconds** is refused. Use `run_in_background=true` for longer
  jobs.
- At most **32 jobs** may run concurrently. Foreground and background jobs both count, and a slot
  is reserved atomically before spawn.

### Notifications

Completion delivery uses `deliverAs=steer, triggerTurn=true` and an exactly-once latch. Reading a
terminal result with `bg_output`, stopping a job deliberately, or otherwise surfacing its outcome
suppresses a duplicate notification. User-initiated stops send no completion notification.

A command that was promoted to the background and is still running **10 minutes later** receives
one `<task-hung-notification>`. Jobs launched directly with `run_in_background=true` are exempt:
they were intentionally backgrounded.

### Logs and event-driven supervision

Logs and payload scripts live under the platform temp directory in `pi-bg-tasks/`. Bare and
confined jobs both pump stdout and stderr through append-mode writers.

There are no periodic process-state, output-tail, output-size, or socket-liveness loops:

- Bare children use blocking `Child::wait`.
- Confined jobs wait for an OS process-death notification, then use mxc's normal blocking
  reap/cleanup. Unix uses `waitid(WNOWAIT)`; Windows uses a process-handle wait.
- Foreground exit, pause, and cancellation share one event channel with deadline-only timeouts.
- Log chunks publish to per-log subscribers for progress updates, the WSL output relay, and the
  **64 MiB** output cap.
- Startup readiness, output EOF, and kill grace use channels or condition variables.

Finite connection retries, accept-error backoff, and the one-shot hung-task timer remain. Session
shutdown kills tracked process trees, and stale logs/scripts are swept after 24 hours.

### Oversized commands

A command that approaches a platform argument ceiling is written to a temporary script file and run
from it instead of inline: `bash <file>` instead of `bash -c <payload>` (a `.sh` file), and
`powershell … -File <file>` instead of `-Command <payload>` (a `.ps1` file, written with a UTF-8
BOM so Windows PowerShell reads a non-ASCII payload correctly):

- **Windows:** the joined, quoted `CreateProcessW` command line is measured in UTF-16 units against
  the 32,767-unit platform limit.
- **Linux:** the POSIX-quoted line is measured in bytes with headroom below the kernel's 128 KiB
  per-argument `MAX_ARG_STRLEN`. This covers native Linux and the WSL guest.

Scripts are created exclusively, use owner-only permissions on Unix, and are removed after spawn
failure or job exit. Confined read-only jobs receive an explicit grant to read the script. For the
bash shape, `$0` is the script path rather than `bash`, matching normal script-file semantics.

## Sandbox

### Permission modes

| Mode | Filesystem behavior |
|---|---|
| `read-only` | No user-defined writable roots. Broad system reads; intended for non-mutating commands. |
| `workspace-write` (default) | Workspace, temp, and development directories are writable. Broad reads. |
| `danger-full-access` | No mxc confinement. The command runs bare with normal OS permissions. |

Use `/sandbox` to inspect the current mode and `/sandbox <mode>` to change it. Mode changes take
effect on the next command call (`bash` or `powershell`).

Each confined spawn builds a fresh `ContainerRequest`; there is no persistent container or standing
grant. Policy is rebound synchronously to the newest mode epoch and cleared on exit. Construction
or backend failures are fail-closed and return `SANDBOX_UNAVAILABLE` rather than running bare.

Linux uses an explicit broad-read root list rather than `/`: a root policy mount would cover
Bubblewrap's writable `/dev` (mxc#2039). Missing or unreadable roots are removed before spawn.
Network egress is allowed. Ingress and host loopback are allowed on Windows/macOS and denied on
Linux.

### Escalation

The `bash` and `powershell` tools accept `sandbox_permissions` (`workspace-write` or
`danger-full-access`) and `justification`:

- A wider mode is considered only after a real, unconsumed denial of the same subject in this
  session. Otherwise the fields are ignored and the result explains why.
- One denial authorizes one retry.
- Approval uses a **Deny / Allow once** dialog. Headless sessions refuse unless they can relay the
  request to a parent session.
- Placeholder `"null"` or blank values are stripped before schema validation.

Nonzero output matching a known permission-denial signature is classified as a sandbox denial and
recorded for this ladder. Runner/setup failures are reported separately because the command never
ran. Denial signatures are currently English-only.

### Configuration

Global configuration lives in `<configRoot>/agent/sandbox.json`, normally
`~/.pig/agent/sandbox.json`. Project-level files are ignored because the project is model-writable.

Supported fields:

- `mode`
- `probeTimeoutMs` (default `5000`)
- `extraWritableDirs` (existing directories only; `~` is expanded)

Configuration is read once per process. Corrupt or missing files fall back to defaults. The shell
is selected by pig's `settings.json` `shellPath`, not by `sandbox.json` — and on Windows that
`shellPath` should name a Git for Windows `bash.exe`: Git Bash is the only shell tested and
officially supported there, and the WSL launcher (`%SystemRoot%\System32\bash.exe`) is refused
with its own error (see [Windows Git Bash](#windows-git-bash)). The
`powershell` tool does not read `shellPath`; it resolves PowerShell in its own fixed order (see
[The `powershell` tool](#the-powershell-tool-windows)).

In `workspace-write`, default writable development directories include `~/go`, `~/.cargo`, and
`~/.rustup`; Windows also considers `~/AppData/Local/Packages`. Missing candidates are skipped,
and `extraWritableDirs` adds to the defaults.

## Running inside WSL

On Windows, `run_in_wsl=true` executes the command in the default WSL distro, or the distro named
by `PIG_WSL_DISTRO`. Unmappable paths, paths belonging to another distro, and a missing `wsl.exe`
fail closed.

The parameter is **offered only where WSL is detected**, and detection is deliberately cheap: a
couple of path checks (`%SystemRoot%\System32\wsl.exe`, else a real `wsl.exe` on `PATH` — a
dangling WindowsApps execution alias does not count) **and** a registry check for a registered
distro (a `DistributionName` subkey under the per-user or machine `Lxss` keys). No process is ever
spawned — no `wsl.exe -l` — so the probe at extension startup costs milliseconds and cannot stall
it. When detection fails, `run_in_wsl` is absent from the `bash` schema (and from its
description), and a stray `run_in_wsl=true` is refused fail-closed with a message naming the
missing half: no `wsl.exe`, or no registered distro.

There is exactly one confinement layer. The host starts `wsl.exe` bare for setup; the guest runner
then applies the requested mode through the same core request and process code used by native jobs.
`read-only` and `workspace-write` use Bubblewrap, while `danger-full-access` runs bare in the guest.

### Setup and caching

Before consulting the runner cache, each job checks its required guest tools and installs missing
packages or rustup. This setup is intentionally unconfined and is included in the job's log and
lifetime.

For `danger-full-access`, setup also installs a visudo-validated passwordless sudo rule when
`sudo -n true` fails, allowing noninteractive package installation. This is an important privilege
change and is part of that mode's explicit escape-hatch semantics.

`pig-wsl-runner` is compiled from source inside the distro; no guest binary is shipped in the npm
package. A content-addressed release cache avoids rebuilding unchanged sources. Cached binaries
are reused only after dependency checks pass, and the cache retains the newest three keys.

### Guest compatibility

The runner supplies the distro's real `HOME`, an appropriate `PATH`, identity variables, and
workspace-write roots for Cargo/rustup/Go. It uses the same Linux read-only roots and oversized
script fallback as native Linux. Aborting the Windows job kills `wsl.exe` and the guest process
tree.

## Status event bus

Other extensions can observe this session's task state through `pi.events`; no socket or
parent/child relationship is required.

| Channel | Direction | Purpose |
|---|---|---|
| `pig-bg-tasks:status` | Emitted by this extension | Busy-state flips, initial session state, and request replies |
| `pig-bg-tasks:status.request` | Received by this extension | Ask for a current status reply |

Subscribe before requesting status:

```js
pi.events.on('pig-bg-tasks:status', (_ctx, e) => setBusy(e.busy));
pi.events.emit('pig-bg-tasks:status.request', {});
```

Every emission has the same payload:

```json
{
  "event": "status",
  "busy": true,
  "running": 2,
  "session": "<id>",
  "cause": "flip",
  "ts": "<rfc3339>"
}
```

`cause` is `flip`, `request`, or `session-start`. Flips may coalesce latest-wins; the payload always
reports a current registry snapshot, not an event history.

Publishing never runs a host RPC on the task/request path. One emitter thread performs host
emission, so a foreign listener cannot block job execution. Session reinstall closes the previous
request subscription. Shutdown removes both handlers and drains pending/in-flight emissions with a
**2-second bound**, then releases the retained context.

## Delegated children

When `PIG_PARENT_SESSION` identifies a parent session, the extension creates or connects to an
AF_UNIX socket in the OS temp directory. Overlong socket paths use a salted hash derived from the
session id.

The parent link supports:

- **Policy mirroring:** the parent's mode is the child's baseline. Local changes may only narrow
  it, extra writable roots come from the parent, and subsequent parent updates are pushed to the
  child.
- **Approval relay:** a headless child can forward an escalation to the parent's Deny-first dialog.
  A dismiss, denial, unreachable parent, or timeout fails closed.

A session can be a child and a parent simultaneously. No additional model-facing tools are added.
The endpoint name and the user's temp-directory boundary are the capability under this extension's
non-adversarial threat model.

## Windows Git Bash

Windows Git Bash uses the MSYS runtime, whose object permissions, named objects, and same-address
fork assumptions conflict with mxc ProcessContainer isolation. Native Linux/macOS bash is not
affected.

**Only Git for Windows' Git Bash is tested and officially supported as the Windows shell.** It is
what the smoke matrix and the WSL integration suite run, and it is what `shellPath` should name.

### How the shell is chosen (no pre-flight gate)

Resolution picks the first candidate that exists, in this order: `shellPath`, `$SHELL`, the
standard Git for Windows locations (so a `PATH` hit can never shadow an installed Git Bash), then
`bash` on `PATH`. Nothing checks *which* bash that is, or how old it is, before the spawn:

- A shell that cannot start is caught by the [startup retry](#transient-startup-retry) below,
  whose failure names **Git for Windows v2.98.0-rc0.windows.1** — the minimum this extension is
  tested with — so the fix travels with the error instead of blocking a call in advance. Upgrade
  from <https://gitforwindows.org/> or with `winget upgrade Git.Git`.
- The one candidate refused outright is the **WSL launcher**
  (`%SystemRoot%\System32\bash.exe`): a command through it would run inside a distro, past this
  extension's policy, so it fails with its own message that names `run_in_wsl=true` as the
  supported way to run in WSL.
- A host with no `bash` at all fails with one clean error naming every candidate.

`shellPath` may point at a Git for Windows `bash.exe` in any location, including a custom root.

`run_in_wsl=true` is unaffected: those jobs never resolve a host shell (`wsl.exe` starts them and
the guest runner uses the distro's own `bash`), so this applies only to commands that run on
the Windows host.

### Transient startup retry

MSYS can occasionally fail during DLL initialization with `0xC0000142` before bash executes the
payload. Eligible confined Windows bash jobs — a `bash.exe`, inside mxc — therefore use a bounded
startup retry:

1. A bash-builtin marker is emitted before the payload and scrubbed from the log.
2. Only a pre-marker `0xC0000142` exit is retried, with at most three fresh attempts.
3. Output pumps drain before readiness is classified. If readiness is unknown, the payload is not
   run again automatically.
4. Failed-attempt logs are retained separately, `BASH_ENV`/`ENV` are suppressed, and a 5-second
   startup timeout kills the attempt.
5. When all three attempts die before the marker, the spawn fails with an error that names the
   minimum Git Bash (v2.98.0-rc0.windows.1) and how to upgrade it — the command was not executed.

Bare jobs, WSL jobs, PowerShell jobs, and non-Windows hosts never use this retry. See the
[startup state machine](extensions/pig-bg-tasks/core/src/runner/proc.rs) and
[changelog](CHANGELOG.md) for implementation details and test history.

## Known limits

- **Broad reads are intentional.** The primary policy boundary is writes, not secrecy from a local
  non-malicious workload.
- **Windows Credential Manager is unavailable in the container.** In `workspace-write`, `GH_TOKEN`
  is populated from the host environment, host keyring, or supported Unix gh configuration when
  available. Read-only jobs remain tokenless.
- **ICMP `ping` fails in Windows ProcessContainer.** Use a native sleep alternative for long test
  jobs.
- **A working mxc backend is required.** Linux needs `bwrap`; a missing or broken backend fails
  closed.
- **No persistent containers.** Every confined spawn constructs fresh policy.
- **Denial classification is English-only.** Localized operating-system errors may not enter the
  escalation ladder.

## Development

The npm package root contains `package.json`; the extension crate is
`extensions/pig-bg-tasks/`, and the SDK-free engine is `extensions/pig-bg-tasks/core/`.
The extension directory name is its registration identity.

`pig-sdk` is declared normally in the extension's `Cargo.toml`. Do not add a shipped `[patch]` for
it: pig resolves the SDK during cell builds. The repository's `.cargo/config.toml` provides a
machine-local path patch for plain Cargo commands only.

From the repository root:

```bash
# Core: 183 unit tests plus the WSL-runner unit test.
cargo test --manifest-path extensions/pig-bg-tasks/core/Cargo.toml --all-targets

# Extension: 25 units and 14 smoke tests.
cargo test --manifest-path extensions/pig-bg-tasks/Cargo.toml --all-targets

# Real WSL integration (four tests; first build may take several minutes).
cargo test --manifest-path extensions/pig-bg-tasks/Cargo.toml --test wsl_job -- --ignored --nocapture

# Lint and formatting gates.
cargo clippy --manifest-path extensions/pig-bg-tasks/core/Cargo.toml --all-targets -- -D warnings
cargo clippy --manifest-path extensions/pig-bg-tasks/Cargo.toml --all-targets -- -D warnings
cargo fmt --all --manifest-path extensions/pig-bg-tasks/core/Cargo.toml -- --check
cargo fmt --all --manifest-path extensions/pig-bg-tasks/Cargo.toml -- --check
```

The WSL tests build the guest runner from source and exercise confinement, tree kill, cached
execution, and oversized commands in every mode. Native Linux Cargo suites are the supported Linux
compile gate; a Windows→Linux cross-check is not sufficient because native dependencies such as
OpenSSL must match the target.

Keep the source tree unchanged during pig package builds because validation includes a content
hash.

## License

MIT — see [`LICENSE`](LICENSE). Ported sources and upstream packages retain their respective
notices.
