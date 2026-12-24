# pig-bg-tasks (Rust)

**[`pi-bg-tasks`](https://www.npmjs.com/package/pi-bg-tasks), but in Rust + sandbox.**

[`pi-bg-tasks`](https://www.npmjs.com/package/pi-bg-tasks) (npm) is the lightweight background-bash
extension for PiG — `run_in_background`, timeout auto-background, `Ctrl+Shift+B`, completion
notifications ([source](https://github.com/cyzlmh/pi-extensions/tree/main/pi-bg-tasks)). This repo
is that extension rewritten in Rust against the PiG Rust SDK, **plus a permission sandbox**: every
bash spawn can be confined in a Microsoft eXecution Container ([mxc](https://github.com/microsoft/mxc),
via `mxc-sdk` 1.1.0 on crates.io) instead of running bare.

**What the sandbox adds over `pi-bg-tasks`:**

- **One composed `bash` tool** — sandbox params (`sandbox_permissions`, `justification`) and bg
  params (`run_in_background`, `timeout`, `description`) in a single tool with one execute path.
  Every spawn — foreground, quick-window, background — goes through the same spec builder; the only
  unconfined path is an explicit `danger-full-access`. On Windows, `run_in_wsl=true` moves the command into
  a WSL distro under the same mode ([below](#running-inside-wsl-run_in_wsltrue)).
- **Permission modes** with fail-closed confinement, denial-first escalation and denial
  classification ([below](#how-the-sandbox-works)).
- **`/sandbox [mode]`** — inspect or switch the mode process-wide.

**Scope: bash only.** write/edit belong to a separate permission-system extension and are never
intercepted. **Network is always allowed** (no isolation). Threat model: fat-finger protection for a
non-malicious model — not adversarial isolation.

**Platform status: Windows, Linux and macOS.** The sandbox is mxc everywhere — the same
`Containment::Process` request resolves per host to ProcessContainer (Windows), Bubblewrap (Linux)
or Seatbelt (macOS) — and the bare path is platform-native (job-object tree kill on Windows,
process-group kill on Unix; Git Bash on Windows, `bash` on PATH elsewhere). **Windows is the
runtime-tested platform** (gates E1–E10 + R11, smoke matrix 14/14); **Linux is now
runtime-tested too**, through the `wsl` jobs: the
first job compiles the engine inside a real distro and `tests/wsl_job.rs` asserts the Bubblewrap
confinement, the tree kill and the release-cache contract (the smoke matrix still self-skips where
the host lacks a shell or the mxc backend). The old Windows→Linux cross check
(`cargo check --target x86_64-unknown-linux-gnu --all-targets`) is no longer the gate: it dies in
`openssl-sys`, since cross-compiling mxc's native-tls needs a target-matching OpenSSL no Windows
host has — a native `cargo check --all-targets` inside WSL is strictly stronger. **macOS remains
verified by inspection.**

## Install / develop

```bash
# users — install the Package from npm (first use builds a runtime cell,
# which needs a Cargo/Rust toolchain on the machine):
pig install npm:pig-bg-tasks

# from the repository root (the npm Package):
pig install . --validate-only --json                # cell build + registration check
PIG_HOME=<scratch-home> pig -ne -e "$(pwd)/extensions/pig-bg-tasks" -p   # piped-prompt run

# plain cargo — run inside the crate:
cd extensions/pig-bg-tasks
cargo test                            # 33 tests: 18 unit + 14 smoke + 1 Go-client (4 wsl tests self-ignore) — the engine's 181 unit tests live in core/
cargo clippy --all-targets -- -D warnings   # clippy gate: warnings are errors (both crates)
cargo check --target x86_64-unknown-linux-gnu --all-targets   # Unix compile gate (rustup target add first)
```

Rules that are easy to get wrong:

- **The extension root is `extensions/pig-bg-tasks/`, and its directory name is the extension
  identity** — a `-e <dir>` selection registers under the directory's name, and the factory
  registers `pig-bg-tasks`; a mismatch fails with `register:name_mismatch`. The crate's
  `Cargo.toml`, `src/` and `tests/` live there. This repository root is the npm **Package**
  (`package.json` with `pi.extensions: ["extensions/*"]`), and its npm name is `pig-bg-tasks`
  too, so the Package-selected identity matches as well.
- **`-ne` always** (skip ambient extensions — npm `pi-bg-tasks` registers the same tool names) with
  an explicit `-e`.
- **`pig-sdk` is never in `Cargo.toml`** (no `[patch]` either): pig resolves it at cell-build time
  into its own state dir. `.cargo/config.toml` carries a path patch for plain `cargo` runs only —
  machine-local, never shipped.
- **Freeze the tree during pig builds** (content-hash check) and warm the cell with
  `--validate-only` before timed piped runs (cold cell ≈ 9 min, warm ≈ 60 s).

## Tools

| tool | notes |
|---|---|
| `bash` | composed: sandbox params (`sandbox_permissions`, `justification`) + bg params (`run_in_background`, `timeout`, `description`) + `run_in_wsl` (Windows: run inside WSL under the same mode). Denial-first escalation. 2 s quick-completion window (then live streaming); timeout auto-background (default 45 s) is **interactive-only** — in print/RPC the command runs out. A **foreground timeout above 5 min (300 s) is refused** (fail-closed, before the denial ledger) — long runs must use `run_in_background=true`. **32 concurrent jobs** (foreground and background both count; the slot is reserved atomically before the spawn) — a call past the cap is refused until one frees. |
| `bg_list` | running first, then recent terminal (lazy eviction of notified jobs). |
| `bg_output` | meta + last 32 KiB + log path; latches the completion notification. |
| `bg_stop` | Job-object terminate (whole tree) + bounded wait; latches silently first, returns real outcome. |

Commands: `/sandbox [mode]` (process-wide, with completions), `/bg`, `/bg-tasks`.
Shortcut: `Ctrl+Shift+B`. Message renderers: `<task-notification>` and
`<task-hung-notification>` (one `● summary` line each).
Steering (Enter mid-stream) auto-backgrounds running foreground commands.

Notifications are **exactly-once** via a check-and-set latch before send: any path that already
surfaced the outcome (`bg_output`/`bg_stop`, deliberate kill) suppresses it; a failed send is lost,
never retried. **User-initiated stops emit zero notifications by design.** Delivery is
`deliverAs=steer, triggerTurn=true` through a retained SDK context.

**Hung-task check**: a command that was *not* launched with `run_in_background` but was backgrounded
(timeout auto-background, `Ctrl+Shift+B`, steering) and is **still running 10 minutes later** gets one
extra steered notification — `<task-hung-notification>` (`<backgrounded_for>`, `<running_for>`,
`<tail_preview>`, and the instruction *"Call bg_list to see all tasks, then call bg_stop for any hung
tasks."*) — telling the model to `bg_list` and then `bg_stop` any hung tasks. Exactly-once per task
(its own `hung_notified` latch, independent of the completion latch — it can neither steal nor be
stolen by a completion); a task that finished or was stopped during the 10-minute window sends
nothing, and tasks launched with `run_in_background=true` are exempt by design: they are intentional,
not backgrounded-against-the-model's-plan.

Logs: `%TEMP%\pi-bg-tasks\<taskId>.log` (the temp root is inside the workspace-write grant — a
confined child writes its own log). Bare and confined spawns both pump stdout/stderr through
append-mode writers into the same log. On a **Windows Git Bash** job that stderr
pump also carries the pre-start handshake described below, so a transient MSYS `0xC0000142`
startup failure is retried instead of failing the job. **A command that no longer fits the
platform's single-argument ceiling** — the Windows command line (32,767 UTF-16 units for
`CreateProcess`, measured on the joined, quoted line) or Linux's `MAX_ARG_STRLEN` (128 KiB per
`execve` argument, measured in bytes after POSIX quoting — native Linux jobs *and* the WSL guest's
`bash -c` payload) — is written to `%TEMP%\pi-bg-tasks\scripts\<taskId>.sh` (the guest's own temp
dir for a `wsl` job) and run as `bash <file>` instead of `bash -c <payload>` — only the payload is
over-long, so the rest of the spawn (shell, handshake, request, env) is unchanged, and `$0` is the
script path rather than `bash`. The file is created **exclusively** (never truncates another job's
script), owner-only (`0600`) on Unix, unlinked when its job exits (or when the spawn fails); a
leftover is swept with the logs after 24 h. A confined **read-only** job gets an explicit
read-only grant for that one file (on Linux `/tmp` is not in the broad-read list). Cap 64 MiB with
auto-kill; `session_start` sweeps logs and stale payload scripts older than 24 h; `session_shutdown`
silently kills everything (Job objects guarantee no
orphans, even on hard extension death).

**Supervision is event-driven.** Bare children use blocking `Child::wait`; confined jobs use an
OS process-death notification (`waitid(WNOWAIT)` on Unix, a process-handle wait on Windows) followed
by mxc's normal blocking reap/cleanup. Neither path holds the mxc kill mutex while idle or periodically
calls `try_wait`. Foreground exit, pause, and cancellation share one channel with deadline-only
timeouts. Every appended log chunk also publishes to per-log subscribers: foreground progress,
the WSL output relay, and the 64 MiB output cap are driven by those events, not file-tail/size
polling. Startup readiness and pump EOF use channels/condition variables, and the deprecated socket
watcher pairs a blocking frame receiver with a blocking peer-EOF reader instead of a liveness timer.
Remaining sleeps are finite connection retries/error backoff and the one-shot hung-task timer.

## Status event bus

The supported way for **another extension** to watch this session's task busy state — no socket, no
protocol version, no parent/child relationship: `pi.events` is shared with every other realm of the
session, so any extension (node, python, rust) can listen to it.

| endpoint | direction | carries |
|---|---|---|
| `pig-bg-tasks:status` | **we emit** | a busy/not-busy status as the state changes, one status when the session starts, and the answer to a request |
| `pig-bg-tasks:status.request` | **we listen** | "give me the current status" from another extension — answered on `pig-bg-tasks:status` |

Two endpoints because the bus is fire-and-forget (`emit` returns no value): a request can only be
answered *as another event*. One payload shape for all three emissions, read live from the registry
so `busy` and `running` come from the same snapshot:

```json
{"event":"status","busy":true,"running":2,"session":"<id>","cause":"flip","ts":"<rfc3339>"}
```

`cause` is `flip` (the busy state changed — both directions; flips the emitter has not reached
yet coalesce into the state they ended at), `request` (a reply to a request) or `session-start` (the
initial status, published right after the wiring so a subscriber that arrives before the first task
is not blind).

```js
pi.events.on('pig-bg-tasks:status', (_ctx, e) => setBusy(e.busy)); // subscribe FIRST
pi.events.emit('pig-bg-tasks:status.request', {});                 // then ask for the status
```

**The bus never blocks this plugin.** No path this plugin owns runs a host RPC: a publish (a flip,
a request, the session-start status) hands a reason to one emitter thread — a mutex-guarded
*latest-wins* slot, no queue — and returns at once, and only that thread calls `pi.events.emit`. A
task's start/exit path, `session_start` and the request handler therefore cost a couple of lock ops,
whatever a foreign listener does. Coalescing is the price: two flips the emitter has not reached yet
are reported as the state they ended at — a status is a state, not a log, so the newest value is the
truthful answer either way. Emissions still never fail the caller: a bus error is traced as
`event_bus_emit_failed` (the `dbg::trace` contract). Wiring: `session_start` arms the bus,
registers the receive endpoint (closing a previous session's handler first — a reinstall never
leaves two answering) and the flip listener; `session_shutdown` removes **both** handlers, then
**drains** the emissions that are pending *and* the one already in flight (bounded at 2 s — a
listener that never returns cannot hang shutdown; past the bound delivery is best-effort and
traced), and only then releases the session's retained `Context`. Flips and requests never block
on host delivery.

> **Deprecated:** the link's `op:"watch-tasks"` (see *Delegated children* below) is superseded by
> this bus. It keeps serving every existing subscriber unchanged, and its ack now carries
> `"deprecated": true, "use": "pi.events.on('pig-bg-tasks:status')"` so a new subscriber learns it
> at subscribe time.

## How the sandbox works

### Permission modes

| mode | file effects (mxc per-spawn policy) |
|---|---|
| `read-only` | zero writable roots: writes denied everywhere (workspace, temp dir included); broad reads — the system root (`C:\` on Windows, `/` on macOS) or the explicit broad-read list on Linux (never `/`, mxc#2039), narrowed to roots the user can really read |
| `workspace-write` (default) | workspace + host temp dir (`%TEMP%` / `$TMPDIR`) + default home dirs (`~/go`, `~/.cargo`, `~/.rustup`, plus `~/AppData/Local/Packages` on Windows) + `extraWritableDirs` writable; the broad read roots read-only; everything else denied on write |
| `danger-full-access` | bare spawn (explicit escape hatch) — `runner: bypassed`, OS permissions only |

Mode switching is **`/sandbox [mode]`**: with no args it shows the mode, the writable set, resolved
env, epoch and runner status; switching installs the process-wide override and bumps an epoch — the
next bash call binds it synchronously.

### Per-spawn confinement through mxc

Each confined spawn builds its own `ContainerRequest` (`runner::request::build_request` →
`mxc_sdk::v1::spawn`) and starts a **fresh mxc container** — ProcessContainer on Windows,
Bubblewrap on Linux, Seatbelt on macOS; there is no long-lived sandbox:

1. **Filesystem**: `readwrite_paths` = the converged write roots, `readonly_paths` = the broad
   read roots — the system root on Windows/macOS (`C:\` / `/`), and on **Linux** the explicit
   broad-read list shared with a Linux guest (`LINUX_GUEST_READONLY_ROOTS`, never `/` — a root
   mount would cover the sandbox's writable `/dev`, mxc#2039) — each kept only if the invoking
   user can really read it (missing/unreadable roots are dropped; a file grant is checked by
   opening it), `denied` empty, `clear_policy_on_exit`.
2. **Network**: egress allowed everywhere; ingress + host loopback allowed on Windows/macOS and
   denied on Linux (Bubblewrap's supported posture). There is no outbound network isolation.
3. **UI**: `disable=false` — no UI restriction (Windows console init needs win32k; a no-op
   elsewhere).
4. **Environment**: inherits the default env, plus `LC_ALL` emptied / `LC_MESSAGES=C` (stable denial
   classification) and the resolved PATH; `GH_TOKEN` is injected in `workspace-write` only
   (see *Known limits*).
5. **Engine**: the shell resolved from pig's `shellPath` setting — configured path first on every
   host, then per platform: Windows `$SHELL` → Git for Windows → `bash` on PATH; Unix `bash` on
   PATH → `/bin/bash` → `$SHELL` (see [Git Bash](#why-git-bash-needs-a-patch));
   `timeout_ms=0`, so the extension's own timers govern.
6. **Tree kill**: bare spawns join a Windows Job object (`KILL_ON_JOB_CLOSE`) or a Unix process
   group (`kill(-pgid)`) — `bg_stop`, session shutdown, and hard extension death take the whole
   tree; confined spawns die through the mxc process handle (Windows terminate is immediate; no
   SIGTERM).

### Running inside WSL (`run_in_wsl=true`)

On Windows the `bash` tool takes `run_in_wsl=true`: the command runs **inside a WSL distro** under the
same permission mode. There is exactly one confinement, and it is on the Linux side — the host
spawns `wsl.exe … sh <bootstrap>` **bare**, and the bootstrap is job setup, not policy:

1. **Everything the job needs is provisioned inside the job** (so inside the job's clock, its log
   and its kill tree), **before** the cache is consulted: `build-essential pkg-config libssl-dev
   curl ca-certificates bubblewrap slirp4netns iptables uidmap` through a nested `wsl.exe -u root`
   — only when something is actually missing — then rustup (minimal profile) when `cargo` is
   absent, with `$HOME/.cargo/bin` exported onto `PATH`. The guards run first because the release
   cache is **shared between distros** (it lives under `<configRoot>` on the Windows side): a hit
   can serve a runnable binary to a distro that has no `bwrap` (confined jobs would fail) and no
   `cargo` (the job's own `cargo install/check/build` would fail). For **`danger-full-access`**
   jobs — which run the command unconfined as the distro's user — the bootstrap additionally
   provisions a **passwordless sudo** (`visudo`-validated `/etc/sudoers.d/pig-wsl-<user>`, installed
   atomically) when `sudo -n true` fails, so `sudo apt-get install …` works in a job that has no
   tty to type a password into — no bare `wsl -u root` call ever needed from bash.
2. **The runner is compiled from source as a release binary** (`cargo build --release`, in
   `extensions/pig-bg-tasks/core`). Nothing binary ships with the package — `npm pack` carries
   sources only, and the build IS the distribution. The cost is **paid once per extension
   version**: the job carries a content hash of `Cargo.toml`, `Cargo.lock` and every
   `src/**/*.rs` (the cell-key idea applied to this binary), and the bootstrap looks for
   `<configRoot>/cache/pig-bg-tasks/wsl-runner/<distro>/<key>/pig-wsl-runner` **before any build
   work** — a hit execs the cached release binary directly (no compile, about a second end to end
   after the dependency guards); a miss builds, strips and publishes into that entry atomically
   (the cache keeps the newest three keys, so an upgraded version evicts the old one). Only release
   binaries run, inside WSL and outside — pig's cell build already produces the release
   `runner.exe` on the host side.
3. **The runner applies the same policy**: it builds the very same `ContainerRequest` the host
   would have built — same mode, same write roots translated to `/mnt/<drive>/…`, `Target::Linux`
   (POSIX `/bin/sh -c` quoting, Bubblewrap's deny-only ingress) — and spawns through the same
   `runner::proc` path, so mxc resolves to Bubblewrap inside the distro. `read-only` and
   `workspace-write` behave exactly as on the host; `danger-full-access` runs bare, as everywhere.
   Two guest-side contracts make the tools work under that confinement:
   - **`HOME` and `PATH` are explicit in the request** — mxc's Bubblewrap backend defaults `HOME`
     to the *working directory* and clears everything else (`--clearenv`), so the runner supplies
     the distro's real home (from `HOME` or `/etc/passwd`), a `PATH` carrying `$HOME/.cargo/bin`,
     the identity (`USER`/`LOGNAME`), `LANG`, `WSL_DISTRO_NAME` and the injected `GH_TOKEN`.
   - **The distro-side write roots mirror the host's defaults**: alongside workspace, host temp
     and `/tmp`, workspace-write grants `$HOME/.cargo`, `$HOME/.rustup` (created on demand) and
     `$HOME/go` when present — the host's `default_extra_writable_dirs()` can only name *Windows*
     home paths, and without these `cargo install/check/build` hits a read-only `$HOME`.
   - **The guest's read-only roots are an explicit broad-read list, never `/`**
     (`runner::request::LINUX_GUEST_READONLY_ROOTS` — the same construction a **native Linux
     host** now uses): a `readonlyPaths: ["/"]` entry is emitted
     after mxc's standard virtual filesystems and covers the sandbox's writable `/dev`, breaking
     every `2>/dev/null` with `Permission denied` (microsoft/mxc#2039). The request builder then
     drops entries the invoking user cannot read (`/root` under mode 700) or that this distro
     lacks — mxc refuses a grant it cannot delegate — and checks a FILE grant by opening it (a
     `read_dir` on a file would drop a valid payload-script grant), narrowing fail-safe to what is
     really readable.
   - **Over-long commands move into a payload script inside the distro** before the spawn (the
     same shared fallback native jobs use): past a conservative byte threshold below the kernel's
     128 KiB `MAX_ARG_STRLEN`, `bash -c <payload>` would die with `E2BIG`, so the payload is written
     to the guest's temp dir and the spawn becomes `bash <file>`; a read-only job gets an explicit
     read-only grant for that file (`/tmp` is not in the list), and `Spec.cleanup` unlinks it with
     the job.

The setup phase is unconfined **by design** (it must install a toolchain), and every line of it
lands in the job log — `bg_output` streams it while the first build runs. Auto-background, the
5-minute foreground cap, denial classification and the escalation ledger all behave as for native
jobs. **Aborting the job kills the whole tree**: the Windows job object kills `wsl.exe`, whose WSL
session teardown takes the bootstrap, the cargo build and the confined command (asserted by
`tests/wsl_job.rs`, along with the confinement itself).

Distro: the default one, or `PIG_WSL_DISTRO=<name>`. Paths with no mapping inside WSL (UNC network
shares) and paths belonging to a *different* distro than the job's are refused fail-closed, and a
missing `wsl.exe` fails the start with a hint instead of running anything.

### No standing grants (per-call convergence)

Each bash call binds the newest mode **epoch** inside its own duration (resolve → validate →
record); policy is rebuilt per spawn (~37 ms baseline) and cleared on exit — no background thread,
no persistent container. Failures are causal and fail-closed (`SANDBOX_UNAVAILABLE …` with the real
cause): never bare, never half-applied. Full invariant list: `core/src/runner/converge.rs`.

### Escalation (denial-first, bash only)

`sandbox_permissions` (`workspace-write` | `danger-full-access`) + `justification`:

- a **strictly wider** request is honored only after a real, unconsumed sandbox denial of the same
  subject this session — otherwise the fields are **ignored** (the result carries
  `[sandbox: escalation fields were ignored …]`);
- one denial buys exactly **one** escalation retry;
- the approval prompt is **Deny / Allow once** (Deny first); no UI (headless/print/subagent) ⇒
  fail-closed refusal, nothing executed — **unless the session is a delegated child**
  (`PIG_PARENT_SESSION` set), in which case the ask rides the parent link and the **parent
  session** asks its user through its own dialog (see below);
- placeholder `"null"`/blank values are stripped before schema validation; approval covers one call.

### Delegated children (the parent link)

A delegated child — any process whose environment carries `PIG_PARENT_SESSION`, the session id of
the session that spawned it (pi-subagents' one provenance marker) — orients to its parent over one
AF_UNIX socket per session: `<osTempDir>/pig-sandbox-<sessionId>.sock` — the OS temp dir
(`%TEMP%` / `$TMPDIR`), which both ends already agree on, so no config root has to be shared — on
every platform (Windows binds a real winsock `AF_UNIX` socket through the `uds_windows` crate). A
name too long for the platform's `sun_path` cap (a long session id, or a deep `$TMPDIR` — macOS
leaves 103 usable bytes) falls back to `p<sha256(salt‖sessionId)>.sock`, **salted** so no other
extension's socket derived from the same id can collide; both ends derive it identically, and only
an absurdly deep temp dir (below the 8-hex-char minimum) gets no link — refused the same way on
both sides. That single socket transports
everything that crosses the link: the policy fetch, the ask relay, the parent's pushed policy
updates, and the child's subscription to the parent's **task busy state**. Both ends are this extension — and **no new model tools**: the child's approval is asked of
the parent session's user through the parent session's own dialog.

- **parent**: listens from `session_start` under its own **SDK** session id — a session may be a
  child and a parent at once (nested delegation), so the listener always starts and the client only
  when the marker is set;
- **policy mirroring**: the child fetches the parent's policy at session start and adopts it — the
  **parent's mode is the baseline** (the child's own `sandbox.json` default does not apply) and a
  local `/sandbox` choice may only *narrow* it, so nothing runs a child wider than its parent; the
  **parent's extra writable roots replace the child's**. The mirror stays live: whenever the
  parent's level **widens or narrows**, the parent pushes the new snapshot down the same socket
  (`op:"policy-update"`) to every child that fetched one, and the child re-baselines in both
  directions — a frame from any other session is refused, so only the session that spawned the
  child can move it. An unreachable parent leaves the local policy untouched: a child never
  *widens* by being unreachable;
- **task busy-state watch**: `op:"watch-tasks"` subscribes on that same socket — the ack snapshots
  the parent's current state (`busy` while any of its tasks runs, background or foreground) and
  every flip afterwards arrives as a `{"event":"task-busy","busy":true|false}` frame on the open
  connection until the subscriber closes it or the link goes down. **Deprecated — use the status
  event bus instead** (`pi.events.on('pig-bg-tasks:status')`, above): this op keeps working for
  existing subscribers and its ack carries `"deprecated": true`. A non-Rust consumer is
  verified too (`tests/go_watch.rs` runs a generated Go client against it — the Go source is
  written to the gitignored `pig-tmp/linkwatch/` at run time, never committed);
- **ask relay**: a headless escalation kicks the ask up instead of failing — the child blocks
  (≤ 300 s) while the **parent session's user answers the standard Deny-first dialog**, worded
  exactly like a local escalation (same title builder), so it reads as if it originated there. A
  dismissed dialog cancels (nothing approved); a headless parent, a dialog error, no listener or a
  timeout is fail-closed (nothing executes), and a deny's reason reaches the child in the ladder's
  usual wording (`. The user's reason: …`).

The endpoint name — the parent's session id — is the capability, under the user's own temp
directory: that is the fat-finger bar of the threat model.

### Denial classification (English-only)

Non-zero exit + a signature in the merged log tail ⇒ real denial →
`[sandbox: file access denied under <mode> mode]` + escalation hint + ledger record. Signatures:
`access is denied`, `access to the path`, `permission denied`, `operation not permitted`,
`write-protected`, `read-only file system`.

A runner failure (the command **never ran**) ⇒ `SANDBOX_UNAVAILABLE …` refusal instead — shell
unresolvable, or the container spawn itself failed. A missing marker on a localized Windows is a
classification gap, not a confinement failure.

### Config — `<configRoot>/agent/sandbox.json`

Global only (`~/.pig/agent/sandbox.json`); project-level files are **ignored silently** (the project
is model-writable). Fields: `mode`, `probeTimeoutMs` (default 5000), `extraWritableDirs` (`~`
expanded, must exist, warned+dropped if invalid). Corrupt/missing ⇒ defaults. Read once per process
(restart to pick up changes). The shell comes from pig **`settings.json`** (`shellPath`), not from
`sandbox.json`.

**Default writable dirs** in `workspace-write`: four home-derived extras beyond workspace and
the host temp dir — `~/go` (default `GOPATH`), `~/AppData/Local/Packages` (per-app package data,
including mxc's own confinement dirs; Windows-only candidate, absent elsewhere and skipped),
`~/.cargo` (`CARGO_HOME`: registry caches, extracted crates, `bin` —
so sandboxed `cargo build` works) and `~/.rustup` (toolchain store). The user folder is resolved at
runtime (never hardcoded); a missing candidate is skipped silently, and `extraWritableDirs` **adds**
to these defaults rather than replacing them.

### Known limits (partial enforcement)

- **Reads are unconfined by design** (broad system-root read rule; the threat model is fat-finger
  writes).
- **The Windows Credential Manager is blocked inside the container**: `CredReadW`/
  `CredEnumerateW` return `ERROR_ACCESS_DENIED` for every target, so `gh` (whose token lives only
  in the keyring) sends no `Authorization` header → 401, and `git credential fill` fails too.
  Mitigation: `workspace-write` spawns get `GH_TOKEN` in their env (host `GH_TOKEN`/`GITHUB_TOKEN`
  first, else a host-side keyring read — the pig host process is outside the container, where the
  vault is readable; on Unix gh's plaintext `hosts.yml` token is honored the same way). Read-only
  spawns stay tokenless; nothing is fabricated when no token exists.
- **`ping` (ICMP) fails in the Windows container** (`Unable to contact IP driver` — the driver is
  not exposed to the AppContainer); native tools otherwise run. Use
  `powershell -NoProfile -Command "Start-Sleep N"` for long confined tasks there.
- **No persistent containers**: policy is rebuilt per spawn instead of held for a session.
- **Confinement needs the host's mxc backend present**: Windows ships it, macOS has Seatbelt
  built in, Linux needs `bwrap` on PATH (Bubblewrap). A missing/broken backend fails closed with
  the backend's own cause (`SANDBOX_UNAVAILABLE …`), never bare; the smoke matrix self-skips on
  such a host. Denial classification is English-only.

## Why Git Bash needs a patch

*Windows-only story: on Linux/macOS the shell is native `bash` and the Bubblewrap/Seatbelt
backends do not share the MSYS runtime — no patch, nothing to install.*

Git Bash (Git for Windows, <https://gitforwindows.org/>) is the usual shell for this extension —
but it is a **Cygwin/MSYS runtime**: bash and every child it forks share `msys-2.0.dll`'s
in-memory world (cygheap, named objects, pipes). The sandbox runs that shell inside an **mxc
ProcessContainer** — an AppContainer whose security model differs from a normal logon session —
and the stock runtime assumes the latter. Inside the container the stock `msys-2.0.dll` fails in
three ways (root-caused in the fork's [`STATUS.md`](https://github.com/xoviat/cygwin/blob/mxc/STATUS.md)
and [`FORK_FAILURES.md`](https://github.com/xoviat/cygwin/blob/mxc/FORK_FAILURES.md)):

1. **World-only object ACEs** — `_everyone_sd` grants access to World (S-1-1-0) only, but
   AppContainer processes are not covered by "Everyone": opens need an ALL APPLICATION PACKAGES
   (S-1-15-2-1) ACE. Without it `cygwin_pid()` fails, `fork()` returns 0, and both halves of a
   pipeline run the same command.
2. **Named objects and pipes** — absolute NT pipe names and session-namespace objects are denied or
   invisible in-container (named pipes die with `0xC00000B1`, `echo: write error`).
3. **Same-address fork vs. the container** — the runtime reserves its cygheap at a fixed address
   (`0x800000000`), which fails intermittently under the container, and mxc force-relocates images
   that have not opted into ASLR — breaking Cygwin's same-address fork: children die `0xC0000142`
   with `fork: retry: Resource temporarily unavailable`.

All three are fixed in the winsup layer of **<https://github.com/xoviat/cygwin>** (the Cygwin fork
carrying the mxc patches) and shipped as a **drop-in `msys-2.0.dll`** — you do not build anything.

### Install the patched Git Bash

1. Install **Git for Windows** (<https://gitforwindows.org/>) — default root `C:\Program Files\Git`.
2. Download `msys-2.0.dll`, `install.ps1` and `uninstall.ps1` from the latest release
   (<https://github.com/xoviat/cygwin/releases>, currently **`v0.4.0`**, 2026-11-03; the
   `cygwin1.dll` / `new-cygwin1.dll` assets are for a Cygwin tree, not needed for Git Bash) into
   one directory.
3. From an **elevated** PowerShell in that directory:

   ```powershell
   powershell -ExecutionPolicy Bypass -File install.ps1                    # default Git root
   powershell -ExecutionPolicy Bypass -File install.ps1 -GitRoot 'D:\Git'  # non-default root
   ```

4. Point pig's `shellPath` (in `settings.json`, NOT `sandbox.json`) at that install's `bash.exe`.

Notes:

- The script swaps `{usr\bin,bin}\msys-2.0.dll` (originals kept as `msys-2.0.dll.stock`) **and**
  opts every PE image in the install into ASLR — mandatory under mxc, whose force-relocation of
  non-ASLR images breaks Cygwin's same-address fork (`0xC0000142`). `-SkipPeFlags` skips the sweep
  (fine outside the sandbox, not inside it).
- Safe to re-run as an update; `uninstall.ps1` reverts the DLL and the PE flags from the manifest.
- Gate in the fork: `tools/final-verify.sh` → `RESULT: 14 passed, 0 failed` ("git bash works inside
  the mxc sandbox").

### Built-in retry for transient `0xC0000142` startup failures

The DLL patch fixes the runtime; the extension additionally protects the **initial startup**
itself. Even with a healthy runtime, a fresh MSYS process occasionally dies with
`STATUS_DLL_INIT_FAILED (0xC0000142)` during its own DLL initialization — before bash runs
anything (observed with Git for Windows `2.98.0.rc0` / MSYS `3.6.12-2fa60dfe`: fresh-container
soaks failed at iterations 26 and 117, ~223 ms after process creation). Rather than fail the job
on a failure that ran nothing, a confined **Windows Git Bash** spawn now gets a bounded retry:

- **Handshake first, retry second.** The payload is prefixed with a bash-builtin-only
  `printf '\036PIG_BASH_READY:<job-token>\036\n' >&2 || exit 96;` — emitted *before* the payload,
  on stderr (no writable path needed), on the same line (payload line numbers unchanged). The
  marker-aware stderr pump scrubs it from the log and publishes readiness; only a
  **pre-marker** `0xC0000142` exit (payload never ran) is retried — at most three attempts, each a
  fresh spawn with a fresh process/container layout. Once the marker is observed the command is
  never run again automatically.
- **Narrow eligibility.** Windows host + confined spawn + ordinary host bash job (not `run_in_wsl=true`)
  + the resolved shell being Git for Windows' `bash.exe`. Bare (`danger-full-access`), WSL, and
  every other shell/host take exactly one attempt and never wait.
- **Order matters.** On a terminal exit both output pumps are drained *before* readiness is
  classified (a fast command can print the marker and run its payload while the exit watcher wins
  the race), and an unknown readiness is never retried: at-most-once beats recovery.
- **Evidence kept, output clean.** A failed attempt's log is renamed to
  `<log>.startup-failure-<n>.log` (the mxc launcher's diagnostic stays available), the accepted
  attempt's log holds only its own bytes, and each retry emits one `startup_retry` debug record
  (log id, attempt, pid, signed + hex status). A 5 s startup timeout kills the tree and returns a
  startup error rather than leaking an unregistered job; `BASH_ENV`/`ENV` are suppressed for a
  probed job so an inherited startup hook can never run twice.

Full design, evidence and test matrix: [`docs/MSYS_DLL_INIT_RETRY.md`](docs/MSYS_DLL_INIT_RETRY.md).

## License

MIT — see [`LICENSE`](LICENSE) (ported sources MIT; see upstream packages).
