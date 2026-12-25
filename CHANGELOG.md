# Changelog

## [0.5.1] - 2026-12-25

- **`run_in_wsl` is offered only where WSL is detected** (`core/src/wsl.rs`, `src/ext/bash.rs`).
  1. **A fast, spawn-free probe.** Both halves must hold: a `wsl.exe` on this host
     (`%SystemRoot%\System32\wsl.exe`, else a real `wsl.exe` on `PATH` — a dangling WindowsApps
     execution alias never counts) **and** a registered distro (a non-empty `DistributionName`
     subkey under the per-user or machine `Lxss` keys, read through the Win32 registry API). No
     `wsl.exe -l` and no process at all — a few path stats and one registry read — so the probe
     that gates the schema at extension startup cannot stall it. Deliberately not cached: a
     mid-session `wsl --install` is seen by the next probe (the tool schema itself is built once
     at startup, so the parameter still appears after a restart).
  2. **The schema follows the probe.** The `run_in_wsl` property and the description sentence are
     in the `bash` tool only when detection succeeds; a stray `run_in_wsl=true` still refuses
     fail-closed, now naming which half is missing (no `wsl.exe` / no registered distro / not a
     Windows host).
  3. `wsl::supported()` became `wsl::detected()`; both the `wsl` spec builder and the execute
     path gate on it.

- **New `powershell` tool (Windows)** (`src/ext/bash.rs`, `core/src/runner/powershell.rs` (new),
  `core/src/runner/payload.rs`, `src/ext/{mod,commands}.rs`, `core/Cargo.toml`).
  1. **Same options and behavior as `bash`** — background, timeout, quick window,
     auto-background, steering, notifications, sandbox modes, denial-first escalation and
     classification — except it has no `run_in_wsl`: the tool is registered only under
     `cfg(windows)`, and an arriving `run_in_wsl=true` is refused rather than silently ignored.
     One definition builder and ONE execute path serve both tools, parameterized by the new
     `bash::Flavor` (shell resolution, spawn argv, which parameters exist); the guidelines that
     name a shell are flavored too (`Start-Sleep` instead of `sleep` for PowerShell).
  2. **Shell:** Windows PowerShell 5.1 first (`powershell.exe` on `PATH`, then
     `%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe`), `pwsh.exe` on `PATH` only as
     the fallback — one stat per candidate, no spawn, cached per process; the resolved path is
     shown by `/sandbox`. Invocation is `-NoProfile -NonInteractive -ExecutionPolicy Bypass
     -Command <payload>`, flags always before `-Command` (which must be last).
  3. **Exit codes match bash.** The payload ends with a shim on its own line: a failing NATIVE
     command reports its real code (`cmd /c exit 5` → 5, not 1), a failed cmdlet or unknown
     command reports 1 (never a stale `$LASTEXITCODE` of 0), a success stays 0, and an explicit
     `exit N` in the command is untouched.
  4. **Oversized payloads take the new PowerShell shape** (`payload::PayloadShape`): the payload
     moves into a `.ps1` written with a UTF-8 BOM (Windows PowerShell 5.1 reads a BOM-less script
     as the ANSI code page) and the spawn becomes `powershell … -File <file>`; the 24 h sweep
     covers `.ps1` alongside `.sh`. The bash shape is byte-for-byte unchanged, and the Git-Bash
     startup probe still applies to bash jobs only (a PowerShell job never probes).
  5. **Tests:** schema gating (`run_in_wsl` present iff detected), `bash`-minus-`powershell` option
     parity, the `run_in_wsl` refusal, both probe halves (the path check against fabricated
     inputs, the registry read against a planted `DistributionName`), the `.ps1` move and its
     BOM, and Windows end-to-end runs — bare output, the exit-code matrix, the `.ps1` fallback,
     and a confined spawn.

- **The pre-flight Git Bash gate is gone; the failure now carries the version**
  (`core/src/runner/gitbash.rs` (deleted), `core/src/runner/{shell,proc,mod}.rs`, `src/ext/bash.rs`).
  1. **`gitbash.rs` is deleted with its gate.** The structural `is_git_bash` check, the
     one-per-process `git --version` probe (`require`) and `git_bash_required` no longer exist.
     Shell resolution takes the first candidate that exists — `shellPath`, `$SHELL`, the standard
     Git for Windows locations (still ahead of PATH, so an installed Git Bash is never shadowed),
     `bash` on `PATH` — without asking which bash it is or how old it is before spawning.
  2. **The minimum version is named where it matters instead.** Eligibility for the
     `0xC0000142` startup retry is now exactly "a `bash.exe`, on Windows, inside mxc"
     (`shell::is_bash_exe`; the call site is already the confined branch), and when all three
     attempts die before the marker the spawn FAILS with an error naming Git for Windows
     `2.98.0-rc0.windows.1` (`shell::MIN_GIT_BASH_VERSION`) and the upgrade command, rather than
     handing back a bare `0xC0000142` status. Readiness published during the final drain still
     returns the job normally.
  3. **The WSL launcher is refused with its own error.** `%SystemRoot%\\System32\\bash.exe` would
     run the command inside a distro, past this extension's policy, so resolution errors on it —
     never silently skips it — naming `run_in_wsl=true` as the supported way to run in WSL. Any
     other bash may resolve and is then reported by the retry if it cannot start: **only Git Bash
     is tested and officially supported** (README, §Windows Git Bash).
  4. **Tests:** the structural eligibility test became a `bash.exe`-name test, the
     configured-shell test now asserts there is no gate, the WSL-launcher refusal has its own
     test, and the budget-exhausted test asserts the failure names the minimum version.

- **The smoke suite runs the production startup handshake — and is no longer flaky**
  (`src/ext/bash.rs` (new public `apply_startup_handshake`), `tests/smoke.rs`).
  1. **Measured, not guessed.** 19 of 150 consecutive suite runs failed before this change, always
     the same transient: a confined Windows Git Bash spawn died before its first byte with
     `STATUS_DLL_INIT_FAILED` (`0xC0000142`, exit `-1073741502`) and an empty log — `s13` (7), `s03`
     (3), `s01`/`s08` (2 each), `s04`/`s06`/`s09`/`s11`/`s15` (1 each). Every one of those specs was
     hand-built with `startup: None`, so the suite bypassed the retry the tool itself has: it was
     strictly flakier than what it tests.
  2. **One definition of the handshake.** `apply_startup_handshake(&mut spec, job_id)` is exactly
     what `build_spec` did inline — instrument `argv[2]`, attach the probe with
     `STARTUP_MAX_ATTEMPTS`, suppress `BASH_ENV`/`ENV` — behind the same gates (a
     `[shell, -c, payload]` line whose shell is a Windows `bash.exe`; PowerShell's argv never
     matches, so both callers apply it unconditionally). In both, the confined request is built
     from the instrumented argv afterwards, as before.
  3. **The suite is exactly as resilient as the tool, never more.** All four confined spawn sites
     (`confined_probe`, `confined_in` → s01–s13, s14, s15) go through the new `confined_spec`
     helper; the bare `s05` spawn stays unprobed, matching production. Re-measured after the
     change: **0 failures in 150 consecutive suite runs, and 0 in 15 full
     `cargo test --all-targets` runs** (the CI command).

## [0.5.0] - 2026-12-24

- **The deprecated `watch-tasks` socket machinery is gone** (`core/src/link/{server,client,mod}.rs`,
  `core/src/bg/{registry,status}.rs`, `src/ext/{mod,events}.rs`, `tests/go_watch.rs` (deleted)).
  The link carries exactly two shapes now — `policy`/`policy-update` and `ask`:
  1. **Removed:** `op:"watch-tasks"` and its ack, the subscriber registry and its 32-watcher cap,
     `broadcast_busy`/`broadcast_busy_now`, the server's `Action::Watch` + `stream_events` thread,
     the client's `Watch`/`Event`/`watch_tasks`, `ServerOpts::tasks_busy`, and the unsolicited
     `task-busy` frames. The registry's start/exit hooks fire the status seam only, so the busy
     flip has one path instead of two.
  2. **Unchanged:** the status event bus (`pig-bg-tasks:status` + `pig-bg-tasks:status.request` on
     `pi.events`) is how another extension observes task busy state; policy mirroring and the
     approval relay keep the socket. The event bus is not deprecated.
  3. Every reference outside this changelog is removed too — README, module docs, comments and
     the Go-client test for the deleted op.

- **Git Bash is now a hard, runtime-enforced Windows requirement** (`core/src/runner/gitbash.rs`
  (new), `core/src/runner/{shell,mod,proc}.rs`, `src/ext/bash.rs`).
  1. **Git for Windows ≥ v2.98.0-rc0.windows.1.** Shell resolution runs the resolved install's own
     `git --version` once per process (one spawn on a worker thread, a channel deadline rather than
     a poll loop, verdict cached per shell path) and refuses an older version, an unreadable or
     unparseable version, and a host with no Git Bash at all. `.rcN` and `-rcN` spellings compare as
     the same prerelease; the `.windows.N` packaging suffix never takes part in the comparison.
  2. **No other shell runs on Windows.** `shellPath`, `$SHELL`, the standard Git for Windows
     locations and `bash` on `PATH` are accepted only when they resolve to a Git for Windows
     `bash.exe` — a structural check (`cmd\git.exe` in the install root above `bash.exe`) that
     rejects MSYS2, Cygwin and the WSL launcher. A configured non-Git-Bash `shellPath` is an error
     rather than a fallback trigger. The same predicate replaces the old "directory named `git`"
     heuristic behind the MSYS startup handshake, and the separate WSL-alias PATH exclusion is now
     implied by the gate.
  3. **The patched `msys-2.0.dll` install is gone from the README** — v2.98.0-rc0.windows.1 or
     newer is the documented requirement instead.

- **Print/RPC sessions auto-background exactly like interactive ones** (`core/src/bg/registry.rs`,
  `src/ext/{bash,mod}.rs`). `Registry::non_interactive` and its `session_start` wiring
  (`HasUI`) are removed, and the foreground loop's `interactive` gating goes with them: the 45 s
  default timeout, the quick-completion window and the promotion message now apply in every
  session mode. The "in print/RPC mode there is no auto-background timeout" exception is gone.

- **Tests and support code drop other-bash fallbacks** (`tests/smoke.rs`,
  `core/src/runner/request.rs`): the smoke matrix uses host resolution (Git Bash on Windows, `bash`
  on Unix) instead of `PIG_TEST_SHELL`/`brush.exe`, and the command-line quoting fixtures name
  `bash.exe`.

## [0.4.0] - 2026-12-23

- **Event-driven supervision replaces periodic task/process polling** (`core/src/runner/proc.rs`,
  `core/src/bg/{handle,lifecycle,output,registry}.rs`, `core/src/link/{server,transport}.rs`,
  `core/src/bin/pig_wsl_runner.rs`, `src/ext/bash.rs`).
  1. **Process exit is a blocking notification, never a 20 ms `try_wait` loop.** Bare children move
     into `Child::wait`; confined watchers wait on a Windows process handle or POSIX
     `waitid(WNOWAIT)` without holding the mxc mutex, then use `MxcProcess::wait` for the
     authoritative reap and backend cleanup. Kill remains concurrent, and the blocking-wait kill
     tests still pass.
  2. **Foreground and startup orchestration use events.** Exit, pause, and cancellation share one
     foreground channel; `recv_timeout` is used only for the actual quick-window/auto-background
     deadlines. Startup readiness and process exit race on another channel, pump EOF has a condvar,
     and kill grace uses `ExitState::wait_timeout` instead of 50/20/25/2 ms polling loops.
  3. **Output has subscriptions, not tail/size pollers.** Bare and confined stdout/stderr now share
     append-mode pump writers. Per-log subscriptions drive foreground progress, the WSL output
     relay (with bounded output-EOF drain), and the 64 MiB output cap. Terminal jobs release their
     cap subscriptions, and early output is accounted from the initial metadata snapshot.
  4. **The deprecated socket watcher also sleeps on events.** A blocking frame receiver is paired
     with a cloned socket's blocking EOF reader; peer death disconnects the subscription, while
     link stop or write failure shuts down the socket. The 500 ms liveness probe is gone.
  5. **Regression coverage** exercises bare output events, event-only streaming, initial and
     appended-output cap enforcement, concurrent kill/wait, startup retry/drain, and the existing
     full confined/bare smoke matrix. Remaining sleeps are finite dial retries/error backoff and
     the one-shot hung-task timer.

- **Review hardening: serialized busy flips, event-bus lifecycle + shutdown drain, an atomic
  32-job cap, shared payload scripts with a Linux E2BIG fallback, and unified Linux read-only
  roots** (`core/src/bg/status.rs`, `core/src/link/*`, `core/src/runner/payload.rs` (new),
  `core/src/runner/request.rs`, `core/src/bg/registry.rs`, `core/src/bin/pig_wsl_runner.rs`,
  `src/ext/{bash,events,mod}.rs`, `core/src/bg/{mod,lifecycle}.rs`).
  1. **A flip can no longer be applied stale or out of order.** `bg::status` now serializes the
     LIVE registry read, the last-value compare-and-advance and the listener hand-off under ONE
     notification mutex (a start and an exit notification can no longer interleave into "the
     older value applied last", which could suppress the next real transition); the listener
     still runs with panic containment, and a listenerless call still costs one mutex read and
     remembers nothing. The deprecated link's `push_busy` had the same stale-read-before-WATCH-
     lock shape and now reads `tasks_busy` **under** the WATCH lock (lock order WATCH → registry;
     delivery stays a channel hand-off, so a task's start/exit path never waits on a peer).
     Deterministic interleaving tests pin both (a gated read proves a concurrent flip cannot start
     its own read, and that frames then arrive busy-then-idle in that order).
  2. **Event-bus lifecycle is explicit.** A `session_start` reinstall closes the PREVIOUS
     receive-endpoint handler before the new one registers (the SDK's `Subscription` has no
     `Drop` — a leaked handler would answer every request twice), a failed registration leaves no
     handler behind, and `session_shutdown` removes both handlers (flip listener + endpoint).
     The no-Drop swap goes through one small `Endpoint` seam so the lifecycle is testable at this
     layer (a counting stand-in asserts close-once, in order, and idempotence).
  3. **Shutdown actually delivers what it promises — bounded.** `events::uninstall` now drains
     emissions that are **pending and the one in flight** (the worker claims both under one
     critical section, so a drain can never observe a false "nothing pending"), and only then
     releases the session's retained `Context`. The drain is BOUNDED (2 s): a foreign listener
     that never returns cannot hang `session_shutdown` — past the bound the bus is released
     anyway (best-effort, traced `event_bus_drain_timeout`/`event_bus_delivery_dropped`). Normal
     task/request paths still never block on host delivery (`publish` is unchanged). Tests cover
     the drain, post-uninstall refusal, and the timeout.
  4. **The running-job cap is 32 and reserved atomically.** `MAX_CONCURRENT_JOBS` 16 → 32
     (foreground AND background both count, and so does a reservation). The old
     check-then-act (`assert_job_slot` before convergence/spawn, registration much later) is
     gone: `Registry::reserve_job_slot` takes the cap check and the reservation in ONE registry
     critical section, the RAII `JobSlot` rolls the reservation back on every error path
     (refused convergence, spec refusal, spawn failure) simply by dropping, and
     `new_running_job_reserved` consumes it atomically with the registration — no window where
     the count dips or the cap can be overshot, and no spawned process is ever killed to enforce
     the cap. The error/tool wording now says "Max concurrent jobs (32) … (foreground and
     background both count)". Tests: cap counting (jobs + reservations + consumption), RAII
     rollback, and a 48-thread parallel reservation storm that must hand out exactly the free
     slots.
  5. **Payload scripts moved into core and hardened** (`runner::payload`, shared by the host
     extension and the WSL runner): exclusive creation (`create_new` — never truncates a sibling
     job's file; a taken stem retries on a fresh random name), owner-only `0600` AT CREATION on
     Unix (no permissive create-then-chmod window), partial-write removal, and stale-script sweeps
     both at `session_start` and before a new conversion. Sanitized names, the MSYS handshake order, both spawn shapes and the
     `Spec.cleanup` lifecycle (unlink on failed spawn / at the job's exit) are unchanged.
  6. **Linux long commands no longer die at `E2BIG`.** A conservative BYTE threshold — the
     POSIX-quoted joined line crossing 112 KiB (16 KiB headroom under the kernel's 128 KiB
     `MAX_ARG_STRLEN`; `ARG_MAX` alone is not the per-argument limit) — moves the payload into a
     script file for **native Linux bare/confined AND the WSL guest's bare/confined** spawns,
     replacing the Windows-only early return and the guest's independent `bash -c` construction
     with the one shared `runner::payload::move_payload_into_script`. Confined read-only jobs get
     an explicit read-only grant for the script file (the guest/host broad-read list does not
     contain `/tmp`), and the WSL readability filter no longer drops a valid FILE grant (it checks
     files by opening them; `read_dir` on a file fails with `ENOTDIR`). Threshold boundaries and
     non-ASCII byte counting are unit-tested; end-to-end over-long jobs cover bare and confined
     read-only spawns, and a real WSL integration test runs from a guest script in read-only,
     workspace-write, and danger-full-access modes (confined tests skip with a notice where no mxc
     backend exists); `$0` stays documented as the script path, diverging from `-c`.
  7. **Native Linux gets the guest's safer read-only construction.** `Target::Host` on a Linux
     host now builds `LINUX_GUEST_READONLY_ROOTS` (never `/` — mxc#2039 applies to native
     Bubblewrap exactly as inside WSL) instead of `readonlyPaths: ["/"]`, and the accessibility
     filter (drop unreadable/missing roots such as `/root`, keep file grants) is centralized in
     `request::build_request_for` where the roots exist — the WSL runner's inline copy is gone.
     Request-shape and filter tests cover both halves.
  8. **Link framing loses no frame**: `read_line` now retains bytes past the newline (previously
     a burst of two frames arriving in ONE kernel read parsed as one frame with the second
     silently discarded — a lost `task-busy` flip suppressed a real transition for that
     subscriber). A back-to-back two-frame write is now read as two frames.
  9. **Docs**: README (cap, script fallback on Linux + WSL, lifecycle/drain guarantees, unified
     read-only roots, test counts) and the stale claims in this file corrected.

- **A bash command that no longer fits the platform's command-line/argument limit runs from a
  script file instead of dying at the platform ceiling** (`core/src/runner/request.rs`,
  `core/src/runner/proc.rs`, `src/ext/bash.rs` — the shared implementation now lives in
  `core/src/runner/payload.rs` and also covers Linux; see the hardening entry above).
  1. **The ceiling is on the JOINED line, on both spawn shapes**: `CreateProcessW` caps one command
     line at 32,767 UTF-16 units (NUL included) — the confined backend widens our quoted line into
     `CreateProcessW` verbatim (mxc `base_container_runner`: `to_wide(&request.script_code)`) and the
     bare backend builds its own line from argv. Past it the spawn can never start, and the failure
     arrives before bash runs anything. `request::windows_cmdline_over_limit` measures the joined,
     post-quoting line in UTF-16 units (the unit the platform counts) against
     `WINDOWS_CMDLINE_TRIGGER` = `WINDOWS_CMDLINE_LIMIT (32,766)` − `WINDOWS_CMDLINE_HEADROOM
     (1,024)`, leaving headroom so a line that only just fits never reaches the ceiling.
  2. **Over the trigger the payload moves into a script file** (`build_spec` →
     `move_payload_into_script`): the payload is written to
     `%TEMP%\pi-bg-tasks\scripts\<jobId>.sh` and the spawn becomes `bash <file>` instead of
     `bash -c <payload>` — one short argument, everything else (shell, env, request, cwd,
     handshake) unchanged. It applies to **both** bare and confined jobs and runs **after** the MSYS
     startup handshake has instrumented the payload, so the file carries exactly the bytes `-c`
     would have carried: marker prefix, `|| exit 96` guard and payload line numbering intact. The
     job id only ever becomes a file name (separators → `_`, all-dots/empty → `payload`), the path
     crosses to the child in forward-slash form (Git Bash's POSIX layer and a native Windows parser
     both open `C:/…`), and a write failure REFUSES the command (fail-closed, nothing spawns).
     Under the trigger nothing changes: `bash -c <payload>` stays byte for byte as before.
  3. **The file dies with the job**: `Spec` gained a `cleanup` list — `Handle::start` unlinks the
     files when the spawn fails, and a thread parked on the job's own exit cell unlinks them when
     the terminal exit is published (finish, kill, session teardown), i.e. after every
     startup-retry attempt of that job has read it. A file whose extension died before its hook
     could run is swept with the logs (24 h window).
     Divergence from `-c`: `$0` is the script path, not `bash`.
  4. **Tests** (+5): the trigger against an ordinary command, the exact threshold and one unit over
     (counted in UTF-16 units — an astral-character line a char-count check would miss); script
     names that can never escape the scripts dir; a 45 KiB payload
     rerouted for BOTH spawn shapes with the file content, the rebuilt request and the
     probe-carrying file asserted; an END-TO-END run of a 36 KiB payload from its script file
     (exit 0, payload output in the log, the file gone with the job); and the cleanup lifecycle
     (unlink at exit, unlink on a failed start). Final run: `core` 160/160, extension lib 10/10,
     `go_watch` 1/1, `smoke` 14/14, `wsl_job` 3 ignored by design. (An intermediate run showed 16
     `link::*`/`bg::dbg`/`tasklist` failures — reproduced identically on a stashed clean tree, so
     pre-existing and run-order dependent, not this change.)

- **A status event bus other extensions can watch — and the link's `watch-tasks` is deprecated**
  (`src/ext/events.rs`, `core/src/bg/status.rs`, `core/src/link/server.rs`).
  1. **Two endpoints on `pi.events`** (shared with every other realm of the session, so any
     extension listens with no socket, no protocol version and no parent/child relationship):
     `pig-bg-tasks:status` (SEND — we emit) and `pig-bg-tasks:status.request` (RECEIVE — we `on`).
     Two, because the bus is fire-and-forget: `emit` returns no value, so a request can only be
     answered *as another event* — subscribe to the status channel first, emit the request, hear the
     answer. Any emit on the request channel is answered with the current status
     (`cause:"request"`), from the emitter thread — the handler itself only publishes, so a
     requester is never held by another extension's status listener either.
  2. **One payload for all three emissions**, read live from the registry so `busy` and `running`
     always come from the same snapshot:
     `{"event":"status","busy":…,"running":…,"session":…,"cause":"flip"|"request"|"session-start","ts":…}`.
     `flip` = the busy state changed (both directions); `session-start` = the initial status, so a
     subscriber that arrives before the first task is not blind. Emissions never fail the caller —
     a bus error is traced (`event_bus_emit_failed`) and the job is untouched (`dbg::trace`
     contract).
  3. **The bus never blocks this plugin.** No path this plugin owns runs a host RPC: `publish`
     (flip, request, session-start) takes one lock, remembers the reason in a **latest-wins slot —
     no queue** — wakes ONE emitter thread and returns, and only that thread calls `events.emit`.
     So a task's start/exit path, `session_start` and the request handler cost a couple of lock ops
     whatever a foreign listener does. Coalescing is the price: two flips the emitter has not
     reached yet are reported as the state they ended at — a status is a state, not a log. The
     emitter starts lazily on the first publish (exactly one thread, claimed under the lock),
     contains a panicking delivery (traced) instead of dying, and `session_shutdown` DRAINS the
     pending and in-flight emissions (bounded — see the hardening entry above), removes both
     handlers and releases the retained `Context`.
  4. **The seam lives in core, which stays pig-sdk-free** (it is compiled from source inside WSL):
     `bg::status` owns the flip rule — ONE notification mutex serializes the live read, the
     compare-and-advance and the hand-off (see the hardening entry above), only a change earns a
     call, a
     panicking listener is contained and traced rather than unwound into a task's start/exit path —
     and the registry fires it from the same two sites that fire `link::server::broadcast_busy()`.
     The listener contract is "return promptly" (it runs inline on that path); the extension's
     listener is exactly that — a publish, never an emission.
  5. **Deprecation (kept working, unmistakable)**: `op:"watch-tasks"` serves every existing
     subscriber exactly as before, but its ack now carries
     `"deprecated": true, "use": "pi.events.on('pig-bg-tasks:status')"` — a subscriber learns it at
     subscribe time — the `link_watch_started` trace carries the marker too, the `link` module docs
     and README mark it deprecated with the replacement, and removal stays a separate change.
  6. **Tests** (+4 core, +6 extension): the flip rule driven over a local `last` (one call per
     change, both directions), the wiring (a reinstall starts over, no listener returns before
     reading the registry, a panicking listener is contained — recorded per thread so a parallel
     test's job cannot pollute it), the deprecated ack (marker present, `busy` untouched), the
     endpoint constants, the payload shape under every `cause`, `busy ⇔ running > 0` from one
     snapshot, and the emitter itself: **publish returns in under 100 ms while a delivery is
     blocked for 300 ms**, the pending slot is latest-wins rather than a queue (one slot, no third
     delivery), and a disarmed bus refuses new work. `tests/go_watch.rs` keeps covering the
     deprecated link path unchanged.

- **Two pre-existing test flakes fixed while wiring the bus** (`core/src/runner/proc.rs`,
  `core/src/bg/dbg.rs`): the real-Git-Bash handshake test forbade ANY startup archive, which the
  transient MSYS `0xC0000142` it exists to absorb can legitimately create — it now forbids what
  actually matters (the payload's output in an archived attempt, i.e. a retry AFTER the payload
  ran); and `trace_and_tail_roundtrip` read only the last 10 records of a trace file the link and
  status seams also write, so concurrent writers could push its own records out of the window — it
  now asserts presence over the whole file.

## [0.3.10] - 2026-12-19

- **Windows Git Bash: a transient MSYS `STATUS_DLL_INIT_FAILED (0xC0000142)` startup failure no
  longer fails the job — it is retried, safely** (`core/src/runner/proc.rs`, `src/ext/bash.rs`;
  design, evidence and the runtime follow-up: `docs/MSYS_DLL_INIT_RETRY.md`). Git for Windows
  `2.98.0.rc0` / MSYS `3.6.12-2fa60dfe` reproduced it in fresh-container soaks at iterations 26
  and 117: `bash.exe` exits ~223 ms after process creation during its own DLL initialization,
  before bash runs anything. The fix is a per-job **startup handshake**, which is what makes a
  pre-start retry provably safe (a retry must never re-run a payload that already ran):
  1. **The payload announces itself before it runs** (`build_spec`, eligible jobs only):
     `printf '\036PIG_BASH_READY:<job-token>\036\n' >&2 || exit 96; <payload>` — bash builtins
     only (no external MSYS process, so it runs inside the failure window), on stderr (no new
     writable path, read-only mode unchanged), on the same line (payload line numbers unchanged),
     and `|| exit 96` keeps the payload from running at all when the marker cannot be emitted.
     The token is the job id plus randomness — unique per job, so one job's marker can never
     satisfy another's.
  2. **Eligibility is deliberately narrow**: Windows host + confined spawn + ordinary host bash
     job (not `wsl`) + the resolved shell being Git for Windows' `bash.exe` (a `bash.exe` under a
     `git` directory — the `Git\{bin,usr\bin,mingw64\bin}` layout wherever the install lives).
     Bare (`danger-full-access`), WSL, MSYS2/Cygwin/`brush.exe` and every non-Windows host keep
     the plain payload and a single attempt: the retry machinery is invisible to them.
  3. **A marker-aware stderr pump** removes only the first exact marker — split across reads,
     partial markers retained at chunk boundaries, everything else streamed unchanged and never
     line-buffered — and publishes readiness the moment it does.
  4. **The retry state machine lives in `Handle::start_confined`**, below both the foreground and
     the background caller: three total attempts (each a fresh `ContainerRequest` spawn, hence a
     fresh process/container layout), retrying ONLY
     `!ready && !killed && err.is_none() && code == -1073741502 (0xC0000142) && attempts left`.
     Any other status, an `Err`, an explicit kill, the 5 s startup timeout or an exhausted budget
     is terminal. On a terminal exit **both output pumps are drained before readiness is
     classified** (a fast command can print the marker and run its payload while the exit watcher
     wins the race), and an unknown readiness — a pipe still held open — is never retried:
     at-most-once beats recovery. Result classification is untouched.
  5. **A failed attempt never contaminates the accepted attempt's log**: every attempt starts
     from a truncated final log, a retryable failure is renamed to
     `<log>.startup-failure-<n>.log` (preserving the mxc launcher's `0xC0000142` diagnostic), and
     one `startup_retry` debug record (log/job id, attempt, pid, signed + hex status — no payload,
     no environment) marks each retry. The startup timeout kills the tree, drains its pipes and
     returns a startup error instead of leaking an unregistered job; a job whose stderr is not
     observable disarms the probe rather than waiting for a marker that can never arrive.
  6. **`BASH_ENV`/`ENV` are suppressed (empty) for a probed job**: an inherited startup hook runs
     before the marker, so a blind pre-marker retry could execute it twice — no retry may coexist
     with an arbitrary startup hook that runs first.
  7. **Tests** (+16 in `core`, +5 in the extension): signed status conversion; the retry predicate
     against kills, `Err`, every other status, an exhausted budget and `ready`; the marker parser
     fed one byte at a time (every possible chunk boundary); byte preservation around the marker
     (only the first marker goes); drain-before-classify; exactly-three-attempts; two-failures-then-
     success; log archiving; the startup timeout; the probe disarming; the eligibility/payload/
     token wiring; and real confined Git Bash runs — end-to-end echo, a nonzero status in
     read-only **and** workspace-write with the payload asserted to run exactly once, and 512 KiB
     of immediate output on both streams with no lost bytes and no pipe deadlock. A test-only
     spawn adapter (compiled only under `cfg(test)` — no environment-variable fault switch in
     the production spawn path) scripts the attempt sequences deterministically.

## [0.3.9] - 2026-12-19

- **WSL jobs: `apt-get install` works under `danger-full-access`, `cargo install/check/build`
  works under `workspace-write`, and no bare `wsl` call is ever needed from bash.** Four fixes:
  1. **Bootstrap guards moved before the cache fast path** (`core/src/wsl.rs`). The
     content-addressed release cache lives under `<configRoot>` on the Windows side and is shared
     between distros, so a cache hit could exec a runnable runner into a distro with no `bwrap`
     (confined jobs died `SANDBOX_UNAVAILABLE`) and no `cargo` (the job's own command failed
     `cargo: command not found` — the fast path also skipped the `$HOME/.cargo/bin` PATH export).
     The `command -v` guards for the apt list and rustup now run before the fast path (a hit skips
     only the runner *build*), and `export PATH="$HOME/.cargo/bin:$PATH"` happens before the
     fast-path `exec`.
  2. **Passwordless sudo for `danger-full-access` jobs** (bootstrap, gated on the payload mode):
     when `sudo -n true` fails, a nested `wsl.exe -u root` writes a `visudo`-validated
     `/etc/sudoers.d/pig-wsl-<user>` atomically. A job has no tty, so the distro's passworded sudo
     could never be answered — `sudo apt-get install` previously required a manual
     `wsl -u root` from bash (and silently regressed whenever the distro was reset).
  3. **The runner carries the guest's environment and write roots** (`pig_wsl_runner.rs`): mxc's
     Bubblewrap backend runs `--clearenv` and defaults `HOME` to the *working directory* (that is
     why jobs saw `HOME=/mnt/c/…/xui` and `$HOME/.cargo/env: No such file`). The runner now puts
     the distro's real `HOME` (from `HOME` or the `/etc/passwd` fallback), a `PATH` with
     `$HOME/.cargo/bin`, `USER`/`LOGNAME`, `LANG`, `WSL_DISTRO_NAME` and the injected `GH_TOKEN`
     into the request env (and into `Spec.env_extra` for the bare path), and workspace-write gains
     the distro-side analogues of the host's default extras — `$HOME/.cargo`, `$HOME/.rustup`
     (created on demand) and `$HOME/go` when present — so cargo's registry/toolchain writes land
     in granted roots instead of a read-only `$HOME`.
  4. **The Linux guest's read-only roots are an explicit list, never `/`**
     (`runner::request::LINUX_GUEST_READONLY_ROOTS`: `/home /boot /media /mnt /opt /root /run
     /srv /snap /sys /usr/local /var`). mxc emits policy mounts *after* its standard virtual
     filesystems, so a `readonlyPaths: ["/"]` entry re-binds the root over the sandbox's writable
     `/dev` and every `2>/dev/null` failed with `Permission denied` (fixed upstream request:
     microsoft/mxc#2039). The list preserves the broad READ `/` granted; deny-by-default means a
     read outside it needs a new entry, and the runner drops entries the invoking user cannot read
     (`/root` under mode 700) or the distro lacks — mxc refuses a grant it cannot delegate.
- **`wsl` jobs: dependency guards and sudo provisioning precede the cache fast path** — see above;
  `bootstrap_installs_builds_and_hands_over` now asserts the guard-before-fast-path ordering.

## [0.3.8] - 2026-12-16

- **`run_in_wsl` parameter on `bash` (Windows)**: `run_in_wsl=true` runs the command **inside a WSL distro
  under the same permission mode**, with exactly one confinement — on the Linux side. The host
  spawns `wsl.exe … sh <bootstrap>` bare (no Windows-side container; refused fail-closed on a
  non-Windows host, before `resolve_call`, so a refused call consumes nothing), and the bootstrap
  is part of the job: its clock (auto-background and the 5-minute cap apply), its log (`bg_output`
  streams the install/build output), and its kill tree (the Windows job object kills `wsl.exe`,
  whose WSL session teardown takes the bootstrap, the cargo build and the confined command —
  asserted by `tests/wsl_job.rs`, ignored-by-default because the first run compiles). The bootstrap
  installs everything compiling needs as root through a nested `wsl.exe -u root` **only when
  something is missing** (`build-essential pkg-config libssl-dev curl ca-certificates bubblewrap
  slirp4netns iptables uidmap`, then rustup minimal when `cargo` is absent) and then a
  **release** build of `pig-wsl-runner`, published into a **content-addressed cache**: the job
  carries `sha256(Cargo.toml ‖ Cargo.lock ‖ every src/**/*.rs)` (pig's cell-key idea applied to
  this binary), and the bootstrap looks for
  `<configRoot>/cache/pig-bg-tasks/wsl-runner/<distro>/<key>/pig-wsl-runner` **before any
  toolchain work at all** — a hit execs the cached release binary directly (no apt, no rustup, no
  cargo), a miss builds, strips and publishes atomically, keeping the newest three keys so an
  upgraded version evicts the old one. The setup cost is therefore paid **once per extension
  version, on that version's first job**, and only release binaries run — inside WSL and outside
  (pig's cell build already produces the release `runner.exe`). The payload is a versioned JSON
  in `%TEMP%\pi-bg-tasks\wsl\<job>.json` (unlinked by the runner; stale ones swept with the 24 h
  log window), and the job's variables cross into the distro through `WSLENV=…/u` — WSL forwards
  only PATH and the variables `WSLENV` names, so the payload path, the runner dir, the cache
  coordinates and an injected `GH_TOKEN` are listed explicitly. The runner builds the same
  `ContainerRequest` the host would have built — same mode, same write roots translated to
  `/mnt/<drive>/…` (`C:\…`, `\\wsl.localhost\<distro>\…` and `\\wsl$\…` map; a UNC share or a path
  from a different distro than `PIG_WSL_DISTRO` is refused) — and spawns through the same
  `runner::proc`, so mxc resolves to Bubblewrap. New seam: `runner::request::Target`
  (`Host` | `Linux`) — POSIX quoting, `/` read-only, Bubblewrap's deny-only ingress (both fields;
  slirp has no route in), no Windows helper dirs on PATH. New classification rule set
  `classify::WSL_RULES` so an in-WSL runner failure reads as `SANDBOX_UNAVAILABLE` (command never
  ran) instead of a command failure; denial signatures are shared, so a Bubblewrap "Read-only file
  system" arms the denial ledger like any Windows denial. **The package ships sources only** —
  `package.json` `files` gained `core/{Cargo.toml,Cargo.lock,src}`, and no built artifact is
  published (the in-WSL build is the distribution).
- **`pig-bg-tasks-core` extraction**: `bg`, `classify`, `escalate`, `link`, `policy`, `runner` and
  the new `wsl` module moved out of the extension crate into `extensions/pig-bg-tasks/core` — a
  pig-sdk-free path dependency, its own workspace (`exclude = ["core"]` so its lock never mixes
  with the extension's), re-exported at the extension crate root so every `crate::policy::…` path
  in `ext/` and every `pig_bg_tasks::…` path in the tests still resolves to the one definition.
  This boundary is what lets the `wsl` jobs compile the engine inside the distro without the staged
  pig-sdk (which only pig's cell build can resolve). Moved with it: `link::client::verdict_decision`
  (was `ext::resolve`, called by `link::server` — both types are core types) and
  `runner::creds::ENV_TEST_MU` (now `pub`, not `#[cfg(test)]`, because the `bash` gate test lives
  on the other side of the boundary).

## [0.3.7] - 2026-11-28

- **Foreground timeout cap at 5 minutes**: a `bash` call without `run_in_background` that asks for a
  `timeout` longer than 300 s is now **refused** (fail-closed, `REFUSED: a foreground command may not
  use a timeout longer than 300s …`) instead of silently blocking the turn. The check runs before
  `resolve_call`, so a refused call consumes nothing — no denial-ledger entry, no sandbox
  convergence, no spawn. `run_in_background=true` is exempt at any timeout (it never blocks the turn),
  and the cap boundary is inclusive: exactly 300 s still runs. Mechanism: new
  `ext::bash::MAX_FOREGROUND_TIMEOUT_SECS` (5 × 60) + `check_foreground_timeout(run_bg, timeout_ms)`
  gate; the tool's `timeout` schema description, its header text, and `BG_GUIDELINE1` now state the
  rule so the model is told before it tries. Trace: `phase:"refused", reason:"foreground_timeout_too_long"`.
- **Link endpoint: salted-hash fallback for over-long socket paths** (port of pigpen's
  `9a67a857`): `link::endpoint` still derives the readable `<osTempDir>/pig-sandbox-<id>.sock`
  whenever it fits the platform cap (`MAX_ENDPOINT_BYTES` = 100, under macOS's 103 usable
  `sun_path` bytes); when it does not — a long session id, or a deep `$TMPDIR` (macOS's measured
  49-byte `$TMPDIR` + a uuid is already over) — it now falls back to
  `p<sha256(ENDPOINT_SALT‖id)>.sock`, shrinking the hex (16 → 8 chars, `MIN_HASHED_HEX`) to the
  bytes the temp dir leaves instead of losing the link. **The hash is salted with a plugin
  constant** (`pig-bg-tasks.link.endpoint.v1:`) so the shortened name can never collide with
  another extension's socket derived from the same raw id (pigpen's parent link hashes the id
  unsalted). Both ends call the same `endpoint`, so derivation stays agreed; only a temp dir so
  deep that even the 8-hex-char minimum cannot fit yields no link — refused identically on both
  sides (the previous behaviour, now reachable only for absurd paths). New seam
  `endpoint_in(dir, id)` lets tests shape deep temp dirs without touching the process env.
- **`mxc-sdk` 1.0.1 → 1.1.0** (E9 exact pin moved): upstream adds experimental MicroVM (NVX) and
  Windows 365 for Agents backends, development JSON APIs, and Seatbelt Learning Mode — additive;
  the confined spawn path used here (`v1::spawn(ProcessContainerRequest)`) is unchanged, and
  `cargo check --all-targets` is clean with no source edits. Lockfile picks up the new transitive
  set (`ureq`/`rustls`/`webpki-root-certs` and friends for the new backends).
- Deps: +`sha2 = "=0.11.1"` (E9 exact pin; already in the tree via mxc-sdk).
- Tests: +4 units (`foreground_timeout_above_five_minutes_is_refused`,
  `hashed_fallback_is_salted_against_other_plugins`,
  `hashed_fallback_fits_a_macos_shaped_deep_temp_dir`,
  `absurdly_deep_temp_dir_still_refuses_identically`;
  `one_socket_per_session_in_the_tmp_dir` rewritten for the fallback) — full suite green on
  mxc-sdk 1.1.0: 135 unit + 14 smoke + 1 Go-client (150 total), `cargo check --all-targets`
  clean.
- Docs: README (bash row, delegated-children section, sandbox paragraph),
  DELEGATED-WORKSPACES §B (endpoint + Identity), TESTING (parent-link suite, test counts).

## [0.3.6] - 2026-11-26

- **Agent `bin` helpers on the bash PATH**: every spawn (confined *and* bare) now prepends
  `<agentDir>/bin` to the child `PATH`, ahead of the userland applets — `<agentDir>` comes from the
  extension API (`pig_sdk::get_agent_dir()`, the host's `agentDir`), not a hand-rolled config-home
  guess. That directory holds PiG's downloaded helpers (`rg.exe`, `fd.exe`), which the host PATH does
  not carry, so shell commands used to fail with `rg: command not found` even though the helpers were
  installed. Mechanism: `runner::request` gained a `HELPERS` seam beside `USERLAND` (`set_helpers_dir`
  / `helpers_dir`, set at `session_start` next to the userland seam) and one `child_path(base)` that
  both spawn paths share — final order `<agentDir>/bin`, userland applets, inherited host PATH; an
  `env_extra` PATH stays the base it prepends to. No existence gate: helpers download lazily, after
  session start, so a dead PATH entry is preferred over a missing one.
- Tests: +1 unit (`agent_bin_prepends_to_child_path` — helpers ahead of applets in the confined
  request *and* in `bare_env`, exactly one PATH key, clean reset) — 131 unit green, `cargo check
  --all-targets` clean.

## [0.3.5] - 2026-11-25

- **Task busy-state notifications over the parent link** (`op:"watch-tasks"`): the single
  `<osTempDir>/pig-sandbox-<id>.sock` now carries a third shape — a **subscription**. The reply
  acks with this session's current state (`{"v":1,"ok":true,"busy":true|false}` — *busy* while
  any task in the registry runs, background **or** foreground; *not busy* when none does), and the
  connection then stays open, carrying one `{"v":1,"event":"task-busy","busy":…}` frame per flip
  until the subscriber closes it or the link stops. Two states only, announced absolutely, so a
  duplicate frame is harmless. Mechanism: `ServerOpts` gained a live `tasks_busy` closure (wired at
  `session_start` to `Registry::shared()`), `bg::registry` fires `link::server::broadcast_busy()`
  from `new_running_job` (task started) and `mark_terminal` (the first-wins guard means one call
  per transition), and the broadcast only hands the frame to a per-subscriber channel — the socket
  write runs on that subscriber's own thread (500 ms read probe for liveness), so a watcher that
  stops reading can never stall a task's start or exit. `last` is refreshed even while nobody
  watches, so a late subscriber is acked the truth instead of a stale idle; the set is capped at 32
  per link, a dead subscriber fails its channel send and is pruned, and `stop_with` drops every
  subscription (the peer sees the close). Child side: `link::client::watch_tasks` returns a `Watch`
  (`busy()` snapshot, `recv(timeout)` → `Frame` / `Timeout` / `Closed`).
- **Verified with a real Go client** (`tests/go_watch.rs`, 1 test): the Rust link server accepts a
  generated Go program's `watch-tasks` subscription over its AF_UNIX socket, the registry then
  starts a task (`EVENT busy=true`) and stops that same task (`EVENT busy=false`), and the link's
  shutdown closes the connection (the Go side prints `EOF` and exits 0). The Go source rides inside
  the test and is written to the gitignored `pig-tmp/linkwatch/` at run time — **no `.go` file is
  committed** (maintainer directive); the test skips when `go` is not installed.
- Tests: +3 unit (`watchers_see_busy_and_not_busy` — ack snapshot, both flip directions, the
  quiet-not-dead gap, an unwatched flip still told to a late subscriber, stop closing the
  subscription; `registry_start_and_exit_flip_the_watched_state` — the production registry path
  with no explicit broadcast in the test; `watcher_cap_refuses_beyond_the_limit`) +1 integration
  (`go_client_receives_busy_notifications`) — 130 unit + 14 smoke + 1 Go green, `cargo check
  --all-targets` and the `x86_64-unknown-linux-gnu` cross check clean.

## [0.3.4] - 2026-11-25

- **Hung-task notification**: a command that was *not* launched with `run_in_background` but was
  backgrounded later (timeout auto-background, `Ctrl+Shift+B`, steering) and is **still running 10
  minutes after the promotion** now earns one extra steered notification (`bg-task-hung-notification`,
  rendered as a `● summary` line like `<task-notification>`). Its `<task-hung-notification>` XML carries
  `<backgrounded_for>` / `<running_for>` / `<tail_preview>` and the model-facing instruction *"Call bg_list
  to see all tasks, then call bg_stop for any hung tasks."* — so the model wakes up, lists the tasks and
  stops the hung ones. Mechanism: `promote_to_background` stamps a new `Job::promoted_at` (first call
  wins) and arms a one-shot watcher thread at `HUNG_NOTIFY_AFTER_MS` (10 min); `notify::send_hung_notification`
  re-checks eligibility (still running, actually backgrounded) and takes its own `hung_notified` latch
  BEFORE the send — independent of the completion latch, so the two notifications can neither steal nor
  be stolen from each other. Exactly-once per task, lost-not-retried on send failure or missing notifier
  (same policy as completions); a task that finished or was stopped during the 10-minute window sends
  nothing, and `session_shutdown`'s silent kill qualifies as "stopped". Tasks launched with
  `run_in_background=true` never arm the watcher and are refused by the sender even if called directly
  (`promoted_at` stays `None`) — they are intentional, not backgrounded-against-the-model's-plan.
- Tests: +8 (4 `notify` — eligibility gate, XML/instruction shape, exactly-once with latch independence,
  terminal/no-notifier suppression; 4 `lifecycle` — the 10-minute threshold constant, promotion stamps
  the clock while launch-background jobs have none, the watcher nags a still-running promoted task,
  silence for a task finished during the wait) — 127 unit + 14 smoke green.

## [0.3.3] - 2026-11-22

- **Windows link transport swapped for the `uds_windows` crate, and the two per-platform
  transport files collapsed into one** (`link::transport`): the hand-rolled winsock code
  (`WSAStartup`, `sockaddr_un` packing, raw `bind`/`listen`/`accept`/
  `connect`, wrapping the accepted handle in a `TcpStream`) is gone — the Windows build now uses
  `uds_windows::UnixListener`/`UnixStream`, the std-shaped AF_UNIX lookalikes. With both
  platforms on the std-shaped API, `transport_unix.rs` + `transport_win.rs` are one file whose
  only `cfg` difference is the type import (plus Unix's 0600 socket mode). Same socket: still
  winsock `AF_UNIX` at `<osTempDir>/pig-sandbox-<id>.sock`, same JSON-per-line wire, same
  stale-socket removal + trace on bind and listener `Drop`, same read/write timeouts
  (`SO_RCVTIMEO`/`SO_SNDTIMEO`, as `TcpStream` set them). The std `TcpListener::accept` caveat
  that motivated the raw `accept` is unchanged — `uds_windows` does the AF_UNIX-aware accept.
  The `windows` crate keeps its job-object/process features; `Win32_Networking_WinSock` is no
  longer needed (pinned `=1.2.1`, E9-style).
- Tests: unchanged — full suite green on Windows (119 unit + 14 smoke, the link suite binding
  real sockets) and the `x86_64-unknown-linux-gnu` cross-check stays clean.

## [0.3.2] - 2026-11-21

- **Link diagnostics (logging only — no behavior change)**, grown out of the 2026-11-21 orphan-socket
  incident: a parent's extension runner died without `session_shutdown`, its `%TEMP%/pig-sandbox-<id>.sock`
  file outlived the listener, and every child dial failed `os error 10061` while the trace could not say
  whose `link_stopped` belonged to whom or when the listener actually died. Now:
  - `link_started` carries `endpoint` + `pid`; `link_stopped` carries `session`, `reason`
    (`session_shutdown` vs the `restart` inside `start` vs plain `stop`), `endpoints`, and
    `thread_exited` — a stop whose accept thread missed the 2 s window additionally traces
    `link_stop_timeout` instead of pretending to be clean.
  - accept-thread lifecycle: `link_accept_thread_started` at bind, `link_accept_thread_exited`
    (`why: "stopped" | "panicked"` + panic payload) — a panic in the accept loop previously killed
    the listener without a trace.
  - `link_served {op}` per answered request: positive evidence this process's listener answered,
    separating "alive but never asked" from "gone" after the fact; `link_version_mismatch` for
    refused frames.
  - ignored filesystem failures are no longer silent: `link_stale_socket_remove_failed` (bind) and
    `link_socket_remove_failed` (listener Drop) — the exact "file present, connect refused" state.
  - extension lifecycle markers `ext_session_start_done` / `ext_session_shutdown_done` (session +
    pid) bound the death window of a runner that never got its shutdown event.
  - child side: a refused escalation now traces `link_ask_unreachable {parent, ask, err}` alongside
    the existing `link_policy_unreachable`.
- Tests: +1 (`lifecycle_trace_is_attributable`) — 119 unit + 14 smoke green.

## [0.3.1] - 2026-11-21

- **One socket per session, in the OS temp dir** (`DELEGATED-WORKSPACES.md` §B): the link's
  endpoint is now `<osTempDir>/pig-sandbox-<sessionId>.sock` — a single socket instead of the old
  config-root primary plus temp-dir fallback, so parent and child derive the same path from
  knowledge they already share (a config root that differs between the two no longer matters;
  `config_root` left the link API entirely). Everything that crosses the link rides that one
  socket: the `policy` fetch, the `ask` relay, and the new `policy-update` push below.
- **Permission-level changes propagate to children**: a child that fetches `op:"policy"` (or asks)
  is registered with its parent, and `/sandbox` — the one place a session's level widens or
  narrows — pushes the parent's live policy down every registered child's socket
  (`{"v":1,"op":"policy-update","parent":…,"policy":{mode, workspace, temp, extras}}`).
  Detached and best-effort: a child that is gone is traced and never delays the switch. The child's
  applier (`inherit::apply_update`) replaces its mirrored baseline in **both** directions and only
  when the frame names the session it mirrors — a foreign sender, an unknown mode or no mirror at
  all leaves the mirror untouched — and replies `applied`, which is what the parent traces. The
  child's next tool call converges under the new level, so grandchildren follow on the next hop.
- Tests: +3 (single-socket endpoint derivation, the fan-out over two sockets, `apply_update`'s
  both-directions baseline move) — 118 unit + 14 smoke green.

## [0.3.0] - 2026-11-20

- **Delegated-workspace parent link** (`DELEGATED-WORKSPACES.md` §B): one AF_UNIX socket per
  session — `<configRoot>/agent/sandbox-asks/<sessionId>.sock` with a temp-dir fallback, on every
  platform including Windows (winsock `AF_UNIX`; std's `TcpListener::accept` cannot accept an
  AF_UNIX address, so the listener wraps a raw winsock `accept`). The parent's pig-bg-tasks listens
  from `session_start` under its own SDK session id; a child (any environment carrying
  `PIG_PARENT_SESSION`) dials it. A session may be child and parent at the same time.
- **Approvals flow to the parent, asked of the user as if they originated there** — no new model
  tools. A headless child's escalation rides the socket and blocks (≤ 300 s); the parent session
  puts it in front of its user through its **own** Deny-first dialog (same title builder, byte
  -identical wording), and replies `allow` / `deny` (+ reason) / `cancel`. A dismissed dialog
  approves nothing; a headless parent, a dialog error, no listener or a timeout is fail-closed —
  nothing executes — and a deny's reason reaches the child in the ladder's usual wording.
- **Children mirror the parent's sandbox policy**: fetched at `session_start`, the parent's mode
  becomes the child's baseline (its own `sandbox.json` default does not apply) and a local
  `/sandbox` choice may only narrow it; the parent's extra writable roots replace the child's
  (through `config_for`, the single choke point). An unreachable parent leaves the local policy
  untouched — a child never widens by being unreachable; nested children mirror their immediate
  parent, so the chain propagates.
- Tests: 11 link tests (AF_UNIX framing, endpoint derivation, policy fetch, ask → dialog verdict
  including deny/cancel/headless refusal, `escalate::approve` over the socket, fail-closed
  unreachable parent, client deadline) + 3 policy-mirror tests — full suite green (115 unit +
  14 smoke).

## [0.1.0] - 2026-11-08

- First npm release.
- One composed `bash` tool: sandbox params (`sandbox_permissions`,
  `justification`) and background params (`run_in_background`, `timeout`,
  `description`) on a single execute path, with denial-first escalation.
- Permission modes with fail-closed mxc confinement (ProcessContainer /
  Bubblewrap / Seatbelt) and denial classification; `/sandbox [mode]` to
  inspect or switch process-wide.
- `bg_list`, `bg_output`, `bg_stop`; `Ctrl+Shift+B`; `/bg`, `/bg-tasks`;
  `<task-notification>` renderer with exactly-once completion notifications.
