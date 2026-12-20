# Testing the Rust extension (repository root = npm Package)

The extension root **must be named `pig-bg-tasks`** — it is
`extensions/pig-bg-tasks/` in this repository, where the crate's `Cargo.toml`,
`src/` and `tests/` live: a direct `-e`
directory selection takes the _directory_ as the extension identity
(`extensions.md`), and runtime registration is `Extension::new("pig-bg-tasks")`
— a mismatch fails with `register:name_mismatch`. The repository root is the
npm Package (`package.json`, `pi.extensions: ["extensions/*"]`, npm name
`pig-bg-tasks`), so the Package-selected identity matches too. The Go
extension's repo root carries the same name for the same reason.

Every test of the _extension itself_ runs **through pig** — pig owns Rust
extension builds: it generates the runner, stages the matching SDK under the
active config root, and compiles everything into a content-addressed runtime
cell (`extensions.md`: "PiG generates the runner"; `packages.md`: "A source
extension builds into a content-addressed runtime cell"). Plain `cargo build`
cannot resolve the root package — `pig-sdk = "0.1.0"` is not on crates.io —
and that is by design (E7-verified; no `[patch]` belongs in `Cargo.toml`).

Unless noted, commands below run from the repository root (the npm Package);
`cargo` runs and the `-e` / `preview-login` selections use
`extensions/pig-bg-tasks/`. Scratch lives under
`pig-tmp/` (gitignored).

## 1. Isolated pig home

```bash
PIG_HOME="$(pwd)/pig-tmp/pig-home-test"
mkdir -p "$PIG_HOME/agent"
# seed ONLY the model config — never copy extensions/
cp -n ~/.pig/agent/settings.json ~/.pig/agent/auth.json "$PIG_HOME/agent/"
cp -n ~/.pig/agent/models.json ~/.pig/agent/models-store.json "$PIG_HOME/agent/" 2>/dev/null
# retarget the TEST home's shell at brush (the engine these tests pin)
python - <<'EOF'
import json, pathlib
p = pathlib.Path("pig-tmp/pig-home-test/agent/settings.json")
s = json.loads(p.read_text(encoding="utf-8"))
s["shellPath"] = r"~\.cargo\bin\brush.exe"
p.write_text(json.dumps(s, indent=2), encoding="utf-8")
EOF
```

`PIG_HOME` moves settings, sessions, trust decisions and product state
(`environment-variables.md`): the scratch home starts with no sessions, no
installed packages and no `agent/extensions/`. The model files are copied so
print mode has a model to call.

One staging quirk: the **first** `PIG_HOME=…` run can fail with
`replace staged rust SDK: … Access is denied` — a `.transaction.lock` race in
`<PIG_HOME>/state/pigsdk/`. Rerun; staging succeeds (Go, Python and Rust SDKs
appear: `sdk-<hash>`, `sdk-py-<hash>`, `sdk-rs-<hash>`).

## 2. Load ONLY the Rust extension — always `-ne`

```bash
PIG_HOME="$PIG_HOME" pig -ne -e "$(pwd)/extensions/pig-bg-tasks" …
```

`pig -ne` is `--no-extensions`: _"Skip discovered, configured, and built-in
extensions; useful for isolating bugs. Explicit `-e` paths still load"_
(`commands.md`). **Never launch without it when testing this extension**: the
config root's discovery (`~/.pig/agent/extensions`, settings-declared
extension paths, packages) can load the **Go pig-bg-tasks extension**, and
both extensions register the identical tool names (`bash`, `bg_list`,
`bg_output`, `bg_stop`, `bg_debug`) — same-name registration means whichever
loads wins, and a mixed session silently tests the wrong one.

## 3. Validate: build + registration, no session

```bash
PIG_HOME="$PIG_HOME" pig install . --validate-only --json
```

Resolution "builds or launches it, accepts runtime registration, verifies
identity" (`extensions.md`) — the cheapest full build check. Expect:

```json
{ "valid": true, "commands": [ ... bg, bg-tasks, sandbox ... ], ... }
```

The **first run builds the runtime cell** (cargo compiles the whole workspace
plus `mxc-sdk` and the staged `pig-sdk` — minutes; `PIG_CELL_BUILD_TIMEOUT`
raises the build cap, `environment-variables.md`). The value is a **Go
duration** (`40m`, `1200s`) — a bare number fails `time.ParseDuration` and
silently falls back to the 10-minute default (observed 2026-11-20: a cold
cell build died at "12m3s" = 10 min + the 2 min validation-load bound,
`valid: false`, empty cargo output). Later runs hit the
content-addressed cache and are fast. `pig reload` drops cells an older SDK
produced.

## 4. End-to-end: piped prompts in print mode

```bash
PIG_HOME="$PIG_HOME" pig -ne -e "$(pwd)/extensions/pig-bg-tasks" -p \
  > pig-tmp/smoke-rs-harness.log 2>&1
```

Caution (§7): the isolated `PIG_HOME` from §1 lives *inside* the repository,
so its cell build picks up the repo `.cargo/config.toml` patch and collides
with pig's `PIG_HOME`-staged SDK. Since 2026-11-20 the piped run below is
executed **without** `PIG_HOME` (real home, README acceptance pattern) — the
cell is the one `--validate-only` just warmed.

Print-mode facts (`cli-integration.md`):

- `-p` / `--print` takes **no value**; the prompt comes from piped stdin
  (the pipe must reach EOF, else startup waits — `--no-stdin` skips the
  read), then `@file` arguments, then the first message argument. Further
  message arguments run as extra prompts after the first finishes.
- stdout carries **only the final assistant answer**; everything tools or
  the extension write goes to **stderr** — extension failures appear there
  as `Extension error (<path>): <message>`. Redirect both to the log (as
  above) to capture the tool traffic.
- Exit codes: `0` answer completed; `1` no model / start failure / error
  stop reason; `128+signal` interrupted.
- PiG auto-selects print mode when stdin/stdout is not a terminal, so a pipe
  alone is enough.

This is the README's acceptance pattern (`pig -ne -e ./extensions/pig-bg-tasks -p`, 30 s caps,
logs `pig-tmp/smoke-*.log`): confined `echo`, workspace write+read, outside
write denied + denial marker + escalation hint, headless escalation refusal,
read-only denies workspace, `bg_list`/`bg_output`/`bg_stop`, `<task-notification>`
exactly-once, `danger-full-access` bare, `/sandbox` via its route.

Wrap runs in a cap: `timeout 90 …` (or the harness's own 30 s cap) — a
hung tool must not hang the agent. **But size the cap for the cell build:**
on _changed sources_ the session first rebuilds the packed Rust cell —
observed ~9 min cold (vs ~60 s warm) — and during it the log shows nothing
beyond the package lines until it finishes; a 240 s cap killed a healthy run
with `EXIT=124` and a 132-byte log. Recipe: warm the cell first with
`pig install … --validate-only` (set `PIG_CELL_BUILD_TIMEOUT=40m` for the
cold build — a Go duration; a bare `1200` is ignored, see §3), then run the piped prompts with modest caps — they reuse the
cached cell. Re-warm after ANY source edit.

### Observed (2026-10-25, this machine)

- `pig install . --validate-only --json` →
  `"valid": true, "registered": true`, definition
  `{form: factory, language: rust, package: pig-bg-tasks, factory:
new_extension, packable: true, runtime: subprocess, sdk: pig-sdk-rs}` —
  all 5 tools and 3 commands registered.
- One piped prompt (bash `echo HARNESS_OK` + `bg_debug`) → answer contained
  `HARNESS_OK` and the verbatim debug block: `mode: workspace-write (config
default) confined: true`, `runner: windows-acl (partial enforcement)`,
  `convergence: epoch 1 — converged: workspace-write [workspace ; temp]`,
  `shell: …\.cargo\bin\brush.exe (configured shellPath override: …)`,
  `config file: …pig-home-test\agent\sandbox.json (absent — defaults in use)`,
  `noninteractive=true` (print mode). The traced spawn shows
  `"mode":"workspace-write","confined":true,"shell":"…brush.exe"` with
  `age_ms:100`.

Two traps observed in that run's log — assert accordingly:

- **The trace file is machine-wide** (`%TEMP%\pi-bg-tasks\bash-calls.jsonl`):
  every pig session and every extension appends to it (pre-existing Go
  design). `bg_debug`'s `trace:` section therefore shows _other sessions'_
  records — here: the harness session's own `danger-full-access` + Git-Bash
  records. Match records by `id`/`ts` (the session's job ids are in its task
  logs), not by expecting only this session's lines.
- **The model may run `bash` and `bg_debug` in parallel** — the debug tail
  then snapshots a few milliseconds _before_ the bash records flush and omits
  them (observed: same-second timestamps, freshest records missing). For a
  deterministic trace assertion, make the prompt explicitly sequential ("first
  … then … after it finished") or re-read the JSONL afterwards.
- **Quote Windows paths in test commands.** Unquoted backslashes are eaten by
  bash word processing (`echo x > C:\Windows\Temp\f.txt` → target
  `C:WindowsTemppig-f.txt`, a drive-relative name that resolves _inside the
  workspace_): the write succeeds, exit 0, no output — and the run looks like
  "the denial never happened" when the protected path was simply never
  targeted. Observed 2026-10-25 (stray `WindowsTemppig-*.txt` litter in the
  repo root, cleaned). Use `> "C:\Windows\Temp\f.txt"` — backslashes are
  literal inside double quotes — and assert on the _quoted_ form in prompts.

### Acceptance matrix through pig (§6) — observed 2026-10-25, all green

| Run                 | Log                                       | Result                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                 |
| ------------------- | ----------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| tools/sed           | `pig-tmp/smoke-rs-tools.log`              | `command -v sed` → `…\shell-candidates\ubin\sed`; sed/wc/grep/awk pipeline + marker; `bg_debug` shows `userland: …\ubin` and the _fresh_ sequential trace (`bash-6kz0reqv` confined/brush/epoch 1, 453 ms)                                                                                                                                                                                                                                                                                                                                                                                                                                                             |
| denial              | `smoke-rs-deny2.log`                      | quoted write to `C:\Windows\Temp` → brush `…Access is denied. (os error 5)` + `[sandbox: file access denied under workspace-write mode]` + escalation hint (writable roots, retry shape, approval note); file created nowhere                                                                                                                                                                                                                                                                                                                                                                                                                                          |
| headless escalation | `smoke-rs-deny2.log`                      | retry with `danger-full-access` after a recorded denial → `requires approval, but no approval channel is available — nothing was executed` (fail-closed). The _ignore-note_ branch is in `smoke-rs-deny.log` (B1): escalation with no denial on record → fields dropped, ran workspace-write with `[sandbox: escalation fields were ignored …]`                                                                                                                                                                                                                                                                                                                        |
| bg lifecycle        | `smoke-rs-bg3.log` (+ `bg`, `bg2`)        | `run_in_background` → `Command running in background with ID: bash-113kgfil …`; `bg_list` `Running (1) ▶ bg (1s)` with live tail; `bg_output` `Status: running`; `bg_stop` → `Status: killed` + `Task … stopped (Job-object terminate — whole tree)`. fg calls also register (`smoke-rs-bg.log`/`bg2`): `Recent: … ✓ completed exit=0`, `bg_output` 32 KiB tail, `bg_stop` no-op (`already completed/failed`). **No `<task-notification>` on user-stop is CORRECT** — Go `TerminateJobSilently` latches `Notified` before the kill (verified `lifecycle.go:138`, ported 1:1): silent kills emit zero notifications; watcher-path completions/failures emit exactly one |
| git clone           | `smoke-rs-gitclone.log`                   | `git clone --depth 1 https://github.com/octocat/Hello-World.git` → `README` + commit `7fd1a60` + marker (native `git.exe` survives MXC; tree re-verified out-of-band, then removed)                                                                                                                                                                                                                                                                                                                                                                                                                                                                                    |
| danger bare         | `smoke-rs-bare.log`, `smoke-rs-bare2.log` | fixture `agent/sandbox.json` = `{"mode":"danger-full-access"}` → `mode: danger-full-access (config default)  confined: false`, `runner: bypassed (danger-full-access)`, trace `confined:false`; `ping` 2/2 + `BARE_OK`. Restore = delete the fixture (`config file: … (absent — defaults in use)`)                                                                                                                                                                                                                                                                                                                                                                     |

### Parent link through pig — observed 2026-11-20, green

| Check | Where | Result |
|---|---|---|
| registration | `pig install . --validate-only --json` (real home, `PIG_CELL_BUILD_TIMEOUT=40m`) | `"valid": true, "registered": true`; **4 tools** (`bash`, `bg_list`, `bg_output`, `bg_stop` — deliberately no approval tools) + 3 commands |
| piped session | `pig-tmp/smoke-rs-harness.log` (real home — see §7's PIG_HOME collision) | `echo HARNESS_OK` → `HARNESS_OK`; `bg_list` → `No background jobs`; no `Extension error` |
| link lifecycle | `%TEMP%\pi-bg-tasks\bash-calls.jsonl` | expect `link_started {"session":"01a1fc61-…","endpoints":1,"endpoint":"…pig-sandbox-<id>.sock","pid":N}` + `link_accept_thread_started` at session start, `link_served {"op":…}` per answered request, and `link_stopped {"session":…,"reason":"session_shutdown","thread_exited":true}` at shutdown (7 s session) — one socket per session now, in the OS temp dir — with `%TEMP%\pig-sandbox-<sessionId>.sock` removed on exit; `link_stop_timeout`/`link_accept_thread_exited {"why":"panicked"}`/`link_socket_remove_failed` mark the states where a socket file can outlive its listener (0.3.2) |
| cross-platform | `cargo check --target x86_64-unknown-linux-gnu --all-targets` | clean (the `cfg(unix)` transport compiles) |

Environment facts for future prompts:

- **ICMP is blocked inside the container**: `ping` → `Unable to contact IP
driver. General failure.` exit 1 (native tool runs; the driver refuses).
  Use `powershell -NoProfile -Command "Start-Sleep N"` for long tasks
  confined (works; one harmless `InitializeDefaultDrives` stderr line).
  `ping` works in bare mode — that contrast is the confinement delta.
- A trailing ` .` (sentence punctuation) becomes part of the command —
  `ping … .` → `Bad parameter .`. End prompts with a separator word, not a
  period directly after the command.

## 5. `session_start` without a model session

```bash
PIG_HOME="$PIG_HOME" pig extension preview-login "$(pwd)/extensions/pig-bg-tasks"
```

"Start exactly one extension and render the login set during `session_start`;
no model session starts" (`commands.md`) — exercises the `session_start`
handler (config home pin, `shellPath` read, epoch start, status pill) in
isolation.

## 6. Unit + smoke tests (cargo)

```bash
cargo test                                 # extension crate: unit tests + 14 smoke tests + 1 Go-client test
(cd core && cargo test)                    # pig-bg-tasks-core: the engine's unit tests (its own workspace)
# both suites: 22 extension tests (7 unit + 14 smoke + 1 Go-client) and
# 158+1 core tests as of 0.3.10
cargo clippy --all-targets -- -D warnings               # extension crate: clippy gate (warnings are errors)
(cd core && cargo clippy --all-targets -- -D warnings)  # pig-bg-tasks-core: clippy gate
# Linux is proven NATIVELY, not by cross-checking from Windows: the `wsl`
# jobs build the engine inside a real distro (tests/wsl_job.rs), and both
# crates check clean when cargo itself runs inside WSL:
wsl -d <distro> -- bash -lc 'cd <repo>/extensions/pig-bg-tasks && cargo check --all-targets'
wsl -d <distro> -- bash -lc 'cd <repo>/extensions/pig-bg-tasks/core && cargo check --all-targets'
# The Windows→Linux cross check (rustup target add x86_64-unknown-linux-gnu
# + cargo check --target x86_64-unknown-linux-gnu --all-targets) used to be
# this gate; it now dies in openssl-sys, because cross-compiling mxc's
# native-tls needs a target-matching OpenSSL that no Windows host has. It is
# no longer a meaningful gate — the native WSL build is strictly stronger.
```

Since the extraction of `pig-bg-tasks-core` (the engine — policy, runner,
bg, link, escalate, classify, wsl — deliberately pig-sdk-free) there are
two workspaces and both have to be green: `cargo test` in the extension
directory builds the engine as a path dependency but does NOT run its unit
tests, and `core/` has its own lock file (the extension's `pig-sdk` is
unresolvable outside pig's cell build, so the two graphs must stay apart).

The parent-link suite (`link::*`, 17 tests, plus 4 `policy::inherit`
tests) is part of the unit run: AF_UNIX framing + the single tmp-dir
endpoint derivation (`<osTempDir>/pig-sandbox-<id>.sock`, plus the salted
hash fallback for ids too long for `sun_path`), `policy` over
the socket, ask → the parent's dialog verdict (allow / deny-with-reason /
cancel / headless-parent refusal), `escalate::approve` over the socket
(allow / deny / cancel / unreachable parent), the client's own deadline,
and policy **mirroring** (mode baseline + roots) — plus the propagation
pair: a permission-level change fanning out to a child's own socket
(narrow *and* widen, two listeners in one process) and
`inherit::apply_update` accepting only the mirroring session's frame.
On top of that, the **task busy-state watch** (0.3.5): the
`op:"watch-tasks"` ack snapshot + both flip directions on one open
connection, the quiet-not-dead gap (no flip ⇒ no frame), an unwatched
flip still told to a late subscriber, `stop_with` closing every
subscription, the registry's own start/exit hooks flipping a watcher's
state with no explicit broadcast, and the 32-subscription cap refusing
one too many. It binds real sockets under the OS temp dir — run it
unconfined like the rest of §6 (see §7's note). The `bg::dbg` trace test
tolerates the link tests' concurrent appends to the shared
`%TEMP%\pi-bg-tasks\bash-calls.jsonl`.

### Startup handshake + retry (`core/src/runner/proc.rs`, 0.3.10)

The MSYS `0xC0000142` startup retry (`docs/MSYS_DLL_INIT_RETRY.md`) is tested at two levels,
both inside `cargo test` in `core/`:

- **Deterministic attempt scripting.** A `#[cfg(test)]`-only spawn adapter
  (`runner::proc::testbench`) replaces `mxc_sdk::v1::spawn` for the duration of one test — there
  is deliberately no environment-variable fault switch in the production spawn path. It scripts
  the attempt sequence (exit code and delay, stderr bytes and their delay, an attempt that never
  exits, an attempt with no stderr pipe) and counts kills/spawns left over, which gives the
  invariants that need determinism: `-1073741502` is `0xC0000142`; the retry predicate rejects
  every other status, a kill, an `Err`, an exhausted budget and above all `ready=true`; exactly
  three attempts on a persistent pre-marker failure (then the original failure semantics);
  two-failures-then-success with the accepted log holding only its own output; **drain-before-
  classify** (exit first, marker bytes arriving 200 ms later ⇒ never retried); post-marker
  `0xC0000142` returned as-is; the 5 s startup timeout killing and reporting without retrying; a
  job with no observable stderr disarming the probe instead of waiting; an unprobed spec never
  waiting; and failed-attempt logs renamed to `<log>.startup-failure-<n>.log`. The marker parser
  itself is fed one byte at a time (every possible chunk boundary), with only the first marker
  removed and the bytes around it — and an unfinished marker at EOF — preserved.
- **Real confined Git Bash runs** (Windows, `#[cfg(windows)]`, `testbench::serialize()` so no
  script can be in flight): end-to-end echo asserting the real `printf` produces exactly our
  marker bytes, readiness is published, the marker never reaches the log and the job returns
  inside the budget; a nonzero (`exit 7`) status in **read-only and workspace-write** with the
  payload asserted to run exactly once and no `startup-failure-*` archive; and 256 KiB of
  immediate output on *each* stream with every byte accounted for (no pipe deadlock). Each test
  prints `SKIP: …` and passes when this machine has no Git Bash or no working mxc backend — the
  probe only exists for Windows Git Bash confined spawns, so a non-Windows host simply has
  nothing to run here.

### WSL end-to-end (`tests/wsl_job.rs`)

Three `#[ignore]`d tests drive the REAL `run_in_wsl=true` job — `wsl.exe` → the
generated bootstrap → `pig-wsl-runner` → mxc/Bubblewrap — and skip with a
notice when the host has no distro:

```bash
cargo test --test wsl_job -- --ignored --nocapture --test-threads=1
```

- `wsl_job_confines_the_command_inside_the_distro` — the write root accepts,
  `/etc` and everything outside the roots refuse (`Read-only file system`),
  the distro's own temp is writable, the output streams back through the job
  log, and the runner unlinks its payload; plus the guest contracts:
  `/dev/null` is writable (no `readonlyPaths: ["/"]` covering it —
  microsoft/mxc#2039), `HOME` is the distro's real home (not the working
  directory mxc's backend defaults to), `cargo` is on the job's PATH (the
  bootstrap's cache fast path used to skip the export) and `$HOME/.cargo` is
  a write root (`cargo install/check/build`);
- `aborting_a_wsl_job_kills_the_whole_tree` — `Handle::kill` (the Windows job
  object on `wsl.exe`) must leave nothing behind inside the distro: the
  marker shell and its distinctive `sleep` are both gone;
- `the_second_job_of_a_version_runs_the_cached_release_binary` — the setup
  cost is paid once per extension version: whichever job runs first may build
  (and publishes into `<configRoot>/cache/pig-bg-tasks/wsl-runner/<distro>/
  <key>/`), the next one must report `using the cached release runner` and
  must NOT touch cargo, apt or rustup.

The first run compiles the **release** runner inside the distro (≈2 min on
the reference machine; apt/rustup run only when the distro is bare, and the
nested `wsl.exe -u root` package install needs no password). All three tests
share one mutex, so `--test-threads=1` only keeps the log readable.

### Go client verification (`tests/go_watch.rs`)

One integration test proves the notifications cross the wire to a
**non-Rust** consumer: it writes the Go source (carried in the test —
no `.go` file is committed) to the gitignored `pig-tmp/linkwatch/`,
starts the link with the production `tasks_busy` wiring, runs `go run .`
against it, then has the registry start a task and stop it. Expected
stdout, in order: `SUBSCRIBED busy=false` (the ack snapshot),
`EVENT busy=true`, `EVENT busy=false`, `EOF` (the link's shutdown closes
the subscription), then exit 0 — a `TIMEOUT`/`ERROR` line or a non-zero
exit fails it. Skips when `go` is not on `PATH`.

`pig-sdk` resolution for plain cargo comes from the repository root's
`.cargo/config.toml`, which carries a `[patch.crates-io]` to the staged SDK
(`../../.pig/state/pigsdk/sdk-rs-<hash>`, resolved against the `.cargo` config
root — the repository root — so the crate's home under `extensions/` does not
change it; a `~` form does not work, Cargo does not expand `~`).
It is deliberately a _config file_, not a `Cargo.toml` patch: pig copies
sources into its cell, where a relative manifest patch would resolve to the
wrong place (and pig resolves the dependency itself at build time anyway).

The smoke matrix (`tests/smoke.rs`, 14 sections) drives the runner
directly against real MXC containers and needs this machine's shell facts
(overridable by env):

- `PIG_TEST_SHELL` — the shell under test (default: `%USERPROFILE%\.cargo\bin\brush.exe`);
- `PIG_TEST_BUSYBOX` — busybox-w32 source for the `sleep.exe` fixture
  (default: `pig-tmp/shell-candidates/busybox64.exe`; applet userland from
  `pig-tmp/shell-candidates/ubin` is prepended to the in-container `PATH`).

Without a native shell the smoke sections skip with a notice instead of
failing (they assert machine-class claims, same as the Phase 0 gates).

## 7. Known gaps when testing (deferred work)

- **No userland provisioning yet (deferred 2026-10-24).** The extension does
  NOT put busybox applets on the child `PATH` — so under `shellPath=brush`,
  externals like **`sed` are unavailable inside confined spawns**. The smoke matrix works around it by prepending
  `pig-tmp/shell-candidates/ubin` in _its own_ spawn env; the extension
  proper does not. Keep harness prompts on brush builtins (`echo`, `test`,
  redirections), or treat missing-`sed` as this known gap — proper
  provisioning (ship applets + child-PATH wiring) is a **later session's
  task**.
- **Never edit the extension source during a pig build.** Pig content-hashes the
  extension source while building the cell; a mid-build edit fails with
  `the source of … pig-bg-tasks changed while it was being built, so nothing was
cached; start again to build the current source`. Freeze the tree, run,
  then edit (and rerun).
- The scratch settings copied from the real home may list `packages`
  (including the Go pig-bg-tasks package). `-ne` skips them — one more reason
  never to drop `-ne`.
- **`.cargo/config.toml`'s `pig-sdk` patch path must resolve from the
  repository root, and Cargo does not expand `~`.** If the file shows a
  `~/.pig/state/pigsdk/…` form (observed
  2026-10-25 rewritten mid-session, mtime traced to a pig run window — some
  staging step normalizes it), plain cargo fails with
  `failed to read <workspace>\pig-bg-tasks\~\.pig\… (os error 3)`. Restore
  `path = "../../.pig/state/pigsdk/sdk-rs-<hash>"` (relative to the
  repository root — the `.cargo` config root — or absolute; the dir must
  exist under `%USERPROFILE%\.pig\state\pigsdk\`). Pig's own cell builds are
  unaffected — they resolve the SDK themselves.
- **An isolated `PIG_HOME` *inside* the repository collides with the repo's
  `.cargo/config.toml` patch (observed 2026-11-20).** The cell build dir
  (`<PIG_HOME>/cache/cells/rust/.build-*`) is *below* the repository root, so
  cargo's upward config search finds the repo `.cargo/config.toml` and pins
  `pig-sdk` at the **global** staged path (`~/.pig/state/pigsdk/…`), while pig
  stages the SDK under the **active** `PIG_HOME` — two sources for
  `pig-sdk v0.1.0` → `error: package collision in the lockfile` and
  `valid: false`. Run the piped e2e against the real home (no `PIG_HOME` — the
  README acceptance pattern), or put `PIG_HOME` outside the repository.
- **Run `cargo test` outside a pig sandbox (observed 2026-10-29).** Under
  `workspace-write` confinement the process-enumeration tests fail spuriously:
  `kill_takes_whole_tree_while_a_waiter_blocks` panics with
  `grandchild ping never started` and an empty `tasklist` output — while Git
  Bash itself runs fine in the sandbox. Unconfined: 101/101 ✓.

## 8. Where things live

| Thing                        | Location                                                                                                 |
| ---------------------------- | -------------------------------------------------------------------------------------------------------- |
| Isolated config root         | `pig-tmp/pig-home-test/` (scratch, gitignored)                                                           |
| Staged SDKs (Go/Python/Rust) | `$PIG_HOME/state/pigsdk/sdk-*`                                                                           |
| Model config (copied)        | `$PIG_HOME/agent/{settings,auth,models,models-store}.*`                                                  |
| Print-mode run logs          | `pig-tmp/smoke-rs-*.log` (stderr half has tool traffic)                                                  |
| Task logs / trace            | `%TEMP%\pi-bg-tasks\*.log`, `%TEMP%\pi-bg-tasks\bash-calls.jsonl` (also surfaced by the `bg_debug` tool) |
| Unit/smoke test logs         | `extensions/pig-bg-tasks/target/…` via `cargo test`                                          |

Related: `RUST-PLAN.md` (phases, gates), `RUST-DECISION.md` (gate results,
E13 persistence drop), `README.md` (the Go extension's acceptance history —
the pattern above is ported from it).
