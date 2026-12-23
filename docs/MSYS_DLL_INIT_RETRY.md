# Fix proposal: retry pre-start MSYS `0xC0000142` failures safely

> **Status: implemented in 0.3.10.** The retry lives in
> `core/src/runner/proc.rs` (`Handle::start_confined` + the marker-aware
> stderr pump), the handshake instrumentation and its narrow eligibility
> (Windows host, confined, Git for Windows' `bash.exe`) in
> `src/ext/bash.rs::build_spec`, and the tests live in `core/src/runner/proc.rs`
> (`git_bash_handshake_*`) and `src/ext/bash.rs`
> (`confined_git_bash_job_gets_the_probe_and_the_instrumented_request`). Two deviations from the text below,
> both conservative: the drain before classification is BOUNDED (2 s) and an
> attempt whose pipes are still open at that point is treated as *readiness
> unknown* and returned without a retry — unknown readiness is never retried
> — and the attempt that finds no observable stderr disarms the probe rather
> than waiting for a marker that cannot arrive. The `BASH_ENV`/`ENV` hook
> question is resolved by suppression (empty values) for probed jobs.

## Summary

Add a bounded startup retry to the confined Windows spawn path in
`extensions/pig-bg-tasks/core/src/runner/proc.rs`. Gate the retry on a
per-job bash startup handshake. Never retry merely because a process exits
quickly, produces no output, or returns `0xC0000142`.

The handshake is what makes the retry safe: before the marker is observed,
the user payload has not run; after it is observed, the command must never
be run again automatically.

## Evidence

The failure was reproduced with the exact prerelease Git/MSYS runtime:

- Git for Windows `2.98.0.rc0.windows.1`, Git commit
  `4f7f9950d5686de068a2e5a2b0b8a40e88b2fc91`.
- MSYS runtime `3.6.12-2fa60dfe`, commit
  `2fa60dfed72f45387dbc5be45752a4a6f80642d1`.

Two independent fresh-container soaks failed with
`STATUS_DLL_INIT_FAILED (0xC0000142)`, at iterations 26 and 117. ETW showed
that the first failure was a direct `wxc-exec.exe` child,
`C:\Program Files\Git\usr\bin\bash.exe`, exiting about 223 ms after process
creation. The second trace showed `msys-2.0.dll` loading, followed by process
exit before bash's remaining MSYS dependencies loaded.

This is initial MSYS startup, not a later fork/spawn or user-command exit.
The executable already lacks `HIGH_ENTROPY_VA`, and the policy already has
`ui.disable: false`; neither standard suggestion is sufficient here.

The precise internal cause is not yet proven. An early ASLR/cygheap collision
is plausible, and the runtime's root `cygheap_init()` currently does not check
its `VirtualAlloc` results. The extension fix below does not depend on that
hypothesis and is useful while runtime diagnosis continues.

## Scope

Apply only when all of these are true:

- the host is Windows;
- the spawn is confined through `mxc_sdk::v1::spawn`;
- this is an ordinary host bash job, not `run_in_wsl=true`;
- the command has the existing `[shell, "-c", payload]` shape.

Do not add the handshake or retry to:

- `danger-full-access` / bare spawns;
- WSL or other Unix spawns;
- arbitrary native commands;
- an already-running or already-handshaken process.

Use three total attempts (the initial attempt plus at most two retries).
Every attempt must be a fresh `ContainerRequest` spawn and therefore a fresh
process/container layout.

## 1. Add startup metadata to `proc::Spec`

Add an optional startup probe, defaulting to `None` for all existing callers:

```rust
pub struct StartupProbe {
    /// Unique, complete byte sequence emitted by bash before the payload.
    pub marker: Vec<u8>,
    /// Set only by the marker-aware stderr pump.
    pub ready: Arc<AtomicBool>,
    /// Total attempts, including the first. Production value: 3.
    pub max_attempts: u32,
}

pub struct Spec {
    // Existing fields ...
    pub startup: Option<StartupProbe>,
}
```

A `StartupProbe` must be unique per job, not per machine or per extension
process. Derive its token from the job ID, preferably with an additional
random component. The marker is a correctness token, not a security secret.

Update test/spec constructors to use `startup: None`. Keep the production
policy confined to `src/ext/bash.rs::build_spec`, which already distinguishes
host bash jobs from WSL jobs.

## 2. Emit and scrub a stderr handshake

In `build_spec`, before calling `request::build_request`, prepend a builtin
only prefix to the payload for eligible Windows confined bash jobs:

```bash
printf '\036PIG_BASH_READY:<unique-job-token>\036\n' >&2 || exit 96; <original payload>
```

Important properties:

- `printf` and the redirection are bash builtins; no external MSYS process is
  needed.
- The marker goes to stderr, not into a file, so read-only mode needs no new
  writable path or policy exception.
- `|| exit 96` prevents the payload from running without a handshake if the
  marker cannot be emitted.
- Keep the prefix on the same logical line to avoid changing payload line
  numbers.
- Build the `ContainerRequest` only after modifying `spec.argv`; otherwise
  `request.command` will still contain the uninstrumented payload.

Make the stderr pump recognize the marker even when it is split across read
chunks. Remove only the first exact marker. Before readiness, preserve any
other bytes and retain only the suffix that can be a partial marker prefix.
After readiness, pass all bytes through unchanged, including any later text
that happens to resemble the marker.

Do not use line-buffered reads: partial stderr lines must continue to stream
as they do today.

### Shell startup hooks

For a strict at-most-once guarantee, inherited `BASH_ENV`/`ENV` hooks must not
execute before the marker. Either suppress them for this noninteractive
automation shell, or replay/source the original hook after the marker and
before the payload. Do not enable blind pre-marker retries while arbitrary
startup hooks can run first.

## 3. Put the retry state machine in `start_confined`

Implement the loop in `proc::Handle::start_confined`, below both foreground
and background callers. Retrying in `run_foreground` alone would leave
background jobs broken; retrying in `bash_execute` would duplicate policy and
output handling.

Each attempt should:

1. Clear `ready`.
2. Spawn `request.clone()` and create the normal PID/killed/exit state.
3. Take stdout/stderr immediately and start the pumps. The stderr pump gets
   the startup probe; stdout remains unchanged.
4. Wait for readiness, terminal exit, or a bounded startup timeout (suggested
   initial value: five seconds).
5. Return the normal `Handle` when ready, when the exit is not retryable, or
   when the attempt budget is exhausted.

Retry only when every predicate holds:

```text
!ready
&& exit.err.is_none()
&& !exit.killed
&& exit.code == -1073741502       // 0xC0000142 as a signed i32
&& attempts_used < max_attempts
```

Do not retry `Err` results, explicit kills, startup timeouts, or any other
exit status. If the startup timeout expires, kill the process, drain its
pipes, and return a startup error rather than leaking an unregistered job.

### Required terminal-exit ordering

This ordering is essential to correctness:

- If the process is still running, return as soon as the marker is observed.
- If the process has exited, **join/drain both output pumps first and only
  then read `ready`**.

Otherwise a fast command can write the marker and execute the payload, but
the exit watcher can win the race before the stderr pump publishes readiness.
A naive implementation would then execute that command a second time.

The same drain-before-classify rule applies when the attempt budget is
exhausted and when startup times out.

## 4. Keep failed-attempt output out of successful results

The mxc launcher emits a useful `STATUS_DLL_INIT_FAILED` diagnostic on failed
attempts. It should not contaminate the output of a later successful attempt.

Use the existing final log path for one attempt at a time:

1. Create/truncate it at the start of the attempt.
2. On a retryable terminal failure, join the pumps and rename the closed log
   to `<job-log>.startup-failure-<attempt>.log`.
3. Start the next attempt with a fresh final log.
4. Leave the accepted/final attempt at the normal path unchanged.

This preserves failed-attempt evidence for diagnostics while keeping all
existing foreground tailing, background streaming, notification, and denial
classification behavior scoped to the accepted attempt.

Emit a structured debug event for each retry with job/log ID, attempt, PID,
and signed/hex status. Do not include the payload or environment. A concise
retry counter in debug telemetry will make the remaining failure rate
visible without alarming users on successful retries.

## 5. Leave result classification unchanged

No `finish_foreground` change is required. After the final attempt, return
its normal `Handle` and let existing exit/output processing run.

In particular, do not add a classifier rule claiming that every no-output
`0xC0000142` means “command NOT executed.” Without the handshake, that claim
is not sound. The startup probe supplies the missing fact at the correct
layer.

## Tests

### Unit tests

- Signed status conversion: `-1073741502` is `0xC0000142`.
- Retry predicate rejects every non-matching status, kills, errors, exhausted
  budgets, and especially `ready=true`.
- Marker parser passes a split-at-every-byte test.
- Bytes before/after the marker survive unchanged; only the first marker is
  removed.
- A partial marker at a chunk boundary does not truncate unrelated stderr.
- Terminal exit with marker bytes still queued in the pipe drains first and
  is **not** retried.
- Pre-marker `0xC0000142` retries exactly the configured number of times.
- Post-marker `0xC0000142` is returned and never retried.
- Failed-attempt logs are archived; the successful log contains only the
  accepted attempt and no handshake marker.

Use a test-only spawn/backend adapter for deterministic attempts. Do not use
an environment-variable fault switch in production spawning.

### Integration tests

Cover both foreground and background jobs, in read-only and workspace-write
modes:

1. Immediate `echo` with exact output and status zero.
2. Output and a nonzero status after the handshake; no retry.
3. A deterministic two-pre-start-failure sequence followed by success.
4. Persistent pre-start failure; exactly three attempts, then the original
   failure semantics.
5. Startup timeout and explicit kill; no retry and no orphan process.
6. A large immediate stdout/stderr payload; no pipe deadlock or lost bytes.

Finally run a fresh-container soak of at least 1,000 real Git Bash jobs with
retries enabled. Record the number of recovered pre-start failures. The two
unmodified baseline runs failed at iterations 26 and 117, so a clean 1,000-run
soak with one or more recorded recoveries is strong evidence that the fix is
effective.

## Runtime follow-up, separate from this fix

The MSYS runtime should check both `VirtualAlloc` calls in root
`cygheap_init()` and log the failing range plus the first occupied region on
failure. The existing child-focused patch on another branch is not sufficient
for the direct initial process reproduced here.

A root MSYS process cannot reliably repair an already occupied address space
from inside its own DLL initialization. A complete runtime-level prevention
would need a native pre-launcher that creates the MSYS process suspended and
reserves/protects the required range before the Windows loader runs, or an
mxc equivalent. The extension handshake retry is substantially smaller and
addresses the observed transient failure without requiring that new loader
architecture.
