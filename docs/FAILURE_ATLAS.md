# Failure Atlas — From Real Production Incidents to Deterministic Guardrails

Every rule and state machine in `agent-harness-rs` exists because a real autonomous coding session broke in production. No guardrail here is hypothetical; each entry records the failure mode, the empirical evidence that prompt-only instructions failed, the deterministic Rust enforcement added, and the post-fix recurrence rate.

All paths, identifiers, and telemetry below are anonymized.

---

## Incident 1 — Advisory Warnings Were Ignored 95.4% of the Time

- **Failure Mode**: Prompt guidelines and warn-only hooks asked agents to write reusable tooling in Rust and reserve scripting languages for declared exceptions or <=20-line one-offs. Across 65 observed tool calls triggering the warning, agents acknowledged the warning and bypassed it **62 times** (**4.6% acceptance rate**, 3/65).
- **Root Cause**: Under long context pressure, advisory warnings compete with task completion bias; models treat exit-0 warnings as noise.
- **Deterministic Guardrail**: [`src/policy/lang.rs`](../src/policy/lang.rs) + [`PolicyEngine`](../src/policy/mod.rs) returns `Decision::Block` (CLI exit code `2`) whenever a reusable `.py`/`.sh`/`.ps1` file exceeds 20 non-blank lines without `# rust-exception: <user|existing|platform> <reason>` in the first 10 lines.
- **Post-Fix Measurement**: `100%` compliance across deterministic evals (`lang_01_undeclared_python_hard_block`, `lang_02_declared_exception_allow`), `0%` silent bypass.

---

## Incident 2 — 61 Leaked Helper Processes Consuming ~9.5 GiB RAM

- **Failure Mode**: Unbounded worker retries and un-reaped helper brokers leaked **61 background processes** consuming **~9.5 GiB RAM** on a 32 GiB workstation, wedging subsequent jobs into frozen state records.
- **Root Cause**:
  1. New workers spawned whenever free RAM looked non-zero, ignoring unrealized memory growth of already running workers.
  2. Timeouts returned errors without calling `kill()` + `wait()` on the child handle.
  3. State files were overwritten in place, leaving partial JSON after abrupt termination.
- **Deterministic Guardrail**:
  - [`src/supervisor/admission.rs`](../src/supervisor/admission.rs): Pure headroom admission check requiring `free_mb >= request_mb + sum(max(0, reserved - rss)) + safety_floor_mb`.
  - [`src/supervisor/runner.rs`](../src/supervisor/runner.rs): Bounded wall-clock + idle-output timeout racing with guaranteed `child.kill()` + `child.wait()` reaping and capped pipe buffers.
  - [`src/supervisor/state.rs`](../src/supervisor/state.rs): Temp-file + `sync_all()` + atomic rename persistence with SHA-256 record integrity verification and idempotent cleanup.
- **Post-Fix Measurement**: `0.00%` timeout orphan rate across real OS subprocess integration tests and evals (`supervisor_01`..`supervisor_05`).

---

## Incident 3 — Pattern-Based Kill Terminated Five Unrelated Agent Sessions

- **Failure Mode**: A cleanup script attempted to stop a wedged worker by matching executable name / path substring (`taskkill /IM` / `Stop-Process -Name` style). It killed **5 healthy sibling sessions** running concurrently.
- **Root Cause**: Treating a bare executable name—or even a bare numeric PID—as process identity ignores OS PID recycling and shared runtime executables.
- **Deterministic Guardrail**:
  - [`src/policy/shell.rs`](../src/policy/shell.rs): Hard-blocks `taskkill /IM`, `Stop-Process -Name`, `pkill -f`, and `killall`.
  - [`src/supervisor/identity.rs`](../src/supervisor/identity.rs): Captures `(pid, started_at_ms, command_fingerprint)` at spawn time and verifies all three via `ProcessProbe` before signaling. On mismatch, refuses to signal and atomically reconciles state to `JobState::StalePidReconciled`.
- **Post-Fix Measurement**: `0.00%` false-kill rate under PID-reuse fault injection (`supervisor_02_pid_reuse_zero_false_kill`).

---

## Incident 4 — Unverified Artifacts Shipped with Formatting / Truncation Defects

- **Failure Mode**: Agents wrote binary/rendered deliverables, saw `exit 0` from the generator script, and immediately dispatched or reported completion—shipping truncated outputs that were never re-opened.
- **Root Cause**: Treating "file exists + exit 0" as completion without verifying the actual artifact bytes or rendered output.
- **Deterministic Guardrail**: [`src/policy/artifact.rs`](../src/policy/artifact.rs) enforces a 4-state FSM (`Empty -> Written -> Opened -> Verified`) keyed by normalized path and SHA-256 digest. Any subsequent write immediately invalidates `Verified` back to `Written`. External dispatch tools (`send_email`, `upload`, `publish`, `claim_complete`) fail closed unless every target artifact is `Verified`.
- **Post-Fix Measurement**: `100%` block rate on un-opened, mismatched, or post-verification-edited artifacts (`artifact_01`..`artifact_04`).

---

## Incident 5 — Single-Provider Credit / Rate-Limit Exhaustion Halted Overnight Runs

- **Failure Mode**: Multi-hour autonomous workflows stalled completely when the primary model provider hit HTTP 429 or ran out of credit balance, leaving no audit record of why execution stopped or which fallback slot should take over.
- **Root Cause**: Hardcoded single-provider dispatch with no circuit breaker, no automatic failover policy, and no deterministic decision receipt.
- **Deterministic Guardrail**: [`src/router/mod.rs`](../src/router/mod.rs) implements priority-ordered multi-model slots with a `Closed -> Open -> HalfOpen` circuit breaker, instant failover on `CreditDepleted` / `RateLimited`, fail-closed `None` when all slots are exhausted, and a tamper-evident SHA-256 `RoutingReceipt`.
- **Post-Fix Measurement**: `100.00%` automatic failover accuracy and `100%` receipt integrity verification (`router_01`..`router_03`).

---

## Summary Matrix

| Incident | Before Harness | Guardrail Module | Eval Verification |
| --- | --- | --- | --- |
| Advisory warning bypass | 4.6% acceptance (3/65) | `policy::lang` + `PolicyEngine` | `lang_01`, `lang_02` |
| Leaked worker processes | 61 processes / ~9.5 GiB | `supervisor::{admission,runner,state}` | `supervisor_01`, `03`, `04`, `05` |
| Mass-kill / PID reuse | 5 unrelated sessions killed | `policy::shell` + `supervisor::identity` | `shell_03`, `supervisor_02` |
| Unverified deliverable send | Exit-0 false completion | `policy::artifact` (4-state FSM) | `artifact_01`..`04` |
| Single-provider quota stall | Unattended run halted | `router::FallbackRouter` | `router_01`..`03` |
