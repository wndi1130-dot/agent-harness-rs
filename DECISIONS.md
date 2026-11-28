# Architecture Decision Records (`DECISIONS.md`)

Four foundational engineering decisions define `agent-harness-rs`. Each decision is backed by production evidence and encoded directly in crate lints or architecture.

---

## ADR-001: Fail-Closed Hard Blocks Over Advisory Warnings

- **Context**: Autonomous coding agents frequently receive soft prompt rules or exit-0 hook warnings ("prefer Rust", "verify before sending", "avoid destructive git"). In production measurement, advisory warnings achieved only **4.6% acceptance (3/65)**.
- **Decision**: All policy gates in `src/policy/` default to **fail-closed hard blocks** (`Decision::Block`, CLI exit code `2`). Malformed hook JSON, empty tool names, missing shell commands, unverified deliverables, and budget overflows all block rather than degrade to `Allow`.
- **Consequences**:
  - Guarantees deterministic enforcement independent of model compliance drift or context compression.
  - Requires narrow, explicit escape hatches (e.g., `# rust-exception: <user|existing|platform> <reason>` or `ArtifactOpenGate::record_open`) so legitimate workflows stay ergonomic without weakening the default posture.

---

## ADR-002: Pure `std` Rust + `serde` Without a Heavy Async Runtime

- **Context**: Agent hook binaries execute on the critical path of every tool call (hundreds of invocations per session) and must compile and run identically on Windows, Linux, and macOS developer workstations.
- **Decision**: Depend strictly on `serde` and `serde_json` (11 total crates in `Cargo.lock`), implement FIPS 180-4 SHA-256 directly in zero-unsafe Rust (`src/hash.rs`), and run subprocess supervision on `std::process::Command` + two bounded `std::thread` pipe readers + `std::sync::mpsc::channel` rather than pulling in Tokio, OpenSSL, or Win32 FFI crates.
- **Consequences**:
  - Clean cold builds in seconds, minimal binary size, and `[lints.rust] unsafe_code = "forbid"` enforced across the entire workspace.
  - Sub-10 µs policy evaluation latency and deterministic cross-platform CI parity across Ubuntu and Windows with zero `#[cfg(windows)]` FFI divergence.
  - Trade-off: If a host needs OS-level descendant process-tree termination (e.g. Windows Job Objects `KILL_ON_JOB_CLOSE` or Linux cgroups v2), it should be layered as an optional platform adapter implementing `ProcessProbe` rather than polluting the zero-unsafe core crate.

---

## ADR-003: Never Terminate by Bare PID or Process Name

- **Context**: Pattern-based kills (`taskkill /IM`, `Stop-Process -Name`, `pkill -f`) terminated five unrelated active agent sessions in production, and bare numeric PIDs are recycled by the OS kernel after process exit.
- **Decision**:
  1. Static shell policy blocks mass-kill-by-name commands outright.
  2. Supervisor termination requires a verified triple `(pid, started_at_ms, command_fingerprint)` checked through an injectable `ProcessProbe`. When the observed process does not match, the supervisor refuses to signal and atomically reconciles disk state to `JobState::StalePidReconciled`.
- **Consequences**:
  - Achieves **0.00% false-kill rate** under PID-reuse fault injection.
  - Forces every detached worker record to persist its spawn timestamp and command SHA-256 atomically at launch.

---

## ADR-004: Deterministic Fault-Injection Evals (`pass@k` & `pass^k`) Before LLM Judges

- **Context**: Evaluating runtime safety guardrails with LLM-as-a-judge is slow, non-deterministic, and can agree with subtle failure modes (e.g., accepting an un-reaped orphan or a leaked token).
- **Decision**: Embed a first-class, zero-network evaluation and microbenchmark runner (`agent-harness eval`) implementing Anthropic's *Demystifying Evals* metrics (`pass@k` capability and `pass^k` production consistency) across 26 deterministic and real-subprocess fault-injection scenarios plus 5 release microbenchmarks.
- **Consequences**:
  - Every pull request on Ubuntu and Windows CI mathematically verifies `pass^5 = 100.00%`, `0%` secret leakage, `0%` PID false kills, `0%` timeout orphans, and real latency percentiles (`p50`/`p95`/`p99` µs).
  - LLM-based qualitative grading can still sit *above* this harness for open-ended prose tasks, while safety invariants remain strictly deterministic.
