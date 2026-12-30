# Design overview

Module map, engineering rules, and repository layout, moved here from the README.

## Failure modes and the guard for each

Every module maps to a failure mode observed during real autonomous coding runs, recorded in [FAILURE_ATLAS.md](FAILURE_ATLAS.md).

| Real failure mode | Observed before | Deterministic guard | Eval result after |
| --- | --- | --- | --- |
| Advisory prompt / warn-only hooks ignored | 4.6% acceptance (followed 3 of 65 times) | Fail-closed `PolicyEngine` (`exit 2` hard block) | 100.00% compliance |
| Unbounded helper spawns & unreaped timeouts | 61 leaked processes (~9.5 GiB RAM) | RAM headroom admission + `kill()` & `wait()` reap | 0.00% timeout orphans |
| Name-filtered kill (`taskkill /IM`, `pkill -f`) | 5 unrelated sessions terminated | `(PID, started_at_ms, cmd_sha256)` verification | 0.00% PID-reuse false kills |
| Exit-0 completion claim on broken artifact | Unverified / truncated files shipped | 4-state `ArtifactOpenGate` (`Empty → Written → Opened → Verified`) | 100.00% unverified blocked |
| Single-provider credit / 429 exhaustion | Overnight run halted without trace | `FallbackRouter` circuit breaker + SHA-256 receipt | 100.00% auto-failover |

## Architecture

<p align="center">
  <img src="architecture.svg" alt="agent-harness-rs fail-closed runtime architecture" width="100%" />
</p>

Four modules share pure-Rust deterministic primitives (`Clock` trait, `ProcessProbe` trait, FIPS 180-4 SHA-256 with zero external crypto crates):

1. **`policy` (`src/policy/`)**: Claude Code / Codex hook JSON evaluator (`PreToolUse` / `PostToolUse`) with five fail-closed guardrails:
   - `secret_redaction`: linear-time, ReDoS-free redaction of provider API keys, Bearer tokens, PEM headers, credential assignments, and OS home-directory paths.
   - `shell_footgun`: blocks `rm -rf /`, `git reset --hard`, unleased force-push, `taskkill /IM`, `Stop-Process -Name`, `pkill -f`, `<<\EOF` heredoc portability traps, and unsupported effort flags.
   - `artifact_open_gate`: 4-state FSM requiring Write → Read-back → SHA-256 match before external dispatch; any rewrite invalidates verification.
   - `egress_budget`: per-task call count, payload byte, micro-dollar spend, and host allowlist caps.
   - `lang_policy`: hard-blocks undeclared reusable scripting files (>20 non-blank lines) lacking `# rust-exception: <user|existing|platform> <reason>`.
2. **`supervisor` (`src/supervisor/`)**: cross-platform process supervisor.
   - Pure RAM headroom admission (`free_mb >= request_mb + sum(unrealized_running_growth) + safety_floor_mb`).
   - Process identity verification (`pid + started_at_ms + command_fingerprint`) before signaling; reused PIDs transition safely to `StalePidReconciled` with zero signals sent.
   - Bounded wall-clock and idle-output timeout racing over `std::process::Command` with guaranteed `kill()` + `wait()` reaping and capped stdout/stderr buffers.
   - Atomic temp-file → `sync_all()` → `rename()` JSON state persistence with SHA-256 digest checks and idempotent cleanup (state is saved before side effects run).
3. **`router` (`src/router/`)**: multi-model fallback router across priority-ordered provider slots (`Claude` / `Codex` / `DeepSeek` / `Gemini` abstraction), `Closed → Open → HalfOpen` circuit breakers, automatic credit/quota failover, and canonical SHA-256 `RoutingReceipt` generation.
4. **`evals` (`src/evals/`)**: built-in reproducible evaluation and benchmark harness (`agent-harness eval`) computing the `pass@k` and `pass^k` metrics described in Anthropic's *Demystifying Evals*, across 26 deterministic and real-subprocess fault-injection scenarios plus 5 release microbenchmarks. Results: [benchmarks.md](benchmarks.md).

## Engineering guarantees

- `unsafe_code = "forbid"` enforced in `Cargo.toml`.
- `unwrap_used`, `expect_used`, `panic`, `todo`, `unimplemented` denied across library, binary, and all test targets.
- 11 locked dependency crates (`serde`, `serde_json`, and transitive proc-macro/formatting crates only; zero async runtime, zero OpenSSL, zero Win32 FFI).
- Full 7-column state machine audit in [STATE_MACHINE_AUDIT.md](STATE_MACHINE_AUDIT.md).
- Architecture Decision Records in [DECISIONS.md](../DECISIONS.md).
- Agent operating contract in [AGENTS.md](../AGENTS.md).

## Repository layout

```text
agent-harness-rs/
├── .github/workflows/ci.yml      # Ubuntu + Windows CI matrix (fmt, clippy, test, eval)
├── Cargo.toml                    # Rust 2021, unsafe_code=forbid, strict clippy denials
├── AGENTS.md                     # Repository invariants & verification commands
├── DECISIONS.md                  # 4 Architecture Decision Records
├── CONTRIBUTING.md               # Contribution & failure-first testing standards
├── docs/
│   ├── architecture.svg          # Vector system architecture diagram
│   ├── benchmarks.md             # Eval scorecard & microbenchmark tables
│   ├── cli.md                    # Every CLI subcommand with examples
│   ├── design.md                 # This file
│   ├── FAILURE_ATLAS.md          # Production incidents → deterministic guardrails
│   └── STATE_MACHINE_AUDIT.md    # 7-column lifecycle audit for all stateful flows
├── evals/
│   ├── BENCHMARK_REPORT.md       # Generated Markdown scorecard & benchmark tables
│   └── results.json              # Machine-readable eval & microbenchmark results
├── src/
│   ├── clock.rs                  # Clock trait, SystemClock, deterministic FakeClock
│   ├── error.rs                  # Structured HarnessError enum
│   ├── hash.rs                   # Pure-Rust FIPS 180-4 SHA-256
│   ├── policy/                   # 5 fail-closed PreToolUse/PostToolUse guardrails
│   ├── supervisor/               # Admission, PID identity, atomic state, timeout runner
│   ├── router/                   # Multi-model fallback router & circuit breaker
│   ├── evals/                    # pass@k, pass^k, 26 scenarios, 5 microbenchmarks
│   ├── lib.rs                    # Crate root & re-exports
│   └── main.rs                   # `agent-harness` CLI
└── tests/
    ├── integration_supervisor.rs # Real OS child processes, Unicode paths, concurrency
    └── integration_cli.rs        # End-to-end hook stdin/stdout & CLI verification
```
