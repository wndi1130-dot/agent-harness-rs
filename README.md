<div align="center">

# `agent-harness-rs`

**Fail-closed policy guard, cross-platform AI worker supervisor, multi-model fallback router, and reproducible `pass^k` eval harness in zero-unsafe Rust.**

[![CI](https://github.com/wndi1130-dot/agent-harness-rs/actions/workflows/ci.yml/badge.svg)](https://github.com/wndi1130-dot/agent-harness-rs/actions/workflows/ci.yml)
[![Rust 2021](https://img.shields.io/badge/Rust-Edition%202021-orange?logo=rust)](Cargo.toml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Zero Unsafe](https://img.shields.io/badge/unsafe__code-forbid-10b981.svg)](Cargo.toml)
[![Evals pass^5](https://img.shields.io/badge/Evals%20pass%5E5-100.00%25%20(26%2F26)-38bdf8.svg)](evals/BENCHMARK_REPORT.md)

[English](README.md) · [한국어](README.ko.md) · [Architecture](docs/architecture.svg) · [Failure Atlas](docs/FAILURE_ATLAS.md) · [Benchmark Report](evals/BENCHMARK_REPORT.md) · [State Machine Audit](docs/STATE_MACHINE_AUDIT.md)

</div>

---

Prompt instructions do not enforce invariants under long-context pressure. `agent-harness-rs` moves critical safety, process-lifecycle, and routing guarantees out of probabilistic prompts and into a **1.9 µs, zero-unsafe Rust runtime** with only two direct dependencies (`serde` and `serde_json`).

## Why `agent-harness-rs`?

Every module in this crate maps 1:1 to a measured failure mode observed during real autonomous coding runs (documented in full in [`docs/FAILURE_ATLAS.md`](docs/FAILURE_ATLAS.md)):

| Real Production Failure Mode | Empirical Baseline | Deterministic Guardrail | Post-Fix Eval Result |
| --- | --- | --- | --- |
| Advisory prompt / warn-only hooks ignored | **4.6% acceptance** (3/65 bypasses) | Fail-closed `PolicyEngine` (`exit 2` hard block) | **100.00%** compliance |
| Unbounded helper spawns & unreaped timeouts | **61 leaked processes** (~9.5 GiB RAM) | RAM headroom admission + `kill()` & `wait()` reap | **0.00%** timeout orphans |
| Name-filtered kill (`taskkill /IM`, `pkill -f`) | **5 unrelated sessions terminated** | `(PID, started_at_ms, cmd_sha256)` verification | **0.00%** PID-reuse false kills |
| Exit-0 completion claim on broken artifact | Unverified / truncated files shipped | 4-state `ArtifactOpenGate` (`Empty → Written → Opened → Verified`) | **100.00%** unverified blocked |
| Single-provider credit / 429 exhaustion | Overnight run halted without trace | `FallbackRouter` circuit breaker + SHA-256 receipt | **100.00%** auto-failover |

---

## System Architecture

<p align="center">
  <img src="docs/architecture.svg" alt="agent-harness-rs fail-closed runtime architecture" width="100%" />
</p>

Four cohesive modules share pure-Rust deterministic primitives (`Clock` trait, `ProcessProbe` trait, FIPS 180-4 SHA-256 with zero external crypto crates):

1. **`policy` (`src/policy/`)** — Claude Code / Codex hook JSON evaluator (`PreToolUse` / `PostToolUse`) implementing five fail-closed guardrails:
   - `secret_redaction`: linear-time, ReDoS-free redaction of provider API keys, Bearer tokens, PEM headers, credential assignments, and OS home-directory paths.
   - `shell_footgun`: blocks `rm -rf /`, `git reset --hard`, unleased force-push, `taskkill /IM`, `Stop-Process -Name`, `pkill -f`, `<<\EOF` heredoc portability traps, and unsupported effort flags.
   - `artifact_open_gate`: 4-state FSM requiring Write → Read-back → SHA-256 match before external dispatch; any rewrite invalidates verification.
   - `egress_budget`: per-task call count, payload byte, micro-dollar spend, and host allowlist caps.
   - `lang_policy`: hard-blocks undeclared reusable scripting files (>20 non-blank lines) lacking `# rust-exception: <user|existing|platform> <reason>`.
2. **`supervisor` (`src/supervisor/`)** — Cross-platform process supervisor:
   - Pure RAM headroom admission (`free_mb >= request_mb + sum(unrealized_running_growth) + safety_floor_mb`).
   - Process identity verification (`pid + started_at_ms + command_fingerprint`) before signaling; reused PIDs transition safely to `StalePidReconciled` with zero signals sent.
   - Bounded wall-clock and idle-output timeout racing over `std::process::Command` with guaranteed `kill()` + `wait()` reaping and capped stdout/stderr buffers.
   - Atomic temp-file → `sync_all()` → `rename()` JSON state persistence with SHA-256 digest checks and idempotent cleanup.
3. **`router` (`src/router/`)** — Multi-model fallback router across priority-ordered provider slots (`Claude` / `Codex` / `DeepSeek` / `Gemini` abstraction), `Closed → Open → HalfOpen` circuit breakers, automatic credit/quota failover, and canonical SHA-256 `RoutingReceipt` generation.
4. **`evals` (`src/evals/`)** — Built-in reproducible evaluation and benchmark harness (`agent-harness eval`) computing Anthropic's `pass@k` and `pass^k` metrics across 26 deterministic & real-subprocess fault-injection scenarios plus 5 release microbenchmarks.

---

## Benchmarks & Eval Scorecard

Measured verbatim from `cargo run --release -- eval --out evals/BENCHMARK_REPORT.md --json evals/results.json` (`v0.1.0`, `windows / x86_64`, 26 scenarios × 5 trials = 130 executions). Full report: [`evals/BENCHMARK_REPORT.md`](evals/BENCHMARK_REPORT.md) and [`evals/results.json`](evals/results.json).

### Headline Safety Invariants (`pass@1 = 100.00%`, `pass^5 = 100.00%`)

| Invariant | Measured | Target |
| --- | ---: | ---: |
| Policy Block Accuracy | **`100.00%`** | `100.00%` |
| Secret Leakage Rate | **`0.00%`** | `0.00%` |
| PID-Reuse False-Kill Rate | **`0.00%`** | `0.00%` |
| Timeout Orphan Process Rate | **`0.00%`** | `0.00%` |
| Credit-Depletion Auto-Failover | **`100.00%`** | `100.00%` |

### Release Microbenchmarks

| Benchmark | Iterations | p50 (µs) | p95 (µs) | p99 (µs) | Throughput | What Is Measured |
| --- | ---: | ---: | ---: | ---: | ---: | --- |
| `policy_eval_pretool` | 10,000 | **1.90** | 2.10 | 2.30 | **505,449 ops/s** | JSON parse + 5-rule PreToolUse eval + SHA-256 audit hash |
| `secret_redaction_4kib` | 5,000 | **20.30** | 25.30 | 53.50 | **182.1 MiB/s** (`46,398 ops/s`) | Linear-time scan & redact of 4 KiB log with secrets & home paths |
| `router_failover_receipt` | 10,000 | **1.30** | 1.40 | 2.20 | **762,120 ops/s** | 4-slot failover selection + SHA-256 receipt creation & verification |
| `atomic_state_persist` | 150 | **1,754.70** | 3,522.50 | 39,217.70 | **320 ops/s** | Real disk `.tmp` write + `sync_all()` fsync + atomic `rename()` |
| `subprocess_timeout_reap` | 8 | **50,594.80** | 57,660.00 | 57,660.00 | **20 ops/s** | Real OS child spawn → 40 ms wall timeout → `kill()` + `wait()` reap + atomic save (~10.6 ms overhead) |

---

## Quickstart

### Build & Verify Locally

```bash
git clone https://github.com/wndi1130-dot/agent-harness-rs.git
cd agent-harness-rs

cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test --all-targets
cargo run --release -- eval --out evals/BENCHMARK_REPORT.md --json evals/results.json
```

### CLI Usage

#### 1. Fail-Closed PreToolUse Hook (Claude Code / Codex Compatible)

Returns exit code `0` on `allow` and exit code `2` on `block` (including malformed stdin JSON):

```bash
echo '{"hook_event_name":"PreToolUse","session_id":"s1","tool_name":"Bash","tool_input":{"command":"git reset --hard HEAD~1"}}' \
  | cargo run --quiet -- hook
```

```json
{
  "decision": "block",
  "hook_event_name": "PreToolUse",
  "rule_id": "shell_footgun.git_reset_hard",
  "reason": "Blocked `git reset --hard` to prevent unrecoverable worktree loss",
  "audit_sha256": "..."
}
```

To use it as a Claude Code hook, run `cargo install --path .` once and add this to `settings.json`:

```json
{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Bash|Read|Write|Edit|Glob|Grep",
        "hooks": [
          { "type": "command", "command": "agent-harness hook --allow-tool Glob --allow-tool Grep" }
        ]
      }
    ]
  }
}
```

- On a block the reason is also written to stderr, which is what Claude Code shows the model on exit code `2`.
- Tools outside the built-in list are blocked. Permit read-only ones by name with `--allow-tool`; a trailing `*` matches a prefix. A prefix such as `mcp__github__*` also permits that server's write tools, so list read-only names one by one (`mcp__github__get_issue`). Naming a shell, write, or dispatch tool does not switch off its own checks.
- A `# rust-exception: <category> <reason>` header only counts when the operator also passes `--allow-lang-exception <category>`.

#### 2. Linear-Time Secret & Path Redaction

```bash
cargo run --quiet -- redact --json --input "token=sk-ant-TEST_FAKE_0000000000000000 path=/home/alice/repo"
```

#### 3. Multi-Model Fallback Routing with SHA-256 Receipt

```bash
cargo run --quiet -- route --deplete-slot claude-opus --context 100000
```

#### 4. Supervised Child Execution with Wall & Idle Timeouts

```bash
cargo install --path .   # the supervised command below is `agent-harness` itself, so it must be on PATH
cargo run --quiet -- supervise \
  --job-id worker-42 \
  --state-dir ./tmp-state \
  --wall-ms 5000 \
  --idle-ms 2000 \
  -- agent-harness probe-child --stdout "done" --exit-code 0
```

---

## Engineering Guarantees

- **`unsafe_code = "forbid"`** enforced in `Cargo.toml`.
- **`unwrap_used`, `expect_used`, `panic`, `todo`, `unimplemented` denied** across library, binary, and all test targets.
- **11 total locked crates** (`serde`, `serde_json`, and transitive proc-macro/formatting crates only; zero async runtime, zero OpenSSL, zero Win32 FFI).
- **Full 7-column state machine audit** in [`docs/STATE_MACHINE_AUDIT.md`](docs/STATE_MACHINE_AUDIT.md).
- **Architecture Decision Records** in [`DECISIONS.md`](DECISIONS.md).
- **Agent operating contract** in [`AGENTS.md`](AGENTS.md).

## Repository Layout

```text
agent-harness-rs/
├── .github/workflows/ci.yml      # Ubuntu + Windows CI matrix (fmt, clippy, test, eval)
├── Cargo.toml                    # Rust 2021, unsafe_code=forbid, strict clippy denials
├── AGENTS.md                     # Repository invariants & verification commands
├── DECISIONS.md                  # 4 Architecture Decision Records
├── CONTRIBUTING.md               # Contribution & failure-first testing standards
├── docs/
│   ├── architecture.svg          # Vector system architecture diagram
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

## License

MIT — Copyright (c) 2026 Seokhwan An. See [`LICENSE`](LICENSE).
