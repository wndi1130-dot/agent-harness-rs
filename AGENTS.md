# `AGENTS.md` — Repository Operating Map

This file gives autonomous coding agents and human contributors an exact map of invariants, module boundaries, and verification commands for `agent-harness-rs`.

## Non-Negotiable Invariants

1. **Zero `unsafe`**: `[lints.rust] unsafe_code = "forbid"` is set in `Cargo.toml`. Do not introduce `unsafe` blocks or FFI crates into the core crate.
2. **Zero Panics in Library & CLI**: `clippy::unwrap_used`, `clippy::expect_used`, `clippy::panic`, `clippy::todo`, and `clippy::unimplemented` are denied across all targets. Return `crate::Result<T>` (`HarnessError`) everywhere.
3. **Fail-Closed Defaults**: Any parse error, missing required field, invalid transition, exhausted budget, or ambiguous identity MUST resolve to `Decision::Block` / `None` / refusal—never silent allow.
4. **Pure Core + Injectable Boundaries**: Keep state transitions, admission math, identity checks, and routing rules pure; inject `Clock` and `ProcessProbe` traits so unit tests never sleep or depend on wall-clock drift.
5. **Atomic Persistence & Idempotent Cleanup**: Always write state files via temp-file -> `sync_all()` -> `rename()`. Persist terminal state BEFORE deleting scratch files.
6. **Zero Secrets or Personal Data**: Never commit real API keys, tokens, emails, or OS usernames. Use clearly synthetic fixtures (`sk-ant-TEST_FAKE_0000...`, `C:\Users\alice\...`).

## Module Map

| Path | Responsibility |
| --- | --- |
| `src/clock.rs` | `Clock` trait, `SystemClock`, deterministic `FakeClock` |
| `src/hash.rs` | Pure-Rust FIPS 180-4 SHA-256 (`sha256_bytes`, `sha256_hex`) |
| `src/error.rs` | Structured `HarnessError` enum and `Result<T>` alias |
| `src/policy/` | Fail-closed `PolicyEngine` (`secret`, `shell`, `artifact`, `budget`, `lang`) |
| `src/supervisor/` | `Supervisor`, `admission`, `identity`, `state`, `runner` |
| `src/router/` | `FallbackRouter`, circuit breaker FSM, SHA-256 `RoutingReceipt` |
| `src/evals/` | `pass@k` / `pass^k`, 26 fault-injection scenarios, 5 microbenchmarks |
| `src/main.rs` | CLI (`hook`, `redact`, `route`, `supervise`, `eval`, `probe-child`) |
| `tests/` | Real OS child process integration tests + end-to-end CLI tests |
| `docs/` | `architecture.svg`, `FAILURE_ATLAS.md`, `STATE_MACHINE_AUDIT.md` |

## Required Verification Gate (Run Before Every Commit)

```bash
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test --all-targets
cargo run --release -- eval --out evals/BENCHMARK_REPORT.md --json evals/results.json
```

When adding or modifying any stateful flow, update `docs/STATE_MACHINE_AUDIT.md` with all 7 columns filled and link the corresponding test.
