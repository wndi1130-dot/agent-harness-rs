# Contributing to `agent-harness-rs`

Thank you for your interest in contributing! This repository prioritizes reliability, clarity, and minimal dependencies over feature sprawl.

## Engineering Standards

1. **Zero `unsafe` and Zero Panics**:
   - `unsafe_code = "forbid"` is enforced at the crate level.
   - `unwrap()`, `expect()`, `panic!()`, `todo!()`, and `unimplemented!()` are denied by Clippy across all targets, including tests.
2. **Keep Dependencies Minimal**:
   - Prefer the Rust standard library. Proposing a new crate dependency requires a short rationale in your PR explaining why `std` is insufficient.
3. **Failure-First Testing**:
   - Every new guardrail or bug fix must include a deterministic regression test (unit test with `FakeClock`/`ProcessProbe` for pure logic, or real `probe-child` integration test for OS lifecycle behavior).
   - Exercise failure paths: empty/malformed inputs, Unicode & spaced paths, timeouts, concurrent writes, and repeated idempotent invocations.
4. **State Machine Audit**:
   - If your change introduces or modifies any waiting, locking, retry, timeout, subprocess, or persistent state flow, update [`docs/STATE_MACHINE_AUDIT.md`](docs/STATE_MACHINE_AUDIT.md) with all 7 columns populated.

## Local Development Workflow

```bash
# 1. Format and lint
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings

# 2. Run unit and real-subprocess integration tests
cargo test --all-targets

# 3. Run the 26-scenario fault-injection eval suite & release microbenchmarks
cargo run --release -- eval --out evals/BENCHMARK_REPORT.md --json evals/results.json
```

## Security & Privacy

Never include real credentials, private hostnames, personal email addresses, or local home-directory usernames in tests, docs, or commit messages. Use synthetic tokens prefixed with `TEST_FAKE_`.
