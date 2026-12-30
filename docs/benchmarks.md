# Eval scorecard and microbenchmarks

These tables moved here from the README. The source of truth is the generated report [`evals/BENCHMARK_REPORT.md`](../evals/BENCHMARK_REPORT.md) and its raw data [`evals/results.json`](../evals/results.json).

Measured with `cargo run --release -- eval --out evals/BENCHMARK_REPORT.md --json evals/results.json` (`v0.1.0`, `windows / x86_64`, 26 scenarios × 5 trials = 130 executions). CI runs the same command on Ubuntu and Windows for every push to `main`.

## Headline safety invariants (`pass@1 = 100.00%`, `pass^5 = 100.00%`)

`pass@1` is the chance that one trial passes. `pass^5` is the chance that all five trials pass, so it rewards consistency (see `pass_at_k` and `pass_pow_k` in [`src/evals/mod.rs`](../src/evals/mod.rs)).

| Invariant | Measured | Target |
| --- | ---: | ---: |
| Policy Block Accuracy | `100.00%` | `100.00%` |
| Secret Leakage Rate | `0.00%` | `0.00%` |
| PID-Reuse False-Kill Rate | `0.00%` | `0.00%` |
| Timeout Orphan Process Rate | `0.00%` | `0.00%` |
| Credit-Depletion Auto-Failover | `100.00%` | `100.00%` |

## Release microbenchmarks

| Benchmark | Iterations | p50 (µs) | p95 (µs) | p99 (µs) | Throughput | What is measured |
| --- | ---: | ---: | ---: | ---: | ---: | --- |
| `policy_eval_pretool` | 10,000 | 1.90 | 2.10 | 2.30 | 505,449 ops/s | JSON parse + 5-rule PreToolUse eval + SHA-256 audit hash |
| `secret_redaction_4kib` | 5,000 | 20.30 | 25.30 | 53.50 | 182.1 MiB/s (`46,398 ops/s`) | Linear-time scan & redact of 4 KiB log with secrets & home paths |
| `router_failover_receipt` | 10,000 | 1.30 | 1.40 | 2.20 | 762,120 ops/s | 4-slot failover selection + SHA-256 receipt creation & verification |
| `atomic_state_persist` | 150 | 1,754.70 | 3,522.50 | 39,217.70 | 320 ops/s | Real disk `.tmp` write + `sync_all()` fsync + atomic `rename()` |
| `subprocess_timeout_reap` | 8 | 50,594.80 | 57,660.00 | 57,660.00 | 20 ops/s | Real OS child spawn → 40 ms wall timeout → `kill()` + `wait()` reap + atomic save (~10.6 ms overhead) |

The `~10.6 ms overhead` is the p50 minus the 40 ms timeout the benchmark waits for on purpose.

The 26 scenarios, one row each, are listed in section 3 of [`evals/BENCHMARK_REPORT.md`](../evals/BENCHMARK_REPORT.md#3-deterministic--fault-injection-scenarios-26-total).
