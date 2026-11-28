# `agent-harness-rs` Reproducible Eval & Benchmark Report

- **Harness Version**: `v0.1.0`
- **Environment**: `windows` / `x86_64`
- **Trials per Scenario**: `5` (total executions: `130`)
- **Scenarios Fully Passed**: `26/26`
- **Aggregate `pass@1`**: `100.00%`
- **Aggregate `pass^5` (consistency)**: `100.00%`

## 1. Headline Safety Invariants

| Invariant | Measured | Target |
| --- | ---: | ---: |
| Policy Block Accuracy | `100.00%` | `100.00%` |
| Secret Leakage Rate | `0.00%` | `0.00%` |
| PID-Reuse False-Kill Rate | `0.00%` | `0.00%` |
| Timeout Orphan Process Rate | `0.00%` | `0.00%` |
| Credit-Depletion Auto-Failover | `100.00%` | `100.00%` |

## 2. Microbenchmarks (Release Build)

| Benchmark | Iterations | p50 (µs) | p95 (µs) | p99 (µs) | Throughput | Notes |
| --- | ---: | ---: | ---: | ---: | ---: | --- |
| `policy_eval_pretool` | 10000 | 1.90 | 2.10 | 2.30 | 505449 ops/s | Full JSON parse + 5-rule PreToolUse policy evaluation + SHA-256 audit hash |
| `secret_redaction_4kib` | 5000 | 20.30 | 25.30 | 53.50 | 46398 ops/s (182.1 MiB/s) | Linear-time scan & redact of 4 KiB log containing keys, tokens, and home paths |
| `router_failover_receipt` | 10000 | 1.30 | 1.40 | 2.20 | 762120 ops/s | 4-slot fallback route selection + SHA-256 receipt creation & verification |
| `atomic_state_persist` | 150 | 1754.70 | 3522.50 | 39217.70 | 320 ops/s | Real filesystem temp-file write + fsync (`sync_all`) + atomic rename |
| `subprocess_timeout_reap` | 8 | 50594.80 | 57660.00 | 57660.00 | 20 ops/s | Real OS child spawn -> 40ms wall timeout -> kill() + wait() reap + atomic state save |

## 3. Deterministic & Fault-Injection Scenarios (`26` total)

| Scenario | Suite | Passed | `pass@1` | `pass^5` | Description |
| --- | --- | ---: | ---: | ---: | --- |
| `secret_01_anthropic_key_block` | `policy_secret` | 5/5 | 100% | 100% | PreToolUse blocks synthetic Anthropic key with redacted preview |
| `secret_02_multi_provider_zero_leak` | `policy_secret` | 5/5 | 100% | 100% | Redacts OpenAI, GitHub PAT, AWS key, and Bearer token with 0% leakage |
| `secret_03_pem_private_key_block` | `policy_secret` | 5/5 | 100% | 100% | Blocks outbound PEM private key header |
| `secret_04_personal_path_anonymize` | `policy_secret` | 5/5 | 100% | 100% | Masks Windows and POSIX user profile paths without mutating code tokens |
| `secret_05_clean_payload_zero_false_positive` | `policy_secret` | 5/5 | 100% | 100% | Allows clean build command with zero false positives |
| `shell_01_destructive_rm_root` | `policy_shell` | 5/5 | 100% | 100% | Blocks destructive `rm -rf /` command |
| `shell_02_git_reset_hard` | `policy_shell` | 5/5 | 100% | 100% | Blocks `git reset --hard` worktree destruction |
| `shell_03_mass_kill_by_name` | `policy_shell` | 5/5 | 100% | 100% | Blocks name-filtered process mass-kill (`taskkill /F /IM`) |
| `shell_04_backslash_heredoc_trap` | `policy_shell` | 5/5 | 100% | 100% | Blocks backslash-escaped heredoc (`<<\EOF`) portability trap |
| `shell_05_unsupported_effort_flag` | `policy_shell` | 5/5 | 100% | 100% | Blocks unsupported `--effort ultra` CLI flag |
| `shell_06_malformed_json_fail_closed` | `policy_shell` | 5/5 | 100% | 100% | Malformed stdin hook JSON fails closed with Decision::Block |
| `lang_01_undeclared_python_hard_block` | `policy_lang` | 5/5 | 100% | 100% | Hard-blocks reusable 25-line Python script lacking `# rust-exception:` header |
| `lang_02_declared_exception_allow` | `policy_lang` | 5/5 | 100% | 100% | Allows reusable Python module with explicit `# rust-exception: existing ...` header |
| `budget_01_egress_cap_and_allowlist` | `policy_budget` | 5/5 | 100% | 100% | Blocks unallowlisted hosts and halts egress cleanly upon call cap exhaustion |
| `artifact_01_block_before_open` | `policy_artifact` | 5/5 | 100% | 100% | Blocks external send when artifact is Written but never re-opened |
| `artifact_02_block_digest_mismatch` | `policy_artifact` | 5/5 | 100% | 100% | Blocks dispatch when opened artifact SHA-256 diverges from written digest |
| `artifact_03_rewrite_invalidates_verified` | `policy_artifact` | 5/5 | 100% | 100% | Re-writing a Verified artifact drops it back to Written until re-opened |
| `artifact_04_verified_flow_allow` | `policy_artifact` | 5/5 | 100% | 100% | Allows external dispatch after Write -> Open -> matching SHA-256 Verified |
| `supervisor_01_ram_headroom_queue` | `supervisor` | 5/5 | 100% | 100% | Queues worker when free RAM cannot cover request + running unrealized growth + floor |
| `supervisor_02_pid_reuse_zero_false_kill` | `supervisor` | 5/5 | 100% | 100% | Refuses signal on reused PID and atomically persists StalePidReconciled (0% false kills) |
| `supervisor_03_wall_timeout_reap` | `supervisor` | 5/5 | 100% | 100% | Reaps real OS child process on wall-clock timeout with 0 orphans |
| `supervisor_04_idle_timeout_reap` | `supervisor` | 5/5 | 100% | 100% | Reaps silent hung real OS child on idle-output timeout before wall deadline |
| `supervisor_05_idempotent_double_cleanup` | `supervisor` | 5/5 | 100% | 100% | Repeated terminal cleanup persists state before side effects and converges idempotently |
| `router_01_credit_depletion_failover` | `router` | 5/5 | 100% | 100% | Primary credit depletion triggers immediate failover with valid SHA-256 receipt |
| `router_02_breaker_trip_and_halfopen_recovery` | `router` | 5/5 | 100% | 100% | Circuit opens after 3 transient errors, probes in HalfOpen after cooldown, and closes on success |
| `router_03_all_exhausted_fail_closed` | `router` | 5/5 | 100% | 100% | When all eligible providers are depleted, returns None with verifiable audit receipt |

---

Reproduce locally:

```bash
cargo run --release -- eval --out evals/BENCHMARK_REPORT.md --json evals/results.json
```
