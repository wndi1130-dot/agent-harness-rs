# CLI guide

Every subcommand of the `agent-harness` binary, moved here from the README. Run them from a clone of the repository; `cargo run --quiet --` builds and runs the binary in one step.

## 1. Fail-closed PreToolUse hook (Claude Code / Codex compatible)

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
- `--state-dir <path>` is also accepted by `hook`.

## 2. Linear-time secret and path redaction

```bash
cargo run --quiet -- redact --json --input "token=sk-ant-TEST_FAKE_0000000000000000 path=/home/alice/repo"
```

## 3. Multi-model fallback routing with SHA-256 receipt

```bash
cargo run --quiet -- route --deplete-slot claude-opus --context 100000
```

The CLI uses a built-in demo roster of four slots (`claude-opus`, `codex-primary`, `deepseek-worker`, `gemini-fast`). Other flags: `--request-id`, `--cost-micros`, `--rate-limit-slot`. It exits `3` when no slot can take the request.

## 4. Supervised child execution with wall and idle timeouts

```bash
cargo install --path .   # the supervised command below is `agent-harness` itself, so it must be on PATH
cargo run --quiet -- supervise \
  --job-id worker-42 \
  --state-dir ./tmp-state \
  --wall-ms 5000 \
  --idle-ms 2000 \
  -- agent-harness probe-child --stdout "done" --exit-code 0
```

RAM admission reads free memory from `Get-CimInstance Win32_OperatingSystem` on Windows and `/proc/meminfo` elsewhere. `--mem-mb` sets how much memory the job asks for, and `--total-ram-mb` / `--free-ram-mb` replace the measured values.

## 5. Eval and benchmark suite

```bash
cargo run --release -- eval --out evals/BENCHMARK_REPORT.md --json evals/results.json
```

Results are explained in [benchmarks.md](benchmarks.md).

## Build and verify locally

The same steps CI runs, in order:

```bash
git clone https://github.com/wndi1130-dot/agent-harness-rs.git
cd agent-harness-rs

cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test --all-targets
cargo run --release -- eval --out evals/BENCHMARK_REPORT.md --json evals/results.json
```
