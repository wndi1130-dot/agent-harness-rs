<picture>
  <source media="(prefers-color-scheme: dark)" srcset=".github/brand/hero-dark.svg">
  <img src=".github/brand/hero-light.svg" alt="agent-harness-rs. Blocks risky tool calls before they run. Command bars flow left to right through a vertical gate; the safe ones pass, and one risky command stops at the gate in amber with exit code 2." width="100%">
</picture>

# agent-harness-rs

[![CI](https://github.com/wndi1130-dot/agent-harness-rs/actions/workflows/ci.yml/badge.svg)](https://github.com/wndi1130-dot/agent-harness-rs/actions/workflows/ci.yml)

AI coding agents such as Claude Code and Codex run shell commands and write files on their own, and rules written in a prompt tend to be ignored once the context gets long. `agent-harness-rs` moves those rules into a small Rust program that sits in the agent's `PreToolUse` hook: it reads each tool call as JSON and blocks the risky ones with exit code `2` before they run. The same crate also supervises worker processes, fails over between model providers, and checks itself with a repeatable eval suite.

[CLI guide](docs/cli.md) · [Failure atlas](docs/FAILURE_ATLAS.md) · [Benchmarks](docs/benchmarks.md) · [Design](docs/design.md) · [한국어](README.ko.md)

## What it stops

Five of these seven happened to me while agents ran unattended, and [docs/FAILURE_ATLAS.md](docs/FAILURE_ATLAS.md) records each one.

| Problem | Guard |
| --- | --- |
| Warn-only hooks were followed 3 of 65 times | Hard block with exit `2`; malformed hook JSON is blocked too |
| `git reset --hard`, `rm -rf /`, unleased force-push | `shell_footgun` rules |
| `taskkill /IM` killed 5 unrelated sessions | Name-based kills blocked; the supervisor checks PID, start time and command hash before it signals |
| 61 leaked helper processes (~9.5 GiB RAM) | RAM headroom check before spawning, `kill()` + `wait()` on every timeout |
| API keys and home paths leaking into logs | Linear-time secret and path redaction |
| "Done" reported on a file nobody reopened | Send and finish tools blocked until the file is read back and its SHA-256 matches |
| One provider out of credit stopped an overnight run | Circuit-breaker fallback router with a SHA-256 receipt |

All 26 fault-injection scenarios pass 5 out of 5 trials (`pass^5 = 100%`), in the committed report and in CI on Ubuntu and Windows. In a release build on Windows, one in-process policy check (JSON parse, five rules, audit hash) takes 1.9 µs at p50. Details: [docs/benchmarks.md](docs/benchmarks.md).

## Getting started

You need a Rust toolchain, 1.89 or newer (`rust-version` in `Cargo.toml`). The only runtime dependencies are `serde` and `serde_json`.

```bash
git clone https://github.com/wndi1130-dot/agent-harness-rs.git
cd agent-harness-rs
cargo install --path .
```

Feed it a dangerous call and watch it refuse:

```bash
echo '{"hook_event_name":"PreToolUse","session_id":"s1","tool_name":"Bash","tool_input":{"command":"git reset --hard HEAD~1"}}' \
  | agent-harness hook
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

To use it in Claude Code, add this to `settings.json`:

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

On a block the reason also goes to stderr, which is what Claude Code shows the model on exit code `2`. The `redact`, `route`, `supervise` and `eval` subcommands, and the hook flags, are in the [CLI guide](docs/cli.md).

## How it works

```mermaid
flowchart LR
  A[Agent tool call] -- JSON on stdin --> H[agent-harness hook]
  H --> P[PolicyEngine: 5 rules]
  P -- allow --> R[exit 0, tool runs]
  P -- block --> B[exit 2, reason on stderr]
```

The five rules are secret redaction, shell footguns, the read-back gate for files, an egress budget (call count, bytes, spend and allowed hosts), and a rule that blocks long undeclared helper scripts. Next to the policy engine, `supervisor` runs child processes with wall and idle timeouts and saves job state atomically, `router` picks the next model slot when one runs out, and `evals` runs the scorecard. Module details are in [docs/design.md](docs/design.md).

## Limits

- Tools outside the built-in list are blocked unless you name them with `--allow-tool`. A prefix such as `mcp__github__*` also opens that server's write tools, so list read-only tools one by one (`mcp__github__get_issue`). Naming a shell, write or dispatch tool does not switch off its own checks.
- A `# rust-exception:` header on a script only counts when the operator also passes `--allow-lang-exception <category>`.
- The router decides which slot to use and writes a receipt. It does not call any provider API itself, and the `route` command uses a built-in demo roster.
- CI runs on Ubuntu and Windows. macOS is not tested.
- The microbenchmark numbers come from one Windows machine. The failure figures come from my own sessions, anonymized.

## Learn more

- [docs/cli.md](docs/cli.md): every subcommand and flag, with examples
- [docs/benchmarks.md](docs/benchmarks.md): safety invariants and microbenchmark tables
- [docs/design.md](docs/design.md): modules, architecture diagram, engineering rules, repository layout
- [docs/FAILURE_ATLAS.md](docs/FAILURE_ATLAS.md): the incidents behind each guard
- [docs/STATE_MACHINE_AUDIT.md](docs/STATE_MACHINE_AUDIT.md): 7-column audit of every stateful flow
- [DECISIONS.md](DECISIONS.md): architecture decision records
- [AGENTS.md](AGENTS.md) and [CONTRIBUTING.md](CONTRIBUTING.md): repository rules and how to contribute

## License

MIT. Copyright (c) 2026 Seokhwan An. See [LICENSE](LICENSE).

<sub>Made by [Gwijebi](https://wndi1130-dot.github.io/).</sub>
