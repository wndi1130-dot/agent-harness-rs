<picture>
  <source media="(prefers-color-scheme: dark)" srcset=".github/brand/hero-dark.svg">
  <img src=".github/brand/hero-light.svg" alt="agent-harness-rs. 위험한 도구 호출을 실행 전에 막음. 명령 막대가 왼쪽에서 오른쪽으로 세로 관문을 지나가는데, 안전한 것은 통과하고 위험한 명령 하나만 관문 앞에서 주황색으로 멈춰 종료 코드 2를 띄움." width="100%">
</picture>

# agent-harness-rs

[![CI](https://github.com/wndi1130-dot/agent-harness-rs/actions/workflows/ci.yml/badge.svg)](https://github.com/wndi1130-dot/agent-harness-rs/actions/workflows/ci.yml)

Claude Code나 Codex 같은 AI 코딩 에이전트는 셸 명령도 돌리고 파일도 알아서 씀. 그런데 프롬프트에 적어 둔 규칙은 대화가 길어지면 잘 안 지켜짐. 그래서 그 규칙을 작은 Rust 프로그램으로 옮겨 에이전트의 `PreToolUse` 훅에 걸었음. 도구 호출이 올 때마다 JSON을 읽고, 위험한 호출은 실행 전에 종료 코드 `2`로 막음. 같은 크레이트에 워커 프로세스 감시, 모델 제공자 하나가 막히면 다른 제공자로 넘기는 기능, 반복해서 돌려 보는 자체 평가(eval)도 들어 있음.

[CLI 안내](docs/cli.md) · [장애 기록](docs/FAILURE_ATLAS.md) · [벤치마크](docs/benchmarks.md) · [설계](docs/design.md) · [English](README.md)

## 무엇을 막나

아래 일곱 가지 중 다섯 가지는 에이전트를 혼자 돌려 두다가 내가 실제로 겪은 장애임. 하나하나 [docs/FAILURE_ATLAS.md](docs/FAILURE_ATLAS.md)에 적어 뒀음.

| 문제 | 막는 방법 |
| --- | --- |
| 경고만 하는 훅은 65번 중 3번만 지켜짐 | 종료 코드 `2`로 아예 막음. 깨진 훅 JSON도 막음 |
| `git reset --hard`, `rm -rf /`, lease 없는 force-push | `shell_footgun` 규칙 |
| `taskkill /IM`이 상관없는 세션 5개를 꺼 버림 | 이름으로 끄는 명령은 막음. 감시자는 PID, 시작 시각, 명령 해시가 다 맞아야 신호를 보냄 |
| 도우미 프로세스 61개가 안 꺼지고 남음(RAM 약 9.5 GiB) | 띄우기 전에 RAM 여유를 보고, 시간이 넘으면 매번 `kill()` + `wait()`로 거둠 |
| API 키와 홈 경로가 로그에 찍힘 | 비밀값과 경로를 선형 시간에 가림 |
| 다시 열어 보지도 않은 파일로 "완료"라고 보고함 | 파일을 다시 읽어 SHA-256이 맞을 때까지 발송·완료 도구를 막음 |
| 제공자 하나의 크레딧이 떨어져 밤새 돌던 작업이 멈춤 | 서킷 브레이커가 달린 폴백 라우터. SHA-256 영수증도 남김 |

장애 주입 시나리오 26개를 각각 5번씩 돌렸는데 전부 5번 다 통과했음(`pass^5 = 100%`). 저장소에 넣어 둔 보고서도, Ubuntu·Windows CI도 결과가 같음. Windows 릴리스 빌드에서 정책 검사 한 번(JSON 파싱, 규칙 5개, 감사 해시)에 걸리는 시간은 p50 기준 1.9 µs임. 자세한 표는 [docs/benchmarks.md](docs/benchmarks.md)에 있음.

## 시작하기

Rust 1.89 이상이 있어야 함(`Cargo.toml`의 `rust-version`). 실행할 때 쓰는 의존성은 `serde`, `serde_json` 둘뿐임.

```bash
git clone https://github.com/wndi1130-dot/agent-harness-rs.git
cd agent-harness-rs
cargo install --path .
```

위험한 호출을 하나 넣어 보면 이렇게 거절함.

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

Claude Code에서 쓰려면 `settings.json`에 아래 내용을 넣으면 됨.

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

막을 때는 이유를 stderr에도 적음. Claude Code는 종료 코드가 `2`이면 stderr 내용을 모델에게 그대로 보여 주기 때문임. `redact`, `route`, `supervise`, `eval` 명령과 훅 옵션은 [CLI 안내](docs/cli.md)에 정리해 뒀음.

## 어떻게 움직이나

```mermaid
flowchart LR
  A[에이전트 도구 호출] -- stdin JSON --> H[agent-harness hook]
  H --> P[PolicyEngine: 규칙 5개]
  P -- 허용 --> R[exit 0, 도구 실행]
  P -- 차단 --> B[exit 2, stderr에 이유]
```

규칙은 비밀값 가리기, 셸 함정 막기, 파일을 다시 읽었는지 보는 관문, 외부 전송 한도(호출 수·바이트·비용·허용 호스트), 선언 없이 길게 짠 도우미 스크립트 막기까지 다섯 개임. 정책 엔진 말고도 모듈이 몇 개 더 있음. `supervisor`는 전체 시간과 출력 없는 시간에 각각 제한을 걸고 자식 프로세스를 돌리는데, 작업 상태는 쓰다 만 파일이 남지 않게 한 번에 저장함. `router`는 모델 슬롯 하나가 바닥나면 다음 슬롯을 고르고, `evals`는 점수표를 뽑음. 모듈별 설명은 [docs/design.md](docs/design.md)에 있음.

## 못 하는 것

- 기본 목록에 없는 도구는 `--allow-tool`로 이름을 적어 줘야 열림. `mcp__github__*`처럼 앞부분만 적으면 그 서버의 쓰기 도구까지 같이 열려서, 읽기 전용 도구는 하나씩 적는 게 안전함(`mcp__github__get_issue`). 셸·쓰기·전송 도구는 이름을 적어도 그 도구에 걸린 검사가 꺼지지 않음.
- 스크립트 맨 위에 `# rust-exception:` 머리말을 달아도, 운영자가 `--allow-lang-exception <분류>`를 같이 줘야 인정됨.
- 라우터는 어느 슬롯을 쓸지 정하고 영수증만 남김. 제공자 API를 직접 부르지는 않고, `route` 명령은 안에 들어 있는 예시 명단으로 돌아감.
- CI는 Ubuntu와 Windows에서만 돌림. macOS에서는 시험해 보지 않았음.
- 마이크로벤치마크 수치는 Windows 한 대에서 잰 값임. 장애 수치는 내 세션 기록에서 누군지 알 수 있는 부분을 지우고 가져왔음.

## 더 보기

- [docs/cli.md](docs/cli.md): 모든 명령과 옵션, 예시
- [docs/benchmarks.md](docs/benchmarks.md): 늘 지켜져야 하는 안전 조건과 마이크로벤치마크 표
- [docs/design.md](docs/design.md): 모듈, 구조도, 개발 규칙, 저장소 구조
- [docs/FAILURE_ATLAS.md](docs/FAILURE_ATLAS.md): 방어 장치마다 왜 만들었는지, 그 계기가 된 장애
- [docs/STATE_MACHINE_AUDIT.md](docs/STATE_MACHINE_AUDIT.md): 상태가 남는 흐름을 하나도 빼지 않고 7칸 표로 검수한 기록
- [DECISIONS.md](DECISIONS.md): 설계 결정 기록(ADR)
- [AGENTS.md](AGENTS.md), [CONTRIBUTING.md](CONTRIBUTING.md): 저장소 규칙과 기여 방법

## 라이선스

MIT. Copyright (c) 2026 Seokhwan An. 전문은 [LICENSE](LICENSE)에 있음.

<sub>[귀제비](https://wndi1130-dot.github.io/)가 만들었음</sub>
