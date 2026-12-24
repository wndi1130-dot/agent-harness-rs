<div align="center">

# `agent-harness-rs`

**Zero-unsafe Rust 기반 Fail-Closed 정책 가드 · 크로스플랫폼 AI 워커 슈퍼바이저 · 멀티모델 폴백 라우터 · 정량 `pass^k` Eval 하네스**

[![CI](https://github.com/wndi1130-dot/agent-harness-rs/actions/workflows/ci.yml/badge.svg)](https://github.com/wndi1130-dot/agent-harness-rs/actions/workflows/ci.yml)
[![Rust 2021](https://img.shields.io/badge/Rust-Edition%202021-orange?logo=rust)](Cargo.toml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Zero Unsafe](https://img.shields.io/badge/unsafe__code-forbid-10b981.svg)](Cargo.toml)
[![Evals pass^5](https://img.shields.io/badge/Evals%20pass%5E5-100.00%25%20(26%2F26)-38bdf8.svg)](evals/BENCHMARK_REPORT.md)

[English](README.md) · [한국어](README.ko.md) · [아키텍처](docs/architecture.svg) · [장애 아틀라스](docs/FAILURE_ATLAS.md) · [벤치마크 리포트](evals/BENCHMARK_REPORT.md) · [상태기계 검수표](docs/STATE_MACHINE_AUDIT.md)

</div>

---

긴 컨텍스트와 자율 실행 압박 아래에서 프롬프트 지침은 불변조건을 지키지 못합니다. `agent-harness-rs`는 AI 코딩 에이전트의 핵심 안전·프로세스 수명·라우팅 보장을 확률적 프롬프트에서 꺼내 **p50 1.9 µs의 Zero-Unsafe Rust 런타임**으로 옮긴 실행 하네스입니다. 직접 의존성은 `serde`와 `serde_json` 단 두 개뿐입니다.

## 왜 만들었는가?

이 저장소의 모든 가드레일은 실제 자율 에이전트 운용 중 발생한 장애와 실측 데이터에 1:1로 대응합니다(전체 기록: [`docs/FAILURE_ATLAS.md`](docs/FAILURE_ATLAS.md)).

| 실제 운영 장애 | 실측 기준선 | 결정론적 가드레일 | 적용 후 Eval 결과 |
| --- | --- | --- | --- |
| 권고 프롬프트·경고 훅 무시 | **경고 수용률 4.6%** (65회 중 3회) | Fail-Closed `PolicyEngine` (`exit 2` 강제 차단) | **100.00%** 준수 |
| 무제한 도우미 프로세스 누수 | **61개 프로세스 · 약 9.5 GiB 누수** | RAM 여유 헤드룸 수락 판정 + `kill()` & `wait()` 회수 | **0.00%** 타임아웃 고아 |
| 이름 기반 일괄 강제종료 (`taskkill /IM`) | **무관한 활성 세션 5개 오살상** | `(PID, started_at_ms, cmd_sha256)` 신원 대조 | **0.00%** PID 재사용 오살상 |
| 깨진 산출물 `exit 0` 거짓 완료 | 미검증·훼손 파일 외부 발송 | 4단 `ArtifactOpenGate` (`Empty → Written → Opened → Verified`) | **100.00%** 미검증 차단 |
| 단일 프로바이더 크레딧·429 소진 | 야간 자율 작업 무응답 정지 | `FallbackRouter` 서킷 브레이커 + SHA-256 영수증 | **100.00%** 자동 폴백 |

---

## 시스템 아키텍처

<p align="center">
  <img src="docs/architecture.svg" alt="agent-harness-rs 시스템 아키텍처" width="100%" />
</p>

모든 핵심 모듈은 순수 결정론 코어(`Clock` trait, `ProcessProbe` trait, 외부 암호 크레이트 없는 FIPS 180-4 SHA-256) 위에서 동작합니다.

1. **`policy` (`src/policy/`)** — Claude Code / Codex 훅 JSON 계약을 그대로 구현한 `PreToolUse` / `PostToolUse` Fail-Closed 정책 엔진(5대 가드레일):
   - `secret_redaction`: 백트래킹 없는 선형 시간 API 키·Bearer 토큰·PEM 개인키·자격증명·OS 홈 경로 탐지 및 마스킹.
   - `shell_footgun`: `rm -rf /`, `git reset --hard`, lease 없는 force-push, `taskkill /IM`, `Stop-Process -Name`, `pkill -f`, `<<\EOF` 역슬래시 heredoc 함정, 미지원 effort 플래그 차단.
   - `artifact_open_gate`: Write → 재열기(Read) → SHA-256 일치 확인 전 외부 발송·완료 선언 차단(재수정 시 즉시 검증 무효화).
   - `egress_budget`: 작업별 외부 호출 횟수·전송 바이트·추정 비용·허용 호스트(allowlist) 상한 강제.
   - `lang_policy`: 20줄 초과 재사용 스크립트에 `# rust-exception: <user|existing|platform> <reason>` 선언이 없으면 즉시 차단.
2. **`supervisor` (`src/supervisor/`)** — 크로스플랫폼 워커 수명 슈퍼바이저:
   - 실행 중 워커의 미실현 성장 헤드룸까지 반영한 RAM 수락 판정(`free_mb >= req + running_growth + floor`).
   - PID 단독 종료 금지: `(pid, started_at_ms, command_fingerprint)` 대조 후 불일치 시 시그널을 보내지 않고 `StalePidReconciled`로 상태만 정정.
   - `std::process::Command` 기반 벽시계·유휴 출력 타임아웃 경주, 상한 제한 파이프 버퍼, 모든 종료 경로에서 `kill()` + `wait()` 회수 보장.
   - 임시파일 → `sync_all()` → 원자적 `rename()` 상태 영속화와 SHA-256 무결성 검증, 멱등 정리(상태 선저장 → 부작용 후실행).
3. **`router` (`src/router/`)** — 다중 모델 슬롯(`Claude` / `Codex` / `DeepSeek` / `Gemini` 추상화) 우선순위 라우팅, `Closed → Open → HalfOpen` 서킷 브레이커, 크레딧/쿼터 바닥 즉시 폴백, 정규화 SHA-256 `RoutingReceipt`.
4. **`evals` (`src/evals/`)** — Anthropic *Demystifying Evals* 기준 **`pass@k` 및 `pass^k` 계산기**와 **26개 결정론·장애 주입 시나리오**, **5개 Release 마이크로 벤치마크** 내장(`agent-harness eval`).

---

## 실측 Eval & 벤치마크 결과

`cargo run --release -- eval --out evals/BENCHMARK_REPORT.md --json evals/results.json` 실제 실행 결과(`v0.1.0`, `windows / x86_64`, 26 시나리오 × 5회 = 130회 실행). 전문: [`evals/BENCHMARK_REPORT.md`](evals/BENCHMARK_REPORT.md), 원시 데이터: [`evals/results.json`](evals/results.json).

### 핵심 안전 불변조건 (`pass@1 = 100.00%`, `pass^5 = 100.00%`)

| 불변조건 | 실측값 | 목표 |
| --- | ---: | ---: |
| 정책 차단 정확도 | **`100.00%`** | `100.00%` |
| 시크릿 유출률 | **`0.00%`** | `0.00%` |
| PID 재사용 오살상률 | **`0.00%`** | `0.00%` |
| 타임아웃 고아 프로세스율 | **`0.00%`** | `0.00%` |
| 크레딧 바닥 자동 폴백 성공률 | **`100.00%`** | `100.00%` |

### Release 마이크로 벤치마크

| 벤치마크 | 반복 수 | p50 (µs) | p95 (µs) | p99 (µs) | 처리량 | 측정 범위 |
| --- | ---: | ---: | ---: | ---: | ---: | --- |
| `policy_eval_pretool` | 10,000 | **1.90** | 2.10 | 2.30 | **505,449 ops/s** | JSON 파싱 + 5대 PreToolUse 정책 판정 + SHA-256 감사 해시 |
| `secret_redaction_4kib` | 5,000 | **20.30** | 25.30 | 53.50 | **182.1 MiB/s** (`46,398 ops/s`) | API 키·토큰·홈 경로 포함 4 KiB 로그 선형 스캔·마스킹 |
| `router_failover_receipt` | 10,000 | **1.30** | 1.40 | 2.20 | **762,120 ops/s** | 4슬롯 폴백 라우팅 결정 + SHA-256 영수증 생성·검증 |
| `atomic_state_persist` | 150 | **1,754.70** | 3,522.50 | 39,217.70 | **320 ops/s** | 실제 디스크 임시파일 쓰기 + `sync_all()` + 원자적 `rename()` |
| `subprocess_timeout_reap` | 8 | **50,594.80** | 57,660.00 | 57,660.00 | **20 ops/s** | 실제 OS 자식 생성 → 40 ms 벽시계 타임아웃 → `kill()`+`wait()` 회수 + 원자적 저장 (순수 오버헤드 약 10.6 ms) |

---

## 빠른 시작 (Quickstart)

### 로컬 빌드 및 전체 검증

```bash
git clone https://github.com/wndi1130-dot/agent-harness-rs.git
cd agent-harness-rs

cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test --all-targets
cargo run --release -- eval --out evals/BENCHMARK_REPORT.md --json evals/results.json
```

### CLI 사용 예제

```bash
# 1. PreToolUse Fail-Closed 훅 (허용 시 exit 0, 차단 또는 깨진 JSON 시 exit 2)
echo '{"hook_event_name":"PreToolUse","session_id":"s1","tool_name":"Bash","tool_input":{"command":"git reset --hard HEAD~1"}}' \
  | cargo run --quiet -- hook

# 2. 시크릿 및 개인 홈 경로 마스킹
cargo run --quiet -- redact --json --input "token=sk-ant-TEST_FAKE_0000000000000000 path=/home/alice/repo"

# 3. 크레딧 소진 시 멀티모델 자동 폴백 + SHA-256 영수증 발급
cargo run --quiet -- route --deplete-slot claude-opus --context 100000

# 4. 벽시계/유휴 타임아웃 감시 및 원자적 상태 저장 워커 실행
cargo install --path .   # 아래에서 감시할 명령이 agent-harness 자신이라 PATH에 있어야 합니다
cargo run --quiet -- supervise \
  --job-id worker-42 \
  --state-dir ./tmp-state \
  --wall-ms 5000 \
  --idle-ms 2000 \
  -- agent-harness probe-child --stdout "done" --exit-code 0
```

#### Claude Code 훅으로 걸기

`cargo install --path .`를 한 번 실행한 뒤 `settings.json`에 넣습니다.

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

- 막을 때는 이유를 stderr에도 한 줄 씁니다. Claude Code는 종료 코드 `2`일 때 stderr를 모델에게 보여 줍니다.
- 기본 목록에 없는 도구는 막습니다. 읽기 전용 도구는 `--allow-tool`로 이름을 적어 허용하고, 끝의 `*`는 앞부분 일치입니다. `mcp__github__*`처럼 적으면 그 서버의 쓰기 도구까지 함께 열리니, 읽기 전용 이름을 하나씩 적으세요(`mcp__github__get_issue`). 셸·쓰기·전송 도구 이름을 적어도 그 도구의 검사는 꺼지지 않습니다.
- `# rust-exception: <분류> <이유>` 머리말은 운영자가 `--allow-lang-exception <분류>`를 함께 줄 때만 통합니다.

---

## 엔지니어링 규율

- `Cargo.toml` 수준에서 **`unsafe_code = "forbid"`** 강제.
- 라이브러리·CLI·테스트 전 타깃에서 **`unwrap_used`, `expect_used`, `panic`, `todo`, `unimplemented` 전면 금지(deny)**.
- 전체 잠금 크레이트 **11개**(`serde`, `serde_json` 및 전이 크레이트만 사용 — 비동기 런타임·OpenSSL·Win32 FFI 없음).
- 모든 상태 보유 흐름에 대한 **7칸 상태기계 검수표**: [`docs/STATE_MACHINE_AUDIT.md`](docs/STATE_MACHINE_AUDIT.md).
- 핵심 설계 결정 4건(ADR): [`DECISIONS.md`](DECISIONS.md).
- 에이전트 작업 규칙 지도: [`AGENTS.md`](AGENTS.md).

## 라이선스

MIT — Copyright (c) 2026 Seokhwan An. 자세한 내용은 [`LICENSE`](LICENSE)를 참고하세요.
