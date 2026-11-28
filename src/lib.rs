//! # `agent-harness`
//!
//! A zero-unsafe, minimal-dependency Rust runtime harness for autonomous coding
//! agents, combining:
//!
//! - [`policy`]: Fail-closed PreToolUse / PostToolUse hook evaluation implementing
//!   five production guardrails (secret redaction, shell footguns, 4-state artifact
//!   open gate, per-task egress budgets, and hard-blocked language policy).
//! - [`supervisor`]: Cross-platform worker lifecycle supervisor with RAM headroom
//!   admission control, `(PID, started_at, command_fingerprint)` identity verification,
//!   bounded wall-clock/idle timeout racing, `kill()` + `wait()` reaping, and atomic
//!   temp-file-to-rename state persistence.
//! - [`router`]: Multi-model fallback router with per-provider circuit breakers,
//!   automatic credit-depletion failover, and SHA-256 routing receipts.
//! - [`evals`]: Reproducible evaluation (`pass@k`, `pass^k`) and microbenchmark runner.

pub mod clock;
pub mod error;
pub mod evals;
pub mod hash;
pub mod policy;
pub mod router;
pub mod supervisor;

pub use clock::{Clock, FakeClock, SystemClock};
pub use error::{HarnessError, Result};
