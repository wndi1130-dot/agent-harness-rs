//! Structured error types returned across `agent-harness` modules.

use std::fmt;
use std::io;

/// Unified error type for all library operations.
///
/// Library code never panics on operational failures; every recoverable or
/// fail-closed condition is surfaced as a [`HarnessError`].
#[derive(Debug)]
pub enum HarnessError {
    /// Filesystem or process I/O failure.
    Io {
        /// Short description of the operation that failed.
        context: String,
        /// Underlying OS I/O error.
        source: io::Error,
    },
    /// JSON serialization or deserialization failure.
    Json {
        /// Short description of the payload being parsed or serialized.
        context: String,
        /// Underlying `serde_json` error.
        source: serde_json::Error,
    },
    /// Invalid configuration, argument, or domain invariant violation.
    InvalidInput(String),
    /// Requested state transition is not permitted by the state machine.
    InvalidTransition {
        /// Current state label.
        from: String,
        /// Attempted target state label.
        to: String,
        /// Human-readable reason why the transition is disallowed.
        reason: String,
    },
    /// External process could not be spawned, inspected, or terminated safely.
    Process(String),
    /// All candidate model providers are unavailable or exhausted.
    RoutingExhausted(String),
    /// Internal synchronization lock was poisoned.
    LockPoisoned(String),
}

impl HarnessError {
    /// Wraps an [`io::Error`] with contextual information.
    pub fn io(context: impl Into<String>, source: io::Error) -> Self {
        Self::Io {
            context: context.into(),
            source,
        }
    }

    /// Wraps a [`serde_json::Error`] with contextual information.
    pub fn json(context: impl Into<String>, source: serde_json::Error) -> Self {
        Self::Json {
            context: context.into(),
            source,
        }
    }
}

impl fmt::Display for HarnessError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io { context, source } => write!(f, "I/O error ({context}): {source}"),
            Self::Json { context, source } => write!(f, "JSON error ({context}): {source}"),
            Self::InvalidInput(msg) => write!(f, "invalid input: {msg}"),
            Self::InvalidTransition { from, to, reason } => {
                write!(f, "invalid transition {from} -> {to}: {reason}")
            }
            Self::Process(msg) => write!(f, "process error: {msg}"),
            Self::RoutingExhausted(msg) => write!(f, "routing exhausted: {msg}"),
            Self::LockPoisoned(msg) => write!(f, "lock poisoned: {msg}"),
        }
    }
}

impl std::error::Error for HarnessError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io { source, .. } => Some(source),
            Self::Json { source, .. } => Some(source),
            _ => None,
        }
    }
}

/// Convenience result alias used throughout the crate.
pub type Result<T> = std::result::Result<T, HarnessError>;
