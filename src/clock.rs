//! Injectable clock abstraction for deterministic time-dependent logic.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::OnceLock;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

/// Source of wall-clock and monotonic timestamps in milliseconds.
///
/// Injecting [`Clock`] into policy gates, supervisors, and circuit breakers keeps
/// all timeout and recovery transitions 100% deterministic in unit tests.
pub trait Clock: Send + Sync {
    /// Returns the current timestamp in milliseconds since `1970-01-01T00:00:00Z`.
    fn now_ms(&self) -> u64;

    /// Returns a monotonically non-decreasing millisecond value.
    ///
    /// Cooldown and timeout arithmetic must use this clock so that wall-clock
    /// jumps (NTP correction, manual clock changes) cannot extend or skip
    /// deadlines. The default implementation falls back to [`Self::now_ms`],
    /// keeping deterministic test clocks (`FakeClock`) working unchanged.
    fn monotonic_ms(&self) -> u64 {
        self.now_ms()
    }
}

/// Production clock backed by [`SystemTime::now`] plus a process-start
/// [`Instant`] anchor for monotonic elapsed-time measurements.
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemClock;

static MONOTONIC_ANCHOR: OnceLock<Instant> = OnceLock::new();

impl Clock for SystemClock {
    fn now_ms(&self) -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
            .unwrap_or(0)
    }

    fn monotonic_ms(&self) -> u64 {
        let anchor = MONOTONIC_ANCHOR.get_or_init(Instant::now);
        u64::try_from(anchor.elapsed().as_millis()).unwrap_or(u64::MAX)
    }
}

/// Deterministic clock for unit tests and reproducible evaluations.
#[derive(Debug)]
pub struct FakeClock {
    now: AtomicU64,
}

impl FakeClock {
    /// Creates a new fake clock initialized at `initial_ms`.
    pub const fn new(initial_ms: u64) -> Self {
        Self {
            now: AtomicU64::new(initial_ms),
        }
    }

    /// Advances the clock forward by `delta_ms` using saturating addition.
    pub fn advance_ms(&self, delta_ms: u64) -> u64 {
        let mut current = self.now.load(Ordering::SeqCst);
        loop {
            let next = current.saturating_add(delta_ms);
            match self
                .now
                .compare_exchange(current, next, Ordering::SeqCst, Ordering::SeqCst)
            {
                Ok(_) => return next,
                Err(observed) => current = observed,
            }
        }
    }

    /// Sets the clock to an exact timestamp in milliseconds.
    pub fn set_ms(&self, value_ms: u64) {
        self.now.store(value_ms, Ordering::SeqCst);
    }
}

impl Clock for FakeClock {
    fn now_ms(&self) -> u64 {
        self.now.load(Ordering::SeqCst)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fake_clock_advances_and_sets_deterministically() {
        let clock = FakeClock::new(1_000);
        assert_eq!(clock.now_ms(), 1_000);
        assert_eq!(clock.advance_ms(250), 1_250);
        assert_eq!(clock.now_ms(), 1_250);
        clock.set_ms(9_999);
        assert_eq!(clock.now_ms(), 9_999);
    }

    #[test]
    fn system_clock_returns_nonzero_epoch_ms() {
        let clock = SystemClock;
        assert!(clock.now_ms() > 1_700_000_000_000);
    }

    #[test]
    fn monotonic_clock_never_decreases_while_wall_clock_may() {
        let clock = SystemClock;
        let first = clock.monotonic_ms();
        let second = clock.monotonic_ms();
        assert!(second >= first);

        // FakeClock keeps deterministic behavior by inheriting `now_ms`.
        let fake = FakeClock::new(5_000);
        assert_eq!(fake.monotonic_ms(), 5_000);
        fake.advance_ms(750);
        assert_eq!(fake.monotonic_ms(), 5_750);
    }
}
