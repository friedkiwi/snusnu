//! Rate-limited logging for events a remote party can trigger at will, such
//! as junk datagrams or packets from an unconfigured peer. Each call site
//! owns one limiter: the first event is logged at once, later events at most
//! once per interval, and each emitted line carries the number of events
//! suppressed since the previous line plus the running total.

use std::{
    sync::{
        atomic::{AtomicU64, Ordering},
        OnceLock,
    },
    time::{Duration, Instant},
};

pub(crate) const LOG_INTERVAL: Duration = Duration::from_secs(10);

/// What a caller logs when [`LogLimiter::check`] lets an event through.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Emit {
    /// Events at this site that were not logged since the previous line.
    pub(crate) suppressed: u64,
    /// Events at this site since the process started, this one included.
    pub(crate) total: u64,
}

pub(crate) struct LogLimiter {
    interval_ms: u64,
    /// Milliseconds since `epoch()` when the next line may be emitted; zero
    /// means no line has been emitted yet.
    next_ms: AtomicU64,
    total: AtomicU64,
    suppressed: AtomicU64,
}

fn epoch() -> Instant {
    static EPOCH: OnceLock<Instant> = OnceLock::new();
    *EPOCH.get_or_init(Instant::now)
}

impl LogLimiter {
    pub(crate) const fn new(interval: Duration) -> Self {
        Self {
            interval_ms: interval.as_millis() as u64,
            next_ms: AtomicU64::new(0),
            total: AtomicU64::new(0),
            suppressed: AtomicU64::new(0),
        }
    }

    pub(crate) fn check(&self) -> Option<Emit> {
        self.check_at(epoch().elapsed().as_millis() as u64 + 1)
    }

    fn check_at(&self, now_ms: u64) -> Option<Emit> {
        let total = self.total.fetch_add(1, Ordering::Relaxed) + 1;
        let next = self.next_ms.load(Ordering::Relaxed);
        if next != 0 && now_ms < next {
            self.suppressed.fetch_add(1, Ordering::Relaxed);
            return None;
        }
        if self
            .next_ms
            .compare_exchange(
                next,
                now_ms + self.interval_ms,
                Ordering::Relaxed,
                Ordering::Relaxed,
            )
            .is_err()
        {
            self.suppressed.fetch_add(1, Ordering::Relaxed);
            return None;
        }
        Some(Emit {
            suppressed: self.suppressed.swap(0, Ordering::Relaxed),
            total,
        })
    }
}

/// `warn!` at most once per [`LOG_INTERVAL`] for this call site.
macro_rules! warn_limited {
    ($($arg:tt)+) => {{
        static LIMITER: $crate::log_limit::LogLimiter =
            $crate::log_limit::LogLimiter::new($crate::log_limit::LOG_INTERVAL);
        if let Some(emit) = LIMITER.check() {
            tracing::warn!(suppressed = emit.suppressed, total = emit.total, $($arg)+);
        }
    }};
}

/// `debug!` at most once per [`LOG_INTERVAL`] for this call site.
macro_rules! debug_limited {
    ($($arg:tt)+) => {{
        static LIMITER: $crate::log_limit::LogLimiter =
            $crate::log_limit::LogLimiter::new($crate::log_limit::LOG_INTERVAL);
        if let Some(emit) = LIMITER.check() {
            tracing::debug!(suppressed = emit.suppressed, total = emit.total, $($arg)+);
        }
    }};
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn first_event_logs_then_one_line_per_interval_with_counts() {
        let limiter = LogLimiter::new(Duration::from_millis(1000));
        assert_eq!(
            limiter.check_at(1),
            Some(Emit {
                suppressed: 0,
                total: 1
            })
        );
        for now in 2..500 {
            assert!(limiter.check_at(now).is_none());
        }
        assert_eq!(
            limiter.check_at(1001),
            Some(Emit {
                suppressed: 498,
                total: 500
            })
        );
        assert!(limiter.check_at(1500).is_none());
    }

    #[test]
    fn macros_compile_with_fields() {
        for _ in 0..3 {
            warn_limited!(peer = "192.0.2.1", "test junk datagram discarded");
            debug_limited!(kind = 7, "test unknown message ignored");
        }
    }
}
