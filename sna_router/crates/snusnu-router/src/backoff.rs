//! Reconnect and retry delays shared by every runtime.
//!
//! Transient failures use capped exponential backoff with full jitter: the
//! n-th consecutive failure waits a uniformly random time in
//! `[floor, min(cap, base * 2^n)]`, so many routers that lost the same
//! concentrator do not reconnect in lockstep. A rejected connection (HTTP
//! 400/401/403/426, TLS validation failure, administrative close code) waits
//! a long, jittered delay instead, because only an operator can fix it.

use std::{
    collections::hash_map::RandomState,
    hash::{BuildHasher, Hasher},
    io,
    time::Duration,
};
use transport_ws::RetryClass;

/// Lower bound for any jittered delay, so a zero draw cannot spin.
const FLOOR: Duration = Duration::from_millis(100);
pub(crate) const CONNECT_BASE: Duration = Duration::from_millis(500);
pub(crate) const CONNECT_CAP: Duration = Duration::from_secs(30);
pub(crate) const REJECTED_MIN: Duration = Duration::from_secs(5 * 60);
pub(crate) const REJECTED_MAX: Duration = Duration::from_secs(10 * 60);

/// A uniformly distributed duration in `[low, high]`.
pub(crate) fn jitter(low: Duration, high: Duration) -> Duration {
    if high <= low {
        return low;
    }
    let span = (high - low).as_micros() as u64;
    let mut hasher = RandomState::new().build_hasher();
    hasher.write_u64(span);
    low + Duration::from_micros(hasher.finish() % (span + 1))
}

#[derive(Clone, Debug)]
pub(crate) struct Backoff {
    base: Duration,
    cap: Duration,
    failures: u32,
}

impl Backoff {
    pub(crate) const fn new(base: Duration, cap: Duration) -> Self {
        Self {
            base,
            cap,
            failures: 0,
        }
    }

    /// The concentrator reconnect policy.
    pub(crate) const fn connection() -> Self {
        Self::new(CONNECT_BASE, CONNECT_CAP)
    }

    pub(crate) fn reset(&mut self) {
        self.failures = 0;
    }

    /// Upper bound of the next transient delay, before jitter.
    pub(crate) fn ceiling(&self) -> Duration {
        self.base
            .saturating_mul(1u32 << self.failures.min(16))
            .min(self.cap)
            .max(FLOOR)
    }

    /// Delay before the next attempt after a failure of this class.
    pub(crate) fn next_delay(&mut self, class: RetryClass) -> Duration {
        match class {
            RetryClass::Transient => {
                let ceiling = self.ceiling();
                self.failures = self.failures.saturating_add(1);
                jitter(FLOOR.min(ceiling), ceiling)
            }
            RetryClass::Rejected | RetryClass::Fatal => jitter(REJECTED_MIN, REJECTED_MAX),
        }
    }
}

/// Classify an error from a WebSocket connection. Errors that do not come
/// from the transport (local protocol checks, I/O on local links) are
/// treated as transient for the connection: the next attempt starts fresh.
pub(crate) fn classify(error: &io::Error) -> RetryClass {
    error
        .get_ref()
        .and_then(|source| source.downcast_ref::<transport_ws::Error>())
        .map_or(RetryClass::Transient, transport_ws::Error::retry_class)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn transient_delays_stay_within_full_jitter_bounds_and_cap() {
        let mut backoff = Backoff::new(Duration::from_millis(500), Duration::from_secs(30));
        let mut ceilings = Vec::new();
        for _ in 0..12 {
            let ceiling = backoff.ceiling();
            ceilings.push(ceiling);
            let delay = backoff.next_delay(RetryClass::Transient);
            assert!(delay >= FLOOR.min(ceiling), "{delay:?} < floor");
            assert!(delay <= ceiling, "{delay:?} > {ceiling:?}");
        }
        assert_eq!(ceilings[0], Duration::from_millis(500));
        assert_eq!(ceilings[1], Duration::from_secs(1));
        assert_eq!(ceilings[2], Duration::from_secs(2));
        assert_eq!(*ceilings.last().unwrap(), Duration::from_secs(30));
        backoff.reset();
        assert_eq!(backoff.ceiling(), Duration::from_millis(500));
    }

    #[test]
    fn jitter_spreads_draws_across_the_range() {
        let low = Duration::from_millis(100);
        let high = Duration::from_secs(30);
        let draws = (0..200).map(|_| jitter(low, high)).collect::<Vec<_>>();
        assert!(draws.iter().all(|draw| (low..=high).contains(draw)));
        assert!(draws.iter().any(|draw| *draw < Duration::from_secs(10)));
        assert!(draws.iter().any(|draw| *draw > Duration::from_secs(20)));
    }

    #[test]
    fn rejected_connections_wait_five_to_ten_minutes() {
        let mut backoff = Backoff::connection();
        for _ in 0..50 {
            let delay = backoff.next_delay(RetryClass::Rejected);
            assert!((REJECTED_MIN..=REJECTED_MAX).contains(&delay), "{delay:?}");
        }
        assert_eq!(backoff.ceiling(), CONNECT_BASE);
    }

    #[test]
    fn classifies_wrapped_transport_errors() {
        let rejected = io::Error::other(transport_ws::Error::Closed {
            code: 4003,
            reason: "revoked".into(),
        });
        assert_eq!(classify(&rejected), RetryClass::Rejected);
        let timeout = io::Error::other(transport_ws::Error::Timeout("write"));
        assert_eq!(classify(&timeout), RetryClass::Transient);
        assert_eq!(
            classify(&io::Error::other(transport_ws::Error::InvalidUrl)),
            RetryClass::Fatal
        );
        assert_eq!(
            classify(&io::Error::new(io::ErrorKind::InvalidData, "local")),
            RetryClass::Transient
        );
    }
}
