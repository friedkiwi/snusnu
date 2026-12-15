//! Graceful shutdown on SIGTERM or SIGINT.
//!
//! The first SIGTERM or SIGINT sets `STOP`. Runtimes that carry sessions then end
//! them in the architected order before they return, within `GRACE`:
//! UNBIND every session, deactivate the RTP connections (orderly, then
//! forced), take the links down, and close the concentrator connection.
//! A watchdog exits the process if the whole stop, teardown included,
//! takes longer than `GRACE` plus a margin. A second SIGTERM or SIGINT
//! exits at once.
//!
//! SIGHUP also stops the router gracefully but never exits at once: under
//! `sudo` with `use_pty`, a Ctrl-C that also ends the log pipe (`| tee`)
//! makes `sudo` hang up the router's terminal right after relaying the
//! SIGINT.
//!
//! Only the watchdog thread takes these signals. A handler that ran on a
//! worker thread would interrupt its socket calls: reads and writes with a
//! timeout fail with `EINTR` even under `SA_RESTART`, and the concentrator
//! connection would be dropped as broken instead of drained.

use std::{
    sync::{
        atomic::{AtomicU32, Ordering},
        mpsc,
    },
    thread,
    time::{Duration, Instant},
};

use crate::STOP;

/// The whole graceful shutdown, from the first signal to the exit.
pub(crate) const GRACE: Duration = Duration::from_secs(5);
/// Until then, sessions end and RTP connections deactivate in the orderly
/// way (SV40-1018 1.8.2.3.2); after it, the connections left are forced
/// down (1.8.2.3.3).
pub(crate) const ORDERLY: Duration = Duration::from_millis(3_000);
/// Until then, forced deactivations wait for their acknowledgements; then
/// the links go down.
pub(crate) const FORCED: Duration = Duration::from_millis(4_000);
/// Past `GRACE`, the watchdog ends the process whatever the runtime does.
const HARD_EXIT: Duration = Duration::from_secs(1);
/// Signals this soon after the first are taken as the same request: a
/// terminal Ctrl-C reaches both `sudo` and the router, and `sudo` relays
/// its own copy.
const DEBOUNCE: Duration = Duration::from_millis(300);

static SIGNALS: AtomicU32 = AtomicU32::new(0);
static HANGUPS: AtomicU32 = AtomicU32::new(0);

/// SIGTERM and SIGINT handler: only async-signal-safe atomic stores.
extern "C" fn on_signal(_: i32) {
    SIGNALS.fetch_add(1, Ordering::Relaxed);
    STOP.store(true, Ordering::Relaxed);
}

/// SIGHUP handler: a graceful stop that a later signal does not hurry.
extern "C" fn on_hangup(_: i32) {
    HANGUPS.fetch_add(1, Ordering::Relaxed);
    STOP.store(true, Ordering::Relaxed);
}

/// Install the stop signal handlers and the watchdog. Call it before the
/// router starts other threads: they inherit the mask that keeps the
/// signals off them.
pub(crate) fn install() {
    let masked = signals::block();
    // SAFETY: the handlers only store to atomics.
    unsafe {
        signals::handle(signals::SIGHUP, on_hangup);
        signals::handle(signals::SIGINT, on_signal);
        signals::handle(signals::SIGTERM, on_signal);
    }
    if !start_watchdog(masked) && masked {
        signals::unblock();
    }
}

/// Watch for signals: after the first, exit when a later one arrives or
/// when the stop overruns its bound. The bound covers the whole stop, the
/// teardown after "graceful shutdown complete" included, so the watchdog
/// never waits for anything the router's other threads can hold up: its
/// log lines go out on threads of their own, and it exits with `_exit`.
fn start_watchdog(masked: bool) -> bool {
    let spawned = thread::Builder::new()
        .name("shutdown-watchdog".into())
        .spawn(move || {
            if masked {
                signals::unblock();
            }
            while SIGNALS.load(Ordering::Relaxed) == 0 && HANGUPS.load(Ordering::Relaxed) == 0 {
                thread::sleep(Duration::from_millis(20));
            }
            let first = Instant::now();
            log_detached(|| {
                tracing::info!(
                    grace_ms = GRACE.as_millis(),
                    "stop requested; ending sessions (a second signal exits at once)"
                )
            });
            thread::sleep(DEBOUNCE);
            let seen = SIGNALS.load(Ordering::Relaxed);
            loop {
                if SIGNALS.load(Ordering::Relaxed) > seen {
                    exit_now(|| {
                        tracing::warn!("second stop signal; exiting without ending sessions")
                    });
                }
                if first.elapsed() >= GRACE + HARD_EXIT {
                    exit_now(|| {
                        tracing::warn!(
                            grace_ms = GRACE.as_millis(),
                            "graceful shutdown overran its bound; exiting"
                        )
                    });
                }
                thread::sleep(Duration::from_millis(20));
            }
        });
    if let Err(error) = &spawned {
        tracing::warn!(error = %error, "shutdown watchdog unavailable");
    }
    spawned.is_ok()
}

/// How long an exit waits for its log line.
const LOG_WAIT: Duration = Duration::from_millis(200);

/// Log on a thread of its own. A log write can block: a full pipe when the
/// reader of the log went away, a file system under write-back pressure.
/// The receiver reports when the line is out.
fn log_detached(log: impl FnOnce() + Send + 'static) -> mpsc::Receiver<()> {
    let (done, written) = mpsc::channel();
    // A failed spawn drops `done`: the line is lost and nobody waits.
    let _ = thread::Builder::new()
        .name("shutdown-log".into())
        .spawn(move || {
            signals::block();
            log();
            let _ = done.send(());
        });
    written
}

/// Log `why`, waiting at most `LOG_WAIT` for it, then end the process.
/// `_exit` neither runs exit handlers nor waits for a thread that is
/// already in `exit` (Rust's `process::exit` waits for it), and threads
/// stuck in a write or a socket call are ended with the process.
fn exit_now(why: impl FnOnce() + Send + 'static) -> ! {
    let _ = log_detached(why).recv_timeout(LOG_WAIT);
    #[cfg(unix)]
    // SAFETY: `_exit` takes no pointers and does not return.
    unsafe {
        libc::_exit(1)
    }
    #[cfg(not(unix))]
    std::process::exit(1)
}

/// POSIX signal handling: `sigaction` and `pthread_sigmask`, through the
/// `libc` crate for each platform's `sigset_t` and constants.
#[cfg(unix)]
mod signals {
    use std::os::raw::c_int;

    pub(super) use libc::{SIGHUP, SIGINT, SIGTERM};

    pub(super) unsafe fn handle(sig: c_int, handler: extern "C" fn(c_int)) {
        // SAFETY: an all-zero `sigaction` is valid, the mask is set before
        // use, and the caller passes an async-signal-safe handler.
        unsafe {
            let mut action: libc::sigaction = std::mem::zeroed();
            action.sa_sigaction = handler as libc::sighandler_t;
            action.sa_flags = libc::SA_RESTART;
            libc::sigemptyset(&mut action.sa_mask);
            libc::sigaction(sig, &action, std::ptr::null_mut());
        }
    }

    fn mask(how: c_int) -> bool {
        // SAFETY: `set` is a valid, writable sigset_t, initialised by
        // sigemptyset before use.
        unsafe {
            let mut set: libc::sigset_t = std::mem::zeroed();
            libc::sigemptyset(&mut set);
            for sig in [SIGHUP, SIGINT, SIGTERM] {
                libc::sigaddset(&mut set, sig);
            }
            libc::pthread_sigmask(how, &set, std::ptr::null_mut()) == 0
        }
    }

    /// Keep the stop signals off the calling thread and the threads it
    /// starts from now on.
    pub(super) fn block() -> bool {
        mask(libc::SIG_BLOCK)
    }

    pub(super) fn unblock() {
        mask(libc::SIG_UNBLOCK);
    }
}

#[cfg(not(unix))]
mod signals {
    use std::os::raw::c_int;

    pub(super) const SIGHUP: c_int = 1;
    pub(super) const SIGINT: c_int = 2;
    pub(super) const SIGTERM: c_int = 15;

    pub(super) unsafe fn handle(_: c_int, _: extern "C" fn(c_int)) {}

    pub(super) fn block() -> bool {
        false
    }

    pub(super) fn unblock() {}
}

/// Where a graceful shutdown is, by the time since it began.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Stage {
    /// End sessions; deactivate RTP connections in the orderly way.
    Orderly,
    /// Force the RTP connections left down and wait for the acks.
    Forced,
    /// Take the links down and return.
    Done,
}

/// The timeline of one graceful shutdown.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Drain {
    started: Instant,
}

impl Drain {
    pub(crate) fn start() -> Self {
        Self::started_at(Instant::now())
    }

    pub(crate) fn started_at(started: Instant) -> Self {
        Self { started }
    }

    pub(crate) fn stage(&self, now: Instant) -> Stage {
        let elapsed = now.saturating_duration_since(self.started);
        if elapsed < ORDERLY {
            Stage::Orderly
        } else if elapsed < FORCED {
            Stage::Forced
        } else {
            Stage::Done
        }
    }

    pub(crate) fn elapsed(&self) -> Duration {
        self.started.elapsed()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stages_follow_the_bound() {
        let start = Instant::now();
        let drain = Drain::started_at(start);
        assert_eq!(drain.stage(start), Stage::Orderly);
        assert_eq!(drain.stage(start + ORDERLY), Stage::Forced);
        assert_eq!(drain.stage(start + FORCED), Stage::Done);
        assert!(FORCED < GRACE);
    }
}
