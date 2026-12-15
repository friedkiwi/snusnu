package rws

import (
	"sync"
	"time"
)

// IBM i counts each failure of the 5494 controller description as a
// second-level error (Communications Management, "Second-level error
// recovery"). CRTCTLRWS defaults to CMNRCYLMT(2 5): the third failure within
// 5 minutes of the first posts the inquiry CPA58D1 (Controller failed, reply
// C G R) and refuses the controller conversation (D822 status X'8909') until
// an operator answers it. Reply G restarts the count; reply R allows a single
// further attempt, so the next loss, however much later, posts CPA58D1 again.
// CMNRCYLMT(1 0) recovers without limit and never asks.
//
// The 5494 cannot end its controller conversation in a way IBM i sees as
// orderly: in the lab a controller session ended by the 5494's own UNBIND
// X'01' (normal end) was logged as "Controller failed. Automatic recovery
// started." like a reset circuit. Every lost conversation counts.
// HostRecoveryLimit keeps the controller from reaching the default limit's
// third failure: after RecoveryLimitCount losses within
// RecoveryLimitInterval it holds new attempts until the interval that
// started with the first one has passed, so the next loss starts a new
// interval.
const (
	RecoveryLimitCount    = 2
	RecoveryLimitInterval = 5 * time.Minute
	// recoveryLimitMargin covers clock skew and IBM i's own detection
	// delay at the interval's end.
	recoveryLimitMargin = 15 * time.Second
)

// HostRecoveryLimit tracks the losses of established controller
// conversations toward one IBM i controller description. One value may be
// shared by the successive controllers of an embedding service; it is safe
// for concurrent use.
type HostRecoveryLimit struct {
	mu    sync.Mutex
	start time.Time // first loss of the current interval
	count int
}

// Lost records the loss of an established controller conversation at now
// and returns when attempts may start again (zero while not held).
func (l *HostRecoveryLimit) Lost(now time.Time) time.Time {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.start.IsZero() || !now.Before(l.start.Add(RecoveryLimitInterval)) {
		l.start, l.count = now, 0
	}
	l.count++
	return l.holdLocked(now)
}

// HoldUntil returns when attempts may start again, or zero while they are
// not held.
func (l *HostRecoveryLimit) HoldUntil(now time.Time) time.Time {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.holdLocked(now)
}

func (l *HostRecoveryLimit) holdLocked(now time.Time) time.Time {
	if l.count < RecoveryLimitCount {
		return time.Time{}
	}
	until := l.start.Add(RecoveryLimitInterval + recoveryLimitMargin)
	if !now.Before(until) {
		return time.Time{}
	}
	return until
}
