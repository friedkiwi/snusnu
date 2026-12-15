package rws

import (
	"strings"
	"testing"
	"time"
)

// IBM i's default recovery limit (QCMNRCYLMT 2 5) posts CPA58D1 at the
// third controller failure within 5 minutes of the first. The limit holds
// attempts after the second until that interval has passed.
func TestHostRecoveryLimitHoldsAfterTheSecondLoss(t *testing.T) {
	var l HostRecoveryLimit
	t0 := time.Unix(1000, 0)
	if until := l.Lost(t0); !until.IsZero() {
		t.Fatalf("held after one loss until %s", until)
	}
	want := t0.Add(RecoveryLimitInterval + recoveryLimitMargin)
	if until := l.Lost(t0.Add(2 * time.Minute)); !until.Equal(want) {
		t.Fatalf("second loss holds until %s, want %s", until, want)
	}
	if until := l.HoldUntil(want.Add(-time.Second)); !until.Equal(want) {
		t.Fatalf("hold before its end: %s", until)
	}
	if until := l.HoldUntil(want); !until.IsZero() {
		t.Fatalf("hold after its end: %s", until)
	}
	// A loss after the interval starts a new one.
	if until := l.Lost(want); !until.IsZero() {
		t.Fatalf("first loss of a new interval held until %s", until)
	}
	// Two losses further apart than the interval never hold.
	var apart HostRecoveryLimit
	apart.Lost(t0)
	if until := apart.Lost(t0.Add(RecoveryLimitInterval)); !until.IsZero() {
		t.Fatalf("losses an interval apart held until %s", until)
	}
}

// A lost established controller conversation counts against the limit
// the controller shares with its predecessors: the second within the
// interval delays the re-BIND past it instead of firstRetryDelay.
func TestLostConversationRetryWaitsForTheRecoveryInterval(t *testing.T) {
	trace, steps := sessionTrace(t, "v5r4_llc_minimal.txt")
	roles := sessionRoles(t, trace)
	order := make([]int, len(trace))
	for i := range order {
		order[i] = i
	}
	var controller Session
	for s, r := range roles {
		if r == roleController {
			controller = s
		}
	}
	for _, earlier := range []bool{false, true} {
		c, _ := replaySessions(t, "minimal", steps, trace, order[:len(trace)-2])
		if c.psid != psidDone || c.Phase() != ControllerActive {
			t.Fatalf("not established: phase=%s", c.Phase())
		}
		now := c.cfg.Now()
		var notes []string
		c.cfg.Notef = func(format string, args ...any) { notes = append(notes, format) }
		if earlier {
			c.cfg.RecoveryLimit.Lost(now.Add(-time.Minute))
		}
		if _, err := c.SessionEnded(controller); err != nil || c.Phase() != AwaitControllerRetry {
			t.Fatalf("controller lost: %v phase=%s", err, c.Phase())
		}
		want := now.Add(firstRetryDelay)
		if earlier {
			want = now.Add(-time.Minute).Add(RecoveryLimitInterval + recoveryLimitMargin)
		}
		if !c.retryAt.Equal(want) {
			t.Fatalf("earlier loss %t: retry at %s, want %s", earlier, c.retryAt.Sub(now), want.Sub(now))
		}
		held := strings.Contains(strings.Join(notes, "\n"), "CPA58D1")
		if held != earlier {
			t.Fatalf("earlier loss %t: notes %q", earlier, notes)
		}
	}
}
