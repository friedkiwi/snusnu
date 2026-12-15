package rws

import (
	"bytes"
	"fmt"
	"io"
	"testing"
	"time"
)

// IBM i that accepts each new controller conversation (D822 status zero)
// and then ends it at once must not be sent a new Attach every
// firstRetryDelay: only a conversation that lasted provenConversation (or
// carried a print file) restarts the backoff; a shorter one counts as a
// refused attempt, and after maxRefusals the controller stops.
func TestAcceptThenEndBacksOffAndStops(t *testing.T) {
	steps := loadExchange(t, "v5r4_llc_vary_off.txt")
	spool := &testSpool{}
	c, now := newReplay(t, steps, spool)
	c.cfg.Rand = io.MultiReader(bytes.NewReader(randomFrom(t, steps)), bytes.NewReader(bytes.Repeat([]byte{0x5a}, 64)))
	var events []Event
	c.cfg.OnEvent = func(e Event) { events = append(events, e) }
	replay(t, "vary off", c, now, steps)
	if len(spool.files) != 1 || c.Phase() != ControllerActive {
		t.Fatalf("after capture: files=%d phase=%s", len(spool.files), c.Phase())
	}
	receive := func(hexUnit string) [][]byte {
		t.Helper()
		out, err := c.Receive(mustHex(t, hexUnit))
		if err != nil {
			t.Fatalf("%s: %v", hexUnit, err)
		}
		return out
	}
	accept := "2e0002010001039000" + "0006d8220000" // D822, status zero
	end := "2e00020100104b90010400060000"           // LUSTAT 0006, CEB
	// The captured conversation printed a file, so its end (SIGNAL, then
	// LUSTAT with CEB, as on vary-on) is a fresh start.
	receive("2f00020180004b8000c900010001")
	receive(end)
	if c.Phase() != AwaitControllerRetry || c.retryDelay != firstRetryDelay || c.refusals != 0 {
		t.Fatalf("after a proven conversation: phase=%s delay=%s refusals=%d", c.Phase(), c.retryDelay, c.refusals)
	}
	// attach runs the next retry, checking that nothing is sent before it
	// is due, and returns its delay.
	attach := func() time.Duration {
		t.Helper()
		delay := c.retryAt.Sub(*now)
		*now = c.retryAt.Add(-time.Second)
		if out, err := c.Tick(); out != nil || err != nil {
			t.Fatalf("early retry: %x %v", out, err)
		}
		*now = c.retryAt
		out, err := c.Tick()
		if err != nil || len(out) != 1 || c.Phase() != ControllerActive {
			t.Fatalf("re-Attach: %x %v phase=%s", out, err, c.Phase())
		}
		return delay
	}

	// One short conversation, then one that lasts provenConversation: the
	// second restarts the backoff.
	attach()
	receive(accept)
	receive(end)
	if c.retryDelay != 2*firstRetryDelay || c.refusals != 1 {
		t.Fatalf("after a short conversation: delay=%s refusals=%d", c.retryDelay, c.refusals)
	}
	attach()
	receive(accept)
	*now = now.Add(provenConversation)
	if out, err := c.Tick(); out != nil || err != nil || c.retryDelay != 0 || c.refusals != 0 {
		t.Fatalf("proven: %x %v delay=%s refusals=%d", out, err, c.retryDelay, c.refusals)
	}
	receive(end)
	if c.retryDelay != firstRetryDelay || c.refusals != 0 {
		t.Fatalf("after a proven conversation: delay=%s refusals=%d", c.retryDelay, c.refusals)
	}

	// Accept and end, again and again.
	var delays []time.Duration
	for i := 0; i < maxRefusals && c.Phase() == AwaitControllerRetry; i++ {
		delays = append(delays, attach())
		*now = now.Add(time.Second)
		receive(accept)
		receive(end)
	}
	want := []time.Duration{firstRetryDelay, 10 * time.Second, maxRetryDelay, maxRetryDelay, maxRetryDelay, maxRetryDelay}
	if fmt.Sprint(delays) != fmt.Sprint(want) {
		t.Fatalf("retry delays %v, want %v", delays, want)
	}
	if c.Phase() != ControllerStopped || c.controllerBound || events[len(events)-1] != EventStopped {
		t.Fatalf("after %d short conversations: phase=%s bound=%t events=%v", maxRefusals, c.Phase(), c.controllerBound, events)
	}
	*now = now.Add(time.Hour)
	if out, err := c.Tick(); out != nil || err != nil {
		t.Fatalf("stopped controller retried: %x %v", out, err)
	}
}

// IBM i that UNBINDs the controller session right after each Attach is
// backed off the same way.
func TestUnbindAfterAttachBacksOff(t *testing.T) {
	trace, steps := sessionTrace(t, "v5r4_llc_minimal.txt")
	roles := sessionRoles(t, trace)
	order := make([]int, len(trace))
	for i := range order {
		order[i] = i
	}
	c, _ := replaySessions(t, "minimal", steps, trace, order[:len(trace)-2])
	var controller Session
	for s, r := range roles {
		if r == roleController {
			controller = s
		}
	}
	now := c.attachedAt.Add(provenConversation)
	c.cfg.Now = func() time.Time { return now }
	unbind := Unit{Expedited: true, RH: [3]byte{0x6b, 0x80, 0}, RU: []byte{0x32, 1}}
	// The captured conversation, kept up for provenConversation, is
	// proven: its UNBIND restarts the backoff.
	if _, err := c.Receive(controller, unbind); err != nil || c.retryDelay != firstRetryDelay || c.refusals != 0 {
		t.Fatalf("UNBIND of a proven conversation: %v delay=%s refusals=%d", err, c.retryDelay, c.refusals)
	}
	// Take the session's BIND response from the capture: units are not
	// tied to the session that carried them.
	var bindResponse Unit
	for _, s := range trace {
		if s.in.Session == controller && s.in.Unit.IsBindResponse() {
			bindResponse = s.in.Unit
		}
	}
	if bindResponse.RU == nil {
		t.Fatal("capture lacks the controller BIND response")
	}
	c.cfg.Rand = bytes.NewReader(bytes.Repeat([]byte{0x5a}, 8*maxRefusals))
	var delays []time.Duration
	for i := 0; i < maxRefusals; i++ {
		delays = append(delays, c.retryAt.Sub(now))
		now = c.retryAt
		out, err := c.Tick()
		if err != nil || len(out) != 1 || out[0].Open == nil {
			t.Fatalf("re-BIND %d: %v %v", i+1, out, err)
		}
		session := out[0].Session
		response := bindResponse.Clone()
		if out, err := c.Receive(session, response); err != nil || len(out) != 1 || c.Phase() != ControllerActive {
			t.Fatalf("Attach %d: %v %v phase=%s", i+1, out, err, c.Phase())
		}
		now = now.Add(time.Second)
		if _, err := c.Receive(session, unbind); err != nil {
			t.Fatal(err)
		}
	}
	want := []time.Duration{firstRetryDelay, 10 * time.Second, maxRetryDelay, maxRetryDelay, maxRetryDelay, maxRetryDelay}
	if fmt.Sprint(delays) != fmt.Sprint(want) || c.Phase() != ControllerStopped {
		t.Fatalf("retry delays %v, want %v; phase=%s", delays, want, c.Phase())
	}
}

// Opens the carrier cannot make (no route to IBM i, a refused circuit)
// back off like the concentrator's recovery, 5 s doubling up to 5 min, and
// are neither counted as refusals nor stopped: IBM i never sees them.
func TestOpenFailuresBackOffToFiveMinutes(t *testing.T) {
	trace, steps := sessionTrace(t, "v5r4_llc_minimal.txt")
	roles := sessionRoles(t, trace)
	order := make([]int, len(trace))
	for i := range order {
		order[i] = i
	}
	c, _ := replaySessions(t, "minimal", steps, trace, order[:len(trace)-2])
	var controller Session
	for s, r := range roles {
		if r == roleController {
			controller = s
		}
	}
	now := c.cfg.Now()
	c.cfg.Now = func() time.Time { return now }
	c.cfg.Rand = bytes.NewReader(bytes.Repeat([]byte{0x5a}, 8*20))
	if _, err := c.SessionEnded(controller); err != nil || c.Phase() != AwaitControllerRetry {
		t.Fatalf("controller lost: %v phase=%s", err, c.Phase())
	}
	var delays []time.Duration
	for i := 0; i < 10; i++ {
		delays = append(delays, c.retryAt.Sub(now))
		now = c.retryAt.Add(-time.Second)
		if out, err := c.Tick(); out != nil || err != nil {
			t.Fatalf("early open %d: %v %v", i+1, out, err)
		}
		now = c.retryAt
		out, err := c.Tick()
		if err != nil || len(out) != 1 || out[0].Open == nil {
			t.Fatalf("open %d: %v %v", i+1, out, err)
		}
		if out, err := c.OpenFailed(out[0].Session); err != nil || out != nil || c.Phase() != AwaitControllerRetry || c.refusals != 0 {
			t.Fatalf("open %d failed: %v %v phase=%s refusals=%d", i+1, out, err, c.Phase(), c.refusals)
		}
	}
	s := time.Second
	want := []time.Duration{5 * s, 5 * s, 10 * s, 20 * s, 40 * s, 80 * s, 160 * s, 5 * time.Minute, 5 * time.Minute, 5 * time.Minute}
	if fmt.Sprint(delays) != fmt.Sprint(want) {
		t.Fatalf("open retry delays %v, want %v", delays, want)
	}
}
