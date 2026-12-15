package rws

import (
	"bytes"
	"errors"
	"fmt"
	"math/rand"
	"testing"
	"time"

	"github.com/friedkiwi/snusnu/sna/lu62"
)

// sessionStep is one input of a capture at session level and the outputs
// the controller sent for it.
type sessionStep struct {
	line int
	at   time.Time
	in   Output
	out  []Output
}

// sessionTrace replays a captured LLC exchange through the FID2 adapter,
// checks it byte for byte as the native replay does, and returns the same
// exchange as session units: what a session carrier delivers.
func sessionTrace(t *testing.T, name string) ([]sessionStep, []step) {
	t.Helper()
	steps := loadExchange(t, name)
	c, now := newReplay(t, steps, &testSpool{})
	var trace []sessionStep
	c.trace = func(in *Output, outs []Output) {
		if in == nil {
			t.Fatalf("%s: timer output during replay", name)
		}
		trace = append(trace, sessionStep{in: *in, out: append([]Output(nil), outs...)})
	}
	replay(t, name, c, now, steps)
	if len(trace) != len(steps) {
		t.Fatalf("%s: %d session steps for %d PIUs", name, len(trace), len(steps))
	}
	for i := range trace {
		trace[i].line, trace[i].at = steps[i].line, steps[i].at
	}
	return trace, steps
}

// sessionRole names the four sessions of the 5494 exchange from their
// BINDs, for dependencies and messages.
type sessionRole uint8

const (
	roleUnknown sessionRole = iota
	roleHostManagement
	roleSourceManagement
	roleController
	roleDevice
)

func (r sessionRole) String() string {
	return [...]string{"?", "host-SNASVCMG", "controller-SNASVCMG", "controller-QRMTWSC", "device-QRMTWSC"}[r]
}

func sessionRoles(t *testing.T, trace []sessionStep) map[Session]sessionRole {
	t.Helper()
	roles := map[Session]sessionRole{}
	for _, s := range trace {
		if s.in.Unit.IsBindRequest() {
			bind, err := lu62.ParseBind(envelope(s.in.Unit))
			if err != nil || bind == nil {
				t.Fatalf("line %d: BIND %v", s.line, err)
			}
			if bind.Management {
				roles[s.in.Session] = roleHostManagement
			} else {
				roles[s.in.Session] = roleDevice
			}
		}
		for _, o := range s.out {
			switch {
			case o.Open != nil && o.Open.Mode == "SNASVCMG":
				roles[o.Session] = roleSourceManagement
			case o.Open != nil:
				roles[o.Session] = roleController
			}
		}
	}
	return roles
}

// causalDependencies returns, for each input, the earlier inputs it must
// follow in any order a carrier could deliver. Only these orders are
// causally valid across sessions:
//
//   - Units of one session keep their order (each carrier is FIFO per
//     session).
//   - IBM i sends a unit on a session only after it has seen what the
//     controller last sent on that session (the turn, a response or a
//     pacing grant), as captured.
//   - IBM i binds a session only after everything the controller sent
//     before it: the device BIND follows the printer PSID reply. A host
//     SNASVCMG BIND (an operator's STRMOD or ENDMOD) also follows every
//     earlier input.
//   - IBM i's device-session traffic follows the controller-session output
//     that preceded it: after a STRMOD the next LU 4 BIND on a kept device
//     session waits for the new PSID reply.
//
// Units IBM i sends on different sessions without such a link may arrive in
// any order, e.g. the PSID acknowledgement against the device BIND, Attach
// and printer data, or the vary-off traffic of the two QRMTWSC sessions.
//
// Without hostLinks only the first two rules and the operator's SNASVCMG
// BINDs order the inputs: IBM i's device session may then even overtake
// the PSID exchange it depends on. The controller must cope with that too.
func causalDependencies(trace []sessionStep, roles map[Session]sessionRole, hostLinks bool) [][]int {
	deps := make([][]int, len(trace))
	lastIn := map[Session]int{}
	lastOut := map[Session]int{}
	lastController := -1
	for j, s := range trace {
		add := func(i int) {
			if i >= 0 {
				deps[j] = append(deps[j], i)
			}
		}
		if i, ok := lastIn[s.in.Session]; ok {
			add(i)
		}
		if i, ok := lastOut[s.in.Session]; ok {
			add(i)
		}
		if s.in.Unit.IsBindRequest() {
			for i := 0; i < j; i++ {
				if roles[s.in.Session] == roleHostManagement || hostLinks && len(trace[i].out) != 0 {
					add(i)
				}
			}
		}
		if hostLinks && roles[s.in.Session] == roleDevice {
			add(lastController)
		}
		lastIn[s.in.Session] = j
		for _, o := range s.out {
			lastOut[o.Session] = j
			if roles[o.Session] == roleController {
				lastController = j
			}
		}
	}
	return deps
}

// causalOrder returns a topological order of the inputs. pick chooses among
// the ready inputs (in ascending capture order).
func causalOrder(deps [][]int, pick func(ready []int) int) []int {
	waiting := make([]int, len(deps))
	followers := make([][]int, len(deps))
	for j, d := range deps {
		waiting[j] = len(d)
		for _, i := range d {
			followers[i] = append(followers[i], j)
		}
	}
	var ready, order []int
	for j := range deps {
		if waiting[j] == 0 {
			ready = append(ready, j)
		}
	}
	for len(ready) != 0 {
		k := pick(ready)
		j := ready[k]
		ready = append(ready[:k], ready[k+1:]...)
		order = append(order, j)
		for _, f := range followers[j] {
			if waiting[f]--; waiting[f] == 0 {
				// Keep ready sorted so pickers see capture order.
				at := len(ready)
				for at > 0 && ready[at-1] > f {
					at--
				}
				ready = append(ready[:at], append([]int{f}, ready[at:]...)...)
			}
		}
	}
	return order
}

// orderStrategies yields deterministic extremes and seeded random orders.
func orderStrategies(trace []sessionStep, roles map[Session]sessionRole, seeds int) map[string]func(ready []int) int {
	prefer := func(role sessionRole) func(ready []int) int {
		return func(ready []int) int {
			for k, j := range ready {
				if roles[trace[j].in.Session] == role {
					return k
				}
			}
			return 0
		}
	}
	strategies := map[string]func(ready []int) int{
		"capture":          func([]int) int { return 0 },
		"latest-first":     func(ready []int) int { return len(ready) - 1 },
		"device-first":     prefer(roleDevice),
		"controller-first": prefer(roleController),
		"management-first": prefer(roleHostManagement),
	}
	for seed := 1; seed <= seeds; seed++ {
		r := rand.New(rand.NewSource(int64(seed)))
		strategies[fmt.Sprintf("random-%d", seed)] = func(ready []int) int { return r.Intn(len(ready)) }
	}
	return strategies
}

func equalOutput(a, b Output) bool {
	if a.Session != b.Session || !equalUnits(a.Unit, b.Unit) || (a.Open == nil) != (b.Open == nil) {
		return false
	}
	return a.Open == nil || *a.Open == *b.Open
}

// replaySessions feeds trace to a fresh SessionController in the given
// order. Every input must produce exactly the outputs it produced in
// capture order.
func replaySessions(t *testing.T, name string, steps []step, trace []sessionStep, order []int) (*SessionController, *testSpool) {
	t.Helper()
	spool := &testSpool{}
	now := new(time.Time)
	c, err := NewSessionController(Config{ControllerLU: "SNUSNU.SVC", ManagementLUs: []string{"SNUSNU.PRINTER"}, HostLU: "SOLNET.S1054504",
		Spool: spool, Rand: bytes.NewReader(randomFrom(t, steps)), Now: func() time.Time { return *now }, Logf: func(string, ...any) {}})
	if err != nil {
		t.Fatal(err)
	}
	for k, j := range order {
		s := trace[j]
		*now = s.at
		out, err := c.Receive(s.in.Session, s.in.Unit.Clone())
		if err != nil {
			t.Fatalf("%s: input %d (line %d, %s): %v", name, k, s.line, s.in, err)
		}
		if len(out) != len(s.out) {
			t.Fatalf("%s: input %d (line %d, %s): %d outputs, want %d:\n got %v\nwant %v", name, k, s.line, s.in, len(out), len(s.out), out, s.out)
		}
		for i := range out {
			if !equalOutput(out[i], s.out[i]) {
				t.Fatalf("%s: input %d (line %d, %s): output %d\n got %v\nwant %v", name, k, s.line, s.in, i, out[i], s.out[i])
			}
		}
	}
	return c, spool
}

// The captured V5R4 exchanges, delivered as session units in causally
// valid cross-session orders, produce the same units on every session and
// the same files: the controller depends only on each session's own order.
func TestSessionReplayIndependentOfCrossSessionOrder(t *testing.T) {
	for _, name := range []string{"v5r4_llc_minimal.txt", "v5r4_llc_three_files.txt", "v5r4_llc_ipr.txt",
		"v5r4_llc_endmod.txt", "v5r4_llc_vary_off.txt"} {
		for _, hostLinks := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s/host-links=%t", name, hostLinks), func(t *testing.T) {
				trace, steps := sessionTrace(t, name)
				roles := sessionRoles(t, trace)
				deps := causalDependencies(trace, roles, hostLinks)
				checkOrders(t, name, steps, trace, roles, deps)
			})
		}
	}
}

// checkOrders replays trace in every distinct order the strategies produce
// and compares each run with the capture-order run.
func checkOrders(t *testing.T, name string, steps []step, trace []sessionStep, roles map[Session]sessionRole, deps [][]int) {
	t.Helper()
	base, baseSpool := replaySessions(t, name, steps, trace, causalOrder(deps, func([]int) int { return 0 }))
	distinct := map[string]bool{}
	moved := 0
	for label, pick := range orderStrategies(trace, roles, 40) {
		order := causalOrder(deps, pick)
		if len(order) != len(trace) {
			t.Fatalf("%s: dependency cycle", label)
		}
		key := fmt.Sprint(order)
		if distinct[key] {
			continue
		}
		distinct[key] = true
		c, spool := replaySessions(t, name+"/"+label, steps, trace, order)
		if c.Phase() != base.Phase() || c.Files() != base.Files() || len(spool.files) != len(baseSpool.files) ||
			!bytes.Equal(spool.current, baseSpool.current) || spool.discards != baseSpool.discards {
			t.Fatalf("%s: phase=%s files=%d discards=%d, capture order phase=%s files=%d discards=%d",
				label, c.Phase(), c.Files(), spool.discards, base.Phase(), base.Files(), baseSpool.discards)
		}
		for i := range spool.files {
			if !bytes.Equal(spool.files[i], baseSpool.files[i]) {
				t.Fatalf("%s: file %d differs", label, i)
			}
		}
		for k, j := range order {
			if k != j {
				moved++
			}
		}
	}
	if len(distinct) < 3 || moved == 0 {
		t.Fatalf("only %d distinct orders, %d moved inputs", len(distinct), moved)
	}
	t.Logf("%d inputs on %d sessions: %d distinct orders, %d inputs off capture position in total",
		len(trace), len(roles), len(distinct), moved)
}

// The trace a session carrier would carry names each session by handle
// only: the controller opens its two sessions toward IBM i, and IBM i binds
// the other two.
func TestSessionTraceOpensControllerSessions(t *testing.T) {
	trace, _ := sessionTrace(t, "v5r4_llc_minimal.txt")
	var opens []Open
	for _, s := range trace {
		for _, o := range s.out {
			if o.Open != nil {
				if o.Session.Initiator != LocalInitiated || !o.Unit.IsBindRequest() || !o.Unit.Expedited {
					t.Fatalf("open %v", o)
				}
				opens = append(opens, *o.Open)
			}
		}
	}
	want := []Open{{LocalLU: "SNUSNU.SVC", PartnerLU: "SOLNET.S1054504", Mode: "SNASVCMG"}, {LocalLU: "SNUSNU.SVC", PartnerLU: "SOLNET.S1054504", Mode: "QRMTWSC"}}
	if fmt.Sprint(opens) != fmt.Sprint(want) {
		t.Fatalf("opens %v, want %v", opens, want)
	}
	roles := sessionRoles(t, trace)
	count := map[sessionRole]int{}
	for _, r := range roles {
		count[r]++
	}
	if len(roles) != 4 || count[roleHostManagement] != 1 || count[roleSourceManagement] != 1 || count[roleController] != 1 || count[roleDevice] != 1 {
		t.Fatalf("sessions %v", roles)
	}
	unit, err := ParseReducedUnit(trace[0].in.Unit.Reduced(), true)
	if err != nil || !equalUnits(unit, trace[0].in.Unit) {
		t.Fatalf("reduced round trip: %v %v", unit, err)
	}
	if _, err := ParseReducedUnit([]byte{0, 0, 0x6b, 0x80}, true); !errors.Is(err, ErrReducedUnit) {
		t.Fatalf("short reduced unit: %v", err)
	}
}

// IBM i binds the device session after the printer PSID reply, but a unit
// of another session may overtake that BIND: here IBM i UNBINDs the
// controller session (vary-off) right after sending it. The device BIND is
// still answered; an earlier controller ignored device BINDs outside
// ControllerActive, which left IBM i waiting for the BIND response.
func TestDeviceBindAnsweredAfterControllerSessionEnds(t *testing.T) {
	trace, steps := sessionTrace(t, "v5r4_llc_minimal.txt")
	roles := sessionRoles(t, trace)
	bind := -1
	var controller Session
	for j, s := range trace {
		if roles[s.in.Session] == roleController {
			controller = s.in.Session
		}
		if roles[s.in.Session] == roleDevice && s.in.Unit.IsBindRequest() {
			bind = j
			break
		}
	}
	if bind < 0 {
		t.Fatal("capture lacks the device BIND")
	}
	order := make([]int, bind)
	for i := range order {
		order[i] = i
	}
	c, _ := replaySessions(t, "minimal", steps, trace, order)
	out, err := c.Receive(controller, Unit{Expedited: true, RH: [3]byte{0x6b, 0x80, 0}, RU: []byte{0x32, 1}})
	if err != nil || len(out) != 1 || !out[0].Unit.IsUnbindResponse() || c.Phase() != AwaitControllerRetry {
		t.Fatalf("controller UNBIND: %v %v phase=%s", out, err, c.Phase())
	}
	out, err = c.Receive(trace[bind].in.Session, trace[bind].in.Unit)
	if err != nil || len(out) != 1 || !equalOutput(out[0], trace[bind].out[0]) || !c.deviceBound {
		t.Fatalf("device BIND after controller UNBIND: %v %v", out, err)
	}
	// The device conversation proceeds while the controller session waits
	// for its retry.
	out, err = c.Receive(trace[bind+1].in.Session, trace[bind+1].in.Unit)
	if err != nil || len(out) != len(trace[bind+1].out) || !c.deviceAttached {
		t.Fatalf("device Attach: %v %v", out, err)
	}
}

// A session carrier can lose one session without an UNBIND. Losing the
// controller session schedules its retry, which opens a new session;
// losing the device session drops its partial file.
func TestSessionEnded(t *testing.T) {
	trace, steps := sessionTrace(t, "v5r4_llc_minimal.txt")
	roles := sessionRoles(t, trace)
	order := make([]int, len(trace))
	for i := range order {
		order[i] = i
	}
	c, _ := replaySessions(t, "minimal", steps, trace, order[:len(trace)-2])
	var controller, device Session
	for s, r := range roles {
		switch r {
		case roleController:
			controller = s
		case roleDevice:
			device = s
		}
	}
	if !c.deviceBound {
		t.Fatal("device session not bound")
	}
	if out, err := c.SessionEnded(device); err != nil || out != nil || c.deviceBound {
		t.Fatalf("device lost: %v %v", out, err)
	}
	if out, err := c.SessionEnded(controller); err != nil || out != nil || c.Phase() != AwaitControllerRetry {
		t.Fatalf("controller lost: %v %v phase=%s", out, err, c.Phase())
	}
	c.cfg.Rand = bytes.NewReader(bytes.Repeat([]byte{0x5a}, 8))
	now := c.cfg.Now()
	c.cfg.Now = func() time.Time { return now.Add(firstRetryDelay) }
	out, err := c.Tick()
	if err != nil || len(out) != 1 || out[0].Open == nil || out[0].Open.Mode != "QRMTWSC" || out[0].Session == controller ||
		out[0].Session.Initiator != LocalInitiated {
		t.Fatalf("retry: %v %v", out, err)
	}
	// The carrier cannot open it (no route to IBM i): a refusal, with the
	// doubled delay before the next attempt.
	if out, err := c.SessionEnded(out[0].Session); err != nil || out != nil || c.Phase() != AwaitControllerRetry ||
		c.refusals != 1 || c.retryDelay != 2*firstRetryDelay {
		t.Fatalf("failed open: %v %v phase=%s refusals=%d delay=%s", out, err, c.Phase(), c.refusals, c.retryDelay)
	}
	// An open the carrier could not make is not IBM i's refusal: retried
	// after the backoff, not counted.
	c.cfg.Now = func() time.Time { return now.Add(time.Hour) }
	c.cfg.Rand = bytes.NewReader(bytes.Repeat([]byte{0x5b}, 8))
	out, err = c.Tick()
	if err != nil || len(out) != 1 || out[0].Open == nil {
		t.Fatalf("second retry: %v %v", out, err)
	}
	if out, err := c.OpenFailed(out[0].Session); err != nil || out != nil || c.Phase() != AwaitControllerRetry || c.refusals != 1 {
		t.Fatalf("open failed: %v %v phase=%s refusals=%d", out, err, c.Phase(), c.refusals)
	}
	// Units for a local session the controller never opened are refused.
	if _, err := c.Receive(Session{Initiator: LocalInitiated, Number: 99}, Unit{RH: [3]byte{0x83, 1, 0}}); !errors.Is(err, ErrProtocol) || c.Phase() != Failed {
		t.Fatalf("unopened session: %v", err)
	}
}

// A carrier closes a session's circuit after its UNBIND exchange; the
// SessionEnded that follows must not count the ended session twice.
func TestSessionEndedAfterUnbindIsNoop(t *testing.T) {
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
	out, err := c.Receive(controller, Unit{Expedited: true, RH: [3]byte{0x6b, 0x80, 0}, RU: []byte{0x32, 1}})
	if err != nil || len(out) != 1 || c.Phase() != AwaitControllerRetry || c.retryDelay != firstRetryDelay {
		t.Fatalf("controller UNBIND: %v %v phase=%s delay=%s", out, err, c.Phase(), c.retryDelay)
	}
	if out, err := c.SessionEnded(controller); err != nil || out != nil || c.retryDelay != firstRetryDelay {
		t.Fatalf("circuit closed after UNBIND: %v %v delay=%s", out, err, c.retryDelay)
	}
}

// A controller that lost its sessions starts them again itself, as a 5494
// does at power on: Initiate opens the source SNASVCMG session with the
// BIND the host's STRMOD would have led to, and the rest of the captured
// exchange, without the host's management session, then prints the file.
func TestInitiateResumesWithoutHostManagement(t *testing.T) {
	trace, steps := sessionTrace(t, "v5r4_llc_minimal.txt")
	roles := sessionRoles(t, trace)
	source := -1
	for j, s := range trace {
		for _, o := range s.out {
			if o.Open != nil && o.Open.Mode == "SNASVCMG" {
				source = j
			}
		}
		if source >= 0 {
			break
		}
	}
	if source < 0 {
		t.Fatal("capture lacks the source BIND")
	}
	spool := &testSpool{}
	var events []Event
	now := trace[source].at
	c, err := NewSessionController(Config{ControllerLU: "SNUSNU.SVC", ManagementLUs: []string{"SNUSNU.PRINTER"}, HostLU: "SOLNET.S1054504",
		Spool: spool, Rand: bytes.NewReader(randomFrom(t, steps)), Now: func() time.Time { return now }, Logf: func(string, ...any) {},
		OnEvent: func(e Event) { events = append(events, e) }})
	if err != nil {
		t.Fatal(err)
	}
	out, err := c.Initiate()
	var want []Output
	for _, o := range trace[source].out {
		if o.Session.Initiator == LocalInitiated {
			want = append(want, o)
		}
	}
	if err != nil || len(out) != len(want) || !equalOutput(out[0], want[0]) || c.Phase() != AwaitSourceBindResponse {
		t.Fatalf("initiate: %v %v, want %v", out, err, want)
	}
	if _, err := c.Initiate(); !errors.Is(err, ErrProtocol) {
		t.Fatalf("second initiate: %v", err)
	}
	for j := source + 1; j < len(trace); j++ {
		s := trace[j]
		if roles[s.in.Session] == roleHostManagement {
			continue
		}
		now = s.at
		out, err := c.Receive(s.in.Session, s.in.Unit.Clone())
		if err != nil || len(out) != len(s.out) {
			t.Fatalf("line %d: %v %v, want %v", s.line, out, err, s.out)
		}
		for i := range out {
			if !equalOutput(out[i], s.out[i]) {
				t.Fatalf("line %d output %d:\n got %v\nwant %v", s.line, i, out[i], s.out[i])
			}
		}
	}
	if len(spool.files) != 1 || fmt.Sprint(events) != fmt.Sprint([]Event{EventEstablished, EventProven}) {
		t.Fatalf("files=%d events=%v", len(spool.files), events)
	}
}

// The events follow the host's STRMOD and ENDMOD and the established
// controller conversation.
func TestSessionControllerEvents(t *testing.T) {
	for _, tc := range []struct {
		name string
		want []Event
	}{
		{"v5r4_llc_minimal.txt", []Event{EventModeStarted, EventEstablished, EventProven}},
		{"v5r4_llc_endmod.txt", []Event{EventModeStarted, EventEstablished, EventProven, EventModeReset, EventModeStarted, EventEstablished}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			trace, steps := sessionTrace(t, tc.name)
			var events []Event
			now := trace[0].at
			c, err := NewSessionController(Config{ControllerLU: "SNUSNU.SVC", ManagementLUs: []string{"SNUSNU.PRINTER"}, HostLU: "SOLNET.S1054504",
				Spool: &testSpool{}, Rand: bytes.NewReader(randomFrom(t, steps)), Now: func() time.Time { return now }, Logf: func(string, ...any) {},
				OnEvent: func(e Event) { events = append(events, e) }})
			if err != nil {
				t.Fatal(err)
			}
			for _, s := range trace {
				now = s.at
				if _, err := c.Receive(s.in.Session, s.in.Unit.Clone()); err != nil {
					t.Fatal(err)
				}
			}
			if fmt.Sprint(events) != fmt.Sprint(tc.want) {
				t.Fatalf("events %v, want %v", events, tc.want)
			}
		})
	}
}
