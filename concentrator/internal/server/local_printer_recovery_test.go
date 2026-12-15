package server

import (
	"bytes"
	"context"
	"io"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/friedkiwi/snusnu/concentrator/internal/store"
	"github.com/friedkiwi/snusnu/concentrator/internal/testdb"
	wire "github.com/friedkiwi/snusnu/concentrator/internal/wire/routesv1"
	"github.com/friedkiwi/snusnu/sna/services/printer/rws"
	"github.com/gorilla/websocket"
	"google.golang.org/protobuf/proto"
)

// startSessionPrinterAt is startSessionPrinter on the database at driver
// and dsn, as a concentrator restarted on the same database.
func startSessionPrinterAt(t *testing.T, driver, dsn string) (*App, string, *atomic.Int64) {
	t.Helper()
	db, err := store.Open(context.Background(), driver, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.DB.Close() })
	a, err := NewApp(db, Config{Origin: "http://localhost:8080", Development: true, MFAKey: bytes.Repeat([]byte{1}, 32), DataDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	if err := a.StartLocalSNA(ctx); err != nil {
		t.Fatal(err)
	}
	a.printerService.manualTick.Store(true)
	clock := new(atomic.Int64)
	a.printerService.now = func() time.Time { return time.Unix(clock.Load(), 0).UTC() }
	srv := httptest.NewServer(a.Handler())
	t.Cleanup(srv.Close)
	return a, "ws" + strings.TrimPrefix(srv.URL, "http") + "/router/v1/ws", clock
}

// sourceBindStep is the script step whose output opens the controller's
// source SNASVCMG session: what a resumed controller starts with.
func sourceBindStep(t *testing.T, script *sessionScript) int {
	t.Helper()
	for i, s := range script.steps {
		for _, o := range s.out {
			if !script.sessions[o.session].partner && o.unit.IsBindRequest() {
				return i
			}
		}
	}
	t.Fatal("script lacks the source BIND")
	return 0
}

// established runs script up to its first printer data: IBM i started the
// mode, accepted the controller and bound the device session.
func established(t *testing.T, a *App, r *testLURouter, script *sessionScript, clock *atomic.Int64) *sessionCarrier {
	t.Helper()
	carrier := newSessionCarrier(t, a, r)
	carrier.run(script, clock, 0, bodyStep(t, script))
	if records := printerRecords(t, a); len(records) != 1 || records[0].OwnerID != r.owner || records[0].HostLU != r.netID+"."+r.lu ||
		records[0].ControllerLU != printerControllerLU || records[0].HostCP != r.netID+"."+r.cp || records[0].RouterID != uuidBytesString(r.welcome.RouterId) {
		t.Fatalf("remembered controllers %+v", records)
	}
	return carrier
}

func printerRecords(t *testing.T, a *App) []store.PrinterController {
	t.Helper()
	records, err := a.DB.PrinterControllers(context.Background(), 0)
	if err != nil {
		t.Fatal(err)
	}
	return records
}

func recoveryFor(a *App, owner string) (printerRecovery, bool) {
	s := a.printerService
	s.mu.Lock()
	defer s.mu.Unlock()
	for key, r := range s.recovery {
		if key.owner == owner {
			return *r, true
		}
	}
	return printerRecovery{}, false
}

// waitControllerGone waits until owner's controller has ended.
func waitControllerGone(t *testing.T, a *App, owner string) {
	t.Helper()
	for deadline := time.Now().Add(3 * time.Second); a.printerControllerFor(owner) != nil; time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("controller did not end")
		}
	}
}

// resumeAndPrint plays IBM i for a controller the last tick resumed, on a
// new carrier over r: the controller's SNASVCMG and QRMTWSC sessions, then
// the rest of script with the device session and the file.
func resumeAndPrint(t *testing.T, a *App, r *testLURouter, script *sessionScript, clock *atomic.Int64) {
	t.Helper()
	if a.printerControllerFor(r.owner) == nil {
		t.Fatal("no controller resumed")
	}
	k := sourceBindStep(t, script)
	carrier := newSessionCarrier(t, a, r)
	var local []scriptUnit
	for _, o := range script.steps[k].out {
		if !script.sessions[o.session].partner {
			local = append(local, o)
		}
	}
	carrier.expect("resume", script, local)
	carrier.run(script, clock, k+1, len(script.steps))
	jobs := waitPrintJobs(t, a, r.owner, 1)
	if len(jobs) != 1 || jobs[0].ByteCount != 571 || jobs[0].SourceLU != r.lu || jobs[0].SourceCP != r.cp {
		t.Fatalf("jobs after resuming: %+v", jobs)
	}
	ctl := a.printerControllerFor(r.owner)
	ctl.mu.Lock()
	defer ctl.mu.Unlock()
	if !ctl.established || ctl.controller.Files() != 1 {
		t.Fatalf("resumed controller: established=%t files=%d", ctl.established, ctl.controller.Files())
	}
	if rec, ok := recoveryFor(a, r.owner); !ok || rec.delay != 0 || !rec.next.IsZero() {
		t.Fatalf("recovery after resuming: %+v %t", rec, ok)
	}
}

func resetCircuit(t *testing.T, conn *websocket.Conn, id string) {
	t.Helper()
	data, err := proto.Marshal(&wire.WsEnvelope{Body: &wire.WsEnvelope_CircuitReset{CircuitReset: &wire.CircuitReset{CircuitId: uuidBytes(id), Reason: wire.ResetReason_RESET_REASON_REMOTE_LINK}}})
	if err != nil {
		t.Fatal(err)
	}
	if err := conn.WriteMessage(websocket.BinaryMessage, data); err != nil {
		t.Fatal(err)
	}
}

func minimalSessionScript(t *testing.T, a *App) *sessionScript {
	t.Helper()
	script := loadSessionScript(t, "v5r4_llc_minimal.txt")
	a.printerService.newRand = func() io.Reader { return bytes.NewReader(script.random) }
	return script
}

// IBM i's router resets every session circuit (its LLC link to IBM i
// dropped): the controller ends, and after the first backoff a new one
// starts its SNASVCMG and QRMTWSC sessions toward IBM i, which binds the
// device session again and prints.
func TestPrinterSessionResumesAfterSessionsLost(t *testing.T) {
	a, url, clock := startSessionPrinter(t)
	script := minimalSessionScript(t, a)
	r := connectTestLURouter(t, a, url, "SOLNET", "PRTGUEST", "S1054504")
	carrier := established(t, a, r, script, clock)
	for _, id := range carrier.circuits {
		if !carrier.closed[id] {
			resetCircuit(t, r.conn, id)
		}
	}
	waitControllerGone(t, a, r.owner)
	rec, ok := recoveryFor(a, r.owner)
	lost := time.Unix(clock.Load(), 0)
	// The host LU stays advertised: only the backoff brings the attempt.
	if !ok || !rec.reachable || rec.next.Sub(lost) < printerRecoveryFirst || rec.next.Sub(lost) > printerRecoveryFirst*5/4 {
		t.Fatalf("recovery after the loss: %+v %t", rec, ok)
	}
	// Nothing happens before the backoff.
	a.printerService.tickControllers()
	if a.printerControllerFor(r.owner) != nil {
		t.Fatal("resumed before the backoff")
	}
	clock.Store(lost.Add(2 * printerRecoveryFirst).Unix())
	a.printerService.tickControllers()
	resumeAndPrint(t, a, r, script, clock)
	if records := printerRecords(t, a); len(records) != 1 {
		t.Fatalf("records %+v", records)
	}
}

// The router's connection drops: while the host is not advertised the
// attempts back off exponentially up to the cap without opening anything,
// and the router's new advertisement starts one at once.
func TestPrinterSessionResumesWhenRouterReconnects(t *testing.T) {
	a, url, clock := startSessionPrinter(t)
	script := minimalSessionScript(t, a)
	r := connectTestLURouter(t, a, url, "SOLNET", "PRTGUEST", "S1054504")
	established(t, a, r, script, clock)
	r.conn.Close()
	waitControllerGone(t, a, r.owner)
	now := time.Unix(clock.Load(), 0)
	var delays []time.Duration
	for range 9 {
		rec, _ := recoveryFor(a, r.owner)
		delays = append(delays, rec.next.Sub(now))
		now = rec.next.Add(time.Second).Truncate(time.Second) // the clock counts seconds
		clock.Store(now.Unix())
		a.printerService.tickControllers()
		if a.printerControllerFor(r.owner) != nil {
			t.Fatal("attempt without a route")
		}
	}
	want := []time.Duration{5 * time.Second, 10 * time.Second, 20 * time.Second, 40 * time.Second, 80 * time.Second, 160 * time.Second,
		printerRecoveryMax, printerRecoveryMax, printerRecoveryMax}
	for i, d := range want {
		if delays[i] < d-time.Second || delays[i] > d*5/4+time.Second {
			t.Fatalf("delays %v, want about %v", delays, want)
		}
	}
	r = reconnectTestLURouter(t, a, url, r)
	for deadline := time.Now().Add(3 * time.Second); ; time.Sleep(5 * time.Millisecond) {
		if rec, _ := recoveryFor(a, r.owner); rec.reachable && rec.next.Sub(now) <= printerAdvertJitter {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("advertisement did not bring the attempt forward")
		}
	}
	clock.Store(now.Add(printerAdvertJitter).Unix())
	a.printerService.tickControllers()
	resumeAndPrint(t, a, r, script, clock)
}

// After a concentrator restart, the new process resumes the controller
// remembered in the database once IBM i's router connects to it.
func TestPrinterSessionResumesAfterRestart(t *testing.T) {
	driver, dsn := testdb.Target(t)
	a, url, clock := startSessionPrinterAt(t, driver, dsn)
	script := minimalSessionScript(t, a)
	r := connectTestLURouter(t, a, url, "SOLNET", "PRTGUEST", "S1054504")
	established(t, a, r, script, clock)
	r.conn.Close()
	waitControllerGone(t, a, r.owner)

	b, urlB, clockB := startSessionPrinterAt(t, driver, dsn)
	minimalSessionScript(t, b)
	k := sourceBindStep(t, script)
	clockB.Store(script.steps[k].at.Unix())
	r = reconnectTestLURouter(t, b, urlB, r)
	b.printerService.tickControllers() // loads the remembered controller
	if rec, ok := recoveryFor(b, r.owner); !ok || rec.next.IsZero() {
		t.Fatalf("not loaded: %+v %t", rec, ok)
	}
	clockB.Add(int64((printerRecoveryFirst + time.Second) / time.Second))
	b.printerService.tickControllers()
	resumeAndPrint(t, b, r, script, clockB)
}

// ENDMOD resets the mode: IBM i stopped the controller on purpose. It is
// forgotten, and losing its remaining sessions does not resume it.
func TestPrinterSessionNotResumedAfterEndMode(t *testing.T) {
	a, url, clock := startSessionPrinter(t)
	script := loadSessionScript(t, "v5r4_llc_endmod.txt")
	a.printerService.newRand = func() io.Reader { return bytes.NewReader(script.random) }
	r := connectTestLURouter(t, a, url, "SOLNET", "PRTGUEST", "S1054504")
	carrier := newSessionCarrier(t, a, r)
	remembered := false
	step := 0
	for ; step < len(script.steps); step++ {
		carrier.run(script, clock, step, step+1)
		n := len(printerRecords(t, a))
		if n == 1 {
			remembered = true
		}
		if remembered && n == 0 {
			break
		}
	}
	if step == len(script.steps) {
		t.Fatal("ENDMOD did not forget the controller")
	}
	if _, ok := recoveryFor(a, r.owner); ok {
		t.Fatal("recovery kept after ENDMOD")
	}
	for _, id := range carrier.circuits {
		if !carrier.closed[id] {
			resetCircuit(t, r.conn, id)
		}
	}
	waitControllerGone(t, a, r.owner)
	clock.Add(int64(time.Hour / time.Second))
	a.printerService.tickControllers()
	if a.printerControllerFor(r.owner) != nil || len(printerRecords(t, a)) != 0 {
		t.Fatal("resumed after ENDMOD")
	}
}

// IBM i's router publishes the host LU under a new route reference while
// the controller is retrying its controller session: the next open goes
// toward the current route, not the one the host's own sessions came on.
// (The device session on the old route outlives it, since the host LU's CP
// stays published; once it ends too, a resumed controller makes that open.)
func TestPrinterSessionRetryOpensCurrentRoute(t *testing.T) {
	a, url, clock := startSessionPrinter(t)
	script := minimalSessionScript(t, a)
	a.printerService.newRand = func() io.Reader {
		return bytes.NewReader(append(append([]byte(nil), script.random...), bytes.Repeat([]byte{0x5a}, 64)...))
	}
	r := connectTestLURouter(t, a, url, "SOLNET", "PRTGUEST", "S1054504")
	carrier := established(t, a, r, script, clock)
	controller := -1
	for session, id := range carrier.circuits {
		if !script.sessions[session].partner && !carrier.closed[id] && session > controller {
			controller = session
		}
	}
	if controller < 0 {
		t.Fatal("no controller session")
	}
	resetCircuit(t, r.conn, carrier.circuits[controller])
	ctl := a.printerControllerFor(r.owner)
	for deadline := time.Now().Add(3 * time.Second); ; time.Sleep(5 * time.Millisecond) {
		ctl.mu.Lock()
		phase := ctl.controller.Phase()
		ctl.mu.Unlock()
		if phase.String() == "await-controller-retry" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("phase %s after the controller session was lost", phase)
		}
	}
	sendTestEnvelope(t, r.conn, &wire.WsEnvelope_PublishRoutes{PublishRoutes: &wire.RouteSnapshot{Epoch: r.welcome.ConnectionEpoch, Revision: 2, Routes: []*wire.RouteExport{
		{Id: 1, Generation: 1, Resource: &wire.RouteExport_ControlPoint{ControlPoint: &wire.SnaName{Netid: "SOLNET", Name: "PRTGUEST"}}},
		{Id: 3, Generation: 1, Resource: &wire.RouteExport_LogicalUnit{LogicalUnit: &wire.LuReachability{Lu: &wire.SnaName{Netid: "SOLNET", Name: "S1054504"}, HostingCp: &wire.SnaName{Netid: "SOLNET", Name: "PRTGUEST"}, SupportedTypes: []wire.LuType{wire.LuType_LU_TYPE_6_2}}}},
	}}})
	current := &wire.RouteReference{RouterId: r.welcome.RouterId, Epoch: r.welcome.ConnectionEpoch, RouteId: 3, RouteGeneration: 1}
	for deadline := time.Now().Add(3 * time.Second); ; time.Sleep(5 * time.Millisecond) {
		if s := a.hub.session(uuidBytesString(r.welcome.RouterId)); s != nil && a.hub.routeForRef(s, current) != nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("new route not applied")
		}
	}
	r.route = current
	// The device session's circuit outlived the old route; IBM i ends it.
	a.hub.refresh()
	live := 0
	for _, id := range carrier.circuits {
		if _, ok := a.hub.circuits.Load(id); ok && !carrier.closed[id] {
			live++
			resetCircuit(t, r.conn, id)
		}
	}
	if live == 0 {
		t.Fatal("the device session ended with its LU route while the CP stayed")
	}
	waitControllerGone(t, a, r.owner)
	clock.Add(int64(time.Minute / time.Second))
	a.printerService.tickControllers()
	carrier.pendingOpens = []int{len(script.sessions)}
	open := carrier.next(func(e *wire.WsEnvelope) bool { return e.GetIncomingOpen() != nil }).GetIncomingOpen()
	if !proto.Equal(open.Target, current) {
		t.Fatalf("retry opened toward %+v, want %+v", open.Target, current)
	}
	carrier.handle(&wire.WsEnvelope{Body: &wire.WsEnvelope_IncomingOpen{IncomingOpen: open}})
	for deadline := time.Now().Add(3 * time.Second); ; time.Sleep(5 * time.Millisecond) {
		opened := false
		if ctl := a.printerControllerFor(r.owner); ctl != nil {
			ctl.mu.Lock()
			for _, c := range ctl.sessions {
				opened = opened || c.session.Initiator == rws.LocalInitiated && c.id == carrier.circuits[len(script.sessions)]
			}
			ctl.mu.Unlock()
		}
		if opened {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("retry open not accepted")
		}
	}
}

// IBM i refuses a resumed controller (its 5494 controller description is
// varied off): the attempt ends at once, the controller stays remembered,
// and the next attempt follows the growing backoff.
func TestPrinterSessionResumeRefusedBacksOff(t *testing.T) {
	a, url, clock := startSessionPrinter(t)
	script := minimalSessionScript(t, a)
	r := connectTestLURouter(t, a, url, "SOLNET", "PRTGUEST", "S1054504")
	carrier := established(t, a, r, script, clock)
	for _, id := range carrier.circuits {
		if !carrier.closed[id] {
			resetCircuit(t, r.conn, id)
		}
	}
	waitControllerGone(t, a, r.owner)
	lost := time.Unix(clock.Load(), 0)
	clock.Store(lost.Add(2 * printerRecoveryFirst).Unix())
	a.printerService.tickControllers()
	k := sourceBindStep(t, script)
	controllerBind := -1
	for i := k + 1; i < len(script.steps) && controllerBind < 0; i++ {
		for _, o := range script.steps[i].out {
			if !script.sessions[o.session].partner && o.unit.IsBindRequest() {
				controllerBind = i
			}
		}
	}
	carrier = newSessionCarrier(t, a, r)
	var local []scriptUnit
	for _, o := range script.steps[k].out {
		if !script.sessions[o.session].partner {
			local = append(local, o)
		}
	}
	carrier.expect("resume", script, local)
	carrier.run(script, clock, k+1, controllerBind+1)
	var session int
	for _, o := range script.steps[controllerBind].out {
		if o.unit.IsBindRequest() {
			session = o.session
		}
	}
	carrier.send(session, sessionEventFor(rws.Unit{Expedited: true, RH: [3]byte{0xeb, 0x90, 0}, RU: []byte{0x08, 0x64, 0, 0}}, false, true))
	ctl := a.printerControllerFor(r.owner)
	for deadline := time.Now().Add(3 * time.Second); ; time.Sleep(5 * time.Millisecond) {
		ctl.mu.Lock()
		refused := ctl.giveUp != ""
		ctl.mu.Unlock()
		if refused {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("refusal not seen")
		}
	}
	before, _ := recoveryFor(a, r.owner)
	a.printerService.tickControllers()
	if a.printerControllerFor(r.owner) != nil || len(printerRecords(t, a)) != 1 {
		t.Fatal("refused attempt not ended, or the controller forgotten")
	}
	rec, ok := recoveryFor(a, r.owner)
	now := time.Unix(clock.Load(), 0)
	if !ok || rec.next.Sub(now) < before.delay || rec.delay != 2*before.delay {
		t.Fatalf("backoff after the refusal: %+v (before %+v)", rec, before)
	}
}

// waitAttemptEnded waits until owner's controller has ended and its next
// attempt is scheduled.
func waitAttemptEnded(t *testing.T, a *App, owner string) {
	t.Helper()
	waitControllerGone(t, a, owner)
	for deadline := time.Now().Add(3 * time.Second); ; time.Sleep(2 * time.Millisecond) {
		if rec, ok := recoveryFor(a, owner); ok && !rec.next.IsZero() {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("next attempt not scheduled")
		}
	}
}

// IBM i's router keeps advertising the host LU while every attempt on it
// is lost (here: each open is refused with ROUTE_GONE), and it republishes
// its snapshot every second for unrelated changes. The publishes do not
// start attempts: they follow the backoff, not the publish rate. Before,
// each publish after a lost attempt started the next one within
// printerAdvertJitter, so the controller reopened its sessions toward
// IBM i about once a second.
func TestPrinterSessionRepublishedRouteFollowsBackoff(t *testing.T) {
	a, url, clock := startSessionPrinter(t)
	script := minimalSessionScript(t, a)
	r := connectTestLURouter(t, a, url, "SOLNET", "PRTGUEST", "S1054504")
	carrier := established(t, a, r, script, clock)
	for _, id := range carrier.circuits {
		if !carrier.closed[id] {
			resetCircuit(t, r.conn, id)
		}
	}
	waitControllerGone(t, a, r.owner)
	carrier.refuseOpens = 1 << 20
	// The hub applies one snapshot per publishInterval (a second): each
	// step is one publish and printerAdvertJitter of the clock.
	attempts := 0
	start := clock.Load()
	const steps = 10
	for i := range steps {
		publishLU(t, a, r, uint64(2+i), true) // unchanged LU route
		clock.Add(int64(printerAdvertJitter / time.Second))
		a.printerService.tickControllers()
		if a.printerControllerFor(r.owner) == nil {
			continue
		}
		attempts++
		// IBM i's router refuses the attempt's open; the attempt is lost.
		carrier.handle(carrier.next(func(e *wire.WsEnvelope) bool { return e.GetIncomingOpen() != nil }))
		waitAttemptEnded(t, a, r.owner)
		if rec, ok := recoveryFor(a, r.owner); !ok || !rec.reachable {
			t.Fatalf("recovery after a lost attempt on an advertised route: %+v %t", rec, ok)
		}
	}
	// Backoff from the loss: about 5 s, then 10 s. Each publish used to
	// start one.
	if elapsed := clock.Load() - start; attempts == 0 || attempts > 2 {
		t.Fatalf("%d attempts in %d s", attempts, elapsed)
	}
	if carrier.refused != attempts {
		t.Fatalf("%d opens refused for %d attempts", carrier.refused, attempts)
	}
}

// publishLU has r publish its CP, and its LU when withLU is set, under
// revision, and waits until the hub has applied it.
func publishLU(t *testing.T, a *App, r *testLURouter, revision uint64, withLU bool) {
	t.Helper()
	routes := []*wire.RouteExport{{Id: 1, Generation: 1, Resource: &wire.RouteExport_ControlPoint{ControlPoint: &wire.SnaName{Netid: r.netID, Name: r.cp}}}}
	if withLU {
		routes = append(routes, &wire.RouteExport{Id: 2, Generation: 1, Resource: &wire.RouteExport_LogicalUnit{LogicalUnit: &wire.LuReachability{Lu: &wire.SnaName{Netid: r.netID, Name: r.lu}, HostingCp: &wire.SnaName{Netid: r.netID, Name: r.cp}, SupportedTypes: []wire.LuType{wire.LuType_LU_TYPE_6_2}}}})
	}
	sendTestEnvelope(t, r.conn, &wire.WsEnvelope_PublishRoutes{PublishRoutes: &wire.RouteSnapshot{Epoch: r.welcome.ConnectionEpoch, Revision: revision, Routes: routes}})
	for deadline := time.Now().Add(3 * publishInterval); ; time.Sleep(2 * time.Millisecond) {
		s := a.hub.session(uuidBytesString(r.welcome.RouterId))
		applied := false
		if s != nil {
			s.mu.Lock()
			applied = s.snapshot != nil && s.snapshot.Revision == revision
			s.mu.Unlock()
		}
		if applied {
			// The hub stores the snapshot before the printer service sees
			// it; publishMu covers both.
			s.publishMu.Lock()
			s.publishMu.Unlock()
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("revision %d not applied", revision)
		}
	}
}

// The host LU is withdrawn and advertised again on the same router
// connection (IBM i's CP-CP sessions restarted): the advertisement brings
// the attempt forward, but never sooner than printerRecoveryFirst after the
// previous attempt, so a flapping registration cannot drive attempts at
// its own rate.
func TestPrinterSessionReadvertisedRouteBringsAttemptForward(t *testing.T) {
	a, url, clock := startSessionPrinter(t)
	script := minimalSessionScript(t, a)
	r := connectTestLURouter(t, a, url, "SOLNET", "PRTGUEST", "S1054504")
	carrier := established(t, a, r, script, clock)
	publishLU(t, a, r, 2, false)
	// The sessions outlive the withdrawal; IBM i ends them.
	for _, id := range carrier.circuits {
		if !carrier.closed[id] {
			resetCircuit(t, r.conn, id)
		}
	}
	waitControllerGone(t, a, r.owner)
	if rec, ok := recoveryFor(a, r.owner); !ok || rec.reachable {
		t.Fatalf("recovery after losing an unadvertised host: %+v %t", rec, ok)
	}
	publishLU(t, a, r, 3, true)
	now := time.Unix(clock.Load(), 0)
	rec, ok := recoveryFor(a, r.owner)
	if !ok || !rec.reachable || rec.next.Sub(now) > printerAdvertJitter {
		t.Fatalf("advertisement did not bring the attempt forward: %+v %t", rec, ok)
	}
	// The attempt is lost: IBM i's router refuses its open.
	clock.Store(now.Add(printerAdvertJitter).Unix())
	a.printerService.tickControllers()
	if a.printerControllerFor(r.owner) == nil {
		t.Fatal("no attempt")
	}
	started := time.Unix(clock.Load(), 0)
	carrier.refuseOpens = 1 << 20
	carrier.handle(carrier.next(func(e *wire.WsEnvelope) bool { return e.GetIncomingOpen() != nil }))
	waitAttemptEnded(t, a, r.owner)
	// The registration flaps at once: withdrawn and advertised again.
	publishLU(t, a, r, 4, false)
	publishLU(t, a, r, 5, true)
	rec, _ = recoveryFor(a, r.owner)
	if !rec.reachable || rec.next.Before(started.Add(printerRecoveryFirst)) {
		t.Fatalf("attempt %s after the previous one, want at least %s: %+v", rec.next.Sub(started), printerRecoveryFirst, rec)
	}
}
