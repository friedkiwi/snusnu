package server

import (
	"bytes"
	"context"
	"testing"
	"time"

	"github.com/friedkiwi/snusnu/concentrator/internal/store"
	wire "github.com/friedkiwi/snusnu/concentrator/internal/wire/routesv1"
	"github.com/friedkiwi/snusnu/sna/lu62"
)

// registeredSplice is an LU-LU session from CYBER.ENB, spliced by SVC to
// SNAWORLD.AP1, an LU the end node SNAWORLD.ENC registered: ce's session 3
// to SVC and cc's session 2 from SVC.
type registeredSplice struct {
	t        *testing.T
	a        *App
	url      string
	enb, enc *testLURouter
	ce, cc   *sessionCarrier
	en       *testEndNode // ENC's CP-CP session, cc's session 1
	ap1      *wire.RouteReference
	revision uint64 // ENC's last route snapshot
	snf      uint16
}

var (
	encCP  = &wire.RouteExport{Id: 1, Generation: 1, Resource: &wire.RouteExport_ControlPoint{ControlPoint: &wire.SnaName{Netid: "SNAWORLD", Name: "ENC"}}}
	encLU  = &wire.RouteExport{Id: 2, Generation: 1, Resource: &wire.RouteExport_LogicalUnit{LogicalUnit: &wire.LuReachability{Lu: &wire.SnaName{Netid: "SNAWORLD", Name: "ENC"}, HostingCp: &wire.SnaName{Netid: "SNAWORLD", Name: "ENC"}, SupportedTypes: []wire.LuType{wire.LuType_LU_TYPE_6_2}}}}
	encAP1 = &wire.RouteExport{Id: 3, Generation: 1, Resource: &wire.RouteExport_LogicalUnit{LogicalUnit: &wire.LuReachability{Lu: &wire.SnaName{Netid: "SNAWORLD", Name: "AP1"}, HostingCp: &wire.SnaName{Netid: "SNAWORLD", Name: "ENC"}, SupportedTypes: []wire.LuType{wire.LuType_LU_TYPE_6_2}}}}
)

func startRegisteredSplice(t *testing.T) *registeredSplice {
	t.Helper()
	a, url, _ := startSessionPrinter(t)
	s := &registeredSplice{t: t, a: a, url: url, revision: 1}
	s.enb = connectTestLURouter(t, a, url, "CYBER", "ENB", "ENB")
	s.enc = connectTestLURouter(t, a, url, "SNAWORLD", "ENC", "ENC")
	s.ce, s.cc = newSessionCarrier(t, a, s.enb), newSessionCarrier(t, a, s.enc)

	s.en = startEndNodeSession(t, s.cc, 1, "SNAWORLD.ENC")
	s.en.register([][]byte{registerRecord(t, false, "SNAWORLD.AP1")})
	if set := registeredSet(nextRegistered(t, s.cc)); len(set["SNAWORLD.ENC"]) != 1 {
		t.Fatalf("registered %v", set)
	}
	s.ap1 = &wire.RouteReference{RouterId: s.enc.welcome.RouterId, Epoch: s.enc.welcome.ConnectionEpoch, RouteId: 3, RouteGeneration: 1}
	s.publish(encCP, encLU, encAP1)
	s.awaitRoute(true)

	userBind := appnVector(t, "b2_enb_bind")
	userBind.RU = renamed(t, userBind.RU, "SNAWORLD.ENC", "SNAWORLD.AP1")
	s.cc.targets = append(s.cc.targets, s.ap1)
	s.cc.pendingOpens = append(s.cc.pendingOpens, 2)
	s.ce.open(3, "SVC")
	s.ce.send(3, sessionEventFor(userBind, true, true))
	awaitOpen(s.cc, 2)
	forward := unitFromEvent(t, s.cc.nextOn(2))
	if fb, err := lu62.ParseBind(appnPIU(forward)); err != nil || fb.SLU != "SNAWORLD.AP1" {
		t.Fatalf("forwarded BIND %+v %v", fb, err)
	}
	rsp := lu62.Unit{Expedited: true, SNF: forward.SNF, RH: [3]byte{0xeb, 0x80, 0}, RU: append([]byte(nil), forward.RU...)}
	s.cc.send(2, &wire.SessionEvent{Event: &wire.SessionEvent_BindResult{BindResult: &wire.SessionBindResult{Accepted: true, ReducedUnit: rsp.Reduced()}}})
	if got := unitFromEvent(t, s.ce.nextOn(3)); !got.IsBindResponse() || got.Negative() {
		t.Fatalf("relayed BIND response %v", got)
	}
	s.alive("after the BIND")
	return s
}

// publish sends ENC's next route snapshot.
func (s *registeredSplice) publish(routes ...*wire.RouteExport) {
	s.t.Helper()
	s.revision++
	sendTestEnvelope(s.t, s.enc.conn, &wire.WsEnvelope_PublishRoutes{PublishRoutes: &wire.RouteSnapshot{Epoch: s.enc.welcome.ConnectionEpoch, Revision: s.revision, Routes: routes}})
}

// awaitRoute waits until the hub has (or no longer has) ENC's AP1 route,
// then sweeps the circuits as a refresh does.
func (s *registeredSplice) awaitRoute(present bool) {
	s.t.Helper()
	for deadline := time.Now().Add(3 * time.Second); ; time.Sleep(5 * time.Millisecond) {
		rs := s.a.hub.session(uuidBytesString(s.enc.welcome.RouterId))
		if rs != nil && (s.a.hub.routeForRef(rs, s.ap1) != nil) == present {
			break
		}
		if time.Now().After(deadline) {
			s.t.Fatalf("AP1 route present=%t not applied", present)
		}
	}
	s.a.hub.refresh()
}

// alive checks that a request still crosses the splice in both directions.
func (s *registeredSplice) alive(when string) {
	s.t.Helper()
	s.snf++
	data := lu62.Unit{SNF: s.snf, RH: [3]byte{0x03, 0x91, 0x80}, RU: []byte{0x00, 0x04, 0x12, 0xff}}
	s.ce.send(3, sessionEventFor(data, true, false))
	if got := unitFromEvent(s.t, s.cc.nextOn(2)); !sameUnit(got, data) {
		s.t.Fatalf("%s: relayed request %v", when, got)
	}
	reply := lu62.Unit{SNF: s.snf, RH: [3]byte{0x03, 0x91, 0x80}, RU: []byte{0x00, 0x04, 0x12, 0xfe}}
	s.cc.send(2, sessionEventFor(reply, true, false))
	if got := unitFromEvent(s.t, s.ce.nextOn(3)); !bytes.Equal(got.RU, reply.RU) {
		s.t.Fatalf("%s: relayed reply %v", when, got)
	}
	for _, id := range []string{s.cc.circuits[2], s.ce.circuits[3]} {
		if s.cc.closed[id] || s.ce.closed[id] {
			s.t.Fatalf("%s: circuit %s closed", when, id)
		}
		if _, ok := s.a.hub.circuits.Load(id); !ok {
			s.t.Fatalf("%s: circuit %s gone", when, id)
		}
	}
}

// refused checks that AP1 is out of the directory and a new open to its
// old route is refused.
func (s *registeredSplice) refused() {
	s.t.Helper()
	if _, ok := s.a.printerService.appn.lookup(s.enb.owner, "SNAWORLD.AP1"); ok {
		s.t.Fatal("SNAWORLD.AP1 still found")
	}
	sendTestEnvelope(s.t, s.enb.conn, &wire.WsEnvelope_OpenRequest{OpenRequest: &wire.OpenRequest{RequestId: 99, Target: s.ap1, SourceRoute: s.enb.route,
		ReceiveAllowanceBytes: 1 << 20, Profile: wire.CircuitProfile_CIRCUIT_PROFILE_SESSION_V1}})
	result := s.ce.next(func(e *wire.WsEnvelope) bool { return e.GetOpenResult().GetRequestId() == 99 }).GetOpenResult()
	if result.Accepted {
		s.t.Fatalf("new open to the withdrawn LU accepted: %+v", result)
	}
}

// awaitReset waits until the splice's circuit to ENC is reset.
func (s *registeredSplice) awaitReset(when string) {
	s.t.Helper()
	id := s.cc.circuits[2]
	for i := 0; !s.cc.closed[id]; i++ {
		if i == 256 {
			s.t.Fatalf("%s: circuit to AP1 not reset", when)
		}
		s.cc.handle(readTestEnvelope(s.t, s.cc.r.conn))
	}
	if _, ok := s.a.hub.circuits.Load(id); ok {
		s.t.Fatalf("%s: circuit to AP1 still live", when)
	}
}

// (a) The end node deletes AP1, and its router withdraws AP1's route but
// still publishes ENC: the session goes on, and only new ones are refused.
func TestDeleteKeepsActiveSession(t *testing.T) {
	s := startRegisteredSplice(t)
	s.en.register([][]byte{registerRecord(t, true, "SNAWORLD.AP1")})
	if got := nextRegistered(t, s.cc); len(got.ControlPoints) != 0 {
		t.Fatalf("after Delete: %+v", got)
	}
	s.publish(encCP, encLU)
	s.awaitRoute(false)
	s.alive("after the Delete")
	s.refused()
	s.alive("after the refused open")
}

// (b) The end node's CP-CP session ends while its link stays up.
func TestCPCPEndKeepsActiveSession(t *testing.T) {
	s := startRegisteredSplice(t)
	sendTestEnvelope(t, s.enc.conn, &wire.WsEnvelope_CircuitClose{CircuitClose: &wire.CircuitClose{CircuitId: uuidBytes(s.cc.circuits[1])}})
	if got := nextRegistered(t, s.cc); len(got.ControlPoints) != 0 {
		t.Fatalf("after the CP-CP session: %+v", got)
	}
	s.publish(encCP, encLU)
	s.awaitRoute(false)
	s.alive("after the CP-CP session ended")
	s.refused()
}

// (c) The hosting CP goes too: the session's end is no longer reachable.
func TestHostingCPWithdrawalResetsSession(t *testing.T) {
	s := startRegisteredSplice(t)
	s.publish(encCP, encLU)
	s.awaitRoute(false)
	s.alive("after AP1 went")
	s.publish(encLU)
	for deadline := time.Now().Add(3 * time.Second); ; time.Sleep(5 * time.Millisecond) {
		rs := s.a.hub.session(uuidBytesString(s.enc.welcome.RouterId))
		cpRef := &wire.RouteReference{RouterId: s.enc.welcome.RouterId, Epoch: s.enc.welcome.ConnectionEpoch, RouteId: 1, RouteGeneration: 1}
		if rs != nil && s.a.hub.routeForRef(rs, s.enc.route) != nil && s.a.hub.routeForRef(rs, cpRef) == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("snapshot without ENC not applied")
		}
	}
	s.a.hub.refresh()
	s.awaitReset("after ENC went")
}

// (d) The router reconnects: a new epoch, so nothing of the old one holds.
func TestRouterReconnectResetsSurvivingSession(t *testing.T) {
	s := startRegisteredSplice(t)
	s.publish(encCP, encLU)
	s.awaitRoute(false)
	id := s.cc.circuits[2]
	reconnectTestLURouter(t, s.a, s.url, s.enc)
	for deadline := time.Now().Add(3 * time.Second); ; time.Sleep(5 * time.Millisecond) {
		if _, ok := s.a.hub.circuits.Load(id); !ok {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("circuit to AP1 outlived its router connection")
		}
	}
	// The origin's half ends with it: an UNBIND, or its circuit's end.
	origin := s.ce.circuits[3]
	for i := 0; !s.ce.closed[origin]; i++ {
		if events := s.ce.pending[origin]; len(events) > 0 && unitFromEvent(t, events[len(events)-1]).IsUnbindRequest() {
			break
		}
		if i == 256 {
			t.Fatal("the origin's half outlived the destination's")
		}
		s.ce.handle(readTestEnvelope(t, s.ce.r.conn))
	}
}

// (e) A block between the owners, or revoking ENC's router, ends a session
// that outlived its LU route, as it ends any other.
func TestBlockResetsSurvivingSession(t *testing.T) {
	s := startRegisteredSplice(t)
	s.publish(encCP, encLU)
	s.awaitRoute(false)
	s.alive("after AP1 went")
	if err := s.a.setBlock(context.Background(), s.enb.owner, s.enc.owner, true); err != nil {
		t.Fatal(err)
	}
	s.awaitReset("after the block")
}

func TestRevocationResetsSurvivingSession(t *testing.T) {
	s := startRegisteredSplice(t)
	s.publish(encCP, encLU)
	s.awaitRoute(false)
	s.alive("after AP1 went")
	routerID := uuidBytesString(s.enc.welcome.RouterId)
	if err := s.a.revokeRouter(routerID, func() error { return s.a.DB.SetRouterPaused(context.Background(), routerID, true) }); err != nil {
		t.Fatal(err)
	}
	id := s.cc.circuits[2]
	for deadline := time.Now().Add(3 * time.Second); ; time.Sleep(5 * time.Millisecond) {
		if _, ok := s.a.hub.circuits.Load(id); !ok {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("circuit to AP1 outlived its router's revocation")
		}
	}
}

// The rule itself: an end's LU route may go while its hosting CP stays
// published on the same connection, but only once the circuit is active.
func TestRouteValidKeepsActiveLUEndAtItsCP(t *testing.T) {
	a := testApp(t)
	source := cachedTestSession(store.RandomUUID(), store.RandomUUID(), "source-token", store.RandomUUID())
	target := cachedTestSession(store.RandomUUID(), store.RandomUUID(), "target-token", store.RandomUUID())
	installTestPolicy(a.hub, source, target)
	cp := &wire.RouteExport{Id: 1, Generation: 1, Resource: &wire.RouteExport_ControlPoint{ControlPoint: &wire.SnaName{Netid: "SOLNET", Name: "CP"}}}
	other := &wire.RouteExport{Id: 4, Generation: 1, Resource: &wire.RouteExport_ControlPoint{ControlPoint: &wire.SnaName{Netid: "SOLNET", Name: "OTHER"}}}
	lu := &wire.RouteExport{Id: 2, Generation: 1, Resource: &wire.RouteExport_LogicalUnit{LogicalUnit: &wire.LuReachability{Lu: &wire.SnaName{Netid: "SOLNET", Name: "APP"}, HostingCp: &wire.SnaName{Netid: "SOLNET", Name: "CP"}}}}
	ref := func(s *routerSession, id uint64) *wire.RouteReference {
		return &wire.RouteReference{RouterId: uuidBytes(s.router.ID), Epoch: uuidBytes(s.epoch), RouteId: id, RouteGeneration: 1}
	}
	source.snapshot = &wire.RouteSnapshot{Routes: []*wire.RouteExport{cp, lu}}
	target.snapshot = &wire.RouteSnapshot{Routes: []*wire.RouteExport{cp, lu}}
	c := &wsCircuit{source: source, target: target, sourceRef: ref(source, 2), targetRef: ref(target, 2), sourceHost: routeHost(lu), targetHost: routeHost(lu)}
	if !a.hub.routeValid(c) {
		t.Fatal("circuit with both routes invalid")
	}
	target.snapshot = &wire.RouteSnapshot{Routes: []*wire.RouteExport{cp}}
	if a.hub.routeValid(c) {
		t.Fatal("an opening circuit outlived its target LU route")
	}
	c.active.Store(true)
	if !a.hub.routeValid(c) {
		t.Fatal("an active circuit lost its target LU route with its CP published")
	}
	source.snapshot = &wire.RouteSnapshot{Routes: []*wire.RouteExport{cp}}
	if !a.hub.routeValid(c) {
		t.Fatal("an active circuit lost its source LU route with its CP published")
	}
	target.snapshot = &wire.RouteSnapshot{Routes: []*wire.RouteExport{other}}
	if a.hub.routeValid(c) {
		t.Fatal("another CP kept the circuit")
	}
	target.snapshot = &wire.RouteSnapshot{Routes: []*wire.RouteExport{cp}}
	c.targetRef = &wire.RouteReference{RouterId: uuidBytes(target.router.ID), Epoch: uuidBytes(store.RandomUUID()), RouteId: 2, RouteGeneration: 1}
	if a.hub.routeValid(c) {
		t.Fatal("a reference of another epoch kept the circuit")
	}
	// A CP route end has no host: its withdrawal always ends the circuit.
	cpCircuit := &wsCircuit{source: source, target: target, targetRef: ref(target, 1)}
	cpCircuit.active.Store(true)
	target.snapshot = &wire.RouteSnapshot{Routes: []*wire.RouteExport{lu}}
	if a.hub.routeValid(cpCircuit) {
		t.Fatal("a circuit to a withdrawn CP route stayed")
	}
	// A replaced connection is not current.
	c.targetRef = ref(target, 2)
	target.snapshot = &wire.RouteSnapshot{Routes: []*wire.RouteExport{cp}}
	a.hub.clients.Store(target.router.ID, cachedTestSession(target.router.ID, target.router.OwnerID, "target-token", store.RandomUUID()))
	if a.hub.routeValid(c) {
		t.Fatal("a replaced connection kept the circuit")
	}
}
