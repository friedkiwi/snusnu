package server

import (
	"bytes"
	"encoding/hex"
	"os"
	"strings"
	"testing"

	wire "github.com/friedkiwi/snusnu/concentrator/internal/wire/routesv1"
	"github.com/friedkiwi/snusnu/sna/appn"
	"github.com/friedkiwi/snusnu/sna/lu62"
)

// appnVector reads a captured FID2 PIU from sna/appn/testdata as a unit.
func appnVector(t *testing.T, name string) lu62.Unit {
	t.Helper()
	encoded, err := os.ReadFile("../../../sna/appn/testdata/" + name + ".hex")
	if err != nil {
		t.Fatal(err)
	}
	piu, err := hex.DecodeString(strings.TrimSpace(string(encoded)))
	if err != nil {
		t.Fatal(err)
	}
	u, err := lu62.ParseReducedUnit(piu[4:], piu[0]&1 != 0)
	if err != nil {
		t.Fatal(err)
	}
	return u
}

// appnRecords returns the GDS records after a captured chain's FMH-5.
func appnRecords(t *testing.T, name string) [][]byte {
	t.Helper()
	ru := appnVector(t, name).RU
	gs, err := appn.ParseGDS(ru[ru[0]:])
	if err != nil {
		t.Fatal(err)
	}
	var records [][]byte
	for _, g := range gs {
		records = append(records, g.Encode())
	}
	return records
}

// testEndNode plays one end node's half of a session circuit with the lu62
// library.
type testEndNode struct {
	t       *testing.T
	c       *sessionCarrier
	session int
	hs      *lu62.HalfSession
	conv    *lu62.Conversation
}

func (e *testEndNode) flush() {
	e.t.Helper()
	for _, u := range e.hs.Take() {
		e.c.send(e.session, sessionEventFor(u, true, false))
	}
}

// register sends a Register or Delete conversation with confirmation and
// waits for SVC's positive answer.
func (e *testEndNode) register(records [][]byte) {
	e.t.Helper()
	_ = e.conv.AttachBracket(appn.Attach(appn.TPRegister, true))
	for _, r := range records {
		_ = e.conv.Send(r)
	}
	_ = e.conv.Flush(lu62.FlushEnd, true)
	e.flush()
	for {
		u := unitFromEvent(e.t, e.c.nextOn(e.session))
		if _, err := e.conv.Receive(u); err != nil {
			e.t.Fatal(err)
		}
		e.flush()
		if !u.IsRequest() && !u.IsPacingResponse() {
			if u.Negative() {
				e.t.Fatalf("registration refused: %v", u)
			}
			return
		}
	}
}

// receive feeds the concentrator's units to the conversation until done
// reports the events seen so far as enough.
func (e *testEndNode) receive(done func([]lu62.ConversationEvent) bool) []lu62.ConversationEvent {
	e.t.Helper()
	var all []lu62.ConversationEvent
	for !done(all) {
		u := unitFromEvent(e.t, e.c.nextOn(e.session))
		events, err := e.conv.Receive(u)
		if err != nil {
			e.t.Fatal(err)
		}
		all = append(all, events...)
		e.flush()
	}
	return all
}

// awaitOpen handles the concentrator's messages until it has opened the
// circuit for session.
func awaitOpen(c *sessionCarrier, session int) {
	c.t.Helper()
	for _, ok := c.circuits[session]; !ok; _, ok = c.circuits[session] {
		c.handle(readTestEnvelope(c.t, c.r.conn))
	}
}

func hasEvent(kind lu62.EventKind) func([]lu62.ConversationEvent) bool {
	return func(events []lu62.ConversationEvent) bool {
		for _, ev := range events {
			if ev.Kind == kind {
				return true
			}
		}
		return false
	}
}

func eventRecords(events []lu62.ConversationEvent) []byte {
	var out []byte
	for _, ev := range events {
		if ev.Kind == lu62.EventRecord {
			out = append(out, ev.Record...)
		}
	}
	return out
}

// startCPSessions brings up the CP-CP sessions of the end node CYBER.ENB
// behind ce with SVC, sessions 1 (the end node's) and 2 (SVC's), and
// exchanges CP capabilities on both.
func startCPSessions(t *testing.T, ce *sessionCarrier) (in, out *testEndNode) {
	t.Helper()
	// The end node's CPSVCMG session.
	bind := appnVector(t, "a2_enb_cpsvcmg_bind")
	ce.open(1, "SVC")
	ce.send(1, sessionEventFor(bind, true, true))
	rsp := unitFromEvent(t, ce.nextOn(1))
	if !rsp.IsBindResponse() || rsp.Negative() {
		t.Fatalf("CPSVCMG BIND response %v", rsp)
	}
	hsIn, err := lu62.NewHalfSession(lu62.Session{Initiator: lu62.LocalInitiated, Number: 1}, true, bind, rsp)
	if err != nil {
		t.Fatal(err)
	}
	hsIn.SetForm(localManagementForm)
	in = &testEndNode{t: t, c: ce, session: 1, hs: hsIn, conv: lu62.NewConversation(hsIn)}
	in.conv.SetForm(lu62.ConversationForm{Tolerant: true})
	if err := in.conv.Attach(appn.Attach(appn.TPCPCapabilities, false)); err != nil {
		t.Fatal(err)
	}
	for _, r := range appnRecords(t, "a2_enb_cpcaps") {
		_ = in.conv.Send(r)
	}
	_ = in.conv.Flush(lu62.FlushTurn, false)
	ce.pendingOpens = append(ce.pendingOpens, 2)
	in.flush()
	caps := in.receive(hasEvent(lu62.EventEnd))
	if gs, err := appn.ParseGDS(eventRecords(caps)); err != nil || len(gs) != 1 || gs[0].Key != appn.KeyCPCapabilities {
		t.Fatalf("CP capabilities reply %x %v", eventRecords(caps), err)
	}

	// SVC's CPSVCMG session, opened toward the end node's route.
	awaitOpen(ce, 2)
	svcBind := unitFromEvent(t, ce.nextOn(2))
	b, err := lu62.ParseBind(appnPIU(svcBind))
	if err != nil || b.PLU != "SNUSNU.SVC" || b.SLU != "CYBER.ENB" || b.Mode != "CPSVCMG" {
		t.Fatalf("SVC's BIND %+v %v", b, err)
	}
	svcRsp, err := lu62.CPSessionResponse(svcBind, "CYBER.ENB")
	if err != nil {
		t.Fatal(err)
	}
	ce.send(2, &wire.SessionEvent{Event: &wire.SessionEvent_BindResult{BindResult: &wire.SessionBindResult{Accepted: true, ReducedUnit: svcRsp.Reduced()}}})
	hsOut, err := lu62.NewHalfSession(lu62.Session{Initiator: lu62.PartnerInitiated, Number: 1}, false, svcBind, svcRsp)
	if err != nil {
		t.Fatal(err)
	}
	hsOut.SetForm(localManagementForm)
	out = &testEndNode{t: t, c: ce, session: 2, hs: hsOut, conv: lu62.NewConversation(hsOut)}
	out.conv.SetForm(lu62.ConversationForm{Tolerant: true})
	nnCaps := out.receive(hasEvent(lu62.EventTurn))
	if gs, err := appn.ParseGDS(eventRecords(nnCaps)); err != nil || len(gs) != 1 {
		t.Fatalf("SVC's CP capabilities %x %v", eventRecords(nnCaps), err)
	} else if nn, err := appn.ParseCPCapabilities(gs[0]); err != nil || !nn {
		t.Fatalf("SVC's CP capabilities %x: nn=%t %v", gs[0].Data, nn, err)
	}
	for _, r := range appnRecords(t, "a2_svc_cpcaps_reply") {
		_ = out.conv.Send(r)
	}
	_ = out.conv.Flush(lu62.FlushEnd, false)
	out.flush()
	return in, out
}

// An end node in NETID CYBER takes SNUSNU.SVC as its network node server:
// CP-CP sessions, CP capabilities both ways, registration, a search for an
// LU behind another member's router in NETID SNAWORLD, and the LU-LU
// session SVC splices to that router, with the route advanced one hop.
func TestAPPNServerCPSessionsSearchAndSplice(t *testing.T) {
	a, url, _ := startSessionPrinter(t)
	enb := connectTestLURouter(t, a, url, "CYBER", "ENB", "ENB")
	enc := connectTestLURouter(t, a, url, "SNAWORLD", "ENC", "ENC")
	ce, cc := newSessionCarrier(t, a, enb), newSessionCarrier(t, a, enc)

	in, out := startCPSessions(t, ce)

	// Registration, confirmed.
	in.register(appnRecords(t, "a2_enb_register"))

	// A search for SNAWORLD.ENC: found behind its router's CP, two hops.
	_ = in.conv.AttachBracket(appn.Attach(appn.TPLocate, false))
	for _, r := range appnRecords(t, "b2_enb_locate") {
		_ = in.conv.Send(r)
	}
	_ = in.conv.Flush(lu62.FlushEnd, false)
	in.flush()
	found := out.receive(hasEvent(lu62.EventEnd))
	gs, err := appn.ParseGDS(eventRecords(found))
	if err != nil || len(gs) != 3 || gs[1].Key != appn.KeyFound || gs[2].Key != appn.KeyCDInitiate {
		t.Fatalf("search reply %x %v", eventRecords(found), err)
	}
	if !bytes.Contains(gs[1].Data, append([]byte{0x3c, 0x00, 0xf4}, mustName(t, "SNAWORLD.ENC")...)) {
		t.Fatalf("Found without the owning CP: %x", gs[1].Data)
	}

	// The LU-LU session, spliced to ENC's router with the route advanced.
	userBind, wantForward := appnVector(t, "b2_enb_bind"), appnVector(t, "b2_svc_bind")
	ce.open(3, "SVC")
	cc.pendingOpens = append(cc.pendingOpens, 1)
	ce.send(3, sessionEventFor(userBind, true, true))
	awaitOpen(cc, 1)
	forward := unitFromEvent(t, cc.nextOn(1))
	if !bytes.Equal(forward.RU, wantForward.RU) {
		t.Fatalf("forwarded BIND\n got %x\nwant %x", forward.RU, wantForward.RU)
	}
	userRsp := lu62.Unit{Expedited: true, SNF: forward.SNF, RH: [3]byte{0xeb, 0x80, 0}, RU: append([]byte(nil), forward.RU...)}
	cc.send(1, &wire.SessionEvent{Event: &wire.SessionEvent_BindResult{BindResult: &wire.SessionBindResult{Accepted: true, ReducedUnit: userRsp.Reduced()}}})
	if got := unitFromEvent(t, ce.nextOn(3)); !bytes.Equal(got.RU, userRsp.RU) || !got.IsBindResponse() {
		t.Fatalf("relayed BIND response %v", got)
	}
	data := lu62.Unit{SNF: 1, RH: [3]byte{0x03, 0x91, 0x80}, RU: []byte{0x00, 0x04, 0x12, 0xff}}
	ce.send(3, sessionEventFor(data, true, false))
	if got := unitFromEvent(t, cc.nextOn(1)); !sameUnit(got, data) {
		t.Fatalf("relayed request %v", got)
	}
	ce.send(3, sessionEventFor(lu62.UnbindRequest(nil), true, false))
	if got := unitFromEvent(t, cc.nextOn(1)); !got.IsUnbindRequest() {
		t.Fatalf("relayed UNBIND %v", got)
	}
	cc.send(1, sessionEventFor(lu62.UnbindResponse(lu62.UnbindRequest(nil)), true, false))
	if got := unitFromEvent(t, ce.nextOn(3)); !got.IsUnbindResponse() {
		t.Fatalf("relayed UNBIND response %v", got)
	}
}

// A search for an LU no router of a reachable owner publishes is answered
// not found, and a BIND for it through SVC is refused.
func TestAPPNServerUnknownLU(t *testing.T) {
	a, url, _ := startSessionPrinter(t)
	enb := connectTestLURouter(t, a, url, "CYBER", "ENB", "ENB")
	ce := newSessionCarrier(t, a, enb)
	ce.open(3, "SVC")
	ce.send(3, sessionEventFor(appnVector(t, "b2_enb_bind"), true, true))
	got := unitFromEvent(t, ce.nextOn(3))
	if !got.IsBindResponse() || !got.Negative() || !bytes.Equal(got.RU[:4], []byte{0x08, 0x06, 0, 0}) {
		t.Fatalf("BIND for an unknown LU answered %v", got)
	}
}

// A BIND for an LU whose router refuses the circuit (its guest link is
// down) is refused with X'0801', resource not available.
func TestAPPNServerDestinationUnavailable(t *testing.T) {
	a, url, _ := startSessionPrinter(t)
	enb := connectTestLURouter(t, a, url, "CYBER", "ENB", "ENB")
	enc := connectTestLURouter(t, a, url, "SNAWORLD", "ENC", "ENC")
	ce, cc := newSessionCarrier(t, a, enb), newSessionCarrier(t, a, enc)
	cc.refuseOpens = 1
	ce.open(3, "SVC")
	ce.send(3, sessionEventFor(appnVector(t, "b2_enb_bind"), true, true))
	for cc.refused == 0 {
		cc.handle(readTestEnvelope(t, enc.conn))
	}
	got := unitFromEvent(t, ce.nextOn(3))
	if !got.IsBindResponse() || !got.Negative() || !bytes.Equal(got.RU[:4], []byte{0x08, 0x01, 0, 0}) {
		t.Fatalf("BIND for an unreachable LU answered %v", got)
	}
}

// A destination whose router closes the circuit before the BIND is
// answered (its guest's link failed) refuses the origin's BIND with X'0801'.
func TestAPPNServerDestinationEndsBeforeBindResponse(t *testing.T) {
	a, url, _ := startSessionPrinter(t)
	enb := connectTestLURouter(t, a, url, "CYBER", "ENB", "ENB")
	enc := connectTestLURouter(t, a, url, "SNAWORLD", "ENC", "ENC")
	ce, cc := newSessionCarrier(t, a, enb), newSessionCarrier(t, a, enc)
	ce.open(3, "SVC")
	cc.pendingOpens = append(cc.pendingOpens, 1)
	ce.send(3, sessionEventFor(appnVector(t, "b2_enb_bind"), true, true))
	awaitOpen(cc, 1)
	if forward := unitFromEvent(t, cc.nextOn(1)); !forward.IsBindRequest() {
		t.Fatalf("forwarded %v, want the BIND", forward)
	}
	sendTestEnvelope(t, enc.conn, &wire.WsEnvelope_CircuitClose{CircuitClose: &wire.CircuitClose{CircuitId: uuidBytes(cc.circuits[1])}})
	got := unitFromEvent(t, ce.nextOn(3))
	if !got.IsBindResponse() || !got.Negative() || !bytes.Equal(got.RU[:4], []byte{0x08, 0x01, 0, 0}) {
		t.Fatalf("BIND whose destination ended answered %v", got)
	}
}

func mustName(t *testing.T, name string) []byte {
	t.Helper()
	b, err := appn.EncodeName(name)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// An end node whose router asks for it (cp_cp_rebind: it lost its CP-CP
// sessions with its link up) gets SVC's CPSVCMG BIND first, with SVC's CP
// capabilities. The end node's own session then joins the same CP server,
// which takes its registration.
func TestAPPNServerBindsFirstOnRebind(t *testing.T) {
	a, url, _ := startSessionPrinter(t)
	enb := connectNewTestRouter(t, a, url, &testLURouter{netID: "CYBER", cp: "ENB", lu: "ENB", cpCPRebind: true})
	ce := newSessionCarrier(t, a, enb)
	svc := a.printerService.appn
	if nn := svc.networkNodeGuests(); len(nn) != 0 {
		t.Fatalf("end node listed as a network node: %+v", nn)
	}
	guests := svc.rebindGuests()
	if len(guests) != 1 || guests[0].peer.NetID+"."+guests[0].peer.CP != "CYBER.ENB" {
		t.Fatalf("rebind guests %+v", guests)
	}
	ce.pendingOpens = append(ce.pendingOpens, 2)
	svc.startServer(guests[0].peer, guests[0].ref, nil)
	svc.startServer(guests[0].peer, guests[0].ref, nil) // one server only

	// SVC's CPSVCMG session and SVC's network node CP capabilities.
	awaitOpen(ce, 2)
	svcBind := unitFromEvent(t, ce.nextOn(2))
	b, err := lu62.ParseBind(appnPIU(svcBind))
	if err != nil || b.PLU != "SNUSNU.SVC" || b.SLU != "CYBER.ENB" || b.Mode != "CPSVCMG" {
		t.Fatalf("SVC's BIND %+v %v", b, err)
	}
	svcRsp, err := lu62.CPSessionResponse(svcBind, "CYBER.ENB")
	if err != nil {
		t.Fatal(err)
	}
	ce.send(2, &wire.SessionEvent{Event: &wire.SessionEvent_BindResult{BindResult: &wire.SessionBindResult{Accepted: true, ReducedUnit: svcRsp.Reduced()}}})
	hsOut, err := lu62.NewHalfSession(lu62.Session{Initiator: lu62.PartnerInitiated, Number: 1}, false, svcBind, svcRsp)
	if err != nil {
		t.Fatal(err)
	}
	hsOut.SetForm(localManagementForm)
	out := &testEndNode{t: t, c: ce, session: 2, hs: hsOut, conv: lu62.NewConversation(hsOut)}
	out.conv.SetForm(lu62.ConversationForm{Tolerant: true})
	nnCaps := out.receive(hasEvent(lu62.EventTurn))
	if gs, err := appn.ParseGDS(eventRecords(nnCaps)); err != nil || len(gs) != 1 {
		t.Fatalf("SVC's CP capabilities %x %v", eventRecords(nnCaps), err)
	} else if nn, err := appn.ParseCPCapabilities(gs[0]); err != nil || !nn {
		t.Fatalf("SVC's CP capabilities %x: nn=%t %v", gs[0].Data, nn, err)
	}
	for _, r := range appnRecords(t, "a2_svc_cpcaps_reply") {
		_ = out.conv.Send(r)
	}
	_ = out.conv.Flush(lu62.FlushEnd, false)
	out.flush()

	// The end node's own CPSVCMG session joins SVC's.
	bind := appnVector(t, "a2_enb_cpsvcmg_bind")
	ce.open(1, "SVC")
	ce.send(1, sessionEventFor(bind, true, true))
	rsp := unitFromEvent(t, ce.nextOn(1))
	if !rsp.IsBindResponse() || rsp.Negative() {
		t.Fatalf("CPSVCMG BIND response %v", rsp)
	}
	hsIn, err := lu62.NewHalfSession(lu62.Session{Initiator: lu62.LocalInitiated, Number: 1}, true, bind, rsp)
	if err != nil {
		t.Fatal(err)
	}
	hsIn.SetForm(localManagementForm)
	in := &testEndNode{t: t, c: ce, session: 1, hs: hsIn, conv: lu62.NewConversation(hsIn)}
	in.conv.SetForm(lu62.ConversationForm{Tolerant: true})
	_ = in.conv.Attach(appn.Attach(appn.TPCPCapabilities, false))
	for _, r := range appnRecords(t, "a2_enb_cpcaps") {
		_ = in.conv.Send(r)
	}
	_ = in.conv.Flush(lu62.FlushTurn, false)
	in.flush()
	if caps := in.receive(hasEvent(lu62.EventEnd)); len(eventRecords(caps)) == 0 {
		t.Fatal("no CP capabilities reply")
	}
	in.register(appnRecords(t, "a2_enb_register"))
	// SVC answers a search on the session it bound first.
	_ = in.conv.AttachBracket(appn.Attach(appn.TPLocate, false))
	for _, r := range appnRecords(t, "b2_enb_locate") {
		_ = in.conv.Send(r)
	}
	_ = in.conv.Flush(lu62.FlushEnd, false)
	in.flush()
	if reply := out.receive(hasEvent(lu62.EventEnd)); len(eventRecords(reply)) == 0 {
		t.Fatal("no search reply on SVC's session")
	}
	svc.mu.Lock()
	servers := len(svc.servers)
	svc.mu.Unlock()
	if servers != 1 {
		t.Fatalf("%d CP servers, want the one SVC started", servers)
	}
}
