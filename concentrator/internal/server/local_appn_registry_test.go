package server

import (
	"bytes"
	"testing"
	"time"

	wire "github.com/friedkiwi/snusnu/concentrator/internal/wire/routesv1"
	"github.com/friedkiwi/snusnu/sna/appn"
	"github.com/friedkiwi/snusnu/sna/lu62"
)

// registerRecord is a Register (or Delete) variable naming LUs, with the
// command parameters OS/400 sends on a Register (X'30': central
// registration) or the architecture's unconditional Delete (X'40').
func registerRecord(t *testing.T, del bool, lus ...string) []byte {
	t.Helper()
	params, key := byte(0x30), appn.KeyRegister
	if del {
		params, key = 0x40, appn.KeyDelete
	}
	vs := []appn.Vector{{Key: 0x80, Data: []byte{params}}}
	for _, lu := range lus {
		vs = append(vs, appn.Vector{Key: 0x3d, Data: append([]byte{0x00, 0xf3}, mustName(t, lu)...)})
	}
	return appn.GDS{Key: key, Data: appn.EncodeVectors(vs...)}.Encode()
}

// registrationCount is the number of CP servers with registrations.
func registrationCount(a *App) int {
	svc := a.printerService.appn
	svc.regMu.Lock()
	defer svc.regMu.Unlock()
	return len(svc.registrations)
}

// startEndNodeSession binds an end node's CPSVCMG session from plu to SVC
// on c's circuit for session.
func startEndNodeSession(t *testing.T, c *sessionCarrier, session int, plu string) *testEndNode {
	t.Helper()
	instance := [7]byte{2}
	bind, _, err := lu62.BuildBind(lu62.BindParams{Profile: lu62.ProfileCPSVCMG, PLU: plu, SLU: "SNUSNU.SVC", Mode: "CPSVCMG",
		Instance: &instance, PCID: [8]byte{2}, PCIDCP: plu, COS: "CPSVCMG", TPF: 4})
	if err != nil {
		t.Fatal(err)
	}
	c.open(session, "SVC")
	c.send(session, sessionEventFor(bind, true, true))
	rsp := unitFromEvent(t, c.nextOn(session))
	if !rsp.IsBindResponse() || rsp.Negative() {
		t.Fatalf("CPSVCMG BIND response %v", rsp)
	}
	hs, err := lu62.NewHalfSession(lu62.Session{Initiator: lu62.LocalInitiated, Number: 1}, true, bind, rsp)
	if err != nil {
		t.Fatal(err)
	}
	hs.SetForm(localManagementForm)
	e := &testEndNode{t: t, c: c, session: session, hs: hs, conv: lu62.NewConversation(hs)}
	e.conv.SetForm(lu62.ConversationForm{Tolerant: true})
	return e
}

// nextRegistered returns the next registered LU snapshot c's router gets.
func nextRegistered(t *testing.T, c *sessionCarrier) *wire.RegisteredLuSnapshot {
	t.Helper()
	for i := 0; len(c.registered) == 0; i++ {
		if i == 256 {
			t.Fatal("no registered LU snapshot")
		}
		c.handle(readTestEnvelope(t, c.r.conn))
	}
	s := c.registered[0]
	c.registered = c.registered[1:]
	return s
}

func registeredSet(s *wire.RegisteredLuSnapshot) map[string][]string {
	out := map[string][]string{}
	for _, cp := range s.ControlPoints {
		key := cp.HostingCp.Netid + "." + cp.HostingCp.Name
		out[key] = []string{}
		for _, lu := range cp.Lus {
			out[key] = append(out[key], lu.Netid+"."+lu.Name)
		}
	}
	return out
}

// renamed replaces the first EBCDIC occurrence of from with to, a name of
// the same length.
func renamed(t *testing.T, b []byte, from, to string) []byte {
	t.Helper()
	f, g := mustName(t, from), mustName(t, to)
	if len(f) != len(g) || !bytes.Contains(b, f) {
		t.Fatalf("cannot rename %s to %s", from, to)
	}
	return bytes.Replace(b, f, g, 1)
}

// An end node registers LUs with SVC. SVC tells the end node's router, which
// publishes them as routes of the end node's CP; another member's search
// finds one at that CP, and SVC splices the BIND that follows to the
// router's route for it. A Delete and the end of the CP-CP session withdraw
// them again.
func TestAPPNRegisteredLUsReachTheDirectory(t *testing.T) {
	a, url, _ := startSessionPrinter(t)
	enb := connectTestLURouter(t, a, url, "CYBER", "ENB", "ENB")
	enc := connectTestLURouter(t, a, url, "SNAWORLD", "ENC", "ENC")
	ce, cc := newSessionCarrier(t, a, enb), newSessionCarrier(t, a, enc)

	// ENC registers two LUs of its NETID and one of another, which does
	// not count.
	en := startEndNodeSession(t, cc, 1, "SNAWORLD.ENC")
	en.register([][]byte{registerRecord(t, false, "SNAWORLD.AP1", "SNAWORLD.ENC", "CYBER.FOREIGN")})
	got := nextRegistered(t, cc)
	if got.Revision != 1 || !bytes.Equal(got.RecipientEpoch, enc.welcome.ConnectionEpoch) {
		t.Fatalf("registered snapshot %+v", got)
	}
	if set := registeredSet(got); len(set) != 1 || len(set["SNAWORLD.ENC"]) != 2 ||
		set["SNAWORLD.ENC"][0] != "SNAWORLD.AP1" || set["SNAWORLD.ENC"][1] != "SNAWORLD.ENC" {
		t.Fatalf("registered LUs %v", set)
	}

	// The router publishes SNAWORLD.AP1 as an LU 6.2 route of its CP.
	ap1 := &wire.RouteReference{RouterId: enc.welcome.RouterId, Epoch: enc.welcome.ConnectionEpoch, RouteId: 3, RouteGeneration: 1}
	sendTestEnvelope(t, enc.conn, &wire.WsEnvelope_PublishRoutes{PublishRoutes: &wire.RouteSnapshot{Epoch: enc.welcome.ConnectionEpoch, Revision: 2, Routes: []*wire.RouteExport{
		{Id: 1, Generation: 1, Resource: &wire.RouteExport_ControlPoint{ControlPoint: &wire.SnaName{Netid: "SNAWORLD", Name: "ENC"}}},
		{Id: 2, Generation: 1, Resource: &wire.RouteExport_LogicalUnit{LogicalUnit: &wire.LuReachability{Lu: &wire.SnaName{Netid: "SNAWORLD", Name: "ENC"}, HostingCp: &wire.SnaName{Netid: "SNAWORLD", Name: "ENC"}, SupportedTypes: []wire.LuType{wire.LuType_LU_TYPE_6_2}}}},
		{Id: 3, Generation: 1, Resource: &wire.RouteExport_LogicalUnit{LogicalUnit: &wire.LuReachability{Lu: &wire.SnaName{Netid: "SNAWORLD", Name: "AP1"}, HostingCp: &wire.SnaName{Netid: "SNAWORLD", Name: "ENC"}, SupportedTypes: []wire.LuType{wire.LuType_LU_TYPE_6_2}}}},
	}}})
	for deadline := time.Now().Add(3 * time.Second); ; time.Sleep(5 * time.Millisecond) {
		if s := a.hub.session(uuidBytesString(enc.welcome.RouterId)); s != nil && a.hub.routeForRef(s, ap1) != nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("route snapshot not applied")
		}
	}

	// ENB searches for SNAWORLD.AP1 and finds it at SNAWORLD.ENC.
	in, out := startCPSessions(t, ce)
	_ = in.conv.AttachBracket(appn.Attach(appn.TPLocate, false))
	for _, r := range appnRecords(t, "b2_enb_locate") {
		if bytes.Contains(r, mustName(t, "SNAWORLD.ENC")) {
			r = renamed(t, r, "SNAWORLD.ENC", "SNAWORLD.AP1")
		}
		_ = in.conv.Send(r)
	}
	_ = in.conv.Flush(lu62.FlushEnd, false)
	in.flush()
	found := out.receive(hasEvent(lu62.EventEnd))
	gs, err := appn.ParseGDS(eventRecords(found))
	if err != nil || len(gs) != 3 || gs[1].Key != appn.KeyFound {
		t.Fatalf("search reply %x %v", eventRecords(found), err)
	}
	if !bytes.Contains(gs[1].Data, append([]byte{0x3c, 0x00, 0xf4}, mustName(t, "SNAWORLD.ENC")...)) ||
		!bytes.Contains(gs[1].Data, mustName(t, "SNAWORLD.AP1")) {
		t.Fatalf("Found without the registering CP: %x", gs[1].Data)
	}

	// The BIND goes to the router's route for SNAWORLD.AP1.
	userBind := appnVector(t, "b2_enb_bind")
	userBind.RU = renamed(t, userBind.RU, "SNAWORLD.ENC", "SNAWORLD.AP1")
	cc.targets = append(cc.targets, ap1)
	cc.pendingOpens = append(cc.pendingOpens, 2)
	ce.open(3, "SVC")
	ce.send(3, sessionEventFor(userBind, true, true))
	awaitOpen(cc, 2)
	forward := unitFromEvent(t, cc.nextOn(2))
	if fb, err := lu62.ParseBind(appnPIU(forward)); err != nil || fb.SLU != "SNAWORLD.AP1" {
		t.Fatalf("forwarded BIND %+v %v", fb, err)
	}

	// A Delete withdraws SNAWORLD.AP1.
	en.register([][]byte{registerRecord(t, true, "SNAWORLD.AP1")})
	got = nextRegistered(t, cc)
	if set := registeredSet(got); got.Revision != 2 || len(set["SNAWORLD.ENC"]) != 1 || set["SNAWORLD.ENC"][0] != "SNAWORLD.ENC" {
		t.Fatalf("after Delete: revision %d %v", got.Revision, set)
	}

	// The end of the CP-CP session withdraws the rest.
	sendTestEnvelope(t, enc.conn, &wire.WsEnvelope_CircuitClose{CircuitClose: &wire.CircuitClose{CircuitId: uuidBytes(cc.circuits[1])}})
	got = nextRegistered(t, cc)
	if got.Revision != 3 || len(got.ControlPoints) != 0 {
		t.Fatalf("after the CP-CP session: %+v", got)
	}
}

// A CP-CP session whose BIND names the router's LU rather than its verified
// CP may run, but its registrations do not count.
func TestAPPNRegistrationNeedsTheVerifiedCP(t *testing.T) {
	a, url, _ := startSessionPrinter(t)
	enc := connectTestLURouter(t, a, url, "SNAWORLD", "ENC", "ENCLU")
	cc := newSessionCarrier(t, a, enc)
	en := startEndNodeSession(t, cc, 1, "SNAWORLD.ENCLU")
	en.register([][]byte{registerRecord(t, false, "SNAWORLD.AP1")})
	svc := a.printerService.appn
	svc.regMu.Lock()
	n := len(svc.registrations)
	svc.regMu.Unlock()
	if n != 0 || len(cc.registered) != 0 {
		t.Fatalf("%d registrations, %d snapshots; want none", n, len(cc.registered))
	}
}

func TestRegisteredName(t *testing.T) {
	for _, tc := range []struct {
		res  appn.Resource
		want string
	}{
		{appn.Resource{Type: appn.ResourceLU, Name: "CYBER.APP1"}, "CYBER.APP1"},
		{appn.Resource{Type: appn.ResourceLU, Name: "APP1"}, "CYBER.APP1"},
		{appn.Resource{Type: appn.ResourceLU, Name: "OTHER.APP1"}, ""},
		{appn.Resource{Type: appn.ResourceENCP, Name: "CYBER.ENB"}, ""},
		{appn.Resource{Type: appn.ResourceLU, Name: "CYBER.1APP"}, ""},
	} {
		if got, ok := registeredName(tc.res, "CYBER"); got != tc.want || ok != (tc.want != "") {
			t.Errorf("registeredName(%+v) = %q, %t; want %q", tc.res, got, ok, tc.want)
		}
	}
}

// An end node on a native link to SVC registers an LU that no router
// publishes: a member's BIND for it goes to the end node on that link.
func TestAPPNRegisteredLUOnNativeLink(t *testing.T) {
	a, url, _ := startSessionPrinter(t)
	conn, circuit, _ := openTestPrinterCircuit(t, a, "SVC")
	activateTestPrinterLink(t, conn, circuit)
	enc := connectTestLURouter(t, a, url, "SNAWORLD", "ENC", "ENC")
	cc := newSessionCarrier(t, a, enc)
	sendTestEnvelope(t, conn, &wire.WsEnvelope_CircuitCredit{CircuitCredit: &wire.CircuitCredit{CircuitId: circuit, AllowanceBytes: 1 << 20}})
	l := &nativeTestLink{t: t, conn: conn, circuit: circuit, pending: map[linkKey][]lu62.Unit{}}

	enKey := linkKey{odai: false, daf: 2, oaf: 1}
	instance := [7]byte{1}
	bind, _, err := lu62.BuildBind(lu62.BindParams{Profile: lu62.ProfileCPSVCMG, PLU: "SOLNET.PRTGUEST", SLU: "SNUSNU.SVC", Mode: "CPSVCMG",
		Instance: &instance, PCID: [8]byte{1}, PCIDCP: "SOLNET.PRTGUEST", COS: "CPSVCMG", TPF: 4})
	if err != nil {
		t.Fatal(err)
	}
	l.send(enKey, bind)
	rsp := l.next(enKey)
	if !rsp.IsBindResponse() || rsp.Negative() {
		t.Fatalf("CPSVCMG BIND response %v", rsp)
	}
	hs, err := lu62.NewHalfSession(lu62.Session{Initiator: lu62.LocalInitiated, Number: 1}, true, bind, rsp)
	if err != nil {
		t.Fatal(err)
	}
	hs.SetForm(localManagementForm)
	in := &nativeTestSession{l: l, key: enKey, hs: hs, conv: lu62.NewConversation(hs)}
	in.conv.SetForm(lu62.ConversationForm{Tolerant: true})
	_ = in.conv.AttachBracket(appn.Attach(appn.TPRegister, true))
	_ = in.conv.Send(registerRecord(t, false, "SOLNET.AP1"))
	_ = in.conv.Flush(lu62.FlushEnd, true)
	in.flush()
	if u := l.next(enKey); u.IsRequest() || u.Negative() {
		t.Fatalf("registration answered %v", u)
	} else if _, err := in.conv.Receive(u); err != nil {
		t.Fatal(err)
	}

	// ENC's BIND for SOLNET.AP1 reaches the end node on its native link.
	cc.open(2, "SVC")
	reverse, _, err := lu62.BuildBind(lu62.BindParams{Profile: lu62.ProfileAS400, PLU: "SNAWORLD.ENC", SLU: "SOLNET.AP1", Mode: "QPCSUPP", PCID: [8]byte{3}, PCIDCP: "SNAWORLD.ENC"})
	if err != nil {
		t.Fatal(err)
	}
	cc.send(2, sessionEventFor(reverse, true, true))
	revKey := linkKey{odai: true, daf: linkLocalOAF, oaf: linkFirstAPPNDAF}
	got := l.next(revKey)
	if rb, err := lu62.ParseBind(appnPIU(got)); err != nil || !got.IsBindRequest() || rb.SLU != "SOLNET.AP1" {
		t.Fatalf("BIND on the native link %v: %+v %v", got, rb, err)
	}

	// After the end node's Delete, a search for SOLNET.AP1 finds nothing.
	svc := a.printerService.appn
	if _, ok := svc.lookup(enc.owner, "SOLNET.AP1"); !ok {
		t.Fatal("SOLNET.AP1 not found before its Delete")
	}
	_ = in.conv.AttachBracket(appn.Attach(appn.TPRegister, true))
	_ = in.conv.Send(registerRecord(t, true, "SOLNET.AP1"))
	_ = in.conv.Flush(lu62.FlushEnd, true)
	in.flush()
	for deadline := time.Now().Add(3 * time.Second); ; time.Sleep(5 * time.Millisecond) {
		if _, ok := svc.lookup(enc.owner, "SOLNET.AP1"); !ok {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("SOLNET.AP1 found after its Delete")
		}
	}
}

// The Delete forms the architecture defines: LU entries after the ENCP's
// X'3C', and the ENCP's own X'3D', which takes its subordinate LUs with it.
// A Delete reply (X'80' byte 2 bit 0) is a network node's and changes
// nothing.
func TestAPPNDeleteForms(t *testing.T) {
	a, url, _ := startSessionPrinter(t)
	enc := connectTestLURouter(t, a, url, "SNAWORLD", "ENC", "ENC")
	cc := newSessionCarrier(t, a, enc)
	en := startEndNodeSession(t, cc, 1, "SNAWORLD.ENC")
	en.register([][]byte{registerRecord(t, false, "SNAWORLD.AP1", "SNAWORLD.AP2", "SNAWORLD.ENC")})
	if set := registeredSet(nextRegistered(t, cc)); len(set["SNAWORLD.ENC"]) != 3 {
		t.Fatalf("registered %v", set)
	}

	encp := append([]byte{0x00, 0xf4}, mustName(t, "SNAWORLD.ENC")...)
	reply := appn.GDS{Key: appn.KeyDelete, Data: appn.EncodeVectors(
		appn.Vector{Key: 0x80, Data: []byte{0x80}},
		appn.Vector{Key: 0x3d, Data: append([]byte{0x00, 0xf3}, mustName(t, "SNAWORLD.AP1")...)},
	)}.Encode()
	withParent := appn.GDS{Key: appn.KeyDelete, Data: appn.EncodeVectors(
		appn.Vector{Key: 0x80, Data: []byte{0x40}},
		appn.Vector{Key: 0x37, Data: []byte{0, 1}},
		appn.Vector{Key: 0x3c, Data: encp},
		appn.Vector{Key: 0x3d, Data: append([]byte{0x00, 0xf3}, mustName(t, "AP2")...)},
	)}.Encode()
	en.register([][]byte{reply, withParent})
	got := nextRegistered(t, cc)
	if set := registeredSet(got); got.Revision != 2 || len(set["SNAWORLD.ENC"]) != 2 ||
		set["SNAWORLD.ENC"][0] != "SNAWORLD.AP1" || set["SNAWORLD.ENC"][1] != "SNAWORLD.ENC" {
		t.Fatalf("after the reply and the Delete of AP2: revision %d %v", got.Revision, set)
	}

	// Deleting the end node's CP entry deletes all its LUs.
	en.register([][]byte{appn.GDS{Key: appn.KeyDelete, Data: appn.EncodeVectors(
		appn.Vector{Key: 0x80, Data: []byte{0x40}}, appn.Vector{Key: 0x3d, Data: encp})}.Encode()})
	if got := nextRegistered(t, cc); got.Revision != 3 || len(got.ControlPoints) != 0 {
		t.Fatalf("after deleting the CP: %+v", got)
	}
	// Registering again works.
	en.register([][]byte{registerRecord(t, false, "SNAWORLD.AP3")})
	if got := nextRegistered(t, cc); got.Revision != 4 || registeredSet(got)["SNAWORLD.ENC"][0] != "SNAWORLD.AP3" {
		t.Fatalf("after registering again: %+v", got)
	}
}

// A new CP-CP session from the same end node replaces the old CP server:
// the old one's registrations go, and its later end does not take the new
// one's with it.
func TestAPPNReplacedCPServerKeepsNewRegistrations(t *testing.T) {
	a, url, _ := startSessionPrinter(t)
	enc := connectTestLURouter(t, a, url, "SNAWORLD", "ENC", "ENC")
	cc := newSessionCarrier(t, a, enc)
	old := startEndNodeSession(t, cc, 1, "SNAWORLD.ENC")
	old.register([][]byte{registerRecord(t, false, "SNAWORLD.AP1")})
	if got := nextRegistered(t, cc); got.Revision != 1 {
		t.Fatalf("first registration %+v", got)
	}

	en := startEndNodeSession(t, cc, 3, "SNAWORLD.ENC")
	if got := nextRegistered(t, cc); got.Revision != 2 || len(got.ControlPoints) != 0 {
		t.Fatalf("after the replacement: %+v", got)
	}
	en.register([][]byte{registerRecord(t, false, "SNAWORLD.AP2")})
	if set := registeredSet(nextRegistered(t, cc)); len(set["SNAWORLD.ENC"]) != 1 || set["SNAWORLD.ENC"][0] != "SNAWORLD.AP2" {
		t.Fatalf("new registration %v", set)
	}
	// The old session's circuit ends late; the new registrations stay.
	sendTestEnvelope(t, enc.conn, &wire.WsEnvelope_CircuitClose{CircuitClose: &wire.CircuitClose{CircuitId: uuidBytes(cc.circuits[1])}})
	en.register([][]byte{registerRecord(t, false, "SNAWORLD.AP3")})
	got := nextRegistered(t, cc)
	if set := registeredSet(got); got.Revision != 4 || len(set["SNAWORLD.ENC"]) != 2 {
		t.Fatalf("after the old circuit ended: revision %d %v", got.Revision, set)
	}
	if n := registrationCount(a); n != 1 {
		t.Fatalf("%d registrations; want 1", n)
	}
}

// The end node's UNBIND of SVC's own CP-CP session ends the pair: SVC
// withdraws the registrations and unbinds the end node's session.
func TestAPPNSVCSessionUnbindWithdraws(t *testing.T) {
	a, url, _ := startSessionPrinter(t)
	enb := connectTestLURouter(t, a, url, "CYBER", "ENB", "ENB")
	ce := newSessionCarrier(t, a, enb)
	in, out := startCPSessions(t, ce)
	in.register([][]byte{registerRecord(t, false, "CYBER.AP1")})
	if set := registeredSet(nextRegistered(t, ce)); len(set["CYBER.ENB"]) != 1 {
		t.Fatalf("registered %v", set)
	}
	out.hs.Unbind()
	out.flush()
	if got := nextRegistered(t, ce); got.Revision != 2 || len(got.ControlPoints) != 0 {
		t.Fatalf("after SVC's session ended: %+v", got)
	}
	for {
		u := unitFromEvent(t, ce.nextOn(1))
		if u.IsRequest() && len(u.RU) != 0 && u.RU[0] == 0x32 {
			break // UNBIND of the end node's session
		}
	}
	if n := registrationCount(a); n != 0 {
		t.Fatalf("%d registrations after the pair ended", n)
	}
}

// Registrations belong to the router connection their CP-CP session runs
// on: a reconnected router starts with none, at a new epoch, and its own
// registrations start their revisions again.
func TestAPPNRegistrationsFollowRouterReconnect(t *testing.T) {
	a, url, _ := startSessionPrinter(t)
	enc := connectTestLURouter(t, a, url, "SNAWORLD", "ENC", "ENC")
	cc := newSessionCarrier(t, a, enc)
	en := startEndNodeSession(t, cc, 1, "SNAWORLD.ENC")
	en.register([][]byte{registerRecord(t, false, "SNAWORLD.AP1")})
	_ = nextRegistered(t, cc)

	enc2 := reconnectTestLURouter(t, a, url, enc)
	for deadline := time.Now().Add(3 * time.Second); registrationCount(a) != 0; time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the old connection's registrations stayed")
		}
	}
	cc2 := newSessionCarrier(t, a, enc2)
	en2 := startEndNodeSession(t, cc2, 1, "SNAWORLD.ENC")
	en2.register([][]byte{registerRecord(t, false, "SNAWORLD.AP2")})
	got := nextRegistered(t, cc2)
	if got.Revision != 1 || !bytes.Equal(got.RecipientEpoch, enc2.welcome.ConnectionEpoch) ||
		registeredSet(got)["SNAWORLD.ENC"][0] != "SNAWORLD.AP2" {
		t.Fatalf("on the new connection: %+v", got)
	}
	// A late publish for the router changes nothing it was sent.
	a.printerService.appn.publishRegistered(uuidBytesString(enc2.welcome.RouterId))
	en2.register([][]byte{registerRecord(t, true, "SNAWORLD.AP2")})
	if got := nextRegistered(t, cc2); got.Revision != 2 || len(got.ControlPoints) != 0 {
		t.Fatalf("Delete on the new connection: %+v", got)
	}
}
