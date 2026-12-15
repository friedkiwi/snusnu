package server

import (
	"bytes"
	"testing"
	"time"

	wire "github.com/friedkiwi/snusnu/concentrator/internal/wire/routesv1"
	"github.com/friedkiwi/snusnu/sna/appn"
	"github.com/friedkiwi/snusnu/sna/lu62"
)

// registerRecord is a Register (or Delete) variable naming LUs.
func registerRecord(t *testing.T, del bool, lus ...string) []byte {
	t.Helper()
	var vs []appn.Vector
	for _, lu := range lus {
		vs = append(vs, appn.Vector{Key: 0x3d, Data: append([]byte{0x00, 0xf3}, mustName(t, lu)...)})
	}
	key := appn.KeyRegister
	if del {
		key = appn.KeyDelete
	}
	return appn.GDS{Key: key, Data: appn.EncodeVectors(vs...)}.Encode()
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
}
