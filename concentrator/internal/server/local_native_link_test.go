package server

import (
	"bytes"
	"testing"
	"time"

	wire "github.com/friedkiwi/snusnu/concentrator/internal/wire/routesv1"
	"github.com/friedkiwi/snusnu/sna/appn"
	"github.com/friedkiwi/snusnu/sna/lu62"
	"github.com/friedkiwi/snusnu/sna/piu"
	"github.com/friedkiwi/snusnu/sna/xid3"
	"github.com/gorilla/websocket"
)

// nativeTestLink plays an APPN end node behind a native circuit to SVC:
// every session shares the circuit, told apart by FID2 addresses.
type nativeTestLink struct {
	t       *testing.T
	conn    *websocket.Conn
	circuit []byte
	pending map[linkKey][]lu62.Unit // units read early, by inbound key
}

func (l *nativeTestLink) send(key linkKey, u lu62.Unit) {
	l.t.Helper()
	th0 := byte(0x2c)
	if key.odai {
		th0 |= 2
	}
	if u.Expedited {
		th0 |= 1
	}
	// The end node's sends carry the session's DAF and OAF as SVC reads
	// them in its inbound key.
	data, err := piu.FID2{TH: [6]byte{th0, 0, key.daf, key.oaf, byte(u.SNF >> 8), byte(u.SNF)}, RH: u.RH, RU: u.RU}.Bytes()
	if err != nil {
		l.t.Fatal(err)
	}
	sendTestPIU(l.t, l.conn, l.circuit, data)
}

// next returns SVC's next unit on the session at key (SVC's sends carry
// the key's addresses swapped).
func (l *nativeTestLink) next(key linkKey) lu62.Unit {
	l.t.Helper()
	for i := 0; len(l.pending[key]) == 0; i++ {
		if i == 64 {
			l.t.Fatalf("nothing on session %s", key)
		}
		envelope := readTestEnvelope(l.t, l.conn)
		data := envelope.GetCircuitEvent().GetSnaInformation()
		if data == nil {
			continue // credits, other routers' routes
		}
		p, err := piu.ParseFID2(data)
		if err != nil {
			l.t.Fatal(err)
		}
		k := linkKey{odai: p.TH[0]&2 != 0, daf: p.TH[3], oaf: p.TH[2]}
		l.pending[k] = append(l.pending[k], lu62.Unit{Expedited: p.TH[0]&1 != 0, SNF: uint16(p.TH[4])<<8 | uint16(p.TH[5]), RH: p.RH, RU: p.RU})
	}
	u := l.pending[key][0]
	l.pending[key] = l.pending[key][1:]
	return u
}

// nativeTestSession is one end node session on the link.
type nativeTestSession struct {
	l    *nativeTestLink
	key  linkKey
	hs   *lu62.HalfSession
	conv *lu62.Conversation
}

func (s *nativeTestSession) flush() {
	for _, u := range s.hs.Take() {
		s.l.send(s.key, u)
	}
}

func (s *nativeTestSession) receive(done func([]lu62.ConversationEvent) bool) []lu62.ConversationEvent {
	s.l.t.Helper()
	var all []lu62.ConversationEvent
	for !done(all) {
		events, err := s.conv.Receive(s.l.next(s.key))
		if err != nil {
			s.l.t.Fatal(err)
		}
		all = append(all, events...)
		s.flush()
	}
	return all
}

// Issue #10: an OS/400 end node behind a converter reaches SVC over one
// native circuit, which also carries its 5494 sessions. SVC presents
// itself as a network node in its XID3, answers the end node's CPSVCMG
// BIND, binds its own CPSVCMG session on the same link, answers a search,
// and splices the end node's LU-LU session to another member's router.
// A session from that member back to the end node is spliced onto the
// native link.
func TestAPPNServerOnNativeLink(t *testing.T) {
	a, url, _ := startSessionPrinter(t)
	conn, circuit, _ := openTestPrinterCircuit(t, a, "SVC")
	activateTestPrinterLink(t, conn, circuit)
	enc := connectTestLURouter(t, a, url, "SNAWORLD", "ENC", "ENC")
	cc := newSessionCarrier(t, a, enc)
	sendTestEnvelope(t, conn, &wire.WsEnvelope_CircuitCredit{CircuitCredit: &wire.CircuitCredit{CircuitId: circuit, AllowanceBytes: 1 << 20}})
	l := &nativeTestLink{t: t, conn: conn, circuit: circuit, pending: map[linkKey][]lu62.Unit{}}

	// The end node's CPSVCMG session, at its own addresses (ODAI=0).
	enKey := linkKey{odai: false, daf: 2, oaf: 1}
	var pcid [8]byte
	pcid[0] = 1
	instance := [7]byte{1}
	bind, _, err := lu62.BuildBind(lu62.BindParams{Profile: lu62.ProfileCPSVCMG, PLU: "SOLNET.PRTGUEST", SLU: "SNUSNU.SVC", Mode: "CPSVCMG",
		Instance: &instance, PCID: pcid, PCIDCP: "SOLNET.PRTGUEST", COS: "CPSVCMG", TPF: 4})
	if err != nil {
		t.Fatal(err)
	}
	l.send(enKey, bind)
	rsp := l.next(enKey)
	if !rsp.IsBindResponse() || rsp.Negative() {
		t.Fatalf("CPSVCMG BIND response %v", rsp)
	}
	hsIn, err := lu62.NewHalfSession(lu62.Session{Initiator: lu62.LocalInitiated, Number: 1}, true, bind, rsp)
	if err != nil {
		t.Fatal(err)
	}
	hsIn.SetForm(localManagementForm)
	in := &nativeTestSession{l: l, key: enKey, hs: hsIn, conv: lu62.NewConversation(hsIn)}
	in.conv.SetForm(lu62.ConversationForm{Tolerant: true})
	_ = in.conv.Attach(appn.Attach(appn.TPCPCapabilities, false))
	for _, r := range appnRecords(t, "a2_enb_cpcaps") {
		_ = in.conv.Send(r)
	}
	_ = in.conv.Flush(lu62.FlushTurn, false)
	in.flush()
	in.receive(hasEvent(lu62.EventEnd))

	// SVC's CPSVCMG session comes on the same link, at SVC's addresses.
	svcKey := linkKey{odai: true, daf: linkLocalOAF, oaf: linkFirstAPPNDAF}
	svcBind := l.next(svcKey)
	b, err := lu62.ParseBind(appnPIU(svcBind))
	if err != nil || b.PLU != "SNUSNU.SVC" || b.SLU != "SOLNET.PRTGUEST" || b.Mode != "CPSVCMG" {
		t.Fatalf("SVC's BIND %+v %v", b, err)
	}
	svcRsp, err := lu62.CPSessionResponse(svcBind, "SOLNET.PRTGUEST")
	if err != nil {
		t.Fatal(err)
	}
	l.send(svcKey, svcRsp)
	hsOut, err := lu62.NewHalfSession(lu62.Session{Initiator: lu62.PartnerInitiated, Number: 1}, false, svcBind, svcRsp)
	if err != nil {
		t.Fatal(err)
	}
	hsOut.SetForm(localManagementForm)
	out := &nativeTestSession{l: l, key: svcKey, hs: hsOut, conv: lu62.NewConversation(hsOut)}
	out.conv.SetForm(lu62.ConversationForm{Tolerant: true})
	nnCaps := out.receive(hasEvent(lu62.EventTurn))
	if gs, err := appn.ParseGDS(eventRecords(nnCaps)); err != nil || len(gs) != 1 {
		t.Fatalf("SVC's CP capabilities %x %v", eventRecords(nnCaps), err)
	}
	for _, r := range appnRecords(t, "a2_svc_cpcaps_reply") {
		_ = out.conv.Send(r)
	}
	_ = out.conv.Flush(lu62.FlushEnd, false)
	out.flush()

	// A search for SNAWORLD.ENC, found behind its router's CP.
	_ = in.conv.AttachBracket(appn.Attach(appn.TPLocate, false))
	for _, r := range appnRecords(t, "b2_enb_locate") {
		_ = in.conv.Send(r)
	}
	_ = in.conv.Flush(lu62.FlushEnd, false)
	in.flush()
	found := out.receive(hasEvent(lu62.EventEnd))
	if gs, err := appn.ParseGDS(eventRecords(found)); err != nil || len(gs) != 3 || gs[1].Key != appn.KeyFound {
		t.Fatalf("search reply %x %v", eventRecords(found), err)
	}

	// The LU-LU session from the native link, spliced to ENC's router.
	userKey := linkKey{odai: false, daf: 2, oaf: 4}
	userBind := appnVector(t, "b2_enb_bind")
	cc.pendingOpens = append(cc.pendingOpens, 1)
	l.send(userKey, userBind)
	awaitOpen(cc, 1)
	forward := unitFromEvent(t, cc.nextOn(1))
	if fb, err := lu62.ParseBind(appnPIU(forward)); err != nil || fb.SLU != "SNAWORLD.ENC" {
		t.Fatalf("forwarded BIND %+v %v", fb, err)
	}
	userRsp := lu62.Unit{Expedited: true, SNF: forward.SNF, RH: [3]byte{0xeb, 0x80, 0}, RU: append([]byte(nil), forward.RU...)}
	cc.send(1, &wire.SessionEvent{Event: &wire.SessionEvent_BindResult{BindResult: &wire.SessionBindResult{Accepted: true, ReducedUnit: userRsp.Reduced()}}})
	if got := l.next(userKey); !got.IsBindResponse() || !bytes.Equal(got.RU, userRsp.RU) {
		t.Fatalf("relayed BIND response %v", got)
	}
	data := lu62.Unit{SNF: 1, RH: [3]byte{0x03, 0x91, 0x80}, RU: []byte{0x00, 0x04, 0x12, 0xff}}
	l.send(userKey, data)
	if got := unitFromEvent(t, cc.nextOn(1)); !sameUnit(got, data) {
		t.Fatalf("relayed request %v", got)
	}
	cc.send(1, sessionEventFor(data, false, false))
	if got := l.next(userKey); !sameUnit(got, data) {
		t.Fatalf("relayed reply %v", got)
	}

	// Issue #13: the BIND exchange selected adaptive pacing (byte 9 bit 0
	// in both RUs), so ENC's grant for the end node's paced request
	// reaches the node as a solicited IPM with the window, not as an IPR.
	credit := &wire.SessionEvent{Event: &wire.SessionEvent_PacingCredit{PacingCredit: &wire.SessionPacingCredit{Normal: 1}}}
	cc.send(1, credit)
	if got := l.next(userKey); !got.Expedited || got.RH != [3]byte{0x83, 1, 0} || !bytes.Equal(got.RU, []byte{0, 0, 7}) {
		t.Fatalf("pacing grant on the native link %v", got)
	}
	// A grant with nothing owed is dropped.
	cc.send(1, credit)
	cc.send(1, sessionEventFor(data, false, false))
	if got := l.next(userKey); !sameUnit(got, data) {
		t.Fatalf("after an unowed grant %v", got)
	}
	// The node's unsolicited IPM is acknowledged on the link, not relayed.
	l.send(userKey, lu62.Unit{Expedited: true, RH: [3]byte{0x83, 1, 0}, RU: []byte{0x40, 0, 5}})
	if got := l.next(userKey); !got.Expedited || got.RH != [3]byte{0x83, 1, 0} || !bytes.Equal(got.RU, []byte{0x80, 0, 5}) {
		t.Fatalf("reset acknowledgement %v", got)
	}
	l.send(userKey, data)
	if got := unitFromEvent(t, cc.nextOn(1)); !sameUnit(got, data) {
		t.Fatalf("relayed request after the reset %v", got)
	}
	// Its solicited IPM is a grant for ENC.
	l.send(userKey, lu62.Unit{Expedited: true, RH: [3]byte{0x83, 1, 0}, RU: []byte{0, 0, 6}})
	if got := unitFromEvent(t, cc.nextOn(1)); !got.IsPacingResponse() {
		t.Fatalf("node's IPM relayed as %v", got)
	}

	// ENC binds a session to the end node's LU through SVC: SVC opens it
	// on the native link.
	cc.open(2, "SVC")
	reverse, _, err := lu62.BuildBind(lu62.BindParams{Profile: lu62.ProfileAS400, PLU: "SNAWORLD.ENC", SLU: "SOLNET.S1054504", Mode: "QPCSUPP", PCID: pcid, PCIDCP: "SNAWORLD.ENC"})
	if err != nil {
		t.Fatal(err)
	}
	cc.send(2, sessionEventFor(reverse, true, true))
	revKey := linkKey{odai: true, daf: linkLocalOAF, oaf: linkFirstAPPNDAF + 1}
	got := l.next(revKey)
	if rb, err := lu62.ParseBind(appnPIU(got)); err != nil || !got.IsBindRequest() || rb.SLU != "SOLNET.S1054504" {
		t.Fatalf("BIND on the native link %v: %+v %v", got, rb, err)
	}
	l.send(revKey, lu62.NegativeBindResponse(got, 0x08010000))
	if rsp := unitFromEvent(t, cc.nextOn(2)); !rsp.IsBindResponse() || !rsp.Negative() {
		t.Fatalf("relayed refusal %v", rsp)
	}

	// The refusal ended the session: SVC sends no UNBIND for it, and ENC's
	// retry takes the same addresses with its BIND as their next unit.
	cc.open(3, "SVC")
	cc.send(3, sessionEventFor(reverse, true, true))
	if got := l.next(revKey); !got.IsBindRequest() {
		t.Fatalf("after the refusal, SVC sent %v, not the retried BIND", got)
	}
	// A late UNBIND response at these addresses, as for an UNBIND that
	// ended the previous session there, is not the new session's: it is
	// dropped, and the BIND response still reaches ENC.
	l.send(revKey, lu62.Unit{Expedited: true, RH: [3]byte{0xeb, 0x80, 0}, RU: []byte{0x32}})
	l.send(revKey, lu62.NegativeBindResponse(got, 0x08050000))
	if rsp := unitFromEvent(t, cc.nextOn(3)); !rsp.IsBindResponse() || !rsp.Negative() || !bytes.HasPrefix(rsp.RU, []byte{0x08, 0x05, 0, 0}) {
		t.Fatalf("relayed refusal of the retry %v", rsp)
	}
}

// Losing the native circuit ends the end node's CP server with it.
func TestAPPNServerEndsWithNativeLink(t *testing.T) {
	a, _, _ := startSessionPrinter(t)
	conn, circuit, _ := openTestPrinterCircuit(t, a, "SVC")
	activateTestPrinterLink(t, conn, circuit)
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
	if rsp := l.next(enKey); !rsp.IsBindResponse() || rsp.Negative() {
		t.Fatalf("CPSVCMG BIND response %v", rsp)
	}
	svc := a.printerService.appn
	servers := func() int {
		svc.mu.Lock()
		defer svc.mu.Unlock()
		return len(svc.servers)
	}
	if servers() != 1 {
		t.Fatalf("%d CP servers, want 1", servers())
	}
	sendTestEnvelope(t, conn, &wire.WsEnvelope_CircuitClose{CircuitClose: &wire.CircuitClose{CircuitId: circuit}})
	for deadline := time.Now().Add(3 * time.Second); servers() != 0; time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("CP server outlived its native link")
		}
	}
}

// A guest whose XID3 takes 512-byte BTUs gets SVC's PIUs in segments of
// that size.
func TestPrinterCircuitSegmentsToGuestBTU(t *testing.T) {
	c := &printerCircuit{}
	local, err := xid3.NewLocal("SOLNET.PRTGUEST", "PRTGUEST", [4]byte{0xff, 0xf2, 0x34, 0x56}, 1, xid3.Primary)
	if err != nil {
		t.Fatal(err)
	}
	svc, _ := xid3.NewLocal("SNUSNU.SVC", "SVC", [4]byte{0xff, 0xf1, 0x23, 0x45}, 1, xid3.Secondary)
	if c.xid, err = xid3.NewActivation(svc); err != nil {
		t.Fatal(err)
	}
	if c.maxBTU() != printerMaxBTU {
		t.Fatalf("before XID3: %d", c.maxBTU())
	}
	local.Fixed[21], local.Fixed[22] = 2, 0
	data, _ := local.Bytes()
	if _, err := c.xid.OnPeer(data); err != nil {
		t.Fatal(err)
	}
	if c.maxBTU() != 512 {
		t.Fatalf("guest BTU 512: %d", c.maxBTU())
	}
}
