package server

import (
	"bytes"
	"testing"
	"time"

	wire "github.com/friedkiwi/snusnu/concentrator/internal/wire/routesv1"
	"github.com/friedkiwi/snusnu/sna/appn"
	"github.com/friedkiwi/snusnu/sna/lu62"
)

// nnRecords splits GDS variables into conversation records.
func nnRecords(t *testing.T, data []byte) [][]byte {
	t.Helper()
	gs, err := appn.ParseGDS(data)
	if err != nil {
		t.Fatal(err)
	}
	var out [][]byte
	for _, g := range gs {
		out = append(out, g.Encode())
	}
	return out
}

func (e *testEndNode) sendBracket(tp []byte, records [][]byte) {
	e.t.Helper()
	if err := e.conv.AttachBracket(appn.Attach(tp, false)); err != nil {
		e.t.Fatal(err)
	}
	for _, r := range records {
		_ = e.conv.Send(r)
	}
	_ = e.conv.Flush(lu62.FlushEnd, false)
	e.flush()
}

// startNetworkNodeClient brings up SVC's CP-CP sessions with the network
// node SOLNET.NN on carrier cn: SVC's session (out) first, then the
// network node's (in), with CP capabilities both ways.
func startNetworkNodeClient(t *testing.T, svc *appnService, cn *sessionCarrier) (in, out *testEndNode) {
	t.Helper()
	if guests := svc.networkNodeGuests(); len(guests) != 1 {
		t.Fatalf("network node guests %+v", guests)
	}
	return startNetworkNodeClientFor(t, svc, cn, "SOLNET.NN")
}

// startNetworkNodeClientFor is startNetworkNodeClient for the network
// node nnCP, one of several.
func startNetworkNodeClientFor(t *testing.T, svc *appnService, cn *sessionCarrier, nnCP string) (in, out *testEndNode) {
	t.Helper()
	var guests []cpGuest
	for _, g := range svc.networkNodeGuests() {
		if g.peer.NetID+"."+g.peer.CP == nnCP {
			guests = append(guests, g)
		}
	}
	if len(guests) != 1 {
		t.Fatalf("network node guests %+v", svc.networkNodeGuests())
	}
	cn.pendingOpens = append(cn.pendingOpens, 1)
	svc.startClient(guests[0].peer, guests[0].ref, guests[0].hpr, nil)
	svc.startClient(guests[0].peer, guests[0].ref, guests[0].hpr, nil) // one client only

	// SVC's CPSVCMG session, and SVC's end node CP capabilities.
	awaitOpen(cn, 1)
	svcBind := unitFromEvent(t, cn.nextOn(1))
	b, err := lu62.ParseBind(appnPIU(svcBind))
	if err != nil || b.PLU != "SNUSNU.SVC" || b.SLU != nnCP || b.Mode != "CPSVCMG" {
		t.Fatalf("SVC's BIND %+v %v", b, err)
	}
	svcRsp, err := lu62.CPSessionResponse(svcBind, nnCP)
	if err != nil {
		t.Fatal(err)
	}
	cn.send(1, &wire.SessionEvent{Event: &wire.SessionEvent_BindResult{BindResult: &wire.SessionBindResult{Accepted: true, ReducedUnit: svcRsp.Reduced()}}})
	hsOut, err := lu62.NewHalfSession(lu62.Session{Initiator: lu62.PartnerInitiated, Number: 1}, false, svcBind, svcRsp)
	if err != nil {
		t.Fatal(err)
	}
	hsOut.SetForm(localManagementForm)
	out = &testEndNode{t: t, c: cn, session: 1, hs: hsOut, conv: lu62.NewConversation(hsOut)}
	out.conv.SetForm(lu62.ConversationForm{Tolerant: true})
	caps := out.receive(hasEvent(lu62.EventTurn))
	gs, err := appn.ParseGDS(eventRecords(caps))
	if err != nil || len(gs) != 1 {
		t.Fatalf("SVC's CP capabilities %x %v", eventRecords(caps), err)
	}
	if nn, err := appn.ParseCPCapabilities(gs[0]); err != nil || nn || !appn.SearchesEndNode(gs[0]) {
		t.Fatalf("SVC's CP capabilities %x: nn=%t %v", gs[0].Data, nn, err)
	}
	for _, r := range nnRecords(t, appn.NNCapabilities()) {
		_ = out.conv.Send(r)
	}
	_ = out.conv.Flush(lu62.FlushEnd, false)
	out.flush()

	// The network node's CPSVCMG session and CP capabilities.
	nnBind, _, err := lu62.BuildBind(lu62.BindParams{Profile: lu62.ProfileCPSVCMG, PLU: nnCP, SLU: "SNUSNU.SVC", Mode: "CPSVCMG",
		Instance: &[7]byte{1}, PCID: [8]byte{1, 2, 3, 4, 5, 6, 7, 8}, COS: "CPSVCMG", TPF: 4})
	if err != nil {
		t.Fatal(err)
	}
	cn.open(2, "SVC")
	cn.send(2, sessionEventFor(nnBind, true, true))
	rsp := unitFromEvent(t, cn.nextOn(2))
	if !rsp.IsBindResponse() || rsp.Negative() {
		t.Fatalf("network node's CPSVCMG BIND answered %v", rsp)
	}
	hsIn, err := lu62.NewHalfSession(lu62.Session{Initiator: lu62.LocalInitiated, Number: 1}, true, nnBind, rsp)
	if err != nil {
		t.Fatal(err)
	}
	hsIn.SetForm(localManagementForm)
	in = &testEndNode{t: t, c: cn, session: 2, hs: hsIn, conv: lu62.NewConversation(hsIn)}
	in.conv.SetForm(lu62.ConversationForm{Tolerant: true})
	_ = in.conv.Attach(appn.Attach(appn.TPCPCapabilities, false))
	for _, r := range nnRecords(t, appn.NNCapabilities()) {
		_ = in.conv.Send(r)
	}
	_ = in.conv.Flush(lu62.FlushTurn, false)
	in.flush()
	reply := in.receive(hasEvent(lu62.EventEnd))
	if gs, err := appn.ParseGDS(eventRecords(reply)); err != nil || len(gs) != 1 || !appn.SearchesEndNode(gs[0]) {
		t.Fatalf("SVC's CP capabilities reply %x %v", eventRecords(reply), err)
	}
	return in, out
}

// tgFlagsTo returns the flags of the TG Identifier (X'4680') to partner
// in data, the last one there.
func tgFlagsTo(t *testing.T, data []byte, partner string) byte {
	t.Helper()
	name := mustName(t, partner)
	for i := len(data) - len(name) - 1; i >= 3; i-- {
		if data[i-3] == 0x80 && int(data[i-1]) == len(name) && bytes.Equal(data[i:i+len(name)], name) {
			return data[i+len(name)]
		}
	}
	t.Fatalf("no TG vector to %s in %x", partner, data)
	return 0
}

// SVC's TG to a network node on Enterprise Extender is HPR only. The TG
// vectors SVC gives that node say HPR and the RTP tower are supported
// (X'21'), or the node finds no route to an LU behind SVC (lab: V5R4 sent
// no BIND).
func TestAPPNClientTGVectorForEENetworkNode(t *testing.T) {
	a, url, _ := startSessionPrinter(t)
	nn := connectTestEENetworkNode(t, a, url, "SOLNET", "NN", "NN")
	connectTestLURouter(t, a, url, "SNAWORLD", "ENC", "ENC")
	cn := newSessionCarrier(t, a, nn)
	svc := a.printerService.appn
	in, out := startNetworkNodeClient(t, svc, cn)

	in.sendBracket(appn.TPLocate, appnRecords(t, "b2_enb_locate"))
	found := eventRecords(out.receive(hasEvent(lu62.EventEnd)))
	if flags := tgFlagsTo(t, found, "SOLNET.NN"); flags != appn.TGFlagHPR|appn.TGFlagRTP {
		t.Fatalf("Found TG vector flags %#02x, want X'21'", flags)
	}

	o := svc.client(nn.owner, "SOLNET.NN")
	o.mu.Lock()
	err := o.k.machine.(*cpClient).locate("SOLNET.EN2LU", "SNAWORLD.ENC", func(*appn.Reply, error) {})
	o.k.deliver(o.k.machine.(*cpClient).take(), err)
	o.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	request := eventRecords(out.receive(hasEvent(lu62.EventEnd)))
	if flags := tgFlagsTo(t, request, "SOLNET.NN"); flags != appn.TGFlagHPR|appn.TGFlagRTP {
		t.Fatalf("Locate TG vector flags %#02x, want X'21'", flags)
	}
}

// A router publishes SOLNET.NN as a network node: SVC becomes its end node
// client. SVC binds its CPSVCMG session first and sends end node CP
// capabilities that ask to be searched; the network node binds its own
// session. SVC answers the network node's searches from the directory of
// the guest's owner (an LU of another NETID: found at SVC; an LU of
// SOLNET: not SVC's to claim), and its own search gets the network node's
// reply.
func TestAPPNClientOfNetworkNodeGuest(t *testing.T) {
	a, url, _ := startSessionPrinter(t)
	nn := connectTestRouterNode(t, a, url, "SOLNET", "NN", "NN", true)
	enc := connectTestLURouter(t, a, url, "SNAWORLD", "ENC", "ENC")
	cn, cc := newSessionCarrier(t, a, nn), newSessionCarrier(t, a, enc)
	svc := a.printerService.appn

	in, out := startNetworkNodeClient(t, svc, cn)

	// The network node searches SVC for SNAWORLD.ENC: SVC owns it as an
	// end node.
	in.sendBracket(appn.TPLocate, appnRecords(t, "b2_enb_locate"))
	found := out.receive(hasEvent(lu62.EventEnd))
	gs, err := appn.ParseGDS(eventRecords(found))
	if err != nil {
		t.Fatal(err)
	}
	r, err := appn.ParseReply(gs)
	if err != nil || !r.Found || r.OwnerCP() != "SNUSNU.SVC" {
		t.Fatalf("reply %+v %v", r, err)
	}
	if flags := tgFlagsTo(t, eventRecords(found), "SOLNET.NN"); flags != 0 {
		t.Fatalf("LLC TG vector flags %#02x, want none", flags)
	}

	// The network node binds to SNAWORLD.ENC on its route into SVC, which
	// ends there: SVC goes on to ENC's CP, both hops taken.
	into := appn.TG{Number: 1, Partner: "SNUSNU.SVC", Flags: 0x20}
	route, err := appn.RouteSelection(into)
	if err != nil {
		t.Fatal(err)
	}
	route.Data[1] = 1
	nnBindToENC, err := lu62.ReplaceRSCV(appnVector(t, "b2_enb_bind"), route.Data)
	if err != nil {
		t.Fatal(err)
	}
	cn.open(3, "SVC")
	cc.pendingOpens = append(cc.pendingOpens, 1)
	cn.send(3, sessionEventFor(nnBindToENC, true, true))
	awaitOpen(cc, 1)
	forward := unitFromEvent(t, cc.nextOn(1))
	rscv, err := lu62.RSCV(forward)
	if err != nil {
		t.Fatal(err)
	}
	hops, err := appn.ParseRoute(rscv)
	if err != nil || rscv[1] != 2 || len(hops) != 2 || hops[0] != into || hops[1] != (appn.TG{Number: 1, Partner: "SNAWORLD.ENC"}) {
		t.Fatalf("forwarded route %x %+v %v", rscv, hops, err)
	}

	// A search for an LU of SOLNET is the network node's own business.
	locate := appnVector(t, "b2_enb_locate")
	ru := locate.RU[locate.RU[0]:]
	ru = bytes.Replace(ru, mustName(t, "SNAWORLD.ENC"), mustName(t, "SOLNET.XYZZY"), 1)
	in.sendBracket(appn.TPLocate, nnRecords(t, ru))
	notFound := out.receive(hasEvent(lu62.EventEnd))
	if gs, err = appn.ParseGDS(eventRecords(notFound)); err != nil {
		t.Fatal(err)
	}
	if r, err := appn.ParseReply(gs); err != nil || r.Found || r.Sense != appn.SenseNotFound {
		t.Fatalf("own-NETID reply %+v %v", r, err)
	}

	// SVC searches the network node for SOLNET.EN2LU behind it.
	o := svc.client(nn.owner, "SOLNET.NN")
	var got *appn.Reply
	o.mu.Lock()
	err = o.k.machine.(*cpClient).locate("SOLNET.EN2LU", "SNAWORLD.ENC", func(r *appn.Reply, err error) { got = r })
	o.k.deliver(o.k.machine.(*cpClient).take(), err)
	o.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	request := out.receive(hasEvent(lu62.EventEnd))
	gs, err = appn.ParseGDS(eventRecords(request))
	if err != nil {
		t.Fatal(err)
	}
	s, err := appn.ParseSearch(gs)
	if err != nil || s.Target.Name != "SOLNET.EN2LU" {
		t.Fatalf("SVC's search %+v %v", s, err)
	}
	answer, err := s.Found(appn.Answer{Server: "SOLNET.NN", OwnerCP: "SOLNET.EN2", LU: "SOLNET.EN2LU", OwnerTG: 3})
	if err != nil {
		t.Fatal(err)
	}
	in.sendBracket(appn.TPLocate, nnRecords(t, answer))
	for range 300 {
		o.mu.Lock()
		done := got != nil
		o.mu.Unlock()
		if done {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	o.mu.Lock()
	if got == nil || !got.Found || got.OwnerCP() != "SOLNET.EN2" || len(got.Route) != 2 || got.Route[1].Partner != "SOLNET.EN2" {
		t.Fatalf("SVC's search answered %+v", got)
	}

	// The network node vouches only for its own NETID: SVC does not ask it
	// about another NETID's LU, and refuses a Found whose owner is elsewhere.
	if err := o.k.machine.(*cpClient).locate("SNAWORLD.ENC", "SNAWORLD.ENC", func(*appn.Reply, error) {}); err == nil {
		t.Fatal("SVC searched the network node for another NETID's LU")
	}
	got = nil
	err = o.k.machine.(*cpClient).locate("SOLNET.EN3LU", "SNAWORLD.ENC", func(r *appn.Reply, err error) { got = r })
	o.k.deliver(o.k.machine.(*cpClient).take(), err)
	o.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	if gs, err = appn.ParseGDS(eventRecords(out.receive(hasEvent(lu62.EventEnd)))); err != nil {
		t.Fatal(err)
	}
	if s, err = appn.ParseSearch(gs); err != nil {
		t.Fatal(err)
	}
	if answer, err = s.Found(appn.Answer{Server: "SOLNET.NN", OwnerCP: "SNAWORLD.ENC", LU: "SOLNET.EN3LU", OwnerTG: 3}); err != nil {
		t.Fatal(err)
	}
	in.sendBracket(appn.TPLocate, nnRecords(t, answer))
	for range 300 {
		o.mu.Lock()
		done := got != nil
		o.mu.Unlock()
		if done {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	if got == nil || got.Found {
		t.Fatalf("Found for another NETID's owner accepted: %+v", got)
	}
}

// A member's end node reaches an LU behind a network node guest: SVC's
// directory has no SOLNET.EN2LU, so SVC searches the network node SOLNET.NN
// and answers the end node with the route on through it. The end node's
// BIND on that route goes to the network node's CP route, advanced one hop.
func TestAPPNMemberReachesLUBehindNetworkNode(t *testing.T) {
	a, url, _ := startSessionPrinter(t)
	nn := connectTestRouterNode(t, a, url, "SOLNET", "NN", "NN", true)
	enb := connectTestLURouter(t, a, url, "CYBER", "ENB", "ENB")
	cn, ce := newSessionCarrier(t, a, nn), newSessionCarrier(t, a, enb)
	svc := a.printerService.appn
	nnIn, nnOut := startNetworkNodeClient(t, svc, cn)
	enbIn, enbOut := startCPSessions(t, ce)

	var search []byte
	for _, r := range appnRecords(t, "b2_enb_locate") {
		search = append(search, r...)
	}
	enbIn.sendBracket(appn.TPLocate, nnRecords(t, renamed(t, search, "SNAWORLD.ENC", "SOLNET.EN2LU")))

	// SVC asks the network node, which finds the LU at its end node EN2.
	gs, err := appn.ParseGDS(eventRecords(nnOut.receive(hasEvent(lu62.EventEnd))))
	if err != nil {
		t.Fatal(err)
	}
	s, err := appn.ParseSearch(gs)
	if err != nil || s.Target.Name != "SOLNET.EN2LU" {
		t.Fatalf("SVC's search %+v %v", s, err)
	}
	if len(s.Origin) == 0 || s.Origin[len(s.Origin)-1].Name != "CYBER.ENB" {
		t.Fatalf("SVC's search names origin %+v", s.Origin)
	}
	answer, err := s.Found(appn.Answer{Server: "SOLNET.NN", OwnerCP: "SOLNET.EN2", LU: "SOLNET.EN2LU", OwnerTG: 3})
	if err != nil {
		t.Fatal(err)
	}
	nnIn.sendBracket(appn.TPLocate, nnRecords(t, answer))

	// The end node's reply: found at EN2, routed ENB -> SVC -> NN -> EN2.
	if gs, err = appn.ParseGDS(eventRecords(enbOut.receive(hasEvent(lu62.EventEnd)))); err != nil {
		t.Fatal(err)
	}
	r, err := appn.ParseReply(gs)
	nnTG, enTG := appn.TG{Number: appnOwnerTG, Partner: "SOLNET.NN"}, appn.TG{Number: 3, Partner: "SOLNET.EN2"}
	if err != nil || !r.Found || r.OwnerCP() != "SOLNET.EN2" || len(r.Route) != 3 || r.Route[0].Partner != "SNUSNU.SVC" ||
		r.Route[1] != nnTG || r.Route[2] != enTG {
		t.Fatalf("end node's reply %+v %v", r, err)
	}

	// The BIND on that route, one hop taken, goes to the network node.
	route, err := appn.RouteSelection(r.Route...)
	if err != nil {
		t.Fatal(err)
	}
	route.Data[1] = 1
	bind, err := lu62.ReplaceRSCV(appnVector(t, "b2_enb_bind"), route.Data)
	if err != nil {
		t.Fatal(err)
	}
	bind.RU = renamed(t, bind.RU, "SNAWORLD.ENC", "SOLNET.EN2LU")
	ce.open(3, "SVC")
	cn.pendingOpens = append(cn.pendingOpens, 3)
	ce.send(3, sessionEventFor(bind, true, true))
	awaitOpen(cn, 3)
	forward := unitFromEvent(t, cn.nextOn(3))
	rscv, err := lu62.RSCV(forward)
	if err != nil || len(rscv) < 2 || rscv[0] != 3 || rscv[1] != 2 {
		t.Fatalf("forwarded route %x %v", rscv, err)
	}

	// Without the network node on its route, a BIND for the LU is refused.
	direct, err := appn.RouteSelection(r.Route[0], enTG)
	if err != nil {
		t.Fatal(err)
	}
	direct.Data[1] = 1
	if bind, err = lu62.ReplaceRSCV(bind, direct.Data); err != nil {
		t.Fatal(err)
	}
	ce.open(4, "SVC")
	ce.send(4, sessionEventFor(bind, true, true))
	if rsp := unitFromEvent(t, ce.nextOn(4)); !rsp.IsBindResponse() || !rsp.Negative() {
		t.Fatalf("BIND off the network node's route answered %v", rsp)
	}
}
