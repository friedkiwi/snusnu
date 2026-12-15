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

	guests := svc.networkNodeGuests()
	if len(guests) != 1 || guests[0].peer.NetID+"."+guests[0].peer.CP != "SOLNET.NN" {
		t.Fatalf("network node guests %+v", guests)
	}
	cn.pendingOpens = append(cn.pendingOpens, 1)
	svc.startClient(guests[0].peer, guests[0].ref, nil)
	svc.startClient(guests[0].peer, guests[0].ref, nil) // one client only

	// SVC's CPSVCMG session, and SVC's end node CP capabilities.
	awaitOpen(cn, 1)
	svcBind := unitFromEvent(t, cn.nextOn(1))
	b, err := lu62.ParseBind(appnPIU(svcBind))
	if err != nil || b.PLU != "SNUSNU.SVC" || b.SLU != "SOLNET.NN" || b.Mode != "CPSVCMG" {
		t.Fatalf("SVC's BIND %+v %v", b, err)
	}
	svcRsp, err := lu62.CPSessionResponse(svcBind, "SOLNET.NN")
	if err != nil {
		t.Fatal(err)
	}
	cn.send(1, &wire.SessionEvent{Event: &wire.SessionEvent_BindResult{BindResult: &wire.SessionBindResult{Accepted: true, ReducedUnit: svcRsp.Reduced()}}})
	hsOut, err := lu62.NewHalfSession(lu62.Session{Initiator: lu62.PartnerInitiated, Number: 1}, false, svcBind, svcRsp)
	if err != nil {
		t.Fatal(err)
	}
	hsOut.SetForm(localManagementForm)
	out := &testEndNode{t: t, c: cn, session: 1, hs: hsOut, conv: lu62.NewConversation(hsOut)}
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
	nnBind, _, err := lu62.BuildBind(lu62.BindParams{Profile: lu62.ProfileCPSVCMG, PLU: "SOLNET.NN", SLU: "SNUSNU.SVC", Mode: "CPSVCMG",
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
	in := &testEndNode{t: t, c: cn, session: 2, hs: hsIn, conv: lu62.NewConversation(hsIn)}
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

	// The network node searches SVC for SNAWORLD.ENC: SVC owns it as an
	// end node.
	in.sendBracket(appn.TPLocate, appnRecords(t, "b2_enb_locate"))
	found := out.receive(hasEvent(lu62.EventEnd))
	gs, err = appn.ParseGDS(eventRecords(found))
	if err != nil {
		t.Fatal(err)
	}
	r, err := appn.ParseReply(gs)
	if err != nil || !r.Found || r.OwnerCP() != "SNUSNU.SVC" {
		t.Fatalf("reply %+v %v", r, err)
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
