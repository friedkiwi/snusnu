package server

import (
	"bytes"
	"testing"
	"time"

	wire "github.com/friedkiwi/snusnu/concentrator/internal/wire/routesv1"
	"github.com/friedkiwi/snusnu/sna/appn"
	"github.com/friedkiwi/snusnu/sna/lu62"
)

// twoNetworkNodes connects the network node guests SOLNET.NN and
// QABOB.NN2 of two members and brings up SVC's CP-CP sessions with both.
type twoNetworkNodes struct {
	svc               *appnService
	cn, cn2           *sessionCarrier
	nnIn, nnOut       *testEndNode
	nn2In, nn2Out     *testEndNode
	farTG, farOwnerTG appn.TG
}

func startTwoNetworkNodes(t *testing.T) *twoNetworkNodes {
	t.Helper()
	a, url, _ := startSessionPrinter(t)
	nn := connectTestRouterNode(t, a, url, "SOLNET", "NN", "NN", true)
	nn2 := connectTestRouterNode(t, a, url, "QABOB", "NN2", "NN2", true)
	x := &twoNetworkNodes{svc: a.printerService.appn, cn: newSessionCarrier(t, a, nn), cn2: newSessionCarrier(t, a, nn2),
		farTG: appn.TG{Number: appnOwnerTG, Partner: "QABOB.NN2"}, farOwnerTG: appn.TG{Number: 3, Partner: "QABOB.EN9"}}
	x.nnIn, x.nnOut = startNetworkNodeClientFor(t, x.svc, x.cn, "SOLNET.NN")
	x.nn2In, x.nn2Out = startNetworkNodeClientFor(t, x.svc, x.cn2, "QABOB.NN2")
	return x
}

// farSearch reads SVC's search of QABOB.NN2 for target and answers it:
// found at its end node QABOB.EN9 (or owned by owner), or not found.
func (x *twoNetworkNodes) farSearch(t *testing.T, target, owner string, found bool) {
	t.Helper()
	gs, err := appn.ParseGDS(eventRecords(x.nn2Out.receive(hasEvent(lu62.EventEnd))))
	if err != nil {
		t.Fatal(err)
	}
	s, err := appn.ParseSearch(gs)
	if err != nil || s.Target.Name != target {
		t.Fatalf("SVC's search of QABOB.NN2 %+v %v", s, err)
	}
	var answer []byte
	if found {
		if answer, err = s.Found(appn.Answer{Server: "QABOB.NN2", OwnerCP: owner, LU: target, OwnerTG: 3}); err != nil {
			t.Fatal(err)
		}
	} else {
		answer = s.NotFound(appn.SenseNotFound, "QABOB.NN2")
	}
	x.nn2In.sendBracket(appn.TPLocate, nnRecords(t, answer))
}

// search sends SOLNET.NN's search for target (a 12-character name) to SVC
// and returns it, to answer with farSearch.
func (x *twoNetworkNodes) search(t *testing.T, target string) *appn.Search {
	t.Helper()
	var data []byte
	for _, r := range appnRecords(t, "b2_enb_locate") {
		data = append(data, r...)
	}
	data = renamed(t, data, "SNAWORLD.ENC", target)
	gs, err := appn.ParseGDS(data)
	if err != nil {
		t.Fatal(err)
	}
	s, err := appn.ParseSearch(gs)
	if err != nil {
		t.Fatal(err)
	}
	x.nnIn.sendBracket(appn.TPLocate, nnRecords(t, data))
	return s
}

// reply reads SVC's reply to SOLNET.NN's search.
func (x *twoNetworkNodes) reply(t *testing.T) *appn.Reply {
	t.Helper()
	gs, err := appn.ParseGDS(eventRecords(x.nnOut.receive(hasEvent(lu62.EventEnd))))
	if err != nil {
		t.Fatal(err)
	}
	r, err := appn.ParseReply(gs)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// nnBind is SOLNET.NN's BIND for slu on its route into SVC, which ends
// there, with the FQPCID data fq; it also returns that route's data.
func nnBind(t *testing.T, slu string, fq []byte) (lu62.Unit, []byte) {
	t.Helper()
	into := appn.TG{Number: 1, Partner: "SNUSNU.SVC"}
	route, err := appn.RouteSelection(into)
	if err != nil {
		t.Fatal(err)
	}
	route.Data[1] = 1
	bind, err := lu62.ReplaceRSCV(appnVector(t, "b2_enb_bind"), route.Data)
	if err != nil {
		t.Fatal(err)
	}
	bind.RU = renamed(t, bind.RU, "SNAWORLD.ENC", slu)
	old, err := lu62.RequestFQPCID(appnPIU(bind))
	if err != nil {
		t.Fatal(err)
	}
	bind.RU = bytes.Replace(bind.RU, old, append([]byte{0x60, byte(len(fq))}, fq...), 1)
	return bind, route.Data
}

// forwardedRoute checks the BIND SVC forwarded to QABOB.NN2 on session n
// of its carrier: the origin's TG into SVC, then the route QABOB.NN2
// found, two hops taken, and an RSCV Descriptor naming SVC as a border
// node.
func (x *twoNetworkNodes) forwardedRoute(t *testing.T, n int) lu62.Unit {
	t.Helper()
	awaitOpen(x.cn2, n)
	forward := unitFromEvent(t, x.cn2.nextOn(n))
	rscv, err := lu62.RSCV(forward)
	if err != nil {
		t.Fatal(err)
	}
	hops, err := appn.ParseRoute(rscv)
	if err != nil || rscv[1] != 2 || len(hops) != 3 || hops[0].Partner != "SNUSNU.SVC" || hops[1] != x.farTG || hops[2] != x.farOwnerTG {
		t.Fatalf("forwarded route %x %+v %v", rscv, hops, err)
	}
	if chars, origin, ok, err := appn.RouteDescriptor(rscv); err != nil || !ok || chars != appn.RSCVBorderNode || origin != "SNUSNU.SVC" {
		t.Fatalf("forwarded route descriptor %x %q %t %v", chars, origin, ok, err)
	}
	return forward
}

// A network node member reaches an LU behind another member's network
// node. SOLNET.NN searches SVC for QABOB.FARLU1, which is in no
// directory; SVC searches QABOB.NN2, which finds it at its end node EN9,
// and answers SOLNET.NN as the LU's end node. SOLNET.NN's BIND, routed
// into SVC and carrying the search's FQPCID, goes on to QABOB.NN2 on the
// route QABOB.NN2 found; the positive RSP(BIND) goes back to SOLNET.NN
// with SOLNET.NN's own route in it.
func TestAPPNNetworkNodeReachesLUBehindAnotherNetworkNode(t *testing.T) {
	x := startTwoNetworkNodes(t)
	s := x.search(t, "QABOB.FARLU1")
	x.farSearch(t, "QABOB.FARLU1", "QABOB.EN9", true)
	if r := x.reply(t); !r.Found || r.OwnerCP() != "SNUSNU.SVC" || !bytes.Equal(r.FQPCID, s.FQPCID()) {
		t.Fatalf("SOLNET.NN's reply %+v", r)
	}
	if n := x.svc.sessionRouteCount(); n != 1 {
		t.Fatalf("%d routes kept, want 1", n)
	}

	bind, originRoute := nnBind(t, "QABOB.FARLU1", s.FQPCID())
	x.cn.open(3, "SVC")
	x.cn2.pendingOpens = append(x.cn2.pendingOpens, 3)
	x.cn.send(3, sessionEventFor(bind, true, true))
	forward := x.forwardedRoute(t, 3)
	if n := x.svc.sessionRouteCount(); n != 0 {
		t.Fatalf("route still kept after its BIND: %d", n)
	}

	// The destination's RSP(BIND) echoes the route it got; SOLNET.NN gets
	// its own back, the rest of the response unchanged.
	rsp := lu62.Unit{Expedited: true, SNF: forward.SNF, RH: [3]byte{0xeb, 0x80, 0}, RU: append([]byte(nil), forward.RU...)}
	x.cn2.send(3, &wire.SessionEvent{Event: &wire.SessionEvent_BindResult{BindResult: &wire.SessionBindResult{Accepted: true, ReducedUnit: rsp.Reduced()}}})
	got := unitFromEvent(t, x.cn.nextOn(3))
	if !got.IsBindResponse() || got.Negative() {
		t.Fatalf("relayed BIND response %v", got)
	}
	if data, err := lu62.RSCV(got); err != nil || !bytes.Equal(data, originRoute) {
		t.Fatalf("RSP(BIND) route %x, want the origin's %x (%v)", data, originRoute, err)
	}
	want, _, _ := lu62.RestoreResponseRSCV(rsp, originRoute)
	if !bytes.Equal(got.RU, want.RU) {
		t.Fatalf("RSP(BIND)\n got %x\nwant %x", got.RU, want.RU)
	}
}

// A BIND with no route kept (another FQPCID: the route expired, or the
// origin never searched) makes SVC search the far network node again; it
// goes on when that search finds the LU, and is refused with X'0806' when
// it does not.
func TestAPPNNetworkNodeBindSearchesAgainOnMiss(t *testing.T) {
	x := startTwoNetworkNodes(t)

	bind, _ := nnBind(t, "QABOB.FARLU1", append([]byte{9, 9, 9, 9, 9, 9, 9, 9, 9}, mustName(t, "SOLNET.NN")...))
	x.cn.open(3, "SVC")
	x.cn2.pendingOpens = append(x.cn2.pendingOpens, 3)
	x.cn.send(3, sessionEventFor(bind, true, true))
	x.farSearch(t, "QABOB.FARLU1", "QABOB.EN9", true)
	x.forwardedRoute(t, 3)

	x.cn.open(4, "SVC")
	x.cn.send(4, sessionEventFor(bind, true, true))
	x.farSearch(t, "QABOB.FARLU1", "", false)
	if got := unitFromEvent(t, x.cn.nextOn(4)); !got.IsBindResponse() || !got.Negative() || !bytes.Equal(got.RU[:4], []byte{0x08, 0x06, 0, 0}) {
		t.Fatalf("BIND whose search failed again answered %v", got)
	}
}

// SVC answers not found when the far network node does not find the LU,
// or names an owner outside its own NETID; it keeps no route either way.
func TestAPPNNetworkNodeSearchBehindAnotherNetworkNodeNotFound(t *testing.T) {
	x := startTwoNetworkNodes(t)
	x.search(t, "QABOB.FARLU1")
	x.farSearch(t, "QABOB.FARLU1", "", false)
	if r := x.reply(t); r.Found || r.Sense != appn.SenseNotFound {
		t.Fatalf("reply to a far not-found %+v", r)
	}
	x.search(t, "QABOB.FARLU2")
	x.farSearch(t, "QABOB.FARLU2", "SOLNET.EN9", true)
	if r := x.reply(t); r.Found || r.Sense != appn.SenseNotFound {
		t.Fatalf("reply to a Found naming another NETID's owner %+v", r)
	}
	if n := x.svc.sessionRouteCount(); n != 0 {
		t.Fatalf("%d routes kept, want none", n)
	}
}

// Routes are kept for a bounded time and number; one is taken only by a
// BIND from the same origin for the same LU.
func TestAPPNSessionRouteCache(t *testing.T) {
	s := newAPPNService(nil)
	r := sessionRoute{ownerID: "o", originCP: "SOLNET.NN", lu: "QABOB.X"}
	s.putSessionRoute([]byte{1}, r)
	if _, ok := s.takeSessionRoute([]byte{1}, "other", "SOLNET.NN", "QABOB.X"); ok {
		t.Fatal("another owner took the route")
	}
	if _, ok := s.takeSessionRoute([]byte{1}, "o", "SOLNET.NN", "QABOB.Y"); ok {
		t.Fatal("a BIND for another LU took the route")
	}
	if _, ok := s.takeSessionRoute([]byte{1}, "o", "SOLNET.NN", "QABOB.X"); !ok {
		t.Fatal("route not taken")
	}
	if _, ok := s.takeSessionRoute([]byte{1}, "o", "SOLNET.NN", "QABOB.X"); ok {
		t.Fatal("route taken twice")
	}

	s.putSessionRoute([]byte{2}, r)
	s.mu.Lock()
	e := s.sessionRoutes["02"]
	e.expires = time.Now().Add(-time.Second)
	s.sessionRoutes["02"] = e
	s.mu.Unlock()
	if _, ok := s.takeSessionRoute([]byte{2}, "o", "SOLNET.NN", "QABOB.X"); ok {
		t.Fatal("expired route taken")
	}

	for i := range maxSessionRoutes + 10 {
		s.putSessionRoute([]byte{byte(i >> 8), byte(i), 3}, r)
	}
	if n := s.sessionRouteCount(); n != maxSessionRoutes {
		t.Fatalf("%d routes kept, want at most %d", n, maxSessionRoutes)
	}
}
