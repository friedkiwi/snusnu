package server

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/friedkiwi/snusnu/concentrator/internal/store"
	wire "github.com/friedkiwi/snusnu/concentrator/internal/wire/routesv1"
	"github.com/friedkiwi/snusnu/sna/appn"
	"github.com/friedkiwi/snusnu/sna/lu62"
)

// publishBehind republishes router r's routes with LUs hosted by its CP,
// as a router publishes LUs it learned from its node's BINDs.
func publishBehind(t *testing.T, a *App, r *testLURouter, lus ...string) {
	t.Helper()
	routes := []*wire.RouteExport{
		{Id: 1, Generation: 1, Resource: &wire.RouteExport_ControlPoint{ControlPoint: &wire.SnaName{Netid: r.netID, Name: r.cp}}, NetworkNode: r.networkNode, Hpr: r.hpr},
		{Id: 2, Generation: 1, Resource: &wire.RouteExport_LogicalUnit{LogicalUnit: &wire.LuReachability{Lu: &wire.SnaName{Netid: r.netID, Name: r.lu}, HostingCp: &wire.SnaName{Netid: r.netID, Name: r.cp}, SupportedTypes: []wire.LuType{wire.LuType_LU_TYPE_6_2}}}},
	}
	for i, lu := range lus {
		routes = append(routes, &wire.RouteExport{Id: uint64(3 + i), Generation: 1, Resource: &wire.RouteExport_LogicalUnit{LogicalUnit: &wire.LuReachability{
			Lu: &wire.SnaName{Netid: r.netID, Name: lu}, HostingCp: &wire.SnaName{Netid: r.netID, Name: r.cp}, SupportedTypes: []wire.LuType{wire.LuType_LU_TYPE_6_2}}}})
	}
	sendTestEnvelope(t, r.conn, &wire.WsEnvelope_PublishRoutes{PublishRoutes: &wire.RouteSnapshot{Epoch: r.welcome.ConnectionEpoch, Revision: 2, Routes: routes}})
	last := &wire.RouteReference{RouterId: r.welcome.RouterId, Epoch: r.welcome.ConnectionEpoch, RouteId: uint64(2 + len(lus)), RouteGeneration: 1}
	for deadline := time.Now().Add(3 * time.Second); ; time.Sleep(5 * time.Millisecond) {
		if s := a.hub.session(uuidBytesString(r.welcome.RouterId)); s != nil && a.hub.routeForRef(s, last) != nil {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("route snapshot not applied")
		}
	}
}

// answerSearch reads SVC's next search of the network node, checks its
// target, and answers it Found with owner as the LU's owning CP.
func answerSearch(t *testing.T, in, out *testEndNode, lu, owner string) {
	t.Helper()
	gs, err := appn.ParseGDS(eventRecords(out.receive(hasEvent(lu62.EventEnd))))
	if err != nil {
		t.Fatal(err)
	}
	s, err := appn.ParseSearch(gs)
	if err != nil || s.Target.Name != lu {
		t.Fatalf("SVC's search %+v %v, want %s", s, err, lu)
	}
	answer, err := s.Found(appn.Answer{Server: "NETA.NNA", OwnerCP: owner, LU: lu, OwnerTG: 3})
	if err != nil {
		t.Fatal(err)
	}
	in.sendBracket(appn.TPLocate, nnRecords(t, answer))
}

// nextSighting returns the next LU sighting the router got.
func nextSighting(c *sessionCarrier) *wire.LuSighting {
	c.t.Helper()
	if len(c.sightings) == 0 {
		return c.next(func(e *wire.WsEnvelope) bool { return e.GetLuSighting() != nil }).GetLuSighting()
	}
	s := c.sightings[0]
	c.sightings = c.sightings[1:]
	return s
}

// waitSighting waits until lu_sightings holds the LU, verified if asked.
func waitSighting(t *testing.T, a *App, name string, verified bool) store.LUSighting {
	t.Helper()
	for deadline := time.Now().Add(3 * time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		list, err := a.DB.LUSightings(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		for _, x := range list {
			if x.Name == name && (!verified || x.LastVerifiedAt != 0) {
				return x
			}
		}
	}
	t.Fatalf("no sighting of %s stored", name)
	return store.LUSighting{}
}

// SVC searches a network node guest for the LUs its router lists behind
// it. A trusted Found reaches the router as LuSighting and lu_sightings;
// a Found that leaves the network node's NETID is neither. The directory
// marks the LUs behind the network node, except for users who block or
// are blocked by its owner.
func TestLUsSeenBehindNetworkNode(t *testing.T) {
	a, url, _ := startSessionPrinter(t)
	ctx := context.Background()
	nn := connectTestRouterNode(t, a, url, "NETA", "NNA", "NNA", true)
	cn := newSessionCarrier(t, a, nn)
	in, out := startNetworkNodeClientFor(t, a.appn, cn, "NETA.NNA")
	publishBehind(t, a, nn, "LUA")

	// The hourly task searches the network node for NETA.LUA.
	type taskResult struct {
		msg string
		err error
	}
	done := make(chan taskResult, 1)
	go func() { msg, err := a.networkNodeLUsTask(ctx); done <- taskResult{msg, err} }()
	answerSearch(t, in, out, "NETA.LUA", "NETA.ENA")
	sighting := nextSighting(cn)
	if string(sighting.RecipientEpoch) != string(nn.welcome.ConnectionEpoch) || sighting.HostingCp.GetName() != "NNA" ||
		sighting.Lu.GetNetid() != "NETA" || sighting.Lu.GetName() != "LUA" || sighting.OwningCp.GetName() != "ENA" {
		t.Fatalf("sighting %+v", sighting)
	}
	select {
	case r := <-done:
		if r.err != nil || !strings.Contains(r.msg, "1 found") {
			t.Fatalf("task: %q %v", r.msg, r.err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("task did not finish")
	}
	if x := waitSighting(t, a, "LUA", true); x.NetworkNode != "NETA.NNA" || x.OwningCP != "NETA.ENA" || x.OwnerID != nn.owner {
		t.Fatalf("stored sighting %+v", x)
	}

	// A Found whose owner is in another NETID is refused: no sighting.
	locate := func(lu string) chan *appn.Reply {
		ch := make(chan *appn.Reply, 1)
		nnDest, ok := a.appn.networkNodeFor(nn.owner, lu)
		if !ok {
			t.Fatal("network node not up")
		}
		go func() { r, _ := a.appn.locateWait(ctx, nnDest, lu); ch <- r }()
		return ch
	}
	refused := locate("NETA.LUB")
	answerSearch(t, in, out, "NETA.LUB", "NETB.ENB")
	if r := <-refused; r == nil || r.Found {
		t.Fatalf("untrusted Found accepted: %+v", r)
	}
	accepted := locate("NETA.LUC")
	answerSearch(t, in, out, "NETA.LUC", "NETA.ENA")
	if r := <-accepted; r == nil || !r.Found {
		t.Fatalf("trusted Found: %+v", r)
	}
	if s := nextSighting(cn); s.Lu.GetName() != "LUC" {
		t.Fatalf("sighting after a refused Found: %+v", s)
	}
	waitSighting(t, a, "LUC", true)
	list, err := a.DB.LUSightings(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, x := range list {
		if x.Name == "LUB" {
			t.Fatalf("refused Found stored: %+v", x)
		}
	}

	// The directory marks NETA.LUA, not the network node's own LU.
	viewer, blocked := store.RandomUUID(), store.RandomUUID()
	for _, id := range []string{viewer, blocked} {
		if _, err := a.DB.Exec(ctx, "INSERT INTO users(id,email,password_hash,role,verified_at) VALUES(?,?,?,'user',?)", id, id+"@example.test", "unused", store.Now()); err != nil {
			t.Fatal(err)
		}
	}
	find := func(viewerID, name string) (store.Export, bool) {
		t.Helper()
		exports, err := a.liveDirectoryExports(ctx, viewerID)
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range exports {
			if e.Kind == "LU" && e.NetID == "NETA" && e.Name == name {
				return e, true
			}
		}
		return store.Export{}, false
	}
	for deadline := time.Now().Add(3 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		if _, ok := find(viewer, "LUA"); ok {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("NETA.LUA not in the directory")
		}
	}
	e, _ := find(viewer, "LUA")
	if e.Behind == nil || e.Behind.NetworkNode != "NETA.NNA" || e.Behind.OwningCP != "NETA.ENA" || e.Behind.LastSeenAt == 0 || e.Behind.LastVerifiedAt == 0 {
		t.Fatalf("NETA.LUA entry: %+v", e.Behind)
	}
	if body, err := json.Marshal(e); err != nil || !strings.Contains(string(body), `"Behind":{"NetworkNode":"NETA.NNA","OwningCP":"NETA.ENA"`) {
		t.Fatalf("JSON entry %s %v", body, err)
	}
	if own, ok := find(viewer, "NNA"); !ok || own.Behind != nil {
		t.Fatalf("network node's own LU: %+v %t", own.Behind, ok)
	}
	if err := a.setBlock(ctx, blocked, nn.owner, true); err != nil {
		t.Fatal(err)
	}
	if _, ok := find(blocked, "LUA"); ok {
		t.Fatal("a user blocking the owner sees the LU behind the network node")
	}
	if _, ok := find(blocked, "NNA"); !ok {
		t.Fatal("the block hid the network node's own LU")
	}
	if _, ok := find(viewer, "LUA"); !ok {
		t.Fatal("another user's block hid the LU")
	}

	// A bound session with an LU behind the network node is a sighting;
	// one with the network node's own LU, or with an end node's LU, is not.
	rs := a.hub.session(uuidBytesString(nn.welcome.RouterId))
	en := connectTestLURouter(t, a, url, "NETC", "ENC", "LUE")
	ers := a.hub.session(uuidBytesString(en.welcome.RouterId))
	a.hub.sessionBound(&wsCircuit{source: ers, sourcePeer: LocalPeer{NetID: "NETC", CP: "ENC", LU: "LUE"}, sourceHost: "NETC.ENC",
		target: rs, targetPeer: LocalPeer{NetID: "NETA", CP: "NNA", LU: "NNA"}, targetHost: "NETA.NNA"})
	a.hub.sessionBound(&wsCircuit{source: ers, sourcePeer: LocalPeer{NetID: "NETC", CP: "ENC", LU: "LUE"}, sourceHost: "NETC.ENC",
		target: rs, targetPeer: LocalPeer{NetID: "NETA", CP: "NNA", LU: "LUD"}, targetHost: "NETA.NNA"})
	if x := waitSighting(t, a, "LUD", false); x.NetworkNode != "NETA.NNA" || x.OwningCP != "" || x.LastVerifiedAt != 0 {
		t.Fatalf("bound-session sighting %+v", x)
	}
	if list, err = a.DB.LUSightings(ctx); err != nil {
		t.Fatal(err)
	}
	for _, x := range list {
		if x.Name == "NNA" || x.Name == "LUE" {
			t.Fatalf("sighting of a CP's own LU or an end node's LU: %+v", x)
		}
	}
}

func TestSightingThrottle(t *testing.T) {
	var th sightingThrottle
	now := time.Unix(1000, 0)
	if !th.allow("k", now) || th.allow("k", now.Add(time.Minute)) || !th.allow("other", now) {
		t.Fatal("throttle within the period")
	}
	if !th.allow("k", now.Add(luSightingThrottle)) {
		t.Fatal("throttle after the period")
	}
}
