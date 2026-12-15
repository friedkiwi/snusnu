package server

import (
	"context"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/friedkiwi/snusnu/concentrator/internal/store"
	wire "github.com/friedkiwi/snusnu/concentrator/internal/wire/routesv1"
	"github.com/gorilla/websocket"
	"google.golang.org/protobuf/proto"
)

// testLURouter is a connected router whose owner has NETID netID and which
// advertises CP netID.cp with LU netID.lu as route 2.
type testLURouter struct {
	conn    *websocket.Conn
	welcome *wire.RouterWelcome
	owner   string
	route   *wire.RouteReference
	origin  *wire.RouteSnapshot // the concentrator's service routes
	token   string
	netID   string
	cp, lu  string
	// networkNode publishes the CP as an APPN network node; hpr says its TG
	// to SVC is HPR with the RTP tower (Enterprise Extender).
	networkNode, hpr bool
	// cpCPRebind asks SVC to bind the end node's CP-CP sessions first.
	cpCPRebind bool
}

func connectTestLURouter(t *testing.T, a *App, url, netID, cp, lu string) *testLURouter {
	t.Helper()
	return connectTestRouterNode(t, a, url, netID, cp, lu, false)
}

func connectTestRouterNode(t *testing.T, a *App, url, netID, cp, lu string, networkNode bool) *testLURouter {
	t.Helper()
	return connectNewTestRouter(t, a, url, &testLURouter{netID: netID, cp: cp, lu: lu, networkNode: networkNode})
}

// connectTestEENetworkNode is connectTestRouterNode for a network node on
// an Enterprise Extender link.
func connectTestEENetworkNode(t *testing.T, a *App, url, netID, cp, lu string) *testLURouter {
	t.Helper()
	return connectNewTestRouter(t, a, url, &testLURouter{netID: netID, cp: cp, lu: lu, networkNode: true, hpr: true})
}

// connectNewTestRouter registers a new owner of r.netID with a router, then
// connects r as that router.
func connectNewTestRouter(t *testing.T, a *App, url string, r *testLURouter) *testLURouter {
	t.Helper()
	netID := r.netID
	ctx := context.Background()
	owner := store.RandomUUID()
	if _, err := a.DB.Exec(ctx, "INSERT INTO users(id,email,password_hash,role,verified_at,netid) VALUES(?,?,?,'user',?,?)", owner, owner+"@example.test", "unused", store.Now(), netID); err != nil {
		t.Fatal(err)
	}
	_, token, err := a.DB.CreateRouter(ctx, owner, "IBM i router")
	if err != nil {
		t.Fatal(err)
	}
	r.owner, r.token = owner, token
	return reconnectTestLURouter(t, a, url, r)
}

// reconnectTestLURouter connects router r (again) to the concentrator at
// url, whose App is a, and publishes its routes.
func reconnectTestLURouter(t *testing.T, a *App, url string, r *testLURouter) *testLURouter {
	t.Helper()
	owner, token, netID, cp, lu, networkNode, hpr, rebind := r.owner, r.token, r.netID, r.cp, r.lu, r.networkNode, r.hpr, r.cpCPRebind
	conn, welcome := connectTestRouterVersion(t, url, token, "snusnu.v2")
	// Routers of other owners are visible too, and their snapshots arrive in
	// no fixed order: keep the services' own one.
	var origin *wire.RouteSnapshot
	for i := 0; origin == nil; i++ {
		if i == 10 {
			t.Fatal("no service route snapshot")
		}
		if routes := readTestEnvelope(t, conn).GetOriginRoutes(); routes != nil && uuidBytesString(routes.RouterId) == serviceRouterID {
			origin = routes.Snapshot
		}
	}
	sendTestEnvelope(t, conn, &wire.WsEnvelope_PublishRoutes{PublishRoutes: &wire.RouteSnapshot{Epoch: welcome.ConnectionEpoch, Revision: 1, Routes: []*wire.RouteExport{
		{Id: 1, Generation: 1, Resource: &wire.RouteExport_ControlPoint{ControlPoint: &wire.SnaName{Netid: netID, Name: cp}}, NetworkNode: networkNode, Hpr: hpr, CpCpRebind: rebind},
		{Id: 2, Generation: 1, Resource: &wire.RouteExport_LogicalUnit{LogicalUnit: &wire.LuReachability{Lu: &wire.SnaName{Netid: netID, Name: lu}, HostingCp: &wire.SnaName{Netid: netID, Name: cp}, SupportedTypes: []wire.LuType{wire.LuType_LU_TYPE_6_2}}}},
	}}})
	r = &testLURouter{conn: conn, welcome: welcome, owner: owner, origin: origin, token: token, netID: netID, cp: cp, lu: lu, networkNode: networkNode, hpr: hpr, cpCPRebind: rebind,
		route: &wire.RouteReference{RouterId: welcome.RouterId, Epoch: welcome.ConnectionEpoch, RouteId: 2, RouteGeneration: 1}}
	// The snapshot is applied asynchronously; wait until the hub sees it.
	for deadline := time.Now().Add(3 * time.Second); ; time.Sleep(5 * time.Millisecond) {
		if s := a.hub.session(uuidBytesString(welcome.RouterId)); s != nil && a.hub.routeForRef(s, r.route) != nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("route snapshot not applied")
		}
	}
	return r
}

// peer is the authenticated LocalPeer of the router's LU route.
func (r *testLURouter) peer(netID, cp, lu string) LocalPeer {
	return LocalPeer{RouterID: uuidBytesString(r.welcome.RouterId), OwnerID: r.owner, NetID: netID, CP: cp, LU: lu}
}

// A service opens session circuits only toward the LU route of the peer it
// names: same router, owner and LU, within the owner's service circuit cap.
func TestLocalServiceSessionOpenAuthorization(t *testing.T) {
	a := testApp(t)
	a.Config.RouterLimits.ServiceCircuitsPerOwner = 1
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	results := make(chan *wire.OpenResult, 8)
	service := localService{LU: "SVC", Types: []wire.LuType{wire.LuType_LU_TYPE_6_2},
		AcceptSource: func(*wire.RouteExport, wire.CircuitProfile) bool { return true },
		Handle: func(envelope *wire.WsEnvelope, _ LocalPeer) {
			if result := envelope.GetOpenResult(); result != nil {
				results <- result
			}
		}}
	if err := a.hub.registerLocalServices(ctx, service); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(a.Handler())
	t.Cleanup(srv.Close)
	url := "ws" + strings.TrimPrefix(srv.URL, "http") + "/router/v1/ws"
	alice := connectTestLURouter(t, a, url, "SOLNET", "PRTGUEST", "S1054504")
	bob := connectTestLURouter(t, a, url, "OTHNET", "OTHER", "S1054504")
	registry := a.hub.localServices
	result := func(requestID uint64) *wire.OpenResult {
		t.Helper()
		select {
		case r := <-results:
			if r.RequestId != requestID {
				t.Fatalf("result for request %d, want %d", r.RequestId, requestID)
			}
			return r
		case <-time.After(3 * time.Second):
			t.Fatalf("no open result for request %d", requestID)
		}
		return nil
	}
	alicePeer := alice.peer("SOLNET", "PRTGUEST", "S1054504")
	rejected := func(target *wire.RouteReference, peer LocalPeer, want wire.OpenFailure) {
		t.Helper()
		id, err := registry.openSession(2, target, peer, 1<<16)
		if err != nil {
			t.Fatal(err)
		}
		if r := result(id); r.Accepted || r.Reason != want {
			t.Fatalf("open %v for %+v: %+v, want %s", target, peer, r, want)
		}
	}
	// Another owner's route, even one naming the same LU.
	rejected(bob.route, alicePeer, wire.OpenFailure_OPEN_FAILURE_FORBIDDEN)
	// The peer's own router, but another LU than the peer's.
	rejected(alice.route, alice.peer("SOLNET", "PRTGUEST", "OTHERLU"), wire.OpenFailure_OPEN_FAILURE_FORBIDDEN)
	// A route generation that is no longer live.
	stale := proto.Clone(alice.route).(*wire.RouteReference)
	stale.RouteGeneration = 2
	rejected(stale, alicePeer, wire.OpenFailure_OPEN_FAILURE_FORBIDDEN)
	if _, err := registry.openSession(2, alice.route, LocalPeer{}, 1<<16); err == nil {
		t.Fatal("open without a peer accepted")
	}

	id, err := registry.openSession(2, alice.route, alicePeer, 1<<16)
	if err != nil {
		t.Fatal(err)
	}
	open := nextTestBody(t, alice.conn, func(e *wire.WsEnvelope) bool { return e.GetIncomingOpen() != nil }).GetIncomingOpen()
	if open.Profile != wire.CircuitProfile_CIRCUIT_PROFILE_SESSION_V1 || !proto.Equal(open.Target, alice.route) ||
		open.SourceRoute.GetRouteId() != 2 || open.SourceReceiveAllowanceBytes != 1<<16 {
		t.Fatalf("incoming open: %+v", open)
	}
	sendTestEnvelope(t, alice.conn, &wire.WsEnvelope_OpenDecision{OpenDecision: &wire.OpenDecision{CircuitId: open.CircuitId, Accept: true, ReceiveAllowanceBytes: 4096}})
	if r := result(id); !r.Accepted || r.PeerReceiveAllowanceBytes != 4096 {
		t.Fatalf("own route: %+v", r)
	}
	// The owner's single service circuit is in use.
	rejected(alice.route, alicePeer, wire.OpenFailure_OPEN_FAILURE_BUSY)
	_ = bob
}

// nextTestBody skips messages until want matches one.
func nextTestBody(t *testing.T, conn *websocket.Conn, want func(*wire.WsEnvelope) bool) *wire.WsEnvelope {
	t.Helper()
	for i := 0; i < 64; i++ {
		if envelope := readTestEnvelope(t, conn); want(envelope) {
			return envelope
		}
	}
	t.Fatal("wanted message not received")
	return nil
}
