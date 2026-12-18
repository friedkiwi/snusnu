package server

import (
	"context"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gorilla/websocket"

	"github.com/friedkiwi/snusnu/concentrator/internal/store"
	wire "github.com/friedkiwi/snusnu/concentrator/internal/wire/routesv1"
)

// localTestRouter is a router of its own user, publishing one CP and one
// LU 6.2 it hosts, that opens a circuit to the local SNA services.
type localTestRouter struct {
	email, router, netid, cp, lu string
	profile                      wire.CircuitProfile
	nativeOnly                   bool // publish the routes native-only, as SIM/36 does
}

// openLocalTestCircuit starts the local SNA services on a test app,
// connects r, publishes its routes and opens a circuit from its LU route to
// the services' route 2. rejected is the failure message for a refused
// open; it takes the result as its one argument.
func openLocalTestCircuit(t *testing.T, r localTestRouter, rejected string) (*websocket.Conn, *wire.OpenResult) {
	t.Helper()
	_, _, conn, result := openLocalTestCircuitApp(t, r, rejected)
	return conn, result
}

// openLocalTestCircuitApp is openLocalTestCircuit that also returns the
// app and the router owner's user ID.
func openLocalTestCircuitApp(t *testing.T, r localTestRouter, rejected string) (*App, string, *websocket.Conn, *wire.OpenResult) {
	t.Helper()
	a := testApp(t)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	if err := a.StartLocalSNA(ctx); err != nil {
		t.Fatal(err)
	}
	owner := store.RandomUUID()
	if _, err := a.DB.Exec(ctx, "INSERT INTO users(id,email,password_hash,role,verified_at,netid) VALUES(?,?,?,'user',?,?)", owner, r.email, "unused", store.Now(), r.netid); err != nil {
		t.Fatal(err)
	}
	_, token, err := a.DB.CreateRouter(ctx, owner, r.router)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(a.Handler())
	t.Cleanup(srv.Close)
	conn, welcome := connectTestRouterVersion(t, "ws"+strings.TrimPrefix(srv.URL, "http")+"/router/v1/ws", token, "snusnu.v2")
	routes := expectTestBody(t, conn, "routes").GetOriginRoutes()
	cp := &wire.SnaName{Netid: r.netid, Name: r.cp}
	sendTestEnvelope(t, conn, &wire.WsEnvelope_PublishRoutes{PublishRoutes: &wire.RouteSnapshot{Epoch: welcome.ConnectionEpoch, Revision: 1, Routes: []*wire.RouteExport{
		{Id: 1, Generation: 1, NativeOnly: r.nativeOnly, Resource: &wire.RouteExport_ControlPoint{ControlPoint: cp}},
		{Id: 2, Generation: 1, NativeOnly: r.nativeOnly, Resource: &wire.RouteExport_LogicalUnit{LogicalUnit: &wire.LuReachability{Lu: &wire.SnaName{Netid: r.netid, Name: r.lu}, HostingCp: cp, SupportedTypes: []wire.LuType{wire.LuType_LU_TYPE_6_2}}}},
	}}})
	source := &wire.RouteReference{RouterId: welcome.RouterId, Epoch: welcome.ConnectionEpoch, RouteId: 2, RouteGeneration: 1}
	target := &wire.RouteReference{RouterId: uuidBytes(serviceRouterID), Epoch: routes.Snapshot.Epoch, RouteId: 2, RouteGeneration: 1}
	sendTestEnvelope(t, conn, &wire.WsEnvelope_OpenRequest{OpenRequest: &wire.OpenRequest{RequestId: 1, Target: target, SourceRoute: source, ReceiveAllowanceBytes: 1500, Profile: r.profile}})
	result := expectTestBody(t, conn, "result").GetOpenResult()
	if !result.Accepted {
		t.Fatalf(rejected, result)
	}
	return a, owner, conn, result
}
