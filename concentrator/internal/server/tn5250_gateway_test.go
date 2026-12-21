package server

import (
	"context"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/friedkiwi/snusnu/concentrator/internal/store"
	"github.com/friedkiwi/snusnu/concentrator/internal/tn5250"
	"github.com/friedkiwi/snusnu/concentrator/internal/tn5250/tn5250test"
	wire "github.com/friedkiwi/snusnu/concentrator/internal/wire/routesv1"
	"github.com/friedkiwi/snusnu/sna/services/passthrough"
)

// gatewayTestUser adds a verified user with a username and Telnet password,
// whose first gateway panel is Work with SNA Networks (the flat list is
// the default: gatewayTestUserFlat).
func gatewayTestUser(t *testing.T, a *App, username, netid, password string) string {
	t.Helper()
	id := gatewayTestUserFlat(t, a, username, netid, password)
	if err := a.DB.SetTN5250View(context.Background(), id, store.TN5250ViewNetworks); err != nil {
		t.Fatal(err)
	}
	return id
}

// gatewayTestUserFlat is gatewayTestUser with the default first panel,
// the flat list of every location.
func gatewayTestUserFlat(t *testing.T, a *App, username, netid, password string) string {
	t.Helper()
	ctx := context.Background()
	id := store.RandomUUID()
	if _, err := a.DB.Exec(ctx, "INSERT INTO users(id,email,username,password_hash,role,verified_at,netid) VALUES(?,?,?,?,'user',?,?)",
		id, id+"@example.test", username, "unused", store.Now(), netid); err != nil {
		t.Fatal(err)
	}
	if password != "" {
		if err := a.DB.SetTelnetPassword(ctx, id, password); err != nil {
			t.Fatal(err)
		}
	}
	return id
}

// gatewayTestRouter connects a router for a new user that publishes the
// IBM i location <netid>.<lu> as LU 6.2, and returns the router's owner.
func gatewayTestRouter(t *testing.T, a *App, srvURL, netid, lu string) string {
	t.Helper()
	owner := gatewayTestUser(t, a, "owner"+strings.ToLower(lu), netid, "")
	_, token, err := a.DB.CreateRouter(context.Background(), owner, "IBM i router")
	if err != nil {
		t.Fatal(err)
	}
	conn, welcome := connectTestRouterVersion(t, "ws"+strings.TrimPrefix(srvURL, "http")+"/router/v1/ws", token, "snusnu.v2")
	expectTestBody(t, conn, "routes")
	sendTestEnvelope(t, conn, &wire.WsEnvelope_PublishRoutes{PublishRoutes: &wire.RouteSnapshot{Epoch: welcome.ConnectionEpoch, Revision: 1, Routes: []*wire.RouteExport{
		{Id: 1, Generation: 1, Resource: &wire.RouteExport_ControlPoint{ControlPoint: &wire.SnaName{Netid: netid, Name: "CP" + lu}}},
		{Id: 2, Generation: 1, Resource: &wire.RouteExport_LogicalUnit{LogicalUnit: &wire.LuReachability{Lu: &wire.SnaName{Netid: netid, Name: lu},
			HostingCp: &wire.SnaName{Netid: netid, Name: "CP" + lu}, SupportedTypes: []wire.LuType{wire.LuType_LU_TYPE_6_2}}}},
	}}})
	return owner
}

func startTestGateway(t *testing.T) (*App, string, string) {
	t.Helper()
	a := testApp(t)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	if err := a.StartLocalSNA(ctx); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(a.Handler())
	t.Cleanup(srv.Close)
	if err := a.StartTN5250(ctx, GatewayConfig{Listen: "127.0.0.1:0"}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		sctx, scancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer scancel()
		a.ShutdownTN5250(sctx)
	})
	plain, _ := a.gateway.Ports()
	return a, srv.URL, "127.0.0.1:" + strconv.Itoa(plain)
}

// A native-only route (a System/36 on SIM/36) refuses the SessionV1
// circuits the gateway opens, so the gateway does not offer it.
func TestGatewayHostsSkipNativeOnlyRoutes(t *testing.T) {
	a, srvURL, _ := startTestGateway(t)
	viewer := gatewayTestUser(t, a, "viewer", "VIEWNET", "GATEWAY1")
	owner := gatewayTestUser(t, a, "owners36", "S36NET", "")
	_, token, err := a.DB.CreateRouter(context.Background(), owner, "SIM/36")
	if err != nil {
		t.Fatal(err)
	}
	conn, welcome := connectTestRouterVersion(t, "ws"+strings.TrimPrefix(srvURL, "http")+"/router/v1/ws", token, "snusnu.v2")
	expectTestBody(t, conn, "routes")
	sendTestEnvelope(t, conn, &wire.WsEnvelope_PublishRoutes{PublishRoutes: &wire.RouteSnapshot{Epoch: welcome.ConnectionEpoch, Revision: 1, Routes: []*wire.RouteExport{
		{Id: 1, Generation: 1, NativeOnly: true, Resource: &wire.RouteExport_ControlPoint{ControlPoint: &wire.SnaName{Netid: "S36NET", Name: "SIM36"}}},
		{Id: 2, Generation: 1, NativeOnly: true, Resource: &wire.RouteExport_LogicalUnit{LogicalUnit: &wire.LuReachability{Lu: &wire.SnaName{Netid: "S36NET", Name: "SIM36"},
			HostingCp: &wire.SnaName{Netid: "S36NET", Name: "SIM36"}, SupportedTypes: []wire.LuType{wire.LuType_LU_TYPE_6_2}}}},
	}}})
	gatewayTestRouter(t, a, srvURL, "SOLNET", "SYSA")
	deadline := time.Now().Add(5 * time.Second)
	for len(a.gateway.hosts(viewer)) < 1 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	time.Sleep(200 * time.Millisecond)
	hosts := a.gateway.hosts(viewer)
	if len(hosts) != 1 || hosts[0].Name != "SOLNET.SYSA" {
		t.Fatalf("hosts %+v, want only SOLNET.SYSA", hosts)
	}
}

func TestGatewaySignOnAndHostList(t *testing.T) {
	a, srvURL, addr := startTestGateway(t)
	viewer := gatewayTestUser(t, a, "viewer", "VIEWNET", "GATEWAY1")
	ownerA := gatewayTestRouter(t, a, srvURL, "SOLNET", "SYSA")
	gatewayTestRouter(t, a, srvURL, "OTHNET", "SYSB")
	deadline := time.Now().Add(5 * time.Second)
	for len(a.gateway.hosts(viewer)) < 2 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if got := len(a.gateway.hosts(viewer)); got != 2 {
		t.Fatalf("hosts %d, want 2", got)
	}

	c, err := tn5250test.Dial(addr, "IBM-3179-2")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if _, err := c.WaitText("This connection is not encrypted", 5*time.Second); err != nil {
		t.Fatal(err)
	}
	if err := c.Send(tn5250.AIDEnter, tn5250test.Field{Row: 6, Col: 35, Text: "viewer"}, tn5250test.Field{Row: 7, Col: 35, Text: "WRONGPW1"}); err != nil {
		t.Fatal(err)
	}
	if _, err := c.WaitText("User or Telnet password not correct.", 5*time.Second); err != nil {
		t.Fatal(err)
	}
	// Case does not matter in the username or the Telnet password.
	if err := c.Send(tn5250.AIDEnter, tn5250test.Field{Row: 6, Col: 35, Text: "VIEWER"}, tn5250test.Field{Row: 7, Col: 35, Text: "gateway1"}); err != nil {
		t.Fatal(err)
	}
	list, err := c.WaitText("Work with SNA Networks", 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(list, "SOLNET") || !strings.Contains(list, "OTHNET") {
		t.Fatalf("network list: %q", list)
	}

	// A block between the viewer and SYSA's owner hides SYSA on refresh.
	a.hub.blockDenials.Store(ownerPair(viewer, ownerA), struct{}{})
	if err := c.Send(tn5250.AIDF1 + 4); err != nil { // F5
		t.Fatal(err)
	}
	list, err = c.WaitText("Work with SNA Networks", 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(list, "SOLNET") || !strings.Contains(list, "OTHNET") {
		t.Fatalf("network list after block: %q", list)
	}
	// Typing a blocked location by name is refused like an unknown one.
	if err := c.Send(tn5250.AIDEnter, tn5250test.Field{Row: 21, Col: 7, Text: "SOLNET.SYSA"}); err != nil {
		t.Fatal(err)
	}
	if _, err := c.WaitText("Location SOLNET.SYSA is not reachable.", 5*time.Second); err != nil {
		t.Fatalf("blocked location: %v", err)
	}
}

// The sign-on display offers no function keys; F12 on the host list logs
// out and shows the sign-on display again.
func TestGatewayLogoutReturnsToSignOn(t *testing.T) {
	a, _, addr := startTestGateway(t)
	gatewayTestUser(t, a, "viewer", "VIEWNET", "GATEWAY1")
	c, err := tn5250test.Dial(addr, "IBM-3179-2")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	screen, err := c.WaitText("Telnet password", 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(screen, "F3=") {
		t.Fatalf("sign-on display offers F3: %q", screen)
	}
	// F3 is not an exit on the sign-on display.
	if err := c.Send(tn5250.AIDF1 + 2); err != nil {
		t.Fatal(err)
	}
	if _, err := c.WaitText("Telnet password", 5*time.Second); err != nil {
		t.Fatal(err)
	}
	if err := c.Send(tn5250.AIDEnter, tn5250test.Field{Row: 6, Col: 35, Text: "viewer"}, tn5250test.Field{Row: 7, Col: 35, Text: "GATEWAY1"}); err != nil {
		t.Fatal(err)
	}
	list, err := c.WaitText("Work with SNA Networks", 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(list, "F12=Logout") || !strings.Contains(list, "F3=Exit") {
		t.Fatalf("network list keys: %q", list)
	}
	if err := c.Send(tn5250.AIDF12); err != nil {
		t.Fatal(err)
	}
	if _, err := c.WaitText("Sign on with your snusnu username", 5*time.Second); err != nil {
		t.Fatal(err)
	}
	// The connection is still usable: sign on again.
	if err := c.Send(tn5250.AIDEnter, tn5250test.Field{Row: 6, Col: 35, Text: "viewer"}, tn5250test.Field{Row: 7, Col: 35, Text: "GATEWAY1"}); err != nil {
		t.Fatal(err)
	}
	if _, err := c.WaitText("Work with SNA Networks", 5*time.Second); err != nil {
		t.Fatal(err)
	}
}

// Three wrong passwords end the connection.
func TestGatewaySignOnAttemptsAreLimited(t *testing.T) {
	a, _, addr := startTestGateway(t)
	gatewayTestUser(t, a, "viewer", "VIEWNET", "GATEWAY1")
	c, err := tn5250test.Dial(addr, "IBM-3179-2")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	for i := 0; i < gatewaySignOnAttempts; i++ {
		if _, err := c.WaitText("Telnet password", 5*time.Second); err != nil {
			t.Fatal(err)
		}
		if err := c.Send(tn5250.AIDEnter, tn5250test.Field{Row: 6, Col: 35, Text: "viewer"}, tn5250test.Field{Row: 7, Col: 35, Text: "WRONGPW" + strconv.Itoa(i)}); err != nil {
			t.Fatal(err)
		}
	}
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := c.ReadRecord(time.Until(deadline)); err != nil {
			return // closed
		}
	}
	t.Fatal("connection stayed open after the last attempt")
}

// A pass-through that cannot start shows a window over the host list with
// the whole reason; Enter retries and F12 goes back to the list.
func TestGatewayFailureWindowRetriesAndCancels(t *testing.T) {
	a, srvURL, addr := startTestGateway(t)
	viewer := gatewayTestUser(t, a, "viewer", "VIEWNET", "GATEWAY1")
	gatewayTestRouter(t, a, srvURL, "SOLNET", "SYSA")
	deadline := time.Now().Add(5 * time.Second)
	for len(a.gateway.hosts(viewer)) < 1 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	// The user already runs the most pass-throughs allowed.
	a.gateway.mu.Lock()
	for i := 0; i < maxGatewayPassPerUser; i++ {
		src, err := passthrough.NewSource(passthrough.Config{LocalLU: gatewayLocalLU, PartnerLU: "SOLNET.SYSA", Device: "TESTDEV" + strconv.Itoa(i), Type: "3179", Model: "2"})
		if err != nil {
			t.Fatal(err)
		}
		a.gateway.passes[&gatewayPass{gatewayOwner: a.gateway.newOwner(src, "test"), src: src, userID: viewer}] = struct{}{}
	}
	a.gateway.mu.Unlock()

	c, err := tn5250test.Dial(addr, "IBM-3179-2")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if _, err := c.WaitText("Telnet password", 5*time.Second); err != nil {
		t.Fatal(err)
	}
	if err := c.Send(tn5250.AIDEnter, tn5250test.Field{Row: 6, Col: 35, Text: "viewer"}, tn5250test.Field{Row: 7, Col: 35, Text: "GATEWAY1"}); err != nil {
		t.Fatal(err)
	}
	if _, err := c.WaitText("Work with SNA Networks", 5*time.Second); err != nil {
		t.Fatal(err)
	}
	// Twice: the list works again after F12.
	for i := 0; i < 2; i++ {
		if err := c.Send(tn5250.AIDEnter, tn5250test.Field{Row: 21, Col: 7, Text: "SOLNET.SYSA"}); err != nil {
			t.Fatal(err)
		}
		text, err := c.WaitText("Pass-Through Failed", 5*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		for _, want := range []string{"The pass-through to SOLNET.SYSA failed:", "You already have 4 pass-throughs running.", "Enter=Retry   F12=Cancel"} {
			if !strings.Contains(text, want) {
				t.Fatalf("missing %q in %q", want, text)
			}
		}
		// Enter retries: the same failure shows again.
		if err := c.Send(tn5250.AIDEnter); err != nil {
			t.Fatal(err)
		}
		if _, err := c.WaitText("Pass-Through Failed", 5*time.Second); err != nil {
			t.Fatal(err)
		}
		// F12 goes back to the plain list.
		if err := c.Send(tn5250.AIDF12); err != nil {
			t.Fatal(err)
		}
		text, err = c.WaitText("Work with SNA Networks", 5*time.Second)
		if err != nil || strings.Contains(text, "Pass-Through Failed") {
			t.Fatalf("after F12: %q %v", text, err)
		}
	}
}
