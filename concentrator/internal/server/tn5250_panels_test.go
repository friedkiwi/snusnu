package server

import (
	"context"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/friedkiwi/snusnu/concentrator/internal/store"
	"github.com/friedkiwi/snusnu/concentrator/internal/tn5250"
	"github.com/friedkiwi/snusnu/concentrator/internal/tn5250/tn5250test"
	wire "github.com/friedkiwi/snusnu/concentrator/internal/wire/routesv1"
	"github.com/friedkiwi/snusnu/sna/services/passthrough"
)

// gatewaySignOn dials the gateway and signs on as viewer, up to Work with
// SNA Networks.
func gatewaySignOn(t *testing.T, addr string) *tn5250test.Client {
	t.Helper()
	c, err := tn5250test.Dial(addr, "IBM-3179-2")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	if _, err := c.WaitText("Telnet password", 5*time.Second); err != nil {
		t.Fatal(err)
	}
	if err := c.Send(tn5250.AIDEnter, tn5250test.Field{Row: 6, Col: 35, Text: "viewer"}, tn5250test.Field{Row: 7, Col: 35, Text: "GATEWAY1"}); err != nil {
		t.Fatal(err)
	}
	if _, err := c.WaitText("Work with SNA Networks", 5*time.Second); err != nil {
		t.Fatal(err)
	}
	return c
}

// gatewayTestRouterOf connects another router of owner that publishes
// <netid>.<lu> (one NETID belongs to one owner).
func gatewayTestRouterOf(t *testing.T, a *App, srvURL, owner, netid, lu string) {
	t.Helper()
	_, token, err := a.DB.CreateRouter(context.Background(), owner, "Second router")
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
}

func waitHosts(t *testing.T, a *App, viewer string, n int) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for len(a.gateway.hosts(viewer)) < n && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if got := len(a.gateway.hosts(viewer)); got != n {
		t.Fatalf("hosts %d, want %d", got, n)
	}
}

func expect(t *testing.T, c *tn5250test.Client, wants ...string) string {
	t.Helper()
	text, err := c.WaitText(wants[0], 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	for _, w := range wants[1:] {
		if !strings.Contains(text, w) {
			t.Fatalf("missing %q in %q", w, text)
		}
	}
	return text
}

func send(t *testing.T, c *tn5250test.Client, aid tn5250.AID, fields ...tn5250test.Field) {
	t.Helper()
	if err := c.Send(aid, fields...); err != nil {
		t.Fatal(err)
	}
}

// Networks are listed by NETID; option 5 drills into one network's
// locations, F11 switches the view, a bad option is refused, F12 goes back
// and the command line opens a network by name.
func TestGatewayWorkWithNetworksDrillsDown(t *testing.T) {
	a, srvURL, addr := startTestGateway(t)
	viewer := gatewayTestUser(t, a, "viewer", "VIEWNET", "GATEWAY1")
	owner := gatewayTestRouter(t, a, srvURL, "SOLNET", "SYSA")
	gatewayTestRouterOf(t, a, srvURL, owner, "SOLNET", "SYSB")
	gatewayTestRouter(t, a, srvURL, "OTHNET", "SYSC")
	waitHosts(t, a, viewer, 3)
	c := gatewaySignOn(t, addr)

	// OTHNET is row 7, SOLNET row 8 (sorted by NETID).
	send(t, c, tn5250.AIDF1+4) // F5
	text := expect(t, c, "Work with SNA Networks", "5=Work with locations", "OTHNET", "SOLNET", "Bottom")
	if strings.Contains(text, "SYSA") {
		t.Fatalf("network list shows locations: %q", text)
	}

	send(t, c, tn5250.AIDEnter, tn5250test.Field{Row: 8, Col: 3, Text: "5"})
	expect(t, c, "Work with SNA Locations", "SOLNET", "SYSA", "SYSB", "Not checked", "1=Start pass-through")

	send(t, c, tn5250.AIDF1+10) // F11
	expect(t, c, "Control pt", "CPSYSA", "SessionV1", "F11=View 1")

	send(t, c, tn5250.AIDEnter, tn5250test.Field{Row: 7, Col: 3, Text: "9"})
	expect(t, c, "Option 9 not valid.")

	send(t, c, tn5250.AIDF12)
	expect(t, c, "Work with SNA Networks")

	send(t, c, tn5250.AIDEnter, tn5250test.Field{Row: 21, Col: 7, Text: "othnet"})
	text = expect(t, c, "Work with SNA Locations", "OTHNET", "SYSC")
	if strings.Contains(text, "SYSA") {
		t.Fatalf("OTHNET lists SOLNET's locations: %q", text)
	}

	send(t, c, tn5250.AIDF1+2) // F3 leaves the menu
	expect(t, c, "Sign on with your snusnu username")
}

// F1 shows help for the column heading under the cursor, and help for the
// whole panel elsewhere.
func TestGatewayHelpIsCursorSensitive(t *testing.T) {
	a, srvURL, addr := startTestGateway(t)
	viewer := gatewayTestUser(t, a, "viewer", "VIEWNET", "GATEWAY1")
	gatewayTestRouter(t, a, srvURL, "SOLNET", "SYSA")
	waitHosts(t, a, viewer, 1)
	c := gatewaySignOn(t, addr)

	if err := c.SendAt(6, 8, tn5250.AIDF1); err != nil {
		t.Fatal(err)
	}
	expect(t, c, "Network - Help", "network identifier", "F12=Cancel")
	send(t, c, tn5250.AIDF12)
	expect(t, c, "Work with SNA Networks")
	if err := c.SendAt(10, 40, tn5250.AIDHelp); err != nil {
		t.Fatal(err)
	}
	expect(t, c, "Work with SNA Networks - Help")
}

// Work with My Pass-Through Sessions lists the user's passes; 4=End ends
// one after the confirmation panel.
func TestGatewayMyPassesEndsAPass(t *testing.T) {
	a, srvURL, addr := startTestGateway(t)
	viewer := gatewayTestUser(t, a, "viewer", "VIEWNET", "GATEWAY1")
	gatewayTestRouter(t, a, srvURL, "SOLNET", "SYSA")
	waitHosts(t, a, viewer, 1)
	src, err := passthrough.NewSource(passthrough.Config{LocalLU: gatewayLocalLU, PartnerLU: "SOLNET.SYSA", Device: "SNU00012", Type: "3179", Model: "2"})
	if err != nil {
		t.Fatal(err)
	}
	other := &gatewayConn{ip: netip.MustParseAddr("192.0.2.10")}
	p := &gatewayPass{gatewayOwner: a.gateway.newOwner(src, "test"), src: src, userID: viewer, host: gatewayHost{Name: "SOLNET.SYSA", RouterName: "IBM i router"},
		conn: other, device: "SNU00012", started: time.Now(), end: make(chan struct{})}
	p.lastInput.Store(time.Now().Unix())
	a.gateway.mu.Lock()
	a.gateway.passes[p] = struct{}{}
	a.gateway.mu.Unlock()

	c := gatewaySignOn(t, addr)
	send(t, c, tn5250.AIDF13+1) // F14
	expect(t, c, "Work with My Pass-Through Sessions", "All networks", "SOLNET.SYSA", "SNU00012", "192.0.2.10")

	send(t, c, tn5250.AIDEnter, tn5250test.Field{Row: 7, Col: 3, Text: "4"})
	expect(t, c, "Confirm End of Pass-Through", "SNU00012")
	send(t, c, tn5250.AIDEnter)
	// the list drops it at once, while its bridge is still unbinding
	if text := expect(t, c, "Pass-through to SOLNET.SYSA ended."); strings.Contains(text, "SNU00012") {
		t.Fatalf("the ended pass is still listed: %q", text)
	}
	select {
	case <-p.end:
	default:
		t.Fatal("the pass was not asked to end")
	}
}

func TestLocStatusWords(t *testing.T) {
	var none gatewayHost
	if w, _ := locStatus(none, store.NodeStatus{}, store.NodeStatus{}); w != "Not checked" {
		t.Fatalf("empty: %q", w)
	}
	ok := store.NodeStatus{}
	ok.APINGCheckedAt, ok.APINGOKAt, ok.APINGOK = 10, 10, true
	if w, _ := locStatus(none, ok, store.NodeStatus{}); w != "Active" {
		t.Fatalf("APING ok: %q", w)
	}
	refused := store.NodeStatus{}
	refused.APINGCheckedAt, refused.APINGReachedAt = 10, 10
	if w, _ := locStatus(none, refused, store.NodeStatus{}); w != "No APINGD" {
		t.Fatalf("refused: %q", w)
	}
	failed := store.NodeStatus{}
	failed.APINGCheckedAt = 10
	if w, _ := locStatus(none, failed, store.NodeStatus{}); w != "APING failed" {
		t.Fatalf("failed: %q", w)
	}
	down := store.NodeStatus{}
	down.Reach = store.ReachNoAnswer
	if w, _ := locStatus(none, store.NodeStatus{}, down); w != "Unreachable" {
		t.Fatalf("down: %q", w)
	}
}

// The first panel is by default the flat list of every location; F15
// switches to Work with SNA Networks and back, and the choice is kept for
// the next sign-on.
func TestGatewayFlatListIsTheDefault(t *testing.T) {
	a, srvURL, addr := startTestGateway(t)
	viewer := gatewayTestUserFlat(t, a, "viewer", "VIEWNET", "GATEWAY1")
	owner := gatewayTestRouter(t, a, srvURL, "SOLNET", "SYSA")
	gatewayTestRouterOf(t, a, srvURL, owner, "SOLNET", "SYSB")
	gatewayTestRouter(t, a, srvURL, "OTHNET", "SYSC")
	waitHosts(t, a, viewer, 3)
	c, err := tn5250test.Dial(addr, "IBM-3179-2")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	signOn := func() {
		t.Helper()
		expect(t, c, "Telnet password")
		send(t, c, tn5250.AIDEnter, tn5250test.Field{Row: 6, Col: 35, Text: "viewer"}, tn5250test.Field{Row: 7, Col: 35, Text: "GATEWAY1"})
	}
	view := func(want string) {
		t.Helper()
		if got, err := a.DB.TN5250View(context.Background(), viewer); err != nil || got != want {
			t.Fatalf("kept first panel %q %v, want %q", got, err, want)
		}
	}
	signOn()
	send(t, c, tn5250.AIDF1+4) // F5: every route is in
	expect(t, c, "Work with SNA Locations", "*ALL", "OTHNET.SYSC", "SOLNET.SYSA", "SOLNET.SYSB", "F12=Logout", "F15=By network")

	// A NETID on the command line lists that network; F12 comes back.
	send(t, c, tn5250.AIDEnter, tn5250test.Field{Row: 21, Col: 7, Text: "solnet"})
	text := expect(t, c, "F12=Cancel", "Work with SNA Locations", "SYSA")
	if strings.Contains(text, "SYSC") || strings.Contains(text, "*ALL") {
		t.Fatalf("SOLNET's list: %q", text)
	}
	send(t, c, tn5250.AIDF12)
	expect(t, c, "F12=Logout", "*ALL", "OTHNET.SYSC")

	send(t, c, tn5250.AIDF13+2) // F15
	expect(t, c, "Work with SNA Networks", "F15=All locations")
	view(store.TN5250ViewNetworks)

	send(t, c, tn5250.AIDF12) // log out; the next sign-on starts on the networks
	signOn()
	expect(t, c, "Work with SNA Networks")
	send(t, c, tn5250.AIDF13+2) // F15
	expect(t, c, "F15=By network", "*ALL", "OTHNET.SYSC")
	view(store.TN5250ViewFlat)
}
