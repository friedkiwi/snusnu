package server

import (
	"context"
	"strconv"
	"strings"
	"testing"
)

// The TN5250 help shows the host and the ports the gateway listens on, and
// says so when it is off.
func TestTN5250HelpShowsListeners(t *testing.T) {
	a := testApp(t)
	if w := uiGet(t, a, "/help/tn5250", nil); w.Code != 200 || !strings.Contains(w.Body.String(), "TN5250 is not enabled on this site.") {
		t.Fatalf("without the gateway: %d %s", w.Code, w.Body.String())
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	if err := a.StartLocalSNA(ctx); err != nil {
		t.Fatal(err)
	}
	if err := a.StartTN5250(ctx, GatewayConfig{Listen: "127.0.0.1:0"}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { a.ShutdownTN5250(context.Background()) })
	plain, secure := a.gateway.Ports()
	if plain == 0 || secure != 0 {
		t.Fatalf("ports %d %d", plain, secure)
	}
	body := uiGet(t, a, "/help/tn5250", nil).Body.String()
	if !strings.Contains(body, "Unencrypted:") || strings.Contains(body, "Encrypted:") || !strings.Contains(body, ":"+strconv.Itoa(plain)+"</code>") {
		t.Fatalf("help page: %s", body)
	}
}
