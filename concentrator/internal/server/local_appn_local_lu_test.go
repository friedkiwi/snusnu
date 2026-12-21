package server

import (
	"bytes"
	"testing"

	"github.com/friedkiwi/snusnu/sna/lu62"
)

// svcBind is a SNASVCMG BIND from plu to slu; T2.1 lets slu omit its
// NETID there.
func svcBind(t *testing.T, plu, slu string) lu62.Unit {
	t.Helper()
	u, _, err := lu62.BuildBind(lu62.BindParams{Profile: lu62.ProfileAS400, PLU: plu, SLU: slu, Mode: "SNASVCMG", PCID: [8]byte{1, 2, 3, 4, 5, 6, 7, 8}})
	if err != nil {
		t.Fatal(err)
	}
	return u
}

// A BIND that reaches SVC for one of the concentrator's LUs by its
// unqualified name is in SNUSNU, the receiver's network: SVC hands it to
// that LU's service, or refuses it with X'0806' when the LU takes no
// session there, without searching the directory for it. A bare SNUSNU
// (the network ID used as the LU name) is refused.
func TestSVCRoutesUnqualifiedLocalLUs(t *testing.T) {
	a, url, _ := startSessionPrinter(t)
	r := connectTestLURouter(t, a, url, "NETA", "CPA", "LUA")
	ce := newSessionCarrier(t, a, r)
	for i, slu := range []string{"SNUSNU", "PING", "TN5250", "SNUSNU.TN5250"} {
		session := 3 + i
		ce.open(session, "SVC")
		ce.send(session, sessionEventFor(svcBind(t, "NETA.LUA", slu), true, true))
		got := unitFromEvent(t, ce.nextOn(session))
		if !got.IsBindResponse() || !got.Negative() || !bytes.Equal(got.RU[:4], []byte{0x08, 0x06, 0, 0}) {
			t.Fatalf("BIND to %s answered %v", slu, got)
		}
	}

	// While a pass-through to NETA.LUA runs, its BIND to TN5250 goes to
	// the gateway's partner for NETA.LUA.
	routerID := uuidBytesString(r.welcome.RouterId)
	a.gateway.mu.Lock()
	a.gateway.passes[&gatewayPass{host: gatewayHost{RouterID: routerID, Name: "NETA.LUA"}}] = struct{}{}
	a.gateway.mu.Unlock()
	ce.open(7, "SVC")
	ce.send(7, sessionEventFor(svcBind(t, "NETA.LUA", "TN5250"), true, true))
	got := unitFromEvent(t, ce.nextOn(7))
	a.gateway.mu.Lock()
	gp := a.gateway.partners[routerID+"/NETA.LUA"]
	a.gateway.mu.Unlock()
	if gp == nil || !got.IsBindResponse() || got.Negative() && bytes.Equal(got.RU[:4], []byte{0x08, 0x06, 0, 0}) {
		t.Fatalf("BIND to TN5250 during a pass-through: partner %v, answered %v", gp != nil, got)
	}
}

func TestSVCLocalRefusal(t *testing.T) {
	for _, tc := range []struct {
		slu   string
		local bool
		want  string
	}{
		{"NETA.LUA", false, ""},
		{"SNUSNU", true, "SNUSNU.SVC"},
		{"PING", true, "SNUSNU.PING"},
		{"SNUSNU.TN5250", true, "pass-through"},
		{"TN5250", true, "pass-through"},
		{"SNUSNU.OTHER", true, "SNUSNU.OTHER"},
		// An unqualified name that is not one of SVC's LUs is not
		// SNUSNU's: resolveSLU qualifies it from the origin.
		{"OTHER", false, ""},
	} {
		why, local := svcLocalRefusal(tc.slu)
		if local != tc.local || !bytes.Contains([]byte(why), []byte(tc.want)) {
			t.Errorf("%s: %q %v", tc.slu, why, local)
		}
	}
}

// The 5494 controller on a native link serves SVC and PRINTER by either
// name; SVC splices sessions to other LUs.
func TestLinkAPPNBindUnqualifiedController(t *testing.T) {
	for slu, want := range map[string]bool{"SVC": false, "SNUSNU.SVC": false, "PRINTER": false, "SNUSNU.PRINTER": false, "TN5250": true, "NETA.LUA": true} {
		if got := linkAPPNBind(&lu62.Bind{SLU: slu, Mode: "QRMTWSC"}); got != want {
			t.Errorf("%s: %v", slu, got)
		}
	}
}

// A LEN origin's BIND for a member's LU by its bare name reaches that LU
// in the member's network, not SNUSNU: the name is unique among the LUs
// the origin's owner may reach.
func TestSVCSplicesUnqualifiedSLUToUniqueMember(t *testing.T) {
	a, url, _ := startSessionPrinter(t)
	ra := connectTestLURouter(t, a, url, "NETA", "CPA", "LUA")
	rb := connectTestLURouter(t, a, url, "NETB", "CPB", "LUB")
	ca, cb := newSessionCarrier(t, a, ra), newSessionCarrier(t, a, rb)
	ca.open(3, "SVC")
	cb.pendingOpens = append(cb.pendingOpens, 1)
	ca.send(3, sessionEventFor(svcBind(t, "NETA.LUA", "LUB"), true, true))
	awaitOpen(cb, 1)
	if forward := unitFromEvent(t, cb.nextOn(1)); !forward.IsBindRequest() {
		t.Fatalf("forwarded %v, want the BIND", forward)
	}
}

// The same bare name in two members' networks is ambiguous: the BIND is
// refused as for an LU not in the directory.
func TestSVCRefusesAmbiguousUnqualifiedSLU(t *testing.T) {
	a, url, _ := startSessionPrinter(t)
	ra := connectTestLURouter(t, a, url, "NETA", "CPA", "LUA")
	connectTestLURouter(t, a, url, "NETB", "CPB", "LUX")
	connectTestLURouter(t, a, url, "NETC", "CPC", "LUX")
	ca := newSessionCarrier(t, a, ra)
	ca.open(3, "SVC")
	ca.send(3, sessionEventFor(svcBind(t, "NETA.LUA", "LUX"), true, true))
	got := unitFromEvent(t, ca.nextOn(3))
	if !got.IsBindResponse() || !got.Negative() || !bytes.Equal(got.RU[:4], []byte{0x08, 0x06, 0, 0}) {
		t.Fatalf("BIND for an ambiguous LU answered %v", got)
	}
}

func TestResolveSLU(t *testing.T) {
	a, url, _ := startSessionPrinter(t)
	connectTestLURouter(t, a, url, "NETB", "CPB", "LUB")
	connectTestLURouter(t, a, url, "NETC", "CPC", "LUX")
	connectTestLURouter(t, a, url, "NETD", "CPD", "LUX")
	origin := LocalPeer{NetID: "NETA", CP: "CPA", LU: "LUA"}
	for slu, want := range map[string]string{
		"SVC": "SNUSNU.SVC", "PING": "SNUSNU.PING", "PRINTER": "SNUSNU.PRINTER", "TN5250": "SNUSNU.TN5250",
		"SNUSNU": "SNUSNU", "NETB.LUB": "NETB.LUB",
		"LUB":  "NETB.LUB", // unique across members
		"LUX":  "NETA.LUX", // ambiguous: the origin's network
		"NONE": "NETA.NONE",
	} {
		if got := a.appn.resolveSLU(origin, slu); got != want {
			t.Errorf("%s: %s, want %s", slu, got, want)
		}
	}
}
