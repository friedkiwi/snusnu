package server

import (
	"bytes"
	"encoding/hex"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/friedkiwi/snusnu/concentrator/internal/store"
	"github.com/friedkiwi/snusnu/concentrator/internal/tn5250"
	wire "github.com/friedkiwi/snusnu/concentrator/internal/wire/routesv1"
	"github.com/friedkiwi/snusnu/sna/lu62"
)

// A System/36 (native-only routes, a LEN node with an APPC subsystem)
// calls PING on its one line. The TN5250 gateway lists it while that
// circuit is up and starts its sessions on the circuit, at addresses with
// ODAI=1, in SSP's own BIND form.
func TestGatewayPassThroughRidesSystem36Circuit(t *testing.T) {
	a, owner, conn, result := openLocalTestCircuitApp(t, localTestRouter{email: "s36@example.com", router: "SIM/36", netid: "QAALICE", cp: "SIM36", lu: "SIM36",
		profile: wire.CircuitProfile_CIRCUIT_PROFILE_NATIVE_DLC, nativeOnly: true}, "local SNA open rejected: %+v")
	sendEvent := func(e *wire.CircuitEvent) {
		e.CircuitId = result.CircuitId
		sendTestEnvelope(t, conn, &wire.WsEnvelope_CircuitEvent{CircuitEvent: e})
	}
	sent := uint64(0) // bytes of PIUs from the concentrator
	nextPIU := func() []byte {
		t.Helper()
		for i := 0; i < 5; i++ {
			e := readTestEnvelope(t, conn)
			if data := e.GetCircuitEvent().GetSnaInformation(); data != nil {
				sent += uint64(len(data))
				return data
			}
		}
		t.Fatal("no PIU from the gateway")
		return nil
	}
	if hosts := a.gateway.hosts(owner); len(hosts) != 0 {
		t.Fatalf("hosts before the link is up: %+v", hosts)
	}
	peerXID := []byte{0x32, 0x33, 0x03, 0xe0, 0x5d, 0x02, 0, 0, 0xa0, 0x80, 0, 0, 0, 0, 0, 0,
		0, 0x01, 0x0b, 0x10, 0, 0x01, 0x09, 0, 0, 0, 0, 0x07, 0}
	peerXID = append(peerXID, 0x10, 0x08, 0x00, 0x06, 0x11, 0x04, 0xf1, 0xf2, 0xf3, 0xf4)
	peerXID[1] = byte(len(peerXID))
	sendEvent(&wire.CircuitEvent{Event: &wire.CircuitEvent_Type1{Type1: &wire.DlcType1{Kind: wire.Type1Kind_TYPE1_KIND_XID, Dsap: 4, Ssap: 4, PollFinal: true, Information: peerXID}}})
	expectTestBody(t, conn, "event")
	sendEvent(&wire.CircuitEvent{Event: &wire.CircuitEvent_LinkReady{LinkReady: &wire.LinkReady{}}})

	var hosts []gatewayHost
	for deadline := time.Now().Add(5 * time.Second); len(hosts) == 0 && time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		hosts = a.gateway.hosts(owner)
	}
	if len(hosts) != 1 || hosts[0].Name != "QAALICE.SIM36" || hosts[0].Node == nil || hosts[0].Node.CP != "SIM36" {
		t.Fatalf("hosts %+v", hosts)
	}
	c := &gatewayConn{g: a.gateway, user: store.User{ID: owner}, ip: netip.MustParseAddr("127.0.0.1")}
	p, err := c.startPass(hosts[0], "TN0001", tn5250.Terminal{DeviceType: "3179", DeviceModel: "2"}, false)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { p.mu.Lock(); p.k.closeAll(); p.mu.Unlock() })

	// SNASVCMG BIND: expedited, ODAI=1, DAF X'03' OAF X'02'.
	bind := nextPIU()
	if !bytes.Equal(bind[:4], []byte{0x2f, 0, 3, 2}) {
		t.Fatalf("SNASVCMG BIND TH %x", bind[:6])
	}
	b, err := lu62.ParseBind(bind)
	if err != nil || b == nil || b.PLU != "TN5250" || b.SLU != "SIM36" || b.Mode != "SNASVCMG" || bind[10] != 0 {
		t.Fatalf("SNASVCMG BIND %x: %+v %v", bind, b, err)
	}
	// SSP's +RSP(BIND) on the same addresses: windows 7, 256-byte RUs.
	rsp := append([]byte{0x2f, 0, 2, 3, 0, 0, 0xeb, 0x80, 0}, bind[9:]...)
	rsp[9+9], rsp[9+12] = 7, 0x87
	sendEvent(&wire.CircuitEvent{Event: &wire.CircuitEvent_SnaInformation{SnaInformation: rsp}})
	// CNOS goes out on the session: Attach (FMH-5) for TP X'06F1'.
	attach := nextPIU()
	if !bytes.Equal(attach[:4], []byte{0x2e, 0, 3, 2}) || !bytes.Contains(attach, []byte{0x06, 0xf1}) {
		t.Fatalf("CNOS attach %x", attach)
	}

	// SSP binds its own contention-winner session to TN5250 (DAF/OAF
	// X'01', ODAI=0) during the pass-through: accepted and left idle, then
	// unbound by SSP. The circuit stays.
	h := func(s string) []byte {
		b, err := hex.DecodeString(strings.ReplaceAll(s, " ", ""))
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	sspBind := h("2d0001010000 6b8000 31001307b0b050b10700878b80070602000000000000000823000008 e2c9d4f3f6404040 1b000902 4040404040404040 05030004fc10 0904 e2c9d4f3f6404040 0008 e3d5f5f2f5f04040")
	sendEvent(&wire.CircuitEvent{Event: &wire.CircuitEvent_SnaInformation{SnaInformation: sspBind}})
	accepted := nextPIU()
	if !bytes.Equal(accepted[:4], []byte{0x2d, 0, 1, 1}) || accepted[6] != 0xeb || accepted[9] != 0x31 {
		t.Fatalf("response to SSP's BIND: %x", accepted)
	}
	// The router acknowledges what it delivered (PING's responses wait).
	sendTestEnvelope(t, conn, &wire.WsEnvelope_CircuitCredit{CircuitCredit: &wire.CircuitCredit{CircuitId: result.CircuitId, AllowanceBytes: 1500 + sent}})
	sendEvent(&wire.CircuitEvent{Event: &wire.CircuitEvent_SnaInformation{SnaInformation: h("2d0001010001 6b8000 3201")}})
	if unbound := nextPIU(); !bytes.Equal(unbound, h("2d0001010001 eb8000 32")) {
		t.Fatalf("UNBIND response %x", unbound)
	}
	sendTestEnvelope(t, conn, &wire.WsEnvelope_CircuitCredit{CircuitCredit: &wire.CircuitCredit{CircuitId: result.CircuitId, AllowanceBytes: 1500 + sent}})
	// Without a pass-through on the circuit, TN5250 is not there.
	p.mu.Lock()
	p.k.closeAll()
	p.mu.Unlock()
	sspBind[3] = 5
	sendEvent(&wire.CircuitEvent{Event: &wire.CircuitEvent_SnaInformation{SnaInformation: sspBind}})
	for {
		refused := nextPIU()
		if refused[2] != 5 {
			continue // the gateway's UNBINDs
		}
		if refused[6] != 0xef || refused[7] != 0x90 || !bytes.Equal(refused[9:13], []byte{8, 6, 0, 0}) {
			t.Fatalf("BIND without a pass-through: %x", refused)
		}
		break
	}
}
