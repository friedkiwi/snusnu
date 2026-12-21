package lu62

import (
	"bytes"
	"encoding/hex"
	"os"
	"strings"
	"testing"
)

// appnUnit reads a captured FID2 PIU from the appn package's test data
// as a reduced unit.
func appnUnit(t *testing.T, name string) Unit {
	t.Helper()
	encoded, err := os.ReadFile("../appn/testdata/" + name + ".hex")
	if err != nil {
		t.Fatal(err)
	}
	piu, err := hex.DecodeString(strings.TrimSpace(string(encoded)))
	if err != nil {
		t.Fatal(err)
	}
	u, err := ParseReducedUnit(piu[4:], piu[0]&1 != 0)
	if err != nil {
		t.Fatal(err)
	}
	return u
}

func TestCPSVCMGBindMatchesNetworkNode(t *testing.T) {
	want := appnUnit(t, "a2_svc_cpsvcmg_bind")
	got, fq, err := BuildBind(BindParams{Profile: ProfileCPSVCMG, PLU: "SNUSNU.SVC", SLU: "CYBER.ENB", Mode: "CPSVCMG",
		Instance: &[7]byte{0x57, 0x2b, 0x87, 0xe7, 0x59, 0, 0}, PCID: [8]byte{0xcc, 0x63, 0x52, 0x2b, 0xd0, 0xb7, 0x08, 0x14},
		COS: "CPSVCMG", TPF: 4})
	if err != nil {
		t.Fatal(err)
	}
	// The node's RH X'6B8500' asks for adaptive BIND pacing, which its
	// XID3 offered; the router's XID3 does not, so ours is X'6B8000'.
	if !bytes.Equal(got.RU, want.RU) || got.RH != [3]byte{0x6b, 0x80, 0} || want.RH != [3]byte{0x6b, 0x85, 0} {
		t.Fatalf("BIND\n got %x\nwant %x", got.RU, want.RU)
	}
	if len(fq) == 0 || fq[0] != 0x60 {
		t.Fatalf("FQPCID %x", fq)
	}
}

func TestCPSessionResponse(t *testing.T) {
	bind := appnUnit(t, "a2_enb_cpsvcmg_bind")
	rsp, err := CPSessionResponse(bind, "SNUSNU.SVC")
	if err != nil {
		t.Fatal(err)
	}
	// The BIND offers adaptive pacing (byte 9 X'87'); it is declined and
	// the windows are the BIND's 7 each way (one-stage), fixed.
	want := append([]byte(nil), bind.RU[:27]...)
	want[9] &^= 0x80
	if !rsp.IsBindResponse() || rsp.Negative() || !bytes.Equal(rsp.RU[:27], want) {
		t.Fatalf("response %s", rsp)
	}
	fq, _ := RequestFQPCID(envelopeUnit(bind))
	if !bytes.HasSuffix(rsp.RU, fq) {
		t.Fatalf("FQPCID not echoed: %x", rsp.RU)
	}
	hs, err := NewHalfSession(Session{Initiator: PartnerInitiated, Number: 1}, false, bind, rsp)
	if err != nil || hs.adaptive || hs.unpaced || hs.pacing.sendWindow != 7 {
		t.Fatalf("half-session: %+v %v", hs, err)
	}
	if _, err := CPSessionResponse(bind, "SNUSNU.OTHER"); err == nil {
		t.Fatal("BIND for another CP accepted")
	}
}

// The network node forwards ENB's BIND to ENC with the route's current
// hop count raised from 1 to 2 and nothing else changed.
func TestAdvanceRSCVMatchesNetworkNode(t *testing.T) {
	in, want := appnUnit(t, "b2_enb_bind"), appnUnit(t, "b2_svc_bind")
	got, ok, err := AdvanceRSCV(in)
	if err != nil || !ok {
		t.Fatalf("advance: %t %v", ok, err)
	}
	if !bytes.Equal(got.RU, want.RU) {
		t.Fatalf("BIND\n got %x\nwant %x", got.RU, want.RU)
	}
	if _, ok, _ := AdvanceRSCV(got); ok {
		t.Fatal("route advanced past its last hop")
	}
	plain := appnUnit(t, "a2_enb_cpsvcmg_bind")
	if same, ok, err := AdvanceRSCV(plain); err != nil || !ok || !bytes.Equal(same.RU, plain.RU) {
		t.Fatalf("BIND without RSCV changed: %t %v", ok, err)
	}
}

// Replacing the route of the network node's forwarded BIND with the same
// route gives the BIND back unchanged; a route that ended at the receiver
// is detected, and a new route replaces it.
func TestReplaceRSCV(t *testing.T) {
	fwd := appnUnit(t, "b2_svc_bind")
	at, err := bindVector(fwd.RU, 0x2b)
	if err != nil || at < 0 {
		t.Fatalf("no RSCV: %v", err)
	}
	data := append([]byte(nil), fwd.RU[at+2:at+2+int(fwd.RU[at+1])]...)
	if got, err := RSCV(fwd); err != nil || !bytes.Equal(got, data) {
		t.Fatalf("RSCV %x %v", got, err)
	}
	if got, err := RSCV(appnUnit(t, "a2_enb_cpsvcmg_bind")); err != nil || got != nil {
		t.Fatalf("RSCV of a BIND without one: %x %v", got, err)
	}
	same, err := ReplaceRSCV(fwd, data)
	if err != nil || !bytes.Equal(same.RU, fwd.RU) {
		t.Fatalf("same route changed the BIND: %v", err)
	}
	if end, err := RSCVEndsHere(fwd); err != nil || !end {
		t.Fatalf("forwarded BIND ends here: %t %v", end, err)
	}
	if end, err := RSCVEndsHere(appnUnit(t, "b2_enb_bind")); err != nil || end {
		t.Fatalf("origin BIND ends here: %t %v", end, err)
	}
	short := []byte{1, 1, 0x05, 0x46, 0x03, 0x80, 0x01}
	got, err := ReplaceRSCV(fwd, short)
	if err != nil {
		t.Fatal(err)
	}
	at2, _ := bindVector(got.RU, 0x2b)
	if !bytes.Equal(got.RU[at2+2:at2+2+int(got.RU[at2+1])], short) || !bytes.Equal(got.RU[:at2], fwd.RU[:at]) {
		t.Fatalf("replaced BIND %x", got.RU)
	}
	plain := appnUnit(t, "a2_enb_cpsvcmg_bind")
	if added, err := ReplaceRSCV(plain, short); err != nil || len(added.RU) != len(plain.RU)+2+len(short) {
		t.Fatalf("append: %v", err)
	}
}

// A DLUR's CPSVRMGR BIND, and the answer to a DLUS's: the CPSVCMG fixed
// part with sync level CONFIRM, mode CPSVRMGR and COS SNASVCMG.
func TestCPSVRMGRBind(t *testing.T) {
	bind, _, err := BuildBind(BindParams{Profile: ProfileCPSVRMGR, PLU: "SNUSNU.SVC", SLU: "POCNET.VTAM", Mode: "CPSVRMGR",
		Instance: &[7]byte{1, 2, 3, 4, 5, 0, 0}, PCID: [8]byte{1, 2, 3, 4, 5, 6, 7, 8}, COS: "SNASVCMG", TPF: 4})
	if err != nil {
		t.Fatal(err)
	}
	if bind.RU[24] != 0x23 || !bytes.Equal(bind.RU[:24], profileCPSVCMGFixed[:24]) {
		t.Fatalf("fixed part %x", bind.RU[:27])
	}
	b, err := ParseBind(envelopeUnit(bind))
	if err != nil || b.Mode != "CPSVRMGR" || b.PLU != "SNUSNU.SVC" || b.SLU != "POCNET.VTAM" {
		t.Fatalf("parsed %+v %v", b, err)
	}
	// The DLUS's own BIND to the DLUR, answered in mode CPSVRMGR only.
	in, _, err := BuildBind(BindParams{Profile: ProfileCPSVRMGR, PLU: "POCNET.VTAM", SLU: "SNUSNU.SVC", Mode: "CPSVRMGR",
		PCID: [8]byte{8, 7, 6, 5, 4, 3, 2, 1}, COS: "SNASVCMG", TPF: 4})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := CPSessionResponse(in, "SNUSNU.SVC"); err == nil {
		t.Fatal("CPSVRMGR BIND answered as CPSVCMG")
	}
	rsp, err := CPModeResponse(in, "SNUSNU.SVC", "CPSVRMGR")
	if err != nil || !rsp.IsBindResponse() || rsp.Negative() {
		t.Fatalf("response %s %v", rsp, err)
	}
	// VTAM's own CPSVRMGR BIND (OS/390 V2R10, POCNET.LRRR), captured: the
	// response echoes its session instance as VTAM does (format X'02').
	vtam, _ := hex.DecodeString("31001307b0b050b33f879797873f060200000000000000002300000b" +
		"d7d6c3d5c5e34bd3d9d9d922000902c3d7e2e5d9d4c7d9090301cb937fe4154a5c0c04d7d6c3d5c5e34bd3d9d9d9" +
		"000ae2d5e4e2d5e44be2e5c36014e7cb937fe4154a5c0bd7d6c3d5c5e34bd3d9d9d92c0a0708e2d5c1e2e5c3d4c7")
	vb := Unit{Expedited: true, RH: [3]byte{0x6b, 0x80, 0}, RU: vtam}
	vrsp, err := CPModeResponse(vb, "SNUSNU.SVC", "CPSVRMGR")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(vrsp.RU, []byte{0x09, 0x03, 0x02, 0xcb, 0x93, 0x7f, 0xe4, 0x15, 0x4a, 0x5c}) {
		t.Fatalf("instance not echoed: %x", vrsp.RU)
	}
	if vrsp.RU[23] != 0x12 {
		t.Fatalf("security support %02x", vrsp.RU[23])
	}
	if _, err := NewHalfSession(Session{Initiator: PartnerInitiated, Number: 1}, false, in, rsp); err != nil {
		t.Fatal(err)
	}
}
