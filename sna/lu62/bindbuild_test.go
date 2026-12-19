package lu62

import (
	"bytes"
	"encoding/hex"
	"testing"
)

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// The blank-mode BIND an IBM i V5R4 source sent for STRPASTHR
// (docs/test-vectors/passthrough-v5r4-v4r4.txt).
const capturedPassThroughBind = "31001307b0b051330383c7c78303060200000000000000944340000fe2d6d3d5c5e34be2f1f0f5f4f5f0f431000902404040404040404009030157183cf58c80001004e2d6d3d5c5e34be2f1f0f5f4f5f0f40a1300b057183cf58c8000000fe2d6d3d5c5e34be2f1f0f4f4f4f4f46018d35b3e4ae19426cb0fe2d6d3d5c5e34bd7d9e3c7e4c5e2e32c0a01087bc3d6d5d5c5c3e3"

func TestBuildBindReproducesCapturedPassThroughBind(t *testing.T) {
	instance := [7]byte{0x57, 0x18, 0x3c, 0xf5, 0x8c, 0x80, 0}
	u, fq, err := BuildBind(BindParams{Profile: ProfileAS400, PLU: "SOLNET.S1054504", SLU: "SOLNET.S1044444",
		MaxRU: 0xc7, Window: 3, Instance: &instance,
		PCID: [8]byte{0xd3, 0x5b, 0x3e, 0x4a, 0xe1, 0x94, 0x26, 0xcb}, PCIDCP: "SOLNET.PRTGUEST", COS: "#CONNECT"})
	if err != nil {
		t.Fatal(err)
	}
	// The capture's byte 7 is X'33' (full duplex) and byte 24 X'43'
	// (SYNCPT); ProfileAS400 offers half-duplex flip-flop, X'B3', and
	// CONFIRM, X'23', and is otherwise IBM i's BIND.
	want := mustHex(t, capturedPassThroughBind)
	want[7], want[24] = 0xb3, 0x23
	if !bytes.Equal(u.RU, want) {
		t.Fatalf("BIND\n got %x\nwant %x", u.RU, want)
	}
	if u.RH != [3]byte{0x6b, 0x80, 0} || !u.Expedited {
		t.Fatalf("unit %v", u)
	}
	if want := mustHex(t, "6018d35b3e4ae19426cb0fe2d6d3d5c5e34bd7d9e3c7e4c5e2e3"); !bytes.Equal(fq, want) {
		t.Fatalf("fqpcid %x", fq)
	}
	b, err := ParseBind(envelopeUnit(u))
	if err != nil || b.Mode != "" || b.Management {
		t.Fatalf("parse %+v %v", b, err)
	}
}

func TestBuildBindMatches5494ControllerBind(t *testing.T) {
	pcid := [8]byte{1, 2, 3, 4, 5, 6, 7, 8}
	want, err := Candidate5494ControllerBind("SNUSNU.SVC", "SOLNET.S1054504", "SNUSNU.SVC", 1, 2, 0x86, pcid)
	if err != nil {
		t.Fatal(err)
	}
	u, _, err := BuildBind(BindParams{Profile: Profile5494, PLU: "SNUSNU.SVC", SLU: "SOLNET.S1054504", Mode: "QRMTWSC", MaxRU: 0x86, PCID: pcid})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(u.RU, want[9:]) {
		t.Fatalf("got %x\nwant %x", u.RU, want[9:])
	}
}

func TestBuildBindMatches5494ManagementBind(t *testing.T) {
	instance := [8]byte{1, 2, 3, 4, 5, 6, 7, 8}
	want, err := CandidateManagementBind("SNUSNU.SVC", "SOLNET.S1054504", 1, 2, instance, [7]byte{0x23, 1, 2, 3, 5, 0x80, 0})
	if err != nil {
		t.Fatal(err)
	}
	u, _, err := BuildBind(BindParams{Profile: Profile5494, PLU: "SNUSNU.SVC", SLU: "SOLNET.S1054504", Mode: "SNASVCMG", PCID: instance})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(u.RU, want[9:]) {
		t.Fatalf("got %x\nwant %x", u.RU, want[9:])
	}
}

func TestBuildBindRejectsBadParams(t *testing.T) {
	for _, p := range []BindParams{
		{PLU: "SNUSNU", SLU: "A.B", PCID: [8]byte{1}},
		{PLU: "A.B", SLU: "A.B", PCID: [8]byte{1}},
		{PLU: "A.B", SLU: "A.C"},
		{PLU: "A.B", SLU: "A.C", PCID: [8]byte{1}, Mode: "TOOLONGMODE"},
		{PLU: "A.B", SLU: "A.C", PCID: [8]byte{1}, MaxRU: 0x4f},
		{PLU: "A.B", SLU: "A.C", PCID: [8]byte{1}, PCIDCP: "X.CP"},
	} {
		if _, _, err := BuildBind(p); err == nil {
			t.Fatalf("accepted %+v", p)
		}
	}
}

// The FID2 BIND PIUs CandidateManagementBind and Candidate5494ControllerBind
// built before they became wrappers around BuildBind.
func TestCandidateBindPIUsMatchRecordedForms(t *testing.T) {
	instance := [8]byte{1, 2, 3, 4, 5, 6, 7, 8}
	token := [7]byte{0x23, 9, 10, 11, 12, 0x80, 0}
	for _, tc := range []struct {
		remote   string
		daf, oaf byte
		want     string
	}{
		{"SOLNET.S1054504", 0, 2, "2f00000200006b800031001307b0b0d0b3000086868000060200000000000000002300000ae2d5e4e2d5e44be2e5c317000902e2d5c1e2e5c3d4c70b04e2d5e4e2d5e44be2e5c3000fe2d6d3d5c5e34be2f1f0f5f4f5f0f4601301020304050607080ae2d5e4e2d5e44be2e5c3"},
		{"S1054504", 0, 2, "2f00000200006b800031001307b0b0d0b3000086868000060200000000000000002300000ae2d5e4e2d5e44be2e5c317000902e2d5c1e2e5c3d4c70b04e2d5e4e2d5e44be2e5c30008e2f1f0f5f4f5f0f4601301020304050607080ae2d5e4e2d5e44be2e5c3"},
		{"SOLNET.PRTGUEST", 1, 2, "2f00010200006b800031001307b0b0d0b3000086868000060200000000000000002300000ae2d5e4e2d5e44be2e5c317000902e2d5c1e2e5c3d4c70b04e2d5e4e2d5e44be2e5c3000fe2d6d3d5c5e34bd7d9e3c7e4c5e2e3601301020304050607080ae2d5e4e2d5e44be2e5c3"},
	} {
		got, err := CandidateManagementBind("SNUSNU.SVC", tc.remote, tc.daf, tc.oaf, instance, token)
		if err != nil || !bytes.Equal(got, mustHex(t, tc.want)) {
			t.Fatalf("management BIND to %s: %v\n got %x\nwant %s", tc.remote, err, got, tc.want)
		}
	}
	for _, tc := range []struct {
		local, remote string
		daf, oaf, ru  byte
		want          string
	}{
		{"SNUSNU.SVC", "SOLNET.S1054504", 1, 2, 0x86, "2f00010200006b800031001307b0b0d0b3000086868000060200000000000000002300000ae2d5e4e2d5e44be2e5c316000802d8d9d4e3e6e2c30b04e2d5e4e2d5e44be2e5c3000fe2d6d3d5c5e34be2f1f0f5f4f5f0f4601301020304050607080ae2d5e4e2d5e44be2e5c3"},
		{"SNUSNU.PRINTER", "SOLNET.SNAB", 2, 2, 0x87, "2f00020200006b800031001307b0b0d0b3000087878000060200000000000000002300000ee2d5e4e2d5e44bd7d9c9d5e3c5d91a000802d8d9d4e3e6e2c30f04e2d5e4e2d5e44bd7d9c9d5e3c5d9000be2d6d3d5c5e34be2d5c1c2601301020304050607080ae2d5e4e2d5e44be2e5c3"},
		{"SNUSNU.SVC", "SOLNET.S1054504", 2, 2, 0x85, "2f00020200006b800031001307b0b0d0b3000085858000060200000000000000002300000ae2d5e4e2d5e44be2e5c316000802d8d9d4e3e6e2c30b04e2d5e4e2d5e44be2e5c3000fe2d6d3d5c5e34be2f1f0f5f4f5f0f4601301020304050607080ae2d5e4e2d5e44be2e5c3"},
	} {
		got, err := Candidate5494ControllerBind(tc.local, tc.remote, "SNUSNU.SVC", tc.daf, tc.oaf, tc.ru, instance)
		if err != nil || !bytes.Equal(got, mustHex(t, tc.want)) {
			t.Fatalf("controller BIND %s to %s: %v\n got %x\nwant %s", tc.local, tc.remote, err, got, tc.want)
		}
	}
}
