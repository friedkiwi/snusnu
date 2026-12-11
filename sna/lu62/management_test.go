package lu62

import (
	"encoding/hex"
	"testing"
)

// The V5R4 SNASVCMG BIND as an AnyNet (TCP62) node carries it, relayed to a
// native circuit on 2026-11-30: identical to the LLC form except that BIND
// byte 25 clears the adaptive pacing indicator.
func TestManagementResponseAcceptsAnyNetBindWithoutAdaptivePacing(t *testing.T) {
	request, err := hex.DecodeString("2d00010200006b800031001307b0b05133078786868707060200000000000000944300000fe2d6d3d5c5e34be2f1f0f5f4f5f0f431000902e2d5c1e2e5c3d4c709030147ba19100700001004e2d6d3d5c5e34be2f1f0f5f4f5f0f40a1300b047ba1910070000000ae2d5e4e2d5e44be2e5c36018d35b3e4ae184baa10fe2d6d3d5c5e34bd7d9e3c7e4c5e2e32c0a04087bc3d6d5d5c5c3e3")
	if err != nil {
		t.Fatal(err)
	}
	response, err := CandidateManagementResponse(request, "SOLNET.S1054504", "SNUSNU.SVC", 7)
	if err != nil {
		t.Fatalf("AnyNet management BIND rejected: %v", err)
	}
	if response[9+25] != 0 {
		t.Fatalf("response byte 25 = %#x, want the request's 00", response[9+25])
	}
	request[9+25] = 0x20
	if _, err := CandidateManagementResponse(request, "SOLNET.S1054504", "SNUSNU.SVC", 7); err == nil {
		t.Fatal("unexpected byte 25 value accepted")
	}
}
