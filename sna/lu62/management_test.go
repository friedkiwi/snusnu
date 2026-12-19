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
	// Byte 25 bit 2 asks a network node server to bind back over the same
	// TG (GA27-3136-20, 6.3.20): a valid request the response does not echo.
	request[9+25] = 0x20
	if response, err := CandidateManagementResponse(request, "SOLNET.S1054504", "SNUSNU.SVC", 7); err != nil || response[9+25] != 0 {
		t.Fatalf("byte 25 X'20': %v", err)
	}
}

// Issue #7: OS/400 V3R2 (EQUINOX.B10V3R2) sends SNASVCMG BINDs that match
// the V4R4 form except byte 23, the security support indicators: X'80' (a
// retired bit) where V4R4 sends X'94'. It is accepted, and the response
// still declares no security support.
func TestManagementResponseAcceptsV3R2SecurityIndicators(t *testing.T) {
	request, err := hex.DecodeString("2d00010200006b800031001307b0b05133078786868707060200000000000000944300000fe2d6d3d5c5e34be2f1f0f5f4f5f0f431000902e2d5c1e2e5c3d4c709030147ba19100700001004e2d6d3d5c5e34be2f1f0f5f4f5f0f40a1300b047ba1910070000000ae2d5e4e2d5e44be2e5c36018d35b3e4ae184baa10fe2d6d3d5c5e34bd7d9e3c7e4c5e2e32c0a04087bc3d6d5d5c5c3e3")
	if err != nil {
		t.Fatal(err)
	}
	request[9+23] = 0x80
	response, err := CandidateManagementResponse(request, "SOLNET.S1054504", "SNUSNU.SVC", 7)
	if err != nil {
		t.Fatalf("V3R2 management BIND rejected: %v", err)
	}
	if response[9+23] != 0 {
		t.Fatalf("response byte 23 = %#x, want 00", response[9+23])
	}
	// Byte 22 offers extended security; the response declares none.
	request[9+22] = 0x80
	if response, err := CandidateManagementResponse(request, "SOLNET.S1054504", "SNUSNU.SVC", 7); err != nil || response[9+22] != 0 {
		t.Fatalf("byte 22 X'80': %v", err)
	}
	// Fields with a single LU 6.2 value are still checked.
	request[9+14] = 2 // LU type 2
	if _, err := CandidateManagementResponse(request, "SOLNET.S1054504", "SNUSNU.SVC", 7); err == nil {
		t.Fatal("LU type 2 accepted")
	}
}

// A partner's SNASVCMG BIND may offer other RU sizes than the 768 bytes
// V4R4 and V5R4 offer: larger ones are lowered to 768 in the response,
// smaller ones kept.
func TestManagementResponseNegotiatesRUSizes(t *testing.T) {
	request, err := hex.DecodeString("2d00010200006b800031001307b0b05133078786868707060200000000000000944300000fe2d6d3d5c5e34be2f1f0f5f4f5f0f431000902e2d5c1e2e5c3d4c709030147ba19100700001004e2d6d3d5c5e34be2f1f0f5f4f5f0f40a1300b047ba1910070000000ae2d5e4e2d5e44be2e5c36018d35b3e4ae184baa10fe2d6d3d5c5e34bd7d9e3c7e4c5e2e32c0a04087bc3d6d5d5c5c3e3")
	if err != nil {
		t.Fatal(err)
	}
	request[9+10], request[9+11] = 0xc7, 0x85
	response, err := CandidateManagementResponse(request, "SOLNET.S1054504", "SNUSNU.SVC", 7)
	if err != nil {
		t.Fatalf("management BIND with other RU sizes: %v", err)
	}
	if response[9+10] != 0x86 || response[9+11] != 0x85 {
		t.Fatalf("response RU sizes %x %x, want 86 85", response[9+10], response[9+11])
	}
}

// A SNASVCMG BIND in the form VTAM sends through a network node: VTAM
// numbers its expedited BIND (SNF X'0056'), where OS/400 sends zero. The
// response must echo the number.
func TestManagementResponseAcceptsVTAMBindSequenceNumber(t *testing.T) {
	request, err := hex.DecodeString("2d00010200566b800031001307b0b050b33f808585803f060200000000000000002300000bd5c5e3c14bc8d6e2e3c1d722000902e2d5c1e2e5c3d4c7090300112233445566770c04d5c5e3c14bc8d6e2e3c1d7000be2d5e4e2d5e44bd7c9d5c76014e7112233445566770bd5c5e3c14bc8d6e2e3c1d72c0a0708e2d5c1e2e5c3d4c72b13010111460f80010ae2d5e4e2d5e44be2e5c304")
	if err != nil {
		t.Fatal(err)
	}
	response, err := CandidateManagementResponse(request, "NETA.HOSTAP", "SNUSNU.PING", 7)
	if err != nil {
		t.Fatalf("VTAM management BIND rejected: %v", err)
	}
	if response[4] != 0x00 || response[5] != 0x56 {
		t.Fatalf("response SNF = % X, want the request's 00 56", response[4:6])
	}
}
