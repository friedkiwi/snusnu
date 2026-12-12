package lu62

import (
	"encoding/hex"
	"os"
	"strings"
	"testing"
)

func TestTargetCNOSAcceptsAnyAuthorizedApplicationLU(t *testing.T) {
	encoded, err := os.ReadFile("testdata/v5r4_ee_snasvcmg_ping_bind.hex")
	if err != nil {
		t.Fatal(err)
	}
	reduced, _ := hex.DecodeString(strings.TrimSpace(string(encoded)))
	bind, err := ParseReducedUnit(reduced, true)
	if err != nil {
		t.Fatal(err)
	}
	h := Session{Initiator: PartnerInitiated, Number: 1}
	if _, _, err := NewTargetCNOS(h, bind, TargetCNOSParams{PartnerLU: "SOLNET.SNAB", LocalLU: "SNUSNU.PING", KeepProfile: true}); err != nil {
		t.Fatalf("application LU: %v", err)
	}
	if _, _, err := NewTargetCNOS(h, bind, TargetCNOSParams{PartnerLU: "SOLNET.SNAB", LocalLU: "SOLNET.SNAB", KeepProfile: true}); err == nil {
		t.Fatal("identical LU pair accepted")
	}
	if _, _, err := NewTargetCNOS(h, bind, TargetCNOSParams{PartnerLU: "SOLNET.SNAB", LocalLU: "SNUSNU.PRINTER", KeepProfile: true}); err == nil {
		t.Fatal("BIND for another LU accepted")
	}
}
