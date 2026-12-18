package lu62

import (
	"encoding/hex"
	"strings"
	"testing"
)

// The BINDs one SSP 7.5 System/36 sent another (SIM/36 trace), without
// their TH and RH, with bytes 10-11 as BuildBackLevelBind sets them.
func TestBuildBackLevelBindMatchesSSP(t *testing.T) {
	for _, tc := range []struct {
		p    BackLevelBindParams
		want string
	}{
		{BackLevelBindParams{PLU: "RMTLOC", SLU: "LOCLOC", Mode: "SNASVCMG", Instance: [2]byte{0x04, 0xc6}},
			"31 00 13 07 B0 B0 50 B1 07 00 85 85 80 07 06 02 00 00 00 00 00 00 00 08 23 00 00 08 D9 D4 E3 D3 D6 C3 40 40 1B 00 09 02 E2 D5 C1 E2 E5 C3 D4 C7 05 03 00 04 C6 10 09 04 D9 D4 E3 D3 D6 C3 40 40 00 08 D3 D6 C3 D3 D6 C3 40 40"},
		{BackLevelBindParams{PLU: "LOCLOC", SLU: "RMTLOC", Instance: [2]byte{0x03, 0x33}},
			"31 00 13 07 B0 B0 50 B1 07 00 87 87 80 07 06 02 00 00 00 00 00 00 00 08 23 00 00 08 D3 D6 C3 D3 D6 C3 40 40 1B 00 09 02 40 40 40 40 40 40 40 40 05 03 00 03 33 10 09 04 D3 D6 C3 D3 D6 C3 40 40 00 08 D9 D4 E3 D3 D6 C3 40 40"},
	} {
		u, err := BuildBackLevelBind(tc.p)
		if err != nil {
			t.Fatal(err)
		}
		want, _ := hex.DecodeString(strings.ReplaceAll(tc.want, " ", ""))
		if hex.EncodeToString(u.RU) != hex.EncodeToString(want) || u.RH != [3]byte{0x6b, 0x80, 0} || !u.Expedited {
			t.Fatalf("BIND\n got %X\nwant %X", u.RU, want)
		}
	}
	if _, err := BuildBackLevelBind(BackLevelBindParams{PLU: "SNUSNU.TN5250", SLU: "SIM36"}); err == nil {
		t.Fatal("qualified name accepted")
	}
}
