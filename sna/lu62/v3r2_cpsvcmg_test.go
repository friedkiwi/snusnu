package lu62

import (
	"bytes"
	"encoding/hex"
	"strings"
	"testing"
)

// Issue #10: the CPSVCMG BIND an OS/400 V3R2 end node sends its network
// node server (RU sizes X'86', byte 23 X'80', no X'13' subfield, COS
// CPSVCMG), with the node's name replaced by one of the same length.
func TestCPSessionResponseV3R2(t *testing.T) {
	node := "e2d6d3d5c5e34be2f1f0f5f4f5f0f4" // SOLNET.S1054504
	ru := "31001307b0b05133078786868707060200000000000000804300000f" + node +
		"25000802c3d7e2e5c3d4c7" + "090301" + "57149f3eda4665" + "1004" + node +
		"000ae2d5e4e2d5e44be2e5c3" + "6018f8436900" + "1a349568" + "0f" + node +
		"2c090407c3d7e2e5c3d4c7"
	data, err := hex.DecodeString(strings.ReplaceAll(ru, " ", ""))
	if err != nil {
		t.Fatal(err)
	}
	bind := Unit{Expedited: true, RH: [3]byte{0x6b, 0x80, 0}, RU: data}
	rsp, err := CPSessionResponse(bind, "SNUSNU.SVC")
	if err != nil {
		t.Fatalf("V3R2 CPSVCMG BIND refused: %v", err)
	}
	if !rsp.IsBindResponse() || rsp.Negative() || !bytes.Equal(rsp.RU[10:12], []byte{0x86, 0x86}) {
		t.Fatalf("response %x", rsp.RU)
	}
}
