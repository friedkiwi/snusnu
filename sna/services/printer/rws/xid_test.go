package rws

import (
	"bytes"
	"encoding/hex"
	"testing"

	"github.com/friedkiwi/snusnu/sna/xid3"
)

// The controller's answer to IBM i's null XID over LLC (2026-11-30).
func TestXIDMatchesCapturedControllerXID(t *testing.T) {
	local, err := XID("SNUSNU.SVC", [4]byte{0xff, 0xf1, 0x23, 0x46})
	if err != nil {
		t.Fatal(err)
	}
	activation, err := xid3.NewActivation(local)
	if err != nil {
		t.Fatal(err)
	}
	out, err := activation.OnNull()
	want, _ := hex.DecodeString("3249fff123460000b08800000000000001010b400005d80000000001000e0bf4e2d5e4e2d5e44be2e5c30e04f7e2e5c3101700161101130012f5f4f9f4f0f0f2f0f0f0f0f0f0f0f0f1")
	if err != nil || !bytes.Equal(out, want) {
		t.Fatalf("XID3:\n got %x\nwant %x (%v)", out, want, err)
	}
}
