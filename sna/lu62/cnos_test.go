package lu62

import (
	"bytes"
	"encoding/hex"
	"testing"
)

func TestCapturedCNOSSetLimits(t *testing.T) {
	request, _ := hex.DecodeString("00191210020000000000080004000400084040404040404040")
	c, err := ParseCNOS(request)
	if err != nil || c.Service != 2 || c.SessionLimit != 8 || c.SourceWinners != 4 || c.TargetWinners != 4 || c.Mode != "" || c.ModeWidth != 8 {
		t.Fatalf("CNOS: %+v %v", c, err)
	}
	encoded, err := EncodeCNOS(c)
	if err != nil || !bytes.Equal(encoded, request) {
		t.Fatalf("encoded %x %v", encoded, err)
	}
	if _, err := CNOSLimit("", 8)(c); err != nil {
		t.Fatalf("limit: %v", err)
	}
}

// A set-limits request for the blank mode as a back-level node encodes it,
// built from GA27-3136-20 13.3.2.1: an empty mode name (byte 16 = 0) and
// the target-drain bit of byte 7 set although it is reserved for this
// action. Both are accepted.
func TestCNOSSetLimitsEmptyModeNameAndReservedDrain(t *testing.T) {
	request := []byte{0x00, 0x11, 0x12, 0x10, 0x02, 0x00, 0x00, 0x01, 0x00,
		0x00, 0x08, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00}
	c, err := ParseCNOS(request)
	if err != nil {
		t.Fatal(err)
	}
	if c.Mode != "" || c.SessionLimit != 8 || c.SourceWinners != 4 || c.TargetWinners != 0 {
		t.Fatalf("parsed %+v", c)
	}
	// A close (action X'02') that does not zero the limits is still refused.
	request[6] = 0x02
	if _, err := ParseCNOS(request); err == nil {
		t.Fatal("close with limits accepted")
	}
}
