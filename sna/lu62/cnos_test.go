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
