package lu62

import "testing"

func TestEBCDICTextCollapsesBlanksAndControls(t *testing.T) {
	// "SVC/QUSER/123456" after blanks, with controls and blank runs inside.
	in := []byte{0x40, 0x00, 0xe2, 0xe5, 0xc3, 0x61, 0xd8, 0xe4, 0xe2, 0xc5, 0xd9, 0x61, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0x40, 0x40, 0x15, 0xc1, 0x40}
	if got := EBCDICText(in); got != "SVC/QUSER/123456 A" {
		t.Fatalf("got %q", got)
	}
	if got := EBCDICText(nil); got != "" {
		t.Fatalf("empty: %q", got)
	}
}
