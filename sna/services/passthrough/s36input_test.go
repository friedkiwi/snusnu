package passthrough

import (
	"bytes"
	"encoding/hex"
	"strings"
	"testing"
)

// The record a System/36 source sends for a screen with input fields at
// row 4 column 56 (9 bytes) and row 6 column 56 (8 bytes): every field
// at full length in screen order, opcode Invite, after the client's
// SBA-addressed answer that sent only the second.
func TestS36InputRecord(t *testing.T) {
	f := newS36Fields()
	screen := []byte{esc5250, cmdClearUnit, esc5250, cmdWTD, 0, 0x18,
		ordSBA, 6, 55, ordSF, 0x40, 0, 0x24, 0, 8, // user ID (defined second)
		ordSBA, 1, 1, 0xe2, 0xc9, 0xc7, 0xd5, // text
		ordSBA, 4, 55, ordSF, 0x40, 0, 0x20, 0, 9, // system name
		ordSBA, 8, 55, ordSF, 0x20, 0, 10, // output-only field
		ordIC, 6, 56}
	f.observe(screen)
	if len(f.fields) != 2 || f.fields[0] != (s36Field{3*80 + 55, 9}) || f.fields[1] != (s36Field{5*80 + 55, 8}) {
		t.Fatalf("fields %+v", f.fields)
	}
	in := ClientRecord{Opcode: OpPutGet, Data: append([]byte{6, 0x38, 0xf1, ordSBA, 6, 0x38}, 0xd8, 0xe2, 0xc5, 0xc3, 0xd6, 0xc6, 0xd9)}
	want, _ := hex.DecodeString(strings.ReplaceAll("0021 12a0 0000 0400 8001 06 06 38 f1 0000 404040404040404040 d8e2c5c3d6c6d940", " ", ""))
	if got := f.input(in); !bytes.Equal(got, want) {
		t.Fatalf("input\n got %x\nwant %x", got, want)
	}
	// A command key sends the fields too.
	if got := f.input(ClientRecord{Data: []byte{6, 0x38, 0x33}}); len(got) != 16+17 || got[13] != 0x33 {
		t.Fatalf("F3: %x", got)
	}
	// A new screen replaces the format table.
	f.observe([]byte{esc5250, cmdClearUnit, esc5250, cmdWTD, 0, 0, ordSBA, 20, 6, ordSF, 0x40, 0, 0x20, 0, 2})
	if len(f.fields) != 1 || f.fields[0] != (s36Field{19*80 + 6, 2}) {
		t.Fatalf("fields after clear %+v", f.fields)
	}
}
