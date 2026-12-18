package passthrough

import (
	"bytes"
	"encoding/hex"
	"fmt"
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
	// A client answering Read Input Fields sends every field at full
	// length, in screen order, with no SBA orders.
	readInput := ClientRecord{Opcode: OpPutGet, Data: []byte{6, 0x38, 0xf1,
		0x40, 0x40, 0x40, 0x40, 0x40, 0x40, 0x40, 0x40, 0x40,
		0xd8, 0xe2, 0xc5, 0xc3, 0xd6, 0xc6, 0xd9, 0x00}}
	if got := f.input(readInput); !bytes.Equal(got, want) {
		t.Fatalf("Read Input Fields input\n got %x\nwant %x", got, want)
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

// A screen built like SSP 7.5's sign-on display: Clear Unit, a Write To
// Display whose orders start with an SOH (three bytes after its length)
// and an IC, then ten input fields, some with field control words.
func TestS36InputSSPSignOn(t *testing.T) {
	h := func(s string) []byte {
		b, err := hex.DecodeString(strings.ReplaceAll(s, " ", ""))
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	data := h("0440 0411 0028 0103000001 130638" +
		"110437 1d6e2081012700 09" +
		"110637 1d48203000 08 4040404040404040" +
		"110837 1d68202700 04" +
		"110a37 1d48203000 06" +
		"110c37 1d48203000 08" +
		"110e37 1d48203000 08" +
		"110f37 1d69202700 01 e8" +
		"111037 1d6b202700 06" +
		"111137 1d6b272700 06" +
		"111237 1d692080ff2700 01 d5" +
		"110122 27 c9d7d320")
	f := newS36Fields()
	f.observe(data)
	var lengths []int
	for _, field := range f.fields {
		lengths = append(lengths, field.n)
	}
	if fmt.Sprint(lengths) != "[9 8 4 6 8 8 1 6 6 1]" || f.fields[1].pos != 5*80+55 {
		t.Fatalf("fields %+v", f.fields)
	}
	r := f.input(ClientRecord{Opcode: OpPutGet, Data: append([]byte{6, 0x38, 0xf1, ordSBA, 6, 0x38}, 0xd8, 0xe2, 0xc5, 0xc3, 0xd6, 0xc6, 0xd9, 0x40)})
	if len(r) != 16+57 || !bytes.Equal(r[16+9:16+17], []byte{0xd8, 0xe2, 0xc5, 0xc3, 0xd6, 0xc6, 0xd9, 0x40}) {
		t.Fatalf("input %x", r)
	}
}
