package tn5250

import (
	"bytes"
	"strings"
	"testing"
)

func signOnScreen() *Screen {
	s := &Screen{Rows: 24, Cols: 80}
	s.AddTitle(1, "Sign On")
	s.AddText(6, 10, "User", 0)
	s.AddField(Field{Name: "user", Row: 6, Col: 30, Len: 10, Monocase: true})
	s.AddText(7, 10, "Password", 0)
	s.AddField(Field{Name: "password", Row: 7, Col: 30, Len: 10, NonDisplay: true})
	s.Message = "hello"
	return s
}

func TestScreenGolden(t *testing.T) {
	got, err := signOnScreen().Bytes()
	if err != nil {
		t.Fatal(err)
	}
	want := mustHex(t, strings.Join([]string{
		"0440", "0411001a", "010700000018000000", // CC2 1a: unlock, blink, Message Waiting off
		"110124" + "22" + "e289879540d695" + "20", // "Sign On" at 1,37
		"110609" + "20" + "e4a28599" + "20",       // "User" at 6,10
		"110709" + "20" + "d781a2a2a6969984" + "20",
		"11061d" + "1d" + "4020" + "24" + "000a" + "110628" + "20",
		"11071d" + "1d" + "4000" + "27" + "000a" + "110728" + "20",
		"111801" + "22" + "8885939396" + "20", // message on row 24
		"13061e",
		"04520000",
	}, ""))
	if !bytes.Equal(got, want) {
		t.Fatalf("got  %x\nwant %x", got, want)
	}
}

func TestScreenWide(t *testing.T) {
	s := &Screen{Rows: 27, Cols: 132}
	s.AddText(1, 1, "x", AttrHigh)
	got, err := s.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasPrefix(got, mustHex(t, "0420000411001a0107000000"+"1b")) {
		t.Fatalf("got %x", got)
	}
	// Column 1 text has no leading attribute; cursor defaults to 1,1.
	if !bytes.Contains(got, mustHex(t, "110101a720"+"130101")) {
		t.Fatalf("got %x", got)
	}
}

func TestScreenChecks(t *testing.T) {
	for name, s := range map[string]*Screen{
		"size":       {Rows: 25, Cols: 80},
		"text row":   {Rows: 24, Cols: 80, Text: []Text{{Row: 25, Col: 1, Text: "x"}}},
		"field col1": {Rows: 24, Cols: 80, Fields: []Field{{Row: 1, Col: 1, Len: 5}}},
		"field long": {Rows: 24, Cols: 80, Fields: []Field{{Row: 1, Col: 70, Len: 11}}},
		"overlap":    {Rows: 24, Cols: 80, Fields: []Field{{Row: 1, Col: 10, Len: 5}, {Row: 1, Col: 14, Len: 5}}},
		"cursor":     {Rows: 24, Cols: 80, CursorRow: 30, CursorCol: 1},
	} {
		if _, err := s.Bytes(); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
	ok := &Screen{Rows: 24, Cols: 80, Fields: []Field{{Row: 1, Col: 10, Len: 5}, {Row: 1, Col: 16, Len: 5}}}
	if _, err := ok.Bytes(); err != nil {
		t.Errorf("adjacent fields: %v", err)
	}
}

func TestTextTruncatedAndSanitized(t *testing.T) {
	s := &Screen{Rows: 24, Cols: 80}
	s.AddText(2, 78, "abcdef", 0)
	s.AddText(3, 2, "a!é[", 0)
	got, _ := s.Bytes()
	if !bytes.Contains(got, mustHex(t, "11024d20818283"+"11")) { // cut at column 80, no end attribute
		t.Fatalf("got %x", got)
	}
	if !bytes.Contains(got, mustHex(t, "1103012081"+"6f6f6f"+"20")) {
		t.Fatalf("got %x", got)
	}
}

func TestErrorCodeData(t *testing.T) {
	got := ErrorCodeData("Bad", 80)
	if want := mustHex(t, "042122c2818420"); !bytes.Equal(got, want) {
		t.Fatalf("got %x", got)
	}
	if got := ErrorCodeData(strings.Repeat("x", 200), 80); len(got) != 3+78+1 {
		t.Fatalf("len %d", len(got))
	}
}

func TestEBCDIC(t *testing.T) {
	if got := EncodeString("Az09 .\x01€"); !bytes.Equal(got, mustHex(t, "c1a9f0f9404b6f6f")) {
		t.Fatalf("got %x", got)
	}
	if got := DecodeString(mustHex(t, "d7e3e4e2c5d900404b")); got != "PTUSER  ." {
		t.Fatalf("got %q", got)
	}
	if got := Sanitize("Host #1: ok?"); got != "Host ?1: ok?" {
		t.Fatalf("got %q", got)
	}
}

func TestWrap(t *testing.T) {
	got := Wrap("source CNOS failed: SNASVCMG BIND refused with sense 08350001", 20)
	want := []string{"source CNOS failed:", "SNASVCMG BIND", "refused with sense", "08350001"}
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Fatalf("Wrap: %q", got)
	}
	if got := Wrap("ABCDEFGHIJ", 4); strings.Join(got, "|") != "ABCD|EFGH|IJ" {
		t.Fatalf("long word: %q", got)
	}
}

func TestWindowDrawsBorderAndTitle(t *testing.T) {
	s := &Screen{Rows: 24, Cols: 80}
	s.AddText(5, 2, strings.Repeat("X", 70), AttrNormal)
	w := Window{Row: 4, Col: 10, Width: 40, Height: 5, Title: "Failed"}
	s.AddWindow(w)
	b, err := s.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	text := DecodeString(b)
	for _, want := range []string{strings.Repeat(".", 40), ":" + strings.Repeat(".", 38) + ":", "Failed"} {
		if !strings.Contains(text, want) {
			t.Fatalf("missing %q in %q", want, text)
		}
	}
	row, col, width := w.Inside()
	if row != 5 || col != 12 || width != 36 {
		t.Fatalf("Inside %d %d %d", row, col, width)
	}
}

// A display without colour gets no colour bits: on it they mean column
// separators, blink and high intensity.
func TestMonoAttr(t *testing.T) {
	for _, c := range []struct{ in, want Attr }{
		{AttrNormal, AttrNormal}, {AttrHigh, AttrHigh}, {AttrReverse | AttrUnderline, 0x25},
		{AttrBlue, AttrNormal}, {AttrBlue | AttrUnderline, AttrUnderline}, {0x3B, AttrReverse},
		{AttrRed, AttrHigh}, {0x29, 0x23}, {0x2C, AttrHighUnder},
		{AttrYellowColSep, AttrHigh}, {AttrTurquoiseColSep, AttrNormal}, {AttrPink, AttrNormal},
		{0x2F, AttrNonDisplay}, {0x3F, AttrNonDisplay},
	} {
		if got := MonoAttr(c.in); got != c.want {
			t.Errorf("MonoAttr(%#x) = %#x, want %#x", byte(c.in), byte(got), byte(c.want))
		}
	}
}

func TestMonoScreenSendsNoColour(t *testing.T) {
	mono, _ := LookupTerminalType("IBM-3486-BA")
	colour, _ := LookupTerminalType("IBM-3179-2")
	for _, c := range []struct {
		t    Terminal
		want byte
	}{{mono, 0x20}, {colour, 0x3A}} {
		s := NewScreen(c.t)
		s.AddText(23, 2, "F3=Exit", AttrBlue)
		got, err := s.Bytes()
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Contains(got, []byte{orderSBA, 23, 1, c.want}) {
			t.Fatalf("%s: want attribute %#x in %x", c.t.TerminalType, c.want, got)
		}
	}
}
