package printer

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRenderPositionsAndPages(t *testing.T) {
	// IBM's SCS example: ABCD on line 4 and WXYZ at column 4 on line 5.
	data := []byte{
		0x2b, 0xc1, 0x06, 0x84, 0x01, 0x84, 0x05, 0x42,
		0x2b, 0xc2, 0x06, 0x42, 0x04, 0x42, 0x0a, 0x21,
		0x34, 0xc4, 0x04, 0xc1, 0xc2, 0xc3, 0xc4,
		0x34, 0x4c, 0x01, 0x34, 0xc0, 0x04,
		0xe6, 0xe7, 0xe8, 0xe9, 0x0c,
		0xc5, 0xd5, 0xc4,
	}
	pages, err := RenderSCS(data)
	if err != nil || len(pages) != 2 {
		t.Fatalf("render: %v, %d pages", err, len(pages))
	}
	first := pages[0].Lines()
	if len(first) != 5 || first[3] != "ABCD" || first[4] != "   WXYZ" || !bytes.Equal([]byte(pages[1].Lines()[0]), []byte("END")) {
		t.Fatalf("pages: %#v %#v", first, pages[1].Lines())
	}
}

func TestRejectTruncatedSCSOrder(t *testing.T) {
	for _, value := range [][]byte{{0x34, 0xc0}, {0x2b, 0xd2, 4, 1}, {0x03, 3, 'A'}} {
		if _, err := RenderSCS(value); err == nil {
			t.Fatalf("accepted %x", value)
		}
	}
}

func loadHexFixture(t *testing.T, name string) []byte {
	t.Helper()
	text, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	data, err := hex.DecodeString(strings.Join(strings.Fields(string(text)), ""))
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// The fixture is the SCS stream an IBM i V5R4 host sent for a DSPLIB
// listing, captured from LU4 D824 records; the job was cut off part way
// through the third page. Its setup orders choose 13.2in x 11in paper
// (SPPS), 1/10in characters (SFG) and 1/6in lines (SSLD): a 132x66 grid.
func TestRenderV5R4DisplayLibraryListing(t *testing.T) {
	pages, err := RenderSCS(loadHexFixture(t, "v5r4_dsplib.hex"))
	if err != nil {
		t.Fatal(err)
	}
	if len(pages) != 3 {
		t.Fatalf("pages = %d", len(pages))
	}
	for n, page := range pages {
		if page.Width() != 132 || page.Height() != 66 {
			t.Fatalf("page %d is %dx%d", n+1, page.Width(), page.Height())
		}
		lines := page.Lines()
		header := fmt.Sprintf(" 5722SS1 V5R4M0  060210                   Display Library                                       11/05/26  0:20:22        Page    %d", n+1)
		if lines[0] != header {
			t.Fatalf("page %d header %q", n+1, lines[0])
		}
		if lines[1] != "" || lines[2] != " Library . . . . . . . . . . . . . . . . :   QGPL" {
			t.Fatalf("page %d lines 2-3: %q", n+1, lines[1:3])
		}
	}
	first := pages[0].Lines()
	if len(first) != 60 || first[13] != "   QZDAPKG     *SQLPKG                        94208" || !strings.HasPrefix(first[59], "   QPCJPDGPRF  *FILE     PRTF ") {
		t.Fatalf("page 1 has %d lines: %q", len(first), first[13])
	}
	if last := pages[2].Lines(); len(last) != 23 || !strings.HasPrefix(last[22], "   QFNC        *SBSD ") {
		t.Fatalf("page 3 has %d lines, last %q", len(last), last[len(last)-1])
	}
}

func TestRenderHonoursPageFormat(t *testing.T) {
	// SHF 80 positions and SVF 3 lines, then four lines of text.
	data := []byte{0x2b, 0xc1, 0x02, 80, 0x2b, 0xc2, 0x02, 3}
	for range 4 {
		data = append(data, 0xc1, 0x15)
	}
	pages, err := RenderSCS(data)
	if err != nil || len(pages) != 2 || pages[0].Width() != 80 || pages[0].Height() != 3 || len(pages[0].Lines()) != 3 || len(pages[1].Lines()) != 1 {
		t.Fatalf("pages %d err %v", len(pages), err)
	}
	// SPPS 8.5in x 11in, 12 cpi via SCD, 8 lpi via SLD (9/72in).
	pages, err = RenderSCS([]byte{0x2b, 0xd2, 0x06, 0x40, 0x2f, 0xd0, 0x3d, 0xe0, 0x2b, 0xd2, 0x04, 0x29, 0x00, 12, 0x2b, 0xc6, 0x02, 9, 0xc1})
	if err != nil || pages[0].Width() != 102 || pages[0].Height() != 88 {
		t.Fatalf("SPPS page %dx%d: %v", pages[0].Width(), pages[0].Height(), err)
	}
	// A format change after printing starts takes effect on the next page.
	pages, err = RenderSCS([]byte{0xc1, 0x2b, 0xc1, 0x02, 40, 0x0c, 0xc2})
	if err != nil || pages[0].Width() != 132 || pages[1].Width() != 40 {
		t.Fatalf("deferred format: %v", err)
	}
	// Moving up the form with AVPP ejects to the next page.
	pages, err = RenderSCS([]byte{0x34, 0xc4, 0x05, 0xc1, 0x34, 0xc4, 0x02, 0xc2})
	if err != nil || len(pages) != 2 || pages[1].Lines()[1] != "B" {
		t.Fatalf("AVPP eject: %d pages, %v", len(pages), err)
	}
}

func TestRejectBadPageFormat(t *testing.T) {
	for _, value := range [][]byte{
		{0x2b, 0xd2, 0x06, 0x40, 0xff, 0xff, 0x3d, 0xe0}, // 45in wide at 10 cpi
		{0x2b, 0xd2, 0x03, 0x40, 0x01},                   // short SPPS
		{0x2b, 0xd1, 0x04, 0x05, 0x00, 0x0b},             // short SFG
		{0x2b, 0xd2, 0x04, 0x29, 0x01, 0x00},             // absurd pitch
		{0x2b, 0xc1, 0x02, 10, 0x34, 0xc0, 11},           // AHPP past SHF width
		{0x2b, 0xd2, 0x01},                               // no function byte
	} {
		if _, err := RenderSCS(value); err == nil {
			t.Fatalf("accepted %x", value)
		}
	}
}
