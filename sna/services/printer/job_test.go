package printer

import "testing"

func TestEndsPrintFileMatchesV5R4FileFraming(t *testing.T) {
	for _, tc := range []struct {
		name string
		wire []byte
		want bool
	}{
		{"setup only-in-chain DR", []byte{0x3c, 0xc1, 0x03, 0x80, 0x00, 0x34}, false},
		{"body first ER", []byte{0x3c, 0xc1, 0x02, 0x91, 0x00, 0x2b}, false},
		{"body middle ER", []byte{0x3c, 0xc1, 0x00, 0x90, 0x00, 0x40}, false},
		{"closing last-in-chain DR", []byte{0x3c, 0xc1, 0x01, 0x80, 0x00, 0x00}, true},
		{"last-in-chain ER", []byte{0x3c, 0xc1, 0x01, 0x90, 0x00, 0x40}, false},
	} {
		p, err := ParseLU4PIU(tc.wire)
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if got := EndsPrintFile(p); got != tc.want {
			t.Errorf("%s: EndsPrintFile = %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestPrintFileTitleFromListingHeader(t *testing.T) {
	ebcdic := []byte{0x15} // a blank first line
	ebcdic = append(ebcdic, []byte{0xe2, 0x40, 0xc4, 0x89, 0xa2, 0x97, 0x93, 0x81, 0xa8, 0x40, 0xd7, 0x81, 0x87, 0x85, 0x40, 0xf1}...)
	pages, err := RenderSCS(ebcdic)
	if err != nil {
		t.Fatal(err)
	}
	if got := PrintFileTitle(pages); got != "S Display Page 1" {
		t.Fatalf("title = %q", got)
	}
	if PrintFileTitle(nil) != "" {
		t.Fatal("empty file has a title")
	}
}

func TestPrintFileTitlePicksCentredListingColumn(t *testing.T) {
	pages, err := RenderSCS(loadHexFixture(t, "v5r4_dsplib.hex"))
	if err != nil {
		t.Fatal(err)
	}
	if got := PrintFileTitle(pages); got != "Display Library" {
		t.Fatalf("title = %q", got)
	}
}
