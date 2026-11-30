package server

import (
	"bytes"
	"encoding/hex"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/friedkiwi/snusnu/sna/services/printer"
)

// sampleSCS loads the IBM i V5R4 DSPLIB capture kept with the SCS renderer.
func sampleSCS(t *testing.T) []byte {
	t.Helper()
	text, err := os.ReadFile(filepath.Join("..", "..", "..", "sna", "services", "printer", "testdata", "v5r4_dsplib.hex"))
	if err != nil {
		t.Fatal(err)
	}
	data, err := hex.DecodeString(strings.Join(strings.Fields(string(text)), ""))
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// checkPDFStructure verifies the cross-reference table points at each
// object and that every stream's /Length matches its data.
func checkPDFStructure(t *testing.T, pdf []byte) {
	t.Helper()
	if !bytes.HasPrefix(pdf, []byte("%PDF-1.4\n")) || !bytes.HasSuffix(pdf, []byte("%%EOF\n")) {
		t.Fatal("missing PDF header or trailer")
	}
	m := regexp.MustCompile(`startxref\n(\d+)\n%%EOF\n$`).FindSubmatch(pdf)
	if m == nil {
		t.Fatal("missing startxref")
	}
	start, _ := strconv.Atoi(string(m[1]))
	xref := regexp.MustCompile(`^xref\n0 (\d+)\n0000000000 65535 f \n`).FindSubmatch(pdf[start:])
	if xref == nil {
		t.Fatalf("startxref %d does not address the xref table", start)
	}
	count, _ := strconv.Atoi(string(xref[1]))
	entries := pdf[start+len(xref[0]):]
	for i := 1; i < count; i++ {
		entry := string(entries[(i-1)*20 : i*20])
		if !strings.HasSuffix(entry, " 00000 n \n") {
			t.Fatalf("xref entry %d: %q", i, entry)
		}
		offset, _ := strconv.Atoi(entry[:10])
		if !bytes.HasPrefix(pdf[offset:], []byte(strconv.Itoa(i)+" 0 obj\n")) {
			t.Fatalf("xref entry %d points at %q", i, pdf[offset:offset+12])
		}
	}
	if !bytes.Contains(entries[(count-1)*20:], []byte("trailer\n<< /Size "+strconv.Itoa(count)+" /Root 1 0 R >>")) {
		t.Fatal("trailer size does not match xref")
	}
	streams := regexp.MustCompile(`/Length (\d+) >>\nstream\n`)
	for _, loc := range streams.FindAllSubmatchIndex(pdf, -1) {
		n, _ := strconv.Atoi(string(pdf[loc[2]:loc[3]]))
		if !bytes.HasPrefix(pdf[loc[1]+n:], []byte("endstream\n")) {
			t.Fatalf("stream at %d has wrong /Length %d", loc[1], n)
		}
	}
}

func TestGreenbarPDFIsReadable(t *testing.T) {
	pages, err := printer.RenderSCS([]byte{0xc1, 0xc2, 0xc3, 0x0c, 0xc4, 0xc5, 0xc6})
	if err != nil {
		t.Fatal(err)
	}
	pdf, err := renderGreenbarPDF(pages)
	if err != nil || !bytes.Contains(pdf, []byte("(ABC)")) || !bytes.Contains(pdf, []byte("(DEF)")) {
		t.Fatalf("PDF output: %v", err)
	}
	checkPDFStructure(t, pdf)
	again, _ := renderGreenbarPDF(pages)
	if !bytes.Equal(pdf, again) {
		t.Fatal("PDF output is not deterministic")
	}
	if _, err := exec.LookPath("pdfinfo"); err != nil {
		return
	}
	path := filepath.Join(t.TempDir(), "print.pdf")
	if err := os.WriteFile(path, pdf, 0600); err != nil {
		t.Fatal(err)
	}
	output, err := exec.Command("pdfinfo", path).CombinedOutput()
	if err != nil || !bytes.Contains(output, []byte("Pages:           2")) || !bytes.Contains(output, []byte("1071 x 792 pts")) {
		t.Fatalf("pdfinfo: %s: %v", output, err)
	}
}

func TestGreenbarPDFSampleListing(t *testing.T) {
	pages, err := printer.RenderSCS(sampleSCS(t))
	if err != nil {
		t.Fatal(err)
	}
	pdf, err := renderGreenbarPDF(pages)
	if err != nil {
		t.Fatal(err)
	}
	checkPDFStructure(t, pdf)
	// 14 7/8in x 11in continuous form on every page, Courier text at 10 cpi
	// (12pt Courier, 100% scaling) and the shared paper form XObject.
	for _, want := range []string{
		"/Count 3",
		"/MediaBox [0 0 1071 792]",
		"/BaseFont /Courier /Encoding /WinAnsiEncoding",
		"/Subtype /Form /BBox [0 0 1071 792]",
		"/F1 12 Tf 100 Tz",
		"( 5722SS1 V5R4M0  060210                   Display Library",
	} {
		if !bytes.Contains(pdf, []byte(want)) {
			t.Fatalf("PDF lacks %q", want)
		}
	}
	if n := bytes.Count(pdf, []byte("/Type /Page /Parent")); n != 3 {
		t.Fatalf("%d page objects", n)
	}
	if _, err := exec.LookPath("pdftotext"); err != nil {
		return
	}
	path := filepath.Join(t.TempDir(), "sample.pdf")
	if err := os.WriteFile(path, pdf, 0600); err != nil {
		t.Fatal(err)
	}
	text, err := exec.Command("pdftotext", "-layout", "-f", "2", "-l", "2", path, "-").CombinedOutput()
	if err != nil || !bytes.Contains(text, []byte("Display Library")) || !regexp.MustCompile(`Page +2`).Match(text) {
		t.Fatalf("pdftotext: %s: %v", text, err)
	}
}

func TestGreenbarPDFCondensesWidePages(t *testing.T) {
	// SHF 198 positions (15 cpi on 13.2in) and SVF 88 lines (8 lpi).
	pages, err := printer.RenderSCS([]byte{0x2b, 0xc1, 0x02, 198, 0x2b, 0xc2, 0x02, 88, 0xc1})
	if err != nil {
		t.Fatal(err)
	}
	pdf, err := renderGreenbarPDF(pages)
	if err != nil || !bytes.Contains(pdf, []byte("/F1 9 Tf 88.89 Tz")) {
		t.Fatalf("condensed PDF: %v", err)
	}
	checkPDFStructure(t, pdf)
}
