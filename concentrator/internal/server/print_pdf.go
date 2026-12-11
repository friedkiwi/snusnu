package server

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"strings"

	"github.com/friedkiwi/snusnu/sna/services/printer"
	"golang.org/x/text/encoding/charmap"
)

// Continuous-form geometry in PDF points (1/72 inch). The sheet is the
// classic 14 7/8in x 11in line-printer form: half-inch tractor strips on
// both edges and a 13.2in print line, which is 132 positions at 10 cpi and
// 66 lines at 6 lpi.
const (
	formWidth      = 1071.0 // 14.875in
	formHeight     = 792.0  // 11in
	stripWidth     = 36.0   // tractor-feed strip, holes on half-inch centres
	holeRadius     = 5.6    // 5/32in punched hole
	barLeft        = 42.0   // greenbar band extent, inside the perforations
	barRight       = formWidth - barLeft
	formPitch      = 7.2  // 10 cpi
	formLeading    = 12.0 // 6 lpi
	formColumns    = printer.DefaultColumns
	formRows       = printer.DefaultRows
	printLeft      = (formWidth - formColumns*formPitch) / 2
	courierAdvance = 0.6 // Courier glyph width per point of font size
)

// renderGreenbarPDF draws each page on greenbar continuous-form paper. PDF
// drawing belongs to the portal; the reusable SNA printer package supplies
// the device-neutral page image. Output is deterministic: no dates, IDs or
// compression whose output could vary.
func renderGreenbarPDF(pages []printer.Page) ([]byte, error) {
	var out bytes.Buffer
	if err := writeGreenbarPDF(&out, pages); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

// pdfWriter tracks the output offset for the cross-reference table and
// keeps the first write error.
type pdfWriter struct {
	w   *bufio.Writer
	n   int
	err error
}

func (p *pdfWriter) printf(format string, args ...any) {
	if p.err != nil {
		return
	}
	var n int
	n, p.err = fmt.Fprintf(p.w, format, args...)
	p.n += n
}

// writeGreenbarPDF writes the same document as renderGreenbarPDF to w one
// page at a time, so only one page's drawing is held in memory.
func writeGreenbarPDF(w io.Writer, pages []printer.Page) error {
	if len(pages) == 0 || len(pages) > printer.MaxPages {
		return printer.ErrSCS
	}
	// 1 catalog, 2 pages tree, 3 Courier, 4 Helvetica, 5 paper form
	// XObject, then a page object and its content stream for each page.
	const firstPage = 6
	paper := paperStream()
	var kids strings.Builder
	for i := range pages {
		fmt.Fprintf(&kids, "%d 0 R ", firstPage+2*i)
	}
	objects := []string{"",
		"<< /Type /Catalog /Pages 2 0 R >>",
		fmt.Sprintf("<< /Type /Pages /Kids [%s] /Count %d >>", strings.TrimSpace(kids.String()), len(pages)),
		"<< /Type /Font /Subtype /Type1 /BaseFont /Courier /Encoding /WinAnsiEncoding >>",
		"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>",
		fmt.Sprintf("<< /Type /XObject /Subtype /Form /BBox [0 0 %s %s] /Resources << /Font << /F2 4 0 R >> >> /Length %d >>\nstream\n%sendstream", num(formWidth), num(formHeight), len(paper), paper),
	}
	count := firstPage + 2*len(pages)
	out := &pdfWriter{w: bufio.NewWriterSize(w, 64<<10)}
	offsets := make([]int, count)
	out.printf("%%PDF-1.4\n%%\xe2\xe3\xcf\xd3\n")
	object := func(id int, body string) {
		offsets[id] = out.n
		out.printf("%d 0 obj\n%s\nendobj\n", id, body)
	}
	for i := 1; i < len(objects); i++ {
		object(i, objects[i])
	}
	for i, page := range pages {
		pageID := firstPage + 2*i
		body := pageText(page)
		object(pageID, fmt.Sprintf("<< /Type /Page /Parent 2 0 R /MediaBox [0 0 %s %s] /Resources << /Font << /F1 3 0 R >> /XObject << /Paper 5 0 R >> >> /Contents %d 0 R >>", num(formWidth), num(formHeight), pageID+1))
		object(pageID+1, fmt.Sprintf("<< /Length %d >>\nstream\n%sendstream", len(body), body))
		if out.err != nil {
			return out.err
		}
	}
	xref := out.n
	out.printf("xref\n0 %d\n0000000000 65535 f \n", count)
	for i := 1; i < count; i++ {
		out.printf("%010d 00000 n \n", offsets[i])
	}
	out.printf("trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n", count, xref)
	if out.err != nil {
		return out.err
	}
	return out.w.Flush()
}

// paperStream draws the form once; every page paints it with /Paper Do.
// Coordinates are measured from the top edge and flipped by y().
func paperStream() string {
	var s strings.Builder
	y := func(top float64) string { return num(formHeight - top) }
	// Paper stock.
	fmt.Fprintf(&s, "0.992 0.992 0.976 rg 0 0 %s %s re f\n", num(formWidth), num(formHeight))
	// Green bars: alternate half-inch (three-line) bands, starting green.
	s.WriteString("0.82 0.92 0.82 rg\n")
	for top := 0.0; top < formHeight; top += 2 * 3 * formLeading {
		fmt.Fprintf(&s, "%s %s %s %s re f\n", num(barLeft), y(top+3*formLeading), num(barRight-barLeft), num(3*formLeading))
	}
	// Band rules and the vertical margin rules.
	s.WriteString("0.45 0.66 0.45 RG 0.4 w\n")
	for top := 0.0; top <= formHeight; top += 3 * formLeading {
		fmt.Fprintf(&s, "%s %s m %s %s l S\n", num(barLeft), y(top), num(barRight), y(top))
	}
	for _, x := range []float64{barLeft, printLeft - 2, formWidth - printLeft + 2, barRight} {
		fmt.Fprintf(&s, "%s 0 m %s %s l S\n", num(x), num(x), num(formHeight))
	}
	// Margin line numbers: 6 lpi on the left, 8 lpi on the right, as
	// printed on stock forms for lining up carriage tapes.
	s.WriteString("0.35 0.58 0.35 rg BT /F2 4.5 Tf\n")
	for line := 1; line <= formRows; line++ {
		label := fmt.Sprint(line)
		x := printLeft - 4 - float64(len(label))*0.556*4.5
		fmt.Fprintf(&s, "1 0 0 1 %s %s Tm (%s) Tj\n", num(x), y(float64(line)*formLeading-3.5), label)
	}
	for line := 1; line <= int(formHeight/9); line++ {
		fmt.Fprintf(&s, "1 0 0 1 %s %s Tm (%d) Tj\n", num(formWidth-printLeft+4), y(float64(line)*9-2.5), line)
	}
	s.WriteString("ET\n")
	// Perforations between the tractor strips and the form.
	s.WriteString("0.7 0.7 0.7 RG 0.5 w [2 2] 0 d\n")
	for _, x := range []float64{stripWidth, formWidth - stripWidth} {
		fmt.Fprintf(&s, "%s 0 m %s %s l S\n", num(x), num(x), num(formHeight))
	}
	s.WriteString("[] 0 d\n")
	// Tractor-feed holes on half-inch centres, half a pitch from each edge.
	s.WriteString("0.88 0.88 0.88 rg 0.72 0.72 0.72 RG 0.6 w\n")
	for top := stripWidth / 2; top < formHeight; top += stripWidth {
		for _, x := range []float64{stripWidth / 2, formWidth - stripWidth/2} {
			circle(&s, x, formHeight-top, holeRadius)
		}
	}
	return s.String()
}

// circle appends a closed four-Bézier circle, filled and stroked.
func circle(s *strings.Builder, cx, cy, r float64) {
	k := 0.5523 * r
	fmt.Fprintf(s, "%s %s m\n", num(cx+r), num(cy))
	fmt.Fprintf(s, "%s %s %s %s %s %s c\n", num(cx+r), num(cy+k), num(cx+k), num(cy+r), num(cx), num(cy+r))
	fmt.Fprintf(s, "%s %s %s %s %s %s c\n", num(cx-k), num(cy+r), num(cx-r), num(cy+k), num(cx-r), num(cy))
	fmt.Fprintf(s, "%s %s %s %s %s %s c\n", num(cx-r), num(cy-k), num(cx-k), num(cy-r), num(cx), num(cy-r))
	fmt.Fprintf(s, "%s %s %s %s %s %s c b\n", num(cx+k), num(cy-r), num(cx+r), num(cy-k), num(cx+r), num(cy))
}

// pageText paints the form and the page's text. A 132x66 page prints at
// 10 cpi and 6 lpi; larger grids are condensed to fit the same print area
// and smaller ones keep the form pitch from the top-left print position.
func pageText(page printer.Page) string {
	pitch, leading := formPitch, formLeading
	if w := page.Width(); w > formColumns {
		pitch = formColumns * formPitch / float64(w)
	}
	if h := page.Height(); h > formRows {
		leading = formRows * formLeading / float64(h)
	}
	size := leading // 12pt Courier at 6 lpi, smaller when condensed
	scale := pitch / (courierAdvance * size) * 100
	var s strings.Builder
	s.WriteString("q /Paper Do Q\n")
	// Fill-and-stroke text with a hairline gives the heavier strike of an
	// impact print chain than Courier's thin outline does on its own.
	fmt.Fprintf(&s, "0.13 0.13 0.15 rg 0.13 0.13 0.15 RG 0.3 w BT 2 Tr /F1 %s Tf %s Tz\n", num(size), num(scale))
	for row, line := range page.Lines() {
		if strings.TrimSpace(line) == "" {
			continue
		}
		baseline := formHeight - float64(row)*leading - leading*0.75
		fmt.Fprintf(&s, "1 0 0 1 %s %s Tm (%s) Tj\n", num(printLeft), num(baseline), escapePDFText(winAnsi(line)))
	}
	s.WriteString("ET\n")
	return s.String()
}

func winAnsi(line string) []byte {
	encoded, err := charmap.Windows1252.NewEncoder().Bytes([]byte(line))
	if err == nil {
		return encoded
	}
	out := make([]byte, 0, len(line))
	for _, r := range line {
		if b, ok := charmap.Windows1252.EncodeRune(r); ok {
			out = append(out, b)
		} else {
			out = append(out, '?')
		}
	}
	return out
}

// num formats a coordinate with at most two decimals and no exponent.
func num(v float64) string {
	s := strings.TrimRight(strings.TrimRight(fmt.Sprintf("%.2f", v), "0"), ".")
	if s == "-0" {
		return "0"
	}
	return s
}

func escapePDFText(value []byte) string {
	var out strings.Builder
	for _, b := range value {
		switch b {
		case '(', ')', '\\':
			out.WriteByte('\\')
			out.WriteByte(b)
		default:
			if b < 32 || b == 127 {
				out.WriteByte('?')
			} else {
				out.WriteByte(b)
			}
		}
	}
	return out.String()
}
