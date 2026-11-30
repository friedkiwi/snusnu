package printer

import (
	"errors"
	"strings"

	"golang.org/x/text/encoding/charmap"
)

var ErrSCS = errors.New("unsupported or malformed SCS print stream")

// DefaultColumns and DefaultRows describe the 132x66 grid of 13.2in x 11in
// continuous forms at 10 cpi and 6 lpi, used until the stream says otherwise.
const DefaultColumns = 132
const DefaultRows = 66

// MaxColumns and MaxRows bound any page format a stream may select; SHF and
// SVF carry one-byte values, and wider physical pages are rejected.
const MaxColumns = 255
const MaxRows = 255
const MaxPages = 1000
const MaxJobBytes = 32 << 20

// MaxCells bounds the character cells a job may allocate in total, so a
// small stream cannot expand into a large in-memory image.
const MaxCells = 16 << 20

const twipsPerInch = 1440

// Page is a fixed-pitch image of one SCS page. Its size comes from the page
// format in effect when the page started. Unused trailing cells and lines
// are omitted when Lines is called.
type Page struct {
	width, height int
	rows          [][]rune
	used          bool
}

func newPage(width, height int) Page {
	return Page{width: width, height: height, rows: make([][]rune, height)}
}

// Width is the page's print-position count per line.
func (p Page) Width() int { return p.width }

// Height is the page's line count.
func (p Page) Height() int { return p.height }

func (p Page) Lines() []string {
	last := -1
	lines := make([]string, len(p.rows))
	for row, cells := range p.rows {
		end := len(cells)
		for end > 0 && cells[end-1] == 0 {
			end--
		}
		if end != 0 {
			last = row
		}
		var b strings.Builder
		for _, cell := range cells[:end] {
			if cell == 0 {
				b.WriteByte(' ')
			} else {
				b.WriteRune(cell)
			}
		}
		lines[row] = b.String()
	}
	if last < 0 {
		return nil
	}
	return lines[:last+1]
}

// pageFormat tracks the SCS orders that size a page. Distances are in
// twips (1/1440 inch), as the SCS distance orders use them.
type pageFormat struct {
	charTwips, lineTwips  int // character pitch and line spacing
	pageWidth, pageLength int // Set Presentation Page Size; 0 = unset
	maxPosition, maxLines int // SHF / SVF; 0 = derive from page size
}

func defaultFormat() pageFormat {
	return pageFormat{charTwips: twipsPerInch / 10, lineTwips: twipsPerInch / 6}
}

// size returns the grid for the current format. SHF and SVF name print
// positions directly; otherwise the physical page size is divided by the
// character pitch and line spacing.
func (f pageFormat) size() (int, int, error) {
	width, height := DefaultColumns, DefaultRows
	switch {
	case f.maxPosition > 0:
		width = f.maxPosition
	case f.pageWidth > 0:
		width = f.pageWidth / f.charTwips
	}
	switch {
	case f.maxLines > 0:
		height = f.maxLines
	case f.pageLength > 0:
		height = f.pageLength / f.lineTwips
	}
	if width < 1 || width > MaxColumns || height < 1 || height > MaxRows {
		return 0, 0, ErrSCS
	}
	return width, height, nil
}

func be16(b []byte) int { return int(b[0])<<8 | int(b[1]) }

// apply decodes one 2B multibyte order. class is the byte after 0x2B and
// params excludes the class and length bytes. Orders that do not affect a
// text image (margins, tabs, media source, exception actions, fonts' code
// pages, text orientation) are length-checked and otherwise ignored.
func (f *pageFormat) apply(class byte, params []byte) error {
	switch class {
	case 0xc1, 0xc2: // Set Horizontal / Vertical Format: MPP or MPL first.
		value := 0
		if len(params) > 0 {
			value = int(params[0])
		}
		if class == 0xc1 {
			f.maxPosition = value
		} else {
			f.maxLines = value
		}
	case 0xc6: // Set Line Density, in 1/72 inch; 0 or absent is default.
		f.lineTwips = twipsPerInch / 6
		if len(params) > 0 && params[0] != 0 {
			f.lineTwips = int(params[0]) * 20
		}
	case 0xd1:
		if len(params) == 0 {
			return ErrSCS
		}
		if params[0] == 0x05 { // Set Font Global: FGID(2) width(2) attribute.
			if len(params) < 5 {
				return ErrSCS
			}
			if width := be16(params[3:5]); width != 0 {
				f.charTwips = width
			}
		}
	case 0xd2:
		if len(params) == 0 {
			return ErrSCS
		}
		switch params[0] {
		case 0x15: // Set Single Line Distance, twips.
			if len(params) < 3 {
				return ErrSCS
			}
			f.lineTwips = twipsPerInch / 6
			if distance := be16(params[1:3]); distance != 0 {
				f.lineTwips = distance
			}
		case 0x29: // Set Character Distance: characters per inch.
			if len(params) < 3 {
				return ErrSCS
			}
			switch cpi := be16(params[1:3]); {
			case cpi == 0: // Unchanged.
			case cpi == 0xff:
				f.charTwips = twipsPerInch / 10
			case cpi <= 30:
				f.charTwips = twipsPerInch / cpi
			default:
				return ErrSCS
			}
		case 0x40: // Set Presentation Page Size: width(2) length(2), twips.
			if len(params) < 5 {
				return ErrSCS
			}
			if width := be16(params[1:3]); width != 0 {
				f.pageWidth = width
			}
			if length := be16(params[3:5]); length != 0 {
				f.pageLength = length
			}
		}
	}
	if f.charTwips <= 0 || f.lineTwips <= 0 {
		return ErrSCS
	}
	return nil
}

// RenderSCS renders fixed-pitch text and presentation-position orders,
// sizing pages from the SHF, SVF, Set Presentation Page Size, line spacing
// and character pitch orders. A format change applies to the current page
// if nothing has been printed on it, otherwise from the next page. Other
// multibyte device-format orders are consumed without reproducing font,
// forms, or graphics effects. Callers should retain the raw stream
// alongside this text preview.
func RenderSCS(data []byte) ([]Page, error) {
	format := defaultFormat()
	pages := []Page{newPage(DefaultColumns, DefaultRows)}
	row, col, cells := 0, 0, 0
	page := func() *Page { return &pages[len(pages)-1] }
	nextPage := func() error {
		if len(pages) >= MaxPages {
			return ErrSCS
		}
		width, height, err := format.size()
		if err != nil {
			return err
		}
		pages = append(pages, newPage(width, height))
		row, col = 0, 0
		return nil
	}
	put := func(r rune) error {
		p := page()
		if col >= p.width {
			return ErrSCS
		}
		if p.rows[row] == nil {
			if cells += p.width; cells > MaxCells {
				return ErrSCS
			}
			p.rows[row] = make([]rune, p.width)
		}
		p.rows[row][col] = r
		p.used = true
		col++
		return nil
	}
	for i := 0; i < len(data); {
		b := data[i]
		i++
		switch b {
		case 0x00: // Null padding.
		case 0x0c: // Form feed.
			if err := nextPage(); err != nil {
				return nil, err
			}
		case 0x0d: // Carriage return.
			col = 0
		case 0x15, 0x25: // New line and line feed.
			row++
			if b == 0x15 {
				col = 0
			}
			if row >= page().height {
				if err := nextPage(); err != nil {
					return nil, err
				}
			}
		case 0x03: // ASCII transparency: length followed by raw bytes.
			if i >= len(data) || i+1+int(data[i]) > len(data) {
				return nil, ErrSCS
			}
			n := int(data[i])
			i++
			for _, raw := range data[i : i+n] {
				if raw == '\r' || raw == '\n' || raw == '\f' {
					return nil, ErrSCS
				}
				if raw >= 0x20 && raw < 0x7f && col < page().width {
					if err := put(rune(raw)); err != nil {
						return nil, err
					}
				}
			}
			i += n
		case 0x2b: // Multibyte control: class, length (counting itself), parameters.
			if i+2 > len(data) || data[i+1] == 0 || i+1+int(data[i+1]) > len(data) {
				return nil, ErrSCS
			}
			class, params := data[i], data[i+2:i+1+int(data[i+1])]
			i += 1 + int(data[i+1])
			if err := format.apply(class, params); err != nil {
				return nil, err
			}
			width, height, err := format.size()
			if err != nil {
				return nil, err
			}
			if p := page(); !p.used && (p.width != width || p.height != height) {
				*p = newPage(width, height)
				if row >= height || col >= width {
					row, col = 0, 0
				}
			}
		case 0x34: // Presentation position, one-based row/column.
			if i+2 > len(data) {
				return nil, ErrSCS
			}
			kind, position := data[i], int(data[i+1])
			i += 2
			switch kind {
			case 0xc0:
				col = position - 1
			case 0xc4:
				// Moving up the form ejects to that line of the next page.
				if position-1 < row {
					if err := nextPage(); err != nil {
						return nil, err
					}
				}
				row = position - 1
			case 0xc8:
				col += position
			case 0x4c:
				row += position
			default:
				return nil, ErrSCS
			}
			if row < 0 || row >= page().height || col < 0 || col >= page().width {
				return nil, ErrSCS
			}
		default:
			if b < 0x40 {
				return nil, ErrSCS
			}
			if err := put(charmap.CodePage037.DecodeByte(b)); err != nil {
				return nil, err
			}
		}
	}
	if len(pages) > 1 && !page().used {
		pages = pages[:len(pages)-1]
	}
	return pages, nil
}
