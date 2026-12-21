package tn5250

import (
	"fmt"
	"strings"
	"unicode/utf8"
)

// 5250 data stream bytes.
const (
	esc            = 0x04
	cmdClearUnit   = 0x40
	cmdClearUnitAl = 0x20
	cmdWTD         = 0x11
	cmdWriteError  = 0x21
	cmdReadMDT     = 0x52
	cmdWSF         = 0xF3

	orderSOH = 0x01
	orderSBA = 0x11
	orderIC  = 0x13
	orderSF  = 0x1D

	// WTD control characters: CC1 leaves the keyboard alone, CC2 sets the
	// blinking cursor, unlocks the keyboard and sets the Message Waiting
	// indicator off. The gateway has no messages of its own: an indicator a
	// host lit during a pass-through must not stay lit on the gateway's
	// panels, where nothing can show the host's messages.
	wtdCC2MessageOff = 0x02
	wtdCC1           = 0x00
	wtdCC2           = 0x18 | wtdCC2MessageOff
)

// Attr is a 5250 display attribute byte (X'20' to X'3F').
type Attr byte

// Display attributes. On a colour display the low bits select the colour.
const (
	AttrNormal     Attr = 0x20 // green
	AttrReverse    Attr = 0x21
	AttrHigh       Attr = 0x22 // white
	AttrUnderline  Attr = 0x24
	AttrHighUnder  Attr = 0x26
	AttrNonDisplay Attr = 0x27
	AttrRed        Attr = 0x28
	// X'30' and X'32' are turquoise and yellow with column separators: the
	// 5250 colour set has no plain turquoise or yellow, so these are not
	// for ordinary text.
	AttrTurquoiseColSep Attr = 0x30
	AttrTurquoiseUnder  Attr = 0x34
	AttrYellowColSep    Attr = 0x32
	AttrPink            Attr = 0x38
	AttrBlue            Attr = 0x3A
)

// Field format word bits.
const (
	ffwID       = 0x4000
	ffwBypass   = 0x2000
	ffwMonocase = 0x0020
)

// Text is protected text. The attribute byte goes in the column before Col
// (none when Col is 1) and a normal attribute follows the text when it fits
// on the row. Text past the end of the row is cut.
type Text struct {
	Row, Col int
	Text     string
	Attr     Attr // zero means AttrNormal
}

// Field is an input field of Len positions starting at Row, Col. Its
// attribute byte goes in column Col-1, so Col must be at least 2, and a
// normal attribute follows the field, so Col+Len-1 must be below the last
// column.
type Field struct {
	Name       string
	Row, Col   int
	Len        int
	Value      string // initial contents
	NonDisplay bool   // for passwords
	Monocase   bool   // keyboard shifts letters to upper case
	Highlight  bool
	Reverse    bool // reverse image, for a field in error
}

// Screen is a simple server-built 5250 panel.
type Screen struct {
	Rows, Cols int // 24x80 or 27x132
	Text       []Text
	Fields     []Field
	Message    string // shown on the last row
	// CursorRow and CursorCol place the cursor; zero means the first field.
	CursorRow, CursorCol int
	// Mono is a display without colour (a 3486, a 3196): its attribute
	// bytes are sent without colour, see MonoAttr.
	Mono bool
}

// NewScreen returns an empty screen for t.
func NewScreen(t Terminal) *Screen {
	if t.Wide {
		return &Screen{Rows: 27, Cols: 132, Mono: !t.Colour}
	}
	return &Screen{Rows: 24, Cols: 80, Mono: !t.Colour}
}

// MonoAttr is attr as a display without colour should get it. There the
// bits that pick a colour mean column separators (X'10'), blink (X'08') and
// high intensity (X'02'), so a colour byte sent as is shows blue text as
// blinking with column separators. As a host does for a display without
// colour, the colour is dropped: red and yellow become high intensity,
// turquoise, pink and blue normal; reverse image and underline are kept,
// and nondisplay stays nondisplay.
func MonoAttr(attr Attr) Attr {
	if attr < 0x28 || attr > 0x3F {
		return attr
	}
	if attr&0x07 == 0x07 {
		return AttrNonDisplay
	}
	keep := attr & 0x05 // reverse image, underline
	switch {
	case attr < 0x30, // red
		attr < 0x38 && attr&0x02 != 0: // yellow
		return AttrHigh | keep
	}
	return AttrNormal | keep // turquoise, pink, blue
}

// AddText adds protected text.
func (s *Screen) AddText(row, col int, text string, attr Attr) {
	s.Text = append(s.Text, Text{Row: row, Col: col, Text: text, Attr: attr})
}

// AddTitle adds high-intensity text centred on row.
func (s *Screen) AddTitle(row int, text string) {
	n := utf8.RuneCountInString(text)
	col := (s.Cols-n)/2 + 1
	if col < 2 {
		col = 2
	}
	s.AddText(row, col, text, AttrHigh)
}

// AddField adds an input field.
func (s *Screen) AddField(f Field) { s.Fields = append(s.Fields, f) }

// MessageRow returns the row used for the message line.
func (s *Screen) MessageRow() int { return s.Rows }

func (s *Screen) check() error {
	if !(s.Rows == 24 && s.Cols == 80) && !(s.Rows == 27 && s.Cols == 132) {
		return fmt.Errorf("tn5250: screen size %dx%d", s.Rows, s.Cols)
	}
	for _, t := range s.Text {
		if t.Row < 1 || t.Row > s.Rows || t.Col < 1 || t.Col > s.Cols {
			return fmt.Errorf("tn5250: text at %d,%d outside screen", t.Row, t.Col)
		}
	}
	for i, f := range s.Fields {
		if f.Row < 1 || f.Row > s.Rows || f.Col < 2 || f.Len < 1 || f.Col+f.Len > s.Cols {
			return fmt.Errorf("tn5250: field %q at %d,%d length %d does not fit", f.Name, f.Row, f.Col, f.Len)
		}
		for _, g := range s.Fields[:i] {
			if g.Row == f.Row && f.Col-1 < g.Col+g.Len && g.Col-1 < f.Col+f.Len {
				return fmt.Errorf("tn5250: fields %q and %q overlap", g.Name, f.Name)
			}
		}
	}
	if s.CursorRow < 0 || s.CursorRow > s.Rows || s.CursorCol < 0 || s.CursorCol > s.Cols {
		return fmt.Errorf("tn5250: cursor at %d,%d outside screen", s.CursorRow, s.CursorCol)
	}
	return nil
}

// Bytes returns the 5250 data for the screen: Clear Unit (Clear Unit
// Alternate for 27x132), Write To Display with the text, fields, message
// and cursor, then Read MDT Fields. Send it with opcode OpPutGet.
func (s *Screen) Bytes() ([]byte, error) {
	if err := s.check(); err != nil {
		return nil, err
	}
	var b []byte
	if s.Rows == 27 {
		b = append(b, esc, cmdClearUnitAl, 0x00)
	} else {
		b = append(b, esc, cmdClearUnit)
	}
	b = append(b, esc, cmdWTD, wtdCC1, wtdCC2)
	// Start of header: no flags, error line on the last row, data returned
	// for every function key.
	b = append(b, orderSOH, 0x07, 0x00, 0x00, 0x00, byte(s.Rows), 0x00, 0x00, 0x00)
	for _, t := range s.Text {
		b = s.appendText(b, t.Row, t.Col, t.Text, t.Attr)
	}
	for _, f := range s.Fields {
		b = s.appendField(b, f)
	}
	if s.Message != "" {
		b = s.appendText(b, s.Rows, 2, s.Message, AttrHigh)
	}
	row, col := s.CursorRow, s.CursorCol
	if row == 0 || col == 0 {
		row, col = 1, 1
		if len(s.Fields) > 0 {
			row, col = s.Fields[0].Row, s.Fields[0].Col
		}
	}
	b = append(b, orderIC, byte(row), byte(col))
	b = append(b, ReadMDTCommand()...)
	return b, nil
}

func (s *Screen) appendText(b []byte, row, col int, text string, attr Attr) []byte {
	if attr == 0 {
		attr = AttrNormal
	}
	if s.Mono {
		attr = MonoAttr(attr)
	}
	data := EncodeString(Sanitize(text))
	if max := s.Cols - col + 1; len(data) > max {
		data = data[:max]
	}
	if col > 1 {
		b = append(b, orderSBA, byte(row), byte(col-1), byte(attr))
	} else {
		b = append(b, orderSBA, byte(row), byte(col))
	}
	b = append(b, data...)
	if col+len(data) <= s.Cols {
		b = append(b, byte(AttrNormal))
	}
	return b
}

func (s *Screen) appendField(b []byte, f Field) []byte {
	ffw := uint16(ffwID)
	if f.Monocase {
		ffw |= ffwMonocase
	}
	attr := AttrUnderline
	switch {
	case f.NonDisplay:
		attr = AttrNonDisplay
	case f.Reverse:
		attr = AttrReverse | AttrUnderline
	case f.Highlight:
		attr = AttrHighUnder
	}
	b = append(b, orderSBA, byte(f.Row), byte(f.Col-1),
		orderSF, byte(ffw>>8), byte(ffw), byte(attr), byte(f.Len>>8), byte(f.Len))
	if f.Value != "" {
		v := EncodeString(Sanitize(f.Value))
		if len(v) > f.Len {
			v = v[:f.Len]
		}
		b = append(b, v...)
	}
	return append(b, orderSBA, byte(f.Row), byte(f.Col+f.Len), byte(AttrNormal))
}

// SaveScreenCommand returns the Save Unit command (ESC X'02'). Send it with
// opcode OpSaveScreen; the client answers with an OpSaveScreen record whose
// data restores the display when sent back with OpRestoreScreen.
func SaveScreenCommand() []byte { return []byte{esc, 0x02} }

// ReadMDTCommand returns the Read MDT Fields command (ESC X'52', CC X'0000').
func ReadMDTCommand() []byte { return []byte{esc, cmdReadMDT, 0x00, 0x00} }

// ErrorCodeData returns a Write Error Code command showing msg on the error
// line. The keyboard goes into the error state until the operator presses
// Reset. cols is the screen width.
func ErrorCodeData(msg string, cols int) []byte {
	data := EncodeString(Sanitize(msg))
	if max := cols - 2; max >= 0 && len(data) > max {
		data = data[:max]
	}
	b := append([]byte{esc, cmdWriteError, byte(AttrHigh)}, data...)
	return append(b, byte(AttrNormal))
}

// Window is a bordered pop-up drawn over a screen in the OS/400 style:
// dots along the top and bottom, colons down the sides. Row and Col are the
// top-left border position; Width and Height count the border.
type Window struct {
	Row, Col      int
	Width, Height int
	Title         string // centred on the first inside row, high intensity
}

// Inside returns the first row and column inside w's border and the room
// left for text on each row.
func (w Window) Inside() (row, col, width int) {
	return w.Row + 1, w.Col + 2, w.Width - 4
}

// AddWindow draws w over the text added so far and blanks its inside. Add
// the window's own text after it. The border must fit on the screen with a
// column free on each side for the attribute bytes.
func (s *Screen) AddWindow(w Window) {
	if w.Width < 6 || w.Height < 3 {
		return
	}
	dots := strings.Repeat(".", w.Width)
	blank := ":" + strings.Repeat(" ", w.Width-2) + ":"
	s.AddText(w.Row, w.Col, dots, AttrBlue)
	for r := w.Row + 1; r < w.Row+w.Height-1; r++ {
		s.AddText(r, w.Col, blank, AttrBlue)
	}
	s.AddText(w.Row+w.Height-1, w.Col, ":"+strings.Repeat(".", w.Width-2)+":", AttrBlue)
	if w.Title != "" {
		row, col, width := w.Inside()
		n := utf8.RuneCountInString(w.Title)
		if n > width {
			n = width
		}
		s.AddText(row, col+(width-n)/2, w.Title, AttrHigh)
	}
}

// Wrap breaks text into lines of at most width characters at spaces; a
// word longer than width is split.
func Wrap(text string, width int) []string {
	if width < 1 {
		return nil
	}
	var lines []string
	line := ""
	for _, word := range strings.Fields(text) {
		for utf8.RuneCountInString(word) > width {
			if line != "" {
				lines = append(lines, line)
				line = ""
			}
			r := []rune(word)
			lines = append(lines, string(r[:width]))
			word = string(r[width:])
		}
		switch {
		case line == "":
			line = word
		case utf8.RuneCountInString(line)+1+utf8.RuneCountInString(word) <= width:
			line += " " + word
		default:
			lines = append(lines, line)
			line = word
		}
	}
	if line != "" {
		lines = append(lines, line)
	}
	return lines
}
