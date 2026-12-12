package passthrough

import (
	"errors"
	"strings"

	"golang.org/x/text/encoding/charmap"
)

// TPName is the pass-through transaction program, X'30F0F0F5'.
var TPName = []byte{0x30, 0xf0, 0xf0, 0xf5}

// ErrParams reports pass-through parameters that cannot be encoded.
var ErrParams = errors.New("invalid pass-through parameters")

// startupTemplate is the startup request (record type 2000) IBM i V5R4
// sent in its Attach PIP for STRPASTHR RMTLOCNAME(...) with every other
// parameter defaulted. Fields this package sets are patched in at the
// offsets below; the rest is sent as captured.
var startupTemplate = []byte{
	0x00, 0xbd, 0x12, 0xa0, 0x20, 0x00, 0x05, 0x60, 0x06, 0x00, 0x40, 0x02, 0x23,
	// 13: source device, CHAR(10)
	0xc4, 0xe2, 0xd7, 0xf0, 0xf4, 0x40, 0x40, 0x40, 0x40, 0x40,
	// 23: display type and model, CHAR(8)
	0xf3, 0xf1, 0xf7, 0xf9, 0xf0, 0xf0, 0xf0, 0xf2,
	// 31: character set 697, code page 37
	0x02, 0xb9, 0x00, 0x25,
	0x00, 0xf3, 0x08, 0xc0, 0x00, 0x40, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	0x0d, 0xc3, 0xd8, 0xd7, 0xc1, 0xc3, 0xe3, 0xd3, 0xf0, 0xf0, 0x40, 0x40, 0x00,
	// 61: keyboard: USB (US basic)
	0x2f, 0xc4, 0xf6, 0x80, 0x00, 0x01, 0xe4, 0xe2, 0xc2,
	0x02, 0x02, 0xb9, 0x00, 0x25, 0x02, 0xb9, 0x00, 0x25,
	// 79: CHAR(8) controller, then 87: type and model again
	0xf2, 0xf6, 0xf6, 0xc3, 0xf0, 0xf0, 0xf0, 0xf1,
	0xf3, 0xf1, 0xf7, 0xf9, 0xf0, 0xf0, 0xf0, 0xf2,
	0x40, 0x40, 0x40, 0x40, 0x40, 0x40, 0x40, 0x40,
	0x05, 0x60, 0x06, 0x00, 0x00, 0x07, 0xe3, 0x00, 0x00, 0x00, 0x00, 0x00, 0x4b, 0xc1, 0x08, 0x00, 0x00, 0x00,
	// 121: source location, CHAR(8); 129: source user, CHAR(10), then
	// blanks to 179: source location again.
}

const (
	offDevice    = 13
	offType      = 23
	offType2     = 87
	offLocation  = 121
	offUser      = 129
	offLocation2 = 179
	startupLen   = 189
)

// Startup describes the source display for the startup request.
type Startup struct {
	// Device is the source display's name, CHAR(10); IBM i reports it to
	// the target's QRMTSIGN exit and in its messages. The target still
	// picks its own virtual device.
	Device string
	// Type and Model are the display type and model the target creates
	// its virtual device as, for example 3179 and 2 (24x80) or 3477 and
	// FC (27x132).
	Type, Model string
	// Location is the source location name (the LU name without its
	// network ID).
	Location string
}

// TypeModel maps a TN5250 terminal type (IBM-3179-2, IBM-3477-FC) to its
// display type and model; ok is false for one the target cannot create.
func TypeModel(ttype string) (string, string, bool) {
	switch strings.ToUpper(ttype) {
	case "IBM-3179-2":
		return "3179", "2", true
	case "IBM-3180-2":
		return "3180", "2", true
	case "IBM-3196-A1":
		return "3196", "A1", true
	case "IBM-3477-FC":
		return "3477", "FC", true
	case "IBM-3477-FG":
		return "3477", "FG", true
	case "IBM-5251-11":
		return "5251", "11", true
	case "IBM-5291-1":
		return "5291", "1", true
	case "IBM-5292-2":
		return "5292", "2", true
	case "IBM-5555-B01":
		return "5555", "B01", true
	case "IBM-5555-C01":
		return "5555", "C01", true
	}
	return "", "", false
}

// StartupRecord builds the startup request record.
func StartupRecord(s Startup) ([]byte, error) {
	if !isName(s.Device, 10) || !isName(s.Location, 8) || len(s.Type) != 4 || len(s.Model) == 0 || len(s.Model) > 4 {
		return nil, ErrParams
	}
	r := make([]byte, startupLen)
	copy(r, startupTemplate)
	for i := len(startupTemplate); i < startupLen; i++ {
		r[i] = 0x40
	}
	typeModel := s.Type + strings.Repeat("0", 4-len(s.Model)) + s.Model
	copy(r[offDevice:], ebcdicField(s.Device, 10))
	copy(r[offType:], ebcdicField(typeModel, 8))
	copy(r[offType2:], ebcdicField(typeModel, 8))
	copy(r[offLocation:], ebcdicField(s.Location, 8))
	// The source user is left blank: the gateway never signs on for the
	// user, so the target shows its sign-on display.
	copy(r[offUser:], ebcdicField("", 10))
	copy(r[offLocation2:], ebcdicField(s.Location, 8))
	return r, nil
}

// PIP wraps the startup record as the Attach's program initialization
// parameters: a PIP variable (X'12F5') holding one subfield (X'12E2').
func PIP(startup []byte) []byte {
	n := len(startup)
	out := []byte{byte((n + 8) >> 8), byte(n + 8), 0x12, 0xf5, byte((n + 4) >> 8), byte(n + 4), 0x12, 0xe2}
	return append(out, startup...)
}

// FMH5 builds the pass-through Attach: basic conversation, sync level
// confirm, TP X'30F0F0F5', with the LUW identifier of the source LU (fully
// qualified) and instance (six bytes) and sequence number.
func FMH5(sourceLU string, luw [8]byte) ([]byte, error) {
	if len(sourceLU) == 0 || len(sourceLU) > 17 || !strings.Contains(sourceLU, ".") {
		return nil, ErrParams
	}
	lu := ebcdicName(sourceLU)
	f := []byte{0, 5, 0x02, 0xff, 0x08, 3, 0xd0, 0x00, 0x40, byte(len(TPName))}
	f = append(f, TPName...)
	f = append(f, 0) // no access security
	f = append(f, byte(1+len(lu)+8), byte(len(lu)))
	f = append(f, lu...)
	f = append(f, luw[:]...)
	f[0] = byte(len(f))
	return f, nil
}

func isName(s string, max int) bool {
	if len(s) == 0 || len(s) > max {
		return false
	}
	for i, c := range []byte(s) {
		switch {
		case c >= 'A' && c <= 'Z', c == '@', c == '#', c == '$':
		case c >= '0' && c <= '9' && i > 0:
		default:
			return false
		}
	}
	return true
}

func ebcdicName(s string) []byte {
	out := make([]byte, len(s))
	for i := range len(s) {
		b, _ := charmap.CodePage037.EncodeRune(rune(s[i]))
		out[i] = b
	}
	return out
}

// ebcdicField encodes s blank-padded to n bytes.
func ebcdicField(s string, n int) []byte {
	out := make([]byte, n)
	for i := range out {
		out[i] = 0x40
		if i < len(s) {
			if b, ok := charmap.CodePage037.EncodeRune(rune(s[i])); ok {
				out[i] = b
			}
		}
	}
	return out
}

// ebcdicText decodes printable EBCDIC, trimming blanks and dropping
// controls.
func ebcdicText(b []byte) string {
	var sb strings.Builder
	for _, x := range b {
		r := charmap.CodePage037.DecodeByte(x)
		if r < ' ' || r > '~' {
			r = ' '
		}
		sb.WriteRune(r)
	}
	return strings.TrimSpace(sb.String())
}
