// Package appn encodes and decodes the APPN control-point messages a
// network node server exchanges with its end nodes on CP-CP sessions: GDS
// variables and their control vectors (SNA Formats, GA27-3136-20, chapters
// 9 and 13), the CP Capabilities, Register, Locate/Find/Found and
// CD-Initiate variables, and the Route Selection (X'2B') control vector a
// BIND carries.
package appn

import (
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
)

// ErrFormat reports a malformed GDS variable or control vector.
var ErrFormat = errors.New("invalid APPN format")

// GDS variable keys (GA27-3136-20 13.3.2).
const (
	KeyCPCapabilities uint16 = 0x12C1
	KeyRegister       uint16 = 0x12C3
	KeyLocate         uint16 = 0x12C4
	KeyCDInitiate     uint16 = 0x12C5
	KeyDelete         uint16 = 0x12C9
	KeyFind           uint16 = 0x12CA
	KeyFound          uint16 = 0x12CB
)

// Service transaction programs of the CP-CP sessions, as their FMH-5
// names them.
var (
	TPCPCapabilities = []byte{0x22, 0xf0, 0xf0, 0xf1} // REQ_CP_CAP_TP / CP_CAP_SON_TP
	TPRegister       = []byte{0x22, 0xf0, 0xf0, 0xf2} // directory registration
	TPLocate         = []byte{0x22, 0xf0, 0xf0, 0xf3} // SEND_/RECEIVE_NETWORK_SEARCH
)

// Resource types of the Associated Resource Entry (X'3C'), Directory Entry
// (X'3D') and Search Argument (X'82') control vectors.
const (
	ResourceLU   uint16 = 0x00F3
	ResourceENCP uint16 = 0x00F4
	ResourceNNCP uint16 = 0x00F6
)

// GDS is one GDS variable: its key and the data after the four-byte header.
type GDS struct {
	Key  uint16
	Data []byte
}

// ParseGDS splits a sequence of GDS variables (length, key, data). Each
// length counts its own two bytes.
func ParseGDS(b []byte) ([]GDS, error) {
	var out []GDS
	for len(b) != 0 {
		if len(b) < 4 {
			return nil, fmt.Errorf("%w: short GDS header", ErrFormat)
		}
		n := int(binary.BigEndian.Uint16(b))
		if n&0x8000 != 0 || n < 4 || n > len(b) {
			return nil, fmt.Errorf("%w: GDS length %d", ErrFormat, n)
		}
		out = append(out, GDS{Key: binary.BigEndian.Uint16(b[2:]), Data: b[4:n]})
		b = b[n:]
	}
	return out, nil
}

// Encode returns the variable with its header.
func (g GDS) Encode() []byte {
	out := make([]byte, 4, 4+len(g.Data))
	binary.BigEndian.PutUint16(out, uint16(4+len(g.Data)))
	binary.BigEndian.PutUint16(out[2:], g.Key)
	return append(out, g.Data...)
}

// Vector is one control vector or subfield in the LT form: a length byte
// that counts itself, a key, then data.
type Vector struct {
	Key  byte
	Data []byte
}

// ParseVectors splits LT control vectors.
func ParseVectors(b []byte) ([]Vector, error) {
	var out []Vector
	for len(b) != 0 {
		if len(b) < 2 {
			return nil, fmt.Errorf("%w: short vector", ErrFormat)
		}
		n := int(b[0])
		if n < 2 || n > len(b) {
			return nil, fmt.Errorf("%w: vector length %d", ErrFormat, n)
		}
		out = append(out, Vector{Key: b[1], Data: b[2:n]})
		b = b[n:]
	}
	return out, nil
}

// Encode returns the vector with its header.
func (v Vector) Encode() []byte {
	return append([]byte{byte(2 + len(v.Data)), v.Key}, v.Data...)
}

// EncodeVectors joins vectors.
func EncodeVectors(vs ...Vector) []byte {
	var out []byte
	for _, v := range vs {
		out = append(out, v.Encode()...)
	}
	return out
}

func find(vs []Vector, key byte) (Vector, bool) {
	for _, v := range vs {
		if v.Key == key {
			return v, true
		}
	}
	return Vector{}, false
}

// EncodeName encodes a network name (NETID.NAME, or NAME) in EBCDIC. Names
// are type-A symbol strings: A-Z, 0-9, @, # and $, at most eight each.
func EncodeName(name string) ([]byte, error) {
	parts := strings.Split(name, ".")
	if len(parts) > 2 {
		return nil, fmt.Errorf("%w: name %q", ErrFormat, name)
	}
	for _, p := range parts {
		if len(p) == 0 || len(p) > 8 {
			return nil, fmt.Errorf("%w: name %q", ErrFormat, name)
		}
	}
	out := make([]byte, 0, len(name))
	for i := 0; i < len(name); i++ {
		c := name[i]
		switch {
		case c >= 'A' && c <= 'I':
			out = append(out, 0xc1+c-'A')
		case c >= 'J' && c <= 'R':
			out = append(out, 0xd1+c-'J')
		case c >= 'S' && c <= 'Z':
			out = append(out, 0xe2+c-'S')
		case c >= '0' && c <= '9':
			out = append(out, 0xf0+c-'0')
		case c == '.':
			out = append(out, 0x4b)
		case c == '@':
			out = append(out, 0x7c)
		case c == '#':
			out = append(out, 0x7b)
		case c == '$':
			out = append(out, 0x5b)
		default:
			return nil, fmt.Errorf("%w: name %q", ErrFormat, name)
		}
	}
	return out, nil
}

// DecodeName decodes an EBCDIC network name; trailing spaces end it.
func DecodeName(b []byte) (string, error) {
	var sb strings.Builder
	for _, c := range b {
		switch {
		case c >= 0xc1 && c <= 0xc9:
			sb.WriteByte('A' + c - 0xc1)
		case c >= 0xd1 && c <= 0xd9:
			sb.WriteByte('J' + c - 0xd1)
		case c >= 0xe2 && c <= 0xe9:
			sb.WriteByte('S' + c - 0xe2)
		case c >= 0xf0 && c <= 0xf9:
			sb.WriteByte('0' + c - 0xf0)
		case c == 0x4b:
			sb.WriteByte('.')
		case c == 0x7c:
			sb.WriteByte('@')
		case c == 0x7b:
			sb.WriteByte('#')
		case c == 0x5b:
			sb.WriteByte('$')
		case c == 0x40:
			return strings.TrimSpace(sb.String()), nil
		default:
			return "", fmt.Errorf("%w: name byte %#x", ErrFormat, c)
		}
	}
	return sb.String(), nil
}

// Resource is a typed resource name: the data of an Associated Resource
// Entry (X'3C'), Directory Entry (X'3D') or Search Argument Directory
// Entry (X'82') control vector, a two-byte type and the name.
type Resource struct {
	Type uint16
	Name string
}

func parseResource(data []byte) (Resource, error) {
	if len(data) < 3 {
		return Resource{}, fmt.Errorf("%w: resource entry", ErrFormat)
	}
	name, err := DecodeName(data[2:])
	if err != nil {
		return Resource{}, err
	}
	return Resource{Type: binary.BigEndian.Uint16(data), Name: name}, nil
}

func (r Resource) vector(key byte) (Vector, error) {
	name, err := EncodeName(r.Name)
	if err != nil {
		return Vector{}, err
	}
	return Vector{Key: key, Data: append([]byte{byte(r.Type >> 8), byte(r.Type)}, name...)}, nil
}

// Attach returns the FMH-5 an APPN control point sends to start one of its
// service transaction programs: a basic conversation without
// synchronization, security or LUW identifier, as OS/400 sends it.
// register sets the flag OS/400 sets on its Register attach.
func Attach(tp []byte, register bool) []byte {
	third := byte(0)
	if register {
		third = 0x40
	}
	fmh := []byte{0, 0x05, 0x02, 0xff, 0x00, 0x03, 0xd0, 0x00, third, byte(len(tp))}
	fmh = append(fmh, tp...)
	fmh = append(fmh, 0, 0, 0)
	fmh[0] = byte(len(fmh))
	return fmh
}

// AttachTP returns the transaction program name of an FMH-5.
func AttachTP(fmh []byte) ([]byte, error) {
	if len(fmh) < 10 || int(fmh[0]) > len(fmh) || fmh[1]&0x7f != 0x05 || fmh[2] != 0x02 || fmh[3] != 0xff {
		return nil, fmt.Errorf("%w: FMH-5", ErrFormat)
	}
	fixed := int(fmh[5])
	at := 6 + fixed
	if at >= int(fmh[0]) || at+1+int(fmh[at]) > int(fmh[0]) {
		return nil, fmt.Errorf("%w: FMH-5 TP name", ErrFormat)
	}
	return fmh[at+1 : at+1+int(fmh[at])], nil
}
