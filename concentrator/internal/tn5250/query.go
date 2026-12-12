package tn5250

import (
	"encoding/binary"
	"fmt"
	"strings"
)

// QueryCommand returns the 5250 Query (Write Structured Field, class X'D9',
// type X'70'). Send it with opcode OpPutGet.
func QueryCommand() []byte {
	return []byte{esc, cmdWSF, 0x00, 0x05, 0xD9, 0x70, 0x00}
}

// QueryReply holds the fields of a 5250 Query reply that were present.
type QueryReply struct {
	ControllerClass uint16 // workstation controller code, e.g. X'0600'
	CodeLevel       [3]byte
	StationType     byte   // 1 display, 2 printer
	DeviceType      string // e.g. "3179"
	DeviceModel     string // e.g. "2" (trailing blanks removed)
	KeyboardID      byte
	MaxInputFields  int
	Capabilities    []byte // device capability bytes as received

	Has24x80  bool
	Has27x132 bool
	Colour    bool
}

// ParseQueryReply parses the data of a record answering QueryCommand:
// cursor row and column, AID X'88', then the structured field LL X'D9' X'70'
// X'80' and its data. Fields missing from a short reply stay zero.
func ParseQueryReply(data []byte) (QueryReply, error) {
	var q QueryReply
	if len(data) < 8 || AID(data[2]) != AIDQueryReply {
		return q, fmt.Errorf("%w: not a query reply", ErrBadRecord)
	}
	sf := data[3:]
	ll := int(binary.BigEndian.Uint16(sf))
	if ll < 5 || sf[2] != 0xD9 || sf[3] != 0x70 || sf[4] != 0x80 {
		return q, fmt.Errorf("%w: not a query reply structured field", ErrBadRecord)
	}
	if ll < len(sf) {
		sf = sf[:ll]
	}
	b := sf[5:]
	get := func(off, n int) []byte {
		if off+n > len(b) {
			return nil
		}
		return b[off : off+n]
	}
	if v := get(0, 2); v != nil {
		q.ControllerClass = binary.BigEndian.Uint16(v)
	}
	if v := get(2, 3); v != nil {
		copy(q.CodeLevel[:], v)
	}
	// 16 reserved bytes at 5.
	if v := get(21, 1); v != nil {
		q.StationType = v[0]
	}
	if v := get(22, 4); v != nil {
		q.DeviceType = strings.TrimRight(DecodeString(v), " ")
	}
	if v := get(26, 3); v != nil {
		q.DeviceModel = strings.TrimRight(DecodeString(v), " ")
	}
	if v := get(29, 1); v != nil {
		q.KeyboardID = v[0]
	}
	// Extended keyboard ID, reserved, serial number (4) at 30..35.
	if v := get(36, 2); v != nil {
		q.MaxInputFields = int(binary.BigEndian.Uint16(v))
	}
	// Control unit customization at 38, 2 reserved bytes, capabilities at 41.
	if len(b) > 41 {
		q.Capabilities = append([]byte(nil), b[41:]...)
	}
	if len(q.Capabilities) > 1 {
		c := q.Capabilities[1]
		q.Has27x132 = c&0x20 != 0
		q.Has24x80 = c&0x10 != 0
		q.Colour = c&0x03 == 0x01
	}
	return q, nil
}
