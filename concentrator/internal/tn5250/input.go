package tn5250

import (
	"fmt"
	"strings"
)

// AID is an attention identifier byte.
type AID byte

// AID values sent by the display.
const (
	AIDNone       AID = 0x00 // record without data (SRQ, ATN, ...)
	AIDEnter      AID = 0xF1
	AIDHelp       AID = 0xF3
	AIDRollDown   AID = 0xF4 // Page Up
	AIDRollUp     AID = 0xF5 // Page Down
	AIDPrint      AID = 0xF6
	AIDRecordBksp AID = 0xF8
	AIDClear      AID = 0xBD
	AIDQueryReply AID = 0x88 // inbound Write Structured Field
	AIDF1         AID = 0x31 // F1..F12 are 0x31..0x3C
	AIDF12        AID = 0x3C
	AIDF13        AID = 0xB1 // F13..F24 are 0xB1..0xBC
	AIDF24        AID = 0xBC
	AIDPageUp         = AIDRollDown
	AIDPageDown       = AIDRollUp
)

// FKey returns the function key number (1-24) for a function key AID, or 0.
func (a AID) FKey() int {
	switch {
	case a >= AIDF1 && a <= AIDF12:
		return int(a-AIDF1) + 1
	case a >= AIDF13 && a <= AIDF24:
		return int(a-AIDF13) + 13
	}
	return 0
}

func (a AID) String() string {
	if n := a.FKey(); n > 0 {
		return fmt.Sprintf("F%d", n)
	}
	switch a {
	case AIDNone:
		return "none"
	case AIDEnter:
		return "Enter"
	case AIDHelp:
		return "Help"
	case AIDRollDown:
		return "PageUp"
	case AIDRollUp:
		return "PageDown"
	case AIDPrint:
		return "Print"
	case AIDRecordBksp:
		return "RecordBackspace"
	case AIDClear:
		return "Clear"
	case AIDQueryReply:
		return "QueryReply"
	}
	return fmt.Sprintf("AID(%02X)", byte(a))
}

// FieldData is the contents of one modified field as the display sent it:
// Row, Col is the first position of the field, Data is EBCDIC.
type FieldData struct {
	Row, Col int
	Data     []byte
}

// Input is a parsed inbound record.
type Input struct {
	Flags1   byte // record header flags (FlagSRQ, FlagATN, ...)
	Opcode   byte
	Row, Col int // cursor position
	AID      AID
	Fields   []FieldData
	Raw      []byte // data after the AID when AID is not a field reply
}

// SysReq reports whether the record is a System Request.
func (in Input) SysReq() bool { return in.Flags1&FlagSRQ != 0 }

// Attn reports whether the record is an Attention.
func (in Input) Attn() bool { return in.Flags1&FlagATN != 0 }

// ParseInput parses the reply to a read command: cursor row and column, the
// AID, then for each modified field SBA row col and its data. A record
// without data (for example System Request or Attention) gives AIDNone.
func ParseInput(r Record) (Input, error) {
	in := Input{Flags1: r.Flags1, Opcode: r.Opcode}
	d := r.Data
	if len(d) == 0 {
		return in, nil
	}
	if len(d) < 3 {
		return in, fmt.Errorf("%w: input of %d bytes", ErrBadRecord, len(d))
	}
	in.Row, in.Col, in.AID = int(d[0]), int(d[1]), AID(d[2])
	d = d[3:]
	if in.AID == AIDQueryReply || in.Flags1&FlagHLP != 0 {
		in.Raw = append([]byte(nil), d...)
		return in, nil
	}
	for len(d) > 0 {
		if d[0] != orderSBA || len(d) < 3 {
			return in, fmt.Errorf("%w: field data without SBA", ErrBadRecord)
		}
		f := FieldData{Row: int(d[1]), Col: int(d[2])}
		d = d[3:]
		n := 0
		for n < len(d) && d[n] != orderSBA {
			n++
		}
		f.Data = append([]byte(nil), d[:n]...)
		d = d[n:]
		in.Fields = append(in.Fields, f)
	}
	return in, nil
}

// Values returns the contents of every input field of s by name. Fields the
// display returned are decoded, with trailing blanks and nulls removed and
// monocase fields in upper case; the others keep their initial Value.
func (s *Screen) Values(in Input) map[string]string {
	m := make(map[string]string, len(s.Fields))
	for _, f := range s.Fields {
		v := f.Value
		for _, fd := range in.Fields {
			if fd.Row == f.Row && fd.Col == f.Col {
				data := fd.Data
				if len(data) > f.Len {
					data = data[:f.Len]
				}
				v = DecodeString(data)
			}
		}
		v = strings.TrimRight(v, " ")
		if f.Monocase {
			v = strings.ToUpper(v)
		}
		m[f.Name] = v
	}
	return m
}
