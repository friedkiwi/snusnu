package tn5250

import (
	"encoding/binary"
	"fmt"
)

// Record header flag bits (first flag byte, RFC 1205 section 3).
const (
	FlagERR = 0x80 // data stream output error
	FlagATN = 0x40 // Attention key
	FlagSRQ = 0x04 // System Request key
	FlagTRQ = 0x02 // Test Request key
	FlagHLP = 0x01 // Help in error state; data carries the error code
)

// Record opcodes (RFC 1205 section 3).
const (
	OpNoOp          = 0x00
	OpInvite        = 0x01
	OpOutputOnly    = 0x02
	OpPutGet        = 0x03
	OpSaveScreen    = 0x04
	OpRestoreScreen = 0x05
	OpReadImmediate = 0x06
	OpReadScreen    = 0x08
	OpCancelInvite  = 0x0A
	OpMessageOn     = 0x0B
	OpMessageOff    = 0x0C
)

const (
	recordType   = 0x12A0
	headerLen    = 10
	varHeaderLen = 4
	maxRecordLL  = 0xFFFF
)

// Record is one 5250 record without its 10-byte RFC 1205 header.
type Record struct {
	Flags1 byte // FlagERR, FlagATN, FlagSRQ, FlagTRQ, FlagHLP
	Flags2 byte // reserved
	Opcode byte
	Data   []byte
}

// ParseRecord parses a record whose IAC doubling and IAC EOR have been
// removed. The returned Data is a copy.
//
// The logical length must equal the record length and the record type must
// be X'12A0'. The reserved bytes are not checked, and a variable header
// longer than 4 bytes is accepted and its extra bytes skipped.
func ParseRecord(b []byte) (Record, error) {
	if len(b) < headerLen {
		return Record{}, fmt.Errorf("%w: %d bytes", ErrBadRecord, len(b))
	}
	if ll := int(binary.BigEndian.Uint16(b)); ll != len(b) {
		return Record{}, fmt.Errorf("%w: length %d, received %d", ErrBadRecord, ll, len(b))
	}
	if t := binary.BigEndian.Uint16(b[2:]); t != recordType {
		return Record{}, fmt.Errorf("%w: record type %04X", ErrBadRecord, t)
	}
	vl := int(b[6])
	if vl < varHeaderLen || 6+vl > len(b) {
		return Record{}, fmt.Errorf("%w: variable header length %d", ErrBadRecord, vl)
	}
	return Record{
		Flags1: b[7],
		Flags2: b[8],
		Opcode: b[9],
		Data:   append([]byte(nil), b[6+vl:]...),
	}, nil
}

// AppendRecord appends r to dst as it goes on the wire: header, data with
// IAC doubled, IAC EOR.
func AppendRecord(dst []byte, r Record) ([]byte, error) {
	ll := headerLen + len(r.Data)
	if ll > maxRecordLL {
		return dst, fmt.Errorf("%w: %d bytes", ErrRecordTooLarge, ll)
	}
	hdr := [headerLen]byte{
		byte(ll >> 8), byte(ll),
		recordType >> 8, recordType & 0xFF,
		0, 0,
		varHeaderLen, r.Flags1, r.Flags2, r.Opcode,
	}
	dst = appendEscaped(dst, hdr[:])
	dst = appendEscaped(dst, r.Data)
	return append(dst, tcIAC, tcEOR), nil
}

func appendEscaped(dst, b []byte) []byte {
	for _, c := range b {
		if c == tcIAC {
			dst = append(dst, tcIAC)
		}
		dst = append(dst, c)
	}
	return dst
}
