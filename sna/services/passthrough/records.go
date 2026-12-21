// Package passthrough is the source side of 5250 display station
// pass-through (TP X'30F0F0F5'): it starts a pass-through to an IBM i
// target over LU 6.2 sessions and converts the target's 5250 records to
// and from the TN5250 record form (RFC 1205) a 5250 client uses.
//
// The wire format follows captures of IBM i V5R4 passing through to V4R4
// (docs/test-vectors/passthrough-v5r4-v4r4.txt):
//
//   - The conversation is a basic conversation, sync level confirm, in
//     half-duplex flip-flop. Each record carries change direction; the
//     target asks for the turn with SIGNAL and gets it with LUSTAT X'0006'.
//   - Records share the TN5250 header: LL, X'12A0', a two-byte record
//     type, header length 4, two flag bytes and the opcode. Type 0000
//     carries 5250 data; 2000 is the startup request (in the Attach PIP),
//     9000 the target's startup response and 5000 the end record.
//   - When the second flag byte has bit X'80' set, a parameter block
//     follows the header; its first byte is its length. The target sends
//     a 14-byte block with Put/Get and Output records; the source sends
//     X'06' row col AID 0000 before input fields.
package passthrough

import (
	"encoding/binary"
	"errors"
	"fmt"
)

// ErrRecord reports a malformed pass-through record.
var ErrRecord = errors.New("invalid 5250 pass-through record")

// Record types (bytes 4-5 of the header).
const (
	TypeData    = 0x0000
	TypeStartup = 0x2000
	TypeEnd     = 0x5000
	TypeStartOK = 0x9000
	// TypeStartS36 is a System/36 target's startup response: a 12-byte
	// record with no code, system or device name. It means started.
	TypeStartS36 = 0x8000
)

// TN5250 flag byte 1 (RFC 1205).
const (
	FlagERR = 0x80
	FlagATN = 0x40
	FlagSRQ = 0x04
	FlagTRQ = 0x02
	FlagHLP = 0x01
)

// flagBlock (flag byte 2) marks a parameter block after the header.
const flagBlock = 0x80

// Opcodes (RFC 1205).
const (
	OpNoOp          = 0x00
	OpInvite        = 0x01
	OpOutputOnly    = 0x02
	OpPutGet        = 0x03
	OpSaveScreen    = 0x04
	OpRestoreScreen = 0x05
	OpReadImmediate = 0x06
	OpReadScreen    = 0x08
	OpCancelInvite  = 0x0a
	OpMessageOn     = 0x0b
	OpMessageOff    = 0x0c
)

// ClientRecord is a 5250 record in its TN5250 form: the header fields and
// the 5250 data that follows.
type ClientRecord struct {
	Flags  byte // flag byte 1
	Opcode byte
	Data   []byte
}

// header is one parsed pass-through record header.
type header struct {
	kind           uint16
	flags1, flags2 byte
	opcode         byte
	block, data    []byte
}

func parseRecord(r []byte) (header, error) {
	var h header
	if len(r) < 6 || int(binary.BigEndian.Uint16(r)) != len(r) || r[2] != 0x12 || r[3] != 0xa0 {
		return h, ErrRecord
	}
	h.kind = binary.BigEndian.Uint16(r[4:6])
	if h.kind != TypeData {
		h.data = r[6:]
		return h, nil
	}
	if len(r) < 10 || r[6] != 4 {
		return h, ErrRecord
	}
	h.flags1, h.flags2, h.opcode = r[7], r[8], r[9]
	rest := r[10:]
	if h.flags2&flagBlock != 0 {
		if len(rest) < 1 || int(rest[0]) < 1 || int(rest[0]) > len(rest) {
			return h, ErrRecord
		}
		h.block, rest = rest[:rest[0]], rest[rest[0]:]
	}
	h.data = rest
	return h, nil
}

// dataRecord builds a type-0000 record.
func dataRecord(flags1, flags2, opcode byte, block, data []byte) []byte {
	n := 10 + len(block) + len(data)
	r := make([]byte, 0, n)
	r = append(r, byte(n>>8), byte(n), 0x12, 0xa0, 0, 0, 4, flags1, flags2, opcode)
	r = append(r, block...)
	return append(r, data...)
}

// rfcFlags keeps the flag bits RFC 1205 defines; IBM i also sets X'10' on
// records that clear the screen, which TN5250 clients do not expect.
const rfcFlags = FlagERR | FlagATN | FlagSRQ | FlagTRQ | FlagHLP

// ToClient converts a target data record to its TN5250 form.
func ToClient(record []byte) (ClientRecord, error) {
	h, err := parseRecord(record)
	if err != nil {
		return ClientRecord{}, err
	}
	if h.kind != TypeData {
		return ClientRecord{}, fmt.Errorf("%w: record type %04x", ErrRecord, h.kind)
	}
	data := append([]byte(nil), h.data...)
	if h.opcode == OpSaveScreen && len(data) == 0 {
		// A System/38 asks for the screen with the opcode alone. A
		// TN5250 client answers only the Save command (ESC X'02'), so
		// it is supplied; the client's reply goes back as Save Screen.
		data = []byte{0x04, 0x02}
	}
	return ClientRecord{Flags: h.flags1 & rfcFlags, Opcode: h.opcode, Data: data}, nil
}

// sysreqLine is the System Request line IBM i sends with SRQ when the
// operator typed nothing on it.
const sysreqLine = 132

// FromClient converts a TN5250 client record to the pass-through form
// the target expects, and reports whether it asks for a definite response
// (System Request, which the source sends without change direction).
func FromClient(c ClientRecord) ([]byte, bool, error) {
	switch {
	case c.Flags&FlagSRQ != 0:
		data := c.Data
		if len(data) == 0 {
			data = make([]byte, sysreqLine)
			for i := range data {
				data[i] = 0x40
			}
		}
		return dataRecord(FlagSRQ, 0, OpNoOp, nil, data), true, nil
	case c.Flags&(FlagATN|FlagTRQ) != 0:
		return dataRecord(c.Flags&(FlagATN|FlagTRQ|FlagHLP), 0, OpNoOp, nil, c.Data), false, nil
	case len(c.Data) == 0:
		return dataRecord(c.Flags&rfcFlags, 0, c.Opcode, nil, nil), false, nil
	case c.Opcode == OpSaveScreen:
		return dataRecord(c.Flags&rfcFlags, flagBlock, OpSaveScreen, []byte{4, 0, 0, 0}, c.Data), false, nil
	}
	// Input: cursor row, column and AID, then field data. A query reply
	// (AID X'88') carries its row, column and AID in the block only.
	if len(c.Data) < 3 {
		return nil, false, fmt.Errorf("%w: input of %d bytes", ErrRecord, len(c.Data))
	}
	opcode := c.Opcode
	if opcode == OpNoOp {
		opcode = OpPutGet
	}
	row, col, aid := c.Data[0], c.Data[1], c.Data[2]
	if aid == 0x88 {
		block := []byte{9, row, col, aid, 0, 0, 0, 0, 0}
		return dataRecord(c.Flags&FlagHLP, flagBlock, opcode, block, c.Data[3:]), false, nil
	}
	block := []byte{6, row, col, aid, 0, 0}
	return dataRecord(c.Flags&FlagHLP, flagBlock, opcode, block, c.Data), false, nil
}

// StartupResponse is the target's first record (type 9000).
type StartupResponse struct {
	// Code is the four-character response code: I9xx means started
	// (I902/I903), others are failures (8940: no virtual device).
	Code          string
	System        string // the target's system name
	VirtualDevice string // the virtual device it assigned
}

// OK reports a started pass-through.
func (s StartupResponse) OK() bool { return len(s.Code) == 4 && s.Code[0] == 'I' }

// ParseStartupResponse decodes a type-9000 record.
func ParseStartupResponse(record []byte) (StartupResponse, error) {
	h, err := parseRecord(record)
	if err != nil || h.kind != TypeStartOK || len(record) < 38 {
		return StartupResponse{}, ErrRecord
	}
	return StartupResponse{Code: ebcdicText(record[16:20]), System: ebcdicText(record[20:28]), VirtualDevice: ebcdicText(record[28:38])}, nil
}

// EndRecord reports a type-5000 record and its code; the target sends
// X'00000000' for ENDPASTHR or SIGNOFF.
func EndRecord(record []byte) (bool, string) {
	h, err := parseRecord(record)
	if err != nil || h.kind != TypeEnd || len(record) < 14 {
		return false, ""
	}
	if record[10] == 0 && record[11] == 0 && record[12] == 0 && record[13] == 0 {
		return true, ""
	}
	return true, ebcdicText(record[10:14])
}

// codeSourceEnded is the code IBM i sends when the source ends the
// pass-through (its station went away).
const codeSourceEnded = "8907"

// sourceEndRecord builds the end record the source sends: code, source
// system, device, job name and number, user.
func sourceEndRecord(system, device string) []byte {
	r := []byte{0, 0x42, 0x12, 0xa0, 0x50, 0, 0, 0x3c, 0, 0}
	r = append(r, ebcdicField(codeSourceEnded, 4)...)
	r = append(r, ebcdicField(system, 8)...)
	r = append(r, ebcdicField(device, 10)...)
	r = append(r, ebcdicField(device, 10)...)
	r = append(r, ebcdicField("000000", 6)...)
	r = append(r, ebcdicField("", 10)...)
	return append(r, make([]byte, 8)...)
}
