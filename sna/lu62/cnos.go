package lu62

import (
	"encoding/binary"
	"errors"
)

var ErrCNOS = errors.New("invalid CNOS set-limits exchange")

type CNOS struct {
	Service, Modifier                          byte
	SessionLimit, SourceWinners, TargetWinners uint16
	Mode                                       string
	ModeWidth                                  byte
	// Control holds GDS bytes 6 and 7, the drain and responsibility
	// indicators of a reset (all limits zero). A reply echoes them.
	Control [2]byte
	// AllModes: a close for every mode name (byte 15 bit 7, valid only
	// with action X'02'); Mode is then empty. System/36 SSP's STOPGRP
	// sends one.
	AllModes bool
}

// IsReset reports a CNOS that sets every session limit to zero, as IBM i
// sends for ENDMOD. The sessions of the mode are then drained and ended.
func (c CNOS) IsReset() bool {
	return c.SessionLimit == 0 && c.SourceWinners == 0 && c.TargetWinners == 0
}

// New5494ControllerCNOS requests one 5494-controlled controller session and
// host-controlled device sessions. VG10's source-CNOS builder uses this
// contention-winner direction for QRMTWSC; the eight-byte mode field includes
// the EBCDIC space following its seven letters.
func New5494ControllerCNOS(deviceSessions uint16) (CNOS, error) {
	if deviceSessions == 0 || deviceSessions > 56 {
		return CNOS{}, ErrCNOS
	}
	return CNOS{Service: 2, SessionLimit: deviceSessions + 1,
		SourceWinners: 1, TargetWinners: deviceSessions,
		Mode: "QRMTWSC", ModeWidth: 8}, nil
}

// ParseCNOS reads a CNOS GDS variable (GA27-3136-20 13.3.2.1). Reserved
// fields are ignored, not refused: byte 4 bits 0-3, byte 7 bits 0-2 and
// 4-6 (and its drain bits unless the action is close), byte 8 bits 0-6,
// the high-order bit of each limit, byte 15 bits 0-6, and bytes 9-14 when
// the action is close, which are then taken as zero.
func ParseCNOS(data []byte) (CNOS, error) {
	var c CNOS
	if len(data) < 17 || len(data) > 25 || int(binary.BigEndian.Uint16(data[:2])) != len(data) ||
		data[2] != 0x12 || data[3] != 0x10 {
		return c, ErrCNOS
	}
	// Byte 15 bit 7: all mode names, valid only for a close (byte 6 =
	// X'02'); byte 16 is then reserved and no mode name follows.
	c.AllModes = data[15]&1 != 0
	switch {
	case c.AllModes && (data[6] != 2 || len(data) != 17):
		return c, ErrCNOS
	case !c.AllModes && (data[16] > 8 || len(data) != 17+int(data[16])):
		return c, ErrCNOS
	}
	c.Service, c.Modifier = data[4]&0x0f, data[5]
	if (c.Service != 2 && c.Service != 0x0a && c.Service != 8) ||
		(c.Service != 2 && c.Modifier != 0 && c.Modifier != 1 && c.Modifier != 2 && c.Modifier != 4 && c.Modifier != 5) {
		return c, ErrCNOS
	}
	if c.Service == 2 {
		c.Modifier = 0 // reserved in a request
	}
	// Byte 6 is the action, X'00' set limits or X'02' close; byte 7 the
	// drain flags. System/36 SSP sets the target-drain bit in a
	// set-limits request; a reply echoes the bytes as received.
	c.Control = [2]byte{data[6], data[7]}
	switch data[6] {
	case 0:
		c.SessionLimit = binary.BigEndian.Uint16(data[9:11]) & 0x7fff
		c.SourceWinners = binary.BigEndian.Uint16(data[11:13]) & 0x7fff
		c.TargetWinners = binary.BigEndian.Uint16(data[13:15]) & 0x7fff
		if uint32(c.SourceWinners)+uint32(c.TargetWinners) > uint32(c.SessionLimit) {
			return CNOS{}, ErrCNOS
		}
	case 2:
		// A close: bytes 9-14 are reserved; the limits become zero.
	default:
		return CNOS{}, ErrCNOS
	}
	if c.AllModes {
		return c, nil
	}
	c.ModeWidth = data[16]
	mode, err := decodeName(data[17:], false)
	if err != nil {
		return CNOS{}, ErrCNOS
	}
	c.Mode = mode
	return c, nil
}

// EncodeCNOS encodes an IBM LU 6.2 CNOS GDS. For a 5494 controller the
// caller supplies QRMTWSC and the configured local/remote winner limits;
// session negotiation still requires an active SNASVCMG conversation.
func EncodeCNOS(c CNOS) ([]byte, error) {
	if c.Service != 2 || c.Modifier != 0 || c.SessionLimit == 0 || c.SessionLimit > 0x7fff ||
		c.SourceWinners > c.SessionLimit || c.TargetWinners > c.SessionLimit ||
		uint32(c.SourceWinners)+uint32(c.TargetWinners) > uint32(c.SessionLimit) ||
		c.ModeWidth > 8 || len(c.Mode) > int(c.ModeWidth) {
		return nil, ErrCNOS
	}
	data := make([]byte, 17+int(c.ModeWidth))
	binary.BigEndian.PutUint16(data[:2], uint16(len(data)))
	data[2], data[3], data[4] = 0x12, 0x10, c.Service
	binary.BigEndian.PutUint16(data[9:11], c.SessionLimit)
	binary.BigEndian.PutUint16(data[11:13], c.SourceWinners)
	binary.BigEndian.PutUint16(data[13:15], c.TargetWinners)
	data[16] = c.ModeWidth
	for i := 17; i < len(data); i++ {
		data[i] = 0x40
	}
	for i := range c.Mode {
		value := c.Mode[i]
		switch {
		case value >= 'A' && value <= 'I':
			data[17+i] = 0xc1 + value - 'A'
		case value >= 'J' && value <= 'R':
			data[17+i] = 0xd1 + value - 'J'
		case value >= 'S' && value <= 'Z':
			data[17+i] = 0xe2 + value - 'S'
		case value >= '0' && value <= '9':
			data[17+i] = 0xf0 + value - '0'
		case value == '@':
			data[17+i] = 0x7c
		case value == '#':
			data[17+i] = 0x7b
		case value == '$':
			data[17+i] = 0x5b
		default:
			return nil, ErrCNOS
		}
	}
	if _, err := ParseCNOS(data); err != nil {
		return nil, err
	}
	return data, nil
}
