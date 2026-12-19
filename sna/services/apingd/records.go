// Package apingd implements the application records used by IBM APINGD.
// A caller supplies the LU 6.2 conversation and its authenticated peer.
// The package never opens a socket or starts a daemon.
package apingd

import (
	"bytes"
	"encoding/binary"
	"errors"
)

var ErrRecord = errors.New("invalid APING record")

// MaxRecord is the largest APING record: a logical record's length field
// (its high-order bit reserved) can say at most 32767, which a packet of
// 32763 bytes, VTAM's largest (SC31-8779 DISPLAY APING, SIZE 1-32763),
// fills with its length and X'12FF'.
const MaxRecord = 32767

var versionRequestPrefix = []byte{0x12, 0xff, 0x01, 0x02, 0x2b, 0x02}

// VersionResponse answers an APING version record (GDS X'12FF') with this
// APINGD's version and the local six-byte system type. The partner's
// version numbers and system type differ between APING releases and are
// opaque; accepting them does not authenticate the source LU.
func VersionResponse(request []byte, systemType string) ([]byte, error) {
	if err := validateRecord(request); err != nil || len(request) < 4 || !bytes.Equal(request[2:4], versionRequestPrefix[:2]) {
		return nil, ErrRecord
	}
	if len(systemType) != 6 {
		return nil, ErrRecord
	}
	for i := 0; i < 6; i++ {
		if systemType[i] < 0x20 || systemType[i] > 0x7e {
			return nil, ErrRecord
		}
	}
	response := make([]byte, 14)
	binary.BigEndian.PutUint16(response[:2], uint16(len(response)))
	copy(response[2:8], versionRequestPrefix)
	copy(response[8:], systemType)
	return response, nil
}

// Echo copies complete mapped records for an echo turn. The LU 6.2 layer owns
// Prepare-to-Receive, CONFIRM, pacing, and orderly deallocation.
func Echo(records [][]byte) ([][]byte, error) {
	if len(records) == 0 {
		return nil, ErrRecord
	}
	out := make([][]byte, len(records))
	for i, record := range records {
		if err := validateRecord(record); err != nil {
			return nil, err
		}
		out[i] = append([]byte(nil), record...)
	}
	return out, nil
}

// ParseMappedRecords splits complete APING records joined together. A
// single request can carry several records, including APING's ECHO(*NO)
// turn. A receiver should take records one at a time (ValidRecord) rather
// than join a turn: VTAM sends up to 32763 records of up to 32767 bytes.
func ParseMappedRecords(data []byte) ([][]byte, error) {
	if len(data) == 0 {
		return nil, ErrRecord
	}
	var records [][]byte
	for len(data) != 0 {
		if len(data) < 2 {
			return nil, ErrRecord
		}
		n := int(binary.BigEndian.Uint16(data[:2]))
		if n < 2 || n > MaxRecord || n > len(data) {
			return nil, ErrRecord
		}
		records = append(records, append([]byte(nil), data[:n]...))
		data = data[n:]
	}
	return records, nil
}

// ValidRecord checks one complete APING record: its length field, which
// counts itself, matches its length, at most MaxRecord.
func ValidRecord(record []byte) error { return validateRecord(record) }

func validateRecord(record []byte) error {
	if len(record) < 2 || len(record) > MaxRecord || int(binary.BigEndian.Uint16(record[:2])) != len(record) {
		return ErrRecord
	}
	return nil
}
