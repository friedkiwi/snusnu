package piu

import (
	"bytes"
	"errors"
)

// ErrSegment means FID2 segments arrived out of order or exceed the limit.
var ErrSegment = errors.New("invalid FID2 segment sequence")

// Mapping field (MPF) values in TH byte 0, bits 4-5.
const (
	mpfMask   = 0x0c
	mpfMiddle = 0x00
	mpfLast   = 0x04
	mpfFirst  = 0x08
	mpfWhole  = 0x0c
)

// maxSegmentedSessions bounds concurrently segmented BIUs per link.
const maxSegmentedSessions = 16

// Reassembler joins FID2 segments into whole PIUs. A link station with a
// small maximum BTU segments a BIU: the first segment carries the TH and RH,
// middle and last segments repeat only the TH. All segments of one BIU share
// the session addresses (ODAI, DAF, OAF), flow (EFI) and sequence number;
// segments of different sessions may interleave.
type Reassembler struct {
	limit   int
	pending map[[3]byte][]byte
}

// NewReassembler accepts reassembled PIUs of at most maxPIU bytes.
func NewReassembler(maxPIU int) *Reassembler {
	return &Reassembler{limit: maxPIU, pending: make(map[[3]byte][]byte)}
}

// Feed returns a whole PIU (MPF 11) once one is complete, or nil while a
// segmented BIU is still incomplete. Whole PIUs pass through unchanged.
func (r *Reassembler) Feed(data []byte) ([]byte, error) {
	if len(data) < 6 || data[0]>>4 != 2 {
		return nil, ErrUnsupported
	}
	key := [3]byte{data[0] & 0x03, data[2], data[3]}
	mpf := data[0] & mpfMask
	partial, active := r.pending[key]
	switch mpf {
	case mpfWhole:
		if active {
			delete(r.pending, key)
			return nil, ErrSegment
		}
		return data, nil
	case mpfFirst:
		if active || len(data) < 9 || len(data) > r.limit || len(r.pending) >= maxSegmentedSessions {
			delete(r.pending, key)
			return nil, ErrSegment
		}
		r.pending[key] = append([]byte(nil), data...)
		return nil, nil
	}
	if !active || !bytes.Equal(data[4:6], partial[4:6]) || len(data)-6 > r.limit-len(partial) {
		delete(r.pending, key)
		return nil, ErrSegment
	}
	partial = append(partial, data[6:]...)
	if mpf == mpfMiddle {
		r.pending[key] = partial
		return nil, nil
	}
	delete(r.pending, key)
	partial[0] |= mpfWhole
	return partial, nil
}

// Segment splits a whole PIU into FID2 segments of at most maxBTU bytes.
// A PIU that fits is returned unchanged as the only element.
func Segment(data []byte, maxBTU int) ([][]byte, error) {
	if len(data) < 9 || data[0]>>4 != 2 || data[0]&mpfMask != mpfWhole || maxBTU < 16 {
		return nil, ErrUnsupported
	}
	if len(data) <= maxBTU {
		return [][]byte{data}, nil
	}
	th := data[:6]
	first := append([]byte(nil), data[:maxBTU]...)
	first[0] = first[0]&^mpfMask | mpfFirst
	segments := [][]byte{first}
	rest := data[maxBTU:]
	for len(rest) != 0 {
		n := min(len(rest), maxBTU-6)
		segment := append(append([]byte(nil), th...), rest[:n]...)
		rest = rest[n:]
		segment[0] = segment[0]&^mpfMask | mpfMiddle
		if len(rest) == 0 {
			segment[0] |= mpfLast
		}
		segments = append(segments, segment)
	}
	return segments, nil
}
