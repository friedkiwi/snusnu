package piu

import (
	"bytes"
	"testing"
)

func TestSegmentAndReassembleAcrossInterleavedSessions(t *testing.T) {
	// A device-session PIU carrying a 1545-byte RU (a D824 around a
	// 1536-byte inner RU) exceeds a 1496-byte BTU.
	whole := append([]byte{0x2c, 0, 1, 2, 0, 0x14, 0x03, 0x91, 0x20}, make([]byte, 1545)...)
	for i := 9; i < len(whole); i++ {
		whole[i] = byte(i)
	}
	segments, err := Segment(whole, 1496)
	if err != nil || len(segments) != 2 || len(segments[0]) != 1496 || segments[0][0] != 0x28 ||
		segments[1][0] != 0x24 || len(segments[1]) != 6+len(whole)-1496 {
		t.Fatalf("segments: %d %v", len(segments), err)
	}
	if small, err := Segment(whole[:20], 1496); err != nil || len(small) != 1 || !bytes.Equal(small[0], whole[:20]) {
		t.Fatalf("unsegmented PIU: %x %v", small, err)
	}
	r := NewReassembler(1545 + 9)
	if out, err := r.Feed(segments[0]); out != nil || err != nil {
		t.Fatalf("first segment: %x %v", out, err)
	}
	// Another session's whole PIU passes through between the segments.
	other := []byte{0x2e, 0, 2, 1, 0, 0, 0x83, 1, 0}
	if out, err := r.Feed(other); err != nil || !bytes.Equal(out, other) {
		t.Fatalf("interleaved PIU: %x %v", out, err)
	}
	out, err := r.Feed(segments[1])
	if err != nil || !bytes.Equal(out, whole) {
		t.Fatalf("reassembled: %d bytes %v", len(out), err)
	}
	if _, err := ParseFID2(out); err != nil {
		t.Fatal(err)
	}

	three, err := Segment(whole, 600)
	if err != nil || len(three) != 3 || three[1][0] != 0x20 {
		t.Fatalf("three segments: %d %v", len(three), err)
	}
	for i, segment := range three {
		out, err = r.Feed(segment)
		if err != nil || (i < 2) != (out == nil) {
			t.Fatalf("segment %d: %v", i, err)
		}
	}
	if !bytes.Equal(out, whole) {
		t.Fatal("three-segment reassembly differs")
	}

	// Order and size violations.
	if _, err := r.Feed(three[1]); err != ErrSegment {
		t.Fatalf("middle without first: %v", err)
	}
	r.Feed(three[0])
	if _, err := r.Feed(three[0]); err != ErrSegment {
		t.Fatalf("repeated first: %v", err)
	}
	r.Feed(three[0])
	wrong := append([]byte(nil), three[2]...)
	wrong[5]++
	if _, err := r.Feed(wrong); err != ErrSegment {
		t.Fatalf("sequence mismatch: %v", err)
	}
	small := NewReassembler(1000)
	small.Feed(three[0])
	small.Feed(three[1])
	if _, err := small.Feed(three[2]); err != ErrSegment {
		t.Fatalf("oversized BIU: %v", err)
	}
}
