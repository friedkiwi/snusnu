package lu62

import (
	"bytes"
	"errors"
	"testing"
)

func TestParseAttachSelectsAPINGD(t *testing.T) {
	fmh := []byte{0x2f, 5, 2, 0xff, 0, 3, 0xd1, 0, 0x40, 6, 0xc1, 0xd7, 0xc9, 0xd5, 0xc7, 0xc4}
	for len(fmh) < 47 {
		fmh = append(fmh, 0)
	}
	attach, err := ParseAttach(fmh)
	if err != nil || attach.TPName != "APINGD" || attach.PIP {
		t.Fatalf("attach: %+v, %v", attach, err)
	}
	fmh[9] = 65
	if _, err := ParseAttach(fmh); !errors.Is(err, ErrAttach) {
		t.Fatalf("bad name length: %v", err)
	}
}

func TestParseAttachKeepsBinaryTPN(t *testing.T) {
	fmh := []byte{14, 5, 2, 0xff, 0, 3, 0xd1, 0, 0x40, 4, 0x30, 0xf0, 0xf6, 0xf6}
	got, err := ParseAttach(fmh)
	if err != nil || !bytes.Equal(got.TPN, []byte{0x30, 0xf0, 0xf6, 0xf6}) || got.TPName != "" || !bytes.Equal(got.Raw, fmh) {
		t.Fatalf("architecture Attach: %+v %v", got, err)
	}
	// This FMH-5 body occurs in the 5494 R3.2 VG10 firmware. It is an
	// architecture TP template with PIP indicated, not the QND5MAIN TPN.
	firmware := []byte{0x11, 5, 2, 0xff, 8, 3, 0xd0, 0, 0, 4, 0x30, 0xf0, 0xf5, 0xf1, 0, 0, 0}
	if parsed, err := ParseAttach(firmware); err != nil || !parsed.PIP || !bytes.Equal(parsed.TPN, []byte{0x30, 0xf0, 0xf5, 0xf1}) {
		t.Fatalf("firmware architecture Attach: %+v %v", parsed, err)
	}
	bad := append([]byte(nil), fmh...)
	bad[9] = 5
	if _, err := ParseAttach(bad); !errors.Is(err, ErrAttach) {
		t.Fatalf("invalid TPN length accepted: %v", err)
	}
	// The CNOS control-operator Attach in IBM i's and the 5494's forms.
	for _, cnos := range [][]byte{
		{12, 5, 2, 0xff, 0, 3, 0xd0, 0, 0, 2, 6, 0xf1},
		{15, 5, 2, 0xff, 0, 3, 0xd0, 0, 0, 2, 6, 0xf1, 0, 0, 0},
	} {
		if !isCNOSAttach(cnos) {
			t.Fatalf("CNOS Attach %x", cnos)
		}
	}
}

// The fixed fields are skipped by their length byte, not assumed to be
// three bytes long.
func TestParseAttachReadsFixedFieldLength(t *testing.T) {
	fmh := []byte{15, 5, 2, 0xff, 8, 4, 0xd0, 0, 0x40, 0, 4, 0x30, 0xf0, 0xf6, 0xf3}
	got, err := ParseAttach(fmh)
	if err != nil || !got.PIP || !bytes.Equal(got.TPN, []byte{0x30, 0xf0, 0xf6, 0xf3}) {
		t.Fatalf("four fixed bytes: %+v %v", got, err)
	}
	fmh[5] = 9 // the TP name length would lie past the FMH
	if _, err := ParseAttach(fmh); !errors.Is(err, ErrAttach) {
		t.Fatalf("overrunning fixed fields accepted: %v", err)
	}
}
