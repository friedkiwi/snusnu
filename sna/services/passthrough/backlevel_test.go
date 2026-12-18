package passthrough

import (
	"testing"

	"github.com/friedkiwi/snusnu/sna/lu62"
)

// A System/36 target gets SSP's own BIND form on both sessions.
func TestSourceBackLevelBinds(t *testing.T) {
	for _, skip := range []bool{false, true} {
		s, err := NewSource(Config{LocalLU: "SNUSNU.TN5250", PartnerLU: "QAALICE.SIM36", Device: "TN0001", Type: "3179", Model: "2", BackLevel: true, SkipCNOS: skip})
		if err != nil {
			t.Fatal(err)
		}
		outs, err := s.Start()
		if err != nil || len(outs) != 1 || outs[0].Open == nil {
			t.Fatalf("Start: %v %v", outs, err)
		}
		u := outs[0].Unit
		b, err := lu62.ParseBind(append([]byte{0x2d, 0, 1, 1, 0, 0}, append(u.RH[:], u.RU...)...))
		want := "SNASVCMG"
		if skip {
			want = ""
		}
		if err != nil || b == nil || b.PLU != "TN5250" || b.SLU != "SIM36" || b.Mode != want || u.RU[1] != 0 {
			t.Fatalf("BIND %X: %+v %v", u.RU, b, err)
		}
	}
}

// SSP answers the startup request with a bare type 8000 record.
func TestSourceS36StartupResponse(t *testing.T) {
	s, err := NewSource(Config{LocalLU: "SNUSNU.TN5250", PartnerLU: "QAALICE.SIM36", Device: "TN0001", Type: "3179", Model: "2", BackLevel: true})
	if err != nil {
		t.Fatal(err)
	}
	s.phase = PhaseStarting
	if err := s.record([]byte{0, 12, 0x12, 0xa0, 0x80, 0, 4, 0, 0, 0, 0, 0}); err != nil {
		t.Fatal(err)
	}
	if s.phase != PhaseActive || len(s.events) != 1 || s.events[0].Kind != EventStarted {
		t.Fatalf("phase %s events %+v", s.phase, s.events)
	}
	if err := s.record([]byte{0, 12, 0x12, 0xa0, 0x80, 0, 4, 0, 0, 0, 0, 0}); err == nil {
		t.Fatal("second startup response accepted")
	}
}
