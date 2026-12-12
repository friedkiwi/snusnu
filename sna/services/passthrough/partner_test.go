package passthrough

import (
	"testing"

	"github.com/friedkiwi/snusnu/sna/lu62"
)

// pump carries units between a local machine's outputs and the partner,
// turning pacing responses into the bare form a carrier delivers.
func pump(t *testing.T, s *lu62.SourceCNOS, p *Partner, first lu62.Unit) {
	t.Helper()
	partner := lu62.Session{Initiator: lu62.PartnerInitiated, Number: 1}
	toPartner := []lu62.Unit{first}
	for round := 0; len(toPartner) != 0 && round < 50; round++ {
		var toSource []lu62.Unit
		for _, u := range toPartner {
			outs, err := p.Receive(partner, u)
			if err != nil {
				t.Fatalf("partner: %v", err)
			}
			for _, o := range outs {
				toSource = append(toSource, o.Unit)
			}
		}
		toPartner = nil
		for _, u := range toSource {
			if u.IsPacingResponse() {
				u = lu62.Unit{RH: [3]byte{0x83, 1, 0}}
			}
			if err := s.Receive(u); err != nil {
				t.Fatalf("source: %v (%s)", err, s.Phase())
			}
			for _, o := range s.Take() {
				if o.IsPacingResponse() {
					o = lu62.Unit{RH: [3]byte{0x83, 1, 0}}
				}
				toPartner = append(toPartner, o)
			}
		}
	}
}

func TestPartnerAnswersCNOS(t *testing.T) {
	p := NewPartner("SNUSNU.TN5250", t.Logf)
	inst := [7]byte{1, 2, 3, 4, 5, 6, 0}
	s, bind, err := lu62.NewSourceCNOS(lu62.Session{Initiator: lu62.LocalInitiated, Number: 1}, lu62.SourceCNOSParams{
		LocalLU: "SOLNET.S1054504", PartnerLU: "SNUSNU.TN5250", PCID: [8]byte{9, 8, 7, 6, 5, 4, 3, 2}, Instance: &inst,
		Profile: lu62.ProfileAS400, MaxRU: 0x86, Window: 7, COS: "#CONNECT", TPF: 4,
		CNOS: lu62.CNOS{Service: 2, SessionLimit: 16, SourceWinners: 8, TargetWinners: 8, ModeWidth: 8}})
	if err != nil {
		t.Fatal(err)
	}
	pump(t, s, p, bind)
	if s.Phase() != lu62.SourceDone {
		t.Fatalf("phase %s err %v", s.Phase(), s.Err())
	}
	if s.Negotiated.SessionLimit != 8 || s.Negotiated.SourceWinners != 4 || s.Negotiated.TargetWinners != 4 {
		t.Fatalf("negotiated %+v", s.Negotiated)
	}
	if p.Sessions() != 0 {
		t.Fatalf("%d sessions left", p.Sessions())
	}
}

func TestPartnerHoldsBlankModeSession(t *testing.T) {
	p := NewPartner("SNUSNU.TN5250", t.Logf)
	src, err := NewSource(Config{LocalLU: "SOLNET.S1054504", PartnerLU: "SNUSNU.TN5250", Device: "DSP01", Type: "3179", Model: "2", SkipCNOS: true})
	if err != nil {
		t.Fatal(err)
	}
	outs, err := src.Start()
	if err != nil || len(outs) != 1 {
		t.Fatal(outs, err)
	}
	session := lu62.Session{Initiator: lu62.PartnerInitiated, Number: 7}
	got, err := p.Receive(session, outs[0].Unit)
	if err != nil || len(got) != 1 || !got[0].Unit.IsBindResponse() || got[0].Unit.Negative() {
		t.Fatalf("bind response %v %v", got, err)
	}
	if p.Sessions() != 1 {
		t.Fatal("session not held")
	}
	unbind := lu62.UnbindRequest(nil)
	got, err = p.Receive(session, unbind)
	if err != nil || len(got) != 1 || got[0].Unit.RU[0] != 0x32 || got[0].Unit.IsRequest() {
		t.Fatalf("unbind response %v %v", got, err)
	}
	if p.Sessions() != 0 {
		t.Fatal("session kept after UNBIND")
	}
	// A BIND for another LU is refused.
	got, _ = p.Receive(lu62.Session{Initiator: lu62.PartnerInitiated, Number: 8}, outs[0].Unit)
	if len(got) != 1 || got[0].Unit.Negative() {
		t.Fatalf("second bind %v", got)
	}
	other := NewPartner("SNUSNU.OTHER", nil)
	got, _ = other.Receive(session, outs[0].Unit)
	if len(got) != 1 || !got[0].Unit.Negative() {
		t.Fatalf("foreign bind %v", got)
	}
}
