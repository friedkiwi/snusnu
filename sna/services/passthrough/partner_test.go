package passthrough

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"strings"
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
	p := NewPartner("SNUSNU.TN5250", "SOLNET", t.Logf)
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
	p := NewPartner("SNUSNU.TN5250", "SOLNET", t.Logf)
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
	other := NewPartner("SNUSNU.OTHER", "SOLNET", nil)
	got, _ = other.Receive(session, outs[0].Unit)
	if len(got) != 1 || !got[0].Unit.Negative() {
		t.Fatalf("foreign bind %v", got)
	}
}

// backLevelPartnerBind is the blank-mode BIND a back-level OS/400 target
// sends the gateway LU during a pass-through: non-extended, PLU and SLU
// unqualified, user data X'04' naming the PLU unqualified, and a session
// instance identifier of format X'01'.
func backLevelPartnerBind(t *testing.T) lu62.Unit {
	t.Helper()
	ru, err := hex.DecodeString("31001307b0b051b10707858587070602000000000000001023" + "0000" +
		"03d3e4c1" + // PLU LUA
		"1a00" + "09024040404040404040" + "090301653ed59a6a6a6b" + "0404d3e4c1" +
		"00" + "06e3d5f5f2f5f0") // SLU TN5250
	if err != nil {
		t.Fatal(err)
	}
	return lu62.Unit{Expedited: true, RH: [3]byte{0x6b, 0x80, 0}, RU: ru}
}

func TestPartnerAcceptsBackLevelBind(t *testing.T) {
	var logged []string
	p := NewPartner("SNUSNU.TN5250", "NETA", func(f string, a ...any) { logged = append(logged, fmt.Sprintf(f, a...)) })
	session := lu62.Session{Initiator: lu62.PartnerInitiated, Number: 3}
	got, err := p.Receive(session, backLevelPartnerBind(t))
	if err != nil || len(got) != 1 || !got[0].Unit.IsBindResponse() || got[0].Unit.Negative() {
		t.Fatalf("bind response %v %v (log %q)", got, err, logged)
	}
	// A format X'01' identifier is answered with format X'02'
	// (GA27-3136-20 8.2.4).
	if !bytes.Contains(got[0].Unit.RU, []byte{0x02, 0x03, 0x02}) {
		t.Fatalf("RSP(BIND) % X does not answer the session instance", got[0].Unit.RU)
	}
	if p.Sessions() != 1 {
		t.Fatal("session not held")
	}
}

func TestPartnerRefusalSaysWhy(t *testing.T) {
	var logged []string
	// LUA in NETA, but the user data X'04' names LUB.
	u := backLevelPartnerBind(t)
	i := bytes.Index(u.RU, []byte{0x04, 0x04, 0xd3, 0xe4, 0xc1})
	u.RU[i+4] = 0xc2
	p := NewPartner("SNUSNU.TN5250", "NETA", func(f string, a ...any) { logged = append(logged, fmt.Sprintf(f, a...)) })
	got, _ := p.Receive(lu62.Session{Initiator: lu62.PartnerInitiated, Number: 3}, u)
	if len(got) != 1 || !got[0].Unit.Negative() {
		t.Fatalf("bind response %v", got)
	}
	if len(logged) != 1 || !strings.Contains(logged[0], "NETA.LUA") || !strings.Contains(logged[0], "X'04'") {
		t.Fatalf("log %q", logged)
	}
}

// A session instance subfield whose format is none of GA27-3136-20 8.2.4
// is refused, and the log names the format.
func TestPartnerRefusesUnknownSessionInstanceFormat(t *testing.T) {
	var logged []string
	u := backLevelPartnerBind(t)
	i := bytes.Index(u.RU, []byte{0x09, 0x03, 0x01})
	u.RU[i+2] = 0xb3
	p := NewPartner("SNUSNU.TN5250", "NETA", func(f string, a ...any) { logged = append(logged, fmt.Sprintf(f, a...)) })
	got, _ := p.Receive(lu62.Session{Initiator: lu62.PartnerInitiated, Number: 3}, u)
	if len(got) != 1 || !got[0].Unit.Negative() {
		t.Fatalf("bind response %v", got)
	}
	if len(logged) != 1 || !strings.Contains(logged[0], "format X'B3'") {
		t.Fatalf("log %q", logged)
	}
}

func TestPartnerAcceptsBackLevelCNOSBind(t *testing.T) {
	inst := [2]byte{0x12, 0x34}
	bind, err := lu62.BuildBackLevelBind(lu62.BackLevelBindParams{PLU: "LUA", SLU: "TN5250", Mode: "SNASVCMG", Instance: inst})
	if err != nil {
		t.Fatal(err)
	}
	p := NewPartner("SNUSNU.TN5250", "NETA", t.Logf)
	got, err := p.Receive(lu62.Session{Initiator: lu62.PartnerInitiated, Number: 4}, bind)
	if err != nil || len(got) != 1 || !got[0].Unit.IsBindResponse() || got[0].Unit.Negative() {
		t.Fatalf("bind response %v %v", got, err)
	}
}
