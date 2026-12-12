package lu62

import (
	"bufio"
	"encoding/hex"
	"os"
	"strings"
	"testing"
)

// vectorPIU is one line of docs/test-vectors/passthrough-v5r4-v4r4.txt.
type vectorPIU struct {
	fromSource bool
	key        [2]byte // the session's address pair, as the source sends it
	unit       Unit
}

func loadPassThroughVector(t *testing.T) []vectorPIU {
	t.Helper()
	f, err := os.Open("../../docs/test-vectors/passthrough-v5r4-v4r4.txt")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var out []vectorPIU
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	for sc.Scan() {
		line := sc.Text()
		if line == "" || line[0] == '#' {
			continue
		}
		parts := strings.Fields(line)
		if len(parts) < 3 {
			t.Fatalf("line %q", line)
		}
		th, _ := hex.DecodeString(parts[1])
		rh, _ := hex.DecodeString(parts[2])
		var ru []byte
		if len(parts) > 3 {
			ru, _ = hex.DecodeString(parts[3])
		}
		p := vectorPIU{fromSource: parts[0] == ">"}
		p.unit = Unit{Expedited: th[0]&1 != 0, SNF: uint16(th[4])<<8 | uint16(th[5]), RH: [3]byte{rh[0], rh[1], rh[2]}, RU: ru}
		if p.fromSource {
			p.key = [2]byte{th[2], th[3]}
		} else {
			p.key = [2]byte{th[3], th[2]}
		}
		out = append(out, p)
	}
	return out
}

func TestSourceCNOSReplaysCapturedExchange(t *testing.T) {
	v := loadPassThroughVector(t)
	snasvcmg := v[0].key
	h := Session{Initiator: LocalInitiated, Number: 1}
	cnos := CNOS{Service: 2, SessionLimit: 8, SourceWinners: 4, TargetWinners: 4, ModeWidth: 8}
	s, bind, err := NewSourceCNOS(h, SourceCNOSParams{LocalLU: "SOLNET.S1054504", PartnerLU: "SOLNET.S1044444", CNOS: cnos, PCID: [8]byte{1, 2, 3, 4, 5, 6, 7, 8},
		Profile: ProfileAS400, MaxRU: 0x86, Window: 7})
	if err != nil {
		t.Fatal(err)
	}
	if b, err := ParseBind(envelopeUnit(bind)); err != nil || b.Mode != "SNASVCMG" {
		t.Fatalf("bind %v %v", b, err)
	}
	// The captured source sent these on SNASVCMG after its BIND, in this
	// order (its UNBIND came after the user BIND, with its own FQPCID).
	var want []Unit
	var got []Unit
	for _, p := range v[1:] {
		if p.key != snasvcmg {
			continue
		}
		if p.fromSource {
			if p.unit.IsUnbindRequest() {
				want = append(want, Unit{Expedited: true, RH: p.unit.RH, RU: p.unit.RU[:6]})
				break
			}
			want = append(want, p.unit)
			continue
		}
		if err := s.Receive(p.unit); err != nil {
			t.Fatalf("receive %v: %v", p.unit, err)
		}
		for _, u := range s.Take() {
			if u.IsUnbindRequest() {
				u.RU = u.RU[:6]
			}
			got = append(got, u)
		}
	}
	if len(got) != len(want) {
		t.Fatalf("got %d units %v\nwant %d %v", len(got), got, len(want), want)
	}
	for i := range got {
		// The carrier turns every pacing response into a credit event, so
		// its form (adaptive, expedited) does not reach the session.
		if got[i].IsPacingResponse() && want[i].IsPacingResponse() {
			continue
		}
		if !EqualUnits(got[i], want[i]) {
			t.Fatalf("unit %d\n got %v\nwant %v", i, got[i], want[i])
		}
	}
	// The vector stops before the UNBIND response; finish the exchange.
	if err := s.Receive(Unit{Expedited: true, RH: [3]byte{0xeb, 0x80, 0}, RU: []byte{0x32}}); err != nil || s.Phase() != SourceDone {
		t.Fatalf("phase %s err %v", s.Phase(), err)
	}
	if s.Negotiated.SessionLimit != 8 || s.Negotiated.SourceWinners != 4 {
		t.Fatalf("negotiated %+v", s.Negotiated)
	}
}
