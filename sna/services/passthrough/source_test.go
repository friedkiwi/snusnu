package passthrough

import (
	"bufio"
	"bytes"
	"encoding/hex"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/friedkiwi/snusnu/sna/lu62"
)

type vectorPIU struct {
	fromSource bool
	key        [2]byte
	unit       lu62.Unit
}

func loadVector(t *testing.T) []vectorPIU {
	t.Helper()
	f, err := os.Open("../../../docs/test-vectors/passthrough-v5r4-v4r4.txt")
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
		th, _ := hex.DecodeString(parts[1])
		rh, _ := hex.DecodeString(parts[2])
		var ru []byte
		if len(parts) > 3 {
			ru, _ = hex.DecodeString(parts[3])
		}
		p := vectorPIU{fromSource: parts[0] == ">"}
		p.unit = lu62.Unit{Expedited: th[0]&1 != 0, SNF: uint16(th[4])<<8 | uint16(th[5]), RH: [3]byte{rh[0], rh[1], rh[2]}, RU: ru}
		if p.fromSource {
			p.key = [2]byte{th[2], th[3]}
		} else {
			p.key = [2]byte{th[3], th[2]}
		}
		out = append(out, p)
	}
	return out
}

func unhex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// clientFor turns a captured source data record back into the TN5250
// record a client sent for it (the inverse of FromClient).
func clientFor(t *testing.T, r []byte) ClientRecord {
	t.Helper()
	h, err := parseRecord(r)
	if err != nil {
		t.Fatal(err)
	}
	c := ClientRecord{Flags: h.flags1, Opcode: h.opcode}
	switch len(h.block) {
	case 0:
		c.Data = h.data
	case 4:
		c.Data = h.data
	case 6:
		c.Data = h.data
	case 9:
		c.Data = append(append([]byte(nil), h.block[1:4]...), h.data...)
	default:
		t.Fatalf("block %x", h.block)
	}
	if c.Flags&FlagATN != 0 {
		c.Opcode = OpNoOp
	}
	return c
}

// normal reduces a unit to what the carrier passes on: pacing responses
// become credit, so they are dropped; the BIND's pacing and queued-response
// bits are set by the carrier; a response's sequence number is not
// compared (IBM i answered a normal-flow request with X'8000').
// sourceAnswer reports whether a captured source record is the empty
// Output Only or Restore Screen answer that the Source sends by itself.
func sourceAnswer(ru []byte) bool {
	return len(ru) == 10 && ru[7] == 0 && ru[8] == 0 && (ru[9] == OpOutputOnly || ru[9] == OpRestoreScreen)
}

func normal(u lu62.Unit) (lu62.Unit, bool) {
	if u.IsPacingResponse() {
		return u, false
	}
	u = u.Clone()
	u.RH[1] &^= 0x01 // pacing indicator: the carrier paces
	if u.IsBindRequest() {
		u.RH[1] &^= 0x04
		// IBM i offers full duplex (byte 7 X'33'); the Source offers
		// half-duplex flip-flop (X'B3'), which it runs, and sync level
		// CONFIRM (byte 24 X'23') where IBM i offers SYNCPT (X'43'); see
		// ProfileAS400.
		if u.RU[7] == 0x33 {
			u.RU[7] = 0xb3
		}
		if len(u.RU) > 24 && u.RU[24] == 0x43 {
			u.RU[24] = 0x23
		}
	}
	return u, true
}

type replay struct {
	t        *testing.T
	s        *Source
	sessions map[[2]byte]uint32
	got      map[uint32][]lu62.Unit
	want     map[uint32][]lu62.Unit
	events   []Event
}

func (r *replay) take(outs []lu62.Output, err error) {
	r.t.Helper()
	if err != nil {
		r.t.Fatal(err)
	}
	for _, o := range outs {
		if u, ok := normal(o.Unit); ok {
			r.got[o.Session.Number] = append(r.got[o.Session.Number], u)
		}
	}
	r.events = append(r.events, r.s.Events()...)
}

func (r *replay) run(v []vectorPIU) {
	t := r.t
	for i, p := range v {
		n, ok := r.sessions[p.key]
		if !ok && p.unit.RH == [3]byte{0x83, 1, 0} {
			continue // a BIND's pacing response, before the session address
		}
		if !ok {
			t.Fatalf("PIU %d: unknown session %x", i, p.key)
		}
		if !p.fromSource {
			before := len(r.got[n])
			r.take(r.s.Receive(lu62.Session{Initiator: lu62.LocalInitiated, Number: n}, p.unit))
			if testing.Verbose() {
				t.Logf("PIU %d < %v -> %v ev=%v", i, p.unit, r.got[n][before:], r.s.Phase())
			}
			continue
		}
		u := p.unit
		// Client input: a data record that is not the source's own answer
		// to a request (those the Source sends by itself).
		if n == sessionUser && u.IsRequest() && u.RH[0]&0x60 == 0 && u.RH[0]&0x08 == 0 && len(u.RU) >= 6 && u.RU[4] == 0 && u.RU[5] == 0 && !sourceAnswer(u.RU) {
			r.take(r.s.Client(clientFor(t, u.RU)))
		}
		if u, ok := normal(u); ok {
			r.want[n] = append(r.want[n], u)
		}
	}
}

func (r *replay) compare() {
	t := r.t
	for n, want := range r.want {
		got := r.got[n]
		for i := 0; i < len(want) || i < len(got); i++ {
			if i >= len(got) || i >= len(want) || !lu62.EqualUnits(got[i], want[i]) {
				var g, w lu62.Unit
				if i < len(got) {
					g = got[i]
				}
				if i < len(want) {
					w = want[i]
				}
				for j := range got {
					t.Logf("got %d %v", j, got[j])
				}
				t.Fatalf("session %d unit %d\n got %v %x\nwant %v %x", n, i, g, g.RU, w, w.RU)
			}
		}
	}
}

// The captured source named its user, QSECOFR; the gateway leaves it blank.
func blankSourceUser(t *testing.T, want []lu62.Unit) {
	for i := range want {
		if j := bytes.Index(want[i].RU, unhex(t, "d8e2c5c3d6c6d9")); j >= 0 && want[i].RU[0] == 0x28 {
			copy(want[i].RU[j:], unhex(t, "40404040404040"))
		}
	}
}

func newReplaySource(t *testing.T, random string, skipCNOS bool) *Source {
	now := time.Unix(0, 0)
	s, err := NewSource(Config{LocalLU: "SOLNET.S1054504", PartnerLU: "SOLNET.S1044444", CP: "SOLNET.PRTGUEST",
		Device: "DSP04", Type: "3179", Model: "2", SkipCNOS: skipCNOS,
		Rand: bytes.NewReader(unhex(t, random)), Now: func() time.Time { return now }, Logf: t.Logf})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// The first attempt: CNOS, then the target refuses for lack of a virtual
// device (QAUTOVRT 0) and the session ends with BIS and UNBIND.
func TestSourceReplaysRefusedPassThrough(t *testing.T) {
	v := loadVector(t)[:26]
	s := newReplaySource(t, "d35b3e4ae19426ca"+"57183c808f80"+"d35b3e4ae19426cb"+"57183cf58c80"+"e3b830770e79", false)
	r := &replay{t: t, s: s, sessions: map[[2]byte]uint32{v[0].key: sessionSNASVCMG, v[11].key: sessionUser},
		got: map[uint32][]lu62.Unit{}, want: map[uint32][]lu62.Unit{}}
	r.take(s.Start())
	r.run(v)
	blankSourceUser(t, r.want[sessionUser])
	r.compare()
	if !s.Done() {
		t.Fatalf("phase %s", s.Phase())
	}
	if len(r.events) != 1 || r.events[0].Kind != EventEnded || r.events[0].Err == nil || !strings.Contains(r.events[0].Err.Error(), "8940") {
		t.Fatalf("events %+v", r.events)
	}
}

// The second attempt: the mode's limits are in place; sign-on, a few
// screens, Attn, then ENDPASTHR at the target.
func TestSourceReplaysPassThroughSession(t *testing.T) {
	v := loadVector(t)[26:]
	s := newReplaySource(t, "d35b3e4ae19426cc"+"5718547ec100"+"e3b830770e79", true)
	r := &replay{t: t, s: s, sessions: map[[2]byte]uint32{v[0].key: sessionUser},
		got: map[uint32][]lu62.Unit{}, want: map[uint32][]lu62.Unit{}}
	r.take(s.Start())
	r.run(v)
	blankSourceUser(t, r.want[sessionUser])
	r.compare()
	if !s.Done() {
		t.Fatalf("phase %s", s.Phase())
	}
	var records int
	for _, e := range r.events {
		switch e.Kind {
		case EventStarted:
			if e.Startup.Code != "I903" || e.Startup.VirtualDevice != "QPADEV0001" || e.Startup.System != "S1044444" {
				t.Fatalf("startup %+v", e.Startup)
			}
		case EventRecord:
			records++
			if e.Record.Flags&^rfcFlags != 0 {
				t.Fatalf("flags %02x", e.Record.Flags)
			}
		case EventEnded:
			if e.Err != nil || e.Code != "" {
				t.Logf("ended: %v", e.Err)
				t.Fatalf("ended %+v", e)
			}
		}
	}
	for _, e := range r.events {
		if e.Kind == EventEnded {
			t.Logf("ended: %v", e.Err)
		}
	}
	if records < 20 || r.events[len(r.events)-1].Kind != EventEnded {
		t.Fatalf("%d records, events %v", records, r.events)
	}
}
