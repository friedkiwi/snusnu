package server

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"testing"

	"github.com/friedkiwi/snusnu/sna"
	"github.com/friedkiwi/snusnu/sna/lu62"
)

// apingHarness drives a localAPING bound in mode #INTER from NETA.LUA, as
// a VTAM D NET,APING or AAS aping binds it.
type apingHarness struct {
	t   *testing.T
	a   *localAPING
	snf uint16
}

func newAPINGHarness(t *testing.T) *apingHarness {
	t.Helper()
	bind, _, err := lu62.BuildBind(lu62.BindParams{Profile: lu62.ProfileAS400, PLU: "NETA.LUA", SLU: "SNUSNU.PING", Mode: "#INTER",
		MaxRU: 0x89, Window: 3, PCID: [8]byte{1, 2, 3, 4, 5, 6, 7, 8}})
	if err != nil {
		t.Fatal(err)
	}
	piu := append([]byte{0x2f, 0, 1, 2, 0, 0, bind.RH[0], bind.RH[1], bind.RH[2]}, bind.RU...)
	response, err := lu62.CandidateStandaloneUserResponseMode(piu, "NETA.LUA", "SNUSNU.PING", 1, lu62.AnyMode)
	if err != nil {
		t.Fatal(err)
	}
	rsp, err := lu62.ParseReducedUnit(response[4:], true)
	if err != nil {
		t.Fatal(err)
	}
	a, err := newLocalAPING(sna.Peer{Principal: "user-1", NetID: "NETA", CP: "CPA", LU: "LUA"}, bind, rsp)
	if err != nil {
		t.Fatal(err)
	}
	return &apingHarness{t: t, a: a}
}

// send passes one normal-flow request from the partner and returns what
// the session queued.
func (h *apingHarness) send(rh [3]byte, ru []byte) []lu62.Unit {
	h.t.Helper()
	h.snf++
	if err := h.a.Receive(lu62.Unit{SNF: h.snf, RH: rh, RU: ru}); err != nil {
		h.t.Fatalf("unit %d: %v", h.snf, err)
	}
	return h.a.Take()
}

func apingAttach(tp string) []byte {
	name := make([]byte, len(tp))
	for i := range tp {
		c := tp[i]
		switch {
		case c >= 'A' && c <= 'I':
			name[i] = 0xc1 + c - 'A'
		case c >= 'J' && c <= 'R':
			name[i] = 0xd1 + c - 'J'
		default:
			name[i] = 0xe2 + c - 'S'
		}
	}
	fmh := append([]byte{0, 5, 2, 0xff, 0, 3, 0xd0, 0, 0, byte(len(name))}, name...)
	fmh[0] = byte(len(fmh))
	return fmh
}

var apingVersion, _ = hex.DecodeString("000f12ff01022b02d6e261f4f0f000")

func apingPacket(size int) []byte {
	p := make([]byte, 4+size)
	binary.BigEndian.PutUint16(p, uint16(len(p)))
	p[2], p[3] = 0x12, 0xff
	return p
}

// RH bytes of the partner's requests.
var (
	rhOnly        = [3]byte{0x03, 0x90, 0} // FMD, BC, EC; exception response
	rhFirst       = [3]byte{0x02, 0x90, 0}
	rhMiddle      = [3]byte{0x00, 0x90, 0}
	rhLastTurn    = [3]byte{0x01, 0x90, 0x20}        // EC, CD
	rhConfirmTurn = [3]byte{0x0b, 0xa0, 0x20}        // FI, BC, EC; DR1 DR2; CD
	rhDataConfirm = [3]byte{0x03, 0xa0, 0x20}        // BC, EC; DR1 DR2; CD
	rhConfirmOnly = [3]byte{0x03, 0xa0, 0}           // BC, EC; DR1 DR2
	rhTurn        = [3]byte{0x03 | 0x08, 0x90, 0x20} // with FMH
	lustatCD      = [3]byte{0x4b, 0x90, 0x20}        // DFC LUSTAT, CD
)

func records(units []lu62.Unit) (data []byte, turn bool) {
	for _, u := range units {
		if u.IsRequest() && u.RH[0]&0x60 == 0 {
			data = append(data, u.RU...)
			if u.RH[2]&0x20 != 0 {
				turn = true
			}
		}
	}
	return data, turn
}

func positiveResponses(units []lu62.Unit) int {
	n := 0
	for _, u := range units {
		if !u.IsRequest() && !u.Negative() && !u.IsPacingResponse() {
			n++
		}
	}
	return n
}

// PREPARE_TO_RECEIVE TYPE(CONFIRM) at sync level confirm sends change
// direction with a definite response (CD and RQD2): the version record and
// each echo turn come so. Each is confirmed, then answered.
func TestLocalAPINGConfirmWithTurn(t *testing.T) {
	h := newAPINGHarness(t)
	out := h.send(rhConfirmTurn, append(apingAttach("APINGD"), apingVersion...))
	data, turn := records(out)
	if positiveResponses(out) != 1 || !turn || len(data) != 14 || !bytes.Equal(data[2:4], []byte{0x12, 0xff}) {
		t.Fatalf("version turn: %v", out)
	}
	if out[0].IsRequest() {
		t.Fatalf("the confirmation goes before the reply: %v", out)
	}
	packet := apingPacket(100)
	out = h.send(rhDataConfirm, packet)
	data, turn = records(out)
	if positiveResponses(out) != 1 || !turn || !bytes.Equal(data, packet) || out[0].IsRequest() {
		t.Fatalf("echo turn: %v", out)
	}
	// A no-echo turn: records, then a confirm without the turn.
	out = h.send(rhConfirmOnly, append(append([]byte(nil), packet...), packet...))
	if data, turn := records(out); positiveResponses(out) != 1 || turn || len(data) != 0 {
		t.Fatalf("no-echo turn: %v", out)
	}
	if h.a.app.Packets() != 3 {
		t.Fatalf("packets %d", h.a.app.Packets())
	}
}

// The plain exchange, as IBM i runs it: CD without a definite response.
func TestLocalAPINGVersionAndEcho(t *testing.T) {
	h := newAPINGHarness(t)
	out := h.send(rhTurn, append(apingAttach("APINGD"), apingVersion...))
	if _, turn := records(out); !turn || positiveResponses(out) != 0 {
		t.Fatalf("version: %v", out)
	}
	packet := apingPacket(20)
	out = h.send([3]byte{0x03, 0x90, 0x20}, packet)
	if data, turn := records(out); !turn || !bytes.Equal(data, packet) {
		t.Fatalf("echo: %v", out)
	}
	// ITER or CONSEC 0: a turn with no data is answered with the turn.
	out = h.send(lustatCD, []byte{4, 0, 6, 0, 0})
	if len(out) != 1 || out[0].RH[2]&0x20 == 0 {
		t.Fatalf("empty turn: %v", out)
	}
}

// A turn of packets of VTAM's largest size (32763 bytes, a 32767-byte
// record) is taken a record at a time and echoed a pacing window at a
// time, never held whole.
func TestLocalAPINGLargeEchoIsPaced(t *testing.T) {
	h := newAPINGHarness(t)
	h.send(rhTurn, append(apingAttach("APINGD"), apingVersion...))
	const count = 64
	packet := apingPacket(32763)
	var out []lu62.Unit
	for i := range count {
		for o := 0; o < len(packet); o += 4096 {
			rh := rhMiddle
			if o == 0 {
				rh = rhFirst
			}
			end := min(o+4096, len(packet))
			if end == len(packet) {
				rh = [3]byte{0x01, 0x90, 0}
				if i == count-1 {
					rh = rhLastTurn
				}
			}
			if o == 0 && end == len(packet) {
				rh = rhOnly
			}
			if out = h.send(rh, packet[o:end]); i < count-1 && len(out) != 0 {
				t.Fatalf("output before the turn: %v", out)
			}
		}
	}
	if len(h.a.sending.runs) != 1 || h.a.sending.bytes != len(packet) {
		t.Fatalf("echo held as %d runs, %d bytes", len(h.a.sending.runs), h.a.sending.bytes)
	}
	var echoed []byte
	turn := false
	for i := 0; ; i++ {
		data, t2 := records(out)
		echoed = append(echoed, data...)
		if t2 {
			turn = true
			break
		}
		// At most one batch (a record, here) waits for the window.
		if h.a.hs.Pending() > len(packet)/(1496-9)+2 {
			t.Fatalf("%d requests held", h.a.hs.Pending())
		}
		if i > 10000 {
			t.Fatal("echo did not finish")
		}
		// The partner's pacing response opens the next window.
		if err := h.a.Receive(lu62.Unit{Expedited: true, RH: [3]byte{0x83, 1, 0}}); err != nil {
			t.Fatal(err)
		}
		out = h.a.Take()
	}
	if !turn || len(echoed) != count*len(packet) || !bytes.Equal(echoed[:len(packet)], packet) {
		t.Fatalf("echoed %d bytes, turn %v", len(echoed), turn)
	}
	if h.a.app.Packets() != count {
		t.Fatalf("packets %d", h.a.app.Packets())
	}
}

// An Attach for a transaction program this end does not run is refused
// with FMH-7 X'10086021' and CEB; under a definite response request it is
// answered -RSP(X'0846') first.
func TestLocalAPINGRefusesOtherTP(t *testing.T) {
	h := newAPINGHarness(t)
	out := h.send(rhTurn, append(apingAttach("OTHER"), apingVersion...))
	if len(out) != 1 || out[0].RH[0]&0x08 == 0 || out[0].RH[2]&0x01 == 0 ||
		!bytes.Equal(out[0].RU, []byte{7, 7, 0x10, 0x08, 0x60, 0x21, 0}) {
		t.Fatalf("refusal: %v", out)
	}
	if h.a.Phase() != "await-attach" {
		t.Fatalf("phase %s", h.a.Phase())
	}
	// The next conversation may name APINGD.
	h.a.hs.Take()
	out = h.send([3]byte{0x0b, 0x90, 0x80 | 0x20}, append(apingAttach("APINGD"), apingVersion...))
	if _, turn := records(out); !turn {
		t.Fatalf("APINGD after a refusal: %v", out)
	}

	h = newAPINGHarness(t)
	out = h.send(rhConfirmTurn, append(apingAttach("OTHER"), apingVersion...))
	if len(out) != 2 || !out[0].Negative() || !bytes.Equal(out[0].RU, []byte{0x08, 0x46, 0, 0}) ||
		!bytes.Equal(out[1].RU, []byte{7, 7, 0x10, 0x08, 0x60, 0x21, 0}) {
		t.Fatalf("refusal of a confirmed Attach: %v", out)
	}
}
