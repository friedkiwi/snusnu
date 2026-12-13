package lu62

import (
	"bytes"
	"errors"
	"testing"
)

// piuUnit takes the unit of a captured FID2 PIU (TH, RH, RU).
func piuUnit(t *testing.T, s string) Unit {
	t.Helper()
	b := mustHex(t, s)
	return Unit{Expedited: b[0]&1 != 0, SNF: uint16(b[4])<<8 | uint16(b[5]), RH: [3]byte{b[6], b[7], b[8]}, RU: b[9:]}
}

func expectUnits(t *testing.T, what string, got []Unit, want ...Unit) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("%s: sent %v, want %v", what, got, want)
	}
	for i := range got {
		if !EqualUnits(got[i], want[i]) {
			t.Fatalf("%s: unit %d\n got %v\nwant %v", what, i, got[i], want[i])
		}
	}
}

// The source SNASVCMG exchange of an IBM 5494 controller with V5R4
// (services/printer/rws/testdata/v5r4_llc_minimal.txt): its BIND, the
// 12-byte CNOS Attach, the pacing response it grants after the CNOS reply,
// BIS and UNBIND, every request paced.
func TestSourceCNOS5494FormReproducesCapturedExchange(t *testing.T) {
	cnos, err := New5494ControllerCNOS(56)
	if err != nil {
		t.Fatal(err)
	}
	handle := Session{Initiator: LocalInitiated, Number: 1}
	s, bind, err := NewSourceCNOS(handle, SourceCNOSParams{LocalLU: "SNUSNU.SVC", PartnerLU: "SOLNET.S1054504", CNOS: cnos,
		PCID: [8]byte{0x1f, 0x5c, 0xeb, 0x9c, 0x1a, 0x3f, 0x94, 0x48}, Profile: Profile5494,
		Form: HalfSessionForm{PaceEveryRequest: true, IgnoreSequence: true}, GrantReply: true})
	if err != nil {
		t.Fatal(err)
	}
	expectUnits(t, "BIND", []Unit{bind}, piuUnit(t, "2f00000200006b800031001307b0b0d0b3000086868000060200000000000000002300000ae2d5e4e2d5e44be2e5c317000902e2d5c1e2e5c3d4c70b04e2d5e4e2d5e44be2e5c3000fe2d6d3d5c5e34be2f1f0f5f4f5f0f460131f5ceb9c1a3f94480ae2d5e4e2d5e44be2e5c3"))
	for _, step := range []struct {
		in   string
		want []string
	}{
		{"2f0002000000eb800031001307b0b050b300078686870006020000000000000090234000001c000902e2d5c1e2e5c3d4c71005e2d6d3d5c5e34be2f1f0f5f4f5f0f4000060131f5ceb9c1a3f94480ae2d5e4e2d5e44be2e5c3",
			[]string{"2e00000200010b91200c0502ff0003d000000206f10019121002000000000039000100380008d8d9d4e3e6e2c340"}},
		{"2e0002000000830100", nil},
		{"2e0002000001039001001912100a000000000039000100380008d8d9d4e3e6e2c340",
			[]string{"2e0000020000830100", "2e00000200024b910070"}},
		{"2e0002000000830100", nil},
		// The capture's UNBIND had one zero byte too few; IBM i's form
		// has four before the FQPCID.
		{"2e00020000024bb00070", []string{"2f00000200006b800032010000000060131f5ceb9c1a3f94480ae2d5e4e2d5e44be2e5c3"}},
		{"2f0002000000eb90001002000032", nil},
	} {
		if err := s.Receive(piuUnit(t, step.in)); err != nil {
			t.Fatalf("%s: %v", step.in, err)
		}
		var want []Unit
		for _, w := range step.want {
			want = append(want, piuUnit(t, w))
		}
		expectUnits(t, step.in, s.Take(), want...)
	}
	if s.Phase() != SourceDone || s.Negotiated.SessionLimit != 0x39 {
		t.Fatalf("phase %s, negotiated %+v", s.Phase(), s.Negotiated)
	}
}

// halfSession5494 binds the 5494 controller session: the controller BIND
// and IBM i's captured response.
func halfSession5494(t *testing.T, f HalfSessionForm) *HalfSession {
	t.Helper()
	bind, _, err := BuildBind(BindParams{Profile: Profile5494, PLU: "SNUSNU.SVC", SLU: "SOLNET.S1054504", Mode: "QRMTWSC", MaxRU: 0x86,
		PCID: [8]byte{0xcc, 0x45, 0xd1, 0xd1, 0x7e, 0xb3, 0xa1, 0xb8}})
	if err != nil {
		t.Fatal(err)
	}
	response := piuUnit(t, "2f0002010000eb800031001307b0b050b300078686870006020000000000000090234000001b000802d8d9d4e3e6e2c31005e2d6d3d5c5e34be2f1f0f5f4f5f0f400006013cc45d1d17eb3a1b80ae2d5e4e2d5e44be2e5c3")
	hs, err := NewHalfSession(Session{Initiator: LocalInitiated, Number: 2}, true, bind, response)
	if err != nil {
		t.Fatal(err)
	}
	hs.SetForm(f)
	return hs
}

func TestHalfSessionPaceEveryRequest(t *testing.T) {
	hs := halfSession5494(t, HalfSessionForm{PaceEveryRequest: true})
	hs.Request([3]byte{0x03, 0x90, 0x20}, []byte{0, 2})
	hs.Request([3]byte{0x03, 0x90, 0x20}, []byte{0, 2})
	hs.RequestUnpaced([3]byte{0x03, 0x91, 0x20}, nil)
	expectUnits(t, "requests", hs.Take(),
		Unit{SNF: 1, RH: [3]byte{0x03, 0x91, 0x20}, RU: []byte{0, 2}},
		Unit{SNF: 2, RH: [3]byte{0x03, 0x91, 0x20}, RU: []byte{0, 2}},
		Unit{SNF: 3, RH: [3]byte{0x03, 0x90, 0x20}})
	if hs.Pending() != 0 || hs.LastSent() != 3 {
		t.Fatalf("pending %d, last sent %d", hs.Pending(), hs.LastSent())
	}
	// Pacing responses are accepted whenever they come, more than asked.
	for range 4 {
		if kind, err := hs.Receive(Unit{RH: [3]byte{0x83, 1, 0}}); err != nil || kind != InboundPacing {
			t.Fatalf("pacing response: %v %v", kind, err)
		}
	}
	// Without the form the window from the BIND response (7) paces: only
	// the first request of the window carries the indicator.
	hs = halfSession5494(t, HalfSessionForm{})
	hs.Request([3]byte{0x03, 0x90, 0x20}, nil)
	hs.Request([3]byte{0x03, 0x90, 0x20}, nil)
	if out := hs.Take(); len(out) != 2 || out[0].RH[1] != 0x91 || out[1].RH[1] != 0x90 {
		t.Fatalf("windowed: %v", out)
	}
}

func TestHalfSessionSequenceForms(t *testing.T) {
	hs := halfSession5494(t, HalfSessionForm{})
	if _, err := hs.Receive(Unit{SNF: 5, RH: [3]byte{0x03, 0x90, 0x20}, RU: []byte{0, 2}}); !errors.Is(err, ErrHalfSession) {
		t.Fatalf("out of sequence accepted: %v", err)
	}
	hs = halfSession5494(t, HalfSessionForm{IgnoreSequence: true, EchoSequence: true})
	// The window (7) paces the first request only.
	for i, snf := range []uint16{5, 9} {
		if _, err := hs.Receive(Unit{SNF: snf, RH: [3]byte{0x03, 0x91, 0x20}, RU: []byte{0, 2}}); err != nil {
			t.Fatal(err)
		}
		hs.Request([3]byte{0x03, 0x90, 0x20}, []byte{0, 2})
		out := hs.Take()
		// The partner's pacing indicator is answered first; the request
		// reuses the partner's sequence number.
		rh := [3]byte{0x03, 0x91 - byte(i), 0x20}
		expectUnits(t, "echo", out, Unit{RH: [3]byte{0x83, 1, 0}}, Unit{SNF: snf, RH: rh, RU: []byte{0, 2}})
	}
	hs.PacingResponse()
	expectUnits(t, "unsolicited grant", hs.Take(), Unit{RH: [3]byte{0x83, 1, 0}})
}

// A response naming UNBIND is the UNBIND response only after this end sent
// UNBIND; before, it is an ordinary (negative) response.
func TestHalfSessionUnbindResponseNeedsUnbind(t *testing.T) {
	hs := halfSession5494(t, HalfSessionForm{})
	negative := Unit{RH: [3]byte{0xeb, 0x90, 0}, RU: []byte{0x10, 2, 0, 0, 0x32}}
	if kind, err := hs.Receive(negative); err != nil || kind != InboundResponse || hs.Closed() {
		t.Fatalf("before UNBIND: %v %v closed=%t", kind, err, hs.Closed())
	}
	hs.Unbind()
	if out := hs.Take(); len(out) != 1 || !out[0].IsUnbindRequest() {
		t.Fatalf("UNBIND: %v", out)
	}
	if kind, err := hs.Receive(negative); err != nil || kind != InboundUnbindResponse {
		t.Fatalf("after UNBIND: %v %v", kind, err)
	}
	request := Unit{Expedited: true, RH: [3]byte{0x6b, 0x80, 0}, RU: []byte{0x32, 1}}
	if got := UnbindResponse(request); !EqualUnits(got, Unit{Expedited: true, RH: [3]byte{0xeb, 0x80, 0}, RU: []byte{0x32}}) {
		t.Fatalf("UNBIND response %v", got)
	}
}

// gdsConversation is the 5494 form of the outer GDS conversation.
func gdsConversation(t *testing.T) *Conversation {
	t.Helper()
	c := NewConversation(halfSession5494(t, HalfSessionForm{PaceEveryRequest: true, IgnoreSequence: true}))
	c.SetForm(ConversationForm{RecordPerRU: true, NullTurn: true, BISReply: true, BareSignalResponse: true,
		Tolerant: true, SendWithoutTurn: true, MinRecord: 4, MaxRecord: 64})
	return c
}

func TestConversationRecordPerRUAndNullTurn(t *testing.T) {
	c := gdsConversation(t)
	if err := c.Attach([]byte{3, 5, 0}); err != nil {
		t.Fatal(err)
	}
	for _, r := range [][]byte{{0, 4, 1, 2}, {0, 5, 3, 4, 5}} {
		if err := c.Send(r); err != nil {
			t.Fatal(err)
		}
	}
	if err := c.Flush(FlushTurn, false); err != nil {
		t.Fatal(err)
	}
	hs := c.HalfSession()
	expectUnits(t, "chain", hs.Take(),
		Unit{SNF: 1, RH: [3]byte{0x0a, 0x91, 0}, RU: []byte{3, 5, 0, 0, 4, 1, 2}},
		Unit{SNF: 2, RH: [3]byte{0x01, 0x91, 0x20}, RU: []byte{0, 5, 3, 4, 5}})
	if c.HasTurn() {
		t.Fatal("turn kept")
	}
	// SendWithoutTurn: a reply goes out although the partner kept the turn.
	if err := c.Send([]byte{0, 4, 9, 9}); err != nil {
		t.Fatal(err)
	}
	if err := c.FlushUnpaced(FlushTurn); err != nil {
		t.Fatal(err)
	}
	expectUnits(t, "unpaced", hs.Take(), Unit{SNF: 3, RH: [3]byte{0x03, 0x90, 0x20}, RU: []byte{0, 4, 9, 9}})
	// The partner passes the turn; it goes back in an empty request.
	if _, err := c.Receive(Unit{SNF: 1, RH: [3]byte{0x03, 0x90, 0x20}, RU: []byte{0, 4, 7, 7}}); err != nil || !c.HasTurn() {
		t.Fatalf("turn: %v %t", err, c.HasTurn())
	}
	if err := c.Flush(FlushTurn, false); err != nil {
		t.Fatal(err)
	}
	expectUnits(t, "null turn", hs.Take(), Unit{SNF: 4, RH: [3]byte{0x03, 0x90, 0x20}})
}

func TestConversationFormAnswers(t *testing.T) {
	c := gdsConversation(t)
	hs := c.HalfSession()
	// SIGNAL: positive response without the request code.
	events, err := c.Receive(Unit{Expedited: true, SNF: 0x8000, RH: [3]byte{0x4b, 0x80, 0}, RU: []byte{0xc9, 0, 1, 0, 1}})
	if err != nil || len(events) != 1 || events[0].Kind != EventSignal {
		t.Fatalf("SIGNAL: %v %v", events, err)
	}
	expectUnits(t, "SIGNAL", hs.Take(), Unit{Expedited: true, SNF: 0x8000, RH: [3]byte{0xcb, 0x80, 0}})
	// A SIGNAL in another form is an unrecognized DFC request: answered
	// positively with its code, and reported.
	events, err = c.Receive(Unit{Expedited: true, SNF: 0x8000, RH: [3]byte{0x4b, 0x80, 0x20}, RU: []byte{0xc9, 0, 1, 0, 1}})
	if err != nil || len(events) != 1 || events[0].Kind != EventIgnored {
		t.Fatalf("odd SIGNAL: %v %v", events, err)
	}
	expectUnits(t, "odd SIGNAL", hs.Take(), Unit{Expedited: true, SNF: 0x8000, RH: [3]byte{0xcb, 0x80, 0}, RU: []byte{0xc9}})
	// Each BIS is answered at once in IBM i's reply form.
	for snf := uint16(1); snf <= 2; snf++ {
		events, err = c.Receive(Unit{SNF: snf, RH: [3]byte{0x4b, 0x91, 0}, RU: []byte{0x70}})
		if err != nil || len(events) != 1 || events[0].Kind != EventBIS {
			t.Fatalf("BIS: %v %v", events, err)
		}
		expectUnits(t, "BIS", hs.Take(), Unit{RH: [3]byte{0x83, 1, 0}}, Unit{SNF: snf, RH: [3]byte{0x4b, 0xb0, 0}, RU: []byte{0x70}})
	}
	// An unknown DFC request asking for a definite response is answered
	// positively; a session-control request is only reported.
	events, err = c.Receive(Unit{SNF: 3, RH: [3]byte{0x4b, 0x80, 0}, RU: []byte{0x05}})
	if err != nil || len(events) != 1 || events[0].Kind != EventIgnored {
		t.Fatalf("DFC: %v %v", events, err)
	}
	expectUnits(t, "DFC", hs.Take(), Unit{SNF: 3, RH: [3]byte{0xcb, 0x80, 0}, RU: []byte{0x05}})
	events, err = c.Receive(Unit{SNF: 4, RH: [3]byte{0x6b, 0x80, 0}, RU: []byte{0xa0}})
	if err != nil || len(events) != 1 || events[0].Kind != EventIgnored || len(hs.Take()) != 0 {
		t.Fatalf("SC: %v %v", events, err)
	}
	// Without the form the same DFC request is refused and SC fails.
	d := NewConversation(halfSession5494(t, HalfSessionForm{IgnoreSequence: true}))
	if _, err := d.Receive(Unit{SNF: 1, RH: [3]byte{0x4b, 0x80, 0}, RU: []byte{0x05}}); err != nil {
		t.Fatal(err)
	}
	if out := d.HalfSession().Take(); len(out) != 1 || !out[0].Negative() {
		t.Fatalf("default DFC: %v", out)
	}
	if _, err := d.Receive(Unit{SNF: 2, RH: [3]byte{0x6b, 0x80, 0}, RU: []byte{0xa0}}); !errors.Is(err, ErrConversation) {
		t.Fatalf("default SC: %v", err)
	}
}

// IBM i ends a refused 5494 conversation with an FMH-7 in the last RU of
// the chain its D822 record began (RH 09 80 01).
func TestConversationFMH7MidChainAndReset(t *testing.T) {
	c := gdsConversation(t)
	if err := c.Attach([]byte{3, 5, 0}); err != nil {
		t.Fatal(err)
	}
	if err := c.Flush(FlushTurn, false); err != nil {
		t.Fatal(err)
	}
	c.HalfSession().Take()
	events, err := c.Receive(Unit{SNF: 1, RH: [3]byte{0x02, 0x90, 0}, RU: []byte{0, 8, 0xd8, 0x22, 0x89, 0x12, 0xf8, 0}})
	if err != nil || len(events) != 1 || events[0].Kind != EventRecord {
		t.Fatalf("D822: %v %v", events, err)
	}
	events, err = c.Receive(Unit{SNF: 2, RH: [3]byte{0x09, 0x80, 0x01}, RU: []byte{7, 7, 8, 0x64, 0, 0, 0}})
	if err != nil || len(events) != 3 || events[0].Kind != EventError || events[0].Sense != 0x08640000 ||
		!bytes.Equal(events[0].FMH, []byte{7, 7, 8, 0x64, 0, 0, 0}) || events[1].Kind != EventConfirm || events[2].Kind != EventEnd {
		t.Fatalf("FMH-7: %+v %v", events, err)
	}
	// A new Attach on the same session continues its sequence numbers.
	c.Reset()
	if err := c.Attach([]byte{3, 5, 0}); err != nil {
		t.Fatal(err)
	}
	if err := c.Flush(FlushTurn, false); err != nil {
		t.Fatal(err)
	}
	if out := c.HalfSession().Take(); len(out) != 1 || out[0].SNF != 2 {
		t.Fatalf("re-Attach: %v", out)
	}
}

func TestConversationRecordLimits(t *testing.T) {
	c := gdsConversation(t)
	if _, err := c.Receive(Unit{SNF: 1, RH: [3]byte{0x03, 0x90, 0x20}, RU: []byte{0, 3, 1}}); !errors.Is(err, ErrConversation) {
		t.Fatalf("short record: %v", err)
	}
	c = gdsConversation(t)
	if _, err := c.Receive(Unit{SNF: 1, RH: [3]byte{0x02, 0x90, 0}, RU: []byte{0, 65}}); !errors.Is(err, ErrConversation) {
		t.Fatalf("long record: %v", err)
	}
	// A record may span RUs of one chain, not chains.
	c = gdsConversation(t)
	if events, err := c.Receive(Unit{SNF: 1, RH: [3]byte{0x02, 0x90, 0}, RU: []byte{0, 6, 1}}); err != nil || len(events) != 0 {
		t.Fatalf("first part: %v %v", events, err)
	}
	if events, err := c.Receive(Unit{SNF: 2, RH: [3]byte{0x01, 0x90, 0x20}, RU: []byte{2, 3, 4}}); err != nil || len(events) != 2 ||
		!bytes.Equal(events[0].Record, []byte{0, 6, 1, 2, 3, 4}) || events[1].Kind != EventTurn {
		t.Fatalf("spanning record: %v %v", events, err)
	}
	if _, err := c.Receive(Unit{SNF: 3, RH: [3]byte{0x03, 0x90, 0x20}, RU: []byte{0, 6, 1}}); !errors.Is(err, ErrConversation) {
		t.Fatalf("record past chain end: %v", err)
	}
}

func TestBuildBindUnqualifiedSNASVCMGPartner(t *testing.T) {
	u, _, err := BuildBind(BindParams{Profile: Profile5494, PLU: "SNUSNU.SVC", SLU: "S1054504", Mode: "SNASVCMG", PCID: [8]byte{1}})
	if err != nil {
		t.Fatal(err)
	}
	if b, err := ParseBind(envelopeUnit(u)); err != nil || b.SLU != "S1054504" || !b.Management {
		t.Fatalf("parsed %+v %v", b, err)
	}
	for _, p := range []BindParams{
		{Profile: Profile5494, PLU: "SNUSNU.SVC", SLU: "S1054504", Mode: "QRMTWSC", PCID: [8]byte{1}},
		{Profile: Profile5494, PLU: "SNUSNU.SVC", SLU: "S#1", Mode: "SNASVCMG", PCID: [8]byte{1}},
	} {
		if _, _, err := BuildBind(p); err == nil {
			t.Fatalf("accepted %+v", p)
		}
	}
}

// A form's MaxSendRU only lowers the BIND's maximum: a partner that
// takes 256-byte RUs is never sent larger ones.
func TestHalfSessionFormMaxSendRUOnlyLowers(t *testing.T) {
	hs := halfSession5494(t, HalfSessionForm{MaxSendRU: 1487})
	bind := hs.maxSend
	if got := hs.MaxSendRU(); got != min(1487, bind) {
		t.Fatalf("MaxSendRU %d, BIND allows %d", got, bind)
	}
	hs.maxSend = 256
	if got := hs.MaxSendRU(); got != 256 {
		t.Fatalf("MaxSendRU %d over the BIND's 256", got)
	}
}
