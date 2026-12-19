package lu62

import (
	"bytes"
	"errors"
	"math/rand"
	"testing"
)

// interopBind is a user BIND from NETA.LUA to NETB.LUB in mode, built as
// IBM i builds one (adaptive pacing offered, window 3), as a whole PIU.
func interopBind(t *testing.T, mode string) []byte {
	t.Helper()
	u, _, err := BuildBind(BindParams{Profile: ProfileAS400, PLU: "NETA.LUA", SLU: "NETB.LUB", Mode: mode,
		MaxRU: 0x87, Instance: &[7]byte{1, 2, 3, 4, 5, 0x80, 0}, PCID: [8]byte{1, 2, 3, 4, 5, 6, 7, 8}})
	if err != nil {
		t.Fatal(err)
	}
	return envelopeUnit(u)
}

// A user BIND in any mode is answered when the caller accepts any mode,
// and the response's mode name is the BIND's (VTAM's D NET,APING binds
// #INTER by default).
func TestUserResponseAnyMode(t *testing.T) {
	request := interopBind(t, "#INTER")
	if _, err := CandidateUserResponse(request, "NETA.LUA", "NETB.LUB", nil, 1); !errors.Is(err, ErrUserBind) {
		t.Fatalf("blank-mode service accepted #INTER: %v", err)
	}
	for _, f := range []func() ([]byte, error){
		func() ([]byte, error) {
			return CandidateUserResponseMode(request, "NETA.LUA", "NETB.LUB", nil, 1, AnyMode)
		},
		func() ([]byte, error) {
			return CandidateStandaloneUserResponseMode(request, "NETA.LUA", "NETB.LUB", 1, AnyMode)
		},
		func() ([]byte, error) {
			return CandidateUserResponseMode(request, "NETA.LUA", "NETB.LUB", nil, 1, "#INTER")
		},
	} {
		response, err := f()
		if err != nil {
			t.Fatal(err)
		}
		mode := []byte{9, 2, 0x7b, 0xc9, 0xd5, 0xe3, 0xc5, 0xd9, 0x40, 0x40} // #INTER
		if !bytes.Contains(response, mode) {
			t.Fatalf("response does not echo the mode: %x", response)
		}
		b, err := ParseBind(request)
		if err != nil || b.Mode != "#INTER" {
			t.Fatalf("%+v %v", b, err)
		}
	}
	if _, err := CandidateUserResponseMode(request, "NETA.LUA", "NETB.LUB", nil, 1, "#BATCH"); !errors.Is(err, ErrUserBind) {
		t.Fatalf("#INTER accepted for #BATCH: %v", err)
	}
	// SNASVCMG is never a user session.
	management := interopBind(t, "SNASVCMG")
	if _, err := CandidateUserResponseMode(management, "NETA.LUA", "NETB.LUB", nil, 1, AnyMode); err == nil {
		t.Fatal("SNASVCMG accepted as a user session")
	}
}

// A BIND without the mode name subfield names the blank mode
// (GA27-3136-20 8.2.3).
func TestUserResponseAbsentModeIsBlank(t *testing.T) {
	request := interopBind(t, "")
	// Drop the X'02' subfield (length 9, key 2, eight blanks) from the
	// user data and fix the user data length.
	ru := request[9:]
	o := 27 + 1 + int(ru[27])
	user := ru[o+1 : o+1+int(ru[o])]
	at := bytes.Index(user, []byte{9, 2, 0x40, 0x40, 0x40, 0x40, 0x40, 0x40, 0x40, 0x40})
	if at < 0 {
		t.Fatalf("user data %x", user)
	}
	stripped := append(append([]byte(nil), user[:at]...), user[at+10:]...)
	out := append([]byte(nil), request[:9+o]...)
	out = append(out, byte(len(stripped)))
	out = append(out, stripped...)
	out = append(out, ru[o+1+len(user):]...)
	response, err := CandidateUserResponse(out, "NETA.LUA", "NETB.LUB", nil, 1)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(response, blankModeField) {
		t.Fatalf("response lacks the blank mode name: %x", response)
	}
}

var blankModeField = []byte{9, 2, 0x40, 0x40, 0x40, 0x40, 0x40, 0x40, 0x40, 0x40}

// The BIND RH may carry the queued-response and pacing indicators in any
// combination; TH byte 1 is reserved; DAF' and OAF' may be zero.
func TestUserResponseRHAndAddresses(t *testing.T) {
	for _, rh1 := range []byte{0x80, 0x81, 0x84, 0x85} {
		request := interopBind(t, "")
		request[7] = rh1
		if _, err := CandidateUserResponse(request, "NETA.LUA", "NETB.LUB", nil, 1); err != nil {
			t.Fatalf("RH byte 1 %02x: %v", rh1, err)
		}
	}
	for _, rh1 := range []byte{0x00, 0xa0, 0x90} {
		request := interopBind(t, "")
		request[7] = rh1
		if _, err := CandidateUserResponse(request, "NETA.LUA", "NETB.LUB", nil, 1); err == nil {
			t.Fatalf("RH byte 1 %02x accepted", rh1)
		}
	}
	request := interopBind(t, "")
	request[1], request[2], request[3] = 0xff, 0, 0
	response, err := CandidateUserResponse(request, "NETA.LUA", "NETB.LUB", nil, 1)
	if err != nil || response[2] != 0 || response[3] != 0 {
		t.Fatalf("zero addresses: %x %v", response, err)
	}
}

// The fixed windows are negotiated from the BIND (SC31-6808-02 3.5.11.2):
// the secondary send and primary receive windows are the BIND's primary
// receive window under one-stage pacing, the secondary receive window the
// smaller of the BIND's and own (own when the BIND's is 0), the primary
// send window equal to it; adaptive pacing is declined.
func TestNegotiatedWindows(t *testing.T) {
	for _, c := range []struct {
		bind [4]byte // bytes 8, 9, 12, 13
		own  byte
		want [4]byte
	}{
		{[4]byte{3, 0x83, 0x83, 3}, 1, [4]byte{3, 1, 0x81, 3}},
		{[4]byte{7, 0x87, 0x87, 7}, 3, [4]byte{7, 3, 0x83, 7}},
		{[4]byte{7, 0x02, 0x82, 7}, 3, [4]byte{7, 2, 0x82, 7}},
		{[4]byte{0, 0x80, 0x80, 0}, 2, [4]byte{0, 2, 0x82, 0}},
		{[4]byte{5, 0x00, 0x80, 2}, 2, [4]byte{2, 2, 0x82, 2}},
		// Two-stage in both directions: the BIND's send windows stand.
		{[4]byte{0x85, 0x04, 0x06, 2}, 3, [4]byte{0x85, 3, 0x06, 2}},
	} {
		ru := make([]byte, 27)
		ru[8], ru[9], ru[12], ru[13] = c.bind[0], c.bind[1], c.bind[2], c.bind[3]
		var got [4]byte
		got[0], got[1], got[2], got[3] = negotiatedWindows(ru, c.own)
		if got != c.want {
			t.Errorf("BIND % X own %d: got % X, want % X", c.bind, c.own, got, c.want)
		}
	}
}

// A malformed user data subfield is refused, and no BIND input, however
// mangled, panics the parsers and response builders.
func TestBindParsersDoNotPanic(t *testing.T) {
	request := interopBind(t, "#INTER")
	// The session instance identifier subfield (X'03') with length 1.
	at := bytes.Index(request, []byte{9, 3, 1})
	if at < 0 {
		t.Fatal("no session instance subfield")
	}
	short := append([]byte(nil), request...)
	short[at] = 1
	short = append(short[:at+2], short[at+2+8:]...)
	short[9+27+1+int(short[9+27])] -= 8
	if _, err := CandidateUserResponseMode(short, "NETA.LUA", "NETB.LUB", nil, 1, AnyMode); err == nil {
		t.Fatal("one-byte session instance subfield accepted")
	}
	inputs := [][]byte{short, interopBind(t, "SNASVCMG"), interopBind(t, "")}
	rng := rand.New(rand.NewSource(1))
	for _, base := range inputs {
		for i := 0; i < 20000; i++ {
			b := append([]byte(nil), base...)
			for n := rng.Intn(4) + 1; n > 0; n-- {
				b[9+rng.Intn(len(b)-9)] = byte(rng.Intn(256))
			}
			if rng.Intn(4) == 0 {
				b = b[:9+rng.Intn(len(b)-9)]
			}
			exerciseBind(t, b)
		}
	}
}

func exerciseBind(t *testing.T, b []byte) {
	t.Helper()
	defer func() {
		if r := recover(); r != nil {
			t.Fatalf("panic on % X: %v", b, r)
		}
	}()
	_, _ = ParseBind(b)
	_, _ = RequestFQPCID(b)
	_, _ = CandidateUserResponse(b, "NETA.LUA", "NETB.LUB", nil, 1)
	_, _ = CandidateUserResponseMode(b, "NETA.LUA", "NETB.LUB", nil, 1, AnyMode)
	_, _ = CandidateStandaloneUserResponseMode(b, "NETA.LUA", "NETB.LUB", 1, AnyMode)
	_, _ = CandidateManagementResponse(b, "NETA.LUA", "NETB.LUB", 1)
	_, _ = Candidate5494DeviceResponse(b, "NETA.LUA", "NETB.LUB", 1)
	if u, err := ParseReducedUnit(b[4:], true); err == nil {
		_, _, _ = NewTargetCNOS(Session{Initiator: PartnerInitiated, Number: 1}, u, TargetCNOSParams{PartnerLU: "NETA.LUA", LocalLU: "NETB.LUB"})
		_, _ = CPSessionResponse(u, "NETB.LUB")
	}
}

// Negative responses carry the sense data included indicator.
func TestNegativeResponsesSetSDI(t *testing.T) {
	u, _, err := BuildBind(BindParams{Profile: ProfileAS400, PLU: "NETA.LUA", SLU: "NETB.LUB", PCID: [8]byte{1}})
	if err != nil {
		t.Fatal(err)
	}
	if rsp := NegativeBindResponse(u, 0x08060000); rsp.RH != [3]byte{0xef, 0x90, 0} || !rsp.Negative() {
		t.Fatalf("-RSP(BIND) %s", rsp)
	}
	hs := adaptiveSession(t, false)
	hs.RespondNegative(Unit{SNF: 1, RH: [3]byte{0x03, 0x90, 0x20}, RU: []byte{0, 4, 0x12, 0xff}}, 0x08890000)
	out := hs.Take()
	if len(out) != 1 || out[0].RH[0] != 0x87 || out[0].RH[1] != 0x90 {
		t.Fatalf("-RSP %v", out)
	}
}

// The repeated vectors of a BIND's tail: X'2B', X'2C' and X'60' once,
// others (two X'0E', for one) as often as they come.
func TestBindTrailingVectorsRepeats(t *testing.T) {
	if _, ok := bindTrailingVectors([]byte{0x0e, 2, 0xf3, 0xc1, 0x0e, 2, 0xf4, 0xc2}); !ok {
		t.Fatal("two X'0E' vectors refused")
	}
	for _, key := range []byte{0x2b, 0x2c, 0x60} {
		if _, ok := bindTrailingVectors([]byte{key, 2, 1, 1, key, 2, 1, 1}); ok {
			t.Fatalf("two X'%02X' vectors accepted", key)
		}
	}
}

// adaptiveSession is the secondary half-session of a BIND offering
// adaptive pacing (window 7) with a response that accepts it, or one that
// declines it when !adaptive.
func adaptiveSession(t *testing.T, adaptive bool) *HalfSession {
	t.Helper()
	bind, _, err := BuildBind(BindParams{Profile: ProfileAS400, PLU: "NETA.LUA", SLU: "NETB.LUB", Window: 7, PCID: [8]byte{1}})
	if err != nil {
		t.Fatal(err)
	}
	rsp := Unit{Expedited: true, RH: [3]byte{0xeb, 0x80, 0}, RU: append([]byte(nil), bind.RU...)}
	if !adaptive {
		rsp.RU[9] &^= 0x80
	}
	hs, err := NewHalfSession(Session{Initiator: PartnerInitiated, Number: 1}, false, bind, rsp)
	if err != nil {
		t.Fatal(err)
	}
	return hs
}

func sendData(hs *HalfSession, n int) {
	for range n {
		hs.Request([3]byte{rhFMD | rhBC | rhEC, rhDR1 | rhERI, 0}, []byte{0, 2})
	}
}

func pacedCount(units []Unit) (requests, paced int) {
	for _, u := range units {
		if u.IsRequest() && !u.Expedited {
			requests++
			if u.RH[1]&rhPI != 0 {
				paced++
			}
		}
	}
	return
}

// Under adaptive pacing the first window is 1 whatever the BIND's windows
// (GA27-3136-20 6.3.20 byte 9 bit 0); a solicited IPM sizes the next.
func TestAdaptivePacingStartsAtOne(t *testing.T) {
	hs := adaptiveSession(t, true)
	sendData(hs, 5)
	if r, p := pacedCount(hs.Take()); r != 1 || p != 1 || hs.Pending() != 4 || !hs.AwaitingPacing() {
		t.Fatalf("first window: %d requests, %d paced, %d held", r, p, hs.Pending())
	}
	if _, err := hs.Receive(Unit{Expedited: true, RH: [3]byte{0x83, 1, 0}, RU: []byte{0, 0, 3}}); err != nil {
		t.Fatal(err)
	}
	if r, p := pacedCount(hs.Take()); r != 3 || p != 1 || hs.Pending() != 1 {
		t.Fatalf("second window: %d requests, %d paced, %d held", r, p, hs.Pending())
	}
	// Without adaptive pacing the BIND's window stands.
	hs = adaptiveSession(t, false)
	sendData(hs, 9)
	if r, _ := pacedCount(hs.Take()); r != 7 {
		t.Fatalf("fixed window: %d requests", r)
	}
}

// An unsolicited IPM withdraws the window and is answered with a reset
// acknowledgment on the normal flow before any request of the new window;
// a next window of 0 waits for a solicited IPM (GA27-3136-20 5.4.2).
func TestUnsolicitedIPM(t *testing.T) {
	hs := adaptiveSession(t, true)
	sendData(hs, 1)
	hs.Take()
	if _, err := hs.Receive(Unit{Expedited: true, RH: [3]byte{0x83, 1, 0}, RU: []byte{0, 0, 8}}); err != nil {
		t.Fatal(err)
	}
	sendData(hs, 2) // two of the window of eight
	hs.Take()
	if _, err := hs.Receive(Unit{Expedited: true, RH: [3]byte{0x83, 1, 0}, RU: []byte{0x60, 0, 0}}); err != nil {
		t.Fatal(err)
	}
	out := hs.Take()
	if len(out) != 1 || out[0].Expedited || out[0].RH != [3]byte{0x83, 1, 0} || !bytes.Equal(out[0].RU, []byte{0x80, 0, 0}) {
		t.Fatalf("reset acknowledgment: %v", out)
	}
	sendData(hs, 2)
	if len(hs.Take()) != 0 || hs.Pending() != 2 || !hs.AwaitingPacing() {
		t.Fatal("sent with no window")
	}
	if _, err := hs.Receive(Unit{Expedited: true, RH: [3]byte{0x83, 1, 0}, RU: []byte{0, 0, 2}}); err != nil {
		t.Fatal(err)
	}
	if r, p := pacedCount(hs.Take()); r != 2 || p != 1 {
		t.Fatalf("after the solicited IPM: %d requests, %d paced", r, p)
	}
	// An unsolicited IPM with a next window grants it at once, after the
	// reset acknowledgment.
	sendData(hs, 3)
	hs.Take()
	if _, err := hs.Receive(Unit{Expedited: true, RH: [3]byte{0x83, 1, 0}, RU: []byte{0x60, 0, 2}}); err != nil {
		t.Fatal(err)
	}
	out = hs.Take()
	if len(out) < 1 || !bytes.Equal(out[0].RU, []byte{0x80, 0, 2}) {
		t.Fatalf("reset acknowledgment first: %v", out)
	}
	if r, p := pacedCount(out[1:]); r != 2 || p != 1 {
		t.Fatalf("new window: %d requests, %d paced", r, p)
	}
}

// Under fixed pacing a pacing response may ride on a normal response; an
// IPR is recognized by its RRI, DR1, DR2 and PI bits alone
// (GA27-3136-20 5.4.1).
func TestPacingOnResponseAndIPRBits(t *testing.T) {
	hs := adaptiveSession(t, false)
	sendData(hs, 9)
	hs.Take()
	if hs.Pending() != 2 {
		t.Fatalf("held %d", hs.Pending())
	}
	if _, err := hs.Receive(Unit{SNF: 1, RH: [3]byte{0x83, 0x81, 0}}); err != nil {
		t.Fatal(err)
	}
	if r, _ := pacedCount(hs.Take()); r != 2 {
		t.Fatalf("PI on +RSP did not open the window: %d", r)
	}
	for _, rh := range [][3]byte{{0x83, 1, 0}, {0x8b, 1, 0}, {0x80, 0x0d, 0x20}} {
		if !(Unit{RH: rh}).IsPacingResponse() {
			t.Errorf("RH % X is an IPR", rh)
		}
	}
	for _, rh := range [][3]byte{{0x03, 1, 0}, {0x83, 0x81, 0}, {0x83, 0x21, 0}, {0x83, 0, 0}} {
		if (Unit{RH: rh}).IsPacingResponse() {
			t.Errorf("RH % X is not an IPR", rh)
		}
	}
}

// A target serving every mode answers a CNOS for any user mode and
// refuses the service modes.
func TestCNOSAnyMode(t *testing.T) {
	accept := CNOSAnyMode(8)
	c, err := accept(CNOS{Service: 2, SessionLimit: 16, SourceWinners: 8, TargetWinners: 8, Mode: "#INTER", ModeWidth: 8})
	if err != nil || c.SessionLimit != 8 || c.SourceWinners != 8 || c.TargetWinners != 0 {
		t.Fatalf("%+v %v", c, err)
	}
	if _, err := accept(CNOS{Service: 2, SessionLimit: 2, Mode: "SNASVCMG"}); !errors.Is(err, ErrCNOSModeNotRecognized) {
		t.Fatalf("SNASVCMG: %v", err)
	}
	if c, err := accept(CNOS{Service: 2, SessionLimit: 2, Mode: ""}); err != nil || c.SessionLimit != 2 {
		t.Fatalf("blank: %+v %v", c, err)
	}
}

// A SNASVCMG BIND refused by UNBIND (an extended BIND's refusal) ends the
// source with the UNBIND's sense and answers it.
func TestSourceCNOSUnbindBeforeResponse(t *testing.T) {
	cnos, err := New5494ControllerCNOS(2)
	if err != nil {
		t.Fatal(err)
	}
	s, bind, err := NewSourceCNOS(Session{Initiator: LocalInitiated, Number: 1}, SourceCNOSParams{LocalLU: "NETA.LUA", PartnerLU: "NETB.LUB", CNOS: cnos, PCID: [8]byte{1}})
	if err != nil {
		t.Fatal(err)
	}
	fq, _ := RequestFQPCID(envelopeUnit(bind))
	unbind := Unit{Expedited: true, SNF: 7, RH: [3]byte{0x6b, 0x80, 0}, RU: append([]byte{0x32, 0xfe, 0x08, 0x35, 0x00, 0x08}, fq...)}
	if err := s.Receive(unbind); err == nil || s.Phase() != SourceFailed {
		t.Fatalf("UNBIND before RSP(BIND): %v %s", err, s.Phase())
	}
	if UnbindSense(unbind) != 0x08350008 {
		t.Fatalf("sense %08x", UnbindSense(unbind))
	}
	out := s.Take()
	if len(out) != 1 || !out[0].IsUnbindResponse() || out[0].SNF != 7 {
		t.Fatalf("RSP(UNBIND): %v", out)
	}
}
