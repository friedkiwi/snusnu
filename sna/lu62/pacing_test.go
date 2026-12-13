package lu62

import "testing"

func TestPacingResponseForms(t *testing.T) {
	for _, data := range [][]byte{
		{0x2f, 0, 2, 1, 0, 0, 0x83, 1, 0},
		{0x2f, 0, 2, 1, 0, 0, 0x83, 1, 0, 0, 0, 3},
		{0x2f, 0, 2, 1, 0, 0, 0x83, 1, 0, 0, 0, 6},
		// Other next-window sizes and IPM types: their values vary.
		{0x2f, 0, 2, 1, 0, 0, 0x83, 1, 0, 0, 0, 7},
		{0x2f, 0, 2, 1, 0, 0, 0x83, 1, 0, 0, 0x7f, 0xff},
		{0x2f, 0, 2, 1, 0, 0, 0x83, 1, 0, 0x80, 0, 0},
	} {
		if !IsPacingResponse(data) {
			t.Fatalf("rejected observed pacing response: %x", data)
		}
	}
	for _, data := range [][]byte{
		{0x2f, 0, 2, 1, 0, 0, 0x83, 1},
		{0x2f, 0, 2, 1, 0, 0, 0x83, 1, 0, 0, 0},
		{0x2f, 0, 2, 1, 0, 0, 0x83, 0x81, 0, 0, 0, 3}, // a definite response
	} {
		if IsPacingResponse(data) {
			t.Fatalf("accepted malformed pacing response: %x", data)
		}
	}
}

func TestFixedPacingSendWindows(t *testing.T) {
	p, err := newFixedPacing(3)
	if err != nil {
		t.Fatal(err)
	}
	pi, err := p.PrepareSendRequest()
	if err != nil || !pi {
		t.Fatalf("first send PI: %v %v", pi, err)
	}
	if p.SendRemaining() != 3 || p.ReceiveIPR() == nil {
		t.Fatal("uncommitted request consumed credit")
	}
	if err := p.MarkRequestSent(pi); err != nil {
		t.Fatal(err)
	}
	if err := p.ReceiveIPR(); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		pi, err = p.PrepareSendRequest()
		if err != nil || pi {
			t.Fatalf("send %d: %v %v", i, pi, err)
		}
		if err := p.MarkRequestSent(pi); err != nil {
			t.Fatal(err)
		}
	}
	pi, err = p.PrepareSendRequest()
	if err != nil || !pi {
		t.Fatalf("next window: %v %v", pi, err)
	}
	if err := p.MarkRequestSent(false); err == nil || p.SendRemaining() != 0 {
		t.Fatal("mismatched PI committed")
	}
	if err := p.MarkRequestSent(pi); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		if pi, err := p.PrepareSendRequest(); err != nil || pi || p.MarkRequestSent(pi) != nil {
			t.Fatalf("window send %d: %v %v", i, pi, err)
		}
	}
	if _, err := p.PrepareSendRequest(); err == nil {
		t.Fatal("sent past the window before its pacing response")
	}
}

func TestNegotiateBindPacingReadsTheResponseWindows(t *testing.T) {
	// The live LLC APING BIND offers adaptive windows of three; the
	// concentrator's response selects fixed pacing, receive 1 and send 3.
	request := []byte{0x31, 0, 0x13, 7, 0xb0, 0xb0, 0x51, 0x33, 3, 0x83, 0xc7, 0xc7, 0x83, 3}
	response := []byte{0x31, 0, 0x13, 7, 0xb0, 0xb0, 0x51, 0x33, 3, 1, 0xc7, 0xc7, 0x81, 3}
	got, err := NegotiateBindPacing(request, response, false)
	if err != nil || got != (NegotiatedPacing{SendWindow: 3, ReceiveWindow: 1}) {
		t.Fatalf("secondary: %+v %v", got, err)
	}
	if got, _ := NegotiateBindPacing(request, response, true); got != (NegotiatedPacing{SendWindow: 1, ReceiveWindow: 3}) {
		t.Fatalf("primary: %+v", got)
	}
	adaptive := append([]byte(nil), response...)
	adaptive[9] = 0x81
	if got, _ := NegotiateBindPacing(request, adaptive, false); !got.Adaptive || got.SendWindow != 3 || got.ReceiveWindow != 1 {
		t.Fatalf("adaptive: %+v", got)
	}
	if _, err := NegotiateBindPacing(request[:13], response, false); err == nil {
		t.Fatal("short BIND accepted")
	}
}

func TestCarrierPacedReceiveOwesOneGrantPerIndicator(t *testing.T) {
	p, err := newFixedPacing(3)
	if err != nil {
		t.Fatal(err)
	}
	// Without the indicator nothing is owed, however many arrive.
	for i := 0; i < 3; i++ {
		if err := p.ReceiveRequest(false); err != nil || p.GrantPending() {
			t.Fatalf("unpaced request %d: %v", i, err)
		}
	}
	if err := p.GrantReceiveWindow(); err == nil {
		t.Fatal("grant without a paced request")
	}
	if err := p.ReceiveRequest(true); err != nil || !p.GrantPending() {
		t.Fatalf("paced request: %v", err)
	}
	if err := p.ReceiveRequest(true); err == nil {
		t.Fatal("second paced request before the grant")
	}
	if err := p.GrantReceiveWindow(); err != nil || p.GrantPending() {
		t.Fatalf("grant: %v", err)
	}
}
