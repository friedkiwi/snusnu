package lu62

import (
	"bytes"
	"errors"
)

var ErrPacing = errors.New("invalid fixed SNA pacing")

const (
	bindAdaptivePacing = 0x80
	bindPacingWindow   = 0x3f
)

// NegotiatedPacing is the one-stage session pacing a BIND request and its
// positive response select, seen from one session end. IBM SNA Formats: BIND
// bytes 8 and 12 carry the secondary's and the primary's send windows in
// bits 2-7 (bytes 9 and 13 their receive windows); byte 9 bit 0 offers
// adaptive pacing, selected when both the request and the response set it.
// The response's send windows are the negotiated ones. Window zero leaves
// that direction unpaced.
type NegotiatedPacing struct {
	SendWindow, ReceiveWindow byte
	Adaptive                  bool
}

// NegotiateBindPacing reads the negotiated pacing from a BIND request RU and
// its positive response RU, for the primary end when localPrimary is set and
// for the secondary end otherwise.
func NegotiateBindPacing(requestRU, responseRU []byte, localPrimary bool) (NegotiatedPacing, error) {
	if len(requestRU) < 14 || len(responseRU) < 14 || requestRU[0] != 0x31 || responseRU[0] != 0x31 {
		return NegotiatedPacing{}, ErrPacing
	}
	toSecondary, toPrimary := responseRU[12]&bindPacingWindow, responseRU[8]&bindPacingWindow
	n := NegotiatedPacing{SendWindow: toPrimary, ReceiveWindow: toSecondary,
		Adaptive: requestRU[9]&bindAdaptivePacing != 0 && responseRU[9]&bindAdaptivePacing != 0}
	if localPrimary {
		n.SendWindow, n.ReceiveWindow = toSecondary, toPrimary
	}
	return n, nil
}

// IsPacingResponse recognizes the empty form and the three-byte pacing
// parameters observed from V4R4. Session code validates the FID2 addresses.
func IsPacingResponse(data []byte) bool {
	return len(data) == 9 && bytes.Equal(data[6:], []byte{0x83, 1, 0}) ||
		len(data) == 12 && bytes.Equal(data[6:11], []byte{0x83, 1, 0, 0, 0}) && (data[11] == 3 || data[11] == 6)
}

// fixedPacing is a HalfSession's one-stage session pacing. Sending, the
// first request of each window carries the pacing indicator and the next
// window opens with the partner's pacing response. Receiving, it follows
// the SessionV1 contract: the partner's pacing indicator arrives as it was
// sent, and one pacing response is owed for each request that carries it.
// A request without it is accepted, because a carrier without session
// pacing (TCP62) delivers none; the carrier and the circuit's byte credit
// bound what arrives.
type fixedPacing struct {
	sendWindow                       byte
	sendLeft                         byte
	sendFirst                        bool
	awaiting, nextSend, grantPending bool
	pendingSend, pendingPI           bool
}

func newFixedPacing(sendWindow byte) (*fixedPacing, error) {
	if sendWindow < 1 || sendWindow > 63 {
		return nil, ErrPacing
	}
	return &fixedPacing{sendWindow: sendWindow, sendLeft: sendWindow, sendFirst: true}, nil
}

// PrepareSendRequest selects the PI bit without consuming pacing credit;
// MarkRequestSent commits it.
func (p *fixedPacing) PrepareSendRequest() (bool, error) {
	if p.pendingSend || p.sendLeft == 0 && !p.nextSend {
		return false, ErrPacing
	}
	p.pendingPI = p.sendFirst || p.sendLeft == 0
	p.pendingSend = true
	return p.pendingPI, nil
}

func (p *fixedPacing) MarkRequestSent(pi bool) error {
	if !p.pendingSend || pi != p.pendingPI {
		return ErrPacing
	}
	if p.sendLeft == 0 {
		p.nextSend, p.sendLeft = false, p.sendWindow
	}
	p.pendingSend = false
	p.sendFirst = false
	p.sendLeft--
	if pi {
		p.awaiting = true
	}
	return nil
}

func (p *fixedPacing) ReceiveIPR() error {
	if !p.awaiting || p.nextSend {
		return ErrPacing
	}
	p.awaiting, p.nextSend = false, true
	return nil
}

func (p *fixedPacing) ReceiveRequest(pi bool) error {
	if pi {
		if p.grantPending {
			return ErrPacing
		}
		p.grantPending = true
	}
	return nil
}

func (p *fixedPacing) GrantReceiveWindow() error {
	if !p.grantPending {
		return ErrPacing
	}
	p.grantPending = false
	return nil
}

func (p *fixedPacing) GrantPending() bool  { return p.grantPending }
func (p *fixedPacing) SendRemaining() byte { return p.sendLeft }
