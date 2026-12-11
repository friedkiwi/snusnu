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

// newBindPacing paces one session end with the windows its BIND exchange
// negotiated. Both sides of a bound session pace with those windows whether
// the exchange chose fixed or adaptive pacing: an adaptive window only
// changes through IPMs, and a SessionV1 carrier answers each solicited IPM
// with the negotiated window. carrierPaced selects ReceiveRequest's SessionV1
// form (see FixedPacing).
func newBindPacing(requestPIU, responsePIU []byte, localPrimary, carrierPaced bool) (*FixedPacing, error) {
	if len(requestPIU) < 9 || len(responsePIU) < 9 {
		return nil, ErrPacing
	}
	n, err := NegotiateBindPacing(requestPIU[9:], responsePIU[9:], localPrimary)
	if err != nil {
		return nil, err
	}
	p, err := NewFixedPacing(n.SendWindow, n.ReceiveWindow)
	if err != nil {
		return nil, err
	}
	p.carrierPaced = carrierPaced
	return p, nil
}

// IsPacingResponse recognizes the empty form and the three-byte pacing
// parameters observed from V4R4. Session code validates the FID2 addresses.
func IsPacingResponse(data []byte) bool {
	return len(data) == 9 && bytes.Equal(data[6:], []byte{0x83, 1, 0}) ||
		len(data) == 12 && bytes.Equal(data[6:11], []byte{0x83, 1, 0, 0, 0}) && (data[11] == 3 || data[11] == 6)
}

// FixedPacing tracks one-stage session pacing in both directions. The caller
// validates FID2 addresses and commits grants only after transport egress.
//
// A carrier-paced session (a SessionV1 circuit) receives as the SessionV1
// contract says: the partner's pacing indicator arrives as it was sent, and
// one pacing response is owed for each request that carries it. A request
// without it is accepted, because a carrier without session pacing (TCP62)
// delivers none; the carrier and the circuit's byte credit bound what
// arrives. Sending is paced the same way in both forms.
type FixedPacing struct {
	carrierPaced                                  bool
	sendWindow, receiveWindow                     byte
	sendLeft, receiveLeft                         byte
	sendFirst, receiveFirst                       bool
	awaiting, nextSend, grantPending, nextReceive bool
	pendingSend, pendingPI                        bool
}

func NewFixedPacing(sendWindow, receiveWindow byte) (*FixedPacing, error) {
	if sendWindow < 1 || sendWindow > 63 || receiveWindow < 1 || receiveWindow > 63 {
		return nil, ErrPacing
	}
	return &FixedPacing{sendWindow: sendWindow, receiveWindow: receiveWindow, sendLeft: sendWindow, receiveLeft: receiveWindow, sendFirst: true, receiveFirst: true}, nil
}

// PrepareSendRequest selects the PI bit without consuming pacing credit.
// MarkRequestSent follows a successful transport send of that request.
func (p *FixedPacing) PrepareSendRequest() (bool, error) {
	if p.pendingSend || p.sendLeft == 0 && !p.nextSend {
		return false, ErrPacing
	}
	p.pendingPI = p.sendFirst || p.sendLeft == 0
	p.pendingSend = true
	return p.pendingPI, nil
}

func (p *FixedPacing) MarkRequestSent(pi bool) error {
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

func (p *FixedPacing) CancelPreparedRequest() {
	p.pendingSend = false
}

func (p *FixedPacing) ReceiveIPR() error {
	if !p.awaiting || p.nextSend {
		return ErrPacing
	}
	p.awaiting, p.nextSend = false, true
	return nil
}

func (p *FixedPacing) ReceiveRequest(pi bool) error {
	if p.carrierPaced {
		if pi {
			if p.grantPending {
				return ErrPacing
			}
			p.grantPending = true
		}
		return nil
	}
	next := p.receiveLeft == 0
	if next && !p.nextReceive {
		return ErrPacing
	}
	first := next || p.receiveFirst
	if first != pi {
		return ErrPacing
	}
	if next {
		p.nextReceive, p.receiveLeft = false, p.receiveWindow
	}
	p.receiveFirst = false
	p.receiveLeft--
	if pi {
		p.grantPending = true
	}
	return nil
}

func (p *FixedPacing) GrantReceiveWindow() error {
	if p.carrierPaced {
		if !p.grantPending {
			return ErrPacing
		}
		p.grantPending = false
		return nil
	}
	if !p.grantPending || p.nextReceive {
		return ErrPacing
	}
	p.grantPending, p.nextReceive = false, true
	return nil
}

func (p *FixedPacing) GrantPending() bool     { return p.grantPending }
func (p *FixedPacing) SendRemaining() byte    { return p.sendLeft }
func (p *FixedPacing) ReceiveRemaining() byte { return p.receiveLeft }
