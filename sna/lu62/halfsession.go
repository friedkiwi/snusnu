package lu62

import (
	"errors"
	"fmt"
)

// ErrHalfSession reports a unit that is invalid on a bound session.
var ErrHalfSession = errors.New("invalid unit on LU 6.2 half-session")

// RH byte 0 bits.
const (
	rhResponse = 0x80
	rhCategory = 0x60 // 00 FMD, 20 NC, 40 DFC, 60 SC
	rhFMD      = 0x00
	rhDFC      = 0x40
	rhSC       = 0x60
	rhFI       = 0x08
	rhSDI      = 0x04
	rhBC       = 0x02
	rhEC       = 0x01
)

// RH byte 1 bits (requests unless noted).
const (
	rhDR1  = 0x80
	rhDR2  = 0x20
	rhERI  = 0x10 // exception response; on a response: negative
	rhRLWI = 0x08
	rhQRI  = 0x04
	rhPI   = 0x01
)

// RH byte 2 bits (requests).
const (
	rhBBI  = 0x80
	rhEBI  = 0x40
	rhCDI  = 0x20
	rhCSI  = 0x08
	rhEDI  = 0x04
	rhPDI  = 0x02
	rhCEBI = 0x01
)

// firstBracket is the bracket identifier of a session's first bracket,
// whose begin bracket is implied rather than sent (SNA Formats, FID2 SNF).
const firstBracket = 0x8000

// HalfSession is one end of a bound LU 6.2 session on a session carrier:
// it numbers normal-flow requests, paces them with the windows the BIND
// exchange negotiated (fixedPacing, carrier-paced), owes the partner its
// pacing responses, and checks the partner's sequence numbers. It knows
// nothing about conversations; Conversation builds on it.
//
// Units to send collect in an output queue that Take drains. A normal-flow
// request sent while the pacing window is closed waits there, in order,
// until the partner's pacing response opens it.
type HalfSession struct {
	handle   Session
	primary  bool
	maxSend  int
	pacing   *fixedPacing
	unpaced  bool // the send direction is not paced
	adaptive bool // adaptive pacing: a pacing response may size the next window
	sendSNF  uint16
	recvSNF  uint16
	bracket  uint16 // identifier of the current bracket; see bracketOf
	fqpcid   []byte
	form     HalfSessionForm
	held     []heldRequest
	out      []Unit
	closed   bool
	unbound  bool // this end sent UNBIND
}

// heldRequest is a normal-flow request waiting to be numbered and sent.
type heldRequest struct {
	unit    Unit
	unpaced bool // never carries the pacing indicator (RequestUnpaced)
}

// HalfSessionForm selects conventions other than the architected defaults,
// for partners whose captured behaviour needs them. The zero form is the
// default: requests paced by the BIND windows, own sequence numbers, and
// the partner's sequence numbers checked.
type HalfSessionForm struct {
	// PaceEveryRequest sets the pacing indicator on every normal-flow
	// request, whatever the BIND windows, except those sent with
	// RequestUnpaced. The partner's pacing responses are accepted at any
	// time and never hold a request back. The IBM 5494 paces its SNASVCMG
	// and QRMTWSC sessions this way; IBM i answers each paced request with
	// a pacing response.
	PaceEveryRequest bool
	// EchoSequence numbers each normal-flow request with the sequence
	// number of the partner's last normal-flow request instead of this
	// end's own count. V5R4 accepts it on the 5494 device session, where
	// every request this end sends answers one of the host's.
	EchoSequence bool
	// IgnoreSequence accepts the partner's normal-flow requests whatever
	// their sequence numbers.
	IgnoreSequence bool
	// ExpeditedPacing sends this end's isolated pacing responses on the
	// expedited flow. The captured target-side SNASVCMG and APING sessions
	// (V4R4 and V5R4 over LLC) carry them there; IBM i sends its own on
	// either flow.
	ExpeditedPacing bool
	// MaxSendRU, when nonzero, replaces the negotiated maximum send RU
	// size: the largest RU the carrier's frame holds, where the BIND allows
	// more or names a size above 4096.
	MaxSendRU int
}

// SetForm selects the half-session's conventions; see HalfSessionForm.
func (h *HalfSession) SetForm(f HalfSessionForm) { h.form = f }

// NewHalfSession starts the half-session of a positively answered BIND.
// primary says this end sent the BIND. Both units are the reduced BIND
// request and its positive response.
func NewHalfSession(handle Session, primary bool, bind, response Unit) (*HalfSession, error) {
	if !bind.IsBindRequest() || !response.IsBindResponse() || response.Negative() || len(response.RU) < 14 {
		return nil, ErrHalfSession
	}
	n, err := NegotiateBindPacing(bind.RU, response.RU, primary)
	if err != nil {
		return nil, err
	}
	send := n.SendWindow
	// Each adaptive pacing partner starts its send window at 1 (GA27-3136-20
	// 6.3.20 byte 9 bit 0; SC31-6808-02 3.5.11.2): the BIND's values are
	// only preferred minimums for the IPMs. Later windows are sized by the
	// partner's solicited IPMs; a carrier that turns pacing responses into
	// credit drops the sizes, and the window stays 1. Without adaptive
	// pacing a zero window leaves the direction unpaced.
	unpaced := false
	switch {
	case n.Adaptive:
		send = 1
	case send == 0:
		send, unpaced = 1, true
	}
	pacing, err := newFixedPacing(send)
	if err != nil {
		return nil, err
	}
	// BIND byte 10 is the secondary's maximum send RU, byte 11 the
	// primary's (negotiated in the response).
	maxSend := decodeRUSize(response.RU[10])
	if primary {
		maxSend = decodeRUSize(response.RU[11])
	}
	switch {
	case maxSend == 0:
		maxSend = 256
	case maxSend > 4096:
		// A partner that takes 32768-byte RUs takes 4096; larger buffers
		// would gain nothing.
		maxSend = 4096
	}
	fq, _ := RequestFQPCID(envelopeUnit(bind))
	return &HalfSession{handle: handle, primary: primary, maxSend: maxSend, pacing: pacing, unpaced: unpaced, adaptive: n.Adaptive, fqpcid: fq, bracket: firstBracket}, nil
}

// decodeRUSize decodes X'ab' = a*2**b; zero means no limit was given.
func decodeRUSize(b byte) int {
	if b&0x80 == 0 {
		return 0
	}
	return int(b>>4) << (b & 0x0f)
}

func (h *HalfSession) Handle() Session { return h.handle }
func (h *HalfSession) Primary() bool   { return h.primary }
func (h *HalfSession) FQPCID() []byte  { return append([]byte(nil), h.fqpcid...) }
func (h *HalfSession) Closed() bool    { return h.closed }

// MaxSendRU is the largest RU this end sends: the BIND's maximum, lowered
// to the form's MaxSendRU (a carrier's limit) when that is smaller. The
// partner never receives an RU larger than its BIND allows.
func (h *HalfSession) MaxSendRU() int {
	if h.form.MaxSendRU > 0 {
		return min(h.form.MaxSendRU, h.maxSend)
	}
	return h.maxSend
}

// LastSent returns the sequence number of the last normal-flow request
// sent, zero before the first.
func (h *HalfSession) LastSent() uint16 { return h.sendSNF }

// Take returns the units to send, in order, and empties the queue.
func (h *HalfSession) Take() []Unit {
	out := h.out
	h.out = nil
	return out
}

// Pending reports normal-flow requests held for the pacing window.
func (h *HalfSession) Pending() int { return len(h.held) }

// Request queues one normal-flow request. Its sequence number and pacing
// indicator are assigned when it is sent.
func (h *HalfSession) Request(rh [3]byte, ru []byte) {
	h.held = append(h.held, heldRequest{unit: Unit{RH: rh, RU: append([]byte(nil), ru...)}})
	h.release()
}

// RequestUnpaced queues one normal-flow request that never carries the
// pacing indicator. Under PaceEveryRequest it is the exception the
// partner's convention calls for; otherwise it is the same as Request.
func (h *HalfSession) RequestUnpaced(rh [3]byte, ru []byte) {
	h.held = append(h.held, heldRequest{unit: Unit{RH: rh, RU: append([]byte(nil), ru...)}, unpaced: true})
	h.release()
}

func (h *HalfSession) release() {
	for len(h.held) != 0 && !h.closed {
		pi := false
		switch {
		case h.form.PaceEveryRequest:
			pi = !h.held[0].unpaced
		case !h.unpaced:
			var err error
			pi, err = h.pacing.PrepareSendRequest()
			if err != nil {
				return // window closed until a pacing response
			}
			_ = h.pacing.MarkRequestSent(pi)
		}
		u := h.held[0].unit
		h.held = h.held[1:]
		if h.form.EchoSequence {
			h.sendSNF = h.recvSNF
		} else {
			h.sendSNF++
		}
		u.SNF = h.sendSNF
		if u.RH[2]&rhBBI != 0 {
			h.bracket = bracketOf(u.SNF, h.primary)
		}
		u.RH[1] &^= rhPI
		if pi {
			u.RH[1] |= rhPI
		}
		h.out = append(h.out, u)
	}
}

// PacingResponse queues an isolated pacing response the partner did not
// ask for. The 5494 sends one after the CNOS reply on its source SNASVCMG
// session, although that reply carries no pacing indicator.
func (h *HalfSession) PacingResponse() {
	h.out = append(h.out, h.pacingResponse())
}

// pacingResponse is an isolated pacing response on the form's flow.
func (h *HalfSession) pacingResponse() Unit {
	return Unit{Expedited: h.form.ExpeditedPacing, RH: [3]byte{0x83, 1, 0}}
}

// Expedited queues an expedited-flow request; it is not paced. Between
// LU 6.2s a SIGNAL carries the current bracket identifier; other
// expedited requests carry the same value as an identifier.
func (h *HalfSession) Expedited(rh [3]byte, ru []byte) {
	h.out = append(h.out, Unit{Expedited: true, SNF: h.bracket, RH: rh, RU: append([]byte(nil), ru...)})
}

// Respond queues a response to request on its flow. Following the FID2
// sequence number rules between LU 6.2s, a response to a normal-flow FMD
// or LUSTAT request carries the current bracket identifier; any other
// response echoes the request's sequence number.
func (h *HalfSession) Respond(request Unit, rh [3]byte, ru []byte) {
	snf := request.SNF
	if bracketed(request) {
		snf = h.bracket
	}
	h.out = append(h.out, Unit{Expedited: request.Expedited, SNF: snf, RH: rh, RU: append([]byte(nil), ru...)})
}

// bracketOf is the identifier of a bracket begun by a request numbered snf:
// its low-order 15 bits, with the high-order bit set when the primary
// half-session began it.
func bracketOf(snf uint16, primary bool) uint16 {
	id := snf & 0x7fff
	if primary {
		id |= 0x8000
	}
	return id
}

// bracketed reports whether a response to request carries the bracket
// identifier rather than the request's sequence number: normal-flow FMD
// requests and LUSTAT.
func bracketed(request Unit) bool {
	if request.Expedited || !request.IsRequest() {
		return false
	}
	switch request.RH[0] & rhCategory {
	case rhFMD:
		return true
	case rhDFC:
		return len(request.RU) != 0 && request.RU[0] == 0x04
	}
	return false
}

// RespondPositive answers a request that asked for a definite response:
// the response echoes its category and DR bits; DFC and SC responses carry
// the request code.
func (h *HalfSession) RespondPositive(request Unit) {
	var ru []byte
	if request.RH[0]&rhCategory != rhFMD && len(request.RU) != 0 {
		ru = request.RU[:1]
	}
	h.Respond(request, positiveRH(request), ru)
}

// positiveRH is the RH of a positive response to request. A response to
// an FMD request has the format indicator off, whether or not the request
// began with an FMH: the System/36 unbinds (sense X'400F') when it is on.
// A DFC or session control response begins with the request code and has
// it on.
func positiveRH(request Unit) [3]byte {
	rh := [3]byte{rhResponse | request.RH[0]&rhCategory | rhBC | rhEC, request.RH[1] & (rhDR1 | rhDR2), 0}
	if request.RH[0]&rhCategory != rhFMD {
		rh[0] |= request.RH[0] & rhFI
	}
	return rh
}

// RespondNegative answers a request with a negative response and sense;
// the sense data included indicator is set.
func (h *HalfSession) RespondNegative(request Unit, sense uint32) {
	rh := [3]byte{rhResponse | request.RH[0]&rhCategory | rhSDI | rhBC | rhEC, request.RH[1]&(rhDR1|rhDR2) | rhERI, 0}
	if request.RH[0]&rhCategory != rhFMD {
		rh[0] |= rhFI
	}
	ru := []byte{byte(sense >> 24), byte(sense >> 16), byte(sense >> 8), byte(sense)}
	if request.RH[0]&rhCategory != rhFMD && len(request.RU) != 0 {
		ru = append(ru, request.RU[0])
	}
	h.Respond(request, rh, ru)
}

// Unbind queues UNBIND (normal end) for this session.
func (h *HalfSession) Unbind() {
	h.out = append(h.out, UnbindRequest(h.fqpcid))
	h.closed, h.unbound = true, true
	h.held = nil
}

// receiveIPM takes an adaptive-pacing IPM (GA27-3136-20 5.4.2): byte 0
// bits 0-1 the type, bytes 1-2 the next window in bits 1-15. A solicited
// IPM opens the next window with its size. An unsolicited one withdraws
// the windows granted so far and is answered with a reset acknowledgment
// (type 10, the next window echoed) on the normal flow, ahead of any
// request of the new window. A reset acknowledgment answers an unsolicited
// IPM, which this end never sends: it is ignored.
func (h *HalfSession) receiveIPM(u Unit) (Inbound, error) {
	window := int(u.RU[1]&0x7f)<<8 | int(u.RU[2])
	switch u.RU[0] & 0xc0 {
	case 0x00:
		h.pacing.receiveSolicited(window)
	case 0x40:
		h.pacing.reset(window)
		h.out = append(h.out, Unit{RH: [3]byte{0x83, 1, 0}, RU: []byte{0x80, u.RU[1] & 0x7f, u.RU[2]}})
	case 0x80:
		return InboundPacing, nil
	default:
		// X'10010003': IPM format error.
		return 0, fmt.Errorf("%w: IPM type %02x", ErrHalfSession, u.RU[0])
	}
	h.release()
	return InboundPacing, nil
}

// AwaitingPacing reports that this end waits for a pacing response to open
// its next send window. A carrier that turns pacing responses into credit
// may deliver more than the session asked for; a caller passes only those
// that open a window.
func (h *HalfSession) AwaitingPacing() bool {
	return !h.unpaced && !h.form.PaceEveryRequest && h.pacing.awaiting && !h.pacing.nextSend
}

// Inbound classifies one received unit.
type Inbound uint8

const (
	// InboundRequest: a normal-flow request (FMD or DFC), in sequence.
	InboundRequest Inbound = iota + 1
	// InboundExpedited: an expedited-flow request other than UNBIND.
	InboundExpedited
	// InboundResponse: a response to one of our requests.
	InboundResponse
	// InboundPacing: an isolated pacing response; nothing for the caller.
	InboundPacing
	// InboundUnbind: the partner's UNBIND, already answered.
	InboundUnbind
	// InboundUnbindResponse: the response to our UNBIND (any response
	// naming UNBIND after this end sent one).
	InboundUnbindResponse
)

// Receive takes one unit from the partner. For a normal-flow request it
// queues the pacing response the request asks for and checks the
// sequence number; an UNBIND is answered here.
func (h *HalfSession) Receive(u Unit) (Inbound, error) {
	switch {
	case u.IsPacingResponse() && h.form.PaceEveryRequest:
		return InboundPacing, nil
	case u.IsPacingResponse() && h.adaptive && len(u.RU) == 3:
		return h.receiveIPM(u)
	case u.IsPacingResponse():
		if err := h.pacing.ReceiveIPR(); err != nil {
			return 0, fmt.Errorf("%w: unexpected pacing response", ErrHalfSession)
		}
		h.release()
		return InboundPacing, nil
	case u.IsUnbindRequest():
		h.out = append(h.out, UnbindResponse(u))
		h.closed = true
		h.held = nil
		return InboundUnbind, nil
	case h.unbound && !u.IsRequest() && len(u.RU) != 0 && (u.RU[0] == 0x32 || u.Negative() && u.RU[len(u.RU)-1] == 0x32):
		h.closed = true
		return InboundUnbindResponse, nil
	case !u.IsRequest():
		// A pacing response may ride on a normal response (PI set on it)
		// under fixed pacing.
		if u.RH[1]&rhPI != 0 && !h.adaptive && !h.unpaced && !h.form.PaceEveryRequest {
			if err := h.pacing.ReceiveIPR(); err != nil {
				return 0, fmt.Errorf("%w: unexpected pacing response on %s", ErrHalfSession, u)
			}
			h.release()
		}
		return InboundResponse, nil
	case u.Expedited:
		return InboundExpedited, nil
	}
	if u.SNF != h.recvSNF+1 && !h.form.IgnoreSequence {
		return 0, fmt.Errorf("%w: sequence %d after %d", ErrHalfSession, u.SNF, h.recvSNF)
	}
	h.recvSNF = u.SNF
	if u.RH[2]&rhBBI != 0 {
		h.bracket = bracketOf(u.SNF, !h.primary)
	}
	if err := h.pacing.ReceiveRequest(u.RH[1]&rhPI != 0); err != nil {
		return 0, err
	}
	if h.pacing.GrantPending() {
		_ = h.pacing.GrantReceiveWindow()
		h.out = append(h.out, h.pacingResponse())
	}
	return InboundRequest, nil
}
