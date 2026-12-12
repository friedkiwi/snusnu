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

// expeditedID is the identifier IBM i puts in the sequence number field of
// expedited-flow requests (SIGNAL): the high-order bit marks an identifier
// rather than a sequence number.
const expeditedID = 0x8000

// HalfSession is one end of a bound LU 6.2 session on a session carrier:
// it numbers normal-flow requests, paces them with the windows the BIND
// exchange negotiated (FixedPacing, carrier-paced), owes the partner its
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
	pacing   *FixedPacing
	unpaced  bool // the send direction is not paced
	adaptive bool // adaptive pacing: a pacing response may size the next window
	sendSNF  uint16
	recvSNF  uint16
	fqpcid   []byte
	held     []Unit
	out      []Unit
	closed   bool
}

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
	send, receive := n.SendWindow, n.ReceiveWindow
	// Under adaptive pacing a zero window means the partner sizes each
	// window in its pacing responses (IBM i grants one request at a time);
	// the carrier hides those sizes, so send one request per window.
	// Without adaptive pacing a zero window leaves the direction unpaced.
	unpaced := false
	if send == 0 {
		send = 1
		unpaced = !n.Adaptive
	}
	if receive == 0 {
		receive = 63
	}
	pacing, err := NewFixedPacing(send, receive)
	if err != nil {
		return nil, err
	}
	pacing.carrierPaced = true
	// BIND byte 10 is the secondary's maximum send RU, byte 11 the
	// primary's (negotiated in the response).
	maxSend := decodeRUSize(response.RU[10])
	if primary {
		maxSend = decodeRUSize(response.RU[11])
	}
	if maxSend == 0 || maxSend > 4096 {
		maxSend = 256
	}
	fq, _ := RequestFQPCID(envelopeUnit(bind))
	return &HalfSession{handle: handle, primary: primary, maxSend: maxSend, pacing: pacing, unpaced: unpaced, adaptive: n.Adaptive, fqpcid: fq}, nil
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
func (h *HalfSession) MaxSendRU() int  { return h.maxSend }
func (h *HalfSession) FQPCID() []byte  { return append([]byte(nil), h.fqpcid...) }
func (h *HalfSession) Closed() bool    { return h.closed }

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
	h.held = append(h.held, Unit{RH: rh, RU: append([]byte(nil), ru...)})
	h.release()
}

func (h *HalfSession) release() {
	for len(h.held) != 0 && !h.closed {
		pi := false
		if !h.unpaced {
			var err error
			pi, err = h.pacing.PrepareSendRequest()
			if err != nil {
				return // window closed until a pacing response
			}
			_ = h.pacing.MarkRequestSent(pi)
		}
		u := h.held[0]
		h.held = h.held[1:]
		h.sendSNF++
		u.SNF = h.sendSNF
		u.RH[1] &^= rhPI
		if pi {
			u.RH[1] |= rhPI
		}
		h.out = append(h.out, u)
	}
}

// Expedited queues an expedited-flow request (SIGNAL); it is not paced.
func (h *HalfSession) Expedited(rh [3]byte, ru []byte) {
	h.out = append(h.out, Unit{Expedited: true, SNF: expeditedID, RH: rh, RU: append([]byte(nil), ru...)})
}

// Respond queues a response to request on its flow with its sequence number.
func (h *HalfSession) Respond(request Unit, rh [3]byte, ru []byte) {
	h.out = append(h.out, Unit{Expedited: request.Expedited, SNF: request.SNF, RH: rh, RU: append([]byte(nil), ru...)})
}

// RespondPositive answers a request that asked for a definite response:
// the response echoes its category and DR bits; DFC and SC responses carry
// the request code.
func (h *HalfSession) RespondPositive(request Unit) {
	rh := [3]byte{rhResponse | request.RH[0]&rhCategory | request.RH[0]&rhFI | rhBC | rhEC, request.RH[1] & (rhDR1 | rhDR2), 0}
	var ru []byte
	if request.RH[0]&rhCategory != rhFMD && len(request.RU) != 0 {
		ru = request.RU[:1]
	}
	h.Respond(request, rh, ru)
}

// RespondNegative answers a request with a negative response and sense.
func (h *HalfSession) RespondNegative(request Unit, sense uint32) {
	rh := [3]byte{rhResponse | request.RH[0]&rhCategory | rhBC | rhEC, request.RH[1]&(rhDR1|rhDR2) | rhERI, 0}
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
	h.closed = true
	h.held = nil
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
	// InboundUnbindResponse: the response to our UNBIND.
	InboundUnbindResponse
)

// Receive takes one unit from the partner. For a normal-flow request it
// queues the pacing response the request asks for and checks the
// sequence number; an UNBIND is answered here.
func (h *HalfSession) Receive(u Unit) (Inbound, error) {
	switch {
	case u.IsPacingResponse():
		if err := h.pacing.ReceiveIPR(); err != nil {
			return 0, fmt.Errorf("%w: unexpected pacing response", ErrHalfSession)
		}
		// A solicited adaptive pacing response names the next window. A
		// carrier that turns pacing responses into credit drops the size,
		// and the window stays as it was.
		if h.adaptive && len(u.RU) == 3 && u.RU[0]&0xc0 == 0 {
			if w := int(u.RU[1]&0x7f)<<8 | int(u.RU[2]); w > 0 {
				h.pacing.sendWindow = byte(min(w, 63))
			}
		}
		h.release()
		return InboundPacing, nil
	case u.IsUnbindRequest():
		h.out = append(h.out, Unit{Expedited: true, SNF: u.SNF, RH: [3]byte{0xeb, 0x80, 0}, RU: []byte{0x32}})
		h.closed = true
		h.held = nil
		return InboundUnbind, nil
	case !u.IsRequest() && len(u.RU) != 0 && (u.RU[0] == 0x32 || u.Negative() && u.RU[len(u.RU)-1] == 0x32):
		h.closed = true
		return InboundUnbindResponse, nil
	case !u.IsRequest():
		return InboundResponse, nil
	case u.Expedited:
		return InboundExpedited, nil
	}
	if u.SNF != h.recvSNF+1 {
		return 0, fmt.Errorf("%w: sequence %d after %d", ErrHalfSession, u.SNF, h.recvSNF)
	}
	h.recvSNF = u.SNF
	if err := h.pacing.ReceiveRequest(u.RH[1]&rhPI != 0); err != nil {
		return 0, err
	}
	if h.pacing.GrantPending() {
		_ = h.pacing.GrantReceiveWindow()
		h.out = append(h.out, Unit{RH: [3]byte{0x83, 1, 0}})
	}
	return InboundRequest, nil
}
