package rws

import (
	"bytes"
	"errors"
	"fmt"

	"github.com/friedkiwi/snusnu/sna/lu62"
)

// Initiator says which side sent the BIND that started a session.
type Initiator uint8

const (
	// PartnerInitiated sessions were bound by IBM i: its SNASVCMG
	// sessions (STRMOD, ENDMOD) and the QRMTWSC device session. The carrier
	// adapter numbers them; a new number starts with the partner's BIND.
	PartnerInitiated Initiator = iota + 1
	// LocalInitiated sessions were bound by this controller: its source
	// SNASVCMG session and the QRMTWSC controller session. The controller
	// numbers them in the Output that opens them.
	LocalInitiated
)

func (i Initiator) String() string {
	switch i {
	case PartnerInitiated:
		return "partner"
	case LocalInitiated:
		return "local"
	}
	return fmt.Sprintf("initiator-%d", i)
}

// Session is an opaque handle for one LU-LU session. Numbers of the two
// initiators are independent, so a carrier can number the sessions IBM i
// binds while the controller numbers its own. The zero Session is invalid.
type Session struct {
	Initiator Initiator
	Number    uint32
}

func (s Session) Valid() bool {
	return s.Initiator == PartnerInitiated || s.Initiator == LocalInitiated
}

func (s Session) String() string { return fmt.Sprintf("%s/%d", s.Initiator, s.Number) }

// Unit is one reduced SNA unit of a session: the two-byte sequence number
// (SNF), the three-byte RH and the RU. Expedited selects the expedited flow
// (BIND, UNBIND, SIGNAL and their responses; IBM i also sends some isolated
// pacing responses there). Addresses are not part of a Unit: the session
// handle replaces them.
//
// Every request and response travels as a Unit, including isolated pacing
// responses (RH 83 01 00): a session carrier that conveys pacing as a credit
// event translates them (IsPacingResponse).
type Unit struct {
	Expedited bool
	SNF       uint16
	RH        [3]byte
	RU        []byte
}

// ErrReducedUnit reports a reduced unit shorter than SNF and RH.
var ErrReducedUnit = errors.New("invalid reduced SNA unit")

// ParseReducedUnit decodes SNF(2), RH(3), then RU, the form carried by a
// session circuit. The RU is copied.
func ParseReducedUnit(reduced []byte, expedited bool) (Unit, error) {
	if len(reduced) < 5 {
		return Unit{}, ErrReducedUnit
	}
	return Unit{Expedited: expedited, SNF: uint16(reduced[0])<<8 | uint16(reduced[1]),
		RH: [3]byte{reduced[2], reduced[3], reduced[4]}, RU: append([]byte(nil), reduced[5:]...)}, nil
}

// Reduced encodes SNF(2), RH(3), then RU.
func (u Unit) Reduced() []byte {
	out := make([]byte, 5+len(u.RU))
	out[0], out[1] = byte(u.SNF>>8), byte(u.SNF)
	copy(out[2:5], u.RH[:])
	copy(out[5:], u.RU)
	return out
}

func (u Unit) String() string {
	ru := u.RU
	if len(ru) > 24 {
		ru = ru[:24]
	}
	flow := "normal"
	if u.Expedited {
		flow = "expedited"
	}
	return fmt.Sprintf("%s snf=%04x rh=%x ru[%d]=%x", flow, u.SNF, u.RH, len(u.RU), ru)
}

// IsRequest reports a request; otherwise the unit is a response.
func (u Unit) IsRequest() bool { return u.RH[0]&0x80 == 0 }

// IsBindRequest reports a BIND request.
func (u Unit) IsBindRequest() bool {
	return u.RH[0]&0xe0 == 0x60 && len(u.RU) > 0 && u.RU[0] == 0x31
}

// IsBindResponse reports a response to BIND; Negative tells which kind.
func (u Unit) IsBindResponse() bool {
	return u.RH[0]&0xe0 == 0xe0 && len(u.RU) > 0 && (u.RU[0] == 0x31 || u.RH[1]&0x10 != 0)
}

// IsUnbindRequest reports an UNBIND request.
func (u Unit) IsUnbindRequest() bool {
	return u.RH[0]&0xe0 == 0x60 && len(u.RU) > 0 && u.RU[0] == 0x32
}

// IsUnbindResponse reports a positive response to UNBIND.
func (u Unit) IsUnbindResponse() bool {
	return u.RH[0]&0xe0 == 0xe0 && u.RH[1]&0x10 == 0 && len(u.RU) > 0 && u.RU[0] == 0x32
}

// Negative reports a negative response.
func (u Unit) Negative() bool { return u.RH[0]&0x80 != 0 && u.RH[1]&0x10 != 0 }

// IsPacingResponse reports an isolated pacing response: the empty fixed
// form, or the adaptive form with its three-byte RU that V4R4 sends.
func (u Unit) IsPacingResponse() bool {
	return lu62.IsPacingResponse(envelope(u))
}

func (u Unit) clone() Unit {
	u.RU = append([]byte(nil), u.RU...)
	return u
}

// Open asks the carrier to start a new session from LocalLU to PartnerLU in
// Mode. The Unit of the Output that carries it is the BIND request; the
// carrier delivers it as the session's first unit and returns the BIND
// response on the same Session.
type Open struct {
	LocalLU, PartnerLU, Mode string
}

// Output is one unit the controller sends on Session, in order. Open is set
// on the first unit (the BIND) of a session this controller starts.
type Output struct {
	Session Session
	Open    *Open
	Unit    Unit
}

func (o Output) String() string {
	if o.Open != nil {
		return fmt.Sprintf("%s open %s->%s mode %s: %s", o.Session, o.Open.LocalLU, o.Open.PartnerLU, o.Open.Mode, o.Unit)
	}
	return fmt.Sprintf("%s: %s", o.Session, o.Unit)
}

// The lu62 helpers validate whole FID2 PIUs. The controller wraps units in a
// private envelope with these fixed addresses; neither the addresses nor the
// envelope reach any carrier.
const envelopeDAF, envelopeOAF = 1, 2

// envelope wraps u as a FID2 PIU on the private address pair.
func envelope(u Unit) []byte {
	th0 := byte(0x2c)
	if u.Expedited {
		th0 |= 1
	}
	out := make([]byte, 9+len(u.RU))
	copy(out, []byte{th0, 0, envelopeDAF, envelopeOAF, byte(u.SNF >> 8), byte(u.SNF), u.RH[0], u.RH[1], u.RH[2]})
	copy(out[9:], u.RU)
	return out
}

// unwrap returns the unit of a PIU built by envelope or by an lu62 helper
// answering one; its addresses are discarded.
func unwrap(data []byte) (Unit, error) {
	if len(data) < 9 || data[0]>>4 != 2 || data[0]&0x0c != 0x0c {
		return Unit{}, ErrReducedUnit
	}
	return Unit{Expedited: data[0]&1 != 0, SNF: uint16(data[4])<<8 | uint16(data[5]),
		RH: [3]byte{data[6], data[7], data[8]}, RU: append([]byte(nil), data[9:]...)}, nil
}

func equalUnits(a, b Unit) bool {
	return a.Expedited == b.Expedited && a.SNF == b.SNF && a.RH == b.RH && bytes.Equal(a.RU, b.RU)
}
