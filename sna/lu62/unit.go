package lu62

import (
	"bytes"
	"errors"
	"fmt"
)

// Carrier-independent session handles and reduced units. A session carrier
// (a SessionV1 circuit) delivers each LU-LU session's units without FID2
// addresses: the handle replaces them.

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

// IsPacingResponse reports an isolated pacing response or message. The
// sender codes its RH X'830100'; the receiver identifies one by (RRI, DR1I,
// DR2I, PI) = (1, 0, 0, 1), ignoring the other bits (GA27-3136-20 5.4.1).
// The RU is empty (IPR) or an adaptive-pacing IPM's three bytes: its type,
// reset flag and next window (5.4.2).
func (u Unit) IsPacingResponse() bool {
	return isIPRHeader(u.RH) && (len(u.RU) == 0 || len(u.RU) == 3)
}

// isIPRHeader reports the RH of an isolated pacing response or message.
func isIPRHeader(rh [3]byte) bool {
	return rh[0]&rhResponse != 0 && rh[1]&(rhDR1|rhDR2|rhPI) == rhPI
}

// ChangesDirection reports a request that passes the turn: change
// direction, without an end of bracket.
func (u Unit) ChangesDirection() bool {
	return u.IsRequest() && u.RH[2]&rhCDI != 0 && u.RH[2]&(rhCEBI|rhEBI) == 0
}

// Clone returns a copy of u with its own RU.
func (u Unit) Clone() Unit {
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

// EqualUnits reports whether two units are identical.
func EqualUnits(a, b Unit) bool {
	return a.Expedited == b.Expedited && a.SNF == b.SNF && a.RH == b.RH && bytes.Equal(a.RU, b.RU)
}
