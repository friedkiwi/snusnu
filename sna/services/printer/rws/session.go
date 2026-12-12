package rws

import (
	"github.com/friedkiwi/snusnu/sna/lu62"
)

// The session handle and unit types live in lu62, shared by every LU 6.2
// service; these aliases keep the controller's API.
type (
	Initiator = lu62.Initiator
	Session   = lu62.Session
	Unit      = lu62.Unit
	Open      = lu62.Open
	Output    = lu62.Output
)

const (
	PartnerInitiated = lu62.PartnerInitiated
	LocalInitiated   = lu62.LocalInitiated
)

// ErrReducedUnit reports a reduced unit shorter than SNF and RH.
var ErrReducedUnit = lu62.ErrReducedUnit

// ParseReducedUnit decodes SNF(2), RH(3), then RU; see lu62.ParseReducedUnit.
func ParseReducedUnit(reduced []byte, expedited bool) (Unit, error) {
	return lu62.ParseReducedUnit(reduced, expedited)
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

func equalUnits(a, b Unit) bool { return lu62.EqualUnits(a, b) }
