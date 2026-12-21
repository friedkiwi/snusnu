package lu62

import (
	"errors"
	"strings"
)

// ErrBindParams reports BindParams that cannot form a valid BIND.
var ErrBindParams = errors.New("invalid LU 6.2 BIND parameters")

// BindProfile selects the fixed part of a source BIND (RU bytes 0-26).
type BindProfile uint8

const (
	// Profile5494 is the fixed part an IBM 5494 controller sends for its
	// SNASVCMG and QRMTWSC sessions: no session pacing, byte 24 X'23'. IBM i
	// V4R4 and V5R4 accept it.
	Profile5494 BindProfile = iota
	// ProfileAS400 is the fixed part IBM i V5R4 sends for an LU 6.2 user
	// session (captured for the blank-mode pass-through BIND): adaptive
	// pacing and parallel-session support, bytes 23-25 X'944340'. Byte 7
	// offers half-duplex flip-flop (X'B3') where IBM i offers full duplex
	// (X'33'): every session here runs flip-flop, and an LU 6.2 without
	// the full-duplex option refuses a full-duplex BIND (System/38 CPF:
	// -RSP X'08350007'). Byte 7 is otherwise IBM i's: symmetric recovery,
	// primary contention winner, control vectors, primary sends first.
	// Byte 24 offers sync level CONFIRM (X'23'), not IBM i's SYNCPT
	// (X'43'): SVC supports no sync point, and an OS/400 V4R4 SLU refuses
	// a flip-flop BIND offering it (-RSP X'08350018', byte 24); VTAM and
	// the 5494 profile send X'B3' with X'23'.
	// Adaptive pacing stays offered: an SLU that does not support it
	// declines it in RSP(BIND) and does not refuse the BIND for it (Peer
	// Protocols SC31-6808-02 3.5.11.2, "non-check").
	ProfileAS400
	// ProfileCPSVCMG is the fixed part of the CPSVCMG BIND an OS/400 V4R4
	// network node sends its end node: pacing window 7, 768-byte RUs, no
	// parallel sessions.
	ProfileCPSVCMG
	// ProfileCPSVRMGR is the fixed part of a DLUR's CPSVRMGR BIND to its
	// DLUS: the CPSVCMG profile with sync level CONFIRM (byte 24 X'23'),
	// as a DLUR offers it (SG24-5204 B.1.6). VTAM negotiates the offered
	// full duplex down to half-duplex flip-flop.
	ProfileCPSVRMGR
)

// BindParams describes a source (primary) LU 6.2 BIND. Names are network
// qualified (NETID.NAME).
type BindParams struct {
	Profile  BindProfile
	PLU, SLU string
	// Mode is the mode name; empty is the blank mode.
	Mode string
	// MaxRU is the encoded maximum RU size for both directions (BIND bytes
	// 10 and 11, X'ab' = a*2**b), e.g. X'87' for 1024 bytes.
	MaxRU byte
	// Window is the pacing window offered in both directions; ProfileAS400
	// only. Zero selects 3.
	Window byte
	// Instance, when set, adds the session instance fields (user data keys
	// X'03' and X'13') that IBM i sends. Its last two bytes are X'8000'.
	Instance *[7]byte
	// PCID and PCIDCP form the fully qualified procedure correlation ID
	// (control vector X'60'). PCIDCP defaults to the PLU.
	PCID   [8]byte
	PCIDCP string
	// COS, when set, adds the class-of-service control vector X'2C'
	// (IBM i sends #CONNECT for the blank mode).
	COS string
	// TPF is the COS vector's transmission priority byte; zero means
	// X'01'. IBM i sends X'04' on its SNASVCMG BIND and X'01' on the blank
	// mode.
	TPF byte
	// NoFQPCID omits control vector X'60' (the 5494 SNASVCMG form).
	NoFQPCID bool
}

var profile5494Fixed = []byte{0x31, 0, 0x13, 7, 0xb0, 0xb0, 0xd0, 0xb3, 0, 0, 0x86, 0x86, 0x80, 0, 6, 2,
	0, 0, 0, 0, 0, 0, 0, 0, 0x23, 0, 0}

var profileAS400Fixed = []byte{0x31, 0, 0x13, 7, 0xb0, 0xb0, 0x51, 0xb3, 3, 0x83, 0x87, 0x87, 0x83, 3, 6, 2,
	0, 0, 0, 0, 0, 0, 0, 0x94, 0x23, 0x40, 0}

// BuildBind returns the BIND request as a reduced unit (expedited, SNF 0,
// RH 6B 80 00) and its FQPCID control vector, which identifies the
// session in UNBIND.
func BuildBind(p BindParams) (Unit, []byte, error) {
	plu, err := encodeLUName(p.PLU)
	if err != nil {
		return Unit{}, nil, ErrBindParams
	}
	slu, err := encodeLUName(p.SLU)
	if err != nil && p.Mode == "SNASVCMG" && len(p.SLU) <= 8 {
		// T2.1 permits the network-services SLU name to omit the NETID;
		// its local component is still an EBCDIC type-A symbol string.
		slu, err = encodeSymbol(p.SLU, 8)
		if strings.ContainsAny(p.SLU, "@#$") || p.SLU == "" {
			err = ErrBindParams
		}
	}
	if err != nil || p.PLU == p.SLU {
		return Unit{}, nil, ErrBindParams
	}
	if p.MaxRU != 0 && (p.MaxRU>>4 < 8 || p.MaxRU&0x0f > 9) {
		return Unit{}, nil, ErrBindParams
	}
	var ru []byte
	switch p.Profile {
	case Profile5494:
		ru = append(ru, profile5494Fixed...)
	case ProfileCPSVCMG:
		ru = append(ru, profileCPSVCMGFixed...)
	case ProfileCPSVRMGR:
		ru = append(ru, profileCPSVCMGFixed...)
		ru[24] = 0x23
	case ProfileAS400:
		ru = append(ru, profileAS400Fixed...)
		w := p.Window
		if w == 0 {
			w = 3
		}
		if w > 63 {
			return Unit{}, nil, ErrBindParams
		}
		ru[8], ru[9], ru[12], ru[13] = w, 0x80|w, 0x80|w, w
	default:
		return Unit{}, nil, ErrBindParams
	}
	if p.MaxRU != 0 {
		ru[10], ru[11] = p.MaxRU, p.MaxRU
	}
	ru = append(ru, byte(len(plu)))
	ru = append(ru, plu...)
	modeField, err := encodeModeField(p.Mode, p.Profile)
	if err != nil {
		return Unit{}, nil, err
	}
	user := []byte{0}
	user = append(user, modeField...)
	if p.Instance != nil {
		in := *p.Instance
		if in[6] != 0 {
			return Unit{}, nil, ErrBindParams
		}
		user = append(user, 9, 3, 1)
		user = append(user, in[:]...)
	}
	user = append(user, byte(1+len(plu)), 4)
	user = append(user, plu...)
	if p.Instance != nil {
		user = append(user, 10, 0x13, 0, 0xb0)
		user = append(user, p.Instance[:]...)
	}
	ru = append(ru, byte(len(user)))
	ru = append(ru, user...)
	ru = append(ru, 0, byte(len(slu)))
	ru = append(ru, slu...)
	var fq []byte
	if !p.NoFQPCID {
		if p.PCID == [8]byte{} {
			return Unit{}, nil, ErrBindParams
		}
		cpName := p.PCIDCP
		if cpName == "" {
			cpName = p.PLU
		}
		cp, err := encodeLUName(cpName)
		if err != nil || strings.SplitN(cpName, ".", 2)[0] != strings.SplitN(p.PLU, ".", 2)[0] {
			return Unit{}, nil, ErrBindParams
		}
		fq = append([]byte{0x60, byte(9 + len(cp))}, p.PCID[:]...)
		fq = append(fq, byte(len(cp)))
		fq = append(fq, cp...)
		ru = append(ru, fq...)
	}
	if p.COS != "" {
		cos, err := encodeSymbol(p.COS, 8)
		if err != nil {
			return Unit{}, nil, ErrBindParams
		}
		tpf := p.TPF
		if tpf == 0 {
			tpf = 1
		}
		ru = append(ru, 0x2c, byte(2+len(cos)), tpf, byte(len(cos)))
		ru = append(ru, cos...)
	}
	u := Unit{Expedited: true, RH: [3]byte{0x6b, 0x80, 0}, RU: ru}
	if b, err := ParseBind(envelopeUnit(u)); err != nil || b == nil || b.PLU != p.PLU || b.SLU != p.SLU || b.Mode != p.Mode {
		return Unit{}, nil, ErrBindParams
	}
	return u, fq, nil
}

// encodeModeField is user data key X'02'. IBM i pads the mode name to
// eight bytes; the 5494 sends the name unpadded.
func encodeModeField(mode string, profile BindProfile) ([]byte, error) {
	name, err := encodeSymbol(mode, 8)
	if err != nil {
		return nil, ErrBindParams
	}
	if profile == ProfileAS400 || mode == "" || mode == "SNASVCMG" {
		for len(name) < 8 {
			name = append(name, 0x40)
		}
	}
	return append([]byte{byte(1 + len(name)), 2}, name...), nil
}

// encodeSymbol encodes an EBCDIC type-A symbol string (A-Z 0-9 @#$; a
// leading # is allowed for class-of-service names).
func encodeSymbol(s string, max int) ([]byte, error) {
	if len(s) > max {
		return nil, ErrBindParams
	}
	out := make([]byte, 0, len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'A' && c <= 'I':
			out = append(out, 0xc1+c-'A')
		case c >= 'J' && c <= 'R':
			out = append(out, 0xd1+c-'J')
		case c >= 'S' && c <= 'Z':
			out = append(out, 0xe2+c-'S')
		case c >= '0' && c <= '9':
			out = append(out, 0xf0+c-'0')
		case c == '@':
			out = append(out, 0x7c)
		case c == '#':
			out = append(out, 0x7b)
		case c == '$':
			out = append(out, 0x5b)
		default:
			return nil, ErrBindParams
		}
	}
	return out, nil
}

// UnbindRequest is UNBIND type X'01' (normal end) for the session whose
// BIND carried fqpcid (control vector X'60'). Without one (a back-level
// BIND has none) it is the two-byte UNBIND.
func UnbindRequest(fqpcid []byte) Unit {
	if len(fqpcid) == 0 {
		return Unit{Expedited: true, RH: [3]byte{0x6b, 0x80, 0}, RU: []byte{0x32, 1}}
	}
	ru := []byte{0x32, 1, 0, 0, 0, 0}
	ru = append(ru, fqpcid...)
	return Unit{Expedited: true, RH: [3]byte{0x6b, 0x80, 0}, RU: ru}
}

// UnbindResponse is the positive response to an UNBIND request.
func UnbindResponse(request Unit) Unit {
	return Unit{Expedited: true, SNF: request.SNF, RH: [3]byte{0xeb, 0x80, 0}, RU: []byte{0x32}}
}

// UnbindSense returns the sense data of an UNBIND request: bytes 2-5 of
// a type X'FE' (session failure) UNBIND, or of the Extended Sense Data
// (X'35') control vector that follows bytes 2-5; zero for another type,
// where bytes 2-5 are reserved (GA27-3136-20 6.3.141).
func UnbindSense(u Unit) uint32 {
	ru := u.RU
	if len(ru) < 6 || ru[0] != 0x32 {
		return 0
	}
	if ru[1] == 0xfe {
		return senseOf(ru[2:6])
	}
	for o := 6; o+2 <= len(ru) && o+2+int(ru[o+1]) <= len(ru); o += 2 + int(ru[o+1]) {
		if ru[o] == 0x35 && ru[o+1] >= 4 {
			return senseOf(ru[o+2 : o+6])
		}
	}
	return 0
}

// envelopeUnit wraps a unit as a FID2 PIU on a fixed private address pair
// for the PIU-based helpers in this package.
func envelopeUnit(u Unit) []byte {
	th0 := byte(0x2c)
	if u.Expedited {
		th0 |= 1
	}
	out := make([]byte, 9+len(u.RU))
	copy(out, []byte{th0, 0, 1, 2, byte(u.SNF >> 8), byte(u.SNF), u.RH[0], u.RH[1], u.RH[2]})
	copy(out[9:], u.RU)
	return out
}
