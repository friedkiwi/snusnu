package lu62

import (
	"errors"
	"strings"
)

// ErrCPSession reports a CPSVCMG BIND the network node server does not
// accept.
var ErrCPSession = errors.New("invalid CPSVCMG BIND")

// profileCPSVCMGFixed is the fixed part of the CPSVCMG BIND an OS/400 V4R4
// network node sends its end node (captured 2026-12-12): pacing window 7
// both ways, 768-byte RUs, no parallel sessions (byte 25 X'00').
var profileCPSVCMGFixed = []byte{0x31, 0, 0x13, 7, 0xb0, 0xb0, 0x51, 0x33, 7, 0x87, 0x86, 0x86, 0x87, 7, 6, 2,
	0, 0, 0, 0, 0, 0, 0, 0x94, 0x43, 0, 0}

// bindFields returns the offset of a BIND RU's control vectors: after the
// fixed part, the PLU name, the user data, the user request correlation
// field and the SLU name, each led by its length.
func bindFields(ru []byte) (int, error) {
	o := 27
	for range 4 {
		if o >= len(ru) || o+1+int(ru[o]) > len(ru) {
			return 0, ErrCPSession
		}
		o += 1 + int(ru[o])
	}
	return o, nil
}

// bindVector finds the control vector key (KL form: key, then a length
// that excludes the header) after a BIND RU's fields; it returns its
// offset or -1.
func bindVector(ru []byte, key byte) (int, error) {
	o, err := bindFields(ru)
	if err != nil {
		return -1, err
	}
	for o < len(ru) {
		if o+2 > len(ru) || o+2+int(ru[o+1]) > len(ru) {
			return -1, ErrCPSession
		}
		if ru[o] == key {
			return o, nil
		}
		o += 2 + int(ru[o+1])
	}
	return -1, nil
}

// AdvanceRSCV returns a copy of a BIND request whose Route Selection
// (X'2B') control vector has its current hop count raised by one, as an
// intermediate node does before it forwards the BIND on the next hop
// (GA27-3136-20 9.3.2, X'2B'). A BIND without the vector is returned
// unchanged; ok is false when the route has no hop left.
func AdvanceRSCV(bind Unit) (Unit, bool, error) {
	out := bind.Clone()
	at, err := bindVector(out.RU, 0x2b)
	if err != nil {
		return Unit{}, false, err
	}
	if at < 0 {
		return out, true, nil
	}
	if out.RU[at+1] < 2 {
		return Unit{}, false, ErrCPSession
	}
	max, current := out.RU[at+2], out.RU[at+3]
	if current >= max {
		return out, false, nil
	}
	out.RU[at+3]++
	return out, true, nil
}

// ReplaceRSCV returns a copy of a BIND request whose Route Selection
// (X'2B') control vector carries data instead: the maximum and current hop
// counts and the TG Descriptors of the route. A node that ends the route
// the BIND arrived on and routes the session on itself uses it to start
// the next leg. A BIND without the vector gets one appended.
func ReplaceRSCV(bind Unit, data []byte) (Unit, error) {
	if len(data) < 2 || len(data) > 255 {
		return Unit{}, ErrCPSession
	}
	out := bind.Clone()
	at, err := bindVector(out.RU, 0x2b)
	if err != nil {
		return Unit{}, err
	}
	vector := append([]byte{0x2b, byte(len(data))}, data...)
	if at < 0 {
		out.RU = append(out.RU, vector...)
		return out, nil
	}
	end := at + 2 + int(out.RU[at+1])
	ru := append(append(append([]byte(nil), out.RU[:at]...), vector...), out.RU[end:]...)
	out.RU = ru
	return out, nil
}

// RestoreResponseRSCV returns a copy of a positive RSP(BIND) whose Route
// Selection (X'2B') control vector carries data instead. A node that
// routed a session on with a route of its own puts back the route the
// session's origin sent, so the origin gets the information it expects
// (SV40-0128 3.2.8.2.1: the border node restores the origin's RSCV in
// RSP(BIND)). A response without the vector, or a negative one, is
// returned unchanged with changed false.
func RestoreResponseRSCV(rsp Unit, data []byte) (Unit, bool, error) {
	if !rsp.IsBindResponse() || rsp.Negative() || len(rsp.RU) == 0 || rsp.RU[0] != 0x31 {
		return rsp, false, nil
	}
	at, err := bindVector(rsp.RU, 0x2b)
	if err != nil {
		return Unit{}, false, err
	}
	if at < 0 {
		return rsp, false, nil
	}
	if len(data) < 2 || len(data) > 255 {
		return Unit{}, false, ErrCPSession
	}
	out := rsp.Clone()
	end := at + 2 + int(out.RU[at+1])
	vector := append([]byte{0x2b, byte(len(data))}, data...)
	out.RU = append(append(append([]byte(nil), out.RU[:at]...), vector...), out.RU[end:]...)
	return out, true, nil
}

// RSCV returns the data of a BIND request's Route Selection (X'2B')
// control vector: the hop counts and the TG Descriptors; nil without one.
func RSCV(bind Unit) ([]byte, error) {
	at, err := bindVector(bind.RU, 0x2b)
	if err != nil || at < 0 {
		return nil, err
	}
	return append([]byte(nil), bind.RU[at+2:at+2+int(bind.RU[at+1])]...), nil
}

// RSCVEndsHere reports whether a BIND request's Route Selection (X'2B')
// control vector has no hop left: the receiving node ends the route.
func RSCVEndsHere(bind Unit) (bool, error) {
	at, err := bindVector(bind.RU, 0x2b)
	if err != nil || at < 0 {
		return false, err
	}
	if bind.RU[at+1] < 2 {
		return false, ErrCPSession
	}
	return bind.RU[at+3] >= bind.RU[at+2], nil
}

// CPSessionResponse answers an end node's CPSVCMG BIND to localCP, the
// network node server's CP: the response names localCP as SLU and echoes
// the FQPCID; it adds no session instance. The PLU must be a
// network-qualified CP name. The fixed part is negotiated (cpSessionFixed):
// the BIND's RU sizes, security, synchronization and limited-resource
// bytes are kept, reserved bytes 16-21 are zero.
//
// Adaptive pacing, when the BIND offers it, is declined (GA27-3136-20
// 6.3.20 byte 9 bit 0: "if the SLU does not support adaptive pacing, this
// bit will be set to 0 in RSP(BIND)"): the fixed windows are negotiated
// from the BIND (negotiatedWindows), with up to 7 toward this end. A
// carrier that paces on the concentrator's behalf (a router's session
// pacing, SVC's linkPacing) cannot see IPM window sizes; with fixed
// windows it paces exactly as the session does.
func CPSessionResponse(bind Unit, localCP string) (Unit, error) {
	return CPModeResponse(bind, localCP, "CPSVCMG")
}

// CPModeResponse is CPSessionResponse for a session between control points
// in mode (CPSVCMG, or CPSVRMGR for a DLUR/DLUS pipe).
func CPModeResponse(bind Unit, localCP, mode string) (Unit, error) {
	b, err := ParseBind(envelopeUnit(bind))
	if err != nil || b == nil || b.Mode != mode || b.SLU != localCP || !strings.Contains(b.PLU, ".") {
		return Unit{}, ErrCPSession
	}
	ru := bind.RU
	if len(ru) < 28 || ru[0] != 0x31 || ru[14] != 6 || ru[15] != 2 {
		return Unit{}, ErrCPSession
	}
	fq, err := RequestFQPCID(envelopeUnit(bind))
	if err != nil {
		return Unit{}, ErrCPSession
	}
	slu, err := encodeLUName(localCP)
	if err != nil {
		return Unit{}, ErrCPSession
	}
	modeField, _ := encodeModeField(mode, ProfileCPSVCMG)
	user := []byte{0}
	user = append(user, modeField...)
	// Session instance format X'02'. An OS/400 network node echoes no
	// instance on CPSVCMG; VTAM echoes the PLU's and ends a CPSVRMGR
	// session without it (UNBIND X'080F6051'), so CPSVRMGR echoes it
	// (GA27-3136-20 8.2.4: "generated by the PLU and echoed by the SLU").
	instance := []byte(nil)
	if mode != "CPSVCMG" {
		instance = bindInstance(ru)
	}
	user = append(user, byte(2+len(instance)), 3, 2)
	user = append(user, instance...)
	user = append(user, byte(1+len(slu)), 5)
	user = append(user, slu...)
	out := cpSessionFixed(ru)
	if mode != "CPSVCMG" {
		// The SLU's security support (byte 23): conversation-level
		// security and already-verified accepted on incoming FMH-5s
		// (GA27-3136-20 6.3.20). VTAM ends a CPSVRMGR session whose
		// RSP(BIND) accepts no access security with UNBIND X'080F6051'.
		out[23] = 0x12
	}
	out = append(out, 0, byte(len(user)))
	out = append(out, user...)
	out = append(out, 0, 0)
	out = append(out, fq...)
	return Unit{Expedited: true, SNF: bind.SNF, RH: [3]byte{0xeb, 0x80, 0}, RU: out}, nil
}

// bindInstance returns the session instance string of a BIND's format
// X'01' Session Instance Identifier subfield, or nil.
func bindInstance(ru []byte) []byte {
	o := 27
	if o >= len(ru) {
		return nil
	}
	o += 1 + int(ru[o]) // PLU name
	if o >= len(ru) {
		return nil
	}
	n := int(ru[o])
	if o+1+n > len(ru) || n < 1 || ru[o+1] != 0 {
		return nil
	}
	user := ru[o+2 : o+1+n]
	for len(user) >= 2 && int(user[0])+1 <= len(user) {
		sub := user[1 : 1+int(user[0])]
		if sub[0] == 3 && len(sub) >= 3 && len(sub) <= 9 && sub[1] == 1 {
			return append([]byte(nil), sub[2:]...)
		}
		user = user[1+int(user[0]):]
	}
	return nil
}

// cpSessionFixed is the fixed part of RSP(BIND) for a CPSVCMG BIND RU.
func cpSessionFixed(ru []byte) []byte {
	return negotiatedFixed(ru, 7, 0xff, true) // RU sizes as the BIND's
}

// NegativeBindResponse refuses a BIND request with sense (for example
// X'08060000', resource unknown). Its RH has the sense data included
// indicator set, as on every negative response.
func NegativeBindResponse(bind Unit, sense uint32) Unit {
	return Unit{Expedited: true, SNF: bind.SNF, RH: [3]byte{0xef, 0x90, 0},
		RU: []byte{byte(sense >> 24), byte(sense >> 16), byte(sense >> 8), byte(sense), 0x31}}
}
