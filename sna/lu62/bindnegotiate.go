package lu62

import (
	"bytes"
	"fmt"
	"strings"

	"github.com/friedkiwi/snusnu/sna/appn"
)

// This file checks a partner's negotiable LU 6.2 BIND against the
// architecture, not against one product's form of it, and builds the
// secondary's RSP(BIND) (SNA Formats GA27-3136-20, 6.3.20 BIND and 6.5.7
// RSP(BIND); LU 6.2 Reference: Peer Protocols SC31-6808-02, 3.5.11).
//
// Two forms of BIND are valid. A current-level T2.1 node sends an extended
// BIND, which carries the Fully Qualified PCID (X'60') control vector and
// network-qualified names. A back-level node (a LEN end node such as a
// System/36) may send a nonextended BIND: no X'60', and LU names without a
// network ID (6.3.20, PLU and SLU Name fields; SC31-6808-02 3.5.11.1: "A
// BIND that does not include the FQPCID control vector is considered to
// have come from a back-level node ... and is called a nonextended BIND").
// "Nodes sending unextended BINDs must receive unextended RSP(BIND)s"
// (APPN Architecture Reference SC30-3422-04, 3.11.3.1.2), so the response
// takes the request's form.

// negotiableBind is a parsed negotiable LU 6.2 BIND request PIU.
type negotiableBind struct {
	*Bind
	request []byte // the whole PIU: TH, RH and RU
	ru      []byte
	plu     []byte // the PLU name field as sent
	user    []byte // the user data, without its length
	urc     []byte // the user request correlation field, without its length
	slu     []byte // the SLU name field as sent; nil when absent
	fqpcid  []byte // the X'60' control vector, header included; nil when absent
	tail    []byte // the control vectors after the SLU name
}

// extended reports a BIND that carries the X'60' FQPCID control vector.
func (b *negotiableBind) extended() bool { return b.fqpcid != nil }

// parseNegotiableBind parses request, a whole BIND PIU, and checks its
// fixed part with validLU62Fixed. It does not check the names or the mode.
// On failure it says which field is wrong, so that a refused BIND can be
// logged with its reason.
func parseNegotiableBind(request []byte) (*negotiableBind, string) {
	b, err := ParseBind(request)
	if err != nil || b == nil {
		return nil, fmt.Sprintf("not a BIND request: %v", err)
	}
	if len(request) < 9+28 {
		return nil, fmt.Sprintf("BIND RU of %d bytes is shorter than its fixed part", len(request)-9)
	}
	ru := request[9:]
	if why := validLU62Fixed(ru); why != "" {
		return nil, why
	}
	nb := &negotiableBind{Bind: b, request: request, ru: ru}
	fields := make([][]byte, 0, 4)
	o := 27
	for len(fields) < 4 && o < len(ru) {
		n := int(ru[o])
		if o+1+n > len(ru) {
			return nil, fmt.Sprintf("BIND field at RU byte %d (length %d) runs past the RU", o, n)
		}
		fields = append(fields, ru[o+1:o+1+n])
		o += 1 + n
	}
	if len(fields) < 2 {
		return nil, "BIND has no user data field"
	}
	nb.plu, nb.user = fields[0], fields[1]
	if why := checkUserSubfields(nb.user); why != "" {
		return nil, why
	}
	if len(fields) > 2 {
		nb.urc = fields[2]
	}
	if len(fields) > 3 && len(fields[3]) > 0 {
		nb.slu = fields[3]
	}
	nb.tail = ru[o:]
	if len(nb.tail) > 0 {
		at, err := bindVector(ru, 0x60)
		if err != nil {
			return nil, fmt.Sprintf("BIND control vectors: %v", err)
		}
		if at >= 0 {
			fq := ru[at : at+2+int(ru[at+1])]
			if int(fq[1]) < 12 || int(fq[1]) > 26 || int(fq[10])+9 != int(fq[1]) {
				return nil, fmt.Sprintf("FQPCID control vector X'60' is malformed: % X", fq)
			}
			nb.fqpcid = fq
		}
		if _, ok := bindTrailingVectors(nb.tail); !ok {
			return nil, fmt.Sprintf("BIND control vectors after the SLU name are malformed: % X", nb.tail)
		}
	}
	return nb, ""
}

// checkUserSubfields checks the structure of a BIND's user data (SNA
// Formats GA27-3136-20, chapter 8): empty, or X'00' then subfields led by
// their lengths, each within the field. The subfields this end reads have
// their architected lengths: Mode Name (X'02') 1 to 9, Session Instance
// Identifier (X'03') 2 to 9, Network-Qualified PLU Name (X'04') at least 2.
// Others are skipped (Peer Protocols SC31-6808-02, 3.5.11.2: "it ignores
// the subfield").
func checkUserSubfields(user []byte) string {
	if len(user) == 0 {
		return ""
	}
	if user[0] != 0 {
		return fmt.Sprintf("BIND user data is not structured: % X", user)
	}
	for cursor := 1; cursor < len(user); {
		n := int(user[cursor])
		if n < 1 || cursor+1+n > len(user) {
			return fmt.Sprintf("BIND user data subfield at byte %d (length %d) is malformed", cursor, n)
		}
		key := user[cursor+1]
		switch {
		case key == 2 && n > 9,
			key == 3 && (n < 2 || n > 9),
			key == 4 && n < 2:
			return fmt.Sprintf("BIND user data subfield X'%02X' has length %d", key, n)
		}
		cursor += 1 + n
	}
	return ""
}

// validLU62Fixed checks the fixed part (bytes 0-26) of a negotiable LU 6.2
// BIND RU for the values SNA Formats 6.3.20 defines for LU 6.2. Fields a
// partner chooses (pacing, RU sizes, security, limited resource,
// compression) are negotiated by the response, not matched here.
func validLU62Fixed(ru []byte) string {
	if len(ru) < 27 {
		return "BIND RU is shorter than its fixed part"
	}
	field := func(i int, what string) string {
		return fmt.Sprintf("BIND byte %d = X'%02X': %s", i, ru[i], what)
	}
	switch {
	case ru[0] != 0x31:
		return field(0, "not a BIND")
	case ru[1] != 0:
		return field(1, "not format 0 (negotiable)")
	case ru[2] != 0x13:
		return field(2, "not FM profile 19")
	case ru[3] != 7:
		return field(3, "not TS profile 7")
	case ru[4]&0xf1 != 0xb0:
		// FM usage, each LU: multiple-RU chains, immediate request mode,
		// definite or exception response, no EB: the only LU 6.2 values.
		return field(4, "primary FM usage is not an LU 6.2 value")
	case ru[5]&0xf1 != 0xb0:
		return field(5, "secondary FM usage is not an LU 6.2 value")
	case ru[6]&0x40 == 0:
		// FM headers allowed: the only LU 6.2 value.
		return field(6, "FM headers not allowed")
	case ru[7]&0xc0 != 0 && ru[7]&0xc0 != 0x80:
		// Full-duplex or half-duplex flip-flop: the only LU 6.2 values.
		return field(7, "send/receive mode is neither full duplex nor HDX flip-flop")
	case ru[10]&0x80 == 0 || decodeRUSize(ru[10]) < 8:
		// Maximum RU sizes: bit 0 set is the only LU 6.2 encoding.
		return field(10, "secondary maximum RU size is not an LU 6.2 encoding")
	case ru[11]&0x80 == 0 || decodeRUSize(ru[11]) < 8:
		return field(11, "primary maximum RU size is not an LU 6.2 encoding")
	case ru[14] != 6:
		return field(14, "not LU type 6")
	case ru[15] != 2:
		return field(15, "not LU 6 level 2")
	case ru[24]&0x60 != 0x20 && ru[24]&0x60 != 0x40:
		// Synchronization level: confirm, or confirm, sync point and
		// backout.
		return field(24, "synchronization level is neither confirm nor sync point")
	case ru[24]&0x02 != 0 && ru[24]&0x01 == 0:
		// CNOS support is "set to 1 if byte 24, bit 6 = 1" (parallel
		// sessions).
		return field(24, "parallel sessions without CNOS support")
	case ru[26] != 0:
		// No cryptography: the concentrator offers none.
		return field(26, "session cryptography is not offered here")
	}
	return ""
}

// negotiatedFixed builds the fixed part of the secondary's RSP(BIND) for
// a request RU. Fields marked fixed for LU 6.2 are echoed. The secondary
// declines adaptive pacing, negotiates the fixed windows from the BIND
// (negotiatedWindows) with receiveWindow as its own receive window, and
// lowers the RU sizes to maxRU. Unless keepProfile, it declares no
// security support and no extended security (bytes 22-23), confirm as the
// synchronization level (Peer Protocols: the SLU may negotiate sync point
// down to confirm), keeps the request's session-reinitiation,
// parallel-session and CNOS bits and its limited-resource indicator, and
// declines compression (byte 25 bits 6-7). Reserved bytes 16-21 are zero
// (6.5.7 note 2).
func negotiatedFixed(ru []byte, receiveWindow, maxRU byte, keepProfile bool) []byte {
	f := append([]byte(nil), ru[:27]...)
	f[8], f[9], f[12], f[13] = negotiatedWindows(ru, receiveWindow)
	negotiateRUSizes(f, ru, maxRU)
	for i := 16; i <= 21; i++ {
		f[i] = 0
	}
	if !keepProfile {
		f[22], f[23] = 0, 0
		f[24] = ru[24]&0x0f | 0x20
		f[25] = ru[25] & 0x40
	}
	return f
}

// negotiatedWindows returns RSP(BIND) bytes 8, 9, 12 and 13 for a BIND RU
// when the secondary declines adaptive pacing (Peer Protocols
// SC31-6808-02, 3.5.11.2, TS Usage; GA27-3136-20 6.3.20 bytes 8-13). The
// staging indicators (byte 8 bit 0, byte 12 bit 0) are copied. The primary
// receive window (byte 13) is the BIND's; the secondary send window (byte
// 8) equals it under one-stage pacing (byte 8 bit 0 = 0), else is the
// BIND's. The secondary receive window (byte 9) is the smaller of the
// BIND's and own, or own when the BIND's is 0; the primary send window
// (byte 12) equals it under one-stage pacing (byte 12 bit 0 = 1), else is
// the BIND's. Byte 9 bit 0 is clear: adaptive pacing declined. The PLU
// checks these values (X'0835000x'). Windows 8 and 13 of 0 leave the
// secondary-to-primary direction unpaced.
func negotiatedWindows(ru []byte, own byte) (b8, b9, b12, b13 byte) {
	b13 = ru[13] & bindPacingWindow
	send := ru[8] & bindPacingWindow
	if ru[8]&0x80 == 0 {
		send = b13
	}
	b8 = ru[8]&0x80 | send
	b9 = own & bindPacingWindow
	if w := ru[9] & bindPacingWindow; w != 0 && w < b9 {
		b9 = w
	}
	primary := ru[12] & bindPacingWindow
	if ru[12]&0x80 != 0 {
		primary = b9
	}
	b12 = ru[12]&0x80 | primary
	return b8, b9, b12, b13
}

// responseUserData builds the RSP(BIND) user data: the mode name, the
// session instance identifier, and the network-qualified SLU name.
//
// A session instance identifier in format X'01' is answered with format
// X'02' (the SLU supports extended BINDs). One in the retired format X'00'
// comes from a back-level node, and its value is echoed with format X'F0'
// when the PLU's network-qualified name is greater than the SLU's, else
// X'00' (SC31-6808-02, 3.5.11.2; GA27-3136-20, 8.2.4).
//
// The X'05' SLU name, which a response may omit, is sent only in answer to
// an extended BIND: a back-level node names LUs without network IDs.
func responseUserData(b *negotiableBind, mode string, plu, slu string) ([]byte, error) {
	out := []byte{0, 9, 2}
	m := []byte{0x40, 0x40, 0x40, 0x40, 0x40, 0x40, 0x40, 0x40}
	if mode != "" {
		encoded, err := encodeName(mode)
		if err != nil || len(encoded) > 8 {
			return nil, ErrUserBind
		}
		copy(m, encoded)
	}
	out = append(out, m...)
	if instance := userSubfield(b.user, 3); instance != nil {
		if len(instance) < 3 {
			return nil, fmt.Errorf("%w: session instance subfield % X too short", ErrUserBind, instance)
		}
		switch {
		case instance[2] == 1:
			out = append(out, 2, 3, 2)
		case instance[2] == 0:
			pluName, err1 := encodeLUName(plu)
			sluName, err2 := encodeLUName(slu)
			if err1 != nil || err2 != nil {
				return nil, fmt.Errorf("%w: PLU %q or SLU %q is not network-qualified", ErrUserBind, plu, slu)
			}
			format := byte(0)
			if bytes.Compare(pluName, sluName) > 0 { // EBCDIC order
				format = 0xf0
			}
			out = append(out, instance[0], 3, format)
			out = append(out, instance[3:]...)
		default:
			return nil, fmt.Errorf("%w: session instance format X'%02X'", ErrUserBind, instance[2])
		}
	}
	if b.extended() {
		name, err := encodeLUName(slu)
		if err != nil {
			return nil, err
		}
		out = append(out, byte(1+len(name)), 5)
		out = append(out, name...)
	}
	return out, nil
}

// userSubfield returns the BIND user data subfield key, its length byte
// included, or nil.
func userSubfield(user []byte, key byte) []byte {
	for cursor := 1; cursor < len(user); {
		n := int(user[cursor])
		if n < 1 || cursor+1+n > len(user) {
			return nil
		}
		if user[cursor+1] == key {
			return user[cursor : cursor+1+n]
		}
		cursor += 1 + n
	}
	return nil
}

// secondaryResponse assembles RSP(BIND) for b (GA27-3136-20, 6.5.7). To an
// extended BIND it omits the PLU and SLU names and copies the X'60'
// FQPCID (Peer Protocols 3.5.11.2). To a nonextended one it echoes both
// names: "LUs in some LEN implementations cannot accept a RSP(BIND) with
// the PLU and SLU names removed" (SC30-3422-04, 3.11.3.1.2, footnote 4).
// The user request correlation field is returned as received.
func secondaryResponse(b *negotiableBind, fixed, user []byte) []byte {
	r := b.request
	response := []byte{r[0], 0, b.OAF, b.DAF, r[4], r[5], 0xeb, 0x80, 0}
	response = append(response, fixed...)
	if b.extended() {
		response = append(response, 0)
	} else {
		response = append(response, byte(len(b.plu)))
		response = append(response, b.plu...)
	}
	response = append(response, byte(len(user)))
	response = append(response, user...)
	response = append(response, byte(len(b.urc)))
	response = append(response, b.urc...)
	if b.extended() {
		response = append(response, 0)
		return append(response, b.fqpcid...)
	}
	response = append(response, byte(len(b.slu)))
	return append(response, b.slu...)
}

// checkUserIdentity checks the user data's network-qualified PLU name
// (X'04'), when present, against plu. It may lack the network ID ("an
// optional 1- to 8-byte network ID", GA27-3136-20, 8.2.5) and, from a
// back-level node, be padded with blanks.
func checkUserIdentity(user []byte, plu string) bool {
	field := userSubfield(user, 4)
	if field == nil {
		return true
	}
	name, err := decodeName(field[2:], true)
	return err == nil && sameLU(name, plu)
}

// modeOf returns the user data's mode name (X'02'), blanks removed. An
// absent subfield names the blank mode (GA27-3136-20 8.2.3: "If this
// subfield is omitted, it is equivalent to specifying the SNA-defined
// default name").
func modeOf(user []byte) (string, bool) {
	field := userSubfield(user, 2)
	if field == nil {
		return "", true
	}
	name, err := decodeName(bytes.TrimRight(field[2:], "\x40"), false)
	return name, err == nil
}

// encodeName encodes one type-A symbol string (no network ID) in EBCDIC.
func encodeName(name string) ([]byte, error) {
	if strings.Contains(name, ".") {
		return nil, ErrUserBind
	}
	out, err := appn.EncodeName(name)
	if err != nil {
		return nil, ErrUserBind
	}
	return out, nil
}
