package lu62

import (
	"bytes"
	"testing"
)

// backLevelManagementBind builds, field by field from GA27-3136-20 6.3.20,
// the SNASVCMG BIND a back-level LEN node sends: non-extended (no X'60', no
// control vectors), names without a network ID, a format X'00' session
// instance identifier (8.2.4) and a user identity without a network ID
// (8.2.5).
func backLevelManagementBind(plu, slu string) []byte {
	ebcdic := func(s string, pad int) []byte {
		out, err := encodeName(s)
		if err != nil {
			panic(err)
		}
		for len(out) < pad {
			out = append(out, 0x40)
		}
		return out
	}
	ru := []byte{
		0x31,       // 0: BIND
		0x00,       // 1: format 0, cold
		0x13,       // 2: FM profile 19
		0x07,       // 3: TS profile 7
		0xb0, 0xb0, // 4-5: FM usage, primary and secondary: chains, brackets, FMHs
		0x50,                               // 6: FM headers allowed, brackets terminate by RQE
		0xb1,                               // 7: half-duplex flip-flop, secondary is contention winner
		0x07,                               // 8: secondary send window 7, one-stage pacing
		0x00,                               // 9: secondary receive window 0
		0x85,                               // 10: maximum RU size sent by the secondary, 256
		0x8b,                               // 11: maximum RU size sent by the primary, 1024
		0x80,                               // 12: one-stage pacing
		0x07,                               // 13: primary receive window 7
		0x06,                               // 14: LU type 6
		0x02,                               // 15: LU 6 level 2
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // 16-21: no PS characteristics
		0x00, // 22: no extended security
		0x08, // 23: conversation-level security: none verified, already-verified off
		0x23, // 24: sync level confirm, parallel sessions, CNOS
		0x00, // 25
		0x00, // 26: no cryptography
	}
	ru = append(ru, 8)
	ru = append(ru, ebcdic(plu, 8)...)
	user := []byte{0x00, 0x09, 0x02}
	user = append(user, ebcdic("SNASVCMG", 8)...)
	user = append(user, 0x05, 0x03, 0x00, 0x03, 0xf2, 0x10)
	user = append(user, 0x09, 0x04)
	user = append(user, ebcdic(plu, 8)...)
	ru = append(ru, byte(len(user)))
	ru = append(ru, user...)
	ru = append(ru, 0x00) // no user request correlation field
	ru = append(ru, 8)
	ru = append(ru, ebcdic(slu, 8)...)
	request := []byte{0x2d, 0x00, 0x01, 0x01, 0x00, 0x00, 0x6b, 0x80, 0x00}
	return append(request, ru...)
}

func TestManagementResponseToBackLevelBind(t *testing.T) {
	for _, c := range []struct {
		name     string
		plu      string
		instance byte
	}{
		// QAALICE.SIM36 is less than SNUSNU.PING: format X'00' back.
		{"plu lower", "QAALICE.SIM36", 0x00},
		// ZZNET.SIM36 is greater: format X'F0' back (8.2.4).
		{"plu higher", "ZZNET.SIM36", 0xf0},
	} {
		t.Run(c.name, func(t *testing.T) {
			request := backLevelManagementBind("SIM36", "PING")
			response, err := CandidateManagementResponse(request, c.plu, "SNUSNU.PING", 7)
			if err != nil {
				t.Fatalf("back-level management BIND rejected: %v", err)
			}
			// Parse the response as a request image: same layout (6.3.20).
			image := append([]byte(nil), response...)
			image[6] = 0x6b
			b, err := ParseBind(image)
			if err != nil || b == nil {
				t.Fatalf("response does not parse: %v", err)
			}
			if !bytes.Equal(response[6:9], []byte{0xeb, 0x80, 0x00}) {
				t.Fatalf("RH = % x, want a positive RSP(BIND)", response[6:9])
			}
			if b.PLU != "SIM36" || b.SLU != "PING" || b.Mode != "SNASVCMG" {
				t.Fatalf("response names PLU %q SLU %q mode %q, want the BIND's names echoed", b.PLU, b.SLU, b.Mode)
			}
			nb, why := parseNegotiableBind(image)
			ok := why == ""
			if !ok {
				t.Fatal("response is not a valid LU 6.2 BIND image")
			}
			if nb.extended() || nb.fqpcid != nil {
				t.Fatal("non-extended BIND answered with an extended response")
			}
			instance := userSubfield(nb.user, 3)
			if !bytes.Equal(instance, []byte{0x05, 0x03, c.instance, 0x03, 0xf2, 0x10}) {
				t.Fatalf("session instance subfield = % x", instance)
			}
		})
	}
}

func TestBackLevelBindRefusals(t *testing.T) {
	for _, c := range []struct {
		name   string
		mutate func([]byte)
	}{
		{"LU type 2", func(r []byte) { r[9+14] = 0x02 }},
		{"cryptography", func(r []byte) { r[9+26] = 0x01 }},
		{"FM profile 3", func(r []byte) { r[9+2] = 0x03 }},
		{"parallel sessions without CNOS", func(r []byte) { r[9+24] = 0x22 }},
		{"unknown session instance format", func(r []byte) { r[9+50] = 0x07 }},
	} {
		t.Run(c.name, func(t *testing.T) {
			request := backLevelManagementBind("SIM36", "PING")
			c.mutate(request)
			if _, err := CandidateManagementResponse(request, "QAALICE.SIM36", "SNUSNU.PING", 7); err == nil {
				t.Fatal("accepted")
			}
		})
	}
	// Names: the PLU must be the routed partner and the SLU the service.
	request := backLevelManagementBind("OTHER", "PING")
	if _, err := CandidateManagementResponse(request, "QAALICE.SIM36", "SNUSNU.PING", 7); err == nil {
		t.Fatal("BIND from a different PLU accepted")
	}
	request = backLevelManagementBind("SIM36", "ELSE")
	if _, err := CandidateManagementResponse(request, "QAALICE.SIM36", "SNUSNU.PING", 7); err == nil {
		t.Fatal("BIND to a different SLU accepted")
	}
}

func TestQualifiedName(t *testing.T) {
	if got := QualifiedName("SIM36", "QAALICE"); got != "QAALICE.SIM36" {
		t.Fatalf("QualifiedName = %q", got)
	}
	if got := QualifiedName("NETA.SIM36", "QAALICE"); got != "NETA.SIM36" {
		t.Fatalf("a qualified name was requalified: %q", got)
	}
	if sameLU("NETA.SIM36", "QAALICE.SIM36") {
		t.Fatal("a name in another network matched")
	}
}

// appnManagementBind is the extended form of the same BIND, built from
// GA27-3136-20: byte 7 bit 6 (control vectors included), adaptive pacing
// (byte 9 bit 0), a network-qualified X'04' user identity, an FQPCID
// (X'60', 8.2.x), a COS/TPF vector (X'2C') and a one-hop Route Selection
// vector (X'2B'). The PLU and SLU name fields stay unqualified: an APPN
// node may send them that way (6.3.20). This is the shape a System/36 APPN
// subsystem sends to a non-networking partner.
func appnManagementBind(plu, netid, slu string) []byte {
	ebcdic := func(s string, pad int) []byte {
		out, err := encodeName(s)
		if err != nil {
			out, err = encodeLUName(s)
			if err != nil {
				panic(err)
			}
		}
		for len(out) < pad {
			out = append(out, 0x40)
		}
		return out
	}
	request := backLevelManagementBind(plu, slu)
	ru := append([]byte(nil), request[9:9+27]...)
	ru[7] |= 0x02 // control vectors included
	ru[9] = 0x80  // adaptive session-level pacing
	ru = append(ru, 8)
	ru = append(ru, ebcdic(plu, 8)...)
	user := []byte{0x00, 0x09, 0x02}
	user = append(user, ebcdic("SNASVCMG", 8)...)
	user = append(user, 0x05, 0x03, 0x00, 0x03, 0x74, 0x10)
	qualified := ebcdic(netid+"."+plu, 0)
	user = append(user, byte(1+len(qualified)), 0x04)
	user = append(user, qualified...)
	ru = append(ru, byte(len(user)))
	ru = append(ru, user...)
	ru = append(ru, 0x00, 8)
	ru = append(ru, ebcdic(slu, 8)...)
	// X'60': 8-byte PCID, then the network-qualified CP name with its length.
	cp := ebcdic(netid+"."+plu, 0)
	ru = append(ru, 0x60, byte(9+len(cp)), 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, byte(len(cp)))
	ru = append(ru, cp...)
	// X'2C': transmission priority 1, COS name.
	cos := ebcdic("#CONNECT", 0)
	ru = append(ru, 0x2c, byte(2+len(cos)), 0x01, byte(len(cos)))
	ru = append(ru, cos...)
	// X'2B': maximum and current hop count 1, one X'46' TG descriptor naming
	// the partner CP.
	partner := ebcdic(netid+".SVC", 0)
	tg := []byte{0x46, byte(4 + len(partner)), 0x80, 0x00, byte(len(partner))}
	tg = append(tg, partner...)
	tg = append(tg, 0x00)
	tg[1] = byte(len(tg) - 2)
	ru = append(ru, 0x2b, byte(2+len(tg)), 0x01, 0x01)
	ru = append(ru, tg...)
	return append(request[:9:9], ru...)
}

func TestManagementResponseToAPPNBindWithUnqualifiedNames(t *testing.T) {
	request := appnManagementBind("SIM36", "QAALICE", "PING")
	response, err := CandidateManagementResponse(request, "QAALICE.SIM36", "SNUSNU.PING", 7)
	if err != nil {
		t.Fatalf("extended BIND with unqualified names rejected: %v", err)
	}
	// RSP(BIND) to an extended BIND: no PLU name, the user data, no URC,
	// no SLU name, then the FQPCID (6.5.7; Peer Protocols 3.5.11.2).
	ru := response[9:]
	if !bytes.Equal(response[6:9], []byte{0xeb, 0x80, 0x00}) || ru[27] != 0 {
		t.Fatalf("response % x: want a positive RSP(BIND) without the PLU name", response)
	}
	user := ru[29 : 29+int(ru[28])]
	if got := userSubfield(user, 3); !bytes.Equal(got, []byte{0x05, 0x03, 0x00, 0x03, 0x74, 0x10}) {
		t.Fatalf("session instance subfield = % x", got)
	}
	if userSubfield(user, 5) == nil {
		t.Fatal("no X'05' SLU name in the extended response")
	}
	rest := ru[29+len(user):]
	if len(rest) < 3 || rest[0] != 0 || rest[1] != 0 || rest[2] != 0x60 {
		t.Fatalf("after the user data: % x, want empty URC and SLU name, then X'60'", rest)
	}
}

// A refused BIND says which field was wrong.
func TestManagementRefusalNamesTheField(t *testing.T) {
	request := backLevelManagementBind("SIM36", "PING")
	request[9+24] = 0x22
	_, err := CandidateManagementResponse(request, "QAALICE.SIM36", "SNUSNU.PING", 7)
	if err == nil || !bytes.Contains([]byte(err.Error()), []byte("byte 24 = X'22'")) {
		t.Fatalf("error %v does not name byte 24", err)
	}
}
