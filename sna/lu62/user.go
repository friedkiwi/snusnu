package lu62

import (
	"bytes"
	"errors"
	"fmt"
)

var ErrUserBind = errors.New("unsupported user LU 6.2 BIND")

// blankMode is the user data's mode name of a default-mode session.
var blankMode = []byte{0x40, 0x40, 0x40, 0x40, 0x40, 0x40, 0x40, 0x40}

// bindUserData checks the structured user data of an LU 6.2 BIND (SNA
// Formats, BIND user data): a leading X'00', then subfields led by their
// length. The mode name (X'02') must be mode; the network-qualified PLU
// name (X'04'), when present, must be plu, and needIdentity requires it
// and the session instance identifier (X'03'). The random data (X'13'), which V3R2
// omits, and subfields this end does not use are skipped.
func bindUserData(user, mode, plu []byte, needIdentity bool) error {
	if len(user) < 1 || user[0] != 0 {
		return ErrUserBind
	}
	var hasMode, instance, identity bool
	for cursor := 1; cursor < len(user); {
		n := int(user[cursor])
		if n < 1 || cursor+1+n > len(user) {
			return ErrUserBind
		}
		field := user[cursor+1 : cursor+1+n]
		switch field[0] {
		case 2:
			if !bytes.Equal(bytes.TrimRight(field[1:], "\x40"), bytes.TrimRight(mode, "\x40")) || hasMode {
				return ErrUserBind
			}
			hasMode = true
		case 3:
			if n < 2 || field[1] != 1 || instance {
				return ErrUserBind
			}
			instance = true
		case 4:
			if !bytes.Equal(field[1:], plu) || identity {
				return ErrUserBind
			}
			identity = true
		}
		cursor += 1 + n
	}
	if !hasMode || needIdentity && (!instance || !identity) {
		return ErrUserBind
	}
	return nil
}

var v4UserFixed = []byte{
	0x31, 0, 0x13, 7, 0xb0, 0xb0, 0x51, 0x33, 3, 0x83, 0xc7, 0xc7, 0x83, 3, 6, 2,
	0, 0, 0, 0, 0, 0, 0, 0x94, 0x43, 0x40, 0,
}

// RequestFQPCID returns the fully qualified procedure correlation ID from a
// validated BIND. A session manager must retain this value until UNBIND.
func RequestFQPCID(request []byte) ([]byte, error) {
	b, err := ParseBind(request)
	if err != nil || b == nil {
		return nil, ErrUserBind
	}
	ru := request[9:]
	o := 27
	for i := 0; i < 4; i++ {
		if o >= len(ru) {
			return nil, ErrUserBind
		}
		n := int(ru[o])
		o++
		if o+n > len(ru) {
			return nil, ErrUserBind
		}
		o += n
	}
	if len(ru[o:]) < 14 || ru[o] != 0x60 || int(ru[o+1]) < 12 || int(ru[o+1]) > 26 || o+2+int(ru[o+1]) > len(ru) {
		return nil, ErrUserBind
	}
	v := ru[o : o+2+int(ru[o+1])]
	if int(v[10])+9 != int(v[1]) {
		return nil, ErrUserBind
	}
	return append([]byte(nil), v...), nil
}

// CandidateUserResponse builds a fixed-pacing response for the captured V4R4
// blank-mode user BIND. It must not be sent before management, pacing, APPC
// Attach, and all local transport conditions have been negotiated.
func CandidateUserResponse(request []byte, expectedPLU, expectedSLU string, managementFQPCID []byte, receiveWindow byte) ([]byte, error) {
	return candidateUserResponse(request, expectedPLU, expectedSLU, managementFQPCID, receiveWindow, false)
}

// CandidateStandaloneUserResponse also accepts the captured V5R4 EE BIND
// profile after a carrier adapter has established its own control plane. The
// native FID2 service keeps the older strict candidate profile above.
func CandidateStandaloneUserResponse(request []byte, expectedPLU, expectedSLU string, receiveWindow byte) ([]byte, error) {
	// OS/400 can use SNASVCMG for a session addressed to an application LU.
	// The carrier adapter must already have authorized that LU and CP pair.
	bind, err := ParseBind(request)
	if err == nil && bind != nil && bind.Mode == "SNASVCMG" {
		response, err := managementResponse(request, expectedPLU, expectedSLU, receiveWindow, true)
		if err != nil {
			return nil, fmt.Errorf("%w: %w", ErrUserBind, err)
		}
		return response, nil
	}
	return candidateUserResponse(request, expectedPLU, expectedSLU, nil, receiveWindow, true)
}

func candidateUserResponse(request []byte, expectedPLU, expectedSLU string, managementFQPCID []byte, receiveWindow byte, allowV5 bool) ([]byte, error) {
	b, err := ParseBind(request)
	if err != nil || b == nil || b.Management || b.Mode != "" || b.PLU != expectedPLU || b.SLU != expectedSLU || receiveWindow < 1 || receiveWindow > 3 {
		return nil, ErrUserBind
	}
	if len(request) < 9+28 || (request[0] != 0x2d && request[0] != 0x2f) || request[1] != 0 || request[6] != 0x6b ||
		(request[7] != 0x80 && request[7] != 0x85) || request[8] != 0 || b.DAF == 0 || b.OAF == 0 {
		return nil, ErrUserBind
	}
	ru := request[9:]
	// V4R4 offers 1536-byte RUs (X'C7'), V5R4 EE 32768 (X'8C'), both with
	// or without adaptive pacing; see fixedBindMatches. The native FID2
	// service takes RUs up to 1536 bytes, a carrier's standalone service up
	// to 32768.
	if !fixedBindMatches(ru, v4UserFixed) {
		return nil, ErrUserBind
	}
	maxRU := byte(0xc7)
	if allowV5 {
		maxRU = 0x8c
	}
	plu, err := encodeLUName(expectedPLU)
	if err != nil || len(ru) < 28+len(plu) || int(ru[27]) != len(plu) || !bytes.Equal(ru[28:28+len(plu)], plu) {
		return nil, ErrUserBind
	}
	o := 28 + len(plu)
	if o >= len(ru) {
		return nil, ErrUserBind
	}
	n := int(ru[o])
	o++
	if o+n >= len(ru) || bindUserData(ru[o:o+n], blankMode, plu, false) != nil {
		return nil, ErrUserBind
	}
	o += n
	slu, err := encodeLUName(expectedSLU)
	if err != nil || o+2+len(slu) > len(ru) || ru[o] != 0 || ru[o+1] != byte(len(slu)) || !bytes.Equal(ru[o+2:o+2+len(slu)], slu) {
		return nil, ErrUserBind
	}
	o += 2 + len(slu)
	fq, err := RequestFQPCID(request)
	if err != nil || (len(managementFQPCID) != 0 && bytes.Equal(fq, managementFQPCID)) || o+len(fq) > len(ru) || !bytes.Equal(ru[o:o+len(fq)], fq) {
		return nil, ErrUserBind
	}
	if cos, ok := bindTrailingVectors(ru[o+len(fq):]); !ok || !cos {
		return nil, ErrUserBind
	}
	responseUser := []byte{0, 9, 2, 0x40, 0x40, 0x40, 0x40, 0x40, 0x40, 0x40, 0x40, 2, 3, 2, byte(1 + len(slu)), 5}
	responseUser = append(responseUser, slu...)
	fixed := append([]byte(nil), ru[:27]...)
	fixed[8], fixed[9], fixed[12], fixed[13] = 3, receiveWindow, 0x80|receiveWindow, 3
	negotiateRUSizes(fixed, ru, maxRU)
	fixed[23], fixed[24] = 0, 0x23
	response := []byte{request[0], 0, b.OAF, b.DAF, 0, 0, 0xeb, 0x80, 0}
	response = append(response, fixed...)
	response = append(response, 0, byte(len(responseUser)))
	response = append(response, responseUser...)
	response = append(response, 0, 0)
	response = append(response, fq...)
	return response, nil
}
