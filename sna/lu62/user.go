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

// RequestFQPCID returns the fully qualified procedure correlation ID from a
// validated BIND. A session manager must retain this value until UNBIND.
func RequestFQPCID(request []byte) ([]byte, error) {
	b, err := ParseBind(request)
	if err != nil || b == nil {
		return nil, ErrUserBind
	}
	// The X'60' vector is found among the control vectors by key: other
	// vectors (X'2C', X'2B') may come before it.
	ru := request[9:]
	o, err := bindVector(ru, 0x60)
	if err != nil || o < 0 || int(ru[o+1]) < 12 || int(ru[o+1]) > 26 {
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
	b, why := parseNegotiableBind(request)
	if why != "" {
		return nil, fmt.Errorf("%w: %s", ErrUserBind, why)
	}
	if b.Management || b.Mode != "" || !sameLU(b.PLU, expectedPLU) || b.SLU != "" && !sameLU(b.SLU, expectedSLU) ||
		receiveWindow < 1 || receiveWindow > 3 {
		return nil, ErrUserBind
	}
	if (request[0] != 0x2d && request[0] != 0x2f) || request[1] != 0 || request[6] != 0x6b ||
		(request[7] != 0x80 && request[7] != 0x85) || request[8] != 0 || b.DAF == 0 || b.OAF == 0 {
		return nil, ErrUserBind
	}
	// The native FID2 service takes RUs up to 1536 bytes (X'C7'), a
	// carrier's standalone service up to 32768 (X'8C').
	maxRU := byte(0xc7)
	if allowV5 {
		maxRU = 0x8c
	}
	if mode, ok := modeOf(b.user); !ok || mode != "" || !checkUserIdentity(b.user, expectedPLU) {
		return nil, ErrUserBind
	}
	// Each session has its own FQPCID: a user BIND may not reuse the
	// SNASVCMG session's.
	if b.extended() && len(managementFQPCID) != 0 && bytes.Equal(b.fqpcid, managementFQPCID) {
		return nil, ErrUserBind
	}
	user, err := responseUserData(b, "", expectedPLU, expectedSLU)
	if err != nil {
		return nil, ErrUserBind
	}
	return secondaryResponse(b, negotiatedFixed(b.ru, 3, receiveWindow, maxRU, false), user), nil
}
