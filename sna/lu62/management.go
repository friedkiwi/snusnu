package lu62

import (
	"errors"
	"fmt"
	"strings"
)

var ErrManagement = errors.New("unsupported management BIND")

// managementMaxRU is the largest RU (512 bytes) an SNASVCMG session takes
// here: the size V4R4 and V5R4 offer, and plenty for CNOS.
const managementMaxRU = 0x86

var snaSvcMode = []byte{0xe2, 0xd5, 0xc1, 0xe2, 0xe5, 0xc3, 0xd4, 0xc7}

// CandidateManagementResponse answers a partner's negotiable SNASVCMG
// BIND to localSLU from remotePLU with a one-stage response (window 7 from
// this end, receiveWindow, 1 to 7, to it) and RU sizes of at most 512 bytes.
// The BIND may be extended (IBM i) or nonextended (a back-level LEN node such
// as a System/36), with names qualified or not; see bindnegotiate.go. A node
// must implement pacing, CNOS, parallel sessions, and CONFIRM before
// transmitting this response. This function alone never activates a session.
func CandidateManagementResponse(request []byte, remotePLU, localSLU string, receiveWindow byte) ([]byte, error) {
	b, why := parseNegotiableBind(request)
	if why != "" {
		return nil, fmt.Errorf("%w: %s", ErrManagement, why)
	}
	switch {
	case !b.Management || b.Mode != "SNASVCMG":
		return nil, fmt.Errorf("%w: mode %q is not SNASVCMG", ErrManagement, b.Mode)
	case !sameLU(b.PLU, remotePLU):
		return nil, fmt.Errorf("%w: PLU %s is not the partner %s", ErrManagement, b.PLU, remotePLU)
	case b.SLU != "" && !sameLU(b.SLU, localSLU):
		return nil, fmt.Errorf("%w: SLU %s is not %s", ErrManagement, b.SLU, localSLU)
	case receiveWindow < 1 || receiveWindow > 7:
		return nil, fmt.Errorf("%w: receive window %d", ErrManagement, receiveWindow)
	case request[1] != 0 || request[4] != 0 || request[5] != 0:
		return nil, fmt.Errorf("%w: TH % X is not a session's FID2 header", ErrManagement, request[:6])
	case request[6] != 0x6b || (request[7] != 0x80 && request[7] != 0x85) || request[8] != 0:
		return nil, fmt.Errorf("%w: RH % X", ErrManagement, request[6:9])
	case b.ru[24]&0x03 != 0x03:
		// SNASVCMG carries CNOS, so it is a parallel-session pair (Peer
		// Protocols 4.9.3).
		return nil, fmt.Errorf("%w: BIND byte 24 = X'%02X': SNASVCMG needs parallel sessions and CNOS", ErrManagement, b.ru[24])
	case !checkUserIdentity(b.user, remotePLU):
		return nil, fmt.Errorf("%w: user data X'04' does not name the PLU %s", ErrManagement, remotePLU)
	}
	user, err := responseUserData(b, "SNASVCMG", remotePLU, localSLU)
	if err != nil {
		return nil, fmt.Errorf("%w: user data: %w", ErrManagement, err)
	}
	return secondaryResponse(b, negotiatedFixed(b.ru, 7, receiveWindow, managementMaxRU, false), user), nil
}

// managementResponse is CandidateManagementResponse; keepProfile copies the
// request's bytes 23-25 into it. The guest accepts the CP response when
// these negotiated profile bytes retain its supported security,
// synchronization, and limited-resource settings; the response still
// selects a bounded receive window. V5R4 accepted the seven-frame
// management window in the live exchange and aborted the BIND when offered
// three frames.
func managementResponse(request []byte, remotePLU, localSLU string, receiveWindow byte, keepProfile bool) ([]byte, error) {
	response, err := CandidateManagementResponse(request, remotePLU, localSLU, receiveWindow)
	if err != nil {
		return nil, err
	}
	if keepProfile {
		copy(response[9+23:9+26], request[9+23:9+26])
	}
	return response, nil
}

func encodeLUName(name string) ([]byte, error) {
	parts := strings.Split(name, ".")
	if len(parts) != 2 || len(parts[0]) == 0 || len(parts[0]) > 8 || len(parts[1]) == 0 || len(parts[1]) > 8 {
		return nil, ErrManagement
	}
	out := make([]byte, 0, len(name))
	for i := 0; i < len(name); i++ {
		c := name[i]
		switch {
		case c >= 'A' && c <= 'I':
			out = append(out, 0xc1+c-'A')
		case c >= 'J' && c <= 'R':
			out = append(out, 0xd1+c-'J')
		case c >= 'S' && c <= 'Z':
			out = append(out, 0xe2+c-'S')
		case c >= '0' && c <= '9':
			out = append(out, 0xf0+c-'0')
		case c == '.':
			out = append(out, 0x4b)
		default:
			return nil, ErrManagement
		}
	}
	return out, nil
}

// bindTrailingVectors checks the control vectors that follow a BIND's
// FQPCID (X'60'): an optional COS/TPF (X'2C': the transmission priority,
// then the COS name with its length, one to eight characters), an optional
// Route Selection (X'2B'), and any other vector, each at most once and
// within the RU. An APPN guest appends X'2B' when it routes the BIND
// itself; the concentrator ends the route, so the vector is checked for
// bounds only and not echoed in RSP(BIND). Vectors this end does not use
// (X'66' and later ones) are skipped. It reports whether X'2C' was present.
func bindTrailingVectors(tail []byte) (cos bool, ok bool) {
	seen := map[byte]bool{}
	for len(tail) > 0 {
		if len(tail) < 2 || len(tail) < 2+int(tail[1]) {
			return false, false
		}
		key, n := tail[0], int(tail[1])
		if seen[key] {
			return false, false
		}
		seen[key] = true
		switch key {
		case 0x2c:
			if n < 2 || int(tail[3])+2 > n {
				return false, false
			}
		case 0x2b:
			// Maximum and current hop counts, then X'46' TG descriptors.
			if n < 2 || tail[3] > tail[2] {
				return false, false
			}
		}
		tail = tail[2+n:]
	}
	return seen[0x2c], true
}
