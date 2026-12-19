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
// BIND to localSLU from remotePLU with a fixed-pacing response (windows
// negotiated from the BIND, receiveWindow, 1 to 7, the most this end takes)
// and RU sizes of at most 512 bytes. TH byte 1 is reserved and not checked;
// bytes 4-5, the expedited BIND's sequence number (OS/400 sends zero, VTAM
// numbers it), are echoed.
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
	case !bindRH(request):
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
	return secondaryResponse(b, negotiatedFixed(b.ru, receiveWindow, managementMaxRU, false), user), nil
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
	netid, err1 := encodeName(parts[0])
	lu, err2 := encodeName(parts[1])
	if err1 != nil || err2 != nil {
		return nil, ErrManagement
	}
	return append(append(netid, 0x4b), lu...), nil
}

// bindTrailingVectors checks the control vectors that follow a BIND's
// FQPCID (X'60'): an optional COS/TPF (X'2C': the transmission priority,
// then the COS name with its length, one to eight characters), an optional
// Route Selection (X'2B'), and any other vector, each within the RU.
// X'2B', X'2C' and X'60' may appear once; others may repeat (two X'0E'
// Network Name vectors, for one, are legal). An APPN guest appends X'2B' when it routes the BIND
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
		if seen[key] && (key == 0x2b || key == 0x2c || key == 0x60) {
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
