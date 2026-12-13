package lu62

import (
	"bytes"
	"errors"
	"strings"
)

var ErrManagement = errors.New("unsupported management BIND")

var v4ManagementFixed = []byte{
	0x31, 0, 0x13, 7, 0xb0, 0xb0, 0x51, 0x33, 7, 0x87, 0x86, 0x86, 0x87, 7, 6, 2,
	0, 0, 0, 0, 0, 0, 0, 0x94, 0x43, 0x40, 0,
}
var managementResponseFixed = []byte{
	0x31, 0, 0x13, 7, 0xb0, 0xb0, 0x51, 0x33, 0, 0x80, 0x86, 0x86, 0x80, 0, 6, 2,
	0, 0, 0, 0, 0, 0, 0, 0, 0x23, 0x40, 0,
}

// managementMaxRU is the largest RU (768 bytes) an SNASVCMG session takes
// here: the size V4R4 and V5R4 offer, and plenty for CNOS.
const managementMaxRU = 0x86

var snaSvcMode = []byte{0xe2, 0xd5, 0xc1, 0xe2, 0xe5, 0xc3, 0xd4, 0xc7}

// CandidateManagementResponse builds a fixed one-stage V4R4 SNASVCMG BIND
// response with a bounded local receive window. A node must implement pacing,
// CNOS, parallel sessions, and CONFIRM before
// transmitting this response. This function alone never activates a session.
func CandidateManagementResponse(request []byte, remotePLU, localSLU string, receiveWindow byte) ([]byte, error) {
	b, err := ParseBind(request)
	if err != nil || b == nil || !b.Management || b.Mode != "SNASVCMG" || b.PLU != remotePLU || b.SLU != localSLU || receiveWindow < 1 || receiveWindow > 7 {
		return nil, ErrManagement
	}
	if len(request) < 9+28 || request[1] != 0 || request[4] != 0 || request[5] != 0 || request[6] != 0x6b ||
		(request[7] != 0x80 && request[7] != 0x85) || request[8] != 0 {
		return nil, ErrManagement
	}
	ru := request[9:]
	if !fixedBindMatches(ru, v4ManagementFixed) {
		return nil, ErrManagement
	}
	pluName, err := encodeLUName(remotePLU)
	if err != nil || len(ru) < 28+len(pluName) || int(ru[27]) != len(pluName) || !bytes.Equal(ru[28:28+len(pluName)], pluName) {
		return nil, ErrManagement
	}
	_, offset, err := nameAt(ru, 27, true)
	if err != nil || offset >= len(ru) {
		return nil, ErrManagement
	}
	userLen := int(ru[offset])
	offset++
	if offset+userLen >= len(ru) {
		return nil, ErrManagement
	}
	if bindUserData(ru[offset:offset+userLen], snaSvcMode, pluName, true) != nil {
		return nil, ErrManagement
	}
	offset += userLen
	if ru[offset] != 0 {
		return nil, ErrManagement
	}
	_, offset, err = nameAt(ru, offset+1, true)
	if err != nil || len(ru[offset:]) < 2 {
		return nil, ErrManagement
	}
	fq := ru[offset:]
	if fq[0] != 0x60 || int(fq[1]) < 12 || int(fq[1]) > 26 || len(fq) < 2+int(fq[1]) {
		return nil, ErrManagement
	}
	vectorEnd := 2 + int(fq[1])
	if _, ok := bindTrailingVectors(fq[vectorEnd:]); !ok {
		return nil, ErrManagement
	}
	fq = fq[:vectorEnd]
	if int(fq[10])+9 != int(fq[1]) {
		return nil, ErrManagement
	}
	sluName, err := encodeLUName(localSLU)
	if err != nil {
		return nil, err
	}
	userResponse := []byte{0, 9, 2}
	userResponse = append(userResponse, snaSvcMode...)
	userResponse = append(userResponse, 2, 3, 2, byte(1+len(sluName)), 5)
	userResponse = append(userResponse, sluName...)
	response := []byte{request[0], 0, b.OAF, b.DAF, 0, 0, 0xeb, 0x80, 0}
	fixed := append([]byte(nil), managementResponseFixed...)
	fixed[8], fixed[9], fixed[12], fixed[13] = 7, receiveWindow, 0x80|receiveWindow, 7
	negotiateRUSizes(fixed, ru, managementMaxRU)
	fixed[25] = request[9+25] // echo the adaptive pacing indicator
	response = append(response, fixed...)
	response = append(response, 0, byte(len(userResponse)))
	response = append(response, userResponse...)
	response = append(response, 0, 0)
	response = append(response, fq...)
	return response, nil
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
