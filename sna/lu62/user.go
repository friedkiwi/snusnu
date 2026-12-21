package lu62

import (
	"bytes"
	"errors"
	"fmt"
)

// AnyMode, as the mode of a user-session response, accepts a user BIND
// for any mode name: the response echoes the BIND's (Peer Protocols
// SC31-6808-02, 3.5.11.2, subfield X'02': "Taken from the BIND, if present
// there"). SNASVCMG and CPSVCMG BINDs are never user sessions.
const AnyMode = "*"

var ErrUserBind = errors.New("unsupported user LU 6.2 BIND")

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

// CandidateUserResponse builds a fixed-pacing response for a blank-mode
// user BIND. It must not be sent before management, pacing, APPC Attach,
// and all local transport conditions have been negotiated.
func CandidateUserResponse(request []byte, expectedPLU, expectedSLU string, managementFQPCID []byte, receiveWindow byte) ([]byte, error) {
	return CandidateUserResponseMode(request, expectedPLU, expectedSLU, managementFQPCID, receiveWindow, "")
}

// CandidateUserResponseMode is CandidateUserResponse for a user BIND in
// mode: a mode name, "" for the blank mode, or AnyMode.
func CandidateUserResponseMode(request []byte, expectedPLU, expectedSLU string, managementFQPCID []byte, receiveWindow byte, mode string) ([]byte, error) {
	return candidateUserResponse(request, expectedPLU, expectedSLU, managementFQPCID, receiveWindow, false, mode)
}

// CandidateStandaloneUserResponse also accepts the captured V5R4 EE BIND
// profile after a carrier adapter has established its own control plane. The
// native FID2 service keeps the older strict candidate profile above.
func CandidateStandaloneUserResponse(request []byte, expectedPLU, expectedSLU string, receiveWindow byte) ([]byte, error) {
	return CandidateStandaloneUserResponseMode(request, expectedPLU, expectedSLU, receiveWindow, "")
}

// CandidateStandaloneUserResponseMode is CandidateStandaloneUserResponse
// for a user BIND in mode: a mode name, "" for the blank mode, or AnyMode.
func CandidateStandaloneUserResponseMode(request []byte, expectedPLU, expectedSLU string, receiveWindow byte, mode string) ([]byte, error) {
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
	return candidateUserResponse(request, expectedPLU, expectedSLU, nil, receiveWindow, true, mode)
}

// bindRH reports the RH of a BIND request: X'6B', then definite response 1
// with any of the queued-response, pacing and RLWI indicators (OS/400
// sends X'80' or X'85'; X'81' and X'84' are as valid), then X'00'.
func bindRH(request []byte) bool {
	return request[6] == 0x6b && request[7]&^(rhQRI|rhPI|rhRLWI) == rhDR1 && request[8] == 0
}

func candidateUserResponse(request []byte, expectedPLU, expectedSLU string, managementFQPCID []byte, receiveWindow byte, allowV5 bool, want string) ([]byte, error) {
	b, why := parseNegotiableBind(request)
	if why != "" {
		return nil, fmt.Errorf("%w: %s", ErrUserBind, why)
	}
	switch {
	case b.Management:
		return nil, fmt.Errorf("%w: mode %q is a management mode", ErrUserBind, b.Mode)
	case !sameLU(b.PLU, expectedPLU):
		return nil, fmt.Errorf("%w: PLU %s is not the partner %s", ErrUserBind, b.PLU, expectedPLU)
	case b.SLU != "" && !sameLU(b.SLU, expectedSLU):
		return nil, fmt.Errorf("%w: SLU %s is not %s", ErrUserBind, b.SLU, expectedSLU)
	case receiveWindow < 1 || receiveWindow > 3:
		return nil, fmt.Errorf("%w: receive window %d", ErrUserBind, receiveWindow)
	// TH byte 1 is reserved, and DAF' and OAF' may be zero: an APPN or LEN
	// independent LU's local-form session address (GA27-3136-20 4.2.2.1).
	case request[0] != 0x2d && request[0] != 0x2f:
		return nil, fmt.Errorf("%w: TH byte 0 X'%02X'", ErrUserBind, request[0])
	case !bindRH(request):
		return nil, fmt.Errorf("%w: RH % X", ErrUserBind, request[6:9])
	}
	// The native FID2 service takes RUs up to 1536 bytes (X'C7'), a
	// carrier's standalone service up to 32768 (X'8C').
	maxRU := byte(0xc7)
	if allowV5 {
		maxRU = 0x8c
	}
	mode, ok := modeOf(b.user)
	switch {
	case !ok || mode != b.Mode || want != AnyMode && mode != want:
		return nil, fmt.Errorf("%w: mode %q", ErrUserBind, mode)
	case !checkUserIdentity(b.user, expectedPLU):
		return nil, fmt.Errorf("%w: user data X'04' does not name the PLU %s", ErrUserBind, expectedPLU)
	// Each session has its own FQPCID: a user BIND may not reuse the
	// SNASVCMG session's.
	case b.extended() && len(managementFQPCID) != 0 && bytes.Equal(b.fqpcid, managementFQPCID):
		return nil, fmt.Errorf("%w: FQPCID is the SNASVCMG session's", ErrUserBind)
	}
	user, err := responseUserData(b, mode, expectedPLU, expectedSLU)
	if err != nil {
		return nil, fmt.Errorf("%w: user data: %w", ErrUserBind, err)
	}
	return secondaryResponse(b, negotiatedFixed(b.ru, receiveWindow, maxRU, false), user), nil
}
