package lu62

import "errors"

var ErrManagementRequest = errors.New("invalid LU 6.2 management request")

// CandidateManagementBind constructs an active SNASVCMG BIND for a native
// FID2 association: BuildBind's 5494 profile in a FID2 PIU. The caller must
// generate fresh instance and token bytes, await a correlated positive
// response, and complete CNOS before user traffic.
func CandidateManagementBind(localCP, remoteCP string, daf, oaf byte, instance [8]byte, token [7]byte) ([]byte, error) {
	// A T2.1 source BIND carries SIDL in DAF and SIDH in OAF. The 5494's
	// first source-assigned LFSID is 0200, so DAF=00 is valid here.
	if oaf == 0 || instance == [8]byte{} || token[0] != 0x23 || token[5] != 0x80 || token[6] != 0 ||
		token[1] == 0 && token[2] == 0 && token[3] == 0 && token[4] == 0 {
		return nil, ErrManagementRequest
	}
	u, _, err := BuildBind(BindParams{Profile: Profile5494, PLU: localCP, SLU: remoteCP, Mode: "SNASVCMG", PCID: instance})
	if err != nil {
		return nil, ErrManagementRequest
	}
	return sourceBindPIU(u, daf, oaf), nil
}

// sourceBindPIU puts a BIND built by BuildBind in a FID2 PIU (expedited,
// ODAI 1) on the source-assigned address pair.
func sourceBindPIU(u Unit, daf, oaf byte) []byte {
	return append([]byte{0x2f, 0, daf, oaf, 0, 0, u.RH[0], u.RH[1], u.RH[2]}, u.RU...)
}
