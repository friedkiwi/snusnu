package lu62

import "errors"

var ErrControllerBind = errors.New("invalid 5494 controller BIND parameters")

// Candidate5494ControllerBind constructs the IBM-defined LU 6.2 controller
// BIND with mode QRMTWSC: BuildBind's 5494 profile in a FID2 PIU. The 5494
// controller application must first complete CNOS and must use fresh PCID
// bytes. The controller Attach and the separate network-management NMVT
// device announcement are outside this function.
func Candidate5494ControllerBind(localLU, remoteLU, localCP string, daf, oaf, maxRU byte, pcid [8]byte) ([]byte, error) {
	if daf == 0 || oaf == 0 || maxRU < 0x85 || maxRU > 0x87 || pcid == [8]byte{} {
		return nil, ErrControllerBind
	}
	// The controlling CP and LU share a NETID (BuildBind checks it); their
	// resource names may differ.
	u, _, err := BuildBind(BindParams{Profile: Profile5494, PLU: localLU, SLU: remoteLU, Mode: "QRMTWSC", MaxRU: maxRU, PCID: pcid, PCIDCP: localCP})
	if err != nil {
		return nil, ErrControllerBind
	}
	return sourceBindPIU(u, daf, oaf), nil
}
