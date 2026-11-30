package rws

import "github.com/friedkiwi/snusnu/sna/xid3"

// XID builds the secondary XID3 of a native-DLC 5494 controller: the CP
// name and node ID are the caller's, and the Product Set ID names hardware
// 5494 model 002 as in the 5494 VG0F firmware. Carriers without a DLC (such
// as AnyNet) do not use it.
func XID(cp string, nodeID [4]byte) (xid3.XID, error) {
	local, err := xid3.NewLocal(cp, "SVC", nodeID, 1, xid3.Secondary)
	if err != nil {
		return local, err
	}
	local.Vectors[2].Data = []byte{
		0, 0x16, 0x11, 1, 0x13, 0, 0x12,
		0xf5, 0xf4, 0xf9, 0xf4, 0xf0, 0xf0, 0xf2, 0xf0, 0xf0,
		0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf1,
	}
	local.Fixed[1] = byte(len(local.Fixed))
	for _, vector := range local.Vectors {
		local.Fixed[1] += byte(2 + len(vector.Data))
	}
	return local, local.Validate()
}
