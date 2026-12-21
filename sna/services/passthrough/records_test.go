package passthrough

import (
	"bytes"
	"testing"
)

// A System/38 asks for a Save Screen with the opcode alone: its record has
// no data. The client gets the Save command it answers, and its reply goes
// back to the target as a Save Screen record (#27).
func TestToClientSuppliesSaveCommand(t *testing.T) {
	record := []byte{0x00, 0x0a, 0x12, 0xa0, 0x00, 0x00, 0x04, 0x00, 0x00, 0x04}
	c, err := ToClient(record)
	if err != nil {
		t.Fatal(err)
	}
	if c.Opcode != OpSaveScreen || !bytes.Equal(c.Data, []byte{0x04, 0x02}) {
		t.Fatalf("client record %+v, want Save Screen with ESC X'02'", c)
	}

	image := []byte{0x04, 0x11, 0x01, 0x01, 0xc1}
	reply, _, err := FromClient(ClientRecord{Opcode: OpSaveScreen, Data: image})
	if err != nil {
		t.Fatal(err)
	}
	if reply[9] != OpSaveScreen || !bytes.HasSuffix(reply, image) {
		t.Fatalf("reply to the target %x", reply)
	}
}

// A Save Screen that carries its own data, as IBM i sends, passes as is.
func TestToClientKeepsSaveScreenData(t *testing.T) {
	record := dataRecord(0, 0, OpSaveScreen, nil, []byte{0x04, 0x02})
	c, err := ToClient(record)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(c.Data, []byte{0x04, 0x02}) {
		t.Fatalf("data %x", c.Data)
	}
	// Other opcodes with no data stay empty.
	c, err = ToClient(dataRecord(0, 0, OpInvite, nil, nil))
	if err != nil || len(c.Data) != 0 {
		t.Fatalf("invite: %+v %v", c, err)
	}
}
