package dlur

import (
	"bytes"
	"encoding/hex"
	"testing"
)

// The REQACTPU of SG24-5204 B.1.7: internal PU MPU00001, node ID
// 05DAA61A, DLUR USIBMRA.CM5HPRNN (an end node here).
func TestRequestActivation(t *testing.T) {
	pcid := [8]byte{1, 2, 3, 4, 5, 6, 7, 8}
	e, err := RequestActivation(0x05daa61a, "MPU00001", true, pcid, "USIBMRA.CM5HPRNN")
	if err != nil {
		t.Fatal(err)
	}
	got, err := e.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	want := "0000" + "1500" + "0011" + // GDS header, PIU length 2+15
		"2c0000000000" + "0b8000" + "41023e000010" + // FID2 TH, RH, REQACTPU internal PU
		"0e51" + "010100000000000000000000" + // CV X'51': release 1, end node, DLUR
		"0b0e" + "f1d4d7e4f0f0f0f0f1" + // CV X'0E': PU MPU00001
		"0881" + "020605daa61a" + // CV X'81': XID format 0
		"0f46" + "0791c9d5e3d7e4" + "069205daa61a" + // CV X'46': INTPU, ID block/number
		"1b60" + "0102030405060708" + "10" + "e4e2c9c2d4d9c14bc3d4f5c8d7d9d5d5" // CV X'60'
	w, _ := hex.DecodeString(want)
	w[1] = byte(len(w))
	if !bytes.Equal(got, w) {
		t.Fatalf("X'1500'\n got %x\nwant %x", got, w)
	}
	back, err := ParseAll(got)
	if err != nil || len(back) != 1 {
		t.Fatalf("ParseAll: %v %v", back, err)
	}
	if !bytes.Equal(back[0].PIU, e.PIU) || len(back[0].Vectors) != 5 {
		t.Fatalf("round trip: %+v", back[0])
	}
	p, err := ParsePIU(back[0].PIU)
	if err != nil || p.Describe() != "REQACTPU" {
		t.Fatalf("PIU %+v %v", p, err)
	}
}

func TestDescribeResponses(t *testing.T) {
	pos := PIU{RH: [3]byte{0x8b, 0x80, 0}, RU: []byte{0x41, 0x02, 0x3e}}
	if got := pos.Describe(); got != "+RSP(REQACTPU)" {
		t.Errorf("positive: %s", got)
	}
	neg := PIU{RH: [3]byte{0x8f, 0x90, 0}, RU: []byte{0x08, 0x40, 0x00, 0x02, 0x41, 0x02, 0x3e}}
	if got := neg.Describe(); got != "-RSP(REQACTPU) sense 08400002" {
		t.Errorf("negative: %s", got)
	}
	actpu := PIU{Expedited: true, RH: [3]byte{0x6b, 0x80, 0}, RU: []byte{0x11, 0x02, 0x01}}
	if got := actpu.Describe(); got != "ACTPU" {
		t.Errorf("ACTPU: %s", got)
	}
	b := PIU{Expedited: true, LocalAddr: 2, SNF: 0x19a9, RH: RHResponseSC, RU: []byte{0x0d}}.Marshal()
	if p, err := ParsePIU(b); err != nil || p.LocalAddr != 2 || p.SNF != 0x19a9 || !p.Expedited {
		t.Errorf("ParsePIU %+v %v", p, err)
	}
}

func TestParseNodeID(t *testing.T) {
	if v, err := ParseNodeID("05DE0001"); err != nil || v != 0x05de0001 {
		t.Errorf("05DE0001: %x %v", v, err)
	}
	for _, s := range []string{"", "05DE01", "00000001", "FFF00001", "05DE00G1"} {
		if _, err := ParseNodeID(s); err == nil {
			t.Errorf("%q accepted", s)
		}
	}
}

func TestParseRejects(t *testing.T) {
	for _, b := range [][]byte{{}, {0, 3}, {0, 8, 0x2c, 0, 0, 0, 0, 0}, {0, 10, 0x2c, 0, 0, 0, 0, 0, 0x0b, 0x80, 1}} {
		if _, err := Parse(b); err == nil {
			t.Errorf("%x accepted", b)
		}
	}
}

func TestAttach(t *testing.T) {
	f, err := Attach("SNUSNU.SVC", [6]byte{1, 2, 3, 4, 5, 6}, 1, [8]byte{9, 9, 9, 9, 9, 9, 9, 9})
	if err != nil {
		t.Fatal(err)
	}
	want, _ := hex.DecodeString("2c0502ff0003d0000004" + "22f0f0f6" + "00" +
		"130a" + "e2d5e4e2d5e44be2e5c3" + "010203040506" + "0001" + "08" + "0909090909090909")
	if !bytes.Equal(f, want) {
		t.Fatalf("FMH-5\n got %x\nwant %x", f, want)
	}
}
