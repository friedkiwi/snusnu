package apingd

import (
	"bytes"
	"encoding/hex"
	"errors"
	"testing"
)

func TestV4R4APINGVersionAndEcho(t *testing.T) {
	request, _ := hex.DecodeString("000f12ff01022b02d6e261f4f0f000")
	want, _ := hex.DecodeString("000e12ff01022b024f532f343030")
	got, err := VersionResponse(request, "OS/400")
	if err != nil || !bytes.Equal(got, want) {
		t.Fatalf("version: %x, %v", got, err)
	}
	packet, _ := hex.DecodeString("001412ff00000000000000000000000000000000")
	result, err := Echo([][]byte{packet})
	if err != nil || !bytes.Equal(result[0], packet) {
		t.Fatalf("echo: %x, %v", result, err)
	}
	packet[3] = 0
	if result[0][3] != 0xff {
		t.Fatal("echo aliases caller buffer")
	}
}

func TestLiveV5R4APINGVersionRecord(t *testing.T) {
	// V5R4 EE omits the trailing reserved zero from the V4R4 request.
	request, _ := hex.DecodeString("000e12ff01022b0289f561d6e200")
	want, _ := hex.DecodeString("000e12ff01022b024f532f343030")
	got, err := VersionResponse(request, "OS/400")
	if err != nil || !bytes.Equal(got, want) {
		t.Fatalf("live V5R4 version: %x, %v", got, err)
	}
}

func TestRejectMalformedRecords(t *testing.T) {
	for _, input := range [][]byte{{}, {0}, {0, 4, 1}, {0, 2, 0}} {
		if _, err := Echo([][]byte{input}); !errors.Is(err, ErrRecord) {
			t.Fatalf("%x: %v", input, err)
		}
	}
	if _, err := VersionResponse([]byte{0, 2}, "SNUSNU"); !errors.Is(err, ErrRecord) {
		t.Fatal(err)
	}
}

func TestMappedRecordBoundaries(t *testing.T) {
	data, _ := hex.DecodeString("000812ff00000000000812ff00000000")
	records, err := ParseMappedRecords(data)
	if err != nil || len(records) != 2 || !bytes.Equal(records[0], data[:8]) || !bytes.Equal(records[1], data[8:]) {
		t.Fatalf("mapped records: %x, %v", records, err)
	}
	data[2] = 0
	if records[0][2] != 0x12 {
		t.Fatal("records alias input")
	}
	for _, invalid := range [][]byte{{0}, {0, 0}, {0, 8, 1}, {0, 2, 0}} {
		if _, err := ParseMappedRecords(invalid); !errors.Is(err, ErrRecord) {
			t.Fatalf("accepted %x: %v", invalid, err)
		}
	}
}

// Another APING release's version numbers and system type, with more
// bytes, are answered with this APINGD's version.
func TestAPINGVersionRecordOfAnotherRelease(t *testing.T) {
	request, _ := hex.DecodeString("001212ff02052c0ad7c3c1d7d7d3000000")
	want, _ := hex.DecodeString("000e12ff01022b024f532f343030")
	request[1] = byte(len(request))
	got, err := VersionResponse(request, "OS/400")
	if err != nil || !bytes.Equal(got, want) {
		t.Fatalf("other release: %x, %v", got, err)
	}
}

// VTAM's largest packet, 32763 bytes (SC31-8779 DISPLAY APING, SIZE
// 1-32763), makes a 32767-byte record with its length and X'12FF'.
func TestLargestAPINGRecord(t *testing.T) {
	record := make([]byte, 32767)
	record[0], record[1], record[2], record[3] = 0x7f, 0xff, 0x12, 0xff
	if err := ValidRecord(record); err != nil {
		t.Fatal(err)
	}
	if records, err := ParseMappedRecords(append(append([]byte(nil), record...), record...)); err != nil || len(records) != 2 {
		t.Fatalf("two largest records: %d %v", len(records), err)
	}
	if err := ValidRecord(append(record, 0)); !errors.Is(err, ErrRecord) {
		t.Fatalf("32768-byte record: %v", err)
	}
}
