package lu62

import (
	"encoding/hex"
	"testing"
)

// The System/36 ends a conversation with DEALLOCATE ABEND: an FMH-7 with
// CEB and a definite response requested. The positive response has the
// format indicator off (the S/36 unbinds with sense X'400F' when it is
// on) and carries the bracket identifier: X'8001' for the bracket the
// primary (the S/36) began with request 1. With the request's own sequence
// number instead the S/36 unbinds with sense X'200E'. Units from the sim36
// trace of SSP 7.5.
func TestS36DeallocateAbendResponse(t *testing.T) {
	bindPIU := mustHex(t, "2d00010100006b8000"+
		"31001307b0b050b10700878b80070602000000000000000823000008e2c9d4f3f6404040"+
		"1b0009024040404040404040050300032c100904e2c9d4f3f64040400008d7c9d5c740404040")
	response, err := CandidateUserResponse(bindPIU, "CYBER.SIM36", "SNUSNU.PING", nil, 1)
	if err != nil {
		t.Fatal(err)
	}
	hs, err := NewHalfSession(Session{Initiator: PartnerInitiated, Number: 2}, false, piuUnit(t, hex.EncodeToString(bindPIU)), piuUnit(t, hex.EncodeToString(response)))
	if err != nil {
		t.Fatal(err)
	}
	conv := NewConversation(hs)
	for _, piu := range []string{
		"2c00010100010a9180110502ff0003d1000006c1d7c9d5c7c400", // Attach, BB
		"2c0001010002019120000b12ffe5c5d9e2c9d6d5",             // version, CD
	} {
		if _, err := conv.Receive(piuUnit(t, piu)); err != nil {
			t.Fatal(err)
		}
	}
	hs.Take()
	events, err := conv.Receive(piuUnit(t, "2c00010100030b810107070864000080"))
	if err != nil {
		t.Fatal(err)
	}
	var confirm *ConversationEvent
	for i := range events {
		if events[i].Kind == EventConfirm {
			confirm = &events[i]
		}
	}
	if confirm == nil {
		t.Fatalf("FMH-7 asks for a definite response: %+v", events)
	}
	conv.Confirmed(confirm.Request)
	out := hs.Take()
	var rsp *Unit
	for i := range out {
		if !out[i].Expedited {
			rsp = &out[i]
		}
	}
	if rsp == nil || rsp.SNF != 0x8001 || rsp.RH != [3]byte{0x83, 0x80, 0} || len(rsp.RU) != 0 {
		t.Fatalf("response to the FMH-7: %+v", out)
	}
}
