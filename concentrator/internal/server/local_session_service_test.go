package server

import (
	"bytes"
	"encoding/hex"
	"os"
	"strings"
	"testing"

	wire "github.com/friedkiwi/snusnu/concentrator/internal/wire/routesv1"
	"github.com/friedkiwi/snusnu/sna/lu62"
)

func TestLocalAPINGSessionProfileVersionAndEcho(t *testing.T) {
	conn, result := openLocalTestCircuit(t, localTestRouter{email: "ee-session@example.com", router: "EE session router", netid: "PEERNET", cp: "CP", lu: "LU", profile: wire.CircuitProfile_CIRCUIT_PROFILE_SESSION_V1}, "session open rejected: %+v")
	send := func(event *wire.SessionEvent) {
		sendTestEnvelope(t, conn, &wire.WsEnvelope_CircuitEvent{CircuitEvent: &wire.CircuitEvent{CircuitId: result.CircuitId, Event: &wire.CircuitEvent_SessionEvent{SessionEvent: event}}})
	}
	read := func() *wire.SessionEvent {
		event := expectTestBody(t, conn, "event").GetCircuitEvent()
		if event.GetSessionEvent() == nil {
			t.Fatalf("missing session event: %+v", event)
		}
		return event.GetSessionEvent()
	}
	ack := func(total uint64) {
		sendTestEnvelope(t, conn, &wire.WsEnvelope_CircuitCredit{CircuitCredit: &wire.CircuitCredit{CircuitId: result.CircuitId, AllowanceBytes: 1500 + total}})
	}
	bind := userBindForLocalService()[4:]
	send(&wire.SessionEvent{Event: &wire.SessionEvent_BindRequest{BindRequest: bind}})
	bindResult := read().GetBindResult()
	if bindResult == nil || !bindResult.Accepted || len(bindResult.ReducedUnit) < 6 || bindResult.ReducedUnit[5] != 0x31 {
		t.Fatalf("user BIND result: %+v", bindResult)
	}
	if credit := expectTestBody(t, conn, "credit").GetCircuitCredit(); credit.AllowanceBytes != 1500+uint64(len(bind)) {
		t.Fatalf("BIND inbound credit: %+v", credit)
	}
	outbound := uint64(len(bindResult.ReducedUnit))
	ack(outbound)
	// The live V5R4 EE APINGD FMH-5 Attach as the EE relay delivers it: the
	// RH as the peer sent it, pacing indicator set (receive window 1).
	attach := []byte{0, 1, 0x0a, 0x91, 0}
	ru, _ := hex.DecodeString("2f0502ff0003d1004006c1d7c9d5c7c400140be2d6d3d5c5e34be2d5c1c2e385edf404aa000108b024ee8df83c8000")
	attach = append(attach, ru...)
	send(&wire.SessionEvent{Event: &wire.SessionEvent_Information{Information: &wire.SessionInformation{ReducedUnit: attach}}})
	if grant := read().GetPacingCredit(); grant == nil || grant.Normal != 1 {
		t.Fatalf("Attach grant: %+v", grant)
	}
	expectTestBody(t, conn, "credit")
	version, _ := hex.DecodeString("000e12ff01022b0289f561d6e200")
	request := append([]byte{0, 2, 1, 0x91, 0x20}, version...)
	send(&wire.SessionEvent{Event: &wire.SessionEvent_Information{Information: &wire.SessionInformation{ReducedUnit: request}}})
	if grant := read().GetPacingCredit(); grant == nil || grant.Normal != 1 {
		t.Fatalf("version grant: %+v", grant)
	}
	reply := read().GetInformation()
	wantVersion, _ := hex.DecodeString("000e12ff01022b02534e55534e55")
	if reply == nil || !bytes.Equal(reply.ReducedUnit[5:], wantVersion) {
		t.Fatalf("version reply: %+v", reply)
	}
	expectTestBody(t, conn, "credit")
	outbound += uint64(len(reply.ReducedUnit))
	ack(outbound)
	// The peer's IPR for the paced version reply: one pacing response.
	send(&wire.SessionEvent{Event: &wire.SessionEvent_PacingCredit{PacingCredit: &wire.SessionPacingCredit{Normal: 1}}})
	packet, _ := hex.DecodeString("001412ff00000000000000000000000000000000")
	request = append([]byte{0, 3, 3, 0x91, 0x20}, packet...)
	send(&wire.SessionEvent{Event: &wire.SessionEvent_Information{Information: &wire.SessionInformation{ReducedUnit: request}}})
	if grant := read().GetPacingCredit(); grant == nil || grant.Normal != 1 {
		t.Fatalf("echo grant: %+v", grant)
	}
	reply = read().GetInformation()
	if reply == nil || !bytes.Equal(reply.ReducedUnit[5:], packet) {
		t.Fatalf("echo reply: %+v", reply)
	}
	expectTestBody(t, conn, "credit")
	outbound += uint64(len(reply.ReducedUnit))
	ack(outbound)
	noEcho, _ := hex.DecodeString("000812ff00000000000812ff00000000")
	request = append([]byte{0, 4, 3, 0xa1, 0}, noEcho...)
	send(&wire.SessionEvent{Event: &wire.SessionEvent_Information{Information: &wire.SessionInformation{ReducedUnit: request}}})
	if grant := read().GetPacingCredit(); grant == nil || grant.Normal != 1 {
		t.Fatalf("no-echo grant: %+v", grant)
	}
	reply = read().GetInformation()
	if reply == nil || !bytes.Equal(reply.ReducedUnit, []byte{0x80, 0, 0x83, 0xa0, 0}) {
		t.Fatalf("no-echo positive response: %+v", reply)
	}
	expectTestBody(t, conn, "credit")
	outbound += uint64(len(reply.ReducedUnit))
	ack(outbound)
	send(&wire.SessionEvent{Event: &wire.SessionEvent_Information{Information: &wire.SessionInformation{ReducedUnit: []byte{0, 5, 0x4b, 0xa1, 1, 4, 0, 6}}}})
	if grant := read().GetPacingCredit(); grant == nil || grant.Normal != 1 || grant.Expedited != 0 {
		t.Fatalf("CONFIRM pacing grant: %+v", grant)
	}
	reply = read().GetInformation()
	if reply == nil || !bytes.Equal(reply.ReducedUnit, []byte{0x80, 0, 0xcb, 0xa0, 0, 4}) {
		t.Fatalf("CONFIRM reply: %+v", reply)
	}
	expectTestBody(t, conn, "credit")
	outbound += uint64(len(reply.ReducedUnit))
	ack(outbound)
	send(&wire.SessionEvent{Event: &wire.SessionEvent_Information{Information: &wire.SessionInformation{ReducedUnit: []byte{0, 6, 0x4b, 0x91, 0, 0x70}}}})
	if grant := read().GetPacingCredit(); grant == nil || grant.Normal != 1 {
		t.Fatalf("BIS grant: %+v", grant)
	}
	reply = read().GetInformation()
	if reply == nil || !bytes.Equal(reply.ReducedUnit, []byte{0, 3, 0x4b, 0xb0, 0, 0x70}) {
		t.Fatalf("BIS reply: %+v", reply)
	}
	expectTestBody(t, conn, "credit")
	outbound += uint64(len(reply.ReducedUnit))
	ack(outbound)
	fq, err := lu62.RequestFQPCID(userBindForLocalService())
	if err != nil {
		t.Fatal(err)
	}
	unbind := append([]byte{0, 0, 0x6b, 0x80, 0, 0x32, 1, 0, 0, 0, 0}, fq...)
	send(&wire.SessionEvent{Event: &wire.SessionEvent_Unbind{Unbind: unbind}})
	unbindReply := read().GetUnbind()
	if !bytes.Equal(unbindReply, []byte{0, 0, 0xeb, 0x80, 0, 0x32}) {
		t.Fatalf("UNBIND reply: %x", unbindReply)
	}
	expectTestBody(t, conn, "credit")
}

func TestLocalAPINGSessionAcceptsSanitizedV5R4EEBind(t *testing.T) {
	encoded, err := os.ReadFile("../../../sna/lu62/testdata/v5r4_ee_bind_request.hex")
	if err != nil {
		t.Fatal(err)
	}
	reduced, err := hex.DecodeString(strings.TrimSpace(string(encoded)))
	if err != nil {
		t.Fatal(err)
	}
	conn, result := openLocalTestCircuit(t, localTestRouter{email: "v5-ee-bind@example.com", router: "V5 EE router", netid: "NETAAA", cp: "CPAA", lu: "LUAA", profile: wire.CircuitProfile_CIRCUIT_PROFILE_SESSION_V1}, "V5 session open rejected: %+v")
	sendTestEnvelope(t, conn, &wire.WsEnvelope_CircuitEvent{CircuitEvent: &wire.CircuitEvent{CircuitId: result.CircuitId, Event: &wire.CircuitEvent_SessionEvent{SessionEvent: &wire.SessionEvent{Event: &wire.SessionEvent_BindRequest{BindRequest: reduced}}}}})
	response := expectTestBody(t, conn, "event").GetCircuitEvent().GetSessionEvent().GetBindResult()
	if response == nil || !response.Accepted || len(response.ReducedUnit) < 32 || response.ReducedUnit[2] != 0xeb || response.ReducedUnit[5] != 0x31 {
		t.Fatalf("V5 BIND rejected or malformed: %+v", response)
	}
	if response.ReducedUnit[15] != 0x8c || response.ReducedUnit[16] != 0x8c {
		t.Fatalf("V5 normal-flow RU size lost: %x", response.ReducedUnit[5:22])
	}
	if credit := expectTestBody(t, conn, "credit").GetCircuitCredit(); credit.AllowanceBytes != 1500+uint64(len(reduced)) {
		t.Fatalf("V5 BIND inbound credit: %+v", credit)
	}
}

func TestLocalAPINGSessionAcceptsV5R4EESNASVCMGPingBind(t *testing.T) {
	encoded, err := os.ReadFile("../../../sna/lu62/testdata/v5r4_ee_snasvcmg_ping_bind.hex")
	if err != nil {
		t.Fatal(err)
	}
	reduced, err := hex.DecodeString(strings.TrimSpace(string(encoded)))
	if err != nil {
		t.Fatal(err)
	}
	conn, result := openLocalTestCircuit(t, localTestRouter{email: "v5-snasvcmg@example.com", router: "V5 EE SNASVCMG router", netid: "SOLNET", cp: "SNAB", lu: "SNAB", profile: wire.CircuitProfile_CIRCUIT_PROFILE_SESSION_V1}, "SNASVCMG PING session open rejected: %+v")
	sendTestEnvelope(t, conn, &wire.WsEnvelope_CircuitEvent{CircuitEvent: &wire.CircuitEvent{CircuitId: result.CircuitId, Event: &wire.CircuitEvent_SessionEvent{SessionEvent: &wire.SessionEvent{Event: &wire.SessionEvent_BindRequest{BindRequest: reduced}}}}})
	response := expectTestBody(t, conn, "event").GetCircuitEvent().GetSessionEvent().GetBindResult()
	if response == nil || !response.Accepted || len(response.ReducedUnit) < 35 || response.ReducedUnit[2] != 0xeb || response.ReducedUnit[5] != 0x31 {
		t.Fatalf("SNASVCMG PING BIND rejected or malformed: %+v", response)
	}
	if !bytes.Equal(response.ReducedUnit[5+23:5+26], []byte{0x94, 0x43, 0x40}) {
		t.Fatalf("SNASVCMG PING BIND profile changed: %x", response.ReducedUnit[5:32])
	}
	if response.ReducedUnit[5+8] != 7 || response.ReducedUnit[5+9] != 1 || response.ReducedUnit[5+13] != 7 {
		t.Fatalf("SNASVCMG PING management pacing window differs from accepted V5R4 profile: %x", response.ReducedUnit[5:32])
	}
	if credit := expectTestBody(t, conn, "credit").GetCircuitCredit(); credit.AllowanceBytes != 1500+uint64(len(reduced)) {
		t.Fatalf("SNASVCMG PING BIND inbound credit: %+v", credit)
	}
	sendTestEnvelope(t, conn, &wire.WsEnvelope_CircuitCredit{CircuitCredit: &wire.CircuitCredit{CircuitId: result.CircuitId, AllowanceBytes: 1500 + uint64(len(response.ReducedUnit))}})
	// The live V5R4 guest sends this CNOS control-operator Attach after the
	// SNASVCMG BIND, pacing indicator set as the EE relay delivers it.
	cnos, err := hex.DecodeString("00010b91200c0502ff0003d000000206f100191210020000000000080004000400084040404040404040")
	if err != nil {
		t.Fatal(err)
	}
	sendTestEnvelope(t, conn, &wire.WsEnvelope_CircuitEvent{CircuitEvent: &wire.CircuitEvent{CircuitId: result.CircuitId, Event: &wire.CircuitEvent_SessionEvent{SessionEvent: &wire.SessionEvent{Event: &wire.SessionEvent_Information{Information: &wire.SessionInformation{ReducedUnit: cnos}}}}}})
	grant := expectTestBody(t, conn, "event").GetCircuitEvent().GetSessionEvent().GetPacingCredit()
	if grant == nil || grant.Normal != 1 || grant.Expedited != 0 {
		t.Fatalf("CNOS pacing grant: %+v", grant)
	}
	cnosReply := expectTestBody(t, conn, "event").GetCircuitEvent().GetSessionEvent().GetInformation()
	if cnosReply == nil || !bytes.Equal(cnosReply.ReducedUnit[5:10], []byte{0, 0x19, 0x12, 0x10, 0x0a}) {
		t.Fatalf("CNOS accepted-pending reply: %+v", cnosReply)
	}
	if credit := expectTestBody(t, conn, "credit").GetCircuitCredit(); credit.AllowanceBytes != 1500+uint64(len(reduced)+len(cnos)) {
		t.Fatalf("CNOS inbound credit: %+v", credit)
	}
	outbound := uint64(len(response.ReducedUnit) + len(cnosReply.ReducedUnit))
	sendTestEnvelope(t, conn, &wire.WsEnvelope_CircuitCredit{CircuitCredit: &wire.CircuitCredit{CircuitId: result.CircuitId, AllowanceBytes: 1500 + outbound}})
	// V5R4 acknowledges the accepted-pending CNOS response with an IPR
	// before sending its bilateral shutdown request: one pacing response.
	sendTestEnvelope(t, conn, &wire.WsEnvelope_CircuitEvent{CircuitEvent: &wire.CircuitEvent{CircuitId: result.CircuitId, Event: &wire.CircuitEvent_SessionEvent{SessionEvent: &wire.SessionEvent{Event: &wire.SessionEvent_PacingCredit{PacingCredit: &wire.SessionPacingCredit{Normal: 1}}}}}})
	bis := []byte{0, 2, 0x4b, 0x91, 0, 0x70}
	sendTestEnvelope(t, conn, &wire.WsEnvelope_CircuitEvent{CircuitEvent: &wire.CircuitEvent{CircuitId: result.CircuitId, Event: &wire.CircuitEvent_SessionEvent{SessionEvent: &wire.SessionEvent{Event: &wire.SessionEvent_Information{Information: &wire.SessionInformation{ReducedUnit: bis}}}}}})
	grant = expectTestBody(t, conn, "event").GetCircuitEvent().GetSessionEvent().GetPacingCredit()
	if grant == nil || grant.Normal != 1 {
		t.Fatalf("BIS pacing grant: %+v", grant)
	}
	bisReply := expectTestBody(t, conn, "event").GetCircuitEvent().GetSessionEvent().GetInformation()
	if bisReply == nil || !bytes.Equal(bisReply.ReducedUnit, []byte{0, 2, 0x4b, 0xb0, 0, 0x70}) {
		t.Fatalf("BIS reply: %+v", bisReply)
	}
	expectTestBody(t, conn, "credit")
	outbound += uint64(len(bisReply.ReducedUnit))
	sendTestEnvelope(t, conn, &wire.WsEnvelope_CircuitCredit{CircuitCredit: &wire.CircuitCredit{CircuitId: result.CircuitId, AllowanceBytes: 1500 + outbound}})
	fq, err := lu62.RequestFQPCID(append([]byte{0x2f, 0, 1, 2}, reduced...))
	if err != nil {
		t.Fatal(err)
	}
	unbind := append([]byte{0, 0, 0x6b, 0x80, 0, 0x32, 1, 0, 0, 0, 0}, fq...)
	sendTestEnvelope(t, conn, &wire.WsEnvelope_CircuitEvent{CircuitEvent: &wire.CircuitEvent{CircuitId: result.CircuitId, Event: &wire.CircuitEvent_SessionEvent{SessionEvent: &wire.SessionEvent{Event: &wire.SessionEvent_Unbind{Unbind: unbind}}}}})
	unbindReply := expectTestBody(t, conn, "event").GetCircuitEvent().GetSessionEvent().GetUnbind()
	if !bytes.Equal(unbindReply, []byte{0, 0, 0xeb, 0x80, 0, 0x32}) {
		t.Fatalf("management UNBIND reply: %x", unbindReply)
	}
	expectTestBody(t, conn, "credit")
}

// snasvcmgPingBindResult opens a SessionV1 circuit to SNUSNU.PING from the
// LU route sourceLU (hosted by hostCP) and sends the live V5R4 SNASVCMG
// BIND, whose PLU is SOLNET.SNAB. It reports whether the BIND was accepted
// (a refused BIND resets the circuit).
func snasvcmgPingBindResult(t *testing.T, hostCP, sourceLU string) bool {
	t.Helper()
	encoded, err := os.ReadFile("../../../sna/lu62/testdata/v5r4_ee_snasvcmg_ping_bind.hex")
	if err != nil {
		t.Fatal(err)
	}
	reduced, err := hex.DecodeString(strings.TrimSpace(string(encoded)))
	if err != nil {
		t.Fatal(err)
	}
	conn, result := openLocalTestCircuit(t, localTestRouter{email: "v5-location@example.com", router: "V5 location router", netid: "SOLNET", cp: hostCP, lu: sourceLU, profile: wire.CircuitProfile_CIRCUIT_PROFILE_SESSION_V1}, "SNASVCMG PING session open rejected: %+v")
	sendTestEnvelope(t, conn, &wire.WsEnvelope_CircuitEvent{CircuitEvent: &wire.CircuitEvent{CircuitId: result.CircuitId, Event: &wire.CircuitEvent_SessionEvent{SessionEvent: &wire.SessionEvent{Event: &wire.SessionEvent_BindRequest{BindRequest: reduced}}}}})
	for i := 0; i < 5; i++ {
		envelope := readTestEnvelope(t, conn)
		if envelope.GetCircuitReset() != nil {
			return false
		}
		if response := envelope.GetCircuitEvent().GetSessionEvent().GetBindResult(); response != nil {
			return response.Accepted
		}
	}
	t.Fatal("no SNASVCMG BIND outcome")
	return false
}

func TestLocalAPINGSessionAcceptsSNASVCMGFromLocationNameNotCP(t *testing.T) {
	// OS/400 runs SNASVCMG per LU pair: the PLU is the location (here
	// SOLNET.SNAB), hosted by a CP with another name.
	if !snasvcmgPingBindResult(t, "CPX", "SNAB") {
		t.Fatal("SNASVCMG from a location LU under another CP was refused")
	}
}

func TestLocalAPINGSessionRefusesSNASVCMGFromAnotherSourceLU(t *testing.T) {
	// The BIND PLU must still be the server-stamped source LU.
	if snasvcmgPingBindResult(t, "SNAB", "OTHER") {
		t.Fatal("SNASVCMG PLU differing from the circuit's source LU was accepted")
	}
}

// A router carries whole RUs: a 1536-byte RU is a 1541-byte unit.
func TestVirtualFID2TakesWholeRUs(t *testing.T) {
	if _, err := virtualFID2(make([]byte, 5+1536), false); err != nil {
		t.Fatalf("1541-byte unit: %v", err)
	}
	if _, err := virtualFID2(make([]byte, maxReducedUnit+1), false); err == nil {
		t.Fatal("oversized unit accepted")
	}
}

// A System/36 ends an open conversation with DEALLOCATE ABEND: an FMH-7,
// sense 08640000, with CEB. That ends the APINGD conversation, not the
// circuit; the next Attach on the session runs APINGD again, and so does
// the one after a conversation that ended normally. A SEND_ERROR followed
// by the turn is answered with DEALLOCATE ABEND.
func TestLocalAPINGSessionSurvivesDeallocateAbend(t *testing.T) {
	conn, result := openLocalTestCircuit(t, localTestRouter{email: "abend-session@example.com", router: "Abend session router", netid: "PEERNET", cp: "CP", lu: "LU", profile: wire.CircuitProfile_CIRCUIT_PROFILE_SESSION_V1}, "session open rejected: %+v")
	sendEvent := func(event *wire.SessionEvent) {
		sendTestEnvelope(t, conn, &wire.WsEnvelope_CircuitEvent{CircuitEvent: &wire.CircuitEvent{CircuitId: result.CircuitId, Event: &wire.CircuitEvent_SessionEvent{SessionEvent: event}}})
	}
	snf := byte(0)
	send := func(rh [3]byte, ru []byte) {
		snf++
		unit := append([]byte{0, snf, rh[0], rh[1], rh[2]}, ru...)
		sendEvent(&wire.SessionEvent{Event: &wire.SessionEvent_Information{Information: &wire.SessionInformation{ReducedUnit: unit}}})
	}
	read := func() *wire.SessionEvent {
		event := expectTestBody(t, conn, "event").GetCircuitEvent()
		if event.GetSessionEvent() == nil {
			t.Fatalf("missing session event: %+v", event)
		}
		return event.GetSessionEvent()
	}
	grant := func(what string) {
		if g := read().GetPacingCredit(); g == nil || g.Normal != 1 {
			t.Fatalf("%s grant: %+v", what, g)
		}
	}
	outbound := uint64(0)
	ack := func(n int) {
		outbound += uint64(n)
		sendTestEnvelope(t, conn, &wire.WsEnvelope_CircuitCredit{CircuitCredit: &wire.CircuitCredit{CircuitId: result.CircuitId, AllowanceBytes: 1500 + outbound}})
	}
	sendEvent(&wire.SessionEvent{Event: &wire.SessionEvent_BindRequest{BindRequest: userBindForLocalService()[4:]}})
	bindResult := read().GetBindResult()
	if bindResult == nil || !bindResult.Accepted {
		t.Fatalf("user BIND result: %+v", bindResult)
	}
	expectTestBody(t, conn, "credit")
	ack(len(bindResult.ReducedUnit))
	attach, _ := hex.DecodeString("2f0502ff0003d1004006c1d7c9d5c7c400140be2d6d3d5c5e34be2d5c1c2e385edf404aa000108b024ee8df83c8000")
	version, _ := hex.DecodeString("000e12ff01022b0289f561d6e200")
	wantVersion, _ := hex.DecodeString("000e12ff01022b02534e55534e55")
	conversation := func(round string) {
		send([3]byte{0x0a, 0x91, 0}, attach)
		grant(round + " Attach")
		expectTestBody(t, conn, "credit")
		send([3]byte{0x01, 0x91, 0x20}, version)
		grant(round + " version")
		reply := read().GetInformation()
		if reply == nil || !bytes.Equal(reply.ReducedUnit[5:], wantVersion) {
			t.Fatalf("%s version reply: %+v", round, reply)
		}
		expectTestBody(t, conn, "credit")
		ack(len(reply.ReducedUnit))
		if reply.ReducedUnit[3]&0x01 != 0 {
			// The System/36 answers each paced request with a pacing
			// response.
			sendEvent(&wire.SessionEvent{Event: &wire.SessionEvent_PacingCredit{PacingCredit: &wire.SessionPacingCredit{Normal: 1}}})
		}
	}
	conversation("first")
	// The partner abends the conversation: FMH-7 sense 08640000, CEB,
	// exception response only.
	send([3]byte{0x0b, 0x91, 0x01}, []byte{0x07, 0x07, 0x08, 0x64, 0, 0, 0})
	grant("FMH-7")
	expectTestBody(t, conn, "credit")
	conversation("second")
	// The System/36 ends a conversation with LUSTAT X'0006' and CEB,
	// exception response only, and begins the next one on the same
	// session.
	send([3]byte{0x4b, 0x91, 0x01}, []byte{0x04, 0x00, 0x06, 0, 0})
	grant("LUSTAT")
	expectTestBody(t, conn, "credit")
	conversation("third")
	// BASIC $$FAIL while the System/36 holds the turn: SEND_ERROR, an
	// FMH-7 (sense 08890000) beginning a chain with no end of bracket,
	// then an empty RU that ends the chain and passes the turn. APINGD
	// ends the conversation with DEALLOCATE ABEND.
	send([3]byte{0x0a, 0x91, 0}, []byte{0x07, 0x07, 0x08, 0x89, 0, 0, 0})
	grant("SEND_ERROR")
	expectTestBody(t, conn, "credit")
	send([3]byte{0x01, 0x91, 0x20}, nil)
	grant("turn after SEND_ERROR")
	abend := read().GetInformation()
	if abend == nil || len(abend.ReducedUnit) != 12 || abend.ReducedUnit[2] != 0x0b || abend.ReducedUnit[3]&^0x01 != 0x90 || abend.ReducedUnit[4] != 0x01 ||
		!bytes.Equal(abend.ReducedUnit[5:], []byte{0x07, 0x07, 0x08, 0x64, 0, 0, 0}) {
		t.Fatalf("DEALLOCATE ABEND: %+v", abend)
	}
	expectTestBody(t, conn, "credit")
	ack(len(abend.ReducedUnit))
	if abend.ReducedUnit[3]&0x01 != 0 {
		// The partner's pacing response for the paced FMH-7.
		sendEvent(&wire.SessionEvent{Event: &wire.SessionEvent_PacingCredit{PacingCredit: &wire.SessionPacingCredit{Normal: 1}}})
	}
	conversation("after SEND_ERROR")
}
