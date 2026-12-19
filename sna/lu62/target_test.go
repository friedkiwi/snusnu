package lu62

import (
	"bytes"
	"encoding/hex"
	"errors"
	"testing"
)

// targetPIU runs a TargetCNOS on FID2 PIUs: it reduces each inbound PIU and
// returns what the target queued as PIUs on the BIND's address pair, the
// way a native carrier frames them.
type targetPIU struct {
	t      *testing.T
	target *TargetCNOS
	th0    byte
	daf    byte
	oaf    byte
}

func newTargetPIU(t *testing.T, bind []byte, p TargetCNOSParams) (*targetPIU, []byte) {
	t.Helper()
	u, err := ParseReducedUnit(bind[4:], bind[0]&1 != 0)
	if err != nil {
		t.Fatal(err)
	}
	target, rsp, err := NewTargetCNOS(Session{Initiator: PartnerInitiated, Number: 1}, u, p)
	if err != nil {
		t.Fatal(err)
	}
	x := &targetPIU{t: t, target: target, th0: bind[0] &^ 1, daf: bind[2], oaf: bind[3]}
	return x, x.piu(rsp)
}

func (x *targetPIU) piu(u Unit) []byte {
	th0 := x.th0
	if u.Expedited {
		th0 |= 1
	}
	return append([]byte{th0, 0, x.oaf, x.daf, byte(u.SNF >> 8), byte(u.SNF), u.RH[0], u.RH[1], u.RH[2]}, u.RU...)
}

func (x *targetPIU) receive(data []byte) ([][]byte, error) {
	x.t.Helper()
	u, err := ParseReducedUnit(data[4:], data[0]&1 != 0)
	if err != nil {
		x.t.Fatal(err)
	}
	err = x.target.Receive(u)
	var out [][]byte
	for _, o := range x.target.Take() {
		out = append(out, x.piu(o))
	}
	return out, err
}

func (x *targetPIU) expect(data []byte, want ...[]byte) {
	x.t.Helper()
	got, err := x.receive(data)
	if err != nil || len(got) != len(want) {
		x.t.Fatalf("after %x: %x %v, want %x", data, got, err, want)
	}
	for i := range got {
		if !bytes.Equal(got[i], want[i]) {
			x.t.Fatalf("after %x: unit %d %x, want %x", data, i, got[i], want[i])
		}
	}
}

// targetForm is the captured target-side SNASVCMG form (rws, concentrator).
var (
	targetForm         = HalfSessionForm{ExpeditedPacing: true}
	targetConversation = ConversationForm{BISReply: true}
)

func TestTargetCNOSAnswersCapturedExchange(t *testing.T) {
	bind, _ := hex.DecodeString("2f00010200006b850031001307b0b05133078786868707060200000000000000944340000be2d6d3d5c5e34be2d5c1c12d000902e2d5c1e2e5c3d4c7090301000000000000000c04e2d6d3d5c5e34be2d5c1c10a13000000000000000000000be2d6d3d5c5e34be2d5c1c2601411111111111111110b11111111111111111111112c0a00000000000000000000")
	cnos, _ := hex.DecodeString("2e00010200010b91200c0502ff0003d000000206f100191210020000000000080004000400084040404040404040")
	reply, _ := hex.DecodeString("2e0002010001039101001912100a0000000000080004000400084040404040404040")
	x, response := newTargetPIU(t, bind, TargetCNOSParams{PartnerLU: "SOLNET.SNAA", LocalLU: "SOLNET.SNAB", Accept: CNOSLimit("", 8), Form: targetForm, Conversation: targetConversation})
	want, err := CandidateManagementResponse(bind, "SOLNET.SNAA", "SOLNET.SNAB", 1)
	if err != nil || !bytes.Equal(response, want) {
		t.Fatalf("BIND response %x, want %x (%v)", response, want, err)
	}
	ipr := []byte{0x2f, 0, 2, 1, 0, 0, 0x83, 1, 0}
	x.expect(cnos, ipr, reply)
	if x.target.Phase() != TargetAwaitBIS || !x.target.Answered() || x.target.Reset() || x.target.Negotiated.SessionLimit != 8 {
		t.Fatalf("after CNOS: %s %+v", x.target.Phase(), x.target.Negotiated)
	}
	x.expect([]byte{0x2e, 0, 1, 2, 0, 0, 0x83, 1, 0})
	bis, _ := hex.DecodeString("2e00010200024b910070")
	x.expect(bis, ipr, []byte{0x2e, 0, 2, 1, 0, 2, 0x4b, 0xb0, 0, 0x70})
	if x.target.Phase() != TargetAwaitUnbind {
		t.Fatalf("after BIS: %s", x.target.Phase())
	}
	unbind := append([]byte{0x2f, 0, 1, 2, 0, 0, 0x6b, 0x80, 0, 0x32, 1, 0, 0, 0, 0}, x.target.FQPCID()...)
	x.expect(unbind, []byte{0x2f, 0, 2, 1, 0, 0, 0xeb, 0x80, 0, 0x32})
	if x.target.Phase() != TargetDone {
		t.Fatalf("after UNBIND: %s", x.target.Phase())
	}
}

func TestTargetCNOSNegotiates5494Mode(t *testing.T) {
	bind, _ := hex.DecodeString("2f00010200006b850031001307b0b05133078786868707060200000000000000944340000be2d6d3d5c5e34be2d5c1c12d000902e2d5c1e2e5c3d4c7090301000000000000000c04e2d6d3d5c5e34be2d5c1c10a13000000000000000000000be2d6d3d5c5e34be2d5c1c2601411111111111111110b11111111111111111111112c0a00000000000000000000")
	x, _ := newTargetPIU(t, bind, TargetCNOSParams{PartnerLU: "SOLNET.SNAA", LocalLU: "SOLNET.SNAB", Accept: CNOSLimit("QRMTWSC", 57), Form: targetForm, Conversation: targetConversation})
	wanted, err := New5494ControllerCNOS(56)
	if err != nil {
		t.Fatal(err)
	}
	gds, err := EncodeCNOS(wanted)
	if err != nil {
		t.Fatal(err)
	}
	// The 5494 firmware's 15-byte control-operator Attach.
	request := append([]byte{0x2e, 0, 1, 2, 0, 1, 0x0b, 0x91, 0x20, 0x0f, 5, 2, 0xff, 0, 3, 0xd0, 0, 0, 2, 6, 0xf1, 0, 0, 0}, gds...)
	out, err := x.receive(request)
	if err != nil || len(out) != 2 || len(out[0]) != 9 {
		t.Fatalf("QRMTWSC CNOS: %x %v", out, err)
	}
	accepted, err := ParseCNOS(out[1][9:])
	if err != nil || accepted.Service != 0x0a || accepted.SessionLimit != 57 || accepted.SourceWinners != 1 || accepted.TargetWinners != 56 || accepted.Mode != "QRMTWSC" {
		t.Fatalf("negotiated QRMTWSC: %+v %v", accepted, err)
	}
	if !bytes.Equal(gds, []byte{0, 0x19, 0x12, 0x10, 2, 0, 0, 0, 0, 0, 57, 0, 1, 0, 56, 0, 8, 0xd8, 0xd9, 0xd4, 0xe3, 0xe6, 0xe2, 0xc3, 0x40}) {
		t.Fatalf("5494 source CNOS fields: %x", gds)
	}
	if _, err := New5494ControllerCNOS(57); err == nil {
		t.Fatal("more than 56 device sessions accepted")
	}
}

func TestTargetCNOSRefusesOtherLimits(t *testing.T) {
	bind, _ := hex.DecodeString("2f00010200006b850031001307b0b05133078786868707060200000000000000944340000be2d6d3d5c5e34be2d5c1c12d000902e2d5c1e2e5c3d4c7090301000000000000000c04e2d6d3d5c5e34be2d5c1c10a13000000000000000000000be2d6d3d5c5e34be2d5c1c2601411111111111111110b11111111111111111111112c0a00000000000000000000")
	cnos, _ := hex.DecodeString("2e00010200010b91200c0502ff0003d000000206f100191210020000000000080004000400084040404040404040")
	ipr := []byte{0x2f, 0, 2, 1, 0, 0, 0x83, 1, 0}
	// reply is the request's CNOS GDS variable as the target answers it:
	// service flag, reply modifier and limits replaced.
	reply := func(service, modifier byte, limits ...uint16) []byte {
		b, _ := hex.DecodeString("2e0002010001039101")
		gds := append([]byte(nil), cnos[21:]...)
		gds[4], gds[5] = service, modifier
		for i, v := range limits {
			gds[9+2*i], gds[10+2*i] = byte(v>>8), byte(v)
		}
		return append(b, gds...)
	}
	// SNA Formats X'1210': another mode is refused with an abnormal reply,
	// modifier X'02'; the session carries on to BIS and UNBIND.
	x, _ := newTargetPIU(t, bind, TargetCNOSParams{PartnerLU: "SOLNET.SNAA", LocalLU: "SOLNET.SNAB", Accept: CNOSLimit("QRMTWSC", 57), Form: targetForm, Conversation: targetConversation})
	x.expect(cnos, ipr, reply(0x08, 0x02))
	if x.target.Answered() || !errors.Is(x.target.Refused(), ErrCNOSModeNotRecognized) || x.target.Phase() != TargetAwaitBIS {
		t.Fatalf("mode: answered=%t refused=%v %s", x.target.Answered(), x.target.Refused(), x.target.Phase())
	}
	// More sessions than served: a negotiated reply, modifier X'04'.
	x, _ = newTargetPIU(t, bind, TargetCNOSParams{PartnerLU: "SOLNET.SNAA", LocalLU: "SOLNET.SNAB", Accept: CNOSLimit("", 7), Form: targetForm, Conversation: targetConversation})
	x.expect(cnos, ipr, reply(0x0a, 0x04, 7, 4, 3))
	if !x.target.Answered() || x.target.Negotiated.SessionLimit != 7 {
		t.Fatalf("sessions: %+v", x.target.Negotiated)
	}
	// A policy may not raise the limits.
	x, _ = newTargetPIU(t, bind, TargetCNOSParams{PartnerLU: "SOLNET.SNAA", LocalLU: "SOLNET.SNAB", Accept: func(c CNOS) (CNOS, error) { c.SessionLimit++; return c, nil }, Form: targetForm, Conversation: targetConversation})
	if _, err := x.receive(cnos); !errors.Is(err, ErrTargetCNOS) || x.target.Phase() != TargetFailed {
		t.Fatalf("raised: %v %s", err, x.target.Phase())
	}
	// A BIS inside the CNOS conversation, before its turn, is out of order.
	x, _ = newTargetPIU(t, bind, TargetCNOSParams{PartnerLU: "SOLNET.SNAA", LocalLU: "SOLNET.SNAB", Form: targetForm, Conversation: targetConversation})
	attached := append([]byte(nil), cnos...)
	attached[8] = 0 // no change direction: the CNOS conversation stays open
	if _, err := x.receive(attached); err != nil {
		t.Fatal(err)
	}
	bis, _ := hex.DecodeString("2e00010200024b910070")
	if _, err := x.receive(bis); !errors.Is(err, ErrTargetCNOS) {
		t.Fatalf("BIS inside the CNOS conversation: %v", err)
	}
}

// IBM i as a network node, given RSP(BIND) with lowered profile bytes,
// ends the SNASVCMG session it bound without a CNOS: LUSTAT X'0006' with
// CEB, then BIS (QABOB.PRTGUEST to SNUSNU.SVC over EE, 2026-12-16). The
// target answers BIS and agrees to the UNBIND, with no limits.
func TestTargetCNOSEndsWithoutCNOS(t *testing.T) {
	bind, _ := hex.DecodeString("2f00010200006b850031001307b0b05133078786868707060200000000000000944340000be2d6d3d5c5e34be2d5c1c12d000902e2d5c1e2e5c3d4c7090301000000000000000c04e2d6d3d5c5e34be2d5c1c10a13000000000000000000000be2d6d3d5c5e34be2d5c1c2601411111111111111110b11111111111111111111112c0a00000000000000000000")
	x, _ := newTargetPIU(t, bind, TargetCNOSParams{PartnerLU: "SOLNET.SNAA", LocalLU: "SOLNET.SNAB", Accept: CNOSLimit("QRMTWSC", 57), Form: targetForm, Conversation: targetConversation})
	lustat, _ := hex.DecodeString("2e00010200014b91010400060000")
	ipr := []byte{0x2f, 0, 2, 1, 0, 0, 0x83, 1, 0}
	x.expect(lustat, ipr)
	if x.target.Phase() != TargetAwaitCNOS {
		t.Fatalf("after LUSTAT: %s", x.target.Phase())
	}
	bis, _ := hex.DecodeString("2e00010200024b910070")
	x.expect(bis, ipr, []byte{0x2e, 0, 2, 1, 0, 1, 0x4b, 0xb1, 0, 0x70})
	if x.target.Phase() != TargetAwaitUnbind || x.target.Answered() || x.target.Refused() != nil {
		t.Fatalf("after BIS: %s answered=%t refused=%v", x.target.Phase(), x.target.Answered(), x.target.Refused())
	}
	unbind := append([]byte{0x2f, 0, 1, 2, 0, 0, 0x6b, 0x80, 0, 0x32, 1, 0, 0, 0, 0}, x.target.FQPCID()...)
	x.expect(unbind, []byte{0x2f, 0, 2, 1, 0, 0, 0xeb, 0x80, 0, 0x32})
	if x.target.Phase() != TargetDone || x.target.Answered() {
		t.Fatalf("after UNBIND: %s", x.target.Phase())
	}
}

// IBM i sends this CNOS for ENDMOD of QRMTWSC (V5R4 over LLC, 2026-11-30):
// every limit zero, with drain/responsibility bytes 02 10.
func TestTargetCNOSAcceptsQRMTWSCReset(t *testing.T) {
	bind, _ := hex.DecodeString("2d00010200006b800031001307b0b05133078786868707060200000000000000944340000fe2d6d3d5c5e34be2f1f0f5f4f5f0f431000902e2d5c1e2e5c3d4c709030147abbd93e780001004e2d6d3d5c5e34be2f1f0f5f4f5f0f40a1300b047abbd93e78000000ae2d5e4e2d5e44be2e5c36018d35b3e4ae184ba8f0fe2d6d3d5c5e34bd7d9e3c7e4c5e2e32c0a04087bc3d6d5d5c5c3e3")
	reset, _ := hex.DecodeString("2c00010200010b91200c0502ff0003d000000206f10018121002000210000000000000000007d8d9d4e3e6e2c3")
	x, _ := newTargetPIU(t, bind, TargetCNOSParams{PartnerLU: "SOLNET.S1054504", LocalLU: "SNUSNU.SVC", Accept: CNOSLimit("QRMTWSC", 57), Form: targetForm, Conversation: targetConversation})
	want, _ := hex.DecodeString("2c0002010001039101001812100a000210000000000000000007d8d9d4e3e6e2c3")
	x.expect(reset, []byte{0x2d, 0, 2, 1, 0, 0, 0x83, 1, 0}, want)
	if !x.target.Reset() {
		t.Fatal("reset not reported")
	}
	parsed, err := ParseCNOS(reset[21:])
	if err != nil || !parsed.IsReset() || parsed.Control != [2]byte{2, 0x10} {
		t.Fatalf("parsed reset: %+v %v", parsed, err)
	}
	// A close's limits are reserved (GA27-3136-20 13.3.2.1): ignored.
	closing := append([]byte(nil), reset[21:]...)
	closing[10] = 1
	if c, err := ParseCNOS(closing); err != nil || !c.IsReset() {
		t.Fatalf("close with a reserved limit: %+v %v", c, err)
	}
}

// System/36 SSP closes every mode for STOPGRP: action X'02' (close),
// byte 15 bit 7 (all mode names) and no mode name (GA27-3136-20
// 13.3.2.1). The reply echoes it, and the target reports a reset.
func TestTargetCNOSAcceptsAllModesClose(t *testing.T) {
	bind, _ := hex.DecodeString("2d00010200006b800031001307b0b05133078786868707060200000000000000944340000fe2d6d3d5c5e34be2f1f0f5f4f5f0f431000902e2d5c1e2e5c3d4c709030147abbd93e780001004e2d6d3d5c5e34be2f1f0f5f4f5f0f40a1300b047abbd93e78000000ae2d5e4e2d5e44be2e5c36018d35b3e4ae184ba8f0fe2d6d3d5c5e34bd7d9e3c7e4c5e2e32c0a04087bc3d6d5d5c5c3e3")
	closeAll, _ := hex.DecodeString("2c00010200010b91200c0502ff0003d000000206f10011121002000200000000000000000100")
	x, _ := newTargetPIU(t, bind, TargetCNOSParams{PartnerLU: "SOLNET.S1054504", LocalLU: "SNUSNU.SVC", Accept: CNOSLimit("", 8), Form: targetForm, Conversation: targetConversation})
	want, _ := hex.DecodeString("2c0002010001039101001112100a000200000000000000000100")
	x.expect(closeAll, []byte{0x2d, 0, 2, 1, 0, 0, 0x83, 1, 0}, want)
	if !x.target.Reset() {
		t.Fatal("close not reported as a reset")
	}
	parsed, err := ParseCNOS(closeAll[21:])
	if err != nil || !parsed.AllModes || parsed.Mode != "" || parsed.Control[0] != 2 {
		t.Fatalf("parsed close: %+v %v", parsed, err)
	}
	// All modes is valid only with a close.
	bad := append([]byte(nil), closeAll[21:]...)
	bad[6] = 0
	if _, err := ParseCNOS(bad); err == nil {
		t.Fatal("accepted all modes with set limits")
	}
}

// A changed limit is encoded afresh as the reply, a plain BIS answers the
// partner's under the default conversation form, and the pacing responses
// stay on the normal flow.
func TestTargetCNOSCapsLimits(t *testing.T) {
	bind, _ := hex.DecodeString("2f00010200006b850031001307b0b05133078786868707060200000000000000944340000be2d6d3d5c5e34be2d5c1c12d000902e2d5c1e2e5c3d4c7090301000000000000000c04e2d6d3d5c5e34be2d5c1c10a13000000000000000000000be2d6d3d5c5e34be2d5c1c2601411111111111111110b11111111111111111111112c0a00000000000000000000")
	cnos, _ := hex.DecodeString("2e00010200010b91200c0502ff0003d000000206f100191210020000000000080004000400084040404040404040")
	half := func(c CNOS) (CNOS, error) {
		c.SessionLimit, c.SourceWinners, c.TargetWinners = 4, 2, 2
		return c, nil
	}
	x, _ := newTargetPIU(t, bind, TargetCNOSParams{PartnerLU: "SOLNET.SNAA", LocalLU: "SOLNET.SNAB", ReceiveWindow: 3, Accept: half})
	reply, _ := hex.DecodeString("2e0002010001039101001912100a0400000000040002000200084040404040404040")
	ipr := []byte{0x2e, 0, 2, 1, 0, 0, 0x83, 1, 0}
	x.expect(cnos, ipr, reply)
	x.expect([]byte{0x2e, 0, 1, 2, 0, 0, 0x83, 1, 0})
	bis, _ := hex.DecodeString("2e00010200024b910070")
	x.expect(bis, ipr, []byte{0x2e, 0, 2, 1, 0, 2, 0x4b, 0x90, 0, 0x70})
}

// The V4R4 target of the captured pass-through answers the V5R4 source's
// CNOS with the reply TargetCNOS sends.
func TestTargetCNOSReplyMatchesCapturedTarget(t *testing.T) {
	v := loadPassThroughVector(t)
	snasvcmg := v[0].key
	target, _, err := NewTargetCNOS(Session{Initiator: PartnerInitiated, Number: 1}, v[0].unit,
		TargetCNOSParams{PartnerLU: "SOLNET.S1054504", LocalLU: "SOLNET.S1044444", Accept: CNOSLimit("", 8)})
	if err != nil {
		t.Fatal(err)
	}
	var want Unit
	for i, p := range v[1:] {
		if p.key != snasvcmg || p.unit.IsPacingResponse() {
			continue
		}
		if !p.fromSource && !p.unit.IsRequest() {
			continue
		}
		if !p.fromSource {
			want = p.unit
			break
		}
		if err := target.Receive(p.unit); err != nil {
			t.Fatalf("unit %d %v: %v", i+1, p.unit, err)
		}
	}
	var got Unit
	for _, u := range target.Take() {
		if !u.IsPacingResponse() {
			got = u
		}
	}
	if !EqualUnits(got, want) {
		t.Fatalf("CNOS reply\n got %v\nwant %v", got, want)
	}
}
