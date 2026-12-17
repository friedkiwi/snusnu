package xid3

import "testing"

func TestFixedRoleActivation(t *testing.T) {
	local, err := NewLocal("SNUSNU.SVC", "SVC", [4]byte{0xff, 0xf1, 0x23, 0x45}, 1, Secondary)
	if err != nil {
		t.Fatal(err)
	}
	a, err := NewActivation(local)
	if err != nil {
		t.Fatal(err)
	}
	nullReply, err := a.OnNull()
	if err != nil || a.ConfirmSent(nullReply) != nil || a.Ready() {
		t.Fatalf("null exchange: %v", err)
	}
	peer, err := NewLocal("SOLNET.SNAA", "SNAA", [4]byte{0xff, 0xf2, 0x34, 0x56}, 1, Primary)
	if err != nil {
		t.Fatal(err)
	}
	_ = peer.SetRole(Negotiable)
	first, _ := peer.Bytes()
	reply, err := a.OnPeer(first)
	if err != nil || a.ConfirmSent(reply) != nil || a.Ready() {
		t.Fatalf("prenegotiation: %v", err)
	}
	_ = peer.SetRole(Primary)
	_ = peer.SetState(Proceeding)
	second, _ := peer.Bytes()
	reply, err = a.OnPeer(second)
	if err != nil || a.ConfirmSent(reply) != nil || !a.Ready() || a.PeerName() != "SOLNET.SNAA" {
		t.Fatalf("proceeding: %v", err)
	}
	if _, err := a.OnNull(); err == nil {
		t.Fatal("accepted null XID after activation")
	}
}

// A peer without exchange-state support (state 00) and with a long
// product set ID activates the link.
func TestActivationWithoutExchangeState(t *testing.T) {
	local, err := NewLocal("SNUSNU.SVC", "SVC", [4]byte{0xff, 0xf1, 0x23, 0x45}, 1, Secondary)
	if err != nil {
		t.Fatal(err)
	}
	a, err := NewActivation(local)
	if err != nil {
		t.Fatal(err)
	}
	peer, err := NewLocal("SOLNET.SNAA", "SNAA", [4]byte{0xff, 0xf2, 0x34, 0x56}, 1, Primary)
	if err != nil {
		t.Fatal(err)
	}
	_ = peer.SetState(Unsupported)
	peer.Vectors = append(peer.Vectors, Vector{Key: 0x10, Data: make([]byte, 80)})
	peer.Fixed[1] += 82
	data, err := peer.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	reply, err := a.OnPeer(data)
	if err != nil || a.ConfirmSent(reply) != nil || !a.Ready() {
		t.Fatalf("state 00 peer: ready %v, %v", a.Ready(), err)
	}
}

// lenNRMPrimary builds, field by field from SNA Formats (GA27-3136-20, 3.2,
// XID format 3), the XID3 of a back-level LEN end node that is the fixed
// primary of an SDLC link in normal response mode, as a System/36 sends
// it: node ID block X'03E'; bytes 8-9 "INIT-SELF cannot be sent", "whole
// BIND PIUs generated" and "ACTPU not requested", exchange-state
// indicators 00; DLC type X'01'; byte 19 X'10' (ABM off, primary,
// two-way alternate); a 265-byte maximum BTU; seven I-frames; and only a
// product set ID control vector, with no X'0E' CP name.
func lenNRMPrimary() []byte {
	x := []byte{
		0x32, 0, 0x03, 0xe0, 0x5d, 0x02, 0, 0, // format 3, type 2; node ID 03E/05D02
		0xa0, 0x80, 0, 0, 0, 0, 0, 0,
		0, 0x01, 0x0b, 0x10, 0, 0x01, 0x09, 0, 0, 0, 0, 0x07, 0,
	}
	psid := []byte{0x00, 0x06, 0x11, 0x04, 0xf1, 0xf2, 0xf3, 0xf4} // one hardware product identifier subvector
	x = append(x, 0x10, byte(len(psid)))
	x = append(x, psid...)
	x[1] = byte(len(x))
	return x
}

// A LEN node on an NRM link activates the link with a secondary that is
// the far end of a circuit: the reply declares NRM too, and no CP name
// is required.
func TestLENNodeOnNRMLink(t *testing.T) {
	local, err := NewLocal("SNUSNU.SVC", "SVC", [4]byte{0xff, 0xf1, 0x23, 0x45}, 1, Secondary)
	if err != nil {
		t.Fatal(err)
	}
	a, err := NewActivation(local)
	if err != nil {
		t.Fatal(err)
	}
	reply, err := a.OnPeer(lenNRMPrimary())
	if err != nil || a.ConfirmSent(reply) != nil || !a.Ready() {
		t.Fatalf("activation: %v", err)
	}
	if id, _ := a.PeerNodeID(); a.PeerName() != "" || id != [4]byte{0x03, 0xe0, 0x5d, 0x02} || a.PeerMaxBTU() != 265 {
		t.Fatalf("peer = %q %x %d", a.PeerName(), id, a.PeerMaxBTU())
	}
	x, err := Parse(reply)
	if err != nil || x.ABM() || x.Role() != Secondary || x.State() != Proceeding {
		t.Fatalf("reply ABM=%t role=%#x state=%#x err=%v", x.ABM(), x.Role(), x.State(), err)
	}
}

// An ABM peer still gets an ABM reply, and two fixed secondaries are a
// definition error (SC30-3422-04, "Link Station Role Resolution").
func TestActivationLinkModeAndRoles(t *testing.T) {
	local, _ := NewLocal("SNUSNU.SVC", "SVC", [4]byte{0xff, 0xf1, 0x23, 0x45}, 1, Secondary)
	a, _ := NewActivation(local)
	peer, _ := NewLocal("SOLNET.SNAA", "SNAA", [4]byte{0xff, 0xf2, 0x34, 0x56}, 1, Primary)
	_ = peer.SetState(Proceeding)
	data, _ := peer.Bytes()
	reply, err := a.OnPeer(data)
	if x, perr := Parse(reply); err != nil || perr != nil || !x.ABM() {
		t.Fatalf("ABM peer: %v %v", err, perr)
	}
	b, _ := NewActivation(local)
	secondary := lenNRMPrimary()
	secondary[19] = 0x00
	if _, err := b.OnPeer(secondary); err == nil {
		t.Fatal("accepted a fixed secondary facing a fixed secondary")
	}
}

// An APPN node on an NRM link presents itself as a network node with CP-CP
// sessions (byte 9 bits 1-3) and names its CP (X'0E' type X'F4') and its
// adjacent link station (X'0E' type X'F7'). The local services are not a
// network node: the reply does not claim to be one and stays NRM, and the
// peer's CP name is taken from the XID.
func TestAPPNNetworkNodeOnNRMLink(t *testing.T) {
	x := lenNRMPrimary()
	x[8], x[9], x[10] = 0x80, 0xf4, 0xc0                                                             // network node, CP services, CP-CP sessions; proceeding; adaptive pacing
	cp := []byte{0xf4, 0xd8, 0xc1, 0xc1, 0xd3, 0xc9, 0xc3, 0xc5, 0x4b, 0xe2, 0xc9, 0xd4, 0xf3, 0xf6} // QAALICE.SIM36
	x = append(x, 0x0e, byte(len(cp)))
	x = append(x, cp...)
	als := []byte{0xf7, 0xe2, 0xe5, 0xc3} // SVC
	x = append(x, 0x0e, byte(len(als)))
	x = append(x, als...)
	x[1] = byte(len(x))

	local, _ := NewLocal("SNUSNU.SVC", "SVC", [4]byte{0xff, 0xf1, 0x23, 0x45}, 1, Secondary)
	a, _ := NewActivation(local)
	reply, err := a.OnPeer(x)
	if err != nil || a.ConfirmSent(reply) != nil || !a.Ready() {
		t.Fatalf("activation: %v", err)
	}
	if a.PeerName() != "QAALICE.SIM36" {
		t.Fatalf("peer CP = %q", a.PeerName())
	}
	r, err := Parse(reply)
	if err != nil || r.ABM() || r.Role() != Secondary || r.NetworkNode() {
		t.Fatalf("reply ABM=%t role=%#x NN=%t err=%v", r.ABM(), r.Role(), r.NetworkNode(), err)
	}
}

// Only a LEN node (exchange state 00) may leave out the CP name. A
// prenegotiation or negotiation-proceeding XID3 without CV X'0E' is
// refused, and so is a nameless XID3 after a named one.
func TestCPNameRequiredOutsideStateZero(t *testing.T) {
	for _, state := range []byte{byte(Proceeding), byte(Prenegotiation)} {
		x := lenNRMPrimary()
		x[9] = x[9]&^0x0c | state
		local, _ := NewLocal("SNUSNU.SVC", "SVC", [4]byte{0xff, 0xf1, 0x23, 0x45}, 1, Secondary)
		a, _ := NewActivation(local)
		if _, err := a.OnPeer(x); err == nil {
			t.Fatalf("state %#x XID3 without a CP name accepted", state)
		}
	}
	named := lenNRMPrimary()
	cp := []byte{0xf4, 0xd8, 0xc1, 0x4b, 0xe2, 0xf3, 0xf6} // QA.S36
	named = append(named, 0x0e, byte(len(cp)))
	named = append(named, cp...)
	named[1] = byte(len(named))
	local, _ := NewLocal("SNUSNU.SVC", "SVC", [4]byte{0xff, 0xf1, 0x23, 0x45}, 1, Secondary)
	a, _ := NewActivation(local)
	reply, err := a.OnPeer(named)
	if err != nil || a.ConfirmSent(reply) != nil || a.PeerName() != "QA.S36" {
		t.Fatalf("named state 00 XID3: %v, peer %q", err, a.PeerName())
	}
	if _, err := a.OnPeer(lenNRMPrimary()); err == nil {
		t.Fatal("nameless XID3 after a named one accepted")
	}
}
