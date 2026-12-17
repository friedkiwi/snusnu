package xid3

import (
	"bytes"
	"errors"
)

var ErrActivation = errors.New("APPN XID3 activation failed")

// Activation exchanges a locally owned fixed-role XID3 with one adjacent
// station. The caller still owns DLC framing, retries, and SABME/UA.
//
// The local station has no data link of its own: it is the far end of a
// circuit whose link (LLC2 in ABM, or SDLC in NRM) the partner's router
// terminates. So it accepts either link mode and answers in the partner's:
// the ABM indicator describes the link, and both stations must declare the
// same one (SC30-3422-04, 2.9.12.2). It also accepts a back-level LEN node
// that names no CP (PeerName is then empty; see there).
type Activation struct {
	local              XID
	awaiting           []byte
	peerName           string
	peerID             [4]byte
	peerMaxBTU         int
	seenPeer           bool
	sentProceeding     bool
	receivedProceeding bool
}

func NewActivation(local XID) (*Activation, error) {
	name, err := local.CPName()
	if err != nil || name == "" || local.Validate() != nil || local.State() != Prenegotiation ||
		(local.Role() != Primary && local.Role() != Secondary) {
		return nil, ErrActivation
	}
	return &Activation{local: clone(local)}, nil
}

func (a *Activation) Ready() bool { return a.sentProceeding && a.receivedProceeding }

// PeerName is the CP name the peer's XID3 carried, or "" when it carried
// none. An APPN node always sends its CP name; a back-level LEN end node
// may not, and is then known by its node identification and by the name
// the local system defines for it (SC30-3422-04, 2.9.5.4 and
// VALIDATE_ADJACENT_NODE_ID in 2.9.11.4).
func (a *Activation) PeerName() string            { return a.peerName }
func (a *Activation) PeerNodeID() ([4]byte, bool) { return a.peerID, a.seenPeer }

// OnNull responds to a null XID. ConfirmSent must follow successful transport
// transmission of the returned bytes.
func (a *Activation) OnNull() ([]byte, error) {
	if a.Ready() {
		return nil, ErrActivation
	}
	out := clone(a.local)
	if a.seenPeer {
		_ = out.SetState(Proceeding)
	}
	return a.prepare(out)
}

// OnPeer validates one complete peer XID and prepares a locally owned reply.
func (a *Activation) OnPeer(data []byte) ([]byte, error) {
	peer, err := Parse(data)
	if err != nil || (peer.State() != Prenegotiation && peer.State() != Proceeding && peer.State() != Unsupported) {
		return nil, ErrActivation
	}
	// Only a LEN node, which does not support the exchange-state
	// indicators (state 00), may leave out its CP name (CV X'0E' type
	// X'F4'); a node that negotiates the exchange sends it (SC30-3422-04,
	// 2.9.5.7.1; GA27-3136-20, 3.2). Decided before the state is rewritten.
	lenNode := peer.State() == Unsupported
	if lenNode {
		// A node without exchange-state support sends every XID3 as a
		// proceeding one.
		_ = peer.SetState(Proceeding)
	}
	expected := Primary
	if a.local.Role() == Primary {
		expected = Secondary
	}
	if peer.Role() != expected && peer.Role() != Negotiable {
		return nil, ErrActivation
	}
	if a.Ready() && (peer.State() != Proceeding || peer.Role() != expected) {
		return nil, ErrActivation
	}
	name, err := peer.CPName()
	if err != nil && (!errors.Is(err, ErrNoCPName) || !lenNode) {
		return nil, ErrActivation
	}
	if name == "" && a.peerName != "" {
		// A peer that named its CP does not drop the name later.
		return nil, ErrActivation
	}
	localName, _ := a.local.CPName()
	if name != "" && (name == localName || a.peerName != "" && a.peerName != name) {
		return nil, ErrActivation
	}
	if a.seenPeer && a.peerID != peer.NodeID() {
		return nil, ErrActivation
	}
	if name != "" {
		a.peerName = name
	}
	a.peerID, a.seenPeer, a.peerMaxBTU = peer.NodeID(), true, peer.MaxBTU()
	if peer.State() == Proceeding && peer.Role() == expected {
		a.receivedProceeding = true
	}
	a.local.SetABM(peer.ABM())
	out := clone(a.local)
	_ = out.SetState(Proceeding)
	return a.prepare(out)
}

func (a *Activation) prepare(x XID) ([]byte, error) {
	data, err := x.Bytes()
	if err != nil {
		return nil, err
	}
	a.awaiting = append(a.awaiting[:0], data...)
	return append([]byte(nil), data...), nil
}

// ConfirmSent records that the exact prepared XID reached the DLC sender.
func (a *Activation) ConfirmSent(data []byte) error {
	if !bytes.Equal(data, a.awaiting) || len(a.awaiting) == 0 {
		return ErrActivation
	}
	a.awaiting = nil
	if len(data) > 9 && data[9]&0x0c == byte(Proceeding) {
		a.sentProceeding = true
	}
	return nil
}

func clone(x XID) XID {
	y := x
	y.Vectors = make([]Vector, len(x.Vectors))
	for i, v := range x.Vectors {
		y.Vectors[i] = Vector{Key: v.Key, Data: append([]byte(nil), v.Data...)}
	}
	return y
}

// PeerMaxBTU is the largest BTU the peer's last XID3 says it receives
// (bytes 21-22), zero before any.
func (a *Activation) PeerMaxBTU() int { return a.peerMaxBTU }
