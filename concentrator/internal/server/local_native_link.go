package server

import (
	"errors"
	"fmt"
	"log"
	"sync"
	"sync/atomic"

	"github.com/friedkiwi/snusnu/sna/lu62"
	"github.com/friedkiwi/snusnu/sna/piu"
)

// A native circuit to SVC (see localPrinterService) is a whole FID2 link:
// SVC ends it, and every session on it shares the circuit. Besides the
// 5494 controller's sessions it carries an APPN end node's sessions with
// SVC as its network node server, which a router's session carrier would
// otherwise split into circuits of their own: the end node's CP-CP
// sessions, and the LU-LU sessions SVC splices between it and other LUs.
// nativeLink tells those sessions apart by their FID2 addresses and hands
// them to the APPN service's carriers; all other units go to the 5494
// controller.
//
// Locks: the printer circuit's mu, then an APPN owner's mu, then the
// link's mu, then the circuit's tx. A carrier sends on the link from its
// owner's context, so the link never takes an owner's lock while holding
// its own.

// linkKey identifies a session on a native FID2 link as its inbound PIUs
// carry it: the ODAI bit and the DAF and OAF of the partner's sends. A
// session keeps its ODAI in both directions; SVC's sends swap DAF and OAF.
type linkKey struct {
	odai     bool
	daf, oaf byte
}

func (k linkKey) String() string {
	odai := 0
	if k.odai {
		odai = 1
	}
	return fmt.Sprintf("%d/%02X%02X", odai, k.daf, k.oaf)
}

// SVC's own sessions use ODAI=1 with OAF X'02', as the 5494 controller
// does for its SNASVCMG (DAF X'00') and QRMTWSC (DAF X'01') sessions; the
// APPN sessions take DAF X'03' and up.
const (
	linkLocalOAF     = 2
	linkFirstAPPNDAF = 3
)

// linkOwner receives the units of its carrier's sessions on a native link.
type linkOwner interface {
	linkReceive(c *carrierCircuit, u lu62.Unit)
	linkEnded(c *carrierCircuit)
}

type linkEntry struct {
	owner linkOwner
	c     *carrierCircuit
}

type nativeLink struct {
	id  string               // the native circuit's ID
	svc *localPrinterService // nil on a System/36's circuit to PING
	pc  *printerCircuit
	// tx sends whole PIUs on the native circuit.
	tx func([][]byte) error
	// up: XID3 activation is complete and the link is set (link_ready).
	up atomic.Bool

	mu       sync.Mutex
	ended    bool
	sessions map[linkKey]linkEntry
}

func newNativeLink(svc *localPrinterService, pc *printerCircuit) *nativeLink {
	return &nativeLink{id: pc.id, svc: svc, pc: pc, sessions: make(map[linkKey]linkEntry),
		tx: func(data [][]byte) error { return svc.send(pc, data) }}
}

// newPeerLink is the link of a LEN node's native circuit to PING (a
// System/36's): it carries the sessions the TN5250 gateway opens to the
// node beside the node's own sessions with PING, and no APPN sessions.
func newPeerLink(id string, tx func([][]byte) error) *nativeLink {
	return &nativeLink{id: id, tx: tx, sessions: make(map[linkKey]linkEntry)}
}

// assign gives a session SVC opens free addresses on the link.
func (l *nativeLink) assign(owner linkOwner, c *carrierCircuit) (linkKey, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.ended {
		return linkKey{}, errors.New("native link ended")
	}
	for daf := linkFirstAPPNDAF; daf <= 0xff; daf++ {
		key := linkKey{odai: true, daf: linkLocalOAF, oaf: byte(daf)}
		if _, used := l.sessions[key]; !used {
			l.sessions[key] = linkEntry{owner: owner, c: c}
			return key, nil
		}
	}
	return linkKey{}, errors.New("no free FID2 addresses on the native link")
}

// claim takes key for a session the partner starts with its BIND.
func (l *nativeLink) claim(owner linkOwner, c *carrierCircuit, key linkKey) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.ended {
		return errors.New("native link ended")
	}
	if _, used := l.sessions[key]; used {
		return fmt.Errorf("FID2 addresses %s already in use", key)
	}
	l.sessions[key] = linkEntry{owner: owner, c: c}
	return nil
}

// busy reports a link that carries sessions.
func (l *nativeLink) busy() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return !l.ended && len(l.sessions) != 0
}

// forget frees key when c is still the session there.
func (l *nativeLink) forget(key linkKey, c *carrierCircuit) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if e, ok := l.sessions[key]; ok && e.c == c {
		delete(l.sessions, key)
	}
}

// send transmits one unit of the session at key. Units for an ended link
// are dropped: its sessions are over.
func (l *nativeLink) send(key linkKey, u lu62.Unit) error {
	l.mu.Lock()
	ended := l.ended
	l.mu.Unlock()
	if ended {
		return nil
	}
	th0 := byte(0x2c)
	if key.odai {
		th0 |= 2
	}
	if u.Expedited {
		th0 |= 1
	}
	data, err := piu.FID2{TH: [6]byte{th0, 0, key.oaf, key.daf, byte(u.SNF >> 8), byte(u.SNF)}, RH: u.RH, RU: u.RU}.Bytes()
	if err != nil {
		return err
	}
	return l.tx([][]byte{data})
}

// receive takes one whole inbound PIU of the link; it reports false for a
// unit of the 5494 controller. The caller holds the printer circuit's mu.
func (l *nativeLink) receive(data []byte) bool {
	p, err := piu.ParseFID2(data)
	if err != nil {
		return false
	}
	key := linkKey{odai: p.TH[0]&2 != 0, daf: p.TH[2], oaf: p.TH[3]}
	u := lu62.Unit{Expedited: p.TH[0]&1 != 0, SNF: uint16(p.TH[4])<<8 | uint16(p.TH[5]), RH: p.RH, RU: p.RU}
	l.mu.Lock()
	e, known := l.sessions[key]
	ended := l.ended
	l.mu.Unlock()
	switch {
	case ended:
		return false
	case known:
		e.owner.linkReceive(e.c, u.Clone())
		return true
	case !u.IsBindRequest() || l.svc == nil || l.svc.appn == nil:
		return false
	}
	b, err := lu62.ParseBind(data)
	if err != nil || b == nil || !linkAPPNBind(b) {
		return false
	}
	l.svc.appn.linkBind(l, key, u.Clone(), b)
	return true
}

// linkAPPNBind selects the BINDs of an end node's APPN sessions: its
// CPSVCMG session to SVC, and a session to any LU but SVC and its PRINTER
// alias, which SVC splices. The 5494 controller serves the rest.
func linkAPPNBind(b *lu62.Bind) bool {
	switch {
	case b.Mode == "CPSVCMG":
		return b.SLU == appnServerCP
	case lu62.QualifiedName(b.SLU, appnServerNetID) == printerControllerLU || lu62.QualifiedName(b.SLU, appnServerNetID) == printerServiceLU:
		// An unqualified name is in SNUSNU, the receiver's network.
		return false
	default:
		return true
	}
}

// refuse answers a partner's BIND at key with a negative response.
func (l *nativeLink) refuse(key linkKey, bind lu62.Unit, sense uint32) {
	if err := l.send(key, lu62.NegativeBindResponse(bind, sense)); err != nil {
		log.Printf("native link %s: refusing a BIND: %v", l.id, err)
	}
}

// end ends the link's sessions with it; their owners are told.
func (l *nativeLink) end() {
	l.up.Store(false)
	l.mu.Lock()
	if l.ended {
		l.mu.Unlock()
		return
	}
	l.ended = true
	entries := make([]linkEntry, 0, len(l.sessions))
	for _, e := range l.sessions {
		entries = append(entries, e)
	}
	l.sessions = nil
	l.mu.Unlock()
	for _, e := range entries {
		e.owner.linkEnded(e.c)
	}
}
