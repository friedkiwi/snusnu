package rws

import (
	"fmt"

	"github.com/friedkiwi/snusnu/sna/piu"
)

// maxPIUBytes bounds one inbound FID2 PIU: a 1536-byte RU plus TH and RH.
const maxPIUBytes = maxRUBytes + 9

// The 5494's first source-assigned LFSID is 0200: requests on its source
// SNASVCMG session carry DAF=00 (SIDL) and OAF=02 (SIDH); host responses
// reverse the pair. Its QRMTWSC controller session uses LFSID 0201 the same
// way. Both carry ODAI=1, the sessions IBM i binds ODAI=0.
const (
	sourceDAF, sourceOAF         = 0, 2
	controllerDAF, controllerOAF = 1, 2
)

// fid2Key identifies a session on a native FID2 link as its inbound PIUs
// carry it: the ODAI bit and the DAF and OAF of IBM i's sends. A session
// keeps its ODAI in both directions; the controller's sends swap DAF and
// OAF.
type fid2Key struct {
	odai     bool
	daf, oaf byte
}

func keyOf(th [6]byte) fid2Key { return fid2Key{odai: th[0]&2 != 0, daf: th[2], oaf: th[3]} }

// Controller serves the 5494 exchange over one native FID2 link (an LLC
// circuit): a thin adapter that turns the link's PIU stream into session
// units for a SessionController and its outputs back into PIUs. The link
// carries all four sessions; FID2 addresses tell them apart. Segmentation
// to the link's BTU stays with the caller, which delivers each complete
// inbound PIU to Receive and transmits the returned PIUs in order.
//
// The controller's own state is the embedded SessionController, whose Phase,
// Files, DeviceName and Close methods Controller shares. Controller is not
// safe for concurrent use.
type Controller struct {
	*sessionController

	sessions    map[fid2Key]Session // current session on each inbound key
	keys        map[Session]fid2Key
	nextPartner uint32
	// trace, when set, sees each session-level input and its outputs.
	trace func(in *Output, outs []Output)
}

// sessionController names the embedded state machine without exporting it
// as a field of Controller.
type sessionController = SessionController

// New returns a controller for one native FID2 link. A carrier that
// delivers LU-LU sessions (one session per circuit) drives a
// SessionController from NewSessionController instead.
func New(cfg Config) (*Controller, error) {
	s, err := NewSessionController(cfg)
	if err != nil {
		return nil, err
	}
	return &Controller{sessionController: s, sessions: map[fid2Key]Session{}, keys: map[Session]fid2Key{}}, nil
}

// Receive handles one inbound FID2 PIU and returns the PIUs to transmit, in
// order. A non-nil error leaves the controller Failed with no partial file.
func (c *Controller) Receive(data []byte) ([][]byte, error) {
	if c.phase == Failed {
		return nil, ErrProtocol
	}
	if len(data) < 9 || len(data) > maxPIUBytes {
		c.Close()
		return nil, ErrProtocol
	}
	p, err := piu.ParseFID2(data)
	if err != nil {
		c.Close()
		return nil, err
	}
	u := Unit{Expedited: p.TH[0]&1 != 0, SNF: uint16(p.TH[4])<<8 | uint16(p.TH[5]), RH: p.RH, RU: p.RU}
	key := keyOf(p.TH)
	s, known := c.sessions[key]
	transient := false
	switch {
	case !known && u.IsBindRequest():
		// A BIND on free addresses starts a new session. A BIND on
		// addresses still in use belongs to the session there; the
		// controller decides whether it replaces it (a new device BIND)
		// or is out of place.
		s = c.partnerSession()
		c.bindKey(key, s)
	case !known:
		// A unit outside any session: give it a handle of its own so the
		// controller can answer (an UNBIND) or ignore it.
		s, transient = c.partnerSession(), true
		c.keys[s] = key
	}
	outs, err := c.sessionController.Receive(s, u)
	if c.trace != nil {
		c.trace(&Output{Session: s, Unit: u.clone()}, outs)
	}
	if err != nil {
		return nil, err
	}
	pius, err := c.render(outs)
	if transient {
		delete(c.keys, s)
	}
	if err != nil {
		c.Close()
		return nil, err
	}
	return pius, nil
}

// Tick runs timers; the caller invokes it periodically (about once a
// second) and transmits the returned PIUs like those from Receive. It
// retries the controller conversation once its delay has passed: a new
// Attach on a bound controller session, otherwise a new BIND.
func (c *Controller) Tick() ([][]byte, error) {
	outs, err := c.sessionController.Tick()
	if c.trace != nil && len(outs) != 0 {
		c.trace(nil, outs)
	}
	if err != nil {
		return nil, err
	}
	pius, err := c.render(outs)
	if err != nil {
		c.Close()
		return nil, err
	}
	return pius, nil
}

func (c *Controller) partnerSession() Session {
	c.nextPartner++
	return Session{Initiator: PartnerInitiated, Number: c.nextPartner}
}

// bindKey makes s the session on key, forgetting any earlier one there.
func (c *Controller) bindKey(key fid2Key, s Session) {
	if old, ok := c.sessions[key]; ok {
		delete(c.keys, old)
	}
	c.sessions[key] = s
	c.keys[s] = key
}

// render turns session outputs into PIUs. An Open assigns the 5494's fixed
// LFSID for its mode; a positive UNBIND response frees its session's
// addresses for the next BIND.
func (c *Controller) render(outs []Output) ([][]byte, error) {
	var pius [][]byte
	var ended []Session
	defer func() {
		for _, s := range ended {
			if key, ok := c.keys[s]; ok && c.sessions[key] == s {
				delete(c.sessions, key)
				delete(c.keys, s)
			}
		}
	}()
	for _, o := range outs {
		if o.Unit.IsUnbindResponse() {
			ended = append(ended, o.Session)
		}
		if o.Open != nil {
			daf, oaf := byte(controllerDAF), byte(controllerOAF)
			if o.Open.Mode == "SNASVCMG" {
				daf, oaf = sourceDAF, sourceOAF
			}
			c.bindKey(fid2Key{odai: true, daf: oaf, oaf: daf}, o.Session)
		}
		key, ok := c.keys[o.Session]
		if !ok {
			return nil, fmt.Errorf("%w: output on session %s without FID2 addresses", ErrProtocol, o.Session)
		}
		th0 := byte(0x2c)
		if key.odai {
			th0 |= 2
		}
		if o.Unit.Expedited {
			th0 |= 1
		}
		data, err := piu.FID2{TH: [6]byte{th0, 0, key.oaf, key.daf, byte(o.Unit.SNF >> 8), byte(o.Unit.SNF)}, RH: o.Unit.RH, RU: o.Unit.RU}.Bytes()
		if err != nil {
			return nil, err
		}
		pius = append(pius, data)
	}
	return pius, nil
}
