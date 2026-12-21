package passthrough

import (
	"fmt"
	"strings"

	"github.com/friedkiwi/snusnu/sna/lu62"
)

// partnerReceiveWindow is the pacing window offered on sessions the target
// binds to the gateway LU (the lu62 response builders accept 1 to 3).
const partnerReceiveWindow = 3

// maxPartnerSessions bounds the sessions one target keeps bound to the
// gateway LU (IBM i's blank mode allows eight).
const maxPartnerSessions = 16

// Partner answers the sessions a target IBM i binds to the gateway LU on
// its own: SNASVCMG sessions carrying CNOS (it changes or resets the
// mode's limits), and contention-winner sessions it may bind in the blank
// mode after a pass-through's CNOS. The gateway starts no conversations on
// them and the target has no transaction program to attach here, so user
// sessions are held idle until the target unbinds them. Partner
// implements lu62.Machine for partner-initiated sessions.
type Partner struct {
	localLU  string
	netID    string // the target's network: names its unqualified PLU names
	sessions map[uint32]*partnerSession
	out      []lu62.Output
	logf     func(format string, args ...any)
}

type partnerSession struct {
	hs   *lu62.HalfSession
	conv *lu62.Conversation
	cnos *lu62.TargetCNOS // on SNASVCMG sessions
}

// NewPartner answers sessions bound to localLU by a target in network
// netID. A back-level target names itself without a network ID; its PLU
// name is then in netID, the network of the node that sent the BIND
// (SC30-3422-04, 2.8.5.12).
func NewPartner(localLU, netID string, logf func(format string, args ...any)) *Partner {
	if logf == nil {
		logf = func(string, ...any) {}
	}
	return &Partner{localLU: localLU, netID: netID, sessions: make(map[uint32]*partnerSession), logf: logf}
}

// Sessions reports the bound sessions.
func (p *Partner) Sessions() int { return len(p.sessions) }

func (p *Partner) emit(session lu62.Session, u lu62.Unit) {
	p.out = append(p.out, lu62.Output{Session: session, Unit: u})
}

func (p *Partner) take() []lu62.Output {
	o := p.out
	p.out = nil
	return o
}

// fid2 wraps a reduced unit in the FID2 header the lu62 BIND checks read.
func fid2(u lu62.Unit) []byte {
	format := byte(0x2e)
	if u.Expedited {
		format = 0x2f
	}
	b := []byte{format, 0, 1, 2, byte(u.SNF >> 8), byte(u.SNF), u.RH[0], u.RH[1], u.RH[2]}
	return append(b, u.RU...)
}

// negativeBind refuses a BIND with sense X'0821' (invalid session
// parameters) or X'0805' (session limit exceeded).
func negativeBind(u lu62.Unit, sense uint32) lu62.Unit {
	return lu62.NegativeBindResponse(u, sense)
}

// Receive takes one unit of a partner-initiated session.
func (p *Partner) Receive(session lu62.Session, u lu62.Unit) ([]lu62.Output, error) {
	if session.Initiator != lu62.PartnerInitiated {
		return nil, fmt.Errorf("%w: local session %s", ErrSource, session)
	}
	if u.IsBindRequest() {
		p.bind(session, u)
		return p.take(), nil
	}
	ps := p.sessions[session.Number]
	if ps == nil {
		return nil, fmt.Errorf("%w: unit on unbound session %s", ErrSource, session)
	}
	if ps.cnos != nil {
		if err := ps.cnos.Receive(u); err != nil {
			p.logf("pass-through partner session %s: %v; unbinding", session, err)
			ps.hs.Unbind()
		}
		if ps.cnos.Phase() == lu62.TargetDone {
			delete(p.sessions, session.Number)
		}
		p.flush(session, ps)
		return p.take(), nil
	}
	events, err := ps.conv.Receive(u)
	if err != nil {
		p.logf("pass-through partner session %s: %v; unbinding", session, err)
		ps.hs.Unbind()
		p.flush(session, ps)
		return p.take(), nil
	}
	for _, e := range events {
		p.event(session, ps, e)
	}
	p.flush(session, ps)
	return p.take(), nil
}

func (p *Partner) bind(session lu62.Session, u lu62.Unit) {
	if _, dup := p.sessions[session.Number]; dup || len(p.sessions) >= maxPartnerSessions {
		p.emit(session, negativeBind(u, 0x08050000))
		return
	}
	b, err := lu62.ParseBind(fid2(u))
	if err != nil || b == nil || !sameLUName(b.SLU, p.localLU) {
		p.emit(session, negativeBind(u, 0x08210000))
		return
	}
	plu := lu62.QualifiedName(b.PLU, p.netID)
	if b.Mode == "SNASVCMG" {
		cnos, rsp, err := lu62.NewTargetCNOS(session, u, lu62.TargetCNOSParams{PartnerLU: plu, LocalLU: p.localLU,
			ReceiveWindow: partnerReceiveWindow, KeepProfile: true, Accept: partnerLimits})
		if err != nil {
			p.logf("pass-through partner BIND from %s mode %q refused: %v", plu, b.Mode, err)
			p.emit(session, negativeBind(u, 0x08210000))
			return
		}
		p.sessions[session.Number] = &partnerSession{hs: cnos.HalfSession(), conv: cnos.Conversation(), cnos: cnos}
		p.emit(session, rsp)
		return
	}
	response, err := lu62.CandidateStandaloneUserResponse(fid2(u), plu, p.localLU, partnerReceiveWindow)
	if err != nil || len(response) < 9 {
		p.logf("pass-through partner BIND from %s mode %q refused: %v", plu, b.Mode, err)
		p.emit(session, negativeBind(u, 0x08210000))
		return
	}
	rsp, err := lu62.ParseReducedUnit(response[4:], true)
	if err != nil {
		p.emit(session, negativeBind(u, 0x08210000))
		return
	}
	hs, err := lu62.NewHalfSession(session, false, u, rsp)
	if err != nil {
		p.emit(session, negativeBind(u, 0x08210000))
		return
	}
	p.sessions[session.Number] = &partnerSession{hs: hs, conv: lu62.NewConversation(hs)}
	p.emit(session, rsp)
}

// event handles the idle user sessions: nothing runs on them.
func (p *Partner) event(session lu62.Session, ps *partnerSession, e lu62.ConversationEvent) {
	switch e.Kind {
	case lu62.EventAttach:
		p.logf("pass-through partner session %s: Attach %x refused; unbinding", session, e.Attach)
		ps.hs.Unbind()
	case lu62.EventConfirm:
		ps.conv.Confirmed(e.Request)
	case lu62.EventTurn:
		_ = ps.conv.Flush(lu62.FlushTurn, false)
	case lu62.EventSignal:
		if ps.conv.HasTurn() {
			_ = ps.conv.Flush(lu62.FlushTurn, false)
		}
	case lu62.EventBIS:
		ps.conv.BIS()
	case lu62.EventUnbound:
		delete(p.sessions, session.Number)
	}
}

// partnerLimits accepts a CNOS request: limits up to eight sessions, the
// winners scaled down with it. A reset (ENDMOD) is accepted as requested;
// the gateway's own pass-throughs set the limits again when they start.
func partnerLimits(c lu62.CNOS) (lu62.CNOS, error) {
	if !c.IsReset() && c.SessionLimit > 8 {
		c.SourceWinners = min(c.SourceWinners, 4)
		c.TargetWinners = min(c.TargetWinners, 8-c.SourceWinners)
		c.SessionLimit = 8
	}
	return c, nil
}

func (p *Partner) flush(session lu62.Session, ps *partnerSession) {
	for _, u := range ps.hs.Take() {
		p.emit(session, u)
	}
	if ps.hs.Closed() {
		// Our UNBIND, or the answer to the target's: the carrier closes the
		// circuit once the exchange is complete.
		if _, ok := p.sessions[session.Number]; ok && !ps.conv.Active() {
			delete(p.sessions, session.Number)
		}
	}
}

// SessionEnded forgets a session whose carrier ended.
func (p *Partner) SessionEnded(session lu62.Session) ([]lu62.Output, error) {
	delete(p.sessions, session.Number)
	return nil, nil
}

// OpenFailed is not used: Partner opens no sessions.
func (p *Partner) OpenFailed(lu62.Session) ([]lu62.Output, error) { return nil, nil }

// Tick has no timers.
func (p *Partner) Tick() ([]lu62.Output, error) { return nil, nil }

// sameLUName reports whether name, from a BIND, names want: a back-level
// partner may omit the network ID, which is then the receiver's own
// (SC30-3422-04, 2.8.5.12).
func sameLUName(name, want string) bool {
	netID, _, ok := strings.Cut(want, ".")
	return ok && lu62.QualifiedName(name, netID) == want
}
