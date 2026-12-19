package lu62

import (
	"encoding/binary"
	"errors"
	"fmt"
)

// ErrTargetCNOS reports a failed target CNOS exchange.
var ErrTargetCNOS = errors.New("target CNOS failed")

// ErrCNOSModeNotRecognized, from an Accept policy, refuses a valid CNOS
// request with the architected abnormal reply, modifier X'02' (SNA
// Formats, X'1210' byte 5), instead of failing the session: the reply
// flows, then BIS and UNBIND as usual.
var ErrCNOSModeNotRecognized = errors.New("CNOS mode name not recognized")

// TargetCNOSPhase is the progress of a TargetCNOS.
type TargetCNOSPhase uint8

const (
	// TargetAwaitCNOS: bound; the partner's CNOS Attach is next, or its
	// BIS if it ends the session without one.
	TargetAwaitCNOS TargetCNOSPhase = iota
	// TargetAwaitBIS: CNOS answered; the partner ends with BIS.
	TargetAwaitBIS
	// TargetAwaitUnbind: BIS exchanged; the partner's UNBIND is next.
	// Answered tells whether a CNOS came first.
	TargetAwaitUnbind
	// TargetDone: the partner unbound the session.
	TargetDone
	// TargetFailed: see Err.
	TargetFailed
)

func (p TargetCNOSPhase) String() string {
	names := [...]string{"await-cnos", "await-bis", "await-unbind", "done", "failed"}
	if int(p) < len(names) {
		return names[p]
	}
	return fmt.Sprintf("phase-%d", p)
}

// TargetCNOS is the target side of a mode's session limits, the
// counterpart of SourceCNOS: it accepts the partner's SNASVCMG BIND,
// answers its CNOS, answers its BIS, and agrees to its UNBIND, as a 5494
// does when IBM i starts (STRMOD) or resets (ENDMOD) a mode toward it.
type TargetCNOS struct {
	handle     Session
	phase      TargetCNOSPhase
	hs         *HalfSession
	conv       *Conversation
	accept     func(CNOS) (CNOS, error)
	bisReply   bool
	attached   bool
	request    []byte
	answered   bool
	refused    error
	Negotiated CNOS
	failure    error
}

// TargetCNOSParams describe the SNASVCMG session and the limits accepted.
type TargetCNOSParams struct {
	// PartnerLU and LocalLU are the BIND's PLU and SLU (network qualified).
	PartnerLU, LocalLU string
	// ReceiveWindow is the pacing window this end offers, 1 to 7; zero
	// selects 1.
	ReceiveWindow byte
	// KeepProfile echoes the BIND's bytes 23-25 (security, synchronization
	// and limited-resource settings) in the response. V5R4 over Enterprise
	// Extender accepts only that response; native links take the fixed one.
	KeepProfile bool
	// Accept decides the limits of the partner's CNOS request. It returns
	// the limits to reply with: lower ones are sent as a negotiated reply.
	// ErrCNOSModeNotRecognized refuses the request with an abnormal reply;
	// any other error fails the session. Nil accepts the
	// request as given. See CNOSLimit.
	Accept func(CNOS) (CNOS, error)
	// Form and Conversation select the session's conventions. Under
	// Conversation.BISReply the partner's BIS is answered in IBM i's form
	// (DR1, DR2 and exception response); otherwise with a plain BIS.
	Form         HalfSessionForm
	Conversation ConversationForm
}

// CNOSLimit is the Accept policy of a target serving one mode with at most
// maxSessions sessions (SNA LU 6.2 Peer Protocols, NEGOTIATE_REPLY): a
// request for another mode is answered "mode name not recognized"; a
// session limit above maxSessions is negotiated down to it, with the
// contention winners lowered to fit (source first); a reset, or a close of
// all modes, is accepted.
func CNOSLimit(mode string, maxSessions uint16) func(CNOS) (CNOS, error) {
	return func(c CNOS) (CNOS, error) {
		switch {
		case c.Service != 2:
			return CNOS{}, fmt.Errorf("%w: CNOS service %#x", ErrTargetCNOS, c.Service)
		case c.Mode != mode && !c.AllModes:
			return CNOS{}, fmt.Errorf("%w: mode %q", ErrCNOSModeNotRecognized, c.Mode)
		case c.SessionLimit > maxSessions:
			c.SessionLimit = maxSessions
			c.SourceWinners = min(c.SourceWinners, maxSessions)
			c.TargetWinners = min(c.TargetWinners, maxSessions-c.SourceWinners)
		}
		return c, nil
	}
}

// CNOSAnyMode is CNOSLimit for a target serving every user mode, each with
// at most maxSessions sessions: a partner may name any mode (z/OS VTAM's
// D NET,APING binds #INTER unless told otherwise). The service modes
// SNASVCMG and CPSVCMG, whose limits CNOS does not set, are answered
// "mode name not recognized".
func CNOSAnyMode(maxSessions uint16) func(CNOS) (CNOS, error) {
	return func(c CNOS) (CNOS, error) {
		if c.Mode == "SNASVCMG" || c.Mode == "CPSVCMG" {
			return CNOS{}, fmt.Errorf("%w: mode %q", ErrCNOSModeNotRecognized, c.Mode)
		}
		return CNOSLimit(c.Mode, maxSessions)(c)
	}
}

// NewTargetCNOS answers the partner's SNASVCMG BIND request: it returns the
// exchange and the positive BIND response to send.
func NewTargetCNOS(handle Session, bind Unit, p TargetCNOSParams) (*TargetCNOS, Unit, error) {
	window := p.ReceiveWindow
	if window == 0 {
		window = 1
	}
	response, err := managementResponse(envelopeUnit(bind), p.PartnerLU, p.LocalLU, window, p.KeepProfile)
	if err != nil {
		return nil, Unit{}, err
	}
	rsp, err := ParseReducedUnit(response[4:], bind.Expedited)
	if err != nil {
		return nil, Unit{}, err
	}
	hs, err := NewHalfSession(handle, false, bind, rsp)
	if err != nil {
		return nil, Unit{}, err
	}
	hs.SetForm(p.Form)
	conv := NewConversation(hs)
	conv.SetForm(p.Conversation)
	accept := p.Accept
	if accept == nil {
		accept = func(c CNOS) (CNOS, error) { return c, nil }
	}
	return &TargetCNOS{handle: handle, hs: hs, conv: conv, accept: accept, bisReply: p.Conversation.BISReply}, rsp, nil
}

func (t *TargetCNOS) Phase() TargetCNOSPhase      { return t.phase }
func (t *TargetCNOS) Handle() Session             { return t.handle }
func (t *TargetCNOS) HalfSession() *HalfSession   { return t.hs }
func (t *TargetCNOS) FQPCID() []byte              { return t.hs.FQPCID() }
func (t *TargetCNOS) Err() error                  { return t.failure }
func (t *TargetCNOS) Take() []Unit                { return t.hs.Take() }
func (t *TargetCNOS) Conversation() *Conversation { return t.conv }

// Answered reports that the CNOS reply has been sent, with the limits in
// Negotiated.
func (t *TargetCNOS) Answered() bool { return t.answered }

// Refused reports why the CNOS request was refused with an abnormal reply
// (wrapping ErrCNOSModeNotRecognized), or nil.
func (t *TargetCNOS) Refused() error { return t.refused }

// Reset reports that the answered CNOS set every limit of the mode to zero
// (ENDMOD): the mode's sessions are to be drained and ended.
func (t *TargetCNOS) Reset() bool { return t.answered && t.Negotiated.IsReset() }

func (t *TargetCNOS) fail(err error) error {
	t.phase, t.failure = TargetFailed, err
	return err
}

// Receive takes one unit of the SNASVCMG session; the units it queues are
// sent with Take. It returns nil while the exchange runs.
func (t *TargetCNOS) Receive(u Unit) error {
	if t.phase == TargetFailed {
		return t.failure
	}
	events, err := t.conv.Receive(u)
	if err != nil {
		return t.fail(err)
	}
	for _, e := range events {
		switch e.Kind {
		case EventAttach:
			// A further CNOS (changed limits, or a reset before the
			// partner ends the session) may follow an answered one.
			if (t.phase != TargetAwaitCNOS && t.phase != TargetAwaitBIS) || t.attached || !isCNOSAttach(e.Attach) {
				return t.fail(fmt.Errorf("%w: Attach %x in %s", ErrTargetCNOS, e.Attach, t.phase))
			}
			t.attached = true
		case EventRecord:
			if !t.attached || t.request != nil {
				return t.fail(fmt.Errorf("%w: record outside the CNOS request", ErrTargetCNOS))
			}
			t.request = e.Record
		case EventTurn:
			if !t.attached || t.request == nil {
				return t.fail(fmt.Errorf("%w: turn without a CNOS request", ErrTargetCNOS))
			}
			if err := t.reply(); err != nil {
				return t.fail(err)
			}
		case EventConfirm:
			t.conv.Confirmed(e.Request)
		case EventBIS:
			// BIS may come between brackets in either phase: after the
			// CNOS reply, or with no CNOS at all. IBM i as an APPN network
			// node binds SNASVCMG from its CP's LU and ends it so, with
			// LUSTAT X'0006' (CEB), then BIS.
			if (t.phase != TargetAwaitBIS && t.phase != TargetAwaitCNOS) || t.attached {
				return t.fail(fmt.Errorf("%w: BIS in %s", ErrTargetCNOS, t.phase))
			}
			if !t.bisReply {
				t.conv.BIS()
			}
			t.phase = TargetAwaitUnbind
		case EventEnd:
			if t.attached {
				return t.fail(fmt.Errorf("%w: CNOS conversation ended unanswered", ErrTargetCNOS))
			}
		case EventError, EventNegative:
			return t.fail(fmt.Errorf("%w: sense %08x", ErrTargetCNOS, e.Sense))
		case EventUnbound:
			t.phase = TargetDone
		}
	}
	return nil
}

// reply answers the CNOS request (SNA Formats, X'1210'). A reply with the
// requested limits is the request itself with byte 4 set to X'0A', as the
// captured 5494 and IBM i replies are; lower limits are encoded afresh
// with reply modifier X'04' (negotiated); a refusal is the request with
// byte 4 X'08' (abnormal) and modifier X'02'.
func (t *TargetCNOS) reply() error {
	request := t.request
	t.attached, t.request = false, nil
	c, err := ParseCNOS(request)
	if err != nil {
		return fmt.Errorf("%w: CNOS request %x", ErrTargetCNOS, request)
	}
	accepted, err := t.accept(c)
	var reply []byte
	switch {
	case errors.Is(err, ErrCNOSModeNotRecognized):
		reply = append([]byte(nil), request...)
		reply[4], reply[5] = 0x08, 0x02
	case err != nil:
		return err
	case accepted == c:
		reply = append([]byte(nil), request...)
		reply[4] = 0x0a
	default:
		if accepted.Mode != c.Mode || accepted.SessionLimit > c.SessionLimit ||
			accepted.SourceWinners > c.SourceWinners || accepted.TargetWinners > c.TargetWinners {
			return fmt.Errorf("%w: accepted limits %+v exceed the request %+v", ErrTargetCNOS, accepted, c)
		}
		if uint32(accepted.SourceWinners)+uint32(accepted.TargetWinners) > uint32(accepted.SessionLimit) {
			return fmt.Errorf("%w: accepted limits %+v", ErrTargetCNOS, accepted)
		}
		reply = append([]byte(nil), request...)
		reply[4], reply[5] = 0x0a, 0x04
		binary.BigEndian.PutUint16(reply[9:11], accepted.SessionLimit)
		binary.BigEndian.PutUint16(reply[11:13], accepted.SourceWinners)
		binary.BigEndian.PutUint16(reply[13:15], accepted.TargetWinners)
	}
	if err := t.conv.Send(reply); err != nil {
		return err
	}
	if err := t.conv.Flush(FlushEnd, false); err != nil {
		return err
	}
	if reply[4] == 0x08 {
		t.refused = err
	} else {
		t.Negotiated, t.answered = accepted, true
	}
	t.phase = TargetAwaitBIS
	return nil
}

// isCNOSAttach reports an FMH-5 Attach of the CNOS transaction program
// X'06F1': IBM i's 12-byte form, or the 5494 firmware's with three more
// bytes.
func isCNOSAttach(fmh []byte) bool {
	a, err := ParseAttach(fmh)
	return err == nil && len(a.TPN) == 2 && a.TPN[0] == 0x06 && a.TPN[1] == 0xf1
}
