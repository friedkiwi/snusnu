package lu62

import (
	"errors"
	"fmt"
)

// ErrSourceCNOS reports a failed source CNOS exchange.
var ErrSourceCNOS = errors.New("source CNOS failed")

// cnosAttach is the 12-byte control-operator FMH-5 (TP X'06F1') IBM i
// V4R4 and V5R4 send and accept for CNOS.
var cnosAttach = []byte{12, 5, 2, 0xff, 0, 3, 0xd0, 0, 0, 2, 6, 0xf1}

// SourceCNOSPhase is the progress of a SourceCNOS.
type SourceCNOSPhase uint8

const (
	SourceAwaitBindResponse SourceCNOSPhase = iota
	SourceAwaitReply
	SourceAwaitBIS
	SourceAwaitUnbindResponse
	SourceDone
	SourceFailed
)

func (p SourceCNOSPhase) String() string {
	names := [...]string{"await-bind-response", "await-cnos-reply", "await-bis", "await-unbind-response", "done", "failed"}
	if int(p) < len(names) {
		return names[p]
	}
	return fmt.Sprintf("phase-%d", p)
}

// SourceCNOS is the source side of a mode's session limits: it binds an
// SNASVCMG session to the partner LU, sends CNOS for the mode, and ends
// the session with BIS and UNBIND, as IBM i and the 5494 do before their
// first session in a mode.
type SourceCNOS struct {
	handle     Session
	phase      SourceCNOSPhase
	bind       Unit
	request    CNOS
	hs         *HalfSession
	conv       *Conversation
	form       HalfSessionForm
	grantReply bool
	reply      []byte
	pre        []Unit // units sent before the session is bound
	Negotiated CNOS
	failure    error
}

// SourceCNOSParams describe the SNASVCMG session and the CNOS request.
type SourceCNOSParams struct {
	LocalLU, PartnerLU string
	CNOS               CNOS
	// PCID is a fresh procedure correlation ID for the SNASVCMG BIND.
	PCID [8]byte
	// Instance, when set, adds IBM i's session instance fields to the BIND.
	Instance *[7]byte
	// Profile, MaxRU and Window shape the SNASVCMG BIND (see BindParams).
	Profile BindProfile
	MaxRU   byte
	Window  byte
	// PCIDCP and COS/TPF are as in BindParams.
	PCIDCP string
	COS    string
	TPF    byte
	// Form selects the SNASVCMG half-session's conventions (the 5494 uses
	// PaceEveryRequest).
	Form HalfSessionForm
	// GrantReply answers the CNOS reply with a pacing response even when
	// it carries no pacing indicator, as the 5494 does.
	GrantReply bool
	// Bind, when set, is the SNASVCMG BIND to send as built (a back-level
	// form, see BuildBackLevelBind); the fields that shape a BIND are then
	// not used.
	Bind *Unit
}

// NewSourceCNOS returns the exchange and the SNASVCMG BIND to open the
// session handle with.
func NewSourceCNOS(handle Session, p SourceCNOSParams) (*SourceCNOS, Unit, error) {
	if _, err := EncodeCNOS(p.CNOS); err != nil {
		return nil, Unit{}, err
	}
	var bind Unit
	var err error
	if p.Bind != nil {
		bind = p.Bind.Clone()
	} else {
		bind, _, err = BuildBind(BindParams{Profile: p.Profile, MaxRU: p.MaxRU, Window: p.Window, PLU: p.LocalLU, SLU: p.PartnerLU, Mode: "SNASVCMG", PCID: p.PCID, Instance: p.Instance, PCIDCP: p.PCIDCP, COS: p.COS, TPF: p.TPF})
	}
	if err != nil {
		return nil, Unit{}, err
	}
	return &SourceCNOS{handle: handle, bind: bind, request: p.CNOS, form: p.Form, grantReply: p.GrantReply}, bind.Clone(), nil
}

func (s *SourceCNOS) Phase() SourceCNOSPhase { return s.phase }
func (s *SourceCNOS) Handle() Session        { return s.handle }

// Err returns why the exchange failed.
func (s *SourceCNOS) Err() error { return s.failure }

// Take returns the units to send on the SNASVCMG session.
func (s *SourceCNOS) Take() []Unit {
	out := s.pre
	s.pre = nil
	if s.hs != nil {
		out = append(out, s.hs.Take()...)
	}
	return out
}

func (s *SourceCNOS) fail(err error) error {
	s.phase, s.failure = SourceFailed, err
	return err
}

// Receive takes one unit of the SNASVCMG session. It returns nil while the
// exchange runs; Phase reports SourceDone once the session has ended
// cleanly with the limits in Negotiated.
func (s *SourceCNOS) Receive(u Unit) error {
	switch s.phase {
	case SourceDone, SourceFailed:
		return nil
	case SourceAwaitBindResponse:
		if u.IsUnbindRequest() {
			// The partner refuses an extended BIND with UNBIND instead of
			// a negative response (Peer Protocols 3.5.11.2).
			s.pre = append(s.pre, UnbindResponse(u))
			return s.fail(fmt.Errorf("%w: SNASVCMG BIND refused by UNBIND type %02x, sense %08x", ErrSourceCNOS, u.RU[1:2], UnbindSense(u)))
		}
		if !u.IsBindResponse() {
			return nil
		}
		if u.Negative() {
			return s.fail(fmt.Errorf("%w: SNASVCMG BIND refused, sense %08x", ErrSourceCNOS, senseOf(u.RU)))
		}
		hs, err := NewHalfSession(s.handle, true, s.bind, u)
		if err != nil {
			return s.fail(err)
		}
		gds, err := EncodeCNOS(s.request)
		if err != nil {
			return s.fail(err)
		}
		hs.SetForm(s.form)
		s.hs, s.conv = hs, NewConversation(hs)
		if err := s.conv.Attach(cnosAttach); err != nil {
			return s.fail(err)
		}
		if err := s.conv.Send(gds); err != nil {
			return s.fail(err)
		}
		if err := s.conv.Flush(FlushTurn, false); err != nil {
			return s.fail(err)
		}
		s.phase = SourceAwaitReply
		return nil
	}
	events, err := s.conv.Receive(u)
	if err != nil {
		return s.fail(err)
	}
	for _, e := range events {
		switch e.Kind {
		case EventRecord:
			if s.phase == SourceAwaitReply {
				s.reply = e.Record
			}
		case EventEnd:
			if s.phase != SourceAwaitReply {
				continue
			}
			c, err := ParseCNOS(s.reply)
			if err != nil || c.Service != 0x0a || c.Mode != s.request.Mode ||
				c.SessionLimit > s.request.SessionLimit && !s.request.IsReset() {
				return s.fail(fmt.Errorf("%w: CNOS reply %x", ErrSourceCNOS, s.reply))
			}
			s.Negotiated = c
			if s.grantReply && u.RH[1]&rhPI == 0 {
				s.hs.PacingResponse()
			}
			s.conv.BIS()
			s.phase = SourceAwaitBIS
		case EventBIS:
			if s.phase == SourceAwaitBIS || s.phase == SourceAwaitReply {
				if s.phase == SourceAwaitReply {
					return s.fail(fmt.Errorf("%w: BIS before the CNOS reply", ErrSourceCNOS))
				}
				s.hs.Unbind()
				s.phase = SourceAwaitUnbindResponse
			}
		case EventError, EventNegative:
			return s.fail(fmt.Errorf("%w: sense %08x", ErrSourceCNOS, e.Sense))
		case EventUnbound:
			if s.phase == SourceAwaitUnbindResponse {
				s.phase = SourceDone
				return nil
			}
			return s.fail(fmt.Errorf("%w: SNASVCMG session ended in %s", ErrSourceCNOS, s.phase))
		}
	}
	return nil
}

// FQPCID returns the SNASVCMG session's FQPCID, for an UNBIND.
func (s *SourceCNOS) FQPCID() []byte {
	fq, _ := RequestFQPCID(envelopeUnit(s.bind))
	return fq
}
