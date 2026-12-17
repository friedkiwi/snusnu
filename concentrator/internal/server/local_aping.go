package server

import (
	"bytes"

	"github.com/friedkiwi/snusnu/sna"
	"github.com/friedkiwi/snusnu/sna/lu62"
	"github.com/friedkiwi/snusnu/sna/services/apingd"
)

// The concentrator's conventions on the sessions IBM i binds to SNUSNU.PING,
// as the captured V4R4 and V5R4 exchanges show them: pacing responses on
// the expedited flow (a SessionV1 carrier turns them into pacing credit),
// each reply in one RU up to the 1496-byte frame less TH and RH, and BIS
// answered in IBM i's form.
var (
	localManagementForm    = lu62.HalfSessionForm{ExpeditedPacing: true}
	localAPINGForm         = lu62.HalfSessionForm{ExpeditedPacing: true, MaxSendRU: 1496 - 9}
	localAPINGConversation = lu62.ConversationForm{BISReply: true}
)

// Session handles for the two sessions of one APING circuit.
var (
	localManagementHandle = lu62.Session{Initiator: lu62.PartnerInitiated, Number: 1}
	localUserHandle       = lu62.Session{Initiator: lu62.PartnerInitiated, Number: 2}
)

// localAPING runs the APINGD transaction program on one bound blank-mode
// session: the version exchange, echo turns, no-echo turns (records
// counted and confirmed), the closing CONFIRM, BIS and UNBIND.
type localAPING struct {
	peer      sna.Peer
	hs        *lu62.HalfSession
	conv      *lu62.Conversation
	app       *apingd.Conversation
	records   [][]byte
	versioned bool
	// aborted: the partner sent an FMH-7; what it sends until the end of
	// bracket or the turn belongs to that failed conversation.
	aborted bool
}

func newLocalAPING(peer sna.Peer, bind, response lu62.Unit) (*localAPING, error) {
	hs, err := lu62.NewHalfSession(localUserHandle, false, bind, response)
	if err != nil {
		return nil, err
	}
	hs.SetForm(localAPINGForm)
	conv := lu62.NewConversation(hs)
	conv.SetForm(localAPINGConversation)
	return &localAPING{peer: peer, hs: hs, conv: conv}, nil
}

// Phase names the conversation's progress for diagnostics.
func (a *localAPING) Phase() string {
	switch {
	case a.hs.Closed():
		return "closed"
	case a.conv.BISComplete():
		return "bis-complete"
	case a.aborted:
		return "aborted"
	case a.app == nil:
		return "await-attach"
	case !a.versioned:
		return "await-version"
	}
	return "active"
}

func (a *localAPING) FQPCID() []byte    { return a.hs.FQPCID() }
func (a *localAPING) Take() []lu62.Unit { return a.hs.Take() }
func (a *localAPING) Versioned() bool   { return a.versioned }

// Closed reports that the session has been unbound.
func (a *localAPING) Closed() bool { return a.hs.Closed() }

// Receive takes one unit of the session; Take returns the units to send.
func (a *localAPING) Receive(u lu62.Unit) error {
	events, err := a.conv.Receive(u)
	if err != nil {
		return err
	}
	for _, e := range events {
		switch e.Kind {
		case lu62.EventAttach:
			a.aborted = false
			attach, err := lu62.ParseAttach(e.Attach)
			if a.app != nil || err != nil || attach.TPName != "APINGD" {
				return errLocalSNA
			}
			if a.app, err = apingd.NewConversation(a.peer, apingd.SystemType); err != nil {
				return err
			}
		case lu62.EventRecord:
			if a.aborted {
				continue // purged with the conversation it belongs to
			}
			if a.app == nil {
				return errLocalSNA
			}
			a.records = append(a.records, e.Record)
		case lu62.EventTurn:
			if a.aborted {
				// The partner sent an error without ending the bracket
				// (SEND_ERROR: the System/36's $$FAIL) and then passed
				// the turn. APINGD gives up on the conversation the way
				// it would after any error: DEALLOCATE ABEND.
				a.aborted = false
				if err := a.conv.DeallocateAbend(0x08640000); err != nil {
					return err
				}
				continue
			}
			if err := a.turn(); err != nil {
				return err
			}
		case lu62.EventConfirm:
			if len(a.records) != 0 {
				// A no-echo turn: its records are counted, not returned.
				ru := bytes.Join(a.records, nil)
				a.records = nil
				if a.app == nil {
					return errLocalSNA
				}
				if _, err := a.app.Data(ru, false); err != nil {
					return err
				}
			}
			a.conv.Confirmed(e.Request)
		case lu62.EventError:
			// An FMH-7 (DEALLOCATE ABEND, sense 08640000, for one)
			// ends this conversation, not the session: the System/36
			// sends one at the next RUN after a BASIC program ended with
			// its conversation open. The next Attach starts APINGD anew.
			a.app, a.records, a.versioned, a.aborted = nil, nil, false, true
		case lu62.EventEnd:
			// The bracket is over. IBM i unbinds after one conversation;
			// the System/36 begins the next one on the same session.
			a.app, a.records, a.versioned, a.aborted = nil, nil, false, false
		case lu62.EventNegative, lu62.EventIgnored:
			return errLocalSNA
		}
	}
	return nil
}

// turn answers a turn the partner passed: the version record first, then
// the echoed records.
func (a *localAPING) turn() error {
	if a.app == nil || len(a.records) == 0 {
		return errLocalSNA
	}
	ru := bytes.Join(a.records, nil)
	a.records = nil
	var reply [][]byte
	if !a.versioned {
		version, err := a.app.Version(ru)
		if err != nil {
			return err
		}
		a.versioned = true
		reply = [][]byte{version}
	} else {
		var err error
		if reply, err = a.app.Data(ru, true); err != nil {
			return err
		}
	}
	for _, record := range reply {
		if err := a.conv.Send(record); err != nil {
			return err
		}
	}
	return a.conv.Flush(lu62.FlushTurn, false)
}

// nativeSession frames the units of one LU-LU session on a native FID2
// link: the TH format and address pair of the partner's BIND.
type nativeSession struct{ th0, daf, oaf byte }

func nativeSessionOf(bind []byte) nativeSession {
	return nativeSession{th0: bind[0] &^ 1, daf: bind[2], oaf: bind[3]}
}

// carries reports a PIU from the partner on this session.
func (n nativeSession) carries(piu []byte) bool {
	return len(piu) >= 9 && piu[2] == n.daf && piu[3] == n.oaf
}

// piu frames a unit this end sends.
func (n nativeSession) piu(u lu62.Unit) []byte {
	th0 := n.th0
	if u.Expedited {
		th0 |= 1
	}
	return append([]byte{th0, 0, n.oaf, n.daf, byte(u.SNF >> 8), byte(u.SNF), u.RH[0], u.RH[1], u.RH[2]}, u.RU...)
}

// nativeUnit reduces a PIU from the partner.
func nativeUnit(piu []byte) (lu62.Unit, error) {
	if len(piu) < 9 {
		return lu62.Unit{}, errLocalSNA
	}
	return lu62.ParseReducedUnit(piu[4:], piu[0]&1 != 0)
}

// noAck is the acknowledgement of an output whose link delivery changes
// nothing: the session advanced when it queued the unit.
func noAck() error { return nil }
