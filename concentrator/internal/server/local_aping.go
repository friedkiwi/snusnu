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

// localAPING runs the APINGD transaction program on one bound session:
// the version exchange, echo turns, no-echo turns (records counted and
// confirmed), the closing CONFIRM, BIS and UNBIND. An Attach for another
// transaction program is refused with an FMH-7 (X'10086021').
//
// Records are taken one at a time. An echo turn's records are kept as runs
// of identical records (APING's packets of a turn are all alike), at most
// maxEchoBytes of distinct data, and echoed a pacing window at a time: a
// turn of 32763 packets of 32763 bytes, the most VTAM sends, is never held
// whole.
type localAPING struct {
	peer sna.Peer
	hs   *lu62.HalfSession
	conv *lu62.Conversation
	app  *apingd.Conversation
	// version is the reply to the partner's version record, owed at the
	// next turn; versioned: the version record has been taken.
	version   []byte
	versioned bool
	// echo holds this turn's records; sending, the echo going out.
	echo, sending echoRuns
	echoing       bool
	// confirm is a request for a definite response that also passed the
	// turn (PREPARE_TO_RECEIVE TYPE(CONFIRM) at sync level confirm): it
	// is answered when the turn is taken, before the reply.
	confirm *lu62.Unit
	// rejected: the Attach named another transaction program; the FMH-7
	// goes when this end may send.
	rejected bool
	// aborted: the partner sent an FMH-7; what it sends until the end of
	// bracket or the turn belongs to that failed conversation.
	aborted bool
}

// maxEchoBytes bounds the distinct records of one echo turn; echoBatch is
// how much of an echo is buffered per chain segment.
const (
	maxEchoBytes = 1 << 20
	echoBatch    = 8 << 10
)

// senseTPNotRecognized: "Transaction Program Name Not Recognized ... sent
// only in FMH-7" (GA27-3136-20 10.3).
const senseTPNotRecognized = 0x10086021

// echoRuns is the records of an echo turn as runs of identical records.
type echoRuns struct {
	runs  []echoRun
	bytes int
}

type echoRun struct {
	record []byte
	count  uint64
}

func (e *echoRuns) add(record []byte) error {
	if n := len(e.runs); n != 0 && bytes.Equal(e.runs[n-1].record, record) {
		e.runs[n-1].count++
		return nil
	}
	if e.bytes+len(record) > maxEchoBytes {
		return errLocalSNA
	}
	e.runs = append(e.runs, echoRun{record: append([]byte(nil), record...), count: 1})
	e.bytes += len(record)
	return nil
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
	case a.rejected:
		return "rejected"
	case a.echoing:
		return "echoing"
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

// endConversation forgets the conversation; aborted tells whether the
// partner's FMH-7 ended it.
func (a *localAPING) endConversation(aborted bool) {
	a.app, a.version, a.versioned, a.aborted, a.rejected = nil, nil, false, aborted, false
	a.echo, a.sending, a.echoing, a.confirm = echoRuns{}, echoRuns{}, false, nil
}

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
			if a.app != nil || a.rejected {
				return errLocalSNA
			}
			attach, err := lu62.ParseAttach(e.Attach)
			if err != nil || attach.TPName != "APINGD" {
				a.rejected = true
				continue
			}
			if a.app, err = apingd.NewConversation(a.peer, apingd.SystemType); err != nil {
				return err
			}
		case lu62.EventRecord:
			switch {
			case a.aborted || a.rejected:
				continue // purged with the conversation it belongs to
			case a.app == nil:
				return errLocalSNA
			case !a.versioned:
				// The version record comes first, whatever delimiter
				// follows it; the reply goes at the next turn.
				version, err := a.app.Version(e.Record)
				if err != nil {
					return err
				}
				a.version, a.versioned = version, true
			default:
				if err := a.app.Record(e.Record); err != nil {
					return err
				}
				if err := a.echo.add(e.Record); err != nil {
					return err
				}
			}
		case lu62.EventConfirm:
			request := e.Request
			if request.ChangesDirection() {
				// Confirm with the turn: answered as the turn is taken.
				a.confirm = &request
				continue
			}
			if a.rejected {
				a.rejected = false
				if err := a.conv.Reject(&request, senseTPNotRecognized); err != nil {
					return err
				}
				continue
			}
			// A confirm without the turn closes a no-echo turn (or the
			// conversation): its records are counted, not returned.
			a.echo = echoRuns{}
			a.conv.Confirmed(request)
		case lu62.EventTurn:
			confirm := a.confirm
			a.confirm = nil
			switch {
			case a.rejected:
				a.rejected = false
				if err := a.conv.Reject(confirm, senseTPNotRecognized); err != nil {
					return err
				}
				continue
			case confirm != nil:
				a.conv.Confirmed(*confirm)
			}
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
		case lu62.EventError:
			// An FMH-7 (DEALLOCATE ABEND, sense 08640000, for one)
			// ends this conversation, not the session: the System/36
			// sends one at the next RUN after a BASIC program ended with
			// its conversation open. The next Attach starts APINGD anew.
			a.endConversation(true)
		case lu62.EventEnd:
			// The bracket is over. IBM i unbinds after one conversation;
			// the System/36 begins the next one on the same session.
			a.endConversation(false)
		case lu62.EventNegative, lu62.EventIgnored:
			return errLocalSNA
		}
	}
	return a.pump()
}

// turn answers a turn the partner passed: the version record first, then
// the echoed records, sent by pump.
func (a *localAPING) turn() error {
	if a.app == nil || !a.versioned || a.echoing {
		return errLocalSNA
	}
	if a.version != nil {
		if err := a.conv.Send(a.version); err != nil {
			return err
		}
		a.version = nil
	}
	a.sending, a.echo, a.echoing = a.echo, echoRuns{}, true
	return a.pump()
}

// pump sends the echo while the pacing window is open, a batch per chain
// segment; the last passes the turn. The partner's next pacing response
// (a Receive with no events) sends more.
func (a *localAPING) pump() error {
	for a.echoing && a.hs.Pending() == 0 && !a.hs.Closed() {
		for batch := 0; len(a.sending.runs) != 0 && batch < echoBatch; {
			run := &a.sending.runs[0]
			if err := a.conv.Send(run.record); err != nil {
				return err
			}
			batch += len(run.record)
			if run.count--; run.count == 0 {
				a.sending.runs = a.sending.runs[1:]
			}
		}
		if len(a.sending.runs) == 0 {
			a.echoing = false
			return a.conv.Flush(lu62.FlushTurn, false)
		}
		if err := a.conv.Flush(lu62.FlushContinue, false); err != nil {
			return err
		}
	}
	return nil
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
