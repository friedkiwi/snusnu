package lu62

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
)

// ErrConversation reports a conversation protocol violation.
var ErrConversation = errors.New("invalid LU 6.2 conversation state")

// ConversationEvent is something a partner unit told the conversation.
type ConversationEvent struct {
	Kind EventKind
	// Record is one complete logical record (EventRecord), its two-byte
	// length included.
	Record []byte
	// Attach is the partner's FMH-5 (EventAttach), its PIP records not
	// included: they follow as EventRecord.
	Attach []byte
	// Sense is the FMH-7 or negative-response sense data.
	Sense uint32
	// FMH is the partner's FMH-7 (EventError from an FMH-7).
	FMH []byte
	// Request is the unit that asked for a definite response
	// (EventConfirm); answer it with Confirmed or SendError. For
	// EventIgnored it is the ignored unit.
	Request Unit
}

// EventKind names conversation events.
type EventKind uint8

const (
	// EventAttach: the partner started a conversation (FMH-5).
	EventAttach EventKind = iota + 1
	// EventRecord: one complete logical record.
	EventRecord
	// EventTurn: the partner gave us the right to send (change direction).
	EventTurn
	// EventConfirm: the partner asked for a definite response.
	EventConfirm
	// EventSignal: the partner asked for the turn (SIGNAL); answered.
	EventSignal
	// EventError: the partner reported an error (FMH-7).
	EventError
	// EventNegative: the partner answered one of our requests negatively.
	EventNegative
	// EventEnd: the partner ended the conversation (end of bracket).
	EventEnd
	// EventBIS: the partner will start no more brackets (BIS).
	EventBIS
	// EventUnbound: the session ended (UNBIND either way).
	EventUnbound
	// EventIgnored: a request the conversation does not interpret, under
	// ConversationForm.Tolerant; Request is the unit.
	EventIgnored
)

func (k EventKind) String() string {
	names := [...]string{"", "attach", "record", "turn", "confirm", "signal", "error", "negative", "end", "bis", "unbound", "ignored"}
	if int(k) < len(names) {
		return names[k]
	}
	return fmt.Sprintf("event-%d", k)
}

// maxRecord bounds one inbound logical record.
const maxRecord = 32 << 10

// Conversation is a basic LU 6.2 conversation in half-duplex flip-flop on
// one HalfSession: logical records (two-byte length, then data) in chains
// of RUs, the turn passed with change direction, brackets ended with a
// conditional end bracket, and the DFC requests IBM i uses around them
// (SIGNAL to ask for the turn, LUSTAT X'0006' to pass it without data,
// BIS before UNBIND). Requests ask for exception responses (DR1, ERI)
// unless the caller asks to confirm.
//
// One conversation runs at a time on its session; after EventEnd or End a
// new one may start with Attach (or the partner's FMH-5).
type Conversation struct {
	hs      *HalfSession
	form    ConversationForm
	turn    bool // this end may send
	active  bool // a bracket is open
	inChain bool // receiving inside a partner chain
	partial []byte
	records [][]byte // buffered for the next chain
	fmh     []byte   // FMH for the next chain's first RU
	bbi     bool     // the next chain's first RU begins a bracket
	// An outbound chain FlushContinue has begun: chainOpen once its first
	// RU is sent; carry is its last RU, held for the flush that ends the
	// chain (carryFMH: it begins with an FMH).
	chainOpen bool
	carry     []byte
	carryFMH  bool
	bisSent   bool
	bisSeen   bool
}

// ConversationForm selects conventions other than the defaults, for
// partners whose captured behaviour needs them. The zero form is the
// default.
type ConversationForm struct {
	// RecordPerRU starts each logical record of a chain in a new RU; an
	// FMH stays with the first record. The IBM 5494 sends one GDS record
	// per RU.
	RecordPerRU bool
	// NullTurn passes the turn (or ends the bracket) without data in an
	// empty FMD request that carries no pacing indicator, instead of
	// LUSTAT X'0006'. The 5494 does this.
	NullTurn bool
	// BISReply answers each BIS from the partner at once, in the form
	// IBM i uses: BIS with DR1, DR2 and exception response, and no pacing
	// indicator. Without it the caller decides when to send its own BIS.
	BISReply bool
	// BareSignalResponse sends the positive response to SIGNAL without
	// the request code, as the 5494 does.
	BareSignalResponse bool
	// Tolerant reports requests the conversation does not interpret as
	// EventIgnored instead of failing: session-control and network-control
	// requests, FMHs other than FMH-5 and FMH-7 (and an FMH-5 inside a
	// conversation), and DFC requests other than SIGNAL (in its canonical
	// form only), BIS and LUSTAT on either flow, which are answered
	// positively when they ask for a definite response. Chain boundaries are not
	// checked, and the partner's chains may restart without an end.
	Tolerant bool
	// SendWithoutTurn lets Send and Flush send whether or not this end
	// holds the turn. The 5494 answers each host GDS record as it arrives,
	// even one the host sent without passing the turn.
	SendWithoutTurn bool
	// MinRecord and MaxRecord bound the length field of an inbound logical
	// record; zero selects 2 and 32768.
	MinRecord, MaxRecord int
}

// NewConversation runs conversations on hs.
func NewConversation(hs *HalfSession) *Conversation {
	return &Conversation{hs: hs}
}

// SetForm selects the conversation's conventions; see ConversationForm.
func (c *Conversation) SetForm(f ConversationForm) { c.form = f }

// Reset abandons the current conversation, keeping the session: the
// bracket, the turn, any partial inbound record and buffered output are
// dropped. A refused conversation is followed by a new Attach this way.
func (c *Conversation) Reset() {
	c.turn, c.active, c.inChain = false, false, false
	c.partial, c.records, c.fmh = nil, nil, nil
	c.chainOpen, c.carry, c.carryFMH = false, nil, false
}

func (c *Conversation) recordLimits() (int, int) {
	min, max := c.form.MinRecord, c.form.MaxRecord
	if min == 0 {
		min = 2
	}
	if max == 0 {
		max = maxRecord
	}
	return min, max
}

func (c *Conversation) HalfSession() *HalfSession { return c.hs }

// HasTurn reports whether this end may send.
func (c *Conversation) HasTurn() bool { return c.turn }

// Active reports an open conversation.
func (c *Conversation) Active() bool { return c.active }

// Attach starts a conversation: the FMH-5 goes at the start of the first
// chain, followed by any records the caller sends before flushing.
func (c *Conversation) Attach(fmh5 []byte) error {
	if c.active || c.hs.closed || len(fmh5) < 3 || int(fmh5[0]) != len(fmh5) || fmh5[1] != 5 {
		return ErrConversation
	}
	c.active, c.turn = true, true
	c.fmh = append([]byte(nil), fmh5...)
	return nil
}

// AttachBracket starts a conversation in a new bracket: like Attach, but
// the first RU carries begin bracket. The first conversation after BIND
// starts its bracket implicitly (OS/400 sends CNOS and CP Capabilities
// without BBI); later ones, such as the CP-CP Register and Locate
// conversations, begin one explicitly.
func (c *Conversation) AttachBracket(fmh5 []byte) error {
	if err := c.Attach(fmh5); err != nil {
		return err
	}
	c.bbi = true
	return nil
}

// mayWrite reports whether this end may send now.
func (c *Conversation) mayWrite() bool { return c.turn || c.form.SendWithoutTurn }

// Send buffers one complete logical record (its length field included).
func (c *Conversation) Send(record []byte) error {
	if !c.mayWrite() || c.hs.closed || len(record) < 2 || int(binary.BigEndian.Uint16(record)) != len(record) {
		return ErrConversation
	}
	c.records = append(c.records, append([]byte(nil), record...))
	return nil
}

// FlushMode says how a chain ends.
type FlushMode uint8

const (
	// FlushKeep ends the chain and keeps the turn.
	FlushKeep FlushMode = iota
	// FlushTurn ends the chain with change direction.
	FlushTurn
	// FlushEnd ends the chain with a conditional end bracket.
	FlushEnd
	// FlushContinue sends the buffered records as RUs of a chain it
	// leaves open, holding back the last RU; a later Flush with another
	// mode ends the chain. It lets a long chain go out a window at a time
	// instead of all at once. Not under ConversationForm.RecordPerRU.
	FlushContinue
)

// Flush sends the buffered records as one chain. confirm asks the partner
// for a definite response on its last RU. A FlushTurn or FlushEnd with no
// records sends LUSTAT X'0006' carrying the indicator (an empty FMD
// request under ConversationForm.NullTurn).
func (c *Conversation) Flush(mode FlushMode, confirm bool) error {
	return c.flush(mode, confirm, false)
}

// FlushUnpaced is Flush with no pacing indicator on the chain's RUs, for
// a half-session in the PaceEveryRequest form whose partner convention
// leaves some chains unpaced (the 5494's printer Reply PSID).
func (c *Conversation) FlushUnpaced(mode FlushMode) error {
	return c.flush(mode, false, true)
}

func (c *Conversation) flush(mode FlushMode, confirm, unpaced bool) error {
	if !c.mayWrite() || c.hs.closed || mode == FlushContinue && (c.form.RecordPerRU || confirm) {
		return ErrConversation
	}
	records := c.records
	c.records = nil
	fmh := c.fmh
	c.fmh = nil
	open := c.chainOpen || len(c.carry) != 0
	if len(records) == 0 && len(fmh) == 0 && !open {
		var indicator byte
		switch mode {
		case FlushKeep, FlushContinue:
			return nil
		case FlushTurn:
			indicator = rhCDI
			c.turn = false
		case FlushEnd:
			indicator = rhCEBI
			c.turn, c.active = false, false
		}
		response := byte(rhDR1 | rhERI)
		if confirm {
			response = rhDR1 | rhDR2
		}
		if c.form.NullTurn {
			c.hs.RequestUnpaced([3]byte{rhFMD | rhBC | rhEC, response, indicator}, nil)
		} else {
			c.hs.Request([3]byte{rhDFC | rhFI | rhBC | rhEC, response, indicator}, []byte{4, 0, 6, 0, 0})
		}
		return nil
	}
	// Each segment is the data of one or more RUs, the first of which
	// begins with an FMH when fi is set: the held-back RU of an open
	// chain, then the records (all together, or one each under
	// RecordPerRU). An FMH leads the first record; in an open chain it
	// begins a new RU.
	type segment struct {
		data []byte
		fi   bool
	}
	var segments []segment
	if len(c.carry) != 0 {
		segments = append(segments, segment{c.carry, c.carryFMH})
		c.carry, c.carryFMH = nil, false
	}
	switch {
	case c.form.RecordPerRU && len(records) != 0:
		for i, r := range records {
			if i == 0 && len(fmh) != 0 {
				segments = append(segments, segment{append(append([]byte(nil), fmh...), r...), true})
				continue
			}
			segments = append(segments, segment{r, false})
		}
	case len(fmh) != 0:
		segments = append(segments, segment{append(append([]byte(nil), fmh...), bytes.Join(records, nil)...), true})
	case len(segments) != 0:
		segments[0].data = append(segments[0].data, bytes.Join(records, nil)...)
	default:
		segments = append(segments, segment{bytes.Join(records, nil), false})
	}
	type ruOut struct {
		data []byte
		fi   bool
	}
	var rus []ruOut
	for _, sg := range segments {
		for i, p := 0, sg.data; len(p) != 0; i++ {
			n := min(len(p), c.hs.MaxSendRU())
			rus = append(rus, ruOut{p[:n], i == 0 && sg.fi})
			p = p[n:]
		}
	}
	if mode == FlushContinue {
		last := rus[len(rus)-1]
		c.carry, c.carryFMH = append([]byte(nil), last.data...), last.fi
		rus = rus[:len(rus)-1]
	}
	for i, ru := range rus {
		rh := [3]byte{rhFMD, rhDR1 | rhERI, 0}
		if ru.fi {
			rh[0] |= rhFI
		}
		if !c.chainOpen {
			rh[0] |= rhBC
			c.chainOpen = true
			if c.bbi {
				rh[2] |= rhBBI
				c.bbi = false
			}
		}
		if i == len(rus)-1 && mode != FlushContinue {
			rh[0] |= rhEC
			c.chainOpen = false
			switch mode {
			case FlushTurn:
				rh[2] |= rhCDI
			case FlushEnd:
				rh[2] |= rhCEBI
			}
			if confirm {
				rh[1] = rhDR1 | rhDR2
			}
		}
		if unpaced {
			c.hs.RequestUnpaced(rh, ru.data)
		} else {
			c.hs.Request(rh, ru.data)
		}
	}
	switch mode {
	case FlushTurn:
		c.turn = false
	case FlushEnd:
		c.turn, c.active = false, false
	}
	return nil
}

// DeallocateAbend ends the conversation with an FMH-7 carrying sense (for
// a transaction program, X'08640000') and CEB, exception response only. It
// needs the turn. Buffered records are dropped.
func (c *Conversation) DeallocateAbend(sense uint32) error {
	if !c.mayWrite() || c.hs.closed {
		return ErrConversation
	}
	c.records = nil
	c.fmh = []byte{7, 7, byte(sense >> 24), byte(sense >> 16), byte(sense >> 8), byte(sense), 0}
	return c.flush(FlushEnd, false, false)
}

// RequestToSend asks the partner for the turn (SIGNAL X'00010001').
func (c *Conversation) RequestToSend() {
	c.hs.Expedited([3]byte{rhDFC | rhFI | rhBC | rhEC, rhDR1, 0}, []byte{0xc9, 0, 1, 0, 1})
}

// Confirmed answers EventConfirm positively.
func (c *Conversation) Confirmed(request Unit) { c.hs.RespondPositive(request) }

// SendError answers a request negatively with sense (for example
// X'08890000' for a program error).
func (c *Conversation) SendError(request Unit, sense uint32) {
	c.hs.RespondNegative(request, sense)
}

// Reject refuses the conversation the partner is starting (a transaction
// program it does not run, for one: sense X'10086021', which "is sent only
// in FMH-7", GA27-3136-20 10.3) with an FMH-7 carrying sense and CEB. A
// request that asked for a definite response (EventConfirm), when not
// nil, is first answered with -RSP(X'0846') (ERP message forthcoming),
// after which this end sends the FMH-7 whether or not it held the turn.
func (c *Conversation) Reject(request *Unit, sense uint32) error {
	if c.hs.closed {
		return ErrConversation
	}
	if request != nil {
		c.hs.RespondNegative(*request, 0x08460000)
		c.turn = true
	}
	return c.DeallocateAbend(sense)
}

// BIS tells the partner this end will start no more brackets.
func (c *Conversation) BIS() {
	if c.bisSent || c.hs.closed {
		return
	}
	c.bisSent = true
	c.hs.Request([3]byte{rhDFC | rhFI | rhBC | rhEC, rhDR1 | rhERI, 0}, []byte{0x70})
}

// BISComplete reports that both ends sent BIS: the primary may UNBIND.
func (c *Conversation) BISComplete() bool { return c.bisSent && c.bisSeen }

// Receive interprets one partner unit. The caller sends what the half-
// session queued afterwards (HalfSession.Take).
func (c *Conversation) Receive(u Unit) ([]ConversationEvent, error) {
	kind, err := c.hs.Receive(u)
	if err != nil {
		return nil, err
	}
	ignored := []ConversationEvent{{Kind: EventIgnored, Request: u.Clone()}}
	switch kind {
	case InboundPacing:
		return nil, nil
	case InboundUnbind, InboundUnbindResponse:
		c.turn, c.active = false, false
		return []ConversationEvent{{Kind: EventUnbound}}, nil
	case InboundResponse:
		if u.Negative() {
			return []ConversationEvent{{Kind: EventNegative, Sense: senseOf(u.RU)}}, nil
		}
		return nil, nil
	case InboundExpedited:
		if c.isSignal(u) {
			if c.form.BareSignalResponse {
				c.hs.Respond(u, positiveRH(u), nil)
			} else {
				c.hs.RespondPositive(u)
			}
			return []ConversationEvent{{Kind: EventSignal}}, nil
		}
		if c.form.Tolerant {
			if u.RH[0]&rhCategory == rhDFC && len(u.RU) != 0 && c.wantsDefinite(u) {
				c.hs.RespondPositive(u)
			}
			return ignored, nil
		}
		return nil, fmt.Errorf("%w: expedited request %s", ErrConversation, u)
	}
	// A normal-flow request.
	var events []ConversationEvent
	switch u.RH[0] & rhCategory {
	case rhDFC:
		if len(u.RU) == 0 {
			if c.form.Tolerant {
				return ignored, nil
			}
			return nil, fmt.Errorf("%w: empty DFC request", ErrConversation)
		}
		switch u.RU[0] {
		case 0x70: // BIS
			c.bisSeen = true
			events = append(events, ConversationEvent{Kind: EventBIS})
			if c.wantsDefinite(u) {
				c.hs.RespondPositive(u)
			}
			if c.form.BISReply && !c.hs.closed {
				c.bisSent = true
				c.hs.RequestUnpaced([3]byte{rhDFC | rhFI | rhBC | rhEC, rhDR1 | rhDR2 | rhERI, 0}, []byte{0x70})
			}
			return events, nil
		case 0x04: // LUSTAT: carries change direction or end bracket
		default:
			if c.form.Tolerant {
				if c.wantsDefinite(u) {
					c.hs.RespondPositive(u)
				}
				return ignored, nil
			}
			if c.wantsDefinite(u) {
				c.hs.RespondNegative(u, 0x10030000) // function not supported
			}
			return nil, nil
		}
	case rhFMD:
		var err error
		if events, err = c.receiveFMD(u); err != nil {
			return nil, err
		}
		if u.RH[0]&rhEC == 0 {
			return events, nil
		}
		c.inChain = false
		if len(c.partial) != 0 {
			// A record may continue into the next chain only within one
			// conversation turn; IBM i does not do it, so treat a split
			// record at a chain end as an error.
			return nil, fmt.Errorf("%w: record split across chains", ErrConversation)
		}
	default:
		if c.form.Tolerant {
			return ignored, nil
		}
		return nil, fmt.Errorf("%w: request category %02x", ErrConversation, u.RH[0])
	}
	if c.wantsDefinite(u) {
		events = append(events, ConversationEvent{Kind: EventConfirm, Request: u.Clone()})
	}
	if u.RH[2]&(rhCEBI|rhEBI) != 0 {
		c.turn, c.active = false, false
		events = append(events, ConversationEvent{Kind: EventEnd})
	} else if u.RH[2]&rhCDI != 0 {
		c.turn = true
		events = append(events, ConversationEvent{Kind: EventTurn})
	}
	return events, nil
}

// receiveFMD takes one FMD RU: its FMH, if any, and the logical records it
// completes.
func (c *Conversation) receiveFMD(u Unit) ([]ConversationEvent, error) {
	var events []ConversationEvent
	ru := u.RU
	switch {
	case u.RH[0]&rhBC != 0 && c.inChain && !c.form.Tolerant:
		return nil, fmt.Errorf("%w: chain begins inside a chain", ErrConversation)
	case u.RH[0]&rhBC == 0 && !c.inChain && !c.form.Tolerant:
		return nil, fmt.Errorf("%w: chain continues without a start", ErrConversation)
	}
	c.inChain = true
	// An FMH may lead any RU of a chain: IBM i ends a refused 5494
	// conversation with an FMH-7 in the last RU of the chain it began.
	if u.RH[0]&rhFI != 0 {
		if len(ru) < 2 || int(ru[0]) < 2 || int(ru[0]) > len(ru) {
			return nil, fmt.Errorf("%w: FMH length", ErrConversation)
		}
		n := int(ru[0])
		fmh := ru[:n]
		ru = ru[n:]
		switch t := fmh[1] & 0x7f; {
		case t == 5 && !c.active:
			c.active = true
			c.partial = nil
			events = append(events, ConversationEvent{Kind: EventAttach, Attach: append([]byte(nil), fmh...)})
		case t == 7:
			var sense uint32
			if len(fmh) >= 6 {
				sense = binary.BigEndian.Uint32(fmh[2:6])
			}
			c.partial = nil
			events = append(events, ConversationEvent{Kind: EventError, Sense: sense, FMH: append([]byte(nil), fmh...)})
		case c.form.Tolerant:
			events = append(events, ConversationEvent{Kind: EventIgnored, Request: u.Clone()})
		case t == 5:
			return nil, fmt.Errorf("%w: Attach in an active conversation", ErrConversation)
		default:
			return nil, fmt.Errorf("%w: FMH type %d", ErrConversation, t)
		}
	}
	minLen, maxLen := c.recordLimits()
	c.partial = append(c.partial, ru...)
	if len(c.partial) > maxLen+2 {
		return nil, fmt.Errorf("%w: record too long", ErrConversation)
	}
	for len(c.partial) >= 2 {
		n := int(binary.BigEndian.Uint16(c.partial))
		if n < minLen || n > maxLen {
			return nil, fmt.Errorf("%w: record length %d", ErrConversation, n)
		}
		if len(c.partial) < n {
			break
		}
		events = append(events, ConversationEvent{Kind: EventRecord, Record: append([]byte(nil), c.partial[:n]...)})
		c.partial = c.partial[n:]
	}
	return events, nil
}

// isSignal reports a SIGNAL request. Under ConversationForm.Tolerant only
// its canonical form (RH X'4B8000', a five-byte RU) is one; others are
// unrecognized DFC requests.
func (c *Conversation) isSignal(u Unit) bool {
	if c.form.Tolerant {
		return u.RH == [3]byte{0x4b, 0x80, 0} && len(u.RU) == 5 && u.RU[0] == 0xc9
	}
	return u.RH[0]&rhCategory == rhDFC && len(u.RU) >= 1 && u.RU[0] == 0xc9
}

// wantsDefinite reports a request that asks for a definite response.
func (c *Conversation) wantsDefinite(u Unit) bool {
	return u.RH[1]&(rhDR1|rhDR2) != 0 && u.RH[1]&rhERI == 0
}

// ERPForthcoming reports sense X'0846xxxx', "ERP message forthcoming": the
// negative response (or FMH-7) that carries it only announces the error;
// the partner's FMH-7 with the real sense follows, possibly with an Error
// Log GDS variable (X'12E1'). Wait for it instead of failing on this one.
func ERPForthcoming(sense uint32) bool { return sense>>16 == 0x0846 }

// IsErrorLog reports an Error Log GDS variable (X'12E1'), which follows an
// FMH-7 and is not application data.
func IsErrorLog(record []byte) bool {
	return len(record) >= 4 && record[2] == 0x12 && record[3] == 0xe1
}

func senseOf(ru []byte) uint32 {
	if len(ru) < 4 {
		return 0
	}
	return binary.BigEndian.Uint32(ru[:4])
}
