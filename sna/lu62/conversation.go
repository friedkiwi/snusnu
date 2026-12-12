package lu62

import (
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
	// Request is the unit that asked for a definite response
	// (EventConfirm); answer it with Confirmed or SendError.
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
)

func (k EventKind) String() string {
	names := [...]string{"", "attach", "record", "turn", "confirm", "signal", "error", "negative", "end", "bis", "unbound"}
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
	turn    bool // this end may send
	active  bool // a bracket is open
	inChain bool // receiving inside a partner chain
	partial []byte
	sendBuf []byte
	fmh     []byte // FMH for the next chain's first RU
	bisSent bool
	bisSeen bool
}

// NewConversation runs conversations on hs.
func NewConversation(hs *HalfSession) *Conversation {
	return &Conversation{hs: hs}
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

// Send buffers one complete logical record (its length field included).
func (c *Conversation) Send(record []byte) error {
	if !c.turn || c.hs.closed || len(record) < 2 || int(binary.BigEndian.Uint16(record)) != len(record) {
		return ErrConversation
	}
	c.sendBuf = append(c.sendBuf, record...)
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
)

// Flush sends the buffered records as one chain. confirm asks the partner
// for a definite response on its last RU. A FlushTurn or FlushEnd with no
// records sends LUSTAT X'0006' carrying the indicator.
func (c *Conversation) Flush(mode FlushMode, confirm bool) error {
	if !c.turn || c.hs.closed {
		return ErrConversation
	}
	data := c.sendBuf
	c.sendBuf = nil
	fmh := c.fmh
	c.fmh = nil
	if len(data) == 0 && len(fmh) == 0 {
		switch mode {
		case FlushKeep:
			return nil
		case FlushTurn:
			c.hs.Request([3]byte{rhDFC | rhFI | rhBC | rhEC, rhDR1 | rhERI, rhCDI}, []byte{4, 0, 6, 0, 0})
			c.turn = false
		case FlushEnd:
			c.hs.Request([3]byte{rhDFC | rhFI | rhBC | rhEC, rhDR1 | rhERI, rhCEBI}, []byte{4, 0, 6, 0, 0})
			c.turn, c.active = false, false
		}
		return nil
	}
	max := c.hs.maxSend
	payload := append(fmh, data...)
	first := true
	for len(payload) != 0 {
		n := min(len(payload), max)
		ru := payload[:n]
		payload = payload[n:]
		last := len(payload) == 0
		rh := [3]byte{rhFMD, rhDR1 | rhERI, 0}
		if first {
			rh[0] |= rhBC
			if len(fmh) != 0 {
				rh[0] |= rhFI
			}
		}
		if last {
			rh[0] |= rhEC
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
		c.hs.Request(rh, ru)
		first = false
	}
	switch mode {
	case FlushTurn:
		c.turn = false
	case FlushEnd:
		c.turn, c.active = false, false
	}
	return nil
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
		if u.RH[0]&rhCategory == rhDFC && len(u.RU) >= 1 && u.RU[0] == 0xc9 {
			c.hs.RespondPositive(u)
			return []ConversationEvent{{Kind: EventSignal}}, nil
		}
		return nil, fmt.Errorf("%w: expedited request %s", ErrConversation, u)
	}
	// A normal-flow request.
	var events []ConversationEvent
	switch u.RH[0] & rhCategory {
	case rhDFC:
		if len(u.RU) == 0 {
			return nil, fmt.Errorf("%w: empty DFC request", ErrConversation)
		}
		switch u.RU[0] {
		case 0x70: // BIS
			c.bisSeen = true
			events = append(events, ConversationEvent{Kind: EventBIS})
			if c.wantsDefinite(u) {
				c.hs.RespondPositive(u)
			}
			return events, nil
		case 0x04: // LUSTAT: carries change direction or end bracket
		default:
			if c.wantsDefinite(u) {
				c.hs.RespondNegative(u, 0x10030000) // function not supported
			}
			return nil, nil
		}
	case rhFMD:
		ru := u.RU
		if u.RH[0]&rhBC != 0 {
			if c.inChain {
				return nil, fmt.Errorf("%w: chain begins inside a chain", ErrConversation)
			}
			c.inChain = true
			if u.RH[0]&rhFI != 0 {
				if len(ru) < 2 || int(ru[0]) < 2 || int(ru[0]) > len(ru) {
					return nil, fmt.Errorf("%w: FMH length", ErrConversation)
				}
				n := int(ru[0])
				fmh := ru[:n]
				ru = ru[n:]
				switch fmh[1] & 0x7f {
				case 5:
					if c.active {
						return nil, fmt.Errorf("%w: Attach in an active conversation", ErrConversation)
					}
					c.active = true
					c.partial = nil
					events = append(events, ConversationEvent{Kind: EventAttach, Attach: append([]byte(nil), fmh...)})
				case 7:
					var sense uint32
					if len(fmh) >= 6 {
						sense = binary.BigEndian.Uint32(fmh[2:6])
					}
					c.partial = nil
					events = append(events, ConversationEvent{Kind: EventError, Sense: sense})
				default:
					return nil, fmt.Errorf("%w: FMH type %d", ErrConversation, fmh[1]&0x7f)
				}
			}
		} else if !c.inChain {
			return nil, fmt.Errorf("%w: chain continues without a start", ErrConversation)
		}
		c.partial = append(c.partial, ru...)
		if len(c.partial) > maxRecord+2 {
			return nil, fmt.Errorf("%w: record too long", ErrConversation)
		}
		for len(c.partial) >= 2 {
			n := int(binary.BigEndian.Uint16(c.partial))
			if n < 2 || n > maxRecord {
				return nil, fmt.Errorf("%w: record length %d", ErrConversation, n)
			}
			if len(c.partial) < n {
				break
			}
			events = append(events, ConversationEvent{Kind: EventRecord, Record: append([]byte(nil), c.partial[:n]...)})
			c.partial = c.partial[n:]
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

// wantsDefinite reports a request that asks for a definite response.
func (c *Conversation) wantsDefinite(u Unit) bool {
	return u.RH[1]&(rhDR1|rhDR2) != 0 && u.RH[1]&rhERI == 0
}

func senseOf(ru []byte) uint32 {
	if len(ru) < 4 {
		return 0
	}
	return binary.BigEndian.Uint32(ru[:4])
}
