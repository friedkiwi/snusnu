package apingd

import (
	"errors"

	"github.com/friedkiwi/snusnu/sna"
)

var ErrConversation = errors.New("invalid APING conversation state")

// Conversation implements the APINGD application turn. The caller owns APPC
// Attach, pacing, CONFIRM, deallocation, and transport delivery.
type Conversation struct {
	peer       sna.Peer
	systemType string
	versioned  bool
	closed     bool
	packets    uint64
}

// SystemType is the operating system name the responder reports in its
// version record; APING clients such as VFYAPPCCNN display it as the
// remote system type. It must be six printable ASCII characters.
const SystemType = "SNUSNU"

func NewConversation(peer sna.Peer, systemType string) (*Conversation, error) {
	if !peer.Valid() || len(systemType) != 6 {
		return nil, ErrConversation
	}
	for i := range systemType {
		if systemType[i] < 0x20 || systemType[i] > 0x7e {
			return nil, ErrConversation
		}
	}
	return &Conversation{peer: peer, systemType: systemType}, nil
}

func (c *Conversation) Peer() sna.Peer { return c.peer }

func (c *Conversation) Version(request []byte) ([]byte, error) {
	if c.closed || c.versioned {
		return nil, ErrConversation
	}
	response, err := VersionResponse(request, c.systemType)
	if err != nil {
		return nil, err
	}
	c.versioned = true
	return response, nil
}

// Data validates complete records joined in one buffer and optionally
// echoes them. The APPC adapter determines whether the current turn
// requests an echo. Record takes them one at a time.
func (c *Conversation) Data(ru []byte, echo bool) ([][]byte, error) {
	if c.closed || !c.versioned {
		return nil, ErrConversation
	}
	records, err := ParseMappedRecords(ru)
	if err != nil {
		return nil, ErrRecord
	}
	c.packets += uint64(len(records))
	if !echo {
		return nil, nil
	}
	return records, nil
}

// Record validates and counts one data record after the version
// exchange. Neither the records of a turn nor those of a conversation are
// limited in number: VTAM's CONSEC and ITER go to 32763 each, AAS's
// further.
func (c *Conversation) Record(record []byte) error {
	if c.closed || !c.versioned {
		return ErrConversation
	}
	if err := validateRecord(record); err != nil {
		return err
	}
	c.packets++
	return nil
}

// Packets is the number of data records taken.
func (c *Conversation) Packets() uint64 { return c.packets }

func (c *Conversation) Close() { c.closed = true }
