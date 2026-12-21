// Package tn5250test is a minimal TN5250 client for tests: it negotiates
// like a 3179-2 display (RFC 4777, without NEW-ENVIRON), reads and writes
// 5250 records, and finds text in the output.
package tn5250test

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"net"
	"time"

	"github.com/friedkiwi/snusnu/concentrator/internal/tn5250"
)

const (
	tcSE   = 240
	tcEOR  = 239
	tcSB   = 250
	tcWILL = 251
	tcWONT = 252
	tcDO   = 253
	tcDONT = 254
	tcIAC  = 255

	optBinary = 0
	optTType  = 24
	optEOR    = 25
)

// Client is one TN5250 client connection.
type Client struct {
	nc       net.Conn
	r        *bufio.Reader
	TermType string
}

// Dial connects to addr and offers terminal type ttype (for example
// "IBM-3179-2").
func Dial(addr, ttype string) (*Client, error) {
	nc, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		return nil, err
	}
	return &Client{nc: nc, r: bufio.NewReader(nc), TermType: ttype}, nil
}

// Close ends the connection.
func (c *Client) Close() error { return c.nc.Close() }

// ReadRecord returns the next 5250 record, answering Telnet negotiation on
// the way, or an error after timeout.
func (c *Client) ReadRecord(timeout time.Duration) (tn5250.Record, error) {
	_ = c.nc.SetReadDeadline(time.Now().Add(timeout))
	var rec []byte
	for {
		b, err := c.r.ReadByte()
		if err != nil {
			return tn5250.Record{}, err
		}
		if b != tcIAC {
			rec = append(rec, b)
			continue
		}
		cmd, err := c.r.ReadByte()
		if err != nil {
			return tn5250.Record{}, err
		}
		switch cmd {
		case tcIAC:
			rec = append(rec, tcIAC)
		case tcEOR:
			return parse(rec)
		case tcDO, tcDONT, tcWILL, tcWONT:
			opt, err := c.r.ReadByte()
			if err != nil {
				return tn5250.Record{}, err
			}
			if err := c.option(cmd, opt); err != nil {
				return tn5250.Record{}, err
			}
		case tcSB:
			sb, err := c.subnegotiation()
			if err != nil {
				return tn5250.Record{}, err
			}
			if len(sb) == 2 && sb[0] == optTType && sb[1] == 1 { // SEND
				out := append([]byte{tcIAC, tcSB, optTType, 0}, c.TermType...)
				if _, err := c.nc.Write(append(out, tcIAC, tcSE)); err != nil {
					return tn5250.Record{}, err
				}
			}
		}
	}
}

func (c *Client) option(cmd, opt byte) error {
	known := opt == optBinary || opt == optTType || opt == optEOR
	var reply byte
	switch {
	case cmd == tcDO && known:
		reply = tcWILL
	case cmd == tcDO:
		reply = tcWONT
	case cmd == tcWILL && known:
		reply = tcDO
	case cmd == tcWILL:
		reply = tcDONT
	default:
		return nil
	}
	_, err := c.nc.Write([]byte{tcIAC, reply, opt})
	return err
}

func (c *Client) subnegotiation() ([]byte, error) {
	var sb []byte
	for {
		b, err := c.r.ReadByte()
		if err != nil {
			return nil, err
		}
		if b == tcIAC {
			n, err := c.r.ReadByte()
			if err != nil {
				return nil, err
			}
			if n == tcSE {
				return sb, nil
			}
			b = n
		}
		sb = append(sb, b)
	}
}

func parse(r []byte) (tn5250.Record, error) {
	if len(r) < 10 || r[2] != 0x12 || r[3] != 0xa0 {
		return tn5250.Record{}, fmt.Errorf("tn5250test: bad record % x", r)
	}
	return tn5250.Record{Flags1: r[7], Opcode: r[9], Data: append([]byte(nil), r[10+int(r[6])-4:]...)}, nil
}

// WriteRecord sends one record.
func (c *Client) WriteRecord(r tn5250.Record) error {
	n := 10 + len(r.Data)
	raw := append([]byte{byte(n >> 8), byte(n), 0x12, 0xa0, 0, 0, 4, r.Flags1, 0, r.Opcode}, r.Data...)
	out := bytes.ReplaceAll(raw, []byte{tcIAC}, []byte{tcIAC, tcIAC})
	_, err := c.nc.Write(append(out, tcIAC, tcEOR))
	return err
}

// Field is the text typed into the input field at Row, Col (1-based).
type Field struct {
	Row, Col int
	Text     string
}

// Send presses aid with the cursor at 1,1 and the given modified fields.
func (c *Client) Send(aid tn5250.AID, fields ...Field) error {
	return c.SendAt(1, 1, aid, fields...)
}

// SendAt presses aid with the cursor at row, col and the given modified
// fields.
func (c *Client) SendAt(row, col int, aid tn5250.AID, fields ...Field) error {
	data := []byte{byte(row), byte(col), byte(aid)}
	for _, f := range fields {
		data = append(data, 0x11, byte(f.Row), byte(f.Col))
		data = append(data, tn5250.EncodeString(f.Text)...)
	}
	return c.WriteRecord(tn5250.Record{Opcode: 0x03, Data: data})
}

// ErrTextNotFound means WaitText timed out.
var ErrTextNotFound = errors.New("tn5250test: text not found")

// WaitText reads records until one contains text (EBCDIC), and returns
// that record's decoded text.
func (c *Client) WaitText(text string, timeout time.Duration) (string, error) {
	deadline := time.Now().Add(timeout)
	var seen []string
	for time.Now().Before(deadline) {
		r, err := c.ReadRecord(time.Until(deadline))
		if err != nil {
			return "", fmt.Errorf("%w: %q (%v); saw %q", ErrTextNotFound, text, err, seen)
		}
		s := tn5250.DecodeString(r.Data)
		if bytes.Contains([]byte(s), []byte(text)) {
			return s, nil
		}
		seen = append(seen, s)
	}
	return "", fmt.Errorf("%w: %q; saw %q", ErrTextNotFound, text, seen)
}
