package tn5250

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"testing"
	"time"
)

// byteConn is a net.Conn reading from a fixed buffer; writes are discarded.
type byteConn struct{ r *bytes.Reader }

func (c byteConn) Read(p []byte) (int, error)       { return c.r.Read(p) }
func (c byteConn) Write(p []byte) (int, error)      { return len(p), nil }
func (c byteConn) Close() error                     { return nil }
func (c byteConn) LocalAddr() net.Addr              { return &net.TCPAddr{} }
func (c byteConn) RemoteAddr() net.Addr             { return &net.TCPAddr{} }
func (c byteConn) SetDeadline(time.Time) error      { return nil }
func (c byteConn) SetReadDeadline(time.Time) error  { return nil }
func (c byteConn) SetWriteDeadline(time.Time) error { return nil }

func FuzzReadRecord(f *testing.F) {
	rec, _ := AppendRecord(nil, Record{Opcode: OpPutGet, Data: []byte{0x07, 0x35, 0xF1, 0x11, 0x06, 0x35, 0xD7, 0xFF}})
	f.Add(rec)
	f.Add(append([]byte{tcIAC, tcNOP, tcIAC, tcDO, optSGA}, rec...))
	f.Add([]byte{tcIAC, tcSB, optNewEnv, envIS, envVar, 'U', 'S', 'E', 'R', envValue, 'X', tcIAC, tcSE})
	f.Add([]byte{tcIAC, tcSB, optTType, 0, 'I', 'B', 'M', tcIAC, tcIAC, tcIAC, tcSE, tcIAC, tcEOR})
	f.Add(mustHex(f, "004712a0000004000000"+capturedQueryReply+"ffef"))
	f.Add([]byte{0x00, 0x0a, 0x12, 0xa0, 0, 0, 4, FlagSRQ, 0, 0, tcIAC, tcEOR})
	f.Fuzz(func(t *testing.T, b []byte) {
		nc := byteConn{bytes.NewReader(b)}
		opts := Options{MaxRecord: 512}
		c := newTestConn(nc, opts)
		c.br = bufio.NewReader(nc)
		ctx := context.Background()
		for i := 0; i < 64; i++ {
			r, err := c.ReadRecord(ctx)
			if err != nil {
				if c.fail != nil {
					return
				}
				if errors.Is(err, io.EOF) {
					return
				}
				continue
			}
			if len(r.Data) > opts.MaxRecord {
				t.Fatalf("record of %d bytes", len(r.Data))
			}
			ParseInput(r)
			ParseQueryReply(r.Data)
		}
	})
}

func FuzzNegotiationInput(f *testing.F) {
	f.Add([]byte{envIS, envVar, 'U', 'S', 'E', 'R', envValue, 'J', envUserVar, 'D', 'E', 'V', 'N', 'A', 'M', 'E', envValue, 'D'})
	f.Add([]byte{0, 'I', 'B', 'M', '-', '3', '1', '7', '9', '-', '2'})
	f.Fuzz(func(t *testing.T, b []byte) {
		c := &Conn{}
		c.handleEnv(b)
		c.handleTType(b)
		if len(c.term.EnvUser) > 10 || len(c.term.EnvDevName) > 10 {
			t.Fatalf("%+v", c.term)
		}
	})
}
