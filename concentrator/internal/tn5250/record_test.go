package tn5250

import (
	"bufio"
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"testing"
	"time"
)

func mustHex(t testing.TB, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestAppendRecordEscapes(t *testing.T) {
	r := Record{Flags1: FlagATN, Opcode: OpPutGet, Data: []byte{0x01, 0xFF, 0xFF, 0x02}}
	got, err := AppendRecord(nil, r)
	if err != nil {
		t.Fatal(err)
	}
	want := mustHex(t, "000e12a0000004400003"+"01ffffffff02"+"ffef")
	if !bytes.Equal(got, want) {
		t.Fatalf("got  %x\nwant %x", got, want)
	}
	// A header byte of X'FF' (length 0x01FF) is doubled too.
	big := Record{Data: make([]byte, 0x1FF-10)}
	got, _ = AppendRecord(nil, big)
	if !bytes.HasPrefix(got, []byte{0x01, 0xFF, 0xFF, 0x12, 0xA0}) {
		t.Fatalf("header not escaped: %x", got[:6])
	}
	if _, err := AppendRecord(nil, Record{Data: make([]byte, 0xFFFF)}); !errors.Is(err, ErrRecordTooLarge) {
		t.Fatalf("err %v", err)
	}
}

func TestParseRecordErrors(t *testing.T) {
	for name, h := range map[string]string{
		"short":       "000912a0000004000003",
		"ll mismatch": "000b12a000000400000301ff",
		"ll big":      "00ff12a0000004000003",
		"type":        "000a12a1000004000003",
		"varhdr 3":    "000a12a0000003000003",
		"varhdr big":  "000a12a0000009000003",
	} {
		b := mustHex(t, h)
		if name == "short" {
			b = b[:9]
		}
		if _, err := ParseRecord(b); !errors.Is(err, ErrBadRecord) {
			t.Errorf("%s: err %v", name, err)
		}
	}
	r, err := ParseRecord(mustHex(t, "000c12a0000006000403aabbcc"[:24]))
	if err != nil || r.Opcode != 0x03 || len(r.Data) != 0 {
		t.Fatalf("long varhdr: %+v %v", r, err)
	}
}

// pipePair returns a Conn with negotiation already done over loopback and
// the client end.
func pipePair(t *testing.T, opts Options) (*Conn, net.Conn) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	cc, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	sc, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cc.Close(); sc.Close() })
	return newTestConn(sc, opts), cc
}

func newTestConn(nc net.Conn, opts Options) *Conn {
	opts.setDefaults()
	c := &Conn{nc: nc, br: bufio.NewReader(nc), opts: opts}
	for _, o := range []byte{optEOR, optBinary} {
		c.us[o], c.him[o] = qYes, qYes
	}
	c.ttypeDone = true
	c.term, _ = LookupTerminalType("IBM-3179-2")
	return c
}

func TestReadRecordFraming(t *testing.T) {
	c, cc := pipePair(t, Options{})
	rec, _ := AppendRecord(nil, Record{Opcode: OpPutGet, Data: []byte{0x07, 0xFF, 0x35, 0xF1}})
	stream := append([]byte{tcIAC, tcNOP}, rec...)
	stream = append(stream, tcIAC, tcDO, optSGA) // late option, accepted
	stream = append(stream, rec...)
	go cc.Write(stream)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	for i := 0; i < 2; i++ {
		r, err := c.ReadRecord(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if r.Opcode != OpPutGet || !bytes.Equal(r.Data, []byte{0x07, 0xFF, 0x35, 0xF1}) {
			t.Fatalf("record %d: %+v", i, r)
		}
	}
	reply := make([]byte, 3)
	cc.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := io.ReadFull(cc, reply); err != nil || !bytes.Equal(reply, []byte{tcIAC, tcWILL, optSGA}) {
		t.Fatalf("reply %x %v", reply, err)
	}
}

func TestReadRecordTooLarge(t *testing.T) {
	c, cc := pipePair(t, Options{MaxRecord: 64})
	go cc.Write(bytes.Repeat([]byte{0x40}, 200))
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if _, err := c.ReadRecord(ctx); !errors.Is(err, ErrRecordTooLarge) {
		t.Fatalf("err %v", err)
	}
	if _, err := c.ReadRecord(ctx); !errors.Is(err, ErrRecordTooLarge) {
		t.Fatalf("not sticky: %v", err)
	}
}

func TestReadRecordModeLost(t *testing.T) {
	c, cc := pipePair(t, Options{})
	go cc.Write([]byte{tcIAC, tcDONT, optBinary})
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if _, err := c.ReadRecord(ctx); !errors.Is(err, ErrNegotiation) {
		t.Fatalf("err %v", err)
	}
}

func TestReadRecordTimeoutResumes(t *testing.T) {
	c, cc := pipePair(t, Options{})
	rec, _ := AppendRecord(nil, Record{Opcode: OpNoOp, Data: []byte{0xFF, 0x01}})
	cc.Write(rec[:13]) // stops in the middle of the doubled IAC
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	_, err := c.ReadRecord(ctx)
	cancel()
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err %v", err)
	}
	cc.Write(rec[13:])
	ctx, cancel = context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	r, err := c.ReadRecord(ctx)
	if err != nil || !bytes.Equal(r.Data, []byte{0xFF, 0x01}) {
		t.Fatalf("%+v %v", r, err)
	}
}

func TestWriteRecordOnWire(t *testing.T) {
	c, cc := pipePair(t, Options{})
	if err := c.WriteRecord(Record{Opcode: OpMessageOn}); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, 12)
	cc.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := io.ReadFull(cc, got); err != nil {
		t.Fatal(err)
	}
	if want := mustHex(t, "000a12a000000400000bffef"); !bytes.Equal(got, want) {
		t.Fatalf("got %x", got)
	}
}
