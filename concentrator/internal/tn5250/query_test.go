package tn5250

import (
	"bytes"
	"context"
	"io"
	"testing"
	"time"
)

// capturedQueryReply is the reply of an IBM i 3179-2 display station, as a
// TN5250 client sends it (the pass-through prefix removed).
const capturedQueryReply = "000088003ad9708006000101000000000000000000000000000000000001f3f1f7f9f24040020000006150000100000000231100000000000000000000"

func TestParseQueryReplyCaptured(t *testing.T) {
	q, err := ParseQueryReply(mustHex(t, capturedQueryReply))
	if err != nil {
		t.Fatal(err)
	}
	if q.ControllerClass != 0x0600 || q.CodeLevel != [3]byte{1, 1, 0} || q.StationType != 1 ||
		q.DeviceType != "3179" || q.DeviceModel != "2" || q.KeyboardID != 2 || q.MaxInputFields != 256 {
		t.Fatalf("%+v", q)
	}
	if !q.Has24x80 || q.Has27x132 || !q.Colour || len(q.Capabilities) != 12 || q.Capabilities[0] != 0x23 {
		t.Fatalf("%+v", q)
	}
}

func TestParseQueryReplyWide(t *testing.T) {
	b := mustHex(t, capturedQueryReply)
	b[3+5+41+1] = 0x31 // 27x132 + 24x80 + colour, as tn5250 reports
	q, err := ParseQueryReply(b)
	if err != nil || !q.Has27x132 || !q.Colour {
		t.Fatalf("%+v %v", q, err)
	}
}

func TestParseQueryReplyShort(t *testing.T) {
	full := mustHex(t, capturedQueryReply)
	for n := 0; n <= len(full); n++ {
		ParseQueryReply(full[:n]) // must not panic
	}
	if _, err := ParseQueryReply(full[:7]); err == nil {
		t.Fatal("short reply accepted")
	}
	q, err := ParseQueryReply(full[:3+5+28])
	if err != nil || q.DeviceType != "3179" || q.DeviceModel != "" {
		t.Fatalf("%+v %v", q, err)
	}
	// LL larger than the data is clipped, LL smaller limits parsing.
	b := append([]byte(nil), full...)
	b[4] = 0x10
	if q, _ := ParseQueryReply(b); q.DeviceType != "" {
		t.Fatalf("LL ignored: %+v", q)
	}
}

func TestConnQuery(t *testing.T) {
	c, cc := pipePair(t, Options{})
	go func() {
		want, _ := AppendRecord(nil, Record{Opcode: OpPutGet, Data: QueryCommand()})
		got := make([]byte, len(want))
		cc.SetReadDeadline(time.Now().Add(2 * time.Second))
		if _, err := io.ReadFull(cc, got); err != nil || !bytes.Equal(got, want) {
			cc.Close()
			return
		}
		reply, _ := AppendRecord(nil, Record{Opcode: OpNoOp, Data: mustHex(t, capturedQueryReply)})
		cc.Write(reply)
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	q, err := c.Query(ctx)
	if err != nil || q.DeviceType != "3179" {
		t.Fatalf("%+v %v", q, err)
	}
}
