package tn5250

import (
	"context"
	"testing"
	"time"
)

// TestSignOnRoundTrip negotiates, shows a screen, and reads the reply.
func TestSignOnRoundTrip(t *testing.T) {
	f := &fakeClient{ttypes: []string{"IBM-3179-2"}, env: tn5250Env}
	c, err := startPair(t, f, Options{})
	if err != nil {
		t.Fatal(err)
	}
	s := signOnScreen()
	if err := c.ShowScreen(s); err != nil {
		t.Fatal(err)
	}
	var raw []byte
	select {
	case raw = <-f.records:
	case <-time.After(2 * time.Second):
		t.Fatal("no record")
	}
	r, err := ParseRecord(raw)
	if err != nil || r.Opcode != OpPutGet {
		t.Fatalf("%+v %v", r, err)
	}
	data := append([]byte{6, 30, byte(AIDEnter), 0x11, 6, 30}, EncodeString("qsecofr")...)
	reply, _ := AppendRecord(nil, Record{Opcode: OpPutGet, Data: data})
	f.nc.Write(reply)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	r, err = c.ReadRecord(ctx)
	if err != nil {
		t.Fatal(err)
	}
	in, err := ParseInput(r)
	if err != nil {
		t.Fatal(err)
	}
	if v := s.Values(in); v["user"] != "QSECOFR" || v["password"] != "" {
		t.Fatalf("%q", v)
	}
	if err := c.ShowError("Password not correct"); err != nil {
		t.Fatal(err)
	}
	raw = <-f.records
	if r, _ := ParseRecord(raw); r.Data[1] != cmdWriteError {
		t.Fatalf("%x", raw)
	}
	c.Close()
}
