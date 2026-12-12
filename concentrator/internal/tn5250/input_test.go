package tn5250

import (
	"bytes"
	"errors"
	"testing"
)

func TestParseSignOnInput(t *testing.T) {
	data := append([]byte{0x07, 0x35, 0xF1, 0x11, 0x06, 0x35}, EncodeString("ptuser")...)
	data = append(data, 0x11, 0x07, 0x35)
	data = append(data, EncodeString("Secret1")...)
	data = append(data, 0x00, 0x00)
	in, err := ParseInput(Record{Opcode: OpPutGet, Data: data})
	if err != nil {
		t.Fatal(err)
	}
	if in.Row != 7 || in.Col != 0x35 || in.AID != AIDEnter || len(in.Fields) != 2 {
		t.Fatalf("%+v", in)
	}
	s := &Screen{Rows: 24, Cols: 80, Fields: []Field{
		{Name: "user", Row: 6, Col: 0x35, Len: 10, Monocase: true},
		{Name: "password", Row: 7, Col: 0x35, Len: 10, NonDisplay: true},
		{Name: "host", Row: 9, Col: 0x35, Len: 10, Value: "S1044444"},
	}}
	v := s.Values(in)
	if v["user"] != "PTUSER" || v["password"] != "Secret1" || v["host"] != "S1044444" {
		t.Fatalf("%q", v)
	}
}

func TestParseInputFlagsOnly(t *testing.T) {
	in, err := ParseInput(Record{Flags1: FlagSRQ})
	if err != nil || !in.SysReq() || in.Attn() || in.AID != AIDNone {
		t.Fatalf("%+v %v", in, err)
	}
	in, _ = ParseInput(Record{Flags1: FlagATN})
	if !in.Attn() {
		t.Fatal("no Attn")
	}
}

func TestParseInputKeys(t *testing.T) {
	in, err := ParseInput(Record{Data: []byte{0x01, 0x01, 0x33}})
	if err != nil || in.AID.FKey() != 3 || in.AID.String() != "F3" {
		t.Fatalf("%+v %v", in, err)
	}
	if AID(0xBC).FKey() != 24 || AIDPageDown.String() != "PageDown" || AIDClear.FKey() != 0 {
		t.Fatal("AID mapping")
	}
	for _, bad := range [][]byte{{0x01}, {0x01, 0x01, 0xF1, 0x40}, {0x01, 0x01, 0xF1, 0x11, 0x01}} {
		if _, err := ParseInput(Record{Data: bad}); !errors.Is(err, ErrBadRecord) {
			t.Errorf("%x: err %v", bad, err)
		}
	}
	in, _ = ParseInput(Record{Flags1: FlagHLP, Data: []byte{0, 0, 0, 0x00, 0x05}})
	if !bytes.Equal(in.Raw, []byte{0x00, 0x05}) {
		t.Fatalf("help raw %x", in.Raw)
	}
}
