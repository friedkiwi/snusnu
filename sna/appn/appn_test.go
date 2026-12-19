package appn

import (
	"bytes"
	"encoding/hex"
	"os"
	"strings"
	"testing"
)

// The testdata frames are whole FID2 PIUs (TH, RH, RU) between OS/400
// V4R4 end nodes CYBER.ENB and SNAWORLD.ENC and a V4R4 network node
// SNUSNU.SVC, captured on a private LAN on 2026-12-12.
func frame(t *testing.T, name string) []byte {
	t.Helper()
	encoded, err := os.ReadFile("testdata/" + name + ".hex")
	if err != nil {
		t.Fatal(err)
	}
	b, err := hex.DecodeString(strings.TrimSpace(string(encoded)))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// conversationData returns a CP-CP chain's FMH-5 and the GDS variables
// after it (TH 6 bytes, RH 3).
func conversationData(t *testing.T, piu []byte) ([]byte, []GDS) {
	t.Helper()
	ru := piu[9:]
	fmh := ru[:ru[0]]
	gs, err := ParseGDS(ru[ru[0]:])
	if err != nil {
		t.Fatal(err)
	}
	return fmh, gs
}

func TestAttachMatchesOS400(t *testing.T) {
	for name, want := range map[string][]byte{"b2_enb_locate": Attach(TPLocate, false), "a2_enb_register": Attach(TPRegister, true), "a2_svc_cpcaps": Attach(TPCPCapabilities, false)} {
		fmh, _ := conversationData(t, frame(t, name))
		if !bytes.Equal(fmh, want) {
			t.Errorf("%s: attach %x, want %x", name, want, fmh)
		}
		tp, err := AttachTP(fmh)
		if err != nil || !bytes.Equal(tp, fmh[10:14]) {
			t.Errorf("%s: TP %x %v", name, tp, err)
		}
	}
}

func TestCPCapabilities(t *testing.T) {
	_, gs := conversationData(t, frame(t, "a2_enb_cpcaps"))
	if nn, err := ParseCPCapabilities(gs[0]); err != nil || nn {
		t.Fatalf("end node capabilities: nn=%t %v", nn, err)
	}
	_, gs = conversationData(t, frame(t, "a2_svc_cpcaps"))
	if nn, err := ParseCPCapabilities(gs[0]); err != nil || !nn {
		t.Fatalf("network node capabilities: nn=%t %v", nn, err)
	}
	ours, _ := ParseGDS(NNCapabilities())
	if nn, err := ParseCPCapabilities(ours[0]); err != nil || !nn || ours[0].Data[4]&0x06 != 0 {
		t.Fatalf("our capabilities %x: nn=%t %v (no TDU, no MS exchange)", ours[0].Data, nn, err)
	}
}

func TestRegistration(t *testing.T) {
	_, gs := conversationData(t, frame(t, "a2_enb_register"))
	r, err := ParseRegistration(gs[0])
	if err != nil || r.Delete || len(r.Resources) != 1 || r.Resources[0] != (Resource{Type: ResourceLU, Name: "CYBER.ENB"}) {
		t.Fatalf("registration %+v %v", r, err)
	}
	if r.Reply {
		t.Fatal("OS/400's Register (X'80' byte 2 X'30') read as a reply")
	}
}

// A Delete request (X'80' byte 2 bit 1: unconditional) names its entries
// in X'3D' vectors, optionally after the ENCP's X'3C' and with X'37'
// correlators (GA27-3136-20 13.3.2.7); a network node's negative reply sets
// bit 0.
func TestDelete(t *testing.T) {
	name := func(s string) []byte {
		b, err := EncodeName(s)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	del := GDS{Key: KeyDelete, Data: EncodeVectors(
		Vector{Key: 0x80, Data: []byte{0x40}},
		Vector{Key: 0x37, Data: []byte{0, 1}},
		Vector{Key: 0x3c, Data: append([]byte{0x00, 0xf4}, name("SOLNET.PRTGUEST")...)},
		Vector{Key: 0x3d, Data: append([]byte{0x00, 0xf3}, name("S1054504")...)},
		Vector{Key: 0x3d, Data: append([]byte{0x00, 0xf4}, name("SOLNET.PRTGUEST")...)},
	)}
	r, err := ParseRegistration(del)
	if err != nil || !r.Delete || r.Reply || len(r.Resources) != 2 ||
		r.Resources[0] != (Resource{Type: ResourceLU, Name: "S1054504"}) ||
		r.Resources[1] != (Resource{Type: ResourceENCP, Name: "SOLNET.PRTGUEST"}) {
		t.Fatalf("delete %+v %v", r, err)
	}
	reply := GDS{Key: KeyDelete, Data: EncodeVectors(
		Vector{Key: 0x80, Data: []byte{0x80}},
		Vector{Key: 0x36, Data: []byte{0x08, 0x40, 0x00, 0x07}},
	)}
	if r, err := ParseRegistration(reply); err != nil || !r.Delete || !r.Reply || len(r.Resources) != 0 {
		t.Fatalf("delete reply %+v %v", r, err)
	}
}

// The reply to ENB's search for SNAWORLD.ENC is the real network node's
// reply, except that our route's second TG carries no HPR flag: the
// router's XID3 to the owning end node offers no HPR.
func TestFoundMatchesNetworkNodeForAnotherEndNode(t *testing.T) {
	_, gs := conversationData(t, frame(t, "b2_enb_locate"))
	s, err := ParseSearch(gs)
	if err != nil {
		t.Fatal(err)
	}
	if s.Target != (Resource{Type: ResourceLU, Name: "SNAWORLD.ENC"}) || s.CDInit == nil {
		t.Fatalf("search %+v", s)
	}
	if tg, ok := s.OriginTG("SNUSNU.SVC"); !ok || tg != (TG{Number: 1, Partner: "SNUSNU.SVC", Flags: 0x20}) {
		t.Fatalf("origin TG %+v %t", tg, ok)
	}
	got, err := s.Found(Answer{Server: "SNUSNU.SVC", OwnerCP: "SNAWORLD.ENC", LU: "SNAWORLD.ENC", OwnerTG: 1})
	if err != nil {
		t.Fatal(err)
	}
	fmh, _ := conversationData(t, frame(t, "b2_svc_found"))
	want := append([]byte(nil), frame(t, "b2_svc_found")[9+len(fmh):]...)
	hop2 := bytes.Index(want, []byte{0x13, 0x46, 0x11, 0x80})
	want[hop2+0x12] = 0 // HPR flag of the second TG
	if !bytes.Equal(got, want) {
		t.Fatalf("Found\n got %x\nwant %x", got, want)
	}
}

// For an LU behind a network node guest, SVC's route goes on through the
// network node: SVC's TG to it, then the hops the network node returned.
func TestFoundThroughNetworkNode(t *testing.T) {
	_, gs := conversationData(t, frame(t, "b2_enb_locate"))
	s, err := ParseSearch(gs)
	if err != nil {
		t.Fatal(err)
	}
	via := []TG{{Number: 1, Partner: "SOLNET.S1044444"}, {Number: 1, Partner: "SOLNET.PRTGUEST", Flags: 0x20}}
	got, err := s.Found(Answer{Server: "SNUSNU.SVC", OwnerCP: "SOLNET.PRTGUEST", LU: "SOLNET.PRTGUEST", Via: via})
	if err != nil {
		t.Fatal(err)
	}
	gs, err = ParseGDS(got)
	if err != nil {
		t.Fatal(err)
	}
	r, err := ParseReply(gs)
	if err != nil || !r.Found || r.OwnerCP() != "SOLNET.PRTGUEST" || len(r.Route) != 3 ||
		r.Route[0] != (TG{Number: 1, Partner: "SNUSNU.SVC", Flags: 0x20}) || r.Route[1] != via[0] || r.Route[2] != via[1] {
		t.Fatalf("Found %+v %v", r, err)
	}
}

func TestFoundMatchesNetworkNodeForItsOwnLU(t *testing.T) {
	_, gs := conversationData(t, frame(t, "b1_enb_locate"))
	s, err := ParseSearch(gs)
	if err != nil {
		t.Fatal(err)
	}
	got, err := s.Found(Answer{Server: "SNUSNU.SVC", LU: "SNUSNU.SVCLU"})
	if err != nil {
		t.Fatal(err)
	}
	fmh, _ := conversationData(t, frame(t, "b1_svc_found"))
	if want := frame(t, "b1_svc_found")[9+len(fmh):]; !bytes.Equal(got, want) {
		t.Fatalf("Found\n got %x\nwant %x", got, want)
	}
}

func TestNotFound(t *testing.T) {
	_, gs := conversationData(t, frame(t, "b2_enb_locate"))
	s, _ := ParseSearch(gs)
	reply, err := ParseGDS(s.NotFound(SenseNotFound, "SNUSNU.SVC"))
	if err != nil || len(reply) != 1 || reply[0].Key != KeyLocate || reply[0].Data[0] != 0x40 {
		t.Fatalf("reply %+v %v", reply, err)
	}
	vs, _ := ParseVectors(reply[0].Data[5:])
	ext, ok := find(vs, 0x35)
	// Sense, RU information for a GDS variable, the termination procedure
	// origin and an empty related resource; V5R4 ends its CP-CP sessions
	// on a shorter vector. The variable is the Locate (X'12C4') though the
	// search has a CD-Initiate: not locating the resource is a directory
	// services failure (SV40-0128 2.3.1.1).
	if s.CDInit == nil {
		t.Fatal("search without CD-Initiate")
	}
	name, _ := EncodeName("SNUSNU.SVC")
	want := append(append([]byte{0x08, 0x40, 0, 0x07, 0x90, 2, 0x12, 0xc4, byte(len(name))}, name...), 0)
	if !ok || !bytes.Equal(ext.Data, want) {
		t.Fatalf("vectors %+v, X'35' want %x", vs, want)
	}
	if _, ok := find(vs, 0x60); !ok {
		t.Fatal("FQPCID not echoed")
	}
}

func TestNames(t *testing.T) {
	for _, n := range []string{"SNUSNU.SVC", "A#B.C$@1", "PING"} {
		b, err := EncodeName(n)
		if err != nil {
			t.Fatal(err)
		}
		if back, err := DecodeName(b); err != nil || back != n {
			t.Fatalf("%s -> %s %v", n, back, err)
		}
	}
	for _, n := range []string{"", "TOOLONGNAME.X", "a.b", "A.B.C"} {
		if _, err := EncodeName(n); err == nil {
			t.Errorf("%q accepted", n)
		}
	}
}
