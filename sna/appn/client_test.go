package appn

import (
	"bytes"
	"encoding/hex"
	"testing"
)

// SVC's search as an end node has the form of the OS/400 end node's: given
// the same names, PCID and TG it encodes the captured request exactly.
func TestRequestMatchesOS400EndNode(t *testing.T) {
	var pcid [8]byte
	hex.Decode(pcid[:], []byte("f9e39117f35aab90"))
	got, err := Request{Target: "SNAWORLD.ENC", Server: "SNUSNU.SVC", Client: "CYBER.ENB", OriginLU: "CYBER.ENB",
		PCID: pcid, PCIDCP: "CYBER.ENB", TG: TG{Number: 1, Partner: "SNUSNU.SVC", Flags: 0x20}}.Encode()
	if err != nil {
		t.Fatal(err)
	}
	fmh, _ := conversationData(t, frame(t, "b2_enb_locate"))
	if want := frame(t, "b2_enb_locate")[9+len(fmh):]; !bytes.Equal(got, want) {
		t.Fatalf("request\n got %x\nwant %x", got, want)
	}
	// And the server parses it as a search.
	gs, _ := ParseGDS(got)
	s, err := ParseSearch(gs)
	if err != nil || s.Target.Name != "SNAWORLD.ENC" {
		t.Fatalf("search %+v %v", s, err)
	}
}

func TestParseNetworkNodeReply(t *testing.T) {
	_, gs := conversationData(t, frame(t, "b2_svc_found"))
	r, err := ParseReply(gs)
	if err != nil {
		t.Fatal(err)
	}
	if !r.Found || r.OwnerCP() != "SNAWORLD.ENC" || len(r.Resources) != 3 {
		t.Fatalf("reply %+v", r)
	}
	want := []TG{{Number: 1, Partner: "SNUSNU.SVC", Flags: 0x20}, {Number: 1, Partner: "SNAWORLD.ENC", Flags: 0x20}}
	if len(r.Route) != 2 || r.Route[0] != want[0] || r.Route[1] != want[1] {
		t.Fatalf("route %+v", r.Route)
	}
	_, req := conversationData(t, frame(t, "b2_enb_locate"))
	if !IsSearchRequest(req) || IsSearchRequest(gs) {
		t.Fatal("request and reply told apart wrongly")
	}
	if !bytes.Equal(r.FQPCID, append(mustHex(t, "f9e39117f35aab9009"), mustEncode(t, "CYBER.ENB")...)) {
		t.Fatalf("FQPCID %x", r.FQPCID)
	}
	if r.RouteVector[1] != 0x2b {
		t.Fatalf("route vector %x", r.RouteVector)
	}
	_, gs = conversationData(t, frame(t, "b1_svc_found"))
	if r, err = ParseReply(gs); err != nil || r.OwnerCP() != "SNUSNU.SVC" || len(r.Route) != 1 {
		t.Fatalf("own LU reply %+v %v", r, err)
	}
	_, gs = conversationData(t, frame(t, "b2_enb_locate"))
	s, _ := ParseSearch(gs)
	neg, _ := ParseGDS(s.NotFound(SenseNotFound, "SNUSNU.SVC"))
	if r, err = ParseReply(neg); err != nil || r.Found || r.Sense != SenseNotFound {
		t.Fatalf("negative reply %+v %v", r, err)
	}
}

func TestENCapabilities(t *testing.T) {
	gs, err := ParseGDS(ENCapabilities())
	if err != nil {
		t.Fatal(err)
	}
	if nn, err := ParseCPCapabilities(gs[0]); err != nil || nn {
		t.Fatalf("SVC's end node capabilities read as nn=%t %v", nn, err)
	}
	if !SearchesEndNode(gs[0]) {
		t.Fatal("no ENCP search control for LUs")
	}
	_, os400 := conversationData(t, frame(t, "a2_enb_cpcaps"))
	if SearchesEndNode(os400[0]) {
		t.Fatal("OS/400 end node asks to be searched")
	}
}

// An end node's reply to its server's search names itself as owner and,
// for a session search, gives its TG to the server.
func TestEndNodeFound(t *testing.T) {
	_, gs := conversationData(t, frame(t, "b2_enb_locate"))
	s, _ := ParseSearch(gs)
	out, err := s.EndNodeFound("SOLNET.NN", "SNUSNU.SVC", TG{Number: 1, Partner: "SOLNET.NN"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	reply, err := ParseGDS(out)
	if err != nil {
		t.Fatal(err)
	}
	r, err := ParseReply(reply)
	if err != nil || !r.Found || r.OwnerCP() != "SNUSNU.SVC" || r.Resources[2].Name != "SNAWORLD.ENC" {
		t.Fatalf("reply %+v %v", r, err)
	}
	if reply[2].Key != KeyCDInitiate {
		t.Fatalf("no CD-Initiate: %+v", reply)
	}
	vs, _ := cdInitVectors(reply[2].Data)
	tg, ok := find(vs, 0x46)
	if !ok {
		t.Fatal("no TG vector")
	}
	if got, _ := parseTG(tg); got.Partner != "SOLNET.NN" {
		t.Fatalf("TG %+v", got)
	}
}

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func mustEncode(t *testing.T, name string) []byte {
	t.Helper()
	b, err := EncodeName(name)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
