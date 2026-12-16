package appn

import (
	"bytes"
	"testing"
)

// A search's FQPCID is the Locate's X'60' vector data, the key a server
// keeps the search's route under until the session's BIND (which carries
// the same FQPCID) arrives.
func TestSearchFQPCID(t *testing.T) {
	_, gs := conversationData(t, frame(t, "b2_enb_locate"))
	s, err := ParseSearch(gs)
	if err != nil {
		t.Fatal(err)
	}
	id := s.FQPCID()
	if len(id) < 10 || int(id[8]) != len(id)-9 {
		t.Fatalf("FQPCID %x", id)
	}
	found, err := s.Found(Answer{Server: "SNUSNU.SVC", OwnerCP: "SNAWORLD.ENC", LU: "SNAWORLD.ENC", OwnerTG: 1})
	if err != nil {
		t.Fatal(err)
	}
	reply, err := ParseGDS(found)
	if err != nil {
		t.Fatal(err)
	}
	r, err := ParseReply(reply)
	if err != nil || !bytes.Equal(r.FQPCID, id) {
		t.Fatalf("reply FQPCID %x, search %x (%v)", r.FQPCID, id, err)
	}
}

// A route a border node computed carries an RSCV Descriptor (X'80') after
// its last TG Descriptor: route characteristics (bit 2, X'20': the origin
// CP is a border node), the origin CP name's length and the name
// (GA27-3136-20 9.3.2.46). The hop count counts the TG Descriptors only.
func TestPartialRouteSelection(t *testing.T) {
	hops := []TG{{Number: 1, Partner: "SNUSNU.SVC"}, {Number: 1, Partner: "QABOB.NN", Flags: TGFlagHPR | TGFlagRTP}}
	route, err := PartialRouteSelection(RSCVBorderNode, "SNUSNU.SVC", hops...)
	if err != nil {
		t.Fatal(err)
	}
	name := mustEncode(t, "SNUSNU.SVC")
	want := append([]byte{byte(4 + len(name)), 0x80, 0x20, byte(len(name))}, name...)
	if !bytes.HasSuffix(route.Data, want) || route.Data[0] != 2 || route.Data[1] != 0 {
		t.Fatalf("route %x, want descriptor %x last", route.Data, want)
	}
	got, err := ParseRoute(route.Data)
	if err != nil || len(got) != 2 || got[0] != hops[0] || got[1] != hops[1] {
		t.Fatalf("hops %+v %v", got, err)
	}
	chars, origin, ok, err := RouteDescriptor(route.Data)
	if err != nil || !ok || chars != RSCVBorderNode || origin != "SNUSNU.SVC" {
		t.Fatalf("descriptor %x %q %t %v", chars, origin, ok, err)
	}
	plain, _ := RouteSelection(hops...)
	if _, _, ok, err := RouteDescriptor(plain.Data); ok || err != nil {
		t.Fatalf("descriptor in a plain route: %t %v", ok, err)
	}
	if _, err := PartialRouteSelection(RSCVBorderNode, "SVC", hops...); err == nil {
		t.Fatal("unqualified origin accepted")
	}
}
