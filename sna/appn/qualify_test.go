package appn

import "testing"

// Names without a network ID take the receiver's (Find X'82', X'3C'), or a
// X'3D' that of the X'3C' above it (GA27-3136-20 13.3.2.15, 9.3.2.62,
// 9.3.2.63); an endpoint TG partner takes the origin CP's.
func TestParseSearchForQualifiesNames(t *testing.T) {
	req, err := Request{Target: "LUX", Server: "NETA.NNA", Client: "NETB.ENB", OriginLU: "LUB",
		PCIDCP: "NETB.ENB", TG: TG{Number: 1, Partner: "NNC"}}.Encode()
	if err != nil {
		t.Fatal(err)
	}
	gs, _ := ParseGDS(req)
	s, err := ParseSearchFor(gs, "NETA")
	if err != nil {
		t.Fatal(err)
	}
	if s.Target.Name != "NETA.LUX" {
		t.Fatalf("target %q", s.Target.Name)
	}
	want := []string{"NETA.NNA", "NETB.ENB", "NETB.LUB"}
	for i, r := range s.Origin {
		if r.Name != want[i] {
			t.Fatalf("origin %+v, want %v", s.Origin, want)
		}
	}
	if _, ok := s.OriginTG("NETB.NNC"); !ok {
		t.Fatal("unqualified endpoint TG partner not in the origin's network")
	}
	// Unqualified client: its X'3D' falls in the receiver's network too.
	req, _ = Request{Target: "NETC.LUX", Server: "NETA.NNA", Client: "ENB", OriginLU: "LUB",
		PCIDCP: "NETA.ENB", TG: TG{Number: 1, Partner: "NETA.NNA"}}.Encode()
	gs, _ = ParseGDS(req)
	if s, err = ParseSearchFor(gs, "NETA"); err != nil || s.Target.Name != "NETC.LUX" ||
		s.Origin[1].Name != "NETA.ENB" || s.Origin[2].Name != "NETA.LUB" {
		t.Fatalf("search %+v %v", s, err)
	}
	// Without a network ID names stay as they came.
	if s, err = ParseSearch(gs); err != nil || s.Origin[1].Name != "ENB" {
		t.Fatalf("unqualified search %+v %v", s, err)
	}
}

// A reply's route partners without a network ID are in the network of the
// node the TG leaves, the searching node for the first hop; forwarding
// such a hop keeps its descriptor as received.
func TestParseReplyForQualifiesNames(t *testing.T) {
	req, _ := Request{Target: "NETB.LUX", Server: "NETB.NNB", Client: "NETA.ENA", OriginLU: "NETA.LUA",
		PCIDCP: "NETA.ENA", TG: TG{Number: 1, Partner: "NETB.NNB"}}.Encode()
	gs, _ := ParseGDS(req)
	s, err := ParseSearch(gs)
	if err != nil {
		t.Fatal(err)
	}
	// Built by hand: a server answering with the owner unqualified in X'3D'
	// below a qualified X'3C', and partial names on the route.
	hop2 := tgVector(t, tgIdentifier(t, 4, "ENX", 0))
	route := Vector{Key: 0x2b, Data: append([]byte{3, 0}, EncodeVectors(
		tgVector(t, tgIdentifier(t, 1, "NNA", 0)),      // NETA, the searcher's
		tgVector(t, tgIdentifier(t, 2, "NETB.NNB", 0)), // into NETB
		hop2, // NETB, from NNB
	)...)}
	srv, _ := Resource{Type: ResourceNNCP, Name: "NETB.NNB"}.vector(0x3c)
	lu, _ := Resource{Type: ResourceENCP, Name: "ENX"}.vector(0x3d)
	cd := append([]byte{0, 0, 1, 0, 0, 0, 0}, 0, 0)
	cd = append(cd, route.Encode()...)
	out := s.locateReply(nil)
	out = append(out, GDS{Key: KeyFound, Data: EncodeVectors(srv, lu)}.Encode()...)
	out = append(out, GDS{Key: KeyCDInitiate, Data: cd}.Encode()...)
	gs, _ = ParseGDS(out)
	r, err := ParseReplyFor(gs, "NETA")
	if err != nil {
		t.Fatal(err)
	}
	if r.OwnerCP() != "NETB.ENX" {
		t.Fatalf("owner %q", r.OwnerCP())
	}
	want := []string{"NETA.NNA", "NETB.NNB", "NETB.ENX"}
	for i, h := range r.Route {
		if h.Partner != want[i] {
			t.Fatalf("route %+v, want %v", r.Route, want)
		}
	}
	v, err := r.Route[2].descriptor()
	if err != nil || string(v.Encode()) != string(hop2.Encode()) {
		t.Fatalf("qualified hop re-encoded as %x %v, want %x", v.Encode(), err, hop2.Encode())
	}
	// ParseReply leaves them.
	if r, err = ParseReply(gs); err != nil || r.Route[2].Partner != "ENX" {
		t.Fatalf("unqualified reply %+v %v", r, err)
	}
}
