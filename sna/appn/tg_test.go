package appn

import (
	"bytes"
	"encoding/binary"
	"testing"
)

func tgVector(t *testing.T, subs ...Vector) Vector {
	t.Helper()
	return Vector{Key: 0x46, Data: EncodeVectors(subs...)}
}

func tgIdentifier(t *testing.T, number byte, partner string, flags byte, extra ...byte) Vector {
	t.Helper()
	name := mustEncode(t, partner)
	id := append(append([]byte{number, byte(len(name))}, name...), flags)
	return Vector{Key: 0x80, Data: append(id, extra...)}
}

// A TG Descriptor is forwarded in its entirety (GA27-3136-20 9.3.2.72):
// subfields past the TG Identifier, and TG Identifier bytes past the
// flags, come back out of a parsed route byte for byte.
func TestRouteKeepsWholeTGDescriptor(t *testing.T) {
	plain := tgVector(t, tgIdentifier(t, 1, "NETA.CPA", TGFlagHPR))
	rich := tgVector(t,
		tgIdentifier(t, 2, "NETA.CPB", TGFlagHPR|TGFlagRTP, 0x80, 0x12), // subarea number
		Vector{Key: 0x88, Data: []byte{0x80}},                           // branch uplink
		Vector{Key: 0x91, Data: []byte{0x01}},                           // DLC signalling type
		Vector{Key: 0x92, Data: []byte{0x04}},                           // and its information
	)
	data := append([]byte{2, 0}, EncodeVectors(plain, rich)...)
	hops, err := ParseRoute(data)
	if err != nil {
		t.Fatal(err)
	}
	if hops[0] != (TG{Number: 1, Partner: "NETA.CPA", Flags: TGFlagHPR}) {
		t.Fatalf("plain hop %+v", hops[0])
	}
	if h := hops[1]; h.Number != 2 || h.Partner != "NETA.CPB" || h.Flags != TGFlagHPR|TGFlagRTP {
		t.Fatalf("rich hop %+v", h)
	}
	route, err := RouteSelection(hops...)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(route.Data, data) {
		t.Fatalf("route\n got %x\nwant %x", route.Data, data)
	}
	// A hop changed after parsing is built afresh.
	changed := hops[1]
	changed.Number = 7
	v, err := changed.descriptor()
	if err != nil {
		t.Fatal(err)
	}
	if want := tgVector(t, tgIdentifier(t, 7, "NETA.CPB", TGFlagHPR|TGFlagRTP)); !bytes.Equal(v.Encode(), want.Encode()) {
		t.Fatalf("changed hop %x, want %x", v.Encode(), want.Encode())
	}
}

// The Real Partner CP Name (X'83') is used in preference to the TG
// Identifier's partner, and a descriptor without a TG Identifier (one with
// a Node-Specific TG Identifier) is still a hop.
func TestTGDescriptorVariants(t *testing.T) {
	rp := mustEncode(t, "NETB.CPR")
	withReal := tgVector(t, tgIdentifier(t, 3, "NETA.VRN", 0), Vector{Key: 0x83, Data: append([]byte{byte(len(rp))}, rp...)})
	noID := tgVector(t, Vector{Key: 0x88, Data: []byte{0}})
	data := append([]byte{2, 0}, EncodeVectors(withReal, noID)...)
	hops, err := ParseRoute(data)
	if err != nil {
		t.Fatal(err)
	}
	if hops[0].Number != 3 || hops[0].Partner != "NETB.CPR" {
		t.Fatalf("real partner hop %+v", hops[0])
	}
	if hops[1].Number != 0 || hops[1].Partner != "" {
		t.Fatalf("hop without TG identifier %+v", hops[1])
	}
	route, err := RouteSelection(hops...)
	if err != nil || !bytes.Equal(route.Data, data) {
		t.Fatalf("route %x %v, want %x", route.Data, err, data)
	}
	// A TG Identifier must still carry its flags byte.
	short := tgVector(t, Vector{Key: 0x80, Data: append([]byte{1, byte(len(rp))}, rp...)})
	if _, err := ParseRoute(append([]byte{1, 0}, short.Encode()...)); err == nil {
		t.Fatal("TG identifier without flags accepted")
	}
}

// A reply that found the target but carries sense data could not initiate
// the session: it is a negative reply with that sense (SC30-3422
// 2.8.7.12, SV40-0128 2.3.1.1), not a format error.
func TestFoundWithSenseIsNegative(t *testing.T) {
	_, gs := conversationData(t, frame(t, "b2_svc_found"))
	const sense = 0x08570003
	ext := make([]byte, 4)
	binary.BigEndian.PutUint32(ext, sense)
	ext = append(ext, 0x90, 2, 0x12, 0xc5, 0, 0)
	for i, g := range gs {
		if g.Key == KeyLocate {
			gs[i].Data = append(append([]byte(nil), g.Data...), Vector{Key: 0x35, Data: ext}.Encode()...)
		}
	}
	r, err := ParseReply(gs)
	if err != nil {
		t.Fatal(err)
	}
	if r.Found || !r.Located || r.Sense != sense || r.OwnerCP() != "SNAWORLD.ENC" {
		t.Fatalf("reply %+v", r)
	}
	// A positive reply is located too.
	_, gs = conversationData(t, frame(t, "b2_svc_found"))
	if r, err = ParseReply(gs); err != nil || !r.Found || !r.Located || r.Sense != 0 {
		t.Fatalf("positive reply %+v %v", r, err)
	}
}
