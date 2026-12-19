package appn

import (
	"encoding/binary"
	"fmt"
)

// This file is the end node side of a CP-CP session: what SNUSNU.SVC sends
// and reads when it presents an end node image to a network node that
// serves it. An OS/400 network node in another NETID is a peripheral
// border node: it shows a nonnative network node only an end node image
// and searches it only for its own NETID, but it serves a nonnative end
// node like any other (SV40-0128 3.1.1). Its formats follow the OS/400
// V4R4 end node in testdata.

// ENCapabilities is the CP Capabilities (X'12C1') an end node sends its
// network node server (GA27-3136-20 13.3.2.4): byte 8 B'100' (ENCP)
// without MS capabilities exchange, byte 9 bit 0 (retired, 1) and bit 5
// (CP-CP session activation enhancements), and one ENCP Search Control
// (X'33') vector asking the server to search the end node for LUs it has
// no directory entry for (9.3.2.53). The server then searches SVC for
// LUs in any NETID, so SVC need not register what it can reach.
func ENCapabilities() []byte {
	data := []byte{0, 0, 0, 0, 0x80, 0x84, 0, 0}
	data = append(data, Vector{Key: 0x33, Data: []byte{0x80, 0, byte(ResourceLU >> 8), byte(ResourceLU)}}.Encode()...)
	return GDS{Key: KeyCPCapabilities, Data: data}.Encode()
}

// SearchesEndNode reports whether CP Capabilities from an end node ask
// its server to search it for LUs (an X'33' vector with the search status
// bit set for resource type LU).
func SearchesEndNode(g GDS) bool {
	if g.Key != KeyCPCapabilities || len(g.Data) < 8 {
		return false
	}
	vs, err := ParseVectors(g.Data[8:])
	if err != nil {
		return false
	}
	for _, v := range vs {
		if v.Key == 0x33 && len(v.Data) >= 4 && v.Data[0]&0x80 != 0 && binary.BigEndian.Uint16(v.Data[2:]) == ResourceLU {
			return true
		}
	}
	return false
}

// Request is an end node's Locate search for a session to Target: the
// Find Resource (X'12CA'), CD-Initiate (X'12C5') and Locate (X'12C4')
// variables, in the order OS/400 sends them.
type Request struct {
	// Target is the LU searched for.
	Target string
	// Server is the end node's network node server; Client the end node.
	Server, Client string
	// OriginLU is the LU that starts the session.
	OriginLU string
	// PCID and PCIDCP make the FQPCID (X'60') of the session.
	PCID   [8]byte
	PCIDCP string
	// Mode is the session's mode name; blank for the blank mode.
	Mode string
	// COS is the class of service; empty for #CONNECT.
	COS string
	// TG is the end node's TG to its server, with its TG
	// Characteristics (X'47') data.
	TG                TG
	TGCharacteristics []byte
}

// DefaultTGCharacteristics is the TG Characteristics (X'47') data OS/400
// sends for a LAN TG.
var DefaultTGCharacteristics = []byte{0, 0, 0, 0x04, 0x80, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0x01, 0x4c, 0, 0x80, 0x80, 0x80}

// Encode returns the request's GDS variables.
func (r Request) Encode() ([]byte, error) {
	target, err := Resource{Type: ResourceLU, Name: r.Target}.vector(0x82)
	if err != nil {
		return nil, err
	}
	server, err := Resource{Type: ResourceNNCP, Name: r.Server}.vector(0x3c)
	if err != nil {
		return nil, err
	}
	client, err := Resource{Type: ResourceENCP, Name: r.Client}.vector(0x3c)
	if err != nil {
		return nil, err
	}
	origin, err := Resource{Type: ResourceLU, Name: r.OriginLU}.vector(0x3d)
	if err != nil {
		return nil, err
	}
	out := GDS{Key: KeyFind, Data: EncodeVectors(Vector{Key: 0x80, Data: []byte{0x80}}, target, server, client, origin)}.Encode()

	mode := []byte("        ")
	if r.Mode != "" {
		if mode, err = EncodeName(r.Mode); err != nil {
			return nil, err
		}
		for len(mode) < 8 {
			mode = append(mode, 0x40)
		}
	}
	cd := append([]byte{0, 0, 1, 0, 0, 0, byte(len(mode))}, toEBCDICBlanks(mode)...)
	cd = append(cd, 0, 0)
	cosName := r.COS
	if cosName == "" {
		cosName = "#CONNECT"
	}
	cosBytes, err := EncodeName(cosName)
	if err != nil {
		return nil, err
	}
	tg, err := r.TG.descriptor()
	if err != nil {
		return nil, err
	}
	chars := r.TGCharacteristics
	if chars == nil {
		chars = DefaultTGCharacteristics
	}
	cd = append(cd, EncodeVectors(Vector{Key: 0x2c, Data: append([]byte{1, byte(len(cosBytes))}, cosBytes...)}, tg, Vector{Key: 0x47, Data: chars})...)
	out = append(out, GDS{Key: KeyCDInitiate, Data: cd}.Encode()...)

	pcidCP, err := EncodeName(r.PCIDCP)
	if err != nil {
		return nil, err
	}
	fqpcid := append(append([]byte(nil), r.PCID[:]...), byte(len(pcidCP)))
	fqpcid = append(fqpcid, pcidCP...)
	locate := append([]byte{0x80, 0, 0, 0, 0}, EncodeVectors(Vector{Key: 0x60, Data: fqpcid}, Vector{Key: 0x82, Data: []byte{0}})...)
	return append(out, GDS{Key: KeyLocate, Data: locate}.Encode()...), nil
}

// FQPCID returns the request's FQPCID (X'60') data.
func (r Request) FQPCID() ([]byte, error) {
	cp, err := EncodeName(r.PCIDCP)
	if err != nil {
		return nil, err
	}
	return append(append(append([]byte(nil), r.PCID[:]...), byte(len(cp))), cp...), nil
}

// IsSearchRequest reports whether a Locate conversation's variables are a
// search request (they carry a Find Resource) rather than a reply.
func IsSearchRequest(gs []GDS) bool {
	for _, g := range gs {
		if g.Key == KeyFind {
			return true
		}
	}
	return false
}

// toEBCDICBlanks turns ASCII spaces into EBCDIC blanks.
func toEBCDICBlanks(b []byte) []byte {
	out := append([]byte(nil), b...)
	for i, c := range out {
		if c == ' ' {
			out[i] = 0x40
		}
	}
	return out
}

// Reply is a network node server's reply to an end node's search.
type Reply struct {
	// Found is true for a positive reply; Sense holds the sense data of a
	// negative one. Located is true when the reply carries a Found
	// Resource; one that also carries sense data in Extended Sense Data
	// (X'35') located the target but cannot initiate the session, and is
	// negative: Found is false, Sense is set and Resources and Route are
	// as the reply gave them (SC30-3422 2.8.7.12, SV40-0128 2.3.1.1).
	Found   bool
	Located bool
	Sense   uint32
	// Resources are the Found's X'3C' and X'3D' entries in order: the
	// target's server, its owning end node if any, and the target.
	Resources []Resource
	// Route is the CD-Initiate's Route Selection (X'2B') vector's hops,
	// starting at the end node.
	Route []TG
	// RouteVector is that X'2B' vector as received, for the BIND.
	RouteVector []byte
	// FQPCID is the Locate's FQPCID (X'60') data, which names the search
	// the reply answers.
	FQPCID []byte
}

// OwnerCP returns the CP that owns the target: the end node in the
// Found if there is one, otherwise the server.
func (r *Reply) OwnerCP() string {
	owner := ""
	for _, res := range r.Resources {
		if res.Type == ResourceENCP || res.Type == ResourceNNCP {
			owner = res.Name
		}
	}
	return owner
}

// ParseReply reads the GDS variables of the reply to a search, leaving
// names as they came.
func ParseReply(gs []GDS) (*Reply, error) {
	return ParseReplyFor(gs, "")
}

// ParseReplyFor reads the reply to a search that a node in network netID
// sent, qualifying names that omit their network ID: Found's X'3C' and
// X'3D' entries as ParseSearchFor does, and the route's TG partners from
// the searching node, where the route starts (GA27-3136-20 9.3.2.62,
// 9.3.2.63, 9.3.2.72). An empty netID leaves names as they came.
func ParseReplyFor(gs []GDS, netID string) (*Reply, error) {
	var r Reply
	located := false
	q := hierarchy{receiver: netID}
	for _, g := range gs {
		switch g.Key {
		case KeyLocate:
			if len(g.Data) < 5 {
				return nil, fmt.Errorf("%w: Locate reply", ErrFormat)
			}
			vs, err := ParseVectors(g.Data[5:])
			if err != nil {
				return nil, err
			}
			if id, ok := find(vs, 0x60); ok {
				r.FQPCID = append([]byte(nil), id.Data...)
			}
			if ext, ok := find(vs, 0x35); ok && len(ext.Data) >= 4 {
				r.Sense = binary.BigEndian.Uint32(ext.Data)
			}
			located = true
		case KeyFound:
			vs, err := ParseVectors(g.Data)
			if err != nil {
				return nil, err
			}
			for _, v := range vs {
				if v.Key == 0x3c || v.Key == 0x3d {
					res, err := parseResource(v.Data)
					if err != nil {
						return nil, err
					}
					r.Resources = append(r.Resources, q.qualify(v.Key, res))
				}
			}
			r.Found = true
		case KeyCDInitiate:
			vs, err := cdInitVectors(g.Data)
			if err != nil {
				return nil, err
			}
			if rscv, ok := find(vs, 0x2b); ok {
				if r.Route, err = ParseRoute(rscv.Data); err != nil {
					return nil, err
				}
				qualifyRoute(r.Route, netID)
				r.RouteVector = rscv.Encode()
			}
		}
	}
	if !located {
		return nil, fmt.Errorf("%w: reply without Locate", ErrFormat)
	}
	r.Located = r.Found
	if r.Sense != 0 {
		r.Found = false
	}
	return &r, nil
}

// ParseRoute reads the hops of Route Selection (X'2B') vector data: the
// maximum and current hop counts, then a TG Descriptor per hop.
func ParseRoute(data []byte) ([]TG, error) {
	if len(data) < 2 {
		return nil, fmt.Errorf("%w: route selection", ErrFormat)
	}
	vs, err := ParseVectors(data[2:])
	if err != nil {
		return nil, err
	}
	var hops []TG
	for _, v := range vs {
		if v.Key != 0x46 {
			continue
		}
		tg, err := parseTG(v)
		if err != nil {
			return nil, err
		}
		hops = append(hops, tg)
	}
	if len(hops) != int(data[0]) {
		return nil, fmt.Errorf("%w: route has %d hops, says %d", ErrFormat, len(hops), data[0])
	}
	return hops, nil
}

// EndNodeFound returns an end node's positive reply to its server's
// search for lu (SC30-3422 8.x, a search the server forwards to an end
// node): the Locate echoing the search, a Found Resource naming the end
// node as the LU's owner under its server, and, for a session search, a
// CD-Initiate with the end node's TG to the server as an endpoint TG
// vector so the server can compute the route to it.
func (s *Search) EndNodeFound(server, client string, tg TG, chars []byte) ([]byte, error) {
	out := s.locateReply(nil)
	srv, err := Resource{Type: ResourceNNCP, Name: server}.vector(0x3c)
	if err != nil {
		return nil, err
	}
	owner, err := Resource{Type: ResourceENCP, Name: client}.vector(0x3c)
	if err != nil {
		return nil, err
	}
	lu, err := Resource{Type: s.Target.Type, Name: s.Target.Name}.vector(0x3d)
	if err != nil {
		return nil, err
	}
	out = append(out, GDS{Key: KeyFound, Data: EncodeVectors(Vector{Key: 0x80, Data: []byte{0x80}}, srv, owner, lu)}.Encode()...)
	if s.CDInit == nil {
		return out, nil
	}
	desc, err := tg.descriptor()
	if err != nil {
		return nil, err
	}
	if chars == nil {
		chars = DefaultTGCharacteristics
	}
	at, _ := cdInitFixedEnd(s.CDInit)
	vs, _ := cdInitVectors(s.CDInit)
	keep := []Vector{}
	if cos, ok := find(vs, 0x2c); ok {
		keep = append(keep, cos)
	}
	keep = append(keep, desc, Vector{Key: 0x47, Data: chars})
	cd := append(append([]byte(nil), s.CDInit[:at]...), EncodeVectors(keep...)...)
	return append(out, GDS{Key: KeyCDInitiate, Data: cd}.Encode()...), nil
}
