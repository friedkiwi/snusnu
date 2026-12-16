package appn

import (
	"encoding/binary"
	"fmt"
	"strings"
)

// NNCapabilities is the CP Capabilities (X'12C1') a network node server
// without topology services sends an end node (GA27-3136-20 13.3.2.4): no
// FRSN, byte 8 bits 0-2 B'111' (NNCP) with no TDU receipt or MS
// capabilities exchange, byte 9 bit 0 (retired, 1) and bit 5 (CP-CP session
// activation enhancements: EN-initiated server selection), and the default
// 1K maximum Locate length.
func NNCapabilities() []byte {
	return GDS{Key: KeyCPCapabilities, Data: []byte{0, 0, 0, 0, 0xe0, 0x84, 0, 0}}.Encode()
}

// ParseCPCapabilities checks a CP Capabilities variable and reports
// whether its sender is a network node.
func ParseCPCapabilities(g GDS) (networkNode bool, err error) {
	if g.Key != KeyCPCapabilities || len(g.Data) < 8 {
		return false, fmt.Errorf("%w: CP capabilities", ErrFormat)
	}
	return g.Data[4]&0xe0 == 0xe0, nil
}

// Registration is the directory content of a Register (X'12C3') or Delete
// (X'12C9') variable: the resources it names. A Register adds entries and
// a Delete removes them, with an ENCP entry's subordinate LUs; there is no
// replace (SC30-3422 2.8.5.10). Reply marks a network node's negative
// reply rather than an end node's request.
type Registration struct {
	Delete    bool
	Reply     bool
	Resources []Resource
}

// ParseRegistration reads a Register or Delete variable: control vectors,
// a X'80' command parameters vector first, whose X'3D' Directory Entries
// name the resources (GA27-3136-20 13.3.2.7, 13.3.2.28). The X'80'
// vector's byte 2 bit 0 is the request/reply indicator; its other bits
// (central registration, unconditional delete) change nothing here; a
// variable without it is taken as a request.
func ParseRegistration(g GDS) (Registration, error) {
	if g.Key != KeyRegister && g.Key != KeyDelete {
		return Registration{}, fmt.Errorf("%w: registration", ErrFormat)
	}
	vs, err := ParseVectors(g.Data)
	if err != nil {
		return Registration{}, err
	}
	r := Registration{Delete: g.Key == KeyDelete}
	if len(vs) != 0 && vs[0].Key == 0x80 && len(vs[0].Data) != 0 {
		r.Reply = vs[0].Data[0]&0x80 != 0
	}
	for _, v := range vs {
		if v.Key == 0x3d {
			res, err := parseResource(v.Data)
			if err != nil {
				return Registration{}, err
			}
			r.Resources = append(r.Resources, res)
		}
	}
	return r, nil
}

// Search is an end node's Locate search request: the Locate (X'12C4'),
// Find Resource (X'12CA') and, for a session, CD-Initiate (X'12C5')
// variables it carries.
type Search struct {
	// SearchNumber is echoed in the reply.
	SearchNumber uint16
	// locate holds the request's Locate control vectors (FQPCID, PCID
	// modifier, intersubnetwork search) for the reply.
	locate []Vector
	// Target is the Find's search argument (X'82'), normally an LU.
	Target Resource
	// Origin is the Find's X'3C' and X'3D' entries: the origin's server,
	// its CP and its LU.
	Origin []Resource
	// CDInit is the CD-Initiate variable's data, nil for a search alone.
	CDInit []byte
}

// ParseSearch reads the GDS variables of one Locate search request.
func ParseSearch(gs []GDS) (*Search, error) {
	var s Search
	var located, found bool
	for _, g := range gs {
		switch g.Key {
		case KeyLocate:
			if len(g.Data) < 5 {
				return nil, fmt.Errorf("%w: Locate", ErrFormat)
			}
			if status := g.Data[0] >> 4 & 7; status != 0 {
				return nil, fmt.Errorf("%w: Locate status %d is not a request", ErrFormat, status)
			}
			s.SearchNumber = binary.BigEndian.Uint16(g.Data[3:])
			vs, err := ParseVectors(g.Data[5:])
			if err != nil {
				return nil, err
			}
			for _, v := range vs {
				switch v.Key {
				case 0x60, 0x81, 0x82:
					s.locate = append(s.locate, v)
				}
			}
			if _, ok := find(vs, 0x60); !ok {
				return nil, fmt.Errorf("%w: Locate without FQPCID", ErrFormat)
			}
			located = true
		case KeyFind:
			vs, err := ParseVectors(g.Data)
			if err != nil {
				return nil, err
			}
			for _, v := range vs {
				switch v.Key {
				case 0x82:
					if s.Target, err = parseResource(v.Data); err != nil {
						return nil, err
					}
					found = true
				case 0x3c, 0x3d:
					r, err := parseResource(v.Data)
					if err != nil {
						return nil, err
					}
					s.Origin = append(s.Origin, r)
				}
			}
		case KeyCDInitiate:
			if _, err := cdInitVectors(g.Data); err != nil {
				return nil, err
			}
			s.CDInit = g.Data
		}
	}
	if !located || !found {
		return nil, fmt.Errorf("%w: search without Locate or Find", ErrFormat)
	}
	return &s, nil
}

// FQPCID returns the data of the search's Fully-Qualified PCID (X'60')
// vector: the PCID and the network-qualified name of the CP that assigned
// it. The origin's BIND for the session carries the same FQPCID
// (SV40-0128 2.1.3), so it keys what a server keeps from the search for
// the BIND.
func (s *Search) FQPCID() []byte {
	if v, ok := find(s.locate, 0x60); ok {
		return append([]byte(nil), v.Data...)
	}
	return nil
}

// cdInitVectors returns the control vectors of CD-Initiate data: after
// bytes 4-9, the mode name and two retired bytes (GA27-3136-20 13.3.2.5).
func cdInitVectors(data []byte) ([]Vector, error) {
	at, err := cdInitFixedEnd(data)
	if err != nil {
		return nil, err
	}
	return ParseVectors(data[at:])
}

func cdInitFixedEnd(data []byte) (int, error) {
	if len(data) < 7 || data[6] > 8 || len(data) < 7+int(data[6])+2 {
		return 0, fmt.Errorf("%w: CD-Initiate", ErrFormat)
	}
	return 7 + int(data[6]) + 2, nil
}

// TG is one transmission group of a route: its number, the CP at its far
// end, and the TG Identifier's flags byte (SV40-1018 X'4680').
type TG struct {
	Number  byte
	Partner string
	Flags   byte
}

// TG Identifier flags: HPR is supported over the TG, and so is the RTP
// tower. A TG without HPR has neither.
const (
	TGFlagHPR byte = 0x20
	TGFlagRTP byte = 0x01
)

// descriptor is the TG Descriptor (X'46') control vector with its TG
// Identifier (X'80') subfield (GA27-3136-20 9.3.2.72).
func (t TG) descriptor() (Vector, error) {
	name, err := EncodeName(t.Partner)
	if err != nil {
		return Vector{}, err
	}
	id := append([]byte{t.Number, byte(len(name))}, name...)
	id = append(id, t.Flags)
	return Vector{Key: 0x46, Data: Vector{Key: 0x80, Data: id}.Encode()}, nil
}

func parseTG(v Vector) (TG, error) {
	subs, err := ParseVectors(v.Data)
	if err != nil {
		return TG{}, err
	}
	id, ok := find(subs, 0x80)
	if !ok || len(id.Data) < 3 || len(id.Data) < 2+int(id.Data[1])+1 {
		return TG{}, fmt.Errorf("%w: TG identifier", ErrFormat)
	}
	name, err := DecodeName(id.Data[2 : 2+int(id.Data[1])])
	if err != nil {
		return TG{}, err
	}
	return TG{Number: id.Data[0], Partner: name, Flags: id.Data[2+int(id.Data[1])]}, nil
}

// RouteSelection is the Route Selection (X'2B') control vector of a route
// over hops, its current hop count zero.
func RouteSelection(hops ...TG) (Vector, error) {
	data := []byte{byte(len(hops)), 0}
	for _, h := range hops {
		v, err := h.descriptor()
		if err != nil {
			return Vector{}, err
		}
		data = append(data, v.Encode()...)
	}
	return Vector{Key: 0x2b, Data: data}, nil
}

// RSCV Descriptor (X'80') route characteristics (GA27-3136-20 9.3.2.46).
const (
	// RSCVBorderNode: the origin CP the descriptor names is a border node.
	RSCVBorderNode byte = 0x20
)

// PartialRouteSelection is the Route Selection (X'2B') vector of a route
// over hops that a node other than the PLU's computed and that does not
// describe the whole session path: after the last TG Descriptor comes an
// RSCV Descriptor (X'80') with the route characteristics and the
// network-qualified name of the CP at the route's origin (GA27-3136-20
// 9.3.2.46). The current hop count is zero.
func PartialRouteSelection(characteristics byte, origin string, hops ...TG) (Vector, error) {
	route, err := RouteSelection(hops...)
	if err != nil {
		return Vector{}, err
	}
	if !strings.Contains(origin, ".") {
		return Vector{}, fmt.Errorf("%w: RSCV origin %q is not network-qualified", ErrFormat, origin)
	}
	name, err := EncodeName(origin)
	if err != nil {
		return Vector{}, err
	}
	desc := Vector{Key: 0x80, Data: append([]byte{characteristics, byte(len(name))}, name...)}
	route.Data = append(route.Data, desc.Encode()...)
	if len(route.Data) > 253 {
		return Vector{}, fmt.Errorf("%w: route selection too long", ErrFormat)
	}
	return route, nil
}

// RouteDescriptor returns the RSCV Descriptor (X'80') of Route Selection
// vector data: the route characteristics and the origin CP it names;
// ok is false when there is none.
func RouteDescriptor(data []byte) (characteristics byte, origin string, ok bool, err error) {
	if len(data) < 2 {
		return 0, "", false, fmt.Errorf("%w: route selection", ErrFormat)
	}
	vs, err := ParseVectors(data[2:])
	if err != nil {
		return 0, "", false, err
	}
	v, found := find(vs, 0x80)
	if !found {
		return 0, "", false, nil
	}
	if len(v.Data) < 2 || len(v.Data) < 2+int(v.Data[1]) {
		return 0, "", false, fmt.Errorf("%w: RSCV descriptor", ErrFormat)
	}
	if v.Data[1] != 0 {
		if origin, err = DecodeName(v.Data[2 : 2+int(v.Data[1])]); err != nil {
			return 0, "", false, err
		}
	}
	return v.Data[0], origin, true, nil
}

// OriginTG returns the TG the search's origin end node reported to server
// in its CD-Initiate endpoint TG vectors, if any.
func (s *Search) OriginTG(server string) (TG, bool) {
	if s.CDInit == nil {
		return TG{}, false
	}
	vs, err := cdInitVectors(s.CDInit)
	if err != nil {
		return TG{}, false
	}
	for _, v := range vs {
		if v.Key != 0x46 {
			continue
		}
		if tg, err := parseTG(v); err == nil && tg.Partner == server {
			return tg, true
		}
	}
	return TG{}, false
}

// Answer is a positive reply to a search: where the target LU is.
type Answer struct {
	// Server is the network node server answering (NETID.CP).
	Server string
	// OwnerCP is the end node CP that owns the LU; empty for an LU of the
	// server itself.
	OwnerCP string
	// LU is the target, as the search named it.
	LU string
	// OwnerTG is the TG from the server to OwnerCP put in the route.
	OwnerTG byte
	// Via, when set, is the route on from the server instead of OwnerTG:
	// the server's TG to a network node and the hops the network node
	// gave it, for an LU behind that network node.
	Via []TG
}

// Found returns the reply to a search the server can answer (SC30-3422
// 2.5.2.1.2): the Locate echoing the search number and FQPCID as a
// complete reply, Found Resource naming the target's server, owning end
// node and LU, and, for a session search, a CD-Initiate with the route
// (origin end node, server, owning end node) and the class of service the
// origin asked for. The origin's TG vectors are not returned.
func (s *Search) Found(a Answer) ([]byte, error) {
	out := s.locateReply(nil)
	server, err := Resource{Type: ResourceNNCP, Name: a.Server}.vector(0x3c)
	if err != nil {
		return nil, err
	}
	found := []Vector{{Key: 0x80, Data: []byte{0x80}}, server}
	if a.OwnerCP != "" {
		owner, err := Resource{Type: ResourceENCP, Name: a.OwnerCP}.vector(0x3c)
		if err != nil {
			return nil, err
		}
		found = append(found, owner)
	}
	lu, err := Resource{Type: ResourceLU, Name: a.LU}.vector(0x3d)
	if err != nil {
		return nil, err
	}
	found = append(found, lu)
	out = append(out, GDS{Key: KeyFound, Data: EncodeVectors(found...)}.Encode()...)
	if s.CDInit == nil {
		return out, nil
	}
	first, ok := s.OriginTG(a.Server)
	if !ok {
		first = TG{Number: 1, Partner: a.Server}
	}
	hops := []TG{first}
	if a.Via != nil {
		hops = append(hops, a.Via...)
	} else if a.OwnerCP != "" {
		hops = append(hops, TG{Number: a.OwnerTG, Partner: a.OwnerCP})
	}
	route, err := RouteSelection(hops...)
	if err != nil {
		return nil, err
	}
	at, _ := cdInitFixedEnd(s.CDInit)
	vs, _ := cdInitVectors(s.CDInit)
	cos, ok := find(vs, 0x2c)
	if !ok {
		name, _ := EncodeName("#CONNECT")
		cos = Vector{Key: 0x2c, Data: append([]byte{1, byte(len(name))}, name...)}
	}
	cd := append(append([]byte(nil), s.CDInit[:at]...), EncodeVectors(route, cos)...)
	return append(out, GDS{Key: KeyCDInitiate, Data: cd}.Encode()...), nil
}

// SenseNotFound is the Locate sense for a resource the search did not find
// (X'08400007').
const SenseNotFound uint32 = 0x08400007

// NotFound returns the negative reply to a search: the Locate alone, a
// complete reply carrying Extended Sense Data (X'35') with sense. origin is
// the network-qualified name of the CP that ends the search, the
// termination procedure origin.
//
// The vector takes its full form as on a Locate (GA27-3136-20 9.3.2.55):
// RU information for a GDS variable, the identifier of the search's
// variable, the origin name and an empty related resource. OS/400 V5R4
// rejects a shorter one that stops inside the extended sense information
// with UNBIND sense X'08953500' and ends its CP-CP sessions.
func (s *Search) NotFound(sense uint32, origin string) []byte {
	id := KeyLocate
	if s.CDInit != nil {
		id = KeyCDInitiate
	}
	data := []byte{byte(sense >> 24), byte(sense >> 16), byte(sense >> 8), byte(sense), 0x90, 2, byte(id >> 8), byte(id)}
	// Without a network-qualified origin, the longer abbreviated form ends
	// after the identifier.
	if name, err := EncodeName(origin); err == nil && strings.Contains(origin, ".") {
		data = append(append(append(data, byte(len(name))), name...), 0)
	}
	ext := Vector{Key: 0x35, Data: data}
	return s.locateReply(&ext)
}

func (s *Search) locateReply(extra *Vector) []byte {
	data := []byte{0x40, 0, 0, byte(s.SearchNumber >> 8), byte(s.SearchNumber)}
	data = append(data, EncodeVectors(s.locate...)...)
	if extra != nil {
		data = append(data, extra.Encode()...)
	}
	return GDS{Key: KeyLocate, Data: data}.Encode()
}
