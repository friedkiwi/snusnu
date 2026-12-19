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

// ParseSearch reads the GDS variables of one Locate search request,
// leaving names as they came.
func ParseSearch(gs []GDS) (*Search, error) {
	return ParseSearchFor(gs, "")
}

// ParseSearchFor reads a search request received by a node in network
// netID, qualifying the names that omit their network ID: the target
// (Find X'82') and an Associated Resource Entry (X'3C') name one in the
// receiver's network, a Directory Entry (X'3D') one in that of the X'3C'
// before it, or else the receiver's (GA27-3136-20 13.3.2.15, 9.3.2.62,
// 9.3.2.63). An empty netID leaves names as they came.
func ParseSearchFor(gs []GDS, netID string) (*Search, error) {
	var s Search
	var located, found bool
	q := hierarchy{receiver: netID}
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
					s.Target.Name = Qualify(s.Target.Name, netID)
					found = true
				case 0x3c, 0x3d:
					r, err := parseResource(v.Data)
					if err != nil {
						return nil, err
					}
					s.Origin = append(s.Origin, q.qualify(v.Key, r))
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

// Qualify returns name with netID as its network ID when it has none; an
// empty netID leaves it as it is.
func Qualify(name, netID string) string {
	if netID == "" || name == "" || strings.Contains(name, ".") {
		return name
	}
	return netID + "." + name
}

// netIDOf is the network ID of a qualified name, or "".
func netIDOf(name string) string {
	id, _, ok := strings.Cut(name, ".")
	if !ok {
		return ""
	}
	return id
}

// hierarchy qualifies a resource hierarchy's X'3C' and X'3D' names in
// order (GA27-3136-20 9.3.2.62, 9.3.2.63).
type hierarchy struct {
	receiver string
	above    string // network ID of the last X'3C'
}

func (h *hierarchy) qualify(key byte, r Resource) Resource {
	if key == 0x3c {
		r.Name = Qualify(r.Name, h.receiver)
		h.above = netIDOf(r.Name)
		return r
	}
	netID := h.above
	if netID == "" {
		netID = h.receiver
	}
	r.Name = Qualify(r.Name, netID)
	return r
}

// qualifyRoute qualifies the partner names of a route's hops that omit
// their network ID: a hop's partner is in the network of the node the TG
// leaves, the route's origin (in network netID) for the first hop
// (GA27-3136-20 9.3.2.72, TG Identifier bytes 4-m).
func qualifyRoute(hops []TG, netID string) {
	if netID == "" {
		return
	}
	for i := range hops {
		hops[i].Partner = Qualify(hops[i].Partner, netID)
		netID = netIDOf(hops[i].Partner)
	}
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
//
// A TG read from a TG Descriptor (X'46') vector keeps the vector as
// received when it carries more than its number, partner name and flags
// (other subfields such as Real Partner CP Name X'83', Composite Route
// Selection X'85', TG Identifier Extension X'88' or DLC signalling X'91',
// or TG Identifier bytes past the flags), and the vector is forwarded in
// its entirety (GA27-3136-20 9.3.2.72). Two TGs are equal when their
// descriptors are.
type TG struct {
	Number  byte
	Partner string
	Flags   byte
	// raw is the X'46' vector as received, header included, when it is
	// not the one descriptor builds from Number, Partner and Flags.
	raw string
}

// TG Identifier flags: HPR is supported over the TG, and so is the RTP
// tower. A TG without HPR has neither.
const (
	TGFlagHPR byte = 0x20
	TGFlagRTP byte = 0x01
)

// descriptor is the TG Descriptor (X'46') control vector: the one the TG
// was read from, or, for a TG built here (or one whose number, partner or
// flags were changed since), one with just its TG Identifier (X'80')
// subfield (GA27-3136-20 9.3.2.72).
func (t TG) descriptor() (Vector, error) {
	if t.raw != "" {
		v := Vector{Key: 0x46, Data: []byte(t.raw[2:])}
		// A partner name qualified since (qualifyRoute) is the same name.
		if got, _, err := parseTGFields(v); err == nil && got.Number == t.Number && got.Flags == t.Flags &&
			(got.Partner == t.Partner || !strings.Contains(got.Partner, ".") && strings.HasSuffix(t.Partner, "."+got.Partner)) {
			return v, nil
		}
	}
	return t.minimalDescriptor()
}

func (t TG) minimalDescriptor() (Vector, error) {
	name, err := EncodeName(t.Partner)
	if err != nil {
		return Vector{}, err
	}
	id := append([]byte{t.Number, byte(len(name))}, name...)
	id = append(id, t.Flags)
	return Vector{Key: 0x46, Data: Vector{Key: 0x80, Data: id}.Encode()}, nil
}

// parseTG reads a TG Descriptor (X'46') vector. The TG Identifier (X'80')
// subfield gives the number, partner and flags; it is absent only in a
// FID2 Encapsulation or beside a Node-Specific TG Identifier, and then the
// TG has no number. A Real Partner CP Name (X'83') subfield is used in
// preference to the X'80' partner name (GA27-3136-20 9.3.2.72).
func parseTG(v Vector) (TG, error) {
	tg, plain, err := parseTGFields(v)
	if err != nil {
		return TG{}, err
	}
	if plain {
		if min, err := tg.minimalDescriptor(); err == nil && string(min.Encode()) == string(v.Encode()) {
			return tg, nil
		}
	}
	tg.raw = string(v.Encode())
	return tg, nil
}

// parseTGFields returns the TG a descriptor names; plain is false when
// it cannot be rebuilt from the TG: no X'80', a partner name without its
// network ID, or a X'83' that changes the partner.
func parseTGFields(v Vector) (tg TG, plain bool, err error) {
	subs, err := ParseVectors(v.Data)
	if err != nil {
		return TG{}, false, err
	}
	plain = true
	if id, ok := find(subs, 0x80); ok {
		// Bytes 2-m+1 are required; a subarea number may follow.
		if len(id.Data) < 3 || len(id.Data) < 2+int(id.Data[1])+1 {
			return TG{}, false, fmt.Errorf("%w: TG identifier", ErrFormat)
		}
		name, err := DecodeName(id.Data[2 : 2+int(id.Data[1])])
		if err != nil {
			return TG{}, false, err
		}
		tg = TG{Number: id.Data[0], Partner: name, Flags: id.Data[2+int(id.Data[1])]}
		// A partner without its network ID is kept as sent when the
		// route is forwarded, though qualified for the caller.
		plain = strings.Contains(name, ".")
	} else {
		plain = false
	}
	if rp, ok := find(subs, 0x83); ok {
		if len(rp.Data) < 2 || len(rp.Data) < 1+int(rp.Data[0]) {
			return TG{}, false, fmt.Errorf("%w: real partner CP name", ErrFormat)
		}
		name, err := DecodeName(rp.Data[1 : 1+int(rp.Data[0])])
		if err != nil {
			return TG{}, false, err
		}
		tg.Partner = name
		plain = false
	}
	return tg, plain, nil
}

// RouteSelection is the Route Selection (X'2B') control vector of a route
// over hops, its current hop count zero. A hop read from a TG Descriptor
// keeps that descriptor.
func RouteSelection(hops ...TG) (Vector, error) {
	data := []byte{byte(len(hops)), 0}
	for _, h := range hops {
		v, err := h.descriptor()
		if err != nil {
			return Vector{}, err
		}
		data = append(data, v.Encode()...)
	}
	if len(data) > 253 {
		return Vector{}, fmt.Errorf("%w: route selection too long", ErrFormat)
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
// in its CD-Initiate endpoint TG vectors, if any. A partner name without a
// network ID is in the network of the origin's CP (its X'3C' ENCP entry).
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
		tg, err := parseTG(v)
		if err != nil {
			continue
		}
		tg.Partner = Qualify(tg.Partner, s.originNetID())
		if tg.Partner == server {
			return tg, true
		}
	}
	return TG{}, false
}

// originNetID is the network ID of the search's origin CP, the last CP
// its Find names (after the origin's server), if qualified.
func (s *Search) originNetID() string {
	id := ""
	for _, r := range s.Origin {
		if r.Type == ResourceENCP || r.Type == ResourceNNCP {
			id = netIDOf(r.Name)
		}
	}
	return id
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
// RU information for a GDS variable, the identifier X'12C4' (Locate), the
// origin name and an empty related resource. The identifier is the
// Locate's even for a search with a CD-Initiate: a resource not located
// is a directory services failure, X'12C5' marks a session services one,
// which goes with a Found and a CD-Initiate (SC30-3422 2.8.7.12, SV40-0128
// 2.3.1.1). OS/400 V5R4 rejects a shorter vector that stops inside the
// extended sense information with UNBIND sense X'08953500' and ends its
// CP-CP sessions.
func (s *Search) NotFound(sense uint32, origin string) []byte {
	id := KeyLocate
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
