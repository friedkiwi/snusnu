// Package dlur encodes the flows of a dependent LU requester (DLUR) with
// its dependent LU server (DLUS): the SSCP-PU and SSCP-LU PIUs the
// CPSVRMGR pipe carries in FID2 Encapsulation (X'1500') GDS variables,
// and the control vectors that travel with them.
//
// References: SNA Formats GA27-3136-20 13.3.2.12 (X'1500'), 9.2.1.2
// (parsing rule LT), 9.3.2.79 (DLUR/S Capabilities), 9.3.2.72 (TG
// Descriptor, DLC type INTPU), 3.2 (XID format 0), 6.3.111 (REQACTPU);
// Subarea to APPN Migration: HPR and DLUR Implementation SG24-5204 B.1.7
// (a REQACTPU from a DLUR to VTAM).
package dlur

import (
	"encoding/binary"
	"errors"
	"fmt"
	"strconv"

	"github.com/friedkiwi/snusnu/sna/appn"
)

// ErrFormat reports a malformed DLUR flow.
var ErrFormat = errors.New("malformed DLUR flow")

// Mode and COS of the CPSVRMGR pipe.
const (
	PipeMode = "CPSVRMGR"
	PipeCOS  = "SNASVCMG"
)

// TPReceiveEncap is the transaction program each X'1500' variable is sent
// to: one basic conversation per PIU.
var TPReceiveEncap = []byte{0x22, 0xf0, 0xf0, 0xf6}

// KeyEncap is the GDS key of the FID2 Encapsulation variable.
const KeyEncap = 0x1500

// Control vector keys a X'1500' variable carries.
const (
	CVNetworkName  = 0x0e
	CVAssignLU     = 0x30
	CVTGDescriptor = 0x46
	CVCapabilities = 0x51
	CVFQPCID       = 0x60
	CVXIDImage     = 0x81
)

// Network name types (byte 2 of CV X'0E').
const (
	NamePU = 0xf1
	NameLU = 0xf3
	NameCP = 0xf4
)

// Vector is one control vector of a X'1500' variable.
type Vector struct {
	Key  byte
	Data []byte
}

// Encap is one FID2 Encapsulation (X'1500') GDS variable.
type Encap struct {
	PIU     []byte
	Vectors []Vector
}

// Vector returns the first vector with key, if any.
func (e Encap) Vector(key byte) (Vector, bool) {
	for _, v := range e.Vectors {
		if v.Key == key {
			return v, true
		}
	}
	return Vector{}, false
}

// Marshal returns the GDS variable, its length and key included. The
// vectors follow parsing rule LT: each length counts its two-byte header.
func (e Encap) Marshal() ([]byte, error) {
	if len(e.PIU) < 9 || len(e.PIU)+2 > 0xffff {
		return nil, fmt.Errorf("%w: PIU of %d bytes", ErrFormat, len(e.PIU))
	}
	out := []byte{0, 0, 0x15, 0x00, 0, 0}
	binary.BigEndian.PutUint16(out[4:], uint16(len(e.PIU)+2))
	out = append(out, e.PIU...)
	for _, v := range e.Vectors {
		if len(v.Data)+2 > 0xff {
			return nil, fmt.Errorf("%w: vector X'%02X' of %d bytes", ErrFormat, v.Key, len(v.Data))
		}
		out = append(out, byte(len(v.Data)+2), v.Key)
		out = append(out, v.Data...)
	}
	if len(out) > 0xffff {
		return nil, fmt.Errorf("%w: X'1500' of %d bytes", ErrFormat, len(out))
	}
	binary.BigEndian.PutUint16(out, uint16(len(out)))
	return out, nil
}

// Parse reads the data of a X'1500' variable (after its length and key).
func Parse(data []byte) (Encap, error) {
	if len(data) < 2 {
		return Encap{}, fmt.Errorf("%w: no PIU length", ErrFormat)
	}
	n := int(binary.BigEndian.Uint16(data))
	if n < 2+9 || n > len(data) {
		return Encap{}, fmt.Errorf("%w: PIU length %d of %d", ErrFormat, n, len(data))
	}
	e := Encap{PIU: append([]byte(nil), data[2:n]...)}
	rest := data[n:]
	for len(rest) != 0 {
		if len(rest) < 2 || int(rest[0]) < 2 || int(rest[0]) > len(rest) {
			return Encap{}, fmt.Errorf("%w: control vector", ErrFormat)
		}
		e.Vectors = append(e.Vectors, Vector{Key: rest[1], Data: append([]byte(nil), rest[2:rest[0]]...)})
		rest = rest[rest[0]:]
	}
	return e, nil
}

// ParseAll reads the X'1500' variables of a conversation's records; other
// GDS variables are an error.
func ParseAll(records []byte) ([]Encap, error) {
	gs, err := appn.ParseGDS(records)
	if err != nil {
		return nil, err
	}
	var out []Encap
	for _, g := range gs {
		if g.Key != KeyEncap {
			return nil, fmt.Errorf("%w: GDS X'%04X' on the pipe", ErrFormat, g.Key)
		}
		e, err := Parse(g.Data)
		if err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, nil
}

// PIU is a FID2 PIU on a DLUR-served session. LocalAddr is the PU's or
// LU's local address (the LFSID's DAF'/OAF' byte): 0 for the PU, the LU's
// LOCADDR for an LU. Toward the SSCP it is the origin (OAF'); from the
// SSCP the destination (DAF').
type PIU struct {
	Expedited bool
	ToSSCP    bool
	LocalAddr byte
	SNF       uint16
	RH        [3]byte
	RU        []byte
}

// Marshal returns the PIU: a six-byte FID2 TH (whole BIU, ODAI 0), the RH
// and the RU.
func (p PIU) Marshal() []byte {
	th0 := byte(0x2c)
	if p.Expedited {
		th0 |= 1
	}
	daf, oaf := p.LocalAddr, byte(0)
	if p.ToSSCP {
		daf, oaf = 0, p.LocalAddr
	}
	out := []byte{th0, 0, daf, oaf, byte(p.SNF >> 8), byte(p.SNF), p.RH[0], p.RH[1], p.RH[2]}
	return append(out, p.RU...)
}

// ParsePIU reads a FID2 PIU of a X'1500' variable from the SSCP.
func ParsePIU(b []byte) (PIU, error) {
	if len(b) < 9 || b[0]&0xf0 != 0x20 {
		return PIU{}, fmt.Errorf("%w: FID2 PIU", ErrFormat)
	}
	return PIU{Expedited: b[0]&1 != 0, LocalAddr: b[2], SNF: binary.BigEndian.Uint16(b[4:6]),
		RH: [3]byte{b[6], b[7], b[8]}, RU: append([]byte(nil), b[9:]...)}, nil
}

// Response reports whether the PIU is a response, and its sense data when
// negative.
func (p PIU) Response() (rsp, negative bool, sense uint32) {
	rsp = p.RH[0]&0x80 != 0
	negative = rsp && p.RH[1]&0x10 != 0
	if negative && p.RH[0]&0x04 != 0 && len(p.RU) >= 4 {
		sense = binary.BigEndian.Uint32(p.RU)
	}
	return rsp, negative, sense
}

// RU names of the requests and responses a DLUR sees.
func (p PIU) Describe() string {
	rsp, negative, sense := p.Response()
	ru := p.RU
	if negative && p.RH[0]&0x04 != 0 {
		ru = ru[min(4, len(ru)):]
	}
	name := "RU"
	switch {
	case len(ru) >= 3 && ru[0] == 0x41 && ru[1] == 0x02 && ru[2] == 0x3e:
		name = "REQACTPU"
	case len(ru) >= 3 && ru[0] == 0x41 && ru[1] == 0x02 && ru[2] == 0x3f:
		name = "REQDACTPU"
	case len(ru) >= 3 && ru[0] == 0x81 && ru[1] == 0x06 && ru[2] == 0x20:
		name = "NOTIFY"
	case len(ru) >= 1 && ru[0] == 0x11:
		name = "ACTPU"
	case len(ru) >= 1 && ru[0] == 0x12:
		name = "DACTPU"
	case len(ru) >= 1 && ru[0] == 0x0d:
		name = "ACTLU"
	case len(ru) >= 1 && ru[0] == 0x0e:
		name = "DACTLU"
	}
	switch {
	case negative:
		return fmt.Sprintf("-RSP(%s) sense %08X", name, sense)
	case rsp:
		return "+RSP(" + name + ")"
	}
	return name
}

// RHRequestFMD is the RH of a single-RU FMD request asking for a definite
// response (RQ FMD FI OIC RQD1), as REQACTPU flows.
var RHRequestFMD = [3]byte{0x0b, 0x80, 0x00}

// RHResponseSC is the RH of a positive single-RU session-control response
// (+RSP SC FI OIC RQD1), as RSP(ACTPU) and RSP(ACTLU) flow.
var RHResponseSC = [3]byte{0xeb, 0x80, 0x00}

// ReqActPU is a REQACTPU RU for an internal PU (format X'1').
func ReqActPU() []byte { return []byte{0x41, 0x02, 0x3e, 0, 0, 0x10} }

// Capabilities is the data of CV X'51' from a DLUR: release 1, the node
// type (end node or network node), no flow reduction and no optional
// support.
func Capabilities(endNode bool) []byte {
	nodeType := byte(0)
	if endNode {
		nodeType = 1
	}
	return []byte{1, nodeType, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}
}

// PeerCapabilities is CV X'51' as received.
type PeerCapabilities struct {
	Level   byte
	EndNode bool
	DLUS    bool
	Support byte
}

// ParseCapabilities reads the data of CV X'51'.
func ParseCapabilities(data []byte) (PeerCapabilities, error) {
	if len(data) < 8 {
		return PeerCapabilities{}, fmt.Errorf("%w: CV X'51'", ErrFormat)
	}
	return PeerCapabilities{Level: data[0], EndNode: data[1] == 1, DLUS: data[2] == 1, Support: data[7]}, nil
}

// NetworkName is the data of CV X'0E': a name type and the name.
func NetworkName(nameType byte, name string) ([]byte, error) {
	n, err := appn.EncodeName(name)
	if err != nil {
		return nil, err
	}
	return append([]byte{nameType}, n...), nil
}

// XIDImage is the data of CV X'81' for an internal PU: the XID format 0
// I-field of a T2.0 node with nodeID (block number and ID number), with
// byte 1 the length as SG24-5204 shows a DLUR sending it.
func XIDImage(nodeID uint32) []byte {
	return []byte{0x02, 0x06, byte(nodeID >> 24), byte(nodeID >> 16), byte(nodeID >> 8), byte(nodeID)}
}

// TGDescriptor is the data of CV X'46' naming an internal PU: a DLC
// Signaling Type subfield INTPU and the PU's ID block/ID number (LT
// subfields X'91' and X'92').
func TGDescriptor(nodeID uint32) []byte {
	return []byte{7, 0x91, 0xc9, 0xd5, 0xe3, 0xd7, 0xe4, // INTPU
		6, 0x92, byte(nodeID >> 24), byte(nodeID >> 16), byte(nodeID >> 8), byte(nodeID)}
}

// FQPCID is the data of CV X'60': the PCID and the network-qualified name
// of the CP that made it.
func FQPCID(pcid [8]byte, cp string) ([]byte, error) {
	n, err := appn.EncodeName(cp)
	if err != nil {
		return nil, err
	}
	out := append(pcid[:], byte(len(n)))
	return append(out, n...), nil
}

// ParseNodeID reads a node ID written as eight hex digits (IDBLK and
// IDNUM, for example 05DE0001). The block number may be neither all
// zeros nor all ones.
func ParseNodeID(s string) (uint32, error) {
	if len(s) != 8 {
		return 0, fmt.Errorf("node ID %q: want eight hex digits", s)
	}
	v, err := strconv.ParseUint(s, 16, 32)
	if err != nil {
		return 0, fmt.Errorf("node ID %q: %w", s, err)
	}
	if block := v >> 20; block == 0 || block == 0xfff {
		return 0, fmt.Errorf("node ID %q: block number %03X is reserved", s, block)
	}
	return uint32(v), nil
}

// RequestActivation is the first flow of a pipe: a REQACTPU for the
// internal PU nodeID, with the DLUR's capabilities, the PU's name (when
// set), its XID image and TG descriptor, and the FQPCID the DLUR minted
// for the SSCP-PU session.
func RequestActivation(nodeID uint32, puName string, endNode bool, pcid [8]byte, dlurCP string) (Encap, error) {
	fq, err := FQPCID(pcid, dlurCP)
	if err != nil {
		return Encap{}, err
	}
	e := Encap{PIU: PIU{ToSSCP: true, RH: RHRequestFMD, RU: ReqActPU()}.Marshal()}
	e.Vectors = append(e.Vectors, Vector{Key: CVCapabilities, Data: Capabilities(endNode)})
	if puName != "" {
		name, err := NetworkName(NamePU, puName)
		if err != nil {
			return Encap{}, err
		}
		e.Vectors = append(e.Vectors, Vector{Key: CVNetworkName, Data: name})
	}
	e.Vectors = append(e.Vectors,
		Vector{Key: CVXIDImage, Data: XIDImage(nodeID)},
		Vector{Key: CVTGDescriptor, Data: TGDescriptor(nodeID)},
		Vector{Key: CVFQPCID, Data: fq})
	return e, nil
}

// Attach is the FMH-5 a DLUR sends with each X'1500' variable, as
// SG24-5204 B.1.7 shows one: a basic conversation without
// synchronization or access security, to TP X'22F0F0F6', with the
// logical-unit-of-work identifier of the DLUR's CP (its instance and
// sequence number) and a conversation correlator (GA27-3136-20 11.1.5).
func Attach(dlurCP string, instance [6]byte, sequence uint16, correlator [8]byte) ([]byte, error) {
	cp, err := appn.EncodeName(dlurCP)
	if err != nil || len(cp) > 17 {
		return nil, fmt.Errorf("%w: DLUR CP name %q", ErrFormat, dlurCP)
	}
	f := []byte{0, 0x05, 0x02, 0xff, 0x00, 0x03, 0xd0, 0x00, 0x00, byte(len(TPReceiveEncap))}
	f = append(f, TPReceiveEncap...)
	f = append(f, 0) // no access security
	f = append(f, byte(1+len(cp)+8), byte(len(cp)))
	f = append(f, cp...)
	f = append(f, instance[:]...)
	f = append(f, byte(sequence>>8), byte(sequence))
	f = append(f, 8)
	f = append(f, correlator[:]...)
	f[0] = byte(len(f))
	return f, nil
}
