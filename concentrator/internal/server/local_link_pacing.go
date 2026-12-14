package server

import "github.com/friedkiwi/snusnu/sna/lu62"

// Pacing on a native link. A session machine grants its partner's windows
// with plain isolated pacing responses (RH 83 01 00, no RU), the form a
// SESSION_V1 pacing credit becomes; a router's LLC carrier turns those into
// what its partner needs (sna_router session_pacing.rs). On a native link
// SVC is that carrier, so linkPacing does the same for the end node:
//
//   - When the BIND exchange selected adaptive pacing (byte 9 bit 0 in
//     both BIND RUs), each grant for a request the node paced becomes a
//     solicited IPM on the expedited flow, RU X'00' and the next window;
//     grants with nothing owed are dropped. Otherwise the IPR goes as is.
//   - The node's unsolicited IPM is answered at once with a reset
//     acknowledgement and its reset acknowledgements are dropped: the
//     session machines pace with the BIND's windows and never see them.
//
// The IPM RU: byte 0 bits 0-1 the type (00 solicited, 01 unsolicited, 10
// reset acknowledgement), bytes 1-2 the next window in bits 1-15.
type linkPacing struct {
	bindRU   []byte // the BIND request's RU until its response
	adaptive bool
	window   uint16 // the node's send window, granted in each IPM
	owed     int    // paced requests from the node not yet granted
}

const (
	ipmSolicited   = 0x00
	ipmUnsolicited = 0x40
	ipmResetAck    = 0x80
	ipmTypeMask    = 0xc0

	// linkAdaptiveWindow is granted when the BIND leaves the window to the
	// receiver (zero under adaptive pacing). OS/400 grants 3 there; SVC
	// queues for its splices, so it can take more.
	linkAdaptiveWindow = 7
)

// observeBind records a BIND request (either direction) and computes the
// session's pacing from its response. nodePrimary: the node sent the BIND.
func (p *linkPacing) observeBind(u lu62.Unit, nodePrimary bool) {
	switch {
	case u.IsBindRequest():
		p.bindRU = append([]byte(nil), u.RU...)
		p.adaptive, p.owed = false, 0
	case u.IsBindResponse() && !u.Negative():
		req, rsp := p.bindRU, u.RU
		p.bindRU = nil
		if len(req) < 14 || len(rsp) < 14 {
			return
		}
		p.adaptive = req[9]&0x80 != 0 && rsp[9]&0x80 != 0
		// Bytes 8 and 12 bits 2-7: the secondary's and the primary's send
		// windows, as the response sets them.
		w := rsp[8]
		if nodePrimary {
			w = rsp[12]
		}
		p.window = uint16(w & 0x3f)
		if p.window == 0 {
			p.window = linkAdaptiveWindow
		}
	}
}

// fromNode classifies a unit from the node. deliver is false for units the
// link answers itself; reply, when set, goes back to the node.
func (p *linkPacing) fromNode(u lu62.Unit) (deliver bool, reply *lu62.Unit) {
	if u.IsPacingResponse() {
		if !p.adaptive || len(u.RU) != 3 {
			return true, nil
		}
		switch u.RU[0] & ipmTypeMask {
		case ipmUnsolicited:
			ack := linkIPM(ipmResetAck, uint16(u.RU[1]&0x7f)<<8|uint16(u.RU[2]))
			return false, &ack
		case ipmResetAck:
			return false, nil
		}
		return true, nil
	}
	if !u.Expedited && u.IsRequest() && u.RH[1]&0x01 != 0 {
		p.owed++
	}
	return true, nil
}

// toNode turns a session machine's unit for the node into what goes on the
// link; ok is false when it is dropped.
func (p *linkPacing) toNode(u lu62.Unit) (out lu62.Unit, ok bool) {
	if !u.IsPacingResponse() || len(u.RU) != 0 {
		return u, true
	}
	if !p.adaptive {
		if p.owed > 0 {
			p.owed--
		}
		return u, true
	}
	if p.owed == 0 {
		return lu62.Unit{}, false
	}
	p.owed--
	return linkIPM(ipmSolicited, p.window), true
}

func linkIPM(kind byte, window uint16) lu62.Unit {
	window &= 0x7fff
	return lu62.Unit{Expedited: true, RH: [3]byte{0x83, 0x01, 0}, RU: []byte{kind, byte(window >> 8), byte(window)}}
}
