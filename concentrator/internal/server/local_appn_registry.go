package server

import (
	"log"
	"sort"
	"strings"

	wire "github.com/friedkiwi/snusnu/concentrator/internal/wire/routesv1"
	"github.com/friedkiwi/snusnu/sna"
	"github.com/friedkiwi/snusnu/sna/appn"
)

// The LUs an end node registers with SVC on its CP-CP session join the
// directory as LUs of its CP. The concentrator keeps them here, per CP
// server, and sends each router the LUs of the end nodes behind it
// (RegisteredLuSnapshot); the router publishes them as routes of the CP's
// attachment, so Locate finds them, other routers see them, and a BIND for
// one is a circuit open the router accepts. An end node on a native link to
// SVC needs no route: SVC binds its LUs on that link.
//
// Locks: regMu comes after an APPN owner's mu and is never held while
// taking another lock of the APPN service, the printers or a router.

// Bounds on registered LUs.
const (
	maxRegisteredPerCP     = 256
	maxRegisteredPerRouter = 2048
)

// appnRegistration is one CP server's registered LUs.
type appnRegistration struct {
	guest LocalPeer // the end node's router, owner and verified CP
	epoch string    // the router connection the CP-CP session runs on
	cp    string    // NETID.CP
	lus   map[string]bool
}

// registeredSent is what a router last got.
type registeredSent struct {
	epoch     string
	revision  uint64
	signature string
	delivered bool // false: the last snapshot was not sent, retry it
}

// registration applies one Register or Delete variable from the end node of
// CP server c. It counts only when the CP-CP session's BIND named the
// guest's verified CP, and only for LUs in that CP's NETID. A Register
// adds LUs; a Delete removes the LUs it names, or all of them when it names
// the end node's own CP (an ENCP entry's LUs are subordinate to it,
// GA27-3136-20 13.3.2.8). Call it with c's owner locked: once the CP-CP
// session or the server has ended, nothing more is registered, since its
// registrations were already withdrawn.
func (s *appnService) registration(c *cpServer, r appn.Registration) {
	o := c.owner
	if r.Reply {
		c.logf("registration reply from the end node ignored")
		return
	}
	if c.unbound || o.k.ended {
		c.logf("registration ignored: the CP-CP session has ended")
		return
	}
	if c.guestCP != c.guest.NetID+"."+c.guest.CP || c.guestRoute == nil {
		c.logf("registration ignored: the CP-CP session does not name the verified CP %s.%s", c.guest.NetID, c.guest.CP)
		return
	}
	epoch, ok := uuidString(c.guestRoute.Epoch)
	if !ok {
		return
	}
	var names []string
	all := false
	for _, res := range r.Resources {
		if r.Delete && res.Type == appn.ResourceENCP && qualify(res.Name, c.guest.NetID) == c.guestCP {
			all = true
			continue
		}
		name, ok := registeredName(res, c.guest.NetID)
		if !ok {
			c.logf("registration of %s (type %04X) ignored: not an LU in NETID %s", res.Name, res.Type, c.guest.NetID)
			continue
		}
		names = append(names, name)
	}
	s.regMu.Lock()
	reg := s.registrations[o]
	if reg == nil {
		if r.Delete {
			s.regMu.Unlock()
			return
		}
		reg = &appnRegistration{guest: c.guest, epoch: epoch, cp: c.guestCP, lus: map[string]bool{}}
		s.registrations[o] = reg
	}
	if all {
		clear(reg.lus)
	}
	for _, name := range names {
		switch {
		case r.Delete:
			delete(reg.lus, name)
		case !reg.lus[name] && len(reg.lus) >= maxRegisteredPerCP:
			c.logf("registration of %s ignored: %d LUs registered", name, maxRegisteredPerCP)
		default:
			reg.lus[name] = true
		}
	}
	s.regMu.Unlock()
	s.publishRegistered(c.guest.RouterID)
}

// qualify network-qualifies name in netID.
func qualify(name, netID string) string {
	if strings.Contains(name, ".") {
		return name
	}
	return netID + "." + name
}

// registeredName is the network-qualified name of an LU entry in netID.
func registeredName(res appn.Resource, netID string) (string, bool) {
	if res.Type != appn.ResourceLU {
		return "", false
	}
	net, name, qualified := strings.Cut(res.Name, ".")
	if !qualified {
		net, name = netID, res.Name
	}
	if net != netID || !(sna.Peer{Principal: "-", NetID: net, CP: name, LU: name}).Valid() {
		return "", false
	}
	return net + "." + name, true
}

// forgetRegistrations withdraws the LUs of CP server o, whose CP-CP session
// ended.
func (s *appnService) forgetRegistrations(o *appnOwner) {
	s.regMu.Lock()
	reg := s.registrations[o]
	delete(s.registrations, o)
	s.regMu.Unlock()
	if reg != nil {
		s.publishRegistered(reg.guest.RouterID)
	}
}

// publishRegistered sends router routerID the LUs registered behind it, when
// they changed since the last snapshot on its current connection. regMu
// orders the snapshots: each finds the router's connection under it, so a
// late call for a replaced connection cannot overwrite what its successor
// was sent, and revisions only grow on one connection.
func (s *appnService) publishRegistered(routerID string) {
	s.regMu.Lock()
	defer s.regMu.Unlock()
	rs := s.hub.session(routerID)
	if rs == nil || rs.local || rs.closed.Load() {
		// Its next connection starts afresh.
		delete(s.regSent, routerID)
		return
	}
	byCP := map[string]map[string]bool{}
	total := 0
	for _, reg := range s.registrations {
		if reg.guest.RouterID != routerID || reg.epoch != rs.epoch {
			continue
		}
		for lu := range reg.lus {
			if total >= maxRegisteredPerRouter {
				break
			}
			if byCP[reg.cp] == nil {
				byCP[reg.cp] = map[string]bool{}
			}
			if !byCP[reg.cp][lu] {
				byCP[reg.cp][lu] = true
				total++
			}
		}
	}
	cps := make([]string, 0, len(byCP))
	for cp := range byCP {
		cps = append(cps, cp)
	}
	sort.Strings(cps)
	snapshot := &wire.RegisteredLuSnapshot{RecipientEpoch: uuidBytes(rs.epoch)}
	var signature strings.Builder
	for _, cp := range cps {
		lus := make([]string, 0, len(byCP[cp]))
		for lu := range byCP[cp] {
			lus = append(lus, lu)
		}
		sort.Strings(lus)
		entry := &wire.RegisteredLus{HostingCp: wireName(cp)}
		for _, lu := range lus {
			entry.Lus = append(entry.Lus, wireName(lu))
		}
		snapshot.ControlPoints = append(snapshot.ControlPoints, entry)
		signature.WriteString(cp + "=" + strings.Join(lus, ",") + ";")
	}
	sent, known := s.regSent[routerID]
	if known && sent.epoch == rs.epoch && sent.delivered && sent.signature == signature.String() {
		return
	}
	if !known || sent.epoch != rs.epoch {
		sent = registeredSent{epoch: rs.epoch, delivered: true}
		if len(cps) == 0 {
			// The connection never got a registration: nothing to withdraw.
			s.regSent[routerID] = sent
			return
		}
	}
	// The revision grows even when the send fails, so a retry is never
	// mistaken for a snapshot the router already has.
	sent.revision++
	sent.signature = signature.String()
	snapshot.Revision = sent.revision
	sent.delivered = s.hub.send(rs, &wire.WsEnvelope{Body: &wire.WsEnvelope_RegisteredLus{RegisteredLus: snapshot}}, "", 0)
	s.regSent[routerID] = sent
	if !sent.delivered {
		log.Printf("APPN: router %s: registered LU snapshot %d not sent", routerID, sent.revision)
		return
	}
	log.Printf("APPN: router %s: registered LUs revision %d: %s", routerID, sent.revision, map[bool]string{true: "none", false: signature.String()}[len(cps) == 0])
}

func wireName(qualified string) *wire.SnaName {
	net, name, _ := strings.Cut(qualified, ".")
	return &wire.SnaName{Netid: net, Name: name}
}

// registeredOnLink finds lu among the LUs registered by an end node whose
// owner userID may reach and that has a native link to SVC: SVC binds it on
// that link, with no route.
func (s *appnService) registeredOnLink(userID, lu string) (appnDestination, bool) {
	if s.printers == nil {
		return appnDestination{}, false
	}
	var candidates []*appnRegistration
	s.regMu.Lock()
	for _, reg := range s.registrations {
		if reg.lus[lu] {
			candidates = append(candidates, &appnRegistration{guest: reg.guest, epoch: reg.epoch, cp: reg.cp})
		}
	}
	s.regMu.Unlock()
	for _, reg := range candidates {
		rs := s.hub.session(reg.guest.RouterID)
		if rs == nil || rs.epoch != reg.epoch || rs.closed.Load() || !s.hub.current(rs) || !s.hub.actorAllowed(userID, rs) {
			continue
		}
		if s.printers.linkFor(reg.guest) == nil {
			continue
		}
		peer := reg.guest
		_, peer.LU, _ = strings.Cut(lu, ".")
		return appnDestination{ownerCP: reg.cp, peer: peer, native: true}, true
	}
	return appnDestination{}, false
}
