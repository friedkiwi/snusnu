package server

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"strings"
	"sync"
	"time"

	wire "github.com/friedkiwi/snusnu/concentrator/internal/wire/routesv1"
	"github.com/friedkiwi/snusnu/sna/appn"
	"github.com/friedkiwi/snusnu/sna/lu62"
	"google.golang.org/protobuf/proto"
)

// A guest that is an APPN network node is served the other way round. An
// OS/400 network node treats a network node in another NETID as an end
// node and searches it only for its own NETID; it is a peripheral border
// node (SV40-0128 3.1.1). So the router presents SVC to such a guest as an
// end node (its XID3 says network node: the route's network_node flag),
// and SVC becomes the end node client of the guest's network node: SVC
// binds its CPSVCMG session first and sends end node CP capabilities that
// ask to be searched for LUs (ENCP search control); the network node binds
// its own session after that. The network node then sends SVC Locate
// searches for LUs it does not know, which SVC answers from the directory
// of the guest's owner as the LUs' end node, and SVC may search the
// network node for LUs behind it.
//
// As on the end nodes' CP-CP sessions (cpServer), each CP sends only on
// the session it bound: SVC sends its searches and its replies on SVC's
// session, and receives the network node's on the network node's.

// clientRetry is how long SVC waits before it starts a CP-CP client again
// for the same network node.
const clientRetry = 30 * time.Second

// clientSearchTimeout bounds a search SVC sends its network node server.
const clientSearchTimeout = 30 * time.Second

// cpClient is SVC's end node side of the CP-CP session pair with one
// network node guest.
type cpClient struct {
	svc        *appnService
	owner      *appnOwner
	guest      LocalPeer
	nnCP       string
	guestRoute *wire.RouteReference
	hpr        bool // the network node's TG to SVC is HPR with the RTP tower

	out      lu62.Session
	outBind  lu62.Unit
	outHS    *lu62.HalfSession
	outConv  *lu62.Conversation
	bindSent bool
	capsDone bool

	in      lu62.Session
	inHS    *lu62.HalfSession
	inConv  *lu62.Conversation
	inTP    []byte
	records [][]byte

	queue    [][][]byte // Locate requests and replies awaiting SVC's session
	searches map[string]*clientSearch
	unbound  bool
}

// clientSearch is one of SVC's searches waiting for the network node's
// reply.
type clientSearch struct {
	target   string
	deadline time.Time
	done     func(*appn.Reply, error)
}

// clientKey keys a CP-CP client in the service's servers, apart from the
// CP servers of end nodes.
func clientKey(ownerID, cp string) string { return "nn/" + ownerID + "/" + cp }

// startClient starts SVC's CP-CP sessions with the network node guest
// reached on route (the LU route of its CP), or on link when the guest has
// a native link to SVC. It does nothing while one runs, or within
// clientRetry of the last start.
func (s *appnService) startClient(guest LocalPeer, route *wire.RouteReference, hpr bool, link *nativeLink) {
	nnCP := guest.NetID + "." + guest.CP
	key := clientKey(guest.OwnerID, nnCP)
	s.mu.Lock()
	if s.servers[key] != nil || time.Since(s.clientStarts[key]) < clientRetry {
		s.mu.Unlock()
		return
	}
	s.clientStarts[key] = time.Now()
	s.mu.Unlock()
	c := &cpClient{svc: s, guest: guest, nnCP: nnCP, hpr: hpr, searches: make(map[string]*clientSearch)}
	if route != nil {
		c.guestRoute = proto.Clone(route).(*wire.RouteReference)
	}
	label := fmt.Sprintf("APPN CP client owner=%s network node=%s", guest.OwnerID, nnCP)
	o, err := s.newOwner(c, label, key)
	if err != nil {
		log.Printf("%s: %v", label, err)
		return
	}
	c.owner = o
	o.k.openCircuit = c.openCircuit
	if link != nil {
		o.k.linkOpen = func(lu62.Output) *nativeLink { return link }
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	if err := c.openOut(); err != nil {
		log.Printf("%s: %v", label, err)
		o.k.end(err.Error())
		s.settle(o)
		return
	}
	log.Printf("%s: starting CP-CP sessions as an end node", label)
	o.k.deliver(c.take(), nil)
	s.settle(o)
}

// client returns the CP-CP client of ownerID's network node cp, or nil.
func (s *appnService) client(ownerID, cp string) *appnOwner {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.servers[clientKey(ownerID, cp)]
}

// runClients starts the CP-CP clients of the network node guests the live
// routers publish, and binds SVC's session first to the end nodes their
// routers ask it for (startServer), until ctx ends. Each start is rate
// limited; the short tick only keeps an end node's CP-CP sessions from
// waiting after its router reconnects.
func (s *appnService) runClients(ctx context.Context) {
	t := time.NewTicker(time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		for _, g := range s.networkNodeGuests() {
			s.startClient(g.peer, g.ref, g.hpr, s.nativeLinkOf(g.peer))
		}
		for _, g := range s.rebindGuests() {
			s.startServer(g.peer, g.ref, s.nativeLinkOf(g.peer))
		}
	}
}

// nativeLinkOf is guest's native link to SVC, or nil.
func (s *appnService) nativeLinkOf(guest LocalPeer) *nativeLink {
	if s.printers == nil {
		return nil
	}
	return s.printers.linkFor(guest)
}

// cpGuest is a guest CP a live router publishes, with the LU route of the
// CP.
type cpGuest struct {
	peer LocalPeer
	ref  *wire.RouteReference
	rs   *routerSession
	hpr  bool // its TG to SVC is HPR with the RTP tower (EE)
}

// networkNodeGuests lists the CPs the live routers publish as network
// nodes.
func (s *appnService) networkNodeGuests() []cpGuest {
	return s.cpGuests(func(route *wire.RouteExport) bool { return route.NetworkNode })
}

// rebindGuests lists the end nodes whose routers ask SVC to bind their
// CP-CP sessions again (cp_cp_rebind; see startServer).
func (s *appnService) rebindGuests() []cpGuest {
	return s.cpGuests(func(route *wire.RouteExport) bool { return route.CpCpRebind && !route.NetworkNode })
}

// cpGuests lists the CPs the live routers publish whose CP route passes
// want, with the LU route of each CP. A router publishes CPs of its
// owner's NETID only.
func (s *appnService) cpGuests(want func(*wire.RouteExport) bool) []cpGuest {
	var out []cpGuest
	for _, rs := range s.hub.sessions() {
		if rs.local || rs.closed.Load() || !s.hub.current(rs) {
			continue
		}
		rs.mu.Lock()
		if rs.snapshot != nil {
			nodes := make(map[string]bool) // CP: TG to SVC is HPR
			for _, route := range rs.snapshot.Routes {
				if cp := route.GetControlPoint(); cp != nil && want(route) && cp.Netid == rs.allowedNetID {
					nodes[cp.Netid+"."+cp.Name] = route.Hpr
				}
			}
			for _, route := range rs.snapshot.Routes {
				unit := route.GetLogicalUnit()
				if unit.GetLu() == nil || unit.GetHostingCp() == nil || !sourceLUValid(rs, route) || !sourceLUSupports62(route) {
					continue
				}
				cp := unit.HostingCp.Netid + "." + unit.HostingCp.Name
				hpr, ok := nodes[cp]
				if !ok || unit.Lu.Netid+"."+unit.Lu.Name != cp {
					continue
				}
				out = append(out, cpGuest{peer: routePeer(rs, route), rs: rs, hpr: hpr,
					ref: &wire.RouteReference{RouterId: uuidBytes(rs.router.ID), Epoch: uuidBytes(rs.epoch), RouteId: route.Id, RouteGeneration: route.Generation}})
			}
		}
		rs.mu.Unlock()
	}
	return out
}

func (c *cpClient) logf(format string, args ...any) {
	log.Printf(c.owner.label+": "+format, args...)
}

func (c *cpClient) openCircuit(o lu62.Output) (uint64, error) {
	if c.guestRoute == nil {
		return 0, errors.New("no route to the network node")
	}
	routeID := c.svc.hub.localServices.routeIDFor("SVC")
	return c.svc.request(c.owner, func() (uint64, error) {
		return c.svc.hub.localServices.openSession(routeID, c.guestRoute, c.guest, printerSessionAllowance)
	})
}

// openOut builds SVC's CPSVCMG BIND to the network node.
func (c *cpClient) openOut() error {
	var pcid [8]byte
	var instance [7]byte
	_, _ = rand.Read(pcid[:])
	_, _ = rand.Read(instance[:5])
	bind, _, err := lu62.BuildBind(lu62.BindParams{Profile: lu62.ProfileCPSVCMG, PLU: appnServerCP, SLU: c.nnCP, Mode: "CPSVCMG",
		Instance: &instance, PCID: pcid, COS: "CPSVCMG", TPF: 4})
	if err != nil {
		return err
	}
	c.out, c.outBind = lu62.Session{Initiator: lu62.LocalInitiated, Number: 1}, bind
	return nil
}

func (c *cpClient) Receive(session lu62.Session, u lu62.Unit) ([]lu62.Output, error) {
	var err error
	switch {
	case session.Initiator == lu62.PartnerInitiated && u.IsBindRequest():
		return c.bind(session, u)
	case session == c.out && u.IsBindResponse():
		err = c.bound(u)
	case session == c.out && c.outConv != nil:
		err = c.outbound(u)
	case session == c.in && c.inConv != nil:
		err = c.inbound(u)
	default:
		err = fmt.Errorf("unit on unknown CP-CP session %s", session)
	}
	if err != nil {
		return nil, err
	}
	return c.take(), nil
}

// bound starts SVC's session and sends SVC's end node CP capabilities.
func (c *cpClient) bound(u lu62.Unit) error {
	if u.Negative() {
		return fmt.Errorf("network node refused SVC's CPSVCMG BIND: sense %X", u.RU[:min(4, len(u.RU))])
	}
	hs, err := lu62.NewHalfSession(c.out, true, c.outBind, u)
	if err != nil {
		return err
	}
	hs.SetForm(localManagementForm)
	c.outHS = hs
	c.outConv = lu62.NewConversation(hs)
	c.outConv.SetForm(cpSessionForm)
	if err := c.outConv.Attach(appn.Attach(appn.TPCPCapabilities, false)); err != nil {
		return err
	}
	if err := c.outConv.Send(appn.ENCapabilities()); err != nil {
		return err
	}
	c.logf("SVC's CP-CP session bound")
	return c.outConv.Flush(lu62.FlushTurn, false)
}

// outbound takes a unit of SVC's session: the network node's CP
// capabilities, then responses.
func (c *cpClient) outbound(u lu62.Unit) error {
	events, err := c.outConv.Receive(u)
	if err != nil {
		return err
	}
	for _, e := range events {
		switch e.Kind {
		case lu62.EventRecord:
			if !c.capsDone {
				c.records = append(c.records, e.Record)
			}
		case lu62.EventEnd:
			if !c.capsDone {
				if err := c.serverCapabilities(); err != nil {
					return err
				}
				c.capsDone = true
				c.logf("CP capabilities exchanged on SVC's session")
			}
		case lu62.EventConfirm:
			c.outConv.Confirmed(e.Request)
		case lu62.EventUnbound:
			c.unbound = true
		case lu62.EventError, lu62.EventNegative:
			c.logf("network node answered sense %08X on SVC's CP-CP session", e.Sense)
		}
	}
	return c.flushQueue()
}

// serverCapabilities checks the CP capabilities the network node replied
// with on SVC's session.
func (c *cpClient) serverCapabilities() error {
	gs, err := c.collect()
	if err != nil {
		return err
	}
	if len(gs) == 0 {
		return errors.New("empty CP capabilities from the network node")
	}
	if nn, err := appn.ParseCPCapabilities(gs[0]); err != nil || !nn {
		return fmt.Errorf("CP capabilities from an end node or malformed: %v", err)
	}
	return nil
}

func (c *cpClient) collect() ([]appn.GDS, error) {
	var data []byte
	for _, r := range c.records {
		data = append(data, r...)
	}
	c.records = nil
	return appn.ParseGDS(data)
}

// bind accepts the network node's CPSVCMG session.
func (c *cpClient) bind(session lu62.Session, u lu62.Unit) ([]lu62.Output, error) {
	if c.in.Valid() {
		return []lu62.Output{{Session: session, Unit: lu62.NegativeBindResponse(u, 0x08050000)}}, nil
	}
	rsp, err := lu62.CPSessionResponse(u, appnServerCP)
	if err != nil {
		c.logf("CPSVCMG BIND refused: %v", err)
		return []lu62.Output{{Session: session, Unit: lu62.NegativeBindResponse(u, senseRouteSelection)}}, nil
	}
	hs, err := lu62.NewHalfSession(session, false, u, rsp)
	if err != nil {
		return nil, err
	}
	hs.SetForm(localManagementForm)
	c.in, c.inHS = session, hs
	c.inConv = lu62.NewConversation(hs)
	c.inConv.SetForm(cpSessionForm)
	c.logf("network node's CP-CP session bound")
	return append([]lu62.Output{{Session: session, Unit: rsp}}, c.take()...), nil
}

// inbound takes a unit of the network node's session.
func (c *cpClient) inbound(u lu62.Unit) error {
	events, err := c.inConv.Receive(u)
	if err != nil {
		return err
	}
	for _, e := range events {
		switch e.Kind {
		case lu62.EventAttach:
			tp, err := appn.AttachTP(e.Attach)
			if err != nil {
				return err
			}
			c.inTP, c.records = append([]byte(nil), tp...), nil
		case lu62.EventRecord:
			c.records = append(c.records, e.Record)
		case lu62.EventTurn, lu62.EventEnd:
			if err := c.message(); err != nil {
				return err
			}
		case lu62.EventConfirm:
			if err := c.message(); err != nil {
				return err
			}
			c.inConv.Confirmed(e.Request)
		case lu62.EventUnbound:
			c.logf("network node ended its CP-CP session")
			c.unbound = true
			if c.outHS != nil && !c.outHS.Closed() {
				c.outHS.Unbind()
			}
		case lu62.EventError, lu62.EventNegative:
			c.logf("network node reported sense %08X on its CP-CP session", e.Sense)
		}
	}
	return nil
}

// message handles one conversation from the network node.
func (c *cpClient) message() error {
	if len(c.records) == 0 {
		return nil
	}
	gs, err := c.collect()
	if err != nil {
		return err
	}
	switch string(c.inTP) {
	case string(appn.TPCPCapabilities):
		if len(gs) == 0 {
			return errors.New("empty CP capabilities")
		}
		if nn, err := appn.ParseCPCapabilities(gs[0]); err != nil || !nn {
			return fmt.Errorf("CP capabilities from an end node or malformed: %v", err)
		}
		if err := c.inConv.Send(appn.ENCapabilities()); err != nil {
			return err
		}
		c.logf("CP capabilities exchanged on the network node's session")
		return c.inConv.Flush(lu62.FlushEnd, false)
	case string(appn.TPLocate):
		if appn.IsSearchRequest(gs) {
			return c.answer(gs)
		}
		c.reply(gs)
		return nil
	}
	c.logf("conversation for TP %X ignored", c.inTP)
	return nil
}

// answer replies to the network node's search for an LU, as the end node
// that owns the LUs SVC can reach for the guest's owner.
func (c *cpClient) answer(gs []appn.GDS) error {
	s, err := appn.ParseSearchFor(gs, appnServerNetID)
	if err != nil {
		c.logf("Locate ignored: %v", err)
		return nil
	}
	var reply []byte
	if dest, ok := c.lookup(s); ok {
		if reply, err = s.EndNodeFound(c.nnCP, appnServerCP, c.tg(), nil); err != nil {
			return err
		}
		c.logf("search for %s: found at %s", s.Target.Name, map[bool]string{true: appnServerCP, false: dest.ownerCP}[dest.ownerCP == ""])
	} else if nn, ok := c.farNetworkNode(s); ok {
		go c.svc.locateBehind(nn, s.Target.Name, searchOriginLU(s), func(r *appn.Reply, err error) {
			c.svc.answerFar(c.owner, s, nn, r, err)
		})
		return nil
	} else {
		c.logf("search for %s: not found", s.Target.Name)
		reply = s.NotFound(appn.SenseNotFound, appnServerCP)
	}
	return c.enqueue(reply)
}

// farNetworkNode finds the network node guest of another member that
// answers for the LU the network node searches for (SV40-0128 3.2.8.2.1:
// SVC searches on in the LU's own network). The network node's own NETID
// is its own business (lookup).
func (c *cpClient) farNetworkNode(s *appn.Search) (appnDestination, bool) {
	if s.Target.Type != appn.ResourceLU || strings.HasPrefix(s.Target.Name, c.guest.NetID+".") {
		return appnDestination{}, false
	}
	nn, ok := c.svc.networkNodeFor(c.guest.OwnerID, s.Target.Name)
	if !ok || nn.ownerCP == c.nnCP {
		return appnDestination{}, false
	}
	return nn, true
}

// answerFar answers the network node's search for an LU behind another
// member's network node nn from nn's reply. SVC answers as the LU's end
// node, as for a directory LU (SVC's TG is the tail vector), and keeps
// the route on through nn for the session's BIND under the search's
// FQPCID (local_appn_routes.go).
func (s *appnService) answerFar(origin *appnOwner, search *appn.Search, nn appnDestination, r *appn.Reply, err error) {
	origin.mu.Lock()
	defer origin.mu.Unlock()
	c, _ := origin.k.machine.(*cpClient)
	if c == nil || origin.k.ended {
		return
	}
	var reply []byte
	if err == nil && r != nil && r.Found && len(r.Route) != 0 {
		reply, err = search.EndNodeFound(c.nnCP, appnServerCP, c.tg(), nil)
		if err == nil {
			s.putSessionRoute(search.FQPCID(), sessionRoute{ownerID: c.guest.OwnerID, originCP: c.nnCP, lu: search.Target.Name,
				dest: nn, via: append([]appn.TG(nil), r.Route...)})
			c.logf("search for %s: found at %s behind network node %s, route %v", search.Target.Name, appnServerCP, nn.ownerCP, r.Route)
		}
	}
	if reply == nil {
		c.logf("search for %s: not found behind network node %s", search.Target.Name, nn.ownerCP)
		reply = search.NotFound(appn.SenseNotFound, appnServerCP)
	}
	err = c.enqueue(reply)
	origin.k.deliver(c.take(), err)
	s.settle(origin)
}

// tg is SVC's TG to the network node, as SVC describes it in its TG
// vectors. A network node routes over an Enterprise Extender TG only with
// HPR and the RTP tower, so the vector must say so (lab: V5R4 sent no BIND
// to an LU behind SVC while the vector said neither).
func (c *cpClient) tg() appn.TG {
	tg := appn.TG{Number: appnOwnerTG, Partner: c.nnCP}
	if c.hpr {
		tg.Flags = appn.TGFlagHPR | appn.TGFlagRTP
	}
	return tg
}

// lookup finds a searched LU in the directory of the guest's owner. The
// network node knows its own NETID itself, so SVC never claims an LU there
// (nor the network node's own CP).
func (c *cpClient) lookup(s *appn.Search) (appnDestination, bool) {
	if s.Target.Type != appn.ResourceLU || strings.HasPrefix(s.Target.Name, c.guest.NetID+".") {
		return appnDestination{}, false
	}
	return c.svc.lookup(c.guest.OwnerID, s.Target.Name)
}

// locate searches the network node for lu on behalf of originLU; done
// gets the reply, or an error when the sessions end or the search times
// out. Call it with the owner's lock held.
func (c *cpClient) locate(lu, originLU string, done func(*appn.Reply, error)) error {
	if !c.vouchesFor(lu) {
		return fmt.Errorf("%s is not in the network node's NETID %s", lu, c.guest.NetID)
	}
	var pcid [8]byte
	_, _ = rand.Read(pcid[:])
	r := appn.Request{Target: lu, Server: c.nnCP, Client: appnServerCP, OriginLU: originLU, PCID: pcid, PCIDCP: appnServerCP,
		TG: c.tg()}
	data, err := r.Encode()
	if err != nil {
		return err
	}
	id, _ := r.FQPCID()
	c.searches[hex.EncodeToString(id)] = &clientSearch{target: lu, deadline: time.Now().Add(clientSearchTimeout), done: done}
	c.logf("searching the network node for %s", lu)
	return c.enqueue(data)
}

// reply hands the network node's reply to the search it answers.
func (c *cpClient) reply(gs []appn.GDS) {
	r, err := appn.ParseReplyFor(gs, appnServerNetID)
	if err != nil {
		c.logf("Locate reply ignored: %v", err)
		return
	}
	key := hex.EncodeToString(r.FQPCID)
	s := c.searches[key]
	if s == nil {
		c.logf("Locate reply for no search of SVC's")
		return
	}
	delete(c.searches, key)
	if r.Found && !c.trusted(s.target, r) {
		c.logf("search for %s: Found refused: owner %s or route %v leaves NETID %s", s.target, r.OwnerCP(), r.Route, c.guest.NetID)
		r = &appn.Reply{Sense: senseResourceUnknown, FQPCID: r.FQPCID}
	}
	if r.Found {
		c.logf("search for %s: found at %s, route %v", s.target, r.OwnerCP(), r.Route)
		// Every trusted Found, whichever search asked (answerFar,
		// answerBehind, the network-node-lus task), is a sighting.
		c.svc.sighted(c, s.target, r)
	} else {
		c.logf("search for %s: not found (sense %08X)", s.target, r.Sense)
	}
	s.done(r, nil)
}

func (c *cpClient) enqueue(data []byte) error {
	gs, err := appn.ParseGDS(data)
	if err != nil {
		return err
	}
	records := make([][]byte, 0, len(gs))
	for _, g := range gs {
		records = append(records, g.Encode())
	}
	c.queue = append(c.queue, records)
	return c.flushQueue()
}

// flushQueue sends queued Locates on SVC's session, one bracket each, once
// the CP capabilities exchange there is complete.
func (c *cpClient) flushQueue() error {
	if !c.capsDone || c.outConv == nil || c.unbound {
		return nil
	}
	for len(c.queue) != 0 && !c.outConv.Active() {
		records := c.queue[0]
		c.queue = c.queue[1:]
		if err := c.outConv.AttachBracket(appn.Attach(appn.TPLocate, false)); err != nil {
			return err
		}
		for _, r := range records {
			if err := c.outConv.Send(r); err != nil {
				return err
			}
		}
		if err := c.outConv.Flush(lu62.FlushEnd, false); err != nil {
			return err
		}
	}
	return nil
}

// take collects the units both half-sessions queued, opening SVC's
// session with its BIND.
func (c *cpClient) take() []lu62.Output {
	var outs []lu62.Output
	if c.out.Valid() && !c.bindSent {
		c.bindSent = true
		outs = append(outs, lu62.Output{Session: c.out, Open: &lu62.Open{LocalLU: appnServerCP, PartnerLU: c.nnCP, Mode: "CPSVCMG"}, Unit: c.outBind.Clone()})
	}
	if c.outHS != nil {
		for _, u := range c.outHS.Take() {
			outs = append(outs, lu62.Output{Session: c.out, Unit: u})
		}
	}
	if c.inHS != nil {
		for _, u := range c.inHS.Take() {
			outs = append(outs, lu62.Output{Session: c.in, Unit: u})
		}
	}
	return outs
}

// failSearches ends SVC's searches waiting for replies.
func (c *cpClient) failSearches(err error) {
	for key, s := range c.searches {
		delete(c.searches, key)
		s.done(nil, err)
	}
}

func (c *cpClient) SessionEnded(session lu62.Session) ([]lu62.Output, error) {
	c.failSearches(errors.New("CP-CP session ended"))
	if c.unbound {
		return c.take(), nil
	}
	return nil, fmt.Errorf("CP-CP session %s lost", session)
}

func (c *cpClient) OpenFailed(session lu62.Session) ([]lu62.Output, error) {
	c.failSearches(errors.New("CP-CP session not opened"))
	return nil, errors.New("SVC's CP-CP session to the network node could not be opened")
}

// Tick times out SVC's searches.
func (c *cpClient) Tick() ([]lu62.Output, error) {
	now := time.Now()
	for key, s := range c.searches {
		if now.After(s.deadline) {
			delete(c.searches, key)
			c.logf("search for %s: no reply", s.target)
			s.done(nil, errors.New("no reply from the network node"))
		}
	}
	return nil, nil
}

// extendRoute starts the next leg of a BIND whose route ends at SVC: a
// network node guest that SVC serves as an end node computed its route to
// an LU that SVC owns for it (SVC's Found), so the BIND's route selection
// stops at SVC. SVC routes the session on as for an end node's BIND: the
// route becomes the network node's TG into SVC, then via (SVC's TG to the
// LU's owner when via is nil), with the first two hops taken. The route
// ends with an RSCV Descriptor naming SVC, a border node, as its origin:
// it is SVC's route, not the whole session path (GA27-3136-20 9.3.2.46).
// It also returns the origin's route selection, which the origin gets back
// in RSP(BIND). Other origins get no extension.
func (s *appnService) extendRoute(origin LocalPeer, bind lu62.Unit, dest appnDestination, via []appn.TG) (lu62.Unit, []byte, bool) {
	if s.client(origin.OwnerID, origin.NetID+"."+origin.CP) == nil {
		return lu62.Unit{}, nil, false
	}
	if via == nil {
		if dest.ownerCP == "" {
			return lu62.Unit{}, nil, false
		}
		via = []appn.TG{{Number: appnOwnerTG, Partner: dest.ownerCP}}
	}
	data, err := lu62.RSCV(bind)
	if err != nil || data == nil {
		return lu62.Unit{}, nil, false
	}
	hops, err := appn.ParseRoute(data)
	if err != nil || len(hops) == 0 {
		return lu62.Unit{}, nil, false
	}
	last := hops[len(hops)-1]
	if last.Partner != appnServerCP && "SNUSNU."+last.Partner != appnServerCP {
		return lu62.Unit{}, nil, false
	}
	route, err := appn.PartialRouteSelection(appn.RSCVBorderNode, appnServerCP, append([]appn.TG{last}, via...)...)
	if err != nil {
		return lu62.Unit{}, nil, false
	}
	route.Data[1] = 2
	forward, err := lu62.ReplaceRSCV(bind, route.Data)
	if err != nil {
		return lu62.Unit{}, nil, false
	}
	return forward, data, true
}

// vouchesFor reports whether a name is one the network node may answer
// for: its owner registered the network node's NETID with its CP, so the
// network node vouches only for names in that NETID. Names in searches and
// replies arrive qualified (an omitted NETID is SVC's, so a reply naming
// an unqualified owner or route hop names SVC's NETID and is refused);
// an unqualified name here is a LEN node's, which takes its network
// node's NETID.
func (c *cpClient) vouchesFor(name string) bool {
	netID, _, qualified := strings.Cut(name, ".")
	return !qualified || netID == c.guest.NetID
}

// trusted checks a Found before SVC acts on it: the LU, its owning CP and
// every node on the route past the network node must be in the network
// node's own NETID. A Found that names another NETID's resource would
// let one owner's network node claim names that another owner registers.
func (c *cpClient) trusted(target string, r *appn.Reply) bool {
	owner := r.OwnerCP()
	if !c.vouchesFor(target) || owner == "" || !c.vouchesFor(owner) {
		return false
	}
	for _, hop := range r.Route {
		if !c.vouchesFor(hop.Partner) {
			return false
		}
	}
	return true
}

// networkNodeFor finds the network node guest that answers for lu for
// userID: one in lu's NETID, on a router userID may reach, whose CP-CP
// client is up. The destination is the network node's CP route, which
// sessions to LUs behind it take.
func (s *appnService) networkNodeFor(userID, lu string) (appnDestination, bool) {
	netID, _, qualified := strings.Cut(lu, ".")
	if !qualified {
		return appnDestination{}, false
	}
	for _, g := range s.networkNodeGuests() {
		if g.peer.NetID != netID || !s.hub.actorAllowed(userID, g.rs) {
			continue
		}
		nnCP := g.peer.NetID + "." + g.peer.CP
		if s.clientUp(g.peer.OwnerID, nnCP) {
			return appnDestination{ownerCP: nnCP, ref: g.ref, peer: g.peer, viaNetworkNode: true}, true
		}
	}
	return appnDestination{}, false
}

// searchBehind answers an end node's search that the directory missed by
// searching the network node guest for it (nn, from networkNodeFor). The
// end node gets a route on through the network node: SVC's TG to it, then
// the hops the network node returned.
func (s *appnService) searchBehind(server *appnOwner, search *appn.Search, nn appnDestination) {
	s.locateBehind(nn, search.Target.Name, searchOriginLU(search), func(r *appn.Reply, err error) {
		s.answerBehind(server, search, r, err)
	})
}

// searchOriginLU is the origin LU a search names, or SVC.
func searchOriginLU(search *appn.Search) string {
	origin := ""
	for _, r := range search.Origin {
		if r.Type == appn.ResourceLU {
			origin = r.Name
		}
	}
	if origin == "" {
		origin = appnServerCP
	}
	return origin
}

// locateBehind searches the network node guest nn (from networkNodeFor)
// for lu on behalf of originLU. done gets the reply, or the error, once,
// with no owner lock held: it may take any owner's lock. Call it on its
// own goroutine, so that no owner lock is held while nn's is taken.
func (s *appnService) locateBehind(nn appnDestination, lu, originLU string, done func(*appn.Reply, error)) {
	var once sync.Once
	finish := func(r *appn.Reply, err error) { once.Do(func() { done(r, err) }) }
	o := s.client(nn.peer.OwnerID, nn.ownerCP)
	if o == nil {
		finish(nil, errors.New("network node client gone"))
		return
	}
	o.mu.Lock()
	c, _ := o.k.machine.(*cpClient)
	var err error
	if c == nil || o.k.ended {
		err = errors.New("network node client ended")
	} else {
		err = c.locate(lu, originLU, func(r *appn.Reply, err error) {
			go finish(r, err)
		})
		o.k.deliver(c.take(), err)
		s.settle(o)
	}
	o.mu.Unlock()
	if err != nil {
		finish(nil, err)
	}
}

// answerBehind sends an end node the reply to its search from the network
// node's reply.
func (s *appnService) answerBehind(server *appnOwner, search *appn.Search, r *appn.Reply, err error) {
	server.mu.Lock()
	defer server.mu.Unlock()
	c, _ := server.k.machine.(*cpServer)
	if c == nil || server.k.ended {
		return
	}
	var reply []byte
	if err != nil || r == nil || !r.Found {
		c.logf("search for %s: not found behind the network node", search.Target.Name)
		reply = search.NotFound(appn.SenseNotFound, appnServerCP)
	} else {
		// The reply's names are qualified (cpClient.reply).
		owner := r.OwnerCP()
		a := appn.Answer{Server: appnServerCP, OwnerCP: owner, LU: search.Target.Name, Via: r.Route}
		if reply, err = search.Found(a); err != nil {
			c.logf("search for %s: %v", search.Target.Name, err)
			reply = search.NotFound(appn.SenseNotFound, appnServerCP)
		} else {
			c.logf("search for %s: found at %s behind the network node, route %v", search.Target.Name, owner, r.Route)
		}
	}
	err = c.queueReply(reply)
	server.k.deliver(c.take(), err)
	s.settle(server)
}

// behindNetworkNode finds where a BIND for an LU that is not in the
// directory goes: to the network node guest of the LU's NETID, when the
// BIND's route runs from SVC to that network node (the route SVC gave in
// answer to the origin's search, from the network node's reply).
func (s *appnService) behindNetworkNode(userID, lu string, bind lu62.Unit) (appnDestination, bool) {
	dest, ok := s.networkNodeFor(userID, lu)
	if !ok {
		return appnDestination{}, false
	}
	data, err := lu62.RSCV(bind)
	if err != nil || data == nil {
		return appnDestination{}, false
	}
	hops, err := appn.ParseRoute(data)
	if err != nil {
		return appnDestination{}, false
	}
	for i := 0; i+1 < len(hops); i++ {
		if hops[i].Partner == appnServerCP && hops[i+1].Partner == dest.ownerCP {
			return dest, true
		}
	}
	return appnDestination{}, false
}
