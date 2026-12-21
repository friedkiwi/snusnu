package server

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"log"
	"strings"
	"sync"
	"time"

	wire "github.com/friedkiwi/snusnu/concentrator/internal/wire/routesv1"
	"github.com/friedkiwi/snusnu/sna/appn"
	"github.com/friedkiwi/snusnu/sna/lu62"
	"github.com/friedkiwi/snusnu/sna/services/dlur"
	"google.golang.org/protobuf/proto"
)

// SNUSNU.SVC is the network node server of the members' APPN end nodes:
// an end node with one APPC controller to SVC and NETSERVER((SNUSNU SVC))
// starts its CP-CP sessions (mode CPSVCMG) to SVC, registers its LUs and
// sends SVC its Locate searches. SVC answers each search from the
// directory: the LUs of the routers the end node's owner may reach, and
// the concentrator's own LUs. The end node then binds the LU-LU session to
// SVC with a route (RSCV) through SVC, and SVC splices it to a circuit
// toward the destination LU, which the destination's router delivers on
// its own link to SVC (SC30-3422 1.1.2.8.2: an end node may use a network
// node server in another NETID).
//
// Every session circuit to SVC first reaches svcDispatcher, which accepts
// it and reads its BIND: mode CPSVCMG goes to the end node's CP server, a
// BIND for SVC itself to the 5494 printer controller, and a BIND for any
// other LU to a splice.
const appnServerCP = appnServerNetID + ".SVC"

// appnServerNetID is SVC's NETID. A name a Locate gives without a NETID is
// in the receiver's NETID, SVC's (GA27-3136-20 13.3.2.15, 9.3.2.62,
// 9.3.2.63), so SVC qualifies them with this as it parses searches and
// replies.
const appnServerNetID = "SNUSNU"

// appnOwnerTG is the TG number the routes SVC computes give the TG from
// SVC to the destination end node: the routers' XID3 to the end node
// offers TG 1, and the number is known only to the two ends of the TG.
const appnOwnerTG = 1

// Senses of refused splice BINDs.
const (
	senseResourceUnknown     uint32 = 0x08060000
	senseResourceUnavailable uint32 = 0x08010000
	senseRouteSelection      uint32 = 0x08350000
)

// maxAPPNOwners bounds CP servers and splices together.
const maxAPPNOwners = 2048

// svcDispatcher owns the SVC service LU.
type svcDispatcher struct {
	hub      *routerHub
	printers *localPrinterService
	appn     *appnService
	gateway  *tn5250Gateway // nil in some tests
	mu       sync.Mutex
	pending  map[string]svcPending
}

type svcPending struct {
	open   *wire.IncomingOpen
	source LocalPeer
}

func newSVCDispatcher(h *routerHub, printers *localPrinterService, a *appnService) *svcDispatcher {
	return &svcDispatcher{hub: h, printers: printers, appn: a, pending: make(map[string]svcPending)}
}

func (d *svcDispatcher) handle(envelope *wire.WsEnvelope, source LocalPeer) {
	if envelope == nil {
		return
	}
	if open := envelope.GetIncomingOpen(); open != nil {
		if open.Profile != wire.CircuitProfile_CIRCUIT_PROFILE_SESSION_V1 {
			d.printers.handle(envelope, source)
			return
		}
		d.accept(open, source)
		return
	}
	if result := envelope.GetOpenResult(); result != nil {
		if !d.appn.openResult(result) {
			d.printers.handle(envelope, source)
		}
		return
	}
	id, ok := envelopeCircuit(envelope)
	if !ok {
		return
	}
	d.mu.Lock()
	p, pending := d.pending[id]
	if pending {
		delete(d.pending, id)
	}
	d.mu.Unlock()
	if pending {
		d.dispatch(id, p, envelope)
		return
	}
	if d.appn.envelope(id, envelope) || d.gateway != nil && d.gateway.circuitEnvelope(id, envelope) {
		return
	}
	d.printers.handle(envelope, source)
}

func envelopeCircuit(envelope *wire.WsEnvelope) (string, bool) {
	var idBytes []byte
	switch body := envelope.Body.(type) {
	case *wire.WsEnvelope_CircuitEvent:
		idBytes = body.CircuitEvent.CircuitId
	case *wire.WsEnvelope_CircuitCredit:
		idBytes = body.CircuitCredit.CircuitId
	case *wire.WsEnvelope_CircuitClose:
		idBytes = body.CircuitClose.CircuitId
	case *wire.WsEnvelope_CircuitReset:
		idBytes = body.CircuitReset.CircuitId
	default:
		return "", false
	}
	return uuidString(idBytes)
}

// accept takes a session circuit before its BIND says who handles it.
func (d *svcDispatcher) accept(open *wire.IncomingOpen, source LocalPeer) {
	id, ok := uuidString(open.CircuitId)
	if !ok || !source.SNAPeer().Valid() || source.RouterID == "" || source.OwnerID == "" || open.SourceRoute == nil {
		_ = d.hub.decision(d.hub.local, &wire.OpenDecision{CircuitId: open.CircuitId, Reason: wire.OpenFailure_OPEN_FAILURE_FORBIDDEN})
		return
	}
	d.mu.Lock()
	if len(d.pending) >= maxAPPNOwners {
		d.mu.Unlock()
		_ = d.hub.decision(d.hub.local, &wire.OpenDecision{CircuitId: open.CircuitId, Reason: wire.OpenFailure_OPEN_FAILURE_BUSY})
		return
	}
	d.pending[id] = svcPending{open: open, source: source}
	d.mu.Unlock()
	if err := d.hub.decision(d.hub.local, &wire.OpenDecision{CircuitId: open.CircuitId, Accept: true, ReceiveAllowanceBytes: printerSessionAllowance}); err != nil {
		d.mu.Lock()
		delete(d.pending, id)
		d.mu.Unlock()
	}
}

// dispatch hands an accepted circuit to its handler by its first event,
// which must be the partner's BIND.
func (d *svcDispatcher) dispatch(id string, p svcPending, envelope *wire.WsEnvelope) {
	if envelope.GetCircuitClose() != nil || envelope.GetCircuitReset() != nil {
		return
	}
	bind := envelope.GetCircuitEvent().GetSessionEvent().GetBindRequest()
	unit, err := lu62.ParseReducedUnit(bind, true)
	var b *lu62.Bind
	if err == nil && unit.IsBindRequest() {
		b, err = lu62.ParseBind(appnPIU(unit))
	}
	if err != nil || b == nil {
		log.Printf("SVC session circuit %s reset: first event is not a BIND", id)
		d.hub.resetCircuit(id, wire.ResetReason_RESET_REASON_PROTOCOL)
		return
	}
	// An unqualified SLU is in SNUSNU, the receiver's network: a
	// back-level or LEN partner binds the concentrator's LUs that way.
	slu := lu62.QualifiedName(b.SLU, appnServerNetID)
	switch {
	case b.Mode == "CPSVCMG" && b.SLU == appnServerCP:
		d.appn.cpSession(id, p, envelope, b)
	case b.Mode == dlur.PipeMode && b.SLU == appnServerCP:
		d.appn.dlurPipe(id, p, envelope, b)
	case slu == printerControllerLU || slu == printerServiceLU:
		d.printers.adoptSession(p.open, p.source)
		d.printers.handle(envelope, p.source)
	case slu == gatewayLocalLU && d.gateway != nil && d.gateway.adoptPartner(id, p.open, p.source, envelope):
	default:
		// Other LUs are spliced; the splice refuses the rest of SNUSNU's.
		d.appn.splice(id, p, envelope, b)
	}
}

// appnPIU frames a reduced unit as a FID2 PIU for lu62.ParseBind.
func appnPIU(u lu62.Unit) []byte {
	th0 := byte(0x2c)
	if u.Expedited {
		th0 |= 1
	}
	return append([]byte{th0, 0, 1, 2, byte(u.SNF >> 8), byte(u.SNF), u.RH[0], u.RH[1], u.RH[2]}, u.RU...)
}

// appnOwner is one machine and its circuits; mu serializes it. The
// service's mu may be taken while holding it, never the reverse.
type appnOwner struct {
	mu    sync.Mutex
	svc   *appnService
	k     *circuitCarrier
	label string
	// key is the CP server's key; empty for a splice.
	key string
	// server is the end node's CP server, nil for a CP client or a splice.
	server *cpServer
}

// linkReceive and linkEnded take the units and the loss of o's sessions on
// a native link (nativeLink).
func (o *appnOwner) linkReceive(c *carrierCircuit, u lu62.Unit) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.k.linkUnit(c, u)
	o.svc.settle(o)
}

func (o *appnOwner) linkEnded(c *carrierCircuit) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.k.linkLost(c)
	o.svc.settle(o)
}

// appnService runs the CP servers and splices.
type appnService struct {
	hub      *routerHub
	printers *localPrinterService // native links to SVC; nil in some tests
	gateway  *tn5250Gateway       // nil in some tests
	mu       sync.Mutex
	servers  map[string]*appnOwner // by owner and end node CP
	owners   map[*appnOwner]struct{}
	circuits map[string]*appnOwner
	opens    map[uint64]*appnOwner

	// The LUs end nodes registered (local_appn_registry.go).
	regMu         sync.Mutex
	registrations map[*appnOwner]*appnRegistration
	regSent       map[string]registeredSent // by router ID

	// clientStarts is when each network node guest's CP-CP client last
	// started (local_appn_client.go).
	clientStarts map[string]time.Time

	// sessionRoutes are the routes SVC found for network node guests'
	// searches, by FQPCID, until their BINDs (local_appn_routes.go).
	sessionRoutes map[string]sessionRoute
}

func newAPPNService(h *routerHub) *appnService {
	return &appnService{hub: h, servers: make(map[string]*appnOwner), owners: make(map[*appnOwner]struct{}),
		circuits: make(map[string]*appnOwner), opens: make(map[uint64]*appnOwner),
		registrations: make(map[*appnOwner]*appnRegistration), regSent: make(map[string]registeredSent),
		clientStarts: make(map[string]time.Time)}
}

func (s *appnService) newOwner(m sessionMachine, label, key string) (*appnOwner, error) {
	o := &appnOwner{svc: s, label: label, key: key}
	k := newCircuitCarrier(s.hub, m, label)
	k.owner = o
	k.track = func(c *carrierCircuit) {
		s.mu.Lock()
		if c.id != "" {
			s.circuits[c.id] = o
		} else if c.requestID != 0 {
			s.opens[c.requestID] = o
		}
		s.mu.Unlock()
	}
	k.untrack = func(c *carrierCircuit) {
		s.mu.Lock()
		if c.id != "" && s.circuits[c.id] == o {
			delete(s.circuits, c.id)
		}
		if c.requestID != 0 && s.opens[c.requestID] == o {
			delete(s.opens, c.requestID)
		}
		s.mu.Unlock()
	}
	k.fail = func(why string) { log.Printf("%s: ended: %s", label, why) }
	o.k = k
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.owners) >= maxAPPNOwners {
		return nil, errors.New("APPN session limit reached")
	}
	s.owners[o] = struct{}{}
	if key != "" {
		s.servers[key] = o
	}
	return o, nil
}

// request makes one of o's opens: the service lock covers the request and
// its registration, so its result (always delivered later, on a worker)
// cannot be handled before the request ID is known.
func (s *appnService) request(o *appnOwner, open func() (uint64, error)) (uint64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	id, err := open()
	if err == nil {
		s.opens[id] = o
	}
	return id, err
}

// settle forgets an owner whose sessions are all over; call it with o.mu
// held.
func (s *appnService) settle(o *appnOwner) {
	if !o.k.ended && !o.k.idle() {
		return
	}
	o.k.ended = true
	s.mu.Lock()
	delete(s.owners, o)
	if o.key != "" && s.servers[o.key] == o {
		delete(s.servers, o.key)
	}
	s.mu.Unlock()
	if o.key != "" {
		s.forgetRegistrations(o)
	}
}

// adopt hands an accepted circuit and its BIND event to a new owner.
func (s *appnService) adopt(o *appnOwner, id string, p svcPending, envelope *wire.WsEnvelope) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if !o.k.adoptPartner(p.open, id) {
		s.settle(o)
		return
	}
	if c := o.k.circuit(id); c != nil {
		o.k.envelope(c, envelope)
	}
	s.settle(o)
}

func (s *appnService) envelope(id string, envelope *wire.WsEnvelope) bool {
	s.mu.Lock()
	o := s.circuits[id]
	s.mu.Unlock()
	if o == nil {
		return false
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	if c := o.k.circuit(id); c != nil {
		o.k.envelope(c, envelope)
	}
	s.settle(o)
	return true
}

func (s *appnService) openResult(result *wire.OpenResult) bool {
	s.mu.Lock()
	o := s.opens[result.RequestId]
	s.mu.Unlock()
	if o == nil {
		return false
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	o.k.openResult(result)
	s.settle(o)
	return true
}

// run ticks the carriers until ctx ends.
func (s *appnService) run(ctx context.Context) {
	t := time.NewTicker(time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		s.mu.Lock()
		owners := make([]*appnOwner, 0, len(s.owners))
		for o := range s.owners {
			owners = append(owners, o)
		}
		s.mu.Unlock()
		for _, o := range owners {
			o.mu.Lock()
			o.k.tick()
			s.settle(o)
			o.mu.Unlock()
		}
	}
}

// cpSession starts or refuses an end node's CPSVCMG session to SVC.
func (s *appnService) cpSession(id string, p svcPending, envelope *wire.WsEnvelope, b *lu62.Bind) {
	if o := s.client(p.source.OwnerID, b.PLU); o != nil {
		s.adopt(o, id, p, envelope)
		return
	}
	o, reason := s.newCPServer(p.source, p.open.SourceRoute, b)
	if o == nil {
		s.hub.resetCircuit(id, reason)
		return
	}
	s.adopt(o, id, p, envelope)
}

// dlurPipe hands a DLUS's CPSVRMGR session to SVC's DLUR pipe with it;
// without one the session is refused.
func (s *appnService) dlurPipe(id string, p svcPending, envelope *wire.WsEnvelope, b *lu62.Bind) {
	s.mu.Lock()
	o := s.servers[dlurKey(p.source.OwnerID, b.PLU)]
	s.mu.Unlock()
	if o == nil {
		log.Printf("APPN: CPSVRMGR BIND from %s refused: SVC runs no DLUR pipe with it", b.PLU)
		s.hub.resetCircuit(id, wire.ResetReason_RESET_REASON_PROTOCOL)
		return
	}
	s.adopt(o, id, p, envelope)
}

// newCPServer makes the CP server of the end node that sent the CPSVCMG
// BIND b on guest's route, replacing an earlier one; on refusal it
// returns the reason to reset the session's circuit with.
func (s *appnService) newCPServer(guest LocalPeer, route *wire.RouteReference, b *lu62.Bind) (*appnOwner, wire.ResetReason) {
	key := guest.OwnerID + "/" + b.PLU
	if guest.NetID+"."+guest.CP != b.PLU && guest.NetID+"."+guest.LU != b.PLU {
		log.Printf("APPN: CPSVCMG BIND from %s on the route of %s.%s refused", b.PLU, guest.NetID, guest.LU)
		return nil, wire.ResetReason_RESET_REASON_PROTOCOL
	}
	s.mu.Lock()
	old := s.servers[key]
	s.mu.Unlock()
	if old != nil {
		old.mu.Lock()
		if old.server != nil && old.server.awaitingEndNode() && !old.k.ended {
			// SVC bound its session first (startServer): the end node's
			// session completes the pair.
			old.mu.Unlock()
			return old, 0
		}
		// A new CP-CP session replaces one the end node lost track of
		// (the link dropped and came back before the circuits ended).
		old.k.end("replaced by a new CP-CP session")
		s.settle(old)
		old.mu.Unlock()
	}
	cp := &cpServer{svc: s, guest: guest, guestCP: b.PLU}
	if route != nil {
		cp.guestRoute = proto.Clone(route).(*wire.RouteReference)
	}
	label := fmt.Sprintf("APPN CP server owner=%s end node=%s", guest.OwnerID, b.PLU)
	o, err := s.newOwner(cp, label, key)
	if err != nil {
		log.Printf("%s: %v", label, err)
		return nil, wire.ResetReason_RESET_REASON_QUEUE
	}
	cp.owner, o.server = o, cp
	o.k.openCircuit = cp.openCircuit
	log.Printf("%s: CP-CP session from the end node", label)
	return o, 0
}

// rebindRetry is how long SVC waits before it binds an end node's CP-CP
// session first again.
const rebindRetry = 30 * time.Second

// startServer binds SVC's CPSVCMG session to the end node guest reached
// on route (the LU route of its CP), or on link when it has a native link
// to SVC, before the end node binds its own. Its router asks for this
// (route export cp_cp_rebind) when the end node's CP-CP sessions ended
// with its link up: the end node would wait for its retry timer, five
// minutes on OS/400, but accepts its network node server's session and
// then activates its own at once (SC30-3422-04 2.5.4.5, Figure 5-22).
// It does nothing while the end node has a CP server, or within
// rebindRetry of the last start.
func (s *appnService) startServer(guest LocalPeer, route *wire.RouteReference, link *nativeLink) {
	guestCP := guest.NetID + "." + guest.CP
	key := guest.OwnerID + "/" + guestCP
	s.mu.Lock()
	if s.servers[key] != nil || time.Since(s.clientStarts["en/"+key]) < rebindRetry {
		s.mu.Unlock()
		return
	}
	s.clientStarts["en/"+key] = time.Now()
	s.mu.Unlock()
	cp := &cpServer{svc: s, guest: guest, guestCP: guestCP}
	if route != nil {
		cp.guestRoute = proto.Clone(route).(*wire.RouteReference)
	}
	label := fmt.Sprintf("APPN CP server owner=%s end node=%s", guest.OwnerID, guestCP)
	o, err := s.newOwner(cp, label, key)
	if err != nil {
		log.Printf("%s: %v", label, err)
		return
	}
	cp.owner, o.server = o, cp
	o.k.openCircuit = cp.openCircuit
	if link != nil {
		o.k.linkOpen = func(lu62.Output) *nativeLink { return link }
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	if err := cp.openOut(); err != nil {
		log.Printf("%s: %v", label, err)
		o.k.end(err.Error())
		s.settle(o)
		return
	}
	log.Printf("%s: end node lost its CP-CP sessions with its link up; SVC binds first", label)
	o.k.deliver(cp.take(), nil)
	s.settle(o)
}

// splice starts relaying an LU-LU session through SVC.
func (s *appnService) splice(id string, p svcPending, envelope *wire.WsEnvelope, b *lu62.Bind) {
	o := s.newSplice(p.source, b)
	if o == nil {
		s.hub.resetCircuit(id, wire.ResetReason_RESET_REASON_QUEUE)
		return
	}
	s.adopt(o, id, p, envelope)
}

// newSplice makes the splice of the LU-LU session origin binds with b. Its
// session toward the destination goes on the destination end node's
// native link to SVC when it has one, otherwise on a circuit.
func (s *appnService) newSplice(origin LocalPeer, b *lu62.Bind) *appnOwner {
	sp := &appnSplice{svc: s, origin: origin, plu: b.PLU, slu: b.SLU, mode: b.Mode}
	label := fmt.Sprintf("APPN session owner=%s %s->%s mode %q", origin.OwnerID, b.PLU, b.SLU, b.Mode)
	o, err := s.newOwner(sp, label, "")
	if err != nil {
		log.Printf("%s: %v", label, err)
		return nil
	}
	sp.label, sp.owner = label, o
	o.k.relay = true
	o.k.openCircuit = sp.openCircuit
	o.k.linkOpen = func(lu62.Output) *nativeLink {
		if s.printers == nil {
			return nil
		}
		return s.printers.linkFor(sp.dest.peer)
	}
	return o
}

// linkBind starts the APPN session an end node binds on its native link
// to SVC (see linkAPPNBind): the CP server of its CPSVCMG session, whose
// own CPSVCMG session goes on the same link, or a splice.
func (s *appnService) linkBind(link *nativeLink, key linkKey, u lu62.Unit, b *lu62.Bind) {
	guest := link.pc.source
	var o *appnOwner
	if b.Mode == "CPSVCMG" && s.client(guest.OwnerID, b.PLU) != nil {
		o = s.client(guest.OwnerID, b.PLU)
	} else if b.Mode == "CPSVCMG" {
		o, _ = s.newCPServer(guest, link.pc.route, b)
		if o == nil {
			link.refuse(key, u, senseRouteSelection)
			return
		}
		o.k.linkOpen = func(lu62.Output) *nativeLink { return link }
	} else if lu62.QualifiedName(b.SLU, appnServerNetID) == gatewayLocalLU && s.gateway != nil && s.gateway.linkPartner(link, key, u, guest) {
		return
	} else if o = s.newSplice(guest, b); o == nil {
		link.refuse(key, u, senseResourceUnavailable)
		return
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	o.k.adoptLink(link, key, u)
	s.settle(o)
}

// appnDestination is where an LU is in the directory a user sees.
type appnDestination struct {
	ownerCP string // empty for an LU of the concentrator
	ref     *wire.RouteReference
	peer    LocalPeer
	// native: an LU its end node registered, reached only on the end
	// node's native link to SVC (ref is nil).
	native bool
	// viaNetworkNode: an LU behind a network node guest, reached on the
	// network node's CP route (ownerCP is the network node).
	viaNetworkNode bool
}

// lookup finds lu for userID: a concentrator LU, an LU 6.2 route of a live
// router that the user may reach, or an LU registered by an end node on a
// native link to SVC.
func (s *appnService) lookup(userID, lu string) (appnDestination, bool) {
	if name, ok := strings.CutPrefix(lu, appnServerNetID+"."); ok {
		if s.hub.localServices.routeIDFor(name) != 0 {
			return appnDestination{}, true
		}
		return appnDestination{}, false
	}
	var found appnDestination
	ok := false
	for _, rs := range s.hub.sessions() {
		if ok {
			break
		}
		if rs.local || rs.closed.Load() || !s.hub.current(rs) || !s.hub.actorAllowed(userID, rs) {
			continue
		}
		rs.mu.Lock()
		if rs.snapshot != nil {
			for _, route := range rs.snapshot.Routes {
				unit := route.GetLogicalUnit()
				if unit.GetLu() == nil || unit.GetHostingCp() == nil || unit.Lu.Netid+"."+unit.Lu.Name != lu ||
					!sourceLUValid(rs, route) || !sourceLUSupports62(route) {
					continue
				}
				found = appnDestination{ownerCP: unit.HostingCp.Netid + "." + unit.HostingCp.Name,
					ref:  &wire.RouteReference{RouterId: uuidBytes(rs.router.ID), Epoch: uuidBytes(rs.epoch), RouteId: route.Id, RouteGeneration: route.Generation},
					peer: routePeer(rs, route)}
				ok = true
				break
			}
		}
		rs.mu.Unlock()
	}
	if !ok {
		return s.registeredOnLink(userID, lu)
	}
	return found, ok
}

// cpServer is SVC's side of one end node's CP-CP session pair: the end
// node's CPSVCMG session (it binds first) and SVC's (bound after the end
// node's CP Capabilities, SC41-5407 8.4.6.2). Each CP sends only on the
// session it won: SVC receives Register and Locate conversations on the
// end node's session and answers searches on its own.
type cpServer struct {
	svc        *appnService
	owner      *appnOwner
	guest      LocalPeer
	guestCP    string
	guestRoute *wire.RouteReference

	in      lu62.Session
	inHS    *lu62.HalfSession
	inConv  *lu62.Conversation
	inTP    []byte
	records [][]byte

	out      lu62.Session
	outBind  lu62.Unit
	outHS    *lu62.HalfSession
	outConv  *lu62.Conversation
	bindSent bool
	capsDone bool
	queue    [][][]byte // GDS records of Locate replies awaiting SVC's session
	unbound  bool
}

var cpSessionForm = lu62.ConversationForm{BISReply: true, Tolerant: true}

// awaitingEndNode: SVC bound its session first and the end node has not
// bound its own yet.
func (c *cpServer) awaitingEndNode() bool {
	return !c.in.Valid() && c.out.Valid() && !c.unbound
}

func (c *cpServer) logf(format string, args ...any) {
	log.Printf(c.owner.label+": "+format, args...)
}

func (c *cpServer) openCircuit(o lu62.Output) (uint64, error) {
	routeID := c.svc.hub.localServices.routeIDFor("SVC")
	return c.svc.request(c.owner, func() (uint64, error) {
		return c.svc.hub.localServices.openSession(routeID, c.guestRoute, c.guest, printerSessionAllowance)
	})
}

func (c *cpServer) Receive(session lu62.Session, u lu62.Unit) ([]lu62.Output, error) {
	var err error
	switch {
	case session.Initiator == lu62.PartnerInitiated && u.IsBindRequest():
		return c.bind(session, u)
	case session == c.in && c.inConv != nil:
		err = c.inbound(u)
	case session == c.out && u.IsBindResponse():
		err = c.bound(u)
	case session == c.out && c.outConv != nil:
		err = c.outbound(u)
	default:
		err = fmt.Errorf("unit on unknown CP-CP session %s", session)
	}
	if err != nil {
		return nil, err
	}
	return c.take(), nil
}

func (c *cpServer) bind(session lu62.Session, u lu62.Unit) ([]lu62.Output, error) {
	if c.in.Valid() {
		return []lu62.Output{{Session: session, Unit: lu62.NegativeBindResponse(u, 0x08050000)}}, nil
	}
	rsp, err := lu62.CPSessionResponse(u, appnServerCP)
	if err != nil {
		c.logf("CPSVCMG BIND refused: %v", err)
		return []lu62.Output{{Session: session, Unit: lu62.NegativeBindResponse(u, 0x08350000)}}, nil
	}
	hs, err := lu62.NewHalfSession(session, false, u, rsp)
	if err != nil {
		return nil, err
	}
	hs.SetForm(localManagementForm)
	c.in, c.inHS = session, hs
	c.inConv = lu62.NewConversation(hs)
	c.inConv.SetForm(cpSessionForm)
	return []lu62.Output{{Session: session, Unit: rsp}}, nil
}

// inbound takes a unit of the end node's session.
func (c *cpServer) inbound(u lu62.Unit) error {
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
		case lu62.EventTurn:
			if err := c.message(); err != nil {
				return err
			}
		case lu62.EventConfirm:
			if err := c.message(); err != nil {
				return err
			}
			c.inConv.Confirmed(e.Request)
		case lu62.EventEnd:
			if err := c.message(); err != nil {
				return err
			}
		case lu62.EventUnbound:
			c.logf("end node ended its CP-CP session")
			c.unbound = true
			c.svc.forgetRegistrations(c.owner)
			if c.outHS != nil && !c.outHS.Closed() {
				c.outHS.Unbind()
			}
		case lu62.EventError, lu62.EventNegative:
			c.logf("end node reported sense %08X on its CP-CP session", e.Sense)
		}
	}
	return nil
}

// message handles one conversation's records from the end node.
func (c *cpServer) message() error {
	if len(c.records) == 0 {
		return nil
	}
	var data []byte
	for _, r := range c.records {
		data = append(data, r...)
	}
	c.records = nil
	gs, err := appn.ParseGDS(data)
	if err != nil {
		return err
	}
	switch string(c.inTP) {
	case string(appn.TPCPCapabilities):
		if len(gs) == 0 {
			return errors.New("empty CP capabilities")
		}
		if nn, err := appn.ParseCPCapabilities(gs[0]); err != nil || nn {
			return fmt.Errorf("CP capabilities from a network node or malformed: %v", err)
		}
		if err := c.inConv.Send(appn.NNCapabilities()); err != nil {
			return err
		}
		if err := c.inConv.Flush(lu62.FlushEnd, false); err != nil {
			return err
		}
		return c.openOut()
	case string(appn.TPRegister):
		for _, g := range gs {
			if g.Key != appn.KeyRegister && g.Key != appn.KeyDelete {
				continue
			}
			r, err := appn.ParseRegistration(g)
			if err != nil {
				return err
			}
			c.logf("end node registration: delete=%t %v", r.Delete, r.Resources)
			c.svc.registration(c, r)
		}
		return nil
	case string(appn.TPLocate):
		return c.search(gs)
	}
	c.logf("conversation for TP %X ignored", c.inTP)
	return nil
}

// openOut binds SVC's own CPSVCMG session to the end node.
func (c *cpServer) openOut() error {
	if c.out.Valid() {
		return nil
	}
	var pcid [8]byte
	var instance [7]byte
	_, _ = rand.Read(pcid[:])
	_, _ = rand.Read(instance[:5])
	bind, _, err := lu62.BuildBind(lu62.BindParams{Profile: lu62.ProfileCPSVCMG, PLU: appnServerCP, SLU: c.guestCP, Mode: "CPSVCMG",
		Instance: &instance, PCID: pcid, COS: "CPSVCMG", TPF: 4})
	if err != nil {
		return err
	}
	c.out, c.outBind = lu62.Session{Initiator: lu62.LocalInitiated, Number: 1}, bind
	return nil
}

// bound starts SVC's session from its BIND response and sends SVC's CP
// capabilities.
func (c *cpServer) bound(u lu62.Unit) error {
	if u.Negative() {
		return fmt.Errorf("end node refused SVC's CPSVCMG BIND: sense %X", u.RU[:min(4, len(u.RU))])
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
	if err := c.outConv.Send(appn.NNCapabilities()); err != nil {
		return err
	}
	c.logf("CP-CP sessions bound")
	return c.outConv.Flush(lu62.FlushTurn, false)
}

// outbound takes a unit of SVC's session: the end node's CP capabilities
// reply, then responses.
func (c *cpServer) outbound(u lu62.Unit) error {
	events, err := c.outConv.Receive(u)
	if err != nil {
		return err
	}
	for _, e := range events {
		switch e.Kind {
		case lu62.EventEnd:
			if !c.capsDone {
				c.capsDone = true
				c.logf("CP capabilities exchanged")
			}
		case lu62.EventConfirm:
			c.outConv.Confirmed(e.Request)
		case lu62.EventUnbound:
			// Either session's end ends the pair, and with it the end
			// node's registrations (SC30-3422 2.8.5.10).
			c.logf("end node ended SVC's CP-CP session")
			c.unbound = true
			c.svc.forgetRegistrations(c.owner)
			if c.inHS != nil && !c.inHS.Closed() {
				c.inHS.Unbind()
			}
		case lu62.EventError, lu62.EventNegative:
			c.logf("end node answered sense %08X on SVC's CP-CP session", e.Sense)
		}
	}
	return c.flushQueue()
}

// search answers one Locate search from the directory.
func (c *cpServer) search(gs []appn.GDS) error {
	s, err := appn.ParseSearchFor(gs, appnServerNetID)
	if err != nil {
		c.logf("Locate ignored: %v", err)
		return nil
	}
	var reply []byte
	dest, found := lookupForSearch(c, s)
	if !found && s.Target.Type == appn.ResourceLU {
		if nn, ok := c.svc.networkNodeFor(c.guest.OwnerID, s.Target.Name); ok {
			go c.svc.searchBehind(c.owner, s, nn)
			return nil
		}
	}
	switch {
	case !found:
		c.logf("search for %s: not found", s.Target.Name)
		reply = s.NotFound(appn.SenseNotFound, appnServerCP)
	default:
		a := appn.Answer{Server: appnServerCP, OwnerCP: dest.ownerCP, LU: s.Target.Name, OwnerTG: appnOwnerTG}
		if reply, err = s.Found(a); err != nil {
			return err
		}
		c.logf("search for %s: found at %s", s.Target.Name, map[bool]string{true: appnServerCP, false: dest.ownerCP}[dest.ownerCP == ""])
	}
	return c.queueReply(reply)
}

// queueReply sends a Locate reply on SVC's session when it is free.
func (c *cpServer) queueReply(reply []byte) error {
	gsReply, err := appn.ParseGDS(reply)
	if err != nil {
		return err
	}
	records := make([][]byte, 0, len(gsReply))
	for _, g := range gsReply {
		records = append(records, g.Encode())
	}
	c.queue = append(c.queue, records)
	return c.flushQueue()
}

func lookupForSearch(c *cpServer, s *appn.Search) (appnDestination, bool) {
	if s.Target.Type != appn.ResourceLU || s.Target.Name == c.guestCP {
		return appnDestination{}, false
	}
	return c.svc.lookup(c.guest.OwnerID, s.Target.Name)
}

// flushQueue sends queued Locate replies on SVC's session, one bracket
// each, once the CP capabilities exchange there is complete.
func (c *cpServer) flushQueue() error {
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
func (c *cpServer) take() []lu62.Output {
	var outs []lu62.Output
	if c.inHS != nil {
		for _, u := range c.inHS.Take() {
			outs = append(outs, lu62.Output{Session: c.in, Unit: u})
		}
	}
	if c.out.Valid() && !c.bindSent {
		c.bindSent = true
		outs = append(outs, lu62.Output{Session: c.out, Open: &lu62.Open{LocalLU: appnServerCP, PartnerLU: c.guestCP, Mode: "CPSVCMG"}, Unit: c.outBind.Clone()})
	}
	if c.outHS != nil {
		for _, u := range c.outHS.Take() {
			outs = append(outs, lu62.Output{Session: c.out, Unit: u})
		}
	}
	return outs
}

func (c *cpServer) SessionEnded(session lu62.Session) ([]lu62.Output, error) {
	if c.unbound {
		return c.take(), nil
	}
	return nil, fmt.Errorf("CP-CP session %s lost", session)
}

func (c *cpServer) OpenFailed(session lu62.Session) ([]lu62.Output, error) {
	return nil, errors.New("SVC's CP-CP session could not be opened")
}

func (c *cpServer) Tick() ([]lu62.Output, error) { return nil, nil }

// appnSplice relays one LU-LU session between the origin's circuit to SVC
// (session a) and a circuit from SVC to the destination LU (session b),
// unit for unit: the BIND with its route advanced by one hop, then every
// response, request, pacing response and UNBIND as the partners sent
// them. Pacing therefore runs end to end, with the windows the BIND
// exchange set.
type appnSplice struct {
	svc            *appnService
	owner          *appnOwner
	origin         LocalPeer
	plu, slu, mode string
	label          string
	a, b           lu62.Session
	originBind     lu62.Unit // the origin's BIND, until the destination answers
	dest           appnDestination
	// originRSCV is the route selection of the origin's BIND when SVC
	// routed the session on with a route of its own; the origin gets it
	// back in RSP(BIND).
	originRSCV []byte
	// searching: SVC is searching for the destination before it routes
	// the origin's BIND on.
	searching bool
}

func (sp *appnSplice) openCircuit(o lu62.Output) (uint64, error) {
	routeID := sp.svc.hub.localServices.routeIDFor("SVC")
	return sp.svc.request(sp.owner, func() (uint64, error) {
		return sp.svc.hub.localServices.openAs(routeID, sp.dest.ref, sp.origin.OwnerID, printerSessionAllowance)
	})
}

func (sp *appnSplice) Receive(session lu62.Session, u lu62.Unit) ([]lu62.Output, error) {
	if session.Initiator == lu62.PartnerInitiated && u.IsBindRequest() {
		return sp.bind(session, u), nil
	}
	var to lu62.Session
	switch session {
	case sp.a:
		to = sp.b
	case sp.b:
		to = sp.a
	default:
		return nil, fmt.Errorf("unit on unknown session %s", session)
	}
	if !to.Valid() {
		return nil, fmt.Errorf("unit before the session's other half")
	}
	if session == sp.b && u.IsBindResponse() {
		sp.originBind = lu62.Unit{}
		if u.Negative() {
			log.Printf("%s: refused by the destination", sp.label)
		} else {
			log.Printf("%s: bound to %s", sp.label, sp.dest.ownerCP)
		}
		if sp.originRSCV != nil {
			restored, changed, err := lu62.RestoreResponseRSCV(u, sp.originRSCV)
			if err != nil {
				return nil, fmt.Errorf("BIND response: %w", err)
			}
			if changed {
				u = restored
			}
		}
	}
	return []lu62.Output{{Session: to, Unit: u}}, nil
}

func (sp *appnSplice) bind(session lu62.Session, u lu62.Unit) []lu62.Output {
	if sp.a.Valid() {
		return []lu62.Output{{Session: session, Unit: lu62.NegativeBindResponse(u, senseResourceUnavailable)}}
	}
	sp.a = session
	if slu := sp.svc.resolveSLU(sp.origin, sp.slu); slu != sp.slu {
		log.Printf("%s: SLU %s taken as %s", sp.label, sp.slu, slu)
		sp.slu = slu
	}
	if why, local := svcLocalRefusal(sp.slu); local {
		log.Printf("%s: refused: %s", sp.label, why)
		return []lu62.Output{{Session: session, Unit: lu62.NegativeBindResponse(u, senseResourceUnknown)}}
	}
	var via []appn.TG
	dest, ok := sp.svc.lookup(sp.origin.OwnerID, sp.slu)
	if !ok {
		dest, ok = sp.svc.behindNetworkNode(sp.origin.OwnerID, sp.slu, u)
	}
	if !ok {
		if r, hit := sp.svc.routeForBind(sp.origin, sp.slu, u); hit {
			dest, via, ok = r.dest, r.via, true
		} else if nn, again := sp.svc.searchAgainFor(sp.origin, sp.slu, u); again {
			// No route kept for this BIND: search again before refusing
			// it (SV40-0128 3.2.8.2.1, a BIND with no cached RSCV).
			log.Printf("%s: no route kept for the BIND; searching network node %s again", sp.label, nn.ownerCP)
			sp.searching, sp.originBind = true, u.Clone()
			bind := u.Clone()
			go sp.svc.locateBehind(nn, sp.slu, sp.plu, func(r *appn.Reply, err error) { sp.searched(bind, nn, r, err) })
			return nil
		}
	}
	return sp.forward(u, dest, via, ok)
}

// svcOwnLU reports whether an unqualified name is one of the
// concentrator's own LUs: SVC, its printer and APING LUs, the TN5250
// gateway, and any other local service. Only these are taken to be in
// SNUSNU when a BIND names them without a NETID.
func (s *appnService) svcOwnLU(name string) bool {
	switch name {
	case "SVC", "PRINTER", "PING", gatewayServiceLU:
		return true
	}
	return s != nil && s.hub != nil && s.hub.localServices != nil && s.hub.localServices.routeIDFor(name) != 0
}

// resolveSLU network-qualifies the SLU name of a BIND an origin sends
// through SVC. A node at the current level of SNA always qualifies it; a
// LEN or back-level node may omit the NETID (GA27-3136-20 6.3.20, Network
// Services Secondary LU Name Field), and then names an LU as its own node
// would: with its own network ID (SC30-3422-04 1.1.4.1). The rule for
// names in Locates, that an omitted NETID is the receiver's, does not
// apply to a BIND. An unqualified name is therefore, in order:
//
//   - one of the concentrator's own LUs, in SNUSNU;
//   - an LU in the origin's NETID that the origin's owner may reach;
//   - the one LU of that name, in any NETID, that the origin's owner may
//     reach, so a LEN node configured with a partner's bare name still
//     reaches a member in another network;
//   - otherwise an LU in the origin's NETID, which the directory then
//     does not know.
//
// A bare SNUSNU and qualified names are returned as they came.
func (s *appnService) resolveSLU(origin LocalPeer, slu string) string {
	if slu == "" || slu == appnServerNetID || strings.Contains(slu, ".") {
		return slu
	}
	if s.svcOwnLU(slu) {
		return appnServerNetID + "." + slu
	}
	if origin.NetID != "" {
		if _, ok := s.lookup(origin.OwnerID, origin.NetID+"."+slu); ok {
			return origin.NetID + "." + slu
		}
	}
	if name, ok := s.uniqueByName(origin.OwnerID, slu); ok {
		return name
	}
	if origin.NetID != "" {
		return origin.NetID + "." + slu
	}
	return slu
}

// uniqueByName finds the network-qualified name of the one LU 6.2 named
// name that userID may reach, as lookup would find it: published by a
// router in its owner's NETID, or registered by an end node on a native
// link to SVC. Two or more such LUs in different NETIDs find none.
func (s *appnService) uniqueByName(userID, name string) (string, bool) {
	found := map[string]bool{}
	for _, rs := range s.hub.sessions() {
		if rs.local || rs.closed.Load() || !s.hub.current(rs) || !s.hub.actorAllowed(userID, rs) {
			continue
		}
		rs.mu.Lock()
		if rs.snapshot != nil {
			for _, route := range rs.snapshot.Routes {
				unit := route.GetLogicalUnit()
				if unit.GetLu() == nil || unit.GetHostingCp() == nil || unit.Lu.Name != name ||
					!sourceLUValid(rs, route) || !sourceLUSupports62(route) {
					continue
				}
				found[unit.Lu.Netid+"."+unit.Lu.Name] = true
			}
		}
		rs.mu.Unlock()
	}
	var registered []string
	s.regMu.Lock()
	for _, reg := range s.registrations {
		for lu := range reg.lus {
			if _, n, ok := strings.Cut(lu, "."); ok && n == name {
				registered = append(registered, lu)
			}
		}
	}
	s.regMu.Unlock()
	for _, lu := range registered {
		if _, ok := s.registeredOnLink(userID, lu); ok {
			found[lu] = true
		}
	}
	if len(found) != 1 {
		return "", false
	}
	for lu := range found {
		return lu, true
	}
	return "", false
}

// svcLocalRefusal reports an SLU that names one of the concentrator's own
// LUs, and why SVC refuses to splice a session to it: SVC's dispatcher
// hands the sessions those LUs take to them before any splice. An
// unqualified name is SNUSNU's only when it is one of SVC's own LUs
// (resolveSLU qualifies the rest). A bare SNUSNU is the network ID
// configured as the partner's remote location name: no LU has that name
// in any network SVC knows, so it is refused with a hint.
func svcLocalRefusal(slu string) (string, bool) {
	if slu == appnServerNetID {
		return "the BIND names the network ID SNUSNU as its LU; configure the remote location as SNUSNU.SVC", true
	}
	if !strings.Contains(slu, ".") && (*appnService)(nil).svcOwnLU(slu) {
		slu = appnServerNetID + "." + slu
	}
	name, local := strings.CutPrefix(slu, appnServerNetID+".")
	switch {
	case !local:
		return "", false
	case name == gatewayServiceLU:
		return "no TN5250 pass-through to this system is running", true
	case name == "PING":
		return "SNUSNU.PING takes APING sessions only on the partner's own circuit to it", true
	}
	return fmt.Sprintf("SNUSNU.%s takes no sessions routed through SVC", name), true
}

// forward routes the origin's BIND on to dest, on via past SVC when the
// origin's route ends at SVC, or refuses it.
func (sp *appnSplice) forward(u lu62.Unit, dest appnDestination, via []appn.TG, ok bool) []lu62.Output {
	session := sp.a
	if !ok || (dest.ref == nil && !dest.native) {
		log.Printf("%s: refused: %s is not in the directory", sp.label, sp.slu)
		return []lu62.Output{{Session: session, Unit: lu62.NegativeBindResponse(u, senseResourceUnknown)}}
	}
	if dest.peer.RouterID == sp.origin.RouterID && dest.peer.NetID+"."+dest.peer.CP == sp.origin.NetID+"."+sp.origin.CP {
		log.Printf("%s: refused: %s is behind the origin's own CP", sp.label, sp.slu)
		return []lu62.Output{{Session: session, Unit: lu62.NegativeBindResponse(u, senseResourceUnknown)}}
	}
	forward, ok, err := lu62.AdvanceRSCV(u)
	var originRSCV []byte
	if err == nil && !ok {
		forward, originRSCV, ok = sp.svc.extendRoute(sp.origin, u, dest, via)
	}
	if err != nil || !ok {
		log.Printf("%s: refused: route selection vector has no hop past SVC", sp.label)
		return []lu62.Output{{Session: session, Unit: lu62.NegativeBindResponse(u, senseRouteSelection)}}
	}
	sp.dest, sp.originBind, sp.originRSCV = dest, u.Clone(), originRSCV
	sp.b = lu62.Session{Initiator: lu62.LocalInitiated, Number: 1}
	return []lu62.Output{{Session: sp.b, Open: &lu62.Open{LocalLU: sp.plu, PartnerLU: sp.slu, Mode: sp.mode}, Unit: forward}}
}

// searched continues the origin's BIND after SVC searched network node nn
// for the destination again: on the route nn found, or refused.
func (sp *appnSplice) searched(u lu62.Unit, nn appnDestination, r *appn.Reply, err error) {
	sp.owner.mu.Lock()
	defer sp.owner.mu.Unlock()
	if sp.owner.k.ended || !sp.searching {
		return
	}
	sp.searching = false
	var outs []lu62.Output
	if err != nil || r == nil || !r.Found || len(r.Route) == 0 {
		log.Printf("%s: refused: search again for %s at %s failed", sp.label, sp.slu, nn.ownerCP)
		sp.originBind = lu62.Unit{}
		outs = []lu62.Output{{Session: sp.a, Unit: lu62.NegativeBindResponse(u, senseResourceUnknown)}}
	} else {
		outs = sp.forward(u, nn, r.Route, true)
	}
	sp.owner.k.deliver(outs, nil)
	sp.svc.settle(sp.owner)
}

// SessionEnded ends the splice when either half is lost: resetting the
// other circuit makes its router end the session toward its partner. A
// destination lost before it answered the BIND refuses the origin's BIND.
func (sp *appnSplice) SessionEnded(session lu62.Session) ([]lu62.Output, error) {
	if session == sp.b && len(sp.originBind.RU) != 0 {
		log.Printf("%s: refused: %s ended the session before answering the BIND", sp.label, sp.slu)
		return sp.refuseOrigin(), nil
	}
	return nil, fmt.Errorf("session %s ended", session)
}

// OpenFailed refuses the origin's BIND when no circuit reaches the
// destination (its router is gone or its link is down).
func (sp *appnSplice) OpenFailed(session lu62.Session) ([]lu62.Output, error) {
	log.Printf("%s: refused: no circuit to %s", sp.label, sp.slu)
	if session != sp.b || len(sp.originBind.RU) == 0 {
		return nil, errors.New("destination circuit failed")
	}
	return sp.refuseOrigin(), nil
}

// refuseOrigin answers the origin's pending BIND with -RSP X'0801'.
func (sp *appnSplice) refuseOrigin() []lu62.Output {
	refusal := lu62.NegativeBindResponse(sp.originBind, senseResourceUnavailable)
	sp.originBind, sp.b = lu62.Unit{}, lu62.Session{}
	return []lu62.Output{{Session: sp.a, Unit: refusal}}
}

func (sp *appnSplice) Tick() ([]lu62.Output, error) { return nil, nil }
