package server

import (
	"context"
	"errors"
	"fmt"
	"log"
	"regexp"
	"sync"
	"time"

	"github.com/friedkiwi/snusnu/concentrator/internal/store"
	wire "github.com/friedkiwi/snusnu/concentrator/internal/wire/routesv1"
	"github.com/friedkiwi/snusnu/sna"
	"github.com/google/uuid"
	"google.golang.org/protobuf/proto"
)

const serviceRouterID = "00000000-0000-4000-8000-000000000001"
const serviceOwnerID = "concentrator"
const serviceMACSuffix = 0xffffff

// LocalPeer is stamped from the authenticated router session and its live LU
// advertisement. Services can use OwnerID to keep per-user data isolated.
type LocalPeer struct {
	RouterID, OwnerID, NetID, CP, LU string
}

func (p LocalPeer) SNAPeer() sna.Peer {
	return sna.Peer{Principal: p.OwnerID, NetID: p.NetID, CP: p.CP, LU: p.LU}
}

type localDelivery struct {
	Envelope *wire.WsEnvelope
	Peer     LocalPeer
	// retired is the hub's final notice for circuit ID retiredID.
	retired   bool
	retiredID string
	size      int // queue budget bytes; zero for lifecycle messages
}

// Each circuit has its own delivery queue and worker, so one slow circuit
// cannot delay another. Lifecycle messages (open, open result, ready, close,
// reset and the hub's retirement notice) are always queued; at most this
// many events and credits, and bytes of them, wait per circuit. Credit is
// granted only as a service consumes data, so a well-behaved router stays
// far below these limits; an overflowing circuit is reset with
// RESET_REASON_QUEUE.
const (
	maxLocalQueuedMessages = 64
	maxLocalQueuedBytes    = maxCircuitWindow + maxCircuitControlBytes
)

type localQueue struct {
	items    []localDelivery
	budgeted int
	bytes    int
}

// localService is a concentrator-owned LU hosted by SNUSNU.SVC. The handler
// decides an incoming open synchronously and receives subsequent events for
// that circuit. Source authorization is specific to the service and profile.
// Handle runs on per-circuit workers: a Concurrent service must accept calls
// for different circuits at the same time; the registry serializes calls to
// all other services.
type localService struct {
	LU           string
	Types        []wire.LuType
	AcceptSource func(*wire.RouteExport, wire.CircuitProfile) bool
	Handle       func(*wire.WsEnvelope, LocalPeer)
	Concurrent   bool
}

type localServiceRegistry struct {
	hub       *routerHub
	ctx       context.Context
	byRoute   map[uint64]localService
	byCircuit map[string]uint64
	mu        sync.Mutex
	nextID    uint64
	pending   map[uint64]uint64 // request ID -> service route ID
	// expect holds, for a service's session opens, the authenticated peer
	// whose LU route alone the open may target.
	expect map[uint64]LocalPeer
	// actor holds, for a service's open on a user's behalf, that user's ID:
	// the hub applies the user's blocks to the open and its circuit.
	actor   map[uint64]string
	serial  sync.Mutex // serializes non-concurrent services
	queueMu sync.Mutex
	queues  map[string]*localQueue
}

// deliveryKey orders a message with the rest of its circuit; a rejected
// open result has no circuit and is keyed by its request.
func deliveryKey(e *wire.WsEnvelope) (string, bool) {
	var idBytes []byte
	switch body := e.Body.(type) {
	case *wire.WsEnvelope_OpenResult:
		if !body.OpenResult.Accepted {
			return fmt.Sprintf("request:%d", body.OpenResult.RequestId), true
		}
		idBytes = body.OpenResult.CircuitId
	case *wire.WsEnvelope_IncomingOpen:
		idBytes = body.IncomingOpen.CircuitId
	case *wire.WsEnvelope_OpenReady:
		idBytes = body.OpenReady.CircuitId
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

// enqueueLocal hands a message to a local service without blocking. It
// never drops a lifecycle message; it refuses an event or credit only when
// that circuit's queue is full, and the caller then resets the circuit.
func (h *routerHub) enqueueLocal(c *routerSession, e *wire.WsEnvelope) sendResult {
	s := h.localServices
	if s == nil {
		return sendGone
	}
	if result := e.GetOpenResult(); result != nil {
		if _, ok := s.pendingRoute(result.RequestId); !ok {
			return sendGone
		}
	}
	key, ok := deliveryKey(e)
	if !ok {
		return sendGone
	}
	peer := LocalPeer{}
	if e.GetOpenResult() == nil || e.GetOpenResult().Accepted {
		value, ok := h.circuits.Load(key)
		if !ok {
			return sendGone
		}
		circuit := value.(*wsCircuit)
		peer = circuit.sourcePeer
		if circuit.source == c {
			peer = circuit.targetPeer
		}
	}
	delivery := localDelivery{Envelope: proto.Clone(e).(*wire.WsEnvelope), Peer: peer}
	if e.GetCircuitEvent() != nil || e.GetCircuitCredit() != nil {
		delivery.size = proto.Size(e)
	}
	if !s.push(key, delivery) {
		return sendCircuitFull
	}
	return sendOK
}

// retired queues the hub's final notice for a circuit behind its messages.
func (s *localServiceRegistry) retired(id string) {
	s.push(id, localDelivery{retired: true, retiredID: id})
}

func (s *localServiceRegistry) push(key string, d localDelivery) bool {
	s.queueMu.Lock()
	defer s.queueMu.Unlock()
	q := s.queues[key]
	if q == nil {
		q = &localQueue{}
		s.queues[key] = q
		go s.drain(key, q)
	}
	if d.size > 0 {
		// A newer credit supersedes a queued one for the same circuit.
		if last := len(q.items) - 1; d.Envelope.GetCircuitCredit() != nil && last >= 0 && q.items[last].Envelope.GetCircuitCredit() != nil {
			q.bytes += d.size - q.items[last].size
			q.items[last] = d
			return true
		}
		if q.budgeted+1 > maxLocalQueuedMessages || q.bytes+d.size > maxLocalQueuedBytes {
			log.Printf("local service queue full for %s; resetting circuit", key)
			return false
		}
		q.budgeted++
		q.bytes += d.size
	}
	q.items = append(q.items, d)
	return true
}

// drain is one circuit's worker. It exits, removing the queue, once empty.
func (s *localServiceRegistry) drain(key string, q *localQueue) {
	for {
		s.queueMu.Lock()
		if len(q.items) == 0 {
			delete(s.queues, key)
			s.queueMu.Unlock()
			return
		}
		d := q.items[0]
		q.items[0] = localDelivery{}
		q.items = q.items[1:]
		if d.size > 0 {
			q.budgeted--
			q.bytes -= d.size
		}
		s.queueMu.Unlock()
		if s.ctx != nil && s.ctx.Err() != nil {
			continue
		}
		if d.retired {
			s.retire(d.retiredID)
			continue
		}
		s.handle(d.Envelope, d.Peer)
	}
}

// retire ends a service's state for a circuit the hub has retired, unless a
// close or reset already did.
func (s *localServiceRegistry) retire(id string) {
	s.mu.Lock()
	routeID, ok := s.byCircuit[id]
	delete(s.byCircuit, id)
	s.mu.Unlock()
	if ok {
		s.call(s.byRoute[routeID], &wire.WsEnvelope{Body: &wire.WsEnvelope_CircuitReset{CircuitReset: &wire.CircuitReset{CircuitId: uuidBytes(id), Reason: wire.ResetReason_RESET_REASON_REMOTE_LINK}}}, LocalPeer{})
	}
}

func (s *localServiceRegistry) call(service localService, envelope *wire.WsEnvelope, peer LocalPeer) {
	if !service.Concurrent {
		s.serial.Lock()
		defer s.serial.Unlock()
	}
	service.Handle(envelope, peer)
}

// openFrom starts a circuit as a concentrator-owned LU. The result and later
// events are delivered to that service's Handle callback. The target must be
// a live router LU route; the hub validates its owner and generation. It is
// for the QA probe; services open sessions with openSession.
func (s *localServiceRegistry) openFrom(serviceRouteID uint64, target *wire.RouteReference, profile wire.CircuitProfile) (uint64, error) {
	return s.openWith(serviceRouteID, target, profile, 1500, nil)
}

// openSession opens a CIRCUIT_PROFILE_SESSION_V1 circuit from a service LU
// toward a router LU route, on behalf of peer: the authenticated source of
// a circuit that peer's router opened to the service. Besides the checks
// the hub applies to every open (a live, current target router and route,
// an LU route in that router's NETID, policy, circuit and pending-open
// caps), the target route must belong to the same router and owner as peer
// and name the same LU, and the open counts against that owner's service
// circuits (SNUSNU_SERVICE_CIRCUITS_PER_OWNER). A nil error means the
// request was made; its OpenResult, accepted or not, reaches the service's
// Handle with the returned request ID. A service may hold its own lock
// across the call: the result is always delivered later, on a worker.
func (s *localServiceRegistry) openSession(serviceRouteID uint64, target *wire.RouteReference, peer LocalPeer, receiveAllowance uint64) (uint64, error) {
	if peer.RouterID == "" || peer.OwnerID == "" || !peer.SNAPeer().Valid() {
		return 0, errors.New("session open without an authenticated peer")
	}
	return s.openWith(serviceRouteID, target, wire.CircuitProfile_CIRCUIT_PROFILE_SESSION_V1, receiveAllowance, &peer)
}

// openAs opens a CIRCUIT_PROFILE_SESSION_V1 circuit from a service LU
// toward any router LU route on behalf of the user actorID: the hub checks
// the open, and keeps checking the circuit, against that user's blocks as
// if the user's own router had opened it, and counts it against the
// user's service circuits to that router.
func (s *localServiceRegistry) openAs(serviceRouteID uint64, target *wire.RouteReference, actorID string, receiveAllowance uint64) (uint64, error) {
	if actorID == "" || actorID == serviceOwnerID {
		return 0, errors.New("service open without a user")
	}
	return s.open(serviceRouteID, target, wire.CircuitProfile_CIRCUIT_PROFILE_SESSION_V1, receiveAllowance, nil, actorID)
}

// actorFor returns the user a pending service open acts for, or "".
func (s *localServiceRegistry) actorFor(requestID uint64) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.actor[requestID]
}

func (s *localServiceRegistry) openWith(serviceRouteID uint64, target *wire.RouteReference, profile wire.CircuitProfile, receiveAllowance uint64, expect *LocalPeer) (uint64, error) {
	return s.open(serviceRouteID, target, profile, receiveAllowance, expect, "")
}

func (s *localServiceRegistry) open(serviceRouteID uint64, target *wire.RouteReference, profile wire.CircuitProfile, receiveAllowance uint64, expect *LocalPeer, actorID string) (uint64, error) {
	if s == nil || s.hub == nil || s.hub.local == nil || target == nil || serviceRouteID < 2 ||
		receiveAllowance == 0 || receiveAllowance > maxCircuitWindow {
		return 0, errors.New("invalid local service open")
	}
	service, ok := s.byRoute[serviceRouteID]
	if !ok {
		return 0, errors.New("unknown local service")
	}
	if profile == wire.CircuitProfile_CIRCUIT_PROFILE_SESSION_V1 {
		supports62 := false
		for _, kind := range service.Types {
			supports62 = supports62 || kind == wire.LuType_LU_TYPE_6_2
		}
		if !supports62 {
			return 0, errors.New("session circuit requires LU 6.2 service")
		}
	}
	s.mu.Lock()
	s.nextID++
	requestID := s.nextID
	s.pending[requestID] = serviceRouteID
	if expect != nil {
		s.expect[requestID] = *expect
	}
	if actorID != "" {
		s.actor[requestID] = actorID
	}
	s.mu.Unlock()
	source := &wire.RouteReference{RouterId: uuidBytes(serviceRouterID), Epoch: uuidBytes(s.hub.local.epoch), RouteId: serviceRouteID, RouteGeneration: 1}
	err := s.hub.open(s.hub.local, &wire.OpenRequest{RequestId: requestID, SourceRoute: source, Target: target, Profile: profile, ReceiveAllowanceBytes: receiveAllowance})
	if err != nil {
		s.mu.Lock()
		delete(s.pending, requestID)
		delete(s.expect, requestID)
		delete(s.actor, requestID)
		s.mu.Unlock()
		return 0, err
	}
	return requestID, nil
}

// routeIDFor returns the route ID of the service LU named lu, or 0.
func (s *localServiceRegistry) routeIDFor(lu string) uint64 {
	for id, service := range s.byRoute {
		if service.LU == lu {
			return id
		}
	}
	return 0
}

// targetAllowed reports whether a service's open may reach route on
// target: always for an open without an expected peer, otherwise only the
// expected peer's own LU route.
func (s *localServiceRegistry) targetAllowed(requestID uint64, target *routerSession, route *wire.RouteExport) bool {
	s.mu.Lock()
	expect, ok := s.expect[requestID]
	s.mu.Unlock()
	if !ok {
		return true
	}
	if target == nil || route == nil || target.local {
		return false
	}
	got := routePeer(target, route)
	return got.RouterID == expect.RouterID && got.OwnerID == expect.OwnerID && got.NetID == expect.NetID && got.LU == expect.LU
}

func (s *localServiceRegistry) pendingRoute(requestID uint64) (uint64, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	id, ok := s.pending[requestID]
	return id, ok
}

func (s *localServiceRegistry) bindCircuit(requestID uint64, circuitID string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	routeID, ok := s.pending[requestID]
	if ok {
		s.byCircuit[circuitID] = routeID
	}
	return ok
}

func localLUTypeLabel(kind wire.LuType) string {
	switch kind {
	case wire.LuType_LU_TYPE_0:
		return "LU 0"
	case wire.LuType_LU_TYPE_1:
		return "LU 1"
	case wire.LuType_LU_TYPE_2:
		return "LU 2"
	case wire.LuType_LU_TYPE_3:
		return "LU 3"
	case wire.LuType_LU_TYPE_4:
		return "LU 4"
	case wire.LuType_LU_TYPE_6_1:
		return "LU 6.1"
	case wire.LuType_LU_TYPE_6_2:
		return "LU 6.2"
	case wire.LuType_LU_TYPE_7:
		return "LU 7"
	default:
		return ""
	}
}

func (s *localServiceRegistry) accepts(ref *wire.RouteReference, source *wire.RouteExport, profile wire.CircuitProfile) bool {
	if ref == nil {
		return false
	}
	service, ok := s.byRoute[ref.RouteId]
	return ok && service.AcceptSource(source, profile)
}

func (s *localServiceRegistry) handle(envelope *wire.WsEnvelope, peer LocalPeer) {
	if envelope == nil {
		return
	}
	if result := envelope.GetOpenResult(); result != nil {
		s.mu.Lock()
		routeID, ok := s.pending[result.RequestId]
		delete(s.pending, result.RequestId)
		delete(s.expect, result.RequestId)
		delete(s.actor, result.RequestId)
		s.mu.Unlock()
		if !ok {
			return
		}
		if result.Accepted {
			if id, valid := uuidString(result.CircuitId); valid {
				s.mu.Lock()
				s.byCircuit[id] = routeID
				s.mu.Unlock()
			}
		}
		s.call(s.byRoute[routeID], envelope, peer)
		return
	}
	if open := envelope.GetIncomingOpen(); open != nil {
		service, ok := s.byRoute[open.Target.GetRouteId()]
		if !ok {
			_ = s.hub.decision(s.hub.local, &wire.OpenDecision{CircuitId: open.CircuitId, Reason: wire.OpenFailure_OPEN_FAILURE_UNSUPPORTED})
			return
		}
		id, ok := uuidString(open.CircuitId)
		if !ok {
			return
		}
		s.call(service, envelope, peer)
		if value, active := s.hub.circuits.Load(id); active {
			c := value.(*wsCircuit)
			c.mu.Lock()
			pending := c.pending
			c.mu.Unlock()
			if pending {
				_ = s.hub.decision(s.hub.local, &wire.OpenDecision{CircuitId: open.CircuitId, Reason: wire.OpenFailure_OPEN_FAILURE_UNSUPPORTED})
				return
			}
			s.mu.Lock()
			s.byCircuit[id] = open.Target.RouteId
			s.mu.Unlock()
		}
		return
	}
	var idBytes []byte
	switch body := envelope.Body.(type) {
	case *wire.WsEnvelope_OpenReady:
		idBytes = body.OpenReady.CircuitId
	case *wire.WsEnvelope_CircuitEvent:
		idBytes = body.CircuitEvent.CircuitId
	case *wire.WsEnvelope_CircuitCredit:
		idBytes = body.CircuitCredit.CircuitId
	case *wire.WsEnvelope_CircuitClose:
		idBytes = body.CircuitClose.CircuitId
	case *wire.WsEnvelope_CircuitReset:
		idBytes = body.CircuitReset.CircuitId
	default:
		return
	}
	id, ok := uuidString(idBytes)
	if !ok {
		return
	}
	s.mu.Lock()
	routeID, ok := s.byCircuit[id]
	if !ok {
		s.mu.Unlock()
		return
	}
	if envelope.GetCircuitClose() != nil || envelope.GetCircuitReset() != nil {
		delete(s.byCircuit, id)
	}
	s.mu.Unlock()
	s.call(s.byRoute[routeID], envelope, peer)
}

var localServiceName = regexp.MustCompile(`^[A-Z@#$][A-Z0-9@#$]{0,7}$`)

// registerLocalServices publishes a CP and its service LUs as one local route
// origin. Register all services before accepting router connections; ctx must
// remain live for the hub's lifetime. Route IDs follow declaration order.
func (h *routerHub) registerLocalServices(ctx context.Context, services ...localService) error {
	if h.local != nil || ctx == nil || len(services) == 0 || len(services) > 255 {
		return errors.New("local services already registered or absent")
	}
	registry := &localServiceRegistry{hub: h, ctx: ctx, byRoute: make(map[uint64]localService), byCircuit: make(map[string]uint64), pending: make(map[uint64]uint64), expect: make(map[uint64]LocalPeer), actor: make(map[uint64]string), queues: make(map[string]*localQueue)}
	epoch := uuid.NewString()
	name := func(value string) *wire.SnaName { return &wire.SnaName{Netid: "SNUSNU", Name: value} }
	routes := []*wire.RouteExport{{Id: 1, Generation: 1, Resource: &wire.RouteExport_ControlPoint{ControlPoint: name("SVC")}}}
	seen := map[string]bool{}
	for i, service := range services {
		if !localServiceName.MatchString(service.LU) || seen[service.LU] || len(service.Types) == 0 || service.AcceptSource == nil || service.Handle == nil {
			return errors.New("invalid or duplicate local service")
		}
		types := map[wire.LuType]bool{}
		for _, kind := range service.Types {
			if localLUTypeLabel(kind) == "" || types[kind] {
				return errors.New("invalid or duplicate local service LU type")
			}
			types[kind] = true
		}
		seen[service.LU] = true
		id := uint64(i + 2)
		registry.byRoute[id] = service
		routes = append(routes, &wire.RouteExport{Id: id, Generation: 1, Resource: &wire.RouteExport_LogicalUnit{LogicalUnit: &wire.LuReachability{Lu: name(service.LU), HostingCp: name("SVC"), SupportedTypes: append([]wire.LuType(nil), service.Types...)}}})
	}
	local := &routerSession{
		local:  true,
		router: store.Router{ID: serviceRouterID, OwnerID: serviceOwnerID, DisplayName: "SNUSNU services"},
		epoch:  epoch, allowedNetID: "SNUSNU", subprotocol: "snusnu.v2",
		queued: make(map[string]int), connectedAt: time.Now(),
		snapshot: &wire.RouteSnapshot{Epoch: uuidBytes(epoch), Revision: 1, Routes: routes},
	}
	h.local = local
	h.localServices = registry
	return nil
}
