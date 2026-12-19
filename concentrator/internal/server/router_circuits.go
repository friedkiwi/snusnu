package server

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"sync"
	"sync/atomic"
	"time"

	"github.com/friedkiwi/snusnu/concentrator/internal/store"
	wire "github.com/friedkiwi/snusnu/concentrator/internal/wire/routesv1"
	"github.com/google/uuid"
	"google.golang.org/protobuf/proto"
)

type wsCircuit struct {
	mu             sync.Mutex
	discardQueued  atomic.Bool
	source, target *routerSession
	requestID      uint64
	targetRef      *wire.RouteReference
	sourceRef      *wire.RouteReference
	sourcePeer     LocalPeer
	targetPeer     LocalPeer
	// sourceHost and targetHost are the NETID.CP hosting each end's LU
	// route at open, empty for a CP route. An active circuit outlives its
	// LU route while its router still publishes that CP (routeValid).
	sourceHost, targetHost string
	// active is set once both ends accepted the open. It is atomic since
	// routeValid also runs without mu, on queued messages.
	active         atomic.Bool
	profile        wire.CircuitProfile
	pending        bool
	allowance      [2]uint64 // data bytes each side may send
	sent           [2]uint64
	openedAt       time.Time
	activatedAt    time.Time
	lastActivityAt time.Time
	events         [2]uint64
	peakQueued     uint64
	closed         bool
	counted        bool
	// pairs and pairKey hold this circuit's (source owner, target) slot.
	pairs   *pairCounter
	pairKey string
	// actor is the user a local service opened the circuit for (the TN5250
	// gateway's signed-on user); that user's blocks apply to the circuit as
	// if it came from their own router. Set at open, then read-only.
	actor string
	// Token buckets for DLC type 1 and link-ready events per direction.
	controlTokens [2]float64
	controlAt     [2]time.Time
}

// pairCounter counts circuits from one source owner to one target router.
type pairCounter struct {
	mu     sync.Mutex
	counts map[string]int
}

func (p *pairCounter) reserve(key string, limit int) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.counts == nil {
		p.counts = make(map[string]int)
	}
	if p.counts[key] >= limit {
		return false
	}
	p.counts[key]++
	return true
}

func (p *pairCounter) release(key string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.counts[key]--; p.counts[key] <= 0 {
		delete(p.counts, key)
	}
}

func (p *pairCounter) count(key string) int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.counts[key]
}

// errCircuitIgnored marks a message for a circuit that is closed, unknown,
// still opening or not the sender's. Such late messages are ignored.
var errCircuitIgnored = errors.New("message for a closed or unknown circuit")

const circuitTombstone = time.Minute

func (h *routerHub) retireCircuit(id string, c *wsCircuit) {
	h.circuits.CompareAndDelete(id, c)
	h.tombstones.Store(id, time.Now().Add(circuitTombstone))
	if h.localServices != nil && (c.source != nil && c.source.local || c.target != nil && c.target.local) {
		// Tell the local service directly, after anything already queued
		// for the circuit, so its state never outlives the circuit.
		h.localServices.retired(id)
	}
}

func (h *routerHub) isTombstoned(id string) bool {
	value, ok := h.tombstones.Load(id)
	return ok && time.Now().Before(value.(time.Time))
}

func (h *routerHub) expireCircuits(now time.Time) {
	h.tombstones.Range(func(key, value any) bool {
		if !now.Before(value.(time.Time)) {
			h.tombstones.Delete(key)
		}
		return true
	})
	idle := h.limits().CircuitIdleTimeout
	h.circuits.Range(func(key, value any) bool {
		id, c := key.(string), value.(*wsCircuit)
		c.mu.Lock()
		if !c.closed && c.pending && now.Sub(c.openedAt) >= 10*time.Second {
			c.discardQueued.Store(true)
			h.send(c.source, &wire.WsEnvelope{Body: &wire.WsEnvelope_OpenResult{OpenResult: &wire.OpenResult{RequestId: c.requestID, Accepted: false, Reason: wire.OpenFailure_OPEN_FAILURE_BUSY}}}, "", 0)
			h.send(c.target, &wire.WsEnvelope{Body: &wire.WsEnvelope_CircuitReset{CircuitReset: &wire.CircuitReset{CircuitId: uuidBytes(id), Reason: wire.ResetReason_RESET_REASON_REMOTE_LINK}}}, "", 0)
			c.closed = true
			releaseCircuitValue(c)
			h.archiveCircuitLocked(id, c, "open timeout", "system", "")
			h.retireCircuit(id, c)
		} else if !c.closed && !c.pending && idle > 0 && !c.source.local && !c.target.local && now.Sub(c.lastActivityAt) >= idle {
			// Circuits to local services rely on the services' own timers.
			h.resetCircuitValue(id, c, wire.ResetReason_RESET_REASON_IDLE, "system", "", "idle timeout")
		}
		c.mu.Unlock()
		return true
	})
}

func (h *routerHub) circuitCount(c *routerSession) int {
	return int(c.circuitCount.Load())
}

func reservePendingRequest(c *routerSession, requestID uint64) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.pendingRequests == nil {
		c.pendingRequests = make(map[uint64]struct{})
	}
	if _, exists := c.pendingRequests[requestID]; exists {
		return false
	}
	c.pendingRequests[requestID] = struct{}{}
	return true
}

func releasePendingRequest(c *routerSession, requestID uint64) {
	c.mu.Lock()
	delete(c.pendingRequests, requestID)
	c.mu.Unlock()
}

// releaseCircuitRequest requires c.mu. Pending circuits own their source
// request reservation and a pending slot at the target from insertion until
// their opening resolves or teardown.
func releaseCircuitRequest(c *wsCircuit) {
	if !c.pending {
		return
	}
	c.pending = false
	releasePendingRequest(c.source, c.requestID)
	c.target.pendingIn.Add(-1)
}

func reserveCircuit(source, target *routerSession) bool {
	if source.circuitCount.Add(1) > maxWSCircuits {
		source.circuitCount.Add(-1)
		return false
	}
	if target.circuitCount.Add(1) > maxWSCircuits {
		target.circuitCount.Add(-1)
		source.circuitCount.Add(-1)
		return false
	}
	return true
}

// releaseCircuitValue requires c.mu and releases each reservation once.
func releaseCircuitValue(c *wsCircuit) {
	releaseCircuitRequest(c)
	if !c.counted {
		return
	}
	c.counted = false
	c.source.circuitCount.Add(-1)
	c.target.circuitCount.Add(-1)
	if c.pairs != nil {
		c.pairs.release(c.pairKey)
	}
}

// routeValid reports whether both ends of c are still reachable. A pending
// circuit needs both its routes as referenced. An active one also keeps an
// end whose LU route was withdrawn while the router, on the same
// connection, still publishes the LU's hosting CP: in APPN a Register
// Delete, or the end of an end node's CP-CP sessions, removes directory
// entries only (SC30-3422 2.8.5.10), and the LU-LU sessions already bound
// continue. New opens to the LU are refused, since they need its route.
func (h *routerHub) routeValid(c *wsCircuit) bool {
	active := c.active.Load()
	if !h.endValid(c.target, c.targetRef, c.targetHost, active) {
		return false
	}
	return c.sourceRef == nil || h.endValid(c.source, c.sourceRef, c.sourceHost, active)
}

// endValid reports whether one circuit end is reachable: its route, or for
// an active circuit to an LU, the LU's hosting CP route on the same
// connection of the same router.
func (h *routerHub) endValid(owner *routerSession, ref *wire.RouteReference, host string, active bool) bool {
	if h.routeForRef(owner, ref) != nil {
		return true
	}
	if !active || host == "" || owner == nil || owner.closed.Load() || !h.isCurrent(owner) ||
		string(ref.GetRouterId()) != string(uuidBytes(owner.router.ID)) || string(ref.GetEpoch()) != string(uuidBytes(owner.epoch)) {
		return false
	}
	owner.mu.Lock()
	defer owner.mu.Unlock()
	if owner.snapshot == nil {
		return false
	}
	for _, route := range owner.snapshot.Routes {
		if cp := route.GetControlPoint(); cp != nil && cp.Netid+"."+cp.Name == host {
			return true
		}
	}
	return false
}

// routeHost is the NETID.CP hosting an LU route, or empty for a CP route.
func routeHost(route *wire.RouteExport) string {
	cp := route.GetLogicalUnit().GetHostingCp()
	if cp == nil || cp.Netid == "" || cp.Name == "" {
		return ""
	}
	return cp.Netid + "." + cp.Name
}

func (h *routerHub) routeForRef(owner *routerSession, ref *wire.RouteReference) *wire.RouteExport {
	if owner == nil || ref == nil ||
		string(ref.RouterId) != string(uuidBytes(owner.router.ID)) ||
		string(ref.Epoch) != string(uuidBytes(owner.epoch)) ||
		ref.RouteId == 0 || ref.RouteGeneration == 0 {
		return nil
	}
	owner.mu.Lock()
	defer owner.mu.Unlock()
	if owner.snapshot == nil {
		return nil
	}
	for _, route := range owner.snapshot.Routes {
		if route.Id == ref.RouteId && route.Generation == ref.RouteGeneration {
			return route
		}
	}
	return nil
}

func sourceLUValid(owner *routerSession, route *wire.RouteExport) bool {
	unit := route.GetLogicalUnit()
	if owner == nil || unit.GetLu() == nil || unit.GetHostingCp() == nil {
		return false
	}
	return unit.GetLu().GetNetid() == owner.allowedNetID && unit.GetHostingCp().GetNetid() == owner.allowedNetID
}
func sourceLUSupports62(route *wire.RouteExport) bool {
	for _, kind := range route.GetLogicalUnit().GetSupportedTypes() {
		if kind == wire.LuType_LU_TYPE_6_2 {
			return true
		}
	}
	return false
}

// routePeer stamps a circuit end from its live LU route.
func routePeer(owner *routerSession, route *wire.RouteExport) LocalPeer {
	unit := route.GetLogicalUnit()
	if unit.GetLu() == nil {
		return LocalPeer{}
	}
	return LocalPeer{RouterID: owner.router.ID, OwnerID: owner.router.OwnerID, NetID: unit.GetLu().GetNetid(), CP: unit.GetHostingCp().GetName(), LU: unit.GetLu().GetName()}
}

func (h *routerHub) rejectOpen(source *routerSession, requestID uint64, reason wire.OpenFailure) {
	h.send(source, &wire.WsEnvelope{Body: &wire.WsEnvelope_OpenResult{OpenResult: &wire.OpenResult{RequestId: requestID, Accepted: false, Reason: reason}}}, "", 0)
	h.a.debugSNA("open rejected router=%s request=%d reason=%s", source.router.ID, requestID, reason)
}

func (h *routerHub) open(source *routerSession, req *wire.OpenRequest) error {
	if req != nil {
		h.a.debugSNA("open request router=%s request=%d source_route=%v target_route=%v profile=%s receive_allowance=%d",
			source.router.ID, req.RequestId, req.SourceRoute, req.Target, req.Profile, req.ReceiveAllowanceBytes)
	}
	if req == nil || req.RequestId == 0 || req.Target == nil {
		return protocolError("invalid open request")
	}
	if source.subprotocol == "snusnu.v1" && req.SourceRoute != nil {
		return protocolError("source route requires snusnu.v2")
	}
	if source.subprotocol == "snusnu.v2" && req.SourceRoute == nil {
		return protocolError("snusnu.v2 open requires source LU route")
	}
	if !reservePendingRequest(source, req.RequestId) {
		return protocolError("duplicate outstanding request ID")
	}
	requestOwnedByCircuit := false
	defer func() {
		if !requestOwnedByCircuit {
			releasePendingRequest(source, req.RequestId)
		}
	}()
	if req.ReceiveAllowanceBytes == 0 || req.ReceiveAllowanceBytes > maxCircuitWindow {
		h.rejectOpen(source, req.RequestId, wire.OpenFailure_OPEN_FAILURE_PROTOCOL)
		return nil
	}
	if req.Profile != wire.CircuitProfile_CIRCUIT_PROFILE_NATIVE_DLC && req.Profile != wire.CircuitProfile_CIRCUIT_PROFILE_SESSION_V1 ||
		req.Profile == wire.CircuitProfile_CIRCUIT_PROFILE_SESSION_V1 && source.subprotocol != "snusnu.v2" {
		h.rejectOpen(source, req.RequestId, wire.OpenFailure_OPEN_FAILURE_UNSUPPORTED)
		return nil
	}
	ref := req.Target
	if req.SourceRoute != nil && !sourceLUValid(source, h.routeForRef(source, req.SourceRoute)) {
		h.rejectOpen(source, req.RequestId, wire.OpenFailure_OPEN_FAILURE_FORBIDDEN)
		return nil
	}
	targetID, ok := uuidString(ref.RouterId)
	if !ok || len(ref.Epoch) != 16 || ref.RouteId == 0 || ref.RouteGeneration == 0 {
		return protocolError("invalid route reference")
	}
	target := h.session(targetID)
	limits := h.limits()
	pairLimit := limits.CircuitsPerPeer
	if target != nil && target.local {
		pairLimit = limits.ServiceCircuitsPerOwner
	}
	pairKey := ""
	if target != nil {
		pairKey = source.router.OwnerID + "\x00" + target.router.ID
	}
	if source.local && target != nil {
		// A service's own open counts against the target owner's service
		// circuits, the same slot as that owner's opens to the services.
		pairLimit = limits.ServiceCircuitsPerOwner
		pairKey = target.router.OwnerID + "\x00" + source.router.ID
	}
	actor := ""
	if source.local && h.localServices != nil {
		actor = h.localServices.actorFor(req.RequestId)
	}
	if actor != "" && target != nil {
		// A service open on a user's behalf counts against that user's
		// service circuits to the target router.
		pairLimit = limits.ServiceCircuitsPerOwner
		pairKey = "user\x00" + actor + "\x00" + target.router.ID
	}
	reason := wire.OpenFailure_OPEN_FAILURE_ROUTE_GONE
	if target != nil && target != source {
		if target.local && req.SourceRoute == nil {
			reason = wire.OpenFailure_OPEN_FAILURE_UNSUPPORTED
		} else if target.local && (h.localServices == nil || !h.localServices.accepts(req.Target, h.routeForRef(source, req.SourceRoute), req.Profile)) {
			reason = wire.OpenFailure_OPEN_FAILURE_UNSUPPORTED
		} else if source.local && (target.local || h.localServices == nil || !h.localServices.targetAllowed(req.RequestId, target, h.routeForRef(target, ref))) {
			reason = wire.OpenFailure_OPEN_FAILURE_FORBIDDEN
		} else if !h.allowed(source, target) || !h.actorAllowed(actor, target) {
			reason = wire.OpenFailure_OPEN_FAILURE_FORBIDDEN
		} else if req.SourceRoute != nil && (target.subprotocol != "snusnu.v2" || !sourceLUValid(target, h.routeForRef(target, ref))) {
			reason = wire.OpenFailure_OPEN_FAILURE_UNSUPPORTED
		} else if busy := openBusyLimit(h.circuitCount(source), h.circuitCount(target), int(target.pendingIn.Load()), limits.PendingOpensPerTarget, h.pairs.count(pairKey), pairLimit, target.local || source.local || actor != ""); busy != "" {
			// A refused open is otherwise visible only as the guest's
			// session failure; say which limit it hit.
			log.Printf("circuit open refused: %s (source router %s, target router %s)", busy, source.router.ID, target.router.ID)
			reason = wire.OpenFailure_OPEN_FAILURE_BUSY
		} else {
			candidate := &wsCircuit{source: source, target: target, targetRef: proto.Clone(ref).(*wire.RouteReference), profile: req.Profile, openedAt: time.Now(), lastActivityAt: time.Now(), actor: actor}
			if req.SourceRoute != nil {
				candidate.sourceRef = proto.Clone(req.SourceRoute).(*wire.RouteReference)
				sourceRoute := h.routeForRef(source, req.SourceRoute)
				candidate.sourcePeer, candidate.sourceHost = routePeer(source, sourceRoute), routeHost(sourceRoute)
			}
			targetRoute := h.routeForRef(target, ref)
			candidate.targetPeer, candidate.targetHost = routePeer(target, targetRoute), routeHost(targetRoute)
			if h.routeValid(candidate) {
				if !h.pairs.reserve(pairKey, pairLimit) {
					reason = wire.OpenFailure_OPEN_FAILURE_BUSY
				} else if !reserveCircuit(source, target) {
					h.pairs.release(pairKey)
					reason = wire.OpenFailure_OPEN_FAILURE_BUSY
				} else {
					candidate.counted = true
					candidate.pairs, candidate.pairKey = &h.pairs, pairKey
					id := uuid.NewString()
					candidate.requestID = req.RequestId
					candidate.pending = true
					target.pendingIn.Add(1)
					candidate.allowance[1] = req.ReceiveAllowanceBytes
					h.circuits.Store(id, candidate)
					h.debugCircuitState(id, "open_pending", candidate)
					requestOwnedByCircuit = true
					if h.send(target, &wire.WsEnvelope{Body: &wire.WsEnvelope_IncomingOpen{IncomingOpen: &wire.IncomingOpen{CircuitId: uuidBytes(id), SourceRouterId: uuidBytes(source.router.ID), Target: candidate.targetRef, SourceReceiveAllowanceBytes: req.ReceiveAllowanceBytes, SourceRoute: candidate.sourceRef, Profile: candidate.profile}}}, "", 0) {
						return nil
					}
					h.circuits.CompareAndDelete(id, candidate)
					candidate.mu.Lock()
					releaseCircuitValue(candidate)
					candidate.mu.Unlock()
					reason = wire.OpenFailure_OPEN_FAILURE_BUSY
				}
			}
		}
	}
	h.rejectOpen(source, req.RequestId, reason)
	return nil
}

// failPendingLocked ends a pending circuit without disconnecting either
// router: the source gets OpenResult(openReason) and, unless the target
// rejected it itself, the target gets CircuitReset(resetReason). It requires
// c.mu.
func (h *routerHub) failPendingLocked(id string, c *wsCircuit, openReason wire.OpenFailure, resetTarget bool, resetReason wire.ResetReason, history, actorType, actorID string) {
	h.debugCircuitState(id, "open_failed", c)
	c.discardQueued.Store(true)
	c.closed = true
	releaseCircuitValue(c)
	if resetTarget {
		h.send(c.target, &wire.WsEnvelope{Body: &wire.WsEnvelope_CircuitReset{CircuitReset: &wire.CircuitReset{CircuitId: uuidBytes(id), Reason: resetReason}}}, "", 0)
	}
	h.send(c.source, &wire.WsEnvelope{Body: &wire.WsEnvelope_OpenResult{OpenResult: &wire.OpenResult{RequestId: c.requestID, Accepted: false, Reason: openReason}}}, "", 0)
	h.archiveCircuitLocked(id, c, history, actorType, actorID)
	h.retireCircuit(id, c)
}

func (h *routerHub) decision(target *routerSession, decision *wire.OpenDecision) error {
	if decision == nil {
		return protocolError("empty open decision")
	}
	id, ok := uuidString(decision.CircuitId)
	if !ok {
		return protocolError("invalid circuit ID")
	}
	value, found := h.circuits.Load(id)
	if !found {
		// Timed out, reset or never offered: a late decision is benign.
		if !h.isTombstoned(id) {
			h.ignored(target, "open decision for unknown circuit")
		}
		return nil
	}
	c := value.(*wsCircuit)
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed || c.target != target || !c.pending {
		h.ignored(target, "open decision for a circuit not pending at this router")
		return nil
	}
	// The circuit stays in h.circuits throughout, so a concurrent teardown
	// of either router always finds and releases it.
	if !decision.Accept {
		reason := decision.Reason
		if reason == wire.OpenFailure_OPEN_FAILURE_UNSPECIFIED {
			reason = wire.OpenFailure_OPEN_FAILURE_PROTOCOL
		}
		h.failPendingLocked(id, c, reason, false, 0, reason.String(), "router", target.router.ID)
		return nil
	}
	if decision.ReceiveAllowanceBytes == 0 || decision.ReceiveAllowanceBytes > maxCircuitWindow {
		h.failPendingLocked(id, c, wire.OpenFailure_OPEN_FAILURE_PROTOCOL, true, wire.ResetReason_RESET_REASON_PROTOCOL, "invalid open acceptance", "router", target.router.ID)
		return nil
	}
	// Route or policy changed while the open was pending: a benign race.
	if !h.routeValid(c) || !h.circuitAllowed(c) || c.source.local && (h.localServices == nil || !h.localServices.bindCircuit(c.requestID, id)) {
		h.failPendingLocked(id, c, wire.OpenFailure_OPEN_FAILURE_ROUTE_GONE, true, wire.ResetReason_RESET_REASON_ROUTE_GONE, "route gone while opening", "system", "")
		return nil
	}
	releaseCircuitRequest(c)
	c.activatedAt = time.Now()
	c.lastActivityAt = c.activatedAt
	c.active.Store(true)
	c.allowance[0] = decision.ReceiveAllowanceBytes
	h.debugCircuitState(id, "open_accepted", c)
	// The target must receive OpenReady before the source can send data.
	h.send(target, &wire.WsEnvelope{Body: &wire.WsEnvelope_OpenReady{OpenReady: &wire.OpenReady{CircuitId: decision.CircuitId}}}, "", 0)
	h.send(c.source, &wire.WsEnvelope{Body: &wire.WsEnvelope_OpenResult{OpenResult: &wire.OpenResult{RequestId: c.requestID, CircuitId: decision.CircuitId, Accepted: true, PeerReceiveAllowanceBytes: decision.ReceiveAllowanceBytes}}}, "", 0)
	return nil
}

// findCircuit returns a circuit with its mutex held. The caller must unlock
// it. A message for a closed, unknown, pending or foreign circuit returns
// errCircuitIgnored: routers can legitimately send late messages after a
// reset or close they have not yet seen.
func (h *routerHub) findCircuit(sender *routerSession, idBytes []byte) (string, *wsCircuit, int, error) {
	id, ok := uuidString(idBytes)
	if !ok {
		return "", nil, 0, protocolError("invalid circuit ID")
	}
	value, found := h.circuits.Load(id)
	if !found {
		if !h.isTombstoned(id) {
			h.ignored(sender, "message for unknown circuit "+id)
		}
		return "", nil, 0, errCircuitIgnored
	}
	c := value.(*wsCircuit)
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return "", nil, 0, errCircuitIgnored
	}
	side := -1
	if c.source == sender {
		side = 0
	} else if c.target == sender {
		side = 1
	}
	if side < 0 || c.pending {
		c.mu.Unlock()
		h.ignored(sender, "message for circuit "+id+" that is pending or not this router's")
		return "", nil, 0, errCircuitIgnored
	}
	return id, c, side, nil
}

// controlAllowed takes one token from a circuit direction's control bucket.
// It requires c.mu.
func (c *wsCircuit) controlAllowed(side int, now time.Time) bool {
	if c.controlAt[side].IsZero() {
		c.controlTokens[side] = circuitControlBurst
	} else {
		c.controlTokens[side] += now.Sub(c.controlAt[side]).Seconds() * circuitControlRate
		if c.controlTokens[side] > circuitControlBurst {
			c.controlTokens[side] = circuitControlBurst
		}
	}
	c.controlAt[side] = now
	if c.controlTokens[side] < 1 {
		return false
	}
	c.controlTokens[side]--
	return true
}

// relayFailed resets a circuit whose message could not be queued. It
// requires c.mu.
func (h *routerHub) relayFailed(id string, c *wsCircuit, result sendResult) {
	reason := wire.ResetReason_RESET_REASON_REMOTE_LINK
	switch result {
	case sendCircuitFull:
		reason = wire.ResetReason_RESET_REASON_QUEUE
	case sendOversize:
		reason = wire.ResetReason_RESET_REASON_PROTOCOL
	}
	h.resetCircuitValue(id, c, reason, "system", "")
}

func (h *routerHub) event(sender *routerSession, event *wire.CircuitEvent) error {
	if event == nil {
		return protocolError("empty circuit event")
	}
	id, c, side, err := h.findCircuit(sender, event.CircuitId)
	if err != nil {
		if errors.Is(err, errCircuitIgnored) {
			return nil
		}
		return err
	}
	defer c.mu.Unlock()
	h.debugCircuitEvent(id, side, event)
	if !h.routeValid(c) || !h.circuitAllowed(c) {
		h.resetCircuitValue(id, c, wire.ResetReason_RESET_REASON_ROUTE_GONE, "system", "")
		return nil
	}
	peer := c.target
	if side == 1 {
		peer = c.source
	}
	// A malformed event ends its circuit, not the connection.
	invalid := func(why string) error {
		h.ignored(sender, "circuit "+id+" reset: "+why)
		h.resetCircuitValue(id, c, wire.ResetReason_RESET_REASON_PROTOCOL, "system", "", why)
		return nil
	}
	now := time.Now()
	cost := 0
	switch value := event.Event.(type) {
	case *wire.CircuitEvent_SnaInformation:
		if c.profile != wire.CircuitProfile_CIRCUIT_PROFILE_NATIVE_DLC {
			return invalid("native event on session circuit")
		}
		cost = len(value.SnaInformation)
		if cost == 0 || cost > maxInformationBytes {
			return invalid("invalid SNA information size")
		}
		if c.sent[side] > c.allowance[side] || uint64(cost) > c.allowance[side]-c.sent[side] {
			h.resetCircuitValue(id, c, wire.ResetReason_RESET_REASON_CREDIT, "system", "")
			return nil
		}
	case *wire.CircuitEvent_Type1:
		if c.profile != wire.CircuitProfile_CIRCUIT_PROFILE_NATIVE_DLC {
			return invalid("native event on session circuit")
		}
		if value.Type1 == nil || len(value.Type1.Information) > maxInformationBytes || (value.Type1.Kind != wire.Type1Kind_TYPE1_KIND_XID && value.Type1.Kind != wire.Type1Kind_TYPE1_KIND_TEST) || value.Type1.Dsap < 2 || value.Type1.Dsap > 254 || value.Type1.Dsap%2 != 0 || value.Type1.Ssap < 2 || value.Type1.Ssap > 254 || value.Type1.Ssap%2 != 0 {
			return invalid("invalid DLC type 1 event")
		}
		if !c.controlAllowed(side, now) {
			h.resetCircuitValue(id, c, wire.ResetReason_RESET_REASON_QUEUE, "system", "", "control event rate exceeded")
			return nil
		}
	case *wire.CircuitEvent_LinkReady:
		if c.profile != wire.CircuitProfile_CIRCUIT_PROFILE_NATIVE_DLC {
			return invalid("native event on session circuit")
		}
		if !c.controlAllowed(side, now) {
			h.resetCircuitValue(id, c, wire.ResetReason_RESET_REASON_QUEUE, "system", "", "control event rate exceeded")
			return nil
		}
	case *wire.CircuitEvent_SessionEvent:
		if c.profile != wire.CircuitProfile_CIRCUIT_PROFILE_SESSION_V1 {
			return invalid("session event on native circuit")
		}
		cost, err = validateSessionWireEvent(value.SessionEvent)
		if err != nil {
			return invalid(err.Error())
		}
		if c.sent[side] > c.allowance[side] || uint64(cost) > c.allowance[side]-c.sent[side] {
			h.resetCircuitValue(id, c, wire.ResetReason_RESET_REASON_CREDIT, "system", "")
			return nil
		}
	default:
		return invalid("unknown circuit event")
	}
	if result := h.enqueue(peer, &wire.WsEnvelope{Body: &wire.WsEnvelope_CircuitEvent{CircuitEvent: event}}, id, cost); result != sendOK {
		h.relayFailed(id, c, result)
		return nil
	}
	c.sent[side] += uint64(cost)
	c.events[side]++
	c.lastActivityAt = now
	if result := event.GetSessionEvent().GetBindResult(); result != nil && result.Accepted {
		h.sessionBound(c)
	}
	h.debugCircuitState(id, "event_forwarded", c)
	peer.mu.Lock()
	queued := uint64(peer.queued[id])
	peer.mu.Unlock()
	if queued > c.peakQueued {
		c.peakQueued = queued
	}
	h.logEvent(sender, peer, event, c.actor)
	return nil
}

// credit relays a strictly increasing grant. A grant may exceed the bytes
// the other side has sent by at most maxCircuitWindow; there is no lifetime
// cap. An invalid grant resets the circuit.
func (h *routerHub) credit(sender *routerSession, credit *wire.CircuitCredit) error {
	if credit == nil {
		return protocolError("empty credit")
	}
	id, c, side, err := h.findCircuit(sender, credit.CircuitId)
	if err != nil {
		if errors.Is(err, errCircuitIgnored) {
			return nil
		}
		return err
	}
	defer c.mu.Unlock()
	if !h.routeValid(c) || !h.circuitAllowed(c) {
		h.resetCircuitValue(id, c, wire.ResetReason_RESET_REASON_ROUTE_GONE, "system", "")
		return nil
	}
	other := 1 - side
	if credit.AllowanceBytes <= c.allowance[other] || credit.AllowanceBytes-c.sent[other] > maxCircuitWindow {
		h.ignored(sender, "circuit "+id+" reset: nonincreasing credit or window too large")
		h.resetCircuitValue(id, c, wire.ResetReason_RESET_REASON_CREDIT, "system", "", "invalid credit")
		return nil
	}
	peer := c.target
	if side == 1 {
		peer = c.source
	}
	if result := h.enqueue(peer, &wire.WsEnvelope{Body: &wire.WsEnvelope_CircuitCredit{CircuitCredit: credit}}, id, 0); result != sendOK {
		h.relayFailed(id, c, result)
		return nil
	}
	c.allowance[other] = credit.AllowanceBytes
	c.lastActivityAt = time.Now()
	h.debugCircuitState(id, "credit", c)
	return nil
}
func (h *routerHub) endCircuit(sender *routerSession, idBytes []byte, reset bool, reason wire.ResetReason) error {
	id, c, side, err := h.findCircuit(sender, idBytes)
	if err != nil {
		if errors.Is(err, errCircuitIgnored) {
			return nil
		}
		return err
	}
	peer := c.target
	if side == 1 {
		peer = c.source
	}
	if reset {
		c.discardQueued.Store(true)
		h.send(peer, &wire.WsEnvelope{Body: &wire.WsEnvelope_CircuitReset{CircuitReset: &wire.CircuitReset{CircuitId: idBytes, Reason: reason}}}, "", 0)
	} else {
		h.send(peer, &wire.WsEnvelope{Body: &wire.WsEnvelope_CircuitClose{CircuitClose: &wire.CircuitClose{CircuitId: idBytes}}}, "", 0)
	}
	h.archiveCircuitLocked(id, c, func() string {
		if reset {
			return reason.String()
		}
		return "normal close"
	}(), "router", sender.router.ID)
	h.debugCircuitState(id, "end", c)
	c.closed = true
	releaseCircuitValue(c)
	h.retireCircuit(id, c)
	c.mu.Unlock()
	return nil
}
func (h *routerHub) resetCircuit(id string, reason wire.ResetReason) {
	h.resetCircuitBy(id, reason, "system", "")
}

func (h *routerHub) resetCircuitBy(id string, reason wire.ResetReason, actorType, actorID string, historyReason ...string) {
	value, found := h.circuits.Load(id)
	if !found {
		return
	}
	c := value.(*wsCircuit)
	c.mu.Lock()
	defer c.mu.Unlock()
	h.resetCircuitValue(id, c, reason, actorType, actorID, historyReason...)
}

// resetCircuitValue requires c.mu to be held.
func (h *routerHub) resetCircuitValue(id string, c *wsCircuit, reason wire.ResetReason, actorType, actorID string, historyReason ...string) {
	if c.closed {
		return
	}
	c.closed = true
	c.discardQueued.Store(true)
	h.debugCircuitState(id, "reset_"+reason.String(), c)
	releaseCircuitValue(c)
	for _, peer := range []*routerSession{c.source, c.target} {
		h.send(peer, &wire.WsEnvelope{Body: &wire.WsEnvelope_CircuitReset{CircuitReset: &wire.CircuitReset{CircuitId: uuidBytes(id), Reason: reason}}}, "", 0)
	}
	archivedReason := reason.String()
	if len(historyReason) != 0 && historyReason[0] != "" {
		archivedReason = historyReason[0]
	}
	h.archiveCircuitLocked(id, c, archivedReason, actorType, actorID)
	h.retireCircuit(id, c)
}
func (h *routerHub) logEvent(sender, peer *routerSession, event *wire.CircuitEvent, actor string) {
	if (sender.local || peer.local) && actor == "" {
		return // local services have no user-owned router log row
	}
	// Keep previews bounded. The LLC endpoints own full SNA packet decoding.
	kind := "SNA information"
	size := 0
	details := map[string]any{"circuit_id": uuidBytesString(event.CircuitId)}
	switch v := event.Event.(type) {
	case *wire.CircuitEvent_Type1:
		kind = "DLC type 1"
		size = len(v.Type1.Information)
		details["type1_kind"] = v.Type1.Kind.String()
		details["response"] = v.Type1.Response
		details["poll_final"] = v.Type1.PollFinal
		details["dsap"] = v.Type1.Dsap
		details["ssap"] = v.Type1.Ssap
		details["information_hex_prefix"] = hexPrefix(v.Type1.Information)
	case *wire.CircuitEvent_LinkReady:
		kind = "link ready"
	case *wire.CircuitEvent_SnaInformation:
		size = len(v.SnaInformation)
		details["information_hex_prefix"] = hexPrefix(v.SnaInformation)
	case *wire.CircuitEvent_SessionEvent:
		kind = "LU session event"
		size, _ = validateSessionWireEvent(v.SessionEvent)
		details["session_event"] = sessionEventKind(v.SessionEvent)
	}
	details["bytes"] = size
	encoded, _ := json.Marshal(details)
	if sender.local || peer.local {
		// A local service acting for a user (a TN5250 pass-through): the
		// router's owner sees the user as the flow's peer.
		router, direction := peer, "inbound"
		if peer.local {
			router, direction = sender, "outbound"
		}
		entry := storeLog(router, router, direction, kind, string(encoded))
		entry.PeerUserID = actor
		h.a.enqueueRouterLog(entry)
		return
	}
	for _, x := range []struct {
		router, peer *routerSession
		direction    string
	}{{sender, peer, "outbound"}, {peer, sender, "inbound"}} {
		entry := storeLog(x.router, x.peer, x.direction, kind, string(encoded))
		entry.SourceIP = sender.ip
		h.a.enqueueRouterLog(entry)
	}
}

func hexPrefix(data []byte) string {
	if len(data) > 128 {
		data = data[:128]
	}
	return hex.EncodeToString(data)
}
func uuidBytesString(value []byte) string { id, _ := uuidString(value); return id }
func storeLog(router, peer *routerSession, direction, kind, details string) store.LogEntry {
	return store.LogEntry{RouterID: router.router.ID, PeerUserID: peer.router.OwnerID, Direction: direction, Level: "info", EventType: kind, SourceIP: router.ip, Summary: kind + " relayed through concentrator", DetailsJSON: details}
}

// openBusyLimit names the circuit limit an open would exceed, or "" if it
// fits.
func openBusyLimit(sourceCircuits, targetCircuits, pendingIn, pendingLimit, pairCount, pairLimit int, service bool) string {
	switch {
	case sourceCircuits >= maxWSCircuits:
		return fmt.Sprintf("source router has %d circuits, the most a router may have", sourceCircuits)
	case targetCircuits >= maxWSCircuits:
		return fmt.Sprintf("target router has %d circuits, the most a router may have", targetCircuits)
	case pendingIn >= pendingLimit:
		return fmt.Sprintf("target router has %d opens pending (SNUSNU_ROUTER_PENDING_OPENS)", pendingIn)
	case pairCount >= pairLimit && service:
		return fmt.Sprintf("owner has %d circuits to the concentrator's services (SNUSNU_SERVICE_CIRCUITS_PER_OWNER)", pairCount)
	case pairCount >= pairLimit:
		return fmt.Sprintf("owner has %d circuits to the target router (SNUSNU_ROUTER_CIRCUITS_PER_PEER)", pairCount)
	}
	return ""
}
