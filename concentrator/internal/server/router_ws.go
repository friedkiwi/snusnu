package server

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/http"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/friedkiwi/snusnu/concentrator/internal/store"
	wire "github.com/friedkiwi/snusnu/concentrator/internal/wire/routesv1"
	"github.com/google/uuid"
	"github.com/gorilla/websocket"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
)

// Policy mutations refresh immediately. This slower poll covers expiry and
// changes made outside the application.
const policyFallbackInterval = 30 * time.Second

type outboundMessage struct {
	data           []byte
	circuit        string
	circuitRef     *wsCircuit
	routeOrigin    string
	bindingOrigins []string
	// bindingRevision is nonzero for a ManagedCpBindingSnapshot part. If the
	// writer drops one part, it drops the rest of that revision too.
	bindingRevision uint64
	cost            int // credited data bytes
	control         int // uncredited circuit control bytes
}

// controlUsage is one circuit's uncredited control messages in a queue.
type controlUsage struct{ messages, bytes int }

// sendResult says why a message was not queued.
type sendResult int

const (
	sendOK sendResult = iota
	sendGone
	sendCircuitFull
	sendConnectionFull
	sendOversize
)

type routerSession struct {
	mu                             sync.Mutex
	local                          bool
	router                         store.Router
	token, epoch, ip, allowedNetID string
	subprotocol                    string
	softwareName, softwareVersion  string
	conn                           *websocket.Conn
	out                            *dynamicQueue[outboundMessage]
	snapshot                       *wire.RouteSnapshot
	sent                           map[string]routeVersion
	bindings                       []*wire.ManagedCpBinding // last complete set sent
	bindingsSent                   bool
	bindingRevision                uint64
	droppedBindingRevision         uint64 // writer goroutine only
	queued                         map[string]int
	queuedCount                    map[string]int
	queuedControl                  map[string]controlUsage
	publishMu                      sync.Mutex // serializes applying snapshots
	publishPending                 *wire.RouteSnapshot
	publishRevision                uint64
	nextPublishAt                  time.Time
	ignoredAt                      time.Time
	ignoredCount                   int
	closeCode                      int
	closeReason                    string
	closeSent                      atomic.Bool
	pendingIn                      atomic.Int32 // opens awaiting this target's decision
	pendingRequests                map[uint64]struct{}
	history                        map[uint64]routeSignature
	rateWindow                     time.Time
	rateCount                      int
	connectedAt                    time.Time
	closed                         atomic.Bool
	circuitCount                   atomic.Int32
	done                           chan struct{}
}

func (c *routerSession) routerSnapshot() store.Router {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.router
}

type routeSignature struct {
	generation uint64
	identity   string
}
type routeVersion struct {
	epoch    string
	revision uint64
}
type routerHub struct {
	a               *App
	local           *routerSession
	localServices   *localServiceRegistry
	policyMu        sync.Mutex
	blockMu         sync.Mutex
	blockDenials    sync.Map // owner pair -> temporary denial while policy catches up
	revocationMu    sync.Mutex
	revokedRouters  sync.Map // router ID -> temporary denial while policy catches up
	pairs           pairCounter
	oversized       atomic.Uint64
	ignoredBodies   atomic.Uint64
	reconcileMu     sync.Mutex
	clients         sync.Map // router ID -> *routerSession
	circuits        sync.Map // circuit UUID -> *wsCircuit
	tombstones      sync.Map // circuit UUID -> expiry time.Time
	running         atomic.Bool
	policy          atomic.Pointer[routerPolicySnapshot]
	reconciliations atomic.Uint64
	draining        atomic.Bool
	lifecycleMu     sync.Mutex
	sessionWG       sync.WaitGroup
	probes          probeWaiters
}

func newRouterHub(a *App) *routerHub {
	return &routerHub{a: a}
}
func uuidBytes(value string) []byte {
	id, err := uuid.Parse(value)
	if err != nil {
		return nil
	}
	return append([]byte(nil), id[:]...)
}
func uuidString(value []byte) (string, bool) {
	if len(value) != 16 {
		return "", false
	}
	id, err := uuid.FromBytes(value)
	return id.String(), err == nil
}
func (a *App) routerWebSocket(w http.ResponseWriter, r *http.Request) {
	if a.hub.draining.Load() {
		http.Error(w, "service is draining", http.StatusServiceUnavailable)
		return
	}
	requested := websocket.Subprotocols(r)
	subprotocol := ""
	for _, offered := range requested {
		if offered == "snusnu.v2" || offered == "snusnu.v1" {
			subprotocol = offered
			break
		}
	}
	if subprotocol == "" {
		w.Header().Set("Sec-WebSocket-Protocol", "snusnu.v2, snusnu.v1")
		http.Error(w, "snusnu.v2 or snusnu.v1 subprotocol required", http.StatusUpgradeRequired)
		return
	}
	software, err := inspectClientSoftware(r)
	if err != nil {
		http.Error(w, err.Error(), softwareErrorStatus(err))
		return
	}
	parts := strings.Fields(r.Header.Get("Authorization"))
	if len(parts) != 2 || parts[0] != "Bearer" || len(parts[1]) < 16 {
		http.Error(w, "router bearer token required", http.StatusUnauthorized)
		return
	}
	router, err := a.DB.RouterByToken(r.Context(), parts[1])
	if err != nil {
		http.Error(w, "invalid router credential", http.StatusUnauthorized)
		return
	}
	owner, err := a.DB.UserByID(r.Context(), router.OwnerID)
	if err != nil || !store.ValidNetID(owner.NetID) {
		http.Error(w, "router owner has no valid NETID", http.StatusForbidden)
		return
	}
	origin := r.Header.Get("Origin")
	if origin != "" && origin != a.Config.Origin {
		http.Error(w, "invalid origin", http.StatusForbidden)
		return
	}
	upgrader := websocket.Upgrader{Subprotocols: []string{subprotocol}, CheckOrigin: func(*http.Request) bool { return true }, ReadBufferSize: 4096, WriteBufferSize: 4096}
	conn, err := upgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}
	_ = conn.UnderlyingConn().SetDeadline(time.Time{})
	host := a.clientIP(r)
	epoch, err := a.DB.BeginRouterEpoch(r.Context(), router.ID, host)
	if err != nil {
		if errors.Is(err, store.ErrPaused) {
			closeConnWith(conn, closePaused, "router paused")
		} else {
			closeConnWith(conn, closeInternalError, "connection epoch unavailable")
		}
		return
	}
	c := &routerSession{router: router, token: parts[1], epoch: epoch, ip: host, allowedNetID: owner.NetID, subprotocol: conn.Subprotocol(), softwareName: software.name, softwareVersion: software.version, conn: conn, out: newDynamicQueue[outboundMessage](maxQueuedMessages, maxQueuedBytes, func(x outboundMessage) int { return len(x.data) }), sent: map[string]routeVersion{}, queued: map[string]int{}, history: map[uint64]routeSignature{}, connectedAt: time.Now(), done: make(chan struct{})}
	h := a.hub
	h.revocationMu.Lock()
	_, policyErr := h.loadPolicy(r.Context())
	if policyErr == nil {
		h.clearRevocations()
	}
	policy := h.policy.Load()
	var value liveRouterPolicy
	authorized := false
	if policyErr == nil && policy != nil {
		value, authorized = policy.routers[router.ID]
	}
	if authorized {
		_, authorized = value.credentials[store.Hash(parts[1])]
		authorized = authorized && !value.paused && value.epoch == epoch && value.ownerID == router.OwnerID && value.netID == owner.NetID
	}
	if policyErr != nil || !authorized {
		h.revocationMu.Unlock()
		cleanupCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		_ = a.DB.EndRouterEpoch(cleanupCtx, router.ID, epoch)
		cancel()
		switch {
		case policyErr != nil:
			closeConnWith(conn, closeInternalError, "router policy unavailable")
		case value.paused:
			closeConnWith(conn, closePaused, "router paused")
		case value.ownerID == router.OwnerID && value.epoch != "" && value.epoch != epoch:
			closeConnWith(conn, closeReplaced, "replaced by a newer connection")
		default:
			closeConnWith(conn, closeAuthRevoked, "router credential not authorized")
		}
		return
	}
	h.lifecycleMu.Lock()
	if h.draining.Load() {
		h.lifecycleMu.Unlock()
		h.revocationMu.Unlock()
		cleanupCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		_ = a.DB.EndRouterEpoch(cleanupCtx, router.ID, epoch)
		cancel()
		closeConnWith(conn, closeServerDraining, "service is draining")
		return
	}
	h.sessionWG.Add(1)
	h.lifecycleMu.Unlock()
	defer h.sessionWG.Done()
	previous, loaded := h.clients.Swap(router.ID, c)
	h.revocationMu.Unlock()
	if loaded {
		old := previous.(*routerSession)
		old.setClose(closeReplaced, "replaced by a newer connection")
		h.remove(old)
	}
	welcome := &wire.RouterWelcome{RouterId: uuidBytes(router.ID), ConnectionEpoch: uuidBytes(epoch), MaxMessageBytes: maxWSMessage, MaxCircuits: maxWSCircuits, DisplayName: router.DisplayName, AllowedNetid: owner.NetID, MaxInformationBytes: maxInformationBytes, MaxCircuitWindowBytes: maxCircuitWindow}
	if software.updateVersion != "" {
		welcome.SoftwareUpdateAvailable = &wire.SoftwareUpdateAvailable{LatestVersion: software.updateVersion}
	}
	log.Printf("router %s connected: software=%s version=%s protocol=%s ip=%s", router.ID, software.name, software.version, conn.Subprotocol(), host)
	a.enqueueRouterLog(store.LogEntry{RouterID: router.ID, Direction: "system", Level: "info", EventType: "connection", SourceIP: host, Summary: "connected: " + software.name + " " + software.version + " via " + conn.Subprotocol()})
	h.send(c, &wire.WsEnvelope{Body: &wire.WsEnvelope_Welcome{Welcome: welcome}}, "", 0)
	go h.write(c)
	h.reconcileConnect(c)
	if h.running.CompareAndSwap(false, true) {
		go h.tick()
	}
	h.read(c)
}
func (h *routerHub) tick() {
	expiryTicker := time.NewTicker(time.Second)
	policyTicker := time.NewTicker(policyFallbackInterval)
	defer expiryTicker.Stop()
	defer policyTicker.Stop()
	for {
		select {
		case now := <-expiryTicker.C:
			h.expireCircuits(now)
			if h.sessionCount() == 0 {
				h.running.Store(false)
				if h.sessionCount() != 0 && h.running.CompareAndSwap(false, true) {
					continue
				}
				return
			}
		case <-policyTicker.C:
			if h.sessionCount() == 0 {
				continue
			}
			refreshCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			h.blockMu.Lock()
			h.revocationMu.Lock()
			_, err := h.loadPolicy(refreshCtx)
			cancel()
			if err != nil {
				log.Printf("router policy fallback refresh: %v", err)
			} else {
				// A prior block transaction may have committed while its immediate
				// policy reload failed. The successful reload is authoritative.
				h.blockDenials.Range(func(key, _ any) bool {
					h.blockDenials.Delete(key)
					return true
				})
				h.clearRevocations()
			}
			h.revocationMu.Unlock()
			h.blockMu.Unlock()
			if err == nil {
				h.refresh()
			}
		}
	}
}
func (h *routerHub) write(c *routerSession) {
	ticker := time.NewTicker(wsPingInterval)
	defer ticker.Stop()
	for {
		select {
		case <-c.done:
			return
		case <-c.out.notify:
			msg, ok := c.out.pop(c.done)
			if !ok {
				return
			}
			c.conn.SetWriteDeadline(time.Now().Add(wsWriteTimeout))
			allowed := !(msg.bindingRevision != 0 && msg.bindingRevision == c.droppedBindingRevision) && h.outboundAllowed(c, msg)
			if !allowed && msg.bindingRevision != 0 {
				// Never deliver the rest of a revision that lost a part;
				// the next refresh sends a complete set again.
				c.droppedBindingRevision = msg.bindingRevision
				c.mu.Lock()
				c.bindingsSent = false
				c.mu.Unlock()
			}
			if allowed {
				if err := c.conn.WriteMessage(websocket.BinaryMessage, msg.data); err != nil {
					h.detach(c)
					return
				}
			}
			c.releaseQueued(msg)
		case <-ticker.C:
			c.conn.SetWriteDeadline(time.Now().Add(wsWriteTimeout))
			if err := c.conn.WriteMessage(websocket.PingMessage, nil); err != nil {
				h.detach(c)
				return
			}
		}
	}
}
func (h *routerHub) read(c *routerSession) {
	defer h.detach(c)
	c.conn.SetReadLimit(maxWSMessage)
	c.conn.SetReadDeadline(time.Now().Add(wsReadTimeout))
	c.conn.SetPongHandler(func(string) error { return c.conn.SetReadDeadline(time.Now().Add(wsReadTimeout)) })
	for {
		kind, payload, err := c.conn.ReadMessage()
		if err != nil {
			h.readEnded(c, err)
			return
		}
		if kind != websocket.BinaryMessage {
			h.endSession(c, protocolError("non-binary WebSocket message"))
			return
		}
		var envelope wire.WsEnvelope
		if err := proto.Unmarshal(payload, &envelope); err != nil {
			h.endSession(c, protocolError("undecodable envelope"))
			return
		}
		if !h.isCurrent(c) {
			c.setClose(h.policyCloseCode(c), "connection no longer current")
			return
		}
		if err = h.handle(c, &envelope); err != nil {
			h.endSession(c, err)
			return
		}
	}
}

// readEnded logs a connection the router side ended: a close frame, a
// timeout (no message or pong within wsReadTimeout) or a broken transport.
// A connection the hub closed itself has already been logged.
func (h *routerHub) readEnded(c *routerSession, err error) {
	c.mu.Lock()
	closing := c.closeCode != 0
	c.mu.Unlock()
	if closing {
		return
	}
	level, summary := "warning", "connection lost: "+err.Error()
	var ce *websocket.CloseError
	if errors.As(err, &ce) && (ce.Code == websocket.CloseNormalClosure || ce.Code == websocket.CloseGoingAway) {
		level, summary = "info", fmt.Sprintf("router closed the connection (%d %s)", ce.Code, ce.Text)
	}
	log.Printf("router %s (%s %s) from %s: %s", c.router.ID, c.softwareName, c.softwareVersion, c.ip, summary)
	h.a.enqueueRouterLog(store.LogEntry{RouterID: c.router.ID, Direction: "system", Level: level, EventType: "connection", SourceIP: c.ip, Summary: summary})
}

// endSession logs why the hub ends a router connection and records the
// WebSocket close code that remove sends.
func (h *routerHub) endSession(c *routerSession, err error) {
	code := closeProtocolViolation
	var se *sessionError
	switch {
	case errors.As(err, &se):
		code = se.code
	case errors.Is(err, store.ErrStaleEpoch):
		code = closeStaleEpoch
	}
	log.Printf("router %s (%s %s) closed with %d: %v", c.router.ID, c.softwareName, c.softwareVersion, code, err)
	h.a.enqueueRouterLog(store.LogEntry{RouterID: c.router.ID, Direction: "system", Level: "error", EventType: "protocol", SourceIP: c.ip, Summary: err.Error()})
	c.setClose(code, err.Error())
}

// setClose records the first close code for this connection.
func (c *routerSession) setClose(code int, reason string) {
	c.mu.Lock()
	if c.closeCode == 0 {
		c.closeCode, c.closeReason = code, reason
	}
	c.mu.Unlock()
}

// closeWith sends a WebSocket close frame once and closes the connection.
// It is safe to call concurrently with the reader and writer.
func (c *routerSession) closeWith(code int, reason string) {
	c.setClose(code, reason)
	if c.conn == nil {
		return
	}
	c.mu.Lock()
	code, reason = c.closeCode, c.closeReason
	c.mu.Unlock()
	if code != 0 && c.closeSent.CompareAndSwap(false, true) {
		_ = c.conn.WriteControl(websocket.CloseMessage, websocket.FormatCloseMessage(code, truncateCloseReason(reason)), time.Now().Add(time.Second))
	}
	_ = c.conn.Close()
}

func closeConnWith(conn *websocket.Conn, code int, reason string) {
	_ = conn.WriteControl(websocket.CloseMessage, websocket.FormatCloseMessage(code, truncateCloseReason(reason)), time.Now().Add(time.Second))
	_ = conn.Close()
}

// truncateCloseReason keeps a close reason within the 123-byte frame limit.
func truncateCloseReason(reason string) string {
	if len(reason) <= 120 {
		return reason
	}
	reason = reason[:120]
	for len(reason) > 0 && !utf8.ValidString(reason) {
		reason = reason[:len(reason)-1]
	}
	return reason
}

// policyCloseCode explains why policy no longer accepts a connection.
func (h *routerHub) policyCloseCode(c *routerSession) int {
	if c == nil || c.local {
		return closeAuthRevoked
	}
	if h.draining.Load() {
		return closeServerDraining
	}
	if current := h.session(c.router.ID); current != nil && current != c {
		return closeReplaced
	}
	policy := h.policy.Load()
	if policy == nil {
		return closeStaleEpoch
	}
	value, ok := policy.routers[c.router.ID]
	if !ok || value.ownerID != c.router.OwnerID || value.netID != c.allowedNetID {
		return closeAuthRevoked
	}
	if value.paused {
		return closePaused
	}
	if _, ok := value.credentials[store.Hash(c.token)]; !ok {
		return closeAuthRevoked
	}
	// Epoch ended: reconnecting fixes it.
	return closeStaleEpoch
}

// ignored logs a benign late or unknown message at most every ten seconds
// per connection.
func (h *routerHub) ignored(c *routerSession, what string) {
	now := time.Now()
	c.mu.Lock()
	c.ignoredCount++
	if now.Sub(c.ignoredAt) < 10*time.Second {
		c.mu.Unlock()
		return
	}
	count := c.ignoredCount
	c.ignoredAt, c.ignoredCount = now, 0
	c.mu.Unlock()
	log.Printf("router %s (%s %s): ignored %d late or unknown message(s), latest: %s", c.router.ID, c.softwareName, c.softwareVersion, count, what)
}
func (h *routerHub) detach(c *routerSession) {
	if h.clients.CompareAndDelete(c.router.ID, c) {
		h.remove(c)
		h.reconcileDisconnect(c)
	}
}
func (h *routerHub) remove(c *routerSession) {
	if !c.closed.CompareAndSwap(false, true) {
		return
	}
	close(c.done)
	c.out.close(true)
	h.circuits.Range(func(key, value any) bool {
		id, circuit := key.(string), value.(*wsCircuit)
		circuit.mu.Lock()
		if !circuit.closed && (circuit.source == c || circuit.target == c) {
			circuit.closed = true
			circuit.discardQueued.Store(true)
			releaseCircuitValue(circuit)
			peer := circuit.source
			if peer == c {
				peer = circuit.target
			}
			h.send(peer, &wire.WsEnvelope{Body: &wire.WsEnvelope_CircuitReset{CircuitReset: &wire.CircuitReset{CircuitId: uuidBytes(id), Reason: wire.ResetReason_RESET_REASON_REMOTE_LINK}}}, "", 0)
			h.archiveCircuitLocked(id, circuit, wire.ResetReason_RESET_REASON_REMOTE_LINK.String(), "system", "")
			h.retireCircuit(id, circuit)
		}
		circuit.mu.Unlock()
		return true
	})
	c.closeWith(0, "")
	cleanupCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	_ = h.a.DB.EndRouterEpoch(cleanupCtx, c.router.ID, c.epoch)
	cancel()
}
func (h *routerHub) send(c *routerSession, e *wire.WsEnvelope, circuit string, cost int) bool {
	return h.enqueue(c, e, circuit, cost) == sendOK
}

// enqueue queues one message for a router or local service. A message with
// a circuit ID and no cost is uncredited circuit control and uses that
// circuit's control budget; credited data uses its data queue. Lifecycle
// messages carry no circuit ID and are bounded by the circuit count.
func (h *routerHub) enqueue(c *routerSession, e *wire.WsEnvelope, circuit string, cost int) sendResult {
	if c == nil || !h.isCurrent(c) || c.closed.Load() {
		return sendGone
	}
	if c.local {
		return h.enqueueLocal(c, e)
	}
	data, err := proto.Marshal(e)
	if err != nil {
		return sendGone
	}
	if len(data) > maxWSMessage {
		h.oversized.Add(1)
		log.Printf("router %s: refusing %T of %d bytes over the %d-byte message limit", c.router.ID, e.Body, len(data), maxWSMessage)
		if testing.Testing() {
			panic(fmt.Sprintf("oversized %T message: %d bytes", e.Body, len(data)))
		}
		return sendOversize
	}
	msg := outboundMessage{data: data, circuit: circuit, cost: cost}
	if circuit != "" {
		value, ok := h.circuits.Load(circuit)
		if !ok {
			return sendGone
		}
		msg.circuitRef = value.(*wsCircuit)
		if cost == 0 {
			msg.control = len(data)
		}
	}
	if route := e.GetOriginRoutes(); route != nil {
		msg.routeOrigin, _ = uuidString(route.RouterId)
	}
	if bindings := e.GetManagedCpBindings(); bindings != nil {
		msg.bindingRevision = bindings.Revision
		for _, binding := range bindings.Bindings {
			for _, candidate := range binding.Candidates {
				origin, ok := uuidString(candidate.RouterId)
				if !ok {
					return sendGone
				}
				msg.bindingOrigins = append(msg.bindingOrigins, origin)
			}
		}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed.Load() {
		return sendGone
	}
	if circuit != "" {
		if c.queued == nil {
			c.queued = make(map[string]int)
		}
		if c.queuedControl == nil {
			c.queuedControl = make(map[string]controlUsage)
		}
		if c.queuedCount == nil {
			c.queuedCount = make(map[string]int)
		}
		usage := c.queuedControl[circuit]
		if cost > 0 && (c.queued[circuit]+cost > maxCircuitWindow || c.queuedCount[circuit]+1 > maxCircuitDataMessages) ||
			msg.control > 0 && (usage.messages+1 > maxCircuitControlMessages || usage.bytes+msg.control > maxCircuitControlBytes) {
			return sendCircuitFull
		}
	}
	if !c.out.push(msg) {
		// Per-circuit budgets keep a healthy peer below the connection
		// limits, so reaching them means the peer stopped reading.
		log.Printf("router %s outbound queue full; closing connection", c.router.ID)
		go c.closeWith(closeTooSlow, "outbound queue full")
		return sendConnectionFull
	}
	if circuit != "" {
		if cost > 0 {
			c.queued[circuit] += cost
			c.queuedCount[circuit]++
		}
		if msg.control > 0 {
			usage := c.queuedControl[circuit]
			c.queuedControl[circuit] = controlUsage{messages: usage.messages + 1, bytes: usage.bytes + msg.control}
		}
	}
	return sendOK
}

// releaseQueued returns a written or dropped message's circuit budget.
func (c *routerSession) releaseQueued(msg outboundMessage) {
	if msg.circuit == "" {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if msg.cost > 0 {
		c.queued[msg.circuit] -= msg.cost
		if c.queuedCount[msg.circuit]--; c.queuedCount[msg.circuit] <= 0 {
			delete(c.queued, msg.circuit)
			delete(c.queuedCount, msg.circuit)
		}
	}
	if msg.control > 0 {
		usage := c.queuedControl[msg.circuit]
		usage.messages--
		usage.bytes -= msg.control
		if usage.messages <= 0 {
			delete(c.queuedControl, msg.circuit)
		} else {
			c.queuedControl[msg.circuit] = usage
		}
	}
}

// Drop queued data and advertisements if a block arrived after enqueue.
func (h *routerHub) outboundAllowed(recipient *routerSession, msg outboundMessage) bool {
	if msg.routeOrigin != "" {
		return h.allowed(recipient, h.session(msg.routeOrigin))
	}
	for _, origin := range msg.bindingOrigins {
		if !h.allowed(recipient, h.session(origin)) {
			return false
		}
	}
	if msg.circuit != "" {
		circuit := msg.circuitRef
		return circuit != nil && !circuit.discardQueued.Load() &&
			h.circuitAllowed(circuit) && h.routeValid(circuit)
	}
	return true
}
func (h *routerHub) session(id string) *routerSession {
	if h.local != nil && h.local.router.ID == id {
		return h.local
	}
	value, ok := h.clients.Load(id)
	if !ok {
		return nil
	}
	return value.(*routerSession)
}

func (h *routerHub) isCurrent(c *routerSession) bool {
	if c != nil && c.local {
		return h.local == c && !c.closed.Load()
	}
	return c != nil && !c.closed.Load() && h.session(c.router.ID) == c
}

func (h *routerHub) sessions() []*routerSession {
	var result []*routerSession
	h.clients.Range(func(_, value any) bool {
		result = append(result, value.(*routerSession))
		return true
	})
	return result
}

func (h *routerHub) sessionCount() int {
	n := 0
	h.clients.Range(func(_, _ any) bool { n++; return true })
	return n
}

type publishedRoutes struct {
	session  *routerSession
	epoch    string
	snapshot *wire.RouteSnapshot
}

func (h *routerHub) publishedLocked() map[string]publishedRoutes {
	origins := make(map[string]publishedRoutes)
	if h.local != nil {
		origins[h.local.router.ID] = publishedRoutes{session: h.local, epoch: h.local.epoch, snapshot: h.local.snapshot}
	}
	for _, c := range h.sessions() {
		if !h.current(c) || !h.isCurrent(c) {
			continue
		}
		c.mu.Lock()
		if c.snapshot != nil {
			origins[c.router.ID] = publishedRoutes{session: c, epoch: c.epoch, snapshot: proto.Clone(c.snapshot).(*wire.RouteSnapshot)}
		}
		c.mu.Unlock()
	}
	return origins
}

func (h *routerHub) reconcilePairLocked(recipient *routerSession, originID string, origin publishedRoutes) {
	if !h.isCurrent(recipient) {
		return
	}
	recipient.mu.Lock()
	prior, sent := recipient.sent[originID]
	recipient.mu.Unlock()
	if origin.session != nil && origin.session != recipient && h.allowed(recipient, origin.session) {
		version := routeVersion{origin.epoch, origin.snapshot.Revision}
		if sent && prior.epoch != version.epoch {
			if !h.send(recipient, &wire.WsEnvelope{Body: &wire.WsEnvelope_OriginWithdraw{OriginWithdraw: &wire.OriginWithdraw{RouterId: uuidBytes(originID), Epoch: uuidBytes(prior.epoch)}}}, "", 0) {
				return
			}
			recipient.mu.Lock()
			delete(recipient.sent, originID)
			recipient.mu.Unlock()
		}
		if !sent || prior != version {
			if h.send(recipient, &wire.WsEnvelope{Body: &wire.WsEnvelope_OriginRoutes{OriginRoutes: &wire.OriginRouteSnapshot{RouterId: uuidBytes(originID), Snapshot: origin.snapshot}}}, "", 0) {
				recipient.mu.Lock()
				recipient.sent[originID] = version
				recipient.mu.Unlock()
			}
		}
		return
	}
	if sent && h.send(recipient, &wire.WsEnvelope{Body: &wire.WsEnvelope_OriginWithdraw{OriginWithdraw: &wire.OriginWithdraw{RouterId: uuidBytes(originID), Epoch: uuidBytes(prior.epoch)}}}, "", 0) {
		recipient.mu.Lock()
		if recipient.sent[originID] == prior {
			delete(recipient.sent, originID)
		}
		recipient.mu.Unlock()
	}
}

func (h *routerHub) reconcileOrigin(c *routerSession) {
	h.reconcileMu.Lock()
	defer h.reconcileMu.Unlock()
	h.reconciliations.Add(1)
	if !h.isCurrent(c) || !h.current(c) {
		return
	}
	origins := h.publishedLocked()
	origin := origins[c.router.ID]
	for _, recipient := range h.sessions() {
		if recipient != c {
			h.reconcilePairLocked(recipient, c.router.ID, origin)
			h.refreshBindings(recipient, origins, h.policy.Load())
		}
	}
	// The publisher's own CPs leave its same-owner bindings.
	h.refreshBindings(c, origins, h.policy.Load())
	h.invalidateCircuitsLocked(c, "")
}

func (h *routerHub) reconcileConnect(c *routerSession) {
	h.reconcileMu.Lock()
	defer h.reconcileMu.Unlock()
	h.reconciliations.Add(1)
	if !h.isCurrent(c) || !h.current(c) {
		return
	}
	origins := h.publishedLocked()
	for id, origin := range origins {
		h.reconcilePairLocked(c, id, origin)
	}
	// Replacement connections have no snapshot yet; withdraw the previous epoch.
	for _, recipient := range h.sessions() {
		if recipient != c {
			h.reconcilePairLocked(recipient, c.router.ID, publishedRoutes{})
			h.refreshBindings(recipient, origins, h.policy.Load())
		}
	}
	h.refreshBindings(c, origins, h.policy.Load())
}

func (h *routerHub) reconcileDisconnect(c *routerSession) {
	h.reconcileMu.Lock()
	defer h.reconcileMu.Unlock()
	h.reconciliations.Add(1)
	origins := h.publishedLocked()
	for _, recipient := range h.sessions() {
		h.reconcilePairLocked(recipient, c.router.ID, publishedRoutes{})
		h.refreshBindings(recipient, origins, h.policy.Load())
	}
}

func (h *routerHub) reconcileOwnerPair(ownerA, ownerB string) {
	h.reconcileMu.Lock()
	defer h.reconcileMu.Unlock()
	h.reconciliations.Add(1)
	sessions := h.sessions()
	origins := h.publishedLocked()
	policy := h.policy.Load()
	for _, recipient := range sessions {
		if recipient.router.OwnerID != ownerA && recipient.router.OwnerID != ownerB {
			continue
		}
		otherOwner := ownerA
		if recipient.router.OwnerID == ownerA {
			otherOwner = ownerB
		}
		for _, origin := range sessions {
			if origin.router.OwnerID == otherOwner {
				h.reconcilePairLocked(recipient, origin.router.ID, origins[origin.router.ID])
			}
		}
		h.refreshBindings(recipient, origins, policy)
	}
	h.circuits.Range(func(key, value any) bool {
		id, circuit := key.(string), value.(*wsCircuit)
		a, b := circuit.source.router.OwnerID, circuit.target.router.OwnerID
		if circuit.actor != "" {
			a = circuit.actor
		}
		if !(a == ownerA && b == ownerB || a == ownerB && b == ownerA) {
			return true
		}
		circuit.mu.Lock()
		if !h.routeValid(circuit) || !h.circuitAllowed(circuit) {
			h.resetCircuitValue(id, circuit, wire.ResetReason_RESET_REASON_ROUTE_GONE, "system", "")
		}
		circuit.mu.Unlock()
		return true
	})
}

func (h *routerHub) invalidateCircuitsLocked(router *routerSession, otherOwner string) {
	h.circuits.Range(func(key, value any) bool {
		id, circuit := key.(string), value.(*wsCircuit)
		if router != nil && circuit.source != router && circuit.target != router {
			return true
		}
		if otherOwner != "" && !(circuit.source.router.OwnerID == otherOwner || circuit.target.router.OwnerID == otherOwner || circuit.actor == otherOwner) {
			return true
		}
		circuit.mu.Lock()
		if !h.routeValid(circuit) || !h.circuitAllowed(circuit) {
			h.resetCircuitValue(id, circuit, wire.ResetReason_RESET_REASON_ROUTE_GONE, "system", "")
		}
		circuit.mu.Unlock()
		return true
	})
}

func (h *routerHub) refresh() {
	h.reconcileMu.Lock()
	defer h.reconcileMu.Unlock()
	h.refreshLocked()
}

func (h *routerHub) refreshLocked() {
	h.reconciliations.Add(1)
	sessions := h.sessions()
	for _, c := range sessions {
		if !h.current(c) && h.clients.CompareAndDelete(c.router.ID, c) {
			c.setClose(h.policyCloseCode(c), "router policy changed")
			h.remove(c)
		}
	}
	sessions = h.sessions()
	origins := make(map[string]publishedRoutes, len(sessions))
	if h.local != nil {
		origins[h.local.router.ID] = publishedRoutes{session: h.local, epoch: h.local.epoch, snapshot: h.local.snapshot}
	}
	for _, origin := range sessions {
		origin.mu.Lock()
		if origin.snapshot != nil {
			origins[origin.router.ID] = publishedRoutes{session: origin, epoch: origin.epoch, snapshot: proto.Clone(origin.snapshot).(*wire.RouteSnapshot)}
		}
		origin.mu.Unlock()
	}
	for _, recipient := range sessions {
		for id, origin := range origins {
			h.reconcilePairLocked(recipient, id, origin)
		}
		recipient.mu.Lock()
		sent := make(map[string]routeVersion, len(recipient.sent))
		for id, version := range recipient.sent {
			sent[id] = version
		}
		recipient.mu.Unlock()
		for id, version := range sent {
			origin, exists := origins[id]
			if !exists || !h.allowed(recipient, origin.session) || origin.epoch != version.epoch {
				if !h.send(recipient, &wire.WsEnvelope{Body: &wire.WsEnvelope_OriginWithdraw{OriginWithdraw: &wire.OriginWithdraw{RouterId: uuidBytes(id), Epoch: uuidBytes(version.epoch)}}}, "", 0) {
					continue
				}
				recipient.mu.Lock()
				if recipient.sent[id] == version {
					delete(recipient.sent, id)
				}
				recipient.mu.Unlock()
			}
		}
		h.refreshBindings(recipient, origins, h.policy.Load())
	}
	h.circuits.Range(func(key, value any) bool {
		id, circuit := key.(string), value.(*wsCircuit)
		circuit.mu.Lock()
		if !h.routeValid(circuit) || !h.circuitAllowed(circuit) {
			h.resetCircuitValue(id, circuit, wire.ResetReason_RESET_REASON_ROUTE_GONE, "system", "")
		}
		circuit.mu.Unlock()
		return true
	})
}

// refreshBindings sends an authorized recipient the managed CP bindings it
// can use, and the concentrator's own SNUSNU.SVC.
//
//   - Another owner's CP is bound while that owner has a live route origin
//     the recipient may reach, even if the CP itself is offline.
//   - The recipient owner's own CP is bound only while another router of that
//     owner advertises it and the recipient does not. The recipient reaches
//     its own CPs locally, and must never present its own guest at a managed
//     MAC.
//
// A snapshot larger than one message is split into ordered parts; the last
// part has complete set.
func (h *routerHub) refreshBindings(c *routerSession, origins map[string]publishedRoutes, policy *routerPolicySnapshot) {
	if policy == nil {
		return
	}
	local := make(map[string]bool)
	if own := origins[c.router.ID]; own.snapshot != nil {
		for _, route := range own.snapshot.Routes {
			if cp := route.GetControlPoint(); cp != nil {
				local[cp.Netid+"\x00"+cp.Name] = true
			}
		}
	}
	// Index CP exports once for this recipient instead of scanning every route
	// for every managed address.
	candidates := make(map[string][]*wire.RouteReference)
	liveOwners := make(map[string]bool)
	for originID, origin := range origins {
		originPolicy, ok := policy.routers[originID]
		if origin.session != nil && origin.session.local {
			originPolicy = liveRouterPolicy{ownerID: serviceOwnerID}
			ok = true
		}
		if !ok || origin.snapshot == nil || !h.allowed(c, origin.session) || h.ownersBlocked(policy, c.router.OwnerID, originPolicy.ownerID) {
			continue
		}
		sameOwner := originPolicy.ownerID == c.router.OwnerID
		if !sameOwner {
			liveOwners[originPolicy.ownerID] = true
		}
		for _, route := range origin.snapshot.Routes {
			if cp := route.GetControlPoint(); cp != nil {
				if sameOwner && local[cp.Netid+"\x00"+cp.Name] {
					continue
				}
				key := originPolicy.ownerID + "\x00" + cp.Netid + "\x00" + cp.Name
				candidates[key] = append(candidates[key], &wire.RouteReference{RouterId: uuidBytes(originID), Epoch: uuidBytes(origin.epoch), RouteId: route.Id, RouteGeneration: route.Generation})
			}
		}
	}
	addresses := policy.managed
	if h.local != nil {
		addresses = append(append([]liveManagedAddress(nil), addresses...), liveManagedAddress{
			id: serviceRouterID, ownerID: serviceOwnerID, netID: "SNUSNU", cpName: "SVC", suffix: serviceMACSuffix,
		})
	}
	var bindings []*wire.ManagedCpBinding
	for _, address := range addresses {
		refs := candidates[address.ownerID+"\x00"+address.netID+"\x00"+address.cpName]
		if address.ownerID == c.router.OwnerID {
			if len(refs) == 0 {
				continue
			}
		} else if !liveOwners[address.ownerID] {
			continue
		}
		sort.Slice(refs, func(i, j int) bool {
			return string(refs[i].RouterId) < string(refs[j].RouterId) || string(refs[i].RouterId) == string(refs[j].RouterId) && refs[i].RouteId < refs[j].RouteId
		})
		if len(refs) > maxBindingCandidates {
			refs = refs[:maxBindingCandidates]
		}
		mac := store.ManagedCP{Suffix: address.suffix}.MACBytes()
		bindings = append(bindings, &wire.ManagedCpBinding{AddressId: uuidBytes(address.id), ControlPoint: &wire.SnaName{Netid: address.netID, Name: address.cpName}, VirtualMac: mac[:], Candidates: refs})
	}
	c.mu.Lock()
	if c.bindingsSent && bindingSetsEqual(c.bindings, bindings) {
		c.mu.Unlock()
		return
	}
	revision := c.bindingRevision + 1
	c.bindingRevision = revision
	c.mu.Unlock()
	h.a.debugSNA("managed_cp_bindings router=%s revision=%d bindings=%+v", c.router.ID, revision, bindings)
	parts := bindingParts(uuidBytes(c.epoch), revision, bindings)
	for _, part := range parts {
		if !h.send(c, &wire.WsEnvelope{Body: &wire.WsEnvelope_ManagedCpBindings{ManagedCpBindings: part}}, "", 0) {
			c.mu.Lock()
			c.bindingsSent = false
			c.mu.Unlock()
			return
		}
	}
	c.mu.Lock()
	if c.bindingRevision == revision {
		c.bindings, c.bindingsSent = bindings, true
	}
	c.mu.Unlock()
}

// ownersBlocked includes block denials still waiting for a policy reload.
func (h *routerHub) ownersBlocked(policy *routerPolicySnapshot, a, b string) bool {
	pair := ownerPair(a, b)
	if _, blocked := policy.blocks[pair]; blocked {
		return true
	}
	_, denied := h.blockDenials.Load(pair)
	return denied
}

func bindingSetsEqual(a, b []*wire.ManagedCpBinding) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if !proto.Equal(a[i], b[i]) {
			return false
		}
	}
	return true
}

// bindingParts splits one binding revision into messages that each encode
// within maxWSMessage. An empty set is one complete, empty part.
func bindingParts(epoch []byte, revision uint64, bindings []*wire.ManagedCpBinding) []*wire.ManagedCpBindingSnapshot {
	const schemaVersion = 2
	// Room for the envelope, header fields, part number and complete flag.
	const overhead = 128
	var parts []*wire.ManagedCpBindingSnapshot
	current := &wire.ManagedCpBindingSnapshot{SchemaVersion: schemaVersion, RecipientEpoch: epoch, Revision: revision}
	size := overhead
	for _, binding := range bindings {
		n := proto.Size(binding)
		n += protowire.SizeTag(4) + protowire.SizeVarint(uint64(n))
		if len(current.Bindings) != 0 && size+n > maxWSMessage {
			parts = append(parts, current)
			current = &wire.ManagedCpBindingSnapshot{SchemaVersion: schemaVersion, RecipientEpoch: epoch, Revision: revision, Part: uint32(len(parts))}
			size = overhead
		}
		current.Bindings = append(current.Bindings, binding)
		size += n
	}
	current.Complete = true
	return append(parts, current)
}

func (h *routerHub) handle(c *routerSession, e *wire.WsEnvelope) error {
	if !h.current(c) {
		return &sessionError{code: h.policyCloseCode(c), reason: "credential revoked or epoch replaced"}
	}
	now := time.Now()
	c.mu.Lock()
	if now.Sub(c.rateWindow) >= time.Second {
		c.rateWindow = now
		c.rateCount = 0
	}
	c.rateCount++
	if c.rateCount > 256 {
		c.mu.Unlock()
		return &sessionError{code: closeRateExceeded, reason: "router message rate exceeded"}
	}
	c.mu.Unlock()
	switch body := e.Body.(type) {
	case *wire.WsEnvelope_PublishRoutes:
		if body.PublishRoutes == nil {
			return protocolError("empty route snapshot")
		}
		return h.publishRoutes(c, body.PublishRoutes)
	case *wire.WsEnvelope_OpenRequest:
		if h.draining.Load() {
			return &sessionError{code: closeServerDraining, reason: "service is draining"}
		}
		// An open may name a route from a snapshot that the publish rate
		// limit still holds back; apply it first so the open sees what the
		// router published before it.
		if err := h.applyHeldPublish(c); err != nil {
			return err
		}
		return h.open(c, body.OpenRequest)
	case *wire.WsEnvelope_OpenDecision:
		return h.decision(c, body.OpenDecision)
	case *wire.WsEnvelope_CircuitEvent:
		return h.event(c, body.CircuitEvent)
	case *wire.WsEnvelope_CircuitCredit:
		return h.credit(c, body.CircuitCredit)
	case *wire.WsEnvelope_CircuitClose:
		if body.CircuitClose == nil {
			return protocolError("empty circuit close")
		}
		return h.endCircuit(c, body.CircuitClose.CircuitId, false, 0)
	case *wire.WsEnvelope_CircuitReset:
		if body.CircuitReset == nil {
			return protocolError("empty circuit reset")
		}
		return h.endCircuit(c, body.CircuitReset.CircuitId, true, body.CircuitReset.Reason)
	case *wire.WsEnvelope_NodeProbeResult:
		return h.probeResult(c, body.NodeProbeResult)
	case nil:
		// A body added by a later protocol version decodes as an unknown
		// field. Ignore it so newer routers can talk to this concentrator.
		h.ignoredBodies.Add(1)
		h.ignored(c, "envelope with unknown body")
		return nil
	default:
		return protocolError(fmt.Sprintf("message %T is not sent by routers", body))
	}
}

// publishRoutes applies a snapshot at most once per publishInterval. A
// snapshot that arrives sooner waits, replacing any snapshot already waiting,
// so a fast publisher costs one database and policy update per interval.
func (h *routerHub) publishRoutes(c *routerSession, snapshot *wire.RouteSnapshot) error {
	epoch, ok := uuidString(snapshot.Epoch)
	if !ok || epoch != c.epoch {
		return store.ErrStaleEpoch
	}
	now := time.Now()
	c.mu.Lock()
	if snapshot.Revision == 0 || snapshot.Revision <= c.publishRevision {
		c.mu.Unlock()
		return store.ErrStaleEpoch
	}
	c.publishRevision = snapshot.Revision
	if c.publishPending != nil || now.Before(c.nextPublishAt) {
		first := c.publishPending == nil
		c.publishPending = snapshot
		wait := c.nextPublishAt.Sub(now)
		c.mu.Unlock()
		if first {
			time.AfterFunc(wait, func() { h.flushPublish(c) })
		}
		return nil
	}
	c.nextPublishAt = now.Add(publishInterval)
	c.mu.Unlock()
	return h.applyPublish(c, snapshot)
}

// applyHeldPublish applies a snapshot the publish rate limit is holding
// back, at once. Holding publishMu while taking it means a snapshot the
// timer took is fully applied before this returns.
func (h *routerHub) applyHeldPublish(c *routerSession) error {
	c.publishMu.Lock()
	defer c.publishMu.Unlock()
	c.mu.Lock()
	snapshot := c.publishPending
	c.publishPending = nil
	if snapshot != nil {
		c.nextPublishAt = time.Now().Add(publishInterval)
	}
	c.mu.Unlock()
	if snapshot == nil {
		return nil
	}
	return h.applyPublishLocked(c, snapshot)
}

func (h *routerHub) flushPublish(c *routerSession) {
	c.publishMu.Lock()
	c.mu.Lock()
	snapshot := c.publishPending
	c.publishPending = nil
	c.nextPublishAt = time.Now().Add(publishInterval)
	c.mu.Unlock()
	if snapshot == nil || !h.isCurrent(c) {
		c.publishMu.Unlock()
		return
	}
	err := h.applyPublishLocked(c, snapshot)
	c.publishMu.Unlock()
	if err != nil {
		h.endSession(c, err)
		h.detach(c)
	}
}

func (h *routerHub) applyPublish(c *routerSession, snapshot *wire.RouteSnapshot) error {
	c.publishMu.Lock()
	defer c.publishMu.Unlock()
	return h.applyPublishLocked(c, snapshot)
}

// applyPublishLocked requires c.publishMu.
func (h *routerHub) applyPublishLocked(c *routerSession, snapshot *wire.RouteSnapshot) error {
	if !h.isCurrent(c) {
		return store.ErrStaleEpoch
	}
	if err := h.publish(c, snapshot); err != nil {
		return err
	}
	h.reconcileOrigin(c)
	if printers := h.a.printerService; printers != nil {
		printers.routesPublished(c)
	}
	return nil
}

// publish validates and stores one snapshot. Exports outside the owner's
// NETID (a CP, an LU or an LU's hosting CP) and LU exports without a
// hosting CP are dropped, and unknown LU types are ignored for forward
// compatibility; each is noted in the router log once per snapshot. A
// router learns names from its LAN and may publish one it cannot own:
// that drops the route, not the connection.
func (h *routerHub) publish(c *routerSession, snapshot *wire.RouteSnapshot) error {
	h.a.debugSNA("route_snapshot router=%s epoch=%x revision=%d routes=%+v", c.router.ID, snapshot.GetEpoch(), snapshot.GetRevision(), snapshot.GetRoutes())
	c.mu.Lock()
	if len(c.history) > 4096 {
		c.mu.Unlock()
		return protocolError("route ID history limit exceeded")
	}
	history := make(map[uint64]routeSignature, len(c.history))
	for id, signature := range c.history {
		history[id] = signature
	}
	c.mu.Unlock()
	epoch, ok := uuidString(snapshot.Epoch)
	if !ok || epoch != c.epoch {
		return store.ErrStaleEpoch
	}
	if len(snapshot.Routes) > 256 {
		return protocolError("too many route exports")
	}
	accepted := &wire.RouteSnapshot{Epoch: snapshot.Epoch, Revision: snapshot.Revision}
	exports := make([]store.RouteExport, 0, len(snapshot.Routes))
	updates := map[uint64]routeSignature{}
	var notes []string
	for _, r := range snapshot.Routes {
		if r == nil {
			return protocolError("nil route")
		}
		x := store.RouteExport{ID: r.Id, Generation: r.Generation}
		route := r
		switch v := r.Resource.(type) {
		case *wire.RouteExport_ControlPoint:
			if v.ControlPoint == nil {
				return protocolError("empty CP")
			}
			x.Kind = "CP"
			x.NetID = v.ControlPoint.Netid
			x.Name = v.ControlPoint.Name
			if x.NetID != c.allowedNetID {
				notes = append(notes, fmt.Sprintf("CP %s.%s ignored: NETID %s is not the owner's NETID %s", x.NetID, x.Name, x.NetID, c.allowedNetID))
				continue
			}
		case *wire.RouteExport_LogicalUnit:
			unit := v.LogicalUnit
			if unit == nil || unit.Lu == nil {
				return protocolError("empty LU")
			}
			x.Kind = "LU"
			x.NetID = unit.Lu.Netid
			x.Name = unit.Lu.Name
			if x.NetID != c.allowedNetID {
				notes = append(notes, fmt.Sprintf("LU %s.%s ignored: NETID %s is not the owner's NETID %s", x.NetID, x.Name, x.NetID, c.allowedNetID))
				continue
			}
			if unit.GetHostingCp() == nil {
				notes = append(notes, fmt.Sprintf("LU %s.%s ignored: hosting CP required", x.NetID, x.Name))
				continue
			}
			x.HostingCPNetID = unit.GetHostingCp().GetNetid()
			x.HostingCPName = unit.GetHostingCp().GetName()
			if x.HostingCPNetID != c.allowedNetID {
				notes = append(notes, fmt.Sprintf("LU %s.%s ignored: its hosting CP %s.%s is not in the owner's NETID %s", x.NetID, x.Name, x.HostingCPNetID, x.HostingCPName, c.allowedNetID))
				continue
			}
			seenTypes := map[wire.LuType]bool{}
			var known []wire.LuType
			for _, luType := range unit.SupportedTypes {
				label := localLUTypeLabel(luType)
				if label == "" {
					notes = append(notes, fmt.Sprintf("LU %s.%s: unknown LU type %d ignored", x.NetID, x.Name, luType))
					continue
				}
				if seenTypes[luType] {
					return protocolError("duplicate LU type")
				}
				seenTypes[luType] = true
				known = append(known, luType)
				x.LUTypes = append(x.LUTypes, label)
			}
			if len(known) != len(unit.SupportedTypes) {
				route = proto.Clone(r).(*wire.RouteExport)
				route.GetLogicalUnit().SupportedTypes = known
			}
		default:
			return protocolError("route resource absent")
		}
		exports = append(exports, x)
		accepted.Routes = append(accepted.Routes, route)
		identity := x.Kind + ":" + x.NetID + ":" + x.Name + ":" + x.HostingCPNetID + ":" + x.HostingCPName
		if previous, seen := history[x.ID]; seen && (x.Generation < previous.generation || (x.Generation == previous.generation && identity != previous.identity)) {
			return protocolError("route ID retargeted without new generation")
		}
		updates[x.ID] = routeSignature{generation: x.Generation, identity: identity}
	}
	persistCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	result, err := h.a.DB.ReplaceRouterSnapshotLimited(persistCtx, c.router.ID, c.epoch, snapshot.Revision, exports, h.limits().managedCP())
	cancel()
	if err != nil {
		if errors.Is(err, store.ErrStaleEpoch) {
			return err
		}
		if errors.Is(err, store.ErrInvalidSnapshot) {
			return protocolError(err.Error())
		}
		return &sessionError{code: closeInternalError, reason: "route snapshot not stored"}
	}
	for _, skipped := range result.Skipped {
		notes = append(notes, fmt.Sprintf("CP %s.%s has no managed MAC: %v", skipped.NetID, skipped.Name, skipped.Err))
	}
	for _, note := range notes {
		log.Printf("router %s snapshot %d: %s", c.router.ID, snapshot.Revision, note)
		h.a.enqueueRouterLog(store.LogEntry{RouterID: c.router.ID, Direction: "system", Level: "warning", EventType: "snapshot", SourceIP: c.ip, Summary: note})
	}
	// Only a newly allocated managed address changes the policy snapshot.
	if result.Allocated > 0 {
		policyCtx, policyCancel := context.WithTimeout(context.Background(), 5*time.Second)
		_, policyErr := h.loadPolicy(policyCtx)
		policyCancel()
		if policyErr != nil {
			log.Printf("refresh managed CP policy: %v", policyErr)
		}
	}
	if !h.isCurrent(c) {
		return store.ErrStaleEpoch
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.snapshot = accepted
	for id, sig := range updates {
		c.history[id] = sig
	}
	return nil
}

func (h *routerHub) limits() RouterLimits {
	return h.a.Config.RouterLimits.withDefaults()
}
