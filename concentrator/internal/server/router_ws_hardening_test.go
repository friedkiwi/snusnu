package server

import (
	"context"
	"errors"
	"fmt"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/friedkiwi/snusnu/concentrator/internal/store"
	wire "github.com/friedkiwi/snusnu/concentrator/internal/wire/routesv1"
	"github.com/gorilla/websocket"
	"google.golang.org/protobuf/proto"
)

// Regression tests for router hub denial-of-service and protocol findings.

type hardenRouter struct {
	owner, router, token, netid string
}

func hardenUser(t *testing.T, a *App, netid string) hardenRouter {
	t.Helper()
	ctx := context.Background()
	owner := store.RandomUUID()
	if _, err := a.DB.Exec(ctx, "INSERT INTO users(id,email,password_hash,role,verified_at,netid) VALUES(?,?,?,'user',?,?)", owner, strings.ToLower(netid)+"@example.com", "unused", store.Now(), netid); err != nil {
		t.Fatal(err)
	}
	router, token, err := a.DB.CreateRouter(ctx, owner, netid)
	if err != nil {
		t.Fatal(err)
	}
	return hardenRouter{owner: owner, router: router.ID, token: token, netid: netid}
}

func hardenServer(t *testing.T, a *App) string {
	t.Helper()
	srv := httptest.NewServer(a.Handler())
	t.Cleanup(srv.Close)
	return "ws" + strings.TrimPrefix(srv.URL, "http") + "/router/v1/ws"
}

func sendRawEnvelope(t *testing.T, conn *websocket.Conn, envelope *wire.WsEnvelope) {
	t.Helper()
	payload, err := proto.Marshal(envelope)
	if err != nil {
		t.Fatal(err)
	}
	if err := conn.WriteMessage(websocket.BinaryMessage, payload); err != nil {
		t.Fatal(err)
	}
}

// readUntil reads envelopes until match accepts one.
func readUntil(t *testing.T, conn *websocket.Conn, what string, match func(*wire.WsEnvelope) bool) *wire.WsEnvelope {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		conn.SetReadDeadline(deadline)
		kind, payload, err := conn.ReadMessage()
		if err != nil {
			t.Fatalf("waiting for %s: %v", what, err)
		}
		if kind != websocket.BinaryMessage {
			t.Fatalf("waiting for %s: non-binary message", what)
		}
		var envelope wire.WsEnvelope
		if err := proto.Unmarshal(payload, &envelope); err != nil {
			t.Fatal(err)
		}
		if match(&envelope) {
			return &envelope
		}
	}
	t.Fatalf("no %s", what)
	return nil
}

// closeCode reads until the connection ends and returns its close code.
func closeCode(t *testing.T, conn *websocket.Conn) int {
	t.Helper()
	conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	for {
		if _, _, err := conn.ReadMessage(); err != nil {
			var ce *websocket.CloseError
			if errors.As(err, &ce) {
				return ce.Code
			}
			return -1
		}
	}
}

func eventually(t *testing.T, what string, ok func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !ok() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func cpRoutes(epoch []byte, revision uint64, netid string, start, n int) *wire.RouteSnapshot {
	s := &wire.RouteSnapshot{Epoch: epoch, Revision: revision}
	for i := 0; i < n; i++ {
		s.Routes = append(s.Routes, &wire.RouteExport{Id: uint64(i + 1), Generation: revision, Resource: &wire.RouteExport_ControlPoint{ControlPoint: &wire.SnaName{Netid: netid, Name: fmt.Sprintf("C%06d", start+i)}}})
	}
	return s
}

func publishedRevision(a *App, routerID string) uint64 {
	c := a.hub.session(routerID)
	if c == nil {
		return 0
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.snapshot == nil {
		return 0
	}
	return c.snapshot.Revision
}

// openCircuit opens and accepts a native circuit from a to b's CP route 1.
func openCircuit(t *testing.T, ca, cb *websocket.Conn, wb *wire.RouterWelcome, request uint64) []byte {
	t.Helper()
	ref := &wire.RouteReference{RouterId: wb.RouterId, Epoch: wb.ConnectionEpoch, RouteId: 1, RouteGeneration: 1}
	sendTestEnvelope(t, ca, &wire.WsEnvelope_OpenRequest{OpenRequest: &wire.OpenRequest{RequestId: request, Target: ref, ReceiveAllowanceBytes: 4096}})
	incoming := readUntil(t, cb, "incoming open", func(e *wire.WsEnvelope) bool { return e.GetIncomingOpen() != nil }).GetIncomingOpen()
	sendTestEnvelope(t, cb, &wire.WsEnvelope_OpenDecision{OpenDecision: &wire.OpenDecision{CircuitId: incoming.CircuitId, Accept: true, ReceiveAllowanceBytes: 4096}})
	result := readUntil(t, ca, "open result", func(e *wire.WsEnvelope) bool { return e.GetOpenResult() != nil }).GetOpenResult()
	if !result.Accepted {
		t.Fatalf("open rejected: %+v", result)
	}
	return incoming.CircuitId
}

// connectPair connects two v1 routers and publishes one CP from the second.
func connectPair(t *testing.T, a *App, url string) (hardenRouter, hardenRouter, *websocket.Conn, *websocket.Conn, *wire.RouterWelcome) {
	t.Helper()
	ra, rb := hardenUser(t, a, "NETA"), hardenUser(t, a, "NETB")
	ca, _ := connectTestRouter(t, url, ra.token)
	cb, wb := connectTestRouter(t, url, rb.token)
	sendTestEnvelope(t, cb, &wire.WsEnvelope_PublishRoutes{PublishRoutes: cpRoutes(wb.ConnectionEpoch, 1, "NETB", 0, 1)})
	readUntil(t, ca, "routes", func(e *wire.WsEnvelope) bool { return e.GetOriginRoutes() != nil })
	return ra, rb, ca, cb, wb
}

// Finding 1: a large managed-CP address book is split across messages, and a
// recipient gets only the bindings of owners it can currently reach.
func TestBindingSnapshotsSplitAndRelevant(t *testing.T) {
	a := testApp(t)
	ctx := context.Background()
	attacker, offline, victim := hardenUser(t, a, "ATTACK"), hardenUser(t, a, "OFFLINE"), hardenUser(t, a, "VICTIM")
	const n = 3000
	for i := 0; i < n; i++ {
		if _, err := a.DB.Exec(ctx, "INSERT INTO managed_cp_addresses(id,owner_id,netid,cp_name,mac_suffix,enabled,created_at) VALUES(?,?,?,?,?,1,?)", store.RandomUUID(), attacker.owner, "ATTACK", fmt.Sprintf("C%06d", i), i+1, store.Now()); err != nil {
			t.Fatal(err)
		}
	}
	for i := 0; i < 10; i++ {
		if _, err := a.DB.Exec(ctx, "INSERT INTO managed_cp_addresses(id,owner_id,netid,cp_name,mac_suffix,enabled,created_at) VALUES(?,?,?,?,?,1,?)", store.RandomUUID(), offline.owner, "OFFLINE", fmt.Sprintf("C%06d", i), 100000+i, store.Now()); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := a.DB.Exec(ctx, "UPDATE mac_pool_state SET next_suffix=200000 WHERE id=1"); err != nil {
		t.Fatal(err)
	}
	url := hardenServer(t, a)
	ca, wa := connectTestRouter(t, url, attacker.token)
	sendTestEnvelope(t, ca, &wire.WsEnvelope_PublishRoutes{PublishRoutes: cpRoutes(wa.ConnectionEpoch, 1, "ATTACK", 0, 1)})
	eventually(t, "attacker snapshot", func() bool { return publishedRevision(a, attacker.router) == 1 })
	cv, _ := connectTestRouter(t, url, victim.token)
	var parts []*wire.ManagedCpBindingSnapshot
	cv.SetReadDeadline(time.Now().Add(5 * time.Second))
	for {
		_, payload, err := cv.ReadMessage()
		if err != nil {
			t.Fatalf("victim router: %v after %d parts", err, len(parts))
		}
		if len(payload) > maxWSMessage {
			t.Fatalf("message of %d bytes", len(payload))
		}
		var e wire.WsEnvelope
		if err := proto.Unmarshal(payload, &e); err != nil {
			t.Fatal(err)
		}
		if b := e.GetManagedCpBindings(); b != nil {
			parts = append(parts, b)
			if b.Complete {
				break
			}
		}
	}
	if len(parts) < 2 {
		t.Fatalf("binding snapshot not split: %d parts", len(parts))
	}
	total, candidates := 0, 0
	for i, part := range parts {
		if part.Part != uint32(i) || part.Revision != parts[0].Revision || part.SchemaVersion != 2 || part.Complete != (i == len(parts)-1) {
			t.Fatalf("part %d header %+v", i, part)
		}
		for _, binding := range part.Bindings {
			if binding.ControlPoint.Netid != "ATTACK" {
				t.Fatalf("irrelevant binding for %s", binding.ControlPoint.Netid)
			}
			total++
			candidates += len(binding.Candidates)
		}
	}
	if total != n || candidates != 1 {
		t.Fatalf("reassembled %d bindings with %d candidates", total, candidates)
	}
	if a.hub.oversized.Load() != 0 {
		t.Fatal("oversized message refused")
	}
}

func TestBindingPartsFitMessages(t *testing.T) {
	var bindings []*wire.ManagedCpBinding
	for i := 0; i < 5000; i++ {
		b := &wire.ManagedCpBinding{AddressId: uuidBytes(store.RandomUUID()), ControlPoint: &wire.SnaName{Netid: "NETIDXYZ", Name: "CPNAME01"}, VirtualMac: []byte{2, 0x53, 0x4e, 1, 2, 3}}
		for j := 0; j < i%4; j++ {
			b.Candidates = append(b.Candidates, &wire.RouteReference{RouterId: uuidBytes(store.RandomUUID()), Epoch: uuidBytes(store.RandomUUID()), RouteId: 1 << 40, RouteGeneration: 1 << 40})
		}
		bindings = append(bindings, b)
	}
	parts := bindingParts(uuidBytes(store.RandomUUID()), 1<<50, bindings)
	total := 0
	for i, part := range parts {
		encoded, err := proto.Marshal(&wire.WsEnvelope{Body: &wire.WsEnvelope_ManagedCpBindings{ManagedCpBindings: part}})
		if err != nil || len(encoded) > maxWSMessage {
			t.Fatalf("part %d: %d bytes, %v", i, len(encoded), err)
		}
		total += len(part.Bindings)
	}
	if total != len(bindings) || !parts[len(parts)-1].Complete {
		t.Fatalf("parts lost bindings: %d of %d", total, len(bindings))
	}
	if empty := bindingParts(nil, 1, nil); len(empty) != 1 || !empty[0].Complete || len(empty[0].Bindings) != 0 {
		t.Fatalf("empty snapshot parts %+v", empty)
	}
}

// Never drop an oversized message silently; in tests it panics.
func TestOversizedMessageIsLoud(t *testing.T) {
	a := testApp(t)
	s := cachedTestSession(store.RandomUUID(), store.RandomUUID(), "token", store.RandomUUID())
	a.hub.clients.Store(s.router.ID, s)
	defer a.hub.clients.Delete(s.router.ID)
	defer func() {
		if recover() == nil {
			t.Fatal("oversized message did not panic in tests")
		}
		if a.hub.oversized.Load() != 1 {
			t.Fatal("oversized message not counted")
		}
	}()
	a.hub.enqueue(s, &wire.WsEnvelope{Body: &wire.WsEnvelope_IdentityUpdate{IdentityUpdate: &wire.RouterIdentityUpdate{DisplayName: strings.Repeat("x", maxWSMessage)}}}, "", 0)
}

// Finding 1 and 6: a flood of CP snapshots is coalesced, not fatal, and
// allocates no more managed addresses than the owner limits.
func TestAdvertisementFloodIsCappedAndCoalesced(t *testing.T) {
	a := testApp(t)
	a.Config.RouterLimits = RouterLimits{ManagedCPAllocationsPerHour: 10000}
	ctx := context.Background()
	attacker := hardenUser(t, a, "ATTACK")
	url := hardenServer(t, a)
	ca, wa := connectTestRouter(t, url, attacker.token)
	for revision := 1; revision <= 8; revision++ {
		sendTestEnvelope(t, ca, &wire.WsEnvelope_PublishRoutes{PublishRoutes: cpRoutes(wa.ConnectionEpoch, uint64(revision), "ATTACK", (revision-1)*256, 256)})
	}
	eventually(t, "latest snapshot", func() bool { return publishedRevision(a, attacker.router) == 8 })
	var held int
	if err := a.DB.Row(ctx, "SELECT COUNT(*) FROM managed_cp_addresses WHERE owner_id=?", attacker.owner).Scan(&held); err != nil {
		t.Fatal(err)
	}
	if held != DefaultRouterLimits().ManagedCPsPerOwner {
		t.Fatalf("owner holds %d managed addresses", held)
	}
	if a.hub.session(attacker.router) == nil {
		t.Fatal("fast publisher disconnected")
	}
}

// Finding 6: re-publishing known CPs does not reload router policy.
func TestPublishReloadsPolicyOnlyForNewCP(t *testing.T) {
	a := testApp(t)
	r := hardenUser(t, a, "SOLNET")
	url := hardenServer(t, a)
	c, w := connectTestRouter(t, url, r.token)
	sendTestEnvelope(t, c, &wire.WsEnvelope_PublishRoutes{PublishRoutes: cpRoutes(w.ConnectionEpoch, 1, "SOLNET", 0, 1)})
	eventually(t, "first snapshot", func() bool { return publishedRevision(a, r.router) == 1 })
	version := a.hub.policy.Load().version
	sendTestEnvelope(t, c, &wire.WsEnvelope_PublishRoutes{PublishRoutes: cpRoutes(w.ConnectionEpoch, 2, "SOLNET", 0, 1)})
	eventually(t, "second snapshot", func() bool { return publishedRevision(a, r.router) == 2 })
	if got := a.hub.policy.Load().version; got != version {
		t.Fatalf("policy reloaded for a known CP: %d -> %d", version, got)
	}
}

// Finding 8: a block denial waiting for its policy reload already hides
// bindings.
func TestBindingsHonourBlockDenials(t *testing.T) {
	a := testApp(t)
	origin, recipient := hardenUser(t, a, "SOLNET"), hardenUser(t, a, "LLCNET")
	url := hardenServer(t, a)
	llc, _ := connectTestRouter(t, url, recipient.token)
	co, wo := connectTestRouter(t, url, origin.token)
	sendTestEnvelope(t, co, &wire.WsEnvelope_PublishRoutes{PublishRoutes: cpRoutes(wo.ConnectionEpoch, 1, "SOLNET", 0, 1)})
	readUntil(t, llc, "binding", func(e *wire.WsEnvelope) bool { return len(e.GetManagedCpBindings().GetBindings()) == 1 })
	a.hub.blockDenials.Store(ownerPair(origin.owner, recipient.owner), struct{}{})
	a.hub.refresh()
	readUntil(t, llc, "withdrawn binding", func(e *wire.WsEnvelope) bool {
		b := e.GetManagedCpBindings()
		return b != nil && b.Complete && len(b.Bindings) == 0
	})
}

// Finding 4: one owner cannot hold every circuit or pending slot of another
// router.
func TestCircuitSlotsCappedPerPeer(t *testing.T) {
	a := testApp(t)
	url := hardenServer(t, a)
	attacker, _, ca, cv, wv := connectPair(t, a, url)
	other := hardenUser(t, a, "OTHER")
	co, _ := connectTestRouter(t, url, other.token)
	ref := &wire.RouteReference{RouterId: wv.RouterId, Epoch: wv.ConnectionEpoch, RouteId: 1, RouteGeneration: 1}
	for i := 1; i <= maxWSCircuits; i++ {
		sendTestEnvelope(t, ca, &wire.WsEnvelope_OpenRequest{OpenRequest: &wire.OpenRequest{RequestId: uint64(i), Target: ref, ReceiveAllowanceBytes: 1}})
	}
	busy := 0
	limit := DefaultRouterLimits().CircuitsPerPeer
	for busy < maxWSCircuits-limit {
		r := readUntil(t, ca, "open result", func(e *wire.WsEnvelope) bool { return e.GetOpenResult() != nil }).GetOpenResult()
		if r.Accepted || r.Reason != wire.OpenFailure_OPEN_FAILURE_BUSY {
			t.Fatalf("unexpected result %+v", r)
		}
		busy++
	}
	sendTestEnvelope(t, co, &wire.WsEnvelope_OpenRequest{OpenRequest: &wire.OpenRequest{RequestId: 1, Target: ref, ReceiveAllowanceBytes: 1000}})
	offered := 0
	readUntil(t, cv, "open from the other router", func(e *wire.WsEnvelope) bool {
		open := e.GetIncomingOpen()
		if open == nil {
			return false
		}
		offered++
		return string(open.SourceRouterId) == string(uuidBytes(other.router))
	})
	if offered != limit+1 {
		t.Fatalf("victim offered %d opens", offered)
	}
	_ = attacker
}

// Finding 3: uncredited type 1 events reset the circuit; the victim keeps
// its connection.
func TestType1FloodResetsCircuitNotVictim(t *testing.T) {
	a := testApp(t)
	url := hardenServer(t, a)
	_, victim, ca, cv, wv := connectPair(t, a, url)
	circuit := openCircuit(t, ca, cv, wv, 1)
	// The victim stops reading.
	info := make([]byte, maxInformationBytes)
	for i := 0; i < 200; i++ {
		sendTestEnvelope(t, ca, &wire.WsEnvelope_CircuitEvent{CircuitEvent: &wire.CircuitEvent{CircuitId: circuit, Event: &wire.CircuitEvent_Type1{Type1: &wire.DlcType1{Kind: wire.Type1Kind_TYPE1_KIND_TEST, Dsap: 4, Ssap: 4, Information: info}}}})
	}
	reset := readUntil(t, ca, "circuit reset", func(e *wire.WsEnvelope) bool { return e.GetCircuitReset() != nil }).GetCircuitReset()
	if reset.Reason != wire.ResetReason_RESET_REASON_QUEUE {
		t.Fatalf("reset reason %s", reset.Reason)
	}
	time.Sleep(500 * time.Millisecond)
	if s := a.hub.session(victim.router); s == nil || s.closed.Load() {
		t.Fatal("victim disconnected by another router's control events")
	}
}

// Finding 3: per-circuit data and control budgets in a recipient queue.
func TestCircuitQueueBudgets(t *testing.T) {
	a := testApp(t)
	s := cachedTestSession(store.RandomUUID(), store.RandomUUID(), "token", store.RandomUUID())
	a.hub.clients.Store(s.router.ID, s)
	defer a.hub.clients.Delete(s.router.ID)
	id := store.RandomUUID()
	a.hub.circuits.Store(id, &wsCircuit{source: s, target: s})
	defer a.hub.circuits.Delete(id)
	control := &wire.WsEnvelope{Body: &wire.WsEnvelope_CircuitEvent{CircuitEvent: &wire.CircuitEvent{CircuitId: uuidBytes(id), Event: &wire.CircuitEvent_LinkReady{LinkReady: &wire.LinkReady{}}}}}
	for i := 0; i < maxCircuitControlMessages; i++ {
		if got := a.hub.enqueue(s, control, id, 0); got != sendOK {
			t.Fatalf("control %d: %v", i, got)
		}
	}
	if got := a.hub.enqueue(s, control, id, 0); got != sendCircuitFull {
		t.Fatalf("control over budget: %v", got)
	}
	data := &wire.WsEnvelope{Body: &wire.WsEnvelope_CircuitEvent{CircuitEvent: &wire.CircuitEvent{CircuitId: uuidBytes(id), Event: &wire.CircuitEvent_SnaInformation{SnaInformation: []byte{1}}}}}
	// A full legal window fits the data queue.
	if got := a.hub.enqueue(s, data, id, maxCircuitWindow); got != sendOK {
		t.Fatalf("full window: %v", got)
	}
	if got := a.hub.enqueue(s, data, id, 1); got != sendCircuitFull {
		t.Fatalf("data over window: %v", got)
	}
	if s.closed.Load() {
		t.Fatal("budget overflow closed the connection")
	}
}

// Finding 9: credit has no lifetime cap, only a window.
func TestCreditWindowWithoutLifetimeCap(t *testing.T) {
	a := testApp(t)
	url := hardenServer(t, a)
	_, rb, ca, cb, wb := connectPair(t, a, url)
	circuit := openCircuit(t, ca, cb, wb, 1)
	id, _ := uuidString(circuit)
	value, _ := a.hub.circuits.Load(id)
	c := value.(*wsCircuit)
	c.mu.Lock()
	c.sent[0], c.allowance[0] = 5<<30, 5<<30 // 5 GiB already sent by the source
	c.mu.Unlock()
	sendTestEnvelope(t, cb, &wire.WsEnvelope_CircuitCredit{CircuitCredit: &wire.CircuitCredit{CircuitId: circuit, AllowanceBytes: 5<<30 + 4096}})
	got := readUntil(t, ca, "credit", func(e *wire.WsEnvelope) bool { return e.GetCircuitCredit() != nil }).GetCircuitCredit()
	if got.AllowanceBytes != 5<<30+4096 {
		t.Fatalf("credit %d", got.AllowanceBytes)
	}
	sendTestEnvelope(t, cb, &wire.WsEnvelope_CircuitCredit{CircuitCredit: &wire.CircuitCredit{CircuitId: circuit, AllowanceBytes: 5<<30 + maxCircuitWindow + 1}})
	reset := readUntil(t, cb, "credit reset", func(e *wire.WsEnvelope) bool { return e.GetCircuitReset() != nil }).GetCircuitReset()
	if reset.Reason != wire.ResetReason_RESET_REASON_CREDIT || a.hub.session(rb.router) == nil {
		t.Fatalf("window overrun: %s", reset.Reason)
	}
}

// Finding 9: a route or policy change during an open is not a disconnect.
func TestAcceptAfterPolicyChangeIsRouteGone(t *testing.T) {
	a := testApp(t)
	url := hardenServer(t, a)
	ra, rb, ca, cb, wb := connectPair(t, a, url)
	ref := &wire.RouteReference{RouterId: wb.RouterId, Epoch: wb.ConnectionEpoch, RouteId: 1, RouteGeneration: 1}
	sendTestEnvelope(t, ca, &wire.WsEnvelope_OpenRequest{OpenRequest: &wire.OpenRequest{RequestId: 7, Target: ref, ReceiveAllowanceBytes: 1000}})
	incoming := readUntil(t, cb, "incoming open", func(e *wire.WsEnvelope) bool { return e.GetIncomingOpen() != nil }).GetIncomingOpen()
	a.hub.blockDenials.Store(ownerPair(ra.owner, rb.owner), struct{}{})
	sendTestEnvelope(t, cb, &wire.WsEnvelope_OpenDecision{OpenDecision: &wire.OpenDecision{CircuitId: incoming.CircuitId, Accept: true, ReceiveAllowanceBytes: 1000}})
	result := readUntil(t, ca, "open result", func(e *wire.WsEnvelope) bool { return e.GetOpenResult() != nil }).GetOpenResult()
	reset := readUntil(t, cb, "target reset", func(e *wire.WsEnvelope) bool { return e.GetCircuitReset() != nil }).GetCircuitReset()
	if result.Accepted || result.Reason != wire.OpenFailure_OPEN_FAILURE_ROUTE_GONE || reset.Reason != wire.ResetReason_RESET_REASON_ROUTE_GONE {
		t.Fatalf("result %+v reset %+v", result, reset)
	}
	if a.hub.session(rb.router) == nil {
		t.Fatal("accepting target disconnected")
	}
}

// Finding 5: an LU export without a hosting CP is dropped, so an open to it
// cannot dereference a missing CP.
func TestOpenToLUWithoutHostingCP(t *testing.T) {
	a := testApp(t)
	url := hardenServer(t, a)
	source, target := hardenUser(t, a, "SRCNET"), hardenUser(t, a, "TGTNET")
	cs, _ := connectTestRouter(t, url, source.token)
	ct, wt := connectTestRouter(t, url, target.token)
	sendTestEnvelope(t, ct, &wire.WsEnvelope_PublishRoutes{PublishRoutes: &wire.RouteSnapshot{Epoch: wt.ConnectionEpoch, Revision: 1, Routes: []*wire.RouteExport{{Id: 1, Generation: 1, Resource: &wire.RouteExport_LogicalUnit{LogicalUnit: &wire.LuReachability{Lu: &wire.SnaName{Netid: "TGTNET", Name: "LUX"}}}}}}})
	eventually(t, "target snapshot", func() bool { return publishedRevision(a, target.router) == 1 })
	ref := &wire.RouteReference{RouterId: wt.RouterId, Epoch: wt.ConnectionEpoch, RouteId: 1, RouteGeneration: 1}
	sendTestEnvelope(t, cs, &wire.WsEnvelope_OpenRequest{OpenRequest: &wire.OpenRequest{RequestId: 1, Target: ref, ReceiveAllowanceBytes: 1000}})
	result := readUntil(t, cs, "open result", func(e *wire.WsEnvelope) bool { return e.GetOpenResult() != nil }).GetOpenResult()
	if result.Accepted || result.Reason != wire.OpenFailure_OPEN_FAILURE_ROUTE_GONE {
		t.Fatalf("open result %+v", result)
	}
}

// Finding 4: an idle router-to-router circuit is reset after the timeout.
func TestIdleCircuitReset(t *testing.T) {
	a := testApp(t)
	url := hardenServer(t, a)
	_, _, ca, cb, wb := connectPair(t, a, url)
	circuit := openCircuit(t, ca, cb, wb, 1)
	id, _ := uuidString(circuit)
	value, _ := a.hub.circuits.Load(id)
	c := value.(*wsCircuit)
	now := time.Now()
	a.hub.expireCircuits(now)
	if _, ok := a.hub.circuits.Load(id); !ok {
		t.Fatal("active circuit expired early")
	}
	c.mu.Lock()
	c.lastActivityAt = now.Add(-DefaultRouterLimits().CircuitIdleTimeout)
	c.mu.Unlock()
	a.hub.expireCircuits(now)
	for _, conn := range []*websocket.Conn{ca, cb} {
		if reset := readUntil(t, conn, "idle reset", func(e *wire.WsEnvelope) bool { return e.GetCircuitReset() != nil }).GetCircuitReset(); reset.Reason != wire.ResetReason_RESET_REASON_IDLE {
			t.Fatalf("reset reason %s", reset.Reason)
		}
	}
}

// Finding 9: late or unknown circuit IDs and unknown envelope bodies are
// ignored; the connection stays up.
func TestLateAndUnknownMessagesIgnored(t *testing.T) {
	a := testApp(t)
	url := hardenServer(t, a)
	ra, _, ca, cb, wb := connectPair(t, a, url)
	circuit := openCircuit(t, ca, cb, wb, 1)
	sendTestEnvelope(t, ca, &wire.WsEnvelope_CircuitClose{CircuitClose: &wire.CircuitClose{CircuitId: circuit}})
	readUntil(t, cb, "close", func(e *wire.WsEnvelope) bool { return e.GetCircuitClose() != nil })
	unknown := uuidBytes(store.RandomUUID())
	for _, id := range [][]byte{circuit, unknown} {
		sendTestEnvelope(t, ca, &wire.WsEnvelope_CircuitEvent{CircuitEvent: &wire.CircuitEvent{CircuitId: id, Event: &wire.CircuitEvent_SnaInformation{SnaInformation: []byte{1}}}})
		sendTestEnvelope(t, ca, &wire.WsEnvelope_CircuitCredit{CircuitCredit: &wire.CircuitCredit{CircuitId: id, AllowanceBytes: 1 << 30}})
		sendTestEnvelope(t, ca, &wire.WsEnvelope_CircuitClose{CircuitClose: &wire.CircuitClose{CircuitId: id}})
		sendRawEnvelope(t, ca, &wire.WsEnvelope{Body: &wire.WsEnvelope_CircuitReset{CircuitReset: &wire.CircuitReset{CircuitId: id, Reason: wire.ResetReason(99)}}})
	}
	sendRawEnvelope(t, ca, &wire.WsEnvelope{})
	// A later circuit still works on the same connection.
	openCircuit(t, ca, cb, wb, 2)
	if a.hub.session(ra.router) == nil || a.hub.ignoredBodies.Load() != 1 {
		t.Fatalf("ignored bodies %d", a.hub.ignoredBodies.Load())
	}
}

// Finding 9: the concentrator explains every close with a close code.
func TestRouterCloseCodes(t *testing.T) {
	a := testApp(t)
	ctx := context.Background()
	url := hardenServer(t, a)
	r := hardenUser(t, a, "SOLNET")

	c, _ := connectTestRouter(t, url, r.token)
	if err := c.WriteMessage(websocket.TextMessage, []byte("hello")); err != nil {
		t.Fatal(err)
	}
	if code := closeCode(t, c); code != closeProtocolViolation {
		t.Fatalf("text message close code %d", code)
	}

	c, _ = connectTestRouter(t, url, r.token)
	for i := 0; i < 300; i++ {
		if c.WriteMessage(websocket.BinaryMessage, nil) != nil {
			break // the concentrator has closed the connection
		}
	}
	if code := closeCode(t, c); code != closeRateExceeded {
		t.Fatalf("rate close code %d", code)
	}

	first, _ := connectTestRouter(t, url, r.token)
	connectTestRouter(t, url, r.token)
	if code := closeCode(t, first); code != closeReplaced {
		t.Fatalf("replaced close code %d", code)
	}

	c, _ = connectTestRouter(t, url, r.token)
	if err := a.revokeRouter(r.router, func() error { return a.DB.SetRouterPaused(ctx, r.router, true) }); err != nil {
		t.Fatal(err)
	}
	if code := closeCode(t, c); code != closePaused {
		t.Fatalf("paused close code %d", code)
	}
	if err := a.DB.SetRouterPaused(ctx, r.router, false); err != nil {
		t.Fatal(err)
	}

	c, _ = connectTestRouter(t, url, r.token)
	if _, err := a.DB.RotateRouterToken(ctx, r.router); err != nil {
		t.Fatal(err)
	}
	if err := a.hub.refreshPolicyAndRoutes(ctx); err != nil {
		t.Fatal(err)
	}
	if code := closeCode(t, c); code != closeAuthRevoked {
		t.Fatalf("revoked close code %d", code)
	}
}

func TestDrainCloseCode(t *testing.T) {
	a := testApp(t)
	url := hardenServer(t, a)
	r := hardenUser(t, a, "SOLNET")
	c, _ := connectTestRouter(t, url, r.token)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	go a.BeginDrain(ctx)
	if code := closeCode(t, c); code != closeServerDraining {
		t.Fatalf("drain close code %d", code)
	}
}

// openLocalService opens from a v2 router to SNUSNU.PING.
func openLocalService(t *testing.T, a *App, url, netid string) (*websocket.Conn, func(uint64) *wire.OpenResult) {
	t.Helper()
	r := hardenUser(t, a, netid)
	conn, w := connectTestRouterVersion(t, url, r.token, "snusnu.v2")
	svc := readUntil(t, conn, "service routes", func(e *wire.WsEnvelope) bool {
		return string(e.GetOriginRoutes().GetRouterId()) == string(uuidBytes(serviceRouterID))
	}).GetOriginRoutes()
	sendTestEnvelope(t, conn, &wire.WsEnvelope_PublishRoutes{PublishRoutes: &wire.RouteSnapshot{Epoch: w.ConnectionEpoch, Revision: 1, Routes: []*wire.RouteExport{
		{Id: 1, Generation: 1, Resource: &wire.RouteExport_ControlPoint{ControlPoint: &wire.SnaName{Netid: netid, Name: "CP"}}},
		{Id: 2, Generation: 1, Resource: &wire.RouteExport_LogicalUnit{LogicalUnit: &wire.LuReachability{Lu: &wire.SnaName{Netid: netid, Name: "LU"}, HostingCp: &wire.SnaName{Netid: netid, Name: "CP"}, SupportedTypes: []wire.LuType{wire.LuType_LU_TYPE_6_2}}}},
	}}})
	source := &wire.RouteReference{RouterId: w.RouterId, Epoch: w.ConnectionEpoch, RouteId: 2, RouteGeneration: 1}
	target := &wire.RouteReference{RouterId: uuidBytes(serviceRouterID), Epoch: svc.Snapshot.Epoch, RouteId: 2, RouteGeneration: 1}
	return conn, func(request uint64) *wire.OpenResult {
		sendTestEnvelope(t, conn, &wire.WsEnvelope_OpenRequest{OpenRequest: &wire.OpenRequest{RequestId: request, Target: target, SourceRoute: source, ReceiveAllowanceBytes: 1500}})
		return readUntil(t, conn, "open result", func(e *wire.WsEnvelope) bool { return e.GetOpenResult() != nil }).GetOpenResult()
	}
}

// Finding 2: one owner cannot take every circuit to the local services.
func TestLocalServiceCircuitsCappedPerOwner(t *testing.T) {
	a := testApp(t)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	if err := a.StartLocalSNA(ctx); err != nil {
		t.Fatal(err)
	}
	url := hardenServer(t, a)
	_, open := openLocalService(t, a, url, "ATTACK")
	limit := DefaultRouterLimits().ServiceCircuitsPerOwner
	tries := uint64(limit + 8)
	accepted, busy := 0, 0
	for i := uint64(1); i <= tries; i++ {
		if r := open(i); r.Accepted {
			accepted++
		} else if r.Reason == wire.OpenFailure_OPEN_FAILURE_BUSY {
			busy++
		}
	}
	if accepted != limit || busy != int(tries)-accepted {
		t.Fatalf("attacker accepted=%d busy=%d", accepted, busy)
	}
	_, victimOpen := openLocalService(t, a, url, "VICTIM")
	if r := victimOpen(1); !r.Accepted {
		t.Fatalf("victim open rejected: %+v", r)
	}
}

// Finding 2: a busy circuit cannot stall or leak another circuit's close.
func TestLocalServiceCircuitsAreIsolated(t *testing.T) {
	a := testApp(t)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	if err := a.StartLocalSNA(ctx); err != nil {
		t.Fatal(err)
	}
	connA, circuitA, _ := openTestPrinterCircuit(t, a, "SVC")
	connB, circuitB := openSecondPrinterCircuit(t, a, "OTHERNET")
	go func() {
		for {
			if _, _, err := connB.ReadMessage(); err != nil {
				return
			}
		}
	}()
	idA, _ := uuidString(circuitA)
	idB, _ := uuidString(circuitB)
	printerCircuit := func(id string) *printerCircuit {
		a.printerService.mu.Lock()
		defer a.printerService.mu.Unlock()
		return a.printerService.circuits[id]
	}
	b := printerCircuit(idB)
	if b == nil || printerCircuit(idA) == nil {
		t.Fatal("printer circuits not open")
	}
	b.mu.Lock() // stand-in for a slow spool write or job commit on B
	locked := true
	defer func() {
		if locked {
			b.mu.Unlock()
		}
	}()
	for i := 0; i < 150; i++ {
		sendTestEnvelope(t, connB, &wire.WsEnvelope_CircuitEvent{CircuitEvent: &wire.CircuitEvent{CircuitId: circuitB, Event: &wire.CircuitEvent_Type1{Type1: &wire.DlcType1{Kind: wire.Type1Kind_TYPE1_KIND_TEST, Dsap: 4, Ssap: 4, Information: []byte{1}}}}})
	}
	sendTestEnvelope(t, connA, &wire.WsEnvelope_CircuitClose{CircuitClose: &wire.CircuitClose{CircuitId: circuitA}})
	eventually(t, "circuit A released while B is busy", func() bool { return printerCircuit(idA) == nil })
	if _, inHub := a.hub.circuits.Load(idB); inHub {
		t.Fatal("flooded circuit B was not reset")
	}
	b.mu.Unlock()
	locked = false
	eventually(t, "circuit B released after its reset", func() bool { return printerCircuit(idB) == nil })
}

func openSecondPrinterCircuit(t *testing.T, a *App, netid string) (*websocket.Conn, []byte) {
	t.Helper()
	r := hardenUser(t, a, netid)
	url := hardenServer(t, a)
	conn, welcome := connectTestRouterVersion(t, url, r.token, "snusnu.v2")
	routes := readUntil(t, conn, "service routes", func(e *wire.WsEnvelope) bool {
		return string(e.GetOriginRoutes().GetRouterId()) == string(uuidBytes(serviceRouterID))
	}).GetOriginRoutes()
	sendTestEnvelope(t, conn, &wire.WsEnvelope_PublishRoutes{PublishRoutes: &wire.RouteSnapshot{Epoch: welcome.ConnectionEpoch, Revision: 1, Routes: []*wire.RouteExport{
		{Id: 1, Generation: 1, Resource: &wire.RouteExport_ControlPoint{ControlPoint: &wire.SnaName{Netid: netid, Name: "PRTGUEST"}}},
		{Id: 2, Generation: 1, Resource: &wire.RouteExport_LogicalUnit{LogicalUnit: &wire.LuReachability{Lu: &wire.SnaName{Netid: netid, Name: "S1054504"}, HostingCp: &wire.SnaName{Netid: netid, Name: "PRTGUEST"}, SupportedTypes: []wire.LuType{wire.LuType_LU_TYPE_6_2}}}},
	}}})
	var routeID uint64
	for _, route := range routes.Snapshot.Routes {
		if unit := route.GetLogicalUnit(); unit != nil && unit.Lu.Name == "SVC" {
			routeID = route.Id
		}
	}
	source := &wire.RouteReference{RouterId: welcome.RouterId, Epoch: welcome.ConnectionEpoch, RouteId: 2, RouteGeneration: 1}
	target := &wire.RouteReference{RouterId: uuidBytes(serviceRouterID), Epoch: routes.Snapshot.Epoch, RouteId: routeID, RouteGeneration: 1}
	sendTestEnvelope(t, conn, &wire.WsEnvelope_OpenRequest{OpenRequest: &wire.OpenRequest{RequestId: 1, Target: target, SourceRoute: source, ReceiveAllowanceBytes: 1500, Profile: wire.CircuitProfile_CIRCUIT_PROFILE_NATIVE_DLC}})
	result := readUntil(t, conn, "open result", func(e *wire.WsEnvelope) bool { return e.GetOpenResult() != nil }).GetOpenResult()
	if !result.Accepted {
		t.Fatalf("open rejected: %+v", result)
	}
	return conn, result.CircuitId
}

func TestRouterLimitsFromEnv(t *testing.T) {
	env := map[string]string{}
	getenv := func(name string) string { return env[name] }
	limits, err := RouterLimitsFromEnv(getenv)
	if err != nil || limits != DefaultRouterLimits() {
		t.Fatalf("defaults %+v %v", limits, err)
	}
	env["SNUSNU_MANAGED_CP_LIMIT"] = "10"
	env["SNUSNU_ROUTER_CIRCUITS_PER_PEER"] = "4"
	env["SNUSNU_CIRCUIT_IDLE_TIMEOUT"] = "0"
	limits, err = RouterLimitsFromEnv(getenv)
	if err != nil || limits.ManagedCPsPerOwner != 10 || limits.CircuitsPerPeer != 4 || limits.CircuitIdleTimeout >= 0 {
		t.Fatalf("parsed %+v %v", limits, err)
	}
	for name, value := range map[string]string{"SNUSNU_ROUTER_CIRCUITS_PER_PEER": "65", "SNUSNU_SERVICE_CIRCUITS_PER_OWNER": "0", "SNUSNU_CIRCUIT_IDLE_TIMEOUT": "10s", "SNUSNU_MANAGED_CP_ALLOCATIONS_PER_HOUR": "x"} {
		env := map[string]string{name: value}
		if _, err := RouterLimitsFromEnv(func(n string) string { return env[n] }); err == nil {
			t.Fatalf("%s=%s accepted", name, value)
		}
	}
}

// bindingNames lists the CPs and candidate counts of a complete one-part
// binding snapshot, or nil for anything else.
func bindingNames(e *wire.WsEnvelope) map[string]int {
	b := e.GetManagedCpBindings()
	if b == nil || !b.Complete || b.Part != 0 {
		return nil
	}
	names := make(map[string]int)
	for _, binding := range b.Bindings {
		names[binding.ControlPoint.Netid+"."+binding.ControlPoint.Name] = len(binding.Candidates)
	}
	return names
}

func hasExactly(names map[string]int, want map[string]int) bool {
	if names == nil || len(names) != len(want) {
		return false
	}
	for name, n := range want {
		if got, ok := names[name]; !ok || got != n {
			return false
		}
	}
	return true
}

// An LLC router gets managed MACs for its owner's CPs that live on another of
// the owner's routers, never for CPs it advertises itself.
func TestBindingsIncludeSameOwnerCPsOnOtherRouters(t *testing.T) {
	a := testApp(t)
	ctx := context.Background()
	ee := hardenUser(t, a, "SOLNET")
	llcRouter, llcToken, err := a.DB.CreateRouter(ctx, ee.owner, "LLC")
	if err != nil {
		t.Fatal(err)
	}
	url := hardenServer(t, a)
	cl, wl := connectTestRouter(t, url, llcToken)
	ce, we := connectTestRouter(t, url, ee.token)
	// The LLC router's guest is C000001; the EE router's guest is C000000.
	sendTestEnvelope(t, cl, &wire.WsEnvelope_PublishRoutes{PublishRoutes: cpRoutes(wl.ConnectionEpoch, 1, "SOLNET", 1, 1)})
	eventually(t, "LLC snapshot", func() bool { return publishedRevision(a, llcRouter.ID) == 1 })
	sendTestEnvelope(t, ce, &wire.WsEnvelope_PublishRoutes{PublishRoutes: cpRoutes(we.ConnectionEpoch, 1, "SOLNET", 0, 1)})
	readUntil(t, cl, "binding for the EE router's CP", func(e *wire.WsEnvelope) bool {
		names := bindingNames(e)
		if !hasExactly(names, map[string]int{"SOLNET.C000000": 1}) {
			return false
		}
		candidate := e.GetManagedCpBindings().Bindings[0].Candidates[0]
		return string(candidate.RouterId) == string(we.RouterId)
	})
	readUntil(t, ce, "binding for the LLC router's CP", func(e *wire.WsEnvelope) bool {
		return hasExactly(bindingNames(e), map[string]int{"SOLNET.C000001": 1})
	})
	// Once the LLC router advertises the EE CP too, it reaches it locally.
	both := cpRoutes(wl.ConnectionEpoch, 2, "SOLNET", 0, 2)
	sendTestEnvelope(t, cl, &wire.WsEnvelope_PublishRoutes{PublishRoutes: both})
	readUntil(t, cl, "local CP binding withdrawn", func(e *wire.WsEnvelope) bool {
		return hasExactly(bindingNames(e), map[string]int{})
	})
	sendTestEnvelope(t, cl, &wire.WsEnvelope_PublishRoutes{PublishRoutes: cpRoutes(wl.ConnectionEpoch, 3, "SOLNET", 1, 1)})
	readUntil(t, cl, "binding restored", func(e *wire.WsEnvelope) bool {
		return hasExactly(bindingNames(e), map[string]int{"SOLNET.C000000": 1})
	})
	// A same-owner CP with no live route elsewhere has no binding.
	sendTestEnvelope(t, ce, &wire.WsEnvelope_PublishRoutes{PublishRoutes: &wire.RouteSnapshot{Epoch: we.ConnectionEpoch, Revision: 2}})
	readUntil(t, cl, "offline same-owner binding withdrawn", func(e *wire.WsEnvelope) bool {
		return hasExactly(bindingNames(e), map[string]int{})
	})
}

// A refused open names the limit it hit, so a BUSY can be traced to its
// cause instead of only the guest's session failure.
func TestOpenBusyLimitNamesTheLimit(t *testing.T) {
	cases := []struct {
		args []int
		svc  bool
		want string
	}{
		{[]int{maxWSCircuits, 0, 0, 32, 0, 8}, false, "source router"},
		{[]int{0, maxWSCircuits, 0, 32, 0, 8}, false, "target router has 64 circuits"},
		{[]int{0, 0, 32, 32, 0, 8}, false, "SNUSNU_ROUTER_PENDING_OPENS"},
		{[]int{0, 0, 0, 32, 8, 8}, true, "SNUSNU_SERVICE_CIRCUITS_PER_OWNER"},
		{[]int{0, 0, 0, 32, 16, 16}, false, "SNUSNU_ROUTER_CIRCUITS_PER_PEER"},
		{[]int{1, 1, 1, 32, 7, 8}, true, ""},
	}
	for _, c := range cases {
		a := c.args
		got := openBusyLimit(a[0], a[1], a[2], a[3], a[4], a[5], c.svc)
		if c.want == "" && got != "" || c.want != "" && !strings.Contains(got, c.want) {
			t.Fatalf("openBusyLimit(%v, %t) = %q, want %q", a, c.svc, got, c.want)
		}
	}
	if DefaultRouterLimits().ServiceCircuitsPerOwner < 32 {
		t.Fatal("an owner with several systems needs at least 32 service circuits")
	}
}
