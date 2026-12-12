package server

import (
	"context"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/friedkiwi/snusnu/concentrator/internal/store"
	wire "github.com/friedkiwi/snusnu/concentrator/internal/wire/routesv1"
)

// A circuit a local service opens for a user carries the user as actor:
// blocks between that user and the target's owner apply to it as they
// would to the user's own router, both when it opens and while it lives.
func TestActorCircuitFollowsBlocks(t *testing.T) {
	a := testApp(t)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	if err := a.StartLocalSNA(ctx); err != nil {
		t.Fatal(err)
	}
	target := cachedTestSession(store.RandomUUID(), store.RandomUUID(), "target-token", store.RandomUUID())
	target.snapshot = &wire.RouteSnapshot{Routes: []*wire.RouteExport{{Id: 1, Generation: 1}}}
	installTestPolicy(a.hub, target)
	actor, bystander := store.RandomUUID(), store.RandomUUID()

	if !a.hub.actorAllowed("", target) || !a.hub.actorAllowed(actor, target) {
		t.Fatal("unblocked actor refused")
	}
	if a.hub.actorAllowed(actor, a.hub.local) || a.hub.actorAllowed(actor, nil) {
		t.Fatal("actor may reach a local service or nothing")
	}

	ref := &wire.RouteReference{RouterId: uuidBytes(target.router.ID), Epoch: uuidBytes(target.epoch), RouteId: 1, RouteGeneration: 1}
	blocked := &wsCircuit{source: a.hub.local, target: target, targetRef: ref, actor: actor}
	other := &wsCircuit{source: a.hub.local, target: target, targetRef: ref, actor: bystander}
	if !a.hub.circuitAllowed(blocked) || !a.hub.circuitAllowed(other) {
		t.Fatal("circuits refused before the block")
	}
	blockedID, otherID := store.RandomUUID(), store.RandomUUID()
	a.hub.circuits.Store(blockedID, blocked)
	a.hub.circuits.Store(otherID, other)

	a.hub.blockDenials.Store(ownerPair(actor, target.router.OwnerID), struct{}{})
	if a.hub.actorAllowed(actor, target) || a.hub.circuitAllowed(blocked) {
		t.Fatal("block did not deny the actor")
	}
	if !a.hub.actorAllowed(bystander, target) {
		t.Fatal("block denied another user")
	}
	a.hub.reconcileOwnerPair(actor, target.router.OwnerID)
	blocked.mu.Lock()
	closed := blocked.closed
	blocked.mu.Unlock()
	if !closed {
		t.Fatal("setting the block left the actor's circuit open")
	}
	other.mu.Lock()
	closed = other.closed
	other.mu.Unlock()
	if closed {
		t.Fatal("setting the block closed another user's circuit")
	}
}

// An actor circuit is the user's: the circuit list and history name the
// user as source owner, and the target's owner sees the user in flows.
func TestActorCircuitIsAttributedToTheUser(t *testing.T) {
	a := testApp(t)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	if err := a.StartLocalSNA(ctx); err != nil {
		t.Fatal(err)
	}
	target := cachedTestSession(store.RandomUUID(), store.RandomUUID(), "target-token", store.RandomUUID())
	installTestPolicy(a.hub, target)
	actor := store.RandomUUID()
	c := &wsCircuit{source: a.hub.local, target: target, actor: actor}
	if source, dest := c.routerSnapshots(); source.OwnerID != actor || dest.OwnerID != target.router.OwnerID {
		t.Fatalf("owners %s %s", source.OwnerID, dest.OwnerID)
	}
	event := &wire.CircuitEvent{CircuitId: uuidBytes(store.RandomUUID()), Event: &wire.CircuitEvent_SnaInformation{SnaInformation: []byte{1, 2, 3}}}
	a.hub.logEvent(a.hub.local, target, event, actor)
	done := make(chan struct{})
	close(done)
	entry, ok := a.routerLogs.pop(done)
	if !ok || entry.RouterID != target.router.ID || entry.PeerUserID != actor || entry.Direction != "inbound" {
		t.Fatalf("flow entry %+v %v", entry, ok)
	}
	// Without an actor a local service's traffic is not a user flow.
	a.hub.logEvent(a.hub.local, target, event, "")
	if _, ok := a.routerLogs.pop(done); ok {
		t.Fatal("logged a flow for a circuit without an actor")
	}
}

// A router connection that drops without a close frame is logged, both in
// the concentrator log and the router's own log.
func TestRouterConnectionLossIsLogged(t *testing.T) {
	a := testApp(t)
	ctx := context.Background()
	owner := store.RandomUUID()
	if _, err := a.DB.Exec(ctx, "INSERT INTO users(id,email,password_hash,role,verified_at,netid) VALUES(?,?,?,'user',?,?)", owner, "drop@example.com", "unused", store.Now(), "DROPNET"); err != nil {
		t.Fatal(err)
	}
	router, token, err := a.DB.CreateRouter(ctx, owner, "drop router")
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(a.Handler())
	defer srv.Close()
	conn, _ := connectTestRouterVersion(t, "ws"+strings.TrimPrefix(srv.URL, "http")+"/router/v1/ws", token, "snusnu.v2")
	conn.UnderlyingConn().Close()
	deadline := time.After(5 * time.Second)
	for {
		done := make(chan struct{})
		go func() {
			select {
			case <-deadline:
			case <-time.After(5 * time.Second):
			}
			close(done)
		}()
		entry, ok := a.routerLogs.pop(done)
		if !ok {
			t.Fatal("no connection-lost entry")
		}
		if entry.RouterID == router.ID && entry.EventType == "connection" && entry.Level == "warning" && strings.HasPrefix(entry.Summary, "connection lost: ") {
			return
		}
	}
}
