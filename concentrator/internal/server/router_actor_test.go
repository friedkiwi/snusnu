package server

import (
	"context"
	"testing"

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
