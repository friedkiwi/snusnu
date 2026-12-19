package store

import (
	"context"
	"testing"
)

func TestLUSightings(t *testing.T) {
	ctx := context.Background()
	s := openTestStore(t)
	owner, other := RandomUUID(), RandomUUID()
	for _, x := range []struct{ id, email string }{{owner, "owner@example.com"}, {other, "other@example.com"}} {
		if _, err := s.Exec(ctx, "INSERT INTO users(id,email,password_hash,role,verified_at) VALUES(?,?,?,'user',?)", x.id, x.email, "hash", Now()); err != nil {
			t.Fatal(err)
		}
	}
	r, _, err := s.CreateRouter(ctx, owner, "Router")
	if err != nil {
		t.Fatal(err)
	}
	seen := LUSighting{OwnerID: owner, RouterID: r.ID, NetID: "NETA", Name: "LUA", NetworkNode: "NETA.NNA"}
	if err = s.RecordLUSighting(ctx, seen, false); err != nil {
		t.Fatal(err)
	}
	// A router of another owner records nothing.
	if err = s.RecordLUSighting(ctx, LUSighting{OwnerID: other, RouterID: r.ID, NetID: "NETA", Name: "LUB", NetworkNode: "NETA.NNA"}, false); err != nil {
		t.Fatal(err)
	}
	if err = s.RecordLUSighting(ctx, LUSighting{OwnerID: owner, RouterID: r.ID, NetID: "NETA", Name: "bad name", NetworkNode: "NETA.NNA"}, false); err == nil {
		t.Fatal("invalid name accepted")
	}
	list, err := s.LUSightings(ctx)
	if err != nil || len(list) != 1 || list[0].Name != "LUA" || list[0].OwningCP != "" || list[0].LastVerifiedAt != 0 || list[0].LastSeenAt == 0 {
		t.Fatalf("after a bound session: %+v %v", list, err)
	}
	verified := seen
	verified.OwningCP = "NETA.ENA"
	if err = s.RecordLUSighting(ctx, verified, true); err != nil {
		t.Fatal(err)
	}
	// A later bound session keeps the owning CP of the Found.
	if err = s.RecordLUSighting(ctx, seen, false); err != nil {
		t.Fatal(err)
	}
	list, err = s.LUSightings(ctx)
	if err != nil || len(list) != 1 || list[0].OwningCP != "NETA.ENA" || list[0].LastVerifiedAt == 0 {
		t.Fatalf("after a Found: %+v %v", list, err)
	}
	if n, err := s.CleanupLUSightings(ctx, Now()-60); err != nil || n != 0 {
		t.Fatalf("cleanup of a fresh sighting: %d %v", n, err)
	}
	if n, err := s.CleanupLUSightings(ctx, Now()+1); err != nil || n != 1 {
		t.Fatalf("cleanup of an old sighting: %d %v", n, err)
	}
	if err = s.RecordLUSighting(ctx, seen, false); err != nil {
		t.Fatal(err)
	}
	if err = s.UpdateProfile(ctx, owner, "owner_user", "", "", "NETB", false); err != nil {
		t.Fatal(err)
	}
	if list, err = s.LUSightings(ctx); err != nil || len(list) != 0 {
		t.Fatalf("NETID change kept sightings: %+v %v", list, err)
	}
	if err = s.RecordLUSighting(ctx, seen, false); err != nil {
		t.Fatal(err)
	}
	if err = s.DeleteRouter(ctx, r.ID); err != nil {
		t.Fatal(err)
	}
	if list, err = s.LUSightings(ctx); err != nil || len(list) != 0 {
		t.Fatalf("router removal kept sightings: %+v %v", list, err)
	}
}
