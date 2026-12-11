package store

import (
	"context"
	"fmt"
	"sync"
	"testing"

	"github.com/friedkiwi/snusnu/concentrator/internal/testdb"
)

// Snapshots from several routers of one owner run concurrently against the
// per-owner managed CP limit. On PostgreSQL they run in separate
// transactions, so the limit holds only if the owner's allocations are
// serialized.
func TestConcurrentSnapshotsKeepOwnerCPLimit(t *testing.T) {
	ctx := context.Background()
	s := openTestStore(t)
	owner := addMACUser(t, s, "concurrent-limits@example.com")
	const routers, perRouter, limit = 6, 6, 10
	type live struct{ id, epoch string }
	var targets []live
	for i := 0; i < routers; i++ {
		router, _, err := s.CreateRouter(ctx, owner, fmt.Sprintf("router %d", i))
		if err != nil {
			t.Fatal(err)
		}
		epoch, err := s.BeginRouterEpoch(ctx, router.ID, "192.0.2.30")
		if err != nil {
			t.Fatal(err)
		}
		targets = append(targets, live{router.ID, epoch})
	}
	var wg sync.WaitGroup
	errs := make(chan error, routers)
	start := make(chan struct{})
	for i, target := range targets {
		wg.Add(1)
		go func() {
			defer wg.Done()
			var exports []RouteExport
			for j := 0; j < perRouter; j++ {
				exports = append(exports, RouteExport{ID: uint64(j + 1), Generation: 1, Kind: "CP", NetID: "SOLNET", Name: fmt.Sprintf("R%dC%d", i, j)})
			}
			<-start
			if _, err := s.ReplaceRouterSnapshotLimited(ctx, target.id, target.epoch, 1, exports, ManagedCPLimits{PerOwner: limit, PerHour: 1000}); err != nil {
				errs <- err
			}
		}()
	}
	close(start)
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
	var held int
	if err := s.Row(ctx, "SELECT COUNT(*) FROM managed_cp_addresses WHERE owner_id=?", owner).Scan(&held); err != nil {
		t.Fatal(err)
	}
	if held != limit {
		t.Fatalf("owner holds %d managed CP addresses, limit %d", held, limit)
	}
}

// Rotating a router's token withdraws its connection. A snapshot that races
// the rotation must not leave advertisements behind that are still listed.
func TestTokenRotationRacingSnapshotLeavesNoExports(t *testing.T) {
	ctx := context.Background()
	s := openTestStore(t)
	owner := addMACUser(t, s, "rotation-race@example.com")
	router, _, err := s.CreateRouter(ctx, owner, "rotation race")
	if err != nil {
		t.Fatal(err)
	}
	for round := 0; round < 40; round++ {
		epoch, err := s.BeginRouterEpoch(ctx, router.ID, "192.0.2.31")
		if err != nil {
			t.Fatal(err)
		}
		var exports []RouteExport
		for j := 0; j < 20; j++ {
			exports = append(exports, RouteExport{ID: uint64(j + 1), Generation: 1, Kind: "LU", NetID: "SOLNET", Name: fmt.Sprintf("LU%d", j)})
		}
		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			s.ReplaceRouterSnapshot(ctx, router.ID, epoch, 1, exports)
		}()
		go func() {
			defer wg.Done()
			if _, err := s.RotateRouterToken(ctx, router.ID); err != nil {
				t.Error(err)
			}
		}()
		wg.Wait()
		listed, err := s.listExports(ctx, owner, router.ID)
		if err != nil {
			t.Fatal(err)
		}
		if len(listed) != 0 {
			t.Fatalf("round %d: %d exports listed after the token rotation", round, len(listed))
		}
	}
}

// Two concentrators started at once against a new PostgreSQL database must
// not both apply the same schema version. (SQLite runs one writer at a time.)
func TestConcurrentOpenMigratesOnce(t *testing.T) {
	driver, dsn := testdb.Target(t)
	if driver != "postgres" {
		t.Skip("PostgreSQL only")
	}
	const openers = 4
	var wg sync.WaitGroup
	errs := make(chan error, openers)
	for i := 0; i < openers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			s, err := Open(context.Background(), driver, dsn)
			if err != nil {
				errs <- err
				return
			}
			s.DB.Close()
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
	s := reopenTestStore(t, driver, dsn)
	var versions, distinct int
	if err := s.Row(context.Background(), "SELECT COUNT(*),COUNT(DISTINCT version) FROM schema_migrations").Scan(&versions, &distinct); err != nil {
		t.Fatal(err)
	}
	if versions != len(migrations()) || distinct != versions {
		t.Fatalf("schema_migrations has %d rows, %d distinct, want %d", versions, distinct, len(migrations()))
	}
}

// Searches match the typed text literally on both backends: PostgreSQL
// would otherwise read a backslash as a LIKE escape, and % and _ would be
// wildcards everywhere.
func TestSearchMatchesLikeMetacharactersLiterally(t *testing.T) {
	ctx := context.Background()
	s := openTestStore(t)
	owner := addMACUser(t, s, "like@example.com")
	router, _, err := s.CreateRouter(ctx, owner, "like")
	if err != nil {
		t.Fatal(err)
	}
	for _, summary := range []string{`copied C:\SNA\TRACE`, "50% done", "500 done", "a_b", "axb"} {
		if err = s.AppendRouterLog(ctx, LogEntry{RouterID: router.ID, Direction: "system", Level: "info", EventType: "test", Summary: summary}); err != nil {
			t.Fatal(err)
		}
	}
	for q, want := range map[string]int{`C:\SNA\`: 1, `\`: 1, "50%": 1, "0%": 1, "a_b": 1, "_": 1, "done": 2} {
		logs, err := s.SearchRouterLogs(ctx, router.ID, q)
		if err != nil || len(logs) != want {
			t.Errorf("search %q: %d results, want %d: %v", q, len(logs), want, err)
		}
	}
}
