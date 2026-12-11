package store

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"testing"
)

func advertiseCPs(t *testing.T, s *Store, routerID, epoch string, revision uint64, limits ManagedCPLimits, names ...string) SnapshotResult {
	t.Helper()
	var exports []RouteExport
	for i, name := range names {
		exports = append(exports, RouteExport{ID: uint64(i + 1), Generation: 1, Kind: "CP", NetID: "SOLNET", Name: name})
	}
	result, err := s.ReplaceRouterSnapshotLimited(context.Background(), routerID, epoch, revision, exports, limits)
	if err != nil {
		t.Fatal(err)
	}
	return result
}

func openLimitStore(t *testing.T) (*Store, string, string, string) {
	t.Helper()
	ctx := context.Background()
	s, err := Open(ctx, "sqlite", filepath.Join(t.TempDir(), "limits.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.DB.Close() })
	owner := addMACUser(t, s, "limits@example.com")
	router, _, err := s.CreateRouter(ctx, owner, "limits")
	if err != nil {
		t.Fatal(err)
	}
	epoch, err := s.BeginRouterEpoch(ctx, router.ID, "192.0.2.20")
	if err != nil {
		t.Fatal(err)
	}
	return s, owner, router.ID, epoch
}

// The advertisement path must never hand out the SNUSNU.SVC suffix.
func TestAdvertisedCPNeverTakesReservedSuffix(t *testing.T) {
	s, _, routerID, epoch := openLimitStore(t)
	ctx := context.Background()
	if _, err := s.Exec(ctx, "UPDATE mac_pool_state SET next_suffix=16777214 WHERE id=1"); err != nil {
		t.Fatal(err)
	}
	result := advertiseCPs(t, s, routerID, epoch, 1, ManagedCPLimits{}, "LASTCP", "OVERCP")
	if result.Allocated != 1 || len(result.Skipped) != 1 || !errors.Is(result.Skipped[0].Err, ErrMACPoolExhausted) {
		t.Fatalf("result %+v", result)
	}
	var top int64
	if err := s.Row(ctx, "SELECT MAX(mac_suffix) FROM managed_cp_addresses").Scan(&top); err != nil {
		t.Fatal(err)
	}
	if top != 0xFFFFFE {
		t.Fatalf("highest allocated suffix %#x", top)
	}
}

func TestAdvertisedCPLimitsPerOwnerAndRate(t *testing.T) {
	s, owner, routerID, epoch := openLimitStore(t)
	ctx := context.Background()
	var names []string
	for i := 0; i < 10; i++ {
		names = append(names, fmt.Sprintf("CP%d", i))
	}
	result := advertiseCPs(t, s, routerID, epoch, 1, ManagedCPLimits{PerOwner: 100, PerHour: 3}, names...)
	if result.Allocated != 3 || len(result.Skipped) != 7 || !errors.Is(result.Skipped[0].Err, ErrManagedCPRate) {
		t.Fatalf("rate-limited result %+v", result)
	}
	// Age the allocations past the rate window; the owner cap then applies.
	if _, err := s.Exec(ctx, "UPDATE managed_cp_addresses SET created_at=created_at-7200 WHERE owner_id=?", owner); err != nil {
		t.Fatal(err)
	}
	result = advertiseCPs(t, s, routerID, epoch, 2, ManagedCPLimits{PerOwner: 5, PerHour: 100}, names...)
	if result.Allocated != 2 || len(result.Skipped) != 5 || !errors.Is(result.Skipped[0].Err, ErrManagedCPLimit) {
		t.Fatalf("capped result %+v", result)
	}
	var held int
	if err := s.Row(ctx, "SELECT COUNT(*) FROM managed_cp_addresses WHERE owner_id=?", owner).Scan(&held); err != nil || held != 5 {
		t.Fatalf("owner holds %d addresses: %v", held, err)
	}
	// The default limits apply when none are given.
	if DefaultManagedCPLimits.PerOwner != 64 || DefaultManagedCPLimits.PerHour <= 0 {
		t.Fatalf("defaults %+v", DefaultManagedCPLimits)
	}
}

// Re-advertising a retired or disabled CP leaves its address as it is.
func TestAdvertisementDoesNotUnretireOrEnable(t *testing.T) {
	s, owner, routerID, epoch := openLimitStore(t)
	ctx := context.Background()
	advertiseCPs(t, s, routerID, epoch, 1, ManagedCPLimits{}, "RETIRED", "OFF")
	retired, err := s.managedCPByName(ctx, owner, "SOLNET", "RETIRED")
	if err != nil {
		t.Fatal(err)
	}
	off, err := s.managedCPByName(ctx, owner, "SOLNET", "OFF")
	if err != nil {
		t.Fatal(err)
	}
	if err = s.RetireManagedCP(ctx, retired.ID, owner); err != nil {
		t.Fatal(err)
	}
	if err = s.SetManagedCPEnabled(ctx, off.ID, owner, false); err != nil {
		t.Fatal(err)
	}
	result := advertiseCPs(t, s, routerID, epoch, 2, ManagedCPLimits{}, "RETIRED", "OFF")
	if result.Allocated != 0 || len(result.Skipped) != 0 {
		t.Fatalf("re-advertisement allocated: %+v", result)
	}
	if got, _ := s.ManagedCPByID(ctx, retired.ID); got.RetiredAt == 0 || got.Enabled {
		t.Fatalf("retired CP revived: %+v", got)
	}
	if got, _ := s.ManagedCPByID(ctx, off.ID); got.Enabled {
		t.Fatalf("disabled CP re-enabled: %+v", got)
	}
}
