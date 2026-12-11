package store

import (
	"context"
	"errors"
	"testing"

	"github.com/friedkiwi/snusnu/concentrator/internal/testdb"
)

// A process that finds another instance holding the lease is refused before
// it migrates: an older running concentrator keeps the schema it expects,
// and administrative commands that would need a migration are refused too.
func TestSecondInstanceDoesNotMigrateUnderHeldLease(t *testing.T) {
	ctx := context.Background()
	driver, dsn := testdb.Target(t)
	old := LatestSchemaVersion() - 1
	oldSchemaStore(t, driver, dsn, old).DB.Close()
	// Process A, an older binary, serves the database at the old version.
	a, err := Connect(ctx, driver, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer a.DB.Close()
	holder := RandomUUID()
	if err = a.AcquireInstance(ctx, holder); err != nil {
		t.Fatal(err)
	}
	// Process B, a newer binary, starts against it.
	if b, err := OpenInstance(ctx, driver, dsn, RandomUUID()); !errors.Is(err, ErrInstanceActive) {
		if b != nil {
			b.DB.Close()
		}
		t.Fatalf("second instance: %v", err)
	}
	if b, err := OpenAdmin(ctx, driver, dsn); !errors.Is(err, ErrInstanceActive) {
		if b != nil {
			b.DB.Close()
		}
		t.Fatalf("administrative command needing a migration: %v", err)
	}
	if v, err := a.SchemaVersion(ctx); err != nil || v != old {
		t.Fatalf("schema version under held lease: %d %v, want %d", v, err, old)
	}
	// Once A has gone, B starts and migrates.
	if err = a.ReleaseInstance(ctx, holder); err != nil {
		t.Fatal(err)
	}
	b, err := OpenInstance(ctx, driver, dsn, RandomUUID())
	if err != nil {
		t.Fatal(err)
	}
	defer b.DB.Close()
	if v, err := b.SchemaVersion(ctx); err != nil || v != LatestSchemaVersion() {
		t.Fatalf("schema version after start: %d %v", v, err)
	}
}

// On a current schema an administrative command runs beside the serving
// instance without taking its lease.
func TestAdminOpenRunsBesideServingInstance(t *testing.T) {
	ctx := context.Background()
	driver, dsn := testdb.Target(t)
	holder := RandomUUID()
	a, err := OpenInstance(ctx, driver, dsn, holder)
	if err != nil {
		t.Fatal(err)
	}
	defer a.DB.Close()
	admin, err := OpenAdmin(ctx, driver, dsn)
	if err != nil {
		t.Fatalf("administrative command beside a serving instance: %v", err)
	}
	admin.DB.Close()
	if err = a.HeartbeatInstance(ctx, holder); err != nil {
		t.Fatalf("serving instance lost its lease: %v", err)
	}
}

// A fresh database gets the lease table from Connect alone, and migrating
// afterwards does not trip over it.
func TestLeaseBootstrapOnFreshDatabase(t *testing.T) {
	ctx := context.Background()
	driver, dsn := testdb.Target(t)
	s, err := Connect(ctx, driver, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer s.DB.Close()
	if v, err := s.SchemaVersion(ctx); err != nil || v != 0 {
		t.Fatalf("fresh schema version: %d %v", v, err)
	}
	id := RandomUUID()
	if err = s.AcquireInstance(ctx, id); err != nil {
		t.Fatal(err)
	}
	if err = s.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	if err = s.HeartbeatInstance(ctx, id); err != nil {
		t.Fatalf("lease lost across migration: %v", err)
	}
}
