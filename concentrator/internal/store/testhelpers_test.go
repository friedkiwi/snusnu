package store

import (
	"context"
	"database/sql"
	"testing"

	"github.com/friedkiwi/snusnu/concentrator/internal/testdb"
)

// openTestStore opens a migrated store on a database that belongs to t alone:
// SQLite by default, PostgreSQL when SNUSNU_TEST_POSTGRES_DSN is set.
func openTestStore(t testing.TB) *Store {
	t.Helper()
	driver, dsn := testdb.Target(t)
	return reopenTestStore(t, driver, dsn)
}

// reopenTestStore opens and migrates the store at driver and dsn, as a
// concentrator start would, and closes it when t ends.
func reopenTestStore(t testing.TB, driver, dsn string) *Store {
	t.Helper()
	s, err := Open(context.Background(), driver, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.DB.Close() })
	return s
}

// oldSchemaStore creates the database at driver and dsn at schema version
// upTo, without running later migrations, and returns an unmigrated store on
// it for seeding rows. Close it before opening the database with Open.
func oldSchemaStore(t testing.TB, driver, dsn string, upTo int) *Store {
	t.Helper()
	ctx := context.Background()
	name := driver
	if driver == "postgres" {
		name = "pgx"
	}
	db, err := sql.Open(name, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	s := &Store{DB: db, postgres: driver == "postgres"}
	if _, err = s.Exec(ctx, "CREATE TABLE schema_migrations(version INTEGER PRIMARY KEY)"); err != nil {
		t.Fatal(err)
	}
	for i, statements := range migrations()[:upTo] {
		for _, stmt := range statements {
			if _, err = s.DB.ExecContext(ctx, stmt); err != nil {
				t.Fatalf("version %d: %v", i+1, err)
			}
		}
		if _, err = s.Exec(ctx, "INSERT INTO schema_migrations(version) VALUES(?)", i+1); err != nil {
			t.Fatal(err)
		}
	}
	return s
}
