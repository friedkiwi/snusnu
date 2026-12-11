// Package testdb chooses the database backend for store and server tests.
//
// Tests use a private SQLite file by default. When SNUSNU_TEST_POSTGRES_DSN
// names a PostgreSQL database, each test instead gets a freshly created schema
// in that database, selected through search_path, and the schema is dropped
// when the test ends. Tests can therefore run in parallel against one
// database, and the role in the DSN needs no privilege beyond owning it.
package testdb

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	_ "github.com/jackc/pgx/v5/stdlib"
)

// EnvDSN names the environment variable that selects PostgreSQL.
const EnvDSN = "SNUSNU_TEST_POSTGRES_DSN"

var (
	adminOnce sync.Once
	adminDB   *sql.DB
	adminErr  error
)

// Postgres reports whether tests run against PostgreSQL.
func Postgres() bool { return os.Getenv(EnvDSN) != "" }

// Target returns a store driver name and DSN for a database that belongs to
// t alone. Opening the DSN again later in the same test reaches the same data.
func Target(t testing.TB) (driver, dsn string) {
	t.Helper()
	base := os.Getenv(EnvDSN)
	if base == "" {
		return "sqlite", filepath.Join(t.TempDir(), "test.db")
	}
	adminOnce.Do(func() {
		adminDB, adminErr = sql.Open("pgx", base)
		if adminErr == nil {
			adminDB.SetMaxOpenConns(4)
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			adminErr = adminDB.PingContext(ctx)
		}
	})
	if adminErr != nil {
		t.Fatalf("testdb: connect to %s: %v", EnvDSN, adminErr)
	}
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	schema := "snusnu_test_" + hex.EncodeToString(b)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if _, err := adminDB.ExecContext(ctx, "CREATE SCHEMA "+schema); err != nil {
		t.Fatalf("testdb: create schema: %v", err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		if _, err := adminDB.ExecContext(ctx, "DROP SCHEMA "+schema+" CASCADE"); err != nil {
			t.Logf("testdb: drop schema %s: %v", schema, err)
		}
	})
	return "postgres", WithSearchPath(base, schema)
}

// WithSearchPath returns dsn with its search_path run-time parameter set to
// schema. It accepts both URL and keyword/value connection strings.
func WithSearchPath(dsn, schema string) string {
	if strings.HasPrefix(dsn, "postgres://") || strings.HasPrefix(dsn, "postgresql://") {
		u, err := url.Parse(dsn)
		if err == nil {
			q := u.Query()
			q.Set("search_path", schema)
			u.RawQuery = q.Encode()
			return u.String()
		}
	}
	return strings.TrimSpace(dsn) + " search_path=" + schema
}
