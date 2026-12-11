package store

import (
	"context"
	"strings"
	"testing"

	"github.com/friedkiwi/snusnu/concentrator/internal/testdb"
)

func TestServiceNetIDCannotBeClaimed(t *testing.T) {
	if ValidNetID("SNUSNU") || !ValidNetID("ALICE") {
		t.Fatal("service namespace validation")
	}
	ctx := context.Background()
	driver, dsn := testdb.Target(t)
	s, err := Open(ctx, driver, dsn)
	if err != nil {
		t.Fatal(err)
	}
	_, err = s.Exec(ctx, "INSERT INTO users(id,email,password_hash,role,netid) VALUES(?,?,?,'user',?)", RandomUUID(), "reserved@example.com", "unused", "SNUSNU")
	if err != nil {
		t.Fatal(err)
	}
	if err := s.DB.Close(); err != nil {
		t.Fatal(err)
	}
	if reopened, err := Open(ctx, driver, dsn); err == nil {
		reopened.DB.Close()
		t.Fatal("expected startup conflict")
	} else if !strings.Contains(err.Error(), "reserved") {
		t.Fatalf("expected startup conflict: %v", err)
	}
}
