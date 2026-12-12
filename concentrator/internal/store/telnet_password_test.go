package store

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"testing"

	"github.com/friedkiwi/snusnu/concentrator/internal/testdb"
)

func TestNormalizeTelnetPassword(t *testing.T) {
	for _, c := range []struct {
		in, want string
		ok       bool
	}{
		{"abcd1234", "ABCD1234", true},
		{"AbCd1234", "ABCD1234", true},
		{"12345678", "12345678", true},
		{strings.Repeat("Z", 20), strings.Repeat("Z", 20), true},
		{"abc1234", "", false},
		{strings.Repeat("a", 21), "", false},
		{"abcd 1234", "", false},
		{"abcd-1234", "", false},
		{"abcdé1234", "", false},
		{"", "", false},
	} {
		got, ok := NormalizeTelnetPassword(c.in)
		if got != c.want || ok != c.ok {
			t.Errorf("NormalizeTelnetPassword(%q) = %q, %v; want %q, %v", c.in, got, ok, c.want, c.ok)
		}
	}
}

func TestTelnetPasswordSetVerifyClear(t *testing.T) {
	ctx := context.Background()
	s := openTestStore(t)
	id := RandomUUID()
	if _, err := s.Exec(ctx, "INSERT INTO users(id,email,password_hash,role,verified_at,username) VALUES(?,?,?,'user',?,'telnetuser')", id, "telnet@example.com", "unused", Now()); err != nil {
		t.Fatal(err)
	}
	if at, err := s.TelnetPasswordSetAt(ctx, id); err != nil || at != 0 {
		t.Fatalf("set time before setting: %d %v", at, err)
	}
	if err := s.SetTelnetPassword(ctx, id, "short1"); !errors.Is(err, ErrInvalidTelnetPassword) {
		t.Fatalf("invalid password: %v", err)
	}
	if err := s.SetTelnetPassword(ctx, RandomUUID(), "Secret123"); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("unknown user: %v", err)
	}
	if err := s.SetTelnetPassword(ctx, id, "Secret123"); err != nil {
		t.Fatal(err)
	}
	if at, err := s.TelnetPasswordSetAt(ctx, id); err != nil || at == 0 {
		t.Fatalf("set time after setting: %d %v", at, err)
	}
	// The username matches without regard to case, as 5250 fields are
	// upper case, and so does the password.
	u, hash, err := s.TelnetCredential(ctx, " TELNETUSER ")
	if err != nil || u.ID != id || hash == "" {
		t.Fatalf("credential: %+v %q %v", u, hash, err)
	}
	if strings.Contains(hash, "Secret123") || strings.Contains(hash, "SECRET123") {
		t.Fatal("hash contains the password")
	}
	for _, p := range []string{"Secret123", "SECRET123", "secret123"} {
		if !CheckTelnetPassword(hash, p) {
			t.Errorf("password %q refused", p)
		}
	}
	for _, p := range []string{"Secret124", "Secret12", "", "Secret123!"} {
		if CheckTelnetPassword(hash, p) {
			t.Errorf("password %q accepted", p)
		}
	}
	if CheckTelnetPassword("", "Secret123") {
		t.Fatal("empty hash accepted")
	}
	if _, _, err = s.TelnetCredential(ctx, "nobody"); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("unknown username: %v", err)
	}
	if _, _, err = s.TelnetCredential(ctx, ""); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("empty username: %v", err)
	}
	removed, err := s.ClearTelnetPassword(ctx, id)
	if err != nil || !removed {
		t.Fatalf("clear: %v %v", removed, err)
	}
	if removed, err = s.ClearTelnetPassword(ctx, id); err != nil || removed {
		t.Fatalf("second clear: %v %v", removed, err)
	}
	var at int64
	if err = s.Row(ctx, "SELECT telnet_password_hash,telnet_password_set_at FROM users WHERE id=?", id).Scan(&hash, &at); err != nil || hash != "" || at != 0 {
		t.Fatalf("after clear: %q %d %v", hash, at, err)
	}
}

// A password reset, by email code or by an administrator, clears the Telnet
// password, and deleting the account removes it with the users row.
func TestPasswordResetClearsTelnetPassword(t *testing.T) {
	ctx := context.Background()
	s := openTestStore(t)
	id := RandomUUID()
	if _, err := s.Exec(ctx, "INSERT INTO users(id,email,password_hash,role,verified_at,username) VALUES(?,?,?,'user',?,'resetuser')", id, "reset-telnet@example.com", "unused", Now()); err != nil {
		t.Fatal(err)
	}
	if err := s.SetTelnetPassword(ctx, id, "Secret123"); err != nil {
		t.Fatal(err)
	}
	if err := s.AdminResetPassword(ctx, id, "new-hash"); err != nil {
		t.Fatal(err)
	}
	if at, err := s.TelnetPasswordSetAt(ctx, id); err != nil || at != 0 {
		t.Fatalf("after admin reset: %d %v", at, err)
	}
	if err := s.SetTelnetPassword(ctx, id, "Secret123"); err != nil {
		t.Fatal(err)
	}
	if err := s.IssuePasswordReset(ctx, id, "123456"); err != nil {
		t.Fatal(err)
	}
	if err := s.CompletePasswordReset(ctx, id, "123456", "newer-hash"); err != nil {
		t.Fatal(err)
	}
	if at, err := s.TelnetPasswordSetAt(ctx, id); err != nil || at != 0 {
		t.Fatalf("after email reset: %d %v", at, err)
	}
	if err := s.SetTelnetPassword(ctx, id, "Secret123"); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteUser(ctx, id); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.TelnetCredential(ctx, "resetuser"); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("credential after account deletion: %v", err)
	}
}

// Version 21 adds the Telnet password columns to existing accounts, empty.
func TestTelnetPasswordMigration(t *testing.T) {
	ctx := context.Background()
	driver, dsn := testdb.Target(t)
	old := oldSchemaStore(t, driver, dsn, 20)
	id := RandomUUID()
	if _, err := old.Exec(ctx, "INSERT INTO users(id,email,password_hash,role,verified_at,username) VALUES(?,?,?,'user',?,'olduser')", id, "old@example.com", "unused", Now()); err != nil {
		t.Fatal(err)
	}
	old.DB.Close()
	s := reopenTestStore(t, driver, dsn)
	var hash string
	var at int64
	if err := s.Row(ctx, "SELECT telnet_password_hash,telnet_password_set_at FROM users WHERE id=?", id).Scan(&hash, &at); err != nil || hash != "" || at != 0 {
		t.Fatalf("migrated user: %q %d %v", hash, at, err)
	}
	if err := s.SetTelnetPassword(ctx, id, "Migrated1"); err != nil {
		t.Fatal(err)
	}
}
