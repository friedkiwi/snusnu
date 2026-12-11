package server

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"github.com/friedkiwi/snusnu/concentrator/internal/store"
	"github.com/friedkiwi/snusnu/concentrator/internal/testdb"
)

func TestSMTPAddressNeedsPort(t *testing.T) {
	driver, dsn := testdb.Target(t)
	db, err := store.Open(context.Background(), driver, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.DB.Close() })
	base := Config{Origin: "https://snusnu.example", MFAKey: bytes.Repeat([]byte{1}, 32), SMTPFrom: "snusnu@example.net"}
	for _, addr := range []string{"smtp.example.net", ":587", "smtp.example.net:"} {
		cfg := base
		cfg.SMTPAddr, cfg.DataDir = addr, t.TempDir()
		if _, err := NewApp(db, cfg); err == nil || !strings.Contains(err.Error(), "host:port") {
			t.Errorf("SMTP address %q: got %v, want a host:port error", addr, err)
		}
	}
	cfg := base
	cfg.SMTPAddr, cfg.DataDir = "smtp.example.net:587", t.TempDir()
	if _, err := NewApp(db, cfg); err != nil {
		t.Fatalf("valid SMTP address rejected: %v", err)
	}
}

func TestCloudAPIKeyIsNotAReCAPTCHASecret(t *testing.T) {
	driver, dsn := testdb.Target(t)
	db, err := store.Open(context.Background(), driver, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.DB.Close() })
	cfg := Config{Origin: "http://localhost", Development: true, MFAKey: bytes.Repeat([]byte{1}, 32), DataDir: t.TempDir(), CaptchaSiteKey: "6Lsite", CaptchaSecret: "AIzaSyExampleCloudApiKey"}
	if _, err := NewApp(db, cfg); err == nil || !strings.Contains(err.Error(), "SNUSNU_RECAPTCHA_API_KEY") {
		t.Fatalf("got %v, want a Cloud API key error", err)
	}
}
