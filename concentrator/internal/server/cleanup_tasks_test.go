package server

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/friedkiwi/snusnu/concentrator/internal/store"
)

func TestCleanupTasksAreRegisteredWithDefaults(t *testing.T) {
	a := testApp(t)
	for name, want := range map[string]TaskSettings{
		"printer-stale-spools":       {Schedule: "@every 1h", Enabled: true},
		"revoked-router-credentials": {Schedule: "@daily", Enabled: true},
	} {
		if got := defaultTaskSettings[name]; got != want {
			t.Errorf("%s defaults %+v, want %+v", name, got, want)
		}
		def, ok := a.maintenance.tasks[name]
		if !ok || def.Run == nil || def.Title == "" || def.Settings != want {
			t.Errorf("%s registration: %+v (registered %t)", name, def.Settings, ok)
		}
	}
	env := map[string]string{"SNUSNU_TASK_REVOKED_ROUTER_CREDENTIALS_SCHEDULE": "@weekly", "SNUSNU_TASK_PRINTER_STALE_SPOOLS_ENABLED": "false"}
	settings, err := TaskSettingsFromEnv(func(k string) string { return env[k] })
	if err != nil || settings["revoked-router-credentials"].Schedule != "@weekly" || settings["printer-stale-spools"].Enabled {
		t.Fatalf("overridden settings: %+v %v", settings, err)
	}

	for value, want := range map[string]int{"": DefaultRouterCredentialGraceDays, "1": 1, " 30 ": 30} {
		if got, err := ParseRouterCredentialGrace(value); err != nil || got != want {
			t.Errorf("grace %q: %d %v, want %d", value, got, err, want)
		}
	}
	for _, bad := range []string{"0", "-1", "7d", "36501"} {
		if _, err := ParseRouterCredentialGrace(bad); err == nil {
			t.Errorf("grace %q accepted", bad)
		}
	}
	if a.Config.RouterCredentialGraceDays != DefaultRouterCredentialGraceDays {
		t.Fatalf("app grace %d", a.Config.RouterCredentialGraceDays)
	}
}

func TestRevokedRouterCredentialsTask(t *testing.T) {
	a := testApp(t)
	ctx := context.Background()
	owner, _, _ := uiUser(t, a, "credentials@example.com", "user", "credential-password-123")
	r, _, err := a.DB.CreateRouter(ctx, owner, "Gateway")
	if err != nil {
		t.Fatal(err)
	}
	current, err := a.DB.RotateRouterToken(ctx, r.ID) // revokes the first credential now
	if err != nil {
		t.Fatal(err)
	}
	if _, err = a.DB.Exec(ctx, "INSERT INTO router_credentials(id,router_id,secret_hash,created_at,revoked_at) VALUES(?,?,?,?,?)",
		store.RandomUUID(), r.ID, store.Hash("old"), store.Now()-30*86400, store.Now()-20*86400); err != nil {
		t.Fatal(err)
	}
	result, err := a.maintenance.run(ctx, "revoked-router-credentials", "manual", "admin@example.com")
	if err != nil || !strings.Contains(result, "Deleted 1 ") {
		t.Fatalf("task: %q %v", result, err)
	}
	var count int
	if err = a.DB.Row(ctx, "SELECT COUNT(*) FROM router_credentials WHERE router_id=?", r.ID).Scan(&count); err != nil || count != 2 {
		t.Fatalf("credentials left: %d %v", count, err)
	}
	if got, err := a.DB.RouterByToken(ctx, current); err != nil || got.ID != r.ID {
		t.Fatalf("current credential: %+v %v", got, err)
	}
}

func TestPrinterStaleSpoolsSkipsLiveCircuits(t *testing.T) {
	a := testApp(t)
	ctx := context.Background()
	if result, err := a.printerStaleSpoolsTask(ctx); err != nil || !strings.Contains(result, "not running") {
		t.Fatalf("without a printer service: %q %v", result, err)
	}
	a.printerService = newLocalPrinterService(a.hub)
	old := time.Now().Add(-printerStaleSpoolMinAge - time.Minute)
	write := func(name string, mtime time.Time) string {
		path := filepath.Join(a.printDir, name)
		if err := os.WriteFile(path, []byte("x"), 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(path, mtime, mtime); err != nil {
			t.Fatal(err)
		}
		return path
	}
	// An old file a live circuit is still writing, e.g. a long print job
	// whose last append was a while ago.
	live := write("printer-live.partial", old)
	a.printerService.circuits["live"] = &printerCircuit{id: "live", spool: &printerCircuitSpool{a: a, spool: printerSpool{path: live}}}
	orphan := write("printer-orphan.partial", old)
	fresh := write("printer-fresh.partial", time.Now())
	unrelated := write("notes.partial", old)

	result, err := a.maintenance.run(ctx, "printer-stale-spools", "manual", "admin@example.com")
	if err != nil || result != "Removed 1 stale printer spool files." {
		t.Fatalf("task: %q %v", result, err)
	}
	if _, err := os.Stat(orphan); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("old orphan survived: %v", err)
	}
	for _, path := range []string{live, fresh, unrelated} {
		if _, err := os.Stat(path); err != nil {
			t.Errorf("%s removed: %v", filepath.Base(path), err)
		}
	}
	waitTaskStatus(t, a, "printer-stale-spools", "success")

	// The startup sweep (no age guard) still spares a live circuit's file.
	if n, err := a.removeStalePrinterSpools(0); err != nil || n != 1 {
		t.Fatalf("unguarded sweep removed %d: %v", n, err)
	}
	if _, err := os.Stat(live); err != nil {
		t.Fatalf("live spool removed: %v", err)
	}
}

func TestStartLocalSNARemovesEarlierPartialSpools(t *testing.T) {
	a := testApp(t)
	path := filepath.Join(a.printDir, "printer-123.partial")
	if err := os.WriteFile(path, []byte("x"), 0600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := a.StartLocalSNA(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("startup kept a partial spool from an earlier process: %v", err)
	}
}
