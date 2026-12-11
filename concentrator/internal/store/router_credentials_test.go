package store

import (
	"context"
	"path/filepath"
	"testing"
	"time"
)

func TestCleanupRouterCredentialsKeepsCurrentAndRecent(t *testing.T) {
	ctx := context.Background()
	s, err := Open(ctx, "sqlite", filepath.Join(t.TempDir(), "credentials.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.DB.Close()
	owner := RandomUUID()
	if _, err = s.Exec(ctx, "INSERT INTO users(id,email,password_hash,role,verified_at) VALUES(?,?,?,'user',?)", owner, "owner@example.com", "hash", Now()); err != nil {
		t.Fatal(err)
	}
	r, _, err := s.CreateRouter(ctx, owner, "Lab gateway")
	if err != nil {
		t.Fatal(err)
	}
	// A rotation revokes the creation credential and issues the current one.
	current, err := s.RotateRouterToken(ctx, r.ID)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	day := int64(24 * 3600)
	rows := map[string]struct{ revoked, expires int64 }{
		"old-revoked":    {revoked: now.Unix() - 30*day},
		"recent-revoked": {revoked: now.Unix() - 2*day},
		"old-expired":    {expires: now.Unix() - 30*day},
		"recent-expired": {expires: now.Unix() - 2*day},
		"active-expiry":  {expires: now.Unix() + 30*day},
	}
	for id, row := range rows {
		if _, err = s.Exec(ctx, "INSERT INTO router_credentials(id,router_id,secret_hash,created_at,expires_at,revoked_at) VALUES(?,?,?,?,?,?)",
			id, r.ID, Hash(id), now.Unix()-60*day, row.expires, row.revoked); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.CleanupRouterCredentials(ctx, now, -time.Second); err == nil {
		t.Fatal("negative grace accepted")
	}
	n, err := s.CleanupRouterCredentials(ctx, now, 7*24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if n != 2 {
		t.Fatalf("deleted %d credentials, want 2", n)
	}
	for id, want := range map[string]bool{"old-revoked": false, "old-expired": false, "recent-revoked": true, "recent-expired": true, "active-expiry": true} {
		var count int
		if err = s.Row(ctx, "SELECT COUNT(*) FROM router_credentials WHERE id=?", id).Scan(&count); err != nil {
			t.Fatal(err)
		}
		if (count == 1) != want {
			t.Errorf("credential %s kept=%t, want %t", id, count == 1, want)
		}
	}
	// The credential revoked by the rotation a moment ago is within grace.
	var revokedNow int
	if err = s.Row(ctx, "SELECT COUNT(*) FROM router_credentials WHERE router_id=? AND revoked_at<>0 AND id NOT IN ('old-revoked','recent-revoked')", r.ID).Scan(&revokedNow); err != nil || revokedNow != 1 {
		t.Fatalf("just-revoked credential: %d %v", revokedNow, err)
	}
	// Even a zero grace period a year later never touches the current
	// credential, which has neither a revocation nor an expiry.
	if _, err = s.CleanupRouterCredentials(ctx, now.Add(365*24*time.Hour), 0); err != nil {
		t.Fatal(err)
	}
	if got, err := s.RouterByToken(ctx, current); err != nil || got.ID != r.ID {
		t.Fatalf("current credential after cleanup: %+v %v", got, err)
	}
}

func TestFailInterruptedMaintenanceRuns(t *testing.T) {
	ctx := context.Background()
	s, err := Open(ctx, "sqlite", filepath.Join(t.TempDir(), "runs.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.DB.Close()
	if _, err = s.Exec(ctx, "INSERT INTO maintenance_runs(task_name,started_at,status,trigger_kind) VALUES('crashed',?,'running','scheduled'),('done',?,'success','manual')", Now()-10, Now()-10); err != nil {
		t.Fatal(err)
	}
	n, err := s.FailInterruptedMaintenanceRuns(ctx)
	if err != nil || n != 1 {
		t.Fatalf("failed %d runs: %v", n, err)
	}
	var status, errText string
	var finished int64
	if err = s.Row(ctx, "SELECT status,error,finished_at FROM maintenance_runs WHERE task_name='crashed'").Scan(&status, &errText, &finished); err != nil {
		t.Fatal(err)
	}
	if status != "failed" || errText == "" || finished == 0 {
		t.Fatalf("crashed run: %s %q %d", status, errText, finished)
	}
	if err = s.Row(ctx, "SELECT status FROM maintenance_runs WHERE task_name='done'").Scan(&status); err != nil || status != "success" {
		t.Fatalf("finished run: %s %v", status, err)
	}
}
