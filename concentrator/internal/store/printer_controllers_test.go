package store

import (
	"context"
	"testing"
)

// Remembered printer controllers keep their start time across updates,
// are capped per owner, expire, and go with their owner.
func TestPrinterControllers(t *testing.T) {
	ctx := context.Background()
	s := openTestStore(t)
	owners := []string{RandomUUID(), RandomUUID()}
	for _, owner := range owners {
		if _, err := s.Exec(ctx, "INSERT INTO users(id,email,password_hash,role,verified_at) VALUES(?,?,?,'user',1)", owner, owner+"@example.test", "hash"); err != nil {
			t.Fatal(err)
		}
	}
	remember := func(owner, host string, at int64) {
		t.Helper()
		if err := s.RememberPrinterController(ctx, PrinterController{OwnerID: owner, HostLU: host, ControllerLU: "SNUSNU.SVC", HostCP: "NET.CP", RouterID: "r", StartedAt: at, LastActiveAt: at}, 2); err != nil {
			t.Fatal(err)
		}
	}
	remember(owners[0], "NET.A", 100)
	remember(owners[0], "NET.A", 150) // an update keeps StartedAt
	remember(owners[0], "NET.B", 200)
	remember(owners[1], "NEU.A", 120)
	got, err := s.PrinterControllers(ctx, 0)
	if err != nil || len(got) != 3 || got[0].HostLU != "NET.B" || got[1].HostLU != "NET.A" || got[1].StartedAt != 100 || got[1].LastActiveAt != 150 ||
		got[2].OwnerID != owners[1] || got[2].HostCP != "NET.CP" || got[2].RouterID != "r" {
		t.Fatalf("controllers %+v %v", got, err)
	}
	// A third controller of one owner displaces its least recently active.
	remember(owners[0], "NET.C", 300)
	if got, err = s.PrinterControllers(ctx, 0); err != nil || len(got) != 3 || got[0].HostLU != "NET.C" || got[1].HostLU != "NET.B" {
		t.Fatalf("after the cap: %+v %v", got, err)
	}
	if ok, err := s.TouchPrinterController(ctx, owners[1], "NEU.A", "SNUSNU.SVC", 400); !ok || err != nil {
		t.Fatalf("touch: %t %v", ok, err)
	}
	if ok, err := s.TouchPrinterController(ctx, owners[1], "NEU.X", "SNUSNU.SVC", 400); ok || err != nil {
		t.Fatalf("touch unknown: %t %v", ok, err)
	}
	if err := s.ForgetPrinterController(ctx, owners[0], "NET.C", "SNUSNU.SVC"); err != nil {
		t.Fatal(err)
	}
	// Those last active before 250 expire.
	if got, err = s.PrinterControllers(ctx, 250); err != nil || len(got) != 1 || got[0].HostLU != "NEU.A" || got[0].LastActiveAt != 400 {
		t.Fatalf("after expiry: %+v %v", got, err)
	}
	if _, err := s.Exec(ctx, "DELETE FROM users WHERE id=?", owners[1]); err != nil {
		t.Fatal(err)
	}
	if got, err = s.PrinterControllers(ctx, 0); err != nil || len(got) != 0 {
		t.Fatalf("after the owner's deletion: %+v %v", got, err)
	}
}
