package store

import (
	"context"
	"testing"

	"github.com/friedkiwi/snusnu/concentrator/internal/testdb"
)

// Version 15 rewrites circuit history actor email addresses to user IDs where
// they still resolve, and leaves other actors alone.
func TestCircuitActorEmailMigration(t *testing.T) {
	ctx := context.Background()
	driver, dsn := testdb.Target(t)
	db := oldSchemaStore(t, driver, dsn, 14)
	var err error
	user := RandomUUID()
	if _, err = db.Exec(ctx, "INSERT INTO users(id,email,password_hash,role,verified_at) VALUES(?,?,?,'user',1)", user, "actor@example.test", "hash"); err != nil {
		t.Fatal(err)
	}
	rows := map[string][2]string{
		"user-row":   {"user", "actor@example.test"},
		"admin-row":  {"admin", "actor@example.test"},
		"gone-row":   {"admin", "gone@example.test"},
		"router-row": {"router", "router-id"},
		"system-row": {"system", ""},
	}
	for id, actor := range rows {
		if _, err = db.Exec(ctx, "INSERT INTO sna_circuit_history(id,source_router_id,source_router_name,source_owner_id,target_router_id,target_router_name,target_owner_id,profile,opened_at,closed_at,state,actor_type,actor_id) VALUES(?,'s','S','o','t','T','o','p',1,2,'reset',?,?)", id, actor[0], actor[1]); err != nil {
			t.Fatal(err)
		}
	}
	db.DB.Close()

	s := reopenTestStore(t, driver, dsn)
	want := map[string]string{"user-row": user, "admin-row": user, "gone-row": "gone@example.test", "router-row": "router-id", "system-row": ""}
	for id, actor := range want {
		var got string
		if err = s.Row(ctx, "SELECT actor_id FROM sna_circuit_history WHERE id=?", id).Scan(&got); err != nil || got != actor {
			t.Fatalf("%s actor: %q %v, want %q", id, got, err, actor)
		}
	}
	var created, step int64
	if err = s.Row(ctx, "SELECT created_at,totp_last_step FROM users WHERE id=?", user).Scan(&created, &step); err != nil || created != 0 || step != 0 {
		t.Fatalf("new user columns: %d %d %v", created, step, err)
	}
}

func TestAcceptTOTPStepOnlyMovesForward(t *testing.T) {
	ctx := context.Background()
	s := openTestStore(t)
	var err error
	user := RandomUUID()
	if _, err = s.Exec(ctx, "INSERT INTO users(id,email,password_hash,role) VALUES(?,?,?,'user')", user, "step@example.test", "hash"); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		step int64
		ok   bool
	}{{100, true}, {100, false}, {99, false}, {101, true}} {
		if ok, err := s.AcceptTOTPStep(ctx, user, tc.step); err != nil || ok != tc.ok {
			t.Fatalf("step %d: %v %v, want %v", tc.step, ok, err, tc.ok)
		}
	}
}
