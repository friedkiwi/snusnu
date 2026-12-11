package store

import (
	"context"
	"errors"
	"testing"

	"github.com/friedkiwi/snusnu/concentrator/internal/testdb"
)

// A database at schema version 14, the last deployed version, holding a
// representative row of each kind, upgrades to the current schema with its
// data intact and usable through the store. Run with SNUSNU_TEST_POSTGRES_DSN
// set to check the upgrade on PostgreSQL.
func TestUpgradeFromVersion14WithData(t *testing.T) {
	ctx := context.Background()
	driver, dsn := testdb.Target(t)
	old := oldSchemaStore(t, driver, dsn, 14)
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := old.Exec(ctx, query, args...); err != nil {
			t.Fatalf("%s: %v", query, err)
		}
	}
	admin, user, pending := RandomUUID(), RandomUUID(), RandomUUID()
	exec("INSERT INTO users(id,email,password_hash,role,verified_at,totp_secret,username,public_email,netid,picture,picture_type,print_retention_days) VALUES(?,?,?,'admin',?,?,?,1,?,?,?,30)",
		admin, "admin@example.test", "hash-a", 1700000000, "sealed-totp", "opsadmin", "ADMNET", []byte{0x89, 'P', 'N', 'G', 0}, "image/png")
	exec("INSERT INTO users(id,email,password_hash,role,verified_at,netid) VALUES(?,?,?,'user',?,?)", user, "user@example.test", "hash-u", 1700000001, "USRNET")
	// An account that never verified, from before users.created_at existed.
	exec("INSERT INTO users(id,email,password_hash,role,verified_at) VALUES(?,?,?,'user',0)", pending, "pending@example.test", "hash-p")
	exec("INSERT INTO email_tokens(user_id,code_hash,expires_at,attempts) VALUES(?,?,?,2)", pending, "code", Now()+600)
	exec("INSERT INTO sessions(id,user_id,csrf,state,expires_at,remember) VALUES(?,?,?,'full',?,1)", Hash("session-token"), user, "csrf", Now()+3600)
	exec("INSERT INTO api_clients(id,user_id,name,secret_hash,created_at) VALUES(?,?,?,?,?)", RandomUUID(), user, "cli", Hash("api-secret"), 1700000100)
	routerID := RandomUUID()
	exec("INSERT INTO routers(id,owner_id,display_name,paused,created_at,last_seen_at,last_ip,llc_facing) VALUES(?,?,?,0,?,?,?,1)", routerID, user, "Lab router", 1700000200, 1700000300, "192.0.2.10")
	exec("INSERT INTO router_credentials(id,router_id,secret_hash,purpose,created_at) VALUES(?,?,?,'router',?)", RandomUUID(), routerID, Hash("router-token"), 1700000200)
	exec("INSERT INTO router_logs(id,router_id,owner_id,direction,level,event_type,summary,details_json,occurred_at) VALUES(?,?,?,'system','info','snapshot',?,?,?)", RandomUUID(), routerID, user, `route set from C:\SNA`, `{"routes":1}`, Now())
	cpID := RandomUUID()
	exec("UPDATE mac_pool_state SET next_suffix=43 WHERE id=1")
	exec("INSERT INTO managed_cp_addresses(id,owner_id,netid,cp_name,mac_suffix,enabled,created_at) VALUES(?,?,?,?,42,1,?)", cpID, user, "USRNET", "CPA", 1700000400)
	jobID := RandomUUID()
	exec("INSERT INTO print_jobs(id,owner_id,source_router_id,source_netid,source_cp,source_lu,device_name,title,byte_count,page_count,created_at,viewed_at,job_name,job_user,job_number,spool_file_name,spool_file_number,job_system_name,spool_created,metadata_source,separator_fields) VALUES(?,?,?,'USRNET','CPA','PRT01','PRT01','QPRTLIBL',4096,2,?,0,'DSP01','QSECOFR','123456','QPRTLIBL',7,'LAB','12/01/26 10:00:00','separator',?)",
		jobID, user, routerID, 1700000500, `[{"label":"Job name","value":"DSP01"}]`)
	exec("INSERT INTO auth_attempts(id,count,reset_at) VALUES(?,3,?)", Hash("login:user@example.test"), Now()+600)
	exec("INSERT INTO maintenance_runs(task_name,started_at,finished_at,status,trigger_kind,result,duration_ms) VALUES('expired-records',?,?,'success','scheduled','ok',12)", 1700000600, 1700000601)
	exec("INSERT INTO concentrator_instance(id,instance_id,heartbeat_at) VALUES(1,'previous-process',?)", Now()-3600)
	circuit := "INSERT INTO sna_circuit_history(id,source_router_id,source_router_name,source_owner_id,target_router_id,target_router_name,target_owner_id,profile,opened_at,closed_at,state,source_bytes,actor_type,actor_id) VALUES(?,?,'Lab router',?,?,'Lab router',?,'session',1,2,'reset',5000000000,?,?)"
	actors := map[string][2]string{
		"by-user":   {"user", "user@example.test"},
		"by-admin":  {"admin", "admin@example.test"},
		"by-gone":   {"admin", "gone@example.test"},
		"by-case":   {"user", "USER@example.test"},
		"by-router": {"router", routerID},
		"by-system": {"system", ""},
	}
	for id, actor := range actors {
		exec(circuit, id, routerID, user, routerID, user, actor[0], actor[1])
	}
	// Planning placeholders that version 17 drops.
	exec("INSERT INTO directory(id,site,mac,sap,description,owner_id) VALUES(?,?,?,?,?,?)", RandomUUID(), "Lab", "400000000001", "04", "planned", user)
	exec("INSERT INTO connections(id,owner_id,name,remote_site,created_at) VALUES(?,?,?,?,?)", RandomUUID(), user, "planned link", "Remote", 1700000700)
	old.DB.Close()

	s := reopenTestStore(t, driver, dsn)
	// Version 18 drops the LLC-facing flag; the router row itself survives.
	if err := s.Row(ctx, "SELECT llc_facing FROM routers WHERE id=?", routerID).Scan(new(int)); err == nil {
		t.Fatal("routers.llc_facing survived the upgrade")
	}
	for _, table := range []string{"directory", "connections"} {
		var n int
		if err := s.Row(ctx, "SELECT COUNT(*) FROM "+table).Scan(&n); err == nil {
			t.Fatalf("table %s survived the upgrade", table)
		}
	}
	var versions int
	if err := s.Row(ctx, "SELECT COUNT(*) FROM schema_migrations").Scan(&versions); err != nil || versions != len(migrations()) {
		t.Fatalf("schema versions: %d %v, want %d", versions, err, len(migrations()))
	}
	// Version 15: actor addresses become user IDs where they still resolve;
	// the comparison is exact, as account emails are stored in lower case.
	want := map[string]string{"by-user": user, "by-admin": admin, "by-gone": "gone@example.test", "by-case": "USER@example.test", "by-router": routerID, "by-system": ""}
	for id, actor := range want {
		var got string
		var bytes int64
		if err := s.Row(ctx, "SELECT actor_id,source_bytes FROM sna_circuit_history WHERE id=?", id).Scan(&got, &bytes); err != nil || got != actor || bytes != 5000000000 {
			t.Errorf("%s: actor %q bytes %d %v, want %q", id, got, bytes, err, actor)
		}
	}
	var created, step int64
	if err := s.Row(ctx, "SELECT created_at,totp_last_step FROM users WHERE id=?", admin).Scan(&created, &step); err != nil || created != 0 || step != 0 {
		t.Fatalf("new user columns: %d %d %v", created, step, err)
	}
	if ok, err := s.AcceptTOTPStep(ctx, admin, 56666666); err != nil || !ok {
		t.Fatalf("first TOTP step after upgrade: %v %v", ok, err)
	}
	if ok, err := s.AcceptTOTPStep(ctx, admin, 56666666); err != nil || ok {
		t.Fatalf("replayed TOTP step after upgrade: %v %v", ok, err)
	}

	// Existing rows read back through the store.
	u, err := s.UserByEmail(ctx, "ADMIN@example.test")
	if err != nil || u.ID != admin || u.Role != "admin" || !u.PublicEmail || u.NetID != "ADMNET" || u.TOTPSecret != "sealed-totp" {
		t.Fatalf("admin after upgrade: %+v %v", u, err)
	}
	var picture []byte
	if err = s.Row(ctx, "SELECT picture FROM users WHERE id=?", admin).Scan(&picture); err != nil || len(picture) != 5 || picture[4] != 0 {
		t.Fatalf("picture after upgrade: %v %v", picture, err)
	}
	if days, err := s.PrintRetention(ctx, admin); err != nil || days != 30 {
		t.Fatalf("print retention after upgrade: %d %v", days, err)
	}
	if session, err := s.Session(ctx, "session-token"); err != nil || session.UserID != user || !session.Remember {
		t.Fatalf("session after upgrade: %+v %v", session, err)
	}
	router, err := s.RouterByToken(ctx, "router-token")
	if err != nil || router.ID != routerID || router.Paused {
		t.Fatalf("router after upgrade: %+v %v", router, err)
	}
	if logs, err := s.SearchRouterLogs(ctx, routerID, `c:\sna`); err != nil || len(logs) != 1 {
		t.Fatalf("router log after upgrade: %+v %v", logs, err)
	}
	cp, err := s.ManagedCPByID(ctx, cpID)
	if err != nil || cp.Suffix != 42 || !cp.Enabled || cp.MACColon() != "02:53:4E:00:00:2A" {
		t.Fatalf("managed CP after upgrade: %+v %v", cp, err)
	}
	next, err := s.AllocateManagedCP(ctx, user, "USRNET", "CPB")
	if err != nil || next.Suffix != 43 {
		t.Fatalf("allocation after upgrade: %+v %v", next, err)
	}

	// Version 16: existing jobs have no cached PDF; usage counts their SCS.
	job, err := s.PrintJobByID(ctx, user, jobID)
	if err != nil || job.Spool == nil || job.Spool.FileNumber != 7 || job.Spool.QualifiedJob() != "123456/QSECOFR/DSP01" || len(job.Spool.Fields) != 1 || job.ByteCount != 4096 {
		t.Fatalf("print job after upgrade: %+v %v", job, err)
	}
	usage, err := s.PrintUsage(ctx, user)
	if err != nil || usage.Jobs != 1 || usage.Bytes != 4096 {
		t.Fatalf("print usage after upgrade: %+v %v", usage, err)
	}
	if ok, err := s.SetPrintJobPDFBytes(ctx, user, jobID, 3_000_000_000); err != nil || !ok {
		t.Fatalf("cached PDF size: %v %v", ok, err)
	}
	if usage, err = s.PrintUsage(ctx, user); err != nil || usage.Bytes != 3_000_004_096 {
		t.Fatalf("print usage with PDF: %+v %v", usage, err)
	}
	if jobs, err := s.ListPrintJobs(ctx, user, "123456/qsecofr", 10, 0); err != nil || len(jobs) != 1 {
		t.Fatalf("print search after upgrade: %d %v", len(jobs), err)
	}

	// The unverified account from before version 15 is stamped, not purged.
	deleted, _, err := s.PurgeUnverifiedUsers(ctx)
	if err != nil || deleted != 0 {
		t.Fatalf("purge after upgrade: %d %v", deleted, err)
	}
	if err = s.Row(ctx, "SELECT created_at FROM users WHERE id=?", pending).Scan(&created); err != nil || created == 0 {
		t.Fatalf("legacy unverified account not stamped: %d %v", created, err)
	}

	// The previous process's lease has expired and can be taken over.
	if err = s.AcquireInstance(ctx, "upgraded-process"); err != nil {
		t.Fatal(err)
	}
	if err = s.AcquireInstance(ctx, "another-process"); !errors.Is(err, ErrInstanceActive) {
		t.Fatalf("second instance after upgrade: %v", err)
	}

	// Opening the upgraded database again changes nothing.
	s.DB.Close()
	s = reopenTestStore(t, driver, dsn)
	if err = s.Row(ctx, "SELECT COUNT(*) FROM schema_migrations").Scan(&versions); err != nil || versions != len(migrations()) {
		t.Fatalf("schema versions after reopen: %d %v", versions, err)
	}
}
