package store

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	_ "github.com/jackc/pgx/v5/stdlib"
	_ "modernc.org/sqlite"
)

type Store struct {
	DB       *sql.DB
	postgres bool
}

// Open connects to the database and migrates its schema. It suits tests and
// tools that have the database to themselves; a concentrator that serves
// the database uses OpenInstance, which takes the instance lease first.
func Open(ctx context.Context, driver, dsn string) (*Store, error) {
	s, err := Connect(ctx, driver, dsn)
	if err != nil {
		return nil, err
	}
	if err = s.Migrate(ctx); err != nil {
		s.DB.Close()
		return nil, err
	}
	return s, nil
}

// Connect opens the database without migrating it. The only schema change
// it makes is the bootstrap of the tables needed to take the instance lease,
// which is safe while another process serves the database.
func Connect(ctx context.Context, driver, dsn string) (*Store, error) {
	var name string
	switch driver {
	case "sqlite":
		name = "sqlite"
	case "postgres":
		name = "pgx"
	default:
		return nil, fmt.Errorf("unsupported database driver %q", driver)
	}
	db, err := sql.Open(name, dsn)
	if err != nil {
		return nil, err
	}
	if driver == "sqlite" {
		db.SetMaxOpenConns(1)
	} else {
		db.SetMaxOpenConns(10)
	}
	if err = db.PingContext(ctx); err != nil {
		db.Close()
		return nil, err
	}
	s := &Store{DB: db, postgres: driver == "postgres"}
	if driver == "sqlite" {
		if _, err = db.ExecContext(ctx, "PRAGMA foreign_keys = ON"); err != nil {
			db.Close()
			return nil, err
		}
		if _, err = db.ExecContext(ctx, "PRAGMA busy_timeout = 5000"); err != nil {
			db.Close()
			return nil, err
		}
		if _, err = db.ExecContext(ctx, "PRAGMA journal_mode = WAL"); err != nil {
			db.Close()
			return nil, err
		}
	}
	if err = s.bootstrapLease(ctx); err != nil {
		db.Close()
		return nil, err
	}
	return s, nil
}

// Migrate brings the schema up to date and checks that no account or
// allocation holds an identity reserved for the concentrator's services.
func (s *Store) Migrate(ctx context.Context) error {
	if err := s.migrate(ctx); err != nil {
		return err
	}
	var reservedCount int
	if err := s.Row(ctx, "SELECT COUNT(*) FROM users WHERE netid='SNUSNU'").Scan(&reservedCount); err != nil {
		return err
	}
	if reservedCount != 0 {
		return errors.New("NETID SNUSNU is reserved for concentrator services; reassign the existing user before starting")
	}
	if err := s.Row(ctx, "SELECT COUNT(*) FROM managed_cp_addresses WHERE mac_suffix=16777215").Scan(&reservedCount); err != nil {
		return err
	}
	if reservedCount != 0 {
		return errors.New("managed MAC 02:53:4e:ff:ff:ff is reserved for SNUSNU.SVC; retire the existing allocation before starting")
	}
	return nil
}

func (s *Store) Q(query string) string {
	if !s.postgres {
		return query
	}
	var b strings.Builder
	i := 1
	for _, c := range query {
		if c == '?' {
			fmt.Fprintf(&b, "$%d", i)
			i++
		} else {
			b.WriteRune(c)
		}
	}
	return b.String()
}

// lockForUpdate returns the clause that makes a SELECT lock the rows it reads
// until the transaction ends. With noKey the lock still lets other
// transactions insert rows that reference the locked one. PostgreSQL runs
// transactions concurrently at READ COMMITTED, so a check followed by a write
// needs this lock; SQLite runs one writer at a time and has no such clause.
func (s *Store) lockForUpdate(noKey bool) string {
	switch {
	case !s.postgres:
		return ""
	case noKey:
		return " FOR NO KEY UPDATE"
	default:
		return " FOR UPDATE"
	}
}

func (s *Store) Exec(ctx context.Context, query string, args ...any) (sql.Result, error) {
	return s.DB.ExecContext(ctx, s.Q(query), args...)
}
func (s *Store) Query(ctx context.Context, query string, args ...any) (*sql.Rows, error) {
	return s.DB.QueryContext(ctx, s.Q(query), args...)
}
func (s *Store) Row(ctx context.Context, query string, args ...any) *sql.Row {
	return s.DB.QueryRowContext(ctx, s.Q(query), args...)
}

// LikeEscape is the ESCAPE clause that goes with every LIKE pattern built by
// LikeContains.
const LikeEscape = ` ESCAPE '\'`

// LikeContains returns a LIKE pattern, for use with LikeEscape, that matches
// values containing text literally. PostgreSQL treats a backslash in a LIKE
// pattern as an escape character by default and SQLite does not, so user
// text must never reach LIKE unescaped.
func LikeContains(text string) string {
	r := strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`)
	return "%" + r.Replace(text) + "%"
}

func Random() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}
func RandomUUID() string       { return uuid.NewString() }
func Hash(token string) string { h := sha256.Sum256([]byte(token)); return hex.EncodeToString(h[:]) }
func Now() int64               { return time.Now().UTC().Unix() }

// CleanupExpired removes short-lived authentication and ceremony records.
// It returns the number of deleted rows so scheduled and manual runs can be
// inspected through the operations UI.
func (s *Store) CleanupExpired(ctx context.Context) (int64, error) {
	var deleted int64
	for _, q := range []string{"DELETE FROM sessions WHERE expires_at<?", "DELETE FROM email_tokens WHERE expires_at<?", "DELETE FROM password_reset_tokens WHERE expires_at<?", "DELETE FROM ceremonies WHERE expires_at<?", "DELETE FROM auth_attempts WHERE reset_at<?"} {
		result, err := s.Exec(ctx, q, Now())
		if err != nil {
			return deleted, err
		}
		n, err := result.RowsAffected()
		if err != nil {
			return deleted, err
		}
		deleted += n
	}
	return deleted, nil
}

// CleanupRouterLogs applies the thirty-day operational log retention policy.
func (s *Store) CleanupRouterLogs(ctx context.Context) (int64, error) {
	result, err := s.Exec(ctx, "DELETE FROM router_logs WHERE occurred_at<?", Now()-30*24*3600)
	if err != nil {
		return 0, err
	}
	return result.RowsAffected()
}

// CleanupCircuitHistory applies the ninety-day SNA circuit summary retention policy.
func (s *Store) CleanupCircuitHistory(ctx context.Context) (int64, error) {
	result, err := s.Exec(ctx, "DELETE FROM sna_circuit_history WHERE closed_at<?", Now()-90*24*3600)
	if err != nil {
		return 0, err
	}
	return result.RowsAffected()
}

// FailInterruptedMaintenanceRuns marks maintenance runs that a previous
// process left as running as failed. Call it only while holding the
// single-instance lease, before the scheduler starts, when no run can be
// in progress.
func (s *Store) FailInterruptedMaintenanceRuns(ctx context.Context) (int64, error) {
	result, err := s.Exec(ctx, "UPDATE maintenance_runs SET status='failed',finished_at=?,error=? WHERE status='running'",
		Now(), "The concentrator stopped before this run finished.")
	if err != nil {
		return 0, err
	}
	return result.RowsAffected()
}

func (s *Store) ResetMFA(ctx context.Context, email string) error {
	u, err := s.UserByEmail(ctx, email)
	if err != nil {
		return err
	}
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, query := range []string{
		"DELETE FROM sessions WHERE user_id=?",
		"DELETE FROM passkeys WHERE user_id=?",
		"UPDATE users SET totp_secret='',pending_totp='' WHERE id=?",
	} {
		if _, err = tx.ExecContext(ctx, s.Q(query), u.ID); err != nil {
			return err
		}
	}
	return tx.Commit()
}

type User struct {
	ID, Email, PasswordHash, Role, TOTPSecret, PendingTOTP string
	VerifiedAt                                             int64
	Username, FirstName, LastName, NetID                   string
	PublicEmail                                            bool
}

func scanUser(row *sql.Row) (User, error) {
	var u User
	var public int
	err := row.Scan(&u.ID, &u.Email, &u.PasswordHash, &u.Role, &u.VerifiedAt, &u.TOTPSecret, &u.PendingTOTP, &u.Username, &u.FirstName, &u.LastName, &public, &u.NetID)
	u.PublicEmail = public != 0
	return u, err
}

const userColumns = "id,email,password_hash,role,verified_at,totp_secret,pending_totp,username,first_name,last_name,public_email,netid"

// SNUSNU is the concentrator's service namespace and cannot be assigned to a
// user. Keep this check at the store boundary so registration and profile edits
// enforce the same rule.
func ValidNetID(value string) bool { return value != "SNUSNU" && snaName.MatchString(value) }

// UpdateProfile changes profile fields and fences every owned live router when
// the NETID changes so no advertisement from the previous namespace survives.
func (s *Store) UpdateProfile(ctx context.Context, userID, username, first, last, netid string, public bool) error {
	if !ValidNetID(netid) {
		return errors.New("invalid NETID")
	}
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	publicValue := 0
	if public {
		publicValue = 1
	}
	var previous string
	if err = tx.QueryRowContext(ctx, s.Q("SELECT netid FROM users WHERE id=?"), userID).Scan(&previous); err != nil {
		return err
	}
	res, err := tx.ExecContext(ctx, s.Q("UPDATE users SET username=?,first_name=?,last_name=?,public_email=?,netid=? WHERE id=?"), username, first, last, publicValue, netid, userID)
	if err != nil {
		return err
	}
	updated, _ := res.RowsAffected()
	if updated == 0 {
		return sql.ErrNoRows
	}
	if previous != netid {
		if _, err = tx.ExecContext(ctx, s.Q("DELETE FROM router_advertisements WHERE router_id IN (SELECT id FROM routers WHERE owner_id=?)"), userID); err != nil {
			return err
		}
		if _, err = tx.ExecContext(ctx, s.Q("DELETE FROM router_epochs WHERE router_id IN (SELECT id FROM routers WHERE owner_id=?)"), userID); err != nil {
			return err
		}
		if _, err = tx.ExecContext(ctx, s.Q("UPDATE managed_cp_addresses SET netid=? WHERE owner_id=?"), netid, userID); err != nil {
			return err
		}
		if _, err = tx.ExecContext(ctx, s.Q("UPDATE node_descriptions SET netid=? WHERE owner_id=? AND netid=?"), netid, userID, previous); err != nil {
			return err
		}
		if _, err = tx.ExecContext(ctx, s.Q("UPDATE node_guest_accounts SET netid=? WHERE owner_id=? AND netid=?"), netid, userID, previous); err != nil {
			return err
		}
		// Probe results name the old NETID; the next probes record the new.
		if _, err = tx.ExecContext(ctx, s.Q("DELETE FROM node_status WHERE owner_id=?"), userID); err != nil {
			return err
		}
		// Sightings name LUs of the old NETID.
		if _, err = tx.ExecContext(ctx, s.Q("DELETE FROM lu_sightings WHERE owner_id=?"), userID); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (s *Store) UserByEmail(ctx context.Context, email string) (User, error) {
	return scanUser(s.Row(ctx, "SELECT "+userColumns+" FROM users WHERE email=?", strings.ToLower(email)))
}
func (s *Store) UserByID(ctx context.Context, id string) (User, error) {
	return scanUser(s.Row(ctx, "SELECT "+userColumns+" FROM users WHERE id=?", id))
}

type Session struct {
	ID, UserID, CSRF, State string
	Expires                 int64
	Remember                bool
}

func (s *Store) Session(ctx context.Context, token string) (Session, error) {
	var v Session
	var remember int
	err := s.Row(ctx, "SELECT id,user_id,csrf,state,expires_at,remember FROM sessions WHERE id=? AND expires_at>?", Hash(token), Now()).Scan(&v.ID, &v.UserID, &v.CSRF, &v.State, &v.Expires, &remember)
	v.Remember = remember != 0
	return v, err
}
func (s *Store) NewSession(ctx context.Context, userID, state string) (string, Session, error) {
	return s.NewSessionWithRemember(ctx, userID, state, false)
}
func (s *Store) NewSessionWithRemember(ctx context.Context, userID, state string, remember bool) (string, Session, error) {
	token, err := Random()
	if err != nil {
		return "", Session{}, err
	}
	csrf, err := Random()
	if err != nil {
		return "", Session{}, err
	}
	duration := int64(12 * 3600)
	rememberValue := 0
	if remember {
		duration = 30 * 24 * 3600
		rememberValue = 1
	}
	v := Session{ID: Hash(token), UserID: userID, CSRF: csrf, State: state, Expires: Now() + duration, Remember: remember}
	_, err = s.Exec(ctx, "INSERT INTO sessions(id,user_id,csrf,state,expires_at,remember) VALUES(?,?,?,?,?,?)", v.ID, v.UserID, v.CSRF, v.State, v.Expires, rememberValue)
	return token, v, err
}

// migrations returns the schema versions in order; version n is element n-1.
func migrations() [][]string {
	return [][]string{schema, schemaV2, schemaV3, schemaV4, schemaV5, schemaV6, schemaV7, schemaV8, schemaV9, schemaV10, schemaV11, schemaV12, schemaV13, schemaV14, schemaV15, schemaV16, schemaV17, schemaV18, schemaV19, schemaV20, schemaV21, schemaV22, schemaV23, schemaV24, schemaV25, schemaV26, schemaV27, schemaV28}
}

// schemaV17 drops the manual planning directory and planned connection
// records, early placeholders superseded by live router advertisements.
var schemaV17 = []string{
	`DROP INDEX IF EXISTS idx_connections_owner`,
	`DROP TABLE IF EXISTS connections`,
	`DROP TABLE IF EXISTS directory`,
}

// schemaV18 drops the per-router LLC-facing flag: every authorized router now
// receives managed CP bindings, and a router without LLC ports ignores them.
var schemaV18 = []string{
	`ALTER TABLE routers DROP COLUMN llc_facing`,
}

// schemaV20 adds the per-user choice to be emailed when a print arrives,
// off by default.
var schemaV20 = []string{
	`ALTER TABLE users ADD COLUMN notify_new_prints INTEGER NOT NULL DEFAULT 0`,
}

// migrationLock is the PostgreSQL advisory lock key that serializes schema
// migrations between concentrators starting at the same time.
const migrationLock = 0x736e7573_6e750001

func (s *Store) migrate(ctx context.Context) error {
	if err := s.migrationStep(ctx, 0, []string{"CREATE TABLE IF NOT EXISTS schema_migrations (version INTEGER PRIMARY KEY)"}); err != nil {
		return fmt.Errorf("migrate: %w", err)
	}
	for i, statements := range migrations() {
		if err := s.migrationStep(ctx, i+1, statements); err != nil {
			return fmt.Errorf("migrate version %d: %w", i+1, err)
		}
	}
	return nil
}

// migrationStep applies one schema version in a transaction unless it is
// already recorded; version 0 creates schema_migrations itself. On PostgreSQL
// the transaction first takes an advisory lock, so a concurrent start waits
// and then finds the version applied instead of applying it again.
func (s *Store) migrationStep(ctx context.Context, version int, statements []string) error {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if s.postgres {
		if _, err = tx.ExecContext(ctx, "SELECT pg_advisory_xact_lock($1)", int64(migrationLock)); err != nil {
			return err
		}
	}
	if version > 0 {
		var found int
		err = tx.QueryRowContext(ctx, s.Q("SELECT version FROM schema_migrations WHERE version=?"), version).Scan(&found)
		if err == nil {
			return nil
		}
		if err != sql.ErrNoRows {
			return err
		}
	}
	for _, stmt := range statements {
		if _, err = tx.ExecContext(ctx, stmt); err != nil {
			return err
		}
	}
	if version > 0 {
		if _, err = tx.ExecContext(ctx, s.Q("INSERT INTO schema_migrations(version) VALUES(?)"), version); err != nil {
			return err
		}
	}
	return tx.Commit()
}

var schema = []string{
	`CREATE TABLE IF NOT EXISTS users (id TEXT PRIMARY KEY, email TEXT NOT NULL UNIQUE, password_hash TEXT NOT NULL, role TEXT NOT NULL CHECK(role IN ('admin','user')), verified_at BIGINT NOT NULL DEFAULT 0, remind_after BIGINT NOT NULL DEFAULT 0, totp_secret TEXT NOT NULL DEFAULT '', pending_totp TEXT NOT NULL DEFAULT '')`,
	`CREATE TABLE IF NOT EXISTS sessions (id TEXT PRIMARY KEY, user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE, csrf TEXT NOT NULL, state TEXT NOT NULL CHECK(state IN ('full','mfa','enroll')), expires_at BIGINT NOT NULL)`,
	`CREATE TABLE IF NOT EXISTS email_tokens (user_id TEXT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE, code_hash TEXT NOT NULL, expires_at BIGINT NOT NULL, attempts INTEGER NOT NULL DEFAULT 0)`,
	`CREATE TABLE IF NOT EXISTS auth_attempts (id TEXT PRIMARY KEY, count INTEGER NOT NULL, reset_at BIGINT NOT NULL)`,
	`CREATE TABLE IF NOT EXISTS passkeys (id TEXT PRIMARY KEY, user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE, credential TEXT NOT NULL)`,
	`CREATE TABLE IF NOT EXISTS ceremonies (session_id TEXT PRIMARY KEY REFERENCES sessions(id) ON DELETE CASCADE, kind TEXT NOT NULL, data TEXT NOT NULL, expires_at BIGINT NOT NULL)`,
	`CREATE TABLE IF NOT EXISTS api_clients (id TEXT PRIMARY KEY, user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE, name TEXT NOT NULL, secret_hash TEXT NOT NULL UNIQUE, created_at BIGINT NOT NULL, revoked_at BIGINT NOT NULL DEFAULT 0)`,
	`CREATE TABLE IF NOT EXISTS directory (id TEXT PRIMARY KEY, site TEXT NOT NULL, mac TEXT NOT NULL, sap TEXT NOT NULL, description TEXT NOT NULL DEFAULT '', owner_id TEXT REFERENCES users(id) ON DELETE SET NULL, UNIQUE(site,mac,sap))`,
	`CREATE TABLE IF NOT EXISTS connections (id TEXT PRIMARY KEY, owner_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE, name TEXT NOT NULL, remote_site TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'planned', notes TEXT NOT NULL DEFAULT '', created_at BIGINT NOT NULL)`,
	`CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id)`,
	`CREATE INDEX IF NOT EXISTS idx_api_clients_user ON api_clients(user_id)`,
	`CREATE INDEX IF NOT EXISTS idx_connections_owner ON connections(owner_id)`,
}

var schemaV2 = []string{
	`ALTER TABLE users ADD COLUMN username TEXT NOT NULL DEFAULT ''`,
	`ALTER TABLE users ADD COLUMN first_name TEXT NOT NULL DEFAULT ''`,
	`ALTER TABLE users ADD COLUMN last_name TEXT NOT NULL DEFAULT ''`,
	`ALTER TABLE users ADD COLUMN public_email INTEGER NOT NULL DEFAULT 0`,
	`ALTER TABLE users ADD COLUMN picture BYTEA`,
	`ALTER TABLE users ADD COLUMN picture_type TEXT NOT NULL DEFAULT ''`,
	`CREATE UNIQUE INDEX IF NOT EXISTS idx_users_username ON users(username) WHERE username<>''`,
	`CREATE TABLE routers (id TEXT PRIMARY KEY,owner_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,display_name TEXT NOT NULL,paused INTEGER NOT NULL DEFAULT 0,created_at BIGINT NOT NULL,last_seen_at BIGINT NOT NULL DEFAULT 0,last_ip TEXT NOT NULL DEFAULT '')`,
	`CREATE INDEX idx_routers_owner ON routers(owner_id)`,
	`CREATE TABLE router_credentials (id TEXT PRIMARY KEY,router_id TEXT NOT NULL REFERENCES routers(id) ON DELETE CASCADE,secret_hash TEXT NOT NULL UNIQUE,purpose TEXT NOT NULL DEFAULT 'router',created_at BIGINT NOT NULL,expires_at BIGINT NOT NULL DEFAULT 0,revoked_at BIGINT NOT NULL DEFAULT 0)`,
	`CREATE INDEX idx_router_credentials_router ON router_credentials(router_id)`,
	`CREATE TABLE router_epochs (router_id TEXT PRIMARY KEY REFERENCES routers(id) ON DELETE CASCADE,epoch TEXT NOT NULL,revision BIGINT NOT NULL DEFAULT 0,connected_at BIGINT NOT NULL,source_ip TEXT NOT NULL)`,
	`CREATE TABLE router_advertisements (router_id TEXT NOT NULL REFERENCES routers(id) ON DELETE CASCADE,route_id BIGINT NOT NULL,generation BIGINT NOT NULL,epoch TEXT NOT NULL,revision BIGINT NOT NULL,kind TEXT NOT NULL CHECK(kind IN ('CP','LU')),netid TEXT NOT NULL,name TEXT NOT NULL,hosting_cp_netid TEXT NOT NULL DEFAULT '',hosting_cp_name TEXT NOT NULL DEFAULT '',PRIMARY KEY(router_id,route_id))`,
	`CREATE INDEX idx_router_advertisements_name ON router_advertisements(kind,netid,name)`,
	`CREATE TABLE user_blocks (owner_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,blocked_user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,created_at BIGINT NOT NULL,PRIMARY KEY(owner_id,blocked_user_id),CHECK(owner_id<>blocked_user_id))`,
	`CREATE TABLE router_logs (id TEXT PRIMARY KEY,router_id TEXT NOT NULL REFERENCES routers(id) ON DELETE CASCADE,owner_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,peer_user_id TEXT REFERENCES users(id) ON DELETE SET NULL,direction TEXT NOT NULL CHECK(direction IN ('inbound','outbound','system')),level TEXT NOT NULL CHECK(level IN ('info','warning','error')),event_type TEXT NOT NULL,netid TEXT NOT NULL DEFAULT '',node_name TEXT NOT NULL DEFAULT '',source_ip TEXT NOT NULL DEFAULT '',summary TEXT NOT NULL,details_json TEXT NOT NULL DEFAULT '',occurred_at BIGINT NOT NULL)`,
	`CREATE INDEX idx_router_logs_router_time ON router_logs(router_id,occurred_at)`,
	`CREATE INDEX idx_router_logs_owner_time ON router_logs(owner_id,occurred_at)`,
}

var schemaV3 = []string{
	`ALTER TABLE routers ADD COLUMN llc_facing INTEGER NOT NULL DEFAULT 0`,
	`CREATE TABLE mac_pool_state (id INTEGER PRIMARY KEY CHECK(id=1), next_suffix BIGINT NOT NULL)`,
	`INSERT INTO mac_pool_state(id,next_suffix) VALUES(1,1)`,
	`CREATE TABLE managed_cp_addresses (id TEXT PRIMARY KEY, owner_id TEXT NOT NULL, netid TEXT NOT NULL, cp_name TEXT NOT NULL, mac_suffix BIGINT NOT NULL UNIQUE, enabled INTEGER NOT NULL DEFAULT 1, created_at BIGINT NOT NULL, retired_at BIGINT NOT NULL DEFAULT 0, UNIQUE(owner_id,netid,cp_name))`,
	`CREATE INDEX idx_managed_cp_addresses_owner ON managed_cp_addresses(owner_id)`,
}

var schemaV4 = []string{
	`CREATE TABLE password_reset_tokens (user_id TEXT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE, code_hash TEXT NOT NULL, expires_at BIGINT NOT NULL, attempts INTEGER NOT NULL DEFAULT 0)`,
}

var schemaV5 = []string{
	`ALTER TABLE sessions ADD COLUMN remember INTEGER NOT NULL DEFAULT 0`,
}

var schemaV6 = []string{
	`ALTER TABLE router_advertisements ADD COLUMN lu_types TEXT NOT NULL DEFAULT '[]'`,
}

var schemaV7 = []string{
	`ALTER TABLE users ADD COLUMN netid TEXT NOT NULL DEFAULT ''`,
	`CREATE UNIQUE INDEX idx_users_netid ON users(netid) WHERE netid<>''`,
}

var schemaV8 = []string{
	`CREATE TABLE maintenance_runs (task_name TEXT PRIMARY KEY, started_at BIGINT NOT NULL, finished_at BIGINT NOT NULL DEFAULT 0, status TEXT NOT NULL CHECK(status IN ('running','success','failed')), trigger_kind TEXT NOT NULL CHECK(trigger_kind IN ('scheduled','manual')), triggered_by TEXT NOT NULL DEFAULT '', result TEXT NOT NULL DEFAULT '')`,
}

var schemaV9 = []string{
	`CREATE TABLE sna_circuit_history (id TEXT PRIMARY KEY,source_router_id TEXT NOT NULL,source_router_name TEXT NOT NULL,source_owner_id TEXT NOT NULL,target_router_id TEXT NOT NULL,target_router_name TEXT NOT NULL,target_owner_id TEXT NOT NULL,profile TEXT NOT NULL,opened_at BIGINT NOT NULL,activated_at BIGINT NOT NULL DEFAULT 0,closed_at BIGINT NOT NULL,state TEXT NOT NULL,close_reason TEXT NOT NULL DEFAULT '',source_bytes BIGINT NOT NULL DEFAULT 0,target_bytes BIGINT NOT NULL DEFAULT 0,source_events BIGINT NOT NULL DEFAULT 0,target_events BIGINT NOT NULL DEFAULT 0,peak_queued_bytes BIGINT NOT NULL DEFAULT 0,actor_type TEXT NOT NULL DEFAULT 'system',actor_id TEXT NOT NULL DEFAULT '')`,
	`CREATE INDEX idx_sna_circuit_history_source_time ON sna_circuit_history(source_owner_id,closed_at)`,
	`CREATE INDEX idx_sna_circuit_history_target_time ON sna_circuit_history(target_owner_id,closed_at)`,
	`CREATE INDEX idx_sna_circuit_history_closed ON sna_circuit_history(closed_at)`,
}

// Connect bootstraps concentrator_instance before taking the lease, so this
// version must tolerate the table already existing (see leaseTables).
var schemaV10 = []string{
	`CREATE TABLE IF NOT EXISTS concentrator_instance (id INTEGER PRIMARY KEY CHECK(id=1),instance_id TEXT NOT NULL,heartbeat_at BIGINT NOT NULL)`,
}

var schemaV11 = []string{
	`CREATE INDEX idx_sna_circuit_history_closed_id ON sna_circuit_history(closed_at,id)`,
	`CREATE INDEX idx_sna_circuit_history_state_closed_id ON sna_circuit_history(state,closed_at,id)`,
	`CREATE INDEX idx_sna_circuit_history_source_closed_id ON sna_circuit_history(source_owner_id,closed_at,id)`,
	`CREATE INDEX idx_sna_circuit_history_target_closed_id ON sna_circuit_history(target_owner_id,closed_at,id)`,
	`CREATE INDEX idx_sna_circuit_history_source_router ON sna_circuit_history(source_router_id)`,
	`CREATE INDEX idx_sna_circuit_history_target_router ON sna_circuit_history(target_router_id)`,
}

var schemaV12 = []string{
	`CREATE TABLE print_jobs (id TEXT PRIMARY KEY, owner_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE, source_router_id TEXT NOT NULL, source_netid TEXT NOT NULL, source_cp TEXT NOT NULL, source_lu TEXT NOT NULL, device_name TEXT NOT NULL, title TEXT NOT NULL, byte_count BIGINT NOT NULL, page_count BIGINT NOT NULL, created_at BIGINT NOT NULL)`,
	`CREATE INDEX idx_print_jobs_owner_time ON print_jobs(owner_id,created_at DESC,id DESC)`,
}

// schemaV13 adds print-job read state, each user's print retention choice
// (0 follows the concentrator default, -1 keeps jobs until deleted, and a
// positive value is a number of days), and the duration and error of each
// scheduled task's last run.
var schemaV13 = []string{
	`ALTER TABLE print_jobs ADD COLUMN viewed_at BIGINT NOT NULL DEFAULT 0`,
	`CREATE INDEX idx_print_jobs_owner_viewed ON print_jobs(owner_id,viewed_at)`,
	`ALTER TABLE users ADD COLUMN print_retention_days INTEGER NOT NULL DEFAULT 0`,
	`ALTER TABLE maintenance_runs ADD COLUMN duration_ms BIGINT NOT NULL DEFAULT 0`,
	`ALTER TABLE maintenance_runs ADD COLUMN error TEXT NOT NULL DEFAULT ''`,
}

// schemaV14 adds the IBM i job and spool file details printed on a file
// separator page. They are NULL for jobs that arrived without a separator,
// and metadata_source ('separator') is then NULL too; separator_fields keeps
// every printed separator line as a JSON array. Titles derived from print
// contents are cleared: a title now comes only from separator metadata.
var schemaV14 = []string{
	`ALTER TABLE print_jobs ADD COLUMN job_name TEXT`,
	`ALTER TABLE print_jobs ADD COLUMN job_user TEXT`,
	`ALTER TABLE print_jobs ADD COLUMN job_number TEXT`,
	`ALTER TABLE print_jobs ADD COLUMN spool_file_name TEXT`,
	`ALTER TABLE print_jobs ADD COLUMN spool_file_number INTEGER`,
	`ALTER TABLE print_jobs ADD COLUMN job_system_name TEXT`,
	`ALTER TABLE print_jobs ADD COLUMN spool_created TEXT`,
	`ALTER TABLE print_jobs ADD COLUMN metadata_source TEXT`,
	`ALTER TABLE print_jobs ADD COLUMN separator_fields TEXT`,
	`UPDATE print_jobs SET title='' WHERE metadata_source IS NULL`,
}

// schemaV25 lets a scheduled task's last run be recorded as cancelled. A
// CHECK constraint cannot be altered in SQLite, so the table is rebuilt.
var schemaV25 = []string{
	`CREATE TABLE maintenance_runs_v25 (task_name TEXT PRIMARY KEY, started_at BIGINT NOT NULL, finished_at BIGINT NOT NULL DEFAULT 0, status TEXT NOT NULL CHECK(status IN ('running','success','failed','cancelled')), trigger_kind TEXT NOT NULL CHECK(trigger_kind IN ('scheduled','manual')), triggered_by TEXT NOT NULL DEFAULT '', result TEXT NOT NULL DEFAULT '', duration_ms BIGINT NOT NULL DEFAULT 0, error TEXT NOT NULL DEFAULT '')`,
	`INSERT INTO maintenance_runs_v25 SELECT task_name,started_at,finished_at,status,trigger_kind,triggered_by,result,duration_ms,error FROM maintenance_runs`,
	`DROP TABLE maintenance_runs`,
	`ALTER TABLE maintenance_runs_v25 RENAME TO maintenance_runs`,
}

var ErrNotFound = errors.New("not found")
