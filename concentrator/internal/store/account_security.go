package store

import (
	"context"
	"database/sql"
	"errors"
	"strings"
)

// schemaV15 supports the account security limits:
//   - users.created_at lets the expired-records task purge accounts that were
//     never verified. Existing rows keep 0; the purge stamps unverified rows
//     that still have 0 with the time it first sees them, so accounts created
//     before this version get the same grace period as new ones.
//   - users.totp_last_step is the last accepted TOTP time step, so a code that
//     has already been used cannot be replayed.
//   - SNA circuit history recorded the email address of the user or admin who
//     reset a circuit. Rewrite those actor IDs to user IDs where the address
//     still belongs to an account; the pages resolve IDs to a public name and
//     never show an unresolved actor ID to non-administrators.
var schemaV15 = []string{
	`ALTER TABLE users ADD COLUMN created_at BIGINT NOT NULL DEFAULT 0`,
	`ALTER TABLE users ADD COLUMN totp_last_step BIGINT NOT NULL DEFAULT 0`,
	`UPDATE sna_circuit_history SET actor_id=(SELECT u.id FROM users u WHERE u.email=sna_circuit_history.actor_id) WHERE actor_type IN ('user','admin') AND EXISTS (SELECT 1 FROM users u WHERE u.email=sna_circuit_history.actor_id)`,
}

// PublicName is the name other users see for an account: its username, else
// its first and last names, else a generic label. It never includes the email
// address.
func PublicName(username, first, last string) string {
	if username != "" {
		return username
	}
	if name := strings.TrimSpace(first + " " + last); name != "" {
		return name
	}
	return "Snusnu user"
}

// UnverifiedAccountLifetime is how long, in seconds, an account may stay
// unverified before PurgeUnverifiedUsers deletes it.
const UnverifiedAccountLifetime = 24 * 3600

// PurgeUnverifiedUsers deletes ordinary user accounts that are still
// unverified UnverifiedAccountLifetime seconds after they were created, through
// the same path as account deletion. Unverified rows without a creation time
// (created before schema version 15) are first given the current time. It
// returns the number of accounts deleted and the IDs of print jobs the cascade
// removed, so the caller can delete their spool files.
func (s *Store) PurgeUnverifiedUsers(ctx context.Context) (int64, []string, error) {
	now := Now()
	if _, err := s.Exec(ctx, "UPDATE users SET created_at=? WHERE created_at=0 AND verified_at=0", now); err != nil {
		return 0, nil, err
	}
	cutoff := now - UnverifiedAccountLifetime
	rows, err := s.Query(ctx, "SELECT id FROM users WHERE verified_at=0 AND role='user' AND created_at<>0 AND created_at<?", cutoff)
	if err != nil {
		return 0, nil, err
	}
	var ids []string
	for rows.Next() {
		var id string
		if err = rows.Scan(&id); err != nil {
			rows.Close()
			return 0, nil, err
		}
		ids = append(ids, id)
	}
	if err = rows.Close(); err != nil {
		return 0, nil, err
	}
	if err = rows.Err(); err != nil {
		return 0, nil, err
	}
	var deleted int64
	var printJobs []string
	for _, id := range ids {
		jobs, err := s.deleteUser(ctx, id, cutoff)
		if errors.Is(err, sql.ErrNoRows) {
			continue // verified or deleted meanwhile
		}
		if err != nil {
			return deleted, printJobs, err
		}
		deleted++
		printJobs = append(printJobs, jobs...)
	}
	return deleted, printJobs, nil
}

// APIClient is a user's API key as listed on the settings page.
type APIClient struct {
	ID, Name  string
	CreatedAt int64
}

// ActiveAPIClients lists the user's API keys that are not revoked.
func (s *Store) ActiveAPIClients(ctx context.Context, userID string) ([]APIClient, error) {
	rows, err := s.Query(ctx, "SELECT id,name,created_at FROM api_clients WHERE user_id=? AND revoked_at=0 ORDER BY created_at,id", userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var items []APIClient
	for rows.Next() {
		var c APIClient
		if err = rows.Scan(&c.ID, &c.Name, &c.CreatedAt); err != nil {
			return nil, err
		}
		items = append(items, c)
	}
	return items, rows.Err()
}

type execer interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
}

// revokeAPIClients revokes every active API key of the user. Router
// credentials are device credentials and are not affected.
func (s *Store) revokeAPIClients(ctx context.Context, db execer, userID string) error {
	_, err := db.ExecContext(ctx, s.Q("UPDATE api_clients SET revoked_at=? WHERE user_id=? AND revoked_at=0"), Now(), userID)
	return err
}

// ChangePassword sets a new password hash, ends the user's other browser
// sessions and, when revokeAPIKeys is set, revokes their API keys, in one
// transaction.
func (s *Store) ChangePassword(ctx context.Context, userID, keepSessionID, passwordHash string, revokeAPIKeys bool) error {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	res, err := tx.ExecContext(ctx, s.Q("UPDATE users SET password_hash=? WHERE id=?"), passwordHash, userID)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil || n != 1 {
		if err == nil {
			err = sql.ErrNoRows
		}
		return err
	}
	if _, err = tx.ExecContext(ctx, s.Q("DELETE FROM sessions WHERE user_id=? AND id<>?"), userID, keepSessionID); err != nil {
		return err
	}
	if revokeAPIKeys {
		if err = s.revokeAPIClients(ctx, tx, userID); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// AcceptTOTPStep records step as the user's last accepted TOTP time step. It
// returns false, and changes nothing, if that step or a later one was already
// accepted, so each code is accepted at most once even under concurrent
// requests.
func (s *Store) AcceptTOTPStep(ctx context.Context, userID string, step int64) (bool, error) {
	res, err := s.Exec(ctx, "UPDATE users SET totp_last_step=? WHERE id=? AND totp_last_step<?", step, userID, step)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1, err
}
