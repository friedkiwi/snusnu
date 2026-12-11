package store

import (
	"context"
	"database/sql"
	"errors"
)

var ErrLastAdmin = errors.New("cannot delete the last admin account")
var ErrNotAdmin = errors.New("admin role required")

// AdminVerifyUser marks an account verified and invalidates any outstanding
// email code in one transaction. The actor's current role is checked here as
// well as by the HTTP handler.
func (s *Store) AdminVerifyUser(ctx context.Context, actorID, targetID string) error {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	// Serialize this role check with role changes and account deletion.
	if _, err = tx.ExecContext(ctx, "UPDATE users SET role=role WHERE role='admin'"); err != nil {
		return err
	}
	var role string
	if err = tx.QueryRowContext(ctx, s.Q("SELECT role FROM users WHERE id=?"), actorID).Scan(&role); err != nil {
		return err
	}
	if role != "admin" {
		return ErrNotAdmin
	}
	var verifiedAt int64
	if err = tx.QueryRowContext(ctx, s.Q("SELECT verified_at FROM users WHERE id=?"), targetID).Scan(&verifiedAt); err != nil {
		return err
	}
	if verifiedAt == 0 {
		if _, err = tx.ExecContext(ctx, s.Q("UPDATE users SET verified_at=? WHERE id=? AND verified_at=0"), Now(), targetID); err != nil {
			return err
		}
	}
	if _, err = tx.ExecContext(ctx, s.Q("DELETE FROM email_tokens WHERE user_id=?"), targetID); err != nil {
		return err
	}
	return tx.Commit()
}

// SetUserRole serializes role changes with account deletion and checks the
// acting admin again inside the transaction.
func (s *Store) SetUserRole(ctx context.Context, actorID, targetID, role string) error {
	if role != "admin" && role != "user" {
		return errors.New("invalid role")
	}
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err = tx.ExecContext(ctx, "UPDATE users SET role=role WHERE role='admin'"); err != nil {
		return err
	}
	var actorRole, targetRole string
	if err = tx.QueryRowContext(ctx, s.Q("SELECT role FROM users WHERE id=?"), actorID).Scan(&actorRole); err != nil {
		return err
	}
	if actorRole != "admin" {
		return ErrNotAdmin
	}
	if err = tx.QueryRowContext(ctx, s.Q("SELECT role FROM users WHERE id=?"), targetID).Scan(&targetRole); err != nil {
		return err
	}
	if targetRole == "admin" && role != "admin" {
		var count int
		if err = tx.QueryRowContext(ctx, "SELECT COUNT(*) FROM users WHERE role='admin'").Scan(&count); err != nil {
			return err
		}
		if count <= 1 {
			return ErrLastAdmin
		}
	}
	if _, err = tx.ExecContext(ctx, s.Q("UPDATE users SET role=? WHERE id=?"), role, targetID); err != nil {
		return err
	}
	return tx.Commit()
}

// DeleteUser retires server-owned address assignments before removing the
// account. Other account-owned records cascade through their foreign keys.
func (s *Store) DeleteUser(ctx context.Context, userID string) error {
	_, err := s.DeleteUserWithPrintJobs(ctx, userID)
	return err
}

// DeleteUserWithPrintJobs deletes the account like DeleteUser and returns the
// IDs of the print jobs its cascade removed, so the caller can delete their
// spool files.
func (s *Store) DeleteUserWithPrintJobs(ctx context.Context, userID string) ([]string, error) {
	return s.deleteUser(ctx, userID, 0)
}

// deleteUser is the account deletion path shared by DeleteUserWithPrintJobs
// and PurgeUnverifiedUsers. When unverifiedBefore is nonzero the account is
// deleted only if, inside the transaction, it is still an unverified user
// created before that time; otherwise sql.ErrNoRows is returned and nothing
// changes.
func (s *Store) deleteUser(ctx context.Context, userID string, unverifiedBefore int64) ([]string, error) {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	// Serialize admin deletion checks across both supported databases.
	if _, err = tx.ExecContext(ctx, "UPDATE users SET role=role WHERE role='admin'"); err != nil {
		return nil, err
	}
	// Lock the account so no print job can be added between listing its
	// print jobs and the cascade that deletes them.
	var role string
	if err = tx.QueryRowContext(ctx, s.Q("SELECT role FROM users WHERE id=?"+s.lockForUpdate(false)), userID).Scan(&role); err != nil {
		return nil, err
	}
	if role == "admin" {
		var count int
		if err = tx.QueryRowContext(ctx, "SELECT COUNT(*) FROM users WHERE role='admin'").Scan(&count); err != nil {
			return nil, err
		}
		if count <= 1 {
			return nil, ErrLastAdmin
		}
	}
	if _, err = tx.ExecContext(ctx, s.Q("UPDATE managed_cp_addresses SET enabled=0,retired_at=? WHERE owner_id=? AND retired_at=0"), Now(), userID); err != nil {
		return nil, err
	}
	printJobs, err := printJobIDs(ctx, tx, s.Q("SELECT id FROM print_jobs WHERE owner_id=?"), userID)
	if err != nil {
		return nil, err
	}
	deleteQuery, deleteArgs := "DELETE FROM users WHERE id=?", []any{userID}
	if unverifiedBefore != 0 {
		deleteQuery += " AND verified_at=0 AND role='user' AND created_at<>0 AND created_at<?"
		deleteArgs = append(deleteArgs, unverifiedBefore)
	}
	result, err := tx.ExecContext(ctx, s.Q(deleteQuery), deleteArgs...)
	if err != nil {
		return nil, err
	}
	n, err := result.RowsAffected()
	if err != nil {
		return nil, err
	}
	if n != 1 {
		return nil, sql.ErrNoRows
	}
	if err = tx.Commit(); err != nil {
		return nil, err
	}
	return printJobs, nil
}
