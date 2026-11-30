package store

import (
	"context"
	"database/sql"
	"errors"
	"strings"
)

// MaxPrintJobBatch bounds the job IDs one bulk request may name.
const MaxPrintJobBatch = 100

type PrintJob struct {
	ID, OwnerID, SourceRouterID, SourceNetID, SourceCP, SourceLU string
	DeviceName, Title                                            string
	ByteCount, PageCount, CreatedAt                              int64
	// ViewedAt is when the owner first opened or downloaded the job; 0 is unread.
	ViewedAt int64
}

const printJobColumns = "id,owner_id,source_router_id,source_netid,source_cp,source_lu,device_name,title,byte_count,page_count,created_at,viewed_at"
const printJobInsertColumns = "id,owner_id,source_router_id,source_netid,source_cp,source_lu,device_name,title,byte_count,page_count,created_at"

func scanPrintJob(row interface{ Scan(...any) error }) (PrintJob, error) {
	var job PrintJob
	err := row.Scan(&job.ID, &job.OwnerID, &job.SourceRouterID, &job.SourceNetID, &job.SourceCP, &job.SourceLU, &job.DeviceName, &job.Title, &job.ByteCount, &job.PageCount, &job.CreatedAt, &job.ViewedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return PrintJob{}, ErrNotFound
	}
	return job, err
}

func (s *Store) InsertPrintJob(ctx context.Context, job PrintJob) error {
	if job.ID == "" || job.OwnerID == "" || job.SourceRouterID == "" || job.SourceNetID == "" || job.SourceCP == "" || job.SourceLU == "" || job.DeviceName == "" || job.ByteCount <= 0 || job.PageCount < 0 || job.CreatedAt <= 0 {
		return errors.New("invalid print job")
	}
	_, err := s.Exec(ctx, "INSERT INTO print_jobs ("+printJobInsertColumns+") VALUES(?,?,?,?,?,?,?,?,?,?,?)", job.ID, job.OwnerID, job.SourceRouterID, job.SourceNetID, job.SourceCP, job.SourceLU, job.DeviceName, job.Title, job.ByteCount, job.PageCount, job.CreatedAt)
	return err
}

func (s *Store) PrintJobByID(ctx context.Context, ownerID, id string) (PrintJob, error) {
	return scanPrintJob(s.Row(ctx, "SELECT "+printJobColumns+" FROM print_jobs WHERE owner_id=? AND id=?", ownerID, id))
}

func (s *Store) ListPrintJobs(ctx context.Context, ownerID, search string, limit, offset int) ([]PrintJob, error) {
	if ownerID == "" || limit < 1 || limit > 100 || offset < 0 || offset > 1_000_000 {
		return nil, errors.New("invalid print job query")
	}
	search = strings.TrimSpace(search)
	if len(search) > 80 {
		return nil, errors.New("print search is too long")
	}
	pattern := "%" + strings.ToLower(search) + "%"
	query := "SELECT " + printJobColumns + " FROM print_jobs WHERE owner_id=? AND (LOWER(title) LIKE ? OR LOWER(source_netid||'.'||source_lu) LIKE ? OR LOWER(device_name) LIKE ?) ORDER BY created_at DESC,id DESC LIMIT ? OFFSET ?"
	rows, err := s.DB.QueryContext(ctx, s.Q(query), ownerID, pattern, pattern, pattern, limit, offset)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	jobs := make([]PrintJob, 0, limit)
	for rows.Next() {
		job, err := scanPrintJob(rows)
		if err != nil {
			return nil, err
		}
		jobs = append(jobs, job)
	}
	return jobs, rows.Err()
}

// MarkPrintJobViewed records the owner's first view of a job. Later views keep
// the original time.
func (s *Store) MarkPrintJobViewed(ctx context.Context, ownerID, id string) error {
	_, err := s.Exec(ctx, "UPDATE print_jobs SET viewed_at=? WHERE owner_id=? AND id=? AND viewed_at=0", Now(), ownerID, id)
	return err
}

// SetPrintJobsViewed marks the owner's named jobs read or unread and returns
// how many rows changed. IDs owned by anyone else are ignored.
func (s *Store) SetPrintJobsViewed(ctx context.Context, ownerID string, ids []string, viewed bool) (int64, error) {
	if ownerID == "" || len(ids) == 0 || len(ids) > MaxPrintJobBatch {
		return 0, errors.New("invalid print job selection")
	}
	args := make([]any, 0, len(ids)+2)
	var query string
	if viewed {
		args = append(args, Now(), ownerID)
		query = "UPDATE print_jobs SET viewed_at=? WHERE owner_id=? AND viewed_at=0 AND id IN (" + placeholders(len(ids)) + ")"
	} else {
		args = append(args, ownerID)
		query = "UPDATE print_jobs SET viewed_at=0 WHERE owner_id=? AND viewed_at<>0 AND id IN (" + placeholders(len(ids)) + ")"
	}
	for _, id := range ids {
		args = append(args, id)
	}
	result, err := s.Exec(ctx, query, args...)
	if err != nil {
		return 0, err
	}
	return result.RowsAffected()
}

func (s *Store) CountUnreadPrintJobs(ctx context.Context, ownerID string) (int, error) {
	var n int
	err := s.Row(ctx, "SELECT COUNT(*) FROM print_jobs WHERE owner_id=? AND viewed_at=0", ownerID).Scan(&n)
	return n, err
}

// DeletePrintJob removes one of the owner's job rows. It reports false when
// the owner has no such job, so only the deleting caller removes the file.
func (s *Store) DeletePrintJob(ctx context.Context, ownerID, id string) (bool, error) {
	result, err := s.Exec(ctx, "DELETE FROM print_jobs WHERE owner_id=? AND id=?", ownerID, id)
	if err != nil {
		return false, err
	}
	n, err := result.RowsAffected()
	return n == 1, err
}

// ReadPrintJobIDs returns up to limit of the owner's read job IDs.
func (s *Store) ReadPrintJobIDs(ctx context.Context, ownerID string, limit int) ([]string, error) {
	return printJobIDs(ctx, s.DB, s.Q("SELECT id FROM print_jobs WHERE owner_id=? AND viewed_at<>0 ORDER BY id LIMIT ?"), ownerID, limit)
}

// ExpiredPrintJobIDs returns up to limit of the owner's jobs received before
// the cutoff.
func (s *Store) ExpiredPrintJobIDs(ctx context.Context, ownerID string, before int64, limit int) ([]string, error) {
	return printJobIDs(ctx, s.DB, s.Q("SELECT id FROM print_jobs WHERE owner_id=? AND created_at<? ORDER BY created_at,id LIMIT ?"), ownerID, before, limit)
}

func (s *Store) PrintJobExists(ctx context.Context, id string) (bool, error) {
	var n int
	err := s.Row(ctx, "SELECT COUNT(*) FROM print_jobs WHERE id=?", id).Scan(&n)
	return n > 0, err
}

// PrintRetentionOwner is an account that has print jobs, with its stored
// retention choice.
type PrintRetentionOwner struct {
	ID   string
	Days int
}

func (s *Store) PrintRetentionOwners(ctx context.Context) ([]PrintRetentionOwner, error) {
	rows, err := s.Query(ctx, "SELECT id,print_retention_days FROM users WHERE EXISTS (SELECT 1 FROM print_jobs WHERE print_jobs.owner_id=users.id) ORDER BY id")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var owners []PrintRetentionOwner
	for rows.Next() {
		var owner PrintRetentionOwner
		if err = rows.Scan(&owner.ID, &owner.Days); err != nil {
			return nil, err
		}
		owners = append(owners, owner)
	}
	return owners, rows.Err()
}

// PrintRetention returns the user's stored retention choice: 0 follows the
// concentrator default, -1 keeps jobs, and a positive value is days.
func (s *Store) PrintRetention(ctx context.Context, userID string) (int, error) {
	var days int
	err := s.Row(ctx, "SELECT print_retention_days FROM users WHERE id=?", userID).Scan(&days)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, ErrNotFound
	}
	return days, err
}

// SetPrintRetention stores a choice the caller has validated against the
// concentrator's limits.
func (s *Store) SetPrintRetention(ctx context.Context, userID string, days int) error {
	if days < -1 {
		return errors.New("invalid print retention")
	}
	result, err := s.Exec(ctx, "UPDATE users SET print_retention_days=? WHERE id=?", days, userID)
	if err != nil {
		return err
	}
	if n, err := result.RowsAffected(); err != nil {
		return err
	} else if n != 1 {
		return ErrNotFound
	}
	return nil
}

type queryer interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
}

func printJobIDs(ctx context.Context, db queryer, query string, args ...any) ([]string, error) {
	rows, err := db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ids []string
	for rows.Next() {
		var id string
		if err = rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

func placeholders(n int) string {
	return strings.TrimSuffix(strings.Repeat("?,", n), ",")
}
