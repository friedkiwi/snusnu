package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

var ErrInstanceActive = errors.New("another concentrator instance is active for this database")

// leaseTables creates the table behind the instance lease. It must stay
// identical to the concentrator_instance definition in schemaV10.
var leaseTables = []string{
	`CREATE TABLE IF NOT EXISTS concentrator_instance (id INTEGER PRIMARY KEY CHECK(id=1),instance_id TEXT NOT NULL,heartbeat_at BIGINT NOT NULL)`,
}

// leaseBootstrapLock is the PostgreSQL advisory lock key that serializes
// bootstrapLease between processes: concurrent CREATE TABLE IF NOT EXISTS
// statements for one table can fail there instead of finding it created.
const leaseBootstrapLock = 0x736e7573_6e750002

// bootstrapLease creates the lease table if it is missing, and nothing else,
// so that a process can take the lease before it migrates anything.
func (s *Store) bootstrapLease(ctx context.Context) error {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if s.postgres {
		if _, err = tx.ExecContext(ctx, "SELECT pg_advisory_xact_lock($1)", int64(leaseBootstrapLock)); err != nil {
			return err
		}
	}
	for _, stmt := range leaseTables {
		if _, err = tx.ExecContext(ctx, stmt); err != nil {
			return fmt.Errorf("create instance lease table: %w", err)
		}
	}
	return tx.Commit()
}

// OpenInstance opens the database for a concentrator that will serve it. It
// takes the instance lease before it migrates, so a second process, such as
// a newer binary started by mistake, is refused with ErrInstanceActive and
// leaves the schema as it was. The caller holds the lease from then on and
// releases it with ReleaseInstance.
func OpenInstance(ctx context.Context, driver, dsn, instanceID string) (*Store, error) {
	s, err := Connect(ctx, driver, dsn)
	if err != nil {
		return nil, err
	}
	if err = s.AcquireInstance(ctx, instanceID); err != nil {
		s.DB.Close()
		return nil, err
	}
	if err = s.Migrate(ctx); err != nil {
		releaseCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		if rerr := s.ReleaseInstance(releaseCtx, instanceID); rerr != nil {
			err = errors.Join(err, fmt.Errorf("release instance lease: %w", rerr))
		}
		s.DB.Close()
		return nil, err
	}
	return s, nil
}

// OpenAdmin opens the database for a one-off administrative command, which
// may run while a concentrator serves the database. On a current schema it
// changes nothing and takes no lease: the commands are single transactions
// the running concentrator tolerates. A schema that needs migrating is
// migrated only under the instance lease, taken for the migration alone, so
// the command is refused while a concentrator holds it.
func OpenAdmin(ctx context.Context, driver, dsn string) (*Store, error) {
	s, err := Connect(ctx, driver, dsn)
	if err != nil {
		return nil, err
	}
	version, err := s.SchemaVersion(ctx)
	if err != nil {
		s.DB.Close()
		return nil, err
	}
	if version >= LatestSchemaVersion() {
		return s, nil
	}
	instanceID := RandomUUID()
	if err = s.AcquireInstance(ctx, instanceID); err != nil {
		s.DB.Close()
		if errors.Is(err, ErrInstanceActive) {
			return nil, fmt.Errorf("database schema is at version %d and this binary needs %d, which must not be migrated under a running concentrator; stop it or use its binary: %w", version, LatestSchemaVersion(), err)
		}
		return nil, err
	}
	err = s.Migrate(ctx)
	releaseCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if rerr := s.ReleaseInstance(releaseCtx, instanceID); rerr != nil {
		err = errors.Join(err, fmt.Errorf("release instance lease: %w", rerr))
	}
	if err != nil {
		s.DB.Close()
		return nil, err
	}
	return s, nil
}

// LatestSchemaVersion is the schema version this binary migrates to.
func LatestSchemaVersion() int { return len(migrations()) }

// SchemaVersion returns the highest schema version applied to the database,
// or 0 when it has never been migrated.
func (s *Store) SchemaVersion(ctx context.Context) (int, error) {
	var exists bool
	query := "SELECT COUNT(*)>0 FROM sqlite_master WHERE type='table' AND name='schema_migrations'"
	if s.postgres {
		query = "SELECT to_regclass('schema_migrations') IS NOT NULL"
	}
	if err := s.DB.QueryRowContext(ctx, query).Scan(&exists); err != nil {
		return 0, err
	}
	if !exists {
		return 0, nil
	}
	var version sql.NullInt64
	if err := s.DB.QueryRowContext(ctx, "SELECT MAX(version) FROM schema_migrations").Scan(&version); err != nil {
		return 0, err
	}
	return int(version.Int64), nil
}

func (s *Store) AcquireInstance(ctx context.Context, instanceID string) error {
	now := Now()
	result, err := s.Exec(ctx, `INSERT INTO concentrator_instance(id,instance_id,heartbeat_at) VALUES(1,?,?)
		ON CONFLICT(id) DO UPDATE SET instance_id=excluded.instance_id,heartbeat_at=excluded.heartbeat_at
		WHERE concentrator_instance.instance_id=excluded.instance_id OR concentrator_instance.heartbeat_at<?`, instanceID, now, now-30)
	if err != nil {
		return err
	}
	n, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if n != 1 {
		return ErrInstanceActive
	}
	return nil
}

func (s *Store) HeartbeatInstance(ctx context.Context, instanceID string) error {
	result, err := s.Exec(ctx, "UPDATE concentrator_instance SET heartbeat_at=? WHERE id=1 AND instance_id=?", Now(), instanceID)
	if err != nil {
		return err
	}
	n, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if n != 1 {
		return ErrInstanceActive
	}
	return nil
}

func (s *Store) ReleaseInstance(ctx context.Context, instanceID string) error {
	_, err := s.Exec(ctx, "DELETE FROM concentrator_instance WHERE id=1 AND instance_id=?", instanceID)
	return err
}
