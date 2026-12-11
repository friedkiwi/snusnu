package store

import "context"

// PrinterController is a 5494 controller of the printer service that IBM i
// started (STRMOD) and has not stopped. The concentrator resumes its
// sessions after a lost link or a restart. HostLU and ControllerLU are
// network-qualified (NETID.NAME); HostCP and RouterID are where the host
// was last reached and only guide the next attempt.
type PrinterController struct {
	OwnerID, HostLU, ControllerLU string
	HostCP, RouterID              string
	StartedAt, LastActiveAt       int64
}

// schemaV19 remembers the printer service's active 5494 controllers.
var schemaV19 = []string{
	`CREATE TABLE printer_controllers (owner_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE, host_lu TEXT NOT NULL, controller_lu TEXT NOT NULL, host_cp TEXT NOT NULL, router_id TEXT NOT NULL, started_at BIGINT NOT NULL, last_active_at BIGINT NOT NULL, PRIMARY KEY(owner_id,host_lu,controller_lu))`,
}

// RememberPrinterController records c, or updates its host CP, router and
// last active time; StartedAt is kept from the first record. An owner keeps
// at most maxPerOwner controllers: the least recently active others are
// forgotten.
func (s *Store) RememberPrinterController(ctx context.Context, c PrinterController, maxPerOwner int) error {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err = tx.ExecContext(ctx, s.Q(`INSERT INTO printer_controllers(owner_id,host_lu,controller_lu,host_cp,router_id,started_at,last_active_at) VALUES(?,?,?,?,?,?,?)
		ON CONFLICT(owner_id,host_lu,controller_lu) DO UPDATE SET host_cp=excluded.host_cp,router_id=excluded.router_id,last_active_at=excluded.last_active_at`),
		c.OwnerID, c.HostLU, c.ControllerLU, c.HostCP, c.RouterID, c.StartedAt, c.LastActiveAt); err != nil {
		return err
	}
	rows, err := tx.QueryContext(ctx, s.Q(`SELECT host_lu,controller_lu FROM printer_controllers WHERE owner_id=? ORDER BY last_active_at DESC,host_lu,controller_lu`), c.OwnerID)
	if err != nil {
		return err
	}
	var extra [][2]string
	for n := 0; rows.Next(); n++ {
		var host, controller string
		if err = rows.Scan(&host, &controller); err != nil {
			rows.Close()
			return err
		}
		if n >= maxPerOwner && (host != c.HostLU || controller != c.ControllerLU) {
			extra = append(extra, [2]string{host, controller})
		}
	}
	if err = rows.Close(); err != nil {
		return err
	}
	if err = rows.Err(); err != nil {
		return err
	}
	for _, key := range extra {
		if _, err = tx.ExecContext(ctx, s.Q(`DELETE FROM printer_controllers WHERE owner_id=? AND host_lu=? AND controller_lu=?`), c.OwnerID, key[0], key[1]); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// TouchPrinterController moves a remembered controller's last active time
// forward; it reports false when the controller is not remembered.
func (s *Store) TouchPrinterController(ctx context.Context, ownerID, hostLU, controllerLU string, at int64) (bool, error) {
	res, err := s.Exec(ctx, `UPDATE printer_controllers SET last_active_at=? WHERE owner_id=? AND host_lu=? AND controller_lu=?`, at, ownerID, hostLU, controllerLU)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

// ForgetPrinterController removes a remembered controller.
func (s *Store) ForgetPrinterController(ctx context.Context, ownerID, hostLU, controllerLU string) error {
	_, err := s.Exec(ctx, `DELETE FROM printer_controllers WHERE owner_id=? AND host_lu=? AND controller_lu=?`, ownerID, hostLU, controllerLU)
	return err
}

// PrinterControllers returns the remembered controllers last active at or
// after since, most recently active first, and forgets the others.
func (s *Store) PrinterControllers(ctx context.Context, since int64) ([]PrinterController, error) {
	if _, err := s.Exec(ctx, `DELETE FROM printer_controllers WHERE last_active_at<?`, since); err != nil {
		return nil, err
	}
	rows, err := s.Query(ctx, `SELECT owner_id,host_lu,controller_lu,host_cp,router_id,started_at,last_active_at FROM printer_controllers ORDER BY last_active_at DESC,owner_id,host_lu,controller_lu`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []PrinterController
	for rows.Next() {
		var c PrinterController
		if err := rows.Scan(&c.OwnerID, &c.HostLU, &c.ControllerLU, &c.HostCP, &c.RouterID, &c.StartedAt, &c.LastActiveAt); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}
