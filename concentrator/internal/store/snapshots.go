package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net"
	"regexp"

	"github.com/google/uuid"
)

var ErrStaleEpoch = errors.New("stale router connection epoch or revision")

// ErrInvalidSnapshot wraps every validation failure of a route snapshot.
var ErrInvalidSnapshot = errors.New("invalid route snapshot")

// IBM's SNA Type A names require an alphabetic or national first character.
// https://www.ibm.com/docs/en/personal-communications/15.0.0?topic=l03pk-lu-name
var snaName = regexp.MustCompile(`^[A-Z@#$][A-Z0-9@#$]{0,7}$`)

type RouteExport struct {
	ID, Generation                                   uint64
	Kind, NetID, Name, HostingCPNetID, HostingCPName string
	LUTypes                                          []string
}

// BeginRouterEpoch is called only after router-scoped bearer authentication.
// It fences the previous connection and withdraws that connection's exports.
func (s *Store) BeginRouterEpoch(ctx context.Context, routerID, sourceIP string) (string, error) {
	if sourceIP != "" && net.ParseIP(sourceIP) == nil {
		return "", errors.New("invalid source IP")
	}
	epoch := uuid.NewString()
	now := Now()
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return "", err
	}
	defer tx.Rollback()
	res, err := tx.ExecContext(ctx, s.Q("UPDATE routers SET last_seen_at=?,last_ip=? WHERE id=? AND paused=0"), now, sourceIP, routerID)
	if err != nil {
		return "", err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return "", ErrPaused
	}
	if _, err = tx.ExecContext(ctx, s.Q("INSERT INTO router_epochs(router_id,epoch,revision,connected_at,source_ip) VALUES(?,?,0,?,?) ON CONFLICT(router_id) DO UPDATE SET epoch=excluded.epoch,revision=0,connected_at=excluded.connected_at,source_ip=excluded.source_ip"), routerID, epoch, now, sourceIP); err != nil {
		return "", err
	}
	if _, err = tx.ExecContext(ctx, s.Q("DELETE FROM router_advertisements WHERE router_id=?"), routerID); err != nil {
		return "", err
	}
	return epoch, tx.Commit()
}

// ManagedCPLimits bounds how many permanent managed MAC addresses route
// advertisements can allocate. A CP over either limit is still advertised
// but receives no managed address until an administrator raises the limit.
type ManagedCPLimits struct {
	// PerOwner caps every address row an owner holds, retired ones included,
	// because a retired suffix is never reused.
	PerOwner int
	// PerHour caps new allocations per owner in any rolling hour.
	PerHour int
}

// DefaultManagedCPLimits apply when a limit is zero or negative.
var DefaultManagedCPLimits = ManagedCPLimits{PerOwner: 64, PerHour: 16}

func (l ManagedCPLimits) withDefaults() ManagedCPLimits {
	if l.PerOwner <= 0 {
		l.PerOwner = DefaultManagedCPLimits.PerOwner
	}
	if l.PerHour <= 0 {
		l.PerHour = DefaultManagedCPLimits.PerHour
	}
	return l
}

// ErrManagedCPLimit and ErrManagedCPRate report a CP that was advertised
// without a managed address because its owner reached a limit.
var ErrManagedCPLimit = errors.New("managed CP address limit reached for owner")
var ErrManagedCPRate = errors.New("managed CP address allocation rate exceeded for owner")

// SnapshotResult describes the managed addresses a snapshot allocated.
type SnapshotResult struct {
	// Allocated counts new managed CP addresses.
	Allocated int
	// Skipped lists NETID.CP names left without an address, with the reason.
	Skipped []SkippedManagedCP
}

type SkippedManagedCP struct {
	NetID, Name string
	Err         error
}

// ReplaceRouterSnapshot installs one complete validated export set for the
// current epoch with the default managed CP limits.
func (s *Store) ReplaceRouterSnapshot(ctx context.Context, routerID, epoch string, revision uint64, exports []RouteExport) error {
	_, err := s.ReplaceRouterSnapshotLimited(ctx, routerID, epoch, revision, exports, DefaultManagedCPLimits)
	return err
}

// ReplaceRouterSnapshotLimited installs one complete validated export set for
// the current epoch. Newly advertised CPs receive managed addresses within
// limits; existing addresses, including retired ones, are left unchanged.
func (s *Store) ReplaceRouterSnapshotLimited(ctx context.Context, routerID, epoch string, revision uint64, exports []RouteExport, limits ManagedCPLimits) (SnapshotResult, error) {
	var result SnapshotResult
	limits = limits.withDefaults()
	if _, err := uuid.Parse(epoch); err != nil {
		return result, fmt.Errorf("%w: invalid epoch", ErrInvalidSnapshot)
	}
	if revision == 0 || revision > math.MaxInt64 || len(exports) > 256 {
		return result, fmt.Errorf("%w: invalid snapshot size or revision", ErrInvalidSnapshot)
	}
	ids := make(map[uint64]bool, len(exports))
	resources := make(map[string]bool, len(exports))
	for _, x := range exports {
		if x.ID == 0 || x.ID > math.MaxInt64 || x.Generation == 0 || x.Generation > math.MaxInt64 || !snaName.MatchString(x.NetID) || !snaName.MatchString(x.Name) || (x.Kind != "CP" && x.Kind != "LU") {
			return result, fmt.Errorf("%w: invalid route export", ErrInvalidSnapshot)
		}
		if x.Kind == "CP" && (x.HostingCPNetID != "" || x.HostingCPName != "") {
			return result, fmt.Errorf("%w: CP cannot have hosting CP", ErrInvalidSnapshot)
		}
		if (x.HostingCPNetID == "") != (x.HostingCPName == "") {
			return result, fmt.Errorf("%w: incomplete hosting CP", ErrInvalidSnapshot)
		}
		if x.HostingCPNetID != "" && (!snaName.MatchString(x.HostingCPNetID) || !snaName.MatchString(x.HostingCPName)) {
			return result, fmt.Errorf("%w: invalid hosting CP", ErrInvalidSnapshot)
		}
		if x.Kind == "CP" && len(x.LUTypes) != 0 {
			return result, fmt.Errorf("%w: CP cannot have LU types", ErrInvalidSnapshot)
		}
		seenTypes := map[string]bool{}
		for _, luType := range x.LUTypes {
			if (luType != "LU 0" && luType != "LU 1" && luType != "LU 2" && luType != "LU 3" && luType != "LU 4" && luType != "LU 6.1" && luType != "LU 6.2" && luType != "LU 7") || seenTypes[luType] {
				return result, fmt.Errorf("%w: invalid or duplicate LU type", ErrInvalidSnapshot)
			}
			seenTypes[luType] = true
		}
		resource := x.Kind + ":" + x.NetID + ":" + x.Name
		if ids[x.ID] || resources[resource] {
			return result, fmt.Errorf("%w: duplicate route ID or resource", ErrInvalidSnapshot)
		}
		ids[x.ID] = true
		resources[resource] = true
	}
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return result, err
	}
	defer tx.Rollback()
	var ownerID string
	if err = tx.QueryRowContext(ctx, s.Q("SELECT owner_id FROM routers WHERE id=?"), routerID).Scan(&ownerID); err != nil {
		return result, err
	}
	// Lock the owner, then the router (the order account changes use), so
	// that the owner's managed CP limits are checked one snapshot at a time
	// and a concurrent pause, token rotation or NETID change either runs
	// first and fences this snapshot or runs after it and withdraws it.
	if err = tx.QueryRowContext(ctx, s.Q("SELECT id FROM users WHERE id=?"+s.lockForUpdate(true)), ownerID).Scan(&ownerID); err != nil {
		return result, err
	}
	if err = tx.QueryRowContext(ctx, s.Q("SELECT owner_id FROM routers WHERE id=?"+s.lockForUpdate(true)), routerID).Scan(&ownerID); err != nil {
		return result, err
	}
	res, err := tx.ExecContext(ctx, s.Q("UPDATE router_epochs SET revision=? WHERE router_id=? AND epoch=? AND revision<?"), int64(revision), routerID, epoch, int64(revision))
	if err != nil {
		return result, err
	}
	n, _ := res.RowsAffected()
	if n != 1 {
		return result, ErrStaleEpoch
	}
	if _, err = tx.ExecContext(ctx, s.Q("DELETE FROM router_advertisements WHERE router_id=?"), routerID); err != nil {
		return result, err
	}
	for _, x := range exports {
		luTypes, _ := json.Marshal(x.LUTypes)
		_, err = tx.ExecContext(ctx, s.Q("INSERT INTO router_advertisements(router_id,route_id,generation,epoch,revision,kind,netid,name,hosting_cp_netid,hosting_cp_name,lu_types) VALUES(?,?,?,?,?,?,?,?,?,?,?)"), routerID, int64(x.ID), int64(x.Generation), epoch, int64(revision), x.Kind, x.NetID, x.Name, x.HostingCPNetID, x.HostingCPName, string(luTypes))
		if err != nil {
			return result, fmt.Errorf("insert route export: %w", err)
		}
		if x.Kind == "CP" {
			allocated, err := s.ensureManagedCP(ctx, tx, ownerID, x.NetID, x.Name, limits)
			switch {
			case errors.Is(err, ErrManagedCPLimit), errors.Is(err, ErrManagedCPRate), errors.Is(err, ErrMACPoolExhausted):
				result.Skipped = append(result.Skipped, SkippedManagedCP{NetID: x.NetID, Name: x.Name, Err: err})
			case err != nil:
				return result, fmt.Errorf("allocate managed CP address: %w", err)
			case allocated:
				result.Allocated++
			}
		}
	}
	if err = tx.Commit(); err != nil {
		return SnapshotResult{}, err
	}
	return result, nil
}

// ensureManagedCP makes the concentrator, rather than the user or router,
// responsible for the stable LLC address associated with an advertised CP.
// An existing row is never changed here: a retired address stays retired and
// a disabled one stays disabled. It reports whether it allocated a new row.
// The caller holds the owner's row lock, so the limit counts cannot race.
func (s *Store) ensureManagedCP(ctx context.Context, tx *sql.Tx, ownerID, netid, name string, limits ManagedCPLimits) (bool, error) {
	var id string
	err := tx.QueryRowContext(ctx, s.Q("SELECT id FROM managed_cp_addresses WHERE owner_id=? AND netid=? AND cp_name=?"), ownerID, netid, name).Scan(&id)
	if err == nil {
		return false, nil
	}
	if err != sql.ErrNoRows {
		return false, err
	}
	var held, recent int
	if err = tx.QueryRowContext(ctx, s.Q("SELECT COUNT(*) FROM managed_cp_addresses WHERE owner_id=?"), ownerID).Scan(&held); err != nil {
		return false, err
	}
	if held >= limits.PerOwner {
		return false, ErrManagedCPLimit
	}
	if err = tx.QueryRowContext(ctx, s.Q("SELECT COUNT(*) FROM managed_cp_addresses WHERE owner_id=? AND created_at>?"), ownerID, Now()-3600).Scan(&recent); err != nil {
		return false, err
	}
	if recent >= limits.PerHour {
		return false, ErrManagedCPRate
	}
	var suffix int64
	// The top suffix belongs to the concentrator-owned SNUSNU.SVC CP.
	err = tx.QueryRowContext(ctx, "UPDATE mac_pool_state SET next_suffix=next_suffix+1 WHERE id=1 AND next_suffix<16777215 RETURNING next_suffix-1").Scan(&suffix)
	if err == sql.ErrNoRows {
		return false, ErrMACPoolExhausted
	}
	if err != nil {
		return false, err
	}
	res, err := tx.ExecContext(ctx, s.Q("INSERT INTO managed_cp_addresses(id,owner_id,netid,cp_name,mac_suffix,enabled,created_at) VALUES(?,?,?,?,?,1,?) ON CONFLICT(owner_id,netid,cp_name) DO NOTHING"), uuid.NewString(), ownerID, netid, name, suffix, Now())
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n == 1, nil
}

// EndRouterEpoch withdraws only the named connection's routes.
func (s *Store) EndRouterEpoch(ctx context.Context, routerID, epoch string) error {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	res, err := tx.ExecContext(ctx, s.Q("DELETE FROM router_epochs WHERE router_id=? AND epoch=?"), routerID, epoch)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return nil
	}
	if _, err = tx.ExecContext(ctx, s.Q("DELETE FROM router_advertisements WHERE router_id=?"), routerID); err != nil {
		return err
	}
	return tx.Commit()
}

// ResetLiveState prevents a restarted single-process concentrator from
// displaying stale connections or advertisements as live.
func (s *Store) ResetLiveState(ctx context.Context) error {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err = tx.ExecContext(ctx, "DELETE FROM router_advertisements"); err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, "DELETE FROM router_epochs"); err != nil {
		return err
	}
	return tx.Commit()
}
