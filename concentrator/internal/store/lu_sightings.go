package store

import (
	"context"
	"errors"
)

// schemaV27 adds the LUs the concentrator saw behind members' network
// nodes: a Found from a Locate SNUSNU.SVC sent through the network node,
// or a session bound with an LU its router publishes as hosted by the
// network node's CP. nn_cp is the network node (NETID.CP), owning_cp the
// LU's owning CP from the last Found, empty when only bound sessions
// saw it. It is a table of its own, so older binaries ignore it.
var schemaV27 = []string{
	`CREATE TABLE lu_sightings (owner_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE, router_id TEXT NOT NULL REFERENCES routers(id) ON DELETE CASCADE,
		netid TEXT NOT NULL, name TEXT NOT NULL, nn_cp TEXT NOT NULL, owning_cp TEXT NOT NULL DEFAULT '',
		last_seen_at BIGINT NOT NULL, last_verified_at BIGINT NOT NULL DEFAULT 0,
		PRIMARY KEY(owner_id,router_id,netid,name))`,
}

// LUSighting is the last sighting of an LU behind a network node.
type LUSighting struct {
	OwnerID, RouterID string `json:"-"`
	NetID, Name       string `json:"-"`
	// NetworkNode is the network node the LU is behind, NETID.CP.
	NetworkNode string
	// OwningCP is the LU's owning CP from the last Found, NETID.CP; empty
	// when no Locate found the LU yet.
	OwningCP string
	// LastSeenAt is the last sighting of either kind, LastVerifiedAt the
	// last Found; zero when unknown.
	LastSeenAt, LastVerifiedAt int64
}

// RecordLUSighting stores a sighting of x's LU now. verified marks a Found,
// which also sets the owning CP. A router that is gone or not x's owner's
// records nothing.
func (s *Store) RecordLUSighting(ctx context.Context, x LUSighting, verified bool) error {
	if x.OwnerID == "" || x.RouterID == "" || !snaName.MatchString(x.NetID) || !snaName.MatchString(x.Name) || x.NetworkNode == "" {
		return errors.New("invalid LU sighting")
	}
	now := Now()
	verifiedAt := int64(0)
	owningCP := ""
	if verified {
		verifiedAt, owningCP = now, x.OwningCP
	}
	_, err := s.Exec(ctx, `INSERT INTO lu_sightings(owner_id,router_id,netid,name,nn_cp,owning_cp,last_seen_at,last_verified_at)
		SELECT owner_id,id,?,?,?,?,?,? FROM routers WHERE id=? AND owner_id=?
		ON CONFLICT(owner_id,router_id,netid,name) DO UPDATE SET
		nn_cp=excluded.nn_cp,last_seen_at=excluded.last_seen_at,
		owning_cp=CASE WHEN excluded.last_verified_at<>0 THEN excluded.owning_cp ELSE lu_sightings.owning_cp END,
		last_verified_at=CASE WHEN excluded.last_verified_at<>0 THEN excluded.last_verified_at ELSE lu_sightings.last_verified_at END`,
		x.NetID, x.Name, x.NetworkNode, owningCP, now, verifiedAt, x.RouterID, x.OwnerID)
	return err
}

// LUSightings lists every stored sighting.
func (s *Store) LUSightings(ctx context.Context) ([]LUSighting, error) {
	rows, err := s.Query(ctx, "SELECT owner_id,router_id,netid,name,nn_cp,owning_cp,last_seen_at,last_verified_at FROM lu_sightings")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []LUSighting
	for rows.Next() {
		var x LUSighting
		if err = rows.Scan(&x.OwnerID, &x.RouterID, &x.NetID, &x.Name, &x.NetworkNode, &x.OwningCP, &x.LastSeenAt, &x.LastVerifiedAt); err != nil {
			return nil, err
		}
		out = append(out, x)
	}
	return out, rows.Err()
}

// CleanupLUSightings deletes the sightings older than before.
func (s *Store) CleanupLUSightings(ctx context.Context, before int64) (int64, error) {
	res, err := s.Exec(ctx, "DELETE FROM lu_sightings WHERE last_seen_at<?", before)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}
