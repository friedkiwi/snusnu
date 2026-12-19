package store

import (
	"context"
	"database/sql"
	"errors"
)

// schemaV23 adds the results of the concentrator's node probes: whether a
// control point answered on its LAN (reach_*), and the outcome of APING
// to an LU, with the system type APINGD reported (aping_*).
var schemaV23 = []string{
	`CREATE TABLE node_status (owner_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE, netid TEXT NOT NULL, name TEXT NOT NULL,
		reach TEXT NOT NULL DEFAULT '', reach_checked_at BIGINT NOT NULL DEFAULT 0, reach_changed_at BIGINT NOT NULL DEFAULT 0, reach_rtt_us BIGINT NOT NULL DEFAULT 0,
		aping_checked_at BIGINT NOT NULL DEFAULT 0, aping_ok_at BIGINT NOT NULL DEFAULT 0, aping_ok INTEGER NOT NULL DEFAULT 0,
		system_type TEXT NOT NULL DEFAULT '', aping_ms BIGINT NOT NULL DEFAULT 0, aping_error TEXT NOT NULL DEFAULT '',
		PRIMARY KEY(owner_id,netid,name))`,
}

// schemaV24 records when an APING last reached the partner at all: a
// system that refuses the session or has no APINGD is still up.
var schemaV24 = []string{
	`ALTER TABLE node_status ADD COLUMN aping_reached_at BIGINT NOT NULL DEFAULT 0`,
}

// Reachability values of a control point (NodeStatus.Reach).
const (
	ReachLink     = "link"     // an LLC2 link to the node was connected
	ReachAnswered = "answered" // the node answered an LLC TEST command
	ReachNoAnswer = "none"     // no link and no answer
)

// NodeName names a control point or LU of an owner.
type NodeName struct{ OwnerID, NetID, Name string }

// NodeStatus is the stored probe state of one name.
type NodeStatus struct {
	Reach                          string
	ReachCheckedAt, ReachChangedAt int64
	ReachRTTMicros                 int64
	APINGCheckedAt, APINGOKAt      int64
	APINGOK                        bool
	// APINGReachedAt is when an APING last got any answer from the
	// partner, a refusal included.
	APINGReachedAt int64
	SystemType     string
	APINGMillis    int64
	APINGError     string
}

// Up reports a positive reachability result.
func (s NodeStatus) Up() bool { return s.Reach == ReachLink || s.Reach == ReachAnswered }

// RecordNodeReach stores a reachability result; reach_changed_at moves
// only when the value changes.
func (s *Store) RecordNodeReach(ctx context.Context, n NodeName, reach string, rttMicros int64) error {
	if reach != ReachLink && reach != ReachAnswered && reach != ReachNoAnswer {
		return errors.New("invalid reachability")
	}
	now := Now()
	_, err := s.Exec(ctx, `INSERT INTO node_status(owner_id,netid,name,reach,reach_checked_at,reach_changed_at,reach_rtt_us) VALUES(?,?,?,?,?,?,?)
		ON CONFLICT(owner_id,netid,name) DO UPDATE SET
		reach_changed_at=CASE WHEN node_status.reach=excluded.reach THEN node_status.reach_changed_at ELSE excluded.reach_changed_at END,
		reach=excluded.reach,reach_checked_at=excluded.reach_checked_at,reach_rtt_us=excluded.reach_rtt_us`,
		n.OwnerID, n.NetID, n.Name, reach, now, now, rttMicros)
	return err
}

// RecordNodeAPING stores the outcome of an APING: ok when APINGD
// answered, reached when the partner answered at all. A failure keeps the
// last system type reported.
func (s *Store) RecordNodeAPING(ctx context.Context, n NodeName, ok, reached bool, systemType string, millis int64, errText string) error {
	now := Now()
	okAt, okFlag, reachedAt := int64(0), 0, int64(0)
	if ok {
		okAt, okFlag, errText, reached = now, 1, "", true
	}
	if reached {
		reachedAt = now
	}
	if len(errText) > 200 {
		errText = errText[:200]
	}
	_, err := s.Exec(ctx, `INSERT INTO node_status(owner_id,netid,name,aping_checked_at,aping_ok_at,aping_ok,system_type,aping_ms,aping_error,aping_reached_at) VALUES(?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(owner_id,netid,name) DO UPDATE SET
		aping_checked_at=excluded.aping_checked_at,
		aping_reached_at=CASE WHEN excluded.aping_reached_at<>0 THEN excluded.aping_reached_at ELSE node_status.aping_reached_at END,
		aping_ok_at=CASE WHEN excluded.aping_ok=1 THEN excluded.aping_ok_at ELSE node_status.aping_ok_at END,
		aping_ok=excluded.aping_ok,
		system_type=CASE WHEN excluded.aping_ok=1 THEN excluded.system_type ELSE node_status.system_type END,
		aping_ms=excluded.aping_ms,aping_error=excluded.aping_error`,
		n.OwnerID, n.NetID, n.Name, now, okAt, okFlag, systemType, millis, errText, reachedAt)
	return err
}

// apingNotApplicable is the APING error text of a name APING does not
// apply to (NodeStatus.APINGNotApplicable).
const apingNotApplicable = "not applicable"

// APINGNotApplicable reports a name APING does not apply to: an LU of a
// native-only node, such as a System/36, which runs no APINGD.
func (s NodeStatus) APINGNotApplicable() bool {
	return s.APINGCheckedAt != 0 && !s.APINGOK && s.APINGError == apingNotApplicable
}

// RecordNodeAPINGNotApplicable records that APING does not apply to n. It
// keeps when n last answered and the system type it last reported.
func (s *Store) RecordNodeAPINGNotApplicable(ctx context.Context, n NodeName) error {
	return s.RecordNodeAPING(ctx, n, false, false, "", 0, apingNotApplicable)
}

// NodeStatus returns the stored state of one name; a name never probed
// gives the zero value.
func (s *Store) NodeStatus(ctx context.Context, n NodeName) (NodeStatus, error) {
	var st NodeStatus
	var ok int
	err := s.Row(ctx, `SELECT reach,reach_checked_at,reach_changed_at,reach_rtt_us,aping_checked_at,aping_ok_at,aping_ok,system_type,aping_ms,aping_error,aping_reached_at
		FROM node_status WHERE owner_id=? AND netid=? AND name=?`, n.OwnerID, n.NetID, n.Name).
		Scan(&st.Reach, &st.ReachCheckedAt, &st.ReachChangedAt, &st.ReachRTTMicros, &st.APINGCheckedAt, &st.APINGOKAt, &ok, &st.SystemType, &st.APINGMillis, &st.APINGError, &st.APINGReachedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return NodeStatus{}, nil
	}
	st.APINGOK = ok != 0
	return st, err
}

// CleanupNodeStatus deletes the state of names not probed since before.
func (s *Store) CleanupNodeStatus(ctx context.Context, before int64) (int64, error) {
	res, err := s.Exec(ctx, "DELETE FROM node_status WHERE reach_checked_at<? AND aping_checked_at<?", before, before)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}
