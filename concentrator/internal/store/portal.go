package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net"
	"strings"
)

type Export struct {
	RouterID, RouterName, OwnerID, OwnerUsername, Kind, NetID, Name, HostingCPNetID, HostingCPName string
	RouteID, Generation, Revision                                                                  int64
	ManagedMAC, ADPTADR                                                                            string
	LUTypes                                                                                        []string
	// Description is the owner's description of the CP, or of an LU's
	// hosting CP.
	Description string
	// Guest is the owner's guest sign-on for the CP, or for an LU's
	// hosting CP; an empty user profile means none.
	Guest GuestAccount
	// Status is the probe state: reachability of the CP (an LU's hosting
	// CP), and the APING outcome of the name itself.
	Status NodeStatus
	// Behind is set for an LU its router publishes as hosted by a
	// network node's CP (the LU is not the CP): the network node it was
	// seen behind, with the last sighting when one is stored.
	Behind *LUSighting `json:",omitempty"`
}

func (s *Store) ListRouters(ctx context.Context, ownerID string) ([]Router, error) {
	q := "SELECT " + routerColumns + ",CASE WHEN EXISTS(SELECT 1 FROM router_epochs e WHERE e.router_id=routers.id) THEN 1 ELSE 0 END FROM routers"
	args := []any{}
	if ownerID != "" {
		q += " WHERE owner_id=?"
		args = append(args, ownerID)
	}
	q += " ORDER BY created_at DESC"
	rows, err := s.Query(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var items []Router
	for rows.Next() {
		var r Router
		var paused, connected int
		if err = rows.Scan(&r.ID, &r.OwnerID, &r.DisplayName, &paused, &r.CreatedAt, &r.LastSeenAt, &r.LastIP, &connected); err != nil {
			return nil, err
		}
		r.Paused = paused != 0
		r.Connected = connected != 0
		items = append(items, r)
	}
	return items, rows.Err()
}
func (s *Store) ListExports(ctx context.Context, ownerID string) ([]Export, error) {
	return s.listExports(ctx, ownerID, "")
}
func (s *Store) listExports(ctx context.Context, ownerID, routerID string) ([]Export, error) {
	q := "SELECT e.router_id,r.display_name,r.owner_id,u.username,e.kind,e.netid,e.name,e.hosting_cp_netid,e.hosting_cp_name,e.route_id,e.generation,e.revision,COALESCE(m.mac_suffix,0),e.lu_types,COALESCE(d.description,''),COALESCE(g.user_profile,''),COALESCE(g.password,''),COALESCE(cs.reach,''),COALESCE(cs.reach_checked_at,0),COALESCE(cs.reach_changed_at,0),COALESCE(cs.reach_rtt_us,0),COALESCE(ns.aping_checked_at,0),COALESCE(ns.aping_ok_at,0),COALESCE(ns.aping_ok,0),COALESCE(ns.system_type,''),COALESCE(ns.aping_ms,0),COALESCE(ns.aping_error,''),COALESCE(ns.aping_reached_at,0) FROM router_advertisements e JOIN routers r ON r.id=e.router_id JOIN users u ON u.id=r.owner_id LEFT JOIN managed_cp_addresses m ON m.owner_id=r.owner_id AND ((e.kind='CP' AND m.netid=e.netid AND m.cp_name=e.name) OR (e.kind='LU' AND m.netid=e.hosting_cp_netid AND m.cp_name=e.hosting_cp_name)) AND m.enabled=1 AND m.retired_at=0 LEFT JOIN node_descriptions d ON d.owner_id=r.owner_id AND ((e.kind='CP' AND d.netid=e.netid AND d.cp_name=e.name) OR (e.kind='LU' AND d.netid=e.hosting_cp_netid AND d.cp_name=e.hosting_cp_name)) LEFT JOIN node_guest_accounts g ON g.owner_id=r.owner_id AND ((e.kind='CP' AND g.netid=e.netid AND g.cp_name=e.name) OR (e.kind='LU' AND g.netid=e.hosting_cp_netid AND g.cp_name=e.hosting_cp_name)) LEFT JOIN node_status cs ON cs.owner_id=r.owner_id AND ((e.kind='CP' AND cs.netid=e.netid AND cs.name=e.name) OR (e.kind='LU' AND cs.netid=e.hosting_cp_netid AND cs.name=e.hosting_cp_name)) LEFT JOIN node_status ns ON ns.owner_id=r.owner_id AND ns.netid=e.netid AND ns.name=e.name WHERE r.paused=0"
	args := []any{}
	if ownerID != "" {
		q += " AND r.owner_id=?"
		args = append(args, ownerID)
	}
	if routerID != "" {
		q += " AND r.id=?"
		args = append(args, routerID)
	}
	q += " ORDER BY e.netid,e.name,e.kind,r.display_name"
	rows, err := s.Query(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var items []Export
	for rows.Next() {
		var x Export
		var suffix int64
		var luTypes string
		var apingOK int
		st := &x.Status
		if err = rows.Scan(&x.RouterID, &x.RouterName, &x.OwnerID, &x.OwnerUsername, &x.Kind, &x.NetID, &x.Name, &x.HostingCPNetID, &x.HostingCPName, &x.RouteID, &x.Generation, &x.Revision, &suffix, &luTypes, &x.Description, &x.Guest.UserProfile, &x.Guest.Password,
			&st.Reach, &st.ReachCheckedAt, &st.ReachChangedAt, &st.ReachRTTMicros, &st.APINGCheckedAt, &st.APINGOKAt, &apingOK, &st.SystemType, &st.APINGMillis, &st.APINGError, &st.APINGReachedAt); err != nil {
			return nil, err
		}
		st.APINGOK = apingOK != 0
		if err = json.Unmarshal([]byte(luTypes), &x.LUTypes); err != nil {
			return nil, err
		}
		if suffix != 0 {
			cp := ManagedCP{Suffix: suffix}
			x.ManagedMAC = cp.MACColon()
			x.ADPTADR = cp.ADPTADR()
		}
		items = append(items, x)
	}
	return items, rows.Err()
}
func (s *Store) ListRouterExports(ctx context.Context, routerID string) ([]Export, error) {
	return s.listExports(ctx, "", routerID)
}
func (s *Store) SetBlock(ctx context.Context, ownerID, blockedID string, blocked bool) error {
	if ownerID == blockedID {
		return errors.New("cannot block yourself")
	}
	if blocked {
		_, err := s.Exec(ctx, "INSERT INTO user_blocks(owner_id,blocked_user_id,created_at) VALUES(?,?,?) ON CONFLICT(owner_id,blocked_user_id) DO NOTHING", ownerID, blockedID, Now())
		return err
	}
	_, err := s.Exec(ctx, "DELETE FROM user_blocks WHERE owner_id=? AND blocked_user_id=?", ownerID, blockedID)
	return err
}
func (s *Store) IsBlocked(ctx context.Context, ownerID, blockedID string) (bool, error) {
	var count int
	err := s.Row(ctx, "SELECT COUNT(*) FROM user_blocks WHERE owner_id=? AND blocked_user_id=?", ownerID, blockedID).Scan(&count)
	return count > 0, err
}

// BlockEntry is one block. The email fields are for the administrator view
// only; a user's own blocklist shows BlockedName, the blocked user's public
// name, because their email address may be private.
type BlockEntry struct {
	OwnerID, OwnerEmail, BlockedID, BlockedEmail string
	BlockedName                                  string
	CreatedAt                                    int64
	OwnerHasPicture, BlockedHasPicture           bool
}

func (s *Store) ListBlocks(ctx context.Context, ownerID string) ([]BlockEntry, error) {
	query := "SELECT b.owner_id,o.email,b.blocked_user_id,u.email,u.username,u.first_name,u.last_name,b.created_at,CASE WHEN o.picture IS NULL THEN 0 ELSE 1 END,CASE WHEN u.picture IS NULL THEN 0 ELSE 1 END FROM user_blocks b JOIN users o ON o.id=b.owner_id JOIN users u ON u.id=b.blocked_user_id"
	args := []any{}
	if ownerID != "" {
		query += " WHERE b.owner_id=?"
		args = append(args, ownerID)
	}
	query += " ORDER BY o.email,u.username,b.created_at,u.id"
	rows, err := s.Query(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var items []BlockEntry
	for rows.Next() {
		var item BlockEntry
		var username, first, last string
		var ownerPicture, blockedPicture int
		if err := rows.Scan(&item.OwnerID, &item.OwnerEmail, &item.BlockedID, &item.BlockedEmail, &username, &first, &last, &item.CreatedAt, &ownerPicture, &blockedPicture); err != nil {
			return nil, err
		}
		item.OwnerHasPicture, item.BlockedHasPicture = ownerPicture != 0, blockedPicture != 0
		item.BlockedName = PublicName(username, first, last)
		items = append(items, item)
	}
	return items, rows.Err()
}

type LogEntry struct {
	ID, RouterID, OwnerID, PeerUserID, Direction, Level, EventType, NetID, NodeName, SourceIP, Summary, DetailsJSON string
	OccurredAt                                                                                                      int64
	// Display names filled in by searches: the router's name and the
	// owner's and peer's usernames, or their NETID when they have none.
	RouterName, OwnerName, PeerName string
}

// userLabelSQL is a user's display label for column prefix p: the
// username, or the NETID when no username is set.
func userLabelSQL(p string) string {
	return "COALESCE(NULLIF(" + p + ".username,'')," + p + ".netid,'')"
}

// UserLabels returns the display label of each listed user that exists.
func (s *Store) UserLabels(ctx context.Context, ids []string) (map[string]string, error) {
	out := map[string]string{}
	if len(ids) == 0 {
		return out, nil
	}
	seen := map[string]bool{}
	args := []any{}
	for _, id := range ids {
		if id != "" && !seen[id] {
			seen[id] = true
			args = append(args, id)
		}
	}
	if len(args) == 0 {
		return out, nil
	}
	rows, err := s.Query(ctx, "SELECT u.id,"+userLabelSQL("u")+" FROM users u WHERE u.id IN (?"+strings.Repeat(",?", len(args)-1)+")", args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var id, label string
		if err = rows.Scan(&id, &label); err != nil {
			return nil, err
		}
		out[id] = label
	}
	return out, rows.Err()
}

var ErrLogTargetGone = errors.New("router log target no longer exists")

func (s *Store) AppendRouterLog(ctx context.Context, x LogEntry) error {
	if x.Direction != "inbound" && x.Direction != "outbound" && x.Direction != "system" {
		return errors.New("invalid log direction")
	}
	if x.Level != "info" && x.Level != "warning" && x.Level != "error" {
		return errors.New("invalid log level")
	}
	if len(x.Summary) > 2000 || len(x.DetailsJSON) > 8192 || len(x.EventType) > 80 || len(x.SourceIP) > 64 {
		return errors.New("log entry too large")
	}
	if x.SourceIP != "" && net.ParseIP(x.SourceIP) == nil {
		return errors.New("invalid source IP")
	}
	if x.DetailsJSON != "" && !json.Valid([]byte(x.DetailsJSON)) {
		return errors.New("invalid decoded JSON")
	}
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var ownerID string
	if err = tx.QueryRowContext(ctx, s.Q("SELECT owner_id FROM routers WHERE id=?"), x.RouterID).Scan(&ownerID); errors.Is(err, sql.ErrNoRows) {
		return ErrLogTargetGone
	} else if err != nil {
		return err
	}
	if x.OwnerID != "" && x.OwnerID != ownerID {
		return errors.New("log owner mismatch")
	}
	var peer any
	if x.PeerUserID != "" {
		var exists int
		if err = tx.QueryRowContext(ctx, s.Q("SELECT 1 FROM users WHERE id=?"), x.PeerUserID).Scan(&exists); err == nil {
			peer = x.PeerUserID
		} else if !errors.Is(err, sql.ErrNoRows) {
			return err
		}
	}
	_, err = tx.ExecContext(ctx, s.Q("INSERT INTO router_logs(id,router_id,owner_id,peer_user_id,direction,level,event_type,netid,node_name,source_ip,summary,details_json,occurred_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)"), RandomUUID(), x.RouterID, ownerID, peer, x.Direction, x.Level, x.EventType, x.NetID, x.NodeName, x.SourceIP, x.Summary, x.DetailsJSON, Now())
	if err != nil {
		return err
	}
	return tx.Commit()
}
func (s *Store) SearchRouterLogs(ctx context.Context, routerID, q string) ([]LogEntry, error) {
	return s.searchLogs(ctx, "l.router_id=?", []any{routerID}, q)
}
func (s *Store) SearchInboundFlows(ctx context.Context, ownerID, q string) ([]LogEntry, error) {
	return s.searchLogs(ctx, "l.owner_id=? AND l.direction='inbound' AND l.peer_user_id IS NOT NULL AND l.peer_user_id<>l.owner_id", []any{ownerID}, q)
}
func (s *Store) SearchFlows(ctx context.Context, ownerID, q string) ([]LogEntry, error) {
	filter := "l.direction IN ('inbound','outbound') AND l.peer_user_id IS NOT NULL"
	args := []any{}
	if ownerID != "" {
		filter += " AND l.owner_id=?"
		args = append(args, ownerID)
	}
	return s.searchLogs(ctx, filter, args, q)
}
func (s *Store) searchLogs(ctx context.Context, filter string, args []any, q string) ([]LogEntry, error) {
	query := "SELECT l.id,l.router_id,l.owner_id,COALESCE(l.peer_user_id,''),l.direction,l.level,l.event_type,l.netid,l.node_name,l.source_ip,l.summary,l.details_json,l.occurred_at,COALESCE(r.display_name,'')," + userLabelSQL("o") + "," + userLabelSQL("p") + " FROM router_logs l LEFT JOIN routers r ON r.id=l.router_id LEFT JOIN users o ON o.id=l.owner_id LEFT JOIN users p ON p.id=l.peer_user_id WHERE " + filter
	if q = strings.TrimSpace(q); q != "" {
		if len(q) > 100 {
			q = q[:100]
		}
		like := " LIKE LOWER(?)" + LikeEscape
		query += " AND (LOWER(l.summary)" + like + " OR LOWER(l.event_type)" + like + " OR LOWER(l.source_ip)" + like + " OR LOWER(l.netid)" + like + " OR LOWER(l.node_name)" + like + " OR LOWER(l.details_json)" + like + ")"
		for range 6 {
			args = append(args, LikeContains(q))
		}
	}
	query += " ORDER BY l.occurred_at DESC,l.id DESC LIMIT 100"
	rows, err := s.Query(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var items []LogEntry
	for rows.Next() {
		var x LogEntry
		if err = rows.Scan(&x.ID, &x.RouterID, &x.OwnerID, &x.PeerUserID, &x.Direction, &x.Level, &x.EventType, &x.NetID, &x.NodeName, &x.SourceIP, &x.Summary, &x.DetailsJSON, &x.OccurredAt, &x.RouterName, &x.OwnerName, &x.PeerName); err != nil {
			return nil, err
		}
		items = append(items, x)
	}
	return items, rows.Err()
}
