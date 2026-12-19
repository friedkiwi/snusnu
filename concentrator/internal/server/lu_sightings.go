package server

import (
	"context"
	"fmt"
	"log"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/friedkiwi/snusnu/concentrator/internal/store"
	wire "github.com/friedkiwi/snusnu/concentrator/internal/wire/routesv1"
	"github.com/friedkiwi/snusnu/sna/appn"
)

// LUs seen behind a member's network node. A router publishes an LU it
// learns from a BIND its node sends as an LU 6.2 route hosted by the
// node's CP; behind a network node guest that LU sits behind the network
// node. The concentrator keeps such LUs listed while it sees them:
//
//   - A Locate SNUSNU.SVC sends through the network node's CP-CP sessions
//     answers Found, and the Found passes cpClient.trusted. SVC tells the
//     router hosting the network node (LuSighting), which learns the LU or
//     refreshes its sighting, and records the Found in lu_sightings.
//   - A session circuit with such an LU at one end is bound (positive
//     BIND response): recorded in lu_sightings; the router saw the BIND.
//   - The network-node-lus task searches the network node, every hour,
//     for each LU its router publishes behind it.
//
// The router withdraws a learned LU after luSightingExpiry without a
// sighting; the task deletes lu_sightings rows as old.

const (
	// luSightingExpiry is how long an LU stays listed without a sighting;
	// the routers use the same period.
	luSightingExpiry = 7 * 24 * time.Hour
	// luRefreshPerNN bounds the searches per network node per run, and
	// luRefreshSpacing spaces them.
	luRefreshPerNN   = 64
	luRefreshSpacing = 250 * time.Millisecond
	// luRefreshParallel bounds the network nodes searched at once.
	luRefreshParallel = 4
	// luSightingThrottle spaces the writes of sightings from bound
	// sessions of one LU.
	luSightingThrottle = 10 * time.Minute
	// luSightingWrite bounds one write.
	luSightingWrite = 10 * time.Second
)

// sightingThrottle remembers when each LU's last bound-session sighting
// was written. Its zero value is ready.
type sightingThrottle struct {
	mu   sync.Mutex
	last map[string]time.Time
}

// allow reports whether key may be written at now, and if so notes it.
func (t *sightingThrottle) allow(key string, now time.Time) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.last == nil {
		t.last = make(map[string]time.Time)
	}
	if at, ok := t.last[key]; ok && now.Sub(at) < luSightingThrottle {
		return false
	}
	if len(t.last) >= 4096 {
		for k, at := range t.last {
			if now.Sub(at) >= luSightingThrottle {
				delete(t.last, k)
			}
		}
	}
	t.last[key] = now
	return true
}

// recordLUSighting writes a sighting without blocking the caller, which
// may hold circuit or owner locks. A Found (verified) is always written;
// a bound session at most once per luSightingThrottle per LU.
func (a *App) recordLUSighting(x store.LUSighting, verified bool) {
	if a == nil || a.DB == nil {
		return
	}
	if !verified && !a.sightings.allow(x.OwnerID+"/"+x.RouterID+"/"+x.NetID+"."+x.Name, time.Now()) {
		return
	}
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), luSightingWrite)
		defer cancel()
		if err := a.DB.RecordLUSighting(ctx, x, verified); err != nil {
			log.Printf("record sighting of %s.%s behind %s: %v", x.NetID, x.Name, x.NetworkNode, err)
		}
	}()
}

// sighted handles a trusted Found for target from c's network node: the
// router hosting the network node gets LuSighting, and lu_sightings the
// Found. Call it with c's owner locked. The network node's own CP is no
// LU behind it.
func (s *appnService) sighted(c *cpClient, target string, r *appn.Reply) {
	lu, ok := registeredName(appn.Resource{Type: appn.ResourceLU, Name: target}, c.guest.NetID)
	if !ok || lu == c.nnCP {
		return
	}
	owner := qualify(r.OwnerCP(), c.guest.NetID)
	if rs := s.hub.session(c.guest.RouterID); rs != nil && !rs.local && !rs.closed.Load() &&
		(c.guestRoute == nil || string(c.guestRoute.Epoch) == string(uuidBytes(rs.epoch))) {
		sighting := &wire.LuSighting{RecipientEpoch: uuidBytes(rs.epoch), HostingCp: wireName(c.nnCP), Lu: wireName(lu), OwningCp: wireName(owner)}
		if !s.hub.send(rs, &wire.WsEnvelope{Body: &wire.WsEnvelope_LuSighting{LuSighting: sighting}}, "", 0) {
			c.logf("sighting of %s not sent to router %s", lu, rs.router.ID)
		}
	}
	netID, name, _ := strings.Cut(lu, ".")
	s.hub.a.recordLUSighting(store.LUSighting{OwnerID: c.guest.OwnerID, RouterID: c.guest.RouterID, NetID: netID, Name: name,
		NetworkNode: c.nnCP, OwningCP: owner}, true)
}

// sessionBound records the ends of session circuit c, whose BIND was
// just accepted, that are LUs behind a network node guest. It requires
// c.mu.
func (h *routerHub) sessionBound(c *wsCircuit) {
	if h.a == nil {
		return
	}
	for _, end := range []struct {
		rs   *routerSession
		peer LocalPeer
		host string
	}{{c.source, c.sourcePeer, c.sourceHost}, {c.target, c.targetPeer, c.targetHost}} {
		if end.rs == nil || end.rs.local || end.host == "" || end.peer.LU == "" || end.peer.LU == end.peer.CP ||
			!h.networkNodeHosts(end.rs)[end.host] {
			continue
		}
		h.a.recordLUSighting(store.LUSighting{OwnerID: end.rs.router.OwnerID, RouterID: end.rs.router.ID, NetID: end.peer.NetID,
			Name: end.peer.LU, NetworkNode: end.host}, false)
	}
}

// networkNodeHosts lists the CPs (NETID.CP) router session rs publishes as
// network nodes, in its owner's NETID.
func (h *routerHub) networkNodeHosts(rs *routerSession) map[string]bool {
	out := map[string]bool{}
	rs.mu.Lock()
	defer rs.mu.Unlock()
	if rs.snapshot == nil {
		return out
	}
	for _, route := range rs.snapshot.Routes {
		if cp := route.GetControlPoint(); cp != nil && route.NetworkNode && cp.Netid == rs.allowedNetID {
			out[cp.Netid+"."+cp.Name] = true
		}
	}
	return out
}

// lusBehind lists the LUs router session rs publishes as hosted by the
// network node nnCP, other than nnCP itself.
func (h *routerHub) lusBehind(rs *routerSession, nnCP string) []string {
	seen := map[string]bool{}
	rs.mu.Lock()
	if rs.snapshot != nil {
		for _, route := range rs.snapshot.Routes {
			unit := route.GetLogicalUnit()
			if !sourceLUValid(rs, route) || routeHost(route) != nnCP {
				continue
			}
			if lu := unit.Lu.Netid + "." + unit.Lu.Name; lu != nnCP {
				seen[lu] = true
			}
		}
	}
	rs.mu.Unlock()
	out := make([]string, 0, len(seen))
	for lu := range seen {
		out = append(out, lu)
	}
	sort.Strings(out)
	return out
}

// clientUp reports whether SVC's CP-CP sessions with ownerID's network
// node nnCP are up.
func (s *appnService) clientUp(ownerID, nnCP string) bool {
	o := s.client(ownerID, nnCP)
	if o == nil {
		return false
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	c, _ := o.k.machine.(*cpClient)
	return !o.k.ended && c != nil && c.capsDone && !c.unbound
}

// behindTarget is one network node the network-node-lus task searches,
// with the LUs its router publishes behind it.
type behindTarget struct {
	nn       appnDestination
	routerID string
	lus      []string
}

// behindTargets lists the network node guests whose CP-CP sessions with
// SVC are up, each once.
func (s *appnService) behindTargets() []behindTarget {
	var out []behindTarget
	seen := map[string]bool{}
	for _, g := range s.networkNodeGuests() {
		nnCP := g.peer.NetID + "." + g.peer.CP
		key := g.peer.OwnerID + "/" + nnCP
		if seen[key] || !s.clientUp(g.peer.OwnerID, nnCP) {
			continue
		}
		seen[key] = true
		lus := s.hub.lusBehind(g.rs, nnCP)
		if len(lus) == 0 {
			continue
		}
		out = append(out, behindTarget{nn: appnDestination{ownerCP: nnCP, ref: g.ref, peer: g.peer, viaNetworkNode: true},
			routerID: g.rs.router.ID, lus: lus})
	}
	return out
}

// locateWait searches the network node nn for lu as SVC and waits for the
// reply, or for ctx to end.
func (s *appnService) locateWait(ctx context.Context, nn appnDestination, lu string) (*appn.Reply, error) {
	type result struct {
		r   *appn.Reply
		err error
	}
	ch := make(chan result, 1)
	s.locateBehind(nn, lu, appnServerCP, func(r *appn.Reply, err error) { ch <- result{r, err} })
	select {
	case res := <-ch:
		return res.r, res.err
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// networkNodeLUsTask searches each network node guest for the LUs its
// router publishes behind it, the longest unverified first, at most
// luRefreshPerNN each. A Found is a sighting (cpClient.reply); an LU not
// found is left to the router's expiry. It also deletes sightings older
// than luSightingExpiry.
func (a *App) networkNodeLUsTask(ctx context.Context) (string, error) {
	pruned, err := a.DB.CleanupLUSightings(ctx, store.Now()-int64(luSightingExpiry/time.Second))
	if err != nil {
		return "", err
	}
	if a.appn == nil {
		return fmt.Sprintf("The local SNA services are not running. Removed %d old sightings.", pruned), nil
	}
	sightings, err := a.DB.LUSightings(ctx)
	if err != nil {
		return "", err
	}
	verifiedAt := map[string]int64{}
	for _, x := range sightings {
		verifiedAt[x.RouterID+"/"+x.NetID+"."+x.Name] = x.LastVerifiedAt
	}
	targets := a.appn.behindTargets()
	var mu sync.Mutex
	var searched, found, missing, skipped int
	sem := make(chan struct{}, luRefreshParallel)
	var wg sync.WaitGroup
	for _, t := range targets {
		lus := t.lus
		sort.SliceStable(lus, func(i, j int) bool {
			return verifiedAt[t.routerID+"/"+lus[i]] < verifiedAt[t.routerID+"/"+lus[j]]
		})
		if len(lus) > luRefreshPerNN {
			mu.Lock()
			skipped += len(lus) - luRefreshPerNN
			mu.Unlock()
			lus = lus[:luRefreshPerNN]
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
			case <-ctx.Done():
				return
			}
			defer func() { <-sem }()
			for i, lu := range lus {
				if i > 0 {
					select {
					case <-time.After(luRefreshSpacing):
					case <-ctx.Done():
						return
					}
				}
				r, err := a.appn.locateWait(ctx, t.nn, lu)
				mu.Lock()
				switch {
				case err != nil:
					// The CP-CP sessions ended, or no reply: stop here.
					skipped += len(lus) - i
				case r != nil && r.Found:
					searched++
					found++
				default:
					searched++
					missing++
				}
				mu.Unlock()
				if err != nil {
					log.Printf("network-node-lus: network node %s: %v", t.nn.ownerCP, err)
					return
				}
			}
		}()
	}
	wg.Wait()
	return fmt.Sprintf("Searched %d network nodes for %d LUs: %d found, %d not found, %d not searched. Removed %d old sightings.",
		len(targets), searched, found, missing, skipped, pruned), ctx.Err()
}

// markBehind marks the LU entries that routers publish as hosted by a
// network node guest's CP (the LU is not the CP) with the network node and
// their last sighting, and drops those entries for a viewer blocked by or
// blocking their owner.
func (a *App) markBehind(ctx context.Context, viewerID string, exports []store.Export) ([]store.Export, error) {
	hosts := map[string]map[string]bool{} // router ID: network node CPs
	for _, rs := range a.hub.sessions() {
		if rs.local || rs.closed.Load() || !a.hub.current(rs) {
			continue
		}
		if nn := a.hub.networkNodeHosts(rs); len(nn) != 0 {
			hosts[rs.router.ID] = nn
		}
	}
	if len(hosts) == 0 {
		return exports, nil
	}
	sightings, err := a.DB.LUSightings(ctx)
	if err != nil {
		return nil, err
	}
	byName := map[string]store.LUSighting{}
	for _, x := range sightings {
		byName[x.RouterID+"/"+x.NetID+"."+x.Name] = x
	}
	blocked, err := a.blockedWith(ctx, viewerID)
	if err != nil {
		return nil, err
	}
	out := exports[:0]
	for _, e := range exports {
		host := e.HostingCPNetID + "." + e.HostingCPName
		if e.Kind == "LU" && e.HostingCPName != "" && e.Name != e.HostingCPName && hosts[e.RouterID][host] {
			if blocked(e.OwnerID) {
				continue
			}
			mark := store.LUSighting{NetworkNode: host}
			if x, ok := byName[e.RouterID+"/"+e.NetID+"."+e.Name]; ok {
				mark.OwningCP, mark.LastSeenAt, mark.LastVerifiedAt = x.OwningCP, x.LastSeenAt, x.LastVerifiedAt
			}
			e.Behind = &mark
		}
		out = append(out, e)
	}
	return out, nil
}

// blockedWith returns whether an owner and viewerID block each other,
// from the loaded policy (with denials awaiting a reload), or from the
// database before the first policy load.
func (a *App) blockedWith(ctx context.Context, viewerID string) (func(ownerID string) bool, error) {
	if policy := a.hub.policy.Load(); policy != nil {
		return func(ownerID string) bool {
			return ownerID != viewerID && a.hub.ownersBlocked(policy, viewerID, ownerID)
		}, nil
	}
	rows, err := a.DB.Query(ctx, "SELECT owner_id,blocked_user_id FROM user_blocks WHERE owner_id=? OR blocked_user_id=?", viewerID, viewerID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	set := map[string]bool{}
	for rows.Next() {
		var owner, blocked string
		if err = rows.Scan(&owner, &blocked); err != nil {
			return nil, err
		}
		set[owner], set[blocked] = true, true
	}
	if err = rows.Err(); err != nil {
		return nil, err
	}
	delete(set, viewerID)
	return func(ownerID string) bool { return set[ownerID] }, nil
}
