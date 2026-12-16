package server

import (
	"encoding/hex"
	"strings"
	"time"

	"github.com/friedkiwi/snusnu/sna/appn"
	"github.com/friedkiwi/snusnu/sna/lu62"
)

// A network node guest that searches SVC for an LU behind another
// member's network node gets SVC as the LU's end node (EndNodeFound): its
// route ends at SVC. SVC keeps the route on that it found, from the far
// network node's reply, under the search's FQPCID, which the session's
// BIND carries again (SV40-0128 2.1.3). At BIND time SVC swaps that route
// in, as the border node on the DLU side of a peripheral connection does
// with the RSCV it cached by PCID (SV40-0128 3.2.8.2.1). A BIND with no
// entry gets a new search first (the blind BIND case).

// sessionRouteTTL bounds how long a route waits for its BIND. Retention
// is not architected; a BIND may never come (SV40-0128 3.2.8.2.1,
// footnote 22).
const sessionRouteTTL = 2 * time.Minute

// maxSessionRoutes bounds the cache; the oldest entry makes room.
const maxSessionRoutes = 256

// sessionRoute is the route SVC found for one search of a network node
// guest.
type sessionRoute struct {
	ownerID  string // the origin network node's owner
	originCP string // the origin network node
	lu       string // the searched LU
	dest     appnDestination
	via      []appn.TG // SVC's TG to the far network node, then its hops
	expires  time.Time
}

// putSessionRoute keeps r under fqpcid.
func (s *appnService) putSessionRoute(fqpcid []byte, r sessionRoute) {
	if len(fqpcid) == 0 {
		return
	}
	now := time.Now()
	r.expires = now.Add(sessionRouteTTL)
	key := hex.EncodeToString(fqpcid)
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.sessionRoutes == nil {
		s.sessionRoutes = make(map[string]sessionRoute)
	}
	for k, e := range s.sessionRoutes {
		if now.After(e.expires) {
			delete(s.sessionRoutes, k)
		}
	}
	if _, ok := s.sessionRoutes[key]; !ok && len(s.sessionRoutes) >= maxSessionRoutes {
		oldest := ""
		for k, e := range s.sessionRoutes {
			if oldest == "" || e.expires.Before(s.sessionRoutes[oldest].expires) {
				oldest = k
			}
		}
		delete(s.sessionRoutes, oldest)
	}
	s.sessionRoutes[key] = r
}

// takeSessionRoute removes and returns the live route kept under fqpcid
// for a BIND from originCP of ownerID to lu.
func (s *appnService) takeSessionRoute(fqpcid []byte, ownerID, originCP, lu string) (sessionRoute, bool) {
	key := hex.EncodeToString(fqpcid)
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := s.sessionRoutes[key]
	if !ok || r.ownerID != ownerID || r.originCP != originCP || r.lu != lu {
		return sessionRoute{}, false
	}
	delete(s.sessionRoutes, key)
	return r, !time.Now().After(r.expires)
}

// sessionRouteCount is the number of routes kept, expired ones included.
func (s *appnService) sessionRouteCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.sessionRoutes)
}

// routeForBind takes the route kept for a BIND from a network node guest
// origin to lu: by the BIND's FQPCID, the search's.
func (s *appnService) routeForBind(origin LocalPeer, lu string, bind lu62.Unit) (sessionRoute, bool) {
	fq, err := lu62.RequestFQPCID(appnPIU(bind))
	if err != nil || len(fq) < 2 {
		return sessionRoute{}, false
	}
	return s.takeSessionRoute(fq[2:], origin.OwnerID, origin.NetID+"."+origin.CP, lu)
}

// searchAgainFor finds the network node to search again for lu when a
// network node guest origin binds to it with no route kept: the origin's
// route ends at SVC (SVC answered as the LU's end node), and lu is in
// another member's network node's NETID.
func (s *appnService) searchAgainFor(origin LocalPeer, lu string, bind lu62.Unit) (appnDestination, bool) {
	originCP := origin.NetID + "." + origin.CP
	if s.client(origin.OwnerID, originCP) == nil || strings.HasPrefix(lu, origin.NetID+".") {
		return appnDestination{}, false
	}
	if ends, err := lu62.RSCVEndsHere(bind); err != nil || !ends {
		return appnDestination{}, false
	}
	nn, ok := s.networkNodeFor(origin.OwnerID, lu)
	if !ok || nn.ownerCP == originCP {
		return appnDestination{}, false
	}
	return nn, true
}
