package server

import (
	"context"
	"log"
	"math/rand/v2"
	"time"

	"github.com/friedkiwi/snusnu/concentrator/internal/store"
	wire "github.com/friedkiwi/snusnu/concentrator/internal/wire/routesv1"
	"github.com/friedkiwi/snusnu/sna/services/printer/rws"
)

// A 5494 that loses its link starts its sessions again by itself, and IBM i
// resumes printing without an operator. The session controllers do the
// same: from IBM i's STRMOD until it stops the controller, the concentrator
// remembers it (store.PrinterController). Every open resolves the host
// LU's current route, never a cached one. When a remembered controller
// loses all its sessions (the router's connection or IBM i's link dropped,
// or the concentrator restarted), the service starts a new controller that
// opens its SNASVCMG and QRMTWSC sessions toward IBM i (rws Initiate), as
// at power on: after a backoff that doubles up to a few minutes, or sooner
// when a connected router of the owner advertises the host LU again after
// it was seen unadvertised. A route that stayed advertised brings nothing
// forward: a router republishes its snapshot for any change, and an
// attempt that fails on a live route would otherwise be repeated at every
// publish. Attempts start at least printerRecoveryFirst apart. A
// controller IBM i refuses is tried again the same way. Only
// IBM i's ENDMOD (a CNOS reset) is a deliberate stop: the controller is
// forgotten. So is one not active for printerRecoveryExpiry.
const (
	printerRecoveryFirst = 5 * time.Second
	printerRecoveryMax   = 5 * time.Minute
	// printerRecoveryExpiry forgets a controller last active this long ago.
	printerRecoveryExpiry = 7 * 24 * time.Hour
	// printerRecoveryTouch is how often a controller with sessions moves
	// its last active time forward.
	printerRecoveryTouch = time.Hour
	// printerAdvertJitter spreads the attempts a router's (re)advertisement
	// starts, so a reconnect does not open every controller at once.
	printerAdvertJitter = 2 * time.Second
	// printerResumeTimeout ends a resumed controller that has not been
	// established by then; the next attempt follows the backoff.
	printerResumeTimeout = 3 * time.Minute
	printerRecoveryDB    = 10 * time.Second
)

// printerRecovery is a remembered controller's recovery state. s.mu guards
// it. While a controller for its key exists, that controller is the one
// attempt in flight.
type printerRecovery struct {
	hostCP, routerID string
	lastActive       time.Time
	touched          time.Time
	// delay is the backoff after the next failed attempt; zero after a
	// proven conversation (rws.EventProven).
	delay time.Duration
	// next is when to try again; zero while a controller runs.
	next time.Time
	// started is when the last attempt that had a route started.
	started time.Time
	// reachable: a router was last seen advertising the host LU. An
	// advertisement after it was not starts an attempt soon.
	reachable bool
}

// loadRecovery reads the remembered controllers once, from the first
// controller tick: every attempt follows a router's advertisement or the
// first backoff step.
func (s *localPrinterService) loadRecovery(now time.Time) {
	s.mu.Lock()
	loaded := s.recoveryLoaded
	s.recoveryLoaded = true
	s.mu.Unlock()
	if loaded {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), printerRecoveryDB)
	defer cancel()
	records, err := s.hub.a.DB.PrinterControllers(ctx, now.Add(-printerRecoveryExpiry).Unix())
	if err != nil {
		log.Printf("printer controllers: load: %v", err)
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, r := range records {
		key := printerControllerKey{owner: r.OwnerID, host: r.HostLU, controller: r.ControllerLU}
		if s.recovery[key] != nil {
			continue
		}
		s.recovery[key] = &printerRecovery{hostCP: r.HostCP, routerID: r.RouterID, lastActive: time.Unix(r.LastActiveAt, 0),
			next: now.Add(s.jitter(printerRecoveryFirst))}
	}
	if len(records) != 0 {
		log.Printf("printer controllers: %d to resume", len(records))
	}
}

func (s *localPrinterService) jitter(d time.Duration) time.Duration {
	if d <= 0 {
		return 0
	}
	return time.Duration(rand.Int64N(int64(d)))
}

// controllerEvent remembers or forgets ctl after a host event; it runs
// under ctl.mu from within the rws call.
func (s *localPrinterService) controllerEvent(ctl *printerController, event rws.Event) {
	now := s.clock()
	ctx, cancel := context.WithTimeout(context.Background(), printerRecoveryDB)
	defer cancel()
	switch event {
	case rws.EventModeStarted, rws.EventEstablished:
		if event == rws.EventEstablished {
			ctl.established = true
		}
		record := store.PrinterController{OwnerID: ctl.key.owner, HostLU: ctl.key.host, ControllerLU: ctl.key.controller,
			HostCP: ctl.host.NetID + "." + ctl.host.CP, RouterID: ctl.host.RouterID, StartedAt: now.Unix(), LastActiveAt: now.Unix()}
		if err := s.hub.a.DB.RememberPrinterController(ctx, record, maxPrinterControllersPerOwner); err != nil {
			log.Printf("printer controller %s/%s: remember: %v", ctl.key.owner, ctl.key.host, err)
			return
		}
		s.mu.Lock()
		r := s.recovery[ctl.key]
		if r == nil {
			r = &printerRecovery{}
			s.recovery[ctl.key] = r
		}
		r.hostCP, r.routerID, r.lastActive, r.touched, r.next, r.reachable = record.HostCP, record.RouterID, now, now, time.Time{}, true
		s.mu.Unlock()
	case rws.EventProven:
		// Only a conversation that lasted or printed restarts the
		// backoff: IBM i may accept each conversation and end it at once.
		s.mu.Lock()
		if r := s.recovery[ctl.key]; r != nil {
			r.delay = 0
		}
		s.mu.Unlock()
	case rws.EventRefused, rws.EventStopped:
		// IBM i refused the controller (its 5494 controller description
		// is varied off, say), or ended its conversation before it was
		// proven (rws.EventProven). A resumed controller gives up at the first
		// refusal and one IBM i started after its retries; a remembered
		// one is tried again after the backoff, so each attempt costs
		// IBM i one refused conversation at most every few minutes.
		s.mu.Lock()
		remembered := s.recovery[ctl.key] != nil
		s.mu.Unlock()
		if remembered && (event == rws.EventStopped || !ctl.resumedAt.IsZero() && !ctl.established) {
			ctl.giveUp = "refused by IBM i"
		}
	case rws.EventModeReset:
		if err := s.hub.a.DB.ForgetPrinterController(ctx, ctl.key.owner, ctl.key.host, ctl.key.controller); err != nil {
			log.Printf("printer controller %s/%s: forget: %v", ctl.key.owner, ctl.key.host, err)
		}
		s.mu.Lock()
		delete(s.recovery, ctl.key)
		s.mu.Unlock()
		log.Printf("printer controller stopped by IBM i (%s): owner=%s host=%s; it is not resumed until IBM i starts it again", event, ctl.key.owner, ctl.key.host)
	}
}

// touchController moves a remembered controller's last active time
// forward, hourly, while it has sessions; it requires ctl.mu.
func (s *localPrinterService) touchController(ctl *printerController, now time.Time) {
	if len(ctl.sessions) == 0 {
		return
	}
	s.mu.Lock()
	r := s.recovery[ctl.key]
	due := r != nil && now.Sub(r.touched) >= printerRecoveryTouch
	if due {
		r.touched = now
	}
	s.mu.Unlock()
	if !due {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), printerRecoveryDB)
	defer cancel()
	found, err := s.hub.a.DB.TouchPrinterController(ctx, ctl.key.owner, ctl.key.host, ctl.key.controller, now.Unix())
	if err != nil {
		log.Printf("printer controller %s/%s: touch: %v", ctl.key.owner, ctl.key.host, err)
		return
	}
	s.mu.Lock()
	if !found {
		// Forgotten elsewhere (the owner's account was deleted).
		delete(s.recovery, ctl.key)
	} else if r == s.recovery[ctl.key] {
		r.lastActive = now
	}
	s.mu.Unlock()
}

// controllerEnded schedules the next attempt for a remembered controller
// that ended; lost says its sessions were lost. A lost controller's host is
// unreachable only if no router advertises it any more: sessions lost on a
// route that is still advertised (IBM i or its router reset them) wait for
// the backoff, not for the router's next publish. It may be called with
// any lock but s.mu.
func (s *localPrinterService) controllerEnded(key printerControllerKey, lost bool) {
	now := s.clock()
	advertised := true
	if lost {
		s.mu.Lock()
		routerID := ""
		if r := s.recovery[key]; r != nil {
			routerID = r.routerID
		}
		s.mu.Unlock()
		_, advertised = s.hub.printerHostRoute(key, routerID, nil)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.recovery[key]
	if r == nil {
		return
	}
	if !advertised {
		r.reachable = false
	}
	s.backoffLocked(r, now)
	log.Printf("printer controller %s/%s: resuming in %s", key.owner, key.host, r.next.Sub(now).Round(time.Second))
}

// backoffLocked schedules r's next attempt and doubles its delay.
func (s *localPrinterService) backoffLocked(r *printerRecovery, now time.Time) {
	if r.delay == 0 {
		r.delay = printerRecoveryFirst
	}
	r.next = now.Add(r.delay + s.jitter(r.delay/4))
	r.delay = min(2*r.delay, printerRecoveryMax)
}

// routesPublished starts, soon, the attempts of remembered controllers
// whose host LU router c now advertises again after it was unadvertised,
// and notes the hosts no router advertises any more.
func (s *localPrinterService) routesPublished(c *routerSession) {
	if c == nil || c.local {
		return
	}
	now := s.clock()
	owner := c.routerSnapshot().OwnerID
	var keys []printerControllerKey
	s.mu.Lock()
	for key := range s.recovery {
		if key.owner == owner && s.controllers[key] == nil {
			keys = append(keys, key)
		}
	}
	s.mu.Unlock()
	for _, key := range keys {
		if _, ok := s.hub.printerHostRoute(key, "", c); !ok {
			// Withdrawn here; another router may still advertise it.
			if _, ok := s.hub.printerHostRoute(key, "", nil); !ok {
				s.mu.Lock()
				if r := s.recovery[key]; r != nil {
					r.reachable = false
				}
				s.mu.Unlock()
			}
			continue
		}
		s.mu.Lock()
		if r := s.recovery[key]; r != nil && !r.reachable && s.controllers[key] == nil {
			r.reachable = true
			next := now.Add(s.jitter(printerAdvertJitter))
			if floor := r.started.Add(printerRecoveryFirst); next.Before(floor) {
				next = floor
			}
			if r.next.IsZero() || next.Before(r.next) {
				r.next = next
			}
		}
		s.mu.Unlock()
	}
}

// recoverControllers runs due attempts: a new controller initiates its
// sessions toward the host's current route, or, with no route, the next
// attempt is scheduled. A controller IBM i started again before the
// attempt was due is the attempt's controller (see resume). Remembered
// controllers that expired are forgotten.
func (s *localPrinterService) recoverControllers(now time.Time) {
	type due struct {
		key printerControllerKey
		r   *printerRecovery
	}
	var attempts []due
	var expired []printerControllerKey
	s.mu.Lock()
	for key, r := range s.recovery {
		switch {
		case r.next.IsZero() || now.Before(r.next):
		case s.controllers[key] == nil && now.Sub(r.lastActive) >= printerRecoveryExpiry:
			delete(s.recovery, key)
			delete(s.limits, key)
			expired = append(expired, key)
		default:
			if limit := s.limits[key]; limit != nil {
				// Two lost conversations within IBM i's recovery
				// interval: a third would post CPA58D1.
				if until := limit.HoldUntil(now); !until.IsZero() {
					r.next = until
					log.Printf("printer controller %s/%s: lost twice within %s; resuming in %s, after IBM i's recovery interval (QCMNRCYLMT)",
						key.owner, key.host, rws.RecoveryLimitInterval, until.Sub(now).Round(time.Second))
					continue
				}
			}
			r.next = time.Time{}
			attempts = append(attempts, due{key, r})
		}
	}
	s.mu.Unlock()
	for _, key := range expired {
		ctx, cancel := context.WithTimeout(context.Background(), printerRecoveryDB)
		if err := s.hub.a.DB.ForgetPrinterController(ctx, key.owner, key.host, key.controller); err != nil {
			log.Printf("printer controller %s/%s: forget: %v", key.owner, key.host, err)
		}
		cancel()
		log.Printf("printer controller %s/%s: not active for %s; forgotten", key.owner, key.host, printerRecoveryExpiry)
	}
	for _, a := range attempts {
		s.mu.Lock()
		routerID := a.r.routerID
		s.mu.Unlock()
		target, ok := s.hub.printerHostRoute(a.key, routerID, nil)
		if !ok {
			s.mu.Lock()
			if s.recovery[a.key] == a.r {
				a.r.reachable = false
				s.backoffLocked(a.r, now)
			}
			s.mu.Unlock()
			s.hub.a.debugSNA("printer controller=%s/%s no route to resume on", a.key.owner, a.key.host)
			continue
		}
		s.mu.Lock()
		a.r.started = now
		s.mu.Unlock()
		s.resume(a.key, target)
	}
}

// printerHostTarget is a live route toward a controller's host LU.
type printerHostTarget struct {
	ref  *wire.RouteReference
	peer LocalPeer
}

// printerHostRoute finds a live LU 6.2 route to key's host LU from a
// current router of key's owner within its NETID: only, if only is set,
// otherwise preferring routerID.
func (h *routerHub) printerHostRoute(key printerControllerKey, routerID string, only *routerSession) (printerHostTarget, bool) {
	var found printerHostTarget
	ok := false
	check := func(session *routerSession) bool {
		if session == nil || session.local || session.closed.Load() || !h.current(session) {
			return false
		}
		session.mu.Lock()
		defer session.mu.Unlock()
		if session.router.OwnerID != key.owner || session.snapshot == nil {
			return false
		}
		for _, route := range session.snapshot.Routes {
			unit := route.GetLogicalUnit()
			if unit.GetLu() == nil || unit.GetHostingCp() == nil || unit.Lu.Netid != session.allowedNetID || unit.HostingCp.Netid != session.allowedNetID ||
				unit.Lu.Netid+"."+unit.Lu.Name != key.host || !sourceLUSupports62(route) {
				continue
			}
			found = printerHostTarget{
				ref:  &wire.RouteReference{RouterId: uuidBytes(session.router.ID), Epoch: uuidBytes(session.epoch), RouteId: route.Id, RouteGeneration: route.Generation},
				peer: LocalPeer{RouterID: session.router.ID, OwnerID: session.router.OwnerID, NetID: unit.Lu.Netid, CP: unit.HostingCp.Name, LU: unit.Lu.Name},
			}
			ok = true
			return true
		}
		return false
	}
	if only != nil {
		check(only)
		return found, ok
	}
	if check(h.session(routerID)) {
		return found, true
	}
	h.clients.Range(func(_, value any) bool {
		return !check(value.(*routerSession))
	})
	return found, ok
}

// resume starts a new controller for key that initiates its sessions
// toward target.
func (s *localPrinterService) resume(key printerControllerKey, target printerHostTarget) {
	ctl, reason := s.controllerFor(key, target.peer)
	if ctl == nil {
		s.hub.a.debugSNA("printer controller=%s/%s cannot resume: %s", key.owner, key.host, reason)
		s.controllerEnded(key, false)
		return
	}
	ctl.mu.Lock()
	defer ctl.mu.Unlock()
	// IBM i may have got there first. Its STRMOD (a host SNASVCMG session)
	// leads to the controller's sessions by itself. Its device BIND does
	// not: after a lost link IBM i binds the device session again while
	// its mode stays started, and a controller with only that session
	// would never open its SNASVCMG and QRMTWSC sessions. The resume
	// starts them on the same controller, as a 5494 does at power on.
	if ctl.ended || !ctl.controller.CanInitiate() {
		return
	}
	ctl.host, ctl.hostRoute = target.peer, target.ref
	if len(ctl.sessions) == 0 {
		// A controller already serving IBM i's device session is not
		// ended for a refusal or a slow start, which would end that
		// session too; it retries like one IBM i started.
		ctl.resumedAt = s.clock()
	}
	log.Printf("printer controller resuming: owner=%s host=%s via %s.%s router=%s", key.owner, key.host, target.peer.NetID, target.peer.CP, target.peer.RouterID)
	outs, err := ctl.controller.Initiate()
	if err != nil {
		s.endController(ctl, "initiate: "+err.Error())
		return
	}
	ctl.dispatch(outs)
	s.checkLost(ctl)
}

// checkLost ends a controller whose sessions are all gone after a loss: a
// circuit that ended without its UNBIND exchange or an open that could not
// be made. Its host is unreachable; a remembered controller is resumed
// later by a new one. It requires ctl.mu.
func (s *localPrinterService) checkLost(ctl *printerController) {
	if ctl.ended || len(ctl.sessions) != 0 {
		return
	}
	ctl.lost = true
	s.endController(ctl, "all sessions lost")
}
