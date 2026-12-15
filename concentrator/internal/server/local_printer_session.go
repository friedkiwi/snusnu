package server

import (
	"fmt"
	"log"
	"sync"
	"time"

	wire "github.com/friedkiwi/snusnu/concentrator/internal/wire/routesv1"
	"github.com/friedkiwi/snusnu/sna/lu62"
	"github.com/friedkiwi/snusnu/sna/services/printer/rws"
	"google.golang.org/protobuf/proto"
)

// The 5494 controller also runs over CIRCUIT_PROFILE_SESSION_V1 circuits:
// one LU-LU session per circuit, carried by a circuitCarrier
// (local_session_carrier.go). IBM i binds its SNASVCMG and QRMTWSC device
// sessions; the controller opens its own SNASVCMG and QRMTWSC controller
// sessions back to the same LU through the hub
// (localServiceRegistry.openSession). All sessions between one owner's
// IBM i LU and the controller LU share one rws.SessionController, which
// grants IBM i's pacing windows itself.
const (
	// printerSessionAllowance is the receive window of a session circuit,
	// in reduced-unit bytes: well above one pacing window of 1536-byte RUs.
	printerSessionAllowance = 64 << 10
	// maxPrinterControllers bounds the session controllers kept, and
	// maxPrinterControllersPerOwner those of one owner (one per IBM i LU).
	maxPrinterControllers         = 64
	maxPrinterControllersPerOwner = 4
	// printerControllerIdle is how long a controller with no circuits is
	// kept. A retrying controller opens a circuit at least every 20 s; one
	// stopped after refusals is dropped, and IBM i's next STRMOD starts a
	// fresh one.
	printerControllerIdle = 10 * time.Minute
)

// printerControllerKey identifies one 5494 controller: the authenticated
// owner, IBM i's LU (NETID.LU of the source route) and the controller LU.
type printerControllerKey struct {
	owner, host, controller string
}

// printerController is one SessionController and the carrier of its
// session circuits. mu guards everything below it, the carrier included;
// the service's mu may be taken while holding it, never the other way
// round.
type printerController struct {
	mu sync.Mutex
	// The carrier's sessions and ended are the controller's.
	*circuitCarrier
	key        printerControllerKey
	controller *rws.SessionController
	spool      *printerCircuitSpool
	// host is the authenticated end of the latest circuit IBM i opened, and
	// hostRoute its LU route: the only target of the controller's opens.
	host      LocalPeer
	hostRoute *wire.RouteReference
	idleSince time.Time
	// resumedAt: the service started this controller to resume a lost one
	// (local_printer_recovery.go); established: IBM i accepted its
	// controller conversation; lost: it ended because its sessions were.
	resumedAt   time.Time
	established bool
	lost        bool
	// giveUp, when set, ends the controller at the next tick, and a
	// remembered one is resumed after the backoff: IBM i refused it.
	giveUp string
}

// sessionOpen accepts a SESSION_V1 circuit that IBM i's router opened for
// one session to SNUSNU.SVC or SNUSNU.PRINTER.
func (s *localPrinterService) sessionOpen(open *wire.IncomingOpen, source LocalPeer) {
	s.takeSession(open, source, false)
}

// adoptSession takes a session circuit to SVC that the SVC dispatcher
// accepted (with printerSessionAllowance) and identified by its BIND; a
// circuit it cannot take is reset.
func (s *localPrinterService) adoptSession(open *wire.IncomingOpen, source LocalPeer) {
	s.takeSession(open, source, true)
}

func (s *localPrinterService) takeSession(open *wire.IncomingOpen, source LocalPeer, adopted bool) {
	id, ok := uuidString(open.CircuitId)
	reject := func(reason wire.OpenFailure) {
		if adopted {
			if ok {
				s.hub.resetCircuit(id, wire.ResetReason_RESET_REASON_PROTOCOL)
			}
			return
		}
		_ = s.hub.decision(s.hub.local, &wire.OpenDecision{CircuitId: open.CircuitId, Reason: reason})
	}
	if !ok || !source.SNAPeer().Valid() || source.RouterID == "" || source.OwnerID == "" || open.SourceRoute == nil {
		reject(wire.OpenFailure_OPEN_FAILURE_FORBIDDEN)
		return
	}
	key := printerControllerKey{owner: source.OwnerID, host: source.NetID + "." + source.LU, controller: printerControllerLU}
	for {
		ctl, reason := s.controllerFor(key, source)
		if ctl == nil {
			reject(reason)
			return
		}
		ctl.mu.Lock()
		if ctl.ended {
			ctl.mu.Unlock()
			continue
		}
		ctl.host, ctl.hostRoute = source, proto.Clone(open.SourceRoute).(*wire.RouteReference)
		ctl.idleSince = time.Time{}
		accepted := false
		if adopted {
			accepted = ctl.adoptPartner(open, id)
		} else {
			accepted = ctl.acceptPartner(open, id)
		}
		session := lu62.Session{Initiator: lu62.PartnerInitiated, Number: ctl.nextPartner}
		ctl.mu.Unlock()
		if accepted {
			log.Printf("printer session circuit open: circuit=%s owner=%s host=%s.%s/%s session=%s", id, source.OwnerID, source.NetID, source.CP, source.LU, session)
		}
		return
	}
}

// controllerFor returns the controller for key, creating it within the
// caps, or the reason to refuse the circuit.
func (s *localPrinterService) controllerFor(key printerControllerKey, source LocalPeer) (*printerController, wire.OpenFailure) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.circuits)+len(s.sessionCircuits)+len(s.sessionOpens) >= maxPrinterCircuits {
		return nil, wire.OpenFailure_OPEN_FAILURE_BUSY
	}
	if ctl := s.controllers[key]; ctl != nil {
		return ctl, 0
	}
	owned := 0
	for k := range s.controllers {
		if k.owner == key.owner {
			owned++
		}
	}
	if len(s.controllers) >= maxPrinterControllers || owned >= maxPrinterControllersPerOwner {
		return nil, wire.OpenFailure_OPEN_FAILURE_BUSY
	}
	name := key.owner + "/" + key.host
	spool := &printerCircuitSpool{a: s.hub.a, source: source}
	ctl := &printerController{}
	limit := s.limits[key]
	if limit == nil {
		limit = new(rws.HostRecoveryLimit)
		s.limits[key] = limit
	}
	random := s.rand
	if s.newRand != nil {
		random = s.newRand()
	}
	controller, err := rws.NewSessionController(rws.Config{
		ControllerLU: key.controller, ManagementLUs: []string{printerServiceLU},
		HostLU: key.host, Spool: spool, Rand: random, Now: s.now,
		Logf: func(format string, args ...any) {
			s.hub.a.debugSNA("printer controller=%s "+format, append([]any{name}, args...)...)
		},
		Notef: func(format string, args ...any) {
			log.Printf("printer controller %s: "+format, append([]any{name}, args...)...)
		},
		OnEvent:       func(event rws.Event) { s.controllerEvent(ctl, event) },
		RecoveryLimit: limit,
	})
	if err != nil {
		return nil, wire.OpenFailure_OPEN_FAILURE_FORBIDDEN
	}
	spool.device = controller.DeviceName()
	ctl.key, ctl.controller, ctl.spool = key, controller, spool
	ctl.circuitCarrier = s.newControllerCarrier(ctl)
	s.controllers[key] = ctl
	log.Printf("printer controller started: owner=%s host=%s controller=%s", key.owner, key.host, key.controller)
	return ctl, 0
}

// newControllerCarrier carries ctl's sessions, keeping the service's maps
// from circuit and request IDs to ctl in step with it.
func (s *localPrinterService) newControllerCarrier(ctl *printerController) *circuitCarrier {
	k := newCircuitCarrier(s.hub, ctl.controller, "printer controller "+ctl.key.owner+"/"+ctl.key.host)
	k.now = s.clock
	k.openCircuit = func(o lu62.Output) (uint64, error) { return s.openControllerSession(ctl, o) }
	k.track = func(c *carrierCircuit) {
		s.mu.Lock()
		if c.id != "" {
			s.sessionCircuits[c.id] = ctl
		} else if c.requestID != 0 {
			s.sessionOpens[c.requestID] = ctl
		}
		s.mu.Unlock()
	}
	k.untrack = func(c *carrierCircuit) {
		s.mu.Lock()
		if c.id != "" && s.sessionCircuits[c.id] == ctl {
			delete(s.sessionCircuits, c.id)
		}
		if c.id == "" && c.requestID != 0 && s.sessionOpens[c.requestID] == ctl {
			delete(s.sessionOpens, c.requestID)
		}
		s.mu.Unlock()
	}
	k.onLoss = func() { s.checkLost(ctl) }
	k.fail = func(why string) { s.controllerFinished(ctl, why) }
	k.debugf = func(format string, args ...any) { s.debugController(ctl, format, args...) }
	return k
}

// sessionOpenResult answers the hub's result for an open the controller
// asked for.
func (s *localPrinterService) sessionOpenResult(result *wire.OpenResult) {
	s.mu.Lock()
	ctl := s.sessionOpens[result.RequestId]
	delete(s.sessionOpens, result.RequestId)
	s.mu.Unlock()
	if ctl == nil {
		if id, valid := uuidString(result.CircuitId); result.Accepted && valid {
			s.hub.resetCircuit(id, wire.ResetReason_RESET_REASON_PROTOCOL)
		}
		return
	}
	ctl.mu.Lock()
	defer ctl.mu.Unlock()
	ctl.openResult(result)
}

// sessionEnvelope handles one message for a session circuit of ctl.
func (s *localPrinterService) sessionEnvelope(ctl *printerController, id string, envelope *wire.WsEnvelope) {
	ctl.mu.Lock()
	defer ctl.mu.Unlock()
	if c := ctl.circuit(id); c != nil {
		ctl.envelope(c, envelope)
	}
}

// openControllerSession asks for the circuit of a session the controller
// opens toward IBM i: the same owner's LU route that its own sessions came
// from. The carrier holds the BIND until the open result.
func (s *localPrinterService) openControllerSession(ctl *printerController, o rws.Output) (uint64, error) {
	if o.Open.PartnerLU != ctl.key.host || o.Open.LocalLU != ctl.key.controller {
		return 0, fmt.Errorf("open %s->%s outside this controller", o.Open.LocalLU, o.Open.PartnerLU)
	}
	// Resolve the host's current route for every open: a router that
	// reconnected has a new epoch, and the route it advertised before is
	// gone.
	target, ok := s.hub.printerHostRoute(ctl.key, ctl.host.RouterID, nil)
	if !ok {
		return 0, fmt.Errorf("no route to %s is advertised", ctl.key.host)
	}
	ctl.host, ctl.hostRoute = target.peer, target.ref
	routeID := s.hub.localServices.routeIDFor("SVC")
	// The service lock covers the request and its registration, so its
	// result cannot be handled before the request ID is known.
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.circuits)+len(s.sessionCircuits)+len(s.sessionOpens) >= maxPrinterCircuits {
		return 0, fmt.Errorf("printer circuit limit reached")
	}
	requestID, err := s.hub.localServices.openSession(routeID, ctl.hostRoute, ctl.host, printerSessionAllowance)
	if err != nil {
		return 0, err
	}
	s.sessionOpens[requestID] = ctl
	ctl.idleSince = time.Time{}
	s.hub.a.debugSNA("printer controller=%s/%s open %s mode %s request=%d", ctl.key.owner, ctl.key.host, o.Session, o.Open.Mode, requestID)
	return requestID, nil
}

// endController tears a controller down: it failed, or it was idle. Its
// partial file is discarded and its circuits are reset.
func (s *localPrinterService) endController(ctl *printerController, why string) {
	ctl.end(why)
}

// controllerFinished ends a controller whose carrier has reset its
// circuits.
func (s *localPrinterService) controllerFinished(ctl *printerController, why string) {
	ctl.controller.Close()
	s.mu.Lock()
	if s.controllers[ctl.key] == ctl {
		delete(s.controllers, ctl.key)
	}
	s.mu.Unlock()
	log.Printf("printer controller ended: owner=%s host=%s: %s (files=%d)", ctl.key.owner, ctl.key.host, why, ctl.controller.Files())
	s.controllerEnded(ctl.key, ctl.lost)
}

// tickControllers runs the controllers' timers, closes circuits whose
// UNBIND went unanswered, and ends controllers idle without circuits.
func (s *localPrinterService) tickControllers() {
	s.mu.Lock()
	controllers := make([]*printerController, 0, len(s.controllers))
	for _, ctl := range s.controllers {
		controllers = append(controllers, ctl)
	}
	s.mu.Unlock()
	now := s.clock()
	s.loadRecovery(now)
	for _, ctl := range controllers {
		if !ctl.mu.TryLock() {
			continue
		}
		if !ctl.ended {
			s.tickController(ctl, now)
		}
		ctl.mu.Unlock()
	}
	s.recoverControllers(now)
}

func (s *localPrinterService) tickController(ctl *printerController, now time.Time) {
	ctl.tick()
	if ctl.ended {
		return
	}
	if ctl.giveUp != "" {
		s.endController(ctl, ctl.giveUp)
		return
	}
	if !ctl.resumedAt.IsZero() && !ctl.established && now.Sub(ctl.resumedAt) >= printerResumeTimeout {
		ctl.lost = true
		s.endController(ctl, "not established after resuming")
		return
	}
	s.touchController(ctl, now)
	switch {
	case len(ctl.sessions) != 0:
		ctl.idleSince = time.Time{}
	case ctl.idleSince.IsZero():
		ctl.idleSince = now
	case now.Sub(ctl.idleSince) >= printerControllerIdle:
		s.endController(ctl, "idle without sessions")
	}
}

func (s *localPrinterService) clock() time.Time {
	if s.now != nil {
		return s.now()
	}
	return time.Now()
}

func (s *localPrinterService) debugController(ctl *printerController, format string, args ...any) {
	s.hub.a.debugSNA("printer controller=%s/%s "+format, append([]any{ctl.key.owner, ctl.key.host}, args...)...)
}
