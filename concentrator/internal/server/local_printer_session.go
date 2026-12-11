package server

import (
	"fmt"
	"log"
	"sync"
	"time"

	wire "github.com/friedkiwi/snusnu/concentrator/internal/wire/routesv1"
	"github.com/friedkiwi/snusnu/sna/services/printer/rws"
	"google.golang.org/protobuf/proto"
)

// The 5494 controller also runs over CIRCUIT_PROFILE_SESSION_V1 circuits:
// one LU-LU session per circuit, as a session carrier delivers them. IBM i
// binds its SNASVCMG and QRMTWSC device sessions; the controller opens its
// own SNASVCMG and QRMTWSC controller sessions back to the same LU through
// the hub (localServiceRegistry.openSession). All sessions between one
// owner's IBM i LU and the controller LU share one rws.SessionController.
//
// Units map to session events as follows. Inbound, bind_request,
// bind_result and unbind carry expedited units; information keeps its flow;
// each pacing_credit is `normal` isolated pacing responses (RH 83 01 00).
// Outbound, a BIND is bind_request, a BIND response bind_result
// (accepted unless negative), an UNBIND request or response unbind, an
// isolated pacing response pacing_credit{normal: 1}, and every other unit
// information. Units keep their RH as the session partner sent it,
// including the pacing indicator: the controller grants IBM i's pacing
// windows itself, and the carrier turns its pacing_credit into the pacing
// response its transport needs.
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
	// printerUnbindWait bounds the wait for IBM i's response to an UNBIND
	// the controller sent; the circuit is closed after it either way.
	printerUnbindWait = 30 * time.Second
)

// printerControllerKey identifies one 5494 controller: the authenticated
// owner, IBM i's LU (NETID.LU of the source route) and the controller LU.
type printerControllerKey struct {
	owner, host, controller string
}

// printerController is one SessionController and its session circuits. mu
// guards everything below it; the service's mu may be taken while holding
// it, never the other way round.
type printerController struct {
	mu         sync.Mutex
	key        printerControllerKey
	ended      bool
	controller *rws.SessionController
	spool      *printerCircuitSpool
	// host is the authenticated end of the latest circuit IBM i opened, and
	// hostRoute its LU route: the only target of the controller's opens.
	host        LocalPeer
	hostRoute   *wire.RouteReference
	sessions    map[rws.Session]*printerSessionCircuit
	nextPartner uint32
	idleSince   time.Time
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

// printerSessionCircuit is one session of a controller and its circuit.
type printerSessionCircuit struct {
	session   rws.Session
	id        string // empty while a local open is pending
	requestID uint64
	ended     bool
	// done: the UNBIND exchange completed, so the session ended cleanly.
	done             bool
	bindSeen         bool
	inboundAllowance uint64
	outboundLimit    uint64
	outboundSent     uint64
	backlog          []*wire.SessionEvent
	backlogBytes     int
	held             []rws.Output // outputs of a local session before its open result
	closeAfterFlush  bool
	unbindSent       time.Time
}

// sessionOpen accepts a SESSION_V1 circuit that IBM i's router opened for
// one session to SNUSNU.SVC or SNUSNU.PRINTER.
func (s *localPrinterService) sessionOpen(open *wire.IncomingOpen, source LocalPeer) {
	id, ok := uuidString(open.CircuitId)
	reject := func(reason wire.OpenFailure) {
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
		ctl.nextPartner++
		c := &printerSessionCircuit{session: rws.Session{Initiator: rws.PartnerInitiated, Number: ctl.nextPartner}, id: id,
			inboundAllowance: printerSessionAllowance, outboundLimit: open.SourceReceiveAllowanceBytes}
		ctl.host, ctl.hostRoute = source, proto.Clone(open.SourceRoute).(*wire.RouteReference)
		ctl.sessions[c.session] = c
		ctl.idleSince = time.Time{}
		s.mu.Lock()
		s.sessionCircuits[id] = ctl
		s.mu.Unlock()
		if err := s.hub.decision(s.hub.local, &wire.OpenDecision{CircuitId: open.CircuitId, Accept: true, ReceiveAllowanceBytes: c.inboundAllowance}); err != nil {
			s.dropCircuit(ctl, c)
			ctl.mu.Unlock()
			return
		}
		ctl.mu.Unlock()
		log.Printf("printer session circuit open: circuit=%s owner=%s host=%s.%s/%s session=%s", id, source.OwnerID, source.NetID, source.CP, source.LU, c.session)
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
	random := s.rand
	if s.newRand != nil {
		random = s.newRand()
	}
	controller, err := rws.NewSessionController(rws.Config{
		ControllerLU: key.controller, ManagementLUs: []string{printerServiceLU},
		HostLU: key.host, Spool: spool, Rand: random, Now: s.now, CarrierPaced: true,
		Logf: func(format string, args ...any) {
			s.hub.a.debugSNA("printer controller=%s "+format, append([]any{name}, args...)...)
		},
		Notef: func(format string, args ...any) {
			log.Printf("printer controller %s: "+format, append([]any{name}, args...)...)
		},
		OnEvent: func(event rws.Event) { s.controllerEvent(ctl, event) },
	})
	if err != nil {
		return nil, wire.OpenFailure_OPEN_FAILURE_FORBIDDEN
	}
	spool.device = controller.DeviceName()
	ctl.key, ctl.controller, ctl.spool, ctl.sessions = key, controller, spool, make(map[rws.Session]*printerSessionCircuit)
	s.controllers[key] = ctl
	log.Printf("printer controller started: owner=%s host=%s controller=%s", key.owner, key.host, key.controller)
	return ctl, 0
}

// sessionOpenResult answers the hub's result for an open the controller
// asked for.
func (s *localPrinterService) sessionOpenResult(result *wire.OpenResult) {
	s.mu.Lock()
	ctl := s.sessionOpens[result.RequestId]
	delete(s.sessionOpens, result.RequestId)
	s.mu.Unlock()
	id, valid := uuidString(result.CircuitId)
	if ctl == nil {
		if result.Accepted && valid {
			s.hub.resetCircuit(id, wire.ResetReason_RESET_REASON_PROTOCOL)
		}
		return
	}
	ctl.mu.Lock()
	defer ctl.mu.Unlock()
	var c *printerSessionCircuit
	for _, candidate := range ctl.sessions {
		if candidate.requestID == result.RequestId && candidate.id == "" {
			c = candidate
		}
	}
	if ctl.ended || c == nil || c.ended {
		if result.Accepted && valid {
			s.hub.resetCircuit(id, wire.ResetReason_RESET_REASON_PROTOCOL)
		}
		return
	}
	if !result.Accepted || !valid {
		log.Printf("printer controller %s/%s: open of session %s toward %s failed: %s (the route, not IBM i, refused it)", ctl.key.owner, ctl.key.host, c.session, ctl.key.host, result.Reason)
		s.dropCircuit(ctl, c)
		s.openFailed(ctl, c.session)
		s.checkLost(ctl)
		return
	}
	c.id, c.outboundLimit = id, result.PeerReceiveAllowanceBytes
	s.mu.Lock()
	s.sessionCircuits[id] = ctl
	s.mu.Unlock()
	s.debugController(ctl, "open %s circuit=%s", c.session, id)
	held := c.held
	c.held = nil
	for _, o := range held {
		if err := s.sendUnit(ctl, c, o.Unit); err != nil {
			s.resetSession(ctl, c, err)
			return
		}
	}
}

// sessionEnvelope handles one message for a session circuit of ctl.
func (s *localPrinterService) sessionEnvelope(ctl *printerController, id string, envelope *wire.WsEnvelope) {
	ctl.mu.Lock()
	defer ctl.mu.Unlock()
	if ctl.ended {
		return
	}
	var c *printerSessionCircuit
	for _, candidate := range ctl.sessions {
		if candidate.id == id {
			c = candidate
		}
	}
	if c == nil || c.ended {
		return
	}
	if envelope.GetCircuitClose() != nil || envelope.GetCircuitReset() != nil {
		s.dropCircuit(ctl, c)
		if !c.done {
			s.debugController(ctl, "session %s circuit=%s ended", c.session, id)
			s.sessionEnded(ctl, c.session)
			s.checkLost(ctl)
		}
		return
	}
	if credit := envelope.GetCircuitCredit(); credit != nil {
		if credit.AllowanceBytes > c.outboundLimit {
			c.outboundLimit = credit.AllowanceBytes
		}
		if err := s.flushSession(ctl, c); err != nil {
			s.resetSession(ctl, c, err)
		}
		return
	}
	event := envelope.GetCircuitEvent().GetSessionEvent()
	if event == nil {
		s.resetSession(ctl, c, fmt.Errorf("unexpected %T on a session circuit", envelope.Body))
		return
	}
	cost, err := validateSessionWireEvent(event)
	if err == nil {
		err = s.sessionEvent(ctl, c, event)
	}
	if err != nil {
		if !ctl.ended {
			s.resetSession(ctl, c, err)
		}
		return
	}
	if cost > 0 && !c.ended {
		c.inboundAllowance += uint64(cost)
		if err := s.hub.credit(s.hub.local, &wire.CircuitCredit{CircuitId: uuidBytes(c.id), AllowanceBytes: c.inboundAllowance}); err != nil {
			s.resetSession(ctl, c, err)
		}
	}
}

// sessionEvent delivers one session event to the controller. A controller
// error tears the controller down; other errors reset this circuit only.
func (s *localPrinterService) sessionEvent(ctl *printerController, c *printerSessionCircuit, event *wire.SessionEvent) error {
	var unit rws.Unit
	var err error
	partner := c.session.Initiator == rws.PartnerInitiated
	rejected, unbindResponse := false, false
	switch value := event.Event.(type) {
	case *wire.SessionEvent_BindRequest:
		if !partner || c.bindSeen {
			return fmt.Errorf("BIND on session %s", c.session)
		}
		unit, err = rws.ParseReducedUnit(value.BindRequest, true)
		if err == nil && !unit.IsBindRequest() {
			err = fmt.Errorf("bind_request is not a BIND")
		}
	case *wire.SessionEvent_BindResult:
		if partner || c.bindSeen {
			return fmt.Errorf("BIND response on session %s", c.session)
		}
		unit, err = rws.ParseReducedUnit(value.BindResult.ReducedUnit, true)
		if err == nil && (!unit.IsBindResponse() || unit.Negative() == value.BindResult.Accepted) {
			err = fmt.Errorf("bind_result does not match its unit")
		}
		rejected = !value.BindResult.Accepted
	case *wire.SessionEvent_Information:
		unit, err = rws.ParseReducedUnit(value.Information.ReducedUnit, value.Information.Expedited)
	case *wire.SessionEvent_PacingCredit:
		return s.sessionCredit(ctl, c, value.PacingCredit)
	case *wire.SessionEvent_Unbind:
		unit, err = rws.ParseReducedUnit(value.Unbind, true)
		if err == nil && (len(unit.RU) == 0 || unit.RU[0] != 0x32 && !unit.Negative()) {
			err = fmt.Errorf("unbind is not an UNBIND")
		}
		unbindResponse = err == nil && !unit.IsRequest()
	default:
		return fmt.Errorf("unsupported session event %T", value)
	}
	if err != nil {
		return err
	}
	if !c.bindSeen && !unit.IsBindRequest() && !unit.IsBindResponse() {
		return fmt.Errorf("session %s unit before its BIND", c.session)
	}
	c.bindSeen = true
	outs, err := ctl.controller.Receive(c.session, unit)
	if err != nil {
		s.endController(ctl, fmt.Sprintf("session %s: %v", c.session, err))
		return nil
	}
	answered := false
	for _, o := range outs {
		if o.Session == c.session && (o.Unit.IsBindResponse() || isUnbindResponse(o.Unit)) {
			answered = true
		}
	}
	if err := s.dispatch(ctl, outs); err != nil || ctl.ended {
		return err
	}
	switch {
	case unit.IsBindRequest() && !answered:
		// The controller ignored the BIND (a second concurrent SNASVCMG
		// session, or a mode or LU it does not serve).
		log.Printf("printer controller %s/%s: BIND on session %s not accepted; resetting its circuit", ctl.key.owner, ctl.key.host, c.session)
		return fmt.Errorf("BIND not accepted")
	case unit.IsUnbindRequest() && !answered:
		return fmt.Errorf("UNBIND not answered")
	case rejected || unbindResponse:
		// The session is over: a refused BIND or a completed UNBIND.
		if rejected && !ctl.ended {
			s.sessionEnded(ctl, c.session)
		}
		c.done = true
		s.closeSession(ctl, c)
	}
	return nil
}

// sessionCredit delivers one pacing_credit: `normal` isolated pacing
// responses from IBM i, each a window refill for the controller's sends.
func (s *localPrinterService) sessionCredit(ctl *printerController, c *printerSessionCircuit, credit *wire.SessionPacingCredit) error {
	if credit.Expedited != 0 || credit.Normal == 0 || credit.Normal > maxSessionCreditResponses {
		return fmt.Errorf("pacing credit %d/%d", credit.Normal, credit.Expedited)
	}
	if !c.bindSeen {
		return fmt.Errorf("session %s pacing credit before its BIND", c.session)
	}
	for range credit.Normal {
		outs, err := ctl.controller.Receive(c.session, rws.Unit{RH: [3]byte{0x83, 1, 0}})
		if err != nil {
			s.endController(ctl, fmt.Sprintf("session %s: %v", c.session, err))
			return nil
		}
		if err := s.dispatch(ctl, outs); err != nil || ctl.ended {
			return err
		}
	}
	return nil
}

func isUnbindResponse(u rws.Unit) bool {
	return !u.IsRequest() && len(u.RU) != 0 && (u.RU[0] == 0x32 || u.Negative() && u.RU[len(u.RU)-1] == 0x32)
}

// dispatch sends controller outputs on their sessions, opening a circuit for
// each session the controller starts.
func (s *localPrinterService) dispatch(ctl *printerController, outs []rws.Output) error {
	var failed []rws.Session
	for _, o := range outs {
		if ctl.ended {
			return nil
		}
		if o.Open != nil {
			if err := s.openControllerSession(ctl, o); err != nil {
				log.Printf("printer controller %s/%s: cannot open session %s: %v", ctl.key.owner, ctl.key.host, o.Session, err)
				failed = append(failed, o.Session)
			}
			continue
		}
		c := ctl.sessions[o.Session]
		switch {
		case c == nil || c.ended:
			s.debugController(ctl, "dropped output for ended session: %s", o)
		case c.id == "":
			c.held = append(c.held, o)
		default:
			if err := s.sendUnit(ctl, c, o.Unit); err != nil {
				s.resetSession(ctl, c, err)
			}
		}
	}
	for _, session := range failed {
		s.openFailed(ctl, session)
	}
	if len(failed) != 0 {
		s.checkLost(ctl)
	}
	return nil
}

// openControllerSession starts the circuit for a session the controller
// opens toward IBM i: the same owner's LU route that its own sessions came
// from. The BIND waits for the open result.
func (s *localPrinterService) openControllerSession(ctl *printerController, o rws.Output) error {
	if o.Session.Initiator != rws.LocalInitiated || o.Open.PartnerLU != ctl.key.host || o.Open.LocalLU != ctl.key.controller {
		return fmt.Errorf("open %s->%s outside this controller", o.Open.LocalLU, o.Open.PartnerLU)
	}
	// Resolve the host's current route for every open: a router that
	// reconnected has a new epoch, and the route it advertised before is
	// gone.
	target, ok := s.hub.printerHostRoute(ctl.key, ctl.host.RouterID, nil)
	if !ok {
		return fmt.Errorf("no route to %s is advertised", ctl.key.host)
	}
	ctl.host, ctl.hostRoute = target.peer, target.ref
	c := &printerSessionCircuit{session: o.Session, inboundAllowance: printerSessionAllowance, held: []rws.Output{o}}
	ctl.sessions[o.Session] = c
	routeID := s.hub.localServices.routeIDFor("SVC")
	// The service lock covers the request, so its result cannot be
	// handled before the request ID is known.
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.circuits)+len(s.sessionCircuits)+len(s.sessionOpens) >= maxPrinterCircuits {
		c.ended = true
		delete(ctl.sessions, o.Session)
		return fmt.Errorf("printer circuit limit reached")
	}
	requestID, err := s.hub.localServices.openSession(routeID, ctl.hostRoute, ctl.host, printerSessionAllowance)
	if err != nil {
		c.ended = true
		delete(ctl.sessions, o.Session)
		return err
	}
	c.requestID = requestID
	s.sessionOpens[requestID] = ctl
	ctl.idleSince = time.Time{}
	s.hub.a.debugSNA("printer controller=%s/%s open %s mode %s request=%d", ctl.key.owner, ctl.key.host, o.Session, o.Open.Mode, requestID)
	return nil
}

// sendUnit queues one controller unit as its session event.
func (s *localPrinterService) sendUnit(ctl *printerController, c *printerSessionCircuit, u rws.Unit) error {
	reduced := u.Reduced()
	var event *wire.SessionEvent
	switch {
	case u.IsBindRequest():
		event = &wire.SessionEvent{Event: &wire.SessionEvent_BindRequest{BindRequest: reduced}}
	case u.IsBindResponse():
		event = &wire.SessionEvent{Event: &wire.SessionEvent_BindResult{BindResult: &wire.SessionBindResult{Accepted: !u.Negative(), ReducedUnit: reduced}}}
	case u.IsUnbindRequest():
		event = &wire.SessionEvent{Event: &wire.SessionEvent_Unbind{Unbind: reduced}}
		c.unbindSent = s.clock()
	case isUnbindResponse(u):
		event = &wire.SessionEvent{Event: &wire.SessionEvent_Unbind{Unbind: reduced}}
		c.done, c.closeAfterFlush = true, true
	case u.IsPacingResponse():
		event = &wire.SessionEvent{Event: &wire.SessionEvent_PacingCredit{PacingCredit: &wire.SessionPacingCredit{Normal: 1}}}
	default:
		event = &wire.SessionEvent{Event: &wire.SessionEvent_Information{Information: &wire.SessionInformation{Expedited: u.Expedited, ReducedUnit: reduced}}}
	}
	cost, err := validateSessionWireEvent(event)
	if err != nil {
		return err
	}
	if c.backlogBytes+cost > maxPrinterBacklog {
		return fmt.Errorf("printer session backlog exceeded")
	}
	c.backlog = append(c.backlog, event)
	c.backlogBytes += cost
	return s.flushSession(ctl, c)
}

// flushSession sends queued events, in order, within the router's credit,
// and closes a circuit whose UNBIND exchange is complete once it is sent.
func (s *localPrinterService) flushSession(ctl *printerController, c *printerSessionCircuit) error {
	for len(c.backlog) != 0 {
		next := c.backlog[0]
		cost, _ := validateSessionWireEvent(next)
		if c.outboundSent+uint64(cost) > c.outboundLimit {
			return nil
		}
		if err := s.hub.event(s.hub.local, &wire.CircuitEvent{CircuitId: uuidBytes(c.id), Event: &wire.CircuitEvent_SessionEvent{SessionEvent: next}}); err != nil {
			return err
		}
		if _, present := s.hub.circuits.Load(c.id); !present {
			return fmt.Errorf("printer session circuit ended while sending")
		}
		c.outboundSent += uint64(cost)
		c.backlog = c.backlog[1:]
		c.backlogBytes -= cost
	}
	c.backlog = nil
	if c.closeAfterFlush {
		s.closeSession(ctl, c)
	}
	return nil
}

// sessionEnded tells the controller a session ended without an UNBIND
// exchange and sends what it answers.
func (s *localPrinterService) sessionEnded(ctl *printerController, session rws.Session) {
	if ctl.ended {
		return
	}
	outs, err := ctl.controller.SessionEnded(session)
	if err != nil {
		s.endController(ctl, fmt.Sprintf("session %s ended: %v", session, err))
		return
	}
	_ = s.dispatch(ctl, outs)
}

// openFailed tells the controller that a session it asked for could not
// be opened, and sends what it answers. IBM i did not refuse it.
func (s *localPrinterService) openFailed(ctl *printerController, session rws.Session) {
	if ctl.ended {
		return
	}
	outs, err := ctl.controller.OpenFailed(session)
	if err != nil {
		s.endController(ctl, fmt.Sprintf("session %s open failed: %v", session, err))
		return
	}
	_ = s.dispatch(ctl, outs)
}

// closeSession closes a circuit whose session is over.
func (s *localPrinterService) closeSession(ctl *printerController, c *printerSessionCircuit) {
	if c.ended {
		return
	}
	id := c.id
	s.dropCircuit(ctl, c)
	if id != "" {
		_ = s.hub.endCircuit(s.hub.local, uuidBytes(id), false, 0)
	}
}

// resetSession resets one circuit after a protocol error on it; the
// controller learns that its session ended.
func (s *localPrinterService) resetSession(ctl *printerController, c *printerSessionCircuit, why error) {
	if c.ended {
		return
	}
	log.Printf("printer session circuit %s reset: %v (session=%s phase=%s)", c.id, why, c.session, ctl.controller.Phase())
	id := c.id
	s.dropCircuit(ctl, c)
	if id != "" {
		s.hub.resetCircuit(id, wire.ResetReason_RESET_REASON_PROTOCOL)
	}
	if !c.done {
		s.sessionEnded(ctl, c.session)
		s.checkLost(ctl)
	}
}

// dropCircuit forgets c; it requires ctl.mu.
func (s *localPrinterService) dropCircuit(ctl *printerController, c *printerSessionCircuit) {
	c.ended = true
	c.backlog, c.held = nil, nil
	if ctl.sessions[c.session] == c {
		delete(ctl.sessions, c.session)
	}
	s.mu.Lock()
	if c.id != "" && s.sessionCircuits[c.id] == ctl {
		delete(s.sessionCircuits, c.id)
	}
	if c.requestID != 0 && c.id == "" {
		delete(s.sessionOpens, c.requestID)
	}
	s.mu.Unlock()
}

// endController tears a controller down: it failed, or it was idle. Its
// partial file is discarded and its circuits are reset.
func (s *localPrinterService) endController(ctl *printerController, why string) {
	if ctl.ended {
		return
	}
	ctl.ended = true
	ctl.controller.Close()
	for _, c := range ctl.sessions {
		id := c.id
		s.dropCircuit(ctl, c)
		if id != "" {
			s.hub.resetCircuit(id, wire.ResetReason_RESET_REASON_PROTOCOL)
		}
	}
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
	outs, err := ctl.controller.Tick()
	if err != nil {
		s.endController(ctl, fmt.Sprintf("timer: %v", err))
		return
	}
	_ = s.dispatch(ctl, outs)
	for _, c := range ctl.sessions {
		if !c.ended && !c.unbindSent.IsZero() && now.Sub(c.unbindSent) >= printerUnbindWait {
			c.done = true
			s.closeSession(ctl, c)
		}
	}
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
