package server

import (
	"context"
	"errors"
	"log"
	"sync"
	"time"

	wire "github.com/friedkiwi/snusnu/concentrator/internal/wire/routesv1"
	"github.com/friedkiwi/snusnu/sna"
	"github.com/friedkiwi/snusnu/sna/lu62"
	"github.com/friedkiwi/snusnu/sna/piu"
	"github.com/friedkiwi/snusnu/sna/xid3"
)

var errLocalSNA = errors.New("local SNA service protocol error")
var errLocalEarly = errors.New("local SNA PIU awaits an earlier acknowledgement")

type localSNAAck struct {
	end uint64
	fn  func() error
}

type localSNACircuit struct {
	id     string
	peer   sna.Peer
	source LocalPeer
	// link carries the TN5250 gateway's sessions to a LEN node (a
	// System/36) on this circuit, at FID2 addresses with ODAI=1; the
	// node's own sessions with PING use ODAI=0.
	link *nativeLink
	// tx guards the outbound accounting (outboundSent, acks): the
	// gateway's sessions send from their own goroutines.
	tx               sync.Mutex
	profile          wire.CircuitProfile
	xid              *xid3.Activation
	linkReady        bool
	management       *lu62.TargetCNOS // the partner's SNASVCMG session
	managementPath   nativeSession
	user             *localAPING // the APINGD session
	userPath         nativeSession
	inboundAllowance uint64
	outboundBase     uint64
	outboundSent     uint64
	acks             []localSNAAck
	segments         *piu.Reassembler
	// gatewayIdle are the sessions a System/36 binds to the gateway's LU
	// (see partnerGatewayBind); they stay bound and unused.
	gatewayIdle  []nativeSession
	early        []localSNAEarly
	earlySession []*wire.SessionEvent
}

// localSNAEarly is a whole PIU held until the partner's acknowledgement
// of an earlier send, and the bytes of its final segment, granted again
// once it is handled (earlier segments are granted as they arrive).
type localSNAEarly struct {
	data []byte
	wire int
}

// localSNAService is not a concurrent local service: the registry serializes
// its calls across circuit workers. Its circuit map has the same lifetime as
// the registered local route origin.
type localSNAService struct {
	hub *routerHub
	// mu guards writes to circuits and every read outside the registry's
	// serialized calls (linkFor).
	mu       sync.Mutex
	circuits map[string]*localSNACircuit
}

func newLocalSNAService(h *routerHub) *localSNAService {
	return &localSNAService{hub: h, circuits: make(map[string]*localSNACircuit)}
}

// StartLocalSNA publishes the concentrator's registered services for the
// lifetime of ctx. Call it before accepting router connections. SVC is the
// 5494 controller LU that an IBM i remote workstation controller targets;
// PRINTER is accepted as an alias for its management session.
func (a *App) StartLocalSNA(ctx context.Context) error {
	aping := newLocalSNAService(a.hub)
	a.peerLinks = aping
	a.prober = newNodeProber(a.hub)
	printers := newLocalPrinterService(a.hub)
	a.printerService = printers
	a.prober.link = printers.linkFor
	// No circuit exists yet, so every partial file is from an earlier process.
	if removed, err := a.removeStalePrinterSpools(0); err != nil {
		log.Printf("remove stale printer spools: %v", err)
	} else if removed > 0 {
		log.Printf("removed %d stale printer spool files", removed)
	}
	go printers.run(ctx)
	appnServer := newAPPNService(a.hub)
	appnServer.printers, printers.appn = printers, appnServer
	a.appn = appnServer
	go appnServer.run(ctx)
	go appnServer.runClients(ctx)
	svc := newSVCDispatcher(a.hub, printers, appnServer)
	a.gateway = newTN5250Gateway(a)
	svc.gateway, appnServer.gateway = a.gateway, a.gateway
	printerSource := func(route *wire.RouteExport, profile wire.CircuitProfile) bool {
		return (profile == wire.CircuitProfile_CIRCUIT_PROFILE_NATIVE_DLC || profile == wire.CircuitProfile_CIRCUIT_PROFILE_SESSION_V1) &&
			sourceLUSupports62(route)
	}
	return a.hub.registerLocalServices(ctx,
		localService{LU: "PING", Types: []wire.LuType{wire.LuType_LU_TYPE_6_2},
			AcceptSource: func(route *wire.RouteExport, _ wire.CircuitProfile) bool { return sourceLUSupports62(route) },
			Handle:       a.prober.handle(aping.handle)},
		localService{LU: "PRINTER", Types: []wire.LuType{wire.LuType_LU_TYPE_6_2}, AcceptSource: printerSource, Handle: printers.handle, Concurrent: true},
		localService{LU: "SVC", Types: []wire.LuType{wire.LuType_LU_TYPE_6_2}, AcceptSource: printerSource, Handle: svc.handle, Concurrent: true},
		localService{LU: gatewayServiceLU, Types: []wire.LuType{wire.LuType_LU_TYPE_6_2}, AcceptSource: a.gateway.acceptSource, Handle: a.gateway.handle, Concurrent: true})
}

// StartTN5250 opens the TN5250 gateway's listeners; StartLocalSNA must
// have run. The gateway runs until ctx ends or ShutdownTN5250.
func (a *App) StartTN5250(ctx context.Context, cfg GatewayConfig) error {
	if a.gateway == nil {
		return errors.New("TN5250 gateway needs the local SNA services")
	}
	return a.gateway.Start(ctx, cfg)
}

// ShutdownTN5250 ends the gateway's pass-throughs and connections.
func (a *App) ShutdownTN5250(ctx context.Context) {
	if a.gateway != nil {
		a.gateway.Shutdown(ctx)
	}
}

// StartLocalSNAPrinterProbe is for the QA binary's wire investigation. It
// publishes PRINTER and records its first native/session events without
// presenting an incomplete printer service in production.
func (a *App) StartLocalSNAPrinterProbe(ctx context.Context) error {
	aping := newLocalSNAService(a.hub)
	probe := newLocalPrinterProbe(a.hub)
	a.printerProbe = probe
	return a.hub.registerLocalServices(ctx,
		localService{LU: "PING", Types: []wire.LuType{wire.LuType_LU_TYPE_6_2},
			AcceptSource: func(route *wire.RouteExport, _ wire.CircuitProfile) bool { return sourceLUSupports62(route) },
			Handle:       aping.handle},
		localService{LU: "PRINTER", Types: []wire.LuType{wire.LuType_LU_TYPE_6_2},
			AcceptSource: func(route *wire.RouteExport, _ wire.CircuitProfile) bool { return sourceLUSupports62(route) },
			Handle:       probe.handle},
		localService{LU: "SVC", Types: []wire.LuType{wire.LuType_LU_TYPE_6_2},
			AcceptSource: func(route *wire.RouteExport, _ wire.CircuitProfile) bool { return sourceLUSupports62(route) },
			Handle:       probe.handle})
}

// DialLocalSNAPrinterProbe makes one QA-only outbound session attempt once a
// named authenticated LU appears. It is useful for observing whether the
// router can originate the 5494 controller session toward a guest.
func (a *App) DialLocalSNAPrinterProbe(ctx context.Context, netID, lu string) {
	go func() {
		ticker := time.NewTicker(time.Second)
		defer ticker.Stop()
		for {
			if target, peer := a.hub.findLocalProbeTarget(netID, lu); target != nil {
				if a.printerProbe != nil {
					a.printerProbe.setOutboundPeer(peer)
				}
				requestID, err := a.hub.localServices.openFrom(4, target, wire.CircuitProfile_CIRCUIT_PROFILE_NATIVE_DLC)
				log.Printf("printer probe outbound open: target=%s.%s request=%d err=%v", netID, lu, requestID, err)
				return
			}
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
			}
		}
	}()
}

func (s *localSNAService) handle(envelope *wire.WsEnvelope, source LocalPeer) {
	if envelope == nil {
		return
	}
	if open := envelope.GetIncomingOpen(); open != nil {
		s.open(open, source)
		return
	}
	var idBytes []byte
	switch body := envelope.Body.(type) {
	case *wire.WsEnvelope_OpenReady:
		idBytes = body.OpenReady.CircuitId
	case *wire.WsEnvelope_CircuitEvent:
		idBytes = body.CircuitEvent.CircuitId
	case *wire.WsEnvelope_CircuitCredit:
		idBytes = body.CircuitCredit.CircuitId
	case *wire.WsEnvelope_CircuitClose:
		idBytes = body.CircuitClose.CircuitId
	case *wire.WsEnvelope_CircuitReset:
		idBytes = body.CircuitReset.CircuitId
	default:
		return
	}
	id, ok := uuidString(idBytes)
	if !ok {
		return
	}
	c := s.circuits[id]
	if c == nil {
		return
	}
	s.debugState(c, "before_event")
	defer s.debugState(c, "after_event")
	if envelope.GetCircuitClose() != nil || envelope.GetCircuitReset() != nil {
		s.remove(c)
		return
	}
	var err error
	if event := envelope.GetCircuitEvent(); event != nil {
		switch value := event.Event.(type) {
		case *wire.CircuitEvent_Type1:
			err = s.type1(c, value.Type1)
		case *wire.CircuitEvent_LinkReady:
			err = s.linkReady(c)
		case *wire.CircuitEvent_SnaInformation:
			err = s.information(c, value.SnaInformation)
		case *wire.CircuitEvent_SessionEvent:
			err = s.sessionEvent(c, value.SessionEvent)
		default:
			err = errLocalSNA
		}
	}
	if credit := envelope.GetCircuitCredit(); credit != nil {
		err = s.credit(c, credit.AllowanceBytes)
	}
	if err != nil {
		log.Printf("local SNA circuit %s reset: %v (XID ready=%t, link ready=%t, management phase=%s, user active=%t)", id, err, c.xid.Ready(), c.linkReady, c.managementPhase(), c.user != nil)
		s.remove(c)
		s.hub.resetCircuit(id, wire.ResetReason_RESET_REASON_PROTOCOL)
	}
}

func (s *localSNAService) open(open *wire.IncomingOpen, source LocalPeer) {
	id, ok := uuidString(open.CircuitId)
	peer := source.SNAPeer()
	reject := func() {
		_ = s.hub.decision(s.hub.local, &wire.OpenDecision{CircuitId: open.CircuitId, Reason: wire.OpenFailure_OPEN_FAILURE_FORBIDDEN})
	}
	if !ok || !peer.Valid() || open.Target == nil || open.Target.RouteId != 2 || open.SourceRoute == nil || len(s.circuits) >= 256 {
		reject()
		return
	}
	localXID, err := xid3.NewLocal("SNUSNU.SVC", "SVC", [4]byte{0xff, 0xf1, 0x23, 0x45}, 1, xid3.Secondary)
	if err != nil {
		reject()
		return
	}
	activation, err := xid3.NewActivation(localXID)
	if err != nil {
		reject()
		return
	}
	c := &localSNACircuit{id: id, peer: peer, source: source, profile: open.Profile, xid: activation, segments: piu.NewReassembler(printerMaxPIU), inboundAllowance: 1500, outboundBase: open.SourceReceiveAllowanceBytes}
	if open.Profile == wire.CircuitProfile_CIRCUIT_PROFILE_NATIVE_DLC {
		c.link = newPeerLink(id, func(data [][]byte) error {
			for _, d := range data {
				if err := s.sendInformation(c, d, nil); err != nil {
					return err
				}
			}
			return nil
		})
	}
	s.mu.Lock()
	s.circuits[id] = c
	s.mu.Unlock()
	s.debugState(c, "open")
	if err := s.hub.decision(s.hub.local, &wire.OpenDecision{CircuitId: open.CircuitId, Accept: true, ReceiveAllowanceBytes: c.inboundAllowance}); err != nil {
		s.remove(c)
	}
}

// remove forgets circuit c and ends the gateway's sessions on its link.
func (s *localSNAService) remove(c *localSNACircuit) {
	s.mu.Lock()
	if s.circuits[c.id] == c {
		delete(s.circuits, c.id)
	}
	s.mu.Unlock()
	if c.link != nil {
		c.link.end()
	}
}

// linkFor returns the live native link of the LEN node peer's circuit to
// PING, or nil.
func (s *localSNAService) linkFor(peer LocalPeer) *nativeLink {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, c := range s.circuits {
		if c.link != nil && c.link.up.Load() && c.source.RouterID == peer.RouterID && c.source.OwnerID == peer.OwnerID &&
			c.source.NetID == peer.NetID && c.source.CP == peer.CP {
			return c.link
		}
	}
	return nil
}

func (s *localSNAService) type1(c *localSNACircuit, input *wire.DlcType1) error {
	if input == nil || c.linkReady || input.Dsap != 4 || input.Ssap != 4 || len(input.Information) > 255 {
		return errLocalSNA
	}
	var info []byte
	response := !input.Response
	switch input.Kind {
	case wire.Type1Kind_TYPE1_KIND_XID:
		var err error
		if len(input.Information) == 0 {
			info, err = c.xid.OnNull()
		} else {
			info, err = c.xid.OnPeer(input.Information)
		}
		if err != nil {
			return err
		}
	case wire.Type1Kind_TYPE1_KIND_TEST:
		if input.Response {
			return nil
		}
		info = append([]byte(nil), input.Information...)
	default:
		return errLocalSNA
	}
	output := &wire.DlcType1{Kind: input.Kind, Response: response, PollFinal: input.PollFinal, Dsap: 4, Ssap: 4, Information: info}
	if err := s.hub.event(s.hub.local, &wire.CircuitEvent{CircuitId: uuidBytes(c.id), Event: &wire.CircuitEvent_Type1{Type1: output}}); err != nil {
		return err
	}
	if _, present := s.hub.circuits.Load(c.id); !present {
		return errLocalSNA
	}
	if input.Kind == wire.Type1Kind_TYPE1_KIND_XID {
		return c.xid.ConfirmSent(info)
	}
	return nil
}

// linkReady accepts the partner's link once XID3 activation is complete
// and its node is the one the circuit's source route names. An APPN node
// names its CP in XID3, and the name must be that route's CP. A back-level
// LEN end node names none: the architecture then takes the adjacent CP
// name from system definition (SC30-3422-04, 2.9.11.4,
// VALIDATE_ADJACENT_NODE_ID), and here the concentrator's authenticated
// source route is that definition.
func (s *localSNAService) linkReady(c *localSNACircuit) error {
	if name := c.xid.PeerName(); c.linkReady || !c.xid.Ready() || name != "" && name != c.peer.NetID+"."+c.peer.CP {
		return errLocalSNA
	}
	c.linkReady = true
	if c.link != nil {
		c.link.up.Store(true)
	}
	return nil
}

// sendInformation sends one PIU. A nil ack marks a unit of the gateway's
// sessions on c.link: the node's PIUs to PING do not wait for it.
func (s *localSNAService) sendInformation(c *localSNACircuit, data []byte, ack func() error) error {
	if len(data) < 9 || len(data) > printerMaxPIU {
		return errLocalSNA
	}
	c.tx.Lock()
	defer c.tx.Unlock()
	// A peer whose XID3 takes smaller BTUs gets the PIU in segments.
	segments := [][]byte{data}
	if n := c.xid.PeerMaxBTU(); n >= 16 && len(data) > n {
		var err error
		if segments, err = piu.Segment(data, n); err != nil {
			return err
		}
	}
	for _, segment := range segments {
		if len(segment) > 1496 {
			return errLocalSNA
		}
		if err := s.hub.event(s.hub.local, &wire.CircuitEvent{CircuitId: uuidBytes(c.id), Event: &wire.CircuitEvent_SnaInformation{SnaInformation: segment}}); err != nil {
			return err
		}
		c.outboundSent += uint64(len(segment))
	}
	if _, present := s.hub.circuits.Load(c.id); !present {
		return errLocalSNA
	}
	if ack != nil {
		c.acks = append(c.acks, localSNAAck{end: c.outboundSent, fn: ack})
	}
	return nil
}

func (s *localSNAService) grantInbound(c *localSNACircuit, size int) error {
	if size <= 0 {
		return errLocalSNA
	}
	c.inboundAllowance += uint64(size)
	return s.hub.credit(s.hub.local, &wire.CircuitCredit{CircuitId: uuidBytes(c.id), AllowanceBytes: c.inboundAllowance})
}

func (s *localSNAService) credit(c *localSNACircuit, allowance uint64) error {
	c.tx.Lock()
	if allowance < c.outboundBase || allowance-c.outboundBase > c.outboundSent {
		c.tx.Unlock()
		return errLocalSNA
	}
	completed := allowance - c.outboundBase
	var done []localSNAAck
	for len(c.acks) != 0 && c.acks[0].end <= completed {
		done = append(done, c.acks[0])
		c.acks = c.acks[1:]
	}
	c.tx.Unlock()
	for _, ack := range done {
		if err := ack.fn(); err != nil {
			return err
		}
	}
	if c.profile == wire.CircuitProfile_CIRCUIT_PROFILE_SESSION_V1 {
		return s.drainSessionEarly(c)
	}
	return s.drainEarly(c)
}

func (s *localSNAService) information(c *localSNACircuit, data []byte) error {
	if !c.linkReady || len(data) < 6 || len(data) > 1496 {
		return errLocalSNA
	}
	// The partner segments RUs up to the BIND's 1536 bytes into BTUs of
	// at most 1496; each segment is granted again as it arrives.
	wire := len(data)
	whole, err := c.segments.Feed(data)
	if err != nil {
		return err
	}
	if whole == nil {
		return s.grantInbound(c, wire)
	}
	if _, err := piu.ParseFID2(whole); err != nil {
		return err
	}
	if c.link != nil && c.link.receive(whole) {
		return s.grantInbound(c, wire)
	}
	if c.awaitingAck() && !isLocalIPR(whole) {
		return s.queueEarly(c, whole, wire)
	}
	if err := s.dispatch(c, whole); err != nil {
		if errors.Is(err, errLocalEarly) {
			return s.queueEarly(c, whole, wire)
		}
		return err
	}
	return s.grantInbound(c, wire)
}

func (s *localSNAService) queueEarly(c *localSNACircuit, data []byte, wire int) error {
	if len(c.early) >= 4 {
		return errLocalSNA
	}
	c.early = append(c.early, localSNAEarly{data: append([]byte(nil), data...), wire: wire})
	return nil
}

func (s *localSNAService) drainEarly(c *localSNACircuit) error {
	for !c.awaitingAck() && len(c.early) != 0 {
		early := c.early[0]
		if err := s.dispatch(c, early.data); err != nil {
			if errors.Is(err, errLocalEarly) {
				return nil
			}
			return err
		}
		c.early = c.early[1:]
		if err := s.grantInbound(c, early.wire); err != nil {
			return err
		}
	}
	return nil
}

// awaitingAck reports sends to PING's partner not yet acknowledged.
func (c *localSNACircuit) awaitingAck() bool {
	c.tx.Lock()
	defer c.tx.Unlock()
	return len(c.acks) != 0
}

func isLocalIPR(data []byte) bool {
	return lu62.IsPacingResponse(data)
}

// managementPhase names the SNASVCMG session's progress for diagnostics.
func (c *localSNACircuit) managementPhase() string {
	if c.management == nil {
		return "await-bind"
	}
	return c.management.Phase().String()
}

// managementUnbindable reports a SNASVCMG session past its BIS exchange,
// after which the partner binds its user session.
func (c *localSNACircuit) managementUnbindable() bool {
	return c.management != nil && (c.management.Phase() == lu62.TargetAwaitUnbind || c.management.Phase() == lu62.TargetDone)
}

func (s *localSNAService) dispatch(c *localSNACircuit, data []byte) error {
	bind, err := lu62.ParseBind(data)
	if err != nil {
		return err
	}
	if bind != nil {
		u, err := nativeUnit(data)
		if err != nil {
			return err
		}
		if bind.Management {
			slu := lu62.QualifiedName(bind.SLU, "SNUSNU")
			ours := slu == "SNUSNU.PING" || slu == "SNUSNU.SVC"
			if c.management != nil && (!ours || c.management.Phase() != lu62.TargetDone) {
				// A second SNASVCMG for another LU (a System/36's
				// STRTGRP for a location this circuit does not serve), or
				// while CNOS is still running: refuse the BIND, keep the
				// circuit and its PING sessions.
				sense := uint32(0x08050000) // session limit exceeded
				if !ours {
					sense = 0x08060000 // resource unknown
				}
				log.Printf("local SNA management BIND refused: SLU %s, sense %08X (peer=%s.%s)", slu, sense, c.peer.NetID, c.peer.CP)
				return s.sendInformation(c, nativeSessionOf(data).piu(lu62.NegativeBindResponse(u, sense)), noAck)
			}
			// V4R4 addresses SNASVCMG to the selected remote location LU
			// when that LU differs from the adjacent CP.
			localLU := "SNUSNU.SVC"
			if lu62.QualifiedName(bind.SLU, "SNUSNU") == "SNUSNU.PING" {
				localLU = "SNUSNU.PING"
			}
			management, response, err := lu62.NewTargetCNOS(localManagementHandle, u, lu62.TargetCNOSParams{
				PartnerLU: c.peer.NetID + "." + c.peer.CP, LocalLU: localLU, Accept: lu62.CNOSAnyMode(8),
				Form: localManagementForm, Conversation: localAPINGConversation})
			if err != nil {
				return err
			}
			c.management, c.managementPath = management, nativeSessionOf(data)
			return s.sendInformation(c, c.managementPath.piu(response), noAck)
		}
		if lu62.QualifiedName(bind.SLU, "SNUSNU") == gatewayLocalLU {
			return s.partnerGatewayBind(c, data, u)
		}
		// While SNASVCMG and CNOS run on this circuit, the user BIND waits
		// for them. With no SNASVCMG on the circuit at all, the partner
		// kept its CNOS session limits across a link outage and binds the
		// user session directly, as SSP does after a line drop: accept it.
		if c.management != nil && !c.managementUnbindable() {
			return errLocalEarly
		}
		// The partner may bind the user session again after it ended:
		// the System/36 does at the next RUN after an UNBIND. A second
		// session while one is active is refused; the circuit stays.
		if c.user != nil && !c.user.Closed() {
			log.Printf("local SNA user BIND refused: a session is active (peer=%s.%s)", c.peer.NetID, c.peer.CP)
			return s.sendInformation(c, nativeSessionOf(data).piu(lu62.NegativeBindResponse(u, 0x08050000)), noAck)
		}
		var managementFQPCID []byte
		if c.management != nil {
			managementFQPCID = c.management.FQPCID()
		}
		response, err := lu62.CandidateUserResponseMode(data, sessionSourceLU(c.peer), "SNUSNU.PING", managementFQPCID, 1, lu62.AnyMode)
		if err != nil {
			log.Printf("local SNA user BIND rejected: %v (peer=%s.%s, PLU=%s, SLU=%s, mode=%q)", err, c.peer.NetID, c.peer.LU, bind.PLU, bind.SLU, bind.Mode)
			return err
		}
		rsp, err := nativeUnit(response)
		if err != nil {
			return err
		}
		user, err := newLocalAPING(c.peer, u, rsp)
		if err != nil {
			return err
		}
		c.user, c.userPath = user, nativeSessionOf(data)
		return s.sendInformation(c, response, noAck)
	}
	// A PIU may carry an empty RU: the System/36 passes the turn with one
	// (TH and RH only, 9 bytes).
	if len(data) < 9 {
		return errLocalSNA
	}
	u, err := nativeUnit(data)
	if err != nil {
		return err
	}
	switch {
	case c.gatewayIdleAt(data) >= 0:
		i := c.gatewayIdleAt(data)
		if !u.IsUnbindRequest() {
			return nil // nothing is sent on it
		}
		path := c.gatewayIdle[i]
		c.gatewayIdle = append(c.gatewayIdle[:i], c.gatewayIdle[i+1:]...)
		return s.sendInformation(c, path.piu(lu62.UnbindResponse(u)), noAck)
	case c.management != nil && c.management.Phase() != lu62.TargetDone && c.managementPath.carries(data):
		if u.IsUnbindRequest() && !c.managementUnbindable() {
			return errLocalEarly
		}
		err := c.management.Receive(u)
		if err != nil {
			return err
		}
		return s.sendNative(c, c.managementPath, c.management.Take())
	case c.user != nil && c.userPath.carries(data):
		if err := c.user.Receive(u); err != nil {
			return err
		}
		return s.sendNative(c, c.userPath, c.user.Take())
	case isLocalIPR(data):
		return errLocalSNA
	}
	return errLocalEarly
}

// partnerGatewayBind answers a System/36's BIND to the gateway's LU. After
// CNOS gives it contention-winner sessions, SSP binds them itself while
// the gateway's pass-through runs, as it does toward another System/36,
// and leaves them unused. They are accepted and kept until SSP ends them
// or the circuit ends; without a gateway session on the circuit, the LU
// is not there.
func (s *localSNAService) partnerGatewayBind(c *localSNACircuit, data []byte, u lu62.Unit) error {
	path := nativeSessionOf(data)
	refuse := func(sense uint32, why string) error {
		log.Printf("local SNA BIND to %s refused: %s, sense %08X (peer=%s.%s)", gatewayLocalLU, why, sense, c.peer.NetID, c.peer.CP)
		return s.sendInformation(c, path.piu(lu62.NegativeBindResponse(u, sense)), noAck)
	}
	switch {
	case c.link == nil || !c.link.busy():
		return refuse(0x08060000, "no pass-through on the circuit")
	case c.gatewayIdleAt(data) >= 0 || len(c.gatewayIdle) >= 8:
		return refuse(0x08050000, "session limit")
	}
	response, err := lu62.CandidateUserResponse(data, sessionSourceLU(c.peer), gatewayLocalLU, nil, 1)
	if err != nil {
		return refuse(0x08350000, err.Error())
	}
	c.gatewayIdle = append(c.gatewayIdle, path)
	return s.sendInformation(c, response, noAck)
}

// gatewayIdleAt returns the index of the idle gateway session data is on,
// or -1.
func (c *localSNACircuit) gatewayIdleAt(data []byte) int {
	for i, path := range c.gatewayIdle {
		if path.carries(data) {
			return i
		}
	}
	return -1
}

// sendNative sends what a session queued, in order, as PIUs.
func (s *localSNAService) sendNative(c *localSNACircuit, path nativeSession, units []lu62.Unit) error {
	for _, u := range units {
		if err := s.sendInformation(c, path.piu(u), noAck); err != nil {
			return err
		}
	}
	return nil
}
