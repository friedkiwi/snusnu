package server

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"sync"
	"sync/atomic"
	"time"

	wire "github.com/friedkiwi/snusnu/concentrator/internal/wire/routesv1"
	"github.com/friedkiwi/snusnu/sna/piu"
	"github.com/friedkiwi/snusnu/sna/services/printer/rws"
	"github.com/friedkiwi/snusnu/sna/xid3"
	"google.golang.org/protobuf/proto"
)

// The printer service emulates an IBM 5494 remote workstation controller
// with one 3812 printer. IBM i reaches it through an APPC controller whose
// remote CP is SNUSNU.SVC and a 5494 remote workstation controller whose
// remote location is SVC; see docs/printer.md.
const (
	printerControllerLU = "SNUSNU.SVC"
	printerServiceLU    = "SNUSNU.PRINTER"
	maxPrinterCircuits  = 64
	// maxPrinterBacklog bounds PIUs waiting for router credit per circuit.
	maxPrinterBacklog = 256 << 10
	// printerMaxBTU is the native circuit's maximum BTU, matching the 1496
	// bytes an LLC or AnyNet relay link carries. Longer PIUs are segmented.
	printerMaxBTU = 1496
	// printerMaxPIU is the largest whole PIU: TH, RH and a 1536-byte RU.
	printerMaxPIU = 9 + 1536
	// printerReceiveAllowance lets the router send a segmented 1545-byte
	// PIU and the records around it before the first credit returns.
	printerReceiveAllowance = 8 << 10
)

var errPrinterCircuit = errors.New("printer circuit protocol error")

type printerCircuit struct {
	// mu serializes this circuit's delivery worker and the timer. Spool
	// writes and job commits run under it, so they delay only this circuit.
	mu               sync.Mutex
	ended            bool
	id               string
	source           LocalPeer
	xid              *xid3.Activation
	xidReadyReplied  bool
	controller       *rws.Controller
	segments         *piu.Reassembler
	spool            *printerCircuitSpool
	inboundAllowance uint64
	// link carries the APPN sessions of the circuit (local_native_link.go).
	link *nativeLink
	// route is the source LU route the circuit was opened with.
	route *wire.RouteReference
	// tx guards the outbound state below: the circuit's APPN sessions send
	// from their owners' contexts, without mu.
	tx            sync.Mutex
	outboundLimit uint64 // cumulative bytes the router allows us to send
	outboundSent  uint64
	backlog       [][]byte
	backlogBytes  int
}

// localPrinterService is invoked by the hub's per-circuit delivery workers
// and by its own timer goroutine. mu guards only the circuit map; each
// circuit's own mutex guards its state, so slow spool and commit work on
// one circuit does not hold up the others.
type localPrinterService struct {
	mu       sync.Mutex
	hub      *routerHub
	appn     *appnService               // set once, before circuits arrive
	circuits map[string]*printerCircuit // native DLC circuits
	// Session (SESSION_V1) controllers, their circuits by ID and their
	// pending opens by request ID; see local_printer_session.go.
	controllers     map[printerControllerKey]*printerController
	sessionCircuits map[string]*printerController
	sessionOpens    map[uint64]*printerController
	// recovery holds the remembered controllers' recovery state, loaded
	// once; see local_printer_recovery.go.
	recovery       map[printerControllerKey]*printerRecovery
	recoveryLoaded bool
	// limits counts each host controller description's lost controller
	// conversations across its successive controllers (rws
	// HostRecoveryLimit); in memory only.
	limits map[printerControllerKey]*rws.HostRecoveryLimit
	// Tests replace these to reproduce captured exchanges byte for byte;
	// newRand, when set, gives each session controller its own source.
	rand    io.Reader
	newRand func() io.Reader
	now     func() time.Time
	// manualTick stops the timer goroutine; tests then tick themselves.
	manualTick atomic.Bool
}

func newLocalPrinterService(h *routerHub) *localPrinterService {
	return &localPrinterService{hub: h, circuits: make(map[string]*printerCircuit),
		controllers: make(map[printerControllerKey]*printerController), sessionCircuits: make(map[string]*printerController),
		sessionOpens: make(map[uint64]*printerController), recovery: make(map[printerControllerKey]*printerRecovery),
		limits: make(map[printerControllerKey]*rws.HostRecoveryLimit)}
}

// printerCircuitSpool stores one circuit's files for its authenticated
// owner. The device name and owner never come from printer data.
type printerCircuitSpool struct {
	a      *App
	source LocalPeer
	device string
	spool  printerSpool
}

func (s *printerCircuitSpool) Append(data []byte) error {
	return refusal(s.spool.appendFor(s.a, s.source, data))
}

func (s *printerCircuitSpool) Commit() error {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	return refusal(s.spool.finish(ctx, s.a, s.source, s.device))
}

// refusal marks a quota or disk-floor refusal as a refused file, which the
// 5494 controller answers with a negative response instead of ending its
// sessions.
func refusal(err error) error {
	if errors.Is(err, errPrintStorageFull) {
		return fmt.Errorf("%w: %w", rws.ErrFileRefused, err)
	}
	return err
}

func (s *printerCircuitSpool) Discard() { s.spool.close() }

func (s *localPrinterService) handle(envelope *wire.WsEnvelope, source LocalPeer) {
	if envelope == nil {
		return
	}
	if open := envelope.GetIncomingOpen(); open != nil {
		if open.Profile == wire.CircuitProfile_CIRCUIT_PROFILE_SESSION_V1 {
			s.sessionOpen(open, source)
			return
		}
		s.open(open, source)
		return
	}
	if result := envelope.GetOpenResult(); result != nil {
		s.sessionOpenResult(result)
		return
	}
	var idBytes []byte
	switch body := envelope.Body.(type) {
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
	s.mu.Lock()
	c := s.circuits[id]
	ctl := s.sessionCircuits[id]
	s.mu.Unlock()
	if ctl != nil {
		s.sessionEnvelope(ctl, id, envelope)
		return
	}
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.ended {
		return
	}
	if envelope.GetCircuitClose() != nil || envelope.GetCircuitReset() != nil {
		s.end(c, "circuit ended")
		return
	}
	var err error
	if credit := envelope.GetCircuitCredit(); credit != nil {
		c.tx.Lock()
		if credit.AllowanceBytes > c.outboundLimit {
			c.outboundLimit = credit.AllowanceBytes
		}
		err = s.flush(c)
		c.tx.Unlock()
	}
	if event := envelope.GetCircuitEvent(); event != nil {
		switch value := event.Event.(type) {
		case *wire.CircuitEvent_Type1:
			err = s.type1(c, value.Type1)
		case *wire.CircuitEvent_LinkReady:
			switch want := c.source.NetID + "." + c.source.CP; {
			case !c.xid.Ready():
				err = fmt.Errorf("link ready before XID3 activation with %s", want)
			case c.xid.PeerName() != want:
				err = fmt.Errorf("XID3 named CP %s, but the printer is configured for %s: check the system's network attributes (DSPNETA LCLNETID, LCLCPNAME)", c.xid.PeerName(), want)
			default:
				c.link.up.Store(true)
			}
		case *wire.CircuitEvent_SnaInformation:
			err = s.information(c, value.SnaInformation)
		default:
			err = fmt.Errorf("unexpected circuit event %T", value)
		}
	}
	if err != nil {
		log.Printf("printer circuit %s reset: %v (envelope=%T phase=%s files=%d)", id, err, envelope.Body, c.controller.Phase(), c.controller.Files())
		s.end(c, "reset")
		s.hub.resetCircuit(id, wire.ResetReason_RESET_REASON_PROTOCOL)
	}
}

// linkFor returns the live native link of the end node peer, or nil.
func (s *localPrinterService) linkFor(peer LocalPeer) *nativeLink {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, c := range s.circuits {
		if c.source.RouterID == peer.RouterID && c.source.OwnerID == peer.OwnerID &&
			c.source.NetID == peer.NetID && c.source.CP == peer.CP && c.link.up.Load() {
			return c.link
		}
	}
	return nil
}

// end requires c.mu.
func (s *localPrinterService) end(c *printerCircuit, why string) {
	if c.ended {
		return
	}
	c.ended = true
	c.controller.Close()
	c.link.end()
	s.mu.Lock()
	if s.circuits[c.id] == c {
		delete(s.circuits, c.id)
	}
	s.mu.Unlock()
	s.hub.a.debugSNA("printer circuit=%s %s files=%d", c.id, why, c.controller.Files())
}

func (s *localPrinterService) open(open *wire.IncomingOpen, source LocalPeer) {
	id, ok := uuidString(open.CircuitId)
	reject := func(reason wire.OpenFailure) {
		_ = s.hub.decision(s.hub.local, &wire.OpenDecision{CircuitId: open.CircuitId, Reason: reason})
	}
	s.mu.Lock()
	full := len(s.circuits)+len(s.sessionCircuits)+len(s.sessionOpens) >= maxPrinterCircuits
	s.mu.Unlock()
	if !ok || !source.SNAPeer().Valid() || source.RouterID == "" || open.Target == nil {
		reject(wire.OpenFailure_OPEN_FAILURE_FORBIDDEN)
		return
	}
	if full {
		reject(wire.OpenFailure_OPEN_FAILURE_BUSY)
		return
	}
	if open.Profile != wire.CircuitProfile_CIRCUIT_PROFILE_NATIVE_DLC {
		reject(wire.OpenFailure_OPEN_FAILURE_UNSUPPORTED)
		return
	}
	local, err := rws.XID(printerControllerLU, [4]byte{0xff, 0xf1, 0x23, 0x46})
	if err != nil {
		reject(wire.OpenFailure_OPEN_FAILURE_FORBIDDEN)
		return
	}
	// SVC is the network node server of the end nodes behind native
	// circuits too, as on the routers' links (set_network_node).
	local.SetNetworkNode()
	activation, err := xid3.NewActivation(local)
	if err != nil {
		reject(wire.OpenFailure_OPEN_FAILURE_FORBIDDEN)
		return
	}
	spool := &printerCircuitSpool{a: s.hub.a, source: source}
	controller, err := rws.New(rws.Config{
		ControllerLU: printerControllerLU, ManagementLUs: []string{printerServiceLU},
		HostLU: source.NetID + "." + source.LU, Spool: spool, Rand: s.rand, Now: s.now,
		Logf: func(format string, args ...any) {
			s.hub.a.debugSNA("printer circuit=%s "+format, append([]any{id}, args...)...)
		},
		Notef: func(format string, args ...any) {
			log.Printf("printer circuit %s: "+format, append([]any{id}, args...)...)
		},
	})
	if err != nil {
		reject(wire.OpenFailure_OPEN_FAILURE_FORBIDDEN)
		return
	}
	spool.device = controller.DeviceName()
	c := &printerCircuit{id: id, source: source, xid: activation, controller: controller, spool: spool, segments: piu.NewReassembler(printerMaxPIU),
		inboundAllowance: printerReceiveAllowance, outboundLimit: open.SourceReceiveAllowanceBytes}
	if open.SourceRoute != nil {
		c.route = proto.Clone(open.SourceRoute).(*wire.RouteReference)
	}
	c.link = newNativeLink(s, c)
	s.mu.Lock()
	s.circuits[id] = c
	s.mu.Unlock()
	if err := s.hub.decision(s.hub.local, &wire.OpenDecision{CircuitId: open.CircuitId, Accept: true, ReceiveAllowanceBytes: c.inboundAllowance}); err != nil {
		c.mu.Lock()
		s.end(c, "open failed")
		c.mu.Unlock()
		return
	}
	log.Printf("printer circuit open: circuit=%s owner=%s host=%s.%s/%s", id, source.OwnerID, source.NetID, source.CP, source.LU)
}

func (s *localPrinterService) type1(c *printerCircuit, input *wire.DlcType1) error {
	if input == nil || input.Dsap != 4 || input.Ssap != 4 || len(input.Information) > 255 {
		return errors.New("invalid DLC type 1 event")
	}
	var out []byte
	switch input.Kind {
	case wire.Type1Kind_TYPE1_KIND_XID:
		// After activation, answer one further XID command and ignore
		// responses, as the V5R4 link does when it settles.
		if c.xid.Ready() && (input.Response || c.xidReadyReplied) {
			return nil
		}
		if c.xid.Ready() {
			c.xidReadyReplied = true
		}
		var err error
		if len(input.Information) == 0 {
			out, err = c.xid.OnNull()
		} else {
			out, err = c.xid.OnPeer(input.Information)
		}
		if err != nil {
			return err
		}
	case wire.Type1Kind_TYPE1_KIND_TEST:
		if input.Response {
			return nil
		}
		out = append([]byte(nil), input.Information...)
	default:
		return errPrinterCircuit
	}
	response := &wire.DlcType1{Kind: input.Kind, Response: !input.Response, PollFinal: input.PollFinal, Dsap: 4, Ssap: 4, Information: out}
	if err := s.hub.event(s.hub.local, &wire.CircuitEvent{CircuitId: uuidBytes(c.id), Event: &wire.CircuitEvent_Type1{Type1: response}}); err != nil {
		return err
	}
	if input.Kind == wire.Type1Kind_TYPE1_KIND_XID {
		return c.xid.ConfirmSent(out)
	}
	return nil
}

func (s *localPrinterService) information(c *printerCircuit, data []byte) error {
	if !c.xid.Ready() {
		return errors.New("SNA information before XID3 activation")
	}
	// A relay with a 1496-byte BTU segments the 1545-byte PIUs that carry
	// 1536-byte RUs; the controller only sees whole PIUs.
	whole, err := c.segments.Feed(data)
	if err != nil {
		return err
	}
	var out [][]byte
	if whole != nil && !c.link.receive(whole) {
		if out, err = c.controller.Receive(whole); err != nil {
			return err
		}
	}
	if err := s.send(c, out); err != nil {
		return err
	}
	// The window stays printerReceiveAllowance: grant what was consumed.
	c.inboundAllowance += uint64(len(data))
	return s.hub.credit(s.hub.local, &wire.CircuitCredit{CircuitId: uuidBytes(c.id), AllowanceBytes: c.inboundAllowance})
}

// maxBTU is the largest BTU sent on the circuit: printerMaxBTU, or less
// when the guest's XID3 asks for smaller ones.
func (c *printerCircuit) maxBTU() int {
	if n := c.xid.PeerMaxBTU(); n >= 16 && n < printerMaxBTU {
		return n
	}
	return printerMaxBTU
}

// send queues controller output, segmented to the circuit BTU, and sends
// what the router's credit allows.
func (s *localPrinterService) send(c *printerCircuit, out [][]byte) error {
	c.tx.Lock()
	defer c.tx.Unlock()
	for _, reply := range out {
		segments, err := piu.Segment(reply, c.maxBTU())
		if err != nil {
			return err
		}
		for _, segment := range segments {
			if c.backlogBytes+len(segment) > maxPrinterBacklog {
				return errors.New("printer circuit backlog exceeded")
			}
			c.backlog = append(c.backlog, segment)
			c.backlogBytes += len(segment)
		}
	}
	return s.flush(c)
}

// run drives the controllers' timers (the controller-session retry after
// the 5494 controller description is varied off and on) until ctx ends.
func (s *localPrinterService) run(ctx context.Context) {
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			s.tick()
		}
	}
}

func (s *localPrinterService) tick() {
	if s.manualTick.Load() {
		return
	}
	s.tickControllers()
	s.mu.Lock()
	circuits := make([]*printerCircuit, 0, len(s.circuits))
	for _, c := range s.circuits {
		circuits = append(circuits, c)
	}
	s.mu.Unlock()
	for _, c := range circuits {
		// A circuit busy with spool or commit work catches up next tick.
		if !c.mu.TryLock() {
			continue
		}
		if !c.ended {
			out, err := c.controller.Tick()
			if err == nil {
				err = s.send(c, out)
			}
			if err != nil {
				log.Printf("printer circuit %s reset: %v (timer, phase=%s)", c.id, err, c.controller.Phase())
				s.end(c, "reset")
				s.hub.resetCircuit(c.id, wire.ResetReason_RESET_REASON_PROTOCOL)
			}
		}
		c.mu.Unlock()
	}
}

// flush sends queued PIUs, in order, within the router's credit. It
// requires c.tx.
func (s *localPrinterService) flush(c *printerCircuit) error {
	for len(c.backlog) != 0 {
		next := c.backlog[0]
		if c.outboundSent+uint64(len(next)) > c.outboundLimit {
			return nil
		}
		if err := s.hub.event(s.hub.local, &wire.CircuitEvent{CircuitId: uuidBytes(c.id), Event: &wire.CircuitEvent_SnaInformation{SnaInformation: next}}); err != nil {
			return err
		}
		if _, present := s.hub.circuits.Load(c.id); !present {
			return errors.New("printer circuit ended while sending")
		}
		c.outboundSent += uint64(len(next))
		c.backlog = c.backlog[1:]
		c.backlogBytes -= len(next)
	}
	c.backlog = nil
	return nil
}
