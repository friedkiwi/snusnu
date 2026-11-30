package server

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"sync"
	"time"

	wire "github.com/friedkiwi/snusnu/concentrator/internal/wire/routesv1"
	"github.com/friedkiwi/snusnu/sna/piu"
	"github.com/friedkiwi/snusnu/sna/services/printer/rws"
	"github.com/friedkiwi/snusnu/sna/xid3"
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
	id               string
	source           LocalPeer
	xid              *xid3.Activation
	xidReadyReplied  bool
	controller       *rws.Controller
	segments         *piu.Reassembler
	spool            *printerCircuitSpool
	inboundAllowance uint64
	outboundLimit    uint64 // cumulative bytes the router allows us to send
	outboundSent     uint64
	backlog          [][]byte
	backlogBytes     int
}

// localPrinterService is invoked by the hub's single local-delivery
// goroutine, like localSNAService, and by its own timer goroutine; mu
// serializes the two.
type localPrinterService struct {
	mu       sync.Mutex
	hub      *routerHub
	circuits map[string]*printerCircuit
	// Tests replace these to reproduce captured exchanges byte for byte.
	rand io.Reader
	now  func() time.Time
}

func newLocalPrinterService(h *routerHub) *localPrinterService {
	return &localPrinterService{hub: h, circuits: make(map[string]*printerCircuit)}
}

// printerCircuitSpool stores one circuit's files for its authenticated
// owner. The device name and owner never come from printer data.
type printerCircuitSpool struct {
	a      *App
	source LocalPeer
	device string
	spool  printerSpool
}

func (s *printerCircuitSpool) Append(data []byte) error { return s.spool.append(s.a.printDir, data) }

func (s *printerCircuitSpool) Commit() error {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	return s.spool.finish(ctx, s.a, s.source, s.device)
}

func (s *printerCircuitSpool) Discard() { s.spool.close() }

// removeStalePrinterSpools deletes partial files left by an earlier process;
// their circuits ended with it, so the host must resend those files.
func removeStalePrinterSpools(dir string) {
	for _, pattern := range []string{"printer-*.partial", "printer-probe-*.partial"} {
		matches, _ := filepath.Glob(filepath.Join(dir, pattern))
		for _, path := range matches {
			os.Remove(path)
		}
	}
}

func (s *localPrinterService) handle(envelope *wire.WsEnvelope, source LocalPeer) {
	if envelope == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if open := envelope.GetIncomingOpen(); open != nil {
		s.open(open, source)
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
	c := s.circuits[id]
	if c == nil {
		return
	}
	if envelope.GetCircuitClose() != nil || envelope.GetCircuitReset() != nil {
		s.end(c, "circuit ended")
		return
	}
	var err error
	if credit := envelope.GetCircuitCredit(); credit != nil {
		if credit.AllowanceBytes > c.outboundLimit {
			c.outboundLimit = credit.AllowanceBytes
		}
		err = s.flush(c)
	}
	if event := envelope.GetCircuitEvent(); event != nil {
		switch value := event.Event.(type) {
		case *wire.CircuitEvent_Type1:
			err = s.type1(c, value.Type1)
		case *wire.CircuitEvent_LinkReady:
			if !c.xid.Ready() || c.xid.PeerName() != c.source.NetID+"."+c.source.CP {
				err = fmt.Errorf("link ready before XID3 activation with %s.%s (ready=%t peer=%s)", c.source.NetID, c.source.CP, c.xid.Ready(), c.xid.PeerName())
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

func (s *localPrinterService) end(c *printerCircuit, why string) {
	c.controller.Close()
	delete(s.circuits, c.id)
	s.hub.a.debugSNA("printer circuit=%s %s files=%d", c.id, why, c.controller.Files())
}

func (s *localPrinterService) open(open *wire.IncomingOpen, source LocalPeer) {
	id, ok := uuidString(open.CircuitId)
	reject := func(reason wire.OpenFailure) {
		_ = s.hub.decision(s.hub.local, &wire.OpenDecision{CircuitId: open.CircuitId, Reason: reason})
	}
	if !ok || !source.SNAPeer().Valid() || source.RouterID == "" || open.Target == nil || len(s.circuits) >= maxPrinterCircuits {
		reject(wire.OpenFailure_OPEN_FAILURE_FORBIDDEN)
		return
	}
	// AnyNet circuits carry the same LU 6.2 sessions but need a separate
	// carrier adapter; only native DLC is served today.
	if open.Profile != wire.CircuitProfile_CIRCUIT_PROFILE_NATIVE_DLC {
		reject(wire.OpenFailure_OPEN_FAILURE_UNSUPPORTED)
		return
	}
	local, err := rws.XID(printerControllerLU, [4]byte{0xff, 0xf1, 0x23, 0x46})
	if err != nil {
		reject(wire.OpenFailure_OPEN_FAILURE_FORBIDDEN)
		return
	}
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
	})
	if err != nil {
		reject(wire.OpenFailure_OPEN_FAILURE_FORBIDDEN)
		return
	}
	spool.device = controller.DeviceName()
	c := &printerCircuit{id: id, source: source, xid: activation, controller: controller, spool: spool, segments: piu.NewReassembler(printerMaxPIU),
		inboundAllowance: printerReceiveAllowance, outboundLimit: open.SourceReceiveAllowanceBytes}
	s.circuits[id] = c
	if err := s.hub.decision(s.hub.local, &wire.OpenDecision{CircuitId: open.CircuitId, Accept: true, ReceiveAllowanceBytes: c.inboundAllowance}); err != nil {
		delete(s.circuits, id)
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
	if whole != nil {
		if out, err = c.controller.Receive(whole); err != nil {
			return err
		}
	}
	if err := s.send(c, out); err != nil {
		return err
	}
	if c.inboundAllowance+uint64(len(data)) > 1<<32 {
		return errors.New("printer circuit inbound credit overflow")
	}
	c.inboundAllowance += uint64(len(data))
	return s.hub.credit(s.hub.local, &wire.CircuitCredit{CircuitId: uuidBytes(c.id), AllowanceBytes: c.inboundAllowance})
}

// send queues controller output, segmented to the circuit BTU, and sends
// what the router's credit allows.
func (s *localPrinterService) send(c *printerCircuit, out [][]byte) error {
	for _, reply := range out {
		segments, err := piu.Segment(reply, printerMaxBTU)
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
	s.mu.Lock()
	defer s.mu.Unlock()
	for id, c := range s.circuits {
		out, err := c.controller.Tick()
		if err == nil {
			err = s.send(c, out)
		}
		if err != nil {
			log.Printf("printer circuit %s reset: %v (timer, phase=%s)", id, err, c.controller.Phase())
			s.end(c, "reset")
			s.hub.resetCircuit(id, wire.ResetReason_RESET_REASON_PROTOCOL)
		}
	}
}

// flush sends queued PIUs, in order, within the router's credit.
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
