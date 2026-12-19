package server

import (
	"context"
	"errors"
	"fmt"
	"log"
	"sync"
	"time"

	"github.com/friedkiwi/snusnu/concentrator/internal/store"
	wire "github.com/friedkiwi/snusnu/concentrator/internal/wire/routesv1"
	"github.com/friedkiwi/snusnu/sna/lu62"
	"github.com/friedkiwi/snusnu/sna/services/aping"
)

// Node probes: two scheduled tasks find out whether the systems in the
// directory are up. node-reachability asks each router whether the node
// behind each of its CP routes is on its LAN (a connected LLC2 link, or an
// answer to an LLC TEST command; NodeProbe). node-aping runs APING from
// SNUSNU.PING to each LU 6.2 route, as VFYAPPCCNN would, and records the
// system type the partner's APINGD reports. Results are stored per owner
// and name (store.NodeStatus) and shown in the directory.

const (
	// nodeProbeWait bounds the wait for a router's NodeProbeResult; the
	// router gives up on a silent node within about 6 seconds.
	nodeProbeWait = 15 * time.Second
	// nodeProbeParallel and apingParallel bound the probes in flight.
	nodeProbeParallel = 16
	apingParallel     = 4
	// apingTimeout bounds one APING from Start to the echo.
	apingTimeout = 60 * time.Second
	// apingSkipDown skips APING to a CP's LUs while its last reachability
	// result, at most this old, says it did not answer.
	apingSkipDown = 15 * time.Minute
	// nodeStatusRetention keeps the state of names no longer probed.
	nodeStatusRetention = 30 * 24 * time.Hour
	nodeProbeLocalLU    = "SNUSNU.PING"
)

// probeWaiters correlates NodeProbe requests with their results.
type probeWaiters struct {
	mu      sync.Mutex
	next    uint64
	waiting map[probeKey]chan *wire.NodeProbeResult
}

type probeKey struct {
	session *routerSession
	id      uint64
}

// probeNode asks the router of session about the node behind its CP route
// ref. ok is false when the router did not answer in time: it may predate
// NodeProbe, so that means nothing about the node.
func (h *routerHub) probeNode(ctx context.Context, session *routerSession, ref *wire.RouteReference) (result *wire.NodeProbeResult, ok bool) {
	w := &h.probes
	w.mu.Lock()
	if w.waiting == nil {
		w.waiting = make(map[probeKey]chan *wire.NodeProbeResult)
	}
	w.next++
	key := probeKey{session, w.next}
	ch := make(chan *wire.NodeProbeResult, 1)
	w.waiting[key] = ch
	w.mu.Unlock()
	defer func() {
		w.mu.Lock()
		delete(w.waiting, key)
		w.mu.Unlock()
	}()
	if !h.send(session, &wire.WsEnvelope{Body: &wire.WsEnvelope_NodeProbe{NodeProbe: &wire.NodeProbe{ProbeId: key.id, Target: ref}}}, "", 0) {
		return nil, false
	}
	timer := time.NewTimer(nodeProbeWait)
	defer timer.Stop()
	select {
	case r := <-ch:
		return r, true
	case <-timer.C:
	case <-ctx.Done():
	case <-session.done:
	}
	return nil, false
}

// probeResult delivers a router's NodeProbeResult; a late or unknown one
// is ignored.
func (h *routerHub) probeResult(session *routerSession, r *wire.NodeProbeResult) error {
	if r == nil {
		return protocolError("empty node probe result")
	}
	w := &h.probes
	w.mu.Lock()
	ch := w.waiting[probeKey{session, r.ProbeId}]
	w.mu.Unlock()
	if ch != nil {
		select {
		case ch <- r:
		default:
		}
	}
	return nil
}

// nodeTarget is one route a probe task visits.
type nodeTarget struct {
	session          *routerSession
	ref              *wire.RouteReference
	name             store.NodeName
	hostingCP        string // LU targets
	routerName, kind string
	// nativeOnly: the LU's route takes native circuits only (a System/36
	// LEN node). Its node runs no APINGD and no SessionV1 circuit reaches
	// it, so APING does not apply.
	nativeOnly bool
}

// nodeTargets lists the live CP routes (cp) and LU 6.2 routes (lu) of
// connected routers, each name once.
func (h *routerHub) nodeTargets() (cps, lus []nodeTarget) {
	seen := map[string]bool{}
	for _, s := range h.sessions() {
		if s.local || s.closed.Load() || !h.current(s) {
			continue
		}
		s.mu.Lock()
		if s.snapshot != nil {
			for _, route := range s.snapshot.Routes {
				ref := &wire.RouteReference{RouterId: uuidBytes(s.router.ID), Epoch: uuidBytes(s.epoch), RouteId: route.Id, RouteGeneration: route.Generation}
				if cp := route.GetControlPoint(); cp != nil {
					if cp.Netid != s.allowedNetID || seen["C"+s.router.OwnerID+cp.Netid+"."+cp.Name] {
						continue
					}
					seen["C"+s.router.OwnerID+cp.Netid+"."+cp.Name] = true
					cps = append(cps, nodeTarget{session: s, ref: ref, kind: "CP", routerName: s.router.DisplayName,
						name: store.NodeName{OwnerID: s.router.OwnerID, NetID: cp.Netid, Name: cp.Name}})
					continue
				}
				unit := route.GetLogicalUnit()
				if !sourceLUValid(s, route) || !sourceLUSupports62(route) || seen["L"+s.router.OwnerID+unit.Lu.Netid+"."+unit.Lu.Name] {
					continue
				}
				seen["L"+s.router.OwnerID+unit.Lu.Netid+"."+unit.Lu.Name] = true
				lus = append(lus, nodeTarget{session: s, ref: ref, kind: "LU", routerName: s.router.DisplayName, hostingCP: unit.HostingCp.Name,
					name: store.NodeName{OwnerID: s.router.OwnerID, NetID: unit.Lu.Netid, Name: unit.Lu.Name}, nativeOnly: route.GetNativeOnly()})
			}
		}
		s.mu.Unlock()
	}
	return cps, lus
}

// parallel runs fn for each target, at most n at once, until ctx ends.
func parallel(ctx context.Context, targets []nodeTarget, n int, fn func(nodeTarget)) {
	sem := make(chan struct{}, n)
	var wg sync.WaitGroup
	for _, t := range targets {
		select {
		case sem <- struct{}{}:
		case <-ctx.Done():
			wg.Wait()
			return
		}
		wg.Add(1)
		go func() {
			defer func() { <-sem; wg.Done() }()
			fn(t)
		}()
	}
	wg.Wait()
}

// nodeReachabilityTask probes every CP route and stores the answers.
func (a *App) nodeReachabilityTask(ctx context.Context) (string, error) {
	cps, _ := a.hub.nodeTargets()
	var mu sync.Mutex
	var up, down, unknown int
	var firstErr error
	parallel(ctx, cps, nodeProbeParallel, func(t nodeTarget) {
		r, ok := a.hub.probeNode(ctx, t.session, t.ref)
		reach := ""
		if ok {
			switch r.Reachability {
			case wire.NodeReachability_NODE_REACHABILITY_LINK_ACTIVE:
				reach = store.ReachLink
			case wire.NodeReachability_NODE_REACHABILITY_ANSWERED:
				reach = store.ReachAnswered
			case wire.NodeReachability_NODE_REACHABILITY_NO_ANSWER:
				reach = store.ReachNoAnswer
			}
		}
		var err error
		if reach != "" {
			err = a.DB.RecordNodeReach(ctx, t.name, reach, int64(r.GetRttMicros()))
		}
		mu.Lock()
		defer mu.Unlock()
		switch reach {
		case store.ReachLink, store.ReachAnswered:
			up++
		case store.ReachNoAnswer:
			down++
		default:
			unknown++
		}
		if err != nil && firstErr == nil {
			firstErr = err
		}
	})
	removed, err := a.DB.CleanupNodeStatus(ctx, store.Now()-int64(nodeStatusRetention/time.Second))
	if firstErr == nil {
		firstErr = err
	}
	return fmt.Sprintf("Probed %d control points: %d up, %d not answering, %d unknown; removed %d stale results.", len(cps), up, down, unknown, removed), firstErr
}

// nodeAPINGTask runs APING to every LU 6.2 route and stores the outcome.
// It runs one APING at a time per owner: each holds up to two of the
// owner's service circuits, which the owner's TN5250 pass-throughs share.
func (a *App) nodeAPINGTask(ctx context.Context) (string, error) {
	if a.prober == nil {
		return "The local SNA services are not running.", nil
	}
	_, lus := a.hub.nodeTargets()
	byOwner := map[string][]nodeTarget{}
	var owners []nodeTarget
	for _, t := range lus {
		if byOwner[t.name.OwnerID] == nil {
			owners = append(owners, t)
		}
		byOwner[t.name.OwnerID] = append(byOwner[t.name.OwnerID], t)
	}
	var mu sync.Mutex
	var ok, refused, failed, skipped, notApplicable int
	var firstErr error
	count := func(n *int, err error) {
		mu.Lock()
		defer mu.Unlock()
		*n++
		if err != nil && firstErr == nil {
			firstErr = err
		}
	}
	parallel(ctx, owners, apingParallel, func(first nodeTarget) {
		for _, t := range byOwner[first.name.OwnerID] {
			if ctx.Err() != nil {
				return
			}
			if t.nativeOnly {
				count(&notApplicable, a.DB.RecordNodeAPINGNotApplicable(ctx, t.name))
				continue
			}
			cp, err := a.DB.NodeStatus(ctx, store.NodeName{OwnerID: t.name.OwnerID, NetID: t.name.NetID, Name: t.hostingCP})
			if err == nil && cp.Reach == store.ReachNoAnswer && store.Now()-cp.ReachCheckedAt < int64(apingSkipDown/time.Second) {
				count(&skipped, nil)
				continue
			}
			r := a.prober.aping(ctx, t)
			if ctx.Err() != nil {
				return // cancelled: nothing learned
			}
			errText := ""
			if r.Err != nil {
				errText = r.Err.Error()
			}
			err = a.DB.RecordNodeAPING(ctx, t.name, r.Err == nil, r.Reached, r.SystemType, (r.Allocate + r.Echo).Milliseconds(), errText)
			switch {
			case r.Err == nil:
				count(&ok, err)
			case r.Reached:
				count(&refused, err)
			default:
				count(&failed, err)
			}
		}
	})
	return fmt.Sprintf("APING to %d LUs: %d answered, %d without APINGD or refusing it, %d not reached, %d skipped (control point not answering), %d not applicable (native-only).", len(lus), ok, refused, failed, skipped, notApplicable), firstErr
}

// nodeProber runs APINGs as SNUSNU.PING. Its circuits share PING's local
// service with the APINGD responder: handle takes the envelopes of its
// own circuits and passes the rest on.
type nodeProber struct {
	h *routerHub
	// link returns the up native link of an end node attached directly to
	// SVC, or nil: its sessions go on that link, not on a router circuit.
	link     func(LocalPeer) *nativeLink
	mu       sync.Mutex
	opens    map[uint64]*apingRun
	circuits map[string]*apingRun
}

// apingRun is one APING; mu serializes its carrier and source.
type apingRun struct {
	mu  sync.Mutex
	k   *circuitCarrier
	src *aping.Source
}

func newNodeProber(h *routerHub) *nodeProber {
	return &nodeProber{h: h, link: func(LocalPeer) *nativeLink { return nil },
		opens: make(map[uint64]*apingRun), circuits: make(map[string]*apingRun)}
}

// linkReceive and linkEnded take the units and the loss of a run's
// sessions on a native link.
func (r *apingRun) linkReceive(c *carrierCircuit, u lu62.Unit) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.k.linkUnit(c, u)
}

func (r *apingRun) linkEnded(c *carrierCircuit) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.k.linkLost(c)
}

// handle wraps the handler of the PING service.
func (p *nodeProber) handle(next func(*wire.WsEnvelope, LocalPeer)) func(*wire.WsEnvelope, LocalPeer) {
	return func(envelope *wire.WsEnvelope, peer LocalPeer) {
		if result := envelope.GetOpenResult(); result != nil {
			p.mu.Lock()
			run := p.opens[result.RequestId]
			delete(p.opens, result.RequestId)
			p.mu.Unlock()
			if run == nil {
				next(envelope, peer)
				return
			}
			run.mu.Lock()
			run.k.openResult(result)
			run.mu.Unlock()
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
		}
		if id, ok := uuidString(idBytes); ok {
			p.mu.Lock()
			run := p.circuits[id]
			p.mu.Unlock()
			if run != nil {
				run.mu.Lock()
				if c := run.k.circuit(id); c != nil {
					run.k.envelope(c, envelope)
				}
				run.mu.Unlock()
				return
			}
		}
		next(envelope, peer)
	}
}

// aping runs one APING to target and returns its outcome once its
// sessions have ended (or the carrier gave up on them).
func (p *nodeProber) aping(ctx context.Context, t nodeTarget) aping.Result {
	partner := t.name.NetID + "." + t.name.Name
	label := "node probe APING " + partner
	src, err := aping.NewSource(aping.Config{LocalLU: nodeProbeLocalLU, PartnerLU: partner, EchoBytes: 16, Timeout: apingTimeout})
	if err != nil {
		return aping.Result{Err: err}
	}
	run := &apingRun{src: src}
	k := newCircuitCarrier(p.h, src, label)
	k.track = func(c *carrierCircuit) {
		p.mu.Lock()
		if c.id != "" {
			p.circuits[c.id] = run
		} else if c.requestID != 0 {
			p.opens[c.requestID] = run
		}
		p.mu.Unlock()
	}
	k.untrack = func(c *carrierCircuit) {
		p.mu.Lock()
		if c.id != "" && p.circuits[c.id] == run {
			delete(p.circuits, c.id)
		}
		if c.requestID != 0 && p.opens[c.requestID] == run {
			delete(p.opens, c.requestID)
		}
		p.mu.Unlock()
	}
	k.fail = func(why string) { log.Printf("%s: ended: %s", label, why) }
	// An end node on a native link to SVC is reached on that link; its
	// router cannot carry a session circuit to it.
	peer := LocalPeer{RouterID: t.session.router.ID, OwnerID: t.name.OwnerID, NetID: t.name.NetID, CP: t.hostingCP, LU: t.name.Name}
	k.owner = run
	k.linkOpen = func(lu62.Output) *nativeLink { return p.link(peer) }
	routeID := p.h.localServices.routeIDFor("PING")
	k.openCircuit = func(lu62.Output) (uint64, error) {
		return p.h.localServices.openAs(routeID, t.ref, t.name.OwnerID, printerSessionAllowance)
	}
	run.k = k
	run.mu.Lock()
	outs, err := src.Start()
	if err == nil {
		k.dispatch(outs)
	}
	run.mu.Unlock()
	if err != nil {
		return aping.Result{Err: err}
	}
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			run.mu.Lock()
			k.dispatch(src.Close())
			k.closeAll()
			run.mu.Unlock()
			return aping.Result{Err: ctx.Err()}
		case <-tick.C:
		}
		run.mu.Lock()
		k.tick()
		done := k.ended || src.Done() && k.idle()
		if done && !k.idle() {
			k.closeAll()
		}
		finished, result := src.Finished(), src.Result()
		run.mu.Unlock()
		if done {
			if !finished {
				result.Err = errors.Join(aping.ErrAPING, errors.New("the sessions ended early"))
			}
			return result
		}
	}
}
