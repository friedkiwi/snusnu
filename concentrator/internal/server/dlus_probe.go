package server

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"log"
	"os"
	"strings"
	"time"

	"google.golang.org/protobuf/proto"

	wire "github.com/friedkiwi/snusnu/concentrator/internal/wire/routesv1"
	"github.com/friedkiwi/snusnu/sna/appn"
	"github.com/friedkiwi/snusnu/sna/lu62"
	"github.com/friedkiwi/snusnu/sna/services/dlur"
)

// A DLUS probe asks a VTAM whether it serves SNUSNU.SVC as a dependent LU
// requester: SVC binds its CPSVRMGR session to the VTAM's CP, takes the
// VTAM's own CPSVRMGR session, sends one REQACTPU for an internal PU and
// records what comes back. It never answers ACTPU or ACTLU: the pipe ends
// after the first answers, which VTAM treats as the PU's loss.

// dlusProbeTime bounds one probe; dlusProbeLinger is how long it waits for
// more flows after the DLUS answered the REQACTPU.
const (
	dlusProbeTime   = 60 * time.Second
	dlusProbeLinger = 10 * time.Second
)

// dlusProbeDefaultNodeID is the internal PU's IDBLK and IDNUM unless
// SNUSNU_DLUS_PROBE_NODE_ID sets them.
const dlusProbeDefaultNodeID = "05DE0001"

// dlurKey keys a DLUR pipe in the service's servers.
func dlurKey(ownerID, dlusCP string) string { return "dlur/" + ownerID + "/" + dlusCP }

// dlusProbeTask probes the DLUS that SNUSNU_DLUS_PROBE_CP names.
func (a *App) dlusProbeTask(ctx context.Context) (string, error) {
	if a.appn == nil {
		return "The local SNA services are not running.", nil
	}
	target := strings.ToUpper(strings.TrimSpace(os.Getenv("SNUSNU_DLUS_PROBE_CP")))
	if target == "" {
		return "No DLUS to probe: SNUSNU_DLUS_PROBE_CP is not set.", nil
	}
	idText := strings.TrimSpace(os.Getenv("SNUSNU_DLUS_PROBE_NODE_ID"))
	if idText == "" {
		idText = dlusProbeDefaultNodeID
	}
	nodeID, err := dlur.ParseNodeID(strings.ToUpper(idText))
	if err != nil {
		return "", err
	}
	puName := strings.ToUpper(strings.TrimSpace(os.Getenv("SNUSNU_DLUS_PROBE_PU")))
	_, lus := a.hub.nodeTargets()
	for _, t := range lus {
		if t.name.NetID+"."+t.name.Name == target {
			return a.appn.probeDLUS(ctx, t, nodeID, puName)
		}
	}
	return fmt.Sprintf("%s is not an LU 6.2 route of a connected router.", target), nil
}

// dlusProbe is one probe: SVC's half of a CPSVRMGR pipe.
type dlusProbe struct {
	svc    *appnService
	owner  *appnOwner
	dlus   string
	peer   LocalPeer
	ref    *wire.RouteReference
	nodeID uint32
	puName string
	pcid   [8]byte

	deadline time.Time
	answered time.Time // when the DLUS answered the REQACTPU
	findings []string
	finished bool
	done     chan struct{}

	out      lu62.Session
	outBind  lu62.Unit
	outHS    *lu62.HalfSession
	outConv  *lu62.Conversation
	bindSent bool

	in      lu62.Session
	inHS    *lu62.HalfSession
	inConv  *lu62.Conversation
	inTP    []byte
	records []byte
}

// probeDLUS runs one probe toward t and returns what it found.
func (s *appnService) probeDLUS(ctx context.Context, t nodeTarget, nodeID uint32, puName string) (string, error) {
	dlus := t.name.NetID + "." + t.name.Name
	p := &dlusProbe{svc: s, dlus: dlus, nodeID: nodeID, puName: puName,
		ref:      proto.Clone(t.ref).(*wire.RouteReference),
		peer:     LocalPeer{RouterID: t.session.router.ID, OwnerID: t.name.OwnerID, NetID: t.name.NetID, CP: t.hostingCP, LU: t.name.Name},
		deadline: time.Now().Add(dlusProbeTime), done: make(chan struct{})}
	_, _ = rand.Read(p.pcid[:])
	key := dlurKey(t.name.OwnerID, dlus)
	s.mu.Lock()
	busy := s.servers[key] != nil
	s.mu.Unlock()
	if busy {
		return fmt.Sprintf("A DLUR pipe to %s is already running.", dlus), nil
	}
	label := fmt.Sprintf("DLUS probe owner=%s DLUS=%s", t.name.OwnerID, dlus)
	o, err := s.newOwner(p, label, key)
	if err != nil {
		return "", err
	}
	p.owner = o
	o.k.openCircuit = p.openCircuit
	o.mu.Lock()
	if err := p.openOut(); err != nil {
		o.k.end(err.Error())
		s.settle(o)
		o.mu.Unlock()
		return "", err
	}
	p.logf("binding CPSVRMGR from %s, node ID %08X", appnServerCP, nodeID)
	o.k.deliver(p.take(), nil)
	s.settle(o)
	o.mu.Unlock()

	select {
	case <-p.done:
	case <-ctx.Done():
	case <-time.After(dlusProbeTime + carrierUnbindWait):
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	if !o.k.ended && !o.k.idle() {
		o.k.closeAll()
	}
	s.settle(o)
	if len(p.findings) == 0 {
		return dlus + ": no answer.", ctx.Err()
	}
	return dlus + ": " + strings.Join(p.findings, "; ") + ".", nil
}

func (p *dlusProbe) logf(format string, args ...any) {
	log.Printf(p.owner.label+": "+format, args...)
}

// note records a finding and logs it.
func (p *dlusProbe) note(format string, args ...any) {
	f := fmt.Sprintf(format, args...)
	p.findings = append(p.findings, f)
	p.logf("%s", f)
}

// finish ends the probe: an UNBIND on each session still bound.
func (p *dlusProbe) finish() {
	if p.finished {
		return
	}
	p.finished = true
	for _, hs := range []*lu62.HalfSession{p.outHS, p.inHS} {
		if hs != nil && !hs.Closed() {
			hs.Unbind()
		}
	}
	if p.outHS == nil && p.inHS == nil {
		p.ended()
	}
}

// ended reports the end of the probe's last session.
func (p *dlusProbe) ended() {
	select {
	case <-p.done:
	default:
		close(p.done)
	}
}

func (p *dlusProbe) openCircuit(lu62.Output) (uint64, error) {
	routeID := p.svc.hub.localServices.routeIDFor("SVC")
	return p.svc.request(p.owner, func() (uint64, error) {
		return p.svc.hub.localServices.openSession(routeID, p.ref, p.peer, printerSessionAllowance)
	})
}

func (p *dlusProbe) openOut() error {
	var pcid [8]byte
	var instance [7]byte
	_, _ = rand.Read(pcid[:])
	_, _ = rand.Read(instance[:5])
	bind, _, err := lu62.BuildBind(lu62.BindParams{Profile: lu62.ProfileCPSVRMGR, PLU: appnServerCP, SLU: p.dlus, Mode: dlur.PipeMode,
		Instance: &instance, PCID: pcid, COS: dlur.PipeCOS, TPF: 4})
	if err != nil {
		return err
	}
	p.out, p.outBind = lu62.Session{Initiator: lu62.LocalInitiated, Number: 1}, bind
	return nil
}

func (p *dlusProbe) take() []lu62.Output {
	var outs []lu62.Output
	if p.out.Valid() && !p.bindSent {
		p.bindSent = true
		outs = append(outs, lu62.Output{Session: p.out, Open: &lu62.Open{LocalLU: appnServerCP, PartnerLU: p.dlus, Mode: dlur.PipeMode}, Unit: p.outBind.Clone()})
	}
	if p.outHS != nil {
		for _, u := range p.outHS.Take() {
			outs = append(outs, lu62.Output{Session: p.out, Unit: u})
		}
	}
	if p.inHS != nil {
		for _, u := range p.inHS.Take() {
			outs = append(outs, lu62.Output{Session: p.in, Unit: u})
		}
	}
	return outs
}

func (p *dlusProbe) Receive(session lu62.Session, u lu62.Unit) ([]lu62.Output, error) {
	var err error
	switch {
	case session.Initiator == lu62.PartnerInitiated && u.IsBindRequest():
		return p.bind(session, u)
	case session == p.out && u.IsBindResponse():
		err = p.bound(u)
	case session == p.out && p.outConv != nil:
		err = p.outbound(u)
	case session == p.in && p.inConv != nil:
		err = p.inbound(u)
	default:
		err = fmt.Errorf("unit on unknown CPSVRMGR session %s", session)
	}
	if err != nil {
		return nil, err
	}
	return p.take(), nil
}

// bound sends the REQACTPU on SVC's session.
func (p *dlusProbe) bound(u lu62.Unit) error {
	if u.Negative() {
		sense := ""
		if len(u.RU) >= 4 {
			sense = fmt.Sprintf(" sense %X", u.RU[:4])
		}
		p.note("CPSVRMGR BIND refused%s", sense)
		p.finish()
		return nil
	}
	hs, err := lu62.NewHalfSession(p.out, true, p.outBind, u)
	if err != nil {
		return err
	}
	hs.SetForm(localManagementForm)
	p.outHS = hs
	p.outConv = lu62.NewConversation(hs)
	p.outConv.SetForm(cpSessionForm)
	p.note("CPSVRMGR BIND accepted (RSP(BIND) %X)", u.RU[:min(27, len(u.RU))])
	e, err := dlur.RequestActivation(p.nodeID, p.puName, true, p.pcid, appnServerCP)
	if err != nil {
		return err
	}
	gds, err := e.Marshal()
	if err != nil {
		return err
	}
	var instance [6]byte
	var correlator [8]byte
	_, _ = rand.Read(instance[:])
	_, _ = rand.Read(correlator[:])
	fmh, err := dlur.Attach(appnServerCP, instance, 1, correlator)
	if err != nil {
		return err
	}
	if err := p.outConv.Attach(fmh); err != nil {
		return err
	}
	if err := p.outConv.Send(gds); err != nil {
		return err
	}
	p.logf("REQACTPU sent: %X", gds)
	return p.outConv.Flush(lu62.FlushEnd, false)
}

// outbound takes the DLUS's responses on SVC's session.
func (p *dlusProbe) outbound(u lu62.Unit) error {
	events, err := p.outConv.Receive(u)
	if err != nil {
		return err
	}
	for _, e := range events {
		switch e.Kind {
		case lu62.EventConfirm:
			p.outConv.Confirmed(e.Request)
		case lu62.EventError, lu62.EventNegative:
			p.note("DLUS answered sense %08X on SVC's session", e.Sense)
		case lu62.EventUnbound:
			p.note("DLUS ended SVC's session")
		case lu62.EventRecord:
			p.records = append(p.records, e.Record...)
		}
	}
	return nil
}

// bind accepts the DLUS's CPSVRMGR session.
func (p *dlusProbe) bind(session lu62.Session, u lu62.Unit) ([]lu62.Output, error) {
	if p.in.Valid() || p.finished {
		return []lu62.Output{{Session: session, Unit: lu62.NegativeBindResponse(u, 0x08050000)}}, nil
	}
	rsp, err := lu62.CPModeResponse(u, appnServerCP, dlur.PipeMode)
	if err != nil {
		p.note("DLUS's CPSVRMGR BIND refused: %v", err)
		return []lu62.Output{{Session: session, Unit: lu62.NegativeBindResponse(u, senseRouteSelection)}}, nil
	}
	hs, err := lu62.NewHalfSession(session, false, u, rsp)
	if err != nil {
		return nil, err
	}
	hs.SetForm(localManagementForm)
	p.in, p.inHS = session, hs
	p.inConv = lu62.NewConversation(hs)
	p.inConv.SetForm(cpSessionForm)
	p.note("DLUS bound its CPSVRMGR session")
	return append([]lu62.Output{{Session: session, Unit: rsp}}, p.take()...), nil
}

// inbound takes the DLUS's X'1500' conversations.
func (p *dlusProbe) inbound(u lu62.Unit) error {
	events, err := p.inConv.Receive(u)
	if err != nil {
		return err
	}
	for _, e := range events {
		switch e.Kind {
		case lu62.EventAttach:
			tp, err := appn.AttachTP(e.Attach)
			if err != nil {
				return err
			}
			p.inTP, p.records = append([]byte(nil), tp...), nil
		case lu62.EventRecord:
			p.records = append(p.records, e.Record...)
		case lu62.EventTurn, lu62.EventEnd:
			p.message()
		case lu62.EventConfirm:
			p.message()
			p.inConv.Confirmed(e.Request)
		case lu62.EventUnbound:
			p.note("DLUS ended its CPSVRMGR session")
		case lu62.EventError, lu62.EventNegative:
			p.note("DLUS reported sense %08X on its session", e.Sense)
		}
	}
	return nil
}

// message records one conversation from the DLUS.
func (p *dlusProbe) message() {
	records := p.records
	p.records = nil
	if len(records) == 0 {
		return
	}
	if string(p.inTP) != string(dlur.TPReceiveEncap) {
		p.note("DLUS attached TP %X", p.inTP)
		return
	}
	p.logf("X'1500' from the DLUS: %X", records)
	encaps, err := dlur.ParseAll(records)
	if err != nil {
		p.note("malformed flow from the DLUS: %v", err)
		return
	}
	for _, e := range encaps {
		piu, err := dlur.ParsePIU(e.PIU)
		if err != nil {
			p.note("malformed PIU from the DLUS: %v", err)
			continue
		}
		f := fmt.Sprintf("DLUS sent %s (local address %d)", piu.Describe(), piu.LocalAddr)
		if v, ok := e.Vector(dlur.CVCapabilities); ok {
			if c, err := dlur.ParseCapabilities(v.Data); err == nil {
				f += fmt.Sprintf(" with capabilities level %d, network node %t, DLUS %t, support X'%02X'", c.Level, !c.EndNode, c.DLUS, c.Support)
			}
		}
		p.note("%s", f)
		if rsp, _, _ := piu.Response(); rsp && p.answered.IsZero() {
			p.answered = time.Now()
		}
	}
}

func (p *dlusProbe) SessionEnded(session lu62.Session) ([]lu62.Output, error) {
	switch session {
	case p.out:
		p.outHS = nil
	case p.in:
		p.inHS = nil
	}
	if !p.finished {
		p.note("CPSVRMGR session %s ended", session)
		p.finish()
	}
	if p.outHS == nil && p.inHS == nil {
		p.ended()
	}
	return p.take(), nil
}

func (p *dlusProbe) OpenFailed(lu62.Session) ([]lu62.Output, error) {
	p.note("no circuit to the DLUS")
	p.finished = true
	p.ended()
	return nil, errors.New("SVC's CPSVRMGR session could not be opened")
}

// Tick ends the probe at its deadline, or once the DLUS answered and went
// quiet.
func (p *dlusProbe) Tick() ([]lu62.Output, error) {
	now := time.Now()
	if !p.finished && (now.After(p.deadline) || !p.answered.IsZero() && now.Sub(p.answered) >= dlusProbeLinger) {
		if p.answered.IsZero() {
			p.note("no answer to the REQACTPU")
		}
		p.finish()
	}
	return p.take(), nil
}
