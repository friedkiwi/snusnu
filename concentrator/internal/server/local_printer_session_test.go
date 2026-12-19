package server

import (
	"bytes"
	"context"
	"encoding/hex"
	"fmt"
	"io"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/friedkiwi/snusnu/concentrator/internal/store"
	wire "github.com/friedkiwi/snusnu/concentrator/internal/wire/routesv1"
	"github.com/friedkiwi/snusnu/sna/lu62"
	"github.com/friedkiwi/snusnu/sna/piu"
	"github.com/friedkiwi/snusnu/sna/services/printer"
	"github.com/friedkiwi/snusnu/sna/services/printer/rws"
	"github.com/gorilla/websocket"
	"golang.org/x/text/encoding/charmap"
	"google.golang.org/protobuf/proto"
)

// A session script is a captured native LLC exchange as a session carrier
// delivers it: each FID2 session (told apart by ODAI, DAF and OAF, as
// rws's FID2 adapter does) becomes one SESSION_V1 circuit.
type scriptUnit struct {
	session int
	unit    rws.Unit
}

type scriptStep struct {
	at  time.Time
	in  scriptUnit
	out []scriptUnit
}

type scriptSession struct {
	partner bool
	target  string // service LU of a partner session: SVC or PRINTER
}

type sessionScript struct {
	sessions []scriptSession
	steps    []scriptStep
	random   []byte
}

type fid2SessionKey struct {
	odai     bool
	daf, oaf byte
}

func fid2Unit(t *testing.T, data []byte) (fid2SessionKey, rws.Unit) {
	t.Helper()
	p, err := piu.ParseFID2(data)
	if err != nil {
		t.Fatalf("fixture PIU %x: %v", data, err)
	}
	return fid2SessionKey{odai: p.TH[0]&2 != 0, daf: p.TH[2], oaf: p.TH[3]},
		rws.Unit{Expedited: p.TH[0]&1 != 0, SNF: uint16(p.TH[4])<<8 | uint16(p.TH[5]), RH: p.RH, RU: p.RU}
}

func loadSessionScript(t *testing.T, name string) *sessionScript {
	t.Helper()
	steps := loadPrinterFixture(t, name)
	script := &sessionScript{}
	current := map[fid2SessionKey]int{}
	for _, s := range steps {
		key, unit := fid2Unit(t, s.in)
		index, ok := current[key]
		if !ok {
			if !unit.IsBindRequest() {
				t.Fatalf("%s: unit outside a session: %x", name, s.in)
			}
			target := "SVC"
			if bind, err := lu62.ParseBind(s.in); err == nil && bind != nil && bind.SLU == "SNUSNU.PRINTER" {
				target = "PRINTER"
			}
			index = len(script.sessions)
			script.sessions = append(script.sessions, scriptSession{partner: true, target: target})
			current[key] = index
		}
		step := scriptStep{at: s.at, in: scriptUnit{session: index, unit: unit}}
		var ended []fid2SessionKey
		for _, out := range s.out {
			p, err := piu.ParseFID2(out)
			if err != nil {
				t.Fatal(err)
			}
			key, unit := fid2Unit(t, out)
			key.daf, key.oaf = p.TH[3], p.TH[2]
			if unit.IsBindRequest() {
				current[key] = len(script.sessions)
				script.sessions = append(script.sessions, scriptSession{})
				if len(out) > 10 {
					fq, err := lu62.RequestFQPCID(out)
					if err != nil {
						t.Fatal(err)
					}
					script.random = append(script.random, fq[2:10]...)
					if p.TH[2] == 0 { // the source SNASVCMG session's LFSID 0200
						script.random = append(script.random, 1, 2, 3, 4)
					}
				}
			}
			index, ok := current[key]
			if !ok {
				t.Fatalf("%s: output outside a session: %x", name, out)
			}
			if unit.IsUnbindResponse() {
				ended = append(ended, key)
			}
			step.out = append(step.out, scriptUnit{session: index, unit: unit})
		}
		for _, key := range ended {
			delete(current, key)
		}
		script.steps = append(script.steps, step)
	}
	return script
}

// renamed returns the script with the EBCDIC network name from replaced
// by to (of the same length) in every unit.
func (s *sessionScript) renamed(t *testing.T, from, to string) *sessionScript {
	t.Helper()
	encode := func(text string) []byte {
		out, err := charmap.CodePage037.NewEncoder().Bytes([]byte(text))
		if err != nil || len(from) != len(to) {
			t.Fatal("bad rename")
		}
		return out
	}
	old, replacement := encode(from), encode(to)
	rename := func(u scriptUnit) scriptUnit {
		u.unit.RU = bytes.ReplaceAll(u.unit.RU, old, replacement)
		return u
	}
	out := &sessionScript{sessions: s.sessions, random: s.random}
	for _, step := range s.steps {
		next := scriptStep{at: step.at, in: rename(step.in)}
		for _, o := range step.out {
			next.out = append(next.out, rename(o))
		}
		out.steps = append(out.steps, next)
	}
	return out
}

// sessionEventFor is how a session carrier delivers unit.
func sessionEventFor(unit rws.Unit, partner, first bool) *wire.SessionEvent {
	reduced := unit.Reduced()
	switch {
	case first && partner:
		return &wire.SessionEvent{Event: &wire.SessionEvent_BindRequest{BindRequest: reduced}}
	case first:
		return &wire.SessionEvent{Event: &wire.SessionEvent_BindResult{BindResult: &wire.SessionBindResult{Accepted: !unit.Negative(), ReducedUnit: reduced}}}
	case unit.IsPacingResponse():
		// One credit per isolated pacing response, as the LLC carrier
		// (sna_router session_relay.rs) sends it.
		return &wire.SessionEvent{Event: &wire.SessionEvent_PacingCredit{PacingCredit: &wire.SessionPacingCredit{Normal: 1}}}
	case len(unit.RU) != 0 && unit.RU[0] == 0x32 && (unit.RH[0] == 0x6b || unit.RH[0]&0xe0 == 0xe0):
		return &wire.SessionEvent{Event: &wire.SessionEvent_Unbind{Unbind: reduced}}
	}
	return &wire.SessionEvent{Event: &wire.SessionEvent_Information{Information: &wire.SessionInformation{Expedited: unit.Expedited, ReducedUnit: reduced}}}
}

// unitFromEvent undoes sessionEventFor; pacing credit becomes an IPR.
func unitFromEvent(t *testing.T, event *wire.SessionEvent) rws.Unit {
	t.Helper()
	var reduced []byte
	expedited := true
	switch value := event.Event.(type) {
	case *wire.SessionEvent_BindRequest:
		reduced = value.BindRequest
	case *wire.SessionEvent_BindResult:
		reduced = value.BindResult.ReducedUnit
	case *wire.SessionEvent_Unbind:
		reduced = value.Unbind
	case *wire.SessionEvent_Information:
		reduced, expedited = value.Information.ReducedUnit, value.Information.Expedited
	case *wire.SessionEvent_PacingCredit:
		if value.PacingCredit.Normal != 1 || value.PacingCredit.Expedited != 0 {
			t.Fatalf("pacing credit %+v", value.PacingCredit)
		}
		return rws.Unit{RH: [3]byte{0x83, 1, 0}}
	default:
		t.Fatalf("session event %T", value)
	}
	unit, err := rws.ParseReducedUnit(reduced, expedited)
	if err != nil {
		t.Fatal(err)
	}
	return unit
}

func sameUnit(got, want rws.Unit) bool {
	if want.IsPacingResponse() {
		return got.IsPacingResponse()
	}
	return got.Expedited == want.Expedited && got.SNF == want.SNF && got.RH == want.RH && bytes.Equal(got.RU, want.RU)
}

// sessionCarrier plays a router that carries IBM i's LU sessions to the
// concentrator, one SESSION_V1 circuit per session.
type sessionCarrier struct {
	t       *testing.T
	a       *App
	r       *testLURouter
	request uint64
	// circuits maps script sessions to circuit IDs and back.
	circuits map[int]string
	sessions map[string]int
	closed   map[string]bool
	// pendingOpens are script sessions the concentrator will open, in order.
	pendingOpens []int
	// refuseOpens refuses the concentrator's next opens.
	refuseOpens int
	refused     int
	// pending holds events read early, by circuit ID.
	pending map[string][]*wire.SessionEvent
	// targets are routes besides the router's LU route that the
	// concentrator may open circuits to.
	targets []*wire.RouteReference
	// registered collects the registered LU snapshots the router got.
	registered []*wire.RegisteredLuSnapshot
	// sightings collects the LU sightings the router got.
	sightings []*wire.LuSighting
}

func newSessionCarrier(t *testing.T, a *App, r *testLURouter) *sessionCarrier {
	return &sessionCarrier{t: t, a: a, r: r, circuits: map[int]string{}, sessions: map[string]int{}, closed: map[string]bool{}, pending: map[string][]*wire.SessionEvent{}}
}

func (c *sessionCarrier) serviceRoute(lu string) *wire.RouteReference {
	for _, route := range c.r.origin.Routes {
		if unit := route.GetLogicalUnit(); unit != nil && unit.Lu.Name == lu {
			return &wire.RouteReference{RouterId: uuidBytes(serviceRouterID), Epoch: c.r.origin.Epoch, RouteId: route.Id, RouteGeneration: route.Generation}
		}
	}
	c.t.Fatalf("service LU %s not advertised", lu)
	return nil
}

// open starts the circuit for a partner session.
func (c *sessionCarrier) open(session int, target string) {
	c.t.Helper()
	c.request++
	sendTestEnvelope(c.t, c.r.conn, &wire.WsEnvelope_OpenRequest{OpenRequest: &wire.OpenRequest{RequestId: c.request, Target: c.serviceRoute(target),
		SourceRoute: c.r.route, ReceiveAllowanceBytes: 1 << 20, Profile: wire.CircuitProfile_CIRCUIT_PROFILE_SESSION_V1}})
	result := c.next(func(e *wire.WsEnvelope) bool { return e.GetOpenResult() != nil }).GetOpenResult()
	if !result.Accepted || result.RequestId != c.request {
		c.t.Fatalf("session %d open: %+v", session, result)
	}
	id, _ := uuidString(result.CircuitId)
	c.circuits[session], c.sessions[id] = id, session
}

func (c *sessionCarrier) send(session int, event *wire.SessionEvent) {
	c.t.Helper()
	sendTestEnvelope(c.t, c.r.conn, &wire.WsEnvelope_CircuitEvent{CircuitEvent: &wire.CircuitEvent{CircuitId: uuidBytes(c.circuits[session]),
		Event: &wire.CircuitEvent_SessionEvent{SessionEvent: event}}})
}

// next reads until want matches, handling the concentrator's opens, closes
// and session events on the way.
func (c *sessionCarrier) next(want func(*wire.WsEnvelope) bool) *wire.WsEnvelope {
	c.t.Helper()
	for i := 0; i < 256; i++ {
		envelope := readTestEnvelope(c.t, c.r.conn)
		if want(envelope) {
			return envelope
		}
		c.handle(envelope)
	}
	c.t.Fatal("expected message not received")
	return nil
}

func (c *sessionCarrier) handle(envelope *wire.WsEnvelope) {
	c.t.Helper()
	switch {
	case envelope.GetIncomingOpen() != nil:
		open := envelope.GetIncomingOpen()
		target := proto.Equal(open.Target, c.r.route)
		for _, route := range c.targets {
			target = target || proto.Equal(open.Target, route)
		}
		if open.Profile != wire.CircuitProfile_CIRCUIT_PROFILE_SESSION_V1 || !target {
			c.t.Fatalf("concentrator open: %+v", open)
		}
		if c.refuseOpens > 0 {
			c.refuseOpens--
			c.refused++
			sendTestEnvelope(c.t, c.r.conn, &wire.WsEnvelope_OpenDecision{OpenDecision: &wire.OpenDecision{CircuitId: open.CircuitId, Reason: wire.OpenFailure_OPEN_FAILURE_ROUTE_GONE}})
			return
		}
		if len(c.pendingOpens) == 0 {
			c.t.Fatalf("unexpected concentrator open")
		}
		session := c.pendingOpens[0]
		c.pendingOpens = c.pendingOpens[1:]
		id, _ := uuidString(open.CircuitId)
		c.circuits[session], c.sessions[id] = id, session
		sendTestEnvelope(c.t, c.r.conn, &wire.WsEnvelope_OpenDecision{OpenDecision: &wire.OpenDecision{CircuitId: open.CircuitId, Accept: true, ReceiveAllowanceBytes: 1 << 20}})
	case envelope.GetCircuitClose() != nil:
		id, _ := uuidString(envelope.GetCircuitClose().CircuitId)
		c.closed[id] = true
	case envelope.GetCircuitReset() != nil:
		id, _ := uuidString(envelope.GetCircuitReset().CircuitId)
		c.closed[id] = true
	case envelope.GetCircuitEvent().GetSessionEvent() != nil:
		id, _ := uuidString(envelope.GetCircuitEvent().CircuitId)
		c.pending[id] = append(c.pending[id], envelope.GetCircuitEvent().GetSessionEvent())
	case envelope.GetRegisteredLus() != nil:
		c.registered = append(c.registered, envelope.GetRegisteredLus())
	case envelope.GetLuSighting() != nil:
		c.sightings = append(c.sightings, envelope.GetLuSighting())
	}
}

// expect reads the units the script expects, in order per session.
func (c *sessionCarrier) expect(label string, script *sessionScript, out []scriptUnit) {
	c.t.Helper()
	for _, o := range out {
		if !script.sessions[o.session].partner && o.unit.IsBindRequest() {
			c.pendingOpens = append(c.pendingOpens, o.session)
		}
	}
	for i, o := range out {
		for {
			id, ok := c.circuits[o.session]
			if ok && len(c.pending[id]) != 0 {
				event := c.pending[id][0]
				c.pending[id] = c.pending[id][1:]
				if kindOK := eventKindFor(o.unit); kindOK != sessionEventKind(event) {
					c.t.Fatalf("%s output %d on session %d: %s, want %s", label, i, o.session, sessionEventKind(event), kindOK)
				}
				if got := unitFromEvent(c.t, event); !sameUnit(got, o.unit) {
					c.t.Fatalf("%s output %d on session %d:\n got %v\nwant %v", label, i, o.session, got, o.unit)
				}
				break
			}
			c.handle(readTestEnvelope(c.t, c.r.conn))
		}
	}
}

// eventKindFor names the session event the concentrator must use for a
// unit it sends.
func eventKindFor(u rws.Unit) string {
	switch {
	case u.IsBindRequest():
		return "bind request"
	case u.IsBindResponse():
		return "bind result"
	case u.IsPacingResponse():
		return "pacing credit"
	case len(u.RU) != 0 && u.RU[0] == 0x32 && (u.IsUnbindRequest() || !u.IsRequest()):
		return "unbind"
	}
	return "information"
}

// run delivers the script's inputs from step from up to step to and checks
// every output.
func (c *sessionCarrier) run(script *sessionScript, clock *atomic.Int64, from, to int) {
	c.t.Helper()
	started := map[int]bool{}
	for _, id := range c.circuits {
		started[c.sessions[id]] = true
	}
	for i := from; i < to; i++ {
		s := script.steps[i]
		clock.Store(s.at.Unix())
		session := script.sessions[s.in.session]
		first := !started[s.in.session]
		if first && session.partner {
			c.open(s.in.session, session.target)
		}
		if _, ok := c.circuits[s.in.session]; !ok {
			c.t.Fatalf("step %d: no circuit for session %d", i, s.in.session)
		}
		started[s.in.session] = true
		c.send(s.in.session, sessionEventFor(s.in.unit, session.partner, first))
		c.expect(fmt.Sprintf("step %d (%v)", i, s.in.unit), script, s.out)
	}
}

func startSessionPrinter(t *testing.T) (*App, string, *atomic.Int64) {
	t.Helper()
	a := testApp(t)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	if err := a.StartLocalSNA(ctx); err != nil {
		t.Fatal(err)
	}
	a.printerService.manualTick.Store(true)
	clock := new(atomic.Int64)
	a.printerService.now = func() time.Time { return time.Unix(clock.Load(), 0).UTC() }
	srv := httptest.NewServer(a.Handler())
	t.Cleanup(srv.Close)
	return a, "ws" + strings.TrimPrefix(srv.URL, "http") + "/router/v1/ws", clock
}

func waitPrintJobs(t *testing.T, a *App, owner string, n int) []store.PrintJob {
	t.Helper()
	var jobs []store.PrintJob
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		var err error
		if jobs, err = a.DB.ListPrintJobs(context.Background(), owner, "", 50, 0); err != nil {
			t.Fatal(err)
		}
		if len(jobs) >= n {
			break
		}
	}
	return jobs
}

func (a *App) printerControllerFor(owner string) *printerController {
	s := a.printerService
	s.mu.Lock()
	defer s.mu.Unlock()
	for key, ctl := range s.controllers {
		if key.owner == owner {
			return ctl
		}
	}
	return nil
}

// The captured V5R4 exchanges, carried as one SESSION_V1 circuit per LU
// session, produce the captured units on every session and store the same
// files: the host's sessions arrive as circuits, and the controller opens
// its SNASVCMG and QRMTWSC sessions through the hub. The captures cover
// three files, inner pacing, ENDMOD/STRMOD and vary-off/on.
func TestPrinterSessionReplaysCapturedExchanges(t *testing.T) {
	for _, tc := range []struct {
		name  string
		sizes []int
	}{
		{"v5r4_llc_minimal.txt", []int{571}},
		{"v5r4_llc_three_files.txt", []int{571, 9879, 635}},
		{"v5r4_llc_ipr.txt", []int{9879, 571, 752}},
		{"v5r4_llc_endmod.txt", nil},
		{"v5r4_llc_vary_off.txt", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a, url, clock := startSessionPrinter(t)
			script := loadSessionScript(t, tc.name)
			a.printerService.newRand = func() io.Reader { return bytes.NewReader(script.random) }
			r := connectTestLURouter(t, a, url, "SOLNET", "PRTGUEST", "S1054504")
			carrier := newSessionCarrier(t, a, r)
			carrier.run(script, clock, 0, len(script.steps))
			ctl := a.printerControllerFor(r.owner)
			if ctl == nil {
				t.Fatal("no controller")
			}
			ctl.mu.Lock()
			files, phase := ctl.controller.Files(), ctl.controller.Phase()
			ctl.mu.Unlock()
			if phase == rws.Failed {
				t.Fatalf("controller failed")
			}
			if tc.sizes == nil {
				if jobs := waitPrintJobs(t, a, r.owner, files); files == 0 || len(jobs) != files {
					t.Fatalf("%d files, %d jobs", files, len(jobs))
				}
				t.Logf("%d sessions, %d files, phase %s", len(script.sessions), files, phase)
				return
			}
			jobs := waitPrintJobs(t, a, r.owner, len(tc.sizes))
			if len(jobs) != len(tc.sizes) || files != len(tc.sizes) {
				t.Fatalf("%d jobs, %d files, want %d", len(jobs), files, len(tc.sizes))
			}
			sizes := map[int]int{}
			for _, size := range tc.sizes {
				sizes[size]++
			}
			for _, job := range jobs {
				if sizes[int(job.ByteCount)]--; sizes[int(job.ByteCount)] < 0 || job.DeviceName != "SNUSNU.SVC/01" ||
					job.SourceNetID != "SOLNET" || job.SourceCP != "PRTGUEST" || job.SourceLU != "S1054504" {
					t.Fatalf("job %+v", job)
				}
			}
		})
	}
}

// bodyStep is the first script step that carries printer data: the device
// session is bound and its LU 4 session too.
func bodyStep(t *testing.T, script *sessionScript) int {
	t.Helper()
	for i, s := range script.steps {
		if bytes.Contains(s.in.unit.RU, []byte{0xd8, 0x24, 0x3c, 0xc1, 0x02}) || bytes.Contains(s.in.unit.RU, []byte{0xd8, 0x24, 0x3c, 0xc1, 0x03}) {
			return i
		}
	}
	t.Fatal("script lacks printer data")
	return 0
}

// deviceSession returns the script's device session: the partner session
// that carries printer data.
func deviceSession(t *testing.T, script *sessionScript) int {
	return script.steps[bodyStep(t, script)].in.session
}

// printFile sends one file on the device session as IBM i chains it: a
// first, middle and last element of an inner exception-response chain, the
// last asking for a definite response, each in an outer request that
// passes the turn. sequence is the device session's next sequence number.
func (c *sessionCarrier) printFile(device int, sequence *uint16, scs []byte) {
	c.t.Helper()
	chunk := min(512, (len(scs)+2)/3)
	for start := 0; start < len(scs); start += chunk {
		end := min(start+chunk, len(scs))
		rh := [3]byte{0x00, 0x90, 0}
		switch {
		case start == 0 && end == len(scs):
			c.t.Fatal("file too short for a chain")
		case start == 0:
			rh[0] = 0x02
		case end == len(scs):
			rh = [3]byte{0x01, 0x80, 0}
		}
		gds, err := printer.EncodeControllerDeviceGDS(printer.LU4PIU{Address: rws.PrinterAddress, Session: printer.LU4PrintSession, RH: rh, RU: scs[start:end]})
		if err != nil {
			c.t.Fatal(err)
		}
		*sequence++
		c.send(device, &wire.SessionEvent{Event: &wire.SessionEvent_Information{Information: &wire.SessionInformation{
			ReducedUnit: rws.Unit{SNF: *sequence, RH: [3]byte{0x03, 0x90, 0x20}, RU: gds}.Reduced()}}})
		event := c.nextOn(device)
		unit := unitFromEvent(c.t, event)
		inner, err := printer.ParseControllerDeviceGDS(unit.RU)
		switch {
		case end == len(scs):
			if err != nil || !inner.Response || inner.RH[1]&0x10 != 0 {
				c.t.Fatalf("file end answered with %v (%v)", unit, err)
			}
		case !bytes.Equal(unit.RU, []byte{0, 5, 0xd8, 0x23, 2}):
			c.t.Fatalf("chain element answered with %v", unit)
		}
	}
}

// nextOn returns the next session event on session.
func (c *sessionCarrier) nextOn(session int) *wire.SessionEvent {
	c.t.Helper()
	id := c.circuits[session]
	for len(c.pending[id]) == 0 {
		c.handle(readTestEnvelope(c.t, c.r.conn))
	}
	event := c.pending[id][0]
	c.pending[id] = c.pending[id][1:]
	return event
}

func deviceSequence(script *sessionScript, before, device int) uint16 {
	var sequence uint16
	for _, s := range script.steps[:before] {
		if s.in.session == device && s.in.unit.IsRequest() && !s.in.unit.Expedited {
			sequence = s.in.unit.SNF
		}
	}
	return sequence
}

// Three spool files, each after its separator page (FILESEP(1)), arrive on
// the device session of a session-carried controller: three titled jobs.
func TestPrinterSessionThreeFilesWithSeparators(t *testing.T) {
	a, url, clock := startSessionPrinter(t)
	script := loadSessionScript(t, "v5r4_llc_minimal.txt")
	a.printerService.newRand = func() io.Reader { return bytes.NewReader(script.random) }
	r := connectTestLURouter(t, a, url, "SOLNET", "PRTGUEST", "S1054504")
	carrier := newSessionCarrier(t, a, r)
	body := bodyStep(t, script)
	carrier.run(script, clock, 0, body)
	device := deviceSession(t, script)
	sequence := deviceSequence(script, body, device)
	for _, name := range []string{"qprtlibl", "qsysprt", "qprtlibl"} {
		carrier.printFile(device, &sequence, separatorCapture(t, "v5r4_separator_"+name+".scs"))
		carrier.printFile(device, &sequence, separatorCapture(t, "v5r4_"+name+".scs"))
	}
	jobs := waitPrintJobs(t, a, r.owner, 3)
	if len(jobs) != 3 {
		t.Fatalf("%d jobs", len(jobs))
	}
	for _, job := range jobs {
		if job.Spool == nil || job.Title == "" || !strings.Contains(job.Title, "job ") {
			t.Fatalf("job without separator details: %+v", job)
		}
	}
}

// IBM i's router refuses the controller's open (its route is gone): the
// controller counts a refused attempt and opens again after the backoff.
func TestPrinterSessionRefusedOpenRetries(t *testing.T) {
	a, url, clock := startSessionPrinter(t)
	script := loadSessionScript(t, "v5r4_llc_minimal.txt")
	a.printerService.newRand = func() io.Reader {
		return bytes.NewReader(append(append([]byte(nil), script.random...), bytes.Repeat([]byte{0x5a}, 64)...))
	}
	r := connectTestLURouter(t, a, url, "SOLNET", "PRTGUEST", "S1054504")
	carrier := newSessionCarrier(t, a, r)
	// Up to the source SNASVCMG UNBIND response, which makes the controller
	// open its QRMTWSC controller session.
	var at int
	for i, s := range script.steps {
		if !script.sessions[s.in.session].partner && len(s.out) == 1 && s.out[0].unit.IsBindRequest() {
			at = i
			break
		}
	}
	if at == 0 {
		t.Fatal("script lacks the controller BIND")
	}
	carrier.run(script, clock, 0, at)
	carrier.refuseOpens = 1
	s := script.steps[at]
	clock.Store(s.at.Unix())
	carrier.send(s.in.session, sessionEventFor(s.in.unit, script.sessions[s.in.session].partner, false))
	ctl := a.printerControllerFor(r.owner)
	for deadline := time.Now().Add(3 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		ctl.mu.Lock()
		phase := ctl.controller.Phase()
		ctl.mu.Unlock()
		if phase == rws.AwaitControllerRetry {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("phase %s after refused open", phase)
		}
		// Read on so the concentrator's open reaches the refusal.
		if carrier.refused == 0 {
			carrier.handle(readTestEnvelope(t, r.conn))
		}
	}
	clock.Store(s.at.Add(6 * time.Second).Unix())
	a.printerService.tickControllers()
	open := carrier.next(func(e *wire.WsEnvelope) bool { return e.GetIncomingOpen() != nil }).GetIncomingOpen()
	if !proto.Equal(open.Target, r.route) {
		t.Fatalf("retry open: %+v", open)
	}
	if carrier.refused != 1 {
		t.Fatalf("refused %d opens", carrier.refused)
	}
}

// A reset of the device session's circuit mid-file discards the partial
// file; the controller and its other sessions stay up.
func TestPrinterSessionResetMidFileDiscardsPartial(t *testing.T) {
	a, url, clock := startSessionPrinter(t)
	script := loadSessionScript(t, "v5r4_llc_minimal.txt")
	a.printerService.newRand = func() io.Reader { return bytes.NewReader(script.random) }
	r := connectTestLURouter(t, a, url, "SOLNET", "PRTGUEST", "S1054504")
	carrier := newSessionCarrier(t, a, r)
	body := bodyStep(t, script)
	carrier.run(script, clock, 0, body+1)
	if len(printerPartials(t, a)) != 1 {
		t.Fatalf("partials %v", printerPartials(t, a))
	}
	device := deviceSession(t, script)
	reset, err := proto.Marshal(&wire.WsEnvelope{Body: &wire.WsEnvelope_CircuitReset{CircuitReset: &wire.CircuitReset{CircuitId: uuidBytes(carrier.circuits[device]), Reason: wire.ResetReason_RESET_REASON_REMOTE_LINK}}})
	if err != nil {
		t.Fatal(err)
	}
	if err := r.conn.WriteMessage(websocket.BinaryMessage, reset); err != nil {
		t.Fatal(err)
	}
	for deadline := time.Now().Add(3 * time.Second); len(printerPartials(t, a)) != 0 && time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
	}
	ctl := a.printerControllerFor(r.owner)
	ctl.mu.Lock()
	phase, sessions := ctl.controller.Phase(), len(ctl.sessions)
	ctl.mu.Unlock()
	jobs := waitPrintJobs(t, a, r.owner, 0)
	if len(printerPartials(t, a)) != 0 || len(jobs) != 0 || phase != rws.ControllerActive || sessions == 0 {
		t.Fatalf("after reset: partials=%v jobs=%d phase=%s sessions=%d", printerPartials(t, a), len(jobs), phase, sessions)
	}
}

// Over quota, the session-carried controller refuses the file with a
// negative response (sense 0812) on the device session and keeps it.
func TestPrinterSessionRefusesFileOverQuota(t *testing.T) {
	a, url, clock := startSessionPrinter(t)
	a.Config.PrintQuota = PrintQuota{Bytes: 100, Jobs: PrintQuotaUnlimited}
	script := loadSessionScript(t, "v5r4_llc_minimal.txt")
	a.printerService.newRand = func() io.Reader { return bytes.NewReader(script.random) }
	r := connectTestLURouter(t, a, url, "SOLNET", "PRTGUEST", "S1054504")
	carrier := newSessionCarrier(t, a, r)
	body := bodyStep(t, script)
	carrier.run(script, clock, 0, body)
	device := deviceSession(t, script)
	sequence := deviceSequence(script, body, device)
	scs := separatorCapture(t, "v5r4_qprtlibl.scs")
	gds, err := printer.EncodeControllerDeviceGDS(printer.LU4PIU{Address: rws.PrinterAddress, Session: printer.LU4PrintSession, RH: [3]byte{0x02, 0x90, 0}, RU: scs[:512]})
	if err != nil {
		t.Fatal(err)
	}
	carrier.send(device, &wire.SessionEvent{Event: &wire.SessionEvent_Information{Information: &wire.SessionInformation{
		ReducedUnit: rws.Unit{SNF: sequence + 1, RH: [3]byte{0x03, 0x90, 0x20}, RU: gds}.Reduced()}}})
	unit := unitFromEvent(t, carrier.nextOn(device))
	if !fileRefusedSense(unit.RU) {
		t.Fatalf("refusal: %v", unit)
	}
	// IBM i ends the chain with CANCEL; the controller answers it.
	cancel, _ := printer.EncodeControllerDeviceGDS(printer.LU4PIU{Address: rws.PrinterAddress, Session: printer.LU4PrintSession, RH: [3]byte{0x4b, 0x80, 0}, RU: []byte{0x83}})
	carrier.send(device, &wire.SessionEvent{Event: &wire.SessionEvent_Information{Information: &wire.SessionInformation{
		ReducedUnit: rws.Unit{SNF: sequence + 2, RH: [3]byte{0x03, 0x90, 0x20}, RU: cancel}.Reduced()}}})
	unit = unitFromEvent(t, carrier.nextOn(device))
	if inner, err := printer.ParseControllerDeviceGDS(unit.RU); err != nil || !inner.Response || !bytes.Equal(inner.RU, []byte{0x83}) {
		t.Fatalf("CANCEL response: %v %v", unit, err)
	}
	if carrier.closed[carrier.circuits[device]] || len(printerPartials(t, a)) != 0 || len(waitPrintJobs(t, a, r.owner, 0)) != 0 {
		t.Fatalf("closed=%t partials=%v", carrier.closed[carrier.circuits[device]], printerPartials(t, a))
	}
}

// Two owners' IBM i systems with the same LU name get separate controllers:
// each prints to its own account, and one owner's failure does not touch
// the other.
func TestPrinterSessionOwnersIsolated(t *testing.T) {
	a, url, clock := startSessionPrinter(t)
	script := loadSessionScript(t, "v5r4_llc_minimal.txt")
	a.printerService.newRand = func() io.Reader { return bytes.NewReader(script.random) }
	alice := connectTestLURouter(t, a, url, "SOLNET", "PRTGUEST", "S1054504")
	// NETIDs are unique per account: Bob's system is SOLNEU.S1054504.
	bob := connectTestLURouter(t, a, url, "SOLNEU", "PRTGUEST", "S1054504")
	bobScript := script.renamed(t, "SOLNET", "SOLNEU")
	aliceCarrier, bobCarrier := newSessionCarrier(t, a, alice), newSessionCarrier(t, a, bob)
	body := bodyStep(t, script)
	aliceCarrier.run(script, clock, 0, body)
	bobCarrier.run(bobScript, clock, 0, len(bobScript.steps))
	if jobs := waitPrintJobs(t, a, bob.owner, 1); len(jobs) != 1 || jobs[0].ByteCount != 571 {
		t.Fatalf("bob's jobs: %+v", jobs)
	}
	aliceCtl, bobCtl := a.printerControllerFor(alice.owner), a.printerControllerFor(bob.owner)
	if aliceCtl == nil || bobCtl == nil || aliceCtl == bobCtl {
		t.Fatal("controllers not separate")
	}
	aliceCtl.mu.Lock()
	partial := aliceCtl.controller.Phase() == rws.ControllerActive
	aliceCtl.mu.Unlock()
	if jobs := waitPrintJobs(t, a, alice.owner, 0); len(jobs) != 0 || !partial {
		t.Fatalf("alice: jobs=%d active=%t", len(jobs), partial)
	}
	aliceCarrier.run(script, clock, body, len(script.steps))
	if jobs := waitPrintJobs(t, a, alice.owner, 1); len(jobs) != 1 || jobs[0].ByteCount != 571 {
		t.Fatalf("alice's jobs: %+v", jobs)
	}
	if jobs := waitPrintJobs(t, a, bob.owner, 2); len(jobs) != 1 {
		t.Fatalf("bob's jobs after alice printed: %d", len(jobs))
	}
}

// IBM i as an APPN network node (QABOB.PRTGUEST over EE, 2026-12-16) binds
// SNASVCMG from its CP's LU to SVC and ends the session with no CNOS:
// LUSTAT X'0006' with CEB, then BIS, then UNBIND. The controller answers
// BIS and the UNBIND and stays up; it failed with "BIS in await-cnos".
func TestPrinterSessionNetworkNodeManagementBind(t *testing.T) {
	a, url, _ := startSessionPrinter(t)
	r := connectTestLURouter(t, a, url, "QABOB", "PRTGUEST", "PRTGUEST")
	carrier := newSessionCarrier(t, a, r)
	reduced, _ := hex.DecodeString("00006b800031001307b0b05133078786868707060200000000000000944340000ed8c1c2d6c24bd7d9e3c7e4c5e2e330000902e2d5c1e2e5c3d4c70903015bedf10ba580000f04d8c1c2d6c24bd7d9e3c7e4c5e2e30a1300b05bedf10ba58000000ae2d5e4e2d5e44be2e5c36017e7ab8a56d47392200ed8c1c2d6c24bd7d9e3c7e4c5e2e32c0a04087bc3d6d5d5c5c3e32b13010111460f80010ae2d5e4e2d5e44be2e5c321")
	carrier.open(0, "SVC")
	carrier.send(0, &wire.SessionEvent{Event: &wire.SessionEvent_BindRequest{BindRequest: reduced}})
	rsp := unitFromEvent(t, carrier.nextOn(0))
	if !rsp.IsBindResponse() || rsp.Negative() {
		t.Fatalf("RSP(BIND) %v", rsp)
	}
	info := func(hexUnit string) {
		u, _ := hex.DecodeString(hexUnit)
		carrier.send(0, &wire.SessionEvent{Event: &wire.SessionEvent_Information{Information: &wire.SessionInformation{ReducedUnit: u}}})
	}
	info("00014b91010400060000") // LUSTAT X'0006', CEB
	if event := carrier.nextOn(0); event.GetPacingCredit() == nil {
		t.Fatalf("after LUSTAT: %v", event)
	}
	info("00024b910070") // BIS
	for {
		event := carrier.nextOn(0)
		if event.GetPacingCredit() != nil {
			continue
		}
		if u := unitFromEvent(t, event); !u.IsRequest() || len(u.RU) != 1 || u.RU[0] != 0x70 {
			t.Fatalf("after BIS: %v", u)
		}
		break
	}
	ctl := a.printerControllerFor(r.owner)
	if ctl == nil {
		t.Fatal("no controller")
	}
	unbind, _ := hex.DecodeString("00006b80003201000000006017e7ab8a56d47392200ed8c1c2d6c24bd7d9e3c7e4c5e2e3")
	carrier.send(0, &wire.SessionEvent{Event: &wire.SessionEvent_Unbind{Unbind: unbind}})
	if u := unitFromEvent(t, carrier.nextOn(0)); !u.IsUnbindResponse() {
		t.Fatalf("after UNBIND: %v", u)
	}
	ctl.mu.Lock()
	phase := ctl.controller.Phase()
	ended := ctl.ended
	ctl.mu.Unlock()
	// No CNOS came, so the controller starts nothing of its own.
	if phase != rws.AwaitHostManagement || ended {
		t.Fatalf("controller %s ended=%t", phase, ended)
	}
}
