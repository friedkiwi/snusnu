package server

import (
	"bytes"
	"context"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/friedkiwi/snusnu/concentrator/internal/store"
	wire "github.com/friedkiwi/snusnu/concentrator/internal/wire/routesv1"
	"github.com/friedkiwi/snusnu/sna"
	"github.com/friedkiwi/snusnu/sna/lu62"
	"github.com/friedkiwi/snusnu/sna/piu"
	"github.com/friedkiwi/snusnu/sna/services/apingd"
	"google.golang.org/protobuf/proto"
)

// apingdRouter plays a router whose IBM i runs APINGD: it accepts the
// concentrator's session circuits and answers them with lu62 half-sessions,
// as the LLC carrier delivers them.
type apingdRouter struct {
	t        *testing.T
	r        *testLURouter
	local    string                    // the partner LU, NETID.NAME
	sessions map[string]*apingdSession // by circuit ID or link key
	// out, when set, sends units instead of circuit events.
	out func(id string, units []lu62.Unit, first bool)
}

type apingdSession struct {
	hs      *lu62.HalfSession
	conv    *lu62.Conversation
	cnos    *lu62.TargetCNOS
	app     *apingd.Conversation
	records [][]byte
}

func (p *apingdRouter) sendUnits(id string, units []lu62.Unit, first bool) {
	if p.out != nil {
		p.out(id, units, first)
		return
	}
	for i, u := range units {
		sendTestEnvelope(p.t, p.r.conn, &wire.WsEnvelope_CircuitEvent{CircuitEvent: &wire.CircuitEvent{CircuitId: uuidBytes(id),
			Event: &wire.CircuitEvent_SessionEvent{SessionEvent: sessionEventFor(u, false, first && i == 0)}}})
	}
}

// serve handles one envelope from the concentrator; it reports a probe
// request through probe.
func (p *apingdRouter) serve(e *wire.WsEnvelope, probe func(*wire.NodeProbe)) {
	t := p.t
	switch {
	case e.GetNodeProbe() != nil:
		probe(e.GetNodeProbe())
	case e.GetIncomingOpen() != nil:
		open := e.GetIncomingOpen()
		id, _ := uuidString(open.CircuitId)
		p.sessions[id] = nil
		sendTestEnvelope(t, p.r.conn, &wire.WsEnvelope_OpenDecision{OpenDecision: &wire.OpenDecision{CircuitId: open.CircuitId, Accept: true, ReceiveAllowanceBytes: 1 << 20}})
	case e.GetCircuitEvent().GetSessionEvent() != nil:
		id, _ := uuidString(e.GetCircuitEvent().CircuitId)
		p.unit(id, unitFromEvent(t, e.GetCircuitEvent().GetSessionEvent()))
	}
}

// unit answers one unit of the session id.
func (p *apingdRouter) unit(id string, u lu62.Unit) {
	t := p.t
	{
		if u.IsBindRequest() {
			p.bind(id, u)
			return
		}
		ps := p.sessions[id]
		if ps == nil {
			return
		}
		if ps.cnos != nil {
			if err := ps.cnos.Receive(u); err != nil {
				t.Fatal(err)
			}
			p.sendUnits(id, ps.hs.Take(), false)
			return
		}
		events, err := ps.conv.Receive(u)
		if err != nil {
			t.Fatal(err)
		}
		for _, ev := range events {
			switch ev.Kind {
			case lu62.EventAttach:
				ps.app, _ = apingd.NewConversation(sna.Peer{Principal: "test", NetID: "SNUSNU", CP: "SVC", LU: "PING"}, "OS/400")
			case lu62.EventRecord:
				ps.records = append(ps.records, ev.Record)
			case lu62.EventTurn:
				ru := bytes.Join(ps.records, nil)
				ps.records = nil
				reply, verr := [][]byte(nil), error(nil)
				if v, err := ps.app.Version(ru); err == nil {
					reply = [][]byte{v}
				} else if reply, verr = ps.app.Data(ru, true); verr != nil {
					t.Fatal(verr)
				}
				for _, r := range reply {
					ps.conv.Send(r)
				}
				ps.conv.Flush(lu62.FlushTurn, false)
			case lu62.EventConfirm:
				ps.conv.Confirmed(ev.Request)
			}
		}
		p.sendUnits(id, ps.hs.Take(), false)
	}
}

func (p *apingdRouter) bind(id string, u lu62.Unit) {
	t := p.t
	request := append([]byte{0x2f, 0, 1, 2, byte(u.SNF >> 8), byte(u.SNF), u.RH[0], u.RH[1], u.RH[2]}, u.RU...)
	b, err := lu62.ParseBind(request)
	if err != nil {
		t.Fatal(err)
	}
	session := lu62.Session{Initiator: lu62.PartnerInitiated, Number: uint32(len(p.sessions))}
	local := p.local
	if b.Mode == "SNASVCMG" {
		cnos, rsp, err := lu62.NewTargetCNOS(session, u, lu62.TargetCNOSParams{PartnerLU: b.PLU, LocalLU: local, ReceiveWindow: 3, KeepProfile: true, Accept: lu62.CNOSLimit("", 8)})
		if err != nil {
			t.Fatal(err)
		}
		p.sessions[id] = &apingdSession{hs: cnos.HalfSession(), conv: cnos.Conversation(), cnos: cnos}
		p.sendUnits(id, []lu62.Unit{rsp}, true)
		return
	}
	response, err := lu62.CandidateStandaloneUserResponse(request, b.PLU, local, 3)
	if err != nil {
		t.Fatal(err)
	}
	rsp, err := lu62.ParseReducedUnit(response[4:], true)
	if err != nil {
		t.Fatal(err)
	}
	hs, err := lu62.NewHalfSession(session, false, u, rsp)
	if err != nil {
		t.Fatal(err)
	}
	conv := lu62.NewConversation(hs)
	conv.SetForm(lu62.ConversationForm{BISReply: true})
	p.sessions[id] = &apingdSession{hs: hs, conv: conv}
	p.sendUnits(id, []lu62.Unit{rsp}, true)
}

func TestNodeProbesRecordReachabilityAndSystemType(t *testing.T) {
	a := testApp(t)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	if err := a.StartLocalSNA(ctx); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(a.Handler())
	t.Cleanup(srv.Close)
	r := connectTestLURouter(t, a, "ws"+strings.TrimPrefix(srv.URL, "http")+"/router/v1/ws", "SOLNET", "SYSA", "SYSA")
	p := &apingdRouter{t: t, r: r, local: "SOLNET.SYSA", sessions: map[string]*apingdSession{}}

	// Reachability: the router answers the probe of its CP route.
	type taskResult struct {
		msg string
		err error
	}
	done := make(chan taskResult, 1)
	go func() { msg, err := a.nodeReachabilityTask(ctx); done <- taskResult{msg, err} }()
	probed := false
	for !probed {
		p.serve(readTestEnvelope(t, r.conn), func(probe *wire.NodeProbe) {
			if probe.Target.GetRouteId() != 1 || !bytes.Equal(probe.Target.RouterId, r.welcome.RouterId) {
				t.Fatalf("probe target %+v", probe.Target)
			}
			sendTestEnvelope(t, r.conn, &wire.WsEnvelope_NodeProbeResult{NodeProbeResult: &wire.NodeProbeResult{ProbeId: probe.ProbeId,
				Reachability: wire.NodeReachability_NODE_REACHABILITY_ANSWERED, RttMicros: 900}})
			probed = true
		})
	}
	res := <-done
	if res.err != nil || !strings.Contains(res.msg, "1 up") {
		t.Fatalf("reachability task: %q %v", res.msg, res.err)
	}
	st, err := a.DB.NodeStatus(ctx, store.NodeName{OwnerID: r.owner, NetID: "SOLNET", Name: "SYSA"})
	if err != nil || st.Reach != store.ReachAnswered || st.ReachRTTMicros != 900 || st.ReachChangedAt == 0 {
		t.Fatalf("reach status %+v %v", st, err)
	}

	// APING: the concentrator runs CNOS, BIND, Attach, version and echo.
	envelopes := make(chan *wire.WsEnvelope, 64)
	go func() {
		for {
			r.conn.SetReadDeadline(time.Now().Add(30 * time.Second))
			_, payload, err := r.conn.ReadMessage()
			if err != nil {
				close(envelopes)
				return
			}
			var e wire.WsEnvelope
			if proto.Unmarshal(payload, &e) == nil {
				envelopes <- &e
			}
		}
	}()
	go func() { msg, err := a.nodeAPINGTask(ctx); done <- taskResult{msg, err} }()
	timeout := time.After(20 * time.Second)
wait:
	for {
		select {
		case res = <-done:
			break wait
		case e, ok := <-envelopes:
			if !ok {
				t.Fatal("router connection closed")
			}
			p.serve(e, func(*wire.NodeProbe) {})
		case <-timeout:
			t.Fatal("APING task did not finish")
		}
	}
	if res.err != nil || !strings.Contains(res.msg, "1 answered") {
		t.Fatalf("APING task: %q %v", res.msg, res.err)
	}
	st, err = a.DB.NodeStatus(ctx, store.NodeName{OwnerID: r.owner, NetID: "SOLNET", Name: "SYSA"})
	if err != nil || !st.APINGOK || st.SystemType != "OS/400" || st.APINGOKAt == 0 {
		t.Fatalf("APING status %+v %v", st, err)
	}
	exports, err := a.DB.ListRouterExports(ctx, uuidBytesString(r.welcome.RouterId))
	if err != nil || len(exports) != 2 {
		t.Fatalf("exports %+v %v", exports, err)
	}
	for _, x := range exports {
		if x.Status.Reach != store.ReachAnswered || x.Kind == "LU" && x.Status.SystemType != "OS/400" {
			t.Errorf("%s %s status %+v", x.Kind, x.Name, x.Status)
		}
	}

	// A router that does not answer leaves the state unknown, and a CP
	// that did not answer skips APING to its LUs.
	if err := a.DB.RecordNodeReach(ctx, store.NodeName{OwnerID: r.owner, NetID: "SOLNET", Name: "SYSA"}, store.ReachNoAnswer, 0); err != nil {
		t.Fatal(err)
	}
	msg, err := a.nodeAPINGTask(ctx)
	if err != nil || !strings.Contains(msg, "1 skipped") {
		t.Fatalf("APING task: %q %v", msg, err)
	}
}

// An end node attached to SVC by a native link (the printer circuit of a
// converter) is reached on that link: its router cannot carry a session
// circuit to it.
func TestNodeAPINGOnNativeLink(t *testing.T) {
	a, _, _ := startSessionPrinter(t)
	conn, circuit, owner := openTestPrinterCircuit(t, a, "SVC")
	activateTestPrinterLink(t, conn, circuit)
	// Until the link is up the prober opens a router circuit instead,
	// which this router never answers (OPEN_FAILURE_BUSY).
	waitTestPrinterLinkUp(t, a, circuit)
	sendTestEnvelope(t, conn, &wire.WsEnvelope_CircuitCredit{CircuitCredit: &wire.CircuitCredit{CircuitId: circuit, AllowanceBytes: 1 << 20}})
	l := &nativeTestLink{t: t, conn: conn, circuit: circuit, pending: map[linkKey][]lu62.Unit{}}
	keys := map[string]linkKey{}
	p := &apingdRouter{t: t, local: "SOLNET.S1054504", sessions: map[string]*apingdSession{},
		out: func(id string, units []lu62.Unit, _ bool) {
			for _, u := range units {
				l.send(keys[id], u)
			}
		}}
	envelopes := make(chan *wire.WsEnvelope, 64)
	go func() {
		for {
			conn.SetReadDeadline(time.Now().Add(30 * time.Second))
			_, payload, err := conn.ReadMessage()
			if err != nil {
				close(envelopes)
				return
			}
			var e wire.WsEnvelope
			if proto.Unmarshal(payload, &e) == nil {
				envelopes <- &e
			}
		}
	}()
	type taskResult struct {
		msg string
		err error
	}
	done := make(chan taskResult, 1)
	ctx := context.Background()
	go func() { msg, err := a.nodeAPINGTask(ctx); done <- taskResult{msg, err} }()
	timeout := time.After(20 * time.Second)
	var res taskResult
wait:
	for {
		select {
		case res = <-done:
			break wait
		case e, ok := <-envelopes:
			if !ok {
				t.Fatal("connection closed")
			}
			data := e.GetCircuitEvent().GetSnaInformation()
			if data == nil {
				continue
			}
			piuIn, err := piu.ParseFID2(data)
			if err != nil {
				t.Fatal(err)
			}
			key := linkKey{odai: piuIn.TH[0]&2 != 0, daf: piuIn.TH[3], oaf: piuIn.TH[2]}
			keys[key.String()] = key
			p.unit(key.String(), lu62.Unit{Expedited: piuIn.TH[0]&1 != 0, SNF: uint16(piuIn.TH[4])<<8 | uint16(piuIn.TH[5]), RH: piuIn.RH, RU: piuIn.RU})
		case <-timeout:
			t.Fatal("APING task did not finish")
		}
	}
	if res.err != nil || !strings.Contains(res.msg, "1 answered") {
		t.Fatalf("APING task: %q %v", res.msg, res.err)
	}
	st, err := a.DB.NodeStatus(ctx, store.NodeName{OwnerID: owner, NetID: "SOLNET", Name: "S1054504"})
	if err != nil || !st.APINGOK || st.SystemType != "OS/400" {
		t.Fatalf("APING status %+v %v", st, err)
	}
	if len(keys) != 2 {
		t.Fatalf("sessions on the link: %v", keys)
	}
}

// An LU on a native-only route (a System/36 LEN node) runs no APINGD and
// takes no SessionV1 circuit: the APING task does not try it and records
// APING as not applicable, not as failed.
func TestNodeAPINGSkipsNativeOnlyRoutes(t *testing.T) {
	a, owner, conn, _ := openLocalTestCircuitApp(t, localTestRouter{email: "native-only@example.com", router: "LEN router", netid: "NETA", cp: "CPA", lu: "LUA",
		profile: wire.CircuitProfile_CIRCUIT_PROFILE_NATIVE_DLC, nativeOnly: true}, "native circuit refused: %+v")
	_ = conn
	ctx := context.Background()
	msg, err := a.nodeAPINGTask(ctx)
	if err != nil || !strings.Contains(msg, "0 not reached") || !strings.Contains(msg, "1 not applicable") {
		t.Fatalf("APING task: %q %v", msg, err)
	}
	st, err := a.DB.NodeStatus(ctx, store.NodeName{OwnerID: owner, NetID: "NETA", Name: "LUA"})
	if err != nil || !st.APINGNotApplicable() || st.APINGOK {
		t.Fatalf("APING status %+v %v", st, err)
	}
	if v := nodeState(store.Export{Status: st}, false, time.Now()); v.State != "unknown" {
		t.Fatalf("node state %+v", v)
	}
}
