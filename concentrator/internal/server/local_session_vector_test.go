package server

import (
	"bufio"
	"bytes"
	"context"
	"encoding/hex"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"testing"

	"github.com/friedkiwi/snusnu/concentrator/internal/store"
	wire "github.com/friedkiwi/snusnu/concentrator/internal/wire/routesv1"
	"github.com/friedkiwi/snusnu/sna/lu62"
	"github.com/gorilla/websocket"
)

// A SessionV1 vector (docs/test-vectors/session_v1_*.txt) is one session
// circuit as a carrier relays it. The sna_router carriers are tested
// against the same files, so carrier and concentrator share one contract.
type sessionVectorStep struct {
	inbound bool // carrier to concentrator
	event   *wire.SessionEvent
}

type sessionVector struct {
	netID, lu string
	// pacing is what the BIND exchange must negotiate for the concentrator.
	pacing lu62.NegotiatedPacing
	steps  []sessionVectorStep
}

func loadSessionVector(t *testing.T, name string) *sessionVector {
	t.Helper()
	file, err := os.Open("../../../docs/test-vectors/" + name)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	vector := &sessionVector{}
	scanner := bufio.NewScanner(file)
	for line := 1; scanner.Scan(); line++ {
		text := strings.TrimSpace(scanner.Text())
		if text == "" || strings.HasPrefix(text, "#") {
			continue
		}
		fields := strings.Fields(text)
		if fields[0] == "source" && len(fields) == 2 {
			netID, lu, ok := strings.Cut(fields[1], ".")
			if !ok {
				t.Fatalf("%s:%d: source %q", name, line, fields[1])
			}
			vector.netID, vector.lu = netID, lu
			continue
		}
		if fields[0] == "pacing" && len(fields) == 4 {
			receive, err1 := strconv.ParseUint(fields[2], 10, 6)
			send, err2 := strconv.ParseUint(fields[3], 10, 6)
			if err1 != nil || err2 != nil || (fields[1] != "fixed" && fields[1] != "adaptive") {
				t.Fatalf("%s:%d: %q", name, line, text)
			}
			vector.pacing = lu62.NegotiatedPacing{ReceiveWindow: byte(receive), SendWindow: byte(send), Adaptive: fields[1] == "adaptive"}
			continue
		}
		if len(fields) < 3 || (fields[0] != ">" && fields[0] != "<") {
			t.Fatalf("%s:%d: %q", name, line, text)
		}
		arg := strings.Join(fields[2:], "")
		unit, hexErr := hex.DecodeString(arg)
		event := &wire.SessionEvent{}
		switch fields[1] {
		case "bind_request":
			event.Event = &wire.SessionEvent_BindRequest{BindRequest: unit}
		case "bind_result":
			event.Event = &wire.SessionEvent_BindResult{BindResult: &wire.SessionBindResult{Accepted: true, ReducedUnit: unit}}
		case "information":
			event.Event = &wire.SessionEvent_Information{Information: &wire.SessionInformation{ReducedUnit: unit}}
		case "unbind":
			event.Event = &wire.SessionEvent_Unbind{Unbind: unit}
		case "pacing_credit":
			n, err := strconv.ParseUint(arg, 10, 32)
			if err != nil {
				t.Fatalf("%s:%d: %v", name, line, err)
			}
			hexErr = nil
			event.Event = &wire.SessionEvent_PacingCredit{PacingCredit: &wire.SessionPacingCredit{Normal: uint32(n)}}
		default:
			t.Fatalf("%s:%d: event %q", name, line, fields[1])
		}
		if hexErr != nil {
			t.Fatalf("%s:%d: %v", name, line, hexErr)
		}
		vector.steps = append(vector.steps, sessionVectorStep{inbound: fields[0] == ">", event: event})
	}
	if err := scanner.Err(); err != nil || vector.netID == "" || len(vector.steps) == 0 {
		t.Fatalf("%s: incomplete vector (%v)", name, err)
	}
	return vector
}

// replaySessionVector opens a SessionV1 circuit from the vector's source LU
// to SNUSNU.PING and plays the carrier's side: it sends each inbound event
// and requires each outbound one exactly, returning circuit byte credit as
// a router does.
func replaySessionVector(t *testing.T, name string, vector *sessionVector) *websocket.Conn {
	a := testApp(t)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	if err := a.StartLocalSNA(ctx); err != nil {
		t.Fatal(err)
	}
	owner := store.RandomUUID()
	if _, err := a.DB.Exec(ctx, "INSERT INTO users(id,email,password_hash,role,verified_at,netid) VALUES(?,?,?,'user',?,?)", owner, "vector@example.com", "unused", store.Now(), vector.netID); err != nil {
		t.Fatal(err)
	}
	_, token, err := a.DB.CreateRouter(ctx, owner, "vector router")
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(a.Handler())
	defer srv.Close()
	conn, welcome := connectTestRouterVersion(t, "ws"+strings.TrimPrefix(srv.URL, "http")+"/router/v1/ws", token, "snusnu.v2")
	routes := expectTestBody(t, conn, "routes").GetOriginRoutes()
	sendTestEnvelope(t, conn, &wire.WsEnvelope_PublishRoutes{PublishRoutes: &wire.RouteSnapshot{Epoch: welcome.ConnectionEpoch, Revision: 1, Routes: []*wire.RouteExport{
		{Id: 1, Generation: 1, Resource: &wire.RouteExport_ControlPoint{ControlPoint: &wire.SnaName{Netid: vector.netID, Name: vector.lu}}},
		{Id: 2, Generation: 1, Resource: &wire.RouteExport_LogicalUnit{LogicalUnit: &wire.LuReachability{Lu: &wire.SnaName{Netid: vector.netID, Name: vector.lu}, HostingCp: &wire.SnaName{Netid: vector.netID, Name: vector.lu}, SupportedTypes: []wire.LuType{wire.LuType_LU_TYPE_6_2}}}},
	}}})
	source := &wire.RouteReference{RouterId: welcome.RouterId, Epoch: welcome.ConnectionEpoch, RouteId: 2, RouteGeneration: 1}
	target := &wire.RouteReference{RouterId: uuidBytes(serviceRouterID), Epoch: routes.Snapshot.Epoch, RouteId: 2, RouteGeneration: 1}
	const allowance = 1500
	sendTestEnvelope(t, conn, &wire.WsEnvelope_OpenRequest{OpenRequest: &wire.OpenRequest{RequestId: 1, Target: target, SourceRoute: source, ReceiveAllowanceBytes: allowance, Profile: wire.CircuitProfile_CIRCUIT_PROFILE_SESSION_V1}})
	result := expectTestBody(t, conn, "result").GetOpenResult()
	if !result.Accepted {
		t.Fatalf("session open rejected: %+v", result)
	}
	received := uint64(0)
	var bindRequest []byte
	for i, step := range vector.steps {
		if bind := step.event.GetBindRequest(); bind != nil {
			bindRequest = bind
		}
		if result := step.event.GetBindResult(); result != nil && bindRequest != nil {
			if got, err := lu62.NegotiateBindPacing(bindRequest[5:], result.ReducedUnit[5:], false); err != nil || got != vector.pacing {
				t.Fatalf("%s: negotiated pacing %+v (%v), vector says %+v", name, got, err, vector.pacing)
			}
		}
		if step.inbound {
			sendTestEnvelope(t, conn, &wire.WsEnvelope_CircuitEvent{CircuitEvent: &wire.CircuitEvent{CircuitId: result.CircuitId, Event: &wire.CircuitEvent_SessionEvent{SessionEvent: step.event}}})
			continue
		}
		var got *wire.SessionEvent
		for got == nil {
			envelope := readTestEnvelope(t, conn)
			switch {
			case envelope.GetCircuitReset() != nil:
				t.Fatalf("%s step %d: circuit reset waiting for %v", name, i+1, step.event)
			case envelope.GetCircuitEvent() != nil:
				got = envelope.GetCircuitEvent().GetSessionEvent()
			}
		}
		if !sessionEventsEqual(got, step.event) {
			t.Fatalf("%s step %d: got %s, want %s", name, i+1, describeSessionEvent(got), describeSessionEvent(step.event))
		}
		if cost, err := validateSessionWireEvent(got); err == nil && cost > 0 {
			received += uint64(cost)
			sendTestEnvelope(t, conn, &wire.WsEnvelope_CircuitCredit{CircuitCredit: &wire.CircuitCredit{CircuitId: result.CircuitId, AllowanceBytes: allowance + received}})
		}
	}
	return conn
}

// circuitResetNext reports whether the circuit is reset before it carries
// another session event.
func circuitResetNext(t *testing.T, conn *websocket.Conn) bool {
	t.Helper()
	for {
		envelope := readTestEnvelope(t, conn)
		switch {
		case envelope.GetCircuitReset() != nil:
			return true
		case envelope.GetCircuitEvent() != nil:
			return false
		}
	}
}

func sessionEventsEqual(a, b *wire.SessionEvent) bool {
	switch x := a.GetEvent().(type) {
	case *wire.SessionEvent_BindResult:
		y := b.GetBindResult()
		return y != nil && x.BindResult.Accepted == y.Accepted && bytes.Equal(x.BindResult.ReducedUnit, y.ReducedUnit)
	case *wire.SessionEvent_Information:
		y := b.GetInformation()
		return y != nil && x.Information.Expedited == y.Expedited && bytes.Equal(x.Information.ReducedUnit, y.ReducedUnit)
	case *wire.SessionEvent_PacingCredit:
		y := b.GetPacingCredit()
		return y != nil && x.PacingCredit.Normal == y.Normal && x.PacingCredit.Expedited == y.Expedited
	case *wire.SessionEvent_Unbind:
		return b.GetUnbind() != nil && bytes.Equal(x.Unbind, b.GetUnbind())
	}
	return false
}

func describeSessionEvent(e *wire.SessionEvent) string {
	switch x := e.GetEvent().(type) {
	case *wire.SessionEvent_BindRequest:
		return "bind_request " + hex.EncodeToString(x.BindRequest)
	case *wire.SessionEvent_BindResult:
		return "bind_result " + hex.EncodeToString(x.BindResult.ReducedUnit)
	case *wire.SessionEvent_Information:
		return "information " + hex.EncodeToString(x.Information.ReducedUnit)
	case *wire.SessionEvent_PacingCredit:
		return "pacing_credit " + strconv.FormatUint(uint64(x.PacingCredit.Normal), 10)
	case *wire.SessionEvent_Unbind:
		return "unbind " + hex.EncodeToString(x.Unbind)
	}
	return "unknown"
}

// The live LLC failure (2026-12-11): the APINGD Attach arrived with the
// pacing indicator set and the circuit was reset.
func TestLocalAPINGSessionLLCVector(t *testing.T) {
	replaySessionVector(t, "session_v1_llc_aping.txt", loadSessionVector(t, "session_v1_llc_aping.txt"))
}

// SNASVCMG and CNOS on their own circuit, as the LLC carrier relays them.
func TestLocalAPINGManagementSessionLLCVector(t *testing.T) {
	replaySessionVector(t, "session_v1_llc_snasvcmg.txt", loadSessionVector(t, "session_v1_llc_snasvcmg.txt"))
}

// A live IBM i asked for 16 blank-mode sessions and was refused (central
// instance, 2026-12-12); the limits are negotiated now.
func TestLocalAPINGNegotiatesCNOSLimits(t *testing.T) {
	replaySessionVector(t, "session_v1_cnos_negotiated.txt", loadSessionVector(t, "session_v1_cnos_negotiated.txt"))
}

// A live APING session, then IBM i's UNBIND: answered, not reset.
func TestLocalAPINGAnswersLateUnbind(t *testing.T) {
	replaySessionVector(t, "session_v1_aping_unbind.txt", loadSessionVector(t, "session_v1_aping_unbind.txt"))
}

// The same sessions over TCP62 (no session pacing): accepted without the
// pacing indicator, and no pacing response is owed.
func TestLocalAPINGSessionTransportForm(t *testing.T) {
	for _, name := range []string{"session_v1_llc_aping.txt", "session_v1_llc_snasvcmg.txt"} {
		t.Run(name, func(t *testing.T) {
			replaySessionVector(t, name, transportForm(loadSessionVector(t, name)))
		})
	}
}

// A pacing response the concentrator did not ask for, or one event that
// claims more than were asked for, is a protocol error.
// A pacing response the session did not ask for is dropped: the circuit
// stays and the exchange goes on as recorded.
func TestLocalAPINGSessionToleratesUnaskedPacingResponses(t *testing.T) {
	for _, normal := range []uint32{1, 2} {
		vector := loadSessionVector(t, "session_v1_llc_aping.txt")
		// After the Attach grant, before the concentrator has sent anything.
		cut := 4
		if normal == 2 {
			cut = 7 // after the paced version reply: one pacing response owed
		}
		steps := append([]sessionVectorStep(nil), vector.steps[:cut]...)
		steps = append(steps, sessionVectorStep{inbound: true, event: &wire.SessionEvent{Event: &wire.SessionEvent_PacingCredit{PacingCredit: &wire.SessionPacingCredit{Normal: normal}}}})
		vector.steps = append(steps, vector.steps[cut:]...)
		replaySessionVector(t, "unasked credit", vector)
	}
}

// transportForm is a vector as a carrier without session pacing (TCP62)
// relays it: the partner's requests carry no pacing indicator, so the
// concentrator owes no pacing response. The carrier still credits each
// paced concentrator request at once, where the vector has the partner's.
func transportForm(v *sessionVector) *sessionVector {
	out := &sessionVector{netID: v.netID, lu: v.lu, pacing: v.pacing}
	for _, step := range v.steps {
		if !step.inbound && step.event.GetPacingCredit() != nil {
			continue
		}
		if info := step.event.GetInformation(); step.inbound && info != nil && info.ReducedUnit[2]&0x80 == 0 {
			unit := append([]byte(nil), info.ReducedUnit...)
			unit[3] &^= 1
			step = sessionVectorStep{inbound: true, event: &wire.SessionEvent{Event: &wire.SessionEvent_Information{Information: &wire.SessionInformation{ReducedUnit: unit}}}}
		}
		out.steps = append(out.steps, step)
	}
	return out
}
