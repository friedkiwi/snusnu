package server

import (
	"context"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/friedkiwi/snusnu/concentrator/internal/store"
	wire "github.com/friedkiwi/snusnu/concentrator/internal/wire/routesv1"
	"github.com/friedkiwi/snusnu/sna"
	"github.com/friedkiwi/snusnu/sna/lu62"
	"google.golang.org/protobuf/proto"
)

// A partner that supports extended BINDs may refuse a BIND with UNBIND
// type X'0F' carrying sense data and an Extended Sense Data (X'35')
// control vector instead of a negative response. The carrier answers the
// UNBIND, closes the circuit cleanly and ends the session with the sense of
// the X'35' vector rather than resetting the circuit as a protocol error.
func TestCarrierUnbindRefusesLocalBIND(t *testing.T) {
	a := testApp(t)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	if err := a.StartLocalSNA(ctx); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(a.Handler())
	t.Cleanup(srv.Close)
	r := connectTestLURouter(t, a, "ws"+strings.TrimPrefix(srv.URL, "http")+"/router/v1/ws", "NETA", "CPA", "LUA")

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
	type taskResult struct {
		msg string
		err error
	}
	done := make(chan taskResult, 1)
	go func() { msg, err := a.nodeAPINGTask(ctx); done <- taskResult{msg, err} }()

	// UNBIND type X'0F' with sense X'08350001' in bytes 2-5 and an X'35'
	// vector with sense X'08350005': the vector's sense wins.
	refusal := lu62.Unit{Expedited: true, RH: [3]byte{0x6b, 0x80, 0},
		RU: []byte{0x32, 0x0f, 0x08, 0x35, 0x00, 0x01, 0x35, 0x04, 0x08, 0x35, 0x00, 0x05}}
	refused, answered, closed, reset := "", false, false, false
	timeout := time.After(20 * time.Second)
	var res taskResult
wait:
	for {
		select {
		case res = <-done:
			break wait
		case e, ok := <-envelopes:
			if !ok {
				t.Fatal("router connection closed")
			}
			switch {
			case e.GetIncomingOpen() != nil:
				open := e.GetIncomingOpen()
				sendTestEnvelope(t, r.conn, &wire.WsEnvelope_OpenDecision{OpenDecision: &wire.OpenDecision{CircuitId: open.CircuitId, Accept: true, ReceiveAllowanceBytes: 1 << 20}})
			case e.GetCircuitEvent().GetSessionEvent() != nil:
				id, _ := uuidString(e.GetCircuitEvent().CircuitId)
				u := unitFromEvent(t, e.GetCircuitEvent().GetSessionEvent())
				switch {
				case u.IsBindRequest() && refused == "":
					refused = id
					sendTestEnvelope(t, r.conn, &wire.WsEnvelope_CircuitEvent{CircuitEvent: &wire.CircuitEvent{CircuitId: e.GetCircuitEvent().CircuitId,
						Event: &wire.CircuitEvent_SessionEvent{SessionEvent: &wire.SessionEvent{Event: &wire.SessionEvent_Unbind{Unbind: refusal.Reduced()}}}}})
				case id == refused && u.IsUnbindResponse():
					answered = true
				}
			case e.GetCircuitClose() != nil:
				id, _ := uuidString(e.GetCircuitClose().CircuitId)
				closed = closed || id == refused
			case e.GetCircuitReset() != nil:
				id, _ := uuidString(e.GetCircuitReset().CircuitId)
				reset = reset || id == refused
			}
		case <-timeout:
			t.Fatal("APING task did not finish")
		}
	}
	if refused == "" || !answered || !closed || reset {
		t.Fatalf("refused circuit %q: RSP(UNBIND) %v, closed %v, reset %v", refused, answered, closed, reset)
	}
	if res.err != nil || !strings.Contains(res.msg, "0 answered") {
		t.Fatalf("APING task: %q %v", res.msg, res.err)
	}
	st, err := a.DB.NodeStatus(ctx, store.NodeName{OwnerID: r.owner, NetID: "NETA", Name: "LUA"})
	if err != nil || st.APINGOK || !strings.Contains(st.APINGError, "08350005") {
		t.Fatalf("APING status %+v %v", st, err)
	}
}

// A BIND whose UNBIND (sent when the BIND went unanswered) is answered
// before any BIND response ends its session cleanly.
func TestCarrierUnbindAnsweredBeforeBindResponse(t *testing.T) {
	k, m, c := testLinkCarrier(t)
	c.unbindSent = time.Unix(1, 0)
	if err := k.deliverUnit(c, lu62.UnbindResponse(lu62.Unit{}), false, true); err != nil {
		t.Fatal(err)
	}
	if !c.ended || !c.done || len(m.ended) != 1 || len(m.units) != 0 {
		t.Fatalf("circuit ended %v done %v; machine ended %v units %v", c.ended, c.done, m.ended, m.units)
	}
	// Without an UNBIND of ours the response is a protocol error.
	k, _, c = testLinkCarrier(t)
	if err := k.deliverUnit(c, lu62.UnbindResponse(lu62.Unit{}), false, true); err == nil {
		t.Fatal("an unsolicited UNBIND response before the BIND response was accepted")
	}
}

// recordingMachine records what a carrier gives it.
type recordingMachine struct {
	units []lu62.Unit
	ended []lu62.Session
}

func (m *recordingMachine) Receive(_ lu62.Session, u lu62.Unit) ([]lu62.Output, error) {
	m.units = append(m.units, u)
	return nil, nil
}

func (m *recordingMachine) SessionEnded(s lu62.Session) ([]lu62.Output, error) {
	m.ended = append(m.ended, s)
	return nil, nil
}
func (m *recordingMachine) OpenFailed(lu62.Session) ([]lu62.Output, error) { return nil, nil }
func (m *recordingMachine) Tick() ([]lu62.Output, error)                   { return nil, nil }

// testLinkCarrier is a carrier with one locally initiated session whose
// BIND is out; the session has no circuit yet.
func testLinkCarrier(t *testing.T) (*circuitCarrier, *recordingMachine, *carrierCircuit) {
	t.Helper()
	m := &recordingMachine{}
	k := newCircuitCarrier(nil, m, "test")
	c := &carrierCircuit{session: lu62.Session{Initiator: lu62.LocalInitiated, Number: 1}}
	k.sessions[c.session] = c
	return k, m, c
}

// A circuit's source LU is its route's LU, or its CP when the route names
// no LU; every BIND identity check uses it.
func TestSessionSourceLU(t *testing.T) {
	if got := sessionSourceLU(sna.Peer{NetID: "NETA", CP: "CPA", LU: "LUA"}); got != "NETA.LUA" {
		t.Errorf("with an LU: %s", got)
	}
	if got := sessionSourceLU(sna.Peer{NetID: "NETA", CP: "CPA"}); got != "NETA.CPA" {
		t.Errorf("without an LU: %s", got)
	}
}
