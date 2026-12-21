package server

import (
	"encoding/binary"
	"fmt"
	"log"
	"time"

	wire "github.com/friedkiwi/snusnu/concentrator/internal/wire/routesv1"
	"github.com/friedkiwi/snusnu/sna/lu62"
)

// sessionMachine is a carrier-independent LU 6.2 endpoint: it takes the
// units of its sessions and answers with units to send, opening sessions
// with an Output that carries Open (lu62.Output).
type sessionMachine interface {
	Receive(lu62.Session, lu62.Unit) ([]lu62.Output, error)
	SessionEnded(lu62.Session) ([]lu62.Output, error)
	OpenFailed(lu62.Session) ([]lu62.Output, error)
	Tick() ([]lu62.Output, error)
}

// A carrier runs each LU-LU session over its own SESSION_V1 circuit.
// Inbound, bind_request, bind_result and unbind carry expedited units;
// information keeps its flow; each pacing_credit is `normal` isolated
// pacing responses (RH 83 01 00). Outbound, a BIND is bind_request, a BIND
// response bind_result (accepted unless negative), an UNBIND request or
// response unbind, an isolated pacing response pacing_credit{normal: 1},
// and every other unit information. Units keep their RH as the session
// partner sent it, including the pacing indicator: the machine grants its
// partner's pacing windows itself, and the carrier turns its
// pacing_credit into the pacing response its transport needs.

// carrierBacklog bounds the events one session circuit queues for credit.
const carrierBacklog = 256 << 10

// carrierUnbindWait bounds the wait for the response to an UNBIND the
// machine sent; the circuit is closed after it either way.
const carrierUnbindWait = 30 * time.Second

// carrierCircuit is one session of a machine and its SESSION_V1 circuit.
type carrierCircuit struct {
	session   lu62.Session
	id        string // empty while a local open is pending
	requestID uint64
	ended     bool
	// done: the session ended cleanly (UNBIND exchange or refused BIND).
	done             bool
	bindSeen         bool
	inboundAllowance uint64
	outboundLimit    uint64
	outboundSent     uint64
	backlog          []*wire.SessionEvent
	backlogBytes     int
	held             []lu62.Output // units before the open result
	closeAfterFlush  bool
	unbindSent       time.Time
	// link, when set, carries the session on a native link to SVC at the
	// FID2 addresses key instead of on a circuit of its own.
	link   *nativeLink
	key    linkKey
	pacing linkPacing
}

// circuitCarrier runs one sessionMachine's sessions over SESSION_V1
// circuits of the hub's local service origin, one session per circuit
// (mapped as described above). It is not safe for concurrent use: its
// owner serializes every call with its own lock.
type circuitCarrier struct {
	hub         *routerHub
	machine     sessionMachine
	label       string
	sessions    map[lu62.Session]*carrierCircuit
	nextPartner uint32
	ended       bool
	allowance   uint64
	// openCircuit asks the hub for the circuit of a session the machine
	// opens and returns the request ID; the result comes to openResult.
	openCircuit func(o lu62.Output) (uint64, error)
	// track and untrack keep the owner's maps from circuit and request IDs
	// to the carrier in step.
	track, untrack func(c *carrierCircuit)
	// fail ends the owner after a machine error; the carrier is already
	// marked ended and its circuits reset.
	fail func(why string)
	// onLoss runs after a session ended without its UNBIND exchange or an
	// open failed, once the machine has been told; the carrier is live.
	onLoss func()
	// debugf traces circuit opens, ends and dropped outputs.
	debugf func(format string, args ...any)
	now    func() time.Time
	// relay lets the machine answer a partner's BIND or UNBIND later,
	// from another session: a splice forwards it and relays the answer.
	relay bool
	// linkOpen, when set, may place a session the machine opens on a
	// native link (see nativeLink) instead of a circuit of its own.
	linkOpen func(o lu62.Output) *nativeLink
	// owner receives the units of the carrier's sessions on native links.
	owner linkOwner
}

func newCircuitCarrier(h *routerHub, m sessionMachine, label string) *circuitCarrier {
	return &circuitCarrier{hub: h, machine: m, label: label, sessions: make(map[lu62.Session]*carrierCircuit),
		allowance: printerSessionAllowance, now: time.Now,
		track: func(*carrierCircuit) {}, untrack: func(*carrierCircuit) {}, fail: func(string) {},
		onLoss: func() {}, debugf: func(string, ...any) {}}
}

// circuit returns the live circuit with id.
func (k *circuitCarrier) circuit(id string) *carrierCircuit {
	for _, c := range k.sessions {
		if c.id == id && !c.ended {
			return c
		}
	}
	return nil
}

// idle reports a carrier without sessions.
func (k *circuitCarrier) idle() bool { return len(k.sessions) == 0 }

// acceptPartner accepts a circuit the partner opened for one session.
func (k *circuitCarrier) acceptPartner(open *wire.IncomingOpen, id string) bool {
	return k.takePartner(open, id, true)
}

// adoptPartner takes a circuit the partner opened for one session that a
// dispatcher already accepted with the carrier's allowance.
func (k *circuitCarrier) adoptPartner(open *wire.IncomingOpen, id string) bool {
	return k.takePartner(open, id, false)
}

func (k *circuitCarrier) takePartner(open *wire.IncomingOpen, id string, decide bool) bool {
	k.nextPartner++
	c := &carrierCircuit{session: lu62.Session{Initiator: lu62.PartnerInitiated, Number: k.nextPartner}, id: id,
		inboundAllowance: k.allowance, outboundLimit: open.SourceReceiveAllowanceBytes}
	k.sessions[c.session] = c
	k.track(c)
	if !decide {
		return true
	}
	if err := k.hub.decision(k.hub.local, &wire.OpenDecision{CircuitId: open.CircuitId, Accept: true, ReceiveAllowanceBytes: c.inboundAllowance}); err != nil {
		k.drop(c)
		return false
	}
	return true
}

// openResult handles the hub's answer to one of the carrier's opens.
func (k *circuitCarrier) openResult(result *wire.OpenResult) {
	id, valid := uuidString(result.CircuitId)
	var c *carrierCircuit
	for _, candidate := range k.sessions {
		if candidate.requestID == result.RequestId && candidate.id == "" && !candidate.ended {
			c = candidate
		}
	}
	if k.ended || c == nil {
		if result.Accepted && valid {
			k.hub.resetCircuit(id, wire.ResetReason_RESET_REASON_PROTOCOL)
		}
		return
	}
	if !result.Accepted || !valid {
		log.Printf("%s: open of session %s failed: %s", k.label, c.session, result.Reason)
		k.drop(c)
		if k.deliver(k.machine.OpenFailed(c.session)) {
			k.lost()
		}
		return
	}
	k.untrack(c)
	c.id, c.outboundLimit = id, result.PeerReceiveAllowanceBytes
	k.track(c)
	k.debugf("open %s circuit=%s", c.session, id)
	held := c.held
	c.held = nil
	for _, o := range held {
		if err := k.sendUnit(c, o.Unit); err != nil {
			k.reset(c, err)
			return
		}
	}
}

// envelope handles one message for circuit c.
func (k *circuitCarrier) envelope(c *carrierCircuit, envelope *wire.WsEnvelope) {
	if k.ended || c.ended {
		return
	}
	if envelope.GetCircuitClose() != nil || envelope.GetCircuitReset() != nil {
		k.drop(c)
		if !c.done {
			k.debugf("session %s circuit=%s ended", c.session, c.id)
			if k.deliver(k.machine.SessionEnded(c.session)) {
				k.lost()
			}
		}
		return
	}
	if credit := envelope.GetCircuitCredit(); credit != nil {
		if credit.AllowanceBytes > c.outboundLimit {
			c.outboundLimit = credit.AllowanceBytes
		}
		if err := k.flush(c); err != nil {
			k.reset(c, err)
		}
		return
	}
	event := envelope.GetCircuitEvent().GetSessionEvent()
	if event == nil {
		k.reset(c, fmt.Errorf("unexpected %T on a session circuit", envelope.Body))
		return
	}
	cost, err := validateSessionWireEvent(event)
	if err == nil {
		err = k.sessionEvent(c, event)
	}
	if err != nil {
		if !k.ended {
			k.reset(c, err)
		}
		return
	}
	if cost > 0 && !c.ended {
		c.inboundAllowance += uint64(cost)
		if err := k.hub.credit(k.hub.local, &wire.CircuitCredit{CircuitId: uuidBytes(c.id), AllowanceBytes: c.inboundAllowance}); err != nil {
			k.reset(c, err)
		}
	}
}

func (k *circuitCarrier) sessionEvent(c *carrierCircuit, event *wire.SessionEvent) error {
	var unit lu62.Unit
	var err error
	partner := c.session.Initiator == lu62.PartnerInitiated
	rejected, unbindResponse := false, false
	switch value := event.Event.(type) {
	case *wire.SessionEvent_BindRequest:
		if !partner || c.bindSeen {
			return fmt.Errorf("BIND on session %s", c.session)
		}
		unit, err = lu62.ParseReducedUnit(value.BindRequest, true)
		if err == nil && !unit.IsBindRequest() {
			err = fmt.Errorf("bind_request is not a BIND")
		}
	case *wire.SessionEvent_BindResult:
		if partner || c.bindSeen {
			return fmt.Errorf("BIND response on session %s", c.session)
		}
		unit, err = lu62.ParseReducedUnit(value.BindResult.ReducedUnit, true)
		if err == nil && (!unit.IsBindResponse() || unit.Negative() == value.BindResult.Accepted) {
			err = fmt.Errorf("bind_result does not match its unit")
		}
		rejected = !value.BindResult.Accepted
	case *wire.SessionEvent_Information:
		unit, err = lu62.ParseReducedUnit(value.Information.ReducedUnit, value.Information.Expedited)
	case *wire.SessionEvent_PacingCredit:
		credit := value.PacingCredit
		if credit.Expedited != 0 || credit.Normal == 0 || credit.Normal > maxSessionCreditResponses || !c.bindSeen {
			return fmt.Errorf("pacing credit %d/%d", credit.Normal, credit.Expedited)
		}
		for range credit.Normal {
			if !k.deliver(k.machine.Receive(c.session, lu62.Unit{RH: [3]byte{0x83, 1, 0}})) {
				return nil
			}
		}
		return nil
	case *wire.SessionEvent_Unbind:
		unit, err = lu62.ParseReducedUnit(value.Unbind, true)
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
	return k.deliverUnit(c, unit, rejected, unbindResponse)
}

// deliverUnit gives the machine one unit of session c: rejected marks a
// negative BIND response, unbindResponse an UNBIND response.
func (k *circuitCarrier) deliverUnit(c *carrierCircuit, unit lu62.Unit, rejected, unbindResponse bool) error {
	if !c.bindSeen && c.session.Initiator == lu62.LocalInitiated {
		switch {
		case unit.IsUnbindRequest():
			return k.unbindBeforeBindResponse(c, unit)
		case unbindResponse && !c.unbindSent.IsZero():
			// Our UNBIND (a BIND that went unanswered) was answered before
			// any BIND response: the session never started.
			k.debugf("session %s: UNBIND answered before its BIND response", c.session)
			c.done = true
			k.close(c)
			k.deliver(k.machine.SessionEnded(c.session))
			return nil
		}
	}
	if !c.bindSeen && unbindResponse && c.link != nil {
		// A late answer to the UNBIND that ended the previous session at
		// these native link addresses: it is not this session's.
		k.debugf("session %s: dropped an UNBIND response before its BIND exchange", c.session)
		return nil
	}
	if !c.bindSeen && !unit.IsBindRequest() && !unit.IsBindResponse() {
		return fmt.Errorf("session %s unit before its BIND", c.session)
	}
	c.bindSeen = true
	outs, err := k.machine.Receive(c.session, unit)
	if err != nil {
		k.end(fmt.Sprintf("session %s: %v", c.session, err))
		return nil
	}
	answered := false
	for _, o := range outs {
		if o.Session == c.session && (o.Unit.IsBindResponse() || isUnbindResponse(o.Unit)) {
			answered = true
		}
	}
	k.dispatch(outs)
	if k.ended {
		return nil
	}
	switch {
	case unit.IsBindRequest() && !answered && !k.relay:
		return fmt.Errorf("BIND not answered")
	case unit.IsUnbindRequest() && !answered && !k.relay:
		return fmt.Errorf("UNBIND not answered")
	case rejected || unbindResponse:
		// The session is over before the machine hears of it: should the
		// machine fail, the carrier's teardown must not end it again with
		// an UNBIND, whose answer would reach the next session at the
		// same native link addresses.
		c.done = true
		k.close(c)
		if rejected {
			k.deliver(k.machine.SessionEnded(c.session))
		}
	}
	return nil
}

// unbindBeforeBindResponse handles an UNBIND request that comes instead
// of the response to a BIND the machine sent. A partner that supports
// extended BINDs may refuse one that way, with UNBIND type X'0F' carrying
// sense data and an Extended Sense Data (X'35') control vector
// (GA27-3136-20 6.3.141); a partner may also end the session with UNBIND
// while the BIND response is still on its way. Either way the session
// never started: the machine sees a negative BIND response with the
// UNBIND's sense, and the partner gets its RSP(UNBIND).
func (k *circuitCarrier) unbindBeforeBindResponse(c *carrierCircuit, unbind lu62.Unit) error {
	sense := unbindRefusalSense(unbind)
	log.Printf("%s: session %s: partner sent UNBIND type %02x instead of the BIND response, sense %08x", k.label, c.session, unbind.RU[1:min(2, len(unbind.RU))], sense)
	c.done = true
	if err := k.sendUnit(c, lu62.UnbindResponse(unbind)); err != nil {
		k.reset(c, err)
		return nil
	}
	if !k.deliver(k.machine.Receive(c.session, lu62.NegativeBindResponse(lu62.Unit{SNF: unbind.SNF}, sense))) {
		return nil
	}
	k.deliver(k.machine.SessionEnded(c.session))
	return nil
}

// unbindRefusalSense is the sense of an UNBIND that refuses a BIND: that
// of its Extended Sense Data (X'35') control vector, else its bytes 2-5,
// else X'08010000' (resource not available) for an UNBIND without sense.
func unbindRefusalSense(u lu62.Unit) uint32 {
	ru := u.RU
	for o := 6; o+2 <= len(ru) && o+2+int(ru[o+1]) <= len(ru); o += 2 + int(ru[o+1]) {
		if ru[o] == 0x35 && ru[o+1] >= 4 {
			if s := binary.BigEndian.Uint32(ru[o+2 : o+6]); s != 0 {
				return s
			}
		}
	}
	if len(ru) >= 6 {
		if s := binary.BigEndian.Uint32(ru[2:6]); s != 0 {
			return s
		}
	}
	return 0x08010000
}

// deliver dispatches a machine's answer; false when the machine failed.
func (k *circuitCarrier) deliver(outs []lu62.Output, err error) bool {
	if err != nil {
		k.end(err.Error())
		return false
	}
	k.dispatch(outs)
	return !k.ended
}

// dispatch sends machine outputs on their sessions, opening a circuit for
// each session the machine starts.
func (k *circuitCarrier) dispatch(outs []lu62.Output) {
	var failed []lu62.Session
	for _, o := range outs {
		if k.ended {
			return
		}
		if o.Open != nil {
			if err := k.open(o); err != nil {
				log.Printf("%s: cannot open session %s: %v", k.label, o.Session, err)
				failed = append(failed, o.Session)
			}
			continue
		}
		c := k.sessions[o.Session]
		switch {
		case c == nil || c.ended:
			k.debugf("dropped output for ended session: %s", o)
		case c.id == "" && c.link == nil:
			c.held = append(c.held, o)
		default:
			if err := k.sendUnit(c, o.Unit); err != nil {
				k.reset(c, err)
			}
		}
	}
	for _, s := range failed {
		if !k.deliver(k.machine.OpenFailed(s)) {
			return
		}
	}
	if len(failed) != 0 {
		k.lost()
	}
}

func (k *circuitCarrier) open(o lu62.Output) error {
	if o.Session.Initiator != lu62.LocalInitiated || k.sessions[o.Session] != nil {
		return fmt.Errorf("open of session %s", o.Session)
	}
	if k.linkOpen != nil {
		if link := k.linkOpen(o); link != nil {
			c := &carrierCircuit{session: o.Session, link: link}
			key, err := link.assign(k.owner, c)
			if err != nil {
				return err
			}
			c.key = key
			k.sessions[o.Session] = c
			k.debugf("open %s on native link %s at %s", c.session, link.id, key)
			if err := k.sendUnit(c, o.Unit); err != nil {
				k.reset(c, err)
			}
			return nil
		}
	}
	c := &carrierCircuit{session: o.Session, inboundAllowance: k.allowance, held: []lu62.Output{o}}
	k.sessions[o.Session] = c
	requestID, err := k.openCircuit(o)
	if err != nil {
		c.ended = true
		delete(k.sessions, o.Session)
		return err
	}
	c.requestID = requestID
	k.track(c)
	return nil
}

// sendUnit queues one unit as its session event.
func (k *circuitCarrier) sendUnit(c *carrierCircuit, u lu62.Unit) error {
	if c.link != nil {
		return k.sendLinkUnit(c, u)
	}
	reduced := u.Reduced()
	var event *wire.SessionEvent
	switch {
	case u.IsBindRequest():
		event = &wire.SessionEvent{Event: &wire.SessionEvent_BindRequest{BindRequest: reduced}}
	case u.IsBindResponse():
		event = &wire.SessionEvent{Event: &wire.SessionEvent_BindResult{BindResult: &wire.SessionBindResult{Accepted: !u.Negative(), ReducedUnit: reduced}}}
		if u.Negative() {
			c.done, c.closeAfterFlush = true, true
		}
	case u.IsUnbindRequest():
		event = &wire.SessionEvent{Event: &wire.SessionEvent_Unbind{Unbind: reduced}}
		c.unbindSent = k.now()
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
	if c.backlogBytes+cost > carrierBacklog {
		return fmt.Errorf("session backlog exceeded")
	}
	c.backlog = append(c.backlog, event)
	c.backlogBytes += cost
	return k.flush(c)
}

// flush sends queued events within the partner's credit and closes a
// circuit whose session is over once they are out.
func (k *circuitCarrier) flush(c *carrierCircuit) error {
	for len(c.backlog) != 0 {
		next := c.backlog[0]
		cost, _ := validateSessionWireEvent(next)
		if c.outboundSent+uint64(cost) > c.outboundLimit {
			return nil
		}
		if err := k.hub.event(k.hub.local, &wire.CircuitEvent{CircuitId: uuidBytes(c.id), Event: &wire.CircuitEvent_SessionEvent{SessionEvent: next}}); err != nil {
			return err
		}
		if _, present := k.hub.circuits.Load(c.id); !present {
			return fmt.Errorf("session circuit ended while sending")
		}
		c.outboundSent += uint64(cost)
		c.backlog = c.backlog[1:]
		c.backlogBytes -= cost
	}
	c.backlog = nil
	if c.closeAfterFlush {
		k.close(c)
	}
	return nil
}

// tick runs the machine's timers and closes circuits whose UNBIND went
// unanswered.
func (k *circuitCarrier) tick() {
	if k.ended {
		return
	}
	if !k.deliver(k.machine.Tick()) {
		return
	}
	now := k.now()
	for _, c := range k.sessions {
		if !c.ended && !c.unbindSent.IsZero() && now.Sub(c.unbindSent) >= carrierUnbindWait {
			c.done = true
			k.close(c)
		}
	}
}

// sendLinkUnit sends one unit of a session on a native link. A session
// whose negative BIND response or UNBIND response goes out is over.
func (k *circuitCarrier) sendLinkUnit(c *carrierCircuit, u lu62.Unit) error {
	c.pacing.observeBind(u, c.session.Initiator == lu62.PartnerInitiated)
	u, ok := c.pacing.toNode(u)
	if !ok {
		return nil
	}
	if err := c.link.send(c.key, u); err != nil {
		return err
	}
	switch {
	case u.IsBindResponse() && u.Negative(), isUnbindResponse(u):
		c.done = true
		k.close(c)
	case u.IsUnbindRequest():
		c.unbindSent = k.now()
	}
	return nil
}

// adoptLink takes a session the partner starts on a native link with the
// BIND u at key.
func (k *circuitCarrier) adoptLink(link *nativeLink, key linkKey, u lu62.Unit) {
	k.nextPartner++
	c := &carrierCircuit{session: lu62.Session{Initiator: lu62.PartnerInitiated, Number: k.nextPartner}, link: link, key: key}
	if err := link.claim(k.owner, c, key); err != nil {
		log.Printf("%s: %v", k.label, err)
		return
	}
	k.sessions[c.session] = c
	k.linkUnit(c, u)
}

// linkUnit handles one unit of session c on its native link.
func (k *circuitCarrier) linkUnit(c *carrierCircuit, u lu62.Unit) {
	if k.ended || c.ended {
		return
	}
	partner := c.session.Initiator == lu62.PartnerInitiated
	var err error
	deliver, reply := c.pacing.fromNode(u)
	switch {
	case reply != nil:
		err = c.link.send(c.key, *reply)
	case !deliver:
	case u.IsBindRequest() && (!partner || c.bindSeen):
		err = fmt.Errorf("BIND on session %s", c.session)
	case u.IsBindResponse() && (partner || c.bindSeen):
		err = fmt.Errorf("BIND response on session %s", c.session)
	default:
		c.pacing.observeBind(u, partner)
		err = k.deliverUnit(c, u, u.IsBindResponse() && u.Negative(), isUnbindResponse(u))
	}
	if err != nil && !k.ended {
		k.reset(c, err)
	}
}

// linkLost ends session c with its native link: the partner's node lost
// it too, so nothing is sent.
func (k *circuitCarrier) linkLost(c *carrierCircuit) {
	if k.ended || c.ended {
		return
	}
	k.drop(c)
	if !c.done && k.deliver(k.machine.SessionEnded(c.session)) {
		k.lost()
	}
}

// close ends a circuit whose session is over.
func (k *circuitCarrier) close(c *carrierCircuit) {
	if c.ended {
		return
	}
	id := c.id
	k.drop(c)
	if id != "" {
		_ = k.hub.endCircuit(k.hub.local, uuidBytes(id), false, 0)
	}
}

// reset resets one circuit after a protocol error; the machine learns
// that its session ended.
func (k *circuitCarrier) reset(c *carrierCircuit, why error) {
	if c.ended {
		return
	}
	log.Printf("%s: session %s circuit %s reset: %v", k.label, c.session, c.id, why)
	id := c.id
	k.abortLink(c)
	k.drop(c)
	if id != "" {
		k.hub.resetCircuit(id, wire.ResetReason_RESET_REASON_PROTOCOL)
	}
	if !c.done && k.deliver(k.machine.SessionEnded(c.session)) {
		k.lost()
	}
}

// lost runs onLoss while the carrier is live.
func (k *circuitCarrier) lost() {
	if !k.ended {
		k.onLoss()
	}
}

func isUnbindResponse(u lu62.Unit) bool {
	return !u.IsRequest() && len(u.RU) != 0 && (u.RU[0] == 0x32 || u.Negative() && u.RU[len(u.RU)-1] == 0x32)
}

// abortLink ends a bound session on a native link toward the partner with
// UNBIND type X'0F' (cleanup), as resetting its circuit would.
func (k *circuitCarrier) abortLink(c *carrierCircuit) {
	if c.link != nil && c.bindSeen && !c.done && !c.ended {
		_ = c.link.send(c.key, lu62.Unit{Expedited: true, RH: [3]byte{0x6b, 0x80, 0}, RU: []byte{0x32, 0x0f, 0x08, 0x64, 0, 0}})
	}
}

func (k *circuitCarrier) drop(c *carrierCircuit) {
	if c.link != nil && !c.ended {
		c.link.forget(c.key, c)
	}
	c.ended = true
	c.backlog, c.held = nil, nil
	if k.sessions[c.session] == c {
		delete(k.sessions, c.session)
	}
	k.untrack(c)
}

// end tears the carrier down after a machine failure.
func (k *circuitCarrier) end(why string) {
	if k.ended {
		return
	}
	k.closeAll()
	k.fail(why)
}

// closeAll resets every circuit; the machine is not told.
func (k *circuitCarrier) closeAll() {
	k.ended = true
	for _, c := range k.sessions {
		id := c.id
		k.abortLink(c)
		k.drop(c)
		if id != "" {
			k.hub.resetCircuit(id, wire.ResetReason_RESET_REASON_PROTOCOL)
		}
	}
}
