package server

import (
	wire "github.com/friedkiwi/snusnu/concentrator/internal/wire/routesv1"
	"github.com/friedkiwi/snusnu/sna"
	"github.com/friedkiwi/snusnu/sna/lu62"
	"google.golang.org/protobuf/proto"
)

// The lu62 BIND checks and response builders read FID2 PIUs. This private
// adapter allocates a fixed, isolated address pair for one
// session circuit; neither address is sent on the neutral wire. The source
// and target LU identities come from authenticated OPEN route references.
const virtualFID2DAF = 1
const virtualFID2OAF = 2

// maxSessionCreditResponses bounds the pacing responses one pacing_credit
// may stand for. Carriers send one per event (proto/snusnu_ws_v1.proto,
// SessionPacingCredit); a window holds at most 63 requests.
const maxSessionCreditResponses = 64

// SessionV1 pacing (proto/snusnu_ws_v1.proto, SessionPacingCredit): units
// arrive with the RH the partner sent, pacing indicator included, and are
// passed to the LU 6.2 half-sessions unchanged. Their windows come from the
// BIND exchange, they owe one pacing response for each request that carries
// the indicator, sent here as pacing_credit{normal: 1}, and each pacing
// response in a pacing_credit refills their send window.

// maxReducedUnit bounds a SessionV1 reduced unit: SNF, RH and an RU of
// up to 4096 bytes. Routers carry whole RUs (a 1536-byte RU is a
// 1541-byte unit), whatever BTU the partner's own link uses.
const maxReducedUnit = 5 + 4096

func virtualFID2(unit []byte, expedited bool) ([]byte, error) {
	if len(unit) < 5 || len(unit) > maxReducedUnit {
		return nil, errLocalSNA
	}
	format := byte(0x2e)
	if expedited {
		format = 0x2f
	}
	piu := []byte{format, 0, virtualFID2DAF, virtualFID2OAF}
	piu = append(piu, unit...)
	return piu, nil
}

func reducedFromVirtual(piu []byte) ([]byte, error) {
	if len(piu) < 9 || len(piu) > 1496 || piu[1] != 0 || piu[2] != virtualFID2OAF || piu[3] != virtualFID2DAF {
		return nil, errLocalSNA
	}
	return append([]byte(nil), piu[4:]...), nil
}

func (s *localSNAService) sendSession(c *localSNACircuit, event *wire.SessionEvent, ack func() error) error {
	cost, err := validateSessionWireEvent(event)
	if err != nil || (cost > 0 && ack == nil) {
		return errLocalSNA
	}
	if err := s.hub.event(s.hub.local, &wire.CircuitEvent{CircuitId: uuidBytes(c.id), Event: &wire.CircuitEvent_SessionEvent{SessionEvent: event}}); err != nil {
		return err
	}
	if _, present := s.hub.circuits.Load(c.id); !present {
		return errLocalSNA
	}
	if cost > 0 {
		c.outboundSent += uint64(cost)
		c.acks = append(c.acks, localSNAAck{end: c.outboundSent, fn: ack})
	}
	return nil
}

// sendSessionUnits sends what a session queued, in order: pacing responses
// as pacing credit, the UNBIND response as unbind, the rest as information.
func (s *localSNAService) sendSessionUnits(c *localSNACircuit, units []lu62.Unit) error {
	for _, u := range units {
		event := &wire.SessionEvent{Event: &wire.SessionEvent_Information{Information: &wire.SessionInformation{Expedited: u.Expedited, ReducedUnit: u.Reduced()}}}
		switch {
		case u.IsPacingResponse():
			event = &wire.SessionEvent{Event: &wire.SessionEvent_PacingCredit{PacingCredit: &wire.SessionPacingCredit{Normal: 1}}}
		case u.IsUnbindResponse():
			event = &wire.SessionEvent{Event: &wire.SessionEvent_Unbind{Unbind: u.Reduced()}}
		}
		if err := s.sendSession(c, event, noAck); err != nil {
			return err
		}
	}
	return nil
}

// sessionReceive passes one unit to the circuit's session and sends what it
// queued.
func (s *localSNAService) sessionReceive(c *localSNACircuit, u lu62.Unit) error {
	switch {
	case c.management != nil:
		if err := c.management.Receive(u); err != nil {
			return err
		}
		return s.sendSessionUnits(c, c.management.Take())
	case c.user != nil:
		if err := c.user.Receive(u); err != nil {
			return err
		}
		return s.sendSessionUnits(c, c.user.Take())
	}
	return errLocalSNA
}

func (s *localSNAService) sessionEvent(c *localSNACircuit, event *wire.SessionEvent) error {
	if c.profile != wire.CircuitProfile_CIRCUIT_PROFILE_SESSION_V1 {
		return errLocalSNA
	}
	cost, err := validateSessionWireEvent(event)
	if err != nil {
		return err
	}
	if len(c.acks) != 0 {
		if len(c.earlySession) >= 4 {
			return errLocalSNA
		}
		c.earlySession = append(c.earlySession, proto.Clone(event).(*wire.SessionEvent))
		return nil
	}
	if err := s.dispatchSession(c, event); err != nil {
		return err
	}
	if cost > 0 {
		return s.grantInbound(c, cost)
	}
	return nil
}

func (s *localSNAService) drainSessionEarly(c *localSNACircuit) error {
	for len(c.acks) == 0 && len(c.earlySession) != 0 {
		event := c.earlySession[0]
		c.earlySession = c.earlySession[1:]
		cost, err := validateSessionWireEvent(event)
		if err != nil {
			return err
		}
		if err := s.dispatchSession(c, event); err != nil {
			return err
		}
		if cost > 0 {
			if err := s.grantInbound(c, cost); err != nil {
				return err
			}
		}
	}
	return nil
}

// sessionSourceLU is the network-qualified source LU the hub stamped on a
// session circuit; a CP-only source route stands for its CP's own LU.
func sessionSourceLU(peer sna.Peer) string {
	if peer.LU != "" {
		return peer.NetID + "." + peer.LU
	}
	return peer.NetID + "." + peer.CP
}

func (s *localSNAService) dispatchSession(c *localSNACircuit, event *wire.SessionEvent) error {
	switch value := event.Event.(type) {
	case *wire.SessionEvent_BindRequest:
		if c.user != nil || c.management != nil {
			return errLocalSNA
		}
		request, err := virtualFID2(value.BindRequest, true)
		if err != nil {
			return err
		}
		bind, err := lu62.ParseBind(request)
		if err != nil || bind == nil {
			return errLocalSNA
		}
		u, err := lu62.ParseReducedUnit(value.BindRequest, true)
		if err != nil {
			return err
		}
		if bind.Mode == "SNASVCMG" {
			// SNASVCMG is per LU pair: its PLU is the circuit's
			// server-stamped source LU (an OS/400 location name can differ
			// from its CP name), not necessarily the guest CP.
			management, response, err := lu62.NewTargetCNOS(localManagementHandle, u, lu62.TargetCNOSParams{
				PartnerLU: sessionSourceLU(c.peer), LocalLU: "SNUSNU.PING", KeepProfile: true, Accept: lu62.CNOSAnyMode(8),
				Form: localManagementForm, Conversation: localAPINGConversation})
			if err != nil {
				return err
			}
			c.management = management
			return s.sendSession(c, &wire.SessionEvent{Event: &wire.SessionEvent_BindResult{BindResult: &wire.SessionBindResult{Accepted: true, ReducedUnit: response.Reduced()}}}, noAck)
		}
		response, err := lu62.CandidateStandaloneUserResponseMode(request, sessionSourceLU(c.peer), "SNUSNU.PING", 1, lu62.AnyMode)
		if err != nil {
			return err
		}
		reduced, err := reducedFromVirtual(response)
		if err != nil {
			return err
		}
		rsp, err := lu62.ParseReducedUnit(reduced, true)
		if err != nil {
			return err
		}
		user, err := newLocalAPING(c.peer, u, rsp)
		if err != nil {
			return err
		}
		c.user = user
		return s.sendSession(c, &wire.SessionEvent{Event: &wire.SessionEvent_BindResult{BindResult: &wire.SessionBindResult{Accepted: true, ReducedUnit: reduced}}}, noAck)
	case *wire.SessionEvent_Information:
		if len(value.Information.ReducedUnit) < 5 || len(value.Information.ReducedUnit) > maxReducedUnit {
			return errLocalSNA
		}
		u, err := lu62.ParseReducedUnit(value.Information.ReducedUnit, value.Information.Expedited)
		if err != nil {
			return err
		}
		return s.sessionReceive(c, u)
	case *wire.SessionEvent_PacingCredit:
		credit := value.PacingCredit
		if credit.Expedited != 0 || credit.Normal == 0 || credit.Normal > maxSessionCreditResponses {
			return errLocalSNA
		}
		// Each pacing response refills the send window of this circuit's
		// one session. A surplus credit, one the session did not ask for,
		// is dropped rather than ending the circuit.
		for range credit.Normal {
			var hs *lu62.HalfSession
			switch {
			case c.management != nil:
				hs = c.management.HalfSession()
			case c.user != nil:
				hs = c.user.hs
			}
			if hs != nil && !hs.AwaitingPacing() {
				continue
			}
			if err := s.sessionReceive(c, lu62.Unit{RH: [3]byte{0x83, 1, 0}}); err != nil {
				return err
			}
		}
		return nil
	case *wire.SessionEvent_Unbind:
		if len(value.Unbind) < 5 || len(value.Unbind) > maxReducedUnit {
			return errLocalSNA
		}
		u, err := lu62.ParseReducedUnit(value.Unbind, true)
		if err != nil || !u.IsUnbindRequest() {
			return errLocalSNA
		}
		return s.sessionReceive(c, u)
	default:
		return errLocalSNA
	}
}
