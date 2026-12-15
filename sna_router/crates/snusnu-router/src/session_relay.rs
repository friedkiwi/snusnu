//! One LU-LU session relayed between a carrier and one SessionV1 circuit.
//!
//! A carrier adapter terminates only its transport (LLC2 and FID2
//! addressing, TCP62, HPR/RTP) and hands each complete session to this
//! relay: one circuit per session, units carried with the RH the partner
//! sent, SNASVCMG included. The mapping is the contract of
//! docs/websocket-protocol.md, "Session circuits to the printer service":
//!
//! | Unit | Event |
//! | --- | --- |
//! | BIND request | `bind_request` |
//! | BIND response | `bind_result`, `accepted` unless negative |
//! | UNBIND request or response | `unbind` |
//! | Isolated pacing response | `pacing_credit` (one per response) |
//! | Any other unit | `information`, with its flow |
//!
//! Pacing translation per carrier lives in `router_core::session_pacing`.
//! The relay knows nothing about addresses or framing; the carrier frames
//! every [`PartnerUnit`] it returns.

use std::{collections::VecDeque, io};

use router_core::{
    session::QualifiedName,
    session_pacing::{CarrierPacing, FromPartner, PacingRelay},
};
use transport_ws::wire;

use crate::{remote::SessionWsUpdate, session_circuit::SessionCircuit};

/// Sense X'0801': resource not available. Answers a partner BIND whose
/// circuit could not be opened.
pub(crate) const SENSE_RESOURCE_UNAVAILABLE: [u8; 4] = [0x08, 0x01, 0, 0];
/// Events taken from one circuit per pump.
const MAX_EVENTS_PER_PUMP: usize = 16;

fn invalid(reason: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, reason)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum UnitKind {
    BindRequest,
    BindResponse { positive: bool },
    UnbindRequest,
    UnbindResponse,
    Other,
}

fn is_session_control(reduced: &[u8]) -> bool {
    reduced[2] & 0x60 == 0x60
}

/// Classify a reduced unit (SNF(2), RH(3), RU). A negative response names
/// its request by the request code after the four sense bytes.
pub(crate) fn classify(reduced: &[u8]) -> UnitKind {
    if reduced.len() < 6 || !is_session_control(reduced) {
        return UnitKind::Other;
    }
    let ru = &reduced[5..];
    let response = reduced[2] & 0x80 != 0;
    let negative = response && reduced[3] & 0x10 != 0;
    let code = if negative {
        ru.get(4).copied()
    } else {
        ru.first().copied()
    };
    match (response, code) {
        (false, Some(0x31)) => UnitKind::BindRequest,
        (false, Some(0x32)) => UnitKind::UnbindRequest,
        (true, Some(0x31)) => UnitKind::BindResponse {
            positive: !negative,
        },
        // Some partners send a negative response with only the sense.
        (true, None) if negative && ru.len() == 4 => UnitKind::BindResponse { positive: false },
        (true, Some(0x32)) => UnitKind::UnbindResponse,
        _ => UnitKind::Other,
    }
}

/// A negative response to `request` (reduced) with `sense`.
pub(crate) fn negative_response(request: &[u8], sense: [u8; 4]) -> Vec<u8> {
    let mut out = vec![request[0], request[1], 0xef, 0x90, 0x00];
    out.extend_from_slice(&sense);
    if let Some(code) = request.get(5) {
        out.push(*code);
    }
    out
}

/// The offset in `ru` of a BIND request's control vector `key`: after the
/// fixed part come the PLU name, user data, URC and SLU name, each with a
/// one-byte length, then control vectors (key, length).
fn bind_vector(ru: &[u8], key: u8) -> io::Result<Option<usize>> {
    let mut at = 27;
    for _ in 0..4 {
        let Some(&length) = ru.get(at) else {
            return Err(invalid("BIND fields truncated"));
        };
        at += 1 + usize::from(length);
    }
    if at > ru.len() {
        return Err(invalid("BIND fields truncated"));
    }
    while at < ru.len() {
        if at + 2 > ru.len() || at + 2 + usize::from(ru[at + 1]) > ru.len() {
            return Err(invalid("BIND control vector truncated"));
        }
        if ru[at] == key {
            return Ok(Some(at));
        }
        at += 2 + usize::from(ru[at + 1]);
    }
    Ok(None)
}

/// Raise the current hop count of a BIND request's Route Selection (X'2B')
/// control vector by one, as an intermediate node does before it forwards
/// the BIND on its next hop (SNA Formats, X'2B'). `reduced` is SNF, RH and
/// RU. A BIND without the vector is unchanged; false means the route has
/// no hop left.
pub(crate) fn advance_route_selection(reduced: &mut [u8]) -> io::Result<bool> {
    if classify(reduced) != UnitKind::BindRequest {
        return Err(invalid("not a BIND request"));
    }
    let ru = &mut reduced[5..];
    let Some(at) = bind_vector(ru, 0x2b)? else {
        return Ok(true);
    };
    if ru[at + 1] < 2 {
        return Err(invalid("BIND route selection vector truncated"));
    }
    let (max, current) = (ru[at + 2], ru[at + 3]);
    if current >= max {
        return Ok(false);
    }
    ru[at + 3] = current + 1;
    Ok(true)
}

/// The control point named in a BIND request's fully qualified PCID
/// (X'60'): the node that started the session. `ru` is the BIND RU.
pub(crate) fn bind_origin_cp(ru: &[u8]) -> Option<QualifiedName> {
    let at = bind_vector(ru, 0x60).ok()??;
    let vector = &ru[at + 2..at + 2 + usize::from(ru[at + 1])];
    let length = usize::from(*vector.get(8)?);
    let name = vector.get(9..9 + length)?;
    let text = name
        .iter()
        .map(|&byte| ebcdic_name_char(byte))
        .collect::<Option<String>>()?;
    let (netid, name) = text.split_once('.')?;
    QualifiedName::new(netid, name).ok()
}

fn ebcdic_name_char(byte: u8) -> Option<char> {
    Some(match byte {
        0xc1..=0xc9 => (byte - 0xc1 + b'A') as char,
        0xd1..=0xd9 => (byte - 0xd1 + b'J') as char,
        0xe2..=0xe9 => (byte - 0xe2 + b'S') as char,
        0xf0..=0xf9 => (byte - 0xf0 + b'0') as char,
        0x5b => '$',
        0x7b => '#',
        0x7c => '@',
        0x4b => '.',
        _ => return None,
    })
}

/// A cleanup UNBIND (type X'0F') for a session whose other end is gone.
pub(crate) fn cleanup_unbind() -> Vec<u8> {
    vec![0, 0, 0x6b, 0x80, 0x00, 0x32, 0x0f]
}

/// One unit for the carrier to frame and send to the partner.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct PartnerUnit {
    pub(crate) expedited: bool,
    pub(crate) reduced: Vec<u8>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Side {
    Partner,
    Local,
}

#[derive(Default)]
pub(crate) struct Pump {
    pub(crate) to_partner: Vec<PartnerUnit>,
    /// The circuit closed or was reset during this pump.
    pub(crate) closed: bool,
}

pub(crate) struct RelayedSession {
    port: Box<dyn SessionCircuit>,
    partner_initiated: bool,
    pacing: PacingRelay,
    to_hub: VecDeque<wire::SessionEvent>,
    to_hub_bytes: usize,
    opened: bool,
    bind_seen: bool,
    bound: bool,
    /// A BIND response, positive or negative, reached the partner.
    bind_answered: bool,
    unbind_from: Option<Side>,
    unbind_done: bool,
    closed: bool,
    bind_request: Option<Vec<u8>>,
}

/// Bound on events queued toward a circuit before its credit arrives.
const MAX_TO_HUB_BYTES: usize = 256 * 1024;

impl RelayedSession {
    /// A session the partner started with `bind` (reduced). The circuit
    /// may still be opening; the BIND waits for it.
    pub(crate) fn partner(
        port: impl SessionCircuit + 'static,
        carrier: CarrierPacing,
        bind: &[u8],
    ) -> io::Result<Self> {
        if classify(bind) != UnitKind::BindRequest {
            return Err(invalid("partner session must start with BIND"));
        }
        let mut session = Self::new(Box::new(port), carrier, true);
        session.pacing.observe_bind_request(&bind[5..], true);
        session.bind_seen = true;
        session.bind_request = Some(bind.to_vec());
        session.queue(wire::session_event::Event::BindRequest(bind.to_vec()))?;
        Ok(session)
    }

    /// A session the concentrator starts through an accepted IncomingOpen.
    /// Its first event must be `bind_request`.
    pub(crate) fn local(port: impl SessionCircuit + 'static, carrier: CarrierPacing) -> Self {
        Self::new(Box::new(port), carrier, false)
    }

    fn new(port: Box<dyn SessionCircuit>, carrier: CarrierPacing, partner_initiated: bool) -> Self {
        Self {
            port,
            partner_initiated,
            pacing: PacingRelay::new(carrier),
            to_hub: VecDeque::new(),
            to_hub_bytes: 0,
            opened: false,
            bind_seen: false,
            bound: false,
            bind_answered: false,
            unbind_from: None,
            unbind_done: false,
            closed: false,
            bind_request: None,
        }
    }

    pub(crate) fn is_closed(&self) -> bool {
        self.closed
    }

    /// The BIND (reduced) that started this session, from the partner or
    /// the concentrator.
    pub(crate) fn bind_request(&self) -> Option<&[u8]> {
        self.bind_request.as_deref()
    }

    /// A partner BIND whose circuit ended before any BIND response reached
    /// the partner, whether or not the circuit had opened: the partner still
    /// waits for its BIND response.
    pub(crate) fn closed_before_bind_response(&self) -> bool {
        self.closed && self.partner_initiated && !self.bind_answered
    }

    /// The circuit ended while the partner still holds a bound session.
    pub(crate) fn lost_while_bound(&self) -> bool {
        self.closed && self.bound && !self.unbind_done
    }

    fn queue(&mut self, event: wire::session_event::Event) -> io::Result<()> {
        let size = match &event {
            wire::session_event::Event::BindRequest(unit)
            | wire::session_event::Event::Unbind(unit) => unit.len(),
            wire::session_event::Event::BindResult(result) => result.reduced_unit.len(),
            wire::session_event::Event::Information(info) => info.reduced_unit.len(),
            wire::session_event::Event::PacingCredit(_) => 8,
        };
        if self.to_hub_bytes + size > MAX_TO_HUB_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "session circuit backlog exceeded",
            ));
        }
        self.to_hub_bytes += size;
        self.to_hub
            .push_back(wire::SessionEvent { event: Some(event) });
        Ok(())
    }

    /// Bytes queued toward the circuit and not yet sent; carriers stop
    /// reading the partner above a bound.
    pub(crate) fn backlog_bytes(&self) -> usize {
        self.to_hub_bytes
    }

    /// Accept one complete unit from the partner. Returns units to send
    /// back to the partner at once (an adaptive pacing reset
    /// acknowledgement).
    pub(crate) fn accept_partner_unit(
        &mut self,
        expedited: bool,
        reduced: &[u8],
    ) -> io::Result<Vec<PartnerUnit>> {
        if reduced.len() < 5 {
            return Err(invalid("partner unit shorter than SNF and RH"));
        }
        use wire::session_event::Event;
        match classify(reduced) {
            UnitKind::BindRequest => {
                return Err(invalid("second BIND on a relayed session"));
            }
            UnitKind::BindResponse { positive } => {
                if self.partner_initiated || self.bound {
                    return Err(invalid("unexpected BIND response from partner"));
                }
                if positive {
                    self.pacing.observe_bind_response(&reduced[5..]);
                    self.bound = true;
                }
                self.queue(Event::BindResult(wire::SessionBindResult {
                    accepted: positive,
                    reduced_unit: reduced.to_vec(),
                }))?;
                return Ok(Vec::new());
            }
            UnitKind::UnbindRequest => {
                self.unbind_from.get_or_insert(Side::Partner);
                self.queue(Event::Unbind(reduced.to_vec()))?;
                return Ok(Vec::new());
            }
            UnitKind::UnbindResponse => {
                if self.unbind_from == Some(Side::Local) {
                    self.unbind_done = true;
                }
                self.queue(Event::Unbind(reduced.to_vec()))?;
                return Ok(Vec::new());
            }
            UnitKind::Other => {}
        }
        match self.pacing.from_partner(reduced) {
            FromPartner::Forward => self.queue(Event::Information(wire::SessionInformation {
                expedited,
                reduced_unit: reduced.to_vec(),
            }))?,
            FromPartner::Credit => self.queue(Event::PacingCredit(wire::SessionPacingCredit {
                normal: 1,
                expedited: 0,
            }))?,
            FromPartner::Reply(unit) => {
                return Ok(vec![PartnerUnit {
                    expedited: true,
                    reduced: unit,
                }])
            }
            FromPartner::Drop => {}
        }
        Ok(Vec::new())
    }

    /// Flush queued events to the circuit and take up to a bounded number
    /// of events from it. `accept` is false while the carrier cannot take
    /// more units for the partner; control (close) is still processed.
    pub(crate) fn pump(&mut self, accept: bool) -> io::Result<Pump> {
        let mut out = Pump::default();
        if self.closed {
            out.closed = true;
            return Ok(out);
        }
        self.flush()?;
        if !accept {
            if self.port.poll_control()? {
                self.mark_closed(&mut out);
            }
            return Ok(out);
        }
        for _ in 0..MAX_EVENTS_PER_PUMP {
            match self.port.poll()? {
                None => break,
                Some(SessionWsUpdate::Opened) => {
                    self.opened = true;
                    self.flush()?;
                }
                Some(SessionWsUpdate::Closed) => {
                    self.mark_closed(&mut out);
                    break;
                }
                Some(SessionWsUpdate::Event(event)) => {
                    self.opened = true;
                    let charged = !matches!(
                        event.event,
                        Some(wire::session_event::Event::PacingCredit(_))
                    );
                    self.hub_event(event, &mut out)?;
                    if charged {
                        self.port.complete_received(1)?;
                    }
                }
            }
        }
        self.flush()?;
        let _ = self.port.take_completed_send_count();
        Ok(out)
    }

    fn mark_closed(&mut self, out: &mut Pump) {
        self.closed = true;
        out.closed = true;
        self.to_hub.clear();
        self.to_hub_bytes = 0;
    }

    fn flush(&mut self) -> io::Result<()> {
        while let Some(event) = self.to_hub.front() {
            if !self.port.send(event.clone())? {
                break;
            }
            self.opened = true;
            let event = self.to_hub.pop_front().unwrap();
            self.to_hub_bytes = self.to_hub_bytes.saturating_sub(event_size(&event));
        }
        Ok(())
    }

    fn hub_event(&mut self, event: wire::SessionEvent, out: &mut Pump) -> io::Result<()> {
        use wire::session_event::Event;
        let expedited_unit = |reduced: Vec<u8>| PartnerUnit {
            expedited: true,
            reduced,
        };
        match event.event.ok_or_else(|| invalid("empty session event"))? {
            Event::BindRequest(unit) => {
                if self.partner_initiated
                    || self.bind_seen
                    || classify(&unit) != UnitKind::BindRequest
                {
                    return Err(invalid("unexpected bind_request from the concentrator"));
                }
                self.bind_seen = true;
                self.pacing.observe_bind_request(&unit[5..], false);
                self.bind_request = Some(unit.clone());
                out.to_partner.push(expedited_unit(unit));
            }
            Event::BindResult(result) => {
                let kind = classify(&result.reduced_unit);
                if !self.partner_initiated
                    || self.bind_answered
                    || kind
                        != (UnitKind::BindResponse {
                            positive: result.accepted,
                        })
                {
                    return Err(invalid("unexpected bind_result from the concentrator"));
                }
                if result.accepted {
                    self.pacing.observe_bind_response(&result.reduced_unit[5..]);
                    self.bound = true;
                }
                self.bind_answered = true;
                out.to_partner.push(expedited_unit(result.reduced_unit));
            }
            Event::Unbind(unit) => {
                match classify(&unit) {
                    UnitKind::UnbindRequest => {
                        self.unbind_from.get_or_insert(Side::Local);
                    }
                    UnitKind::UnbindResponse => {
                        if self.unbind_from == Some(Side::Partner) {
                            self.unbind_done = true;
                        }
                    }
                    _ => return Err(invalid("unbind event is not an UNBIND")),
                }
                out.to_partner.push(expedited_unit(unit));
            }
            Event::Information(info) => {
                if info.reduced_unit.len() < 5 || !self.bind_seen {
                    return Err(invalid("invalid information event"));
                }
                let translated = self.pacing.to_partner(&info.reduced_unit);
                out.to_partner.push(PartnerUnit {
                    expedited: info.expedited,
                    reduced: translated.reduced,
                });
                if translated.credit_local {
                    self.queue(Event::PacingCredit(wire::SessionPacingCredit {
                        normal: 1,
                        expedited: 0,
                    }))?;
                }
            }
            Event::PacingCredit(credit) => {
                for _ in 0..credit.normal.min(64) {
                    if let Some(unit) = self.pacing.grant_partner() {
                        out.to_partner.push(PartnerUnit {
                            expedited: false,
                            reduced: unit,
                        });
                    }
                }
            }
        }
        Ok(())
    }

    /// Close the circuit (CircuitClose). The carrier decides what the
    /// partner sees.
    pub(crate) fn close(&mut self) -> io::Result<()> {
        if !self.closed {
            self.closed = true;
            self.to_hub.clear();
            self.to_hub_bytes = 0;
            self.port.close()?;
        }
        Ok(())
    }
}

fn event_size(event: &wire::SessionEvent) -> usize {
    use wire::session_event::Event;
    match event.event.as_ref() {
        Some(Event::BindRequest(unit) | Event::Unbind(unit)) => unit.len(),
        Some(Event::BindResult(result)) => result.reduced_unit.len(),
        Some(Event::Information(info)) => info.reduced_unit.len(),
        Some(Event::PacingCredit(_)) => 8,
        None => 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn route_selection_advances_one_hop_toward_the_guest() {
        // V5R4 SOLNET.S1054504 -> SOLNET.S1044444 SNASVCMG BIND through
        // SNUSNU.SVC, as relayed at 10:57:29 on 2026-12-15: RSCV max 2,
        // current 1. The V4R4 guest unbound it with sense X'8004'.
        const RU: [&str; 6] = [
            "31001307b0b05133078786868707060200000000000000944340000fe2d6d3d5",
            "c5e34be2f1f0f5f4f5f0f431000902e2d5c1e2e5c3d4c70903015a9a19f59700",
            "001004e2d6d3d5c5e34be2f1f0f5f4f5f0f40a1300b05a9a19f5970000000fe2",
            "d6d3d5c5e34be2f1f0f4f4f4f4f46018d35b3e4ae1963b2e0fe2d6d3d5c5e34b",
            "d7d9e3c7e4c5e2e32c0a04087bc3d6d5d5c5c3e32b29020111460f80010ae2d5",
            "e4e2d5e44be2e5c32116461480010fe2d6d3d5c5e34be2f1f0f4f4f4f4f400",
        ];
        let ru = RU.concat();
        let mut bind = vec![0, 0, 0x6b, 0x80, 0];
        bind.extend(
            (0..ru.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&ru[i..i + 2], 16).unwrap()),
        );
        let at = bind
            .windows(4)
            .position(|w| w == [0x2b, 0x29, 2, 1])
            .unwrap();
        let before = bind.clone();
        assert!(advance_route_selection(&mut bind).unwrap());
        assert_eq!(bind[at + 3], 2);
        bind[at + 3] = 1;
        assert_eq!(bind, before);
        bind[at + 3] = 2;
        assert!(!advance_route_selection(&mut bind).unwrap());
        // No vector: unchanged.
        let mut plain = before[..at].to_vec();
        assert!(advance_route_selection(&mut plain).unwrap());
        assert_eq!(plain, before[..at]);
        // Its FQPCID names the V5R4 CP, not the PLU's location name.
        assert_eq!(
            bind_origin_cp(&before[5..]),
            Some(QualifiedName::new("SOLNET", "PRTGUEST").unwrap())
        );
    }

    #[test]
    fn classifies_session_control_by_request_code() {
        assert_eq!(
            classify(&[0, 0, 0x6b, 0x80, 0, 0x31, 0]),
            UnitKind::BindRequest
        );
        assert_eq!(
            classify(&[0, 0, 0xeb, 0x80, 0, 0x31]),
            UnitKind::BindResponse { positive: true }
        );
        assert_eq!(
            classify(&[0, 0, 0xef, 0x90, 0, 8, 1, 0, 0, 0x31]),
            UnitKind::BindResponse { positive: false }
        );
        assert_eq!(
            classify(&[0, 0, 0x6b, 0x80, 0, 0x32, 1]),
            UnitKind::UnbindRequest
        );
        assert_eq!(
            classify(&[0, 0, 0xeb, 0x80, 0, 0x32]),
            UnitKind::UnbindResponse
        );
        // IBM i's negative UNBIND response carries no SDI bit.
        assert_eq!(
            classify(&[0, 0, 0xeb, 0x90, 0, 0x10, 2, 0, 0, 0x32]),
            UnitKind::UnbindResponse
        );
        assert_eq!(classify(&[0, 1, 0x03, 0x91, 0, 1]), UnitKind::Other);
        assert_eq!(classify(&[0, 0, 0x83, 0x01, 0]), UnitKind::Other);
    }

    #[test]
    fn negative_response_keeps_snf_and_request_code() {
        assert_eq!(
            negative_response(&[0, 1, 0x6b, 0x80, 0, 0x31, 0], SENSE_RESOURCE_UNAVAILABLE),
            vec![0, 1, 0xef, 0x90, 0, 8, 1, 0, 0, 0x31]
        );
    }
}
