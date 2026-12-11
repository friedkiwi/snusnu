//! Session-level pacing at a carrier adapter that relays complete LU-LU
//! sessions to the concentrator (SessionV1).
//!
//! The concentrator end of a relayed session grants pacing windows itself:
//! it sees every unit's RH as the partner sent it, pacing indicator
//! included, and answers with one `pacing_credit` per pacing response it
//! grants. The adapter translates between that contract and its carrier:
//!
//! * Session pacing (native FID2 over LLC, HPR FID5): the carrier's pacing
//!   *is* the session's pacing. Each isolated pacing response from the
//!   partner (a fixed IPR, or a solicited adaptive IPM) becomes one credit;
//!   each credit from the concentrator becomes one IPR, or a solicited IPM
//!   carrying the negotiated window when the BIND exchange selected adaptive
//!   pacing for that direction. A pacing response the partner piggybacks on
//!   a normal response stays in that response's RH.
//! * Transport pacing (TCP62): the transport has no session pacing. The
//!   pacing indicator of a concentrator request is cleared toward the
//!   carrier and answered with a credit at once; credits from the
//!   concentrator are consumed here.
//!
//! A credit always counts pacing responses (`normal: 1` per response), never
//! a window. The contract is the `SessionPacingCredit` comment in
//! proto/snusnu_ws_v1.proto; the shared vectors in docs/test-vectors
//! (session_v1_*.txt) are checked here and by the concentrator's tests.
//! Hop-local EE pacing keeps the same contract toward the circuit
//! (`HprSessionAdapter::keep_pacing_indicator`).
//!
//! IPM layout: IBM *SNA Formats* GA27-3136, "Isolated Pacing Message": RH
//! X'830100' and a three-byte RU, byte 0 bits 0-1 the type (00 solicited,
//! 01 unsolicited, 10 reset acknowledgement), bytes 1-2 bit 0 the reset
//! window indicator and bits 1-15 the next window size. BIND bytes 8, 9, 12
//! and 13 carry the secondary send and receive and primary send and receive
//! windows in bits 2-7; byte 9 bit 0 is the adaptive pacing indicator.

/// RH byte 1 pacing indicator.
pub const PACING_INDICATOR: u8 = 0x01;
/// RH of every isolated pacing response, fixed or adaptive.
pub const ISOLATED_PACING_RH: [u8; 3] = [0x83, 0x01, 0x00];

const IPM_SOLICITED: u8 = 0x00;
const IPM_UNSOLICITED: u8 = 0x40;
const IPM_RESET_ACK: u8 = 0x80;
const IPM_TYPE_MASK: u8 = 0xc0;
const BIND_ADAPTIVE: u8 = 0x80;
const BIND_WINDOW: u8 = 0x3f;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PacingMode {
    /// Window zero, fixed pacing: the direction is not paced.
    Off,
    Fixed,
    Adaptive,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DirectionPacing {
    pub mode: PacingMode,
    pub window: u16,
}

/// The two directions of one session seen from a relay: `inbound` flows
/// from the carrier partner to the concentrator, `outbound` the other way.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NegotiatedPacing {
    pub inbound: DirectionPacing,
    pub outbound: DirectionPacing,
}

/// Pacing negotiated by a BIND request and its positive response. Returns
/// `None` for RUs too short to carry the pacing bytes.
pub fn negotiate(
    request_ru: &[u8],
    response_ru: &[u8],
    partner_is_primary: bool,
) -> Option<NegotiatedPacing> {
    if request_ru.len() < 14
        || response_ru.len() < 14
        || request_ru[0] != 0x31
        || response_ru[0] != 0x31
    {
        return None;
    }
    let adaptive = request_ru[9] & BIND_ADAPTIVE != 0 && response_ru[9] & BIND_ADAPTIVE != 0;
    let direction = |window: u8| {
        let window = u16::from(window & BIND_WINDOW);
        DirectionPacing {
            mode: if adaptive {
                PacingMode::Adaptive
            } else if window == 0 {
                PacingMode::Off
            } else {
                PacingMode::Fixed
            },
            window,
        }
    };
    // One-stage pacing: a sender's window equals its partner's receive
    // window; the response's send windows are the negotiated values.
    let to_secondary = direction(response_ru[12]);
    let to_primary = direction(response_ru[8]);
    Some(if partner_is_primary {
        NegotiatedPacing {
            inbound: to_secondary,
            outbound: to_primary,
        }
    } else {
        NegotiatedPacing {
            inbound: to_primary,
            outbound: to_secondary,
        }
    })
}

/// One isolated pacing response, classified by its RU.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum IsolatedPacing {
    /// Fixed pacing response (no RU).
    Ipr,
    Solicited {
        next_window: u16,
    },
    Unsolicited {
        next_window: u16,
    },
    ResetAcknowledgement,
}

/// Classify a reduced unit (SNF(2), RH(3), RU) as an isolated pacing
/// response. Other units, including a normal response with a piggybacked
/// pacing indicator, return `None`.
pub fn isolated_pacing(reduced: &[u8]) -> Option<IsolatedPacing> {
    if reduced.len() < 5 || reduced[2..5] != ISOLATED_PACING_RH {
        return None;
    }
    let ru = &reduced[5..];
    match ru.len() {
        0 => Some(IsolatedPacing::Ipr),
        3 => {
            let next_window = u16::from_be_bytes([ru[1], ru[2]]) & 0x7fff;
            match ru[0] & IPM_TYPE_MASK {
                IPM_SOLICITED => Some(IsolatedPacing::Solicited { next_window }),
                IPM_UNSOLICITED => Some(IsolatedPacing::Unsolicited { next_window }),
                IPM_RESET_ACK => Some(IsolatedPacing::ResetAcknowledgement),
                _ => None,
            }
        }
        _ => None,
    }
}

/// A fixed isolated pacing response as a reduced unit (SNF zero).
pub fn ipr() -> Vec<u8> {
    vec![0, 0, 0x83, 0x01, 0x00]
}

fn ipm(kind: u8, next_window: u16) -> Vec<u8> {
    let window = (next_window & 0x7fff).to_be_bytes();
    vec![0, 0, 0x83, 0x01, 0x00, kind, window[0], window[1]]
}

fn is_request(reduced: &[u8]) -> bool {
    reduced.len() >= 5 && reduced[2] & 0x80 == 0
}

fn carries_pacing_indicator(reduced: &[u8]) -> bool {
    reduced.len() >= 5 && reduced[3] & PACING_INDICATOR != 0
}

/// How the carrier paces the session hop between the relay and the partner.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CarrierPacing {
    /// The carrier carries session-level pacing end to end (FID2, FID5).
    Session,
    /// The carrier has no session pacing (TCP62).
    Transport,
}

/// What to do with one unit received from the partner.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum FromPartner {
    /// Deliver the unit unchanged to the concentrator.
    Forward,
    /// The unit was an isolated pacing response: send one credit instead.
    Credit,
    /// Answer the partner with this reduced unit (expedited); deliver nothing.
    Reply(Vec<u8>),
    /// Consumed here.
    Drop,
}

/// A concentrator unit translated for the carrier.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ToPartner {
    pub reduced: Vec<u8>,
    /// Send the concentrator one credit once the unit is with the carrier.
    pub credit_local: bool,
}

/// Per-session pacing translation for one relayed session.
#[derive(Clone, Debug)]
pub struct PacingRelay {
    carrier: CarrierPacing,
    partner_is_primary: Option<bool>,
    bind_request: Option<Vec<u8>>,
    negotiated: Option<NegotiatedPacing>,
    /// Partner requests carrying the pacing indicator not yet answered.
    owed_to_partner: u32,
    /// Credits from the concentrator with nothing owed, discarded.
    discarded_credits: u64,
}

impl PacingRelay {
    pub fn new(carrier: CarrierPacing) -> Self {
        Self {
            carrier,
            partner_is_primary: None,
            bind_request: None,
            negotiated: None,
            owed_to_partner: 0,
            discarded_credits: 0,
        }
    }

    pub fn negotiated(&self) -> Option<NegotiatedPacing> {
        self.negotiated
    }

    pub fn owed_to_partner(&self) -> u32 {
        self.owed_to_partner
    }

    pub fn discarded_credits(&self) -> u64 {
        self.discarded_credits
    }

    /// Record a BIND request RU and who sent it.
    pub fn observe_bind_request(&mut self, ru: &[u8], from_partner: bool) {
        self.partner_is_primary = Some(from_partner);
        self.bind_request = Some(ru.to_vec());
        self.negotiated = None;
        self.owed_to_partner = 0;
    }

    /// Record a positive BIND response RU.
    pub fn observe_bind_response(&mut self, ru: &[u8]) {
        if let (Some(request), Some(partner_is_primary)) =
            (self.bind_request.as_ref(), self.partner_is_primary)
        {
            self.negotiated = negotiate(request, ru, partner_is_primary);
        }
    }

    /// Classify one unit received from the partner.
    pub fn from_partner(&mut self, reduced: &[u8]) -> FromPartner {
        if let Some(pacing) = isolated_pacing(reduced) {
            return match (self.carrier, pacing) {
                (CarrierPacing::Transport, _) => FromPartner::Drop,
                (_, IsolatedPacing::Ipr | IsolatedPacing::Solicited { .. }) => FromPartner::Credit,
                // A window reset is acknowledged at once; the concentrator
                // paces with fixed windows and never sees it.
                (_, IsolatedPacing::Unsolicited { next_window }) => {
                    FromPartner::Reply(ipm(IPM_RESET_ACK, next_window))
                }
                (_, IsolatedPacing::ResetAcknowledgement) => FromPartner::Drop,
            };
        }
        if self.carrier == CarrierPacing::Session
            && is_request(reduced)
            && carries_pacing_indicator(reduced)
        {
            self.owed_to_partner = self.owed_to_partner.saturating_add(1);
        }
        FromPartner::Forward
    }

    /// Translate one concentrator unit (not a credit) for the carrier.
    pub fn to_partner(&mut self, reduced: &[u8]) -> ToPartner {
        let mut reduced = reduced.to_vec();
        let mut credit_local = false;
        if self.carrier == CarrierPacing::Transport
            && is_request(&reduced)
            && carries_pacing_indicator(&reduced)
        {
            reduced[3] &= !PACING_INDICATOR;
            credit_local = true;
        }
        ToPartner {
            reduced,
            credit_local,
        }
    }

    /// One pacing response granted by the concentrator: the reduced unit
    /// the partner needs for its oldest paced request.
    ///
    /// A fixed IPR is sent for every grant, owed or not: the native 5494
    /// sends IBM i an IPR after the CNOS reply on its own SNASVCMG session
    /// although that reply carried no pacing indicator, and V5R4 accepts
    /// it. A solicited IPM answers exactly one paced request, so adaptive
    /// grants with nothing owed are discarded.
    pub fn grant_partner(&mut self) -> Option<Vec<u8>> {
        if self.carrier == CarrierPacing::Transport {
            self.discarded_credits = self.discarded_credits.saturating_add(1);
            return None;
        }
        match self.negotiated.map(|pacing| pacing.inbound) {
            Some(DirectionPacing {
                mode: PacingMode::Adaptive,
                window,
            }) => {
                if self.owed_to_partner == 0 {
                    self.discarded_credits = self.discarded_credits.saturating_add(1);
                    return None;
                }
                self.owed_to_partner -= 1;
                Some(ipm(IPM_SOLICITED, window.max(1)))
            }
            _ => {
                self.owed_to_partner = self.owed_to_partner.saturating_sub(1);
                Some(ipr())
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(value: &str) -> Vec<u8> {
        (0..value.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&value[i..i + 2], 16).unwrap())
            .collect()
    }

    // V5R4 SNASVCMG BIND and the 5494 response over LLC (rws testdata).
    const HOST_BIND: &str = "31001307b0b05133078786868707060200000000000000944340000f";
    const CONTROLLER_RESPONSE: &str = "31001307b0b05133070186868107060200000000000000002340000f";

    #[test]
    fn negotiates_fixed_when_the_response_clears_adaptive() {
        let pacing = negotiate(&hex(HOST_BIND), &hex(CONTROLLER_RESPONSE), true).unwrap();
        assert_eq!(
            pacing.inbound,
            DirectionPacing {
                mode: PacingMode::Fixed,
                window: 1
            }
        );
        assert_eq!(
            pacing.outbound,
            DirectionPacing {
                mode: PacingMode::Fixed,
                window: 7
            }
        );
    }

    #[test]
    fn negotiates_adaptive_when_both_sides_set_it() {
        let mut response = hex(CONTROLLER_RESPONSE);
        response[9] = 0x87;
        let pacing = negotiate(&hex(HOST_BIND), &response, false).unwrap();
        assert_eq!(pacing.inbound.mode, PacingMode::Adaptive);
        assert_eq!(pacing.inbound.window, 7);
        assert_eq!(pacing.outbound.window, 1);
    }

    #[test]
    fn classifies_isolated_pacing_responses() {
        assert_eq!(isolated_pacing(&ipr()), Some(IsolatedPacing::Ipr));
        assert_eq!(
            isolated_pacing(&[0, 0, 0x83, 1, 0, 0, 0, 3]),
            Some(IsolatedPacing::Solicited { next_window: 3 })
        );
        assert_eq!(
            isolated_pacing(&[0, 0, 0x83, 1, 0, 0x40, 0, 0]),
            Some(IsolatedPacing::Unsolicited { next_window: 0 })
        );
        assert_eq!(
            isolated_pacing(&[0, 0, 0x83, 1, 0, 0x80, 0, 0]),
            Some(IsolatedPacing::ResetAcknowledgement)
        );
        // A normal response carrying the pacing indicator is not isolated.
        assert_eq!(isolated_pacing(&[0, 7, 0x83, 1, 0, 0x12]), None);
        assert_eq!(isolated_pacing(&[0, 7, 0xeb, 0x81, 0, 0x31]), None);
    }

    #[test]
    fn session_pacing_counts_partner_requests_and_grants_iprs() {
        let mut relay = PacingRelay::new(CarrierPacing::Session);
        relay.observe_bind_request(&hex(HOST_BIND), true);
        relay.observe_bind_response(&hex(CONTROLLER_RESPONSE));
        // Unpaced request, paced request, piggybacked pacing response.
        assert_eq!(
            relay.from_partner(&[0, 1, 0x03, 0x90, 0, 1]),
            FromPartner::Forward
        );
        assert_eq!(
            relay.from_partner(&[0, 2, 0x03, 0x91, 0, 1]),
            FromPartner::Forward
        );
        assert_eq!(
            relay.from_partner(&[0, 3, 0x83, 0x01, 0]),
            FromPartner::Credit
        );
        assert_eq!(
            relay.from_partner(&[0, 4, 0x83, 0x81, 0]),
            FromPartner::Forward
        );
        assert_eq!(relay.owed_to_partner(), 1);
        assert_eq!(relay.grant_partner(), Some(ipr()));
        assert_eq!(relay.owed_to_partner(), 0);
        // An unowed fixed grant is still sent, as the native 5494 does.
        assert_eq!(relay.grant_partner(), Some(ipr()));
        // Concentrator units keep their pacing indicator.
        let paced = [0, 5, 0x03, 0x91, 0, 1];
        assert_eq!(
            relay.to_partner(&paced),
            ToPartner {
                reduced: paced.to_vec(),
                credit_local: false
            }
        );
    }

    #[test]
    fn adaptive_session_pacing_grants_solicited_ipms_and_acknowledges_resets() {
        let mut relay = PacingRelay::new(CarrierPacing::Session);
        let mut response = hex(CONTROLLER_RESPONSE);
        response[9] = 0x87;
        relay.observe_bind_request(&hex(HOST_BIND), true);
        relay.observe_bind_response(&response);
        assert_eq!(
            relay.from_partner(&[0, 1, 0x03, 0x91, 0, 1]),
            FromPartner::Forward
        );
        assert_eq!(relay.grant_partner(), Some(vec![0, 0, 0x83, 1, 0, 0, 0, 1]));
        assert_eq!(relay.grant_partner(), None);
        assert_eq!(relay.discarded_credits(), 1);
        assert_eq!(
            relay.from_partner(&[0, 0, 0x83, 1, 0, 0, 0, 7]),
            FromPartner::Credit
        );
        assert_eq!(
            relay.from_partner(&[0, 0, 0x83, 1, 0, 0x40, 0, 0]),
            FromPartner::Reply(vec![0, 0, 0x83, 1, 0, 0x80, 0, 0])
        );
        assert_eq!(
            relay.from_partner(&[0, 0, 0x83, 1, 0, 0x80, 0, 0]),
            FromPartner::Drop
        );
    }

    #[test]
    fn transport_pacing_clears_indicator_and_credits_locally() {
        let mut relay = PacingRelay::new(CarrierPacing::Transport);
        let translated = relay.to_partner(&[0, 1, 0x03, 0x91, 0, 1]);
        assert_eq!(translated.reduced, vec![0, 1, 0x03, 0x90, 0, 1]);
        assert!(translated.credit_local);
        // Responses keep their bits; no local credit.
        let response = relay.to_partner(&[0, 1, 0x83, 0x01, 0]);
        assert!(!response.credit_local);
        assert_eq!(
            relay.from_partner(&[0, 2, 0x03, 0x91, 0, 1]),
            FromPartner::Forward
        );
        assert_eq!(relay.grant_partner(), None);
        assert_eq!(relay.from_partner(&ipr()), FromPartner::Drop);
    }

    /// SessionV1 vectors shared with the concentrator's tests
    /// (concentrator/internal/server/local_session_vector_test.go): one
    /// circuit event per line, `>` carrier to concentrator, `<` back.
    const VECTORS: [(&str, &str); 2] = [
        (
            "session_v1_llc_aping.txt",
            include_str!("../../../../docs/test-vectors/session_v1_llc_aping.txt"),
        ),
        (
            "session_v1_llc_snasvcmg.txt",
            include_str!("../../../../docs/test-vectors/session_v1_llc_snasvcmg.txt"),
        ),
    ];

    struct VectorEvent {
        inbound: bool,
        kind: String,
        unit: Vec<u8>,
        credits: u32,
    }

    fn vector_events(text: &str) -> Vec<VectorEvent> {
        text.lines()
            .map(str::trim)
            .filter(|line| line.starts_with('>') || line.starts_with('<'))
            .map(|line| {
                let mut fields = line.split_whitespace();
                let inbound = fields.next() == Some(">");
                let kind = fields.next().unwrap().to_owned();
                let arg: String = fields.collect();
                let (unit, credits) = if kind == "pacing_credit" {
                    (Vec::new(), arg.parse().unwrap())
                } else {
                    (hex(&arg), 0)
                };
                VectorEvent {
                    inbound,
                    kind,
                    unit,
                    credits,
                }
            })
            .collect()
    }

    /// The vector's `pacing MODE R S` line: the concentrator's receive and
    /// send directions.
    fn vector_pacing(text: &str) -> (DirectionPacing, DirectionPacing) {
        let line = text
            .lines()
            .find(|line| line.starts_with("pacing "))
            .expect("pacing line");
        let fields: Vec<&str> = line.split_whitespace().collect();
        let mode = match fields[1] {
            "fixed" => PacingMode::Fixed,
            "adaptive" => PacingMode::Adaptive,
            other => panic!("pacing mode {other}"),
        };
        let direction = |window: &str| DirectionPacing {
            mode,
            window: window.parse().unwrap(),
        };
        (direction(fields[2]), direction(fields[3]))
    }

    /// The LLC (and relayed HPR) carrier maps every vector event as the
    /// concentrator expects: partner units cross unchanged, each partner IPR
    /// is one credit, each concentrator credit answers one paced partner
    /// request with one IPR, and each partner IPR answers one paced
    /// concentrator request.
    #[test]
    fn session_carrier_maps_the_shared_session_v1_vectors() {
        for (name, text) in VECTORS {
            let mut relay = PacingRelay::new(CarrierPacing::Session);
            let mut bind_request = None;
            let mut owed_to_concentrator = 0u32;
            for (step, event) in vector_events(text).into_iter().enumerate() {
                let at = format!("{name} event {}", step + 1);
                match (event.inbound, event.kind.as_str()) {
                    (true, "bind_request") => {
                        relay.observe_bind_request(&event.unit[5..], true);
                        bind_request = Some(event.unit[5..].to_vec());
                    }
                    (false, "bind_result") => {
                        relay.observe_bind_response(&event.unit[5..]);
                        let pacing = relay.negotiated().expect(&at);
                        let (receive, send) = vector_pacing(text);
                        assert_eq!((pacing.inbound, pacing.outbound), (receive, send), "{at}");
                        assert!(bind_request.is_some(), "{at}");
                    }
                    (true, "information") => {
                        assert_eq!(
                            relay.from_partner(&event.unit),
                            FromPartner::Forward,
                            "{at}"
                        );
                    }
                    (true, "pacing_credit") => {
                        for _ in 0..event.credits {
                            assert_eq!(relay.from_partner(&ipr()), FromPartner::Credit, "{at}");
                            assert!(owed_to_concentrator > 0, "{at}: IPR nobody asked for");
                            owed_to_concentrator -= 1;
                        }
                    }
                    (false, "information") => {
                        let translated = relay.to_partner(&event.unit);
                        assert_eq!(translated.reduced, event.unit, "{at}");
                        assert!(!translated.credit_local, "{at}");
                        if is_request(&event.unit) && carries_pacing_indicator(&event.unit) {
                            owed_to_concentrator += 1;
                        }
                    }
                    (false, "pacing_credit") => {
                        for _ in 0..event.credits {
                            assert!(relay.owed_to_partner() > 0, "{at}: grant nobody asked for");
                            assert_eq!(relay.grant_partner(), Some(ipr()), "{at}");
                        }
                    }
                    (_, "unbind") => {}
                    (inbound, kind) => panic!("{at}: unexpected {inbound} {kind}"),
                }
            }
            assert_eq!(
                relay.owed_to_partner(),
                0,
                "{name}: paced partner request unanswered"
            );
            assert_eq!(relay.discarded_credits(), 0, "{name}");
        }
    }

    /// Over TCP62 the same concentrator requests lose their indicator and
    /// are credited at once: as many credits as the vector's partner IPRs.
    #[test]
    fn transport_carrier_credits_the_shared_vectors_paced_requests() {
        for (name, text) in VECTORS {
            let mut relay = PacingRelay::new(CarrierPacing::Transport);
            let events = vector_events(text);
            let partner_iprs: u32 = events
                .iter()
                .filter(|event| event.inbound && event.kind == "pacing_credit")
                .map(|event| event.credits)
                .sum();
            let mut local_credits = 0;
            for event in events
                .iter()
                .filter(|event| !event.inbound && event.kind == "information")
            {
                let translated = relay.to_partner(&event.unit);
                assert!(!carries_pacing_indicator(&translated.reduced) || !is_request(&event.unit));
                local_credits += u32::from(translated.credit_local);
            }
            assert_eq!(local_credits, partner_iprs, "{name}");
        }
    }
}
