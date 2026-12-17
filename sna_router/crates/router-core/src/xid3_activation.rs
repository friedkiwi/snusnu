//! Bounded XID3 activation for a locally configured fixed-role ABM link station.
//!
//! IBM SC30-3422-0, chapter 2, permits a fixed primary or secondary to pair
//! with a negotiable or complementary fixed-role station. Each must exchange
//! negotiation-proceeding XID3 with complementary nonnegotiable roles before
//! link activation completes. This engine stops there. The caller remains
//! responsible for LLC command/response framing, retries, and SABME, and must
//! provide a truthful local capability profile rather than copying a peer XID.
//!
//! A station that ends XID3 at a circuit (`for_circuit_peer`) owns no link,
//! so it accepts either link mode and answers in the peer's, accepts a
//! back-level LEN node's XID3 (exchange state 00, which SC30-3422-04,
//! 2.9.5.1, says is read as negotiation-proceeding), and knows a LEN node
//! that sends no CP name by the circuit's authenticated route.

use crate::xid3::{ExchangeState, Role, Xid3, XidError};
use std::{error::Error, fmt};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ActivationError {
    InvalidLocalProfile,
    InvalidPeer(XidError),
    IncompatibleAbm,
    IncompatibleRole,
    /// A circuit peer's XID3 has no CP name but says it supports the
    /// exchange-state indicators, which only a back-level LEN node may omit.
    MissingCpName,
    UnexpectedState,
    UnconfirmedSend,
}

impl fmt::Display for ActivationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "APPN XID activation: {self:?}")
    }
}

impl Error for ActivationError {}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Phase {
    Exchanging,
    ReadyForSabme,
}

pub struct FixedRoleActivation {
    local: Xid3,
    local_role: Role,
    awaiting_send: Option<Xid3>,
    sent_proceeding: bool,
    received_complementary_proceeding: bool,
    peer_name: Option<String>,
    peer_node_id: Option<[u8; 4]>,
    /// The peer said in an XID3 that it is a network node. A local network
    /// node server image (SNUSNU.SVC) then presents an end node image
    /// instead: a network node in another NETID shows a nonnative network
    /// node only an end node image (it is a peripheral border node) and
    /// searches it only for its own NETID, but it serves a nonnative end
    /// node (SV40-0128 3.1.1). Once seen, it holds for the activation.
    peer_network_node: bool,
    /// Whether the end node image may replace the network node server
    /// image at all; off until the concentrator serves network node guests
    /// as their end node client.
    end_node_image: bool,
    /// The CP the circuit's authenticated route names, for a station that
    /// ends XID3 at a circuit; None for a station on its own local link.
    circuit_peer: Option<String>,
    /// The ABM indicator of outgoing XID3s: the local link's mode, or for
    /// a circuit peer the mode of the peer's last XID3.
    link_abm: bool,
    /// Whether the peer's XID3s carry a CP name, once one was seen.
    peer_named: Option<bool>,
    /// Take the role that complements the peer's first fixed-role XID3.
    follow_peer_role: bool,
}

impl FixedRoleActivation {
    pub fn new(local: Xid3) -> Result<Self, ActivationError> {
        let local_role = local
            .role()
            .map_err(|_| ActivationError::InvalidLocalProfile)?;
        if local_role == Role::Negotiable
            || !local.abm_capable()
            || local.exchange_state() != ExchangeState::Prenegotiation
            || local.cp_name().is_err()
            || local.encode().is_err()
        {
            return Err(ActivationError::InvalidLocalProfile);
        }
        Ok(Self {
            local,
            local_role,
            awaiting_send: None,
            sent_proceeding: false,
            received_complementary_proceeding: false,
            peer_name: None,
            peer_node_id: None,
            peer_network_node: false,
            end_node_image: false,
            circuit_peer: None,
            link_abm: true,
            peer_named: None,
            follow_peer_role: false,
        })
    }

    /// An activation for a station that ends XID3 at a circuit rather than
    /// on a link of its own (a virtual CP over the WebSocket). The far
    /// adapter owns the link, its mode and its mode-setting command, so:
    ///
    /// - an XID3 in either link mode is accepted and answered in its mode
    ///   (the ABM bit describes the link, GA27-3136-20, 3.2);
    /// - exchange state 00 is read as negotiation-proceeding
    ///   (SC30-3422-04, 2.9.5.1);
    /// - an XID3 without a CP name is accepted only with exchange state 00,
    ///   as a back-level LEN node sends it, and that node is then
    ///   `adjacent_cp`, the CP the circuit's authenticated route names
    ///   (SC30-3422-04, 2.9.5.4: the node ID then identifies it). The peer
    ///   may not switch between named and nameless XID3s.
    pub fn for_circuit_peer(local: Xid3, adjacent_cp: &str) -> Result<Self, ActivationError> {
        let mut activation = Self::new(local)?;
        activation.circuit_peer = Some(adjacent_cp.to_owned());
        Ok(activation)
    }

    /// Before the peer's first XID3 is accepted, take the role that
    /// complements it when it is fixed and equals the local role, as the
    /// LLC dialer does (`xid3_dial.rs`). A negotiable peer keeps the local
    /// role. Only a null XID or a prenegotiation XID3, whose role is not
    /// inspected (SC30-3422-04, 2.9.5.7.1), can have been sent by then.
    pub fn follow_peer_role(&mut self) {
        self.follow_peer_role = true;
    }

    pub fn phase(&self) -> Phase {
        if self.sent_proceeding && self.received_complementary_proceeding {
            Phase::ReadyForSabme
        } else {
            Phase::Exchanging
        }
    }

    pub fn peer_name(&self) -> Option<&str> {
        self.peer_name.as_deref()
    }

    pub fn peer_node_id(&self) -> Option<[u8; 4]> {
        self.peer_node_id
    }

    pub fn local_role(&self) -> Role {
        self.local_role
    }

    /// Whether the peer said it is a network node.
    pub fn peer_network_node(&self) -> bool {
        self.peer_network_node
    }

    /// Whether this activation presents an end node image in place of the
    /// local network node server image (see peer_network_node).
    pub fn presents_end_node_image(&self) -> bool {
        self.end_node_image && self.peer_network_node && self.local.network_node()
    }

    /// Lets a network node peer turn the local network node server image
    /// into an end node image (see peer_network_node).
    pub fn allow_end_node_image(&mut self) {
        self.end_node_image = true;
    }

    fn outgoing(&self) -> Xid3 {
        let mut outgoing = self.local.clone();
        outgoing.set_abm(self.link_abm);
        if self.presents_end_node_image() {
            outgoing.set_end_node_image();
        }
        outgoing
    }

    /// Respond to a null XID command with a locally owned XID3. Once a peer
    /// XID3 has been seen, retain negotiation-proceeding state. Only the
    /// caller can decide which LLC command/response bit to use.
    pub fn on_null_xid(&mut self) -> Result<Xid3, ActivationError> {
        if self.phase() == Phase::ReadyForSabme {
            return Err(ActivationError::UnexpectedState);
        }
        let mut outgoing = self.outgoing();
        if self.peer_node_id.is_some() {
            outgoing.set_exchange_state(ExchangeState::NegotiationProceeding);
        }
        self.awaiting_send = Some(outgoing.clone());
        Ok(outgoing)
    }

    /// Process the complete I-field from a peer XID3 and prepare the local
    /// response. The local ESI advances to proceeding only after a peer XID3
    /// is seen; the local role remains fixed throughout.
    pub fn on_peer_xid(&mut self, bytes: &[u8]) -> Result<Xid3, ActivationError> {
        let peer = Xid3::decode(bytes).map_err(ActivationError::InvalidPeer)?;
        let circuit = self.circuit_peer.is_some();
        if !circuit && !peer.abm_capable() {
            return Err(ActivationError::IncompatibleAbm);
        }
        let state = match peer.exchange_state() {
            ExchangeState::Unsupported if circuit => ExchangeState::NegotiationProceeding,
            state => state,
        };
        let local_role = match peer.role() {
            Ok(Role::Primary) if self.follow_peer_role && self.peer_node_id.is_none() => {
                Role::Secondary
            }
            Ok(Role::Secondary) if self.follow_peer_role && self.peer_node_id.is_none() => {
                Role::Primary
            }
            _ => self.local_role,
        };
        let expected_peer_role = match local_role {
            Role::Primary => Role::Secondary,
            Role::Secondary => Role::Primary,
            Role::Negotiable => unreachable!("constructor rejects negotiable role"),
        };
        if !matches!(peer.role(), Ok(role) if role == expected_peer_role || role == Role::Negotiable)
        {
            return Err(ActivationError::IncompatibleRole);
        }
        if !matches!(
            state,
            ExchangeState::Prenegotiation | ExchangeState::NegotiationProceeding
        ) {
            return Err(ActivationError::UnexpectedState);
        }
        if self.phase() == Phase::ReadyForSabme
            && (state != ExchangeState::NegotiationProceeding
                || peer.role() != Ok(expected_peer_role))
        {
            return Err(ActivationError::UnexpectedState);
        }
        let named = peer.cp_name().is_ok();
        if circuit && self.peer_named.is_some_and(|before| before != named) {
            return Err(ActivationError::UnexpectedState);
        }
        if let Some(adjacent) = self.circuit_peer.as_ref().filter(|_| !named) {
            if peer.exchange_state() != ExchangeState::Unsupported {
                return Err(ActivationError::MissingCpName);
            }
            if self.peer_node_id.is_some_and(|id| id != peer.node_id()) {
                return Err(ActivationError::UnexpectedState);
            }
            self.peer_name = Some(adjacent.clone());
        }
        if let Ok(name) = peer.cp_name() {
            if name == self.local.cp_name().expect("validated local CP name") {
                return Err(ActivationError::IncompatibleRole);
            }
            if self
                .peer_name
                .as_deref()
                .is_some_and(|previous| previous != name)
            {
                return Err(ActivationError::UnexpectedState);
            }
            self.peer_name = Some(name);
        }
        if local_role != self.local_role {
            self.local.set_role(local_role);
            self.local_role = local_role;
        }
        self.peer_node_id = Some(peer.node_id());
        self.peer_named = Some(named);
        if circuit {
            self.link_abm = peer.abm_capable();
        }
        self.peer_network_node |= peer.sender_network_node();
        if state == ExchangeState::NegotiationProceeding && peer.role() == Ok(expected_peer_role) {
            self.received_complementary_proceeding = true;
        }
        let mut outgoing = self.outgoing();
        outgoing.set_exchange_state(ExchangeState::NegotiationProceeding);
        self.awaiting_send = Some(outgoing.clone());
        Ok(outgoing)
    }

    /// Record that the exact prepared I-field was handed to LLC for sending.
    /// The link is ready for SABME only after this and a complementary peer
    /// proceeding XID3 were both observed.
    pub fn confirm_sent(&mut self, sent: &Xid3) -> Result<Phase, ActivationError> {
        if self.awaiting_send.as_ref() != Some(sent) {
            return Err(ActivationError::UnconfirmedSend);
        }
        self.awaiting_send = None;
        if sent.exchange_state() == ExchangeState::NegotiationProceeding {
            self.sent_proceeding = true;
        }
        Ok(self.phase())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::xid3::ControlVector;

    fn xid(name: &str, role: Role, state: ExchangeState) -> Xid3 {
        let mut fixed = [0u8; 29];
        fixed[2..6].copy_from_slice(if name.ends_with("ROUTER") {
            &[0xff, 0xf1, 0x12, 0x34]
        } else {
            &[0x05, 0x63, 0x39, 0x50]
        });
        fixed[9] = 0x08;
        fixed[19] = 0x40;
        fixed[21..23].copy_from_slice(&1496u16.to_be_bytes());
        fixed[27] = 7;
        let mut xid = Xid3::from_parts(
            fixed,
            vec![ControlVector {
                key: 0x0e,
                data: vec![
                    0xf4, 0xe2, 0xd6, 0xd3, 0xd5, 0xc5, 0xe3, 0x4b, 0xe2, 0xd5, 0xc1, 0xc2,
                ],
            }],
        )
        .unwrap();
        xid.set_cp_name(name).unwrap();
        xid.set_role(role);
        xid.set_exchange_state(state);
        xid
    }

    #[test]
    fn waits_for_both_proceeding_xids_and_primary_peer_role() {
        let local = xid(
            "SOLNET.ROUTER",
            Role::Secondary,
            ExchangeState::Prenegotiation,
        );
        let mut activation = FixedRoleActivation::new(local).unwrap();
        let pre = activation.on_null_xid().unwrap();
        assert_eq!(pre.exchange_state(), ExchangeState::Prenegotiation);
        assert_eq!(activation.confirm_sent(&pre), Ok(Phase::Exchanging));

        let peer_pre = xid(
            "SOLNET.SNAB",
            Role::Negotiable,
            ExchangeState::Prenegotiation,
        );
        let proceeding = activation.on_peer_xid(&peer_pre.encode().unwrap()).unwrap();
        assert_eq!(proceeding.role(), Ok(Role::Secondary));
        assert_eq!(
            proceeding.exchange_state(),
            ExchangeState::NegotiationProceeding
        );
        assert_eq!(activation.confirm_sent(&proceeding), Ok(Phase::Exchanging));
        assert_eq!(
            activation.on_null_xid().unwrap().exchange_state(),
            ExchangeState::NegotiationProceeding
        );

        let peer_proceeding = xid(
            "SOLNET.SNAB",
            Role::Primary,
            ExchangeState::NegotiationProceeding,
        );
        let response = activation
            .on_peer_xid(&peer_proceeding.encode().unwrap())
            .unwrap();
        assert_eq!(activation.phase(), Phase::ReadyForSabme);
        assert_eq!(activation.confirm_sent(&response), Ok(Phase::ReadyForSabme));
        assert_eq!(activation.peer_name(), Some("SOLNET.SNAB"));
    }

    #[test]
    fn rejects_incompatible_peer_and_unconfirmed_sends() {
        let local = xid(
            "SOLNET.ROUTER",
            Role::Secondary,
            ExchangeState::Prenegotiation,
        );
        let mut activation = FixedRoleActivation::new(local.clone()).unwrap();
        assert_eq!(
            activation.confirm_sent(&local),
            Err(ActivationError::UnconfirmedSend)
        );
        let peer_secondary = xid(
            "SOLNET.SNAB",
            Role::Secondary,
            ExchangeState::Prenegotiation,
        );
        assert_eq!(
            activation.on_peer_xid(&peer_secondary.encode().unwrap()),
            Err(ActivationError::IncompatibleRole)
        );
        let mut peer_no_abm = xid("SOLNET.SNAB", Role::Primary, ExchangeState::Prenegotiation);
        peer_no_abm.set_role(Role::Primary);
        let mut wire = peer_no_abm.encode().unwrap();
        wire[19] &= !0x40;
        assert_eq!(
            activation.on_peer_xid(&wire),
            Err(ActivationError::IncompatibleAbm)
        );
    }

    #[test]
    fn fixed_primary_waits_for_peer_secondary_before_sabme() {
        let local = xid(
            "SOLNET.ROUTER",
            Role::Primary,
            ExchangeState::Prenegotiation,
        );
        let mut activation = FixedRoleActivation::new(local).unwrap();
        assert_eq!(activation.local_role(), Role::Primary);
        let peer_pre = xid(
            "SOLNET.SNAA",
            Role::Negotiable,
            ExchangeState::Prenegotiation,
        );
        let outgoing = activation.on_peer_xid(&peer_pre.encode().unwrap()).unwrap();
        assert_eq!(outgoing.role(), Ok(Role::Primary));
        assert_eq!(activation.confirm_sent(&outgoing), Ok(Phase::Exchanging));
        let peer_final = xid(
            "SOLNET.SNAA",
            Role::Secondary,
            ExchangeState::NegotiationProceeding,
        );
        let outgoing = activation
            .on_peer_xid(&peer_final.encode().unwrap())
            .unwrap();
        assert_eq!(activation.confirm_sent(&outgoing), Ok(Phase::ReadyForSabme));
    }

    #[test]
    fn network_node_server_image_turns_end_node_for_a_network_node_peer() {
        let mut local = xid("SNUSNU.SVC", Role::Secondary, ExchangeState::Prenegotiation);
        local.set_network_node();
        let mut activation = FixedRoleActivation::new(local).unwrap();
        activation.allow_end_node_image();
        // An undecided prenegotiation XID3 (bits 9-11 B'000') keeps the
        // network node image.
        let neutral = xid("SOLNET.GUEST", Role::Primary, ExchangeState::Prenegotiation);
        let out = activation.on_peer_xid(&neutral.encode().unwrap()).unwrap();
        assert!(out.network_node());
        assert!(!activation.presents_end_node_image());
        // The peer then says it is a network node and a peripheral border
        // node, as an OS/400 network node does (byte 9 X'F8', byte 10 X'C8').
        let mut nn = xid(
            "SOLNET.GUEST",
            Role::Primary,
            ExchangeState::NegotiationProceeding,
        );
        let mut bytes = nn.encode().unwrap();
        bytes[9] |= 0x70;
        bytes[10] |= 0x08;
        nn = Xid3::decode(&bytes).unwrap();
        assert!(nn.sender_network_node() && nn.peripheral_border_node());
        let out = activation.on_peer_xid(&bytes).unwrap();
        assert!(activation.peer_network_node() && activation.presents_end_node_image());
        assert!(!out.network_node() && !out.sender_network_node());
        assert_eq!(out.encode().unwrap()[9] & 0x70, 0x30);
        assert_eq!(out.exchange_state(), ExchangeState::NegotiationProceeding);
        // A null XID afterwards gets the same end node image.
        let again = activation.on_null_xid().unwrap();
        assert_eq!(again.encode().unwrap()[9] & 0x70, 0x30);
    }

    #[test]
    fn end_node_peer_keeps_the_network_node_server_image() {
        let mut local = xid("SNUSNU.SVC", Role::Secondary, ExchangeState::Prenegotiation);
        local.set_network_node();
        let mut activation = FixedRoleActivation::new(local).unwrap();
        let mut bytes = xid(
            "SOLNET.GUEST",
            Role::Primary,
            ExchangeState::NegotiationProceeding,
        )
        .encode()
        .unwrap();
        bytes[9] |= 0x30;
        activation.allow_end_node_image();
        let out = activation.on_peer_xid(&bytes).unwrap();
        assert!(out.network_node());
        assert!(!activation.peer_network_node());
    }

    #[test]
    fn non_server_image_ignores_a_network_node_peer() {
        let local = xid(
            "QABOB.ROUTER",
            Role::Secondary,
            ExchangeState::Prenegotiation,
        );
        let mut activation = FixedRoleActivation::new(local).unwrap();
        activation.allow_end_node_image();
        let mut bytes = xid(
            "SOLNET.GUEST",
            Role::Primary,
            ExchangeState::NegotiationProceeding,
        )
        .encode()
        .unwrap();
        bytes[9] |= 0x70;
        let out = activation.on_peer_xid(&bytes).unwrap();
        assert!(activation.peer_network_node());
        assert!(!activation.presents_end_node_image());
        assert_eq!(out.encode().unwrap()[9] & 0x70, 0);
    }

    #[test]
    fn end_node_image_stays_off_unless_allowed() {
        let mut local = xid("SNUSNU.SVC", Role::Secondary, ExchangeState::Prenegotiation);
        local.set_network_node();
        let mut activation = FixedRoleActivation::new(local).unwrap();
        let mut bytes = xid(
            "SOLNET.GUEST",
            Role::Primary,
            ExchangeState::NegotiationProceeding,
        )
        .encode()
        .unwrap();
        bytes[9] |= 0x70;
        let out = activation.on_peer_xid(&bytes).unwrap();
        assert!(activation.peer_network_node() && !activation.presents_end_node_image());
        assert!(out.network_node());
    }

    /// A back-level LEN node on an SDLC line in NRM (GA27-3136-20, 3.2):
    /// exchange state 00, byte 19 `flags` (ABM off), max BTU 265, seven
    /// I-frames, no CP name.
    fn len_nrm(flags: u8) -> Vec<u8> {
        let mut x = vec![
            0x32, 0, 0x03, 0xe0, 0x5d, 0x02, 0, 0, 0xa0, 0x80, 0, 0, 0, 0, 0, 0, 0, 0x01, 0x0b,
            flags, 0, 0x01, 0x09, 0, 0, 0, 0, 0x07, 0,
        ];
        x.extend([0x10, 8, 0x00, 0x06, 0x11, 0x04, 0xf1, 0xf2, 0xf3, 0xf4]);
        x[1] = x.len() as u8;
        x
    }

    fn router(role: Role) -> Xid3 {
        xid("QABOB.ROUTER", role, ExchangeState::Prenegotiation)
    }

    #[test]
    fn circuit_peer_completes_with_an_nrm_len_node_and_answers_in_nrm() {
        let mut activation =
            FixedRoleActivation::for_circuit_peer(router(Role::Secondary), "S36NET.S36").unwrap();
        let null = activation.on_null_xid().unwrap();
        assert!(null.abm_capable());
        activation.confirm_sent(&null).unwrap();
        let reply = activation.on_peer_xid(&len_nrm(0x10)).unwrap();
        assert!(!reply.abm_capable());
        assert_eq!(reply.role(), Ok(Role::Secondary));
        assert_eq!(reply.exchange_state(), ExchangeState::NegotiationProceeding);
        assert_eq!(activation.confirm_sent(&reply), Ok(Phase::ReadyForSabme));
        assert_eq!(activation.peer_name(), Some("S36NET.S36"));
        assert_eq!(activation.peer_node_id(), Some([0x03, 0xe0, 0x5d, 0x02]));
    }

    #[test]
    fn circuit_peer_answers_an_abm_peer_in_abm() {
        let mut activation =
            FixedRoleActivation::for_circuit_peer(router(Role::Secondary), "SOLNET.SNAB").unwrap();
        let peer = xid(
            "SOLNET.SNAB",
            Role::Primary,
            ExchangeState::NegotiationProceeding,
        );
        let reply = activation.on_peer_xid(&peer.encode().unwrap()).unwrap();
        assert!(reply.abm_capable());
        assert_eq!(activation.confirm_sent(&reply), Ok(Phase::ReadyForSabme));
    }

    #[test]
    fn local_link_still_refuses_an_nrm_or_state_00_xid3() {
        let mut activation = FixedRoleActivation::new(router(Role::Secondary)).unwrap();
        assert_eq!(
            activation.on_peer_xid(&len_nrm(0x10)),
            Err(ActivationError::IncompatibleAbm)
        );
        let mut abm = len_nrm(0x10);
        abm[19] |= 0x40;
        assert_eq!(
            activation.on_peer_xid(&abm),
            Err(ActivationError::UnexpectedState)
        );
    }

    #[test]
    fn circuit_peer_refuses_a_nameless_xid3_outside_exchange_state_00() {
        let mut activation =
            FixedRoleActivation::for_circuit_peer(router(Role::Secondary), "S36NET.S36").unwrap();
        for state in [0x08, 0x04] {
            let mut x = len_nrm(0x10);
            x[9] |= state;
            assert_eq!(
                activation.on_peer_xid(&x),
                Err(ActivationError::MissingCpName)
            );
        }
        assert_eq!(activation.peer_name(), None);
    }

    #[test]
    fn circuit_peer_may_not_switch_between_named_and_nameless_xid3s() {
        let named = xid(
            "S36NET.S36",
            Role::Negotiable,
            ExchangeState::Prenegotiation,
        );
        let mut activation =
            FixedRoleActivation::for_circuit_peer(router(Role::Secondary), "S36NET.S36").unwrap();
        activation.on_peer_xid(&named.encode().unwrap()).unwrap();
        assert_eq!(
            activation.on_peer_xid(&len_nrm(0x10)),
            Err(ActivationError::UnexpectedState)
        );
        let mut activation =
            FixedRoleActivation::for_circuit_peer(router(Role::Secondary), "S36NET.S36").unwrap();
        activation.on_peer_xid(&len_nrm(0x10)).unwrap();
        assert_eq!(
            activation.on_peer_xid(&named.encode().unwrap()),
            Err(ActivationError::UnexpectedState)
        );
        // A nameless node must keep its node ID.
        let mut other = len_nrm(0x10);
        other[5] = 0x03;
        assert_eq!(
            activation.on_peer_xid(&other),
            Err(ActivationError::UnexpectedState)
        );
    }

    #[test]
    fn role_follows_a_fixed_secondary_peer_only_when_asked() {
        let mut fixed =
            FixedRoleActivation::for_circuit_peer(router(Role::Secondary), "S36NET.S36").unwrap();
        assert_eq!(
            fixed.on_peer_xid(&len_nrm(0x00)),
            Err(ActivationError::IncompatibleRole)
        );

        let mut following =
            FixedRoleActivation::for_circuit_peer(router(Role::Secondary), "S36NET.S36").unwrap();
        following.follow_peer_role();
        let reply = following.on_peer_xid(&len_nrm(0x00)).unwrap();
        assert_eq!(following.local_role(), Role::Primary);
        assert_eq!(reply.role(), Ok(Role::Primary));
        assert_eq!(following.confirm_sent(&reply), Ok(Phase::ReadyForSabme));

        let mut toward_primary =
            FixedRoleActivation::for_circuit_peer(router(Role::Secondary), "S36NET.S36").unwrap();
        toward_primary.follow_peer_role();
        let reply = toward_primary.on_peer_xid(&len_nrm(0x10)).unwrap();
        assert_eq!(toward_primary.local_role(), Role::Secondary);
        assert_eq!(reply.role(), Ok(Role::Secondary));
        assert_eq!(
            toward_primary.confirm_sent(&reply),
            Ok(Phase::ReadyForSabme)
        );

        // The role is chosen once: a later same-role XID3 is refused.
        let mut named_later =
            FixedRoleActivation::for_circuit_peer(router(Role::Primary), "S36NET.S36").unwrap();
        named_later.follow_peer_role();
        named_later.on_peer_xid(&len_nrm(0x00)).unwrap();
        assert_eq!(named_later.local_role(), Role::Primary);
        assert_eq!(
            named_later.on_peer_xid(&len_nrm(0x10)),
            Err(ActivationError::IncompatibleRole)
        );
    }
}
