//! Virtual APPN Type 1 endpoint for a WebSocket native circuit.
//!
//! The remote LLC port owns Ethernet, LLC2, SABME and retransmission. This
//! endpoint owns its configured CP identity and initiates the XID3 exchange
//! with a fixed role: secondary toward an answering V4 primary, or primary
//! when it stands in for a guest that is primary on its own LLC link (the
//! MPTN session relay toward the secondary concentrator QA probe). It cannot
//! mark a circuit ready until the remote port reports LinkReady.
//!
//! It owns no link, so the far adapter's link mode is accepted either way
//! and answered in kind, and a back-level LEN node that names no CP is the
//! CP the circuit's authenticated route names
//! (`FixedRoleActivation::for_circuit_peer`).

use crate::native_type1::{NativeType1, OutboundType1};
use router_core::{
    xid3::{Role, Xid3},
    xid3_activation::Phase,
};
use std::io;

pub(crate) struct VirtualNativeCp {
    type1: NativeType1,
    #[allow(dead_code)] // Inspectable identity in the virtual-CP tests.
    local_cp: String,
    expected_peer_cp: String,
    pending: Option<OutboundType1>,
    link_ready: bool,
}

impl VirtualNativeCp {
    /// `local_xid` is a locally constructed capability profile. In particular,
    /// its node ID and control vectors must describe this router, not a copy
    /// of a captured OS/400 peer. The role must be fixed: with a secondary
    /// XID the passive V4 LLC station becomes primary, and with a primary
    /// XID the answering peer must be secondary.
    pub(crate) fn new(local_xid: Xid3, local_cp: &str, expected_peer_cp: &str) -> io::Result<Self> {
        if local_cp == expected_peer_cp
            || local_xid.cp_name().ok().as_deref() != Some(local_cp)
            || !matches!(local_xid.role(), Ok(Role::Secondary | Role::Primary))
        {
            return Err(invalid(
                "virtual CP requires its own fixed-role XID3 identity",
            ));
        }
        Ok(Self {
            type1: NativeType1::for_circuit_peer(local_xid, expected_peer_cp)?,
            local_cp: local_cp.to_owned(),
            expected_peer_cp: expected_peer_cp.to_owned(),
            pending: None,
            link_ready: false,
        })
    }

    /// Take the role that complements the peer's first fixed-role XID3
    /// instead of the configured one (see `FixedRoleActivation`).
    pub(crate) fn follow_peer_role(&mut self) {
        self.type1.follow_peer_role();
    }

    #[cfg(test)]
    pub(crate) fn local_role(&self) -> Role {
        self.type1.local_role()
    }

    #[cfg(test)]
    pub(crate) fn local_cp(&self) -> &str {
        &self.local_cp
    }

    #[cfg(test)]
    pub(crate) fn peer_cp(&self) -> Option<&str> {
        self.type1.peer_name()
    }

    /// Both proceeding XID3s were exchanged and no Type1 send is pending.
    pub(crate) fn xid_ready(&self) -> bool {
        self.pending.is_none() && self.type1.phase() == Phase::ReadyForSabme
    }

    /// Queue the first null XID command. This also gives a WebSocket route
    /// port an outbound Type1 event with which to open its circuit. Commit it
    /// only after the route port has accepted the event.
    pub(crate) fn prepare_active_null_xid(&mut self) -> io::Result<Vec<u8>> {
        if self.pending.is_some() {
            return Err(invalid("virtual CP has an unconfirmed Type1 command"));
        }
        let outbound = self.type1.prepare_active_null_xid()?;
        let pdu = outbound.pdu.clone();
        self.pending = Some(outbound);
        Ok(pdu)
    }

    /// Feed one decoded WebSocket Type1 LLC PDU. The caller must send the
    /// returned bytes before calling `confirm_sent`; a failed send leaves the
    /// circuit blocked and must cause a reset rather than premature readiness.
    pub(crate) fn receive_type1(&mut self, pdu: &[u8]) -> io::Result<Option<Vec<u8>>> {
        if self.pending.is_some() {
            return Err(invalid("virtual CP has an unconfirmed Type1 response"));
        }
        if self.link_ready {
            return Err(invalid("Type1 received after virtual link readiness"));
        }
        let outbound = self.type1.on_pdu(pdu)?;
        if self
            .type1
            .peer_name()
            .is_some_and(|name| name != self.expected_peer_cp)
        {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "virtual CP expected peer {}, got {}",
                    self.expected_peer_cp,
                    self.type1.peer_name().unwrap_or_default()
                ),
            ));
        }
        if let Some(outbound) = outbound {
            let pdu = outbound.pdu.clone();
            self.pending = Some(outbound);
            Ok(Some(pdu))
        } else {
            Ok(None)
        }
    }

    pub(crate) fn confirm_sent(&mut self, pdu: &[u8]) -> io::Result<()> {
        let outbound = self
            .pending
            .as_ref()
            .ok_or_else(|| invalid("virtual CP has no prepared Type1 response"))?;
        if outbound.pdu != pdu {
            return Err(invalid(
                "virtual CP Type1 send differs from prepared response",
            ));
        }
        self.type1.confirm_sent(outbound)?;
        self.pending = None;
        Ok(())
    }

    /// LinkReady is the remote LLC port's report that SABME/UA completed.
    pub(crate) fn receive_link_ready(&mut self) -> io::Result<()> {
        if self.pending.is_some()
            || self.type1.phase() != Phase::ReadyForSabme
            || self.type1.peer_name() != Some(self.expected_peer_cp.as_str())
        {
            return Err(invalid("LinkReady before verified XID3 activation"));
        }
        self.link_ready = true;
        Ok(())
    }

    pub(crate) fn ready(&self) -> bool {
        self.link_ready
    }
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

#[cfg(test)]
mod tests {
    use super::*;
    use router_core::xid3::{ControlVector, ExchangeState};

    fn xid(name: &str, role: Role, node_id: [u8; 4]) -> Xid3 {
        let mut fixed = [0u8; 29];
        fixed[2..6].copy_from_slice(&node_id);
        fixed[9] = 0x08;
        fixed[19] = 0x40;
        fixed[21..23].copy_from_slice(&1496u16.to_be_bytes());
        fixed[27] = 7;
        let mut xid = Xid3::from_parts(
            fixed,
            vec![ControlVector {
                key: 0x0e,
                data: vec![
                    0xf4, 0xd8, 0xc1, 0xc1, 0xd3, 0xc9, 0xc3, 0xc5, 0x4b, 0xe2, 0xd5, 0xc1, 0xc1,
                ],
            }],
        )
        .unwrap();
        xid.set_cp_name(name).unwrap();
        xid.set_role(role);
        xid.set_exchange_state(ExchangeState::Prenegotiation);
        xid
    }

    #[test]
    fn active_virtual_secondary_activates_with_passive_v4_primary_and_link_ready() {
        let mut virtual_cp = VirtualNativeCp::new(
            xid("QABOB.SNAB", Role::Secondary, [0xff, 0xf1, 0x12, 0x34]),
            "QABOB.SNAB",
            "QAALICE.SNAA",
        )
        .unwrap();
        let mut llc =
            NativeType1::new(xid("QAALICE.SNAA", Role::Primary, [0x05, 0x63, 0x39, 0x50])).unwrap();
        let mut next = virtual_cp.prepare_active_null_xid().unwrap();
        assert_eq!(next, [4, 4, 0xbf]);
        assert!(virtual_cp.prepare_active_null_xid().is_err());
        virtual_cp.confirm_sent(&next).unwrap();
        for _ in 0..8 {
            let reply = llc.on_pdu(&next).unwrap().unwrap();
            llc.confirm_sent(&reply).unwrap();
            let response = virtual_cp.receive_type1(&reply.pdu).unwrap().unwrap();
            assert!(!virtual_cp.ready());
            assert!(virtual_cp.receive_type1(&reply.pdu).is_err());
            virtual_cp.confirm_sent(&response).unwrap();
            next = response;
            if llc.phase() == Phase::ReadyForSabme
                && virtual_cp.type1.phase() == Phase::ReadyForSabme
            {
                break;
            }
        }
        assert_eq!(llc.phase(), Phase::ReadyForSabme);
        assert_eq!(virtual_cp.peer_cp(), Some("QAALICE.SNAA"));
        assert_eq!(virtual_cp.local_cp(), "QABOB.SNAB");
        assert!(!virtual_cp.ready());
        virtual_cp.receive_link_ready().unwrap();
        assert!(virtual_cp.ready());
    }

    #[test]
    fn active_virtual_primary_activates_with_passive_secondary_probe() {
        let mut virtual_cp = VirtualNativeCp::new(
            xid("SOLNET.PRTGUEST", Role::Primary, [0x05, 0xd0, 0, 1]),
            "SOLNET.PRTGUEST",
            "SNUSNU.SVC",
        )
        .unwrap();
        let mut probe =
            NativeType1::new(xid("SNUSNU.SVC", Role::Secondary, [0xff, 0xf1, 0x23, 0x46])).unwrap();
        let mut next = virtual_cp.prepare_active_null_xid().unwrap();
        virtual_cp.confirm_sent(&next).unwrap();
        for _ in 0..8 {
            let reply = probe.on_pdu(&next).unwrap().unwrap();
            probe.confirm_sent(&reply).unwrap();
            let Some(response) = virtual_cp.receive_type1(&reply.pdu).unwrap() else {
                break;
            };
            virtual_cp.confirm_sent(&response).unwrap();
            next = response;
            if probe.phase() == Phase::ReadyForSabme
                && virtual_cp.type1.phase() == Phase::ReadyForSabme
            {
                break;
            }
        }
        assert_eq!(virtual_cp.type1.local_role(), Role::Primary);
        assert_eq!(probe.phase(), Phase::ReadyForSabme);
        assert!(virtual_cp.xid_ready());
        virtual_cp.receive_link_ready().unwrap();
        assert!(virtual_cp.ready());
        assert!(VirtualNativeCp::new(
            xid("SOLNET.PRTGUEST", Role::Negotiable, [0x05, 0xd0, 0, 1]),
            "SOLNET.PRTGUEST",
            "SNUSNU.SVC",
        )
        .is_err());
    }

    #[test]
    fn virtual_primary_completes_against_captured_production_5494_xid() {
        fn hex(value: &str) -> Vec<u8> {
            (0..value.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&value[i..i + 2], 16).unwrap())
                .collect()
        }
        // `rws.XID` replies of the production printer service (secondary,
        // SNUSNU.SVC, 5494 product set ID), captured live on 2026-11-30.
        let null_reply = hex("0405bf3249fff123460000b08800000000000001010b400005d80000000001000e0bf4e2d5e4e2d5e44be2e5c30e04f7e2e5c3101700161101130012f5f4f9f4f0f0f2f0f0f0f0f0f0f0f0f1");
        let xid_reply = hex("0405bf3249fff123460000b08400000000000001010b400005d80000000001000e0bf4e2d5e4e2d5e44be2e5c30e04f7e2e5c3101700161101130012f5f4f9f4f0f0f2f0f0f0f0f0f0f0f0f1");
        let mut virtual_cp = VirtualNativeCp::new(
            xid("SOLNET.PRTGUEST", Role::Primary, [0x05, 0xd0, 0, 1]),
            "SOLNET.PRTGUEST",
            "SNUSNU.SVC",
        )
        .unwrap();
        let null = virtual_cp.prepare_active_null_xid().unwrap();
        virtual_cp.confirm_sent(&null).unwrap();
        let first = virtual_cp.receive_type1(&null_reply).unwrap().unwrap();
        assert_eq!(first[..3], [4, 4, 0xbf]);
        virtual_cp.confirm_sent(&first).unwrap();
        assert!(!virtual_cp.xid_ready());
        assert!(virtual_cp.receive_link_ready().is_err());
        let second = virtual_cp.receive_type1(&xid_reply).unwrap().unwrap();
        virtual_cp.confirm_sent(&second).unwrap();
        // The service sends no LinkReady: the relay reports its own now.
        assert!(virtual_cp.xid_ready());
        assert_eq!(virtual_cp.peer_cp(), Some("SNUSNU.SVC"));
        virtual_cp.receive_link_ready().unwrap();
        assert!(virtual_cp.ready());
    }

    #[test]
    fn rejects_wrong_peer_and_early_link_ready() {
        let mut virtual_cp = VirtualNativeCp::new(
            xid("QABOB.SNAB", Role::Secondary, [0xff, 0xf1, 0x12, 0x34]),
            "QABOB.SNAB",
            "QAALICE.SNAA",
        )
        .unwrap();
        assert!(virtual_cp.receive_link_ready().is_err());
        let mut wrong = vec![4, 5, 0xbf];
        wrong.extend(
            xid("QAALICE.OTHER", Role::Negotiable, [0x05, 0x63, 0x39, 0x50])
                .encode()
                .unwrap(),
        );
        assert_eq!(
            virtual_cp.receive_type1(&wrong).unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
    }

    fn bob() -> VirtualNativeCp {
        VirtualNativeCp::new(
            xid("QABOB.SNAB", Role::Secondary, [0xff, 0xf1, 0x12, 0x34]),
            "QABOB.SNAB",
            "S36NET.S36",
        )
        .unwrap()
    }

    /// An SDLC LEN node (NRM, exchange state 00, no CP name) over the
    /// WebSocket: the virtual CP answers in NRM, takes the route's CP as
    /// the peer and accepts LinkReady.
    #[test]
    fn nrm_len_node_over_the_websocket_reaches_link_ready() {
        use crate::native_len_fixture::len_nrm_xid3_pdu;
        let mut virtual_cp = bob();
        let null = virtual_cp.prepare_active_null_xid().unwrap();
        virtual_cp.confirm_sent(&null).unwrap();
        let reply = virtual_cp
            .receive_type1(&len_nrm_xid3_pdu(0x10, true))
            .unwrap()
            .unwrap();
        assert_eq!(reply[..3], [4, 4, 0xbf]);
        let sent = Xid3::decode(&reply[3..]).unwrap();
        assert!(!sent.abm_capable());
        assert_eq!(sent.role(), Ok(Role::Secondary));
        virtual_cp.confirm_sent(&reply).unwrap();
        assert!(virtual_cp.xid_ready());
        assert_eq!(virtual_cp.peer_cp(), Some("S36NET.S36"));
        virtual_cp.receive_link_ready().unwrap();
        assert!(virtual_cp.ready());
    }

    /// A station on a local LLC link still refuses the same XID3.
    #[test]
    fn local_llc_station_still_refuses_an_nrm_xid3() {
        use crate::native_len_fixture::len_nrm_xid3_pdu;
        let mut local =
            NativeType1::new(xid("QABOB.SNAB", Role::Secondary, [0xff, 0xf1, 0x12, 0x34])).unwrap();
        let error = local.on_pdu(&len_nrm_xid3_pdu(0x10, false)).err().unwrap();
        assert!(error.to_string().contains("IncompatibleAbm"), "{error}");
    }

    #[test]
    fn nameless_xid3_needs_exchange_state_00_and_a_steady_form() {
        use crate::native_len_fixture::len_nrm_xid3_pdu;
        let mut prenegotiation = len_nrm_xid3_pdu(0x10, true);
        prenegotiation[3 + 9] |= 0x08;
        let mut virtual_cp = bob();
        let error = virtual_cp.receive_type1(&prenegotiation).unwrap_err();
        assert!(error.to_string().contains("MissingCpName"), "{error}");

        let mut virtual_cp = bob();
        let mut named = vec![4, 5, 0xbf];
        named.extend(
            xid("S36NET.S36", Role::Negotiable, [0x03, 0xe0, 0x5d, 0x02])
                .encode()
                .unwrap(),
        );
        let reply = virtual_cp.receive_type1(&named).unwrap().unwrap();
        virtual_cp.confirm_sent(&reply).unwrap();
        assert!(virtual_cp
            .receive_type1(&len_nrm_xid3_pdu(0x10, true))
            .is_err());
    }

    /// A route that names another CP still refuses a named XID3.
    #[test]
    fn named_xid3_must_match_the_route() {
        let mut virtual_cp = bob();
        let mut other = vec![4, 5, 0xbf];
        other.extend(
            xid("S36NET.OTHER", Role::Primary, [0x03, 0xe0, 0x5d, 0x02])
                .encode()
                .unwrap(),
        );
        assert_eq!(
            virtual_cp.receive_type1(&other).unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
    }
}
