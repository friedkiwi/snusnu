//! Passive EE LDLC endpoint for one configured IP pair.
//!
//! This owns UDP/12000 control replies and TEST liveness. The caller must
//! provide local XID3s whose CV61 claims are backed by an APPN/RTP endpoint;
//! normal router startup does not construct this type yet. A link becoming
//! active here is not an RTP connection or an admitted LU route.

use router_core::{
    hpr_control_bootstrap::{ControlAdvertisement, HprControlBootstrap},
    hpr_cv61::{ArbMode, ControlFlowsTower},
    hpr_ip_activation::{HprIpActivation, Observation, Phase},
    hpr_lan::{HprMedium, DEFAULT_BASE_SAP},
    hpr_setmode::XidDone,
    hpr_xid_evidence::HprXidEvidence,
    hpr_xid_leg::{local_ee_tg_descriptor, Side},
    packet_log::hex_dump,
    session::QualifiedName,
    xid3::{ControlVector, ExchangeState, Role, Xid3},
    ConnectionGeneration,
};
use std::{
    io,
    net::IpAddr,
    time::{Duration, Instant},
};
use transport_ip_sna::ee::{Datagram, EeSockets, LdlcKind, CONTROL_PORT, LOW_PORT, NETWORK_PORT};

const LIVE_INTERVAL: Duration = Duration::from_secs(10);
const RETRY_INTERVAL: Duration = Duration::from_secs(15);
const RETRY_LIMIT: u8 = 3;

fn invalid(reason: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, reason)
}

#[derive(Clone)]
pub(crate) struct LocalEeXids {
    prenegotiation: Vec<u8>,
    negotiation: Vec<u8>,
    expected_peer_cp: Option<QualifiedName>,
}

impl LocalEeXids {
    /// Build the local secondary side of one regular EE TG. `local_cp` and
    /// `node_id` are stable identities supplied by configuration or persisted
    /// router state. For a guest served by the concentrator's APING endpoint,
    /// the server must authorize a proxy CP such as SNUSNU.SVC. The guest's
    /// NETID may differ, so only CP equality is rejected here.
    ///
    /// `tower` and `link_label` are allocated by the local APPN control
    /// bootstrap. Until path switching and Responsive ARB are implemented,
    /// the tower must advertise zero path-switch time and Base ARB. The
    /// caller must have a working RTP/CP tower before using this builder in
    /// production; it advertises those capabilities in CV61.
    pub(crate) fn build(
        local_cp: &QualifiedName,
        peer_cp: &QualifiedName,
        node_id: [u8; 4],
        tg_number: u8,
        link_label: [u8; 2],
        tower: &ControlFlowsTower,
        network_node: bool,
    ) -> io::Result<Self> {
        let id = u32::from_be_bytes(node_id);
        let block = id >> 20;
        if local_cp == peer_cp
            || !matches!(block, 0x000 | 0xfff)
            || id & 0x000f_ffff == 0
            || tg_number == 0
            || link_label[0] != 0x80
            || link_label[1] == 0xff
            || !(768..=1461).contains(&tower.max_send_packet_size)
            || tower.path_switch_time_ms != 0
            || tower.arb_mode != ArbMode::Base
            || tower.mobile
            || tower.multilink_tg
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid local EE identity, TG, label or packet size",
            ));
        }
        let mut cv61 = vec![0xf8, 0, 2, link_label[0], link_label[1], 3, 0x80, 4];
        cv61.extend_from_slice(
            &tower
                .encode()
                .map_err(|_| invalid("invalid EE control tower"))?,
        );
        let product = vec![
            0, 0x0b, 0x11, 0x0c, 0x08, 0x06, 0xe2, 0xd5, 0xe4, 0xe2, 0xd5, 0xe4,
        ]; // Non-IBM SNUSNU product ID.
        let vectors = vec![
            ControlVector {
                key: 0x0e,
                data: vec![0xf4, 0xc1, 0x4b, 0xc1],
            },
            ControlVector {
                key: 0x10,
                data: product,
            },
            local_ee_tg_descriptor(tg_number),
        ];
        let mut pre_fixed = [0u8; 29];
        pre_fixed[2..6].copy_from_slice(&node_id);
        pre_fixed[9] = 0x88 | if network_node { 0x40 } else { 0 };
        pre_fixed[10] = 0; // No FID2 adaptive BIND pacing on the EE link.
        pre_fixed[12] = 0x80;
        pre_fixed[15] = 0; // One regular TG; no parallel TG claim.
        pre_fixed[16] = tg_number;
        pre_fixed[17] = 0x01; // Native IP DLC in the V5R4 EE XID profile.
        pre_fixed[18] = 0x0b;
        pre_fixed[19] = 0x40; // ABM and local secondary station.
        pre_fixed[21..23].copy_from_slice(&tower.max_send_packet_size.to_be_bytes());
        pre_fixed[27] = 7;
        let mut pre = Xid3::from_parts(pre_fixed, vectors.clone())
            .map_err(|_| invalid("invalid local EE prenegotiation XID"))?;
        pre.set_cp_name(&local_cp.to_string())
            .map_err(|_| invalid("invalid local EE CP name"))?;
        let mut np_fixed = pre_fixed;
        np_fixed[9] = 0xb4 | if network_node { 0x40 } else { 0 };
        np_fixed[12] = 0xc0; // Secondary enhanced-XID negotiation complete.
        let mut np_vectors = vectors;
        np_vectors.push(ControlVector {
            key: 0x61,
            data: cv61,
        });
        let mut np = Xid3::from_parts(np_fixed, np_vectors)
            .map_err(|_| invalid("invalid local EE negotiation XID"))?;
        np.set_cp_name(&local_cp.to_string())
            .map_err(|_| invalid("invalid local EE CP name"))?;
        let mut result = Self::new(
            pre.encode()
                .map_err(|_| invalid("invalid local EE XID encoding"))?,
            np.encode()
                .map_err(|_| invalid("invalid local EE XID encoding"))?,
        )?;
        result.expected_peer_cp = Some(peer_cp.clone());
        Ok(result)
    }

    /// Accept only a consistent, locally secondary EE profile. Constructing
    /// this does not authorize starting it: the caller must implement every
    /// capability advertised in CV61 before binding the endpoint.
    fn new(prenegotiation: Vec<u8>, negotiation: Vec<u8>) -> io::Result<Self> {
        let pre = Xid3::decode(&prenegotiation)
            .map_err(|_| invalid("invalid local EE prenegotiation XID"))?;
        let np =
            Xid3::decode(&negotiation).map_err(|_| invalid("invalid local EE negotiation XID"))?;
        let evidence = HprXidEvidence::parse(&negotiation, HprMedium::EnterpriseExtender)
            .map_err(|_| invalid("invalid local EE HPR capabilities"))?;
        validate_tower(&negotiation)?;
        if pre.exchange_state() != ExchangeState::Prenegotiation
            || np.exchange_state() != ExchangeState::NegotiationProceeding
            || pre.cp_name().ok() != np.cp_name().ok()
            || (pre.node_id() != [0; 4] && pre.node_id() != np.node_id())
            || prenegotiation[16] != negotiation[16]
            || evidence.role != Role::Secondary
            || evidence.negotiation_byte & 0xc0 != 0xc0
        {
            return Err(invalid("inconsistent local EE XID profile"));
        }
        Ok(Self {
            prenegotiation,
            negotiation,
            expected_peer_cp: None,
        })
    }
}

pub(crate) struct EeLdlcEndpoint {
    sockets: EeSockets,
    local_ip: IpAddr,
    peer_ip: IpAddr,
    xids: Option<LocalEeXids>,
    resolve_xids: Option<XidResolver>,
    activation: HprIpActivation,
    peer_np: Option<Vec<u8>>,
    generation: u64,
    next_live: Option<Instant>,
    retry_at: Option<Instant>,
    retries: u8,
    /// `[appn] network_node_guests`: a peer whose negotiation XID3 says
    /// network node gets SVC's end node image.
    end_node_image_allowed: bool,
    /// SVC is presented as an end node on this link; kept for its life.
    end_node_image: bool,
}

type XidResolver = Box<dyn Fn(&Xid3) -> io::Result<LocalEeXids> + Send + Sync>;

impl EeLdlcEndpoint {
    #[cfg(test)]
    fn bind(local_ip: IpAddr, peer_ip: IpAddr, xids: LocalEeXids) -> io::Result<Self> {
        let mut endpoint = Self::bind_dynamic(local_ip, peer_ip, |_| {
            Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "static EE profile missing",
            ))
        })?;
        endpoint.xids = Some(xids);
        endpoint.resolve_xids = None;
        Ok(endpoint)
    }

    /// Bind before the peer CP is known. The callback is called only for a
    /// syntactically valid first prenegotiation XID3. It may return WouldBlock
    /// until an authorized local proxy CP is available; no XID3 is sent then.
    pub(crate) fn bind_dynamic(
        local_ip: IpAddr,
        peer_ip: IpAddr,
        resolver: impl Fn(&Xid3) -> io::Result<LocalEeXids> + Send + Sync + 'static,
    ) -> io::Result<Self> {
        if local_ip == peer_ip
            || local_ip.is_unspecified()
            || peer_ip.is_unspecified()
            || local_ip.is_ipv4() != peer_ip.is_ipv4()
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid EE IP pair",
            ));
        }
        Ok(Self {
            sockets: EeSockets::bind(local_ip)?,
            local_ip,
            peer_ip,
            xids: None,
            resolve_xids: Some(Box::new(resolver)),
            activation: HprIpActivation::new(Side::Remote),
            peer_np: None,
            generation: 1,
            next_live: None,
            retry_at: None,
            retries: 0,
            end_node_image_allowed: false,
            end_node_image: false,
        })
    }

    /// Present SVC as an end node to a peer that says it is a network node,
    /// as an OS/400 peripheral border node does toward a nonnative network
    /// node: it then serves SVC instead of treating it as a border.
    pub(crate) fn allow_end_node_image(&mut self) {
        self.end_node_image_allowed = true;
    }

    /// Whether the active link presents SVC as the peer's end node.
    pub(crate) fn presents_end_node_image(&self) -> bool {
        self.end_node_image && self.phase() == Phase::Active
    }

    /// Switch to the end node image once a peer XID3 shows a network node:
    /// its network node bit, or the peripheral border node bit that an
    /// OS/400 network node sets already in its first, otherwise neutral,
    /// prenegotiation XID3. The prenegotiation XID3 becomes neutral, as an
    /// OS/400 end node's (byte 9 X'88'), and the negotiation XID3 an end
    /// node's (X'B4'). An OS/400 network node answered with the network
    /// node image keeps sending prenegotiation XID3s, then disconnects.
    fn choose_image(&mut self, peer: &Xid3) -> io::Result<()> {
        if !self.end_node_image_allowed
            || self.end_node_image
            || !(peer.sender_network_node() || peer.peripheral_border_node())
        {
            return Ok(());
        }
        let Some(xids) = self.xids.as_mut() else {
            return Ok(());
        };
        let mut np = Xid3::decode(&xids.negotiation)
            .map_err(|_| invalid("invalid local EE negotiation XID"))?;
        np.set_end_node_image();
        xids.negotiation = np
            .encode()
            .map_err(|_| invalid("invalid local EE XID encoding"))?;
        xids.prenegotiation[9] &= !0x70;
        self.end_node_image = true;
        tracing::info!(local_ip=%self.local_ip, peer_ip=%self.peer_ip,
            peer_cp=?peer.cp_name().ok(), "EE peer is a network node: SVC presented as its end node");
        Ok(())
    }

    pub(crate) fn phase(&self) -> Phase {
        self.activation.phase()
    }

    pub(crate) fn generation(&self) -> ConnectionGeneration {
        ConnectionGeneration::new(self.generation).expect("EE generation starts nonzero")
    }

    pub(crate) fn peer_cp(&self) -> Option<String> {
        (self.phase() == Phase::Active)
            .then(|| self.activation.agreement())
            .flatten()
            .map(|agreement| agreement.remote.cp_name)
    }

    pub(crate) fn tg_number(&self) -> Option<u8> {
        (self.phase() == Phase::Active)
            .then(|| self.activation.agreement())
            .flatten()
            .map(|agreement| agreement.local.tg_number)
    }

    /// Return validated CP and Route Setup bootstrap labels only after the
    /// link has completed XID_DONE. The generation prevents a later link
    /// reactivation from reusing old RTP/APPN control state.
    pub(crate) fn control_bootstrap(&self) -> io::Result<Option<HprControlBootstrap>> {
        if self.phase() != Phase::Active {
            return Ok(None);
        }
        let local = self
            .xids
            .as_ref()
            .ok_or_else(|| invalid("EE local XID unavailable"))?;
        let peer = self
            .peer_np
            .as_ref()
            .ok_or_else(|| invalid("EE peer NP XID unavailable"))?;
        let local = ControlAdvertisement::from_xid3(&local.negotiation)
            .map_err(|_| invalid("invalid local EE control advertisement"))?;
        let peer = ControlAdvertisement::from_xid3(peer)
            .map_err(|_| invalid("invalid peer EE control advertisement"))?;
        HprControlBootstrap::new(self.generation(), local, peer)
            .map(Some)
            .map_err(|_| invalid("incompatible EE control bootstrap"))
    }

    /// Send one complete NLP on the requested EE priority port only after
    /// negotiated LDLC activation. RTP owns ANR routing and reliability.
    pub(crate) fn send_nlp(&self, priority_port: u16, nlp: &[u8]) -> io::Result<()> {
        if self.phase() != Phase::Active || !(NETWORK_PORT..=LOW_PORT).contains(&priority_port) {
            return Err(invalid("EE NLP send before activation or wrong priority"));
        }
        let agreement = self
            .activation
            .agreement()
            .ok_or_else(|| invalid("EE SAP agreement missing"))?;
        if nlp.is_empty() || nlp.len() > usize::from(agreement.max_btu) {
            return Err(invalid("EE NLP exceeds negotiated BTU"));
        }
        let mut bytes = Vec::with_capacity(3 + nlp.len());
        bytes.extend_from_slice(&[
            agreement.remote.advertised_sap,
            agreement.local.advertised_sap,
            0x03,
        ]);
        bytes.extend_from_slice(nlp);
        let datagram = Datagram::decode(priority_port, bytes)?;
        self.sockets.send(self.peer_ip, &datagram)?;
        tracing::debug!(local_ip=%self.local_ip, peer_ip=%self.peer_ip,
            source_port=priority_port, destination_port=priority_port,
            dsap=format_args!("0x{:02x}", datagram.dsap),
            ssap=format_args!("0x{:02x}", datagram.ssap),
            bytes=datagram.payload.len(), hex=%hex_dump(&datagram.payload),
            generation=self.generation, "EE NLP sent");
        Ok(())
    }

    /// Returns an NLP only after link/SAP validation. The caller must still
    /// validate the APPN route and RTP connection before using its contents.
    pub(crate) fn poll(&mut self, now: Instant) -> io::Result<Option<Datagram>> {
        let received = match self.sockets.receive() {
            Ok(received) => received,
            Err(error) if error.kind() == io::ErrorKind::InvalidData => {
                warn_limited!(local_ip=%self.local_ip, peer_ip=%self.peer_ip,
                    error=%error, "malformed EE datagram discarded");
                return Ok(None);
            }
            Err(error) => return Err(error),
        };
        let Some((source, packet)) = received else {
            return Ok(None);
        };
        if source.ip() != self.peer_ip {
            warn_limited!(local_ip=%self.local_ip, peer_ip=%self.peer_ip,
                source_ip=%source.ip(), "EE control packet from wrong peer discarded");
            return Ok(None);
        }
        tracing::debug!(local_ip=%self.local_ip, peer_ip=%self.peer_ip,
            source_port=source.port(), destination_port=packet.port,
            dsap=format_args!("0x{:02x}", packet.dsap),
            ssap=format_args!("0x{:02x}", packet.ssap),
            kind=?packet.kind, bytes=packet.payload.len(),
            hex=%hex_dump(&packet.payload), "EE datagram received");
        match self.process(packet, now) {
            Ok(result) => Ok(result),
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => Ok(None),
            Err(error) if error.kind() == io::ErrorKind::InvalidData => {
                warn_limited!(local_ip=%self.local_ip, peer_ip=%self.peer_ip,
                    error=%error, "invalid EE control or link state discarded");
                Ok(None)
            }
            Err(error) => Err(error),
        }
    }

    fn process(&mut self, packet: Datagram, now: Instant) -> io::Result<Option<Datagram>> {
        match packet.kind {
            LdlcKind::Xid => self.xid(packet),
            LdlcKind::Test => self.test(packet, now),
            LdlcKind::Disc => self.disc(&packet),
            LdlcKind::Dm => {
                if packet.port != CONTROL_PORT
                    || packet.dsap != DEFAULT_BASE_SAP
                    || packet.ssap != (DEFAULT_BASE_SAP | 1)
                    || packet.payload.len() != 3
                {
                    return Err(invalid("invalid EE DM response"));
                }
                // DM acknowledges a DISC command. This endpoint sends DISC
                // only as the router stops, and is down by then.
                tracing::warn!(local_ip=%self.local_ip, peer_ip=%self.peer_ip,
                    generation=self.generation, "unsolicited EE DM response discarded");
                Ok(None)
            }
            LdlcKind::UiNlp => self.nlp(packet, now),
        }
    }

    /// LDLC has no DISC response: a DISC ends the link whatever the C/R
    /// bit of its SSAP, and is answered with DM (SV40-1018 figure 6-14,
    /// "DISC from LL"). OS/400 sends its DISC with the response bit set
    /// (X'04 05 53') when its EE controller is varied off.
    fn disc(&mut self, packet: &Datagram) -> io::Result<Option<Datagram>> {
        if packet.port != CONTROL_PORT
            || packet.dsap != DEFAULT_BASE_SAP
            || packet.ssap & !1 != DEFAULT_BASE_SAP
        {
            return Err(invalid("wrong EE base SAP or command port"));
        }
        // A peer that missed the DM repeats its DISC: answer it again.
        self.send_control(
            DEFAULT_BASE_SAP,
            DEFAULT_BASE_SAP | 1,
            0x0f | (packet.payload[2] & 0x10),
            &[],
        )?;
        if self.phase() == Phase::Down {
            tracing::debug!(local_ip=%self.local_ip, peer_ip=%self.peer_ip,
                generation=self.generation, "EE DISC for a link already down answered");
            return Ok(None);
        }
        self.down();
        tracing::info!(local_ip=%self.local_ip, peer_ip=%self.peer_ip,
            generation=self.generation, "EE peer disconnected link");
        Ok(None)
    }

    fn base_command(&self, packet: &Datagram) -> io::Result<()> {
        if packet.port != CONTROL_PORT
            || packet.dsap != DEFAULT_BASE_SAP
            || packet.ssap != DEFAULT_BASE_SAP
        {
            return Err(invalid("wrong EE base SAP or command port"));
        }
        Ok(())
    }

    fn xid(&mut self, packet: Datagram) -> io::Result<Option<Datagram>> {
        // This router never sends an XID command, so an XID response is
        // discarded (SV40-1018 figure 6-15). OS/400 sends a null one after
        // its DISC when its EE controller is varied off.
        if packet.port == CONTROL_PORT
            && packet.dsap == DEFAULT_BASE_SAP
            && packet.ssap == DEFAULT_BASE_SAP | 1
        {
            tracing::debug!(local_ip=%self.local_ip, peer_ip=%self.peer_ip,
                generation=self.generation, "EE XID response discarded");
            return Ok(None);
        }
        self.base_command(&packet)?;
        let information = &packet.payload[3..];
        let response = if information.is_empty() {
            &[][..]
        } else {
            let xid = Xid3::decode(information).map_err(|_| invalid("invalid remote EE XID3"))?;
            if self.xids.is_none() {
                if xid.exchange_state() != ExchangeState::Prenegotiation {
                    return Err(invalid("EE negotiation XID before peer identity"));
                }
                let resolver = self
                    .resolve_xids
                    .as_ref()
                    .ok_or_else(|| invalid("EE local profile unavailable"))?;
                self.xids = Some(resolver(&xid)?);
            }
            self.choose_image(&xid)?;
            let profile = self
                .xids
                .as_ref()
                .ok_or_else(|| invalid("EE local profile unavailable"))?;
            let observed: QualifiedName = xid
                .cp_name()
                .map_err(|_| invalid("invalid remote EE CP"))?
                .parse()
                .map_err(|_| invalid("invalid remote EE CP"))?;
            if let Some(expected) = &profile.expected_peer_cp {
                if observed != *expected {
                    tracing::warn!(local_ip=%self.local_ip, peer_ip=%self.peer_ip,
                        observed_cp=%observed, expected_cp=%expected,
                        "EE XID CP/NETID does not match configured peer");
                    return Err(invalid("unexpected EE peer CP or NETID"));
                }
            }
            match xid.exchange_state() {
                // An OS/400 network node repeats its prenegotiation XID3,
                // now with the network node bits, until the end node it
                // serves moves to negotiation, as on LLC.
                ExchangeState::Prenegotiation
                    if self.end_node_image && xid.sender_network_node() =>
                {
                    &profile.negotiation
                }
                ExchangeState::Prenegotiation => &profile.prenegotiation,
                ExchangeState::NegotiationProceeding => &profile.negotiation,
                _ => return Err(invalid("unsupported EE XID phase")),
            }
        };
        if !information.is_empty() && information[9] & 0x0c == 0x04 {
            validate_tower(information)?;
        }
        let was_active = self.phase() == Phase::Active;
        let previous = self.activation.clone();
        let remote_observation = self
            .activation
            .observe_xid(Side::Remote, information)
            .map_err(|error| {
                tracing::warn!(local_ip=%self.local_ip, peer_ip=%self.peer_ip,
                    cp=?Xid3::decode(information).ok().and_then(|xid| xid.cp_name().ok()),
                    tg=information.get(16).copied(),
                    node_id=?information.get(2..6), ?error,
                    "remote EE XID rejected");
                invalid("remote EE XID rejected")
            })?;
        if let Err(error) = self.send_control(
            DEFAULT_BASE_SAP,
            DEFAULT_BASE_SAP | 1,
            0xaf | (packet.payload[2] & 0x10),
            response,
        ) {
            self.activation = previous;
            return Err(error);
        }
        let local_observation = self
            .activation
            .observe_xid(Side::Local, response)
            .map_err(|_| invalid("local EE XID profile rejected"))?;
        if information.is_empty() || information[9] & 0x0c == 0x08 {
            self.peer_np = None;
            if was_active {
                self.generation = self.generation.saturating_add(1);
                self.next_live = None;
                self.retry_at = None;
                self.retries = 0;
            }
        } else {
            self.peer_np = Some(information.to_vec());
        }
        if remote_observation == Observation::Agreement
            || local_observation == Observation::Agreement
        {
            let agreement = self
                .activation
                .agreement()
                .ok_or_else(|| invalid("EE XID agreement disappeared"))?;
            tracing::info!(local_ip=%self.local_ip, peer_ip=%self.peer_ip,
                local_cp=%agreement.local.cp_name, peer_cp=%agreement.remote.cp_name,
                tg=agreement.local.tg_number, max_btu=agreement.max_btu,
                generation=self.generation, "EE XID3 agreement reached");
        }
        Ok(None)
    }

    fn nlp(&mut self, packet: Datagram, now: Instant) -> io::Result<Option<Datagram>> {
        if packet.port == CONTROL_PORT {
            if let Ok(XidDone::Request) = XidDone::parse(&packet.payload[3..]) {
                let agreement = self
                    .activation
                    .agreement()
                    .ok_or_else(|| invalid("EE XID_DONE before agreement"))?;
                if packet.dsap != agreement.local.advertised_sap
                    || packet.ssap != agreement.remote.advertised_sap
                {
                    return Err(invalid("EE XID_DONE SAP mismatch"));
                }
                let previous = self.activation.clone();
                self.activation
                    .observe_xid_done(Side::Remote, &packet.payload[3..])
                    .map_err(|_| invalid("EE XID_DONE request rejected"))?;
                let reply = XidDone::Response.encode();
                if let Err(error) = self.send_control(
                    agreement.remote.advertised_sap,
                    agreement.local.advertised_sap,
                    0x03,
                    &reply,
                ) {
                    self.activation = previous;
                    return Err(error);
                }
                let observed = self
                    .activation
                    .observe_xid_done(Side::Local, &reply)
                    .map_err(|_| invalid("EE XID_DONE response rejected"))?;
                if observed == Observation::Activated {
                    self.next_live = Some(now + LIVE_INTERVAL);
                    tracing::info!(local_ip=%self.local_ip, peer_ip=%self.peer_ip,
                        peer_cp=?self.peer_cp(), tg=?self.tg_number(),
                        generation=self.generation, "EE LDLC link active");
                }
                return Ok(None);
            }
        }
        let agreement = self
            .activation
            .agreement()
            .ok_or_else(|| invalid("EE NLP before XID agreement"))?;
        if self.phase() != Phase::Active
            || packet.dsap != agreement.local.advertised_sap
            || packet.ssap != agreement.remote.advertised_sap
        {
            return Err(invalid("EE NLP before activation or wrong SAP"));
        }
        Ok(Some(packet))
    }

    fn test(&mut self, packet: Datagram, now: Instant) -> io::Result<Option<Datagram>> {
        if packet.port != CONTROL_PORT
            || packet.dsap != DEFAULT_BASE_SAP
            || packet.ssap & !1 != DEFAULT_BASE_SAP
            || self.phase() != Phase::Active
        {
            return Err(invalid("unexpected EE TEST"));
        }
        if packet.ssap & 1 != 0 {
            self.activation
                .observe_test(Side::Remote, true)
                .map_err(|_| invalid("unsolicited EE TEST response"))?;
            self.retry_at = None;
            self.retries = 0;
            self.next_live = Some(now + LIVE_INTERVAL);
            tracing::debug!(local_ip=%self.local_ip, peer_ip=%self.peer_ip,
                generation=self.generation, "EE TEST liveness completed");
        } else {
            self.activation
                .observe_test(Side::Remote, false)
                .map_err(|_| invalid("unexpected EE TEST command"))?;
            self.send_control(
                DEFAULT_BASE_SAP,
                DEFAULT_BASE_SAP | 1,
                0xe3 | (packet.payload[2] & 0x10),
                &packet.payload[3..],
            )?;
            self.activation
                .observe_test(Side::Local, true)
                .map_err(|_| invalid("local EE TEST reply rejected"))?;
        }
        Ok(None)
    }

    /// Take an active link down from this side with an LDLC DISC command
    /// (RFC 2353), when the router stops: the peer ends the link, and the
    /// Route Setup RTP connections that end only with it (SV40-1018
    /// 1.10.2.9.1), at once instead of after its liveness timer.
    pub(crate) fn disconnect(&mut self) -> io::Result<()> {
        if self.phase() != Phase::Active {
            return Ok(());
        }
        self.send_control(DEFAULT_BASE_SAP, DEFAULT_BASE_SAP, 0x53, &[])?;
        tracing::info!(local_ip=%self.local_ip, peer_ip=%self.peer_ip,
            generation=self.generation, "EE link disconnected by this router");
        self.down();
        Ok(())
    }

    /// RFC 2353 defaults: 10-second successful liveness period, three
    /// retries separated by 15 seconds. No new liveness sequence starts
    /// until the previous one completes or fails.
    pub(crate) fn tick(&mut self, now: Instant) -> io::Result<()> {
        if self.phase() != Phase::Active {
            return Ok(());
        }
        let due = self.retry_at.is_some_and(|deadline| now >= deadline)
            || self.retry_at.is_none() && self.next_live.is_some_and(|deadline| now >= deadline);
        if !due {
            return Ok(());
        }
        if self.retry_at.is_some() && self.retries >= RETRY_LIMIT {
            tracing::warn!(local_ip=%self.local_ip, peer_ip=%self.peer_ip,
                retries=self.retries, generation=self.generation,
                "EE TEST liveness failed; link deactivated");
            self.down();
            return Ok(());
        }
        self.send_control(DEFAULT_BASE_SAP, DEFAULT_BASE_SAP, 0xf3, &[])?;
        self.activation
            .observe_test(Side::Local, false)
            .map_err(|_| invalid("local EE TEST request rejected"))?;
        self.retries += 1;
        tracing::debug!(local_ip=%self.local_ip, peer_ip=%self.peer_ip,
            attempt=self.retries, generation=self.generation,
            "EE TEST liveness request sent");
        self.retry_at = Some(now + RETRY_INTERVAL);
        self.next_live = None;
        Ok(())
    }

    fn send_control(&self, dsap: u8, ssap: u8, control: u8, information: &[u8]) -> io::Result<()> {
        let mut bytes = Vec::with_capacity(3 + information.len());
        bytes.extend_from_slice(&[dsap, ssap, control]);
        bytes.extend_from_slice(information);
        let packet = Datagram::decode(CONTROL_PORT, bytes)?;
        self.sockets.send(self.peer_ip, &packet)?;
        tracing::debug!(local_ip=%self.local_ip, peer_ip=%self.peer_ip,
            source_port=CONTROL_PORT, destination_port=CONTROL_PORT,
            dsap=format_args!("0x{dsap:02x}"), ssap=format_args!("0x{ssap:02x}"),
            kind=?packet.kind, bytes=packet.payload.len(),
            hex=%hex_dump(&packet.payload), generation=self.generation,
            "EE control datagram sent");
        Ok(())
    }

    fn down(&mut self) {
        self.activation.observe_disconnect(Side::Remote);
        self.peer_np = None;
        self.generation = self.generation.saturating_add(1);
        self.next_live = None;
        self.retry_at = None;
        self.retries = 0;
    }
}

/// CV61 on EE must contain one control-flows tower. XID3 syntax alone does
/// not validate it, and a missing X'81' causes peer rejection (sense 10160027).
fn validate_tower(xid: &[u8]) -> io::Result<()> {
    let mut offset = 29;
    let mut seen = false;
    while offset < xid.len() {
        let key = xid[offset];
        let length = usize::from(xid[offset + 1]);
        if key == 0x61 {
            if seen || length < 5 || xid[offset + 2] != 0xf8 {
                return Err(invalid("invalid or duplicate EE CV61"));
            }
            seen = true;
            let data = &xid[offset + 2..offset + 2 + length];
            let mut sub = 5;
            let mut tower = false;
            while sub < data.len() {
                if sub + 2 > data.len() {
                    return Err(invalid("truncated EE CV61 subfield"));
                }
                let sub_len = usize::from(data[sub]);
                if sub_len < 2 || sub + sub_len > data.len() {
                    return Err(invalid("invalid EE CV61 subfield length"));
                }
                if data[sub + 1] == 0x81 {
                    if tower || ControlFlowsTower::decode(&data[sub..sub + sub_len]).is_err() {
                        return Err(invalid("invalid or duplicate EE control-flows tower"));
                    }
                    tower = true;
                }
                sub += sub_len;
            }
            if !tower {
                return Err(invalid("missing EE control-flows tower"));
            }
        }
        offset += 2 + length;
    }
    if !seen {
        return Err(invalid("missing EE CV61"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use router_core::{
        hpr_xid_leg::local_ee_tg_descriptor,
        xid3::{ControlVector, Xid3},
    };
    use std::{
        net::UdpSocket,
        sync::{
            atomic::{AtomicBool, Ordering},
            Arc,
        },
        thread,
    };

    fn tower() -> ControlFlowsTower {
        let mut tower = ControlFlowsTower::decode(&[
            0x17, 0x81, 0x05, 0xb5, 0, 0, 0xea, 0x60, 0x10, 0, 0, 0, 4, 0, 0, 0, 4, 2, 0xa4, 0, 2,
            0xa5, 0,
        ])
        .unwrap();
        tower.path_switch_time_ms = 0;
        tower.arb_mode = ArbMode::Base;
        tower
    }

    #[test]
    fn builds_stable_local_nn_xids_for_foreign_netid_end_node() {
        let local: QualifiedName = "SNUSNU.SVC".parse().unwrap();
        let peer: QualifiedName = "SOLNET.SNAB".parse().unwrap();
        let xids = LocalEeXids::build(
            &local,
            &peer,
            [0xff, 0xf1, 0x23, 0x45],
            1,
            [0x80, 2],
            &tower(),
            true,
        )
        .unwrap();
        let pre = Xid3::decode(&xids.prenegotiation).unwrap();
        let np = Xid3::decode(&xids.negotiation).unwrap();
        assert_eq!(pre.cp_name().unwrap(), "SNUSNU.SVC");
        assert_eq!(np.cp_name().unwrap(), "SNUSNU.SVC");
        assert_eq!(pre.node_id(), [0xff, 0xf1, 0x23, 0x45]);
        assert_eq!(np.node_id(), pre.node_id());
        assert_eq!(pre.exchange_state(), ExchangeState::Prenegotiation);
        assert_eq!(np.exchange_state(), ExchangeState::NegotiationProceeding);
        assert_eq!(np.role(), Ok(Role::Secondary));
        assert_eq!(xids.prenegotiation[9] & 0x40, 0x40); // NN assertion.
        assert_eq!(xids.negotiation[9] & 0x40, 0x40);
        assert_eq!(xids.negotiation[10] & 0xc0, 0); // No FID2 adaptive BIND pacing.
        assert_eq!(xids.negotiation[15] & 0x80, 0); // No parallel TGs.
        let bootstrap_advertisement = ControlAdvertisement::from_xid3(&xids.negotiation).unwrap();
        assert_eq!(bootstrap_advertisement.cp, local);
        assert_eq!(bootstrap_advertisement.link_label, [0x80, 2]);
        assert_eq!(bootstrap_advertisement.tower.arb_mode, ArbMode::Base);
        assert_eq!(
            HprXidEvidence::parse(&xids.negotiation, HprMedium::EnterpriseExtender)
                .unwrap()
                .advertised_sap,
            4
        );
        let again = LocalEeXids::build(
            &local,
            &peer,
            [0xff, 0xf1, 0x23, 0x45],
            1,
            [0x80, 2],
            &tower(),
            true,
        )
        .unwrap();
        assert_eq!(xids.prenegotiation, again.prenegotiation);
        assert_eq!(xids.negotiation, again.negotiation);
        assert!(LocalEeXids::build(
            &local,
            &local,
            [0xff, 0xf1, 0x23, 0x45],
            1,
            [0x80, 2],
            &tower(),
            true
        )
        .is_err());
        assert!(
            LocalEeXids::build(&local, &peer, [0, 0, 0, 0], 1, [0x80, 2], &tower(), true).is_err()
        );
        let mut unsupported = tower();
        unsupported.arb_mode = ArbMode::Responsive;
        assert!(LocalEeXids::build(
            &local,
            &peer,
            [0xff, 0xf1, 0x23, 0x45],
            1,
            [0x80, 2],
            &unsupported,
            true
        )
        .is_err());
        unsupported.arb_mode = ArbMode::Base;
        unsupported.path_switch_time_ms = 60_000;
        assert!(LocalEeXids::build(
            &local,
            &peer,
            [0xff, 0xf1, 0x23, 0x45],
            1,
            [0x80, 2],
            &unsupported,
            true
        )
        .is_err());
    }

    #[test]
    fn configured_peer_netid_is_checked_before_xid_response() {
        let local: QualifiedName = "SNUSNU.SVC".parse().unwrap();
        let expected: QualifiedName = "QAALICE.SNAB".parse().unwrap();
        let profile = LocalEeXids::build(
            &local,
            &expected,
            [0xff, 0xf1, 0x23, 0x45],
            1,
            [0x80, 2],
            &tower(),
            true,
        )
        .unwrap();
        let pid = std::process::id();
        let local_ip = IpAddr::from([127, 95, (pid >> 8) as u8, pid as u8]);
        let peer_ip = IpAddr::from([127, 96, (pid >> 8) as u8, pid as u8]);
        let mut endpoint = EeLdlcEndpoint::bind(local_ip, peer_ip, profile).unwrap();
        let wrong =
            Datagram::decode(CONTROL_PORT, [vec![4, 4, 0xaf], xid(false, false)].concat()).unwrap();
        assert_eq!(
            endpoint.process(wrong, Instant::now()).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        assert_eq!(endpoint.phase(), Phase::Down);
    }

    #[test]
    fn dynamic_profile_waits_for_authorized_local_cp() {
        let pid = std::process::id();
        let local_ip = IpAddr::from([127, 97, (pid >> 8) as u8, pid as u8]);
        let peer_ip = IpAddr::from([127, 98, (pid >> 8) as u8, pid as u8]);
        let ready = Arc::new(AtomicBool::new(false));
        let shared = Arc::clone(&ready);
        let mut endpoint = EeLdlcEndpoint::bind_dynamic(local_ip, peer_ip, move |peer_xid| {
            if !shared.load(Ordering::Relaxed) {
                return Err(io::Error::new(
                    io::ErrorKind::WouldBlock,
                    "authorized proxy CP route not ready",
                ));
            }
            let local: QualifiedName = "SNUSNU.SVC".parse().unwrap();
            let peer: QualifiedName = peer_xid.cp_name().unwrap().parse().unwrap();
            LocalEeXids::build(
                &local,
                &peer,
                [0xff, 0xf1, 0x23, 0x45],
                1,
                [0x80, 2],
                &tower(),
                true,
            )
        })
        .unwrap();
        let peer = UdpSocket::bind((peer_ip, CONTROL_PORT)).unwrap();
        peer.set_nonblocking(true).unwrap();
        let now = Instant::now();
        assert_eq!(exchange(&mut endpoint, &peer, &[], now), [4, 5, 0xaf]);
        let mut request = vec![4, 4, 0xaf];
        request.extend_from_slice(&xid(false, false));
        peer.send_to(&request, (local_ip, CONTROL_PORT)).unwrap();
        endpoint.poll(now).unwrap();
        let mut scratch = [0u8; 512];
        assert_eq!(
            peer.recv_from(&mut scratch).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        assert_eq!(endpoint.phase(), Phase::Down);
        ready.store(true, Ordering::Relaxed);
        assert_eq!(
            exchange(&mut endpoint, &peer, &xid(false, false), now)[..3],
            [4, 5, 0xaf]
        );
        assert_eq!(endpoint.phase(), Phase::Negotiating);
    }

    fn xid(local: bool, negotiation: bool) -> Vec<u8> {
        let mut fixed = [0u8; 29];
        fixed[2..6].copy_from_slice(if local {
            &[0xff, 0xf0, 0, 1]
        } else {
            &[0xff, 0xf0, 0, 2]
        });
        fixed[9] = if negotiation { 0x04 } else { 0x08 };
        fixed[12] = if local { 0xc0 } else { 0x80 };
        fixed[16] = 1;
        fixed[19] = if local { 0 } else { 0x10 };
        fixed[21..23].copy_from_slice(&1461u16.to_be_bytes());
        fixed[27] = 7;
        let mut vectors = vec![
            ControlVector {
                key: 0x0e,
                data: if local {
                    vec![
                        0xf4, 0xe2, 0xd6, 0xd3, 0xd5, 0xc5, 0xe3, 0x4b, 0xe2, 0xd5, 0xc1, 0xc1,
                    ]
                } else {
                    vec![
                        0xf4, 0xe2, 0xd6, 0xd3, 0xd5, 0xc5, 0xe3, 0x4b, 0xe2, 0xd5, 0xc1, 0xc2,
                    ]
                },
            },
            local_ee_tg_descriptor(1),
        ];
        if negotiation {
            vectors.push(ControlVector {
                key: 0x61,
                data: [
                    vec![0xf8, 0, 2, 0x80, 2, 3, 0x80, 4],
                    vec![
                        0x17, 0x81, 0x05, 0xb5, 0, 0, 0xea, 0x60, 0x10, 0, 0, 0, 4, 0, 0, 0, 4, 2,
                        0xa4, 0, 2, 0xa4, 0,
                    ],
                ]
                .concat(),
            });
        }
        Xid3::from_parts(fixed, vectors).unwrap().encode().unwrap()
    }

    fn exchange(
        endpoint: &mut EeLdlcEndpoint,
        peer: &UdpSocket,
        information: &[u8],
        now: Instant,
    ) -> Vec<u8> {
        let mut request = vec![4, 4, 0xaf];
        request.extend_from_slice(information);
        peer.send_to(&request, (endpoint.local_ip, CONTROL_PORT))
            .unwrap();
        for _ in 0..100 {
            endpoint.poll(now).unwrap();
            let mut reply = [0u8; 512];
            match peer.recv_from(&mut reply) {
                Ok((size, _)) => return reply[..size].to_vec(),
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(1))
                }
                Err(error) => panic!("EE reply receive failed: {error}"),
            }
        }
        panic!("EE endpoint did not answer XID");
    }

    #[test]
    fn passive_udp_link_answers_xid_done_and_test() {
        let pid = std::process::id();
        let local_ip = IpAddr::from([127, 93, (pid >> 8) as u8, pid as u8]);
        let peer_ip = IpAddr::from([127, 94, (pid >> 8) as u8, pid as u8]);
        let profile = LocalEeXids::new(xid(true, false), xid(true, true)).unwrap();
        let mut endpoint = EeLdlcEndpoint::bind(local_ip, peer_ip, profile).unwrap();
        let peer = UdpSocket::bind((peer_ip, CONTROL_PORT)).unwrap();
        peer.set_nonblocking(true).unwrap();
        let now = Instant::now();
        assert_eq!(exchange(&mut endpoint, &peer, &[], now), [4, 5, 0xaf]);
        let mut remote_pre = xid(false, false);
        remote_pre[2..6].fill(0); // V5R4 assigns its node ID in a later NP XID.
        assert_eq!(
            exchange(&mut endpoint, &peer, &remote_pre, now),
            [vec![4, 5, 0xaf], xid(true, false)].concat()
        );
        assert_eq!(
            exchange(&mut endpoint, &peer, &xid(false, true), now),
            [vec![4, 5, 0xaf], xid(true, true)].concat()
        );
        assert_eq!(endpoint.phase(), Phase::Agreed);

        let request = [vec![4, 4, 3], XidDone::Request.encode().to_vec()].concat();
        peer.send_to(&request, (local_ip, CONTROL_PORT)).unwrap();
        let mut reply = [0u8; 512];
        let response = (0..100)
            .find_map(|_| {
                endpoint.poll(now).unwrap();
                match peer.recv_from(&mut reply) {
                    Ok((size, _)) => Some(reply[..size].to_vec()),
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(1));
                        None
                    }
                    Err(error) => panic!("EE reply receive failed: {error}"),
                }
            })
            .expect("XID_DONE response");
        assert_eq!(
            response,
            [vec![4, 4, 3], XidDone::Response.encode().to_vec()].concat()
        );
        assert_eq!(endpoint.phase(), Phase::Active);
        assert_eq!(endpoint.peer_cp().as_deref(), Some("SOLNET.SNAB"));
        assert_eq!(endpoint.tg_number(), Some(1));
        let bootstrap = endpoint.control_bootstrap().unwrap().unwrap();
        assert_eq!(bootstrap.peer.cp.to_string(), "SOLNET.SNAB");
        assert_eq!(bootstrap.outbound_cp_label(), [0xa4, 0]);
        let generation = endpoint.generation();
        for bytes in [[0xc8, 5, 0x0f].as_slice(), &[4, 4, 0x0f], &[4, 5, 0x0f, 0]] {
            let dm = Datagram::decode(CONTROL_PORT, bytes.to_vec()).unwrap();
            assert_eq!(
                endpoint.process(dm, now).unwrap_err().kind(),
                io::ErrorKind::InvalidData
            );
            assert_eq!(endpoint.phase(), Phase::Active);
            assert_eq!(endpoint.generation(), generation);
        }
        let unsolicited = Datagram::decode(CONTROL_PORT, vec![4, 5, 0x0f]).unwrap();
        assert!(endpoint.process(unsolicited, now).unwrap().is_none());
        assert_eq!(endpoint.phase(), Phase::Active);
        assert_eq!(endpoint.generation(), generation);
        let priority = UdpSocket::bind((peer_ip, NETWORK_PORT)).unwrap();
        priority.set_nonblocking(true).unwrap();
        endpoint.send_nlp(NETWORK_PORT, &[0xc6, 0, 0xa4]).unwrap();
        let mut priority_reply = [0u8; 64];
        let (size, _) = priority.recv_from(&mut priority_reply).unwrap();
        assert_eq!(&priority_reply[..size], &[4, 4, 3, 0xc6, 0, 0xa4]);

        endpoint.tick(now + LIVE_INTERVAL).unwrap();
        let (size, _) = peer.recv_from(&mut reply).unwrap();
        assert_eq!(&reply[..size], &[4, 4, 0xf3]);
        peer.send_to(&[4, 5, 0xf3], (local_ip, CONTROL_PORT))
            .unwrap();
        endpoint.poll(now + LIVE_INTERVAL).unwrap();
        assert_eq!(endpoint.retries, 0);
        assert!(endpoint.retry_at.is_none());
    }
}

/// A pair of active EE endpoints for tests that script an HPR peer: the
/// router's (`local_ip`, CP SOLNET.SNAA, secondary as built for real
/// links) and the scripted peer's (`peer_ip`, CP SOLNET.SNAB, primary). The
/// XID exchange is fed to each endpoint directly; afterwards both exchange
/// NLPs and LDLC TEST over real UDP sockets.
#[cfg(test)]
pub(crate) mod test_support {
    use super::*;
    use router_core::{
        hpr_cv61::{ArbMode, ControlFlowsTower},
        hpr_setmode::XidDone,
        hpr_xid_leg::local_ee_tg_descriptor,
        xid3::{ControlVector, Xid3},
    };

    fn peer_xid_for(cp: &QualifiedName, negotiation: bool) -> Vec<u8> {
        let mut fixed = [0u8; 29];
        fixed[2..6].copy_from_slice(&[0xff, 0xf0, 0, 2]);
        fixed[9] = if negotiation { 0x04 } else { 0x08 };
        fixed[12] = 0x80;
        fixed[16] = 1;
        fixed[19] = 0x10; // Primary, as the IBM i side of the lab link.
        fixed[21..23].copy_from_slice(&1461u16.to_be_bytes());
        fixed[27] = 7;
        let mut vectors = vec![
            ControlVector {
                key: 0x0e,
                data: [
                    vec![0xf4],
                    router_core::hpr_control_bootstrap::encode_network_name_component(&cp.netid)
                        .unwrap(),
                    vec![0x4b],
                    router_core::hpr_control_bootstrap::encode_network_name_component(&cp.name)
                        .unwrap(),
                ]
                .concat(),
            },
            local_ee_tg_descriptor(1),
        ];
        if negotiation {
            vectors.push(ControlVector {
                key: 0x61,
                data: [
                    vec![0xf8, 0, 2, 0x80, 2, 3, 0x80, 4],
                    vec![
                        0x17, 0x81, 0x05, 0xb5, 0, 0, 0xea, 0x60, 0x10, 0, 0, 0, 4, 0, 0, 0, 4, 2,
                        0xa4, 0, 2, 0xa5, 0,
                    ],
                ]
                .concat(),
            });
        }
        Xid3::from_parts(fixed, vectors).unwrap().encode().unwrap()
    }

    fn router_tower() -> ControlFlowsTower {
        let mut tower = ControlFlowsTower::decode(&[
            0x17, 0x81, 0x05, 0xb5, 0, 0, 0xea, 0x60, 0x10, 0, 0, 0, 4, 0, 0, 0, 4, 2, 0xa4, 0, 2,
            0xa5, 0,
        ])
        .unwrap();
        tower.path_switch_time_ms = 0;
        tower.arb_mode = ArbMode::Base;
        tower
    }

    fn control(information: &[u8], command: u8) -> Datagram {
        let mut bytes = vec![4, 4, command];
        bytes.extend_from_slice(information);
        Datagram::decode(CONTROL_PORT, bytes).unwrap()
    }

    fn negotiate(endpoint: &mut EeLdlcEndpoint, pre: &[u8], np: &[u8], now: Instant) {
        for information in [&[][..], pre, np] {
            endpoint.process(control(information, 0xaf), now).unwrap();
        }
    }

    /// The secondary answers the primary's XID_DONE request.
    fn activate_secondary(endpoint: &mut EeLdlcEndpoint, pre: &[u8], np: &[u8], now: Instant) {
        negotiate(endpoint, pre, np, now);
        let done = [vec![4, 4, 3], XidDone::Request.encode().to_vec()].concat();
        endpoint
            .process(Datagram::decode(CONTROL_PORT, done).unwrap(), now)
            .unwrap();
        assert_eq!(endpoint.phase(), Phase::Active);
    }

    /// The primary sent XID_DONE request and received the response.
    fn activate_primary(endpoint: &mut EeLdlcEndpoint, pre: &[u8], np: &[u8], now: Instant) {
        negotiate(endpoint, pre, np, now);
        endpoint
            .activation
            .observe_xid_done(Side::Local, &XidDone::Request.encode())
            .unwrap();
        endpoint
            .activation
            .observe_xid_done(Side::Remote, &XidDone::Response.encode())
            .unwrap();
        endpoint.next_live = Some(now + LIVE_INTERVAL);
        assert_eq!(endpoint.phase(), Phase::Active);
    }

    /// With network node guests allowed, a peer whose negotiation XID3
    /// says network node gets SVC's end node image in the router's
    /// negotiation XID3 (byte 9 X'B4', as an OS/400 end node sends), and
    /// keeps it; an end node peer, or a router that does not allow it,
    /// keeps the network node image.
    #[test]
    fn network_node_peer_gets_end_node_image() {
        let pid = std::process::id();
        let local: QualifiedName = "SNUSNU.SVC".parse().unwrap();
        let peer: QualifiedName = "SOLNET.NN".parse().unwrap();
        for (allowed, peer_nn, image) in [
            (true, true, true),
            (true, false, false),
            (false, true, false),
        ] {
            let octet = 0xd0 + u8::from(allowed) * 2 + u8::from(peer_nn);
            let local_ip = IpAddr::from([127, octet, (pid >> 8) as u8, pid as u8]);
            let peer_ip = IpAddr::from([127, octet.wrapping_add(8), (pid >> 8) as u8, pid as u8]);
            let xids = LocalEeXids::build(
                &local,
                &peer,
                [0xff, 0xf1, 0x23, 0x45],
                1,
                [0x80, 2],
                &router_tower(),
                true,
            )
            .unwrap();
            let mut router = EeLdlcEndpoint::bind(local_ip, peer_ip, xids).unwrap();
            if allowed {
                router.allow_end_node_image();
            }
            // An OS/400 network node: the peripheral border node bit in its
            // otherwise neutral first XID3, then the network node bits.
            let (mut pre, mut np) = (peer_xid_for(&peer, false), peer_xid_for(&peer, true));
            if peer_nn {
                pre[10] |= 0x08;
                np[9] |= 0x70;
            }
            let now = Instant::now();
            negotiate(&mut router, &pre, &np, now);
            if peer_nn {
                // OS/400 repeats its prenegotiation XID3 with the network
                // node bits (X'F8') until it sees an end node negotiating.
                let mut again = pre.clone();
                again[9] |= 0x70;
                let peer = std::net::UdpSocket::bind((peer_ip, CONTROL_PORT)).unwrap();
                peer.set_read_timeout(Some(std::time::Duration::from_secs(2)))
                    .unwrap();
                router.process(control(&again, 0xaf), now).unwrap();
                let mut reply = [0u8; 512];
                let (size, _) = peer.recv_from(&mut reply).unwrap();
                assert!(size > 12, "XID3 reply");
                assert_eq!(
                    reply[3 + 9],
                    if image { 0xb4 } else { 0xc8 },
                    "repeated prenegotiation answered, allowed={allowed}"
                );
                router.process(control(&np, 0xaf), now).unwrap();
            }
            let done = [vec![4, 4, 3], XidDone::Request.encode().to_vec()].concat();
            router
                .process(Datagram::decode(CONTROL_PORT, done).unwrap(), now)
                .unwrap();
            assert_eq!(
                router.phase(),
                Phase::Active,
                "allowed={allowed} nn={peer_nn}"
            );
            assert_eq!(
                router.presents_end_node_image(),
                image,
                "allowed={allowed} nn={peer_nn}"
            );
            let sent = router.xids.as_ref().unwrap().negotiation[9];
            assert_eq!(
                sent,
                if image { 0xb4 } else { 0xf4 },
                "allowed={allowed} nn={peer_nn}"
            );
            let pre_sent = router.xids.as_ref().unwrap().prenegotiation[9];
            assert_eq!(
                pre_sent,
                if image { 0x88 } else { 0xc8 },
                "allowed={allowed} nn={peer_nn}"
            );
            if image {
                let bootstrap = router.control_bootstrap().unwrap();
                assert!(
                    bootstrap.is_some(),
                    "control bootstrap with the end node image"
                );
            }
        }
    }

    /// Send raw LDLC control bytes (DSAP, SSAP, control, information)
    /// from `endpoint` to its peer, as a scripted IBM i does.
    pub(crate) fn send_control_bytes(endpoint: &EeLdlcEndpoint, bytes: &[u8]) {
        endpoint
            .sockets
            .send(
                endpoint.peer_ip,
                &Datagram::decode(CONTROL_PORT, bytes.to_vec()).unwrap(),
            )
            .unwrap();
    }

    /// The next control datagram `endpoint` receives.
    fn received(endpoint: &mut EeLdlcEndpoint) -> Datagram {
        for _ in 0..1000 {
            if let Some((_, datagram)) = endpoint.sockets.receive().unwrap() {
                return datagram;
            }
            std::thread::sleep(Duration::from_millis(1));
        }
        panic!("no EE datagram received");
    }

    /// OS/400 varies off its EE controller with a DISC whose SSAP has the
    /// response bit set, then a null XID response (lab capture: X'04 05
    /// 53', X'04 05 BF'). The DISC takes the link down and is answered
    /// with DM; the XID response is discarded; a repeated DISC is answered
    /// again without another generation; the next XID command is answered.
    #[test]
    fn os400_vary_off_disc_takes_the_link_down() {
        let pid = std::process::id();
        let local_ip = IpAddr::from([127, 0xe0, (pid >> 8) as u8, pid as u8]);
        let peer_ip = IpAddr::from([127, 0xe1, (pid >> 8) as u8, pid as u8]);
        let (mut router, mut peer) = active_pair(local_ip, peer_ip);
        let generation = router.generation();
        let send = send_control_bytes;
        // Loopback UDP: the datagram is there well within the pause.
        let poll = |router: &mut EeLdlcEndpoint| {
            std::thread::sleep(Duration::from_millis(20));
            assert!(router.poll(Instant::now()).unwrap().is_none());
        };

        send(&peer, &[4, 5, 0x53]);
        poll(&mut router);
        assert_eq!(router.phase(), Phase::Down);
        assert_ne!(router.generation(), generation);
        let dm = received(&mut peer);
        assert_eq!(dm.payload, [4, 5, 0x1f]);

        let down = router.generation();
        send(&peer, &[4, 5, 0xbf]);
        poll(&mut router);
        send(&peer, &[4, 5, 0x53]);
        poll(&mut router);
        assert_eq!(received(&mut peer).payload, [4, 5, 0x1f]);
        assert_eq!(router.phase(), Phase::Down);
        assert_eq!(router.generation(), down);

        // The controller varied on again: a null XID command is answered.
        send(&peer, &[4, 4, 0xbf]);
        poll(&mut router);
        assert_eq!(received(&mut peer).payload, [4, 5, 0xbf]);
    }

    /// Returns (router, peer). Stale XID answers each endpoint sent toward
    /// the other during activation are drained.
    pub(crate) fn active_pair(
        local_ip: IpAddr,
        peer_ip: IpAddr,
    ) -> (EeLdlcEndpoint, EeLdlcEndpoint) {
        active_pair_named(local_ip, peer_ip, "SOLNET.SNAA", "SOLNET.SNAB")
    }

    /// As `active_pair`, with the router presenting `local` (a network
    /// node, as for SNUSNU.SVC) to the end node `peer`.
    pub(crate) fn active_pair_named(
        local_ip: IpAddr,
        peer_ip: IpAddr,
        local: &str,
        peer: &str,
    ) -> (EeLdlcEndpoint, EeLdlcEndpoint) {
        let local: QualifiedName = local.parse().unwrap();
        let peer: QualifiedName = peer.parse().unwrap();
        let router_xids = LocalEeXids::build(
            &local,
            &peer,
            [0xff, 0xf1, 0x23, 0x45],
            1,
            [0x80, 2],
            &router_tower(),
            true,
        )
        .unwrap();
        let peer_xids = LocalEeXids {
            prenegotiation: peer_xid_for(&peer, false),
            negotiation: peer_xid_for(&peer, true),
            expected_peer_cp: None,
        };
        let (router_pre, router_np) = (
            router_xids.prenegotiation.clone(),
            router_xids.negotiation.clone(),
        );
        let now = Instant::now();
        let mut router = EeLdlcEndpoint::bind(local_ip, peer_ip, router_xids).unwrap();
        let mut scripted = EeLdlcEndpoint::bind(peer_ip, local_ip, peer_xids).unwrap();
        let mut peer_pre = peer_xid_for(&peer, false);
        peer_pre[2..6].fill(0); // V5R4 assigns its node ID in a later NP XID.
        activate_secondary(&mut router, &peer_pre, &peer_xid_for(&peer, true), now);
        activate_primary(&mut scripted, &router_pre, &router_np, now);
        for endpoint in [&mut router, &mut scripted] {
            for _ in 0..64 {
                if let Ok(None) = endpoint.sockets.receive() {
                    break;
                }
            }
        }
        (router, scripted)
    }
}
