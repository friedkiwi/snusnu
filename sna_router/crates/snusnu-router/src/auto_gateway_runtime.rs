//! The automatic TCP62 gateway: one MPTN listener, its relayed sessions and
//! the concentrator-initiated converter toward the MPTN peer.
//!
//! A TCP62 Connect names LUs, not APPN control points. The virtual APPN link
//! toward the peer therefore uses the CP of an actual route's `hosting_cp`;
//! it cannot be guessed from the target LU name.

use crate::{
    config::{self, MptnGatewayConfig},
    local_status::{self, CircuitStatus},
    mptn_discovery::{MptnDiscovery, MptnDiscoverySnapshot, DISCOVERY_LEASE},
    mptn_gateway_port::{GatewayConfig, GatewayEvent, MptnGatewayPort, UNOWNED_ASSOCIATION_ID},
    mptn_outbound_port::OutboundEndpoint,
    mptn_session_carrier::{GuestAdmission, MptnRelayMux},
    mptn_ws_reverse::{AutoReverseWsSession, ReverseWsConfig},
    remote::{AutoWsHub, Config as RemoteConfig, WsRoutePort},
    routing::IdentityObservation,
    session_relay::SENSE_RESOURCE_UNAVAILABLE,
    ws_native_responder::WsNativeResponder,
};

use router_core::{
    xid3::{Role, Xid3},
    xid3_local::LocalLlcProfile,
};
use std::{
    collections::{HashSet, VecDeque},
    io,
    net::SocketAddr,
    time::{Duration, Instant},
};
use transport_ip_sna::{
    mptn_compensations::CompensationSet, mptn_ingress::IngressOffer,
    mptn_management_responder::V5Options,
};
use transport_ws::wire;

/// EBADF and ENOTSOCK mean a shared listener or UDP socket descriptor is no
/// longer usable. Association protocol errors and temporary socket errors do
/// not prove that every LU behind this gateway disappeared.
pub(crate) fn confirmed_mptn_transport_failure(error: &io::Error) -> bool {
    #[cfg(target_os = "linux")]
    {
        matches!(error.raw_os_error(), Some(9 | 88))
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = error;
        false
    }
}

fn stable_hash(seed: &[u8], netid: &str, name: &str) -> u64 {
    let mut hash = 0xcbf29ce484222325u64;
    for byte in seed
        .iter()
        .copied()
        .chain([0xff])
        .chain(netid.bytes())
        .chain([0xff])
        .chain(name.bytes())
    {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(0x100000001b3);
    }
    hash
}

/// Build a virtual native APPN profile for a selected MPTN session. This
/// node ID belongs to the router's virtual link, not to the OS/400 peer.
pub(crate) fn virtual_xid(
    cp: &wire::SnaName,
    seed: &[u8],
    configured_station: Option<&str>,
    configured_node_id: Option<&str>,
    tg_number: u8,
) -> io::Result<Xid3> {
    let cp_qualified = format!("{}.{}", cp.netid, cp.name);
    config::parse_cp(&cp_qualified)?;
    let station = configured_station
        .filter(|value| !value.is_empty())
        .unwrap_or(&cp.name);
    let node_id = if let Some(value) = configured_node_id.filter(|value| !value.is_empty()) {
        if value.len() != 8 || !value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "gateway local_node_id must be eight hex digits",
            ));
        }
        u32::from_str_radix(value, 16).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidInput, "invalid gateway local_node_id")
        })?
    } else {
        0xfff00000 | ((stable_hash(seed, &cp.netid, &cp.name) as u32) & 0x000fffff)
    };
    LocalLlcProfile {
        cp_name: cp_qualified,
        station_name: station.into(),
        node_id: node_id.to_be_bytes(),
        tg_number,
        max_receive_btu: 1496,
        max_iframes_before_ack: 1,
        role: Role::Secondary,
    }
    .build()
    .map_err(|error| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("virtual XID3: {error}"),
        )
    })
}

/// One TCP62 listener with its relayed sessions and reverse WebSocket circuit.
/// The owning runtime calls `poll_once` alongside LLC and upstream polling.
pub(crate) struct AutoMptnGateway<'a> {
    config: &'a MptnGatewayConfig,
    listener: MptnGatewayPort,
    reverse: Option<AutoReverseWsSession>,
    reverse_status_id: Option<String>,
    udp_leased: bool,
    transport_healthy: bool,
    identity_observations: Vec<(u64, String, IdentityObservation)>,
    closed_local_attachments: Vec<(u64, String)>,
    management_lus: Vec<(String, String, String)>,
    discovery: MptnDiscovery,
    /// Sessions with concentrator LUs, each relayed end to end on its own
    /// circuit (SNASVCMG included).
    relay: MptnRelayMux,
    relay_events: VecDeque<(u64, GatewayEvent)>,
}

impl Drop for AutoMptnGateway<'_> {
    fn drop(&mut self) {
        self.relay.shutdown(&mut self.listener);
        if let Some(status) = crate::status() {
            if let Some(id) = &self.reverse_status_id {
                status.remove_circuit(id);
            }
        }
    }
}

impl<'a> AutoMptnGateway<'a> {
    pub(crate) fn bind(config: &'a MptnGatewayConfig) -> io::Result<Self> {
        Self::bind_on_port(config, 397)
    }

    fn bind_on_port(config: &'a MptnGatewayConfig, port: u16) -> io::Result<Self> {
        let required =
            CompensationSet::from_codes(&[0, 1, 3, 0x10, 0x20, 0x83]).map_err(io::Error::other)?;
        let mut listener = MptnGatewayPort::bind_dynamic(GatewayConfig {
            local: SocketAddr::new(config.local_ip, port),
            peer_ip: config.peer_ip,
            source_lu: config.source_lu.clone(),
            destination_lu: config.destination_lu.clone(),
            available_compensations: required,
            options: V5Options {
                son_handler: false,
                keepalive_handler: false,
            },
            cnos_mode: String::new(),
            cnos_limit: 8,
            allow_resumed_user: true,
        })?;
        if !config.peer_cp.is_empty() {
            listener.set_expected_peer_cp(config.peer_cp.clone());
        }
        Ok(Self {
            config,
            listener,
            reverse: None,
            reverse_status_id: None,
            udp_leased: false,
            transport_healthy: true,
            identity_observations: Vec::new(),
            closed_local_attachments: Vec::new(),
            management_lus: Vec::new(),
            discovery: MptnDiscovery::new(DISCOVERY_LEASE)?,
            relay: MptnRelayMux::new(config.id.clone()),
            relay_events: VecDeque::new(),
        })
    }

    /// A listener on a free port that connects to the guest on
    /// `outbound_peer_port`; returns its address.
    #[cfg(test)]
    pub(crate) fn bind_for_test(
        config: &'a MptnGatewayConfig,
        outbound_peer_port: u16,
    ) -> io::Result<(Self, SocketAddr)> {
        let mut gateway = Self::bind_on_port(config, 0)?;
        gateway.listener.set_outbound_peer_port(outbound_peer_port);
        let address = gateway.listener.listener_address()?;
        Ok((gateway, address))
    }

    pub(crate) fn id(&self) -> &str {
        &self.config.id
    }

    pub(crate) fn configured_local_cp(&self) -> io::Result<Option<wire::SnaName>> {
        if self.config.local_cp.is_empty() {
            Ok(None)
        } else {
            config::parse_cp(&self.config.local_cp).map(Some)
        }
    }

    pub(crate) fn outbound_endpoint(&self) -> OutboundEndpoint {
        OutboundEndpoint {
            local_ip: self.config.local_ip,
            peer_ip: self.config.peer_ip,
        }
    }

    pub(crate) fn take_identity_observations(&mut self) -> Vec<(u64, String, IdentityObservation)> {
        std::mem::take(&mut self.identity_observations)
    }

    pub(crate) fn take_closed_local_attachments(&mut self) -> Vec<(u64, String)> {
        std::mem::take(&mut self.closed_local_attachments)
    }

    /// Validated management Connect names make a cold local MPTN peer's LU
    /// visible before it starts any user BIND. CP comes from FQPCID.
    pub(crate) fn take_management_lus(&mut self) -> Vec<(String, String, String)> {
        std::mem::take(&mut self.management_lus)
    }

    /// Complete, attachment-owned LU/CP reachability after a membership change.
    pub(crate) fn take_discovery_snapshot(&mut self) -> Option<MptnDiscoverySnapshot> {
        self.discovery.take_changed_snapshot()
    }

    pub(crate) fn withdraw_discovery(&mut self) -> io::Result<()> {
        self.discovery.withdraw_all()
    }

    pub(crate) fn discovery_available(&self) -> bool {
        self.transport_healthy
    }

    /// A successful outbound SNASVCMG exchange proves the configured LU is
    /// reachable. Its CP still comes from the operator's explicit assertion.
    pub(crate) fn observe_configured_probe(
        &mut self,
        lu: router_core::session::QualifiedName,
        cp: router_core::session::QualifiedName,
    ) -> io::Result<()> {
        if !self.transport_healthy {
            return Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "MPTN listener unavailable",
            ));
        }
        self.discovery.observe(lu, cp, Instant::now())
    }

    pub(crate) fn udp_available(&self) -> bool {
        !self.udp_leased && self.reverse.is_none() && self.relay.session_count() == 0
    }

    /// The concentrator LUs (network-qualified) whose sessions this
    /// gateway relays end to end. Empty while the concentrator is
    /// unreachable.
    pub(crate) fn set_relay_destinations(&mut self, lus: HashSet<String>) {
        self.listener.set_relay_destinations(lus);
    }

    /// Relayed sessions: process the listener events queued by
    /// `poll_once`, then move units between circuits and associations.
    /// Bound guest sessions prove their source LU reachable behind this
    /// gateway.
    pub(crate) fn step_relay(
        &mut self,
        mut hub: Option<&mut AutoWsHub>,
        admit: &mut GuestAdmission<'_>,
    ) -> io::Result<bool> {
        let mut progress = false;
        while let Some((id, event)) = self.relay_events.pop_front() {
            progress = true;
            self.relay
                .tcp_event(&mut self.listener, hub.as_deref_mut(), admit, id, event)?;
            if id != UNOWNED_ASSOCIATION_ID {
                self.listener.take_completed_user_records_for(id);
            }
        }
        progress |= self.relay.pump(&mut self.listener)?;
        let now = Instant::now();
        for (lu, cp) in self.relay.bound_guests() {
            match cp.parse() {
                Ok(cp) => {
                    if let Err(error) = self.discovery.observe(lu.clone(), cp, now) {
                        tracing::debug!(gateway = %self.config.id, lu = %lu, %error,
                            "relayed TCP62 guest LU not published");
                    }
                }
                Err(_) => {
                    tracing::debug!(gateway = %self.config.id, lu = %lu, cp,
                        "relayed TCP62 guest CP is invalid");
                }
            }
        }
        Ok(progress)
    }

    /// A concentrator session toward a guest LU learned on this gateway:
    /// its BIND becomes an outbound TCP62 association.
    pub(crate) fn relay_incoming_open(
        &mut self,
        hub: &mut AutoWsHub,
        open: wire::IncomingOpen,
    ) -> io::Result<()> {
        if self.udp_leased {
            // UDP/397 belongs to a detached session: expedited data and
            // Aborts for a relayed association would not arrive.
            return hub.reject_incoming(&open, wire::OpenFailure::Busy);
        }
        self.relay.incoming_open(hub, open)
    }

    #[cfg(test)]
    pub(crate) fn relay_session_count(&self) -> usize {
        self.relay.session_count()
    }

    /// The concentrator connection is gone: relayed sessions end.
    pub(crate) fn close_relay_circuits(&mut self) {
        self.relay.close_circuits();
    }

    /// The router is stopping. From now on every Connect on TCP/397, user
    /// or management, gets a negative response (-RSP(BIND) X'08010000'),
    /// and concentrator opens toward the guest are refused as busy.
    /// Relayed sessions end: a bound one with a cleanup UNBIND in a TCP62
    /// Abort, one whose BIND is unanswered with a negative response. A
    /// concentrator-initiated conversion closes. The listener itself
    /// closes when the gateway is dropped.
    pub(crate) fn begin_shutdown(&mut self) {
        self.listener.begin_drain(SENSE_RESOURCE_UNAVAILABLE);
        self.relay.begin_shutdown();
        if let Some(mut reverse) = self.reverse.take() {
            if let Err(error) = reverse.close() {
                tracing::debug!(gateway = %self.config.id, %error,
                    "concentrator to TCP62 circuit close at shutdown");
            }
            self.clear_reverse_status();
            self.release_udp();
        }
    }

    /// Whether every relayed session has ended and its final TCP62 output
    /// (Abort or negative Connect response) has been written.
    pub(crate) fn shutdown_quiesced(&self) -> bool {
        self.relay.quiesced() && self.relay_events.is_empty() && !self.listener.closing()
    }

    /// The router is stopping: refuse a user offer still held for routing
    /// with a negative Connect response (-RSP(BIND) X'08010000').
    pub(crate) fn refuse_offer(&mut self, association: u64) -> io::Result<()> {
        tracing::info!(gateway = %self.config.id, association,
            "TCP62 user BIND refused: the router is stopping");
        self.listener
            .refuse_user_for(association, SENSE_RESOURCE_UNAVAILABLE)
    }

    /// Poll one transport event while progressing the reverse circuit. A
    /// validated user BIND is returned to the owning fabric for destination
    /// selection; it remains pending in the TCP62 association until accepted.
    pub(crate) fn poll_once(&mut self) -> io::Result<Option<(u64, IngressOffer)>> {
        self.discovery.expire(Instant::now())?;
        if let Some(reverse) = &mut self.reverse {
            match reverse.poll_once() {
                Ok(true) => {
                    if reverse.is_active() {
                        if let (Some(status), Some(id)) = (crate::status(), &self.reverse_status_id)
                        {
                            if let Some(mut circuit) =
                                status.snapshot().circuits.into_iter().find(|circuit| {
                                    &circuit.id == id && circuit.state != "connected"
                                })
                            {
                                circuit.state = "connected".into();
                                circuit.last_change_ms = local_status::now_ms();
                                status.upsert_circuit(circuit);
                            }
                        }
                    }
                }
                Ok(false) => {
                    self.reverse = None;
                    self.clear_reverse_status();
                    self.release_udp();
                }
                Err(error) => {
                    tracing::warn!(gateway = %self.config.id, error = %error,
                        "automatic concentrator to TCP62 circuit failed");
                    self.reverse = None;
                    self.clear_reverse_status();
                    self.release_udp();
                }
            }
        }
        let busy = self.relay.busy_associations();
        let can_accept = |id| !busy.contains(&id);
        let event_result = if self.udp_leased {
            self.listener.poll_tcp_only_with_credit(can_accept)
        } else {
            self.listener.poll_association_once_with_credit(can_accept)
        };
        let event = match event_result {
            Ok(event) => {
                self.transport_healthy = true;
                event
            }
            Err(error) => {
                if confirmed_mptn_transport_failure(&error) {
                    self.transport_healthy = false;
                    self.discovery.withdraw_all()?;
                }
                return Err(error);
            }
        };
        let Some((id, event)) = event else {
            return Ok(None);
        };
        if matches!(&event, GatewayEvent::ManagementReady) {
            if let Some(lus) = self.listener.take_management_lus() {
                let source: router_core::session::QualifiedName = lus.0.parse().map_err(|_| {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        "invalid MPTN management source LU",
                    )
                })?;
                let cp = lus.2.parse().map_err(|_| {
                    io::Error::new(io::ErrorKind::InvalidData, "invalid MPTN management CP")
                })?;
                self.discovery.observe(source, cp, Instant::now())?;
                self.management_lus.push(lus);
            }
        }
        if self.relay.owns(id) || self.listener.is_relay_association(id) {
            if self.udp_leased && matches!(event, GatewayEvent::UserBind(_)) {
                self.listener.close_association_for(id)?;
                tracing::warn!(gateway = %self.config.id, association = id,
                    "relayed TCP62 BIND refused while UDP/397 belongs to another circuit");
            } else {
                self.relay_events.push_back((id, event));
            }
            return Ok(None);
        }
        match event {
            GatewayEvent::UserBind(offer) if !self.udp_leased => {
                let (source, _) = Self::offer_lus(&offer)?;
                let source = source.parse().map_err(|_| {
                    io::Error::new(io::ErrorKind::InvalidData, "invalid MPTN user source LU")
                })?;
                let cp = offer.peer_cp().parse().map_err(|_| {
                    io::Error::new(io::ErrorKind::InvalidData, "invalid MPTN user CP")
                })?;
                if !self
                    .discovery
                    .refresh_if_known(&source, &cp, Instant::now())?
                {
                    tracing::debug!(gateway = %self.config.id, source_lu = %source, source_cp = %cp,
                        "TCP62 user BIND lacks matching completed management proof");
                }
                Ok(Some((id, offer)))
            }
            GatewayEvent::UserBind(_) => {
                self.listener.close_association_for(id)?;
                tracing::warn!(gateway = %self.config.id, association = id,
                    "TCP62 offer rejected while UDP/397 belongs to another circuit");
                Ok(None)
            }
            GatewayEvent::ManagementReady | GatewayEvent::Closed => Ok(None),
            GatewayEvent::Rejected(reason) => {
                tracing::warn!(gateway = %self.config.id, association = id, reason,
                    "automatic TCP62 association rejected");
                Ok(None)
            }
            _ => {
                self.listener.close_association_for(id)?;
                Ok(None)
            }
        }
    }

    pub(crate) fn offer_lus(offer: &IngressOffer) -> io::Result<(String, String)> {
        MptnGatewayPort::offer_lus(offer)
    }

    pub(crate) fn reject_offer(&mut self, association: u64, reason: &str) -> io::Result<()> {
        tracing::warn!(gateway = %self.config.id, association, reason,
            "automatic TCP62 offer has no route");
        self.listener.close_association_for(association)
    }

    pub(crate) fn offer_is_pending(&self, association: u64, offer: &IngressOffer) -> bool {
        self.listener.has_pending_offer(association, offer)
    }

    /// One UDP socket reader owns expedited and keepalive traffic at a time.
    /// The lease must be returned when an outbound session closes.
    pub(crate) fn lease_udp(&mut self) -> io::Result<std::net::UdpSocket> {
        if !self.udp_available() {
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "gateway UDP/397 is already owned by an active circuit",
            ));
        }
        let socket = self.listener.clone_udp_socket()?;
        self.udp_leased = true;
        Ok(socket)
    }

    pub(crate) fn release_udp(&mut self) {
        self.udp_leased = false;
    }

    /// Move one validated inbound TCP62 user association into an independent
    /// EE session source. The listener keeps its management associations and
    /// switches to TCP-only polling while the source owns UDP/397.
    pub(crate) fn detach_user_for_hpr(
        &mut self,
        association: u64,
        offer: &IngressOffer,
    ) -> io::Result<(
        crate::mptn_gateway_port::DetachedUserAssociation,
        std::net::UdpSocket,
    )> {
        let udp = self.lease_udp()?;
        match self.listener.detach_validated_user_for(association, offer) {
            Ok(detached) => Ok((detached, udp)),
            Err(error) => {
                self.release_udp();
                Err(error)
            }
        }
    }

    fn clear_reverse_status(&mut self) {
        if let Some(id) = self.reverse_status_id.take() {
            if let Some(status) = crate::status() {
                status.remove_circuit(&id);
            }
        }
    }

    /// Start an authenticated concentrator circuit toward this gateway's
    /// MPTN peer. The caller has already selected the local hosted LU and
    /// obtained a private WebSocket port from AutoWsHub.
    #[allow(clippy::too_many_arguments)] // Incoming circuit carries two qualified LU/CP identities.
    pub(crate) fn start_from_ws(
        &mut self,
        mut ws: WsRoutePort,
        hosted_lu: &wire::SnaName,
        hosted_cp: &wire::SnaName,
        source_lu: &wire::SnaName,
        source_cp: &wire::SnaName,
        seed: &[u8],
        timeout: Duration,
    ) -> io::Result<()> {
        if !self.udp_available() || timeout.is_zero() {
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "TCP62 gateway is busy",
            ));
        }
        let incoming = ws.take_inbound_open().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "WebSocket circuit has no incoming Open",
            )
        })?;
        if source_lu.netid != source_cp.netid || hosted_lu.netid != hosted_cp.netid {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "automatic reverse LU and hosting CP NETIDs differ",
            ));
        }
        let xid = virtual_xid(
            hosted_cp,
            seed,
            Some(&self.config.local_station),
            Some(&self.config.local_node_id),
            self.config.tg_number,
        )?;
        let hosted_cp_name = format!("{}.{}", hosted_cp.netid, hosted_cp.name);
        let hosted_lu_name = format!("{}.{}", hosted_lu.netid, hosted_lu.name);
        let source_cp_name = format!("{}.{}", source_cp.netid, source_cp.name);
        let source_lu_name = format!("{}.{}", source_lu.netid, source_lu.name);
        let reverse = ReverseWsConfig {
            remote: RemoteConfig {
                url: String::new(),
                bearer: String::new(),
                local_cp: hosted_cp.clone(),
                target_cp: source_cp.clone(),
                target_lu: Some(source_lu.clone()),
            },
            hosted_cp: hosted_cp_name.clone(),
            hosted_lu: hosted_lu_name.clone(),
            source_cp: source_cp_name.clone(),
            source_lu: source_lu_name.clone(),
            local_station: if self.config.local_station.is_empty() {
                hosted_cp.name.clone()
            } else {
                self.config.local_station.clone()
            },
            local_node_id: xid.node_id(),
            tg_number: self.config.tg_number,
            user_tp: [0; 4],
            user_mode: None,
            endpoint: OutboundEndpoint {
                local_ip: self.config.local_ip,
                peer_ip: self.config.peer_ip,
            },
            timeout,
        };
        let responder = WsNativeResponder::new(
            ws,
            xid,
            &hosted_cp_name,
            &source_cp_name,
            &source_lu_name,
            &hosted_lu_name,
        )?;
        let socket = self.lease_udp()?;
        match AutoReverseWsSession::new(reverse, responder, socket, Instant::now() + timeout) {
            Ok(session) => {
                self.reverse = Some(session);
                let status_id = format!(
                    "mptn:{}:inbound:{}",
                    self.config.id,
                    incoming
                        .circuit_id
                        .iter()
                        .map(|byte| format!("{byte:02x}"))
                        .collect::<String>()
                );
                if let Some(status) = crate::status() {
                    status.upsert_circuit(CircuitStatus {
                        id: status_id.clone(),
                        ingress: format!("concentrator:{source_lu_name}"),
                        egress: format!("mptn:{}:{hosted_lu_name}", self.config.id),
                        state: "opening".into(),
                        bytes_in: 0,
                        bytes_out: 0,
                        last_change_ms: local_status::now_ms(),
                    });
                }
                self.reverse_status_id = Some(status_id);
                tracing::info!(gateway = %self.config.id,
                    circuit_id = ?incoming.circuit_id,
                    source_lu = %source_lu_name, hosted_lu = %hosted_lu_name,
                    "automatic concentrator circuit selected TCP62 destination");
                Ok(())
            }
            Err(error) => {
                self.release_udp();
                Err(error)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_lost_shared_descriptors_confirm_attachment_failure() {
        #[cfg(target_os = "linux")]
        {
            assert!(confirmed_mptn_transport_failure(
                &io::Error::from_raw_os_error(9)
            ));
            assert!(confirmed_mptn_transport_failure(
                &io::Error::from_raw_os_error(88)
            ));
            for code in [4, 11, 24, 104] {
                assert!(!confirmed_mptn_transport_failure(
                    &io::Error::from_raw_os_error(code)
                ));
            }
        }
        assert!(!confirmed_mptn_transport_failure(&io::Error::new(
            io::ErrorKind::InvalidData,
            "bad BIND"
        )));
    }

    fn name(netid: &str, name: &str) -> wire::SnaName {
        wire::SnaName {
            netid: netid.into(),
            name: name.into(),
        }
    }

    #[test]
    fn generated_virtual_xid_uses_router_cp() {
        let cp = name("QABOB", "RGATEWAY");
        let xid = virtual_xid(&cp, b"seed", None, None, 1).unwrap();
        assert_eq!(xid.cp_name().unwrap(), format!("{}.{}", cp.netid, cp.name));
        assert!(virtual_xid(&cp, b"seed", None, Some("bad"), 1).is_err());
    }

    #[test]
    fn detached_mptn_source_exclusively_leases_udp_until_release() {
        let config: crate::config::RouterConfig = toml::from_str(
            "[[mptn]]\nprofile='gateway'\nid='test'\nlocal_ip='127.0.0.1'\npeer_ip='127.0.0.2'\n",
        )
        .unwrap();
        let mut gateway = AutoMptnGateway::bind_on_port(&config.mptn_gateway[0], 0).unwrap();
        assert!(gateway.udp_available());
        let leased = gateway.lease_udp().unwrap();
        assert!(!gateway.udp_available());
        assert_eq!(
            gateway.lease_udp().unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        drop(leased);
        gateway.release_udp();
        assert!(gateway.udp_available());
    }
}
