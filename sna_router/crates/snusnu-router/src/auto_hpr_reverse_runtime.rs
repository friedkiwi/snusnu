//! One reverse SessionV1 circuit from a concentrator to an adjacent EE peer.
//!
//! The WebSocket circuit and HPR RTP connections share `SessionSwitch` with
//! guest-originated sessions. The first BIND is held as a leased fabric event
//! until RouteSetup and user RTP have actually carried it to the peer.
//!
//! Several reverse sessions run at once. As in HPR, sessions with the same
//! COS and route share one locally originated user RTP connection: the
//! first session's BIND rides the connection setup, later sessions send a
//! subsequent BIND on it (and skip RouteSetup when the connection already
//! exists). Each session ends on its own; the connection is released with
//! its last session.

use std::{
    collections::VecDeque,
    io,
    time::{Duration, Instant},
};

use router_core::{
    fid2_bind::{classify_reduced_bind, BindClass},
    hpr_control_bootstrap::HprControlBootstrap,
    hpr_route_setup_initiator::DirectLinkMetrics,
    hpr_rtp_outbound_setup::UserSetupConfig,
    hpr_session_adapter::{negotiated_fixed_windows, HprSessionRole},
    hpr_session_address::RtpObservation,
    session::{QualifiedName, SessionEvent, SessionIdentity, SessionUnit},
    session_fabric::AdapterId,
};

use crate::{
    auto_hpr_reverse::ReverseHprUser,
    auto_hpr_runtime::{from_session_wire, to_session_wire},
    ee_ldlc_endpoint::EeLdlcEndpoint,
    hpr_management_initiator::HprManagementInitiator,
    hpr_rtp_port::{HprRtpPort, RtpIngress, RtpIngressKind, UserOutLease},
    hpr_session_source::{SessionSource, SourceUpdate},
    remote::{SessionWsPort, SessionWsUpdate},
    session_switch::{SessionSwitch, SwitchError, HPR_ADAPTER, WS_ADAPTER},
};

const MAX_EARLY_USER_BIUS: usize = 16;
const MAX_EARLY_USER_BYTES: usize = 64 * 1024;
const MANAGEMENT_TIMEOUT: Duration = Duration::from_secs(30);
const ASSIGNOR: u64 = 1 << 63;
const MANAGEMENT_SA: u64 = 1 << 61;
const ADDRESS_BITS: u64 = (1 << 61) - 1;

fn invalid(reason: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, reason.into())
}

fn switch_error(context: &str, error: SwitchError) -> io::Error {
    invalid(format!("{context}: {error:?}"))
}

pub(crate) struct WsSessionSource {
    port: SessionWsPort,
    pending: Option<SourceUpdate>,
}

impl WsSessionSource {
    pub(crate) fn new(port: SessionWsPort) -> Self {
        Self {
            port,
            pending: None,
        }
    }
}

impl SessionSource for WsSessionSource {
    fn poll(&mut self) -> io::Result<Option<SourceUpdate>> {
        if let Some(update) = &self.pending {
            return Ok(Some(update.clone()));
        }
        self.pending = match self.port.poll()? {
            Some(SessionWsUpdate::Event(wire)) => {
                Some(SourceUpdate::Event(from_session_wire(wire)?))
            }
            Some(SessionWsUpdate::Closed) => Some(SourceUpdate::Closed),
            Some(SessionWsUpdate::Opened) | None => None,
        };
        Ok(self.pending.clone())
    }

    fn complete_received(&mut self, charge: bool) -> io::Result<()> {
        if !matches!(self.pending, Some(SourceUpdate::Event(_))) {
            return Err(invalid("WebSocket source has no event to complete"));
        }
        if charge {
            self.port.complete_received(1)?;
        }
        self.pending = None;
        Ok(())
    }

    fn send(&mut self, event: &SessionEvent) -> io::Result<bool> {
        let Some(wire) = to_session_wire(event) else {
            return Ok(true);
        };
        let sent = self.port.send(wire)?;
        let _ = self.port.take_completed_send_count();
        Ok(sent)
    }

    fn close(&mut self) -> io::Result<()> {
        self.port.close()
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Phase {
    AwaitBind,
    SendRoute,
    AwaitRoute,
    SendManagement,
    AwaitManagementCie,
    ManagementActive,
    SendUser,
    AwaitUserCie,
    Active,
    Done,
}

pub(crate) struct ReverseRuntime {
    identity: SessionIdentity,
    source: Box<dyn SessionSource>,
    source_adapter: AdapterId,
    bootstrap: HprControlBootstrap,
    handle: u64,
    tg_number: u8,
    pcid: [u8; 8],
    local_user_nce_label: Vec<u8>,
    local_user_nce_instance: [u8; 4],
    metrics: DirectLinkMetrics,
    phase: Phase,
    reverse: Option<ReverseHprUser>,
    user_config: Option<UserSetupConfig>,
    management: Option<HprManagementInitiator>,
    management_started: Option<Instant>,
    pending_credit: Option<SessionEvent>,
    early_user: VecDeque<RtpIngress>,
    early_user_bytes: usize,
    source_closed: bool,
    /// This session's hold on its outbound user RTP connection.
    user_lease: Option<UserOutLease>,
    /// The private connection carrying hop-local CP management.
    management_lease: Option<u64>,
    /// This session started the link's outbound RouteSetup connection.
    route_opener: bool,
    /// Carry the session whole (`ReverseHprUser::with_mode`): no CP
    /// management is generated toward the peer.
    relayed: bool,
    /// The peer is a network node: SVC may relay sessions to LUs it owns
    /// that nobody publishes, on its CP route.
    network_node_peer: bool,
}

impl ReverseRuntime {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn with_source(
        identity: SessionIdentity,
        source: Box<dyn SessionSource>,
        source_adapter: AdapterId,
        bootstrap: HprControlBootstrap,
        handle: u64,
        tg_number: u8,
        pcid: [u8; 8],
        local_user_nce_label: Vec<u8>,
        local_user_nce_instance: [u8; 4],
        metrics: DirectLinkMetrics,
    ) -> Self {
        Self {
            identity,
            source,
            source_adapter,
            bootstrap,
            handle,
            tg_number,
            pcid,
            local_user_nce_label,
            local_user_nce_instance,
            metrics,
            phase: Phase::AwaitBind,
            reverse: None,
            user_config: None,
            management: None,
            management_started: None,
            pending_credit: None,
            early_user: VecDeque::new(),
            early_user_bytes: 0,
            source_closed: false,
            user_lease: None,
            management_lease: None,
            route_opener: false,
            relayed: false,
            network_node_peer: false,
        }
    }

    /// Relay the session whole: the circuit's own SNASVCMG session carries
    /// CNOS, so none is generated here, and pacing runs end to end.
    pub(crate) fn relayed(mut self, relayed: bool) -> Self {
        self.relayed = relayed;
        self
    }

    /// The peer is a network node (the link presents the end node image).
    pub(crate) fn network_node_peer(mut self, network_node: bool) -> Self {
        self.network_node_peer = network_node;
        self
    }

    pub(crate) fn is_done(&self) -> bool {
        self.phase == Phase::Done
    }

    pub(crate) fn handle(&self) -> u64 {
        self.handle
    }

    pub(crate) fn is_relayed(&self) -> bool {
        self.relayed
    }

    /// Whether a UserOut BIU on connection `connection` with FID5 session
    /// address `sa` belongs to this session. The peer answers with our
    /// PLU-assigned address, assignor bit clear.
    pub(crate) fn owns_user_out(&self, connection: u64, sa: u64) -> bool {
        if self.management_lease == Some(connection) {
            return true;
        }
        self.user_lease
            .is_some_and(|lease| lease.id() == connection)
            && sa & !ASSIGNOR & ADDRESS_BITS == self.handle
            && sa & MANAGEMENT_SA == 0
    }

    pub(crate) fn route_reply_key(&self) -> Option<(router_core::ConnectionGeneration, [u8; 8])> {
        (self.phase == Phase::AwaitRoute).then_some((self.bootstrap.generation, self.pcid))
    }

    pub(crate) fn abort_route(&mut self, switch: &mut SessionSwitch) -> io::Result<()> {
        if self.phase != Phase::AwaitRoute {
            return Err(invalid("reverse HPR RouteSetup is not awaiting a reply"));
        }
        switch
            .discard_unopened(self.source_adapter, self.handle)
            .map_err(|error| switch_error("reverse HPR RouteSetup abort", error))?;
        self.phase = Phase::Done;
        self.source.close()?;
        self.source_closed = true;
        Ok(())
    }

    pub(crate) fn on_rtp(
        &mut self,
        message: RtpIngress,
        switch: &mut SessionSwitch,
    ) -> io::Result<()> {
        match message.kind {
            RtpIngressKind::RouteSetup | RtpIngressKind::RouteSetupOut
                if self.phase == Phase::AwaitRoute =>
            {
                let reverse = self
                    .reverse
                    .as_mut()
                    .ok_or_else(|| invalid("reverse HPR RouteSetup lacks BIND"))?;
                let config =
                    reverse.accept_route_reply(message.observation.generation, &message.bytes)?;
                self.user_config = Some(config);
                if self.relayed {
                    self.phase = Phase::SendUser;
                    tracing::info!(handle = self.handle, source_lu = %self.identity.source_lu,
                        target_lu = %self.identity.target_lu, pcid = ?self.pcid,
                        "reverse HPR RouteSetup reply accepted; relaying the BIND");
                    return Ok(());
                }
                let bind = reverse.bind_request();
                let bind_identity = classify_reduced_bind(bind.rh().try_into().unwrap(), bind.ru())
                    .map_err(|error| invalid(format!("reverse management BIND mode: {error:?}")))?
                    .ok_or_else(|| invalid("reverse HPR source has no BIND identity"))?;
                let mode = match bind_identity.class {
                    BindClass::NamedLu62 { mode } => mode,
                    BindClass::Undetermined => String::new(),
                    BindClass::Management { .. } => {
                        return Err(invalid("reverse HPR source used a management BIND"));
                    }
                };
                let source_cp = self
                    .identity
                    .source_cp
                    .as_ref()
                    .ok_or_else(|| invalid("reverse HPR source CP missing"))?;
                let mut token = [0u8; 7];
                token[0] = 0x23;
                token[1..].copy_from_slice(&self.handle.to_be_bytes()[2..]);
                self.management = Some(HprManagementInitiator::new(
                    source_cp,
                    &self.bootstrap.peer.cp,
                    (1u64 << 63) | (1u64 << 61) | self.handle,
                    self.pcid,
                    token,
                    &mode,
                )?);
                self.management_started = Some(Instant::now());
                self.phase = Phase::SendManagement;
                tracing::info!(handle = self.handle, source_lu = %self.identity.source_lu,
                    target_lu = %self.identity.target_lu, mode = %mode, pcid = ?self.pcid,
                    "reverse HPR RouteSetup reply accepted; beginning CP management");
                Ok(())
            }
            RtpIngressKind::UserOut
                if matches!(
                    self.phase,
                    Phase::AwaitManagementCie | Phase::ManagementActive
                ) =>
            {
                if self.phase == Phase::AwaitManagementCie {
                    if self.early_user.len() >= MAX_EARLY_USER_BIUS
                        || message.bytes.len() > MAX_EARLY_USER_BYTES - self.early_user_bytes
                    {
                        return Err(invalid("reverse HPR early management BIU backlog full"));
                    }
                    self.early_user_bytes += message.bytes.len();
                    self.early_user.push_back(message);
                    return Ok(());
                }
                self.observe_management(&message.bytes)
            }
            RtpIngressKind::UserOut if self.phase == Phase::AwaitUserCie => {
                if self.early_user.len() >= MAX_EARLY_USER_BIUS
                    || message.bytes.len() > MAX_EARLY_USER_BYTES - self.early_user_bytes
                {
                    return Err(invalid("reverse HPR early user BIU backlog full"));
                }
                self.early_user_bytes += message.bytes.len();
                self.early_user.push_back(message);
                Ok(())
            }
            RtpIngressKind::UserOut if self.phase == Phase::Active => {
                self.ingest_user(message.observation, &message.bytes, switch)
            }
            _ => Err(invalid("unexpected reverse HPR RTP message")),
        }
    }

    pub(crate) fn pump(
        &mut self,
        link: &EeLdlcEndpoint,
        rtp: &mut HprRtpPort,
        switch: &mut SessionSwitch,
        now_us: u64,
    ) -> io::Result<()> {
        if self.phase == Phase::Done {
            return self.finish(rtp);
        }
        if matches!(
            self.phase,
            Phase::SendManagement | Phase::AwaitManagementCie | Phase::ManagementActive
        ) && self
            .management_started
            .is_some_and(|started| started.elapsed() >= MANAGEMENT_TIMEOUT)
        {
            tracing::warn!(handle = self.handle, source_cp = ?self.identity.source_cp,
                target_cp = %self.bootstrap.peer.cp, phase = ?self.phase,
                "reverse HPR CP management timed out");
            switch
                .discard_unopened(self.source_adapter, self.handle)
                .map_err(|error| switch_error("reverse HPR management timeout", error))?;
            self.phase = Phase::Done;
            return self.finish(rtp);
        }
        self.poll_source(switch)?;
        if self.phase == Phase::Done {
            return self.finish(rtp);
        }
        if self.phase == Phase::SendRoute && self.relayed {
            if let Some(id) = rtp.joinable_user_out(None) {
                // HPR reuses the existing connection for the same COS and
                // route: no RouteSetup, a subsequent BIND on it.
                self.user_lease = Some(rtp.join_user_out(id, self.handle)?);
                self.phase = Phase::AwaitUserCie;
                tracing::info!(handle = self.handle, source_lu = %self.identity.source_lu,
                    target_lu = %self.identity.target_lu, user_tcid = format_args!("{id:016x}"),
                    "reverse HPR session joins the existing user RTP connection");
            }
        }
        if self.phase == Phase::SendRoute {
            let reverse = self.reverse.as_mut().unwrap();
            let request = reverse.route_request().to_vec();
            let sent = if rtp.route_out_scope().is_some() {
                rtp.send_route_out(link, &request, now_us)?
            } else if !rtp.route_out_started() || self.route_opener {
                // Another session's setup is in flight: wait for its CIE
                // rather than replace the connection.
                self.route_opener = true;
                rtp.open_route_out(link, &request, now_us)?
            } else {
                false
            };
            if sent {
                reverse.mark_route_sent(&request)?;
                self.phase = Phase::AwaitRoute;
                tracing::info!(handle = self.handle, source_lu = %self.identity.source_lu,
                    target_lu = %self.identity.target_lu, pcid = ?self.pcid,
                    "reverse HPR RouteSetup sent to EE peer");
            }
        }
        if self.phase == Phase::SendManagement {
            let first = self.management.as_ref().unwrap().prepared()?.unwrap();
            let route = self.user_config.as_ref().unwrap().clone();
            let id = match self.management_lease {
                Some(id) => id,
                None => {
                    let id = rtp
                        .open_user_out(link, self.handle, &first, route, false)?
                        .id();
                    self.management_lease = Some(id);
                    id
                }
            };
            if rtp.send_user_out_setup(link, id, now_us)? {
                self.phase = Phase::AwaitManagementCie;
                tracing::info!(handle = self.handle, source_cp = ?self.identity.source_cp,
                    target_cp = %self.bootstrap.peer.cp,
                    "reverse HPR SNASVCMG BIND sent to EE peer");
            }
        }
        if self.phase == Phase::AwaitManagementCie
            && rtp.user_out_scope(self.management_lease.unwrap()).is_some()
        {
            let first = self.management.as_ref().unwrap().prepared()?.unwrap();
            self.management.as_mut().unwrap().confirm_sent(&first)?;
            self.phase = Phase::ManagementActive;
        }
        while self.phase == Phase::ManagementActive {
            let Some(message) = self.early_user.front().cloned() else {
                break;
            };
            self.observe_management(&message.bytes)?;
            self.early_user.pop_front();
            self.early_user_bytes -= message.bytes.len();
        }
        if self.phase == Phase::ManagementActive {
            if let Some(prepared) = self.management.as_ref().unwrap().prepared()? {
                let stage = self.management.as_ref().unwrap().phase();
                if rtp.send_user_out(link, self.management_lease.unwrap(), &prepared, now_us)? {
                    self.management.as_mut().unwrap().confirm_sent(&prepared)?;
                    tracing::info!(handle = self.handle, stage = ?stage,
                        "reverse HPR CP management BIU transmitted");
                }
            }
            if self.management.as_ref().unwrap().complete() {
                if let Some(id) = self.management_lease.take() {
                    rtp.release_user_out(id, self.handle);
                }
                self.phase = Phase::SendUser;
                tracing::info!(handle = self.handle, source_cp = ?self.identity.source_cp,
                    target_cp = %self.bootstrap.peer.cp,
                    "reverse HPR CNOS/BIS completed; starting user BIND");
            }
        }
        if self.phase == Phase::SendUser && self.user_lease.is_none() {
            let route = self.user_config.as_ref().unwrap().clone();
            self.user_lease = Some(match rtp.joinable_user_out(Some(&route)) {
                Some(id) => rtp.join_user_out(id, self.handle)?,
                None => {
                    let reverse = self.reverse.as_ref().unwrap();
                    rtp.open_user_out(link, self.handle, reverse.initial_bind_fid5(), route, true)?
                }
            });
        }
        if self.phase == Phase::SendUser {
            let sent = match self.user_lease.unwrap() {
                UserOutLease::Opened(id) => rtp.send_user_out_setup(link, id, now_us)?,
                UserOutLease::Joined(_) => true,
            };
            if sent {
                self.phase = Phase::AwaitUserCie;
                tracing::info!(handle = self.handle, target_lu = %self.identity.target_lu,
                    lease = ?self.user_lease, "reverse HPR user BIND under way to EE peer");
            }
        }
        if self.phase == Phase::AwaitUserCie {
            let lease = self.user_lease.unwrap();
            let activated = match (lease, rtp.user_out_scope(lease.id())) {
                (_, None) => false,
                (UserOutLease::Opened(_), Some(scope)) => {
                    self.reverse.as_mut().unwrap().activate_user(scope)?;
                    true
                }
                (UserOutLease::Joined(id), Some(scope)) => {
                    let reverse = self.reverse.as_mut().unwrap();
                    let (candidate, bind) = reverse.subsequent_bind(scope)?;
                    if rtp.send_user_out(link, id, &bind.message, now_us)? {
                        reverse.commit_adapter(candidate);
                        tracing::info!(handle = self.handle,
                            target_lu = %self.identity.target_lu,
                            sessions = rtp.user_out_sessions(id),
                            "reverse HPR subsequent BIND sent on shared user RTP");
                        true
                    } else {
                        false
                    }
                }
            };
            if activated {
                let first = switch
                    .next_delivery(HPR_ADAPTER, self.handle)
                    .map_err(|error| switch_error("reverse HPR first BIND lease", error))?;
                if !matches!(first, Some(SessionEvent::BindRequest(_))) {
                    return Err(invalid("reverse HPR first fabric event is not BIND"));
                }
                switch
                    .mark_sent(HPR_ADAPTER, self.handle)
                    .map_err(|error| switch_error("reverse HPR first BIND completion", error))?;
                self.phase = Phase::Active;
                tracing::info!(handle = self.handle, source_lu = %self.identity.source_lu,
                    target_lu = %self.identity.target_lu, "reverse HPR user RTP active");
            }
        }
        while self.phase == Phase::Active {
            let Some(message) = self.early_user.front().cloned() else {
                break;
            };
            match self.ingest_user(message.observation, &message.bytes, switch) {
                Ok(()) => {
                    self.early_user.pop_front();
                    self.early_user_bytes -= message.bytes.len();
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
                Err(error) => return Err(error),
            }
        }
        if self.phase == Phase::Active {
            self.deliver_hpr(link, rtp, switch, now_us)?;
        }
        if self.phase != Phase::Done {
            self.deliver_source(switch)?;
        }
        if self.phase != Phase::AwaitBind
            && !switch.has_handle(self.source_adapter, self.handle)
            && !switch.has_handle(HPR_ADAPTER, self.handle)
        {
            self.phase = Phase::Done;
        }
        if self.phase == Phase::Done {
            self.finish(rtp)?;
        }
        Ok(())
    }

    fn observe_management(&mut self, bytes: &[u8]) -> io::Result<()> {
        let management = self.management.as_mut().unwrap();
        let before = management.phase();
        management.observe(bytes)?;
        tracing::info!(handle = self.handle, before = ?before,
            after = ?management.phase(), "reverse HPR CP management peer BIU accepted");
        Ok(())
    }

    fn finish(&mut self, rtp: &mut HprRtpPort) -> io::Result<()> {
        // The link-scoped RouteSetup RTP stays: the peer may reuse it for
        // its own requests. A user connection is released with its last
        // session.
        if let Some(lease) = self.user_lease.take() {
            rtp.release_user_out(lease.id(), self.handle);
        }
        if let Some(id) = self.management_lease.take() {
            rtp.release_user_out(id, self.handle);
        }
        if !self.source_closed {
            self.source.close()?;
            self.source_closed = true;
        }
        Ok(())
    }

    /// The network node server (SNUSNU.SVC) relays sessions from LUs it
    /// serves, such as LLC guests, as an intermediate node: the circuit's
    /// source route is the server, the BIND's PLU is the session's origin.
    fn adopt_server_relayed_plu(&mut self, bind: &SessionUnit) {
        let server = QualifiedName::new("SNUSNU", "SVC").ok();
        if !self.relayed
            || self.identity.source_cp.is_none()
            || self.identity.source_cp != server
            || Some(&self.identity.source_lu) != server.as_ref()
        {
            return;
        }
        let Ok(rh) = <[u8; 3]>::try_from(bind.rh()) else {
            return;
        };
        let Ok(Some(parsed)) = classify_reduced_bind(&rh, bind.ru()) else {
            return;
        };
        let Some((netid, name)) = parsed.plu.split_once('.') else {
            return;
        };
        let Ok(plu) = QualifiedName::new(netid, name) else {
            return;
        };
        if plu == self.identity.source_lu {
            return;
        }
        // The node that started the session, from the BIND's FQPCID; else
        // the PLU names its own node.
        let origin = crate::session_relay::bind_origin_cp(bind.ru())
            .filter(|cp| cp.netid == plu.netid)
            .unwrap_or_else(|| plu.clone());
        tracing::info!(handle = self.handle, plu = %plu, origin_cp = %origin,
            target_lu = %self.identity.target_lu,
            "reverse HPR BIND relayed by the network node server");
        self.identity.source_lu = plu;
        self.identity.source_cp = Some(origin);
    }

    /// See [`server_relayed_slu`].
    fn adopt_server_relayed_slu(&mut self, bind: &SessionUnit) {
        let Some(slu) =
            server_relayed_slu(&self.identity, self.relayed && self.network_node_peer, bind)
        else {
            return;
        };
        tracing::info!(handle = self.handle, cp = %self.identity.target_lu, slu = %slu,
            "reverse HPR BIND for an LU of the network node peer");
        self.identity.target_lu = slu;
    }

    /// Refuse the circuit's BIND with a negative response (sense X'0801');
    /// the EE link and the peer's other sessions are unaffected.
    fn refuse_bind(
        &mut self,
        bind: &SessionUnit,
        charge: bool,
        error: &io::Error,
    ) -> io::Result<()> {
        tracing::warn!(handle = self.handle, source_lu = %self.identity.source_lu,
            target_lu = %self.identity.target_lu, error = %error,
            "reverse HPR BIND refused without dropping EE adjacency");
        self.source.complete_received(charge)?;
        let refusal = SessionUnit::from_reduced(&crate::session_relay::negative_response(
            bind.as_reduced(),
            [0x08, 0x01, 0, 0],
        ))
        .map_err(|error| invalid(format!("reverse HPR BIND refusal: {error:?}")))?;
        let _ = self.source.send(&SessionEvent::BindResult {
            accepted: false,
            unit: refusal,
        })?;
        self.source.close()?;
        self.source_closed = true;
        self.phase = Phase::Done;
        Ok(())
    }

    fn poll_source(&mut self, switch: &mut SessionSwitch) -> io::Result<()> {
        if self.source_closed {
            return Ok(());
        }
        let Some(update) = self.source.poll()? else {
            return Ok(());
        };
        let event = match update {
            SourceUpdate::Event(event) => event,
            SourceUpdate::Closed => return self.source_ended(switch),
        };
        let charge = !matches!(event, SessionEvent::Credit { .. });
        if self.phase == Phase::AwaitBind {
            let SessionEvent::BindRequest(bind) = event else {
                return Err(invalid("reverse HPR circuit must start with BIND"));
            };
            let local_sa = (1u64 << 63) | self.handle;
            self.adopt_server_relayed_slu(&bind);
            self.adopt_server_relayed_plu(&bind);
            let reverse = match ReverseHprUser::with_mode(
                self.bootstrap.clone(),
                self.identity.clone(),
                bind.clone(),
                self.tg_number,
                self.pcid,
                self.local_user_nce_label.clone(),
                self.local_user_nce_instance,
                local_sa,
                self.metrics,
                self.relayed,
            ) {
                Ok(reverse) => reverse.sourced_by_circuit(self.source_adapter == WS_ADAPTER),
                Err(error) if error.kind() == io::ErrorKind::InvalidData => {
                    return self.refuse_bind(&bind, charge, &error);
                }
                Err(error) => return Err(error),
            };
            // Sessions toward this peer run concurrently: pin this one's
            // target right before its BIND opens, so another admission
            // cannot have replaced the HPR route in between.
            switch
                .replace_routes(
                    HPR_ADAPTER,
                    vec![router_core::session_fabric::Reachability {
                        lu: Some(self.identity.target_lu.clone()),
                        cp: self.identity.target_cp.clone(),
                    }],
                )
                .map_err(|error| switch_error("reverse HPR route", error))?;
            let (id, egress) = switch
                .open(
                    self.source_adapter,
                    self.handle,
                    self.identity.clone(),
                    bind,
                )
                .map_err(|error| switch_error("reverse HPR route selection", error))?;
            if egress != HPR_ADAPTER {
                return Err(invalid("reverse HPR selected non-EE egress"));
            }
            switch
                .bind_egress(id, HPR_ADAPTER, self.handle)
                .map_err(|error| switch_error("reverse HPR egress bind", error))?;
            self.reverse = Some(reverse);
            self.phase = Phase::SendRoute;
            self.source.complete_received(charge)?;
            tracing::info!(handle = self.handle, source_lu = %self.identity.source_lu,
                target_lu = %self.identity.target_lu,
                "reverse HPR BIND received from session source");
            return Ok(());
        }
        match switch.submit(self.source_adapter, self.handle, event) {
            Ok(()) => {
                self.source.complete_received(charge)?;
            }
            Err(SwitchError::Fabric(router_core::session_fabric::FabricError::Capacity)) => {}
            Err(error) => return Err(switch_error("reverse HPR source event", error)),
        }
        Ok(())
    }

    /// The router is stopping: close the session's source. A bound
    /// session then ends with a cleanup UNBIND to the EE peer, an
    /// unanswered one is abandoned, as when the source closes itself.
    pub(crate) fn end_source(&mut self, switch: &mut SessionSwitch) -> io::Result<()> {
        if self.source_closed {
            return Ok(());
        }
        self.source.end()?;
        self.source_ended(switch)
    }

    /// The session's source is a concentrator circuit.
    pub(crate) fn sourced_by_concentrator(&self) -> bool {
        self.source_adapter == WS_ADAPTER
    }

    /// The source is gone with the concentrator connection: as when it
    /// closes itself, a bound session ends with a cleanup UNBIND to the EE
    /// peer. Nothing is sent on the lost connection.
    pub(crate) fn source_lost(&mut self, switch: &mut SessionSwitch) -> io::Result<()> {
        if self.source_closed {
            return Ok(());
        }
        self.source_ended(switch)
    }

    fn source_ended(&mut self, switch: &mut SessionSwitch) -> io::Result<()> {
        self.source_closed = true;
        match self.phase {
            Phase::AwaitBind => self.phase = Phase::Done,
            Phase::Active => {
                switch
                    .submit(self.source_adapter, self.handle, SessionEvent::Reset)
                    .map_err(|error| switch_error("reverse HPR source close", error))?;
            }
            Phase::Done => {}
            _ => {
                switch
                    .discard_unopened(self.source_adapter, self.handle)
                    .map_err(|error| switch_error("reverse HPR source close", error))?;
                self.phase = Phase::Done;
            }
        }
        Ok(())
    }

    fn ingest_user(
        &mut self,
        observation: RtpObservation,
        bytes: &[u8],
        switch: &mut SessionSwitch,
    ) -> io::Result<()> {
        if let Some(credit) = self.pending_credit.take() {
            if let Err(error) = switch.submit(HPR_ADAPTER, self.handle, credit.clone()) {
                self.pending_credit = Some(credit);
                if matches!(
                    error,
                    SwitchError::Fabric(router_core::session_fabric::FabricError::Capacity)
                ) {
                    return Err(io::Error::new(
                        io::ErrorKind::WouldBlock,
                        "HPR credit backlog",
                    ));
                }
                return Err(switch_error("reverse HPR credit", error));
            }
        }
        let reverse = self.reverse.as_mut().unwrap();
        let (mut candidate, ingress) = reverse.preview_hpr_message(observation, bytes)?;
        if let (
            false,
            Some(SessionEvent::BindResult {
                accepted: true,
                ref unit,
            }),
        ) = (reverse.relayed(), &ingress.event)
        {
            let (send, receive) =
                negotiated_fixed_windows(HprSessionRole::RouterPlu, reverse.bind_request(), unit)
                    .map_err(|error| invalid(format!("reverse HPR BIND pacing: {error:?}")))?;
            candidate
                .configure_fixed_pacing(send, receive)
                .map_err(|error| invalid(format!("reverse HPR pacing setup: {error:?}")))?;
        }
        let submitted = match ingress.event {
            Some(event) => switch.submit(HPR_ADAPTER, self.handle, event),
            None => Ok(()),
        };
        match submitted {
            Ok(()) => reverse.commit_adapter(candidate),
            Err(SwitchError::Fabric(router_core::session_fabric::FabricError::Capacity)) => {
                return Err(io::Error::new(
                    io::ErrorKind::WouldBlock,
                    "HPR fabric backpressure",
                ));
            }
            Err(error) => return Err(switch_error("reverse HPR peer event", error)),
        }
        if let Some(credit) = ingress.extra_credit {
            match switch.submit(HPR_ADAPTER, self.handle, credit.clone()) {
                Ok(()) => {}
                Err(SwitchError::Fabric(router_core::session_fabric::FabricError::Capacity)) => {
                    self.pending_credit = Some(credit)
                }
                Err(error) => return Err(switch_error("reverse HPR additional credit", error)),
            }
        }
        Ok(())
    }

    fn deliver_hpr(
        &mut self,
        link: &EeLdlcEndpoint,
        rtp: &mut HprRtpPort,
        switch: &mut SessionSwitch,
        now_us: u64,
    ) -> io::Result<()> {
        let id = self.user_lease.unwrap().id();
        let reverse = self.reverse.as_mut().unwrap();
        if let Some(adapter) = reverse.adapter_with_reply()? {
            let (candidate, reply) = adapter;
            if rtp.send_user_out(link, id, &reply.message, now_us)? {
                reverse.commit_adapter(candidate);
            }
            return Ok(());
        }
        let event = match switch.next_delivery(HPR_ADAPTER, self.handle) {
            Ok(event) => event,
            Err(SwitchError::UnknownHandle) => {
                self.phase = Phase::Done;
                return Ok(());
            }
            Err(error) => return Err(switch_error("reverse HPR delivery", error)),
        };
        let Some(event) = event else {
            return Ok(());
        };
        let reset = matches!(event, SessionEvent::Reset);
        let reverse = self.reverse.as_mut().unwrap();
        // The RTP connection may carry other sessions, so a bound session
        // whose source is gone ends with a cleanup UNBIND rather than an RTP
        // reset. The peer's answer arrives after the session is forgotten and
        // is dropped.
        let event = if reset && reverse.session_open() {
            SessionEvent::Unbind(
                SessionUnit::from_reduced(&crate::session_relay::cleanup_unbind())
                    .map_err(|error| invalid(format!("cleanup UNBIND: {error:?}")))?,
            )
        } else {
            event
        };
        let (candidate, egress) = reverse.preview_ws_event(event)?;
        let sent = match egress {
            Some(egress) => rtp.send_user_out(link, id, &egress.message, now_us)?,
            None => true,
        };
        if sent {
            reverse.commit_adapter(candidate);
            if reset {
                // The session ends here; `finish` releases its hold on the
                // user RTP (the connection itself if it was the last).
                tracing::info!(
                    handle = self.handle,
                    "reverse HPR session reset by its source"
                );
            }
            switch
                .mark_sent(HPR_ADAPTER, self.handle)
                .map_err(|error| switch_error("reverse HPR delivery completion", error))?;
        }
        Ok(())
    }

    fn deliver_source(&mut self, switch: &mut SessionSwitch) -> io::Result<()> {
        if self.phase == Phase::AwaitBind {
            return Ok(());
        }
        let event = match switch.next_delivery(self.source_adapter, self.handle) {
            Ok(event) => event,
            Err(SwitchError::UnknownHandle) => {
                self.end_unless_hpr_owes_reset(switch);
                return Ok(());
            }
            Err(error) => return Err(switch_error("reverse HPR source delivery", error)),
        };
        let Some(event) = event else {
            return Ok(());
        };
        if self.source_closed {
            switch
                .mark_sent(self.source_adapter, self.handle)
                .map_err(|error| switch_error("reverse HPR closed source completion", error))?;
            self.end_unless_hpr_owes_reset(switch);
            return Ok(());
        }
        if self.source.send(&event)? {
            switch
                .mark_sent(self.source_adapter, self.handle)
                .map_err(|error| switch_error("reverse HPR source completion", error))?;
            if matches!(event, SessionEvent::Reset) {
                self.source.close()?;
                self.source_closed = true;
                self.phase = Phase::Done;
            }
        }
        Ok(())
    }

    /// The source side is finished. A source reset leaves the session's
    /// Reset leased to the HPR side until its cleanup UNBIND is sent, which
    /// the RTP send rate or window can defer; the fabric has already
    /// forgotten the session by then. Stay until that UNBIND is out (`pump`
    /// ends the session once both handles are gone), or the peer would keep
    /// a half-open session on the shared RTP connection.
    fn end_unless_hpr_owes_reset(&mut self, switch: &SessionSwitch) {
        if self.phase != Phase::Active || !switch.has_handle(HPR_ADAPTER, self.handle) {
            self.phase = Phase::Done;
        }
    }
}

/// The network node server (SNUSNU.SVC) also relays sessions to LUs that a
/// network node peer owns but nobody publishes, on that peer's CP route:
/// SVC found the LU with a Locate to the peer, and the BIND's route
/// continues at the peer. Such a session's target is the BIND's SLU, in
/// the peer's NETID, while its RTP connection still ends at the peer,
/// which routes on by the BIND's RSCV. `network_node_relay`: the session
/// is relayed whole and the peer is a network node. Anything else keeps
/// the circuit's target, and a BIND for another SLU is refused.
pub(crate) fn server_relayed_slu(
    identity: &SessionIdentity,
    network_node_relay: bool,
    bind: &SessionUnit,
) -> Option<QualifiedName> {
    let server = QualifiedName::new("SNUSNU", "SVC").ok()?;
    if !network_node_relay
        || identity.source_cp.as_ref() != Some(&server)
        || identity.source_lu != server
        || identity.target_cp.as_ref() != Some(&identity.target_lu)
    {
        return None;
    }
    let rh = <[u8; 3]>::try_from(bind.rh()).ok()?;
    let parsed = classify_reduced_bind(&rh, bind.ru()).ok()??;
    let (netid, name) = parsed.slu.split_once('.')?;
    let slu = QualifiedName::new(netid, name).ok()?;
    (slu != identity.target_lu && slu.netid == identity.target_lu.netid).then_some(slu)
}
