//! Session-level switching for an HPR attachment and any other carrier.
//!
//! This module is deliberately below the attachment runtime: it accepts only
//! verified LU identities and complete reduced SNA units. The EE/APPN/RTP
//! adapters own their wire protocols, while `SessionFabric` selects a route.
//! Each outbound event has an explicit delivery lease so a carrier that
//! temporarily cannot send cannot lose an event popped from the fabric.

use std::{
    collections::{BTreeMap, HashMap, HashSet, VecDeque},
    io,
    sync::{
        atomic::{AtomicU64, Ordering},
        OnceLock,
    },
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use crate::{
    authorized_ee_attachment::AuthorizedEeAttachment,
    auto_hpr_cp_relay::CpRelay,
    auto_hpr_external_management::{ExternalManagementRoutes, VerifiedExternalRoute},
    auto_hpr_identity::AuthorizedEeIdentity,
    auto_hpr_reverse_runtime::{ReverseRuntime, WsSessionSource},
    auto_runtime::{AutoLocalSessionRunner, OpenDisposition},
    backoff::Backoff,
    config::RouterConfig,
    ee_ldlc_endpoint::EeLdlcEndpoint,
    ee_native_circuit::{NativeCircuit, SharedNativeCircuit},
    ee_peer_lus::EePeerLus,
    hpr_destination_directory::{Destination, HprDestinationDirectory},
    hpr_local_llc::HprToLlcSession,
    hpr_local_session::HprLocalSession,
    hpr_rtp_port::{HprRtpPort, RtpIngress, RtpIngressKind},
    hpr_session_source::{SessionSource, SourceUpdate},
    hpr_shared_local::{HprSharedLocal, ReadyLocalHpr},
    native_peer_port::NativePeerPort,
    publication::EeOwnerExport,
    registered_lus::RegisteredLus,
    remote::{AutoWsHub, SessionWsUpdate, WsRoutePort},
    session_circuit::loop_pair,
    session_circuit::SessionCircuit,
    session_relay::{negative_response, SENSE_RESOURCE_UNAVAILABLE},
    session_switch::{
        ee_bridge as ee_session_bridge, SessionSwitch, SwitchError, HPR_ADAPTER, LOCAL_ADAPTER,
        WS_ADAPTER,
    },
    shutdown::{Drain, Stage},
    STOP,
};
use router_core::{
    fid2_bind::BindClass,
    hpr_control_bootstrap::HprControlBootstrap,
    hpr_cp_initiator::{CpInitiatorPhase, ReciprocalCpSession},
    hpr_cp_management::CpManagementResponder,
    hpr_fid5::Fid5WholeBiu,
    hpr_route_setup::{RouteSetupGds, RouteSetupKind},
    hpr_route_setup_reply::{
        encode_route_setup_negative, encode_stale_path_switch_negative, ReverseLinkMetrics,
    },
    hpr_route_setup_service::{DirectRouteSetupService, PreparedRouteSetupReply},
    hpr_session_adapter::{
        negotiated_fixed_windows, HprSessionAdapter, HprSessionPhase, HprSessionRole,
    },
    route_registry::{LuType, RouteKey, RouteOrigin, RouteRecord, RouteSelection},
    session::{Flow, QualifiedName, SessionEvent, SessionIdentity, SessionUnit},
    session_fabric::{AdapterId, FabricError, FabricSessionId, Reachability},
    unbind::SENSE_MODE_INCONSISTENCY,
    ConnectionGeneration,
};
use transport_ws::{wire, RetryClass};

const IDLE_POLL: Duration = Duration::from_micros(200);
/// Retry period for one local EE adjacency slot.
const CONNECT_BACKOFF: Duration = Duration::from_secs(1);
/// Local poll period while the concentrator is unavailable.
const DISCONNECTED_POLL: Duration = Duration::from_millis(5);
const MAX_PENDING_RTP_MESSAGES: usize = 64;
const MAX_PENDING_RTP_BYTES: usize = 128 * 1024;
const MAX_PENDING_CP_REPLIES: usize = 16;
const MAX_PENDING_CP_REPLY_BYTES: usize = 64 * 1024;
const MAX_ACTIVE_HPR_SESSIONS: usize = 64;
/// Concurrent router-started sessions toward one EE peer (concentrator
/// circuits and local sources together).
const MAX_REVERSE_SESSIONS: usize = 32;
/// How long an admitted concentrator circuit may take to send its BIND.
const PENDING_OPEN_TIMEOUT: Duration = Duration::from_secs(30);

/// One router-started session toward the EE peer and the local source
/// reservation it releases when it ends.
struct ReverseSlot {
    runtime: ReverseRuntime,
    llc: Option<(String, [u8; 6])>,
    mptn: Option<String>,
}
static NEXT_CP_NONCE: AtomicU64 = AtomicU64::new(1);
static CP_NONCE_SEED: OnceLock<u64> = OnceLock::new();
static NEXT_LU_NCE_INSTANCE: AtomicU64 = AtomicU64::new(0);

fn protocol(reason: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, reason.into())
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum RouteIngressDisposition {
    Request,
    ReverseReply,
    StaleReply,
}

fn classify_route_ingress(
    request: &RouteSetupGds<'_>,
    generation: ConnectionGeneration,
    reverse_keys: &[(ConnectionGeneration, [u8; 8])],
) -> RouteIngressDisposition {
    if request.kind == RouteSetupKind::Request {
        RouteIngressDisposition::Request
    } else if reverse_keys.contains(&(generation, request.pcid)) {
        RouteIngressDisposition::ReverseReply
    } else {
        RouteIngressDisposition::StaleReply
    }
}

fn as_wire_name(value: &router_core::session::QualifiedName) -> wire::SnaName {
    wire::SnaName {
        netid: value.netid.clone(),
        name: value.name.clone(),
    }
}

/// The LU whose circuit carries an EE peer's BIND for `target`. The peer
/// is an end node whose network node server is the CP this router presents
/// on the link: when that is SNUSNU.SVC, the BIND's route selection names
/// SVC as the next hop, so a BIND for an LU SVC does not host goes to SVC's
/// own LU, and the concentrator routes it on (advancing the hop and
/// reaching the destination from SVC), as on an LLC guest's association.
fn circuit_lu(
    presented_cp: &router_core::session::QualifiedName,
    hub: &AutoWsHub,
    target: &router_core::session::QualifiedName,
) -> io::Result<wire::SnaName> {
    let circuit = crate::llc_session_carrier::circuit_target(presented_cp, hub, target)?;
    if circuit != *target {
        tracing::info!(target_lu = %target, server = %circuit,
            "EE peer BIND routed through the network node server");
    }
    Ok(as_wire_name(&circuit))
}

pub(crate) fn verified_upstream_host(
    target: &router_core::session::QualifiedName,
    proxy_cp: &router_core::session::QualifiedName,
    lu_route: &wire::RouteReference,
    cp: &wire::SnaName,
    cp_route: Option<&wire::RouteReference>,
) -> io::Result<router_core::session::QualifiedName> {
    let host: router_core::session::QualifiedName = format!("{}.{}", cp.netid, cp.name)
        .parse()
        .map_err(|_| protocol("HPR upstream LU has invalid hosting CP"))?;
    if host.netid != target.netid {
        return Err(protocol("HPR upstream LU and hosting CP NETIDs differ"));
    }
    if host != *proxy_cp {
        let cp_route = cp_route.ok_or_else(|| protocol("HPR upstream hosting CP has no route"))?;
        if cp_route.router_id != lu_route.router_id || cp_route.epoch != lu_route.epoch {
            return Err(protocol(
                "HPR upstream LU and hosting CP have different owners",
            ));
        }
    }
    Ok(host)
}

fn eligible_local_exports(
    routes: &[(router_core::session::QualifiedName, Destination)],
    allowed_netid: &str,
) -> Vec<(
    router_core::session::QualifiedName,
    router_core::session::QualifiedName,
)> {
    routes
        .iter()
        .filter_map(|(lu, destination)| {
            let cp = destination.hosting_cp();
            (lu.netid == allowed_netid && cp.netid == allowed_netid)
                .then(|| (lu.clone(), cp.clone()))
        })
        .collect()
}

fn reverse_admissible(
    reciprocal_cp: Option<&ReciprocalCpSession>,
    reverses: &BTreeMap<u64, ReverseSlot>,
    relayed: bool,
) -> bool {
    reciprocal_cp.is_some_and(|cp| cp.phase() == CpInitiatorPhase::Active)
        && reverses.len() < MAX_REVERSE_SESSIONS
        && (relayed || !reverses.values().any(|slot| !slot.runtime.is_relayed()))
}

/// Differs for every router process: its start time and process ID.
pub(crate) fn process_seed() -> u64 {
    *CP_NONCE_SEED.get_or_init(|| {
        let time = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos() as u64;
        time ^ u64::from(std::process::id()).rotate_left(32)
    })
}

/// The node ID the router presents to a native-only peer standing in for an
/// EE guest: block X'FFF', ID X'12345', as the concentrator's services do,
/// so the peer's remote system definition is the same.
const NATIVE_FALLBACK_NODE_ID: &str = "FFF12345";

fn reciprocal_nonce() -> u64 {
    let seed = process_seed();
    let serial = NEXT_CP_NONCE.fetch_add(1, Ordering::Relaxed);
    let span = (1u64 << 62) - 1;
    ((u128::from(seed) + u128::from(serial)) % u128::from(span)) as u64 + 1
}

/// The NCE instance identifier (NCEII) base for one runtime's LU NCEs.
///
/// The LU NCE labels are the same after a restart, so the NCEII must not
/// be (SV40-1018-00 9.8): a partner reuses an RTP connection whose
/// destination NCE *and* NCEII match its Route Setup reply (Figure 9-9).
/// With a fixed NCEII an IBM i that still path-switches its connections
/// from before a restart queues the next BIND on one of them, and the BIND
/// waits until that path switch gives up. Each runtime (an EE link
/// generation in a router process) is one NCE instance; the top bit stays
/// clear so `target_nce` cannot overflow.
fn lu_nce_instance_base() -> [u8; 4] {
    let serial = NEXT_LU_NCE_INSTANCE.fetch_add(1, Ordering::Relaxed);
    let mut hash = 0xcbf2_9ce4_8422_2325u64;
    for byte in process_seed()
        .to_be_bytes()
        .into_iter()
        .chain(serial.to_be_bytes())
    {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    let folded = (hash ^ (hash >> 32)) as u32 & 0x7fff_ffff;
    folded.max(1).to_be_bytes()
}

/// The NCE ordinal of a RouteSetup target LU, from its name: the LU keeps
/// its NCE label across RouteSetup resets and router restarts. A partner
/// remembers the NCE of an LU (SV40-1018-00 9.6.2: it cannot change while
/// the LU is active) and puts a new session for it on any RTP connection
/// to that NCE without a RouteSetup (Figure 9-7); when labels were handed
/// out in arrival order, an IBM i put a BIND for one LU on the connection
/// another LU had been given after a restart, and the BIND was refused.
/// `free` says whether an ordinal is still unused in this runtime.
fn target_ordinal(
    target: &router_core::session::QualifiedName,
    free: impl Fn(usize) -> bool,
) -> io::Result<usize> {
    let mut hash = 0xcbf2_9ce4_8422_2325u64;
    for byte in target.to_string().bytes() {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    let start = (hash % MAX_ACTIVE_HPR_SESSIONS as u64) as usize;
    (0..MAX_ACTIVE_HPR_SESSIONS)
        .map(|step| (start + step) % MAX_ACTIVE_HPR_SESSIONS)
        .find(|&ordinal| free(ordinal))
        .ok_or_else(|| protocol("HPR target NCE allocation exhausted"))
}

fn target_nce(
    control: &[u8],
    base_instance: [u8; 4],
    ordinal: usize,
) -> io::Result<(Vec<u8>, [u8; 4])> {
    if ordinal >= 128 {
        return Err(protocol("HPR target NCE allocation exhausted"));
    }
    let mut label = control.to_vec();
    let suffix = label
        .last_mut()
        .ok_or_else(|| protocol("empty HPR NCE label"))?;
    *suffix = ((*suffix as usize + ordinal + 1) % 255) as u8;
    let instance = u32::from_be_bytes(base_instance)
        .checked_add(ordinal as u32 + 1)
        .ok_or_else(|| protocol("HPR NCE instance exhausted"))?
        .to_be_bytes();
    Ok((label, instance))
}

/// A concentrator circuit toward the EE peer whose BIND has not arrived
/// yet: the BIND decides whether it is SVC's CP-CP session or an LU session.
struct PendingOpen {
    identity: SessionIdentity,
    source: WsSessionSource,
    since: Instant,
}

struct ActiveHprSession {
    handle: u64,
    peer_sa: u64,
    rtp_scope: router_core::hpr_session_address::RtpAssociationScope,
    bind_message: Vec<u8>,
    fabric_id: FabricSessionId,
    identity: SessionIdentity,
    bind_request: SessionUnit,
    adapter: HprSessionAdapter,
    egress: AdapterId,
    ws: Option<Box<dyn SessionCircuit>>,
    local: Option<HprLocalSession>,
    local_attachment_id: Option<String>,
    ws_closed: bool,
    pending_ws: Option<(SessionEvent, bool)>,
    pending_credit: Option<SessionEvent>,
    pending_local_grant: bool,
}

pub(crate) struct SharedLocalAccess<'a, 'b> {
    pub(crate) shared: &'a mut HprSharedLocal,
    pub(crate) runner: &'a mut AutoLocalSessionRunner<'b>,
}

fn discovered_llc_routes<'a>(
    exports: impl IntoIterator<Item = RouteSelection>,
    attachment_ids: impl IntoIterator<Item = &'a str>,
) -> Vec<(router_core::session::QualifiedName, Destination)> {
    let attachment_ids = attachment_ids.into_iter().collect::<HashSet<_>>();
    exports
        .into_iter()
        .filter_map(|selection| {
            if selection.origin != RouteOrigin::Local
                || !selection.supported_types.contains(&LuType::Lu62)
                || !attachment_ids.contains(selection.attachment.as_str())
            {
                return None;
            }
            let RouteKey::LogicalUnit { lu, hosting_cp } = selection.key else {
                return None;
            };
            Some((
                lu,
                Destination::Llc {
                    hosting_cp,
                    attachment_id: selection.attachment.as_str().to_owned(),
                },
            ))
        })
        .collect()
}

fn unique_cold_llc_route(
    target: &QualifiedName,
    candidates: &[(String, QualifiedName)],
) -> io::Result<Option<Destination>> {
    let mut selected = None;
    for (attachment_id, hosting_cp) in candidates {
        if hosting_cp.netid != target.netid {
            continue;
        }
        if selected.is_some() {
            return Err(protocol(format!(
                "HPR target {target} has multiple verified cold LLC peers in its NETID"
            )));
        }
        selected = Some(Destination::Llc {
            hosting_cp: hosting_cp.clone(),
            attachment_id: attachment_id.clone(),
        });
    }
    Ok(selected)
}

pub(crate) struct DirectHprRuntime {
    bootstrap: HprControlBootstrap,
    /// NCEII base of the LU NCEs (`lu_nce_instance_base`).
    lu_nce_instance: [u8; 4],
    rtp: HprRtpPort,
    route_setup: HashMap<router_core::session::QualifiedName, DirectRouteSetupService>,
    route_targets: HashMap<router_core::session::QualifiedName, Destination>,
    local_directory: HprDestinationDirectory,
    cold_llc_candidates: Vec<(String, QualifiedName)>,
    other_ee_owners: HashSet<String>,
    external_management: ExternalManagementRoutes,
    local_exports: Vec<(router_core::session::QualifiedName, Destination)>,
    route_reply: Option<(
        router_core::session::QualifiedName,
        PreparedRouteSetupReply,
        RtpIngressKind,
    )>,
    negative_route_reply: Option<(Vec<u8>, RtpIngressKind)>,
    cp_management: Option<CpManagementResponder>,
    /// Set when a CP-CP unit was rejected: later units on the same CP-CP
    /// RTP connections are dropped instead of ending the EE link. A new
    /// CP-CP connection from the peer clears it.
    cp_failed: bool,
    /// With a concentrator, the peer's CP-CP sessions belong to SNUSNU.SVC
    /// and are relayed whole instead of answered by `cp_management`.
    cp_relay: Option<CpRelay>,
    pending_opens: Vec<PendingOpen>,
    /// Native-only peers' circuits to this peer's LUs (native fallback).
    native_circuits: Vec<SharedNativeCircuit<WsRoutePort>>,
    pending_cp_replies: VecDeque<Vec<u8>>,
    pending_cp_reply_bytes: usize,
    reciprocal_cp: Option<ReciprocalCpSession>,
    pending_reciprocal_replies: VecDeque<Vec<u8>>,
    pending_reciprocal_reply_bytes: usize,
    switch: SessionSwitch,
    sessions: BTreeMap<u64, ActiveHprSession>,
    ee_handoffs: VecDeque<ReadyLocalHpr>,
    pending_rtp: std::collections::VecDeque<RtpIngress>,
    pending_rtp_bytes: usize,
    next_handle: u64,
    bound_user_scopes: Vec<router_core::hpr_session_address::RtpAssociationScope>,
    peer_lus: Option<EePeerLus>,
    /// The LUs the peer's end node last had registered with SNUSNU.SVC
    /// (`sync_registered`).
    registered_peer_lus: HashSet<router_core::session::QualifiedName>,
    ee_attachment_id: Option<String>,
    ee_peer_ip: Option<std::net::IpAddr>,
    reverses: BTreeMap<u64, ReverseSlot>,
    shared_publication: bool,
    active_shared_llc: HashMap<String, u64>,
    /// Sessions to the concentrator are relayed whole: SNASVCMG crosses
    /// end to end and session pacing is not terminated on this hop
    /// (`[[hpr_ip]] sessions = "relayed"`, the default).
    relay_sessions: bool,
    /// Sessions to a local LLC guest go end to end on the guest's
    /// association (`AutoLocalSessionRunner::open_local_llc_session`),
    /// SNASVCMG included, instead of a leased exclusive adjacency.
    llc_end_to_end: bool,
    /// Negative BIND responses owed to the EE peer: a BIND this router
    /// cannot carry is refused on its RTP connection, never by a reset.
    bind_refusals: VecDeque<(
        router_core::hpr_session_address::RtpAssociationScope,
        Vec<u8>,
    )>,
    /// The router is stopping: sessions are being ended, and new BINDs
    /// and circuits are refused.
    shutting_down: bool,
    /// Sessions on a borrowed LLC adjacency, ending at shutdown: the guest
    /// gets an UNBIND and the adjacency goes back to its owner once the
    /// guest answers (by attachment ID; the lease is in
    /// `active_shared_llc`).
    local_drains: Vec<(String, HprToLlcSession<NativePeerPort>)>,
}

impl DirectHprRuntime {
    pub(crate) fn new(bootstrap: HprControlBootstrap) -> Self {
        let mut switch = SessionSwitch::new();
        switch.register(HPR_ADAPTER);
        switch.register(WS_ADAPTER);
        switch.register(LOCAL_ADAPTER);
        Self {
            rtp: HprRtpPort::new(bootstrap.clone()),
            cp_management: None,
            cp_failed: false,
            cp_relay: None,
            pending_opens: Vec::new(),
            native_circuits: Vec::new(),
            lu_nce_instance: lu_nce_instance_base(),
            bootstrap,
            route_setup: HashMap::new(),
            route_targets: HashMap::new(),
            local_directory: HprDestinationDirectory::new(),
            cold_llc_candidates: Vec::new(),
            other_ee_owners: HashSet::new(),
            external_management: ExternalManagementRoutes::default(),
            local_exports: Vec::new(),
            route_reply: None,
            negative_route_reply: None,
            pending_cp_replies: VecDeque::new(),
            pending_cp_reply_bytes: 0,
            reciprocal_cp: None,
            pending_reciprocal_replies: VecDeque::new(),
            pending_reciprocal_reply_bytes: 0,
            switch,
            sessions: BTreeMap::new(),
            ee_handoffs: VecDeque::new(),
            pending_rtp: std::collections::VecDeque::new(),
            pending_rtp_bytes: 0,
            next_handle: 1,
            bound_user_scopes: Vec::new(),
            peer_lus: None,
            registered_peer_lus: HashSet::new(),
            ee_attachment_id: None,
            ee_peer_ip: None,
            reverses: BTreeMap::new(),
            shared_publication: false,
            active_shared_llc: HashMap::new(),
            relay_sessions: true,
            llc_end_to_end: false,
            bind_refusals: VecDeque::new(),
            shutting_down: false,
            local_drains: Vec::new(),
        }
    }

    /// The router is stopping. Every session on this attachment ends: the
    /// EE peer gets a cleanup UNBIND, or a negative response to a BIND not
    /// yet answered, and the other half (a concentrator circuit or a local
    /// guest) is closed, which ends the session there. CP-CP sessions
    /// relayed to SVC end the same way. Once no session is left, the RTP
    /// connections are deactivated (`advance_shutdown`).
    pub(crate) fn begin_shutdown(&mut self) -> io::Result<()> {
        if self.shutting_down {
            return Ok(());
        }
        self.shutting_down = true;
        self.rtp.begin_shutdown();
        for mut pending in self.pending_opens.drain(..) {
            pending.source.close()?;
        }
        self.native_circuits.clear();
        if let Some(relay) = self.cp_relay.as_mut() {
            relay.begin_shutdown()?;
        } else if !self.cp_failed {
            self.unbind_cp_sessions();
        }
        for slot in self.reverses.values_mut() {
            slot.runtime.end_source(&mut self.switch)?;
        }
        let mut unopened = Vec::new();
        for session in self.sessions.values_mut() {
            if session.ws_closed {
                continue;
            }
            let adapter = if session.egress == WS_ADAPTER {
                let Some(ws) = session.ws.as_mut() else {
                    // Its circuit is still being opened: refuse the BIND.
                    unopened.push(session.handle);
                    continue;
                };
                ws.close()?;
                session.pending_ws = None;
                WS_ADAPTER
            } else {
                match session.local.take() {
                    // The guest gets an UNBIND on the borrowed adjacency,
                    // which stays up for the next owner (or the DISC).
                    Some(HprLocalSession::VerifiedLlc(local)) => self.local_drains.push((
                        session.local_attachment_id.clone().unwrap_or_default(),
                        *local,
                    )),
                    // A TCP62 partner gets a cleanup UNBIND first.
                    Some(mut local) => {
                        local.end()?;
                        session.local = Some(local);
                    }
                    None => {}
                }
                LOCAL_ADAPTER
            };
            let event = circuit_closed_event(
                &session.adapter,
                &session.identity,
                &session.bind_request,
                SENSE_RESOURCE_UNAVAILABLE,
            )?;
            self.switch
                .submit(adapter, session.handle, event)
                .map_err(|error| protocol(format!("HPR shutdown close: {error:?}")))?;
            session.ws_closed = true;
        }
        for handle in unopened {
            let session = self.sessions.remove(&handle).unwrap();
            let _ = self.switch.discard_unopened(HPR_ADAPTER, handle);
            let fid5 = Fid5WholeBiu::parse_complete(&session.bind_message)
                .map_err(|error| protocol(format!("invalid HPR BIND BIU: {error:?}")))?;
            self.bind_refusals.push_back((
                session.rtp_scope,
                bind_refusal(fid5, SENSE_RESOURCE_UNAVAILABLE)?,
            ));
        }
        tracing::info!(peer_cp = %self.bootstrap.peer.cp,
            sessions = self.sessions.len(), reverse_sessions = self.reverses.len(),
            "HPR shutdown: ending sessions on the EE link");
        Ok(())
    }

    /// The concentrator connection is gone and the EE link stays up.
    /// Everything that rode that connection ends as when its circuit
    /// closes: a peer LU session relayed to the concentrator gets a cleanup
    /// UNBIND (a negative response while its BIND is unanswered), as does a
    /// concentrator session to the peer; relayed CP-CP sessions get the
    /// recoverable outage UNBIND, so the peer binds them again
    /// (`CpRelay::on_hub_lost`); circuits not yet sorted are dropped.
    /// Sessions with local partners continue. The lost connection's ports
    /// are dropped, never used again.
    pub(crate) fn on_hub_lost(&mut self) -> io::Result<()> {
        self.pending_opens.clear();
        self.native_circuits.clear();
        if let Some(relay) = self.cp_relay.as_mut() {
            relay.on_hub_lost()?;
        }
        for slot in self.reverses.values_mut() {
            if slot.runtime.sourced_by_concentrator() {
                slot.runtime.source_lost(&mut self.switch)?;
            }
        }
        let mut unopened = Vec::new();
        for session in self.sessions.values_mut() {
            if session.egress != WS_ADAPTER || session.ws_closed {
                continue;
            }
            if session.ws.is_none() {
                unopened.push(session.handle);
                continue;
            }
            session.pending_ws = None;
            let event = circuit_closed_event(
                &session.adapter,
                &session.identity,
                &session.bind_request,
                SENSE_RESOURCE_UNAVAILABLE,
            )?;
            self.switch
                .submit(WS_ADAPTER, session.handle, event)
                .map_err(|error| protocol(format!("HPR concentrator loss: {error:?}")))?;
            session.ws_closed = true;
        }
        for handle in unopened {
            let session = self.sessions.remove(&handle).unwrap();
            let _ = self.switch.discard_unopened(HPR_ADAPTER, handle);
            let fid5 = Fid5WholeBiu::parse_complete(&session.bind_message)
                .map_err(|error| protocol(format!("invalid HPR BIND BIU: {error:?}")))?;
            self.bind_refusals.push_back((
                session.rtp_scope,
                bind_refusal(fid5, SENSE_RESOURCE_UNAVAILABLE)?,
            ));
        }
        tracing::info!(peer_cp = %self.bootstrap.peer.cp, sessions = self.sessions.len(),
            reverse_sessions = self.reverses.len(),
            "concentrator connection lost; its sessions on the EE link end, the link stays");
        Ok(())
    }

    /// The router's own CP-CP sessions with the peer (no concentrator to
    /// relay them to) end with an UNBIND from this side, type X'0F'
    /// (cleanup), as LU sessions do; each ends on the peer's response.
    /// A planned stop is a normal CP-CP deactivation (SC30-3422-04
    /// 2.5.3.5), not a recoverable outage: the peer does not bind again
    /// into a stopping router, and starts its CP-CP sessions again when it
    /// reactivates the link after the DISC (2.5.3.4.3).
    fn unbind_cp_sessions(&mut self) {
        let sense = u32::from_be_bytes(SENSE_RESOURCE_UNAVAILABLE);
        if let Some(unbind) = self
            .cp_management
            .as_mut()
            .and_then(|responder| responder.prepare_unbind(0x0f, sense))
        {
            self.pending_cp_reply_bytes += unbind.len();
            self.pending_cp_replies.push_back(unbind);
        }
        if let Some(unbind) = self
            .reciprocal_cp
            .as_mut()
            .and_then(|session| session.prepare_unbind(0x0f, sense))
        {
            self.pending_reciprocal_reply_bytes += unbind.len();
            self.pending_reciprocal_replies.push_back(unbind);
        }
    }

    /// The peer CP, when SVC is asked to bind its CP-CP session first
    /// (`CpRelay::wants_rebind`).
    pub(crate) fn cp_cp_rebind(&self) -> Option<&QualifiedName> {
        (!self.shutting_down
            && !self.cp_failed
            && self.cp_relay.as_ref().is_some_and(CpRelay::wants_rebind))
        .then_some(&self.bootstrap.peer.cp)
    }

    /// Whether every LU session on this attachment has ended.
    fn lu_sessions_ended(&self) -> bool {
        self.sessions.is_empty()
            && self.reverses.is_empty()
            && self.bind_refusals.is_empty()
            && self.local_drains.is_empty()
    }

    /// Whether the CP-CP sessions with the peer have ended: relayed ones
    /// with their SVC circuits, the router's own on the peer's answers
    /// to their UNBINDs. After a CP-CP failure none is left to end.
    fn cp_sessions_ended(&self) -> bool {
        match &self.cp_relay {
            Some(relay) => relay.is_idle(),
            None => {
                self.cp_failed
                    || self.pending_cp_replies.is_empty()
                        && self.pending_reciprocal_replies.is_empty()
                        && self
                            .cp_management
                            .as_ref()
                            .is_none_or(CpManagementResponder::session_ended)
                        && self
                            .reciprocal_cp
                            .as_ref()
                            .is_none_or(ReciprocalCpSession::session_ended)
            }
        }
    }

    /// Whether every session on this attachment has ended.
    #[cfg(test)]
    pub(crate) fn sessions_ended(&self) -> bool {
        self.lu_sessions_ended() && self.cp_sessions_ended()
    }

    /// One shutdown step after `begin_shutdown`. With the LU sessions
    /// ended, the user connections this router set up are deactivated in
    /// the orderly way, and with the CP-CP sessions ended its CP-CP
    /// connection (the peer deactivates its own); with `force`, every
    /// connection left is forced down. True once no LU session and no user
    /// or CP-CP connection is left; a CP-CP session forced down with its
    /// connection is not waited for.
    pub(crate) fn advance_shutdown(&mut self, force: bool) -> bool {
        if force {
            self.rtp.force_deactivation();
        } else {
            self.rtp
                .deactivate_idle_outbound(self.lu_sessions_ended(), self.cp_sessions_ended());
        }
        self.lu_sessions_ended()
            && (force || self.cp_sessions_ended())
            && self.rtp.open_connections() == 0
    }

    /// Select relayed (default) or hop-local sessions toward the
    /// concentrator; see `[[hpr_ip]] sessions`.
    #[cfg(test)]
    pub(crate) fn set_relay_sessions(&mut self, relay: bool) {
        self.relay_sessions = relay;
    }

    /// Behind a concentrator with relayed sessions, the peer's CP-CP
    /// sessions go to SNUSNU.SVC (`CpRelay`). Call after the attachment's
    /// session mode is configured.
    pub(crate) fn relay_cp_to_concentrator(&mut self) {
        if self.relay_sessions {
            self.cp_relay = Some(CpRelay::new(&self.bootstrap));
        }
    }

    pub(crate) fn use_shared_publication(&mut self) {
        self.shared_publication = true;
    }

    /// With a concentrator, the router carries sessions to its LLC guests
    /// on their associations, end to end.
    pub(crate) fn carry_llc_sessions_end_to_end(&mut self) {
        self.llc_end_to_end = true;
    }

    /// A local source (LLC, AnyNet, another EE peer) can start a session
    /// toward this peer. Such sessions are hop-local: their CP management
    /// runs one at a time on a private connection.
    pub(crate) fn can_accept_local(&self) -> bool {
        self.reverse_admissible(false)
    }

    /// A concentrator circuit can start a session toward this peer.
    pub(crate) fn can_accept_remote(&self) -> bool {
        self.reverse_admissible(self.relay_sessions)
    }

    fn reverse_admissible(&self, relayed: bool) -> bool {
        if self.shutting_down {
            return false;
        }
        if self.cp_relay.is_some() {
            // SVC's own CP-CP session is one of these circuits, so admission
            // cannot wait for CP-CP sessions; the BIND sorts them out.
            return self.reverses.len() + self.pending_opens.len() < MAX_REVERSE_SESSIONS;
        }
        reverse_admissible(self.reciprocal_cp.as_ref(), &self.reverses, relayed)
    }

    /// Admit a concentrator circuit toward this EE peer as one more
    /// concurrent reverse session. The caller checked `can_accept_remote`.
    pub(crate) fn admit_remote_open(
        &mut self,
        hub: &mut AutoWsHub,
        open: wire::IncomingOpen,
        link: &EeLdlcEndpoint,
        attachment_id: &str,
    ) -> io::Result<()> {
        if open.profile == wire::CircuitProfile::NativeDlc as i32 {
            return self.admit_native_open(hub, open);
        }
        let peer_cp = self.bootstrap.peer.cp.clone();
        let Some((route_identity, ws)) = crate::auto_hpr_inbound::admit(hub, open, &peer_cp)?
        else {
            return Ok(());
        };
        let source = WsSessionSource::new(ws);
        if self.cp_relay.is_some() {
            self.pending_opens.push(PendingOpen {
                identity: route_identity,
                source,
                since: Instant::now(),
            });
            return Ok(());
        }
        let relayed = self.relay_sessions;
        self.start_reverse(
            route_identity,
            Box::new(source),
            relayed,
            link,
            attachment_id,
        )
    }

    /// Admit a native-only peer's native circuit to this peer's LU: the
    /// router stands in for the link and carries each of its sessions
    /// relayed (`ee_native_circuit`). A refused open does not touch the
    /// EE link.
    fn admit_native_open(
        &mut self,
        hub: &mut AutoWsHub,
        open: wire::IncomingOpen,
    ) -> io::Result<()> {
        let peer_cp = self.bootstrap.peer.cp.clone();
        let Some((identity, port)) = crate::auto_hpr_inbound::admit_native(hub, open, &peer_cp)?
        else {
            return Ok(());
        };
        let started = (|| {
            let xid = crate::auto_gateway_runtime::virtual_xid(
                &wire::SnaName {
                    netid: peer_cp.netid.clone(),
                    name: peer_cp.name.clone(),
                },
                b"",
                None,
                Some(NATIVE_FALLBACK_NODE_ID),
                1,
            )?;
            let mut circuit =
                NativeCircuit::new(port, xid, &identity, self.bootstrap.local.cp.clone())?;
            circuit.arm()?;
            Ok::<_, io::Error>(circuit)
        })();
        match started {
            Ok(circuit) => {
                tracing::info!(source_lu = %identity.source_lu, target_lu = %identity.target_lu,
                    peer_cp = %peer_cp, "native-only peer's circuit admitted to EE peer");
                self.native_circuits.push(SharedNativeCircuit::new(circuit));
            }
            Err(error) => {
                tracing::warn!(source_lu = %identity.source_lu, target_lu = %identity.target_lu,
                    %error, "native-only peer's circuit to EE peer not started");
            }
        }
        Ok(())
    }

    /// Read every native circuit and start an EE session for each BIND.
    /// A circuit that fails is dropped alone, never the EE link.
    fn pump_native_circuits(&mut self, link: &EeLdlcEndpoint) -> io::Result<()> {
        let mut index = 0;
        while index < self.native_circuits.len() {
            let circuit = &self.native_circuits[index];
            let started = circuit.pump().and_then(|()| circuit.take_started());
            match started {
                Ok(sessions) => {
                    for session in sessions {
                        let attachment_id = self.ee_attachment_id.clone().unwrap_or_default();
                        self.start_reverse(
                            session.identity,
                            Box::new(session.source),
                            true,
                            link,
                            &attachment_id,
                        )?;
                    }
                    if self.native_circuits[index].is_finished() {
                        self.native_circuits.swap_remove(index);
                    } else {
                        index += 1;
                    }
                }
                Err(error) => {
                    tracing::warn!(%error, "native-only peer's circuit to EE peer failed; dropped");
                    self.native_circuits.swap_remove(index);
                }
            }
        }
        Ok(())
    }

    /// Start a concentrator LU session toward the EE peer.
    fn start_reverse(
        &mut self,
        route_identity: SessionIdentity,
        mut source: Box<dyn SessionSource>,
        relayed: bool,
        link: &EeLdlcEndpoint,
        attachment_id: &str,
    ) -> io::Result<()> {
        let peer_cp = self.bootstrap.peer.cp.clone();
        let handle = self.next_handle;
        self.next_handle = self
            .next_handle
            .checked_add(1)
            .ok_or_else(|| protocol("HPR session handles exhausted"))?;
        let tg = link
            .tg_number()
            .ok_or_else(|| protocol("active EE link has no TG"))?;
        let (label, instance) = target_nce(
            &self.bootstrap.local.tower.route_setup_nce_label,
            self.lu_nce_instance,
            127,
        )?;
        let advertised = Reachability {
            lu: Some(route_identity.target_lu.clone()),
            cp: route_identity.target_cp.clone(),
        };
        if let Err(error) = self.switch.replace_routes(HPR_ADAPTER, vec![advertised]) {
            source.close()?;
            return Err(protocol(format!("HPR reverse route admission: {error:?}")));
        }
        tracing::info!(attachment = attachment_id,
            source_lu = %route_identity.source_lu, target_lu = %route_identity.target_lu,
            peer_cp = %peer_cp, handle, active = self.reverses.len() + 1,
            "concentrator LU session admitted to EE peer");
        let runtime = ReverseRuntime::with_source(
            route_identity,
            source,
            WS_ADAPTER,
            self.bootstrap.clone(),
            handle,
            tg,
            reciprocal_nonce().to_be_bytes(),
            label,
            instance,
            router_core::hpr_route_setup_initiator::DirectLinkMetrics {
                transmission_time_us: 1000,
                capacity_kbps: 100_000,
                liveness_seconds: 10,
            },
        )
        .relayed(relayed)
        .network_node_peer(link.presents_end_node_image());
        self.insert_reverse(None, None, runtime);
        Ok(())
    }

    fn insert_reverse(
        &mut self,
        llc: Option<(String, [u8; 6])>,
        mptn: Option<String>,
        runtime: ReverseRuntime,
    ) {
        self.reverses
            .insert(runtime.handle(), ReverseSlot { runtime, llc, mptn });
    }

    /// A UserOut BIU goes to the session owning its connection and FID5
    /// session address. Late units for a session that already ended (for
    /// instance the peer's answer to a cleanup UNBIND) are dropped.
    fn reverse_message(&mut self, message: &RtpIngress) -> io::Result<()> {
        let connection = HprRtpPort::user_out_id(&message.observation);
        let sa = Fid5WholeBiu::parse_complete(&message.bytes)
            .map(|fid5| u64::from_be_bytes(fid5.session_address))
            .map_err(|error| protocol(format!("invalid outbound HPR user BIU: {error:?}")))?;
        let Some(slot) = self
            .reverses
            .values_mut()
            .find(|slot| slot.runtime.owns_user_out(connection, sa))
        else {
            tracing::warn!(
                user_tcid = format_args!("{connection:016x}"),
                sa = format_args!("{sa:016x}"),
                "outbound HPR user BIU for no active session dropped"
            );
            return Ok(());
        };
        slot.runtime.on_rtp(message.clone(), &mut self.switch)
    }

    pub(crate) fn poll_shared_local(
        &mut self,
        link: &EeLdlcEndpoint,
        shared: &mut HprSharedLocal,
        runner: &mut AutoLocalSessionRunner<'_>,
        config: &RouterConfig,
    ) -> io::Result<()> {
        self.refresh_shared_local(runner, shared, config)?;
        let can_accept = link.phase() == router_core::hpr_ip_activation::Phase::Active
            && self.can_accept_local();
        if let Some(ready) = shared.poll(runner, &self.local_directory, can_accept)? {
            if let Err(error) = self.accept_shared_source(ready, link, shared, runner) {
                tracing::warn!(error = %error, "shared local source could not enter EE session");
            }
        }
        Ok(())
    }

    pub(crate) fn refresh_shared_local(
        &mut self,
        runner: &mut AutoLocalSessionRunner<'_>,
        shared: &mut HprSharedLocal,
        config: &RouterConfig,
    ) -> io::Result<()> {
        self.refresh_shared_llc_routes(runner, config)?;
        self.cold_llc_candidates = runner.cold_llc_candidates()?;
        let routes = shared.trusted_mptn_routes(runner)?;
        self.local_directory.replace_owner("mptn", routes)?;
        Ok(())
    }

    pub(crate) fn replace_other_ee_routes(
        &mut self,
        routes: Vec<(router_core::session::QualifiedName, Destination)>,
    ) -> io::Result<()> {
        let mut grouped = HashMap::<String, Vec<_>>::new();
        for (lu, destination) in routes {
            grouped
                .entry(destination.attachment_id().to_owned())
                .or_default()
                .push((lu, destination));
        }
        let next = grouped.keys().cloned().collect::<HashSet<_>>();
        for old in self.other_ee_owners.difference(&next) {
            self.local_directory
                .withdraw_owner(&format!("other_ee:{old}"))?;
        }
        for (id, routes) in grouped {
            self.local_directory
                .replace_owner(&format!("other_ee:{id}"), routes)?;
        }
        self.other_ee_owners = next;
        Ok(())
    }

    pub(crate) fn take_ee_handoffs(&mut self) -> Vec<ReadyLocalHpr> {
        self.ee_handoffs.drain(..).collect()
    }

    pub(crate) fn configure_peer_lus(
        &mut self,
        attachment: &crate::config::EeConfig,
    ) -> io::Result<()> {
        let mut peer_lus = EePeerLus::from_attachment(attachment)?;
        peer_lus.activate(&self.bootstrap.peer.cp);
        self.peer_lus = Some(peer_lus);
        self.ee_attachment_id = Some(attachment.id.clone());
        self.ee_peer_ip = Some(attachment.peer_ip);
        self.relay_sessions = attachment.sessions.relayed();
        self.refresh_ee_directory(&attachment.id)
    }

    /// Follow the LUs the peer's end node registered with SNUSNU.SVC
    /// (`AutoLocalSessionRunner::registered`): one it withdraws (Delete,
    /// or the end of its CP-CP sessions) also leaves the LUs learned from
    /// its BINDs, so it is no longer published. Configured LUs and the
    /// peer CP stay. Sessions already bound to the LU continue (SC30-3422
    /// 2.8.5.10). Returns whether the published LUs changed.
    pub(crate) fn sync_registered(&mut self, registered: &RegisteredLus) -> io::Result<bool> {
        let Some(peer_lus) = self.peer_lus.as_mut() else {
            return Ok(false);
        };
        let Some(peer_cp) = peer_lus.peer_cp().cloned() else {
            return Ok(false);
        };
        let current = crate::registered_lus::lus_of(registered, &peer_cp).collect::<HashSet<_>>();
        if current == self.registered_peer_lus {
            return Ok(false);
        }
        let previous = std::mem::replace(&mut self.registered_peer_lus, current);
        let forgot = peer_lus.forget_withdrawn(previous.difference(&self.registered_peer_lus));
        if forgot {
            tracing::info!(peer_cp = %peer_cp,
                "LUs the EE end node withdrew no longer published from its BINDs");
            if let Some(attachment_id) = self.ee_attachment_id.clone() {
                self.refresh_ee_directory(&attachment_id)?;
            }
        }
        Ok(forgot)
    }

    /// Take the LU sightings SNUSNU.SVC sent for the live peer CP
    /// (`AutoLocalSessionRunner::take_ee_sightings`): each counts as a
    /// BIND naming the LU. Then withdraw learned LUs past their expiry
    /// period. Returns whether the published LUs changed.
    pub(crate) fn sync_learned(
        &mut self,
        local: &mut AutoLocalSessionRunner<'_>,
    ) -> io::Result<bool> {
        let Some(peer_lus) = self.peer_lus.as_mut() else {
            return Ok(false);
        };
        let mut changed = false;
        if let Some(peer_cp) = peer_lus.peer_cp().cloned() {
            for lu in local.take_ee_sightings(&peer_cp) {
                if peer_lus.sight(&lu) {
                    tracing::info!(peer_cp = %peer_cp, lu = %lu,
                        "LU sighted behind the EE peer; published");
                    changed = true;
                }
            }
        }
        changed |= peer_lus.expire();
        if changed {
            if let Some(attachment_id) = self.ee_attachment_id.clone() {
                self.refresh_ee_directory(&attachment_id)?;
            }
        }
        Ok(changed)
    }

    fn refresh_ee_directory(&mut self, attachment_id: &str) -> io::Result<()> {
        let routes = self
            .peer_lus
            .as_ref()
            .into_iter()
            .flat_map(EePeerLus::advertised)
            .map(|lu| {
                (
                    lu,
                    Destination::Ee {
                        hosting_cp: self.bootstrap.peer.cp.clone(),
                        attachment_id: attachment_id.to_owned(),
                    },
                )
            })
            .collect::<Vec<_>>();
        self.local_directory.replace_owner("ee", routes)
    }

    pub(crate) fn refresh_shared_llc_routes(
        &mut self,
        runner: &AutoLocalSessionRunner<'_>,
        config: &RouterConfig,
    ) -> io::Result<()> {
        let routes = discovered_llc_routes(
            runner.local_routes(),
            config.llc.iter().map(|peer| peer.id.as_str()),
        );
        self.local_directory.replace_owner("llc", routes)
    }

    fn take_shared_llc_session(
        &mut self,
        access: &mut SharedLocalAccess<'_, '_>,
        attachment_id: &str,
        identity: &SessionIdentity,
        bind: &SessionUnit,
    ) -> io::Result<Option<HprToLlcSession<NativePeerPort>>> {
        let target_cp = identity
            .target_cp
            .as_ref()
            .ok_or_else(|| protocol("HPR LLC destination has no hosting CP"))?;
        let source_cp = identity
            .source_cp
            .as_ref()
            .ok_or_else(|| protocol("HPR LLC source has no CP"))?;
        if self.current_local_destination(&identity.target_lu)?
            != Some(Destination::Llc {
                hosting_cp: target_cp.clone(),
                attachment_id: attachment_id.to_owned(),
            })
        {
            return Err(protocol("HPR LLC route proof changed before BIND"));
        }
        if self.active_shared_llc.contains_key(attachment_id) {
            return Ok(None);
        }
        let Some((carrier_id, native)) =
            access.runner.lease_verified_llc(attachment_id, target_cp)?
        else {
            return Ok(None);
        };
        let session = HprToLlcSession::from_verified_port(
            native,
            source_cp,
            target_cp,
            &identity.source_lu,
            &identity.target_lu,
            bind,
        );
        let session = match session {
            Ok(session) => session,
            Err(error) => {
                access.runner.abandon_verified_llc(carrier_id)?;
                return Err(error);
            }
        };
        self.active_shared_llc
            .insert(attachment_id.to_owned(), carrier_id);
        tracing::info!(attachment = attachment_id, carrier = carrier_id,
            target_cp = %target_cp, "HPR session borrowed verified LLC2 dialout adjacency");
        Ok(Some(session))
    }

    pub(crate) fn release_shared_llc(
        &mut self,
        runner: &mut AutoLocalSessionRunner<'_>,
    ) -> io::Result<()> {
        for (_, carrier_id) in self.active_shared_llc.drain() {
            runner.abandon_verified_llc(carrier_id)?;
        }
        Ok(())
    }

    fn refresh_local_exports(&mut self, hub: &mut AutoWsHub) -> io::Result<()> {
        let routes = self
            .local_directory
            .routes()
            .into_iter()
            .filter(|(_, destination)| {
                matches!(
                    destination,
                    Destination::Llc { .. } | Destination::Mptn { .. }
                )
            })
            .collect::<Vec<_>>();
        if routes != self.local_exports {
            for (lu, destination) in &routes {
                if lu.netid != hub.allowed_netid() {
                    tracing::warn!(target_lu = %lu, hosting_cp = %destination.hosting_cp(),
                        attachment = destination.attachment_id(), allowed_netid = hub.allowed_netid(),
                        "local route retained but withheld from concentrator NETID");
                }
            }
            self.local_exports = routes;
            self.publish_reachability(hub, None)?;
        }
        Ok(())
    }

    fn resolve_target(
        &self,
        hub: Option<&AutoWsHub>,
        target: &router_core::session::QualifiedName,
    ) -> io::Result<Destination> {
        let local = self.current_local_destination(target)?;
        let upstream = hub
            .map(|hub| hub.resolve_lu(&as_wire_name(target)))
            .transpose()?
            .flatten();
        match (local, upstream) {
            (Some(_), Some(_)) => Err(protocol(format!(
                "HPR target {target} is ambiguous between local and upstream routes"
            ))),
            (Some(destination), None) => Ok(destination),
            (None, Some((lu_route, Some(cp)))) => {
                let cp_route = if cp == as_wire_name(&self.bootstrap.local.cp) {
                    None
                } else {
                    hub.ok_or_else(|| protocol("HPR upstream CP directory unavailable"))?
                        .resolve_cp(&cp)?
                };
                let hosting_cp = verified_upstream_host(
                    target,
                    &self.bootstrap.local.cp,
                    &lu_route,
                    &cp,
                    cp_route.as_ref(),
                )?;
                Ok(Destination::Ws {
                    hosting_cp,
                    attachment_id: "concentrator".into(),
                })
            }
            (None, Some(_)) => Err(protocol(format!(
                "HPR upstream target {target} lacks a verified hosting CP"
            ))),
            (None, None) => Err(protocol(format!(
                "HPR RouteSetup target {target} unavailable"
            ))),
        }
    }

    fn current_local_destination(&self, target: &QualifiedName) -> io::Result<Option<Destination>> {
        match self.local_directory.resolve_lu(target) {
            Some(route) => Ok(Some(route)),
            None => unique_cold_llc_route(target, &self.cold_llc_candidates),
        }
    }

    /// A network node peer's RouteSetup whose route ends at SNUSNU.SVC for
    /// an LU that nobody publishes: SVC answered the peer's search as the
    /// LU's end node, for an LU behind another member's network node
    /// (concentrator `cpClient.answer`). The RTP connection ends here and
    /// the BIND goes to SVC, which routes the session on. Only an LU of
    /// another NETID: SVC never claims one of the peer's own.
    fn served_by_svc(
        &self,
        end_node_image: bool,
        hub: Option<&AutoWsHub>,
        final_cp: Option<&str>,
        target: &QualifiedName,
    ) -> io::Result<bool> {
        let local = self.bootstrap.local.cp.to_string();
        if local != crate::llc_session_carrier::NETWORK_NODE_SERVER
            || !end_node_image
            || final_cp != Some(local.as_str())
            || target.netid == self.bootstrap.peer.cp.netid
            || self.current_local_destination(target)?.is_some()
        {
            return Ok(false);
        }
        let Some(hub) = hub else {
            return Ok(false);
        };
        Ok(hub.resolve_lu(&as_wire_name(target))?.is_none())
    }

    fn resolve_route_setup_target(
        &self,
        hub: Option<&AutoWsHub>,
        target: &router_core::session::QualifiedName,
    ) -> io::Result<Destination> {
        // A CP management session can name a CP as its RouteSetup destination
        // even when that CP is not separately exported as an LU. Keep this
        // fallback confined to RouteSetup; application BIND still needs an LU.
        if self.local_directory.resolve_lu(target).is_none() {
            if let Some(hub) = hub {
                let name = as_wire_name(target);
                if hub.resolve_lu(&name)?.is_none() && hub.resolve_cp(&name)?.is_some() {
                    return Ok(Destination::Ws {
                        hosting_cp: target.clone(),
                        attachment_id: "concentrator".into(),
                    });
                }
            }
        }
        self.resolve_target(hub, target)
    }

    fn queue_rtp(&mut self, messages: Vec<RtpIngress>) -> io::Result<()> {
        for message in messages {
            if self.pending_rtp.len() >= MAX_PENDING_RTP_MESSAGES
                || message.bytes.len() > MAX_PENDING_RTP_BYTES - self.pending_rtp_bytes
            {
                return Err(protocol("HPR session ingress backlog full"));
            }
            self.pending_rtp_bytes += message.bytes.len();
            self.pending_rtp.push_back(message);
        }
        Ok(())
    }

    pub(crate) fn on_datagram(
        &mut self,
        link: &EeLdlcEndpoint,
        datagram: &transport_ip_sna::ee::Datagram,
        now_us: u64,
    ) -> io::Result<()> {
        let no_user_work = self.sessions.is_empty()
            && self
                .pending_rtp
                .iter()
                .all(|message| message.kind != RtpIngressKind::User);
        let replace_route = no_user_work
            && self.route_reply.is_none()
            && self.negative_route_reply.is_none()
            && self
                .pending_rtp
                .iter()
                .all(|message| message.kind != RtpIngressKind::RouteSetup);
        // A new CP-CP connection replaces only CP-CP state; LU sessions
        // ride their own connections. After its CP-CP sessions end (an
        // outage UNBIND, a concentrator reconnect) the peer binds again on
        // a fresh connection while its LU sessions continue.
        let replace_cp = self.pending_cp_replies.is_empty()
            && self.pending_reciprocal_replies.is_empty()
            && self.pending_rtp.iter().all(|message| {
                !matches!(
                    message.kind,
                    RtpIngressKind::CpSvcMg | RtpIngressKind::CpSvcMgOut
                )
            });
        let old_route_scope = self.rtp.route_setup_scope();
        let old_cp_scope = self.rtp.cp_scope();
        let messages = match self
            .rtp
            .on_ee_ui(link, datagram, now_us, |kind| match kind {
                RtpIngressKind::RouteSetup => replace_route,
                RtpIngressKind::CpSvcMg => replace_cp,
                RtpIngressKind::CpSvcMgOut => false,
                RtpIngressKind::User => no_user_work,
                RtpIngressKind::RouteSetupOut | RtpIngressKind::UserOut => false,
            }) {
            Ok(messages) => messages,
            Err(error) if error.kind() == io::ErrorKind::InvalidData => {
                warn_limited!(attachment = self.ee_attachment_id.as_deref().unwrap_or("hpr_ip"),
                    peer_ip = ?self.ee_peer_ip, udp_port = datagram.port,
                    dsap = datagram.dsap, ssap = datagram.ssap,
                    generation = link.generation().get(), error = %error,
                    "discarded invalid HPR datagram");
                Vec::new()
            }
            Err(error) => return Err(error),
        };
        if old_route_scope.is_some() && self.rtp.route_setup_scope() != old_route_scope {
            self.route_setup.clear();
            self.route_targets.clear();
            self.route_reply = None;
            self.negative_route_reply = None;
            self.bound_user_scopes.clear();
            tracing::info!(
                attachment = self.ee_attachment_id.as_deref().unwrap_or("hpr_ip"),
                generation = link.generation().get(),
                "HPR RouteSetup RTP restarted on active EE link"
            );
        }
        let peer_rebinds =
            !self.cp_failed && self.cp_relay.as_ref().is_some_and(|relay| !relay.legs().0);
        if old_cp_scope.is_some() && self.rtp.cp_scope() != old_cp_scope && peer_rebinds {
            // The peer's session had ended (an outage UNBIND): its new BIND
            // comes on a new CP-CP connection, as OS/400 sets one up for
            // each. SVC's session, which the peer may just have accepted
            // (SVC binds first after an outage), stays on its own.
            tracing::info!(
                attachment = self.ee_attachment_id.as_deref().unwrap_or("hpr_ip"),
                generation = link.generation().get(),
                "HPR CP management RTP replaced for the peer's new CP-CP session"
            );
        } else if old_cp_scope.is_some() && self.rtp.cp_scope() != old_cp_scope {
            self.cp_management = None;
            self.cp_failed = false;
            self.reciprocal_cp = None;
            if let Some(relay) = self.cp_relay.as_mut() {
                relay.reset()?;
            }
            self.rtp.reset_cp_out();
            tracing::info!(
                attachment = self.ee_attachment_id.as_deref().unwrap_or("hpr_ip"),
                generation = link.generation().get(),
                "HPR CP management RTP restarted on active EE link"
            );
        }
        let live_user_scopes = self.rtp.active_user_scopes();
        self.bound_user_scopes
            .retain(|scope| live_user_scopes.contains(scope));
        self.queue_rtp(messages)
    }

    /// Whether `link` is still the active EE link generation this runtime
    /// was built for. A DISC or a reactivating XID3 ends that generation:
    /// the attachment loop then retires the runtime instead of using it.
    pub(crate) fn serves(&self, link: &EeLdlcEndpoint) -> bool {
        link.phase() == router_core::hpr_ip_activation::Phase::Active
            && link.generation() == self.bootstrap.generation
    }

    pub(crate) fn tick(&mut self, link: &EeLdlcEndpoint, now_us: u64) -> io::Result<()> {
        self.rtp.tick(link, now_us)
    }

    pub(crate) fn pump(
        &mut self,
        link: &EeLdlcEndpoint,
        mut hub: Option<&mut AutoWsHub>,
        now_us: u64,
        mut shared: Option<&mut SharedLocalAccess<'_, '_>>,
    ) -> io::Result<()> {
        let live_scopes = self.rtp.active_user_scopes();
        let verified_management_targets = self
            .route_targets
            .iter()
            .filter_map(|(lu, destination)| {
                let current = match destination {
                    Destination::Llc { .. } => self.current_local_destination(lu).ok().flatten(),
                    Destination::Ws { .. } => {
                        self.resolve_route_setup_target(hub.as_deref(), lu).ok()
                    }
                    _ => None,
                };
                (current.as_ref() == Some(destination)).then(|| {
                    (
                        lu.clone(),
                        destination.hosting_cp().clone(),
                        destination.attachment_id().to_owned(),
                    )
                })
            })
            .collect::<HashSet<_>>();
        self.external_management
            .retain(|lu, cp, attachment, scope| {
                live_scopes.contains(&scope)
                    && verified_management_targets.contains(&(
                        lu.clone(),
                        cp.clone(),
                        attachment.to_owned(),
                    ))
            });
        if let Some(hub) = hub.as_deref_mut() {
            self.refresh_local_exports(hub)?;
        }
        self.try_open_reciprocal_cp(link, now_us)?;
        self.try_route_reply(link, now_us)?;
        self.try_cp_replies(link, now_us)?;
        self.try_reciprocal_replies(link, now_us)?;
        self.try_external_management_replies(link, now_us)?;
        self.try_bind_refusals(link, now_us)?;
        while let Some(message) = self.pending_rtp.front().cloned() {
            let result = match message.kind {
                RtpIngressKind::RouteSetup | RtpIngressKind::RouteSetupOut => {
                    self.route_message(link, hub.as_deref(), &message, now_us)
                }
                RtpIngressKind::User => {
                    self.user_message(hub.as_deref_mut(), &message, shared.as_deref_mut())
                }
                RtpIngressKind::CpSvcMg | RtpIngressKind::CpSvcMgOut if self.cp_failed => {
                    tracing::debug!(kind = ?message.kind,
                        "HPR CP-CP unit dropped after an earlier rejection");
                    Ok(())
                }
                RtpIngressKind::CpSvcMg | RtpIngressKind::CpSvcMgOut if self.cp_relay.is_some() => {
                    self.relay_cp_message(&message)
                }
                RtpIngressKind::CpSvcMg => self.cp_message(&message),
                RtpIngressKind::CpSvcMgOut => self.reciprocal_cp_message(&message),
                RtpIngressKind::UserOut => self.reverse_message(&message),
            };
            if result
                .as_ref()
                .is_err_and(|error| error.kind() == io::ErrorKind::WouldBlock)
            {
                break;
            }
            result?;
            self.pending_rtp.pop_front();
            self.pending_rtp_bytes -= message.bytes.len();
            self.try_route_reply(link, now_us)?;
            self.try_cp_replies(link, now_us)?;
            self.try_reciprocal_replies(link, now_us)?;
            self.try_external_management_replies(link, now_us)?;
            self.try_bind_refusals(link, now_us)?;
        }
        self.pump_pending_opens(link)?;
        self.pump_native_circuits(link)?;
        if let Some(relay) = self.cp_relay.as_mut() {
            if !self.cp_failed {
                if let Err(error) = relay.pump(link, &mut self.rtp, hub.as_deref_mut(), now_us) {
                    if error.kind() != io::ErrorKind::InvalidData {
                        return Err(error);
                    }
                    self.fail_cp_sessions(&error.to_string());
                }
            }
        }
        self.pump_sessions(link, hub, now_us, shared.as_deref_mut())?;
        self.pump_local_drains(shared.as_deref_mut())?;
        let handles = self.reverses.keys().copied().collect::<Vec<_>>();
        for handle in handles {
            let slot = self.reverses.get_mut(&handle).unwrap();
            slot.runtime
                .pump(link, &mut self.rtp, &mut self.switch, now_us)?;
            if slot.runtime.is_done() {
                let slot = self.reverses.remove(&handle).unwrap();
                tracing::info!(
                    handle,
                    active = self.reverses.len(),
                    user_rtp = self.rtp.user_out_count(),
                    "reverse HPR session ended"
                );
                if let Some((ingress_id, proxy_mac)) = slot.llc {
                    if let Some(access) = shared.as_deref_mut() {
                        access
                            .shared
                            .release_llc(access.runner, &ingress_id, proxy_mac)?;
                    }
                }
                if let Some(gateway_id) = slot.mptn {
                    if let Some(access) = shared.as_deref_mut() {
                        access.shared.release_mptn(access.runner, &gateway_id)?;
                    }
                }
            }
        }
        Ok(())
    }

    /// Advance the UNBINDs of `local_drains`: an answered session returns
    /// its adjacency to the runner; a failed one gives it up.
    fn pump_local_drains(
        &mut self,
        mut shared: Option<&mut SharedLocalAccess<'_, '_>>,
    ) -> io::Result<()> {
        let mut index = 0;
        while index < self.local_drains.len() {
            let (attachment_id, local) = &mut self.local_drains[index];
            let done = local.drain_after_remote_close().unwrap_or_else(|error| {
                tracing::warn!(attachment = %attachment_id, error = %error,
                    "local LLC session could not be unbound at shutdown");
                true
            });
            if !done {
                index += 1;
                continue;
            }
            let (attachment_id, local) = self.local_drains.swap_remove(index);
            let Some(access) = shared.as_deref_mut() else {
                continue;
            };
            let Some(carrier_id) = self.active_shared_llc.remove(&attachment_id) else {
                continue;
            };
            match local.into_verified_port() {
                Ok(native) => {
                    tracing::info!(attachment = %attachment_id, carrier = carrier_id,
                        "local LLC session unbound at shutdown");
                    access.runner.return_verified_llc(carrier_id, native)?;
                }
                Err(_) => {
                    access.runner.abandon_verified_llc(carrier_id)?;
                }
            }
        }
        Ok(())
    }

    fn try_external_management_replies(
        &mut self,
        link: &EeLdlcEndpoint,
        now_us: u64,
    ) -> io::Result<()> {
        let rtp = &mut self.rtp;
        let bound = self
            .external_management
            .pump(|scope, reply| rtp.send_user_on_scope(link, scope, reply, now_us))?;
        if let Some(scope) = bound {
            if !self.bound_user_scopes.contains(&scope) {
                self.bound_user_scopes.push(scope);
            }
            tracing::info!(
                generation = scope.generation.get(),
                user_tcid = format_args!("{:016x}", scope.initial_plu_tcid),
                "external CP management BIND answered on EE user RTP"
            );
        }
        Ok(())
    }

    /// Admit one source selected by the shared LLC/TCP62 socket owner. Its
    /// reservation is released on every failed admission path.
    pub(crate) fn accept_shared_source(
        &mut self,
        ready: ReadyLocalHpr,
        link: &EeLdlcEndpoint,
        shared: &mut HprSharedLocal,
        runner: &mut AutoLocalSessionRunner<'_>,
    ) -> io::Result<()> {
        enum Reservation {
            Llc(String, [u8; 6]),
            Mptn(String),
            Ee,
        }
        let (identity, mut source, target_ee_id, reservation, ordinal) = match ready {
            ReadyLocalHpr::Llc(ready) => (
                ready.identity,
                ready.source,
                ready.target_ee_id,
                Reservation::Llc(ready.ingress_id, ready.proxy_mac),
                126,
            ),
            ReadyLocalHpr::Mptn(ready) => (
                ready.identity,
                ready.source,
                ready.target_ee_id,
                Reservation::Mptn(ready.gateway_id),
                125,
            ),
            ReadyLocalHpr::Ee {
                target_ee_id,
                identity,
                source,
            } => (identity, source, target_ee_id, Reservation::Ee, 124),
        };
        let setup = (|| -> io::Result<(u8, Vec<u8>, [u8; 4], u64)> {
            if !self.can_accept_local() {
                return Err(io::Error::new(
                    io::ErrorKind::WouldBlock,
                    "EE reverse route busy",
                ));
            }
            if self.ee_attachment_id.as_deref() != Some(&target_ee_id) {
                return Err(protocol("local source selected another EE attachment"));
            }
            let tg = link
                .tg_number()
                .ok_or_else(|| protocol("active EE link has no TG"))?;
            let (label, instance) = target_nce(
                &self.bootstrap.local.tower.route_setup_nce_label,
                self.lu_nce_instance,
                ordinal,
            )?;
            self.switch
                .replace_routes(
                    HPR_ADAPTER,
                    vec![Reachability {
                        lu: Some(identity.target_lu.clone()),
                        cp: identity.target_cp.clone(),
                    }],
                )
                .map_err(|error| protocol(format!("local EE route admission: {error:?}")))?;
            let handle = self.next_handle;
            self.next_handle = self
                .next_handle
                .checked_add(1)
                .ok_or_else(|| protocol("HPR session handles exhausted"))?;
            Ok((tg, label, instance, handle))
        })();
        let (tg, label, instance, handle) = match setup {
            Ok(value) => value,
            Err(error) => {
                let _ = source.close();
                match reservation {
                    Reservation::Llc(id, mac) => shared.release_llc(runner, &id, mac)?,
                    Reservation::Mptn(id) => shared.release_mptn(runner, &id)?,
                    Reservation::Ee => {}
                }
                return Err(error);
            }
        };
        let (mut reverse_llc, mut reverse_mptn) = (None, None);
        match reservation {
            Reservation::Llc(id, mac) => {
                tracing::info!(ingress = %id, target = %target_ee_id,
                    source_lu = %identity.source_lu, target_lu = %identity.target_lu,
                    handle, "shared LLC session admitted to EE peer");
                reverse_llc = Some((id, mac));
            }
            Reservation::Mptn(id) => {
                tracing::info!(gateway = %id, target = %target_ee_id,
                    source_lu = %identity.source_lu, target_lu = %identity.target_lu,
                    handle, "shared MPTN session admitted to EE peer");
                reverse_mptn = Some(id);
            }
            Reservation::Ee => {
                tracing::info!(target = %target_ee_id,
                    source_lu = %identity.source_lu, target_lu = %identity.target_lu,
                    handle, "local EE session admitted to EE peer");
            }
        }
        self.insert_reverse(
            reverse_llc,
            reverse_mptn,
            ReverseRuntime::with_source(
                identity,
                source,
                LOCAL_ADAPTER,
                self.bootstrap.clone(),
                handle,
                tg,
                reciprocal_nonce().to_be_bytes(),
                label,
                instance,
                router_core::hpr_route_setup_initiator::DirectLinkMetrics {
                    transmission_time_us: 1000,
                    capacity_kbps: 100_000,
                    liveness_seconds: 10,
                },
            ),
        );
        Ok(())
    }

    fn try_open_reciprocal_cp(&mut self, link: &EeLdlcEndpoint, now_us: u64) -> io::Result<()> {
        if self.cp_failed || self.shutting_down || !self.reciprocal_cp_ready() {
            return Ok(());
        }
        if self.reciprocal_cp.is_none() {
            let nonce = reciprocal_nonce();
            self.reciprocal_cp = Some(
                ReciprocalCpSession::new(self.bootstrap.clone(), nonce)
                    .map_err(|error| protocol(format!("HPR reciprocal CP BIND: {error}")))?,
            );
        }
        let session = self.reciprocal_cp.as_mut().unwrap();
        if session.phase() != CpInitiatorPhase::BindPrepared {
            return Ok(());
        }
        let bind = session
            .prepare_bind()
            .map_err(|error| protocol(format!("HPR reciprocal CP BIND: {error}")))?;
        if self.rtp.open_cp(link, bind, now_us)? {
            session
                .mark_bind_sent()
                .map_err(|error| protocol(format!("HPR reciprocal CP BIND send: {error}")))?;
            tracing::info!(local_cp = %self.bootstrap.local.cp,
                peer_cp = %self.bootstrap.peer.cp,
                generation = self.bootstrap.generation.get(),
                "HPR reciprocal CP BIND transmitted");
        }
        Ok(())
    }

    fn reciprocal_cp_ready(&self) -> bool {
        self.pending_cp_replies.is_empty()
            && self
                .cp_management
                .as_ref()
                .is_some_and(CpManagementResponder::ready_for_reciprocal)
    }

    /// A unit on either CP-CP connection, relayed to or from SNUSNU.SVC.
    fn relay_cp_message(&mut self, message: &RtpIngress) -> io::Result<()> {
        let relay = self.cp_relay.as_mut().unwrap();
        let result = match message.kind {
            RtpIngressKind::CpSvcMg => {
                let scope = self
                    .rtp
                    .cp_scope()
                    .ok_or_else(|| protocol("HPR CP-CP RTP scope missing"))?;
                let local_sa = (1u64 << 63) | reciprocal_nonce();
                match relay.on_peer(scope, message.observation, &message.bytes, local_sa) {
                    // The peer CP is the source LU of its circuit to SVC.
                    Ok(Some(identity)) => Ok(self
                        .peer_lus
                        .as_mut()
                        .is_some_and(|peer_lus| peer_lus.observe(&identity))),
                    Ok(None) => Ok(false),
                    Err(error) => Err(error),
                }
            }
            _ => relay
                .on_svc(self.rtp.cp_out_scope(), message.observation, &message.bytes)
                .map(|()| false),
        };
        match result {
            Ok(true) => {
                if let Some(attachment_id) = self.ee_attachment_id.clone() {
                    self.refresh_ee_directory(&attachment_id)?;
                }
                Ok(())
            }
            Ok(false) => Ok(()),
            Err(error) if error.kind() == io::ErrorKind::InvalidData => {
                let unbound = self.cp_relay.as_ref().is_some_and(|relay| !relay.legs().0);
                if !(unbound && self.refuse_cp_bind(message, &error.to_string())?) {
                    self.fail_cp_sessions(&error.to_string());
                }
                Ok(())
            }
            Err(error) => Err(error),
        }
    }

    /// A CPSVCMG BIND from the peer that starts no session (none is bound
    /// on its connection) and cannot be taken gets a negative response,
    /// sense X'08090000'; CP-CP service stays up for the next BIND, which
    /// the peer sends as for any recoverable activation failure
    /// (SC30-3422-04 2.5.3.4.9, Figure 5-4). False if `message` is not
    /// such a BIND.
    fn refuse_cp_bind(&mut self, message: &RtpIngress, reason: &str) -> io::Result<bool> {
        if message.kind != RtpIngressKind::CpSvcMg {
            return Ok(false);
        }
        let Ok(fid5) = Fid5WholeBiu::parse_complete(&message.bytes) else {
            return Ok(false);
        };
        if !matches!(fid5.classify_bind(), Ok(Some(_))) {
            return Ok(false);
        }
        let refusal = bind_refusal(fid5, SENSE_MODE_INCONSISTENCY.to_be_bytes())?;
        tracing::warn!(peer_cp = %self.bootstrap.peer.cp, reason,
            "HPR CP-CP BIND refused; CP-CP service kept");
        self.pending_cp_reply_bytes += refusal.len();
        self.pending_cp_replies.push_back(refusal);
        Ok(true)
    }

    /// Sort admitted concentrator circuits by their BIND: SVC's CPSVCMG
    /// session goes to the CP-CP relay, any other to an LU session.
    fn pump_pending_opens(&mut self, link: &EeLdlcEndpoint) -> io::Result<()> {
        let mut index = 0;
        while index < self.pending_opens.len() {
            let pending = &mut self.pending_opens[index];
            let first = match pending.source.poll()? {
                Some(SourceUpdate::Event(event)) => event,
                Some(SourceUpdate::Closed) => {
                    self.pending_opens.swap_remove(index);
                    continue;
                }
                None if pending.since.elapsed() > PENDING_OPEN_TIMEOUT => {
                    let mut pending = self.pending_opens.swap_remove(index);
                    tracing::warn!(source_lu = %pending.identity.source_lu,
                        target_lu = %pending.identity.target_lu,
                        "concentrator circuit sent no BIND; closed");
                    pending.source.close()?;
                    continue;
                }
                None => {
                    index += 1;
                    continue;
                }
            };
            let pending = self.pending_opens.swap_remove(index);
            let relay = self.cp_relay.as_mut().unwrap();
            if relay.is_svc_bind(&first) {
                let mut source = pending.source;
                if self.cp_failed || relay.svc_busy() {
                    tracing::warn!("SVC CP-CP circuit refused: CP-CP service is down or busy");
                    source.close()?;
                    continue;
                }
                let local_sa = (1u64 << 63) | reciprocal_nonce();
                relay.start_svc(source, first, local_sa)?;
                continue;
            }
            let attachment_id = self.ee_attachment_id.clone().unwrap_or_default();
            let relayed = self.relay_sessions;
            self.start_reverse(
                pending.identity,
                Box::new(pending.source),
                relayed,
                link,
                &attachment_id,
            )?;
        }
        Ok(())
    }

    /// A CP-CP unit the router cannot handle ends CP-CP service on this
    /// link, not the link: the peer's LU sessions and routes stay up. Each
    /// CP-CP session ends at the peer with UNBIND X'FE', sense X'08090000'
    /// (mode inconsistency: the unit cannot be handled in this state), so
    /// the peer knows its CP-CP sessions are down instead of waiting on
    /// them. The sense is not recoverable (SC30-3422-04 2.5.3.4.9, Figure
    /// 5-5): the same units would fail again, and a recoverable sense would
    /// have the peer bind again at once, in a loop. The peer starts its
    /// CP-CP sessions again when it reactivates the link or its operator
    /// restarts them; its fresh CP-CP RTP connection clears the failure.
    fn fail_cp_sessions(&mut self, reason: &str) {
        tracing::warn!(local_cp = %self.bootstrap.local.cp,
            peer_cp = %self.bootstrap.peer.cp,
            generation = self.bootstrap.generation.get(),
            reason, "HPR CP-CP session failed; EE link kept");
        self.cp_failed = true;
        self.pending_cp_replies.clear();
        self.pending_cp_reply_bytes = 0;
        self.pending_reciprocal_replies.clear();
        self.pending_reciprocal_reply_bytes = 0;
        let sense = SENSE_MODE_INCONSISTENCY;
        let mut units = Vec::new();
        if let Some(relay) = self.cp_relay.as_mut() {
            match relay.fail(sense) {
                Ok(ending) => units = ending,
                Err(error) => {
                    tracing::warn!(error = %error, "CP-CP sessions could not be ended")
                }
            }
        } else {
            units.extend(
                self.cp_management
                    .as_mut()
                    .and_then(|responder| responder.prepare_failure_unbind(sense))
                    .map(|unbind| (RtpIngressKind::CpSvcMg, unbind)),
            );
            units.extend(
                self.reciprocal_cp
                    .as_mut()
                    .and_then(|session| session.prepare_failure_unbind(sense))
                    .map(|unbind| (RtpIngressKind::CpSvcMgOut, unbind)),
            );
        }
        for (kind, unit) in units {
            if kind == RtpIngressKind::CpSvcMg {
                self.pending_cp_reply_bytes += unit.len();
                self.pending_cp_replies.push_back(unit);
            } else {
                self.pending_reciprocal_reply_bytes += unit.len();
                self.pending_reciprocal_replies.push_back(unit);
            }
        }
    }

    fn reciprocal_cp_message(&mut self, message: &RtpIngress) -> io::Result<()> {
        if !self.pending_reciprocal_replies.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "HPR reciprocal CP response pending",
            ));
        }
        let scope = self
            .rtp
            .cp_out_scope()
            .ok_or_else(|| protocol("HPR reciprocal CP RTP scope missing"))?;
        let mut candidate = self
            .reciprocal_cp
            .as_ref()
            .ok_or_else(|| protocol("HPR reciprocal CP session missing"))?
            .clone();
        let replies = match candidate.ingest(scope, message.observation, &message.bytes) {
            Ok(replies) => replies,
            Err(error) => {
                self.fail_cp_sessions(&format!("HPR reciprocal CP BIU rejected: {error}"));
                return Ok(());
            }
        };
        let reply_bytes = replies.iter().try_fold(0usize, |used, reply| {
            used.checked_add(reply.len())
                .ok_or_else(|| protocol("HPR reciprocal CP reply size overflow"))
        })?;
        if replies.len() > MAX_PENDING_CP_REPLIES || reply_bytes > MAX_PENDING_CP_REPLY_BYTES {
            return Err(protocol("HPR reciprocal CP response exceeds queue limits"));
        }
        let (replies, reply_bytes) = if self.shutting_down && !candidate.is_unbinding() {
            // The BIND response arrived after the stop began: the new
            // session ends at once instead of exchanging capabilities.
            let sense = u32::from_be_bytes(SENSE_RESOURCE_UNAVAILABLE);
            let unbind = candidate.prepare_unbind(0x0f, sense);
            let bytes = unbind.as_ref().map_or(0, Vec::len);
            (unbind.into_iter().collect(), bytes)
        } else {
            (replies, reply_bytes)
        };
        if candidate.phase() == CpInitiatorPhase::Active {
            tracing::info!(local_cp = %self.bootstrap.local.cp,
                peer_cp = %self.bootstrap.peer.cp,
                generation = self.bootstrap.generation.get(),
                "HPR reciprocal CP session active");
        }
        self.reciprocal_cp = Some(candidate);
        self.pending_reciprocal_reply_bytes = reply_bytes;
        self.pending_reciprocal_replies.extend(replies);
        Ok(())
    }

    fn try_reciprocal_replies(&mut self, link: &EeLdlcEndpoint, now_us: u64) -> io::Result<()> {
        while let Some(reply) = self.pending_reciprocal_replies.front() {
            let marks_capabilities = self.reciprocal_cp.as_ref().is_some_and(|session| {
                session.phase() == CpInitiatorPhase::CapabilitiesPrepared && !session.is_unbinding()
            });
            if marks_capabilities {
                let prepared = self
                    .reciprocal_cp
                    .as_ref()
                    .unwrap()
                    .prepare_capabilities()
                    .map_err(|error| {
                        protocol(format!("HPR reciprocal CP capabilities: {error}"))
                    })?;
                if prepared != reply {
                    return Err(protocol(
                        "HPR reciprocal CP reply differs from prepared capabilities",
                    ));
                }
            }
            if !self.rtp.send_cp(link, reply, now_us)? {
                break;
            }
            self.pending_reciprocal_reply_bytes -= reply.len();
            self.pending_reciprocal_replies.pop_front();
            if marks_capabilities {
                self.reciprocal_cp
                    .as_mut()
                    .unwrap()
                    .mark_capabilities_sent()
                    .map_err(|error| {
                        protocol(format!("HPR reciprocal CP capabilities send: {error}"))
                    })?;
            }
        }
        Ok(())
    }

    fn cp_message(&mut self, message: &RtpIngress) -> io::Result<()> {
        // A response remains queued until RTP accepts it. Withhold the next
        // management BIU while that response is pending so protocol state
        // cannot advance ahead of its wire delivery.
        if !self.pending_cp_replies.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "HPR CP management response pending",
            ));
        }
        if self.shutting_down && self.cp_management.is_none() {
            // A CP-CP BIND while the router stops gets a negative response.
            if let Ok(fid5) = Fid5WholeBiu::parse_complete(&message.bytes) {
                if matches!(fid5.classify_bind(), Ok(Some(_))) {
                    let refusal = bind_refusal(fid5, SENSE_RESOURCE_UNAVAILABLE)?;
                    tracing::info!(peer_cp = %self.bootstrap.peer.cp,
                        "HPR CP-CP BIND refused: the router is stopping");
                    self.pending_cp_reply_bytes = refusal.len();
                    self.pending_cp_replies.push_back(refusal);
                }
            }
            return Ok(());
        }
        let responder = match self.cp_management.as_ref() {
            Some(responder) => responder.clone(),
            None => {
                let scope = self
                    .rtp
                    .cp_scope()
                    .ok_or_else(|| protocol("HPR CP management RTP scope missing"))?;
                CpManagementResponder::new(self.bootstrap.clone(), scope)
            }
        };
        let mut candidate = responder;
        let replies = match candidate.ingest(message.observation, &message.bytes) {
            Ok(replies) => replies,
            Err(error) => {
                let reason = format!("HPR CP management BIU rejected: {error}");
                let unbound = self
                    .cp_management
                    .as_ref()
                    .is_none_or(CpManagementResponder::session_ended);
                if !(unbound && self.refuse_cp_bind(message, &reason)?) {
                    self.fail_cp_sessions(&reason);
                }
                return Ok(());
            }
        };
        let reply_bytes = replies.iter().try_fold(0usize, |used, reply| {
            used.checked_add(reply.len())
                .ok_or_else(|| protocol("HPR CP management reply size overflow"))
        })?;
        if replies.len() > MAX_PENDING_CP_REPLIES || reply_bytes > MAX_PENDING_CP_REPLY_BYTES {
            return Err(protocol("HPR CP management response exceeds queue limits"));
        }
        self.cp_management = Some(candidate);
        self.pending_cp_reply_bytes = reply_bytes;
        self.pending_cp_replies.extend(replies);
        Ok(())
    }

    fn try_cp_replies(&mut self, link: &EeLdlcEndpoint, now_us: u64) -> io::Result<()> {
        while let Some(reply) = self.pending_cp_replies.front() {
            if !self
                .rtp
                .send(link, RtpIngressKind::CpSvcMg, reply, now_us)?
            {
                break;
            }
            self.pending_cp_reply_bytes -= reply.len();
            self.pending_cp_replies.pop_front();
        }
        Ok(())
    }

    fn route_message(
        &mut self,
        link: &EeLdlcEndpoint,
        hub: Option<&AutoWsHub>,
        message: &RtpIngress,
        _now_us: u64,
    ) -> io::Result<()> {
        let request = RouteSetupGds::parse(&message.bytes)
            .map_err(|error| protocol(format!("invalid HPR RouteSetup: {error:?}")))?;
        match classify_route_ingress(
            &request,
            message.observation.generation,
            &self
                .reverses
                .values()
                .filter_map(|slot| slot.runtime.route_reply_key())
                .collect::<Vec<_>>(),
        ) {
            RouteIngressDisposition::StaleReply => {
                tracing::warn!(pcid = ?request.pcid, generation = message.observation.generation.get(),
                    kind = ?request.kind, "ignoring stale or unrelated HPR RouteSetup reply");
                return Ok(());
            }
            RouteIngressDisposition::ReverseReply => {}
            RouteIngressDisposition::Request => {}
        }
        if request.kind != RouteSetupKind::Request {
            let generation = message.observation.generation;
            let reverse = &mut self
                .reverses
                .values_mut()
                .find(|slot| slot.runtime.route_reply_key() == Some((generation, request.pcid)))
                .expect("matched reverse route exists")
                .runtime;
            let result = if request.kind == RouteSetupKind::PositiveReply {
                reverse.on_rtp(message.clone(), &mut self.switch)
            } else {
                Err(protocol("negative HPR RouteSetup reply"))
            };
            if let Err(error) = result {
                tracing::warn!(pcid = ?request.pcid, error = %error,
                    "reverse HPR RouteSetup rejected; closing one LU circuit");
                reverse.abort_route(&mut self.switch)?;
            }
            return Ok(());
        }
        if self.route_reply.is_some() || self.negative_route_reply.is_some() {
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "route reply pending",
            ));
        }
        // A request we cannot serve is refused on its own RouteSetup RTP;
        // it never resets the EE link and the sessions on it.
        match self.serve_route_request(link, hub, &request, message) {
            Err(error) if error.kind() == io::ErrorKind::InvalidData => {
                let reply = encode_route_setup_negative(&self.bootstrap, &message.bytes)
                    .map_err(|_| protocol(format!("unanswerable HPR RouteSetup: {error}")))?;
                tracing::warn!(pcid = ?request.pcid, destination_lu = ?request.destination_lu_name,
                    final_cp = ?request.final_hop_cp(), error = %error,
                    "refusing HPR RouteSetup");
                self.negative_route_reply = Some((reply, message.kind));
                Ok(())
            }
            other => other,
        }
    }

    fn serve_route_request(
        &mut self,
        link: &EeLdlcEndpoint,
        hub: Option<&AutoWsHub>,
        request: &RouteSetupGds<'_>,
        message: &RtpIngress,
    ) -> io::Result<()> {
        // A route that continues past us over TGs without RTP names no LU:
        // our RTP endpoint serves every LU of the final hop's CP.
        let target_name = match request.destination_lu_name.clone() {
            Some(name) => Some(name),
            None if !request.path_switch => Some(
                request
                    .final_hop_cp()
                    .filter(|_| {
                        request
                            .route_hops()
                            .is_ok_and(|(_, _, hops)| hops.len() > 1)
                    })
                    .ok_or_else(|| protocol("HPR RouteSetup names no destination"))?,
            ),
            None => None,
        };
        let Some(target_name) = target_name.as_deref() else {
            if request.path_switch && self.try_live_path_switch(hub, request, message)? {
                return Ok(());
            }
            let tg = link
                .tg_number()
                .ok_or_else(|| protocol("HPR route has no active TG"))?;
            let reply = encode_stale_path_switch_negative(&self.bootstrap, tg, &message.bytes)
                .map_err(|error| {
                    protocol(format!("invalid HPR path-switch RouteSetup: {error:?}"))
                })?;
            self.negative_route_reply = Some((reply, message.kind));
            tracing::warn!(pcid = ?request.pcid, generation = self.bootstrap.generation.get(),
                "rejecting stale HPR path-switch RouteSetup without LU");
            return Ok(());
        };
        let target: router_core::session::QualifiedName = target_name
            .parse()
            .map_err(|_| protocol("invalid HPR RouteSetup target LU"))?;
        let destination = if self
            .sessions
            .values()
            .any(|session| session.identity.target_lu == target && session.local.is_some())
        {
            self.route_targets
                .get(&target)
                .cloned()
                .ok_or_else(|| protocol("active local HPR session lost its route"))?
        } else {
            match self.resolve_route_setup_target(hub, &target) {
                Ok(destination) => destination,
                Err(_)
                    if self.served_by_svc(
                        link.presents_end_node_image(),
                        hub,
                        request.final_hop_cp().as_deref(),
                        &target,
                    )? =>
                {
                    tracing::info!(target_lu = %target, peer_cp = %self.bootstrap.peer.cp,
                        "HPR RouteSetup to SVC for an LU it owns for a network node peer");
                    Destination::Ws {
                        hosting_cp: self.bootstrap.local.cp.clone(),
                        attachment_id: "concentrator".into(),
                    }
                }
                Err(error) => return Err(error),
            }
        };
        if self
            .route_targets
            .get(&target)
            .is_some_and(|previous| previous != &destination)
        {
            return Err(protocol("HPR target route changed on active TG"));
        }
        let mut new_service = if self.route_setup.contains_key(&target) {
            None
        } else {
            let tg = link
                .tg_number()
                .ok_or_else(|| protocol("HPR route has no active TG"))?;
            if self.route_setup.len() >= MAX_ACTIVE_HPR_SESSIONS {
                return Err(protocol("HPR target route limit reached"));
            }
            let control = &self.bootstrap.local.tower.route_setup_nce_label;
            let used = self
                .route_setup
                .values()
                .map(|service| service.lu_nce_label().to_vec())
                .collect::<HashSet<_>>();
            let ordinal = target_ordinal(&target, |ordinal| {
                target_nce(control, self.lu_nce_instance, ordinal)
                    .is_ok_and(|(label, _)| !used.contains(&label))
            })?;
            let (user_label, instance) = target_nce(control, self.lu_nce_instance, ordinal)?;
            let metrics = ReverseLinkMetrics {
                transmission_time_us: 1000,
                capacity_kbps: 100_000,
                liveness_seconds: 10,
            };
            let service = match &destination {
                // An LU of another NETID that SVC owns for a network node
                // peer (`served_by_svc`).
                Destination::Ws { hosting_cp, .. }
                    if *hosting_cp == self.bootstrap.local.cp
                        && target.netid != hosting_cp.netid =>
                {
                    DirectRouteSetupService::new_served(
                        self.bootstrap.clone(),
                        target.clone(),
                        user_label,
                        instance,
                        tg,
                        metrics,
                        16,
                    )
                }
                Destination::Ws { hosting_cp, .. } if *hosting_cp == self.bootstrap.local.cp => {
                    DirectRouteSetupService::new(
                        self.bootstrap.clone(),
                        target.clone(),
                        user_label,
                        instance,
                        tg,
                        metrics,
                        16,
                    )
                }
                Destination::Ws { hosting_cp, .. }
                | Destination::Llc { hosting_cp, .. }
                | Destination::Mptn { hosting_cp, .. }
                | Destination::Ee { hosting_cp, .. } => {
                    if matches!(&destination, Destination::Ee { attachment_id, .. }
                        if self.ee_attachment_id.as_deref() == Some(attachment_id.as_str()))
                    {
                        return Err(protocol("HPR route loops to same EE attachment"));
                    }
                    DirectRouteSetupService::new_verified_external(
                        self.bootstrap.clone(),
                        target.clone(),
                        hosting_cp.clone(),
                        user_label,
                        instance,
                        tg,
                        metrics,
                        16,
                    )
                }
            }
            .map_err(|error| protocol(format!("HPR RouteSetup service: {error:?}")))?;
            Some(service)
        };
        let service = match new_service {
            Some(ref mut service) => service,
            None => self.route_setup.get_mut(&target).unwrap(),
        };
        let reply = service
            .prepare_reply(self.bootstrap.generation, &message.bytes)
            .map_err(|error| protocol(format!("HPR RouteSetup rejected: {error:?}")))?;
        if let Some(service) = new_service {
            self.route_setup.insert(target.clone(), service);
        }
        self.route_reply = Some((target.clone(), reply, message.kind));
        self.route_targets.insert(target, destination);
        Ok(())
    }

    fn try_live_path_switch(
        &mut self,
        hub: Option<&AutoWsHub>,
        request: &RouteSetupGds<'_>,
        message: &RtpIngress,
    ) -> io::Result<bool> {
        let Some(nce_label) = request
            .vectors
            .iter()
            .find(|vector| vector.key == 0x26)
            .and_then(|vector| vector.wire.get(2..))
        else {
            return Ok(false);
        };
        let Some(cos_tpf) = request
            .vectors
            .iter()
            .find(|vector| vector.key == 0x2c)
            .map(|vector| vector.wire)
        else {
            return Ok(false);
        };
        let Some(active) = self.rtp.active_authorized_route_for_nce(nce_label, cos_tpf) else {
            return Ok(false);
        };
        let target = active.target_lu.clone();
        let Some(destination) = self.route_targets.get(&target) else {
            return Ok(false);
        };
        let live = match destination {
            Destination::Llc { .. } | Destination::Mptn { .. } | Destination::Ee { .. } => {
                self.current_local_destination(&target).ok().flatten() == Some(destination.clone())
            }
            Destination::Ws { .. } => {
                self.resolve_route_setup_target(hub, &target).ok().as_ref() == Some(destination)
            }
        };
        // An LU that left the directory (a Delete, or the end of its end
        // node's CP-CP sessions) keeps its established sessions, as in APPN:
        // their RTP connection may still path-switch to them.
        let established = established_session_to(
            self.sessions.values().map(|session| EstablishedLeg {
                target_lu: &session.identity.target_lu,
                ws: session.ws.is_some() && !session.ws_closed,
                local_attachment: session
                    .local
                    .as_ref()
                    .and(session.local_attachment_id.as_deref()),
            }),
            &target,
            destination,
        );
        if !live && !established {
            tracing::warn!(target_lu = %target, pcid = ?request.pcid,
                "HPR path-switch target lost live route proof");
            return Ok(false);
        }
        if !live {
            tracing::info!(target_lu = %target, pcid = ?request.pcid,
                "HPR path-switch for an established session to an LU no longer in the directory");
        }
        let Some(service) = self.route_setup.get_mut(&target) else {
            return Ok(false);
        };
        match service.prepare_path_switch_reply(
            message.observation.generation,
            &message.bytes,
            &active,
        ) {
            Ok(reply) => {
                self.route_reply = Some((target.clone(), reply, message.kind));
                tracing::info!(target_lu = %target, pcid = ?request.pcid,
                    generation = message.observation.generation.get(),
                    "HPR path-switch matched live authorized user route");
                Ok(true)
            }
            Err(error) => {
                tracing::warn!(target_lu = %target, pcid = ?request.pcid,
                    error = ?error, "HPR path-switch rejected by route proof");
                Ok(false)
            }
        }
    }

    fn try_route_reply(&mut self, link: &EeLdlcEndpoint, now_us: u64) -> io::Result<()> {
        if let Some((reply, kind)) = self.negative_route_reply.as_ref() {
            let reply = reply.clone();
            let kind = *kind;
            if self.send_route_reply(link, kind, &reply, now_us)? {
                self.negative_route_reply = None;
                tracing::info!(
                    generation = self.bootstrap.generation.get(),
                    "HPR negative RouteSetup reply transmitted"
                );
            }
            return Ok(());
        }
        let Some((target, reply, kind)) = self.route_reply.as_ref() else {
            return Ok(());
        };
        if let Some(
            destination @ (Destination::Llc { .. }
            | Destination::Mptn { .. }
            | Destination::Ee { .. }),
        ) = self.route_targets.get(target)
        {
            let active_local = self
                .sessions
                .values()
                .any(|session| session.identity.target_lu == *target && session.local.is_some());
            if !active_local && self.current_local_destination(target)? != Some(destination.clone())
            {
                return Ok(());
            }
        }
        let reply_bytes = reply.gds.clone();
        let kind = *kind;
        if !self.send_route_reply(link, kind, &reply_bytes, now_us)? {
            return Ok(());
        }
        let (target, reply, _) = self.route_reply.take().unwrap();
        let authorized = self
            .route_setup
            .get_mut(&target)
            .unwrap()
            .confirm_reply_sent(self.bootstrap.generation, reply.pcid, &reply.gds)
            .map_err(|error| protocol(format!("HPR RouteSetup confirmation: {error:?}")))?;
        self.rtp.authorize_user_route(authorized)?;
        tracing::info!(target_lu = %target,
            generation = self.bootstrap.generation.get(),
            "HPR direct RouteSetup reply transmitted and user route authorized");
        Ok(())
    }

    fn send_route_reply(
        &mut self,
        link: &EeLdlcEndpoint,
        kind: RtpIngressKind,
        reply: &[u8],
        now_us: u64,
    ) -> io::Result<bool> {
        match kind {
            RtpIngressKind::RouteSetup => {
                self.rtp
                    .send(link, RtpIngressKind::RouteSetup, reply, now_us)
            }
            RtpIngressKind::RouteSetupOut => self.rtp.send_route_out(link, reply, now_us),
            _ => Err(protocol("RouteSetup reply has no RTP source")),
        }
    }

    fn user_message(
        &mut self,
        hub: Option<&mut AutoWsHub>,
        message: &RtpIngress,
        shared: Option<&mut SharedLocalAccess<'_, '_>>,
    ) -> io::Result<()> {
        let fid5 = Fid5WholeBiu::parse_complete(&message.bytes)
            .map_err(|error| protocol(format!("invalid HPR user BIU: {error:?}")))?;
        let bind = fid5
            .classify_bind()
            .map_err(|error| protocol(format!("invalid HPR BIND: {error:?}")))?;
        let external_start = if let Some(bind) = bind.as_ref() {
            match self.external_management_start(hub.as_deref(), message, bind) {
                Ok(start) => start,
                Err(error) if error.kind() == io::ErrorKind::InvalidData => {
                    tracing::warn!(error = %error, generation = message.observation.generation.get(),
                        user_tcid = format_args!("{:016x}", message.observation.tcid),
                        "external CP BIND refused without dropping EE adjacency");
                    return self.refuse_bind(message, SENSE_RESOURCE_UNAVAILABLE);
                }
                Err(error) => return Err(error),
            }
        } else {
            None
        };
        let external = match self.external_management.receive(
            message.observation,
            &message.bytes,
            external_start,
        ) {
            Ok(handled) => handled,
            Err(error) if error.kind() == io::ErrorKind::InvalidData => {
                tracing::warn!(error = %error, generation = message.observation.generation.get(),
                    user_tcid = format_args!("{:016x}", message.observation.tcid),
                    "external CP management BIU rejected without dropping EE adjacency");
                if bind.is_some() {
                    return self.refuse_bind(message, SENSE_RESOURCE_UNAVAILABLE);
                }
                return Ok(());
            }
            Err(error) => return Err(error),
        };
        if external {
            return Ok(());
        }
        if bind.is_some() && self.shutting_down {
            tracing::info!(
                user_tcid = format_args!("{:016x}", message.observation.tcid),
                "HPR BIND refused: the router is stopping"
            );
            return self.refuse_bind(message, SENSE_RESOURCE_UNAVAILABLE);
        }
        if bind.is_some() {
            let peer_sa = u64::from_be_bytes(fid5.session_address);
            if let Some(session) = self
                .sessions
                .values()
                .find(|session| session.peer_sa == peer_sa)
            {
                if session.bind_message == message.bytes
                    && self.rtp.user_scope_for(&message.observation) == Some(session.rtp_scope)
                {
                    tracing::debug!(
                        peer_sa = format_args!("{peer_sa:016x}"),
                        "duplicate HPR BIND ignored on existing session"
                    );
                    return Ok(());
                }
                tracing::warn!(
                    peer_sa = format_args!("{peer_sa:016x}"),
                    "HPR BIND conflicts with an active session's address; refused"
                );
                return self.refuse_bind(message, SENSE_RESOURCE_UNAVAILABLE);
            }
            // A BIND this router cannot carry ends only that session: it
            // gets a negative response, and the EE link stays up.
            return match self.start_user_session(hub, message, shared) {
                Err(error) if error.kind() == io::ErrorKind::InvalidData => {
                    tracing::warn!(error = %error, generation = message.observation.generation.get(),
                        user_tcid = format_args!("{:016x}", message.observation.tcid),
                        "HPR BIND refused without dropping EE adjacency");
                    self.refuse_bind(message, SENSE_RESOURCE_UNAVAILABLE)
                }
                other => other,
            };
        }
        let handle = u64::from_be_bytes(fid5.session_address);
        let Some(session) = self.sessions.get_mut(&handle) else {
            // For instance a unit of a session whose BIND was refused.
            tracing::warn!(
                sa = format_args!("{handle:016x}"),
                "HPR user BIU for no active session dropped"
            );
            return Ok(());
        };
        if let Some(credit) = session.pending_credit.take() {
            if let Err(error) = self
                .switch
                .submit(HPR_ADAPTER, session.handle, credit.clone())
            {
                session.pending_credit = Some(credit);
                return Err(io::Error::new(
                    io::ErrorKind::WouldBlock,
                    format!("HPR credit backpressure: {error:?}"),
                ));
            }
        }
        let (candidate, ingress) = session
            .adapter
            .preview_ingress(message.observation, &message.bytes)
            .map_err(|error| protocol(format!("invalid HPR session BIU: {error:?}")))?;
        let submitted = match ingress.event {
            Some(event) => self.switch.submit(HPR_ADAPTER, session.handle, event),
            None => Ok(()),
        };
        match submitted {
            Ok(()) => {}
            Err(SwitchError::Fabric(FabricError::Capacity)) => {
                return Err(io::Error::new(
                    io::ErrorKind::WouldBlock,
                    "HPR fabric backpressure",
                ));
            }
            Err(error) => return Err(protocol(format!("HPR session event rejected: {error:?}"))),
        }
        session.adapter = candidate;
        if let Some(credit) = ingress.extra_credit {
            if self
                .switch
                .submit(HPR_ADAPTER, session.handle, credit.clone())
                .is_err()
            {
                session.pending_credit = Some(credit);
            }
        }
        Ok(())
    }

    /// Queue a negative response to the peer's BIND in `message`, on the
    /// RTP connection it came on. Only that session is refused.
    fn refuse_bind(&mut self, message: &RtpIngress, sense: [u8; 4]) -> io::Result<()> {
        let fid5 = Fid5WholeBiu::parse_complete(&message.bytes)
            .map_err(|error| protocol(format!("invalid HPR BIND BIU: {error:?}")))?;
        let Some(scope) = self.rtp.user_scope_for(&message.observation) else {
            tracing::warn!(
                user_tcid = format_args!("{:016x}", message.observation.tcid),
                "HPR BIND on no current user RTP connection dropped"
            );
            return Ok(());
        };
        let refusal = bind_refusal(fid5, sense)?;
        if self.bind_refusals.len() >= MAX_PENDING_CP_REPLIES {
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "HPR BIND refusals pending",
            ));
        }
        self.bind_refusals.push_back((scope, refusal));
        Ok(())
    }

    fn try_bind_refusals(&mut self, link: &EeLdlcEndpoint, now_us: u64) -> io::Result<()> {
        while let Some((scope, refusal)) = self.bind_refusals.front() {
            let scope = *scope;
            if !self.rtp.send_user_on_scope(link, scope, refusal, now_us)? {
                break;
            }
            self.bind_refusals.pop_front();
            // The connection's first BIND is answered: later BINDs on it
            // are subsequent ones.
            if !self.bound_user_scopes.contains(&scope) {
                self.bound_user_scopes.push(scope);
            }
            tracing::info!(
                generation = scope.generation.get(),
                user_tcid = format_args!("{:016x}", scope.initial_plu_tcid),
                "negative HPR BIND response transmitted"
            );
        }
        Ok(())
    }

    fn external_management_start(
        &mut self,
        hub: Option<&AutoWsHub>,
        message: &RtpIngress,
        bind: &router_core::fid2_bind::BindIdentity,
    ) -> io::Result<Option<VerifiedExternalRoute>> {
        if bind.class
            != (BindClass::Management {
                mode: "SNASVCMG".into(),
            })
        {
            return Ok(None);
        }
        let target_lu: router_core::session::QualifiedName = bind
            .slu
            .parse()
            .map_err(|_| protocol("external CP BIND target is not qualified"))?;
        let Some(destination) = self.route_targets.get(&target_lu).cloned() else {
            return Ok(None);
        };
        if self.relay_sessions
            && matches!(destination, Destination::Ws { .. })
            && hub.is_some_and(|hub| {
                hub.resolve_lu(&as_wire_name(&target_lu))
                    .is_ok_and(|route| route.is_some())
            })
        {
            // The concentrator publishes this name as an LU: its SNASVCMG
            // session is relayed end to end, CNOS included.
            return Ok(None);
        }
        if self.llc_end_to_end && matches!(destination, Destination::Llc { .. }) {
            // The guest's own LU answers SNASVCMG and CNOS on its
            // association; the BIND is an ordinary carried session.
            return Ok(None);
        }
        let (hosting_cp, attachment_id) = match &destination {
            Destination::Llc {
                hosting_cp,
                attachment_id,
            }
            | Destination::Ws {
                hosting_cp,
                attachment_id,
            } => (hosting_cp.clone(), attachment_id.clone()),
            _ => return Ok(None),
        };
        tracing::debug!(
            bind_plu = %bind.plu,
            bind_slu = %bind.slu,
            bind_class = ?bind.class,
            route_target = %target_lu,
            hosting_cp = %hosting_cp,
            "classified SNASVCMG BIND against authorized HPR route"
        );
        // IBM i also uses SNASVCMG for service-directed LU 6.2 BINDs,
        // including APING. Only a BIND to the CP itself is an external CP
        // management leg; a service LU follows the ordinary session route.
        if target_lu != hosting_cp {
            return Ok(None);
        }
        if bind.plu != self.bootstrap.peer.cp.to_string()
            || self.rtp.user_target_for(&message.observation) != Some(&target_lu)
        {
            return Err(protocol(
                "external CP BIND conflicts with authorized EE route",
            ));
        }
        let current = match &destination {
            Destination::Llc { .. } => self.current_local_destination(&target_lu)?,
            Destination::Ws { .. } => self.resolve_route_setup_target(hub, &target_lu).ok(),
            _ => None,
        };
        if current != Some(destination) {
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "external CP BIND awaits current target CP route proof",
            ));
        }
        let scope = self
            .rtp
            .user_scope_for(&message.observation)
            .ok_or_else(|| protocol("external CP user RTP scope missing"))?;
        let handle = self.next_handle;
        if handle >= (1u64 << 62) {
            return Err(protocol("external CP session addresses exhausted"));
        }
        self.next_handle += 1;
        Ok(Some(VerifiedExternalRoute {
            scope,
            peer_cp: self.bootstrap.peer.cp.clone(),
            target_lu,
            target_cp: hosting_cp,
            attachment_id,
            assigned_sa: (1u64 << 63) | handle,
        }))
    }

    pub(crate) fn ee_owner_export(&self) -> EeOwnerExport {
        let peer_cp = self
            .peer_lus
            .as_ref()
            .and_then(EePeerLus::peer_cp)
            .cloned()
            .unwrap_or_else(|| self.bootstrap.peer.cp.clone());
        let mut records = vec![RouteRecord::from(RouteKey::ControlPoint(peer_cp.clone()))];
        records.extend(
            self.peer_lus
                .as_ref()
                .into_iter()
                .flat_map(EePeerLus::advertised)
                .map(|lu| RouteRecord {
                    key: RouteKey::LogicalUnit {
                        lu,
                        hosting_cp: peer_cp.clone(),
                    },
                    supported_types: vec![LuType::Lu62],
                }),
        );
        EeOwnerExport {
            owner: self
                .ee_attachment_id
                .clone()
                .unwrap_or_else(|| "hpr_ip".into()),
            records,
        }
    }

    fn publish_reachability(
        &self,
        hub: &mut AutoWsHub,
        extra: Option<&SessionIdentity>,
    ) -> io::Result<()> {
        if self.shared_publication {
            return Ok(());
        }
        let mut cps = HashSet::new();
        let mut lus = HashSet::new();
        for record in self.ee_owner_export().records {
            match record.key {
                RouteKey::ControlPoint(cp) => {
                    cps.insert(cp);
                }
                RouteKey::LogicalUnit { lu, hosting_cp } => {
                    lus.insert((lu, hosting_cp));
                }
                RouteKey::ProxyMac(_) => {}
            }
        }
        for (lu, cp) in eligible_local_exports(&self.local_exports, hub.allowed_netid()) {
            cps.insert(cp.clone());
            lus.insert((lu, cp));
        }
        if self.peer_lus.is_none() {
            for identity in self
                .sessions
                .values()
                .map(|session| &session.identity)
                .chain(extra)
            {
                if let Some(cp) = identity.source_cp.as_ref() {
                    cps.insert(cp.clone());
                    lus.insert((identity.source_lu.clone(), cp.clone()));
                }
            }
        }
        let mut cps = cps.into_iter().collect::<Vec<_>>();
        cps.sort_by(|a, b| (&a.netid, &a.name).cmp(&(&b.netid, &b.name)));
        let mut lus = lus.into_iter().collect::<Vec<_>>();
        lus.sort_by(|a, b| {
            (&a.0.netid, &a.0.name, &a.1.netid, &a.1.name)
                .cmp(&(&b.0.netid, &b.0.name, &b.1.netid, &b.1.name))
        });
        hub.publish_local(
            &cps.iter().map(as_wire_name).collect::<Vec<_>>(),
            &lus.iter()
                .map(|(lu, cp)| {
                    crate::remote::lu_export(
                        as_wire_name(lu),
                        as_wire_name(cp),
                        vec![wire::LuType::LuType62 as i32],
                    )
                })
                .collect::<Vec<_>>(),
        )
    }

    /// Where a BIND on this user RTP connection may go. The connection's
    /// RouteSetup named either this LU, or a CP past us (no LU named): then
    /// any LU that CP owns, by the current directory, is admitted. When
    /// this router presents SNUSNU.SVC, an LU of that CP's NETID that no
    /// route publishes is admitted too, as `behind`: it may sit behind a
    /// network node guest, which SVC found it at for the peer. Its circuit
    /// goes to SVC, which routes it on only to a network node it serves.
    fn authorized_bind_destination(
        &self,
        hub: Option<&AutoWsHub>,
        observation: &router_core::hpr_session_address::RtpObservation,
        lu: &router_core::session::QualifiedName,
    ) -> io::Result<Option<(Destination, bool)>> {
        let Some(target) = self.rtp.user_target_for(observation) else {
            return Ok(None);
        };
        if !self.route_setup.contains_key(target) {
            return Ok(None);
        }
        if target == lu {
            return Ok(self.route_targets.get(lu).cloned().map(|d| (d, false)));
        }
        let Some(route) = self.route_targets.get(target) else {
            return Ok(None);
        };
        if route.hosting_cp() != target {
            return Ok(None);
        }
        if let Ok(destination) = self.resolve_target(hub, lu) {
            return Ok((destination.hosting_cp() == target).then_some((destination, false)));
        }
        let unpublished = self.current_local_destination(lu)?.is_none()
            && match hub {
                Some(hub) => hub.resolve_lu(&as_wire_name(lu))?.is_none(),
                None => false,
            };
        let behind = unpublished
            && lu.netid == target.netid
            && matches!(route, Destination::Ws { .. })
            && self.bootstrap.local.cp.to_string()
                == crate::llc_session_carrier::NETWORK_NODE_SERVER;
        Ok(behind.then(|| (route.clone(), true)))
    }

    fn start_user_session(
        &mut self,
        mut hub: Option<&mut AutoWsHub>,
        message: &RtpIngress,
        mut shared: Option<&mut SharedLocalAccess<'_, '_>>,
    ) -> io::Result<()> {
        if self.sessions.len() >= MAX_ACTIVE_HPR_SESSIONS {
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "HPR active session limit reached",
            ));
        }
        let fid5 = Fid5WholeBiu::parse_complete(&message.bytes)
            .map_err(|error| protocol(format!("invalid HPR BIND BIU: {error:?}")))?;
        let bind_name = fid5
            .classify_bind()
            .map_err(|error| protocol(format!("invalid HPR BIND identity: {error:?}")))?
            .ok_or_else(|| protocol("HPR first user BIU is not BIND"))?;
        let selected_lu: router_core::session::QualifiedName = bind_name
            .slu
            .parse()
            .map_err(|_| protocol("HPR BIND target LU is not qualified"))?;
        let (destination, behind) = self
            .authorized_bind_destination(hub.as_deref(), &message.observation, &selected_lu)?
            .ok_or_else(|| protocol("HPR BIND target has no authorized RouteSetup"))?;
        // An LU SVC owns for a network node peer (`served_by_svc`).
        let behind = behind
            || (matches!(&destination, Destination::Ws { hosting_cp, .. }
                    if *hosting_cp == self.bootstrap.local.cp
                        && hosting_cp.to_string() == crate::llc_session_carrier::NETWORK_NODE_SERVER)
                && hub
                    .as_deref()
                    .map(|hub| hub.resolve_lu(&as_wire_name(&selected_lu)))
                    .transpose()?
                    .is_some_and(|route| route.is_none()));
        if behind {
            tracing::info!(target_lu = %selected_lu, route_cp = %destination.hosting_cp(),
                "HPR BIND for an unpublished LU sent to SVC, past the route's CP");
        } else if matches!(destination, Destination::Ws { .. })
            && hub
                .as_deref()
                .ok_or_else(|| protocol("HPR upstream LU directory unavailable"))?
                .resolve_lu(&as_wire_name(&selected_lu))?
                .is_none()
        {
            return Err(protocol("HPR application BIND targets a CP-only route"));
        }
        if matches!(
            destination,
            Destination::Llc { .. } | Destination::Mptn { .. }
        ) {
            match self.current_local_destination(&selected_lu)? {
                Some(current) if current == destination => {}
                Some(_) => return Err(protocol("HPR local target CP changed after RouteSetup")),
                None => {
                    return Err(io::Error::new(
                        io::ErrorKind::WouldBlock,
                        "HPR local target awaits renewed live proof",
                    ))
                }
            }
        }
        let peer_sa = u64::from_be_bytes(fid5.session_address);
        let scope = self
            .rtp
            .user_scope_for(&message.observation)
            .ok_or_else(|| protocol("user RTP scope missing"))?;
        let handle = self.next_handle;
        if handle >= (1u64 << 62) {
            return Err(protocol("HPR session address space exhausted"));
        }
        self.next_handle = self
            .next_handle
            .checked_add(1)
            .ok_or_else(|| protocol("HPR session handles exhausted"))?;
        let local_sa = (1u64 << 63) | handle;
        let constructor = if self.bound_user_scopes.contains(&scope) {
            HprSessionAdapter::new_subsequent
        } else {
            HprSessionAdapter::new
        };
        // An LU of another NETID that SVC owns for a network node peer
        // (`served_by_svc`) has no CP of its own NETID on this hop: SVC
        // routes the session on.
        let target_cp =
            Some(destination.hosting_cp().clone()).filter(|cp| cp.netid == selected_lu.netid);
        let adapter = constructor(
            HprSessionRole::PeerPlu,
            scope,
            local_sa,
            target_cp,
            Some(self.bootstrap.peer.cp.clone()),
        )
        .map_err(|error| protocol(format!("HPR session address: {error:?}")))?;
        // A SessionV1 circuit always sees the SessionV1 pacing contract:
        // relayed end to end, or hop-local with the peer's indicator kept.
        // A session carried on a local LLC guest's association crosses the
        // same SessionV1 circuit contract as a concentrator session.
        let carried_llc = self.llc_end_to_end && matches!(destination, Destination::Llc { .. });
        let adapter = match (
            self.relay_sessions || carried_llc,
            matches!(destination, Destination::Ws { .. }) || carried_llc,
        ) {
            (true, true) => adapter.relay_pacing(),
            (false, true) => adapter.keep_pacing_indicator(),
            (_, false) => adapter,
        };
        let (adapter, ingress) = adapter
            .preview_ingress(message.observation, &message.bytes)
            .map_err(|error| protocol(format!("HPR BIND rejected: {error:?}")))?;
        let identity = ingress
            .identity
            .ok_or_else(|| protocol("HPR user RTP lacks BIND identity"))?;
        let allowed_netid = hub
            .as_deref()
            .map(AutoWsHub::allowed_netid)
            .unwrap_or(&self.bootstrap.peer.cp.netid);
        if identity.source_lu.netid != allowed_netid
            || identity.source_cp.as_ref() != Some(&self.bootstrap.peer.cp)
            || identity.target_lu != selected_lu
        {
            return Err(protocol(
                "HPR BIND identity conflicts with authenticated route",
            ));
        }
        if let Some(peer_lus) = self.peer_lus.as_mut() {
            if peer_lus.observe(&identity) {
                if let Some(attachment_id) = self.ee_attachment_id.clone() {
                    self.refresh_ee_directory(&attachment_id)?;
                }
            }
        }
        let source_lu = as_wire_name(&identity.source_lu);
        if let Some(hub) = hub.as_deref_mut() {
            self.publish_reachability(hub, Some(&identity))?;
        }
        let bind_request = match ingress.event {
            Some(SessionEvent::BindRequest(ref unit)) => unit.clone(),
            _ => return Err(protocol("HPR first session unit is not BIND")),
        };
        // Toward a carried LLC guest this router is the network node the
        // BIND's route crosses: it takes the route one hop on, or the guest
        // refuses the BIND (UNBIND sense X'8004').
        let bind_request = if carried_llc {
            let mut reduced = bind_request.as_reduced().to_vec();
            if !crate::session_relay::advance_route_selection(&mut reduced)? {
                return Err(protocol("HPR BIND route ends before the LLC guest"));
            }
            SessionUnit::from_reduced(&reduced)
                .map_err(|error| protocol(format!("HPR BIND route: {error:?}")))?
        } else {
            bind_request
        };
        let egress = match &destination {
            Destination::Ws { .. } => WS_ADAPTER,
            Destination::Llc { .. } if carried_llc => WS_ADAPTER,
            Destination::Llc { .. } | Destination::Mptn { .. } | Destination::Ee { .. } => {
                LOCAL_ADAPTER
            }
        };
        self.switch
            .replace_routes(
                WS_ADAPTER,
                (egress == WS_ADAPTER)
                    .then(|| Reachability {
                        lu: Some(identity.target_lu.clone()),
                        cp: identity.target_cp.clone(),
                    })
                    .into_iter()
                    .collect(),
            )
            .map_err(|error| protocol(format!("HPR WS route admission: {error:?}")))?;
        self.switch
            .replace_routes(
                LOCAL_ADAPTER,
                (egress == LOCAL_ADAPTER)
                    .then(|| Reachability {
                        lu: Some(identity.target_lu.clone()),
                        cp: identity.target_cp.clone(),
                    })
                    .into_iter()
                    .collect(),
            )
            .map_err(|error| protocol(format!("HPR local route admission: {error:?}")))?;
        let (fabric_id, egress) = self
            .switch
            .open(HPR_ADAPTER, handle, identity.clone(), bind_request.clone())
            .map_err(|error| protocol(format!("HPR BIND route unavailable: {error:?}")))?;
        let (ws, local, local_attachment_id) = match &destination {
            Destination::Ws { .. } => {
                let ws = match hub
                    .ok_or_else(|| protocol("concentrator route unavailable in standalone mode"))
                    .and_then(|hub| {
                        let circuit =
                            circuit_lu(&self.bootstrap.local.cp, hub, &identity.target_lu)?;
                        hub.open_session_lu(&circuit, &source_lu)
                    }) {
                    Ok(ws) => ws,
                    Err(error) => {
                        self.switch
                            .discard_unopened(HPR_ADAPTER, handle)
                            .map_err(|failure| protocol(format!("HPR WS rollback: {failure:?}")))?;
                        return Err(error);
                    }
                };
                if ws.is_some() {
                    self.switch
                        .bind_egress(fabric_id, WS_ADAPTER, handle)
                        .map_err(|error| protocol(format!("HPR WS bind failed: {error:?}")))?;
                }
                (
                    ws.map(|ws| Box::new(ws) as Box<dyn SessionCircuit>),
                    None,
                    None,
                )
            }
            Destination::Llc {
                hosting_cp,
                attachment_id,
            } if carried_llc => {
                let (ours, guest_side) = loop_pair();
                let opened = match (hub.as_deref(), shared.as_deref_mut()) {
                    (Some(hub), Some(access)) => access.runner.open_local_llc_session(
                        hub,
                        attachment_id,
                        hosting_cp,
                        &self.bootstrap.peer.cp,
                        guest_side,
                    ),
                    _ => Err(protocol("local LLC guest carrier unavailable")),
                };
                if let Err(error) = opened {
                    self.switch
                        .discard_unopened(HPR_ADAPTER, handle)
                        .map_err(|failure| protocol(format!("HPR LLC rollback: {failure:?}")))?;
                    return Err(protocol(format!(
                        "local LLC guest cannot take the session: {error}"
                    )));
                }
                self.switch
                    .bind_egress(fabric_id, WS_ADAPTER, handle)
                    .map_err(|error| protocol(format!("HPR LLC circuit bind failed: {error:?}")))?;
                (Some(Box::new(ours) as Box<dyn SessionCircuit>), None, None)
            }
            Destination::Llc { attachment_id, .. } => {
                let session = match shared.as_deref_mut() {
                    Some(access) => self
                        .take_shared_llc_session(access, attachment_id, &identity, &bind_request)
                        .map(|session| {
                            session.map(|session| HprLocalSession::VerifiedLlc(Box::new(session)))
                        }),
                    None => Err(protocol("HPR local LLC attachments unavailable")),
                };
                let session =
                    match session {
                        Ok(session) => session,
                        Err(error) => {
                            self.switch.discard_unopened(HPR_ADAPTER, handle).map_err(
                                |failure| protocol(format!("HPR local BIND rollback: {failure:?}")),
                            )?;
                            return Err(error);
                        }
                    };
                let Some(session) = session else {
                    self.switch
                        .discard_unopened(HPR_ADAPTER, handle)
                        .map_err(|error| protocol(format!("HPR local BIND rollback: {error:?}")))?;
                    return Err(io::Error::new(
                        io::ErrorKind::WouldBlock,
                        "LLC carrier busy",
                    ));
                };
                if let Err(error) = self.switch.bind_egress(fabric_id, LOCAL_ADAPTER, handle) {
                    if let Some(access) = shared.as_deref_mut() {
                        if let Some(carrier_id) = self.active_shared_llc.remove(attachment_id) {
                            access.runner.abandon_verified_llc(carrier_id)?;
                        }
                    }
                    self.switch
                        .discard_unopened(HPR_ADAPTER, handle)
                        .map_err(|failure| {
                            protocol(format!("HPR local bind rollback: {failure:?}"))
                        })?;
                    return Err(protocol(format!("HPR local bind failed: {error:?}")));
                }
                (None, Some(session), Some(attachment_id.clone()))
            }
            Destination::Mptn { attachment_id, .. } => {
                let session = match shared.as_deref_mut() {
                    Some(access) => access.shared.take_mptn_session(
                        access.runner,
                        self.ee_attachment_id
                            .as_deref()
                            .ok_or_else(|| protocol("EE attachment ID absent"))?,
                        attachment_id,
                        &identity,
                        &bind_request,
                        Duration::from_secs(10),
                    ),
                    None => Err(protocol("HPR local MPTN attachments unavailable")),
                };
                let session =
                    match session {
                        Ok(Some(session)) => session,
                        Ok(None) => {
                            self.switch.discard_unopened(HPR_ADAPTER, handle).map_err(
                                |failure| protocol(format!("HPR MPTN BIND rollback: {failure:?}")),
                            )?;
                            return Err(io::Error::new(
                                io::ErrorKind::WouldBlock,
                                "MPTN gateway busy",
                            ));
                        }
                        Err(error) => {
                            self.switch.discard_unopened(HPR_ADAPTER, handle).map_err(
                                |failure| protocol(format!("HPR MPTN BIND rollback: {failure:?}")),
                            )?;
                            return Err(error);
                        }
                    };
                if let Err(error) = self.switch.bind_egress(fabric_id, LOCAL_ADAPTER, handle) {
                    if let Some(access) = shared {
                        access.shared.release_mptn(access.runner, attachment_id)?;
                    }
                    self.switch
                        .discard_unopened(HPR_ADAPTER, handle)
                        .map_err(|failure| {
                            protocol(format!("HPR MPTN bind rollback: {failure:?}"))
                        })?;
                    return Err(protocol(format!("HPR MPTN bind failed: {error:?}")));
                }
                (
                    None,
                    Some(HprLocalSession::Mptn {
                        session: Box::new(session),
                        gateway_id: attachment_id.clone(),
                    }),
                    Some(attachment_id.clone()),
                )
            }
            Destination::Ee { attachment_id, .. } => {
                if self.ee_attachment_id.as_deref() == Some(attachment_id) {
                    self.switch
                        .discard_unopened(HPR_ADAPTER, handle)
                        .map_err(|error| protocol(format!("HPR EE loop rollback: {error:?}")))?;
                    return Err(protocol("HPR route loops to same EE attachment"));
                }
                let (ingress, source) = ee_session_bridge::pair();
                self.switch
                    .bind_egress(fabric_id, LOCAL_ADAPTER, handle)
                    .map_err(|error| protocol(format!("HPR EE bridge bind: {error:?}")))?;
                self.ee_handoffs.push_back(ReadyLocalHpr::Ee {
                    target_ee_id: attachment_id.clone(),
                    identity: identity.clone(),
                    source: Box::new(source),
                });
                (None, Some(HprLocalSession::Ee(ingress)), None)
            }
        };
        tracing::info!(source_lu = %identity.source_lu, target_lu = %identity.target_lu,
            peer_cp = %self.bootstrap.peer.cp, target_cp = %destination.hosting_cp(),
            egress = ?egress, "HPR LU session routed");
        self.sessions.insert(
            handle,
            ActiveHprSession {
                handle,
                peer_sa,
                rtp_scope: scope,
                bind_message: message.bytes.clone(),
                fabric_id,
                identity,
                bind_request,
                adapter,
                egress,
                ws,
                local,
                local_attachment_id,
                ws_closed: false,
                pending_ws: None,
                pending_credit: ingress.extra_credit,
                pending_local_grant: false,
            },
        );
        if !self.bound_user_scopes.contains(&scope) {
            self.bound_user_scopes.push(scope);
        }
        Ok(())
    }

    fn pump_sessions(
        &mut self,
        link: &EeLdlcEndpoint,
        mut hub: Option<&mut AutoWsHub>,
        now_us: u64,
        mut shared: Option<&mut SharedLocalAccess<'_, '_>>,
    ) -> io::Result<()> {
        let handles = self.sessions.keys().copied().collect::<Vec<_>>();
        for handle in handles {
            self.pump_session(handle, link, hub.as_deref_mut(), now_us)?;
        }
        let stale = self
            .sessions
            .keys()
            .copied()
            .filter(|handle| !self.switch.has_handle(HPR_ADAPTER, *handle))
            .collect::<Vec<_>>();
        for handle in &stale {
            if let Some(mut session) = self.sessions.remove(handle) {
                if let Some(local) = session.local.take() {
                    let attachment_id = session.local_attachment_id.as_deref();
                    match (local, shared.as_deref_mut(), attachment_id) {
                        (
                            HprLocalSession::VerifiedLlc(local),
                            Some(access),
                            Some(attachment_id),
                        ) => {
                            let carrier_id = self
                                .active_shared_llc
                                .remove(attachment_id)
                                .ok_or_else(|| protocol("HPR LLC carrier lease is absent"))?;
                            match (*local).into_verified_port() {
                                Ok(native) => {
                                    access.runner.return_verified_llc(carrier_id, native)?;
                                    tracing::info!(
                                        attachment = attachment_id,
                                        carrier = carrier_id,
                                        "HPR user session returned verified LLC2 adjacency"
                                    );
                                }
                                Err(error) => {
                                    tracing::warn!(attachment = attachment_id, carrier = carrier_id,
                                        error = %error, "HPR user session could not return LLC2 adjacency");
                                    access.runner.abandon_verified_llc(carrier_id)?;
                                }
                            }
                        }
                        (mut local, access, _) => {
                            let mptn_gateway = local.mptn_gateway_id().map(str::to_owned);
                            let close_result = local.close();
                            if let (Some(gateway_id), Some(access)) = (mptn_gateway, access) {
                                access.shared.release_mptn(access.runner, &gateway_id)?;
                            }
                            close_result?;
                        }
                    }
                }
            }
        }
        if !stale.is_empty() {
            if let Some(hub) = hub {
                self.publish_reachability(hub, None)?;
            }
        }
        Ok(())
    }

    fn pump_session(
        &mut self,
        handle: u64,
        link: &EeLdlcEndpoint,
        hub: Option<&mut AutoWsHub>,
        now_us: u64,
    ) -> io::Result<()> {
        let Some(session) = self.sessions.get_mut(&handle) else {
            return Ok(());
        };
        if let Some(credit) = session.pending_credit.take() {
            match self
                .switch
                .submit(HPR_ADAPTER, session.handle, credit.clone())
            {
                Ok(()) => {}
                Err(SwitchError::Fabric(FabricError::Capacity)) => {
                    session.pending_credit = Some(credit);
                }
                Err(error) => {
                    return Err(protocol(format!("HPR pacing credit rejected: {error:?}")))
                }
            }
        }
        if session.egress == WS_ADAPTER {
            if session.ws.is_none() {
                let source = as_wire_name(&session.identity.source_lu);
                let hub = hub
                    .ok_or_else(|| protocol("concentrator route unavailable in standalone mode"))?;
                let target =
                    circuit_lu(&self.bootstrap.local.cp, hub, &session.identity.target_lu)?;
                if let Some(port) = hub.open_session_lu(&target, &source)? {
                    self.switch
                        .bind_egress(session.fabric_id, WS_ADAPTER, session.handle)
                        .map_err(|error| protocol(format!("HPR WS open: {error:?}")))?;
                    session.ws = Some(Box::new(port));
                } else {
                    return Ok(());
                }
            }
            let ws = session.ws.as_mut().unwrap();
            if session.pending_ws.is_none() && !session.ws_closed {
                match ws.poll()? {
                    Some(SessionWsUpdate::Event(event)) => {
                        let event = from_session_wire(event)?;
                        let charge = !matches!(event, SessionEvent::Credit { .. });
                        session.pending_ws = Some((event, charge));
                    }
                    Some(SessionWsUpdate::Closed) => {
                        // A circuit refused or lost before the BIND result
                        // still owes the guest a BIND response, or its BIND
                        // (and its CNOS) waits until the guest gives up.
                        let event = circuit_closed_event(
                            &session.adapter,
                            &session.identity,
                            &session.bind_request,
                            SENSE_RESOURCE_UNAVAILABLE,
                        )?;
                        self.switch
                            .submit(WS_ADAPTER, session.handle, event)
                            .map_err(|error| protocol(format!("HPR WS close: {error:?}")))?;
                        session.ws_closed = true;
                    }
                    Some(SessionWsUpdate::Opened) | None => {}
                }
            }
            if let Some((event, charge)) = session.pending_ws.clone() {
                let event_unit = event.clone();
                match self.switch.submit(WS_ADAPTER, session.handle, event) {
                    Ok(()) => {
                        if charge {
                            ws.complete_received(1)?;
                        }
                        session.pending_ws = None;
                    }
                    Err(SwitchError::Fabric(FabricError::Capacity)) => {}
                    Err(error) => {
                        // For instance a partner's UNBIND instead of a BIND
                        // response: that session ends, the EE link stays.
                        tracing::warn!(source_lu = %session.identity.source_lu,
                            target_lu = %session.identity.target_lu, error = ?error,
                            "session unit out of sequence; closing that session only");
                        session.pending_ws = None;
                        ws.close()?;
                        let event = circuit_closed_event(
                            &session.adapter,
                            &session.identity,
                            &session.bind_request,
                            unbind_sense(&event_unit),
                        )?;
                        self.switch
                            .submit(WS_ADAPTER, session.handle, event)
                            .map_err(|error| protocol(format!("HPR WS close: {error:?}")))?;
                        session.ws_closed = true;
                    }
                }
            }
            let delivery = match self.switch.next_delivery(WS_ADAPTER, session.handle) {
                Ok(delivery) => delivery,
                // Both sides ended the session earlier in this pump and the
                // switch retired it; what the peer is still owed goes out
                // below, and pump_sessions then removes it as stale.
                Err(SwitchError::UnknownHandle) => None,
                Err(error) => return Err(protocol(format!("HPR WS delivery: {error:?}"))),
            };
            if let Some(event) = delivery {
                if session.ws_closed {
                    self.switch
                        .mark_sent(WS_ADAPTER, session.handle)
                        .map_err(|error| {
                            protocol(format!("HPR WS closed completion: {error:?}"))
                        })?;
                } else if let Some(wire_event) = to_session_wire(&event) {
                    if ws.send(wire_event)? {
                        self.switch
                            .mark_sent(WS_ADAPTER, session.handle)
                            .map_err(|error| protocol(format!("HPR WS completion: {error:?}")))?;
                    }
                } else {
                    ws.close()?;
                    self.switch
                        .mark_sent(WS_ADAPTER, session.handle)
                        .map_err(|error| protocol(format!("HPR WS reset: {error:?}")))?;
                }
            }
            let _ = ws.take_completed_send_count();
        } else if session.ws_closed {
            // Closed at shutdown: what is left for the local side is dropped.
            if self
                .switch
                .next_delivery(LOCAL_ADAPTER, session.handle)
                .map_err(|error| protocol(format!("HPR local delivery: {error:?}")))?
                .is_some()
            {
                self.switch
                    .mark_sent(LOCAL_ADAPTER, session.handle)
                    .map_err(|error| protocol(format!("HPR local completion: {error:?}")))?;
            }
        } else {
            let local = session
                .local
                .as_mut()
                .ok_or_else(|| protocol("HPR local session missing"))?;
            if let Some(event) = local.poll()? {
                match self.switch.submit(LOCAL_ADAPTER, session.handle, event) {
                    Ok(()) => local.confirm_polled()?,
                    Err(SwitchError::Fabric(FabricError::Capacity)) => {}
                    Err(error) => {
                        return Err(protocol(format!("HPR local ingress rejected: {error:?}")));
                    }
                }
            }
            if let Some(event) = self
                .switch
                .next_delivery(LOCAL_ADAPTER, session.handle)
                .map_err(|error| protocol(format!("HPR local delivery: {error:?}")))?
            {
                if local.send(&event)? {
                    self.switch
                        .mark_sent(LOCAL_ADAPTER, session.handle)
                        .map_err(|error| protocol(format!("HPR local completion: {error:?}")))?;
                    if matches!(event, SessionEvent::Information { .. })
                        && session.adapter.receive_grant().is_some()
                    {
                        session.pending_local_grant = true;
                    }
                }
            }
            if session.pending_local_grant {
                if let Some(grant) = session.adapter.receive_grant() {
                    match self.switch.submit(LOCAL_ADAPTER, session.handle, grant) {
                        Ok(()) => session.pending_local_grant = false,
                        Err(SwitchError::Fabric(FabricError::Capacity)) => {}
                        Err(error) => {
                            return Err(protocol(format!("HPR local grant rejected: {error:?}")));
                        }
                    }
                } else {
                    session.pending_local_grant = false;
                }
            }
        }
        // The partner's UNBIND response, just delivered to it, closed the
        // session: nothing is left for the peer, and the sweep after this
        // pass forgets the session.
        if !self.switch.has_handle(HPR_ADAPTER, handle) {
            return Ok(());
        }
        let mut candidate = session.adapter.clone();
        if let Some(reply) = candidate
            .take_pacing_reply()
            .map_err(|error| protocol(format!("HPR pacing reply: {error:?}")))?
        {
            if self
                .rtp
                .send_user_on_scope(link, session.rtp_scope, &reply.message, now_us)?
            {
                session.adapter = candidate;
            }
            return Ok(());
        }
        if let Some(event) = self
            .switch
            .next_delivery(HPR_ADAPTER, session.handle)
            .map_err(|error| protocol(format!("HPR egress delivery: {error:?}")))?
        {
            // The other half is gone while the peer holds a bound session:
            // the peer gets a cleanup UNBIND, not silence, as the RTP
            // connection may carry other sessions. Its response arrives
            // after the session is forgotten and is dropped.
            let event = if matches!(event, SessionEvent::Reset)
                && session.adapter.phase() == HprSessionPhase::Open
            {
                SessionEvent::Unbind(
                    SessionUnit::from_reduced(&crate::session_relay::cleanup_unbind())
                        .map_err(|error| protocol(format!("cleanup UNBIND: {error:?}")))?,
                )
            } else {
                event
            };
            let (mut candidate, egress) = session
                .adapter
                .preview_egress(event.clone())
                .map_err(|error| protocol(format!("HPR egress conversion: {error:?}")))?;
            if let (
                false,
                SessionEvent::BindResult {
                    accepted: true,
                    ref unit,
                },
            ) = (candidate.relays_pacing(), &event)
            {
                let (send, receive) =
                    negotiated_fixed_windows(HprSessionRole::PeerPlu, &session.bind_request, unit)
                        .map_err(|error| protocol(format!("HPR BIND pacing: {error:?}")))?;
                candidate
                    .configure_fixed_pacing(send, receive)
                    .map_err(|error| protocol(format!("HPR pacing setup: {error:?}")))?;
            }
            let sent = match egress {
                Some(egress) => {
                    self.rtp
                        .send_user_on_scope(link, session.rtp_scope, &egress.message, now_us)?
                }
                None => true,
            };
            if sent {
                session.adapter = candidate;
                self.switch
                    .mark_sent(HPR_ADAPTER, session.handle)
                    .map_err(|error| protocol(format!("HPR egress completion: {error:?}")))?;
            }
        }
        Ok(())
    }
}

/// What the EE side of a session gets when its circuit ends: a negative
/// BIND response with `sense` while its BIND is unanswered, else a reset.
fn circuit_closed_event(
    adapter: &HprSessionAdapter,
    identity: &SessionIdentity,
    bind_request: &SessionUnit,
    sense: [u8; 4],
) -> io::Result<SessionEvent> {
    if adapter.phase() != HprSessionPhase::AwaitBindResult {
        return Ok(SessionEvent::Reset);
    }
    tracing::warn!(source_lu = %identity.source_lu,
        target_lu = %identity.target_lu,
        sense = format_args!("{:08x}", u32::from_be_bytes(sense)),
        "session circuit ended before the BIND response; rejecting the guest BIND");
    Ok(SessionEvent::BindResult {
        accepted: false,
        unit: SessionUnit::from_reduced(&negative_response(bind_request.as_reduced(), sense))
            .map_err(|error| protocol(format!("HPR BIND refusal: {error:?}")))?,
    })
}

/// The sense an UNBIND carries (types X'08' and X'0F' and others with
/// sense data), else X'0801'.
fn unbind_sense(event: &SessionEvent) -> [u8; 4] {
    match event {
        SessionEvent::Unbind(unit)
            if unit.ru().first() == Some(&0x32)
                && unit.ru().get(2..6).is_some_and(|sense| sense[0] != 0) =>
        {
            unit.ru()[2..6].try_into().unwrap()
        }
        _ => SENSE_RESOURCE_UNAVAILABLE,
    }
}

/// The FID5 negative response to the peer's BIND `fid5`: its SNF, the
/// address with the assignor bit cleared, and `sense`.
fn bind_refusal(fid5: Fid5WholeBiu<'_>, sense: [u8; 4]) -> io::Result<Vec<u8>> {
    let mut reduced = fid5.sequence_number.to_be_bytes().to_vec();
    reduced.extend_from_slice(&fid5.rh);
    reduced.extend_from_slice(fid5.ru);
    let unit = SessionUnit::from_reduced(&negative_response(&reduced, sense))
        .map_err(|error| protocol(format!("HPR BIND refusal: {error:?}")))?;
    let address = u64::from_be_bytes(fid5.session_address) & !(1u64 << 63);
    router_core::hpr_fid5::encode_whole_biu(address.to_be_bytes(), Flow::Expedited, &unit)
        .map_err(|error| protocol(format!("HPR BIND refusal: {error:?}")))
}

/// The initial direct EE rollout serves one attachment while the remaining
/// automatic LLC/MPTN runtime keeps its existing route loop. The destination
/// is taken from a validated RouteSetup/BIND and the live upstream directory.
/// An XID CP alone never publishes a user LU.
///
/// The EE links outlive a concentrator connection: when it drops, what
/// rode it ends (`DirectHprRuntime::on_hub_lost`), the links and their
/// local sessions are served on, and the next connection must authorize
/// the same proxy CP again before the links are used with it
/// (`reauthorize_slot`).
pub(crate) fn run_hpr(config: &RouterConfig) -> io::Result<()> {
    let attachment = config
        .ee
        .first()
        .ok_or_else(|| protocol("HPR runtime requires an EE attachment"))?;
    let remote = config
        .remote
        .first()
        .ok_or_else(|| protocol("HPR runtime requires one concentrator"))?;
    let mut local = AutoLocalSessionRunner::new(config)?;
    let mut shared = HprSharedLocal::new(config)?;
    let mut slots = config
        .ee
        .iter()
        .map(|attachment| (attachment.id.clone(), ConnectedEeSlot::new(attachment)))
        .collect::<BTreeMap<_, _>>();
    let mut backoff = Backoff::connection();
    let mut pending: Option<transport_ws::PendingConnect> = None;
    let mut next_connect = Instant::now();
    // A graceful stop's timeline, kept if the concentrator connection
    // drops during it: the drain then goes on without it.
    let mut drain: Option<Drain> = None;
    while !STOP.load(Ordering::Relaxed) {
        if pending.is_none() && Instant::now() >= next_connect {
            pending = Some(AutoWsHub::start_connect(
                &remote.url,
                &remote.bearer_token()?,
            ));
        }
        // Local links stay serviced while the worker thread connects.
        let Some(result) = pending.as_mut().and_then(|attempt| attempt.try_take()) else {
            let polled = local.poll_local(None)?;
            shared.poll(&mut local, &HprDestinationDirectory::new(), false)?;
            let mut links = false;
            for slot in slots.values_mut() {
                service_offline_slot(config, slot, &mut local, &mut shared)?;
                links |= slot.link.is_some();
            }
            if !polled.active {
                thread::sleep(if links { IDLE_POLL } else { DISCONNECTED_POLL });
            }
            continue;
        };
        pending = None;
        match result
            .map_err(crate::remote::io_error)
            .and_then(|connected| AutoWsHub::from_connected(&remote.url, connected, &[], &[]))
        {
            Ok(mut hub) => {
                let connected_at = Instant::now();
                let result = if config.ee.len() == 1 {
                    let slot = slots.values_mut().next().unwrap();
                    run_connected(config, slot, &mut hub, &mut local, &mut shared, &mut drain)
                } else {
                    run_connected_multi(
                        config,
                        &mut slots,
                        &mut hub,
                        &mut local,
                        &mut shared,
                        &mut drain,
                    )
                };
                if let (Ok(()), true) = (&result, STOP.load(Ordering::Relaxed)) {
                    // The stop drained and took the links down.
                    return Ok(());
                }
                // The connection is gone, during a stop or not: the EE
                // links stay up, and a stop drains them without it.
                for slot in slots.values_mut() {
                    keep_ee_across_hub_loss(slot, &mut local, &mut shared)?;
                }
                local.on_hub_lost()?;
                match result {
                    Err(error) => {
                        tracing::warn!(attachment = %attachment.id, error = %error,
                            "HPR upstream connection reset");
                        next_connect = Instant::now()
                            + crate::auto_runtime::hub_lost_delay(
                                &mut backoff,
                                &error,
                                connected_at,
                            );
                    }
                    Ok(()) => next_connect = Instant::now(),
                }
            }
            Err(error) => {
                let class = crate::backoff::classify(&error);
                if class == RetryClass::Fatal {
                    return Err(error);
                }
                let delay = backoff.next_delay(class);
                crate::auto_runtime::log_connect_failure(&remote.url, &error, class, delay);
                next_connect = Instant::now() + delay;
            }
        }
    }
    drain_offline(
        config,
        &mut slots,
        &mut local,
        &mut shared,
        drain.unwrap_or_else(Drain::start),
    )
}

/// A graceful stop without a concentrator connection (none when the stop
/// came, or it dropped during the drain): the EE attachments drain as with
/// one, on the same timeline. Their sessions end (UNBIND, or a negative
/// response to a BIND not yet answered), their RTP connections are
/// deactivated in the orderly way and then forced, and the links go down
/// with LDLC DISC (SV40-1018 1.10.2.9.1), so the peer is left with nothing
/// to path-switch. Local links drain alongside.
fn drain_offline(
    config: &RouterConfig,
    slots: &mut BTreeMap<String, ConnectedEeSlot<'_>>,
    local: &mut AutoLocalSessionRunner<'_>,
    shared: &mut HprSharedLocal,
    drain: Drain,
) -> io::Result<()> {
    tracing::info!(
        elapsed_ms = drain.elapsed().as_millis(),
        "graceful shutdown continues without the concentrator"
    );
    local.begin_shutdown();
    loop {
        let stage = drain.stage(Instant::now());
        let mut ee_done = true;
        for slot in slots.values_mut() {
            // Idempotent; also stops a runtime a reactivated link started.
            if let Some(runtime) = slot.active.as_mut() {
                if let Err(error) = runtime.begin_shutdown() {
                    tracing::warn!(attachment = %slot.attachment.id, error = %error,
                        "EE sessions could not be ended at shutdown");
                }
                ee_done &= runtime.advance_shutdown(stage != Stage::Orderly);
            }
        }
        if stage == Stage::Done || ee_done && local.shutdown_quiesced() {
            break;
        }
        let polled = local.poll_local(None)?;
        shared.poll(local, &HprDestinationDirectory::new(), false)?;
        for slot in slots.values_mut() {
            service_offline_slot(config, slot, local, shared)?;
        }
        if !polled.active {
            thread::sleep(IDLE_POLL);
        }
    }
    for slot in slots.values_mut() {
        if let Some(link) = slot.link.as_mut() {
            if let Err(error) = link.disconnect() {
                tracing::warn!(attachment = %slot.attachment.id, error = %error,
                    "EE link could not be disconnected at shutdown");
            }
        }
        if let Err(error) = retire_connected_slot(slot, local, shared) {
            tracing::warn!(attachment = %slot.attachment.id, error = %error,
                "EE withdrawal at shutdown failed");
        }
    }
    if let Err(error) = local.shutdown() {
        tracing::warn!(error = %error, "local links could not be disconnected at shutdown");
    }
    tracing::info!(
        elapsed_ms = drain.elapsed().as_millis(),
        "graceful shutdown complete"
    );
    Ok(())
}

/// How long a new concentrator connection has to authorize again the proxy
/// CP of an EE link kept across the reconnect.
const REAUTHORIZE_TIMEOUT: Duration = Duration::from_secs(30);

/// The concentrator connection is gone: an EE link stays up. What rode the
/// connection ends at the peer (`DirectHprRuntime::on_hub_lost`), and the
/// next connection must authorize the link's CP again.
fn keep_ee_across_hub_loss(
    slot: &mut ConnectedEeSlot<'_>,
    local: &mut AutoLocalSessionRunner<'_>,
    shared: &mut HprSharedLocal,
) -> io::Result<()> {
    if slot.link.is_none() {
        return Ok(());
    }
    if let Some(runtime) = slot.active.as_mut() {
        if let Err(error) = runtime.on_hub_lost() {
            return reset_slot(slot, local, shared, &error);
        }
    }
    slot.reauthorize = true;
    slot.reauthorize_by = None;
    tracing::info!(attachment = %slot.attachment.id,
        "concentrator connection lost; EE link kept");
    Ok(())
}

/// On a new concentrator connection, an EE link kept from the last one is
/// used only once this connection authorizes the same proxy CP, presented
/// the same way (`AuthorizedEeIdentity::presents_same`). A different
/// identity, or none within `REAUTHORIZE_TIMEOUT`, takes the link down with
/// DISC, so the peer reactivates it against the identity now authorized.
/// True once the link may be used with `hub`.
fn reauthorize_slot(
    slot: &mut ConnectedEeSlot<'_>,
    hub: &AutoWsHub,
    local: &mut AutoLocalSessionRunner<'_>,
    shared: &mut HprSharedLocal,
) -> io::Result<bool> {
    if !slot.reauthorize {
        return Ok(true);
    }
    let Some(link) = slot.link.as_mut() else {
        slot.reauthorize = false;
        return Ok(true);
    };
    let now = Instant::now();
    let deadline = *slot.reauthorize_by.get_or_insert(now + REAUTHORIZE_TIMEOUT);
    let refused = match AuthorizedEeIdentity::resolve(hub, slot.attachment) {
        Ok(Some(identity)) => {
            if link.reauthorize(identity) {
                slot.reauthorize = false;
                slot.reauthorize_by = None;
                tracing::info!(attachment = %slot.attachment.id,
                    "EE link kept across the concentrator reconnect");
                return Ok(true);
            }
            protocol("EE proxy CP presented differently after the reconnect")
        }
        Ok(None) if now < deadline => return Ok(false),
        Ok(None) => protocol("EE proxy CP not authorized again after the reconnect"),
        Err(error) => error,
    };
    reset_slot(slot, local, shared, &refused)?;
    slot.retry_at = now;
    Ok(false)
}

/// The runtime for a newly active EE link generation behind a
/// concentrator: the peer's CP-CP sessions are relayed to SVC, its routes
/// published through the shared runner.
fn start_ee_runtime(
    config: &RouterConfig,
    attachment: &crate::config::EeConfig,
    link: &AuthorizedEeAttachment,
    local: &mut AutoLocalSessionRunner<'_>,
    shared: &mut HprSharedLocal,
) -> io::Result<DirectHprRuntime> {
    let bootstrap = link
        .link()
        .control_bootstrap()?
        .ok_or_else(|| protocol("active EE link lacks control bootstrap"))?;
    let mut runtime = DirectHprRuntime::new(bootstrap);
    runtime.configure_peer_lus(attachment)?;
    runtime.relay_cp_to_concentrator();
    runtime.use_shared_publication();
    runtime.carry_llc_sessions_end_to_end();
    shared.configure_ee(
        local,
        config,
        &attachment.id,
        runtime.bootstrap.peer.cp.clone(),
    )?;
    let export = runtime.ee_owner_export();
    local.replace_ee_records(&export.owner, export.records)?;
    tracing::info!(attachment = %attachment.id, generation = link.link().generation().get(),
        peer_cp = ?link.link().peer_cp(), "HPR EE link activated");
    Ok(runtime)
}

/// Serve an EE link without a usable concentrator connection (none, or
/// one that has not authorized the link yet): LDLC and RTP keep running,
/// sessions with local partners continue, a BIND toward the concentrator
/// is refused, and the peer's CP-CP BIND waits (`CpRelay::pump`). A
/// failure ends this attachment with DISC (`reset_slot`).
fn service_offline_slot(
    config: &RouterConfig,
    slot: &mut ConnectedEeSlot<'_>,
    local: &mut AutoLocalSessionRunner<'_>,
    shared: &mut HprSharedLocal,
) -> io::Result<()> {
    let Some(link) = slot.link.as_mut() else {
        return Ok(());
    };
    let attachment = slot.attachment;
    let now = Instant::now();
    let step = (|| -> io::Result<()> {
        link.tick(now)?;
        if link.is_active() {
            if slot
                .active
                .as_ref()
                .is_none_or(|runtime| runtime.bootstrap.generation != link.link().generation())
            {
                if let Some(previous) = slot.active.take() {
                    retire_ee_runtime(previous, attachment, local, shared)?;
                }
                slot.active = Some(start_ee_runtime(config, attachment, link, local, shared)?);
            }
        } else if let Some(runtime) = slot.active.take() {
            retire_ee_runtime(runtime, attachment, local, shared)?;
            tracing::warn!(attachment = %attachment.id, "HPR EE link deactivated; sessions withdrawn");
        }
        if let Some(datagram) = link.poll(now)? {
            if let Some(runtime) = slot.active.as_mut() {
                runtime.on_datagram(link.link(), &datagram, link.elapsed().as_micros() as u64)?;
            }
        }
        let Some(runtime) = slot
            .active
            .as_mut()
            .filter(|runtime| runtime.serves(link.link()))
        else {
            return Ok(());
        };
        let now_us = link.elapsed().as_micros() as u64;
        runtime.tick(link.link(), now_us)?;
        let mut access = SharedLocalAccess {
            shared,
            runner: local,
        };
        runtime.pump(link.link(), None, now_us, Some(&mut access))?;
        runtime.sync_registered(local.registered())?;
        runtime.sync_learned(local)?;
        let export = runtime.ee_owner_export();
        local.replace_ee_records(&export.owner, export.records)?;
        for ready in runtime.take_ee_handoffs() {
            reject_shared_handoff(ready, local, shared)?;
        }
        Ok(())
    })();
    match step {
        Ok(()) => Ok(()),
        Err(error) => reset_slot(slot, local, shared, &error),
    }
}

/// End a graceful shutdown: take the EE links down (their Route Setup
/// RTP connections end with them, SV40-1018 1.10.2.9.1), send DISC on
/// the LLC links, and close the concentrator connection.
fn finish_shutdown<'x>(
    links: impl IntoIterator<Item = &'x mut AuthorizedEeAttachment>,
    local: &mut AutoLocalSessionRunner<'_>,
    hub: &mut AutoWsHub,
    drain: Drain,
) {
    for link in links {
        if let Err(error) = link.disconnect() {
            tracing::warn!(error = %error, "EE link could not be disconnected at shutdown");
        }
    }
    if let Err(error) = local.shutdown() {
        tracing::warn!(error = %error, "local links could not be disconnected at shutdown");
    }
    if let Err(error) = hub.close() {
        tracing::debug!(error = %error, "concentrator connection close at shutdown");
    }
    tracing::info!(
        elapsed_ms = drain.elapsed().as_millis(),
        "graceful shutdown complete"
    );
}

fn publish_shared_routes<'a, 's: 'a>(
    runner: &AutoLocalSessionRunner<'_>,
    hub: &mut AutoWsHub,
    last: &mut (Vec<wire::SnaName>, Vec<wire::LuReachability>),
    slots: impl IntoIterator<Item = &'a ConnectedEeSlot<'s>> + Clone,
) -> io::Result<()> {
    let current = runner.exports(hub.allowed_netid());
    let mut nodes = runner.network_nodes(hub.allowed_netid());
    nodes.extend(ee_network_nodes(
        slots
            .clone()
            .into_iter()
            .filter_map(|slot| slot.link.as_ref()),
        hub.allowed_netid(),
    ));
    let nodes_changed = hub.set_network_nodes(nodes);
    let mut rebind = runner.cp_cp_rebind(hub.allowed_netid());
    rebind.extend(
        slots
            .into_iter()
            .filter_map(|slot| slot.active.as_ref()?.cp_cp_rebind())
            .filter(|cp| cp.netid == hub.allowed_netid())
            .map(|cp| (cp.netid.clone(), cp.name.clone())),
    );
    let rebind_changed = hub.set_cp_cp_rebind(rebind);
    if current != *last || nodes_changed || rebind_changed {
        hub.publish_local(&current.0, &current.1)?;
        *last = current;
    }
    Ok(())
}

/// The CPs of EE peers that the router presents SVC to as an end node
/// (`[appn] network_node_guests`): network nodes of the router's NETID.
/// An EE TG is HPR with the RTP tower.
fn ee_network_nodes<'a>(
    ee: impl IntoIterator<Item = &'a AuthorizedEeAttachment>,
    netid: &str,
) -> crate::remote::NetworkNodes {
    ee.into_iter()
        .map(AuthorizedEeAttachment::link)
        .filter(|link| link.presents_end_node_image())
        .filter_map(|link| link.peer_cp())
        .filter_map(|cp| cp.parse::<router_core::session::QualifiedName>().ok())
        .filter(|cp| cp.netid == netid)
        .map(|cp| ((cp.netid, cp.name), true))
        .collect()
}

fn run_connected(
    config: &RouterConfig,
    slot: &mut ConnectedEeSlot<'_>,
    hub: &mut AutoWsHub,
    local: &mut AutoLocalSessionRunner<'_>,
    shared: &mut HprSharedLocal,
    drain: &mut Option<Drain>,
) -> io::Result<()> {
    let attachment = slot.attachment;
    let mut published = (Vec::new(), Vec::new());
    local.sync_upstream(hub)?;
    publish_shared_routes(local, hub, &mut published, std::iter::once(&*slot))?;
    loop {
        if STOP.load(Ordering::Relaxed) && drain.is_none() {
            *drain = Some(Drain::start());
            if let Some(runtime) = slot.active.as_mut() {
                runtime.begin_shutdown()?;
            }
            local.begin_shutdown();
        }
        if let Some(started) = *drain {
            let stage = started.stage(Instant::now());
            let ee_done = slot
                .active
                .as_mut()
                .is_none_or(|runtime| runtime.advance_shutdown(stage != Stage::Orderly));
            if stage == Stage::Done || ee_done && local.shutdown_quiesced() {
                finish_shutdown(slot.link.as_mut(), local, hub, started);
                return Ok(());
            }
        }
        local.sync_upstream(hub)?;
        let local_poll = local.poll_local(Some(hub))?;
        if local_poll.hub_lost {
            return Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "concentrator session closed",
            ));
        }
        if !reauthorize_slot(slot, hub, local, shared)? {
            // Until this connection authorizes the link kept from the last
            // one, the link is served as without a concentrator.
            service_offline_slot(config, slot, local, shared)?;
            accept_upstream_only(hub, local, drain.is_some())?;
            publish_shared_routes(local, hub, &mut published, std::iter::once(&*slot))?;
            thread::sleep(IDLE_POLL);
            continue;
        }
        if slot
            .link
            .as_ref()
            .map(|link| link.authorized(hub))
            .transpose()?
            == Some(false)
        {
            reset_slot(
                slot,
                local,
                shared,
                &protocol("HPR EE proxy CP route withdrawn"),
            )?;
            slot.retry_at = Instant::now();
            publish_shared_routes(local, hub, &mut published, std::iter::once(&*slot))?;
            tracing::warn!(attachment = %attachment.id,
                "HPR EE proxy CP route withdrawn; awaiting reauthorization on current concentrator connection");
            continue;
        }
        if let Some(runtime) = slot.active.as_mut() {
            runtime.poll_shared_local(slot.link.as_ref().unwrap().link(), shared, local, config)?;
        } else {
            shared.poll(local, &HprDestinationDirectory::new(), false)?;
        }
        publish_shared_routes(local, hub, &mut published, std::iter::once(&*slot))?;
        if slot.link.is_none() {
            accept_upstream_only(hub, local, drain.is_some())?;
            let identity = if Instant::now() >= slot.retry_at {
                AuthorizedEeIdentity::resolve(hub, attachment)?
            } else {
                None
            };
            if let Some(identity) = identity {
                let authorized = AuthorizedEeAttachment::bind(attachment, identity)?;
                tracing::info!(attachment = %attachment.id, local_ip = %attachment.local_ip,
                    peer_ip = %attachment.peer_ip, proxy_cp = %authorized.local_cp(),
                    "HPR EE attachment listening");
                slot.link = Some(authorized);
            }
            thread::sleep(IDLE_POLL);
            continue;
        }
        let now = Instant::now();
        // An EE link or session failure ends this attachment only: the
        // concentrator connection is shared with the router's other
        // attachments (LLC guests, their CP-CP sessions).
        let link_step = (|| -> io::Result<()> {
            let link = slot.link.as_mut().unwrap();
            link.tick(now)?;
            if link.is_active() {
                if slot
                    .active
                    .as_ref()
                    .is_none_or(|runtime| runtime.bootstrap.generation != link.link().generation())
                {
                    if let Some(previous) = slot.active.take() {
                        retire_ee_runtime(previous, attachment, local, shared)?;
                    }
                    slot.active = Some(start_ee_runtime(config, attachment, link, local, shared)?);
                }
            } else if let Some(runtime) = slot.active.take() {
                retire_ee_runtime(runtime, attachment, local, shared)?;
                tracing::warn!(attachment = %attachment.id, "HPR EE link deactivated; sessions withdrawn");
            }
            Ok(())
        })();
        if let Err(error) = link_step {
            fail_slot(hub, slot, local, shared, error)?;
            continue;
        }
        publish_shared_routes(local, hub, &mut published, std::iter::once(&*slot))?;
        if let Some(open) = hub.poll_incoming()? {
            if drain.is_some() {
                hub.reject_incoming(&open, wire::OpenFailure::Busy)?;
            } else if let OpenDisposition::Unhandled(open) = local.accept_upstream(hub, open)? {
                let ready = slot
                    .active
                    .as_ref()
                    .is_some_and(DirectHprRuntime::can_accept_remote);
                if !ready {
                    hub.reject_incoming(&open, wire::OpenFailure::Busy)?;
                } else if let Some(runtime) = slot.active.as_mut() {
                    let link = slot.link.as_ref().unwrap().link();
                    if let Err(error) = runtime.admit_remote_open(hub, open, link, &attachment.id) {
                        fail_slot(hub, slot, local, shared, error)?;
                        continue;
                    }
                }
            }
        }
        let session_step = (|| -> io::Result<()> {
            let link = slot.link.as_mut().unwrap();
            if let Some(datagram) = link.poll(now)? {
                if let Some(runtime) = slot.active.as_mut() {
                    runtime.on_datagram(
                        link.link(),
                        &datagram,
                        link.elapsed().as_micros() as u64,
                    )?;
                }
            }
            // The poll may have taken the link down (DISC) or begun its
            // reactivation (XID): the runtime of the old link generation
            // waits for the next pass, which retires it.
            let Some(runtime) = slot
                .active
                .as_mut()
                .filter(|runtime| runtime.serves(link.link()))
            else {
                return Ok(());
            };
            runtime.tick(link.link(), link.elapsed().as_micros() as u64)?;
            let started = Instant::now();
            let mut access = SharedLocalAccess {
                shared,
                runner: local,
            };
            runtime.pump(
                link.link(),
                Some(hub),
                link.elapsed().as_micros() as u64,
                Some(&mut access),
            )?;
            runtime.sync_registered(local.registered())?;
            runtime.sync_learned(local)?;
            let export = runtime.ee_owner_export();
            local.replace_ee_records(&export.owner, export.records)?;
            let elapsed = started.elapsed();
            if elapsed > Duration::from_millis(500) {
                tracing::warn!(attachment = %attachment.id,
                elapsed_ms = elapsed.as_millis(),
                "HPR router pump delayed concentrator keepalive");
            }
            Ok(())
        })();
        if let Err(error) = session_step {
            fail_slot(hub, slot, local, shared, error)?;
            continue;
        }
        publish_shared_routes(local, hub, &mut published, std::iter::once(&*slot))?;
        thread::sleep(IDLE_POLL);
    }
}

/// A concentrator circuit with no EE attachment ready for it: the shared
/// runner takes it if it can, otherwise it is refused.
fn accept_upstream_only(
    hub: &mut AutoWsHub,
    local: &mut AutoLocalSessionRunner<'_>,
    stopping: bool,
) -> io::Result<()> {
    let Some(open) = hub.poll_incoming()? else {
        return Ok(());
    };
    if stopping {
        hub.reject_incoming(&open, wire::OpenFailure::Busy)
    } else if let OpenDisposition::Unhandled(open) = local.accept_upstream(hub, open)? {
        hub.reject_incoming(&open, wire::OpenFailure::Unsupported)
    } else {
        Ok(())
    }
}

/// Retire the runtime of an EE link that went down: its sessions and the
/// peer's CP-CP relay end, and its records leave the directory.
fn retire_ee_runtime(
    mut runtime: DirectHprRuntime,
    attachment: &crate::config::EeConfig,
    local: &mut AutoLocalSessionRunner<'_>,
    shared: &mut HprSharedLocal,
) -> io::Result<()> {
    if let Some(peer_lus) = runtime.peer_lus.as_mut() {
        peer_lus.deactivate();
    }
    runtime.release_shared_llc(local)?;
    shared.withdraw_ee(local, &attachment.id)?;
    local.withdraw_ee_records(&attachment.id)?;
    Ok(())
}

/// An EE step failed. If the concentrator connection failed under it, the
/// error is the connection's: it returns to the attachment loop, which
/// keeps the link (`keep_ee_across_hub_loss`). Otherwise the attachment
/// alone ends (`reset_slot`).
fn fail_slot(
    hub: &AutoWsHub,
    slot: &mut ConnectedEeSlot<'_>,
    local: &mut AutoLocalSessionRunner<'_>,
    shared: &mut HprSharedLocal,
    error: io::Error,
) -> io::Result<()> {
    if hub.connection_lost() {
        return Err(error);
    }
    reset_slot(slot, local, shared, &error)
}

/// An EE link or session failed: end that attachment alone. Its sessions
/// and CP-CP relay go with its runtime, the peer gets DISC so that it
/// reactivates at once (SC30-3422-04 2.5.3.4.3: a link failure is
/// recoverable), and the listener is bound again after `CONNECT_BACKOFF`.
/// The concentrator connection, which the router's other attachments
/// share, is kept.
fn reset_slot(
    slot: &mut ConnectedEeSlot<'_>,
    local: &mut AutoLocalSessionRunner<'_>,
    shared: &mut HprSharedLocal,
    error: &io::Error,
) -> io::Result<()> {
    tracing::warn!(attachment = %slot.attachment.id, error = %error,
        "HPR EE link reset; concentrator connection kept");
    if let Some(mut link) = slot.link.take() {
        if let Err(error) = link.disconnect() {
            tracing::debug!(attachment = %slot.attachment.id, error = %error,
                "EE DISC after a link failure not sent");
        }
    }
    slot.reauthorize = false;
    slot.reauthorize_by = None;
    slot.retry_at = Instant::now() + CONNECT_BACKOFF;
    retire_connected_slot(slot, local, shared)
}

/// One EE attachment: its link, kept across concentrator connections, and
/// the runtime of the link's active generation.
struct ConnectedEeSlot<'a> {
    attachment: &'a crate::config::EeConfig,
    link: Option<AuthorizedEeAttachment>,
    active: Option<DirectHprRuntime>,
    retry_at: Instant,
    /// The link was kept from an earlier concentrator connection; the
    /// current one has not authorized it yet (`reauthorize_slot`).
    reauthorize: bool,
    /// When the current connection must have authorized it by.
    reauthorize_by: Option<Instant>,
}

impl<'a> ConnectedEeSlot<'a> {
    fn new(attachment: &'a crate::config::EeConfig) -> Self {
        Self {
            attachment,
            link: None,
            active: None,
            retry_at: Instant::now(),
            reauthorize: false,
            reauthorize_by: None,
        }
    }
}

fn retire_connected_slot(
    slot: &mut ConnectedEeSlot<'_>,
    local: &mut AutoLocalSessionRunner<'_>,
    shared: &mut HprSharedLocal,
) -> io::Result<()> {
    if let Some(mut runtime) = slot.active.take() {
        if let Some(peer_lus) = runtime.peer_lus.as_mut() {
            peer_lus.deactivate();
        }
        if let Err(error) = runtime.release_shared_llc(local) {
            tracing::warn!(attachment = %slot.attachment.id, error = %error,
                "failed to release EE LLC reservations during withdrawal");
        }
    }
    let proxy_result = shared.withdraw_ee(local, &slot.attachment.id);
    let route_result = local.withdraw_ee_records(&slot.attachment.id);
    proxy_result?;
    route_result?;
    Ok(())
}

fn reject_shared_handoff(
    ready: ReadyLocalHpr,
    local: &mut AutoLocalSessionRunner<'_>,
    shared: &mut HprSharedLocal,
) -> io::Result<()> {
    match ready {
        ReadyLocalHpr::Llc(mut source) => {
            let _ = source.source.close();
            shared.release_llc(local, &source.ingress_id, source.proxy_mac)
        }
        ReadyLocalHpr::Mptn(mut source) => {
            let _ = source.source.close();
            shared.release_mptn(local, &source.gateway_id)
        }
        ReadyLocalHpr::Ee { mut source, .. } => source.close(),
    }
}

fn connected_ee_target(
    hub: &AutoWsHub,
    local: &AutoLocalSessionRunner<'_>,
    open: &wire::IncomingOpen,
    slots: &BTreeMap<String, ConnectedEeSlot<'_>>,
) -> Option<String> {
    let route = open
        .target
        .as_ref()
        .and_then(|reference| hub.local_route(reference))?;
    let wire::route_export::Resource::LogicalUnit(lu) = route.resource.as_ref()? else {
        return None;
    };
    let target = lu.lu.as_ref()?;
    let target_lu = router_core::session::QualifiedName::new(&target.netid, &target.name).ok()?;
    let target_cp = lu.hosting_cp.as_ref()?;
    let target_cp =
        router_core::session::QualifiedName::new(&target_cp.netid, &target_cp.name).ok()?;
    local.local_routes().into_iter().find_map(|selection| {
        let RouteKey::LogicalUnit { lu, hosting_cp } = selection.key else {
            return None;
        };
        (lu == target_lu && hosting_cp == target_cp)
            .then(|| selection.attachment.as_str().to_owned())
            .filter(|id| slots.contains_key(id))
    })
}

/// One hub and one LLC/TCP62 owner serve every authorized EE attachment.
/// Link failures withdraw only that attachment's verified routes and sessions.
fn run_connected_multi<'a>(
    config: &'a RouterConfig,
    slots: &mut BTreeMap<String, ConnectedEeSlot<'a>>,
    hub: &mut AutoWsHub,
    local: &mut AutoLocalSessionRunner<'a>,
    shared: &mut HprSharedLocal,
    drain: &mut Option<Drain>,
) -> io::Result<()> {
    let mut published = (Vec::new(), Vec::new());
    local.sync_upstream(hub)?;
    publish_shared_routes(local, hub, &mut published, slots.values())?;
    let result = (|| -> io::Result<()> {
        loop {
            if STOP.load(Ordering::Relaxed) && drain.is_none() {
                *drain = Some(Drain::start());
                for runtime in slots.values_mut().filter_map(|slot| slot.active.as_mut()) {
                    runtime.begin_shutdown()?;
                }
                local.begin_shutdown();
            }
            if let Some(started) = *drain {
                let stage = started.stage(Instant::now());
                let mut ee_done = true;
                for runtime in slots.values_mut().filter_map(|slot| slot.active.as_mut()) {
                    ee_done &= runtime.advance_shutdown(stage != Stage::Orderly);
                }
                if stage == Stage::Done || ee_done && local.shutdown_quiesced() {
                    let links = slots.values_mut().filter_map(|slot| slot.link.as_mut());
                    finish_shutdown(links, local, hub, started);
                    return Ok(());
                }
            }
            local.sync_upstream(hub)?;
            if local.poll_local(Some(hub))?.hub_lost {
                return Err(io::Error::new(
                    io::ErrorKind::NotConnected,
                    "concentrator session closed",
                ));
            }
            let now = Instant::now();
            for slot in slots.values_mut() {
                match reauthorize_slot(slot, hub, local, shared) {
                    Ok(true) => {}
                    Ok(false) => {
                        // Served as without a concentrator until this
                        // connection authorizes the link kept from the last.
                        if let Err(error) = service_offline_slot(config, slot, local, shared) {
                            tracing::warn!(attachment = %slot.attachment.id, error = %error,
                                "EE withdrawal failed");
                        }
                        continue;
                    }
                    Err(error) => {
                        tracing::warn!(attachment = %slot.attachment.id, error = %error,
                            "EE withdrawal failed");
                        continue;
                    }
                }
                let authorized = slot
                    .link
                    .as_ref()
                    .map(|link| link.authorized(hub))
                    .transpose();
                if matches!(authorized.as_ref(), Ok(Some(false)) | Err(_)) {
                    let error = match authorized {
                        Err(error) => error,
                        _ => protocol("HPR EE proxy CP route withdrawn"),
                    };
                    if let Err(error) = reset_slot(slot, local, shared, &error) {
                        tracing::warn!(attachment = %slot.attachment.id, error = %error,
                            "EE withdrawal failed");
                    }
                    continue;
                }
                if slot.link.is_none() && now >= slot.retry_at {
                    match AuthorizedEeIdentity::resolve(hub, slot.attachment) {
                        Ok(Some(identity)) => {
                            match AuthorizedEeAttachment::bind(slot.attachment, identity) {
                                Ok(link) => {
                                    tracing::info!(attachment = %slot.attachment.id,
                                    local_ip = %slot.attachment.local_ip,
                                    peer_ip = %slot.attachment.peer_ip,
                                    proxy_cp = %link.local_cp(), "HPR EE attachment listening");
                                    slot.link = Some(link);
                                }
                                Err(error) => {
                                    tracing::warn!(attachment = %slot.attachment.id, error = %error,
                                    "HPR EE listener bind failed");
                                    slot.retry_at = now + CONNECT_BACKOFF;
                                }
                            }
                        }
                        Ok(None) => {}
                        Err(error) => {
                            tracing::warn!(attachment = %slot.attachment.id, error = %error,
                                "HPR EE identity unavailable");
                            slot.retry_at = now + CONNECT_BACKOFF;
                        }
                    }
                }
                let Some(mut link) = slot.link.take() else {
                    continue;
                };
                let update = (|| -> io::Result<()> {
                    link.tick(now)?;
                    if link.is_active() {
                        let generation = link.link().generation();
                        if slot
                            .active
                            .as_ref()
                            .is_none_or(|runtime| runtime.bootstrap.generation != generation)
                        {
                            retire_connected_slot(slot, local, shared)?;
                            slot.active = Some(start_ee_runtime(
                                config,
                                slot.attachment,
                                &link,
                                local,
                                shared,
                            )?);
                        }
                    } else if slot.active.is_some() {
                        retire_connected_slot(slot, local, shared)?;
                        tracing::warn!(attachment = %slot.attachment.id,
                            "HPR EE link deactivated; sessions withdrawn");
                    }
                    if let Some(datagram) = link.poll(now)? {
                        if let Some(runtime) = slot.active.as_mut() {
                            runtime.on_datagram(
                                link.link(),
                                &datagram,
                                link.elapsed().as_micros() as u64,
                            )?;
                        }
                    }
                    Ok(())
                })();
                slot.link = Some(link);
                if let Err(error) = update {
                    let _ = reset_slot(slot, local, shared, &error);
                }
            }
            let mut directory = HprDestinationDirectory::new();
            let mut ee_routes_by_owner = BTreeMap::new();
            for slot in slots.values_mut() {
                let update = if let Some(runtime) = slot.active.as_mut() {
                    (|| -> io::Result<Vec<_>> {
                        runtime.refresh_shared_local(local, shared, config)?;
                        let export = runtime.ee_owner_export();
                        let routes = export
                            .records
                            .iter()
                            .filter_map(|record| {
                                let RouteKey::LogicalUnit { lu, hosting_cp } = &record.key else {
                                    return None;
                                };
                                Some((
                                    lu.clone(),
                                    Destination::Ee {
                                        hosting_cp: hosting_cp.clone(),
                                        attachment_id: slot.attachment.id.clone(),
                                    },
                                ))
                            })
                            .collect();
                        local.replace_ee_records(&export.owner, export.records)?;
                        Ok(routes)
                    })()
                } else {
                    Ok(Vec::new())
                };
                match update {
                    Ok(routes) => {
                        if slot.active.is_some() {
                            ee_routes_by_owner.insert(slot.attachment.id.clone(), routes);
                        }
                    }
                    Err(error) => {
                        tracing::warn!(attachment = %slot.attachment.id, error = %error,
                            "EE local route refresh failed");
                        let _ = reset_slot(slot, local, shared, &error);
                    }
                }
            }
            let mut ee_routes = Vec::new();
            for (id, routes) in ee_routes_by_owner {
                directory.replace_owner(&format!("ee:{id}"), routes.clone())?;
                ee_routes.extend(routes);
            }
            for slot in slots.values_mut() {
                let update = if let Some(runtime) = slot.active.as_mut() {
                    runtime.replace_other_ee_routes(
                        ee_routes
                            .iter()
                            .filter(|(_, route)| route.attachment_id() != slot.attachment.id)
                            .cloned()
                            .collect(),
                    )
                } else {
                    Ok(())
                };
                if let Err(error) = update {
                    tracing::warn!(attachment = %slot.attachment.id, error = %error,
                        "EE peer route refresh failed");
                    let _ = reset_slot(slot, local, shared, &error);
                }
            }
            let can_accept = slots.values().any(|slot| {
                slot.active
                    .as_ref()
                    .is_some_and(DirectHprRuntime::can_accept_local)
            });
            if let Some(ready) = shared.poll(local, &directory, can_accept)? {
                let target = match &ready {
                    ReadyLocalHpr::Llc(source) => &source.target_ee_id,
                    ReadyLocalHpr::Mptn(source) => &source.target_ee_id,
                    ReadyLocalHpr::Ee { target_ee_id, .. } => target_ee_id,
                }
                .clone();
                if let Some(slot) = slots.get_mut(&target).filter(|slot| slot.active.is_some()) {
                    if let Err(error) = slot.active.as_mut().unwrap().accept_shared_source(
                        ready,
                        slot.link.as_ref().unwrap().link(),
                        shared,
                        local,
                    ) {
                        tracing::warn!(attachment = %target, error = %error,
                            "local source could not enter EE session");
                    }
                } else {
                    reject_shared_handoff(ready, local, shared)?;
                }
            }
            publish_shared_routes(local, hub, &mut published, slots.values())?;
            if let Some(open) = hub.poll_incoming()? {
                if drain.is_some() {
                    hub.reject_incoming(&open, wire::OpenFailure::Busy)?;
                } else if let OpenDisposition::Unhandled(open) = local.accept_upstream(hub, open)? {
                    if let Some(target) = connected_ee_target(hub, local, &open, slots) {
                        if let Some(slot) = slots.get_mut(&target) {
                            if let Err(error) = admit_connected_ee_open(slot, hub, open) {
                                if hub.connection_lost() {
                                    return Err(error);
                                }
                                tracing::warn!(attachment = %target, error = %error,
                                    "concentrator circuit could not enter EE attachment");
                                let _ = reset_slot(slot, local, shared, &error);
                            }
                        }
                    } else {
                        hub.reject_incoming(&open, wire::OpenFailure::RouteGone)?;
                    }
                }
            }
            let mut handoffs = Vec::new();
            for slot in slots.values_mut() {
                if slot.reauthorize {
                    continue;
                }
                let Some(link) = slot.link.as_ref() else {
                    continue;
                };
                // A link taken down or reactivating in this pass retires
                // its runtime in the next.
                let Some(runtime) = slot
                    .active
                    .as_mut()
                    .filter(|runtime| runtime.serves(link.link()))
                else {
                    continue;
                };
                let now_us = link.elapsed().as_micros() as u64;
                let update = (|| -> io::Result<()> {
                    runtime.tick(link.link(), now_us)?;
                    let mut access = SharedLocalAccess {
                        shared,
                        runner: local,
                    };
                    runtime.pump(link.link(), Some(hub), now_us, Some(&mut access))?;
                    runtime.sync_registered(local.registered())?;
                    runtime.sync_learned(local)?;
                    let export = runtime.ee_owner_export();
                    local.replace_ee_records(&export.owner, export.records)?;
                    handoffs.extend(runtime.take_ee_handoffs());
                    Ok(())
                })();
                if let Err(error) = update {
                    if hub.connection_lost() {
                        return Err(error);
                    }
                    tracing::warn!(attachment = %slot.attachment.id, error = %error,
                        "HPR EE session reset");
                    let _ = reset_slot(slot, local, shared, &error);
                }
            }
            for ready in handoffs {
                let ReadyLocalHpr::Ee { target_ee_id, .. } = &ready else {
                    continue;
                };
                let target = target_ee_id.clone();
                if let Some(slot) = slots.get_mut(&target).filter(|slot| slot.active.is_some()) {
                    if let Err(error) = slot.active.as_mut().unwrap().accept_shared_source(
                        ready,
                        slot.link.as_ref().unwrap().link(),
                        shared,
                        local,
                    ) {
                        tracing::warn!(attachment = %target, error = %error,
                            "EE source could not enter destination attachment");
                    }
                } else {
                    reject_shared_handoff(ready, local, shared)?;
                }
            }
            publish_shared_routes(local, hub, &mut published, slots.values())?;
            thread::sleep(IDLE_POLL);
        }
    })();
    result
}

fn admit_connected_ee_open(
    slot: &mut ConnectedEeSlot<'_>,
    hub: &mut AutoWsHub,
    open: wire::IncomingOpen,
) -> io::Result<()> {
    let Some(runtime) = slot.active.as_mut().filter(|_| !slot.reauthorize) else {
        return hub.reject_incoming(&open, wire::OpenFailure::Busy);
    };
    if !runtime.can_accept_remote() {
        return hub.reject_incoming(&open, wire::OpenFailure::Busy);
    }
    let link = slot
        .link
        .as_ref()
        .ok_or_else(|| protocol("EE link absent"))?;
    runtime.admit_remote_open(hub, open, link.link(), &slot.attachment.id)
}

/// The `session_v1` WebSocket profile carries the same complete reduced SNA
/// unit as the fabric. Transport byte credit is handled by SessionWsPort;
/// this conversion does not grant or consume application pacing credit.
pub(crate) fn to_session_wire(event: &SessionEvent) -> Option<wire::SessionEvent> {
    use wire::session_event::Event;
    let event = match event {
        SessionEvent::BindRequest(unit) => Event::BindRequest(unit.as_reduced().to_vec()),
        SessionEvent::BindResult { accepted, unit } => Event::BindResult(wire::SessionBindResult {
            accepted: *accepted,
            reduced_unit: unit.as_reduced().to_vec(),
        }),
        SessionEvent::Information { flow, unit } => Event::Information(wire::SessionInformation {
            expedited: *flow == Flow::Expedited,
            reduced_unit: unit.as_reduced().to_vec(),
        }),
        SessionEvent::Credit { normal, expedited } => {
            Event::PacingCredit(wire::SessionPacingCredit {
                normal: *normal,
                expedited: *expedited,
            })
        }
        SessionEvent::Unbind(unit) => Event::Unbind(unit.as_reduced().to_vec()),
        SessionEvent::Reset => return None,
    };
    Some(wire::SessionEvent { event: Some(event) })
}

pub(crate) fn from_session_wire(value: wire::SessionEvent) -> io::Result<SessionEvent> {
    use wire::session_event::Event;
    let invalid = || io::Error::new(io::ErrorKind::InvalidData, "invalid session_v1 event");
    let unit = |bytes: Vec<u8>| SessionUnit::from_reduced(&bytes).map_err(|_| invalid());
    match value.event.ok_or_else(invalid)? {
        Event::BindRequest(bytes) => Ok(SessionEvent::BindRequest(unit(bytes)?)),
        Event::BindResult(result) => Ok(SessionEvent::BindResult {
            accepted: result.accepted,
            unit: unit(result.reduced_unit)?,
        }),
        Event::Information(info) => Ok(SessionEvent::Information {
            flow: if info.expedited {
                Flow::Expedited
            } else {
                Flow::Normal
            },
            unit: unit(info.reduced_unit)?,
        }),
        Event::PacingCredit(credit) => Ok(SessionEvent::Credit {
            normal: credit.normal,
            expedited: credit.expedited,
        }),
        Event::Unbind(bytes) => Ok(SessionEvent::Unbind(unit(bytes)?)),
    }
}

/// One established HPR session's carrier leg, for `established_session_to`.
struct EstablishedLeg<'a> {
    target_lu: &'a router_core::session::QualifiedName,
    /// Its concentrator circuit is open.
    ws: bool,
    /// The attachment of its open local leg.
    local_attachment: Option<&'a str>,
}

/// Whether a session to `target` is still established on `destination`'s
/// carrier: its concentrator circuit, or a local leg on the same attachment.
fn established_session_to<'a>(
    legs: impl IntoIterator<Item = EstablishedLeg<'a>>,
    target: &router_core::session::QualifiedName,
    destination: &Destination,
) -> bool {
    legs.into_iter().any(|leg| {
        leg.target_lu == target
            && match destination {
                Destination::Ws { .. } => leg.ws,
                _ => leg.local_attachment == Some(destination.attachment_id()),
            }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use router_core::route_registry::{AttachmentId, OwnerId, OwnerVersion, RouteRegistry};
    use router_core::session::{Flow, QualifiedName};
    use router_core::{
        hpr_control_bootstrap::ControlAdvertisement,
        hpr_cv61::{ArbMode, ControlFlowsTower},
        hpr_session_address::RtpObservation,
        ConnectionGeneration,
    };

    #[test]
    fn cold_llc_route_uses_one_verified_cp_without_adding_an_lu_export() {
        let alice = ("llc-a".to_owned(), q("QAALICE.CP"));
        let bob = ("llc-b".to_owned(), q("QABOB.CP"));
        assert_eq!(
            unique_cold_llc_route(&q("QAALICE.UNKNOWN"), &[alice.clone(), bob]).unwrap(),
            Some(Destination::Llc {
                hosting_cp: alice.1.clone(),
                attachment_id: alice.0.clone(),
            })
        );
        assert!(
            unique_cold_llc_route(&q("OTHER.UNKNOWN"), std::slice::from_ref(&alice))
                .unwrap()
                .is_none()
        );
        assert!(unique_cold_llc_route(
            &q("QAALICE.UNKNOWN"),
            &[alice, ("llc-c".to_owned(), q("QAALICE.OTHER"))]
        )
        .is_err());
    }

    #[test]
    fn discovered_llc_lu62_routes_need_no_configured_lu_hint() {
        let mut registry = RouteRegistry::new();
        let cp = q("LOCAL.CP");
        let lu = q("LOCAL.USER");
        registry
            .replace_records(
                OwnerId::new("llc-association").unwrap(),
                AttachmentId::new("llc0").unwrap(),
                RouteOrigin::Local,
                OwnerVersion::new(1, 1).unwrap(),
                vec![
                    RouteRecord::from(RouteKey::ControlPoint(cp.clone())),
                    RouteRecord {
                        key: RouteKey::LogicalUnit {
                            lu: lu.clone(),
                            hosting_cp: cp.clone(),
                        },
                        supported_types: vec![LuType::Lu62],
                    },
                ],
            )
            .unwrap();
        assert_eq!(
            discovered_llc_routes(registry.local_exports("LOCAL"), ["llc0"]),
            vec![(
                lu,
                Destination::Llc {
                    hosting_cp: cp,
                    attachment_id: "llc0".into(),
                },
            )]
        );
        assert!(discovered_llc_routes(registry.local_exports("LOCAL"), ["other"]).is_empty());
    }

    #[test]
    fn ee_local_llc_selection_keeps_other_netids() {
        let mut registry = RouteRegistry::new();
        let cp = q("OTHER.CP");
        let lu = q("OTHER.USER");
        registry
            .replace_records(
                OwnerId::new("llc-association").unwrap(),
                AttachmentId::new("llc0").unwrap(),
                RouteOrigin::Local,
                OwnerVersion::new(1, 1).unwrap(),
                vec![RouteRecord {
                    key: RouteKey::LogicalUnit {
                        lu: lu.clone(),
                        hosting_cp: cp.clone(),
                    },
                    supported_types: vec![LuType::Lu62],
                }],
            )
            .unwrap();
        assert!(registry.local_exports("LOCAL").is_empty());
        assert_eq!(
            discovered_llc_routes(registry.local_routes(), ["llc0"]),
            vec![(
                lu,
                Destination::Llc {
                    hosting_cp: cp,
                    attachment_id: "llc0".into()
                }
            )]
        );
    }

    #[test]
    fn captured_guest_route_reply_uses_inbound_route_setup_topic() {
        // The OS/400 peer returned this positive GDS on its existing inbound
        // RouteSetup RTP connection, not on our new outbound setup TCID.
        let hex = "009212ce8001a0000003a980000000001a800000000005b5000003e8000186a00000000a066704008023156018d9345accc7b4460ae2d5e4e2d5e44be2e5c30c2c01087bc3d6d5d5c5c3e30e0ef4e2d6d3d5c5e34be2d5c1c20426a400063900000007152b010011460f80010ae2d5e4e2d5e44be2e5c3211a808000000005b500000114000010cc00000000066704008002";
        let gds = hex
            .as_bytes()
            .chunks_exact(2)
            .map(|digits| u8::from_str_radix(std::str::from_utf8(digits).unwrap(), 16).unwrap())
            .collect::<Vec<_>>();
        let reply = RouteSetupGds::parse(&gds).unwrap();
        assert_eq!(reply.kind, RouteSetupKind::PositiveReply);
        assert_eq!(reply.pcid, [0x18, 0xd9, 0x34, 0x5a, 0xcc, 0xc7, 0xb4, 0x46]);
        let generation = ConnectionGeneration::new(1).unwrap();
        assert_eq!(
            classify_route_ingress(&reply, generation, &[(generation, reply.pcid)]),
            RouteIngressDisposition::ReverseReply
        );
        assert_eq!(
            classify_route_ingress(&reply, generation, &[]),
            RouteIngressDisposition::StaleReply
        );
        assert_eq!(
            classify_route_ingress(
                &reply,
                ConnectionGeneration::new(2).unwrap(),
                &[(generation, reply.pcid)]
            ),
            RouteIngressDisposition::StaleReply
        );
    }

    #[test]
    fn captured_guest_request_on_reused_outbound_route_connection_is_routable() {
        // After a reverse circuit ended, OS/400 reused our RouteSetup RTP
        // connection for its own request toward QAALICE.SNAA. The RTP topic
        // remains link-scoped even though the prior LU circuit is gone.
        let hex = "006f12ce0001000000000000000000000f0ef3d8c1c1d3c9c3c54be2d5c1c1152b010111460f80010ae2d5e4e2d5e44be2e5c3211560e8e772dd240920ee0ad8c1c2d6c24be2d5c1c20c2c01087bc3d6d5d5c5c3e31a800000000005b500000114000010cc00000000066704008002";
        let gds = hex
            .as_bytes()
            .chunks_exact(2)
            .map(|digits| u8::from_str_radix(std::str::from_utf8(digits).unwrap(), 16).unwrap())
            .collect::<Vec<_>>();
        let request = RouteSetupGds::parse(&gds).unwrap();
        assert_eq!(request.kind, RouteSetupKind::Request);
        assert_eq!(request.destination_lu_name.as_deref(), Some("QAALICE.SNAA"));
        let generation = ConnectionGeneration::new(1).unwrap();
        assert_eq!(
            classify_route_ingress(&request, generation, &[]),
            RouteIngressDisposition::Request
        );
    }

    fn q(value: &str) -> QualifiedName {
        value.parse().unwrap()
    }

    /// An EE failure withdraws that attachment's records and returns: the
    /// attachment loop goes on with the same concentrator connection.
    #[test]
    fn ee_failure_withdraws_the_attachment_and_keeps_the_connection() {
        let config: RouterConfig = toml::from_str(
            "[[hpr_ip]]\nid='ee'\nlocal_ip='127.0.0.1'\npeer_ip='127.0.0.2'\n\
             [[concentrator]]\nid='upstream'\nurl='ws://127.0.0.1:8081/router'\n",
        )
        .unwrap();
        let mut local = AutoLocalSessionRunner::new(&config).unwrap();
        let mut shared = HprSharedLocal::new(&config).unwrap();
        let guest = wire::SnaName {
            netid: "SOLNET".into(),
            name: "PRTGUEST".into(),
        };
        local
            .replace_ee_records(
                "ee",
                vec![RouteRecord::from(RouteKey::ControlPoint(q(
                    "SOLNET.PRTGUEST",
                )))],
            )
            .unwrap();
        assert!(local.ee_link_active(&guest));
        let mut slot = ConnectedEeSlot::new(&config.ee[0]);
        reset_slot(
            &mut slot,
            &mut local,
            &mut shared,
            &protocol("HPR RTP link generation is no longer active"),
        )
        .unwrap();
        assert!(!local.ee_link_active(&guest));
        assert!(slot.retry_at > Instant::now());
    }

    #[test]
    fn established_session_survives_its_lu_leaving_the_directory() {
        let target = q("SNAWORLD.AP1");
        let other = q("SNAWORLD.AP2");
        let ws = Destination::Ws {
            hosting_cp: q("SNAWORLD.ENC"),
            attachment_id: "concentrator".into(),
        };
        let ee = Destination::Ee {
            hosting_cp: q("SNAWORLD.ENC"),
            attachment_id: "ee0".into(),
        };
        let leg = |lu, ws, local| EstablishedLeg {
            target_lu: lu,
            ws,
            local_attachment: local,
        };
        assert!(established_session_to(
            [leg(&target, true, None)],
            &target,
            &ws
        ));
        assert!(!established_session_to(
            [leg(&target, false, None)],
            &target,
            &ws
        ));
        assert!(!established_session_to(
            [leg(&other, true, None)],
            &target,
            &ws
        ));
        assert!(established_session_to(
            [leg(&target, false, Some("ee0"))],
            &target,
            &ee
        ));
        assert!(!established_session_to(
            [leg(&target, false, Some("ee1"))],
            &target,
            &ee
        ));
        assert!(!established_session_to(
            [leg(&target, true, None)],
            &target,
            &ee
        ));
        assert!(!established_session_to([], &target, &ws));
    }

    fn unit(opcode: u8) -> SessionUnit {
        SessionUnit::from_reduced(&[0x80, 1, 0x6b, 0x80, 0, opcode]).unwrap()
    }

    fn advertisement(cp: &str, id: u8) -> ControlAdvertisement {
        ControlAdvertisement {
            cp: q(cp),
            node_id: [0, 0, 0, id],
            hpr_sap: 4,
            link_label: vec![0x80, id],
            tower: ControlFlowsTower {
                max_send_packet_size: 1461,
                path_switch_time_ms: 0,
                mobile: false,
                multilink_tg: false,
                arb_mode: ArbMode::Base,
                cp_nce_instance: [0, 0, 0, id],
                route_setup_nce_instance: [0, 0, 0, id],
                cp_nce_label: vec![0xa0, id],
                route_setup_nce_label: vec![0xa4, id],
            },
        }
    }

    #[test]
    fn service_directed_snasvcmg_bind_skips_external_cp_management() {
        use router_core::fid2_bind::BindIdentity;

        let generation = ConnectionGeneration::new(1).unwrap();
        let bootstrap = HprControlBootstrap::new(
            generation,
            advertisement("SNUSNU.SVC", 1),
            advertisement("QABOB.SNAB", 2),
        )
        .unwrap();
        let mut runtime = DirectHprRuntime::new(bootstrap);
        runtime.route_targets.insert(
            q("SNUSNU.PING"),
            Destination::Ws {
                hosting_cp: q("SNUSNU.SVC"),
                attachment_id: "concentrator".into(),
            },
        );
        let message = RtpIngress {
            kind: RtpIngressKind::User,
            observation: RtpObservation {
                generation,
                tcid: 0x8020_8fd9_2700_0038,
            },
            bytes: Vec::new(),
        };
        let bind = BindIdentity {
            class: BindClass::Management {
                mode: "SNASVCMG".into(),
            },
            plu: "QABOB.SNAB".into(),
            slu: "SNUSNU.PING".into(),
        };
        assert!(runtime
            .external_management_start(None, &message, &bind)
            .unwrap()
            .is_none());

        // A CP-addressed BIND still enters the strict external CP checks.
        runtime.route_targets.insert(
            q("SNUSNU.SVC"),
            Destination::Ws {
                hosting_cp: q("SNUSNU.SVC"),
                attachment_id: "concentrator".into(),
            },
        );
        let bind_to_cp = BindIdentity {
            slu: "SNUSNU.SVC".into(),
            ..bind
        };
        assert_eq!(
            runtime
                .external_management_start(None, &message, &bind_to_cp)
                .err()
                .unwrap()
                .kind(),
            io::ErrorKind::InvalidData
        );
    }

    #[test]
    fn snasvcmg_to_a_carried_llc_guest_is_a_session_for_any_source_lu() {
        use router_core::fid2_bind::BindIdentity;

        // The lab shape: CP PRTGUEST, location (PLU) S1054504, and an LLC
        // guest whose CP is its location. SWANKY's shape (PLU == CP) too.
        let generation = ConnectionGeneration::new(1).unwrap();
        let bootstrap = HprControlBootstrap::new(
            generation,
            advertisement("SNUSNU.SVC", 1),
            advertisement("SOLNET.PRTGUEST", 2),
        )
        .unwrap();
        let mut runtime = DirectHprRuntime::new(bootstrap);
        runtime.route_targets.insert(
            q("SOLNET.S1044444"),
            Destination::Llc {
                hosting_cp: q("SOLNET.S1044444"),
                attachment_id: "v4".into(),
            },
        );
        let message = RtpIngress {
            kind: RtpIngressKind::User,
            observation: RtpObservation {
                generation,
                tcid: 0x804f_decd_3900_0240,
            },
            bytes: Vec::new(),
        };
        let bind = |plu: &str| BindIdentity {
            class: BindClass::Management {
                mode: "SNASVCMG".into(),
            },
            plu: plu.into(),
            slu: "SOLNET.S1044444".into(),
        };
        // Without end-to-end carriage the router's own proxy applies, and
        // a PLU that is not the peer CP is refused.
        assert_eq!(
            runtime
                .external_management_start(None, &message, &bind("SOLNET.S1054504"))
                .err()
                .unwrap()
                .kind(),
            io::ErrorKind::InvalidData
        );
        runtime.carry_llc_sessions_end_to_end();
        for plu in ["SOLNET.S1054504", "SOLNET.PRTGUEST"] {
            assert!(runtime
                .external_management_start(None, &message, &bind(plu))
                .unwrap()
                .is_none());
        }
    }

    #[test]
    fn refused_bind_gets_its_own_negative_response() {
        // V5R4 SOLNET.S1054504 -> SOLNET.S1044444 SNASVCMG BIND, head and
        // FQPCID shape as captured; the RU tail does not matter here.
        let bind = [
            0x5d, 0, 0, 0, 0x80, 2, 7, 0, 0xf0, 0xf1, 0, 1, 0x6b, 0x80, 0, 0x31, 0, 0x13, 7, 0xb0,
            0xb0, 0x51, 0x33, 7, 0x87, 0x86, 0x86, 0x87, 7, 6, 2, 0, 0, 0, 0, 0, 0, 0,
        ];
        let fid5 = Fid5WholeBiu::parse_complete(&bind).unwrap();
        let refusal = bind_refusal(fid5, SENSE_RESOURCE_UNAVAILABLE).unwrap();
        let response = Fid5WholeBiu::parse_complete(&refusal).unwrap();
        assert!(response.expedited);
        assert_eq!(response.sequence_number, fid5.sequence_number);
        assert_eq!(
            u64::from_be_bytes(response.session_address),
            0x0002_0700_f0f1_0001
        );
        assert_eq!(response.rh, [0xef, 0x90, 0]);
        assert_eq!(response.ru, [8, 1, 0, 0, 0x31]);
    }

    #[test]
    fn relayed_snasvcmg_to_a_concentrator_lu_is_a_session_not_cp_management() {
        use crate::test_concentrator::{name, FakeConcentrator};
        use router_core::fid2_bind::BindIdentity;

        let server = FakeConcentrator::start("SOLNET");
        let mut hub = AutoWsHub::connect(&server.url, "", &[name("SOLNET.PRTGUEST")], &[]).unwrap();
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while hub.resolve_lu(&name("SNUSNU.SVC")).unwrap().is_none() {
            hub.poll_incoming().unwrap();
            assert!(
                std::time::Instant::now() < deadline,
                "service routes not received"
            );
            std::thread::sleep(Duration::from_millis(1));
        }
        let generation = ConnectionGeneration::new(1).unwrap();
        let bootstrap = HprControlBootstrap::new(
            generation,
            advertisement("SNUSNU.SVC", 1),
            advertisement("SOLNET.PRTGUEST", 2),
        )
        .unwrap();
        let mut runtime = DirectHprRuntime::new(bootstrap);
        runtime.route_targets.insert(
            q("SNUSNU.SVC"),
            Destination::Ws {
                hosting_cp: q("SNUSNU.SVC"),
                attachment_id: "concentrator".into(),
            },
        );
        let message = RtpIngress {
            kind: RtpIngressKind::User,
            observation: RtpObservation {
                generation,
                tcid: 0x8020_8fd9_2700_0038,
            },
            bytes: Vec::new(),
        };
        // IBM i's SNASVCMG BIND for the 5494 printer service LU, which is
        // also the concentrator CP's name.
        let bind = BindIdentity {
            class: BindClass::Management {
                mode: "SNASVCMG".into(),
            },
            plu: "SOLNET.S1054504".into(),
            slu: "SNUSNU.SVC".into(),
        };
        assert!(runtime
            .external_management_start(Some(&hub), &message, &bind)
            .unwrap()
            .is_none());
        // Hop-local mode keeps answering it as an external CP leg.
        runtime.set_relay_sessions(false);
        assert_eq!(
            runtime
                .external_management_start(Some(&hub), &message, &bind)
                .err()
                .unwrap()
                .kind(),
            io::ErrorKind::InvalidData
        );
    }

    #[test]
    fn svc_serves_an_unpublished_lu_of_another_netid_to_a_network_node_peer() {
        use crate::test_concentrator::{name, FakeConcentrator};

        let server = FakeConcentrator::start("QABOB");
        let mut hub = AutoWsHub::connect(&server.url, "", &[name("QABOB.PRTGUEST")], &[]).unwrap();
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while hub
            .resolve_lu(&name(crate::test_concentrator::PEER_NET_LU))
            .unwrap()
            .is_none()
        {
            hub.poll_incoming().unwrap();
            assert!(
                std::time::Instant::now() < deadline,
                "service routes not received"
            );
            std::thread::sleep(Duration::from_millis(1));
        }
        let bootstrap = HprControlBootstrap::new(
            ConnectionGeneration::new(1).unwrap(),
            advertisement("SNUSNU.SVC", 1),
            advertisement("QABOB.PRTGUEST", 2),
        )
        .unwrap();
        let runtime = DirectHprRuntime::new(bootstrap);
        let far = q("SOLNET.S1044LU2");
        let svc = Some("SNUSNU.SVC");
        // SVC answered the network node peer's search for an LU behind
        // another member's network node: its RouteSetup ends at SVC.
        assert!(runtime.served_by_svc(true, Some(&hub), svc, &far).unwrap());
        // Not toward an end node peer, not on a route that ends elsewhere,
        // never for an LU of the peer's own NETID, and not for an LU that
        // a route publishes.
        assert!(!runtime.served_by_svc(false, Some(&hub), svc, &far).unwrap());
        assert!(!runtime
            .served_by_svc(true, Some(&hub), Some("SOLNET.S1044444"), &far)
            .unwrap());
        assert!(!runtime
            .served_by_svc(true, Some(&hub), svc, &q("QABOB.S1054LU2"))
            .unwrap());
        assert!(!runtime
            .served_by_svc(
                true,
                Some(&hub),
                svc,
                &q(crate::test_concentrator::PEER_NET_LU)
            )
            .unwrap());
        assert!(!runtime.served_by_svc(true, None, svc, &far).unwrap());
    }

    #[test]
    fn each_runtime_is_a_new_lu_nce_instance_with_the_same_labels() {
        let bootstrap = HprControlBootstrap::new(
            ConnectionGeneration::new(1).unwrap(),
            advertisement("SNUSNU.SVC", 1),
            advertisement("QABOB.SNAB", 2),
        )
        .unwrap();
        let before = DirectHprRuntime::new(bootstrap.clone());
        let after = DirectHprRuntime::new(bootstrap.clone());
        assert_ne!(before.lu_nce_instance, after.lu_nce_instance);
        let control = &bootstrap.local.tower.route_setup_nce_label;
        for ordinal in [0, 126, 127] {
            let (label_before, instance_before) =
                target_nce(control, before.lu_nce_instance, ordinal).unwrap();
            let (label_after, instance_after) =
                target_nce(control, after.lu_nce_instance, ordinal).unwrap();
            assert_eq!(label_before, label_after);
            assert_ne!(instance_before, instance_after);
        }
        // The highest ordinal cannot overflow whatever the base.
        assert!(target_nce(control, [0x7f, 0xff, 0xff, 0xff], 127).is_ok());
        assert!(u32::from_be_bytes(lu_nce_instance_base()) < 0x8000_0000);
    }

    #[test]
    fn target_lu_keeps_its_nce_ordinal_whatever_the_arrival_order() {
        let alice = q("SOLNET.ALICE");
        let bob = q("SOLNET.BOB");
        let first = target_ordinal(&alice, |_| true).unwrap();
        assert_eq!(target_ordinal(&alice, |_| true).unwrap(), first);
        assert!(first < MAX_ACTIVE_HPR_SESSIONS);
        // Another LU arriving first does not move ALICE unless it takes
        // ALICE's ordinal; then ALICE takes the next free one.
        let taken = target_ordinal(&bob, |_| true).unwrap();
        let after = target_ordinal(&alice, |ordinal| ordinal != taken).unwrap();
        if taken == first {
            assert_eq!(after, (first + 1) % MAX_ACTIVE_HPR_SESSIONS);
        } else {
            assert_eq!(after, first);
        }
        assert!(target_ordinal(&alice, |_| false).is_err());
    }

    #[test]
    fn target_nce_allocations_are_distinct_and_bounded() {
        let allocations = (0..MAX_ACTIVE_HPR_SESSIONS)
            .map(|ordinal| target_nce(&[0xa4, 0xfe], [0, 0, 0, 2], ordinal).unwrap())
            .collect::<HashSet<_>>();
        assert_eq!(allocations.len(), MAX_ACTIVE_HPR_SESSIONS);
        let reverse = target_nce(&[0xa4, 0xfe], [0, 0, 0, 2], 127).unwrap();
        assert!(!allocations.contains(&reverse));
        assert!(target_nce(&[0xa4, 0xfe], [0, 0, 0, 2], 128).is_err());
    }

    #[test]
    fn upstream_external_cp_requires_same_live_owner_as_lu() {
        let target = q("QAALICE.APP1");
        let proxy = q("SNUSNU.SVC");
        let host = as_wire_name(&q("QAALICE.SNAA"));
        let lu_route = wire::RouteReference {
            router_id: vec![1; 16],
            epoch: vec![2; 16],
            route_id: 5,
            route_generation: 3,
        };
        let cp_route = wire::RouteReference {
            route_id: 6,
            ..lu_route.clone()
        };
        assert_eq!(
            verified_upstream_host(&target, &proxy, &lu_route, &host, Some(&cp_route)).unwrap(),
            q("QAALICE.SNAA")
        );
        assert!(verified_upstream_host(&target, &proxy, &lu_route, &host, None).is_err());
        let mut wrong_owner = cp_route.clone();
        wrong_owner.router_id = vec![3; 16];
        assert!(
            verified_upstream_host(&target, &proxy, &lu_route, &host, Some(&wrong_owner)).is_err()
        );
        let mut stale_epoch = cp_route.clone();
        stale_epoch.epoch = vec![4; 16];
        assert!(
            verified_upstream_host(&target, &proxy, &lu_route, &host, Some(&stale_epoch)).is_err()
        );
        assert!(verified_upstream_host(
            &q("OTHERNET.APP1"),
            &proxy,
            &lu_route,
            &host,
            Some(&cp_route),
        )
        .is_err());
        // Concentrator-owned service LUs retain their existing proxy-CP
        // admission; their CP need not be a separate remote router route.
        assert_eq!(
            verified_upstream_host(
                &q("SNUSNU.PING"),
                &proxy,
                &lu_route,
                &as_wire_name(&proxy),
                None,
            )
            .unwrap(),
            proxy
        );
    }

    #[test]
    fn remote_cp_route_setup_and_management_leg_complete() {
        use router_core::hpr_session_address::RtpAssociationScope;

        fn hex(bytes: &str) -> Vec<u8> {
            bytes
                .split_ascii_whitespace()
                .map(|pair| u8::from_str_radix(pair, 16).unwrap())
                .collect()
        }
        fn fid5(sequence: u16, address: u64, reduced: &[u8]) -> Vec<u8> {
            let mut bytes = vec![0x5c, 0];
            bytes.extend_from_slice(&sequence.to_be_bytes());
            bytes.extend_from_slice(&address.to_be_bytes());
            bytes.extend_from_slice(reduced);
            bytes
        }
        let generation = ConnectionGeneration::new(1).unwrap();
        let mut local = advertisement("SNUSNU.SVC", 1);
        local.link_label = vec![0x80, 0x80];
        let bootstrap =
            HprControlBootstrap::new(generation, local, advertisement("SOLNET.SNAB", 2)).unwrap();
        // Captured V5R4 RouteSetup to a CP hosted behind another router.
        let request = hex("00 6f 12 ce 00 01 00 00 00 00 00 00 00 00 00 00
            0e 0e f3 e2 d6 d3 d5 c5 e3 4b e2 d5 c1 c1
            15 2b 01 01 11 46 0f 80 01 0a e2 d5 e4 e2 d5 e4 4b e2 e5 c3
            21 16 60 ce c3 70 e7 b2 83 a3 4d 0b e2 d6 d3 d5 c5 e3 4b e2 d5 c1 c2
            0c 2c 01 08 7b c3 d6 d5 d5 c5 c3 e3
            1a 80 00 00 00 00 05 b5 00 00 01 14 00 00 10 cc 00 00 00 00
            06 67 04 00 80 02");
        let mut service = DirectRouteSetupService::new_verified_external(
            bootstrap,
            q("SOLNET.SNAA"),
            q("SOLNET.SNAA"),
            vec![0xa4, 0x24],
            [0xff, 0xfa, 0x77, 0x24],
            1,
            ReverseLinkMetrics {
                transmission_time_us: 1000,
                capacity_kbps: 100_000,
                liveness_seconds: 10,
            },
            16,
        )
        .unwrap();
        let reply = service.prepare_reply(generation, &request).unwrap();
        assert_eq!(
            RouteSetupGds::parse(&reply.gds).unwrap().kind,
            RouteSetupKind::PositiveReply
        );
        let authorized = service
            .confirm_reply_sent(generation, reply.pcid, &reply.gds)
            .unwrap();
        assert_eq!(authorized.target_lu, q("SOLNET.SNAA"));
        assert_eq!(authorized.verified_external_cp, Some(q("SOLNET.SNAA")));

        let scope = RtpAssociationScope {
            generation,
            initial_plu_tcid: 0x80e8_992d_2a00_0178,
            subsequent_plu_tcid: 0x0000_0001_0000_0004,
            slu_tcid: 0x0000_e899_2d1b_00f8,
        };
        let initial = RtpObservation {
            generation,
            tcid: scope.initial_plu_tcid,
        };
        let subsequent = RtpObservation {
            tcid: scope.subsequent_plu_tcid,
            ..initial
        };
        let bind = hex("5d 00 00 00 80 02 07 00 f0 f1 00 01 6b 80 00
            31 00 13 07 b0 b0 51 33 07 87 86 86 87 07 06 02
            00 00 00 00 00 00 00 94 43 40 00
            0b e2 d6 d3 d5 c5 e3 4b e2 d5 c1 c2
            2d 00 09 02 e2 d5 c1 e2 e5 c3 d4 c7
            09 03 01 25 bf 6c 0f 61 00 00
            0c 04 e2 d6 d3 d5 c5 e3 4b e2 d5 c1 c2
            0a 13 00 b0 25 bf 6c 0f 61 00 00
            00 0b e2 d6 d3 d5 c5 e3 4b e2 d5 c1 c1
            60 14 ce c3 70 e7 b2 83 a3 31
            0b e2 d6 d3 d5 c5 e3 4b e2 d5 c1 c2
            2c 0a 04 08 7b c3 d6 d5 d5 c5 c3 e3");
        let mut management = ExternalManagementRoutes::default();
        assert!(management
            .receive(
                initial,
                &bind,
                Some(VerifiedExternalRoute {
                    scope,
                    peer_cp: q("SOLNET.SNAB"),
                    target_lu: authorized.target_lu.clone(),
                    target_cp: q("SOLNET.SNAA"),
                    attachment_id: "concentrator".into(),
                    assigned_sa: 0x8000_0000_0000_0006,
                }),
            )
            .unwrap());
        let mut sent = Vec::new();
        assert_eq!(
            management
                .pump(|_, reply| {
                    sent.push(reply.to_vec());
                    Ok(true)
                })
                .unwrap(),
            Some(scope)
        );
        assert_eq!(Fid5WholeBiu::parse_complete(&sent[0]).unwrap().ru[0], 0x31);
        management.retain(|lu, cp, attachment, active_scope| {
            lu == &q("SOLNET.SNAA")
                && cp == &q("SOLNET.SNAA")
                && attachment == "concentrator"
                && active_scope == scope
        });
        let cnos = fid5(
            1,
            6,
            &[
                0x0b, 0x91, 0x20, 0x0c, 0x05, 0x02, 0xff, 0, 3, 0xd0, 0, 0, 2, 0x06, 0xf1, 0, 25,
                0x12, 0x10, 2, 0, 0, 0, 0, 0, 8, 0, 4, 0, 4, 0, 8, 0x40, 0x40, 0x40, 0x40, 0x40,
                0x40, 0x40, 0x40,
            ],
        );
        assert!(management.receive(subsequent, &cnos, None).unwrap());
        sent.clear();
        management
            .pump(|_, reply| {
                sent.push(reply.to_vec());
                Ok(true)
            })
            .unwrap();
        assert_eq!(sent.len(), 2);
        assert_eq!(
            Fid5WholeBiu::parse_complete(&sent[1]).unwrap().ru[..4],
            [0, 25, 0x12, 0x10]
        );
        let bis = fid5(2, 6, &[0x4b, 0x91, 0, 0x70]);
        assert!(management.receive(subsequent, &bis, None).unwrap());
        sent.clear();
        management
            .pump(|_, reply| {
                sent.push(reply.to_vec());
                Ok(true)
            })
            .unwrap();
        assert_eq!(
            Fid5WholeBiu::parse_complete(&sent[1]).unwrap().rh,
            [0x4b, 0xb0, 0]
        );
        let unbind = hex("5d 00 00 00 00 00 00 00 00 00 00 06 6b 80 00
            32 01 00 00 00 00 60 14 ce c3 70 e7 b2 83 a3 31
            0b e2 d6 d3 d5 c5 e3 4b e2 d5 c1 c2");
        assert!(management.receive(subsequent, &unbind, None).unwrap());
        sent.clear();
        management
            .pump(|_, reply| {
                sent.push(reply.to_vec());
                Ok(true)
            })
            .unwrap();
        assert_eq!(Fid5WholeBiu::parse_complete(&sent[0]).unwrap().ru, [0x32]);
        // The management leg leaves its separately authorized HPR route intact.
        assert_eq!(service.local_lu(), &authorized.target_lu);
    }

    #[test]
    fn local_exports_follow_concentrator_netid_without_losing_local_routes() {
        let routes = vec![
            (
                q("SOLNET.SNAA"),
                Destination::Llc {
                    hosting_cp: q("SOLNET.SNAA"),
                    attachment_id: "llc_a".into(),
                },
            ),
            (
                q("OTHERNET.APP"),
                Destination::Mptn {
                    hosting_cp: q("OTHERNET.CP"),
                    attachment_id: "mptn_b".into(),
                },
            ),
        ];
        assert_eq!(
            eligible_local_exports(&routes, "SOLNET"),
            vec![(q("SOLNET.SNAA"), q("SOLNET.SNAA"))]
        );
        assert_eq!(routes.len(), 2);
    }

    #[test]
    fn cp_reply_backpressure_keeps_setup_ingress_and_route_setup_unopened() {
        let generation = ConnectionGeneration::new(1).unwrap();
        let bootstrap = HprControlBootstrap::new(
            generation,
            advertisement("SNUSNU.SVC", 1),
            advertisement("SOLNET.SNAB", 2),
        )
        .unwrap();
        let mut runtime = DirectHprRuntime::new(bootstrap);
        assert!(!runtime.reciprocal_cp_ready());
        assert!(runtime.reciprocal_cp.is_none());
        runtime.pending_cp_replies.push_back(vec![0x5d, 0]);
        runtime.pending_cp_reply_bytes = 2;
        let bind = RtpIngress {
            kind: RtpIngressKind::CpSvcMg,
            observation: RtpObservation {
                generation,
                tcid: 0x8000_0000_0000_0001,
            },
            bytes: vec![0x5d, 0],
        };
        assert_eq!(
            runtime.cp_message(&bind).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        assert_eq!(runtime.pending_cp_replies.len(), 1);
        assert_eq!(runtime.pending_cp_reply_bytes, 2);
        assert!(!runtime.reciprocal_cp_ready());
        assert!(runtime.route_setup.is_empty());
    }

    #[test]
    fn rejected_cp_unit_fails_cp_service_without_ending_the_link() {
        let generation = ConnectionGeneration::new(1).unwrap();
        let bootstrap = HprControlBootstrap::new(
            generation,
            advertisement("SNUSNU.SVC", 1),
            advertisement("CYBER.SWANKY", 2),
        )
        .unwrap();
        let mut runtime = DirectHprRuntime::new(bootstrap.clone());
        let scope = router_core::hpr_session_address::RtpAssociationScope {
            generation,
            initial_plu_tcid: 0x8000_0000_0000_0001,
            subsequent_plu_tcid: 0x0000_0001_0000_0002,
            slu_tcid: 0x0000_0001_0000_0003,
        };
        runtime.cp_management = Some(CpManagementResponder::new(bootstrap, scope));
        // A unit the stub does not understand, such as a Locate search.
        let unit = RtpIngress {
            kind: RtpIngressKind::CpSvcMg,
            observation: RtpObservation {
                generation,
                tcid: 0x0000_0001_0000_0002,
            },
            bytes: vec![0x5d, 0, 0, 0, 0, 0, 0, 0, 0, 1],
        };
        runtime.cp_message(&unit).unwrap();
        assert!(runtime.cp_failed);
        assert!(runtime.pending_cp_replies.is_empty());
    }

    #[test]
    fn reciprocal_cp_nonce_is_distinct_and_valid_for_bind_address() {
        let first = reciprocal_nonce();
        let second = reciprocal_nonce();
        assert_ne!(first, second);
        assert_ne!(first, 0);
        assert_eq!(first >> 62, 0);
        assert_eq!(second >> 62, 0);
    }

    #[test]
    fn user_nce_avoids_control_label_and_reserved_suffix_at_boundary() {
        for control in [[0xa4, 0xfd], [0xa4, 0xfe], [0xa4, 0xff]] {
            let user = target_nce(&control, [0, 0, 0, 1], 0).unwrap().0;
            assert_ne!(user, control);
            assert_ne!(user[1], 0xff);
        }
        assert!(target_nce(&[], [0, 0, 0, 1], 0).is_err());
    }

    #[test]
    fn session_wire_roundtrips_reduced_snf_rh_ru_and_credit() {
        for event in [
            SessionEvent::BindRequest(unit(0x31)),
            SessionEvent::BindResult {
                accepted: true,
                unit: unit(0x31),
            },
            SessionEvent::Information {
                flow: Flow::Expedited,
                unit: unit(0x01),
            },
            SessionEvent::Credit {
                normal: 8,
                expedited: 1,
            },
            SessionEvent::Unbind(unit(0x32)),
        ] {
            let wire = to_session_wire(&event).unwrap();
            assert_eq!(from_session_wire(wire).unwrap(), event);
        }
        assert!(to_session_wire(&SessionEvent::Reset).is_none());
        assert!(from_session_wire(wire::SessionEvent { event: None }).is_err());
    }

    /// An EE end node served by SNUSNU.SVC binds a session for an LU on
    /// another router with a route through SVC (lab: V5R4 PRTGUEST to the
    /// V4R4 S1044444 on another router). The BIND goes on SVC's circuit so
    /// that the concentrator advances the route and the destination's
    /// router delivers it from SVC; a direct circuit reached the guest from
    /// PRTGUEST with the route one hop short (UNBIND X'8004').
    #[test]
    fn ee_peer_bind_past_the_server_goes_on_the_server_circuit() {
        use crate::test_concentrator::{name, FakeConcentrator, PEER_NET_LU, WAIT};
        let server = FakeConcentrator::start("SOLNET");
        let mut hub = AutoWsHub::connect(&server.url, "", &[], &[]).unwrap();
        let deadline = std::time::Instant::now() + WAIT;
        while hub.resolve_lu(&name(PEER_NET_LU)).unwrap().is_none() {
            hub.poll_incoming().unwrap();
            assert!(std::time::Instant::now() < deadline, "routes not received");
            std::thread::sleep(Duration::from_millis(1));
        }
        let svc: QualifiedName = "SNUSNU.SVC".parse().unwrap();
        let other_router_lu: QualifiedName = PEER_NET_LU.parse().unwrap();
        let printer: QualifiedName = "SNUSNU.PRINTER".parse().unwrap();
        assert_eq!(
            circuit_lu(&svc, &hub, &other_router_lu).unwrap(),
            name("SNUSNU.SVC")
        );
        // An LU SVC hosts keeps its own circuit.
        assert_eq!(
            circuit_lu(&svc, &hub, &printer).unwrap(),
            name("SNUSNU.PRINTER")
        );
        // A link that does not present SVC opens to the target directly.
        let own: QualifiedName = "SOLNET.SNAA".parse().unwrap();
        assert_eq!(
            circuit_lu(&own, &hub, &other_router_lu).unwrap(),
            name(PEER_NET_LU)
        );
    }
}
#[cfg(test)]
#[path = "ee_peer_tests.rs"]
mod ee_peer_tests;
