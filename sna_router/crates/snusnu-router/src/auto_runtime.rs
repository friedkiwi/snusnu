//! Session-selected routing when a config has no explicit `[[route]]` table.

use crate::{
    auto_address::AutoProxyMacs,
    auto_gateway_runtime::{confirmed_mptn_transport_failure, AutoMptnGateway},
    auto_hpr_local_ingress::ReadyLocalLlc,
    auto_llc::{AutoLlcPort, LlcAutoListener, LlcIngressOffer},
    auto_llc_ws::AutoLlcWsBridge,
    auto_local_dispatch::AutoLocalDispatch,
    backoff::{self, Backoff},
    config::{self, RouterConfig},
    hpr_local_llc_ingress::LocalLlcIngress,
    hpr_mptn_session_source::MptnToHprSession,
    hpr_session_source::{SessionSource, SourceUpdate},
    llc_local_mptn_session::LlcLocalMptnSession,
    llc_on_demand::{configured_association, remembered_association, OnDemandGuests},
    llc_proof_registry::{AssociationId, LlcProofRegistry},
    llc_session_carrier::{LlcSessionMux, MuxConfig},
    llc_session_ws::LlcSessionWs,
    llc_source_ws::LlcSourceWs,
    llc_target_identity::LlcTargetIdentity,
    local_status::LocalProxyMacStatus,
    mptn_local_llc_session::MptnLocalLlcSession,
    mptn_local_session::MptnLocalSession,
    native_peer_port::NativePeerPort,
    registered_lus::{with_registered, RegisteredLus},
    remote::AutoWsHub,
    routing::{AutomaticFabric, IdentityObservation, PortId, RouteAddress, RoutePort, SessionSide},
    STOP,
};
use router_core::{
    route_registry::{LuType, RouteKey, RouteRecord, RouteSelection},
    session::{QualifiedName, SessionIdentity},
};
use std::{
    collections::{HashMap, HashSet},
    io,
    sync::atomic::Ordering,
    thread,
    time::{Duration, Instant, SystemTime},
};
use transport_ip_sna::mptn_ingress::IngressOffer;
use transport_ws::{wire, RetryClass};

const IDLE_POLL: Duration = Duration::from_micros(200);
const MAX_PENDING_HANDOFFS: usize = 256;
const MPTN_PROOF_WAIT: Duration = Duration::from_secs(5);

struct PendingMptnOffer {
    gateway_id: String,
    association: u64,
    offer: IngressOffer,
    deadline: Instant,
    wait_logged: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum MptnSourceProof {
    Verified,
    Pending,
    Mismatch,
}

fn mptn_source_proof(
    learned: &HashMap<String, HashMap<QualifiedName, QualifiedName>>,
    gateway_id: &str,
    source_lu: &QualifiedName,
    source_cp: &QualifiedName,
) -> MptnSourceProof {
    match learned
        .get(gateway_id)
        .and_then(|routes| routes.get(source_lu))
    {
        Some(cp) if cp == source_cp => MptnSourceProof::Verified,
        Some(_) => MptnSourceProof::Mismatch,
        None => MptnSourceProof::Pending,
    }
}

fn mptn_proof_wait_allowed(now: Instant, deadline: Instant, gateway_available: bool) -> bool {
    gateway_available && now < deadline
}

fn unique_mptn_hosting_cp(
    learned: &HashMap<String, HashMap<QualifiedName, QualifiedName>>,
    gateway_id: &str,
) -> io::Result<Option<wire::SnaName>> {
    let mut cps = learned
        .get(gateway_id)
        .into_iter()
        .flat_map(|routes| routes.values());
    let Some(first) = cps.next() else {
        return Ok(None);
    };
    if cps.any(|cp| cp != first) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "MPTN attachment advertises multiple hosting CPs; target CP is ambiguous",
        ));
    }
    Ok(Some(wire_name(first)))
}

fn local_mptn_identity(
    learned: &HashMap<String, HashMap<QualifiedName, QualifiedName>>,
    source_id: &str,
    target_id: &str,
    source_lu: QualifiedName,
    target_lu: QualifiedName,
) -> io::Result<SessionIdentity> {
    let source_cp = learned
        .get(source_id)
        .and_then(|routes| routes.get(&source_lu))
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::PermissionDenied,
                "MPTN source LU has no management proof",
            )
        })?;
    let target_cp = learned
        .get(target_id)
        .and_then(|routes| routes.get(&target_lu))
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotFound,
                "MPTN target LU has no hosting CP proof",
            )
        })?;
    SessionIdentity::new(source_lu, target_lu)
        .with_control_points(Some(source_cp.clone()), Some(target_cp.clone()))
        .map_err(io::Error::other)
}

fn verified_llc_carrier(
    pending: &HashMap<u64, PendingUpstreamLlc>,
    attachment: &PortId,
) -> io::Result<u64> {
    let mut candidates = pending.iter().filter(|(_, carrier)| {
        &carrier.attachment == attachment
            && carrier
                .source
                .as_ref()
                .is_some_and(LocalLlcIngress::can_lease_reverse)
    });
    let (id, _) = candidates.next().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::WouldBlock,
            "selected LLC peer has no idle verified dialout association",
        )
    })?;
    if candidates.next().is_some() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "selected LLC peer has ambiguous verified dialout associations",
        ));
    }
    // The carrier's `target_cp` names the router CP presented to the guest.
    // Its guest CP comes from XID3 and is checked when the native port is leased.
    Ok(*id)
}

fn local_llc_hosting_cp(
    fabric: &AutomaticFabric,
    attachment: &PortId,
    target_lu: &QualifiedName,
) -> io::Result<QualifiedName> {
    let mut routes = fabric
        .directory()
        .local_routes()
        .into_iter()
        .filter_map(|route| {
            if route.attachment.as_str() != attachment.0
                || !route.supported_types.contains(&LuType::Lu62)
            {
                return None;
            }
            match route.key {
                RouteKey::LogicalUnit { lu, hosting_cp } if &lu == target_lu => Some(hosting_cp),
                _ => None,
            }
        });
    let cp = routes.next().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::NotFound,
            "selected LLC target has no verified LU 6.2 route",
        )
    })?;
    if routes.any(|candidate| candidate != cp) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "selected LLC LU has ambiguous hosting CPs",
        ));
    }
    Ok(cp)
}

/// A cold LLC adjacency has proved its CP through XID3 and management, but
/// cannot prove a user LU until the first user BIND succeeds. With exactly one
/// idle adjacency in the requested NETID, the BIND can be tried there. This
/// candidate is never added to the route directory or upstream publication.
fn unique_cold_llc_target(
    config: &RouterConfig,
    bridge: &AutoLlcWsBridge,
    fabric: &AutomaticFabric,
    pending: &HashMap<u64, PendingUpstreamLlc>,
    ingress: &str,
    target_lu: &QualifiedName,
) -> io::Result<Option<(PortId, QualifiedName)>> {
    // A CP proof on another local carrier is enough to make a NETID-only
    // fallback ambiguous, even before that carrier has disclosed this LU.
    // In particular, do not send a cold EE destination to the sole LLC peer.
    let other_carriers = config
        .ee
        .iter()
        .map(|peer| peer.id.as_str())
        .chain(config.mptn_gateway.iter().map(|peer| peer.id.as_str()))
        .filter(|id| *id != ingress);
    if competing_local_cp_in_netid(fabric, target_lu, other_carriers) {
        return Ok(None);
    }
    let mut candidates = Vec::new();
    for attachment in &config.llc {
        let id = PortId::new(&attachment.id);
        let Some(cp) = bridge.observed_cp(&id) else {
            continue;
        };
        match verified_llc_carrier(pending, &id) {
            Ok(_) => {}
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => continue,
            Err(error) => return Err(error),
        }
        let cp = QualifiedName::new(&cp.netid, &cp.name).map_err(io::Error::other)?;
        candidates.push((id, cp));
    }
    select_unique_cold_llc_cp(target_lu, candidates)
}

fn competing_local_cp_in_netid<'a>(
    fabric: &AutomaticFabric,
    target_lu: &QualifiedName,
    other_carriers: impl IntoIterator<Item = &'a str>,
) -> bool {
    let others: HashSet<&str> = other_carriers.into_iter().collect();
    fabric.directory().local_routes().into_iter().any(|route| {
        others.contains(route.attachment.as_str())
            && matches!(route.key, RouteKey::ControlPoint(cp) if cp.netid == target_lu.netid)
    })
}

fn select_unique_cold_llc_cp(
    target_lu: &QualifiedName,
    candidates: impl IntoIterator<Item = (PortId, QualifiedName)>,
) -> io::Result<Option<(PortId, QualifiedName)>> {
    let mut selected = None;
    for (id, cp) in candidates {
        if cp.netid != target_lu.netid {
            continue;
        }
        if selected.replace((id, cp)).is_some() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "target LU has multiple live LLC adjacencies in its NETID",
            ));
        }
    }
    Ok(selected)
}

fn local_llc_to_mptn_identity(
    fabric: &AutomaticFabric,
    learned: &HashMap<String, HashMap<QualifiedName, QualifiedName>>,
    ingress: &PortId,
    gateway_id: &str,
    offered: &SessionIdentity,
) -> io::Result<SessionIdentity> {
    let selected = fabric.directory().resolve_lu(ingress, &offered.target_lu)?;
    if selected.0 != gateway_id {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "local LLC user BIND selected a different attachment",
        ));
    }
    let target_cp = learned
        .get(gateway_id)
        .and_then(|routes| routes.get(&offered.target_lu))
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotFound,
                "local TCP62 target LU has no hosting CP proof",
            )
        })?
        .clone();
    SessionIdentity::new(offered.source_lu.clone(), offered.target_lu.clone())
        .with_control_points(offered.source_cp.clone(), Some(target_cp))
        .map_err(io::Error::other)
}

/// Admit a guest BIND on an association with a concentrator CP: the source
/// LU (BIND PLU) must be in the guest CP's NETID, and the target LU (SLU)
/// must be advertised as an LU 6.2 SessionV1 resource hosted by the CP the
/// guest linked to. Any LU pair and mode within those bounds is relayed,
/// SNASVCMG included; the target LU, not the router, answers it.
/// The concentrator LUs a TCP62 listener relays end to end.
fn relay_destinations(addresses: &[RouteAddress]) -> HashSet<String> {
    addresses
        .iter()
        .filter_map(|address| match address {
            RouteAddress::LogicalUnit { netid, name, .. } => Some(format!("{netid}.{name}")),
            _ => None,
        })
        .collect()
}

/// A relayed AnyNet guest BIND: its source LU must be in the CP's NETID
/// (from the BIND's FQPCID) and the concentrator's assigned NETID, must not
/// be learned behind another gateway, and its target must be a concentrator
/// LU that takes SessionV1.
pub(crate) fn admit_mptn_guest_session(
    gateway_id: &str,
    peer_cp: &str,
    owners: &HashMap<(String, String), String>,
    hub: &AutoWsHub,
    source: &QualifiedName,
    target: &QualifiedName,
) -> io::Result<()> {
    let peer_cp: QualifiedName = peer_cp.parse().map_err(io::Error::other)?;
    if source.netid != peer_cp.netid || source.netid != hub.allowed_netid() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "TCP62 BIND source LU is outside the guest CP's or the assigned NETID",
        ));
    }
    if owners
        .get(&(source.netid.clone(), source.name.clone()))
        .is_some_and(|owner| owner != gateway_id)
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "TCP62 BIND source LU is reached through another gateway",
        ));
    }
    let (target_ref, _) = hub.resolve_lu(&wire_name(target))?.ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::NotFound,
            "TCP62 BIND target LU is not advertised",
        )
    })?;
    let route = hub.remote_route(&target_ref).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::NotFound,
            "TCP62 BIND target LU route changed",
        )
    })?;
    require_session_v1_target(&route)
}

pub(crate) fn admit_llc_guest_session(
    guest_cp: &QualifiedName,
    target_cp: &QualifiedName,
    hub: &AutoWsHub,
    source: &QualifiedName,
    target: &QualifiedName,
) -> io::Result<()> {
    if source.netid != guest_cp.netid {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "LLC BIND source LU is outside the guest CP's NETID",
        ));
    }
    // The circuit's target: the network node server's LU for a session it
    // routes on, which must pass the same checks.
    let target = &crate::llc_session_carrier::circuit_target(target_cp, hub, target)?;
    let (target_ref, hosting_cp) = hub.resolve_lu(&wire_name(target))?.ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::NotFound,
            "LLC BIND target LU is not advertised",
        )
    })?;
    if hosting_cp.as_ref() != Some(&wire_name(target_cp)) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "LLC BIND target LU has a different hosting CP",
        ));
    }
    let route = hub.remote_route(&target_ref).ok_or_else(|| {
        io::Error::new(io::ErrorKind::NotFound, "LLC BIND target LU route changed")
    })?;
    require_session_v1_target(&route)
}

fn require_session_v1_target(route: &wire::RouteExport) -> io::Result<()> {
    if matches!(route.resource.as_ref(), Some(wire::route_export::Resource::LogicalUnit(lu))
        if lu.supported_types.contains(&(wire::LuType::LuType62 as i32)))
    {
        Ok(())
    } else {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "automatic MPTN target does not advertise LU 6.2 SessionV1",
        ))
    }
}

fn verified_upstream_llc_cp(cp: Option<&str>, allowed_netid: &str) -> io::Result<wire::SnaName> {
    let cp = cp.ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "upstream LLC circuit has no verified XID3 CP",
        )
    })?;
    let source = config::parse_cp(cp)?;
    if source.netid != allowed_netid {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("LLC CP {cp} is outside assigned NETID {allowed_netid}"),
        ));
    }
    Ok(source)
}

struct LlcSession {
    ingress: Option<(usize, [u8; 6])>,
    egress: Option<(usize, [u8; 6])>,
    upstream: bool,
}

struct LlcSessionCircuit {
    bridge: LlcSessionWs,
    listener: usize,
    proxy_mac: [u8; 6],
    verified_logged: bool,
    carrier_id: Option<u64>,
    carrier_target_cp: Option<QualifiedName>,
}

struct PendingUpstreamLlc {
    attachment: PortId,
    listener: usize,
    proxy_mac: [u8; 6],
    target_cp: QualifiedName,
    source: Option<LocalLlcIngress>,
    reject_pending: bool,
    local_mptn: Option<String>,
    local_ee: Option<String>,
}

struct ActiveUpstreamLlc {
    attachment: PortId,
    listener: usize,
    proxy_mac: [u8; 6],
    bridge: LlcSourceWs,
}

/// Establishment limit for an LLC association to a concentrator CP: XID3
/// and LLC2 contact must complete within it.
const LLC_MUX_ESTABLISHMENT: Duration = Duration::from_secs(30);

/// A guest's LLC association with a concentrator-owned CP (its managed
/// MAC). Every LU-LU session on it, SNASVCMG included and in either
/// direction, is relayed end to end on its own SessionV1 circuit.
struct UpstreamLlcMux {
    attachment: PortId,
    listener: usize,
    proxy_mac: [u8; 6],
    guest_cp: QualifiedName,
    target_cp: QualifiedName,
    mux: LlcSessionMux<crate::endpoint::Endpoint>,
    establish_by: Instant,
    /// The guest CP is recorded as this association's proof. A dialled
    /// association records it once its link is up.
    proved: bool,
}

/// LU sightings held for EE attachments between two passes.
const MAX_PEER_LU_SIGHTINGS: usize = 256;
/// A sighting adds no LU to an LLC attachment that already proves this
/// many, as for an EE peer (`ee_peer_lus`).
const MAX_PEER_LU_SIGHTINGS_PER_CP: usize = 64;

/// How often remembered on-demand guests are checked for expiry.
const ON_DEMAND_EXPIRY_CHECK: Duration = Duration::from_secs(60);

/// A verified guest XID3 on `attachment`: a remembered or configured
/// identity with another CP is stale and withdrawn, and the contact is
/// remembered.
fn observe_guest_contact(
    proofs: &mut LlcProofRegistry,
    on_demand: &mut OnDemandGuests,
    config: &RouterConfig,
    attachment: &PortId,
    cp: &str,
) {
    if on_demand
        .record(&attachment.0)
        .is_some_and(|record| record.cp != cp)
    {
        on_demand.forget(&attachment.0);
    }
    if config
        .llc
        .iter()
        .find(|peer| peer.id == attachment.0)
        .and_then(|peer| peer.local_cp.as_deref())
        .is_some_and(|configured| configured != cp)
        && proofs.withdraw(attachment, &configured_association())
    {
        tracing::warn!(attachment = %attachment.0, observed_cp = cp,
            "guest XID3 shows another CP than the configured local_cp; hint withdrawn");
    }
    on_demand.remember(&attachment.0, cp, [], [], SystemTime::now());
    on_demand.apply(proofs, attachment);
}

/// Keep what an ending association proved as the guest's on-demand
/// identity, so it stays advertised while its link is down.
fn remember_association(
    proofs: &mut LlcProofRegistry,
    on_demand: &mut OnDemandGuests,
    attachment: &PortId,
    owner: &AssociationId,
) {
    let Some((cp, lus, lu62)) = proofs.association(attachment, owner) else {
        return;
    };
    let seen = proofs.association_seen(attachment, owner);
    let now_ms = crate::local_status::now_ms();
    on_demand.remember_seen(
        &attachment.0,
        &cp.to_string(),
        lus.iter().map(|lu| {
            (
                lu.to_string(),
                lu62.contains(lu),
                seen.get(lu).copied().unwrap_or(now_ms),
            )
        }),
        SystemTime::now(),
    );
    on_demand.apply(proofs, attachment);
    if on_demand.record(&attachment.0).is_some() {
        tracing::info!(attachment = %attachment.0, cp = %cp, lus = lus.len(),
            "LLC guest link down; guest stays advertised and is dialled on demand");
    }
}

/// Keep automatic mode separate from the explicit pair router. Each selected
/// LLC circuit receives private route ports, while TCP62 converters own their
/// own isolated WebSocket circuit state.
pub(crate) fn run(config: &RouterConfig) -> io::Result<()> {
    if !config.ee.is_empty() {
        if config.remote.is_empty() {
            return crate::auto_hpr_standalone::run_standalone(config);
        }
        return crate::auto_hpr_runtime::run_hpr(config);
    }
    run_attachments(config)
}

/// Log a failed concentrator connection with the delay chosen for it.
pub(crate) fn log_connect_failure(
    url: &str,
    error: &io::Error,
    class: RetryClass,
    delay: Duration,
) {
    let upstream = crate::remote::server_authority(url);
    if class == RetryClass::Rejected {
        tracing::error!(upstream = %upstream, error = %error, retry_ms = delay.as_millis(),
            "concentrator rejected this router; check its token, TLS trust and status, retrying slowly");
    } else {
        tracing::warn!(upstream = %upstream, error = %error, retry_ms = delay.as_millis(),
            "concentrator connection failed");
    }
}

/// Delay after an established hub connection ends. A connection that stayed
/// up for a while starts the backoff afresh.
pub(crate) fn hub_lost_delay(
    backoff: &mut Backoff,
    error: &io::Error,
    connected_at: Instant,
) -> Duration {
    if connected_at.elapsed() >= crate::backoff::CONNECT_CAP {
        backoff.reset();
    }
    let class = match backoff::classify(error) {
        RetryClass::Fatal => RetryClass::Rejected,
        class => class,
    };
    let delay = backoff.next_delay(class);
    if class == RetryClass::Rejected {
        tracing::error!(error = %error, retry_ms = delay.as_millis(),
            "concentrator ended the connection administratively; retrying slowly");
    }
    delay
}

fn run_attachments(config: &RouterConfig) -> io::Result<()> {
    let mut runner = AutoLocalSessionRunner::new(config)?;
    let remote = config.remote.first();
    let mut hub: Option<AutoWsHub> = None;
    let mut next_connect = Instant::now();
    let mut backoff = Backoff::connection();
    let mut pending: Option<transport_ws::PendingConnect> = None;
    let mut connected_at = Instant::now();
    tracing::info!(
        llc_attachments = config.llc.len(),
        mptn_attachments = config.mptn_gateway.len(),
        concentrator = remote.is_some(),
        "automatic routing started"
    );
    while !STOP.load(Ordering::Relaxed) {
        // The connection attempt runs on its own thread so local LLC/MPTN
        // links stay serviced and STOP is honoured while it is in progress.
        if let Some(remote) =
            remote.filter(|_| hub.is_none() && pending.is_none() && Instant::now() >= next_connect)
        {
            pending = Some(AutoWsHub::start_connect(
                &remote.url,
                &remote.bearer_token()?,
            ));
        }
        if let (Some(remote), Some(attempt)) = (remote, pending.as_mut()) {
            if let Some(result) = attempt.try_take() {
                pending = None;
                match result
                    .map_err(crate::remote::io_error)
                    .and_then(|connected| {
                        AutoWsHub::from_connected(&remote.url, connected, &[], &[])
                    }) {
                    Ok(mut connected) => {
                        runner.sync_upstream(&connected)?;
                        connected
                            .set_network_nodes(runner.network_nodes(connected.allowed_netid()));
                        let (cps, lus) = runner.exports(connected.allowed_netid());
                        connected.publish_local(&cps, &lus)?;
                        hub = Some(connected);
                        connected_at = Instant::now();
                    }
                    Err(error) => {
                        let class = backoff::classify(&error);
                        if class == RetryClass::Fatal {
                            return Err(error);
                        }
                        let delay = backoff.next_delay(class);
                        log_connect_failure(&remote.url, &error, class, delay);
                        next_connect = Instant::now() + delay;
                    }
                }
            }
        }
        if let Some(connected) = hub.as_mut() {
            match connected.poll_incoming() {
                Ok(Some(open)) => {
                    if let OpenDisposition::Unhandled(open) =
                        runner.accept_upstream(connected, open)?
                    {
                        connected.reject_incoming(&open, wire::OpenFailure::RouteGone)?;
                    }
                }
                Ok(None) => {}
                Err(error) => {
                    tracing::warn!(error = %error, "automatic concentrator directory disconnected");
                    runner.on_hub_lost()?;
                    hub = None;
                    next_connect =
                        Instant::now() + hub_lost_delay(&mut backoff, &error, connected_at);
                }
            }
        }
        if let Some(connected) = hub.as_ref() {
            runner.sync_upstream(connected)?;
        }
        let registered_changed = runner.take_registered_changed();
        let result = runner.poll_local(hub.as_mut())?;
        let network_nodes_changed = hub.as_mut().is_some_and(|connected| {
            let nodes = runner.network_nodes(connected.allowed_netid());
            let rebind = runner.cp_cp_rebind(connected.allowed_netid());
            // Both sets are replaced, whichever changed.
            connected.set_network_nodes(nodes) | connected.set_cp_cp_rebind(rebind)
        });
        if result.hub_lost {
            runner.on_hub_lost()?;
            hub = None;
            backoff.reset();
            next_connect = Instant::now() + backoff.next_delay(RetryClass::Transient);
        } else if result.exports_changed || registered_changed || network_nodes_changed {
            if let Some(connected) = hub.as_mut() {
                let (cps, lus) = runner.exports(connected.allowed_netid());
                connected.publish_local(&cps, &lus)?;
            }
        }
        if !result.active {
            thread::sleep(IDLE_POLL);
        }
    }
    drain_local(&mut runner, hub.as_mut())
}

/// Graceful shutdown of the local attachments alone: bound guest sessions
/// get a cleanup UNBIND, then the LLC links get DISC and the concentrator
/// connection, if any, a WebSocket close. Bounded by `shutdown::ORDERLY`.
pub(crate) fn drain_local(
    runner: &mut AutoLocalSessionRunner<'_>,
    mut hub: Option<&mut AutoWsHub>,
) -> io::Result<()> {
    let started = Instant::now();
    runner.begin_shutdown();
    while !runner.shutdown_quiesced() && started.elapsed() < crate::shutdown::ORDERLY {
        if !runner.poll_local(hub.as_deref_mut())?.active {
            thread::sleep(IDLE_POLL);
        }
    }
    let result = runner.shutdown();
    if let Some(hub) = hub {
        if let Err(error) = hub.close() {
            tracing::debug!(error = %error, "concentrator connection close at shutdown");
        }
    }
    tracing::info!(
        elapsed_ms = started.elapsed().as_millis(),
        "graceful shutdown complete"
    );
    result
}

/// Owns local attachment sockets and proofs across concentrator and EE generations.
/// The coordinator owns WebSocket polling and route publication.
pub(crate) type MptnManagementHandoff = (String, Vec<(String, String, String)>);

pub(crate) struct AutoLocalSessionRunner<'a> {
    config: &'a RouterConfig,
    proxies: AutoProxyMacs,
    fabric: AutomaticFabric,
    bridge: AutoLlcWsBridge,
    proofs: LlcProofRegistry,
    listeners: Vec<LlcAutoListener>,
    gateways: Vec<AutoMptnGateway<'a>>,
    remote_macs: HashSet<[u8; 6]>,
    mptn_exports: HashMap<String, (wire::SnaName, wire::LuReachability)>,
    mptn_owner: HashMap<(String, String), String>,
    learned_mptn_lus: HashMap<String, HashMap<QualifiedName, QualifiedName>>,
    local_dispatch: AutoLocalDispatch,
    sessions: HashMap<u64, LlcSession>,
    next_id: u64,
    mptn_local_sessions: HashMap<u64, MptnLocalSession>,
    mptn_local_llc_sessions: HashMap<u64, MptnLocalLlcSession>,
    llc_local_mptn_sessions: HashMap<u64, LlcLocalMptnSession>,
    next_mptn_ws_id: u64,
    llc_ws_sessions: HashMap<u64, LlcSessionCircuit>,
    next_llc_ws_id: u64,
    pending_llc_upstream: HashMap<u64, PendingUpstreamLlc>,
    leased_llc: HashMap<u64, PendingUpstreamLlc>,
    active_llc_upstream: HashMap<u64, ActiveUpstreamLlc>,
    llc_muxes: HashMap<u64, UpstreamLlcMux>,
    unhandled_llc: Vec<(String, LlcIngressOffer)>,
    unhandled_mptn: Vec<(String, u64, IngressOffer)>,
    pending_mptn: Vec<PendingMptnOffer>,
    mptn_management: Vec<MptnManagementHandoff>,
    mptn_discovery: Vec<(String, crate::mptn_discovery::MptnDiscoverySnapshot)>,
    ee_snapshots: HashMap<String, Vec<RouteRecord>>,
    /// Each EE attachment's own proof, before registered LUs are added.
    ee_proofs: HashMap<String, Vec<RouteRecord>>,
    /// LUs end nodes registered with SNUSNU.SVC, and the hub's key for them.
    registered: RegisteredLus,
    registered_key: (Vec<u8>, u64),
    /// Registered or sighted LUs changed the local records.
    registered_changed: bool,
    /// LU sightings for a verified EE CP, as (hosting CP, LU), until that
    /// attachment's runtime takes them (`take_ee_sightings`).
    ee_sightings: Vec<(QualifiedName, QualifiedName)>,
    ee_llc_targets: HashMap<[u8; 6], (String, QualifiedName)>,
    ee_llc_handoffs: Vec<ReadyLocalLlc>,
    on_demand: OnDemandGuests,
    /// LLC attachments whose known guest this router has dialled since it
    /// started (`dial_known_guests`).
    startup_dials: HashSet<String>,
    next_expiry_check: Instant,
    node_probes: Vec<NodeProbeState>,
    /// The router is stopping (`begin_shutdown`): sessions are ending and
    /// new ones are refused.
    stopping: bool,
}

/// One LLC TEST probe the concentrator asked for (`NodeProbe`).
struct NodeProbeState {
    probe_id: u64,
    listener: usize,
    proxy_mac: [u8; 6],
    started: Instant,
    last_sent: Instant,
    sends: u32,
}

/// TEST commands are resent every `NODE_PROBE_RETRY`, at most
/// `NODE_PROBE_SENDS` times; a guest silent for `NODE_PROBE_TIMEOUT`
/// does not answer.
const NODE_PROBE_RETRY: Duration = Duration::from_secs(2);
const NODE_PROBE_SENDS: u32 = 3;
const NODE_PROBE_TIMEOUT: Duration = Duration::from_secs(6);

#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct LocalPoll {
    pub(crate) active: bool,
    pub(crate) exports_changed: bool,
    pub(crate) hub_lost: bool,
}

/// The coordinator must route an unhandled open to another local carrier.
pub(crate) enum OpenDisposition {
    Handled,
    Unhandled(wire::IncomingOpen),
}

impl<'a> AutoLocalSessionRunner<'a> {
    pub(crate) fn new(config: &'a RouterConfig) -> io::Result<Self> {
        let proxies = AutoProxyMacs::from_ids(
            config
                .llc
                .iter()
                .map(|peer| peer.id.as_str())
                .chain(config.mptn_gateway.iter().map(|peer| peer.id.as_str())),
        )?;
        Self::new_with_proxies(config, proxies)
    }

    fn new_with_proxies(config: &'a RouterConfig, proxies: AutoProxyMacs) -> io::Result<Self> {
        if let Some(status) = crate::status() {
            status.replace_local_proxy_macs(
                proxies
                    .iter()
                    .map(|(id, mac)| LocalProxyMacStatus {
                        attachment_id: id.into(),
                        mac: crate::endpoint::format_mac(mac),
                    })
                    .collect(),
            );
        }
        let mut fabric = AutomaticFabric::new();
        let mut bridge = AutoLlcWsBridge::default();
        let mut proofs = LlcProofRegistry::with_learned_expiry(config.learned_lu_expiry());
        let on_demand =
            OnDemandGuests::load(config.on_demand_state_file(), config.on_demand_expiry())
                .with_lu_expiry(config.learned_lu_expiry());
        for peer in &config.llc {
            let mac = proxies.get(&peer.id).expect("local LLC proxy allocated");
            fabric
                .directory_mut()
                .replace(PortId::new(&peer.id), [RouteAddress::Mac(mac)])?;
            bridge.register(
                PortId::new(&peer.id),
                peer.interface.clone(),
                config::parse_mac(&peer.guest_mac)?,
            )?;
            if let Some(expected_cp) = peer.local_cp.as_deref() {
                bridge.configure_lu_hints(
                    &PortId::new(&peer.id),
                    expected_cp,
                    &peer.lus,
                    &peer.lu_types,
                )?;
                if !config.remote.is_empty() {
                    // A configured guest is reachable on demand.
                    proofs.observe_cp(
                        &PortId::new(&peer.id),
                        configured_association(),
                        expected_cp,
                    )?;
                }
            }
            on_demand.apply(&mut proofs, &PortId::new(&peer.id));
        }
        if reconcile_proofs(
            &proofs,
            &mut bridge,
            config.llc.iter().map(|peer| PortId::new(&peer.id)),
        )? {
            refresh_local_addresses(&mut fabric, &bridge, config, &proxies)?;
        }
        for gateway in &config.mptn_gateway {
            fabric.directory_mut().replace(
                PortId::new(&gateway.id),
                [RouteAddress::Mac(
                    proxies.get(&gateway.id).expect("MPTN proxy allocated"),
                )],
            )?;
        }
        let mut listeners = Vec::with_capacity(config.llc.len());
        for peer in &config.llc {
            let mut listener =
                LlcAutoListener::open(&peer.interface, config::parse_mac(&peer.guest_mac)?)?;
            for (target, mac) in proxies.iter() {
                if target != peer.id {
                    if config
                        .mptn_gateway
                        .iter()
                        .any(|gateway| gateway.id == target)
                    {
                        listener.allow_native_proxy_mac(mac)?;
                    } else {
                        listener.allow_proxy_mac(mac)?;
                    }
                }
            }
            listeners.push(listener);
        }
        let gateways = config
            .mptn_gateway
            .iter()
            .map(AutoMptnGateway::bind)
            .collect::<io::Result<Vec<_>>>()?;
        Ok(Self {
            config,
            proxies,
            fabric,
            bridge,
            proofs,
            listeners,
            gateways,
            remote_macs: HashSet::new(),
            mptn_exports: HashMap::new(),
            mptn_owner: HashMap::new(),
            learned_mptn_lus: HashMap::new(),
            local_dispatch: AutoLocalDispatch::new(),
            sessions: HashMap::new(),
            next_id: 0,
            mptn_local_sessions: HashMap::new(),
            mptn_local_llc_sessions: HashMap::new(),
            llc_local_mptn_sessions: HashMap::new(),
            next_mptn_ws_id: 0,
            llc_ws_sessions: HashMap::new(),
            next_llc_ws_id: 0,
            pending_llc_upstream: HashMap::new(),
            leased_llc: HashMap::new(),
            active_llc_upstream: HashMap::new(),
            llc_muxes: HashMap::new(),
            unhandled_llc: Vec::new(),
            unhandled_mptn: Vec::new(),
            pending_mptn: Vec::new(),
            mptn_management: Vec::new(),
            mptn_discovery: Vec::new(),
            ee_snapshots: HashMap::new(),
            ee_proofs: HashMap::new(),
            registered: RegisteredLus::new(),
            registered_key: (Vec::new(), 0),
            registered_changed: false,
            ee_sightings: Vec::new(),
            ee_llc_targets: HashMap::new(),
            ee_llc_handoffs: Vec::new(),
            on_demand,
            startup_dials: HashSet::new(),
            next_expiry_check: Instant::now() + ON_DEMAND_EXPIRY_CHECK,
            node_probes: Vec::new(),
            stopping: false,
        })
    }

    /// Replace one verified EE attachment's route proof in the shared selector.
    /// The returned flag lets the coordinator publish only when it changed.
    pub(crate) fn replace_ee_records(
        &mut self,
        id: &str,
        records: Vec<RouteRecord>,
    ) -> io::Result<bool> {
        if !self.config.ee.iter().any(|attachment| attachment.id == id) {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "EE attachment is absent",
            ));
        }
        self.ee_proofs.insert(id.to_owned(), records.clone());
        self.apply_ee_records(id, records)
    }

    /// Install one EE attachment's proof with the registered LUs of its CP.
    fn apply_ee_records(&mut self, id: &str, records: Vec<RouteRecord>) -> io::Result<bool> {
        let mut records = with_registered(records, &self.registered);
        records.sort_by_key(|record| format!("{:?}", record.key));
        if self.ee_snapshots.get(id) == Some(&records) {
            return Ok(false);
        }
        self.fabric
            .directory_mut()
            .replace_local_records(PortId::new(id), records.clone())?;
        self.ee_snapshots.insert(id.to_owned(), records);
        Ok(true)
    }

    pub(crate) fn withdraw_ee_records(&mut self, id: &str) -> io::Result<bool> {
        if !self.ee_snapshots.contains_key(id) {
            return Ok(false);
        }
        self.fabric.directory_mut().withdraw(&PortId::new(id))?;
        self.ee_snapshots.remove(id);
        self.ee_proofs.remove(id);
        Ok(true)
    }

    /// Take the LUs end nodes registered with SNUSNU.SVC from the hub: they
    /// join the records of the LLC or EE attachment that verifies their CP.
    fn sync_registered(&mut self, connected: &AutoWsHub) -> io::Result<()> {
        let (key, registered) = connected.registered_lus();
        if key == self.registered_key {
            return Ok(());
        }
        self.registered_key = key;
        self.apply_registered(registered)
    }

    fn apply_registered(&mut self, registered: RegisteredLus) -> io::Result<()> {
        if registered == self.registered {
            return Ok(());
        }
        self.registered = registered;
        self.bridge.set_registered(&self.registered);
        refresh_local_addresses(&mut self.fabric, &self.bridge, self.config, &self.proxies)?;
        let proofs = self
            .ee_proofs
            .iter()
            .map(|(id, records)| (id.clone(), records.clone()))
            .collect::<Vec<_>>();
        for (id, records) in proofs {
            self.apply_ee_records(&id, records)?;
        }
        self.registered_changed = true;
        tracing::info!(
            control_points = self.registered.len(),
            lus = self.registered.values().map(|lus| lus.len()).sum::<usize>(),
            "registered end node LUs applied to local attachments"
        );
        Ok(())
    }

    /// SNUSNU.SVC found each LU behind its hosting CP (`LuSighting`). On
    /// the LLC attachment where a live association proves that CP, the
    /// sighting counts as a BIND naming the LU: it is learned, or its
    /// last-seen time refreshed, and remembered as the guest's BINDs are.
    /// One for a verified EE CP waits for that attachment's runtime
    /// (`take_ee_sightings`). Any other is ignored.
    fn apply_sightings(
        &mut self,
        sightings: Vec<(QualifiedName, QualifiedName)>,
    ) -> io::Result<()> {
        for (cp, lu) in self.ee_sightings.drain(..) {
            tracing::debug!(hosting_cp = %cp, lu = %lu,
                "LU sighting not taken by its EE attachment; ignored");
        }
        let mut changed = HashSet::new();
        for (cp, lu) in sightings {
            if let Some(attachment) = self.sight_llc(&cp, &lu) {
                changed.insert(attachment);
            } else if self.ee_verifies(&cp) {
                if self.ee_sightings.len() < MAX_PEER_LU_SIGHTINGS {
                    self.ee_sightings.push((cp, lu));
                }
            } else {
                tracing::debug!(hosting_cp = %cp, lu = %lu,
                    "LU sighting for a CP not verified live on a local attachment; ignored");
            }
        }
        if !changed.is_empty()
            && reconcile_proofs(&self.proofs, &mut self.bridge, changed.into_iter())?
        {
            refresh_local_addresses(&mut self.fabric, &self.bridge, self.config, &self.proxies)?;
            self.registered_changed = true;
        }
        Ok(())
    }

    /// Record a sighting on the LLC attachment whose live association
    /// proves `cp`. Returns that attachment, or `None` when no live
    /// association proves it or the LU would pass the LU cap.
    fn sight_llc(&mut self, cp: &QualifiedName, lu: &QualifiedName) -> Option<PortId> {
        let stand_ins = [remembered_association(), configured_association()];
        let (attachment, owner) = self.proofs.live_proof_of(cp, &stand_ins)?;
        let proved = self.proofs.snapshot(&attachment)?.lus;
        if !proved.contains(lu) && proved.len() >= MAX_PEER_LU_SIGHTINGS_PER_CP {
            tracing::debug!(attachment = %attachment.0, hosting_cp = %cp, lu = %lu,
                "LU sighting ignored: the attachment already proves the most LUs it may");
            return None;
        }
        let name = lu.to_string();
        if let Err(error) = self.proofs.observe_lu62(&attachment, &owner, &name) {
            tracing::debug!(attachment = %attachment.0, lu = %lu, error = %error,
                "LU sighting not recorded");
            return None;
        }
        self.on_demand.remember(
            &attachment.0,
            &cp.to_string(),
            [name.clone()],
            [name],
            SystemTime::now(),
        );
        self.on_demand.apply(&mut self.proofs, &attachment);
        tracing::debug!(attachment = %attachment.0, hosting_cp = %cp, lu = %lu,
            "LU sighted behind an LLC guest");
        Some(attachment)
    }

    /// Whether a live EE attachment verifies `cp`.
    fn ee_verifies(&self, cp: &QualifiedName) -> bool {
        self.ee_snapshots
            .values()
            .flatten()
            .any(|record| matches!(&record.key, RouteKey::ControlPoint(verified) if verified == cp))
    }

    /// The sightings for an EE attachment's live verified CP.
    pub(crate) fn take_ee_sightings(&mut self, cp: &QualifiedName) -> Vec<QualifiedName> {
        let mut taken = Vec::new();
        self.ee_sightings.retain(|(hosting_cp, lu)| {
            if hosting_cp == cp {
                taken.push(lu.clone());
                false
            } else {
                true
            }
        });
        taken
    }

    /// The LUs end nodes registered with SNUSNU.SVC, by hosting CP.
    pub(crate) fn registered(&self) -> &RegisteredLus {
        &self.registered
    }

    /// Whether registered LUs changed the local records since the last call.
    pub(crate) fn take_registered_changed(&mut self) -> bool {
        std::mem::take(&mut self.registered_changed)
    }

    /// Includes EE proofs, with duplicate identities withheld by the registry.
    #[cfg(test)]
    pub(crate) fn local_exports(&self, netid: &str) -> Vec<RouteSelection> {
        self.fabric.directory().local_exports(netid)
    }

    pub(crate) fn local_routes(&self) -> Vec<RouteSelection> {
        self.fabric.directory().local_routes()
    }

    /// CP-only XID3 evidence can select one cold LLC peer in the requested
    /// NETID. It does not create or publish an LU route before a user BIND.
    pub(crate) fn cold_llc_candidates(&self) -> io::Result<Vec<(String, QualifiedName)>> {
        let mut candidates = Vec::new();
        for attachment in &self.config.llc {
            let id = PortId::new(&attachment.id);
            let Some(cp) = self.bridge.observed_cp(&id) else {
                continue;
            };
            match verified_llc_carrier(&self.pending_llc_upstream, &id) {
                Ok(_) => candidates.push((
                    attachment.id.clone(),
                    QualifiedName::new(&cp.netid, &cp.name).map_err(io::Error::other)?,
                )),
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    if self
                        .leased_llc
                        .values()
                        .any(|carrier| carrier.attachment == id)
                    {
                        candidates.push((
                            attachment.id.clone(),
                            QualifiedName::new(&cp.netid, &cp.name).map_err(io::Error::other)?,
                        ));
                    }
                }
                Err(error) => return Err(error),
            }
        }
        Ok(candidates)
    }

    pub(crate) fn take_unhandled_llc_offers(&mut self) -> Vec<(String, LlcIngressOffer)> {
        std::mem::take(&mut self.unhandled_llc)
    }

    /// The EE attachment owns this proxy address, while this runner remains
    /// the sole owner of every LLC2 socket and its XID3 identity proof.
    pub(crate) fn register_ee_llc_target(
        &mut self,
        id: &str,
        proxy_mac: [u8; 6],
        peer_cp: QualifiedName,
    ) -> io::Result<()> {
        if self.ee_llc_targets.contains_key(&proxy_mac) {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "EE LLC proxy MAC already has an owner",
            ));
        }
        self.ee_llc_targets
            .insert(proxy_mac, (id.to_owned(), peer_cp));
        Ok(())
    }

    pub(crate) fn take_ee_llc_handoffs(&mut self) -> Vec<ReadyLocalLlc> {
        std::mem::take(&mut self.ee_llc_handoffs)
    }

    pub(crate) fn release_ee_llc_ingress(
        &mut self,
        attachment_id: &str,
        proxy_mac: [u8; 6],
    ) -> io::Result<()> {
        let carrier = self
            .leased_llc
            .iter()
            .find_map(|(id, pending)| {
                (pending.attachment.0 == attachment_id
                    && pending.proxy_mac == proxy_mac
                    && pending.local_ee.is_some())
                .then_some(*id)
            })
            .ok_or_else(|| {
                io::Error::new(io::ErrorKind::NotFound, "EE LLC ingress lease is absent")
            })?;
        self.abandon_verified_llc(carrier)?;
        Ok(())
    }

    pub(crate) fn withdraw_ee_llc_target(
        &mut self,
        ee_id: &str,
        proxy_mac: [u8; 6],
    ) -> io::Result<()> {
        let Some((owner, _)) = self.ee_llc_targets.get(&proxy_mac) else {
            return Ok(());
        };
        if owner != ee_id {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "EE LLC proxy withdrawal owner mismatch",
            ));
        }
        self.ee_llc_targets.remove(&proxy_mac);
        let pending_ids = self
            .pending_llc_upstream
            .iter()
            .filter_map(|(id, pending)| {
                (pending.local_ee.as_deref() == Some(ee_id) && pending.proxy_mac == proxy_mac)
                    .then_some(*id)
            })
            .collect::<Vec<_>>();
        let mut changed = HashSet::new();
        for id in pending_ids {
            let mut pending = self.pending_llc_upstream.remove(&id).unwrap();
            if let Some(source) = pending.source.as_mut() {
                let _ = source.close();
            }
            self.listeners[pending.listener].release(pending.proxy_mac);
            if self
                .proofs
                .withdraw(&pending.attachment, &association("llc_upstream", id))
            {
                changed.insert(pending.attachment);
            }
        }
        let mut retained = Vec::new();
        for mut handoff in self.ee_llc_handoffs.drain(..) {
            if handoff.target_ee_id == ee_id && handoff.proxy_mac == proxy_mac {
                let _ = handoff.source.close();
            } else {
                retained.push(handoff);
            }
        }
        self.ee_llc_handoffs = retained;
        let leased_ids = self
            .leased_llc
            .iter()
            .filter_map(|(id, pending)| {
                (pending.local_ee.as_deref() == Some(ee_id) && pending.proxy_mac == proxy_mac)
                    .then_some(*id)
            })
            .collect::<Vec<_>>();
        for id in leased_ids {
            self.abandon_verified_llc(id)?;
        }
        if reconcile_proofs(&self.proofs, &mut self.bridge, changed.into_iter())? {
            refresh_local_addresses(&mut self.fabric, &self.bridge, self.config, &self.proxies)?;
        }
        Ok(())
    }

    pub(crate) fn take_unhandled_mptn_offers(&mut self) -> Vec<(String, u64, IngressOffer)> {
        std::mem::take(&mut self.unhandled_mptn)
    }

    pub(crate) fn take_mptn_management(&mut self) -> Vec<MptnManagementHandoff> {
        std::mem::take(&mut self.mptn_management)
    }

    pub(crate) fn take_mptn_discovery(
        &mut self,
    ) -> Vec<(String, crate::mptn_discovery::MptnDiscoverySnapshot)> {
        std::mem::take(&mut self.mptn_discovery)
    }

    pub(crate) fn with_gateway<T>(
        &mut self,
        id: &str,
        f: impl FnOnce(&mut AutoMptnGateway<'_>) -> io::Result<T>,
    ) -> io::Result<T> {
        let gateway = self
            .gateways
            .iter_mut()
            .find(|gateway| gateway.id() == id)
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "MPTN attachment is absent"))?;
        f(gateway)
    }

    /// Lease an idle, XID3-verified dialout association for one reverse user
    /// session. The original LLC proof and proxy reservation remain owned by
    /// this runner until `return_verified_llc` or `abandon_verified_llc`.
    pub(crate) fn lease_verified_llc(
        &mut self,
        attachment_id: &str,
        target_cp: &QualifiedName,
    ) -> io::Result<Option<(u64, NativePeerPort)>> {
        let attachment = PortId::new(attachment_id);
        if self.bridge.observed_cp(&attachment) != Some(&wire_name(target_cp)) {
            return Ok(None);
        }
        let carrier_id = match verified_llc_carrier(&self.pending_llc_upstream, &attachment) {
            Ok(id) => id,
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => return Ok(None),
            Err(error) => return Err(error),
        };
        let mut carrier = self.pending_llc_upstream.remove(&carrier_id).unwrap();
        let native = match carrier.source.take().unwrap().into_verified_port() {
            Ok(native) => native,
            Err(error) => {
                self.leased_llc.insert(carrier_id, carrier);
                self.abandon_verified_llc(carrier_id)?;
                return Err(error);
            }
        };
        if native.converter_peer_cp() != Some(target_cp.to_string().as_str()) {
            let mut native = native;
            let _ = native.disconnect();
            self.leased_llc.insert(carrier_id, carrier);
            self.abandon_verified_llc(carrier_id)?;
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "verified LLC XID3 CP changed before reverse lease",
            ));
        }
        self.leased_llc.insert(carrier_id, carrier);
        Ok(Some((carrier_id, native)))
    }

    pub(crate) fn return_verified_llc(
        &mut self,
        carrier_id: u64,
        mut native: NativePeerPort,
    ) -> io::Result<()> {
        let Some(mut carrier) = self.leased_llc.remove(&carrier_id) else {
            let _ = native.disconnect();
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "verified LLC carrier lease is absent",
            ));
        };
        if !native.reverse_link_available() {
            let _ = native.disconnect();
            self.leased_llc.insert(carrier_id, carrier);
            self.abandon_verified_llc(carrier_id)?;
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "returned LLC carrier is not idle and verified",
            ));
        }
        carrier.source = Some(LocalLlcIngress::from_verified_port(
            native,
            carrier.target_cp.clone(),
        ));
        self.pending_llc_upstream.insert(carrier_id, carrier);
        Ok(())
    }

    /// Remove a failed carrier and publish the resulting proof withdrawal.
    /// The bool tells an external coordinator to refresh upstream exports.
    pub(crate) fn abandon_verified_llc(&mut self, carrier_id: u64) -> io::Result<bool> {
        let carrier = self.leased_llc.remove(&carrier_id).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotFound,
                "verified LLC carrier lease is absent",
            )
        })?;
        self.listeners[carrier.listener].release(carrier.proxy_mac);
        let changed = self.proofs.withdraw(
            &carrier.attachment,
            &association("llc_upstream", carrier_id),
        );
        if changed
            && reconcile_proofs(
                &self.proofs,
                &mut self.bridge,
                std::iter::once(carrier.attachment),
            )?
        {
            refresh_local_addresses(&mut self.fabric, &self.bridge, self.config, &self.proxies)?;
            return Ok(true);
        }
        Ok(changed)
    }

    pub(crate) fn allow_llc_proxy_mac(&mut self, id: &str, mac: [u8; 6]) -> io::Result<()> {
        self.llc_listener(id)?.allow_native_proxy_mac(mac)
    }

    pub(crate) fn withdraw_llc_proxy_mac(&mut self, id: &str, mac: [u8; 6]) -> io::Result<()> {
        self.llc_listener(id)?.withdraw_proxy_mac(mac);
        Ok(())
    }

    pub(crate) fn release_llc(&mut self, id: &str, mac: [u8; 6]) -> io::Result<()> {
        self.llc_listener(id)?.release(mac);
        Ok(())
    }

    fn llc_listener(&mut self, id: &str) -> io::Result<&mut LlcAutoListener> {
        let index = self
            .config
            .llc
            .iter()
            .position(|peer| peer.id == id)
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "LLC attachment is absent"))?;
        Ok(&mut self.listeners[index])
    }

    pub(crate) fn exports(&self, netid: &str) -> (Vec<wire::SnaName>, Vec<wire::LuReachability>) {
        publication_records(self.fabric.directory(), netid)
    }

    /// The guest CPs of `netid` whose live association presents SNUSNU.SVC
    /// to them as an end node: they are network nodes, and the concentrator
    /// is their end node client. An LLC TG carries no HPR.
    pub(crate) fn network_nodes(&self, netid: &str) -> crate::remote::NetworkNodes {
        self.llc_muxes
            .values()
            .filter(|upstream| upstream.mux.link_up() && upstream.mux.presents_end_node_image())
            .map(|upstream| &upstream.guest_cp)
            .filter(|cp| cp.netid == netid)
            .map(|cp| ((cp.netid.clone(), cp.name.clone()), false))
            .collect()
    }

    /// The end node guest CPs of `netid` whose CP-CP sessions were lost
    /// with their links up (`LlcSessionMux::cp_cp_rebind`): SVC is asked to
    /// bind theirs first.
    pub(crate) fn cp_cp_rebind(&self, netid: &str) -> crate::remote::CpCpRebind {
        self.llc_muxes
            .values()
            .filter(|upstream| {
                upstream.mux.cp_cp_rebind() && !upstream.mux.presents_end_node_image()
            })
            .map(|upstream| &upstream.guest_cp)
            .filter(|cp| cp.netid == netid)
            .map(|cp| (cp.netid.clone(), cp.name.clone()))
            .collect()
    }

    /// Once per router start, dial each LLC guest whose CP the router
    /// knows (a remembered guest, or `local_cp`) from SNUSNU.SVC's managed
    /// MAC, unless its link is already up. An OS/400 controller to SVC with
    /// INLCNN(*DIAL) retries its own dial only for a short while after a
    /// link loss: a guest whose retries ran out while the router was
    /// stopped sat in VARY ON PENDING until a session needed it. A guest
    /// that does not answer is left alone; a later session dials it again.
    fn dial_known_guests(&mut self, connected: &AutoWsHub) {
        if self.stopping {
            return;
        }
        let Ok(server) = QualifiedName::new("SNUSNU", "SVC") else {
            return;
        };
        let Ok(Some(proxy_mac)) = connected.managed_mac_for_cp(&wire_name(&server)) else {
            // The managed MAC bindings have not arrived yet.
            return;
        };
        let peers = self
            .config
            .llc
            .iter()
            .filter(|peer| !self.startup_dials.contains(&peer.id))
            .map(|peer| {
                (
                    peer.id.clone(),
                    peer.interface.clone(),
                    peer.guest_mac.clone(),
                )
            })
            .collect::<Vec<_>>();
        for (id, interface, guest_mac) in peers {
            let attachment = PortId::new(&id);
            if self.bridge.observed_cp(&attachment).is_none() {
                continue;
            }
            self.startup_dials.insert(id.clone());
            if self.llc_muxes.values().any(|upstream| {
                upstream.attachment == attachment
                    && (upstream.mux.link_up() || upstream.mux.dialling())
            }) {
                continue;
            }
            let selection = crate::config::parse_mac(&guest_mac).map(|guest_mac| {
                crate::auto_llc_ws::IncomingLlcSelection {
                    attachment,
                    interface,
                    guest_mac,
                    proxy_mac,
                }
            });
            match selection.and_then(|selection| self.dial_guest(connected, &selection)) {
                Ok(session) => tracing::info!(session, attachment = %id,
                    "dialling a known LLC guest from SNUSNU.SVC at router start"),
                Err(error) => tracing::info!(attachment = %id, error = %error,
                    "known LLC guest not dialled at router start"),
            }
        }
    }

    pub(crate) fn sync_upstream(&mut self, connected: &AutoWsHub) -> io::Result<()> {
        self.dial_known_guests(connected);
        self.sync_registered(connected)?;
        self.apply_sightings(connected.take_lu_sightings())?;
        let addresses = connected.advertised_addresses();
        let next_macs = connected.managed_macs().into_iter().collect::<HashSet<_>>();
        for mac in self.remote_macs.difference(&next_macs) {
            for listener in &mut self.listeners {
                listener.withdraw_proxy_mac(*mac);
            }
        }
        for mac in next_macs.difference(&self.remote_macs) {
            for listener in &mut self.listeners {
                listener.allow_native_proxy_mac(*mac)?;
            }
        }
        self.remote_macs = next_macs;
        let relayed = relay_destinations(&addresses);
        for gateway in &mut self.gateways {
            gateway.set_relay_destinations(relayed.clone());
        }
        if let Some(remote) = self.config.remote.first() {
            self.fabric
                .directory_mut()
                .replace_upstream(PortId::new(&remote.id), addresses)?;
        }
        refresh_mptn_exports(
            &self.learned_mptn_lus,
            connected.allowed_netid(),
            &mut self.mptn_exports,
            &mut self.mptn_owner,
        )?;
        Ok(())
    }

    pub(crate) fn accept_upstream(
        &mut self,
        connected: &mut AutoWsHub,
        open: wire::IncomingOpen,
    ) -> io::Result<OpenDisposition> {
        let target = open
            .target
            .as_ref()
            .and_then(|reference| connected.local_route(reference))
            .and_then(|route| match route.resource.as_ref()? {
                wire::route_export::Resource::LogicalUnit(lu) => Some(lu.clone()),
                _ => None,
            });
        let Some(target) = target else {
            return Ok(OpenDisposition::Unhandled(open));
        };
        let (Some(name), Some(cp), Some(remote)) = (
            target.lu.as_ref(),
            target.hosting_cp.as_ref(),
            self.config.remote.first(),
        ) else {
            return Ok(OpenDisposition::Unhandled(open));
        };
        let destination = RouteAddress::LogicalUnit {
            netid: name.netid.clone(),
            cp: Some(cp.name.clone()),
            name: name.name.clone(),
        };
        let Ok(selected) = self.fabric.resolve(&PortId::new(&remote.id), &destination) else {
            return Ok(OpenDisposition::Unhandled(open));
        };
        if !self.config.llc.iter().any(|peer| peer.id == selected.0)
            && !self
                .config
                .mptn_gateway
                .iter()
                .any(|peer| peer.id == selected.0)
        {
            return Ok(OpenDisposition::Unhandled(open));
        }
        if open.profile == wire::CircuitProfile::SessionV1 as i32 {
            // A guest already linked to the source's CP takes the session
            // as one more circuit on its association.
            if let Ok(selection) = self.bridge.incoming_selection(connected, &open) {
                if let Some((id, upstream)) = self.llc_muxes.iter_mut().find(|(_, upstream)| {
                    upstream.attachment == selection.attachment
                        && upstream.proxy_mac == selection.proxy_mac
                        && upstream.mux.link_up()
                }) {
                    tracing::debug!(session = *id, attachment = %upstream.attachment.0,
                        "concentrator session for an LLC guest joins its association");
                    upstream.mux.incoming_open(connected, open)?;
                    return Ok(OpenDisposition::Handled);
                }
                // Otherwise dial the guest from the source CP's managed MAC
                // (C1): the session waits on its circuit for the link. A
                // parked local adjacency for this pair is borrowed below.
                if !self.pending_llc_upstream.values().any(|pending| {
                    pending.attachment == selection.attachment
                        && pending.proxy_mac == selection.proxy_mac
                }) {
                    let dialling = self.llc_muxes.values().find_map(|upstream| {
                        (upstream.attachment == selection.attachment
                            && upstream.proxy_mac == selection.proxy_mac
                            && upstream.mux.dialling())
                        .then_some(())
                    });
                    let id = match dialling {
                        Some(()) => None,
                        None => match self.dial_guest(connected, &selection) {
                            Ok(id) => Some(id),
                            Err(error) => {
                                tracing::warn!(attachment = %selection.attachment.0,
                                    proxy_mac = %crate::endpoint::format_mac(selection.proxy_mac),
                                    error = %error, "LLC guest cannot be dialled; session refused");
                                let reason = if error.kind() == io::ErrorKind::WouldBlock {
                                    wire::OpenFailure::Busy
                                } else {
                                    wire::OpenFailure::RouteGone
                                };
                                connected.reject_incoming(&open, reason)?;
                                return Ok(OpenDisposition::Handled);
                            }
                        },
                    };
                    let upstream = self
                        .llc_muxes
                        .iter_mut()
                        .find(|(mux_id, upstream)| {
                            id.map_or(
                                upstream.attachment == selection.attachment
                                    && upstream.proxy_mac == selection.proxy_mac
                                    && upstream.mux.dialling(),
                                |id| **mux_id == id,
                            )
                        })
                        .map(|(_, upstream)| upstream)
                        .expect("dialling association");
                    tracing::debug!(attachment = %upstream.attachment.0,
                        "concentrator session for an idle LLC guest waits for its dial");
                    upstream.mux.incoming_open(connected, open)?;
                    return Ok(OpenDisposition::Handled);
                }
            }
        }
        let Self {
            config,
            bridge,
            fabric,
            listeners,
            gateways,
            mptn_owner,
            llc_ws_sessions,
            pending_llc_upstream,
            next_llc_ws_id,
            sessions,
            next_id,
            ..
        } = self;
        match incoming_lu_pair(connected, &open) {
            Ok((hosted_lu, hosted_cp, source_lu, source_cp)) => {
                let owner = mptn_owner.get(&(hosted_lu.netid.clone(), hosted_lu.name.clone()));
                let gateway =
                    owner.and_then(|id| gateways.iter_mut().find(|gateway| gateway.id() == id));
                let gateway = gateway.filter(|gateway| {
                    open.profile == wire::CircuitProfile::SessionV1 as i32
                        || gateway.udp_available()
                });
                if let Some(gateway) = gateway {
                    if open.profile == wire::CircuitProfile::SessionV1 as i32 {
                        // One more relayed session on the guest's listener:
                        // its BIND opens a TCP62 association of its own.
                        gateway.relay_incoming_open(connected, open)?;
                    } else {
                        let seed =
                            format!("{}:{}.{}", gateway.id(), hosted_lu.netid, hosted_lu.name);
                        match connected.accept_incoming(open.clone())? {
                            Some(ws) => {
                                if let Err(error) = gateway.start_from_ws(
                                    ws,
                                    &hosted_lu,
                                    &hosted_cp,
                                    &source_lu,
                                    &source_cp,
                                    seed.as_bytes(),
                                    Duration::from_secs(600),
                                ) {
                                    tracing::warn!(gateway = gateway.id(), error = %error,
                                                "automatic concentrator to TCP62 session failed to start");
                                }
                            }
                            None => {
                                connected.reject_incoming(&open, wire::OpenFailure::RouteGone)?
                            }
                        }
                    }
                } else if owner.is_some() {
                    connected.reject_incoming(&open, wire::OpenFailure::Busy)?;
                } else if let Some(remote) = config.remote.first() {
                    if open.profile == wire::CircuitProfile::SessionV1 as i32 {
                        if let Err(error) = open_incoming_llc_session(
                            bridge,
                            connected,
                            open.clone(),
                            &hosted_lu,
                            &hosted_cp,
                            config,
                            llc_ws_sessions,
                            pending_llc_upstream,
                            next_llc_ws_id,
                        ) {
                            tracing::warn!(error = %error,
                                        "automatic SessionV1 to LLC session rejected");
                            connected.reject_incoming(&open, wire::OpenFailure::RouteGone)?;
                        }
                    } else if let Err(error) = open_incoming_llc(
                        bridge,
                        connected,
                        open.clone(),
                        remote,
                        config,
                        listeners,
                        fabric,
                        sessions,
                        next_id,
                    ) {
                        tracing::warn!(error = %error,
                                    "automatic concentrator to LLC session rejected");
                        connected.reject_incoming(&open, wire::OpenFailure::RouteGone)?;
                    }
                } else {
                    return Ok(OpenDisposition::Unhandled(open));
                }
            }
            Err(error) => {
                tracing::warn!(error = %error, "automatic incoming SNA session has no TCP62 destination");
                connected.reject_incoming(&open, wire::OpenFailure::Unsupported)?;
            }
        }
        Ok(OpenDisposition::Handled)
    }

    /// Carry a session that this router's EE peer starts toward an LLC guest
    /// on `attachment_id`, end to end, as a concentrator session would be:
    /// its BIND, SNASVCMG and CNOS included, goes to the guest unchanged on
    /// one of the guest's associations.
    ///
    /// The association is the guest's live link with the EE peer's CP
    /// (`source_cp`), else with its network node server `SNUSNU.SVC`, which
    /// the guest's Locate already names as the route to the EE peer's LUs.
    /// Without either, the router dials the guest from `SNUSNU.SVC`'s
    /// managed MAC. An error means the session cannot be carried; the
    /// caller refuses its BIND.
    pub(crate) fn open_local_llc_session(
        &mut self,
        connected: &AutoWsHub,
        attachment_id: &str,
        guest_cp: &QualifiedName,
        source_cp: &QualifiedName,
        circuit: crate::session_circuit::LoopCircuit,
    ) -> io::Result<()> {
        let attachment = PortId::new(attachment_id);
        let server = QualifiedName::new("SNUSNU", "SVC").map_err(io::Error::other)?;
        for presented in [source_cp, &server] {
            for live in [true, false] {
                let found = self.llc_muxes.iter_mut().find(|(_, upstream)| {
                    upstream.attachment == attachment
                        && &upstream.guest_cp == guest_cp
                        && &upstream.target_cp == presented
                        && if live {
                            upstream.mux.link_up()
                        } else {
                            upstream.mux.dialling()
                        }
                });
                if let Some((id, upstream)) = found {
                    tracing::info!(session = *id, attachment = attachment_id,
                        presented_cp = %presented, "local EE session joins the LLC guest's association");
                    return upstream.mux.local_open(circuit);
                }
            }
        }
        let peer = self
            .config
            .llc
            .iter()
            .find(|peer| peer.id == attachment_id)
            .ok_or_else(|| {
                io::Error::new(io::ErrorKind::NotFound, "selected LLC attachment is absent")
            })?;
        let proxy_mac = connected
            .managed_mac_for_cp(&wire_name(&server))?
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::NotFound,
                    "the network node server has no managed MAC to dial the guest from",
                )
            })?;
        let selection = crate::auto_llc_ws::IncomingLlcSelection {
            attachment: attachment.clone(),
            interface: peer.interface.clone(),
            guest_mac: crate::config::parse_mac(&peer.guest_mac)?,
            proxy_mac,
        };
        if self.bridge.observed_cp(&attachment) != Some(&wire_name(guest_cp)) {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "LLC guest CP is not the verified destination CP",
            ));
        }
        let id = self.dial_guest(connected, &selection)?;
        let upstream = self
            .llc_muxes
            .get_mut(&id)
            .expect("the association just dialled");
        upstream.mux.local_open(circuit)
    }

    /// Dial the guest of `selection` from its proxy (the source CP's managed
    /// MAC), presenting that CP. Its XID3 must show the verified guest CP.
    fn dial_guest(
        &mut self,
        connected: &AutoWsHub,
        selection: &crate::auto_llc_ws::IncomingLlcSelection,
    ) -> io::Result<u64> {
        let index = self
            .config
            .llc
            .iter()
            .position(|peer| peer.id == selection.attachment.0)
            .ok_or_else(|| {
                io::Error::new(io::ErrorKind::NotFound, "selected LLC attachment is absent")
            })?;
        let guest_cp = self
            .bridge
            .observed_cp(&selection.attachment)
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "LLC guest CP is unknown"))?;
        let guest_cp =
            QualifiedName::new(&guest_cp.netid, &guest_cp.name).map_err(io::Error::other)?;
        let presented_cp = connected
            .managed_cp_for_mac(&selection.proxy_mac)
            .ok_or_else(|| {
                io::Error::new(io::ErrorKind::NotFound, "proxy MAC has no managed CP")
            })?;
        let presented_cp = QualifiedName::new(&presented_cp.netid, &presented_cp.name)
            .map_err(io::Error::other)?;
        let id = self
            .next_id
            .checked_add(1)
            .ok_or_else(|| io::Error::other("automatic session ID exhausted"))?;
        let listener = &mut self.listeners[index];
        listener.allow_native_proxy_mac(selection.proxy_mac)?;
        if !listener.reserve(selection.proxy_mac)? {
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "the guest is already using this proxy MAC",
            ));
        }
        let mux = (|| {
            let local_xid =
                LlcTargetIdentity::new(Some(&presented_cp), &selection.attachment.0)?.xid()?;
            let endpoint = crate::endpoint::Endpoint::open(
                &selection.interface,
                selection.guest_mac,
                selection.proxy_mac,
            )?;
            LlcSessionMux::dial(
                MuxConfig {
                    id: selection.attachment.0.clone(),
                    presented_cp: presented_cp.clone(),
                    guest_cp: Some(guest_cp.clone()),
                    default_target_lu: None,
                    debug_delay: None,
                    // Unused when dialling: the XID3 role decides who sends SABME.
                    active_contact: false,
                },
                endpoint,
                local_xid,
            )
        })();
        let mux = match mux {
            Ok(mux) => mux,
            Err(error) => {
                self.listeners[index].release(selection.proxy_mac);
                return Err(error);
            }
        };
        tracing::info!(session = id, attachment = %selection.attachment.0, guest_cp = %guest_cp,
            presented_cp = %presented_cp,
            proxy_mac = %crate::endpoint::format_mac(selection.proxy_mac),
            "dialling idle LLC guest for a concentrator session");
        self.llc_muxes.insert(
            id,
            UpstreamLlcMux {
                attachment: selection.attachment.clone(),
                listener: index,
                proxy_mac: selection.proxy_mac,
                guest_cp,
                target_cp: presented_cp,
                mux,
                establish_by: Instant::now() + LLC_MUX_ESTABLISHMENT,
                proved: false,
            },
        );
        self.next_id = id;
        Ok(id)
    }

    pub(crate) fn on_hub_lost(&mut self) -> io::Result<()> {
        // Registrations belong to CP-CP sessions on the lost connection.
        self.registered_key = (Vec::new(), 0);
        self.apply_registered(RegisteredLus::new())?;
        // AnyNet guests keep their listener; their relayed sessions end.
        for gateway in &mut self.gateways {
            gateway.set_relay_destinations(HashSet::new());
            gateway.close_relay_circuits();
        }
        let mut changed = HashSet::new();
        // The guest keeps its LLC association and proofs; only the session
        // circuits are gone (bound guest sessions get a cleanup UNBIND).
        for (id, upstream) in &mut self.llc_muxes {
            if let Err(error) = upstream.mux.close_circuits() {
                tracing::warn!(session = *id, error = %error,
                    "LLC session circuits could not close after concentrator loss");
            }
        }
        // Local LLC discovery belongs to the live carrier. Losing the
        // concentrator does not invalidate XID3 or its verified CP/LU proof.
        for (id, mut active) in self.active_llc_upstream.drain() {
            if active.bridge.can_return_idle() {
                match active.bridge.into_idle_source() {
                    Ok(source) => {
                        self.pending_llc_upstream.insert(
                            id,
                            PendingUpstreamLlc {
                                target_cp: source.target_cp().clone(),
                                source: Some(source),
                                attachment: active.attachment,
                                listener: active.listener,
                                proxy_mac: active.proxy_mac,
                                reject_pending: false,
                                local_mptn: None,
                                local_ee: None,
                            },
                        );
                        continue;
                    }
                    Err(error) => tracing::warn!(session = id, error = %error,
                        "LLC user circuit could not return to idle after concentrator loss"),
                }
            } else {
                let _ = active.bridge.close();
            }
            self.listeners[active.listener].release(active.proxy_mac);
            if self
                .proofs
                .withdraw(&active.attachment, &association("llc_upstream", id))
            {
                changed.insert(active.attachment);
            }
        }
        for (id, mut circuit) in self.llc_ws_sessions.drain() {
            let attachment = PortId::new(circuit.bridge.attachment_id());
            if let Some(carrier_id) = circuit.carrier_id {
                let target_cp = circuit.carrier_target_cp.take().unwrap();
                match circuit.bridge.into_live_adjacency() {
                    Ok(native) => {
                        self.pending_llc_upstream.insert(
                            carrier_id,
                            PendingUpstreamLlc {
                                attachment,
                                listener: circuit.listener,
                                proxy_mac: circuit.proxy_mac,
                                target_cp: target_cp.clone(),
                                source: Some(LocalLlcIngress::from_verified_port(
                                    native, target_cp,
                                )),
                                reject_pending: false,
                                local_mptn: None,
                                local_ee: None,
                            },
                        );
                        continue;
                    }
                    Err(error) => {
                        tracing::warn!(carrier = carrier_id, error = %error,
                            "concentrator loss closed a leased LLC2 association");
                        if self
                            .proofs
                            .withdraw(&attachment, &association("llc_upstream", carrier_id))
                        {
                            changed.insert(attachment.clone());
                        }
                    }
                }
            } else {
                let _ = circuit.bridge.close();
            }
            if self
                .proofs
                .withdraw(&attachment, &association("session_v1", id))
            {
                changed.insert(attachment);
            }
            self.listeners[circuit.listener].release(circuit.proxy_mac);
        }
        changed.extend(retire_upstream_pairs(
            &mut self.fabric,
            &mut self.sessions,
            &mut self.listeners,
            &mut self.proofs,
            self.config,
        )?);
        if reconcile_proofs(&self.proofs, &mut self.bridge, changed.into_iter())? {
            refresh_local_addresses(&mut self.fabric, &self.bridge, self.config, &self.proxies)?;
        }
        if let Some(remote) = self.config.remote.first() {
            self.fabric
                .directory_mut()
                .withdraw(&PortId::new(&remote.id))?;
        }
        for mac in self.remote_macs.drain() {
            for listener in &mut self.listeners {
                listener.withdraw_proxy_mac(mac);
            }
        }
        Ok(())
    }

    /// Whether `cp` is the guest of an active EE link. Its records exist
    /// only while the link is active: the link's LDLC TEST liveness (every
    /// 10 seconds) deactivates it and withdraws them when the guest stops
    /// answering.
    pub(crate) fn ee_link_active(&self, cp: &wire::SnaName) -> bool {
        let key = RouteKey::ControlPoint(QualifiedName {
            netid: cp.netid.clone(),
            name: cp.name.clone(),
        });
        self.ee_snapshots
            .values()
            .flatten()
            .any(|record| record.key == key)
    }

    /// Start the probe of the node behind one of this router's CP routes:
    /// answer at once when a link to it is up, otherwise send it an LLC
    /// TEST command; `poll_probes` reports the answer.
    pub(crate) fn start_probe(
        &mut self,
        hub: &mut AutoWsHub,
        probe: wire::NodeProbe,
    ) -> io::Result<()> {
        let cp = probe
            .target
            .as_ref()
            .and_then(|target| hub.local_route(target))
            .and_then(|route| match &route.resource {
                Some(wire::route_export::Resource::ControlPoint(cp)) => Some(cp.clone()),
                _ => None,
            });
        if cp.as_ref().is_some_and(|cp| self.ee_link_active(cp)) {
            return hub.send_probe_result(probe.probe_id, wire::NodeReachability::LinkActive, None);
        }
        let attachment = cp.as_ref().and_then(|cp| self.bridge.select_cp(cp).ok());
        let Some(attachment) = attachment else {
            return hub.send_probe_result(
                probe.probe_id,
                wire::NodeReachability::Unspecified,
                None,
            );
        };
        if self
            .llc_muxes
            .values()
            .any(|upstream| upstream.attachment == attachment && upstream.mux.link_up())
        {
            return hub.send_probe_result(probe.probe_id, wire::NodeReachability::LinkActive, None);
        }
        let listener = self
            .config
            .llc
            .iter()
            .position(|peer| peer.id == attachment.0);
        // The attachment's own proxy MAC stands for it toward other guests,
        // so the guest never links to it: a TEST from it disturbs nothing.
        let proxy_mac = self.proxies.get(&attachment.0);
        let (Some(listener), Some(proxy_mac)) = (listener, proxy_mac) else {
            return hub.send_probe_result(
                probe.probe_id,
                wire::NodeReachability::Unspecified,
                None,
            );
        };
        if self.node_probes.iter().any(|p| p.listener == listener) {
            // One TEST at a time per guest: the answer cannot be told apart.
            return hub.send_probe_result(
                probe.probe_id,
                wire::NodeReachability::Unspecified,
                None,
            );
        }
        if let Err(error) = self.listeners[listener].send_test(proxy_mac) {
            tracing::warn!(attachment = %attachment.0, error = %error, "LLC TEST probe not sent");
            return hub.send_probe_result(
                probe.probe_id,
                wire::NodeReachability::Unspecified,
                None,
            );
        }
        let now = Instant::now();
        self.node_probes.push(NodeProbeState {
            probe_id: probe.probe_id,
            listener,
            proxy_mac,
            started: now,
            last_sent: now,
            sends: 1,
        });
        Ok(())
    }

    /// Report answered and timed-out probes, and resend TEST to silent
    /// guests. Without a concentrator connection the probes are dropped.
    pub(crate) fn poll_probes(&mut self, mut hub: Option<&mut AutoWsHub>) -> io::Result<()> {
        let now = Instant::now();
        let mut index = 0;
        while index < self.node_probes.len() {
            let probe = &mut self.node_probes[index];
            let listener = &mut self.listeners[probe.listener];
            let outcome = if let Some(rtt) = listener.test_answer(probe.proxy_mac) {
                Some((wire::NodeReachability::Answered, Some(rtt)))
            } else if now.duration_since(probe.started) >= NODE_PROBE_TIMEOUT {
                Some((wire::NodeReachability::NoAnswer, None))
            } else {
                if probe.sends < NODE_PROBE_SENDS
                    && now.duration_since(probe.last_sent) >= NODE_PROBE_RETRY
                {
                    probe.sends += 1;
                    probe.last_sent = now;
                    if let Err(error) = listener.send_test(probe.proxy_mac) {
                        tracing::warn!(error = %error, "LLC TEST probe not resent");
                    }
                }
                None
            };
            let Some((reachability, rtt)) = outcome else {
                index += 1;
                continue;
            };
            let probe = self.node_probes.swap_remove(index);
            self.listeners[probe.listener].end_test(probe.proxy_mac);
            if let Some(hub) = hub.as_deref_mut() {
                hub.send_probe_result(probe.probe_id, reachability, rtt)?;
            }
        }
        Ok(())
    }

    pub(crate) fn poll_local(&mut self, mut hub: Option<&mut AutoWsHub>) -> io::Result<LocalPoll> {
        if let Some(connected) = hub.as_deref_mut() {
            while let Some(probe) = connected.poll_probe() {
                self.start_probe(connected, probe)?;
            }
        }
        self.poll_probes(hub.as_deref_mut())?;
        let Self {
            config,
            proxies,
            fabric,
            bridge,
            proofs,
            listeners,
            gateways,
            mptn_exports,
            mptn_owner,
            learned_mptn_lus,
            local_dispatch,
            sessions,
            mptn_local_sessions,
            mptn_local_llc_sessions,
            llc_local_mptn_sessions,
            llc_ws_sessions,
            pending_llc_upstream,
            leased_llc,
            active_llc_upstream,
            llc_muxes,
            unhandled_llc,
            ee_llc_targets,
            ee_llc_handoffs,
            unhandled_mptn,
            pending_mptn,
            mptn_management,
            mptn_discovery,
            on_demand,
            next_expiry_check,
            stopping,
            ..
        } = self;
        let stopping = *stopping;
        let mut next_id = self.next_id;
        let mut next_mptn_ws_id = self.next_mptn_ws_id;
        let mut pending_local_mptn = Vec::new();
        let mut changed_proofs = HashSet::<PortId>::new();
        let mut exports_changed = false;
        for id in active_llc_upstream.keys().copied().collect::<Vec<_>>() {
            let retired = match active_llc_upstream.get_mut(&id).unwrap().bridge.pump() {
                Ok(true) => false,
                Ok(false) => true,
                Err(error) => {
                    tracing::warn!(session = id, error = %error,
                        "automatic LLC to concentrator SessionV1 circuit failed");
                    true
                }
            };
            if retired {
                let mut active = active_llc_upstream.remove(&id).unwrap();
                if active.bridge.can_return_idle() {
                    match active.bridge.into_idle_source() {
                        Ok(source) => {
                            tracing::info!(session = id, attachment = %active.attachment.0,
                                "LLC user circuit ended; verified adjacency remains available");
                            pending_llc_upstream.insert(
                                id,
                                PendingUpstreamLlc {
                                    attachment: active.attachment,
                                    listener: active.listener,
                                    proxy_mac: active.proxy_mac,
                                    target_cp: source.target_cp().clone(),
                                    source: Some(source),
                                    reject_pending: false,
                                    local_mptn: None,
                                    local_ee: None,
                                },
                            );
                            continue;
                        }
                        Err(error) => tracing::warn!(session = id, error = %error,
                            "LLC user circuit could not return to the live adjacency"),
                    }
                } else {
                    let _ = active.bridge.close();
                }
                listeners[active.listener].release(active.proxy_mac);
                if proofs.withdraw(&active.attachment, &association("llc_upstream", id)) {
                    changed_proofs.insert(active.attachment);
                }
            }
        }
        for id in llc_local_mptn_sessions.keys().copied().collect::<Vec<_>>() {
            let (retired, failed) = match llc_local_mptn_sessions.get_mut(&id).unwrap().pump() {
                Ok(true) => (false, false),
                Ok(false) => (true, false),
                Err(error) => {
                    tracing::warn!(carrier = id, error = %error,
                        "local LLC to TCP62 SessionEvent bridge failed");
                    (true, true)
                }
            };
            if retired {
                let mut session = llc_local_mptn_sessions.remove(&id).unwrap();
                let gateway_id = session.gateway_id().to_owned();
                let mut carrier = leased_llc
                    .remove(&id)
                    .expect("local LLC session owns its carrier lease");
                let returned = if failed {
                    let _ = session.close();
                    Err(io::Error::other("local LLC to TCP62 session failed"))
                } else {
                    session.into_idle_source()
                };
                match returned {
                    Ok(source) => {
                        carrier.source = Some(source);
                        pending_llc_upstream.insert(id, carrier);
                        tracing::info!(carrier = id, gateway = %gateway_id,
                            "local LLC2 dialout association returned to discovery");
                    }
                    Err(error) => {
                        tracing::warn!(carrier = id, error = %error,
                            "local LLC2 dialout association could not return to discovery");
                        listeners[carrier.listener].release(carrier.proxy_mac);
                        if proofs.withdraw(&carrier.attachment, &association("llc_upstream", id)) {
                            changed_proofs.insert(carrier.attachment);
                        }
                    }
                }
                if let Some(gateway) = gateways
                    .iter_mut()
                    .find(|gateway| gateway.id() == gateway_id)
                {
                    gateway.release_udp();
                }
            }
        }
        for id in pending_llc_upstream.keys().copied().collect::<Vec<_>>() {
            let mut pending = pending_llc_upstream.remove(&id).unwrap();
            // A dialout LLC association is carrier discovery, not a pending
            // user circuit. A guest may stay connected without issuing BIND
            // while a remote peer prepares to route toward its advertised LU.
            // The native adapter reports link loss through Closed or an error.
            let update = if pending.reject_pending {
                let source = pending.source.as_mut().unwrap();
                match source
                    .poll_carrier_control()
                    .and_then(|()| source.reject_user_bind())
                {
                    Ok(queued) => {
                        if queued {
                            pending.reject_pending = false;
                            tracing::info!(session = id, attachment = %pending.attachment.0,
                                "native user BIND refused; verified LLC adjacency retained");
                        }
                        pending_llc_upstream.insert(id, pending);
                        continue;
                    }
                    Err(error) => Err(error),
                }
            } else {
                pending.source.as_mut().unwrap().poll()
            };
            let ready = matches!(
                update,
                Ok(Some(SourceUpdate::Event(
                    router_core::session::SessionEvent::BindRequest(_)
                )))
            );
            if matches!(update, Ok(None)) {
                pending_llc_upstream.insert(id, pending);
                continue;
            }
            if ready && stopping {
                // A guest BIND while the router stops gets a negative
                // response; the adjacency stays until the DISC.
                tracing::info!(session = id, attachment = %pending.attachment.0,
                    "LLC guest BIND refused: the router is stopping");
                pending.reject_pending = true;
                pending_llc_upstream.insert(id, pending);
                continue;
            }
            if let Some(local_ee_id) = pending.local_ee.clone() {
                let result = (|| -> io::Result<ReadyLocalLlc> {
                    let identity = match update.as_ref() {
                        Ok(Some(SourceUpdate::Event(
                            router_core::session::SessionEvent::BindRequest(_),
                        ))) => pending
                            .source
                            .as_ref()
                            .and_then(LocalLlcIngress::identity)
                            .cloned()
                            .ok_or_else(|| io::Error::other("EE LLC BIND lacks LU identity"))?,
                        Ok(_) => {
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "EE LLC parked carrier closed without a new user BIND",
                            ))
                        }
                        Err(error) => return Err(io::Error::new(error.kind(), error.to_string())),
                    };
                    if identity.target_cp.as_ref() != Some(&pending.target_cp) {
                        return Err(io::Error::new(
                            io::ErrorKind::PermissionDenied,
                            "EE LLC BIND target CP differs from proxy owner",
                        ));
                    }
                    let source_cp = identity.source_cp.as_ref().ok_or_else(|| {
                        io::Error::new(io::ErrorKind::PermissionDenied, "EE LLC source CP absent")
                    })?;
                    if proofs
                        .snapshot(&pending.attachment)
                        .as_ref()
                        .is_some_and(|snapshot| &snapshot.cp != source_cp)
                    {
                        return Err(io::Error::new(
                            io::ErrorKind::PermissionDenied,
                            "EE LLC source CP differs from XID3 proof",
                        ));
                    }
                    let selected = fabric
                        .directory()
                        .resolve_lu(&pending.attachment, &identity.target_lu)?;
                    if selected.0 != local_ee_id {
                        return Err(io::Error::new(
                            io::ErrorKind::NotFound,
                            "EE LLC BIND target LU selected another attachment",
                        ));
                    }
                    if ee_llc_handoffs.len() >= MAX_PENDING_HANDOFFS {
                        return Err(io::Error::new(
                            io::ErrorKind::WouldBlock,
                            "EE LLC handoff queue full",
                        ));
                    }
                    Ok(ReadyLocalLlc {
                        ingress_id: pending.attachment.0.clone(),
                        target_ee_id: local_ee_id.clone(),
                        proxy_mac: pending.proxy_mac,
                        identity,
                        source: Box::new(pending.source.take().unwrap()),
                    })
                })();
                match result {
                    Ok(ready) => {
                        leased_llc.insert(id, pending);
                        ee_llc_handoffs.push(ready);
                        if reconcile_proofs(proofs, bridge, changed_proofs.drain())? {
                            refresh_local_addresses(fabric, bridge, config, proxies)?;
                            exports_changed = true;
                        }
                        tracing::info!(carrier = id, ee = %local_ee_id,
                            "verified LLC user BIND handed to EE adapter");
                    }
                    Err(error) => {
                        tracing::warn!(carrier = id, ee = %local_ee_id, error = %error,
                            "EE LLC parked carrier offer ended");
                        if ready
                            && matches!(
                                error.kind(),
                                io::ErrorKind::NotFound | io::ErrorKind::WouldBlock
                            )
                        {
                            pending.reject_pending = true;
                            pending_llc_upstream.insert(id, pending);
                        } else {
                            if let Some(source) = pending.source.as_mut() {
                                let _ = source.close();
                            }
                            listeners[pending.listener].release(pending.proxy_mac);
                            if proofs
                                .withdraw(&pending.attachment, &association("llc_upstream", id))
                            {
                                changed_proofs.insert(pending.attachment);
                            }
                        }
                    }
                }
                continue;
            }
            if let Some(local_gateway_id) = pending.local_mptn.clone() {
                let mut udp_leased = false;
                let result = (|| -> io::Result<LlcLocalMptnSession> {
                    let bind = match update.as_ref() {
                        Ok(Some(SourceUpdate::Event(
                            router_core::session::SessionEvent::BindRequest(bind),
                        ))) => bind,
                        Ok(_) => {
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "local LLC carrier closed before user BIND",
                            ))
                        }
                        Err(error) => return Err(io::Error::new(error.kind(), error.to_string())),
                    };
                    let identity =
                        pending.source.as_ref().unwrap().identity().ok_or_else(|| {
                            io::Error::new(
                                io::ErrorKind::InvalidData,
                                "local LLC user BIND has no verified LU identity",
                            )
                        })?;
                    if identity.target_cp.as_ref() != Some(&pending.target_cp) {
                        return Err(io::Error::new(
                            io::ErrorKind::PermissionDenied,
                            "local LLC BIND names a different router CP",
                        ));
                    }
                    let source_cp = identity
                        .source_cp
                        .as_ref()
                        .ok_or_else(|| {
                            io::Error::new(
                                io::ErrorKind::PermissionDenied,
                                "local LLC source CP is unverified",
                            )
                        })?
                        .clone();
                    if proofs
                        .snapshot(&pending.attachment)
                        .as_ref()
                        .is_some_and(|snapshot| snapshot.cp != source_cp)
                    {
                        return Err(io::Error::new(
                            io::ErrorKind::PermissionDenied,
                            "local LLC source CP differs from live XID3 proof",
                        ));
                    }
                    let corrected = local_llc_to_mptn_identity(
                        fabric,
                        learned_mptn_lus,
                        &pending.attachment,
                        &local_gateway_id,
                        identity,
                    )?;
                    let gateway = gateways
                        .iter_mut()
                        .find(|gateway| gateway.id() == local_gateway_id)
                        .ok_or_else(|| {
                            io::Error::new(
                                io::ErrorKind::NotFound,
                                "local TCP62 gateway disappeared",
                            )
                        })?;
                    let udp = gateway.lease_udp()?;
                    udp_leased = true;
                    let target = crate::hpr_local_mptn::HprToMptnSession::new(
                        gateway.outbound_endpoint(),
                        udp,
                        &corrected,
                        bind,
                        Duration::from_secs(600),
                    )?;
                    proofs.observe_cp(
                        &pending.attachment,
                        association("llc_upstream", id),
                        &source_cp.to_string(),
                    )?;
                    proofs.observe_lu62(
                        &pending.attachment,
                        &association("llc_upstream", id),
                        &identity.source_lu.to_string(),
                    )?;
                    changed_proofs.insert(pending.attachment.clone());
                    Ok(LlcLocalMptnSession::new(
                        pending.source.take().unwrap(),
                        target,
                        local_gateway_id.clone(),
                        id,
                    ))
                })();
                match result {
                    Ok(session) => {
                        tracing::info!(carrier = id, ingress = %pending.attachment.0,
                            gateway = %local_gateway_id,
                            "local LLC to TCP62 SessionEvent bridge installed");
                        leased_llc.insert(id, pending);
                        llc_local_mptn_sessions.insert(id, session);
                        if reconcile_proofs(proofs, bridge, changed_proofs.drain())? {
                            refresh_local_addresses(fabric, bridge, config, proxies)?;
                            exports_changed = true;
                        }
                    }
                    Err(error) => {
                        if udp_leased {
                            if let Some(gateway) = gateways
                                .iter_mut()
                                .find(|gateway| gateway.id() == local_gateway_id)
                            {
                                gateway.release_udp();
                            }
                        }
                        if matches!(
                            error.kind(),
                            io::ErrorKind::NotFound | io::ErrorKind::WouldBlock
                        ) {
                            pending.reject_pending = true;
                            pending_llc_upstream.insert(id, pending);
                        } else {
                            if let Some(source) = pending.source.as_mut() {
                                let _ = source.close();
                            }
                            listeners[pending.listener].release(pending.proxy_mac);
                            if proofs
                                .withdraw(&pending.attachment, &association("llc_upstream", id))
                            {
                                changed_proofs.insert(pending.attachment);
                            }
                        }
                        tracing::warn!(carrier = id, gateway = %local_gateway_id,
                            error = %error, "local LLC to TCP62 user BIND rejected");
                    }
                }
                continue;
            }
            let result = if ready {
                (|| -> io::Result<LlcSourceWs> {
                    let identity =
                        pending.source.as_ref().unwrap().identity().ok_or_else(|| {
                            io::Error::new(
                                io::ErrorKind::InvalidData,
                                "LLC BIND has no verified session identity",
                            )
                        })?;
                    if identity.target_cp.as_ref() != Some(&pending.target_cp) {
                        return Err(io::Error::new(
                            io::ErrorKind::PermissionDenied,
                            "LLC BIND target CP differs from managed MAC owner",
                        ));
                    }
                    let source_cp = identity.source_cp.as_ref().ok_or_else(|| {
                        io::Error::new(
                            io::ErrorKind::PermissionDenied,
                            "LLC BIND source CP is unverified",
                        )
                    })?;
                    if proofs
                        .snapshot(&pending.attachment)
                        .as_ref()
                        .map(|proof| &proof.cp)
                        != Some(source_cp)
                    {
                        return Err(io::Error::new(
                            io::ErrorKind::PermissionDenied,
                            "LLC BIND source CP differs from live XID3 proof",
                        ));
                    }
                    let connected = hub.as_deref_mut().ok_or_else(|| {
                        io::Error::new(
                            io::ErrorKind::NotConnected,
                            "concentrator disconnected before LLC BIND",
                        )
                    })?;
                    let target_lu = wire_name(&identity.target_lu);
                    let source_lu = wire_name(&identity.source_lu);
                    let (target_ref, target_cp) =
                        connected.resolve_lu(&target_lu)?.ok_or_else(|| {
                            io::Error::new(
                                io::ErrorKind::NotFound,
                                "LLC BIND target LU is not advertised",
                            )
                        })?;
                    if target_cp.as_ref() != Some(&wire_name(&pending.target_cp)) {
                        return Err(io::Error::new(
                            io::ErrorKind::PermissionDenied,
                            "LLC BIND target LU has a different hosting CP",
                        ));
                    }
                    let target_route = connected.remote_route(&target_ref).ok_or_else(|| {
                        io::Error::new(io::ErrorKind::NotFound, "LLC BIND target LU route changed")
                    })?;
                    require_session_v1_target(&target_route)?;
                    proofs.observe_lu62(
                        &pending.attachment,
                        &association("llc_upstream", id),
                        &identity.source_lu.to_string(),
                    )?;
                    if reconcile_proofs(
                        proofs,
                        bridge,
                        std::iter::once(pending.attachment.clone()),
                    )? {
                        refresh_local_addresses(fabric, bridge, config, proxies)?;
                        exports_changed = true;
                    }
                    let (cps, lus) =
                        publication_records(fabric.directory(), connected.allowed_netid());
                    connected.publish_local(&cps, &lus)?;
                    let ws = connected
                        .open_session_lu(&target_lu, &source_lu)?
                        .ok_or_else(|| {
                            io::Error::new(
                                io::ErrorKind::NotFound,
                                "published LLC source LU or remote target route is unavailable",
                            )
                        })?;
                    Ok(LlcSourceWs::new(
                        pending.source.take().unwrap(),
                        ws,
                        pending.attachment.0.clone(),
                        id,
                    ))
                })()
            } else {
                Err(match update {
                    Err(error) => error,
                    Ok(_) => io::Error::new(
                        io::ErrorKind::InvalidData,
                        "LLC association closed or sent data before user BIND",
                    ),
                })
            };
            match result {
                Ok(bridge) => {
                    tracing::info!(session = id, attachment = %pending.attachment.0,
                        "automatic LLC SessionV1 bridge installed");
                    active_llc_upstream.insert(
                        id,
                        ActiveUpstreamLlc {
                            attachment: pending.attachment,
                            listener: pending.listener,
                            proxy_mac: pending.proxy_mac,
                            bridge,
                        },
                    );
                }
                Err(error) => {
                    tracing::warn!(session = id, attachment = %pending.attachment.0,
                        error = %error, "automatic LLC upstream BIND rejected");
                    if ready
                        && matches!(
                            error.kind(),
                            io::ErrorKind::NotConnected | io::ErrorKind::NotFound
                        )
                    {
                        match pending.source.as_mut().unwrap().reject_user_bind() {
                            Ok(true) => {
                                tracing::info!(session = id, attachment = %pending.attachment.0,
                                    "remote LU unavailable; LLC adjacency remains available");
                                pending_llc_upstream.insert(id, pending);
                                continue;
                            }
                            Ok(false) => {
                                pending.reject_pending = true;
                                pending_llc_upstream.insert(id, pending);
                                continue;
                            }
                            Err(reject_error) => tracing::warn!(session = id,
                                error = %reject_error, "native user BIND could not be rejected"),
                        }
                    }
                    let _ = pending.source.as_mut().unwrap().close();
                    listeners[pending.listener].release(pending.proxy_mac);
                    if proofs.withdraw(&pending.attachment, &association("llc_upstream", id)) {
                        changed_proofs.insert(pending.attachment);
                    }
                }
            }
        }
        for id in mptn_local_sessions.keys().copied().collect::<Vec<_>>() {
            let retired = match mptn_local_sessions.get_mut(&id).unwrap().pump() {
                Ok(true) => false,
                Ok(false) => true,
                Err(error) => {
                    tracing::warn!(session = id, error = %error,
                        "automatic local TCP62 to TCP62 circuit failed");
                    true
                }
            };
            if retired {
                let mut circuit = mptn_local_sessions.remove(&id).unwrap();
                let (source_id, target_id) = circuit.gateways();
                let (source_id, target_id) = (source_id.to_owned(), target_id.to_owned());
                let _ = circuit.close();
                for gateway in gateways.iter_mut() {
                    if gateway.id() == source_id || gateway.id() == target_id {
                        gateway.release_udp();
                    }
                }
            }
        }
        for id in mptn_local_llc_sessions.keys().copied().collect::<Vec<_>>() {
            let (retired, failed) = match mptn_local_llc_sessions.get_mut(&id).unwrap().pump() {
                Ok(true) => (false, false),
                Ok(false) => (true, false),
                Err(error) => {
                    tracing::warn!(session = id, error = %error,
                        "automatic local TCP62 to LLC circuit failed");
                    (true, true)
                }
            };
            if let Some(lu) = mptn_local_llc_sessions
                .get_mut(&id)
                .unwrap()
                .take_verified_target_lu()
            {
                let carrier_id = mptn_local_llc_sessions.get(&id).unwrap().carrier_id();
                let attachment = &leased_llc
                    .get(&carrier_id)
                    .expect("local MPTN circuit owns its LLC carrier lease")
                    .attachment;
                proofs.observe_lu62(
                    attachment,
                    &association("llc_upstream", carrier_id),
                    &lu.to_string(),
                )?;
                changed_proofs.insert(attachment.clone());
                tracing::info!(session = id, carrier = carrier_id,
                    attachment = %attachment.0, target_lu = %lu,
                    "local LLC target LU verified by positive user BIND");
            }
            if retired {
                let mut circuit = mptn_local_llc_sessions.remove(&id).unwrap();
                let gateway_id = circuit.gateway_id().to_owned();
                let carrier_id = circuit.carrier_id();
                let carrier = leased_llc
                    .remove(&carrier_id)
                    .expect("local MPTN circuit owns its LLC carrier lease");
                let attachment = carrier.attachment.clone();
                let adjacency = if failed {
                    let _ = circuit.close();
                    Err(io::Error::other("local TCP62 to LLC circuit failed"))
                } else {
                    circuit.into_live_adjacency()
                };
                match adjacency {
                    Ok(native) => {
                        let mut carrier = carrier;
                        carrier.source = Some(LocalLlcIngress::from_verified_port(
                            native,
                            carrier.target_cp.clone(),
                        ));
                        pending_llc_upstream.insert(carrier_id, carrier);
                        tracing::info!(session = id, carrier = carrier_id,
                            attachment = %attachment.0,
                            "local TCP62 user session ended; verified LLC2 adjacency returned to discovery");
                    }
                    Err(error) => {
                        tracing::warn!(session = id, carrier = carrier_id,
                            error = %error, "local TCP62 session could not return LLC2 adjacency");
                        listeners[carrier.listener].release(carrier.proxy_mac);
                        if proofs.withdraw(&attachment, &association("llc_upstream", carrier_id)) {
                            changed_proofs.insert(attachment);
                        }
                    }
                }
                if let Some(gateway) = gateways
                    .iter_mut()
                    .find(|gateway| gateway.id() == gateway_id)
                {
                    gateway.release_udp();
                }
            }
        }
        for id in llc_ws_sessions.keys().copied().collect::<Vec<_>>() {
            let circuit = llc_ws_sessions.get_mut(&id).unwrap();
            let result = circuit.bridge.pump();
            if result.is_ok() && !circuit.verified_logged {
                if let Some(cp) = circuit.bridge.verified_target_cp() {
                    let attachment = PortId::new(circuit.bridge.attachment_id());
                    proofs.observe_cp(
                        &attachment,
                        association("session_v1", id),
                        &format!("{}.{}", cp.netid, cp.name),
                    )?;
                    changed_proofs.insert(attachment);
                    tracing::info!(session = id, attachment = circuit.bridge.attachment_id(),
                        target_cp = %cp, "automatic LLC SessionV1 target verified by XID");
                    circuit.verified_logged = true;
                }
            }
            let retired = match result {
                Ok(true) => false,
                Ok(false) => true,
                Err(error) => {
                    tracing::warn!(session = id, error = %error,
                        "automatic LLC SessionV1 circuit failed");
                    true
                }
            };
            if retired {
                let mut circuit = llc_ws_sessions.remove(&id).unwrap();
                let attachment = PortId::new(circuit.bridge.attachment_id());
                if let Some(carrier_id) = circuit.carrier_id {
                    let target_cp = circuit.carrier_target_cp.take().unwrap();
                    match circuit.bridge.into_live_adjacency() {
                        Ok(native) => {
                            pending_llc_upstream.insert(
                                carrier_id,
                                PendingUpstreamLlc {
                                    attachment: attachment.clone(),
                                    listener: circuit.listener,
                                    proxy_mac: circuit.proxy_mac,
                                    target_cp: target_cp.clone(),
                                    source: Some(LocalLlcIngress::from_verified_port(
                                        native, target_cp,
                                    )),
                                    reject_pending: false,
                                    local_mptn: None,
                                    local_ee: None,
                                },
                            );
                            tracing::info!(session = id, carrier = carrier_id,
                                attachment = %attachment.0,
                                "SessionV1 closed; LLC2 adjacency returned to discovery");
                            continue;
                        }
                        Err(error) => {
                            tracing::warn!(session = id, carrier = carrier_id, error = %error,
                                "SessionV1 could not return the live LLC2 adjacency");
                            if proofs
                                .withdraw(&attachment, &association("llc_upstream", carrier_id))
                            {
                                changed_proofs.insert(attachment.clone());
                            }
                        }
                    }
                } else {
                    let _ = circuit.bridge.close();
                }
                if proofs.withdraw(&attachment, &association("session_v1", id)) {
                    changed_proofs.insert(attachment);
                }
                listeners[circuit.listener].release(circuit.proxy_mac);
            }
        }
        let mut hub_lost = false;
        let mut active = match fabric.poll_once() {
            Ok(active) => active,
            Err(error) if hub.is_some() => {
                tracing::warn!(error = %error, "automatic upstream circuit failed; retaining local routes");
                return Ok(LocalPoll {
                    active: true,
                    exports_changed,
                    hub_lost: true,
                });
            }
            Err(error) => return Err(error),
        };
        for id in llc_muxes.keys().copied().collect::<Vec<_>>() {
            let upstream = llc_muxes.get_mut(&id).unwrap();
            let owner = association("llc_upstream", id);
            let attachment = upstream.attachment.clone();
            let guest_cp = upstream.guest_cp.clone();
            let target_cp = upstream.target_cp.clone();
            if !upstream.proved && upstream.mux.link_up() {
                // A dialled guest answered with the expected CP.
                proofs.observe_cp(&attachment, owner.clone(), &guest_cp.to_string())?;
                observe_guest_contact(
                    proofs,
                    on_demand,
                    config,
                    &attachment,
                    &guest_cp.to_string(),
                );
                changed_proofs.insert(attachment.clone());
                upstream.proved = true;
                tracing::info!(session = id, attachment = %attachment.0, guest_cp = %guest_cp,
                    target_cp = %target_cp, "dialled LLC guest link up");
            }
            let mut admit = |connected: &mut AutoWsHub,
                             source: &QualifiedName,
                             target: &QualifiedName|
             -> io::Result<bool> {
                if let Err(error) =
                    admit_llc_guest_session(&guest_cp, &target_cp, connected, source, target)
                {
                    tracing::warn!(session = id, plu = %source, slu = %target, error = %error,
                        "LLC guest BIND not admitted");
                    return Ok(false);
                }
                proofs.observe_lu62_on_link(
                    &attachment,
                    &owner,
                    &guest_cp.to_string(),
                    &source.to_string(),
                )?;
                let lu = source.to_string();
                on_demand.remember(
                    &attachment.0,
                    &guest_cp.to_string(),
                    [lu.clone()],
                    [lu],
                    SystemTime::now(),
                );
                on_demand.apply(proofs, &attachment);
                if reconcile_proofs(proofs, bridge, std::iter::once(attachment.clone()))? {
                    refresh_local_addresses(fabric, bridge, config, proxies)?;
                    exports_changed = true;
                }
                let (cps, lus) = publication_records(fabric.directory(), connected.allowed_netid());
                connected.publish_local(&cps, &lus)?;
                Ok(true)
            };
            if stopping {
                // An association that came up during the stop refuses
                // sessions too; this is a no-op for the others.
                if let Err(error) = upstream.mux.begin_shutdown() {
                    tracing::warn!(session = id, error = %error,
                        "LLC session circuits could not close at shutdown");
                }
            }
            let stepped = upstream.mux.step(hub.as_deref_mut(), &mut admit);
            let retire = match stepped {
                Ok(busy) => {
                    active |= busy;
                    if upstream.mux.link_lost() {
                        tracing::info!(session = id, attachment = %upstream.attachment.0,
                            "LLC association to concentrator CP ended");
                        true
                    } else if upstream.mux.dial_failed() {
                        true
                    } else if !upstream.mux.link_up() && Instant::now() >= upstream.establish_by {
                        tracing::warn!(session = id, attachment = %upstream.attachment.0,
                            "LLC association to concentrator CP not established in time");
                        true
                    } else {
                        false
                    }
                }
                // The concentrator connection failed under the association:
                // the guest keeps its link, and the connection's loss is
                // handled as such (`on_hub_lost`).
                Err(error) if hub.as_deref().is_some_and(AutoWsHub::connection_lost) => {
                    tracing::info!(session = id, attachment = %upstream.attachment.0,
                        error = %error, "concentrator connection lost under the LLC association; link kept");
                    hub_lost = true;
                    false
                }
                Err(error) => {
                    tracing::warn!(session = id, attachment = %upstream.attachment.0,
                        error = %error, "LLC association to concentrator CP failed");
                    true
                }
            };
            if retire {
                let mut upstream = llc_muxes.remove(&id).unwrap();
                let _ = upstream.mux.shutdown();
                listeners[upstream.listener].release(upstream.proxy_mac);
                if upstream.proved {
                    remember_association(proofs, on_demand, &upstream.attachment, &owner);
                }
                if proofs.withdraw(&upstream.attachment, &owner) {
                    changed_proofs.insert(upstream.attachment);
                }
                active = true;
            }
        }
        if Instant::now() >= *next_expiry_check {
            *next_expiry_check = Instant::now() + ON_DEMAND_EXPIRY_CHECK;
            for attachment in on_demand.expire(SystemTime::now()) {
                let attachment = PortId::new(&attachment);
                if proofs.withdraw(&attachment, &remembered_association()) {
                    changed_proofs.insert(attachment);
                }
            }
            // Learned LUs not named by a BIND or sighting for
            // `[learned_lus] expiry_days` leave the proofs and the records.
            changed_proofs.extend(proofs.expire_lus(crate::local_status::now_ms()));
            for attachment in on_demand.expire_lus(SystemTime::now()) {
                let attachment = PortId::new(&attachment);
                on_demand.apply(proofs, &attachment);
                changed_proofs.insert(attachment);
            }
        }
        let closed_sessions = fabric.take_closed_sessions();
        for observation in fabric.take_identity_observations() {
            let Some(session) = sessions.get(&observation.session_id) else {
                continue;
            };
            let attachment = match observation.side {
                SessionSide::Ingress => session.ingress.map(|(index, _)| index),
                SessionSide::Egress => session.egress.map(|(index, _)| index),
            };
            let Some(index) = attachment else { continue };
            let id = PortId::new(&config.llc[index].id);
            let owner = association("fabric", observation.session_id);
            observe_proof(proofs, &id, owner, observation.identity)?;
            changed_proofs.insert(id);
        }
        for closed in closed_sessions {
            if let Some(session) = sessions.remove(&closed) {
                if let Some((ingress, proxy)) = session.ingress {
                    listeners[ingress].release(proxy);
                    let id = PortId::new(&config.llc[ingress].id);
                    if proofs.withdraw(&id, &association("fabric", closed)) {
                        changed_proofs.insert(id);
                    }
                }
                if let Some((egress, proxy)) = session.egress {
                    listeners[egress].release(proxy);
                    let id = PortId::new(&config.llc[egress].id);
                    if proofs.withdraw(&id, &association("fabric", closed)) {
                        changed_proofs.insert(id);
                    }
                }
                if let Some(status) = crate::status() {
                    status.remove_circuit(&format!("auto-{closed}"));
                }
                active = true;
            }
        }
        for completed in local_dispatch.poll_completed() {
            let id = PortId::new(&completed.ingress_id);
            if proofs.withdraw(&id, &association("local_dispatch", completed.id)) {
                changed_proofs.insert(id);
            }
            if let Some(gateway) = gateways
                .iter_mut()
                .find(|gateway| gateway.id() == completed.gateway_id)
            {
                gateway.release_udp();
            }
            if let Some(index) = config
                .llc
                .iter()
                .position(|peer| peer.id == completed.ingress_id)
            {
                listeners[index].release(completed.proxy_mac);
            }
            if let Err(error) = completed.result {
                tracing::warn!(ingress = %completed.ingress_id, gateway = %completed.gateway_id,
                    error = %error, "automatic LLC to TCP62 circuit failed");
            }
            active = true;
        }
        if reconcile_proofs(proofs, bridge, changed_proofs.drain())? {
            refresh_local_addresses(fabric, bridge, config, proxies)?;
            exports_changed = true;
        }
        for ingress in 0..listeners.len() {
            let Some(offer) = listeners[ingress].poll_offer()? else {
                continue;
            };
            active = true;
            let ingress_proxy = offer.proxy_mac;
            let ingress_id = PortId::new(&config.llc[ingress].id);
            let destination = RouteAddress::Mac(ingress_proxy);
            let target = match fabric.resolve(&ingress_id, &destination) {
                Ok(target) => target,
                Err(error)
                    if error.kind() == io::ErrorKind::NotFound
                        && hub.as_ref().is_some_and(|connected| {
                            connected.managed_cp_for_mac(&ingress_proxy).is_some()
                        })
                        && !config.remote.is_empty() =>
                {
                    PortId::new(&config.remote[0].id)
                }
                Err(error) if !config.ee.is_empty() && error.kind() == io::ErrorKind::NotFound => {
                    if let Some((ee_id, target_cp)) = ee_llc_targets.get(&ingress_proxy).cloned() {
                        let offered_cp = offer.peer_cp.clone();
                        let parked = (|| -> io::Result<()> {
                            if pending_llc_upstream.len() >= MAX_PENDING_HANDOFFS {
                                return Err(io::Error::new(
                                    io::ErrorKind::WouldBlock,
                                    "EE LLC carrier queue is full",
                                ));
                            }
                            let offered_cp = offered_cp.as_deref().ok_or_else(|| {
                                io::Error::new(
                                    io::ErrorKind::PermissionDenied,
                                    "EE LLC carrier has no verified XID3 CP",
                                )
                            })?;
                            let id = next_id.checked_add(1).ok_or_else(|| {
                                io::Error::other("automatic LLC carrier IDs exhausted")
                            })?;
                            let source = LocalLlcIngress::from_offer(
                                offer,
                                target_cp.clone(),
                                &ingress_id.0,
                            )?;
                            proofs.observe_cp(
                                &ingress_id,
                                association("llc_upstream", id),
                                offered_cp,
                            )?;
                            pending_llc_upstream.insert(
                                id,
                                PendingUpstreamLlc {
                                    attachment: ingress_id.clone(),
                                    listener: ingress,
                                    proxy_mac: ingress_proxy,
                                    target_cp: target_cp.clone(),
                                    source: Some(source),
                                    reject_pending: false,
                                    local_mptn: None,
                                    local_ee: Some(ee_id.clone()),
                                },
                            );
                            next_id = id;
                            if reconcile_proofs(
                                proofs,
                                bridge,
                                std::iter::once(ingress_id.clone()),
                            )? {
                                refresh_local_addresses(fabric, bridge, config, proxies)?;
                                exports_changed = true;
                            }
                            tracing::info!(carrier = id, attachment = %ingress_id.0,
                                ee = %ee_id, peer_cp = offered_cp,
                                "EE LLC dialout carrier parked with verified CP proof");
                            Ok(())
                        })();
                        if let Err(error) = parked {
                            tracing::warn!(attachment = %ingress_id.0, ee = %ee_id,
                                error = %error, "EE LLC dialout carrier rejected");
                            listeners[ingress].release(ingress_proxy);
                        }
                        continue;
                    }
                    if unhandled_llc.len() < MAX_PENDING_HANDOFFS {
                        unhandled_llc.push((ingress_id.0, offer));
                    } else {
                        tracing::warn!(ingress = %ingress_id.0,
                            "LLC offer handoff queue full; dropping offer");
                        listeners[ingress].release(ingress_proxy);
                    }
                    continue;
                }
                Err(error) => {
                    tracing::warn!(ingress = %ingress_id.0, proxy_mac = %crate::endpoint::format_mac(ingress_proxy), error = %error, "automatic LLC destination unresolved");
                    listeners[ingress].release(ingress_proxy);
                    continue;
                }
            };
            if let Some(gateway) = gateways.iter_mut().find(|gateway| gateway.id() == target.0) {
                let offered_cp = offer.peer_cp.clone();
                if let Some(cp) = &offer.peer_cp {
                    observe_native_llc_peer(&offer, cp);
                }
                let seed = format!("{}:{}", ingress_id.0, gateway.id());
                let target_cp = gateway
                    .configured_local_cp()
                    .and_then(|hint| match hint {
                        Some(cp) => Ok(Some(cp)),
                        None => unique_mptn_hosting_cp(learned_mptn_lus, gateway.id()),
                    })
                    .and_then(|cp| {
                        cp.ok_or_else(|| {
                            io::Error::new(
                                io::ErrorKind::NotFound,
                                "LLC to TCP62 target CP has not been configured or discovered",
                            )
                        })
                    });
                if config.remote.is_empty() {
                    let result = target_cp.and_then(|cp| -> io::Result<u64> {
                        if pending_llc_upstream.len() >= MAX_PENDING_HANDOFFS {
                            return Err(io::Error::new(
                                io::ErrorKind::WouldBlock,
                                "local LLC carrier registry is full",
                            ));
                        }
                        let cp =
                            QualifiedName::new(&cp.netid, &cp.name).map_err(io::Error::other)?;
                        let source = LocalLlcIngress::from_offer(offer, cp.clone(), &ingress_id.0)?;
                        let id = next_id
                            .checked_add(1)
                            .ok_or_else(|| io::Error::other("local LLC carrier ID exhausted"))?;
                        if let Some(peer_cp) = offered_cp.as_deref() {
                            proofs.observe_cp(
                                &ingress_id,
                                association("llc_upstream", id),
                                peer_cp,
                            )?;
                            changed_proofs.insert(ingress_id.clone());
                        }
                        pending_llc_upstream.insert(
                            id,
                            PendingUpstreamLlc {
                                attachment: ingress_id.clone(),
                                listener: ingress,
                                proxy_mac: ingress_proxy,
                                target_cp: cp,
                                source: Some(source),
                                reject_pending: false,
                                local_mptn: Some(gateway.id().to_owned()),
                                local_ee: None,
                            },
                        );
                        next_id = id;
                        tracing::info!(carrier = id, ingress = %ingress_id.0,
                            gateway = gateway.id(),
                            "local LLC dialout association parked for TCP62 routing");
                        Ok(id)
                    });
                    if let Err(error) = result {
                        listeners[ingress].release(ingress_proxy);
                        tracing::warn!(ingress = %ingress_id.0, gateway = gateway.id(),
                            error = %error, "local LLC carrier admission failed");
                    }
                    continue;
                }
                let result = target_cp.and_then(|cp| {
                    local_dispatch.start(
                        &ingress_id.0,
                        offer,
                        gateway,
                        &cp,
                        seed.as_bytes(),
                        Duration::from_secs(600),
                    )
                });
                match result {
                    Ok(worker_id) => {
                        if let Some(cp) = offered_cp {
                            proofs.observe_cp(
                                &ingress_id,
                                association("local_dispatch", worker_id),
                                &cp,
                            )?;
                            changed_proofs.insert(ingress_id.clone());
                        }
                    }
                    Err(error) => {
                        listeners[ingress].release(ingress_proxy);
                        tracing::warn!(ingress = %ingress_id.0, gateway = gateway.id(),
                            error = %error, "automatic LLC to TCP62 session rejected");
                    }
                }
                continue;
            }
            if config
                .remote
                .first()
                .is_some_and(|remote| remote.id == target.0)
            {
                if pending_llc_upstream.len() >= MAX_PENDING_HANDOFFS {
                    tracing::warn!(ingress = %ingress_id.0,
                        pending = pending_llc_upstream.len(),
                        "LLC upstream bootstrap queue full; rejecting offer");
                    listeners[ingress].release(ingress_proxy);
                    continue;
                }
                let result = (|| -> io::Result<()> {
                    let connected = hub.as_deref_mut().ok_or_else(|| {
                        io::Error::new(
                            io::ErrorKind::NotConnected,
                            "concentrator disconnected before LLC circuit admission",
                        )
                    })?;
                    let source_cp = verified_upstream_llc_cp(
                        offer.peer_cp.as_deref(),
                        connected.allowed_netid(),
                    )?;
                    let target_cp =
                        connected
                            .managed_cp_for_mac(&ingress_proxy)
                            .ok_or_else(|| {
                                io::Error::new(
                                    io::ErrorKind::PermissionDenied,
                                    "managed MAC is no longer assigned to this LLC router",
                                )
                            })?;
                    let id = next_id
                        .checked_add(1)
                        .ok_or_else(|| io::Error::other("automatic session ID exhausted"))?;
                    // A CP that accepts only the native profile gets the
                    // guest's link end to end on one native circuit, its XID3
                    // included (docs/websocket-protocol.md, "Native-only
                    // routes"); any other CP gets one SessionV1 circuit per
                    // session.
                    let native_target = connected.native_only_mac_target(&ingress_proxy)?;
                    let owner = if native_target.is_some() {
                        association("fabric", id)
                    } else {
                        association("llc_upstream", id)
                    };
                    let peer_cp = offer.peer_cp.as_deref().expect("validated LLC XID3 CP");
                    proofs.observe_cp(&ingress_id, owner.clone(), peer_cp)?;
                    observe_guest_contact(proofs, on_demand, config, &ingress_id, peer_cp);
                    changed_proofs.insert(ingress_id.clone());
                    let opened = (|| -> io::Result<()> {
                        if reconcile_proofs(proofs, bridge, changed_proofs.drain())? {
                            refresh_local_addresses(fabric, bridge, config, proxies)?;
                            exports_changed = true;
                        }
                        let (cps, lus) =
                            publication_records(fabric.directory(), connected.allowed_netid());
                        connected.publish_local(&cps, &lus)?;
                        let source_ref =
                            connected.local_reference_cp(&source_cp).ok_or_else(|| {
                                io::Error::new(
                                    io::ErrorKind::NotFound,
                                    "verified LLC CP was not published as an unambiguous route",
                                )
                            })?;
                        if let Some((target_ref, native_cp)) = native_target.clone() {
                            let ws = connected.open_ref(
                                target_ref,
                                native_cp.clone(),
                                None,
                                Some(source_ref),
                                source_cp.clone(),
                            )?;
                            fabric.open_pair(
                                id,
                                &ingress_id,
                                &destination,
                                &target,
                                Box::new(offer.open_port()?),
                                Box::new(ws),
                            )?;
                            sessions.insert(
                                id,
                                LlcSession {
                                    ingress: Some((ingress, ingress_proxy)),
                                    egress: None,
                                    upstream: true,
                                },
                            );
                            next_id = id;
                            observe_circuit(id, &ingress_id.0, &target.0);
                            tracing::info!(session = id, attachment = %ingress_id.0,
                                target_cp = %format_args!("{}.{}", native_cp.netid, native_cp.name),
                                "LLC upstream CP verified; native-only target gets the link on one native circuit");
                            return Ok(());
                        }
                        let target_cp = QualifiedName::new(&target_cp.netid, &target_cp.name)
                            .map_err(|_| {
                                io::Error::new(
                                    io::ErrorKind::InvalidData,
                                    "managed MAC has invalid hosting CP",
                                )
                            })?;
                        let guest_cp = QualifiedName::new(&source_cp.netid, &source_cp.name)
                            .map_err(io::Error::other)?;
                        let local_xid =
                            LlcTargetIdentity::new(Some(&target_cp), &ingress_id.0)?.xid()?;
                        let (endpoint, first_events, _) = offer.into_endpoint()?;
                        let mut mux = LlcSessionMux::new(
                            MuxConfig {
                                id: ingress_id.0.clone(),
                                presented_cp: target_cp.clone(),
                                guest_cp: Some(guest_cp.clone()),
                                default_target_lu: None,
                                debug_delay: None,
                                // As the native APPN port did: the guest,
                                // primary after XID3, sends SABME.
                                active_contact: false,
                            },
                            endpoint,
                            local_xid,
                        )?;
                        mux.feed(first_events)?;
                        llc_muxes.insert(
                            id,
                            UpstreamLlcMux {
                                attachment: ingress_id.clone(),
                                listener: ingress,
                                proxy_mac: ingress_proxy,
                                guest_cp,
                                target_cp: target_cp.clone(),
                                mux,
                                establish_by: Instant::now() + LLC_MUX_ESTABLISHMENT,
                                proved: true,
                            },
                        );
                        next_id = id;
                        tracing::info!(session = id, attachment = %ingress_id.0,
                            target_cp = %target_cp,
                            "LLC upstream CP verified; each session on this association gets its own circuit");
                        Ok(())
                    })();
                    if opened.is_err() {
                        proofs.withdraw(&ingress_id, &owner);
                        if reconcile_proofs(proofs, bridge, std::iter::once(ingress_id.clone()))? {
                            refresh_local_addresses(fabric, bridge, config, proxies)?;
                            exports_changed = true;
                        }
                        let (cps, lus) =
                            publication_records(fabric.directory(), connected.allowed_netid());
                        connected.publish_local(&cps, &lus)?;
                    }
                    opened
                })();
                if let Err(error) = result {
                    listeners[ingress].release(ingress_proxy);
                    tracing::warn!(ingress = %ingress_id.0,
                        proxy_mac = %crate::endpoint::format_mac(ingress_proxy),
                        error = %error, "automatic LLC to concentrator circuit rejected");
                }
                continue;
            }
            let Some(egress) = config.llc.iter().position(|peer| peer.id == target.0) else {
                tracing::warn!(ingress = %ingress_id.0, target = %target.0,
                    proxy_mac = %crate::endpoint::format_mac(ingress_proxy),
                    "automatic LLC destination requires a converter that is not active for this session");
                listeners[ingress].release(ingress_proxy);
                continue;
            };
            let egress_proxy = proxies
                .get(&config.llc[ingress].id)
                .expect("ingress local proxy allocated");
            if !listeners[egress].reserve(egress_proxy)? {
                tracing::warn!(ingress = %ingress_id.0, egress = %target.0, "automatic LLC destination busy");
                listeners[ingress].release(ingress_proxy);
                continue;
            }
            let result = (|| -> io::Result<()> {
                let ingress_port = offer.open_port()?;
                let peer = &config.llc[egress];
                let egress_port = AutoLlcPort::open_outbound(
                    &peer.interface,
                    config::parse_mac(&peer.guest_mac)?,
                    egress_proxy,
                )?;
                next_id = next_id
                    .checked_add(1)
                    .ok_or_else(|| io::Error::other("automatic session ID exhausted"))?;
                fabric.open_pair(
                    next_id,
                    &ingress_id,
                    &destination,
                    &target,
                    Box::new(ingress_port),
                    Box::new(egress_port),
                )?;
                sessions.insert(
                    next_id,
                    LlcSession {
                        ingress: Some((ingress, ingress_proxy)),
                        egress: Some((egress, egress_proxy)),
                        upstream: false,
                    },
                );
                observe_circuit(next_id, &ingress_id.0, &target.0);
                Ok(())
            })();
            if let Err(error) = result {
                listeners[ingress].release(ingress_proxy);
                listeners[egress].release(egress_proxy);
                tracing::warn!(ingress = %ingress_id.0, target = %target.0,
                    error = %error, "automatic LLC session rejected");
            }
        }
        for gateway in gateways.iter_mut() {
            let gateway_id = gateway.id().to_owned();
            let mut admit = |connected: &mut AutoWsHub,
                             offer: &IngressOffer,
                             source: &QualifiedName,
                             target: &QualifiedName| {
                match admit_mptn_guest_session(
                    &gateway_id,
                    offer.peer_cp(),
                    mptn_owner,
                    connected,
                    source,
                    target,
                ) {
                    Ok(()) => Ok(true),
                    Err(error) => {
                        tracing::warn!(gateway = %gateway_id, source_lu = %source,
                            target_lu = %target, error = %error, "TCP62 guest BIND not admitted");
                        Ok(false)
                    }
                }
            };
            if let Err(error) = gateway.step_relay(hub.as_deref_mut(), &mut admit) {
                tracing::warn!(gateway = %gateway_id, error = %error,
                    "relayed TCP62 sessions failed");
            }
            let offered = match gateway.poll_once() {
                Ok(offered) => offered,
                Err(error) => {
                    if confirmed_mptn_transport_failure(&error) {
                        gateway.withdraw_discovery()?;
                        tracing::warn!(gateway = gateway.id(), error = %error,
                            "MPTN shared transport failed; attachment discovery withdrawn");
                    } else {
                        tracing::warn!(gateway = gateway.id(), error = %error,
                            "MPTN poll failed; attachment discovery retained pending retry");
                    }
                    None
                }
            };
            let management = gateway.take_management_lus();
            for (source, destination, peer_cp) in &management {
                let source = config::parse_cp(source)?;
                let destination = config::parse_cp(destination)?;
                tracing::info!(gateway = gateway.id(),
                    source_lu = %format!("{}.{}", source.netid, source.name),
                    destination_lu = %format!("{}.{}", destination.netid, destination.name),
                    peer_cp = %peer_cp,
                    "TCP62 management disclosed local LU reachability");
            }
            if !config.ee.is_empty() && !management.is_empty() {
                if mptn_management.len() == MAX_PENDING_HANDOFFS {
                    mptn_management.remove(0);
                    tracing::warn!(
                        gateway = gateway.id(),
                        "MPTN management handoff queue full; dropping oldest observation"
                    );
                }
                mptn_management.push((gateway.id().to_owned(), management));
            }
            if let Some(snapshot) = gateway.take_discovery_snapshot() {
                if !config.ee.is_empty() {
                    if let Some(previous) =
                        mptn_discovery.iter_mut().find(|(id, _)| id == gateway.id())
                    {
                        previous.1 = snapshot.clone();
                    } else {
                        mptn_discovery.push((gateway.id().to_owned(), snapshot.clone()));
                    }
                }
                tracing::debug!(
                    gateway = gateway.id(),
                    revision = snapshot.revision,
                    learned_lus = snapshot.routes.len(),
                    "MPTN attachment discovery snapshot changed"
                );
                learned_mptn_lus.insert(
                    gateway.id().to_owned(),
                    snapshot.routes.into_iter().collect(),
                );
                refresh_mptn_registry(fabric, config, proxies, learned_mptn_lus)?;
                exports_changed = true;
                if let Some(connected) = hub.as_deref_mut() {
                    if refresh_mptn_exports(
                        learned_mptn_lus,
                        connected.allowed_netid(),
                        mptn_exports,
                        mptn_owner,
                    )? {
                        exports_changed = true;
                    }
                }
            }
            if reconcile_proofs(proofs, bridge, changed_proofs.drain())? {
                refresh_local_addresses(fabric, bridge, config, proxies)?;
                exports_changed = true;
            }
            let mut current = offered.map(|(association, offer)| PendingMptnOffer {
                gateway_id: gateway.id().to_owned(),
                association,
                offer,
                deadline: Instant::now() + MPTN_PROOF_WAIT,
                wait_logged: false,
            });
            if let Some(index) = pending_mptn
                .iter()
                .position(|pending| pending.gateway_id == gateway.id())
            {
                let older = pending_mptn.remove(index);
                if let Some(newer) = current.replace(older) {
                    if pending_mptn.len() + 1 < MAX_PENDING_HANDOFFS {
                        pending_mptn.push(newer);
                    } else {
                        gateway.reject_offer(newer.association, "MPTN proof wait queue is full")?;
                    }
                }
            }
            let Some(PendingMptnOffer {
                association,
                offer,
                deadline,
                wait_logged,
                ..
            }) = current
            else {
                continue;
            };
            if !gateway.offer_is_pending(association, &offer) {
                tracing::debug!(
                    gateway = gateway.id(),
                    association,
                    "pending TCP62 user offer closed before management proof"
                );
                continue;
            }
            if stopping {
                if let Err(error) = gateway.refuse_offer(association) {
                    tracing::debug!(gateway = gateway.id(), association, %error,
                        "TCP62 offer could not be refused at shutdown");
                }
                continue;
            }
            let source_identity = AutoMptnGateway::offer_lus(&offer)
                .and_then(|(source, _)| source.parse().map_err(io::Error::other))
                .and_then(|source| {
                    offer
                        .peer_cp()
                        .parse()
                        .map(|cp| (source, cp))
                        .map_err(io::Error::other)
                });
            let (source_lu, source_cp) = match source_identity {
                Ok(identity) => identity,
                Err(error) => {
                    gateway.reject_offer(association, &error.to_string())?;
                    continue;
                }
            };
            match mptn_source_proof(learned_mptn_lus, gateway.id(), &source_lu, &source_cp) {
                MptnSourceProof::Verified => {}
                MptnSourceProof::Mismatch => {
                    tracing::warn!(gateway = gateway.id(), association, source_lu = %source_lu,
                        source_cp = %source_cp, "TCP62 source CP disagrees with completed management proof");
                    gateway.reject_offer(
                        association,
                        "TCP62 source CP disagrees with management proof",
                    )?;
                    continue;
                }
                MptnSourceProof::Pending
                    if mptn_proof_wait_allowed(
                        Instant::now(),
                        deadline,
                        gateway.discovery_available(),
                    ) =>
                {
                    if pending_mptn.len() < MAX_PENDING_HANDOFFS {
                        pending_mptn.push(PendingMptnOffer {
                            gateway_id: gateway.id().to_owned(),
                            association,
                            offer,
                            deadline,
                            wait_logged: true,
                        });
                        if !wait_logged {
                            tracing::debug!(gateway = gateway.id(), association, source_lu = %source_lu,
                                source_cp = %source_cp, "TCP62 user offer waiting for management proof");
                        }
                    } else {
                        gateway.reject_offer(association, "MPTN proof wait queue is full")?;
                    }
                    continue;
                }
                MptnSourceProof::Pending => {
                    tracing::warn!(gateway = gateway.id(), association, source_lu = %source_lu,
                        source_cp = %source_cp, "TCP62 user offer timed out waiting for management proof");
                    gateway.reject_offer(
                        association,
                        "TCP62 source LU/CP management proof unavailable",
                    )?;
                    continue;
                }
            }
            active = true;
            let requested_target = AutoMptnGateway::offer_lus(&offer)
                .and_then(|(_, target)| config::parse_cp(&target))
                .and_then(|target| {
                    QualifiedName::new(&target.netid, &target.name).map_err(io::Error::other)
                });
            let selection = requested_target
                .as_ref()
                .map_err(|error| io::Error::new(error.kind(), error.to_string()))
                .and_then(|target| {
                    fabric
                        .directory()
                        .resolve_lu(&PortId::new(gateway.id()), target)
                        .map_err(|error| {
                            tracing::warn!(gateway = gateway.id(), target_lu = %target,
                                error = %error, "MPTN destination route unresolved");
                            error
                        })
                });
            let mut cold_llc_cp = None;
            let target_id = match selection {
                Ok(id) => id,
                Err(error)
                    if config.remote.is_empty()
                        && error.kind() == io::ErrorKind::NotFound
                        && requested_target.is_ok() =>
                {
                    let target = requested_target.as_ref().unwrap();
                    match unique_cold_llc_target(
                        config,
                        bridge,
                        fabric,
                        pending_llc_upstream,
                        gateway.id(),
                        target,
                    ) {
                        Ok(Some((id, cp))) => {
                            tracing::info!(gateway = gateway.id(), association,
                                target_lu = %target, target_cp = %cp, egress = %id.0,
                                "trying unlearned TCP62 target LU on unique verified LLC adjacency");
                            cold_llc_cp = Some(cp);
                            id
                        }
                        Ok(None) => {
                            gateway.reject_offer(association, &error.to_string())?;
                            continue;
                        }
                        Err(error) => {
                            gateway.reject_offer(association, &error.to_string())?;
                            continue;
                        }
                    }
                }
                Err(error) if !config.ee.is_empty() && error.kind() == io::ErrorKind::NotFound => {
                    if unhandled_mptn.len() < MAX_PENDING_HANDOFFS {
                        unhandled_mptn.push((gateway.id().to_owned(), association, offer));
                    } else {
                        tracing::warn!(
                            gateway = gateway.id(),
                            association,
                            "MPTN offer handoff queue full; rejecting offer"
                        );
                        gateway.reject_offer(association, "router offer queue is full")?;
                    }
                    continue;
                }
                Err(error) => {
                    gateway.reject_offer(association, &error.to_string())?;
                    continue;
                }
            };
            if config
                .ee
                .iter()
                .any(|attachment| attachment.id == target_id.0)
            {
                if unhandled_mptn.len() < MAX_PENDING_HANDOFFS {
                    unhandled_mptn.push((gateway.id().to_owned(), association, offer));
                } else {
                    tracing::warn!(
                        gateway = gateway.id(),
                        association,
                        "MPTN offer handoff queue full; rejecting offer"
                    );
                    gateway.reject_offer(association, "router offer queue is full")?;
                }
                continue;
            }
            if config
                .mptn_gateway
                .iter()
                .any(|peer| peer.id == target_id.0)
            {
                pending_local_mptn.push((gateway.id().to_owned(), target_id.0, association, offer));
                continue;
            }
            let mut detached_for_session = false;
            let mut borrowed_llc_carrier: Option<(u64, PendingUpstreamLlc)> = None;
            let result = (|| -> io::Result<()> {
                let (source, destination) = AutoMptnGateway::offer_lus(&offer)?;
                let source = config::parse_cp(&source)?;
                let destination = config::parse_cp(&destination)?;
                if config.llc.iter().any(|peer| peer.id == target_id.0) {
                    let source_lu = QualifiedName::new(&source.netid, &source.name)
                        .map_err(io::Error::other)?;
                    let target_lu = QualifiedName::new(&destination.netid, &destination.name)
                        .map_err(io::Error::other)?;
                    let source_cp = learned_mptn_lus
                        .get(gateway.id())
                        .and_then(|routes| routes.get(&source_lu))
                        .ok_or_else(|| {
                            io::Error::new(
                                io::ErrorKind::PermissionDenied,
                                "MPTN source LU has no management CP proof",
                            )
                        })?;
                    let target_cp = match cold_llc_cp.as_ref() {
                        Some(cp) => cp.clone(),
                        None => local_llc_hosting_cp(fabric, &target_id, &target_lu)?,
                    };
                    if bridge.observed_cp(&target_id) != Some(&wire_name(&target_cp)) {
                        return Err(io::Error::new(
                            io::ErrorKind::PermissionDenied,
                            "local LLC target CP differs from live XID3 proof",
                        ));
                    }
                    let identity = SessionIdentity::new(source_lu, target_lu)
                        .with_control_points(Some(source_cp.clone()), Some(target_cp))
                        .map_err(io::Error::other)?;
                    let carrier_id = verified_llc_carrier(pending_llc_upstream, &target_id)?;
                    let id = next_mptn_ws_id.checked_add(1).ok_or_else(|| {
                        io::Error::other("automatic local MPTN session ID exhausted")
                    })?;
                    let endpoint = gateway.outbound_endpoint();
                    let (detached, udp) = gateway.detach_user_for_hpr(association, &offer)?;
                    detached_for_session = true;
                    let source = MptnToHprSession::new(detached, udp, endpoint, offer)?;
                    let pending = pending_llc_upstream.remove(&carrier_id).ok_or_else(|| {
                        io::Error::new(
                            io::ErrorKind::NotFound,
                            "verified LLC carrier disappeared before admission",
                        )
                    })?;
                    borrowed_llc_carrier = Some((carrier_id, pending));
                    let native = borrowed_llc_carrier
                        .as_mut()
                        .unwrap()
                        .1
                        .source
                        .take()
                        .unwrap()
                        .into_verified_port()?;
                    mptn_local_llc_sessions.insert(
                        id,
                        MptnLocalLlcSession::new(
                            source,
                            native,
                            identity,
                            gateway.id().to_owned(),
                            carrier_id,
                        ),
                    );
                    leased_llc.insert(carrier_id, borrowed_llc_carrier.take().unwrap().1);
                    next_mptn_ws_id = id;
                    tracing::info!(session = id, carrier = carrier_id,
                        ingress = gateway.id(), egress = %target_id.0,
                        "automatic local TCP62 to verified LLC2 session bridge installed");
                    return Ok(());
                }
                // Concentrator LUs are relayed end to end by the listener
                // (`AutoMptnGateway::step_relay`); a Connect reaches this
                // point for one only while the concentrator is unreachable.
                Err(io::Error::new(
                    io::ErrorKind::NotConnected,
                    "MPTN destination carrier is not available",
                ))
            })();
            if let Err(error) = result {
                if let Some((carrier_id, mut pending)) = borrowed_llc_carrier {
                    if let Some(source) = pending.source.as_mut() {
                        let _ = source.close();
                    }
                    listeners[pending.listener].release(pending.proxy_mac);
                    if proofs.withdraw(
                        &pending.attachment,
                        &self::association("llc_upstream", carrier_id),
                    ) {
                        changed_proofs.insert(pending.attachment);
                    }
                }
                tracing::warn!(gateway = gateway.id(), association, error = %error,
                    "automatic TCP62 session rejected");
                if detached_for_session {
                    gateway.release_udp();
                } else {
                    gateway.reject_offer(association, &error.to_string())?;
                }
            }
        }
        for (source_id, target_id, association, offer) in pending_local_mptn {
            let source_index = gateways
                .iter()
                .position(|gateway| gateway.id() == source_id);
            let target_index = gateways
                .iter()
                .position(|gateway| gateway.id() == target_id);
            let (Some(source_index), Some(target_index)) = (source_index, target_index) else {
                return Err(io::Error::new(
                    io::ErrorKind::NotFound,
                    "local MPTN attachment disappeared",
                ));
            };
            if source_index == target_index {
                gateways[source_index].reject_offer(
                    association,
                    "TCP62 source and target use the same attachment",
                )?;
                continue;
            }
            let (source_gateway, target_gateway) = if source_index < target_index {
                let (left, right) = gateways.split_at_mut(target_index);
                (&mut left[source_index], &mut right[0])
            } else {
                let (left, right) = gateways.split_at_mut(source_index);
                (&mut right[0], &mut left[target_index])
            };
            let mut detached = false;
            let mut target_leased = false;
            let result = (|| -> io::Result<MptnLocalSession> {
                let (source_lu, target_lu) = AutoMptnGateway::offer_lus(&offer)?;
                let source_lu: QualifiedName = source_lu.parse().map_err(io::Error::other)?;
                let target_lu: QualifiedName = target_lu.parse().map_err(io::Error::other)?;
                let identity = local_mptn_identity(
                    learned_mptn_lus,
                    &source_id,
                    &target_id,
                    source_lu,
                    target_lu,
                )?;
                let target_udp = target_gateway.lease_udp()?;
                target_leased = true;
                let target_endpoint = target_gateway.outbound_endpoint();
                let source_endpoint = source_gateway.outbound_endpoint();
                let (detached_user, source_udp) =
                    source_gateway.detach_user_for_hpr(association, &offer)?;
                detached = true;
                let source =
                    MptnToHprSession::new(detached_user, source_udp, source_endpoint, offer)?;
                Ok(MptnLocalSession::new(
                    source,
                    target_udp,
                    target_endpoint,
                    identity,
                    source_id.clone(),
                    target_id.clone(),
                ))
            })();
            match result {
                Ok(circuit) => {
                    next_mptn_ws_id = next_mptn_ws_id.checked_add(1).ok_or_else(|| {
                        io::Error::other("automatic local MPTN session ID exhausted")
                    })?;
                    tracing::info!(session = next_mptn_ws_id, ingress = %source_id, egress = %target_id,
                        "automatic local TCP62 to TCP62 session bridge installed");
                    mptn_local_sessions.insert(next_mptn_ws_id, circuit);
                }
                Err(error) => {
                    if target_leased {
                        target_gateway.release_udp();
                    }
                    if detached {
                        source_gateway.release_udp();
                    } else {
                        source_gateway.reject_offer(association, &error.to_string())?;
                    }
                    tracing::warn!(ingress = %source_id, egress = %target_id, association,
                        error = %error, "automatic local TCP62 to TCP62 session rejected");
                }
            }
        }
        if let Some(connected) = hub {
            if refresh_mptn_exports(
                learned_mptn_lus,
                connected.allowed_netid(),
                mptn_exports,
                mptn_owner,
            )? {
                exports_changed = true;
            }
        }
        if reconcile_proofs(proofs, bridge, changed_proofs.drain())? {
            refresh_local_addresses(fabric, bridge, config, proxies)?;
            exports_changed = true;
        }
        self.next_id = next_id;
        self.next_mptn_ws_id = next_mptn_ws_id;
        Ok(LocalPoll {
            active,
            exports_changed,
            hub_lost,
        })
    }

    /// The router is stopping: every session circuit closes, so each
    /// guest with a bound session gets a cleanup UNBIND (as on concentrator
    /// loss), while the links stay up until `shutdown` sends DISC.
    ///
    /// Sessions bridged on a borrowed LLC adjacency end the same way: the
    /// concentrator circuit or TCP62 connection on the other side closes,
    /// and the guest gets a native UNBIND (or a negative response to a
    /// BIND not yet answered). `poll_local` carries on with them until the
    /// guest answers. The TCP62 side of a session gets a cleanup UNBIND
    /// in a TCP62 Abort, also between two TCP62 partners. New guest BINDs
    /// are refused, and so is every new Connect on a TCP62 listener and
    /// every TCP62 offer still waiting for a route.
    pub(crate) fn begin_shutdown(&mut self) {
        self.stopping = true;
        for gateway in &mut self.gateways {
            gateway.begin_shutdown();
        }
        let held = self
            .pending_mptn
            .drain(..)
            .map(|pending| (pending.gateway_id, pending.association))
            .chain(
                self.unhandled_mptn
                    .drain(..)
                    .map(|(gateway_id, association, _)| (gateway_id, association)),
            );
        for (gateway_id, association) in held.collect::<Vec<_>>() {
            if let Some(gateway) = self.gateways.iter_mut().find(|g| g.id() == gateway_id) {
                if let Err(error) = gateway.refuse_offer(association) {
                    tracing::debug!(gateway = %gateway_id, association, %error,
                        "TCP62 offer could not be refused at shutdown");
                }
            }
        }
        for (id, session) in &mut self.mptn_local_sessions {
            if let Err(error) = session.end() {
                tracing::warn!(session = *id, error = %error,
                    "TCP62 to TCP62 session could not end at shutdown");
            }
        }
        for (id, upstream) in &mut self.llc_muxes {
            if let Err(error) = upstream.mux.begin_shutdown() {
                tracing::warn!(session = *id, error = %error,
                    "LLC session circuits could not close at shutdown");
            }
        }
        for (id, circuit) in &mut self.llc_ws_sessions {
            if let Err(error) = circuit.bridge.end_remote() {
                tracing::warn!(session = *id, error = %error,
                    "concentrator session to an LLC guest could not end at shutdown");
            }
        }
        for (id, active) in &mut self.active_llc_upstream {
            if let Err(error) = active.bridge.end_remote() {
                tracing::warn!(session = *id, error = %error,
                    "LLC guest session to the concentrator could not end at shutdown");
            }
        }
        for (id, session) in &mut self.llc_local_mptn_sessions {
            if let Err(error) = session.end_target() {
                tracing::warn!(session = *id, error = %error,
                    "LLC guest session to TCP62 could not end at shutdown");
            }
        }
        for (id, session) in &mut self.mptn_local_llc_sessions {
            if let Err(error) = session.end_source() {
                tracing::warn!(session = *id, error = %error,
                    "TCP62 session to an LLC guest could not end at shutdown");
            }
        }
        tracing::info!(
            llc_associations = self.llc_muxes.len(),
            bridged_sessions = self.llc_ws_sessions.len()
                + self.active_llc_upstream.len()
                + self.llc_local_mptn_sessions.len()
                + self.mptn_local_llc_sessions.len(),
            "shutdown: ending local guest sessions"
        );
    }

    /// Whether the cleanup UNBINDs of `begin_shutdown` are out on every
    /// LLC link and TCP62 listener and every bridged guest session has
    /// ended.
    pub(crate) fn shutdown_quiesced(&self) -> bool {
        self.gateways.iter().all(AutoMptnGateway::shutdown_quiesced)
            && self
                .llc_muxes
                .values()
                .all(|upstream| upstream.mux.quiesced())
            && self.llc_ws_sessions.is_empty()
            && self.active_llc_upstream.is_empty()
            && self.llc_local_mptn_sessions.is_empty()
            && self.mptn_local_llc_sessions.is_empty()
    }

    pub(crate) fn shutdown(&mut self) -> io::Result<()> {
        let Self {
            fabric,
            gateways,
            listeners,
            sessions,
            mptn_local_sessions,
            mptn_local_llc_sessions,
            llc_local_mptn_sessions,
            llc_ws_sessions,
            pending_llc_upstream,
            leased_llc,
            active_llc_upstream,
            llc_muxes,
            ..
        } = self;
        for (_, mut upstream) in llc_muxes.drain() {
            let _ = upstream.mux.shutdown();
            listeners[upstream.listener].release(upstream.proxy_mac);
        }
        for (_, mut pending) in pending_llc_upstream.drain() {
            if let Some(source) = pending.source.as_mut() {
                let _ = source.close();
            }
            listeners[pending.listener].release(pending.proxy_mac);
        }
        for (_, mut active) in active_llc_upstream.drain() {
            let _ = active.bridge.close();
            listeners[active.listener].release(active.proxy_mac);
        }
        for (_, mut circuit) in mptn_local_sessions.drain() {
            let (source_id, target_id) = circuit.gateways();
            let (source_id, target_id) = (source_id.to_owned(), target_id.to_owned());
            let _ = circuit.close();
            for gateway in gateways.iter_mut() {
                if gateway.id() == source_id || gateway.id() == target_id {
                    gateway.release_udp();
                }
            }
        }
        for (_, mut circuit) in mptn_local_llc_sessions.drain() {
            let gateway_id = circuit.gateway_id().to_owned();
            let carrier_id = circuit.carrier_id();
            let _ = circuit.close();
            if let Some(carrier) = leased_llc.remove(&carrier_id) {
                listeners[carrier.listener].release(carrier.proxy_mac);
            }
            if let Some(gateway) = gateways
                .iter_mut()
                .find(|gateway| gateway.id() == gateway_id)
            {
                gateway.release_udp();
            }
        }
        for (_, mut session) in llc_local_mptn_sessions.drain() {
            let carrier_id = session.carrier_id();
            let gateway_id = session.gateway_id().to_owned();
            let _ = session.close();
            if let Some(carrier) = leased_llc.remove(&carrier_id) {
                listeners[carrier.listener].release(carrier.proxy_mac);
            }
            if let Some(gateway) = gateways
                .iter_mut()
                .find(|gateway| gateway.id() == gateway_id)
            {
                gateway.release_udp();
            }
        }
        for (_, carrier) in leased_llc.drain() {
            listeners[carrier.listener].release(carrier.proxy_mac);
        }
        for (_, mut circuit) in llc_ws_sessions.drain() {
            let _ = circuit.bridge.close();
            listeners[circuit.listener].release(circuit.proxy_mac);
        }
        for session_id in sessions.keys().copied().collect::<Vec<_>>() {
            fabric.close_pair(session_id)?;
        }
        Ok(())
    }
}

fn refresh_mptn_registry(
    fabric: &mut AutomaticFabric,
    config: &RouterConfig,
    proxies: &AutoProxyMacs,
    learned: &HashMap<String, HashMap<QualifiedName, QualifiedName>>,
) -> io::Result<()> {
    for gateway in &config.mptn_gateway {
        let mut records = vec![RouteRecord::from(RouteKey::ProxyMac(
            proxies.get(&gateway.id).expect("MPTN proxy allocated"),
        ))];
        let mut control_points = HashSet::new();
        if let Some(lus) = learned.get(&gateway.id) {
            for (lu, hosting_cp) in lus {
                if control_points.insert(hosting_cp.clone()) {
                    records.push(RouteRecord::from(RouteKey::ControlPoint(
                        hosting_cp.clone(),
                    )));
                }
                records.push(RouteRecord {
                    key: RouteKey::LogicalUnit {
                        lu: lu.clone(),
                        hosting_cp: hosting_cp.clone(),
                    },
                    supported_types: vec![LuType::Lu62],
                });
            }
        }
        fabric
            .directory_mut()
            .replace_local_records(PortId::new(&gateway.id), records)?;
    }
    Ok(())
}

fn refresh_mptn_exports(
    learned: &HashMap<String, HashMap<QualifiedName, QualifiedName>>,
    allowed_netid: &str,
    exports: &mut HashMap<String, (wire::SnaName, wire::LuReachability)>,
    owner: &mut HashMap<(String, String), String>,
) -> io::Result<bool> {
    // Rebuild from complete adapter snapshots. A closed or expired peer must
    // disappear from both the upstream export and the reverse-route owner map.
    let mut counts = HashMap::<(String, String), usize>::new();
    for lus in learned.values() {
        for lu in lus.keys() {
            if lu.netid == allowed_netid {
                *counts
                    .entry((lu.netid.clone(), lu.name.clone()))
                    .or_default() += 1;
            }
        }
    }
    let mut next_exports = HashMap::new();
    let mut next_owner = HashMap::new();
    for (gateway_id, lus) in learned {
        for (lu, cp) in lus {
            if lu.netid != allowed_netid {
                tracing::warn!(gateway = gateway_id, source_lu = %lu,
                    assigned_netid = allowed_netid,
                    "learned TCP62 LU excluded from upstream announcement: NETID mismatch");
                continue;
            }
            let key = format!("{gateway_id}:{lu}");
            if counts.get(&(lu.netid.clone(), lu.name.clone())) != Some(&1) {
                tracing::warn!(source_lu = %lu, gateway = gateway_id,
                    "ambiguous learned TCP62 LU; route withheld");
                continue;
            }
            let source = wire_name(lu);
            let cp = wire_name(cp);
            next_exports.insert(
                key,
                (
                    cp.clone(),
                    crate::remote::lu_export(source, cp, vec![wire::LuType::LuType62 as i32]),
                ),
            );
            next_owner.insert((lu.netid.clone(), lu.name.clone()), gateway_id.clone());
        }
    }
    let changed = *exports != next_exports || *owner != next_owner;
    *exports = next_exports;
    *owner = next_owner;
    Ok(changed)
}

fn publication_records(
    directory: &crate::routing::AutomaticDirectory,
    allowed_netid: &str,
) -> (Vec<wire::SnaName>, Vec<wire::LuReachability>) {
    let exports = directory.local_exports(allowed_netid);
    let mut cps = Vec::new();
    let mut cp_names = HashSet::new();
    for export in &exports {
        if let RouteKey::ControlPoint(cp) = &export.key {
            cp_names.insert((cp.netid.clone(), cp.name.clone()));
            cps.push(wire_name(cp));
        }
    }
    let mut lus = Vec::new();
    for export in exports {
        if let RouteKey::LogicalUnit { lu, hosting_cp } = export.key {
            if !cp_names.contains(&(hosting_cp.netid.clone(), hosting_cp.name.clone())) {
                tracing::warn!(local_lu = %lu, hosting_cp = %hosting_cp,
                    attachment = export.attachment.as_str(),
                    "local LU withheld from concentrator: hosting CP is not advertised");
                continue;
            }
            lus.push(crate::remote::lu_export(
                wire_name(&lu),
                wire_name(&hosting_cp),
                export
                    .supported_types
                    .into_iter()
                    .map(wire_lu_type)
                    .collect(),
            ));
        }
    }
    (cps, lus)
}

fn wire_name(name: &QualifiedName) -> wire::SnaName {
    wire::SnaName {
        netid: name.netid.clone(),
        name: name.name.clone(),
    }
}

fn wire_lu_type(kind: LuType) -> i32 {
    match kind {
        LuType::Lu0 => wire::LuType::LuType0 as i32,
        LuType::Lu1 => wire::LuType::LuType1 as i32,
        LuType::Lu2 => wire::LuType::LuType2 as i32,
        LuType::Lu3 => wire::LuType::LuType3 as i32,
        LuType::Lu4 => wire::LuType::LuType4 as i32,
        LuType::Lu61 => wire::LuType::LuType61 as i32,
        LuType::Lu62 => wire::LuType::LuType62 as i32,
        LuType::Lu7 => wire::LuType::LuType7 as i32,
    }
}

fn refresh_local_addresses(
    fabric: &mut AutomaticFabric,
    bridge: &AutoLlcWsBridge,
    config: &RouterConfig,
    proxies: &AutoProxyMacs,
) -> io::Result<()> {
    for peer in &config.llc {
        let id = PortId::new(&peer.id);
        let mut records = bridge.route_records(&id)?;
        records.push(RouteRecord::from(RouteKey::ProxyMac(
            proxies.get(&peer.id).expect("LLC proxy allocated"),
        )));
        fabric.directory_mut().replace_local_records(id, records)?;
    }
    Ok(())
}

fn retire_upstream_pairs(
    fabric: &mut AutomaticFabric,
    sessions: &mut HashMap<u64, LlcSession>,
    listeners: &mut [LlcAutoListener],
    proofs: &mut LlcProofRegistry,
    config: &RouterConfig,
) -> io::Result<HashSet<PortId>> {
    let mut changed = HashSet::new();
    let upstream = sessions
        .iter()
        .filter_map(|(id, session)| session.upstream.then_some(*id))
        .collect::<Vec<_>>();
    for session_id in upstream {
        fabric.abort_pair(session_id)?;
        if let Some(session) = sessions.remove(&session_id) {
            if let Some((index, mac)) = session.ingress {
                listeners[index].release(mac);
                let id = PortId::new(&config.llc[index].id);
                if proofs.withdraw(&id, &association("fabric", session_id)) {
                    changed.insert(id);
                }
            }
            if let Some((index, mac)) = session.egress {
                listeners[index].release(mac);
                let id = PortId::new(&config.llc[index].id);
                if proofs.withdraw(&id, &association("fabric", session_id)) {
                    changed.insert(id);
                }
            }
        }
        if let Some(status) = crate::status() {
            status.remove_circuit(&format!("auto-{session_id}"));
        }
    }
    Ok(changed)
}

fn association(origin: &str, id: u64) -> AssociationId {
    AssociationId {
        origin: origin.into(),
        id,
    }
}

fn observe_proof(
    proofs: &mut LlcProofRegistry,
    attachment: &PortId,
    owner: AssociationId,
    identity: IdentityObservation,
) -> io::Result<()> {
    match identity {
        IdentityObservation::ControlPoint(cp) => proofs.observe_cp(attachment, owner, &cp),
        IdentityObservation::LogicalUnit(lu) => match proofs.observe_lu(attachment, &owner, &lu) {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == io::ErrorKind::InvalidData => {
                tracing::warn!(attachment = %attachment.0, association_origin = %owner.origin,
                        association = owner.id, lu = %lu, error = %error,
                        "LLC LU observation rejected; retaining live CP proof");
                Ok(())
            }
            Err(error) => Err(error),
        },
        IdentityObservation::Withdraw => {
            proofs.withdraw(attachment, &owner);
            Ok(())
        }
    }
}

fn reconcile_proofs(
    proofs: &LlcProofRegistry,
    bridge: &mut AutoLlcWsBridge,
    attachments: impl Iterator<Item = PortId>,
) -> io::Result<bool> {
    let mut changed = false;
    for attachment in attachments {
        let before = bridge.route_records(&attachment)?;
        bridge.withdraw(&attachment)?;
        if let Some(snapshot) = proofs.snapshot(&attachment) {
            bridge.observe_cp(
                &attachment,
                &format!("{}.{}", snapshot.cp.netid, snapshot.cp.name),
            )?;
            for lu in snapshot.lus {
                let name = format!("{}.{}", lu.netid, lu.name);
                if snapshot.lu62.contains(&lu) {
                    bridge.observe_bound_lu62(&attachment, &name)?;
                } else {
                    bridge.observe_bound_lu(&attachment, &name)?;
                }
            }
        }
        let after = bridge.route_records(&attachment)?;
        let normalize = |records: Vec<RouteRecord>| -> HashMap<RouteKey, Vec<LuType>> {
            records
                .into_iter()
                .map(|mut record| {
                    record.supported_types.sort();
                    (record.key, record.supported_types)
                })
                .collect()
        };
        changed |= normalize(before) != normalize(after);
    }
    Ok(changed)
}

fn observe_circuit(id: u64, ingress: &str, egress: &str) {
    if let Some(status) = crate::status() {
        status.upsert_circuit(crate::local_status::CircuitStatus {
            id: format!("auto-{id}"),
            ingress: ingress.into(),
            egress: egress.into(),
            state: "active".into(),
            bytes_in: 0,
            bytes_out: 0,
            last_change_ms: crate::local_status::now_ms(),
        });
    }
}

fn observe_native_llc_peer(offer: &crate::auto_llc::LlcIngressOffer, cp: &str) {
    if let Some(status) = crate::status() {
        let now = crate::local_status::now_ms();
        let mac = crate::endpoint::format_mac(offer.guest_mac);
        status.upsert_peer(crate::local_status::LocalPeerStatus {
            key: format!("llc:{}:{mac}", offer.interface),
            transport: "llc2".into(),
            locator: format!("{} {mac}", offer.interface),
            cp: Some(cp.into()),
            lus: Vec::new(),
            lu_seen_ms: Default::default(),
            state: "observed".into(),
            first_seen_ms: now,
            last_seen_ms: now,
            last_error: None,
        });
    }
}

fn incoming_lu_pair(
    hub: &AutoWsHub,
    open: &wire::IncomingOpen,
) -> io::Result<(wire::SnaName, wire::SnaName, wire::SnaName, wire::SnaName)> {
    let target = open
        .target
        .as_ref()
        .and_then(|reference| hub.local_route(reference))
        .and_then(|route| route.resource.as_ref())
        .ok_or_else(|| {
            io::Error::new(io::ErrorKind::NotFound, "incoming target route unavailable")
        })?;
    let source = open
        .source_route
        .as_ref()
        .filter(|reference| reference.router_id == open.source_router_id)
        .and_then(|reference| hub.remote_route(reference))
        .and_then(|route| route.resource)
        .ok_or_else(|| {
            io::Error::new(io::ErrorKind::NotFound, "incoming source route unavailable")
        })?;
    match (target, source) {
        (
            wire::route_export::Resource::LogicalUnit(hosted),
            wire::route_export::Resource::LogicalUnit(source),
        ) => {
            if open.profile == wire::CircuitProfile::SessionV1 as i32
                && (!hosted
                    .supported_types
                    .contains(&(wire::LuType::LuType62 as i32))
                    || !source
                        .supported_types
                        .contains(&(wire::LuType::LuType62 as i32)))
            {
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "incoming SessionV1 LU pair does not advertise LU 6.2",
                ));
            }
            Ok((
                hosted.lu.clone().ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidData, "hosted LU missing")
                })?,
                hosted.hosting_cp.clone().ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidData, "hosted CP missing")
                })?,
                source.lu.ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidData, "source LU missing")
                })?,
                source.hosting_cp.ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidData, "source CP missing")
                })?,
            ))
        }
        _ => Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "incoming route is not an LU6.2 pair",
        )),
    }
}

// One admission needs the bridge, the live hub, both listener registries and
// the private fabric; grouping these borrows would hide the transaction.
#[allow(clippy::too_many_arguments)]
fn open_incoming_llc(
    bridge: &AutoLlcWsBridge,
    hub: &mut AutoWsHub,
    open: wire::IncomingOpen,
    remote: &config::RemoteConfig,
    config: &RouterConfig,
    listeners: &mut [LlcAutoListener],
    fabric: &mut AutomaticFabric,
    sessions: &mut HashMap<u64, LlcSession>,
    next_id: &mut u64,
) -> io::Result<()> {
    let selected = bridge.incoming_selection(hub, &open)?;
    let index = config
        .llc
        .iter()
        .position(|peer| peer.id == selected.attachment.0)
        .ok_or_else(|| {
            io::Error::new(io::ErrorKind::NotFound, "selected LLC attachment is absent")
        })?;
    let target = open
        .target
        .as_ref()
        .and_then(|reference| hub.local_route(reference))
        .and_then(|route| route.resource.as_ref())
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotFound,
                "incoming LLC target route is absent",
            )
        })?;
    let destination = match target {
        wire::route_export::Resource::ControlPoint(cp) => RouteAddress::ControlPoint {
            netid: cp.netid.clone(),
            name: cp.name.clone(),
        },
        wire::route_export::Resource::LogicalUnit(lu) => {
            let name = lu.lu.as_ref().ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, "incoming LLC LU name absent")
            })?;
            RouteAddress::LogicalUnit {
                netid: name.netid.clone(),
                cp: lu.hosting_cp.as_ref().map(|cp| cp.name.clone()),
                name: name.name.clone(),
            }
        }
    };
    let remote_id = PortId::new(&remote.id);
    if fabric.resolve(&remote_id, &destination)? != selected.attachment {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "incoming LLC target directory changed",
        ));
    }
    listeners[index].allow_native_proxy_mac(selected.proxy_mac)?;
    if !listeners[index].reserve(selected.proxy_mac)? {
        return Err(io::Error::new(
            io::ErrorKind::WouldBlock,
            "local LLC peer is busy",
        ));
    }
    let result = (|| -> io::Result<()> {
        let local = AutoLlcPort::open_outbound(
            &selected.interface,
            selected.guest_mac,
            selected.proxy_mac,
        )?;
        let id = next_id
            .checked_add(1)
            .ok_or_else(|| io::Error::other("automatic circuit ID exhausted"))?;
        let ws = hub.accept_incoming(open)?.ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotFound,
                "incoming WebSocket circuit is no longer current",
            )
        })?;
        fabric.open_pair(
            id,
            &remote_id,
            &destination,
            &selected.attachment,
            Box::new(ws),
            Box::new(local),
        )?;
        *next_id = id;
        sessions.insert(
            id,
            LlcSession {
                ingress: None,
                egress: Some((index, selected.proxy_mac)),
                upstream: true,
            },
        );
        observe_circuit(id, &remote.id, &selected.attachment.0);
        Ok(())
    })();
    if result.is_err() {
        listeners[index].release(selected.proxy_mac);
    }
    result
}

#[allow(clippy::too_many_arguments)]
fn open_incoming_llc_session(
    bridge: &AutoLlcWsBridge,
    hub: &mut AutoWsHub,
    open: wire::IncomingOpen,
    hosted_lu: &wire::SnaName,
    hosted_cp: &wire::SnaName,
    config: &RouterConfig,
    circuits: &mut HashMap<u64, LlcSessionCircuit>,
    pending_llc_upstream: &mut HashMap<u64, PendingUpstreamLlc>,
    next_id: &mut u64,
) -> io::Result<()> {
    let selected = bridge.incoming_selection(hub, &open)?;
    let index = config
        .llc
        .iter()
        .position(|peer| peer.id == selected.attachment.0)
        .ok_or_else(|| {
            io::Error::new(io::ErrorKind::NotFound, "selected LLC attachment is absent")
        })?;
    if let Some(carrier_id) = pending_llc_upstream
        .iter()
        .find(|(_, pending)| {
            pending.listener == index
                && pending.attachment == selected.attachment
                && pending.proxy_mac == selected.proxy_mac
        })
        .map(|(id, _)| *id)
    {
        let pending = pending_llc_upstream.get(&carrier_id).unwrap();
        if !pending
            .source
            .as_ref()
            .is_some_and(LocalLlcIngress::can_lease_reverse)
            || circuits.values().any(|circuit| circuit.listener == index)
        {
            tracing::warn!(attachment = %selected.attachment.0, carrier = carrier_id,
                selected_proxy_mac = ?selected.proxy_mac,
                carrier_ready = pending.source.as_ref().is_some_and(LocalLlcIngress::can_lease_reverse),
                active_circuit = circuits.values().any(|circuit| circuit.listener == index),
                "incoming SessionV1 cannot borrow LLC2 adjacency yet");
            hub.reject_incoming(&open, wire::OpenFailure::Busy)?;
            return Ok(());
        }
        let target_lu =
            QualifiedName::new(&hosted_lu.netid, &hosted_lu.name).map_err(io::Error::other)?;
        let target_cp =
            QualifiedName::new(&hosted_cp.netid, &hosted_cp.name).map_err(io::Error::other)?;
        if bridge.observed_cp(&selected.attachment) != Some(hosted_cp) {
            hub.reject_incoming(&open, wire::OpenFailure::RouteGone)?;
            return Ok(());
        }
        let Some((identity, ws)) = crate::llc_session_ws::admit(hub, open, &target_lu, &target_cp)?
        else {
            return Ok(());
        };
        let id = next_id
            .checked_add(1)
            .ok_or_else(|| io::Error::other("automatic LLC SessionV1 ID exhausted"))?;
        let mut pending = pending_llc_upstream.remove(&carrier_id).unwrap();
        let native = pending.source.take().unwrap().into_verified_port()?;
        circuits.insert(
            id,
            LlcSessionCircuit {
                bridge: LlcSessionWs::new_from_verified(
                    identity,
                    ws,
                    selected.attachment.0.clone(),
                    native,
                )
                .with_log_context(id, Some(carrier_id)),
                listener: index,
                proxy_mac: selected.proxy_mac,
                verified_logged: true,
                carrier_id: Some(carrier_id),
                carrier_target_cp: Some(pending.target_cp),
            },
        );
        *next_id = id;
        tracing::info!(session = id, carrier = carrier_id,
            attachment = %selected.attachment.0,
            "incoming SessionV1 borrowed verified LLC2 adjacency");
        return Ok(());
    }
    // Idle guests are dialled by an LLC session carrier association
    // (`dial_guest`); this path only borrows a parked local adjacency.
    tracing::warn!(attachment = %selected.attachment.0,
        selected_proxy_mac = ?selected.proxy_mac,
        "incoming SessionV1 has no matching LLC2 adjacency");
    hub.reject_incoming(&open, wire::OpenFailure::Busy)?;
    Ok(())
}

#[cfg(test)]
mod session_profile_tests {
    use super::*;

    #[test]
    fn cold_llc_target_requires_unique_cp_in_requested_netid_without_assuming_cp_equals_lu() {
        let target: QualifiedName = "QAALICE.USERLU".parse().unwrap();
        let alice = (PortId::new("alice"), "QAALICE.SNAA".parse().unwrap());
        let other_net = (PortId::new("other"), "OTHER.CPB".parse().unwrap());
        assert_eq!(
            select_unique_cold_llc_cp(&target, [other_net.clone(), alice.clone()]).unwrap(),
            Some(alice.clone())
        );
        assert_eq!(
            select_unique_cold_llc_cp(&target, [other_net]).unwrap(),
            None
        );
        let second = (PortId::new("second"), "QAALICE.CPC".parse().unwrap());
        assert_eq!(
            select_unique_cold_llc_cp(&target, [alice, second])
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidData
        );
    }

    #[test]
    fn standalone_llc_to_mptn_uses_observed_target_cp_not_proxy_cp() {
        let ingress = PortId::new("llc-a");
        let target = PortId::new("mptn-b");
        let source_lu: QualifiedName = "QAALICE.USERA".parse().unwrap();
        let target_lu: QualifiedName = "QABOB.USERB".parse().unwrap();
        let source_cp: QualifiedName = "QAALICE.SNAA".parse().unwrap();
        let proxy_cp: QualifiedName = "QABOB.RTRCP".parse().unwrap();
        let target_cp: QualifiedName = "QABOB.SNAB".parse().unwrap();
        let offered = SessionIdentity::new(source_lu.clone(), target_lu.clone())
            .with_control_points(Some(source_cp.clone()), Some(proxy_cp))
            .unwrap();
        let mut fabric = AutomaticFabric::new();
        fabric
            .directory_mut()
            .replace_local_records(
                target.clone(),
                vec![RouteRecord {
                    key: RouteKey::LogicalUnit {
                        lu: target_lu.clone(),
                        hosting_cp: target_cp.clone(),
                    },
                    supported_types: vec![LuType::Lu62],
                }],
            )
            .unwrap();
        let learned = HashMap::from([(
            "mptn-b".to_owned(),
            HashMap::from([(target_lu.clone(), target_cp.clone())]),
        )]);
        let selected =
            local_llc_to_mptn_identity(&fabric, &learned, &ingress, "mptn-b", &offered).unwrap();
        assert_eq!(selected.source_cp, Some(source_cp));
        assert_eq!(selected.target_cp, Some(target_cp));
        assert_eq!(
            local_llc_to_mptn_identity(&fabric, &learned, &ingress, "mptn-c", &offered)
                .unwrap_err()
                .kind(),
            io::ErrorKind::NotFound
        );
    }

    #[test]
    fn local_llc_target_requires_lu62_and_preserves_hosting_cp() {
        let mut fabric = AutomaticFabric::new();
        let attachment = PortId::new("llc-a");
        let lu: QualifiedName = "QAALICE.USERLU".parse().unwrap();
        let cp: QualifiedName = "QAALICE.HOSTCP".parse().unwrap();
        fabric
            .directory_mut()
            .replace_local_records(
                attachment.clone(),
                vec![RouteRecord {
                    key: RouteKey::LogicalUnit {
                        lu: lu.clone(),
                        hosting_cp: cp.clone(),
                    },
                    supported_types: vec![LuType::Lu62],
                }],
            )
            .unwrap();
        assert_eq!(local_llc_hosting_cp(&fabric, &attachment, &lu).unwrap(), cp);
        assert_eq!(
            local_llc_hosting_cp(&fabric, &PortId::new("other"), &lu)
                .unwrap_err()
                .kind(),
            io::ErrorKind::NotFound
        );
        fabric
            .directory_mut()
            .replace_local_records(
                attachment.clone(),
                vec![RouteRecord {
                    key: RouteKey::LogicalUnit {
                        lu: lu.clone(),
                        hosting_cp: cp,
                    },
                    supported_types: vec![LuType::Lu2],
                }],
            )
            .unwrap();
        assert_eq!(
            local_llc_hosting_cp(&fabric, &attachment, &lu)
                .unwrap_err()
                .kind(),
            io::ErrorKind::NotFound
        );
    }

    #[test]
    fn local_mptn_target_cp_comes_from_discovered_lu_host() {
        let gateway = "mptn-b".to_owned();
        let mut learned = HashMap::new();
        let lu: QualifiedName = "QABOB.USERLU".parse().unwrap();
        let cp: QualifiedName = "QABOB.HOSTCP".parse().unwrap();
        learned.insert(gateway.clone(), HashMap::from([(lu, cp.clone())]));
        assert_eq!(
            unique_mptn_hosting_cp(&learned, &gateway).unwrap(),
            Some(wire_name(&cp))
        );
        let second_lu: QualifiedName = "QABOB.OTHERLU".parse().unwrap();
        learned.get_mut(&gateway).unwrap().insert(second_lu, cp);
        assert!(unique_mptn_hosting_cp(&learned, &gateway)
            .unwrap()
            .is_some());
        learned.get_mut(&gateway).unwrap().insert(
            "QABOB.THIRDLU".parse().unwrap(),
            "QABOB.OTHERCP".parse().unwrap(),
        );
        assert_eq!(
            unique_mptn_hosting_cp(&learned, &gateway)
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidData
        );
        assert_eq!(unique_mptn_hosting_cp(&learned, "unknown").unwrap(), None);
    }

    #[test]
    fn local_mptn_identity_requires_both_attachment_proofs() {
        let source_lu: QualifiedName = "QAALICE.USERA".parse().unwrap();
        let target_lu: QualifiedName = "QABOB.USERB".parse().unwrap();
        let source_cp: QualifiedName = "QAALICE.SNAA".parse().unwrap();
        let target_cp: QualifiedName = "QABOB.SNAB".parse().unwrap();
        let mut learned = HashMap::from([
            (
                "a".to_owned(),
                HashMap::from([(source_lu.clone(), source_cp.clone())]),
            ),
            (
                "b".to_owned(),
                HashMap::from([(target_lu.clone(), target_cp.clone())]),
            ),
        ]);
        let identity =
            local_mptn_identity(&learned, "a", "b", source_lu.clone(), target_lu.clone()).unwrap();
        assert_eq!(identity.source_cp, Some(source_cp));
        assert_eq!(identity.target_cp, Some(target_cp));
        learned.get_mut("b").unwrap().clear();
        assert_eq!(
            local_mptn_identity(&learned, "a", "b", source_lu, target_lu)
                .unwrap_err()
                .kind(),
            io::ErrorKind::NotFound
        );
    }

    #[test]
    fn cold_llc_fallback_withholds_unknown_lu_when_ee_could_host_netid() {
        let mut fabric = AutomaticFabric::new();
        let target: QualifiedName = "LOCAL.UNKNOWN".parse().unwrap();
        let llc_cp: QualifiedName = "LOCAL.LLCCP".parse().unwrap();
        let ee_cp: QualifiedName = "LOCAL.EECP".parse().unwrap();
        let llc = PortId::new("llc");
        let ee = PortId::new("ee");
        fabric
            .directory_mut()
            .replace_local_records(
                llc.clone(),
                vec![RouteRecord::from(RouteKey::ControlPoint(llc_cp.clone()))],
            )
            .unwrap();
        let select_llc = || select_unique_cold_llc_cp(&target, [(llc.clone(), llc_cp.clone())]);
        assert_eq!(select_llc().unwrap(), Some((llc, llc_cp)));
        assert!(!competing_local_cp_in_netid(&fabric, &target, ["ee"]));

        fabric
            .directory_mut()
            .replace_local_records(ee, vec![RouteRecord::from(RouteKey::ControlPoint(ee_cp))])
            .unwrap();
        assert!(competing_local_cp_in_netid(&fabric, &target, ["ee"]));
        assert!(!competing_local_cp_in_netid(
            &fabric,
            &target,
            ["mptn-source"]
        ));
        assert!(fabric
            .directory()
            .resolve_lu(&PortId::new("mptn-source"), &target)
            .is_err());
    }

    #[test]
    fn upstream_llc_bootstrap_requires_verified_cp_in_assigned_netid() {
        assert_eq!(
            verified_upstream_llc_cp(Some("QAALICE.SNAA"), "QAALICE")
                .unwrap()
                .name,
            "SNAA"
        );
        assert_eq!(
            verified_upstream_llc_cp(None, "QAALICE")
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidData
        );
        assert_eq!(
            verified_upstream_llc_cp(Some("QABOB.SNAA"), "QAALICE")
                .unwrap_err()
                .kind(),
            io::ErrorKind::PermissionDenied
        );
    }

    #[test]
    fn user_offer_waits_only_for_matching_live_management_proof() {
        let lu: QualifiedName = "QABOB.SNAB".parse().unwrap();
        let cp: QualifiedName = "QABOB.BOBCP".parse().unwrap();
        let other_cp: QualifiedName = "QABOB.OTHERCP".parse().unwrap();
        let mut learned = HashMap::new();
        let start = Instant::now();
        let deadline = start + MPTN_PROOF_WAIT;
        assert_eq!(
            mptn_source_proof(&learned, "bob", &lu, &cp),
            MptnSourceProof::Pending
        );
        assert!(mptn_proof_wait_allowed(start, deadline, true));
        assert!(!mptn_proof_wait_allowed(deadline, deadline, true));
        assert!(!mptn_proof_wait_allowed(start, deadline, false));

        let mut discovery =
            crate::mptn_discovery::MptnDiscovery::new(Duration::from_secs(60)).unwrap();
        discovery.observe(lu.clone(), cp.clone(), start).unwrap();
        learned.insert(
            "bob".to_owned(),
            discovery
                .take_changed_snapshot()
                .unwrap()
                .routes
                .into_iter()
                .collect(),
        );
        assert_eq!(
            mptn_source_proof(&learned, "bob", &lu, &cp),
            MptnSourceProof::Verified
        );
        assert_eq!(
            mptn_source_proof(&learned, "bob", &lu, &other_cp),
            MptnSourceProof::Mismatch
        );

        discovery.withdraw_all().unwrap();
        learned.insert(
            "bob".to_owned(),
            discovery
                .take_changed_snapshot()
                .unwrap()
                .routes
                .into_iter()
                .collect(),
        );
        assert_eq!(
            mptn_source_proof(&learned, "bob", &lu, &cp),
            MptnSourceProof::Pending
        );
    }

    #[test]
    fn withdrawn_mptn_snapshot_removes_registry_and_upstream_export() {
        let config: RouterConfig = toml::from_str(
            "[[mptn]]\nprofile='gateway'\nid='mptn-a'\nlocal_ip='127.0.0.1'\npeer_ip='127.0.0.2'\n",
        )
        .unwrap();
        let lu: QualifiedName = "OWNNET.APP".parse().unwrap();
        let cp: QualifiedName = "OWNNET.HOSTCP".parse().unwrap();
        let mut discovery =
            crate::mptn_discovery::MptnDiscovery::new(Duration::from_secs(60)).unwrap();
        discovery.observe(lu.clone(), cp, Instant::now()).unwrap();
        let mut learned = HashMap::new();
        let mut fabric = AutomaticFabric::new();
        let proxies = AutoProxyMacs::from_ids(["mptn-a"]).unwrap();
        let mut exports = HashMap::new();
        let mut owner = HashMap::new();
        learned.insert(
            "mptn-a".to_owned(),
            discovery
                .take_changed_snapshot()
                .unwrap()
                .routes
                .into_iter()
                .collect(),
        );
        refresh_mptn_registry(&mut fabric, &config, &proxies, &learned).unwrap();
        refresh_mptn_exports(&learned, "OWNNET", &mut exports, &mut owner).unwrap();
        assert!(fabric
            .directory()
            .resolve_lu(&PortId::new("source"), &lu)
            .is_ok());
        assert_eq!(exports.len(), 1);
        for (cp, export) in exports.values() {
            assert_eq!(export.hosting_cp.as_ref(), Some(cp));
        }

        discovery.withdraw_all().unwrap();
        learned.insert(
            "mptn-a".to_owned(),
            discovery
                .take_changed_snapshot()
                .unwrap()
                .routes
                .into_iter()
                .collect(),
        );
        refresh_mptn_registry(&mut fabric, &config, &proxies, &learned).unwrap();
        refresh_mptn_exports(&learned, "OWNNET", &mut exports, &mut owner).unwrap();
        assert!(fabric
            .directory()
            .resolve_lu(&PortId::new("source"), &lu)
            .is_err());
        assert!(exports.is_empty());
        assert!(owner.is_empty());
    }

    #[test]
    fn mptn_exports_use_observed_cp_and_filter_upstream_netid() {
        let local_lu: QualifiedName = "OWNNET.APP".parse().unwrap();
        let local_cp: QualifiedName = "OWNNET.HOSTCP".parse().unwrap();
        let foreign_lu: QualifiedName = "OTHER.APP".parse().unwrap();
        let foreign_cp: QualifiedName = "OTHER.HOSTCP".parse().unwrap();
        let learned = HashMap::from([(
            "mptn-a".to_owned(),
            HashMap::from([
                (local_lu.clone(), local_cp.clone()),
                (foreign_lu, foreign_cp),
            ]),
        )]);
        let mut exports = HashMap::new();
        let mut owner = HashMap::new();
        assert!(refresh_mptn_exports(&learned, "OWNNET", &mut exports, &mut owner).unwrap());
        assert_eq!(exports.len(), 1);
        let (cp, reachability) = exports.get("mptn-a:OWNNET.APP").unwrap();
        assert_eq!(*cp, wire_name(&local_cp));
        assert_eq!(
            reachability.hosting_cp.as_ref(),
            Some(&wire_name(&local_cp))
        );
        assert_eq!(reachability.lu.as_ref(), Some(&wire_name(&local_lu)));
        assert_eq!(
            owner.get(&("OWNNET".into(), "APP".into())),
            Some(&"mptn-a".to_owned())
        );
        assert!(!refresh_mptn_exports(&learned, "OWNNET", &mut exports, &mut owner).unwrap());
    }

    #[test]
    fn mptn_local_registry_uses_observed_cp_without_configured_names() {
        let config: RouterConfig = toml::from_str(
            "[[mptn]]\nprofile='gateway'\nid='mptn-a'\nlocal_ip='127.0.0.1'\npeer_ip='127.0.0.2'\n",
        )
        .unwrap();
        let lu: QualifiedName = "OWNNET.APP".parse().unwrap();
        let cp: QualifiedName = "OWNNET.HOSTCP".parse().unwrap();
        let learned = HashMap::from([(
            "mptn-a".to_owned(),
            HashMap::from([(lu.clone(), cp.clone())]),
        )]);
        let mut fabric = AutomaticFabric::new();
        let proxies = AutoProxyMacs::from_ids(["mptn-a"]).unwrap();
        refresh_mptn_registry(&mut fabric, &config, &proxies, &learned).unwrap();
        let exports = fabric.directory().local_exports("OWNNET");
        assert!(exports
            .iter()
            .any(|route| route.key == RouteKey::ControlPoint(cp.clone())));
        assert!(exports.iter().any(|route| route.key
            == RouteKey::LogicalUnit {
                lu: lu.clone(),
                hosting_cp: cp.clone(),
            }));
        assert_eq!(
            fabric
                .directory()
                .resolve_lu(&PortId::new("source"), &lu)
                .unwrap(),
            PortId::new("mptn-a")
        );
    }

    #[test]
    fn registered_lus_join_the_ee_attachment_that_proves_their_cp() {
        let config: RouterConfig = toml::from_str(
            "[[hpr_ip]]\nid='ee'\nlocal_ip='127.0.0.1'\npeer_ip='127.0.0.2'\n\
             [[concentrator]]\nid='upstream'\nurl='ws://127.0.0.1:8081/router'\n",
        )
        .unwrap();
        let mut runner = AutoLocalSessionRunner::new(&config).unwrap();
        let ee_cp = QualifiedName::new("NETA", "EECP").unwrap();
        let app1 = RouteKey::LogicalUnit {
            lu: QualifiedName::new("NETA", "APP1").unwrap(),
            hosting_cp: ee_cp.clone(),
        };
        let exported = |runner: &AutoLocalSessionRunner| {
            runner
                .local_exports("NETA")
                .iter()
                .any(|entry| entry.key == app1)
        };
        let mut registered = RegisteredLus::new();
        registered.insert(
            ("NETA".into(), "EECP".into()),
            [("NETA".into(), "APP1".into())].into(),
        );
        // Registered before the EE link is up: nothing to add it to.
        runner.apply_registered(registered.clone()).unwrap();
        assert!(runner.take_registered_changed());
        assert!(!exported(&runner));
        // The link's proof of its CP brings the LU in, as LU 6.2.
        runner
            .replace_ee_records(
                "ee",
                vec![RouteRecord::from(RouteKey::ControlPoint(ee_cp.clone()))],
            )
            .unwrap();
        assert!(exported(&runner));
        let (_, lus) = runner.exports("NETA");
        assert!(lus.iter().any(|lu| lu.lu
            == Some(wire::SnaName {
                netid: "NETA".into(),
                name: "APP1".into()
            })
            && lu.supported_types == vec![wire::LuType::LuType62 as i32]));
        // The EE peer resets: its proof goes, and the LU with it; the
        // proof comes back while the registration persists, and so does
        // the LU.
        assert!(runner.withdraw_ee_records("ee").unwrap());
        assert!(!exported(&runner));
        runner
            .replace_ee_records(
                "ee",
                vec![RouteRecord::from(RouteKey::ControlPoint(ee_cp.clone()))],
            )
            .unwrap();
        assert!(exported(&runner));
        // A withdrawn registration, or the lost concentrator, removes it.
        runner.apply_registered(RegisteredLus::new()).unwrap();
        assert!(runner.take_registered_changed());
        assert!(!exported(&runner));
        runner.apply_registered(registered).unwrap();
        assert!(exported(&runner));
        runner.on_hub_lost().unwrap();
        assert!(!exported(&runner));
        // The EE proof itself stays.
        assert!(runner.ee_link_active(&wire::SnaName {
            netid: "NETA".into(),
            name: "EECP".into()
        }));
    }

    #[test]
    fn mptn_lu_selection_rejects_ee_upstream_and_llc_collisions() {
        let config: RouterConfig = toml::from_str(
            "[[hpr_ip]]\nid='ee'\nlocal_ip='127.0.0.1'\npeer_ip='127.0.0.2'\n\
             [[concentrator]]\nid='upstream'\nurl='ws://127.0.0.1:8081/router'\n",
        )
        .unwrap();
        let mut runner = AutoLocalSessionRunner::new(&config).unwrap();
        let lu = QualifiedName::new("NETA", "TARGET").unwrap();
        let ee_cp = QualifiedName::new("NETA", "EECP").unwrap();
        let llc_cp = QualifiedName::new("NETA", "LLCCP").unwrap();
        let route = |cp: &QualifiedName| RouteRecord {
            key: RouteKey::LogicalUnit {
                lu: lu.clone(),
                hosting_cp: cp.clone(),
            },
            supported_types: vec![LuType::Lu62],
        };
        let ingress = PortId::new("mptn-source");
        runner
            .fabric
            .directory_mut()
            .replace_upstream(
                PortId::new("upstream"),
                [RouteAddress::LogicalUnit {
                    netid: "NETA".into(),
                    cp: Some("REMOTE".into()),
                    name: "TARGET".into(),
                }],
            )
            .unwrap();
        assert_eq!(
            runner.fabric.directory().resolve_lu(&ingress, &lu).unwrap(),
            PortId::new("upstream")
        );
        assert!(runner
            .replace_ee_records(
                "ee",
                vec![
                    RouteRecord::from(RouteKey::ControlPoint(ee_cp.clone())),
                    route(&ee_cp)
                ],
            )
            .unwrap());
        assert_eq!(
            runner
                .fabric
                .directory()
                .resolve_lu(&ingress, &lu)
                .unwrap_err()
                .kind(),
            io::ErrorKind::AlreadyExists
        );
        assert!(runner.local_exports("NETA").iter().all(|entry| {
            !matches!(&entry.key, RouteKey::LogicalUnit { lu: entry_lu, .. } if entry_lu == &lu)
        }));
        assert!(runner.withdraw_ee_records("ee").unwrap());
        assert_eq!(
            runner.fabric.directory().resolve_lu(&ingress, &lu).unwrap(),
            PortId::new("upstream")
        );

        runner
            .fabric
            .directory_mut()
            .replace_local_records(
                PortId::new("llc-target"),
                vec![
                    RouteRecord::from(RouteKey::ControlPoint(llc_cp.clone())),
                    route(&llc_cp),
                ],
            )
            .unwrap();
        assert_eq!(
            runner
                .fabric
                .directory()
                .resolve_lu(&ingress, &lu)
                .unwrap_err()
                .kind(),
            io::ErrorKind::AlreadyExists
        );
        runner
            .fabric
            .directory_mut()
            .withdraw(&PortId::new("llc-target"))
            .unwrap();
        assert_eq!(
            runner.fabric.directory().resolve_lu(&ingress, &lu).unwrap(),
            PortId::new("upstream")
        );
    }

    #[test]
    fn invalid_lu_observation_does_not_remove_verified_cp_or_routes() {
        let attachment = PortId::new("llc-a");
        let owner = association("fabric", 7);
        let mut proofs = LlcProofRegistry::default();
        proofs
            .observe_cp(&attachment, owner.clone(), "LOCAL.CPA")
            .unwrap();
        observe_proof(
            &mut proofs,
            &attachment,
            owner.clone(),
            IdentityObservation::LogicalUnit("OTHER.LUA".into()),
        )
        .unwrap();
        observe_proof(
            &mut proofs,
            &attachment,
            owner.clone(),
            IdentityObservation::LogicalUnit("bad-name".into()),
        )
        .unwrap();
        let snapshot = proofs.snapshot(&attachment).unwrap();
        assert_eq!(snapshot.cp, QualifiedName::new("LOCAL", "CPA").unwrap());
        assert!(snapshot.lus.is_empty());
        observe_proof(
            &mut proofs,
            &attachment,
            owner,
            IdentityObservation::LogicalUnit("LOCAL.LUA".into()),
        )
        .unwrap();
        assert_eq!(
            proofs.snapshot(&attachment).unwrap().lus,
            vec![QualifiedName::new("LOCAL", "LUA").unwrap()]
        );
    }

    #[test]
    fn hub_loss_withdraws_upstream_but_keeps_local_discovery() {
        let config: RouterConfig = toml::from_str(
            "[[concentrator]]\nid = 'upstream'\nurl = 'ws://127.0.0.1:8081/router'\n",
        )
        .unwrap();
        let mut runner = AutoLocalSessionRunner::new(&config).unwrap();
        let local_cp = QualifiedName::new("LOCAL", "CPA").unwrap();
        let local_lu = QualifiedName::new("LOCAL", "LUA").unwrap();
        runner
            .fabric
            .directory_mut()
            .replace_local_records(
                PortId::new("llc-a"),
                vec![
                    RouteRecord::from(RouteKey::ControlPoint(local_cp.clone())),
                    RouteRecord {
                        key: RouteKey::LogicalUnit {
                            lu: local_lu.clone(),
                            hosting_cp: local_cp.clone(),
                        },
                        supported_types: vec![LuType::Lu7],
                    },
                ],
            )
            .unwrap();
        runner
            .fabric
            .directory_mut()
            .replace_upstream(
                PortId::new("upstream"),
                [RouteAddress::ControlPoint {
                    netid: "REMOTE".into(),
                    name: "CPB".into(),
                }],
            )
            .unwrap();

        runner.on_hub_lost().unwrap();
        runner.poll_local(None).unwrap();
        let (cps, lus) = runner.exports("LOCAL");
        assert_eq!(cps, vec![wire_name(&local_cp)]);
        assert_eq!(lus.len(), 1);
        assert_eq!(lus[0].lu, Some(wire_name(&local_lu)));
        assert!(lus[0].hosting_cp.is_some());
        assert_eq!(lus[0].supported_types, vec![wire::LuType::LuType7 as i32]);
        assert!(runner.exports("REMOTE").0.is_empty());
        assert_eq!(
            runner
                .fabric
                .resolve(
                    &PortId::new("llc-a"),
                    &RouteAddress::ControlPoint {
                        netid: "REMOTE".into(),
                        name: "CPB".into(),
                    },
                )
                .unwrap_err()
                .kind(),
            io::ErrorKind::NotFound
        );
    }

    fn on_demand_state(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("snusnu-auto-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        dir.join("guests.json")
    }

    fn advertised(proofs: &LlcProofRegistry, attachment: &PortId) -> Vec<RouteKey> {
        let mut bridge = AutoLlcWsBridge::default();
        bridge
            .register(
                attachment.clone(),
                "tap0".into(),
                [0, 0x20, 0x35, 0xb5, 0xea, 0xa9],
            )
            .unwrap();
        reconcile_proofs(proofs, &mut bridge, std::iter::once(attachment.clone())).unwrap();
        let mut keys: Vec<RouteKey> = bridge
            .route_records(attachment)
            .unwrap()
            .into_iter()
            .map(|record| record.key)
            .collect();
        keys.sort_by_key(|key| format!("{key:?}"));
        keys
    }

    #[test]
    fn dropped_guest_link_stays_advertised_across_restart_until_expiry() {
        let config: RouterConfig = toml::from_str(
            "[[concentrator]]\nid = 'upstream'\nurl = 'ws://127.0.0.1:8081/router'\n",
        )
        .unwrap();
        let path = on_demand_state("restart");
        let week = Duration::from_secs(7 * 86400);
        let attachment = PortId::new("slonky");
        let owner = association("llc_upstream", 7);
        let mut proofs = LlcProofRegistry::default();
        let mut guests = OnDemandGuests::load(Some(path.clone()), week);
        // XID3 proves the CP, a guest BIND proves its LU.
        proofs
            .observe_cp(&attachment, owner.clone(), "CYBER.SLONKY")
            .unwrap();
        observe_guest_contact(
            &mut proofs,
            &mut guests,
            &config,
            &attachment,
            "CYBER.SLONKY",
        );
        proofs
            .observe_lu62(&attachment, &owner, "CYBER.SLONKY")
            .unwrap();
        let live = advertised(&proofs, &attachment);
        assert_eq!(live.len(), 2);
        // The guest drops its idle link.
        remember_association(&mut proofs, &mut guests, &attachment, &owner);
        proofs.withdraw(&attachment, &owner);
        assert_eq!(advertised(&proofs, &attachment), live);
        // A restarted router restores the guest from its state file.
        let mut restarted = LlcProofRegistry::default();
        let mut reloaded = OnDemandGuests::load(Some(path.clone()), week);
        reloaded.apply(&mut restarted, &attachment);
        assert_eq!(advertised(&restarted, &attachment), live);
        // A week without contact withdraws it.
        let expired = reloaded.expire(SystemTime::now() + week + Duration::from_secs(120));
        assert_eq!(expired, vec!["slonky".to_owned()]);
        assert!(restarted.withdraw(&attachment, &remembered_association()));
        assert!(advertised(&restarted, &attachment).is_empty());
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    fn q(value: &str) -> QualifiedName {
        value.parse().unwrap()
    }

    #[test]
    fn llc_learned_lu_keeps_its_time_across_relink_and_restart_then_expires() {
        let config: RouterConfig = toml::from_str(
            "[[concentrator]]\nid = 'upstream'\nurl = 'ws://127.0.0.1:8081/router'\n",
        )
        .unwrap();
        let path = on_demand_state("learned-relink");
        let week = Duration::from_secs(7 * 86400);
        let day_ms = 86_400_000;
        let now = crate::local_status::now_ms();
        let six_days_ago = now - 6 * day_ms;
        let attachment = PortId::new("guest-a");
        let first = association("llc_upstream", 1);
        let mut proofs = LlcProofRegistry::with_learned_expiry(week);
        let mut guests = OnDemandGuests::load(Some(path.clone()), week).with_lu_expiry(week);
        proofs
            .observe_cp(&attachment, first.clone(), "NETA.CPA")
            .unwrap();
        observe_guest_contact(&mut proofs, &mut guests, &config, &attachment, "NETA.CPA");
        // A BIND named NETA.LUA six days ago.
        proofs
            .observe_lu_at(&attachment, &first, "NETA.LUA", six_days_ago)
            .unwrap();
        proofs
            .observe_lu62(&attachment, &first, "NETA.CPA")
            .unwrap();
        let lua = RouteKey::LogicalUnit {
            lu: q("NETA.LUA"),
            hosting_cp: q("NETA.CPA"),
        };
        assert!(advertised(&proofs, &attachment).contains(&lua));
        // The link drops and the same CP comes back on a new link.
        remember_association(&mut proofs, &mut guests, &attachment, &first);
        proofs.withdraw(&attachment, &first);
        let second = association("llc_upstream", 2);
        proofs
            .observe_cp(&attachment, second.clone(), "NETA.CPA")
            .unwrap();
        observe_guest_contact(&mut proofs, &mut guests, &config, &attachment, "NETA.CPA");
        assert!(advertised(&proofs, &attachment).contains(&lua));
        assert_eq!(
            proofs.association_seen(&attachment, &remembered_association())[&q("NETA.LUA")],
            six_days_ago
        );
        // A restarted router restores it with the same time.
        let mut restarted = LlcProofRegistry::with_learned_expiry(week);
        let mut reloaded = OnDemandGuests::load(Some(path.clone()), week).with_lu_expiry(week);
        reloaded.apply(&mut restarted, &attachment);
        assert!(advertised(&restarted, &attachment).contains(&lua));
        assert_eq!(
            restarted.association_seen(&attachment, &remembered_association())[&q("NETA.LUA")],
            six_days_ago
        );
        // Two days on, its week has passed: it goes, the CP stays.
        let later = SystemTime::now() + Duration::from_secs(2 * 86400);
        assert_eq!(
            restarted.expire_lus(now + 2 * day_ms),
            vec![attachment.clone()]
        );
        assert_eq!(reloaded.expire_lus(later), vec!["guest-a".to_owned()]);
        reloaded.apply(&mut restarted, &attachment);
        let keys = advertised(&restarted, &attachment);
        assert!(!keys.contains(&lua));
        assert!(keys.contains(&RouteKey::ControlPoint(q("NETA.CPA"))));
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn lu_sightings_count_only_for_a_live_verified_local_cp() {
        let config: RouterConfig = toml::from_str(
            "[[hpr_ip]]\nid = 'ee'\nlocal_ip = '127.0.0.1'\npeer_ip = '127.0.0.2'\n\
             [[concentrator]]\nid = 'upstream'\nurl = 'ws://127.0.0.1:8081/router'\n",
        )
        .unwrap();
        let mut runner = AutoLocalSessionRunner::new(&config).unwrap();
        let attachment = PortId::new("guest-a");
        // As for an `[[llc]]` attachment (no interface needed here).
        runner
            .bridge
            .register(attachment.clone(), "tap0".into(), [2, 0, 0, 0, 0, 1])
            .unwrap();
        // The attachment's records, as published for an `[[llc]]` one.
        let exported = |runner: &AutoLocalSessionRunner, lu: &str, cp: &str| {
            let key = RouteKey::LogicalUnit {
                lu: q(lu),
                hosting_cp: q(cp),
            };
            runner
                .bridge
                .route_records(&PortId::new("guest-a"))
                .unwrap()
                .iter()
                .any(|record| record.key == key)
        };
        // No local attachment verifies the CP yet.
        runner
            .apply_sightings(vec![(q("NETA.CPA"), q("NETA.LUA"))])
            .unwrap();
        assert!(!runner.take_registered_changed());
        assert!(!exported(&runner, "NETA.LUA", "NETA.CPA"));

        let live = association("llc_upstream", 1);
        runner
            .proofs
            .observe_cp(&attachment, live.clone(), "NETA.CPA")
            .unwrap();
        runner
            .apply_sightings(vec![
                (q("NETA.CPA"), q("NETA.LUA")),
                (q("NETA.CPB"), q("NETA.LUB")),
            ])
            .unwrap();
        assert!(runner.take_registered_changed());
        assert!(exported(&runner, "NETA.LUA", "NETA.CPA"));
        assert!(!exported(&runner, "NETA.LUB", "NETA.CPB"));
        // It is remembered as a BIND would be.
        assert!(runner
            .on_demand
            .record("guest-a")
            .unwrap()
            .lu62
            .contains("NETA.LUA"));
        // A second sighting only refreshes it.
        runner
            .apply_sightings(vec![(q("NETA.CPA"), q("NETA.LUA"))])
            .unwrap();
        assert!(!runner.take_registered_changed());

        // A remembered identity alone is not a live proof.
        runner.proofs.withdraw(&attachment, &live);
        runner
            .apply_sightings(vec![(q("NETA.CPA"), q("NETA.LUC"))])
            .unwrap();
        assert!(!exported(&runner, "NETA.LUC", "NETA.CPA"));

        // A verified EE CP gets its sightings through its runtime.
        runner
            .replace_ee_records(
                "ee",
                vec![RouteRecord::from(RouteKey::ControlPoint(q("NETA.EECP")))],
            )
            .unwrap();
        runner
            .apply_sightings(vec![
                (q("NETA.EECP"), q("NETA.LUE")),
                (q("NETA.EECP"), q("NETA.LUF")),
            ])
            .unwrap();
        assert!(runner.take_ee_sightings(&q("NETA.CPA")).is_empty());
        assert_eq!(
            runner.take_ee_sightings(&q("NETA.EECP")),
            vec![q("NETA.LUE"), q("NETA.LUF")]
        );
        assert!(runner.take_ee_sightings(&q("NETA.EECP")).is_empty());
        // Ones its runtime did not take go with the next pass.
        runner
            .apply_sightings(vec![(q("NETA.EECP"), q("NETA.LUG"))])
            .unwrap();
        runner.apply_sightings(Vec::new()).unwrap();
        assert!(runner.take_ee_sightings(&q("NETA.EECP")).is_empty());
        // Once the EE link is gone its CP is no longer verified.
        runner.withdraw_ee_records("ee").unwrap();
        runner
            .apply_sightings(vec![(q("NETA.EECP"), q("NETA.LUH"))])
            .unwrap();
        assert!(runner.take_ee_sightings(&q("NETA.EECP")).is_empty());
    }

    #[test]
    fn guest_xid3_with_another_cp_replaces_remembered_and_configured_identities() {
        let config: RouterConfig = toml::from_str(
            "[[llc]]\nid = 'slonky'\ninterface = 'ens160'\nguest_mac = '00:20:35:b5:ea:a9'\nlocal_cp = 'CYBER.OLD'\n\n[[concentrator]]\nid = 'upstream'\nurl = 'ws://127.0.0.1:8081/router'\n",
        )
        .unwrap();
        let attachment = PortId::new("slonky");
        let mut proofs = LlcProofRegistry::default();
        let mut guests = OnDemandGuests::load(None, Duration::from_secs(86400));
        proofs
            .observe_cp(&attachment, configured_association(), "CYBER.OLD")
            .unwrap();
        guests.remember(
            "slonky",
            "CYBER.OLD",
            ["CYBER.APP".into()],
            [],
            SystemTime::now(),
        );
        guests.apply(&mut proofs, &attachment);
        proofs
            .observe_cp(&attachment, association("llc_upstream", 1), "CYBER.NEW")
            .unwrap();
        // Conflicting CPs fail closed until the stale identity goes.
        assert!(proofs.snapshot(&attachment).is_none());
        observe_guest_contact(&mut proofs, &mut guests, &config, &attachment, "CYBER.NEW");
        let snapshot = proofs.snapshot(&attachment).unwrap();
        assert_eq!(snapshot.cp, "CYBER.NEW".parse().unwrap());
        assert!(snapshot.lus.is_empty());
        assert_eq!(guests.record("slonky").unwrap().cp, "CYBER.NEW");
    }

    #[test]
    fn on_demand_settings_default_to_a_week_next_to_the_config() {
        let mut config: RouterConfig = toml::from_str("").unwrap();
        assert_eq!(config.on_demand_expiry(), Duration::from_secs(7 * 86400));
        assert_eq!(config.on_demand_state_file(), None);
        config.path = Some("/etc/snusnu/router.toml".into());
        assert_eq!(
            config.on_demand_state_file(),
            Some("/etc/snusnu/router.guests.json".into())
        );
        let config: RouterConfig =
            toml::from_str("[on_demand]\nexpiry_days = 0\nstate_file = '/var/lib/x.json'\n")
                .unwrap();
        assert!(config.on_demand_expiry().is_zero());
        assert_eq!(
            config.on_demand_state_file(),
            Some("/var/lib/x.json".into())
        );
    }

    /// `[state] dir` holds both state files; `[on_demand] state_file` still
    /// overrides the guests file. `--state-dir` beats `[state]`, which
    /// beats systemd's STATE_DIRECTORY (first entry), and the directory is
    /// created private.
    #[test]
    fn state_files_follow_the_state_directory() {
        use std::os::unix::fs::PermissionsExt;
        let mut config: RouterConfig =
            toml::from_str("[state]\ndir = '/var/lib/snusnu-router'\n").unwrap();
        config.path = Some("/etc/snusnu-router.toml".into());
        assert_eq!(
            config.peer_cache_file(),
            Some("/var/lib/snusnu-router/peers.toml".into())
        );
        assert_eq!(
            config.on_demand_state_file(),
            Some("/var/lib/snusnu-router/guests.json".into())
        );
        let mut beside: RouterConfig = toml::from_str("").unwrap();
        beside.path = Some("/etc/snusnu-router.toml".into());
        assert_eq!(
            beside.peer_cache_file(),
            Some("/etc/snusnu-router.peers.toml".into())
        );
        let overridden: RouterConfig = toml::from_str(
            "[state]\ndir = '/var/lib/r'\n[on_demand]\nstate_file = '/srv/g.json'\n",
        )
        .unwrap();
        assert_eq!(
            overridden.on_demand_state_file(),
            Some("/srv/g.json".into())
        );

        let base = std::env::temp_dir().join(format!("snusnu-state-{}", std::process::id()));
        let (flag, table, systemd) = (base.join("flag"), base.join("table"), base.join("systemd"));
        let systemd_env = Some(format!("{}:/other", systemd.display()));
        let mut config: RouterConfig =
            toml::from_str(&format!("[state]\ndir = '{}'\n", table.display())).unwrap();
        config
            .resolve_state_dir(Some(flag.clone()), systemd_env.clone())
            .unwrap();
        assert_eq!(config.state.dir.as_deref(), Some(flag.as_path()));
        let mut config: RouterConfig =
            toml::from_str(&format!("[state]\ndir = '{}'\n", table.display())).unwrap();
        config.resolve_state_dir(None, systemd_env.clone()).unwrap();
        assert_eq!(config.state.dir.as_deref(), Some(table.as_path()));
        let mut config: RouterConfig = toml::from_str("").unwrap();
        config.resolve_state_dir(None, systemd_env).unwrap();
        assert_eq!(config.state.dir.as_deref(), Some(systemd.as_path()));
        let mode = std::fs::metadata(&systemd).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o700);
        let mut config: RouterConfig = toml::from_str("").unwrap();
        config.resolve_state_dir(None, None).unwrap();
        assert_eq!(config.state.dir, None);
        std::fs::remove_dir_all(&base).unwrap();
    }

    #[test]
    fn llc_route_survives_one_association_closing_and_withdraws_on_last() {
        let attachment = PortId::new("llc-a");
        let mut bridge = AutoLlcWsBridge::default();
        bridge
            .register(attachment.clone(), "tap0".into(), [2, 0, 0, 0, 0, 1])
            .unwrap();
        let mut proofs = LlcProofRegistry::default();
        for session in [1, 2] {
            proofs
                .observe_cp(&attachment, association("fabric", session), "LOCAL.CPA")
                .unwrap();
        }
        assert!(
            reconcile_proofs(&proofs, &mut bridge, std::iter::once(attachment.clone())).unwrap()
        );
        assert_eq!(bridge.observed_cp(&attachment).unwrap().name, "CPA");
        proofs.withdraw(&attachment, &association("fabric", 1));
        assert!(
            !reconcile_proofs(&proofs, &mut bridge, std::iter::once(attachment.clone())).unwrap()
        );
        assert_eq!(bridge.observed_cp(&attachment).unwrap().name, "CPA");
        proofs.withdraw(&attachment, &association("fabric", 2));
        assert!(
            reconcile_proofs(&proofs, &mut bridge, std::iter::once(attachment.clone())).unwrap()
        );
        assert!(bridge.observed_cp(&attachment).is_none());
    }

    #[test]
    fn local_publication_preserves_lu7_and_excludes_other_netids_and_upstream() {
        let mut directory = crate::routing::AutomaticDirectory::default();
        let local_cp = QualifiedName::new("LOCAL", "CP1").unwrap();
        let local_lu = QualifiedName::new("LOCAL", "PRINTER").unwrap();
        directory
            .replace_local_records(
                PortId::new("llc-a"),
                vec![
                    RouteRecord::from(RouteKey::ControlPoint(local_cp.clone())),
                    RouteRecord {
                        key: RouteKey::LogicalUnit {
                            lu: local_lu.clone(),
                            hosting_cp: local_cp.clone(),
                        },
                        supported_types: vec![LuType::Lu7],
                    },
                ],
            )
            .unwrap();
        directory
            .replace_upstream(
                PortId::new("concentrator"),
                [RouteAddress::ControlPoint {
                    netid: "LOCAL".into(),
                    name: "REMOTE".into(),
                }],
            )
            .unwrap();
        let (cps, lus) = publication_records(&directory, "LOCAL");
        assert_eq!(cps, vec![wire_name(&local_cp)]);
        assert_eq!(lus.len(), 1);
        assert_eq!(lus[0].lu, Some(wire_name(&local_lu)));
        assert!(lus[0].hosting_cp.is_some());
        assert_eq!(lus[0].supported_types, vec![wire::LuType::LuType7 as i32]);
        assert_eq!(publication_records(&directory, "OTHER"), (vec![], vec![]));
    }

    #[test]
    fn ambiguous_local_identity_is_not_published() {
        let mut directory = crate::routing::AutomaticDirectory::default();
        let cp = QualifiedName::new("LOCAL", "CP1").unwrap();
        for attachment in ["llc-a", "mptn-b"] {
            directory
                .replace_local_records(
                    PortId::new(attachment),
                    vec![RouteRecord::from(RouteKey::ControlPoint(cp.clone()))],
                )
                .unwrap();
        }
        assert!(publication_records(&directory, "LOCAL").0.is_empty());
    }

    #[test]
    fn automatic_mptn_lu62_uses_session_profile_and_rejects_cp_or_untyped_lu() {
        let lu = wire::LuReachability {
            lu: Some(wire::SnaName {
                netid: "SOLNET".into(),
                name: "SNAB".into(),
            }),
            hosting_cp: Some(wire::SnaName {
                netid: "SOLNET".into(),
                name: "SNAB".into(),
            }),
            supported_types: vec![wire::LuType::LuType62 as i32],
        };
        let mut route = wire::RouteExport {
            network_node: false,
            hpr: false,
            cp_cp_rebind: false,
            native_only: false,
            id: 1,
            generation: 1,
            resource: Some(wire::route_export::Resource::LogicalUnit(lu.clone())),
        };
        assert!(require_session_v1_target(&route).is_ok());
        route.resource = Some(wire::route_export::Resource::ControlPoint(
            lu.hosting_cp.unwrap(),
        ));
        assert_eq!(
            require_session_v1_target(&route).unwrap_err().kind(),
            io::ErrorKind::Unsupported
        );
        route.resource = Some(wire::route_export::Resource::LogicalUnit(
            wire::LuReachability {
                lu: lu.lu,
                hosting_cp: None,
                supported_types: Vec::new(),
            },
        ));
        assert_eq!(
            require_session_v1_target(&route).unwrap_err().kind(),
            io::ErrorKind::Unsupported
        );
    }
}
