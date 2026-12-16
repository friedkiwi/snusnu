//! One direct EE adjacency's bounded inbound HPR RTP connections.
//!
//! The opaque `EePort` relay remains separate. This adapter receives only
//! datagrams that `EeLdlcEndpoint` has already admitted by IP, SAP, and link
//! generation. It validates CS Topic and Switching Information before
//! creating RouteSetup, CP management, or bounded user RTP connections.

use std::{
    collections::{BTreeSet, HashMap},
    io,
    sync::atomic::{AtomicU64, Ordering},
};

use router_core::{
    hpr_control_bootstrap::{encode_network_name_component, HprControlBootstrap},
    hpr_ip_activation::Phase,
    hpr_rtp::RtpPacket,
    hpr_rtp_endpoint::{
        EndpointError, EndpointPath, EndpointPeer, InboundEndpointConfig, RtpInboundEndpoint,
    },
    hpr_rtp_outbound::{OutboundPhase, RtpOutboundEndpoint},
    hpr_rtp_outbound_setup::UserSetupConfig,
    hpr_rtp_setup::{classify_setup_topic, RtpLocalTarget, RtpSetupTopic},
    hpr_session_address::{RtpAssociationScope, RtpObservation},
    hpr_switching_path::{validate_inbound_switching_path, AuthorizedUserRoute, TrustedReturnPath},
    session::QualifiedName,
};
use transport_ip_sna::ee::{Datagram, LdlcKind};

use crate::ee_ldlc_endpoint::EeLdlcEndpoint;

const ASSIGNOR: u64 = 1 << 63;
const RESERVED: u64 = 1 << 62;
const MAX_MESSAGE_BYTES: usize = 1_048_576;
const MAX_WINDOW_BYTES: usize = 1_048_576;
const MAX_INBOUND_USER_RTP: usize = 64;
/// Locally originated user RTP connections on one EE link generation. Every
/// concentrator-started session with the same COS and route shares one.
const MAX_OUTBOUND_USER_RTP: usize = 8;
/// LU-LU sessions sharing one locally originated user RTP connection.
const MAX_SESSIONS_PER_USER_RTP: usize = 64;
const RETRANSMIT_TIMEOUT_US: u64 = 250_000;
/// Client Out-of-Band Bits (SNA Formats, X'0F' segment).
const REQUEST_DEACTIVATION: u16 = 0x0001;
const REPLY_OK: u16 = 0x8000;
const REPLY_REJECT: u16 = 0x8004;
/// After the partner's last message, keep the connection long enough to
/// acknowledge a retransmission of it: K x 4 x SHORT_REQ, with K = 6 and the
/// initial one-second round-trip estimate (SV40-1018 1.8.2.5.4).
const DALLY_US: u64 = 24_000_000;
/// The longest wait for a deactivation reply, or for the acknowledgement
/// of our last message, before the connection is dropped anyway.
const DEACTIVATION_TIMEOUT_US: u64 = 60_000_000;
static NEXT_TCID: AtomicU64 = AtomicU64::new(1);

fn invalid(reason: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, reason.into())
}

fn endpoint_error(error: EndpointError) -> io::Error {
    invalid(format!("invalid HPR RTP endpoint state: {error:?}"))
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(crate) enum RtpIngressKind {
    RouteSetup,
    RouteSetupOut,
    CpSvcMg,
    CpSvcMgOut,
    User,
    UserOut,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct RtpIngress {
    pub(crate) kind: RtpIngressKind,
    pub(crate) observation: RtpObservation,
    pub(crate) bytes: Vec<u8>,
}

/// What makes two sessions' RTP connections interchangeable: the same
/// COS/TPF and the same route to the same peer NCE (RouteSetup reply).
#[derive(Clone, Debug, Eq, PartialEq)]
struct UserRouteKey {
    cos_tpf: Vec<u8>,
    peer_nce_label: Vec<u8>,
    peer_nce_instance: [u8; 4],
    peer_link_label: Vec<u8>,
    maximum_packet_size: u16,
}

impl UserRouteKey {
    fn of(route: &UserSetupConfig) -> Self {
        Self {
            cos_tpf: route.cos_tpf.clone(),
            peer_nce_label: route.peer_nce_label.clone(),
            peer_nce_instance: route.peer_nce_instance,
            peer_link_label: route.peer_link_label.clone(),
            maximum_packet_size: route.maximum_packet_size,
        }
    }
}

/// One locally originated user RTP connection and the sessions holding it.
/// The first session's BIND rides the connection setup; later BINDs are
/// subsequent BINDs on the established connection. The connection is
/// released when its last session ends.
struct OutboundUserRtp {
    endpoint: RtpOutboundEndpoint,
    key: UserRouteKey,
    /// A private connection (CP management in hop-local mode) is never
    /// joined by another session.
    shared: bool,
    sessions: BTreeSet<u64>,
}

/// How a session obtained its outbound user RTP connection.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum UserOutLease {
    /// The session's BIND is in this new connection's setup.
    Opened(u64),
    /// The session joined an existing connection: it sends a subsequent
    /// BIND once the connection is active.
    Joined(u64),
}

impl UserOutLease {
    pub(crate) fn id(self) -> u64 {
        match self {
            Self::Opened(id) | Self::Joined(id) => id,
        }
    }
}

/// Where an RTP connection is in its deactivation (SV40-1018 1.8.2.3).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Closing {
    /// Send these Client Out-of-Band Bits, with LMI when the flag is set.
    Send { bits: u16, last_message: bool },
    /// Send a forced deactivation: LM without Client Out-of-Band Bits
    /// (SV40-1018 1.8.2.3.3).
    Force,
    /// Our request is out; the partner replies OK with LMI, or rejects.
    AwaitReply { since_us: u64 },
    /// Our last message is out; forget the connection once it is acked.
    AwaitLastAck { since_us: u64 },
    /// The partner's last message arrived and was acknowledged.
    Dally { until_us: u64 },
}

/// The send side shared by both endpoint types, for deactivation.
trait DeactivatingEndpoint {
    fn priority(&self) -> u8;
    fn prepare_client_bits(
        &mut self,
        bits: u16,
        last_message: bool,
        now_us: u64,
    ) -> Result<Vec<u8>, EndpointError>;
    fn prepare_forced(&mut self, now_us: u64) -> Result<Vec<u8>, EndpointError>;
    fn confirm_message_sent(&mut self, nlp: &[u8], now_us: u64) -> Result<(), EndpointError>;
    fn cancel_unsent_message(&mut self, nlp: &[u8]) -> Result<(), EndpointError>;
    fn last_message_acknowledged(&self) -> bool;
}

macro_rules! deactivating_endpoint {
    ($endpoint:ty) => {
        impl DeactivatingEndpoint for $endpoint {
            fn priority(&self) -> u8 {
                <$endpoint>::priority(self)
            }
            fn prepare_client_bits(
                &mut self,
                bits: u16,
                last_message: bool,
                now_us: u64,
            ) -> Result<Vec<u8>, EndpointError> {
                <$endpoint>::prepare_client_bits(self, bits, last_message, now_us)
            }
            fn prepare_forced(&mut self, now_us: u64) -> Result<Vec<u8>, EndpointError> {
                <$endpoint>::prepare_forced_deactivation(self, now_us)
            }
            fn confirm_message_sent(
                &mut self,
                nlp: &[u8],
                now_us: u64,
            ) -> Result<(), EndpointError> {
                <$endpoint>::confirm_message_sent(self, nlp, now_us)
            }
            fn cancel_unsent_message(&mut self, nlp: &[u8]) -> Result<(), EndpointError> {
                <$endpoint>::cancel_unsent_message(self, nlp)
            }
            fn last_message_acknowledged(&self) -> bool {
                <$endpoint>::last_message_acknowledged(self)
            }
        }
    };
}
deactivating_endpoint!(RtpInboundEndpoint);
deactivating_endpoint!(RtpOutboundEndpoint);

/// One deactivation step on `endpoint`. Returns the next state; `None`
/// ends the deactivation with the connection kept, and `Err(())` means the
/// connection is to be forgotten now.
fn advance_closing(
    ee: &EeLdlcEndpoint,
    endpoint: &mut dyn DeactivatingEndpoint,
    state: Closing,
    now_us: u64,
) -> io::Result<Result<Option<Closing>, ()>> {
    match state {
        Closing::Send { .. } | Closing::Force => {
            let (bits, last_message) = match state {
                Closing::Send { bits, last_message } => (Some(bits), last_message),
                _ => (None, true),
            };
            let prepared = match bits {
                Some(bits) => endpoint.prepare_client_bits(bits, last_message, now_us),
                None => endpoint.prepare_forced(now_us),
            };
            let packet = match prepared {
                Ok(packet) => packet,
                // Session data or the send rate holds it for a later tick.
                Err(error) if send_deferred(&error) || error == EndpointError::WrongPhase => {
                    return Ok(Ok(Some(state)))
                }
                Err(_) => return Ok(Err(())),
            };
            match ee.send_nlp(12004 - u16::from(endpoint.priority()), &packet) {
                Ok(()) => endpoint
                    .confirm_message_sent(&packet, now_us)
                    .map_err(endpoint_error)?,
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    endpoint
                        .cancel_unsent_message(&packet)
                        .map_err(endpoint_error)?;
                    return Ok(Ok(Some(state)));
                }
                Err(error) => return Err(error),
            }
            Ok(Ok(if last_message {
                Some(Closing::AwaitLastAck { since_us: now_us })
            } else if bits == Some(REQUEST_DEACTIVATION) {
                Some(Closing::AwaitReply { since_us: now_us })
            } else {
                None
            }))
        }
        Closing::AwaitLastAck { since_us } => Ok(
            if endpoint.last_message_acknowledged()
                || now_us.saturating_sub(since_us) >= DEACTIVATION_TIMEOUT_US
            {
                Err(())
            } else {
                Ok(Some(state))
            },
        ),
        Closing::AwaitReply { since_us } => Ok(
            if now_us.saturating_sub(since_us) >= DEACTIVATION_TIMEOUT_US {
                Err(())
            } else {
                Ok(Some(state))
            },
        ),
        Closing::Dally { until_us } => Ok(if now_us >= until_us {
            Err(())
        } else {
            Ok(Some(state))
        }),
    }
}

pub(crate) struct HprRtpPort {
    bootstrap: HprControlBootstrap,
    route_setup: Option<RtpInboundEndpoint>,
    route_setup_out: Option<RtpOutboundEndpoint>,
    cp_svc_mg: Option<RtpInboundEndpoint>,
    cp_svc_mg_out: Option<RtpOutboundEndpoint>,
    user: Option<RtpInboundEndpoint>,
    previous_users: Vec<RtpInboundEndpoint>,
    user_out: Vec<OutboundUserRtp>,
    authorized_user_routes: Vec<AuthorizedUserRoute>,
    user_targets: HashMap<u64, QualifiedName>,
    /// Connections being deactivated: inbound ones by our assigned TCID,
    /// outbound ones by origin TCID (0 for the single CP and RouteSetup
    /// connections), each with its kind.
    closing: HashMap<(RtpIngressKind, u64), Closing>,
    /// The router is stopping: CP-CP connections are deactivated too.
    shutting_down: bool,
    /// Connections whose deactivation was requested at shutdown: each is
    /// requested once; a rejected one is left to the partner, or forced.
    shutdown_requests: std::collections::HashSet<(RtpIngressKind, u64)>,
}

impl HprRtpPort {
    pub(crate) fn new(bootstrap: HprControlBootstrap) -> Self {
        Self {
            bootstrap,
            route_setup: None,
            route_setup_out: None,
            cp_svc_mg: None,
            cp_svc_mg_out: None,
            user: None,
            previous_users: Vec::new(),
            user_out: Vec::new(),
            authorized_user_routes: Vec::new(),
            user_targets: HashMap::new(),
            closing: HashMap::new(),
            shutting_down: false,
            shutdown_requests: std::collections::HashSet::new(),
        }
    }

    /// The router is stopping (SV40-1018 1.8.2.3): from now on the
    /// partner's requests to deactivate a CP-CP connection are accepted,
    /// and connections end on the partner's last message.
    pub(crate) fn begin_shutdown(&mut self) {
        self.shutting_down = true;
    }

    /// Once no session uses them, request deactivation of the user
    /// connections (`users`) and the CP-CP connection (`cp`) this router
    /// set up: it is the responsible endpoint (SV40-1018 1.8.2.3.2).
    /// RouteSetup connections end with the link (1.10.2.9.1).
    pub(crate) fn deactivate_idle_outbound(&mut self, users: bool, cp: bool) {
        let mut idle = self
            .user_out
            .iter()
            .filter(|entry| {
                users
                    && entry.sessions.is_empty()
                    && entry.endpoint.phase() == OutboundPhase::Active
            })
            .map(|entry| (RtpIngressKind::UserOut, entry.endpoint.origin_tcid()))
            .collect::<Vec<_>>();
        if cp
            && self
                .cp_svc_mg_out
                .as_ref()
                .is_some_and(|endpoint| endpoint.phase() == OutboundPhase::Active)
        {
            idle.push((RtpIngressKind::CpSvcMgOut, 0));
        }
        for key in idle {
            if !self.shutdown_requests.insert(key) {
                continue;
            }
            self.closing.entry(key).or_insert(Closing::Send {
                bits: REQUEST_DEACTIVATION,
                last_message: false,
            });
        }
    }

    /// Force down every user and CP-CP connection that is not already
    /// ending with a last message (SV40-1018 1.8.2.3.3). Used when an
    /// orderly deactivation does not finish within the shutdown bound.
    pub(crate) fn force_deactivation(&mut self) {
        let mut open = self
            .user
            .iter()
            .chain(&self.previous_users)
            .filter_map(RtpInboundEndpoint::assigned_tcid)
            .map(|id| (RtpIngressKind::User, id))
            .collect::<Vec<_>>();
        open.extend(
            self.cp_svc_mg
                .as_ref()
                .and_then(RtpInboundEndpoint::assigned_tcid)
                .map(|id| (RtpIngressKind::CpSvcMg, id)),
        );
        open.extend(
            self.user_out
                .iter()
                .filter(|entry| entry.endpoint.phase() == OutboundPhase::Active)
                .map(|entry| (RtpIngressKind::UserOut, entry.endpoint.origin_tcid())),
        );
        if self
            .cp_svc_mg_out
            .as_ref()
            .is_some_and(|endpoint| endpoint.phase() == OutboundPhase::Active)
        {
            open.push((RtpIngressKind::CpSvcMgOut, 0));
        }
        for key in open {
            let ending = matches!(
                self.closing.get(&key),
                Some(
                    Closing::AwaitLastAck { .. }
                        | Closing::Dally { .. }
                        | Closing::Send {
                            last_message: true,
                            ..
                        }
                )
            );
            if !ending {
                self.closing.insert(key, Closing::Force);
            }
        }
    }

    /// User and CP-CP connections still open from this side: neither
    /// ended by the partner's last message nor by our acknowledged one.
    /// RouteSetup connections are not counted; they end with the link.
    pub(crate) fn open_connections(&self) -> usize {
        let dallying = |key: (RtpIngressKind, u64)| {
            matches!(self.closing.get(&key), Some(Closing::Dally { .. }))
        };
        let inbound = self
            .user
            .iter()
            .chain(&self.previous_users)
            .filter_map(RtpInboundEndpoint::assigned_tcid)
            .map(|id| (RtpIngressKind::User, id))
            .chain(
                self.cp_svc_mg
                    .as_ref()
                    .and_then(RtpInboundEndpoint::assigned_tcid)
                    .map(|id| (RtpIngressKind::CpSvcMg, id)),
            )
            .filter(|key| !dallying(*key))
            .count();
        let outbound = self
            .user_out
            .iter()
            .map(|entry| (RtpIngressKind::UserOut, entry.endpoint.origin_tcid()))
            .chain(
                self.cp_svc_mg_out
                    .as_ref()
                    .map(|_| (RtpIngressKind::CpSvcMgOut, 0)),
            )
            .filter(|key| !dallying(*key))
            .count();
        inbound + outbound
    }

    /// Call only after the positive RouteSetup reply has reached the EE
    /// socket. Each target LU has a distinct local NCE allocation on this
    /// link generation, so a user setup can be pinned to one authorized LU.
    /// One LU may be reached with several classes of service (an IBM i
    /// network node sets up one route for SNASVCMG, another for the mode
    /// it then starts): each COS/TPF is its own authorization, on the LU's
    /// one NCE, and a user RTP setup matches the one with its COS/TPF.
    pub(crate) fn authorize_user_route(&mut self, route: AuthorizedUserRoute) -> io::Result<()> {
        if route.generation != self.bootstrap.generation
            || !route.target_netid_authorized(&self.bootstrap.local.cp)
            || route.tg_number == 0
            || route.return_link_label != self.bootstrap.local.link_label
            || route.maximum_packet_size > self.bootstrap.max_packet_size
        {
            return Err(invalid("invalid HPR user route authorization"));
        }
        let same_lu = |existing: &&AuthorizedUserRoute| existing.target_lu == route.target_lu;
        if let Some(existing) = self
            .authorized_user_routes
            .iter()
            .filter(same_lu)
            .find(|existing| existing.cos_tpf == route.cos_tpf)
        {
            return if existing == &route {
                Ok(())
            } else {
                Err(invalid("conflicting HPR user route authorization"))
            };
        }
        if self
            .authorized_user_routes
            .iter()
            .filter(same_lu)
            .any(|existing| {
                AuthorizedUserRoute {
                    cos_tpf: route.cos_tpf.clone(),
                    ..existing.clone()
                } != route
            })
        {
            return Err(invalid("conflicting HPR user route authorization"));
        }
        if self.authorized_user_routes.len() >= MAX_INBOUND_USER_RTP
            || self.authorized_user_routes.iter().any(|existing| {
                existing.target_lu != route.target_lu
                    && (existing.local_nce_label == route.local_nce_label
                        || existing.local_nce_instance == route.local_nce_instance)
            })
        {
            return Err(invalid(
                "HPR user route authorization limit or NCE collision",
            ));
        }
        self.authorized_user_routes.push(route);
        Ok(())
    }

    /// A user BIU may arrive on any of several RTP connections that the peer
    /// keeps open concurrently. Match the observed directional TCID instead
    /// of assigning every BIND to the most recently opened user connection.
    pub(crate) fn user_scope_for(
        &self,
        observation: &RtpObservation,
    ) -> Option<RtpAssociationScope> {
        if observation.generation != self.bootstrap.generation {
            return None;
        }
        self.user
            .iter()
            .chain(&self.previous_users)
            .find_map(|endpoint| {
                let scope = self.scope_for(endpoint)?;
                scope_matches_observation(scope, observation).then_some(scope)
            })
    }

    pub(crate) fn active_user_scopes(&self) -> Vec<RtpAssociationScope> {
        self.user
            .iter()
            .chain(&self.previous_users)
            .filter_map(|endpoint| self.scope_for(endpoint))
            .collect()
    }

    pub(crate) fn user_target_for(&self, observation: &RtpObservation) -> Option<&QualifiedName> {
        let scope = self.user_scope_for(observation)?;
        self.user_targets.get(&scope.initial_plu_tcid)
    }

    /// A path-switch request can omit the LU. Resolve its destination only
    /// through a previously authorized NCE whose user RTP is still live,
    /// and the authorization of the request's COS/TPF on it.
    pub(crate) fn active_authorized_route_for_nce(
        &self,
        nce_label: &[u8],
        cos_tpf: &[u8],
    ) -> Option<AuthorizedUserRoute> {
        let scopes = self.active_user_scopes();
        let mut matches = self.authorized_user_routes.iter().filter(|route| {
            route.local_nce_label == nce_label
                && route.cos_tpf == cos_tpf
                && scopes.iter().any(|scope| {
                    self.user_targets.get(&scope.initial_plu_tcid) == Some(&route.target_lu)
                })
        });
        let route = matches.next()?.clone();
        matches.next().is_none().then_some(route)
    }

    pub(crate) fn route_setup_scope(&self) -> Option<RtpAssociationScope> {
        self.scope_for(self.route_setup.as_ref()?)
    }

    /// Directional identifiers for the validated CP management RTP topic.
    /// The first qualified BIND uses the origin TCID; subsequent peer BIUs
    /// use our CIE-assigned TCID after the link generation is pinned.
    pub(crate) fn cp_scope(&self) -> Option<RtpAssociationScope> {
        self.scope_for(self.cp_svc_mg.as_ref()?)
    }

    pub(crate) fn cp_out_scope(&self) -> Option<RtpAssociationScope> {
        self.outbound_scope(self.cp_svc_mg_out.as_ref()?)
    }

    pub(crate) fn route_out_scope(&self) -> Option<RtpAssociationScope> {
        self.outbound_scope(self.route_setup_out.as_ref()?)
    }

    /// The directional identifiers of one outbound user connection, once
    /// the peer's CIE has assigned its TCID.
    pub(crate) fn user_out_scope(&self, id: u64) -> Option<RtpAssociationScope> {
        self.outbound_scope(&self.user_out_entry(id)?.endpoint)
    }

    /// The connection an inbound UserOut BIU arrived on.
    pub(crate) fn user_out_id(observation: &RtpObservation) -> u64 {
        observation.tcid | ASSIGNOR
    }

    fn user_out_entry(&self, id: u64) -> Option<&OutboundUserRtp> {
        self.user_out
            .iter()
            .find(|entry| entry.endpoint.origin_tcid() == id)
    }

    fn user_out_entry_mut(&mut self, id: u64) -> Option<&mut OutboundUserRtp> {
        self.user_out
            .iter_mut()
            .find(|entry| entry.endpoint.origin_tcid() == id)
    }

    /// A shared connection a new session can join without RouteSetup: HPR
    /// reuses an RTP connection for every session with the same COS and
    /// route. `route` is None before this session's own RouteSetup; the
    /// reverse path always requests #CONNECT over the one EE TG, so any
    /// shared connection on this link generation then has that COS and route.
    pub(crate) fn joinable_user_out(&self, route: Option<&UserSetupConfig>) -> Option<u64> {
        let key = route.map(UserRouteKey::of);
        self.user_out
            .iter()
            .find(|entry| {
                entry.shared
                    && entry.sessions.len() < MAX_SESSIONS_PER_USER_RTP
                    && key.as_ref().is_none_or(|key| &entry.key == key)
                    && !self
                        .closing
                        .contains_key(&(RtpIngressKind::UserOut, entry.endpoint.origin_tcid()))
            })
            .map(|entry| entry.endpoint.origin_tcid())
    }

    /// Hold an existing shared connection for `handle`.
    pub(crate) fn join_user_out(&mut self, id: u64, handle: u64) -> io::Result<UserOutLease> {
        if self.closing.contains_key(&(RtpIngressKind::UserOut, id)) {
            return Err(invalid("outbound HPR user RTP is being deactivated"));
        }
        let entry = self
            .user_out_entry_mut(id)
            .filter(|entry| entry.shared && entry.sessions.len() < MAX_SESSIONS_PER_USER_RTP)
            .ok_or_else(|| invalid("outbound HPR user RTP cannot be joined"))?;
        entry.sessions.insert(handle);
        Ok(UserOutLease::Joined(id))
    }

    /// End `handle`'s hold on a connection. When the last session leaves,
    /// we set the connection up, so we deactivate it: request, then await
    /// the peer's OK with its last message (SV40-1018 figure 8-9). A setup
    /// that never completed is simply forgotten.
    pub(crate) fn release_user_out(&mut self, id: u64, handle: u64) {
        let Some(entry) = self.user_out_entry_mut(id) else {
            return;
        };
        entry.sessions.remove(&handle);
        if !entry.sessions.is_empty() {
            return;
        }
        if entry.endpoint.phase() != OutboundPhase::Active {
            self.forget(RtpIngressKind::UserOut, id);
            return;
        }
        self.closing
            .entry((RtpIngressKind::UserOut, id))
            .or_insert(Closing::Send {
                bits: REQUEST_DEACTIVATION,
                last_message: false,
            });
    }

    /// Drop a connection and its deactivation state. User connections,
    /// and CP-CP ones deactivated at shutdown, are dropped; RouteSetup
    /// connections end with the EE link.
    fn forget(&mut self, kind: RtpIngressKind, id: u64) {
        self.closing.remove(&(kind, id));
        match kind {
            RtpIngressKind::CpSvcMg => {
                if self
                    .cp_svc_mg
                    .as_ref()
                    .is_some_and(|endpoint| endpoint.assigned_tcid() == Some(id))
                {
                    self.cp_svc_mg = None;
                    tracing::debug!(
                        generation = self.bootstrap.generation.get(),
                        "HPR CP-CP RTP connection deactivated"
                    );
                }
            }
            RtpIngressKind::CpSvcMgOut => {
                self.cp_svc_mg_out = None;
                tracing::debug!(
                    generation = self.bootstrap.generation.get(),
                    "HPR outbound CP-CP RTP connection deactivated"
                );
            }
            RtpIngressKind::UserOut => {
                self.user_out
                    .retain(|entry| entry.endpoint.origin_tcid() != id);
            }
            RtpIngressKind::User => {
                let origin = if self
                    .user
                    .as_ref()
                    .is_some_and(|user| user.assigned_tcid() == Some(id))
                {
                    self.user.take().and_then(|user| user.origin_tcid())
                } else {
                    let index = self
                        .previous_users
                        .iter()
                        .position(|user| user.assigned_tcid() == Some(id));
                    index.and_then(|index| self.previous_users.remove(index).origin_tcid())
                };
                if let Some(origin) = origin {
                    self.user_targets.remove(&origin);
                    tracing::debug!(
                        generation = self.bootstrap.generation.get(),
                        origin_tcid = origin,
                        "HPR user RTP connection deactivated"
                    );
                }
            }
            _ => {}
        }
    }

    fn inbound_by_assigned_mut(
        &mut self,
        kind: RtpIngressKind,
        id: u64,
    ) -> Option<&mut RtpInboundEndpoint> {
        match kind {
            RtpIngressKind::User => self
                .user
                .iter_mut()
                .chain(&mut self.previous_users)
                .find(|endpoint| endpoint.assigned_tcid() == Some(id)),
            RtpIngressKind::RouteSetup | RtpIngressKind::CpSvcMg => self
                .slot_mut(kind)
                .as_mut()
                .filter(|endpoint| endpoint.assigned_tcid() == Some(id)),
            _ => None,
        }
    }

    /// Advance every deactivation by one step.
    fn tick_closing(&mut self, ee: &EeLdlcEndpoint, now_us: u64) -> io::Result<()> {
        let mut states = self
            .closing
            .iter()
            .map(|(k, v)| (*k, *v))
            .collect::<Vec<_>>();
        states.sort_by_key(|((_, id), _)| *id);
        for ((kind, id), state) in states {
            let endpoint: Option<&mut dyn DeactivatingEndpoint> = match kind {
                RtpIngressKind::User | RtpIngressKind::RouteSetup | RtpIngressKind::CpSvcMg => self
                    .inbound_by_assigned_mut(kind, id)
                    .map(|endpoint| endpoint as &mut dyn DeactivatingEndpoint),
                _ => self
                    .outbound_endpoint_mut(kind, id)
                    .map(|endpoint| endpoint as &mut dyn DeactivatingEndpoint),
            };
            let Some(endpoint) = endpoint else {
                self.closing.remove(&(kind, id));
                continue;
            };
            match advance_closing(ee, endpoint, state, now_us)? {
                Ok(Some(next)) => {
                    self.closing.insert((kind, id), next);
                }
                Ok(None) => {
                    self.closing.remove(&(kind, id));
                }
                Err(()) => self.forget(kind, id),
            }
        }
        Ok(())
    }

    /// React to the partner's deactivation signals on one connection.
    /// `idle`: we hold no session on it (always so for a connection the
    /// peer set up: our sessions ride connections we set up).
    fn on_deactivation_signals(
        &mut self,
        kind: RtpIngressKind,
        id: u64,
        client_bits: Option<u16>,
        last_message: bool,
        idle: bool,
        now_us: u64,
    ) {
        let user = matches!(kind, RtpIngressKind::User | RtpIngressKind::UserOut);
        // At shutdown the CP-CP sessions are ended first, so their
        // connections go as the user ones do.
        let user = user
            || self.shutting_down
                && matches!(kind, RtpIngressKind::CpSvcMg | RtpIngressKind::CpSvcMgOut);
        if last_message {
            // A reply OK, or a forced deactivation: the STATUS sent for this
            // packet acknowledges it; dally for a retransmission. The CP
            // and RouteSetup connections end with the link or a new setup.
            if user {
                self.closing.insert(
                    (kind, id),
                    Closing::Dally {
                        until_us: now_us + DALLY_US,
                    },
                );
            }
            tracing::info!(kind = ?kind, generation = self.bootstrap.generation.get(),
                client_bits, "HPR RTP partner sent its last message");
            return;
        }
        match client_bits {
            Some(REQUEST_DEACTIVATION) => {
                let ok = user && idle;
                tracing::info!(kind = ?kind, generation = self.bootstrap.generation.get(),
                    reply_ok = ok, "HPR RTP partner requested deactivation");
                self.closing.insert(
                    (kind, id),
                    Closing::Send {
                        bits: if ok { REPLY_OK } else { REPLY_REJECT },
                        last_message: ok,
                    },
                );
            }
            // The partner keeps the connection and now owns deactivating it.
            Some(REPLY_REJECT) => {
                tracing::info!(kind = ?kind, generation = self.bootstrap.generation.get(),
                    "HPR RTP partner rejected deactivation; it ends the connection later");
                self.closing.remove(&(kind, id));
            }
            Some(_) | None => {}
        }
    }

    pub(crate) fn user_out_count(&self) -> usize {
        self.user_out.len()
    }

    pub(crate) fn user_out_sessions(&self, id: u64) -> usize {
        self.user_out_entry(id)
            .map_or(0, |entry| entry.sessions.len())
    }

    fn outbound_scope(&self, endpoint: &RtpOutboundEndpoint) -> Option<RtpAssociationScope> {
        if endpoint.phase() != OutboundPhase::Active {
            return None;
        }
        let origin = endpoint.origin_tcid();
        Some(RtpAssociationScope {
            generation: endpoint.generation(),
            initial_plu_tcid: origin,
            subsequent_plu_tcid: endpoint.peer_assigned_tcid()?,
            slu_tcid: origin & !ASSIGNOR,
        })
    }

    /// A replacement of the peer's CP management RTP invalidates the old
    /// reciprocal CP connection. The caller first retires its CP session.
    pub(crate) fn reset_cp_out(&mut self) {
        self.cp_svc_mg_out = None;
    }

    /// SVC binds a new CP-CP session after its last one ended: the BIND
    /// rides the setup of a new outbound CP-CP connection, as the peer's
    /// own new CP-CP BIND does, so the one the ended session used, if any,
    /// is dropped (the peer ends it when it goes quiet). Without this,
    /// `open_cp` found it still open and the BIND was never sent.
    pub(crate) fn replace_cp_out(&mut self) {
        if self.cp_svc_mg_out.take().is_some() {
            tracing::info!(
                generation = self.bootstrap.generation.get(),
                "HPR outbound CP-CP RTP connection replaced for a new SVC BIND"
            );
        }
        self.closing.remove(&(RtpIngressKind::CpSvcMgOut, 0));
        self.shutdown_requests
            .remove(&(RtpIngressKind::CpSvcMgOut, 0));
    }

    pub(crate) fn route_out_started(&self) -> bool {
        self.route_setup_out.is_some()
    }

    /// Originate the reciprocal CPSVCMG RTP connection on the same EE TG.
    /// A false result means transient UDP backpressure; the caller retries
    /// the same first BIU without allocating a second TCID.
    pub(crate) fn open_cp(
        &mut self,
        ee: &EeLdlcEndpoint,
        first_biu: &[u8],
        now_us: u64,
    ) -> io::Result<bool> {
        self.check_link(ee)?;
        if self.cp_svc_mg_out.is_none() {
            let tg = ee.tg_number().ok_or_else(|| invalid("EE TG not active"))?;
            let id = allocate_tcid(self.bootstrap.generation.get())?;
            let mut endpoint =
                RtpOutboundEndpoint::new(self.bootstrap.clone(), tg, id).map_err(endpoint_error)?;
            endpoint.prepare_setup(first_biu).map_err(endpoint_error)?;
            self.cp_svc_mg_out = Some(endpoint);
        }
        let endpoint = self.cp_svc_mg_out.as_mut().unwrap();
        let Some(packet) = endpoint.pending_setup_nlp().map(ToOwned::to_owned) else {
            return Ok(true);
        };
        match ee.send_nlp(12001, &packet) {
            Ok(()) => endpoint
                .confirm_setup_sent(&packet, now_us)
                .map_err(endpoint_error)?,
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => return Ok(false),
            Err(error) => return Err(error),
        }
        Ok(true)
    }

    /// Start a locally originated RouteSetup RTP connection. Repeated calls
    /// retry the same setup NLP and TCID after transient UDP backpressure.
    pub(crate) fn open_route_out(
        &mut self,
        ee: &EeLdlcEndpoint,
        request_gds: &[u8],
        now_us: u64,
    ) -> io::Result<bool> {
        self.check_link(ee)?;
        if self.route_setup_out.is_none() {
            let tg = ee.tg_number().ok_or_else(|| invalid("EE TG not active"))?;
            let id = allocate_tcid(self.bootstrap.generation.get())?;
            let mut endpoint = RtpOutboundEndpoint::new_route_setup(self.bootstrap.clone(), tg, id)
                .map_err(endpoint_error)?;
            endpoint
                .prepare_setup(request_gds)
                .map_err(endpoint_error)?;
            self.route_setup_out = Some(endpoint);
        }
        self.send_pending_outbound_setup(ee, RtpIngressKind::RouteSetupOut, 0, now_us)
    }

    /// Create a locally originated user RTP connection whose setup carries
    /// `handle`'s first BIND. `shared` connections are joined by later
    /// sessions with the same COS and route. Send the setup with
    /// `send_user_out_setup`.
    pub(crate) fn open_user_out(
        &mut self,
        ee: &EeLdlcEndpoint,
        handle: u64,
        first_bind: &[u8],
        route: UserSetupConfig,
        shared: bool,
    ) -> io::Result<UserOutLease> {
        self.check_link(ee)?;
        if self.user_out.len() >= MAX_OUTBOUND_USER_RTP {
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "outbound HPR user RTP limit reached",
            ));
        }
        let tg = ee.tg_number().ok_or_else(|| invalid("EE TG not active"))?;
        let id = allocate_tcid(self.bootstrap.generation.get())?;
        let key = UserRouteKey::of(&route);
        let mut endpoint = RtpOutboundEndpoint::new_user(self.bootstrap.clone(), tg, id, route)
            .map_err(endpoint_error)?;
        endpoint.prepare_setup(first_bind).map_err(endpoint_error)?;
        self.user_out.push(OutboundUserRtp {
            endpoint,
            key,
            shared,
            sessions: BTreeSet::from([handle]),
        });
        Ok(UserOutLease::Opened(id))
    }

    /// Send (or retry after backpressure) the setup of connection `id`.
    pub(crate) fn send_user_out_setup(
        &mut self,
        ee: &EeLdlcEndpoint,
        id: u64,
        now_us: u64,
    ) -> io::Result<bool> {
        self.check_link(ee)?;
        self.send_pending_outbound_setup(ee, RtpIngressKind::UserOut, id, now_us)
    }

    fn send_pending_outbound_setup(
        &mut self,
        ee: &EeLdlcEndpoint,
        kind: RtpIngressKind,
        user: u64,
        now_us: u64,
    ) -> io::Result<bool> {
        let endpoint = self
            .outbound_endpoint_mut(kind, user)
            .ok_or_else(|| invalid("outbound HPR RTP not started"))?;
        let Some(packet) = endpoint.pending_setup_nlp().map(ToOwned::to_owned) else {
            return Ok(true);
        };
        let port = priority_port(packet[0])?;
        match ee.send_nlp(port, &packet) {
            Ok(()) => endpoint
                .confirm_setup_sent(&packet, now_us)
                .map_err(endpoint_error)?,
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => return Ok(false),
            Err(error) => return Err(error),
        }
        Ok(true)
    }

    pub(crate) fn send_cp(
        &mut self,
        ee: &EeLdlcEndpoint,
        message: &[u8],
        now_us: u64,
    ) -> io::Result<bool> {
        self.send_outbound(ee, RtpIngressKind::CpSvcMgOut, 0, message, now_us)
    }

    pub(crate) fn send_route_out(
        &mut self,
        ee: &EeLdlcEndpoint,
        message: &[u8],
        now_us: u64,
    ) -> io::Result<bool> {
        self.send_outbound(ee, RtpIngressKind::RouteSetupOut, 0, message, now_us)
    }

    pub(crate) fn send_user_out(
        &mut self,
        ee: &EeLdlcEndpoint,
        id: u64,
        message: &[u8],
        now_us: u64,
    ) -> io::Result<bool> {
        self.send_outbound(ee, RtpIngressKind::UserOut, id, message, now_us)
    }

    fn send_outbound(
        &mut self,
        ee: &EeLdlcEndpoint,
        kind: RtpIngressKind,
        user: u64,
        message: &[u8],
        now_us: u64,
    ) -> io::Result<bool> {
        self.check_link(ee)?;
        let endpoint = self
            .outbound_endpoint_mut(kind, user)
            .ok_or_else(|| invalid("outbound HPR RTP not started"))?;
        if endpoint.phase() != OutboundPhase::Active {
            return Ok(false);
        }
        if !Self::drain_outbound_segments(ee, endpoint, now_us)? {
            return Ok(false);
        }
        let packet = match endpoint.prepare_message(message, now_us) {
            Ok(packet) => packet,
            Err(
                EndpointError::RateLimited
                | EndpointError::Send(
                    router_core::hpr_rtp_send::SendError::BufferFull
                    | router_core::hpr_rtp_send::SendError::TooManyPackets,
                ),
            ) => return Ok(false),
            Err(error) => return Err(endpoint_error(error)),
        };
        let port = priority_port(packet[0])?;
        match ee.send_nlp(port, &packet) {
            Ok(()) => endpoint
                .confirm_message_sent(&packet, now_us)
                .map_err(endpoint_error)?,
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                endpoint
                    .cancel_unsent_message(&packet)
                    .map_err(endpoint_error)?;
                return Ok(false);
            }
            Err(error) => return Err(error),
        }
        Ok(true)
    }

    fn scope_for(&self, endpoint: &RtpInboundEndpoint) -> Option<RtpAssociationScope> {
        let origin = endpoint.origin_tcid()?;
        Some(RtpAssociationScope {
            generation: self.bootstrap.generation,
            initial_plu_tcid: origin,
            subsequent_plu_tcid: endpoint.assigned_tcid()?,
            slu_tcid: origin & !ASSIGNOR,
        })
    }

    pub(crate) fn on_ee_ui<F>(
        &mut self,
        ee: &EeLdlcEndpoint,
        datagram: &Datagram,
        now_us: u64,
        can_replace: F,
    ) -> io::Result<Vec<RtpIngress>>
    where
        F: Fn(RtpIngressKind) -> bool,
    {
        self.check_link(ee)?;
        if datagram.kind != LdlcKind::UiNlp || datagram.payload.len() < 4 {
            return Err(invalid("RTP port requires one EE UI NLP"));
        }
        let nlp = &datagram.payload[3..];
        let packet = RtpPacket::parse(nlp)
            .map_err(|error| invalid(format!("invalid RTP NLP: {error:?}")))?;
        if packet.tcid & ASSIGNOR != 0 {
            return self.on_setup(ee, datagram, packet, &can_replace);
        }
        if self
            .cp_svc_mg_out
            .as_ref()
            .is_some_and(|endpoint| endpoint.origin_tcid() & !ASSIGNOR == packet.tcid)
        {
            return self.on_outbound(ee, datagram, packet, RtpIngressKind::CpSvcMgOut, 0, now_us);
        }
        if self
            .route_setup_out
            .as_ref()
            .is_some_and(|endpoint| endpoint.origin_tcid() & !ASSIGNOR == packet.tcid)
        {
            return self.on_outbound(
                ee,
                datagram,
                packet,
                RtpIngressKind::RouteSetupOut,
                0,
                now_us,
            );
        }
        if self.user_out_entry(packet.tcid | ASSIGNOR).is_some() {
            let id = packet.tcid | ASSIGNOR;
            return self.on_outbound(ee, datagram, packet, RtpIngressKind::UserOut, id, now_us);
        }
        self.on_established_packet(ee, datagram, packet, now_us)
    }

    pub(crate) fn send(
        &mut self,
        ee: &EeLdlcEndpoint,
        kind: RtpIngressKind,
        message: &[u8],
        now_us: u64,
    ) -> io::Result<bool> {
        self.check_link(ee)?;
        let endpoint = self
            .endpoint_mut(kind)
            .ok_or_else(|| invalid("HPR RTP egress has no connection"))?;
        Self::send_inbound_endpoint(ee, endpoint, message, now_us)
    }

    pub(crate) fn send_user_on_scope(
        &mut self,
        ee: &EeLdlcEndpoint,
        scope: RtpAssociationScope,
        message: &[u8],
        now_us: u64,
    ) -> io::Result<bool> {
        self.check_link(ee)?;
        if scope.generation != self.bootstrap.generation {
            return Err(invalid("stale HPR user RTP connection generation"));
        }
        let endpoint = self
            .user
            .iter_mut()
            .chain(&mut self.previous_users)
            .find(|endpoint| {
                endpoint.origin_tcid() == Some(scope.initial_plu_tcid)
                    && endpoint.assigned_tcid() == Some(scope.subsequent_plu_tcid)
            })
            .ok_or_else(|| invalid("unknown HPR user RTP connection scope"))?;
        Self::send_inbound_endpoint(ee, endpoint, message, now_us)
    }

    /// Send the remaining segments of a message larger than one NLP.
    /// False: the carrier or the RTP send rate holds the rest for later.
    fn drain_outbound_segments(
        ee: &EeLdlcEndpoint,
        endpoint: &mut RtpOutboundEndpoint,
        now_us: u64,
    ) -> io::Result<bool> {
        loop {
            let packet = match endpoint.prepare_continuation(now_us) {
                Ok(None) => return Ok(true),
                Ok(Some(packet)) => packet,
                Err(error) if send_deferred(&error) => return Ok(false),
                Err(error) => return Err(endpoint_error(error)),
            };
            let port = priority_port(packet[0])?;
            match ee.send_nlp(port, &packet) {
                Ok(()) => endpoint
                    .confirm_message_sent(&packet, now_us)
                    .map_err(endpoint_error)?,
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    endpoint
                        .cancel_unsent_message(&packet)
                        .map_err(endpoint_error)?;
                    return Ok(false);
                }
                Err(error) => return Err(error),
            }
        }
    }

    fn drain_inbound_segments(
        ee: &EeLdlcEndpoint,
        endpoint: &mut RtpInboundEndpoint,
        now_us: u64,
    ) -> io::Result<bool> {
        loop {
            let packet = match endpoint.prepare_continuation(now_us) {
                Ok(None) => return Ok(true),
                Ok(Some(packet)) => packet,
                Err(error) if send_deferred(&error) => return Ok(false),
                Err(error) => return Err(endpoint_error(error)),
            };
            let port = priority_port(packet[0])?;
            match ee.send_nlp(port, &packet) {
                Ok(()) => endpoint
                    .confirm_message_sent(&packet, now_us)
                    .map_err(endpoint_error)?,
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    endpoint
                        .cancel_unsent_message(&packet)
                        .map_err(endpoint_error)?;
                    return Ok(false);
                }
                Err(error) => return Err(error),
            }
        }
    }

    fn send_inbound_endpoint(
        ee: &EeLdlcEndpoint,
        endpoint: &mut RtpInboundEndpoint,
        message: &[u8],
        now_us: u64,
    ) -> io::Result<bool> {
        if !Self::drain_inbound_segments(ee, endpoint, now_us)? {
            return Ok(false);
        }
        let packet = match endpoint.prepare_message(message, now_us) {
            Ok(packet) => packet,
            Err(
                EndpointError::RateLimited
                | EndpointError::Send(
                    router_core::hpr_rtp_send::SendError::BufferFull
                    | router_core::hpr_rtp_send::SendError::TooManyPackets,
                ),
            ) => return Ok(false),
            Err(error) => return Err(endpoint_error(error)),
        };
        let port = priority_port(packet[0])?;
        if let Err(error) = ee.send_nlp(port, &packet) {
            if error.kind() == io::ErrorKind::WouldBlock {
                endpoint
                    .cancel_unsent_message(&packet)
                    .map_err(endpoint_error)?;
                return Ok(false);
            }
            return Err(error);
        }
        endpoint
            .confirm_message_sent(&packet, now_us)
            .map_err(endpoint_error)?;
        Ok(true)
    }

    pub(crate) fn tick(&mut self, ee: &EeLdlcEndpoint, now_us: u64) -> io::Result<()> {
        self.check_link(ee)?;
        for kind in [
            RtpIngressKind::RouteSetup,
            RtpIngressKind::CpSvcMg,
            RtpIngressKind::User,
        ] {
            let Some(endpoint) = self.endpoint_mut(kind) else {
                continue;
            };
            Self::tick_inbound_endpoint(ee, endpoint, now_us)?;
        }
        for endpoint in &mut self.previous_users {
            Self::tick_inbound_endpoint(ee, endpoint, now_us)?;
        }
        for kind in [RtpIngressKind::CpSvcMgOut, RtpIngressKind::RouteSetupOut] {
            self.tick_outbound(ee, kind, 0, now_us)?;
        }
        let users = self
            .user_out
            .iter()
            .map(|entry| entry.endpoint.origin_tcid())
            .collect::<Vec<_>>();
        for id in users {
            self.tick_outbound(ee, RtpIngressKind::UserOut, id, now_us)?;
        }
        self.tick_closing(ee, now_us)
    }

    fn tick_inbound_endpoint(
        ee: &EeLdlcEndpoint,
        endpoint: &mut RtpInboundEndpoint,
        now_us: u64,
    ) -> io::Result<()> {
        if endpoint.has_unsent_segments() {
            Self::drain_inbound_segments(ee, endpoint, now_us)?;
        }
        if let Some(status) = endpoint.pending_status_nlp().map(ToOwned::to_owned) {
            let port = priority_port(status[0])?;
            match ee.send_nlp(port, &status) {
                Ok(()) => endpoint
                    .confirm_status_sent(&status)
                    .map_err(endpoint_error)?,
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => return Ok(()),
                Err(error) => return Err(error),
            }
        }
        let packet = if let Some(pending) = endpoint.pending_retransmission_nlp() {
            pending.to_vec()
        } else if let Some(due) = endpoint.retransmit_due(now_us).map_err(endpoint_error)? {
            due
        } else {
            return Ok(());
        };
        let port = priority_port(packet[0])?;
        match ee.send_nlp(port, &packet) {
            Ok(()) => endpoint
                .confirm_retransmission_sent(&packet, now_us)
                .map_err(endpoint_error),
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => Ok(()),
            Err(error) => Err(error),
        }
    }

    fn tick_outbound(
        &mut self,
        ee: &EeLdlcEndpoint,
        kind: RtpIngressKind,
        user: u64,
        now_us: u64,
    ) -> io::Result<()> {
        let Some(endpoint) = self.outbound_endpoint_mut(kind, user) else {
            return Ok(());
        };
        let port = 12004 - u16::from(endpoint.priority());
        if let Some(packet) = endpoint
            .setup_retransmit_due(now_us)
            .map_err(endpoint_error)?
        {
            let packet = packet.to_vec();
            match ee.send_nlp(port, &packet) {
                Ok(()) => endpoint
                    .confirm_setup_retransmitted(&packet, now_us)
                    .map_err(endpoint_error)?,
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => return Ok(()),
                Err(error) => return Err(error),
            }
        }
        if let Some(packet) = endpoint.pending_status_nlp() {
            let packet = packet.to_vec();
            match ee.send_nlp(port, &packet) {
                Ok(()) => endpoint
                    .confirm_status_sent(&packet)
                    .map_err(endpoint_error)?,
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => return Ok(()),
                Err(error) => return Err(error),
            }
        }
        if endpoint.phase() != OutboundPhase::Active {
            return Ok(());
        }
        if endpoint.has_unsent_segments() {
            Self::drain_outbound_segments(ee, endpoint, now_us)?;
        }
        let packet = if let Some(pending) = endpoint.pending_retransmission_nlp() {
            pending.to_vec()
        } else if let Some(due) = endpoint.retransmit_due(now_us).map_err(endpoint_error)? {
            due
        } else {
            return Ok(());
        };
        match ee.send_nlp(port, &packet) {
            Ok(()) => endpoint
                .confirm_retransmission_sent(&packet, now_us)
                .map_err(endpoint_error)?,
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
            Err(error) => return Err(error),
        }
        Ok(())
    }

    fn on_outbound(
        &mut self,
        ee: &EeLdlcEndpoint,
        datagram: &Datagram,
        packet: RtpPacket<'_>,
        kind: RtpIngressKind,
        user: u64,
        now_us: u64,
    ) -> io::Result<Vec<RtpIngress>> {
        let endpoint = self
            .outbound_endpoint_mut(kind, user)
            .ok_or_else(|| invalid("unknown outbound HPR RTP connection"))?;
        let priority = endpoint.priority();
        if datagram.port != 12004 - u16::from(priority) || (packet.nhdr[0] >> 1) & 3 != priority {
            return Err(invalid("outbound HPR RTP on wrong EE priority port"));
        }
        let port = datagram.port;
        if endpoint.phase() == OutboundPhase::AwaitReply
            || endpoint.phase() == OutboundPhase::AwaitStatusSent
        {
            if endpoint.phase() == OutboundPhase::AwaitReply
                && packet
                    .connection_identifier_exchange()
                    .map_err(|error| invalid(format!("invalid outbound CP CIE: {error:?}")))?
                    .is_none()
            {
                endpoint
                    .buffer_before_reply(&datagram.payload[3..])
                    .map_err(endpoint_error)?;
                return Ok(Vec::new());
            }
            let reply = endpoint
                .prepare_reply_status(&datagram.payload[3..])
                .map_err(endpoint_error)?;
            match ee.send_nlp(port, &reply) {
                Ok(()) => endpoint
                    .confirm_status_sent(&reply)
                    .map_err(endpoint_error)?,
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
                Err(error) => return Err(error),
            }
            let mut ingress = Vec::new();
            for held in endpoint.take_pre_status_nlps() {
                let received = endpoint.receive(&held).map_err(endpoint_error)?;
                ingress.extend(received.messages.into_iter().map(|bytes| RtpIngress {
                    kind,
                    observation: RtpObservation {
                        generation: received.generation,
                        tcid: received.inbound_tcid,
                    },
                    bytes,
                }));
            }
            return Ok(ingress);
        }
        if let Some(reply) = endpoint.reply_to_duplicate_cie(&datagram.payload[3..]) {
            ee.send_nlp(port, reply)?;
            return Ok(Vec::new());
        }
        let received = endpoint
            .receive(&datagram.payload[3..])
            .map_err(endpoint_error)?;
        if received.status_due {
            let reply = if let Some(pending) = endpoint.pending_status_nlp() {
                pending.to_vec()
            } else {
                endpoint.prepare_status().map_err(endpoint_error)?
            };
            match ee.send_nlp(port, &reply) {
                Ok(()) => endpoint
                    .confirm_status_sent(&reply)
                    .map_err(endpoint_error)?,
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
                Err(error) => return Err(error),
            }
        }
        if received.client_bits.is_some() || received.last_message {
            let idle = kind != RtpIngressKind::UserOut || self.user_out_sessions(user) == 0;
            self.on_deactivation_signals(
                kind,
                user,
                received.client_bits,
                received.last_message,
                idle,
                now_us,
            );
        }
        Ok(received
            .messages
            .into_iter()
            .map(|bytes| RtpIngress {
                kind,
                observation: RtpObservation {
                    generation: received.generation,
                    tcid: received.inbound_tcid,
                },
                bytes,
            })
            .collect())
    }

    fn on_setup<F>(
        &mut self,
        ee: &EeLdlcEndpoint,
        datagram: &Datagram,
        packet: RtpPacket<'_>,
        can_replace: &F,
    ) -> io::Result<Vec<RtpIngress>>
    where
        F: Fn(RtpIngressKind) -> bool,
    {
        let topic = classify_setup_topic(packet)
            .map_err(|error| invalid(format!("invalid RTP setup topic: {error:?}")))?;
        let kind = kind_for(&topic);
        if kind == RtpIngressKind::User {
            for existing in &self.previous_users {
                if let Some(reply) = existing.reply_to_duplicate_setup(&datagram.payload[3..]) {
                    if datagram.port != 12004 - u16::from(existing.priority()) {
                        return Err(invalid("duplicate RTP setup on wrong EE priority port"));
                    }
                    ee.send_nlp(datagram.port, reply)?;
                    return Ok(Vec::new());
                }
            }
        }
        if kind == RtpIngressKind::User
            && self
                .previous_users
                .iter()
                .any(|existing| existing.origin_tcid() == Some(packet.tcid))
        {
            return Err(invalid(
                "conflicting HPR RTP setup reuses a live origin TCID",
            ));
        }
        // The peer set its user connections up, so it deactivates them
        // (SV40-1018 1.8.2.3.2): keep each one until it does, however idle.
        let preserve_previous_user = kind == RtpIngressKind::User;
        if let Some(existing) = self.endpoint(kind) {
            if let Some(reply) = existing.reply_to_duplicate_setup(&datagram.payload[3..]) {
                if datagram.port != 12004 - u16::from(existing.priority()) {
                    return Err(invalid("duplicate RTP setup on wrong EE priority port"));
                }
                ee.send_nlp(datagram.port, reply)?;
                return Ok(Vec::new());
            }
            if existing.origin_tcid() == Some(packet.tcid) {
                return Err(invalid(
                    "conflicting HPR RTP setup reuses a live origin TCID",
                ));
            }
            if preserve_previous_user {
                if self.previous_users.len() + 2 > MAX_INBOUND_USER_RTP {
                    return Err(invalid("inbound HPR user RTP connection limit reached"));
                }
            } else if !can_replace(kind) {
                return Err(invalid("second HPR RTP setup on occupied topic"));
            }
        }
        let tg = ee.tg_number().ok_or_else(|| invalid("EE TG not active"))?;
        let (trusted, user_route) = if kind == RtpIngressKind::User {
            let mut match_route = None;
            for route in &self.authorized_user_routes {
                if let Ok(path) = validate_inbound_switching_path(
                    packet,
                    &self.bootstrap,
                    tg,
                    &topic,
                    Some(route),
                ) {
                    if match_route.is_some() {
                        return Err(invalid("ambiguous HPR user RTP route authorization"));
                    }
                    match_route = Some((path, route));
                }
            }
            let (path, route) =
                match_route.ok_or_else(|| invalid("no authorized HPR user RTP return path"))?;
            (path, Some(route))
        } else {
            (
                validate_inbound_switching_path(packet, &self.bootstrap, tg, &topic, None)
                    .map_err(|error| invalid(format!("untrusted HPR return path: {error:?}")))?,
                None,
            )
        };
        let port = 12004 - u16::from(trusted.priority);
        if datagram.port != port {
            return Err(invalid("RTP priority does not match EE UDP port"));
        }
        let config = self.config_for(kind, &trusted, user_route)?;
        let mut endpoint = RtpInboundEndpoint::new(config).map_err(endpoint_error)?;
        let reply = endpoint
            .prepare_inbound_setup(&datagram.payload[3..])
            .map_err(endpoint_error)?;
        ee.send_nlp(port, &reply)?;
        let messages = endpoint
            .confirm_setup_reply_sent(&reply)
            .map_err(endpoint_error)?;
        let observation = RtpObservation {
            generation: self.bootstrap.generation,
            tcid: endpoint
                .origin_tcid()
                .ok_or_else(|| invalid("RTP setup missing origin identifier"))?,
        };
        let user_target = user_route.map(|route| route.target_lu.clone());
        self.install_setup(kind, endpoint, preserve_previous_user, user_target);
        Ok(messages
            .into_iter()
            .map(|bytes| RtpIngress {
                kind,
                observation,
                bytes,
            })
            .collect())
    }

    fn install_setup(
        &mut self,
        kind: RtpIngressKind,
        endpoint: RtpInboundEndpoint,
        preserve_previous_user: bool,
        user_target: Option<QualifiedName>,
    ) {
        let origin_tcid = endpoint.origin_tcid();
        if self.endpoint(kind).is_some() {
            tracing::info!(kind = ?kind, generation = self.bootstrap.generation.get(),
                preserve_previous_user,
                "accepted fresh HPR RTP setup on active EE link");
            if kind == RtpIngressKind::RouteSetup {
                self.authorized_user_routes.clear();
                self.user_targets.clear();
                self.user = None;
                self.previous_users.clear();
            } else if preserve_previous_user {
                if let Some(previous) = self.user.take() {
                    self.previous_users.push(previous);
                }
            }
        }
        *self.slot_mut(kind) = Some(endpoint);
        if let (Some(origin), Some(target)) = (origin_tcid, user_target) {
            self.user_targets.insert(origin, target);
        }
    }

    fn on_established_packet(
        &mut self,
        ee: &EeLdlcEndpoint,
        datagram: &Datagram,
        packet: RtpPacket<'_>,
        now_us: u64,
    ) -> io::Result<Vec<RtpIngress>> {
        let current_kind = [
            RtpIngressKind::RouteSetup,
            RtpIngressKind::CpSvcMg,
            RtpIngressKind::User,
        ]
        .into_iter()
        .find(|kind| {
            self.endpoint(*kind)
                .is_some_and(|endpoint| endpoint.assigned_tcid() == Some(packet.tcid))
        });
        let previous_index = self
            .previous_users
            .iter()
            .position(|endpoint| endpoint.assigned_tcid() == Some(packet.tcid));
        let kind = current_kind
            .or_else(|| previous_index.map(|_| RtpIngressKind::User))
            .ok_or_else(|| invalid("unknown HPR RTP connection identifier"))?;
        let endpoint = if let Some(index) = previous_index {
            &mut self.previous_users[index]
        } else {
            self.endpoint_mut(kind).unwrap()
        };
        let priority = (packet.nhdr[0] >> 1) & 3;
        let expected_port = 12004 - u16::from(endpoint.priority());
        if priority != endpoint.priority() || datagram.port != expected_port {
            return Err(invalid("RTP packet on wrong EE priority port"));
        }
        let result = endpoint
            .receive(&datagram.payload[3..])
            .map_err(endpoint_error)?;
        if result.status_due {
            let reply = if let Some(pending) = endpoint.pending_status_nlp() {
                pending.to_vec()
            } else {
                endpoint.prepare_status().map_err(endpoint_error)?
            };
            match ee.send_nlp(datagram.port, &reply) {
                Ok(()) => endpoint
                    .confirm_status_sent(&reply)
                    .map_err(endpoint_error)?,
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
                Err(error) => return Err(error),
            }
        }
        if result.client_bits.is_some() || result.last_message {
            self.on_deactivation_signals(
                kind,
                packet.tcid,
                result.client_bits,
                result.last_message,
                true,
                now_us,
            );
        }
        // Fast retransmit candidates are retained by the bounded send window;
        // the pacing timer handles them without allowing a peer STATUS to
        // cause an unbounded immediate burst.
        Ok(result
            .messages
            .into_iter()
            .map(|bytes| RtpIngress {
                kind,
                observation: RtpObservation {
                    generation: result.generation,
                    tcid: result.inbound_tcid,
                },
                bytes,
            })
            .collect())
    }

    fn config_for(
        &self,
        kind: RtpIngressKind,
        path: &TrustedReturnPath,
        user_route: Option<&AuthorizedUserRoute>,
    ) -> io::Result<InboundEndpointConfig> {
        let encode = |name: &str| {
            encode_network_name_component(name).map_err(|_| invalid("invalid APPN CP component"))
        };
        let local_nce_instance = match kind {
            RtpIngressKind::RouteSetup => self.bootstrap.local.tower.route_setup_nce_instance,
            RtpIngressKind::CpSvcMg => self.bootstrap.local.tower.cp_nce_instance,
            RtpIngressKind::RouteSetupOut
            | RtpIngressKind::CpSvcMgOut
            | RtpIngressKind::UserOut => return Err(invalid("outbound RTP has separate setup")),
            RtpIngressKind::User => {
                user_route
                    .ok_or_else(|| invalid("user RTP lacks RouteSetup authorization"))?
                    .local_nce_instance
            }
        };
        let expected_peer_nce = match kind {
            RtpIngressKind::RouteSetup => {
                Some(self.bootstrap.peer.tower.route_setup_nce_label.clone())
            }
            RtpIngressKind::CpSvcMg => Some(self.bootstrap.peer.tower.cp_nce_label.clone()),
            RtpIngressKind::RouteSetupOut
            | RtpIngressKind::CpSvcMgOut
            | RtpIngressKind::UserOut => return Err(invalid("outbound RTP has separate peer")),
            RtpIngressKind::User => None,
        };
        let id = allocate_tcid(self.bootstrap.generation.get())?;
        Ok(InboundEndpointConfig {
            generation: self.bootstrap.generation,
            local_target: RtpLocalTarget {
                network_id: encode(&self.bootstrap.local.cp.netid)?,
                node_id: encode(&self.bootstrap.local.cp.name)?,
                nce_instance: local_nce_instance,
            },
            peer: EndpointPeer {
                network_id: encode(&self.bootstrap.peer.cp.netid)?,
                node_id: encode(&self.bootstrap.peer.cp.name)?,
                nce_id: expected_peer_nce,
            },
            path: EndpointPath {
                peer_anr_label: path.peer_nce_label.clone(),
                priority: path.priority,
            },
            assigned_tcid: id,
            initial_outbound_bsn: 0,
            max_message_bytes: MAX_MESSAGE_BYTES,
            max_window_bytes: MAX_WINDOW_BYTES,
            max_nlp_bytes: usize::from(self.bootstrap.max_packet_size)
                .min(path.maximum_packet_size as usize),
            retransmit_timeout_us: RETRANSMIT_TIMEOUT_US,
        })
    }

    fn check_link(&self, ee: &EeLdlcEndpoint) -> io::Result<()> {
        if ee.phase() != Phase::Active || ee.generation() != self.bootstrap.generation {
            Err(invalid("HPR RTP link generation is no longer active"))
        } else {
            Ok(())
        }
    }

    fn endpoint(&self, kind: RtpIngressKind) -> Option<&RtpInboundEndpoint> {
        match kind {
            RtpIngressKind::RouteSetup => self.route_setup.as_ref(),
            RtpIngressKind::CpSvcMg => self.cp_svc_mg.as_ref(),
            RtpIngressKind::User => self.user.as_ref(),
            RtpIngressKind::RouteSetupOut
            | RtpIngressKind::CpSvcMgOut
            | RtpIngressKind::UserOut => None,
        }
    }

    fn endpoint_mut(&mut self, kind: RtpIngressKind) -> Option<&mut RtpInboundEndpoint> {
        match kind {
            RtpIngressKind::RouteSetupOut
            | RtpIngressKind::CpSvcMgOut
            | RtpIngressKind::UserOut => None,
            _ => self.slot_mut(kind).as_mut(),
        }
    }

    /// `user` selects the outbound user connection by origin TCID.
    fn outbound_endpoint_mut(
        &mut self,
        kind: RtpIngressKind,
        user: u64,
    ) -> Option<&mut RtpOutboundEndpoint> {
        match kind {
            RtpIngressKind::RouteSetupOut => self.route_setup_out.as_mut(),
            RtpIngressKind::CpSvcMgOut => self.cp_svc_mg_out.as_mut(),
            RtpIngressKind::UserOut => self
                .user_out_entry_mut(user)
                .map(|entry| &mut entry.endpoint),
            _ => None,
        }
    }

    fn slot_mut(&mut self, kind: RtpIngressKind) -> &mut Option<RtpInboundEndpoint> {
        match kind {
            RtpIngressKind::RouteSetup => &mut self.route_setup,
            RtpIngressKind::CpSvcMg => &mut self.cp_svc_mg,
            RtpIngressKind::RouteSetupOut
            | RtpIngressKind::CpSvcMgOut
            | RtpIngressKind::UserOut => panic!("outbound RTP has its own slot"),
            RtpIngressKind::User => &mut self.user,
        }
    }
}

/// Send errors that only defer a message: the RTP send rate or window.
fn send_deferred(error: &EndpointError) -> bool {
    matches!(
        error,
        EndpointError::RateLimited
            | EndpointError::Send(
                router_core::hpr_rtp_send::SendError::BufferFull
                    | router_core::hpr_rtp_send::SendError::TooManyPackets,
            )
    )
}

/// A TCID this process assigns. The serial keeps TCIDs unique within the
/// process; the high half also differs per process, so a restarted router
/// never reuses a TCID that a partner may still use for a connection of
/// the previous process (SV40-1018-00 D.1.11): an IBM i path-switches
/// those connections for minutes, and their packets must not land on a
/// new connection that happens to have the same TCID.
fn allocate_tcid(generation: u64) -> io::Result<u64> {
    let serial = NEXT_TCID.fetch_add(1, Ordering::Relaxed);
    if serial > u64::from(u32::MAX) {
        return Err(invalid("HPR RTP identifier space exhausted"));
    }
    let instance = (crate::auto_hpr_runtime::process_seed() >> 32) ^ generation;
    let id = ASSIGNOR | ((instance & 0x3fff_ffff) << 32) | (serial & 0xffff_ffff);
    if id & RESERVED != 0 {
        return Err(invalid("invalid allocated RTP identifier"));
    }
    Ok(id)
}

fn kind_for(topic: &RtpSetupTopic) -> RtpIngressKind {
    match topic {
        RtpSetupTopic::RouteSetup => RtpIngressKind::RouteSetup,
        RtpSetupTopic::CpSvcMg => RtpIngressKind::CpSvcMg,
        RtpSetupTopic::User { .. } => RtpIngressKind::User,
    }
}

fn priority_port(first_nhdr_byte: u8) -> io::Result<u16> {
    if first_nhdr_byte & 0xe0 != 0xc0 {
        return Err(invalid("invalid HPR NHDR priority"));
    }
    Ok(12004 - u16::from((first_nhdr_byte >> 1) & 3))
}

fn scope_matches_observation(scope: RtpAssociationScope, observation: &RtpObservation) -> bool {
    observation.generation == scope.generation
        && (observation.tcid == scope.initial_plu_tcid
            || observation.tcid == scope.subsequent_plu_tcid)
}

#[cfg(test)]
mod tests {
    use super::*;
    use router_core::{
        hpr_control_bootstrap::ControlAdvertisement,
        hpr_cv61::{ArbMode, ControlFlowsTower},
        ConnectionGeneration,
    };
    use std::net::{IpAddr, Ipv4Addr};

    fn advertisement(cp: &str, id: u8) -> ControlAdvertisement {
        ControlAdvertisement {
            cp: cp.parse().unwrap(),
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

    fn bootstrap() -> HprControlBootstrap {
        HprControlBootstrap::new(
            ConnectionGeneration::new(1).unwrap(),
            advertisement("SNUSNU.SVC", 1),
            advertisement("SOLNET.SNAA", 2),
        )
        .unwrap()
    }

    fn path() -> TrustedReturnPath {
        TrustedReturnPath {
            peer_nce_label: vec![0xa4, 2],
            priority: 3,
            maximum_packet_size: 1461,
            path_switch_time_ms: 0,
            alive_seconds: 0,
        }
    }

    #[test]
    fn config_uses_cp_name_not_fixed_xid_node_id_and_unique_tcid() {
        let port = HprRtpPort::new(bootstrap());
        let first = port
            .config_for(RtpIngressKind::RouteSetup, &path(), None)
            .unwrap();
        let second = port
            .config_for(RtpIngressKind::RouteSetup, &path(), None)
            .unwrap();
        assert_eq!(
            first.local_target.network_id,
            vec![0xe2, 0xd5, 0xe4, 0xe2, 0xd5, 0xe4]
        );
        assert_eq!(first.local_target.node_id, vec![0xe2, 0xe5, 0xc3]);
        assert_eq!(first.peer.node_id, vec![0xe2, 0xd5, 0xc1, 0xc1]);
        assert_eq!(first.peer.nce_id, Some(vec![0xa4, 2]));
        assert_ne!(first.assigned_tcid, second.assigned_tcid);
        assert_eq!(first.assigned_tcid & (ASSIGNOR | RESERVED), ASSIGNOR);
        // One process and link generation share the high half.
        assert_eq!(first.assigned_tcid >> 32, second.assigned_tcid >> 32);
        assert_eq!(first.path.priority, 3);
    }

    #[test]
    fn user_connection_requires_route_authorization() {
        let mut port = HprRtpPort::new(bootstrap());
        assert!(port
            .config_for(RtpIngressKind::User, &path(), None)
            .is_err());
        // A distinct peer CV61 link label must not authorize the return
        // path that the guest addressed to this local link generation.
        assert!(port
            .authorize_user_route(AuthorizedUserRoute {
                generation: ConnectionGeneration::new(1).unwrap(),
                target_lu: "SNUSNU.PING".parse().unwrap(),
                verified_external_cp: None,
                served_by_local_cp: false,
                local_nce_label: vec![0xb0, 1],
                local_nce_instance: [0, 0, 0, 9],
                cos_tpf: vec![4, 0x2c, 1, 0],
                tg_number: 1,
                return_link_label: vec![0x80, 2],
                maximum_packet_size: 1461,
            })
            .is_err());
        let route = AuthorizedUserRoute {
            generation: ConnectionGeneration::new(1).unwrap(),
            target_lu: "SNUSNU.PING".parse().unwrap(),
            verified_external_cp: None,
            served_by_local_cp: false,
            local_nce_label: vec![0xb0, 1],
            local_nce_instance: [0, 0, 0, 9],
            cos_tpf: vec![4, 0x2c, 1, 0],
            tg_number: 1,
            return_link_label: vec![0x80, 1],
            maximum_packet_size: 1461,
        };
        port.authorize_user_route(route.clone()).unwrap();
        let user = port
            .config_for(RtpIngressKind::User, &path(), Some(&route))
            .unwrap();
        assert_eq!(user.local_target.nce_instance, [0, 0, 0, 9]);
        assert_eq!(user.peer.nce_id, None);
        assert!(port
            .authorize_user_route(AuthorizedUserRoute {
                generation: ConnectionGeneration::new(1).unwrap(),
                target_lu: "SNUSNU.PING".parse().unwrap(),
                verified_external_cp: None,
                served_by_local_cp: false,
                local_nce_label: vec![0xb0, 2],
                local_nce_instance: [0, 0, 0, 10],
                cos_tpf: vec![4, 0x2c, 1, 0],
                tg_number: 1,
                return_link_label: vec![0x80, 1],
                maximum_packet_size: 1461,
            })
            .is_err());
    }

    #[test]
    fn priority_maps_to_ee_udp_ports() {
        assert_eq!(priority_port(0xc6).unwrap(), 12001);
        assert_eq!(priority_port(0xc2).unwrap(), 12003);
        assert!(priority_port(0x80).is_err());
    }

    #[test]
    fn distinct_targets_keep_distinct_user_nce_allocations() {
        let mut port = HprRtpPort::new(bootstrap());
        let first = AuthorizedUserRoute {
            generation: ConnectionGeneration::new(1).unwrap(),
            target_lu: "SNUSNU.PING".parse().unwrap(),
            verified_external_cp: None,
            served_by_local_cp: false,
            local_nce_label: vec![0xb0, 1],
            local_nce_instance: [0, 0, 0, 9],
            cos_tpf: vec![4, 0x2c, 1, 0],
            tg_number: 1,
            return_link_label: vec![0x80, 1],
            maximum_packet_size: 1461,
        };
        let mut second = first.clone();
        second.target_lu = "SNUSNU.OTHER".parse().unwrap();
        second.local_nce_label = vec![0xb0, 2];
        second.local_nce_instance = [0, 0, 0, 10];
        port.authorize_user_route(first.clone()).unwrap();
        port.authorize_user_route(second.clone()).unwrap();
        port.authorize_user_route(first.clone()).unwrap();
        assert_eq!(port.authorized_user_routes.len(), 2);
        assert_eq!(
            port.config_for(RtpIngressKind::User, &path(), Some(&first))
                .unwrap()
                .local_target
                .nce_instance,
            first.local_nce_instance
        );
        assert_eq!(
            port.config_for(RtpIngressKind::User, &path(), Some(&second))
                .unwrap()
                .local_target
                .nce_instance,
            second.local_nce_instance
        );
        let mut colliding = second;
        colliding.target_lu = "SNUSNU.THIRD".parse().unwrap();
        colliding.local_nce_label = first.local_nce_label.clone();
        assert!(port.authorize_user_route(colliding).is_err());

        let mut external = first;
        external.target_lu = "QABOB.APP".parse().unwrap();
        external.local_nce_label = vec![0xb0, 3];
        external.local_nce_instance = [0, 0, 0, 11];
        assert!(port.authorize_user_route(external.clone()).is_err());
        external.verified_external_cp = Some("QABOB.REMOTE".parse().unwrap());
        port.authorize_user_route(external).unwrap();
    }

    #[test]
    fn one_target_keeps_one_authorization_per_class_of_service() {
        // An IBM i network node sets up a route to SNUSNU.SVC for its
        // SNASVCMG session, then another for STRMOD's mode: the second
        // RouteSetup must not reset the link (lab 2026-12-16).
        let mut port = HprRtpPort::new(bootstrap());
        let snasvcmg = AuthorizedUserRoute {
            generation: ConnectionGeneration::new(1).unwrap(),
            target_lu: "SNUSNU.SVC".parse().unwrap(),
            verified_external_cp: None,
            served_by_local_cp: false,
            local_nce_label: vec![0xb0, 1],
            local_nce_instance: [0, 0, 0, 9],
            cos_tpf: vec![4, 0x2c, 1, 0],
            tg_number: 1,
            return_link_label: vec![0x80, 1],
            maximum_packet_size: 1461,
        };
        let mut connect = snasvcmg.clone();
        connect.cos_tpf = vec![4, 0x2c, 2, 0];
        port.authorize_user_route(snasvcmg.clone()).unwrap();
        port.authorize_user_route(connect.clone()).unwrap();
        port.authorize_user_route(snasvcmg.clone()).unwrap();
        assert_eq!(port.authorized_user_routes.len(), 2);
        for route in [&snasvcmg, &connect] {
            assert_eq!(
                port.config_for(RtpIngressKind::User, &path(), Some(route))
                    .unwrap()
                    .local_target
                    .nce_instance,
                [0, 0, 0, 9]
            );
        }
        // The LU keeps its one NCE: another allocation for it, under
        // either class of service, still conflicts.
        let mut moved = connect.clone();
        moved.local_nce_label = vec![0xb0, 2];
        moved.local_nce_instance = [0, 0, 0, 10];
        assert!(port.authorize_user_route(moved.clone()).is_err());
        moved.cos_tpf = vec![4, 0x2c, 3, 0];
        assert!(port.authorize_user_route(moved).is_err());
        // Another LU may not take the NCE.
        let mut other = connect;
        other.target_lu = "SNUSNU.OTHER".parse().unwrap();
        assert!(port.authorize_user_route(other).is_err());
    }

    #[test]
    fn replacing_route_setup_retires_old_user_rtp_and_authorization() {
        let mut port = HprRtpPort::new(bootstrap());
        let route = AuthorizedUserRoute {
            generation: ConnectionGeneration::new(1).unwrap(),
            target_lu: "SNUSNU.PING".parse().unwrap(),
            verified_external_cp: None,
            served_by_local_cp: false,
            local_nce_label: vec![0xb0, 1],
            local_nce_instance: [0, 0, 0, 9],
            cos_tpf: vec![4, 0x2c, 1, 0],
            tg_number: 1,
            return_link_label: vec![0x80, 1],
            maximum_packet_size: 1461,
        };
        let old_route = RtpInboundEndpoint::new(
            port.config_for(RtpIngressKind::RouteSetup, &path(), None)
                .unwrap(),
        )
        .unwrap();
        port.install_setup(RtpIngressKind::RouteSetup, old_route, false, None);
        port.authorize_user_route(route.clone()).unwrap();
        let old_user = RtpInboundEndpoint::new(
            port.config_for(RtpIngressKind::User, &path(), Some(&route))
                .unwrap(),
        )
        .unwrap();
        port.install_setup(
            RtpIngressKind::User,
            old_user,
            false,
            Some(route.target_lu.clone()),
        );

        let mut other_route = route.clone();
        other_route.target_lu = "SNUSNU.OTHER".parse().unwrap();
        other_route.local_nce_label = vec![0xb0, 2];
        other_route.local_nce_instance = [0, 0, 0, 10];
        port.authorize_user_route(other_route.clone()).unwrap();

        // A second target gets its own user RTP while the first LU session
        // remains pooled. Keep the first endpoint for later acknowledgements.
        let second_user = RtpInboundEndpoint::new(
            port.config_for(RtpIngressKind::User, &path(), Some(&other_route))
                .unwrap(),
        )
        .unwrap();
        port.install_setup(
            RtpIngressKind::User,
            second_user,
            true,
            Some(other_route.target_lu.clone()),
        );
        assert_eq!(port.previous_users.len(), 1);
        assert!(port.user.is_some());
        assert_eq!(port.authorized_user_routes.len(), 2);

        let new_route = RtpInboundEndpoint::new(
            port.config_for(RtpIngressKind::RouteSetup, &path(), None)
                .unwrap(),
        )
        .unwrap();
        port.install_setup(RtpIngressKind::RouteSetup, new_route, false, None);
        assert!(port.user.is_none());
        assert!(port.previous_users.is_empty());
        assert!(port.authorized_user_routes.is_empty());
        assert!(port
            .config_for(RtpIngressKind::User, &path(), None)
            .is_err());
        port.authorize_user_route(route).unwrap();
    }

    #[test]
    fn outbound_user_priority_rejects_wrong_ee_udp_port() {
        let mut port = HprRtpPort::new(bootstrap());
        let endpoint = RtpOutboundEndpoint::new_user(
            port.bootstrap.clone(),
            1,
            ASSIGNOR | 8,
            UserSetupConfig {
                local_nce_label: vec![0xb0, 1],
                local_nce_instance: [0, 0, 0, 9],
                peer_nce_label: vec![0xb4, 2],
                peer_nce_instance: [0, 0, 0, 10],
                peer_link_label: vec![0x80, 2],
                cos_tpf: vec![4, 0x2c, 1, 0],
                target_lu: "SOLNET.APP".into(),
                maximum_packet_size: 1461,
            },
        )
        .unwrap();
        port.user_out.push(OutboundUserRtp {
            key: UserRouteKey {
                cos_tpf: vec![4, 0x2c, 1, 0],
                peer_nce_label: vec![0xb4, 2],
                peer_nce_instance: [0, 0, 0, 10],
                peer_link_label: vec![0x80, 2],
                maximum_packet_size: 1461,
            },
            endpoint,
            shared: true,
            sessions: BTreeSet::from([1]),
        });
        let ee = EeLdlcEndpoint::bind_dynamic(
            IpAddr::V4(Ipv4Addr::new(127, 84, 0, 1)),
            IpAddr::V4(Ipv4Addr::new(127, 84, 0, 2)),
            |_| Err(invalid("unused XID resolver")),
        )
        .unwrap();
        let mut nlp = vec![0xc2, 0, 0xb0, 1, 0xff, 0];
        let mut thdr = [0u8; 20];
        thdr[..8].copy_from_slice(&8u64.to_be_bytes());
        thdr[10..12].copy_from_slice(&5u16.to_be_bytes());
        nlp.extend_from_slice(&thdr);
        let mut ui = vec![4, 4, 3];
        ui.extend_from_slice(&nlp);
        let wrong_port = Datagram::decode(12001, ui).unwrap();
        let packet = RtpPacket::parse(&nlp).unwrap();
        assert!(port
            .on_outbound(
                &ee,
                &wrong_port,
                packet,
                RtpIngressKind::UserOut,
                ASSIGNOR | 8,
                0,
            )
            .is_err());
        assert_eq!(port.user_out[0].endpoint.phase(), OutboundPhase::Idle);
    }

    #[test]
    fn distinct_user_rtp_tcids_keep_initial_and_following_bius_on_their_own_scope() {
        let generation = ConnectionGeneration::new(1).unwrap();
        let first = RtpAssociationScope {
            generation,
            initial_plu_tcid: ASSIGNOR | 0x100,
            subsequent_plu_tcid: 0x201,
            slu_tcid: 0x100,
        };
        let second = RtpAssociationScope {
            generation,
            initial_plu_tcid: ASSIGNOR | 0x102,
            subsequent_plu_tcid: 0x203,
            slu_tcid: 0x102,
        };
        for tcid in [second.initial_plu_tcid, second.subsequent_plu_tcid] {
            let observed = RtpObservation { generation, tcid };
            let selected = [first, second]
                .into_iter()
                .find(|scope| scope_matches_observation(*scope, &observed));
            assert_eq!(selected, Some(second));
        }
        assert!(!scope_matches_observation(
            second,
            &RtpObservation {
                generation: ConnectionGeneration::new(2).unwrap(),
                tcid: second.subsequent_plu_tcid,
            }
        ));
    }
}
