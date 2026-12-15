//! AnyNet (MPTN) session carrier: every TCP62 association with an IBM i
//! guest is one LU-LU session, relayed on its own SessionV1 circuit.
//!
//! The router terminates only TCP62 (MPTN_Connect, records, Abort and the
//! UDP/397 X'83' compensation for expedited data and Abort). It answers
//! nothing on behalf of the concentrator: SNASVCMG is relayed like any
//! other session, CNOS included.
//!
//! * A guest MPTN_Connect request carries the BIND image; the router opens
//!   a circuit from the guest LU to the concentrator LU and answers the
//!   Connect with the concentrator's BIND response.
//! * A concentrator IncomingOpen toward the guest LU becomes an outbound
//!   TCP62 association whose Connect carries the concentrator's BIND.
//! * An UNBIND travels in a TCP62 Abort (or a UDP X'83' Abort); the other
//!   side's UNBIND response ends the association.
//!
//! TCP62 has no session pacing: units from the concentrator lose their
//! pacing indicator here and each one is credited back to the circuit at
//! once; see `router_core::session_pacing` (`CarrierPacing::Transport`).

use std::{
    collections::{HashMap, HashSet, VecDeque},
    fs::File,
    io::{self, Read},
    net::{IpAddr, SocketAddr},
    sync::atomic::Ordering,
    thread,
    time::{Duration, Instant},
};

use router_core::{session::QualifiedName, session_pacing::CarrierPacing};
use transport_ip_sna::{
    anynet::{TcpKind, TcpRecord},
    mptn_compensations::CompensationSet,
    mptn_connect::Connect,
    mptn_ingress::IngressOffer,
    mptn_management_responder::V5Options,
    mptn_segments::Reassembler,
    mptn_session_relay::{
        connect_from_native_bind, connect_response_from_native, native_rsp_from_connect,
    },
};
use transport_ws::wire;

use crate::{
    backoff::Backoff,
    mptn_gateway_port::{
        cleanup_abort, negative_connect_response, GatewayConfig, GatewayEvent, MptnGatewayPort,
        UNOWNED_ASSOCIATION_ID,
    },
    remote::AutoWsHub,
    session_relay::{
        classify, negative_response, PartnerUnit, RelayedSession, UnitKind,
        SENSE_RESOURCE_UNAVAILABLE,
    },
};

/// Live sessions (TCP62 associations) per guest.
const MAX_SESSIONS: usize = 64;
/// Circuit backlog above which the router stops reading an association.
const MAX_CIRCUIT_BACKLOG: usize = 64 * 1024;
/// Records queued toward one association before its circuit is paused.
const MAX_GUEST_QUEUE: usize = 16;
const OUTBOUND_CONNECT_TIMEOUT: Duration = Duration::from_secs(3);
const EXPEDITED_ACK: [u8; 5] = [0, 0, 0, 5, 0x03];
/// Sense X'0806': resource unknown.
const SENSE_RESOURCE_UNKNOWN: [u8; 4] = [0x08, 0x06, 0, 0];
/// A FID2 TH in front of a reduced unit, for the conversions shared with
/// the native relay. Only its length matters to them.
const TH: [u8; 4] = [0x2d, 0, 0, 0];

fn invalid(reason: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, reason.into())
}

fn with_th(reduced: &[u8]) -> Vec<u8> {
    let mut piu = TH.to_vec();
    piu.extend_from_slice(reduced);
    piu
}

fn record(kind: u8, reduced: &[u8]) -> io::Result<TcpRecord> {
    let len = 5 + reduced.len();
    let mut bytes = Vec::with_capacity(len);
    bytes.extend_from_slice(&(len as u32).to_be_bytes());
    bytes.push(kind);
    bytes.extend_from_slice(reduced);
    TcpRecord::decode(bytes)
}

fn fresh_correlator() -> io::Result<[u8; 8]> {
    let mut correlator = [0u8; 8];
    File::open("/dev/urandom")?.read_exact(&mut correlator)?;
    if correlator == [0; 8] {
        correlator[7] = 1;
    }
    Ok(correlator)
}

#[derive(Clone, Debug)]
pub(crate) struct MptnSessionConfig {
    pub(crate) id: String,
    pub(crate) local_ip: IpAddr,
    pub(crate) peer_ip: IpAddr,
    /// The guest CP, checked in FQPCIDs and published as the LU's host.
    pub(crate) guest_cp: QualifiedName,
    pub(crate) guest_lu: QualifiedName,
    pub(crate) guest_lu_types: Vec<i32>,
    /// The concentrator LU the guest's Connects name as destination.
    pub(crate) concentrator_lu: QualifiedName,
    pub(crate) url: String,
    pub(crate) bearer: String,
}

impl MptnSessionConfig {
    fn gateway(&self, local: SocketAddr) -> io::Result<GatewayConfig> {
        Ok(GatewayConfig {
            local,
            peer_ip: self.peer_ip,
            source_lu: self.guest_lu.to_string(),
            destination_lu: self.concentrator_lu.to_string(),
            available_compensations: CompensationSet::from_codes(&[0, 1, 3, 0x10, 0x20, 0x83])
                .map_err(io::Error::other)?,
            options: V5Options {
                son_handler: false,
                keepalive_handler: false,
            },
            cnos_mode: String::new(),
            cnos_limit: 8,
            allow_resumed_user: true,
        })
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Phase {
    /// The BIND is outstanding.
    Binding,
    Bound,
    /// A negative BIND response or an UNBIND passed: the session ends once
    /// its exchange completes.
    Ending,
}

/// What the guest's UNBIND arrived in.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum GuestUnbind {
    Tcp,
    Udp(u16),
}

enum GuestOutput {
    /// A Connect response and whether it is positive. A negative one
    /// closes the association once written.
    ConnectResponse(Vec<u8>, bool),
    Record(TcpRecord),
    /// A TCP62 Abort; `after` is the UNBIND response the concentrator gets
    /// once it is queued.
    Abort(TcpRecord, Option<Vec<u8>>),
    CompleteUdpAbort(u16),
    Close,
}

struct MptnSession {
    relay: RelayedSession,
    association: Option<u64>,
    phase: Phase,
    /// The reduced BIND request, from either side.
    bind: Option<Vec<u8>>,
    /// The guest's Connect request, until its response is queued.
    guest_connect: Option<Connect>,
    guest_unbind: Option<GuestUnbind>,
    to_guest: VecDeque<GuestOutput>,
    segments: Reassembler,
    /// A guest-initiated session's source LU and its FQPCID CP.
    guest: Option<(QualifiedName, String)>,
}

impl MptnSession {
    fn new(relay: RelayedSession) -> Self {
        Self {
            relay,
            association: None,
            phase: Phase::Binding,
            bind: None,
            guest_connect: None,
            guest_unbind: None,
            to_guest: VecDeque::new(),
            segments: Reassembler::default(),
            guest: None,
        }
    }
}

/// Decides whether a guest BIND may open a circuit: `(hub, offer, source
/// LU, target LU)`. `Ok(false)` refuses it with sense X'0806'; an error
/// refuses it with X'0801'.
pub(crate) type GuestAdmission<'a> = dyn FnMut(&mut AutoWsHub, &IngressOffer, &QualifiedName, &QualifiedName) -> io::Result<bool>
    + 'a;

/// The sessions one TCP62 listener relays, each on its own circuit. The
/// explicit carrier and the automatic gateway share it; it owns neither
/// the listener nor the hub.
pub(crate) struct MptnRelayMux {
    id: String,
    sessions: HashMap<u64, MptnSession>,
    associations: HashMap<u64, u64>,
    next_session: u64,
    connect_timeout: Duration,
    /// The router is stopping: new sessions are refused.
    stopping: bool,
}

impl MptnRelayMux {
    pub(crate) fn new(id: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            sessions: HashMap::new(),
            associations: HashMap::new(),
            next_session: 1,
            connect_timeout: OUTBOUND_CONNECT_TIMEOUT,
            stopping: false,
        }
    }

    pub(crate) fn session_count(&self) -> usize {
        self.sessions.len()
    }

    /// Whether `association` carries one of this mux's sessions.
    pub(crate) fn owns(&self, association: u64) -> bool {
        self.associations.contains_key(&association)
    }

    /// The source LU and FQPCID CP of every bound guest-initiated session:
    /// the guest LUs this listener has proven reachable.
    pub(crate) fn bound_guests(&self) -> Vec<(QualifiedName, String)> {
        self.sessions
            .values()
            .filter(|session| session.phase == Phase::Bound)
            .filter_map(|session| session.guest.clone())
            .collect()
    }

    /// Associations whose circuit backlog is full: the listener must not
    /// read them until the concentrator catches up.
    pub(crate) fn busy_associations(&self) -> HashSet<u64> {
        self.associations
            .iter()
            .filter(|(_, session)| {
                self.sessions
                    .get(session)
                    .is_some_and(|s| s.relay.backlog_bytes() >= MAX_CIRCUIT_BACKLOG)
            })
            .map(|(association, _)| *association)
            .collect()
    }

    fn insert(&mut self, session: MptnSession) -> u64 {
        let id = self.next_session;
        self.next_session += 1;
        if let Some(association) = session.association {
            self.associations.insert(association, id);
        }
        self.sessions.insert(id, session);
        id
    }

    /// Accept a concentrator session circuit toward a guest LU the caller
    /// has checked. Its BIND becomes an outbound TCP62 Connect.
    pub(crate) fn incoming_open(
        &mut self,
        hub: &mut AutoWsHub,
        open: wire::IncomingOpen,
    ) -> io::Result<()> {
        if open.profile != wire::CircuitProfile::SessionV1 as i32 {
            return hub.reject_incoming(&open, wire::OpenFailure::Unsupported);
        }
        if self.stopping || self.sessions.len() >= MAX_SESSIONS {
            return hub.reject_incoming(&open, wire::OpenFailure::Busy);
        }
        let Some(port) = hub.accept_session_incoming(open)? else {
            return Ok(());
        };
        tracing::info!(attachment = %self.id, "concentrator session circuit accepted");
        self.insert(MptnSession::new(RelayedSession::local(
            port,
            CarrierPacing::Transport,
        )));
        Ok(())
    }

    /// One listener event. `hub` is `None` while the concentrator is
    /// unreachable: guest BINDs are then refused.
    pub(crate) fn tcp_event(
        &mut self,
        listener: &mut MptnGatewayPort,
        hub: Option<&mut AutoWsHub>,
        admit: &mut GuestAdmission<'_>,
        id: u64,
        event: GatewayEvent,
    ) -> io::Result<()> {
        if let GatewayEvent::UserBind(offer) = event {
            return self.guest_bind(listener, hub, admit, id, offer);
        }
        let Some(&session_id) = self.associations.get(&id) else {
            match event {
                GatewayEvent::Rejected(reason) => {
                    tracing::warn!(attachment = %self.id, association = id, reason, "TCP62 association rejected");
                }
                GatewayEvent::Closed => {}
                _ => {
                    tracing::debug!(association = id, "TCP62 traffic for an ended session");
                    let _ = listener.close_association_for(id);
                }
            }
            return Ok(());
        };
        let Some(session) = self.sessions.get_mut(&session_id) else {
            self.associations.remove(&id);
            return Ok(());
        };
        let result = Self::session_tcp_event(listener, session, id, event);
        if let Err(error) = result {
            tracing::warn!(attachment = %self.id, association = id, %error, "TCP62 session failed");
            let _ = listener.close_association_for(id);
            self.associations.remove(&id);
            session.association = None;
            session.relay.close()?;
        }
        Ok(())
    }

    fn session_tcp_event(
        listener: &mut MptnGatewayPort,
        session: &mut MptnSession,
        id: u64,
        event: GatewayEvent,
    ) -> io::Result<()> {
        match event {
            GatewayEvent::UserNormal(record) | GatewayEvent::UserExpedited(record)
                if record.kind == TcpKind::ExpeditedAck =>
            {
                listener.complete_user_record_for(id)
            }
            GatewayEvent::UserNormal(record) => {
                if let Some(whole) = session.segments.push(&record)? {
                    session.partner_unit(false, &whole.bytes[5..])?;
                }
                listener.complete_user_record_for(id)
            }
            GatewayEvent::UserExpedited(record) => {
                session.partner_unit(true, &record.bytes[5..])?;
                listener.complete_user_record_for(id)?;
                listener.complete_tcp_expedited_for(id)?;
                session
                    .to_guest
                    .push_back(GuestOutput::Record(TcpRecord::decode(
                        EXPEDITED_ACK.to_vec(),
                    )?));
                Ok(())
            }
            GatewayEvent::UserUdpExpedited { sequence, reduced } => {
                session.partner_unit(true, &reduced)?;
                listener.complete_udp_expedited_for(id, sequence)
            }
            GatewayEvent::UserAbort(record) if record.bytes.len() > 5 => {
                session.guest_unbind = Some(GuestUnbind::Tcp);
                session.partner_unit(false, &record.bytes[5..])
            }
            GatewayEvent::UserUdpAbort { sequence, reduced } => {
                session.guest_unbind = Some(GuestUnbind::Udp(sequence));
                session.partner_unit(false, &reduced)
            }
            GatewayEvent::OutboundResponse(response) => {
                let bind = session
                    .bind
                    .as_deref()
                    .ok_or_else(|| invalid("Connect response without a BIND"))?;
                let piu = native_rsp_from_connect(&with_th(bind), &response)?;
                session.partner_unit(false, &piu[TH.len()..])
            }
            GatewayEvent::UserAbort(_) | GatewayEvent::Closed | GatewayEvent::Rejected(_) => {
                // The guest ended the association without an UNBIND: the
                // session is lost unless its exchange already completed.
                session.association = None;
                session.to_guest.clear();
                if session.phase == Phase::Ending {
                    // The UNBIND exchange is under way; the concentrator
                    // closes the circuit when it completes.
                    return Ok(());
                }
                tracing::info!(association = id, "TCP62 association ended without UNBIND");
                session.relay.close()
            }
            GatewayEvent::ManagementReady
            | GatewayEvent::OutboundUdpAbortAcknowledged
            | GatewayEvent::UserBind(_) => Ok(()),
        }
    }

    fn guest_bind(
        &mut self,
        listener: &mut MptnGatewayPort,
        hub: Option<&mut AutoWsHub>,
        admit: &mut GuestAdmission<'_>,
        id: u64,
        offer: IngressOffer,
    ) -> io::Result<()> {
        let connect = offer.connect().clone();
        let bind = connect.connection_data().to_vec();
        if classify(&bind) != UnitKind::BindRequest {
            tracing::warn!(attachment = %self.id, association = id, "TCP62 Connect without a BIND refused");
            return Self::refuse(listener, id, &connect, SENSE_RESOURCE_UNKNOWN);
        }
        if self.stopping {
            tracing::info!(attachment = %self.id, association = id,
                "guest BIND refused: the router is stopping");
            return Self::refuse(listener, id, &connect, SENSE_RESOURCE_UNAVAILABLE);
        }
        if self.sessions.len() >= MAX_SESSIONS {
            return Self::refuse(listener, id, &connect, SENSE_RESOURCE_UNAVAILABLE);
        }
        let Some(hub) = hub else {
            tracing::warn!(attachment = %self.id, association = id,
                "guest BIND refused while the concentrator is unreachable");
            return Self::refuse(listener, id, &connect, SENSE_RESOURCE_UNAVAILABLE);
        };
        let lus = connect
            .source
            .qualified_lu()
            .and_then(|source| Ok((source, connect.destination.qualified_lu()?)))
            .and_then(|(source, target)| {
                Ok((
                    source.parse::<QualifiedName>().map_err(io::Error::other)?,
                    target.parse::<QualifiedName>().map_err(io::Error::other)?,
                ))
            });
        let (source, target) = match lus {
            Ok(lus) => lus,
            Err(error) => {
                tracing::warn!(attachment = %self.id, association = id, %error,
                    "guest BIND with invalid LU names refused");
                return Self::refuse(listener, id, &connect, SENSE_RESOURCE_UNKNOWN);
            }
        };
        match admit(hub, &offer, &source, &target) {
            Ok(true) => {}
            Ok(false) => return Self::refuse(listener, id, &connect, SENSE_RESOURCE_UNKNOWN),
            Err(error) => {
                tracing::warn!(attachment = %self.id, association = id, %error,
                    "guest BIND not admitted");
                return Self::refuse(listener, id, &connect, SENSE_RESOURCE_UNAVAILABLE);
            }
        }
        let port = match hub.open_session_lu(&wire_name(&target), &wire_name(&source)) {
            Ok(Some(port)) => port,
            Ok(None) => {
                tracing::warn!(attachment = %self.id, lu = %target,
                    "guest BIND for an LU without a current route refused");
                return Self::refuse(listener, id, &connect, SENSE_RESOURCE_UNKNOWN);
            }
            Err(error) => {
                tracing::warn!(attachment = %self.id, %error, "guest BIND circuit could not be opened");
                return Self::refuse(listener, id, &connect, SENSE_RESOURCE_UNAVAILABLE);
            }
        };
        let relay = RelayedSession::partner(port, CarrierPacing::Transport, &bind)?;
        let mut session = MptnSession::new(relay);
        session.association = Some(id);
        session.bind = Some(bind);
        session.guest_connect = Some(connect);
        session.guest = Some((source.clone(), offer.peer_cp().to_owned()));
        tracing::info!(attachment = %self.id, association = id, source_lu = %source,
            target_lu = %target, "guest session opened on a SessionV1 circuit");
        self.insert(session);
        Ok(())
    }

    fn refuse(
        listener: &mut MptnGatewayPort,
        id: u64,
        connect: &Connect,
        sense: [u8; 4],
    ) -> io::Result<()> {
        let queued = negative_connect_response(connect, sense)
            .and_then(|bytes| listener.queue_relay_connect_response_for(id, &bytes));
        if !matches!(queued, Ok(true)) {
            let _ = listener.close_association_for(id);
        }
        Ok(())
    }

    pub(crate) fn pump(&mut self, listener: &mut MptnGatewayPort) -> io::Result<bool> {
        let mut progress = false;
        let ids: Vec<u64> = self.sessions.keys().copied().collect();
        for id in ids {
            let session = self.sessions.get_mut(&id).unwrap();
            let accept = session.to_guest.len() < MAX_GUEST_QUEUE;
            let pump = session.relay.pump(accept)?;
            for unit in pump.to_partner {
                progress = true;
                self.deliver(listener, id, unit)?;
            }
            let session = self.sessions.get_mut(&id).unwrap();
            if session.relay.is_closed() && session.association.is_some() {
                Self::relay_closed(session);
            }
            progress |= Self::flush_guest(listener, session)?;
            if session.relay.is_closed() && session.to_guest.is_empty() {
                self.sessions.remove(&id);
                // Late events of an association the listener is still
                // closing find no session.
                self.associations.retain(|_, session| *session != id);
                progress = true;
            }
        }
        Ok(progress)
    }

    /// The circuit closed: tell the guest what it still waits for.
    fn relay_closed(session: &mut MptnSession) {
        if session
            .to_guest
            .back()
            .is_some_and(|out| matches!(out, GuestOutput::Close | GuestOutput::Abort(..)))
        {
            return;
        }
        let output = match (session.phase, session.guest_connect.take()) {
            (Phase::Binding, Some(connect)) => session
                .bind
                .as_deref()
                .and_then(|bind| {
                    connect_response_from_native(
                        &connect,
                        &with_th(bind),
                        &with_th(&negative_response(bind, SENSE_RESOURCE_UNAVAILABLE)),
                    )
                    .and_then(|(response, _)| response.encode())
                    .ok()
                })
                .map_or(GuestOutput::Close, |bytes| {
                    GuestOutput::ConnectResponse(bytes, false)
                }),
            (Phase::Bound, _) => GuestOutput::Abort(cleanup_abort(), None),
            _ => GuestOutput::Close,
        };
        session.to_guest.push_back(output);
    }

    /// One unit from the concentrator for the guest.
    fn deliver(
        &mut self,
        listener: &mut MptnGatewayPort,
        id: u64,
        unit: PartnerUnit,
    ) -> io::Result<()> {
        let session = self.sessions.get_mut(&id).unwrap();
        match classify(&unit.reduced) {
            UnitKind::BindRequest => return self.open_outbound(listener, id, unit.reduced),
            UnitKind::BindResponse { positive } => {
                let connect = session
                    .guest_connect
                    .take()
                    .ok_or_else(|| invalid("BIND response without a guest Connect"))?;
                let bind = session.bind.as_deref().unwrap_or_default();
                let (response, _) = connect_response_from_native(
                    &connect,
                    &with_th(bind),
                    &with_th(&unit.reduced),
                )?;
                session.phase = if positive {
                    Phase::Bound
                } else {
                    Phase::Ending
                };
                session
                    .to_guest
                    .push_back(GuestOutput::ConnectResponse(response.encode()?, positive));
            }
            UnitKind::UnbindRequest => {
                session.phase = Phase::Ending;
                let reply = vec![unit.reduced[0], unit.reduced[1], 0xeb, 0x80, 0, 0x32];
                session.to_guest.push_back(GuestOutput::Abort(
                    record(0x10, &unit.reduced)?,
                    Some(reply),
                ));
            }
            UnitKind::UnbindResponse => {
                session.phase = Phase::Ending;
                let output = match session.guest_unbind {
                    Some(GuestUnbind::Udp(sequence)) => GuestOutput::CompleteUdpAbort(sequence),
                    _ => GuestOutput::Close,
                };
                session.to_guest.push_back(output);
            }
            UnitKind::Other => {
                let kind = if unit.expedited { 1 } else { 0 };
                session
                    .to_guest
                    .push_back(GuestOutput::Record(record(kind, &unit.reduced)?));
            }
        }
        Ok(())
    }

    fn open_outbound(
        &mut self,
        listener: &mut MptnGatewayPort,
        id: u64,
        bind: Vec<u8>,
    ) -> io::Result<()> {
        let connected = connect_from_native_bind(&with_th(&bind), fresh_correlator()?)
            .and_then(|connect| listener.open_outbound(connect, self.connect_timeout));
        let session = self.sessions.get_mut(&id).unwrap();
        session.bind = Some(bind.clone());
        match connected {
            Ok(association) => {
                tracing::info!(attachment = %self.id, association, "concentrator BIND sent to the guest over TCP62");
                session.association = Some(association);
                self.associations.insert(association, id);
            }
            Err(error) => {
                tracing::warn!(attachment = %self.id, %error, "TCP62 guest unreachable for concentrator BIND");
                session.phase = Phase::Ending;
                let refusal = negative_response(&bind, SENSE_RESOURCE_UNAVAILABLE);
                if let Err(error) = session.relay.accept_partner_unit(false, &refusal) {
                    tracing::debug!(%error, "concentrator BIND refusal not relayed");
                    session.relay.close()?;
                }
            }
        }
        Ok(())
    }

    fn flush_guest(listener: &mut MptnGatewayPort, session: &mut MptnSession) -> io::Result<bool> {
        let mut progress = false;
        while let Some(front) = session.to_guest.front() {
            let Some(id) = session.association else {
                session.to_guest.clear();
                break;
            };
            let queued = match front {
                GuestOutput::ConnectResponse(bytes, _) => {
                    listener.queue_relay_connect_response_for(id, bytes)
                }
                GuestOutput::Record(record) if listener.user_active_for(id) => {
                    listener.queue_user_record_for(id, record)
                }
                GuestOutput::Record(_) if listener.has_association(id) => Ok(false),
                GuestOutput::Record(_) => Err(invalid("TCP62 association closed")),
                GuestOutput::Abort(record, _) => listener.queue_tcp_abort_for(id, record),
                GuestOutput::CompleteUdpAbort(sequence) => listener
                    .complete_udp_abort_for(id, *sequence)
                    .and_then(|()| listener.close_association_for(id))
                    .map(|()| true),
                GuestOutput::Close => listener.close_association_for(id).map(|()| true),
            };
            match queued {
                Ok(false) => break,
                Ok(true) => {}
                Err(error) => {
                    tracing::debug!(association = id, %error, "TCP62 output dropped");
                }
            }
            progress = true;
            let done = session.to_guest.pop_front().unwrap();
            // The listener closes an association after a final Abort or
            // negative Connect response is written.
            match done {
                GuestOutput::Abort(_, after) => {
                    session.association = None;
                    if let Some(reply) = after {
                        session.relay.accept_partner_unit(false, &reply)?;
                    }
                }
                GuestOutput::ConnectResponse(_, false)
                | GuestOutput::Close
                | GuestOutput::CompleteUdpAbort(_) => {
                    session.association = None;
                }
                _ => {}
            }
        }
        Ok(progress)
    }

    /// The concentrator connection is gone: every circuit is closed, and
    /// the next pump tells each guest session.
    pub(crate) fn close_circuits(&mut self) {
        for session in self.sessions.values_mut() {
            let _ = session.relay.close();
        }
    }

    /// The router is stopping: every circuit closes, so the next pumps end
    /// each guest session (a cleanup UNBIND in a TCP62 Abort, or a
    /// negative Connect response to a BIND not yet answered). From now on
    /// guest BINDs get a negative response (sense X'08010000') and
    /// concentrator opens are refused as busy.
    pub(crate) fn begin_shutdown(&mut self) {
        self.stopping = true;
        self.close_circuits();
    }

    /// Every session has ended and its last TCP62 output is queued.
    pub(crate) fn quiesced(&self) -> bool {
        self.sessions.is_empty()
    }

    pub(crate) fn shutdown(&mut self, listener: &mut MptnGatewayPort) {
        for session in self.sessions.values_mut() {
            if let Some(id) = session.association {
                if session.phase == Phase::Bound {
                    let _ = listener.queue_tcp_abort_for(id, &cleanup_abort());
                }
            }
            let _ = session.relay.close();
        }
        for _ in 0..self.sessions.len() * 4 {
            if listener.poll_association_once(false).is_err() {
                break;
            }
        }
        self.sessions.clear();
        self.associations.clear();
    }
}

pub(crate) struct MptnSessionCarrier {
    config: MptnSessionConfig,
    listener: MptnGatewayPort,
    hub: AutoWsHub,
    mux: MptnRelayMux,
}

impl MptnSessionCarrier {
    pub(crate) fn new(
        config: MptnSessionConfig,
        mut listener: MptnGatewayPort,
        hub: AutoWsHub,
    ) -> Self {
        listener.enable_relay();
        listener.set_expected_peer_cp(config.guest_cp.to_string());
        let mux = MptnRelayMux::new(config.id.clone());
        Self {
            config,
            listener,
            hub,
            mux,
        }
    }

    #[cfg(test)]
    pub(crate) fn session_count(&self) -> usize {
        self.mux.session_count()
    }

    #[cfg(test)]
    pub(crate) fn listener(&self) -> &MptnGatewayPort {
        &self.listener
    }

    /// One bounded scheduling pass. Returns whether anything progressed.
    pub(crate) fn step(&mut self) -> io::Result<bool> {
        let mut progress = false;
        while let Some(open) = self.hub.poll_incoming()? {
            progress = true;
            self.incoming_open(open)?;
        }
        let busy = self.mux.busy_associations();
        // The listener admits only the configured LU pair.
        let mut admit =
            |_: &mut AutoWsHub, _: &IngressOffer, _: &QualifiedName, _: &QualifiedName| Ok(true);
        for _ in 0..16 {
            let Some((id, event)) = self
                .listener
                .poll_association_once_with_credit(|id| !busy.contains(&id))?
            else {
                break;
            };
            progress = true;
            self.mux.tcp_event(
                &mut self.listener,
                Some(&mut self.hub),
                &mut admit,
                id,
                event,
            )?;
            if id != UNOWNED_ASSOCIATION_ID {
                self.listener.take_completed_user_records_for(id);
            }
        }
        progress |= self.mux.pump(&mut self.listener)?;
        Ok(progress)
    }

    fn incoming_open(&mut self, open: wire::IncomingOpen) -> io::Result<()> {
        if open.profile != wire::CircuitProfile::SessionV1 as i32 {
            return self
                .hub
                .reject_incoming(&open, wire::OpenFailure::Unsupported);
        }
        let target_is_guest = open
            .target
            .as_ref()
            .and_then(|target| self.hub.local_route(target))
            .and_then(|route| match route.resource.as_ref() {
                Some(wire::route_export::Resource::LogicalUnit(lu)) => lu.lu.clone(),
                _ => None,
            })
            .is_some_and(|lu| lu == wire_name(&self.config.guest_lu));
        if !target_is_guest {
            return self
                .hub
                .reject_incoming(&open, wire::OpenFailure::RouteGone);
        }
        self.mux.incoming_open(&mut self.hub, open)
    }

    pub(crate) fn shutdown(&mut self) -> io::Result<()> {
        self.mux.shutdown(&mut self.listener);
        Ok(())
    }

    /// The first stage of `drain`: refuse new sessions and end the
    /// current ones on the following steps.
    pub(crate) fn begin_shutdown(&mut self) {
        self.listener.begin_drain(SENSE_RESOURCE_UNAVAILABLE);
        self.mux.begin_shutdown();
        tracing::info!(attachment = %self.config.id, sessions = self.mux.session_count(),
            "shutdown: ending TCP62 guest sessions");
    }

    /// Every session has ended and its final TCP62 output is written.
    pub(crate) fn shutdown_quiesced(&self) -> bool {
        self.mux.quiesced() && !self.listener.closing()
    }

    /// The router is stopping. New Connects on TCP/397 get a negative
    /// response (-RSP(BIND) X'08010000'), concentrator opens are refused
    /// as busy, and every session ends: a bound one with a cleanup UNBIND
    /// in a TCP62 Abort. Then the concentrator connection closes. Bounded
    /// by `shutdown::ORDERLY`.
    pub(crate) fn drain(&mut self) -> io::Result<()> {
        let started = Instant::now();
        self.begin_shutdown();
        while !self.shutdown_quiesced() && started.elapsed() < crate::shutdown::ORDERLY {
            match self.step() {
                Ok(true) => {}
                Ok(false) => thread::sleep(Duration::from_micros(200)),
                Err(error) => {
                    tracing::debug!(%error, "TCP62 carrier step failed during shutdown");
                    break;
                }
            }
        }
        self.mux.shutdown(&mut self.listener);
        if let Err(error) = self.hub.close() {
            tracing::debug!(%error, "concentrator connection close at shutdown");
        }
        tracing::info!(attachment = %self.config.id, elapsed_ms = started.elapsed().as_millis(),
            "graceful shutdown complete");
        Ok(())
    }
}

impl MptnSession {
    /// One complete unit from the guest.
    fn partner_unit(&mut self, expedited: bool, reduced: &[u8]) -> io::Result<()> {
        if self.relay.is_closed() {
            return Ok(());
        }
        match classify(reduced) {
            UnitKind::BindResponse { positive } => {
                self.phase = if positive {
                    Phase::Bound
                } else {
                    Phase::Ending
                };
            }
            UnitKind::UnbindRequest | UnitKind::UnbindResponse => self.phase = Phase::Ending,
            _ => {}
        }
        let replies = self.relay.accept_partner_unit(expedited, reduced)?;
        for reply in replies {
            let kind = if reply.expedited { 1 } else { 0 };
            self.to_guest
                .push_back(GuestOutput::Record(record(kind, &reply.reduced)?));
        }
        Ok(())
    }
}

fn wire_name(name: &QualifiedName) -> wire::SnaName {
    wire::SnaName {
        netid: name.netid.clone(),
        name: name.name.clone(),
    }
}

/// Run the carrier until stopped, reconnecting after failures.
pub(crate) fn run(config: MptnSessionConfig) -> io::Result<()> {
    let mut backoff = Backoff::connection();
    tracing::info!(attachment = %config.id, local_ip = %config.local_ip, peer_ip = %config.peer_ip,
        guest_lu = %config.guest_lu, concentrator_lu = %config.concentrator_lu,
        "MPTN session carrier starting");
    while !crate::STOP.load(Ordering::Relaxed) {
        let started = Instant::now();
        match run_once(&config) {
            Ok(()) => return Ok(()),
            Err(error) => {
                if started.elapsed() >= crate::backoff::CONNECT_CAP {
                    backoff.reset();
                }
                let delay =
                    crate::runtime::remote_retry(&mut backoff, &error, &config.url).ok_or(error)?;
                crate::runtime::wait_or_stop(delay);
            }
        }
    }
    Ok(())
}

fn connect_hub(config: &MptnSessionConfig) -> io::Result<Option<AutoWsHub>> {
    let mut pending = AutoWsHub::start_connect(&config.url, &config.bearer);
    loop {
        if crate::STOP.load(Ordering::Relaxed) {
            return Ok(None);
        }
        if let Some(result) = pending.try_take() {
            let connected = result.map_err(crate::remote::io_error)?;
            let cp = wire_name(&config.guest_cp);
            let lus = [wire::LuReachability {
                lu: Some(wire_name(&config.guest_lu)),
                hosting_cp: Some(cp.clone()),
                supported_types: config.guest_lu_types.clone(),
            }];
            return AutoWsHub::from_connected(&config.url, connected, &[cp], &lus).map(Some);
        }
        thread::sleep(Duration::from_millis(10));
    }
}

fn run_once(config: &MptnSessionConfig) -> io::Result<()> {
    let Some(hub) = connect_hub(config)? else {
        return Ok(());
    };
    let listener = MptnGatewayPort::bind(config.gateway(SocketAddr::new(config.local_ip, 397))?)?;
    tracing::info!(attachment = %config.id, "MPTN session carrier listening on TCP and UDP 397");
    let mut carrier = MptnSessionCarrier::new(config.clone(), listener, hub);
    while !crate::STOP.load(Ordering::Relaxed) {
        match carrier.step() {
            Ok(true) => {}
            Ok(false) => thread::sleep(Duration::from_micros(200)),
            Err(error) => {
                let _ = carrier.shutdown();
                return Err(error);
            }
        }
    }
    carrier.drain()
}

#[cfg(test)]
#[path = "mptn_session_carrier_tests.rs"]
mod tests;
