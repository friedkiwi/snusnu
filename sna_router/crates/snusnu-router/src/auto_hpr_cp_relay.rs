//! CP-CP sessions between an EE peer and the concentrator, relayed whole.
//!
//! With a concentrator, SNUSNU.SVC is the network node server of the end
//! nodes behind every router (concentrator `local_appn.go`). On an EE link
//! this router presents that CP, so the peer's two CPSVCMG sessions belong to
//! SVC, not to the router. Each crosses unchanged on its own SessionV1
//! circuit, as on a native link:
//!
//! - the peer's session (peer CP is PLU) arrives on the inbound CP-CP RTP
//!   connection; its circuit goes to SVC.
//! - SVC's session (SVC is PLU) arrives as a circuit; it goes to the peer on
//!   the outbound CP-CP RTP connection, a one-hop connection without
//!   RouteSetup whose setup carries the BIND.
//!
//! Register, Locate and CP Capabilities pass through; the router answers
//! none of them.

use std::{
    collections::VecDeque,
    io,
    time::{Duration, Instant},
};

use router_core::{
    fid2_bind::{classify_reduced_bind, BindClass},
    hpr_control_bootstrap::HprControlBootstrap,
    hpr_fid5::encode_whole_biu,
    hpr_session_adapter::{HprSessionAdapter, HprSessionPhase, HprSessionRole},
    hpr_session_address::{RtpAssociationScope, RtpObservation},
    session::{Flow, QualifiedName, SessionEvent, SessionIdentity, SessionUnit},
    unbind::{session_failure_ru, SENSE_LINK_FAILURE},
};
use transport_ws::wire;

use crate::{
    auto_hpr_reverse_runtime::WsSessionSource,
    ee_ldlc_endpoint::EeLdlcEndpoint,
    hpr_rtp_port::{HprRtpPort, RtpIngressKind},
    hpr_session_source::{SessionSource, SourceUpdate},
    remote::AutoWsHub,
    session_relay::{negative_response, SENSE_RESOURCE_UNAVAILABLE},
};

/// Units held for one direction of one CP-CP session.
const MAX_QUEUED: usize = 64;
/// How long the peer's BIND waits for its circuit to SVC.
const OPEN_TIMEOUT: Duration = Duration::from_secs(30);
/// UNBIND type X'0F' (cleanup) for a planned stop of the router. SVC
/// stopping its service is a normal CP-CP session deactivation (APPN
/// SC30-3422-04 2.5.3.5); the LDLC DISC that follows ends the link, and
/// the peer starts its CP-CP sessions again when the link is reactivated
/// (2.5.3.4.3), whatever the UNBIND said. The sense bytes are reserved for
/// this type (SNA Formats GA27-3136-20 6.3.141).
const CLEANUP_UNBIND: [u8; 11] = [0, 0, 0x6b, 0x80, 0, 0x32, 0x0f, 0x08, 1, 0, 0];

/// How a relayed CP-CP session ends at the peer.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Ending {
    /// The router stops: cleanup UNBIND (`CLEANUP_UNBIND`).
    Stop,
    /// The circuit to SVC was lost while the EE link stays up (SVC's half
    /// ended, or the concentrator connection dropped): UNBIND X'FE' with
    /// sense X'80020000' (data link failure). Only this outage sense and
    /// X'08120010' are recoverable (SC30-3422-04 2.5.3.4.9, Figure 5-5),
    /// so the peer reactivates its own (contention-winner) session at once
    /// (Figure 5-28, step 7); after any other UNBIND it waits for an
    /// operator or a new XID exchange. SVC's session is the peer's
    /// contention loser: SVC binds it again.
    Outage,
    /// A CP-CP protocol error: UNBIND X'FE' with this sense.
    Failure(u32),
}

impl Ending {
    /// The sense of the negative response to a peer BIND not yet answered.
    /// Every sense but three is a recoverable activation failure (Figure
    /// 5-4): the peer retries its BIND.
    fn refusal_sense(self) -> [u8; 4] {
        match self {
            Ending::Stop | Ending::Outage => SENSE_RESOURCE_UNAVAILABLE,
            Ending::Failure(sense) => sense.to_be_bytes(),
        }
    }
}

fn invalid(reason: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, reason.into())
}

fn wire_name(name: &QualifiedName) -> wire::SnaName {
    wire::SnaName {
        netid: name.netid.clone(),
        name: name.name.clone(),
    }
}

/// Which CP-CP RTP connection a session uses.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Side {
    /// The peer's session, on the peer-originated CP-CP connection.
    Peer,
    /// SVC's session, on the router-originated CP-CP connection.
    Svc,
}

impl Side {
    fn kind(self) -> RtpIngressKind {
        match self {
            Side::Peer => RtpIngressKind::CpSvcMg,
            Side::Svc => RtpIngressKind::CpSvcMgOut,
        }
    }
}

struct CpLeg {
    side: Side,
    adapter: HprSessionAdapter,
    /// The BIND that started the session, as the circuit carries it.
    bind: SessionUnit,
    /// The CP this router presents on the link (SVC), which originates
    /// the UNBINDs it sends.
    origin: QualifiedName,
    /// None while the peer's circuit to SVC is being opened.
    source: Option<WsSessionSource>,
    to_ws: VecDeque<SessionEvent>,
    to_rtp: VecDeque<Vec<u8>>,
    started: Instant,
    /// The circuit ended: the peer gets an UNBIND, then the leg goes.
    circuit_closed: bool,
    /// SVC's BIND is with the peer, which has not answered it: the UNBIND
    /// (reduced) to send once it does.
    unbind_when_open: Option<Vec<u8>>,
    /// The session was up (or binding) when its circuit was lost with the
    /// link up: it ended with the outage UNBIND.
    outage: bool,
}

/// SVC's BIND, waiting for the outbound CP-CP RTP connection.
struct SvcStart {
    /// None once the circuit is lost with the BIND already sent: the
    /// session ends with an outage UNBIND as soon as the peer answers.
    source: Option<WsSessionSource>,
    bind: SessionUnit,
    local_sa: u64,
    setup: Vec<u8>,
    setup_sent: bool,
    /// The outbound CP-CP connection of an earlier session is gone
    /// (`HprRtpPort::replace_cp_out`).
    replaced: bool,
}

pub(crate) struct CpRelay {
    svc: QualifiedName,
    peer: QualifiedName,
    peer_leg: Option<CpLeg>,
    svc_leg: Option<CpLeg>,
    svc_start: Option<SvcStart>,
    /// The CP-CP sessions ended in an outage with the link up (the
    /// concentrator connection or a circuit was lost): SVC is asked to
    /// bind first (`wants_rebind`) until the peer binds again.
    rebind: bool,
}

impl CpRelay {
    pub(crate) fn new(bootstrap: &HprControlBootstrap) -> Self {
        Self {
            svc: bootstrap.local.cp.clone(),
            peer: bootstrap.peer.cp.clone(),
            peer_leg: None,
            svc_leg: None,
            svc_start: None,
            rebind: false,
        }
    }

    /// The peer lost its CP-CP sessions in an outage with the link up and
    /// has not bound its own again. An end node waits for its retry timer
    /// (five minutes on OS/400) before it does, but accepts SVC's BIND and
    /// then binds its own at once (SC30-3422-04 2.5.4.5, Figure 5-22), so
    /// the router asks SVC to bind first (route export `cp_cp_rebind`).
    pub(crate) fn wants_rebind(&self) -> bool {
        self.rebind && self.peer_leg.is_none()
    }

    /// Whether a circuit's first event is SVC's CPSVCMG BIND to this peer.
    pub(crate) fn is_svc_bind(&self, event: &SessionEvent) -> bool {
        let SessionEvent::BindRequest(unit) = event else {
            return false;
        };
        let Ok(rh) = <[u8; 3]>::try_from(unit.rh()) else {
            return false;
        };
        matches!(
            classify_reduced_bind(&rh, unit.ru()),
            Ok(Some(bind)) if matches!(bind.class, BindClass::Management { ref mode } if mode == "CPSVCMG")
                && bind.plu.parse::<QualifiedName>().ok().as_ref() == Some(&self.svc)
                && bind.slu.parse::<QualifiedName>().ok().as_ref() == Some(&self.peer)
        )
    }

    /// A unit on the peer's CP-CP connection. A BIND starts the peer's
    /// session and returns its identity, so the caller can publish the
    /// peer CP as the circuit's source LU.
    pub(crate) fn on_peer(
        &mut self,
        scope: RtpAssociationScope,
        observation: RtpObservation,
        message: &[u8],
        local_sa: u64,
    ) -> io::Result<Option<SessionIdentity>> {
        if self.peer_leg.is_none() {
            let adapter = HprSessionAdapter::new(
                HprSessionRole::PeerPlu,
                scope,
                local_sa,
                Some(self.svc.clone()),
                Some(self.peer.clone()),
            )
            .map_err(|error| invalid(format!("CP-CP session address: {error:?}")))?
            .relay_cp_session();
            let (adapter, ingress) = adapter
                .preview_ingress(observation, message)
                .map_err(|error| invalid(format!("peer CPSVCMG BIND refused: {error:?}")))?;
            let identity = ingress
                .identity
                .clone()
                .ok_or_else(|| invalid("peer CPSVCMG BIND has no identity"))?;
            let Some(SessionEvent::BindRequest(bind)) = ingress.event.clone() else {
                return Err(invalid("peer CPSVCMG BIND did not become a BIND"));
            };
            let mut leg = CpLeg::new(Side::Peer, adapter, bind, self.svc.clone(), None);
            leg.take_ingress(ingress.event, ingress.extra_credit);
            self.peer_leg = Some(leg);
            self.rebind = false;
            tracing::info!(peer_cp = %self.peer, svc = %self.svc,
                "peer CP-CP session relayed to the concentrator");
            return Ok(Some(identity));
        }
        self.peer_leg
            .as_mut()
            .unwrap()
            .ingest(observation, message)?;
        Ok(None)
    }

    /// A unit on the router-originated CP-CP connection: the peer's side of
    /// SVC's session.
    pub(crate) fn on_svc(
        &mut self,
        scope: Option<RtpAssociationScope>,
        observation: RtpObservation,
        message: &[u8],
    ) -> io::Result<()> {
        if let Some(scope) = scope {
            self.activate_svc(scope)?;
        }
        self.svc_leg
            .as_mut()
            .ok_or_else(|| invalid("CP-CP unit for SVC's session before its BIND"))?
            .ingest(observation, message)
    }

    /// SVC already has its CP-CP session to this peer, or one starting.
    pub(crate) fn svc_busy(&self) -> bool {
        self.svc_leg.is_some() || self.svc_start.is_some()
    }

    /// Take SVC's CPSVCMG circuit; its BIND (`first`, not yet completed on
    /// the source) rides the outbound CP-CP RTP connection setup.
    pub(crate) fn start_svc(
        &mut self,
        source: WsSessionSource,
        first: SessionEvent,
        local_sa: u64,
    ) -> io::Result<()> {
        if self.svc_leg.is_some() || self.svc_start.is_some() {
            return Err(invalid("SVC already has a CP-CP session to this peer"));
        }
        let SessionEvent::BindRequest(bind) = first else {
            return Err(invalid("SVC's CP-CP circuit did not start with BIND"));
        };
        let setup = encode_whole_biu(local_sa.to_be_bytes(), Flow::Expedited, &bind)
            .map_err(|error| invalid(format!("SVC CPSVCMG BIND: {error:?}")))?;
        self.svc_start = Some(SvcStart {
            source: Some(source),
            bind,
            local_sa,
            setup,
            setup_sent: false,
            replaced: false,
        });
        tracing::info!(peer_cp = %self.peer, svc = %self.svc,
            "SVC CP-CP session relayed to the peer");
        Ok(())
    }

    /// Once the peer has answered the outbound connection setup, replay the
    /// BIND on an adapter for that connection and check it matches the
    /// bytes already sent.
    fn activate_svc(&mut self, scope: RtpAssociationScope) -> io::Result<()> {
        let Some(start) = self.svc_start.as_ref() else {
            return Ok(());
        };
        if !start.setup_sent {
            return Ok(());
        }
        let adapter = HprSessionAdapter::new(
            HprSessionRole::RouterPlu,
            scope,
            start.local_sa,
            Some(self.svc.clone()),
            Some(self.peer.clone()),
        )
        .map_err(|error| invalid(format!("SVC CP-CP session address: {error:?}")))?
        .relay_cp_session();
        let (adapter, egress) = adapter
            .preview_egress(SessionEvent::BindRequest(start.bind.clone()))
            .map_err(|error| invalid(format!("SVC CPSVCMG BIND replay: {error:?}")))?;
        let egress = egress.ok_or_else(|| invalid("SVC CPSVCMG BIND replay has no BIU"))?;
        if egress.message != start.setup || egress.observation.tcid != scope.initial_plu_tcid {
            return Err(invalid("SVC CPSVCMG BIND replay differs from RTP setup"));
        }
        let mut start = self.svc_start.take().unwrap();
        let lost = start.source.is_none();
        if let Some(source) = start.source.as_mut() {
            source.complete_received(true)?;
        }
        let mut leg = CpLeg::new(
            Side::Svc,
            adapter,
            start.bind,
            self.svc.clone(),
            start.source,
        );
        if lost {
            leg.end_circuit(Ending::Outage)?;
        }
        self.svc_leg = Some(leg);
        Ok(())
    }

    pub(crate) fn pump(
        &mut self,
        link: &EeLdlcEndpoint,
        rtp: &mut HprRtpPort,
        hub: Option<&mut AutoWsHub>,
        now_us: u64,
    ) -> io::Result<()> {
        if let Some(start) = self.svc_start.as_mut() {
            if !start.replaced {
                rtp.replace_cp_out();
                start.replaced = true;
            }
            if !start.setup_sent && rtp.open_cp(link, &start.setup, now_us)? {
                start.setup_sent = true;
            }
        }
        if let Some(scope) = rtp.cp_out_scope() {
            self.activate_svc(scope)?;
        }
        if let Some(leg) = self.peer_leg.as_mut() {
            if leg.source.is_none() && !leg.circuit_closed {
                // Before the concentrator accepts, keep the BIND until the
                // open deadline. While the concentrator connection is down
                // the BIND waits for it, however long: the deadline counts
                // only while it is up.
                let port = match hub {
                    Some(hub) => {
                        hub.open_session_lu(&wire_name(&self.svc), &wire_name(&self.peer))?
                    }
                    None => {
                        leg.started = Instant::now();
                        None
                    }
                };
                match port {
                    Some(port) => leg.source = Some(WsSessionSource::new(port)),
                    None if leg.started.elapsed() > OPEN_TIMEOUT => {
                        tracing::warn!(peer_cp = %self.peer, svc = %self.svc,
                            "no circuit to SVC for the peer's CP-CP session; its BIND refused");
                        leg.end_circuit(Ending::Outage)?;
                    }
                    None => {}
                }
            }
        }
        for slot in [&mut self.peer_leg, &mut self.svc_leg] {
            let Some(leg) = slot.as_mut() else {
                continue;
            };
            if leg.pump(link, rtp, now_us)? {
                tracing::info!(peer_cp = %self.peer, side = ?leg.side, "CP-CP session ended");
                self.rebind |= leg.outage;
                if let Some(source) = leg.source.as_mut() {
                    source.close()?;
                }
                *slot = None;
            }
        }
        Ok(())
    }

    /// The router is stopping: both CP-CP sessions end with a cleanup
    /// UNBIND to the peer (see `CLEANUP_UNBIND`), and their circuits to
    /// SVC close.
    pub(crate) fn begin_shutdown(&mut self) -> io::Result<()> {
        if let Some(source) = self.svc_start.take().and_then(|start| start.source) {
            let mut source = source;
            source.close()?;
        }
        for leg in [&mut self.peer_leg, &mut self.svc_leg]
            .into_iter()
            .flatten()
        {
            if let Some(source) = leg.source.as_mut() {
                source.close()?;
            }
            leg.end_circuit(Ending::Stop)?;
        }
        Ok(())
    }

    /// The concentrator connection is gone, the EE link stays up. Each
    /// relayed CP-CP session ends at the peer with the recoverable outage
    /// UNBIND (`Ending::Outage`), so the peer binds again; its BIND then
    /// waits for the concentrator to come back (`pump`). SVC's BIND not yet
    /// sent to the peer is dropped; SVC binds again after the reconnect.
    pub(crate) fn on_hub_lost(&mut self) -> io::Result<()> {
        if let Some(start) = self.svc_start.as_mut() {
            if start.setup_sent {
                start.source = None;
            } else {
                self.svc_start = None;
            }
        }
        for leg in [&mut self.peer_leg, &mut self.svc_leg]
            .into_iter()
            .flatten()
        {
            // The port belongs to the lost connection; dropping it is all
            // that is left to do with it.
            if leg.source.take().is_some() {
                tracing::info!(peer_cp = %self.peer, side = ?leg.side,
                    "concentrator connection lost; peer CP-CP session gets a recoverable outage UNBIND");
                leg.end_circuit(Ending::Outage)?;
            }
        }
        Ok(())
    }

    /// A CP-CP protocol error ends both sessions: each gets UNBIND X'FE'
    /// with `sense` (a peer BIND not yet answered, a negative response),
    /// and their circuits to SVC close. Returns the units for the peer and
    /// the connection each goes on (`RtpIngressKind::CpSvcMg` for the
    /// peer's session, `CpSvcMgOut` for SVC's); the legs are gone.
    pub(crate) fn fail(&mut self, sense: u32) -> io::Result<Vec<(RtpIngressKind, Vec<u8>)>> {
        // The same units would fail again: SVC is not asked to bind.
        self.rebind = false;
        if let Some(mut source) = self.svc_start.take().and_then(|start| start.source) {
            let _ = source.close();
        }
        let mut units = Vec::new();
        for slot in [&mut self.peer_leg, &mut self.svc_leg] {
            let Some(mut leg) = slot.take() else {
                continue;
            };
            if let Some(source) = leg.source.as_mut() {
                let _ = source.close();
            }
            leg.to_rtp.clear();
            leg.end_circuit(Ending::Failure(sense))?;
            units.extend(leg.to_rtp.drain(..).map(|unit| (leg.side.kind(), unit)));
        }
        Ok(units)
    }

    /// Whether the peer's CP-CP session and SVC's are relayed.
    pub(crate) fn legs(&self) -> (bool, bool) {
        (self.peer_leg.is_some(), self.svc_leg.is_some())
    }

    /// No CP-CP session is left.
    pub(crate) fn is_idle(&self) -> bool {
        self.peer_leg.is_none() && self.svc_leg.is_none() && self.svc_start.is_none()
    }

    /// The peer replaced or lost its CP-CP connection: end both circuits.
    pub(crate) fn reset(&mut self) -> io::Result<()> {
        let sources = [
            self.peer_leg.take().and_then(|leg| leg.source),
            self.svc_leg.take().and_then(|leg| leg.source),
            self.svc_start.take().and_then(|start| start.source),
        ];
        for mut source in sources.into_iter().flatten() {
            source.close()?;
        }
        Ok(())
    }
}

impl CpLeg {
    fn new(
        side: Side,
        adapter: HprSessionAdapter,
        bind: SessionUnit,
        origin: QualifiedName,
        source: Option<WsSessionSource>,
    ) -> Self {
        Self {
            side,
            adapter,
            bind,
            origin,
            source,
            to_ws: VecDeque::new(),
            to_rtp: VecDeque::new(),
            started: Instant::now(),
            circuit_closed: false,
            unbind_when_open: None,
            outage: false,
        }
    }

    /// The UNBIND (reduced) that ends this session at the peer. The CP-CP
    /// BIND is extended, so UNBIND X'FE' carries its FQPCID and Extended
    /// Sense Data (GA27-3136-20 6.3.141).
    fn unbind(&self, ending: Ending) -> Vec<u8> {
        let sense = match ending {
            Ending::Stop => return CLEANUP_UNBIND.to_vec(),
            Ending::Outage => SENSE_LINK_FAILURE,
            Ending::Failure(sense) => sense,
        };
        let mut reduced = vec![0, 0, 0x6b, 0x80, 0];
        reduced.extend_from_slice(&session_failure_ru(
            sense,
            Some(self.bind.ru()),
            &self.origin,
        ));
        reduced
    }

    /// The circuit ended: the peer's session ends as `ending` says unless
    /// it is already ending. A peer BIND still unanswered gets a negative
    /// response; SVC's BIND, still unanswered by the peer, is followed by
    /// the UNBIND once the peer answers it.
    fn end_circuit(&mut self, ending: Ending) -> io::Result<()> {
        if self.circuit_closed {
            return Ok(());
        }
        self.circuit_closed = true;
        self.to_ws.clear();
        if ending == Ending::Outage
            && matches!(
                self.adapter.phase(),
                HprSessionPhase::Open | HprSessionPhase::AwaitBindResult
            )
        {
            self.outage = true;
        }
        let event = match (self.adapter.phase(), self.side) {
            (HprSessionPhase::Closed | HprSessionPhase::AwaitUnbindResult, _) => return Ok(()),
            (HprSessionPhase::AwaitBindResult, Side::Peer) => SessionEvent::BindResult {
                accepted: false,
                unit: SessionUnit::from_reduced(&negative_response(
                    self.bind.as_reduced(),
                    ending.refusal_sense(),
                ))
                .map_err(|error| invalid(format!("CP-CP BIND refusal: {error:?}")))?,
            },
            (HprSessionPhase::AwaitBindResult, Side::Svc) => {
                self.unbind_when_open = Some(self.unbind(ending));
                return Ok(());
            }
            _ => SessionEvent::Unbind(
                SessionUnit::from_reduced(&self.unbind(ending))
                    .map_err(|error| invalid(format!("CP-CP UNBIND: {error:?}")))?,
            ),
        };
        self.send_ending(event);
        Ok(())
    }

    fn send_ending(&mut self, event: SessionEvent) {
        if let Ok((adapter, Some(egress))) = self.adapter.preview_egress(event) {
            self.adapter = adapter;
            self.to_rtp.push_back(egress.message);
        }
    }

    fn take_ingress(&mut self, event: Option<SessionEvent>, credit: Option<SessionEvent>) {
        self.to_ws.extend(event);
        self.to_ws.extend(credit);
    }

    fn ingest(&mut self, observation: RtpObservation, message: &[u8]) -> io::Result<()> {
        if self.to_ws.len() >= MAX_QUEUED {
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "CP-CP circuit backpressure",
            ));
        }
        let (adapter, ingress) = self
            .adapter
            .preview_ingress(observation, message)
            .map_err(|error| invalid(format!("CP-CP unit from the peer: {error:?}")))?;
        self.adapter = adapter;
        // With the circuit gone, the peer's answer to our UNBIND only ends
        // the session here.
        if !self.circuit_closed {
            self.take_ingress(ingress.event, ingress.extra_credit);
        } else if self.adapter.phase() == HprSessionPhase::Open {
            // The peer accepted SVC's BIND after its circuit was lost.
            if let Some(unbind) = self.unbind_when_open.take() {
                let unbind = SessionUnit::from_reduced(&unbind)
                    .map_err(|error| invalid(format!("CP-CP UNBIND: {error:?}")))?;
                self.send_ending(SessionEvent::Unbind(unbind));
            }
        }
        Ok(())
    }

    /// Move units both ways. True when the session is over.
    fn pump(
        &mut self,
        link: &EeLdlcEndpoint,
        rtp: &mut HprRtpPort,
        now_us: u64,
    ) -> io::Result<bool> {
        let mut ended = false;
        if let Some(source) = self.source.as_mut() {
            while let Some(event) = self.to_ws.front() {
                if !source.send(event)? {
                    break;
                }
                self.to_ws.pop_front();
            }
            while !self.circuit_closed && self.to_rtp.len() < MAX_QUEUED {
                match source.poll()? {
                    Some(SourceUpdate::Event(event)) => {
                        let charge = !matches!(event, SessionEvent::Credit { .. });
                        let (adapter, egress) = self
                            .adapter
                            .preview_egress(event)
                            .map_err(|error| invalid(format!("CP-CP unit from SVC: {error:?}")))?;
                        self.adapter = adapter;
                        self.to_rtp.extend(egress.map(|egress| egress.message));
                        source.complete_received(charge)?;
                    }
                    Some(SourceUpdate::Closed) => {
                        ended = true;
                        break;
                    }
                    None => break,
                }
            }
        }
        if ended {
            // SVC's half is gone but the link is up: a recoverable outage,
            // so the peer binds again on its own.
            tracing::info!(side = ?self.side,
                "CP-CP circuit to SVC lost; peer gets a recoverable outage UNBIND");
            self.end_circuit(Ending::Outage)?;
        }
        let mut candidate = self.adapter.clone();
        let mut reply_held = false;
        if let Some(reply) = candidate
            .take_pacing_reply()
            .map_err(|error| invalid(format!("CP-CP pacing reply: {error:?}")))?
        {
            if self.send(link, rtp, &reply.message, now_us)? {
                self.adapter = candidate;
            } else {
                reply_held = true;
            }
        }
        while let Some(message) = self.to_rtp.front() {
            let message = message.clone();
            if !self.send(link, rtp, &message, now_us)? {
                break;
            }
            self.to_rtp.pop_front();
        }
        let drained = self.to_rtp.is_empty() && self.to_ws.is_empty() && !reply_held;
        let unbound = self.adapter.phase() == HprSessionPhase::Closed;
        Ok(drained
            && (unbound
                || self.circuit_closed
                    && self.unbind_when_open.is_none()
                    && self.adapter.phase() != HprSessionPhase::AwaitUnbindResult))
    }

    fn send(
        &self,
        link: &EeLdlcEndpoint,
        rtp: &mut HprRtpPort,
        message: &[u8],
        now_us: u64,
    ) -> io::Result<bool> {
        match self.side {
            Side::Peer => rtp.send(link, self.side.kind(), message, now_us),
            Side::Svc => rtp.send_cp(link, message, now_us),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use router_core::{
        hpr_control_bootstrap::ControlAdvertisement,
        hpr_cv61::{ArbMode, ControlFlowsTower},
        ConnectionGeneration,
    };

    fn q(value: &str) -> QualifiedName {
        value.parse().unwrap()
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

    fn new_relay() -> CpRelay {
        let bootstrap = HprControlBootstrap::new(
            ConnectionGeneration::new(1).unwrap(),
            advertisement("SNUSNU.SVC", 1),
            advertisement("CYBER.SWANKY", 2),
        )
        .unwrap();
        CpRelay::new(&bootstrap)
    }

    fn ebcdic(text: &str) -> Vec<u8> {
        text.bytes()
            .map(|byte| match byte {
                b'A'..=b'I' => 0xc1 + (byte - b'A'),
                b'J'..=b'R' => 0xd1 + (byte - b'J'),
                b'S'..=b'Z' => 0xe2 + (byte - b'S'),
                b'0'..=b'9' => 0xf0 + (byte - b'0'),
                b'.' => 0x4b,
                _ => panic!("unsupported test name"),
            })
            .collect()
    }

    /// BIND RU shaped like the V5R4 CP-CP BIND, between `plu` and `slu`.
    fn bind_ru(plu: &str, slu: &str, mode: &str) -> Vec<u8> {
        let mut ru = vec![
            0x31, 0, 0x13, 7, 0xb0, 0xb0, 0x51, 0x33, 7, 0x87, 0x86, 0x86, 0x87, 7, 6, 2, 0, 0, 0,
            0, 0, 0, 0, 0x94, 0x43, 0, 0,
        ];
        let mut user = vec![0, 8, 2];
        user.extend_from_slice(&ebcdic(mode));
        user.extend_from_slice(&[9, 3, 1, 1, 2, 3, 4, 5, 6, 7]);
        user.push((1 + plu.len()) as u8);
        user.push(4);
        user.extend_from_slice(&ebcdic(plu));
        user.extend_from_slice(&[10, 0x13, 0, 0xb0, 1, 2, 3, 4, 5, 6, 7]);
        ru.push(plu.len() as u8);
        ru.extend_from_slice(&ebcdic(plu));
        ru.push(user.len() as u8);
        ru.extend_from_slice(&user);
        ru.push(0);
        ru.push(slu.len() as u8);
        ru.extend_from_slice(&ebcdic(slu));
        ru
    }

    fn bind_unit(plu: &str, slu: &str, mode: &str) -> SessionUnit {
        let mut reduced = vec![0, 0, 0x6b, 0x80, 0];
        reduced.extend_from_slice(&bind_ru(plu, slu, mode));
        SessionUnit::from_reduced(&reduced).unwrap()
    }

    #[test]
    fn only_svcs_cpsvcmg_bind_to_this_peer_is_the_svc_session() {
        let relay = new_relay();
        let event = |plu, slu, mode| SessionEvent::BindRequest(bind_unit(plu, slu, mode));
        assert!(relay.is_svc_bind(&event("SNUSNU.SVC", "CYBER.SWANKY", "CPSVCMG")));
        // The 5494 printer service's own sessions use SVC's LU, not CPSVCMG.
        assert!(!relay.is_svc_bind(&event("SNUSNU.SVC", "CYBER.SWANKY", "SNASVCMG")));
        assert!(!relay.is_svc_bind(&event("CYBER.SWANKY", "SNUSNU.SVC", "CPSVCMG")));
        assert!(!relay.is_svc_bind(&event("SNUSNU.SVC", "CYBER.OTHER", "CPSVCMG")));
        assert!(!relay.is_svc_bind(&SessionEvent::Reset));
    }

    #[test]
    fn peers_cpsvcmg_bind_starts_its_relayed_session() {
        let mut relay = new_relay();
        let generation = ConnectionGeneration::new(1).unwrap();
        let scope = RtpAssociationScope {
            generation,
            initial_plu_tcid: 0x8000_0000_0000_0011,
            subsequent_plu_tcid: 0x0000_0001_0000_0012,
            slu_tcid: 0x0000_0000_0000_0011,
        };
        let observation = RtpObservation {
            generation,
            tcid: scope.initial_plu_tcid,
        };
        let unit = bind_unit("CYBER.SWANKY", "SNUSNU.SVC", "CPSVCMG");
        let bind = encode_whole_biu(
            0x8002_0100_f0f1_0001u64.to_be_bytes(),
            Flow::Expedited,
            &unit,
        )
        .unwrap();
        let identity = relay
            .on_peer(scope, observation, &bind, ASSIGNOR_SA)
            .unwrap()
            .unwrap();
        assert_eq!(identity.source_lu, q("CYBER.SWANKY"));
        assert_eq!(identity.target_lu, q("SNUSNU.SVC"));
        let leg = relay.peer_leg.as_ref().unwrap();
        assert_eq!(leg.to_ws.len(), 1);
        assert!(matches!(leg.to_ws[0], SessionEvent::BindRequest(_)));
        assert!(leg.source.is_none(), "the circuit opens on the next pump");

        // An LU 6.2 BIND is never a CP-CP session.
        let mut other = new_relay();
        let user = encode_whole_biu(
            0x8002_0100_f0f1_0001u64.to_be_bytes(),
            Flow::Expedited,
            &bind_unit("CYBER.SWANKY", "SNUSNU.SVC", "QPCSUPP"),
        )
        .unwrap();
        let error = other
            .on_peer(scope, observation, &user, ASSIGNOR_SA)
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert!(other.peer_leg.is_none());
    }

    const ASSIGNOR_SA: u64 = (1 << 63) | 0x1234;
}
