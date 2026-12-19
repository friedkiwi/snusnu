//! A scripted HPR peer driving the EE runtime with NLPs over UDP.
//!
//! The peer plays the IBM i side of the lab link: it activates the EE link
//! by XID, opens its CP-CP session and answers the router's, answers
//! RouteSetup, accepts the router's user RTP connections and opens its own.
//! It runs the same router-core RTP, RouteSetup and session-address code
//! as the router, mirrored, so every NLP crosses real UDP sockets and is
//! validated by the router's switching-path, TCID and FID5 checks. The
//! concentrator is the fake from `test_concentrator`.
//!
//! Packet shapes (CP BIND, capabilities, IPM, RSP(BIND) with CV X'62')
//! follow the V5R4 captures used by the HPR unit tests (docs/ee-lab.md,
//! docs/ee-aping-lab.md).

use std::{
    collections::VecDeque,
    net::IpAddr,
    thread,
    time::{Duration, Instant},
};

use router_core::{
    hpr_control_bootstrap::{encode_network_name_component, HprControlBootstrap},
    hpr_fid5::{encode_whole_biu, Fid5WholeBiu},
    hpr_route_setup_initiator::{DirectLinkMetrics, DirectRouteSetupInitiator},
    hpr_route_setup_reply::ReverseLinkMetrics,
    hpr_route_setup_service::DirectRouteSetupService,
    hpr_rtp_outbound_setup::UserSetupConfig,
    hpr_session_adapter::{HprSessionAdapter, HprSessionRole},
    hpr_session_address::RtpAssociationScope,
    session::{Flow, QualifiedName, SessionEvent, SessionUnit},
};
use transport_ws::wire::{self, session_event::Event as WireEvent};

use super::*;
use crate::{
    config::{EeConfig, EeSessionMode},
    ee_ldlc_endpoint::{
        test_support::{active_pair, active_pair_named, send_control_bytes},
        EeLdlcEndpoint,
    },
    hpr_rtp_port::{HprRtpPort, RtpIngress, RtpIngressKind, UserOutLease},
    remote::AutoWsHub,
    test_concentrator::{name, Command, FakeConcentrator, Seen, PEER_NET_LU, WAIT},
};

const ASSIGNOR: u64 = 1 << 63;
const ADDRESS: u64 = (1 << 62) - 1;
const ROUTER_CP: &str = "SOLNET.SNAA";
const PEER_CP: &str = "SOLNET.SNAB";
/// The IBM i LU the concentrator's 5494 sessions bind to.
const PEER_LU: &str = "SOLNET.SNAB";
const SERVICE_LU: &str = "SNUSNU.SVC";
const CPSVCMG: [u8; 7] = [0xc3, 0xd7, 0xe2, 0xe5, 0xc3, 0xd4, 0xc7];

fn q(value: &str) -> QualifiedName {
    value.parse().unwrap()
}

fn ebcdic_name(value: &str) -> Vec<u8> {
    let name = q(value);
    let mut bytes = encode_network_name_component(&name.netid).unwrap();
    bytes.push(0x4b);
    bytes.extend_from_slice(&encode_network_name_component(&name.name).unwrap());
    bytes
}

fn ebcdic_mode(mode: &str) -> Vec<u8> {
    encode_network_name_component(mode).unwrap()
}

/// An LU 6.2 BIND request (reduced: SNF, RH, RU). `pacing` sets RU bytes
/// 8, 9, 12 and 13 (secondary and primary send/receive windows).
fn bind(plu: &str, slu: &str, mode: &str, pacing: [u8; 4]) -> SessionUnit {
    let mut ru = vec![0; 27];
    ru[..4].copy_from_slice(&[0x31, 0, 0x13, 7]);
    ru[4..8].copy_from_slice(&[0xb0, 0xb0, 0x51, 0x33]);
    ru[8] = pacing[0];
    ru[9] = pacing[1];
    // Maximum RU sizes 13 * 2^7 = 1664 bytes both ways.
    ru[10] = 0xd7;
    ru[11] = 0xd7;
    ru[12] = pacing[2];
    ru[13] = pacing[3];
    ru[14..16].copy_from_slice(&[6, 2]);
    let plu = ebcdic_name(plu);
    ru.push(plu.len() as u8);
    ru.extend_from_slice(&plu);
    let mode = ebcdic_mode(mode);
    ru.extend_from_slice(&[3 + mode.len() as u8, 0, 1 + mode.len() as u8, 2]);
    ru.extend_from_slice(&mode);
    ru.push(0); // URC.
    let slu = ebcdic_name(slu);
    ru.push(slu.len() as u8);
    ru.extend_from_slice(&slu);
    let mut reduced = vec![0, 0, 0x6b, 0x80, 0];
    reduced.extend_from_slice(&ru);
    SessionUnit::from_reduced(&reduced).unwrap()
}

/// A positive RSP(BIND) without CV X'62': the SLU adapter adds it.
fn bind_response(pacing: [u8; 4]) -> SessionUnit {
    let mut ru = vec![0; 29];
    ru[0] = 0x31;
    ru[2..4].copy_from_slice(&[0x13, 7]);
    ru[8] = pacing[0];
    ru[9] = pacing[1];
    ru[12] = pacing[2];
    ru[13] = pacing[3];
    ru[14..16].copy_from_slice(&[6, 2]);
    ru.extend_from_slice(&[0, 0]);
    let mut reduced = vec![0, 0, 0xeb, 0x80, 0];
    reduced.extend_from_slice(&ru);
    SessionUnit::from_reduced(&reduced).unwrap()
}

const FIXED_OFFER: [u8; 4] = [3, 3, 3, 3];
const FIXED_REPLY: [u8; 4] = [3, 1, 0x81, 3];
const ADAPTIVE_OFFER: [u8; 4] = [7, 0x87, 0x87, 7];
const ADAPTIVE_REPLY: [u8; 4] = [7, 0x87, 0x87, 7];

fn unit(reduced: &[u8]) -> SessionUnit {
    SessionUnit::from_reduced(reduced).unwrap()
}

/// A data unit: SNF, RH (FMD, BC/EC, DR1, optionally pacing indicator), RU.
fn data(snf: u16, paced: bool, ru: &[u8]) -> SessionUnit {
    let mut reduced = snf.to_be_bytes().to_vec();
    reduced.extend_from_slice(&[0x03, if paced { 0x81 } else { 0x80 }, 0]);
    reduced.extend_from_slice(ru);
    unit(&reduced)
}

fn wire_bind(unit: &SessionUnit) -> WireEvent {
    WireEvent::BindRequest(unit.as_reduced().to_vec())
}

fn wire_info(unit: &SessionUnit, expedited: bool) -> WireEvent {
    WireEvent::Information(wire::SessionInformation {
        reduced_unit: unit.as_reduced().to_vec(),
        expedited,
    })
}

fn wire_credit() -> WireEvent {
    WireEvent::PacingCredit(wire::SessionPacingCredit {
        normal: 1,
        expedited: 0,
    })
}

/// Where a peer session sends: on a router-originated connection (the peer
/// answered its setup) or on one the peer originated.
#[derive(Clone, Copy, Debug)]
enum PeerPath {
    Inbound(RtpAssociationScope),
    Outbound(u64),
}

struct PeerSession {
    adapter: HprSessionAdapter,
    path: PeerPath,
    local_sa: u64,
    events: VecDeque<SessionEvent>,
}

/// The scripted IBM i side.
struct Peer {
    link: EeLdlcEndpoint,
    rtp: HprRtpPort,
    bootstrap: HprControlBootstrap,
    started: Instant,
    /// CP-CP and RouteSetup messages, in arrival order.
    control: VecDeque<RtpIngress>,
    sessions: Vec<PeerSession>,
    route_service: Option<DirectRouteSetupService>,
    route_requests: usize,
    next_sa: u64,
    /// Units for a session the script has not created yet (a BIND).
    unclaimed: VecDeque<RtpIngress>,
    /// Messages waiting for RTP send capacity, in order.
    outbox: VecDeque<(Target, Vec<u8>)>,
    alive: bool,
    /// The router's NCE and NCE instance in its last RouteSetup reply.
    last_route_nce: Option<(Vec<u8>, [u8; 4])>,
}

#[derive(Clone, Copy, Debug)]
enum Target {
    Control(RtpIngressKind),
    Session(PeerPath),
}

impl Peer {
    fn now_us(&self) -> u64 {
        self.started.elapsed().as_micros() as u64
    }

    fn poll(&mut self) {
        if !self.alive {
            return;
        }
        let now = Instant::now();
        let now_us = self.now_us();
        for _ in 0..64 {
            let Some(datagram) = self.link.poll(now).unwrap() else {
                break;
            };
            let messages = self
                .rtp
                .on_ee_ui(&self.link, &datagram, now_us, |_| true)
                .unwrap_or_else(|error| {
                    panic!(
                        "peer rejected an NLP of {} bytes on port {}: {error}",
                        datagram.payload.len(),
                        datagram.port
                    )
                });
            for message in messages {
                self.dispatch(message);
            }
        }
        self.link.tick(now).unwrap();
        self.rtp.tick(&self.link, now_us).unwrap();
        self.flush();
    }

    /// Send queued messages while RTP accepts them (its send rate and
    /// window apply as on the router).
    fn flush(&mut self) {
        while let Some((target, message)) = self.outbox.front() {
            let now_us = self.now_us();
            let sent = match *target {
                Target::Control(RtpIngressKind::CpSvcMgOut) => {
                    self.rtp.send_cp(&self.link, message, now_us)
                }
                Target::Control(RtpIngressKind::RouteSetupOut) => {
                    self.rtp.send_route_out(&self.link, message, now_us)
                }
                Target::Control(kind) => self.rtp.send(&self.link, kind, message, now_us),
                Target::Session(PeerPath::Inbound(scope)) => self
                    .rtp
                    .send_user_on_scope(&self.link, scope, message, now_us),
                Target::Session(PeerPath::Outbound(id)) => {
                    self.rtp.send_user_out(&self.link, id, message, now_us)
                }
            };
            if !sent.unwrap() {
                break;
            }
            self.outbox.pop_front();
        }
    }

    fn dispatch(&mut self, message: RtpIngress) {
        match message.kind {
            RtpIngressKind::User | RtpIngressKind::UserOut => {
                let sa = u64::from_be_bytes(
                    Fid5WholeBiu::parse_complete(&message.bytes)
                        .unwrap()
                        .session_address,
                );
                let owner = self
                    .sessions
                    .iter_mut()
                    .find(|session| sa & ASSIGNOR == 0 && session.local_sa & ADDRESS == sa);
                match owner {
                    Some(session) => {
                        let ingress = session
                            .adapter
                            .ingest_verified(message.observation, &message.bytes)
                            .unwrap();
                        session.events.extend(ingress.event);
                        session.events.extend(ingress.extra_credit);
                    }
                    None => self.unclaimed.push_back(message),
                }
            }
            _ => self.control.push_back(message),
        }
    }

    fn send_control(&mut self, kind: RtpIngressKind, message: &[u8]) {
        self.outbox
            .push_back((Target::Control(kind), message.to_vec()));
        self.flush();
    }

    fn send_session(&mut self, index: usize, event: SessionEvent) {
        let session = &mut self.sessions[index];
        let Some(egress) = session.adapter.encode_event(event).unwrap() else {
            return;
        };
        self.outbox
            .push_back((Target::Session(session.path), egress.message));
        self.flush();
    }

    fn allocate_sa(&mut self) -> u64 {
        self.next_sa += 1;
        ASSIGNOR | self.next_sa
    }
}

struct Harness {
    server: FakeConcentrator,
    hub: AutoWsHub,
    /// The concentrator connection is down (`lose_concentrator`): the
    /// runtime is pumped without one.
    offline: bool,
    router: EeLdlcEndpoint,
    runtime: Option<DirectHprRuntime>,
    attachment: EeConfig,
    started: Instant,
    /// Added to the router's RTP clock, to pass long timers (dally).
    skew_us: u64,
    /// The router's RTP clock in the last step, and a value it is held at
    /// (`hold_clock`).
    last_us: u64,
    held_us: Option<u64>,
    peer: Peer,
    backlog: VecDeque<Seen>,
    /// The CP-CP sessions' addresses: the router's in its RSP(BIND) to
    /// the peer's BIND, and the peer's own (the router's BIND nonce).
    cp_router_sa: u64,
    cp_nonce: u64,
    _trace: Option<tracing::subscriber::DefaultGuard>,
}

impl Harness {
    /// EE link up by XID, CP-CP sessions active both ways.
    /// `ip_octet` and the next one are this test's loopback /16s (other
    /// tests in the crate use 127.73-98).
    fn new(ip_octet: u8) -> Self {
        let mut harness = Self::start(ip_octet, false);
        harness.cp_sessions();
        harness
    }

    /// As behind a concentrator: the router presents SNUSNU.SVC on the
    /// link and relays the peer's CP-CP sessions to it (`CpRelay`); the
    /// fake concentrator plays SVC. Returns the harness and the circuits
    /// of the peer's CP-CP session and of SVC's.
    fn new_relayed(ip_octet: u8) -> (Self, Vec<u8>, Vec<u8>) {
        let mut harness = Self::start(ip_octet, true);
        let (peer_circuit, svc_circuit) = harness.relayed_cp_sessions();
        (harness, peer_circuit, svc_circuit)
    }

    /// As `new_relayed`, with the fake concentrator also publishing a
    /// native-only peer (`test_concentrator::NATIVE_CP`).
    fn new_relayed_with_native_peer(ip_octet: u8) -> Self {
        let mut harness = Self::start_with(ip_octet, true, true);
        harness.relayed_cp_sessions();
        harness
    }

    fn start(ip_octet: u8, relayed: bool) -> Self {
        Self::start_with(ip_octet, relayed, false)
    }

    fn start_with(ip_octet: u8, relayed: bool, native_peer: bool) -> Self {
        let trace = std::env::var("EE_PEER_TRACE").ok().map(|filter| {
            tracing::subscriber::set_default(
                tracing_subscriber::fmt()
                    .with_test_writer()
                    .with_env_filter(tracing_subscriber::EnvFilter::new(filter))
                    .finish(),
            )
        });
        let pid = std::process::id();
        let local_ip = IpAddr::from([127, ip_octet, (pid >> 8) as u8, pid as u8]);
        let peer_ip = IpAddr::from([127, ip_octet.wrapping_add(1), (pid >> 8) as u8, pid as u8]);
        let router_cp = if relayed { SERVICE_LU } else { ROUTER_CP };
        let (router, peer_link) = if relayed {
            active_pair_named(local_ip, peer_ip, SERVICE_LU, PEER_CP)
        } else {
            active_pair(local_ip, peer_ip)
        };
        let bootstrap = router.control_bootstrap().unwrap().unwrap();
        let peer_bootstrap = peer_link.control_bootstrap().unwrap().unwrap();
        assert_eq!(bootstrap.local.cp, q(router_cp));
        assert_eq!(peer_bootstrap.local.cp, q(PEER_CP));

        let (server, mut hub) = connect_concentrator_with(native_peer);
        let attachment = EeConfig {
            id: "ibmi".into(),
            local_ip,
            peer_ip,
            local_cp: Some(router_cp.into()),
            peer_lus: vec![PEER_LU.into()],
            sessions: EeSessionMode::Relayed,
            learned_lu_expiry: crate::config::default_learned_lu_expiry(),
        };
        let mut runtime = start_runtime(bootstrap, &attachment, &mut hub);
        if relayed {
            // As the attachment loop does behind a concentrator.
            runtime.relay_cp_to_concentrator();
        }
        let peer = Peer {
            link: peer_link,
            rtp: HprRtpPort::new(peer_bootstrap.clone()),
            bootstrap: peer_bootstrap,
            started: Instant::now(),
            control: VecDeque::new(),
            sessions: Vec::new(),
            route_service: None,
            route_requests: 0,
            next_sa: 0x100,
            unclaimed: VecDeque::new(),
            outbox: VecDeque::new(),
            alive: true,
            last_route_nce: None,
        };
        Self {
            server,
            hub,
            offline: false,
            router,
            runtime: Some(runtime),
            attachment,
            started: Instant::now(),
            skew_us: 0,
            last_us: 0,
            held_us: None,
            peer,
            backlog: VecDeque::new(),
            cp_router_sa: 0,
            cp_nonce: 0,
            _trace: trace,
        }
    }

    /// The router process restarts and the EE link comes back with it,
    /// while the peer keeps its user RTP connections (it path-switches
    /// them; this peer simply leaves them idle). The peer's control RTP
    /// connections start again, as after the XID exchange.
    fn restart_router(&mut self) {
        self.restart_router_without_cp_sessions();
        self.cp_sessions();
    }

    /// As `restart_router`, before the peer opens its CP-CP session.
    fn restart_router_without_cp_sessions(&mut self) {
        self.runtime = None;
        let bootstrap = self.router.control_bootstrap().unwrap().unwrap();
        self.runtime = Some(start_runtime(bootstrap, &self.attachment, &mut self.hub));
        self.peer.rtp = HprRtpPort::new(self.peer.bootstrap.clone());
        self.peer.control.clear();
        self.peer.unclaimed.clear();
        self.peer.outbox.clear();
        self.peer.sessions.clear();
    }

    /// The peer binds to the concentrator LU and the partner accepts.
    fn open_peer_session(&mut self) -> usize {
        let peer = self.peer_bind(bind(PEER_LU, PEER_NET_LU, "QRMTWSC", FIXED_OFFER));
        let circuit = self.opened_circuit();
        assert!(matches!(
            self.wait_event(&circuit),
            WireEvent::BindRequest(_)
        ));
        self.server.event(
            &circuit,
            WireEvent::BindResult(wire::SessionBindResult {
                accepted: true,
                reduced_unit: bind_response(FIXED_REPLY).as_reduced().to_vec(),
            }),
        );
        assert!(matches!(
            self.peer_event(peer),
            SessionEvent::BindResult { accepted: true, .. }
        ));
        peer
    }

    fn runtime(&self) -> &DirectHprRuntime {
        self.runtime.as_ref().unwrap()
    }

    fn step(&mut self) {
        let now = Instant::now();
        let now_us = self
            .held_us
            .unwrap_or(self.started.elapsed().as_micros() as u64 + self.skew_us);
        self.last_us = now_us;
        self.router.tick(now).unwrap();
        if let Some(runtime) = self.runtime.as_mut() {
            for _ in 0..64 {
                let Some(datagram) = self.router.poll(now).unwrap() else {
                    break;
                };
                runtime
                    .on_datagram(&self.router, &datagram, now_us)
                    .unwrap();
            }
        }
        // As the attachment loop: a runtime whose link went down or began
        // reactivating in this poll is retired, not used.
        if self
            .runtime
            .as_ref()
            .is_some_and(|runtime| !runtime.serves(&self.router))
        {
            self.runtime = None;
        }
        if let Some(runtime) = self.runtime.as_mut().filter(|_| self.offline) {
            runtime.tick(&self.router, now_us).unwrap();
            runtime.pump(&self.router, None, now_us, None).unwrap();
        } else if let Some(runtime) = self.runtime.as_mut() {
            runtime.tick(&self.router, now_us).unwrap();
            if let Some(open) = self.hub.poll_incoming().unwrap() {
                if runtime.can_accept_remote() {
                    runtime
                        .admit_remote_open(&mut self.hub, open, &self.router, "ibmi")
                        .unwrap();
                } else {
                    self.hub
                        .reject_incoming(&open, wire::OpenFailure::Busy)
                        .unwrap();
                }
            }
            runtime
                .pump(&self.router, Some(&mut self.hub), now_us, None)
                .unwrap();
        } else if let Some(open) = self.hub.poll_incoming().unwrap() {
            self.hub
                .reject_incoming(&open, wire::OpenFailure::Busy)
                .unwrap();
        }
        self.peer.poll();
        while let Ok(seen) = self.server.seen.try_recv() {
            self.backlog.push_back(seen);
        }
        thread::sleep(Duration::from_micros(200));
    }

    /// Stop the router's RTP clock at the last step's time. Whatever the
    /// router sent in that step leaves the RTP send rate closed (the next
    /// NLP is due one ARB interval later) until `release_clock`.
    fn hold_clock(&mut self) {
        self.held_us = Some(self.last_us);
    }

    fn release_clock(&mut self) {
        self.held_us = None;
    }

    fn wait_until(&mut self, what: &str, done: impl Fn(&Self) -> bool) {
        let deadline = Instant::now() + WAIT;
        while !done(self) {
            assert!(Instant::now() < deadline, "timed out waiting for {what}");
            self.step();
        }
    }

    fn wait_seen(&mut self, what: &str, mut accept: impl FnMut(&Seen) -> bool) -> Seen {
        let deadline = Instant::now() + WAIT;
        loop {
            if let Some(index) = self.backlog.iter().position(&mut accept) {
                return self.backlog.remove(index).unwrap();
            }
            assert!(
                Instant::now() < deadline,
                "timed out waiting for {what}: {:?}",
                self.backlog
            );
            self.step();
        }
    }

    fn wait_event(&mut self, circuit: &[u8]) -> WireEvent {
        let Seen::Event { event, .. } = self.wait_seen(
            "concentrator event",
            |seen| matches!(seen, Seen::Event { circuit: c, .. } if c == circuit),
        ) else {
            unreachable!()
        };
        event
    }

    fn wait_closed(&mut self, circuit: &[u8]) -> bool {
        let Seen::Closed { reset, .. } = self.wait_seen(
            "circuit close",
            |seen| matches!(seen, Seen::Closed { circuit: c, .. } if c == circuit),
        ) else {
            unreachable!()
        };
        reset
    }

    fn wait_control(&mut self, what: &str, kind: RtpIngressKind) -> RtpIngress {
        let deadline = Instant::now() + WAIT;
        loop {
            if let Some(index) = self
                .peer
                .control
                .iter()
                .position(|message| message.kind == kind)
            {
                return self.peer.control.remove(index).unwrap();
            }
            assert!(Instant::now() < deadline, "peer waited for {what}");
            self.step();
        }
    }

    fn wait_unclaimed(&mut self, what: &str) -> RtpIngress {
        let deadline = Instant::now() + WAIT;
        loop {
            if let Some(message) = self.peer.unclaimed.pop_front() {
                return message;
            }
            assert!(Instant::now() < deadline, "peer waited for {what}");
            self.step();
        }
    }

    fn peer_event(&mut self, index: usize) -> SessionEvent {
        let deadline = Instant::now() + WAIT;
        loop {
            if let Some(event) = self.peer.sessions[index].events.pop_front() {
                return event;
            }
            assert!(
                Instant::now() < deadline,
                "peer session {index} received nothing"
            );
            self.step();
        }
    }

    /// The concentrator connection drops; the EE link stays up, as in the
    /// attachment loop (`keep_ee_across_hub_loss`).
    fn lose_concentrator(&mut self) {
        self.runtime.as_mut().unwrap().on_hub_lost().unwrap();
        self.offline = true;
    }

    /// A new concentrator connection, after `lose_concentrator`.
    fn reconnect_concentrator(&mut self) {
        let (server, mut hub) = connect_concentrator();
        // As the attachment loop publishes on each new connection.
        self.runtime
            .as_ref()
            .unwrap()
            .publish_reachability(&mut hub, None)
            .unwrap();
        self.server = server;
        self.hub = hub;
        self.backlog.clear();
        self.offline = false;
    }

    /// The peer's CPSVCMG session with SVC, then SVC's, relayed by the
    /// router; the router answers neither.
    fn relayed_cp_sessions(&mut self) -> (Vec<u8>, Vec<u8>) {
        // The peer's session: its BIND goes to SVC on a circuit, and SVC's
        // RSP(BIND) comes back to the peer.
        let now_us = self.peer.now_us();
        let bind = peer_cp_bind_to(SERVICE_LU);
        let fqpcid = bind_vector(&bind[15..], 0x60).unwrap();
        assert!(self
            .peer
            .rtp
            .open_cp(&self.peer.link, &bind, now_us)
            .unwrap());
        let peer_circuit = self.relayed_peer_cp_bind(&fqpcid);
        let svc_circuit = self.relayed_svc_cp_bind(vec![0xcc; 16]);
        (peer_circuit, svc_circuit)
    }

    /// SVC's session: a circuit from the concentrator whose BIND rides the
    /// router's CP-CP connection to the peer, which accepts it. Returns the
    /// circuit.
    fn relayed_svc_cp_bind(&mut self, circuit: Vec<u8>) -> Vec<u8> {
        let svc_circuit = self.concentrator_open(circuit);
        let mut reduced = vec![0, 0, 0x6b, 0x80, 0];
        reduced.extend_from_slice(&cp_bind_ru(SERVICE_LU, PEER_CP));
        self.server
            .event(&svc_circuit, WireEvent::BindRequest(reduced));
        let bind = self.wait_control("SVC's CP BIND", RtpIngressKind::CpSvcMg);
        let fid5 = Fid5WholeBiu::parse_complete(&bind.bytes).unwrap();
        let nonce = u64::from_be_bytes(fid5.session_address) & !ASSIGNOR;
        self.cp_nonce = nonce;
        let fqpcid = bind_vector(fid5.ru, 0x60).unwrap();
        let mut response = vec![0x5d, 0, 0, 0];
        response.extend_from_slice(&nonce.to_be_bytes());
        response.extend_from_slice(&[0xeb, 0x80, 0]);
        response.extend_from_slice(&cp_bind_response_ru(&fqpcid));
        response.extend_from_slice(&[0x62, 8]);
        response.extend_from_slice(&0x8000_0000_0000_0007u64.to_be_bytes());
        self.peer.send_control(RtpIngressKind::CpSvcMg, &response);
        bind_result(self.wait_event(&svc_circuit));
        svc_circuit
    }

    /// The peer's CPSVCMG BIND, already sent, reaches SVC on a new circuit;
    /// SVC accepts it and the peer gets the RSP(BIND). Returns the circuit.
    fn relayed_peer_cp_bind(&mut self, fqpcid: &[u8]) -> Vec<u8> {
        let circuit = self.opened_circuit_to(SERVICE_LU);
        let WireEvent::BindRequest(request) = self.wait_event(&circuit) else {
            panic!("the peer's CP-CP circuit did not start with its BIND");
        };
        assert!(unit(&request).ru().windows(7).any(|w| w == CPSVCMG));
        let mut reduced = vec![0, 0, 0xeb, 0x80, 0];
        reduced.extend_from_slice(&cp_bind_response_ru(fqpcid));
        self.server.event(
            &circuit,
            WireEvent::BindResult(wire::SessionBindResult {
                accepted: true,
                reduced_unit: reduced,
            }),
        );
        let response = self.wait_control("SVC's CP RSP(BIND)", RtpIngressKind::CpSvcMgOut);
        let fid5 = Fid5WholeBiu::parse_complete(&response.bytes).unwrap();
        assert_eq!(fid5.rh, [0xeb, 0x80, 0], "CPSVCMG BIND refused");
        self.cp_router_sa = cv62(fid5.ru) & ADDRESS;
        circuit
    }

    /// The peer's CPSVCMG session to the router, then the router's
    /// reciprocal one, as in the V5R4 captures.
    fn cp_sessions(&mut self) {
        let now_us = self.peer.now_us();
        let bind = peer_cp_bind();
        assert!(self
            .peer
            .rtp
            .open_cp(&self.peer.link, &bind, now_us)
            .unwrap());
        let response = self.wait_control("router CP RSP(BIND)", RtpIngressKind::CpSvcMgOut);
        let fid5 = Fid5WholeBiu::parse_complete(&response.bytes).unwrap();
        assert_eq!(fid5.rh, [0xeb, 0x80, 0]);
        let router_sa = cv62(fid5.ru) & ADDRESS;
        self.cp_router_sa = router_sa;
        let mut capabilities = vec![0x5c, 0, 0, 1];
        capabilities.extend_from_slice(&router_sa.to_be_bytes());
        capabilities.extend_from_slice(&[0x0b, 0x91, 0x20]);
        capabilities.extend_from_slice(&[
            0x11, 5, 2, 0xff, 0, 3, 0xd0, 0, 0, 4, 0x22, 0xf0, 0xf0, 0xf1, 0, 0, 0, 0, 30, 0x12,
            0xc1, 0, 0, 0, 0, 0x82, 0x84, 0, 0, 6, 0x33, 0x80, 0, 0, 0xf3, 6, 0x33, 0x80, 0, 0,
            0xf4, 6, 0x33, 0x80, 0, 0, 0xf6,
        ]);
        self.peer
            .send_control(RtpIngressKind::CpSvcMgOut, &capabilities);
        let reply = self.wait_control("router CP capabilities", RtpIngressKind::CpSvcMgOut);
        assert_eq!(
            Fid5WholeBiu::parse_complete(&reply.bytes).unwrap().rh,
            [3, 0x91, 1]
        );
        let mut ipm = vec![0x5d, 0, 0, 0];
        ipm.extend_from_slice(&router_sa.to_be_bytes());
        ipm.extend_from_slice(&[0x83, 1, 0, 0, 0, 1]);
        self.peer.send_control(RtpIngressKind::CpSvcMgOut, &ipm);

        // The router's contention-winner CPSVCMG BIND on its own RTP.
        let bind = self.wait_control("router CP BIND", RtpIngressKind::CpSvcMg);
        let fid5 = Fid5WholeBiu::parse_complete(&bind.bytes).unwrap();
        let nonce = u64::from_be_bytes(fid5.session_address) & !ASSIGNOR;
        self.cp_nonce = nonce;
        let fqpcid = bind_vector(fid5.ru, 0x60).expect("router CP BIND has an FQPCID");
        let mut response = vec![0x5d, 0, 0, 0];
        response.extend_from_slice(&nonce.to_be_bytes());
        response.extend_from_slice(&[0xeb, 0x80, 0]);
        response.extend_from_slice(&[
            0x31, 0, 0x13, 7, 0xb0, 0xb0, 0x51, 0x33, 0, 0x80, 0x86, 0x86, 0x80, 0, 6, 2, 0, 0, 0,
            0, 0, 0, 0, 0, 0x23, 0x40, 0,
        ]);
        response.extend_from_slice(&[0, 13, 0, 8, 2]);
        response.extend_from_slice(&CPSVCMG);
        response.extend_from_slice(&[2, 3, 2, 0, 0]);
        response.extend_from_slice(&fqpcid);
        response.extend_from_slice(&[0x62, 8]);
        response.extend_from_slice(&0x8000_0000_0000_0007u64.to_be_bytes());
        self.peer.send_control(RtpIngressKind::CpSvcMg, &response);
        let capabilities =
            self.wait_control("router reciprocal capabilities", RtpIngressKind::CpSvcMg);
        assert_eq!(
            Fid5WholeBiu::parse_complete(&capabilities.bytes)
                .unwrap()
                .rh,
            [0x0b, 0x91, 0x20]
        );
        let mut ipm = vec![0x5d, 0, 0, 0];
        ipm.extend_from_slice(&nonce.to_be_bytes());
        ipm.extend_from_slice(&[0x83, 1, 0, 0, 0, 1]);
        self.peer.send_control(RtpIngressKind::CpSvcMg, &ipm);
        let mut caps = vec![0x5c, 0, 0, 1];
        caps.extend_from_slice(&nonce.to_be_bytes());
        caps.extend_from_slice(&[3, 0x91, 1, 0, 12, 0x12, 0xc1, 0, 0, 0, 0, 0x82, 0x84, 0, 0]);
        self.peer.send_control(RtpIngressKind::CpSvcMg, &caps);
        self.wait_until("reciprocal CP session", |h| h.runtime().can_accept_remote());
    }

    /// Answer the router's next RouteSetup request to the peer LU.
    fn answer_route_setup(&mut self) {
        let request = self.wait_control("router RouteSetup", RtpIngressKind::RouteSetup);
        let generation = self.peer.bootstrap.generation;
        let service = self.peer.route_service.get_or_insert_with(|| {
            DirectRouteSetupService::new(
                self.peer.bootstrap.clone(),
                q(PEER_LU),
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
            .unwrap()
        });
        let reply = service.prepare_reply(generation, &request.bytes).unwrap();
        let route = service
            .confirm_reply_sent(generation, reply.pcid, &reply.gds)
            .unwrap();
        self.peer
            .send_control(RtpIngressKind::RouteSetup, &reply.gds);
        self.peer.rtp.authorize_user_route(route).unwrap();
        self.peer.route_requests += 1;
    }

    /// Accept the router's next BIND (initial on a new connection or
    /// subsequent on an established one); returns the peer session index.
    fn accept_router_bind(&mut self, reply: [u8; 4]) -> (usize, SessionUnit) {
        self.accept_router_bind_from(reply, SERVICE_LU)
    }

    /// As `accept_router_bind`, for a BIND whose PLU node is `plu_cp`.
    fn accept_router_bind_from(&mut self, reply: [u8; 4], plu_cp: &str) -> (usize, SessionUnit) {
        let message = self.wait_unclaimed("router BIND");
        let scope = self.peer.rtp.user_scope_for(&message.observation).unwrap();
        let local_sa = self.peer.allocate_sa();
        let constructor = if message.observation.tcid == scope.initial_plu_tcid {
            HprSessionAdapter::new
        } else {
            assert_eq!(message.observation.tcid, scope.subsequent_plu_tcid);
            HprSessionAdapter::new_subsequent
        };
        // The PLU is the concentrator's LU, hosted by its CP.
        let mut adapter = constructor(
            HprSessionRole::PeerPlu,
            scope,
            local_sa,
            Some(q(PEER_CP)),
            Some(q(plu_cp)),
        )
        .unwrap()
        .relay_pacing();
        let ingress = adapter
            .ingest_verified(message.observation, &message.bytes)
            .unwrap();
        let Some(SessionEvent::BindRequest(request)) = ingress.event else {
            panic!("router unit is not a BIND: {:?}", ingress.event);
        };
        self.peer.sessions.push(PeerSession {
            adapter,
            path: PeerPath::Inbound(scope),
            local_sa,
            events: VecDeque::new(),
        });
        let index = self.peer.sessions.len() - 1;
        self.peer.send_session(
            index,
            SessionEvent::BindResult {
                accepted: true,
                unit: bind_response(reply),
            },
        );
        (index, request)
    }

    /// The peer starts a session to a concentrator LU: RouteSetup and a new
    /// user RTP for the first, a subsequent BIND on it for later ones.
    fn peer_bind(&mut self, request: SessionUnit) -> usize {
        let existing = self
            .peer
            .sessions
            .iter()
            .find_map(|session| match session.path {
                PeerPath::Outbound(id) => Some(id),
                PeerPath::Inbound(_) => None,
            });
        let local_sa = self.peer.allocate_sa();
        let fid5 = encode_whole_biu(local_sa.to_be_bytes(), Flow::Expedited, &request).unwrap();
        let (id, subsequent) = match existing {
            Some(id) => {
                self.peer.rtp.join_user_out(id, local_sa).unwrap();
                (id, true)
            }
            None => {
                let mut initiator = DirectRouteSetupInitiator::new(
                    self.peer.bootstrap.clone(),
                    q(PEER_NET_LU),
                    1,
                    [0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57, 0x58],
                    vec![0xa4, 0x31],
                    [0xff, 0xfa, 0x77, 0x31],
                    DirectLinkMetrics {
                        transmission_time_us: 1000,
                        capacity_kbps: 100_000,
                        liveness_seconds: 10,
                    },
                )
                .unwrap();
                let route_request = initiator.request().to_vec();
                let now_us = self.peer.now_us();
                assert!(self
                    .peer
                    .rtp
                    .open_route_out(&self.peer.link, &route_request, now_us)
                    .unwrap());
                initiator.confirm_request_sent(&route_request).unwrap();
                let reply =
                    self.wait_control("router RouteSetup reply", RtpIngressKind::RouteSetupOut);
                let route = initiator
                    .observe_reply(self.peer.bootstrap.generation, &reply.bytes)
                    .unwrap();
                self.peer.last_route_nce = Some((
                    route.peer_user_nce_label.clone(),
                    route.peer_user_nce_instance,
                ));
                let config = UserSetupConfig {
                    local_nce_label: route.local_user_nce_label,
                    local_nce_instance: route.local_user_nce_instance,
                    peer_nce_label: route.peer_user_nce_label,
                    peer_nce_instance: route.peer_user_nce_instance,
                    peer_link_label: route.peer_link_label,
                    cos_tpf: route.cos_tpf,
                    target_lu: route.target_lu.to_string(),
                    maximum_packet_size: route.maximum_packet_size,
                };
                let lease = self
                    .peer
                    .rtp
                    .open_user_out(&self.peer.link, local_sa, &fid5, config, true)
                    .unwrap();
                let UserOutLease::Opened(id) = lease else {
                    unreachable!()
                };
                let now_us = self.peer.now_us();
                assert!(self
                    .peer
                    .rtp
                    .send_user_out_setup(&self.peer.link, id, now_us)
                    .unwrap());
                (id, false)
            }
        };
        self.wait_until("peer user RTP CIE", |h| {
            h.peer.rtp.user_out_scope(id).is_some()
        });
        let scope = self.peer.rtp.user_out_scope(id).unwrap();
        let constructor = if subsequent {
            HprSessionAdapter::new_subsequent
        } else {
            HprSessionAdapter::new
        };
        let mut adapter = constructor(
            HprSessionRole::RouterPlu,
            scope,
            local_sa,
            Some(q(PEER_CP)),
            Some(q(crate::test_concentrator::PEER_NET_CP)),
        )
        .unwrap()
        .relay_pacing();
        let egress = adapter
            .encode_event(SessionEvent::BindRequest(request))
            .unwrap()
            .unwrap();
        assert_eq!(egress.message, fid5);
        if subsequent {
            self.peer
                .outbox
                .push_back((Target::Session(PeerPath::Outbound(id)), fid5.clone()));
        }
        self.peer.sessions.push(PeerSession {
            adapter,
            path: PeerPath::Outbound(id),
            local_sa,
            events: VecDeque::new(),
        });
        self.peer.sessions.len() - 1
    }

    /// The concentrator opens a circuit toward the peer LU.
    fn concentrator_open(&mut self, circuit: Vec<u8>) -> Vec<u8> {
        self.server.send(Command::Open {
            circuit: circuit.clone(),
            target_lu: PEER_LU.into(),
        });
        let Seen::Decision { accept, .. } = self.wait_seen(
            "open decision",
            |seen| matches!(seen, Seen::Decision { circuit: c, .. } if *c == circuit),
        ) else {
            unreachable!()
        };
        assert!(accept, "router refused the concentrator circuit");
        circuit
    }

    fn opened_circuit(&mut self) -> Vec<u8> {
        self.opened_circuit_to(PEER_NET_LU)
    }

    fn opened_circuit_to(&mut self, lu: &str) -> Vec<u8> {
        let Seen::Opened {
            circuit,
            accepted,
            target_lu,
        } = self.wait_seen("router circuit", |seen| matches!(seen, Seen::Opened { .. }))
        else {
            unreachable!()
        };
        assert!(accepted);
        assert_eq!(target_lu.as_deref(), Some(lu));
        circuit
    }

    fn user_out_count(&self) -> usize {
        self.runtime().rtp.user_out_count()
    }

    fn reverse_count(&self) -> usize {
        self.runtime().reverses.len()
    }
}

/// A concentrator connection with its service routes received.
fn connect_concentrator() -> (FakeConcentrator, AutoWsHub) {
    connect_concentrator_with(false)
}

fn connect_concentrator_with(native_peer: bool) -> (FakeConcentrator, AutoWsHub) {
    let server = if native_peer {
        FakeConcentrator::start_with_native_peer("SOLNET")
    } else {
        FakeConcentrator::start("SOLNET")
    };
    let mut hub = AutoWsHub::connect(
        &server.url,
        "",
        &[name(ROUTER_CP)],
        &[wire::LuReachability {
            lu: Some(name(PEER_LU)),
            hosting_cp: Some(name(PEER_CP)),
            supported_types: vec![wire::LuType::LuType62 as i32],
        }],
    )
    .unwrap();
    let deadline = Instant::now() + WAIT;
    while hub.resolve_lu(&name(PEER_NET_LU)).unwrap().is_none() {
        hub.poll_incoming().unwrap();
        assert!(Instant::now() < deadline, "service routes not received");
        thread::sleep(Duration::from_millis(1));
    }
    (server, hub)
}

fn start_runtime(
    bootstrap: HprControlBootstrap,
    attachment: &EeConfig,
    hub: &mut AutoWsHub,
) -> DirectHprRuntime {
    let mut runtime = DirectHprRuntime::new(bootstrap);
    runtime.configure_peer_lus(attachment).unwrap();
    // The attachment loop publishes the EE export; do it here.
    runtime.publish_reachability(hub, None).unwrap();
    runtime
}

/// The peer's CPSVCMG BIND (sanitized V5R4 shape, as in the CP management
/// unit test), from SOLNET.SNAB to the router's CP.
fn peer_cp_bind() -> Vec<u8> {
    peer_cp_bind_to(ROUTER_CP)
}

/// The peer's CPSVCMG BIND to `slu`, as a whole FID5 BIU.
fn peer_cp_bind_to(slu: &str) -> Vec<u8> {
    let mut message = vec![0x5d, 0, 0, 0];
    message.extend_from_slice(&0x8002_0100_f0f1_0001u64.to_be_bytes());
    message.extend_from_slice(&[0x6b, 0x80, 0]);
    message.extend_from_slice(&cp_bind_ru(PEER_CP, slu));
    message
}

/// A CPSVCMG BIND RU from `plu` to `slu`, V5R4-shaped.
fn cp_bind_ru(plu: &str, slu: &str) -> Vec<u8> {
    let mut ru = vec![
        0x31, 0, 0x13, 7, 0xb0, 0xb0, 0x51, 0x33, 7, 0x87, 0x86, 0x86, 0x87, 7, 6, 2, 0, 0, 0, 0,
        0, 0, 0, 0x94, 0x43, 0, 0,
    ];
    let peer = ebcdic_name(plu);
    let local = ebcdic_name(slu);
    let mut user = vec![0, 8, 2];
    user.extend_from_slice(&CPSVCMG);
    user.extend_from_slice(&[9, 3, 1, 1, 2, 3, 4, 5, 6, 7]);
    user.push((1 + peer.len()) as u8);
    user.push(4);
    user.extend_from_slice(&peer);
    user.extend_from_slice(&[10, 0x13, 0, 0xb0, 1, 2, 3, 4, 5, 6, 7]);
    ru.push(peer.len() as u8);
    ru.extend_from_slice(&peer);
    ru.push(user.len() as u8);
    ru.extend_from_slice(&user);
    ru.push(0); // URC.
    ru.push(local.len() as u8);
    ru.extend_from_slice(&local);
    let pcid = [1, 2, 3, 4, 5, 6, 7, 8];
    ru.extend_from_slice(&[0x60, (9 + peer.len()) as u8]);
    ru.extend_from_slice(&pcid);
    ru.push(peer.len() as u8);
    ru.extend_from_slice(&peer);
    ru.extend_from_slice(&[0x2c, 9, 4, 7]);
    ru.extend_from_slice(&CPSVCMG);
    ru
}

/// A positive RSP(BIND) RU to a CPSVCMG BIND carrying `fqpcid` (CV
/// X'60'), without CV X'62'.
fn cp_bind_response_ru(fqpcid: &[u8]) -> Vec<u8> {
    let mut ru = vec![
        0x31, 0, 0x13, 7, 0xb0, 0xb0, 0x51, 0x33, 0, 0x80, 0x86, 0x86, 0x80, 0, 6, 2, 0, 0, 0, 0,
        0, 0, 0, 0, 0x23, 0x40, 0,
    ];
    ru.extend_from_slice(&[0, 13, 0, 8, 2]);
    ru.extend_from_slice(&CPSVCMG);
    ru.extend_from_slice(&[2, 3, 2, 0, 0]);
    ru.extend_from_slice(fqpcid);
    ru
}

/// The SA in a RSP(BIND)'s CV X'62'.
fn cv62(ru: &[u8]) -> u64 {
    let at = ru
        .windows(2)
        .rposition(|window| window == [0x62, 8])
        .expect("RSP(BIND) has CV X'62'");
    u64::from_be_bytes(ru[at + 2..at + 10].try_into().unwrap())
}

/// The value of a BIND request RU's control vector `key` (key, length
/// form), including its key and length. The fields before the vectors
/// are skipped by their lengths: a byte search could match inside them,
/// for example in the random CP-CP session token that the router's
/// CPSVCMG BIND carries in its user data.
fn bind_vector(ru: &[u8], key: u8) -> Option<Vec<u8>> {
    let mut at = 27;
    for _ in 0..4 {
        at += 1 + usize::from(*ru.get(at)?);
    }
    while at + 2 <= ru.len() {
        let end = at + 2 + usize::from(ru[at + 1]);
        if ru[at] == key {
            return ru.get(at..end).map(<[u8]>::to_vec);
        }
        at = end;
    }
    None
}

fn bind_result(event: WireEvent) -> SessionUnit {
    let WireEvent::BindResult(result) = event else {
        panic!("expected BIND result, got {event:?}");
    };
    assert!(result.accepted);
    unit(&result.reduced_unit)
}

fn information(event: WireEvent) -> SessionUnit {
    let WireEvent::Information(info) = event else {
        panic!("expected information, got {event:?}");
    };
    unit(&info.reduced_unit)
}

fn peer_information(event: SessionEvent) -> SessionUnit {
    let SessionEvent::Information { unit, .. } = event else {
        panic!("expected information at the peer, got {event:?}");
    };
    unit
}

#[test]
fn concentrator_sessions_share_one_rtp_connection_and_end_independently() {
    let mut h = Harness::new(141);
    // The 5494's SNASVCMG and QRMTWSC sessions start together.
    let mgmt = h.concentrator_open(vec![0xe1; 16]);
    let device = h.concentrator_open(vec![0xe2; 16]);
    let mgmt_bind = bind(SERVICE_LU, PEER_LU, "SNASVCMG", FIXED_OFFER);
    let device_bind = bind(SERVICE_LU, PEER_LU, "QRMTWSC", ADAPTIVE_OFFER);
    h.server.event(&mgmt, wire_bind(&mgmt_bind));
    h.server.event(&device, wire_bind(&device_bind));
    h.answer_route_setup();
    let (peer_mgmt, seen_bind) = h.accept_router_bind(FIXED_REPLY);
    assert_eq!(seen_bind, mgmt_bind);
    // The second session joins that connection without a RouteSetup of its
    // own: its BIND is a subsequent BIND on the same RTP.
    assert_eq!(h.peer.route_requests, 1);
    let (peer_device, seen_bind) = h.accept_router_bind(ADAPTIVE_REPLY);
    assert_eq!(seen_bind, device_bind);
    assert_eq!(h.peer.rtp.active_user_scopes().len(), 1);
    assert_eq!(h.user_out_count(), 1);
    assert_eq!(h.reverse_count(), 2);
    let mgmt_rsp = bind_result(h.wait_event(&mgmt));
    assert_eq!(mgmt_rsp.ru()[0], 0x31);
    bind_result(h.wait_event(&device));

    // CNOS on SNASVCMG crosses whole, in both directions.
    let cnos = data(1, false, &[0x12, 0x10, 2, 0, 0, 0]);
    h.server.event(&mgmt, wire_info(&cnos, false));
    assert_eq!(peer_information(h.peer_event(peer_mgmt)), cnos);
    let reply = data(1, false, &[0x12, 0x10, 0x0a, 0, 0, 0]);
    h.peer.send_session(
        peer_mgmt,
        SessionEvent::Information {
            flow: Flow::Normal,
            unit: reply.clone(),
        },
    );
    assert_eq!(information(h.wait_event(&mgmt)), reply);

    // Adaptive pacing on QRMTWSC: a solicited IPM from the peer is one
    // credit; one credit from the concentrator is the peer's next IPM.
    h.peer.send_session(
        peer_device,
        SessionEvent::Information {
            flow: Flow::Normal,
            unit: data(1, true, &[0x40; 8]),
        },
    );
    assert_eq!(
        information(h.wait_event(&device)),
        data(1, true, &[0x40; 8])
    );
    h.server.event(&device, wire_credit());
    let SessionEvent::Credit { normal: 1, .. } = h.peer_event(peer_device) else {
        panic!("peer expected a pacing credit");
    };

    // UNBIND from the concentrator ends SNASVCMG only.
    let unbind = unit(&[0, 0, 0x6b, 0x80, 0, 0x32, 1]);
    h.server
        .event(&mgmt, WireEvent::Unbind(unbind.as_reduced().to_vec()));
    assert!(matches!(h.peer_event(peer_mgmt), SessionEvent::Unbind(_)));
    h.peer.send_session(
        peer_mgmt,
        SessionEvent::Unbind(unit(&[0, 0, 0xeb, 0x80, 0, 0x32])),
    );
    assert!(matches!(h.wait_event(&mgmt), WireEvent::Unbind(_)));
    h.server.send(Command::Close(mgmt.clone()));
    h.wait_until("SNASVCMG session end", |h| h.reverse_count() == 1);
    assert_eq!(h.user_out_count(), 1, "QRMTWSC still holds the connection");

    // The device session still works, then the peer ends it.
    let screen = data(2, false, &[0x5a; 64]);
    h.server.event(&device, wire_info(&screen, false));
    assert_eq!(peer_information(h.peer_event(peer_device)), screen);
    h.peer.send_session(
        peer_device,
        SessionEvent::Unbind(unit(&[0, 0, 0x6b, 0x80, 0, 0x32, 1])),
    );
    assert!(matches!(h.wait_event(&device), WireEvent::Unbind(_)));
    h.server.event(
        &device,
        WireEvent::Unbind(unit(&[0, 0, 0xeb, 0x80, 0, 0x32]).as_reduced().to_vec()),
    );
    assert!(matches!(h.peer_event(peer_device), SessionEvent::Unbind(_)));
    h.server.send(Command::Close(device.clone()));
    h.wait_until("last session end", |h| h.reverse_count() == 0);
    // We set the connection up, so we deactivate it (SV40-1018 figure 8-9):
    // request; the peer, with no session left, replies OK with its last
    // message and forgets the connection once we acknowledge that.
    h.wait_until("peer ends the idle connection", |h| {
        h.peer.rtp.active_user_scopes().is_empty()
    });
    assert_eq!(
        h.user_out_count(),
        1,
        "we dally after the peer's last message"
    );
    h.skew_us += 25_000_000;
    h.wait_until("dally expiry", |h| h.user_out_count() == 0);

    // A later session opens a fresh connection with its BIND in the setup,
    // after a RouteSetup of its own.
    let again = h.concentrator_open(vec![0xe3; 16]);
    h.server.event(&again, wire_bind(&mgmt_bind));
    h.answer_route_setup();
    assert_eq!(h.peer.route_requests, 2);
    h.accept_router_bind(FIXED_REPLY);
    bind_result(h.wait_event(&again));
    assert_eq!(h.user_out_count(), 1);
}

#[test]
fn host_sessions_and_concentrator_sessions_run_at_once() {
    let mut h = Harness::new(143);
    // IBM i's own SNASVCMG to the concentrator LU, relayed whole.
    let host_mgmt = bind(PEER_LU, PEER_NET_LU, "SNASVCMG", FIXED_OFFER);
    let peer_mgmt = h.peer_bind(host_mgmt.clone());
    let mgmt_circuit = h.opened_circuit();
    let WireEvent::BindRequest(relayed) = h.wait_event(&mgmt_circuit) else {
        panic!("expected the host BIND");
    };
    assert_eq!(unit(&relayed).ru(), host_mgmt.ru());
    h.server.event(
        &mgmt_circuit,
        WireEvent::BindResult(wire::SessionBindResult {
            accepted: true,
            reduced_unit: bind_response(FIXED_REPLY).as_reduced().to_vec(),
        }),
    );
    let SessionEvent::BindResult { accepted: true, .. } = h.peer_event(peer_mgmt) else {
        panic!("peer expected +RSP(BIND)");
    };

    // Concurrently the concentrator starts its session to the host.
    let reverse = h.concentrator_open(vec![0xe5; 16]);
    let reverse_bind = bind(SERVICE_LU, PEER_LU, "QRMTWSC", FIXED_OFFER);
    h.server.event(&reverse, wire_bind(&reverse_bind));
    h.answer_route_setup();
    let (peer_reverse, _) = h.accept_router_bind(FIXED_REPLY);
    bind_result(h.wait_event(&reverse));

    // The host's device session: a subsequent BIND on its user RTP.
    let host_device = bind(PEER_LU, PEER_NET_LU, "QRMTWSC", FIXED_OFFER);
    let peer_device = h.peer_bind(host_device);
    let device_circuit = h.opened_circuit();
    assert!(matches!(
        h.wait_event(&device_circuit),
        WireEvent::BindRequest(_)
    ));
    h.server.event(
        &device_circuit,
        WireEvent::BindResult(wire::SessionBindResult {
            accepted: true,
            reduced_unit: bind_response(FIXED_REPLY).as_reduced().to_vec(),
        }),
    );
    assert!(matches!(
        h.peer_event(peer_device),
        SessionEvent::BindResult { accepted: true, .. }
    ));
    assert_eq!(h.runtime().sessions.len(), 2);
    assert_eq!(h.reverse_count(), 1);

    // Fixed pacing: the paced request keeps its indicator; one credit from
    // the concentrator is one IPR to the host.
    let paced = data(1, true, &[0x11; 16]);
    h.peer.send_session(
        peer_device,
        SessionEvent::Information {
            flow: Flow::Normal,
            unit: paced.clone(),
        },
    );
    assert_eq!(information(h.wait_event(&device_circuit)), paced);
    h.server.event(&device_circuit, wire_credit());
    assert!(matches!(
        h.peer_event(peer_device),
        SessionEvent::Credit { normal: 1, .. }
    ));

    // 1541-byte units cross whole in both directions (several NLPs each).
    let big_ru = (0..1541u32).map(|i| i as u8).collect::<Vec<_>>();
    let from_host = data(2, false, &big_ru);
    h.peer.send_session(
        peer_device,
        SessionEvent::Information {
            flow: Flow::Normal,
            unit: from_host.clone(),
        },
    );
    assert_eq!(information(h.wait_event(&device_circuit)), from_host);
    let to_host = data(1, false, &big_ru);
    h.server.event(&device_circuit, wire_info(&to_host, false));
    assert_eq!(peer_information(h.peer_event(peer_device)), to_host);
    let to_peer = data(1, false, &big_ru);
    h.server.event(&reverse, wire_info(&to_peer, false));
    assert_eq!(peer_information(h.peer_event(peer_reverse)), to_peer);

    // The host's SNASVCMG traffic is untouched by the others.
    let cnos = data(1, false, &[0x12, 0x10, 2, 0, 0, 0]);
    h.peer.send_session(
        peer_mgmt,
        SessionEvent::Information {
            flow: Flow::Normal,
            unit: cnos.clone(),
        },
    );
    assert_eq!(information(h.wait_event(&mgmt_circuit)), cnos);
}

#[test]
fn reset_mid_file_cleans_up_one_session_only() {
    let mut h = Harness::new(145);
    let first = h.concentrator_open(vec![0xe7; 16]);
    let first_bind = bind(SERVICE_LU, PEER_LU, "SNASVCMG", FIXED_OFFER);
    h.server.event(&first, wire_bind(&first_bind));
    h.answer_route_setup();
    let (peer_first, _) = h.accept_router_bind(FIXED_REPLY);
    bind_result(h.wait_event(&first));
    let file = h.concentrator_open(vec![0xe8; 16]);
    h.server.event(
        &file,
        wire_bind(&bind(SERVICE_LU, PEER_LU, "QRMTWSC", FIXED_OFFER)),
    );
    let (peer_file, _) = h.accept_router_bind(FIXED_REPLY);
    bind_result(h.wait_event(&file));
    assert_eq!(h.user_out_count(), 1);

    // Part of a spooled file, then the concentrator resets the circuit.
    for snf in 1..=3u16 {
        let record = data(snf, false, &[0x40; 1000]);
        h.server.event(&file, wire_info(&record, false));
        assert_eq!(peer_information(h.peer_event(peer_file)), record);
    }
    h.server.send(Command::Reset(file.clone()));
    // The peer is told with a cleanup UNBIND and answers it.
    let SessionEvent::Unbind(cleanup) = h.peer_event(peer_file) else {
        panic!("peer expected a cleanup UNBIND");
    };
    assert_eq!(cleanup.ru()[0], 0x32);
    h.peer.send_session(
        peer_file,
        SessionEvent::Unbind(unit(&[0, 0, 0xeb, 0x80, 0, 0x32])),
    );
    h.wait_until("reset session end", |h| h.reverse_count() == 1);
    assert_eq!(h.user_out_count(), 1);

    // The other session and the shared connection carry on.
    let after = data(1, false, &[0x12, 0x10, 2, 0, 0, 0]);
    h.server.event(&first, wire_info(&after, false));
    assert_eq!(peer_information(h.peer_event(peer_first)), after);
}

/// The same reset while the RTP send rate holds the cleanup UNBIND: the
/// session must stay until the UNBIND is out, although the fabric has
/// already forgotten it. Holding the router's RTP clock right after the
/// last record makes the deferral certain instead of timing-dependent.
#[test]
fn reset_cleanup_unbind_waits_for_the_rtp_send_rate() {
    let mut h = Harness::new(157);
    let first = h.concentrator_open(vec![0xe7; 16]);
    h.server.event(
        &first,
        wire_bind(&bind(SERVICE_LU, PEER_LU, "SNASVCMG", FIXED_OFFER)),
    );
    h.answer_route_setup();
    let (peer_first, _) = h.accept_router_bind(FIXED_REPLY);
    bind_result(h.wait_event(&first));
    let file = h.concentrator_open(vec![0xe8; 16]);
    h.server.event(
        &file,
        wire_bind(&bind(SERVICE_LU, PEER_LU, "QRMTWSC", FIXED_OFFER)),
    );
    let (peer_file, _) = h.accept_router_bind(FIXED_REPLY);
    bind_result(h.wait_event(&file));
    assert_eq!(h.runtime().switch.session_count(), 2);

    let record = data(1, false, &[0x40; 1000]);
    h.server.event(&file, wire_info(&record, false));
    // The record left the router in the step that delivered it (loopback
    // UDP); at that step's time the router may send nothing more.
    assert_eq!(peer_information(h.peer_event(peer_file)), record);
    h.hold_clock();
    h.server.send(Command::Reset(file.clone()));
    // The HPR side has taken the Reset: the fabric forgets the session.
    h.wait_until("reset taken by the HPR side", |h| {
        h.runtime().switch.session_count() == 1
    });
    for _ in 0..20 {
        h.step();
    }
    assert_eq!(
        h.reverse_count(),
        2,
        "the reset session ended before its cleanup UNBIND was sent"
    );
    assert!(h.peer.sessions[peer_file].events.is_empty());

    h.release_clock();
    let SessionEvent::Unbind(cleanup) = h.peer_event(peer_file) else {
        panic!("peer expected a cleanup UNBIND");
    };
    assert_eq!(cleanup.ru()[0], 0x32);
    h.peer.send_session(
        peer_file,
        SessionEvent::Unbind(unit(&[0, 0, 0xeb, 0x80, 0, 0x32])),
    );
    h.wait_until("reset session end", |h| h.reverse_count() == 1);
    assert_eq!(h.user_out_count(), 1);
    let after = data(1, false, &[0x12, 0x10, 2, 0, 0, 0]);
    h.server.event(&first, wire_info(&after, false));
    assert_eq!(peer_information(h.peer_event(peer_first)), after);
}

#[test]
fn peer_loss_closes_every_circuit() {
    let mut h = Harness::new(147);
    let first = h.concentrator_open(vec![0xe9; 16]);
    h.server.event(
        &first,
        wire_bind(&bind(SERVICE_LU, PEER_LU, "SNASVCMG", FIXED_OFFER)),
    );
    h.answer_route_setup();
    h.accept_router_bind(FIXED_REPLY);
    bind_result(h.wait_event(&first));
    let second = h.concentrator_open(vec![0xea; 16]);
    h.server.event(
        &second,
        wire_bind(&bind(SERVICE_LU, PEER_LU, "QRMTWSC", FIXED_OFFER)),
    );
    h.accept_router_bind(FIXED_REPLY);
    bind_result(h.wait_event(&second));

    // The peer goes silent: EE TEST liveness fails after its retries.
    h.peer.alive = false;
    let mut at = Instant::now();
    for _ in 0..8 {
        at += Duration::from_secs(16);
        h.router.tick(at).unwrap();
    }
    assert_ne!(
        h.router.phase(),
        router_core::hpr_ip_activation::Phase::Active
    );
    // The runtime goes with the link, as in the attachment loop.
    h.runtime = None;
    let mut closed = [h.wait_closed(&first), h.wait_closed(&second)];
    closed.sort();
    assert_eq!(closed.len(), 2);
}

#[test]
fn peer_deactivates_its_idle_connection_and_we_reply_ok() {
    let mut h = Harness::new(149);
    let host_mgmt = bind(PEER_LU, PEER_NET_LU, "SNASVCMG", FIXED_OFFER);
    let peer_mgmt = h.peer_bind(host_mgmt);
    let circuit = h.opened_circuit();
    assert!(matches!(h.wait_event(&circuit), WireEvent::BindRequest(_)));
    h.server.event(
        &circuit,
        WireEvent::BindResult(wire::SessionBindResult {
            accepted: true,
            reduced_unit: bind_response(FIXED_REPLY).as_reduced().to_vec(),
        }),
    );
    assert!(matches!(
        h.peer_event(peer_mgmt),
        SessionEvent::BindResult { accepted: true, .. }
    ));
    assert_eq!(h.runtime().rtp.active_user_scopes().len(), 1);

    // The host set the connection up; its last session gone, it requests
    // deactivation. We hold no session of our own on a host's connection,
    // so we reply OK with our last message, and forget the connection once
    // the host acknowledges it (SV40-1018 figure 8-9, node B).
    let PeerPath::Outbound(id) = h.peer.sessions[peer_mgmt].path else {
        panic!("the host's session rides its own connection");
    };
    let local_sa = h.peer.sessions[peer_mgmt].local_sa;
    h.peer.rtp.release_user_out(id, local_sa);
    h.wait_until("our side of the connection ends", |h| {
        h.runtime().rtp.active_user_scopes().is_empty()
    });
}

#[test]
fn refused_bind_gets_a_negative_response_and_the_link_stays_up() {
    let mut h = Harness::new(151);
    let open = |h: &mut Harness, request: SessionUnit| {
        let index = h.peer_bind(request.clone());
        let circuit = h.opened_circuit();
        let WireEvent::BindRequest(relayed) = h.wait_event(&circuit) else {
            panic!("expected the host BIND");
        };
        assert_eq!(unit(&relayed).ru(), request.ru());
        h.server.event(
            &circuit,
            WireEvent::BindResult(wire::SessionBindResult {
                accepted: true,
                reduced_unit: bind_response(FIXED_REPLY).as_reduced().to_vec(),
            }),
        );
        assert!(matches!(
            h.peer_event(index),
            SessionEvent::BindResult { accepted: true, .. }
        ));
        (index, circuit)
    };
    let (first, first_circuit) = open(&mut h, bind(PEER_LU, PEER_NET_LU, "QRMTWSC", FIXED_OFFER));

    // A subsequent BIND for an LU that the connection's RouteSetup did not
    // name and that no route reaches: only it is refused, by -RSP(BIND)
    // X'0801' on its own address.
    let refused = h.peer_bind(bind(PEER_LU, "SOLNET.NOWHERE", "QRMTWSC", FIXED_OFFER));
    let SessionEvent::BindResult {
        accepted: false,
        unit: refusal,
    } = h.peer_event(refused)
    else {
        panic!("peer expected -RSP(BIND)");
    };
    assert_eq!(refusal.ru(), [8, 1, 0, 0, 0x31]);
    assert_eq!(h.runtime().sessions.len(), 1);

    // The EE link and the first session carry on; the next BIND works.
    let paced = data(1, false, &[0x11; 8]);
    h.peer.send_session(
        first,
        SessionEvent::Information {
            flow: Flow::Normal,
            unit: paced.clone(),
        },
    );
    assert_eq!(information(h.wait_event(&first_circuit)), paced);
    open(&mut h, bind(PEER_LU, PEER_NET_LU, "QPCSUPP", FIXED_OFFER));
    assert_eq!(h.runtime().sessions.len(), 2);
}

#[test]
fn partner_unbind_instead_of_a_bind_response_refuses_only_that_bind() {
    let mut h = Harness::new(153);
    let request = bind(PEER_LU, PEER_NET_LU, "SNASVCMG", FIXED_OFFER);
    let index = h.peer_bind(request);
    let circuit = h.opened_circuit();
    assert!(matches!(h.wait_event(&circuit), WireEvent::BindRequest(_)));
    // As the V4R4 guest did on 2026-12-15 for a BIND whose route it did
    // not accept: UNBIND type X'0F', sense X'80040000', and no response.
    h.server.event(
        &circuit,
        WireEvent::Unbind(vec![0, 0, 0x6b, 0x80, 0, 0x32, 0x0f, 0x80, 4, 0, 0]),
    );
    let SessionEvent::BindResult {
        accepted: false,
        unit: refusal,
    } = h.peer_event(index)
    else {
        panic!("peer expected -RSP(BIND)");
    };
    assert_eq!(refusal.ru(), [0x80, 4, 0, 0, 0x31]);
    h.wait_closed(&circuit);
    // The link carries the next session.
    let next = h.peer_bind(bind(PEER_LU, PEER_NET_LU, "QRMTWSC", FIXED_OFFER));
    let circuit = h.opened_circuit();
    assert!(matches!(h.wait_event(&circuit), WireEvent::BindRequest(_)));
    h.server.event(
        &circuit,
        WireEvent::BindResult(wire::SessionBindResult {
            accepted: true,
            reduced_unit: bind_response(FIXED_REPLY).as_reduced().to_vec(),
        }),
    );
    assert!(matches!(
        h.peer_event(next),
        SessionEvent::BindResult { accepted: true, .. }
    ));
}

#[test]
fn server_relayed_guest_bind_reaches_the_peer_and_a_bad_one_is_refused() {
    let mut h = Harness::new(155);
    // An LLC guest's session relayed by SNUSNU.SVC as an intermediate
    // node: the circuit comes from the server, the PLU is the guest LU.
    let guest = h.concentrator_open(vec![0xea; 16]);
    let guest_bind = bind("SOLNET.GUEST", PEER_LU, "SNASVCMG", FIXED_OFFER);
    h.server.event(&guest, wire_bind(&guest_bind));
    h.answer_route_setup();
    let (peer_guest, seen) = h.accept_router_bind_from(FIXED_REPLY, "SOLNET.GUEST");
    assert_eq!(seen, guest_bind);
    bind_result(h.wait_event(&guest));

    // A circuit whose BIND names another SLU is refused alone.
    let stray = h.concentrator_open(vec![0xeb; 16]);
    h.server.event(
        &stray,
        wire_bind(&bind("SOLNET.GUEST", "SOLNET.ELSE", "QPCSUPP", FIXED_OFFER)),
    );
    let WireEvent::BindResult(refusal) = h.wait_event(&stray) else {
        panic!("expected -RSP(BIND)");
    };
    assert!(!refusal.accepted);
    assert_eq!(unit(&refusal.reduced_unit).ru(), [8, 1, 0, 0, 0x31]);
    h.wait_closed(&stray);

    // The first session still carries data.
    let cnos = data(1, false, &[0x12, 0x10, 2, 0, 0, 0]);
    h.server.event(&guest, wire_info(&cnos, false));
    assert_eq!(peer_information(h.peer_event(peer_guest)), cnos);
}

/// SNUSNU.SVC relays a network node member's session to an LU that the
/// network node peer owns but nobody publishes (lab 2026-12-16:
/// SOLNET.S1044444 to QABOB.S1054LU2, a second local location of the
/// QABOB network node). The circuit targets the peer's CP route; the
/// session's target becomes the BIND's SLU when the peer is a network node
/// and the SLU is in its NETID. Other circuits keep their target, so a BIND
/// for another SLU is still refused.
#[test]
fn server_relayed_bind_for_an_lu_of_a_network_node_peer_targets_its_slu() {
    use crate::auto_hpr_reverse_runtime::server_relayed_slu;
    let svc = || {
        SessionIdentity::new(q(SERVICE_LU), q(PEER_CP))
            .with_control_points(Some(q(SERVICE_LU)), Some(q(PEER_CP)))
            .unwrap()
    };
    let to_lu2 = bind("SOLNET.ORIGIN", "SOLNET.SNABLU2", "QPCSUPP", FIXED_OFFER);
    assert_eq!(
        server_relayed_slu(&svc(), true, &to_lu2),
        Some(q("SOLNET.SNABLU2"))
    );
    // Not a network node peer, or not relayed whole.
    assert_eq!(server_relayed_slu(&svc(), false, &to_lu2), None);
    // Another NETID.
    let elsewhere = bind("SOLNET.ORIGIN", "OTHERNET.LU", "QPCSUPP", FIXED_OFFER);
    assert_eq!(server_relayed_slu(&svc(), true, &elsewhere), None);
    // The peer's own LU: nothing to adopt.
    let own = bind("SOLNET.ORIGIN", PEER_LU, "QPCSUPP", FIXED_OFFER);
    assert_eq!(server_relayed_slu(&svc(), true, &own), None);
    // A circuit from a member's router, not from SVC.
    let member = SessionIdentity::new(q("SOLNET.GUEST"), q(PEER_CP))
        .with_control_points(Some(q("SOLNET.GUEST")), Some(q(PEER_CP)))
        .unwrap();
    assert_eq!(server_relayed_slu(&member, true, &to_lu2), None);
    // A circuit for a published LU of the peer, not its CP route.
    let published = SessionIdentity::new(q(SERVICE_LU), q("SOLNET.PUBLU"))
        .with_control_points(Some(q(SERVICE_LU)), Some(q(PEER_CP)))
        .unwrap();
    assert_eq!(server_relayed_slu(&published, true, &to_lu2), None);
}

/// The router's CPSVCMG BIND carries its random CP-CP session token in the
/// user data, before the FQPCID. A token holding X'6014' (the FQPCID key and
/// length) once in about 5000 links must not make the peer answer with the
/// wrong FQPCID, which the router rightly rejects.
#[test]
fn peer_finds_the_fqpcid_of_a_cp_bind_whose_token_looks_like_one() {
    use router_core::{
        hpr_control_bootstrap::ControlAdvertisement,
        hpr_cv61::{ArbMode, ControlFlowsTower},
        ConnectionGeneration,
    };
    let advertisement = |cp: &str, id: u8| ControlAdvertisement {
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
    };
    let bootstrap = HprControlBootstrap::new(
        ConnectionGeneration::new(1).unwrap(),
        advertisement(ROUTER_CP, 1),
        advertisement(PEER_CP, 2),
    )
    .unwrap();
    let nonce = 0x0060_1400_0000_0001;
    let session = ReciprocalCpSession::new(bootstrap, nonce).unwrap();
    let bind = Fid5WholeBiu::parse_complete(session.prepare_bind().unwrap()).unwrap();
    let fqpcid = bind_vector(bind.ru, 0x60).unwrap();
    assert_eq!(fqpcid[..2], [0x60, 20]);
    assert_eq!(fqpcid[2..10], nonce.to_be_bytes());
    assert_eq!(fqpcid[11..], ebcdic_name(ROUTER_CP));
}

#[path = "ee_cross_router_tests.rs"]
mod cross_router;

#[test]
fn partner_unbind_ends_a_peer_session_and_the_link_stays() {
    let mut h = Harness::new(159);
    let host = bind(PEER_LU, PEER_NET_LU, "QPCSUPP", ADAPTIVE_OFFER);
    let peer = h.peer_bind(host);
    let circuit = h.opened_circuit();
    assert!(matches!(h.wait_event(&circuit), WireEvent::BindRequest(_)));
    h.server.event(
        &circuit,
        WireEvent::BindResult(wire::SessionBindResult {
            accepted: true,
            reduced_unit: bind_response(ADAPTIVE_REPLY).as_reduced().to_vec(),
        }),
    );
    assert!(matches!(
        h.peer_event(peer),
        SessionEvent::BindResult { accepted: true, .. }
    ));
    // The partner, not the peer, ends the peer's session (a pass-through
    // target signing off). The peer's UNBIND response is the session's
    // last unit, delivered to the circuit; it used to end the EE runtime.
    h.server.event(
        &circuit,
        WireEvent::Unbind(unit(&[0, 0, 0x6b, 0x80, 0, 0x32, 1]).as_reduced().to_vec()),
    );
    assert!(matches!(h.peer_event(peer), SessionEvent::Unbind(_)));
    h.peer.send_session(
        peer,
        SessionEvent::Unbind(unit(&[0, 0, 0xeb, 0x80, 0, 0x32])),
    );
    assert!(matches!(h.wait_event(&circuit), WireEvent::Unbind(_)));
    h.wait_until("session forgotten", |h| h.runtime().sessions.is_empty());

    // The link still carries a new session on the same connection.
    let again = h.peer_bind(bind(PEER_LU, PEER_NET_LU, "QPCSUPP", ADAPTIVE_OFFER));
    let circuit = h.opened_circuit();
    assert!(matches!(h.wait_event(&circuit), WireEvent::BindRequest(_)));
    h.server.event(
        &circuit,
        WireEvent::BindResult(wire::SessionBindResult {
            accepted: true,
            reduced_unit: bind_response(ADAPTIVE_REPLY).as_reduced().to_vec(),
        }),
    );
    assert!(matches!(
        h.peer_event(again),
        SessionEvent::BindResult { accepted: true, .. }
    ));
}

#[test]
fn restarted_router_answers_route_setup_as_a_new_nce_instance() {
    let mut h = Harness::new(165);
    h.open_peer_session();
    let before = h.peer.last_route_nce.take().unwrap();

    // A partner that still has its connection to (NCE, NCEII) from before
    // the restart puts the next BIND on it (SV40-1018-00 Figure 9-9). The
    // restarted router answers with the same NCE but a new instance, so
    // the partner sets up a new RTP connection for the BIND.
    h.restart_router();
    h.open_peer_session();
    let after = h.peer.last_route_nce.clone().unwrap();
    assert_eq!(after.0, before.0);
    assert_ne!(after.1, before.1);
}

/// Graceful shutdown (SV40-1018 1.8.2.3): with a session the peer started
/// and one the concentrator started on the link, the router UNBINDs both
/// (cleanup, type X'0F') and closes their circuits; the peer answers; the
/// user RTP connections then end in the orderly way, each set up by one
/// side and deactivated by that side, and what is left is forced down,
/// all within the shutdown bound. The EE link goes last, by DISC.
#[test]
fn shutdown_unbinds_sessions_and_ends_rtp_connections_within_the_bound() {
    use crate::shutdown::{Drain, Stage, FORCED, ORDERLY};

    let mut h = Harness::new(167);
    let peer_session = h.peer_bind(bind(PEER_LU, PEER_NET_LU, "QPCSUPP", FIXED_OFFER));
    let peer_circuit = h.opened_circuit();
    assert!(matches!(
        h.wait_event(&peer_circuit),
        WireEvent::BindRequest(_)
    ));
    h.server.event(
        &peer_circuit,
        WireEvent::BindResult(wire::SessionBindResult {
            accepted: true,
            reduced_unit: bind_response(FIXED_REPLY).as_reduced().to_vec(),
        }),
    );
    assert!(matches!(
        h.peer_event(peer_session),
        SessionEvent::BindResult { accepted: true, .. }
    ));
    let reverse = h.concentrator_open(vec![0xeb; 16]);
    h.server.event(
        &reverse,
        wire_bind(&bind(SERVICE_LU, PEER_LU, "QRMTWSC", FIXED_OFFER)),
    );
    h.answer_route_setup();
    let (reverse_session, _) = h.accept_router_bind(FIXED_REPLY);
    bind_result(h.wait_event(&reverse));
    assert_eq!(h.runtime().sessions.len(), 1);
    assert_eq!(h.reverse_count(), 1);
    assert_eq!(h.user_out_count(), 1);
    assert_eq!(h.runtime().rtp.active_user_scopes().len(), 1);

    let drain = Drain::start();
    h.runtime.as_mut().unwrap().begin_shutdown().unwrap();

    // Both sessions get a cleanup UNBIND; the peer answers each, and, its
    // last session on the connection it set up gone, requests deactivation
    // of that connection as the responsible endpoint.
    for index in [peer_session, reverse_session] {
        let SessionEvent::Unbind(cleanup) = h.peer_event(index) else {
            panic!("peer session {index} expected a cleanup UNBIND");
        };
        assert_eq!(cleanup.ru()[..2], [0x32, 0x0f]);
        h.peer.send_session(
            index,
            SessionEvent::Unbind(unit(&[0, 0, 0xeb, 0x80, 0, 0x32])),
        );
    }
    let PeerPath::Outbound(id) = h.peer.sessions[peer_session].path else {
        panic!("the peer's session rides its own connection");
    };
    let local_sa = h.peer.sessions[peer_session].local_sa;
    h.peer.rtp.release_user_out(id, local_sa);
    let mut closed = [h.wait_closed(&peer_circuit), h.wait_closed(&reverse)];
    closed.sort();
    assert_eq!(closed.len(), 2);

    // The coordinator's shutdown loop: orderly first, then forced.
    let mut left_at_orderly_end = None;
    loop {
        let stage = drain.stage(Instant::now());
        assert_ne!(stage, Stage::Done, "shutdown overran its bound");
        if stage == Stage::Forced && left_at_orderly_end.is_none() {
            left_at_orderly_end = Some(h.runtime().rtp.open_connections());
        }
        if h.runtime
            .as_mut()
            .unwrap()
            .advance_shutdown(stage != Stage::Orderly)
        {
            break;
        }
        h.step();
    }
    let elapsed = drain.elapsed();
    assert!(elapsed < FORCED, "took {elapsed:?}");
    let runtime = h.runtime();
    assert!(runtime.sessions.is_empty() && runtime.reverses.is_empty());
    assert_eq!(runtime.rtp.open_connections(), 0);
    // Both user connections ended in the orderly way: only the two CP-CP
    // connections, which this peer keeps (it rejects their deactivation
    // and never requests it), were left for the forced stage.
    assert!(elapsed >= ORDERLY);
    assert_eq!(left_at_orderly_end, Some(2));

    // Last, the link: the peer sees DISC and answers DM. The router
    // stops with it, as the coordinator returns.
    h.runtime = None;
    h.router.disconnect().unwrap();
    let deadline = Instant::now() + WAIT;
    while h.peer.link.phase() == router_core::hpr_ip_activation::Phase::Active {
        assert!(Instant::now() < deadline, "peer link stayed up");
        let _ = h.peer.link.poll(Instant::now()).unwrap();
        thread::sleep(Duration::from_millis(1));
    }
}

/// Graceful shutdown of the router's own CP-CP sessions (no concentrator
/// relays them): each gets a cleanup UNBIND (X'0F'), on its own address
/// and connection. Once the peer answers both, the router deactivates the
/// CP-CP connection it set up in the orderly way; the peer's own is left
/// to the peer, or forced down. LU sessions are not involved.
#[test]
fn shutdown_unbinds_the_routers_own_cp_cp_sessions() {
    use crate::shutdown::{Drain, Stage, FORCED};

    let mut h = Harness::new(169);
    assert!(h.runtime().cp_relay.is_none());
    assert!(!h.runtime().sessions_ended());
    let drain = Drain::start();
    h.runtime.as_mut().unwrap().begin_shutdown().unwrap();

    // The peer's CPSVCMG session (the router is its SLU) on the peer's
    // connection, toward the peer's address in its BIND.
    let unbind = h.wait_control(
        "UNBIND of the peer's CP-CP session",
        RtpIngressKind::CpSvcMgOut,
    );
    let fid5 = Fid5WholeBiu::parse_complete(&unbind.bytes).unwrap();
    assert!(fid5.expedited);
    assert_eq!(fid5.rh, [0x6b, 0x80, 0]);
    assert_eq!(fid5.ru, [0x32, 0x0f, 8, 1, 0, 0]);
    let peer_bind = peer_cp_bind();
    let peer_sa = u64::from_be_bytes(peer_bind[4..12].try_into().unwrap()) & ADDRESS;
    assert_eq!(u64::from_be_bytes(fid5.session_address), peer_sa);
    // The router's reciprocal session on its own connection, toward the
    // address the peer assigned in its RSP(BIND).
    let unbind = h.wait_control(
        "UNBIND of the router's CP-CP session",
        RtpIngressKind::CpSvcMg,
    );
    let fid5 = Fid5WholeBiu::parse_complete(&unbind.bytes).unwrap();
    assert_eq!(fid5.rh, [0x6b, 0x80, 0]);
    assert_eq!(fid5.ru[..2], [0x32, 0x0f]);
    assert_eq!(u64::from_be_bytes(fid5.session_address), 7);

    // Unanswered, the sessions are still there.
    for _ in 0..20 {
        h.step();
    }
    assert!(!h.runtime().sessions_ended());
    assert!(!h.runtime.as_mut().unwrap().advance_shutdown(false));

    // The peer answers both; it also stops (it accepts the deactivation
    // of a CP-CP connection).
    h.peer.rtp.begin_shutdown();
    let mut response = vec![0x5d, 0, 0, 0];
    response.extend_from_slice(&h.cp_router_sa.to_be_bytes());
    response.extend_from_slice(&[0xeb, 0x80, 0, 0x32]);
    h.peer.send_control(RtpIngressKind::CpSvcMgOut, &response);
    let mut response = vec![0x5d, 0, 0, 0];
    response.extend_from_slice(&h.cp_nonce.to_be_bytes());
    response.extend_from_slice(&[0xeb, 0x80, 0, 0x32]);
    h.peer.send_control(RtpIngressKind::CpSvcMg, &response);
    h.wait_until("CP-CP sessions ended", |h| h.runtime().sessions_ended());

    let mut left_at_orderly_end = None;
    loop {
        let stage = drain.stage(Instant::now());
        assert_ne!(stage, Stage::Done, "shutdown overran its bound");
        if stage == Stage::Forced && left_at_orderly_end.is_none() {
            left_at_orderly_end = Some(h.runtime().rtp.open_connections());
        }
        if h.runtime
            .as_mut()
            .unwrap()
            .advance_shutdown(stage != Stage::Orderly)
        {
            break;
        }
        h.step();
    }
    assert!(drain.elapsed() < FORCED);
    assert_eq!(h.runtime().rtp.open_connections(), 0);
    // The router's CP-CP connection ended in the orderly way; only the
    // peer's own, which it keeps, was left for the forced stage.
    assert_eq!(left_at_orderly_end, Some(1));
}

/// A CP-CP BIND that reaches the router while it stops is refused with a
/// negative response; no session starts.
#[test]
fn shutdown_refuses_a_new_cp_cp_bind() {
    let mut h = Harness::new(171);
    h.restart_router_without_cp_sessions();
    h.runtime.as_mut().unwrap().begin_shutdown().unwrap();
    let now_us = h.peer.now_us();
    let bind = peer_cp_bind();
    assert!(h.peer.rtp.open_cp(&h.peer.link, &bind, now_us).unwrap());
    let refusal = h.wait_control("CP-CP BIND refusal", RtpIngressKind::CpSvcMgOut);
    let fid5 = Fid5WholeBiu::parse_complete(&refusal.bytes).unwrap();
    // A negative response to BIND with sense X'08010000'.
    assert_eq!(fid5.rh, [0xef, 0x90, 0]);
    assert_eq!(fid5.ru, [8, 1, 0, 0, 0x31]);
    assert!(h.runtime().cp_management.is_none());
    assert!(h.runtime().sessions_ended());
}

/// IBM i varies off its EE controller: a DISC with the SSAP response bit
/// set (X'04 05 53', as V5R4 sends it). The link goes down, the runtime of
/// that link generation is retired and every circuit of the attachment
/// closes, while the concentrator connection the router's other
/// attachments share stays up and answers the next open.
#[test]
fn peer_disc_ends_the_ee_attachment_only() {
    let mut h = Harness::new(173);
    let circuit = h.concentrator_open(vec![0xeb; 16]);
    h.server.event(
        &circuit,
        wire_bind(&bind(SERVICE_LU, PEER_LU, "QRMTWSC", FIXED_OFFER)),
    );
    h.answer_route_setup();
    h.accept_router_bind(FIXED_REPLY);
    bind_result(h.wait_event(&circuit));

    send_control_bytes(&h.peer.link, &[4, 5, 0x53]);
    h.wait_until("the runtime retires with its link", |h| h.runtime.is_none());
    assert_eq!(
        h.router.phase(),
        router_core::hpr_ip_activation::Phase::Down
    );
    h.wait_closed(&circuit);

    // The same concentrator connection carries the next open: refused
    // while the EE link is down, not lost with the attachment.
    let next = vec![0xec; 16];
    h.server.send(Command::Open {
        circuit: next.clone(),
        target_lu: PEER_LU.into(),
    });
    let Seen::Decision { accept, .. } = h.wait_seen(
        "open decision",
        |seen| matches!(seen, Seen::Decision { circuit: c, .. } if *c == next),
    ) else {
        unreachable!()
    };
    assert!(!accept);
}

/// The peer's end node withdraws an LU (Delete, or the end of its CP-CP
/// sessions) that the router learned from its BIND: the LU leaves the EE
/// attachment's records, the configured LU and the peer CP stay, and the
/// session already bound as that LU continues.
#[test]
fn withdrawn_registered_lu_leaves_the_ee_records_and_its_session_stays() {
    const APP: &str = "SOLNET.APP1";
    let mut h = Harness::new(175);
    let peer = h.peer_bind(bind(APP, PEER_NET_LU, "QRMTWSC", FIXED_OFFER));
    let circuit = h.opened_circuit();
    assert!(matches!(h.wait_event(&circuit), WireEvent::BindRequest(_)));
    h.server.event(
        &circuit,
        WireEvent::BindResult(wire::SessionBindResult {
            accepted: true,
            reduced_unit: bind_response(FIXED_REPLY).as_reduced().to_vec(),
        }),
    );
    assert!(matches!(
        h.peer_event(peer),
        SessionEvent::BindResult { accepted: true, .. }
    ));
    let exported = |h: &Harness, lu: &str| {
        h.runtime().ee_owner_export().records.iter().any(|record| {
            matches!(&record.key,
                RouteKey::LogicalUnit { lu: found, .. } if *found == q(lu))
        })
    };
    assert!(exported(&h, APP));

    let registered = |lus: &[&str]| {
        let mut registered = RegisteredLus::new();
        registered.insert(
            ("SOLNET".into(), "SNAB".into()),
            lus.iter()
                .map(|lu| ("SOLNET".into(), lu.rsplit('.').next().unwrap().into()))
                .collect(),
        );
        registered
    };
    let runtime = h.runtime.as_mut().unwrap();
    assert!(!runtime
        .sync_registered(&registered(&[APP, PEER_LU]))
        .unwrap());
    assert!(exported(&h, APP));
    // The end node's CP-CP sessions end: the snapshot lists none.
    let runtime = h.runtime.as_mut().unwrap();
    assert!(runtime.sync_registered(&RegisteredLus::new()).unwrap());
    assert!(!exported(&h, APP));
    assert!(exported(&h, PEER_LU));

    // The bound session still carries data both ways.
    let from_peer = data(1, false, &[0x21; 8]);
    h.peer.send_session(
        peer,
        SessionEvent::Information {
            flow: Flow::Normal,
            unit: from_peer.clone(),
        },
    );
    assert_eq!(information(h.wait_event(&circuit)), from_peer);
    let to_peer = data(1, false, &[0x22; 8]);
    h.server.event(&circuit, wire_info(&to_peer, false));
    assert_eq!(peer_information(h.peer_event(peer)), to_peer);
}

/// The UNBIND the peer received on one of its CP-CP sessions: its RU and
/// session address.
fn cp_unbind(message: &RtpIngress) -> (Vec<u8>, u64) {
    let fid5 = Fid5WholeBiu::parse_complete(&message.bytes).unwrap();
    assert!(fid5.expedited);
    assert_eq!(fid5.rh, [0x6b, 0x80, 0]);
    (fid5.ru.to_vec(), u64::from_be_bytes(fid5.session_address))
}

/// The peer's positive response to an UNBIND, toward `address`.
fn unbind_response(address: u64) -> Vec<u8> {
    let mut response = vec![0x5d, 0, 0, 0];
    response.extend_from_slice(&address.to_be_bytes());
    response.extend_from_slice(&[0xeb, 0x80, 0, 0x32]);
    response
}

/// The UNBIND X'FE' RU, with `sense`, that SVC's presenter sends on the
/// CP-CP session `bind_ru` started: the sense, the BIND's FQPCID (X'60')
/// and Extended Sense Data (X'35') naming SVC (GA27-3136-20 6.3.141).
fn cp_failure_unbind(sense: u32, bind_ru: &[u8]) -> Vec<u8> {
    cp_failure_unbind_from(sense, bind_ru, SERVICE_LU)
}

/// As `cp_failure_unbind`, with `origin` as the CP named in X'35'.
fn cp_failure_unbind_from(sense: u32, bind_ru: &[u8], origin: &str) -> Vec<u8> {
    let mut ru = vec![0x32, 0xfe];
    ru.extend_from_slice(&sense.to_be_bytes());
    ru.extend_from_slice(&bind_vector(bind_ru, 0x60).unwrap());
    let svc = ebcdic_name(origin);
    ru.extend_from_slice(&[0x35, 8 + svc.len() as u8]);
    ru.extend_from_slice(&sense.to_be_bytes());
    ru.extend_from_slice(&[0x0c, 0, svc.len() as u8]);
    ru.extend_from_slice(&svc);
    ru.push(0);
    ru
}

/// A relayed CP-CP session whose circuit to SVC is lost while the EE link
/// stays up (the concentrator ended it) ends at the peer with UNBIND X'FE'
/// and sense X'80020000', the recoverable outage of APPN SC30-3422-04
/// 2.5.3.4.9 (Figure 5-5). For SVC's session (the peer's contention loser)
/// SVC binds again; for the peer's own, the peer does (Figure 5-28, step
/// 7), as V5R4 does, on a fresh CP-CP RTP connection, and its new BIND
/// reaches SVC on a new circuit.
#[test]
fn lost_relayed_cp_cp_circuits_end_with_a_recoverable_outage_unbind() {
    let (mut h, peer_circuit, svc_circuit) = Harness::new_relayed(177);
    let peer_bind = peer_cp_bind_to(SERVICE_LU);

    h.server.send(Command::Close(svc_circuit));
    let unbind = h.wait_control(
        "outage UNBIND of SVC's CP-CP session",
        RtpIngressKind::CpSvcMg,
    );
    // Toward the address the peer assigned in its RSP(BIND).
    let svc_outage = cp_failure_unbind(0x8002_0000, &cp_bind_ru(SERVICE_LU, PEER_CP));
    assert_eq!(cp_unbind(&unbind), (svc_outage, 7));
    h.peer
        .send_control(RtpIngressKind::CpSvcMg, &unbind_response(h.cp_nonce));
    h.wait_until("SVC CP-CP leg ended", |h| {
        h.runtime()
            .cp_relay
            .as_ref()
            .is_some_and(|relay| !relay.legs().1)
    });

    let peer_sa = u64::from_be_bytes(peer_bind[4..12].try_into().unwrap()) & ADDRESS;
    h.server.send(Command::Close(peer_circuit));
    let unbind = h.wait_control(
        "outage UNBIND of the peer's CP-CP session",
        RtpIngressKind::CpSvcMgOut,
    );
    let peer_outage = cp_failure_unbind(0x8002_0000, &peer_bind[15..]);
    assert_eq!(cp_unbind(&unbind), (peer_outage, peer_sa));
    let response = unbind_response(h.cp_router_sa);
    h.peer.send_control(RtpIngressKind::CpSvcMgOut, &response);
    h.wait_until("peer CP-CP leg ended", |h| {
        h.runtime()
            .cp_relay
            .as_ref()
            .is_some_and(|relay| relay.is_idle())
    });

    // The link stayed up; the peer reactivates its session at once.
    assert!(h.runtime().serves(&h.router));
    h.peer.rtp.reset_cp_out();
    let now_us = h.peer.now_us();
    assert!(h
        .peer
        .rtp
        .open_cp(&h.peer.link, &peer_bind, now_us)
        .unwrap());
    let fqpcid = bind_vector(&peer_bind[15..], 0x60).unwrap();
    h.relayed_peer_cp_bind(&fqpcid);
    assert!(h.runtime().serves(&h.router));
}

/// A graceful stop ends relayed CP-CP sessions as a normal deactivation:
/// cleanup UNBIND X'0F' (APPN SC30-3422-04 2.5.3.5). The peer does not
/// bind again into the stopping router; it starts its CP-CP sessions when
/// it reactivates the link after the DISC (2.5.3.4.3).
#[test]
fn shutdown_ends_relayed_cp_cp_sessions_with_a_cleanup_unbind() {
    let (mut h, peer_circuit, svc_circuit) = Harness::new_relayed(179);
    h.runtime.as_mut().unwrap().begin_shutdown().unwrap();
    let unbind = h.wait_control(
        "UNBIND of the peer's CP-CP session",
        RtpIngressKind::CpSvcMgOut,
    );
    assert_eq!(cp_unbind(&unbind).0, [0x32, 0x0f, 8, 1, 0, 0]);
    let unbind = h.wait_control("UNBIND of SVC's CP-CP session", RtpIngressKind::CpSvcMg);
    assert_eq!(cp_unbind(&unbind).0, [0x32, 0x0f, 8, 1, 0, 0]);
    h.wait_closed(&peer_circuit);
    h.wait_closed(&svc_circuit);
    let response = unbind_response(h.cp_router_sa);
    h.peer.send_control(RtpIngressKind::CpSvcMgOut, &response);
    h.peer
        .send_control(RtpIngressKind::CpSvcMg, &unbind_response(h.cp_nonce));
    h.wait_until("relayed CP-CP sessions ended", |h| {
        h.runtime().cp_relay.as_ref().is_some_and(CpRelay::is_idle)
    });
}

/// A CP-CP unit the router cannot relay (here one for a session address
/// the peer's CP-CP session does not use) ends CP-CP service, not the EE
/// link. Both relayed sessions end at the peer with UNBIND X'FE', sense
/// X'08090000' (mode inconsistency), which APPN does not treat as
/// recoverable (SC30-3422-04 2.5.3.4.9, Figure 5-5), so the peer does not
/// bind again into the same failure; their circuits to SVC close. A fresh
/// CP-CP RTP connection from the peer starts CP-CP service again.
#[test]
fn relayed_cp_cp_protocol_error_unbinds_both_sessions_and_keeps_the_link() {
    let (mut h, peer_circuit, svc_circuit) = Harness::new_relayed(181);
    let peer_bind = peer_cp_bind_to(SERVICE_LU);
    let peer_sa = u64::from_be_bytes(peer_bind[4..12].try_into().unwrap()) & ADDRESS;

    let mut stray = vec![0x5c, 0, 0, 1];
    stray.extend_from_slice(&(h.cp_router_sa ^ 0x5555).to_be_bytes());
    stray.extend_from_slice(&[0x03, 0x80, 0, 0x01]);
    h.peer.send_control(RtpIngressKind::CpSvcMgOut, &stray);

    let sense = 0x0809_0000;
    let unbind = h.wait_control(
        "UNBIND of the peer's CP-CP session",
        RtpIngressKind::CpSvcMgOut,
    );
    assert_eq!(
        cp_unbind(&unbind),
        (cp_failure_unbind(sense, &peer_bind[15..]), peer_sa)
    );
    let unbind = h.wait_control("UNBIND of SVC's CP-CP session", RtpIngressKind::CpSvcMg);
    assert_eq!(
        cp_unbind(&unbind),
        (
            cp_failure_unbind(sense, &cp_bind_ru(SERVICE_LU, PEER_CP)),
            7
        )
    );
    h.wait_closed(&peer_circuit);
    h.wait_closed(&svc_circuit);
    assert!(h.runtime().cp_failed);
    assert!(h.runtime().serves(&h.router));

    // The peer's answers are dropped; its fresh CP-CP connection binds.
    h.peer
        .send_control(RtpIngressKind::CpSvcMgOut, &unbind_response(h.cp_router_sa));
    h.peer
        .send_control(RtpIngressKind::CpSvcMg, &unbind_response(h.cp_nonce));
    settle(&mut h);
    h.peer.rtp.reset_cp_out();
    let now_us = h.peer.now_us();
    assert!(h
        .peer
        .rtp
        .open_cp(&h.peer.link, &peer_bind, now_us)
        .unwrap());
    let fqpcid = bind_vector(&peer_bind[15..], 0x60).unwrap();
    h.relayed_peer_cp_bind(&fqpcid);
    assert!(!h.runtime().cp_failed);
    assert!(h.runtime().serves(&h.router));
}

/// A BIND on the peer's CP-CP connection that starts no relayed session
/// (here one whose session address lacks the assignor bit) gets a negative
/// response, sense X'08090000', instead of silence. CP-CP service stays
/// up: the peer's next CPSVCMG BIND reaches SVC.
#[test]
fn unrelayable_cp_connection_bind_is_refused_and_cp_service_stays() {
    let mut h = Harness::start(183, true);
    let now_us = h.peer.now_us();
    let mut wrong = peer_cp_bind_to(SERVICE_LU);
    wrong[4] &= 0x7f;
    assert!(h.peer.rtp.open_cp(&h.peer.link, &wrong, now_us).unwrap());
    let refusal = h.wait_control("CP-CP BIND refusal", RtpIngressKind::CpSvcMgOut);
    let fid5 = Fid5WholeBiu::parse_complete(&refusal.bytes).unwrap();
    assert_eq!(fid5.rh[1] & 0x10, 0x10, "negative response (RTI)");
    assert_eq!(fid5.ru, [8, 9, 0, 0, 0x31]);
    assert!(!h.runtime().cp_failed);

    settle(&mut h);
    h.peer.rtp.reset_cp_out();
    let bind = peer_cp_bind_to(SERVICE_LU);
    let now_us = h.peer.now_us();
    assert!(h.peer.rtp.open_cp(&h.peer.link, &bind, now_us).unwrap());
    let fqpcid = bind_vector(&bind[15..], 0x60).unwrap();
    h.relayed_peer_cp_bind(&fqpcid);
}

/// Let both sides exchange what is in flight (RTP acknowledgements).
fn settle(h: &mut Harness) {
    let until = Instant::now() + Duration::from_millis(200);
    while Instant::now() < until {
        h.step();
    }
}

/// With the router answering the CP-CP sessions itself (no concentrator),
/// a unit its CP management cannot handle ends both sessions with UNBIND
/// X'FE', sense X'08090000', carrying each BIND's FQPCID and Extended Sense
/// Data naming the router's CP; the EE link stays up.
#[test]
fn router_cp_cp_protocol_error_unbinds_both_sessions() {
    let mut h = Harness::new(185);
    let peer_bind = peer_cp_bind();
    let peer_sa = u64::from_be_bytes(peer_bind[4..12].try_into().unwrap()) & ADDRESS;
    let mut unknown = vec![0x5c, 0, 0, 2];
    unknown.extend_from_slice(&h.cp_router_sa.to_be_bytes());
    unknown.extend_from_slice(&[0x0b, 0x91, 0x20, 0, 4, 0x12, 0x34]);
    h.peer.send_control(RtpIngressKind::CpSvcMgOut, &unknown);

    let sense = 0x0809_0000;
    let unbind = h.wait_control(
        "UNBIND of the peer's CP-CP session",
        RtpIngressKind::CpSvcMgOut,
    );
    assert_eq!(
        cp_unbind(&unbind),
        (
            cp_failure_unbind_from(sense, &peer_bind[15..], ROUTER_CP),
            peer_sa
        )
    );
    let unbind = h.wait_control(
        "UNBIND of the router's CP-CP session",
        RtpIngressKind::CpSvcMg,
    );
    let (ru, address) = cp_unbind(&unbind);
    assert_eq!(address, 7);
    assert_eq!(ru[..6], [0x32, 0xfe, 8, 9, 0, 0]);
    assert_eq!(ru[6], 0x60);
    let name = ebcdic_name(ROUTER_CP);
    assert!(ru.ends_with(&[&[0x0c, 0, name.len() as u8][..], &name, &[0]].concat()));
    assert!(h.runtime().cp_failed);
    assert!(h.runtime().serves(&h.router));
}

/// The concentrator connection drops while the EE link is up. The link
/// stays: both relayed CP-CP sessions end at the peer with the
/// recoverable outage UNBIND X'FE', sense X'80020000' (SC30-3422-04
/// 2.5.3.4.9, Figure 5-5), so the peer binds its CP-CP session again at
/// once. Its BIND waits for the concentrator; on the new connection it
/// reaches SVC, and SVC's own session follows, with no XID exchange.
#[test]
fn concentrator_reconnect_keeps_the_ee_link_and_cp_cp_sessions_return() {
    let (mut h, _, _) = Harness::new_relayed(187);
    let peer_bind = peer_cp_bind_to(SERVICE_LU);
    let peer_sa = u64::from_be_bytes(peer_bind[4..12].try_into().unwrap()) & ADDRESS;
    let generation = h.router.generation();

    h.lose_concentrator();
    let unbind = h.wait_control(
        "outage UNBIND of SVC's CP-CP session",
        RtpIngressKind::CpSvcMg,
    );
    assert_eq!(
        cp_unbind(&unbind),
        (
            cp_failure_unbind(0x8002_0000, &cp_bind_ru(SERVICE_LU, PEER_CP)),
            7
        )
    );
    let unbind = h.wait_control(
        "outage UNBIND of the peer's CP-CP session",
        RtpIngressKind::CpSvcMgOut,
    );
    assert_eq!(
        cp_unbind(&unbind),
        (cp_failure_unbind(0x8002_0000, &peer_bind[15..]), peer_sa)
    );
    h.peer
        .send_control(RtpIngressKind::CpSvcMg, &unbind_response(h.cp_nonce));
    h.peer
        .send_control(RtpIngressKind::CpSvcMgOut, &unbind_response(h.cp_router_sa));
    h.wait_until("relayed CP-CP sessions ended", |h| {
        h.runtime().cp_relay.as_ref().is_some_and(CpRelay::is_idle)
    });

    // The peer binds again at once; without a concentrator its BIND waits.
    settle(&mut h);
    h.peer.rtp.reset_cp_out();
    let now_us = h.peer.now_us();
    assert!(h
        .peer
        .rtp
        .open_cp(&h.peer.link, &peer_bind, now_us)
        .unwrap());
    h.wait_until("peer CP-CP BIND held", |h| {
        h.runtime()
            .cp_relay
            .as_ref()
            .is_some_and(|relay| relay.legs().0)
    });
    settle(&mut h);
    assert!(h.peer.control.is_empty(), "the held BIND was answered");

    // The concentrator is back: the same link, the same generation.
    h.reconnect_concentrator();
    let fqpcid = bind_vector(&peer_bind[15..], 0x60).unwrap();
    h.relayed_peer_cp_bind(&fqpcid);
    h.relayed_svc_cp_bind(vec![0xcd; 16]);
    assert!(h.runtime().serves(&h.router));
    assert_eq!(h.router.generation(), generation);
}

/// After the concentrator connection is lost, an end node waits for its
/// CP-CP retry timer before it binds again (five minutes on OS/400). So
/// the router asks SVC to bind first (`cp_cp_rebind`) until the peer binds
/// its own: SVC's BIND reaches the peer on a new outbound CP-CP connection
/// (the one its ended session used is replaced; before, the router took
/// that one for the new session's and never sent the BIND), and the
/// peer's own session then follows on a new connection of its own.
#[test]
fn svc_binds_first_after_a_concentrator_reconnect() {
    let (mut h, _, _) = Harness::new_relayed(189);
    let peer_bind = peer_cp_bind_to(SERVICE_LU);
    assert_eq!(h.runtime().cp_cp_rebind(), None);

    h.lose_concentrator();
    h.wait_control(
        "outage UNBIND of SVC's CP-CP session",
        RtpIngressKind::CpSvcMg,
    );
    h.wait_control(
        "outage UNBIND of the peer's CP-CP session",
        RtpIngressKind::CpSvcMgOut,
    );
    h.peer
        .send_control(RtpIngressKind::CpSvcMg, &unbind_response(h.cp_nonce));
    h.peer
        .send_control(RtpIngressKind::CpSvcMgOut, &unbind_response(h.cp_router_sa));
    h.wait_until("relayed CP-CP sessions ended", |h| {
        h.runtime().cp_relay.as_ref().is_some_and(CpRelay::is_idle)
    });
    let peer_cp: QualifiedName = PEER_CP.parse().unwrap();
    assert_eq!(h.runtime().cp_cp_rebind(), Some(&peer_cp));

    // The concentrator is back and SVC binds first, the peer having
    // started nothing.
    h.reconnect_concentrator();
    h.relayed_svc_cp_bind(vec![0xce; 16]);
    assert_eq!(h.runtime().cp_cp_rebind(), Some(&peer_cp));

    // The peer accepted SVC's session and binds its own.
    h.peer.rtp.reset_cp_out();
    let now_us = h.peer.now_us();
    assert!(h
        .peer
        .rtp
        .open_cp(&h.peer.link, &peer_bind, now_us)
        .unwrap());
    let fqpcid = bind_vector(&peer_bind[15..], 0x60).unwrap();
    h.relayed_peer_cp_bind(&fqpcid);
    assert_eq!(h.runtime().cp_cp_rebind(), None);
    // The peer's new CP-CP connection leaves SVC's session alone (lab:
    // the router took it for a restart of the peer's CP-CP state, ended
    // SVC's session, and the peer refused SVC's next BIND, 08050001).
    settle(&mut h);
    assert_eq!(
        h.runtime().cp_relay.as_ref().map(CpRelay::legs),
        Some((true, true))
    );
    assert!(h.peer.control.is_empty(), "a CP-CP session was ended");
    assert!(h.runtime().serves(&h.router));
}

/// The concentrator process ends without a WebSocket close, and the EE
/// runtime is the first to read from the dead connection. Its error is the
/// connection's (`AutoWsHub::connection_lost`), so the attachment loop
/// keeps the link (`fail_slot`) instead of taking it down by DISC: the
/// relayed CP-CP sessions get the recoverable outage UNBIND on the same
/// link generation.
#[test]
fn concentrator_reset_seen_by_the_ee_runtime_is_the_connections_loss() {
    let (mut h, _, _) = Harness::new_relayed(193);
    let generation = h.router.generation();
    assert!(!h.hub.connection_lost());
    h.server.send(Command::Drop);
    let deadline = Instant::now() + WAIT;
    let error = loop {
        assert!(
            Instant::now() < deadline,
            "the dead connection was not noticed"
        );
        let now_us = h.started.elapsed().as_micros() as u64 + h.skew_us;
        let runtime = h.runtime.as_mut().unwrap();
        let polled = runtime
            .pump(&h.router, Some(&mut h.hub), now_us, None)
            .and_then(|()| h.hub.poll_incoming().map(|_| ()));
        if let Err(error) = polled {
            break error;
        }
        thread::sleep(Duration::from_millis(1));
    };
    assert!(h.hub.connection_lost(), "{error}");

    h.lose_concentrator();
    let unbind = h.wait_control(
        "outage UNBIND of SVC's CP-CP session",
        RtpIngressKind::CpSvcMg,
    );
    assert_eq!(
        cp_unbind(&unbind),
        (
            cp_failure_unbind(0x8002_0000, &cp_bind_ru(SERVICE_LU, PEER_CP)),
            7
        )
    );
    assert!(h.runtime().serves(&h.router));
    assert_eq!(h.router.generation(), generation);
}

/// The concentrator connection drops while the peer holds an LU session
/// relayed to it: the session ends at the peer with a cleanup UNBIND, as
/// when its circuit closes, and the EE link stays up. A new BIND toward
/// the concentrator meanwhile is refused, not held.
#[test]
fn concentrator_loss_unbinds_relayed_lu_sessions_and_keeps_the_link() {
    let mut h = Harness::new(189);
    let session = h.open_peer_session();
    h.lose_concentrator();
    let SessionEvent::Unbind(unit) = h.peer_event(session) else {
        panic!("the relayed LU session did not end with UNBIND");
    };
    assert_eq!(unit.ru()[..2], [0x32, 0x0f]);
    assert!(h.runtime().serves(&h.router));

    let again = h.peer_bind(bind(PEER_LU, PEER_NET_LU, "QRMTWSC", FIXED_OFFER));
    let SessionEvent::BindResult { accepted, .. } = h.peer_event(again) else {
        panic!("the BIND toward the concentrator was not answered");
    };
    assert!(!accepted);
    assert!(h.runtime().serves(&h.router));
}

/// A stop that comes after the concentrator connection dropped (as when
/// both are stopped together and the WebSocket resets first) still drains
/// the EE link, without the concentrator, on the same timeline
/// (`drain_offline`): the relayed LU session ended at the hub loss, the
/// router's CP-CP sessions get their cleanup UNBIND, every RTP connection
/// ends (orderly, then forced) within the shutdown bound, and the link goes
/// down by DISC. The peer is left with nothing to path-switch.
#[test]
fn stop_after_concentrator_loss_still_drains_the_ee_link() {
    use crate::shutdown::{Drain, Stage, FORCED};

    let mut h = Harness::new(191);
    let session = h.open_peer_session();
    h.lose_concentrator();
    let SessionEvent::Unbind(unit) = h.peer_event(session) else {
        panic!("the relayed LU session did not end with UNBIND");
    };
    assert_eq!(unit.ru()[..2], [0x32, 0x0f]);
    h.peer.send_session(
        session,
        SessionEvent::Unbind(self::unit(&[0, 0, 0xeb, 0x80, 0, 0x32])),
    );
    let PeerPath::Outbound(id) = h.peer.sessions[session].path else {
        panic!("the peer's session rides its own connection");
    };
    let local_sa = h.peer.sessions[session].local_sa;
    h.peer.rtp.release_user_out(id, local_sa);
    assert!(h.runtime().rtp.open_connections() >= 3);

    // STOP, still without a concentrator.
    let drain = Drain::start();
    h.runtime.as_mut().unwrap().begin_shutdown().unwrap();
    for kind in [RtpIngressKind::CpSvcMgOut, RtpIngressKind::CpSvcMg] {
        let unbind = h.wait_control("cleanup UNBIND of a CP-CP session", kind);
        let fid5 = Fid5WholeBiu::parse_complete(&unbind.bytes).unwrap();
        assert_eq!(fid5.ru[..2], [0x32, 0x0f]);
    }
    h.peer.rtp.begin_shutdown();
    h.peer
        .send_control(RtpIngressKind::CpSvcMgOut, &unbind_response(h.cp_router_sa));
    h.peer
        .send_control(RtpIngressKind::CpSvcMg, &unbind_response(h.cp_nonce));
    loop {
        let stage = drain.stage(Instant::now());
        assert_ne!(stage, Stage::Done, "shutdown overran its bound");
        if h.runtime
            .as_mut()
            .unwrap()
            .advance_shutdown(stage != Stage::Orderly)
        {
            break;
        }
        h.step();
    }
    assert!(drain.elapsed() < FORCED);
    assert!(h.runtime().sessions_ended());
    assert_eq!(h.runtime().rtp.open_connections(), 0);

    h.runtime = None;
    h.router.disconnect().unwrap();
    let deadline = Instant::now() + WAIT;
    while h.peer.link.phase() == router_core::hpr_ip_activation::Phase::Active {
        assert!(Instant::now() < deadline, "peer link stayed up");
        let _ = h.peer.link.poll(Instant::now()).unwrap();
        thread::sleep(Duration::from_millis(1));
    }
}

/// A native-only peer (a System/36) opens one native circuit to the EE
/// peer's LU. The router answers its XID3 and carries its back-level BIND
/// to the peer relayed, upgraded; the peer's response comes back in the
/// System/36's form.
#[test]
fn native_only_peer_reaches_the_ee_peer_through_the_native_fallback() {
    use crate::{
        native_len_fixture::len_nrm_xid3_pdu,
        remote::encode_type1,
        test_concentrator::{NATIVE_CP, NATIVE_LU},
    };
    use wire::circuit_event::Event as Native;
    let mut h = Harness::new_relayed_with_native_peer(196);
    let circuit = vec![0x5e; 16];
    h.server.send(Command::OpenNative {
        circuit: circuit.clone(),
        target: PEER_LU.into(),
    });
    let Seen::Decision { accept, .. } = h.wait_seen(
        "native open decision",
        |seen| matches!(seen, Seen::Decision { circuit: c, .. } if *c == circuit),
    ) else {
        unreachable!()
    };
    assert!(accept, "router refused the native circuit");

    // XID3: the router's null XID, the System/36's LEN XID3, the router's
    // answer; then the far side's LinkReady.
    let mut type1 = Vec::new();
    for _ in 0..2 {
        let Seen::Native { event: Native::Type1(pdu), .. } = h.wait_seen("router XID3", |seen| {
            matches!(seen, Seen::Native { circuit: c, event: Native::Type1(_) } if *c == circuit)
        }) else {
            unreachable!()
        };
        type1.push(pdu);
        if type1.len() == 1 {
            h.server.send(Command::Native(
                circuit.clone(),
                Native::Type1(encode_type1(&len_nrm_xid3_pdu(0x10, true)).unwrap()),
            ));
        }
    }
    h.server.send(Command::Native(
        circuit.clone(),
        Native::LinkReady(wire::LinkReady {}),
    ));

    // SSP's back-level blank-mode BIND, S36LU to SNAB, on 01/02.
    let s36lu: Vec<u8> = ebcdic_mode(&q(NATIVE_LU).name);
    let snab: Vec<u8> = ebcdic_mode(&q(PEER_LU).name);
    let pad = |mut name: Vec<u8>| {
        name.resize(8, 0x40);
        name
    };
    let mut ru = vec![
        0x31, 0, 0x13, 7, 0xb0, 0xb0, 0x50, 0xb1, 7, 0, 0x87, 0x87, 0x80, 7, 6, 2, 0, 0, 0, 0, 0,
        0, 0, 8, 0x23, 0, 0, 8,
    ];
    ru.extend(pad(s36lu.clone()));
    ru.extend([0x1b, 0, 9, 2]);
    ru.extend([0x40; 8]);
    ru.extend([5, 3, 0, 4, 0xc6, 0x10, 9, 4]);
    ru.extend(pad(s36lu));
    ru.extend([0, 8]);
    ru.extend(pad(snab));
    let mut piu = vec![0x2d, 0, 1, 2, 0, 0, 0x6b, 0x80, 0];
    piu.extend_from_slice(&ru);
    h.server.send(Command::Native(
        circuit.clone(),
        Native::SnaInformation(piu),
    ));

    h.answer_route_setup();
    let (peer, request) = h.accept_router_bind_from(FIXED_REPLY, NATIVE_CP);
    let identity = router_core::fid2_bind::classify_reduced_bind(
        request.rh().try_into().unwrap(),
        request.ru(),
    )
    .unwrap()
    .unwrap();
    assert_eq!(identity.plu, NATIVE_LU);
    assert_eq!(identity.slu, PEER_LU);
    assert!(router_core::bind_profile::bind_fqpcid(request.ru()).is_some());

    // The peer's RSP(BIND) reaches the System/36 without control vectors
    // and with its own names.
    let Seen::Native { event: Native::SnaInformation(response), .. } =
        h.wait_seen("RSP(BIND) to the System/36", |seen| {
            matches!(seen, Seen::Native { circuit: c, event: Native::SnaInformation(_) } if *c == circuit)
        })
    else {
        unreachable!()
    };
    assert_eq!(response[..9], [0x2d, 0, 2, 1, 0, 0, 0xeb, 0x80, 0]);
    assert_eq!(response[9], 0x31);
    assert_eq!(response[9 + 7] & 0x02, 0);
    let tail = router_core::bind_profile::bind_tail(&response[9..]).unwrap();
    assert_eq!(tail.plu, &ru[28..36]);
    assert_eq!(tail.vectors_offset, response.len() - 9);

    // Data from the System/36 reaches the peer, and the peer's data
    // reaches the System/36 on the swapped address pair.
    h.server.send(Command::Native(
        circuit.clone(),
        Native::SnaInformation(vec![0x2c, 0, 1, 2, 0, 1, 0x03, 0x90, 0x20, 0xc1, 0xc2]),
    ));
    let SessionEvent::Information { unit: data, .. } = h.peer_event(peer) else {
        panic!("peer got no data");
    };
    assert_eq!(data.ru(), &[0xc1, 0xc2][..]);
    h.peer.send_session(
        peer,
        SessionEvent::Information {
            flow: Flow::Normal,
            unit: data_unit(1, &[0xc3]),
        },
    );
    let Seen::Native { event: Native::SnaInformation(back), .. } =
        h.wait_seen("data to the System/36", |seen| {
            matches!(seen, Seen::Native { circuit: c, event: Native::SnaInformation(_) } if *c == circuit)
        })
    else {
        unreachable!()
    };
    assert_eq!(back[2..4], [2, 1]);
    assert_eq!(back.last(), Some(&0xc3));

    // SSP ends the session with its two-byte UNBIND; the peer's response
    // goes back to it.
    h.server.send(Command::Native(
        circuit.clone(),
        Native::SnaInformation(vec![0x2d, 0, 1, 2, 0, 2, 0x6b, 0x80, 0, 0x32, 0x01]),
    ));
    assert!(matches!(h.peer_event(peer), SessionEvent::Unbind(_)));
}

fn data_unit(snf: u16, ru: &[u8]) -> SessionUnit {
    let mut reduced = snf.to_be_bytes().to_vec();
    reduced.extend_from_slice(&[0x03, 0x90, 0x20]);
    reduced.extend_from_slice(ru);
    SessionUnit::from_reduced(&reduced).unwrap()
}
