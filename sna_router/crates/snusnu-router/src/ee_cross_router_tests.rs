//! EE end nodes on two routers, in session through a real concentrator.
//!
//! Each router presents `SNUSNU.SVC` to a scripted V5R4-shaped EE end node
//! (the `Peer` of `ee_peer_tests`) and relays its CP-CP sessions to the
//! concentrator's network node server. The concentrator is the Go QA
//! binary, so SVC's CP server, directory search and session splice are the
//! production code. Each end node brings up its CP-CP sessions with SVC,
//! sends a Locate for the other's LU, sets up a route through SVC as V5R4
//! does (RouteSetup with the two-hop route and no LU name) and binds with
//! the route SVC returned; the other end node receives the session from
//! its own router, relayed by SVC.
//!
//! The test needs the QA concentrator binary and is ignored by default:
//!
//! ```sh
//! (cd concentrator && go build -o /tmp/qa ./cmd/snusnu-concentrator-qa)
//! SNUSNU_QA_CONCENTRATOR=/tmp/qa cargo test -p snusnu-router ee_cross_router -- --ignored
//! ```
//!
//! `EE_PEER_TRACE` sets a tracing filter for both routers; the
//! concentrator's log is kept (its path is printed) when the test fails.

use std::{
    fs,
    net::{SocketAddr, TcpListener, TcpStream},
    path::PathBuf,
    process::{Child, Command as Process, Stdio},
};

use router_core::hpr_route_setup::{RouteSetupGds, RouteSetupKind};

use super::*;
use crate::ee_ldlc_endpoint::test_support::active_pair_named;

const SVC: &str = "SNUSNU.SVC";
const ALICE_TOKEN: &str = "qa-alice-router-token-1234567890";
const BOB_TOKEN: &str = "qa-bob-router-token-1234567890";
/// The end nodes. A's LU is its CP name, as on IBM i by default; B's has
/// its own location name, as on the lab V5R4 (LU S1054504 on CP PRTGUEST).
const A_CP: &str = "QAALICE.EEA";
const A_LU: &str = A_CP;
const B_CP: &str = "QABOB.EEB";
const B_LU: &str = "QABOB.EEBLU";
/// The LU 6.2 FMH-5 of a Locate (TP X'22F0F0F3'), as V5R4 sends it.
const LOCATE_FMH5: [u8; 17] = [
    0x11, 5, 2, 0xff, 0, 3, 0xd0, 0, 0, 4, 0x22, 0xf0, 0xf0, 0xf3, 0, 0, 0,
];
/// COS #CONNECT, TPF 1, as a RouteSetup (length, key) vector.
const CONNECT_COS: [u8; 12] = [
    0x0c, 0x2c, 1, 8, 0x7b, 0xc3, 0xd6, 0xd5, 0xd5, 0xc5, 0xc3, 0xe3,
];

/// The QA concentrator process, on a free loopback port.
struct Qa {
    child: Child,
    url: String,
    dir: PathBuf,
}

impl Qa {
    fn start() -> Self {
        let binary = std::env::var("SNUSNU_QA_CONCENTRATOR")
            .expect("SNUSNU_QA_CONCENTRATOR names the snusnu-concentrator-qa binary");
        let dir = std::env::temp_dir().join(format!("snusnu-ee-cross-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let port = TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
        let log = fs::File::create(dir.join("qa.log")).unwrap();
        let child = Process::new(binary)
            .args(["-listen", &addr.to_string(), "-origin"])
            .arg(format!("http://localhost:{port}"))
            .arg("-sna-debug")
            .env("TMPDIR", &dir)
            .stdout(log.try_clone().unwrap())
            .stderr(log)
            .stdin(Stdio::null())
            .spawn()
            .expect("start the QA concentrator");
        let deadline = Instant::now() + WAIT;
        let qa = Self {
            child,
            url: format!("ws://{addr}/router/v1/ws"),
            dir,
        };
        while TcpStream::connect(addr).is_err() {
            assert!(Instant::now() < deadline, "QA concentrator did not listen");
            thread::sleep(Duration::from_millis(20));
        }
        qa
    }
}

impl Drop for Qa {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        if thread::panicking() {
            eprintln!(
                "QA concentrator log kept: {}",
                self.dir.join("qa.log").display()
            );
        } else {
            let _ = fs::remove_dir_all(&self.dir);
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Who {
    A,
    B,
}

/// One router with its EE end node.
struct Side {
    cp: &'static str,
    lu: &'static str,
    hub: AutoWsHub,
    router: EeLdlcEndpoint,
    runtime: DirectHprRuntime<'static>,
    started: Instant,
    peer: Peer,
    /// The session addresses the end node sends with on its own CP-CP
    /// session (assigned by the RSP(BIND)) and on SVC's (from its BIND).
    own_sa: u64,
    svc_sa: u64,
    /// The last normal-flow sequence number the end node sent on each.
    own_snf: u16,
    svc_snf: u16,
    /// The end node's routes as last published.
    published: Vec<router_core::route_registry::RouteRecord>,
}

impl Side {
    fn new(url: &str, token: &str, ip_octet: u8, cp: &'static str, lu: &'static str) -> Self {
        let pid = std::process::id();
        let local_ip = IpAddr::from([127, ip_octet, (pid >> 8) as u8, pid as u8]);
        let peer_ip = IpAddr::from([127, ip_octet.wrapping_add(1), (pid >> 8) as u8, pid as u8]);
        let (router, peer_link) = active_pair_named(local_ip, peer_ip, SVC, cp);
        let bootstrap = router.control_bootstrap().unwrap().unwrap();
        let peer_bootstrap = peer_link.control_bootstrap().unwrap().unwrap();
        assert_eq!(bootstrap.local.cp, q(SVC));
        assert_eq!(peer_bootstrap.local.cp, q(cp));
        let mut hub = AutoWsHub::connect(url, token, &[], &[]).unwrap();
        let deadline = Instant::now() + WAIT;
        while hub.resolve_lu(&name(SVC)).unwrap().is_none() {
            hub.poll_incoming().unwrap();
            assert!(Instant::now() < deadline, "SVC route not received");
            thread::sleep(Duration::from_millis(1));
        }
        let mut runtime = DirectHprRuntime::new(bootstrap);
        runtime
            .configure_peer_lus(&EeConfig {
                id: "ibmi".into(),
                local_ip,
                peer_ip,
                local_cp: Some(SVC.into()),
                peer_lus: vec![lu.into()],
                sessions: EeSessionMode::Relayed,
            })
            .unwrap();
        // As the attachment loop does behind a concentrator.
        runtime.relay_cp_to_concentrator();
        runtime.carry_llc_sessions_end_to_end();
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
            cp,
            lu,
            hub,
            router,
            runtime,
            started: Instant::now(),
            peer,
            own_sa: 0,
            svc_sa: 0,
            own_snf: 0,
            svc_snf: 0,
            published: Vec::new(),
        }
    }

    /// One pass of the attachment loop, then the end node's.
    fn step(&mut self) {
        let now = Instant::now();
        let now_us = self.started.elapsed().as_micros() as u64;
        self.router.tick(now).unwrap();
        for _ in 0..64 {
            let Some(datagram) = self.router.poll(now).unwrap() else {
                break;
            };
            self.runtime
                .on_datagram(&self.router, &datagram, now_us)
                .unwrap();
        }
        self.runtime.tick(&self.router, now_us).unwrap();
        if let Some(open) = self.hub.poll_incoming().unwrap() {
            if self.runtime.can_accept_remote() {
                self.runtime
                    .admit_remote_open(&mut self.hub, open, &self.router, "ibmi")
                    .unwrap();
            } else {
                self.hub
                    .reject_incoming(&open, wire::OpenFailure::Busy)
                    .unwrap();
            }
        }
        if let Err(error) = self
            .runtime
            .pump(&self.router, Some(&mut self.hub), now_us, None)
        {
            panic!("router serving {}: {error}", self.cp);
        }
        // The attachment loop republishes the end node's routes when they
        // change (the CP it learns from its CP-CP BIND, for one).
        let records = self.runtime.ee_owner_export().records;
        if records != self.published {
            self.runtime
                .publish_reachability(&mut self.hub, None)
                .unwrap();
            self.published = records;
        }
        self.peer.poll();
    }
}

struct World {
    a: Side,
    b: Side,
    // Last: the routers' connections close before the concentrator stops.
    _qa: Qa,
    _trace: Option<tracing::subscriber::DefaultGuard>,
}

/// A CP-CP unit as the end node saw it.
struct CpUnit {
    rh: [u8; 3],
    ru: Vec<u8>,
}

impl CpUnit {
    fn is_request(&self) -> bool {
        self.rh[0] & 0x80 == 0
    }
    fn ends_chain(&self) -> bool {
        self.rh[0] & 0x01 != 0
    }
}

impl World {
    fn new(octet: u8) -> Self {
        let trace = std::env::var("EE_PEER_TRACE").ok().map(|filter| {
            tracing::subscriber::set_default(
                tracing_subscriber::fmt()
                    .with_test_writer()
                    .with_env_filter(tracing_subscriber::EnvFilter::new(filter))
                    .finish(),
            )
        });
        let qa = Qa::start();
        let a = Side::new(&qa.url, ALICE_TOKEN, octet, A_CP, A_LU);
        let b = Side::new(&qa.url, BOB_TOKEN, octet + 2, B_CP, B_LU);
        Self {
            a,
            b,
            _qa: qa,
            _trace: trace,
        }
    }

    fn side(&mut self, who: Who) -> &mut Side {
        match who {
            Who::A => &mut self.a,
            Who::B => &mut self.b,
        }
    }

    fn step(&mut self) {
        self.a.step();
        self.b.step();
        thread::sleep(Duration::from_micros(200));
    }

    fn wait_until(&mut self, what: &str, done: impl Fn(&Self) -> bool) {
        let deadline = Instant::now() + WAIT;
        while !done(self) {
            assert!(Instant::now() < deadline, "timed out waiting for {what}");
            self.step();
        }
    }

    fn wait_control(&mut self, who: Who, what: &str, kind: RtpIngressKind) -> RtpIngress {
        let deadline = Instant::now() + WAIT;
        loop {
            let control = &mut self.side(who).peer.control;
            if let Some(index) = control.iter().position(|message| message.kind == kind) {
                return control.remove(index).unwrap();
            }
            assert!(
                Instant::now() < deadline,
                "end node {who:?} waited for {what}"
            );
            self.step();
        }
    }

    fn wait_unclaimed(&mut self, who: Who, what: &str) -> RtpIngress {
        let deadline = Instant::now() + WAIT;
        loop {
            if let Some(message) = self.side(who).peer.unclaimed.pop_front() {
                return message;
            }
            assert!(
                Instant::now() < deadline,
                "end node {who:?} waited for {what}"
            );
            self.step();
        }
    }

    fn peer_event(&mut self, who: Who, index: usize) -> SessionEvent {
        let deadline = Instant::now() + WAIT;
        loop {
            if let Some(event) = self.side(who).peer.sessions[index].events.pop_front() {
                return event;
            }
            assert!(
                Instant::now() < deadline,
                "end node {who:?} session {index} received nothing"
            );
            self.step();
        }
    }

    /// Send one CP-CP unit from the end node: on its own session
    /// (`CpSvcMgOut`) or on SVC's (`CpSvcMg`). A normal-flow request takes
    /// the session's next sequence number.
    fn cp_send(&mut self, who: Who, kind: RtpIngressKind, rh: [u8; 3], ru: &[u8]) {
        let side = self.side(who);
        let expedited = rh == [0x83, 1, 0];
        let (sa, snf) = match kind {
            RtpIngressKind::CpSvcMgOut => (side.own_sa, &mut side.own_snf),
            RtpIngressKind::CpSvcMg => (side.svc_sa, &mut side.svc_snf),
            _ => unreachable!(),
        };
        let number = if expedited {
            0
        } else {
            *snf += 1;
            *snf
        };
        let mut message = vec![0x5c | u8::from(expedited), 0];
        message.extend_from_slice(&number.to_be_bytes());
        message.extend_from_slice(&sa.to_be_bytes());
        message.extend_from_slice(&rh);
        message.extend_from_slice(ru);
        side.peer.send_control(kind, &message);
    }

    /// The next CP-CP unit SVC sent on one session. Pacing responses are
    /// dropped; a paced request is answered with an adaptive pacing
    /// response for a window of 7, as an end node grants.
    fn cp_receive(&mut self, who: Who, kind: RtpIngressKind) -> CpUnit {
        loop {
            let message = self.wait_control(who, "CP-CP unit", kind);
            let fid5 = Fid5WholeBiu::parse_complete(&message.bytes).unwrap();
            let unit = CpUnit {
                rh: fid5.rh,
                ru: fid5.ru.to_vec(),
            };
            if unit.rh == [0x83, 1, 0] {
                continue;
            }
            if unit.is_request() && !fid5.expedited && unit.rh[1] & 0x01 != 0 {
                self.cp_send(who, kind, [0x83, 1, 0], &[0, 0, 7]);
            }
            return unit;
        }
    }

    /// The RU of SVC's next complete request chain on one session; with
    /// `fmh5`, after its FMH-5.
    fn cp_chain(&mut self, who: Who, kind: RtpIngressKind) -> (CpUnit, Vec<u8>) {
        let mut data = Vec::new();
        loop {
            let unit = self.cp_receive(who, kind);
            if !unit.is_request() {
                assert_eq!(unit.rh[1] & 0x10, 0, "negative response {:x?}", unit.ru);
                continue;
            }
            data.extend_from_slice(&unit.ru);
            if unit.ends_chain() {
                return (unit, data);
            }
        }
    }

    /// The end node's CP-CP sessions with SVC, relayed by its router: its
    /// own CPSVCMG session and CP capabilities, then SVC's session and
    /// capabilities (SC41-5407 8.4.6.2), as V5R4 runs them.
    fn cp_sessions(&mut self, who: Who) {
        let side = self.side(who);
        let now_us = side.peer.now_us();
        let bind = cp_bind(side.cp, SVC);
        assert!(side
            .peer
            .rtp
            .open_cp(&side.peer.link, &bind, now_us)
            .unwrap());
        let response = self.wait_control(who, "SVC's CP RSP(BIND)", RtpIngressKind::CpSvcMgOut);
        let fid5 = Fid5WholeBiu::parse_complete(&response.bytes).unwrap();
        assert_eq!(
            fid5.rh,
            [0xeb, 0x80, 0],
            "CPSVCMG BIND refused: {:x?}",
            fid5.ru
        );
        self.side(who).own_sa = cv62(fid5.ru) & ADDRESS;
        let mut capabilities = LOCATE_FMH5.to_vec();
        capabilities[13] = 0xf1; // TP X'22F0F0F1', CP capabilities.
        capabilities.extend_from_slice(&[0, 12, 0x12, 0xc1, 0, 0, 0, 0, 0x82, 0x84, 0, 0]);
        self.cp_send(
            who,
            RtpIngressKind::CpSvcMgOut,
            [0x0b, 0x91, 0x20],
            &capabilities,
        );
        let (_, reply) = self.cp_chain(who, RtpIngressKind::CpSvcMgOut);
        assert!(
            gds(&reply).iter().any(|(key, _)| *key == 0x12c1),
            "SVC's CP capabilities: {reply:x?}"
        );

        // SVC's CPSVCMG session, on the router's CP-CP connection.
        let bind = self.wait_control(who, "SVC's CP BIND", RtpIngressKind::CpSvcMg);
        let fid5 = Fid5WholeBiu::parse_complete(&bind.bytes).unwrap();
        assert_eq!(fid5.rh, [0x6b, 0x80, 0]);
        let nonce = u64::from_be_bytes(fid5.session_address) & !ASSIGNOR;
        let fqpcid = bind_vector(fid5.ru, 0x60).expect("SVC's BIND has an FQPCID");
        self.side(who).svc_sa = nonce;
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
        self.side(who)
            .peer
            .send_control(RtpIngressKind::CpSvcMg, &response);
        let (_, capabilities) = self.cp_chain(who, RtpIngressKind::CpSvcMg);
        assert!(
            gds(&capabilities[usize::from(capabilities[0])..])
                .iter()
                .any(|(key, _)| *key == 0x12c1),
            "SVC's CP capabilities on its session: {capabilities:x?}"
        );
        self.cp_send(
            who,
            RtpIngressKind::CpSvcMg,
            [3, 0x91, 1],
            &[0, 12, 0x12, 0xc1, 0, 0, 0, 0, 0x82, 0x84, 0, 0],
        );
    }

    /// A Locate for `target` from the end node on its CP-CP session; SVC
    /// answers on its own that `owner` has it. Returns the route SVC found:
    /// its Route Selection control vector's hops, as (CP, TG).
    fn locate(&mut self, who: Who, target: &str, owner: &str, pcid: [u8; 8]) -> Vec<(String, u8)> {
        let side = self.side(who);
        let (origin_cp, origin_lu) = (side.cp, side.lu);
        let mut ru = LOCATE_FMH5.to_vec();
        for record in locate_records(origin_cp, origin_lu, target, pcid) {
            ru.extend_from_slice(&record);
        }
        self.cp_send(who, RtpIngressKind::CpSvcMgOut, [0x0b, 0x91, 0x81], &ru);
        let (_, reply) = self.cp_chain(who, RtpIngressKind::CpSvcMg);
        assert_eq!(reply[1], 5, "Locate reply has no FMH-5: {reply:x?}");
        let records = gds(&reply[usize::from(reply[0])..]);
        let found = records
            .iter()
            .find(|(key, _)| *key == 0x12cb)
            .unwrap_or_else(|| panic!("{target} not found: {reply:x?}"));
        let mut owner_entry = vec![0x3c, 0, 0xf4];
        owner_entry.extend_from_slice(&ebcdic_name(owner));
        assert!(
            found.1.windows(owner_entry.len()).any(|w| w == owner_entry),
            "Found does not name {owner} for {target}: {:x?}",
            found.1
        );
        let (_, route) = records
            .iter()
            .find(|(key, _)| *key == 0x12c5)
            .expect("Locate reply has no route");
        let at = route
            .windows(2)
            .position(|w| w[1] == 0x2b && usize::from(w[0]) <= route.len())
            .expect("route has an RSCV");
        let rscv = &route[at..at + usize::from(route[at])];
        let mut hops = Vec::new();
        let mut cursor = 4;
        while cursor < rscv.len() {
            let hop = &rscv[cursor..cursor + usize::from(rscv[cursor])];
            assert_eq!(hop[1], 0x46);
            let tg = hop[4];
            let name = &hop[6..6 + usize::from(hop[5])];
            hops.push((decode_name(name), tg));
            cursor += hop.len();
        }
        hops
    }

    /// The end node starts a session with `request` on a route through
    /// SVC, as V5R4 does: a RouteSetup naming no LU with the two-hop route
    /// (its RTP connection ends at the router presenting SVC), then the
    /// BIND on a new user connection. Returns the session's index.
    fn start_session(&mut self, who: Who, request: SessionUnit, hops: &[(String, u8)]) -> usize {
        let side = self.side(who);
        let local_sa = side.peer.allocate_sa();
        let fid5 = encode_whole_biu(local_sa.to_be_bytes(), Flow::Expedited, &request).unwrap();
        let pcid = bind_vector(request.ru(), 0x60).unwrap()[2..10]
            .try_into()
            .unwrap();
        let slu = {
            let rh = <[u8; 3]>::try_from(request.rh()).unwrap();
            router_core::fid2_bind::classify_reduced_bind(&rh, request.ru())
                .unwrap()
                .unwrap()
                .slu
        };
        let route_request = past_svc_route_setup(&side.peer.bootstrap, side.cp, hops, pcid);
        RouteSetupGds::parse(&route_request).expect("valid RouteSetup");
        let now_us = side.peer.now_us();
        assert!(side
            .peer
            .rtp
            .open_route_out(&side.peer.link, &route_request, now_us)
            .unwrap());
        let reply = self.wait_control(who, "RouteSetup reply", RtpIngressKind::RouteSetupOut);
        let reply = RouteSetupGds::parse(&reply.bytes).unwrap();
        assert_eq!(reply.kind, RouteSetupKind::PositiveReply, "{reply:?}");
        assert_eq!(reply.destination_cp_name.as_deref(), Some(SVC));
        let vector = |key: u8| {
            reply
                .vectors
                .iter()
                .find(|vector| vector.key == key)
                .unwrap_or_else(|| panic!("RouteSetup reply lacks X'{key:02X}'"))
                .wire
        };
        let infos = reply
            .vectors
            .iter()
            .filter(|vector| vector.key == 0x80)
            .map(|vector| vector.wire)
            .collect::<Vec<_>>();
        assert_eq!(infos.len(), 2, "reply route information");
        let side = self.side(who);
        let config = UserSetupConfig {
            local_nce_label: vec![0xa4, 0x31],
            local_nce_instance: [0xff, 0xfa, 0x77, 0x31],
            peer_nce_label: vector(0x26)[2..].to_vec(),
            peer_nce_instance: vector(0x39)[2..6].try_into().unwrap(),
            peer_link_label: infos[1][24..].to_vec(),
            cos_tpf: vector(0x2c).to_vec(),
            // The SLU: an LU of the route's final CP.
            target_lu: slu.clone(),
            maximum_packet_size: u32::from_be_bytes(infos[1][4..8].try_into().unwrap()).min(1461)
                as u16,
        };
        let UserOutLease::Opened(id) = side
            .peer
            .rtp
            .open_user_out(&side.peer.link, local_sa, &fid5, config, true)
            .unwrap()
        else {
            unreachable!()
        };
        let now_us = side.peer.now_us();
        assert!(side
            .peer
            .rtp
            .send_user_out_setup(&side.peer.link, id, now_us)
            .unwrap());
        self.wait_until("end node user RTP CIE", |w| match who {
            Who::A => w.a.peer.rtp.user_out_scope(id).is_some(),
            Who::B => w.b.peer.rtp.user_out_scope(id).is_some(),
        });
        let side = self.side(who);
        let scope = side.peer.rtp.user_out_scope(id).unwrap();
        let mut adapter = HprSessionAdapter::new(
            HprSessionRole::RouterPlu,
            scope,
            local_sa,
            Some(q(side.cp)),
            // The session's partner node, at the route's end.
            Some(q(&hops.last().unwrap().0)),
        )
        .unwrap()
        .relay_pacing();
        let egress = adapter
            .encode_event(SessionEvent::BindRequest(request))
            .unwrap()
            .unwrap();
        assert_eq!(egress.message, fid5);
        side.peer.sessions.push(PeerSession {
            adapter,
            path: PeerPath::Outbound(id),
            local_sa,
            events: VecDeque::new(),
        });
        side.peer.sessions.len() - 1
    }

    /// The end node answers its router's RouteSetup for its own LU.
    fn answer_route_setup(&mut self, who: Who) {
        let request = self.wait_control(who, "router RouteSetup", RtpIngressKind::RouteSetup);
        let parsed = RouteSetupGds::parse(&request.bytes).unwrap();
        let side = self.side(who);
        assert_eq!(parsed.destination_lu_name.as_deref(), Some(side.lu));
        let generation = side.peer.bootstrap.generation;
        let service = side.peer.route_service.get_or_insert_with(|| {
            DirectRouteSetupService::new(
                side.peer.bootstrap.clone(),
                q(side.lu),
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
        side.peer
            .send_control(RtpIngressKind::RouteSetup, &reply.gds);
        side.peer.rtp.authorize_user_route(route).unwrap();
        side.peer.route_requests += 1;
    }

    /// The end node starts another session on the user connection of its
    /// session `with` (a subsequent BIND), as V5R4 does for a second
    /// session on the same route. Returns the session's index.
    fn join_session(
        &mut self,
        who: Who,
        with: usize,
        request: SessionUnit,
        partner_cp: &str,
    ) -> usize {
        let side = self.side(who);
        let PeerPath::Outbound(id) = side.peer.sessions[with].path else {
            panic!("session {with} is not on the end node's own connection");
        };
        let local_sa = side.peer.allocate_sa();
        side.peer.rtp.join_user_out(id, local_sa).unwrap();
        let scope = side.peer.rtp.user_out_scope(id).unwrap();
        let mut adapter = HprSessionAdapter::new_subsequent(
            HprSessionRole::RouterPlu,
            scope,
            local_sa,
            Some(q(side.cp)),
            Some(q(partner_cp)),
        )
        .unwrap()
        .relay_pacing();
        let egress = adapter
            .encode_event(SessionEvent::BindRequest(request))
            .unwrap()
            .unwrap();
        side.peer
            .outbox
            .push_back((Target::Session(PeerPath::Outbound(id)), egress.message));
        side.peer.flush();
        side.peer.sessions.push(PeerSession {
            adapter,
            path: PeerPath::Outbound(id),
            local_sa,
            events: VecDeque::new(),
        });
        side.peer.sessions.len() - 1
    }

    /// The end node takes its router's next BIND and answers it; returns
    /// the session's index and the BIND.
    fn accept_bind(&mut self, who: Who, reply: [u8; 4], partner_cp: &str) -> (usize, SessionUnit) {
        self.answer_bind(who, Some(reply), partner_cp)
    }

    /// As `accept_bind`; `None` refuses the BIND (sense X'0805', session
    /// limit exceeded).
    fn answer_bind(
        &mut self,
        who: Who,
        reply: Option<[u8; 4]>,
        partner_cp: &str,
    ) -> (usize, SessionUnit) {
        let message = self.wait_unclaimed(who, "router BIND");
        let side = self.side(who);
        let scope = side.peer.rtp.user_scope_for(&message.observation).unwrap();
        let local_sa = side.peer.allocate_sa();
        let constructor = if message.observation.tcid == scope.initial_plu_tcid {
            HprSessionAdapter::new
        } else {
            assert_eq!(message.observation.tcid, scope.subsequent_plu_tcid);
            HprSessionAdapter::new_subsequent
        };
        let mut adapter = constructor(
            HprSessionRole::PeerPlu,
            scope,
            local_sa,
            Some(q(side.cp)),
            Some(q(partner_cp)),
        )
        .unwrap()
        .relay_pacing();
        let ingress = adapter
            .ingest_verified(message.observation, &message.bytes)
            .unwrap();
        let Some(SessionEvent::BindRequest(request)) = ingress.event else {
            panic!("router unit is not a BIND: {:?}", ingress.event);
        };
        side.peer.sessions.push(PeerSession {
            adapter,
            path: PeerPath::Inbound(scope),
            local_sa,
            events: VecDeque::new(),
        });
        let index = side.peer.sessions.len() - 1;
        let result = match reply {
            Some(reply) => SessionEvent::BindResult {
                accepted: true,
                unit: bind_response(reply),
            },
            None => SessionEvent::BindResult {
                accepted: false,
                unit: unit(&crate::session_relay::negative_response(
                    request.as_reduced(),
                    [8, 5, 0, 0],
                )),
            },
        };
        side.peer.send_session(index, result);
        (index, request)
    }

    fn send(&mut self, who: Who, index: usize, event: SessionEvent) {
        self.side(who).peer.send_session(index, event);
    }
}

/// An end node's CPSVCMG BIND to `server` (the V5R4 shape of
/// `peer_cp_bind`).
fn cp_bind(origin: &str, server: &str) -> Vec<u8> {
    let mut ru = vec![
        0x31, 0, 0x13, 7, 0xb0, 0xb0, 0x51, 0x33, 7, 0x87, 0x86, 0x86, 0x87, 7, 6, 2, 0, 0, 0, 0,
        0, 0, 0, 0x94, 0x43, 0, 0,
    ];
    let peer = ebcdic_name(origin);
    let local = ebcdic_name(server);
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
    ru.extend_from_slice(&[0x60, (9 + peer.len()) as u8, 1, 2, 3, 4, 5, 6, 7, 8]);
    ru.push(peer.len() as u8);
    ru.extend_from_slice(&peer);
    ru.extend_from_slice(&[0x2c, 9, 4, 7]);
    ru.extend_from_slice(&CPSVCMG);
    let mut message = vec![0x5d, 0, 0, 0];
    message.extend_from_slice(&0x8002_0100_f0f1_0001u64.to_be_bytes());
    message.extend_from_slice(&[0x6b, 0x80, 0]);
    message.extend_from_slice(&ru);
    message
}

fn decode_name(ebcdic: &[u8]) -> String {
    ebcdic
        .iter()
        .map(|&byte| match byte {
            0x4b => '.',
            0xc1..=0xc9 => (byte - 0xc1 + b'A') as char,
            0xd1..=0xd9 => (byte - 0xd1 + b'J') as char,
            0xe2..=0xe9 => (byte - 0xe2 + b'S') as char,
            0xf0..=0xf9 => (byte - 0xf0 + b'0') as char,
            0x5b => '$',
            0x7b => '#',
            0x7c => '@',
            other => panic!("not a network name byte: {other:02x}"),
        })
        .collect()
}

/// The GDS records of `data` as (key, data after the key).
fn gds(data: &[u8]) -> Vec<(u16, Vec<u8>)> {
    let mut records = Vec::new();
    let mut at = 0;
    while at + 4 <= data.len() {
        let length = usize::from(u16::from_be_bytes([data[at], data[at + 1]]));
        assert!(length >= 4 && at + length <= data.len(), "GDS {data:x?}");
        records.push((
            u16::from_be_bytes([data[at + 2], data[at + 3]]),
            data[at + 4..at + length].to_vec(),
        ));
        at += length;
    }
    records
}

fn gds_record(key: u16, body: &[u8]) -> Vec<u8> {
    let mut record = ((body.len() + 4) as u16).to_be_bytes().to_vec();
    record.extend_from_slice(&key.to_be_bytes());
    record.extend_from_slice(body);
    record
}

/// A (length, key) control vector.
fn lt(key: u8, body: &[u8]) -> Vec<u8> {
    let mut vector = vec![(body.len() + 2) as u8, key];
    vector.extend_from_slice(body);
    vector
}

/// A Locate search from LU `origin_lu` of end node `origin` for LU
/// `target`, served by SVC: the records of the captured search
/// (sna/appn/testdata b2_enb_locate.hex) with these names.
fn locate_records(origin: &str, origin_lu: &str, target: &str, pcid: [u8; 8]) -> Vec<Vec<u8>> {
    let name = |kind: u8, value: &str| [vec![0, kind], ebcdic_name(value)].concat();
    let locate = [
        vec![3, 0x80, 0x80],
        lt(0x82, &name(0xf3, target)),
        lt(0x3c, &name(0xf6, SVC)),
        lt(0x3c, &name(0xf4, origin)),
        lt(0x3d, &name(0xf3, origin_lu)),
    ]
    .concat();
    // Route request: COS #CONNECT and the end node's TG to SVC.
    let route = [
        vec![
            0, 0, 1, 0, 0, 0, 8, 0x40, 0x40, 0x40, 0x40, 0x40, 0x40, 0x40, 0x40, 0, 0,
        ],
        vec![
            0x0c, 0x2c, 1, 8, 0x7b, 0xc3, 0xd6, 0xd5, 0xd5, 0xc5, 0xc3, 0xe3,
        ],
        rscv_hop(SVC, 1, 0x20),
        vec![
            0x16, 0x47, 0, 0, 0, 4, 0x80, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0x4c, 0, 0x80, 0x80,
            0x80,
        ],
    ]
    .concat();
    let mut fqpcid = pcid.to_vec();
    let origin_name = ebcdic_name(origin);
    fqpcid.push(origin_name.len() as u8);
    fqpcid.extend_from_slice(&origin_name);
    let initiate = [vec![0x80, 0, 0, 0, 0], lt(0x60, &fqpcid), vec![3, 0x82, 0]].concat();
    vec![
        gds_record(0x12ca, &locate),
        gds_record(0x12c5, &route),
        gds_record(0x12c4, &initiate),
    ]
}

/// One TG descriptor (X'46') of a Route Selection vector.
fn rscv_hop(cp: &str, tg: u8, flags: u8) -> Vec<u8> {
    let name = ebcdic_name(cp);
    let mut hop = vec![
        (7 + name.len()) as u8,
        0x46,
        (5 + name.len()) as u8,
        0x80,
        tg,
        name.len() as u8,
    ];
    hop.extend_from_slice(&name);
    hop.push(flags);
    hop
}

/// V5R4's hop flags: X'21' on its own HPR TG to SVC, X'00' past it.
fn v5r4_hops(hops: &[(String, u8)]) -> Vec<u8> {
    hops.iter()
        .enumerate()
        .flat_map(|(index, (cp, tg))| rscv_hop(cp, *tg, if index == 0 { 0x21 } else { 0 }))
        .collect()
}

/// V5R4's RouteSetup for a CP found past SVC (lab capture in
/// router-core `hpr_route_setup_reply`, `past_svc_request`): no LU name,
/// the whole route, current hop 1.
fn past_svc_route_setup(
    bootstrap: &HprControlBootstrap,
    origin: &str,
    hops: &[(String, u8)],
    pcid: [u8; 8],
) -> Vec<u8> {
    let mut request = vec![0, 0, 0x12, 0xce, 0, 1];
    request.extend_from_slice(&[0; 10]);
    request.extend(lt(
        0x2b,
        &[vec![hops.len() as u8, 1], v5r4_hops(hops)].concat(),
    ));
    let origin = ebcdic_name(origin);
    let mut fqpcid = pcid.to_vec();
    fqpcid.push(origin.len() as u8);
    fqpcid.extend_from_slice(&origin);
    request.extend(lt(0x60, &fqpcid));
    request.extend_from_slice(&CONNECT_COS);
    let label = &bootstrap.local.link_label;
    let mut info = vec![0, 0];
    info.extend_from_slice(&1461u32.to_be_bytes());
    info.extend_from_slice(&276u32.to_be_bytes());
    info.extend_from_slice(&4300u32.to_be_bytes());
    info.extend_from_slice(&0u32.to_be_bytes());
    info.extend_from_slice(&[(4 + label.len()) as u8, 0x67, (2 + label.len()) as u8, 0]);
    info.extend_from_slice(label);
    request.extend(lt(0x80, &info));
    let length = request.len() as u16;
    request[..2].copy_from_slice(&length.to_be_bytes());
    request
}

/// A BIND as V5R4 sends it on a route through SVC: FQPCID, COS and the
/// Route Selection vector (key, length form) at current hop 1.
fn routed_bind(
    plu: &str,
    origin: &str,
    slu: &str,
    mode: &str,
    pacing: [u8; 4],
    pcid: [u8; 8],
    hops: &[(String, u8)],
) -> SessionUnit {
    let mut reduced = bind(plu, slu, mode, pacing).as_reduced().to_vec();
    let origin = ebcdic_name(origin);
    reduced.extend_from_slice(&[0x60, (9 + origin.len()) as u8]);
    reduced.extend_from_slice(&pcid);
    reduced.push(origin.len() as u8);
    reduced.extend_from_slice(&origin);
    reduced.extend_from_slice(&[
        0x2c, 0x0a, 4, 8, 0x7b, 0xc3, 0xd6, 0xd5, 0xd5, 0xc5, 0xc3, 0xe3,
    ]);
    let route = v5r4_hops(hops);
    reduced.extend_from_slice(&[0x2b, (2 + route.len()) as u8, hops.len() as u8, 1]);
    reduced.extend_from_slice(&route);
    unit(&reduced)
}

/// The value of a BIND request RU's control vector `key` (key, length
/// form), including its key and length.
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

/// The current hop count of a BIND's Route Selection vector.
fn current_hop(bind: &SessionUnit) -> u8 {
    bind_vector(bind.ru(), 0x2b).expect("BIND has an RSCV")[3]
}

#[test]
#[ignore = "needs SNUSNU_QA_CONCENTRATOR (see the module comment)"]
fn ee_cross_router_sessions_through_svc_both_ways() {
    let mut w = World::new(161);
    w.cp_sessions(Who::A);
    w.cp_sessions(Who::B);

    // A finds B's LU behind SVC: SVC, then B's CP, TG 1 each.
    let pcid_a = [0xa1, 2, 3, 4, 5, 6, 7, 8];
    let route_ab = w.locate(Who::A, B_LU, B_CP, pcid_a);
    assert_eq!(route_ab, vec![(SVC.to_owned(), 1), (B_CP.to_owned(), 1)]);

    // A's SNASVCMG session to B, on a route through SVC.
    let mgmt_bind = routed_bind(A_LU, A_CP, B_LU, "SNASVCMG", FIXED_OFFER, pcid_a, &route_ab);
    assert_eq!(current_hop(&mgmt_bind), 1);
    let a_mgmt = w.start_session(Who::A, mgmt_bind.clone(), &route_ab);
    w.answer_route_setup(Who::B);
    let (b_mgmt, seen) = w.accept_bind(Who::B, FIXED_REPLY, A_CP);
    // B receives it from SVC with the route advanced past SVC, otherwise
    // as A sent it.
    assert_eq!(current_hop(&seen), 2, "BIND at B: {:x?}", seen.ru());
    let mut route = bind_vector(mgmt_bind.ru(), 0x2b).unwrap();
    route[3] = 2;
    assert_eq!(bind_vector(seen.ru(), 0x2b), Some(route));
    assert_eq!(
        bind_vector(seen.ru(), 0x60),
        bind_vector(mgmt_bind.ru(), 0x60),
        "FQPCID unchanged"
    );
    let SessionEvent::BindResult {
        accepted: true,
        unit: response,
    } = w.peer_event(Who::A, a_mgmt)
    else {
        panic!("A's SNASVCMG BIND was not accepted");
    };
    assert_eq!(response.ru()[0], 0x31);

    // CNOS both ways.
    let cnos = data(1, false, &[0x12, 0x10, 2, 0, 0, 0]);
    w.send(
        Who::A,
        a_mgmt,
        SessionEvent::Information {
            flow: Flow::Normal,
            unit: cnos.clone(),
        },
    );
    assert_eq!(peer_information(w.peer_event(Who::B, b_mgmt)), cnos);
    let reply = data(1, false, &[0x12, 0x10, 0x0a, 0, 0, 0]);
    w.send(
        Who::B,
        b_mgmt,
        SessionEvent::Information {
            flow: Flow::Normal,
            unit: reply.clone(),
        },
    );
    assert_eq!(peer_information(w.peer_event(Who::A, a_mgmt)), reply);

    // A second session from A to B joins A's connection to SVC with a
    // subsequent BIND and takes the same way. B refuses it: the negative
    // response reaches A, and only that session ends on both routers.
    let pcid_refused = [0xa2, 2, 3, 4, 5, 6, 7, 8];
    let refused = routed_bind(
        A_LU,
        A_CP,
        B_LU,
        "QPCSUPP",
        FIXED_OFFER,
        pcid_refused,
        &route_ab,
    );
    let a_refused = w.join_session(Who::A, a_mgmt, refused, B_CP);
    let (_, seen) = w.answer_bind(Who::B, None, A_CP);
    assert_eq!(current_hop(&seen), 2);
    let SessionEvent::BindResult {
        accepted: false,
        unit: refusal,
    } = w.peer_event(Who::A, a_refused)
    else {
        panic!("A's refused BIND was not answered negatively");
    };
    assert_eq!(refusal.ru()[..4], [8, 5, 0, 0]);
    w.wait_until("refused session gone", |w| {
        w.a.runtime.sessions.len() == 1 && w.b.runtime.reverses.len() == 1
    });
    // The first session is unaffected.
    let more = data(2, false, &[0x12, 0x10, 2, 0, 0, 1]);
    w.send(
        Who::A,
        a_mgmt,
        SessionEvent::Information {
            flow: Flow::Normal,
            unit: more.clone(),
        },
    );
    assert_eq!(peer_information(w.peer_event(Who::B, b_mgmt)), more);

    // B's session to A the other way, while A's is up.
    let pcid_b = [0xb1, 2, 3, 4, 5, 6, 7, 8];
    let route_ba = w.locate(Who::B, A_LU, A_CP, pcid_b);
    assert_eq!(route_ba, vec![(SVC.to_owned(), 1), (A_CP.to_owned(), 1)]);
    let user_bind = routed_bind(
        B_LU,
        B_CP,
        A_LU,
        "QPCSUPP",
        ADAPTIVE_OFFER,
        pcid_b,
        &route_ba,
    );
    let b_user = w.start_session(Who::B, user_bind.clone(), &route_ba);
    w.answer_route_setup(Who::A);
    let (a_user, seen) = w.accept_bind(Who::A, ADAPTIVE_REPLY, B_CP);
    assert_eq!(current_hop(&seen), 2, "BIND at A: {:x?}", seen.ru());
    assert_eq!(
        bind_vector(seen.ru(), 0x60),
        bind_vector(user_bind.ru(), 0x60)
    );
    assert!(matches!(
        w.peer_event(Who::B, b_user),
        SessionEvent::BindResult { accepted: true, .. }
    ));

    // Adaptive pacing end to end: B's paced request reaches A, A's
    // solicited pacing response reaches B as credit; then data back.
    let paced = data(1, true, &[0x40; 64]);
    w.send(
        Who::B,
        b_user,
        SessionEvent::Information {
            flow: Flow::Normal,
            unit: paced.clone(),
        },
    );
    assert_eq!(peer_information(w.peer_event(Who::A, a_user)), paced);
    w.send(
        Who::A,
        a_user,
        SessionEvent::Credit {
            normal: 1,
            expedited: 0,
        },
    );
    assert!(matches!(
        w.peer_event(Who::B, b_user),
        SessionEvent::Credit { normal: 1, .. }
    ));
    let answer = data(1, false, &[0x5a; 32]);
    w.send(
        Who::A,
        a_user,
        SessionEvent::Information {
            flow: Flow::Normal,
            unit: answer.clone(),
        },
    );
    assert_eq!(peer_information(w.peer_event(Who::B, b_user)), answer);

    // A's session is ended by its origin, A.
    let unbind = unit(&[0, 0, 0x6b, 0x80, 0, 0x32, 1]);
    let unbind_response = unit(&[0, 0, 0xeb, 0x80, 0, 0x32]);
    w.send(Who::A, a_mgmt, SessionEvent::Unbind(unbind.clone()));
    assert!(matches!(
        w.peer_event(Who::B, b_mgmt),
        SessionEvent::Unbind(_)
    ));
    w.send(
        Who::B,
        b_mgmt,
        SessionEvent::Unbind(unbind_response.clone()),
    );
    assert!(matches!(
        w.peer_event(Who::A, a_mgmt),
        SessionEvent::Unbind(_)
    ));
    // B's session is ended by its destination, A.
    w.send(Who::A, a_user, SessionEvent::Unbind(unbind));
    assert!(matches!(
        w.peer_event(Who::B, b_user),
        SessionEvent::Unbind(_)
    ));
    w.send(Who::B, b_user, SessionEvent::Unbind(unbind_response));
    assert!(matches!(
        w.peer_event(Who::A, a_user),
        SessionEvent::Unbind(_)
    ));
    // Each router forgets both sessions: the origin's user connection and
    // the destination's reverse session.
    w.wait_until("both routers idle", |w| {
        w.a.runtime.reverses.is_empty()
            && w.b.runtime.reverses.is_empty()
            && w.a.runtime.sessions.is_empty()
            && w.b.runtime.sessions.is_empty()
    });
}
