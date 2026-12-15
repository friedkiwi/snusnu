//! AnyNet session carrier tests: scripted IBM i TCP62 associations on
//! loopback and the fake concentrator playing the Go printer service.

use std::{
    io::Write,
    net::{Ipv4Addr, TcpListener, TcpStream, UdpSocket},
};

use transport_ip_sna::mptn_connect::{Address, Direction, OptionalField, TransportRequirements};
use transport_ws::wire::session_event::Event as SessionEvent;

use super::*;
use crate::auto_gateway_runtime::AutoMptnGateway;
use crate::auto_runtime::admit_mptn_guest_session;
use crate::config::{parse_cp, MptnGatewayConfig};
use crate::test_concentrator::{name, Command, FakeConcentrator, Seen, WAIT};

const GUEST_CP: &str = "SOLNET.PRTGUEST";
const GUEST_LU: &str = "SOLNET.S1054504";

// Native V5R4 5494 trace (2026-11-30): IBM i's SNASVCMG and device BINDs
// with the concentrator's responses, and the controller's SNASVCMG BIND.
const MGMT_BIND_RU: &str = "31001307b0b05133078786868707060200000000000000944340000fe2d6d3d5c5e34be2f1f0f5f4f5f0f431000902e2d5c1e2e5c3d4c709030147adc3084580001004e2d6d3d5c5e34be2f1f0f5f4f5f0f40a1300b047adc308458000000ae2d5e4e2d5e44be2e5c36018d35b3e4ae184ba930fe2d6d3d5c5e34bd7d9e3c7e4c5e2e32c0a04087bc3d6d5d5c5c3e3";
const MGMT_RSP_RU: &str = "31001307b0b0513307018686810706020000000000000000234000001a000902e2d5c1e2e5c3d4c70203020b05e2d5e4e2d5e44be2e5c300006018d35b3e4ae184ba930fe2d6d3d5c5e34bd7d9e3c7e4c5e2e3";
const DEVICE_BIND_RU: &str = "31001307b0b051330787c7c78707060200000000000000944340000fe2d6d3d5c5e34be2f1f0f5f4f5f0f430000802d8d9d4e3e6e2c309030147ade7370d00001004e2d6d3d5c5e34be2f1f0f5f4f5f0f40a1300b047ade7370d0000000ae2d5e4e2d5e44be2e5c36018d35b3e4ae184ba940fe2d6d3d5c5e34bd7d9e3c7e4c5e2e32c0a01087bc3d6d5d5c5c3e3";
const DEVICE_RSP_RU: &str = "31001307b0b051330701c7c78107060200000000000000902340000019000802d8d9d4e3e6e2c30203020b05e2d5e4e2d5e44be2e5c300006018d35b3e4ae184ba940fe2d6d3d5c5e34bd7d9e3c7e4c5e2e3";
const CONTROLLER_BIND_RU: &str = "31001307b0b0d0b3000086868000060200000000000000002300000ae2d5e4e2d5e44be2e5c316000802d8d9d4e3e6e2c30b04e2d5e4e2d5e44be2e5c3000fe2d6d3d5c5e34be2f1f0f5f4f5f0f46013cc45d1d17eb3a1b80ae2d5e4e2d5e44be2e5c3";
const CONTROLLER_RSP_RU: &str = "31001307b0b050b300078686870006020000000000000090234000001b000802d8d9d4e3e6e2c31005e2d6d3d5c5e34be2f1f0f5f4f5f0f400006013cc45d1d17eb3a1b80ae2d5e4e2d5e44be2e5c3";
const CNOS_RU: &str = "0c0502ff0003d000000206f10018121002000000000039003800010007d8d9d4e3e6e2c3";
const CNOS_REPLY_RU: &str = "001812100a000000000039003800010007d8d9d4e3e6e2c3";

fn hex(value: &str) -> Vec<u8> {
    value
        .as_bytes()
        .chunks_exact(2)
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

fn ebcdic(value: &str) -> Vec<u8> {
    parse_cp(value).unwrap();
    value
        .bytes()
        .map(|byte| match byte {
            b'A'..=b'I' => 0xc1 + (byte - b'A'),
            b'J'..=b'R' => 0xd1 + (byte - b'J'),
            b'S'..=b'Z' => 0xe2 + (byte - b'S'),
            b'0'..=b'9' => 0xf0 + (byte - b'0'),
            _ => 0x4b,
        })
        .collect()
}

fn guest_connect(ru: &str, correlator: u8) -> Connect {
    Connect {
        direction: Direction::Request,
        processing: 0x0a,
        ttl: 42,
        destination: Address {
            node: ebcdic("SNUSNU.SVC"),
        },
        source: Address {
            node: ebcdic(GUEST_LU),
        },
        correlator: vec![correlator; 8],
        requirements: TransportRequirements {
            max_record: 0x8005,
            max_expedited: 0x76,
            max_termination: 0x76,
        },
        options: vec![
            OptionalField {
                kind: 5,
                processing: 8,
                value: vec![1, 1],
            },
            OptionalField {
                kind: 10,
                processing: 2,
                value: hex(&format!("00006b8000{ru}")),
            },
            OptionalField {
                kind: 0x18,
                processing: 0,
                value: vec![1],
            },
            OptionalField {
                kind: 0x19,
                processing: 10,
                value: vec![0, 0x20, 1, 3, 0x10, 0x83],
            },
            OptionalField {
                kind: 0x1a,
                processing: 0,
                value: vec![0x84],
            },
        ],
    }
}

fn tcp_record(kind: u8, reduced: &[u8]) -> Vec<u8> {
    let mut bytes = ((reduced.len() + 5) as u32).to_be_bytes().to_vec();
    bytes.push(kind);
    bytes.extend_from_slice(reduced);
    bytes
}

/// A UDP/397 X'83' expedited request for the association `connect` opened.
fn oob_request(connect: &Connect, sequence: u16, reduced: &[u8]) -> Vec<u8> {
    let mut bytes = vec![0; 4];
    bytes.extend_from_slice(&[0x83, 0x02, 0, 0, 0, 0]);
    bytes.extend_from_slice(&sequence.to_be_bytes());
    bytes.extend_from_slice(&[0x0b, 0x01, (connect.source.node.len() + 1) as u8]);
    bytes.extend_from_slice(&connect.source.node);
    bytes.push(1);
    bytes.push((connect.correlator.len() + 1) as u8);
    bytes.extend_from_slice(&connect.correlator);
    let command_len = (bytes.len() - 4) as u32;
    bytes[6..10].copy_from_slice(&command_len.to_be_bytes());
    bytes.push(1);
    bytes.extend_from_slice(reduced);
    let len = bytes.len() as u32;
    bytes[..4].copy_from_slice(&len.to_be_bytes());
    bytes
}

/// One TCP62 association of the scripted guest.
struct Guest {
    stream: TcpStream,
    buffer: Vec<u8>,
    eof: bool,
}

impl Guest {
    fn new(stream: TcpStream) -> Self {
        stream.set_nonblocking(true).unwrap();
        Self {
            stream,
            buffer: Vec::new(),
            eof: false,
        }
    }

    fn connect(address: SocketAddr) -> Self {
        let socket = socket2::Socket::new(
            socket2::Domain::IPV4,
            socket2::Type::STREAM,
            Some(socket2::Protocol::TCP),
        )
        .unwrap();
        socket
            .bind(&SocketAddr::new(Ipv4Addr::new(127, 0, 0, 2).into(), 0).into())
            .unwrap();
        socket.connect(&address.into()).unwrap();
        Self::new(socket.into())
    }

    fn send(&mut self, bytes: &[u8]) {
        self.stream.set_nonblocking(false).unwrap();
        self.stream.write_all(bytes).unwrap();
        self.stream.set_nonblocking(true).unwrap();
    }

    fn try_record(&mut self) -> Option<Vec<u8>> {
        let mut chunk = [0; 4096];
        loop {
            match self.stream.read(&mut chunk) {
                Ok(0) => {
                    self.eof = true;
                    break;
                }
                Ok(n) => self.buffer.extend_from_slice(&chunk[..n]),
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
                Err(error) if error.kind() == io::ErrorKind::ConnectionReset => {
                    self.eof = true;
                    break;
                }
                Err(error) => panic!("guest read: {error}"),
            }
        }
        if self.buffer.len() < 4 {
            return None;
        }
        let len = u32::from_be_bytes(self.buffer[..4].try_into().unwrap()) as usize;
        (self.buffer.len() >= len).then(|| self.buffer.drain(..len).collect())
    }
}

/// The automatic gateway's listener with the relay the runtime drives:
/// concentrator opens, listener events and the relayed sessions.
struct AutoCarrier {
    gateway: AutoMptnGateway<'static>,
    hub: AutoWsHub,
    /// Gateways owning learned guest LUs (the runtime's `mptn_owner`).
    owners: HashMap<(String, String), String>,
    /// Connects the listener did not relay, offered to the local fabric.
    offers: Vec<u64>,
}

impl AutoCarrier {
    const ID: &'static str = "auto-anynet";

    fn step(&mut self) -> io::Result<bool> {
        let mut progress = false;
        while let Some(open) = self.hub.poll_incoming()? {
            progress = true;
            self.gateway.relay_incoming_open(&mut self.hub, open)?;
        }
        for _ in 0..16 {
            if let Some((association, _)) = self.gateway.poll_once()? {
                self.offers.push(association);
            }
        }
        let owners = &self.owners;
        let mut admit = |hub: &mut AutoWsHub,
                         offer: &IngressOffer,
                         source: &QualifiedName,
                         target: &QualifiedName| {
            Ok(
                admit_mptn_guest_session(Self::ID, offer.peer_cp(), owners, hub, source, target)
                    .is_ok(),
            )
        };
        progress |= self.gateway.step_relay(Some(&mut self.hub), &mut admit)?;
        Ok(progress)
    }
}

enum Carrier {
    Explicit(Box<MptnSessionCarrier>),
    Automatic(Box<AutoCarrier>),
}

impl Carrier {
    fn step(&mut self) -> io::Result<bool> {
        match self {
            Self::Explicit(carrier) => carrier.step(),
            Self::Automatic(carrier) => carrier.step(),
        }
    }

    fn session_count(&self) -> usize {
        match self {
            Self::Explicit(carrier) => carrier.session_count(),
            Self::Automatic(carrier) => carrier.gateway.relay_session_count(),
        }
    }

    fn begin_shutdown(&mut self) {
        match self {
            Self::Explicit(carrier) => carrier.begin_shutdown(),
            Self::Automatic(carrier) => carrier.gateway.begin_shutdown(),
        }
    }

    fn shutdown_quiesced(&self) -> bool {
        match self {
            Self::Explicit(carrier) => carrier.shutdown_quiesced(),
            Self::Automatic(carrier) => carrier.gateway.shutdown_quiesced(),
        }
    }

    fn listener(&self) -> &MptnGatewayPort {
        match self {
            Self::Explicit(carrier) => carrier.listener(),
            Self::Automatic(_) => panic!("automatic carrier"),
        }
    }

    fn automatic(&mut self) -> &mut AutoCarrier {
        match self {
            Self::Automatic(carrier) => carrier,
            Self::Explicit(_) => panic!("explicit carrier"),
        }
    }
}

struct Harness {
    carrier: Carrier,
    server: FakeConcentrator,
    backlog: VecDeque<Seen>,
    guest_listener: TcpListener,
    address: SocketAddr,
}

impl Harness {
    fn new() -> Self {
        let server = FakeConcentrator::start("SOLNET");
        let config = MptnSessionConfig {
            id: "prtguest-anynet".into(),
            local_ip: Ipv4Addr::new(127, 0, 0, 1).into(),
            peer_ip: Ipv4Addr::new(127, 0, 0, 2).into(),
            guest_cp: GUEST_CP.parse().unwrap(),
            guest_lu: GUEST_LU.parse().unwrap(),
            guest_lu_types: vec![wire::LuType::LuType62 as i32],
            concentrator_lu: "SNUSNU.SVC".parse().unwrap(),
            url: server.url.clone(),
            bearer: String::new(),
        };
        let mut hub = AutoWsHub::connect(
            &server.url,
            "",
            &[name(GUEST_CP)],
            &[wire::LuReachability {
                lu: Some(name(GUEST_LU)),
                hosting_cp: Some(name(GUEST_CP)),
                supported_types: vec![wire::LuType::LuType62 as i32],
            }],
        )
        .unwrap();
        let deadline = Instant::now() + WAIT;
        while hub.resolve_lu(&name("SNUSNU.SVC")).unwrap().is_none() {
            hub.poll_incoming().unwrap();
            assert!(Instant::now() < deadline, "service routes not received");
            thread::sleep(Duration::from_millis(1));
        }
        let guest_listener = TcpListener::bind("127.0.0.2:0").unwrap();
        let mut listener =
            MptnGatewayPort::bind(config.gateway("127.0.0.1:0".parse().unwrap()).unwrap()).unwrap();
        listener.set_outbound_peer_port(guest_listener.local_addr().unwrap().port());
        let address = listener.listener_address().unwrap();
        Self {
            carrier: Carrier::Explicit(Box::new(MptnSessionCarrier::new(config, listener, hub))),
            server,
            backlog: VecDeque::new(),
            guest_listener,
            address,
        }
    }

    /// The automatic gateway relaying sessions with the concentrator LU
    /// SNUSNU.SVC. `owners` are guest LUs learned behind other gateways.
    fn automatic(owners: &[(&str, &str)]) -> Self {
        let server = FakeConcentrator::start("SOLNET");
        let mut hub = AutoWsHub::connect(
            &server.url,
            "",
            &[name(GUEST_CP)],
            &[wire::LuReachability {
                lu: Some(name(GUEST_LU)),
                hosting_cp: Some(name(GUEST_CP)),
                supported_types: vec![wire::LuType::LuType62 as i32],
            }],
        )
        .unwrap();
        let deadline = Instant::now() + WAIT;
        while hub.resolve_lu(&name("SNUSNU.SVC")).unwrap().is_none() {
            hub.poll_incoming().unwrap();
            assert!(Instant::now() < deadline, "service routes not received");
            thread::sleep(Duration::from_millis(1));
        }
        let config: &'static MptnGatewayConfig = Box::leak(Box::new(MptnGatewayConfig {
            id: AutoCarrier::ID.into(),
            local_ip: Ipv4Addr::new(127, 0, 0, 1).into(),
            peer_ip: Ipv4Addr::new(127, 0, 0, 2).into(),
            local_cp: String::new(),
            peer_cp: String::new(),
            source_lu: String::new(),
            destination_lu: String::new(),
            local_station: String::new(),
            local_node_id: String::new(),
            tg_number: 1,
        }));
        let guest_listener = TcpListener::bind("127.0.0.2:0").unwrap();
        let (mut gateway, address) =
            AutoMptnGateway::bind_for_test(config, guest_listener.local_addr().unwrap().port())
                .unwrap();
        gateway.set_relay_destinations(HashSet::from(["SNUSNU.SVC".to_owned()]));
        let owners = owners
            .iter()
            .map(|(lu, gateway)| {
                let lu = parse_cp(lu).unwrap();
                ((lu.netid, lu.name), (*gateway).to_owned())
            })
            .collect();
        Self {
            carrier: Carrier::Automatic(Box::new(AutoCarrier {
                gateway,
                hub,
                owners,
                offers: Vec::new(),
            })),
            server,
            backlog: VecDeque::new(),
            guest_listener,
            address,
        }
    }

    fn step(&mut self) {
        self.carrier.step().unwrap();
        while let Ok(seen) = self.server.seen.try_recv() {
            if !matches!(seen, Seen::Routes) {
                self.backlog.push_back(seen);
            }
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
            thread::sleep(Duration::from_micros(200));
        }
    }

    fn wait_event(&mut self, circuit: &[u8]) -> SessionEvent {
        let Seen::Event { event, .. } = self.wait_seen(
            "session event",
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

    fn guest_record(&mut self, guest: &mut Guest) -> Vec<u8> {
        let deadline = Instant::now() + WAIT;
        loop {
            if let Some(record) = guest.try_record() {
                return record;
            }
            assert!(Instant::now() < deadline, "guest received no record");
            self.step();
            thread::sleep(Duration::from_micros(200));
        }
    }

    fn wait_eof(&mut self, guest: &mut Guest) {
        let deadline = Instant::now() + WAIT;
        while !guest.eof {
            assert!(guest.try_record().is_none(), "unexpected guest record");
            assert!(Instant::now() < deadline, "guest association not closed");
            self.step();
            thread::sleep(Duration::from_micros(200));
        }
    }

    /// Step the carrier until `done` holds.
    fn wait_until(&mut self, what: &str, done: impl Fn(&Self) -> bool) {
        let deadline = Instant::now() + WAIT;
        while !done(self) {
            assert!(Instant::now() < deadline, "timed out waiting for {what}");
            self.step();
            thread::sleep(Duration::from_micros(200));
        }
    }

    /// Step a while for checks that nothing (more) happens. Never used
    /// before a positive assertion: those wait on their condition.
    fn settle(&mut self) {
        for _ in 0..50 {
            self.step();
            thread::sleep(Duration::from_micros(200));
        }
    }

    /// A guest Connect for `ru`: returns the association, its Connect and
    /// the circuit the router opened, after the concentrator accepted it.
    fn guest_session(
        &mut self,
        ru: &str,
        rsp_ru: &str,
        correlator: u8,
    ) -> (Guest, Connect, Vec<u8>) {
        let mut guest = Guest::connect(self.address);
        let connect = guest_connect(ru, correlator);
        guest.send(&connect.encode().unwrap());
        let Seen::Opened {
            circuit, target_lu, ..
        } = self.wait_seen("guest circuit", |seen| matches!(seen, Seen::Opened { .. }))
        else {
            unreachable!()
        };
        assert_eq!(target_lu.as_deref(), Some("SNUSNU.SVC"));
        assert_eq!(
            self.wait_event(&circuit),
            SessionEvent::BindRequest(hex(&format!("00006b8000{ru}")))
        );
        self.server.event(
            &circuit,
            SessionEvent::BindResult(wire::SessionBindResult {
                accepted: true,
                reduced_unit: hex(&format!("0000eb8000{rsp_ru}")),
            }),
        );
        let response = Connect::decode(&self.guest_record(&mut guest)).unwrap();
        assert_eq!(response.direction, Direction::PositiveResponse);
        assert!(connect.matches_response(&response));
        assert_eq!(
            response.connection_data(),
            &hex(&format!("0000eb8000{rsp_ru}"))[..]
        );
        (guest, connect, circuit)
    }

    /// A concentrator session toward the guest LU: the router connects to
    /// the guest, which accepts the BIND.
    fn concentrator_session(&mut self, circuit: Vec<u8>) -> Guest {
        self.server.send(Command::Open {
            circuit: circuit.clone(),
            target_lu: GUEST_LU.into(),
        });
        let Seen::Decision { accept, .. } = self.wait_seen(
            "open decision",
            |seen| matches!(seen, Seen::Decision { circuit: c, .. } if *c == circuit),
        ) else {
            unreachable!()
        };
        // OpenReady precedes the decision report on the server's socket.
        assert!(accept, "router refused the concentrator session");
        let bind = hex(&format!("00006b8000{CONTROLLER_BIND_RU}"));
        self.server
            .event(&circuit, SessionEvent::BindRequest(bind.clone()));
        self.guest_listener.set_nonblocking(true).unwrap();
        let deadline = Instant::now() + WAIT;
        let stream = loop {
            match self.guest_listener.accept() {
                Ok((stream, _)) => break stream,
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    assert!(Instant::now() < deadline, "router never connected");
                    self.step();
                    thread::sleep(Duration::from_micros(200));
                }
                Err(error) => panic!("accept: {error}"),
            }
        };
        let mut guest = Guest::new(stream);
        let connect = Connect::decode(&self.guest_record(&mut guest)).unwrap();
        assert_eq!(connect.direction, Direction::Request);
        assert_eq!(connect.source.node, ebcdic("SNUSNU.SVC"));
        assert_eq!(connect.destination.node, ebcdic(GUEST_LU));
        assert_eq!(connect.connection_data(), &bind[..]);
        let mut response = connect.clone();
        response.direction = Direction::PositiveResponse;
        response.processing = 0x8a;
        response.options[1].value = hex(&format!("0000eb8000{CONTROLLER_RSP_RU}"));
        guest.send(&response.encode().unwrap());
        assert_eq!(
            self.wait_event(&circuit),
            SessionEvent::BindResult(wire::SessionBindResult {
                accepted: true,
                reduced_unit: hex(&format!("0000eb8000{CONTROLLER_RSP_RU}")),
            })
        );
        guest
    }
}

fn information(expedited: bool, reduced: Vec<u8>) -> SessionEvent {
    SessionEvent::Information(wire::SessionInformation {
        expedited,
        reduced_unit: reduced,
    })
}

#[test]
fn guest_snasvcmg_and_device_sessions_run_concurrently_end_to_end() {
    let mut h = Harness::new();
    let (mut management, _, mgmt_circuit) = h.guest_session(MGMT_BIND_RU, MGMT_RSP_RU, 0x11);
    let (mut device, _, device_circuit) = h.guest_session(DEVICE_BIND_RU, DEVICE_RSP_RU, 0x22);
    assert_ne!(mgmt_circuit, device_circuit);
    assert_eq!(h.carrier.session_count(), 2);

    // IBM i's CNOS is relayed, never answered by the router.
    let cnos = hex(&format!("00010b9020{CNOS_RU}"));
    management.send(&tcp_record(0, &cnos));
    assert_eq!(h.wait_event(&mgmt_circuit), information(false, cnos));
    let reply = hex(&format!("0001039001{CNOS_REPLY_RU}"));
    h.server
        .event(&mgmt_circuit, information(false, reply.clone()));
    assert_eq!(h.guest_record(&mut management), tcp_record(0, &reply));

    // The device session flows independently.
    let data = hex("0001039020000cd8243d416b80000d0101");
    device.send(&tcp_record(0, &data));
    assert_eq!(h.wait_event(&device_circuit), information(false, data));
}

#[test]
fn concentrator_controller_sessions_connect_to_the_guest() {
    let mut h = Harness::new();
    let mut snasvcmg = h.concentrator_session(vec![1; 16]);
    let mut qrmtwsc = h.concentrator_session(vec![2; 16]);
    assert_eq!(h.carrier.session_count(), 2);
    let attach =
        hex("00010b9020110502ff0803d000000430f0f6f6000000001212f5000e12e203200100380404d40730");
    h.server.event(&[2; 16], information(false, attach.clone()));
    let mut expected = attach.clone();
    expected[3] &= !1;
    assert_eq!(h.guest_record(&mut qrmtwsc), tcp_record(0, &expected));
    let reply = hex("0001039001aabb");
    snasvcmg.send(&tcp_record(0, &reply));
    assert_eq!(h.wait_event(&[1; 16]), information(false, reply));
}

#[test]
fn transport_pacing_credits_the_concentrator_and_keeps_the_guest_rh() {
    let mut h = Harness::new();
    let (mut guest, _, circuit) = h.guest_session(DEVICE_BIND_RU, DEVICE_RSP_RU, 0x33);
    // A paced request from the concentrator: PI cleared on TCP62, one
    // credit back to the circuit.
    let paced = hex("0002039120c1c2c3");
    h.server.event(&circuit, information(false, paced));
    assert_eq!(
        h.guest_record(&mut guest),
        tcp_record(0, &hex("0002039020c1c2c3"))
    );
    assert_eq!(
        h.wait_event(&circuit),
        SessionEvent::PacingCredit(wire::SessionPacingCredit {
            normal: 1,
            expedited: 0
        })
    );
    // Credits from the concentrator have nothing to answer on TCP62.
    h.server.event(
        &circuit,
        SessionEvent::PacingCredit(wire::SessionPacingCredit {
            normal: 1,
            expedited: 0,
        }),
    );
    h.settle();
    assert!(guest.try_record().is_none());
    // Guest units reach the concentrator with the RH as sent.
    let unit = hex("0003039020d1d2");
    guest.send(&tcp_record(0, &unit));
    assert_eq!(h.wait_event(&circuit), information(false, unit));
}

#[test]
fn expedited_units_use_tcp_and_udp_compensation() {
    let mut h = Harness::new();
    let (mut guest, connect, circuit) = h.guest_session(DEVICE_BIND_RU, DEVICE_RSP_RU, 0x44);
    let signal = hex("80004b8000c900010001");
    guest.send(&tcp_record(1, &signal));
    assert_eq!(h.wait_event(&circuit), information(true, signal));
    assert_eq!(h.guest_record(&mut guest), [0, 0, 0, 5, 3]);

    let response = hex("8000cb8000");
    h.server
        .event(&circuit, information(true, response.clone()));
    assert_eq!(h.guest_record(&mut guest), tcp_record(1, &response));
    guest.send(&[0, 0, 0, 5, 3]);

    // The same flow over UDP/397 X'83'.
    let udp = UdpSocket::bind("127.0.0.2:0").unwrap();
    let signal = hex("80014b8000c900010001");
    let local = h
        .carrier
        .listener()
        .clone_udp_socket()
        .unwrap()
        .local_addr()
        .unwrap();
    udp.send_to(&oob_request(&connect, 1, &signal), local)
        .unwrap();
    assert_eq!(h.wait_event(&circuit), information(true, signal));
}

#[test]
fn large_units_cross_whole_and_segmented() {
    let mut h = Harness::new();
    let (mut guest, _, circuit) = h.guest_session(DEVICE_BIND_RU, DEVICE_RSP_RU, 0x55);
    let mut unit = hex("000403902000");
    unit.resize(1541, 0x40);
    h.server.event(&circuit, information(false, unit.clone()));
    assert_eq!(h.guest_record(&mut guest), tcp_record(0, &unit));
    // The guest segments one unit over two records.
    let mut from_guest = hex("0005039020");
    from_guest.resize(1541, 0xc1);
    guest.send(&tcp_record(0x20, &from_guest[..800]));
    guest.send(&tcp_record(0, &from_guest[800..]));
    assert_eq!(h.wait_event(&circuit), information(false, from_guest));
}

#[test]
fn unbind_from_either_side_ends_the_association() {
    let mut h = Harness::new();
    let (mut guest, _, circuit) = h.guest_session(MGMT_BIND_RU, MGMT_RSP_RU, 0x66);
    let unbind = hex("00006b80003201000000006018d35b3e4ae184ba930fe2d6d3d5c5e34bd7d9e3c7e4c5e2e3");
    guest.send(&tcp_record(0x10, &unbind));
    assert_eq!(h.wait_event(&circuit), SessionEvent::Unbind(unbind));
    h.server
        .event(&circuit, SessionEvent::Unbind(hex("0000eb800032")));
    h.wait_eof(&mut guest);
    h.server.send(Command::Close(circuit.clone()));
    h.wait_until("sessions closed", |h| h.carrier.session_count() == 0);

    let mut guest = h.concentrator_session(vec![3; 16]);
    let unbind = hex("00026b80003201");
    h.server
        .event(&[3; 16], SessionEvent::Unbind(unbind.clone()));
    assert_eq!(h.guest_record(&mut guest), tcp_record(0x10, &unbind));
    assert_eq!(
        h.wait_event(&[3; 16]),
        SessionEvent::Unbind(hex("0002eb800032"))
    );
    h.wait_eof(&mut guest);
}

#[test]
fn reset_mid_file_aborts_the_association_and_guest_loss_closes_the_circuit() {
    let mut h = Harness::new();
    let (mut device, _, device_circuit) = h.guest_session(DEVICE_BIND_RU, DEVICE_RSP_RU, 0x77);
    let (management, _, mgmt_circuit) = h.guest_session(MGMT_BIND_RU, MGMT_RSP_RU, 0x78);
    let mut unit = hex("000603902000");
    unit.resize(600, 0x40);
    h.server.event(&device_circuit, information(false, unit));
    h.guest_record(&mut device);
    h.server.send(Command::Reset(device_circuit));
    assert_eq!(h.guest_record(&mut device), cleanup_abort().bytes);
    h.wait_eof(&mut device);

    drop(management);
    h.wait_closed(&mgmt_circuit);
    h.wait_until("sessions closed", |h| h.carrier.session_count() == 0);
}

#[test]
fn refused_circuit_answers_the_connect_negatively() {
    let mut h = Harness::new();
    h.server.refuse_opens(true);
    let mut guest = Guest::connect(h.address);
    let connect = guest_connect(DEVICE_BIND_RU, 0x88);
    guest.send(&connect.encode().unwrap());
    let response = Connect::decode(&h.guest_record(&mut guest)).unwrap();
    assert_eq!(response.direction, Direction::NegativeResponse);
    assert!(connect.matches_response(&response));
    assert_eq!(response.connection_data(), &hex("0000ef90000801000031")[..]);
    h.wait_eof(&mut guest);
    h.wait_until("refused session removal", |h| {
        h.carrier.session_count() == 0
    });
}

#[test]
fn automatic_listener_relays_management_and_user_sessions_in_both_directions() {
    let mut h = Harness::automatic(&[]);
    let (mut management, _, mgmt_circuit) = h.guest_session(MGMT_BIND_RU, MGMT_RSP_RU, 0x11);
    let (mut device, _, device_circuit) = h.guest_session(DEVICE_BIND_RU, DEVICE_RSP_RU, 0x22);
    let mut controller = h.concentrator_session(vec![3; 16]);
    assert_ne!(mgmt_circuit, device_circuit);
    assert_eq!(h.carrier.session_count(), 3);
    assert!(h.carrier.automatic().offers.is_empty());

    // SNASVCMG is the concentrator's to answer: CNOS crosses unchanged.
    let cnos = hex(&format!("00010b9020{CNOS_RU}"));
    management.send(&tcp_record(0, &cnos));
    assert_eq!(h.wait_event(&mgmt_circuit), information(false, cnos));
    let reply = hex(&format!("0001039001{CNOS_REPLY_RU}"));
    h.server
        .event(&mgmt_circuit, information(false, reply.clone()));
    assert_eq!(h.guest_record(&mut management), tcp_record(0, &reply));

    let data = hex("0001039020000cd8243d416b80000d0101");
    device.send(&tcp_record(0, &data));
    assert_eq!(h.wait_event(&device_circuit), information(false, data));
    let reply = hex("0001039001aabb");
    controller.send(&tcp_record(0, &reply));
    assert_eq!(h.wait_event(&[3; 16]), information(false, reply));

    // Bound guest sessions prove the guest LU behind this gateway.
    let snapshot = h
        .carrier
        .automatic()
        .gateway
        .take_discovery_snapshot()
        .expect("guest LU discovered");
    assert_eq!(
        snapshot.routes,
        vec![(GUEST_LU.parse().unwrap(), GUEST_CP.parse().unwrap())]
    );

    // Losing the concentrator ends every relayed session.
    h.carrier.automatic().gateway.close_relay_circuits();
    h.wait_until("relayed sessions closed", |h| {
        h.carrier.session_count() == 0
    });
}

#[test]
fn automatic_listener_refuses_a_guest_lu_learned_behind_another_gateway() {
    let mut h = Harness::automatic(&[(GUEST_LU, "other-anynet")]);
    let mut guest = Guest::connect(h.address);
    let connect = guest_connect(MGMT_BIND_RU, 0x44);
    guest.send(&connect.encode().unwrap());
    let response = Connect::decode(&h.guest_record(&mut guest)).unwrap();
    assert_eq!(response.direction, Direction::NegativeResponse);
    assert!(connect.matches_response(&response));
    assert_eq!(response.connection_data(), &hex("0000ef90000806000031")[..]);
    h.wait_eof(&mut guest);
    assert_eq!(h.carrier.session_count(), 0);
    assert!(h
        .backlog
        .iter()
        .all(|seen| !matches!(seen, Seen::Opened { .. })));
}

#[test]
fn automatic_listener_leaves_other_destinations_to_the_local_path() {
    let mut h = Harness::automatic(&[]);
    h.carrier
        .automatic()
        .gateway
        .set_relay_destinations(HashSet::new());
    // A destination the concentrator does not advertise keeps the local
    // TCP62 path, whose management responder answers this V5R4 BIND itself:
    // no circuit opens and nothing is relayed.
    let mut guest = Guest::connect(h.address);
    guest.send(&guest_connect(MGMT_BIND_RU, 0x55).encode().unwrap());
    let response = Connect::decode(&h.guest_record(&mut guest)).unwrap();
    assert_eq!(response.correlator, vec![0x55; 8]);
    assert_eq!(response.direction, Direction::PositiveResponse);
    h.settle();
    assert_eq!(h.carrier.session_count(), 0);
    assert!(h
        .backlog
        .iter()
        .all(|seen| !matches!(seen, Seen::Opened { .. })));
}

/// The router stops with a bound guest session, a bound concentrator
/// session and a guest BIND not yet answered: each guest gets a cleanup
/// UNBIND in a TCP62 Abort (or a negative Connect response), each circuit
/// closes, and new Connects and concentrator opens are refused.
fn shutdown_ends_sessions_and_refuses_new_ones(mut h: Harness) {
    let (mut device, _, device_circuit) = h.guest_session(DEVICE_BIND_RU, DEVICE_RSP_RU, 0x31);
    let mut controller = h.concentrator_session(vec![3; 16]);
    let mut pending = Guest::connect(h.address);
    let pending_connect = guest_connect(MGMT_BIND_RU, 0x32);
    pending.send(&pending_connect.encode().unwrap());
    let Seen::Opened {
        circuit: pending_circuit,
        ..
    } = h.wait_seen("pending circuit", |seen| {
        matches!(seen, Seen::Opened { .. })
    })
    else {
        unreachable!()
    };
    h.wait_event(&pending_circuit);

    h.carrier.begin_shutdown();
    let cleanup = tcp_record(0x10, &[0, 0, 0x6b, 0x80, 0, 0x32, 0x0f]);
    assert_eq!(h.guest_record(&mut device), cleanup);
    h.wait_eof(&mut device);
    assert_eq!(h.guest_record(&mut controller), cleanup);
    h.wait_eof(&mut controller);
    let response = Connect::decode(&h.guest_record(&mut pending)).unwrap();
    assert_eq!(response.direction, Direction::NegativeResponse);
    assert!(pending_connect.matches_response(&response));
    assert_eq!(response.connection_data(), &hex("0000ef90000801000031")[..]);
    h.wait_eof(&mut pending);
    for circuit in [device_circuit, vec![3; 16], pending_circuit] {
        h.wait_closed(&circuit);
    }
    h.wait_until("shutdown quiesced", |h| h.carrier.shutdown_quiesced());
    assert_eq!(h.carrier.session_count(), 0);

    // A new Connect, user or SNASVCMG, gets -RSP(BIND) X'08010000'.
    for (ru, correlator) in [(DEVICE_BIND_RU, 0x33), (MGMT_BIND_RU, 0x34)] {
        let mut late = Guest::connect(h.address);
        let connect = guest_connect(ru, correlator);
        late.send(&connect.encode().unwrap());
        let response = Connect::decode(&h.guest_record(&mut late)).unwrap();
        assert_eq!(response.direction, Direction::NegativeResponse);
        assert!(connect.matches_response(&response));
        assert_eq!(response.connection_data(), &hex("0000ef90000801000031")[..]);
        h.wait_eof(&mut late);
    }
    // A concentrator session toward the guest is refused.
    h.server.send(Command::Open {
        circuit: vec![4; 16],
        target_lu: GUEST_LU.into(),
    });
    let Seen::Decision { accept, .. } = h.wait_seen(
        "open decision",
        |seen| matches!(seen, Seen::Decision { circuit, .. } if *circuit == [4; 16]),
    ) else {
        unreachable!()
    };
    assert!(!accept, "concentrator session accepted while stopping");
    h.settle();
    assert_eq!(h.carrier.session_count(), 0);
    assert!(h
        .backlog
        .iter()
        .all(|seen| !matches!(seen, Seen::Opened { .. })));
}

#[test]
fn explicit_carrier_shutdown_ends_sessions_and_refuses_new_ones() {
    shutdown_ends_sessions_and_refuses_new_ones(Harness::new());
}

#[test]
fn automatic_listener_shutdown_ends_sessions_and_refuses_new_ones() {
    shutdown_ends_sessions_and_refuses_new_ones(Harness::automatic(&[]));
}

#[test]
fn explicit_carrier_drain_finishes_within_the_orderly_bound() {
    let mut h = Harness::new();
    let (mut device, _, device_circuit) = h.guest_session(DEVICE_BIND_RU, DEVICE_RSP_RU, 0x41);
    let Carrier::Explicit(carrier) = &mut h.carrier else {
        unreachable!()
    };
    let started = Instant::now();
    carrier.drain().unwrap();
    assert!(started.elapsed() < crate::shutdown::ORDERLY);
    let deadline = Instant::now() + WAIT;
    let record = loop {
        if let Some(record) = device.try_record() {
            break record;
        }
        assert!(Instant::now() < deadline, "guest received no record");
        thread::sleep(Duration::from_millis(1));
    };
    assert_eq!(record, tcp_record(0x10, &[0, 0, 0x6b, 0x80, 0, 0x32, 0x0f]));
    while !device.eof {
        assert!(device.try_record().is_none());
        assert!(Instant::now() < deadline, "guest association not closed");
        thread::sleep(Duration::from_millis(1));
    }
    let deadline = Instant::now() + WAIT;
    let closed = loop {
        match h.server.seen.try_recv() {
            Ok(Seen::Closed { circuit, .. }) if circuit == device_circuit => break true,
            Ok(_) => {}
            Err(_) => {
                assert!(Instant::now() < deadline, "circuit not closed");
                thread::sleep(Duration::from_millis(1));
            }
        }
    };
    assert!(closed);
}
