//! LLC session carrier tests: a scripted IBM i guest on a fake LLC link and
//! the fake concentrator playing the Go printer service.

use std::collections::{HashMap, VecDeque};

use router_core::{
    xid3::{ExchangeState, Role},
    xid3_local::LocalLlcProfile,
};
use transport_ws::wire::{self, session_event::Event as SessionEvent};

use super::*;
use crate::test_concentrator::{name, Command, FakeConcentrator, Seen, WAIT};

const GUEST_CP: &str = "SOLNET.PRTGUEST";
const GUEST_LU: &str = "SOLNET.S1054504";

/// The IBM i side of the LLC link.
#[derive(Default)]
pub(crate) struct FakeGuest {
    inbox: VecDeque<Event>,
    type1_out: Vec<Vec<u8>>,
    btus_out: Vec<Vec<u8>>,
    connected: bool,
    connect_allowed: bool,
    connect_requested: bool,
    /// SABMEs the router asked the link to send.
    sabme_requests: usize,
    /// The guest does not answer the router's SABME with UA (yet).
    ua_withheld: bool,
}

impl LlcLink for FakeGuest {
    fn poll(&mut self, _can_accept: bool) -> io::Result<Option<Vec<Event>>> {
        if self.connect_requested && self.connect_allowed && !self.connected && !self.ua_withheld {
            self.connect_requested = false;
            self.connected = true;
            return Ok(Some(vec![Event::Connected]));
        }
        Ok(self.inbox.pop_front().map(|event| vec![event]))
    }
    fn tick(&mut self) -> io::Result<Vec<Event>> {
        Ok(Vec::new())
    }
    fn send_type1(&mut self, pdu: &[u8]) -> io::Result<()> {
        self.type1_out.push(pdu.to_vec());
        Ok(())
    }
    fn queue_information(&mut self, information: Vec<u8>) -> io::Result<bool> {
        assert!(information.len() <= MAX_BTU, "BTU above the link maximum");
        self.btus_out.push(information);
        Ok(true)
    }
    fn queued_information(&self) -> usize {
        0
    }
    fn state(&self) -> State {
        if self.connected {
            State::Connected
        } else {
            State::Disconnected
        }
    }
    fn set_connect_allowed(&mut self, allowed: bool) -> io::Result<()> {
        self.connect_allowed = allowed;
        Ok(())
    }
    fn begin_connect_after(&mut self, _delay: Duration) {
        self.connect_requested = true;
        self.sabme_requests += 1;
    }
    fn disconnect(&mut self) -> io::Result<()> {
        self.connected = false;
        Ok(())
    }
}

pub(crate) fn unhex(value: &str) -> Vec<u8> {
    hex(value)
}

fn guest_xid3() -> Vec<u8> {
    let mut xid = LocalLlcProfile {
        cp_name: GUEST_CP.into(),
        station_name: "SVC".into(),
        node_id: [0x00, 0x0a, 0xbc, 0xde],
        tg_number: 1,
        max_receive_btu: 1496,
        max_iframes_before_ack: 7,
        role: Role::Primary,
    }
    .build()
    .unwrap();
    xid.set_exchange_state(ExchangeState::NegotiationProceeding);
    xid.encode().unwrap()
}

struct Harness {
    carrier: LlcSessionCarrier<FakeGuest>,
    server: FakeConcentrator,
    backlog: VecDeque<Seen>,
    reassembly: Reassembler,
    delivered: VecDeque<Vec<u8>>,
    presented: QualifiedName,
}

impl Harness {
    fn new() -> Self {
        Self::with_delay(None)
    }

    fn with_delay(debug_delay: Option<(String, Duration)>) -> Self {
        let mut harness = Self::build(debug_delay, None, "SNUSNU.SVC");
        harness.bring_up();
        harness
    }

    /// A linked carrier whose association presents `cp`, not SNUSNU.SVC:
    /// a guest that dialled the managed MAC of another router's CP.
    fn presenting(cp: &str) -> Self {
        let mut harness = Self::build(None, None, cp);
        harness.bring_up();
        harness
    }

    /// A carrier that dials the guest from the presented CP's MAC.
    fn dialling() -> Self {
        let local = crate::llc_target_identity::LlcTargetIdentity::new(
            Some(&"SNUSNU.SVC".parse().unwrap()),
            "printer-v5-llc",
        )
        .unwrap()
        .xid()
        .unwrap();
        Self::build(None, Some(local), "SNUSNU.SVC")
    }

    fn build(debug_delay: Option<(String, Duration)>, dial: Option<Xid3>, presented: &str) -> Self {
        let server = FakeConcentrator::start("SOLNET");
        let guest_lu: QualifiedName = GUEST_LU.parse().unwrap();
        let config = LlcSessionConfig {
            id: "printer-v5-llc".into(),
            interface: "test0".into(),
            guest_mac: [2, 4, 0xac, 5, 0x45, 4],
            proxy_mac: Some([2, 0x53, 0x4e, 0xff, 0xff, 0xff]),
            guest_cp: GUEST_CP.parse().unwrap(),
            guest_lus: vec![(guest_lu, vec![wire::LuType::LuType62 as i32])],
            presented_cp: presented.parse().unwrap(),
            default_target_lu: Some(presented.parse().unwrap()),
            url: server.url.clone(),
            bearer: String::new(),
            debug_delay,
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
        let carrier = match dial {
            Some(local) => {
                LlcSessionCarrier::new_dialling(config, FakeGuest::default(), hub, local).unwrap()
            }
            None => LlcSessionCarrier::new(config, FakeGuest::default(), hub).unwrap(),
        };
        Self {
            carrier,
            server,
            backlog: VecDeque::new(),
            reassembly: Reassembler::default(),
            delivered: VecDeque::new(),
            presented: presented.parse().unwrap(),
        }
    }

    fn step(&mut self) {
        self.carrier.step().unwrap();
        while let Ok(seen) = self.server.seen.try_recv() {
            if !matches!(seen, Seen::Routes) {
                self.backlog.push_back(seen);
            }
        }
        let btus: Vec<Vec<u8>> = self.carrier.link_mut().btus_out.drain(..).collect();
        for btu in btus {
            if let Some(whole) = self.reassembly.feed(&btu).unwrap() {
                self.delivered.push_back(whole);
            }
        }
    }

    fn bring_up(&mut self) {
        // IBM i's null XID, then its XID3; the router answers both.
        self.type1(vec![4, 4, 0xbf]);
        let mut xid = vec![4, 4, 0xbf];
        xid.extend_from_slice(&guest_xid3());
        self.type1(xid);
        for _ in 0..100 {
            self.step();
        }
        let sent = &self.carrier.link_mut().type1_out;
        assert_eq!(sent.len(), 2);
        assert_eq!(sent[0][..3], [4, 5, 0xbf]);
        let xid = Xid3::decode(&sent[0][3..]).unwrap();
        assert_eq!(xid.cp_name().unwrap(), self.presented.to_string());
        if self.presented.to_string() == NETWORK_NODE_SERVER {
            let mut network_node = unhex(PRINTER_XID3);
            network_node[9] |= 0x70;
            assert_eq!(sent[0][3..], network_node);
        } else {
            // Any other CP is presented as an end node.
            assert!(!xid.network_node());
        }
        assert!(self.carrier.link_mut().connected, "LLC2 contact after XID3");
    }

    fn type1(&mut self, pdu: Vec<u8>) {
        self.carrier.link_mut().inbox.push_back(Event::Type1(pdu));
    }

    fn guest_sends(&mut self, piu: Vec<u8>) {
        for btu in segment(piu, MAX_BTU) {
            self.carrier
                .link_mut()
                .inbox
                .push_back(Event::Information(btu));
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

    fn wait_delivered(&mut self) -> Vec<u8> {
        self.wait_delivered_for("a guest PIU")
    }

    fn wait_delivered_for(&mut self, what: &str) -> Vec<u8> {
        let deadline = Instant::now() + WAIT;
        loop {
            if let Some(piu) = self.delivered.pop_front() {
                return piu;
            }
            assert!(
                Instant::now() < deadline,
                "guest received nothing for {what}"
            );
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

    /// Open a concentrator session toward the guest LU and return its circuit.
    fn concentrator_open(&mut self, circuit: Vec<u8>) -> Vec<u8> {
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
        // OpenReady precedes the decision report on the server's socket, so
        // later events reach the router after it.
        assert!(accept, "router refused the concentrator session");
        circuit
    }
}

fn reduced_of(piu: &[u8]) -> Vec<u8> {
    let mut reduced = piu[4..6].to_vec();
    reduced.extend_from_slice(&piu[6..]);
    reduced
}

/// The event the router must produce for a guest unit, as the Go service
/// expects it (docs/websocket-protocol.md).
fn expected_event(piu: &[u8]) -> SessionEvent {
    let reduced = reduced_of(piu);
    if router_core::session_pacing::isolated_pacing(&reduced).is_some() {
        return SessionEvent::PacingCredit(wire::SessionPacingCredit {
            normal: 1,
            expedited: 0,
        });
    }
    match classify(&reduced) {
        UnitKind::BindRequest => SessionEvent::BindRequest(reduced),
        UnitKind::BindResponse { positive } => SessionEvent::BindResult(wire::SessionBindResult {
            accepted: positive,
            reduced_unit: reduced,
        }),
        UnitKind::UnbindRequest | UnitKind::UnbindResponse => SessionEvent::Unbind(reduced),
        UnitKind::Other => SessionEvent::Information(wire::SessionInformation {
            expedited: piu[0] & 1 != 0,
            reduced_unit: reduced,
        }),
    }
}

/// The key a router-sent PIU belongs to, as the guest's sends carry it.
fn guest_key(piu: &[u8], from_guest: bool) -> Fid2Key {
    if from_guest {
        Fid2Key::of(piu)
    } else {
        Fid2Key {
            odai: piu[0] & 2 != 0,
            daf: piu[3],
            oaf: piu[2],
        }
    }
}

fn mask_ipr_flow(piu: &[u8]) -> Vec<u8> {
    let mut piu = piu.to_vec();
    if piu.len() == 9 && piu[6..] == [0x83, 0x01, 0x00] {
        piu[0] &= !1;
    }
    piu
}

/// Replay a V5R4 LLC capture from the Go rws testdata: every host PIU is
/// sent by the guest and must reach the concentrator as the exact session
/// event on the right circuit; every controller PIU is sent by the fake
/// concentrator on its session circuit and must reach the guest byte for
/// byte, including the LFSIDs of the controller's own sessions.
fn replay(capture: &str) {
    let mut h = Harness::new();
    let mut circuits: HashMap<Fid2Key, Vec<u8>> = HashMap::new();
    let mut next = 0x5000u32;
    let mut units = 0;
    for line in capture.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        let (from_guest, piu) = match fields.first() {
            Some(&"H") => (true, unhex(fields[2])),
            Some(&"C") => (false, unhex(fields[1])),
            _ => continue,
        };
        units += 1;
        let key = guest_key(&piu, from_guest);
        let expected = expected_event(&piu);
        let unbind_response = classify(&reduced_of(&piu)) == UnitKind::UnbindResponse;
        if from_guest {
            h.guest_sends(piu.clone());
            if matches!(expected, SessionEvent::BindRequest(_)) {
                let Seen::Opened {
                    circuit,
                    accepted,
                    target_lu,
                } = h.wait_seen("open", |seen| matches!(seen, Seen::Opened { .. }))
                else {
                    unreachable!()
                };
                assert!(accepted);
                assert_eq!(target_lu.as_deref(), Some("SNUSNU.SVC"));
                circuits.insert(key, circuit);
            }
            let circuit = circuits
                .get(&key)
                .unwrap_or_else(|| panic!("host unit outside a session: {line}"))
                .clone();
            let event = h.wait_event(&circuit);
            assert_eq!(event, expected, "host unit {line}");
        } else {
            let circuit = match circuits.get(&key) {
                Some(circuit) if !matches!(expected, SessionEvent::BindRequest(_)) => {
                    circuit.clone()
                }
                _ => {
                    assert!(matches!(expected, SessionEvent::BindRequest(_)), "{line}");
                    next += 1;
                    let mut id = vec![0xa0; 16];
                    id[12..].copy_from_slice(&next.to_be_bytes());
                    let circuit = h.concentrator_open(id);
                    circuits.insert(key, circuit.clone());
                    circuit
                }
            };
            h.server.event(&circuit, expected);
            let got = h.wait_delivered_for(line);
            assert_eq!(
                mask_ipr_flow(&got),
                mask_ipr_flow(&piu),
                "controller unit {line}"
            );
        }
        if unbind_response {
            // The exchange is complete: the Go service closes the circuit.
            let circuit = circuits.remove(&key).unwrap();
            let open = h.carrier.session_count();
            h.server.send(Command::Close(circuit));
            h.wait_until("circuit close", |h| h.carrier.session_count() < open);
        }
    }
    assert!(units > 20);
    h.settle();
    assert!(
        h.delivered.is_empty(),
        "unexpected guest PIUs: {:?}",
        h.delivered
    );
}

const CAPTURES: [(&str, &str); 5] = [
    (
        "minimal",
        include_str!("../../../../sna/services/printer/rws/testdata/v5r4_llc_minimal.txt"),
    ),
    (
        "three_files",
        include_str!("../../../../sna/services/printer/rws/testdata/v5r4_llc_three_files.txt"),
    ),
    (
        "ipr",
        include_str!("../../../../sna/services/printer/rws/testdata/v5r4_llc_ipr.txt"),
    ),
    (
        "endmod",
        include_str!("../../../../sna/services/printer/rws/testdata/v5r4_llc_endmod.txt"),
    ),
    (
        "vary_off",
        include_str!("../../../../sna/services/printer/rws/testdata/v5r4_llc_vary_off.txt"),
    ),
];

#[test]
fn replays_v5r4_minimal_capture() {
    replay(CAPTURES[0].1);
}

#[test]
fn replays_v5r4_three_files_capture() {
    replay(CAPTURES[1].1);
}

#[test]
fn replays_v5r4_ipr_capture() {
    replay(CAPTURES[2].1);
}

#[test]
fn replays_v5r4_endmod_capture() {
    replay(CAPTURES[3].1);
}

#[test]
fn replays_v5r4_vary_off_capture() {
    replay(CAPTURES[4].1);
}

#[test]
fn presents_the_captured_5494_xid3_as_a_network_node() {
    // SNUSNU.SVC adds the network node, CP services and CP-CP session bits
    // (byte 9 X'70') to the captured 5494 XID3, so that an end node may
    // take it as its network node server.
    let xid = controller_xid3(&"SNUSNU.SVC".parse().unwrap()).unwrap();
    let mut captured = unhex(PRINTER_XID3);
    captured[9] |= 0x70;
    assert_eq!(xid.encode().unwrap(), captured);
    assert_eq!(xid.cp_name().unwrap(), "SNUSNU.SVC");
    assert!(xid.network_node());
    let other = controller_xid3(&"SNUSNU.OTHER".parse().unwrap()).unwrap();
    assert!(!other.network_node());
    let dialled = crate::llc_target_identity::LlcTargetIdentity::new(
        Some(&"SNUSNU.SVC".parse().unwrap()),
        "printer-v5-llc",
    )
    .unwrap()
    .xid()
    .unwrap();
    assert!(dialled.network_node());
}

#[test]
fn segments_and_reassembles_1545_byte_pius() {
    let mut piu = vec![0x2c, 0, 1, 2, 0, 9, 0x03, 0x90, 0x20];
    piu.extend((0..1536).map(|i| i as u8));
    let segments = segment(piu.clone(), MAX_BTU);
    assert_eq!(segments.len(), 2);
    assert_eq!(segments[0].len(), MAX_BTU);
    assert_eq!(segments[0][0], 0x28);
    assert_eq!(segments[1][0], 0x24);
    assert_eq!(segments[1][4..6], [0, 9]);
    let mut reassembly = Reassembler::default();
    assert_eq!(reassembly.feed(&segments[0]).unwrap(), None);
    assert_eq!(reassembly.feed(&segments[1]).unwrap(), Some(piu));
}

// The V5R4 SNASVCMG BIND from the guest (rws minimal capture, first line).
const HOST_SNASVCMG_BIND: &str = "2d00010200006b800031001307b0b05133078786868707060200000000000000944340000fe2d6d3d5c5e34be2f1f0f5f4f5f0f431000902e2d5c1e2e5c3d4c709030147adc3084580001004e2d6d3d5c5e34be2f1f0f5f4f5f0f40a1300b047adc308458000000ae2d5e4e2d5e44be2e5c36018d35b3e4ae184ba930fe2d6d3d5c5e34bd7d9e3c7e4c5e2e32c0a04087bc3d6d5d5c5c3e3";
const CONTROLLER_RESPONSE: &str = "2d0002010000eb800031001307b0b0513307018686810706020000000000000000234000001a000902e2d5c1e2e5c3d4c70203020b05e2d5e4e2d5e44be2e5c300006018d35b3e4ae184ba930fe2d6d3d5c5e34bd7d9e3c7e4c5e2e3";

/// Bind a guest session on `daf`/`oaf` and return its circuit.
fn guest_session(h: &mut Harness, daf: u8, response_adaptive: bool) -> Vec<u8> {
    let mut bind = unhex(HOST_SNASVCMG_BIND);
    bind[2] = daf;
    h.guest_sends(bind.clone());
    let Seen::Opened { circuit, .. } = h.wait_seen("open", |s| matches!(s, Seen::Opened { .. }))
    else {
        unreachable!()
    };
    assert_eq!(
        h.wait_event(&circuit),
        SessionEvent::BindRequest(reduced_of(&bind))
    );
    let mut response = reduced_of(&unhex(CONTROLLER_RESPONSE));
    if response_adaptive {
        response[5 + 9] |= 0x80;
    }
    h.server.event(
        &circuit,
        SessionEvent::BindResult(wire::SessionBindResult {
            accepted: true,
            reduced_unit: response,
        }),
    );
    let delivered = h.wait_delivered();
    assert_eq!(delivered[2..4], [2, daf]);
    circuit
}

fn information(reduced: Vec<u8>) -> SessionEvent {
    SessionEvent::Information(wire::SessionInformation {
        expedited: false,
        reduced_unit: reduced,
    })
}

#[test]
fn fixed_pacing_both_ways_keeps_the_pacing_indicator() {
    let mut h = Harness::new();
    let circuit = guest_session(&mut h, 1, false);
    // Guest request with PI: delivered with PI; the concentrator's credit
    // becomes one IPR, as does a second credit with nothing owed (the
    // native 5494 sends such an IPR after CNOS).
    h.guest_sends(unhex("2c00010200070391200042"));
    assert_eq!(h.wait_event(&circuit), information(unhex("00070391200042")));
    let credit = SessionEvent::PacingCredit(wire::SessionPacingCredit {
        normal: 1,
        expedited: 0,
    });
    h.server.event(&circuit, credit.clone());
    assert_eq!(h.wait_delivered(), unhex("2c0002010000830100"));
    h.server.event(&circuit, credit.clone());
    assert_eq!(h.wait_delivered(), unhex("2c0002010000830100"));
    // Concentrator request with PI keeps it; the guest's IPR is a credit and
    // its piggybacked pacing response stays in the RH.
    h.server.event(&circuit, information(unhex("000803912043")));
    assert_eq!(h.wait_delivered(), unhex("2c000201000803912043"));
    h.guest_sends(unhex("2c0001020000830100"));
    assert_eq!(h.wait_event(&circuit), credit);
    h.guest_sends(unhex("2c0001020008838100"));
    assert_eq!(h.wait_event(&circuit), information(unhex("0008838100")));
}

#[test]
fn adaptive_pacing_translates_ipms() {
    let mut h = Harness::new();
    let circuit = guest_session(&mut h, 1, true);
    h.guest_sends(unhex("2c00010200070391200042"));
    h.wait_event(&circuit);
    h.server.event(
        &circuit,
        SessionEvent::PacingCredit(wire::SessionPacingCredit {
            normal: 1,
            expedited: 0,
        }),
    );
    // Solicited IPM with the negotiated window (the response's primary
    // send window, 1).
    assert_eq!(h.wait_delivered(), unhex("2c0002010000830100000001"));
    // The guest's solicited IPM is one credit; an unsolicited reset is
    // acknowledged on the spot and never reaches the concentrator.
    h.guest_sends(unhex("2d0001020000830100000007"));
    assert!(matches!(
        h.wait_event(&circuit),
        SessionEvent::PacingCredit(_)
    ));
    h.guest_sends(unhex("2d0001020000830100400000"));
    assert_eq!(h.wait_delivered(), unhex("2d0002010000830100800000"));
    h.settle();
    assert!(!h.backlog.iter().any(|s| matches!(s, Seen::Event { .. })));
}

#[test]
fn large_units_are_segmented_both_ways() {
    let mut h = Harness::new();
    let circuit = guest_session(&mut h, 1, false);
    // A 1545-byte PIU from the guest arrives as one 1541-byte unit.
    let mut piu = unhex("2c0001020009039020");
    piu.extend((0..1536).map(|i| (i % 251) as u8));
    h.guest_sends(piu.clone());
    assert_eq!(h.wait_event(&circuit), information(reduced_of(&piu)));
    // And back: the router segments it to the 1496-byte BTU.
    let mut back = unhex("0009039020");
    back.extend((0..1536).map(|i| (i % 13) as u8));
    h.server.event(&circuit, information(back.clone()));
    let got = h.wait_delivered();
    assert_eq!(got.len(), 1545);
    assert_eq!(reduced_of(&got), back);
}

#[test]
fn concentrator_sessions_get_5494_lfsids_and_two_run_concurrently() {
    let mut h = Harness::new();
    let host = guest_session(&mut h, 1, false);
    // The controller's SNASVCMG and QRMTWSC sessions, both open at once.
    let snasvcmg = h.concentrator_open(vec![0xb1; 16]);
    let qrmtwsc = h.concentrator_open(vec![0xb2; 16]);
    let bind = |mode: &str| {
        let capture = if mode == "SNASVCMG" {
            "2f00000200006b800031001307b0b0d0b3000086868000060200000000000000002300000ae2d5e4e2d5e44be2e5c317000902e2d5c1e2e5c3d4c70b04e2d5e4e2d5e44be2e5c3000fe2d6d3d5c5e34be2f1f0f5f4f5f0f460131f5ceb9c1a3f94480ae2d5e4e2d5e44be2e5c3"
        } else {
            "2f00010200006b800031001307b0b0d0b3000086868000060200000000000000002300000ae2d5e4e2d5e44be2e5c316000802d8d9d4e3e6e2c30b04e2d5e4e2d5e44be2e5c3000fe2d6d3d5c5e34be2f1f0f5f4f5f0f46013cc45d1d17eb3a1b80ae2d5e4e2d5e44be2e5c3"
        };
        unhex(capture)
    };
    h.server.event(
        &qrmtwsc,
        SessionEvent::BindRequest(reduced_of(&bind("QRMTWSC"))),
    );
    assert_eq!(h.wait_delivered(), bind("QRMTWSC"));
    h.server.event(
        &snasvcmg,
        SessionEvent::BindRequest(reduced_of(&bind("SNASVCMG"))),
    );
    assert_eq!(h.wait_delivered(), bind("SNASVCMG"));
    // Responses on both, then interleaved data: each reaches its circuit.
    h.guest_sends(unhex("2f0002000000eb800031001307b0b050b300078686870006020000000000000090234000001c000902e2d5c1e2e5c3d4c71005e2d6d3d5c5e34be2f1f0f5f4f5f0f4000060131f5ceb9c1a3f94480ae2d5e4e2d5e44be2e5c3"));
    h.guest_sends(unhex("2f0002010000eb800031001307b0b050b300078686870006020000000000000090234000001b000802d8d9d4e3e6e2c31005e2d6d3d5c5e34be2f1f0f5f4f5f0f400006013cc45d1d17eb3a1b80ae2d5e4e2d5e44be2e5c3"));
    assert!(matches!(h.wait_event(&snasvcmg), SessionEvent::BindResult(r) if r.accepted));
    assert!(matches!(h.wait_event(&qrmtwsc), SessionEvent::BindResult(r) if r.accepted));
    h.guest_sends(unhex("2e00020100010290000052"));
    h.guest_sends(unhex("2e00020000010290000053"));
    h.guest_sends(unhex("2c00010200010290000054"));
    assert_eq!(h.wait_event(&qrmtwsc), information(unhex("00010290000052")));
    assert_eq!(
        h.wait_event(&snasvcmg),
        information(unhex("00010290000053"))
    );
    assert_eq!(h.wait_event(&host), information(unhex("00010290000054")));
    h.server
        .event(&qrmtwsc, information(unhex("00020290000061")));
    h.server
        .event(&snasvcmg, information(unhex("00020290000062")));
    let mut got = vec![h.wait_delivered(), h.wait_delivered()];
    got.sort();
    assert_eq!(
        got,
        vec![
            unhex("2e00000200020290000062"),
            unhex("2e00010200020290000061")
        ]
    );
}

#[test]
fn relayed_binds_offer_at_most_1536_byte_rus_both_ways() {
    // A guest BIND offering 32 KiB RUs (X'8C') one way and none coded the
    // other reaches the concentrator lowered to X'C7'; a smaller offer
    // (X'86') is kept. The concentrator's BIND toward the guest likewise.
    let mut h = Harness::new();
    let mut bind = unhex(HOST_SNASVCMG_BIND);
    bind[9 + 10] = 0x8c;
    bind[9 + 11] = 0x07;
    h.guest_sends(bind.clone());
    let Seen::Opened { circuit, .. } = h.wait_seen("open", |s| matches!(s, Seen::Opened { .. }))
    else {
        unreachable!()
    };
    let mut clamped = reduced_of(&bind);
    clamped[5 + 10] = 0xc7;
    clamped[5 + 11] = 0xc7;
    assert_eq!(h.wait_event(&circuit), SessionEvent::BindRequest(clamped));

    let qrmtwsc = h.concentrator_open(vec![0xb2; 16]);
    let mut outbound = unhex("2f00010200006b800031001307b0b0d0b3000086868000060200000000000000002300000ae2d5e4e2d5e44be2e5c316000802d8d9d4e3e6e2c30b04e2d5e4e2d5e44be2e5c3000fe2d6d3d5c5e34be2f1f0f5f4f5f0f46013cc45d1d17eb3a1b80ae2d5e4e2d5e44be2e5c3");
    outbound[9 + 10] = 0x8c;
    h.server
        .event(&qrmtwsc, SessionEvent::BindRequest(reduced_of(&outbound)));
    let delivered = h.wait_delivered();
    assert_eq!(delivered[9 + 10..9 + 12], [0xc7, 0x86]);
    assert_eq!(delivered[9 + 12..], outbound[9 + 12..]);
}

#[test]
fn reset_mid_file_cleans_up_the_guest_session_and_frees_its_addresses() {
    let mut h = Harness::new();
    let circuit = guest_session(&mut h, 1, false);
    h.guest_sends(unhex("2c00010200010290000052"));
    h.wait_event(&circuit);
    h.server.send(Command::Reset(circuit));
    assert_eq!(h.wait_delivered(), unhex("2d00020100006b8000320f"));
    // A unit before the cleanup response is not relayed; the response frees
    // the addresses for the guest's next BIND.
    h.guest_sends(unhex("2c00010200020290000053"));
    h.guest_sends(unhex("2d0001020000eb800032"));
    h.wait_until("session cleanup", |h| h.carrier.session_count() == 0);
    h.settle();
    assert!(!h.backlog.iter().any(|s| matches!(s, Seen::Event { .. })));
    let again = guest_session(&mut h, 1, false);
    assert!(!again.is_empty());
}

#[test]
fn lost_cp_cp_session_gets_a_recoverable_outage_unbind() {
    let mut h = Harness::new();
    assert!(!h.carrier.mux().cp_cp_rebind());
    // The guest's CPSVCMG BIND: the SNASVCMG BIND with its mode renamed.
    let bind =
        unhex(&HOST_SNASVCMG_BIND.replace("31000902e2d5c1e2e5c3d4c7", "30000802c3d7e2e5c3d4c7"));
    h.guest_sends(bind.clone());
    let Seen::Opened { circuit, .. } = h.wait_seen("open", |s| matches!(s, Seen::Opened { .. }))
    else {
        unreachable!()
    };
    assert_eq!(
        h.wait_event(&circuit),
        SessionEvent::BindRequest(reduced_of(&bind))
    );
    h.server.event(
        &circuit,
        SessionEvent::BindResult(wire::SessionBindResult {
            accepted: true,
            reduced_unit: reduced_of(&unhex(CONTROLLER_RESPONSE)),
        }),
    );
    h.wait_delivered();
    // The circuit is lost with the link up: UNBIND X'FE', sense X'80020000'
    // (link failure), which the guest CP treats as recoverable. The BIND
    // was extended, so the UNBIND carries its FQPCID (X'60') and Extended
    // Sense Data (X'35') naming the presented CP.
    h.server.send(Command::Reset(circuit));
    assert_eq!(
        h.wait_delivered(),
        unhex(concat!(
            "2d00020100006b800032fe80020000",
            "6018d35b3e4ae184ba930fe2d6d3d5c5e34bd7d9e3c7e4c5e2e3",
            "3512800200000c000ae2d5e4e2d5e44be2e5c300"
        ))
    );
    h.guest_sends(unhex("2d0001020000eb800032"));
    h.wait_until("session cleanup", |h| h.carrier.session_count() == 0);
    // The guest would wait for its retry timer: SVC is asked to bind
    // first, until the guest binds its CPSVCMG session again.
    assert!(h.carrier.mux().cp_cp_rebind());
    h.guest_sends(bind.clone());
    h.wait_seen("open", |s| matches!(s, Seen::Opened { .. }));
    assert!(!h.carrier.mux().cp_cp_rebind());
}

/// The concentrator process ends without a WebSocket close while the
/// guest's CP-CP session rides it. The session's circuit is lost with the
/// connection: the guest gets the recoverable outage UNBIND, and the
/// association survives (closing a circuit of a lost connection is local),
/// so the LLC link stays up for the next connection.
#[test]
fn concentrator_reset_ends_the_cp_cp_session_and_keeps_the_link() {
    let mut h = Harness::new();
    let bind =
        unhex(&HOST_SNASVCMG_BIND.replace("31000902e2d5c1e2e5c3d4c7", "30000802c3d7e2e5c3d4c7"));
    h.guest_sends(bind.clone());
    let Seen::Opened { circuit, .. } = h.wait_seen("open", |s| matches!(s, Seen::Opened { .. }))
    else {
        unreachable!()
    };
    assert_eq!(
        h.wait_event(&circuit),
        SessionEvent::BindRequest(reduced_of(&bind))
    );
    h.server.event(
        &circuit,
        SessionEvent::BindResult(wire::SessionBindResult {
            accepted: true,
            reduced_unit: reduced_of(&unhex(CONTROLLER_RESPONSE)),
        }),
    );
    h.wait_delivered();

    h.server.send(Command::Drop);
    let deadline = Instant::now() + WAIT;
    let unbind = loop {
        assert!(
            Instant::now() < deadline,
            "no UNBIND after the connection reset"
        );
        // The mux alone: the carrier's own poll of the hub fails as the
        // attachment loop's does, which then handles the connection loss.
        h.carrier
            .step_mux()
            .expect("the association survives the reset");
        let btus: Vec<Vec<u8>> = h.carrier.link_mut().btus_out.drain(..).collect();
        if let Some(whole) = btus.iter().find_map(|btu| h.reassembly.feed(btu).unwrap()) {
            break whole;
        }
        thread::sleep(Duration::from_millis(1));
    };
    assert_eq!(
        unbind,
        unhex(concat!(
            "2d00020100006b800032fe80020000",
            "6018d35b3e4ae184ba930fe2d6d3d5c5e34bd7d9e3c7e4c5e2e3",
            "3512800200000c000ae2d5e4e2d5e44be2e5c300"
        ))
    );
    assert!(h.carrier.hub.connection_lost());
    assert!(h.carrier.link_mut().connected);
}

#[test]
fn unbind_exchange_from_either_side_ends_the_session_without_cleanup() {
    let mut h = Harness::new();
    let circuit = guest_session(&mut h, 1, false);
    // Guest UNBIND, concentrator response, circuit closed by the service.
    h.guest_sends(unhex("2d00010200006b80003201"));
    assert_eq!(
        h.wait_event(&circuit),
        SessionEvent::Unbind(unhex("00006b80003201"))
    );
    h.server
        .event(&circuit, SessionEvent::Unbind(unhex("0000eb800032")));
    assert_eq!(h.wait_delivered(), unhex("2d0002010000eb800032"));
    h.server.send(Command::Close(circuit));
    h.wait_until("circuit close", |h| h.carrier.session_count() == 0);
    h.settle();
    assert!(
        h.delivered.is_empty(),
        "no cleanup UNBIND after a completed exchange"
    );
    // Concentrator UNBIND on a second session; the guest answers.
    let circuit = guest_session(&mut h, 2, false);
    h.server
        .event(&circuit, SessionEvent::Unbind(unhex("00006b80003201")));
    assert_eq!(h.wait_delivered(), unhex("2d00020200006b80003201"));
    h.guest_sends(unhex("2d0002020000eb800032"));
    assert_eq!(
        h.wait_event(&circuit),
        SessionEvent::Unbind(unhex("0000eb800032"))
    );
    h.server.send(Command::Close(circuit));
    h.wait_until("circuit close", |h| h.carrier.session_count() == 0);
    h.settle();
    assert!(h.delivered.is_empty());
}

#[test]
fn refused_circuit_rejects_the_guest_bind() {
    let mut h = Harness::new();
    h.server.refuse_opens(true);
    let bind = unhex(HOST_SNASVCMG_BIND);
    h.guest_sends(bind);
    assert_eq!(h.wait_delivered(), unhex("2d0002010000ef90000801000031"));
    h.wait_until("refused session removal", |h| {
        h.carrier.session_count() == 0
    });
}

#[test]
fn circuit_closed_before_the_bind_response_rejects_the_guest_bind() {
    // The circuit opens and carries the BIND, then the far side closes it
    // without answering: the guest must not wait for its BIND response.
    let mut h = Harness::new();
    let bind = unhex(HOST_SNASVCMG_BIND);
    h.guest_sends(bind.clone());
    let circuit = loop {
        h.step();
        if let Some(index) = h
            .backlog
            .iter()
            .position(|seen| matches!(seen, Seen::Opened { .. }))
        {
            let Some(Seen::Opened { circuit, .. }) = h.backlog.remove(index) else {
                unreachable!()
            };
            break circuit;
        }
        thread::sleep(Duration::from_micros(200));
    };
    assert_eq!(
        h.wait_event(&circuit),
        SessionEvent::BindRequest(reduced_of(&bind))
    );
    h.server.send(Command::Close(circuit));
    assert_eq!(h.wait_delivered(), unhex("2d0002010000ef90000801000031"));
    h.wait_until("rejected session removal", |h| {
        h.carrier.session_count() == 0
    });
}

#[test]
fn link_loss_closes_every_circuit_and_refuses_new_concentrator_sessions() {
    let mut h = Harness::new();
    let first = guest_session(&mut h, 1, false);
    let second = guest_session(&mut h, 2, false);
    h.carrier.link_mut().connected = false;
    h.carrier.link_mut().inbox.push_back(Event::Disconnected);
    let mut closed = vec![];
    for _ in 0..2 {
        let Seen::Closed { circuit, reset } =
            h.wait_seen("close", |s| matches!(s, Seen::Closed { .. }))
        else {
            unreachable!()
        };
        assert!(!reset, "a lost link closes the circuits");
        closed.push(circuit);
    }
    closed.sort();
    let mut expected = vec![first, second];
    expected.sort();
    assert_eq!(closed, expected);
    h.server.send(Command::Open {
        circuit: vec![0xb9; 16],
        target_lu: GUEST_LU.into(),
    });
    let Seen::Decision { accept, .. } =
        h.wait_seen("decision", |s| matches!(s, Seen::Decision { .. }))
    else {
        unreachable!()
    };
    assert!(!accept);
}

#[test]
fn debug_delay_holds_sessions_of_one_mode() {
    let mut h = Harness::with_delay(Some(("QRMTWSC".into(), Duration::from_millis(400))));
    let circuit = h.concentrator_open(vec![0xb3; 16]);
    let bind = unhex("2f00010200006b800031001307b0b0d0b3000086868000060200000000000000002300000ae2d5e4e2d5e44be2e5c316000802d8d9d4e3e6e2c30b04e2d5e4e2d5e44be2e5c3000fe2d6d3d5c5e34be2f1f0f5f4f5f0f46013cc45d1d17eb3a1b80ae2d5e4e2d5e44be2e5c3");
    let started = Instant::now();
    h.server
        .event(&circuit, SessionEvent::BindRequest(reduced_of(&bind)));
    assert_eq!(h.wait_delivered(), bind);
    assert!(started.elapsed() >= Duration::from_millis(400));
    // A SNASVCMG session is not held.
    let host = guest_session(&mut h, 1, false);
    assert!(!host.is_empty());
}

/// Replace the SLU (length-prefixed, after the URC field) of a captured BIND.
fn with_slu(piu: &[u8], old: &str, new: &str) -> Vec<u8> {
    let encode = |name: &str| -> Vec<u8> {
        let mut out = vec![name.len() as u8];
        out.extend(name.bytes().map(|byte| match byte {
            b'A'..=b'I' => 0xc1 + (byte - b'A'),
            b'J'..=b'R' => 0xd1 + (byte - b'J'),
            b'S'..=b'Z' => 0xe2 + (byte - b'S'),
            b'0'..=b'9' => 0xf0 + (byte - b'0'),
            b'.' => 0x4b,
            _ => panic!("test LU name"),
        }));
        out
    };
    let (old, new) = (encode(old), encode(new));
    let at = piu
        .windows(old.len())
        .rposition(|part| part == old.as_slice())
        .expect("SLU in BIND");
    [&piu[..at], new.as_slice(), &piu[at + old.len()..]].concat()
}

fn automatic_harness() -> Harness {
    let mut h = Harness::new();
    h.carrier
        .set_automatic_admission(GUEST_CP.parse().unwrap(), "SNUSNU.SVC".parse().unwrap());
    h
}

/// The guest sends a BIND; return the circuit it opened, or None if the
/// router answered it negatively.
fn guest_bind_outcome(h: &mut Harness, bind: &[u8]) -> Result<(Vec<u8>, Option<String>), Vec<u8>> {
    h.guest_sends(bind.to_vec());
    let deadline = Instant::now() + WAIT;
    loop {
        if let Some(index) = h
            .backlog
            .iter()
            .position(|seen| matches!(seen, Seen::Opened { .. }))
        {
            let Some(Seen::Opened {
                circuit, target_lu, ..
            }) = h.backlog.remove(index)
            else {
                unreachable!()
            };
            return Ok((circuit, target_lu));
        }
        if let Some(piu) = h.delivered.pop_front() {
            return Err(piu);
        }
        assert!(Instant::now() < deadline, "guest BIND had no outcome");
        h.step();
        thread::sleep(Duration::from_micros(200));
    }
}

#[test]
fn automatic_snasvcmg_to_a_service_lu_is_relayed_on_its_own_circuit() {
    // OS/400 runs SNASVCMG per LU pair: here to SNUSNU.PRINTER, an LU
    // hosted by the linked CP SNUSNU.SVC (as SNUSNU.PING is for APING).
    let mut h = automatic_harness();
    let bind = with_slu(&unhex(HOST_SNASVCMG_BIND), "SNUSNU.SVC", "SNUSNU.PRINTER");
    let (circuit, target) = guest_bind_outcome(&mut h, &bind).expect("relayed");
    assert_eq!(target.as_deref(), Some("SNUSNU.PRINTER"));
    assert_eq!(
        h.wait_event(&circuit),
        SessionEvent::BindRequest(reduced_of(&bind))
    );
}

#[test]
fn automatic_bind_for_an_lu_svc_does_not_host_is_routed_through_svc() {
    // SNUSNU.SVC is the guest's network node server: a BIND for an LU of
    // another CP or NETID goes on the SNUSNU.SVC LU's circuit, unchanged,
    // and the concentrator routes it on (or refuses it).
    let mut h = automatic_harness();
    for (daf, slu) in [(1, "OTHERNET.PING"), (2, "SOLNET.HOSTSVC")] {
        let mut bind = with_slu(&unhex(HOST_SNASVCMG_BIND), "SNUSNU.SVC", slu);
        bind[2] = daf;
        let (circuit, target) = guest_bind_outcome(&mut h, &bind).expect(slu);
        assert_eq!(target.as_deref(), Some("SNUSNU.SVC"));
        assert_eq!(
            h.wait_event(&circuit),
            SessionEvent::BindRequest(reduced_of(&bind))
        );
    }
    assert_eq!(h.carrier.session_count(), 2);
}

#[test]
fn association_with_another_routers_cp_carries_only_the_lus_it_hosts() {
    // A guest that dialled the managed MAC of another router's CP sees
    // that CP as an adjacent end node, and its BIND route ends there. A
    // BIND for an LU that CP hosts goes straight to that LU, unchanged;
    // one for any other LU is refused, not routed on through SNUSNU.SVC.
    let peer_cp = crate::test_concentrator::PEER_NET_CP;
    let peer_lu = crate::test_concentrator::PEER_NET_LU;
    let mut h = Harness::presenting(peer_cp);
    h.carrier
        .set_automatic_admission(GUEST_CP.parse().unwrap(), peer_cp.parse().unwrap());
    let bind = with_slu(&unhex(HOST_SNASVCMG_BIND), "SNUSNU.SVC", peer_lu);
    let (circuit, target) = guest_bind_outcome(&mut h, &bind).expect("relayed");
    assert_eq!(target.as_deref(), Some(peer_lu));
    assert_eq!(
        h.wait_event(&circuit),
        SessionEvent::BindRequest(reduced_of(&bind))
    );
    for (daf, slu) in [(2, "SNUSNU.PRINTER"), (3, "OTHERNET.PING")] {
        let mut other = with_slu(&unhex(HOST_SNASVCMG_BIND), "SNUSNU.SVC", slu);
        other[2] = daf;
        let refused = guest_bind_outcome(&mut h, &other).expect_err(slu);
        // -RSP(BIND) X'0806', resource unknown.
        assert_eq!(
            reduced_of(&refused)[2..10],
            [0xef, 0x90, 0, 8, 6, 0, 0, 0x31],
            "{slu}"
        );
    }
    assert_eq!(h.carrier.session_count(), 1);
}

#[test]
fn automatic_association_carries_parallel_sessions_in_several_modes_and_both_directions() {
    let mut h = automatic_harness();
    // Host SNASVCMG to the CP's LU and to a service LU, plus a QRMTWSC
    // session, all at once on one association.
    let svc = guest_session(&mut h, 1, false);
    let mut service = with_slu(&unhex(HOST_SNASVCMG_BIND), "SNUSNU.SVC", "SNUSNU.PRINTER");
    service[2] = 2;
    let (service_circuit, _) = guest_bind_outcome(&mut h, &service).expect("relayed");
    // IBM i's QRMTWSC device BIND from the minimal capture, on 0203.
    let mut device = unhex("2d00010200006b800031001307b0b051330787c7c78707060200000000000000944340000fe2d6d3d5c5e34be2f1f0f5f4f5f0f430000802d8d9d4e3e6e2c309030147ade7370d00001004e2d6d3d5c5e34be2f1f0f5f4f5f0f40a1300b047ade7370d0000000ae2d5e4e2d5e44be2e5c36018d35b3e4ae184ba940fe2d6d3d5c5e34bd7d9e3c7e4c5e2e32c0a01087bc3d6d5d5c5c3e3");
    device[2] = 3;
    let (device_circuit, target) = guest_bind_outcome(&mut h, &device).expect("relayed");
    assert_eq!(target.as_deref(), Some("SNUSNU.SVC"));
    assert_eq!(
        h.wait_event(&device_circuit),
        SessionEvent::BindRequest(reduced_of(&device))
    );
    // And a concentrator-initiated session toward the guest.
    let incoming = h.concentrator_open(vec![0xc1; 16]);
    let circuits = [svc, service_circuit, device_circuit, incoming];
    for (i, a) in circuits.iter().enumerate() {
        for b in &circuits[i + 1..] {
            assert_ne!(a, b, "each session has its own circuit");
        }
    }
    assert_eq!(h.carrier.session_count(), 4);
}

fn guest_xid3_as(cp: &str, state: ExchangeState, role: Role) -> Vec<u8> {
    let mut xid = LocalLlcProfile {
        cp_name: cp.into(),
        station_name: "SVC".into(),
        node_id: [0x00, 0x0a, 0xbc, 0xde],
        tg_number: 1,
        max_receive_btu: 1496,
        max_iframes_before_ack: 7,
        role: Role::Primary,
    }
    .build()
    .unwrap();
    xid.set_role(role);
    xid.set_exchange_state(state);
    xid.encode().unwrap()
}

fn xid_response(info: Vec<u8>) -> Vec<u8> {
    let mut pdu = vec![4, 5, 0xbf];
    pdu.extend(info);
    pdu
}

/// Answer the router's dial as IBM i with ROLE(*NEG) does: TEST, then a
/// negotiable XID3, then a proceeding XID3 as secondary to the caller.
fn answer_dial(h: &mut Harness, cp: &str) {
    answer_dial_as(h, cp, Role::Negotiable, Role::Secondary);
}

/// Answer the router's dial with these guest roles in the prenegotiation
/// and proceeding XID3s.
fn answer_dial_as(h: &mut Harness, cp: &str, pre: Role, proceeding: Role) {
    h.wait_until("TEST command", |h| {
        h.carrier.mux().dialling() && !h.carrier_sent().is_empty()
    });
    assert_eq!(
        h.carrier_sent()[0],
        [4, 4, 0xf3],
        "the dial starts with TEST"
    );
    h.type1(vec![4, 5, 0xf3]);
    h.wait_until("null XID", |h| h.carrier_sent().len() >= 2);
    assert_eq!(h.carrier_sent()[1], [4, 4, 0xbf]);
    h.type1(xid_response(guest_xid3_as(
        cp,
        ExchangeState::Prenegotiation,
        pre,
    )));
    h.settle();
    if h.carrier.mux().dial_failed() {
        return;
    }
    let ours = Xid3::decode(&h.carrier_sent()[2][3..]).unwrap();
    assert_eq!(ours.cp_name().unwrap(), "SNUSNU.SVC");
    h.type1(xid_response(guest_xid3_as(
        cp,
        ExchangeState::NegotiationProceeding,
        proceeding,
    )));
    h.settle();
}

impl Harness {
    fn carrier_sent(&self) -> Vec<Vec<u8>> {
        self.carrier.mux().link_ref().type1_out.clone()
    }

    /// The guest sets LLC2 mode with its own SABME.
    fn guest_sabme(&mut self) {
        assert!(self.carrier.link_mut().connect_allowed, "SABME before XID3");
        self.carrier.link_mut().connected = true;
        // The endpoint drops its own pending SABME once connected.
        self.carrier.link_mut().connect_requested = false;
        self.carrier.link_mut().inbox.push_back(Event::Connected);
    }
}

fn queue_two_binds(h: &mut Harness) {
    // Two sessions arrive before the link exists; both are accepted.
    let first = h.concentrator_open(vec![0xd1; 16]);
    let second = h.concentrator_open(vec![0xd2; 16]);
    let bind = unhex("2f00010200006b800031001307b0b0d0b3000086868000060200000000000000002300000ae2d5e4e2d5e44be2e5c316000802d8d9d4e3e6e2c30b04e2d5e4e2d5e44be2e5c3000fe2d6d3d5c5e34be2f1f0f5f4f5f0f46013cc45d1d17eb3a1b80ae2d5e4e2d5e44be2e5c3");
    h.server
        .event(&first, SessionEvent::BindRequest(reduced_of(&bind)));
    h.server
        .event(&second, SessionEvent::BindRequest(reduced_of(&bind)));
}

/// `odai`: the ODAI the router's BINDs must carry, 0 from the primary
/// link station and 1 from the secondary (a guest answers the other with
/// -RSP X'8004').
fn expect_two_binds(h: &mut Harness, odai: bool) {
    let mut keys = vec![];
    for _ in 0..2 {
        let piu = h.wait_delivered();
        assert_eq!(classify(&reduced_of(&piu)), UnitKind::BindRequest);
        assert_eq!(piu[0] & 0x02 != 0, odai, "BIND ODAI follows the link role");
        keys.push(guest_key(&piu, false));
    }
    assert_ne!(keys[0], keys[1], "each session has its own addresses");
    assert!(h.carrier.mux().link_up());
    assert_eq!(h.carrier.session_count(), 2);
}

#[test]
fn dialled_negotiable_guest_gets_the_routers_sabme_then_queued_binds() {
    let mut h = Harness::dialling();
    queue_two_binds(&mut h);
    h.carrier.link_mut().ua_withheld = true;
    answer_dial(&mut h, GUEST_CP);
    let ours = Xid3::decode(&h.carrier_sent()[2][3..]).unwrap();
    assert_eq!(
        ours.role(),
        Ok(Role::Primary),
        "the caller presents primary"
    );
    assert_eq!(h.carrier.link_mut().sabme_requests, 1, "router sends SABME");
    h.settle();
    assert!(h.delivered.is_empty(), "BIND sent before UA");
    // The guest's UA completes the router's SABME.
    h.carrier.link_mut().ua_withheld = false;
    expect_two_binds(&mut h, false);
}

#[test]
fn dialled_fixed_primary_guest_sends_sabme_itself() {
    let mut h = Harness::dialling();
    queue_two_binds(&mut h);
    answer_dial_as(&mut h, GUEST_CP, Role::Primary, Role::Primary);
    assert!(!h.carrier.mux().dial_failed());
    let ours = Xid3::decode(h.carrier_sent().last().unwrap().get(3..).unwrap()).unwrap();
    assert_eq!(ours.role(), Ok(Role::Secondary));
    assert_eq!(h.carrier.link_mut().sabme_requests, 0, "secondary waits");
    h.settle();
    assert!(h.delivered.is_empty(), "BIND sent before LLC2 contact");
    h.guest_sabme();
    expect_two_binds(&mut h, true);
}

#[test]
fn dialled_guest_crossing_sabme_connects_once() {
    let mut h = Harness::dialling();
    queue_two_binds(&mut h);
    h.carrier.link_mut().ua_withheld = true;
    answer_dial(&mut h, GUEST_CP);
    assert_eq!(h.carrier.link_mut().sabme_requests, 1);
    // The guest's SABME crosses the router's; LLC2 answers it and connects.
    h.guest_sabme();
    expect_two_binds(&mut h, false);
    h.carrier.link_mut().ua_withheld = false;
    h.settle();
    assert!(h.carrier.mux().link_up());
    assert_eq!(h.carrier.session_count(), 2);
}

#[test]
fn dialled_guest_with_another_cp_is_dropped_and_its_sessions_closed() {
    let mut h = Harness::dialling();
    let circuit = h.concentrator_open(vec![0xd3; 16]);
    answer_dial(&mut h, "SOLNET.OTHER");
    assert!(h.carrier.mux().dial_failed());
    let Seen::Closed {
        circuit: closed, ..
    } = h.wait_seen("close", |s| matches!(s, Seen::Closed { .. }))
    else {
        unreachable!()
    };
    assert_eq!(closed, circuit);
    assert_eq!(h.carrier.session_count(), 0);
    assert!(!h.carrier.link_mut().connect_allowed);
}

#[test]
fn dial_refused_by_the_guest_xid3_fails() {
    let mut h = Harness::dialling();
    h.concentrator_open(vec![0xd4; 16]);
    h.wait_until("TEST command", |h| !h.carrier_sent().is_empty());
    h.type1(vec![4, 5, 0xf3]);
    h.wait_until("null XID", |h| h.carrier_sent().len() >= 2);
    h.type1(xid_response(guest_xid3_as(
        GUEST_CP,
        ExchangeState::Prenegotiation,
        Role::Negotiable,
    )));
    h.settle();
    // The router resolved primary; a guest insisting on primary is refused.
    h.type1(xid_response(guest_xid3_as(
        GUEST_CP,
        ExchangeState::NegotiationProceeding,
        Role::Primary,
    )));
    h.wait_seen("close", |s| matches!(s, Seen::Closed { .. }));
    assert!(h.carrier.mux().dial_failed());
}

#[test]
fn local_ee_session_runs_end_to_end_on_the_guests_association() {
    use crate::{
        remote::SessionWsUpdate,
        session_circuit::{loop_pair, SessionCircuit},
    };
    let mut h = Harness::new();
    // An EE peer's SNASVCMG session from this router: the guest gets the
    // BIND itself and answers its CNOS; the router answers nothing.
    let (mut ee, guest_side) = loop_pair();
    h.carrier.mux_mut().local_open(guest_side).unwrap();
    let bind = unhex("2f00000200006b800031001307b0b0d0b3000086868000060200000000000000002300000ae2d5e4e2d5e44be2e5c317000902e2d5c1e2e5c3d4c70b04e2d5e4e2d5e44be2e5c3000fe2d6d3d5c5e34be2f1f0f5f4f5f0f460131f5ceb9c1a3f94480ae2d5e4e2d5e44be2e5c3");
    assert!(ee
        .send(wire::SessionEvent {
            event: Some(SessionEvent::BindRequest(reduced_of(&bind))),
        })
        .unwrap());
    assert_eq!(h.wait_delivered(), bind);
    h.guest_sends(unhex("2f0002000000eb800031001307b0b050b300078686870006020000000000000090234000001c000902e2d5c1e2e5c3d4c71005e2d6d3d5c5e34be2f1f0f5f4f5f0f4000060131f5ceb9c1a3f94480ae2d5e4e2d5e44be2e5c3"));
    h.guest_sends(unhex("2e00020000010290000053"));
    let mut events = Vec::new();
    let deadline = Instant::now() + WAIT;
    while events.len() < 2 {
        assert!(Instant::now() < deadline, "EE side received {events:?}");
        h.step();
        if let Some(SessionWsUpdate::Event(event)) = ee.poll().unwrap() {
            events.push(event.event.unwrap());
        }
    }
    assert!(matches!(&events[0], SessionEvent::BindResult(r) if r.accepted));
    assert_eq!(events[1], information(unhex("00010290000053")));
    // The EE side goes away: the guest's bound session is cleaned up.
    drop(ee);
    assert_eq!(h.wait_delivered(), unhex("2f00000200006b8000320f"));
}

#[test]
fn local_session_is_refused_while_the_guest_link_is_down() {
    let mut h = Harness::new();
    h.carrier.link_mut().connected = false;
    h.carrier.link_mut().inbox.push_back(Event::Disconnected);
    h.settle();
    let (_ee, guest_side) = crate::session_circuit::loop_pair();
    assert!(h.carrier.mux_mut().local_open(guest_side).is_err());
    assert_eq!(h.carrier.session_count(), 0);
}

/// Graceful shutdown: a bound guest session gets a cleanup UNBIND and its
/// circuit closes; while the router stops, a new guest BIND gets a
/// negative response (sense X'08010000') without a circuit, as an EE BIND
/// does, and a concentrator session is refused.
#[test]
fn shutdown_unbinds_guest_sessions_and_refuses_new_binds() {
    let mut h = Harness::new();
    let circuit = guest_session(&mut h, 1, false);
    h.carrier.mux_mut().begin_shutdown().unwrap();
    assert_eq!(h.wait_delivered(), unhex("2d00020100006b8000320f"));
    let Seen::Closed { reset, .. } = h.wait_seen(
        "circuit close",
        |seen| matches!(seen, Seen::Closed { circuit: c, .. } if *c == circuit),
    ) else {
        unreachable!()
    };
    assert!(!reset);
    // Only the guest's answer is awaited: a DISC would lose nothing.
    assert!(h.carrier.mux().quiesced());

    let mut bind = unhex(HOST_SNASVCMG_BIND);
    bind[2] = 2;
    h.guest_sends(bind);
    assert_eq!(h.wait_delivered(), unhex("2d0002020000ef90000801000031"));
    h.server.send(Command::Open {
        circuit: vec![0xba; 16],
        target_lu: GUEST_LU.into(),
    });
    let Seen::Decision { accept, .. } =
        h.wait_seen("decision", |s| matches!(s, Seen::Decision { .. }))
    else {
        unreachable!()
    };
    assert!(!accept, "no concentrator session while the router stops");
    h.settle();
    assert!(!h.backlog.iter().any(|s| matches!(s, Seen::Opened { .. })));

    h.guest_sends(unhex("2d0001020000eb800032"));
    h.wait_until("cleanup answered", |h| h.carrier.session_count() == 0);
}
