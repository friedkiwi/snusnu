//! Native-only routes: a peer that speaks only the native DLC circuit
//! profile (a back-level LEN node such as an S/36 on SDLC). These tests
//! cover the encapsulations that reach it today (LLC, both directions).
//! The fake concentrator publishes such a peer (`start_with_native_peer`).

use std::{thread, time::Duration, time::Instant};

use transport_ws::wire;

use crate::{
    llc_session_carrier::controller_xid3,
    native_len_fixture::len_nrm_xid3_pdu,
    remote::{decode_type1, encode_type1, AutoWsHub, WsRoutePort},
    routing::{RoutePort, RoutedUnit, RouterEvent},
    test_concentrator::{name, FakeConcentrator, Seen, NATIVE_CP, NATIVE_MAC, WAIT},
};

const GUEST_CP: &str = "SOLNET.GUESTCP";

fn wait_for(mut done: impl FnMut() -> bool, what: &str) {
    let deadline = Instant::now() + WAIT;
    while !done() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        thread::sleep(Duration::from_millis(1));
    }
}

/// Poll `port` while waiting for the next thing the concentrator saw that
/// `accept` takes; earlier ones are skipped.
fn pump_seen(
    server: &FakeConcentrator,
    port: &mut WsRoutePort,
    mut accept: impl FnMut(&Seen) -> bool,
) -> Seen {
    let deadline = Instant::now() + WAIT;
    loop {
        assert!(
            Instant::now() < deadline,
            "fake concentrator saw nothing expected"
        );
        port.tick().unwrap();
        let _ = port.poll(true).unwrap();
        while let Ok(seen) = server.seen.try_recv() {
            if accept(&seen) {
                return seen;
            }
        }
        thread::sleep(Duration::from_millis(1));
    }
}

fn hub_with_native_peer(server: &FakeConcentrator) -> AutoWsHub {
    let mut hub = AutoWsHub::connect(&server.url, "", &[name(GUEST_CP)], &[]).unwrap();
    wait_for(
        || {
            hub.poll_incoming().unwrap();
            hub.native_only_mac_target(&NATIVE_MAC).unwrap().is_some()
        },
        "the native-only peer and its managed MAC",
    );
    hub
}

/// Poll `port` (and the hub's socket through it) until it delivers a Type1.
fn next_type1(port: &mut WsRoutePort) -> Vec<u8> {
    let deadline = Instant::now() + WAIT;
    loop {
        assert!(Instant::now() < deadline, "no Type1 delivered");
        port.tick().unwrap();
        if let Some(events) = port.poll(true).unwrap() {
            for event in events {
                if let RouterEvent::Unit(RoutedUnit::DlcType1(pdu)) = event {
                    return pdu;
                }
            }
        }
        thread::sleep(Duration::from_millis(1));
    }
}

/// An LLC guest that dials a native-only CP's managed MAC gets one native
/// circuit to the CP's route, not SessionV1 circuits the peer refuses: the
/// guest's XID3 reaches the peer, and the peer's LEN XID3 comes back for
/// the LLC port to rewrite for its link.
#[test]
fn llc_guest_reaches_a_native_only_cp_on_one_native_circuit() {
    let server = FakeConcentrator::start_with_native_peer("SOLNET");
    let mut hub = hub_with_native_peer(&server);
    // The service CP is not native-only, so its MAC keeps SessionV1.
    assert!(hub
        .native_only_mac_target(&[0x02, 0x53, 0x4e, 0xff, 0xff, 0xff])
        .unwrap()
        .is_none());
    let (target, target_cp) = hub.native_only_mac_target(&NATIVE_MAC).unwrap().unwrap();
    assert_eq!(target_cp, name(NATIVE_CP));
    let source = hub.local_reference_cp(&name(GUEST_CP)).unwrap();
    let mut port = hub
        .open_ref(target, target_cp, None, Some(source), name(GUEST_CP))
        .unwrap();

    let guest_xid = controller_xid3(&GUEST_CP.parse().unwrap())
        .unwrap()
        .encode()
        .unwrap();
    let guest_pdu = [vec![4, 4, 0xbf], guest_xid].concat();
    assert!(port.send(RoutedUnit::DlcType1(guest_pdu.clone())).unwrap());
    let Seen::NativeOpened { circuit, route_id } = pump_seen(&server, &mut port, |seen| {
        matches!(seen, Seen::NativeOpened { .. })
    }) else {
        unreachable!()
    };
    assert_eq!(route_id, 1, "the native-only CP route");
    let Seen::Native {
        circuit: event_circuit,
        event,
    } = pump_seen(&server, &mut port, |seen| {
        matches!(seen, Seen::Native { .. })
    })
    else {
        unreachable!()
    };
    assert_eq!(event_circuit, circuit);
    let wire::circuit_event::Event::Type1(type1) = event else {
        panic!("expected the guest's XID3 first, got {event:?}");
    };
    assert_eq!(decode_type1(type1).unwrap(), guest_pdu);

    let len_pdu = len_nrm_xid3_pdu(0x10, true);
    server.native(
        &circuit,
        wire::circuit_event::Event::Type1(encode_type1(&len_pdu).unwrap()),
    );
    assert_eq!(next_type1(&mut port), len_pdu);
}

/// The other direction needs nothing new: the native-only peer opens a
/// native circuit to the LLC guest's CP route, which the router accepts on
/// the native profile and pairs with the guest's LLC link
/// (`open_incoming_llc`), so the peer's XID3 reaches the LLC port.
#[test]
fn native_only_peer_reaches_an_llc_guest_cp_on_a_native_circuit() {
    use crate::test_concentrator::Command;

    let server = FakeConcentrator::start_with_native_peer("SOLNET");
    let mut hub = hub_with_native_peer(&server);
    let circuit = vec![0xe0; 16];
    server.send(Command::OpenNative {
        circuit: circuit.clone(),
        target: GUEST_CP.into(),
    });
    let mut open = None;
    wait_for(
        || {
            open = hub.poll_incoming().unwrap();
            open.is_some()
        },
        "the native IncomingOpen",
    );
    let open = open.unwrap();
    assert_eq!(open.profile, wire::CircuitProfile::NativeDlc as i32);
    let mut port = hub
        .accept_incoming(open)
        .unwrap()
        .expect("native open accepted");
    let Seen::Decision { accept, .. } = pump_seen(&server, &mut port, |seen| {
        matches!(seen, Seen::Decision { .. })
    }) else {
        unreachable!()
    };
    assert!(accept);
    let len_pdu = len_nrm_xid3_pdu(0x10, false);
    server.native(
        &circuit,
        wire::circuit_event::Event::Type1(encode_type1(&len_pdu).unwrap()),
    );
    assert_eq!(next_type1(&mut port), len_pdu);
}

/// A CP is native-only only when it has routes and every route naming it,
/// its LU routes included, is native-only.
#[test]
fn native_only_cp_needs_every_route_of_the_cp_native_only() {
    use crate::remote::AutoDirectory;

    let cp_route = |id, cp: &str, native_only| wire::RouteExport {
        network_node: false,
        hpr: false,
        cp_cp_rebind: false,
        native_only,
        id,
        generation: 1,
        resource: Some(wire::route_export::Resource::ControlPoint(name(cp))),
    };
    let lu_route = |id, lu: &str, cp: &str, native_only| wire::RouteExport {
        native_only,
        resource: Some(wire::route_export::Resource::LogicalUnit(
            wire::LuReachability {
                lu: Some(name(lu)),
                hosting_cp: Some(name(cp)),
                supported_types: vec![wire::LuType::LuType62 as i32],
            },
        )),
        ..cp_route(id, cp, native_only)
    };
    let mut directory = AutoDirectory::default();
    directory
        .replace_origin(&wire::OriginRouteSnapshot {
            router_id: vec![1; 16],
            snapshot: Some(wire::RouteSnapshot {
                epoch: vec![2; 16],
                revision: 1,
                routes: vec![
                    cp_route(1, "S36NET.S36CP", true),
                    lu_route(2, "S36NET.S36LU", "S36NET.S36CP", true),
                    cp_route(3, "S36NET.MIXEDCP", true),
                    lu_route(4, "S36NET.MIXEDLU", "S36NET.MIXEDCP", false),
                    cp_route(5, "S36NET.IBMICP", false),
                ],
            }),
        })
        .unwrap();
    assert!(directory.native_only_cp(&name("S36NET.S36CP")));
    assert!(!directory.native_only_cp(&name("S36NET.MIXEDCP")));
    assert!(!directory.native_only_cp(&name("S36NET.IBMICP")));
    assert!(!directory.native_only_cp(&name("S36NET.ABSENT")));
}
