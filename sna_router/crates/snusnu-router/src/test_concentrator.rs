//! A scriptable fake concentrator for carrier adapter tests.
//!
//! It speaks the router WebSocket protocol (snusnu.v2) on a loopback port,
//! publishes the concentrator's service LUs (`SNUSNU.SVC`, `SNUSNU.PRINTER`
//! hosted by CP `SNUSNU.SVC`, and `SOLNET.HOSTSVC` hosted by CP
//! `SOLNET.SVCCP` for peers that only reach their own network), accepts every SessionV1 open, grants credit
//! as it receives session units, and reports what the router sends. The
//! test drives it like the Go printer service: it sends session events,
//! opens circuits toward a router LU and closes or resets circuits.

#![allow(clippy::result_large_err)] // tungstenite handshake callback

use std::{
    collections::HashMap,
    net::{TcpListener, TcpStream},
    sync::mpsc,
    thread,
    time::{Duration, Instant},
};

use prost::Message;
use transport_ws::wire;
use tungstenite::{
    http::{header::SEC_WEBSOCKET_PROTOCOL, HeaderValue},
    Message as WsMessage, WebSocket,
};

pub(crate) const ROUTER_ID: [u8; 16] = [7; 16];
pub(crate) const ROUTER_EPOCH: [u8; 16] = [8; 16];
/// Upper bound for any wait in the carrier tests. Waits poll a condition;
/// this only decides when a stuck test fails, so it is generous for slow
/// shared runners.
pub(crate) const WAIT: Duration = Duration::from_secs(30);

const SERVICE_ROUTER: [u8; 16] = [9; 16];
const SERVICE_EPOCH: [u8; 16] = [10; 16];
const SVC_LU_ROUTE: u64 = 2;
const PRINTER_LU_ROUTE: u64 = 3;
const SVC_CP_ROUTE: u64 = 4;
const PEER_NET_LU_ROUTE: u64 = 5;
const PEER_NET_CP_ROUTE: u64 = 6;
/// A service LU in the EE peer's own network (see the module comment).
pub(crate) const PEER_NET_LU: &str = "SOLNET.HOSTSVC";
pub(crate) const PEER_NET_CP: &str = "SOLNET.SVCCP";
pub(crate) const SESSION_ALLOWANCE: u64 = 65536;
/// A native-only peer router (`start_with_native_peer`): a back-level LEN
/// node, as sim36 publishes an S/36, reachable only on native circuits.
const NATIVE_ROUTER: [u8; 16] = [11; 16];
const NATIVE_EPOCH: [u8; 16] = [12; 16];
pub(crate) const NATIVE_CP: &str = "S36NET.S36CP";
pub(crate) const NATIVE_LU: &str = "S36NET.S36LU";
const NATIVE_CP_ROUTE: u64 = 1;
const NATIVE_LU_ROUTE: u64 = 2;
/// The managed MAC of `NATIVE_CP`.
pub(crate) const NATIVE_MAC: [u8; 6] = [0x02, 0x53, 0x4e, 0, 0, 0x36];

pub(crate) fn name(value: &str) -> wire::SnaName {
    let (netid, name) = value.split_once('.').unwrap();
    wire::SnaName {
        netid: netid.into(),
        name: name.into(),
    }
}

/// What the router did, as the concentrator saw it.
#[derive(Clone, Debug)]
pub(crate) enum Seen {
    Routes,
    /// A router-initiated circuit, accepted (or refused).
    Opened {
        circuit: Vec<u8>,
        target_lu: Option<String>,
        accepted: bool,
    },
    Decision {
        circuit: Vec<u8>,
        accept: bool,
    },
    Event {
        circuit: Vec<u8>,
        event: wire::session_event::Event,
    },
    Closed {
        circuit: Vec<u8>,
        reset: bool,
    },
    /// A native circuit the router opened to the native-only peer.
    NativeOpened {
        circuit: Vec<u8>,
        route_id: u64,
    },
    /// A native circuit event the router sent.
    Native {
        circuit: Vec<u8>,
        event: wire::circuit_event::Event,
    },
}

pub(crate) enum Command {
    Event(Vec<u8>, wire::session_event::Event),
    Close(Vec<u8>),
    Reset(Vec<u8>),
    /// IncomingOpen toward the router's published LU, from SNUSNU.SVC.
    Open {
        circuit: Vec<u8>,
        target_lu: String,
    },
    RefuseOpens(bool),
    /// A native circuit event from the native-only peer.
    Native(Vec<u8>, wire::circuit_event::Event),
    /// A native IncomingOpen from the native-only peer's CP route toward
    /// the router's route for `target` (a CP or an LU name).
    OpenNative {
        circuit: Vec<u8>,
        target: String,
    },
    /// The concentrator process ends: the connection drops without a
    /// WebSocket close handshake.
    Drop,
    /// Answered once every earlier command has been applied.
    Sync(mpsc::Sender<()>),
}

pub(crate) struct FakeConcentrator {
    pub(crate) url: String,
    pub(crate) seen: mpsc::Receiver<Seen>,
    commands: mpsc::Sender<Command>,
    _thread: thread::JoinHandle<()>,
}

impl FakeConcentrator {
    pub(crate) fn start(allowed_netid: &str) -> Self {
        Self::start_with(allowed_netid, false)
    }

    /// As `start`, and also publish a native-only peer router: CP
    /// `NATIVE_CP` (managed MAC `NATIVE_MAC`) hosting LU 6.2 `NATIVE_LU`.
    /// Native opens to it are accepted; SessionV1 opens are refused as
    /// unsupported, as that peer does.
    pub(crate) fn start_with_native_peer(allowed_netid: &str) -> Self {
        Self::start_with(allowed_netid, true)
    }

    fn start_with(allowed_netid: &str, native_peer: bool) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("ws://{}/router/v1/ws", listener.local_addr().unwrap());
        let (seen_tx, seen) = mpsc::channel();
        let (commands, command_rx) = mpsc::channel();
        let netid = allowed_netid.to_owned();
        let thread = thread::spawn(move || {
            let Ok((tcp, _)) = listener.accept() else {
                return;
            };
            serve(tcp, &netid, native_peer, seen_tx, command_rx);
        });
        Self {
            url,
            seen,
            commands,
            _thread: thread,
        }
    }

    pub(crate) fn send(&self, command: Command) {
        let _ = self.commands.send(command);
    }

    /// Wait until the server thread has applied every earlier command. A
    /// command is otherwise only queued: a router request already in flight
    /// could still be answered under the old setting.
    pub(crate) fn sync(&self) {
        let (ack, acked) = mpsc::channel();
        self.send(Command::Sync(ack));
        acked
            .recv_timeout(Duration::from_secs(60))
            .expect("fake concentrator did not apply its commands");
    }

    /// Refuse (or accept) router-initiated circuits from now on.
    pub(crate) fn refuse_opens(&self, refuse: bool) {
        self.send(Command::RefuseOpens(refuse));
        self.sync();
    }

    pub(crate) fn event(&self, circuit: &[u8], event: wire::session_event::Event) {
        self.send(Command::Event(circuit.to_vec(), event));
    }

    pub(crate) fn native(&self, circuit: &[u8], event: wire::circuit_event::Event) {
        self.send(Command::Native(circuit.to_vec(), event));
    }
}

fn envelope(body: wire::ws_envelope::Body) -> WsMessage {
    WsMessage::Binary(wire::WsEnvelope { body: Some(body) }.encode_to_vec().into())
}

fn lu_route(id: u64, lu: &str) -> wire::RouteExport {
    hosted_lu_route(id, lu, "SNUSNU.SVC")
}

fn hosted_lu_route(id: u64, lu: &str, cp: &str) -> wire::RouteExport {
    wire::RouteExport {
        network_node: false,
        hpr: false,
        cp_cp_rebind: false,
        native_only: false,
        id,
        generation: 1,
        resource: Some(wire::route_export::Resource::LogicalUnit(
            wire::LuReachability {
                lu: Some(name(lu)),
                hosting_cp: Some(name(cp)),
                supported_types: vec![wire::LuType::LuType62 as i32],
            },
        )),
    }
}

fn native_routes() -> Vec<wire::RouteExport> {
    let mut lu = hosted_lu_route(NATIVE_LU_ROUTE, NATIVE_LU, NATIVE_CP);
    lu.native_only = true;
    vec![
        wire::RouteExport {
            network_node: false,
            hpr: false,
            cp_cp_rebind: false,
            native_only: true,
            id: NATIVE_CP_ROUTE,
            generation: 1,
            resource: Some(wire::route_export::Resource::ControlPoint(name(NATIVE_CP))),
        },
        lu,
    ]
}

fn native_ref(id: u64) -> wire::RouteReference {
    wire::RouteReference {
        router_id: NATIVE_ROUTER.to_vec(),
        epoch: NATIVE_EPOCH.to_vec(),
        route_id: id,
        route_generation: 1,
    }
}

fn service_ref(id: u64) -> wire::RouteReference {
    wire::RouteReference {
        router_id: SERVICE_ROUTER.to_vec(),
        epoch: SERVICE_EPOCH.to_vec(),
        route_id: id,
        route_generation: 1,
    }
}

fn cost(event: &wire::session_event::Event) -> u64 {
    use wire::session_event::Event;
    match event {
        Event::BindRequest(unit) | Event::Unbind(unit) => unit.len() as u64,
        Event::BindResult(result) => result.reduced_unit.len() as u64,
        Event::Information(info) => info.reduced_unit.len() as u64,
        Event::PacingCredit(_) => 0,
    }
}

fn serve(
    tcp: TcpStream,
    allowed_netid: &str,
    native_peer: bool,
    seen: mpsc::Sender<Seen>,
    commands: mpsc::Receiver<Command>,
) {
    // The handshake blocks; only the serve loop polls with a short timeout.
    tcp.set_read_timeout(None).unwrap();
    let mut socket = tungstenite::accept_hdr(
        tcp,
        |_: &tungstenite::handshake::server::Request,
         mut response: tungstenite::handshake::server::Response| {
            response.headers_mut().insert(
                SEC_WEBSOCKET_PROTOCOL,
                HeaderValue::from_static(transport_ws::SUBPROTOCOL_V2),
            );
            Ok(response)
        },
    )
    .unwrap();
    socket
        .get_ref()
        .set_read_timeout(Some(Duration::from_millis(2)))
        .unwrap();
    let send = |socket: &mut WebSocket<TcpStream>, body| {
        let _ = socket.send(envelope(body));
    };
    send(
        &mut socket,
        wire::ws_envelope::Body::Welcome(wire::RouterWelcome {
            router_id: ROUTER_ID.to_vec(),
            connection_epoch: ROUTER_EPOCH.to_vec(),
            max_message_bytes: 65536,
            max_circuits: 64,
            display_name: "fake concentrator".into(),
            allowed_netid: allowed_netid.into(),
            max_information_bytes: 16384,
            max_circuit_window_bytes: 1 << 20,
            software_update_available: None,
        }),
    );
    let mut router_routes: Vec<wire::RouteExport> = Vec::new();
    let mut received: HashMap<Vec<u8>, u64> = HashMap::new();
    let mut refuse = false;
    let mut service_revision = 0u64;
    let mut next_circuit = 0x100u32;
    let deadline = Instant::now() + Duration::from_secs(120);
    while Instant::now() < deadline {
        loop {
            match commands.try_recv() {
                Ok(Command::Event(circuit, event)) => send(
                    &mut socket,
                    wire::ws_envelope::Body::CircuitEvent(wire::CircuitEvent {
                        circuit_id: circuit,
                        event: Some(wire::circuit_event::Event::SessionEvent(
                            wire::SessionEvent { event: Some(event) },
                        )),
                    }),
                ),
                Ok(Command::Close(circuit)) => send(
                    &mut socket,
                    wire::ws_envelope::Body::CircuitClose(wire::CircuitClose {
                        circuit_id: circuit,
                    }),
                ),
                Ok(Command::Reset(circuit)) => send(
                    &mut socket,
                    wire::ws_envelope::Body::CircuitReset(wire::CircuitReset {
                        circuit_id: circuit,
                        reason: wire::ResetReason::RemoteLink as i32,
                    }),
                ),
                Ok(Command::Open { circuit, target_lu }) => {
                    let target = router_routes.iter().find(|route| {
                        matches!(route.resource.as_ref(),
                            Some(wire::route_export::Resource::LogicalUnit(lu))
                                if lu.lu.as_ref() == Some(&name(&target_lu)))
                    });
                    let target = target.map(|route| wire::RouteReference {
                        router_id: ROUTER_ID.to_vec(),
                        epoch: ROUTER_EPOCH.to_vec(),
                        route_id: route.id,
                        route_generation: route.generation,
                    });
                    send(
                        &mut socket,
                        wire::ws_envelope::Body::IncomingOpen(wire::IncomingOpen {
                            circuit_id: circuit,
                            source_router_id: SERVICE_ROUTER.to_vec(),
                            target,
                            source_receive_allowance_bytes: SESSION_ALLOWANCE,
                            source_route: Some(service_ref(SVC_LU_ROUTE)),
                            profile: wire::CircuitProfile::SessionV1 as i32,
                        }),
                    );
                }
                Ok(Command::RefuseOpens(value)) => refuse = value,
                Ok(Command::Native(circuit, event)) => send(
                    &mut socket,
                    wire::ws_envelope::Body::CircuitEvent(wire::CircuitEvent {
                        circuit_id: circuit,
                        event: Some(event),
                    }),
                ),
                Ok(Command::OpenNative { circuit, target }) => {
                    let target = router_routes
                        .iter()
                        .find(|route| match route.resource.as_ref() {
                            Some(wire::route_export::Resource::LogicalUnit(lu)) => {
                                lu.lu.as_ref() == Some(&name(&target))
                            }
                            Some(wire::route_export::Resource::ControlPoint(cp)) => {
                                cp == &name(&target)
                            }
                            None => false,
                        });
                    let lu_target = target.is_some_and(|route| {
                        matches!(
                            route.resource,
                            Some(wire::route_export::Resource::LogicalUnit(_))
                        )
                    });
                    let target = target.map(|route| wire::RouteReference {
                        router_id: ROUTER_ID.to_vec(),
                        epoch: ROUTER_EPOCH.to_vec(),
                        route_id: route.id,
                        route_generation: route.generation,
                    });
                    send(
                        &mut socket,
                        wire::ws_envelope::Body::IncomingOpen(wire::IncomingOpen {
                            circuit_id: circuit,
                            source_router_id: NATIVE_ROUTER.to_vec(),
                            target,
                            source_receive_allowance_bytes: SESSION_ALLOWANCE,
                            source_route: Some(native_ref(if lu_target {
                                NATIVE_LU_ROUTE
                            } else {
                                NATIVE_CP_ROUTE
                            })),
                            profile: wire::CircuitProfile::NativeDlc as i32,
                        }),
                    );
                }
                Ok(Command::Drop) => return,
                Ok(Command::Sync(ack)) => {
                    let _ = ack.send(());
                }
                Err(mpsc::TryRecvError::Empty) => break,
                Err(mpsc::TryRecvError::Disconnected) => return,
            }
        }
        let message = match socket.read() {
            Ok(message) => message,
            Err(tungstenite::Error::Io(error))
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                continue
            }
            Err(_) => return,
        };
        let WsMessage::Binary(payload) = message else {
            continue;
        };
        let Some(body) = wire::WsEnvelope::decode(payload).ok().and_then(|e| e.body) else {
            continue;
        };
        use wire::ws_envelope::Body;
        match body {
            Body::PublishRoutes(snapshot) => {
                router_routes = snapshot.routes.clone();
                let _ = seen.send(Seen::Routes);
                send(
                    &mut socket,
                    Body::OriginRoutes(wire::OriginRouteSnapshot {
                        router_id: SERVICE_ROUTER.to_vec(),
                        snapshot: Some(wire::RouteSnapshot {
                            epoch: SERVICE_EPOCH.to_vec(),
                            revision: {
                                service_revision += 1;
                                service_revision
                            },
                            routes: vec![
                                lu_route(SVC_LU_ROUTE, "SNUSNU.SVC"),
                                lu_route(PRINTER_LU_ROUTE, "SNUSNU.PRINTER"),
                                wire::RouteExport {
                                    network_node: false,
                                    hpr: false,
                                    cp_cp_rebind: false,
                                    native_only: false,
                                    id: SVC_CP_ROUTE,
                                    generation: 1,
                                    resource: Some(wire::route_export::Resource::ControlPoint(
                                        name("SNUSNU.SVC"),
                                    )),
                                },
                                hosted_lu_route(PEER_NET_LU_ROUTE, PEER_NET_LU, PEER_NET_CP),
                                wire::RouteExport {
                                    network_node: false,
                                    hpr: false,
                                    cp_cp_rebind: false,
                                    native_only: false,
                                    id: PEER_NET_CP_ROUTE,
                                    generation: 1,
                                    resource: Some(wire::route_export::Resource::ControlPoint(
                                        name(PEER_NET_CP),
                                    )),
                                },
                            ],
                        }),
                    }),
                );
                if native_peer {
                    send(
                        &mut socket,
                        Body::OriginRoutes(wire::OriginRouteSnapshot {
                            router_id: NATIVE_ROUTER.to_vec(),
                            snapshot: Some(wire::RouteSnapshot {
                                epoch: NATIVE_EPOCH.to_vec(),
                                revision: service_revision,
                                routes: native_routes(),
                            }),
                        }),
                    );
                    send(
                        &mut socket,
                        Body::ManagedCpBindings(wire::ManagedCpBindingSnapshot {
                            schema_version: 2,
                            recipient_epoch: ROUTER_EPOCH.to_vec(),
                            revision: service_revision,
                            bindings: vec![wire::ManagedCpBinding {
                                address_id: vec![0x36; 16],
                                control_point: Some(name(NATIVE_CP)),
                                virtual_mac: NATIVE_MAC.to_vec(),
                                candidates: vec![native_ref(NATIVE_CP_ROUTE)],
                            }],
                            part: 0,
                            complete: true,
                        }),
                    );
                }
            }
            Body::OpenRequest(request)
                if request
                    .target
                    .as_ref()
                    .is_some_and(|target| target.router_id == NATIVE_ROUTER) =>
            {
                let route_id = request.target.as_ref().map_or(0, |t| t.route_id);
                if request.profile != wire::CircuitProfile::NativeDlc as i32 {
                    send(
                        &mut socket,
                        Body::OpenResult(wire::OpenResult {
                            request_id: request.request_id,
                            circuit_id: Vec::new(),
                            accepted: false,
                            peer_receive_allowance_bytes: 0,
                            reason: wire::OpenFailure::Unsupported as i32,
                        }),
                    );
                    let _ = seen.send(Seen::Opened {
                        circuit: Vec::new(),
                        target_lu: (route_id == NATIVE_LU_ROUTE).then(|| NATIVE_LU.to_owned()),
                        accepted: false,
                    });
                    continue;
                }
                next_circuit += 1;
                let mut circuit = vec![0xd0; 16];
                circuit[12..].copy_from_slice(&next_circuit.to_be_bytes());
                received.insert(circuit.clone(), SESSION_ALLOWANCE);
                send(
                    &mut socket,
                    Body::OpenResult(wire::OpenResult {
                        request_id: request.request_id,
                        circuit_id: circuit.clone(),
                        accepted: true,
                        peer_receive_allowance_bytes: SESSION_ALLOWANCE,
                        reason: 0,
                    }),
                );
                let _ = seen.send(Seen::NativeOpened { circuit, route_id });
            }
            Body::OpenRequest(request) => {
                let target_lu = match request.target.as_ref().map(|t| t.route_id) {
                    Some(SVC_LU_ROUTE) => Some("SNUSNU.SVC".to_owned()),
                    Some(PRINTER_LU_ROUTE) => Some("SNUSNU.PRINTER".to_owned()),
                    Some(PEER_NET_LU_ROUTE) => Some(PEER_NET_LU.to_owned()),
                    _ => None,
                };
                if refuse || request.profile != wire::CircuitProfile::SessionV1 as i32 {
                    send(
                        &mut socket,
                        Body::OpenResult(wire::OpenResult {
                            request_id: request.request_id,
                            circuit_id: Vec::new(),
                            accepted: false,
                            peer_receive_allowance_bytes: 0,
                            reason: wire::OpenFailure::Forbidden as i32,
                        }),
                    );
                    let _ = seen.send(Seen::Opened {
                        circuit: Vec::new(),
                        target_lu,
                        accepted: false,
                    });
                    continue;
                }
                next_circuit += 1;
                let mut circuit = vec![0xc0; 16];
                circuit[12..].copy_from_slice(&next_circuit.to_be_bytes());
                received.insert(circuit.clone(), SESSION_ALLOWANCE);
                send(
                    &mut socket,
                    Body::OpenResult(wire::OpenResult {
                        request_id: request.request_id,
                        circuit_id: circuit.clone(),
                        accepted: true,
                        peer_receive_allowance_bytes: SESSION_ALLOWANCE,
                        reason: 0,
                    }),
                );
                let _ = seen.send(Seen::Opened {
                    circuit,
                    target_lu,
                    accepted: true,
                });
            }
            Body::OpenDecision(decision) => {
                if decision.accept {
                    received.insert(decision.circuit_id.clone(), SESSION_ALLOWANCE);
                    send(
                        &mut socket,
                        Body::OpenReady(wire::OpenReady {
                            circuit_id: decision.circuit_id.clone(),
                        }),
                    );
                }
                let _ = seen.send(Seen::Decision {
                    circuit: decision.circuit_id,
                    accept: decision.accept,
                });
            }
            Body::CircuitEvent(event) => {
                let session = match event.event {
                    Some(wire::circuit_event::Event::SessionEvent(session)) => session,
                    Some(native) => {
                        if let wire::circuit_event::Event::SnaInformation(data) = &native {
                            let allowance = received
                                .entry(event.circuit_id.clone())
                                .or_insert(SESSION_ALLOWANCE);
                            *allowance += data.len() as u64;
                            let allowance = *allowance;
                            send(
                                &mut socket,
                                Body::CircuitCredit(wire::CircuitCredit {
                                    circuit_id: event.circuit_id.clone(),
                                    allowance_bytes: allowance,
                                }),
                            );
                        }
                        let _ = seen.send(Seen::Native {
                            circuit: event.circuit_id,
                            event: native,
                        });
                        continue;
                    }
                    None => continue,
                };
                let Some(inner) = session.event else {
                    continue;
                };
                let grant = cost(&inner);
                if grant != 0 {
                    // Grant what was consumed, as the Go printer service does.
                    let allowance = received
                        .entry(event.circuit_id.clone())
                        .or_insert(SESSION_ALLOWANCE);
                    *allowance += grant;
                    let allowance = *allowance;
                    send(
                        &mut socket,
                        Body::CircuitCredit(wire::CircuitCredit {
                            circuit_id: event.circuit_id.clone(),
                            allowance_bytes: allowance,
                        }),
                    );
                }
                let _ = seen.send(Seen::Event {
                    circuit: event.circuit_id,
                    event: inner,
                });
            }
            Body::CircuitClose(close) => {
                let _ = seen.send(Seen::Closed {
                    circuit: close.circuit_id,
                    reset: false,
                });
            }
            Body::CircuitReset(reset) => {
                let _ = seen.send(Seen::Closed {
                    circuit: reset.circuit_id,
                    reset: true,
                });
            }
            _ => {}
        }
    }
}
