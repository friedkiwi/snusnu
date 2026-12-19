//! A native-only peer's circuit to an EE guest's LU (native fallback).
//!
//! A peer that speaks only the native DLC profile, such as a System/36
//! behind an SDLC client, opens one native circuit and runs its whole link
//! on it: XID3, then SNASVCMG, CNOS and its user sessions, each on its own
//! FID2 address pair. An EE guest takes only sessions. This adapter stands
//! in for the link: a virtual CP answers XID3 and waits for LinkReady, and
//! each BIND starts one session that the EE runtime carries relayed, end
//! to end, to the guest. The router answers no session itself.
//!
//! A back-level BIND (unqualified names, no FQPCID) is upgraded on its way
//! to the guest and the guest's answers are put back in the form the peer
//! sent (`router_core::backlevel_bind`). Pacing crosses end to end: a peer
//! IPR becomes one credit and one credit becomes one IPR.

use std::{
    cell::RefCell,
    collections::{HashMap, VecDeque},
    io,
    rc::Rc,
    sync::atomic::{AtomicU64, Ordering},
    time::{SystemTime, UNIX_EPOCH},
};

use router_core::{
    backlevel_bind::{
        downgrade_response, downgrade_unbind, is_back_level_bind, upgrade_bind, BackLevelNames,
    },
    fid2_bind::classify_reduced_bind,
    fixed_pacing::IPR_RH,
    session::{Flow, QualifiedName, SessionEvent, SessionIdentity, SessionUnit},
    xid3::Xid3,
};

use crate::{
    hpr_session_source::{SessionSource, SourceUpdate},
    routing::{RoutePort, RoutedUnit, RouterEvent},
    virtual_native_cp::VirtualNativeCp,
};

/// The FID2 address pair of one session as the peer sends it: DAF, OAF
/// and the ODAI bit.
type SessionKey = (u8, u8, bool);

fn invalid(reason: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, reason.into())
}

fn unit(bytes: &[u8]) -> io::Result<SessionUnit> {
    SessionUnit::from_reduced(bytes).map_err(io::Error::other)
}

static NEXT_PCID: AtomicU64 = AtomicU64::new(1);

/// A procedure correlation ID for an upgraded BIND: unique per router
/// process and per session.
fn next_pcid() -> [u8; 8] {
    let time = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos() as u64;
    (time ^ NEXT_PCID.fetch_add(1, Ordering::Relaxed).rotate_left(40)).to_be_bytes()
}

struct NativeSession {
    inbound: VecDeque<(SourceUpdate, bool)>,
    names: Option<BackLevelNames>,
    closed: bool,
}

/// A session the circuit has started and the EE runtime has yet to take.
pub(crate) struct NewSession {
    pub(crate) identity: SessionIdentity,
    pub(crate) source: NativeCircuitSession,
}

pub(crate) struct NativeCircuit<P: RoutePort> {
    port: P,
    cp: VirtualNativeCp,
    source_lu: QualifiedName,
    source_cp: QualifiedName,
    target_lu: QualifiedName,
    target_cp: QualifiedName,
    router_cp: QualifiedName,
    sessions: HashMap<SessionKey, NativeSession>,
    started: VecDeque<SessionKey>,
    /// A segmented PIU being reassembled, per address pair.
    segments: HashMap<SessionKey, Vec<u8>>,
    closed: bool,
}

impl<P: RoutePort> NativeCircuit<P> {
    /// `local_xid` is the XID3 this router presents to the peer;
    /// `identity` names the peer's LU and CP (from its authenticated route)
    /// and the guest's LU and CP; `router_cp` names the FQPCID of upgraded
    /// BINDs. Call [`NativeCircuit::arm`] once the port has accepted the
    /// incoming Open.
    pub(crate) fn new(
        port: P,
        local_xid: Xid3,
        identity: &SessionIdentity,
        router_cp: QualifiedName,
    ) -> io::Result<Self> {
        let source_cp = identity
            .source_cp
            .clone()
            .ok_or_else(|| invalid("native circuit source has no CP"))?;
        let target_cp = identity
            .target_cp
            .clone()
            .ok_or_else(|| invalid("native circuit target has no CP"))?;
        let local_cp = local_xid
            .cp_name()
            .map_err(|_| invalid("native circuit XID3 has no CP name"))?;
        // The peer may be a fixed secondary (an SDLC station defined
        // secondary): complement its role.
        let mut cp = VirtualNativeCp::new(local_xid, &local_cp, &source_cp.to_string())?;
        cp.follow_peer_role();
        Ok(Self {
            port,
            cp,
            source_lu: identity.source_lu.clone(),
            source_cp,
            target_lu: identity.target_lu.clone(),
            target_cp,
            router_cp,
            sessions: HashMap::new(),
            started: VecDeque::new(),
            segments: HashMap::new(),
            closed: false,
        })
    }

    /// Send the first null XID3, which starts the exchange on the circuit.
    pub(crate) fn arm(&mut self) -> io::Result<()> {
        let pdu = self.cp.prepare_active_null_xid()?;
        if !self.port.send(RoutedUnit::DlcType1(pdu.clone()))? {
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "no Type1 circuit credit",
            ));
        }
        self.cp.confirm_sent(&pdu)?;
        self.port.flush()
    }

    pub(crate) fn is_closed(&self) -> bool {
        self.closed
    }

    /// Whether every session started on the circuit has ended.
    pub(crate) fn idle(&self) -> bool {
        self.sessions.values().all(|session| session.closed)
    }

    /// Read the circuit: answer XID3, note LinkReady and queue each PIU for
    /// its session.
    pub(crate) fn pump(&mut self) -> io::Result<()> {
        if self.closed {
            return Ok(());
        }
        let _ = self.port.take_completed_information_count();
        let mut events = self.port.poll(true)?.unwrap_or_default();
        events.extend(self.port.tick()?);
        for event in events {
            self.event(event)?;
        }
        self.port.flush()
    }

    fn event(&mut self, event: RouterEvent) -> io::Result<()> {
        match event {
            RouterEvent::Unit(RoutedUnit::DlcType1(pdu)) => {
                if let Some(response) = self.cp.receive_type1(&pdu)? {
                    if !self.port.send(RoutedUnit::DlcType1(response.clone()))? {
                        return Err(io::Error::new(
                            io::ErrorKind::WouldBlock,
                            "native Type1 egress full",
                        ));
                    }
                    self.cp.confirm_sent(&response)?;
                }
            }
            RouterEvent::Ready => self.cp.receive_link_ready()?,
            RouterEvent::Unit(RoutedUnit::SnaInformation(frame)) => {
                let consumed = match self.reassemble(frame)? {
                    Some(piu) => !self.information(&piu)?,
                    None => true,
                };
                if consumed {
                    self.port.on_downstream_completed(1)?;
                }
            }
            RouterEvent::Closed | RouterEvent::TimedOut => self.close_all(),
            RouterEvent::ManagedMac(_) => {}
            _ => return Err(invalid("unsupported native circuit event")),
        }
        Ok(())
    }

    /// A whole PIU, or `None` while a segmented one is incomplete
    /// (FID2 mapping field, TH byte 0 bits 4-5: 11 whole, 10 first, 00
    /// middle, 01 last; later segments carry only the TH and RU bytes).
    fn reassemble(&mut self, frame: Vec<u8>) -> io::Result<Option<Vec<u8>>> {
        if frame.len() < 6 || frame[0] & 0xf0 != 0x20 {
            return Err(invalid("native circuit PIU is not FID2"));
        }
        let key = (frame[2], frame[3], frame[0] & 2 != 0);
        match (frame[0] >> 2) & 3 {
            3 => Ok(Some(frame)),
            2 => {
                self.segments.insert(key, frame);
                Ok(None)
            }
            mpf => {
                let whole = self
                    .segments
                    .get_mut(&key)
                    .ok_or_else(|| invalid("native PIU segment without a first segment"))?;
                whole.extend_from_slice(&frame[6..]);
                if mpf == 0 {
                    return Ok(None);
                }
                let mut piu = self.segments.remove(&key).unwrap();
                piu[0] |= 0x0c;
                Ok(Some(piu))
            }
        }
    }

    /// Queue one PIU for its session. False means it was consumed here.
    fn information(&mut self, piu: &[u8]) -> io::Result<bool> {
        if !self.cp.ready() {
            return Err(invalid("native PIU before the link is ready"));
        }
        if piu.len() < 9 || piu[0] & 0xf0 != 0x20 {
            return Err(invalid("native circuit PIU is not FID2"));
        }
        let key = (piu[2], piu[3], piu[0] & 2 != 0);
        let rh = &piu[6..9];
        let ru = &piu[9..];
        let expedited = piu[0] & 1 != 0;
        if rh[0] & 0xe0 == 0x60 && ru.first() == Some(&0x31) {
            self.bind(key, piu)?;
            return Ok(true);
        }
        let Some(session) = self
            .sessions
            .get_mut(&key)
            .filter(|session| !session.closed)
        else {
            tracing::warn!(
                daf = key.0,
                oaf = key.1,
                odai = key.2,
                "native PIU for no session dropped"
            );
            return Ok(false);
        };
        let event = if rh == IPR_RH && !expedited {
            SessionEvent::Credit {
                normal: 1,
                expedited: 0,
            }
        } else if rh[0] & 0x60 == 0x60 && ru.first() == Some(&0x32) {
            SessionEvent::Unbind(unit(&piu[4..])?)
        } else {
            SessionEvent::Information {
                flow: if expedited {
                    Flow::Expedited
                } else {
                    Flow::Normal
                },
                unit: unit(&piu[4..])?,
            }
        };
        let response_to_unbind = rh[0] & 0x80 != 0 && ru.first() == Some(&0x32);
        session
            .inbound
            .push_back((SourceUpdate::Event(event), true));
        if response_to_unbind {
            session.inbound.push_back((SourceUpdate::Closed, false));
        }
        Ok(true)
    }

    fn bind(&mut self, key: SessionKey, piu: &[u8]) -> io::Result<()> {
        if self
            .sessions
            .get(&key)
            .is_some_and(|session| !session.closed)
        {
            return Err(invalid("native BIND on an address that has a session"));
        }
        let ru = &piu[9..];
        let (ru, names) = if is_back_level_bind(ru) {
            let (ru, names) = upgrade_bind(
                ru,
                &self.source_lu.netid,
                &self.target_lu.netid,
                next_pcid(),
                &self.router_cp,
            )
            .map_err(io::Error::other)?;
            (ru, Some(names))
        } else {
            (ru.to_vec(), None)
        };
        let mut reduced = piu[4..9].to_vec();
        reduced.extend_from_slice(&ru);
        let bind = unit(&reduced)?;
        let identity = classify_reduced_bind(bind.rh().try_into().unwrap(), bind.ru())
            .map_err(io::Error::other)?
            .ok_or_else(|| invalid("native BIND has no identity"))?;
        if identity.plu != self.source_lu.to_string() || identity.slu != self.target_lu.to_string()
        {
            return Err(invalid(format!(
                "native BIND {} -> {} differs from the circuit's routes {} -> {}",
                identity.plu, identity.slu, self.source_lu, self.target_lu
            )));
        }
        let mut inbound = VecDeque::new();
        inbound.push_back((SourceUpdate::Event(SessionEvent::BindRequest(bind)), true));
        self.sessions.insert(
            key,
            NativeSession {
                inbound,
                names,
                closed: false,
            },
        );
        self.started.push_back(key);
        Ok(())
    }

    fn close_all(&mut self) {
        self.closed = true;
        for session in self.sessions.values_mut().filter(|session| !session.closed) {
            session.inbound.push_back((SourceUpdate::Closed, false));
        }
    }

    fn identity(&self) -> io::Result<SessionIdentity> {
        SessionIdentity::new(self.source_lu.clone(), self.target_lu.clone())
            .with_control_points(Some(self.source_cp.clone()), Some(self.target_cp.clone()))
            .map_err(io::Error::other)
    }

    fn poll_session(&mut self, key: SessionKey) -> Option<SourceUpdate> {
        self.sessions
            .get(&key)
            .and_then(|session| session.inbound.front())
            .map(|(update, _)| update.clone())
    }

    fn complete_session(&mut self, key: SessionKey) -> io::Result<()> {
        let session = self
            .sessions
            .get_mut(&key)
            .ok_or_else(|| invalid("native session gone"))?;
        let (update, from_piu) = session
            .inbound
            .pop_front()
            .ok_or_else(|| invalid("native session has no event to complete"))?;
        if update == SourceUpdate::Closed {
            session.closed = true;
        }
        if from_piu {
            self.port.on_downstream_completed(1)?;
        }
        Ok(())
    }

    /// Send one fabric event to the peer as native PIUs. False means
    /// backpressure.
    fn send_session(&mut self, key: SessionKey, event: &SessionEvent) -> io::Result<bool> {
        let session = self
            .sessions
            .get_mut(&key)
            .ok_or_else(|| invalid("native session gone"))?;
        let (daf, oaf, odai) = key;
        let th = |expedited: bool| {
            vec![
                0x2c | u8::from(expedited) | (u8::from(odai) << 1),
                0,
                oaf,
                daf,
            ]
        };
        let mut pius = Vec::new();
        match event {
            SessionEvent::BindResult { accepted, unit } => {
                let mut piu = th(true);
                piu.extend_from_slice(&unit.as_reduced()[..5]);
                match (&session.names, accepted) {
                    (Some(names), true) => {
                        piu.extend(downgrade_response(unit.ru(), names).map_err(io::Error::other)?)
                    }
                    _ => piu.extend_from_slice(unit.ru()),
                }
                if !accepted {
                    session.closed = true;
                }
                pius.push(piu);
            }
            SessionEvent::Information { flow, unit } => {
                let mut piu = th(*flow == Flow::Expedited);
                piu.extend_from_slice(unit.as_reduced());
                pius.push(piu);
            }
            SessionEvent::Unbind(unit) => {
                let mut piu = th(true);
                piu.extend_from_slice(&unit.as_reduced()[..5]);
                if session.names.is_some() && unit.rh()[0] & 0x80 == 0 {
                    piu.extend(downgrade_unbind(unit.ru()).map_err(io::Error::other)?);
                } else {
                    piu.extend_from_slice(unit.ru());
                }
                if unit.rh()[0] & 0x80 != 0 {
                    session.closed = true;
                }
                pius.push(piu);
            }
            SessionEvent::Credit { normal, .. } => {
                for _ in 0..*normal {
                    let mut piu = th(false);
                    piu.extend_from_slice(&[0, 0]);
                    piu.extend_from_slice(&IPR_RH);
                    pius.push(piu);
                }
            }
            SessionEvent::BindRequest(_) => return Err(invalid("BIND toward a native peer")),
            SessionEvent::Reset => {
                session.closed = true;
            }
        }
        for piu in pius {
            if !self.port.send(RoutedUnit::SnaInformation(piu))? {
                return Ok(false);
            }
        }
        self.port.flush()?;
        Ok(true)
    }
}

/// Shared ownership of a circuit and its sessions within the EE runtime.
pub(crate) struct SharedNativeCircuit<P: RoutePort>(Rc<RefCell<NativeCircuit<P>>>);

impl<P: RoutePort + 'static> SharedNativeCircuit<P> {
    pub(crate) fn new(circuit: NativeCircuit<P>) -> Self {
        Self(Rc::new(RefCell::new(circuit)))
    }

    pub(crate) fn pump(&self) -> io::Result<()> {
        self.0.borrow_mut().pump()
    }

    pub(crate) fn is_finished(&self) -> bool {
        let circuit = self.0.borrow();
        circuit.is_closed() && circuit.idle()
    }

    /// The sessions started since the last call, each as a source for the
    /// EE runtime.
    pub(crate) fn take_started(&self) -> io::Result<Vec<NewSession>> {
        let mut circuit = self.0.borrow_mut();
        let identity = circuit.identity()?;
        let keys: Vec<SessionKey> = circuit.started.drain(..).collect();
        Ok(keys
            .into_iter()
            .map(|key| NewSession {
                identity: identity.clone(),
                source: NativeCircuitSession {
                    circuit: Rc::clone(&self.0) as Rc<RefCell<dyn CircuitSessions>>,
                    key,
                },
            })
            .collect())
    }
}

/// The session side of a circuit, independent of its port type.
trait CircuitSessions {
    fn pump(&mut self) -> io::Result<()>;
    fn poll_session(&mut self, key: SessionKey) -> Option<SourceUpdate>;
    fn complete_session(&mut self, key: SessionKey) -> io::Result<()>;
    fn send_session(&mut self, key: SessionKey, event: &SessionEvent) -> io::Result<bool>;
    fn close_session(&mut self, key: SessionKey);
}

impl<P: RoutePort> CircuitSessions for NativeCircuit<P> {
    fn pump(&mut self) -> io::Result<()> {
        NativeCircuit::pump(self)
    }
    fn poll_session(&mut self, key: SessionKey) -> Option<SourceUpdate> {
        NativeCircuit::poll_session(self, key)
    }
    fn complete_session(&mut self, key: SessionKey) -> io::Result<()> {
        NativeCircuit::complete_session(self, key)
    }
    fn send_session(&mut self, key: SessionKey, event: &SessionEvent) -> io::Result<bool> {
        NativeCircuit::send_session(self, key, event)
    }
    fn close_session(&mut self, key: SessionKey) {
        if let Some(session) = self.sessions.get_mut(&key) {
            session.closed = true;
            session.inbound.clear();
        }
    }
}

/// One session of a native circuit, as the EE runtime's source.
pub(crate) struct NativeCircuitSession {
    circuit: Rc<RefCell<dyn CircuitSessions>>,
    key: SessionKey,
}

impl SessionSource for NativeCircuitSession {
    fn poll(&mut self) -> io::Result<Option<SourceUpdate>> {
        let mut circuit = self.circuit.borrow_mut();
        if let Some(update) = circuit.poll_session(self.key) {
            return Ok(Some(update));
        }
        circuit.pump()?;
        Ok(circuit.poll_session(self.key))
    }

    fn complete_received(&mut self, _charge: bool) -> io::Result<()> {
        self.circuit.borrow_mut().complete_session(self.key)
    }

    fn send(&mut self, event: &SessionEvent) -> io::Result<bool> {
        self.circuit.borrow_mut().send_session(self.key, event)
    }

    fn close(&mut self) -> io::Result<()> {
        self.circuit.borrow_mut().close_session(self.key);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{auto_gateway_runtime::virtual_xid, native_len_fixture::len_nrm_xid3_pdu};
    use transport_ws::wire;

    #[derive(Default)]
    struct State {
        inbound: Vec<RouterEvent>,
        type1: Vec<Vec<u8>>,
        information: Vec<Vec<u8>>,
        completed_downstream: usize,
    }

    struct FakePort(Rc<RefCell<State>>);

    impl RoutePort for FakePort {
        fn poll(&mut self, _: bool) -> io::Result<Option<Vec<RouterEvent>>> {
            let events = std::mem::take(&mut self.0.borrow_mut().inbound);
            Ok((!events.is_empty()).then_some(events))
        }
        fn tick(&mut self) -> io::Result<Vec<RouterEvent>> {
            Ok(Vec::new())
        }
        fn send(&mut self, unit: RoutedUnit) -> io::Result<bool> {
            match unit {
                RoutedUnit::DlcType1(pdu) => self.0.borrow_mut().type1.push(pdu),
                RoutedUnit::SnaInformation(piu) => self.0.borrow_mut().information.push(piu),
                _ => return Err(invalid("unexpected fake route unit")),
            }
            Ok(true)
        }
        fn has_capacity(&self) -> bool {
            true
        }
        fn on_downstream_completed(&mut self, count: usize) -> io::Result<()> {
            self.0.borrow_mut().completed_downstream += count;
            Ok(())
        }
        fn set_ingress_busy(&mut self, _: bool) -> io::Result<()> {
            Ok(())
        }
        fn on_peer_ready(&mut self) -> io::Result<()> {
            Ok(())
        }
        fn disconnect(&mut self) -> io::Result<()> {
            Ok(())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    fn q(netid: &str, name: &str) -> QualifiedName {
        QualifiedName::new(netid, name).unwrap()
    }

    fn hex(s: &str) -> Vec<u8> {
        let s: String = s.split_whitespace().collect();
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    // SSP's back-level BINDs from SIM36 to SWANKY, in the captured form.
    const SIM36: &str = "E2 C9 D4 F3 F6 40 40 40";
    const SWANKY: &str = "E2 E6 C1 D5 D2 E8 40 40";

    fn ssp_bind(mode: &str, sizes: &str) -> Vec<u8> {
        hex(&format!(
            "31 00 13 07 B0 B0 50 B1 07 00 {sizes} 80 07 06 02 00 00 00 00 00 00 00 08 23 00 00
             08 {SIM36} 1B 00 09 02 {mode} 05 03 00 04 C6 10 09 04 {SIM36} 00 08 {SWANKY}"
        ))
    }

    fn snasvcmg() -> Vec<u8> {
        ssp_bind("E2 D5 C1 E2 E5 C3 D4 C7", "85 85")
    }

    fn blank() -> Vec<u8> {
        ssp_bind("40 40 40 40 40 40 40 40", "87 87")
    }

    /// A PIU from the peer on address pair `daf`/`oaf` (ODAI 0).
    fn piu(expedited: bool, daf: u8, oaf: u8, snf: u16, rh: [u8; 3], ru: &[u8]) -> Vec<u8> {
        let mut piu = vec![0x2c | u8::from(expedited), 0, daf, oaf];
        piu.extend_from_slice(&snf.to_be_bytes());
        piu.extend_from_slice(&rh);
        piu.extend_from_slice(ru);
        piu
    }

    fn circuit() -> (SharedNativeCircuit<FakePort>, Rc<RefCell<State>>) {
        let state = Rc::new(RefCell::new(State::default()));
        let xid = virtual_xid(
            &wire::SnaName {
                netid: "CYBER".into(),
                name: "SWANKY".into(),
            },
            b"",
            None,
            Some("FFF12345"),
            1,
        )
        .unwrap();
        let identity = SessionIdentity::new(q("CYBER", "SIM36"), q("CYBER", "SWANKY"))
            .with_control_points(Some(q("CYBER", "SIM36")), Some(q("CYBER", "SWANKY")))
            .unwrap();
        let mut circuit = NativeCircuit::new(
            FakePort(Rc::clone(&state)),
            xid,
            &identity,
            q("SNUSNU", "SVC"),
        )
        .unwrap();
        circuit.arm().unwrap();
        assert_eq!(state.borrow().type1.len(), 1, "null XID3 sent");
        let shared = SharedNativeCircuit::new(circuit);
        state
            .borrow_mut()
            .inbound
            .push(RouterEvent::Unit(RoutedUnit::DlcType1(len_nrm_xid3_pdu(
                0x10, true,
            ))));
        shared.pump().unwrap();
        assert_eq!(state.borrow().type1.len(), 2, "XID3 answered");
        state.borrow_mut().inbound.push(RouterEvent::Ready);
        shared.pump().unwrap();
        (shared, state)
    }

    fn take(source: &mut NativeCircuitSession) -> SessionEvent {
        let Some(SourceUpdate::Event(event)) = source.poll().unwrap() else {
            panic!("no event");
        };
        source.complete_received(true).unwrap();
        event
    }

    #[test]
    fn ssp_sessions_cross_upgraded_and_come_back_in_its_form() {
        let (circuit, state) = circuit();
        // SNASVCMG on 01/02 and a blank-mode user session on 01/03 at once.
        state.borrow_mut().inbound.extend([
            RouterEvent::Unit(RoutedUnit::SnaInformation(piu(
                true,
                1,
                2,
                1,
                [0x6b, 0x80, 0],
                &snasvcmg(),
            ))),
            RouterEvent::Unit(RoutedUnit::SnaInformation(piu(
                true,
                1,
                3,
                1,
                [0x6b, 0x80, 0],
                &blank(),
            ))),
        ]);
        circuit.pump().unwrap();
        let mut started = circuit.take_started().unwrap();
        assert_eq!(started.len(), 2);
        let NewSession {
            identity,
            source: mut management,
        } = started.remove(0);
        let NewSession {
            source: mut user, ..
        } = started.remove(0);
        assert_eq!(identity.source_lu.to_string(), "CYBER.SIM36");
        assert_eq!(identity.target_cp, Some(q("CYBER", "SWANKY")));

        // The guest sees qualified names and an FQPCID naming the router.
        let SessionEvent::BindRequest(bind) = take(&mut management) else {
            panic!()
        };
        let parsed = classify_reduced_bind(bind.rh().try_into().unwrap(), bind.ru())
            .unwrap()
            .unwrap();
        assert_eq!(
            (parsed.plu.as_str(), parsed.slu.as_str()),
            ("CYBER.SIM36", "CYBER.SWANKY")
        );
        assert!(router_core::bind_profile::bind_fqpcid(bind.ru()).is_some());
        let SessionEvent::BindRequest(user_bind) = take(&mut user) else {
            panic!()
        };

        // The guest's positive response returns in SSP's form, on the
        // swapped address pair.
        let mut response = bind.as_reduced().to_vec();
        response[2] = 0xeb;
        response.extend(hex("2C 0A 01 08 7B C3 D6 D5 D5 C5 C3 E3"));
        let result = SessionEvent::BindResult {
            accepted: true,
            unit: unit(&response).unwrap(),
        };
        assert!(management.send(&result).unwrap());
        let sent = state.borrow().information.last().unwrap().clone();
        assert_eq!(sent[..9], [0x2d, 0, 2, 1, 0, 1, 0xeb, 0x80, 0]);
        assert_eq!(sent[9..], snasvcmg()[..]);

        // Data, pacing and expedited flow.
        let mut user_response = user_bind.as_reduced().to_vec();
        user_response[2] = 0xeb;
        assert!(user
            .send(&SessionEvent::BindResult {
                accepted: true,
                unit: unit(&user_response).unwrap()
            })
            .unwrap());
        state.borrow_mut().inbound.extend([
            RouterEvent::Unit(RoutedUnit::SnaInformation(piu(
                false,
                1,
                3,
                2,
                [0x03, 0x91, 0x20],
                &[1, 2, 3],
            ))),
            RouterEvent::Unit(RoutedUnit::SnaInformation(piu(false, 1, 3, 0, IPR_RH, &[]))),
        ]);
        let SessionEvent::Information {
            flow: Flow::Normal,
            unit: data,
        } = take(&mut user)
        else {
            panic!()
        };
        assert_eq!(data.as_reduced(), &[0, 2, 0x03, 0x91, 0x20, 1, 2, 3][..]);
        assert_eq!(
            take(&mut user),
            SessionEvent::Credit {
                normal: 1,
                expedited: 0
            }
        );
        let before = state.borrow().information.len();
        assert!(user
            .send(&SessionEvent::Credit {
                normal: 2,
                expedited: 0
            })
            .unwrap());
        let information = state.borrow().information.clone();
        assert_eq!(information.len(), before + 2);
        assert_eq!(information[before], [0x2c, 0, 3, 1, 0, 0, 0x83, 1, 0]);

        // The guest ends the user session: SSP gets the two-byte UNBIND,
        // and its response closes the session.
        let unbind = unit(&hex("00 03 6B 80 00 32 0F 35 06 08 A0 00 00 60 0C")).unwrap();
        assert!(user.send(&SessionEvent::Unbind(unbind)).unwrap());
        assert_eq!(
            state.borrow().information.last().unwrap()[..],
            [0x2d, 0, 3, 1, 0, 3, 0x6b, 0x80, 0, 0x32, 0x0f]
        );
        state
            .borrow_mut()
            .inbound
            .push(RouterEvent::Unit(RoutedUnit::SnaInformation(piu(
                true,
                1,
                3,
                3,
                [0xeb, 0x80, 0],
                &[0x32],
            ))));
        assert!(matches!(take(&mut user), SessionEvent::Unbind(_)));
        assert_eq!(user.poll().unwrap(), Some(SourceUpdate::Closed));
        user.complete_received(false).unwrap();

        // The circuit closing ends the remaining session.
        assert!(!circuit.is_finished());
        state.borrow_mut().inbound.push(RouterEvent::Closed);
        assert_eq!(management.poll().unwrap(), Some(SourceUpdate::Closed));
        management.complete_received(false).unwrap();
        assert!(circuit.is_finished());
        assert!(state.borrow().completed_downstream >= 4);
    }

    #[test]
    fn a_bind_naming_another_lu_fails_the_circuit() {
        let (circuit, state) = circuit();
        let mut other = blank();
        // SLU OTHER instead of SWANKY.
        let len = other.len();
        other[len - 8..].copy_from_slice(&hex("D6 E3 C8 C5 D9 40 40 40"));
        state
            .borrow_mut()
            .inbound
            .push(RouterEvent::Unit(RoutedUnit::SnaInformation(piu(
                true,
                1,
                3,
                1,
                [0x6b, 0x80, 0],
                &other,
            ))));
        assert!(circuit.pump().is_err());
    }

    #[test]
    fn a_segmented_bind_is_reassembled() {
        let (circuit, state) = circuit();
        let whole = piu(true, 1, 3, 1, [0x6b, 0x80, 0], &blank());
        let mut first = whole[..40].to_vec();
        first[0] = (first[0] & !0x0c) | 0x08;
        let mut middle = whole[..6].to_vec();
        middle[0] &= !0x0c;
        middle.extend_from_slice(&whole[40..60]);
        let mut last = whole[..6].to_vec();
        last[0] = (last[0] & !0x0c) | 0x04;
        last.extend_from_slice(&whole[60..]);
        state.borrow_mut().inbound.extend(
            [first, middle, last].map(|frame| RouterEvent::Unit(RoutedUnit::SnaInformation(frame))),
        );
        circuit.pump().unwrap();
        let mut started = circuit.take_started().unwrap();
        assert_eq!(started.len(), 1);
        assert!(matches!(
            take(&mut started[0].source),
            SessionEvent::BindRequest(_)
        ));
        assert_eq!(state.borrow().completed_downstream, 3);
    }

    #[test]
    fn a_piu_for_no_session_is_dropped() {
        let (circuit, state) = circuit();
        state
            .borrow_mut()
            .inbound
            .push(RouterEvent::Unit(RoutedUnit::SnaInformation(piu(
                false,
                1,
                9,
                1,
                [0x03, 0x91, 0x20],
                &[1],
            ))));
        circuit.pump().unwrap();
        assert!(circuit.take_started().unwrap().is_empty());
        assert_eq!(state.borrow().completed_downstream, 1);
    }
}
