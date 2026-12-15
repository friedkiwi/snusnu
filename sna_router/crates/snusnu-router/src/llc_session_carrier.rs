//! LLC session carrier: one LLC2 association with an IBM i guest, every
//! LU-LU session on it relayed on its own SessionV1 circuit.
//!
//! The router presents the concentrator CP (`target_cp`) on the guest's
//! LAN: it answers XID3 with the identity the concentrator's native 5494
//! controller used (CP `SNUSNU.SVC`, node X'FFF12346', fixed secondary,
//! Product Set ID 5494-002), so the guest's APPC controller (`ADPTADR` =
//! the CP's managed virtual MAC) is configured exactly as before. After
//! XID3 activation and LLC2 contact, FID2 PIUs are demultiplexed by
//! (ODAI, DAF, OAF), as `rws/fid2adapter.go` does:
//!
//! * a BIND on free addresses starts a session; the router opens one
//!   SessionV1 circuit from the guest LU route (BIND PLU) to the BIND SLU;
//! * a concentrator IncomingOpen toward the guest LU starts a session the
//!   other way; its BIND gets an LFSID with ODAI=1, X'0200' for SNASVCMG
//!   and X'0201' for other modes when free, as V5R4 accepted from the 5494;
//! * segmented PIUs are reassembled per session flow and outbound PIUs are
//!   segmented to the guest's maximum BTU (at most 1496 bytes).
//!
//! Nothing is answered on behalf of the concentrator: SNASVCMG and CNOS are
//! relayed end to end. Session pacing is FID2 session pacing, end to end;
//! see `router_core::session_pacing`.

use std::{
    collections::{BTreeMap, HashMap},
    io,
    sync::atomic::Ordering,
    thread,
    time::{Duration, Instant},
};

use router_core::{
    bind_profile::clamp_ru_sizes,
    fid2_bind::classify_reduced_bind,
    llc2::State,
    session::QualifiedName,
    session_pacing::CarrierPacing,
    xid3::{Role, Xid3},
    xid3_activation::{FixedRoleActivation, Phase},
    xid3_dial::Xid3Dialer,
};
use transport_ws::wire;

use crate::{
    backoff::Backoff,
    endpoint::{Endpoint, Event},
    remote::AutoWsHub,
    session_relay::{
        classify, cleanup_unbind, negative_response, PartnerUnit, RelayedSession, UnitKind,
        SENSE_RESOURCE_UNAVAILABLE,
    },
};

/// The XID3 the concentrator's 5494 controller answered IBM i's null XID
/// with over LLC (rws `XID("SNUSNU.SVC", FFF12346)`, captured 2026-11-30).
const PRINTER_XID3: &str = "3249fff123460000b08800000000000001010b400005d80000000001000e0bf4e2d5e4e2d5e44be2e5c30e04f7e2e5c3101700161101130012f5f4f9f4f0f0f2f0f0f0f0f0f0f0f0f1";
/// Largest BTU the router sends or accepts, as the native 5494 path.
const MAX_BTU: usize = 1496;
/// A whole PIU: a 1536-byte RU plus TH and RH.
const MAX_PIU: usize = 1536 + 9;
/// Largest RU (X'C7', 1536 bytes) either side of a relayed session may
/// send on this link: every BIND relayed through the carrier, in either
/// direction, has its maximum RU sizes lowered to this, so no negotiated
/// RU exceeds what `Reassembler` takes (`MAX_PIU`).
const MAX_RU_SIZE: u8 = 0xc7;
/// Live sessions on one LLC association.
const MAX_SESSIONS: usize = 64;
/// Sense X'0806': resource unknown (BIND for an LU the router cannot reach).
const SENSE_RESOURCE_UNKNOWN: [u8; 4] = [0x08, 0x06, 0, 0];
/// A circuit lost while bound gets a cleanup UNBIND; its response is
/// awaited this long before the addresses are reused.
const CLEANUP_WAIT: Duration = Duration::from_secs(30);
const CONNECT_BARRIER: Duration = Duration::from_millis(200);
/// Bytes queued toward one circuit above which the guest is not read.
const MAX_CIRCUIT_BACKLOG: usize = 64 * 1024;

fn invalid(reason: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, reason.into())
}

fn hex(value: &str) -> Vec<u8> {
    (0..value.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&value[i..i + 2], 16).expect("constant hex"))
        .collect()
}

/// The local XID3 presented for `cp`: the 5494 controller identity with the
/// configured CP name.
pub(crate) fn controller_xid3(cp: &QualifiedName) -> io::Result<Xid3> {
    let mut xid = Xid3::decode(&hex(PRINTER_XID3)).map_err(|e| invalid(e.to_string()))?;
    let name = cp.to_string();
    xid.set_cp_name(&name).map_err(|e| invalid(e.to_string()))?;
    if name == NETWORK_NODE_SERVER {
        xid.set_network_node();
    }
    Ok(xid)
}

/// The XID3 activation of an association: with network node guests
/// enabled, a guest network node gets SNUSNU.SVC's end node image.
fn svc_activation(local_xid: &Xid3) -> io::Result<FixedRoleActivation> {
    let mut activation = FixedRoleActivation::new(local_xid.clone())
        .map_err(|e| invalid(format!("local XID3: {e:?}")))?;
    if crate::network_node_guests() {
        activation.allow_end_node_image();
    }
    Ok(activation)
}

/// The concentrator's CP, presented as the APPN network node server of the
/// guests that list it in their network attributes (NETSERVER). Its
/// associations also carry LU-LU sessions to LUs it does not host: the
/// concentrator routes them on.
pub(crate) const NETWORK_NODE_SERVER: &str = "SNUSNU.SVC";

/// The LU whose circuit carries a guest's BIND for `target` on an
/// association that presents `presented_cp`: on the network node server's
/// association, a BIND for an LU it does not host goes to the server's own
/// LU, which routes the session on (the guest's route selection vector
/// names the server as the next hop); any other BIND goes to its target.
pub(crate) fn circuit_target(
    presented_cp: &QualifiedName,
    hub: &AutoWsHub,
    target: &QualifiedName,
) -> io::Result<QualifiedName> {
    if presented_cp.to_string() != NETWORK_NODE_SERVER || target == presented_cp {
        return Ok(target.clone());
    }
    let hosting = hub
        .resolve_lu(&wire_name(target))?
        .and_then(|(_, hosting_cp)| hosting_cp);
    if hosting.as_ref() == Some(&wire_name(presented_cp)) {
        Ok(target.clone())
    } else {
        Ok(presented_cp.clone())
    }
}

/// A FID2 session as its inbound PIUs carry it: ODAI and the DAF/OAF of
/// the guest's sends. The router's sends swap DAF and OAF.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub(crate) struct Fid2Key {
    odai: bool,
    daf: u8,
    oaf: u8,
}

impl Fid2Key {
    fn of(th: &[u8]) -> Self {
        Self {
            odai: th[0] & 0x02 != 0,
            daf: th[2],
            oaf: th[3],
        }
    }
}

/// Encode a reduced unit as one whole FID2 PIU on `key`.
fn fid2_piu(key: Fid2Key, unit: &PartnerUnit) -> io::Result<Vec<u8>> {
    if unit.reduced.len() < 5 {
        return Err(invalid("reduced unit too short"));
    }
    let mut th0 = 0x2c;
    if key.odai {
        th0 |= 0x02;
    }
    if unit.expedited {
        th0 |= 0x01;
    }
    let mut piu = vec![th0, 0, key.oaf, key.daf, unit.reduced[0], unit.reduced[1]];
    piu.extend_from_slice(&unit.reduced[2..]);
    Ok(piu)
}

/// Split a whole FID2 PIU into BTUs of at most `max_btu` bytes.
pub(crate) fn segment(piu: Vec<u8>, max_btu: usize) -> Vec<Vec<u8>> {
    if piu.len() <= max_btu {
        return vec![piu];
    }
    let th = piu[..6].to_vec();
    let mut first = piu[..max_btu].to_vec();
    first[0] = (first[0] & !0x0c) | 0x08;
    let mut out = vec![first];
    let mut rest = &piu[max_btu..];
    while !rest.is_empty() {
        let n = rest.len().min(max_btu - 6);
        let mut next = th.clone();
        next.extend_from_slice(&rest[..n]);
        rest = &rest[n..];
        next[0] &= !0x0c;
        if rest.is_empty() {
            next[0] |= 0x04;
        }
        out.push(next);
    }
    out
}

/// Per-flow FID2 reassembly (ODAI, EFI, DAF, OAF).
#[derive(Default)]
pub(crate) struct Reassembler {
    pending: HashMap<(u8, u8, u8), Vec<u8>>,
}

impl Reassembler {
    pub(crate) fn feed(&mut self, btu: &[u8]) -> io::Result<Option<Vec<u8>>> {
        if btu.len() < 6 || btu[0] >> 4 != 2 {
            return Err(invalid("not a FID2 BTU"));
        }
        let key = (btu[0] & 0x03, btu[2], btu[3]);
        match btu[0] & 0x0c {
            0x0c => {
                if self.pending.remove(&key).is_some() {
                    return Err(invalid("whole PIU inside a segmented one"));
                }
                Ok(Some(btu.to_vec()))
            }
            0x08 => {
                if btu.len() < 9 || self.pending.len() >= MAX_SESSIONS * 2 {
                    return Err(invalid("invalid first segment"));
                }
                if self.pending.insert(key, btu.to_vec()).is_some() {
                    return Err(invalid("first segment inside a segmented PIU"));
                }
                Ok(None)
            }
            mpf => {
                let Some(partial) = self.pending.get_mut(&key) else {
                    return Err(invalid("segment without a first segment"));
                };
                if partial[4..6] != btu[4..6] || partial.len() + btu.len() - 6 > MAX_PIU {
                    self.pending.remove(&key);
                    return Err(invalid("segment does not continue its PIU"));
                }
                partial.extend_from_slice(&btu[6..]);
                if mpf == 0x00 {
                    return Ok(None);
                }
                let mut whole = self.pending.remove(&key).unwrap();
                whole[0] |= 0x0c;
                Ok(Some(whole))
            }
        }
    }

    pub(crate) fn clear(&mut self) {
        self.pending.clear();
    }
}

/// The LLC operations the carrier needs; `Endpoint` provides them on a
/// real interface and tests provide a scripted guest.
pub(crate) trait LlcLink {
    fn poll(&mut self, can_accept_information: bool) -> io::Result<Option<Vec<Event>>>;
    fn tick(&mut self) -> io::Result<Vec<Event>>;
    fn send_type1(&mut self, pdu: &[u8]) -> io::Result<()>;
    fn queue_information(&mut self, information: Vec<u8>) -> io::Result<bool>;
    fn queued_information(&self) -> usize;
    fn state(&self) -> State;
    fn set_connect_allowed(&mut self, allowed: bool) -> io::Result<()>;
    fn begin_connect_after(&mut self, delay: Duration);
    fn disconnect(&mut self) -> io::Result<()>;
}

impl LlcLink for Endpoint {
    fn poll(&mut self, can_accept_information: bool) -> io::Result<Option<Vec<Event>>> {
        Endpoint::poll(self, can_accept_information)
    }
    fn tick(&mut self) -> io::Result<Vec<Event>> {
        Endpoint::tick(self)
    }
    fn send_type1(&mut self, pdu: &[u8]) -> io::Result<()> {
        Endpoint::send_type1(self, pdu)
    }
    fn queue_information(&mut self, information: Vec<u8>) -> io::Result<bool> {
        Endpoint::queue_information(self, information)
    }
    fn queued_information(&self) -> usize {
        self.buffered_information_count()
    }
    fn state(&self) -> State {
        Endpoint::state(self)
    }
    fn set_connect_allowed(&mut self, allowed: bool) -> io::Result<()> {
        Endpoint::set_connect_allowed(self, allowed)
    }
    fn begin_connect_after(&mut self, delay: Duration) {
        Endpoint::begin_connect_after(self, delay)
    }
    fn disconnect(&mut self) -> io::Result<()> {
        Endpoint::disconnect(self)
    }
}

/// Configuration of one LLC session carrier (`converter = "session_v1"`
/// on an `[[llc]]` -> `[[concentrator]]` route).
#[derive(Clone, Debug)]
pub(crate) struct LlcSessionConfig {
    pub(crate) id: String,
    pub(crate) interface: String,
    pub(crate) guest_mac: [u8; 6],
    /// Overrides the concentrator's managed MAC for `presented_cp`.
    pub(crate) proxy_mac: Option<[u8; 6]>,
    pub(crate) guest_cp: QualifiedName,
    /// Guest LUs published upstream, with their wire LU types.
    pub(crate) guest_lus: Vec<(QualifiedName, Vec<i32>)>,
    /// The concentrator CP the router presents on the guest's LAN.
    pub(crate) presented_cp: QualifiedName,
    /// Target for a guest BIND whose SLU name carries no NETID.
    pub(crate) default_target_lu: Option<QualifiedName>,
    pub(crate) url: String,
    pub(crate) bearer: String,
    /// Debug only: hold sessions of this mode this long before relaying.
    pub(crate) debug_delay: Option<(String, Duration)>,
}

struct LlcSession {
    key: Option<Fid2Key>,
    relay: RelayedSession,
    mode: String,
    hold_until: Option<Instant>,
    /// Units for the guest held by the debug delay.
    held: Vec<PartnerUnit>,
    /// Cleanup UNBIND sent; waiting for its response before reusing key.
    cleanup_since: Option<Instant>,
}

/// What the session multiplexer needs to know about its attachment.
#[derive(Clone, Debug)]
pub(crate) struct MuxConfig {
    pub(crate) id: String,
    /// The CP the router presents on the guest's LAN.
    pub(crate) presented_cp: QualifiedName,
    /// The guest CP, when configured; otherwise learned from its XID3.
    pub(crate) guest_cp: Option<QualifiedName>,
    /// Target for a guest BIND whose SLU name carries no NETID.
    pub(crate) default_target_lu: Option<QualifiedName>,
    pub(crate) debug_delay: Option<(String, Duration)>,
    /// Send SABME after XID3 activation. Otherwise wait for the guest's,
    /// as a secondary link station does. A dialled guest ignores this: the
    /// role resolved in the dial's XID3 exchange decides.
    pub(crate) active_contact: bool,
}

/// Decides whether a guest BIND (source LU, target LU) may open a circuit;
/// it may publish the source LU first. `false` refuses with sense X'0806'.
pub(crate) type GuestAdmission<'a> =
    dyn FnMut(&mut AutoWsHub, &QualifiedName, &QualifiedName) -> io::Result<bool> + 'a;

/// One LLC2 association with a guest, every LU-LU session on it relayed on
/// its own SessionV1 circuit. The hub is lent per call, so an automatic
/// runtime can share one concentrator connection between attachments.
pub(crate) struct LlcSessionMux<L: LlcLink> {
    config: MuxConfig,
    link: L,
    local_xid: Xid3,
    observed_guest_cp: Option<QualifiedName>,
    was_up: bool,
    activation: FixedRoleActivation,
    replied_after_ready: bool,
    peer_max_btu: usize,
    link_up: bool,
    reassembly: Reassembler,
    sessions: BTreeMap<u64, LlcSession>,
    keys: HashMap<Fid2Key, u64>,
    next_session: u64,
    /// Set when the router dials the guest as the calling station.
    dial: Option<Xid3Dialer>,
    dial_failed: bool,
    /// The router is stopping: new sessions are refused.
    stopping: bool,
    /// A CP-CP session's circuit was lost with the link up, and the guest
    /// has not bound its CPSVCMG session again (`cp_cp_rebind`).
    cp_cp_lost: bool,
}

impl<L: LlcLink> LlcSessionMux<L> {
    /// Dial the guest: TEST, XID3 as the calling station, then SABME when
    /// the exchange made the router primary (a guest declaring fixed primary
    /// sends its own). Concentrator sessions accepted meanwhile wait for the
    /// link; the guest's XID3 must name `config.guest_cp`.
    pub(crate) fn dial(config: MuxConfig, link: L, local_xid: Xid3) -> io::Result<Self> {
        let dialer = Xid3Dialer::new(local_xid.clone())
            .map_err(|e| invalid(format!("local XID3: {e:?}")))?;
        let mut mux = Self::new(config, link, local_xid)?;
        mux.dial = Some(dialer);
        Ok(mux)
    }

    /// Dialling and not yet failed or connected.
    pub(crate) fn dialling(&self) -> bool {
        self.dial.is_some() && !self.dial_failed && !self.was_up
    }

    /// The dial ended without a link: no answer, a refused XID3 or a guest
    /// CP other than the expected one.
    pub(crate) fn dial_failed(&self) -> bool {
        self.dial_failed
    }

    fn fail_dial(&mut self, reason: &str) -> io::Result<()> {
        tracing::warn!(attachment = %self.config.id, reason, sessions = self.sessions.len(),
            "LLC dial to the guest failed; its waiting sessions are closed");
        self.dial_failed = true;
        self.link_down()?;
        self.link.disconnect()
    }

    fn dial_step(&mut self) -> io::Result<bool> {
        if !self.dialling() || self.link_up {
            return Ok(false);
        }
        let polled = self.dial.as_mut().unwrap().poll(Instant::now());
        match polled {
            Ok(Some(frame)) => {
                self.link.send_type1(&frame)?;
                Ok(true)
            }
            Ok(None) => Ok(false),
            Err(error) => {
                self.fail_dial(&error.to_string())?;
                Ok(true)
            }
        }
    }

    fn dial_type1(&mut self, pdu: &[u8]) -> io::Result<()> {
        if self.dial_failed {
            return Ok(());
        }
        let dialer = self.dial.as_mut().unwrap();
        let was_ready = dialer.ready();
        let answer = dialer.on_pdu(pdu, Instant::now());
        let peer = dialer.peer_name().map(|name| name.parse::<QualifiedName>());
        let ready = dialer.ready();
        let peer_btu = dialer.peer_xid().map(|xid| xid.max_receive_btu());
        let primary = dialer.local_role() == Role::Primary;
        let frame = match answer {
            Ok(frame) => frame,
            Err(error) => return self.fail_dial(&error.to_string()),
        };
        match (peer, &self.config.guest_cp) {
            (Some(Ok(name)), Some(expected)) if &name != expected => {
                tracing::warn!(attachment = %self.config.id, observed = %name, expected = %expected,
                    "dialled guest XID3 shows another CP; link dropped");
                return self.fail_dial("guest XID3 CP differs");
            }
            (Some(Err(_)), _) => return self.fail_dial("guest XID3 CP is not qualified"),
            (Some(Ok(name)), _) => self.observed_guest_cp = Some(name),
            (None, _) => {}
        }
        if let Some(frame) = frame {
            self.link.send_type1(&frame)?;
        }
        if ready && !was_ready {
            if let Some(btu) = peer_btu {
                self.peer_max_btu = usize::from(btu).clamp(265, MAX_BTU);
            }
            tracing::info!(attachment = %self.config.id, guest_cp = ?self.observed_guest_cp,
                presented_cp = %self.config.presented_cp,
                role = if primary { "primary" } else { "secondary" },
                "dialled XID3 activation complete");
            self.link.set_connect_allowed(true)?;
            // As primary the router sets LLC2 mode; a crossing SABME from
            // the guest still connects (and cancels this one).
            if primary && self.link.state() == State::Disconnected {
                self.link.begin_connect_after(CONNECT_BARRIER);
            }
        }
        Ok(())
    }
    pub(crate) fn new(config: MuxConfig, mut link: L, local_xid: Xid3) -> io::Result<Self> {
        let activation = svc_activation(&local_xid)?;
        link.set_connect_allowed(false)?;
        Ok(Self {
            config,
            link,
            local_xid,
            observed_guest_cp: None,
            was_up: false,
            activation,
            replied_after_ready: false,
            peer_max_btu: MAX_BTU,
            link_up: false,
            reassembly: Reassembler::default(),
            sessions: BTreeMap::new(),
            keys: HashMap::new(),
            next_session: 1,
            dial: None,
            dial_failed: false,
            stopping: false,
            cp_cp_lost: false,
        })
    }

    #[cfg(test)]
    pub(crate) fn link_mut(&mut self) -> &mut L {
        &mut self.link
    }

    #[cfg(test)]
    pub(crate) fn link_ref(&self) -> &L {
        &self.link
    }

    /// Whether this association presents SNUSNU.SVC to a guest network
    /// node as an end node.
    pub(crate) fn presents_end_node_image(&self) -> bool {
        self.activation.presents_end_node_image()
    }

    pub(crate) fn link_up(&self) -> bool {
        self.link_up && self.link.state() == State::Connected
    }

    /// The guest lost a CP-CP session in an outage with its link up and has
    /// not bound its own again: an end node waits for its retry timer (five
    /// minutes on OS/400), so the router asks SVC to bind first (route
    /// export `cp_cp_rebind`; SC30-3422-04 2.5.4.5, Figure 5-22).
    pub(crate) fn cp_cp_rebind(&self) -> bool {
        self.cp_cp_lost && self.link_up() && !self.stopping
    }

    /// The association was established and has since gone down.
    pub(crate) fn link_lost(&self) -> bool {
        self.was_up && !self.link_up
    }

    #[cfg(test)]
    pub(crate) fn session_count(&self) -> usize {
        self.sessions.len()
    }

    /// Process events already taken from the link (an offered first frame).
    pub(crate) fn feed(&mut self, events: Vec<Event>) -> io::Result<()> {
        self.link_events(events)
    }

    /// Close every circuit (the concentrator connection is gone); bound
    /// guest sessions get a cleanup UNBIND, the link stays up.
    pub(crate) fn close_circuits(&mut self) -> io::Result<()> {
        for session in self.sessions.values_mut() {
            session.relay.close()?;
        }
        self.pump_sessions().map(|_| ())
    }

    /// The router is stopping: every circuit closes, so bound guest
    /// sessions get a cleanup UNBIND, and from now on a guest BIND gets a
    /// negative response (sense X'08010000') and a concentrator or local
    /// session is refused. The link stays up until `shutdown`.
    pub(crate) fn begin_shutdown(&mut self) -> io::Result<()> {
        if self.stopping {
            return Ok(());
        }
        self.stopping = true;
        self.close_circuits()
    }

    /// One iteration: link input and every circuit. Guest BINDs open their
    /// circuits through `hub`, after `admit` approves them; without a hub
    /// they are refused. Returns whether anything happened.
    pub(crate) fn step(
        &mut self,
        mut hub: Option<&mut AutoWsHub>,
        admit: &mut GuestAdmission<'_>,
    ) -> io::Result<bool> {
        let mut busy = self.dial_step()?;
        let can_accept = self
            .sessions
            .values()
            .all(|s| s.relay.backlog_bytes() < MAX_CIRCUIT_BACKLOG);
        for _ in 0..16 {
            match self.link.poll(can_accept)? {
                Some(events) => {
                    busy = true;
                    self.link_events_with(events, hub.as_deref_mut(), admit)?;
                }
                None => break,
            }
        }
        let events = self.link.tick()?;
        if !events.is_empty() {
            busy = true;
            self.link_events_with(events, hub, admit)?;
        }
        busy |= self.pump_sessions()?;
        Ok(busy)
    }

    fn link_events(&mut self, events: Vec<Event>) -> io::Result<()> {
        self.link_events_with(events, None, &mut |_, _, _| Ok(false))
    }

    fn link_events_with(
        &mut self,
        events: Vec<Event>,
        mut hub: Option<&mut AutoWsHub>,
        admit: &mut GuestAdmission<'_>,
    ) -> io::Result<()> {
        for event in events {
            match event {
                Event::Type1(pdu) => self.type1(&pdu)?,
                Event::Information(btu) => self.information(&btu, hub.as_deref_mut(), admit)?,
                Event::Connected => {
                    tracing::info!(attachment = %self.config.id, "LLC session carrier link connected");
                    self.link_up = true;
                    self.was_up = true;
                }
                Event::Disconnected | Event::TimedOut => self.link_down()?,
            }
        }
        Ok(())
    }

    /// Answer XID and TEST as the presented controller.
    fn type1(&mut self, pdu: &[u8]) -> io::Result<()> {
        if pdu.len() < 3 {
            return Ok(());
        }
        if self.dial.is_some() {
            return self.dial_type1(pdu);
        }
        let response = pdu[1] & 1 != 0;
        let control = pdu[2];
        let info = &pdu[3..];
        let out = match control & !0x10 {
            0xe3 => {
                if response {
                    return Ok(());
                }
                info.to_vec()
            }
            0xaf => {
                let ready = self.activation.phase() == Phase::ReadyForSabme;
                if ready && (response || self.replied_after_ready) {
                    return Ok(());
                }
                if ready {
                    self.replied_after_ready = true;
                }
                let prepared = if info.is_empty() {
                    self.activation.on_null_xid()
                } else if info[0] == 0x32 {
                    if let Ok(peer) = Xid3::decode(info) {
                        let Some(name) = peer
                            .cp_name()
                            .ok()
                            .and_then(|name| name.parse::<QualifiedName>().ok())
                        else {
                            tracing::warn!(attachment = %self.config.id, "guest XID3 has no qualified CP; not answered");
                            return Ok(());
                        };
                        if let Some(expected) = &self.config.guest_cp {
                            if &name != expected {
                                tracing::warn!(attachment = %self.config.id, observed = %name,
                                    expected = %expected, "guest XID3 CP differs; not answered");
                                return Ok(());
                            }
                        }
                        if self
                            .observed_guest_cp
                            .as_ref()
                            .is_some_and(|seen| seen != &name)
                        {
                            tracing::warn!(attachment = %self.config.id, observed = %name,
                                "guest XID3 CP changed on one association; not answered");
                            return Ok(());
                        }
                        self.observed_guest_cp = Some(name);
                        self.peer_max_btu = usize::from(peer.max_receive_btu()).clamp(265, MAX_BTU);
                    }
                    self.activation.on_peer_xid(info)
                } else {
                    return Ok(());
                };
                let xid = match prepared {
                    Ok(xid) => xid,
                    Err(error) => {
                        tracing::warn!(attachment = %self.config.id, error = ?error, "guest XID not answered");
                        return Ok(());
                    }
                };
                let bytes = xid.encode().map_err(|e| invalid(e.to_string()))?;
                let mut reply = vec![0x04, 0x04 | u8::from(!response), control];
                reply.extend_from_slice(&bytes);
                self.link.send_type1(&reply)?;
                if self
                    .activation
                    .confirm_sent(&xid)
                    .is_ok_and(|phase| phase == Phase::ReadyForSabme)
                    && !self.link_up
                {
                    tracing::info!(attachment = %self.config.id, guest_cp = ?self.observed_guest_cp,
                        presented_cp = %self.config.presented_cp,
                        end_node_image = self.activation.presents_end_node_image(),
                        "XID3 activation complete");
                    self.link.set_connect_allowed(true)?;
                    if self.config.active_contact && self.link.state() == State::Disconnected {
                        self.link.begin_connect_after(CONNECT_BARRIER);
                    }
                }
                return Ok(());
            }
            _ => return Ok(()),
        };
        let mut reply = vec![0x04, 0x04 | u8::from(!response), control];
        reply.extend_from_slice(&out);
        self.link.send_type1(&reply)
    }

    fn link_down(&mut self) -> io::Result<()> {
        if self.link_up || !self.sessions.is_empty() {
            tracing::info!(attachment = %self.config.id, sessions = self.sessions.len(),
                "LLC session carrier link down; closing its circuits");
        }
        self.link_up = false;
        self.cp_cp_lost = false;
        for session in self.sessions.values_mut() {
            session.relay.close()?;
        }
        self.sessions.clear();
        self.keys.clear();
        self.reassembly.clear();
        self.activation = svc_activation(&self.local_xid)?;
        self.replied_after_ready = false;
        if self.link.state() == State::Disconnected {
            self.link.set_connect_allowed(false)?;
        }
        Ok(())
    }

    fn send_unit(&mut self, key: Fid2Key, unit: &PartnerUnit) -> io::Result<()> {
        let piu = fid2_piu(key, unit)?;
        for btu in segment(piu, self.peer_max_btu) {
            if !self.link.queue_information(btu)? {
                return Err(io::Error::new(
                    io::ErrorKind::WouldBlock,
                    "LLC egress queue full",
                ));
            }
        }
        Ok(())
    }

    fn information(
        &mut self,
        btu: &[u8],
        hub: Option<&mut AutoWsHub>,
        admit: &mut GuestAdmission<'_>,
    ) -> io::Result<()> {
        let whole = match self.reassembly.feed(btu) {
            Ok(Some(whole)) => whole,
            Ok(None) => return Ok(()),
            Err(error) => {
                tracing::warn!(attachment = %self.config.id, error = %error, "FID2 BTU discarded");
                return Ok(());
            }
        };
        if whole.len() < 9 {
            return Ok(());
        }
        let key = Fid2Key::of(&whole);
        let expedited = whole[0] & 0x01 != 0;
        let mut reduced = whole[4..6].to_vec();
        reduced.extend_from_slice(&whole[6..]);
        let kind = classify(&reduced);
        if let Some(&id) = self.keys.get(&key) {
            if kind == UnitKind::BindRequest {
                // A BIND on addresses in use replaces that session.
                tracing::info!(attachment = %self.config.id, ?key, "BIND on addresses in use; previous session closed");
                if let Some(mut old) = self.sessions.remove(&id) {
                    old.relay.close()?;
                }
                self.keys.remove(&key);
            } else {
                return self.partner_unit(id, key, expedited, &reduced);
            }
        }
        match kind {
            UnitKind::BindRequest => self.partner_bind(key, reduced, hub, admit),
            UnitKind::UnbindRequest => {
                // A session the router no longer knows: let the guest end it.
                let response = vec![reduced[0], reduced[1], 0xeb, 0x80, 0x00, 0x32];
                self.send_unit(
                    key,
                    &PartnerUnit {
                        expedited: true,
                        reduced: response,
                    },
                )
            }
            _ => {
                tracing::debug!(attachment = %self.config.id, ?key, "unit outside any session ignored");
                Ok(())
            }
        }
    }

    fn partner_unit(
        &mut self,
        id: u64,
        key: Fid2Key,
        expedited: bool,
        reduced: &[u8],
    ) -> io::Result<()> {
        let session = self.sessions.get_mut(&id).expect("keyed session");
        if session.cleanup_since.is_some() {
            if classify(reduced) == UnitKind::UnbindResponse {
                self.sessions.remove(&id);
                self.keys.remove(&key);
            }
            return Ok(());
        }
        let replies = match session.relay.accept_partner_unit(expedited, reduced) {
            Ok(replies) => replies,
            Err(error) => {
                tracing::warn!(attachment = %self.config.id, ?key, error = %error, "guest unit ended its session circuit");
                session.relay.close()?;
                return Ok(());
            }
        };
        for reply in replies {
            self.send_unit(key, &reply)?;
        }
        Ok(())
    }

    fn qualify(&self, name: &str) -> Option<QualifiedName> {
        match name.parse::<QualifiedName>() {
            Ok(name) => Some(name),
            Err(_) => self
                .config
                .default_target_lu
                .clone()
                .filter(|lu| lu.name == name)
                .or_else(|| QualifiedName::new(&self.config.presented_cp.netid, name).ok()),
        }
    }

    fn partner_bind(
        &mut self,
        key: Fid2Key,
        mut bind: Vec<u8>,
        hub: Option<&mut AutoWsHub>,
        admit: &mut GuestAdmission<'_>,
    ) -> io::Result<()> {
        if self.stopping {
            tracing::info!(attachment = %self.config.id, ?key,
                "guest BIND refused: the router is stopping");
            return self.refuse(key, &bind, SENSE_RESOURCE_UNAVAILABLE);
        }
        let rh: [u8; 3] = bind[2..5].try_into().unwrap();
        let identity = match classify_reduced_bind(&rh, &bind[5..]) {
            Ok(Some(identity)) => identity,
            _ => {
                tracing::warn!(attachment = %self.config.id, ?key, "unsupported guest BIND refused");
                return self.refuse(key, &bind, SENSE_RESOURCE_UNKNOWN);
            }
        };
        clamp_ru_sizes(&mut bind[5..], MAX_RU_SIZE);
        let mode = bind_mode(&identity.class);
        let (Some(source), Some(target)) =
            (self.qualify(&identity.plu), self.qualify(&identity.slu))
        else {
            return self.refuse(key, &bind, SENSE_RESOURCE_UNKNOWN);
        };
        if self.sessions.len() >= MAX_SESSIONS {
            return self.refuse(key, &bind, SENSE_RESOURCE_UNAVAILABLE);
        }
        let Some(hub) = hub else {
            tracing::warn!(attachment = %self.config.id, plu = %source, slu = %target, %mode,
                "guest BIND refused: concentrator disconnected");
            return self.refuse(key, &bind, SENSE_RESOURCE_UNAVAILABLE);
        };
        match admit(hub, &source, &target) {
            Ok(true) => {}
            Ok(false) => {
                tracing::warn!(attachment = %self.config.id, plu = %source, slu = %target, %mode,
                    "guest BIND refused by route policy");
                return self.refuse(key, &bind, SENSE_RESOURCE_UNKNOWN);
            }
            Err(error) => {
                tracing::warn!(attachment = %self.config.id, plu = %source, slu = %target, %mode,
                    error = %error, "guest BIND admission failed");
                return self.refuse(key, &bind, SENSE_RESOURCE_UNAVAILABLE);
            }
        }
        let circuit = match circuit_target(&self.config.presented_cp, hub, &target) {
            Ok(circuit) => circuit,
            Err(error) => {
                tracing::warn!(attachment = %self.config.id, plu = %source, slu = %target, %mode,
                    error = %error, "guest BIND target could not be resolved");
                return self.refuse(key, &bind, SENSE_RESOURCE_UNAVAILABLE);
            }
        };
        if circuit != target {
            tracing::info!(attachment = %self.config.id, plu = %source, slu = %target, %mode,
                server = %circuit, "guest BIND routed through the network node server");
        }
        let port = match hub.open_session_lu(&wire_name(&circuit), &wire_name(&source)) {
            Ok(Some(port)) => port,
            Ok(None) => {
                tracing::warn!(attachment = %self.config.id, plu = %source, slu = %target, %mode,
                    "guest BIND for an LU without a current route refused");
                return self.refuse(key, &bind, SENSE_RESOURCE_UNKNOWN);
            }
            Err(error) => {
                tracing::warn!(attachment = %self.config.id, plu = %source, slu = %target, %mode,
                    error = %error, "guest BIND circuit could not be opened");
                return self.refuse(key, &bind, SENSE_RESOURCE_UNAVAILABLE);
            }
        };
        let relay = RelayedSession::partner(port, CarrierPacing::Session, &bind)?;
        tracing::info!(attachment = %self.config.id, ?key, plu = %source, slu = %target, %mode,
            "guest session opened on a SessionV1 circuit");
        if mode == "CPSVCMG" {
            self.cp_cp_lost = false;
        }
        self.insert_session(Some(key), relay, mode);
        Ok(())
    }

    fn refuse(&mut self, key: Fid2Key, bind: &[u8], sense: [u8; 4]) -> io::Result<()> {
        self.send_unit(
            key,
            &PartnerUnit {
                expedited: true,
                reduced: negative_response(bind, sense),
            },
        )
    }

    fn insert_session(&mut self, key: Option<Fid2Key>, relay: RelayedSession, mode: String) {
        let id = self.next_session;
        self.next_session += 1;
        let hold_until = self
            .config
            .debug_delay
            .as_ref()
            .filter(|(delayed, _)| delayed == &mode)
            .map(|(_, delay)| Instant::now() + *delay);
        if let Some(key) = key {
            self.keys.insert(key, id);
        }
        self.sessions.insert(
            id,
            LlcSession {
                key,
                relay,
                mode,
                hold_until,
                held: Vec::new(),
                cleanup_since: None,
            },
        );
    }

    /// Accept a concentrator session toward the guest. The caller has
    /// checked that the open targets an LU reached over this association.
    pub(crate) fn incoming_open(
        &mut self,
        hub: &mut AutoWsHub,
        open: wire::IncomingOpen,
    ) -> io::Result<()> {
        if open.profile != wire::CircuitProfile::SessionV1 as i32 {
            return hub.reject_incoming(&open, wire::OpenFailure::Unsupported);
        }
        if self.stopping {
            return hub.reject_incoming(&open, wire::OpenFailure::Busy);
        }
        if !self.link_up() && !self.dialling() {
            tracing::info!(attachment = %self.config.id, "concentrator session refused: guest link down");
            return hub.reject_incoming(&open, wire::OpenFailure::RouteGone);
        }
        if self.sessions.len() >= MAX_SESSIONS {
            return hub.reject_incoming(&open, wire::OpenFailure::Busy);
        }
        let Some(port) = hub.accept_session_incoming(open)? else {
            return Ok(());
        };
        tracing::info!(attachment = %self.config.id, "concentrator session circuit accepted");
        self.insert_session(
            None,
            RelayedSession::local(port, CarrierPacing::Session),
            String::new(),
        );
        Ok(())
    }

    /// Accept a session that another attachment of this router starts
    /// toward the guest (an EE peer's session) on an in-process circuit. It
    /// is handled as a concentrator session: its first event is the BIND,
    /// SNASVCMG included, and every unit is relayed end to end.
    pub(crate) fn local_open(
        &mut self,
        circuit: impl crate::session_circuit::SessionCircuit + 'static,
    ) -> io::Result<()> {
        if !self.link_up() && !self.dialling() {
            return Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "LLC guest link is down",
            ));
        }
        if self.stopping {
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "the router is stopping",
            ));
        }
        if self.sessions.len() >= MAX_SESSIONS {
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "LLC guest association is at its session limit",
            ));
        }
        tracing::info!(attachment = %self.config.id, "local session circuit accepted");
        self.insert_session(
            None,
            RelayedSession::local(circuit, CarrierPacing::Session),
            String::new(),
        );
        Ok(())
    }

    /// The router's link station role, as the XID3 exchange settled it: a
    /// dial resolves it against the guest, otherwise the presented XID3
    /// fixes it.
    fn local_role(&self) -> Role {
        match &self.dial {
            Some(dialer) => dialer.local_role(),
            None => self.activation.local_role(),
        }
    }

    /// The LFSID for a session the concentrator starts: X'0200' for
    /// SNASVCMG and X'0201' otherwise when free, as the native 5494, else
    /// the lowest free address. The node with the secondary link station
    /// assigns with ODAI=1, the one with the primary with ODAI=0; a guest
    /// answers a BIND with the other side's ODAI with -RSP X'8004'.
    fn assign_key(&self, mode: &str) -> Option<Fid2Key> {
        let odai = self.local_role() != Role::Primary;
        // (SIDH, SIDL): the router sends DAF=SIDL, OAF=SIDH.
        let preferred: (u8, u8) = if mode == "SNASVCMG" { (2, 0) } else { (2, 1) };
        let key = |(sidh, sidl): (u8, u8)| Fid2Key {
            odai,
            daf: sidh,
            oaf: sidl,
        };
        std::iter::once(preferred)
            .chain((2..=0xfe).flat_map(|sidh| (0..=0xff).map(move |sidl| (sidh, sidl))))
            .map(key)
            .find(|candidate| !self.keys.contains_key(candidate))
    }

    pub(crate) fn pump_sessions(&mut self) -> io::Result<bool> {
        let mut busy = false;
        let now = Instant::now();
        // While dialling, accepted sessions wait on their circuits.
        let accept = self.link_up() && self.link.queued_information() < 32;
        let ids: Vec<u64> = self.sessions.keys().copied().collect();
        for id in ids {
            let session = self.sessions.get_mut(&id).unwrap();
            if session.hold_until.is_some_and(|until| now < until) {
                continue;
            }
            session.hold_until = None;
            if !session.held.is_empty() {
                let held = std::mem::take(&mut session.held);
                let key = session.key.expect("held units have addresses");
                for unit in held {
                    self.send_unit(key, &unit)?;
                }
                busy = true;
                continue;
            }
            if let Some(since) = session.cleanup_since {
                if now.duration_since(since) >= CLEANUP_WAIT {
                    let key = session.key;
                    self.sessions.remove(&id);
                    if let Some(key) = key {
                        self.keys.remove(&key);
                    }
                }
                continue;
            }
            let pump = match session.relay.pump(accept) {
                Ok(pump) => pump,
                Err(error) => {
                    tracing::warn!(attachment = %self.config.id, error = %error, "session circuit reset");
                    session.relay.close()?;
                    crate::session_relay::Pump {
                        to_partner: Vec::new(),
                        closed: true,
                    }
                }
            };
            busy |= !pump.to_partner.is_empty() || pump.closed;
            for unit in pump.to_partner {
                self.deliver_to_partner(id, unit)?;
            }
            if pump.closed || self.sessions.get(&id).is_some_and(|s| s.relay.is_closed()) {
                self.session_closed(id)?;
            }
        }
        Ok(busy)
    }

    fn deliver_to_partner(&mut self, id: u64, mut unit: PartnerUnit) -> io::Result<()> {
        // A session-control BIND request only (RH category X'6x').
        if classify(&unit.reduced) == UnitKind::BindRequest
            && unit.reduced[2] & 0xe0 == 0x60
            && unit.reduced.len() >= 5 + 27
        {
            clamp_ru_sizes(&mut unit.reduced[5..], MAX_RU_SIZE);
        }
        let session = self.sessions.get_mut(&id).unwrap();
        if session.hold_until.is_some() {
            session.held.push(unit);
            return Ok(());
        }
        let key = match session.key {
            Some(key) => key,
            None => {
                // The concentrator's BIND: give the session its addresses.
                let rh: [u8; 3] = unit.reduced[2..5].try_into().unwrap();
                let mode = match classify_reduced_bind(&rh, &unit.reduced[5..]) {
                    Ok(Some(identity)) => bind_mode(&identity.class),
                    _ => String::new(),
                };
                let Some(key) = self.assign_key(&mode) else {
                    return Err(invalid("no free FID2 session address"));
                };
                tracing::info!(attachment = %self.config.id, ?key, %mode,
                    "concentrator BIND sent to guest");
                let delay = self
                    .config
                    .debug_delay
                    .as_ref()
                    .filter(|(delayed, _)| delayed == &mode)
                    .map(|(_, delay)| *delay);
                let session = self.sessions.get_mut(&id).unwrap();
                session.key = Some(key);
                session.mode = mode;
                self.keys.insert(key, id);
                if let Some(delay) = delay {
                    tracing::info!(attachment = %self.config.id, ?key, delay_ms = delay.as_millis(),
                        "debug delay holds this session");
                    session.hold_until = Some(Instant::now() + delay);
                    session.held.push(unit);
                    return Ok(());
                }
                key
            }
        };
        self.send_unit(key, &unit)
    }

    fn session_closed(&mut self, id: u64) -> io::Result<()> {
        let session = self.sessions.get_mut(&id).unwrap();
        let key = session.key;
        if session.relay.closed_before_bind_response() {
            if let (Some(key), Some(bind)) = (key, session.relay.bind_request().map(<[u8]>::to_vec))
            {
                tracing::warn!(attachment = %self.config.id, ?key, "session circuit ended before the BIND response; guest BIND rejected");
                self.sessions.remove(&id);
                self.keys.remove(&key);
                return self.refuse(key, &bind, SENSE_RESOURCE_UNAVAILABLE);
            }
        }
        if session.relay.lost_while_bound() && self.link_up {
            if let Some(key) = key {
                tracing::info!(attachment = %self.config.id, ?key, mode = %session.mode,
                    "session circuit lost; guest session cleaned up");
                session.cleanup_since = Some(Instant::now());
                let reduced = if session.mode == "CPSVCMG" {
                    self.cp_cp_lost = true;
                    cp_session_outage_unbind(
                        session.relay.bind_request(),
                        &self.config.presented_cp,
                    )
                } else {
                    cleanup_unbind()
                };
                return self.send_unit(
                    key,
                    &PartnerUnit {
                        expedited: true,
                        reduced,
                    },
                );
            }
        }
        self.sessions.remove(&id);
        if let Some(key) = key {
            self.keys.remove(&key);
        }
        Ok(())
    }

    /// After `close_circuits` at shutdown: every session has ended or
    /// awaits only the guest's answer to its cleanup UNBIND, and the link
    /// has sent everything queued, so a DISC (`shutdown`) loses nothing.
    pub(crate) fn quiesced(&self) -> bool {
        !self.link_up
            || self.link.queued_information() == 0
                && self
                    .sessions
                    .values()
                    .all(|session| session.cleanup_since.is_some() && session.held.is_empty())
    }

    pub(crate) fn shutdown(&mut self) -> io::Result<()> {
        for session in self.sessions.values_mut() {
            session.relay.close()?;
        }
        self.sessions.clear();
        self.keys.clear();
        self.link.disconnect()
    }
}

/// The explicit-route carrier (`converter = "session_v1"`): one mux that
/// owns its concentrator connection and serves the configured guest LUs.
pub(crate) struct LlcSessionCarrier<L: LlcLink> {
    mux: LlcSessionMux<L>,
    hub: AutoWsHub,
    guest_lus: Vec<wire::SnaName>,
    /// Tests: admit guest BINDs as automatic mode does (guest CP, target CP).
    #[cfg(test)]
    automatic_admission: Option<(QualifiedName, QualifiedName)>,
}

impl<L: LlcLink> LlcSessionCarrier<L> {
    pub(crate) fn new(config: LlcSessionConfig, link: L, hub: AutoWsHub) -> io::Result<Self> {
        let local_xid = controller_xid3(&config.presented_cp)?;
        let guest_lus = config
            .guest_lus
            .iter()
            .map(|(lu, _)| wire_name(lu))
            .collect();
        let mux = LlcSessionMux::new(
            MuxConfig {
                id: config.id,
                presented_cp: config.presented_cp,
                guest_cp: Some(config.guest_cp),
                default_target_lu: config.default_target_lu,
                debug_delay: config.debug_delay,
                active_contact: true,
            },
            link,
            local_xid,
        )?;
        Ok(Self {
            mux,
            hub,
            guest_lus,
            #[cfg(test)]
            automatic_admission: None,
        })
    }

    #[cfg(test)]
    pub(crate) fn link_mut(&mut self) -> &mut L {
        self.mux.link_mut()
    }

    /// Tests: a carrier that dials the guest, as automatic mode does.
    #[cfg(test)]
    pub(crate) fn new_dialling(
        config: LlcSessionConfig,
        link: L,
        hub: AutoWsHub,
        local_xid: Xid3,
    ) -> io::Result<Self> {
        let guest_lus = config
            .guest_lus
            .iter()
            .map(|(lu, _)| wire_name(lu))
            .collect();
        let mux = LlcSessionMux::dial(
            MuxConfig {
                id: config.id,
                presented_cp: config.presented_cp,
                guest_cp: Some(config.guest_cp),
                default_target_lu: config.default_target_lu,
                debug_delay: config.debug_delay,
                active_contact: false,
            },
            link,
            local_xid,
        )?;
        Ok(Self {
            mux,
            hub,
            guest_lus,
            automatic_admission: None,
        })
    }

    #[cfg(test)]
    pub(crate) fn mux(&self) -> &LlcSessionMux<L> {
        &self.mux
    }

    #[cfg(test)]
    pub(crate) fn session_count(&self) -> usize {
        self.mux.session_count()
    }

    #[cfg(test)]
    pub(crate) fn mux_mut(&mut self) -> &mut LlcSessionMux<L> {
        &mut self.mux
    }

    #[cfg(test)]
    pub(crate) fn set_automatic_admission(
        &mut self,
        guest_cp: QualifiedName,
        target_cp: QualifiedName,
    ) {
        self.automatic_admission = Some((guest_cp, target_cp));
    }

    fn step_mux(&mut self) -> io::Result<bool> {
        #[cfg(test)]
        if let Some((guest_cp, target_cp)) = self.automatic_admission.clone() {
            return self
                .mux
                .step(Some(&mut self.hub), &mut |hub, source, target| {
                    Ok(crate::auto_runtime::admit_llc_guest_session(
                        &guest_cp, &target_cp, hub, source, target,
                    )
                    .is_ok())
                });
        }
        self.mux.step(Some(&mut self.hub), &mut |_, _, _| Ok(true))
    }

    /// One iteration: link input, concentrator input, every circuit.
    pub(crate) fn step(&mut self) -> io::Result<bool> {
        let mut busy = self.step_mux()?;
        while let Some(open) = self.hub.poll_incoming()? {
            busy = true;
            let target_is_guest = open
                .target
                .as_ref()
                .and_then(|target| self.hub.local_route(target))
                .and_then(|route| match route.resource.as_ref() {
                    Some(wire::route_export::Resource::LogicalUnit(lu)) => lu.lu.clone(),
                    _ => None,
                })
                .is_some_and(|lu| self.guest_lus.contains(&lu));
            if !target_is_guest {
                self.hub
                    .reject_incoming(&open, wire::OpenFailure::RouteGone)?;
                continue;
            }
            self.mux.incoming_open(&mut self.hub, open)?;
        }
        busy |= self.mux.pump_sessions()?;
        Ok(busy)
    }

    pub(crate) fn shutdown(&mut self) -> io::Result<()> {
        self.mux.shutdown()
    }
}

/// UNBIND X'FE' with sense X'80020000' (link failure) for a CP-CP
/// session whose circuit was lost while the guest's link stays up. APPN
/// treats only this outage sense (and X'08120010') as recoverable, so the
/// guest's control point reactivates its CP-CP sessions on the same link;
/// after a cleanup UNBIND X'0F', which carries no sense, OS/400 V4R4 left
/// them down until its controller was varied off and on. The CP-CP BIND is
/// extended, so the UNBIND carries its FQPCID and Extended Sense Data
/// naming `presented_cp` (GA27-3136-20 6.3.141).
fn cp_session_outage_unbind(bind: Option<&[u8]>, presented_cp: &QualifiedName) -> Vec<u8> {
    let mut reduced = vec![0, 0, 0x6b, 0x80, 0x00];
    reduced.extend_from_slice(&router_core::unbind::session_failure_ru(
        router_core::unbind::SENSE_LINK_FAILURE,
        bind.and_then(|bind| bind.get(5..)),
        presented_cp,
    ));
    reduced
}

fn bind_mode(class: &router_core::fid2_bind::BindClass) -> String {
    use router_core::fid2_bind::BindClass;
    match class {
        BindClass::Management { mode } | BindClass::NamedLu62 { mode } => mode.clone(),
        BindClass::Undetermined => String::new(),
    }
}

fn wire_name(name: &QualifiedName) -> wire::SnaName {
    wire::SnaName {
        netid: name.netid.clone(),
        name: name.name.clone(),
    }
}

/// Run the carrier until stopped, reconnecting the concentrator and the
/// LLC endpoint after failures.
pub(crate) fn run(config: LlcSessionConfig) -> io::Result<()> {
    let mut backoff = Backoff::connection();
    tracing::info!(attachment = %config.id, interface = %config.interface,
        guest_cp = %config.guest_cp, presented_cp = %config.presented_cp,
        "LLC session carrier starting");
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

fn connect_hub(config: &LlcSessionConfig) -> io::Result<Option<AutoWsHub>> {
    let mut pending = AutoWsHub::start_connect(&config.url, &config.bearer);
    loop {
        if crate::STOP.load(Ordering::Relaxed) {
            return Ok(None);
        }
        if let Some(result) = pending.try_take() {
            let connected = result.map_err(crate::remote::io_error)?;
            let cp = wire_name(&config.guest_cp);
            let lus: Vec<wire::LuReachability> = config
                .guest_lus
                .iter()
                .map(|(lu, types)| wire::LuReachability {
                    lu: Some(wire_name(lu)),
                    hosting_cp: Some(cp.clone()),
                    supported_types: types.clone(),
                })
                .collect();
            return AutoWsHub::from_connected(&config.url, connected, &[cp], &lus).map(Some);
        }
        thread::sleep(Duration::from_millis(10));
    }
}

fn run_once(config: &LlcSessionConfig) -> io::Result<()> {
    let Some(mut hub) = connect_hub(config)? else {
        return Ok(());
    };
    let wire_cp = wire_name(&config.presented_cp);
    let proxy_mac = loop {
        if crate::STOP.load(Ordering::Relaxed) {
            return Ok(());
        }
        if let Some(mac) = config.proxy_mac {
            break mac;
        }
        while hub.poll_incoming()?.is_some() {}
        if let Some(mac) = hub.managed_mac_for_cp(&wire_cp)? {
            break mac;
        }
        thread::sleep(Duration::from_millis(10));
    };
    let endpoint = Endpoint::open(&config.interface, config.guest_mac, proxy_mac)?;
    tracing::info!(attachment = %config.id, proxy_mac = %crate::endpoint::format_mac(proxy_mac),
        "LLC session carrier listening for the guest");
    let mut carrier = LlcSessionCarrier::new(config.clone(), endpoint, hub)?;
    while !crate::STOP.load(Ordering::Relaxed) {
        match carrier.step() {
            Ok(true) => {}
            Ok(false) => thread::sleep(Duration::from_millis(1)),
            Err(error) => {
                let _ = carrier.shutdown();
                return Err(error);
            }
        }
    }
    carrier.shutdown()
}

#[cfg(test)]
#[path = "llc_session_carrier_tests.rs"]
mod tests;
