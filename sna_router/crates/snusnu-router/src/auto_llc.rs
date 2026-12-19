//! LLC attachment listener for automatic, destination-based routing.
//!
//! One packet socket discovers the guest's chosen proxy MAC. Once the fabric
//! resolves that MAC, a separate endpoint owns the link and its LLC2 credit.

use crate::{
    endpoint::{
        build_ethernet_frame, format_mac, guest_type1_for_circuit, relayed_type1_for_lan,
        validate_mac_pair, Endpoint, Event,
    },
    local_status::{now_ms, LocalPeerStatus},
    routing::{IdentityObservation, RoutePort, RoutedUnit, RouterEvent},
};
use link_linux::packet::{PacketPort, MAX_FRAME_LEN};
use router_core::{
    llc::{parse_8023, Control},
    llc2::State,
    xid3::Xid3,
};
use std::{
    collections::{HashMap, HashSet, VecDeque},
    io,
    time::{Duration, Instant},
};

const CONNECT_BARRIER: Duration = Duration::from_millis(200);
const NATIVE_BOOTSTRAP_TIMEOUT: Duration = Duration::from_secs(10);
const ESTABLISHMENT_TIMEOUT: Duration = Duration::from_secs(30);

pub(crate) struct LlcAutoListener {
    port: PacketPort,
    interface: String,
    guest_mac: [u8; 6],
    allowed_proxy_macs: HashSet<[u8; 6]>,
    native_proxy_macs: HashSet<[u8; 6]>,
    native_pending: HashMap<[u8; 6], Instant>,
    active_proxy_macs: HashSet<[u8; 6]>,
    /// LLC TEST probes in flight by source MAC: when the last command went
    /// out, and the round trip once the guest answered.
    tests: HashMap<[u8; 6], (Instant, Option<Duration>)>,
}

pub(crate) struct LlcIngressOffer {
    pub(crate) interface: String,
    pub(crate) guest_mac: [u8; 6],
    pub(crate) proxy_mac: [u8; 6],
    pub(crate) peer_cp: Option<String>,
    first_frame: Vec<u8>,
}

impl LlcAutoListener {
    pub(crate) fn open(interface: &str, guest_mac: [u8; 6]) -> io::Result<Self> {
        if guest_mac == [0; 6] || guest_mac[0] & 1 != 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid LLC guest MAC",
            ));
        }
        Ok(Self {
            port: PacketPort::open(interface)?,
            interface: interface.to_owned(),
            guest_mac,
            allowed_proxy_macs: HashSet::new(),
            native_proxy_macs: HashSet::new(),
            native_pending: HashMap::new(),
            active_proxy_macs: HashSet::new(),
            tests: HashMap::new(),
        })
    }

    /// Send the guest an LLC TEST command (SAP 04, poll) from `proxy_mac`.
    /// Its response is collected by `poll_offer` for `test_answer`.
    pub(crate) fn send_test(&mut self, proxy_mac: [u8; 6]) -> io::Result<()> {
        validate_mac_pair(self.guest_mac, proxy_mac)?;
        let frame = build_ethernet_frame(self.guest_mac, proxy_mac, &TEST_COMMAND)?;
        self.port.send_frame(&frame)?;
        let answered = self.tests.get(&proxy_mac).and_then(|(_, rtt)| *rtt);
        self.tests.insert(proxy_mac, (Instant::now(), answered));
        Ok(())
    }

    /// The round trip of the guest's answer to a TEST from `proxy_mac`.
    pub(crate) fn test_answer(&self, proxy_mac: [u8; 6]) -> Option<Duration> {
        self.tests.get(&proxy_mac).and_then(|(_, rtt)| *rtt)
    }

    /// Stop collecting answers to TESTs from `proxy_mac`.
    pub(crate) fn end_test(&mut self, proxy_mac: [u8; 6]) {
        self.tests.remove(&proxy_mac);
    }

    fn observe_test_response(&mut self, bytes: &[u8]) -> bool {
        if self.tests.is_empty() {
            return false;
        }
        let Some(proxy_mac) = test_response_to(bytes, self.guest_mac) else {
            return false;
        };
        let Some((sent, rtt)) = self.tests.get_mut(&proxy_mac) else {
            return false;
        };
        if rtt.is_none() {
            *rtt = Some(sent.elapsed());
            tracing::debug!(interface = %self.interface, guest_mac = %format_mac(self.guest_mac), proxy_mac = %format_mac(proxy_mac), "LLC TEST probe answered");
        }
        true
    }

    pub(crate) fn allow_proxy_mac(&mut self, mac: [u8; 6]) -> io::Result<()> {
        validate_mac_pair(self.guest_mac, mac)?;
        self.allowed_proxy_macs.insert(mac);
        Ok(())
    }

    /// Native converters need the peer CP before they can construct their
    /// local APPN identity. Answer the guest's preliminary null XID here and
    /// offer the session only when its XID3 reveals the peer CP.
    pub(crate) fn allow_native_proxy_mac(&mut self, mac: [u8; 6]) -> io::Result<()> {
        self.allow_proxy_mac(mac)?;
        self.native_proxy_macs.insert(mac);
        Ok(())
    }

    pub(crate) fn withdraw_proxy_mac(&mut self, mac: [u8; 6]) {
        self.allowed_proxy_macs.remove(&mac);
        self.native_proxy_macs.remove(&mac);
        self.native_pending.remove(&mac);
    }

    pub(crate) fn release(&mut self, mac: [u8; 6]) {
        self.active_proxy_macs.remove(&mac);
        self.native_pending.remove(&mac);
    }

    /// Reserve a destination before an upstream-initiated circuit opens its
    /// LLC endpoint. This prevents the listener from offering the same link.
    pub(crate) fn reserve(&mut self, mac: [u8; 6]) -> io::Result<bool> {
        if !self.allowed_proxy_macs.contains(&mac) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "LLC proxy MAC is not registered for this attachment",
            ));
        }
        Ok(self.active_proxy_macs.insert(mac))
    }

    /// Poll one frame and offer its destination at most once while its
    /// association is active. A private endpoint receives subsequent frames.
    pub(crate) fn poll_offer(&mut self) -> io::Result<Option<LlcIngressOffer>> {
        self.native_pending
            .retain(|_, started| started.elapsed() < NATIVE_BOOTSTRAP_TIMEOUT);
        let mut bytes = [0u8; MAX_FRAME_LEN];
        let length = match self.port.receive_frame(&mut bytes) {
            Ok(length) => length,
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => return Ok(None),
            Err(error) => return Err(error),
        };
        if self.observe_test_response(&bytes[..length]) {
            return Ok(None);
        }
        let destination: [u8; 6] =
            match bytes[..length].get(..6).and_then(|mac| mac.try_into().ok()) {
                Some(mac) => mac,
                None => return Ok(None),
            };
        if self.native_proxy_macs.contains(&destination) {
            return self.poll_native_frame(&bytes[..length]);
        }
        let classified = classify_offer(
            &bytes[..length],
            self.guest_mac,
            &self.allowed_proxy_macs,
            &self.active_proxy_macs,
        );
        let Some((proxy_mac, peer_cp)) = (match classified {
            Ok(offer) => offer,
            Err(error) => {
                tracing::warn!(interface = %self.interface, guest_mac = %format_mac(self.guest_mac), error = %error, "invalid LLC session offer ignored");
                return Ok(None);
            }
        }) else {
            return Ok(None);
        };
        self.active_proxy_macs.insert(proxy_mac);
        tracing::info!(interface = %self.interface, guest_mac = %format_mac(self.guest_mac), proxy_mac = %format_mac(proxy_mac), peer_cp = ?peer_cp, "LLC automatic session offered");
        Ok(Some(LlcIngressOffer {
            interface: self.interface.clone(),
            guest_mac: self.guest_mac,
            proxy_mac,
            peer_cp,
            first_frame: bytes[..length].to_vec(),
        }))
    }

    fn poll_native_frame(&mut self, bytes: &[u8]) -> io::Result<Option<LlcIngressOffer>> {
        let action = match classify_native_offer(
            bytes,
            self.guest_mac,
            &self.native_proxy_macs,
            &self.active_proxy_macs,
        ) {
            Ok(action) => action,
            Err(error) => {
                tracing::warn!(interface = %self.interface, guest_mac = %format_mac(self.guest_mac), error = %error, "invalid native LLC bootstrap ignored");
                return Ok(None);
            }
        };
        match action {
            NativeOfferAction::Ignore => Ok(None),
            NativeOfferAction::Reply { proxy_mac, pdu } => {
                let frame = build_ethernet_frame(self.guest_mac, proxy_mac, &pdu)?;
                self.port.send_frame(&frame)?;
                self.native_pending.insert(proxy_mac, Instant::now());
                tracing::debug!(interface = %self.interface, guest_mac = %format_mac(self.guest_mac), proxy_mac = %format_mac(proxy_mac), "answered native LLC bootstrap Type1");
                Ok(None)
            }
            NativeOfferAction::Offer { proxy_mac, peer_cp } => {
                self.native_pending.remove(&proxy_mac);
                self.active_proxy_macs.insert(proxy_mac);
                tracing::info!(interface = %self.interface, guest_mac = %format_mac(self.guest_mac), proxy_mac = %format_mac(proxy_mac), peer_cp = %peer_cp, "native LLC session offered after XID3");
                Ok(Some(LlcIngressOffer {
                    interface: self.interface.clone(),
                    guest_mac: self.guest_mac,
                    proxy_mac,
                    peer_cp: Some(peer_cp),
                    first_frame: bytes.to_vec(),
                }))
            }
        }
    }
}

/// An LLC TEST command to the SNA SAP with the poll bit.
const TEST_COMMAND: [u8; 3] = [0x04, 0x04, 0xf3];

/// The destination MAC of a TEST response from `guest_mac`.
fn test_response_to(bytes: &[u8], guest_mac: [u8; 6]) -> Option<[u8; 6]> {
    let frame = parse_8023(bytes).ok()?;
    let test = matches!(frame.control, Control::Unnumbered { byte } if byte & !0x10 == 0xe3);
    (frame.source == guest_mac && frame.is_sna() && frame.is_response() && test)
        .then_some(frame.destination)
}

#[derive(Debug, Eq, PartialEq)]
enum NativeOfferAction {
    Ignore,
    Reply { proxy_mac: [u8; 6], pdu: Vec<u8> },
    Offer { proxy_mac: [u8; 6], peer_cp: String },
}

fn classify_native_offer(
    bytes: &[u8],
    guest_mac: [u8; 6],
    native_proxy_macs: &HashSet<[u8; 6]>,
    active_proxy_macs: &HashSet<[u8; 6]>,
) -> io::Result<NativeOfferAction> {
    let Ok(frame) = parse_8023(bytes) else {
        return Ok(NativeOfferAction::Ignore);
    };
    if frame.source != guest_mac
        || !frame.is_sna()
        || !native_proxy_macs.contains(&frame.destination)
        || active_proxy_macs.contains(&frame.destination)
    {
        return Ok(NativeOfferAction::Ignore);
    }
    let Control::Unnumbered { byte } = frame.control else {
        return Ok(NativeOfferAction::Ignore);
    };
    let command = frame.ssap & 1 == 0;
    match byte & !0x10 {
        0xaf if command && frame.information.is_empty() => Ok(NativeOfferAction::Reply {
            proxy_mac: frame.destination,
            pdu: vec![4, 5, 0xaf | (byte & 0x10)],
        }),
        0xe3 if command => {
            let mut pdu = vec![4, 5, byte];
            pdu.extend_from_slice(frame.information);
            Ok(NativeOfferAction::Reply {
                proxy_mac: frame.destination,
                pdu,
            })
        }
        0xaf if command && frame.information.first() == Some(&0x32) => {
            let peer_cp = Xid3::decode(frame.information)
                .and_then(|xid| xid.cp_name())
                .map_err(|error| {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("native peer XID3 has no valid CP: {error}"),
                    )
                })?;
            Ok(NativeOfferAction::Offer {
                proxy_mac: frame.destination,
                peer_cp,
            })
        }
        _ => Ok(NativeOfferAction::Ignore),
    }
}

pub(crate) fn classify_offer(
    bytes: &[u8],
    guest_mac: [u8; 6],
    allowed_proxy_macs: &HashSet<[u8; 6]>,
    active_proxy_macs: &HashSet<[u8; 6]>,
) -> io::Result<Option<([u8; 6], Option<String>)>> {
    let Ok(frame) = parse_8023(bytes) else {
        return Ok(None);
    };
    if frame.source != guest_mac
        || !frame.is_sna()
        || !allowed_proxy_macs.contains(&frame.destination)
        || active_proxy_macs.contains(&frame.destination)
    {
        return Ok(None);
    }
    // An old I/RR/UA frame can arrive after a prior association was retired.
    // Only a command Type1 bootstrap can claim a new proxy association.
    let peer_cp = match frame.control {
        Control::Unnumbered { byte } if !frame.is_response() => match byte & !0x10 {
            0xaf if frame.information.is_empty() => None,
            0xaf if frame.information.first() == Some(&0x32) => Some(
                Xid3::decode(frame.information)
                    .and_then(|xid| xid.cp_name())
                    .map_err(|error| {
                        io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!("invalid LLC XID3 offer: {error}"),
                        )
                    })?,
            ),
            0xe3 => None,
            _ => return Ok(None),
        },
        _ => return Ok(None),
    };
    Ok(Some((frame.destination, peer_cp)))
}

impl LlcIngressOffer {
    /// Pass an owned endpoint and its first events to the native APPN
    /// converter. The opening frame cannot be lost between sockets.
    pub(crate) fn into_endpoint(self) -> io::Result<(Endpoint, Vec<Event>, Option<String>)> {
        self.into_endpoint_with_gate(false)
    }

    fn into_endpoint_with_gate(
        self,
        connect_allowed: bool,
    ) -> io::Result<(Endpoint, Vec<Event>, Option<String>)> {
        let mut endpoint = Endpoint::open(&self.interface, self.guest_mac, self.proxy_mac)?;
        if !connect_allowed {
            endpoint.set_connect_allowed(false)?;
        }
        let first_events = endpoint.inject_frame(&self.first_frame, true)?;
        Ok((endpoint, first_events, self.peer_cp))
    }

    /// Open a private LLC2 association and replay the offered first frame.
    pub(crate) fn open_port(self) -> io::Result<AutoLlcPort> {
        let interface = self.interface.clone();
        let guest_mac = self.guest_mac;
        let (endpoint, first_events, _) = self.into_endpoint_with_gate(true)?;
        Ok(AutoLlcPort {
            endpoint,
            first_events: first_events.into(),
            interface,
            guest_mac,
            observed_cp: None,
            identity_observations: Vec::new(),
            establishment_deadline: Some(Instant::now() + ESTABLISHMENT_TIMEOUT),
        })
    }
}

pub(crate) struct AutoLlcPort {
    endpoint: Endpoint,
    first_events: VecDeque<Event>,
    interface: String,
    guest_mac: [u8; 6],
    observed_cp: Option<String>,
    identity_observations: Vec<IdentityObservation>,
    establishment_deadline: Option<Instant>,
}

impl AutoLlcPort {
    /// A remote circuit can select a known local LLC attachment before that
    /// attachment sends its first frame. The caller reserves the MAC in the
    /// listener first and releases it when the circuit closes.
    pub(crate) fn open_outbound(
        interface: &str,
        guest_mac: [u8; 6],
        proxy_mac: [u8; 6],
    ) -> io::Result<Self> {
        Ok(Self {
            endpoint: Endpoint::open(interface, guest_mac, proxy_mac)?,
            first_events: VecDeque::new(),
            interface: interface.to_owned(),
            guest_mac,
            observed_cp: None,
            identity_observations: Vec::new(),
            establishment_deadline: Some(Instant::now() + ESTABLISHMENT_TIMEOUT),
        })
    }

    fn record_peer(&self, state: &str) {
        let Some(status) = crate::status() else {
            return;
        };
        let key = format!("llc:{}:{}", self.interface, format_mac(self.guest_mac));
        let now = now_ms();
        status.upsert_peer(LocalPeerStatus {
            key,
            transport: "llc2".into(),
            locator: format!("{} {}", self.interface, format_mac(self.guest_mac)),
            cp: self.observed_cp.clone(),
            lus: Vec::new(),
            lu_seen_ms: Default::default(),
            state: state.into(),
            first_seen_ms: now,
            last_seen_ms: now,
            last_error: None,
        });
    }

    fn map_events(&mut self, events: Vec<Event>) -> Vec<RouterEvent> {
        let mut routed = Vec::with_capacity(events.len());
        for event in events {
            match &event {
                Event::Type1(pdu)
                    if pdu.get(2).is_some_and(|byte| byte & !0x10 == 0xaf)
                        && pdu.get(3) == Some(&0x32) =>
                {
                    match Xid3::decode(&pdu[3..]).and_then(|xid| xid.cp_name()) {
                        Ok(cp) if self.observed_cp.as_deref() != Some(&cp) => {
                            if let Some(assigned) = crate::status()
                                .and_then(|status| status.snapshot().concentrator)
                                .and_then(|upstream| upstream.allowed_netid)
                            {
                                if cp
                                    .split_once('.')
                                    .is_some_and(|(netid, _)| netid != assigned)
                                {
                                    tracing::warn!(interface = %self.interface, guest_mac = %format_mac(self.guest_mac), cp = %cp, assigned_netid = %assigned, "LLC CP outside upstream NETID; reachable locally only");
                                }
                            }
                            self.observed_cp = Some(cp.clone());
                            self.identity_observations
                                .push(IdentityObservation::ControlPoint(cp));
                            if self.endpoint.state() == State::Connected {
                                self.establishment_deadline = None;
                            }
                            self.record_peer(if self.endpoint.state() == State::Connected {
                                "connected"
                            } else {
                                "observed"
                            });
                        }
                        Ok(_) => {}
                        Err(error) => {
                            tracing::warn!(interface = %self.interface, guest_mac = %format_mac(self.guest_mac), error = %error, "invalid guest XID3 ignored")
                        }
                    }
                }
                Event::Connected => {
                    self.record_peer("connected");
                    if self.observed_cp.is_some() {
                        self.establishment_deadline = None;
                    }
                }
                Event::Disconnected | Event::TimedOut => {
                    self.record_peer("disconnected");
                    self.establishment_deadline = None;
                    if self.observed_cp.take().is_some() {
                        self.identity_observations
                            .push(IdentityObservation::Withdraw);
                    }
                }
                _ => {}
            }
            routed.push(map_event(event));
        }
        routed
    }
}

impl RoutePort for AutoLlcPort {
    fn poll(&mut self, can_accept_information: bool) -> io::Result<Option<Vec<RouterEvent>>> {
        if !self.first_events.is_empty() {
            let first = self.first_events.drain(..).collect();
            return Ok(Some(self.map_events(first)));
        }
        Ok(self
            .endpoint
            .poll(can_accept_information)?
            .map(|events| self.map_events(events)))
    }

    fn tick(&mut self) -> io::Result<Vec<RouterEvent>> {
        let events = self.endpoint.tick()?;
        let mut routed = self.map_events(events);
        if self
            .establishment_deadline
            .is_some_and(|deadline| Instant::now() >= deadline)
        {
            tracing::warn!(interface = %self.interface, guest_mac = %format_mac(self.guest_mac),
                "LLC session establishment timed out");
            self.endpoint.disconnect()?;
            routed.extend(self.map_events(vec![Event::TimedOut]));
        }
        Ok(routed)
    }

    fn send(&mut self, unit: RoutedUnit) -> io::Result<bool> {
        match unit {
            RoutedUnit::DlcType1(pdu) => {
                self.endpoint.send_type1(&relayed_type1_for_lan(pdu))?;
                Ok(true)
            }
            RoutedUnit::SnaInformation(data) => self.endpoint.queue_information(data),
            _ => Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "encapsulation requires an LLC converter",
            )),
        }
    }

    fn has_capacity(&self) -> bool {
        self.endpoint.has_capacity()
    }
    fn available_receive_slots(&self) -> usize {
        self.endpoint.available_receive_slots()
    }
    fn take_completed_information_count(&mut self) -> usize {
        self.endpoint.take_completed_information_count()
    }
    fn set_ingress_busy(&mut self, busy: bool) -> io::Result<()> {
        self.endpoint.set_local_busy(busy)
    }
    fn on_peer_ready(&mut self) -> io::Result<()> {
        if self.endpoint.state() == State::Disconnected {
            self.endpoint.begin_connect_after(CONNECT_BARRIER);
        }
        Ok(())
    }
    fn disconnect(&mut self) -> io::Result<()> {
        self.endpoint.disconnect()?;
        self.record_peer("disconnected");
        self.establishment_deadline = None;
        if self.observed_cp.take().is_some() {
            self.identity_observations
                .push(IdentityObservation::Withdraw);
        }
        Ok(())
    }
    fn take_identity_observations(&mut self) -> Vec<IdentityObservation> {
        std::mem::take(&mut self.identity_observations)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.endpoint.flush()
    }
}

fn map_event(event: Event) -> RouterEvent {
    match event {
        Event::Type1(pdu) => RouterEvent::Unit(RoutedUnit::DlcType1(guest_type1_for_circuit(pdu))),
        Event::Information(data) => RouterEvent::Unit(RoutedUnit::SnaInformation(data)),
        Event::Connected => RouterEvent::Ready,
        Event::Disconnected => RouterEvent::Closed,
        Event::TimedOut => RouterEvent::TimedOut,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn frame(destination: [u8; 6], source: [u8; 6], pdu: &[u8]) -> Vec<u8> {
        let mut frame = Vec::new();
        frame.extend(destination);
        frame.extend(source);
        frame.extend(u16::try_from(pdu.len()).unwrap().to_be_bytes());
        frame.extend(pdu);
        frame
    }

    #[test]
    fn test_responses_from_the_guest_are_recognised() {
        let guest = [0x02, 0, 0, 0, 0, 1];
        let proxy = [0x02, 0x53, 0x4e, 0, 0, 1];
        // Response (SSAP low bit set), with and without the final bit.
        assert_eq!(
            test_response_to(&frame(proxy, guest, &[4, 5, 0xf3]), guest),
            Some(proxy)
        );
        assert_eq!(
            test_response_to(&frame(proxy, guest, &[4, 5, 0xe3, 1, 2]), guest),
            Some(proxy)
        );
        // A TEST command, another station, or an XID response is not one.
        assert_eq!(
            test_response_to(&frame(proxy, guest, &[4, 4, 0xf3]), guest),
            None
        );
        assert_eq!(
            test_response_to(&frame(proxy, [0x02, 0, 0, 0, 0, 2], &[4, 5, 0xf3]), guest),
            None
        );
        assert_eq!(
            test_response_to(&frame(proxy, guest, &[4, 5, 0xbf]), guest),
            None
        );
    }

    #[test]
    fn only_allowed_unclaimed_proxy_macs_offer_a_session() {
        let guest = [0x02, 0, 0, 0, 0, 1];
        let proxy = [0x02, 0x53, 0x4e, 0, 0, 1];
        let pdu = [4, 4, 0xaf];
        let bytes = frame(proxy, guest, &pdu);
        let allowed = HashSet::from([proxy]);
        assert_eq!(
            classify_offer(&bytes, guest, &allowed, &HashSet::new()).unwrap(),
            Some((proxy, None))
        );
        assert_eq!(
            classify_offer(&bytes, guest, &allowed, &HashSet::from([proxy])).unwrap(),
            None
        );
        assert_eq!(
            classify_offer(&bytes, guest, &HashSet::new(), &HashSet::new()).unwrap(),
            None
        );
        let wrong_guest = [0x02, 0, 0, 0, 0, 2];
        assert_eq!(
            classify_offer(&bytes, wrong_guest, &allowed, &HashSet::new()).unwrap(),
            None
        );
    }

    #[test]
    fn xid3_offer_reports_observed_cp() {
        let guest = [0x02, 0, 0, 0, 0, 1];
        let proxy = [0x02, 0x53, 0x4e, 0, 0, 1];
        let xid = [
            0x32, 0x2f, 0xff, 0xf1, 0x23, 0x45, 0x00, 0x00, 0x00, 0xb4, 0xc0, 0x00, 0x00, 0x00,
            0x00, 0x80, 0x01, 0x01, 0x0b, 0x50, 0x00, 0x05, 0xd8, 0x00, 0x00, 0x00, 0x00, 0x07,
            0x00, 0x0e, 0x0c, 0xf4, 0xe2, 0xd6, 0xd3, 0xd5, 0xc5, 0xe3, 0x4b, 0xe2, 0xd5, 0xc1,
            0xc2, 0x10, 0x02, 0x11, 0x01,
        ];
        let mut pdu = vec![4, 4, 0xaf];
        pdu.extend(xid);
        assert_eq!(
            classify_offer(
                &frame(proxy, guest, &pdu),
                guest,
                &HashSet::from([proxy]),
                &HashSet::new(),
            )
            .unwrap(),
            Some((proxy, Some("SOLNET.SNAB".into())))
        );
        let native = HashSet::from([proxy]);
        assert_eq!(
            classify_native_offer(
                &frame(proxy, guest, &[4, 4, 0xbf]),
                guest,
                &native,
                &HashSet::new()
            )
            .unwrap(),
            NativeOfferAction::Reply {
                proxy_mac: proxy,
                pdu: vec![4, 5, 0xbf]
            }
        );
        assert_eq!(
            classify_native_offer(&frame(proxy, guest, &pdu), guest, &native, &HashSet::new())
                .unwrap(),
            NativeOfferAction::Offer {
                proxy_mac: proxy,
                peer_cp: "SOLNET.SNAB".into()
            }
        );
        let mut unsolicited_response = pdu.clone();
        unsolicited_response[1] = 5;
        assert_eq!(
            classify_native_offer(
                &frame(proxy, guest, &unsolicited_response),
                guest,
                &native,
                &HashSet::new()
            )
            .unwrap(),
            NativeOfferAction::Ignore
        );
        assert_eq!(
            classify_native_offer(
                &frame(proxy, guest, &pdu),
                guest,
                &native,
                &HashSet::from([proxy])
            )
            .unwrap(),
            NativeOfferAction::Ignore
        );
    }

    #[test]
    fn malformed_xid3_offer_is_rejected() {
        let guest = [0x02, 0, 0, 0, 0, 1];
        let proxy = [0x02, 0x53, 0x4e, 0, 0, 1];
        let bytes = frame(proxy, guest, &[4, 4, 0xaf, 0x32]);
        assert_eq!(
            classify_offer(&bytes, guest, &HashSet::from([proxy]), &HashSet::new(),)
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidData
        );
    }

    /// A native-profile XID3 from an SDLC LEN node, relayed over the
    /// WebSocket, reaches the LAN with the LLC2 link's fields: ABM on, the
    /// window this endpoint acknowledges. Node fields and role stay.
    #[test]
    fn relayed_nrm_xid3_reaches_the_lan_with_this_links_fields() {
        use crate::native_len_fixture::{len_nrm_xid3, len_nrm_xid3_pdu};
        let event = crate::remote::encode_type1(&len_nrm_xid3_pdu(0x10, false)).unwrap();
        let from_ws = crate::remote::decode_type1(event).unwrap();
        let lan = relayed_type1_for_lan(from_ws);
        assert_eq!(lan[..3], [4, 4, 0xbf]);
        let xid = Xid3::decode(&lan[3..]).unwrap();
        assert!(xid.abm_capable());
        assert_eq!(xid.role(), Ok(router_core::xid3::Role::Primary));
        assert_eq!(xid.max_receive_btu(), 265);
        assert_eq!(xid.max_iframes_before_ack(), 1);
        let nrm = len_nrm_xid3(0x10);
        for i in (0..nrm.len()).filter(|i| ![19, 27].contains(i)) {
            assert_eq!(lan[3 + i], nrm[i], "byte {i}");
        }
        // TEST and null XID are not touched.
        assert_eq!(
            relayed_type1_for_lan(vec![4, 4, 0xf3, 1, 2]),
            [4, 4, 0xf3, 1, 2]
        );
        assert_eq!(relayed_type1_for_lan(vec![4, 5, 0xbf]), [4, 5, 0xbf]);
    }

    /// LLC to LLC: a token-ring-sized BTU and a modulo-128 window from the
    /// far LAN are clamped to what this endpoint honours.
    #[test]
    fn llc_to_llc_xid3_is_clamped_to_this_endpoint() {
        let mut far = crate::native_len_fixture::len_nrm_xid3_pdu(0x70, true);
        far[3 + 19] = 0x70; // ABM, negotiable
        far[3 + 21..3 + 23].copy_from_slice(&4105u16.to_be_bytes());
        far[3 + 27] = 127;
        let lan = relayed_type1_for_lan(far.clone());
        let xid = Xid3::decode(&lan[3..]).unwrap();
        assert_eq!(xid.max_receive_btu(), 1496);
        assert_eq!(xid.max_iframes_before_ack(), 1);
        assert_eq!(lan[..3 + 21], far[..3 + 21]);
    }

    /// LAN to WebSocket: the guest's XID3 leaves with its own ABM bit and
    /// window; only a BTU over what this LAN delivers to it is clamped.
    #[test]
    fn guest_xid3_leaves_for_the_websocket_with_only_its_btu_clamped() {
        let mut guest = crate::native_len_fixture::len_nrm_xid3_pdu(0x70, false);
        guest[3 + 19] = 0x70;
        let RouterEvent::Unit(RoutedUnit::DlcType1(pdu)) = map_event(Event::Type1(guest.clone()))
        else {
            panic!("not a Type1 unit");
        };
        let event = crate::remote::encode_type1(&pdu).unwrap();
        assert_eq!(event.information, guest[3..]);

        let mut large = guest.clone();
        large[3 + 21..3 + 23].copy_from_slice(&4105u16.to_be_bytes());
        let RouterEvent::Unit(RoutedUnit::DlcType1(pdu)) = map_event(Event::Type1(large.clone()))
        else {
            panic!("not a Type1 unit");
        };
        let xid = Xid3::decode(&pdu[3..]).unwrap();
        assert_eq!(xid.max_receive_btu(), 1496);
        assert_eq!(pdu[..3 + 21], large[..3 + 21]);
        assert_eq!(pdu[3 + 23..], large[3 + 23..]);
    }
}
