//! Per-session MPTN relay runtime: every TCP62 association of one AnyNet
//! guest shares one native WebSocket circuit (NativeDlc profile).
//!
//! The router stands in for the guest on the native side: it is the XID
//! primary with the guest's CP name, and each TCP62 session gets its own
//! FID2 address. BINDs, SNASVCMG included, are relayed end to end by
//! `mptn_session_relay`; this module only schedules I/O. Native output is
//! served round-robin under circuit credit. TCP62 expedited data is
//! acknowledged only after the circuit reports native delivery. Losing the
//! circuit aborts every association; the caller then reconnects.

use crate::{
    config::parse_cp,
    mptn_gateway_port::{GatewayConfig, GatewayEvent, MptnGatewayPort, UNOWNED_ASSOCIATION_ID},
    remote::{Config as WsConfig, WsRoutePort},
    routing::{RoutePort, RoutedUnit, RouterEvent},
    virtual_native_cp::VirtualNativeCp,
    STOP,
};
use router_core::{xid3::Role, xid3::Xid3, xid3_local::LocalLlcProfile};
use std::{
    collections::VecDeque,
    fs::File,
    io::{self, Read},
    net::{IpAddr, SocketAddr},
    sync::atomic::Ordering,
    thread,
    time::Duration,
};
use transport_ip_sna::{
    anynet::TcpRecord,
    mptn_compensations::CompensationSet,
    mptn_management_responder::V5Options,
    mptn_session_relay::{
        NativeEvent, Release, SessionTable, TcpDisposition, TcpOutput, UnbindReason,
    },
};
use transport_ws::wire;

const IDLE_POLL: Duration = Duration::from_micros(200);
const OUTBOUND_CONNECT_TIMEOUT: Duration = Duration::from_secs(3);
const EXPEDITED_ACK: [u8; 5] = [0, 0, 0, 5, 0x03];
const EMPTY_ABORT: [u8; 5] = [0, 0, 0, 5, 0x10];

/// One AnyNet guest relayed onto one concentrator circuit.
#[derive(Clone)]
pub(crate) struct RelayGatewayConfig {
    pub(crate) remote: WsConfig,
    pub(crate) local_ip: IpAddr,
    pub(crate) peer_ip: IpAddr,
    /// The guest's CP, presented in the native XID3 and checked in FQPCIDs.
    pub(crate) local_cp: String,
    /// The concentrator CP expected in its XID3.
    pub(crate) peer_cp: String,
    /// The guest LU: PLU of guest BINDs, SLU of concentrator BINDs.
    pub(crate) source_lu: String,
    /// The concentrator LU.
    pub(crate) destination_lu: String,
    pub(crate) local_station: String,
    pub(crate) local_node_id: [u8; 4],
    pub(crate) tg_number: u8,
}

impl RelayGatewayConfig {
    pub(crate) fn validate(&self) -> io::Result<()> {
        for name in [
            &self.local_cp,
            &self.peer_cp,
            &self.source_lu,
            &self.destination_lu,
        ] {
            parse_cp(name)?;
        }
        if self.local_cp == self.peer_cp
            || self.source_lu == self.destination_lu
            || self.local_ip == self.peer_ip
        {
            return Err(invalid("MPTN relay identities must differ"));
        }
        self.local_xid()?;
        Ok(())
    }

    fn local_xid(&self) -> io::Result<Xid3> {
        // The guest is primary on its own LLC link; the concentrator's
        // native probe answers as secondary. The relay stands in for the
        // guest, so its configured node ID may lie in an IBM-assigned
        // block rather than the FFF/000 blocks of a router-owned identity.
        if u32::from_be_bytes(self.local_node_id) & 0x000f_ffff == 0 {
            return Err(invalid("MPTN relay local_node_id must be nonzero"));
        }
        let mut xid = LocalLlcProfile {
            cp_name: self.local_cp.clone(),
            station_name: self.local_station.clone(),
            node_id: [0xff, 0xf0, 0, 1],
            tg_number: self.tg_number,
            max_receive_btu: 1496,
            max_iframes_before_ack: 1,
            role: Role::Primary,
        }
        .build()
        .map_err(|error| invalid(format!("local XID3: {error}")))?;
        xid.set_node_id(self.local_node_id);
        Ok(xid)
    }
}

fn invalid(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message.into())
}

fn circuit_lost() -> io::Error {
    io::Error::new(
        io::ErrorKind::ConnectionAborted,
        "native relay circuit closed",
    )
}

fn fresh_correlator() -> io::Result<[u8; 8]> {
    let mut correlator = [0u8; 8];
    File::open("/dev/urandom")?.read_exact(&mut correlator)?;
    if correlator == [0; 8] {
        correlator[7] = 1;
    }
    Ok(correlator)
}

/// What a native PIU's circuit delivery completes.
#[derive(Clone, Copy, Debug)]
enum Delivery {
    TcpExpedited(u64),
    UdpExpedited(u64, u16),
}

struct Held {
    association: u64,
    output: TcpOutput,
    after: Option<Vec<u8>>,
}

pub(crate) struct RelayGateway<P: RoutePort> {
    native: P,
    cp: VirtualNativeCp,
    xid_started: bool,
    link_ready: bool,
    table: SessionTable,
    /// Native PIUs not yet credited by the circuit, oldest first.
    inflight: VecDeque<Option<Delivery>>,
    /// Native input whose TCP62 output awaits queue space. While set, the
    /// circuit is not polled for further information.
    held: Option<Held>,
    acks: VecDeque<u64>,
    connect_timeout: Duration,
}

impl<P: RoutePort> RelayGateway<P> {
    pub(crate) fn new(
        native: P,
        local_xid: Xid3,
        local_cp: &str,
        peer_cp: &str,
    ) -> io::Result<Self> {
        Ok(Self {
            native,
            cp: VirtualNativeCp::new(local_xid, local_cp, peer_cp)?,
            xid_started: false,
            link_ready: false,
            table: SessionTable::new(),
            inflight: VecDeque::new(),
            held: None,
            acks: VecDeque::new(),
            connect_timeout: OUTBOUND_CONNECT_TIMEOUT,
        })
    }

    #[cfg(test)]
    pub(crate) fn native_mut(&mut self) -> &mut P {
        &mut self.native
    }

    #[cfg(test)]
    pub(crate) fn sessions(&self) -> usize {
        self.table.len()
    }

    /// One bounded scheduling pass. Returns whether anything progressed.
    pub(crate) fn step(&mut self, listener: &mut MptnGatewayPort) -> io::Result<bool> {
        let mut progress = false;
        if !self.xid_started {
            let pdu = self.cp.prepare_active_null_xid()?;
            if !self.native.send(RoutedUnit::DlcType1(pdu.clone()))? {
                return Err(invalid("WebSocket refused the relay null XID"));
            }
            self.cp.confirm_sent(&pdu)?;
            self.xid_started = true;
            progress = true;
        }
        let ticked = self.native.tick()?;
        progress |= !ticked.is_empty();
        self.native_events(listener, ticked)?;
        progress |= self.complete_deliveries(listener)?;
        progress |= self.retry_tcp(listener)?;
        if self.held.is_none() {
            if let Some(events) = self.native.poll(true)? {
                progress = true;
                self.native_events(listener, events)?;
            }
        }
        if let Some((id, event)) = listener.poll_association_once(true)? {
            progress = true;
            self.tcp_event(listener, id, event)?;
            if id != UNOWNED_ASSOCIATION_ID {
                listener.take_completed_user_records_for(id);
            }
        }
        progress |= self.send_native(listener)?;
        self.native.flush()?;
        Ok(progress)
    }

    fn native_events(
        &mut self,
        listener: &mut MptnGatewayPort,
        events: Vec<RouterEvent>,
    ) -> io::Result<()> {
        for event in events {
            match event {
                RouterEvent::Unit(RoutedUnit::DlcType1(pdu)) => {
                    if self.link_ready {
                        continue;
                    }
                    if let Some(reply) = self.cp.receive_type1(&pdu)? {
                        if !self.native.send(RoutedUnit::DlcType1(reply.clone()))? {
                            return Err(invalid("WebSocket refused the relay XID"));
                        }
                        self.cp.confirm_sent(&reply)?;
                    }
                    self.complete_local_link()?;
                }
                // The QA probe announces LinkReady itself; the production
                // printer service waits for the DLC owner's LinkReady.
                RouterEvent::Ready if self.link_ready => {}
                RouterEvent::Ready => self.complete_local_link()?,
                RouterEvent::Unit(RoutedUnit::SnaInformation(piu)) => {
                    self.native_information(listener, &piu)?;
                }
                RouterEvent::Unit(_) => {
                    return Err(invalid("unsupported relay circuit encapsulation"));
                }
                RouterEvent::Closed | RouterEvent::TimedOut => {
                    self.abort_all(listener);
                    return Err(circuit_lost());
                }
                RouterEvent::ManagedMac(_) => {}
            }
        }
        Ok(())
    }

    /// The router owns this virtual link, as the LLC port owns LLC2 on a
    /// native route: once XID3 activation completes it reports LinkReady
    /// to the concentrator itself and releases PIUs held until then.
    fn complete_local_link(&mut self) -> io::Result<()> {
        if self.link_ready || !self.cp.xid_ready() {
            return Ok(());
        }
        self.cp.receive_link_ready()?;
        self.native.on_peer_ready()?;
        self.link_ready = true;
        tracing::info!("MPTN relay native link ready");
        Ok(())
    }

    fn native_information(&mut self, listener: &mut MptnGatewayPort, piu: &[u8]) -> io::Result<()> {
        if self.held.is_some() {
            return Err(invalid("native relay input arrived while output is held"));
        }
        match self.table.native_input(piu, fresh_correlator)? {
            NativeEvent::OpenOutbound { key, connect } => {
                match listener.open_outbound(connect, self.connect_timeout) {
                    Ok(id) => {
                        tracing::info!(
                            association = id,
                            ?key,
                            "relaying concentrator BIND to TCP62"
                        );
                        self.table.bind_outbound(key, id)?;
                    }
                    Err(error) => {
                        tracing::warn!(%error, ?key, "TCP62 guest unreachable for concentrator BIND");
                        self.table.reject_outbound(key)?;
                    }
                }
                self.native.on_downstream_completed(1)?;
            }
            NativeEvent::Tcp {
                association,
                output,
                after,
            } => {
                self.held = Some(Held {
                    association,
                    output,
                    after,
                });
                self.retry_tcp(listener)?;
            }
            NativeEvent::Unbound {
                association,
                reason,
            } => {
                tracing::info!(association, ?reason, "relay session unbound");
                let result = match reason {
                    UnbindReason::TcpAbort | UnbindReason::TcpClosed => {
                        listener.close_association_for(association)
                    }
                    UnbindReason::UdpAbort(sequence) => {
                        listener.complete_udp_abort_for(association, sequence)
                    }
                    UnbindReason::Abandoned => Ok(()),
                };
                if let Err(error) = result {
                    tracing::debug!(association, %error, "TCP62 association already closed");
                }
                self.native.on_downstream_completed(1)?;
            }
            NativeEvent::Consumed => self.native.on_downstream_completed(1)?,
            NativeEvent::Ignored(reason) => {
                tracing::debug!(reason, "ignoring native relay PIU");
                self.native.on_downstream_completed(1)?;
            }
        }
        Ok(())
    }

    fn retry_tcp(&mut self, listener: &mut MptnGatewayPort) -> io::Result<bool> {
        let mut progress = false;
        if let Some(held) = self.held.take() {
            let id = held.association;
            let queued = match &held.output {
                TcpOutput::ConnectResponse { bytes, .. } => {
                    listener.queue_relay_connect_response_for(id, bytes)
                }
                TcpOutput::Record(record) if listener.user_active_for(id) => {
                    listener.queue_user_record_for(id, record)
                }
                TcpOutput::Record(_) if listener.has_association(id) => Ok(false),
                TcpOutput::Record(_) => Err(invalid("TCP62 association closed")),
                TcpOutput::Abort(record) => listener.queue_tcp_abort_for(id, record),
            };
            match queued {
                Ok(true) => {
                    self.table.after_tcp(id, held.after);
                    self.native.on_downstream_completed(1)?;
                    progress = true;
                }
                Ok(false) => self.held = Some(held),
                Err(error) => {
                    tracing::debug!(association = id, %error, "dropping relay output for closed TCP62 association");
                    if matches!(held.output, TcpOutput::Abort(_)) {
                        self.table.after_tcp(id, held.after);
                    } else {
                        self.table.tcp_closed(id)?;
                    }
                    self.native.on_downstream_completed(1)?;
                    progress = true;
                }
            }
        }
        while let Some(id) = self.acks.front().copied() {
            let ack = TcpRecord::decode(EXPEDITED_ACK.to_vec())?;
            match listener.queue_user_record_for(id, &ack) {
                Ok(true) => {}
                Ok(false) => break,
                Err(error) => {
                    tracing::debug!(association = id, %error, "dropping TCP62 expedited ACK");
                }
            }
            self.acks.pop_front();
            progress = true;
        }
        Ok(progress)
    }

    fn complete_deliveries(&mut self, listener: &mut MptnGatewayPort) -> io::Result<bool> {
        let completed = self.native.take_completed_information_count();
        for _ in 0..completed {
            let marker = self
                .inflight
                .pop_front()
                .ok_or_else(|| invalid("circuit credit for unsent relay PIU"))?;
            let result = match marker {
                Some(Delivery::TcpExpedited(id)) => {
                    let result = listener.complete_tcp_expedited_for(id);
                    if result.is_ok() {
                        self.acks.push_back(id);
                    }
                    result
                }
                Some(Delivery::UdpExpedited(id, sequence)) => {
                    listener.complete_udp_expedited_for(id, sequence)
                }
                None => Ok(()),
            };
            if let Err(error) = result {
                tracing::debug!(%error, "expedited delivery for a closed TCP62 association");
            }
        }
        Ok(completed != 0)
    }

    fn send_native(&mut self, listener: &mut MptnGatewayPort) -> io::Result<bool> {
        let mut progress = false;
        while self.link_ready && self.native.has_capacity() {
            let Some(out) = self.table.next_native() else {
                break;
            };
            if !self.native.send(RoutedUnit::SnaInformation(out.piu))? {
                return Err(invalid("relay circuit refused information within credit"));
            }
            progress = true;
            let marker = match (out.release, out.association) {
                (Release::TcpRecord, Some(id)) => {
                    let _ = listener.complete_user_record_for(id);
                    None
                }
                (Release::TcpExpedited, Some(id)) => {
                    let _ = listener.complete_user_record_for(id);
                    Some(Delivery::TcpExpedited(id))
                }
                (Release::UdpExpedited(sequence), Some(id)) => {
                    Some(Delivery::UdpExpedited(id, sequence))
                }
                _ => None,
            };
            self.inflight.push_back(marker);
        }
        Ok(progress)
    }

    fn tcp_event(
        &mut self,
        listener: &mut MptnGatewayPort,
        id: u64,
        event: GatewayEvent,
    ) -> io::Result<()> {
        let result = match event {
            GatewayEvent::UserBind(offer) => {
                tracing::info!(association = id, kind = ?offer.kind(), "relaying TCP62 BIND to the native circuit");
                self.table.open_guest(id, offer.connect()).map(|_| ())
            }
            GatewayEvent::UserNormal(record) | GatewayEvent::UserExpedited(record) => {
                match self.table.tcp_record(id, &record) {
                    Ok(TcpDisposition::Complete) => listener.complete_user_record_for(id),
                    Ok(TcpDisposition::Queued) => Ok(()),
                    Err(error) => Err(error),
                }
            }
            GatewayEvent::UserUdpExpedited { sequence, reduced } => {
                self.table.udp_expedited(id, sequence, &reduced)
            }
            GatewayEvent::UserAbort(record) => {
                let image = (record.bytes.len() > 5).then(|| &record.bytes[5..]);
                self.table.tcp_abort(id, image, UnbindReason::TcpAbort)
            }
            GatewayEvent::UserUdpAbort { sequence, reduced } => {
                self.table
                    .tcp_abort(id, Some(&reduced), UnbindReason::UdpAbort(sequence))
            }
            GatewayEvent::OutboundResponse(response) => self
                .table
                .tcp_connect_response(id, &response)
                .map(|active| {
                    tracing::info!(
                        association = id,
                        active,
                        "TCP62 guest answered concentrator BIND"
                    );
                }),
            GatewayEvent::Closed => self.table.tcp_closed(id),
            GatewayEvent::Rejected(reason) => {
                tracing::warn!(association = id, reason, "TCP62 relay association rejected");
                if id == UNOWNED_ASSOCIATION_ID {
                    Ok(())
                } else {
                    self.table.tcp_closed(id)
                }
            }
            GatewayEvent::ManagementReady | GatewayEvent::OutboundUdpAbortAcknowledged => Ok(()),
        };
        if let Err(error) = result {
            tracing::warn!(association = id, %error, "closing TCP62 relay association");
            let _ = listener.close_association_for(id);
            self.table.tcp_closed(id)?;
        }
        Ok(())
    }

    fn abort_all(&mut self, listener: &mut MptnGatewayPort) {
        let abort = TcpRecord::decode(EMPTY_ABORT.to_vec()).expect("valid empty Abort");
        let associations = self.table.abort_all();
        for id in &associations {
            if let Err(error) = listener.queue_tcp_abort_for(*id, &abort) {
                tracing::debug!(association = id, %error, "TCP62 Abort not queued");
            }
        }
        // Give the queued Aborts a bounded chance to reach the guest.
        for _ in 0..associations.len() * 4 {
            if listener.poll_association_once(false).is_err() {
                break;
            }
        }
        self.held = None;
        self.acks.clear();
        self.inflight.clear();
    }
}

/// Connect to the concentrator and relay until the circuit or the TCP62
/// listener fails. The caller retries with a fresh circuit.
pub(crate) fn run_once(config: &RelayGatewayConfig) -> io::Result<()> {
    config.validate()?;
    let hosted = parse_cp(&config.source_lu)?;
    let export = crate::remote::lu_export(
        hosted.clone(),
        parse_cp(&config.local_cp)?,
        vec![wire::LuType::LuType62 as i32],
    );
    // Connect on a worker thread so STOP is honoured while it is pending.
    let Some(mut ports) =
        WsRoutePort::start_gateway_v2(config.remote.clone(), vec![export], hosted)?.wait(&STOP)?
    else {
        return Ok(());
    };
    let port = ports.remove(0);
    let mut listener = MptnGatewayPort::bind(GatewayConfig {
        local: SocketAddr::new(config.local_ip, 397),
        peer_ip: config.peer_ip,
        source_lu: config.source_lu.clone(),
        destination_lu: config.destination_lu.clone(),
        available_compensations: CompensationSet::from_codes(&[0, 1, 3, 0x10, 0x20, 0x83])
            .map_err(io::Error::other)?,
        options: V5Options {
            son_handler: false,
            keepalive_handler: false,
        },
        cnos_mode: String::new(),
        cnos_limit: 8,
        allow_resumed_user: true,
    })?;
    listener.enable_relay();
    listener.set_expected_peer_cp(config.local_cp.clone());
    let mut gateway =
        RelayGateway::new(port, config.local_xid()?, &config.local_cp, &config.peer_cp)?;
    tracing::info!(
        local_ip = %config.local_ip,
        peer_ip = %config.peer_ip,
        guest_lu = %config.source_lu,
        remote_lu = %config.destination_lu,
        "MPTN session relay listening"
    );
    loop {
        if STOP.load(Ordering::Relaxed) {
            return Ok(());
        }
        if !gateway.step(&mut listener).map_err(session_error)? {
            thread::sleep(IDLE_POLL);
        }
    }
}

/// A peer protocol failure ends this circuit, not the router: the caller
/// reconnects with fresh TCP62 and native state.
fn session_error(error: io::Error) -> io::Error {
    if error.kind() == io::ErrorKind::InvalidData {
        io::Error::new(io::ErrorKind::ConnectionAborted, error)
    } else {
        error
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::native_type1::NativeType1;
    use std::{
        io::Write,
        net::{Ipv4Addr, TcpListener, TcpStream},
    };
    use transport_ip_sna::mptn_connect::{
        Address, Connect, Direction, OptionalField, TransportRequirements,
    };

    // XID3 responses of the production 5494 service (`rws.XID`, CP
    // SNUSNU.SVC, node FFF12346) captured by the relay on 2026-11-30
    // (router-anynet.log): the answer to the null XID, then to an XID3.
    const RWS_XID_NULL_REPLY: &str = "0405bf3249fff123460000b08800000000000001010b400005d80000000001000e0bf4e2d5e4e2d5e44be2e5c30e04f7e2e5c3101700161101130012f5f4f9f4f0f0f2f0f0f0f0f0f0f0f0f1";
    const RWS_XID_REPLY: &str = "0405bf3249fff123460000b08400000000000001010b400005d80000000001000e0bf4e2d5e4e2d5e44be2e5c30e04f7e2e5c3101700161101130012f5f4f9f4f0f0f2f0f0f0f0f0f0f0f0f1";

    enum Responder {
        /// `local_printer_service.go` with `rws.XID`: Ready after answering
        /// the first XID3, answers one further XID3, ignores the rest and
        /// never announces LinkReady; it waits for the DLC owner's.
        Production { xid_replies: usize },
        /// `local_printer_probe.go`: announces LinkReady itself after
        /// answering one XID while already ready.
        Probe {
            type1: NativeType1,
            ready_reply_sent: bool,
        },
    }

    /// Native side of the concentrator printer service.
    struct FakeConcentrator {
        responder: Responder,
        responder_ready: bool,
        /// The relay reported LinkReady (`on_peer_ready`).
        router_link_ready: usize,
        ready: bool,
        xids_received: usize,
        inbox: VecDeque<RouterEvent>,
        received: Vec<Vec<u8>>,
        completed: usize,
        downstream_completed: usize,
    }

    impl FakeConcentrator {
        fn production() -> Self {
            Self::with(Responder::Production { xid_replies: 0 })
        }

        fn probe() -> Self {
            let xid = LocalLlcProfile {
                cp_name: "SNUSNU.SVC".into(),
                station_name: "SVC".into(),
                node_id: [0xff, 0xf1, 0x23, 0x46],
                tg_number: 1,
                max_receive_btu: 1496,
                max_iframes_before_ack: 1,
                role: Role::Secondary,
            }
            .build()
            .unwrap();
            Self::with(Responder::Probe {
                type1: NativeType1::new(xid).unwrap(),
                ready_reply_sent: false,
            })
        }

        fn with(responder: Responder) -> Self {
            Self {
                responder,
                responder_ready: false,
                router_link_ready: 0,
                ready: false,
                xids_received: 0,
                inbox: VecDeque::new(),
                received: Vec::new(),
                completed: 0,
                downstream_completed: 0,
            }
        }

        fn inject(&mut self, piu: &[u8]) {
            self.inbox
                .push_back(RouterEvent::Unit(RoutedUnit::SnaInformation(piu.to_vec())));
        }

        fn take_received(&mut self) -> Vec<Vec<u8>> {
            std::mem::take(&mut self.received)
        }

        fn reply(&mut self, pdu: Vec<u8>) {
            self.inbox
                .push_back(RouterEvent::Unit(RoutedUnit::DlcType1(pdu)));
        }

        fn type1(&mut self, pdu: Vec<u8>) -> io::Result<()> {
            self.xids_received += 1;
            match &mut self.responder {
                Responder::Production { xid_replies } => {
                    if pdu.len() == 3 {
                        self.reply(hex(RWS_XID_NULL_REPLY));
                    } else if *xid_replies < 2 {
                        *xid_replies += 1;
                        self.responder_ready = true;
                        self.reply(hex(RWS_XID_REPLY));
                    }
                }
                Responder::Probe {
                    type1,
                    ready_reply_sent,
                } => {
                    if *ready_reply_sent {
                        return Ok(());
                    }
                    let was_ready =
                        type1.phase() == router_core::xid3_activation::Phase::ReadyForSabme;
                    let reply = type1.on_pdu(&pdu)?;
                    if let Some(reply) = &reply {
                        type1.confirm_sent(reply)?;
                    }
                    if was_ready {
                        *ready_reply_sent = true;
                    }
                    self.responder_ready =
                        type1.phase() == router_core::xid3_activation::Phase::ReadyForSabme;
                    if let Some(reply) = reply {
                        self.reply(reply.pdu);
                    }
                    if was_ready {
                        self.ready = true;
                        self.inbox.push_back(RouterEvent::Ready);
                    }
                }
            }
            Ok(())
        }
    }

    impl RoutePort for FakeConcentrator {
        fn poll(&mut self, _: bool) -> io::Result<Option<Vec<RouterEvent>>> {
            Ok(self.inbox.pop_front().map(|event| vec![event]))
        }
        fn tick(&mut self) -> io::Result<Vec<RouterEvent>> {
            Ok(Vec::new())
        }
        fn send(&mut self, unit: RoutedUnit) -> io::Result<bool> {
            match unit {
                RoutedUnit::DlcType1(pdu) => self.type1(pdu)?,
                RoutedUnit::SnaInformation(piu) => {
                    assert!(
                        self.responder_ready,
                        "SNA information before XID3 activation"
                    );
                    assert!(self.ready, "information before LinkReady");
                    assert!(piu.len() <= 1496);
                    self.received.push(piu);
                    self.completed += 1;
                }
                _ => panic!("unexpected relay unit"),
            }
            Ok(true)
        }
        fn has_capacity(&self) -> bool {
            self.ready
        }
        fn take_completed_information_count(&mut self) -> usize {
            std::mem::take(&mut self.completed)
        }
        fn on_downstream_completed(&mut self, count: usize) -> io::Result<()> {
            self.downstream_completed += count;
            Ok(())
        }
        fn set_ingress_busy(&mut self, _: bool) -> io::Result<()> {
            Ok(())
        }
        fn on_peer_ready(&mut self) -> io::Result<()> {
            // The production service rejects LinkReady before activation.
            assert!(self.responder_ready, "link ready before XID3 activation");
            self.router_link_ready += 1;
            self.ready = true;
            Ok(())
        }
        fn disconnect(&mut self) -> io::Result<()> {
            Ok(())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    fn hex(value: &str) -> Vec<u8> {
        value
            .as_bytes()
            .chunks_exact(2)
            .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
            .collect()
    }

    fn lu(value: &str) -> Vec<u8> {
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

    // Native V5R4 5494 trace (qa-no-nmvt.log, 2026-11-30).
    const MGMT_BIND_RU: &str = "31001307b0b05133078786868707060200000000000000944340000fe2d6d3d5c5e34be2f1f0f5f4f5f0f431000902e2d5c1e2e5c3d4c709030147adc3084580001004e2d6d3d5c5e34be2f1f0f5f4f5f0f40a1300b047adc308458000000ae2d5e4e2d5e44be2e5c36018d35b3e4ae184ba930fe2d6d3d5c5e34bd7d9e3c7e4c5e2e32c0a04087bc3d6d5d5c5c3e3";
    const MGMT_RSP_RU: &str = "31001307b0b0513307018686810706020000000000000000234000001a000902e2d5c1e2e5c3d4c70203020b05e2d5e4e2d5e44be2e5c300006018d35b3e4ae184ba930fe2d6d3d5c5e34bd7d9e3c7e4c5e2e3";
    const DEVICE_BIND_RU: &str = "31001307b0b051330787c7c78707060200000000000000944340000fe2d6d3d5c5e34be2f1f0f5f4f5f0f430000802d8d9d4e3e6e2c309030147ade7370d00001004e2d6d3d5c5e34be2f1f0f5f4f5f0f40a1300b047ade7370d0000000ae2d5e4e2d5e44be2e5c36018d35b3e4ae184ba940fe2d6d3d5c5e34bd7d9e3c7e4c5e2e32c0a01087bc3d6d5d5c5c3e3";
    const DEVICE_RSP_RU: &str = "31001307b0b051330701c7c78107060200000000000000902340000019000802d8d9d4e3e6e2c30203020b05e2d5e4e2d5e44be2e5c300006018d35b3e4ae184ba940fe2d6d3d5c5e34bd7d9e3c7e4c5e2e3";
    const CONTROLLER_BIND: &str = "2f00010200006b800031001307b0b0d0b3000086868000060200000000000000002300000ae2d5e4e2d5e44be2e5c316000802d8d9d4e3e6e2c30b04e2d5e4e2d5e44be2e5c3000fe2d6d3d5c5e34be2f1f0f5f4f5f0f46013cc45d1d17eb3a1b80ae2d5e4e2d5e44be2e5c3";
    const CONTROLLER_RSP: &str = "0000eb800031001307b0b050b300078686870006020000000000000090234000001b000802d8d9d4e3e6e2c31005e2d6d3d5c5e34be2f1f0f5f4f5f0f400006013cc45d1d17eb3a1b80ae2d5e4e2d5e44be2e5c3";
    const CONTROLLER_ATTACH: &str =
        "2e00010200010b9120110502ff0803d000000430f0f6f6000000001212f5000e12e203200100380404d40730";
    const CNOS_RU: &str =
        "0c0502ff0003d000000206f10018121002000000000039003800010007d8d9d4e3e6e2c3";
    const CNOS_REPLY_RU: &str = "001812100a000000000039003800010007d8d9d4e3e6e2c3";

    fn guest_connect(ru: &str, correlator: u8) -> Connect {
        Connect {
            direction: Direction::Request,
            processing: 0x0a,
            ttl: 42,
            destination: Address {
                node: lu("SNUSNU.SVC"),
            },
            source: Address {
                node: lu("SOLNET.S1054504"),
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

    fn record(kind: u8, reduced: &str) -> Vec<u8> {
        let reduced = hex(reduced);
        let mut bytes = ((reduced.len() + 5) as u32).to_be_bytes().to_vec();
        bytes.push(kind);
        bytes.extend_from_slice(&reduced);
        bytes
    }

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

    struct Lab {
        gateway: RelayGateway<FakeConcentrator>,
        listener: MptnGatewayPort,
        guest_listener: TcpListener,
    }

    impl Lab {
        fn new() -> Self {
            Self::with(FakeConcentrator::production())
        }

        fn with(native: FakeConcentrator) -> Self {
            let guest_listener = TcpListener::bind("127.0.0.2:0").unwrap();
            let mut listener = MptnGatewayPort::bind(GatewayConfig {
                local: "127.0.0.1:0".parse().unwrap(),
                peer_ip: Ipv4Addr::new(127, 0, 0, 2).into(),
                source_lu: "SOLNET.S1054504".into(),
                destination_lu: "SNUSNU.SVC".into(),
                available_compensations: CompensationSet::from_codes(&[0, 1, 3, 0x10, 0x20, 0x83])
                    .unwrap(),
                options: V5Options {
                    son_handler: false,
                    keepalive_handler: false,
                },
                cnos_mode: String::new(),
                cnos_limit: 8,
                allow_resumed_user: true,
            })
            .unwrap();
            listener.enable_relay();
            listener.set_expected_peer_cp("SOLNET.PRTGUEST".into());
            listener.set_outbound_peer_port(guest_listener.local_addr().unwrap().port());
            let config = RelayGatewayConfig {
                remote: WsConfig {
                    url: "ws://127.0.0.1:1/router/v1/ws".into(),
                    bearer: String::new(),
                    local_cp: parse_cp("SOLNET.PRTGUEST").unwrap(),
                    target_cp: parse_cp("SNUSNU.SVC").unwrap(),
                    target_lu: Some(parse_cp("SNUSNU.SVC").unwrap()),
                },
                local_ip: Ipv4Addr::new(127, 0, 0, 1).into(),
                peer_ip: Ipv4Addr::new(127, 0, 0, 2).into(),
                local_cp: "SOLNET.PRTGUEST".into(),
                peer_cp: "SNUSNU.SVC".into(),
                source_lu: "SOLNET.S1054504".into(),
                destination_lu: "SNUSNU.SVC".into(),
                local_station: "PRTGUEST".into(),
                local_node_id: [0x05, 0xd0, 0, 1],
                tg_number: 1,
            };
            config.validate().unwrap();
            let gateway = RelayGateway::new(
                native,
                config.local_xid().unwrap(),
                &config.local_cp,
                &config.peer_cp,
            )
            .unwrap();
            Self {
                gateway,
                listener,
                guest_listener,
            }
        }

        fn pump(&mut self, rounds: usize) {
            for _ in 0..rounds {
                self.gateway.step(&mut self.listener).unwrap();
            }
        }

        fn native(&mut self) -> &mut FakeConcentrator {
            self.gateway.native_mut()
        }

        /// Pump until the concentrator received `count` PIUs.
        fn native_output(&mut self, count: usize) -> Vec<Vec<u8>> {
            let mut out = Vec::new();
            for _ in 0..5000 {
                self.pump(1);
                out.extend(self.native().take_received());
                if out.len() >= count {
                    assert_eq!(
                        out.len(),
                        count,
                        "unexpected extra native output {out:02x?}"
                    );
                    return out;
                }
                std::thread::sleep(Duration::from_micros(50));
            }
            panic!("native output {out:02x?} short of {count}");
        }

        fn guest_record(&mut self, guest: &mut Guest) -> Vec<u8> {
            for _ in 0..5000 {
                self.pump(1);
                if let Some(record) = guest.try_record() {
                    return record;
                }
                std::thread::sleep(Duration::from_micros(50));
            }
            panic!("guest received no record");
        }
    }

    #[test]
    fn concurrent_management_controller_and_device_sessions_share_one_circuit() {
        let mut lab = Lab::new();
        // XID3 primary/secondary exchange, then LinkReady from the probe.
        for _ in 0..50 {
            lab.pump(1);
        }
        assert!(lab.gateway.link_ready, "relay XID never reached LinkReady");
        assert_eq!(lab.native().router_link_ready, 1);
        let address = lab.listener.listener_address().unwrap();

        // Guest management and device Connects arrive together.
        let mut management = Guest::connect(address);
        let mut device = Guest::connect(address);
        let management_request = guest_connect(MGMT_BIND_RU, 0x11);
        let device_request = guest_connect(DEVICE_BIND_RU, 0x22);
        management.send(&management_request.encode().unwrap());
        device.send(&device_request.encode().unwrap());
        let binds = lab.native_output(2);
        let mgmt_bind = binds
            .iter()
            .find(|piu| piu[9..] == hex(MGMT_BIND_RU)[..])
            .unwrap();
        let device_bind = binds
            .iter()
            .find(|piu| piu[9..] == hex(DEVICE_BIND_RU)[..])
            .unwrap();
        assert_eq!(mgmt_bind[..9], hex("2d00010200006b8000")[..]);
        assert_eq!(device_bind[..9], hex("2d00020200006b8000")[..]);

        // Concentrator controller BIND at ODAI=1 01/02 while both pend.
        lab.native().inject(&hex(CONTROLLER_BIND));
        lab.pump(5);
        let (stream, _) = lab.guest_listener.accept().unwrap();
        let mut controller = Guest::new(stream);
        let connect = Connect::decode(&lab.guest_record(&mut controller)).unwrap();
        assert_eq!(connect.source.node, lu("SNUSNU.SVC"));
        assert_eq!(connect.connection_data(), &hex(CONTROLLER_BIND)[4..]);

        lab.native()
            .inject(&hex(&format!("2d0002010000eb8000{MGMT_RSP_RU}")));
        lab.native()
            .inject(&hex(&format!("2d0002020000eb8000{DEVICE_RSP_RU}")));
        let mut controller_rsp = connect.clone();
        controller_rsp.direction = Direction::PositiveResponse;
        controller_rsp.processing = 0x8a;
        controller_rsp.options[1].value = hex(CONTROLLER_RSP);
        controller.send(&controller_rsp.encode().unwrap());
        let response = Connect::decode(&lab.guest_record(&mut management)).unwrap();
        assert_eq!(response.direction, Direction::PositiveResponse);
        assert!(management_request.matches_response(&response));
        let response = Connect::decode(&lab.guest_record(&mut device)).unwrap();
        assert!(device_request.matches_response(&response));
        assert_eq!(
            lab.native_output(1)[0],
            hex(&format!("2f0002010000{}", &CONTROLLER_RSP[4..]))
        );
        assert_eq!(lab.gateway.sessions(), 3);

        // Management CNOS: first request of each window carries PI.
        management.send(&record(0, &format!("00010b9020{CNOS_RU}")));
        device.send(&record(0, "0001039020000cd8243d416b80000d0101"));
        let out = lab.native_output(2);
        assert!(out.contains(&hex(&format!("2c00010200010b9120{CNOS_RU}"))));
        assert!(out.contains(&hex("2c0002020001039120000cd8243d416b80000d0101")));
        lab.native().inject(&hex("2d0002010000830100"));
        lab.native()
            .inject(&hex(&format!("2c0002010001039101{CNOS_REPLY_RU}")));
        assert_eq!(
            lab.guest_record(&mut management),
            record(0, &format!("0001039001{CNOS_REPLY_RU}"))
        );
        // Concentrator Attach on the controller reaches its own association.
        lab.native().inject(&hex(CONTROLLER_ATTACH));
        let attach = lab.guest_record(&mut controller);
        assert_eq!(
            attach,
            record(0, &format!("00010b9020{}", &CONTROLLER_ATTACH[18..]))
        );
        let ipr = lab.native_output(2);
        assert!(ipr.contains(&hex("2c0001020000830100")), "management IPR");
        assert!(ipr.contains(&hex("2e0002010000830100")), "controller IPR");

        // Device SIGNAL: the X'03' follows native delivery.
        device.send(&record(1, "80004b8000c900010001"));
        assert_eq!(lab.native_output(1)[0], hex("2d00020280004b8000c900010001"));
        assert_eq!(lab.guest_record(&mut device), [0, 0, 0, 5, 3]);
        lab.native().inject(&hex("2d0002028000cb8000"));
        assert_eq!(lab.guest_record(&mut device), record(1, "8000cb8000"));
        device.send(&[0, 0, 0, 5, 3]);

        // Guest ends management: Abort carries its UNBIND.
        management.send(&record(
            0x10,
            "00006b80003201000000006018d35b3e4ae184ba930fe2d6d3d5c5e34bd7d9e3c7e4c5e2e3",
        ));
        assert_eq!(
            lab.native_output(1)[0][..10],
            hex("2d00010200006b800032")[..]
        );
        lab.native().inject(&hex("2d0002010000eb800032"));
        for _ in 0..200 {
            lab.pump(1);
            management.try_record();
            if management.eof {
                break;
            }
        }
        assert!(management.eof, "management TCP62 association not closed");
        assert_eq!(lab.gateway.sessions(), 2);

        // Circuit loss aborts the controller and device associations.
        lab.native().inbox.push_back(RouterEvent::Closed);
        let mut error = None;
        for _ in 0..50 {
            if let Err(failed) = lab.gateway.step(&mut lab.listener) {
                error = Some(failed);
                break;
            }
        }
        assert_eq!(error.unwrap().kind(), io::ErrorKind::ConnectionAborted);
        for guest in [&mut controller, &mut device] {
            let mut abort = None;
            for _ in 0..200 {
                for _ in 0..4 {
                    let _ = lab.listener.poll_association_once(false);
                }
                if let Some(record) = guest.try_record() {
                    abort = Some(record);
                    break;
                }
                std::thread::sleep(Duration::from_micros(100));
            }
            assert_eq!(abort.unwrap(), [0, 0, 0, 5, 0x10]);
        }
        assert!(lab.native().downstream_completed >= 8);
    }

    #[test]
    fn production_controller_xid_reaches_link_ready_and_releases_held_bind() {
        let mut lab = Lab::new();
        let address = lab.listener.listener_address().unwrap();
        // The guest's Connect may arrive before the link is ready.
        let mut management = Guest::connect(address);
        management.send(&guest_connect(MGMT_BIND_RU, 0x44).encode().unwrap());
        for _ in 0..50 {
            lab.pump(1);
        }
        assert!(lab.gateway.link_ready);
        // Null XID plus two XID3s; the second completes activation, so
        // no third XID3 is sent (live: the service ignored it).
        assert_eq!(lab.native().xids_received, 3);
        assert_eq!(lab.native().router_link_ready, 1);
        let bind = lab.native_output(1);
        assert_eq!(bind[0][..9], hex("2d00010200006b8000")[..]);
    }

    #[test]
    fn probe_link_ready_after_local_link_ready_is_ignored() {
        let mut lab = Lab::with(FakeConcentrator::probe());
        for _ in 0..50 {
            lab.pump(1);
        }
        assert!(lab.gateway.link_ready);
        assert_eq!(lab.native().router_link_ready, 1);
        lab.native().inbox.push_back(RouterEvent::Ready);
        lab.pump(5);
        assert_eq!(lab.native().router_link_ready, 1);
    }
}
