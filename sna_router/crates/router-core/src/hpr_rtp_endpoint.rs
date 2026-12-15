//! One inbound HPR RTP connection after an EE adjacency and return path have
//! been independently validated by APPN control. It has no socket ownership.
//!
//! This state connects setup/CIE, reliable windows, ordered message assembly,
//! and STATUS exchange. The caller owns UDP peer/port/SAP validation, APPN
//! control authorization, ARB rate control, packet timers, and wire send
//! confirmation. Until those are integrated, this is not a complete HPR node.

use crate::{
    hpr_rtp::{RtpError, RtpPacket},
    hpr_rtp_message::{MessageError, OrderedMessageAssembler},
    hpr_rtp_receive::{ReceiveError, ReceiveResult, ReceiveStatus, ReliableReceiveWindow},
    hpr_rtp_reply::{
        encode_setup_reply_from_snapshot, ReplyEncodeError, ReplyPath, StatusExchange,
    },
    hpr_rtp_send::{parse_peer_status, ReliableSendWindow, SendError, StatusEffect},
    hpr_rtp_setup::{RtpInboundSetup, RtpLocalTarget, RtpSetupTopic, SetupError, SetupPhase},
    ConnectionGeneration,
};

const ASSIGNOR: u64 = 1 << 63;
const RESERVED: u64 = 1 << 62;
const MAX_NLP: usize = 65_507 - 3;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EndpointPath {
    /// Bootstrap label allocated by the adjacent peer, not copied from an
    /// untrusted inbound packet.
    pub peer_anr_label: Vec<u8>,
    /// 0=low, 1=medium, 2=high, 3=network.
    pub priority: u8,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EndpointPeer {
    /// On-wire APPN identifiers established from the same XID3/CV61
    /// adjacency. `node_id` is the encoded CP name, not the XID fixed ID.
    pub network_id: Vec<u8>,
    pub node_id: Vec<u8>,
    /// Control RTP uses the known CV61 NCE label. A user RTP connection may
    /// have a different sender-owned NCE; use `None` only after the caller
    /// has authorized its RouteSetup/Topic and bound the adjacent CP/path.
    pub nce_id: Option<Vec<u8>>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct InboundEndpointConfig {
    pub generation: ConnectionGeneration,
    pub local_target: RtpLocalTarget,
    pub peer: EndpointPeer,
    pub path: EndpointPath,
    /// Sender-assigned ID we will advertise to the peer in CIE.
    pub assigned_tcid: u64,
    pub initial_outbound_bsn: u32,
    pub max_message_bytes: usize,
    pub max_window_bytes: usize,
    /// Negotiated maximum NLP bytes; excludes the three-byte LDLC UI header.
    pub max_nlp_bytes: usize,
    /// Caller-selected retransmission timeout; bounded to 10 ms–60 s.
    pub retransmit_timeout_us: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EndpointPhase {
    AwaitSetup,
    AwaitReplySent,
    AwaitPeerStatus,
    Active,
    Closed,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EndpointError {
    InvalidConfig,
    WrongPhase,
    InvalidRtp(RtpError),
    Setup(SetupError),
    Reply(ReplyEncodeError),
    Receive(ReceiveError),
    Send(SendError),
    Assembly(MessageError),
    WrongPeer,
    MissingStatus,
    UnsupportedSegment,
    InvalidTransmittedPacket,
    TooLarge,
    InvalidArb,
    RateLimited,
    ClockMovedBackwards,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct BaseArb {
    /// Conservative interval derived from the peer's Base setup operating
    /// range, in microseconds. Rate replies can lengthen it.
    interval_us: u64,
    /// Field 3 is the bottleneck capacity of the reverse path, the direction
    /// in which this endpoint sends data back to the setup originator.
    reverse_capacity_kbps: u32,
    pending_rate_reply: bool,
    next_send_not_before_us: u64,
    last_sent_us: Option<u64>,
}

impl BaseArb {
    pub(crate) fn from_setup(
        segment: crate::hpr_rtp::RtpOptionalSegment<'_>,
    ) -> Result<Self, EndpointError> {
        let data = segment.data;
        if data.len() != 18 || data[0] != 0 || data[1] != 0 {
            return Err(EndpointError::InvalidArb);
        }
        let interval = u32::from_be_bytes(data[2..6].try_into().unwrap());
        let upper = u32::from_be_bytes(data[6..10].try_into().unwrap());
        let capacity = u32::from_be_bytes(data[10..14].try_into().unwrap());
        if interval == 0 || upper < interval || capacity == 0 {
            return Err(EndpointError::InvalidArb);
        }
        Ok(Self {
            interval_us: u64::from(interval),
            reverse_capacity_kbps: capacity,
            pending_rate_reply: false,
            next_send_not_before_us: 0,
            last_sent_us: None,
        })
    }

    /// The peer asked for a rate (ARB rate request) not yet answered.
    pub(crate) fn rate_reply_due(&self) -> bool {
        self.pending_rate_reply
    }

    /// A STATUS carrying the rate reply was sent.
    pub(crate) fn rate_reply_sent(&mut self) {
        self.pending_rate_reply = false;
    }

    pub(crate) fn observe(
        &mut self,
        segment: crate::hpr_rtp::RtpOptionalSegment<'_>,
    ) -> Result<(), EndpointError> {
        let data = segment.data;
        if data.len() != 10 || data[1] != 0 || data[0] & 0x07 != 0 {
            return Err(EndpointError::InvalidArb);
        }
        let message_type = data[0] & 0xc0;
        let action = (data[0] & 0x38) >> 3;
        let field1 = u32::from_be_bytes(data[2..6].try_into().unwrap());
        let field2 = u32::from_be_bytes(data[6..10].try_into().unwrap());
        match message_type {
            0x80 if action == 0 && field1 > 0 && field2 == 0 => {
                self.pending_rate_reply = true;
            }
            0x40 if field1 == 0 && action <= 4 => {
                self.apply_reply(action, field2)?;
            }
            0xc0 if field1 > 0 && action <= 4 => {
                self.pending_rate_reply = true;
                self.apply_reply(action, field2)?;
            }
            _ => return Err(EndpointError::InvalidArb),
        }
        Ok(())
    }

    fn apply_reply(&mut self, action: u8, field2: u32) -> Result<(), EndpointError> {
        if field2 != 0 && !matches!(action, 2 | 3) {
            return Err(EndpointError::InvalidArb);
        }
        self.interval_us = match action {
            0 => self
                .interval_us
                .saturating_sub(self.interval_us / 16)
                .max(1),
            1 => self.interval_us,
            2 => self.interval_us.saturating_mul(8).div_ceil(7),
            3 => self.interval_us.saturating_mul(4).div_ceil(3),
            4 => self.interval_us.saturating_mul(2),
            _ => return Err(EndpointError::InvalidArb),
        }
        .min(1_000_000);
        Ok(())
    }

    pub(crate) fn check_send_time(&self, now_us: u64) -> Result<(), EndpointError> {
        if self.last_sent_us.is_some_and(|last| now_us < last) {
            return Err(EndpointError::ClockMovedBackwards);
        }
        if now_us < self.next_send_not_before_us {
            return Err(EndpointError::RateLimited);
        }
        Ok(())
    }

    pub(crate) fn sent(&mut self, now_us: u64, nlp_bytes: usize) -> Result<(), EndpointError> {
        self.check_send_time(now_us)?;
        self.last_sent_us = Some(now_us);
        let capacity_interval_us = (nlp_bytes as u64)
            .saturating_mul(8_000)
            .div_ceil(u64::from(self.reverse_capacity_kbps));
        self.next_send_not_before_us =
            now_us.saturating_add(self.interval_us.max(capacity_interval_us));
        Ok(())
    }

    pub(crate) fn measurement_us(&self, now_us: u64) -> u32 {
        self.last_sent_us
            .map_or(self.interval_us, |last| now_us.saturating_sub(last).max(1))
            .min(u64::from(u32::MAX)) as u32
    }

    pub(crate) fn last_sent_us(&self) -> u64 {
        self.last_sent_us.unwrap_or(0)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EndpointReceive {
    pub generation: ConnectionGeneration,
    pub inbound_tcid: u64,
    pub messages: Vec<Vec<u8>>,
    /// NLPs retained by the send ledger and named by a peer gap report.
    pub retransmit_nlps: Vec<Vec<u8>>,
    /// Whether a fresh STATUS should be sent after this packet.
    pub status_due: bool,
    /// Client Out-of-Band Bits delivered in sequence with this packet.
    pub client_bits: Option<u16>,
    /// The partner's in-sequence last message: the connection is ending.
    pub last_message: bool,
}

/// The deactivation signals among in-sequence fragments.
pub(crate) fn deactivation_signals(delivered: &ReceiveResult) -> (Option<u16>, bool) {
    match delivered {
        ReceiveResult::Delivered(fragments) => (
            fragments
                .iter()
                .rev()
                .find_map(|fragment| fragment.client_bits),
            fragments.iter().any(|fragment| fragment.last_message),
        ),
        ReceiveResult::Buffered | ReceiveResult::Duplicate => (None, false),
    }
}

#[derive(Clone, Debug)]
pub struct RtpInboundEndpoint {
    config: InboundEndpointConfig,
    phase: EndpointPhase,
    setup: RtpInboundSetup,
    origin_tcid: Option<u64>,
    source_nce_id: Option<Vec<u8>>,
    initial_setup_nlp: Option<Vec<u8>>,
    initial_switching_information: Option<Vec<u8>>,
    initial_arb_setup: Option<Vec<u8>>,
    sent_setup_reply: Option<Vec<u8>>,
    pending_setup_reply: Option<Vec<u8>>,
    pending_data: Option<Vec<u8>>,
    /// The rest of a message larger than one NLP, after the segments sent.
    send_tail: Option<Vec<u8>>,
    /// The tail that `pending_data`, once confirmed, leaves to send.
    pending_tail: Option<Vec<u8>>,
    pending_status: Option<Vec<u8>>,
    pending_retransmission: Option<Vec<u8>>,
    pending_messages: Vec<Vec<u8>>,
    pre_status_messages: Vec<Vec<u8>>,
    receive: Option<ReliableReceiveWindow>,
    send: Option<ReliableSendWindow>,
    assembly: OrderedMessageAssembler,
    next_sync: u16,
    last_peer_sync: u16,
    arb: Option<BaseArb>,
    last_retransmit_us: Option<u64>,
    /// A sent NLP carried LMI: nothing more may be sent.
    last_message_sent: bool,
}

impl RtpInboundEndpoint {
    pub fn new(config: InboundEndpointConfig) -> Result<Self, EndpointError> {
        if config.assigned_tcid & (ASSIGNOR | RESERVED) != ASSIGNOR
            || config.peer.network_id.is_empty()
            || config.peer.network_id.len() > 8
            || config.peer.node_id.is_empty()
            || config.peer.node_id.len() > 8
            || config
                .peer
                .nce_id
                .as_ref()
                .is_some_and(|value| value.is_empty() || value.len() > 8)
            || config.max_nlp_bytes < 768
            || config.max_nlp_bytes > MAX_NLP
            || config.path.priority > 3
            || !(10_000..=60_000_000).contains(&config.retransmit_timeout_us)
        {
            return Err(EndpointError::InvalidConfig);
        }
        let setup = RtpInboundSetup::new(config.generation, config.local_target.clone())
            .map_err(EndpointError::Setup)?;
        let assembly = OrderedMessageAssembler::new(config.max_message_bytes)
            .map_err(EndpointError::Assembly)?;
        // Probe the shared window limits before any state is stored.
        ReliableReceiveWindow::new(
            config.generation,
            config.assigned_tcid & !ASSIGNOR,
            0,
            config.max_window_bytes,
        )
        .map_err(EndpointError::Receive)?;
        Ok(Self {
            config,
            phase: EndpointPhase::AwaitSetup,
            setup,
            origin_tcid: None,
            source_nce_id: None,
            initial_setup_nlp: None,
            initial_switching_information: None,
            initial_arb_setup: None,
            sent_setup_reply: None,
            pending_setup_reply: None,
            pending_data: None,
            send_tail: None,
            pending_tail: None,
            pending_status: None,
            pending_retransmission: None,
            pending_messages: Vec::new(),
            pre_status_messages: Vec::new(),
            receive: None,
            send: None,
            assembly,
            next_sync: 1,
            last_peer_sync: 0,
            arb: None,
            last_retransmit_us: None,
            last_message_sent: false,
        })
    }

    pub fn phase(&self) -> EndpointPhase {
        self.phase
    }

    pub fn generation(&self) -> ConnectionGeneration {
        self.config.generation
    }

    pub fn priority(&self) -> u8 {
        self.config.path.priority
    }

    pub fn inbound_tcid(&self) -> Option<u64> {
        (self.phase != EndpointPhase::AwaitSetup).then_some(self.config.assigned_tcid & !ASSIGNOR)
    }

    /// Qualified originator TCID, including the assignor bit, only after
    /// setup validation. The caller can use this with the link generation to
    /// scope an initial FID5 BIND carried by the setup packet.
    pub fn origin_tcid(&self) -> Option<u64> {
        self.origin_tcid
    }

    /// Sender-owned NCE label from the validated source qualifier. A user
    /// connection with no preknown label binds this value only after the
    /// caller's RouteSetup/Topic policy has authorized the connection.
    pub fn source_nce_id(&self) -> Option<&[u8]> {
        self.source_nce_id.as_deref()
    }

    /// Validated by the setup observer against the local target. An
    /// application still applies its own RouteSetup/Topic and LU policy.
    pub fn topic(&self) -> Option<&RtpSetupTopic> {
        self.setup.topic()
    }

    /// TCID the peer uses after our CIE, without the sender-assignor bit.
    pub fn assigned_tcid(&self) -> Option<u64> {
        self.inbound_tcid()
    }

    /// Accept a qualified setup NLP only after the caller has validated the
    /// EE neighbor, priority, directional SAP, active link generation, and
    /// bootstrap target label. Returns an NLP to transmit on that adjacency.
    /// The caller must invoke `confirm_setup_reply_sent` after actual send.
    pub fn prepare_inbound_setup(&mut self, nlp: &[u8]) -> Result<Vec<u8>, EndpointError> {
        if self.phase != EndpointPhase::AwaitSetup {
            return Err(EndpointError::WrongPhase);
        }
        if nlp.len() > self.config.max_nlp_bytes {
            return Err(EndpointError::TooLarge);
        }
        let packet = RtpPacket::parse(nlp).map_err(EndpointError::InvalidRtp)?;
        let qualifier = packet
            .connection_qualifier()
            .map_err(EndpointError::InvalidRtp)?
            .ok_or(EndpointError::WrongPeer)?;
        if qualifier.network_id != self.config.peer.network_id
            || qualifier.node_id != self.config.peer.node_id
            || self
                .config
                .peer
                .nce_id
                .as_ref()
                .is_some_and(|expected| qualifier.nce_id != expected)
        {
            return Err(EndpointError::WrongPeer);
        }
        let mut setup = self.setup.clone();
        setup
            .observe_inbound_setup(self.config.generation, packet)
            .map_err(EndpointError::Setup)?;
        let segments = packet
            .optional_segments()
            .map_err(EndpointError::InvalidRtp)?;
        let mut switching = segments.iter().filter(|segment| segment.key == 0x14);
        let switching_information = switching
            .next()
            .ok_or(EndpointError::UnsupportedSegment)?
            .data
            .to_vec();
        if switching.next().is_some() {
            return Err(EndpointError::UnsupportedSegment);
        }
        let mut arb_segments = segments.iter().filter(|segment| segment.key == 0x22);
        let arb_segment = arb_segments.next().ok_or(EndpointError::InvalidArb)?;
        if arb_segments.next().is_some() {
            return Err(EndpointError::InvalidArb);
        }
        let arb = BaseArb::from_setup(*arb_segment)?;
        let mut assembly = self.assembly.clone();
        let initial_messages = assembly
            .observe(&[crate::hpr_rtp_receive::ReceivedFragment {
                data: packet.data.to_vec(),
                start_of_message: packet.start_of_message,
                end_of_message: packet.end_of_message,
                ..Default::default()
            }])
            .map_err(EndpointError::Assembly)?;
        let first_rseq = packet.next_byte_sequence_number();
        let receive = ReliableReceiveWindow::new(
            self.config.generation,
            self.config.assigned_tcid & !ASSIGNOR,
            first_rseq,
            self.config.max_window_bytes,
        )
        .map_err(EndpointError::Receive)?;
        let reply = encode_setup_reply_from_snapshot(
            packet.tcid,
            self.config.assigned_tcid,
            ReplyPath {
                anr_label: &self.config.path.peer_anr_label,
                priority: self.config.path.priority,
            },
            StatusExchange {
                sync: self.next_sync,
                echo: 0,
                outbound_bsn: self.config.initial_outbound_bsn,
            },
            &ReceiveStatus {
                rseq: first_rseq,
                spans: Vec::new(),
            },
        )
        .map_err(EndpointError::Reply)?;
        if reply.len() > self.config.max_nlp_bytes {
            return Err(EndpointError::TooLarge);
        }
        self.setup = setup;
        self.assembly = assembly;
        self.origin_tcid = Some(packet.tcid);
        self.source_nce_id = Some(qualifier.nce_id.to_vec());
        self.initial_setup_nlp = Some(nlp.to_vec());
        self.initial_switching_information = Some(switching_information);
        self.initial_arb_setup = Some(arb_segment.data.to_vec());
        self.receive = Some(receive);
        self.arb = Some(arb);
        self.pending_messages = initial_messages;
        self.pending_setup_reply = Some(reply.clone());
        self.phase = EndpointPhase::AwaitReplySent;
        Ok(reply)
    }

    /// A queued datagram is not enough: call this only after the socket
    /// confirms that the setup reply was transmitted. The qualified setup
    /// may itself contain a complete Route Setup or BIND message. Return it
    /// now so the local APPN/session layer can reply before the peer's first
    /// STATUS arrives (the ordering observed in V5R4 EE captures).
    pub fn confirm_setup_reply_sent(&mut self, nlp: &[u8]) -> Result<Vec<Vec<u8>>, EndpointError> {
        if self.phase != EndpointPhase::AwaitReplySent
            || self.pending_setup_reply.as_deref() != Some(nlp)
        {
            return Err(EndpointError::InvalidTransmittedPacket);
        }
        let packet = RtpPacket::parse(nlp).map_err(EndpointError::InvalidRtp)?;
        self.setup
            .observe_outbound_reply_sent(self.config.generation, packet)
            .map_err(EndpointError::Setup)?;
        let origin = self.origin_tcid.unwrap() & !ASSIGNOR;
        let mut send = ReliableSendWindow::new(
            self.config.generation,
            origin,
            self.config.assigned_tcid & !ASSIGNOR,
            self.config.initial_outbound_bsn,
            self.config.max_window_bytes,
        )
        .map_err(EndpointError::Send)?;
        send.record_local_sync(self.config.generation, self.next_sync)
            .map_err(EndpointError::Send)?;
        self.next_sync = self.next_sync.wrapping_add(1);
        self.send = Some(send);
        self.pending_setup_reply = None;
        self.sent_setup_reply = Some(nlp.to_vec());
        self.phase = EndpointPhase::AwaitPeerStatus;
        Ok(std::mem::take(&mut self.pending_messages))
    }

    /// An EE peer can retransmit its identical qualified setup if the
    /// STATUS+CIE reply was lost. Return the same reply without re-delivering
    /// Route Setup or BIND to the session layer. The caller still confirms a
    /// real UDP send and keeps the link generation unchanged.
    pub fn reply_to_duplicate_setup(&self, nlp: &[u8]) -> Option<&[u8]> {
        if matches!(
            self.phase,
            EndpointPhase::AwaitPeerStatus | EndpointPhase::Active
        ) && self.initial_setup_nlp.as_deref() == Some(nlp)
        {
            self.sent_setup_reply.as_deref()
        } else {
            None
        }
    }

    /// Process one unqualified NLP. The first packet must both use the
    /// CIE-assigned TCID. ARB and data can arrive before the peer's STATUS
    /// echo; hold complete messages until that proof arrives. The initial
    /// qualified message was already released after our CIE send, allowing
    /// the application reply to precede this STATUS.
    pub fn receive(&mut self, nlp: &[u8]) -> Result<EndpointReceive, EndpointError> {
        if !matches!(
            self.phase,
            EndpointPhase::AwaitPeerStatus | EndpointPhase::Active
        ) {
            return Err(EndpointError::WrongPhase);
        }
        if nlp.len() > self.config.max_nlp_bytes {
            return Err(EndpointError::TooLarge);
        }
        let packet = RtpPacket::parse(nlp).map_err(EndpointError::InvalidRtp)?;
        if packet.tcid != self.config.assigned_tcid & !ASSIGNOR {
            return Err(EndpointError::WrongPeer);
        }
        let segments = packet
            .optional_segments()
            .map_err(EndpointError::InvalidRtp)?;
        if segments
            .iter()
            .any(|s| !matches!(s.key, 0x0e | 0x0f | 0x14 | 0x22))
        {
            return Err(EndpointError::UnsupportedSegment);
        }
        let mut switching = segments.iter().filter(|segment| segment.key == 0x14);
        let switching_status = if let Some(segment) = switching.next() {
            if switching.next().is_some()
                || self.initial_switching_information.as_deref() != Some(segment.data)
            {
                return Err(EndpointError::UnsupportedSegment);
            }
            true
        } else {
            false
        };
        let mut arb = self.arb.unwrap();
        let mut arb_segments = segments.iter().filter(|segment| segment.key == 0x22);
        if let Some(segment) = arb_segments.next() {
            if switching_status && segment.data.len() == 18 {
                if self.initial_arb_setup.as_deref() != Some(segment.data) {
                    return Err(EndpointError::InvalidArb);
                }
            } else {
                arb.observe(*segment)?;
            }
        }
        if arb_segments.next().is_some() {
            return Err(EndpointError::InvalidArb);
        }
        let has_status = segments.iter().any(|s| s.key == 0x0e);
        // An idle STATUS is the peer's RTP heartbeat. V5R4 sends it with a
        // fresh SYNC and RASAPI but without SRI; echo that SYNC once so the
        // peer does not mistake an otherwise idle connection for a failed
        // path. Duplicate STATUS packets must not provoke an echo loop.
        let idle_status = segments
            .iter()
            .any(|s| s.key == 0x0e && s.data.first().is_some_and(|flags| flags & 0x40 != 0));
        let mut setup = self.setup.clone();
        if self.phase == EndpointPhase::AwaitPeerStatus && setup.phase() == SetupPhase::AwaitPeerUse
        {
            setup
                .observe_inbound_peer_use(self.config.generation, packet)
                .map_err(EndpointError::Setup)?;
        }
        let mut send = self.send.as_ref().unwrap().clone();
        let status: Option<StatusEffect> = if has_status {
            match send.observe_status(self.config.generation, packet) {
                Ok(effect) => Some(effect),
                // A peer may repeat an identical STATUS while carrying new
                // data on a fresh BSN. Ignore only its duplicate ledger
                // update; the receive window still validates that data.
                Err(SendError::DuplicateStatus) => None,
                Err(error) => return Err(EndpointError::Send(error)),
            }
        } else {
            None
        };
        let mut receive = self.receive.as_ref().unwrap().clone();
        let delivered = receive
            .observe(self.config.generation, packet)
            .map_err(EndpointError::Receive)?;
        let (client_bits, last_message) = deactivation_signals(&delivered);
        let status_due = ((idle_status || switching_status) && status.is_some())
            || packet.status_requested()
            || match &delivered {
                ReceiveResult::Buffered => true,
                ReceiveResult::Delivered(fragments) => fragments
                    .iter()
                    .any(|fragment| !fragment.data.is_empty() || fragment.end_of_message),
                ReceiveResult::Duplicate => false,
            };
        let mut assembly = self.assembly.clone();
        let mut messages = match delivered {
            ReceiveResult::Delivered(fragments) => assembly
                .observe(&fragments)
                .map_err(EndpointError::Assembly)?,
            ReceiveResult::Buffered | ReceiveResult::Duplicate => Vec::new(),
        };
        let peer_sync = if has_status {
            Some(parse_peer_status(packet).map_err(EndpointError::Send)?.sync)
        } else {
            None
        };
        if self.phase == EndpointPhase::AwaitPeerStatus && !has_status {
            let retained = self.pre_status_messages.iter().map(Vec::len).sum::<usize>();
            let additional = messages.iter().map(Vec::len).sum::<usize>();
            if retained
                .checked_add(additional)
                .is_none_or(|size| size > self.config.max_window_bytes)
            {
                return Err(EndpointError::TooLarge);
            }
            self.pre_status_messages
                .extend(std::mem::take(&mut messages));
        }
        if self.phase == EndpointPhase::AwaitPeerStatus && has_status {
            let mut held = std::mem::take(&mut self.pre_status_messages);
            held.append(&mut messages);
            messages = held;
            self.phase = EndpointPhase::Active;
        }
        // SOM/EOM with no payload consumes one RTP sequence position and
        // still needs its STATUS acknowledgement. It carries no SNA BIU for
        // the upper layer to parse.
        messages.retain(|message| !message.is_empty());
        self.setup = setup;
        self.send = Some(send);
        self.receive = Some(receive);
        self.assembly = assembly;
        self.arb = Some(arb);
        if self.pending_retransmission.as_deref()
            != self.send.as_ref().unwrap().oldest_retained_nlp()
        {
            self.pending_retransmission = None;
        }
        if let Some(status) = &status {
            self.last_peer_sync = peer_sync.unwrap();
            return Ok(EndpointReceive {
                generation: self.config.generation,
                inbound_tcid: packet.tcid,
                messages,
                retransmit_nlps: status.retransmit_nlps.clone(),
                status_due,
                client_bits,
                last_message,
            });
        }
        Ok(EndpointReceive {
            generation: self.config.generation,
            inbound_tcid: packet.tcid,
            messages,
            retransmit_nlps: Vec::new(),
            status_due,
            client_bits,
            last_message,
        })
    }

    /// Prepare a STATUS-only NLP from the current receive window. The caller
    /// must confirm actual transmission before preparing another STATUS.
    pub fn prepare_status(&mut self) -> Result<Vec<u8>, EndpointError> {
        if !matches!(
            self.phase,
            EndpointPhase::AwaitPeerStatus | EndpointPhase::Active
        ) || self.pending_status.is_some()
        {
            return Err(EndpointError::WrongPhase);
        }
        let snapshot = self.receive.as_ref().unwrap().status();
        let tcid = self.origin_tcid.unwrap() & !ASSIGNOR;
        let bsn = self.send.as_ref().unwrap().next_bsn();
        let nlp = encode_status_nlp(
            tcid,
            &self.config.path,
            self.next_sync,
            self.last_peer_sync,
            bsn,
            &snapshot,
            self.arb.unwrap().pending_rate_reply,
        )?;
        if nlp.len() > self.config.max_nlp_bytes {
            return Err(EndpointError::TooLarge);
        }
        self.pending_status = Some(nlp.clone());
        Ok(nlp)
    }

    /// A STATUS prepared before a transient carrier backpressure response.
    /// It must be sent and confirmed before another STATUS is prepared.
    pub fn pending_status_nlp(&self) -> Option<&[u8]> {
        self.pending_status.as_deref()
    }

    pub fn confirm_status_sent(&mut self, nlp: &[u8]) -> Result<(), EndpointError> {
        if self.pending_status.as_deref() != Some(nlp) {
            return Err(EndpointError::InvalidTransmittedPacket);
        }
        self.send
            .as_mut()
            .unwrap()
            .record_local_sync(self.config.generation, self.next_sync)
            .map_err(EndpointError::Send)?;
        self.next_sync = self.next_sync.wrapping_add(1);
        self.arb.as_mut().unwrap().pending_rate_reply = false;
        self.pending_status = None;
        Ok(())
    }

    /// Prepare one complete RTP message as one packet. Segmentation and ARB
    /// pacing are required before this can be enabled for unrestricted data.
    pub fn prepare_message(
        &mut self,
        message: &[u8],
        now_us: u64,
    ) -> Result<Vec<u8>, EndpointError> {
        if !matches!(
            self.phase,
            EndpointPhase::AwaitPeerStatus | EndpointPhase::Active
        ) || self.pending_data.is_some()
        {
            return Err(EndpointError::WrongPhase);
        }
        if self.send_tail.is_some() {
            // The previous message is still going out segment by segment.
            return Err(EndpointError::RateLimited);
        }
        if message.is_empty() || message.len() > self.config.max_message_bytes {
            return Err(EndpointError::TooLarge);
        }
        self.prepare_segment(message, true, now_us)
    }

    /// Prepare a reliable message of Client Out-of-Band Bits alone (RTP
    /// connection deactivation), with LMI when `last_message`. Send and
    /// confirm (or cancel) it like a `prepare_message` result.
    pub fn prepare_client_bits(
        &mut self,
        bits: u16,
        last_message: bool,
        now_us: u64,
    ) -> Result<Vec<u8>, EndpointError> {
        self.prepare_control(Some(bits), last_message, now_us)
    }

    /// A forced deactivation (SV40-1018 1.8.2.3.3): a last message with
    /// no Client Out-of-Band Bits, sent whoever is responsible for the
    /// connection. The partner acknowledges it and fails its sessions.
    pub fn prepare_forced_deactivation(&mut self, now_us: u64) -> Result<Vec<u8>, EndpointError> {
        self.prepare_control(None, true, now_us)
    }

    fn prepare_control(
        &mut self,
        bits: Option<u16>,
        last_message: bool,
        now_us: u64,
    ) -> Result<Vec<u8>, EndpointError> {
        if self.phase != EndpointPhase::Active
            || self.pending_data.is_some()
            || self.last_message_sent
        {
            return Err(EndpointError::WrongPhase);
        }
        if self.send_tail.is_some() {
            return Err(EndpointError::RateLimited);
        }
        self.arb.unwrap().check_send_time(now_us)?;
        let nlp = encode_nlp(
            self.origin_tcid.unwrap() & !ASSIGNOR,
            &self.config.path,
            self.send.as_ref().unwrap().next_bsn(),
            data_flags(true, true),
            &[],
            self.arb.unwrap().measurement_us(now_us),
            None,
            Some((bits, last_message)),
        )?;
        let mut preview = self.send.as_ref().unwrap().clone();
        preview
            .record_transmitted(
                self.config.generation,
                RtpPacket::parse(&nlp).map_err(EndpointError::InvalidRtp)?,
            )
            .map_err(EndpointError::Send)?;
        self.pending_data = Some(nlp.clone());
        self.pending_tail = None;
        Ok(nlp)
    }

    /// Our last message has been sent and the partner acknowledged it.
    pub fn last_message_acknowledged(&self) -> bool {
        self.last_message_sent
            && self
                .send
                .as_ref()
                .is_some_and(|send| send.oldest_retained_nlp().is_none())
    }

    /// The next segment of a message larger than one NLP, if any is left.
    /// Send and confirm (or cancel) it like a `prepare_message` result.
    pub fn prepare_continuation(&mut self, now_us: u64) -> Result<Option<Vec<u8>>, EndpointError> {
        if self.pending_data.is_some() {
            return Err(EndpointError::WrongPhase);
        }
        let Some(tail) = self.send_tail.clone() else {
            return Ok(None);
        };
        self.prepare_segment(&tail, false, now_us).map(Some)
    }

    pub fn has_unsent_segments(&self) -> bool {
        self.send_tail.is_some()
    }

    fn prepare_segment(
        &mut self,
        remaining: &[u8],
        start: bool,
        now_us: u64,
    ) -> Result<Vec<u8>, EndpointError> {
        self.arb.unwrap().check_send_time(now_us)?;
        if self.last_message_sent {
            return Err(EndpointError::WrongPhase);
        }
        let include_cie = self.phase == EndpointPhase::AwaitPeerStatus;
        let room = self
            .config
            .max_nlp_bytes
            .checked_sub(DATA_NLP_OVERHEAD + if include_cie { 12 } else { 0 })
            .filter(|room| *room > 0)
            .ok_or(EndpointError::TooLarge)?;
        let (segment, rest) = remaining.split_at(remaining.len().min(room));
        let tcid = self.origin_tcid.unwrap() & !ASSIGNOR;
        let bsn = self.send.as_ref().unwrap().next_bsn();
        let measurement_us = self
            .arb
            .unwrap()
            .last_sent_us
            .map_or(self.arb.unwrap().interval_us, |last| {
                now_us.saturating_sub(last).max(1)
            })
            .min(u64::from(u32::MAX)) as u32;
        let nlp = encode_data_nlp(
            tcid,
            &self.config.path,
            bsn,
            data_flags(start, rest.is_empty()),
            segment,
            measurement_us,
            include_cie.then_some(self.config.assigned_tcid),
        )?;
        if nlp.len() > self.config.max_nlp_bytes {
            return Err(EndpointError::TooLarge);
        }
        let mut preview = self.send.as_ref().unwrap().clone();
        preview
            .record_transmitted(
                self.config.generation,
                RtpPacket::parse(&nlp).map_err(EndpointError::InvalidRtp)?,
            )
            .map_err(EndpointError::Send)?;
        self.pending_data = Some(nlp.clone());
        self.pending_tail = (!rest.is_empty()).then(|| rest.to_vec());
        Ok(nlp)
    }

    pub fn confirm_message_sent(&mut self, nlp: &[u8], now_us: u64) -> Result<(), EndpointError> {
        if self.pending_data.as_deref() != Some(nlp) {
            return Err(EndpointError::InvalidTransmittedPacket);
        }
        self.arb.unwrap().check_send_time(now_us)?;
        self.send
            .as_mut()
            .unwrap()
            .record_transmitted(
                self.config.generation,
                RtpPacket::parse(nlp).map_err(EndpointError::InvalidRtp)?,
            )
            .map_err(EndpointError::Send)?;
        self.arb.as_mut().unwrap().sent(now_us, nlp.len())?;
        self.pending_data = None;
        self.send_tail = self.pending_tail.take();
        self.last_message_sent |= RtpPacket::parse(nlp).is_ok_and(|packet| packet.last_message());
        Ok(())
    }

    /// Drop an unsent preview after the carrier reports backpressure. No
    /// sequence number, send window, or ARB state has been advanced yet.
    pub fn cancel_unsent_message(&mut self, nlp: &[u8]) -> Result<(), EndpointError> {
        if self.pending_data.as_deref() != Some(nlp) {
            return Err(EndpointError::InvalidTransmittedPacket);
        }
        self.pending_tail = None;
        self.pending_data = None;
        Ok(())
    }

    /// Return the oldest still-unacknowledged NLP when a caller-owned timer
    /// fires. Sequence state is unchanged; the socket owner confirms a real
    /// retransmission with `confirm_retransmission_sent`.
    pub fn retransmit_due(&mut self, now_us: u64) -> Result<Option<Vec<u8>>, EndpointError> {
        if !matches!(
            self.phase,
            EndpointPhase::AwaitPeerStatus | EndpointPhase::Active
        ) {
            return Err(EndpointError::WrongPhase);
        }
        if self.pending_retransmission.is_some() {
            return Ok(None);
        }
        let Some(nlp) = self.send.as_ref().unwrap().oldest_retained_nlp() else {
            return Ok(None);
        };
        let last_attempt = self
            .last_retransmit_us
            .unwrap_or(0)
            .max(self.arb.unwrap().last_sent_us.unwrap_or(0));
        if now_us < last_attempt {
            return Err(EndpointError::ClockMovedBackwards);
        }
        if now_us - last_attempt < self.config.retransmit_timeout_us {
            return Ok(None);
        }
        match self.arb.unwrap().check_send_time(now_us) {
            Ok(()) => {}
            Err(EndpointError::RateLimited) => return Ok(None),
            Err(error) => return Err(error),
        }
        let nlp = nlp.to_vec();
        self.pending_retransmission = Some(nlp.clone());
        Ok(Some(nlp))
    }

    /// A retransmission prepared before transient carrier backpressure.
    pub fn pending_retransmission_nlp(&self) -> Option<&[u8]> {
        self.pending_retransmission.as_deref()
    }

    pub fn confirm_retransmission_sent(
        &mut self,
        nlp: &[u8],
        now_us: u64,
    ) -> Result<(), EndpointError> {
        if self.pending_retransmission.as_deref() != Some(nlp)
            || self.send.as_ref().unwrap().oldest_retained_nlp() != Some(nlp)
        {
            return Err(EndpointError::InvalidTransmittedPacket);
        }
        self.arb.as_mut().unwrap().sent(now_us, nlp.len())?;
        self.last_retransmit_us = Some(now_us);
        self.pending_retransmission = None;
        Ok(())
    }

    pub fn close(&mut self) {
        self.phase = EndpointPhase::Closed;
        self.setup.close();
        self.pending_messages.clear();
        self.pre_status_messages.clear();
        self.pending_setup_reply = None;
        self.initial_setup_nlp = None;
        self.sent_setup_reply = None;
        self.source_nce_id = None;
        self.pending_data = None;
        self.send_tail = None;
        self.pending_tail = None;
        self.pending_status = None;
        self.pending_retransmission = None;
        self.receive = None;
        self.send = None;
        self.arb = None;
        self.last_retransmit_us = None;
        self.assembly.reset();
    }
}

/// Bytes of a data NLP around its payload without CIE: NHDR (with a
/// two-byte ANR label), THDR and the ARB segment.
pub(crate) const DATA_NLP_OVERHEAD: usize = 38;

/// THDR byte 8 of a data NLP: start and end of message, and a request for
/// a prompt STATUS on every segment.
pub(crate) fn data_flags(start: bool, end: bool) -> u8 {
    0x0c | if start { 0x20 } else { 0 } | if end { 0x10 } else { 0 }
}

pub(crate) fn encode_data_nlp(
    tcid: u64,
    path: &EndpointPath,
    bsn: u32,
    flags: u8,
    message: &[u8],
    measurement_us: u32,
    cie_tcid: Option<u64>,
) -> Result<Vec<u8>, EndpointError> {
    encode_nlp(
        tcid,
        path,
        bsn,
        flags,
        message,
        measurement_us,
        cie_tcid,
        None,
    )
}

/// `control`: Client Out-of-Band Bits (X'0F' segment, last in the THDR)
/// and whether to set LMI (THDR byte 9, X'80').
#[allow(clippy::too_many_arguments)]
pub(crate) fn encode_nlp(
    tcid: u64,
    path: &EndpointPath,
    bsn: u32,
    flags: u8,
    message: &[u8],
    measurement_us: u32,
    cie_tcid: Option<u64>,
    control: Option<(Option<u16>, bool)>,
) -> Result<Vec<u8>, EndpointError> {
    if message.len() > u32::MAX as usize {
        return Err(EndpointError::TooLarge);
    }
    let mut nlp = vec![0xc0 | (path.priority << 1), 0];
    nlp.extend_from_slice(&path.peer_anr_label);
    nlp.extend_from_slice(&[0xff, 0]);
    nlp.extend_from_slice(&tcid.to_be_bytes());
    // Request prompt STATUS for every data NLP (`data_flags`). The V5R4
    // peer otherwise returns only an ARB Rate Reply, which does not
    // acknowledge our send window; a second CP response then retransmits
    // indefinitely.
    let last_message = control.is_some_and(|(_, last)| last);
    nlp.extend_from_slice(&[flags, 4 | if last_message { 0x80 } else { 0 }]);
    let words = 8u16
        + if cie_tcid.is_some() { 3 } else { 0 }
        + u16::from(control.is_some_and(|(bits, _)| bits.is_some()));
    nlp.extend_from_slice(&words.to_be_bytes());
    nlp.extend_from_slice(&(message.len() as u32).to_be_bytes());
    nlp.extend_from_slice(&bsn.to_be_bytes());
    if let Some(tcid) = cie_tcid {
        nlp.extend_from_slice(&[3, 0x10, 0, 0]);
        nlp.extend_from_slice(&tcid.to_be_bytes());
    }
    nlp.extend_from_slice(&[3, 0x22, 0x80, 0]);
    nlp.extend_from_slice(&measurement_us.to_be_bytes());
    nlp.extend_from_slice(&0u32.to_be_bytes());
    if let Some((Some(bits), _)) = control {
        nlp.extend_from_slice(&[1, 0x0f]);
        nlp.extend_from_slice(&bits.to_be_bytes());
    }
    nlp.extend_from_slice(message);
    RtpPacket::parse(&nlp).map_err(EndpointError::InvalidRtp)?;
    Ok(nlp)
}

pub(crate) fn encode_status_nlp(
    tcid: u64,
    path: &EndpointPath,
    sync: u16,
    echo: u16,
    bsn: u32,
    status: &ReceiveStatus,
    arb_reply_due: bool,
) -> Result<Vec<u8>, EndpointError> {
    if status.spans.len() > 125 {
        return Err(EndpointError::TooLarge);
    }
    let thdr_len = 40 + status.spans.len() * 8 + if arb_reply_due { 12 } else { 0 };
    let mut nlp = vec![0xc0 | (path.priority << 1), 0x08];
    nlp.extend_from_slice(&path.peer_anr_label);
    nlp.extend_from_slice(&[0xff, 0]);
    nlp.extend_from_slice(&tcid.to_be_bytes());
    nlp.extend_from_slice(&[0, 4]);
    nlp.extend_from_slice(&((thdr_len / 4) as u16).to_be_bytes());
    nlp.extend_from_slice(&0u32.to_be_bytes());
    nlp.extend_from_slice(&bsn.to_be_bytes());
    nlp.push((5 + 2 * status.spans.len()) as u8);
    nlp.push(0x0e);
    nlp.push(if status.spans.is_empty() { 0 } else { 0x80 });
    nlp.push(status.spans.len() as u8);
    nlp.extend_from_slice(&sync.to_be_bytes());
    nlp.extend_from_slice(&echo.to_be_bytes());
    nlp.extend_from_slice(&status.rseq.to_be_bytes());
    nlp.extend_from_slice(&[0; 8]);
    for span in &status.spans {
        nlp.extend_from_slice(&span.begin.to_be_bytes());
        nlp.extend_from_slice(&span.end.to_be_bytes());
    }
    if arb_reply_due {
        nlp.extend_from_slice(&[3, 0x22, 0x40, 0]);
        nlp.extend_from_slice(&[0; 8]);
    }
    let packet = RtpPacket::parse(&nlp).map_err(EndpointError::InvalidRtp)?;
    parse_peer_status(packet).map_err(EndpointError::Send)?;
    Ok(nlp)
}

#[cfg(test)]
mod tests {
    use super::*;

    const ORIGIN: u64 = 0x8015_0001_0000_0040;
    const ASSIGNED: u64 = 0x8016_0002_0000_0040;

    fn config() -> InboundEndpointConfig {
        InboundEndpointConfig {
            generation: ConnectionGeneration::new(1).unwrap(),
            local_target: RtpLocalTarget {
                network_id: b"NET001".to_vec(),
                node_id: b"NODE".to_vec(),
                nce_instance: [0, 0, 0, 4],
            },
            peer: EndpointPeer {
                network_id: b"SRC001".to_vec(),
                node_id: b"ORIG".to_vec(),
                nce_id: Some(vec![0x12, 0x34]),
            },
            path: EndpointPath {
                peer_anr_label: vec![0xa4, 0],
                priority: 3,
            },
            assigned_tcid: ASSIGNED,
            initial_outbound_bsn: 200,
            max_message_bytes: 1024,
            max_window_bytes: 4096,
            max_nlp_bytes: 1461,
            retransmit_timeout_us: 250_000,
        }
    }

    fn lt(key: u8, body: &[u8]) -> Vec<u8> {
        let mut cv = vec![(body.len() + 2) as u8, key];
        cv.extend_from_slice(body);
        cv.resize(cv.len().div_ceil(4) * 4, 0);
        cv
    }

    fn segment(key: u8, body: &[u8]) -> Vec<u8> {
        let mut bytes = vec![0, key];
        bytes.extend_from_slice(body);
        bytes.resize(bytes.len().div_ceil(4) * 4, 0);
        bytes[0] = (bytes.len() / 4) as u8;
        bytes
    }

    fn setup_packet(cfg: &InboundEndpointConfig) -> Vec<u8> {
        let qualifier = [
            30, 5, 0x80, 0, 8, 3, b'S', b'R', b'C', b'0', b'0', b'1', 6, 0, b'O', b'R', b'I', b'G',
            0, 0, 4, 0x26, 0x12, 0x34, 6, 0x39, 0, 0, 0, 8, 0, 0,
        ];
        let mut cs = vec![1, 1, 0x98, 0, 0, 0];
        cs.extend_from_slice(&lt(0x28, &[0, 0xd9, 0xe2, 0xc5, 0xe3, 0xe4, 0xd7]));
        cs.extend_from_slice(&lt(0x03, &cfg.local_target.network_id));
        cs.extend_from_slice(&lt(0x00, &cfg.local_target.node_id));
        cs.extend_from_slice(&lt(0x39, &cfg.local_target.nce_instance));
        let mut si = vec![0, 0];
        si.extend_from_slice(&lt(0x83, &[0; 20]));
        si.extend_from_slice(&lt(0x85, &[0; 24]));
        let mut segments = segment(0x0d, &cs);
        segments.extend_from_slice(&segment(0x14, &si));
        segments.extend_from_slice(&segment(
            0x22,
            &[
                0, 0, 0, 0, 0x0f, 0xa0, 0, 0, 0x9c, 0x40, 0, 0, 0x10, 0xcc, 0, 0, 1, 0x14,
            ],
        ));
        let mut packet = vec![0xc6, 0x08, 0xa4, 0, 0xff, 0];
        let mut thdr = [0u8; 20];
        thdr[..8].copy_from_slice(&ORIGIN.to_be_bytes());
        thdr[8] = 0x7c;
        thdr[9] = 0x0c;
        thdr[10..12]
            .copy_from_slice(&((20 + qualifier.len() + segments.len()) as u16 / 4).to_be_bytes());
        thdr[12..16].copy_from_slice(&6u32.to_be_bytes());
        thdr[16..20].copy_from_slice(&100u32.to_be_bytes());
        packet.extend_from_slice(&thdr);
        packet.extend_from_slice(&qualifier);
        packet.extend_from_slice(&segments);
        packet.extend_from_slice(b"RSETUP");
        packet
    }

    fn peer_packet(tcid: u64, bsn: u32, data: &[u8], status: Option<(u16, u16, u32)>) -> Vec<u8> {
        let mut nlp = vec![0xc6, u8::from(status.is_some()) * 8, 0xa4, 0, 0xff, 0];
        let mut thdr = [0u8; 20];
        thdr[..8].copy_from_slice(&tcid.to_be_bytes());
        thdr[8] = if data.is_empty() { 0 } else { 0x30 };
        thdr[9] = if status.is_some() { 4 } else { 0 };
        thdr[10..12].copy_from_slice(&(if status.is_some() { 10u16 } else { 5 }).to_be_bytes());
        thdr[12..16].copy_from_slice(&(data.len() as u32).to_be_bytes());
        thdr[16..20].copy_from_slice(&bsn.to_be_bytes());
        nlp.extend_from_slice(&thdr);
        if let Some((sync, echo, rseq)) = status {
            nlp.extend_from_slice(&[5, 0x0e, 0, 0]);
            nlp.extend_from_slice(&sync.to_be_bytes());
            nlp.extend_from_slice(&echo.to_be_bytes());
            nlp.extend_from_slice(&rseq.to_be_bytes());
            nlp.extend_from_slice(&[0; 8]);
        }
        nlp.extend_from_slice(data);
        nlp
    }

    #[test]
    fn qualified_setup_requires_peer_and_confirmed_reply() {
        let cfg = config();
        let mut endpoint = RtpInboundEndpoint::new(cfg.clone()).unwrap();
        let setup = setup_packet(&cfg);
        let mut wrong = setup.clone();
        wrong[32] = b'X';
        assert_eq!(
            endpoint.prepare_inbound_setup(&wrong),
            Err(EndpointError::WrongPeer)
        );
        assert_eq!(endpoint.phase(), EndpointPhase::AwaitSetup);
        let reply = endpoint.prepare_inbound_setup(&setup).unwrap();
        assert_eq!(endpoint.phase(), EndpointPhase::AwaitReplySent);
        assert_eq!(endpoint.origin_tcid(), Some(ORIGIN));
        assert_eq!(endpoint.assigned_tcid(), Some(ASSIGNED & !ASSIGNOR));
        assert_eq!(endpoint.source_nce_id(), Some(&[0x12, 0x34][..]));
        assert_eq!(endpoint.topic(), Some(&RtpSetupTopic::RouteSetup));
        assert_eq!(
            endpoint.confirm_setup_reply_sent(&setup),
            Err(EndpointError::InvalidTransmittedPacket)
        );
        assert_eq!(
            endpoint.confirm_setup_reply_sent(&reply).unwrap(),
            vec![b"RSETUP".to_vec()]
        );
        assert_eq!(endpoint.phase(), EndpointPhase::AwaitPeerStatus);
        let response = endpoint.prepare_message(b"RSETUP-OK", 10_000).unwrap();
        // Direct V5R4 EE packet 16 (first RouteSetup reply) has THDR
        // `3c 04 00 0b`: SOM/EOM, SR/RASAP, OS, and 44-byte data offset.
        assert_eq!(
            &RtpPacket::parse(&response).unwrap().thdr[8..12],
            &[0x3c, 0x04, 0x00, 0x0b]
        );
        assert_eq!(
            RtpPacket::parse(&response)
                .unwrap()
                .connection_identifier_exchange(),
            Ok(Some(ASSIGNED))
        );
        endpoint.confirm_message_sent(&response, 10_000).unwrap();
        let peer = peer_packet(ASSIGNED & !ASSIGNOR, 107, &[], Some((1, 1, 210)));
        let event = endpoint.receive(&peer).unwrap();
        assert_eq!(endpoint.phase(), EndpointPhase::Active);
        assert!(event.messages.is_empty());
        assert_eq!(event.inbound_tcid, ASSIGNED & !ASSIGNOR);
        assert_eq!(endpoint.send.as_ref().unwrap().retained_packets(), 0);
        assert_eq!(
            endpoint.reply_to_duplicate_setup(&setup),
            Some(reply.as_slice())
        );
        assert_eq!(endpoint.reply_to_duplicate_setup(&peer), None);
    }

    #[test]
    fn complete_data_and_outbound_status_roundtrip() {
        let cfg = config();
        let mut endpoint = RtpInboundEndpoint::new(cfg.clone()).unwrap();
        let reply = endpoint.prepare_inbound_setup(&setup_packet(&cfg)).unwrap();
        endpoint.confirm_setup_reply_sent(&reply).unwrap();
        endpoint
            .receive(&peer_packet(
                ASSIGNED & !ASSIGNOR,
                107,
                &[],
                Some((1, 1, 200)),
            ))
            .unwrap();
        let data = endpoint
            .receive(&peer_packet(ASSIGNED & !ASSIGNOR, 107, b"BIU", None))
            .unwrap();
        assert_eq!(data.messages, vec![b"BIU".to_vec()]);
        assert!(data.status_due);
        let status = endpoint.prepare_status().unwrap();
        let parsed = parse_peer_status(RtpPacket::parse(&status).unwrap()).unwrap();
        assert_eq!((parsed.sync, parsed.echo, parsed.rseq), (2, 1, 111));
        endpoint.confirm_status_sent(&status).unwrap();
        let output = endpoint.prepare_message(b"REPLY", 10_000).unwrap();
        // A second, post-CIE CP reply still needs STATUS Requested and
        // Respond ASAP; ARB Rate Reply alone is not RTP acknowledgment.
        assert_eq!(RtpPacket::parse(&output).unwrap().thdr[8], 0x3c);
        endpoint.confirm_message_sent(&output, 10_000).unwrap();
        assert_eq!(RtpPacket::parse(&output).unwrap().byte_sequence_number, 200);
        assert_eq!(endpoint.retransmit_due(259_999), Ok(None));
        assert_eq!(endpoint.retransmit_due(260_000), Ok(Some(output.clone())));
        endpoint
            .confirm_retransmission_sent(&output, 260_000)
            .unwrap();
        let ack = endpoint
            .receive(&peer_packet(
                ASSIGNED & !ASSIGNOR,
                111,
                &[],
                Some((2, 2, 206)),
            ))
            .unwrap();
        assert!(ack.retransmit_nlps.is_empty());
        assert_eq!(endpoint.retransmit_due(600_000), Ok(None));
        endpoint.close();
        assert_eq!(endpoint.phase(), EndpointPhase::Closed);
    }

    #[test]
    fn v5r4_idle_status_echoes_fresh_sync_once_without_status_loop() {
        let cfg = config();
        let mut endpoint = RtpInboundEndpoint::new(cfg.clone()).unwrap();
        let reply = endpoint.prepare_inbound_setup(&setup_packet(&cfg)).unwrap();
        endpoint.confirm_setup_reply_sent(&reply).unwrap();

        // The final STATUS after the first APING session used SYNC=0. Nine
        // seconds later V5R4 sent an idle heartbeat with a fresh SYNC=1,
        // THDR RASAPI alone, and CV0E Idle=1. Without an echo it attempted
        // a path switch five seconds later on the same live EE link.
        let final_ack = peer_packet(ASSIGNED & !ASSIGNOR, 107, &[], Some((0, 1, 200)));
        assert!(!endpoint.receive(&final_ack).unwrap().status_due);
        let mut idle = peer_packet(ASSIGNED & !ASSIGNOR, 107, &[], Some((1, 1, 200)));
        idle[6 + 8] = 0x04; // RASAPI without SRI, as observed from V5R4.
        idle[6 + 20 + 2] = 0x40; // CV0E Idle heartbeat.
        assert!(endpoint.receive(&idle).unwrap().status_due);
        let response = endpoint.prepare_status().unwrap();
        let parsed = parse_peer_status(RtpPacket::parse(&response).unwrap()).unwrap();
        assert_eq!(parsed.echo, 1);
        endpoint.confirm_status_sent(&response).unwrap();
        assert!(!endpoint.receive(&idle).unwrap().status_due);

        // A new ordinary STATUS only acknowledges bytes; answering it would
        // create a STATUS exchange loop.
        let plain = peer_packet(ASSIGNED & !ASSIGNOR, 107, &[], Some((2, 2, 200)));
        assert!(!endpoint.receive(&plain).unwrap().status_due);
    }

    #[test]
    fn established_path_switch_probe_replays_only_validated_setup_vectors() {
        let cfg = config();
        let mut endpoint = RtpInboundEndpoint::new(cfg.clone()).unwrap();
        let setup = setup_packet(&cfg);
        let setup_packet = RtpPacket::parse(&setup).unwrap();
        let segments = setup_packet.optional_segments().unwrap();
        let switching = segments.iter().find(|segment| segment.key == 0x14).unwrap();
        let arb = segments.iter().find(|segment| segment.key == 0x22).unwrap();
        let mut probe = peer_packet(ASSIGNED & !ASSIGNOR, 107, &[], Some((2, 1, 200)));
        let mut replay = segment(0x14, switching.data);
        replay.extend_from_slice(&segment(0x22, arb.data));
        probe[6 + 8] = 0x0c;
        probe[6 + 10..6 + 12].copy_from_slice(&(((40 + replay.len()) / 4) as u16).to_be_bytes());
        probe.extend_from_slice(&replay);

        let reply = endpoint.prepare_inbound_setup(&setup).unwrap();
        endpoint.confirm_setup_reply_sent(&reply).unwrap();
        endpoint
            .receive(&peer_packet(
                ASSIGNED & !ASSIGNOR,
                107,
                &[],
                Some((1, 1, 200)),
            ))
            .unwrap();
        let mut wrong_path = probe.clone();
        wrong_path[6 + 40 + 8] ^= 1;
        assert_eq!(
            endpoint.receive(&wrong_path),
            Err(EndpointError::UnsupportedSegment)
        );
        let mut wrong_arb = probe.clone();
        wrong_arb[6 + 40 + segment(0x14, switching.data).len() + 8] ^= 1;
        assert_eq!(endpoint.receive(&wrong_arb), Err(EndpointError::InvalidArb));

        let accepted = endpoint.receive(&probe).unwrap();
        assert!(accepted.messages.is_empty());
        assert!(accepted.status_due);
        let status = endpoint.prepare_status().unwrap();
        let parsed = parse_peer_status(RtpPacket::parse(&status).unwrap()).unwrap();
        assert_eq!(parsed.echo, 2);
        endpoint.confirm_status_sent(&status).unwrap();
        // A repeated probe still asks for STATUS (SRI): the last one was lost.
        assert!(endpoint.receive(&probe).unwrap().status_due);
    }

    #[test]
    fn captured_empty_user_rtp_message_is_acked_without_biu_delivery() {
        // EE UI + NLP from V5R4 at 09:26:06.129: SOM/EOM, zero data,
        // BSN=0x2ee. It ended an APING exchange and is valid RTP framing,
        // but forwarding an empty BIU to FID5 reset the entire adjacency.
        let captured_ui = [
            0x04, 0x04, 0x03, 0xc2, 0x08, 0xa4, 0x24, 0xff, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00,
            0x00, 0x00, 0x04, 0x3c, 0x80, 0x00, 0x05, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02,
            0xee,
        ];
        let mut cfg = config();
        cfg.assigned_tcid = 0x8000_0001_0000_0004;
        let mut endpoint = RtpInboundEndpoint::new(cfg.clone()).unwrap();
        let reply = endpoint.prepare_inbound_setup(&setup_packet(&cfg)).unwrap();
        endpoint.confirm_setup_reply_sent(&reply).unwrap();
        endpoint
            .receive(&peer_packet(
                cfg.assigned_tcid & !ASSIGNOR,
                107,
                &[],
                Some((1, 1, 200)),
            ))
            .unwrap();
        // Reconstruct the live receive cursor after earlier APING BIUs.
        endpoint.receive = Some(
            ReliableReceiveWindow::new(
                cfg.generation,
                cfg.assigned_tcid & !ASSIGNOR,
                0x2ee,
                cfg.max_window_bytes,
            )
            .unwrap(),
        );
        let empty = endpoint.receive(&captured_ui[3..]).unwrap();
        assert!(empty.messages.is_empty());
        assert!(empty.status_due);
        assert_eq!(endpoint.receive.as_ref().unwrap().status().rseq, 0x2ef);
        // The repeat carries SRI: the peer did not see our STATUS, so answer.
        assert!(endpoint.receive(&captured_ui[3..]).unwrap().status_due);

        // Filtering applies only to zero-length complete messages. A short
        // nonempty BIU still reaches the upper layer for protocol validation.
        let nonempty = endpoint
            .receive(&peer_packet(
                cfg.assigned_tcid & !ASSIGNOR,
                0x2ef,
                b"X",
                None,
            ))
            .unwrap();
        assert_eq!(nonempty.messages, vec![b"X".to_vec()]);
    }

    #[test]
    fn carrier_backpressure_preserves_status_and_allows_data_retry_once() {
        let cfg = config();
        let mut endpoint = RtpInboundEndpoint::new(cfg.clone()).unwrap();
        let reply = endpoint.prepare_inbound_setup(&setup_packet(&cfg)).unwrap();
        endpoint.confirm_setup_reply_sent(&reply).unwrap();

        let message = b"RSETUP-OK";
        let preview = endpoint.prepare_message(message, 10_000).unwrap();
        assert_eq!(endpoint.send.as_ref().unwrap().retained_packets(), 0);
        endpoint.cancel_unsent_message(&preview).unwrap();
        assert_eq!(
            endpoint.cancel_unsent_message(&preview),
            Err(EndpointError::InvalidTransmittedPacket)
        );
        let retry = endpoint.prepare_message(message, 10_000).unwrap();
        assert_eq!(retry, preview);
        endpoint.confirm_message_sent(&retry, 10_000).unwrap();
        assert_eq!(endpoint.send.as_ref().unwrap().retained_packets(), 1);
        assert_eq!(
            endpoint.confirm_message_sent(&retry, 10_000),
            Err(EndpointError::InvalidTransmittedPacket)
        );

        let status = endpoint.prepare_status().unwrap();
        assert_eq!(endpoint.pending_status_nlp(), Some(status.as_slice()));
        endpoint.confirm_status_sent(&status).unwrap();
        assert_eq!(endpoint.pending_status_nlp(), None);

        let retransmit = endpoint.retransmit_due(260_000).unwrap().unwrap();
        assert_eq!(retransmit, retry);
        assert_eq!(
            endpoint.pending_retransmission_nlp(),
            Some(retry.as_slice())
        );
        endpoint
            .confirm_retransmission_sent(&retransmit, 260_000)
            .unwrap();
        assert_eq!(endpoint.pending_retransmission_nlp(), None);
        assert_eq!(endpoint.send.as_ref().unwrap().retained_packets(), 1);
    }

    #[test]
    fn live_cp_order_buffers_arb_and_data_until_later_status_echo() {
        let cfg = config();
        let mut endpoint = RtpInboundEndpoint::new(cfg.clone()).unwrap();
        let reply = endpoint.prepare_inbound_setup(&setup_packet(&cfg)).unwrap();
        assert_eq!(
            endpoint.confirm_setup_reply_sent(&reply).unwrap(),
            vec![b"RSETUP".to_vec()]
        );
        let bind_result = endpoint.prepare_message(b"+RSP(BIND)", 10_000).unwrap();
        endpoint.confirm_message_sent(&bind_result, 10_000).unwrap();

        // Live V5R4 EE at 16:49:26 sent an assigned-TCID ARB-only NLP,
        // then a complete CP FMH5 NLP, then STATUS about 200 ms later.
        let mut arb_only = peer_packet(ASSIGNED & !ASSIGNOR, 107, &[], None);
        arb_only[1] = 8;
        arb_only[15] = 4;
        arb_only[16..18].copy_from_slice(&8u16.to_be_bytes());
        arb_only.extend_from_slice(&[3, 0x22, 0x40, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        assert!(endpoint.receive(&arb_only).unwrap().messages.is_empty());
        assert_eq!(endpoint.phase(), EndpointPhase::AwaitPeerStatus);
        let early_packet = peer_packet(ASSIGNED & !ASSIGNOR, 107, b"CP-FMH5", None);
        let early = endpoint.receive(&early_packet).unwrap();
        assert!(early.messages.is_empty());
        assert!(early.status_due);
        assert!(endpoint.receive(&early_packet).unwrap().messages.is_empty());
        assert_eq!(endpoint.phase(), EndpointPhase::AwaitPeerStatus);

        let confirmed = endpoint
            .receive(&peer_packet(
                ASSIGNED & !ASSIGNOR,
                115,
                &[],
                Some((1, 1, 211)),
            ))
            .unwrap();
        assert_eq!(confirmed.messages, vec![b"CP-FMH5".to_vec()]);
        assert_eq!(endpoint.phase(), EndpointPhase::Active);
    }

    #[test]
    fn live_zero_sync_status_progress_and_duplicate_status_data_are_both_delivered_once() {
        let cfg = config();
        let mut endpoint = RtpInboundEndpoint::new(cfg.clone()).unwrap();
        let reply = endpoint.prepare_inbound_setup(&setup_packet(&cfg)).unwrap();
        endpoint.confirm_setup_reply_sent(&reply).unwrap();
        endpoint
            .receive(&peer_packet(
                ASSIGNED & !ASSIGNOR,
                107,
                &[],
                Some((0, 1, 200)),
            ))
            .unwrap();
        let local_status = endpoint.prepare_status().unwrap();
        endpoint.confirm_status_sent(&local_status).unwrap();
        let response = endpoint.prepare_message(b"RSP", 10_000).unwrap();
        endpoint.confirm_message_sent(&response, 10_000).unwrap();

        // V5R4 retained SYNC=0 but advanced ECHO/RSEQ after our CP reply;
        // its STATUS can share the NLP with a FID5 management BIU.
        let first = endpoint
            .receive(&peer_packet(
                ASSIGNED & !ASSIGNOR,
                107,
                b"IPM",
                Some((0, 2, 204)),
            ))
            .unwrap();
        assert_eq!(first.messages, vec![b"IPM".to_vec()]);
        assert_eq!(endpoint.send.as_ref().unwrap().retained_packets(), 0);
        let second = peer_packet(ASSIGNED & !ASSIGNOR, 111, b"NEXT", Some((0, 2, 204)));
        assert_eq!(
            endpoint.receive(&second).unwrap().messages,
            vec![b"NEXT".to_vec()]
        );
        assert!(endpoint.receive(&second).unwrap().messages.is_empty());
    }

    #[test]
    fn base_arb_rate_request_generates_reply_and_limits_send() {
        let cfg = config();
        let mut endpoint = RtpInboundEndpoint::new(cfg.clone()).unwrap();
        let reply = endpoint.prepare_inbound_setup(&setup_packet(&cfg)).unwrap();
        endpoint.confirm_setup_reply_sent(&reply).unwrap();
        endpoint
            .receive(&peer_packet(
                ASSIGNED & !ASSIGNOR,
                107,
                &[],
                Some((1, 1, 200)),
            ))
            .unwrap();
        let mut rate_request = peer_packet(ASSIGNED & !ASSIGNOR, 107, &[], Some((2, 1, 200)));
        let mut thdr = rate_request.split_off(6);
        thdr[10..12].copy_from_slice(&13u16.to_be_bytes());
        thdr.extend_from_slice(&[3, 0x22, 0x80, 0, 0, 0, 0x12, 0x28, 0, 0, 0, 0]);
        rate_request.extend_from_slice(&thdr);
        endpoint.receive(&rate_request).unwrap();
        let status = endpoint.prepare_status().unwrap();
        let parsed = RtpPacket::parse(&status).unwrap();
        assert_eq!(parsed.optional_segments().unwrap().len(), 2);
        assert_eq!(parsed.optional_segments().unwrap()[1].key, 0x22);
        endpoint.confirm_status_sent(&status).unwrap();
        let first = endpoint.prepare_message(b"A", 100_000).unwrap();
        endpoint.confirm_message_sent(&first, 100_000).unwrap();
        assert_eq!(
            endpoint.prepare_message(b"B", 100_001),
            Err(EndpointError::RateLimited)
        );
        endpoint.prepare_message(b"B", 104_000).unwrap();
    }

    #[test]
    fn malformed_arb_and_wrong_peer_status_do_not_activate() {
        let cfg = config();
        let mut endpoint = RtpInboundEndpoint::new(cfg.clone()).unwrap();
        let mut setup = setup_packet(&cfg);
        let arb_offset = setup.windows(2).position(|part| part == [5, 0x22]).unwrap();
        setup[arb_offset + 2] = 1; // Responsive mode is not implemented.
        assert_eq!(
            endpoint.prepare_inbound_setup(&setup),
            Err(EndpointError::InvalidArb)
        );
        assert_eq!(endpoint.phase(), EndpointPhase::AwaitSetup);
        let reply = endpoint.prepare_inbound_setup(&setup_packet(&cfg)).unwrap();
        endpoint.confirm_setup_reply_sent(&reply).unwrap();
        assert_eq!(
            endpoint.receive(&peer_packet(
                ASSIGNED & !ASSIGNOR,
                107,
                &[],
                Some((1, 1, 201))
            )),
            Err(EndpointError::Send(SendError::AcknowledgesUnsent))
        );
        assert_eq!(endpoint.phase(), EndpointPhase::AwaitPeerStatus);
        assert_eq!(
            endpoint
                .receive(&peer_packet(
                    ASSIGNED & !ASSIGNOR,
                    107,
                    &[],
                    Some((1, 1, 200))
                ))
                .unwrap()
                .messages,
            Vec::<Vec<u8>>::new()
        );
    }

    #[test]
    fn reordered_packets_ack_gaps_then_release_both_messages() {
        let cfg = config();
        let mut endpoint = RtpInboundEndpoint::new(cfg.clone()).unwrap();
        let reply = endpoint.prepare_inbound_setup(&setup_packet(&cfg)).unwrap();
        endpoint.confirm_setup_reply_sent(&reply).unwrap();
        endpoint
            .receive(&peer_packet(
                ASSIGNED & !ASSIGNOR,
                107,
                &[],
                Some((1, 1, 200)),
            ))
            .unwrap();
        let ahead = endpoint
            .receive(&peer_packet(ASSIGNED & !ASSIGNOR, 111, b"Z", None))
            .unwrap();
        assert!(ahead.messages.is_empty() && ahead.status_due);
        let gap_status = endpoint.prepare_status().unwrap();
        let status = parse_peer_status(RtpPacket::parse(&gap_status).unwrap()).unwrap();
        assert_eq!(status.rseq, 107);
        assert_eq!(status.spans.len(), 1);
        assert_eq!((status.spans[0].begin, status.spans[0].end), (111, 113));
        endpoint.confirm_status_sent(&gap_status).unwrap();
        let released = endpoint
            .receive(&peer_packet(ASSIGNED & !ASSIGNOR, 107, b"ABC", None))
            .unwrap();
        assert_eq!(released.messages, vec![b"ABC".to_vec(), b"Z".to_vec()]);
        let final_status = endpoint.prepare_status().unwrap();
        assert_eq!(
            parse_peer_status(RtpPacket::parse(&final_status).unwrap())
                .unwrap()
                .rseq,
            113
        );
    }

    #[test]
    fn user_nce_can_bind_after_caller_validated_route_setup() {
        let mut cfg = config();
        cfg.peer.nce_id = None;
        let mut setup = setup_packet(&cfg);
        let nce = setup.windows(2).position(|pair| pair == [4, 0x26]).unwrap();
        setup[nce + 2..nce + 4].copy_from_slice(&[0xbe, 0xef]);
        let mut endpoint = RtpInboundEndpoint::new(cfg).unwrap();
        endpoint.prepare_inbound_setup(&setup).unwrap();
        assert_eq!(endpoint.source_nce_id(), Some(&[0xbe, 0xef][..]));
        endpoint.close();
        assert_eq!(endpoint.source_nce_id(), None);
    }
}
