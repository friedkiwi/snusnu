//! One locally originated CP management RTP connection on an active EE TG.
//! The reciprocal guest connection has independent TCIDs, windows and timers.

use crate::{
    hpr_control_bootstrap::HprControlBootstrap,
    hpr_rtp::{RtpOptionalSegment, RtpPacket},
    hpr_rtp_endpoint::{
        data_flags, deactivation_signals, encode_data_nlp, encode_nlp, encode_status_nlp, BaseArb,
        EndpointError, EndpointPath, EndpointReceive, DATA_NLP_OVERHEAD,
    },
    hpr_rtp_message::OrderedMessageAssembler,
    hpr_rtp_outbound_setup::{
        encode_cp_setup, encode_route_setup_setup, encode_user_setup, UserSetupConfig,
    },
    hpr_rtp_receive::{ReceiveResult, ReliableReceiveWindow},
    hpr_rtp_send::{parse_peer_status, ReliableSendWindow, SendError},
    ConnectionGeneration,
};

const ASSIGNOR: u64 = 1 << 63;
const RESERVED: u64 = 1 << 62;
const RETRANSMIT_US: u64 = 250_000;
const MAX_WINDOW: usize = 1_048_576;
const MAX_MESSAGE: usize = 1_048_576;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OutboundPhase {
    Idle,
    AwaitReply,
    AwaitStatusSent,
    Active,
}

pub struct RtpOutboundEndpoint {
    bootstrap: HprControlBootstrap,
    tg_number: u8,
    origin_tcid: u64,
    peer_tcid: Option<u64>,
    path: EndpointPath,
    local_nce_label: Vec<u8>,
    user_setup: Option<UserSetupConfig>,
    route_setup: bool,
    max_nlp_bytes: usize,
    phase: OutboundPhase,
    setup_nlp: Option<Vec<u8>>,
    setup_last_sent_us: Option<u64>,
    setup_next_bsn: u32,
    setup_switching_information: Option<Vec<u8>>,
    setup_arb: Option<Vec<u8>>,
    pending_status: Option<Vec<u8>>,
    sent_initial_status: Option<Vec<u8>>,
    pending_data: Option<Vec<u8>>,
    /// The rest of a message larger than one NLP, after the segments sent.
    send_tail: Option<Vec<u8>>,
    /// The tail that `pending_data`, once confirmed, leaves to send.
    pending_tail: Option<Vec<u8>>,
    pending_retransmission: Option<Vec<u8>>,
    pre_status_nlps: Vec<Vec<u8>>,
    receive: Option<ReliableReceiveWindow>,
    send: Option<ReliableSendWindow>,
    assembly: OrderedMessageAssembler,
    arb: Option<BaseArb>,
    next_sync: u16,
    last_peer_sync: u16,
    last_retransmit_us: Option<u64>,
    /// A sent NLP carried LMI: nothing more may be sent.
    last_message_sent: bool,
}

impl RtpOutboundEndpoint {
    fn switching_replay_valid(&self, segments: &[RtpOptionalSegment<'_>]) -> bool {
        let mut switching = segments.iter().filter(|segment| segment.key == 0x14);
        match switching.next() {
            None => true,
            Some(segment) => {
                switching.next().is_none()
                    && self.setup_switching_information.as_deref() == Some(segment.data)
            }
        }
    }

    pub fn new(
        bootstrap: HprControlBootstrap,
        tg_number: u8,
        origin_tcid: u64,
    ) -> Result<Self, EndpointError> {
        if tg_number == 0 || origin_tcid & (ASSIGNOR | RESERVED) != ASSIGNOR {
            return Err(EndpointError::InvalidConfig);
        }
        let path = EndpointPath {
            peer_anr_label: bootstrap.peer.tower.cp_nce_label.clone(),
            priority: 3,
        };
        let local_nce_label = bootstrap.local.tower.cp_nce_label.clone();
        let max_nlp_bytes = usize::from(bootstrap.max_packet_size);
        Ok(Self {
            bootstrap,
            tg_number,
            origin_tcid,
            peer_tcid: None,
            path,
            local_nce_label,
            user_setup: None,
            route_setup: false,
            max_nlp_bytes,
            phase: OutboundPhase::Idle,
            setup_nlp: None,
            setup_last_sent_us: None,
            setup_next_bsn: 0,
            setup_switching_information: None,
            setup_arb: None,
            pending_status: None,
            sent_initial_status: None,
            pending_data: None,
            send_tail: None,
            pending_tail: None,
            pending_retransmission: None,
            pre_status_nlps: Vec::new(),
            receive: None,
            send: None,
            assembly: OrderedMessageAssembler::new(MAX_MESSAGE).map_err(EndpointError::Assembly)?,
            arb: None,
            next_sync: 1,
            last_peer_sync: 0,
            last_retransmit_us: None,
            last_message_sent: false,
        })
    }

    /// Create a user RTP connection only after a validated RouteSetup reply
    /// has supplied both directional user NCEs and the selected COS/TPF.
    pub fn new_user(
        bootstrap: HprControlBootstrap,
        tg_number: u8,
        origin_tcid: u64,
        config: UserSetupConfig,
    ) -> Result<Self, EndpointError> {
        let priority = config
            .priority()
            .map_err(|_| EndpointError::InvalidConfig)?;
        let mut endpoint = Self::new(bootstrap, tg_number, origin_tcid)?;
        if config.maximum_packet_size == 0
            || usize::from(config.maximum_packet_size) > endpoint.max_nlp_bytes
        {
            return Err(EndpointError::InvalidConfig);
        }
        endpoint.max_nlp_bytes = usize::from(config.maximum_packet_size);
        endpoint.path = EndpointPath {
            peer_anr_label: config.peer_nce_label.clone(),
            priority,
        };
        endpoint.local_nce_label = config.local_nce_label.clone();
        endpoint.user_setup = Some(config);
        Ok(endpoint)
    }

    /// Create the RouteSetup RTP connection to the adjacent peer's control
    /// tower. Its first message is a RouteSetup GDS rather than a FID5 BIND.
    pub fn new_route_setup(
        bootstrap: HprControlBootstrap,
        tg_number: u8,
        origin_tcid: u64,
    ) -> Result<Self, EndpointError> {
        let mut endpoint = Self::new(bootstrap, tg_number, origin_tcid)?;
        endpoint.path.peer_anr_label = endpoint.bootstrap.peer.tower.route_setup_nce_label.clone();
        endpoint.local_nce_label = endpoint.bootstrap.local.tower.route_setup_nce_label.clone();
        endpoint.route_setup = true;
        Ok(endpoint)
    }

    pub fn phase(&self) -> OutboundPhase {
        self.phase
    }

    pub fn generation(&self) -> ConnectionGeneration {
        self.bootstrap.generation
    }

    pub fn origin_tcid(&self) -> u64 {
        self.origin_tcid
    }

    pub fn peer_assigned_tcid(&self) -> Option<u64> {
        self.peer_tcid
    }

    pub fn priority(&self) -> u8 {
        self.path.priority
    }

    pub fn prepare_setup(&mut self, first_biu: &[u8]) -> Result<Vec<u8>, EndpointError> {
        if self.phase != OutboundPhase::Idle || self.setup_nlp.is_some() {
            return Err(EndpointError::WrongPhase);
        }
        let nlp = match (self.route_setup, self.user_setup.as_ref()) {
            (true, _) => encode_route_setup_setup(
                &self.bootstrap,
                self.tg_number,
                self.origin_tcid,
                first_biu,
            ),
            (false, Some(config)) => encode_user_setup(
                &self.bootstrap,
                self.tg_number,
                self.origin_tcid,
                first_biu,
                config,
            ),
            (false, None) => {
                encode_cp_setup(&self.bootstrap, self.tg_number, self.origin_tcid, first_biu)
            }
        }
        .map_err(|_| EndpointError::InvalidConfig)?;
        if nlp.len() > self.max_nlp_bytes || first_biu.len() > MAX_MESSAGE {
            return Err(EndpointError::TooLarge);
        }
        let packet = RtpPacket::parse(&nlp).map_err(EndpointError::InvalidRtp)?;
        let segments = packet
            .optional_segments()
            .map_err(EndpointError::InvalidRtp)?;
        let mut switching = segments.iter().filter(|segment| segment.key == 0x14);
        let switching_information = switching.next().ok_or(EndpointError::UnsupportedSegment)?;
        if switching.next().is_some() {
            return Err(EndpointError::UnsupportedSegment);
        }
        let switching_information = switching_information.data.to_vec();
        let segment = segments
            .into_iter()
            .find(|segment| segment.key == 0x22)
            .ok_or(EndpointError::InvalidArb)?;
        self.arb = Some(BaseArb::from_setup(segment)?);
        self.setup_arb = Some(segment.data.to_vec());
        self.setup_switching_information = Some(switching_information);
        self.setup_next_bsn = packet.next_byte_sequence_number();
        self.setup_nlp = Some(nlp.clone());
        Ok(nlp)
    }

    pub fn pending_setup_nlp(&self) -> Option<&[u8]> {
        (self.phase == OutboundPhase::Idle)
            .then_some(self.setup_nlp.as_deref())
            .flatten()
    }

    pub fn confirm_setup_sent(&mut self, nlp: &[u8], now_us: u64) -> Result<(), EndpointError> {
        if self.phase != OutboundPhase::Idle || self.setup_nlp.as_deref() != Some(nlp) {
            return Err(EndpointError::InvalidTransmittedPacket);
        }
        self.phase = OutboundPhase::AwaitReply;
        self.setup_last_sent_us = Some(now_us);
        Ok(())
    }

    pub fn setup_retransmit_due(&self, now_us: u64) -> Result<Option<&[u8]>, EndpointError> {
        if self.phase != OutboundPhase::AwaitReply {
            return Ok(None);
        }
        let last = self.setup_last_sent_us.ok_or(EndpointError::WrongPhase)?;
        if now_us < last {
            return Err(EndpointError::ClockMovedBackwards);
        }
        Ok((now_us - last >= RETRANSMIT_US)
            .then_some(self.setup_nlp.as_deref())
            .flatten())
    }

    pub fn confirm_setup_retransmitted(
        &mut self,
        nlp: &[u8],
        now_us: u64,
    ) -> Result<(), EndpointError> {
        if self.phase != OutboundPhase::AwaitReply || self.setup_nlp.as_deref() != Some(nlp) {
            return Err(EndpointError::InvalidTransmittedPacket);
        }
        self.setup_last_sent_us = Some(now_us);
        Ok(())
    }

    /// Validate the peer's unqualified STATUS+CIE. The caller sends the
    /// returned STATUS echo on the same authenticated EE adjacency, then
    /// confirms that send before using the connection for later CP BIUs.
    pub fn prepare_reply_status(&mut self, nlp: &[u8]) -> Result<Vec<u8>, EndpointError> {
        if self.phase == OutboundPhase::AwaitStatusSent {
            return self.pending_status.clone().ok_or(EndpointError::WrongPhase);
        }
        if self.phase != OutboundPhase::AwaitReply {
            return Err(EndpointError::WrongPhase);
        }
        let packet = RtpPacket::parse(nlp).map_err(EndpointError::InvalidRtp)?;
        if packet.tcid != self.origin_tcid & !ASSIGNOR
            || packet.nhdr.len() < 5
            || packet.nhdr[2..packet.nhdr.len() - 2] != self.local_nce_label
            || (packet.nhdr[0] >> 1) & 3 != self.path.priority
            || !packet.data.is_empty()
        {
            return Err(EndpointError::WrongPeer);
        }
        let segments = packet
            .optional_segments()
            .map_err(EndpointError::InvalidRtp)?;
        if segments
            .iter()
            .filter(|segment| segment.key == 0x0e)
            .count()
            != 1
            || segments
                .iter()
                .filter(|segment| segment.key == 0x10)
                .count()
                != 1
            || segments
                .iter()
                .filter(|segment| segment.key == 0x22)
                .count()
                > 1
            || segments
                .iter()
                .any(|segment| !matches!(segment.key, 0x0e | 0x10 | 0x22))
        {
            return Err(EndpointError::UnsupportedSegment);
        }
        let status = parse_peer_status(packet).map_err(EndpointError::Send)?;
        if status.rseq != self.setup_next_bsn || !status.spans.is_empty() || status.echo != 0 {
            return Err(EndpointError::Send(SendError::InvalidStatus));
        }
        let assigned = packet
            .connection_identifier_exchange()
            .map_err(EndpointError::InvalidRtp)?
            .ok_or(EndpointError::WrongPeer)?;
        if assigned & (ASSIGNOR | RESERVED) != ASSIGNOR {
            return Err(EndpointError::WrongPeer);
        }
        let mut arb = self.arb.unwrap();
        if let Some(segment) = segments.iter().find(|segment| segment.key == 0x22) {
            arb.observe(*segment)?;
        }
        let receive = ReliableReceiveWindow::new(
            self.bootstrap.generation,
            self.origin_tcid & !ASSIGNOR,
            packet.next_byte_sequence_number(),
            MAX_WINDOW,
        )
        .map_err(EndpointError::Receive)?;
        let mut send = ReliableSendWindow::new(
            self.bootstrap.generation,
            assigned & !ASSIGNOR,
            self.origin_tcid & !ASSIGNOR,
            self.setup_next_bsn,
            MAX_WINDOW,
        )
        .map_err(EndpointError::Send)?;
        send.observe_status(self.bootstrap.generation, packet)
            .map_err(EndpointError::Send)?;
        let reply = encode_status_nlp(
            assigned & !ASSIGNOR,
            &self.path,
            self.next_sync,
            status.sync,
            self.setup_next_bsn,
            &receive.status(),
            arb.rate_reply_due(),
        )?;
        self.peer_tcid = Some(assigned & !ASSIGNOR);
        self.receive = Some(receive);
        self.send = Some(send);
        self.last_peer_sync = status.sync;
        self.arb = Some(arb);
        self.pending_status = Some(reply.clone());
        self.phase = OutboundPhase::AwaitStatusSent;
        Ok(reply)
    }

    pub fn pending_status_nlp(&self) -> Option<&[u8]> {
        self.pending_status.as_deref()
    }

    /// The peer may send its BIND response before its setup STATUS+CIE. Keep
    /// such NLPs bounded and process them only after the CIE is validated and
    /// our reciprocal STATUS has reached the EE socket.
    pub fn buffer_before_reply(&mut self, nlp: &[u8]) -> Result<(), EndpointError> {
        if self.phase != OutboundPhase::AwaitReply {
            return Err(EndpointError::WrongPhase);
        }
        let packet = RtpPacket::parse(nlp).map_err(EndpointError::InvalidRtp)?;
        if packet.tcid != self.origin_tcid & !ASSIGNOR
            || packet.nhdr.len() < 5
            || packet.nhdr[2..packet.nhdr.len() - 2] != self.local_nce_label
            || (packet.nhdr[0] >> 1) & 3 != self.path.priority
            || packet
                .connection_identifier_exchange()
                .map_err(EndpointError::InvalidRtp)?
                .is_some()
        {
            return Err(EndpointError::WrongPeer);
        }
        if self.pre_status_nlps.iter().any(|previous| previous == nlp) {
            return Ok(());
        }
        let retained = self.pre_status_nlps.iter().map(Vec::len).sum::<usize>();
        if retained
            .checked_add(nlp.len())
            .is_none_or(|size| size > MAX_WINDOW)
        {
            return Err(EndpointError::TooLarge);
        }
        self.pre_status_nlps.push(nlp.to_vec());
        Ok(())
    }

    pub fn take_pre_status_nlps(&mut self) -> Vec<Vec<u8>> {
        if self.phase == OutboundPhase::Active {
            std::mem::take(&mut self.pre_status_nlps)
        } else {
            Vec::new()
        }
    }

    pub fn confirm_status_sent(&mut self, nlp: &[u8]) -> Result<(), EndpointError> {
        if self.pending_status.as_deref() != Some(nlp) {
            return Err(EndpointError::InvalidTransmittedPacket);
        }
        self.send
            .as_mut()
            .unwrap()
            .record_local_sync(self.bootstrap.generation, self.next_sync)
            .map_err(EndpointError::Send)?;
        self.next_sync = self.next_sync.wrapping_add(1);
        if let Some(arb) = self.arb.as_mut() {
            arb.rate_reply_sent();
        }
        self.pending_status = None;
        if self.phase == OutboundPhase::AwaitStatusSent {
            self.sent_initial_status = Some(nlp.to_vec());
            self.phase = OutboundPhase::Active;
        }
        Ok(())
    }

    pub fn reply_to_duplicate_cie(&self, nlp: &[u8]) -> Option<&[u8]> {
        if self.phase != OutboundPhase::Active {
            return None;
        }
        let packet = RtpPacket::parse(nlp).ok()?;
        (packet.tcid == self.origin_tcid & !ASSIGNOR
            && packet.nhdr.len() >= 5
            && packet.nhdr[2..packet.nhdr.len() - 2] == self.local_nce_label
            && (packet.nhdr[0] >> 1) & 3 == self.path.priority
            && packet.data.is_empty()
            && packet.connection_identifier_exchange().ok().flatten()
                == self.peer_tcid.map(|id| id | ASSIGNOR))
        .then_some(self.sent_initial_status.as_deref())
        .flatten()
    }

    pub fn receive(&mut self, nlp: &[u8]) -> Result<EndpointReceive, EndpointError> {
        if self.phase != OutboundPhase::Active {
            return Err(EndpointError::WrongPhase);
        }
        let packet = RtpPacket::parse(nlp).map_err(EndpointError::InvalidRtp)?;
        if packet.tcid != self.origin_tcid & !ASSIGNOR
            || packet.nhdr.len() < 5
            || packet.nhdr[2..packet.nhdr.len() - 2] != self.local_nce_label
            || (packet.nhdr[0] >> 1) & 3 != self.path.priority
        {
            return Err(EndpointError::WrongPeer);
        }
        let segments = packet
            .optional_segments()
            .map_err(EndpointError::InvalidRtp)?;
        if segments
            .iter()
            .any(|s| !matches!(s.key, 0x0e | 0x0f | 0x10 | 0x14 | 0x22))
            || !self.switching_replay_valid(&segments)
            || packet
                .connection_identifier_exchange()
                .map_err(EndpointError::InvalidRtp)?
                .is_some_and(|tcid| Some(tcid & !ASSIGNOR) != self.peer_tcid)
        {
            return Err(EndpointError::UnsupportedSegment);
        }
        let switching_replay = segments.iter().any(|segment| segment.key == 0x14);
        let mut arb = self.arb.unwrap();
        if switching_replay {
            let mut setup_arb = segments.iter().filter(|segment| segment.key == 0x22);
            if setup_arb.next().map(|segment| segment.data) != self.setup_arb.as_deref()
                || setup_arb.next().is_some()
            {
                return Err(EndpointError::UnsupportedSegment);
            }
        } else {
            for segment in segments.iter().filter(|segment| segment.key == 0x22) {
                arb.observe(*segment)?;
            }
        }
        let mut send = self.send.as_ref().unwrap().clone();
        let has_status = segments.iter().any(|segment| segment.key == 0x0e);
        let status = if has_status {
            match send.observe_status(self.bootstrap.generation, packet) {
                Ok(effect) => Some(effect),
                Err(SendError::DuplicateStatus) => None,
                Err(error) => return Err(EndpointError::Send(error)),
            }
        } else {
            None
        };
        let mut receive = self.receive.as_ref().unwrap().clone();
        let delivered = receive
            .observe(self.bootstrap.generation, packet)
            .map_err(EndpointError::Receive)?;
        let (client_bits, last_message) = deactivation_signals(&delivered);
        let status_due = match &delivered {
            ReceiveResult::Buffered => true,
            ReceiveResult::Delivered(fragments) => fragments
                .iter()
                .any(|fragment| !fragment.data.is_empty() || fragment.end_of_message),
            ReceiveResult::Duplicate => false,
        } || (status.is_some() && switching_replay)
            || packet.status_requested();
        let mut assembly = self.assembly.clone();
        let mut messages = match delivered {
            ReceiveResult::Delivered(fragments) => assembly
                .observe(&fragments)
                .map_err(EndpointError::Assembly)?,
            ReceiveResult::Buffered | ReceiveResult::Duplicate => Vec::new(),
        };
        // SOM/EOM with no payload (Client Out-of-Band Bits alone) carries no
        // SNA BIU for the upper layer.
        messages.retain(|message| !message.is_empty());
        let peer_sync = has_status
            .then(|| parse_peer_status(packet).map_err(EndpointError::Send))
            .transpose()?
            .map(|status| status.sync);
        self.send = Some(send);
        self.receive = Some(receive);
        self.assembly = assembly;
        self.arb = Some(arb);
        if self.pending_retransmission.as_deref()
            != self.send.as_ref().unwrap().oldest_retained_nlp()
        {
            self.pending_retransmission = None;
        }
        if let Some(sync) = peer_sync {
            self.last_peer_sync = sync;
        }
        Ok(EndpointReceive {
            generation: self.bootstrap.generation,
            inbound_tcid: packet.tcid,
            messages,
            retransmit_nlps: status.map_or_else(Vec::new, |effect| effect.retransmit_nlps),
            status_due,
            client_bits,
            last_message,
        })
    }

    pub fn prepare_status(&mut self) -> Result<Vec<u8>, EndpointError> {
        if self.phase != OutboundPhase::Active || self.pending_status.is_some() {
            return Err(EndpointError::WrongPhase);
        }
        let nlp = encode_status_nlp(
            self.peer_tcid.unwrap(),
            &self.path,
            self.next_sync,
            self.last_peer_sync,
            self.send.as_ref().unwrap().next_bsn(),
            &self.receive.as_ref().unwrap().status(),
            self.arb.unwrap().rate_reply_due(),
        )?;
        self.pending_status = Some(nlp.clone());
        Ok(nlp)
    }

    pub fn prepare_message(
        &mut self,
        message: &[u8],
        now_us: u64,
    ) -> Result<Vec<u8>, EndpointError> {
        if self.phase != OutboundPhase::Active || self.pending_data.is_some() {
            return Err(EndpointError::WrongPhase);
        }
        if self.send_tail.is_some() {
            // The previous message is still going out segment by segment.
            return Err(EndpointError::RateLimited);
        }
        if message.is_empty() || message.len() > MAX_MESSAGE {
            return Err(EndpointError::TooLarge);
        }
        self.prepare_segment(message, true, now_us)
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
        if self.phase != OutboundPhase::Active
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
            self.peer_tcid.unwrap(),
            &self.path,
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
                self.bootstrap.generation,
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

    /// Nothing we sent waits for the partner's acknowledgement.
    pub fn all_sent_acknowledged(&self) -> bool {
        self.pending_data.is_none()
            && self.send_tail.is_none()
            && self
                .send
                .as_ref()
                .is_some_and(|send| send.oldest_retained_nlp().is_none())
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
        let room = self
            .max_nlp_bytes
            .checked_sub(DATA_NLP_OVERHEAD)
            .filter(|room| *room > 0)
            .ok_or(EndpointError::TooLarge)?;
        let (segment, rest) = remaining.split_at(remaining.len().min(room));
        let nlp = encode_data_nlp(
            self.peer_tcid.unwrap(),
            &self.path,
            self.send.as_ref().unwrap().next_bsn(),
            data_flags(start, rest.is_empty()),
            segment,
            self.arb.unwrap().measurement_us(now_us),
            None,
        )?;
        if nlp.len() > self.max_nlp_bytes {
            return Err(EndpointError::TooLarge);
        }
        let mut preview = self.send.as_ref().unwrap().clone();
        preview
            .record_transmitted(
                self.bootstrap.generation,
                RtpPacket::parse(&nlp).map_err(EndpointError::InvalidRtp)?,
            )
            .map_err(EndpointError::Send)?;
        self.pending_data = Some(nlp.clone());
        self.pending_tail = (!rest.is_empty()).then(|| rest.to_vec());
        Ok(nlp)
    }

    pub fn cancel_unsent_message(&mut self, nlp: &[u8]) -> Result<(), EndpointError> {
        if self.pending_data.as_deref() != Some(nlp) {
            return Err(EndpointError::InvalidTransmittedPacket);
        }
        self.pending_tail = None;
        self.pending_data = None;
        Ok(())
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
                self.bootstrap.generation,
                RtpPacket::parse(nlp).map_err(EndpointError::InvalidRtp)?,
            )
            .map_err(EndpointError::Send)?;
        self.arb.as_mut().unwrap().sent(now_us, nlp.len())?;
        self.send_tail = self.pending_tail.take();
        self.pending_data = None;
        self.last_message_sent |= RtpPacket::parse(nlp).is_ok_and(|packet| packet.last_message());
        Ok(())
    }

    pub fn pending_retransmission_nlp(&self) -> Option<&[u8]> {
        self.pending_retransmission.as_deref()
    }

    pub fn retransmit_due(&mut self, now_us: u64) -> Result<Option<Vec<u8>>, EndpointError> {
        if self.phase != OutboundPhase::Active || self.pending_retransmission.is_some() {
            return Ok(None);
        }
        let Some(nlp) = self.send.as_ref().unwrap().oldest_retained_nlp() else {
            return Ok(None);
        };
        let last = self
            .last_retransmit_us
            .unwrap_or(0)
            .max(self.arb.unwrap().last_sent_us());
        if now_us < last {
            return Err(EndpointError::ClockMovedBackwards);
        }
        if now_us - last < RETRANSMIT_US {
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

    pub fn confirm_retransmission_sent(
        &mut self,
        nlp: &[u8],
        now_us: u64,
    ) -> Result<(), EndpointError> {
        if self.pending_retransmission.as_deref() != Some(nlp) {
            return Err(EndpointError::InvalidTransmittedPacket);
        }
        self.arb.as_mut().unwrap().sent(now_us, nlp.len())?;
        self.last_retransmit_us = Some(now_us);
        self.pending_retransmission = None;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        hpr_control_bootstrap::{encode_network_name_component, ControlAdvertisement},
        hpr_cp_initiator::ReciprocalCpSession,
        hpr_cv61::{ArbMode, ControlFlowsTower},
        hpr_fid5::encode_whole_biu,
        hpr_rtp_reply::{encode_setup_reply, CallerStatus, ReplyPath},
        session::{Flow, QualifiedName, SessionUnit},
    };

    const ORIGIN: u64 = ASSIGNOR | 0x1234;
    const PEER_ASSIGNED: u64 = ASSIGNOR | 0x5678;

    fn advertisement(cp: &str, node: u8, link: &[u8], nce: &[u8]) -> ControlAdvertisement {
        ControlAdvertisement {
            cp: cp.parse::<QualifiedName>().unwrap(),
            node_id: [0, 0, 0, node],
            hpr_sap: 4,
            link_label: link.to_vec(),
            tower: ControlFlowsTower {
                max_send_packet_size: 1461,
                path_switch_time_ms: 60_000,
                mobile: false,
                multilink_tg: false,
                arb_mode: ArbMode::Base,
                cp_nce_instance: [0, 0, 0, node],
                route_setup_nce_instance: [0, 0, 0, node],
                cp_nce_label: nce.to_vec(),
                route_setup_nce_label: nce.to_vec(),
            },
        }
    }

    fn fixture() -> (RtpOutboundEndpoint, Vec<u8>) {
        let bootstrap = HprControlBootstrap::new(
            ConnectionGeneration::new(1).unwrap(),
            advertisement("SNUSNU.SVC", 2, &[0x80, 0x80], &[0xa4, 0x80]),
            advertisement("SOLNET.SNAB", 1, &[0x80, 2], &[0xa4, 0]),
        )
        .unwrap();
        let cp = ReciprocalCpSession::new(bootstrap.clone(), 0x0102_0304_0506_0708).unwrap();
        let bind = cp.prepare_bind().unwrap().to_vec();
        (
            RtpOutboundEndpoint::new(bootstrap, 1, ORIGIN).unwrap(),
            bind,
        )
    }

    fn user_fixture_with_limit(maximum_packet_size: u16) -> (RtpOutboundEndpoint, Vec<u8>) {
        let bootstrap = HprControlBootstrap::new(
            ConnectionGeneration::new(1).unwrap(),
            advertisement("SNUSNU.SVC", 2, &[0x80, 0x80], &[0xa4, 0x80]),
            advertisement("SOLNET.SNAB", 1, &[0x80, 2], &[0xa4, 0]),
        )
        .unwrap();
        let config = UserSetupConfig {
            local_nce_label: vec![0xa4, 0x81],
            local_nce_instance: [0, 0, 0, 2],
            peer_nce_label: vec![0xa4, 1],
            peer_nce_instance: [0, 0, 0, 1],
            peer_link_label: vec![0x80, 2],
            cos_tpf: vec![
                0x0c, 0x2c, 1, 8, 0x7b, 0xc3, 0xd6, 0xd5, 0xd5, 0xc5, 0xc3, 0xe3,
            ],
            target_lu: "SOLNET.SNAB".into(),
            maximum_packet_size,
        };
        let encode_name = |netid: &str, name: &str| {
            let mut result = encode_network_name_component(netid).unwrap();
            result.push(0x4b);
            result.extend_from_slice(&encode_network_name_component(name).unwrap());
            result
        };
        let plu = encode_name("QAALICE", "PING");
        let slu = encode_name("SOLNET", "SNAB");
        let mut ru = vec![0; 27];
        ru[..4].copy_from_slice(&[0x31, 0, 0x13, 7]);
        ru[14..16].copy_from_slice(&[6, 2]);
        ru.push(plu.len() as u8);
        ru.extend_from_slice(&plu);
        ru.extend_from_slice(&[1, 0, 0]);
        ru.push(slu.len() as u8);
        ru.extend_from_slice(&slu);
        let mut reduced = vec![0x80, 1, 0x6b, 0x80, 0];
        reduced.extend_from_slice(&ru);
        let bind = encode_whole_biu(
            (ASSIGNOR | 0x3456).to_be_bytes(),
            Flow::Expedited,
            &SessionUnit::from_reduced(&reduced).unwrap(),
        )
        .unwrap();
        (
            RtpOutboundEndpoint::new_user(bootstrap, 1, ORIGIN, config).unwrap(),
            bind,
        )
    }

    fn user_fixture() -> (RtpOutboundEndpoint, Vec<u8>) {
        user_fixture_with_limit(1461)
    }

    fn peer_reply(rseq: u32) -> Vec<u8> {
        encode_setup_reply(
            ORIGIN,
            PEER_ASSIGNED,
            ReplyPath {
                anr_label: &[0xa4, 0x80],
                priority: 3,
            },
            CallerStatus {
                sync: 0,
                echo: 0,
                rseq,
                outbound_bsn: 0,
            },
        )
        .unwrap()
    }

    #[test]
    fn user_setup_accepts_only_its_route_priority_and_nce() {
        let (mut endpoint, bind) = user_fixture();
        let setup = endpoint.prepare_setup(&bind).unwrap();
        assert_eq!(endpoint.priority(), 1);
        assert_eq!(&setup[..4], &[0xc2, 8, 0xa4, 1]);
        endpoint.confirm_setup_sent(&setup, 10_000).unwrap();
        let rseq = RtpPacket::parse(&setup)
            .unwrap()
            .next_byte_sequence_number();
        let make_reply = |priority| {
            encode_setup_reply(
                ORIGIN,
                PEER_ASSIGNED,
                ReplyPath {
                    anr_label: &[0xa4, 0x81],
                    priority,
                },
                CallerStatus {
                    sync: 0,
                    echo: 0,
                    rseq,
                    outbound_bsn: 0,
                },
            )
            .unwrap()
        };
        assert_eq!(
            endpoint.prepare_reply_status(&make_reply(3)),
            Err(EndpointError::WrongPeer)
        );
        let status = endpoint.prepare_reply_status(&make_reply(1)).unwrap();
        assert_eq!(&status[..4], &[0xc2, 8, 0xa4, 1]);
        endpoint.confirm_status_sent(&status).unwrap();
        assert_eq!(endpoint.phase(), OutboundPhase::Active);
    }

    #[test]
    fn user_connection_enforces_route_packet_cap_below_xid_cap() {
        let (mut endpoint, bind) = user_fixture_with_limit(512);
        let setup = endpoint.prepare_setup(&bind).unwrap();
        assert!(setup.len() <= 512);
        endpoint.confirm_setup_sent(&setup, 10_000).unwrap();
        let reply = encode_setup_reply(
            ORIGIN,
            PEER_ASSIGNED,
            ReplyPath {
                anr_label: &[0xa4, 0x81],
                priority: 1,
            },
            CallerStatus {
                sync: 0,
                echo: 0,
                rseq: RtpPacket::parse(&setup)
                    .unwrap()
                    .next_byte_sequence_number(),
                outbound_bsn: 0,
            },
        )
        .unwrap();
        let status = endpoint.prepare_reply_status(&reply).unwrap();
        endpoint.confirm_status_sent(&status).unwrap();
        // A message above the route's packet cap goes out in segments, each
        // within the cap: SOM first, EOM last, contiguous sequence numbers.
        let message = (0..1200u32).map(|i| i as u8).collect::<Vec<_>>();
        let mut now = 20_000;
        let first = endpoint.prepare_message(&message, now).unwrap();
        endpoint.confirm_message_sent(&first, now).unwrap();
        assert!(endpoint.has_unsent_segments());
        assert_eq!(
            endpoint.prepare_message(&[0; 32], now),
            Err(EndpointError::RateLimited)
        );
        let mut segments = vec![first];
        while endpoint.has_unsent_segments() {
            now += 1_000_000;
            let next = endpoint.prepare_continuation(now).unwrap().unwrap();
            endpoint.confirm_message_sent(&next, now).unwrap();
            segments.push(next);
        }
        assert!(segments.len() >= 3);
        let mut joined = Vec::new();
        let mut next_bsn = None;
        for (index, nlp) in segments.iter().enumerate() {
            assert!(nlp.len() <= 512);
            let packet = RtpPacket::parse(nlp).unwrap();
            assert_eq!(packet.start_of_message, index == 0);
            assert_eq!(packet.end_of_message, index == segments.len() - 1);
            if let Some(expected) = next_bsn {
                assert_eq!(packet.byte_sequence_number, expected);
            }
            next_bsn = Some(packet.next_byte_sequence_number());
            joined.extend_from_slice(packet.data);
        }
        assert_eq!(joined, message);
        assert_eq!(endpoint.prepare_continuation(now), Ok(None));
        now += 1_000_000;
        assert!(endpoint.prepare_message(&[0; 32], now).is_ok());
    }

    fn peer_data(data: &[u8]) -> Vec<u8> {
        let mut nlp = vec![0xc6, 0, 0xa4, 0x80, 0xff, 0];
        nlp.extend_from_slice(&(ORIGIN & !ASSIGNOR).to_be_bytes());
        nlp.extend_from_slice(&[0x30, 0, 0, 5]);
        nlp.extend_from_slice(&(data.len() as u32).to_be_bytes());
        nlp.extend_from_slice(&0u32.to_be_bytes());
        nlp.extend_from_slice(data);
        nlp
    }

    fn peer_data_with_cie(data: &[u8]) -> Vec<u8> {
        let mut nlp = vec![0xc6, 8, 0xa4, 0x80, 0xff, 0];
        nlp.extend_from_slice(&(ORIGIN & !ASSIGNOR).to_be_bytes());
        nlp.extend_from_slice(&[0x3c, 4, 0, 8]);
        nlp.extend_from_slice(&(data.len() as u32).to_be_bytes());
        nlp.extend_from_slice(&0u32.to_be_bytes());
        nlp.extend_from_slice(&[3, 0x10, 0, 0]);
        nlp.extend_from_slice(&PEER_ASSIGNED.to_be_bytes());
        nlp.extend_from_slice(data);
        nlp
    }

    fn replay_setup_segments(mut nlp: Vec<u8>, setup: &[u8]) -> Vec<u8> {
        let setup = RtpPacket::parse(setup).unwrap();
        let mut replay = Vec::new();
        for segment in setup.optional_segments().unwrap() {
            if !matches!(segment.key, 0x14 | 0x22) {
                continue;
            }
            replay.push(((segment.data.len() + 2) / 4) as u8);
            replay.push(segment.key);
            replay.extend_from_slice(segment.data);
        }
        let packet = RtpPacket::parse(&nlp).unwrap();
        let nhdr_len = packet.nhdr.len();
        let offset = packet.thdr.len();
        nlp.splice(nhdr_len + offset..nhdr_len + offset, replay.iter().copied());
        nlp[nhdr_len + 9] |= 4;
        nlp[nhdr_len + 10..nhdr_len + 12]
            .copy_from_slice(&((offset + replay.len()) as u16 / 4).to_be_bytes());
        nlp
    }

    #[test]
    fn established_switching_status_requires_exact_setup_replay_and_replies_once() {
        let (mut endpoint, bind) = fixture();
        let setup = endpoint.prepare_setup(&bind).unwrap();
        endpoint.confirm_setup_sent(&setup, 10_000).unwrap();
        let reply = peer_reply(endpoint.setup_next_bsn);
        let status = endpoint.prepare_reply_status(&reply).unwrap();
        endpoint.confirm_status_sent(&status).unwrap();

        let ack = encode_status_nlp(
            ORIGIN & !ASSIGNOR,
            &EndpointPath {
                peer_anr_label: vec![0xa4, 0x80],
                priority: 3,
            },
            0,
            1,
            0,
            &crate::hpr_rtp_receive::ReceiveStatus {
                rseq: endpoint.setup_next_bsn,
                spans: Vec::new(),
            },
            false,
        )
        .unwrap();
        let replay = replay_setup_segments(ack, &setup);
        let packet = RtpPacket::parse(&replay).unwrap();
        assert_eq!(
            packet
                .optional_segments()
                .unwrap()
                .iter()
                .filter(|s| s.key == 0x14)
                .count(),
            1
        );

        let mut altered = replay.clone();
        let switching = altered
            .windows(2)
            .position(|window| window == [14, 0x14])
            .unwrap();
        altered[switching + 4] ^= 1;
        assert_eq!(
            endpoint.receive(&altered),
            Err(EndpointError::UnsupportedSegment)
        );
        let mut altered_arb = replay.clone();
        let arb = altered_arb
            .windows(2)
            .position(|window| window == [5, 0x22])
            .unwrap();
        altered_arb[arb + 4] ^= 1;
        assert_eq!(
            endpoint.receive(&altered_arb),
            Err(EndpointError::UnsupportedSegment)
        );
        let duplicated = replay_setup_segments(replay.clone(), &setup);
        assert_eq!(
            endpoint.receive(&duplicated),
            Err(EndpointError::UnsupportedSegment)
        );

        assert!(endpoint.receive(&replay).unwrap().status_due);
        assert!(!endpoint.receive(&replay).unwrap().status_due);
    }

    #[test]
    fn setup_reply_status_and_early_bind_response_are_ordered() {
        let (mut endpoint, bind) = fixture();
        let setup = endpoint.prepare_setup(&bind).unwrap();
        assert_eq!(RtpPacket::parse(&setup).unwrap().tcid, ORIGIN);
        endpoint.confirm_setup_sent(&setup, 10_000).unwrap();
        assert_eq!(endpoint.phase(), OutboundPhase::AwaitReply);
        assert_eq!(endpoint.setup_retransmit_due(259_999).unwrap(), None);
        assert_eq!(
            endpoint.setup_retransmit_due(260_000).unwrap(),
            Some(setup.as_slice())
        );
        let early = peer_data(b"BIND-RSP");
        endpoint.buffer_before_reply(&early).unwrap();
        endpoint.buffer_before_reply(&early).unwrap();
        assert_eq!(endpoint.pre_status_nlps.len(), 1);
        let reply = peer_reply(endpoint.setup_next_bsn);
        let mut malformed = reply.clone();
        let cie_tcid_start = malformed.len() - 8;
        malformed[cie_tcid_start] &= !0x80;
        assert!(endpoint.prepare_reply_status(&malformed).is_err());
        assert_eq!(endpoint.phase(), OutboundPhase::AwaitReply);
        let status = endpoint.prepare_reply_status(&reply).unwrap();
        assert_eq!(endpoint.phase(), OutboundPhase::AwaitStatusSent);
        assert!(endpoint.take_pre_status_nlps().is_empty());
        endpoint.confirm_status_sent(&status).unwrap();
        assert_eq!(endpoint.phase(), OutboundPhase::Active);
        assert_eq!(
            endpoint.peer_assigned_tcid(),
            Some(PEER_ASSIGNED & !ASSIGNOR)
        );
        let queued = endpoint.take_pre_status_nlps();
        assert_eq!(queued, [early]);
        let received = endpoint.receive(&queued[0]).unwrap();
        assert_eq!(received.messages, [b"BIND-RSP".to_vec()]);
        assert_eq!(
            endpoint.receive(&queued[0]).unwrap().messages,
            Vec::<Vec<u8>>::new()
        );
        assert_eq!(
            endpoint.reply_to_duplicate_cie(&reply),
            Some(status.as_slice())
        );
    }

    #[test]
    fn rate_requests_and_bare_status_requests_are_answered() {
        // V5R4 on the router-originated CP-CP connection: data with an ARB
        // rate request, then, with no rate reply, SRI probes without data.
        // Unanswered, it ended both CP-CP sessions after about 2.5 minutes.
        let (mut endpoint, bind) = fixture();
        let setup = endpoint.prepare_setup(&bind).unwrap();
        endpoint.confirm_setup_sent(&setup, 10_000).unwrap();
        let status = endpoint
            .prepare_reply_status(&peer_reply(endpoint.setup_next_bsn))
            .unwrap();
        endpoint.confirm_status_sent(&status).unwrap();

        let mut data = vec![0xc6, 8, 0xa4, 0x80, 0xff, 0];
        data.extend_from_slice(&(ORIGIN & !ASSIGNOR).to_be_bytes());
        data.extend_from_slice(&[0x3c, 4, 0, 8, 0, 0, 0, 2, 0, 0, 0, 0]);
        data.extend_from_slice(&[3, 0x22, 0x80, 0, 0, 0, 0x14, 0x78, 0, 0, 0, 0]);
        data.extend_from_slice(b"CP");
        let received = endpoint.receive(&data).unwrap();
        assert!(received.status_due);
        let reply = endpoint.prepare_status().unwrap();
        let arb = RtpPacket::parse(&reply)
            .unwrap()
            .optional_segments()
            .unwrap()
            .into_iter()
            .find(|segment| segment.key == 0x22)
            .map(|segment| segment.data.to_vec());
        assert_eq!(arb.as_deref().map(|data| data[0]), Some(0x40));
        endpoint.confirm_status_sent(&reply).unwrap();

        let mut probe = vec![0xc6, 8, 0xa4, 0x80, 0xff, 0];
        probe.extend_from_slice(&(ORIGIN & !ASSIGNOR).to_be_bytes());
        probe.extend_from_slice(&[0x0c, 0, 0, 5, 0, 0, 0, 0, 0, 0, 0, 2]);
        assert!(endpoint.receive(&probe).unwrap().status_due);
        let reply = endpoint.prepare_status().unwrap();
        assert!(RtpPacket::parse(&reply)
            .unwrap()
            .optional_segments()
            .unwrap()
            .iter()
            .all(|segment| segment.key != 0x22));
    }

    fn peer_ack(endpoint: &RtpOutboundEndpoint, sync: u16, echo: u16, bsn: u32) -> Vec<u8> {
        encode_status_nlp(
            ORIGIN & !ASSIGNOR,
            &EndpointPath {
                peer_anr_label: vec![0xa4, 0x80],
                priority: 3,
            },
            sync,
            echo,
            bsn,
            &crate::hpr_rtp_receive::ReceiveStatus {
                rseq: endpoint.send.as_ref().unwrap().next_bsn(),
                spans: Vec::new(),
            },
            false,
        )
        .unwrap()
    }

    /// A peer message of Client Out-of-Band Bits alone at `bsn`.
    fn peer_client_bits(bits: u16, last_message: bool, bsn: u32) -> Vec<u8> {
        let mut nlp = vec![0xc6, 8, 0xa4, 0x80, 0xff, 0];
        nlp.extend_from_slice(&(ORIGIN & !ASSIGNOR).to_be_bytes());
        nlp.extend_from_slice(&[0x3c, if last_message { 0x84 } else { 4 }, 0, 6, 0, 0, 0, 0]);
        nlp.extend_from_slice(&bsn.to_be_bytes());
        nlp.extend_from_slice(&[1, 0x0f]);
        nlp.extend_from_slice(&bits.to_be_bytes());
        nlp
    }

    fn active_fixture() -> RtpOutboundEndpoint {
        let (mut endpoint, bind) = fixture();
        let setup = endpoint.prepare_setup(&bind).unwrap();
        endpoint.confirm_setup_sent(&setup, 10_000).unwrap();
        let status = endpoint
            .prepare_reply_status(&peer_reply(endpoint.setup_next_bsn))
            .unwrap();
        endpoint.confirm_status_sent(&status).unwrap();
        endpoint
    }

    #[test]
    fn orderly_deactivation_as_the_responsible_endpoint() {
        // SV40-1018 figure 8-9: the setup sender requests deactivation; the
        // partner replies OK with LMI; the requester acknowledges.
        let mut endpoint = active_fixture();
        let request = endpoint.prepare_client_bits(0x0001, false, 20_000).unwrap();
        let packet = RtpPacket::parse(&request).unwrap();
        assert!(packet.start_of_message && packet.end_of_message);
        assert!(packet.data.is_empty() && !packet.last_message());
        assert_eq!(packet.client_out_of_band_bits(), Some(0x0001));
        endpoint.confirm_message_sent(&request, 20_000).unwrap();
        assert!(!endpoint.all_sent_acknowledged());
        endpoint.receive(&peer_ack(&endpoint, 0, 1, 0)).unwrap();
        assert!(endpoint.all_sent_acknowledged());

        let reply = endpoint
            .receive(&peer_client_bits(0x8000, true, 0))
            .unwrap();
        assert_eq!(reply.client_bits, Some(0x8000));
        assert!(reply.last_message && reply.status_due && reply.messages.is_empty());
        // A retransmitted reply is a duplicate, not a second signal.
        let again = endpoint
            .receive(&peer_client_bits(0x8000, true, 0))
            .unwrap();
        assert_eq!((again.client_bits, again.last_message), (None, false));
    }

    #[test]
    fn forced_deactivation_is_a_last_message_without_client_bits() {
        // SV40-1018 figure 8-13: either side sends LM; the partner's
        // acknowledgement ends the connection.
        let mut endpoint = active_fixture();
        let forced = endpoint.prepare_forced_deactivation(20_000).unwrap();
        let packet = RtpPacket::parse(&forced).unwrap();
        assert!(packet.last_message() && packet.data.is_empty());
        assert_eq!(packet.client_out_of_band_bits(), None);
        endpoint.confirm_message_sent(&forced, 20_000).unwrap();
        assert!(!endpoint.last_message_acknowledged());
        assert_eq!(
            endpoint.prepare_forced_deactivation(30_000),
            Err(EndpointError::WrongPhase)
        );
        endpoint.receive(&peer_ack(&endpoint, 0, 1, 1)).unwrap();
        assert!(endpoint.last_message_acknowledged());
    }

    #[test]
    fn orderly_deactivation_as_the_partner() {
        // The peer requests; with no sessions we reply OK with LMI, and the
        // connection ends once the peer acknowledges that last message.
        let mut endpoint = active_fixture();
        let request = endpoint
            .receive(&peer_client_bits(0x0001, false, 0))
            .unwrap();
        assert_eq!(
            (request.client_bits, request.last_message),
            (Some(0x0001), false)
        );
        let reply = endpoint.prepare_client_bits(0x8000, true, 20_000).unwrap();
        let packet = RtpPacket::parse(&reply).unwrap();
        assert!(packet.last_message());
        assert_eq!(packet.client_out_of_band_bits(), Some(0x8000));
        endpoint.confirm_message_sent(&reply, 20_000).unwrap();
        assert!(!endpoint.last_message_acknowledged());
        assert_eq!(
            endpoint.prepare_message(b"LATE", 2_000_000),
            Err(EndpointError::WrongPhase)
        );
        endpoint.receive(&peer_ack(&endpoint, 0, 1, 1)).unwrap();
        assert!(endpoint.last_message_acknowledged());
    }

    #[test]
    fn outbound_data_is_retained_until_peer_acknowledges() {
        let (mut endpoint, bind) = fixture();
        let setup = endpoint.prepare_setup(&bind).unwrap();
        endpoint.confirm_setup_sent(&setup, 10_000).unwrap();
        let reply = peer_reply(endpoint.setup_next_bsn);
        let status = endpoint.prepare_reply_status(&reply).unwrap();
        endpoint.confirm_status_sent(&status).unwrap();
        let message = endpoint.prepare_message(b"CAPS", 20_000).unwrap();
        assert_eq!(
            RtpPacket::parse(&message).unwrap().tcid,
            PEER_ASSIGNED & !ASSIGNOR
        );
        endpoint.confirm_message_sent(&message, 20_000).unwrap();
        assert_eq!(endpoint.send.as_ref().unwrap().retained_packets(), 1);
        assert_eq!(
            endpoint.retransmit_due(270_000).unwrap(),
            Some(message.clone())
        );
        endpoint
            .confirm_retransmission_sent(&message, 270_000)
            .unwrap();
        let mut ack = encode_status_nlp(
            ORIGIN & !ASSIGNOR,
            &EndpointPath {
                peer_anr_label: vec![0xa4, 0x80],
                priority: 3,
            },
            0,
            1,
            0,
            &crate::hpr_rtp_receive::ReceiveStatus {
                rseq: endpoint.send.as_ref().unwrap().next_bsn(),
                spans: Vec::new(),
            },
            false,
        )
        .unwrap();
        ack[2] = 0xa4;
        let received = endpoint.receive(&ack).unwrap();
        assert!(received.messages.is_empty());
        assert_eq!(endpoint.send.as_ref().unwrap().retained_packets(), 0);
    }

    #[test]
    fn live_bind_response_with_repeated_cie_delivers_data_once() {
        let (mut endpoint, bind) = fixture();
        let setup = endpoint.prepare_setup(&bind).unwrap();
        endpoint.confirm_setup_sent(&setup, 10_000).unwrap();
        let reply = peer_reply(endpoint.setup_next_bsn);
        let status = endpoint.prepare_reply_status(&reply).unwrap();
        endpoint.confirm_status_sent(&status).unwrap();
        // V5R4's first +RSP(BIND) at 17:20:22 has both CIE X'10' and
        // FID5 data. It is a new BIU, not an empty duplicate setup reply.
        let first = peer_data_with_cie(b"BIND-RSP");
        assert_eq!(endpoint.reply_to_duplicate_cie(&first), None);
        assert_eq!(
            endpoint.receive(&first).unwrap().messages,
            [b"BIND-RSP".to_vec()]
        );
        assert!(endpoint.receive(&first).unwrap().messages.is_empty());
        assert_eq!(
            endpoint.reply_to_duplicate_cie(&reply),
            Some(status.as_slice())
        );
        let mut wrong = first.clone();
        let cie_tcid_start = wrong.len() - b"BIND-RSP".len() - 8;
        wrong[cie_tcid_start + 7] ^= 1;
        assert_eq!(
            endpoint.receive(&wrong),
            Err(EndpointError::UnsupportedSegment)
        );
    }
}
