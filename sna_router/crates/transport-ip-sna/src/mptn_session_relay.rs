//! Per-session MPTN relay between TCP62 associations and one native FID2
//! circuit.
//!
//! Every TCP62 association carries one LU 6.2 session. This relay places all
//! of them on a single native circuit, each with its own FID2 address, and
//! relays the BIND images end to end: SNASVCMG and named-mode BINDs are not
//! terminated or rewritten to another profile. Only hop-local fields change:
//! FID2 addresses and EFI, the native maximum RU size, and session pacing,
//! which TCP62 does not carry (TCP62 draft sections 2.1.1, 3.2 and 5.3).
//!
//! Address allocation follows the native 5494/IBM i trace: the guest is the
//! XID primary and assigns its BINDs ODAI=0, OAF=X'02' and the lowest free
//! DAF from X'01'. Concentrator-started sessions keep the addresses in their
//! BIND. The table key is the address as it appears in PIUs received from
//! the native peer, so (ODAI, DAF, OAF) is unique per live session even when
//! both sides use the same DAF/OAF numbers.
//!
//! This module is pure: it never touches sockets or the WebSocket circuit.
//! The runtime feeds it TCP62 and native input and drains its native output
//! under circuit credit.

use std::{
    collections::{BTreeMap, HashMap, VecDeque},
    io,
};

use router_core::{fid2_bind::classify_bind, fixed_pacing::FixedPacing};

use crate::{
    anynet::{TcpKind, TcpRecord, MAX_RECORD},
    mptn_connect::{Connect, Direction},
    mptn_gateway::{mptn_normal_to_native, native_normal_to_mptn, NativeSessionAddress},
    mptn_segments::Reassembler,
    mptn_session::connect_template_for_route,
};

/// Native maximum RU size code (12 x 2^7 = 1536 bytes) used by the guest's
/// own LLC BINDs. A TCP62 BIND image offering more is clamped to this value.
pub const NATIVE_MAX_RU_SIZE: u8 = 0xc7;
/// Largest SNA information unit one native circuit event may carry.
pub const NATIVE_MAX_PIU: usize = 1496;
/// Sense X'0801': resource not available. Used when the TCP62 leg for a
/// concentrator BIND cannot be opened or answers without a usable image.
pub const SENSE_RESOURCE_UNAVAILABLE: [u8; 4] = [0x08, 0x01, 0, 0];

const TH: usize = 6;
const RH: usize = 3;
const IPR_RH: [u8; 3] = [0x83, 0x01, 0x00];

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

/// FID2 (ODAI, DAF, OAF) of a PIU as received from the native peer.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct SessionKey {
    pub odai: bool,
    pub daf: u8,
    pub oaf: u8,
}

impl SessionKey {
    pub fn of_inbound(piu: &[u8]) -> Option<Self> {
        (piu.len() >= TH).then(|| Self {
            odai: piu[0] & 0x02 != 0,
            daf: piu[2],
            oaf: piu[3],
        })
    }

    /// The address the relay itself sends with on this session.
    pub fn outbound(self) -> NativeSessionAddress {
        NativeSessionAddress {
            daf: self.oaf,
            oaf: self.daf,
            odai: self.odai,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Origin {
    /// The TCP62 guest sent the BIND in an MPTN_Connect request.
    Guest,
    /// The concentrator sent the BIND on the native circuit.
    Concentrator,
}

/// Why the relay sent a native UNBIND and awaits its response.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum UnbindReason {
    TcpAbort,
    UdpAbort(u16),
    TcpClosed,
    /// The TCP62 association ended before the native BIND completed.
    Abandoned,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Phase {
    AwaitNativeBindResponse,
    AwaitTcpConnectResponse,
    Active,
    /// The TCP62 association ended while the native BIND was outstanding.
    AbandonedBeforeBindResponse,
    AwaitUnbindResponse(UnbindReason),
}

/// What the runtime must do after the native peer accepted one PIU.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Release {
    None,
    /// The TCP62 record that produced this PIU is fully on the circuit.
    TcpRecord,
    /// A TCP62 expedited record. Release its TCP credit now; acknowledge
    /// it with X'03' only after the circuit reports delivery.
    TcpExpedited,
    /// A UDP X'83' expedited request; acknowledge it after delivery.
    UdpExpedited(u16),
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NativeOut {
    pub association: Option<u64>,
    pub piu: Vec<u8>,
    pub release: Release,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum TcpOutput {
    /// Positive or negative MPTN_Connect response for a guest BIND.
    ConnectResponse { bytes: Vec<u8>, positive: bool },
    /// Normal or expedited data.
    Record(TcpRecord),
    /// The concentrator ended the session.
    Abort(TcpRecord),
}

#[derive(Debug, Eq, PartialEq)]
pub enum NativeEvent {
    /// A concentrator BIND needs a new outbound TCP62 association. Call
    /// `bind_outbound` with its identifier or `reject_outbound`.
    OpenOutbound { key: SessionKey, connect: Connect },
    /// Queue `output` on the association. Once queued, pass `after` to
    /// `after_tcp` so its native follow-up (IPR or UNBIND response) is sent.
    Tcp {
        association: u64,
        output: TcpOutput,
        after: Option<Vec<u8>>,
    },
    /// A native UNBIND sent by the relay completed.
    Unbound {
        association: u64,
        reason: UnbindReason,
    },
    /// Hop-local traffic such as a pacing response.
    Consumed,
    /// Traffic with no live session; the reason is for logging.
    Ignored(&'static str),
}

#[derive(Debug, Eq, PartialEq)]
pub enum TcpDisposition {
    /// Native output was queued; its `Release` frees the TCP record.
    Queued,
    /// Nothing to send natively; release the TCP record now.
    Complete,
}

/// Network-qualified BIND fields used for correlation.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct BindFields {
    pub plu: Vec<u8>,
    pub slu: Vec<u8>,
    /// EBCDIC mode name without trailing blanks, when present.
    pub mode: Option<Vec<u8>>,
    /// Complete X'60' FQPCID control vector, when present.
    pub fqpcid: Option<Vec<u8>>,
}

fn take_len<'a>(ru: &'a [u8], cursor: &mut usize) -> io::Result<&'a [u8]> {
    let len = *ru
        .get(*cursor)
        .ok_or_else(|| invalid("truncated BIND field"))? as usize;
    let field = ru
        .get(*cursor + 1..*cursor + 1 + len)
        .ok_or_else(|| invalid("truncated BIND field"))?;
    *cursor += 1 + len;
    Ok(field)
}

/// Parse a BIND request or positive response RU (IBM SNA Formats GA27-3136
/// BIND and its structured user data). Responses may omit trailing fields.
pub fn bind_fields(ru: &[u8]) -> io::Result<BindFields> {
    if ru.len() < 28 || ru[0] != 0x31 {
        return Err(invalid("BIND RU is truncated"));
    }
    if ru[26] != 0 {
        return Err(invalid("BIND cryptography options are unsupported"));
    }
    let mut cursor = 27;
    let plu = take_len(ru, &mut cursor)?.to_vec();
    let mut fields = BindFields {
        plu,
        ..BindFields::default()
    };
    if cursor >= ru.len() {
        return Ok(fields);
    }
    let user = take_len(ru, &mut cursor)?;
    if let Some((&0, mut rest)) = user.split_first() {
        while let Some((&len, tail)) = rest.split_first() {
            let len = len as usize;
            if len == 0 || len > tail.len() {
                return Err(invalid("malformed BIND user data subfield"));
            }
            if tail[0] == 2 {
                let name = &tail[1..len];
                let end = name.iter().rposition(|b| *b != 0x40).map_or(0, |i| i + 1);
                fields.mode = Some(name[..end].to_vec());
            }
            rest = &tail[len..];
        }
    }
    if cursor < ru.len() {
        take_len(ru, &mut cursor)?; // user request correlation
    }
    if cursor < ru.len() {
        fields.slu = take_len(ru, &mut cursor)?.to_vec();
    }
    while cursor + 2 <= ru.len() {
        let len = ru[cursor + 1] as usize;
        let end = cursor + 2 + len;
        let vector = ru
            .get(cursor..end)
            .ok_or_else(|| invalid("truncated BIND control vector"))?;
        if vector[0] == 0x60 {
            fields.fqpcid = Some(vector.to_vec());
        }
        cursor = end;
    }
    Ok(fields)
}

fn ru_size(code: u8) -> u64 {
    if code & 0x80 == 0 {
        // Bit 0 clear: no maximum is specified.
        return u64::MAX;
    }
    u64::from(code >> 4) << (code & 0x0f)
}

/// Native BIND for a guest MPTN_Connect request. The connection data is
/// relayed unchanged except for the maximum RU sizes in RU bytes 10 and 11,
/// which are clamped to the native limit only when larger.
pub fn native_bind_from_connect(
    connect: &Connect,
    address: NativeSessionAddress,
) -> io::Result<Vec<u8>> {
    let data = connect.connection_data();
    if connect.direction != Direction::Request
        || data.len() < 2 + RH + 28
        || data[2] & 0xe0 != 0x60
        || data[5] != 0x31
    {
        return Err(invalid("TCP62 Connect lacks a BIND request image"));
    }
    let mut piu = Vec::with_capacity(4 + data.len());
    piu.extend_from_slice(&[
        0x2d | (u8::from(address.odai) << 1),
        0,
        address.daf,
        address.oaf,
    ]);
    piu.extend_from_slice(data);
    piu[TH + 1] &= !0x01; // pacing is hop-local
    for offset in [TH + RH + 10, TH + RH + 11] {
        if ru_size(piu[offset]) > ru_size(NATIVE_MAX_RU_SIZE) {
            piu[offset] = NATIVE_MAX_RU_SIZE;
        }
    }
    if piu.len() > NATIVE_MAX_PIU {
        return Err(invalid("BIND exceeds the native information unit"));
    }
    classify_bind(&piu)
        .map_err(|_| invalid("TCP62 BIND image is not a supported LU 6.2 BIND"))?
        .ok_or_else(|| invalid("TCP62 Connect lacks a BIND request image"))?;
    Ok(piu)
}

fn negative_image(snf: [u8; 2], sense: [u8; 4]) -> Vec<u8> {
    let mut image = vec![snf[0], snf[1], 0xef, 0x90, 0];
    image.extend_from_slice(&sense);
    image.push(0x31);
    image
}

fn is_negative(rh: &[u8]) -> bool {
    rh[1] & 0x10 != 0 || rh[0] & 0x04 != 0
}

fn correlate(request_ru: &[u8], response_ru: &[u8]) -> io::Result<()> {
    let request = bind_fields(request_ru)?;
    let response = bind_fields(response_ru)?;
    if response.fqpcid.is_some() && response.fqpcid != request.fqpcid {
        return Err(invalid("BIND response FQPCID differs from the request"));
    }
    if response.mode.is_some() && response.mode != request.mode {
        return Err(invalid("BIND response mode differs from the request"));
    }
    Ok(())
}

/// MPTN_Connect response for a guest BIND from the native BIND response.
/// Positive: the native response image becomes option X'0A' after FQPCID
/// and mode correlation. Negative: sense data in the reduced format that
/// `mptn_session` parses. Returns the response and whether it is positive.
pub fn connect_response_from_native(
    request: &Connect,
    native_bind: &[u8],
    piu: &[u8],
) -> io::Result<(Connect, bool)> {
    if piu.len() < TH + RH || native_bind.len() < TH + RH + 28 {
        return Err(invalid("native BIND response is truncated"));
    }
    let rh = &piu[TH..TH + RH];
    let snf = [piu[4], piu[5]];
    let positive = !is_negative(rh);
    let mut response = request.clone();
    let data = if positive {
        let ru = &piu[TH + RH..];
        if rh[0] & 0xe0 != 0xe0 || ru.first() != Some(&0x31) {
            return Err(invalid("native session response is not a BIND response"));
        }
        correlate(&native_bind[TH + RH..], ru)?;
        let mut data = piu[4..].to_vec();
        data[3] &= !0x01;
        response.direction = Direction::PositiveResponse;
        response.processing = 0x8a;
        for option in &mut response.options {
            if matches!(option.kind, 0x18 | 0x1a) {
                option.value = vec![0];
            }
        }
        data
    } else {
        let ru = &piu[TH + RH..];
        let sense = if rh[0] & 0x04 != 0 && ru.len() >= 4 {
            [ru[0], ru[1], ru[2], ru[3]]
        } else {
            SENSE_RESOURCE_UNAVAILABLE
        };
        response.direction = Direction::NegativeResponse;
        response.processing = 0xca;
        negative_image(snf, sense)
    };
    response
        .options
        .iter_mut()
        .find(|option| option.kind == 0x0a)
        .ok_or_else(|| invalid("TCP62 Connect lacks a BIND option"))?
        .value = data;
    let response = Connect::decode(&response.encode()?)?;
    if !request.matches_response(&response) {
        return Err(invalid("TCP62 Connect response identity changed"));
    }
    Ok((response, positive))
}

/// Outbound MPTN_Connect request for a concentrator BIND, built on the
/// observed V5R4 option profile. The BIND image is relayed with PI cleared.
pub fn connect_from_native_bind(piu: &[u8], correlator: [u8; 8]) -> io::Result<Connect> {
    let info = classify_bind(piu)
        .map_err(|_| invalid("native BIND is not a supported LU 6.2 BIND"))?
        .ok_or_else(|| invalid("native PIU is not a BIND request"))?;
    let mut connect = connect_template_for_route(&info.plu, &info.slu, correlator)?;
    let mut data = piu[4..].to_vec();
    data[3] &= !0x01;
    if data.len() + 64 > MAX_RECORD {
        return Err(invalid("native BIND exceeds the TCP62 record"));
    }
    connect
        .options
        .iter_mut()
        .find(|option| option.kind == 0x0a)
        .expect("template carries connection data")
        .value = data;
    connect.encode()?;
    Ok(connect)
}

/// Native BIND response for a concentrator BIND from the guest's
/// MPTN_Connect response.
pub fn native_rsp_from_connect(native_bind: &[u8], response: &Connect) -> io::Result<Vec<u8>> {
    if native_bind.len() < TH + RH + 28 {
        return Err(invalid("native BIND is truncated"));
    }
    let th = [native_bind[0] | 0x01, 0, native_bind[3], native_bind[2]];
    let data = response.connection_data();
    let usable = data.len() >= 2 + RH && data[2] & 0xe0 == 0xe0;
    let mut piu = th.to_vec();
    match response.direction {
        Direction::PositiveResponse => {
            if !usable || is_negative(&data[2..5]) || data.get(5) != Some(&0x31) {
                return Err(invalid("TCP62 Connect response lacks a BIND response"));
            }
            correlate(&native_bind[TH + RH..], &data[5..])?;
            piu.extend_from_slice(data);
            piu[TH + 1] &= !0x01;
        }
        Direction::NegativeResponse if usable && is_negative(&data[2..5]) => {
            piu.extend_from_slice(data)
        }
        Direction::NegativeResponse => piu.extend_from_slice(&negative_image(
            [native_bind[4], native_bind[5]],
            SENSE_RESOURCE_UNAVAILABLE,
        )),
        Direction::Request => return Err(invalid("TCP62 Connect response is a request")),
    }
    if piu.len() > NATIVE_MAX_PIU {
        return Err(invalid("BIND response exceeds the native information unit"));
    }
    Ok(piu)
}

/// Native negative BIND response, for a concentrator BIND the relay
/// cannot carry to the guest.
pub fn native_bind_rejection(native_bind: &[u8], sense: [u8; 4]) -> Vec<u8> {
    let mut piu = vec![native_bind[0] | 0x01, 0, native_bind[3], native_bind[2]];
    piu.extend_from_slice(&negative_image([native_bind[4], native_bind[5]], sense));
    piu
}

/// Native send window for the relay's side of a session, from the
/// negotiated BIND response RU: primary send (byte 12) when the relay is
/// the primary, secondary send (byte 8) otherwise. Zero means unpaced.
pub fn send_window(response_ru: &[u8], relay_is_primary: bool) -> u8 {
    let offset = if relay_is_primary { 12 } else { 8 };
    response_ru.get(offset).map_or(0, |byte| byte & 0x3f)
}

fn ipr(address: NativeSessionAddress) -> Vec<u8> {
    let mut piu = vec![
        0x2c | (u8::from(address.odai) << 1),
        0,
        address.daf,
        address.oaf,
        0,
        0,
    ];
    piu.extend_from_slice(&IPR_RH);
    piu
}

fn unbind_response(address: NativeSessionAddress, snf: [u8; 2]) -> Vec<u8> {
    vec![
        0x2d | (u8::from(address.odai) << 1),
        0,
        address.daf,
        address.oaf,
        snf[0],
        snf[1],
        0xeb,
        0x80,
        0,
        0x32,
    ]
}

fn unbind(address: NativeSessionAddress, image: Option<&[u8]>) -> Vec<u8> {
    let mut piu = vec![
        0x2d | (u8::from(address.odai) << 1),
        0,
        address.daf,
        address.oaf,
    ];
    match image {
        Some(image) if image.len() > 2 + RH && image[2] & 0xe0 == 0x60 && image[5] == 0x32 => {
            piu.extend_from_slice(image);
            piu[TH + 1] &= !0x01;
        }
        // Type X'01': normal end of session.
        _ => piu.extend_from_slice(&[0, 0, 0x6b, 0x80, 0, 0x32, 0x01]),
    }
    piu
}

/// Split one native PIU into FID2 segments within the circuit unit size.
/// Only the first segment carries the RH; all segments keep the SNF.
fn segment(piu: Vec<u8>) -> Vec<Vec<u8>> {
    if piu.len() <= NATIVE_MAX_PIU {
        return vec![piu];
    }
    let th = &piu[..TH];
    let body = &piu[TH..];
    let chunks: Vec<&[u8]> = body.chunks(NATIVE_MAX_PIU - TH).collect();
    let last = chunks.len() - 1;
    chunks
        .into_iter()
        .enumerate()
        .map(|(index, chunk)| {
            let mpf = match index {
                0 => 0x08,
                i if i == last => 0x04,
                _ => 0x00,
            };
            let mut unit = th.to_vec();
            unit[0] = (unit[0] & !0x0c) | mpf;
            unit.extend_from_slice(chunk);
            unit
        })
        .collect()
}

struct Queued {
    piu: Vec<u8>,
    release: Release,
    /// First segment of a normal-flow request: subject to session pacing.
    paced: bool,
}

struct Session {
    association: Option<u64>,
    origin: Origin,
    key: SessionKey,
    request: Connect,
    native_bind: Vec<u8>,
    phase: Phase,
    pacing: Option<FixedPacing>,
    tcp_segments: Reassembler,
    native_partial: Option<Vec<u8>>,
    queue: VecDeque<Queued>,
}

impl Session {
    fn address(&self) -> NativeSessionAddress {
        self.key.outbound()
    }
}

struct PendingOutbound {
    native_bind: Vec<u8>,
    connect: Connect,
}

/// All live relay sessions of one native circuit.
#[derive(Default)]
pub struct SessionTable {
    sessions: HashMap<SessionKey, Session>,
    by_association: BTreeMap<u64, SessionKey>,
    pending_outbound: HashMap<SessionKey, PendingOutbound>,
    control: VecDeque<NativeOut>,
    cursor: Option<SessionKey>,
}

impl SessionTable {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn len(&self) -> usize {
        self.sessions.len()
    }

    pub fn is_empty(&self) -> bool {
        self.sessions.is_empty()
    }

    pub fn phase(&self, association: u64) -> Option<Phase> {
        self.session_for(association).map(|session| session.phase)
    }

    pub fn key_for(&self, association: u64) -> Option<SessionKey> {
        self.by_association.get(&association).copied()
    }

    pub fn association_for(&self, key: SessionKey) -> Option<u64> {
        self.sessions
            .get(&key)
            .and_then(|session| session.association)
    }

    pub fn origin(&self, association: u64) -> Option<Origin> {
        self.session_for(association).map(|session| session.origin)
    }

    pub fn associations(&self) -> Vec<u64> {
        self.by_association.keys().copied().collect()
    }

    fn session_for(&self, association: u64) -> Option<&Session> {
        self.by_association
            .get(&association)
            .and_then(|key| self.sessions.get(key))
    }

    fn session_mut(&mut self, association: u64) -> io::Result<&mut Session> {
        let key = self
            .by_association
            .get(&association)
            .ok_or_else(|| invalid("no relay session for TCP62 association"))?;
        Ok(self.sessions.get_mut(key).expect("indexed session exists"))
    }

    fn remove(&mut self, key: SessionKey) -> Option<Session> {
        let session = self.sessions.remove(&key)?;
        if let Some(association) = session.association {
            self.by_association.remove(&association);
        }
        Some(session)
    }

    /// Lowest free DAF from X'01' for a guest BIND (ODAI=0, OAF=X'02').
    pub fn allocate_guest_address(&self) -> io::Result<NativeSessionAddress> {
        (1..=0xffu8)
            .find(|daf| {
                let key = SessionKey {
                    odai: false,
                    daf: 2,
                    oaf: *daf,
                };
                !self.sessions.contains_key(&key) && !self.pending_outbound.contains_key(&key)
            })
            .map(|daf| NativeSessionAddress {
                daf,
                oaf: 2,
                odai: false,
            })
            .ok_or_else(|| invalid("native session addresses exhausted"))
    }

    /// Admit a guest MPTN_Connect: allocate an address and queue its BIND.
    pub fn open_guest(&mut self, association: u64, connect: &Connect) -> io::Result<SessionKey> {
        if self.by_association.contains_key(&association) {
            return Err(invalid("TCP62 association already has a relay session"));
        }
        let address = self.allocate_guest_address()?;
        let native_bind = native_bind_from_connect(connect, address)?;
        let key = SessionKey {
            odai: address.odai,
            daf: address.oaf,
            oaf: address.daf,
        };
        self.control.push_back(NativeOut {
            association: Some(association),
            piu: native_bind.clone(),
            release: Release::None,
        });
        self.sessions.insert(
            key,
            Session {
                association: Some(association),
                origin: Origin::Guest,
                key,
                request: connect.clone(),
                native_bind,
                phase: Phase::AwaitNativeBindResponse,
                pacing: None,
                tcp_segments: Reassembler::default(),
                native_partial: None,
                queue: VecDeque::new(),
            },
        );
        self.by_association.insert(association, key);
        Ok(key)
    }

    /// The outbound association for a concentrator BIND is open and its
    /// Connect request queued.
    pub fn bind_outbound(&mut self, key: SessionKey, association: u64) -> io::Result<()> {
        let pending = self
            .pending_outbound
            .remove(&key)
            .ok_or_else(|| invalid("no pending concentrator BIND"))?;
        if self.by_association.contains_key(&association) {
            return Err(invalid("TCP62 association already has a relay session"));
        }
        self.sessions.insert(
            key,
            Session {
                association: Some(association),
                origin: Origin::Concentrator,
                key,
                request: pending.connect,
                native_bind: pending.native_bind,
                phase: Phase::AwaitTcpConnectResponse,
                pacing: None,
                tcp_segments: Reassembler::default(),
                native_partial: None,
                queue: VecDeque::new(),
            },
        );
        self.by_association.insert(association, key);
        Ok(())
    }

    /// The outbound TCP62 association could not be opened.
    pub fn reject_outbound(&mut self, key: SessionKey) -> io::Result<()> {
        let pending = self
            .pending_outbound
            .remove(&key)
            .ok_or_else(|| invalid("no pending concentrator BIND"))?;
        self.control.push_back(NativeOut {
            association: None,
            piu: native_bind_rejection(&pending.native_bind, SENSE_RESOURCE_UNAVAILABLE),
            release: Release::None,
        });
        Ok(())
    }

    /// The guest answered a concentrator BIND. Returns whether the session
    /// is now active.
    pub fn tcp_connect_response(
        &mut self,
        association: u64,
        response: &Connect,
    ) -> io::Result<bool> {
        let session = self.session_mut(association)?;
        if session.phase != Phase::AwaitTcpConnectResponse
            || !session.request.matches_response(response)
        {
            return Err(invalid("unexpected TCP62 Connect response"));
        }
        let piu = native_rsp_from_connect(&session.native_bind, response)?;
        let positive = response.direction == Direction::PositiveResponse;
        let key = session.key;
        if positive {
            let window = send_window(&piu[TH + RH..], false);
            session.pacing = pacing(window)?;
            session.phase = Phase::Active;
        }
        self.control.push_back(NativeOut {
            association: Some(association),
            piu,
            release: Release::None,
        });
        if !positive {
            self.remove(key);
        }
        Ok(positive)
    }

    /// One TCP62 user record from an active association.
    pub fn tcp_record(
        &mut self,
        association: u64,
        record: &TcpRecord,
    ) -> io::Result<TcpDisposition> {
        let session = self.session_mut(association)?;
        match record.kind {
            TcpKind::ExpeditedAck => return Ok(TcpDisposition::Complete),
            TcpKind::Connect | TcpKind::Abort => {
                return Err(invalid("TCP62 session control record in data path"))
            }
            _ => {}
        }
        if session.phase != Phase::Active {
            // Data that races a native UNBIND is discarded with the session.
            return Ok(TcpDisposition::Complete);
        }
        let address = session.address();
        if record.kind == TcpKind::Expedited {
            let mut normal = record.clone();
            normal.kind = TcpKind::Normal;
            normal.bytes[4] = 0;
            let mut piu = mptn_normal_to_native(&normal, address)?;
            piu[0] |= 0x01;
            self.control.push_back(NativeOut {
                association: Some(association),
                piu,
                release: Release::TcpExpedited,
            });
            return Ok(TcpDisposition::Queued);
        }
        let Some(complete) = session.tcp_segments.push(record)? else {
            return Ok(TcpDisposition::Complete);
        };
        let piu = mptn_normal_to_native(&complete, address)?;
        let request = piu[TH] & 0x80 == 0;
        let segments = segment(piu);
        let last = segments.len() - 1;
        for (index, piu) in segments.into_iter().enumerate() {
            session.queue.push_back(Queued {
                piu,
                release: if index == last {
                    Release::TcpRecord
                } else {
                    Release::None
                },
                paced: index == 0 && request && session.pacing.is_some(),
            });
        }
        Ok(TcpDisposition::Queued)
    }

    /// Reduced SNF/RH/RU image from a UDP X'83' expedited request.
    pub fn udp_expedited(
        &mut self,
        association: u64,
        sequence: u16,
        reduced: &[u8],
    ) -> io::Result<()> {
        let session = self.session_mut(association)?;
        if session.phase != Phase::Active {
            return Err(invalid("UDP expedited data without an active session"));
        }
        let len = 5 + reduced.len();
        let mut bytes = Vec::with_capacity(len);
        bytes.extend_from_slice(&(len as u32).to_be_bytes());
        bytes.push(0);
        bytes.extend_from_slice(reduced);
        let mut piu = mptn_normal_to_native(&TcpRecord::decode(bytes)?, session.address())?;
        piu[0] |= 0x01;
        self.control.push_back(NativeOut {
            association: Some(association),
            piu,
            release: Release::UdpExpedited(sequence),
        });
        Ok(())
    }

    /// TCP62 Abort (record) or UDP X'83' Abort (reduced image): relay the
    /// UNBIND it carries, or a normal-end UNBIND, after earlier data.
    pub fn tcp_abort(
        &mut self,
        association: u64,
        image: Option<&[u8]>,
        reason: UnbindReason,
    ) -> io::Result<()> {
        let Some(&key) = self.by_association.get(&association) else {
            return Ok(());
        };
        let session = self.sessions.get_mut(&key).expect("indexed session exists");
        match session.phase {
            Phase::Active => {
                let piu = unbind(session.address(), image);
                session.queue.push_back(Queued {
                    piu,
                    release: Release::None,
                    paced: false,
                });
                session.phase = Phase::AwaitUnbindResponse(reason);
            }
            Phase::AwaitNativeBindResponse => {
                session.phase = Phase::AbandonedBeforeBindResponse;
                session.association = None;
                self.by_association.remove(&association);
            }
            Phase::AwaitTcpConnectResponse => {
                let piu = native_bind_rejection(&session.native_bind, SENSE_RESOURCE_UNAVAILABLE);
                self.remove(key);
                self.control.push_back(NativeOut {
                    association: None,
                    piu,
                    release: Release::None,
                });
            }
            Phase::AbandonedBeforeBindResponse | Phase::AwaitUnbindResponse(_) => {}
        }
        Ok(())
    }

    /// The TCP62 association closed without an Abort.
    pub fn tcp_closed(&mut self, association: u64) -> io::Result<()> {
        let Some(&key) = self.by_association.get(&association) else {
            return Ok(());
        };
        let phase = self.sessions[&key].phase;
        if let Phase::AwaitUnbindResponse(_) = phase {
            let session = self.sessions.get_mut(&key).expect("indexed session exists");
            session.association = None;
            session.phase = Phase::AwaitUnbindResponse(UnbindReason::Abandoned);
            self.by_association.remove(&association);
            return Ok(());
        }
        self.tcp_abort(association, None, UnbindReason::TcpClosed)?;
        if let Some(session) = self.sessions.get_mut(&key) {
            if session.association.is_some() {
                session.association = None;
                session.phase = Phase::AwaitUnbindResponse(UnbindReason::Abandoned);
                self.by_association.remove(&association);
            }
        }
        Ok(())
    }

    /// The native circuit is gone: every session ends without UNBIND.
    /// Returns the associations the runtime must abort.
    pub fn abort_all(&mut self) -> Vec<u64> {
        let associations = self.associations();
        self.sessions.clear();
        self.by_association.clear();
        self.pending_outbound.clear();
        self.control.clear();
        self.cursor = None;
        associations
    }

    /// Native follow-up after the TCP62 output of a `NativeEvent::Tcp` was
    /// queued: an IPR for inbound PI or the response to a native UNBIND.
    pub fn after_tcp(&mut self, association: u64, after: Option<Vec<u8>>) {
        if let Some(piu) = after {
            self.control.push_back(NativeOut {
                association: Some(association),
                piu,
                release: Release::None,
            });
        }
    }

    /// Next native PIU allowed by session pacing. Control traffic (BINDs,
    /// responses, IPRs and expedited flow) precedes paced data; sessions
    /// are served round-robin. Call only when the circuit can take a PIU.
    pub fn next_native(&mut self) -> Option<NativeOut> {
        if let Some(out) = self.control.pop_front() {
            return Some(out);
        }
        let mut keys: Vec<SessionKey> = self
            .sessions
            .iter()
            .filter(|(_, session)| !session.queue.is_empty())
            .map(|(key, _)| *key)
            .collect();
        keys.sort();
        let start = self
            .cursor
            .and_then(|cursor| keys.iter().position(|key| *key > cursor))
            .unwrap_or(0);
        for index in 0..keys.len() {
            let key = keys[(start + index) % keys.len()];
            let session = self.sessions.get_mut(&key).expect("listed session exists");
            let front = session.queue.front().expect("listed queue is not empty");
            if front.paced {
                let pacing = session.pacing.as_mut().expect("paced session has pacing");
                let mut trial = pacing.clone();
                let Ok(pi) = trial.send_request() else {
                    continue;
                };
                *pacing = trial;
                let mut queued = session.queue.pop_front().unwrap();
                if pi {
                    queued.piu[TH + 1] |= 0x01;
                }
                self.cursor = Some(key);
                return Some(NativeOut {
                    association: session.association,
                    piu: queued.piu,
                    release: queued.release,
                });
            }
            let queued = session.queue.pop_front().unwrap();
            self.cursor = Some(key);
            return Some(NativeOut {
                association: session.association,
                piu: queued.piu,
                release: queued.release,
            });
        }
        None
    }

    /// One PIU received from the native circuit. `correlator` supplies a
    /// fresh TCP62 correlator if the PIU opens a concentrator session.
    pub fn native_input(
        &mut self,
        piu: &[u8],
        correlator: impl FnOnce() -> io::Result<[u8; 8]>,
    ) -> io::Result<NativeEvent> {
        if piu.len() < TH || piu[0] >> 4 != 2 || piu[1] != 0 {
            return Ok(NativeEvent::Ignored("not a FID2 PIU"));
        }
        let key = SessionKey::of_inbound(piu).expect("length checked");
        let whole;
        let piu = if piu[0] & 0x0c == 0x0c {
            piu
        } else {
            let Some(session) = self.sessions.get_mut(&key) else {
                return Ok(NativeEvent::Ignored("segment without a session"));
            };
            match piu[0] & 0x0c {
                0x08 => {
                    let mut first = piu.to_vec();
                    first[0] |= 0x0c;
                    session.native_partial = Some(first);
                    return Ok(NativeEvent::Consumed);
                }
                mpf => {
                    let Some(partial) = session.native_partial.as_mut() else {
                        return Ok(NativeEvent::Ignored("segment without a first segment"));
                    };
                    partial.extend_from_slice(&piu[TH..]);
                    if partial.len() > MAX_RECORD {
                        return Err(invalid("native segmented RU exceeds bound"));
                    }
                    if mpf != 0x04 {
                        return Ok(NativeEvent::Consumed);
                    }
                    whole = session.native_partial.take().unwrap();
                    &whole[..]
                }
            }
        };
        if piu.len() < TH + RH {
            return Ok(NativeEvent::Ignored("PIU lacks an RH"));
        }
        let rh = [piu[TH], piu[TH + 1], piu[TH + 2]];
        let ru = &piu[TH + RH..];
        let response = rh[0] & 0x80 != 0;
        let category = rh[0] & 0x60;
        if !response && category == 0x60 && ru.first() == Some(&0x31) {
            return self.native_bind_request(key, piu, correlator);
        }
        let Some(session) = self.sessions.get_mut(&key) else {
            return Ok(NativeEvent::Ignored("no relay session for native address"));
        };
        let address = session.address();
        if category == 0x60 {
            return Ok(self.native_session_control(key, piu, response));
        }
        if category == 0x20 {
            return Ok(NativeEvent::Ignored("network control on a relay session"));
        }
        let mut piu = piu.to_vec();
        if response && rh[1] & 0x01 != 0 && category == 0 {
            if let Some(pacing) = session.pacing.as_mut() {
                // A duplicate or early grant is harmless on this hop.
                let _ = pacing.receive_pacing_response();
            }
            if rh == IPR_RH {
                return Ok(NativeEvent::Consumed);
            }
            piu[TH + 1] &= !0x01;
        }
        if session.phase != Phase::Active {
            return Ok(NativeEvent::Ignored("data without an active session"));
        }
        let association = session
            .association
            .ok_or_else(|| invalid("active relay session lacks an association"))?;
        if piu[0] & 0x01 != 0 {
            let mut normal = piu;
            normal[0] &= !0x01;
            let converted = native_normal_to_mptn(&normal)?;
            let mut bytes = converted.bytes;
            bytes[4] = 0x01;
            return Ok(NativeEvent::Tcp {
                association,
                output: TcpOutput::Record(TcpRecord::decode(bytes)?),
                after: None,
            });
        }
        let converted = native_normal_to_mptn(&piu)?;
        Ok(NativeEvent::Tcp {
            association,
            output: TcpOutput::Record(TcpRecord::decode(converted.bytes)?),
            after: converted.native_pacing_requested.then(|| ipr(address)),
        })
    }

    fn native_bind_request(
        &mut self,
        key: SessionKey,
        piu: &[u8],
        correlator: impl FnOnce() -> io::Result<[u8; 8]>,
    ) -> io::Result<NativeEvent> {
        if self.sessions.contains_key(&key) || self.pending_outbound.contains_key(&key) {
            return Ok(NativeEvent::Ignored("BIND for a live native address"));
        }
        let connect = match connect_from_native_bind(piu, correlator()?) {
            Ok(connect) => connect,
            Err(error) => {
                tracing::warn!(%error, "rejecting native BIND the relay cannot carry");
                self.control.push_back(NativeOut {
                    association: None,
                    piu: native_bind_rejection(piu, SENSE_RESOURCE_UNAVAILABLE),
                    release: Release::None,
                });
                return Ok(NativeEvent::Consumed);
            }
        };
        self.pending_outbound.insert(
            key,
            PendingOutbound {
                native_bind: piu.to_vec(),
                connect: connect.clone(),
            },
        );
        Ok(NativeEvent::OpenOutbound { key, connect })
    }

    fn native_session_control(
        &mut self,
        key: SessionKey,
        piu: &[u8],
        response: bool,
    ) -> NativeEvent {
        let session = self.sessions.get_mut(&key).expect("caller found session");
        let address = session.address();
        let ru = &piu[TH + RH..];
        if !response {
            if ru.first() != Some(&0x32) {
                return NativeEvent::Ignored("unsupported session control request");
            }
            let snf = [piu[4], piu[5]];
            let Some(association) = session.association else {
                // Already abandoned by TCP62: answer and forget the session.
                self.remove(key);
                self.control.push_back(NativeOut {
                    association: None,
                    piu: unbind_response(address, snf),
                    release: Release::None,
                });
                return NativeEvent::Consumed;
            };
            let mut bytes = Vec::with_capacity(piu.len() + 1);
            bytes.extend_from_slice(&((piu.len() + 1) as u32).to_be_bytes());
            bytes.push(0x10);
            bytes.extend_from_slice(&piu[4..]);
            bytes[5 + 3] &= !0x01;
            self.remove(key);
            return match TcpRecord::decode(bytes) {
                Ok(record) => NativeEvent::Tcp {
                    association,
                    output: TcpOutput::Abort(record),
                    after: Some(unbind_response(address, snf)),
                },
                Err(_) => NativeEvent::Ignored("native UNBIND exceeds a TCP62 record"),
            };
        }
        let phase = session.phase;
        match phase {
            Phase::AwaitNativeBindResponse => {
                let association = session.association.expect("pending guest session");
                match connect_response_from_native(&session.request, &session.native_bind, piu) {
                    Ok((connect, positive)) => {
                        if positive {
                            session.pacing = pacing(send_window(ru, true)).unwrap_or(None);
                            session.phase = Phase::Active;
                        } else {
                            self.remove(key);
                        }
                        match connect.encode() {
                            Ok(bytes) => NativeEvent::Tcp {
                                association,
                                output: TcpOutput::ConnectResponse { bytes, positive },
                                after: None,
                            },
                            Err(_) => {
                                NativeEvent::Ignored("TCP62 Connect response encoding failed")
                            }
                        }
                    }
                    Err(error) => {
                        tracing::warn!(%error, "native BIND response does not correlate");
                        NativeEvent::Ignored("uncorrelated native BIND response")
                    }
                }
            }
            Phase::AbandonedBeforeBindResponse => {
                // BIND response after TCP62 left: end the native session.
                if is_negative(&piu[TH..TH + RH]) {
                    self.remove(key);
                    return NativeEvent::Consumed;
                }
                session.queue.push_back(Queued {
                    piu: unbind(address, None),
                    release: Release::None,
                    paced: false,
                });
                session.phase = Phase::AwaitUnbindResponse(UnbindReason::Abandoned);
                NativeEvent::Consumed
            }
            Phase::AwaitUnbindResponse(reason) => {
                let association = session.association;
                self.remove(key);
                match association {
                    Some(association) => NativeEvent::Unbound {
                        association,
                        reason,
                    },
                    None => NativeEvent::Consumed,
                }
            }
            _ => NativeEvent::Ignored("unexpected session control response"),
        }
    }
}

fn pacing(window: u8) -> io::Result<Option<FixedPacing>> {
    if window == 0 {
        return Ok(None);
    }
    // The receive side is not enforced on this hop; it only grants IPRs.
    FixedPacing::new(window, 63)
        .map(Some)
        .map_err(|_| invalid("invalid native pacing window"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mptn_connect::{Address, OptionalField, TransportRequirements};

    fn hex(value: &str) -> Vec<u8> {
        value
            .as_bytes()
            .chunks_exact(2)
            .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
            .collect()
    }

    fn piu(th: &str, rh: &str, ru: &str) -> Vec<u8> {
        hex(&format!("{th}{rh}{ru}"))
    }

    // Native side of the working V5R4 5494 LLC flow, captured by the QA
    // concentrator on 2026-11-30 (qa-no-nmvt.log). "Guest" PIUs were sent
    // by SOLNET.PRTGUEST; "QA" PIUs by the concentrator printer probe.
    const LIVE_GUEST_MGMT_BIND_RU: &str = "31001307b0b05133078786868707060200000000000000944340000fe2d6d3d5c5e34be2f1f0f5f4f5f0f431000902e2d5c1e2e5c3d4c709030147adc3084580001004e2d6d3d5c5e34be2f1f0f5f4f5f0f40a1300b047adc308458000000ae2d5e4e2d5e44be2e5c36018d35b3e4ae184ba930fe2d6d3d5c5e34bd7d9e3c7e4c5e2e32c0a04087bc3d6d5d5c5c3e3";
    const LIVE_QA_MGMT_BIND_RSP_RU: &str = "31001307b0b0513307018686810706020000000000000000234000001a000902e2d5c1e2e5c3d4c70203020b05e2d5e4e2d5e44be2e5c300006018d35b3e4ae184ba930fe2d6d3d5c5e34bd7d9e3c7e4c5e2e3";
    const LIVE_GUEST_CNOS_RU: &str =
        "0c0502ff0003d000000206f10018121002000000000039003800010007d8d9d4e3e6e2c3";
    const LIVE_QA_CNOS_REPLY_RU: &str = "001812100a000000000039003800010007d8d9d4e3e6e2c3";
    const LIVE_GUEST_MGMT_UNBIND_RU: &str =
        "3201000000006018d35b3e4ae184ba930fe2d6d3d5c5e34bd7d9e3c7e4c5e2e3";
    const LIVE_QA_CONTROLLER_BIND: &str = "2f00010200006b800031001307b0b0d0b3000086868000060200000000000000002300000ae2d5e4e2d5e44be2e5c316000802d8d9d4e3e6e2c30b04e2d5e4e2d5e44be2e5c3000fe2d6d3d5c5e34be2f1f0f5f4f5f0f46013cc45d1d17eb3a1b80ae2d5e4e2d5e44be2e5c3";
    const LIVE_GUEST_CONTROLLER_RSP: &str = "2f0002010000eb800031001307b0b050b300078686870006020000000000000090234000001b000802d8d9d4e3e6e2c31005e2d6d3d5c5e34be2f1f0f5f4f5f0f400006013cc45d1d17eb3a1b80ae2d5e4e2d5e44be2e5c3";
    const LIVE_QA_CONTROLLER_ATTACH: &str =
        "2e00010200010b9120110502ff0803d000000430f0f6f6000000001212f5000e12e203200100380404d40730";
    const LIVE_GUEST_CONTROLLER_DATA: &str = "2e0002010002019020000cd8243d786b80000d0101";
    const LIVE_GUEST_CONTROLLER_SIGNAL: &str = "2f00020180004b8000c900010001";
    const LIVE_QA_CONTROLLER_SIGNAL_RSP: &str = "2f0001028000cb8000";
    const LIVE_GUEST_DEVICE_BIND_RU: &str = "31001307b0b051330787c7c78707060200000000000000944340000fe2d6d3d5c5e34be2f1f0f5f4f5f0f430000802d8d9d4e3e6e2c309030147ade7370d00001004e2d6d3d5c5e34be2f1f0f5f4f5f0f40a1300b047ade7370d0000000ae2d5e4e2d5e44be2e5c36018d35b3e4ae184ba940fe2d6d3d5c5e34bd7d9e3c7e4c5e2e32c0a01087bc3d6d5d5c5c3e3";
    const LIVE_QA_DEVICE_BIND_RSP: &str = "2d0002010000eb800031001307b0b051330701c7c78107060200000000000000902340000019000802d8d9d4e3e6e2c30203020b05e2d5e4e2d5e44be2e5c300006018d35b3e4ae184ba940fe2d6d3d5c5e34bd7d9e3c7e4c5e2e3";
    const LIVE_GUEST_DEVICE_ATTACH: &str =
        "2c00010200010b9120110502ff0803d000000430f0f6f3000000000d12f5000912e20000000001";
    const LIVE_QA_DEVICE_GRANT: &str = "2c0002010000830100";
    const LIVE_QA_DEVICE_DATA: &str = "2c00020100020391200011d8243d41eb80000d01010084000000";
    const LIVE_GUEST_DEVICE_SIGNAL: &str = "2d00010280004b8000c900010001";
    const LIVE_QA_DEVICE_SIGNAL_RSP: &str = "2d0002018000cb8000";

    fn live(value: &str) -> Vec<u8> {
        hex(&value.replace(' ', ""))
    }

    fn name(value: &str) -> Vec<u8> {
        value
            .bytes()
            .map(|byte| match byte {
                b'A'..=b'I' => 0xc1 + (byte - b'A'),
                b'J'..=b'R' => 0xd1 + (byte - b'J'),
                b'S'..=b'Z' => 0xe2 + (byte - b'S'),
                b'0'..=b'9' => 0xf0 + (byte - b'0'),
                b'.' => 0x4b,
                _ => panic!("bad test name"),
            })
            .collect()
    }

    /// Guest MPTN_Connect carrying a reduced BIND image (SNF, RH, RU). The
    /// guest's TCP62 image of these BINDs is uncaptured; this uses the
    /// native image with the V5R4 TCP62 option profile.
    fn guest_connect(ru: &str, correlator: u8) -> Connect {
        Connect {
            direction: Direction::Request,
            processing: 0x0a,
            ttl: 42,
            destination: Address {
                node: name("SNUSNU.SVC"),
            },
            source: Address {
                node: name("SOLNET.S1054504"),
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

    fn tcp(kind: u8, reduced: &[u8]) -> TcpRecord {
        let mut bytes = ((reduced.len() + 5) as u32).to_be_bytes().to_vec();
        bytes.push(kind);
        bytes.extend_from_slice(reduced);
        TcpRecord::decode(bytes).unwrap()
    }

    fn drain(table: &mut SessionTable) -> Vec<NativeOut> {
        std::iter::from_fn(|| table.next_native()).collect()
    }

    fn deliver(table: &mut SessionTable, piu: &[u8]) -> (u64, TcpOutput) {
        match table.native_input(piu, || Ok([0x55; 8])).unwrap() {
            NativeEvent::Tcp {
                association,
                output,
                after,
            } => {
                table.after_tcp(association, after);
                (association, output)
            }
            other => panic!("expected TCP output, got {other:?}"),
        }
    }

    #[test]
    fn parses_live_bind_fields() {
        let fields = bind_fields(&hex(LIVE_GUEST_DEVICE_BIND_RU)).unwrap();
        assert_eq!(fields.plu, name("SOLNET.S1054504"));
        assert_eq!(fields.slu, name("SNUSNU.SVC"));
        assert_eq!(fields.mode.as_deref(), Some(&name("QRMTWSC")[..]));
        assert_eq!(fields.fqpcid.as_ref().unwrap()[..2], [0x60, 0x18]);
        let response = bind_fields(&live(LIVE_QA_DEVICE_BIND_RSP)[9..]).unwrap();
        assert!(response.plu.is_empty() && response.slu.is_empty());
        assert_eq!(response.fqpcid, fields.fqpcid);
        assert_eq!(response.mode, fields.mode);
        let management = bind_fields(&hex(LIVE_GUEST_MGMT_BIND_RU)).unwrap();
        assert_eq!(management.mode.as_deref(), Some(&name("SNASVCMG")[..]));
    }

    #[test]
    fn guest_bind_is_relayed_unchanged_except_address_and_ru_clamp() {
        let mut table = SessionTable::new();
        let key = table
            .open_guest(7, &guest_connect(LIVE_GUEST_DEVICE_BIND_RU, 1))
            .unwrap();
        assert_eq!(
            key,
            SessionKey {
                odai: false,
                daf: 2,
                oaf: 1
            }
        );
        let out = drain(&mut table);
        assert_eq!(out.len(), 1);
        assert_eq!(
            out[0].piu,
            piu("2d0001020000", "6b8000", LIVE_GUEST_DEVICE_BIND_RU)
        );

        // A TCP62 image offering 32 KiB RUs is clamped to the native C7.
        let mut wide = hex(LIVE_GUEST_DEVICE_BIND_RU);
        wide[10] = 0x8c;
        wide[11] = 0x85; // 8 x 32 = 256 bytes: smaller, kept.
        let connect = guest_connect(
            &wide.iter().map(|b| format!("{b:02x}")).collect::<String>(),
            2,
        );
        let native = native_bind_from_connect(
            &connect,
            NativeSessionAddress {
                daf: 1,
                oaf: 2,
                odai: false,
            },
        )
        .unwrap();
        assert_eq!(native[9 + 10..9 + 12], [0xc7, 0x85]);
    }

    #[test]
    fn guest_sessions_take_lowest_free_daf() {
        let mut table = SessionTable::new();
        assert_eq!(
            table
                .open_guest(1, &guest_connect(LIVE_GUEST_MGMT_BIND_RU, 1))
                .unwrap()
                .oaf,
            1
        );
        assert_eq!(
            table
                .open_guest(2, &guest_connect(LIVE_GUEST_DEVICE_BIND_RU, 2))
                .unwrap()
                .oaf,
            2
        );
        assert!(table
            .open_guest(2, &guest_connect(LIVE_GUEST_DEVICE_BIND_RU, 3))
            .is_err());
        drain(&mut table);
        // Management ends: UNBIND relayed, +RSP frees DAF 01.
        table
            .tcp_abort(
                1,
                Some(&live(&format!("00006b8000{LIVE_GUEST_MGMT_UNBIND_RU}"))),
                UnbindReason::TcpAbort,
            )
            .unwrap();
        // Still awaiting the native BIND response, so the session is abandoned.
        assert_eq!(table.phase(1), None);
        let event = table
            .native_input(
                &piu("2d0002010000", "eb8000", LIVE_QA_MGMT_BIND_RSP_RU),
                || Ok([0; 8]),
            )
            .unwrap();
        assert_eq!(event, NativeEvent::Consumed);
        assert_eq!(drain(&mut table)[0].piu, hex("2d00010200006b80003201"));
        assert_eq!(
            table
                .native_input(&hex("2d0002010000eb800032"), || Ok([0; 8]))
                .unwrap(),
            NativeEvent::Consumed
        );
        assert_eq!(
            table
                .open_guest(3, &guest_connect(LIVE_GUEST_DEVICE_BIND_RU, 4))
                .unwrap()
                .oaf,
            1
        );
    }

    #[test]
    fn live_management_session_relays_cnos_with_hop_pacing() {
        let mut table = SessionTable::new();
        let request = guest_connect(LIVE_GUEST_MGMT_BIND_RU, 9);
        table.open_guest(4, &request).unwrap();
        assert_eq!(
            drain(&mut table)[0].piu,
            piu("2d0001020000", "6b8000", LIVE_GUEST_MGMT_BIND_RU)
        );
        let (association, output) = deliver(
            &mut table,
            &piu("2d0002010000", "eb8000", LIVE_QA_MGMT_BIND_RSP_RU),
        );
        assert_eq!(association, 4);
        let TcpOutput::ConnectResponse { bytes, positive } = output else {
            panic!("expected Connect response");
        };
        assert!(positive);
        let response = Connect::decode(&bytes).unwrap();
        assert!(request.matches_response(&response));
        assert_eq!(response.processing, 0x8a);
        assert_eq!(
            response.connection_data(),
            hex(&format!("0000eb8000{LIVE_QA_MGMT_BIND_RSP_RU}"))
        );
        // Primary send window 1 (X'81'): every guest request carries PI.
        assert_eq!(
            table
                .tcp_record(
                    4,
                    &tcp(
                        0,
                        &hex(&format!("0001 0b9020{LIVE_GUEST_CNOS_RU}").replace(' ', ""))
                    )
                )
                .unwrap(),
            TcpDisposition::Queued
        );
        let out = drain(&mut table);
        assert_eq!(
            out[0].piu,
            piu("2c0001020001", "0b9120", LIVE_GUEST_CNOS_RU)
        );
        assert_eq!(out[0].release, Release::TcpRecord);
        table.tcp_record(4, &tcp(0, &hex("00024b900070"))).unwrap();
        assert!(table.next_native().is_none(), "window closed until IPR");
        // QA grants on the expedited flow; the IPR is not forwarded.
        assert_eq!(
            table
                .native_input(&hex("2d0002010000830100"), || Ok([0; 8]))
                .unwrap(),
            NativeEvent::Consumed
        );
        // QA CNOS reply with PI: PI cleared toward TCP62, IPR after queueing.
        let (_, output) = deliver(
            &mut table,
            &piu("2c0002010001", "039101", LIVE_QA_CNOS_REPLY_RU),
        );
        assert_eq!(
            output,
            TcpOutput::Record(tcp(0, &hex(&format!("0001039001{LIVE_QA_CNOS_REPLY_RU}"))))
        );
        let out = drain(&mut table);
        assert_eq!(out[0].piu, hex("2c0001020000830100"));
        assert_eq!(out[1].piu, hex("2c00010200024b910070"));
    }

    #[test]
    fn controller_and_device_at_same_daf_oaf_route_by_odai() {
        let mut table = SessionTable::new();
        // Controller: concentrator BIND at ODAI=1, DAF 01, OAF 02.
        let event = table
            .native_input(&live(LIVE_QA_CONTROLLER_BIND), || Ok([0x31; 8]))
            .unwrap();
        let NativeEvent::OpenOutbound { key, connect } = event else {
            panic!("expected outbound open");
        };
        assert_eq!(
            key,
            SessionKey {
                odai: true,
                daf: 1,
                oaf: 2
            }
        );
        assert_eq!(connect.source.node, name("SNUSNU.SVC"));
        assert_eq!(connect.destination.node, name("SOLNET.S1054504"));
        assert_eq!(
            connect.connection_data(),
            &live(LIVE_QA_CONTROLLER_BIND)[4..]
        );
        table.bind_outbound(key, 10).unwrap();
        let mut response = connect.clone();
        response.direction = Direction::PositiveResponse;
        response.processing = 0x8a;
        response.options[1].value = live(LIVE_GUEST_CONTROLLER_RSP)[4..].to_vec();
        assert!(table.tcp_connect_response(10, &response).unwrap());
        assert_eq!(drain(&mut table)[0].piu, live(LIVE_GUEST_CONTROLLER_RSP));

        // Device: guest BIND allocated ODAI=0, DAF 01, OAF 02.
        table
            .open_guest(20, &guest_connect(LIVE_GUEST_DEVICE_BIND_RU, 7))
            .unwrap();
        assert_eq!(drain(&mut table)[0].piu[..4], [0x2d, 0, 1, 2]);
        let (association, _) = deliver(&mut table, &live(LIVE_QA_DEVICE_BIND_RSP));
        assert_eq!(association, 20);

        // Concentrator traffic reaches the right association by ODAI.
        let (association, output) = deliver(&mut table, &live(LIVE_QA_CONTROLLER_ATTACH));
        assert_eq!(association, 10);
        assert_eq!(
            output,
            TcpOutput::Record(tcp(
                0,
                &live(LIVE_QA_CONTROLLER_ATTACH)[4..]
                    .iter()
                    .enumerate()
                    .map(|(i, b)| if i == 3 { b & !1 } else { *b })
                    .collect::<Vec<_>>()
            ))
        );
        assert_eq!(drain(&mut table)[0].piu, hex("2e0002010000830100"));
        let (association, _) = deliver(&mut table, &live(LIVE_QA_DEVICE_DATA));
        assert_eq!(association, 20);
        assert_eq!(drain(&mut table)[0].piu, hex("2c0001020000830100"));

        // Guest traffic goes out with each session's own address. The
        // controller is unpaced (guest secondary send window 0).
        table
            .tcp_record(10, &tcp(0, &live(LIVE_GUEST_CONTROLLER_DATA)[4..]))
            .unwrap();
        table
            .tcp_record(
                20,
                &tcp(
                    0,
                    &live(LIVE_GUEST_DEVICE_ATTACH)[4..]
                        .iter()
                        .enumerate()
                        .map(|(i, b)| if i == 3 { b & !1 } else { *b })
                        .collect::<Vec<_>>(),
                ),
            )
            .unwrap();
        let out = drain(&mut table);
        assert_eq!(out.len(), 2);
        assert!(out
            .iter()
            .any(|o| o.piu == live(LIVE_GUEST_CONTROLLER_DATA)));
        assert!(out.iter().any(|o| o.piu == live(LIVE_GUEST_DEVICE_ATTACH)));
        assert_eq!(table.association_for(key), Some(10));
        assert_eq!(
            table.association_for(SessionKey {
                odai: false,
                daf: 2,
                oaf: 1
            }),
            Some(20)
        );
        // Device window 1: next device request waits for the QA grant.
        table
            .tcp_record(20, &tcp(0, &hex("0002039020000cd8243d416b80000d0101")))
            .unwrap();
        assert!(table.next_native().is_none());
        assert_eq!(
            table
                .native_input(&live(LIVE_QA_DEVICE_GRANT), || Ok([0; 8]))
                .unwrap(),
            NativeEvent::Consumed
        );
        assert_eq!(
            table.next_native().unwrap().piu,
            hex("2c0001020002039120000cd8243d416b80000d0101")
        );
    }

    #[test]
    fn signal_relays_as_tcp62_expedited_in_both_directions() {
        let mut table = SessionTable::new();
        table
            .open_guest(3, &guest_connect(LIVE_GUEST_DEVICE_BIND_RU, 1))
            .unwrap();
        drain(&mut table);
        deliver(&mut table, &live(LIVE_QA_DEVICE_BIND_RSP));
        // Guest TCP62 expedited SIGNAL becomes native EFI SIGNAL C9000100 01.
        let signal = tcp(1, &live(LIVE_GUEST_DEVICE_SIGNAL)[4..]);
        assert_eq!(
            table.tcp_record(3, &signal).unwrap(),
            TcpDisposition::Queued
        );
        let out = drain(&mut table);
        assert_eq!(out[0].piu, live(LIVE_GUEST_DEVICE_SIGNAL));
        assert_eq!(out[0].release, Release::TcpExpedited);
        // Its EFI +RSP returns as a TCP62 expedited record.
        let (_, output) = deliver(&mut table, &live(LIVE_QA_DEVICE_SIGNAL_RSP));
        assert_eq!(
            output,
            TcpOutput::Record(tcp(1, &live(LIVE_QA_DEVICE_SIGNAL_RSP)[4..]))
        );
        // The guest's X'03' for it needs no native output.
        assert_eq!(
            table
                .tcp_record(3, &TcpRecord::decode(vec![0, 0, 0, 5, 3]).unwrap())
                .unwrap(),
            TcpDisposition::Complete
        );
        // Same on a concentrator-started session at ODAI=1.
        let NativeEvent::OpenOutbound { key, connect } = table
            .native_input(&live(LIVE_QA_CONTROLLER_BIND), || Ok([1; 8]))
            .unwrap()
        else {
            panic!()
        };
        table.bind_outbound(key, 4).unwrap();
        let mut response = connect;
        response.direction = Direction::PositiveResponse;
        response.processing = 0x8a;
        response.options[1].value = live(LIVE_GUEST_CONTROLLER_RSP)[4..].to_vec();
        table.tcp_connect_response(4, &response).unwrap();
        drain(&mut table);
        table
            .tcp_record(4, &tcp(1, &live(LIVE_GUEST_CONTROLLER_SIGNAL)[4..]))
            .unwrap();
        assert_eq!(drain(&mut table)[0].piu, live(LIVE_GUEST_CONTROLLER_SIGNAL));
        let (association, output) = deliver(&mut table, &live(LIVE_QA_CONTROLLER_SIGNAL_RSP));
        assert_eq!(association, 4);
        assert_eq!(
            output,
            TcpOutput::Record(tcp(1, &live(LIVE_QA_CONTROLLER_SIGNAL_RSP)[4..]))
        );
        // UDP X'83' expedited is relayed the same way.
        table
            .udp_expedited(3, 9, &live(LIVE_GUEST_DEVICE_SIGNAL)[4..])
            .unwrap();
        let out = drain(&mut table);
        assert_eq!(out[0].piu, live(LIVE_GUEST_DEVICE_SIGNAL));
        assert_eq!(out[0].release, Release::UdpExpedited(9));
    }

    #[test]
    fn unbind_and_tcp62_abort_map_both_ways() {
        let mut table = SessionTable::new();
        table
            .open_guest(1, &guest_connect(LIVE_GUEST_MGMT_BIND_RU, 1))
            .unwrap();
        drain(&mut table);
        deliver(
            &mut table,
            &piu("2d0002010000", "eb8000", LIVE_QA_MGMT_BIND_RSP_RU),
        );
        // Guest Abort carrying the UNBIND image: relayed as native UNBIND.
        let image = live(&format!("00006b8000{LIVE_GUEST_MGMT_UNBIND_RU}"));
        table
            .tcp_abort(1, Some(&image), UnbindReason::TcpAbort)
            .unwrap();
        let out = drain(&mut table);
        assert_eq!(
            out[0].piu,
            piu("2d0001020000", "6b8000", LIVE_GUEST_MGMT_UNBIND_RU)
        );
        assert_eq!(
            table
                .native_input(&hex("2d0002010000eb800032"), || Ok([0; 8]))
                .unwrap(),
            NativeEvent::Unbound {
                association: 1,
                reason: UnbindReason::TcpAbort
            }
        );
        assert!(table.is_empty());

        // Concentrator UNBIND (captured for its SNASVCMG session): TCP62
        // Abort with the image, then a native +RSP(UNBIND).
        let NativeEvent::OpenOutbound { key, connect } = table
            .native_input(&live(LIVE_QA_CONTROLLER_BIND), || Ok([2; 8]))
            .unwrap()
        else {
            panic!()
        };
        table.bind_outbound(key, 2).unwrap();
        let mut response = connect;
        response.direction = Direction::PositiveResponse;
        response.processing = 0x8a;
        response.options[1].value = live(LIVE_GUEST_CONTROLLER_RSP)[4..].to_vec();
        table.tcp_connect_response(2, &response).unwrap();
        drain(&mut table);
        let unbind = hex("2f00010200006b8000320100000060131f5ceb9c1a3f94480ae2d5e4e2d5e44be2e5c3");
        let (association, output) = deliver(&mut table, &unbind);
        assert_eq!(association, 2);
        assert_eq!(output, TcpOutput::Abort(tcp(0x10, &unbind[4..])));
        assert_eq!(drain(&mut table)[0].piu, hex("2f0002010000eb800032"));
        assert!(table.is_empty());

        // TCP drop: cleanup UNBIND, then the session is forgotten.
        table
            .open_guest(5, &guest_connect(LIVE_GUEST_DEVICE_BIND_RU, 3))
            .unwrap();
        drain(&mut table);
        deliver(&mut table, &live(LIVE_QA_DEVICE_BIND_RSP));
        table.tcp_closed(5).unwrap();
        assert_eq!(drain(&mut table)[0].piu, hex("2d00010200006b80003201"));
        assert_eq!(table.phase(5), None);
        assert_eq!(
            table
                .native_input(&hex("2d0002010000eb800032"), || Ok([0; 8]))
                .unwrap(),
            NativeEvent::Consumed
        );
        assert!(table.is_empty());
    }

    #[test]
    fn negative_responses_map_to_sense_and_free_the_session() {
        let mut table = SessionTable::new();
        let request = guest_connect(LIVE_GUEST_DEVICE_BIND_RU, 1);
        table.open_guest(1, &request).unwrap();
        drain(&mut table);
        let (_, output) = deliver(&mut table, &hex("2d0002010000ef900008050000"));
        let TcpOutput::ConnectResponse { bytes, positive } = output else {
            panic!()
        };
        assert!(!positive);
        let response = Connect::decode(&bytes).unwrap();
        assert_eq!(response.direction, Direction::NegativeResponse);
        assert_eq!(response.connection_data(), hex("0000ef90000805000031"));
        assert!(table.is_empty());

        // Guest rejects a concentrator BIND.
        let NativeEvent::OpenOutbound { key, connect } = table
            .native_input(&live(LIVE_QA_CONTROLLER_BIND), || Ok([2; 8]))
            .unwrap()
        else {
            panic!()
        };
        table.bind_outbound(key, 2).unwrap();
        let mut negative = connect;
        negative.direction = Direction::NegativeResponse;
        negative.processing = 0xca;
        negative.options[1].value = hex("0000ef90000805000031");
        assert!(!table.tcp_connect_response(2, &negative).unwrap());
        assert_eq!(
            drain(&mut table)[0].piu,
            hex("2f0002010000ef90000805000031")
        );
        // An unopenable outbound leg is rejected with sense 0801.
        let NativeEvent::OpenOutbound { key, .. } = table
            .native_input(&live(LIVE_QA_CONTROLLER_BIND), || Ok([3; 8]))
            .unwrap()
        else {
            panic!()
        };
        table.reject_outbound(key).unwrap();
        assert_eq!(
            drain(&mut table)[0].piu,
            hex("2f0002010000ef90000801000031")
        );
        assert!(table.is_empty());
    }

    #[test]
    fn large_tcp62_records_are_segmented_natively_and_reassembled_back() {
        let mut table = SessionTable::new();
        table
            .open_guest(1, &guest_connect(LIVE_GUEST_DEVICE_BIND_RU, 1))
            .unwrap();
        drain(&mut table);
        deliver(&mut table, &live(LIVE_QA_DEVICE_BIND_RSP));
        let mut reduced = hex("0003038020");
        reduced.extend(vec![0x40; 1536]);
        table.tcp_record(1, &tcp(0, &reduced)).unwrap();
        let out = drain(&mut table);
        assert_eq!(out.len(), 2);
        assert_eq!(out[0].piu[0], 0x28);
        assert_eq!(out[0].piu[7], 0x81, "first segment carries PI");
        assert_eq!(out[0].piu.len(), NATIVE_MAX_PIU);
        assert_eq!(out[1].piu[0], 0x24);
        assert_eq!(out[0].release, Release::None);
        assert_eq!(out[1].release, Release::TcpRecord);
        // Native segments from the concentrator become one TCP62 record.
        let first: Vec<u8> = [hex("280002010003039120"), vec![0x40; 1000]].concat();
        let last: Vec<u8> = [hex("240002010003"), vec![0x40; 600]].concat();
        assert_eq!(
            table.native_input(&first, || Ok([0; 8])).unwrap(),
            NativeEvent::Consumed
        );
        let (_, output) = deliver(&mut table, &last);
        let TcpOutput::Record(record) = output else {
            panic!()
        };
        assert_eq!(record.bytes.len(), 5 + 5 + 1600);
        assert_eq!(drain(&mut table)[0].piu, hex("2c0001020000830100"));
    }

    #[test]
    fn circuit_loss_aborts_every_association() {
        let mut table = SessionTable::new();
        table
            .open_guest(1, &guest_connect(LIVE_GUEST_DEVICE_BIND_RU, 1))
            .unwrap();
        table
            .open_guest(2, &guest_connect(LIVE_GUEST_MGMT_BIND_RU, 2))
            .unwrap();
        let mut aborted = table.abort_all();
        aborted.sort();
        assert_eq!(aborted, [1, 2]);
        assert!(table.is_empty() && table.next_native().is_none());
    }
}
