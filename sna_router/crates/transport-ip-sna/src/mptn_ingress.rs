//! Pure admission of an inbound V5R4 TCP62 Connect before any gateway reply.
//!
//! The configured LU pair, not the source IP or a shared NETID, selects the
//! intended SNA route. This state only recognizes captured complete BINDs;
//! it never sends a positive response or forwards application records.

use std::io;

use router_core::{
    bind_profile::{
        bind_rh1_matches, bind_tail, control_vectors, fixed_bind_matches,
        session_instance_copy_matches, user_data_matches,
    },
    fid2_bind::{classify_bind, BindClass},
};

use crate::{
    anynet::{TcpKind, TcpRecord},
    mptn_bind_negotiation::fqpcid_at,
    mptn_compensations::{required_from_connect, CompensationSet},
    mptn_connect::{Connect, Direction},
    mptn_reverse_management::{classify_reverse_management_connect_discover_cp, fqpcid_peer_cp},
};

const USER_FIXED: [u8; 27] = [
    0x31, 0, 0x13, 7, 0xb0, 0xb0, 0x51, 0x33, 3, 0x83, 0x8c, 0x8c, 0x83, 3, 6, 2, 0, 0, 0, 0, 0, 0,
    0, 0x94, 0x43, 0, 0,
];

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum IngressKind {
    Management,
    User { mode: String },
}

/// Route key extracted from a Connect before selecting an ingress policy.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ConnectRoute {
    pub source_lu: String,
    pub destination_lu: String,
}

/// Validate an inbound Connect and its BIND names without a configured LU
/// pair. The caller selects a route from this key, then uses `IngressSession`
/// to apply the selected route's full admission policy.
pub fn inspect_connect(bytes: &[u8]) -> io::Result<ConnectRoute> {
    let record = TcpRecord::decode(bytes.to_vec())?;
    if record.kind != TcpKind::Connect {
        return Err(invalid("inbound TCP62 session must begin with Connect"));
    }
    let connect = Connect::decode(bytes)?;
    if connect.direction != Direction::Request {
        return Err(invalid("inbound TCP62 Connect must be a request"));
    }
    let source_lu = connect.source.qualified_lu()?;
    let destination_lu = connect.destination.qualified_lu()?;
    if source_lu == destination_lu {
        return Err(invalid("ingress source and destination LU must differ"));
    }
    let mut piu = vec![0x2d, 0, 1, 2];
    piu.extend_from_slice(connect.connection_data());
    let bind = classify_bind(&piu)
        .map_err(|_| invalid("inbound TCP62 BIND is invalid"))?
        .ok_or_else(|| invalid("inbound Connect lacks a BIND request"))?;
    if bind.plu != source_lu || bind.slu != destination_lu {
        return Err(invalid("inbound BIND LU names disagree with Connect"));
    }
    Ok(ConnectRoute {
        source_lu,
        destination_lu,
    })
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct IngressOffer {
    connect: Connect,
    kind: IngressKind,
    fqpcid: Vec<u8>,
    peer_cp: String,
}

impl IngressOffer {
    pub fn connect(&self) -> &Connect {
        &self.connect
    }
    pub fn kind(&self) -> &IngressKind {
        &self.kind
    }
    pub fn fqpcid(&self) -> &[u8] {
        &self.fqpcid
    }
    pub fn peer_cp(&self) -> &str {
        &self.peer_cp
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Phase {
    AwaitConnect,
    PendingConverter,
    Closed,
}

pub struct IngressPolicy {
    /// The remote V5 PLU; may belong to a different NETID than this router.
    pub source_lu: String,
    /// The local or routed destination SLU.
    pub destination_lu: String,
    /// A configured application mode, or an explicitly allowed blank mode.
    pub user_mode: Option<String>,
    pub allow_blank_user_mode: bool,
    /// Actual handlers, never merely the peer's advertised code list.
    pub available_compensations: CompensationSet,
    /// A management FQPCID already active on another leg must not be reused.
    pub forbidden_fqpcid: Option<Vec<u8>>,
}

pub struct IngressSession {
    policy: IngressPolicy,
    expected_peer_cp: Option<String>,
    source: Vec<u8>,
    destination: Vec<u8>,
    phase: Phase,
    offer: Option<IngressOffer>,
}

fn invalid(reason: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, reason)
}

fn name(value: &str) -> io::Result<Vec<u8>> {
    let (netid, lu) = value
        .split_once('.')
        .ok_or_else(|| invalid("LU must be NETID.LU"))?;
    if netid.is_empty() || lu.is_empty() || netid.len() > 8 || lu.len() > 8 || lu.contains('.') {
        return Err(invalid("invalid network-qualified LU"));
    }
    value
        .bytes()
        .map(|byte| {
            Ok(match byte {
                b'A'..=b'I' => 0xc1 + (byte - b'A'),
                b'J'..=b'R' => 0xd1 + (byte - b'J'),
                b'S'..=b'Z' => 0xe2 + (byte - b'S'),
                b'0'..=b'9' => 0xf0 + (byte - b'0'),
                b'.' => 0x4b,
                _ => return Err(invalid("invalid LU character")),
            })
        })
        .collect()
}

fn user_fqpcid(
    data: &[u8],
    source: &[u8],
    destination: &[u8],
    expected_source_cp: Option<&[u8]>,
) -> io::Result<Vec<u8>> {
    // The V5R4 profile's LU 6.2 identity is kept; its negotiable fixed
    // fields (pacing, RU sizes, security, adaptive pacing: V5R4 HPR/IP sets
    // X'40' in byte 25 where TCP62 clears it) may vary. The names, user
    // data subfields and control vectors are walked by their own lengths:
    // any mode (the caller's policy selected it), unknown subfields and
    // vectors skipped (V3R2 omits X'13'), COS of any name, FQPCID by key.
    let ru = data
        .get(5..)
        .filter(|ru| ru.len() > 27)
        .ok_or_else(|| invalid("truncated V5R4 user BIND"))?;
    if data[..3] != [0, 0, 0x6b]
        || !bind_rh1_matches(data[3], 0x80)
        || data[4] != 0
        || !fixed_bind_matches(ru, &USER_FIXED)
    {
        return Err(invalid("unsupported V5R4 user BIND profile"));
    }
    let tail = bind_tail(ru).ok_or_else(|| invalid("truncated V5R4 user BIND"))?;
    if tail.plu != source {
        return Err(invalid("user BIND PLU mismatch"));
    }
    if !user_data_matches(tail.user, None, source, false)
        || !session_instance_copy_matches(tail.user)
    {
        return Err(invalid("unsupported V5R4 user BIND subfields"));
    }
    if tail.slu != destination {
        return Err(invalid("user BIND SLU mismatch"));
    }
    let vectors = control_vectors(&ru[tail.vectors_offset..])
        .ok_or_else(|| invalid("malformed user BIND control vectors"))?;
    let offset = vectors
        .iter()
        .find(|(_, vector)| vector[0] == 0x60)
        .map(|&(offset, _)| 5 + tail.vectors_offset + offset)
        .ok_or_else(|| invalid("user BIND lacks an FQPCID"))?;
    let fqpcid = fqpcid_at(data, offset).map_err(|_| invalid("malformed user BIND FQPCID"))?;
    let peer_cp = fqpcid_peer_cp(fqpcid)?;
    let encoded_cp = name(&peer_cp)?;
    let source_netid_end = source
        .iter()
        .position(|byte| *byte == 0x4b)
        .ok_or_else(|| invalid("source LU NETID missing"))?;
    let cp_netid_end = encoded_cp
        .iter()
        .position(|byte| *byte == 0x4b)
        .ok_or_else(|| invalid("CP NETID missing"))?;
    if source[..source_netid_end] != encoded_cp[..cp_netid_end] {
        return Err(invalid("user BIND CP NETID mismatch"));
    }
    if fqpcid[2..10].iter().all(|byte| *byte == 0)
        || expected_source_cp.is_some_and(|expected| fqpcid[11..] != *expected)
    {
        return Err(invalid("user BIND FQPCID mismatch"));
    }
    Ok(fqpcid.to_vec())
}

impl IngressSession {
    pub fn new(policy: IngressPolicy) -> io::Result<Self> {
        let source = name(&policy.source_lu)?;
        let destination = name(&policy.destination_lu)?;
        if source == destination {
            return Err(invalid("ingress source and destination LU must differ"));
        }
        Ok(Self {
            policy,
            expected_peer_cp: None,
            source,
            destination,
            phase: Phase::AwaitConnect,
            offer: None,
        })
    }

    pub fn phase(&self) -> Phase {
        self.phase
    }
    pub fn offer(&self) -> Option<&IngressOffer> {
        self.offer.as_ref()
    }

    /// Set the CP identity expected in the management FQPCID when it differs
    /// from the initiating LU named in the Connect record.
    pub fn set_expected_peer_cp(&mut self, cp: String) {
        self.expected_peer_cp = Some(cp);
    }

    /// Admit exactly one inbound Connect request on this TCP association.
    /// No normal or expedited record is permitted until a separate, fully
    /// implemented converter has negotiated and sent a BIND response.
    pub fn receive(&mut self, bytes: &[u8]) -> io::Result<&IngressOffer> {
        if self.phase != Phase::AwaitConnect {
            self.close();
            return Err(invalid("duplicate or retired inbound TCP62 Connect"));
        }
        let offer = match self.classify(bytes) {
            Ok(offer) => offer,
            Err(error) => {
                self.close();
                return Err(error);
            }
        };
        self.offer = Some(offer);
        self.phase = Phase::PendingConverter;
        Ok(self.offer.as_ref().unwrap())
    }

    fn classify(&self, bytes: &[u8]) -> io::Result<IngressOffer> {
        let record = TcpRecord::decode(bytes.to_vec())?;
        if record.kind != TcpKind::Connect {
            return Err(invalid("inbound TCP62 session must begin with Connect"));
        }
        let connect = Connect::decode(bytes)?;
        if connect.direction != Direction::Request
            || connect.source.node != self.source
            || connect.destination.node != self.destination
            || connect.correlator.len() != 8
            || connect
                .options
                .iter()
                .map(|option| option.kind)
                .collect::<Vec<_>>()
                != [5, 10, 0x18, 0x19, 0x1a]
            || connect.options[0].value != [1, 1]
            || connect.options[2].value != [1]
            || connect.options[4].value != [0x84]
        {
            return Err(invalid(
                "inbound TCP62 identity or option profile unsupported",
            ));
        }
        let required = required_from_connect(&connect)
            .map_err(|_| invalid("inbound TCP62 required compensation is malformed"))?;
        if !required.is_complete_tcp62()
            || !required
                .missing_from(self.policy.available_compensations)
                .is_empty()
        {
            return Err(invalid("inbound TCP62 compensation handler unavailable"));
        }
        let data = connect.connection_data();
        let mut piu = vec![0x2d, 0, 1, 2]; // synthetic FID2 addresses only
        piu.extend_from_slice(data);
        let bind = classify_bind(&piu)
            .map_err(|_| invalid("inbound TCP62 BIND is invalid"))?
            .ok_or_else(|| invalid("inbound Connect lacks a BIND request"))?;
        if bind.plu != self.policy.source_lu || bind.slu != self.policy.destination_lu {
            return Err(invalid("inbound BIND LU names disagree with Connect"));
        }
        let (kind, fqpcid, peer_cp) = match bind.class {
            BindClass::Management { mode } if mode == "SNASVCMG" => {
                let admitted = classify_reverse_management_connect_discover_cp(
                    connect.clone(),
                    &self.policy.source_lu,
                    &self.policy.destination_lu,
                    self.expected_peer_cp.as_deref(),
                    self.policy.forbidden_fqpcid.as_deref(),
                )?;
                (
                    IngressKind::Management,
                    admitted.fqpcid().to_vec(),
                    admitted.peer_cp().to_owned(),
                )
            }
            BindClass::Management { .. } => return Err(invalid("unsupported management mode")),
            BindClass::NamedLu62 { mode }
                if self.policy.user_mode.as_deref() == Some(mode.as_str()) =>
            {
                let source_cp = self.expected_peer_cp.as_deref().map(name).transpose()?;
                let fqpcid =
                    user_fqpcid(data, &self.source, &self.destination, source_cp.as_deref())?;
                let peer_cp = fqpcid_peer_cp(&fqpcid)?;
                (IngressKind::User { mode }, fqpcid, peer_cp)
            }
            BindClass::Undetermined if self.policy.allow_blank_user_mode => {
                let source_cp = self.expected_peer_cp.as_deref().map(name).transpose()?;
                let fqpcid =
                    user_fqpcid(data, &self.source, &self.destination, source_cp.as_deref())?;
                let peer_cp = fqpcid_peer_cp(&fqpcid)?;
                (
                    IngressKind::User {
                        mode: String::new(),
                    },
                    fqpcid,
                    peer_cp,
                )
            }
            _ => {
                return Err(invalid(
                    "inbound user BIND mode has no explicit route policy",
                ))
            }
        };
        if self.policy.forbidden_fqpcid.as_deref() == Some(fqpcid.as_slice()) {
            return Err(invalid("inbound BIND reuses active FQPCID"));
        }
        Ok(IngressOffer {
            connect,
            kind,
            fqpcid,
            peer_cp,
        })
    }

    pub fn close(&mut self) {
        self.offer = None;
        self.phase = Phase::Closed;
    }
}

/// Admission policy for the per-session MPTN relay. The relay carries every
/// BIND end to end, so it admits SNASVCMG and any named LU 6.2 mode after
/// checking only the configured LU pair, the FQPCID and its CP.
pub struct RelayIngressPolicy {
    pub source_lu: String,
    pub destination_lu: String,
    /// CP that must own the FQPCID of an inbound BIND, when known.
    pub expected_peer_cp: Option<String>,
    /// Actual transport handlers; a Connect requiring others is refused.
    pub available_compensations: CompensationSet,
}

fn relay_offer(connect: Connect, expected_peer_cp: Option<&str>) -> io::Result<IngressOffer> {
    let source_lu = connect.source.qualified_lu()?;
    let destination_lu = connect.destination.qualified_lu()?;
    let data = connect.connection_data();
    let mut piu = vec![0x2d, 0, 1, 2]; // synthetic FID2 addresses only
    piu.extend_from_slice(data);
    let bind = classify_bind(&piu)
        .map_err(|_| invalid("relay TCP62 BIND is invalid"))?
        .ok_or_else(|| invalid("relay Connect lacks a BIND request"))?;
    if bind.plu != source_lu || bind.slu != destination_lu {
        return Err(invalid("relay BIND LU names disagree with Connect"));
    }
    let kind = match bind.class {
        BindClass::Management { mode } if mode == "SNASVCMG" => IngressKind::Management,
        BindClass::NamedLu62 { mode } => IngressKind::User { mode },
        _ => return Err(invalid("relay admits only SNASVCMG and named LU 6.2 modes")),
    };
    let fqpcid = crate::mptn_session_relay::bind_fields(&data[5..])?
        .fqpcid
        .ok_or_else(|| invalid("relay BIND lacks an FQPCID"))?;
    let peer_cp = fqpcid_peer_cp(&fqpcid)?;
    if expected_peer_cp.is_some_and(|expected| expected != peer_cp) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "relay BIND FQPCID names an unexpected CP",
        ));
    }
    Ok(IngressOffer {
        connect,
        kind,
        fqpcid,
        peer_cp,
    })
}

/// Admit one inbound Connect request for the session relay.
pub fn admit_relay_connect(policy: &RelayIngressPolicy, bytes: &[u8]) -> io::Result<IngressOffer> {
    let record = TcpRecord::decode(bytes.to_vec())?;
    if record.kind != TcpKind::Connect {
        return Err(invalid("inbound TCP62 session must begin with Connect"));
    }
    let connect = Connect::decode(bytes)?;
    if connect.direction != Direction::Request
        || connect.source.qualified_lu()? != policy.source_lu
        || connect.destination.qualified_lu()? != policy.destination_lu
    {
        return Err(invalid("relay Connect LU pair is not configured"));
    }
    let required = required_from_connect(&connect)
        .map_err(|_| invalid("inbound TCP62 required compensation is malformed"))?;
    if !required
        .missing_from(policy.available_compensations)
        .is_empty()
    {
        return Err(invalid("inbound TCP62 compensation handler unavailable"));
    }
    relay_offer(connect, policy.expected_peer_cp.as_deref())
}

impl IngressOffer {
    /// Offer for a relay Connect request this router sends to the guest
    /// for a concentrator BIND. It identifies the association for UDP/397
    /// correlation and teardown exactly like an admitted inbound offer.
    pub fn relay_outbound(connect: Connect) -> io::Result<Self> {
        if connect.direction != Direction::Request {
            return Err(invalid("relay outbound offer needs a Connect request"));
        }
        relay_offer(connect, None)
    }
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

    fn request_data() -> Vec<u8> {
        // Sanitized direct V5R4 user BIND. Only the SLU NETID differs from
        // the observed same-NETID pair; no source/transport IP is embedded.
        let mut data = hex(concat!(
            "00006b800031001307b0b0513303838c8c830306020000000000000094430000",
            "0be2d6d3d5c5e34be2d5c1c12d0009024040404040404040",
            "090301231111111100000c04e2d6d3d5c5e34be2d5c1c1",
            "0a1300b023111111110000000be2d6d3d5c5e34be2d5c1c2",
            "601422222222222222220be2d6d3d5c5e34be2d5c1c1",
            "2c0a01087bc3d6d5d5c5c3e3"
        ));
        assert_eq!(data.len(), 137);
        data[92..103].copy_from_slice(&name("OTHNET.SNAB").unwrap());
        data
    }

    fn variable_data(source: &str, destination: &str) -> Vec<u8> {
        let source = name(source).unwrap();
        let destination = name(destination).unwrap();
        let token = [0x23, 0x11, 0x11, 0x11, 0x11, 0, 0];
        let mut data = vec![0, 0, 0x6b, 0x80, 0];
        data.extend_from_slice(&USER_FIXED);
        data.push(source.len() as u8);
        data.extend_from_slice(&source);
        data.push((34 + source.len()) as u8);
        data.extend_from_slice(&[0, 9, 2]);
        data.extend_from_slice(&[0x40; 8]);
        data.extend_from_slice(&[9, 3, 1]);
        data.extend_from_slice(&token);
        data.extend_from_slice(&[(source.len() + 1) as u8, 4]);
        data.extend_from_slice(&source);
        data.extend_from_slice(&[10, 0x13, 0, 0xb0]);
        data.extend_from_slice(&token);
        data.extend_from_slice(&[0, destination.len() as u8]);
        data.extend_from_slice(&destination);
        data.extend_from_slice(&[0x60, (9 + source.len()) as u8]);
        data.extend_from_slice(&[0x22; 8]);
        data.push(source.len() as u8);
        data.extend_from_slice(&source);
        data.extend_from_slice(&[0x2c, 10, 1, 8]);
        data.extend_from_slice(&[0x7b, 0xc3, 0xd6, 0xd5, 0xd5, 0xc5, 0xc3, 0xe3]);
        data
    }

    fn connect(data: Vec<u8>) -> Connect {
        Connect {
            direction: Direction::Request,
            processing: 0x0a,
            ttl: 42,
            source: Address {
                node: name("SOLNET.SNAA").unwrap(),
            },
            destination: Address {
                node: name("OTHNET.SNAB").unwrap(),
            },
            correlator: vec![0x11; 8],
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
                    value: data,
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

    fn policy() -> IngressPolicy {
        IngressPolicy {
            source_lu: "SOLNET.SNAA".into(),
            destination_lu: "OTHNET.SNAB".into(),
            user_mode: None,
            allow_blank_user_mode: true,
            available_compensations: CompensationSet::from_codes(&[0, 1, 3, 0x10, 0x20, 0x83])
                .unwrap(),
            forbidden_fqpcid: None,
        }
    }

    #[test]
    fn admits_cross_netid_user_bind_without_opening_application_flow() {
        let mut ingress = IngressSession::new(policy()).unwrap();
        let request = connect(request_data());
        let offer = ingress.receive(&request.encode().unwrap()).unwrap();
        assert_eq!(
            offer.kind(),
            &IngressKind::User {
                mode: String::new()
            }
        );
        assert_eq!(offer.connect().source.node, name("SOLNET.SNAA").unwrap());
        assert_eq!(
            offer.connect().destination.node,
            name("OTHNET.SNAB").unwrap()
        );
        assert_eq!(offer.fqpcid(), &request.connection_data()[103..125]);
        assert_eq!(ingress.phase(), Phase::PendingConverter);
        assert!(ingress.receive(&request.encode().unwrap()).is_err());
        assert_eq!(ingress.phase(), Phase::Closed);
        assert!(ingress.offer().is_none());
        assert!(ingress.receive(&[0, 0, 0, 10, 0, 0, 1, 3, 0, 0]).is_err());
        ingress.close();
        assert!(ingress.offer().is_none());
        assert_eq!(ingress.phase(), Phase::Closed);
    }

    #[test]
    fn admits_session_instance_token_flags_with_matching_copy() {
        let source = name("SOLNET.SNAA").unwrap();
        let mut data = variable_data("SOLNET.SNAA", "OTHNET.SNAB");
        let user_start = 32 + 1 + source.len() + 1;
        let first_flag = user_start + 19;
        let repeated_flag = user_start + 27 + source.len() + 5;
        data[first_flag] = 0x80;
        data[repeated_flag] = 0x80;
        let request = connect(data.clone());
        assert!(matches!(
            IngressSession::new(policy())
                .unwrap()
                .receive(&request.encode().unwrap())
                .unwrap()
                .kind(),
            IngressKind::User { .. }
        ));
        // The token is the PLU's to generate: other flag values are
        // admitted while the X'13' copy matches.
        data[first_flag] = 0x40;
        data[repeated_flag] = 0x40;
        let other = connect(data.clone());
        assert!(IngressSession::new(policy())
            .unwrap()
            .receive(&other.encode().unwrap())
            .is_ok());
        data[repeated_flag] = 0;
        let mismatched = connect(data);
        assert!(IngressSession::new(policy())
            .unwrap()
            .receive(&mismatched.encode().unwrap())
            .is_err());
    }

    /// The direct V5R4 user BIND image rewritten as V3R2 sends it: RH
    /// X'6B84', X'86' RUs, security X'80', no X'13', COS #INTER.
    fn v3r2_data(data: &[u8]) -> Vec<u8> {
        use router_core::bind_profile::v3r2;
        let mut ru = v3r2::without_x13(&data[5..]);
        ru = v3r2::with_cos_inter(&ru);
        v3r2::fixed(&mut ru);
        let mut out = data[..5].to_vec();
        out[3] = 0x84;
        out.extend_from_slice(&ru);
        out
    }

    #[test]
    fn admits_v3r2_style_user_bind() {
        let data = v3r2_data(&request_data());
        let request = connect(data.clone());
        let offer = IngressSession::new(policy())
            .unwrap()
            .receive(&request.encode().unwrap())
            .unwrap()
            .clone();
        assert_eq!(
            offer.kind(),
            &IngressKind::User {
                mode: String::new()
            }
        );
        assert_eq!(offer.fqpcid()[..2], [0x60, 0x14]);
        assert_eq!(offer.peer_cp(), "SOLNET.SNAA");
        // V5R4 HPR/IP sets adaptive pacing (byte 25 X'40'); other values
        // stay refused, as does an RH with bits other than PI/RLWI.
        let mut adaptive = data.clone();
        adaptive[5 + 25] = 0x40;
        assert!(IngressSession::new(policy())
            .unwrap()
            .receive(&connect(adaptive).encode().unwrap())
            .is_ok());
        let mut other = data.clone();
        other[5 + 25] = 0x60;
        assert!(IngressSession::new(policy())
            .unwrap()
            .receive(&connect(other).encode().unwrap())
            .is_err());
        let mut rh = data;
        rh[3] = 0x90;
        assert!(IngressSession::new(policy())
            .unwrap()
            .receive(&connect(rh).encode().unwrap())
            .is_err());
    }

    #[test]
    fn admits_named_mode_user_bind() {
        // The direct V5R4 image with mode #INTER instead of the blank mode:
        // a configured named mode is admitted, not refused as non-blank.
        let mut data = request_data();
        let mode = data.windows(8).position(|w| w == [0x40; 8]).unwrap();
        data[mode..mode + 8].copy_from_slice(&[0x7b, 0xc9, 0xd5, 0xe3, 0xc5, 0xd9, 0x40, 0x40]);
        let mut named = policy();
        named.allow_blank_user_mode = false;
        named.user_mode = Some("#INTER".into());
        let offer = IngressSession::new(named)
            .unwrap()
            .receive(&connect(data.clone()).encode().unwrap())
            .unwrap()
            .clone();
        assert_eq!(
            offer.kind(),
            &IngressKind::User {
                mode: "#INTER".into()
            }
        );
        let mut v3 = policy();
        v3.allow_blank_user_mode = false;
        v3.user_mode = Some("#INTER".into());
        assert!(IngressSession::new(v3)
            .unwrap()
            .receive(&connect(v3r2_data(&data)).encode().unwrap())
            .is_ok());
    }

    #[test]
    fn admits_plu_generated_session_instance_and_rejects_mismatched_copy() {
        // Bob's later autonomous V5R4 Connect used X'24' instead of the
        // earlier X'23' as the first generated session-instance byte.
        let source = "QABOB.SNAB";
        let destination = "QAALICE.SNAA";
        let mut data = variable_data(source, destination);
        let user_start = 32 + 1 + name(source).unwrap().len() + 1;
        data[user_start + 14] = 0x24;
        let repeated_instance = user_start + 27 + name(source).unwrap().len();
        data[repeated_instance] = 0x24;
        let mut request = connect(data.clone());
        request.source.node = name(source).unwrap();
        request.destination.node = name(destination).unwrap();
        let encoded = request.encode().unwrap();
        assert_eq!(inspect_connect(&encoded).unwrap().source_lu, source);
        let mut selected = policy();
        selected.source_lu = source.into();
        selected.destination_lu = destination.into();
        assert!(IngressSession::new(selected)
            .unwrap()
            .receive(&encoded)
            .is_ok());

        data[repeated_instance] = 0x23;
        request.options[1].value = data;
        let mut selected = policy();
        selected.source_lu = source.into();
        selected.destination_lu = destination.into();
        assert!(IngressSession::new(selected)
            .unwrap()
            .receive(&request.encode().unwrap())
            .is_err());
    }

    #[test]
    fn admits_qa_netids_with_independent_name_and_fqpcid_lengths() {
        assert_eq!(variable_data("SOLNET.SNAA", "OTHNET.SNAB"), request_data());
        let mut qa = policy();
        qa.source_lu = "QAALICE.SNAA".into();
        qa.destination_lu = "QABOB.SNAB".into();
        let mut request = connect(variable_data(&qa.source_lu, &qa.destination_lu));
        request.source.node = name(&qa.source_lu).unwrap();
        request.destination.node = name(&qa.destination_lu).unwrap();
        let mut ingress = IngressSession::new(qa).unwrap();
        let offer = ingress.receive(&request.encode().unwrap()).unwrap();
        assert_eq!(
            offer.kind(),
            &IngressKind::User {
                mode: String::new()
            }
        );
        assert_eq!(offer.fqpcid().len(), 23);
        assert_eq!(offer.fqpcid()[1], 21);
        assert_eq!(&offer.fqpcid()[11..], name("QAALICE.SNAA").unwrap());
        assert_eq!(offer.connect().source.node.len(), 12);
        assert_eq!(offer.connect().destination.node.len(), 10);
    }

    #[test]
    fn rejects_wrong_lu_fqpcid_mode_and_missing_handler() {
        let request = connect(request_data());
        let mut wrong_name = request.clone();
        wrong_name.destination.node = name("SOLNET.SNAB").unwrap();
        let mut ingress = IngressSession::new(policy()).unwrap();
        assert!(ingress.receive(&wrong_name.encode().unwrap()).is_err());
        assert_eq!(ingress.phase(), Phase::Closed);
        assert!(ingress.receive(&request.encode().unwrap()).is_err());

        let mut wrong_bind = request.clone();
        wrong_bind.options[1].value[92] ^= 1;
        assert!(IngressSession::new(policy())
            .unwrap()
            .receive(&wrong_bind.encode().unwrap())
            .is_err());

        let mut wrong_fqpcid = request.clone();
        wrong_fqpcid.options[1].value[114] ^= 1;
        assert!(IngressSession::new(policy())
            .unwrap()
            .receive(&wrong_fqpcid.encode().unwrap())
            .is_err());

        let mut no_blank = policy();
        no_blank.allow_blank_user_mode = false;
        no_blank.user_mode = Some("INTER".into());
        assert!(IngressSession::new(no_blank)
            .unwrap()
            .receive(&request.encode().unwrap())
            .is_err());

        let mut unavailable = policy();
        unavailable.available_compensations =
            CompensationSet::from_codes(&[0, 1, 3, 0x10, 0x20]).unwrap();
        assert!(IngressSession::new(unavailable)
            .unwrap()
            .receive(&request.encode().unwrap())
            .is_err());
    }

    #[test]
    fn management_bind_is_typed_and_fqpcid_cannot_alias_user() {
        let mut data = request_data();
        data[5..32].copy_from_slice(&[
            0x31, 0, 0x13, 7, 0xb0, 0xb0, 0x51, 0x33, 7, 0x87, 0x86, 0x86, 0x87, 7, 6, 2, 0, 0, 0,
            0, 0, 0, 0, 0x94, 0x43, 0, 0,
        ]);
        data[48..56].copy_from_slice(&[0xe2, 0xd5, 0xc1, 0xe2, 0xe5, 0xc3, 0xd4, 0xc7]);
        data[64] = 0x80;
        data[88] = 0x80;
        data[127] = 4;
        let request = connect(data);
        let mut management_only = policy();
        management_only.allow_blank_user_mode = false;
        let mut ingress = IngressSession::new(management_only).unwrap();
        let offer = ingress.receive(&request.encode().unwrap()).unwrap();
        assert_eq!(offer.kind(), &IngressKind::Management);
        let mut duplicate = policy();
        duplicate.forbidden_fqpcid = Some(offer.fqpcid().to_vec());
        assert!(IngressSession::new(duplicate)
            .unwrap()
            .receive(&request.encode().unwrap())
            .is_err());
    }

    #[test]
    fn inspects_multiple_targets_before_fixed_route_admission() {
        for (source, destination) in [
            ("SOLNET.SNAA", "OTHNET.SNAB"),
            ("QAALICE.SNAA", "QABOB.SNAB"),
            ("A.LU1", "B.LU2"),
        ] {
            let mut request = connect(variable_data(source, destination));
            request.source.node = name(source).unwrap();
            request.destination.node = name(destination).unwrap();
            let encoded = request.encode().unwrap();
            assert_eq!(
                inspect_connect(&encoded).unwrap(),
                ConnectRoute {
                    source_lu: source.into(),
                    destination_lu: destination.into(),
                }
            );
            let mut selected = policy();
            selected.source_lu = source.into();
            selected.destination_lu = destination.into();
            assert!(IngressSession::new(selected)
                .unwrap()
                .receive(&encoded)
                .is_ok());
        }
    }

    #[test]
    fn inspection_rejects_invalid_names_mismatched_bind_and_response() {
        let request = connect(request_data());
        let mut invalid_name = request.clone();
        invalid_name.destination.node[0] = 0x40;
        assert!(inspect_connect(&invalid_name.encode().unwrap()).is_err());
        invalid_name.destination.node = vec![0xc1, 0x4b, 0xc2, 0x4b, 0xc3];
        assert!(inspect_connect(&invalid_name.encode().unwrap()).is_err());
        let mut mismatch = request.clone();
        mismatch.destination.node = name("OTHER.SNAB").unwrap();
        assert!(inspect_connect(&mismatch.encode().unwrap()).is_err());
        let mut response = request;
        response.direction = Direction::PositiveResponse;
        response.processing = 0x8a;
        assert!(inspect_connect(&response.encode().unwrap()).is_err());
        assert!(inspect_connect(&[0, 0, 0, 10, 0, 0, 1, 3, 0, 0]).is_err());
    }

    #[test]
    fn inspection_accepts_management_bind_for_route_selection() {
        let mut data = request_data();
        data[5..32].copy_from_slice(&[
            0x31, 0, 0x13, 7, 0xb0, 0xb0, 0x51, 0x33, 7, 0x87, 0x86, 0x86, 0x87, 7, 6, 2, 0, 0, 0,
            0, 0, 0, 0, 0x94, 0x43, 0, 0,
        ]);
        data[48..56].copy_from_slice(&[0xe2, 0xd5, 0xc1, 0xe2, 0xe5, 0xc3, 0xd4, 0xc7]);
        data[64] = 0x80;
        data[88] = 0x80;
        data[127] = 4;
        assert_eq!(
            inspect_connect(&connect(data).encode().unwrap()).unwrap(),
            ConnectRoute {
                source_lu: "SOLNET.SNAA".into(),
                destination_lu: "OTHNET.SNAB".into(),
            }
        );
    }

    // Native V5R4 5494 BIND images from the working LLC trace (2026-11-30).
    const PRT_MGMT_BIND: &str = "00006b800031001307b0b05133078786868707060200000000000000944340000fe2d6d3d5c5e34be2f1f0f5f4f5f0f431000902e2d5c1e2e5c3d4c709030147adc3084580001004e2d6d3d5c5e34be2f1f0f5f4f5f0f40a1300b047adc308458000000ae2d5e4e2d5e44be2e5c36018d35b3e4ae184ba930fe2d6d3d5c5e34bd7d9e3c7e4c5e2e32c0a04087bc3d6d5d5c5c3e3";
    const PRT_DEVICE_BIND: &str = "00006b800031001307b0b051330787c7c78707060200000000000000944340000fe2d6d3d5c5e34be2f1f0f5f4f5f0f430000802d8d9d4e3e6e2c309030147ade7370d00001004e2d6d3d5c5e34be2f1f0f5f4f5f0f40a1300b047ade7370d0000000ae2d5e4e2d5e44be2e5c36018d35b3e4ae184ba940fe2d6d3d5c5e34bd7d9e3c7e4c5e2e32c0a01087bc3d6d5d5c5c3e3";
    const PRT_CONTROLLER_BIND: &str = "00006b800031001307b0b0d0b3000086868000060200000000000000002300000ae2d5e4e2d5e44be2e5c316000802d8d9d4e3e6e2c30b04e2d5e4e2d5e44be2e5c3000fe2d6d3d5c5e34be2f1f0f5f4f5f0f46013cc45d1d17eb3a1b80ae2d5e4e2d5e44be2e5c3";

    fn relay_connect(source: &str, destination: &str, data: &str) -> Connect {
        let mut request = connect(hex(data));
        request.source.node = name(source).unwrap();
        request.destination.node = name(destination).unwrap();
        request
    }

    fn relay_policy() -> RelayIngressPolicy {
        RelayIngressPolicy {
            source_lu: "SOLNET.S1054504".into(),
            destination_lu: "SNUSNU.SVC".into(),
            expected_peer_cp: Some("SOLNET.PRTGUEST".into()),
            available_compensations: CompensationSet::from_codes(&[0, 1, 3, 0x10, 0x20, 0x83])
                .unwrap(),
        }
    }

    #[test]
    fn relay_policy_admits_snasvcmg_and_named_modes_end_to_end() {
        let policy = relay_policy();
        let management = relay_connect("SOLNET.S1054504", "SNUSNU.SVC", PRT_MGMT_BIND);
        let offer = admit_relay_connect(&policy, &management.encode().unwrap()).unwrap();
        assert_eq!(offer.kind(), &IngressKind::Management);
        assert_eq!(offer.peer_cp(), "SOLNET.PRTGUEST");
        assert_eq!(offer.fqpcid()[..2], [0x60, 0x18]);
        let device = relay_connect("SOLNET.S1054504", "SNUSNU.SVC", PRT_DEVICE_BIND);
        let offer = admit_relay_connect(&policy, &device.encode().unwrap()).unwrap();
        assert_eq!(
            offer.kind(),
            &IngressKind::User {
                mode: "QRMTWSC".into()
            }
        );
        // The strict V5R4 gateway policy rejects the same images.
        let mut strict = IngressSession::new(IngressPolicy {
            source_lu: "SOLNET.S1054504".into(),
            destination_lu: "SNUSNU.SVC".into(),
            user_mode: None,
            allow_blank_user_mode: true,
            available_compensations: policy.available_compensations,
            forbidden_fqpcid: None,
        })
        .unwrap();
        assert!(strict.receive(&device.encode().unwrap()).is_err());
    }

    #[test]
    fn relay_policy_checks_lus_fqpcid_cp_and_handlers() {
        let policy = relay_policy();
        let wrong_lu = relay_connect("SOLNET.OTHER", "SNUSNU.SVC", PRT_DEVICE_BIND);
        assert!(admit_relay_connect(&policy, &wrong_lu.encode().unwrap()).is_err());
        let mut wrong_cp = relay_policy();
        wrong_cp.expected_peer_cp = Some("SOLNET.OTHER".into());
        let device = relay_connect("SOLNET.S1054504", "SNUSNU.SVC", PRT_DEVICE_BIND);
        assert_eq!(
            admit_relay_connect(&wrong_cp, &device.encode().unwrap())
                .unwrap_err()
                .kind(),
            io::ErrorKind::PermissionDenied
        );
        let mut no_fqpcid = hex(PRT_DEVICE_BIND);
        let at = no_fqpcid.len() - 38;
        assert_eq!(no_fqpcid[at], 0x60);
        no_fqpcid.truncate(at);
        let mut stripped = connect(no_fqpcid);
        stripped.source.node = name("SOLNET.S1054504").unwrap();
        stripped.destination.node = name("SNUSNU.SVC").unwrap();
        assert!(admit_relay_connect(&policy, &stripped.encode().unwrap()).is_err());
        let mut limited = relay_policy();
        limited.available_compensations = CompensationSet::from_codes(&[0, 1, 3]).unwrap();
        assert!(admit_relay_connect(&limited, &device.encode().unwrap()).is_err());
        // An outbound concentrator BIND yields an offer for UDP correlation.
        let outbound = relay_connect("SNUSNU.SVC", "SOLNET.S1054504", PRT_CONTROLLER_BIND);
        let offer = IngressOffer::relay_outbound(outbound).unwrap();
        assert_eq!(offer.peer_cp(), "SNUSNU.SVC");
    }
}
