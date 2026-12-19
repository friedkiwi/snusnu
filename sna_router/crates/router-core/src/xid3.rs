//! Bounded SNA format-3 XID information fields for a Type 2.1 APPN node.
//!
//! IBM SC30-3422-0, chapter 2 and appendix B, defines the fixed fields and
//! control vectors. An XID3 carries a node-specific role negotiation value,
//! capabilities, and a CP name. A peer must supply its own values; copying a
//! captured peer's XID is not a valid way to create an APPN link station.

use std::{error::Error, fmt};

const FIXED_BYTES: usize = 29;
const MAX_BYTES: usize = 255;
const CV_NETWORK_NAME: u8 = 0x0e;
const CV_PRODUCT_SET_ID: u8 = 0x10;
const NAME_CP: u8 = 0xf4;
/// Byte 17 X'01': non-channel DLC (SDLC, token ring, Ethernet, frame
/// relay), whose DLC-dependent section bytes 19-28 `LinkFields` rewrites.
const DLC_NON_CHANNEL: u8 = 0x01;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum XidError {
    Truncated,
    InvalidFormat,
    InvalidLength,
    InvalidControlVector,
    InvalidCpName,
    DuplicateCpName,
    UnsupportedRole,
}

impl fmt::Display for XidError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "invalid SNA XID3: {self:?}")
    }
}

impl Error for XidError {}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Role {
    Secondary,
    Primary,
    Negotiable,
}

impl Role {
    fn bits(self) -> u8 {
        match self {
            Self::Secondary => 0x00,
            Self::Primary => 0x10,
            Self::Negotiable => 0x30,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ExchangeState {
    Unsupported,
    NegotiationProceeding,
    Prenegotiation,
    Nonactivation,
}

impl ExchangeState {
    fn bits(self) -> u8 {
        match self {
            Self::Unsupported => 0,
            Self::NegotiationProceeding => 0x04,
            Self::Prenegotiation => 0x08,
            Self::Nonactivation => 0x0c,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ControlVector {
    pub key: u8,
    /// Contents following the key and one-byte content length.
    pub data: Vec<u8>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Xid3 {
    /// The 29-byte format-3 fixed area, including node-specific capability
    /// fields. Callers creating a peer must supply a locally defined area.
    fixed: [u8; FIXED_BYTES],
    vectors: Vec<ControlVector>,
}

impl Xid3 {
    /// Parse one complete XID3 I-field, excluding the LLC XID header.
    pub fn decode(bytes: &[u8]) -> Result<Self, XidError> {
        if bytes.len() < FIXED_BYTES {
            return Err(XidError::Truncated);
        }
        if bytes.len() > MAX_BYTES || bytes[1] as usize != bytes.len() {
            return Err(XidError::InvalidLength);
        }
        if bytes[0] != 0x32 {
            return Err(XidError::InvalidFormat);
        }
        let fixed: [u8; FIXED_BYTES] = bytes[..FIXED_BYTES].try_into().unwrap();
        let vectors = decode_vectors(&bytes[FIXED_BYTES..])?;
        let result = Self { fixed, vectors };
        result.validate()?;
        Ok(result)
    }

    /// Construct from an explicitly supplied local capability area and
    /// control vectors. This validates the wire shape and CP identity but
    /// does not perform role negotiation or assert that the capability area
    /// truthfully describes a local implementation.
    pub fn from_parts(
        mut fixed: [u8; FIXED_BYTES],
        vectors: Vec<ControlVector>,
    ) -> Result<Self, XidError> {
        fixed[0] = 0x32;
        let mut result = Self { fixed, vectors };
        result.fixed[1] = result
            .encoded_len()?
            .try_into()
            .map_err(|_| XidError::InvalidLength)?;
        result.validate()?;
        result.cp_name()?;
        Ok(result)
    }

    pub fn encode(&self) -> Result<Vec<u8>, XidError> {
        self.validate()?;
        let mut result = Vec::with_capacity(self.encoded_len()?);
        result.extend_from_slice(&self.fixed);
        result[1] = self
            .encoded_len()?
            .try_into()
            .map_err(|_| XidError::InvalidLength)?;
        for vector in &self.vectors {
            result.push(vector.key);
            result.push(
                vector
                    .data
                    .len()
                    .try_into()
                    .map_err(|_| XidError::InvalidLength)?,
            );
            result.extend_from_slice(&vector.data);
        }
        Ok(result)
    }

    pub fn node_id(&self) -> [u8; 4] {
        self.fixed[2..6].try_into().unwrap()
    }

    /// Set this node's own role-negotiation value. The peer's node ID must
    /// never be copied into an outgoing XID3.
    pub fn set_node_id(&mut self, id: [u8; 4]) {
        self.fixed[2..6].copy_from_slice(&id);
    }

    pub fn role(&self) -> Result<Role, XidError> {
        match self.fixed[19] & 0x30 {
            0x00 => Ok(Role::Secondary),
            0x10 => Ok(Role::Primary),
            0x30 => Ok(Role::Negotiable),
            _ => Err(XidError::UnsupportedRole),
        }
    }

    pub fn set_role(&mut self, role: Role) {
        self.fixed[19] = self.fixed[19] & !0x30 | role.bits();
    }

    pub fn abm_capable(&self) -> bool {
        self.fixed[19] & 0x40 != 0
    }

    /// Set byte 19 bit 1: the sender uses ABM on this link (SABME, as on
    /// IEEE 802.2 LLC2); clear for NRM (SNRM, as on SDLC). It describes
    /// the link, not the node (GA27-3136-20, 3.2, XID format 3).
    pub fn set_abm(&mut self, abm: bool) {
        self.fixed[19] = self.fixed[19] & !0x40 | if abm { 0x40 } else { 0 };
    }

    pub fn exchange_state(&self) -> ExchangeState {
        match self.fixed[9] & 0x0c {
            0x00 => ExchangeState::Unsupported,
            0x04 => ExchangeState::NegotiationProceeding,
            0x08 => ExchangeState::Prenegotiation,
            _ => ExchangeState::Nonactivation,
        }
    }

    pub fn set_exchange_state(&mut self, state: ExchangeState) {
        self.fixed[9] = self.fixed[9] & !0x0c | state.bits();
    }

    /// Whether the node presents itself as an APPN network node that
    /// provides CP services and supports CP-CP sessions (bytes 8-9 bits 9,
    /// 10 and 11).
    pub fn network_node(&self) -> bool {
        self.fixed[9] & 0x70 == 0x70
    }

    /// Present this node as an APPN network node with CP services and CP-CP
    /// session support, so that an end node may take it as its network node
    /// server.
    pub fn set_network_node(&mut self) {
        self.fixed[9] |= 0x70;
    }

    /// Whether the sender says it is an APPN network node (bytes 8-9 bit 9),
    /// whatever its CP services and CP-CP session bits.
    pub fn sender_network_node(&self) -> bool {
        self.fixed[9] & 0x40 != 0
    }

    /// Whether the sender says it is an APPN peripheral border node (byte
    /// 10 bit 4), as an OS/400 network node does.
    pub fn peripheral_border_node(&self) -> bool {
        self.fixed[10] & 0x08 != 0
    }

    /// Present this node as an APPN end node that requests CP services and
    /// supports CP-CP sessions (bytes 8-9 bits 9-11 B'011'), so that an
    /// adjacent network node may serve it.
    pub fn set_end_node_image(&mut self) {
        self.fixed[9] = self.fixed[9] & !0x70 | 0x30;
    }

    pub fn max_receive_btu(&self) -> u16 {
        u16::from_be_bytes([self.fixed[21], self.fixed[22]])
    }

    pub fn max_iframes_before_ack(&self) -> u8 {
        self.fixed[27] & 0x7f
    }

    /// Whether the TG this XID3 describes carries I-frames: not when its
    /// HPR Capabilities CV X'61' says error recovery is not available for
    /// NLPs or FID2 packets (byte 2 bits 0-1 B'11', as LDLC-only nodes such
    /// as EE send; GA27-3136-20 9.3.2.91).
    pub fn uses_iframes(&self) -> bool {
        !self.vectors.iter().any(|vector| {
            vector.key == 0x61 && vector.data.first().is_some_and(|b| b & 0xc0 == 0xc0)
        })
    }

    pub fn cp_name(&self) -> Result<String, XidError> {
        let mut found = None;
        for vector in &self.vectors {
            if vector.key == CV_NETWORK_NAME && vector.data.first() == Some(&NAME_CP) {
                if found.is_some() {
                    return Err(XidError::DuplicateCpName);
                }
                found = Some(decode_cp_name(&vector.data[1..])?);
            }
        }
        found.ok_or(XidError::InvalidCpName)
    }

    pub fn set_cp_name(&mut self, name: &str) -> Result<(), XidError> {
        let mut data = vec![NAME_CP];
        data.extend_from_slice(&encode_cp_name(name)?);
        let mut replacement = self.clone();
        let mut found = false;
        for vector in &mut replacement.vectors {
            if vector.key == CV_NETWORK_NAME && vector.data.first() == Some(&NAME_CP) {
                if found {
                    return Err(XidError::DuplicateCpName);
                }
                vector.data = data.clone();
                found = true;
            }
        }
        if !found {
            replacement.vectors.push(ControlVector {
                key: CV_NETWORK_NAME,
                data,
            });
        }
        replacement.fixed[1] = replacement
            .encoded_len()?
            .try_into()
            .map_err(|_| XidError::InvalidLength)?;
        replacement.validate()?;
        *self = replacement;
        Ok(())
    }

    fn encoded_len(&self) -> Result<usize, XidError> {
        let mut result = FIXED_BYTES;
        for vector in &self.vectors {
            if vector.data.len() > u8::MAX as usize {
                return Err(XidError::InvalidLength);
            }
            result = result
                .checked_add(2 + vector.data.len())
                .ok_or(XidError::InvalidLength)?;
        }
        if result > MAX_BYTES {
            return Err(XidError::InvalidLength);
        }
        Ok(result)
    }

    fn validate(&self) -> Result<(), XidError> {
        if self.fixed[0] != 0x32 || self.fixed[1] as usize != self.encoded_len()? {
            return Err(XidError::InvalidFormat);
        }
        // A prenegotiation XID3's link fields (role, maximum BTU, receive
        // window) are not meaningful (GA27-3136-20 3.2, bytes 8-9 bits
        // 12-13), and the receive window (byte 27) is reserved when the TG
        // carries no I-frames: an HPR link that offers no error recovery
        // and no FID2 (CV X'61' byte 2 bits 0-1 B'11'), such as LDLC on EE.
        if self.exchange_state() != ExchangeState::Prenegotiation {
            self.role()?;
            if self.max_receive_btu() == 0
                || (self.max_iframes_before_ack() == 0 && self.uses_iframes())
            {
                return Err(XidError::InvalidFormat);
            }
        }
        // Older adjacent nodes may omit the CP-name vector. IBM SC30-3422-0
        // requires current senders to supply it but explicitly says a
        // receiver must not treat its absence as a protocol error.
        let mut cp_names = self.vectors.iter().filter(|vector| {
            vector.key == CV_NETWORK_NAME && vector.data.first() == Some(&NAME_CP)
        });
        if let Some(vector) = cp_names.next() {
            decode_cp_name(&vector.data[1..])?;
            if cp_names.next().is_some() {
                return Err(XidError::DuplicateCpName);
            }
        }
        for vector in &self.vectors {
            if vector.key == CV_PRODUCT_SET_ID && vector.data.len() > 60 {
                return Err(XidError::InvalidControlVector);
            }
        }
        Ok(())
    }
}

/// The XID3 fields that describe a link rather than a node, as one link
/// adapter honours them: the ABM indicator (byte 19 bit 1), the maximum
/// BTU the sender can receive (bytes 21-22) and its receive window (byte
/// 27). GA27-3136-20, 3.2, defines them for the XID sender "on this link".
///
/// On the native circuit profile an XID3 crosses from one link to
/// another. The receiving adapter rewrites these fields for its own link
/// before its station sees the XID3; node identity, exchange state, role
/// and control vectors cross unchanged.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LinkFields {
    pub abm: bool,
    /// Largest BTU this link carries to its station.
    pub max_btu: u16,
    /// I-frames this link's station may have unacknowledged (1..=127).
    pub max_iframes: u8,
}

impl LinkFields {
    /// Rewrite one relayed XID I-field for this link: set the ABM bit and
    /// clamp bytes 21-22 and 27. Every other byte is kept. A null XID, a
    /// format other than XID3, a malformed XID3, and an XID3 for a channel
    /// DLC (byte 17 not X'01') are returned unchanged.
    pub fn adapt_for_link(&self, info: &[u8]) -> Vec<u8> {
        let mut out = info.to_vec();
        if Xid3::decode(info).is_err() || info[17] != DLC_NON_CHANNEL {
            return out;
        }
        out[19] = out[19] & !0x40 | if self.abm { 0x40 } else { 0 };
        let btu = u16::from_be_bytes([out[21], out[22]]);
        let clamped = btu & 0x8000 | (btu & 0x7fff).min(self.max_btu & 0x7fff);
        out[21..23].copy_from_slice(&clamped.to_be_bytes());
        out[27] = out[27] & 0x80 | (out[27] & 0x7f).min(self.max_iframes & 0x7f);
        out
    }

    /// Clamp only the maximum BTU (bytes 21-22) of the station's own XID3
    /// on its way off this link. The BTU is what the station receives, and
    /// this link must carry it there: no far adapter knows this link's
    /// limit, so it is applied here. The ABM bit and window stay for the
    /// far adapter to set. Other XIDs are returned unchanged, as above.
    pub fn clamp_outgoing_btu(&self, info: &[u8]) -> Vec<u8> {
        let mut out = info.to_vec();
        if Xid3::decode(info).is_err() || info[17] != DLC_NON_CHANNEL {
            return out;
        }
        let btu = u16::from_be_bytes([out[21], out[22]]);
        let clamped = btu & 0x8000 | (btu & 0x7fff).min(self.max_btu & 0x7fff);
        out[21..23].copy_from_slice(&clamped.to_be_bytes());
        out
    }
}

fn decode_vectors(bytes: &[u8]) -> Result<Vec<ControlVector>, XidError> {
    let mut cursor = 0;
    let mut result = Vec::new();
    while cursor < bytes.len() {
        let header = bytes.get(cursor..cursor + 2).ok_or(XidError::Truncated)?;
        let length = header[1] as usize;
        let end = cursor
            .checked_add(2 + length)
            .filter(|end| *end <= bytes.len())
            .ok_or(XidError::Truncated)?;
        result.push(ControlVector {
            key: header[0],
            data: bytes[cursor + 2..end].to_vec(),
        });
        cursor = end;
    }
    Ok(result)
}

fn decode_cp_name(bytes: &[u8]) -> Result<String, XidError> {
    let mut result = String::new();
    for &byte in bytes {
        let ascii = match byte {
            0xc1..=0xc9 => b'A' + (byte - 0xc1),
            0xd1..=0xd9 => b'J' + (byte - 0xd1),
            0xe2..=0xe9 => b'S' + (byte - 0xe2),
            0xf0..=0xf9 => b'0' + (byte - 0xf0),
            0x4b => b'.',
            0x7c => b'@',
            0x7b => b'#',
            0x5b => b'$',
            _ => return Err(XidError::InvalidCpName),
        };
        result.push(ascii as char);
    }
    validate_cp_name(&result)?;
    Ok(result)
}

fn encode_cp_name(name: &str) -> Result<Vec<u8>, XidError> {
    validate_cp_name(name)?;
    name.bytes()
        .map(|byte| {
            Ok(match byte {
                b'A'..=b'I' => 0xc1 + (byte - b'A'),
                b'J'..=b'R' => 0xd1 + (byte - b'J'),
                b'S'..=b'Z' => 0xe2 + (byte - b'S'),
                b'0'..=b'9' => 0xf0 + (byte - b'0'),
                b'.' => 0x4b,
                b'@' => 0x7c,
                b'#' => 0x7b,
                b'$' => 0x5b,
                _ => return Err(XidError::InvalidCpName),
            })
        })
        .collect()
}

fn validate_cp_name(name: &str) -> Result<(), XidError> {
    let Some((netid, cp)) = name.split_once('.') else {
        return Err(XidError::InvalidCpName);
    };
    if cp.contains('.')
        || netid.is_empty()
        || netid.len() > 8
        || cp.is_empty()
        || cp.len() > 8
        || !name.bytes().all(|byte| {
            byte == b'.'
                || byte.is_ascii_uppercase()
                || byte.is_ascii_digit()
                || matches!(byte, b'@' | b'#' | b'$')
        })
    {
        return Err(XidError::InvalidCpName);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    // Sanitized V4R4 XID3: fixed area and CP-name vector retain wire shape;
    // product ID is a synthetic short vector, not a copied product identity.
    fn sample() -> Xid3 {
        let mut fixed = [0u8; FIXED_BYTES];
        fixed[2..6].copy_from_slice(&[0x05, 0x63, 0x39, 0x50]);
        fixed[9] = 0x08;
        fixed[19] = 0x70;
        fixed[21..23].copy_from_slice(&1496u16.to_be_bytes());
        fixed[27] = 7;
        Xid3::from_parts(
            fixed,
            vec![
                ControlVector {
                    key: CV_NETWORK_NAME,
                    data: [vec![NAME_CP], encode_cp_name("SOLNET.SNAB").unwrap()].concat(),
                },
                ControlVector {
                    key: CV_PRODUCT_SET_ID,
                    data: vec![0x11, 0x01],
                },
            ],
        )
        .unwrap()
    }

    #[test]
    fn link_fields_are_checked_only_where_meaningful() {
        // Prenegotiation: role, maximum BTU and receive window are not
        // meaningful (GA27-3136-20 3.2).
        let mut pre = sample().encode().unwrap();
        pre[19] = 0x60; // reserved role value
        pre[21..23].fill(0);
        pre[27] = 0;
        assert!(Xid3::decode(&pre).is_ok());
        // Negotiation proceeding over an I-frame link: all three checked.
        let mut np = sample().encode().unwrap();
        np[9] = 0x04;
        assert!(Xid3::decode(&np).is_ok());
        for (offset, value, error) in [
            (19, 0x60, XidError::UnsupportedRole),
            (21, 0, XidError::InvalidFormat),
            (27, 0, XidError::InvalidFormat),
        ] {
            let mut wrong = np.clone();
            wrong[offset] = value;
            if offset == 21 {
                wrong[22] = 0;
            }
            assert_eq!(Xid3::decode(&wrong), Err(error), "byte {offset}");
        }
        // An LDLC-only HPR link (CV X'61' byte 2 bits 0-1 B'11') carries no
        // I-frames: its receive window is reserved.
        let mut ldlc = sample();
        ldlc.fixed[9] = 0x04;
        ldlc.fixed[27] = 0;
        ldlc.vectors.push(ControlVector {
            key: 0x61,
            data: vec![0xf8, 0, 2, 0x80, 2],
        });
        ldlc.fixed[1] = ldlc.encoded_len().unwrap() as u8;
        let wire = ldlc.encode().unwrap();
        assert!(!Xid3::decode(&wire).unwrap().uses_iframes());
        let mut lan = wire.clone();
        let cv61 = lan.len() - 5;
        lan[cv61] = 0xb8; // *ERP: LLC2 error recovery, I-frames used
        assert_eq!(Xid3::decode(&lan), Err(XidError::InvalidFormat));
    }

    #[test]
    fn decodes_sanitized_v4r4_fixed_fields_at_wire_offsets() {
        // The fixed area and F4 CP name follow a native V4R4 proceeding
        // XID3. Node ID and product identity are synthetic. This literal is
        // independent of the builder under test. The captured primary
        // proceeded with 0x50 and sent SABME; its secondary answered UA.
        let primary = [
            0x32, 0x2f, 0xff, 0xf1, 0x23, 0x45, 0x00, 0x00, 0x00, 0xb4, 0xc0, 0x00, 0x00, 0x00,
            0x00, 0x80, 0x01, 0x01, 0x0b, 0x50, 0x00, 0x05, 0xd8, 0x00, 0x00, 0x00, 0x00, 0x07,
            0x00, 0x0e, 0x0c, 0xf4, 0xe2, 0xd6, 0xd3, 0xd5, 0xc5, 0xe3, 0x4b, 0xe2, 0xd5, 0xc1,
            0xc2, 0x10, 0x02, 0x11, 0x01,
        ];
        let xid = Xid3::decode(&primary).unwrap();
        assert_eq!(xid.role(), Ok(Role::Primary));
        assert!(xid.abm_capable());
        assert_eq!(xid.exchange_state(), ExchangeState::NegotiationProceeding);
        assert_eq!(xid.max_receive_btu(), 1496);
        assert_eq!(xid.max_iframes_before_ack(), 7);
        assert_eq!(xid.cp_name().unwrap(), "SOLNET.SNAB");
        assert_eq!(xid.encode().unwrap(), primary);

        let mut secondary = primary;
        secondary[19] = 0x40;
        assert_eq!(
            Xid3::decode(&secondary).unwrap().role(),
            Ok(Role::Secondary)
        );
        let mut negotiable = primary;
        negotiable[19] = 0x70;
        assert_eq!(
            Xid3::decode(&negotiable).unwrap().role(),
            Ok(Role::Negotiable)
        );
    }

    #[test]
    fn roundtrip_and_extracts_peer_identity_and_role() {
        let sample = sample();
        let decoded = Xid3::decode(&sample.encode().unwrap()).unwrap();
        assert_eq!(decoded.cp_name().unwrap(), "SOLNET.SNAB");
        assert_eq!(decoded.node_id(), [0x05, 0x63, 0x39, 0x50]);
        assert_eq!(decoded.role(), Ok(Role::Negotiable));
        assert!(decoded.abm_capable());
        assert_eq!(decoded.exchange_state(), ExchangeState::Prenegotiation);
        assert_eq!(decoded.max_receive_btu(), 1496);
        assert_eq!(decoded.max_iframes_before_ack(), 7);
    }

    #[test]
    fn local_identity_mutation_changes_only_owned_fields() {
        let mut xid = sample();
        xid.set_node_id([0xff, 0xf1, 0x23, 0x45]);
        xid.set_cp_name("SOLNET.ROUTER").unwrap();
        xid.set_role(Role::Secondary);
        xid.set_exchange_state(ExchangeState::NegotiationProceeding);
        let wire = xid.encode().unwrap();
        let decoded = Xid3::decode(&wire).unwrap();
        assert_eq!(decoded.node_id(), [0xff, 0xf1, 0x23, 0x45]);
        assert_eq!(decoded.cp_name().unwrap(), "SOLNET.ROUTER");
        assert_eq!(decoded.role(), Ok(Role::Secondary));
        assert_eq!(
            decoded.exchange_state(),
            ExchangeState::NegotiationProceeding
        );
        assert_eq!(decoded.max_receive_btu(), 1496);
    }

    #[test]
    fn malformed_length_vectors_and_names_fail_closed() {
        let mut wire = sample().encode().unwrap();
        wire[1] -= 1;
        assert_eq!(Xid3::decode(&wire), Err(XidError::InvalidLength));
        let mut wire = sample().encode().unwrap();
        wire.pop();
        assert_eq!(Xid3::decode(&wire), Err(XidError::InvalidLength));
        let mut wire = sample().encode().unwrap();
        wire[FIXED_BYTES + 1] = 0xff;
        assert_eq!(Xid3::decode(&wire), Err(XidError::Truncated));
        let mut xid = sample();
        xid.vectors.push(xid.vectors[0].clone());
        xid.fixed[1] = xid.encoded_len().unwrap() as u8;
        assert_eq!(xid.encode(), Err(XidError::DuplicateCpName));
        assert!(xid.set_cp_name("lower.case").is_err());
    }

    /// GA27-3136-20, 3.2, XID format 3, field by field: a back-level LEN
    /// end node that is fixed primary on an SDLC link in NRM. Node ID block
    /// X'03E'; exchange state 00; DLC type X'01'; byte 19 X'10' (ABM off,
    /// primary, two-way alternate); max BTU 265; seven I-frames; a product
    /// set ID and no X'0E' CP name.
    fn len_nrm_primary() -> Vec<u8> {
        let mut x = vec![
            0x32, 0, 0x03, 0xe0, 0x5d, 0x02, 0, 0, 0xa0, 0x80, 0, 0, 0, 0, 0, 0, 0, 0x01, 0x0b,
            0x10, 0, 0x01, 0x09, 0, 0, 0, 0, 0x07, 0,
        ];
        x.extend([0x10, 8, 0x00, 0x06, 0x11, 0x04, 0xf1, 0xf2, 0xf3, 0xf4]);
        x[1] = x.len() as u8;
        x
    }

    const LLC2: LinkFields = LinkFields {
        abm: true,
        max_btu: 1496,
        max_iframes: 1,
    };

    #[test]
    fn set_abm_changes_only_byte_19_bit_1() {
        let wire = len_nrm_primary();
        let mut xid = Xid3::decode(&wire).unwrap();
        assert!(!xid.abm_capable());
        xid.set_abm(true);
        let set = xid.encode().unwrap();
        assert_eq!(set[19], 0x50);
        assert_eq!(set[..19], wire[..19]);
        assert_eq!(set[20..], wire[20..]);
        xid.set_abm(false);
        assert_eq!(xid.encode().unwrap(), wire);
    }

    #[test]
    fn link_fields_turn_an_nrm_len_xid3_into_abm_and_keep_every_other_byte() {
        let nrm = len_nrm_primary();
        let wide = LinkFields {
            abm: true,
            max_btu: 4105,
            max_iframes: 127,
        };
        let abm = wide.adapt_for_link(&nrm);
        assert_eq!(abm.len(), nrm.len());
        assert_eq!(abm[19], 0x50);
        for (i, (a, b)) in abm.iter().zip(&nrm).enumerate() {
            if i != 19 {
                assert_eq!(a, b, "byte {i}");
            }
        }
        let decoded = Xid3::decode(&abm).unwrap();
        assert!(decoded.abm_capable());
        assert_eq!(decoded.role(), Ok(Role::Primary));
        assert_eq!(decoded.exchange_state(), ExchangeState::Unsupported);
        assert_eq!(decoded.cp_name(), Err(XidError::InvalidCpName));
        // And back for an NRM link: the round trip is exact.
        let sdlc = LinkFields {
            abm: false,
            max_btu: 4105,
            max_iframes: 7,
        };
        assert_eq!(sdlc.adapt_for_link(&abm), nrm);
    }

    #[test]
    fn link_fields_clamp_btu_and_window_to_the_link() {
        let mut wire = sample().encode().unwrap();
        wire[17] = DLC_NON_CHANNEL;
        wire[18] = 0x0b;
        wire[21..23].copy_from_slice(&4105u16.to_be_bytes());
        wire[27] = 127;
        let out = LLC2.adapt_for_link(&wire);
        assert_eq!(out.len(), wire.len());
        let xid = Xid3::decode(&out).unwrap();
        assert_eq!(xid.max_receive_btu(), 1496);
        assert_eq!(xid.max_iframes_before_ack(), 1);
        assert_eq!(out[..21], wire[..21]);
        assert_eq!(out[23..27], wire[23..27]);
        assert_eq!(out[28..], wire[28..]);
        // Smaller values than the link's are kept.
        let nrm = len_nrm_primary();
        let out = LinkFields {
            abm: false,
            max_btu: 1496,
            max_iframes: 7,
        }
        .adapt_for_link(&nrm);
        assert_eq!(out, nrm);
    }

    #[test]
    fn link_fields_pass_null_other_formats_and_malformed_xids_unchanged() {
        assert_eq!(LLC2.adapt_for_link(&[]), Vec::<u8>::new());
        let xid0 = [0x01, 0x02, 0x03, 0x04, 0x05, 0x06];
        assert_eq!(LLC2.adapt_for_link(&xid0), xid0);
        let mut bad_length = len_nrm_primary();
        bad_length[1] -= 1;
        assert_eq!(LLC2.adapt_for_link(&bad_length), bad_length);
        let truncated = &len_nrm_primary()[..20];
        assert_eq!(LLC2.adapt_for_link(truncated), truncated);
        let mut channel = len_nrm_primary();
        channel[17] = 0x02;
        assert_eq!(LLC2.adapt_for_link(&channel), channel);
    }

    #[test]
    fn reserved_role_is_rejected() {
        let mut wire = sample().encode().unwrap();
        wire[9] = 0x04; // negotiation proceeding: the role is meaningful
        wire[19] = wire[19] & !0x30 | 0x20;
        assert_eq!(Xid3::decode(&wire), Err(XidError::UnsupportedRole));
    }

    #[test]
    fn older_peer_may_omit_cp_name_but_local_sender_may_not() {
        let mut wire = sample().encode().unwrap();
        wire.drain(FIXED_BYTES..FIXED_BYTES + 14);
        wire[1] = wire.len() as u8;
        assert!(Xid3::decode(&wire).is_ok());
        assert_eq!(
            Xid3::decode(&wire).unwrap().cp_name(),
            Err(XidError::InvalidCpName)
        );
        let fixed = wire[..FIXED_BYTES].try_into().unwrap();
        assert_eq!(
            Xid3::from_parts(
                fixed,
                vec![ControlVector {
                    key: CV_PRODUCT_SET_ID,
                    data: vec![0x11, 0x01]
                }]
            ),
            Err(XidError::InvalidCpName)
        );
    }
}
