//! Bounded LU 6.2 CNOS GDS processing for an APPN management session.
//!
//! IBM documents the X'1210' variable in the SNA Programmer's LU 6.2 Guide:
//! https://www.ibm.com/docs/en/zos/3.2.0?topic=sessions-cnos-general-data-stream-gds-variable
//! A reply service flag X'0A' means *accepted but not yet completed*. This
//! module therefore never declares a native APPN adjacency ready. Its caller
//! must manage the FMH-5 conversation, bracket state, and session completion.

use std::{error::Error, fmt};

pub const MAX_GDS_BYTES: usize = 25;
const GDS_ID: [u8; 2] = [0x12, 0x10];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Service {
    Request,
    AcceptedPending,
    AbnormalReply,
}

impl Service {
    fn from_wire(value: u8) -> Result<Self, CnosError> {
        match value {
            0x02 => Ok(Self::Request),
            0x0a => Ok(Self::AcceptedPending),
            0x08 => Ok(Self::AbnormalReply),
            _ => Err(CnosError::Unsupported),
        }
    }

    fn wire(self) -> u8 {
        match self {
            Self::Request => 0x02,
            Self::AcceptedPending => 0x0a,
            Self::AbnormalReply => 0x08,
        }
    }
}

/// CNOS action, byte 6 with its byte 7 and byte 15 qualifiers
/// (GA27-3136-20 13.3.2.1).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum CnosAction {
    /// X'00': set the (LU,mode) session limits in bytes 9-14.
    #[default]
    SetLimits,
    /// X'02': close: the limits drop to zero. VTAM and Communications
    /// Server send it when the partner's sessions are being deactivated.
    Close {
        /// Byte 7 bit 3: the source LU drains before deactivating.
        source_drain: bool,
        /// Byte 7 bit 7: the target LU drains before deactivating.
        target_drain: bool,
        /// Byte 15 bit 7: all modes, not the one named.
        all_modes: bool,
    },
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CnosGds {
    pub service: Service,
    pub modifier: u8,
    pub action: CnosAction,
    pub session_limit: u16,
    pub source_winners: u16,
    pub target_winners: u16,
    /// Empty string means the SNA-defined default mode.
    pub mode: String,
    /// Encoded field width, including right-padding. A blank default mode
    /// can be represented by zero or by eight EBCDIC blanks.
    pub mode_field_length: u8,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CnosError {
    Truncated,
    InvalidStructure,
    Unsupported,
    UnexpectedState,
    PolicyDenied,
}

impl fmt::Display for CnosError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "invalid CNOS management exchange: {self:?}")
    }
}

impl Error for CnosError {}

impl CnosGds {
    /// Parse one complete X'1210' GDS variable, excluding FMH-5 and PIU
    /// framing. The caller must bound the containing LU6.2 conversation.
    /// Reserved bits (bytes 4 bits 0-3, 7, 8 bits 0-6, 15 bits 0-6) are
    /// ignored; bytes 9-14 are reserved, and returned as zero, for close.
    pub fn decode(bytes: &[u8]) -> Result<Self, CnosError> {
        if bytes.len() < 17 {
            return Err(CnosError::Truncated);
        }
        let all_modes = bytes[15] & 0x01 != 0;
        let action = match bytes[6] {
            0 if !all_modes => CnosAction::SetLimits,
            2 => CnosAction::Close {
                source_drain: bytes[7] & 0x10 != 0,
                target_drain: bytes[7] & 0x01 != 0,
                all_modes,
            },
            _ => return Err(CnosError::InvalidStructure),
        };
        // The mode name length is reserved when all modes are affected.
        let mode_length = if all_modes { 0 } else { bytes[16] };
        if bytes.len() > MAX_GDS_BYTES
            || usize::from(u16::from_be_bytes([bytes[0], bytes[1]])) != bytes.len()
            || bytes[2..4] != GDS_ID
            || mode_length > 8
            || bytes.len() != 17 + usize::from(mode_length)
        {
            return Err(CnosError::InvalidStructure);
        }
        let service = Service::from_wire(bytes[4] & 0x0f)?;
        let modifier = bytes[5];
        if (service == Service::Request && modifier != 0)
            || (service != Service::Request && !matches!(modifier, 0 | 1 | 2 | 4 | 5))
        {
            return Err(CnosError::InvalidStructure);
        }
        let (session_limit, source_winners, target_winners) = match action {
            CnosAction::SetLimits => (
                u16::from_be_bytes([bytes[9], bytes[10]]),
                u16::from_be_bytes([bytes[11], bytes[12]]),
                u16::from_be_bytes([bytes[13], bytes[14]]),
            ),
            CnosAction::Close { .. } => (0, 0, 0),
        };
        if session_limit & 0x8000 != 0
            || source_winners & 0x8000 != 0
            || target_winners & 0x8000 != 0
            || usize::from(source_winners) + usize::from(target_winners)
                > usize::from(session_limit)
        {
            return Err(CnosError::InvalidStructure);
        }
        let mode = decode_mode(&bytes[17..])?;
        Ok(Self {
            service,
            modifier,
            action,
            session_limit,
            source_winners,
            target_winners,
            mode,
            mode_field_length: mode_length,
        })
    }

    pub fn encode(&self) -> Result<Vec<u8>, CnosError> {
        if self.session_limit & 0x8000 != 0
            || self.source_winners & 0x8000 != 0
            || self.target_winners & 0x8000 != 0
            || usize::from(self.source_winners) + usize::from(self.target_winners)
                > usize::from(self.session_limit)
            || self.mode.len() > 8
            || usize::from(self.mode_field_length) > 8
            || self.mode.len() > usize::from(self.mode_field_length)
            || (self.service == Service::Request && self.modifier != 0)
            || (self.service != Service::Request && !matches!(self.modifier, 0 | 1 | 2 | 4 | 5))
        {
            return Err(CnosError::InvalidStructure);
        }
        let (action, drain, all_modes) = match self.action {
            CnosAction::SetLimits => (0, 0, false),
            CnosAction::Close {
                source_drain,
                target_drain,
                all_modes,
            } => (
                2,
                u8::from(source_drain) << 4 | u8::from(target_drain),
                all_modes,
            ),
        };
        if all_modes && (self.mode_field_length != 0 || !self.mode.is_empty()) {
            return Err(CnosError::InvalidStructure);
        }
        let mut mode = encode_mode(&self.mode)?;
        mode.resize(usize::from(self.mode_field_length), 0x40);
        let len = 17 + mode.len();
        let mut bytes = Vec::with_capacity(len);
        bytes.extend_from_slice(&(len as u16).to_be_bytes());
        bytes.extend_from_slice(&GDS_ID);
        bytes.extend_from_slice(&[self.service.wire(), self.modifier, action, drain, 0]);
        bytes.extend_from_slice(&self.session_limit.to_be_bytes());
        bytes.extend_from_slice(&self.source_winners.to_be_bytes());
        bytes.extend_from_slice(&self.target_winners.to_be_bytes());
        bytes.extend_from_slice(&[u8::from(all_modes), mode.len() as u8]);
        bytes.extend_from_slice(&mode);
        Ok(bytes)
    }
}

fn decode_mode(bytes: &[u8]) -> Result<String, CnosError> {
    let mut name = String::new();
    let mut padded = false;
    for &byte in bytes {
        if byte == 0x40 {
            padded = true;
            continue;
        }
        if padded {
            return Err(CnosError::InvalidStructure);
        }
        let character = match byte {
            0xc1..=0xc9 => b'A' + (byte - 0xc1),
            0xd1..=0xd9 => b'J' + (byte - 0xd1),
            0xe2..=0xe9 => b'S' + (byte - 0xe2),
            0xf0..=0xf9 => b'0' + (byte - 0xf0),
            0x7c => b'@',
            0x7b => b'#',
            0x5b => b'$',
            _ => return Err(CnosError::InvalidStructure),
        };
        name.push(char::from(character));
    }
    Ok(name)
}

fn encode_mode(name: &str) -> Result<Vec<u8>, CnosError> {
    let mut result = Vec::with_capacity(name.len());
    for byte in name.bytes() {
        result.push(match byte {
            b'A'..=b'I' => 0xc1 + (byte - b'A'),
            b'J'..=b'R' => 0xd1 + (byte - b'J'),
            b'S'..=b'Z' => 0xe2 + (byte - b'S'),
            b'0'..=b'9' => 0xf0 + (byte - b'0'),
            b'@' => 0x7c,
            b'#' => 0x7b,
            b'$' => 0x5b,
            _ => return Err(CnosError::InvalidStructure),
        });
    }
    Ok(result)
}

/// A negotiated request is only *pending* after the positive CNOS reply.
/// APPN bracket and session completion must be established by another
/// component before it permits user-session activation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ExchangeState {
    AwaitingRequest,
    AcceptedPending,
    Complete,
}

pub struct CnosResponder {
    state: ExchangeState,
    expected_mode: String,
    maximum_sessions: u16,
}

impl CnosResponder {
    pub fn new(expected_mode: String, maximum_sessions: u16) -> Result<Self, CnosError> {
        if expected_mode.len() > 8 || maximum_sessions == 0 || maximum_sessions > 0x7fff {
            return Err(CnosError::InvalidStructure);
        }
        encode_mode(&expected_mode)?;
        Ok(Self {
            state: ExchangeState::AwaitingRequest,
            expected_mode,
            maximum_sessions,
        })
    }

    pub fn state(&self) -> ExchangeState {
        self.state
    }

    pub fn accept_request(&mut self, bytes: &[u8]) -> Result<Vec<u8>, CnosError> {
        let request = CnosGds::decode(bytes)?;
        if request.service != Service::Request {
            return Err(CnosError::UnexpectedState);
        }
        // Close sets the limits to zero: accept it for this mode, or all
        // modes, echoing the drain flags, in any state. A later set may
        // raise the limits again.
        if let CnosAction::Close { all_modes, .. } = request.action {
            if !all_modes && request.mode != self.expected_mode {
                return Err(CnosError::PolicyDenied);
            }
            let reply = CnosGds {
                service: Service::AcceptedPending,
                modifier: 0,
                ..request
            };
            let encoded = reply.encode()?;
            self.state = ExchangeState::AwaitingRequest;
            return Ok(encoded);
        }
        if self.state != ExchangeState::AwaitingRequest {
            return Err(CnosError::UnexpectedState);
        }
        if request.mode != self.expected_mode
            || request.session_limit == 0
            || request.session_limit > self.maximum_sessions
        {
            return Err(CnosError::PolicyDenied);
        }
        let reply = CnosGds {
            service: Service::AcceptedPending,
            modifier: 0,
            ..request
        };
        let encoded = reply.encode()?;
        self.state = ExchangeState::AcceptedPending;
        Ok(encoded)
    }

    /// Called only after the separate APPN conversation/bracket engine has
    /// established that the accepted operation actually completed. Receipt
    /// of BIS alone is insufficient for this transition.
    pub fn mark_completed(&mut self) -> Result<(), CnosError> {
        if self.state != ExchangeState::AcceptedPending {
            return Err(CnosError::UnexpectedState);
        }
        self.state = ExchangeState::Complete;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Sanitized V4R4 X'1210' request/reply from SNASVCMG. The eight EBCDIC
    // blanks designate the default mode; these are independent wire vectors.
    const REQUEST: [u8; 25] = [
        0, 25, 0x12, 0x10, 0x02, 0, 0, 0, 0, 0, 8, 0, 4, 0, 4, 0, 8, 0x40, 0x40, 0x40, 0x40, 0x40,
        0x40, 0x40, 0x40,
    ];
    const ACCEPTED_PENDING: [u8; 25] = [
        0, 25, 0x12, 0x10, 0x0a, 0, 0, 0, 0, 0, 8, 0, 4, 0, 4, 0, 8, 0x40, 0x40, 0x40, 0x40, 0x40,
        0x40, 0x40, 0x40,
    ];

    #[test]
    fn parses_observed_request_and_preserves_pending_semantics() {
        let request = CnosGds::decode(&REQUEST).unwrap();
        assert_eq!(request.service, Service::Request);
        assert_eq!(request.mode, "");
        assert_eq!(request.session_limit, 8);
        assert_eq!(request.source_winners, 4);
        assert_eq!(request.target_winners, 4);
        let mut responder = CnosResponder::new(String::new(), 8).unwrap();
        assert_eq!(
            responder.accept_request(&REQUEST).unwrap(),
            ACCEPTED_PENDING
        );
        assert_eq!(responder.state(), ExchangeState::AcceptedPending);
        assert_eq!(
            CnosGds::decode(&ACCEPTED_PENDING).unwrap().service,
            Service::AcceptedPending
        );
    }

    #[test]
    fn never_implicitly_completes_on_pending_reply() {
        let mut responder = CnosResponder::new(String::new(), 8).unwrap();
        responder.accept_request(&REQUEST).unwrap();
        assert_eq!(responder.state(), ExchangeState::AcceptedPending);
        responder.mark_completed().unwrap();
        assert_eq!(responder.state(), ExchangeState::Complete);
        assert_eq!(responder.mark_completed(), Err(CnosError::UnexpectedState));
    }

    #[test]
    fn qrmtwsc_round_trip_preserves_named_mode_and_5494_limits() {
        let request = CnosGds {
            service: Service::Request,
            modifier: 0,
            action: CnosAction::SetLimits,
            session_limit: 57,
            source_winners: 1,
            target_winners: 56,
            mode: "QRMTWSC".into(),
            mode_field_length: 8,
        };
        assert_eq!(CnosGds::decode(&request.encode().unwrap()), Ok(request));
    }

    #[test]
    fn rejects_malformed_or_unsupported_request() {
        assert_eq!(CnosGds::decode(&REQUEST[..16]), Err(CnosError::Truncated));
        let mut malformed = REQUEST;
        malformed[0] = 1;
        assert_eq!(
            CnosGds::decode(&malformed),
            Err(CnosError::InvalidStructure)
        );
        malformed = REQUEST;
        malformed[13..15].copy_from_slice(&8u16.to_be_bytes());
        assert_eq!(
            CnosGds::decode(&malformed),
            Err(CnosError::InvalidStructure)
        );
        malformed = REQUEST;
        malformed[6] = 1; // reserved action
        assert_eq!(
            CnosGds::decode(&malformed),
            Err(CnosError::InvalidStructure)
        );
        malformed = REQUEST;
        malformed[15] = 1; // all modes is only valid with close
        assert_eq!(
            CnosGds::decode(&malformed),
            Err(CnosError::InvalidStructure)
        );
        let mut responder = CnosResponder::new("APPTEST".into(), 8).unwrap();
        assert_eq!(
            responder.accept_request(&REQUEST),
            Err(CnosError::PolicyDenied)
        );
        assert_eq!(responder.state(), ExchangeState::AwaitingRequest);
    }

    #[test]
    fn accepts_close_with_drain_flags() {
        // Close the default mode, target drains; bytes 9-14 reserved.
        let mut close = REQUEST;
        close[6] = 2;
        close[7] = 0x01;
        close[9..15].fill(0xee);
        let request = CnosGds::decode(&close).unwrap();
        assert_eq!(
            request.action,
            CnosAction::Close {
                source_drain: false,
                target_drain: true,
                all_modes: false
            }
        );
        assert_eq!(request.session_limit, 0);
        let mut responder = CnosResponder::new(String::new(), 8).unwrap();
        responder.accept_request(&REQUEST).unwrap();
        responder.mark_completed().unwrap();
        let reply = CnosGds::decode(&responder.accept_request(&close).unwrap()).unwrap();
        assert_eq!(reply.service, Service::AcceptedPending);
        assert_eq!(reply.action, request.action);
        assert_eq!(responder.state(), ExchangeState::AwaitingRequest);
        // Close of all modes: no mode name, byte 16 reserved.
        let all = [
            0, 17, 0x12, 0x10, 0x02, 0, 2, 0x11, 0, 0, 0, 0, 0, 0, 0, 1, 0x55,
        ];
        let request = CnosGds::decode(&all).unwrap();
        assert_eq!(
            request.action,
            CnosAction::Close {
                source_drain: true,
                target_drain: true,
                all_modes: true
            }
        );
        let encoded = request.encode().unwrap();
        assert_eq!(encoded[..16], all[..16]);
        assert_eq!(CnosGds::decode(&encoded), Ok(request));
    }
}
