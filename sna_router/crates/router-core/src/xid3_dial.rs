//! Calling-station side of a fixed-role XID3 exchange on LLC.
//!
//! A router that dials an idle guest acts as the calling station: it sends
//! a TEST command to find the remote SAP, then a null XID command, then its
//! own XID3 until both sides have exchanged negotiation-proceeding XID3s
//! (IBM SC30-3422-0, chapter 2). The guest may cross with its own XID
//! commands; those are answered as a responder would. The local role stays
//! fixed, so the guest (primary) still sends SABME.
//!
//! Every frame the dialer returns must be sent; a send failure ends the
//! dial. Commands are retransmitted on `poll` until answered or until the
//! retry budget for the current stage runs out.

use crate::{
    xid3::Xid3,
    xid3_activation::{ActivationError, FixedRoleActivation, Phase},
};
use std::{
    fmt,
    time::{Duration, Instant},
};

const SAP: u8 = 0x04;
const XID: u8 = 0xaf;
const TEST: u8 = 0xe3;
const POLL_FINAL: u8 = 0x10;

/// Time to wait for an answer before a command is sent again.
pub const RETRY_INTERVAL: Duration = Duration::from_secs(2);
/// Sends of one command before the dial fails.
pub const MAX_SENDS: u32 = 4;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DialStage {
    /// TEST command sent; waiting for the TEST response.
    Test,
    /// Null XID command sent; waiting for the guest's XID.
    NullXid,
    /// Local XID3 command sent; waiting for the guest's XID3.
    Exchange,
    /// Both proceeding XID3s exchanged; SABME may follow.
    Ready,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DialError {
    /// The guest did not answer a command in this stage.
    NoAnswer(DialStage),
    /// The guest's XID3 cannot complete activation.
    Activation(ActivationError),
}

impl fmt::Display for DialError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoAnswer(stage) => write!(f, "XID3 dial: no answer in {stage:?}"),
            Self::Activation(error) => write!(f, "XID3 dial: {error}"),
        }
    }
}

impl std::error::Error for DialError {}

pub struct Xid3Dialer {
    activation: FixedRoleActivation,
    stage: DialStage,
    /// The command awaiting an answer and when it was last sent.
    pending: Option<(Vec<u8>, Instant)>,
    sends: u32,
    started: bool,
    peer: Option<Xid3>,
    replied_after_ready: bool,
}

impl Xid3Dialer {
    pub fn new(local: Xid3) -> Result<Self, ActivationError> {
        Ok(Self {
            activation: FixedRoleActivation::new(local)?,
            stage: DialStage::Test,
            pending: None,
            sends: 0,
            started: false,
            peer: None,
            replied_after_ready: false,
        })
    }

    pub fn stage(&self) -> DialStage {
        self.stage
    }

    pub fn ready(&self) -> bool {
        self.stage == DialStage::Ready
    }

    /// The last XID3 the guest sent.
    pub fn peer_xid(&self) -> Option<&Xid3> {
        self.peer.as_ref()
    }

    pub fn peer_name(&self) -> Option<&str> {
        self.activation.peer_name()
    }

    /// Start the dial, or send the pending command again when its answer is
    /// overdue. Returns the frame to send.
    pub fn poll(&mut self, now: Instant) -> Result<Option<Vec<u8>>, DialError> {
        if !self.started {
            self.started = true;
            let test = vec![SAP, SAP, TEST | POLL_FINAL];
            return Ok(Some(self.command(test, now)));
        }
        if self.stage == DialStage::Ready {
            return Ok(None);
        }
        let Some((frame, sent_at)) = self.pending.clone() else {
            return Ok(None);
        };
        if now.duration_since(sent_at) < RETRY_INTERVAL {
            return Ok(None);
        }
        if self.sends >= MAX_SENDS {
            return Err(DialError::NoAnswer(self.stage));
        }
        self.sends += 1;
        self.pending = Some((frame.clone(), now));
        Ok(Some(frame))
    }

    fn command(&mut self, frame: Vec<u8>, now: Instant) -> Vec<u8> {
        self.sends = 1;
        self.pending = Some((frame.clone(), now));
        frame
    }

    fn local_xid(&mut self, prepared: Result<Xid3, ActivationError>) -> Result<Xid3, DialError> {
        let xid = prepared.map_err(DialError::Activation)?;
        self.activation
            .confirm_sent(&xid)
            .map_err(DialError::Activation)?;
        Ok(xid)
    }

    fn frame(response: bool, control: u8, xid: &Xid3) -> Result<Vec<u8>, DialError> {
        let mut frame = vec![SAP, SAP | u8::from(response), control];
        frame.extend_from_slice(
            &xid.encode()
                .map_err(|error| DialError::Activation(ActivationError::InvalidPeer(error)))?,
        );
        Ok(frame)
    }

    /// Process one Type 1 PDU from the guest. Returns the frame to send.
    pub fn on_pdu(&mut self, pdu: &[u8], now: Instant) -> Result<Option<Vec<u8>>, DialError> {
        if pdu.len() < 3 || pdu[0] != SAP || pdu[1] & !1 != SAP {
            return Ok(None);
        }
        let response = pdu[1] & 1 != 0;
        let control = pdu[2];
        let info = &pdu[3..];
        match (control & !POLL_FINAL, response) {
            (TEST, false) => {
                let mut echo = vec![SAP, SAP | 1, control];
                echo.extend_from_slice(info);
                Ok(Some(echo))
            }
            (TEST, true) => {
                if self.stage != DialStage::Test {
                    return Ok(None);
                }
                self.stage = DialStage::NullXid;
                Ok(Some(self.command(vec![SAP, SAP, XID | POLL_FINAL], now)))
            }
            (XID, true) if info.is_empty() => {
                // A null response (as V4R4 sends): offer the local XID3.
                if self.stage != DialStage::NullXid {
                    return Ok(None);
                }
                let prepared = self.activation.on_null_xid();
                let xid = self.local_xid(prepared)?;
                self.stage = DialStage::Exchange;
                let frame = Self::frame(false, XID | POLL_FINAL, &xid)?;
                Ok(Some(self.command(frame, now)))
            }
            (XID, true) => {
                if !matches!(self.stage, DialStage::NullXid | DialStage::Exchange) {
                    return Ok(None);
                }
                let xid = self.peer_xid3(info)?;
                if self.activation.phase() == Phase::ReadyForSabme {
                    // Its proceeding response completes the exchange.
                    self.complete();
                    return Ok(None);
                }
                self.stage = DialStage::Exchange;
                let frame = Self::frame(false, XID | POLL_FINAL, &xid)?;
                Ok(Some(self.command(frame, now)))
            }
            (XID, false) => {
                let ready = self.activation.phase() == Phase::ReadyForSabme;
                if ready && self.replied_after_ready {
                    return Ok(None);
                }
                let xid = if info.is_empty() {
                    if ready {
                        return Ok(None);
                    }
                    let prepared = self.activation.on_null_xid();
                    self.local_xid(prepared)?
                } else {
                    self.peer_xid3(info)?
                };
                if ready {
                    self.replied_after_ready = true;
                }
                if self.activation.phase() == Phase::ReadyForSabme {
                    self.complete();
                } else if self.stage == DialStage::Test {
                    // The guest is calling too: continue as the exchange.
                    self.stage = DialStage::Exchange;
                    self.pending = None;
                }
                Ok(Some(Self::frame(true, control, &xid)?))
            }
            _ => Ok(None),
        }
    }

    fn peer_xid3(&mut self, info: &[u8]) -> Result<Xid3, DialError> {
        let prepared = self.activation.on_peer_xid(info);
        let xid = self.local_xid(prepared)?;
        self.peer = Xid3::decode(info).ok();
        Ok(xid)
    }

    fn complete(&mut self) {
        self.stage = DialStage::Ready;
        self.pending = None;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        xid3::{ExchangeState, Role},
        xid3_local::LocalLlcProfile,
    };

    fn xid(cp: &str, node: [u8; 4], role: Role) -> Xid3 {
        LocalLlcProfile {
            cp_name: cp.into(),
            station_name: "STN".into(),
            node_id: node,
            tg_number: 1,
            max_receive_btu: 1496,
            max_iframes_before_ack: 7,
            role,
        }
        .build()
        .unwrap()
    }

    fn router() -> Xid3Dialer {
        Xid3Dialer::new(xid("SNUSNU.SVC", [0xff, 0xf1, 0x23, 0x46], Role::Secondary)).unwrap()
    }

    fn guest(state: ExchangeState, role: Role) -> Vec<u8> {
        let mut guest = xid("CYBER.SLONKY", [0x00, 0x0a, 0xbc, 0xde], Role::Primary);
        guest.set_role(role);
        guest.set_exchange_state(state);
        guest.encode().unwrap()
    }

    fn response(info: &[u8]) -> Vec<u8> {
        let mut pdu = vec![4, 5, 0xbf];
        pdu.extend_from_slice(info);
        pdu
    }

    fn decoded(frame: &[u8]) -> Xid3 {
        Xid3::decode(&frame[3..]).unwrap()
    }

    #[test]
    fn dials_with_test_then_null_xid_then_proceeding_xid3() {
        let now = Instant::now();
        let mut dial = router();
        assert_eq!(dial.poll(now).unwrap(), Some(vec![4, 4, 0xf3]));
        assert_eq!(dial.poll(now).unwrap(), None);
        let null = dial.on_pdu(&[4, 5, 0xf3], now).unwrap().unwrap();
        assert_eq!(null, [4, 4, 0xbf]);
        // The guest answers the null XID with its prenegotiation XID3.
        let pre = guest(ExchangeState::Prenegotiation, Role::Negotiable);
        let ours = dial.on_pdu(&response(&pre), now).unwrap().unwrap();
        assert_eq!(&ours[..3], &[4, 4, 0xbf]);
        let ours = decoded(&ours);
        assert_eq!(ours.cp_name().unwrap(), "SNUSNU.SVC");
        assert_eq!(ours.exchange_state(), ExchangeState::NegotiationProceeding);
        assert_eq!(ours.role(), Ok(Role::Secondary));
        assert!(!dial.ready());
        let proceeding = guest(ExchangeState::NegotiationProceeding, Role::Primary);
        assert_eq!(dial.on_pdu(&response(&proceeding), now).unwrap(), None);
        assert!(dial.ready());
        assert_eq!(dial.peer_name(), Some("CYBER.SLONKY"));
        assert_eq!(dial.peer_xid().unwrap().max_receive_btu(), 1496);
    }

    #[test]
    fn null_response_gets_the_local_prenegotiation_xid3() {
        let now = Instant::now();
        let mut dial = router();
        dial.poll(now).unwrap();
        dial.on_pdu(&[4, 5, 0xf3], now).unwrap();
        let ours = dial.on_pdu(&[4, 5, 0xbf], now).unwrap().unwrap();
        assert_eq!(&ours[..3], &[4, 4, 0xbf]);
        assert_eq!(
            decoded(&ours).exchange_state(),
            ExchangeState::Prenegotiation
        );
        let pre = guest(ExchangeState::Prenegotiation, Role::Negotiable);
        let ours = dial.on_pdu(&response(&pre), now).unwrap().unwrap();
        assert_eq!(
            decoded(&ours).exchange_state(),
            ExchangeState::NegotiationProceeding
        );
        let proceeding = guest(ExchangeState::NegotiationProceeding, Role::Primary);
        dial.on_pdu(&response(&proceeding), now).unwrap();
        assert!(dial.ready());
    }

    #[test]
    fn crossing_guest_xid_commands_are_answered() {
        let now = Instant::now();
        let mut dial = router();
        dial.poll(now).unwrap();
        let mut command = vec![4, 4, 0xbf];
        command.extend(guest(ExchangeState::Prenegotiation, Role::Negotiable));
        let answer = dial.on_pdu(&command, now).unwrap().unwrap();
        assert_eq!(&answer[..3], &[4, 5, 0xbf]);
        assert_eq!(dial.stage(), DialStage::Exchange);
        let mut command = vec![4, 4, 0xbf];
        command.extend(guest(ExchangeState::NegotiationProceeding, Role::Primary));
        let answer = dial.on_pdu(&command, now).unwrap().unwrap();
        assert_eq!(&answer[..3], &[4, 5, 0xbf]);
        assert!(dial.ready());
        // A TEST command is echoed as a response.
        assert_eq!(
            dial.on_pdu(&[4, 4, 0xf3, 1, 2], now).unwrap(),
            Some(vec![4, 5, 0xf3, 1, 2])
        );
    }

    #[test]
    fn unanswered_commands_are_retried_then_fail() {
        let start = Instant::now();
        let mut dial = router();
        let first = dial.poll(start).unwrap().unwrap();
        let mut at = start;
        for _ in 1..MAX_SENDS {
            at += RETRY_INTERVAL;
            assert_eq!(dial.poll(at).unwrap(), Some(first.clone()));
        }
        at += RETRY_INTERVAL;
        assert_eq!(dial.poll(at), Err(DialError::NoAnswer(DialStage::Test)));
    }

    #[test]
    fn incompatible_guest_role_fails_the_dial() {
        let now = Instant::now();
        let mut dial = router();
        dial.poll(now).unwrap();
        dial.on_pdu(&[4, 5, 0xf3], now).unwrap();
        let secondary = guest(ExchangeState::Prenegotiation, Role::Secondary);
        assert!(matches!(
            dial.on_pdu(&response(&secondary), now),
            Err(DialError::Activation(_))
        ));
    }
}
