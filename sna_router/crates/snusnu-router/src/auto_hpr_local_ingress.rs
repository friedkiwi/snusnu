//! LLC-originated sessions selected for one adjacent EE peer.
//!
//! The shared LLC owner (`HprSharedLocal`) proves the source CP and parses a
//! user BIND before it hands the session to the HPR reverse runtime as a
//! `ReadyLocalLlc`.

use crate::hpr_session_source::SessionSource;
use router_core::session::SessionIdentity;

pub(crate) struct ReadyLocalLlc {
    pub(crate) ingress_id: String,
    pub(crate) target_ee_id: String,
    pub(crate) proxy_mac: [u8; 6],
    pub(crate) identity: SessionIdentity,
    pub(crate) source: Box<dyn SessionSource>,
}
