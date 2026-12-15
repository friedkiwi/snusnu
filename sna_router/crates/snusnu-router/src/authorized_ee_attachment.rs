//! Authenticated EE adjacency lifecycle, independent of route discovery.
//!
//! This object owns only the UDP/LDLC link and its concentrator-backed CP
//! authorization. Local LLC and MPTN attachments must outlive it when their
//! own peers remain reachable.

use std::{
    io,
    time::{Duration, Instant},
};

use router_core::hpr_ip_activation::Phase;
use transport_ip_sna::ee::Datagram;

use crate::{
    auto_hpr_identity::AuthorizedEeIdentity, config::EeConfig, ee_ldlc_endpoint::EeLdlcEndpoint,
    remote::AutoWsHub,
};

pub(crate) struct AuthorizedEeAttachment {
    identity: AuthorizedEeIdentity,
    link: EeLdlcEndpoint,
    started: Instant,
}

impl AuthorizedEeAttachment {
    pub(crate) fn bind(config: &EeConfig, identity: AuthorizedEeIdentity) -> io::Result<Self> {
        let peer_identity = identity.clone();
        let mut link = EeLdlcEndpoint::bind_dynamic(config.local_ip, config.peer_ip, move |xid| {
            peer_identity.build_xids(xid, true)
        })?;
        if crate::network_node_guests() {
            link.allow_end_node_image();
        }
        Ok(Self {
            identity,
            link,
            started: Instant::now(),
        })
    }

    pub(crate) fn authorized(&self, hub: &AutoWsHub) -> io::Result<bool> {
        self.identity.still_authorized(hub)
    }

    /// After a concentrator reconnect, authorize the link by `identity`,
    /// resolved on the new connection. False, and nothing changes, when it
    /// would present a different node than the link already does.
    pub(crate) fn reauthorize(&mut self, identity: AuthorizedEeIdentity) -> bool {
        if !self.identity.presents_same(&identity) {
            return false;
        }
        self.identity = identity;
        true
    }

    pub(crate) fn local_cp(&self) -> &router_core::session::QualifiedName {
        &self.identity.local_cp
    }

    pub(crate) fn link(&self) -> &EeLdlcEndpoint {
        &self.link
    }

    pub(crate) fn tick(&mut self, now: Instant) -> io::Result<()> {
        self.link.tick(now)
    }

    pub(crate) fn poll(&mut self, now: Instant) -> io::Result<Option<Datagram>> {
        self.link.poll(now)
    }

    /// Take the EE link down (LDLC DISC) as the router stops.
    pub(crate) fn disconnect(&mut self) -> io::Result<()> {
        self.link.disconnect()
    }

    pub(crate) fn is_active(&self) -> bool {
        self.link.phase() == Phase::Active
    }

    pub(crate) fn elapsed(&self) -> Duration {
        self.started.elapsed()
    }
}
