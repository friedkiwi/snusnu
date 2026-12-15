//! Verified local LLC identities for the automatic LLC/WebSocket bridge.
//!
//! The listener knows a guest MAC before it knows an SNA identity. An XID3
//! supplied by that guest establishes the CP; a later native session parser
//! establishes each LU. Only those observations can be announced upstream.

use crate::{
    config::{parse_cp, ConfiguredLuType},
    registered_lus::{with_registered, RegisteredLus},
    remote::AutoWsHub,
    routing::PortId,
};
use router_core::{
    route_registry::{LuType, RouteKey, RouteRecord},
    session::QualifiedName,
};
use std::{collections::HashMap, io};
use transport_ws::wire;

#[cfg(test)]
use crate::routing::RouteAddress;
#[cfg(test)]
use std::collections::HashSet;

#[derive(Clone)]
struct LocalLlcIdentity {
    interface: String,
    guest_mac: [u8; 6],
    cp: Option<wire::SnaName>,
    // Qualified LU types come from configured hints after exact XID CP proof
    // or from a validated BIND. Generic observations carry no LU type.
    lus: HashMap<(String, String), Vec<i32>>,
    expected_cp: Option<wire::SnaName>,
    configured_lus: HashMap<(String, String), Vec<i32>>,
}

/// The local side of automatic LLC-to-WebSocket routing. The upstream
/// directory remains owned by the WebSocket adapter and is never copied into
/// local exports.
#[derive(Default)]
pub(crate) struct AutoLlcWsBridge {
    local: HashMap<PortId, LocalLlcIdentity>,
    /// LUs end nodes registered with SNUSNU.SVC, by hosting CP. They count
    /// on the attachment whose observed CP hosts them.
    registered: RegisteredLus,
}

#[derive(Clone, Debug)]
pub(crate) struct IncomingLlcSelection {
    pub(crate) attachment: PortId,
    pub(crate) interface: String,
    pub(crate) guest_mac: [u8; 6],
    pub(crate) proxy_mac: [u8; 6],
}

impl AutoLlcWsBridge {
    /// The complete verified snapshot for one LLC attachment. Configured LU
    /// hints enter only after this attachment's CP has been observed.
    pub(crate) fn route_records(&self, id: &PortId) -> io::Result<Vec<RouteRecord>> {
        let local = self
            .local
            .get(id)
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "unknown LLC attachment"))?;
        let Some(cp) = &local.cp else {
            return Ok(Vec::new());
        };
        let hosting_cp = qualified_name(cp)?;
        let mut records = vec![RouteRecord::from(RouteKey::ControlPoint(
            hosting_cp.clone(),
        ))];
        for ((netid, name), types) in &local.lus {
            let lu = QualifiedName::new(netid, name).map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidData, "invalid observed LLC LU")
            })?;
            records.push(RouteRecord {
                key: RouteKey::LogicalUnit {
                    lu,
                    hosting_cp: hosting_cp.clone(),
                },
                supported_types: types
                    .iter()
                    .map(|kind| registry_lu_type(*kind))
                    .collect::<io::Result<Vec<_>>>()?,
            });
        }
        Ok(with_registered(records, &self.registered))
    }

    /// Replace the LUs end nodes registered with SNUSNU.SVC. Returns whether
    /// they changed.
    ///
    /// An LU its end node withdraws (Delete, or the end of its CP-CP
    /// sessions) also leaves the LUs learned from the guest's BINDs on the
    /// attachment of that CP: otherwise a session the guest once bound as
    /// that LU would keep it published after the Delete. Configured LUs and
    /// the CP's own name stay.
    pub(crate) fn set_registered(&mut self, registered: &RegisteredLus) -> bool {
        if self.registered == *registered {
            return false;
        }
        for (cp, lus) in &self.registered {
            let kept = registered.get(cp);
            for lu in lus
                .iter()
                .filter(|lu| kept.is_none_or(|kept| !kept.contains(*lu)))
            {
                for local in self.local.values_mut() {
                    let Some(observed) = &local.cp else { continue };
                    if (&observed.netid, &observed.name) != (&cp.0, &cp.1)
                        || (&lu.0, &lu.1) == (&cp.0, &cp.1)
                        || (local.cp == local.expected_cp && local.configured_lus.contains_key(lu))
                    {
                        continue;
                    }
                    local.lus.remove(lu);
                }
            }
        }
        self.registered = registered.clone();
        true
    }

    fn registered_at(&self, local: &LocalLlcIdentity, lu: &wire::SnaName) -> bool {
        local.cp.as_ref().is_some_and(|cp| {
            self.registered
                .get(&(cp.netid.clone(), cp.name.clone()))
                .is_some_and(|lus| lus.contains(&(lu.netid.clone(), lu.name.clone())))
        })
    }

    /// Local directory entries remain available even when their NETID is not
    /// eligible for publication on this concentrator connection.
    #[cfg(test)]
    pub(crate) fn local_addresses(&self, id: &PortId) -> Vec<RouteAddress> {
        let Some(local) = self.local.get(id) else {
            return Vec::new();
        };
        let mut addresses = Vec::new();
        if let Some(cp) = &local.cp {
            addresses.push(RouteAddress::ControlPoint {
                netid: cp.netid.clone(),
                name: cp.name.clone(),
            });
            for (netid, name) in local.lus.keys() {
                addresses.push(RouteAddress::LogicalUnit {
                    netid: netid.clone(),
                    cp: Some(cp.name.clone()),
                    name: name.clone(),
                });
            }
        }
        addresses
    }

    pub(crate) fn observed_cp(&self, id: &PortId) -> Option<&wire::SnaName> {
        self.local.get(id)?.cp.as_ref()
    }
    pub(crate) fn register(
        &mut self,
        id: PortId,
        interface: String,
        guest_mac: [u8; 6],
    ) -> io::Result<()> {
        if self.local.contains_key(&id)
            || self
                .local
                .values()
                .any(|entry| entry.interface == interface && entry.guest_mac == guest_mac)
        {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "duplicate local LLC attachment",
            ));
        }
        self.local.insert(
            id,
            LocalLlcIdentity {
                interface,
                guest_mac,
                cp: None,
                lus: HashMap::new(),
                expected_cp: None,
                configured_lus: HashMap::new(),
            },
        );
        Ok(())
    }

    /// Install operator LU hints. They become reachable only after XID3 on
    /// this attachment proves the exact expected CP. The caller passes the
    /// config's explicit LU type declarations; unspecified types stay empty.
    pub(crate) fn configure_lu_hints(
        &mut self,
        id: &PortId,
        expected_cp: &str,
        lus: &[String],
        lu_types: &HashMap<String, Vec<ConfiguredLuType>>,
    ) -> io::Result<()> {
        let cp = parse_cp(expected_cp)?;
        let mut configured_lus = HashMap::new();
        for lu in lus {
            let name = parse_cp(lu)?;
            if name.netid != cp.netid {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "configured LLC LU is outside expected CP NETID",
                ));
            }
            let types = lu_types
                .get(lu)
                .map(|types| types.iter().map(|kind| kind.wire_value()).collect())
                .unwrap_or_else(|| vec![wire::LuType::LuType62 as i32]);
            configured_lus.insert((name.netid, name.name), types);
        }
        let local = self
            .local
            .get_mut(id)
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "LLC attachment is absent"))?;
        local.expected_cp = Some(cp.clone());
        local.configured_lus = configured_lus;
        if local.cp.as_ref() == Some(&cp) {
            local.lus.extend(local.configured_lus.clone());
            add_cp_location(local);
        }
        Ok(())
    }

    /// An observed CP is accepted only from the registered local attachment.
    /// A changed CP withdraws all LUs learned under the old CP.
    pub(crate) fn observe_cp(&mut self, id: &PortId, name: &str) -> io::Result<bool> {
        let cp = parse_cp(name)?;
        let local = self
            .local
            .get_mut(id)
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "LLC attachment is absent"))?;
        if local.cp.as_ref() == Some(&cp) {
            return Ok(false);
        }
        if let Some(previous) = &local.cp {
            tracing::warn!(attachment = %id.0,
                old_cp = %format_name(previous), new_cp = %format_name(&cp),
                "guest LLC CP changed; withdrawing previously observed LUs");
        }
        local.cp = Some(cp);
        local.lus.clear();
        if local.cp == local.expected_cp {
            local.lus.extend(local.configured_lus.clone());
        }
        add_cp_location(local);
        Ok(true)
    }

    /// Remove live identity learned on this LLC association while retaining
    /// configuration hints for the next dialout. Stale CP/LU evidence must
    /// never remain in the local directory or an upstream announcement.
    pub(crate) fn withdraw(&mut self, id: &PortId) -> io::Result<bool> {
        let local = self
            .local
            .get_mut(id)
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "LLC attachment is absent"))?;
        let changed = local.cp.take().is_some() || !local.lus.is_empty();
        local.lus.clear();
        Ok(changed)
    }

    /// Call only after a native BIND has established the LU on this guest's
    /// private association. Only the CP's own name is implied (see
    /// add_cp_location).
    pub(crate) fn observe_bound_lu(&mut self, id: &PortId, name: &str) -> io::Result<bool> {
        self.observe_bound_lu_typed(id, name, None)
    }

    /// Use only when a native session parser has validated a user LU 6.2
    /// BIND for this exact attachment. A generic LU observation must not
    /// claim SessionV1 capability.
    pub(crate) fn observe_bound_lu62(&mut self, id: &PortId, name: &str) -> io::Result<bool> {
        self.observe_bound_lu_typed(id, name, Some(wire::LuType::LuType62 as i32))
    }

    fn observe_bound_lu_typed(
        &mut self,
        id: &PortId,
        name: &str,
        lu_type: Option<i32>,
    ) -> io::Result<bool> {
        let lu = parse_cp(name)?;
        let local = self
            .local
            .get_mut(id)
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "LLC attachment is absent"))?;
        let cp = local.cp.as_ref().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::PermissionDenied,
                "LLC CP has not been observed",
            )
        })?;
        if lu.netid != cp.netid {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "LU {} is outside observed CP NETID {}",
                    format_name(&lu),
                    cp.netid
                ),
            ));
        }
        let key = (lu.netid, lu.name);
        match local.lus.get_mut(&key) {
            Some(existing) if lu_type.is_some_and(|kind| !existing.contains(&kind)) => {
                existing.push(lu_type.unwrap());
                Ok(true)
            }
            Some(_) => Ok(false),
            None => {
                local.lus.insert(key, lu_type.into_iter().collect());
                Ok(true)
            }
        }
    }

    #[cfg(test)]
    pub(crate) fn advertisements(
        &self,
        allowed_netid: &str,
    ) -> io::Result<(Vec<wire::SnaName>, Vec<wire::LuReachability>)> {
        let mut cps = Vec::new();
        let mut lus = Vec::new();
        let mut cp_names = HashSet::new();
        let mut lu_names = HashSet::new();
        for (id, local) in &self.local {
            let Some(cp) = &local.cp else { continue };
            if cp.netid != allowed_netid {
                tracing::warn!(attachment = %id.0, observed_cp = %format_name(cp),
                    assigned_netid = allowed_netid,
                    "local LLC identity excluded from upstream announcement: NETID mismatch");
                continue;
            }
            if !cp_names.insert((cp.netid.clone(), cp.name.clone())) {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    format!(
                        "local CP {} is observed on multiple LLC attachments",
                        format_name(cp)
                    ),
                ));
            }
            cps.push(cp.clone());
            for ((netid, name), types) in &local.lus {
                if !lu_names.insert((netid.clone(), name.clone())) {
                    return Err(io::Error::new(
                        io::ErrorKind::AlreadyExists,
                        format!("local LU {netid}.{name} is observed on multiple LLC attachments"),
                    ));
                }
                lus.push(crate::remote::lu_export(
                    wire::SnaName {
                        netid: netid.clone(),
                        name: name.clone(),
                    },
                    cp.clone(),
                    types.clone(),
                ));
            }
        }
        cps.sort_by(|a, b| (&a.netid, &a.name).cmp(&(&b.netid, &b.name)));
        lus.sort_by(|a, b| {
            let a = a.lu.as_ref().expect("constructed LU");
            let b = b.lu.as_ref().expect("constructed LU");
            (&a.netid, &a.name).cmp(&(&b.netid, &b.name))
        });
        Ok((cps, lus))
    }

    /// Resolve a concentrator-initiated CP/LU circuit to one local LLC guest
    /// and the managed source MAC that guest recognizes as its remote peer.
    /// The caller reserves that proxy MAC on the listener before opening the
    /// private outbound LLC endpoint and accepting the incoming circuit.
    pub(crate) fn incoming_selection(
        &self,
        hub: &AutoWsHub,
        open: &wire::IncomingOpen,
    ) -> io::Result<IncomingLlcSelection> {
        let target_ref = open.target.as_ref().ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "incoming circuit has no target")
        })?;
        let target = hub.local_route(target_ref).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotFound,
                "incoming target is not published locally",
            )
        })?;
        let attachment =
            self.select_local_resource(target.resource.as_ref().ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "incoming target has no SNA resource",
                )
            })?)?;
        let source_ref = open.source_route.as_ref().ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "incoming circuit has no source")
        })?;
        if source_ref.router_id != open.source_router_id {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "incoming source router ID differs from source route",
            ));
        }
        let source = hub.remote_route(source_ref).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotFound,
                "incoming source route is not current",
            )
        })?;
        let source_cp = match source.resource.as_ref() {
            Some(wire::route_export::Resource::ControlPoint(cp)) => cp,
            Some(wire::route_export::Resource::LogicalUnit(lu)) => {
                lu.hosting_cp.as_ref().ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        "incoming LU source has no hosting CP",
                    )
                })?
            }
            None => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "incoming source route has no SNA resource",
                ))
            }
        };
        let proxy_mac = hub.managed_mac_for_cp(source_cp)?.ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotFound,
                format!(
                    "incoming source CP {} has no managed proxy MAC",
                    format_name(source_cp)
                ),
            )
        })?;
        let local = self
            .local
            .get(&attachment)
            .expect("selected registered attachment");
        Ok(IncomingLlcSelection {
            attachment,
            interface: local.interface.clone(),
            guest_mac: local.guest_mac,
            proxy_mac,
        })
    }

    pub(crate) fn select_local_resource(
        &self,
        resource: &wire::route_export::Resource,
    ) -> io::Result<PortId> {
        match resource {
            wire::route_export::Resource::ControlPoint(cp) => self.select_cp(cp),
            wire::route_export::Resource::LogicalUnit(lu) => {
                let name = lu.lu.as_ref().ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidData, "LU target has no name")
                })?;
                let attachment = self.select_lu(name)?;
                if let Some(host) = &lu.hosting_cp {
                    if self.select_cp(host)? != attachment {
                        return Err(io::Error::new(
                            io::ErrorKind::PermissionDenied,
                            "LU target hosting CP belongs to another local attachment",
                        ));
                    }
                }
                Ok(attachment)
            }
        }
    }

    pub(crate) fn select_cp(&self, cp: &wire::SnaName) -> io::Result<PortId> {
        self.select(|local| local.cp.as_ref() == Some(cp), &format_name(cp))
    }

    pub(crate) fn select_lu(&self, lu: &wire::SnaName) -> io::Result<PortId> {
        self.select(
            |local| {
                local.lus.contains_key(&(lu.netid.clone(), lu.name.clone()))
                    || self.registered_at(local, lu)
            },
            &format_name(lu),
        )
    }

    fn select(
        &self,
        matches: impl Fn(&LocalLlcIdentity) -> bool,
        identity: &str,
    ) -> io::Result<PortId> {
        let mut found = self
            .local
            .iter()
            .filter_map(|(id, local)| matches(local).then_some(id));
        let first = found.next().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotFound,
                format!("local LLC identity {identity} is not observed"),
            )
        })?;
        if found.next().is_some() {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                format!("local LLC identity {identity} is ambiguous"),
            ));
        }
        Ok(first.clone())
    }
}

fn format_name(name: &wire::SnaName) -> String {
    format!("{}.{}", name.netid, name.name)
}

fn qualified_name(name: &wire::SnaName) -> io::Result<QualifiedName> {
    QualifiedName::new(&name.netid, &name.name)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid observed LLC CP"))
}

fn registry_lu_type(kind: i32) -> io::Result<LuType> {
    match kind {
        x if x == wire::LuType::LuType0 as i32 => Ok(LuType::Lu0),
        x if x == wire::LuType::LuType1 as i32 => Ok(LuType::Lu1),
        x if x == wire::LuType::LuType2 as i32 => Ok(LuType::Lu2),
        x if x == wire::LuType::LuType3 as i32 => Ok(LuType::Lu3),
        x if x == wire::LuType::LuType4 as i32 => Ok(LuType::Lu4),
        x if x == wire::LuType::LuType61 as i32 => Ok(LuType::Lu61),
        x if x == wire::LuType::LuType62 as i32 => Ok(LuType::Lu62),
        x if x == wire::LuType::LuType7 as i32 => Ok(LuType::Lu7),
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unsupported observed LLC LU type",
        )),
    }
}

/// An OS/400 node on an APPN link always accepts LU 6.2 sessions for its
/// control-point name: LCLCPNAME is one of its local location names
/// (AS/400 APPN Support, SC41-3407-01, 2.4.3.3). Publishing it lets the
/// concentrator reach a guest that has not yet bound a session itself.
fn add_cp_location(local: &mut LocalLlcIdentity) {
    let Some(cp) = &local.cp else {
        return;
    };
    let lu62 = wire::LuType::LuType62 as i32;
    let types = local
        .lus
        .entry((cp.netid.clone(), cp.name.clone()))
        .or_default();
    if !types.contains(&lu62) {
        types.push(lu62);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The LUs besides each CP's own location (see add_cp_location).
    fn other_lus(lus: Vec<wire::LuReachability>) -> Vec<wire::LuReachability> {
        lus.into_iter()
            .filter(|lu| lu.lu != lu.hosting_cp)
            .collect()
    }

    #[test]
    fn observed_cp_is_published_as_an_lu62_location() {
        let mut bridge = AutoLlcWsBridge::default();
        let id = PortId::new("peer");
        bridge
            .register(id.clone(), "tap0".into(), [2, 0, 0, 0, 0, 1])
            .unwrap();
        bridge.observe_cp(&id, "SOLNET.S1044444").unwrap();
        let (_, lus) = bridge.advertisements("SOLNET").unwrap();
        assert_eq!(lus.len(), 1);
        assert_eq!(lus[0].lu, Some(parse_cp("SOLNET.S1044444").unwrap()));
        assert_eq!(lus[0].supported_types, vec![wire::LuType::LuType62 as i32]);
        assert_eq!(
            bridge
                .select_lu(&parse_cp("SOLNET.S1044444").unwrap())
                .unwrap(),
            id
        );
        // A later BIND naming the CP adds nothing; a changed CP moves it.
        assert!(!bridge.observe_bound_lu62(&id, "SOLNET.S1044444").unwrap());
        bridge.observe_cp(&id, "SOLNET.OTHER").unwrap();
        let (_, lus) = bridge.advertisements("SOLNET").unwrap();
        assert_eq!(lus.len(), 1);
        assert_eq!(lus[0].lu, Some(parse_cp("SOLNET.OTHER").unwrap()));
        assert!(bridge.withdraw(&id).unwrap());
        assert!(bridge.advertisements("SOLNET").unwrap().1.is_empty());
    }

    #[test]
    fn exports_only_observed_local_names_in_assigned_netid() {
        let mut bridge = AutoLlcWsBridge::default();
        let alice = PortId::new("alice");
        let bob = PortId::new("bob");
        bridge
            .register(alice.clone(), "tap0".into(), [2, 0, 0, 0, 0, 1])
            .unwrap();
        bridge
            .register(bob.clone(), "tap1".into(), [2, 0, 0, 0, 0, 2])
            .unwrap();
        assert_eq!(bridge.advertisements("NETA").unwrap().0.len(), 0);
        assert_eq!(
            bridge
                .observe_bound_lu(&alice, "NETA.LUA")
                .unwrap_err()
                .kind(),
            io::ErrorKind::PermissionDenied
        );
        bridge.observe_cp(&alice, "NETA.CPA").unwrap();
        bridge.observe_bound_lu(&alice, "NETA.LUA").unwrap();
        bridge.observe_cp(&bob, "NETB.CPB").unwrap();
        bridge.observe_bound_lu(&bob, "NETB.LUB").unwrap();
        let (cps, lus) = bridge.advertisements("NETA").unwrap();
        let lus = other_lus(lus);
        assert_eq!(cps, vec![parse_cp("NETA.CPA").unwrap()]);
        assert_eq!(lus.len(), 1);
        assert_eq!(lus[0].lu, Some(parse_cp("NETA.LUA").unwrap()));
        assert_eq!(lus[0].hosting_cp, Some(parse_cp("NETA.CPA").unwrap()));
        assert!(lus[0].supported_types.is_empty());
        assert!(bridge.observe_bound_lu62(&alice, "NETA.LUA").unwrap());
        assert!(!bridge.observe_bound_lu(&alice, "NETA.LUA").unwrap());
        let typed_lus = other_lus(bridge.advertisements("NETA").unwrap().1);
        assert_eq!(
            typed_lus[0].supported_types,
            vec![wire::LuType::LuType62 as i32]
        );
        assert_eq!(
            bridge.select_cp(&parse_cp("NETB.CPB").unwrap()).unwrap(),
            bob
        );
        assert_eq!(
            bridge.select_lu(&parse_cp("NETA.LUA").unwrap()).unwrap(),
            alice
        );
    }

    #[test]
    fn configured_lu62_hint_requires_exact_live_xid_cp_and_withdraws_on_change() {
        let mut bridge = AutoLlcWsBridge::default();
        let id = PortId::new("peer");
        bridge
            .register(id.clone(), "tap0".into(), [2, 0, 0, 0, 0, 1])
            .unwrap();
        bridge
            .configure_lu_hints(
                &id,
                "SOLNET.SNAA",
                &["SOLNET.APP1".into()],
                &HashMap::from([("SOLNET.APP1".into(), vec![ConfiguredLuType::Lu6_2])]),
            )
            .unwrap();
        assert!(bridge.advertisements("SOLNET").unwrap().1.is_empty());
        bridge.observe_cp(&id, "SOLNET.OTHER").unwrap();
        assert!(other_lus(bridge.advertisements("SOLNET").unwrap().1).is_empty());
        bridge.observe_cp(&id, "SOLNET.SNAA").unwrap();
        let lus = other_lus(bridge.advertisements("SOLNET").unwrap().1);
        assert_eq!(lus.len(), 1);
        assert_eq!(lus[0].lu, Some(parse_cp("SOLNET.APP1").unwrap()));
        assert_eq!(lus[0].supported_types, vec![wire::LuType::LuType62 as i32]);
        bridge.observe_cp(&id, "SOLNET.OTHER").unwrap();
        assert!(other_lus(bridge.advertisements("SOLNET").unwrap().1).is_empty());
    }

    #[test]
    fn disconnect_withdraws_cp_and_lu_but_reuses_configured_hint_on_new_xid() {
        let mut bridge = AutoLlcWsBridge::default();
        let id = PortId::new("dialout-peer");
        bridge
            .register(id.clone(), "tap0".into(), [2, 0, 0, 0, 0, 1])
            .unwrap();
        bridge
            .configure_lu_hints(&id, "SOLNET.SNAA", &["SOLNET.APP1".into()], &HashMap::new())
            .unwrap();
        bridge.observe_cp(&id, "SOLNET.SNAA").unwrap();
        assert_eq!(
            other_lus(bridge.advertisements("SOLNET").unwrap().1).len(),
            1
        );
        assert!(bridge.withdraw(&id).unwrap());
        assert!(bridge.advertisements("SOLNET").unwrap().0.is_empty());
        assert!(bridge.local_addresses(&id).is_empty());
        assert!(!bridge.withdraw(&id).unwrap());
        bridge.observe_cp(&id, "SOLNET.SNAA").unwrap();
        assert_eq!(
            other_lus(bridge.advertisements("SOLNET").unwrap().1).len(),
            1
        );
    }

    #[test]
    fn configured_lu_defaults_to_lu62_but_explicit_lu4_does_not_claim_it() {
        let mut bridge = AutoLlcWsBridge::default();
        let id = PortId::new("peer");
        bridge
            .register(id.clone(), "tap0".into(), [2, 0, 0, 0, 0, 1])
            .unwrap();
        bridge
            .configure_lu_hints(
                &id,
                "SOLNET.SNAA",
                &["SOLNET.APPC".into(), "SOLNET.DATA".into()],
                &HashMap::from([("SOLNET.DATA".into(), vec![ConfiguredLuType::Lu4])]),
            )
            .unwrap();
        bridge.observe_cp(&id, "SOLNET.SNAA").unwrap();
        let (_, lus) = bridge.advertisements("SOLNET").unwrap();
        let appc = lus
            .iter()
            .find(|lu| lu.lu == Some(parse_cp("SOLNET.APPC").unwrap()))
            .unwrap();
        assert_eq!(appc.supported_types, vec![wire::LuType::LuType62 as i32]);
        let data = lus
            .iter()
            .find(|lu| lu.lu == Some(parse_cp("SOLNET.DATA").unwrap()))
            .unwrap();
        assert_eq!(data.supported_types, vec![wire::LuType::LuType4 as i32]);
    }

    #[test]
    fn changing_cp_withdraws_old_lu_and_duplicate_names_are_rejected() {
        let mut bridge = AutoLlcWsBridge::default();
        let a = PortId::new("a");
        let b = PortId::new("b");
        bridge
            .register(a.clone(), "tap0".into(), [2, 0, 0, 0, 0, 1])
            .unwrap();
        bridge
            .register(b.clone(), "tap0".into(), [2, 0, 0, 0, 0, 2])
            .unwrap();
        bridge.observe_cp(&a, "NETA.CPA").unwrap();
        bridge.observe_bound_lu(&a, "NETA.LUA").unwrap();
        assert_eq!(
            bridge.observe_bound_lu(&a, "NETB.LUB").unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
        bridge.observe_cp(&a, "NETA.CPX").unwrap();
        assert_eq!(
            bridge
                .select_lu(&parse_cp("NETA.LUA").unwrap())
                .unwrap_err()
                .kind(),
            io::ErrorKind::NotFound
        );
        bridge.observe_cp(&b, "NETA.CPX").unwrap();
        assert_eq!(
            bridge.advertisements("NETA").unwrap_err().kind(),
            io::ErrorKind::AlreadyExists
        );
        assert_eq!(
            bridge
                .select_cp(&parse_cp("NETA.CPX").unwrap())
                .unwrap_err()
                .kind(),
            io::ErrorKind::AlreadyExists
        );
    }

    #[test]
    fn incoming_lu_must_belong_to_its_observed_hosting_cp() {
        let mut bridge = AutoLlcWsBridge::default();
        let alice = PortId::new("alice");
        let bob = PortId::new("bob");
        bridge
            .register(alice.clone(), "tap0".into(), [2, 0, 0, 0, 0, 1])
            .unwrap();
        bridge
            .register(bob.clone(), "tap1".into(), [2, 0, 0, 0, 0, 2])
            .unwrap();
        bridge.observe_cp(&alice, "NETA.CPA").unwrap();
        bridge.observe_bound_lu(&alice, "NETA.LUA").unwrap();
        bridge.observe_cp(&bob, "NETA.CPB").unwrap();
        let resource = wire::route_export::Resource::LogicalUnit(wire::LuReachability {
            lu: Some(parse_cp("NETA.LUA").unwrap()),
            hosting_cp: Some(parse_cp("NETA.CPA").unwrap()),
            supported_types: Vec::new(),
        });
        assert_eq!(bridge.select_local_resource(&resource).unwrap(), alice);
        let wrong_host = wire::route_export::Resource::LogicalUnit(wire::LuReachability {
            lu: Some(parse_cp("NETA.LUA").unwrap()),
            hosting_cp: Some(parse_cp("NETA.CPB").unwrap()),
            supported_types: Vec::new(),
        });
        assert_eq!(
            bridge
                .select_local_resource(&wrong_host)
                .unwrap_err()
                .kind(),
            io::ErrorKind::PermissionDenied
        );
    }

    #[test]
    fn registered_lus_follow_their_observed_cp() {
        let mut bridge = AutoLlcWsBridge::default();
        let alice = PortId::new("alice");
        bridge
            .register(alice.clone(), "tap0".into(), [2, 0, 0, 0, 0, 1])
            .unwrap();
        let mut registered = RegisteredLus::new();
        registered.insert(
            ("NETA".into(), "CPA".into()),
            [("NETA".into(), "APP1".into())].into(),
        );
        assert!(bridge.set_registered(&registered));
        assert!(!bridge.set_registered(&registered));
        let app1 = parse_cp("NETA.APP1").unwrap();
        // Not before the attachment's CP is observed.
        assert!(bridge.route_records(&alice).unwrap().is_empty());
        assert!(bridge.select_lu(&app1).is_err());
        bridge.observe_cp(&alice, "NETA.CPA").unwrap();
        let records = bridge.route_records(&alice).unwrap();
        assert!(records.iter().any(|record| record.key
            == RouteKey::LogicalUnit {
                lu: "NETA.APP1".parse().unwrap(),
                hosting_cp: "NETA.CPA".parse().unwrap(),
            }
            && record.supported_types == vec![LuType::Lu62]));
        let resource = wire::route_export::Resource::LogicalUnit(wire::LuReachability {
            lu: Some(app1.clone()),
            hosting_cp: Some(parse_cp("NETA.CPA").unwrap()),
            supported_types: vec![wire::LuType::LuType62 as i32],
        });
        assert_eq!(bridge.select_local_resource(&resource).unwrap(), alice);
        // A changed CP, or a withdrawn registration, removes it.
        bridge.observe_cp(&alice, "NETA.CPB").unwrap();
        assert!(bridge.select_lu(&app1).is_err());
        bridge.observe_cp(&alice, "NETA.CPA").unwrap();
        assert!(bridge.set_registered(&RegisteredLus::new()));
        assert!(bridge.select_lu(&app1).is_err());
    }

    #[test]
    fn withdrawn_registered_lus_leave_the_lus_learned_from_binds() {
        let mut bridge = AutoLlcWsBridge::default();
        let alice = PortId::new("alice");
        bridge
            .register(alice.clone(), "tap0".into(), [2, 0, 0, 0, 0, 1])
            .unwrap();
        bridge
            .configure_lu_hints(&alice, "NETA.CPA", &["NETA.HINT".into()], &HashMap::new())
            .unwrap();
        bridge.observe_cp(&alice, "NETA.CPA").unwrap();
        let registered = |lus: &[&str]| {
            let mut registered = RegisteredLus::new();
            registered.insert(
                ("NETA".into(), "CPA".into()),
                lus.iter().map(|lu| ("NETA".into(), (*lu).into())).collect(),
            );
            registered
        };
        bridge.set_registered(&registered(&["APP1", "APP2", "HINT", "CPA"]));
        // The guest binds a session as APP1 and APP2, and as an LU it never
        // registered.
        for lu in ["NETA.APP1", "NETA.APP2", "NETA.OTHER"] {
            bridge.observe_bound_lu62(&alice, lu).unwrap();
        }
        let selects =
            |bridge: &AutoLlcWsBridge, lu: &str| bridge.select_lu(&parse_cp(lu).unwrap()).is_ok();
        // A Delete of APP1: it goes, although a BIND named it.
        assert!(bridge.set_registered(&registered(&["APP2", "HINT", "CPA"])));
        assert!(!selects(&bridge, "NETA.APP1"));
        assert!(selects(&bridge, "NETA.APP2"));
        // The end of the CP-CP sessions withdraws the rest; configured LUs,
        // the CP's own name and LUs never registered stay.
        assert!(bridge.set_registered(&RegisteredLus::new()));
        assert!(!selects(&bridge, "NETA.APP2"));
        assert!(selects(&bridge, "NETA.HINT"));
        assert!(selects(&bridge, "NETA.CPA"));
        assert!(selects(&bridge, "NETA.OTHER"));
        // A later BIND for the LU learns it again.
        bridge.observe_bound_lu62(&alice, "NETA.APP1").unwrap();
        assert!(selects(&bridge, "NETA.APP1"));
    }

    #[test]
    fn registered_lus_leave_with_the_link_and_return_with_it() {
        let mut bridge = AutoLlcWsBridge::default();
        let alice = PortId::new("alice");
        bridge
            .register(alice.clone(), "tap0".into(), [2, 0, 0, 0, 0, 1])
            .unwrap();
        let mut registered = RegisteredLus::new();
        registered.insert(
            ("NETA".into(), "CPA".into()),
            [("NETA".into(), "APP1".into())].into(),
        );
        bridge.set_registered(&registered);
        bridge.observe_cp(&alice, "NETA.CPA").unwrap();
        let app1 = parse_cp("NETA.APP1").unwrap();
        let resource = wire::route_export::Resource::LogicalUnit(wire::LuReachability {
            lu: Some(app1.clone()),
            hosting_cp: Some(parse_cp("NETA.CPA").unwrap()),
            supported_types: vec![wire::LuType::LuType62 as i32],
        });
        assert_eq!(bridge.select_lu(&app1).unwrap(), alice);
        // The guest's link goes: its proof, and the LU with it.
        assert!(bridge.withdraw(&alice).unwrap());
        assert!(bridge.route_records(&alice).unwrap().is_empty());
        assert!(bridge.select_lu(&app1).is_err());
        assert!(bridge.select_local_resource(&resource).is_err());
        // It comes back while the registration persists: so does the LU.
        bridge.observe_cp(&alice, "NETA.CPA").unwrap();
        assert_eq!(bridge.select_lu(&app1).unwrap(), alice);
        assert_eq!(bridge.select_local_resource(&resource).unwrap(), alice);
    }
}
