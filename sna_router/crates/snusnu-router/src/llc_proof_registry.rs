//! Live LLC identity evidence, scoped to the association that supplied it.
//!
//! A single guest MAC can use several proxy MACs at once. Closing one LLC2
//! association must not withdraw CP/LU reachability still proved by another.
//!
//! Each LU keeps the time a BIND or a sighting last named it. One not named
//! again for the expiry period (`[learned_lus] expiry_days`) is withdrawn
//! (`expire_lus`); the CP's own name stays while its CP is proved.

use std::{
    collections::{HashMap, HashSet},
    io,
    time::Duration,
};

use router_core::session::QualifiedName;

use crate::routing::PortId;

#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub(crate) struct AssociationId {
    /// Distinguishes fabric sessions from gateway-local association numbers.
    pub(crate) origin: String,
    pub(crate) id: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct LlcProofSnapshot {
    pub(crate) cp: QualifiedName,
    pub(crate) lus: Vec<QualifiedName>,
    pub(crate) lu62: Vec<QualifiedName>,
    pub(crate) associations: Vec<AssociationId>,
}

#[derive(Default)]
struct AssociationProof {
    cp: Option<QualifiedName>,
    /// Proved LUs and when each was last named (ms since the Unix epoch).
    lus: HashMap<QualifiedName, u64>,
    lu62: HashSet<QualifiedName>,
}

pub(crate) struct LlcProofRegistry {
    attachments: HashMap<PortId, HashMap<AssociationId, AssociationProof>>,
    learned_expiry_ms: u64,
}

impl Default for LlcProofRegistry {
    fn default() -> Self {
        Self::with_learned_expiry(crate::config::default_learned_lu_expiry())
    }
}

impl LlcProofRegistry {
    pub(crate) fn with_learned_expiry(expiry: Duration) -> Self {
        Self {
            attachments: HashMap::new(),
            learned_expiry_ms: u64::try_from(expiry.as_millis()).unwrap_or(u64::MAX),
        }
    }

    fn expired(&self, seen_ms: u64, now_ms: u64) -> bool {
        now_ms.saturating_sub(seen_ms) > self.learned_expiry_ms
    }

    pub(crate) fn observe_cp(
        &mut self,
        attachment: &PortId,
        association: AssociationId,
        cp: &str,
    ) -> io::Result<()> {
        let cp = parse_name(cp)?;
        let proof = self
            .attachments
            .entry(attachment.clone())
            .or_default()
            .entry(association)
            .or_default();
        if proof.cp.as_ref() != Some(&cp) {
            proof.cp = Some(cp);
            proof.lus.clear();
            proof.lu62.clear();
        }
        Ok(())
    }

    /// A BIND (or a sighting) named `lu` on this association now.
    pub(crate) fn observe_lu(
        &mut self,
        attachment: &PortId,
        association: &AssociationId,
        lu: &str,
    ) -> io::Result<()> {
        self.observe_lu_at(attachment, association, lu, crate::local_status::now_ms())
    }

    /// `lu` was last named at `seen_ms`; a later time already recorded
    /// stays.
    pub(crate) fn observe_lu_at(
        &mut self,
        attachment: &PortId,
        association: &AssociationId,
        lu: &str,
        seen_ms: u64,
    ) -> io::Result<()> {
        let lu = parse_name(lu)?;
        let cp = self
            .attachments
            .get_mut(attachment)
            .and_then(|proofs| proofs.get_mut(association))
            .and_then(|proof| proof.cp.as_ref().map(|cp| (cp, &mut proof.lus)))
            .ok_or_else(|| invalid("LLC LU has no live CP proof on this association"))?;
        if lu.netid != cp.0.netid {
            return Err(invalid("LLC LU NETID differs from its live CP"));
        }
        let seen = cp.1.entry(lu).or_insert(seen_ms);
        *seen = (*seen).max(seen_ms);
        Ok(())
    }

    /// Install a remembered LU last named at `seen_ms`, unless its expiry
    /// period has already passed (it keeps counting across restarts and
    /// link drops). The CP's own name is always installed.
    pub(crate) fn restore_lu(
        &mut self,
        attachment: &PortId,
        association: &AssociationId,
        lu: &str,
        lu62: bool,
        seen_ms: u64,
        now_ms: u64,
    ) -> io::Result<()> {
        let is_cp = self
            .attachments
            .get(attachment)
            .and_then(|proofs| proofs.get(association))
            .and_then(|proof| proof.cp.as_ref())
            .is_some_and(|cp| parse_name(lu).is_ok_and(|lu| lu == *cp));
        if !is_cp && self.expired(seen_ms, now_ms) {
            return Ok(());
        }
        self.observe_lu_at(attachment, association, lu, seen_ms)?;
        if lu62 {
            let lu = parse_name(lu)?;
            if let Some(proof) = self
                .attachments
                .get_mut(attachment)
                .and_then(|proofs| proofs.get_mut(association))
            {
                proof.lu62.insert(lu);
            }
        }
        Ok(())
    }

    /// When each LU proved on one association was last named.
    pub(crate) fn association_seen(
        &self,
        attachment: &PortId,
        association: &AssociationId,
    ) -> HashMap<QualifiedName, u64> {
        self.attachments
            .get(attachment)
            .and_then(|proofs| proofs.get(association))
            .map(|proof| proof.lus.clone())
            .unwrap_or_default()
    }

    /// Withdraw LUs not named for the expiry period from every association;
    /// the CP's own name stays. Returns the attachments that changed.
    pub(crate) fn expire_lus(&mut self, now_ms: u64) -> Vec<PortId> {
        let expiry = self.learned_expiry_ms;
        let mut changed = Vec::new();
        for (attachment, proofs) in &mut self.attachments {
            let mut any = false;
            for proof in proofs.values_mut() {
                let cp = proof.cp.clone();
                let expired = proof
                    .lus
                    .iter()
                    .filter(|(lu, seen)| {
                        cp.as_ref() != Some(*lu) && now_ms.saturating_sub(**seen) > expiry
                    })
                    .map(|(lu, _)| lu.clone())
                    .collect::<Vec<_>>();
                for lu in expired {
                    tracing::info!(attachment = %attachment.0, lu = %lu,
                        "learned LLC LU not seen within the expiry period; withdrawn");
                    proof.lus.remove(&lu);
                    proof.lu62.remove(&lu);
                    any = true;
                }
            }
            if any {
                changed.push(attachment.clone());
            }
        }
        changed
    }

    /// The attachment and live association (not one of `stand_ins`) that
    /// prove `cp`, if any.
    pub(crate) fn live_proof_of(
        &self,
        cp: &QualifiedName,
        stand_ins: &[AssociationId],
    ) -> Option<(PortId, AssociationId)> {
        let mut attachments = self.attachments.keys().collect::<Vec<_>>();
        attachments.sort_by(|left, right| left.0.cmp(&right.0));
        attachments.into_iter().find_map(|attachment| {
            self.live_association(attachment, cp, stand_ins)
                .map(|owner| (attachment.clone(), owner))
        })
    }

    fn live_association(
        &self,
        attachment: &PortId,
        cp: &QualifiedName,
        stand_ins: &[AssociationId],
    ) -> Option<AssociationId> {
        let snapshot = self.snapshot(attachment)?;
        if snapshot.cp != *cp {
            return None;
        }
        snapshot
            .associations
            .into_iter()
            .find(|id| !stand_ins.contains(id))
    }

    pub(crate) fn observe_lu62(
        &mut self,
        attachment: &PortId,
        association: &AssociationId,
        lu: &str,
    ) -> io::Result<()> {
        self.observe_lu(attachment, association, lu)?;
        let lu = parse_name(lu)?;
        self.attachments
            .get_mut(attachment)
            .unwrap()
            .get_mut(association)
            .unwrap()
            .lu62
            .insert(lu);
        Ok(())
    }

    /// An LU 6.2 LU that bound a session over a link whose XID3 named
    /// `cp`. The link itself proves the CP: a BIND can arrive in the same
    /// step that brings a dialled link up, before the attachment loop has
    /// recorded the CP for the association. A CP already recorded stays.
    pub(crate) fn observe_lu62_on_link(
        &mut self,
        attachment: &PortId,
        association: &AssociationId,
        cp: &str,
        lu: &str,
    ) -> io::Result<()> {
        let recorded = self
            .attachments
            .get(attachment)
            .and_then(|proofs| proofs.get(association))
            .is_some_and(|proof| proof.cp.is_some());
        if !recorded {
            self.observe_cp(attachment, association.clone(), cp)?;
        }
        self.observe_lu62(attachment, association, lu)
    }

    /// The identity one association proved: its CP, LUs and LU 6.2 LUs.
    pub(crate) fn association(
        &self,
        attachment: &PortId,
        association: &AssociationId,
    ) -> Option<(QualifiedName, Vec<QualifiedName>, Vec<QualifiedName>)> {
        let proof = self.attachments.get(attachment)?.get(association)?;
        Some((
            proof.cp.clone()?,
            proof.lus.keys().cloned().collect(),
            proof.lu62.iter().cloned().collect(),
        ))
    }

    pub(crate) fn withdraw(&mut self, attachment: &PortId, association: &AssociationId) -> bool {
        let Some(proofs) = self.attachments.get_mut(attachment) else {
            return false;
        };
        let removed = proofs.remove(association).is_some();
        if proofs.is_empty() {
            self.attachments.remove(attachment);
        }
        removed
    }

    /// A CP conflict fails closed until one association withdraws. Unknown
    /// associations do not prove reachability. Only the matching live proofs
    /// contribute their LU observations.
    pub(crate) fn snapshot(&self, attachment: &PortId) -> Option<LlcProofSnapshot> {
        let proofs = self.attachments.get(attachment)?;
        let mut cp = None;
        let mut lus = HashSet::new();
        let mut lu62 = HashSet::new();
        let mut associations = Vec::new();
        for (id, proof) in proofs {
            let Some(observed_cp) = &proof.cp else {
                continue;
            };
            if cp.as_ref().is_some_and(|existing| existing != observed_cp) {
                return None;
            }
            cp = Some(observed_cp.clone());
            lus.extend(proof.lus.keys().cloned());
            lu62.extend(proof.lu62.iter().cloned());
            associations.push(id.clone());
        }
        let mut lus = lus.into_iter().collect::<Vec<_>>();
        lus.sort_by(|a, b| (&a.netid, &a.name).cmp(&(&b.netid, &b.name)));
        let mut lu62 = lu62.into_iter().collect::<Vec<_>>();
        lu62.sort_by(|a, b| (&a.netid, &a.name).cmp(&(&b.netid, &b.name)));
        associations.sort();
        Some(LlcProofSnapshot {
            cp: cp?,
            lus,
            lu62,
            associations,
        })
    }
}

fn parse_name(value: &str) -> io::Result<QualifiedName> {
    value
        .parse()
        .map_err(|_| invalid("invalid LLC CP or LU name"))
}

fn invalid(reason: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, reason)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(origin: &str, id: u64) -> AssociationId {
        AssociationId {
            origin: origin.into(),
            id,
        }
    }

    /// A dialled guest's CP-CP BIND came with its link up, before the
    /// attachment loop recorded the dialled CP (lab: V4R4's CPSVCMG BIND
    /// refused, CP-CP sessions back only after its 5-minute retry).
    #[test]
    fn lu_bound_over_a_link_is_proved_with_the_links_cp() {
        let attachment = PortId::new("llc-a");
        let mut registry = LlcProofRegistry::default();
        let link = id("llc_upstream", 1);
        assert!(registry
            .observe_lu62(&attachment, &link, "SOLNET.S1044444")
            .is_err());
        registry
            .observe_lu62_on_link(&attachment, &link, "SOLNET.S1044444", "SOLNET.S1044444")
            .unwrap();
        let (cp, lus, lu62) = registry.association(&attachment, &link).unwrap();
        assert_eq!(cp, "SOLNET.S1044444".parse().unwrap());
        assert_eq!(lus, vec!["SOLNET.S1044444".parse().unwrap()]);
        assert_eq!(lu62, lus);
        // The CP recorded first stays, with its LUs.
        registry
            .observe_lu62_on_link(&attachment, &link, "SOLNET.S1044444", "SOLNET.APP2")
            .unwrap();
        assert_eq!(registry.association(&attachment, &link).unwrap().1.len(), 2);
    }

    #[test]
    fn withdrawal_keeps_proof_from_another_live_association() {
        let attachment = PortId::new("llc-a");
        let mut registry = LlcProofRegistry::default();
        let first = id("fabric", 1);
        let second = id("fabric", 2);
        registry
            .observe_cp(&attachment, first.clone(), "SOLNET.SNAA")
            .unwrap();
        registry
            .observe_lu(&attachment, &first, "SOLNET.APP1")
            .unwrap();
        registry
            .observe_cp(&attachment, second.clone(), "SOLNET.SNAA")
            .unwrap();
        registry
            .observe_lu(&attachment, &second, "SOLNET.APP2")
            .unwrap();
        assert_eq!(registry.snapshot(&attachment).unwrap().lus.len(), 2);
        assert!(registry.withdraw(&attachment, &first));
        let snapshot = registry.snapshot(&attachment).unwrap();
        assert_eq!(snapshot.cp, "SOLNET.SNAA".parse().unwrap());
        assert_eq!(snapshot.lus, vec!["SOLNET.APP2".parse().unwrap()]);
        assert_eq!(snapshot.associations, vec![second.clone()]);
        assert!(registry.withdraw(&attachment, &second));
        assert!(registry.snapshot(&attachment).is_none());
    }

    #[test]
    fn conflicting_cp_fails_closed_then_recovers_on_withdraw() {
        let attachment = PortId::new("llc-a");
        let mut registry = LlcProofRegistry::default();
        let first = id("fabric", 1);
        let second = id("gateway:mptn-a", 1);
        registry
            .observe_cp(&attachment, first.clone(), "SOLNET.SNAA")
            .unwrap();
        registry
            .observe_cp(&attachment, second.clone(), "SOLNET.OTHER")
            .unwrap();
        assert!(registry.snapshot(&attachment).is_none());
        assert!(registry.withdraw(&attachment, &second));
        assert_eq!(
            registry.snapshot(&attachment).unwrap().cp,
            "SOLNET.SNAA".parse().unwrap()
        );
    }

    #[test]
    fn cp_change_clears_old_lu_and_lu_needs_same_association_cp() {
        let attachment = PortId::new("llc-a");
        let mut registry = LlcProofRegistry::default();
        let association = id("fabric", 1);
        assert_eq!(
            registry
                .observe_lu(&attachment, &association, "SOLNET.APP1")
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidData,
        );
        registry
            .observe_cp(&attachment, association.clone(), "SOLNET.SNAA")
            .unwrap();
        registry
            .observe_lu(&attachment, &association, "SOLNET.APP1")
            .unwrap();
        registry
            .observe_cp(&attachment, association.clone(), "QABOB.SNAB")
            .unwrap();
        assert!(registry.snapshot(&attachment).unwrap().lus.is_empty());
        assert_eq!(
            registry
                .observe_lu(&attachment, &association, "SOLNET.APP1")
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidData,
        );
    }

    #[test]
    fn lu62_capability_lives_only_while_bound_association_is_live() {
        let attachment = PortId::new("llc-a");
        let mut registry = LlcProofRegistry::default();
        let cp_only = id("fabric", 1);
        let bound = id("llc_upstream", 2);
        for owner in [&cp_only, &bound] {
            registry
                .observe_cp(&attachment, (*owner).clone(), "LOCAL.CPA")
                .unwrap();
        }
        registry
            .observe_lu62(&attachment, &bound, "LOCAL.LUA")
            .unwrap();
        let snapshot = registry.snapshot(&attachment).unwrap();
        assert_eq!(snapshot.lu62, vec!["LOCAL.LUA".parse().unwrap()]);
        registry.withdraw(&attachment, &bound);
        let snapshot = registry.snapshot(&attachment).unwrap();
        assert!(snapshot.lu62.is_empty());
        assert!(snapshot.lus.is_empty());
        assert_eq!(snapshot.cp, "LOCAL.CPA".parse().unwrap());
    }

    #[test]
    fn learned_lus_expire_unless_named_again_and_the_cp_stays() {
        let day = 86_400_000;
        let attachment = PortId::new("llc-a");
        let mut registry = LlcProofRegistry::with_learned_expiry(Duration::from_secs(7 * 86400));
        let link = id("llc_upstream", 1);
        registry
            .observe_cp(&attachment, link.clone(), "NETA.CPA")
            .unwrap();
        registry
            .observe_lu_at(&attachment, &link, "NETA.CPA", 0)
            .unwrap();
        registry
            .observe_lu_at(&attachment, &link, "NETA.LUA", 0)
            .unwrap();
        registry
            .observe_lu_at(&attachment, &link, "NETA.LUB", 0)
            .unwrap();
        // LUB is named again on day 5; an older time does not move it back.
        registry
            .observe_lu_at(&attachment, &link, "NETA.LUB", 5 * day)
            .unwrap();
        registry
            .observe_lu_at(&attachment, &link, "NETA.LUB", day)
            .unwrap();
        assert!(registry.expire_lus(7 * day).is_empty());
        assert_eq!(registry.expire_lus(7 * day + 1), vec![attachment.clone()]);
        let lus = |registry: &LlcProofRegistry| registry.snapshot(&attachment).unwrap().lus;
        assert_eq!(
            lus(&registry),
            vec!["NETA.CPA".parse().unwrap(), "NETA.LUB".parse().unwrap()]
        );
        assert_eq!(registry.expire_lus(12 * day + 1), vec![attachment.clone()]);
        assert_eq!(lus(&registry), vec!["NETA.CPA".parse().unwrap()]);
    }

    #[test]
    fn restored_lus_keep_counting_and_live_proofs_exclude_stand_ins() {
        let day = 86_400_000;
        let attachment = PortId::new("llc-a");
        let mut registry = LlcProofRegistry::with_learned_expiry(Duration::from_secs(7 * 86400));
        let remembered = id("on_demand", 0);
        registry
            .observe_cp(&attachment, remembered.clone(), "NETA.CPA")
            .unwrap();
        let now = 20 * day;
        for (lu, seen) in [
            ("NETA.OLD", 12 * day),
            ("NETA.NEW", 19 * day),
            ("NETA.CPA", 0),
        ] {
            registry
                .restore_lu(&attachment, &remembered, lu, true, seen, now)
                .unwrap();
        }
        let snapshot = registry.snapshot(&attachment).unwrap();
        assert_eq!(
            snapshot.lus,
            vec!["NETA.CPA".parse().unwrap(), "NETA.NEW".parse().unwrap()]
        );
        assert_eq!(snapshot.lu62, snapshot.lus);
        let cp: QualifiedName = "NETA.CPA".parse().unwrap();
        assert!(registry
            .live_proof_of(&cp, std::slice::from_ref(&remembered))
            .is_none());
        let link = id("llc_upstream", 3);
        registry
            .observe_cp(&attachment, link.clone(), "NETA.CPA")
            .unwrap();
        assert_eq!(
            registry.live_proof_of(&cp, &[remembered]),
            Some((attachment, link))
        );
        assert!(registry
            .live_proof_of(&"NETA.CPB".parse().unwrap(), &[])
            .is_none());
    }
}
