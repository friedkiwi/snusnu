//! LU reachability learned from one verified EE end node.
//!
//! XID3 authenticates a CP, not its hosted LUs. Configured answer-only LUs
//! and LUs seen in validated BINDs, or in SNUSNU.SVC's sightings behind a
//! network node (`LuSighting`), are therefore scoped to that CP. A cached
//! observation is reused only after the same CP appears on the same EE
//! attachment; no stale route is published while the link is down.
//!
//! Each learned LU keeps the time it was last seen. One without a BIND or
//! sighting for the expiry period (`[learned_lus] expiry_days`) is
//! withdrawn; the cache keeps the times, so a restart does not reset them.
//! Configured LUs and the CP's own name do not expire.

use crate::{
    config::EeConfig,
    local_status::{now_ms, LocalPeerStatus},
};
use router_core::session::{QualifiedName, SessionIdentity};
use std::{
    collections::{BTreeMap, HashMap, HashSet},
    io,
    net::IpAddr,
    time::Duration,
};

const MAX_PEER_LUS: usize = 64;

/// A refreshed last-seen time is written to the cache only once it moved
/// this far, so a busy LU does not rewrite the cache on every BIND. The
/// cached time is then at most this much older than the real one.
const PERSIST_REFRESH_MS: u64 = 60 * 60 * 1000;

/// How often `expire` looks for expired LUs.
const EXPIRY_CHECK_MS: u64 = 60 * 1000;

pub(crate) struct EePeerLus {
    attachment_id: String,
    peer_ip: IpAddr,
    configured: HashSet<QualifiedName>,
    expiry_ms: u64,
    cached_cp: Option<QualifiedName>,
    cached_lus: HashMap<QualifiedName, u64>,
    active_cp: Option<QualifiedName>,
    /// Learned LUs and when each was last seen (ms since the Unix epoch).
    learned: HashMap<QualifiedName, u64>,
    /// The last-seen times as last written to the cache.
    persisted: HashMap<QualifiedName, u64>,
    next_expiry_check_ms: u64,
}

impl EePeerLus {
    pub(crate) fn from_attachment(attachment: &EeConfig) -> io::Result<Self> {
        let key = Self::key(&attachment.id, attachment.peer_ip);
        let cached = crate::status().and_then(|status| {
            status
                .snapshot()
                .local_peers
                .into_iter()
                .find(|peer| peer.key == key && peer.transport == "hpr_ip")
        });
        Self::from_parts(
            attachment.id.clone(),
            attachment.peer_ip,
            &attachment.peer_lus,
            cached,
            attachment.learned_lu_expiry,
            now_ms(),
        )
    }

    fn from_parts(
        attachment_id: String,
        peer_ip: IpAddr,
        configured: &[String],
        cached: Option<LocalPeerStatus>,
        expiry: Duration,
        now: u64,
    ) -> io::Result<Self> {
        if configured.len() > MAX_PEER_LUS {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "too many configured EE peer LUs",
            ));
        }
        let configured = configured
            .iter()
            .map(|name| {
                name.parse::<QualifiedName>()
                    .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error.to_string()))
            })
            .collect::<io::Result<HashSet<_>>>()?;
        let expiry_ms = u64::try_from(expiry.as_millis()).unwrap_or(u64::MAX);
        let cached_cp: Option<QualifiedName> = cached
            .as_ref()
            .and_then(|peer| peer.cp.as_deref())
            .and_then(|name| name.parse().ok());
        // A cached LU keeps counting from its cached time: one past the
        // expiry is not restored.
        let cached_lus = cached
            .into_iter()
            .flat_map(|peer| {
                let fallback = peer.last_seen_ms;
                let seen = peer.lu_seen_ms;
                peer.lus.into_iter().filter_map(move |name| {
                    let at = seen.get(&name).copied().unwrap_or(fallback);
                    name.parse::<QualifiedName>().ok().map(|lu| (lu, at))
                })
            })
            .filter(|(lu, at)| {
                cached_cp.as_ref() == Some(lu)
                    || configured.contains(lu)
                    || now.saturating_sub(*at) <= expiry_ms
            })
            .take(MAX_PEER_LUS)
            .collect();
        Ok(Self {
            attachment_id,
            peer_ip,
            configured,
            expiry_ms,
            cached_cp,
            cached_lus,
            active_cp: None,
            learned: HashMap::new(),
            persisted: HashMap::new(),
            next_expiry_check_ms: 0,
        })
    }

    /// Activate only after the live XID3 CP has passed the EE adjacency gate.
    /// Configured LUs in another NETID are ignored and called out in logs.
    pub(crate) fn activate(&mut self, peer_cp: &QualifiedName) {
        self.activate_at(peer_cp, now_ms());
    }

    fn activate_at(&mut self, peer_cp: &QualifiedName, now: u64) {
        if self.active_cp.as_ref() != Some(peer_cp) {
            self.learned.clear();
        }
        if self.cached_cp.as_ref() == Some(peer_cp) {
            for (lu, at) in &self.cached_lus {
                if lu.netid == peer_cp.netid {
                    let seen = self.learned.entry(lu.clone()).or_insert(*at);
                    *seen = (*seen).max(*at);
                }
            }
        } else {
            self.cached_lus.clear();
        }
        self.cached_cp = Some(peer_cp.clone());
        self.active_cp = Some(peer_cp.clone());
        for lu in &self.configured {
            if lu.netid != peer_cp.netid {
                tracing::warn!(attachment = %self.attachment_id, peer_ip = %self.peer_ip,
                    peer_cp = %peer_cp, configured_lu = %lu,
                    "configured EE peer LU NETID differs from live XID CP; route withheld");
            }
        }
        self.expire_at(now);
        self.persist("active");
    }

    /// Learn a source LU only from a BIND whose hosting CP matches this live
    /// adjacency. The caller must already have validated the BIND envelope.
    /// A BIND naming an LU already learned refreshes its last-seen time.
    /// Returns whether the published LUs changed.
    pub(crate) fn observe(&mut self, identity: &SessionIdentity) -> bool {
        let Some(peer_cp) = &self.active_cp else {
            return false;
        };
        if identity.source_cp.as_ref() != Some(peer_cp) {
            return false;
        }
        self.sight_at(&identity.source_lu, now_ms())
    }

    /// SNUSNU.SVC found `lu` behind this live CP (`LuSighting`): learned,
    /// or refreshed, as from a BIND naming it. The caller has checked that
    /// the sighting names this CP. Returns whether the published LUs
    /// changed.
    pub(crate) fn sight(&mut self, lu: &QualifiedName) -> bool {
        self.sight_at(lu, now_ms())
    }

    fn sight_at(&mut self, lu: &QualifiedName, now: u64) -> bool {
        let Some(peer_cp) = &self.active_cp else {
            return false;
        };
        if lu.netid != peer_cp.netid {
            return false;
        }
        let was_live = self.is_live(lu, now);
        if !self.learned.contains_key(lu) && self.advertised_at(now).len() >= MAX_PEER_LUS {
            return false;
        }
        // An LU past its expiry but not yet removed by `expire` takes a
        // place again; drop the expired ones first so the cap holds.
        if !was_live && self.learned.contains_key(lu) {
            self.learned.remove(lu);
            if self.advertised_at(now).len() >= MAX_PEER_LUS {
                return false;
            }
        }
        let seen = self.learned.entry(lu.clone()).or_insert(now);
        *seen = (*seen).max(now);
        let stale = self
            .persisted
            .get(lu)
            .is_none_or(|at| now.saturating_sub(*at) >= PERSIST_REFRESH_MS);
        if !was_live || stale {
            self.cached_lus = self.learned.clone();
            self.persist("active");
        }
        !was_live && !self.configured.contains(lu)
    }

    /// Withdraw learned LUs not seen for the expiry period, looking at
    /// most once a minute. Configured LUs and the CP's own name stay.
    /// Returns whether any went.
    pub(crate) fn expire(&mut self) -> bool {
        let now = now_ms();
        if now < self.next_expiry_check_ms {
            return false;
        }
        self.next_expiry_check_ms = now.saturating_add(EXPIRY_CHECK_MS);
        self.expire_at(now)
    }

    fn expire_at(&mut self, now: u64) -> bool {
        let before = self.learned.len();
        let expired = self
            .learned
            .iter()
            .filter(|(lu, _)| !self.is_live(lu, now))
            .map(|(lu, _)| lu.clone())
            .collect::<Vec<_>>();
        for lu in &expired {
            tracing::info!(attachment = %self.attachment_id, lu = %lu,
                "learned EE peer LU not seen within the expiry period; withdrawn");
            self.learned.remove(lu);
        }
        let expired = self.learned.len() != before;
        if expired {
            self.cached_lus = self.learned.clone();
            if self.active_cp.is_some() {
                self.persist("active");
            }
        }
        expired && self.active_cp.is_some()
    }

    /// Whether a learned LU is within its expiry period. Configured LUs and
    /// the CP's own name do not expire.
    fn is_live(&self, lu: &QualifiedName, now: u64) -> bool {
        let Some(seen) = self.learned.get(lu) else {
            return false;
        };
        self.active_cp.as_ref() == Some(lu)
            || self.configured.contains(lu)
            || now.saturating_sub(*seen) <= self.expiry_ms
    }

    /// Forget LUs that the live CP's end node withdrew from SNUSNU.SVC
    /// (Delete, or the end of its CP-CP sessions): a BIND that once named
    /// one must not keep it published. Configured LUs and the CP's own name
    /// stay; a later BIND learns the LU again. Returns whether any went.
    pub(crate) fn forget_withdrawn<'a>(
        &mut self,
        withdrawn: impl IntoIterator<Item = &'a QualifiedName>,
    ) -> bool {
        let Some(peer_cp) = self.active_cp.clone() else {
            return false;
        };
        let mut forgot = false;
        for lu in withdrawn {
            if *lu == peer_cp || self.configured.contains(lu) {
                continue;
            }
            forgot |= self.learned.remove(lu).is_some();
        }
        if forgot {
            self.cached_lus = self.learned.clone();
            self.persist("active");
        }
        forgot
    }

    /// The LUs published for the live CP: configured ones and learned ones
    /// within their expiry period.
    pub(crate) fn advertised(&self) -> Vec<QualifiedName> {
        self.advertised_at(now_ms())
    }

    fn advertised_at(&self, now: u64) -> Vec<QualifiedName> {
        let Some(peer_cp) = &self.active_cp else {
            return Vec::new();
        };
        let mut entries = self
            .configured
            .iter()
            .chain(self.learned.keys().filter(|lu| self.is_live(lu, now)))
            .filter(|lu| lu.netid == peer_cp.netid)
            .cloned()
            .collect::<HashSet<_>>()
            .into_iter()
            .collect::<Vec<_>>();
        entries.sort_by(|left, right| (&left.netid, &left.name).cmp(&(&right.netid, &right.name)));
        entries.truncate(MAX_PEER_LUS);
        entries
    }

    pub(crate) fn peer_cp(&self) -> Option<&QualifiedName> {
        self.active_cp.as_ref()
    }

    pub(crate) fn deactivate(&mut self) {
        if self.active_cp.take().is_some() {
            self.persist("disconnected");
        }
    }

    fn persist(&mut self, state: &str) {
        self.persisted = self.learned.clone();
        if let Some(status) = crate::status() {
            status.upsert_peer(self.peer_status(state, now_ms()));
        }
    }

    /// The cache record: the CP and its learned LUs with their times.
    fn peer_status(&self, state: &str, now: u64) -> LocalPeerStatus {
        let mut lus = self
            .learned
            .keys()
            .map(ToString::to_string)
            .collect::<Vec<_>>();
        lus.sort();
        LocalPeerStatus {
            key: Self::key(&self.attachment_id, self.peer_ip),
            transport: "hpr_ip".into(),
            locator: format!("{} {}", self.attachment_id, self.peer_ip),
            cp: self
                .active_cp
                .as_ref()
                .or(self.cached_cp.as_ref())
                .map(ToString::to_string),
            lus,
            lu_seen_ms: self
                .learned
                .iter()
                .map(|(lu, at)| (lu.to_string(), *at))
                .collect::<BTreeMap<_, _>>(),
            state: state.into(),
            first_seen_ms: now,
            last_seen_ms: now,
            last_error: None,
        }
    }

    fn key(attachment_id: &str, peer_ip: IpAddr) -> String {
        format!("ee:{attachment_id}:{peer_ip}")
    }
}

impl Drop for EePeerLus {
    fn drop(&mut self) {
        self.deactivate();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const WEEK: Duration = Duration::from_secs(7 * 86400);
    const DAY_MS: u64 = 86_400_000;

    fn name(value: &str) -> QualifiedName {
        value.parse().unwrap()
    }

    fn cached(cp: &str, lus: &[&str]) -> LocalPeerStatus {
        LocalPeerStatus {
            key: "ee:ee1:192.0.2.2".into(),
            transport: "hpr_ip".into(),
            locator: "ee1 192.0.2.2".into(),
            cp: Some(cp.into()),
            lus: lus.iter().map(|lu| (*lu).into()).collect(),
            lu_seen_ms: Default::default(),
            state: "stale".into(),
            first_seen_ms: 1,
            last_seen_ms: now_ms(),
            last_error: None,
        }
    }

    #[test]
    fn routes_wait_for_live_cp_and_filter_mismatched_netids() {
        let mut directory = EePeerLus::from_parts(
            "ee1".into(),
            "192.0.2.2".parse().unwrap(),
            &["SOLNET.SNAB".into(), "OTHER.BAD".into()],
            Some(cached("SOLNET.SNAB", &["SOLNET.APP1", "OTHER.BAD"])),
            WEEK,
            now_ms(),
        )
        .unwrap();
        assert!(directory.advertised().is_empty());
        directory.activate(&name("SOLNET.SNAB"));
        assert_eq!(
            directory.advertised(),
            vec![name("SOLNET.APP1"), name("SOLNET.SNAB")]
        );
        directory.deactivate();
        assert!(directory.advertised().is_empty());
    }

    #[test]
    fn cached_lus_do_not_follow_a_different_cp_at_same_ip() {
        let mut directory = EePeerLus::from_parts(
            "ee1".into(),
            "192.0.2.2".parse().unwrap(),
            &[],
            Some(cached("SOLNET.SNAB", &["SOLNET.APP1"])),
            WEEK,
            now_ms(),
        )
        .unwrap();
        directory.activate(&name("SOLNET.OTHER"));
        assert!(directory.advertised().is_empty());
    }

    #[test]
    fn only_bound_source_lu_on_verified_cp_is_learned() {
        let mut directory = EePeerLus::from_parts(
            "ee1".into(),
            "192.0.2.2".parse().unwrap(),
            &[],
            None,
            WEEK,
            now_ms(),
        )
        .unwrap();
        directory.activate(&name("SOLNET.SNAB"));
        let valid = SessionIdentity::new(name("SOLNET.APP1"), name("SNUSNU.PING"))
            .with_control_points(Some(name("SOLNET.SNAB")), Some(name("SNUSNU.SVC")))
            .unwrap();
        assert!(directory.observe(&valid));
        assert!(!directory.observe(&valid));
        assert_eq!(directory.advertised(), vec![name("SOLNET.APP1")]);
        directory.deactivate();
        directory.activate(&name("SOLNET.SNAB"));
        assert_eq!(directory.advertised(), vec![name("SOLNET.APP1")]);

        let wrong = SessionIdentity::new(name("SOLNET.APP2"), name("SNUSNU.PING"))
            .with_control_points(Some(name("SOLNET.OTHER")), Some(name("SNUSNU.SVC")))
            .unwrap();
        assert!(!directory.observe(&wrong));
    }

    #[test]
    fn withdrawn_registered_lus_leave_the_lus_learned_from_binds() {
        let mut directory = EePeerLus::from_parts(
            "ee1".into(),
            "192.0.2.2".parse().unwrap(),
            &["SOLNET.HINT".into()],
            None,
            WEEK,
            now_ms(),
        )
        .unwrap();
        directory.activate(&name("SOLNET.SNAB"));
        for lu in ["SOLNET.APP1", "SOLNET.APP2", "SOLNET.HINT", "SOLNET.SNAB"] {
            let identity = SessionIdentity::new(name(lu), name("SNUSNU.SVC"))
                .with_control_points(Some(name("SOLNET.SNAB")), Some(name("SNUSNU.SVC")))
                .unwrap();
            directory.observe(&identity);
        }
        // A Delete of APP1: it goes, although a BIND named it.
        assert!(directory.forget_withdrawn(&[name("SOLNET.APP1")]));
        assert_eq!(
            directory.advertised(),
            vec![
                name("SOLNET.APP2"),
                name("SOLNET.HINT"),
                name("SOLNET.SNAB")
            ]
        );
        // The end of the CP-CP sessions withdraws the rest: the configured
        // LU and the CP's own name stay.
        assert!(directory.forget_withdrawn(&[
            name("SOLNET.APP2"),
            name("SOLNET.HINT"),
            name("SOLNET.SNAB"),
        ]));
        assert_eq!(
            directory.advertised(),
            vec![name("SOLNET.HINT"), name("SOLNET.SNAB")]
        );
        assert!(!directory.forget_withdrawn(&[name("SOLNET.APP2")]));
        // A later BIND learns it again; the next activation does not bring
        // back what was forgotten.
        let again = SessionIdentity::new(name("SOLNET.APP2"), name("SNUSNU.SVC"))
            .with_control_points(Some(name("SOLNET.SNAB")), Some(name("SNUSNU.SVC")))
            .unwrap();
        assert!(directory.observe(&again));
        directory.forget_withdrawn(&[name("SOLNET.APP2")]);
        directory.deactivate();
        directory.activate(&name("SOLNET.SNAB"));
        assert_eq!(
            directory.advertised(),
            vec![name("SOLNET.HINT"), name("SOLNET.SNAB")]
        );
    }

    fn generic(cached: Option<LocalPeerStatus>, configured: &[String], now: u64) -> EePeerLus {
        EePeerLus::from_parts(
            "ee1".into(),
            "192.0.2.2".parse().unwrap(),
            configured,
            cached,
            WEEK,
            now,
        )
        .unwrap()
    }

    fn bind_from(lu: &str, cp: &str) -> SessionIdentity {
        SessionIdentity::new(name(lu), name("NETZ.SVC"))
            .with_control_points(Some(name(cp)), Some(name("NETZ.SVC")))
            .unwrap()
    }

    #[test]
    fn learned_lu_expires_unless_a_bind_or_sighting_refreshes_it() {
        let start = 10 * DAY_MS;
        let mut directory = generic(None, &["NETA.CFG".into()], start);
        directory.activate_at(&name("NETA.CPA"), start);
        for lu in ["NETA.LUA", "NETA.LUB", "NETA.LUC", "NETA.CPA"] {
            assert!(directory.sight_at(&name(lu), start));
        }
        // LUA and LUB are seen again (a BIND and a sighting refresh alike;
        // see a_bind_refreshes_the_last_seen_time); LUC is not.
        let later = start + 5 * DAY_MS;
        assert!(!directory.sight_at(&name("NETA.LUA"), later));
        assert!(!directory.sight_at(&name("NETA.LUB"), later));
        let expiry = start + 7 * DAY_MS + 1;
        assert_eq!(
            directory.advertised_at(expiry),
            vec![
                name("NETA.CFG"),
                name("NETA.CPA"),
                name("NETA.LUA"),
                name("NETA.LUB")
            ]
        );
        assert!(directory.expire_at(expiry));
        assert!(!directory.learned.contains_key(&name("NETA.LUC")));
        assert!(!directory.expire_at(expiry));
        // Past both refreshes: only the configured LU and the CP stay.
        assert!(directory.expire_at(later + 7 * DAY_MS + 1));
        assert_eq!(
            directory.advertised_at(later + 7 * DAY_MS + 1),
            vec![name("NETA.CFG"), name("NETA.CPA")]
        );
        // A later sighting learns it again.
        assert!(directory.sight_at(&name("NETA.LUC"), later + 8 * DAY_MS));
    }

    #[test]
    fn a_bind_refreshes_the_last_seen_time() {
        let mut directory = generic(None, &[], now_ms());
        directory.activate(&name("NETA.CPA"));
        let identity = bind_from("NETA.LUA", "NETA.CPA");
        assert!(directory.observe(&identity));
        directory.learned.insert(name("NETA.LUA"), 1);
        // Expired, not yet removed: the BIND brings it back and refreshes it.
        assert!(directory.advertised().is_empty());
        assert!(directory.observe(&identity));
        assert!(directory.learned[&name("NETA.LUA")] > 1);
        assert!(!directory.observe(&identity));
        assert_eq!(directory.advertised(), vec![name("NETA.LUA")]);
    }

    #[test]
    fn sightings_need_the_live_cp_and_its_netid() {
        let now = now_ms();
        let mut directory = generic(None, &[], now);
        assert!(!directory.sight_at(&name("NETA.LUA"), now));
        directory.activate(&name("NETA.CPA"));
        assert!(!directory.sight_at(&name("NETB.LUA"), now));
        assert!(!directory.observe(&bind_from("NETA.LUB", "NETA.CPB")));
        assert!(directory.advertised().is_empty());
        directory.deactivate();
        assert!(!directory.sight_at(&name("NETA.LUA"), now));
    }

    #[test]
    fn sightings_respect_the_lu_cap() {
        let now = now_ms();
        let mut directory = generic(None, &[], now);
        directory.activate(&name("NETA.CPA"));
        for number in 0..MAX_PEER_LUS {
            assert!(directory.sight_at(&name(&format!("NETA.L{number}")), now));
        }
        assert!(!directory.sight_at(&name("NETA.OVER"), now));
        assert_eq!(directory.advertised().len(), MAX_PEER_LUS);
    }

    #[test]
    fn learned_times_survive_a_restart_and_keep_counting() {
        let start = 10 * DAY_MS;
        let mut directory = generic(None, &["NETA.CFG".into()], start);
        directory.activate_at(&name("NETA.CPA"), start);
        directory.sight_at(&name("NETA.OLD"), start);
        directory.sight_at(&name("NETA.NEW"), start + 3 * DAY_MS);
        directory.sight_at(&name("NETA.CPA"), start);
        directory.deactivate();
        let record = directory.peer_status("disconnected", start + 3 * DAY_MS);
        assert_eq!(record.lu_seen_ms["NETA.OLD"], start);
        let text = toml::to_string(&record).unwrap();
        let record: LocalPeerStatus = toml::from_str(&text).unwrap();

        // Restarted after the old LU's expiry, before the new one's.
        let restart = start + 7 * DAY_MS + 1;
        let mut restarted = generic(Some(record.clone()), &["NETA.CFG".into()], restart);
        assert!(restarted.advertised_at(restart).is_empty());
        restarted.activate_at(&name("NETA.CPA"), restart);
        assert_eq!(
            restarted.advertised_at(restart),
            vec![name("NETA.CFG"), name("NETA.CPA"), name("NETA.NEW")]
        );
        assert_eq!(restarted.learned[&name("NETA.NEW")], start + 3 * DAY_MS);
        assert!(!restarted.learned.contains_key(&name("NETA.OLD")));

        // Another CP at the same address does not inherit them.
        let mut other = generic(Some(record), &[], restart);
        other.activate_at(&name("NETA.CPB"), restart);
        assert!(other.advertised_at(restart).is_empty());
    }

    #[test]
    fn a_cache_without_times_counts_from_its_last_contact() {
        let now = 30 * DAY_MS;
        let mut record = cached("NETA.CPA", &["NETA.LUA"]);
        record.last_seen_ms = now - 8 * DAY_MS;
        let mut directory = generic(Some(record.clone()), &[], now);
        directory.activate_at(&name("NETA.CPA"), now);
        assert!(directory.advertised_at(now).is_empty());
        record.last_seen_ms = now - DAY_MS;
        let mut directory = generic(Some(record), &[], now);
        directory.activate_at(&name("NETA.CPA"), now);
        assert_eq!(directory.advertised_at(now), vec![name("NETA.LUA")]);
    }
}
