//! LLC guests reachable on demand while their link is down.
//!
//! IBM i drops an idle switched LAN link about 30 seconds after its last
//! session ends. A guest whose CP was proved by XID3, and whose LUs were
//! proved by BINDs, stays advertised after the drop: a session the
//! concentrator starts toward it dials the guest again. The record expires
//! a configurable time after the last successful contact and is kept in a
//! small state file, so a router restart does not forget it. A failure to
//! read or write that file is logged and the records stay in memory.
//!
//! Each remembered LU also keeps the time a BIND or sighting last named it:
//! one past `[learned_lus] expiry_days` is dropped from the record and not
//! installed again, also after a restart.

use std::{
    collections::{BTreeMap, BTreeSet},
    fs, io,
    path::{Path, PathBuf},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use serde::{Deserialize, Serialize};

use crate::{
    llc_proof_registry::{AssociationId, LlcProofRegistry},
    routing::PortId,
};

const STATE_VERSION: u32 = 1;

/// The proof association holding a remembered guest identity.
pub(crate) fn remembered_association() -> AssociationId {
    AssociationId {
        origin: "on_demand".into(),
        id: 0,
    }
}

/// The proof association holding an `[[llc]] local_cp` hint.
pub(crate) fn configured_association() -> AssociationId {
    AssociationId {
        origin: "configured".into(),
        id: 0,
    }
}

#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub(crate) struct GuestRecord {
    pub(crate) cp: String,
    #[serde(default)]
    pub(crate) lus: BTreeSet<String>,
    #[serde(default)]
    pub(crate) lu62: BTreeSet<String>,
    /// Seconds since the Unix epoch of the last successful contact.
    pub(crate) last_contact: u64,
    /// When a BIND or sighting last named each LU, in ms since the Unix
    /// epoch. An LU without an entry counts from `last_contact`.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub(crate) lu_seen_ms: BTreeMap<String, u64>,
}

impl GuestRecord {
    fn lu_seen_ms(&self, lu: &str) -> u64 {
        self.lu_seen_ms
            .get(lu)
            .copied()
            .unwrap_or(self.last_contact.saturating_mul(1000))
    }
}

#[derive(Deserialize, Serialize)]
struct StateFile {
    version: u32,
    #[serde(default)]
    guests: BTreeMap<String, GuestRecord>,
}

pub(crate) struct OnDemandGuests {
    path: Option<PathBuf>,
    expiry: Duration,
    lu_expiry: Duration,
    guests: BTreeMap<String, GuestRecord>,
}

fn unix(time: SystemTime) -> u64 {
    time.duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs())
}

fn unix_ms(time: SystemTime) -> u64 {
    time.duration_since(UNIX_EPOCH).map_or(0, |elapsed| {
        u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX)
    })
}

impl OnDemandGuests {
    /// Load the state file. A zero expiry keeps nothing after a link drop.
    pub(crate) fn load(path: Option<PathBuf>, expiry: Duration) -> Self {
        let mut guests = BTreeMap::new();
        if let Some(path) = path.as_deref().filter(|_| !expiry.is_zero()) {
            match read(path) {
                Ok(loaded) => guests = loaded,
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => tracing::warn!(path = %path.display(), error = %error,
                    "on-demand LLC guest state not loaded; starting empty"),
            }
        }
        Self {
            path,
            expiry,
            lu_expiry: crate::config::default_learned_lu_expiry(),
            guests,
        }
    }

    /// Set how long a remembered LU stays without a BIND or sighting.
    pub(crate) fn with_lu_expiry(mut self, lu_expiry: Duration) -> Self {
        self.lu_expiry = lu_expiry;
        self
    }

    pub(crate) fn enabled(&self) -> bool {
        !self.expiry.is_zero()
    }

    pub(crate) fn record(&self, attachment: &str) -> Option<&GuestRecord> {
        self.guests.get(attachment)
    }

    /// Remember a contact with the guest on `attachment`: its CP and any
    /// LUs proved on the association. A different CP replaces the record.
    /// Returns whether the advertised identity changed.
    pub(crate) fn remember(
        &mut self,
        attachment: &str,
        cp: &str,
        lus: impl IntoIterator<Item = String>,
        lu62: impl IntoIterator<Item = String>,
        now: SystemTime,
    ) -> bool {
        let lu62 = lu62.into_iter().collect::<BTreeSet<_>>();
        let seen = unix_ms(now);
        let lus = lus
            .into_iter()
            .map(|lu| {
                let is_lu62 = lu62.contains(&lu);
                (lu, is_lu62, seen)
            })
            .collect::<Vec<_>>();
        self.remember_seen(attachment, cp, lus, now)
    }

    /// As `remember`, with the time each LU was last named: an ending
    /// association hands over its LUs' times, not the time it ended.
    pub(crate) fn remember_seen(
        &mut self,
        attachment: &str,
        cp: &str,
        lus: impl IntoIterator<Item = (String, bool, u64)>,
        now: SystemTime,
    ) -> bool {
        if !self.enabled() {
            return false;
        }
        let record = self.guests.entry(attachment.to_owned()).or_default();
        let before = (record.cp.clone(), record.lus.clone(), record.lu62.clone());
        if record.cp != cp {
            if !record.cp.is_empty() {
                tracing::info!(attachment, old_cp = %record.cp, new_cp = cp,
                    "on-demand LLC guest identity replaced");
            }
            *record = GuestRecord {
                cp: cp.to_owned(),
                ..GuestRecord::default()
            };
        }
        for (lu, is_lu62, seen) in lus {
            let at = record.lu_seen_ms.entry(lu.clone()).or_insert(seen);
            *at = (*at).max(seen);
            if is_lu62 {
                record.lu62.insert(lu.clone());
            }
            record.lus.insert(lu);
        }
        record.last_contact = unix(now);
        let changed = before != (record.cp.clone(), record.lus.clone(), record.lu62.clone());
        self.save();
        changed
    }

    /// Forget the guest on `attachment`. Returns whether it was remembered.
    pub(crate) fn forget(&mut self, attachment: &str) -> bool {
        let removed = self.guests.remove(attachment).is_some();
        if removed {
            self.save();
        }
        removed
    }

    /// Remove and return the attachments whose last contact is older than
    /// the expiry.
    pub(crate) fn expire(&mut self, now: SystemTime) -> Vec<String> {
        let limit = unix(now).saturating_sub(self.expiry.as_secs());
        let expired: Vec<String> = self
            .guests
            .iter()
            .filter(|(_, record)| record.last_contact < limit)
            .map(|(attachment, _)| attachment.clone())
            .collect();
        for attachment in &expired {
            tracing::info!(attachment = %attachment, cp = %self.guests[attachment].cp,
                "on-demand LLC guest expired; withdrawn");
            self.guests.remove(attachment);
        }
        if !expired.is_empty() {
            self.save();
        }
        expired
    }

    /// Drop remembered LUs not named for the LU expiry period; the CP's own
    /// name stays. Returns the attachments whose record changed.
    pub(crate) fn expire_lus(&mut self, now: SystemTime) -> Vec<String> {
        let limit = unix_ms(now)
            .saturating_sub(u64::try_from(self.lu_expiry.as_millis()).unwrap_or(u64::MAX));
        let mut changed = Vec::new();
        for (attachment, record) in &mut self.guests {
            let expired = record
                .lus
                .iter()
                .filter(|lu| **lu != record.cp && record.lu_seen_ms(lu) < limit)
                .cloned()
                .collect::<Vec<_>>();
            for lu in &expired {
                tracing::info!(attachment = %attachment, lu = %lu,
                    "remembered LLC guest LU not seen within the expiry period; withdrawn");
                record.lus.remove(lu);
                record.lu62.remove(lu);
                record.lu_seen_ms.remove(lu);
            }
            if !expired.is_empty() {
                changed.push(attachment.clone());
            }
        }
        if !changed.is_empty() {
            self.save();
        }
        changed
    }

    /// Install the remembered identity of `attachment` as its own proof
    /// association, replacing an earlier one.
    pub(crate) fn apply(&self, proofs: &mut LlcProofRegistry, attachment: &PortId) {
        proofs.withdraw(attachment, &remembered_association());
        let Some(record) = self.guests.get(&attachment.0) else {
            return;
        };
        let owner = remembered_association();
        if let Err(error) = proofs.observe_cp(attachment, owner.clone(), &record.cp) {
            tracing::warn!(attachment = %attachment.0, error = %error,
                "remembered LLC guest CP is invalid; ignored");
            return;
        }
        let now = unix_ms(SystemTime::now());
        for lu in &record.lus {
            let observed = proofs.restore_lu(
                attachment,
                &owner,
                lu,
                record.lu62.contains(lu),
                record.lu_seen_ms(lu),
                now,
            );
            if let Err(error) = observed {
                tracing::warn!(attachment = %attachment.0, lu = %lu, error = %error,
                    "remembered LLC guest LU is invalid; ignored");
            }
        }
    }

    fn save(&self) {
        let Some(path) = self.path.as_deref() else {
            return;
        };
        if let Err(error) = write(path, &self.guests) {
            tracing::warn!(path = %path.display(), error = %error,
                "on-demand LLC guest state not saved; kept in memory");
        }
    }
}

fn read(path: &Path) -> io::Result<BTreeMap<String, GuestRecord>> {
    let state: StateFile = serde_json::from_str(&fs::read_to_string(path)?)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
    if state.version != STATE_VERSION {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unsupported on-demand guest state version",
        ));
    }
    Ok(state.guests)
}

fn write(path: &Path, guests: &BTreeMap<String, GuestRecord>) -> io::Result<()> {
    if let Some(dir) = path.parent().filter(|dir| !dir.as_os_str().is_empty()) {
        fs::create_dir_all(dir)?;
    }
    let state = StateFile {
        version: STATE_VERSION,
        guests: guests.clone(),
    };
    let text = serde_json::to_string_pretty(&state).map_err(io::Error::other)?;
    let temporary = path.with_extension("tmp");
    fs::write(&temporary, text)?;
    fs::rename(&temporary, path)
}

#[cfg(test)]
mod tests {
    use super::*;

    const WEEK: Duration = Duration::from_secs(7 * 86400);

    fn temp_path(name: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("snusnu-on-demand-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        dir.join("state").join("guests.json")
    }

    #[test]
    fn remembered_guest_survives_a_restart_and_expires() {
        let path = temp_path("restart");
        let contact = UNIX_EPOCH + Duration::from_secs(1_000_000);
        let mut guests = OnDemandGuests::load(Some(path.clone()), WEEK);
        assert!(guests.remember(
            "slonky",
            "CYBER.SLONKY",
            ["CYBER.SLONKY".to_owned()],
            ["CYBER.SLONKY".to_owned()],
            contact,
        ));
        let mut restarted = OnDemandGuests::load(Some(path.clone()), WEEK);
        let record = restarted.record("slonky").unwrap();
        assert_eq!(record.cp, "CYBER.SLONKY");
        assert!(record.lu62.contains("CYBER.SLONKY"));
        assert!(restarted.expire(contact + WEEK).is_empty());
        assert_eq!(
            restarted.expire(contact + WEEK + Duration::from_secs(2)),
            vec!["slonky".to_owned()]
        );
        let reloaded = OnDemandGuests::load(Some(path.clone()), WEEK);
        assert!(reloaded.record("slonky").is_none());
        let _ = fs::remove_dir_all(path.parent().unwrap().parent().unwrap());
    }

    #[test]
    fn another_cp_replaces_the_remembered_identity() {
        let now = SystemTime::now();
        let mut guests = OnDemandGuests::load(None, WEEK);
        guests.remember("a", "CYBER.OLD", ["CYBER.APP".to_owned()], [], now);
        assert!(guests.remember("a", "CYBER.NEW", [], [], now));
        let record = guests.record("a").unwrap();
        assert_eq!(record.cp, "CYBER.NEW");
        assert!(record.lus.is_empty());
        assert!(!guests.remember("a", "CYBER.NEW", [], [], now));
    }

    #[test]
    fn unwritable_state_is_kept_in_memory_and_zero_expiry_keeps_nothing() {
        let blocker = temp_path("blocked");
        fs::create_dir_all(blocker.parent().unwrap().parent().unwrap()).unwrap();
        // A file where the state directory should be.
        fs::write(blocker.parent().unwrap(), b"").unwrap();
        let mut guests = OnDemandGuests::load(Some(blocker.clone()), WEEK);
        guests.remember("a", "CYBER.A", [], [], SystemTime::now());
        assert!(guests.record("a").is_some());
        let mut off = OnDemandGuests::load(None, Duration::ZERO);
        assert!(!off.remember("a", "CYBER.A", [], [], SystemTime::now()));
        assert!(off.record("a").is_none());
        let _ = fs::remove_dir_all(blocker.parent().unwrap().parent().unwrap());
    }

    #[test]
    fn applied_record_is_a_separate_proof_association() {
        let attachment = PortId::new("a");
        let mut proofs = LlcProofRegistry::default();
        let mut guests = OnDemandGuests::load(None, WEEK);
        guests.remember(
            "a",
            "CYBER.SLONKY",
            ["CYBER.USER".to_owned(), "CYBER.SLONKY".to_owned()],
            ["CYBER.SLONKY".to_owned()],
            SystemTime::now(),
        );
        guests.apply(&mut proofs, &attachment);
        let snapshot = proofs.snapshot(&attachment).unwrap();
        assert_eq!(snapshot.cp, "CYBER.SLONKY".parse().unwrap());
        assert_eq!(snapshot.lus.len(), 2);
        assert_eq!(snapshot.lu62, vec!["CYBER.SLONKY".parse().unwrap()]);
        guests.forget("a");
        guests.apply(&mut proofs, &attachment);
        assert!(proofs.snapshot(&attachment).is_none());
    }

    #[test]
    fn remembered_lu_times_survive_a_restart_and_expire_alone() {
        let path = temp_path("lu-times");
        let day = Duration::from_secs(86400);
        let start = UNIX_EPOCH + Duration::from_secs(1_000_000);
        let start_ms = 1_000_000_000;
        let mut guests = OnDemandGuests::load(Some(path.clone()), WEEK).with_lu_expiry(WEEK);
        guests.remember("a", "NETA.CPA", ["NETA.CPA".to_owned()], [], start);
        // An ending association hands over the time a BIND named the LU.
        guests.remember_seen(
            "a",
            "NETA.CPA",
            [("NETA.LUA".to_owned(), true, start_ms)],
            start + 3 * day,
        );
        guests.remember(
            "a",
            "NETA.CPA",
            ["NETA.LUB".to_owned()],
            [],
            start + 3 * day,
        );
        let mut restarted = OnDemandGuests::load(Some(path.clone()), WEEK).with_lu_expiry(WEEK);
        let record = restarted.record("a").unwrap();
        assert_eq!(record.lu_seen_ms["NETA.LUA"], start_ms);
        assert!(record.lu62.contains("NETA.LUA"));
        assert!(restarted.expire_lus(start + WEEK).is_empty());
        assert_eq!(
            restarted.expire_lus(start + WEEK + Duration::from_secs(1)),
            vec!["a".to_owned()]
        );
        let record = restarted.record("a").unwrap();
        assert!(!record.lus.contains("NETA.LUA"));
        assert!(!record.lu62.contains("NETA.LUA"));
        assert!(record.lus.contains("NETA.LUB"));
        // The CP's own name stays as long as the guest does.
        restarted.expire_lus(start + 3 * day + WEEK + Duration::from_secs(1));
        let record = restarted.record("a").unwrap();
        assert_eq!(
            record.lus.iter().cloned().collect::<Vec<_>>(),
            vec!["NETA.CPA".to_owned()]
        );
        let _ = fs::remove_dir_all(path.parent().unwrap().parent().unwrap());
    }

    #[test]
    fn an_expired_remembered_lu_is_not_installed() {
        let attachment = PortId::new("a");
        let mut proofs = LlcProofRegistry::with_learned_expiry(WEEK);
        let mut guests = OnDemandGuests::load(None, WEEK).with_lu_expiry(WEEK);
        let now = SystemTime::now();
        let now_ms = unix_ms(now);
        guests.remember_seen(
            "a",
            "NETA.CPA",
            [
                ("NETA.OLD".to_owned(), true, now_ms - 8 * 86_400_000),
                ("NETA.NEW".to_owned(), true, now_ms - 86_400_000),
            ],
            now,
        );
        guests.apply(&mut proofs, &attachment);
        assert_eq!(
            proofs.snapshot(&attachment).unwrap().lus,
            vec!["NETA.NEW".parse().unwrap()]
        );
    }
}
