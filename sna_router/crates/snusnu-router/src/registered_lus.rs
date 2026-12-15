//! LUs that APPN end nodes behind this router registered with SNUSNU.SVC.
//!
//! The concentrator sends them (`RegisteredLuSnapshot`) only for a CP-CP
//! session whose BIND named the end node's CP, and only in that CP's NETID.
//! The router adds them as LU 6.2 records of the attachment where it
//! verifies that CP now, so they are published, and opens for them are
//! accepted, like LUs learned from a BIND. A CP not verified here adds
//! nothing.

use router_core::{
    route_registry::{LuType, RouteKey, RouteRecord},
    session::QualifiedName,
};
use std::collections::{BTreeMap, BTreeSet};
use transport_ws::wire;

/// Registered LUs accepted from one snapshot, over all CPs.
pub(crate) const MAX_REGISTERED_LUS: usize = 4096;

/// Registered LUs by hosting CP, as (NETID, name) pairs.
pub(crate) type RegisteredLus = BTreeMap<(String, String), BTreeSet<(String, String)>>;

/// Validate a snapshot: canonical names, each LU in its CP's NETID, no CP
/// twice, and at most [`MAX_REGISTERED_LUS`] LUs.
pub(crate) fn parse(snapshot: &wire::RegisteredLuSnapshot) -> Result<RegisteredLus, &'static str> {
    let mut out = RegisteredLus::new();
    let mut total = 0;
    for entry in &snapshot.control_points {
        let cp = entry
            .hosting_cp
            .as_ref()
            .and_then(qualified)
            .ok_or("registered LUs without a valid hosting CP")?;
        let lus = out.entry((cp.netid.clone(), cp.name.clone())).or_default();
        if !lus.is_empty() {
            return Err("hosting CP listed twice");
        }
        for lu in &entry.lus {
            let lu = qualified(lu).ok_or("invalid registered LU name")?;
            if lu.netid != cp.netid {
                return Err("registered LU outside its CP's NETID");
            }
            total += 1;
            if total > MAX_REGISTERED_LUS {
                return Err("too many registered LUs");
            }
            lus.insert((lu.netid, lu.name));
        }
    }
    out.retain(|_, lus| !lus.is_empty());
    Ok(out)
}

/// A canonical SNA name: its first character is not a digit.
fn qualified(name: &wire::SnaName) -> Option<QualifiedName> {
    let leading = |value: &str| {
        value
            .bytes()
            .next()
            .is_some_and(|byte| !byte.is_ascii_digit())
    };
    (leading(&name.netid) && leading(&name.name))
        .then(|| QualifiedName::new(&name.netid, &name.name).ok())
        .flatten()
}

/// The registered LUs of `cp`.
pub(crate) fn lus_of<'a>(
    registered: &'a RegisteredLus,
    cp: &QualifiedName,
) -> impl Iterator<Item = QualifiedName> + 'a {
    registered
        .get(&(cp.netid.clone(), cp.name.clone()))
        .into_iter()
        .flatten()
        .filter_map(|(netid, name)| QualifiedName::new(netid, name).ok())
}

/// Add to one attachment's records the registered LUs of each CP they
/// prove, as LU 6.2 records. An LU already present gains LU 6.2.
pub(crate) fn with_registered(
    mut records: Vec<RouteRecord>,
    registered: &RegisteredLus,
) -> Vec<RouteRecord> {
    let cps = records
        .iter()
        .filter_map(|record| match &record.key {
            RouteKey::ControlPoint(cp) => Some(cp.clone()),
            _ => None,
        })
        .collect::<Vec<_>>();
    for cp in cps {
        for lu in lus_of(registered, &cp) {
            let key = RouteKey::LogicalUnit {
                lu,
                hosting_cp: cp.clone(),
            };
            match records.iter_mut().find(|record| record.key == key) {
                Some(record) if !record.supported_types.contains(&LuType::Lu62) => {
                    record.supported_types.push(LuType::Lu62);
                }
                Some(_) => {}
                None => records.push(RouteRecord {
                    key,
                    supported_types: vec![LuType::Lu62],
                }),
            }
        }
    }
    records
}

#[cfg(test)]
mod tests {
    use super::*;

    fn name(netid: &str, name: &str) -> wire::SnaName {
        wire::SnaName {
            netid: netid.into(),
            name: name.into(),
        }
    }

    fn snapshot(entries: Vec<(wire::SnaName, Vec<wire::SnaName>)>) -> wire::RegisteredLuSnapshot {
        wire::RegisteredLuSnapshot {
            recipient_epoch: vec![1; 16],
            revision: 1,
            control_points: entries
                .into_iter()
                .map(|(cp, lus)| wire::RegisteredLus {
                    hosting_cp: Some(cp),
                    lus,
                })
                .collect(),
        }
    }

    #[test]
    fn parses_valid_snapshot_and_rejects_bad_names() {
        let parsed = parse(&snapshot(vec![(
            name("SOLNET", "S1054504"),
            vec![name("SOLNET", "APP1"), name("SOLNET", "S1054504")],
        )]))
        .unwrap();
        let lus = &parsed[&("SOLNET".to_owned(), "S1054504".to_owned())];
        assert_eq!(lus.len(), 2);
        assert!(lus.contains(&("SOLNET".to_owned(), "APP1".to_owned())));

        let foreign = snapshot(vec![(name("SOLNET", "CP"), vec![name("OTHER", "APP1")])]);
        assert!(parse(&foreign).is_err());
        let invalid = snapshot(vec![(name("SOLNET", "CP"), vec![name("SOLNET", "1APP")])]);
        assert!(parse(&invalid).is_err());
        let twice = snapshot(vec![
            (name("SOLNET", "CP"), vec![name("SOLNET", "A")]),
            (name("SOLNET", "CP"), vec![name("SOLNET", "B")]),
        ]);
        assert!(parse(&twice).is_err());
        let too_many = snapshot(vec![(
            name("SOLNET", "CP"),
            (0..=MAX_REGISTERED_LUS)
                .map(|i| name("SOLNET", &format!("L{i}")))
                .collect(),
        )]);
        assert!(parse(&too_many).is_err());
        assert!(parse(&snapshot(Vec::new())).unwrap().is_empty());
    }

    #[test]
    fn adds_lus_only_under_a_proved_cp() {
        let cp: QualifiedName = "SOLNET.S1054504".parse().unwrap();
        let other: QualifiedName = "SOLNET.OTHER".parse().unwrap();
        let mut registered = RegisteredLus::new();
        registered.insert(
            ("SOLNET".into(), "S1054504".into()),
            [
                ("SOLNET".into(), "APP1".into()),
                ("SOLNET".into(), "KNOWN".into()),
            ]
            .into(),
        );
        registered.insert(
            ("SOLNET".into(), "OTHER".into()),
            [("SOLNET".into(), "ELSE".into())].into(),
        );
        let known = RouteKey::LogicalUnit {
            lu: "SOLNET.KNOWN".parse().unwrap(),
            hosting_cp: cp.clone(),
        };
        let records = with_registered(
            vec![
                RouteRecord::from(RouteKey::ControlPoint(cp.clone())),
                RouteRecord {
                    key: known.clone(),
                    supported_types: vec![LuType::Lu7],
                },
            ],
            &registered,
        );
        assert_eq!(records.len(), 3);
        assert!(records.iter().any(|record| record.key
            == RouteKey::LogicalUnit {
                lu: "SOLNET.APP1".parse().unwrap(),
                hosting_cp: cp.clone(),
            }
            && record.supported_types == vec![LuType::Lu62]));
        assert!(records.iter().any(|record| record.key == known
            && record.supported_types == vec![LuType::Lu7, LuType::Lu62]));
        assert!(!records.iter().any(|record| matches!(&record.key,
            RouteKey::LogicalUnit { hosting_cp, .. } if *hosting_cp == other)));
        // Without its CP's proof, nothing is added.
        assert!(with_registered(Vec::new(), &registered).is_empty());
    }
}
