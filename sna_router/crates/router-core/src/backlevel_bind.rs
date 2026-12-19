//! Back-level BINDs: the non-extended LU 6.2 BIND a LEN node such as a
//! System/36 (SSP) sends, and its conversion to and from the extended form
//! an APPN partner on an HPR route expects.
//!
//! SSP's BIND (captured from SSP 7.5) has unqualified PLU and SLU names
//! padded with X'40', an unqualified X'04' PLU user-data subfield, and no
//! control vectors: byte 7 bit 6 (X'02', control vectors included) is off
//! and nothing follows the SLU name. It names no FQPCID.
//!
//! [`upgrade_bind`] network-qualifies the three names, turns byte 7 bit 6
//! on and appends an X'60' FQPCID (GA27-3136-20). [`downgrade_response`]
//! does the reverse for the partner's RSP(BIND): it puts back the names as
//! the LEN node sent them and drops every control vector. An UNBIND toward
//! the LEN node keeps only its type (`32 tt`), the form SSP sends.

use crate::{
    bind_profile::{bind_tail, control_vectors},
    hpr_control_bootstrap::encode_network_name_component,
    session::QualifiedName,
};
use std::{error::Error, fmt};

const CONTROL_VECTORS_INCLUDED: u8 = 0x02;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BackLevelError {
    /// Not a complete BIND or RSP(BIND) RU.
    Malformed,
    /// A BIND that is already extended or names a qualified LU.
    NotBackLevel,
    /// A name or the FQPCID CP cannot be encoded.
    InvalidName,
}

impl fmt::Display for BackLevelError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "back-level BIND: {self:?}")
    }
}

impl Error for BackLevelError {}

/// The name fields of a back-level BIND exactly as the LEN node sent them,
/// kept to restore them in the partner's response.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BackLevelNames {
    plu_field: Vec<u8>,
    slu_field: Vec<u8>,
}

/// Whether `ru` is a back-level BIND request: unqualified PLU and SLU
/// names and no control vectors.
pub fn is_back_level_bind(ru: &[u8]) -> bool {
    ru.len() > 27
        && ru[0] == 0x31
        && ru[7] & CONTROL_VECTORS_INCLUDED == 0
        && bind_tail(ru).is_some_and(|tail| {
            tail.vectors_offset == ru.len()
                && !tail.plu.is_empty()
                && !tail.slu.is_empty()
                && !tail.plu.contains(&0x4b)
                && !tail.slu.contains(&0x4b)
        })
}

/// The extended form of a back-level BIND request: the PLU and the X'04'
/// user-data PLU name qualified with `plu_netid`, the SLU with `slu_netid`,
/// byte 7 bit 6 on, and an X'60' FQPCID of `pcid` and `cp` appended.
pub fn upgrade_bind(
    ru: &[u8],
    plu_netid: &str,
    slu_netid: &str,
    pcid: [u8; 8],
    cp: &QualifiedName,
) -> Result<(Vec<u8>, BackLevelNames), BackLevelError> {
    if !is_back_level_bind(ru) {
        return Err(BackLevelError::NotBackLevel);
    }
    let tail = bind_tail(ru).ok_or(BackLevelError::Malformed)?;
    let plu = qualify(plu_netid, tail.plu)?;
    let slu = qualify(slu_netid, tail.slu)?;
    let user = replace_plu_subfield(tail.user, &plu)?;
    let mut out = ru[..27].to_vec();
    out[7] |= CONTROL_VECTORS_INCLUDED;
    push_field(&mut out, &plu)?;
    push_field(&mut out, &user)?;
    push_field(&mut out, tail.urc)?;
    push_field(&mut out, &slu)?;
    let mut cp_name = encode_component(&cp.netid)?;
    cp_name.push(0x4b);
    cp_name.extend(encode_component(&cp.name)?);
    let mut fqpcid = vec![0x60, 0];
    fqpcid.extend_from_slice(&pcid);
    fqpcid.push(cp_name.len() as u8);
    fqpcid.extend(cp_name);
    fqpcid[1] = (fqpcid.len() - 2) as u8;
    out.extend(fqpcid);
    let names = BackLevelNames {
        plu_field: tail.plu.to_vec(),
        slu_field: tail.slu.to_vec(),
    };
    Ok((out, names))
}

/// A partner's RSP(BIND) RU in the form a back-level LEN node expects:
/// the names as `names` recorded them, byte 7 bit 6 off and no control
/// vectors.
pub fn downgrade_response(ru: &[u8], names: &BackLevelNames) -> Result<Vec<u8>, BackLevelError> {
    if ru.len() < 27 || ru[0] != 0x31 {
        return Err(BackLevelError::Malformed);
    }
    let tail = bind_tail(ru).ok_or(BackLevelError::Malformed)?;
    control_vectors(&ru[tail.vectors_offset..]).ok_or(BackLevelError::Malformed)?;
    let user = if tail.user.is_empty() {
        Vec::new()
    } else {
        replace_plu_subfield(tail.user, &names.plu_field)?
    };
    let mut out = ru[..27].to_vec();
    out[7] &= !CONTROL_VECTORS_INCLUDED;
    push_field(&mut out, &names.plu_field)?;
    push_field(&mut out, &user)?;
    push_field(&mut out, tail.urc)?;
    push_field(&mut out, &names.slu_field)?;
    Ok(out)
}

/// An UNBIND RU in the form a back-level LEN node sends: its type only.
pub fn downgrade_unbind(ru: &[u8]) -> Result<Vec<u8>, BackLevelError> {
    match ru {
        [0x32, kind, ..] => Ok(vec![0x32, *kind]),
        _ => Err(BackLevelError::Malformed),
    }
}

fn qualify(netid: &str, field: &[u8]) -> Result<Vec<u8>, BackLevelError> {
    let name: Vec<u8> = field.iter().copied().take_while(|&b| b != 0x40).collect();
    if name.is_empty() || field[name.len()..].iter().any(|&b| b != 0x40) {
        return Err(BackLevelError::InvalidName);
    }
    let mut out = encode_component(netid)?;
    out.push(0x4b);
    out.extend(name);
    if out.len() > 17 {
        return Err(BackLevelError::InvalidName);
    }
    Ok(out)
}

fn encode_component(name: &str) -> Result<Vec<u8>, BackLevelError> {
    encode_network_name_component(name).map_err(|_| BackLevelError::InvalidName)
}

/// Structured user data (X'00', then subfields) with the X'04' PLU name
/// replaced by `plu`. Other subfields are kept in order.
fn replace_plu_subfield(user: &[u8], plu: &[u8]) -> Result<Vec<u8>, BackLevelError> {
    if user.is_empty() {
        return Ok(Vec::new());
    }
    if user[0] != 0 {
        return Err(BackLevelError::Malformed);
    }
    let mut out = vec![0];
    let mut cursor = 1;
    while cursor < user.len() {
        let length = usize::from(user[cursor]);
        let field = user
            .get(cursor + 1..cursor + 1 + length)
            .filter(|field| !field.is_empty())
            .ok_or(BackLevelError::Malformed)?;
        if field[0] == 0x04 {
            out.push((plu.len() + 1) as u8);
            out.push(0x04);
            out.extend_from_slice(plu);
        } else {
            out.push(length as u8);
            out.extend_from_slice(field);
        }
        cursor += 1 + length;
    }
    Ok(out)
}

fn push_field(out: &mut Vec<u8>, field: &[u8]) -> Result<(), BackLevelError> {
    out.push(u8::try_from(field.len()).map_err(|_| BackLevelError::Malformed)?);
    out.extend_from_slice(field);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{bind_profile::bind_fqpcid, fid2_bind::classify_reduced_bind};

    fn hex(s: &str) -> Vec<u8> {
        let s: String = s.split_whitespace().collect();
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    // SSP 7.5's SNASVCMG and blank-mode BINDs, as captured (also in the Go
    // concentrator's sna/lu62/bindbacklevel_test.go).
    fn snasvcmg() -> Vec<u8> {
        hex(
            "31 00 13 07 B0 B0 50 B1 07 00 85 85 80 07 06 02 00 00 00 00 00 00 00 08 23 00 00
             08 D9 D4 E3 D3 D6 C3 40 40
             1B 00 09 02 E2 D5 C1 E2 E5 C3 D4 C7 05 03 00 04 C6 10 09 04 D9 D4 E3 D3 D6 C3 40 40
             00 08 D3 D6 C3 D3 D6 C3 40 40",
        )
    }
    fn blank() -> Vec<u8> {
        hex(
            "31 00 13 07 B0 B0 50 B1 07 00 87 87 80 07 06 02 00 00 00 00 00 00 00 08 23 00 00
             08 D3 D6 C3 D3 D6 C3 40 40
             1B 00 09 02 40 40 40 40 40 40 40 40 05 03 00 03 33 10 09 04 D3 D6 C3 D3 D6 C3 40 40
             00 08 D9 D4 E3 D3 D6 C3 40 40",
        )
    }
    fn router_cp() -> QualifiedName {
        QualifiedName {
            netid: "SNUSNU".into(),
            name: "SVC".into(),
        }
    }
    const PCID: [u8; 8] = [0xce, 0xc3, 0x74, 0x77, 0xb5, 0xdc, 0x29, 0x97];

    #[test]
    fn captured_ssp_binds_are_back_level() {
        assert!(is_back_level_bind(&snasvcmg()));
        assert!(is_back_level_bind(&blank()));
        let (extended, _) = upgrade_bind(&blank(), "CYBER", "CYBER", PCID, &router_cp()).unwrap();
        assert!(!is_back_level_bind(&extended));
    }

    #[test]
    fn upgrade_qualifies_names_and_adds_an_fqpcid() {
        let (ru, _) = upgrade_bind(&snasvcmg(), "CYBER", "OTHER", PCID, &router_cp()).unwrap();
        assert_eq!(ru[..7], snasvcmg()[..7]);
        assert_eq!(ru[7], 0xb3);
        assert_eq!(ru[8..27], snasvcmg()[8..27]);
        let identity = classify_reduced_bind(&[0x6b, 0x80, 0], &ru)
            .unwrap()
            .unwrap();
        assert_eq!(identity.plu, "CYBER.RMTLOC");
        assert_eq!(identity.slu, "OTHER.LOCLOC");
        assert!(
            matches!(identity.class, crate::fid2_bind::BindClass::Management { ref mode } if mode == "SNASVCMG")
        );
        let fqpcid = bind_fqpcid(&ru).unwrap();
        assert_eq!(fqpcid[2..10], PCID);
        assert_eq!(&fqpcid[11..], &hex("E2 D5 E4 E2 D5 E4 4B E2 E5 C3")[..]);
        let tail = bind_tail(&ru).unwrap();
        // The X'04' subfield names the qualified PLU too; the rest is kept.
        assert_eq!(
            tail.user,
            &hex("00 09 02 E2 D5 C1 E2 E5 C3 D4 C7 05 03 00 04 C6 10 0D 04 C3 E8 C2 C5 D9 4B D9 D4 E3 D3 D6 C3")[..]
        );
    }

    #[test]
    fn blank_mode_stays_undetermined_after_upgrade() {
        let (ru, _) = upgrade_bind(&blank(), "CYBER", "CYBER", PCID, &router_cp()).unwrap();
        let identity = classify_reduced_bind(&[0x6b, 0x80, 0], &ru)
            .unwrap()
            .unwrap();
        assert_eq!(identity.plu, "CYBER.LOCLOC");
        assert_eq!(identity.slu, "CYBER.RMTLOC");
    }

    #[test]
    fn an_extended_bind_is_not_upgraded() {
        let (ru, _) = upgrade_bind(&blank(), "CYBER", "CYBER", PCID, &router_cp()).unwrap();
        assert_eq!(
            upgrade_bind(&ru, "CYBER", "CYBER", PCID, &router_cp()),
            Err(BackLevelError::NotBackLevel)
        );
    }

    #[test]
    fn a_partner_response_comes_back_in_the_back_level_form() {
        let (request, names) =
            upgrade_bind(&blank(), "CYBER", "CYBER", PCID, &router_cp()).unwrap();
        // The partner answers with the request's names and vectors, plus
        // a COS/TPF vector of its own.
        let mut response = request.clone();
        response.extend(hex("2C 0A 01 08 7B C3 D6 D5 D5 C5 C3 E3"));
        let back = downgrade_response(&response, &names).unwrap();
        assert_eq!(back, blank());
    }

    #[test]
    fn unbind_keeps_its_type_only() {
        assert_eq!(
            downgrade_unbind(&hex("32 0F 35 06 08 A0 00 00 60 0C")).unwrap(),
            vec![0x32, 0x0f]
        );
        assert_eq!(downgrade_unbind(&[0x32, 0x01]).unwrap(), vec![0x32, 0x01]);
        assert!(downgrade_unbind(&[0x31]).is_err());
    }

    #[test]
    fn malformed_input_is_refused() {
        let mut short = blank();
        short.truncate(40);
        assert!(!is_back_level_bind(&short));
        assert_eq!(
            upgrade_bind(&short, "CYBER", "CYBER", PCID, &router_cp()),
            Err(BackLevelError::NotBackLevel)
        );
        assert_eq!(
            downgrade_response(
                &[0x31, 0],
                &BackLevelNames {
                    plu_field: vec![],
                    slu_field: vec![]
                }
            ),
            Err(BackLevelError::Malformed)
        );
    }
}
