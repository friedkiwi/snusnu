//! Tolerant checks of LU 6.2 BIND and RSP(BIND) fields that OS/400
//! releases vary.
//!
//! The fixed part of a BIND RU (bytes 0-26) mixes fields that select the
//! kind of session, which a captured template pins, with fields each
//! partner chooses and the secondary negotiates in RSP(BIND) (IBM *SNA
//! Formats* GA27-3136, BIND):
//!
//! - bytes 8, 9, 12, 13: the pacing windows; each response sets its own.
//! - bytes 10, 11: the maximum RU sizes (X'ab' = a*2**b). Any valid size is
//!   accepted and a response lowers it to what this end takes: V5R4 offers
//!   X'C7' or X'8C', V4R4 X'86' or X'C7', V3R2 X'86'.
//! - byte 23: the security support indicators. V3R2 sends X'80', V4R4 and
//!   later X'94'.
//! - byte 25: X'40' offers adaptive session pacing. Native V5R4 links set it
//!   and AnyNet nodes and V3R2 clear it; any other value is refused.
//!
//! The variable part is walked by its own lengths: structured user data
//! subfields by length and key, skipping keys this end does not use (V3R2
//! omits X'13'), and the control vectors after the SLU name in any order,
//! skipping unknown ones.

/// Maximum RU size coded as X'ab' = a * 2**b. A clear high bit means no
/// size is coded, which is not a usable maximum here.
pub fn decode_ru_size(code: u8) -> usize {
    if code & 0x80 == 0 {
        return 0;
    }
    usize::from(code >> 4) << (code & 0x0f)
}

/// Whether `ru`, a BIND RU, has the fixed part of `template` apart from
/// the negotiable fields described in the module documentation.
pub fn fixed_bind_matches(ru: &[u8], template: &[u8; 27]) -> bool {
    if ru.len() < 27 {
        return false;
    }
    (0..27).all(|i| match i {
        8 | 9 | 12 | 13 | 23 => true,
        10 | 11 => decode_ru_size(ru[i]) >= 8,
        25 => matches!(ru[i], 0 | 0x40),
        _ => ru[i] == template[i],
    })
}

/// Set a response's maximum RU sizes (fixed bytes 10 and 11) to the
/// request's, each lowered to `limit` when larger.
pub fn negotiate_ru_sizes(response: &mut [u8], request: &[u8], limit: u8) {
    for i in [10, 11] {
        response[i] = if decode_ru_size(request[i]) > decode_ru_size(limit) {
            limit
        } else {
            request[i]
        };
    }
}

/// Lower the maximum RU sizes (fixed bytes 10 and 11) of a relayed BIND RU
/// to `limit` when larger or not coded.
pub fn clamp_ru_sizes(ru: &mut [u8], limit: u8) {
    for i in [10, 11] {
        if let Some(code) = ru.get_mut(i) {
            if *code & 0x80 == 0 || decode_ru_size(*code) > decode_ru_size(limit) {
                *code = limit;
            }
        }
    }
}

/// RH byte 1 of a BIND or RSP(BIND) compared with `expected` after masking
/// the pacing (PI, X'01') and larger-window (RLWI, X'04') indicators, which
/// partners set per hop: V4R4 sends BIND RH X'6B8400' and RSP(BIND) X'EB8500'.
pub fn bind_rh1_matches(rh1: u8, expected: u8) -> bool {
    rh1 & !0x05 == expected & !0x05
}

/// An isolated pacing message: RH X'830100' with an empty RU (fixed
/// pacing) or a three-byte one (adaptive). Its window value is not checked.
pub fn is_isolated_pacing(rh: &[u8], ru: &[u8]) -> bool {
    rh == [0x83, 0x01, 0x00] && (ru.is_empty() || ru.len() == 3)
}

/// The length-prefixed fields after a BIND RU's fixed part.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BindTail<'a> {
    pub plu: &'a [u8],
    pub user: &'a [u8],
    pub urc: &'a [u8],
    pub slu: &'a [u8],
    /// Offset in the RU of the control vectors after the SLU name.
    pub vectors_offset: usize,
}

fn take_len<'a>(ru: &'a [u8], offset: &mut usize) -> Option<&'a [u8]> {
    let length = usize::from(*ru.get(*offset)?);
    let field = ru.get(*offset + 1..*offset + 1 + length)?;
    *offset += 1 + length;
    Some(field)
}

/// Split a BIND or RSP(BIND) RU into its PLU name, user data, user request
/// correlation, and SLU name, each of any length, and the control vectors.
pub fn bind_tail(ru: &[u8]) -> Option<BindTail<'_>> {
    let mut offset = 27;
    let plu = take_len(ru, &mut offset)?;
    let user = take_len(ru, &mut offset)?;
    let urc = take_len(ru, &mut offset)?;
    let slu = take_len(ru, &mut offset)?;
    Some(BindTail {
        plu,
        user,
        urc,
        slu,
        vectors_offset: offset,
    })
}

/// The control vectors in `bytes`, each `(offset, whole vector)` with its
/// two-byte key/length header, validated against their own lengths. A
/// repeated key or a malformed X'2C' (COS/TPF: priority, then a COS name of
/// any length up to the vector) or X'60' (FQPCID) is refused.
pub fn control_vectors(bytes: &[u8]) -> Option<Vec<(usize, &[u8])>> {
    let mut vectors: Vec<(usize, &[u8])> = Vec::new();
    let mut offset = 0;
    while offset < bytes.len() {
        let length = usize::from(*bytes.get(offset + 1)?);
        let vector = bytes.get(offset..offset + 2 + length)?;
        if vectors.iter().any(|(_, seen)| seen[0] == vector[0]) {
            return None;
        }
        match vector[0] {
            0x2c if length < 2 || usize::from(vector[3]) + 2 > length => return None,
            0x60 if !valid_fqpcid(vector) => return None,
            _ => {}
        }
        vectors.push((offset, vector));
        offset += 2 + length;
    }
    Some(vectors)
}

/// X'60' FQPCID: an eight-byte PCID, then a network-qualified CP name of
/// 3 to 17 bytes with its own length (GA27-3136, control vectors).
pub fn valid_fqpcid(vector: &[u8]) -> bool {
    vector.len() >= 11
        && vector[0] == 0x60
        && usize::from(vector[1]) + 2 == vector.len()
        && (12..=26).contains(&vector[1])
        && usize::from(vector[10]) + 9 == usize::from(vector[1])
}

/// The X'60' FQPCID among a BIND RU's control vectors, found by key.
pub fn bind_fqpcid(ru: &[u8]) -> Option<&[u8]> {
    let tail = bind_tail(ru)?;
    control_vectors(&ru[tail.vectors_offset..])?
        .into_iter()
        .find(|(_, vector)| vector[0] == 0x60)
        .map(|(_, vector)| vector)
}

/// Structured user data (GA27-3136, BIND user data) checked as a receiver:
/// subfields walked by length, unknown keys skipped. The X'02' mode, if
/// `mode` is given, must be present once and match after trailing X'40'
/// is trimmed from both. With `identity`, the X'03' session instance and
/// the X'04' PLU name must be present; a present X'04' must name `plu`.
pub fn user_data_matches(user: &[u8], mode: Option<&[u8]>, plu: &[u8], identity: bool) -> bool {
    if user.first() != Some(&0) {
        return false;
    }
    let (mut has_mode, mut instance, mut has_plu) = (false, false, false);
    let mut cursor = 1;
    while cursor < user.len() {
        let length = usize::from(user[cursor]);
        let Some(field) = user.get(cursor + 1..cursor + 1 + length) else {
            return false;
        };
        if length == 0 {
            return false;
        }
        match field[0] {
            2 => {
                if has_mode
                    || mode.is_some_and(|mode| trim_blanks(&field[1..]) != trim_blanks(mode))
                {
                    return false;
                }
                has_mode = true;
            }
            3 => {
                if instance || length < 2 || field[1] != 1 {
                    return false;
                }
                instance = true;
            }
            4 => {
                if has_plu || field[1..] != *plu {
                    return false;
                }
                has_plu = true;
            }
            _ => {}
        }
        cursor += 1 + length;
    }
    (mode.is_none() || has_mode) && (!identity || (instance && has_plu))
}

/// V4R4 and V5R4 repeat the seven-byte X'03' session instance in user
/// subfield X'13' (X'13', X'00', X'B0', instance). V3R2 omits X'13'; when
/// both are present in that form the copy must match.
pub fn session_instance_copy_matches(user: &[u8]) -> bool {
    let (mut instance, mut copy) = (None, None);
    let mut cursor = 1;
    while cursor < user.len() {
        let length = usize::from(user[cursor]);
        let Some(field) = user.get(cursor + 1..cursor + 1 + length) else {
            return false;
        };
        match (field.first(), length) {
            (Some(3), 9) => instance = Some(&field[2..9]),
            (Some(0x13), 10) if field[1..3] == [0, 0xb0] => copy = Some(&field[3..10]),
            _ => {}
        }
        cursor += 1 + length.max(1);
    }
    match (instance, copy) {
        (Some(instance), Some(copy)) => instance == copy,
        _ => true,
    }
}

/// The mode name in structured user data with trailing X'40' trimmed, or
/// `None` when absent or malformed.
pub fn user_data_mode(user: &[u8]) -> Option<&[u8]> {
    if user.first() != Some(&0) {
        return None;
    }
    let mut cursor = 1;
    while cursor < user.len() {
        let length = usize::from(user[cursor]);
        let field = user.get(cursor + 1..cursor + 1 + length)?;
        if *field.first()? == 2 {
            return Some(trim_blanks(&field[1..]));
        }
        cursor += 1 + length;
    }
    None
}

fn trim_blanks(name: &[u8]) -> &[u8] {
    let end = name.iter().rposition(|&b| b != 0x40).map_or(0, |i| i + 1);
    &name[..end]
}

/// Test vector parts for a V3R2-style partner, shared by the tests (in
/// this and the transport crates) that derive V3R2 variants from captured
/// V4R4/V5R4 images. The helpers panic on malformed input.
#[doc(hidden)]
pub mod v3r2 {
    /// X'2C' COS/TPF for #INTER.
    pub const COS_INTER: [u8; 10] = [0x2c, 0x08, 0x01, 0x06, 0x7b, 0xc9, 0xd5, 0xe3, 0xc5, 0xd9];

    /// Rewrite a BIND RU's fixed part as V3R2 sends it: X'86' RUs both
    /// ways (512 bytes), security byte X'80', no adaptive pacing.
    pub fn fixed(ru: &mut [u8]) {
        ru[10] = 0x86;
        ru[11] = 0x86;
        ru[23] = 0x80;
        ru[25] = 0;
    }

    /// Remove the X'13' user data subfield from a BIND RU, fixing the user
    /// data length. Returns the RU unchanged when it has none.
    pub fn without_x13(ru: &[u8]) -> Vec<u8> {
        let tail = super::bind_tail(ru).unwrap();
        let user_len_offset = 28 + tail.plu.len();
        let user_start = user_len_offset + 1;
        let mut user = vec![0];
        let mut cursor = 1;
        while cursor < tail.user.len() {
            let len = usize::from(tail.user[cursor]);
            if tail.user[cursor + 1] != 0x13 {
                user.extend_from_slice(&tail.user[cursor..cursor + 1 + len]);
            }
            cursor += 1 + len;
        }
        let mut out = ru[..user_len_offset].to_vec();
        out.push(user.len() as u8);
        out.extend_from_slice(&user);
        out.extend_from_slice(&ru[user_start + tail.user.len()..]);
        out
    }

    /// Replace a trailing X'2C' vector (or append one) with #INTER.
    pub fn with_cos_inter(ru: &[u8]) -> Vec<u8> {
        let tail = super::bind_tail(ru).unwrap();
        let mut out = ru[..tail.vectors_offset].to_vec();
        for (_, vector) in super::control_vectors(&ru[tail.vectors_offset..]).unwrap() {
            if vector[0] != 0x2c {
                out.extend_from_slice(vector);
            }
        }
        out.extend_from_slice(&COS_INTER);
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_ru_sizes() {
        assert_eq!(decode_ru_size(0x86), 512);
        assert_eq!(decode_ru_size(0xc7), 1536);
        assert_eq!(decode_ru_size(0x8c), 32768);
        assert_eq!(decode_ru_size(0x07), 0);
    }

    #[test]
    fn fixed_part_ignores_negotiable_fields() {
        let template: [u8; 27] = [
            0x31, 0, 0x13, 7, 0xb0, 0xb0, 0x51, 0x33, 3, 0x83, 0xc7, 0xc7, 0x83, 3, 6, 2, 0, 0, 0,
            0, 0, 0, 0, 0x94, 0x43, 0x40, 0,
        ];
        let mut ru = template;
        v3r2::fixed(&mut ru);
        ru[8] = 7;
        assert!(fixed_bind_matches(&ru, &template));
        ru[25] = 0x60;
        assert!(!fixed_bind_matches(&ru, &template));
        ru = template;
        ru[10] = 0x07; // no size coded
        assert!(!fixed_bind_matches(&ru, &template));
        ru = template;
        ru[14] = 7; // other PS profile
        assert!(!fixed_bind_matches(&ru, &template));
    }

    #[test]
    fn negotiates_and_clamps_ru_sizes() {
        let mut response = [0u8; 27];
        let mut request = [0u8; 27];
        request[10] = 0x86;
        request[11] = 0x8c;
        negotiate_ru_sizes(&mut response, &request, 0xc7);
        assert_eq!(response[10..12], [0x86, 0xc7]);
        request[10] = 0x07;
        clamp_ru_sizes(&mut request, 0xc7);
        assert_eq!(request[10..12], [0xc7, 0xc7]);
    }

    #[test]
    fn rh_masks_pacing_and_window_bits() {
        for rh1 in [0x80, 0x84, 0x85, 0x81] {
            assert!(bind_rh1_matches(rh1, 0x80));
        }
        assert!(!bind_rh1_matches(0x90, 0x80));
        assert!(is_isolated_pacing(&[0x83, 1, 0], &[]));
        assert!(is_isolated_pacing(&[0x83, 1, 0], &[0, 0, 7]));
        assert!(!is_isolated_pacing(&[0x83, 1, 0], &[0]));
    }

    #[test]
    fn walks_vectors_in_any_order() {
        let fq = [0x60, 12, 1, 2, 3, 4, 5, 6, 7, 8, 3, 0xc1, 0xc2, 0xc3];
        let mut tail = v3r2::COS_INTER.to_vec();
        tail.extend_from_slice(&[0x66, 1, 0]);
        tail.extend_from_slice(&fq);
        let vectors = control_vectors(&tail).unwrap();
        assert_eq!(vectors.len(), 3);
        assert_eq!(vectors[2].1, fq);
        let mut duplicate = tail.clone();
        duplicate.extend_from_slice(&[0x66, 0]);
        assert!(control_vectors(&duplicate).is_none());
        assert!(control_vectors(&tail[..tail.len() - 1]).is_none());
    }

    #[test]
    fn user_data_skips_unknown_and_trims_mode() {
        let plu = [0xc1, 0x4b, 0xc2];
        let mut user = vec![0, 9, 2, 0xc2, 0xc1, 0xe3, 0xc3, 0xc8, 0x40, 0x40, 0x40];
        user.extend_from_slice(&[4, 4, 0xc1, 0x4b, 0xc2]);
        user.extend_from_slice(&[3, 0x55, 0, 0]);
        let batch = [0xc2, 0xc1, 0xe3, 0xc3, 0xc8];
        assert!(user_data_matches(&user, Some(&batch), &plu, false));
        assert!(!user_data_matches(&user, Some(&batch), &plu, true)); // no X'03'
        assert!(!user_data_matches(&user, Some(&[0xc1]), &plu, false));
        assert_eq!(user_data_mode(&user), Some(&batch[..]));
        let mut twice = user.clone();
        twice.extend_from_slice(&[2, 2, 0xc1]);
        assert!(!user_data_matches(&twice, None, &plu, false));
    }
}
