//! Tolerant checks of LU 6.2 BIND and RSP(BIND) fields that partners
//! (OS/400 releases, VTAM, Communications Server) vary.
//!
//! The fixed part of a BIND RU (bytes 0-26) mixes fields LU 6.2 fixes with
//! fields each partner chooses and the secondary negotiates in RSP(BIND)
//! (IBM *SNA Formats* GA27-3136-20 6.3.20; *LU 6.2 Peer Protocols*
//! SC31-6808 3.5.11.2, Figure 5-10):
//!
//! - bytes 6, 7: FM usage. LU 6.2 fixes FM headers, INB bracket reset and
//!   rule 1 (byte 6), symmetric recovery and the HDX-FF reset state
//!   (byte 7). The send/receive mode is X'00' (OS/400: byte 7 X'33') or
//!   HDX-FF (VTAM: X'B3'); the contention winner and the BIND queuing bit
//!   (OS/400 X'51', VTAM X'50') belong to the PLU.
//! - bytes 8, 9, 12, 13: the pacing windows; each response sets its own.
//!   Byte 9 bit 0 (X'80') offers adaptive session-level pacing.
//! - bytes 10, 11: the maximum RU sizes (X'ab' = a*2**b). Any valid size is
//!   accepted and a response lowers it to what this end takes: V5R4 offers
//!   X'C7' or X'8C', V4R4 X'86' or X'C7', V3R2 X'86', VTAM X'85'.
//! - byte 23: the security support indicators. V3R2 sends X'80', V4R4 and
//!   later X'94', VTAM X'00'.
//! - byte 24: synchronization level, reinitiation, parallel sessions and
//!   CNOS. V4R4 offers SYNCPT (X'43'), VTAM CONFIRM (X'23').
//! - byte 25: bit 1 (X'40') is the limited-resource session indicator,
//!   bit 2 a same-TG hint for a network node server, bits 6-7 compression.
//!   OS/400 native links set X'40'; AnyNet, V3R2 and VTAM send X'00'.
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
/// the negotiable fields described in the module documentation. In byte
/// 25 the limited-resource indicator, the same-TG hint and the reserved
/// bits are not compared; a compression offer (bits 6-7), which these
/// relays cannot honour, is refused.
pub fn fixed_bind_matches(ru: &[u8], template: &[u8; 27]) -> bool {
    if ru.len() < 27 {
        return false;
    }
    (0..27).all(|i| match i {
        8 | 9 | 12 | 13 | 23 => true,
        25 => ru[i] & 0x03 == 0,
        10 | 11 => decode_ru_size(ru[i]) >= 8,
        _ => ru[i] == template[i],
    })
}

/// Byte 9 bit 0 of a BIND or RSP(BIND): adaptive session-level pacing is
/// supported by the sender (GA27-3136-20 6.3.20).
pub const BIND_ADAPTIVE_PACING: u8 = 0x80;

/// Whether `ru`, a BIND RU, carries the values LU 6.2 fixes in its fixed
/// part (SC31-6808 Figure 5-10, fields marked F) and only defined values in
/// the fields it negotiates. Reserved bits, the PLU's choices (contention
/// winner, BIND queuing, alternate code, whole BIUs) and the pacing windows
/// are not checked. Cryptography (byte 26) is checked by the negotiator.
pub fn lu62_fixed_valid(ru: &[u8]) -> bool {
    ru.len() >= 27
        && ru[..4] == [0x31, 0x00, 0x13, 0x07]
        // Multiple-RU chains, immediate request mode, definite or exception
        // response, no EB; bits 4-6 are reserved for TS profile 7.
        && ru[4] & 0xf1 == 0xb0
        && ru[5] & 0xf1 == 0xb0
        // FM headers allowed, INB bracket reset state, rule 1.
        && ru[6] & 0x70 == 0x50
        // Full-duplex (X'00', OS/400) or HDX-FF (X'80'); symmetric recovery;
        // HDX-FF reset state SEND for the primary.
        && matches!(ru[7] & 0xc0, 0x00 | 0x80)
        && ru[7] & 0x21 == 0x21
        && decode_ru_size(ru[10]) >= 8
        && decode_ru_size(ru[11]) >= 8
        && ru[14] == 0x06
        && ru[15] == 0x02
        // CONFIRM or SYNCPT; 00 and 11 are not defined.
        && matches!(ru[24] & 0x60, 0x20 | 0x40)
}

/// Session-level pacing a secondary selects for its RSP(BIND).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ResponsePacing {
    /// Adaptive pacing; the BIND must offer it (byte 9 bit 0).
    Adaptive,
    /// Fixed pacing. `receive_window` (1-63) is this end's limit for
    /// requests arriving from the primary.
    Fixed { receive_window: u8 },
}

/// The fixed part of a secondary's RSP(BIND) to the LU 6.2 BIND `ru`
/// (already checked with [`lu62_fixed_valid`]), following the secondary's
/// rules in SC31-6808 3.5.11.2 for an SLU with no session security,
/// cryptography or compression, that takes segmented RUs:
///
/// - bytes 0-5, 14-15: the LU 6.2 values.
/// - byte 6: FM headers, INB, rule 1; the BIND queuing bit is echoed (as
///   OS/400 does; it has no meaning in a response); reserved bits zero.
/// - byte 7: send/receive mode and contention winner copied from the BIND
///   (parallel sessions take the BIND's winner); control vectors included
///   when the BIND has them (the FQPCID is echoed); HDX-FF reset SEND.
/// - bytes 8, 9, 12, 13: staging copied. Adaptive: windows zero, byte 9
///   bit 0 set. Fixed: secondary send from the primary receive window
///   (one-stage) or the secondary send window; secondary receive the
///   smaller of the BIND's and `receive_window` (`receive_window` when the
///   BIND has 0); primary send equal to it (one-stage) or the BIND's;
///   primary receive the BIND's.
/// - bytes 10, 11: the BIND's sizes, lowered to `max_ru`.
/// - bytes 16-23, 26: zero (no security, no cryptography).
/// - byte 24: CONFIRM (SYNCPT negotiated down); parallel-session and CNOS
///   support as offered; reinitiation copied when it applies (no parallel
///   sessions).
/// - byte 25: the limited-resource indicator echoed; no compression.
pub fn negotiate_lu62_response_fixed(ru: &[u8], pacing: ResponsePacing, max_ru: u8) -> [u8; 27] {
    let mut fixed = [0u8; 27];
    fixed[..8].copy_from_slice(&[
        0x31,
        0x00,
        0x13,
        0x07,
        0xb0,
        0xb0,
        0x50 | (ru[6] & 0x01),
        (ru[7] & 0xf2) | 0x01,
    ]);
    let (secondary_stage, primary_stage) = (ru[8] & 0x80, ru[12] & 0x80);
    match pacing {
        ResponsePacing::Adaptive => {
            fixed[8] = secondary_stage;
            fixed[9] = BIND_ADAPTIVE_PACING;
            fixed[12] = primary_stage;
            fixed[13] = 0;
        }
        ResponsePacing::Fixed { receive_window } => {
            let local = receive_window & 0x3f;
            let secondary_send = if secondary_stage == 0 {
                ru[13] & 0x3f // one-stage: equals the primary receive window
            } else {
                ru[8] & 0x3f
            };
            let secondary_receive = match ru[9] & 0x3f {
                0 => local,
                offered => offered.min(local),
            };
            let primary_send = if primary_stage != 0 {
                secondary_receive // one-stage
            } else {
                ru[12] & 0x3f
            };
            fixed[8] = secondary_stage | secondary_send;
            fixed[9] = secondary_receive;
            fixed[12] = primary_stage | primary_send;
            fixed[13] = ru[13] & 0x3f;
        }
    }
    negotiate_ru_sizes(&mut fixed, ru, max_ru);
    fixed[14] = 0x06;
    fixed[15] = 0x02;
    let parallel = ru[24] & 0x02 != 0;
    fixed[24] = 0x20 | (ru[24] & 0x03) | if parallel { 0 } else { ru[24] & 0x0c };
    fixed[25] = ru[25] & 0x40;
    fixed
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

/// Length of a BIND or RSP(BIND) RU's fixed part: 27 bytes, plus the
/// additional cryptography options (GA27-3136-20 6.3.20, bytes 27-k) whose
/// length byte 26 bits 4-7 give: X'0' or X'9'. `None` for other lengths.
pub fn fixed_part_len(ru: &[u8]) -> Option<usize> {
    match ru.get(26)? & 0x0f {
        0 => Some(27),
        9 => Some(36),
        _ => None,
    }
}

/// Split a BIND or RSP(BIND) RU into its PLU name, user data, user request
/// correlation, and SLU name, each of any length, and the control vectors.
/// Session-level cryptography options, if present, are skipped by length.
pub fn bind_tail(ru: &[u8]) -> Option<BindTail<'_>> {
    let mut offset = fixed_part_len(ru)?;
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
/// malformed X'2C' (COS/TPF: priority, then a COS name of any length up to
/// the vector) or X'60' (FQPCID) is refused, as is a second X'60', X'2B' or
/// X'2C', or a second X'0E' of the same name type. A BIND may carry two
/// X'0E' vectors, types X'F3' (PLU network name) and X'F4' (CP name)
/// (GA27-3136-20 6.3.20); other keys may repeat.
pub fn control_vectors(bytes: &[u8]) -> Option<Vec<(usize, &[u8])>> {
    let mut vectors: Vec<(usize, &[u8])> = Vec::new();
    let mut offset = 0;
    while offset < bytes.len() {
        let length = usize::from(*bytes.get(offset + 1)?);
        let vector = bytes.get(offset..offset + 2 + length)?;
        let duplicate = vectors.iter().any(|(_, seen)| match vector[0] {
            0x2b | 0x2c | 0x60 => seen[0] == vector[0],
            0x0e => seen[0] == 0x0e && seen.get(2) == vector.get(2),
            _ => false,
        });
        if duplicate {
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
/// is trimmed from both. With `identity`, the X'03' session instance
/// (format X'01', or X'00' from VTAM) and the X'04' PLU name must be
/// present; a present X'04' must name `plu`.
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
            // Session instance identifier format X'01', or the retired
            // X'00' that VTAM still sends (GA27-3136-20 8.2.4).
            3 => {
                if instance || length < 2 || field[1] > 1 {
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

/// The X'03' session instance identifier subfield of structured user
/// data, from its key: format byte, then the PLU's 1-7 byte string.
pub fn user_session_instance(user: &[u8]) -> Option<&[u8]> {
    if user.first() != Some(&0) {
        return None;
    }
    let mut cursor = 1;
    while cursor < user.len() {
        let length = usize::from(user[cursor]);
        let field = user.get(cursor + 1..cursor + 1 + length)?;
        if *field.first()? == 3 {
            return Some(field);
        }
        cursor += 1 + length;
    }
    None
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
    /// ways (512 bytes), security byte X'80', no adaptive pacing (byte 9
    /// bit 0) and no limited-resource indicator (byte 25).
    pub fn fixed(ru: &mut [u8]) {
        ru[9] &= !super::BIND_ADAPTIVE_PACING;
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
pub(crate) mod tests {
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
        ru[25] = 0x60; // limited resource and same-TG hint: not compared
        assert!(fixed_bind_matches(&ru, &template));
        ru[25] = 0x41; // compression offered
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

    /// The sanitized VTAM SNASVCMG BIND RU (fixed part and control vectors)
    /// from the Go test TestManagementResponseAcceptsVTAMBindSequenceNumber.
    pub(crate) const VTAM_MANAGEMENT_BIND_PIU: &str = concat!(
        "2d00010200566b800031001307b0b050b33f808585803f06020000000000000000230000",
        "0bd5c5e3c14bc8d6e2e3c1d722000902e2d5c1e2e5c3d4c7090300112233445566770c04",
        "d5c5e3c14bc8d6e2e3c1d7000be2d5e4e2d5e44bd7c9d5c76014e7112233445566770bd5",
        "c5e3c14bc8d6e2e3c1d72c0a0708e2d5c1e2e5c3d4c72b13010111460f80010ae2d5e4e2",
        "d5e44be2e5c304"
    );

    pub(crate) fn hex(text: &str) -> Vec<u8> {
        text.as_bytes()
            .chunks_exact(2)
            .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
            .collect()
    }

    #[test]
    fn lu62_check_accepts_vtam_and_os400_fixed_parts() {
        let vtam = hex(VTAM_MANAGEMENT_BIND_PIU);
        let ru = &vtam[9..];
        // VTAM: byte 6 X'50', byte 7 X'B3' (HDX-FF), byte 9 X'80', byte 24
        // X'23' (CONFIRM), byte 25 X'00'.
        assert_eq!(
            [ru[6], ru[7], ru[9], ru[24], ru[25], ru[26]],
            [0x50, 0xb3, 0x80, 0x23, 0, 0]
        );
        assert!(lu62_fixed_valid(ru));
        let os400: [u8; 27] = [
            0x31, 0, 0x13, 7, 0xb0, 0xb0, 0x51, 0x33, 7, 0x87, 0x86, 0x86, 0x87, 7, 6, 2, 0, 0, 0,
            0, 0, 0, 0, 0x94, 0x43, 0x40, 0,
        ];
        assert!(lu62_fixed_valid(&os400));
        // Reserved bits are ignored.
        let mut reserved = os400;
        reserved[4] |= 0x0e;
        reserved[8] |= 0x40;
        reserved[16] = 0xff;
        reserved[25] = 0xff;
        assert!(lu62_fixed_valid(&reserved));
        for (byte, value) in [
            (2, 0x12),
            (4, 0xa0),
            (6, 0x70),
            (7, 0x73),
            (7, 0x13),
            (24, 0x03),
        ] {
            let mut wrong = os400;
            wrong[byte] = value;
            assert!(!lu62_fixed_valid(&wrong), "byte {byte} = {value:#04x}");
        }
    }

    #[test]
    fn negotiates_response_fixed_part_per_secondary_rules() {
        let vtam = hex(VTAM_MANAGEMENT_BIND_PIU);
        let ru = &vtam[9..];
        let adaptive = negotiate_lu62_response_fixed(ru, ResponsePacing::Adaptive, 0x86);
        assert_eq!(
            adaptive,
            [
                0x31, 0, 0x13, 7, 0xb0, 0xb0, 0x50, 0xb3, 0, 0x80, 0x85, 0x85, 0x80, 0, 6, 2, 0, 0,
                0, 0, 0, 0, 0, 0, 0x23, 0, 0
            ]
        );
        // Fixed one-stage both ways: secondary send from primary receive
        // (63); secondary receive the local limit (the BIND has 0).
        let fixed =
            negotiate_lu62_response_fixed(ru, ResponsePacing::Fixed { receive_window: 1 }, 0x86);
        assert_eq!(fixed[8..14], [0x3f, 1, 0x85, 0x85, 0x81, 0x3f]);
        // SYNCPT negotiates down to CONFIRM; limited resource echoed;
        // compression, same-TG hint and reserved bits cleared.
        let mut os400 = ru.to_vec();
        os400[6] = 0x51 | 0x0e;
        os400[7] = 0x33 | 0x0c;
        os400[24] = 0x43 | 0x90;
        os400[25] = 0x40 | 0x23;
        let response = negotiate_lu62_response_fixed(&os400, ResponsePacing::Adaptive, 0x86);
        assert_eq!(
            [response[6], response[7], response[24], response[25]],
            [0x51, 0x33, 0x23, 0x40]
        );
        // Without parallel sessions the reinitiation responsibility applies.
        os400[24] = 0x48; // SYNCPT, primary reinitiates, no parallel sessions
        let response = negotiate_lu62_response_fixed(&os400, ResponsePacing::Adaptive, 0x86);
        assert_eq!(response[24], 0x28);
    }

    #[test]
    fn skips_cryptography_options_by_length() {
        let vtam = hex(VTAM_MANAGEMENT_BIND_PIU);
        let plain = &vtam[9..];
        let mut crypto = plain[..26].to_vec();
        crypto.push(0x19); // selective cryptography, nine more bytes
        crypto.extend_from_slice(&[0; 9]);
        crypto.extend_from_slice(&plain[27..]);
        assert_eq!(fixed_part_len(&crypto), Some(36));
        assert_eq!(
            bind_tail(&crypto).unwrap().slu,
            bind_tail(plain).unwrap().slu
        );
        assert_eq!(bind_fqpcid(&crypto), bind_fqpcid(plain));
        crypto[26] = 0x14;
        assert_eq!(fixed_part_len(&crypto), None);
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
        // Unknown keys may repeat; X'2C', X'2B' and X'60' may not.
        let mut repeated = tail.clone();
        repeated.extend_from_slice(&[0x66, 0]);
        assert_eq!(control_vectors(&repeated).unwrap().len(), 4);
        let rscv = [0x2b, 2, 1, 0];
        let mut routed = tail.clone();
        routed.extend_from_slice(&rscv);
        assert_eq!(control_vectors(&routed).unwrap().len(), 4);
        for again in [&v3r2::COS_INTER[..], &fq[..], &rscv[..]] {
            let mut duplicate = routed.clone();
            duplicate.extend_from_slice(again);
            assert!(control_vectors(&duplicate).is_none());
        }
        // Two X'0E' network names of different types (X'F3' PLU network
        // name, X'F4' CP name) are legal; two of one type are not.
        let f3 = [0x0e, 4, 0xf3, 0xc1, 0x4b, 0xc2];
        let f4 = [0x0e, 4, 0xf4, 0xc1, 0x4b, 0xc3];
        let mut names = f3.to_vec();
        names.extend_from_slice(&f4);
        names.extend_from_slice(&fq);
        assert_eq!(control_vectors(&names).unwrap().len(), 3);
        names.extend_from_slice(&f3);
        assert!(control_vectors(&names).is_none());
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
