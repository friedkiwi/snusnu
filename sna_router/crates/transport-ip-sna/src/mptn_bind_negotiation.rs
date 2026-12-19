//! Bounded validation of the reduced BIND/BIND_RSP images in TCP62 Connect.
//!
//! IBM's TCP62 draft §5.3.1.1.2 carries BIND connection data; V5R4 AnyNet
//! includes SNF and RH before the RU. IBM SNA Formats GA27-3136, chapters
//! 5.1 and 7, defines the LU 6.2 fixed fields and structured user data.

use router_core::bind_profile::{bind_rh1_matches, bind_tail, control_vectors, decode_ru_size};
use std::{error::Error, fmt};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BindNegotiationError {
    Truncated,
    Unsupported,
    WrongSession,
    WrongMode,
    InvalidCapabilities,
}

impl fmt::Display for BindNegotiationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "invalid TCP62 BIND negotiation: {self:?}")
    }
}

impl Error for BindNegotiationError {}

struct BindFields<'a> {
    fixed: &'a [u8],
    mode: Vec<u8>,
    slu: &'a [u8],
    user_slu: Option<Vec<u8>>,
    fqpcid: &'a [u8],
}

/// X'60' FQPCID has an eight-byte PCID followed by a variable length
/// network-qualified CP name (IBM SNA Formats GA27-3136, chapter 8).
pub(crate) fn fqpcid_at(data: &[u8], offset: usize) -> Result<&[u8], BindNegotiationError> {
    let header = data
        .get(offset..offset + 11)
        .ok_or(BindNegotiationError::Truncated)?;
    let cp_len = header[10] as usize;
    if header[0] != 0x60 || !(3..=17).contains(&cp_len) || header[1] as usize != 9 + cp_len {
        return Err(BindNegotiationError::Unsupported);
    }
    data.get(offset..offset + 11 + cp_len)
        .ok_or(BindNegotiationError::Truncated)
}

fn user_identity(user: &[u8]) -> Result<(Vec<u8>, Option<Vec<u8>>), BindNegotiationError> {
    if user.first() != Some(&0) {
        return Err(BindNegotiationError::Unsupported);
    }
    let mut cursor = 1;
    let mut found = None;
    let mut user_slu = None;
    while cursor < user.len() {
        let size = user[cursor] as usize;
        let end = cursor + 1 + size;
        if size == 0 || end > user.len() {
            return Err(BindNegotiationError::Unsupported);
        }
        if user[cursor + 1] == 2 {
            if found.is_some() || size > 9 {
                return Err(BindNegotiationError::Unsupported);
            }
            let name = &user[cursor + 2..end];
            let trimmed = name
                .iter()
                .rposition(|&byte| byte != 0x40)
                .map_or(0, |i| i + 1);
            found = Some(name[..trimmed].to_vec());
        } else if user[cursor + 1] == 5 {
            if user_slu.is_some() || size < 2 {
                return Err(BindNegotiationError::Unsupported);
            }
            user_slu = Some(user[cursor + 2..end].to_vec());
        }
        cursor = end;
    }
    Ok((found.unwrap_or_default(), user_slu))
}

fn fields(data: &[u8], response: bool) -> Result<BindFields<'_>, BindNegotiationError> {
    if data.len() < 5 + 27 + 4 || data[5] != 0x31 {
        return Err(BindNegotiationError::Truncated);
    }
    // RSP(BIND) RH byte 1 is compared without its hop-local pacing and
    // larger-window bits: V4R4 answers X'EB8500'.
    if (response && (data[2] != 0xeb || !bind_rh1_matches(data[3], 0x80) || data[4] != 0))
        || (!response && (data[2] & 0xe0 != 0x60 || data[3] & 0x01 != 0))
    {
        return Err(BindNegotiationError::Unsupported);
    }
    let ru = &data[5..];
    if ru[2..4] != [0x13, 0x07] || ru[14..16] != [0x06, 0x02] || ru[26] != 0 {
        return Err(BindNegotiationError::Unsupported);
    }
    for i in [10, 11] {
        if decode_ru_size(ru[i]) < 8 {
            return Err(BindNegotiationError::Unsupported);
        }
    }
    // Names (which V4R4 and V5R4 responses omit) and the user request
    // correlation may be present; the FQPCID is found by key among the
    // control vectors, which may come in any order.
    let tail = bind_tail(ru).ok_or(BindNegotiationError::Truncated)?;
    let vectors =
        control_vectors(&ru[tail.vectors_offset..]).ok_or(BindNegotiationError::Unsupported)?;
    let fqpcid = vectors
        .iter()
        .find(|(_, vector)| vector[0] == 0x60)
        .map(|&(offset, _)| fqpcid_at(ru, tail.vectors_offset + offset))
        .ok_or(BindNegotiationError::Unsupported)??;
    let slu = tail.slu;
    let (mode, user_slu) = user_identity(tail.user)?;
    Ok(BindFields {
        fixed: &ru[..27],
        mode,
        slu,
        user_slu,
        fqpcid,
    })
}

/// Correlation token from a validated user BIND request. Native user UNBIND
/// must carry this exact FQPCID when retiring a live session locally.
pub fn request_fqpcid(data: &[u8]) -> Result<&[u8], BindNegotiationError> {
    Ok(fields(data, false)?.fqpcid)
}

/// Validate the native BIND correlation that TCP62 itself does not provide:
/// the mode, FQPCID, LU 6.2 profile, and negotiated capabilities.
pub fn validate_positive_response(
    request: &[u8],
    response: &[u8],
) -> Result<(), BindNegotiationError> {
    let request = fields(request, false)?;
    let response = fields(response, true)?;
    if request.fqpcid != response.fqpcid {
        return Err(BindNegotiationError::WrongSession);
    }
    if request.mode != response.mode {
        return Err(BindNegotiationError::WrongMode);
    }
    // The SLU names itself in user subfield X'05'; a response without one
    // may name it in the SLU name field instead.
    let named_slu = response
        .user_slu
        .as_deref()
        .or((!response.slu.is_empty()).then_some(response.slu));
    if named_slu != Some(request.slu) {
        return Err(BindNegotiationError::WrongSession);
    }
    // Only the LU 6.2 identity is compared: type, FM and TS profiles
    // (bytes 0-3) and PS profile (bytes 14-15). The FM usage, pacing, RU
    // sizes and security fields are the responder's to negotiate (the 5494
    // controller response changes byte 6, pacing and security); byte 25
    // may set or clear the limited-resource indicator (bit 1) but must not
    // select compression (bits 6-7), which was not offered; byte 26
    // (cryptography) is zero.
    if request.fixed[..4] != response.fixed[..4]
        || request.fixed[14..16] != response.fixed[14..16]
        || response.fixed[25] & 0x03 != 0
    {
        return Err(BindNegotiationError::Unsupported);
    }
    let requested = request.fixed[24];
    let accepted = response.fixed[24];
    let sync = accepted & 0x60;
    if (sync != 0x20 && sync != 0x40)
        || (requested & 0x60 == 0x20 && sync != 0x20)
        || accepted & 0x03 != requested & 0x03
        || accepted & 0x9c != 0
    {
        return Err(BindNegotiationError::InvalidCapabilities);
    }
    if request.slu.is_empty() {
        return Err(BindNegotiationError::Unsupported);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(s: &str) -> Vec<u8> {
        s.as_bytes()
            .chunks_exact(2)
            .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
            .collect()
    }

    // Reduced SNF/RH/RU images from V5R4 direct AnyNet p7/p9. No app payload.
    const REQUEST: &str = "00006b800031001307b0b0513303838c8c8303060200000000000000944300000be2d6d3d5c5e34be2d5c1c12d0009024040404040404040090301238ff2ee2700000c04e2d6d3d5c5e34be2d5c1c10a1300b0238ff2ee270000000be2d6d3d5c5e34be2d5c1c26014cec37477b5dc299a0be2d6d3d5c5e34be2d5c1c12c0a01087bc3d6d5d5c5c3e3";
    const RESPONSE: &str = "0000eb800031001307b0b0513303038c8c830306020000000000000094430000002600090240404040404040400203020c05e2d6d3d5c5e34be2d5c1c20a1300b0238ff4f5c3000000006014cec37477b5dc299a0be2d6d3d5c5e34be2d5c1c1";
    const V4R4_REQUEST: &str = "00006b840031001307b0b051330383c7c78303060200000000000000944340000be2d6d3d5c5e34be2d5c1c12d0009024040404040404040090301235069de6780000c04e2d6d3d5c5e34be2d5c1c10a1300b0235069de678000000be2d6d3d5c5e34be2d5c1c26014cec37477b5dbed8d0be2d6d3d5c5e34be2d5c1c12c0a01087bc3d6d5d5c5c3e3";
    const V4R4_RESPONSE: &str = "0000eb800031001307b0b051330080c7c7800006020000000000000094434000002600090240404040404040400203020c05e2d6d3d5c5e34be2d5c1c20a1300b023506a33da800000006014cec37477b5dbed8d0be2d6d3d5c5e34be2d5c1c1";
    // Alice V4R4 user BIND sent to Bob V5R4 over EE, and Bob's positive
    // response captured on 2026-11-03. The secondary sets fixed byte 25's
    // 0x40 bit while preserving the negotiated LU and FQPCID.
    const EE_REQUEST: &str = "00006b800031001307b0b0513303838c8c8303060200000000000000944300000cd8c1c1d3c9c3c54be2d5c1c12e0009024040404040404040090301262d1483ba00000d04d8c1c1d3c9c3c54be2d5c1c10a1300b0262d1483ba0000000ad8c1c2d6c24be2d5c1c26015d8e7221f0a553c960cd8c1c1d3c9c3c54be2d5c1c12c0a01087bc3d6d5d5c5c3e3";
    const EE_RESPONSE: &str = "0000eb800031001307b0b0513303038c8c830306020000000000000094434000002500090240404040404040400203020b05d8c1c2d6c24be2d5c1c20a1300b0262d1598d5800000006015d8e7221f0a553c960cd8c1c1d3c9c3c54be2d5c1c1620881010300f0f10001";

    #[test]
    fn accepts_captured_ee_bind_response_selecting_byte_25_option() {
        let request = hex(EE_REQUEST);
        let response = hex(EE_RESPONSE);
        assert_eq!(validate_positive_response(&request, &response), Ok(()));
        // Byte 25 bit 1 is the limited-resource indicator, which the SLU
        // may set; other bits but compression (6-7) do not matter.
        let mut flagged = response.clone();
        flagged[5 + 25] = 0x60;
        assert_eq!(validate_positive_response(&request, &flagged), Ok(()));
        let mut unsupported = response.clone();
        unsupported[5 + 25] = 0x41; // compression selected, never offered
        assert_eq!(
            validate_positive_response(&request, &unsupported),
            Err(BindNegotiationError::Unsupported)
        );
        unsupported = response;
        unsupported[5 + 26] = 1;
        assert_eq!(
            validate_positive_response(&request, &unsupported),
            Err(BindNegotiationError::Unsupported)
        );
    }

    #[test]
    fn accepts_observed_v5r4_5494_controller_bind_response() {
        let request = hex(concat!(
            "00006b800031001307b0b0d0b300008686800006020000000000000000230000",
            "0ee2d5e4e2d5e44bd7d9c9d5e3c5d91a000802d8d9d4e3e6e2c30f04",
            "e2d5e4e2d5e44bd7d9c9d5e3c5d9000fe2d6d3d5c5e34be2f1f0f5f4f5f0f4",
            "6013b35f896bd26878d10ae2d5e4e2d5e44be2e5c3"
        ));
        let response = hex(concat!(
            "0000eb800031001307b0b050b30007868687000602000000000000009023000000",
            "1b000802d8d9d4e3e6e2c31005e2d6d3d5c5e34be2f1f0f5f4f5f0f40000",
            "6013b35f896bd26878d10ae2d5e4e2d5e44be2e5c3"
        ));
        assert_eq!(validate_positive_response(&request, &response), Ok(()));
    }

    #[test]
    fn accepts_captured_anynet_bind_negotiation_and_confirm_downgrade() {
        let request = hex(REQUEST);
        let response = hex(RESPONSE);
        assert_eq!(validate_positive_response(&request, &response), Ok(()));
        let mut confirm_only = response;
        confirm_only[5 + 24] = 0x23;
        assert_eq!(validate_positive_response(&request, &confirm_only), Ok(()));
        assert_eq!(
            validate_positive_response(&hex(V4R4_REQUEST), &hex(V4R4_RESPONSE)),
            Ok(())
        );
    }

    /// A reduced BIND or RSP(BIND) image rewritten as a V3R2 partner sends
    /// it: RH byte 1 `rh1`, X'86' RUs, security X'80', no adaptive pacing,
    /// no X'13' user subfield, and (requests) COS #INTER.
    fn v3r2_image(image: &[u8], rh1: u8) -> Vec<u8> {
        use router_core::bind_profile::v3r2;
        let mut ru = v3r2::without_x13(&image[5..]);
        if image[2] != 0xeb {
            ru = v3r2::with_cos_inter(&ru);
        }
        v3r2::fixed(&mut ru);
        let mut out = image[..5].to_vec();
        out[3] = rh1;
        out.extend_from_slice(&ru);
        out
    }

    #[test]
    fn accepts_v3r2_style_bind_negotiation() {
        let request = v3r2_image(&hex(V4R4_REQUEST), 0x84);
        let mut response = v3r2_image(&hex(V4R4_RESPONSE), 0x85);
        response[5 + 8..5 + 14].copy_from_slice(&[3, 1, 0x86, 0x86, 0x81, 3]);
        assert_eq!(validate_positive_response(&request, &response), Ok(()));
        assert_eq!(request_fqpcid(&request).unwrap()[0], 0x60);
        // A response that names both LUs and the SLU only in its name field.
        let base = hex(V4R4_RESPONSE);
        let mut named = base[..5 + 27].to_vec();
        named.push(11);
        named.extend_from_slice(&hex("e2d6d3d5c5e34be2d5c1c1")); // SOLNET.SNAA
        let tail = router_core::bind_profile::bind_tail(&base[5..]).unwrap();
        let user: Vec<u8> = {
            // Drop X'05', keep the rest.
            let mut user = vec![0];
            let mut cursor = 1;
            while cursor < tail.user.len() {
                let len = tail.user[cursor] as usize;
                if tail.user[cursor + 1] != 5 {
                    user.extend_from_slice(&tail.user[cursor..cursor + 1 + len]);
                }
                cursor += 1 + len;
            }
            user
        };
        named.push(user.len() as u8);
        named.extend_from_slice(&user);
        named.push(0);
        let slu = [
            0xe2, 0xd6, 0xd3, 0xd5, 0xc5, 0xe3, 0x4b, 0xe2, 0xd5, 0xc1, 0xc2,
        ];
        named.push(slu.len() as u8);
        named.extend_from_slice(&slu);
        named.extend_from_slice(&base[5 + tail.vectors_offset..]);
        assert_eq!(
            validate_positive_response(&hex(V4R4_REQUEST), &named),
            Ok(())
        );
        let mut wrong_rh = response.clone();
        wrong_rh[3] = 0x90;
        assert_eq!(
            validate_positive_response(&request, &wrong_rh),
            Err(BindNegotiationError::Unsupported)
        );
    }

    #[test]
    fn rejects_wrong_session_mode_and_undefined_sync_level() {
        let request = hex(REQUEST);
        let response = hex(RESPONSE);
        let mut wrong = response.clone();
        *wrong.last_mut().unwrap() ^= 1;
        assert_eq!(
            validate_positive_response(&request, &wrong),
            Err(BindNegotiationError::WrongSession)
        );
        wrong = response.clone();
        wrong[5 + 24] = 0x03;
        assert_eq!(
            validate_positive_response(&request, &wrong),
            Err(BindNegotiationError::InvalidCapabilities)
        );
        wrong = response;
        let mode_pos = wrong.windows(8).position(|part| part == [0x40; 8]).unwrap();
        wrong[mode_pos] = 0xc1;
        assert_eq!(
            validate_positive_response(&request, &wrong),
            Err(BindNegotiationError::WrongMode)
        );
        let mut wrong_lu = hex(RESPONSE);
        let slu_pos = wrong_lu
            .windows(12)
            .position(|part| {
                part == [
                    0x0c, 0x05, 0xe2, 0xd6, 0xd3, 0xd5, 0xc5, 0xe3, 0x4b, 0xe2, 0xd5, 0xc1,
                ]
            })
            .unwrap();
        wrong_lu[slu_pos + 11] ^= 1;
        assert_eq!(
            validate_positive_response(&request, &wrong_lu),
            Err(BindNegotiationError::WrongSession)
        );
    }
}
