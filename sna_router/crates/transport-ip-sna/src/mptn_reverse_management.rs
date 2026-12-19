//! Pure admission gate for the captured V5R4 reverse SNASVCMG Connect.
//!
//! TCP62 removes FID2 DAF/OAF/ODAI from Connect's BIND image. Synthetic
//! nonzero FID2 addresses below exist only to reuse the strict LU 6.2 BIND
//! parser; they are never returned or used for a native session. This module
//! can construct a response candidate but does not establish a management
//! session or authorize transmitting that candidate.

use std::io;

use router_core::{
    bind_profile::{
        bind_rh1_matches, bind_tail, control_vectors, lu62_fixed_valid,
        negotiate_lu62_response_fixed, session_instance_copy_matches, user_data_matches,
        ResponsePacing,
    },
    fid2_bind::{classify_bind, BindClass},
};

use crate::{
    mptn_bind_negotiation::{fqpcid_at, validate_positive_response},
    mptn_compensations::{required_from_connect, CompensationSet},
    mptn_connect::{Connect, Direction},
};

const SNASVCMG: [u8; 8] = [0xe2, 0xd5, 0xc1, 0xe2, 0xe5, 0xc3, 0xd4, 0xc7];
/// Largest RU an SNASVCMG session takes (512 bytes).
const MANAGEMENT_MAX_RU: u8 = 0x86;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReverseManagementConnect {
    /// The complete, validated request is retained for response correlation.
    /// Owning it does not authorize a positive response.
    request: Connect,
    fqpcid: Vec<u8>,
    peer_cp: String,
}

impl ReverseManagementConnect {
    pub fn request(&self) -> &Connect {
        &self.request
    }

    pub fn fqpcid(&self) -> &[u8] {
        &self.fqpcid
    }

    pub fn peer_cp(&self) -> &str {
        &self.peer_cp
    }
}

/// X'60' carries an eight-byte PCID followed by an EBCDIC NETID.CPNAME.
pub fn fqpcid_peer_cp(fqpcid: &[u8]) -> io::Result<String> {
    if fqpcid.len() < 13
        || fqpcid[0] != 0x60
        || fqpcid[1] as usize != fqpcid.len() - 2
        || fqpcid[10] as usize != fqpcid.len() - 11
    {
        return Err(invalid("invalid FQPCID CP field"));
    }
    let mut name = String::with_capacity(fqpcid.len() - 11);
    for &byte in &fqpcid[11..] {
        name.push(match byte {
            0xc1..=0xc9 => (b'A' + (byte - 0xc1)) as char,
            0xd1..=0xd9 => (b'J' + (byte - 0xd1)) as char,
            0xe2..=0xe9 => (b'S' + (byte - 0xe2)) as char,
            0xf0..=0xf9 => (b'0' + (byte - 0xf0)) as char,
            0x4b => '.',
            _ => return Err(invalid("invalid EBCDIC CP name")),
        });
    }
    ebcdic_lu(&name)?;
    Ok(name)
}

fn invalid(reason: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, reason)
}

fn ebcdic_lu(name: &str) -> io::Result<Vec<u8>> {
    let Some((netid, cp)) = name.split_once('.') else {
        return Err(invalid("invalid network-qualified LU policy"));
    };
    if netid.is_empty() || netid.len() > 8 || cp.is_empty() || cp.len() > 8 || cp.contains('.') {
        return Err(invalid("invalid network-qualified LU policy"));
    }
    name.bytes()
        .map(|byte| {
            Ok(match byte {
                b'A'..=b'I' => 0xc1 + (byte - b'A'),
                b'J'..=b'R' => 0xd1 + (byte - b'J'),
                b'S'..=b'Z' => 0xe2 + (byte - b'S'),
                b'0'..=b'9' => 0xf0 + (byte - b'0'),
                b'.' => 0x4b,
                _ => return Err(invalid("invalid network-qualified LU policy")),
            })
        })
        .collect()
}

/// Accept only a complete reverse SNASVCMG BIND with the fixed V5R4 profile
/// observed in the sixth isolated capture. `forbidden_fqpcid` is an optional
/// known active session instance; a duplicate would alias two LU 6.2 sessions.
pub fn classify_reverse_management_connect(
    request: Connect,
    expected_peer_lu: &str,
    expected_local_lu: &str,
    forbidden_fqpcid: Option<&[u8]>,
) -> io::Result<ReverseManagementConnect> {
    classify_reverse_management_connect_with_cp(
        request,
        expected_peer_lu,
        expected_local_lu,
        expected_peer_lu,
        forbidden_fqpcid,
    )
}

/// Admit a management BIND when the initiating CP has a different name from
/// its LU. The FQPCID carries the CP name, whereas the BIND PLU/SLU fields
/// carry LU names; IBM i does not require them to be equal.
pub fn classify_reverse_management_connect_with_cp(
    request: Connect,
    expected_peer_lu: &str,
    expected_local_lu: &str,
    expected_peer_cp: &str,
    forbidden_fqpcid: Option<&[u8]>,
) -> io::Result<ReverseManagementConnect> {
    classify_reverse_management_connect_discover_cp(
        request,
        expected_peer_lu,
        expected_local_lu,
        Some(expected_peer_cp),
        forbidden_fqpcid,
    )
}

/// Validate the complete management BIND and discover its initiating CP.
/// An optional configured CP is an exact-match guard.
pub fn classify_reverse_management_connect_discover_cp(
    request: Connect,
    expected_peer_lu: &str,
    expected_local_lu: &str,
    expected_peer_cp: Option<&str>,
    forbidden_fqpcid: Option<&[u8]>,
) -> io::Result<ReverseManagementConnect> {
    request.encode()?; // also validates public fields on constructed values
    if request.direction != Direction::Request
        || request.correlator.len() != 8
        || request.source.node != ebcdic_lu(expected_peer_lu)?
        || request.destination.node != ebcdic_lu(expected_local_lu)?
    {
        return Err(invalid(
            "reverse management Connect identity or correlator mismatch",
        ));
    }
    let required = required_from_connect(&request)
        .map_err(|_| invalid("reverse management Connect compensation field is invalid"))?;
    if !required.is_complete_tcp62() {
        return Err(invalid(
            "reverse management Connect lacks required TCP62 compensations",
        ));
    }
    let data = request.connection_data();
    // The values LU 6.2 fixes are checked, not the captured V5R4 bytes:
    // negotiable fields and the RH pacing bits may vary. SNASVCMG needs
    // parallel sessions and CNOS (byte 24); cryptography is not offered.
    if data.len() < 5 + 28
        || data[..3] != [0, 0, 0x6b]
        || !bind_rh1_matches(data[3], 0x80)
        || data[4] != 0
        || !lu62_fixed_valid(&data[5..])
        || data[5 + 24] & 0x03 != 0x03
        || data[5 + 26] != 0
    {
        return Err(invalid(
            "reverse management BIND fixed profile is unsupported",
        ));
    }
    let mut synthetic_piu = Vec::with_capacity(data.len() + 4);
    synthetic_piu.extend_from_slice(&[0x2d, 0, 1, 2]);
    synthetic_piu.extend_from_slice(data);
    let bind = classify_bind(&synthetic_piu)
        .map_err(|_| invalid("reverse management BIND structure invalid"))?
        .ok_or_else(|| invalid("reverse management Connect lacks BIND"))?;
    if bind.class
        != (BindClass::Management {
            mode: "SNASVCMG".into(),
        })
        || bind.plu != expected_peer_lu
        || bind.slu != expected_local_lu
    {
        return Err(invalid("reverse management BIND mode or LU pair invalid"));
    }
    // Names, user data and control vectors are walked by their own
    // lengths: unknown subfields (V3R2 omits X'13') and vectors skipped,
    // any URC, COS of any name, FQPCID by key.
    let source = &request.source.node;
    let destination = &request.destination.node;
    let ru = &data[5..];
    let tail = bind_tail(ru).ok_or_else(|| invalid("reverse management BIND truncated"))?;
    if tail.plu != source.as_slice() {
        return Err(invalid("reverse management PLU mismatch"));
    }
    if !user_data_matches(tail.user, Some(&SNASVCMG), source, true)
        || !session_instance_copy_matches(tail.user)
    {
        return Err(invalid("reverse management user subfields unsupported"));
    }
    if tail.slu != destination.as_slice() {
        return Err(invalid("reverse management SLU mismatch"));
    }
    let offset = control_vectors(&ru[tail.vectors_offset..])
        .and_then(|vectors| {
            vectors
                .iter()
                .find(|(_, vector)| vector[0] == 0x60)
                .map(|&(offset, _)| 5 + tail.vectors_offset + offset)
        })
        .ok_or_else(|| invalid("reverse management FQPCID invalid"))?;
    let fqpcid =
        fqpcid_at(data, offset).map_err(|_| invalid("reverse management FQPCID invalid"))?;
    let peer_cp = fqpcid_peer_cp(fqpcid)?;
    if peer_cp.split_once('.').map(|(netid, _)| netid)
        != expected_peer_lu.split_once('.').map(|(netid, _)| netid)
        || expected_peer_cp.is_some_and(|expected| expected != peer_cp)
    {
        return Err(invalid("reverse management FQPCID invalid"));
    }
    if forbidden_fqpcid.is_some_and(|known| fqpcid == known) {
        return Err(invalid("reverse management FQPCID reuses native session"));
    }
    let fqpcid = fqpcid.to_vec();
    Ok(ReverseManagementConnect {
        request,
        fqpcid,
        peer_cp,
    })
}

/// Build a structural positive-response *candidate* for the admitted V5R4
/// SNASVCMG BIND. The caller must independently implement all six required
/// TCP62 compensations, fixed one-stage pacing, CONFIRM, and management FM
/// before this could be sent. Current runtime does not satisfy that contract.
///
/// GA27-3136 and SC31-6808 permit the secondary to clear adaptive pacing:
/// primary receive/send = 7/1 and secondary receive/send = 1/7. Security and
/// SYNCPT are declined. TCP62 draft §5.3.1.1.3/5 clear unsupported SON and
/// keepalive options in the response rather than echoing their request values.
pub fn candidate_positive_management_response(
    admitted: &ReverseManagementConnect,
    available: CompensationSet,
) -> io::Result<Connect> {
    let request = &admitted.request;
    let required = required_from_connect(request)
        .map_err(|_| invalid("reverse management compensations are invalid"))?;
    if !required.is_complete_tcp62() || !required.missing_from(available).is_empty() {
        return Err(invalid("required TCP62 compensation is unavailable"));
    }
    // The classifier validates the BIND. These option checks additionally
    // prevent silently accepting a service mode or extension we cannot honor.
    if request.options.len() != 5
        || request
            .options
            .iter()
            .map(|field| field.kind)
            .collect::<Vec<_>>()
            != [0x05, 0x0a, 0x18, 0x19, 0x1a]
        || request.options[0].value != [1, 1]
        || request.options[2].value != [1]
        || request.options[4].value != [0x84]
    {
        return Err(invalid("unsupported reverse management Connect option"));
    }

    // Fixed one-stage pacing with a one-request receive window; no
    // security; CONFIRM, not SYNCPT (SC31-6808 3.5.11.2).
    let fixed = negotiate_lu62_response_fixed(
        &request.connection_data()[5..],
        ResponsePacing::Fixed { receive_window: 1 },
        MANAGEMENT_MAX_RU,
    );

    let slu = &request.destination.node;
    let mut user = vec![0, 9, 2];
    user.extend_from_slice(&[0xe2, 0xd5, 0xc1, 0xe2, 0xe5, 0xc3, 0xd4, 0xc7]); // SNASVCMG
    user.extend_from_slice(&[2, 3, 2]); // FQPCID session-instance selector
    user.push((slu.len() + 1) as u8);
    user.push(5);
    user.extend_from_slice(slu);

    let mut data = vec![0, 0, 0xeb, 0x80, 0]; // reduced SNF/RH, positive RSP(BIND)
    data.extend_from_slice(&fixed);
    data.extend_from_slice(&[0, user.len() as u8]); // no outer PLU
    data.extend_from_slice(&user);
    data.extend_from_slice(&[0, 0]); // no URC or outer SLU
    data.extend_from_slice(&admitted.fqpcid);

    let mut response = request.clone();
    response.direction = Direction::PositiveResponse;
    response.processing = 0x8a;
    response.options[1].value = data;
    response.options[2].value = vec![0]; // no SON
    response.options[4].value = vec![0]; // no keepalive
    let response = Connect::decode(&response.encode()?)?;
    if !request.matches_response(&response)
        || validate_positive_response(request.connection_data(), response.connection_data())
            .is_err()
    {
        return Err(invalid("reverse management response correlation failed"));
    }
    Ok(response)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mptn_connect::{Address, OptionalField, TransportRequirements};
    use crate::mptn_management_initiator::ManagementInitiator;

    fn hex(value: &str) -> Vec<u8> {
        value
            .as_bytes()
            .chunks_exact(2)
            .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
            .collect()
    }

    #[test]
    fn classifies_qa_cross_netid_management_bind() {
        let source = ebcdic_lu("QAALICE.SNAA").unwrap();
        let mut fqpcid = vec![0x60, (9 + source.len()) as u8];
        fqpcid.extend_from_slice(&[0x22; 8]);
        fqpcid.push(source.len() as u8);
        fqpcid.extend_from_slice(&source);
        let initiated = ManagementInitiator::new(
            "QAALICE.SNAA",
            "QABOB.SNAB",
            fqpcid.clone(),
            [0x11; 8],
            [0x23, 0x11, 0x11, 0x11, 0x11, 0x80, 0],
            "",
            8,
        )
        .unwrap();
        let request = Connect::decode(initiated.connect_request()).unwrap();
        let admitted =
            classify_reverse_management_connect(request, "QAALICE.SNAA", "QABOB.SNAB", None)
                .unwrap();
        assert_eq!(admitted.fqpcid(), fqpcid);
        let response = candidate_positive_management_response(
            &admitted,
            CompensationSet::from_codes(&[0, 1, 3, 0x10, 0x20, 0x83]).unwrap(),
        )
        .unwrap();
        assert!(admitted.request().matches_response(&response));
        assert_eq!(response.connection_data().len(), 85);
    }

    #[test]
    fn accepts_distinct_lu_and_cp_in_fqpcid() {
        let source_lu = ebcdic_lu("SOLNET.S1054504").unwrap();
        let source_cp = ebcdic_lu("SOLNET.PRTGUEST").unwrap();
        let mut fqpcid = vec![0x60, (9 + source_lu.len()) as u8];
        fqpcid.extend_from_slice(&[0x22; 8]);
        fqpcid.push(source_lu.len() as u8);
        fqpcid.extend_from_slice(&source_lu);
        let initiated = ManagementInitiator::new(
            "SOLNET.S1054504",
            "SNUSNU.PRINTER",
            fqpcid.clone(),
            [0x11; 8],
            [0x23, 0x11, 0x11, 0x11, 0x11, 0x80, 0],
            "",
            8,
        )
        .unwrap();
        let mut request = Connect::decode(initiated.connect_request()).unwrap();
        let data = &mut request.options[1].value;
        let offset = data
            .windows(fqpcid.len())
            .position(|window| window == fqpcid)
            .unwrap();
        data[offset + 11..offset + 11 + source_cp.len()].copy_from_slice(&source_cp);
        assert!(classify_reverse_management_connect_with_cp(
            request.clone(),
            "SOLNET.S1054504",
            "SNUSNU.PRINTER",
            "SOLNET.PRTGUEST",
            None,
        )
        .is_ok());
        assert!(classify_reverse_management_connect_with_cp(
            request,
            "SOLNET.S1054504",
            "SNUSNU.PRINTER",
            "SOLNET.OTHER",
            None,
        )
        .is_err());
    }

    #[test]
    fn admits_live_bob_initiated_zero_token_flag() {
        // The first QABOB→router Connect on the isolated clone carried
        // 23 xx xx xx xx 00 00 in both X'03' and X'13' token subfields.
        // The earlier same-NETID reverse capture had 80 00 instead.
        let source = ebcdic_lu("QABOB.SNAB").unwrap();
        let mut fqpcid = vec![0x60, (9 + source.len()) as u8];
        fqpcid.extend_from_slice(&[0x22; 8]);
        fqpcid.push(source.len() as u8);
        fqpcid.extend_from_slice(&source);
        let initiated = ManagementInitiator::new(
            "QABOB.SNAB",
            "QAALICE.SNAA",
            fqpcid.clone(),
            [0x11; 8],
            [0x23, 0x11, 0x11, 0x11, 0x11, 0x80, 0],
            "",
            8,
        )
        .unwrap();
        let mut request = Connect::decode(initiated.connect_request()).unwrap();
        let data = &mut request.options[1].value;
        let user_start = 32 + 1 + source.len() + 1;
        data[user_start + 19] = 0;
        data[user_start + 32 + source.len()] = 0;
        let admitted =
            classify_reverse_management_connect(request, "QABOB.SNAB", "QAALICE.SNAA", None)
                .unwrap();
        assert_eq!(admitted.fqpcid(), fqpcid);
    }

    #[test]
    fn admits_live_bob_session_instance_26_only_with_matching_copy() {
        // V5R4's later TCP/397 Connect used X'26' in both dynamic token
        // fields. Preserve the equality check when admitting that instance.
        let source = ebcdic_lu("QABOB.SNAB").unwrap();
        let mut fqpcid = vec![0x60, (9 + source.len()) as u8];
        fqpcid.extend_from_slice(&[0x22; 8]);
        fqpcid.push(source.len() as u8);
        fqpcid.extend_from_slice(&source);
        let initiated = ManagementInitiator::new(
            "QABOB.SNAB",
            "QAALICE.SNAA",
            fqpcid,
            [0x11; 8],
            [0x23, 0x11, 0x11, 0x11, 0x11, 0x80, 0],
            "",
            8,
        )
        .unwrap();
        let mut request = Connect::decode(initiated.connect_request()).unwrap();
        let user_start = 32 + 1 + source.len() + 1;
        request.options[1].value[user_start + 14] = 0x26;
        request.options[1].value[user_start + 27 + source.len()] = 0x26;
        assert!(classify_reverse_management_connect(
            request.clone(),
            "QABOB.SNAB",
            "QAALICE.SNAA",
            None,
        )
        .is_ok());
        request.options[1].value[user_start + 27 + source.len()] = 0x25;
        assert!(
            classify_reverse_management_connect(request, "QABOB.SNAB", "QAALICE.SNAA", None,)
                .is_err()
        );
    }

    #[test]
    fn admits_captured_bob_management_token_24_with_matching_repeated_token() {
        // Sanitized 2026-11-02 V5R4 management Connect shape: the live
        // PLU generated X'24', its dynamic flag was 00, and X'13' repeated
        // the seven-byte token exactly. All other fixed fields are generated
        // by the same validated V5R4 management request constructor.
        let source = ebcdic_lu("QABOB.SNAB").unwrap();
        let mut fqpcid = vec![0x60, (9 + source.len()) as u8];
        fqpcid.extend_from_slice(&[0x22; 8]);
        fqpcid.push(source.len() as u8);
        fqpcid.extend_from_slice(&source);
        let initiated = ManagementInitiator::new(
            "QABOB.SNAB",
            "QAALICE.SNAA",
            fqpcid,
            [0x11; 8],
            [0x23, 0x11, 0x11, 0x11, 0x11, 0x80, 0],
            "",
            8,
        )
        .unwrap();
        let mut request = Connect::decode(initiated.connect_request()).unwrap();
        let user_start = 32 + 1 + source.len() + 1;
        {
            let data = &mut request.options[1].value;
            data[user_start + 14] = 0x24;
            data[user_start + 19] = 0;
            data[user_start + 27 + source.len()] = 0x24;
            data[user_start + 32 + source.len()] = 0;
        }
        assert!(classify_reverse_management_connect(
            request.clone(),
            "QABOB.SNAB",
            "QAALICE.SNAA",
            None
        )
        .is_ok());
        request.options[1].value[user_start + 27 + source.len()] = 0x23;
        assert!(
            classify_reverse_management_connect(request, "QABOB.SNAB", "QAALICE.SNAA", None)
                .is_err()
        );
    }

    #[test]
    fn admits_exact_2026_11_03_bob_management_token_25_capture() {
        // TCP/397 payload from the live QABOB→SOLNET capture. The token is
        // X'25' in both X'03' and X'13'; all other bytes are unchanged.
        let wire = hex(concat!(
            "000000e2800a00de2a0b010ce2d6d3d5c5e34be2d5c1c2010b010bd8c1",
            "c2d6c24be2d5c1c20109b025bc91e05580000f0000020500000076000000",
            "7620000508000601010a02008a00006b800031001307b0b051330787868687",
            "07060200000000000000944300000ad8c1c2d6c24be2d5c1c22c000902e2",
            "d5c1e2e5c3d4c709030125bc91c1ca80000b04d8c1c2d6c24be2d5c1c2",
            "0a1300b025bc91c1ca8000000be2d6d3d5c5e34be2d5c1c26013e8e772",
            "dd2407025d0ad8c1c2d6c24be2d5c1c22c0a04087bc3d6d5d5c5c3e3",
            "1800000501190a000a0020010310831a00000584"
        ));
        assert_eq!(wire.len(), 226);
        let request = Connect::decode(&wire).unwrap();
        let admitted =
            classify_reverse_management_connect(request.clone(), "QABOB.SNAB", "SOLNET.SNAB", None)
                .unwrap();
        assert_eq!(admitted.request(), &request);
        let mut mismatched = request;
        let source_len = mismatched.source.node.len();
        let user_start = 32 + 1 + source_len + 1;
        mismatched.options[1].value[user_start + 27 + source_len] = 0x24;
        assert!(
            classify_reverse_management_connect(mismatched, "QABOB.SNAB", "SOLNET.SNAB", None,)
                .is_err()
        );
    }

    fn captured_shape() -> Connect {
        // Sixth V5R4 reverse Connect: correlator, session instance, and
        // FQPCID token replaced with fixed non-secret test values. All
        // static BIND fields and option order/processing are preserved.
        let reduced_bind = hex(concat!(
            "00006b800031001307b0b0513307878686870706020000000000000094430000",
            "0be2d6d3d5c5e34be2d5c1c22d000902e2d5c1e2e5c3d4c7",
            "090301231111111180000c04e2d6d3d5c5e34be2d5c1c2",
            "0a1300b023111111118000000be2d6d3d5c5e34be2d5c1c1",
            "601422222222222222220be2d6d3d5c5e34be2d5c1c2",
            "2c0a04087bc3d6d5d5c5c3e3"
        ));
        assert_eq!(reduced_bind.len(), 137);
        let request = Connect {
            direction: Direction::Request,
            processing: 0x0a,
            ttl: 42,
            destination: Address {
                node: ebcdic_lu("SOLNET.SNAA").unwrap(),
            },
            source: Address {
                node: ebcdic_lu("SOLNET.SNAB").unwrap(),
            },
            correlator: vec![0x11; 8],
            requirements: TransportRequirements {
                max_record: 0x0205,
                max_expedited: 0x76,
                max_termination: 0x76,
            },
            options: vec![
                OptionalField {
                    kind: 0x05,
                    processing: 0x08,
                    value: vec![1, 1],
                },
                OptionalField {
                    kind: 0x0a,
                    processing: 0x02,
                    value: reduced_bind,
                },
                OptionalField {
                    kind: 0x18,
                    processing: 0,
                    value: vec![1],
                },
                OptionalField {
                    kind: 0x19,
                    processing: 0x0a,
                    value: vec![0, 0x20, 1, 3, 0x10, 0x83],
                },
                OptionalField {
                    kind: 0x1a,
                    processing: 0,
                    value: vec![0x84],
                },
            ],
        };
        let wire = request.encode().unwrap();
        assert_eq!(wire.len(), 230);
        Connect::decode(&wire).unwrap()
    }

    fn classify(request: Connect) -> io::Result<ReverseManagementConnect> {
        classify_reverse_management_connect(request, "SOLNET.SNAB", "SOLNET.SNAA", None)
    }

    fn bind_data_mut(request: &mut Connect) -> &mut Vec<u8> {
        &mut request
            .options
            .iter_mut()
            .find(|option| option.kind == 0x0a)
            .unwrap()
            .value
    }

    #[test]
    fn sixth_trace_shape_is_classified_without_preparing_a_response() {
        let request = captured_shape();
        let admitted = classify(request.clone()).unwrap();
        assert_eq!(admitted.request, request);
        assert_eq!(
            &admitted.fqpcid[..10],
            &[0x60, 0x14, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22]
        );
        assert!(classify_reverse_management_connect(
            request,
            "SOLNET.SNAB",
            "SOLNET.SNAA",
            Some(&admitted.fqpcid),
        )
        .is_err());
    }

    #[test]
    fn rejects_wrong_direction_lu_pair_and_correlator_shape() {
        let mut request = captured_shape();
        request.direction = Direction::PositiveResponse;
        request.processing = 0x8a;
        assert!(classify(request).is_err());

        let request = captured_shape();
        assert!(
            classify_reverse_management_connect(request, "SOLNET.OTHER", "SOLNET.SNAA", None,)
                .is_err()
        );

        let mut request = captured_shape();
        request.correlator.pop();
        assert!(classify(request).is_err());
    }

    #[test]
    fn rejects_wrong_mode_profile_truncation_and_missing_compensation() {
        let mut request = captured_shape();
        bind_data_mut(&mut request)[48] ^= 1; // SNASVCMG mode byte
        assert!(classify(request).is_err());

        let mut request = captured_shape();
        bind_data_mut(&mut request)[5 + 24] = 0x03; // no synchronization level
        assert!(classify(request).is_err());

        let mut request = captured_shape();
        bind_data_mut(&mut request)[5 + 24] = 0x20; // no parallel sessions or CNOS
        assert!(classify(request).is_err());

        // Byte 25 bit 1 is the limited-resource indicator and bit 2 a
        // same-TG hint; neither restricts the profile.
        let mut request = captured_shape();
        bind_data_mut(&mut request)[5 + 25] = 0x60;
        assert!(classify(request).is_ok());

        let mut request = captured_shape();
        bind_data_mut(&mut request)[5 + 14] = 7; // not PS profile 6.2
        assert!(classify(request).is_err());

        let mut request = captured_shape();
        bind_data_mut(&mut request)[103] = 0; // FQPCID control-vector key
        assert!(classify(request).is_err());

        let mut request = captured_shape();
        bind_data_mut(&mut request).pop();
        assert!(classify(request).is_err());

        let mut request = captured_shape();
        request
            .options
            .iter_mut()
            .find(|option| option.kind == 0x19)
            .unwrap()
            .value
            .pop();
        assert!(classify(request).is_err());
    }

    #[test]
    fn admits_v3r2_style_management_bind() {
        // The sixth-trace image rewritten as V3R2 sends it: RH X'6B84',
        // X'86' RUs, security X'80', no X'13' subfield, COS #INTER.
        use router_core::bind_profile::v3r2;
        let mut request = captured_shape();
        let data = bind_data_mut(&mut request);
        let mut ru = v3r2::without_x13(&data[5..]);
        ru = v3r2::with_cos_inter(&ru);
        v3r2::fixed(&mut ru);
        ru[8] = 3; // the partner's own pacing windows
        ru[13] = 3;
        let mut image = data[..5].to_vec();
        image[3] = 0x84;
        image.extend_from_slice(&ru);
        *data = image;
        let admitted = classify(request).unwrap();
        assert_eq!(admitted.peer_cp(), "SOLNET.SNAB");
        let available = required_from_connect(admitted.request()).unwrap();
        let response = candidate_positive_management_response(&admitted, available).unwrap();
        let fixed = &response.connection_data()[5..32];
        assert_eq!(fixed[10..12], [0x86, 0x86]);
        assert_eq!(fixed[23], 0);
    }

    #[test]
    fn candidate_correlates_exactly_and_declines_unsupported_features() {
        let admitted = classify(captured_shape()).unwrap();
        let available = required_from_connect(admitted.request()).unwrap();
        let response = candidate_positive_management_response(&admitted, available).unwrap();
        let request = admitted.request();
        assert!(request.matches_response(&response));
        assert_eq!(response.direction, Direction::PositiveResponse);
        assert_eq!(response.processing, 0x8a);
        assert_eq!(response.correlator, request.correlator);
        assert_eq!(response.destination, request.destination);
        assert_eq!(response.source, request.source);
        assert_eq!(response.options[0], request.options[0]);
        assert_eq!(response.options[3], request.options[3]);
        assert_eq!(response.options[2].value, [0]);
        assert_eq!(response.options[4].value, [0]);

        let data = response.connection_data();
        assert_eq!(&data[..5], &[0, 0, 0xeb, 0x80, 0]);
        assert_eq!(&data[5..13], &request.connection_data()[5..13]);
        assert_eq!(&data[13..19], &[7, 1, 0x86, 0x86, 0x81, 7]);
        assert_eq!(&data[28..32], &[0, 0x23, 0, 0]);
        assert_eq!(&data[data.len() - 22..], admitted.fqpcid());
        assert_eq!(
            validate_positive_response(request.connection_data(), data),
            Ok(())
        );
        assert_ne!(data, request.connection_data());
    }

    #[test]
    fn candidate_requires_every_compensation_and_rejects_extra_options() {
        let admitted = classify(captured_shape()).unwrap();
        let incomplete = CompensationSet::from_codes(&[0, 1, 3, 0x10, 0x20]).unwrap();
        assert!(candidate_positive_management_response(&admitted, incomplete).is_err());

        let mut request = captured_shape();
        request.options[0].value = vec![2, 1]; // unhandled MPTN service mode
        let admitted = classify(request).unwrap();
        let complete = required_from_connect(admitted.request()).unwrap();
        assert!(candidate_positive_management_response(&admitted, complete).is_err());

        let mut request = captured_shape();
        request.options.push(OptionalField {
            kind: 0x1c,
            processing: 0,
            value: vec![1, 2],
        });
        let admitted = classify(request).unwrap();
        assert!(candidate_positive_management_response(&admitted, complete).is_err());

        let mut request = captured_shape();
        request.options[2].value = vec![1, 1]; // unhandled multiple SON values
        let admitted = classify(request).unwrap();
        assert!(candidate_positive_management_response(&admitted, complete).is_err());
    }

    #[test]
    fn candidate_uses_the_current_request_session_instance() {
        let first = classify(captured_shape()).unwrap();
        let mut second_request = captured_shape();
        let data = bind_data_mut(&mut second_request);
        let fqpcid_offset = data
            .windows(2)
            .position(|bytes| bytes == [0x60, 0x14])
            .unwrap();
        data[fqpcid_offset + 3] ^= 1;
        second_request.correlator[0] ^= 1;
        let second = classify(second_request).unwrap();
        let complete = required_from_connect(first.request()).unwrap();
        let first_response = candidate_positive_management_response(&first, complete).unwrap();
        let second_response = candidate_positive_management_response(&second, complete).unwrap();
        assert_ne!(first.fqpcid(), second.fqpcid());
        assert_ne!(first_response.correlator, second_response.correlator);
        assert_ne!(
            first_response.connection_data(),
            second_response.connection_data()
        );
        assert!(validate_positive_response(
            first.request().connection_data(),
            second_response.connection_data()
        )
        .is_err());
    }
}
