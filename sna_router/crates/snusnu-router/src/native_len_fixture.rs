//! A back-level LEN node's XID3, as a System/36 sends it on an SDLC line.
//!
//! Built field by field from GA27-3136-20, 3.2 (XID format 3): node ID block
//! X'03E'; exchange state 00; DLC type X'01'; byte 19 X'10' (ABM off, fixed
//! primary, two-way alternate); max BTU 265; seven I-frames; one product set
//! ID control vector and no X'0E' CP name.

/// The LEN node's XID3 I-field with byte 19 `flags` (X'10' fixed primary,
/// X'00' fixed secondary; ABM off in both).
pub(crate) fn len_nrm_xid3(flags: u8) -> Vec<u8> {
    let mut x = vec![
        0x32, 0, 0x03, 0xe0, 0x5d, 0x02, 0, 0, 0xa0, 0x80, 0, 0, 0, 0, 0, 0, 0, 0x01, 0x0b, flags,
        0, 0x01, 0x09, 0, 0, 0, 0, 0x07, 0,
    ];
    x.extend([0x10, 8, 0x00, 0x06, 0x11, 0x04, 0xf1, 0xf2, 0xf3, 0xf4]);
    x[1] = x.len() as u8;
    x
}

/// The same XID3 in an LLC XID PDU (SAP 04, P/F set).
pub(crate) fn len_nrm_xid3_pdu(flags: u8, response: bool) -> Vec<u8> {
    [vec![4, 4 | u8::from(response), 0xbf], len_nrm_xid3(flags)].concat()
}
