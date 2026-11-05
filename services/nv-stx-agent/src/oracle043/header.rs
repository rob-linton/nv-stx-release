//! The `JournalHeader` (`0x8001`) payload (SEAM-19 §3.20), the first record of every host-journal segment and of the
//! core updater's step journal.

/// `JournalHeader` payload format version.
const HEADER_FORMAT: u64 = 1;

/// CBOR (RFC 8949 §3.1) head of major type `major` with argument `v`, shortest form (deterministic, §4.2.1).
fn cbor_head(out: &mut Vec<u8>, major: u8, v: u64) {
    let m = major << 5;
    if let Ok(b) = u8::try_from(v)
        && b < 24
    {
        out.push(m | b);
    } else if let Ok(b) = u8::try_from(v) {
        out.extend_from_slice(&[m | 24, b]);
    } else if let Ok(s) = u16::try_from(v) {
        out.push(m | 25);
        out.extend_from_slice(&s.to_be_bytes());
    } else if let Ok(w) = u32::try_from(v) {
        out.push(m | 26);
        out.extend_from_slice(&w.to_be_bytes());
    } else {
        out.push(m | 27);
        out.extend_from_slice(&v.to_be_bytes());
    }
}

/// `JournalHeader` payload: `{1: format_version, 2: node_id (16-byte bstr), 3: created_seq}`, integer keys ascending.
// SEAM-19 OD-DEP-10: deterministic CBOR is the only body encoding of a state record.
pub fn header_payload(node_id: &[u8; 16], seq: u64) -> Vec<u8> {
    let mut out = Vec::with_capacity(32);
    cbor_head(&mut out, 5, 3); // map(3)
    cbor_head(&mut out, 0, 1);
    cbor_head(&mut out, 0, HEADER_FORMAT);
    cbor_head(&mut out, 0, 2);
    cbor_head(&mut out, 2, 16);
    out.extend_from_slice(node_id);
    cbor_head(&mut out, 0, 3);
    cbor_head(&mut out, 0, seq);
    out
}
