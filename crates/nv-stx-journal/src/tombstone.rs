//! The `0x8002 CompactionTombstone` payload (SEAM-19 §3.20, 0.44; DEP-owned record type, critical).
//!
//! A tombstone stands for a run of dropped seqs of one record-type family: `{1: family, 2: first_seq, 3: last_seq,
//! 4: dropped}`, deterministic CBOR (OD-DEP-10; integer keys ascending, shortest-form unsigned integers), payload
//! version 1. It appears in two places only:
//! - in a snapshot, flags `snapshot | tombstone`, one merged run per family (the `0x8001` run counts covered headers
//!   and covered markers), with the frame's seq equal to `last_seq` (a dropped seq, so no kept frame carries it);
//! - as frame 1 of the first live `log-` segment (the marker), flags 0, seq `S + 2`, `{1: 0x8002, 2: 1, 3: S, 4: the sum
//!   of the snapshot's runs' dropped}`: a pre-0.44 reader meets an unknown critical type there and opens read-only.
//!
//! Hand-encoded like the `JournalHeader` payload; the decoder accepts exactly the bytes the encoder writes and never
//! panics on any input (on-disk bytes are untrusted).

/// `CompactionTombstone`, the one record type compaction writes (critical: an older reader fails closed).
pub const RECORD_TYPE: u16 = 0x8002;
/// Payload version 1.
pub const PAYLOAD_VERSION: u16 = 1;

/// One run of dropped seqs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Tombstone {
    /// The record type whose frames were dropped (`0x8001` for covered headers and markers; `0x8002` in a marker).
    pub family: u16,
    /// The lowest dropped seq of the run (1 in a marker).
    pub first_seq: u64,
    /// The highest dropped seq of the run (the snapshot's seq S in a marker).
    pub last_seq: u64,
    /// How many seqs of `first_seq..=last_seq` were dropped (the sum of the snapshot's runs in a marker).
    pub dropped: u64,
}

/// Why a tombstone payload is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TombstoneError {
    /// Not the deterministic-CBOR map `{1, 2, 3, 4}` of unsigned integers, shortest form, with nothing after it.
    Malformed,
    /// The family is not a u16.
    Family,
    /// `first_seq` is 0, `first_seq > last_seq`, `dropped` is 0 or more than the run's length.
    Range,
}

/// CBOR (RFC 8949 §3.1) head of major type 0 (unsigned) with argument `v`, shortest form (§4.2.1).
fn uint(out: &mut Vec<u8>, v: u64) {
    if let Ok(b) = u8::try_from(v)
        && b < 24
    {
        out.push(b);
    } else if let Ok(b) = u8::try_from(v) {
        out.extend_from_slice(&[24, b]);
    } else if let Ok(s) = u16::try_from(v) {
        out.push(25);
        out.extend_from_slice(&s.to_be_bytes());
    } else if let Ok(w) = u32::try_from(v) {
        out.push(26);
        out.extend_from_slice(&w.to_be_bytes());
    } else {
        out.push(27);
        out.extend_from_slice(&v.to_be_bytes());
    }
}

/// Encodes `t` (the caller keeps the range rules; [`decode`] checks them).
// SEAM-19 OD-DEP-10: deterministic CBOR is the only body encoding of a state record
pub fn encode(t: &Tombstone) -> Vec<u8> {
    let mut out = Vec::with_capacity(23);
    out.push(0xA4); // map(4)
    for (k, v) in [
        (1, u64::from(t.family)),
        (2, t.first_seq),
        (3, t.last_seq),
        (4, t.dropped),
    ] {
        uint(&mut out, k);
        uint(&mut out, v);
    }
    out
}

/// Reads one shortest-form unsigned integer at the start of `b`: its value and length.
fn read_uint(b: &[u8]) -> Option<(u64, usize)> {
    let (&head, rest) = b.split_first()?;
    if head >> 5 != 0 {
        return None;
    }
    let info = head & 0x1F;
    let (v, n) = match info {
        0..=23 => (u64::from(info), 0usize),
        24 => (u64::from(*rest.first()?), 1),
        25 => (
            u64::from(u16::from_be_bytes(rest.get(..2)?.try_into().ok()?)),
            2,
        ),
        26 => (
            u64::from(u32::from_be_bytes(rest.get(..4)?.try_into().ok()?)),
            4,
        ),
        27 => (u64::from_be_bytes(rest.get(..8)?.try_into().ok()?), 8),
        _ => return None,
    };
    // shortest form only: re-encoding the value must give the same length
    let mut again = Vec::with_capacity(9);
    uint(&mut again, v);
    let len = n.checked_add(1)?;
    (again.len() == len).then_some((v, len))
}

/// Decodes a payload of version 1.
///
/// # Errors
/// [`TombstoneError`].
pub fn decode(bytes: &[u8]) -> Result<Tombstone, TombstoneError> {
    let (&head, mut rest) = bytes.split_first().ok_or(TombstoneError::Malformed)?;
    if head != 0xA4 {
        return Err(TombstoneError::Malformed);
    }
    let mut vals = [0u64; 4];
    for (want, slot) in (1u64..=4).zip(vals.iter_mut()) {
        let (k, n) = read_uint(rest).ok_or(TombstoneError::Malformed)?;
        if k != want {
            return Err(TombstoneError::Malformed);
        }
        rest = rest.get(n..).ok_or(TombstoneError::Malformed)?;
        let (v, n) = read_uint(rest).ok_or(TombstoneError::Malformed)?;
        *slot = v;
        rest = rest.get(n..).ok_or(TombstoneError::Malformed)?;
    }
    if !rest.is_empty() {
        return Err(TombstoneError::Malformed);
    }
    let [family, first_seq, last_seq, dropped] = vals;
    let family = u16::try_from(family).map_err(|_| TombstoneError::Family)?;
    let span = last_seq
        .checked_sub(first_seq)
        .and_then(|d| d.checked_add(1))
        .ok_or(TombstoneError::Range)?;
    if first_seq == 0 || dropped == 0 || dropped > span {
        return Err(TombstoneError::Range);
    }
    Ok(Tombstone {
        family,
        first_seq,
        last_seq,
        dropped,
    })
}

#[cfg(test)]
#[allow(clippy::indexing_slicing, clippy::arithmetic_side_effects)]
mod tests {
    use super::*;

    /// The payload written out field by field from RFC 8949 (not produced by `encode`): `encode` gives these bytes and
    /// `decode` gives the value back, at each integer width.
    #[test]
    fn hand_annotated_payloads_round_trip() {
        let cases: [(Tombstone, Vec<u8>); 3] = [
            (
                Tombstone {
                    family: 0x8013,
                    first_seq: 2,
                    last_seq: 9,
                    dropped: 3,
                },
                vec![
                    0xA4, // map(4)
                    0x01, 0x19, 0x80, 0x13, // 1: 0x8013
                    0x02, 0x02, // 2: 2
                    0x03, 0x09, // 3: 9
                    0x04, 0x03, // 4: 3
                ],
            ),
            (
                Tombstone {
                    family: 0x8002,
                    first_seq: 1,
                    last_seq: 70_000,
                    dropped: 300,
                },
                vec![
                    0xA4, 0x01, 0x19, 0x80, 0x02, 0x02, 0x01, 0x03, 0x1A, 0x00, 0x01, 0x11, 0x70,
                    0x04, 0x19, 0x01, 0x2C,
                ],
            ),
            (
                Tombstone {
                    family: 0x8001,
                    first_seq: 24,
                    last_seq: 1 << 40,
                    dropped: 255,
                },
                vec![
                    0xA4, 0x01, 0x19, 0x80, 0x01, 0x02, 0x18, 0x18, 0x03, 0x1B, 0x00, 0x00, 0x01,
                    0x00, 0x00, 0x00, 0x00, 0x00, 0x04, 0x18, 0xFF,
                ],
            ),
        ];
        for (t, bytes) in cases {
            assert_eq!(encode(&t), bytes, "{t:?}");
            assert_eq!(decode(&bytes), Ok(t));
        }
    }

    /// DENY: every malformed or out-of-range payload is refused; PRESERVE: the valid twin decodes.
    #[test]
    fn malformed_and_out_of_range_payloads_are_refused() {
        let good = vec![
            0xA4, 0x01, 0x19, 0x80, 0x13, 0x02, 0x02, 0x03, 0x09, 0x04, 0x03,
        ];
        assert!(decode(&good).is_ok(), "the valid twin");
        let bad: [(&str, Vec<u8>, TombstoneError); 11] = [
            ("empty", vec![], TombstoneError::Malformed),
            (
                "map(3)",
                vec![0xA3, 0x01, 0x01, 0x02, 0x01, 0x03, 0x01],
                TombstoneError::Malformed,
            ),
            (
                "trailing byte",
                [good.clone(), vec![0x00]].concat(),
                TombstoneError::Malformed,
            ),
            ("truncated", good[..10].to_vec(), TombstoneError::Malformed),
            (
                "keys out of order",
                vec![
                    0xA4, 0x02, 0x02, 0x01, 0x19, 0x80, 0x13, 0x03, 0x09, 0x04, 0x03,
                ],
                TombstoneError::Malformed,
            ),
            (
                "not shortest form",
                vec![
                    0xA4, 0x01, 0x19, 0x80, 0x13, 0x02, 0x18, 0x02, 0x03, 0x09, 0x04, 0x03,
                ],
                TombstoneError::Malformed,
            ),
            (
                "a negative integer",
                vec![
                    0xA4, 0x01, 0x19, 0x80, 0x13, 0x02, 0x22, 0x03, 0x09, 0x04, 0x03,
                ],
                TombstoneError::Malformed,
            ),
            (
                "family above u16",
                vec![
                    0xA4, 0x01, 0x1A, 0x00, 0x01, 0x00, 0x00, 0x02, 0x02, 0x03, 0x09, 0x04, 0x03,
                ],
                TombstoneError::Family,
            ),
            (
                "first_seq 0",
                vec![
                    0xA4, 0x01, 0x19, 0x80, 0x13, 0x02, 0x00, 0x03, 0x09, 0x04, 0x03,
                ],
                TombstoneError::Range,
            ),
            (
                "first > last",
                vec![
                    0xA4, 0x01, 0x19, 0x80, 0x13, 0x02, 0x0A, 0x03, 0x09, 0x04, 0x01,
                ],
                TombstoneError::Range,
            ),
            (
                "more dropped than the run holds",
                vec![
                    0xA4, 0x01, 0x19, 0x80, 0x13, 0x02, 0x02, 0x03, 0x09, 0x04, 0x09,
                ],
                TombstoneError::Range,
            ),
        ];
        for (what, b, want) in bad {
            assert_eq!(decode(&b), Err(want), "{what}");
        }
        let zero = vec![
            0xA4, 0x01, 0x19, 0x80, 0x13, 0x02, 0x02, 0x03, 0x09, 0x04, 0x00,
        ];
        assert_eq!(decode(&zero), Err(TombstoneError::Range), "dropped 0");
    }

    /// No input panics: every prefix and every single-byte flip of a valid payload.
    #[test]
    fn prefixes_and_flips_never_panic() {
        let good = encode(&Tombstone {
            family: 0x8060,
            first_seq: 3,
            last_seq: 70_000,
            dropped: 9,
        });
        assert!(!good.is_empty(), "harness: the payload");
        for n in 0..good.len() {
            let _ = decode(&good[..n]);
        }
        for i in 0..good.len() {
            for bit in 0..8 {
                let mut b = good.clone();
                b[i] ^= 1 << bit;
                let _ = decode(&b);
            }
        }
    }
}
