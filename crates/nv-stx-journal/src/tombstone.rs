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

/// Encodes `t` (the caller keeps the range rules; [`decode`] checks them).
pub fn encode(t: &Tombstone) -> Vec<u8> {
    let _ = t;
    Vec::new()
}

/// Decodes a payload of version 1.
///
/// # Errors
/// [`TombstoneError`].
pub fn decode(bytes: &[u8]) -> Result<Tombstone, TombstoneError> {
    let _ = bytes;
    Err(TombstoneError::Malformed)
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
