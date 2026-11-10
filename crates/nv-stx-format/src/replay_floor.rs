//! Option (A) (cargo feature `object-meta`, enabled by storage's data path; MASTER_PLAN S6.20 item E5): the replay
//! floor, `a/<aa>/<allocation>/REPLAY.floor`. It bounds the start's crash-replay scan (CP-014
//! `XfsStore::scan_object_meta_bounded`) by what can still be pending instead of by the pool: it names the segments of
//! one allocation that are closed for appends and whose every OBJECT_META carrier is settled (published, superseded or
//! never answered), so the start does not read them again. Like OBJECT_META it is not part of SEAM-04 v1: only a
//! data-path build writes or reads it, and a build without the feature never opens the file.
//!
//! Fail-safe by construction: the floor only ever removes segments from the scan. A missing file, one that does not
//! decode (torn, CRC, unknown version or any broken rule), or one of another allocation or allocation generation is a
//! full scan, never a skip. A stale floor (one that misses segments settled since) is only more scan.
//!
//! Layout v1 (little-endian, fixed width, field by field; no padding):
//!
//! | Off | Size | Field | Notes |
//! |---|---|---|---|
//! | 0 | 8 | magic | `b"NVSTXRFL"` |
//! | 8 | 2 | version | 1; any other value is `PF_FORMAT_UNSUPPORTED` (the reader then scans in full) |
//! | 10 | 2 | reserved | 0 |
//! | 12 | 4 | entry_count | the number of 16-byte entries after the fixed part |
//! | 16 | 16 | allocation_id | the allocation the floor belongs to (non-zero) |
//! | 32 | 8 | allocation_generation | the allocation generation it was written under |
//! | 40 | 8 | floor_seq | 1, 2, ...: one more on each write (diagnostics; never orders anything) |
//! | 48 | 8 | max_committed_at_ns | i64: at least the newest `committed_at_ns` of any OBJECT_META in a listed segment (the commit clock's seed for what the start no longer reads, E3) |
//! | 56 | 8 | reserved | 0 |
//! | 64 | 16 × n | segment_id | the settled segments, strictly ascending, each non-zero |
//! | 64 + 16n | 4 | crc32c | over bytes `0 .. 64 + 16n` |
//!
//! Classification (SEAM-04 0.3 §3.7 "which field decides"): the file's length locates the CRC, so a file shorter than
//! [`FLOOR_MIN_LEN`] is torn and a failing CRC is a checksum mismatch; every rule broken in CRC-valid bytes (magic,
//! version, reserved, `entry_count` against the length, the entry bound, a zero ID, entry order) is
//! `PF_FORMAT_UNSUPPORTED`. The reader treats all of them alike (a full scan); the classes only keep the codec honest.

use crate::crc32c::crc32c;
use crate::error::FormatError;
use crate::record::{torn, zero};

/// The file name inside the allocation directory.
pub const FLOOR_FILE: &str = "REPLAY.floor";
const MAGIC: [u8; 8] = *b"NVSTXRFL";
/// The one version this reader accepts.
pub const FLOOR_VERSION: u16 = 1;
/// The fixed part before the entries.
pub const FLOOR_FIXED_LEN: usize = 64;
/// One entry: a segment ID.
pub const FLOOR_ENTRY_LEN: usize = 16;
/// The shortest floor: the fixed part and the CRC, no entry.
pub const FLOOR_MIN_LEN: usize = FLOOR_FIXED_LEN + 4;
/// The most entries a floor holds (16 MiB of entries: a million 1 GiB segments). A writer with more settled segments
/// lists none past the bound, which only scans more.
pub const MAX_FLOOR_ENTRIES: usize = 1 << 20;
/// The longest floor file a reader reads (larger is refused before it is read).
pub const MAX_FLOOR_LEN: usize = FLOOR_MIN_LEN + FLOOR_ENTRY_LEN * MAX_FLOOR_ENTRIES;

/// The decoded floor.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReplayFloorV1 {
    pub allocation_id: [u8; 16],
    pub allocation_generation: u64,
    pub floor_seq: u64,
    pub max_committed_at_ns: i64,
    /// The settled segments, strictly ascending (the encoder sorts and de-duplicates; the decoder requires it).
    pub segments: Vec<[u8; 16]>,
}

impl ReplayFloorV1 {
    /// Whether `segment_id` is listed (settled).
    pub fn lists(&self, segment_id: &[u8; 16]) -> bool {
        self.segments.binary_search(segment_id).is_ok()
    }

    /// The file bytes. The entries are written sorted and de-duplicated, so equal floors are equal bytes.
    ///
    /// # Errors
    /// `LengthOverflow` for more than [`MAX_FLOOR_ENTRIES`] distinct segments; `Unsupported` for a zero allocation or
    /// segment ID.
    pub fn encode(&self) -> Result<Vec<u8>, FormatError> {
        let mut segs = self.segments.clone();
        segs.sort_unstable();
        segs.dedup();
        if segs.len() > MAX_FLOOR_ENTRIES {
            return Err(FormatError::LengthOverflow("replay floor entries"));
        }
        if zero(&self.allocation_id) || segs.iter().any(zero) {
            return Err(FormatError::Unsupported("replay floor: zero ID"));
        }
        let count = u32::try_from(segs.len())
            .map_err(|_| FormatError::LengthOverflow("replay floor entries"))?;
        let len = segs
            .len()
            .checked_mul(FLOOR_ENTRY_LEN)
            .and_then(|n| n.checked_add(FLOOR_MIN_LEN))
            .ok_or(FormatError::LengthOverflow("replay floor length"))?;
        let mut v = Vec::with_capacity(len);
        v.extend_from_slice(&MAGIC);
        v.extend_from_slice(&FLOOR_VERSION.to_le_bytes());
        v.extend_from_slice(&0u16.to_le_bytes());
        v.extend_from_slice(&count.to_le_bytes());
        v.extend_from_slice(&self.allocation_id);
        v.extend_from_slice(&self.allocation_generation.to_le_bytes());
        v.extend_from_slice(&self.floor_seq.to_le_bytes());
        v.extend_from_slice(&self.max_committed_at_ns.to_le_bytes());
        v.extend_from_slice(&0u64.to_le_bytes());
        for s in &segs {
            v.extend_from_slice(s);
        }
        let crc = crc32c(&v);
        v.extend_from_slice(&crc.to_le_bytes());
        Ok(v)
    }

    /// Decodes and fully checks a floor file's bytes.
    ///
    /// # Errors
    /// `Torn` for a file shorter than [`FLOOR_MIN_LEN`]; `ChecksumMismatch` for a failing CRC; `Unsupported` for any
    /// rule broken in CRC-valid bytes (an unknown version included); `LengthOverflow` for a file over
    /// [`MAX_FLOOR_LEN`].
    pub fn decode(b: &[u8]) -> Result<Self, FormatError> {
        if b.len() < FLOOR_MIN_LEN {
            return Err(torn("replay floor shorter than its fixed part"));
        }
        if b.len() > MAX_FLOOR_LEN {
            return Err(FormatError::LengthOverflow("replay floor length"));
        }
        let body_len = b
            .len()
            .checked_sub(4)
            .ok_or(torn("replay floor shorter than its fixed part"))?;
        let (body, crc) = b.split_at(body_len);
        let want =
            u32::from_le_bytes(<[u8; 4]>::try_from(crc).map_err(|_| torn("replay floor CRC"))?);
        // the CRC first: every rule below is read from verified bytes (SEAM-04 0.2 §3.8)
        if crc32c(body) != want {
            return Err(FormatError::ChecksumMismatch("replay floor crc32c"));
        }
        let field = |at: usize, n: usize| {
            body.get(at..at.saturating_add(n))
                .ok_or(FormatError::Unsupported("replay floor field"))
        };
        let u16_at = |at| -> Result<u16, FormatError> {
            Ok(u16::from_le_bytes(
                <[u8; 2]>::try_from(field(at, 2)?)
                    .map_err(|_| FormatError::Unsupported("replay floor field"))?,
            ))
        };
        let u32_at = |at| -> Result<u32, FormatError> {
            Ok(u32::from_le_bytes(
                <[u8; 4]>::try_from(field(at, 4)?)
                    .map_err(|_| FormatError::Unsupported("replay floor field"))?,
            ))
        };
        let u64_at = |at| -> Result<u64, FormatError> {
            Ok(u64::from_le_bytes(
                <[u8; 8]>::try_from(field(at, 8)?)
                    .map_err(|_| FormatError::Unsupported("replay floor field"))?,
            ))
        };
        let id_at = |at| -> Result<[u8; 16], FormatError> {
            <[u8; 16]>::try_from(field(at, 16)?)
                .map_err(|_| FormatError::Unsupported("replay floor field"))
        };
        if field(0, 8)? != MAGIC {
            return Err(FormatError::Unsupported("replay floor magic"));
        }
        if u16_at(8)? != FLOOR_VERSION {
            return Err(FormatError::Unsupported("replay floor version"));
        }
        if u16_at(10)? != 0 || u64_at(56)? != 0 {
            return Err(FormatError::Unsupported("replay floor reserved bytes set"));
        }
        let count = usize::try_from(u32_at(12)?)
            .map_err(|_| FormatError::Unsupported("replay floor entry_count"))?;
        let entries = body
            .get(FLOOR_FIXED_LEN..)
            .ok_or(FormatError::Unsupported("replay floor entries"))?;
        if count > MAX_FLOOR_ENTRIES || count.checked_mul(FLOOR_ENTRY_LEN) != Some(entries.len()) {
            return Err(FormatError::Unsupported(
                "replay floor entry_count disagrees with its length",
            ));
        }
        let allocation_id = id_at(16)?;
        if zero(&allocation_id) {
            return Err(FormatError::Unsupported("replay floor: zero allocation ID"));
        }
        let max_committed_at_ns = i64::from_le_bytes(u64_at(48)?.to_le_bytes());
        let mut segments: Vec<[u8; 16]> = Vec::with_capacity(count);
        let (chunks, rest) = entries.as_chunks::<FLOOR_ENTRY_LEN>();
        if !rest.is_empty() {
            return Err(FormatError::Unsupported("replay floor entry"));
        }
        for &s in chunks {
            if zero(&s) {
                return Err(FormatError::Unsupported("replay floor: zero segment ID"));
            }
            if segments.last().is_some_and(|p| *p >= s) {
                return Err(FormatError::Unsupported(
                    "replay floor entries not strictly ascending",
                ));
            }
            segments.push(s);
        }
        Ok(Self {
            allocation_id,
            allocation_generation: u64_at(32)?,
            floor_seq: u64_at(40)?,
            max_committed_at_ns,
            segments,
        })
    }
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]
mod tests {
    use super::*;
    use crate::crc32c::crc32c_table;

    fn floor() -> ReplayFloorV1 {
        ReplayFloorV1 {
            allocation_id: [0xA1; 16],
            allocation_generation: 7,
            floor_seq: 3,
            max_committed_at_ns: -5,
            segments: vec![[0x30; 16], [0x10; 16], [0x20; 16], [0x10; 16]],
        }
    }

    /// Recomputes the trailing CRC after a test edited CRC-covered bytes (a CRC-valid, rule-breaking file), with the
    /// byte-table oracle, not the product CRC path.
    fn reseal(b: &mut [u8]) {
        let n = b.len() - 4;
        let crc = crc32c_table(0, &b[..n]);
        b[n..].copy_from_slice(&crc.to_le_bytes());
    }

    /// The exact bytes, field by field, built by the test independently of the encoder.
    #[test]
    fn the_layout_is_field_by_field_little_endian_with_sorted_unique_entries() {
        let b = floor().encode().unwrap();
        let mut want = Vec::new();
        want.extend_from_slice(b"NVSTXRFL");
        want.extend_from_slice(&[1, 0, 0, 0]);
        want.extend_from_slice(&[3, 0, 0, 0]);
        want.extend_from_slice(&[0xA1; 16]);
        want.extend_from_slice(&[7, 0, 0, 0, 0, 0, 0, 0]);
        want.extend_from_slice(&[3, 0, 0, 0, 0, 0, 0, 0]);
        want.extend_from_slice(&[0xFB, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF]);
        want.extend_from_slice(&[0; 8]);
        for s in [0x10u8, 0x20, 0x30] {
            want.extend_from_slice(&[s; 16]);
        }
        let crc = crc32c_table(0, &want);
        want.extend_from_slice(&crc.to_le_bytes());
        assert_eq!(b, want);
        assert_eq!(b.len(), FLOOR_MIN_LEN + 3 * FLOOR_ENTRY_LEN);
        let d = ReplayFloorV1::decode(&b).unwrap();
        assert_eq!(d.segments, vec![[0x10; 16], [0x20; 16], [0x30; 16]]);
        assert_eq!((d.allocation_generation, d.floor_seq), (7, 3));
        assert_eq!(d.max_committed_at_ns, -5);
        assert!(d.lists(&[0x20; 16]) && !d.lists(&[0x21; 16]));
    }

    #[test]
    fn an_empty_floor_round_trips() {
        let f = ReplayFloorV1 {
            segments: Vec::new(),
            ..floor()
        };
        let b = f.encode().unwrap();
        assert_eq!(b.len(), FLOOR_MIN_LEN);
        assert_eq!(ReplayFloorV1::decode(&b).unwrap(), f);
    }

    /// Length and CRC evidence: torn or a checksum mismatch, at every truncation and every flipped bit.
    #[test]
    fn a_short_file_is_torn_and_any_flipped_bit_fails_the_crc() {
        let b = floor().encode().unwrap();
        for n in 0..FLOOR_MIN_LEN {
            assert!(matches!(
                ReplayFloorV1::decode(&b[..n]),
                Err(FormatError::Torn(_))
            ));
        }
        for n in FLOOR_MIN_LEN..b.len() {
            assert!(ReplayFloorV1::decode(&b[..n]).is_err(), "cut at {n}");
        }
        for byte in 0..b.len() {
            for bit in 0..8 {
                let mut c = b.clone();
                c[byte] ^= 1 << bit;
                assert!(
                    matches!(
                        ReplayFloorV1::decode(&c),
                        Err(FormatError::ChecksumMismatch(_))
                    ),
                    "byte {byte} bit {bit}"
                );
            }
        }
    }

    /// Rules inside CRC-valid bytes: unsupported, never torn (an unknown version included: the reader scans in full).
    #[test]
    fn a_crc_valid_floor_that_breaks_a_rule_is_unsupported() {
        type Edit = fn(&mut Vec<u8>);
        let b = floor().encode().unwrap();
        let cases: [(&str, Edit); 8] = [
            ("magic", |b| b[0] = b'X'),
            ("version 2", |b| b[8] = 2),
            ("version 0", |b| b[8] = 0),
            ("reserved u16", |b| b[10] = 1),
            ("reserved u64", |b| b[60] = 1),
            ("count", |b| b[12] = 4),
            ("zero allocation", |b| b[16..32].fill(0)),
            ("order", |b| {
                let (x, y) = (b[64..80].to_vec(), b[80..96].to_vec());
                b[64..80].copy_from_slice(&y);
                b[80..96].copy_from_slice(&x);
            }),
        ];
        for (what, edit) in cases {
            let mut c = b.clone();
            edit(&mut c);
            reseal(&mut c);
            assert!(
                matches!(ReplayFloorV1::decode(&c), Err(FormatError::Unsupported(_))),
                "{what}"
            );
        }
        // a zero entry and a duplicate entry, both CRC-valid
        let mut z = b.clone();
        z[64..80].fill(0);
        reseal(&mut z);
        assert!(matches!(
            ReplayFloorV1::decode(&z),
            Err(FormatError::Unsupported(_))
        ));
        let mut d = b.clone();
        let first = d[64..80].to_vec();
        d[80..96].copy_from_slice(&first);
        reseal(&mut d);
        assert!(matches!(
            ReplayFloorV1::decode(&d),
            Err(FormatError::Unsupported(_))
        ));
        // PRESERVE: the untouched bytes decode
        assert!(ReplayFloorV1::decode(&b).is_ok());
    }

    #[test]
    fn the_encoder_refuses_zero_ids() {
        let z = ReplayFloorV1 {
            allocation_id: [0; 16],
            ..floor()
        };
        assert!(z.encode().is_err());
        let s = ReplayFloorV1 {
            segments: vec![[0; 16]],
            ..floor()
        };
        assert!(s.encode().is_err());
    }
}
