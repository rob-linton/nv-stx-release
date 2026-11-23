//! `nv-stx-cp-009-dedup`: the CP-009 deduplication provider (S4.9 slice 1): fixed-size v1 with chunk = record, the
//! fingerprint input encoder, the reuse-compatibility rule and the record's `DEDUP_FINGERPRINT` TLV value.
//!
//! - **No key here.** CP-009 holds no key, no `KeyProvider` and computes no MAC (SEAM-15 §3.4: the `fingerprint` key is
//!   `Storage`'s). It lays the bytes the storage kernel MACs under the namespace's fingerprint key; a fingerprint
//!   outside storage is always that keyed MAC, never a plain content hash (SEAM-16 INV-EXT-74, nv-stx6's condition).
//! - **Fixed-size v1, chunk = record.** A chunk is exactly one record of the PUT (the record size the PUT is cut at, at
//!   most one inline page of records), so a reused chunk is a whole stored record and no record is ever split or
//!   joined (SEAM-02 §3.11 `fixed-size` version 1).
//! - **Reuse is narrow.** A candidate is reusable only in the same namespace, security domain and bucket (slice 1),
//!   with the same stored representation (raw: no compression, no encryption) and logical length, and a fingerprint
//!   made under the same key version as the writer's current one (SEAM-04 INV-PF-38, SEAM-05 INV-IO-13/14). The
//!   bytes are then compared exactly by the caller before any pin.
//!
//! Linked into nv-stx-storage as an rlib (feature `provider-cp-009`) until SEAM-16 OD-EXT-03 selects a link mode.
#![forbid(unsafe_code)]

/// The fingerprint algorithm code (SEAM-02 §3.11 `nvstx-cp009-fp-v1`, 0x0601; the XO number register's grant of 22
/// November 2026).
pub const FINGERPRINT_ALG: u16 = 0x0601;
/// The `fixed-size` chunking code (SEAM-02 §3.11).
pub const CHUNKING_FIXED_SIZE: u16 = 0x0302;
/// `fixed-size` version 1: chunk = record.
pub const FIXED_SIZE_V1: u16 = 1;
/// The domain-separation label every fingerprint input starts with.
pub const FINGERPRINT_LABEL: &[u8; 17] = b"nvstx-cp009-fp-v1";
/// The length of the fingerprint input's fixed prefix: label, `alg`, chunking code and version, security domain and
/// logical length.
pub const FINGERPRINT_PREFIX_LEN: usize = 17 + 2 + 2 + 2 + 16 + 8;
/// The keyed fingerprint's length (HMAC-SHA-256).
pub const FINGERPRINT_LEN: usize = 32;
/// The `DEDUP_FINGERPRINT` TLV value's length: `alg` (u16 LE) then the 32-byte keyed fingerprint (SEAM-04 §3.10 bounds
/// the value to 8..=72 bytes). No key version: the FingerprintIndex value carries it (SEAM-04 owner's ruling R1).
pub const TLV_VALUE_LEN: usize = 2 + FINGERPRINT_LEN;

/// The fixed prefix of the fingerprint input of one chunk: `"nvstx-cp009-fp-v1" ‖ alg u16 ‖ chunking code u16 ‖
/// chunking version u16 ‖ security_domain[16] ‖ logical_len u64`, every integer big-endian. The MAC input is this
/// prefix followed by the chunk's logical bytes; binding the security domain and the length into the input keeps a
/// fingerprint from matching across domains or lengths even under one key.
#[must_use]
pub fn fingerprint_prefix(
    security_domain: &[u8; 16],
    logical_len: u64,
) -> [u8; FINGERPRINT_PREFIX_LEN] {
    let mut p = [0u8; FINGERPRINT_PREFIX_LEN];
    let mut at = 0usize;
    for part in [
        &FINGERPRINT_LABEL[..],
        &FINGERPRINT_ALG.to_be_bytes(),
        &CHUNKING_FIXED_SIZE.to_be_bytes(),
        &FIXED_SIZE_V1.to_be_bytes(),
        &security_domain[..],
        &logical_len.to_be_bytes(),
    ] {
        if let Some(dst) = p.get_mut(at..at + part.len()) {
            dst.copy_from_slice(part);
        }
        at += part.len();
    }
    p
}

/// Whether a PUT of `count` records may be deduplicated by fixed-size v1 (chunk = record): a whole PUT of at least one
/// record and at most `max_inline_records` (one inline page of records). A larger PUT is slice 2's.
#[must_use]
pub fn plan_admits(count: u64, max_inline_records: u64) -> bool {
    count >= 1 && count <= max_inline_records
}

/// The `DEDUP_FINGERPRINT` TLV value of a record with keyed fingerprint `fp`: `alg` (u16 LE, as every SEAM-04 integer)
/// then `fp`.
#[must_use]
pub fn tlv_value(fp: &[u8; FINGERPRINT_LEN]) -> [u8; TLV_VALUE_LEN] {
    let mut v = [0u8; TLV_VALUE_LEN];
    v[..2].copy_from_slice(&FINGERPRINT_ALG.to_le_bytes());
    v[2..].copy_from_slice(fp);
    v
}

/// S6.21 3f(i): the keyed fingerprint a [`tlv_value`] holds, or `None` for any other value (another length or `alg`):
/// never a guess. A dedup carrier's crash replay reads it from the record's CRC-verified header.
#[must_use]
pub fn fingerprint_of_tlv_value(v: &[u8]) -> Option<[u8; FINGERPRINT_LEN]> {
    let (alg, fp) = v.split_first_chunk::<2>()?;
    if u16::from_le_bytes(*alg) != FINGERPRINT_ALG {
        return None;
    }
    <[u8; FINGERPRINT_LEN]>::try_from(fp).ok()
}

/// The facts of one side of a reuse decision: the stored candidate (from its directory entry and owner row) or the
/// destination record (from the writer's pinned pipeline).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReuseFacts<'a> {
    pub tenant: &'a [u8],
    pub namespace: &'a [u8],
    pub security_domain: &'a [u8],
    pub bucket: &'a [u8],
    /// Compression `(code, version)` the record carries (`none` is 0x0101).
    pub compression: (u16, u16),
    /// Encryption `(code, version)` the record carries (`none` is 0x0201).
    pub encryption: (u16, u16),
    pub logical_length: u64,
    /// The keyed fingerprint (empty for a record that has none: never a candidate).
    pub fingerprint: &'a [u8],
    /// The fingerprint key version it was made under (0: none).
    pub key_version: u64,
}

/// Compression `none` and encryption `none` (SEAM-02 §3.11).
const NONE_COMPRESSION: u16 = 0x0101;
const NONE_ENCRYPTION: u16 = 0x0201;

/// The slice-1 reuse rule (SEAM-04 INV-PF-38; SEAM-05 INV-IO-13/14; SEAM-02 `reuse_compatible` for the unencrypted
/// case): a stored candidate may stand for the destination record only when both are raw (compression and encryption
/// `none`: slice 1 refuses dedup with either), in the same tenant, namespace, security domain and bucket, of the same
/// logical length, and carry the same non-empty fingerprint under the same non-zero key version. A candidate made under
/// another key version never matches (a missed dedup, never a wrong match: nv-stx7's SEAM-15 ruling (b)).
#[must_use]
pub fn reuse_compatible(candidate: &ReuseFacts<'_>, dest: &ReuseFacts<'_>) -> bool {
    let raw = |f: &ReuseFacts<'_>| {
        f.compression.0 == NONE_COMPRESSION && f.encryption.0 == NONE_ENCRYPTION
    };
    raw(candidate)
        && raw(dest)
        && !candidate.tenant.is_empty()
        && candidate.tenant == dest.tenant
        && candidate.namespace == dest.namespace
        && candidate.security_domain == dest.security_domain
        && candidate.bucket == dest.bucket
        && candidate.logical_length == dest.logical_length
        && candidate.fingerprint.len() == FINGERPRINT_LEN
        && candidate.fingerprint == dest.fingerprint
        && candidate.key_version != 0
        && candidate.key_version == dest.key_version
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]
    use super::*;

    /// The prefix laid out by hand, field by field (the test's own oracle).
    #[test]
    fn fingerprint_prefix_layout() {
        let p = fingerprint_prefix(&[0x5D; 16], 0x0102_0304_0506_0708);
        assert_eq!(&p[..17], b"nvstx-cp009-fp-v1");
        assert_eq!(&p[17..19], &[0x06, 0x01]);
        assert_eq!(&p[19..21], &[0x03, 0x02]);
        assert_eq!(&p[21..23], &[0x00, 0x01]);
        assert_eq!(&p[23..39], &[0x5D; 16]);
        assert_eq!(&p[39..47], &[1, 2, 3, 4, 5, 6, 7, 8]);
        // the security domain and the length are bound in
        assert_ne!(p, fingerprint_prefix(&[0x5E; 16], 0x0102_0304_0506_0708));
        assert_ne!(p, fingerprint_prefix(&[0x5D; 16], 1));
    }

    #[test]
    fn plan_admits_one_inline_page_only() {
        assert!(plan_admits(1, 16));
        assert!(plan_admits(16, 16));
        assert!(!plan_admits(0, 16), "an empty body has no record to dedup");
        assert!(!plan_admits(17, 16), "a chunked PUT is slice 2's");
    }

    #[test]
    fn tlv_value_is_alg_then_fingerprint_within_seam04_bounds() {
        let v = tlv_value(&[0xAB; 32]);
        assert_eq!(&v[..2], &[0x01, 0x06]);
        assert_eq!(&v[2..], &[0xAB; 32]);
        assert!((8..=72).contains(&v.len()));
    }

    /// S6.21 3f(i): `fingerprint_of_tlv_value` inverts `tlv_value` (ALLOW); DENY: another `alg`, a short value and a
    /// long one name no fingerprint.
    #[test]
    fn s621_3f_fingerprint_of_tlv_value_inverts_tlv_value_only() {
        let v = tlv_value(&[0xAB; 32]);
        assert_eq!(fingerprint_of_tlv_value(&v), Some([0xAB; 32]));
        let mut other = v;
        other[0] ^= 1;
        assert_eq!(fingerprint_of_tlv_value(&other), None, "another alg");
        assert_eq!(fingerprint_of_tlv_value(&v[..33]), None, "short");
        let mut long = v.to_vec();
        long.push(0);
        assert_eq!(fingerprint_of_tlv_value(&long), None, "long");
        assert_eq!(fingerprint_of_tlv_value(&[]), None);
    }

    fn base() -> ReuseFacts<'static> {
        ReuseFacts {
            tenant: &[1; 16],
            namespace: &[2; 16],
            security_domain: &[3; 16],
            bucket: &[4; 16],
            compression: (0x0101, 1),
            encryption: (0x0201, 1),
            logical_length: 4096,
            fingerprint: &[0xF0; 32],
            key_version: 7,
        }
    }

    /// The reuse_compatible matrix: ALLOW the equal pair; DENY each axis changed alone.
    #[test]
    fn reuse_compatible_matrix() {
        let b = base();
        assert!(reuse_compatible(&b, &b));
        let denials: [(&str, ReuseFacts<'static>); 11] = [
            (
                "tenant",
                ReuseFacts {
                    tenant: &[9; 16],
                    ..b
                },
            ),
            (
                "namespace",
                ReuseFacts {
                    namespace: &[9; 16],
                    ..b
                },
            ),
            (
                "security domain",
                ReuseFacts {
                    security_domain: &[9; 16],
                    ..b
                },
            ),
            (
                "bucket (slice 1)",
                ReuseFacts {
                    bucket: &[9; 16],
                    ..b
                },
            ),
            (
                "compressed",
                ReuseFacts {
                    compression: (0x0102, 3),
                    ..b
                },
            ),
            (
                "encrypted",
                ReuseFacts {
                    encryption: (0x0202, 1),
                    ..b
                },
            ),
            (
                "length",
                ReuseFacts {
                    logical_length: 4095,
                    ..b
                },
            ),
            (
                "fingerprint",
                ReuseFacts {
                    fingerprint: &[0xF1; 32],
                    ..b
                },
            ),
            (
                "no fingerprint",
                ReuseFacts {
                    fingerprint: &[],
                    ..b
                },
            ),
            (
                "key version",
                ReuseFacts {
                    key_version: 8,
                    ..b
                },
            ),
            (
                "key version 0",
                ReuseFacts {
                    key_version: 0,
                    ..b
                },
            ),
        ];
        for (axis, d) in denials {
            assert!(!reuse_compatible(&d, &b), "{axis}: candidate side");
            if axis != "no fingerprint" && axis != "key version 0" {
                assert!(!reuse_compatible(&b, &d), "{axis}: destination side");
            }
        }
        // a candidate with no fingerprint never matches even a destination with none
        let none = ReuseFacts {
            fingerprint: &[],
            ..b
        };
        assert!(!reuse_compatible(&none, &none));
    }
}
