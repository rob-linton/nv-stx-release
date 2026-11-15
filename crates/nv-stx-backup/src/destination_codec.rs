//! The bytes of a [`DestinationProfile`] (SEAM-24 §3.9.1) as the MD Destination `0x0E` row carries them
//! (`backup_profile`, opaque to MD: SEAM-03 §3.6, nv-stx6's SEAM-16 ruling of 14 November 2026). S4.18 B4.
//!
//! Layout `NXDP` v1, defined here by the SEAM-24 owner (the seam row follows in the docs PR); every integer big-endian,
//! one encoding per profile (a re-encode of a decoded profile is byte-identical):
//!
//! | Field | Bytes |
//! |---|---|
//! | magic `NXDP` | 4 |
//! | `format` u16 = 1 | 2 |
//! | `kind` u8: 1 `NvStxCluster`, 2 `QualifiedS3` (then `qualification_id` [16]), 3 `DevelopmentLoopback` | 1 (+16) |
//! | `egress_grant` (SEAM-02 `EgressGrantId`, never zero) | 16 |
//! | `addressing` u8: 1 `VirtualHost`, 2 `Path` | 1 |
//! | `bucket_len` u8, `bucket` (SEAM-02 `BucketName`) | 1 + n |
//! | `prefix_len` u16 (≤ [`super::destination::PREFIX_MAX`]), `prefix` (UTF-8) | 2 + n |
//! | `object_lock` u8: 1 `Compliance`, 2 `Governance` | 1 |
//! | `conditional_create` u8: 0 or 1 | 1 |
//! | `checksum` u8: 1 `Sha256` | 1 |
//! | `multipart_threshold`, `part_size`, `max_object` u64 | 24 |
//! | `durability` u8: 1 `DestinationCommitted`, 2 `QualifiedS3Durable` (then `qualification_id` [16]) | 1 (+16) |
//!
//! Decoding refuses, fail-closed and never by default: another magic or format, an unknown tag, a zero ID, a byte
//! other than 0/1 for the flag, a bucket outside the `BucketName` rule, a prefix over the bound or not UTF-8, a short
//! buffer and trailing bytes (SEAM-24 INV-BAK-09: unknown is refused, never read as a default). It does not run
//! [`DestinationProfile::check`]: the caller checks a decoded profile against the card's mode before using it.

use nv_stx_types::id::EgressGrantId;
use nv_stx_types::name::BucketName;

use crate::destination::{
    Addressing, ChecksumAlg, DestinationKind, DestinationProfile, DurabilityClass, ObjectLockMode,
    PREFIX_MAX,
};

/// The magic of a profile's bytes.
pub const MAGIC: [u8; 4] = *b"NXDP";
/// The one format this build reads and writes.
pub const FORMAT: u16 = 1;

/// Why bytes are not a profile (the field that decided).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProfileBytesError(pub &'static str);

/// `p`'s bytes (module docs).
#[must_use]
pub fn encode(p: &DestinationProfile) -> Vec<u8> {
    let mut out = Vec::with_capacity(96 + p.bucket.as_str().len() + p.prefix.len());
    out.extend_from_slice(&MAGIC);
    out.extend_from_slice(&FORMAT.to_be_bytes());
    match p.kind {
        DestinationKind::NvStxCluster => out.push(1),
        DestinationKind::QualifiedS3 { qualification_id } => {
            out.push(2);
            out.extend_from_slice(&qualification_id);
        }
        DestinationKind::DevelopmentLoopback => out.push(3),
    }
    out.extend_from_slice(p.egress_grant.as_bytes());
    out.push(match p.addressing {
        Addressing::VirtualHost => 1,
        Addressing::Path => 2,
    });
    // a BucketName is 3..=63 bytes (SEAM-02 §3.3), and a prefix that fits u16 is checked on decode
    let bucket = p.bucket.as_str().as_bytes();
    out.push(u8::try_from(bucket.len()).unwrap_or(u8::MAX));
    out.extend_from_slice(bucket);
    let prefix = p.prefix.as_bytes();
    out.extend_from_slice(
        &u16::try_from(prefix.len())
            .unwrap_or(u16::MAX)
            .to_be_bytes(),
    );
    out.extend_from_slice(prefix);
    out.push(match p.object_lock {
        ObjectLockMode::Compliance => 1,
        ObjectLockMode::Governance => 2,
    });
    out.push(u8::from(p.conditional_create));
    out.push(match p.checksum {
        ChecksumAlg::Sha256 => 1,
    });
    out.extend_from_slice(&p.multipart_threshold.to_be_bytes());
    out.extend_from_slice(&p.part_size.to_be_bytes());
    out.extend_from_slice(&p.max_object.to_be_bytes());
    match p.durability {
        DurabilityClass::DestinationCommitted => out.push(1),
        DurabilityClass::QualifiedS3Durable { qualification_id } => {
            out.push(2);
            out.extend_from_slice(&qualification_id);
        }
    }
    out
}

/// A cursor over the bytes being decoded.
struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize, field: &'static str) -> Result<&'a [u8], ProfileBytesError> {
        if self.0.len() < n {
            return Err(ProfileBytesError(field));
        }
        let (head, rest) = self.0.split_at(n);
        self.0 = rest;
        Ok(head)
    }
    fn u8(&mut self, field: &'static str) -> Result<u8, ProfileBytesError> {
        Ok(self.take(1, field)?.first().copied().unwrap_or_default())
    }
    fn arr<const N: usize>(&mut self, field: &'static str) -> Result<[u8; N], ProfileBytesError> {
        <[u8; N]>::try_from(self.take(N, field)?).map_err(|_| ProfileBytesError(field))
    }
    fn u16(&mut self, field: &'static str) -> Result<u16, ProfileBytesError> {
        Ok(u16::from_be_bytes(self.arr(field)?))
    }
    fn u64(&mut self, field: &'static str) -> Result<u64, ProfileBytesError> {
        Ok(u64::from_be_bytes(self.arr(field)?))
    }
    /// A qualification ID: 16 bytes, never all zero.
    fn qualification(&mut self) -> Result<[u8; 16], ProfileBytesError> {
        let q: [u8; 16] = self.arr("qualification_id")?;
        if q == [0; 16] {
            return Err(ProfileBytesError("qualification_id"));
        }
        Ok(q)
    }
}

/// The profile `bytes` encode (module docs).
///
/// # Errors
/// [`ProfileBytesError`] naming the first field that does not decode.
pub fn decode(bytes: &[u8]) -> Result<DestinationProfile, ProfileBytesError> {
    let mut r = Reader(bytes);
    if r.arr::<4>("magic")? != MAGIC {
        return Err(ProfileBytesError("magic"));
    }
    if r.u16("format")? != FORMAT {
        return Err(ProfileBytesError("format"));
    }
    // SEAM-24 INV-BAK-09: an unknown tag is refused, never read as a default
    let kind = match r.u8("kind")? {
        1 => DestinationKind::NvStxCluster,
        2 => DestinationKind::QualifiedS3 {
            qualification_id: r.qualification()?,
        },
        3 => DestinationKind::DevelopmentLoopback,
        _ => return Err(ProfileBytesError("kind")),
    };
    let egress_grant = EgressGrantId::from_bytes(r.arr("egress_grant")?)
        .map_err(|_| ProfileBytesError("egress_grant"))?;
    let addressing = match r.u8("addressing")? {
        1 => Addressing::VirtualHost,
        2 => Addressing::Path,
        _ => return Err(ProfileBytesError("addressing")),
    };
    let n = usize::from(r.u8("bucket")?);
    let bucket = std::str::from_utf8(r.take(n, "bucket")?)
        .ok()
        .and_then(|s| BucketName::new(s).ok())
        .ok_or(ProfileBytesError("bucket"))?;
    let n = usize::from(r.u16("prefix")?);
    if n > PREFIX_MAX {
        return Err(ProfileBytesError("prefix"));
    }
    let prefix = std::str::from_utf8(r.take(n, "prefix")?)
        .map_err(|_| ProfileBytesError("prefix"))?
        .to_owned();
    let object_lock = match r.u8("object_lock")? {
        1 => ObjectLockMode::Compliance,
        2 => ObjectLockMode::Governance,
        _ => return Err(ProfileBytesError("object_lock")),
    };
    let conditional_create = match r.u8("conditional_create")? {
        0 => false,
        1 => true,
        _ => return Err(ProfileBytesError("conditional_create")),
    };
    let checksum = match r.u8("checksum")? {
        1 => ChecksumAlg::Sha256,
        _ => return Err(ProfileBytesError("checksum")),
    };
    let multipart_threshold = r.u64("multipart_threshold")?;
    let part_size = r.u64("part_size")?;
    let max_object = r.u64("max_object")?;
    let durability = match r.u8("durability")? {
        1 => DurabilityClass::DestinationCommitted,
        2 => DurabilityClass::QualifiedS3Durable {
            qualification_id: r.qualification()?,
        },
        _ => return Err(ProfileBytesError("durability")),
    };
    if !r.0.is_empty() {
        return Err(ProfileBytesError("trailing bytes"));
    }
    Ok(DestinationProfile {
        kind,
        egress_grant,
        addressing,
        bucket,
        prefix,
        object_lock,
        conditional_create,
        checksum,
        multipart_threshold,
        part_size,
        max_object,
        durability,
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    fn loopback() -> DestinationProfile {
        DestinationProfile::development_loopback_v1(
            EgressGrantId::from_bytes([0x11; 16]).unwrap(),
            BucketName::new("nvstx-backups").unwrap(),
            "tenant-a/ns-1",
        )
    }

    /// The loopback profile's bytes, written out field by field from the module table (the oracle is the table, not
    /// the encoder): every profile round-trips byte-identically.
    #[test]
    fn s418_b4_profile_bytes_follow_the_table_and_round_trip() {
        let mut want = b"NXDP\x00\x01\x03".to_vec();
        want.extend_from_slice(&[0x11; 16]);
        want.push(2);
        want.push(13);
        want.extend_from_slice(b"nvstx-backups");
        want.extend_from_slice(&13u16.to_be_bytes());
        want.extend_from_slice(b"tenant-a/ns-1");
        want.extend_from_slice(&[1, 1, 1]);
        want.extend_from_slice(&(64u64 << 20).to_be_bytes());
        want.extend_from_slice(&(16u64 << 20).to_be_bytes());
        want.extend_from_slice(&((16u64 << 20) * 10_000).to_be_bytes());
        want.push(1);
        let p = loopback();
        assert_eq!(encode(&p), want);
        assert_eq!(decode(&want).unwrap(), p);
        let q = DestinationProfile {
            kind: DestinationKind::QualifiedS3 {
                qualification_id: [7; 16],
            },
            durability: DurabilityClass::QualifiedS3Durable {
                qualification_id: [7; 16],
            },
            object_lock: ObjectLockMode::Governance,
            addressing: Addressing::VirtualHost,
            prefix: String::new(),
            ..loopback()
        };
        assert_eq!(decode(&encode(&q)).unwrap(), q);
        assert_eq!(encode(&decode(&encode(&q)).unwrap()), encode(&q));
    }

    /// DENY (INV-BAK-09): every unknown or malformed field is refused, never defaulted; truncation and trailing bytes too.
    #[test]
    fn s418_b4_profile_bytes_refuse_unknown_and_malformed_fields() {
        let good = encode(&loopback());
        let at = |i: usize, v: u8| {
            let mut b = good.clone();
            b[i] = v;
            decode(&b)
        };
        assert_eq!(at(0, b'X'), Err(ProfileBytesError("magic")));
        assert_eq!(at(5, 2), Err(ProfileBytesError("format")));
        assert_eq!(at(6, 0), Err(ProfileBytesError("kind")));
        assert_eq!(at(6, 4), Err(ProfileBytesError("kind")));
        let mut zero = good.clone();
        zero[7..23].fill(0);
        assert_eq!(decode(&zero), Err(ProfileBytesError("egress_grant")));
        assert_eq!(at(23, 3), Err(ProfileBytesError("addressing")));
        assert_eq!(at(25, b'A'), Err(ProfileBytesError("bucket")));
        // object_lock, conditional_create, checksum follow the 13-byte prefix
        let tail = 24 + 1 + 13 + 2 + 13;
        assert_eq!(at(tail, 3), Err(ProfileBytesError("object_lock")));
        assert_eq!(
            at(tail + 1, 2),
            Err(ProfileBytesError("conditional_create"))
        );
        assert_eq!(at(tail + 2, 2), Err(ProfileBytesError("checksum")));
        assert_eq!(at(good.len() - 1, 3), Err(ProfileBytesError("durability")));
        assert!(decode(&good[..good.len() - 1]).is_err());
        let mut long = good.clone();
        long.push(0);
        assert_eq!(decode(&long), Err(ProfileBytesError("trailing bytes")));
        let mut big = good[..tail - 15].to_vec();
        big.extend_from_slice(&u16::try_from(PREFIX_MAX + 1).unwrap().to_be_bytes());
        assert_eq!(decode(&big), Err(ProfileBytesError("prefix")));
    }
}
