//! SEAM-03 §3.6 / SEAM-21 §3.5, §3.8.3 (SEAM-21 slice 1, bucket limits): the BucketConfigDocument `0x0A` body of
//! `config_kind` `0x0100` (SEAM-03 §3.4.4 reserves it for bucket limits, OD-ADM-10), `schema_id` 0x1501 (the first
//! allocation in SEAM-21's `0x15xx` range; a pilot allocation, the SEAM-03 §3.6.11 row is owed), the hand-written prost
//! mirror of `schemas/records/adm/bucket-limits.v1.proto`.
//!
//! A bucket's configured limits: one entry per dimension that differs from the SEAM-21 registry default, the terms in
//! their SEAM-21 record forms. nv-stx-metadata does not depend on nv-stx-admission (SEAM-03 OD-MD-25), so this body
//! holds the forms as plain bytes and checks only their shape (a `LimitValue` or `BurstPolicy` record form is one tag
//! byte, or the tag and eight value bytes); CP-019 decodes them with nv-stx-admission and refuses anything that does
//! not decode. Decoding and encoding use [`super::publication::decode_body`] / [`super::publication::encode_body`];
//! every refusal is `MD_VALUE_MALFORMED`. The tenant and namespace are the value header's (INV-MD-05).

use super::publication::{Body, bad, id};
use crate::error::MdCodecError;

/// `schema_id` of the bucket limits body (pilot allocation in SEAM-21's `0x15xx` range).
pub const BUCKET_LIMITS_SCHEMA_ID: u16 = 0x1501;
/// `schema_version` of the bucket limits body.
pub const BUCKET_LIMITS_SCHEMA_VERSION: u16 = 1;
/// The BucketConfigDocument `config_kind` of bucket limits (SEAM-03 §3.4.4, SEAM-21 §3.8.3).
pub const CONFIG_KIND_BUCKET_LIMITS: u16 = 0x0100;
/// `bucket-limits.v1.proto`: at most 64 entries (one per dimension; SEAM-21 §3.4 has 24 codes).
pub const MAX_LIMIT_ENTRIES: usize = 64;

/// One dimension's configured terms.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct BucketLimitEntry {
    /// The SEAM-21 §3.4 `DimensionCode`, 1..=0xFFFF.
    #[prost(uint32, tag = "1")]
    pub dimension: u32,
    /// The ceiling's SEAM-21 §3.5 `LimitValue` record form.
    #[prost(bytes = "vec", tag = "2")]
    pub ceiling: Vec<u8>,
    /// The guarantee (0 = none).
    #[prost(uint64, tag = "3")]
    pub guaranteed: u64,
    /// The burst's SEAM-21 `BurstPolicy` record form.
    #[prost(bytes = "vec", tag = "4")]
    pub burst: Vec<u8>,
}

/// BucketConfigDocument body, family `0x0A`, keyed `(bucket_id, 0x0100)`.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct BucketLimitsDocument {
    /// BucketId, 16 B; equal to the key's `bucket_id`.
    #[prost(bytes = "vec", tag = "1")]
    pub bucket: Vec<u8>,
    /// SEAM-02 `LimitsGeneration`, >= 1, advanced by one on every write (the ETag is `"lim-<generation>"`).
    #[prost(uint64, tag = "2")]
    pub limits_generation: u64,
    /// The configured dimensions, strictly ascending by `dimension`, at most [`MAX_LIMIT_ENTRIES`]; empty once every
    /// dimension is back at its default (the document stays, so the generation never goes back).
    #[prost(message, repeated, tag = "3")]
    pub entries: Vec<BucketLimitEntry>,
}

/// A tri-state record form's shape: tag 1 or 2 alone, or tag 3 and eight value bytes.
pub(super) fn tagged_form(b: &[u8], what: &'static str) -> Result<(), MdCodecError> {
    match b {
        [1 | 2] => Ok(()),
        [3, rest @ ..] if rest.len() == 8 => Ok(()),
        _ => Err(bad(what)),
    }
}

impl Body for BucketLimitsDocument {
    const SCHEMA_ID: u16 = BUCKET_LIMITS_SCHEMA_ID;
    fn check(&self) -> Result<(), MdCodecError> {
        id(&self.bucket, "limits bucket is not a 16-byte non-zero id")?;
        if self.limits_generation == 0 {
            return Err(bad("limits_generation is 0"));
        }
        check_entries(&self.entries)
    }
}

/// The entry rules every limits document shares: at most [`MAX_LIMIT_ENTRIES`], dimensions strictly ascending in
/// `1..=0xFFFF`, and each term in its SEAM-21 record form.
pub(super) fn check_entries(entries: &[BucketLimitEntry]) -> Result<(), MdCodecError> {
    if entries.len() > MAX_LIMIT_ENTRIES {
        return Err(bad("limits has more than 64 entries"));
    }
    let mut last = 0u32;
    for e in entries {
        // strictly ascending, so unique; 0 is never a dimension code
        if e.dimension <= last || e.dimension > u32::from(u16::MAX) {
            return Err(bad(
                "limit dimensions are not strictly ascending codes in 1..=0xFFFF",
            ));
        }
        last = e.dimension;
        // SEAM-21 INV-ADM-16: tag 0 and every unregistered tag are refused, never read as a default
        tagged_form(&e.ceiling, "limit ceiling is not a LimitValue record form")?;
        tagged_form(&e.burst, "limit burst is not a BurstPolicy record form")?;
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::super::publication::{decode_body, encode_body};
    use super::*;

    pub(crate) fn doc() -> BucketLimitsDocument {
        BucketLimitsDocument {
            bucket: vec![0x14; 16],
            limits_generation: 3,
            entries: vec![
                BucketLimitEntry {
                    dimension: 0x0004,
                    ceiling: [vec![3], 1_099_511_627_776u64.to_be_bytes().to_vec()].concat(),
                    guaranteed: 0,
                    burst: vec![1],
                },
                BucketLimitEntry {
                    dimension: 0x0005,
                    ceiling: vec![1],
                    guaranteed: 0,
                    burst: vec![2],
                },
            ],
        }
    }

    /// PRESERVE: the document round trips; an empty entry list is a valid document.
    #[test]
    fn a_document_round_trips() {
        let d = doc();
        assert_eq!(
            decode_body::<BucketLimitsDocument>(&encode_body(&d).unwrap()).unwrap(),
            d
        );
        let mut empty = doc();
        empty.entries.clear();
        assert!(empty.check().is_ok());
    }

    /// DENY: a zero bucket or generation, a tag-0 or truncated ceiling, a tag-4 burst, an unordered, repeated or zero
    /// dimension, a dimension above 0xFFFF, 65 entries.
    #[test]
    fn every_broken_rule_is_refused() {
        type Breaker = fn(&mut BucketLimitsDocument);
        let cases: [(&str, Breaker); 11] = [
            ("zero bucket", |d| d.bucket = vec![0; 16]),
            ("short bucket", |d| d.bucket = vec![1; 15]),
            ("generation 0", |d| d.limits_generation = 0),
            ("tag-0 ceiling", |d| d.entries[0].ceiling = vec![0]),
            ("truncated ceiling", |d| {
                d.entries[0].ceiling = vec![3, 0, 0]
            }),
            ("tag-1 ceiling with a value", |d| {
                d.entries[1].ceiling = vec![1, 0]
            }),
            ("tag-4 burst", |d| d.entries[0].burst = vec![4]),
            ("unordered", |d| d.entries.swap(0, 1)),
            ("repeated", |d| d.entries[1].dimension = 0x0004),
            ("zero dimension", |d| d.entries[0].dimension = 0),
            ("dimension above u16", |d| d.entries[1].dimension = 0x1_0000),
        ];
        for (what, f) in cases {
            let mut d = doc();
            f(&mut d);
            assert!(d.check().is_err(), "{what}");
            assert!(encode_body(&d).is_err(), "{what}: a writer never stores it");
        }
        let mut many = doc();
        many.entries = (1..=65)
            .map(|c| BucketLimitEntry {
                dimension: c,
                ceiling: vec![2],
                guaranteed: 0,
                burst: vec![1],
            })
            .collect();
        assert!(many.check().is_err());
        many.entries.pop();
        assert!(many.check().is_ok());
    }
}
