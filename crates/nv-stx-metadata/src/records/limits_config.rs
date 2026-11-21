//! SEAM-03 §3.6 / SEAM-21 §3.8.3 (WP-D3-19 task 2): the LimitsConfig `0x09` body (administrative domain), a tenant's
//! or a namespace's configured limits document, `schema_id` 0x1504 (a pilot allocation in SEAM-21's `0x15xx` range;
//! the SEAM-03 §3.6.11 row is owed), the hand-written prost mirror of `schemas/records/adm/limits-config.v1.proto`.
//!
//! The same shape as the bucket's ([`super::bucket_limits`]): one entry per dimension that differs from the SEAM-21
//! registry default, the terms in their SEAM-21 record forms, checked for shape only (nv-stx-metadata does not
//! depend on nv-stx-admission, OD-MD-25; CP-019 decodes the forms and refuses what does not decode). The record's
//! key is `(scope_kind, scope_id)` under the owning tenant's administrative scope; the body repeats both so a record
//! read under the wrong key is refused. Every refusal is `MD_VALUE_MALFORMED`.

use super::bucket_limits::{BucketLimitEntry, check_entries};
use super::publication::{Body, bad, id};
use crate::error::MdCodecError;

/// `schema_id` of the limits configuration body (pilot allocation in SEAM-21's `0x15xx` range).
pub const LIMITS_CONFIG_SCHEMA_ID: u16 = 0x1504;
/// `schema_version` of the limits configuration body.
pub const LIMITS_CONFIG_SCHEMA_VERSION: u16 = 1;
/// SEAM-21 §3.3 `scope_kind` of a tenant (the one code table, [`super::scope_kind`]).
pub const LIMITS_SCOPE_TENANT: u8 = super::scope_kind::SCOPE_KIND_TENANT;
/// SEAM-21 §3.3 `scope_kind` of a namespace (the one code table, [`super::scope_kind`]).
pub const LIMITS_SCOPE_NAMESPACE: u8 = super::scope_kind::SCOPE_KIND_NAMESPACE;

/// LimitsConfig body, administrative family `0x09`, keyed `(scope_kind, scope_id)`.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct LimitsConfigDocument {
    /// [`LIMITS_SCOPE_TENANT`] or [`LIMITS_SCOPE_NAMESPACE`]; equal to the key's.
    #[prost(uint32, tag = "1")]
    pub scope_kind: u32,
    /// TenantId or NamespaceId, 16 B; equal to the key's `scope_id`.
    #[prost(bytes = "vec", tag = "2")]
    pub scope_id: Vec<u8>,
    /// SEAM-02 `LimitsGeneration` of this configured document (SEAM-21 §3.8.3 `configured_generation`), >= 1,
    /// advanced by one on every write; the ETag is `"lim-<generation>"`. The enforced generation is the
    /// envelope's or grant's own, never this one.
    #[prost(uint64, tag = "3")]
    pub configured_generation: u64,
    /// The configured dimensions, strictly ascending by `dimension`, at most 64; empty once every dimension is back at
    /// its default (the document stays, so the generation never goes back).
    #[prost(message, repeated, tag = "4")]
    pub entries: Vec<BucketLimitEntry>,
    /// The CommitId of the transaction that wrote this generation, 16 B, non-zero: the write's reconcile identity (a
    /// self-marked administrative commit writes no marker, so an undetermined commit is settled by reading this).
    #[prost(bytes = "vec", tag = "5")]
    pub commit_id: Vec<u8>,
}

impl Body for LimitsConfigDocument {
    const SCHEMA_ID: u16 = LIMITS_CONFIG_SCHEMA_ID;
    fn check(&self) -> Result<(), MdCodecError> {
        if self.scope_kind != u32::from(LIMITS_SCOPE_TENANT)
            && self.scope_kind != u32::from(LIMITS_SCOPE_NAMESPACE)
        {
            return Err(bad("limits scope_kind is not a tenant or a namespace"));
        }
        id(
            &self.scope_id,
            "limits scope_id is not a 16-byte non-zero id",
        )?;
        if self.configured_generation == 0 {
            return Err(bad("configured_generation is 0"));
        }
        id(
            &self.commit_id,
            "limits commit_id is not a 16-byte non-zero id",
        )?;
        check_entries(&self.entries)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::super::publication::{decode_body, encode_body};
    use super::*;

    fn doc() -> LimitsConfigDocument {
        LimitsConfigDocument {
            scope_kind: u32::from(LIMITS_SCOPE_NAMESPACE),
            scope_id: vec![0x21; 16],
            configured_generation: 2,
            entries: vec![BucketLimitEntry {
                dimension: 0x0004,
                ceiling: [vec![3], 1_099_511_627_776u64.to_be_bytes().to_vec()].concat(),
                guaranteed: 0,
                burst: vec![1],
            }],
            commit_id: vec![0x5C; 16],
        }
    }

    /// PRESERVE: a tenant and a namespace document round trip; an empty entry list is valid.
    #[test]
    fn a_document_round_trips_at_either_scope() {
        for kind in [LIMITS_SCOPE_TENANT, LIMITS_SCOPE_NAMESPACE] {
            let d = LimitsConfigDocument {
                scope_kind: u32::from(kind),
                ..doc()
            };
            assert_eq!(
                decode_body::<LimitsConfigDocument>(&encode_body(&d).unwrap()).unwrap(),
                d
            );
        }
        let mut empty = doc();
        empty.entries.clear();
        assert!(empty.check().is_ok());
    }

    /// DENY: another scope kind (system 0x01, bucket 0x04, 0), a zero or short scope id, generation 0, and a broken
    /// entry (the bucket document's rules, shared).
    #[test]
    fn every_broken_rule_is_refused() {
        type Breaker = fn(&mut LimitsConfigDocument);
        let cases: [(&str, Breaker); 10] = [
            ("no commit id", |d| d.commit_id.clear()),
            ("zero commit id", |d| d.commit_id = vec![0; 16]),
            ("scope kind 0", |d| d.scope_kind = 0),
            ("system scope", |d| d.scope_kind = 0x01),
            ("bucket scope", |d| d.scope_kind = 0x04),
            ("zero scope id", |d| d.scope_id = vec![0; 16]),
            ("short scope id", |d| d.scope_id = vec![1; 15]),
            ("generation 0", |d| d.configured_generation = 0),
            ("tag-0 ceiling", |d| d.entries[0].ceiling = vec![0]),
            ("zero dimension", |d| d.entries[0].dimension = 0),
        ];
        for (what, f) in cases {
            let mut d = doc();
            f(&mut d);
            assert!(d.check().is_err(), "{what}");
            assert!(encode_body(&d).is_err(), "{what}: a writer never stores it");
        }
    }
}
