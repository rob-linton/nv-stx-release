//! SEAM-03 §3.6 / SEAM-16 §3.17 (S3.5 slice 2, WP-D2-05): the DerivedArtifact `0x17` body v1 (`schema_id` 0x0335, a
//! pilot allocation in MD's `0x03xx` range), the hand-written prost mirror of
//! `schemas/records/md/derived-artifact.v1.proto`: the lineage record of one derived output, the M1 subset of SEAM-16's
//! `LineageRecord`.
//!
//! The row is keyed `(bucket_id, key, generation, artifact_id)`: the output version's own object and generation, and
//! the `DerivedArtifactId` its ObjectVersion field 24 `lineage_ref` names. It is written in the output's publication
//! transaction and removed in every transaction that removes that version, so a version with `lineage_ref` has its row
//! and a row has its version.
//!
//! Decoding and encoding use [`super::publication::decode_body`] / [`super::publication::encode_body`]: wire decode,
//! the canonical re-encode check (R4), then [`Body::check`]; every refusal is `MD_VALUE_MALFORMED`. The rules:
//! - `artifact_id` is a non-zero 16-byte id, the key's own `artifact_id` (R9's rule, checked by the store through
//!   `Record::owns_key`).
//! - `sources` are 1..=[`MAX_SOURCES`], each a non-zero bucket, a SEAM-02 `ObjectKey` (1..=1,024 bytes of UTF-8) and a
//!   non-zero generation, strictly ascending by `(bucket_id, key, generation)` bytes (sorted and unique), with at most
//!   [`MAX_SOURCE_KEY_BYTES`] of keys in all. A source names no namespace: its bucket is one of the row's own namespace,
//!   whose tenant and namespace are the value header's (INV-MD-05), so a lineage row can never reference another
//!   namespace (SEAM-16 INV-EXT-28).
//! - `binding_id` is a non-zero id and `binding_generation` ≥ 1.
//! - `release_digest` is 32 non-zero bytes; `config_digest` is 32 bytes.
//! - `hop_count` is 1..=255 (a `u8` in SEAM-16; a first-hop output is 1; slice 4 bounds it further, INV-EXT-35).
//! - `policy` is [`DependencyPolicy::Dependent`]; `IndependentlyReleased` (2) is refused until the audited release
//!   exists (SEAM-16 §3.17 [ARCH] MKT §8 L269), and any other code is refused.
//!
//! The largest row ([`MAX_SOURCES`] sources whose keys fill [`MAX_SOURCE_KEY_BYTES`]) fits one value under
//! `value::MAX_VALUE_LEN` (the max-row test).

use super::publication::{Body, bad, id};
use crate::error::MdCodecError;

/// `schema_id` of the DerivedArtifact body (pilot allocation, S3.5 slice 2; 0x0335, moved off 0x032F, which #2275's
/// ClusterSession holds: SEAM-03 co-owner ruling, 13 November 2026).
pub const DERIVED_ARTIFACT_SCHEMA_ID: u16 = 0x0335;
/// `schema_version` of the DerivedArtifact body.
pub const DERIVED_ARTIFACT_SCHEMA_VERSION: u16 = 1;
/// SEAM-16 §3.17: a lineage record names at most 64 sources.
pub const MAX_SOURCES: usize = 64;
/// (S3.5 slice 3b-ii, the M1 bound) The most distinct source buckets one derived output may name: nv-stx-storage's
/// lineage writer refuses an output over it, and nv-stx-lb's lineage guard refuses (403, fail closed) a read of a
/// version whose plan carries more, before any source is read. One constant for both sides. Not a codec rule: a row
/// over it still decodes.
pub const MAX_LINEAGE_SOURCE_BUCKETS: usize = 8;
/// The most source-key bytes one row carries in all (60 KiB), so the largest row stays one bounded value.
pub const MAX_SOURCE_KEY_BYTES: usize = 60 * 1024;
/// SEAM-02 §3.3: an object key is 1..=1,024 bytes.
pub const MAX_KEY_LEN: usize = 1024;

/// SEAM-16 §3.17 `DependencyPolicy`, as `derived-artifact.v1.proto` codes it (append-only; an unknown code never
/// decodes).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum DependencyPolicy {
    /// Source rights and output rights on every use (the default, and the only policy M1 stores).
    Dependent = 1,
    /// A separate audited release by the source authority and the destination owner: refused until that release
    /// exists.
    IndependentlyReleased = 2,
}

impl DependencyPolicy {
    /// The wire code.
    #[must_use]
    pub fn code(self) -> u32 {
        u32::from(self as u8)
    }
}

/// One source of a derived output: an exact version of an object in the row's own namespace.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct SourceDependency {
    /// BucketId, 16 B, a bucket of the row's own namespace.
    #[prost(bytes = "vec", tag = "1")]
    pub bucket_id: Vec<u8>,
    /// The exact object key (SEAM-02 `ObjectKey`), 1..=1,024 bytes.
    #[prost(bytes = "vec", tag = "2")]
    pub key: Vec<u8>,
    /// InternalGenerationId, 16 B.
    #[prost(bytes = "vec", tag = "3")]
    pub generation: Vec<u8>,
}

impl SourceDependency {
    fn order(&self) -> (&[u8], &[u8], &[u8]) {
        (&self.bucket_id, &self.key, &self.generation)
    }
}

/// DerivedArtifact body, family `0x17`, keyed `(bucket_id, key, generation, artifact_id)`.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct DerivedArtifact {
    /// DerivedArtifactId (SEAM-02 0x0047), 16 B; equal to the key's `artifact_id` and the version's `lineage_ref`.
    #[prost(bytes = "vec", tag = "1")]
    pub artifact_id: Vec<u8>,
    /// 1..=[`MAX_SOURCES`], strictly ascending.
    #[prost(message, repeated, tag = "2")]
    pub sources: Vec<SourceDependency>,
    /// BindingId (SEAM-02 0x0043), 16 B.
    #[prost(bytes = "vec", tag = "3")]
    pub binding_id: Vec<u8>,
    /// ≥ 1.
    #[prost(uint64, tag = "4")]
    pub binding_generation: u64,
    /// The extension release (SEAM-02 `ArtifactDigest`), 32 B.
    #[prost(bytes = "vec", tag = "5")]
    pub release_digest: Vec<u8>,
    /// SHA-256 of the binding's configuration the output was made under, 32 B.
    #[prost(bytes = "vec", tag = "6")]
    pub config_digest: Vec<u8>,
    /// 1..=255.
    #[prost(uint32, tag = "7")]
    pub hop_count: u32,
    /// A [`DependencyPolicy`] code; only `Dependent` in M1.
    #[prost(uint32, tag = "8")]
    pub policy: u32,
}

impl DerivedArtifact {
    /// The row's `DerivedArtifactId` (`None` for a body that never passed [`Body::check`]).
    #[must_use]
    pub fn artifact(&self) -> Option<nv_stx_types::id::DerivedArtifactId> {
        <[u8; 16]>::try_from(self.artifact_id.as_slice())
            .ok()
            .and_then(|b| nv_stx_types::id::DerivedArtifactId::from_bytes(b).ok())
    }
}

impl Body for DerivedArtifact {
    const SCHEMA_ID: u16 = DERIVED_ARTIFACT_SCHEMA_ID;
    fn check(&self) -> Result<(), MdCodecError> {
        id(
            &self.artifact_id,
            "artifact_id is not a 16-byte non-zero id",
        )?;
        if self.sources.is_empty() || self.sources.len() > MAX_SOURCES {
            return Err(bad("lineage sources are not 1..=64"));
        }
        let mut key_bytes = 0usize;
        let mut last: Option<(&[u8], &[u8], &[u8])> = None;
        for s in &self.sources {
            id(
                &s.bucket_id,
                "source bucket_id is not a 16-byte non-zero id",
            )?;
            id(
                &s.generation,
                "source generation is not a 16-byte non-zero id",
            )?;
            if s.key.is_empty()
                || s.key.len() > MAX_KEY_LEN
                || core::str::from_utf8(&s.key).is_err()
            {
                return Err(bad("source key is not an ObjectKey"));
            }
            key_bytes = key_bytes.saturating_add(s.key.len());
            // SEAM-16 INV-EXT-35: (slice 2 half) sorted and unique, so one source is never counted twice
            if last.is_some_and(|l| l >= s.order()) {
                return Err(bad("lineage sources are not strictly ascending"));
            }
            last = Some(s.order());
        }
        if key_bytes > MAX_SOURCE_KEY_BYTES {
            return Err(bad("lineage source keys above 60 KiB in all"));
        }
        id(&self.binding_id, "binding_id is not a 16-byte non-zero id")?;
        if self.binding_generation == 0 {
            return Err(bad("binding_generation is 0"));
        }
        if self.release_digest.len() != 32 || self.release_digest.iter().all(|b| *b == 0) {
            return Err(bad("release_digest is not 32 non-zero bytes"));
        }
        if self.config_digest.len() != 32 {
            return Err(bad("config_digest is not 32 bytes"));
        }
        if !(1..=255).contains(&self.hop_count) {
            return Err(bad("hop_count outside 1..=255"));
        }
        // SEAM-16 INV-EXT-27: (§3.17) an independently released output needs the audited release, which does not
        // exist yet
        if self.policy != DependencyPolicy::Dependent.code() {
            return Err(bad("policy is not Dependent"));
        }
        Ok(())
    }
}
