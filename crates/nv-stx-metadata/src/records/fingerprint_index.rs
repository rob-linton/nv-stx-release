//! SEAM-03 §3.4.4 / §3.15 (S4.9 slice 1): the FingerprintIndex `0x21` body v1 (`schema_id` 0x0354, a pilot allocation in
//! MD's `0x03xx` range), mirroring `schemas/records/md/fingerprint-index.v1.proto`.
//!
//! The key is `0x21 ‖ security_domain ‖ digest ‖ encoding_version` (the keyed CP-009 fingerprint, SEAM-15 §3.4
//! `fingerprint`; `encoding_version` the fingerprint algorithm's version). The value names up to
//! [`MAX_FINGERPRINT_CANDIDATES`] records that once stored content with that fingerprint, each with the fingerprint key
//! version it was computed under. The index is a HINT for writers and readers alike (SEAM-03 co-owner nv-stx2's ruling,
//! 22 November 2026): a writer re-verifies every candidate under its RecordDirectory `0x22` entry lock (fingerprint,
//! `Protected`, key version current) and its stored bytes before a reuse pin, so a stale or lost entry costs a missed
//! dedup only, never a wrong reuse. It is written after the publishing transaction commits (append-if-absent, its own
//! transaction), so it never names an unpublished record.

use super::publication::{Body, bad};
use crate::error::MdCodecError;

/// `schema_id` of FingerprintIndexEntry v1 (pilot allocation, nv-stx5 as SEAM-03 co-owner, 22 November 2026; 0x0351 is
/// taken on an open branch, 0x0352/0x0353 on main).
pub const FINGERPRINT_INDEX_SCHEMA_ID: u16 = 0x0354;
/// `schema_version` of FingerprintIndexEntry.
pub const FINGERPRINT_INDEX_SCHEMA_VERSION: u16 = 1;
/// The most candidates one entry names (SEAM-03 L850: up to 8).
pub const MAX_FINGERPRINT_CANDIDATES: usize = 8;

/// One record a fingerprint names.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct FingerprintCandidate {
    /// The record's 16-byte ID (never all zero).
    #[prost(bytes = "vec", tag = "1")]
    pub record_id: Vec<u8>,
    /// The SEAM-15 fingerprint key version the fingerprint was computed under (never 0). A writer whose current lease
    /// names another version never matches it (nv-stx7's SEAM-15 ruling (b)).
    #[prost(uint64, tag = "2")]
    pub key_version: u64,
}

/// FingerprintIndex `0x21` v1: the candidates of one keyed fingerprint, oldest first.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct FingerprintIndexEntry {
    /// 1..=[`MAX_FINGERPRINT_CANDIDATES`] candidates, distinct record IDs.
    #[prost(message, repeated, tag = "1")]
    pub candidates: Vec<FingerprintCandidate>,
}

impl Body for FingerprintIndexEntry {
    const SCHEMA_ID: u16 = FINGERPRINT_INDEX_SCHEMA_ID;
    fn check(&self) -> Result<(), MdCodecError> {
        // SEAM-03 INV-MD-38: a bounded value, refused rather than truncated
        if self.candidates.is_empty() {
            return Err(bad("fingerprint index entry has no candidate"));
        }
        if self.candidates.len() > MAX_FINGERPRINT_CANDIDATES {
            return Err(bad("fingerprint index entry has more than 8 candidates"));
        }
        for (i, c) in self.candidates.iter().enumerate() {
            if c.record_id.len() != 16 || c.record_id.iter().all(|b| *b == 0) {
                return Err(bad(
                    "fingerprint candidate record_id is not a 16-byte non-zero id",
                ));
            }
            if c.key_version == 0 {
                return Err(bad("fingerprint candidate key_version is 0"));
            }
            if self
                .candidates
                .iter()
                .take(i)
                .any(|p| p.record_id == c.record_id)
            {
                return Err(bad("fingerprint candidate record_id is repeated"));
            }
        }
        Ok(())
    }
}

impl FingerprintIndexEntry {
    /// The entry after appending `candidate` to `current` (append-if-absent): `None` when nothing is to be written,
    /// because `current` already names the record or is full (a full entry loses the dedup, never a candidate).
    #[must_use]
    pub fn appended(current: Option<&Self>, candidate: FingerprintCandidate) -> Option<Self> {
        let mut out = current.cloned().unwrap_or_default();
        if out
            .candidates
            .iter()
            .any(|c| c.record_id == candidate.record_id)
            || out.candidates.len() >= MAX_FINGERPRINT_CANDIDATES
        {
            return None;
        }
        out.candidates.push(candidate);
        Some(out)
    }
}
