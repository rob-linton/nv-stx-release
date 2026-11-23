//! SEAM-21 slice 1: the bucket-limits read and write (owner-only bucket-admin ops 63/64 on the kernel `BucketAdmin`
//! path, the XO's ruling D2): what a `Bucket` target's `PUT_LIMITS` carries in nv-stx-admission's terms, and the
//! `Completed` storage answers.
//!
//! Storage is the authority on the change: it parses the JSON body itself (the lb's early parse is advisory only) and
//! CP-019 checks it against the dimension registry before anything is read. Every product caller passes
//! [`DimensionRegistry::production_bucket`]: `logical_total_bytes` (the W1 reservation in `route_put`, slice 2) and,
//! since S3.4 T5, `plugin_jobs` (a bound bucket's PUT slot, `put_admit`), so a write naming any other dimension is
//! `ADM_DIMENSION_UNSUPPORTED` (501, SEAM-21 INV-ADM-17). The
//! view is rendered here, from the stored terms and the same
//! registry, so the `enforced` flags it shows are the ones this binary applies.

use std::collections::BTreeMap;

use nv_stx_admission::bucket::{LimitsPatch, bucket_view};
use nv_stx_admission::{DimensionCode, DimensionRegistry, LimitTerms};
use nv_stx_errors::{NvStxError, adm, err};
use nv_stx_rpc::proto::exec as px;
use nv_stx_types::id::{BucketId, CommitId};

/// The registry every product call site passes: `logical_total_bytes` (slice 2) and `plugin_jobs` (S3.4 T5).
pub(crate) const PRODUCTION: DimensionRegistry = DimensionRegistry::production_bucket();

/// `PUT_LIMITS`'s change (`validate_target` admitted 1..=4,096 bytes).
///
/// # Errors
/// `ADM_LIMIT_ENCODING_INVALID` for anything that is not the SEAM-21 JSON change (an unknown key or dimension name, a
/// bad tri-state, an empty or duplicated change), with nothing read.
pub(crate) fn patch_of(t: &px::BucketTarget) -> Result<LimitsPatch, NvStxError> {
    LimitsPatch::from_json(&t.document).map_err(|e| {
        // the fault's kind only; never the request bytes
        tracing::debug!(fault = ?e, "exec: bucket limits change refused");
        NvStxError::builder(adm::ADM_LIMIT_ENCODING_INVALID).build()
    })
}

fn completed(done: px::BucketDone) -> px::Completed {
    px::Completed {
        outcome: Some(px::Outcome {
            kind: Some(px::outcome::Kind::Bucket(done)),
        }),
        audit: Some(px::AuditEvidence {
            required: false,
            persisted: Vec::new(),
        }),
    }
}

/// The `Completed` of a GetBucketLimits: the view (no commit: a read commits nothing) and the document's generation.
///
/// # Errors
/// `ERR_INTERNAL` if the view cannot be rendered (never, for these types).
pub(crate) fn view_completed(
    bucket: BucketId,
    registry: &DimensionRegistry,
    generation: u64,
    configured: &BTreeMap<DimensionCode, LimitTerms>,
) -> Result<px::Completed, NvStxError> {
    let document = bucket_view(registry, generation, configured)
        .map_err(|_| NvStxError::builder(err::ERR_INTERNAL).build())?;
    Ok(completed(px::BucketDone {
        object_lock: Vec::new(),
        bucket: bucket.as_bytes().to_vec(),
        commit_id: Vec::new(),
        grant_id: Vec::new(),
        document,
        limits_generation: generation,
    }))
}

/// The `Completed` of a committed PutBucketLimits: the bucket, storage's commit and the new generation.
pub(crate) fn written_completed(
    bucket: BucketId,
    commit_id: CommitId,
    generation: u64,
) -> px::Completed {
    completed(px::BucketDone {
        object_lock: Vec::new(),
        bucket: bucket.as_bytes().to_vec(),
        commit_id: commit_id.as_bytes().to_vec(),
        grant_id: Vec::new(),
        document: Vec::new(),
        limits_generation: generation,
    })
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
    use super::*;
    use nv_stx_admission::LimitValue;

    fn target(doc: &[u8]) -> px::BucketTarget {
        px::BucketTarget {
            object_lock_enabled: false,
            grant_delete: false,
            op: px::BUCKET_OP_PUT_LIMITS,
            name: Vec::new(),
            bucket: vec![0x66; 16],
            document: doc.to_vec(),
            release_digest: Vec::new(),
            grant_id: Vec::new(),
            expected_generation: 0,
            grant_source_bucket: Vec::new(),
            grant_grantee: Vec::new(),
        }
    }

    fn bucket_done(c: &px::Completed) -> &px::BucketDone {
        let Some(px::outcome::Kind::Bucket(d)) = c.outcome.as_ref().and_then(|o| o.kind.as_ref())
        else {
            panic!("a Bucket outcome");
        };
        d
    }

    /// PRESERVE: a well-formed change parses to its typed form. DENY, each `ADM_LIMIT_ENCODING_INVALID`: an unknown
    /// key, an unknown dimension name, a tag-0 style tri-state, an empty change, a dimension twice, not JSON.
    #[test]
    fn the_change_parses_or_is_an_encoding_refusal() {
        let ok = br#"{"set":[{"dimension":"request_rate","ceiling":{"mode":"max","value":"100"},"guaranteed":"0","burst":{"mode":"none"}}]}"#;
        let p = patch_of(&target(ok)).expect("a change");
        assert_eq!(p.set.len(), 1);
        assert_eq!(p.set[0].0, DimensionCode::REQUEST_RATE);
        assert_eq!(p.set[0].1.ceiling, LimitValue::Max(100));
        for bad in [
            &br#"{"set":[],"unset":["request_rate"],"extra":1}"#[..],
            br#"{"unset":["no_such_dimension"]}"#,
            br#"{"set":[{"dimension":"request_rate","ceiling":{"mode":"none"},"guaranteed":"0","burst":{"mode":"none"}}]}"#,
            br#"{}"#,
            br#"{"unset":["request_rate","request_rate"]}"#,
            b"not json",
        ] {
            assert_eq!(
                patch_of(&target(bad)).unwrap_err().code(),
                adm::ADM_LIMIT_ENCODING_INVALID,
                "{}",
                String::from_utf8_lossy(bad)
            );
        }
    }

    /// The view answer carries the document and no commit, the write's its commit, and both pass the lb's structural
    /// check; the production registry shows `logical_total_bytes` and `plugin_jobs` enforced and nothing else (S3.4 T5;
    /// slice 2 showed `logical_total_bytes` only, slice 1 nothing).
    #[test]
    fn the_answers_pass_the_lb_check() {
        let b = BucketId::from_bytes([0x66; 16]).unwrap();
        let view = view_completed(b, &PRODUCTION, 0, &BTreeMap::new()).unwrap();
        let d = bucket_done(&view);
        assert!(d.commit_id.is_empty() && !d.document.is_empty());
        assert_eq!(d.limits_generation, 0);
        let json: serde_json::Value = serde_json::from_slice(&d.document).unwrap();
        assert_eq!(json["etag"], "\"lim-0\"");
        let dims = json["dimensions"].as_array().unwrap();
        assert!(dims.iter().all(|e| {
            e["enforced"]
                == serde_json::Value::Bool(
                    e["dimension"] == "logical_total_bytes" || e["dimension"] == "plugin_jobs",
                )
        }));
        assert!(dims.iter().any(|e| e["enforced"] == true));
        let written = written_completed(b, CommitId::from_bytes([0x77; 16]).unwrap(), 4);
        assert_eq!(bucket_done(&written).limits_generation, 4);
        for c in [&view, &written] {
            assert!(
                nv_stx_rpc::exec::validate_completed(c, nv_stx_rpc::exec::TargetKind::Bucket, &[])
                    .is_ok()
            );
        }
    }
}
