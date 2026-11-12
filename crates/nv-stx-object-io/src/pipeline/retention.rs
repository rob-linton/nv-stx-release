//! S4.6 Object Lock retention: PutObjectRetention and GetObjectRetention, the storage half.
//!
//! A version's retention is the version-lifecycle provider's lock state, beside its legal hold in the version's
//! ObjectVersion field 64 (SEAM-03 R5 lazy attachment; [`super::legal_hold`]'s module doc holds the four conditions,
//! which apply unchanged). The request, the bound-version checks and the transaction shape are legal hold's; what
//! differs is the decision. Core decides every change by SEAM-06 §3.14.2 (nv-stx-locks
//! `retention::evaluate_retention_change`), inside the transaction, against the retention read for update:
//! - a pure extension (date and mode kept or raised) needs only `s3:PutObjectRetention`, even without qualified time;
//! - every other change needs qualified time (`LK_TIME_UNQUALIFIED`, 503, while this node has none);
//! - active COMPLIANCE is never shortened, removed or weakened (`LK_COMPLIANCE_IMMUTABLE`);
//! - active GOVERNANCE weakens only with both the bypass permission and the header (`LK_BYPASS_NOT_PERMITTED` for
//!   one, `LK_RETENTION_ACTIVE` for neither);
//! - a new date must be after `qualified.upper` (`LK_RETAIN_UNTIL_NOT_FUTURE`).
//!
//! The provider then admits the bucket (setting one only: `LK_OBJECT_LOCK_NOT_ENABLED`) and encodes the result. A
//! version carrying a retention is never removed (the provider's `destructive_gate` has no time; expiry comes with
//! qualified time). The `object.retention-changed` outbox event (SEAM-06 §3.18) is left out until a consumer exists,
//! as legal hold's is.

use nv_stx_errors::{ErrorCode, NvStxError, auz, io, lk, md};
use nv_stx_locks::retention::{RetentionAuthz, RetentionRefusal, evaluate_retention_change};
use nv_stx_locks::time::{QualifiedNow, TimeUnavailable};
use nv_stx_metadata::authority::{
    CommitOutcome, GuardedTxn, MarkerPut, MetadataAuthority, ObjectVersionKey, TxnOptions,
};
use nv_stx_metadata::records::publication::{MarkerOutcome, ObjectVersion, PublicationMarker};

use super::legal_hold::{LegalHoldOutcome, LegalHoldRequest, bound_version, scope_of};
use super::publication::PUBLISH_CONFLICT_RETRIES;
use super::versioning::{Retention, admit_retention, retention_of, with_retention};

const ORIGIN: &str = "nv-stx-object-io/pipeline.retention";

/// One PutObjectRetention or GetObjectRetention: legal hold's request (the version a kind 14 `LEGAL_HOLD` write token
/// or an `ObjectRead` token binds).
pub type RetentionRequest<'a> = LegalHoldRequest<'a>;

/// A committed retention write.
pub type RetentionOutcome = LegalHoldOutcome;

fn refuse(code: ErrorCode) -> NvStxError {
    NvStxError::builder(code).origin(ORIGIN).build()
}

/// The registered code of a SEAM-06 §3.14.2 refusal.
#[must_use]
pub fn refusal_code(r: RetentionRefusal) -> ErrorCode {
    match r {
        RetentionRefusal::NotAuthorized => auz::AUZ_DENIED,
        RetentionRefusal::TimeUnqualified => lk::LK_TIME_UNQUALIFIED,
        RetentionRefusal::DateNotInFuture => lk::LK_RETAIN_UNTIL_NOT_FUTURE,
        RetentionRefusal::ComplianceImmutable => lk::LK_COMPLIANCE_IMMUTABLE,
        RetentionRefusal::BypassNotPermitted => lk::LK_BYPASS_NOT_PERMITTED,
        RetentionRefusal::RetentionActive => lk::LK_RETENTION_ACTIVE,
    }
}

/// Sets the retention of the version `req.generation` to `retention` (`None` removes it), decided by SEAM-06 §3.14.2
/// with `authz` and `now` (module doc). `now` is `Ok` only with qualified time and a fresh, inactive
/// `RetentionExpiryBlock` view; a product node without trusted time passes `Err`.
///
/// # Errors
/// - The §3.14.2 refusals ([`refusal_code`]), with nothing written.
/// - Legal hold's: `ERR_CONCEALED_NOT_FOUND`, `ERR_FEATURE_NOT_INSTALLED`, `ERR_PROVIDER_UNAVAILABLE`,
///   `LK_OBJECT_LOCK_NOT_ENABLED`, `IO_NOT_FOUND`, `IO_PUBLISH_CONFLICT`, and any other store error unchanged.
pub async fn put_retention<Md: MetadataAuthority>(
    md: &Md,
    req: &RetentionRequest<'_>,
    retention: Option<Retention>,
    authz: &RetentionAuthz,
    now: Result<&QualifiedNow, TimeUnavailable>,
) -> Result<RetentionOutcome, NvStxError> {
    let scope = scope_of(req)?;
    let version_key = ObjectVersionKey {
        bucket: req.bucket,
        key: req.key.clone(),
        generation: req.generation,
    };
    let marker = MarkerPut::object_of(
        req.bucket,
        req.key.clone(),
        req.commit_id,
        PublicationMarker {
            commit_id: Vec::new(),
            outcome: MarkerOutcome::Committed as i32,
            bucket_id: Vec::new(),
            key: Vec::new(),
            generation: req.generation.as_bytes().to_vec(),
            expires_after_ns: 0,
        },
    );
    let mut retries = 0u32;
    loop {
        let mut txn = md
            .begin(&scope, TxnOptions::publication(req.ctx.deadline()))
            .await?;
        let attempt = async {
            let (bucket_field64, version) = bound_version(&mut txn, req, true).await?;
            let field64 = &version.record.provider_attachment;
            // the bucket's admission first: a bucket without Object Lock is a permanent refusal, never a time one
            if retention.is_some() {
                admit_retention(req.versioning, &bucket_field64)?;
            }
            let current = retention_of(req.versioning, field64)?;
            // SEAM-06 INV-LK-23: core decides (with INV-LK-24), against the retention read for update, before the provider encodes
            let next = evaluate_retention_change(current.as_ref(), retention.as_ref(), authz, now)
                .map_err(|r| refuse(refusal_code(r)))?;
            let written = with_retention(req.versioning, &bucket_field64, field64, next)?;
            // R5 condition 2: only field 64 changes, at the revision read
            if written != *field64 {
                let row = ObjectVersion {
                    provider_attachment: written,
                    ..version.record.clone()
                };
                txn.put_if_revision::<ObjectVersion>(&version_key, &row, Some(version.revision))?;
            }
            Ok::<(), NvStxError>(())
        }
        .await;
        match attempt {
            Ok(()) => match txn.commit(Some(marker.clone())).await {
                Ok(CommitOutcome::Committed { commit_ts }) => {
                    return Ok(RetentionOutcome {
                        generation: req.generation,
                        commit_ts,
                    });
                }
                Err(e) if e.code() == md::MD_CONFLICT => {}
                Err(e) => return Err(e),
            },
            Err(e) => {
                let _ = txn.rollback().await;
                if e.code() != md::MD_CONFLICT {
                    return Err(e);
                }
            }
        }
        if retries >= PUBLISH_CONFLICT_RETRIES {
            tracing::warn!(
                attempts = retries + 1,
                "io.retention: the retention write still conflicting after its retries"
            );
            return Err(refuse(io::IO_PUBLISH_CONFLICT));
        }
        retries += 1;
    }
}

/// The retention of the version `req.generation` (`None`: none), read in one snapshot; nothing is written.
///
/// # Errors
/// As [`put_retention`]'s legal-hold refusals, except `LK_OBJECT_LOCK_NOT_ENABLED`.
pub async fn get_retention<Md: MetadataAuthority>(
    md: &Md,
    req: &RetentionRequest<'_>,
) -> Result<Option<Retention>, NvStxError> {
    let scope = scope_of(req)?;
    let mut txn = md
        .begin(&scope, TxnOptions::publication(req.ctx.deadline()))
        .await?;
    let read = async {
        let (_, version) = bound_version(&mut txn, req, false).await?;
        retention_of(req.versioning, &version.record.provider_attachment)
    }
    .await;
    let _ = txn.rollback().await;
    read
}

// the tests are delete_tests.rs's "retention" section (they share its version fixtures)
