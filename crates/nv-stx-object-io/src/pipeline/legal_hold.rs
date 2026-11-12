//! S4.6 Object Lock slice 1: PutObjectLegalHold and GetObjectLegalHold, the storage half.
//!
//! A version's legal hold is the version-lifecycle provider's lock state, kept in the version's ObjectVersion field 64
//! as one SEAM-02 `ProviderAttachment` (D37; SEAM-03 R5 lazy attachment, approved by nv-stx5 and nv-stx with four
//! conditions). Core never reads the provider's bytes ([`super::versioning`]):
//! 1. a version with no field 64 has no lock state (hold OFF); nothing is written at publication;
//! 2. a hold write rewrites only field 64 of the version row, by CAS on its revision; every other field stays
//!    byte-identical (the row is the stored one with field 64 replaced);
//! 3. every destructive path reads the version row in its own transaction and asks the provider's `destructive_gate`
//!    ([`super::versioning::removal_gate`]: DELETE ?versionId, a key DELETE, a null marker or Suspended PUT that
//!    displaces the null version, and CP-017's recheck as the backstop);
//! 4. field 64 is exactly one valid attachment or absent: OFF with no other state removes it.
//!
//! The write is one guarded CP-019 transaction. It locks the key's head, so it serializes with every publication and
//! DELETE of the key (each writes the head), then the version row. The version is the one the kind 14 `LEGAL_HOLD`
//! token binds: at `Current` it must still be the head's current version (another one is `IO_PUBLISH_CONFLICT`, and
//! the lb resolves again); a named version (`Id(t)` or `Null`) must still be live under the key. A delete marker has
//! no lock state (`IO_NOT_FOUND`). The commit carries a `PublicationMarker` under the write's own `CommitId`. The read
//! takes the same checks in one snapshot and changes nothing. The `object.legal-hold-changed` outbox event (SEAM-06
//! §3.18) is left out until a consumer exists, as tagging's is.

use nv_stx_errors::{NvStxError, err, io, md};
use nv_stx_metadata::authority::{
    CommitOutcome, GuardedTxn, MarkerPut, MetadataAuthority, MetadataScope, ObjectHeadKey,
    ObjectVersionKey, ScopePurpose, TxnOptions, Versioned,
};
use nv_stx_metadata::records::publication::{
    EntryKind, MarkerOutcome, ObjectHead, ObjectVersion, PublicationMarker,
};
use nv_stx_types::PublicVersionSelector;
use nv_stx_types::context::RequestContext;
use nv_stx_types::id::{BucketId, CommitId, InternalGenerationId};
use nv_stx_types::name::ObjectKey;

use super::publication::{PUBLISH_CONFLICT_RETRIES, bucket_accepts_writes, fenced_bucket};
use super::versioning::{LegalHold, VersionPolicy, legal_hold_of, with_legal_hold};

const ORIGIN: &str = "nv-stx-object-io/pipeline.legal_hold";

/// One PutObjectLegalHold or GetObjectLegalHold of the version a kind 14 `LEGAL_HOLD` (write) or `ObjectRead` (read)
/// token binds.
#[derive(Clone, Copy, Debug)]
pub struct LegalHoldRequest<'a> {
    /// The kernel-minted context (its scope, bucket and the selector the request named).
    pub ctx: &'a RequestContext,
    /// The bucket the request names; must be the context's.
    pub bucket: BucketId,
    /// The key.
    pub key: &'a ObjectKey,
    /// The generation the token binds.
    pub generation: InternalGenerationId,
    /// The write's own commit identity, storage-minted and fresh (unused by a read).
    pub commit_id: CommitId,
    /// The bound version-lifecycle provider, if any (none: `ERR_FEATURE_NOT_INSTALLED`).
    pub versioning: Option<&'a dyn VersionPolicy>,
}

/// A committed legal-hold write.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LegalHoldOutcome {
    /// The version written (the request's).
    pub generation: InternalGenerationId,
    /// The commit timestamp.
    pub commit_ts: u64,
}

fn refuse(code: nv_stx_errors::ErrorCode) -> NvStxError {
    NvStxError::builder(code).origin(ORIGIN).build()
}

/// The checks both halves share, in `txn`: the bucket (fenced, Active, its field 64), the head (for update when
/// `lock`), and the bound version, still the one the request named. Returns the bucket's field 64 (its Object Lock
/// configuration; empty: not lock-enabled, S4.6 slice 2) and the version row.
pub(super) async fn bound_version<T: GuardedTxn + Send>(
    txn: &mut T,
    req: &LegalHoldRequest<'_>,
    lock: bool,
) -> Result<(Vec<u8>, Versioned<ObjectVersion>), NvStxError> {
    let bucket = fenced_bucket(txn, req.ctx.fencing().namespace_epoch, req.bucket, req.key)
        .await?
        .ok_or_else(|| refuse(err::ERR_CONCEALED_NOT_FOUND))?;
    if lock {
        bucket_accepts_writes(Some(&bucket))?;
    }
    let head_key = ObjectHeadKey {
        bucket: req.bucket,
        key: req.key.clone(),
    };
    let head = if lock {
        txn.get_for_update::<ObjectHead>(&head_key).await?
    } else {
        txn.get::<ObjectHead>(&head_key).await?
    };
    let Some(head) = head else {
        return Err(refuse(io::IO_NOT_FOUND));
    };
    let generation = req.generation.as_bytes().as_slice();
    let named = matches!(
        req.ctx.selector(),
        Some(PublicVersionSelector::Id(_) | PublicVersionSelector::Null)
    );
    // at `Current`: only while the head's current version is the bound one (another: the lb resolves again, so a hold
    // never lands on a version it did not resolve, SEAM-05 INV-IO-52)
    if !named {
        if head.record.current.is_empty() {
            return Err(refuse(io::IO_NOT_FOUND));
        }
        if head.record.current != generation {
            return Err(refuse(io::IO_PUBLISH_CONFLICT));
        }
    }
    let version_key = ObjectVersionKey {
        bucket: req.bucket,
        key: req.key.clone(),
        generation: req.generation,
    };
    let version = if lock {
        txn.get_for_update::<ObjectVersion>(&version_key).await?
    } else {
        txn.get::<ObjectVersion>(&version_key).await?
    };
    let Some(version) = version else {
        return Err(refuse(if named {
            io::IO_NOT_FOUND
        } else {
            err::ERR_INTERNAL
        }));
    };
    // a named version must be one the client can see (a superseded null version is gone to clients), and a delete
    // marker holds no lock state
    if named && !super::delete::is_live(&version.record, &head.record.null_version) {
        return Err(refuse(io::IO_NOT_FOUND));
    }
    if version.record.kind != EntryKind::Object as i32 {
        return Err(refuse(io::IO_NOT_FOUND));
    }
    Ok((bucket.record.provider_attachment, version))
}

/// The scope, after the context's bucket check (SEAM-05 INV-IO-14, SEAM-03 INV-MD-02).
pub(super) fn scope_of(req: &LegalHoldRequest<'_>) -> Result<MetadataScope, NvStxError> {
    match req.ctx.bucket() {
        Some(b) if b.bucket == req.bucket => {}
        _ => return Err(refuse(err::ERR_CONCEALED_NOT_FOUND)),
    }
    MetadataScope::from_verified(req.ctx, ScopePurpose::ObjectIo)
}

/// Sets the legal hold of the version `req.generation` to `hold` (module doc).
///
/// # Errors
/// - `ERR_CONCEALED_NOT_FOUND`: the context names another bucket, or the bucket has no record or is not Active.
/// - `ERR_FEATURE_NOT_INSTALLED`: no provider keeping lock state is bound; `ERR_PROVIDER_UNAVAILABLE`: it cannot
///   decide now (or owns neither field 64); `LK_OBJECT_LOCK_NOT_ENABLED`: placing a hold in a bucket that is not
///   lock-enabled (no field 64, S4.6 slice 2).
/// - `IO_NOT_FOUND`: no head, no current version (at `Current`), a named version that is not live, or a marker.
/// - `IO_PUBLISH_CONFLICT`: another generation is current, or still conflicting after the retries.
/// - Any other store error, unchanged.
pub async fn put_legal_hold<Md: MetadataAuthority>(
    md: &Md,
    req: &LegalHoldRequest<'_>,
    hold: LegalHold,
) -> Result<LegalHoldOutcome, NvStxError> {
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
            let field64 = with_legal_hold(
                req.versioning,
                &bucket_field64,
                &version.record.provider_attachment,
                hold,
            )?;
            // R5 condition 2: only field 64 changes, at the revision read (the record codec checks it is one valid
            // attachment or absent, condition 4)
            if field64 != version.record.provider_attachment {
                let next = ObjectVersion {
                    provider_attachment: field64,
                    ..version.record.clone()
                };
                txn.put_if_revision::<ObjectVersion>(&version_key, &next, Some(version.revision))?;
            }
            Ok::<(), NvStxError>(())
        }
        .await;
        match attempt {
            Ok(()) => match txn.commit(Some(marker.clone())).await {
                Ok(CommitOutcome::Committed { commit_ts }) => {
                    return Ok(LegalHoldOutcome {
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
                "io.legal_hold: the legal-hold write still conflicting after its retries"
            );
            return Err(refuse(io::IO_PUBLISH_CONFLICT));
        }
        retries += 1;
    }
}

/// The legal hold of the version `req.generation`, read in one snapshot; nothing is written.
///
/// # Errors
/// As [`put_legal_hold`], except `LK_OBJECT_LOCK_NOT_ENABLED` (a read is never refused for the bucket's state).
pub async fn get_legal_hold<Md: MetadataAuthority>(
    md: &Md,
    req: &LegalHoldRequest<'_>,
) -> Result<LegalHold, NvStxError> {
    let scope = scope_of(req)?;
    let mut txn = md
        .begin(&scope, TxnOptions::publication(req.ctx.deadline()))
        .await?;
    let read = async {
        let (_, version) = bound_version(&mut txn, req, false).await?;
        legal_hold_of(req.versioning, &version.record.provider_attachment)
    }
    .await;
    let _ = txn.rollback().await;
    read
}

// the tests are delete_tests.rs's "legal hold" section (they share its version fixtures)
