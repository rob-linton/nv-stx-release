//! KMS slice 2e (ii-a1, ii-a2): a namespace's next NamespaceSecurityProfile `0xC0` version, written for a
//! `metadata.namespace_security_profile.update` dispatch that CP-023 forwarded over the supervisor channel (SEAM-17
//! §3.2.1; nv-stx5's SEAM-03 ruling of 13 November 2026), with its idempotency record and T1 audit row in the same
//! transaction (ii-a2; XO ruling of 13 November 2026, SEAM-17 §3.6 "Storage": cluster authority writes the idempotency
//! record "in the same transaction as the mutation and its audit/outbox"; nv-stx3's SEAM-18 ruling: T1).
//!
//! - **Scope.** Only a `NamespaceProfileAdmin` scope, built from a kernel-minted `NamespaceProfileGrant`, self-marked
//!   with the dispatch's CommitId and naming the dispatch's principal as its actor
//!   (`MetadataScope::for_namespace_profile`). The store's gate admits under it only this namespace's `0xC0` rows, the
//!   actor's Idempotency `0x0B` rows and outbox partition 0 (`nv_stx_metadata::scope_gate`).
//! - **One transaction.** First the actor's `0x0B` record for the key fingerprint is read: present with the same
//!   binding digest, the stored outcome is answered and nothing is written (a replay); present with another digest,
//!   `ERR_IDEMPOTENCY_KEY_REUSED` and nothing is written. Absent, the highest stored version is read (absent: version
//!   0, a namespace created before slice 2e), compared with the caller's `If-Match`, and `If-Match + 1` is inserted if
//!   absent; then the caller's `audit.required` event is emitted (§3.12, partition 0) and the `0x0B` record of the
//!   outcome is inserted if absent, naming that event's position. All of it commits together or not at all: a stale
//!   `If-Match`, a refused audit event or any write error leaves nothing (no version, no audit row, no record). Two
//!   writers that both read version `v` both try to insert `v + 1`: one commits, the other conflicts (`MD_CONFLICT`).
//!   A version is never overwritten or deleted (§3.6 L688).
//! - **Fail closed.** The new body passes the record's own checks (`Body::check`, and the encryption default's
//!   decode) before anything is written; a stored row that does not decode, is stamped for another namespace or names
//!   another version or key than its own fails the read, never reads as absent.

use nv_stx_errors::{NvStxError, err, md};
use nv_stx_metadata::authority::{
    GuardedTxn, IdempotencyRecordKey, MdError, MetadataAuthority, MetadataScope,
    NamespaceSecurityProfileKey, OutboxEventDraft, OutboxPosition, ScopePurpose, TxnOptions,
};
use nv_stx_metadata::records::idempotency::{IdempotencyRecord, idem_key_of};
use nv_stx_metadata::records::namespace_security_profile::{
    EncryptionDefaultBody, NamespaceSecurityProfile,
};
use nv_stx_types::id::PrincipalId;

use crate::bucket_admin::BucketAdminTxn;

/// The route's idempotency binding as the agent filled it (SEAM-17 §3.2.1 fields 4 and 9): never the key itself.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProfileIdempotency {
    /// The dispatch's principal; equal to the scope's profile actor.
    pub actor: PrincipalId,
    /// The SEAM-20 8-byte key fingerprint.
    pub key_fingerprint: [u8; 8],
    /// The SEAM-20 binding digest a replay compares.
    pub binding_digest: [u8; 32],
    /// The committed operation, recorded with the outcome.
    pub operation: String,
    /// When the writer commits it (advisory), Unix ms, > 0.
    pub committed_unix_ms: i64,
}

/// The committed outcome: the version, and where its T1 audit row sits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProfileUpdated {
    /// The version written (or, for a replay, the one the first request wrote).
    pub version: u64,
    /// The audit row's outbox position.
    pub audit: OutboxPosition,
    /// The audit event's SEAM-18 event ID (16 bytes).
    pub audit_event_id: [u8; 16],
    /// `true`: a replay of a committed request under the same key and digest; nothing was written now.
    pub replayed: bool,
}

/// The caller's T1 audit event of one version change `(from, to)`: the `audit.required` outbox draft (partition 0)
/// carrying the encoded SEAM-18 event, and that event's 16-byte event ID. A refusal (the codec refusing the event) is
/// returned as is, and nothing commits.
pub trait ProfileAudit:
    FnOnce(u64, u64) -> Result<(OutboxEventDraft, [u8; 16]), MdError> + Send
{
}
impl<F: FnOnce(u64, u64) -> Result<(OutboxEventDraft, [u8; 16]), MdError> + Send> ProfileAudit
    for F
{
}

/// Appends `encryption` as the namespace's next profile version when the highest stored one is `if_match`, with its T1
/// audit row and `idem`'s idempotency record, or answers the stored outcome of an earlier commit under the same key and
/// digest (module docs).
///
/// # Errors
/// - `MD_SCOPE_VIOLATION`: the scope is not a self-marked `NamespaceProfileAdmin` scope whose actor is `idem.actor`,
///   before anything is read.
/// - `ERR_IDEMPOTENCY_KEY_REUSED`: the key fingerprint's record holds another binding digest; nothing is written.
/// - `ERR_REVISION_CONFLICT`: the highest stored version is not `if_match`; nothing is written.
/// - `MD_VALUE_MALFORMED`: `encryption` fails the record's checks, or a stored row fails its read; nothing is written.
/// - the audit closure's refusal; `emit`'s (`MD_KEY_MALFORMED` for a partition outside the scope's); nothing written.
/// - `MD_CONFLICT` (a concurrent append of the same version or record), `MD_AMBIGUOUS_COMMIT` with the scope's
///   CommitId, or the store's failure class.
pub async fn update_namespace_profile<A, F>(
    authority: &A,
    scope: &MetadataScope,
    if_match: u64,
    encryption: EncryptionDefaultBody,
    idem: &ProfileIdempotency,
    audit: F,
) -> Result<ProfileUpdated, MdError>
where
    A: MetadataAuthority,
    for<'t> A::Txn<'t>: BucketAdminTxn,
    F: ProfileAudit,
{
    // SEAM-03 INV-MD-02: only the grant's scope, with its own reconcile identity and the dispatch's actor, appends a
    // profile version or writes that actor's idempotency record
    if scope.purpose() != ScopePurpose::NamespaceProfileAdmin
        || scope.self_marked_commit().is_none()
        || scope.profile_actor() != Some(&idem.actor)
    {
        return Err(NvStxError::builder(md::MD_SCOPE_VIOLATION).build());
    }
    let mut txn = authority
        .begin(scope, TxnOptions::publication(scope.deadline()))
        .await?;
    match stage(&mut txn, scope, if_match, encryption, idem, audit).await {
        // the commit is self-marked (the scope's CommitId): no marker row
        Ok(u) if !u.replayed => txn.commit(None).await.map(|_| u),
        // a replay wrote nothing: the transaction is let go
        Ok(u) => {
            let _ = txn.rollback().await;
            Ok(u)
        }
        Err(e) => {
            let _ = txn.rollback().await;
            Err(e)
        }
    }
}

fn malformed(why: &'static str) -> MdError {
    MdError::from(nv_stx_metadata::error::MdCodecError::ValueMalformed(why))
}

async fn stage<T: BucketAdminTxn, F: ProfileAudit>(
    txn: &mut T,
    scope: &MetadataScope,
    if_match: u64,
    encryption: EncryptionDefaultBody,
    idem: &ProfileIdempotency,
    audit: F,
) -> Result<ProfileUpdated, MdError> {
    let key = IdempotencyRecordKey {
        actor_id: *idem.actor.as_bytes(),
        idem_key: idem_key_of(&idem.key_fingerprint),
    };
    // SEAM-20 INV-ERR-24: a key already used answers its first outcome, or refuses a changed request, before anything
    // else is read or written
    if let Some(prior) = txn.get::<IdempotencyRecord>(&key).await? {
        let r = prior.record;
        if r.binding_digest.as_slice() != idem.binding_digest {
            return Err(NvStxError::builder(err::ERR_IDEMPOTENCY_KEY_REUSED).build());
        }
        let (Some(version), Ok(audit_event_id), Ok(partition)) = (
            r.etag_revision,
            <[u8; 16]>::try_from(r.audit_event_id.as_slice()),
            u16::try_from(r.audit_partition),
        ) else {
            return Err(malformed("idempotency record names no outcome"));
        };
        return Ok(ProfileUpdated {
            version,
            audit: OutboxPosition {
                partition,
                commit_order: r.audit_commit_order,
            },
            audit_event_id,
            replayed: true,
        });
    }
    let current = txn
        .current_namespace_profile()
        .await?
        .map_or(0, |p| p.profile_version);
    if current != if_match {
        return Err(NvStxError::builder(err::ERR_REVISION_CONFLICT).build());
    }
    let next = current
        .checked_add(1)
        .ok_or_else(|| malformed("the namespace profile version is exhausted"))?;
    let row = NamespaceSecurityProfile::new(next, Some(encryption));
    // fail closed before any write: the default must decode as the record's reader will (nv-stx5 condition 7)
    row.encryption_default().map_err(MdError::from)?;
    // SEAM-03 INV-MD-12: insert-if-absent; a profile version is appended, never overwritten (§3.6 L688)
    txn.put_if_revision(
        &NamespaceSecurityProfileKey {
            profile_version: next,
        },
        &row,
        None,
    )?;
    // SEAM-18 INV-TEL-02: the change's T1 audit row commits with it or not at all (SEAM-17 §3.6 "Storage")
    let (draft, audit_event_id) = audit(current, next)?;
    let at = txn.emit(draft).await?;
    let commit = scope
        .self_marked_commit()
        .ok_or_else(|| NvStxError::builder(md::MD_SCOPE_VIOLATION).build())?;
    // SEAM-20 INV-ERR-24: the outcome's idempotency record, in the same transaction; insert-if-absent, so a concurrent
    // first request under the same key conflicts instead of overwriting
    txn.put_if_revision(
        &key,
        &IdempotencyRecord {
            actor_id: idem.actor.as_bytes().to_vec(),
            key_fingerprint: idem.key_fingerprint.to_vec(),
            binding_digest: idem.binding_digest.to_vec(),
            operation: idem.operation.clone(),
            status: 200,
            etag_revision: Some(next),
            commit_id: commit.as_bytes().to_vec(),
            audit_event_id: audit_event_id.to_vec(),
            audit_partition: u32::from(at.partition),
            audit_commit_order: at.commit_order,
            committed_unix_ms: idem.committed_unix_ms,
        },
        None,
    )?;
    Ok(ProfileUpdated {
        version: next,
        audit: at,
        audit_event_id,
        replayed: false,
    })
}
