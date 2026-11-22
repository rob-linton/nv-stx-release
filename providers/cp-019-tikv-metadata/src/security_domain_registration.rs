//! S4.10b2-1 (nv-stx's SEAM-03 ruling of 22 November 2026; nv-stx3's SEAM-17/18 ruling Q5, Q6): the metadata half of
//! one key-domain registration. Storage verified the relayed KMS registration (op `0x0201`) and filled the key authority
//! from its own KMS client; this module writes the namespace's SecurityDomainRegistration `0xC3` row under the
//! `SecurityDomainRegistrationAdmin` scope (purpose 59, built only from a kernel grant of operation
//! `SecurityDomainRegister`), in ONE transaction:
//!
//! - **the caller's Idempotency-Key already answered** (S4.10b2-1b, SEAM-20 §3.16): its `0x0B` record's first answer
//!   and audit position, nothing written ([`RegistrationOutcome::Replayed`]); the same key with another binding is
//!   `ERR_IDEMPOTENCY_KEY_REUSED`;
//! - **absent:** the row is inserted (revision 1, insert-if-absent) and the caller's ONE T1 `audit.required` event
//!   (partition 0, the KMS K1 audit index in its details) is emitted beside it, with the route's `0x0B` idempotency
//!   record (the answer and the audit position), so the record, its audit row and its replay commit together or not at
//!   all ([`RegistrationOutcome::Inserted`]);
//! - **present and the same registration** (the security domain and the suite only; nv-stx3's SEAM-17 ruling Q5 (b)):
//!   the idempotent result, nothing written, no second audit row ([`RegistrationOutcome::Identical`]);
//! - **present and different:** refused, nothing written ([`RegistrationOutcome::Conflict`]).
//!
//! [`check_registration`] (S4.10b2-1b) is the same reads with no write, under the read-only check scope (no CommitId:
//! the gate refuses any write; nv-stx's SEAM-03 ruling of 22 November 2026 (b)), asked before CP-023 posts op
//! `0x0201`: the route answers a replay, an identical record (no KMS call) or a conflict (409 `KMS_STATE_CONFLICT`, the
//! KMS never asked) from it, and only an absent record goes on to the KMS.
//!
//! There is no rewrite: a later change is a compare-and-set on `revision` with a named reason, owner-ruled when needed.

use nv_stx_errors::{NvStxError, err, md};
use nv_stx_metadata::authority::{
    GuardedTxn, IdempotencyRecordKey, MdError, MetadataAuthority, MetadataScope, OutboxEventDraft,
    OutboxPosition, ScopePurpose, SecurityDomainRegistrationKey, TxnOptions,
};
use nv_stx_metadata::records::idempotency::{IdempotencyRecord, idem_key_of};
use nv_stx_metadata::records::publication::Body;
use nv_stx_metadata::records::security_domain_registration::SecurityDomainRegistration;
use nv_stx_types::ReprTag;
use nv_stx_types::id::SecurityDomainId;

use crate::namespace_profile::ProfileIdempotency;

/// Where the registration's T1 audit row sits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RegistrationAudit {
    /// The audit row's outbox position.
    pub at: OutboxPosition,
    /// The audit event's SEAM-18 event ID.
    pub event_id: [u8; 16],
}

/// What one registration write did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RegistrationOutcome {
    /// The row was inserted at revision 1 with its audit row and idempotency record.
    Inserted(RegistrationAudit),
    /// (S4.10b2-1b) The caller's Idempotency-Key already answered: its first answer and audit row; nothing written.
    Replayed {
        /// The stored answer body (the route's JSON without its audit reference).
        answer: Vec<u8>,
        /// The first answer's audit row.
        audit: RegistrationAudit,
    },
    /// The same registration was already recorded at `revision`: nothing written.
    Identical {
        /// The stored row's revision.
        revision: u64,
    },
    /// A different registration of the same security domain is recorded at `revision`: refused, nothing written.
    Conflict {
        /// The stored row's revision.
        revision: u64,
    },
}

/// (S4.10b2-1b) What [`check_registration`] found, nothing written.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RegistrationCheck {
    /// No record of the security domain and no answer under the key: the route may ask the KMS.
    Absent,
    /// The caller's Idempotency-Key already answered (as [`RegistrationOutcome::Replayed`]).
    Replayed {
        /// The stored answer body.
        answer: Vec<u8>,
        /// The first answer's audit row.
        audit: RegistrationAudit,
    },
    /// The same registration (security domain and suite) is recorded: the stored row.
    Identical(Box<SecurityDomainRegistration>),
    /// A different registration of the same security domain is recorded at `revision`.
    Conflict {
        /// The stored row's revision.
        revision: u64,
    },
}

/// The registration's audit event, drafted by the caller once the insert is certain: the `audit.required` outbox draft
/// (partition 0) and its event ID.
pub trait RegistrationAuditDraft:
    FnOnce() -> Result<(OutboxEventDraft, [u8; 16]), MdError> + Send
{
}
impl<F: FnOnce() -> Result<(OutboxEventDraft, [u8; 16]), MdError> + Send> RegistrationAuditDraft
    for F
{
}

fn code(c: nv_stx_errors::ErrorCode) -> MdError {
    NvStxError::builder(c).build()
}

/// Only the grant's purpose-59 scope acting as `idem`'s actor: self-marked for the record (`write`), and (S4.10b2-1b)
/// the read-only check scope, with no CommitId, for the check.
// SEAM-03 INV-MD-02: (nv-stx's condition 7) purpose 59 only, never another scope; (nv-stx's SEAM-03 ruling of 22
// November 2026 (b)) the check reads under the read-only scope only, and only the record's scope writes
fn scope_checked(
    scope: &MetadataScope,
    idem: &ProfileIdempotency,
    write: bool,
) -> Result<(), MdError> {
    if scope.purpose() != ScopePurpose::SecurityDomainRegistrationAdmin
        || scope.self_marked_commit().is_some() != write
        || scope.profile_actor() != Some(&idem.actor)
    {
        return Err(code(md::MD_SCOPE_VIOLATION));
    }
    Ok(())
}

/// The scope check, then a body that is a whole revision-1 registration of `idem`'s actor.
fn checked(
    scope: &MetadataScope,
    r: &SecurityDomainRegistration,
    idem: &ProfileIdempotency,
) -> Result<(), MdError> {
    scope_checked(scope, idem, true)?;
    if r.registered_by()? != idem.actor {
        return Err(code(md::MD_SCOPE_VIOLATION));
    }
    // SEAM-03 INV-MD-38: every field required before anything is read; a new row starts at revision 1
    r.check()?;
    if r.revision != 1 {
        return Err(MdError::from(
            nv_stx_metadata::error::MdCodecError::ValueMalformed(
                "a new registration is not at revision 1",
            ),
        ));
    }
    Ok(())
}

fn idem_key(idem: &ProfileIdempotency) -> IdempotencyRecordKey {
    IdempotencyRecordKey {
        actor_id: *idem.actor.as_bytes(),
        idem_key: idem_key_of(&idem.key_fingerprint),
    }
}

/// The stored answer of `idem`'s key, if it answered: `ERR_IDEMPOTENCY_KEY_REUSED` for another binding.
async fn prior_answer<T: GuardedTxn>(
    txn: &mut T,
    idem: &ProfileIdempotency,
) -> Result<Option<(Vec<u8>, RegistrationAudit)>, MdError> {
    let Some(prior) = txn.get::<IdempotencyRecord>(&idem_key(idem)).await? else {
        return Ok(None);
    };
    let r = prior.record;
    // SEAM-20 INV-ERR-24: a key already used answers its first outcome, or refuses a changed request
    if r.binding_digest.as_slice() != idem.binding_digest {
        return Err(code(err::ERR_IDEMPOTENCY_KEY_REUSED));
    }
    let (Ok(event_id), Ok(partition)) = (
        <[u8; 16]>::try_from(r.audit_event_id.as_slice()),
        u16::try_from(r.audit_partition),
    ) else {
        return Err(code(err::ERR_INTERNAL));
    };
    Ok(Some((
        r.answer,
        RegistrationAudit {
            at: OutboxPosition {
                partition,
                commit_order: r.audit_commit_order,
            },
            event_id,
        },
    )))
}

/// (S4.10b2-1b) The registration's state before CP-023 asks the KMS (module docs): reads only, nothing written.
///
/// # Errors
/// `MD_SCOPE_VIOLATION` for any scope but the read-only purpose-59 check scope (no CommitId;
/// `MetadataScope::for_security_domain_registration_check`) acting as `idem`'s actor; `ERR_IDEMPOTENCY_KEY_REUSED`;
/// the store's.
pub async fn check_registration<A: MetadataAuthority>(
    authority: &A,
    scope: &MetadataScope,
    security_domain: SecurityDomainId,
    suite: ReprTag,
    idem: &ProfileIdempotency,
) -> Result<RegistrationCheck, MdError> {
    scope_checked(scope, idem, false)?;
    let mut txn = authority
        .begin(scope, TxnOptions::publication(scope.deadline()))
        .await?;
    let read = async {
        if let Some((answer, audit)) = prior_answer(&mut txn, idem).await? {
            return Ok(RegistrationCheck::Replayed { answer, audit });
        }
        let key = SecurityDomainRegistrationKey { security_domain };
        Ok::<_, MdError>(match txn.get::<SecurityDomainRegistration>(&key).await? {
            None => RegistrationCheck::Absent,
            // (nv-stx3's SEAM-17 ruling Q5 (b)) IDENTICAL is the security domain and the suite only
            Some(prior)
                if prior.record.suite_code == u32::from(suite.code)
                    && prior.record.suite_version == u32::from(suite.version) =>
            {
                RegistrationCheck::Identical(Box::new(prior.record))
            }
            Some(prior) => RegistrationCheck::Conflict {
                revision: prior.revision,
            },
        })
    }
    .await;
    let _ = txn.rollback().await;
    read
}

/// Records `r` (module docs): the key's replay, or insert-if-absent with its audit row and idempotency record (whose
/// stored answer is `answer`), or the idempotent or conflicting answer.
///
/// # Errors
/// `MD_SCOPE_VIOLATION` for any scope but a self-marked `SecurityDomainRegistrationAdmin` one acting as `r`'s
/// principal and `idem`'s actor; `MD_VALUE_MALFORMED` for an incomplete body, one not at revision 1 or an idempotency
/// record its codec refuses (an answer over 512 bytes); `ERR_IDEMPOTENCY_KEY_REUSED`; the audit closure's refusal
/// (nothing commits); `MD_CONFLICT` for a concurrent insert of the same row (a retry then reads it);
/// `MD_AMBIGUOUS_COMMIT`; the store's.
pub async fn record_registration<A, F>(
    authority: &A,
    scope: &MetadataScope,
    r: &SecurityDomainRegistration,
    idem: &ProfileIdempotency,
    answer: &[u8],
    audit: F,
) -> Result<RegistrationOutcome, MdError>
where
    A: MetadataAuthority,
    F: RegistrationAuditDraft,
{
    checked(scope, r, idem)?;
    let key = SecurityDomainRegistrationKey {
        security_domain: r.security_domain()?,
    };
    let commit = *scope
        .self_marked_commit()
        .ok_or_else(|| code(md::MD_SCOPE_VIOLATION))?;
    let mut txn = authority
        .begin(scope, TxnOptions::publication(scope.deadline()))
        .await?;
    let staged = async {
        if let Some((answer, audit)) = prior_answer(&mut txn, idem).await? {
            return Ok(RegistrationOutcome::Replayed { answer, audit });
        }
        if let Some(prior) = txn.get::<SecurityDomainRegistration>(&key).await? {
            let revision = prior.revision;
            return Ok(if prior.record.same_registration(r) {
                RegistrationOutcome::Identical { revision }
            } else {
                RegistrationOutcome::Conflict { revision }
            });
        }
        // SEAM-03 INV-MD-02: (nv-stx's condition 6) the 0xC3 insert first: the gate admits the audit append only after it
        txn.put_if_revision(&key, r, None)?;
        // SEAM-18 INV-TEL-02: the record's T1 audit row commits in the same transaction as the record (nv-stx3's Q6)
        let (draft, event_id) = audit()?;
        let at = txn.emit(draft).await?;
        // SEAM-20 INV-ERR-24: (S4.10b2-1b) the answer's idempotency record, in the same transaction, insert-if-absent
        txn.put_if_revision(
            &idem_key(idem),
            &IdempotencyRecord {
                actor_id: idem.actor.as_bytes().to_vec(),
                key_fingerprint: idem.key_fingerprint.to_vec(),
                binding_digest: idem.binding_digest.to_vec(),
                operation: idem.operation.clone(),
                status: 200,
                etag_revision: None,
                commit_id: commit.as_bytes().to_vec(),
                audit_event_id: event_id.to_vec(),
                audit_partition: u32::from(at.partition),
                audit_commit_order: at.commit_order,
                committed_unix_ms: idem.committed_unix_ms,
                resource_id: Vec::new(),
                answer: answer.to_vec(),
            },
            None,
        )?;
        Ok::<_, MdError>(RegistrationOutcome::Inserted(RegistrationAudit {
            at,
            event_id,
        }))
    }
    .await;
    match staged {
        // the commit is self-marked (the scope's CommitId): no marker row
        Ok(o @ RegistrationOutcome::Inserted(_)) => txn.commit(None).await.map(|_| o),
        Ok(o) => {
            let _ = txn.rollback().await;
            if let RegistrationOutcome::Conflict { revision } = o {
                tracing::warn!(
                    revision,
                    "security domain registration: a different registration is already recorded; nothing written"
                );
            }
            Ok(o)
        }
        Err(e) => {
            let _ = txn.rollback().await;
            Err(e)
        }
    }
}
