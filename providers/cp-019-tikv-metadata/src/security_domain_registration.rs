//! S4.10b2-1 (nv-stx's SEAM-03 ruling of 22 November 2026; nv-stx3's SEAM-17/18 ruling Q5, Q6): the metadata half of
//! one key-domain registration. Storage verified the relayed KMS registration (op `0x0201`) and filled the key authority
//! from its own KMS client; this module writes the namespace's SecurityDomainRegistration `0xC3` row under the
//! `SecurityDomainRegistrationAdmin` scope (purpose 59, built only from a kernel grant of operation
//! `SecurityDomainRegister`), in ONE transaction:
//!
//! - **absent:** the row is inserted (revision 1, insert-if-absent) and the caller's ONE T1 `audit.required` event
//!   (partition 0, the KMS K1 audit index in its details) is emitted beside it, so the record and its audit row commit
//!   together or not at all ([`RegistrationOutcome::Inserted`]);
//! - **present and the same registration** (fields 1-5: security domain, suite, key authority, KMS member): the
//!   idempotent result, nothing written, no second audit row ([`RegistrationOutcome::Identical`]): the retry of a
//!   registration whose record write was lost, or a repeat;
//! - **present and different:** refused, nothing written ([`RegistrationOutcome::Conflict`]); the route answers it 409
//!   `KMS_STATE_CONFLICT` before any KMS call (b2-1b).
//!
//! There is no rewrite: a later change is a compare-and-set on `revision` with a named reason, owner-ruled when needed.

use nv_stx_errors::{NvStxError, md};
use nv_stx_metadata::authority::{
    GuardedTxn, MdError, MetadataAuthority, MetadataScope, OutboxEventDraft, OutboxPosition,
    ScopePurpose, SecurityDomainRegistrationKey, TxnOptions,
};
use nv_stx_metadata::records::publication::Body;
use nv_stx_metadata::records::security_domain_registration::SecurityDomainRegistration;

/// Where the registration's T1 audit row sits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RegistrationAudit {
    /// The audit row's outbox position.
    pub at: OutboxPosition,
    /// The audit event's SEAM-18 event ID.
    pub event_id: [u8; 16],
}

/// What one registration write did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RegistrationOutcome {
    /// The row was inserted at revision 1 with its audit row.
    Inserted(RegistrationAudit),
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

/// Only the grant's purpose-59 scope, self-marked, acting as the registration's principal; a body that is a whole
/// revision-1 registration.
// SEAM-03 INV-MD-02: (nv-stx's condition 7) purpose 59 only, never another scope
fn checked(scope: &MetadataScope, r: &SecurityDomainRegistration) -> Result<(), MdError> {
    let actor = r.registered_by()?;
    if scope.purpose() != ScopePurpose::SecurityDomainRegistrationAdmin
        || scope.self_marked_commit().is_none()
        || scope.profile_actor() != Some(&actor)
    {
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

/// Records `r` (module docs): insert-if-absent with its audit row, or the idempotent or conflicting answer.
///
/// # Errors
/// `MD_SCOPE_VIOLATION` for any scope but a self-marked `SecurityDomainRegistrationAdmin` one acting as `r`'s
/// principal; `MD_VALUE_MALFORMED` for an incomplete body or one not at revision 1 (both before anything is read); the
/// audit closure's refusal (nothing commits); `MD_CONFLICT` for a concurrent insert of the same row (a retry then reads
/// it); `MD_AMBIGUOUS_COMMIT`; the store's.
pub async fn record_registration<A, F>(
    authority: &A,
    scope: &MetadataScope,
    r: &SecurityDomainRegistration,
    audit: F,
) -> Result<RegistrationOutcome, MdError>
where
    A: MetadataAuthority,
    F: RegistrationAuditDraft,
{
    checked(scope, r)?;
    let key = SecurityDomainRegistrationKey {
        security_domain: r.security_domain()?,
    };
    let mut txn = authority
        .begin(scope, TxnOptions::publication(scope.deadline()))
        .await?;
    let staged = async {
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
