//! S4.18 B4: a namespace's backup policy and the Destination it names, written for a relayed
//! `metadata.backup_policy.create` dispatch (SEAM-24 §3.5.1, §3.9; SEAM-16 §3.24), with its idempotency record and T1
//! audit row in the same transaction, as `crate::namespace_profile` writes a profile version.
//!
//! - **Scope.** Only a `BackupPolicyAdmin` scope, built from a kernel-minted `BackupPolicyGrant`, self-marked with the
//!   dispatch's CommitId and naming the dispatch's principal as its actor (`MetadataScope::for_backup_policy`). The
//!   store's gate admits under it only this namespace's BackupPolicy `0xB0` kind `0x01` and Destination `0x0E` rows
//!   (point get, insert-if-absent), the actor's Idempotency `0x0B` rows, outbox partition 0 and the owner check's two
//!   exact administrative rows (`nv_stx_metadata::scope_gate`).
//! - **Owner check, first:** the namespace-profile update's ([`crate::namespace_profile::owner_check`]): the tenant's
//!   Active root at the generation its session was verified at, both rows read with locks; every other caller is the
//!   same `AUZ_DENIED`.
//! - **The pair.** The policy names the Destination (`dest_id`) and its egress grant; the Destination is the cp-005
//!   provider's, purpose E-11, generation 1, and so is the policy. A pair that does not match is refused before the
//!   transaction opens. Both rows are inserted if absent: their IDs are minted fresh by the caller (storage), so an
//!   existing row is a conflict (`MD_CONFLICT`), never an overwrite.
//! - **One transaction.** A replay under the same key fingerprint and binding digest answers the first `policy_id`
//!   (Idempotency field 12, `resource_id`) and writes nothing; another digest is `ERR_IDEMPOTENCY_KEY_REUSED`.
//!   Otherwise both rows, the caller's `audit.required` event (partition 0) and the outcome's `0x0B` record commit
//!   together or not at all.

use nv_stx_errors::{NvStxError, err, md};
use nv_stx_metadata::authority::{
    BackupPolicyKey, DestinationKey, GuardedTxn, IdempotencyRecordKey, MdError, MetadataAuthority,
    MetadataScope, OutboxEventDraft, OutboxPosition, ScopePurpose, TxnOptions,
};
use nv_stx_metadata::records::backup_policy::BackupPolicy;
use nv_stx_metadata::records::destination::{Destination, OWNER_PROVIDER, PURPOSE_E11_BACKUP};
use nv_stx_metadata::records::idempotency::{IdempotencyRecord, idem_key_of};
use nv_stx_types::id::{BackupPolicyId, RepositoryId};

use crate::bucket_admin::BucketAdminTxn;
use crate::namespace_profile::{ProfileIdempotency, owner_check};

/// The provider that holds every backup Destination (SEAM-24 §3.9: CP-005 is its only holder).
pub const BACKUP_PROVIDER: &str = "cp-005";

/// The committed outcome: the policy's ID, and where its T1 audit row sits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BackupPolicyCreated {
    /// The policy created (for a replay, the one the first request created).
    pub policy_id: BackupPolicyId,
    /// (S4.18 B4 step 7) The policy's one repository (SEAM-24 INV-BAK-07), from the row this create wrote, or for a
    /// replay from the first create's row, read in the replay's own transaction: the public view names it, and the
    /// repository root CP-005 writes under is derived from it.
    pub repository_id: RepositoryId,
    /// The audit row's outbox position.
    pub audit: OutboxPosition,
    /// The audit event's SEAM-18 event ID (16 bytes).
    pub audit_event_id: [u8; 16],
    /// `true`: a replay of a committed request under the same key and digest; nothing was written now.
    pub replayed: bool,
}

/// The create's two T1 audit rows (SEAM-24 §3.19): `bak.policy.created`, the one the idempotency record and the 2xx
/// name, with its 16-byte event ID; and `bak.destination.granted`. Both are `audit.required` drafts in partition 0.
#[derive(Debug)]
pub struct PolicyAuditDrafts {
    /// The `bak.policy.created` draft and its event ID.
    pub policy: (OutboxEventDraft, [u8; 16]),
    /// The `bak.destination.granted` draft.
    pub destination: OutboxEventDraft,
}

/// The caller's T1 audit events of one create, given the policy's ID. A refusal is returned as is, and nothing commits.
pub trait PolicyAudit:
    FnOnce(&BackupPolicyId) -> Result<PolicyAuditDrafts, MdError> + Send
{
}
impl<F: FnOnce(&BackupPolicyId) -> Result<PolicyAuditDrafts, MdError> + Send> PolicyAudit for F {}

fn malformed(why: &'static str) -> MdError {
    MdError::from(nv_stx_metadata::error::MdCodecError::ValueMalformed(why))
}

/// The policy's ID, when the pair is one create's (module docs "The pair").
fn pair_id(destination: &Destination, policy: &BackupPolicy) -> Result<BackupPolicyId, MdError> {
    // SEAM-24 INV-BAK-07: the policy's destination is this create's own row, the cp-005 provider's, E-11
    let ok = policy.dest_id == destination.dest_id
        && policy.egress_grant == destination.egress_grant
        && destination.owner_kind == OWNER_PROVIDER
        && destination.owner_provider == BACKUP_PROVIDER
        && destination.purpose == PURPOSE_E11_BACKUP
        && destination.generation == 1
        && policy.generation == 1;
    if !ok {
        return Err(malformed(
            "the policy and its destination are not one backup create",
        ));
    }
    let id = <[u8; 16]>::try_from(policy.policy_id.as_slice())
        .map_err(|_| malformed("policy_id is not 16 bytes"))?;
    BackupPolicyId::from_bytes(id).map_err(|_| malformed("policy_id is not a BackupPolicyId"))
}

/// Creates `policy` and the `destination` it names in the scope's namespace, with the T1 audit row and `idem`'s
/// idempotency record, or answers the first policy of an earlier commit under the same key and digest (module docs).
///
/// # Errors
/// - `MD_SCOPE_VIOLATION`: the scope is not a self-marked `BackupPolicyAdmin` scope whose actor is `idem.actor`.
/// - `ERR_MALFORMED_MESSAGE`: `principal_state_generation` is 0. Both before anything is read.
/// - `MD_VALUE_MALFORMED`: the pair is not one create's, or a body fails its record's checks; nothing is written.
/// - `AUZ_DENIED`: the owner check failed; nothing is written.
/// - `ERR_IDEMPOTENCY_KEY_REUSED`: the key fingerprint's record holds another binding digest; nothing is written.
/// - the audit closure's refusal; `MD_CONFLICT` (a row or record already there), `MD_AMBIGUOUS_COMMIT` with the scope's
///   CommitId, or the store's failure class.
pub async fn create_backup_policy<A, F>(
    authority: &A,
    scope: &MetadataScope,
    destination: Destination,
    policy: BackupPolicy,
    idem: &ProfileIdempotency,
    audit: F,
) -> Result<BackupPolicyCreated, MdError>
where
    A: MetadataAuthority,
    for<'t> A::Txn<'t>: BucketAdminTxn,
    F: PolicyAudit,
{
    // SEAM-03 INV-MD-02: only the grant's scope, with its own reconcile identity and the dispatch's actor
    if scope.purpose() != ScopePurpose::BackupPolicyAdmin
        || scope.self_marked_commit().is_none()
        || scope.profile_actor() != Some(&idem.actor)
    {
        return Err(NvStxError::builder(md::MD_SCOPE_VIOLATION).build());
    }
    // SEAM-14 INV-AUZ-62: the owner check needs the generation the session was verified at
    if idem.principal_state_generation == 0 {
        return Err(NvStxError::builder(err::ERR_MALFORMED_MESSAGE).build());
    }
    let policy_id = pair_id(&destination, &policy)?;
    let mut txn = authority
        .begin(scope, TxnOptions::publication(scope.deadline()))
        .await?;
    match stage(&mut txn, scope, destination, policy, policy_id, idem, audit).await {
        // the commit is self-marked (the scope's CommitId): no marker row
        Ok(c) if !c.replayed => txn.commit(None).await.map(|_| c),
        Ok(c) => {
            let _ = txn.rollback().await;
            Ok(c)
        }
        Err(e) => {
            let _ = txn.rollback().await;
            Err(e)
        }
    }
}

async fn stage<T: BucketAdminTxn, F: PolicyAudit>(
    txn: &mut T,
    scope: &MetadataScope,
    destination: Destination,
    policy: BackupPolicy,
    policy_id: BackupPolicyId,
    idem: &ProfileIdempotency,
    audit: F,
) -> Result<BackupPolicyCreated, MdError> {
    // SEAM-14 INV-AUZ-62: the owner check runs first, in this transaction
    owner_check(txn, scope, idem).await?;
    let key = IdempotencyRecordKey {
        actor_id: *idem.actor.as_bytes(),
        idem_key: idem_key_of(&idem.key_fingerprint),
    };
    // SEAM-20 INV-ERR-24: a key already used answers its first outcome, or refuses a changed request
    if let Some(prior) = txn.get::<IdempotencyRecord>(&key).await? {
        let r = prior.record;
        if r.binding_digest.as_slice() != idem.binding_digest {
            return Err(NvStxError::builder(err::ERR_IDEMPOTENCY_KEY_REUSED).build());
        }
        let (Ok(id), Ok(audit_event_id), Ok(partition)) = (
            <[u8; 16]>::try_from(r.resource_id.as_slice()),
            <[u8; 16]>::try_from(r.audit_event_id.as_slice()),
            u16::try_from(r.audit_partition),
        ) else {
            return Err(malformed("idempotency record names no created policy"));
        };
        let policy_id = BackupPolicyId::from_bytes(id)
            .map_err(|_| malformed("idempotency resource_id is not a BackupPolicyId"))?;
        // SEAM-24 INV-BAK-07: the replay answers the first create's repository, read from its own row (a point get of
        // this namespace's 0xB0 kind 0x01, which the scope admits); a record naming no row is malformed state
        let first = txn
            .get::<BackupPolicy>(&BackupPolicyKey { policy: policy_id })
            .await?
            .ok_or_else(|| malformed("idempotency record names a policy that is not there"))?;
        return Ok(BackupPolicyCreated {
            policy_id,
            repository_id: repository_of(&first.record)?,
            audit: OutboxPosition {
                partition,
                commit_order: r.audit_commit_order,
            },
            audit_event_id,
            replayed: true,
        });
    }
    let repository_id = repository_of(&policy)?;
    let dest_key = DestinationKey {
        dest_id: <[u8; 16]>::try_from(destination.dest_id.as_slice())
            .map_err(|_| malformed("dest_id is not 16 bytes"))?,
    };
    // SEAM-03 INV-MD-12: both rows insert-if-absent; a fresh ID that exists is a conflict, never an overwrite
    txn.put_if_revision(&dest_key, &destination, None)?;
    txn.put_if_revision(&BackupPolicyKey { policy: policy_id }, &policy, None)?;
    // SEAM-18 INV-TEL-02: the create's two T1 audit rows commit with it or not at all (SEAM-17 §3.6 "Storage";
    // and SEAM-24 §3.19: the policy created, the destination granted)
    let PolicyAuditDrafts {
        policy: (draft, audit_event_id),
        destination: granted,
    } = audit(&policy_id)?;
    // SEAM-03 INV-MD-31: one head read and write for both, so they take consecutive orders (never two `emit`s)
    let at = txn
        .emit_all(vec![draft, granted])
        .await?
        .into_iter()
        .next()
        .ok_or_else(|| malformed("outbox emit gave no position"))?;
    let commit = scope
        .self_marked_commit()
        .ok_or_else(|| NvStxError::builder(md::MD_SCOPE_VIOLATION).build())?;
    // SEAM-20 INV-ERR-24: the outcome's idempotency record, naming the policy a replay answers (field 12)
    txn.put_if_revision(
        &key,
        &IdempotencyRecord {
            actor_id: idem.actor.as_bytes().to_vec(),
            key_fingerprint: idem.key_fingerprint.to_vec(),
            binding_digest: idem.binding_digest.to_vec(),
            operation: idem.operation.clone(),
            status: 201,
            etag_revision: Some(policy.generation),
            commit_id: commit.as_bytes().to_vec(),
            audit_event_id: audit_event_id.to_vec(),
            audit_partition: u32::from(at.partition),
            audit_commit_order: at.commit_order,
            committed_unix_ms: idem.committed_unix_ms,
            resource_id: policy_id.as_bytes().to_vec(),
            answer: Vec::new(),
        },
        None,
    )?;
    Ok(BackupPolicyCreated {
        policy_id,
        repository_id,
        audit: at,
        audit_event_id,
        replayed: false,
    })
}

/// The policy row's repository, as a `RepositoryId` (SEAM-02 kind 0x0081).
fn repository_of(policy: &BackupPolicy) -> Result<RepositoryId, MdError> {
    let id = <[u8; 16]>::try_from(policy.repository_id.as_slice())
        .map_err(|_| malformed("repository_id is not 16 bytes"))?;
    RepositoryId::from_bytes(id).map_err(|_| malformed("repository_id is not a RepositoryId"))
}
