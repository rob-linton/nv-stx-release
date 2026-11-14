//! S1.18 (C) slice 2 (SEAM-18 §3.8, §3.7 T2; the T2 design note `PLANS/implementation/notes/S1.18-T2-admin-audit-head.md`,
//! "Sealer"; SEAM-03 owner nv-stx5's ruling of 14 November 2026 for the sealer's `0x22` reverse read; code first under
//! the pilot): one seal of the T2 administrative audit stream of one `(Administrative scope, partition 0)`, in ONE
//! transaction under an `AdminAuditSeal` scope ([`seal_admin_audit`]):
//! 1. reverse-read the newest AuditBatch `0x22` (limit 1, at the transaction's read timestamp): its `last_audit_seq` is
//!    `sealed_through` and its key's `batch_seq` the chain's last (no batch: both 0). The row is held to its key and
//!    stream by the append's own check ([`crate::audit_t2`]);
//! 2. range-read the AuditEvent `0x20` rows after `sealed_through`, closing at the first missing seq, at 256 events
//!    ([`MAX_BATCH_EVENTS`]) or before [`T2_BATCH_BUDGET`]. None: the seal is a no-op, nothing is locked or written
//!    (#2319's look before locking: an idle seal costs no lock and no rollback of one);
//! 3. lock the newest batch row with `get_for_update` (when there is one) and check it is still the row step 1 read;
//! 4. seal the events as batch `batch_seq + 1`, chained exactly as T1 chains (`prev_batch_digest` the newest batch's
//!    `batch_digest`, all zero for batch 1; `first_audit_seq` = `sealed_through + 1`), its source range
//!    `HeadRange { partition 0, first_seq, last_seq }`, signed when a signer is given (SEAM-18 OD-TEL-22: unsigned
//!    otherwise, as T1), and insert it at `0x22 batch_seq + 1`, insert-if-absent.
//!
//! The AuditHead `0x21` is never read or written here (the scope has no right to it), so administrative mutations
//! never serialise with the sealer; nothing is deleted.
//!
//! Exclusion between sealers (two processes, or a retry racing its own ambiguous commit): both derive the same
//! `batch_seq + 1` from the store, and only one insert-if-absent of that key commits; the loser's commit fails
//! (`MD_CONFLICT`) and writes nothing. On TiKV the two also meet on the newest row's lock. With no batch yet the insert
//! of batch 1 is the whole exclusion. Inside one process the caller keeps one seal of a partition at a time (#2319's
//! claim).
//!
//! Nothing in memory is authority: `sealed_through` and `batch_seq` are re-derived from the store on every call, so a
//! restart (or a crash at any point before the commit) resumes from the newest committed batch.
//!
//! Commit identity: both audit scopes are self-marked (an Administrative scope has no PublicationMarker row). The caller
//! builds one scope per commit with a fresh CommitId (T1 mints a fresh CommitId per commit for its marker); no marker
//! row is written, so no InternalGeneration is minted (T1's goes into its marker). A commit whose outcome is unknown
//! needs no reconcile read: the next seal re-derives the chain, and an insert-if-absent cannot seal an event twice.

use nv_stx_errors::NvStxError;
use nv_stx_metadata::admin_audit::{AdminAuditBatchKey, T2_PARTITION, admin_scope_of};
use nv_stx_metadata::authority::{
    GuardedTxn, MAX_OUTBOX_READ, MdError, MetadataScope, ScopePurpose, conflict,
};
use nv_stx_metadata::error::MdCodecError;
use nv_stx_metadata::records::admin_audit::AdminAuditBatch;
use nv_stx_metadata::records::audit_batch::{AuditBatchBody, MAX_AUDIT_BATCH_BODY};
use nv_stx_telemetry::audit::batch::{
    AuditBatch, HeadRange, MAX_BATCH_EVENTS, ROLE_STORAGE, SealHeader, SealedBy, SourceRange,
    encode_batch, seal,
};
use nv_stx_telemetry::audit::proto::{
    AuditStreamRef, ClockQualityStamp, ClockState, ScopeKind, StreamKind, TelemetryScope,
};

use crate::audit_t2::{corruption, own_batch};

/// The bytes of events one T2 batch may carry: one MD value's batch body less 8 KiB for the batch's own fields, the
/// leaf and the signature, as T1's `BATCH_BUDGET` (#2319). Every appendable event fits one batch on its own
/// (`MAX_ADMIN_AUDIT_EVENT_BODY` is this less the 4-byte length prefix).
pub const T2_BATCH_BUDGET: usize = MAX_AUDIT_BATCH_BODY - 8 * 1024;

/// The events one seal reads: one batch's worth.
const T2_READ: u32 = 256;
const _: () = assert!(MAX_BATCH_EVENTS == 256 && T2_READ == 256 && T2_READ <= MAX_OUTBOX_READ);

/// Signs a sealed T2 batch in place (SEAM-13 §3.19.2 `audit-seal`; SEAM-18 §3.8 "Batch signature and certificate
/// archive": set `sealed_by`'s certificate digest and key ID, `signature` over `seal_input`, the leaf in
/// `sealer_cert_chain`). Storage's `svc` leaf signer implements it when the sealer is wired; CP-019 holds no key.
pub trait T2BatchSigner: Sync {
    /// Signs `b`.
    ///
    /// # Errors
    /// The signer's own refusal; the seal then writes nothing.
    fn sign(&self, b: &mut AuditBatch) -> Result<(), NvStxError>;
}

/// What the sealer stamps on a batch besides its events.
#[derive(Clone, Copy)]
pub struct T2SealStamp<'a> {
    /// The sealing node (`sealed_by.node_id`, never all zero).
    pub node: [u8; 16],
    /// The sealer's clock (`sealed_unix_ns`); its stamp is `Unqualified`, as T1's on the bed.
    pub sealed_unix_ns: i64,
    /// The batch signer; `None` seals unsigned (SEAM-18 OD-TEL-22).
    pub signer: Option<&'a dyn T2BatchSigner>,
}

impl core::fmt::Debug for T2SealStamp<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("T2SealStamp")
            .field("sealed_unix_ns", &self.sealed_unix_ns)
            .field("signed", &self.signer.is_some())
            .finish_non_exhaustive()
    }
}

/// A batch one seal wrote (it holds once the transaction commits).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AdminAuditSealed {
    /// Always [`T2_PARTITION`].
    pub partition: u16,
    /// The batch's `batch_seq` (the newest committed one's plus 1).
    pub batch_seq: u64,
    /// Its first head seq (`sealed_through + 1`).
    pub first_seq: u64,
    /// Its last head seq.
    pub last_seq: u64,
}

impl AdminAuditSealed {
    /// The events in the batch.
    #[must_use]
    pub fn events(&self) -> u64 {
        self.last_seq
            .saturating_sub(self.first_seq)
            .saturating_add(1)
    }
}

/// The chain position a seal continues from: the newest batch's `batch_seq`, `last_audit_seq` and `batch_digest`, with
/// the row it was read from (all zero and `None` for an empty chain).
struct Newest {
    batch_seq: u64,
    sealed_through: u64,
    digest: [u8; 32],
    row: Option<(AdminAuditBatchKey, AdminAuditBatch)>,
}

/// Seals the next T2 batch of `scope`'s administrative stream inside the caller's open transaction `txn` (module docs
/// for the steps). `Ok(None)`: no unsealed event, nothing locked or queued. `Ok(Some(_))`: the batch is queued, durable
/// when the caller commits.
///
/// # Errors
/// - `MD_SCOPE_VIOLATION`: `scope` is not an `AdminAuditSeal` scope of an Administrative, namespace-free scope, before
///   anything is read.
/// - `MD_VALUE_MALFORMED`: the newest batch does not decode or does not belong to its row; a stored event the batch
///   codec refuses (above SEAM-18's 12 KiB event bound). Nothing queued.
/// - `MD_CONFLICT`: the newest batch row changed between the read and its lock (another sealer); nothing queued.
/// - `MD_BOUND_EXCEEDED`: a seq or `batch_seq` is exhausted, or the encoded batch does not fit one MD value.
/// - the signer's refusal, and the transaction's read and write errors.
pub async fn seal_admin_audit<T: GuardedTxn>(
    txn: &mut T,
    scope: &MetadataScope,
    stamp: &T2SealStamp<'_>,
) -> Result<Option<AdminAuditSealed>, MdError> {
    // SEAM-03 INV-MD-02: only the sealer's purpose, on an Administrative, namespace-free scope
    if scope.purpose() != ScopePurpose::AdminAuditSeal {
        return Err(NvStxError::builder(nv_stx_errors::md::MD_SCOPE_VIOLATION).build());
    }
    admin_scope_of(scope)?;
    // (1) the newest batch: the reverse read of limit 1 over the scope's own partition prefix (nv-stx5's ruling)
    let newest = match txn.last_admin_audit_batch(T2_PARTITION).await? {
        None => Newest {
            batch_seq: 0,
            sealed_through: 0,
            digest: [0; 32],
            row: None,
        },
        Some((key, row)) => {
            // SEAM-18 INV-TEL-05: the stored bytes through the one batch decoder, held to their row and stream
            let b = own_batch(scope, &key, row.as_bytes())?;
            let digest: [u8; 32] = b
                .batch_digest
                .as_slice()
                .try_into()
                .map_err(|_| corruption("admin audit batch digest is not 32 bytes"))?;
            Newest {
                batch_seq: key.batch_seq,
                sealed_through: b.last_audit_seq,
                digest,
                row: Some((key, row)),
            }
        }
    };
    // (2) the unsealed events, gap-free from sealed_through + 1, closed at 256 events or the byte budget
    let first_seq = newest
        .sealed_through
        .checked_add(1)
        .ok_or(MdCodecError::BoundExceeded("admin audit seq exhausted"))?;
    let rows = txn
        .admin_audit_events_after(T2_PARTITION, newest.sealed_through, T2_READ)
        .await?;
    let (mut events, mut bytes, mut want) = (Vec::new(), 0usize, first_seq);
    for (k, e) in rows {
        // SEAM-18 INV-TEL-05: the head is gap-free, so a missing seq ends the batch (it is never skipped)
        if k.seq != want || events.len() >= MAX_BATCH_EVENTS {
            break;
        }
        let cost = e.as_bytes().len().saturating_add(4);
        if bytes.saturating_add(cost) > T2_BATCH_BUDGET {
            break;
        }
        bytes = bytes.saturating_add(cost);
        events.push(e.into_bytes());
        want = want.saturating_add(1);
    }
    if events.is_empty() {
        return Ok(None);
    }
    let last_seq = want.saturating_sub(1);
    // (3) the newest row, locked: two sealers of the partition meet here on TiKV; a row that moved since step 1 is a
    // concurrent seal, and this one yields (the next seal re-derives the chain)
    if let Some((key, row)) = &newest.row {
        let locked = txn.get_for_update::<AdminAuditBatch>(key).await?;
        if locked.is_none_or(|v| v.record.as_bytes() != row.as_bytes()) {
            return Err(conflict());
        }
    }
    // (4) the next batch, chained as T1 chains, inserted only if absent
    let batch_seq = newest
        .batch_seq
        .checked_add(1)
        .ok_or(MdCodecError::BoundExceeded(
            "admin audit batch_seq exhausted",
        ))?;
    let mut b = seal(
        header(scope, batch_seq, first_seq, last_seq, newest.digest, stamp),
        events,
        sha,
    )
    .map_err(|_| corruption("admin audit events refused by the batch codec"))?;
    if let Some(s) = stamp.signer {
        s.sign(&mut b)?;
    }
    let body = encode_batch(&b)
        .ok()
        .and_then(|bytes| AuditBatchBody::new(bytes).ok())
        .ok_or(MdCodecError::BoundExceeded(
            "sealed admin audit batch does not fit one MD value",
        ))?;
    txn.put_if_revision(
        &AdminAuditBatchKey {
            partition: T2_PARTITION,
            batch_seq,
        },
        &AdminAuditBatch(body),
        None,
    )?;
    Ok(Some(AdminAuditSealed {
        partition: T2_PARTITION,
        batch_seq,
        first_seq,
        last_seq,
    }))
}

/// One whole seal in the transaction `txn` the caller began under `scope` (one scope, with a fresh CommitId, per
/// call): [`seal_admin_audit`], then the commit when it queued a batch, else the rollback (a no-op seal writes and
/// commits nothing; a refused one is rolled back).
///
/// # Errors
/// [`seal_admin_audit`]'s; the commit's (`MD_CONFLICT` for the loser of a race on the same `batch_seq`, nothing
/// written).
pub async fn seal_admin_audit_commit<T: GuardedTxn>(
    mut txn: T,
    scope: &MetadataScope,
    stamp: &T2SealStamp<'_>,
) -> Result<Option<AdminAuditSealed>, MdError> {
    match seal_admin_audit(&mut txn, scope, stamp).await {
        Ok(Some(sealed)) => {
            // self-marked: the scope's CommitId is the commit's reconcile identity, no marker row
            txn.commit(None).await?;
            Ok(Some(sealed))
        }
        Ok(None) => {
            let _ = txn.rollback().await;
            Ok(None)
        }
        Err(e) => {
            let _ = txn.rollback().await;
            Err(e)
        }
    }
}

fn sha(b: &[u8]) -> [u8; 32] {
    let d = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, b);
    let mut out = [0u8; 32];
    out.copy_from_slice(d.as_ref());
    out
}

/// The seal header of batch `batch_seq` of `scope`'s T2 stream (a tenant's or the system's), events
/// `first_seq..=last_seq`, chained on `prev`.
fn header(
    scope: &MetadataScope,
    batch_seq: u64,
    first_seq: u64,
    last_seq: u64,
    prev: [u8; 32],
    stamp: &T2SealStamp<'_>,
) -> SealHeader {
    let telemetry_scope = match scope.tenant_id() {
        Some(t) => TelemetryScope {
            kind: ScopeKind::Tenant as i32,
            tenant_id: t.as_bytes().to_vec(),
            ..Default::default()
        },
        None => TelemetryScope {
            kind: ScopeKind::System as i32,
            ..Default::default()
        },
    };
    SealHeader {
        stream: AuditStreamRef {
            scope: Some(telemetry_scope),
            stream_kind: StreamKind::T2 as i32,
            partition: T2_PARTITION.to_be_bytes().to_vec(),
        },
        batch_seq,
        first_audit_seq: first_seq,
        source_range: SourceRange {
            range: Some(nv_stx_telemetry::audit::batch::source_range::Range::Head(
                HeadRange {
                    partition: u32::from(T2_PARTITION),
                    first_seq,
                    last_seq,
                },
            )),
        },
        prev_batch_digest: prev,
        // SEAM-18 INV-TEL-53: T2 is sealed by storage
        sealed_by: SealedBy {
            node_id: stamp.node.to_vec(),
            role: ROLE_STORAGE,
            identity_key_id: Vec::new(),
            sealer_cert_sha256: vec![0; 32],
        },
        sealed_unix_ns: stamp.sealed_unix_ns,
        clock: ClockQualityStamp {
            state: ClockState::Unqualified as i32,
            uncertainty_ns: None,
            policy_generation: 0,
        },
    }
}

#[cfg(test)]
#[path = "audit_t2_seal_tests.rs"]
mod tests;
