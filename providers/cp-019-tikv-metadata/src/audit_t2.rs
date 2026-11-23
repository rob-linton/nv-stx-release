//! S1.18 (C) slice 1 (SEAM-18 §3.7 T2, §3.9; the T2 design note `PLANS/implementation/notes/S1.18-T2-admin-audit-head.md`,
//! #2372; XO ruling of 14 November 2026, option (b), code first under the pilot): the T2 administrative audit append,
//! [`append_admin_audit`], in the CALLER's open transaction. Its event is durable exactly when that transaction
//! commits, and an aborted transaction consumes no seq: the head is gap-free (SEAM-18 §3.7).
//!
//! The order, before anything is written:
//! 1. (review M2) refuse a scope whose purpose is not `AdminAudit`, (S4.2-B) a tenant target's `LimitsAdmin` or
//!    (S4.2-C) the System grant's `SystemRoleBindingAdmin`;
//! 2. (review M5) refuse a draft that no sealer batch could carry, before any read;
//! 3. `get_for_update` the AuditHead `0x21` of `(scope, 0)` (absent: `next_seq` 1);
//! 4. snapshot-read the newest AuditBatch `0x22` of `(scope, 0)` and decode its `last_audit_seq` with SEAM-18's batch
//!    decoder: `sealed_through` (no batch: 0). A `sealed_through` above the head is corruption (review L2). A stale
//!    snapshot under-reports `sealed_through`, so it over-reports the lag: the bound fails closed;
//! 5. `lag = next_seq - 1 - sealed_through`, classified by SEAM-18's one §3.9 classifier against [`T2_HEAD_BUDGET`]; at
//!    `mutation-floor` or `recovery-floor` the append answers `TEL_AUDIT_RESERVE_FULL` and writes NOTHING (the caller
//!    propagates it and rolls back, so its mutation has no effect);
//! 6. insert-if-absent the AuditEvent `0x20` at `next_seq` and write the head `next_seq + 1` by compare-and-set at the
//!    revision step 3 read. A present `0x20` row (corruption: the head is locked, so no concurrent append can hold that
//!    seq) is refused at the caller's commit (`MD_CONFLICT`), never overwritten: the `AdminAudit` scope has no `0x20`
//!    read, only insert-if-absent (nv-stx5's ruling).

use nv_stx_errors::{NvStxError, md, tel};
use nv_stx_metadata::admin_audit::{
    AdminAuditBatchKey, AdminAuditEventKey, AdminAuditHeadKey, T2_PARTITION, admin_scope_of,
    is_system_role_binding_admin, is_tenant_limits_admin, is_tenant_user_limits_admin,
};
use nv_stx_metadata::authority::{GuardedTxn, MdError, MetadataScope, ScopePurpose};
use nv_stx_metadata::error::MdCodecError;
use nv_stx_metadata::records::admin_audit::{
    AdminAuditEvent, AdminAuditHead, MAX_ADMIN_AUDIT_EVENT_BODY,
};
use nv_stx_telemetry::audit::MAX_EVENT_BYTES;
use nv_stx_telemetry::audit::batch::{decode_batch, source_range};
use nv_stx_telemetry::audit::proto::{ReserveTier, ScopeKind, StreamKind};
use nv_stx_telemetry::audit::reserve::tier_of;

/// The T2 head's audit reserve budget: at most this many unsealed events per `(Administrative scope, partition 0)`.
/// SEAM-18 §3.9 fixes the tiers and the code, so T2 chooses only its budget; the T2 design note (#2372, "The head-lag
/// bound") gives the reasons for 1024: with `tier_of`, lag 0-767 is `normal`, 768-921 `warn` (admitted), 922-1003
/// `mutation-floor` and 1004 or more `recovery-floor` (both refused here).
pub const T2_HEAD_BUDGET: u64 = 1024;

/// The largest draft the append takes: the batch budget of review M5 ([`MAX_ADMIN_AUDIT_EVENT_BODY`],
/// `MAX_AUDIT_BATCH_BODY - 8 KiB - 4`) and SEAM-18's own event bound ([`MAX_EVENT_BYTES`], 12 KiB, which the batch
/// decoder enforces on every sealed event), whichever is smaller: an event above either could never be sealed.
pub const MAX_ADMIN_AUDIT_DRAFT: usize = if MAX_EVENT_BYTES < MAX_ADMIN_AUDIT_EVENT_BODY {
    MAX_EVENT_BYTES
} else {
    MAX_ADMIN_AUDIT_EVENT_BODY
};

/// One administrative audit event to append: the encoded SEAM-18 `AuditEvent` bytes (`nv_stx_telemetry::audit::encode`),
/// stored verbatim as the AuditEvent `0x20` body.
#[derive(Clone, PartialEq, Eq)]
pub struct AdminAuditDraft {
    event: Vec<u8>,
}

impl core::fmt::Debug for AdminAuditDraft {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        // an audit record names actors and targets: only the length is rendered
        f.debug_struct("AdminAuditDraft")
            .field("len", &self.event.len())
            .finish()
    }
}

impl AdminAuditDraft {
    /// The draft of the encoded event `event`; its bound is checked by [`append_admin_audit`], before any read.
    #[must_use]
    pub fn new(event: Vec<u8>) -> Self {
        Self { event }
    }

    /// The event's length in bytes.
    #[must_use]
    pub fn len(&self) -> usize {
        self.event.len()
    }

    /// Whether the event is empty (never appendable).
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.event.is_empty()
    }
}

/// Where an appended event sits, and the reserve tier the stream was in when it was admitted (`Normal` or `Warn`).
/// The position holds only once the caller's transaction commits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AdminAuditPosition {
    /// Always [`T2_PARTITION`].
    pub partition: u16,
    /// The event's seq (the head's `next_seq` before the append).
    pub seq: u64,
    /// The unsealed events before this one.
    pub lag: u64,
    /// `tier_of(lag, T2_HEAD_BUDGET)`: `Normal` or `Warn` (the floors are refused).
    pub tier: ReserveTier,
}

fn corruption(why: &'static str) -> MdError {
    MdCodecError::ValueMalformed(why).into()
}

/// The `last_audit_seq` of the newest T2 batch `bytes`, stored at `key` under `scope`: decoded by SEAM-18's batch
/// decoder (only a canonical, valid batch decodes) and held to its row: stream kind T2, the scope's own Administrative
/// stream (a tenant's, or the system's), the row's partition and `batch_seq`, and a head range.
///
/// # Errors
/// `MD_VALUE_MALFORMED` for a batch that does not decode or does not belong to its row.
fn sealed_through_of(
    scope: &MetadataScope,
    key: &AdminAuditBatchKey,
    bytes: &[u8],
) -> Result<u64, MdError> {
    // SEAM-18 INV-TEL-05: the stored bytes are read through the one batch decoder, never re-encoded
    let b = decode_batch(bytes).map_err(|_| corruption("admin audit batch does not decode"))?;
    let stream = b
        .stream
        .as_ref()
        .ok_or_else(|| corruption("admin audit batch names no stream"))?;
    let scope_ok = stream
        .scope
        .as_ref()
        .is_some_and(|s| match scope.tenant_id() {
            Some(t) => s.kind == ScopeKind::Tenant as i32 && s.tenant_id.as_slice() == t.as_bytes(),
            None => s.kind == ScopeKind::System as i32,
        });
    let head = match b.source_range.as_ref().and_then(|r| r.range.as_ref()) {
        Some(source_range::Range::Head(h)) => Some(h),
        _ => None,
    };
    if stream.stream_kind != StreamKind::T2 as i32
        || !scope_ok
        || stream.partition.as_slice() != key.partition.to_be_bytes()
        || b.batch_seq != key.batch_seq
        || head.is_none_or(|h| h.partition != u32::from(key.partition))
    {
        return Err(corruption("admin audit batch does not belong to its row"));
    }
    Ok(b.last_audit_seq)
}

/// Appends `draft` to the T2 administrative audit stream of `scope` inside the caller's open transaction `txn`
/// (module docs for the order). Durability is the caller's commit; on any `Err` the caller rolls back.
///
/// # Errors
/// - `MD_SCOPE_VIOLATION`: `scope` is not an `AdminAudit` scope of an Administrative, namespace-free scope (review M2),
///   before anything is read.
/// - `MD_VALUE_MALFORMED` for an empty draft, `MD_BOUND_EXCEEDED` for one above [`MAX_ADMIN_AUDIT_DRAFT`] (review M5),
///   before anything is read.
/// - `TEL_AUDIT_RESERVE_FULL`: the head lag is at SEAM-18 §3.9's `mutation-floor` or `recovery-floor`; nothing written.
///   Both floors refuse every caller in slice 1: the recovery-role and reserve-relief exemption at `recovery-floor`
///   (§3.9; the note's "Recovery floor") is a later slice, decided from the verified principal.
/// - `MD_VALUE_MALFORMED`: the newest batch does not decode or does not belong to its row, or it seals past the head
///   (review L2: `sealed_through > next_seq - 1`); a stored head that fails decode. Nothing written.
/// - `MD_BOUND_EXCEEDED`: the head's seq is exhausted.
/// - the transaction's read and write errors (the store's failure class, `MD_CONFLICT`).
pub async fn append_admin_audit<T: GuardedTxn>(
    txn: &mut T,
    scope: &MetadataScope,
    draft: AdminAuditDraft,
) -> Result<AdminAuditPosition, MdError> {
    append_admin_audits(txn, scope, vec![draft])
        .await?
        .pop()
        .ok_or_else(|| corruption("admin audit append placed no event"))
}

/// (S4.19 T3 multi-namespace user grant) Appends `drafts`, in order, at consecutive seqs of the T2 stream of `scope`
/// inside the caller's open transaction, reading and moving the head ONCE (so a transaction never reads its own
/// unflushed head): [`append_admin_audit`]'s checks and order for every draft, the reserve floor judged at the LAST
/// event's lag (any event at a floor and nothing is written). One position per draft.
///
/// # Errors
/// As [`append_admin_audit`]; `MD_VALUE_MALFORMED` for no draft.
pub async fn append_admin_audits<T: GuardedTxn>(
    txn: &mut T,
    scope: &MetadataScope,
    drafts: Vec<AdminAuditDraft>,
) -> Result<Vec<AdminAuditPosition>, MdError> {
    // (a) SEAM-03 INV-MD-02: (review M2) only the AdminAudit purpose appends, and only on an Administrative,
    // namespace-free scope (a tenant's or the system's): the purpose on a namespace scope is refused too. (S2.7 task 3
    // slice 1, nv-stx3's T2 ruling) InstallationAdmin appends its own event in its own transaction, with the same rights.
    // (S4.2-B, WP-D3-02 task 5) A tenant target's LimitsAdmin scope also appends, its tenant's change's T2 event in the
    // change's own transaction; a namespace target's LimitsAdmin scope (T1) and every other purpose stay refused.
    // (S4.19 T3 user grant) A tenant user target's (TenantUser) also appends, its user grant's T2 event (audit code 126).
    // (S4.2-C) The System grant's scope also appends, the System stream's event of its one binding, in the grant's own
    // transaction
    // (S3.6 slice 1a) And the tenant create's scope, the System stream's event of its one new tenant, in the create's own
    // transaction
    if !matches!(
        scope.purpose(),
        ScopePurpose::AdminAudit | ScopePurpose::InstallationAdmin
    ) && !is_tenant_limits_admin(scope)
        && !is_tenant_user_limits_admin(scope)
        && !is_system_role_binding_admin(scope)
        && nv_stx_metadata::admin_audit::created_tenant(scope).is_none()
        // (S3.6 slice 1b) and the namespace create's, the System stream's event of its one new namespace
        && nv_stx_metadata::admin_audit::created_namespace(scope).is_none()
        // (S4.10 P2 (b)) and the credential-reset issue's, the System stream's event of its one reset
        && nv_stx_metadata::admin_audit::reset_issuer(scope).is_none()
    {
        return Err(NvStxError::builder(md::MD_SCOPE_VIOLATION).build());
    }
    admin_scope_of(scope)?;
    // (b) SEAM-18 INV-TEL-05: (review M5) an event no batch could carry would wedge the stream behind it
    if drafts.is_empty() {
        return Err(corruption("no admin audit draft"));
    }
    let mut events = Vec::with_capacity(drafts.len());
    for draft in drafts {
        if draft.is_empty() {
            return Err(corruption("admin audit draft is empty"));
        }
        if draft.len() > MAX_ADMIN_AUDIT_DRAFT {
            return Err(
                MdCodecError::BoundExceeded("admin audit draft above the batch budget").into(),
            );
        }
        events.push(AdminAuditEvent::new(draft.event)?);
    }
    let extra = u64::try_from(events.len().saturating_sub(1))
        .map_err(|_| MdCodecError::BoundExceeded("admin audit drafts above u64"))?;
    // (c) the head, locked: concurrent appends serialise here, so the seq is gap-free and never shared
    let head_key = AdminAuditHeadKey {
        partition: T2_PARTITION,
    };
    let head = txn.get_for_update::<AdminAuditHead>(&head_key).await?;
    let (next_seq, head_revision) = match &head {
        None => (1, None),
        Some(v) => (v.record.next_seq, Some(v.revision)),
    };
    let appended = next_seq
        .checked_sub(1)
        .ok_or_else(|| corruption("admin audit head next_seq is 0"))?;
    // (d) the newest batch, a snapshot read (never locked: mutators never serialise with the sealer)
    let sealed_through = match txn.last_admin_audit_batch(T2_PARTITION).await? {
        None => 0,
        Some((key, batch)) => sealed_through_of(scope, &key, batch.as_bytes())?,
    };
    // (review L2) a batch that seals past the head is corruption, never a negative lag
    let lag = appended
        .checked_sub(sealed_through)
        .ok_or_else(|| corruption("admin audit batch seals past the head"))?;
    // (e) SEAM-18 INV-TEL-02: §3.9's one classifier and floors, at the last event's lag (the highest); at either floor
    // nothing is written
    let last_lag = lag
        .checked_add(extra)
        .ok_or(MdCodecError::BoundExceeded("admin audit lag exhausted"))?;
    if matches!(
        tier_of(last_lag, T2_HEAD_BUDGET),
        ReserveTier::MutationFloor | ReserveTier::RecoveryFloor
    ) {
        return Err(NvStxError::builder(tel::TEL_AUDIT_RESERVE_FULL).build());
    }
    // (f) each event at its seq from next_seq, inserted only if absent, and the head moved once by compare-and-set
    let following = next_seq
        .checked_add(extra)
        .and_then(|s| s.checked_add(1))
        .ok_or(MdCodecError::BoundExceeded("admin audit seq exhausted"))?;
    let mut out = Vec::with_capacity(events.len());
    for (k, event) in (0u64..).zip(events) {
        let (seq, lag) = (next_seq.saturating_add(k), lag.saturating_add(k));
        txn.put_if_revision(
            &AdminAuditEventKey {
                partition: T2_PARTITION,
                seq,
            },
            &event,
            None,
        )?;
        out.push(AdminAuditPosition {
            partition: T2_PARTITION,
            seq,
            lag,
            tier: tier_of(lag, T2_HEAD_BUDGET),
        });
    }
    txn.put_if_revision(
        &head_key,
        &AdminAuditHead {
            next_seq: following,
        },
        head_revision,
    )?;
    Ok(out)
}

#[cfg(test)]
#[path = "audit_t2_tests.rs"]
mod tests;
