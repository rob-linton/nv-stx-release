//! S6.23 M9-2: CP-019's half of the cluster-membership management route (SEAM-17 `S/membership`, owner rulings R17-R21
//! of nv-stx3, R19 as amended to (A) and XO-approved, nv-stx's D3-b and its confirmation of the `0x0B` write, the XO's
//! audit code 113; 16 November 2026). The first system-scope cluster write: a cluster administrator (an Active system
//! principal on a cluster-authority session) reads the ClusterMembership `0x22` record and declares a node in it.
//!
//! - **Read** ([`TikvAuthority::cluster_membership_for`]): the caller's system Principal `0x04` row and the record, at
//!   one snapshot. The caller must be Active at the session's `principal_state_generation`, else `AUZ_DENIED`.
//! - **Declare** ([`TikvAuthority::declare_cluster_member`], pure half [`declare_apply`]): ONE pessimistic
//!   transaction reads locked the caller's `0x04` row, its system-scope AdminIdempotency `0x0B` record for the key
//!   fingerprint, the record, the infrastructure AuditHead `0x13` and the AuditEvent row at its `next_seq`. Then, in this
//!   order:
//!   1. the caller is an Active system principal at the session's generation (R18, interim), else `AUZ_DENIED`;
//!   2. a `0x0B` record for the key: the same binding digest answers its stored outcome and writes nothing (a replay,
//!      whatever the `If-Match` says now); another digest is `ERR_IDEMPOTENCY_KEY_REUSED`, nothing written;
//!   3. the `If-Match` revision against the record's (`0`: no record), else `ERR_REVISION_CONFLICT`, nothing written;
//!   4. the declare ([`declared_record`]): no record creates it (cluster epoch 1, floor 1, not created on empty); an
//!      absent node is appended as DeclaredApi at the next revision; a node already DeclaredApi changes nothing (no
//!      revision bump); a node in any other state is `DM_ILLEGAL_TRANSITION`, nothing written. Every write passes
//!      [`check_admin_change`] (`MD_SCOPE_VIOLATION`);
//!   5. one DECLARED `top.membership.changed` record appended to the infrastructure T2 stream
//!      ([`crate::membership_audit::infra_append`]); at the reserve floors `TEL_AUDIT_RESERVE_FULL` and nothing written;
//!   6. the `0x0B` record of the outcome (200, the revision, the audit row's event ID and seq, the node).
//!
//!   The `0x22`, `0x12`/`0x13` and `0x0B` writes commit together or not at all; a no-op writes `0x0B` and the audit
//!   row, so its answer carries an `audit_ref` too.
//!
//! - **Drain and remove** (S6.23 M9-2b; nv-stx3's R28, the XO's audit codes 114 and 115, nv-stx's SEAM-03 conditions
//!   of 16 November 2026; [`TikvAuthority::cluster_member_admin`], pure half [`admin_apply`]): the same transaction and
//!   steps 1-6, with the operation's own step ([`admin_record`]): drain (`system.membership.members.drain`, status
//!   DRAINING, action 114) moves an Active or Joining entry to Draining with the cluster epoch + 1, and refuses the last
//!   Active member, counted over the record this transaction read locked (R28 (e)); remove
//!   (`system.membership.members.remove`, status REMOVED, action 115) moves a Drained, Fenced or DeclaredApi entry to a
//!   Removed tombstone. For both, `If-Match` `"r0"` (0) is `ERR_REVISION_CONFLICT` (there is no entry to move), no
//!   entry for the node is `ERR_CONCEALED_NOT_FOUND`, any other state `DM_ILLEGAL_TRANSITION`; a node already in the
//!   target state is a no-op (no revision bump, its `0x0B` and audit row written).
//! - **The member bound** (nv-stx's condition 4a): Removed tombstones count toward the 256 members; a declare at the
//!   bound is `MD_BOUND_EXCEEDED` with a [`MembershipDetail`] naming the tombstone count, nothing written.

use nv_stx_errors::{NvStxError, auz, dm, err, md};
use nv_stx_metadata::authority::{FAMILY_PRINCIPAL, MdError};
use nv_stx_metadata::key::{AdminScope, KeyBuf};
use nv_stx_metadata::records::cluster_membership::{
    AdminOp, AdminStep, ClusterMembership, MEMBERS_MAX, MemberState, admin_record,
    check_admin_change, cluster_membership_key, decode_cluster_membership,
    encode_cluster_membership,
};
use nv_stx_metadata::records::cluster_session::{PRINCIPAL_ACTIVE, PrincipalRecord};
use nv_stx_metadata::records::idempotency::{
    IdempotencyRecord, decode_system_idempotency, encode_system_idempotency, system_idempotency_key,
};
use nv_stx_types::id::{CommitId, NodeId, PrincipalId};
use tikv_client::{CheckLevel, TimestampExt, TransactionOptions};

use super::{PolicySnapshot, TikvAuthority, decode_record, map_client_error};
use crate::membership_audit::{
    ACTION_MEMBERSHIP_DECLARE, ACTION_MEMBERSHIP_DRAIN, ACTION_MEMBERSHIP_REMOVE, DeclareAuditIds,
    Writes, admin_event, infra_append, infra_head,
};
use nv_stx_telemetry::audit::proto::TopMembershipStatus;

/// The route's registry operation (SEAM-17), recorded in the `0x0B` record.
pub const DECLARE_OPERATION: &str = "system.membership.members.declare";
/// S6.23 M9-2b: the drain route's registry operation, recorded in its `0x0B` record.
pub const DRAIN_OPERATION: &str = "system.membership.members.drain";
/// S6.23 M9-2b: the remove route's registry operation, recorded in its `0x0B` record.
pub const REMOVE_OPERATION: &str = "system.membership.members.remove";

/// S6.23 M9-2b: `op`'s registry operation, audit status and MGT action code.
#[must_use]
pub fn op_facts(op: AdminOp) -> (&'static str, TopMembershipStatus, u32) {
    match op {
        AdminOp::Declare => (
            DECLARE_OPERATION,
            TopMembershipStatus::Declared,
            ACTION_MEMBERSHIP_DECLARE,
        ),
        AdminOp::Drain => (
            DRAIN_OPERATION,
            TopMembershipStatus::Draining,
            ACTION_MEMBERSHIP_DRAIN,
        ),
        AdminOp::Remove => (
            REMOVE_OPERATION,
            TopMembershipStatus::Removed,
            ACTION_MEMBERSHIP_REMOVE,
        ),
    }
}

/// S6.23 M9-2b: the detail a refusal carries for its problem document (R28 (e)'s "the last Active member", nv-stx's
/// condition 4a's tombstone count), attached as the error's in-process source; storage renders it as the problem's
/// `detail`. Never a secret: node states and counts only.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MembershipDetail(pub String);

impl core::fmt::Display for MembershipDetail {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for MembershipDetail {}

/// The detail of `e`, if CP-019 attached one ([`MembershipDetail`]).
#[must_use]
pub fn membership_detail(e: &NvStxError) -> Option<&str> {
    std::error::Error::source(e)
        .and_then(|s| s.downcast_ref::<MembershipDetail>())
        .map(|d| d.0.as_str())
}

/// One declare, drain or remove, as storage's SCC handler checked it (fields 4, 9 and 14 of the dispatch, the
/// `If-Match` and the node).
#[derive(Clone, Copy, Debug)]
pub struct MemberDeclare<'a> {
    /// The dispatch's principal (field 4): the system principal acting.
    pub actor: PrincipalId,
    /// Field 14: the Principal `0x04` `state_generation` its cluster session was verified at; 0 is refused.
    pub principal_state_generation: u64,
    /// Field 9: the SEAM-20 key fingerprint.
    pub key_fingerprint: [u8; 8],
    /// Field 9: the SEAM-20 binding digest a replay compares.
    pub binding_digest: [u8; 32],
    /// The `If-Match` revision of the record; 0 names no record (`"r0"`).
    pub if_match: u64,
    /// The node declared.
    pub node: NodeId,
    /// This declare's CommitId (storage-kernel minted), recorded in the `0x0B` record and named by an ambiguous commit.
    pub commit: CommitId,
    /// When the writer commits (advisory), Unix ms, > 0.
    pub committed_unix_ms: i64,
    /// The DECLARED record's IDs and source.
    pub audit: &'a DeclareAuditIds,
}

/// A committed (or replayed) declare, drain or remove.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MemberDeclared {
    /// The record revision the answer names (the route's `"r<revision>"`), at least 1.
    pub revision: u64,
    /// The DECLARED record's SEAM-18 event ID.
    pub audit_event_id: [u8; 16],
    /// That record's seq on the infrastructure stream (partition 0).
    pub audit_seq: u64,
    /// `true`: the stored outcome of an earlier commit under the same key and digest; nothing was written now.
    pub replayed: bool,
    /// `true`: the record changed (created, the node appended, drained or removed); `false` for a no-op or a replay.
    pub changed: bool,
}

/// The values the declare's transaction read locked, each `(key, stored value)`.
#[derive(Clone, Copy, Debug)]
pub(crate) struct DeclareRead<'a> {
    pub(crate) principal: (&'a [u8], Option<&'a [u8]>),
    pub(crate) idem: (&'a [u8], Option<&'a [u8]>),
    pub(crate) record: (&'a [u8], Option<&'a [u8]>),
    pub(crate) head: (&'a [u8], Option<&'a [u8]>),
    /// Whether the AuditEvent row at the head's `next_seq` exists.
    pub(crate) row_at_next: bool,
    /// OD-TEL-24: the newest infrastructure batch's `last_audit_seq` (snapshot-read, never locked).
    pub(crate) sealed_through: u64,
}

fn code(c: nv_stx_errors::ErrorCode) -> MdError {
    NvStxError::builder(c).build()
}

/// The system-home Principal `0x04` key of `actor` (`<administrative> 00 04 <principal_id>`).
///
/// # Errors
/// The key codec's.
pub(crate) fn system_principal_key(actor: &PrincipalId) -> Result<Vec<u8>, MdError> {
    let mut k = KeyBuf::administrative(AdminScope::System, FAMILY_PRINCIPAL)?;
    k.id(actor.as_bytes())?;
    Ok(k.finish()?)
}

/// R18 (interim): the stored `0x04` row of `actor` is an Active system principal (no home tenant) at exactly the
/// session's `principal_state_generation`.
///
/// # Errors
/// `AUZ_DENIED` for every way it fails (no row, a row that does not decode, another state, home or generation), never a
/// code that tells them apart.
pub(crate) fn system_admin_check(
    key: &[u8],
    stored: Option<&[u8]>,
    actor: &PrincipalId,
    principal_state_generation: u64,
) -> Result<(), MdError> {
    // SEAM-17 INV-MGT-45: (R18 interim, nv-stx3, 16 November 2026; the SEAM-14 cluster-admin role ruling is owed) the
    // cluster administrator is the Active system principal at its session's generation, re-read in this transaction
    let admin = stored
        .and_then(|v| decode_record::<PrincipalRecord>(key, v).ok())
        .is_some_and(|p| {
            let p = p.record;
            p.state == PRINCIPAL_ACTIVE
                && p.state_generation == principal_state_generation
                && p.principal_id.as_slice() == actor.as_bytes().as_slice()
                && p.home_tenant_id.is_empty()
        });
    if admin {
        Ok(())
    } else {
        tracing::info!(
            "cluster membership: the caller is not an Active system principal at its session's generation; refused"
        );
        Err(code(auz::AUZ_DENIED))
    }
}

pub(crate) fn detailed(c: nv_stx_errors::ErrorCode, detail: String) -> MdError {
    NvStxError::builder(c)
        .source(MembershipDetail(detail))
        .build()
}

/// The pure half of [`TikvAuthority::cluster_member_admin`] for `op` over the values its transaction read locked
/// (module docs, steps 1-6): the outcome and the writes to put (none for a replay).
///
/// # Errors
/// `AUZ_DENIED`, `ERR_IDEMPOTENCY_KEY_REUSED`, `ERR_REVISION_CONFLICT`, `ERR_CONCEALED_NOT_FOUND` (drain, remove),
/// `DM_ILLEGAL_TRANSITION`, `MD_SCOPE_VIOLATION`, `TEL_AUDIT_RESERVE_FULL`, `MD_VALUE_MALFORMED` (a stored value that
/// does not decode, never overwritten), `MD_BOUND_EXCEEDED`; nothing is written on any of them.
pub(crate) fn admin_apply(
    op: AdminOp,
    read: &DeclareRead<'_>,
    d: &MemberDeclare<'_>,
) -> Result<(MemberDeclared, Writes), MdError> {
    let (operation, status, action) = op_facts(op);
    system_admin_check(
        read.principal.0,
        read.principal.1,
        &d.actor,
        d.principal_state_generation,
    )?;
    // SEAM-17 INV-MGT-10: the replay comes before If-Match: the same key and digest answer the stored outcome; the
    // digest binds the operation (a declare's key on a drain is another binding), and so does the stored record
    if let Some(v) = read.idem.1 {
        let stored = decode_system_idempotency(read.idem.0, v)?;
        if stored.binding_digest.as_slice() != d.binding_digest.as_slice()
            || stored.operation != operation
        {
            tracing::info!(
                operation,
                "cluster membership: the key was used with another binding; refused"
            );
            return Err(code(err::ERR_IDEMPOTENCY_KEY_REUSED));
        }
        let audit_event_id =
            <[u8; 16]>::try_from(stored.audit_event_id.as_slice()).map_err(|_| {
                MdError::from(nv_stx_metadata::error::MdCodecError::ValueMalformed(
                    "idempotency audit_event_id",
                ))
            })?;
        let revision = stored.etag_revision.ok_or_else(super::malformed)?;
        return Ok((
            MemberDeclared {
                revision,
                audit_event_id,
                audit_seq: stored.audit_commit_order,
                replayed: true,
                changed: false,
            },
            Vec::new(),
        ));
    }
    let current = read
        .record
        .1
        .map(|v| decode_cluster_membership(read.record.0, v))
        .transpose()?;
    let rev = current.as_ref().map_or(0, |(_, r)| *r);
    // SEAM-17 INV-MGT-11: a stale revision never applies ("r0" names no record, which a declare alone may create; a
    // drain or remove always names an existing record's revision, R28)
    if rev != d.if_match || (op != AdminOp::Declare && d.if_match == 0) {
        return Err(code(err::ERR_REVISION_CONFLICT));
    }
    let old = current.as_ref().map(|(r, _)| r);
    let node = d.node.as_bytes();
    let mut writes = Vec::new();
    let (record, revision, changed): (ClusterMembership, u64, bool) = match admin_record(
        op, old, node,
    ) {
        AdminStep::Write(new) => {
            // SEAM-03 INV-MD-08: (condition 4a) Removed tombstones count toward the bound: refused, never silently
            if new.members.len() > MEMBERS_MAX {
                let tombstones = new
                    .members
                    .iter()
                    .filter(|m| m.member_state() == MemberState::Removed)
                    .count();
                tracing::info!(
                    tombstones,
                    "cluster membership declare: the record is at its member bound; refused"
                );
                return Err(detailed(
                    md::MD_BOUND_EXCEEDED,
                    format!(
                        "the record holds {MEMBERS_MAX} members, {tombstones} of them Removed tombstones"
                    ),
                ));
            }
            // SEAM-03 INV-MD-16: the management rule (op-exact) over the record this transaction read locked
            check_admin_change(old, &new, op, node)?;
            let next = rev.checked_add(1).ok_or_else(super::malformed)?;
            let value = encode_cluster_membership(read.record.0, &new, next)?;
            // SEAM-03 INV-MD-05: a writer never stores what the reader refuses
            decode_cluster_membership(read.record.0, &value)?;
            writes.push((read.record.0.to_vec(), value));
            (new, next, true)
        }
        AdminStep::Unchanged => match current {
            Some((r, _)) => (r, rev, false),
            None => return Err(super::malformed()),
        },
        AdminStep::OtherState(s) => {
            tracing::info!(operation, state = ?s, "cluster membership: the node has an entry in another state; refused");
            return Err(code(dm::DM_ILLEGAL_TRANSITION));
        }
        AdminStep::Absent => {
            tracing::info!(
                operation,
                "cluster membership: the record names no such node; refused"
            );
            return Err(code(err::ERR_CONCEALED_NOT_FOUND));
        }
        AdminStep::LastActive => {
            tracing::info!(
                operation,
                "cluster membership drain: the node is the last Active member; refused"
            );
            return Err(detailed(
                dm::DM_ILLEGAL_TRANSITION,
                "the last Active member".to_owned(),
            ));
        }
        // q162 C2 (C1 review M2): `REMOVE_UNBLOCKS_LISTED_FENCED` off, kept by q163 = B (the list expires on its own)
        AdminStep::StillListed => {
            tracing::info!(
                operation,
                "cluster membership remove: the Fenced node still lists pending buckets (acked writes it may hold \
                 unpublished); refused, those buckets stay read-refused until it returns or its list expires after \
                 membership.unblock_after_ms (audited), and the remove is allowed from then on"
            );
            return Err(detailed(
                dm::DM_ILLEGAL_TRANSITION,
                "a Fenced member that still lists pending buckets".to_owned(),
            ));
        }
    };
    // SEAM-18 INV-TEL-02: the operation's record in the same writes, or no change at all (R20, D3-b, R28)
    let event = admin_event(
        status,
        action,
        node,
        d.actor.as_bytes(),
        record.cluster_epoch,
        d.audit,
    )?;
    let (appended, audit_writes) = infra_append(
        read.head.0,
        read.head.1,
        read.row_at_next,
        read.sealed_through,
        event,
    )?;
    writes.extend(audit_writes);
    let idem = IdempotencyRecord {
        actor_id: d.actor.as_bytes().to_vec(),
        key_fingerprint: d.key_fingerprint.to_vec(),
        binding_digest: d.binding_digest.to_vec(),
        operation: operation.into(),
        status: 200,
        etag_revision: Some(revision),
        commit_id: d.commit.as_bytes().to_vec(),
        audit_event_id: d.audit.event_id.as_bytes().to_vec(),
        audit_partition: 0,
        audit_commit_order: appended.seq,
        committed_unix_ms: d.committed_unix_ms,
        resource_id: node.to_vec(),
        answer: Vec::new(),
    };
    writes.push((
        read.idem.0.to_vec(),
        encode_system_idempotency(read.idem.0, &idem)?,
    ));
    Ok((
        MemberDeclared {
            revision,
            audit_event_id: *d.audit.event_id.as_bytes(),
            audit_seq: appended.seq,
            replayed: false,
            changed,
        },
        writes,
    ))
}

impl TikvAuthority {
    /// S6.23 M9-2 (module docs "Read"): the ClusterMembership record and its revision for a cluster administrator,
    /// read at one fresh snapshot with the caller's system `0x04` row; `None` when no record exists yet.
    ///
    /// # Errors
    /// `ERR_MALFORMED_MESSAGE` for a `principal_state_generation` of 0 (before any read); `AUZ_DENIED`
    /// ([`system_admin_check`]); a record that does not decode; the metadata store's.
    pub async fn cluster_membership_for(
        &self,
        actor: PrincipalId,
        principal_state_generation: u64,
    ) -> Result<Option<(ClusterMembership, u64)>, MdError> {
        if principal_state_generation == 0 {
            return Err(code(err::ERR_MALFORMED_MESSAGE));
        }
        let pkey = system_principal_key(&actor)?;
        let rkey = cluster_membership_key()?;
        let (_, mut snap) = self.snapshot_at(None).await?;
        let p = PolicySnapshot::get(&mut snap, pkey.clone()).await?;
        system_admin_check(&pkey, p.as_deref(), &actor, principal_state_generation)?;
        match PolicySnapshot::get(&mut snap, rkey.clone()).await? {
            None => Ok(None),
            Some(v) => Ok(Some(decode_cluster_membership(&rkey, &v)?)),
        }
    }

    /// S6.23 M9-2 (module docs "Declare"): declares `d.node` for the cluster administrator `d.actor`
    /// ([`Self::cluster_member_admin`] with [`AdminOp::Declare`]).
    ///
    /// # Errors
    /// As [`Self::cluster_member_admin`].
    pub async fn declare_cluster_member(
        &self,
        d: &MemberDeclare<'_>,
    ) -> Result<MemberDeclared, MdError> {
        self.cluster_member_admin(AdminOp::Declare, d).await
    }

    /// S6.23 M9-2 (M9-2b: every [`AdminOp`]; module docs "Declare", "Drain and remove"): runs `op` on `d.node` for the
    /// cluster administrator `d.actor` in ONE pessimistic transaction, then [`admin_apply`]. An ambiguous commit names
    /// `d.commit`; the caller reconciles by its key.
    ///
    /// # Errors
    /// `ERR_MALFORMED_MESSAGE` for a `principal_state_generation` of 0 (before the transaction opens); as
    /// [`admin_apply`]; `MD_CONFLICT` for a racing writer; `MD_AMBIGUOUS_COMMIT`; the metadata store's.
    pub async fn cluster_member_admin(
        &self,
        op: AdminOp,
        d: &MemberDeclare<'_>,
    ) -> Result<MemberDeclared, MdError> {
        use nv_stx_metadata::records::infra_audit::{
            INFRA_AUDIT_PARTITION, infra_audit_event_key, infra_audit_head_key,
        };
        // SEAM-14 INV-AUZ-62: without the session's generation the check cannot run: fail closed before any read
        if d.principal_state_generation == 0 {
            return Err(code(err::ERR_MALFORMED_MESSAGE));
        }
        let pkey = system_principal_key(&d.actor)?;
        let ikey = system_idempotency_key(d.actor.as_bytes(), &d.key_fingerprint)?;
        let rkey = cluster_membership_key()?;
        let hkey = infra_audit_head_key(INFRA_AUDIT_PARTITION)?;
        let active = self.gc_enter()?;
        let mut txn = self
            .client
            .begin_with_options(TransactionOptions::new_pessimistic().drop_check(CheckLevel::Warn))
            .await
            .map_err(|e| map_client_error(&e, None))?;
        if let Some(a) = &active {
            a.started(txn.start_timestamp().version());
        }
        // the caller's row, its key's record, the membership record, then the infrastructure head: all locked, so a
        // concurrent declare, release or own-entry write serialises with this one
        let mut read = Vec::with_capacity(4);
        for k in [&pkey, &ikey, &rkey, &hkey] {
            match txn.get_for_update(k.clone()).await {
                Ok(v) => read.push(v),
                Err(e) => {
                    let _ = txn.rollback().await;
                    return Err(map_client_error(&e, None));
                }
            }
        }
        let [p, i, r, h] =
            <[Option<Vec<u8>>; 4]>::try_from(read).map_err(|_| super::malformed())?;
        let next_seq = match infra_head(&hkey, h.as_deref()) {
            Ok((n, _)) => n,
            Err(e) => {
                let _ = txn.rollback().await;
                return Err(e);
            }
        };
        let row_at_next = match infra_audit_event_key(INFRA_AUDIT_PARTITION, next_seq) {
            Ok(k) => match txn.get_for_update(k).await {
                Ok(v) => v.is_some(),
                Err(e) => {
                    let _ = txn.rollback().await;
                    return Err(map_client_error(&e, None));
                }
            },
            Err(e) => {
                let _ = txn.rollback().await;
                return Err(e.into());
            }
        };
        // OD-TEL-24: the newest infrastructure batch, a snapshot read (never locked)
        let sealed_through =
            match super::infra_seal::read_sealed_through(&mut txn, INFRA_AUDIT_PARTITION).await {
                Ok(s) => s,
                Err(e) => {
                    let _ = txn.rollback().await;
                    return Err(e);
                }
            };
        let applied = admin_apply(
            op,
            &DeclareRead {
                principal: (&pkey, p.as_deref()),
                idem: (&ikey, i.as_deref()),
                record: (&rkey, r.as_deref()),
                head: (&hkey, h.as_deref()),
                row_at_next,
                sealed_through,
            },
            d,
        );
        let (outcome, mut writes) = match applied {
            Ok(a) => a,
            Err(e) => {
                let _ = txn.rollback().await;
                return Err(e);
            }
        };
        // S6.23 (b2): a declare that adds the node's entry is an add under the S6.23 floor: the joiner's capabilities
        // row is checked (and its added_tso written) in this transaction, or nothing is written
        if op == AdminOp::Declare && outcome.changed && !outcome.replayed {
            let tso = txn.start_timestamp().version();
            match TikvAuthority::join_floor_writes(&mut txn, &[d.node.as_bytes().to_vec()], tso)
                .await
            {
                Ok(w) => writes.extend(w),
                Err(e) => {
                    let _ = txn.rollback().await;
                    return Err(e);
                }
            }
        }
        if writes.is_empty() {
            let _ = txn.rollback().await;
            return Ok(outcome);
        }
        for (k, v) in writes {
            if let Err(e) = txn.put(k, v).await {
                let _ = txn.rollback().await;
                return Err(map_client_error(&e, None));
            }
        }
        match txn.commit().await {
            Ok(_) => Ok(outcome),
            Err(e) => {
                let _ = txn.rollback().await;
                Err(map_client_error(&e, Some(&d.commit)))
            }
        }
    }
}

#[cfg(test)]
#[path = "membership_declare_tests.rs"]
mod tests;
