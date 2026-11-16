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

use nv_stx_errors::{NvStxError, auz, dm, err};
use nv_stx_metadata::authority::{FAMILY_PRINCIPAL, MdError};
use nv_stx_metadata::key::{AdminScope, KeyBuf};
use nv_stx_metadata::records::cluster_membership::{
    ClusterMembership, DeclareStep, check_admin_change, cluster_membership_key, declared_record,
    decode_cluster_membership, encode_cluster_membership,
};
use nv_stx_metadata::records::cluster_session::{PRINCIPAL_ACTIVE, PrincipalRecord};
use nv_stx_metadata::records::idempotency::{
    IdempotencyRecord, decode_system_idempotency, encode_system_idempotency, system_idempotency_key,
};
use nv_stx_types::id::{CommitId, NodeId, PrincipalId};
use tikv_client::{CheckLevel, TimestampExt, TransactionOptions};

use super::{PolicySnapshot, TikvAuthority, decode_record, map_client_error};
use crate::membership_audit::{DeclareAuditIds, Writes, declare_event, infra_append, infra_head};

/// The route's registry operation (SEAM-17), recorded in the `0x0B` record.
pub const DECLARE_OPERATION: &str = "system.membership.members.declare";

/// One declare, as storage's SCC handler checked it (fields 4, 9 and 14 of the dispatch, the `If-Match` and the node).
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

/// A committed (or replayed) declare.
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
    /// `true`: the record changed (created, or the node appended); `false` for a no-op or a replay.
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

/// The pure half of [`TikvAuthority::declare_cluster_member`] over the values its transaction read locked (module
/// docs, steps 1-6): the outcome and the writes to put (none for a replay).
///
/// # Errors
/// `AUZ_DENIED`, `ERR_IDEMPOTENCY_KEY_REUSED`, `ERR_REVISION_CONFLICT`, `DM_ILLEGAL_TRANSITION`, `MD_SCOPE_VIOLATION`,
/// `TEL_AUDIT_RESERVE_FULL`, `MD_VALUE_MALFORMED` (a stored value that does not decode, never overwritten),
/// `MD_BOUND_EXCEEDED`; nothing is written on any of them.
pub(crate) fn declare_apply(
    read: &DeclareRead<'_>,
    d: &MemberDeclare<'_>,
) -> Result<(MemberDeclared, Writes), MdError> {
    system_admin_check(
        read.principal.0,
        read.principal.1,
        &d.actor,
        d.principal_state_generation,
    )?;
    // SEAM-17 INV-MGT-10: the replay comes before If-Match: the same key and digest answer the stored outcome
    if let Some(v) = read.idem.1 {
        let stored = decode_system_idempotency(read.idem.0, v)?;
        if stored.binding_digest.as_slice() != d.binding_digest.as_slice() {
            tracing::info!(
                "cluster membership declare: the key was used with another binding; refused"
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
    // SEAM-17 INV-MGT-11: a stale revision never applies ("r0" names no record)
    if rev != d.if_match {
        return Err(code(err::ERR_REVISION_CONFLICT));
    }
    let old = current.as_ref().map(|(r, _)| r);
    let node = d.node.as_bytes();
    let mut writes = Vec::new();
    let (record, revision, changed): (ClusterMembership, u64, bool) = match declared_record(
        old, node,
    ) {
        DeclareStep::Write(new) => {
            // SEAM-03 INV-MD-16: the management rule over the record this transaction read locked
            check_admin_change(old, &new)?;
            let next = rev.checked_add(1).ok_or_else(super::malformed)?;
            let value = encode_cluster_membership(read.record.0, &new, next)?;
            // SEAM-03 INV-MD-05: a writer never stores what the reader refuses
            decode_cluster_membership(read.record.0, &value)?;
            writes.push((read.record.0.to_vec(), value));
            (new, next, true)
        }
        DeclareStep::Unchanged => match current {
            Some((r, _)) => (r, rev, false),
            None => return Err(super::malformed()),
        },
        DeclareStep::OtherState(s) => {
            tracing::info!(state = ?s, "cluster membership declare: the node has an entry in another state; refused");
            return Err(code(dm::DM_ILLEGAL_TRANSITION));
        }
    };
    // SEAM-18 INV-TEL-02: the declare's record in the same writes, or no declare at all (R20, D3-b)
    let event = declare_event(node, d.actor.as_bytes(), record.cluster_epoch, d.audit)?;
    let (appended, audit_writes) = infra_append(read.head.0, read.head.1, read.row_at_next, event)?;
    writes.extend(audit_writes);
    let idem = IdempotencyRecord {
        actor_id: d.actor.as_bytes().to_vec(),
        key_fingerprint: d.key_fingerprint.to_vec(),
        binding_digest: d.binding_digest.to_vec(),
        operation: DECLARE_OPERATION.into(),
        status: 200,
        etag_revision: Some(revision),
        commit_id: d.commit.as_bytes().to_vec(),
        audit_event_id: d.audit.event_id.as_bytes().to_vec(),
        audit_partition: 0,
        audit_commit_order: appended.seq,
        committed_unix_ms: d.committed_unix_ms,
        resource_id: node.to_vec(),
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

    /// S6.23 M9-2 (module docs "Declare"): declares `d.node` for the cluster administrator `d.actor` in ONE pessimistic
    /// transaction, then [`declare_apply`]. An ambiguous commit names `d.commit`; the caller reconciles by its key.
    ///
    /// # Errors
    /// `ERR_MALFORMED_MESSAGE` for a `principal_state_generation` of 0 (before the transaction opens); as
    /// [`declare_apply`]; `MD_CONFLICT` for a racing writer; `MD_AMBIGUOUS_COMMIT`; the metadata store's.
    pub async fn declare_cluster_member(
        &self,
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
        let applied = declare_apply(
            &DeclareRead {
                principal: (&pkey, p.as_deref()),
                idem: (&ikey, i.as_deref()),
                record: (&rkey, r.as_deref()),
                head: (&hkey, h.as_deref()),
                row_at_next,
            },
            d,
        );
        let (outcome, writes) = match applied {
            Ok(a) => a,
            Err(e) => {
                let _ = txn.rollback().await;
                return Err(e);
            }
        };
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
