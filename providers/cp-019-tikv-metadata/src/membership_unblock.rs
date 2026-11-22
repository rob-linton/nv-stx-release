//! q163 = B (the operator's ruling of 20 November 2026, with the XO's details): CP-019's half of the automatic,
//! audited unblock of a dead disk's buckets. A released (Fenced) member keeps its pending bucket list (q162 C2), and
//! every other member refuses those buckets (retryable) until it returns. When it stays absent past storage's
//! `membership.unblock_after_ms` (default 24 h, observed by an Active survivor on TiKV time, as the release is), that
//! survivor expires the list here: the buckets serve again with no operator step, and the writes that reached only the
//! dead disk read as their older version (the q90 single-copy risk the operator accepted).
//!
//! - **The expiry** ([`TikvAuthority::expire_fenced_list`], pure halves [`list_expiry_step`] and [`list_expiry_apply`]):
//!   ONE pessimistic transaction reads locked the ClusterMembership `0x22` record, the victim's MemberLease `0x21` row,
//!   its NodeWindow `0x1B` rows in the bed namespaces asked, the infrastructure AuditHead `0x13` and the AuditEvent row
//!   at its `next_seq`. It writes only when the record is still at the revision the observer read, the lease and window
//!   rows still at the revisions it saw unchanged for the timeout, and the victim's entry still Fenced and listing:
//!   the entry's `pending_buckets` and `pending_all` cleared and nothing else
//!   ([`nv_stx_metadata::records::cluster_membership::expired_list_record`], M8's rule
//!   [`nv_stx_metadata::records::cluster_membership::check_list_expiry`]: the writer an Active member), with ONE
//!   LIST_EXPIRED `top.membership.changed` record ([`crate::membership_audit::list_expired_event`]) appended in the same
//!   writes. Both commit together or not at all; at the audit reserve's floor nothing is written
//!   (`TEL_AUDIT_RESERVE_FULL`).
//! - **Once per listing** (the idempotence): the record CAS is the key. A retry after a commit (or an unknown outcome
//!   that committed) reads another revision (`Changed`) or, over the new one, an entry that lists nothing
//!   (`NotAllowed`); a second member racing it waits on the record's lock and then reads the same. Neither writes a
//!   record, so the loss has exactly one. A failed or rolled-back attempt wrote nothing, record included, and its retry
//!   writes the one record. A returning victim changes its lease row (its rejoin) or its entry (its join), so an expiry
//!   racing a return is `Changed`, or commits first and the return finds its list empty.

use nv_stx_metadata::authority::{MdError, NodeWindowKey};
use nv_stx_metadata::error::MdCodecError;
use nv_stx_metadata::records::cluster_membership::{
    ClusterMembership, check_list_expiry, cluster_membership_key, decode_cluster_membership,
    encode_cluster_membership, expired_list_record,
};
use nv_stx_metadata::records::member_lease::{decode_member_lease, member_lease_key};
use nv_stx_metadata::records::node_window::NodeWindow;
use nv_stx_types::NamespaceScope;
use tikv_client::{CheckLevel, TimestampExt, TransactionOptions};

use super::{MemberActivity, ReleaseAudit, TikvAuthority, decode_record, map_client_error};
use crate::membership_audit::{ListExpiryFacts, Writes, infra_append, list_expired_event};

/// q163 = B: what [`TikvAuthority::expire_fenced_list`] did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ListExpiryOutcome {
    /// Committed: the victim's list is cleared and its one LIST_EXPIRED record written.
    Expired {
        /// The buckets the list named, ascending (empty with `all`).
        buckets: Vec<[u8; 16]>,
        /// The list was `pending_all`: every bucket.
        all: bool,
        /// The record's cluster epoch (unchanged by the expiry).
        cluster_epoch: u64,
        /// The seq of the LIST_EXPIRED record on the infrastructure T2 stream (partition 0).
        audit_seq: u64,
    },
    /// The record, the victim's lease row or a window row changed since the observation: nothing written.
    Changed,
    /// The victim's entry is absent, not Fenced, or lists nothing (its list already expired, or it returned and
    /// emptied it): nothing to expire, nothing written.
    NotAllowed,
}

/// q163 = B: the record decision of [`list_expiry_step`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ListExpiryStep {
    /// The record to write at the next revision, and the list it clears.
    Expire {
        /// `stored` with the victim's list cleared.
        record: ClusterMembership,
        /// The buckets the list named, ascending.
        buckets: Vec<[u8; 16]>,
        /// The list was `pending_all`.
        all: bool,
    },
    /// The record is absent or not at the expected revision.
    Changed,
    /// Nothing to expire ([`ListExpiryOutcome::NotAllowed`]).
    NotAllowed,
}

/// q163 = B (pure; the rule [`list_expiry_apply`] runs over the record it read locked, and test stand-ins over
/// theirs): `stored` (the record and its revision) with `victim`'s Fenced list expired by `writer`, only at revision
/// `expected`.
///
/// # Errors
/// `MD_SCOPE_VIOLATION` when M8's list-expiry rule refuses the writer (not an Active member, the victim itself, zero);
/// `MD_VALUE_MALFORMED` for a stored bucket that is not 16 bytes. Nothing is written on either.
pub fn list_expiry_step(
    stored: Option<(&ClusterMembership, u64)>,
    writer: &[u8; 16],
    victim: &[u8; 16],
    expected: u64,
) -> Result<ListExpiryStep, MdError> {
    let Some((old, rev)) = stored else {
        return Ok(ListExpiryStep::Changed);
    };
    // SEAM-03 INV-MD-16: written only over the revision its writer read
    if rev != expected {
        return Ok(ListExpiryStep::Changed);
    }
    let Some(record) = expired_list_record(old, victim) else {
        return Ok(ListExpiryStep::NotAllowed);
    };
    check_list_expiry(old, &record, writer, victim)?;
    let entry = old
        .member(victim)
        .ok_or(MdCodecError::ValueMalformed("the victim's entry vanished"))?;
    let buckets = entry
        .pending_buckets
        .iter()
        .map(|b| <[u8; 16]>::try_from(b.as_slice()))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| MdCodecError::ValueMalformed("a pending bucket is not 16 bytes"))?;
    Ok(ListExpiryStep::Expire {
        record,
        buckets,
        all: entry.pending_all,
    })
}

/// q163 = B: the pure half of [`TikvAuthority::expire_fenced_list`] over the values read locked: the record
/// (`(key, value)`), the victim's lease row and its window rows (`(scope, key, value)` per namespace), and the
/// infrastructure head `audit`. Refuses ([`ListExpiryOutcome::Changed`]) unless the lease and window rows are at
/// `seen`'s revisions, then decides by [`list_expiry_step`]; an expiry writes the record at the next revision and its
/// LIST_EXPIRED record at the head's `next_seq` (TSO `s`). `Changed` and `NotAllowed` write nothing, record included.
///
/// # Errors
/// `MD_SCOPE_VIOLATION` (M8), `MD_VALUE_MALFORMED` (a stored value that does not decode, never overwritten; a head
/// row already at `next_seq`), `TEL_AUDIT_RESERVE_FULL` (the head at SEAM-18 §3.9's mutation-floor: nothing written),
/// the codec's.
#[allow(clippy::too_many_arguments, clippy::type_complexity)]
pub(crate) fn list_expiry_apply(
    record: (&[u8], Option<&[u8]>),
    lease: (&[u8], Option<&[u8]>),
    windows: &[(NamespaceScope, Vec<u8>, Option<Vec<u8>>)],
    writer: &[u8; 16],
    victim: &[u8; 16],
    expected: u64,
    seen: (Option<u64>, Vec<Option<u64>>),
    s: u64,
    audit: &ReleaseAudit<'_>,
) -> Result<(ListExpiryOutcome, Writes), MdError> {
    let stored = record
        .1
        .map(|v| decode_cluster_membership(record.0, v))
        .transpose()?;
    let lease_rev = lease
        .1
        .map(|v| decode_member_lease(lease.0, v).map(|(_, r)| r))
        .transpose()?;
    let mut window_revs = Vec::with_capacity(windows.len());
    for (_, k, v) in windows {
        window_revs.push(
            v.as_deref()
                .map(|v| decode_record::<NodeWindow>(k, v).map(|r| r.revision))
                .transpose()?,
        );
    }
    // SEAM-03 INV-MD-16: written only over exactly what the observer saw unchanged for the timeout
    if (lease_rev, window_revs) != seen {
        return Ok((ListExpiryOutcome::Changed, Vec::new()));
    }
    let step = list_expiry_step(
        stored.as_ref().map(|(r, rev)| (r, *rev)),
        writer,
        victim,
        expected,
    )?;
    let (new, buckets, all) = match step {
        ListExpiryStep::Changed => return Ok((ListExpiryOutcome::Changed, Vec::new())),
        ListExpiryStep::NotAllowed => return Ok((ListExpiryOutcome::NotAllowed, Vec::new())),
        ListExpiryStep::Expire {
            record,
            buckets,
            all,
        } => (record, buckets, all),
    };
    let revision = expected
        .checked_add(1)
        .ok_or(MdCodecError::BoundExceeded("record revision exhausted"))?;
    let value = encode_cluster_membership(record.0, &new, revision)?;
    // SEAM-03 INV-MD-05: a writer never stores what the reader refuses
    decode_cluster_membership(record.0, &value)?;
    // SEAM-18 INV-TEL-02: the expiry's one record in the same writes, or no expiry at all
    let event = list_expired_event(
        &ListExpiryFacts {
            writer,
            victim,
            cluster_epoch: new.cluster_epoch,
            buckets: &buckets,
            all,
            expiry_tso: s,
        },
        audit.ids,
    )?;
    let (appended, audit_writes) = infra_append(
        audit.head.0,
        audit.head.1,
        audit.row_at_next,
        audit.sealed_through,
        event,
    )?;
    let mut writes = vec![(record.0.to_vec(), value)];
    writes.extend(audit_writes);
    Ok((
        ListExpiryOutcome::Expired {
            buckets,
            all,
            cluster_epoch: new.cluster_epoch,
            audit_seq: appended.seq,
        },
        writes,
    ))
}

impl TikvAuthority {
    /// q163 = B (module doc): expires the pending bucket list of the Fenced `victim` by `writer` (an Active member) in
    /// ONE pessimistic transaction, only when the record is still at `expected` and the victim's lease and window rows
    /// (in `namespaces`) are still at `seen`'s revisions; the list cleared and its one LIST_EXPIRED
    /// `top.membership.changed` record (event `ids`) appended commit together. An unknown commit outcome is the store's
    /// error: the caller's next pass re-reads (a committed expiry then reads `Changed` or `NotAllowed`).
    ///
    /// # Errors
    /// As [`list_expiry_apply`] (`TEL_AUDIT_RESERVE_FULL` included: nothing written); `MD_CONFLICT` for a racing
    /// writer; the metadata store's.
    pub async fn expire_fenced_list(
        &self,
        writer: nv_stx_types::id::NodeId,
        victim: nv_stx_types::id::NodeId,
        expected: u64,
        seen: &MemberActivity,
        namespaces: &[NamespaceScope],
        ids: &crate::membership_audit::ReleaseAuditIds,
    ) -> Result<ListExpiryOutcome, MdError> {
        use nv_stx_metadata::authority::NamespaceKey;
        use nv_stx_metadata::records::infra_audit::{
            INFRA_AUDIT_PARTITION, infra_audit_event_key, infra_audit_head_key,
        };
        if seen.windows.len() != namespaces.len() {
            return Err(MdCodecError::ValueMalformed("one window revision per namespace").into());
        }
        let rkey = cluster_membership_key()?;
        let hkey = infra_audit_head_key(INFRA_AUDIT_PARTITION)?;
        let lkey = member_lease_key(victim.as_bytes())?;
        let wkeys = namespaces
            .iter()
            .map(|s| NodeWindowKey { node: victim }.encode_in(s))
            .collect::<Result<Vec<_>, _>>()?;
        let active = self.gc_enter()?;
        let mut txn = self
            .client
            .begin_with_options(TransactionOptions::new_pessimistic().drop_check(CheckLevel::Warn))
            .await
            .map_err(|e| map_client_error(&e, None))?;
        let s = txn.start_timestamp().version();
        if let Some(a) = &active {
            a.started(s);
        }
        // the record, the victim's lease and window rows, then the audit head, all locked (the release's order)
        let mut read = Vec::with_capacity(3 + wkeys.len());
        for k in std::iter::once(&rkey)
            .chain([&lkey])
            .chain(&wkeys)
            .chain([&hkey])
        {
            match txn.get_for_update(k.clone()).await {
                Ok(v) => read.push(v),
                Err(e) => {
                    let _ = txn.rollback().await;
                    return Err(map_client_error(&e, None));
                }
            }
        }
        let head = read.pop().flatten();
        let next_seq = match crate::membership_audit::infra_head(&hkey, head.as_deref()) {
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
        let mut read = read.into_iter();
        let (r, l) = (read.next().flatten(), read.next().flatten());
        let windows: Vec<_> = namespaces
            .iter()
            .zip(wkeys)
            .zip(read)
            .map(|((s, k), v)| (*s, k, v))
            .collect();
        let applied = list_expiry_apply(
            (&rkey, r.as_deref()),
            (&lkey, l.as_deref()),
            &windows,
            writer.as_bytes(),
            victim.as_bytes(),
            expected,
            seen.revisions(),
            s,
            &ReleaseAudit {
                head: (&hkey, head.as_deref()),
                row_at_next,
                sealed_through,
                ids,
            },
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
                Err(map_client_error(&e, None))
            }
        }
    }
}

#[cfg(test)]
#[path = "membership_unblock_tests.rs"]
mod tests;
