//! S6.23 membership slice M2 (design rev 2 §3 M2, §3 M4 step 2): this process's own entry in the cluster's one
//! ClusterMembership `0x22` record (`nv_stx_metadata::records::cluster_membership`), on a bed.
//!
//! - **Seed.** A process that finds no record creates it from the bed source's `holders[]` as Declared-seeded members
//!   (cluster epoch 1, protocol floor [`MEMBERSHIP_PROTOCOL`], `created_on_empty` when the bed source names no
//!   namespace yet), with its own entry already Joining, in one CAS on absence. A loser (`MD_CONFLICT`) re-reads.
//! - **Join.** Otherwise it CASes its own entry to Joining with its lease generation (the writer lease's, this
//!   process's instance generation) and [`MEMBERSHIP_PROTOCOL`] at the revision it read; a node the seed does not name
//!   adds itself (the bed config it started from declared it). The CAS is retried on `MD_CONFLICT` with a bounded
//!   backoff ([`JOIN_TRIES`]); CP-019 runs the own-entry rule (M8) inside the transaction.
//! - **Before the first ack.** The writer lease is not held for an ack until the join committed
//!   (`super::writer_lease::WriterLease::require_join`): until then every one-sync PUT takes two-sync, counted (fail
//!   closed).
//!
//! No Active transition, no fencing and no lb in this slice; nothing reads the record's member set yet (the count
//! users move to it in slice M3).

use std::sync::Arc;
use std::time::Duration;

use nv_stx_errors::{NvStxError, md};
use nv_stx_metadata::records::cluster_membership::{ClusterMembership, Member, MemberState};
use nv_stx_types::id::NodeId;

use super::node_window::WindowClock;

/// This binary's membership protocol (design §3 M7): written on its own entry and as the floor of a record it creates.
pub(crate) const MEMBERSHIP_PROTOCOL: u32 = 1;
/// How many CAS attempts one join makes before it gives up until the next renewal.
pub(crate) const JOIN_TRIES: u32 = 5;
/// The first backoff after a conflict (doubled per attempt: 50, 100, 200, 400 ms).
pub(crate) const JOIN_BACKOFF: Duration = Duration::from_millis(50);

/// The two calls on the ClusterMembership record (CP-019 `bed_cluster_membership` / `bed_put_cluster_membership` on
/// the bed, [`MdMembership`]; a map in the tests).
pub(crate) trait MembershipPort: Send + Sync {
    /// The record and its revision; `None` when it does not exist.
    ///
    /// # Errors
    /// The store's.
    fn read(&self) -> Result<Option<(ClusterMembership, u64)>, NvStxError>;
    /// Writes `new` by `writer` over revision `expected` (`None`: absent); answers the new revision.
    ///
    /// # Errors
    /// `MD_CONFLICT` (another revision), `MD_SCOPE_VIOLATION` (not the writer's own entry), the store's.
    fn put(
        &self,
        writer: NodeId,
        expected: Option<u64>,
        new: &ClusterMembership,
    ) -> Result<u64, NvStxError>;
}

/// What the `writer-lease` thread joins with: the port and the bed's seed.
#[derive(Clone)]
pub(crate) struct Join {
    pub(crate) port: Arc<dyn MembershipPort>,
    /// The bed source's `holders[]`, in file order.
    pub(crate) holders: Vec<NodeId>,
    /// The bed source names no namespace yet (the record's `created_on_empty`).
    pub(crate) empty: bool,
}

impl core::fmt::Debug for Join {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Join")
            .field("holders", &self.holders.len())
            .field("empty", &self.empty)
            .finish_non_exhaustive()
    }
}

/// This node's own Joining entry at `generation`.
fn own_entry(node: NodeId, generation: u64) -> Member {
    Member {
        node: node.as_bytes().to_vec(),
        state: MemberState::Joining as i32,
        instance_generation: generation,
        protocol: MEMBERSHIP_PROTOCOL,
        fenced_at_generation: 0,
    }
}

/// The record this node writes over `stored` to join at `generation` (pure): a new record from the seed when there is
/// none (each holder once, Declared-seeded, this node Joining, appended when the seed does not name it), else `stored`
/// with this node's entry replaced or added. `None` when `stored` already holds this node Joining or Active at
/// `generation` and [`MEMBERSHIP_PROTOCOL`] (nothing to write).
pub(crate) fn joined_record(
    stored: Option<&ClusterMembership>,
    node: NodeId,
    generation: u64,
    holders: &[NodeId],
    empty: bool,
) -> Option<ClusterMembership> {
    let own = own_entry(node, generation);
    let Some(stored) = stored else {
        let mut members: Vec<Member> = Vec::new();
        for h in holders {
            if members.iter().any(|m| m.node.as_slice() == h.as_bytes()) {
                continue;
            }
            members.push(if *h == node {
                own.clone()
            } else {
                Member::seeded(*h.as_bytes())
            });
        }
        if !members.iter().any(|m| m.node.as_slice() == node.as_bytes()) {
            members.push(own);
        }
        return Some(ClusterMembership {
            cluster_epoch: 1,
            protocol_floor: MEMBERSHIP_PROTOCOL,
            created_on_empty: empty,
            members,
        });
    };
    if let Some(m) = stored.member(node.as_bytes())
        && m.instance_generation == generation
        && m.protocol == MEMBERSHIP_PROTOCOL
        && matches!(m.member_state(), MemberState::Joining | MemberState::Active)
    {
        return None;
    }
    let mut next = stored.clone();
    match next
        .members
        .iter_mut()
        .find(|m| m.node.as_slice() == node.as_bytes())
    {
        Some(m) => *m = own,
        None => next.members.push(own),
    }
    Some(next)
}

/// Joins `node` at `generation` through `join` (module doc): read, [`joined_record`], CAS at the revision read; a
/// conflict re-reads after a backoff on `clock`, at most [`JOIN_TRIES`] attempts.
///
/// # Errors
/// The last `MD_CONFLICT` after [`JOIN_TRIES`] attempts; any other refusal or store error at once (a fenced or removed
/// entry is refused `MD_SCOPE_VIOLATION` by the own-entry rule: this process then never acks one-sync).
pub(crate) fn join_once(
    join: &Join,
    node: NodeId,
    generation: u64,
    clock: &dyn WindowClock,
) -> Result<(), NvStxError> {
    let mut backoff = JOIN_BACKOFF;
    let mut last = NvStxError::builder(md::MD_CONFLICT).build();
    for attempt in 0..JOIN_TRIES {
        if attempt > 0 {
            clock.sleep(backoff);
            backoff = backoff.saturating_mul(2);
        }
        let stored = join.port.read()?;
        let Some(new) = joined_record(
            stored.as_ref().map(|(r, _)| r),
            node,
            generation,
            &join.holders,
            join.empty,
        ) else {
            return Ok(());
        };
        match join.port.put(node, stored.map(|(_, rev)| rev), &new) {
            Ok(_) => return Ok(()),
            Err(e) if e.code() == md::MD_CONFLICT => {
                tracing::debug!(
                    attempt,
                    "S6.23 M2: the membership CAS lost a race; re-reading"
                );
                last = e;
            }
            Err(e) => return Err(e),
        }
    }
    Err(last)
}

/// The bed's [`MembershipPort`]: CP-019's bed-only ClusterMembership calls on the bed metadata.
pub(crate) struct MdMembership {
    pub(crate) meta: crate::meta_serve::SharedAuthority,
    pub(crate) rt: tokio::runtime::Handle,
}

impl MembershipPort for MdMembership {
    fn read(&self) -> Result<Option<(ClusterMembership, u64)>, NvStxError> {
        self.rt
            .block_on(self.meta.authority().bed_cluster_membership())
    }

    fn put(
        &self,
        writer: NodeId,
        expected: Option<u64>,
        new: &ClusterMembership,
    ) -> Result<u64, NvStxError> {
        self.rt
            .block_on(self.meta.authority().bed_put_cluster_membership(
                writer,
                expected,
                new.clone(),
            ))
    }
}
