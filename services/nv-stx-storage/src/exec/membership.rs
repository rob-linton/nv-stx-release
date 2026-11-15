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
//! - **Active** (S6.23 M4, design rev 2 §3 M4 step 3, [`activate`]): once Joining, the `writer-lease` thread checks
//!   each pass, over the record it read, that every OTHER member in Joining, Active, Draining or Declared-seeded shows
//!   a LIVE MemberLease `0x21` row ([`LeaseWatch`]: its `(instance, generation, renew_seq)` seen to change within the
//!   row's `ttl_ms` on this node's own clock) and runs at least the record's `protocol_floor` (the member entry's
//!   `protocol`: the lease row carries none, and a declared entry carries 0, so a Declared-seeded member passes only
//!   once it joined); Fenced, Removed, Drained and Declared-api members pass. Then it CASes its own entry Joining ->
//!   Active at the revision read (one attempt per pass: a conflict or an unknown outcome is decided by the next pass's
//!   read). Active stays Active across renewals; a restart re-joins as Joining and re-checks. A failed record or lease
//!   read is not Active (fail closed) and costs the pass one batch read at most.
//! - **Serving while Joining** ([`Serving`]): a Declared-seeded member with no live lease is UNKNOWN (it may be a
//!   process from before the protocol, which lists nothing); while one is, or before the check could run, this node's
//!   cross-node barrier refuses (retryable 503, `NodeWindows::hold_for` and `fast_pass`), the members named in one WARN
//!   per change.
//! - **Max protocol** (M7): a record whose `protocol_floor` is above [`MEMBERSHIP_PROTOCOL`] is never joined nor acked
//!   on (`MD_SCHEMA_TOO_NEW`, one ERROR line): two-sync, and cross-node reads 503 as with an unreadable record.
//!
//! No fencing and no lb in this slice.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use nv_stx_errors::{NvStxError, md};
use nv_stx_metadata::records::cluster_membership::{ClusterMembership, Member, MemberState};
use nv_stx_metadata::records::member_lease::MemberLease;
use nv_stx_types::id::NodeId;

use super::node_window::WindowClock;
use super::writer_lease::WriterLease;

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
    /// S6.23 M4: the MemberLease rows of `nodes`, in order, read at one snapshot (`None`: no row).
    ///
    /// # Errors
    /// The store's.
    fn leases(&self, nodes: &[NodeId]) -> Result<Vec<Option<MemberLease>>, NvStxError>;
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
/// `MD_SCHEMA_TOO_NEW` for a record whose `protocol_floor` is above [`MEMBERSHIP_PROTOCOL`] (M7); the last
/// `MD_CONFLICT` after [`JOIN_TRIES`] attempts; any other refusal or store error at once (a fenced or removed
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
        // M7: a record above this binary's protocol is never joined (so never acked on)
        if let Some((r, _)) = &stored
            && r.protocol_floor > MEMBERSHIP_PROTOCOL
        {
            return Err(NvStxError::builder(md::MD_SCHEMA_TOO_NEW).build());
        }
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

/// S6.23 M4: whether this node's cross-node serving waits on the membership ([`WriterLease::cross_node_gated`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Serving {
    /// Not judged: no pass yet, the record or a lease row unreadable, this node not Joining at its generation, or the
    /// record above this binary's protocol (M7). Refused (fail closed).
    Unread,
    /// No member is UNKNOWN: served.
    Clear,
    /// These Declared-seeded members show no live lease (UNKNOWN): refused, naming them.
    Unknown(Vec<NodeId>),
}

/// One peer's lease row as this node last read it.
#[derive(Debug)]
struct Seen {
    /// The row's `(instance, generation, renew_seq)`: any change is a write by its holder.
    value: (Vec<u8>, u64, u64),
    /// A lower bound of when `value` was written, on this node's clock: the reading before the PREVIOUS read (which
    /// still saw the older value, so the write committed after it); `None` when `value` is the first one seen (its
    /// age is unknown).
    changed: Option<Duration>,
    /// This node's clock before the last read of the row.
    read_at: Duration,
    ttl: Duration,
}

/// S6.23 M4: the liveness of other members' MemberLease rows, judged only on this node's own monotonic clock (as the
/// takeover wait, `WriterLease::not_before`): a row is LIVE when this node saw it change between two of its reads, the
/// earlier of which began less than the row's `ttl_ms` before the current one (so the holder wrote within one TTL).
/// A first sighting, a missing row or a fenced row is not live. Touched by the `writer-lease` thread.
#[derive(Debug, Default)]
pub(crate) struct LeaseWatch(Mutex<BTreeMap<[u8; 16], Seen>>);

impl LeaseWatch {
    /// Notes `rows` (one per `nodes`, read after this node's clock read `t`); answers the nodes whose lease is live at
    /// `t`. Nodes not in `nodes` are forgotten.
    pub(crate) fn observe(
        &self,
        nodes: &[NodeId],
        rows: &[Option<MemberLease>],
        t: Duration,
    ) -> BTreeSet<[u8; 16]> {
        let mut seen = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        seen.retain(|n, _| nodes.iter().any(|m| m.as_bytes() == n));
        let mut live = BTreeSet::new();
        for (node, row) in nodes.iter().zip(rows) {
            let key = *node.as_bytes();
            let Some(r) = row.as_ref().filter(|r| r.fenced_at_generation == 0) else {
                seen.remove(&key);
                continue;
            };
            let value = (r.instance.clone(), r.generation, r.renew_seq);
            let ttl = Duration::from_millis(u64::from(r.ttl_ms));
            let s = seen.entry(key).or_insert_with(|| Seen {
                value: value.clone(),
                changed: None,
                read_at: t,
                ttl,
            });
            if s.value != value {
                *s = Seen {
                    value,
                    changed: Some(s.read_at),
                    read_at: t,
                    ttl,
                };
            }
            s.read_at = t;
            if s.changed.is_some_and(|c| t.saturating_sub(c) < s.ttl) {
                live.insert(key);
            }
        }
        live
    }
}

/// A state whose member may hold a one-sync ack and so must show a live lease at the protocol floor.
fn may_hold_ack(s: MemberState) -> bool {
    matches!(
        s,
        MemberState::Joining
            | MemberState::Active
            | MemberState::Draining
            | MemberState::DeclaredSeeded
    )
}

/// The other members of `rec` whose lease rows the Active check reads ([`may_hold_ack`]).
pub(crate) fn lease_subjects(rec: &ClusterMembership, own: NodeId) -> Vec<NodeId> {
    rec.members
        .iter()
        .filter(|m| m.node.as_slice() != own.as_bytes() && may_hold_ack(m.member_state()))
        .filter_map(|m| <[u8; 16]>::try_from(m.node.as_slice()).ok())
        .filter_map(|n| NodeId::from_bytes(n).ok())
        .collect()
}

/// The Active check's verdict over one record read ([`active_check`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Check {
    /// Every other member passes: this node may CAS itself Active.
    pub(crate) active: bool,
    /// The Declared-seeded members with no live lease (UNKNOWN).
    pub(crate) unknown: Vec<NodeId>,
}

/// S6.23 M4 step 3 (pure, module doc): every other member of `rec` is Fenced, Removed, Drained or Declared-api, or
/// shows a lease in `live` with its entry's `protocol` at least `rec.protocol_floor`. An entry in no known state (or
/// with an unreadable node) blocks.
pub(crate) fn active_check(
    rec: &ClusterMembership,
    own: NodeId,
    live: &BTreeSet<[u8; 16]>,
) -> Check {
    let mut c = Check {
        active: true,
        unknown: Vec::new(),
    };
    for m in rec
        .members
        .iter()
        .filter(|m| m.node.as_slice() != own.as_bytes())
    {
        let state = m.member_state();
        if matches!(
            state,
            MemberState::Fenced
                | MemberState::Removed
                | MemberState::Drained
                | MemberState::DeclaredApi
        ) {
            continue;
        }
        let node = <[u8; 16]>::try_from(m.node.as_slice()).ok();
        let is_live = node.is_some_and(|n| live.contains(&n));
        if !(may_hold_ack(state) && is_live && m.protocol >= rec.protocol_floor) {
            c.active = false;
        }
        if state == MemberState::DeclaredSeeded
            && !is_live
            && let Some(id) = node.and_then(|n| NodeId::from_bytes(n).ok())
        {
            c.unknown.push(id);
        }
    }
    c
}

/// `stored` with this node's entry Active (pure): only from Joining at `generation` and [`MEMBERSHIP_PROTOCOL`].
pub(crate) fn active_record(
    stored: &ClusterMembership,
    node: NodeId,
    generation: u64,
) -> Option<ClusterMembership> {
    let mut next = stored.clone();
    let m = next
        .members
        .iter_mut()
        .find(|m| m.node.as_slice() == node.as_bytes())?;
    if m.member_state() != MemberState::Joining
        || m.instance_generation != generation
        || m.protocol != MEMBERSHIP_PROTOCOL
    {
        return None;
    }
    m.state = MemberState::Active as i32;
    Some(next)
}

/// S6.23 M4 (module doc): one Active check of `lease`'s process over `stored` (the record this pass read, `None`:
/// absent or unreadable), then, when it passes, one CAS of its own entry Joining -> Active at the revision read.
/// Updates the lease's [`Serving`] state. At most one lease batch read and one CAS.
pub(crate) fn activate(
    lease: &WriterLease,
    join: &Join,
    stored: Option<&(ClusterMembership, u64)>,
) {
    let Some((rec, revision)) = stored else {
        lease.note_serving(Serving::Unread);
        return;
    };
    if rec.protocol_floor > MEMBERSHIP_PROTOCOL {
        lease.refuse_protocol(rec.protocol_floor);
        lease.note_serving(Serving::Unread);
        return;
    }
    let (node, generation) = (lease.node(), lease.generation());
    match rec.member(node.as_bytes()) {
        // an earlier pass's CAS committed (its answer may have been lost): the record decides
        Some(m)
            if m.member_state() == MemberState::Active
                && m.instance_generation == generation
                && m.protocol == MEMBERSHIP_PROTOCOL =>
        {
            lease.note_active();
            return;
        }
        Some(m)
            if m.member_state() == MemberState::Joining && m.instance_generation == generation => {}
        _ => {
            lease.note_serving(Serving::Unread);
            return;
        }
    }
    let subjects = lease_subjects(rec, node);
    let live = if subjects.is_empty() {
        BTreeSet::new()
    } else {
        let t = lease.now();
        match join.port.leases(&subjects) {
            Ok(rows) if rows.len() == subjects.len() => lease.watch().observe(&subjects, &rows, t),
            Ok(_) | Err(_) => {
                tracing::debug!(
                    "S6.23 M4: the members' lease rows were not read; not Active this pass"
                );
                lease.note_serving(Serving::Unread);
                return;
            }
        }
    };
    let check = active_check(rec, node, &live);
    lease.note_serving(if check.unknown.is_empty() {
        Serving::Clear
    } else {
        Serving::Unknown(check.unknown)
    });
    if !check.active {
        return;
    }
    let Some(new) = active_record(rec, node, generation) else {
        return;
    };
    match join.port.put(node, Some(*revision), &new) {
        Ok(_) => lease.note_active(),
        Err(e) => tracing::debug!(
            code = %e.code(),
            "S6.23 M4: the Active CAS did not commit (or its outcome is unknown); the next pass's read decides"
        ),
    }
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

    fn leases(&self, nodes: &[NodeId]) -> Result<Vec<Option<MemberLease>>, NvStxError> {
        self.rt
            .block_on(self.meta.authority().bed_member_leases(nodes))
    }
}
