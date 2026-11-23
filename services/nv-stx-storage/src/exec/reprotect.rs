//! S4.32 slice S6r part 1 (DESIGN §3.7 step 4, "Re-protection (S6r for copies, S6e for EC; automatic)"): the pure core
//! the re-protector is built on, shared by S6r (copies) and S6e (EC). It reads nothing and writes nothing; later parts
//! drive it.
//!
//! - [`scope`]: is a 0x22 row (SEAM-03) in re-protect scope? A placement on a protection-absent member, a row stored
//!   `below_policy`, or a fieldless row on a multi-member cluster (DESIGN §3.7 step 4 "Scope").
//! - [`owner`]: the one node that acts on a row, the lowest-ordered LIVE holder by server id (§3.7 "Owner"). Races
//!   between two nodes that both believe they own a row are settled by the CAS on the row revision, never by this
//!   function alone: the loser abandons its stage ([`ReprotectStep::abandon`]).
//! - [`copy_target`]: where S6r's one more copy goes. An eligible LIVE node that holds no placement of the row, on a
//!   bound server no live holder uses. A node with an unknown server is never a target (it counts as the same domain
//!   as every node, `NodeView::server`), nor is a protection-absent one.
//! - [`ReprotectStep`]: the step a re-protect pass runs on one [`Unit`] (one copies row, or every member row of one
//!   stripe). S6r's copies step implements it; S6e's EC steps (rebuild, move, convert to copies, re-encode back)
//!   plug in as further [`StepKind`]s (split agreed with nv-stx, XO 23 Nov). The engine, not the step, owns the
//!   scope, the owner check, the throttle and the ONE transaction that commits a step's [`CasWrite`]s under each
//!   row's `put_if_revision` (SEAM-03); a step never writes metadata itself.
#![cfg_attr(
    not(test),
    allow(
        dead_code,
        reason = "S4.32 S6r part 1: the pure core; the re-protect pass that calls it is S6r part 2"
    )
)]

use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::pin::Pin;

use aws_lc_rs::digest;
use nv_stx_errors::{Deadline, NvStxError};
use nv_stx_metadata::authority::RecordDirectoryKey;
use nv_stx_metadata::records::record_directory::RecordDirectoryEntry;
use nv_stx_topology::placement::{OpaquePoolRef, PoolState, TopologySnapshot};
use nv_stx_types::id::{NodeId, ServerId};

/// The cluster as one re-protect pass reads it on this node.
#[derive(Clone, Copy, Debug)]
pub(crate) struct ReprotectView<'a> {
    /// The W4 snapshot: each node's bound server (`NodeView::server`), read from the catalog or the bed source, never
    /// from a peer's claim.
    pub(crate) snapshot: &'a TopologySnapshot,
    /// The members whose lease is live, this node included.
    pub(crate) live: &'a BTreeSet<NodeId>,
    /// The protection-absent members: no live lease and no session for `protection.absent_after_ms`. Never this node.
    pub(crate) absent: &'a BTreeSet<NodeId>,
    /// The nodes a new placement may go to (Active, a live C4 session and member lease, breaker not open).
    pub(crate) eligible: &'a [NodeId],
    /// More than one member counts toward the cluster (a fieldless row is in scope only then).
    pub(crate) multi_member: bool,
    /// The step's budget: a step cuts its fetches and stages to it (SEAM-20), never waits past it.
    pub(crate) deadline: Deadline,
    /// (S4.32 S6e (a)) The ClusterMembership `protocol_floor` read with this view (in the step's transaction for a
    /// fresh one): a step writes field 16 only where it lets a writer (SEAM-03 `coverage_writable`,
    /// `stripe_coverage_writable`), never by this binary's own protocol.
    pub(crate) protocol_floor: u32,
}

impl ReprotectView<'_> {
    fn server(&self, node: &NodeId) -> Option<ServerId> {
        self.snapshot.node(node).and_then(|n| n.server)
    }

    fn is_live(&self, node: &NodeId) -> bool {
        self.live.contains(node) && !self.absent.contains(node)
    }

    /// (S4.32 S6e (c) M2) Whether `node`'s pool `pool` is in the snapshot and `Active`.
    fn pool_active(&self, node: &NodeId, pool: &[u8; 16]) -> bool {
        self.snapshot
            .pools
            .iter()
            .any(|p| p.node == *node && p.pool.as_bytes() == pool && p.state == PoolState::Active)
    }

    /// (S4.32 S6e (c) M2) Whether a placement on `node`'s pool `pool` counts as live: its node live (and not absent)
    /// AND its pool present and `Active` in the snapshot. A placement on a Failed, Retired, otherwise not `Active` or
    /// absent pool holds nothing a step may rely on, although its row still lists it.
    fn placed_live(&self, node: &NodeId, pool: &[u8; 16]) -> bool {
        self.is_live(node) && self.pool_active(node, pool)
    }

    /// The pools a new placement may go to: each `Active` pool of the snapshot on an eligible, live node (a pool that
    /// is not writable is in the snapshot with another [`PoolState`], so it is never returned). A step applies its own
    /// caps on top (distinct pools, at most 2 pieces per server for EC).
    pub(crate) fn eligible_pools(&self) -> Vec<(NodeId, OpaquePoolRef)> {
        self.snapshot
            .pools
            .iter()
            .filter(|p| p.state == PoolState::Active)
            .filter(|p| self.eligible.contains(&p.node) && self.is_live(&p.node))
            .map(|p| (p.node, p.pool))
            .collect()
    }
}

/// Why a row is in re-protect scope (DESIGN §3.7 step 4 "Scope"), or not.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Scope {
    /// Not in scope.
    Out,
    /// At least one placement is on a protection-absent member (the members named).
    OnAbsent(BTreeSet<NodeId>),
    /// The row's coverage (field 16) is stored `below_policy`.
    BelowPolicy,
    /// The row has no coverage field and the cluster has more than one member.
    Fieldless,
}

/// The nodes `row`'s placements name. A placement whose node id does not decode names no node: it is never counted as
/// a live holder (fail closed), and the row's codec already refuses such a placement at decode.
pub(crate) fn holders(row: &RecordDirectoryEntry) -> Vec<NodeId> {
    row.placements
        .iter()
        .filter_map(|p| <[u8; 16]>::try_from(p.node_id.as_slice()).ok())
        .filter_map(|b| NodeId::from_bytes(b).ok())
        .collect()
}

/// [`Scope`] of `row` in `view`. A placement on an absent member wins over the stored field: a row published before a
/// loss keeps `below_policy` false until its re-protect CAS (S6.23 departure Q2), so the placement rule is read first.
pub(crate) fn scope(row: &RecordDirectoryEntry, view: &ReprotectView<'_>) -> Scope {
    let on_absent: BTreeSet<NodeId> = holders(row)
        .into_iter()
        .filter(|n| view.absent.contains(n))
        .collect();
    if !on_absent.is_empty() {
        return Scope::OnAbsent(on_absent);
    }
    match &row.coverage {
        Some(c) if c.below_policy => Scope::BelowPolicy,
        Some(_) => Scope::Out,
        None if view.multi_member => Scope::Fieldless,
        None => Scope::Out,
    }
}

/// The owner of `row`: its lowest-ordered live holder by server id. A holder with an unknown server orders after every
/// bound one, and NodeId breaks ties (two nodes of one server). `None` when no holder is live: nothing on this cluster
/// may act on the row (S6r's census counts it lost).
pub(crate) fn owner(row: &RecordDirectoryEntry, view: &ReprotectView<'_>) -> Option<NodeId> {
    holders(row)
        .into_iter()
        .filter(|n| view.is_live(n))
        .min_by_key(|n| {
            let s = view.server(n);
            (s.is_none(), s, *n)
        })
}

/// Where one more copy of `row` goes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct CopyTarget {
    /// The node that stages the copy.
    pub(crate) node: NodeId,
    /// Its bound server (a server no live holder of the row uses).
    pub(crate) server: ServerId,
}

/// [`CopyTarget`] for `row` in `view`, by DESIGN §3.3's copies rotation (as `select_copies`): the free servers (bound,
/// used by no live holder, with an eligible live node that holds no placement of `row`) sorted by server id, walked
/// from `H(record_id) mod S`; on that server, its lowest such NodeId. Each row starts at its own place, so the repairs
/// of one lost server spread over every free server, never onto the lowest few (pilot review HIGH-1). `None` when
/// there is no free server (the "tolerates 0" alert's case, S6r part 3); a server only an absent holder used is free.
pub(crate) fn copy_target(
    row: &RecordDirectoryEntry,
    view: &ReprotectView<'_>,
) -> Option<CopyTarget> {
    let held = holders(row);
    let taken: BTreeSet<ServerId> = held
        .iter()
        .filter(|n| view.is_live(n))
        .filter_map(|n| view.server(n))
        .collect();
    let mut free: BTreeMap<ServerId, NodeId> = BTreeMap::new();
    for n in view
        .eligible
        .iter()
        .filter(|n| view.is_live(n) && !held.contains(n))
    {
        if let Some(server) = view.server(n).filter(|s| !taken.contains(s)) {
            let lowest = free.entry(server).or_insert(*n);
            *lowest = (*lowest).min(*n);
        }
    }
    let len = u64::try_from(free.len()).ok().filter(|l| *l > 0)?;
    let start = usize::try_from(row_rotation(row) % len).ok()?;
    free.into_iter()
        .nth(start)
        .map(|(server, node)| CopyTarget { node, server })
}

/// The rotation of `row` (DESIGN §3.3 `H(..) mod S`, keyed by the row's record id): the first 8 bytes of its SHA-256.
pub(crate) fn row_rotation(row: &RecordDirectoryEntry) -> u64 {
    let d = digest::digest(&digest::SHA256, &row.record_id);
    let mut b = [0u8; 8];
    b.copy_from_slice(d.as_ref().get(..8).unwrap_or(&[0; 8]));
    u64::from_be_bytes(b)
}

/// The kinds of re-protect step (DESIGN §3.7 step 4).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) enum StepKind {
    /// S6r: stage one more copy from the local copy (`StageProtected{Replica, Repair}`).
    Copy,
    /// S6e (a): rebuild a lost EC piece from k members (`FetchSource{Repair}`, CP-012) onto a new target.
    EcRebuild,
    /// S6e (b): move a piece (E3 to E6, or a rebalance onto a joined server), no decode.
    EcMove,
    /// S6e (c): convert a stripe with no server tolerance left into data copies on two live servers (M2).
    ConvertToCopies,
    /// S6e (c): re-encode a converted stripe back to EC when a third eligible server is back, retiring the extra copies.
    ReencodeBack,
}

/// One row of a [`Unit`] as the pass read it.
#[derive(Clone, Debug)]
pub(crate) struct UnitRow {
    /// The row's key (SEAM-03 0x22).
    pub(crate) key: RecordDirectoryKey,
    /// The row as read.
    pub(crate) row: RecordDirectoryEntry,
    /// Its revision as read: every [`CasWrite`] on it is guarded by this.
    pub(crate) revision: u64,
}

/// What one step works on: one copies row, or every member row of one stripe (an S6e stripe is finished as a unit,
/// its parity retired last, §3.7 step 4(c)).
#[derive(Clone, Debug)]
pub(crate) struct Unit {
    /// The rows, in member order for a stripe.
    pub(crate) rows: Vec<UnitRow>,
}

/// One write a step asks the engine to commit: `next` under `key`, only if the stored revision is still `expected`.
/// All of one step's writes commit in ONE transaction or not at all.
#[derive(Clone, Debug)]
pub(crate) struct CasWrite {
    /// The row's key.
    pub(crate) key: RecordDirectoryKey,
    /// The row to write.
    pub(crate) next: RecordDirectoryEntry,
    /// The revision the row must still have ([`UnitRow::revision`]).
    pub(crate) expected: u64,
}

/// What [`ReprotectStep::stage`] returns: the stage runs as a future on the engine's runtime (a stage fetches and
/// stages over C4, so it must never block a runtime worker).
pub(crate) type StageFuture<'a, T> =
    Pin<Box<dyn Future<Output = Result<T, NvStxError>> + Send + 'a>>;

/// One re-protect step (S6r's copy step; S6e's EC steps). For a unit this node owns, the engine calls, in order:
///
/// 1. [`applies`](Self::applies) on the pass's view;
/// 2. [`stage`](Self::stage), awaited within [`ReprotectView::deadline`];
/// 3. inside ONE metadata transaction, after reading every row of the unit again and a fresh view in that
///    transaction: [`recheck`](Self::recheck) against the fresh view, then [`writes`](Self::writes), each committed
///    under `put_if_revision` with the revision read by the pass;
/// 4. on a lost CAS, a refused re-check, a failed commit or any error after the stage, [`abandon`](Self::abandon) with
///    the staged result.
///
/// The engine calls `abandon` for every `Staged` it received. A `stage` future dropped before it resolves (shutdown,
/// deadline) hands nothing back: what it had staged is reclaimed by each peer's staging lease (the coordinator's
/// `staging_lease` on every staged record, an unpublished stage is an orphan), and a stage that spans several peers
/// abandons what it staged itself before it returns an error. A live piece or copy is never dropped before its
/// replacement is durable and CAS'd: a step that retires a placement does so only in the same writes that add its
/// replacement.
pub(crate) trait ReprotectStep: Send + Sync {
    /// What [`stage`](Self::stage) leaves durable on its targets: receipts, and what [`abandon`](Self::abandon) needs.
    type Staged: Send;

    /// The kind of this step.
    fn kind(&self) -> StepKind;

    /// Whether this step acts on `unit` in `view` (for example, the copy step only on a copies row with a free target).
    fn applies(&self, unit: &Unit, view: &ReprotectView<'_>) -> bool;

    /// Stages the new bytes durably on the step's targets, within `view.deadline`. It writes no metadata.
    ///
    /// # Errors
    /// The stage's own refusal (no target, a peer refusal, the deadline): nothing is committed and the engine moves on.
    fn stage<'a>(
        &'a self,
        unit: &'a Unit,
        view: &'a ReprotectView<'a>,
    ) -> StageFuture<'a, Self::Staged>;

    /// The commit-time re-check, run inside the transaction against `fresh`, a view read in that transaction (EC: the
    /// per-server cap, distinct pools and member epochs; never against the pass's older snapshot). The copy step's
    /// target rule is re-checked by the engine itself, so the default accepts.
    ///
    /// # Errors
    /// A refusal: nothing is written and the engine abandons the stage.
    fn recheck(
        &self,
        unit: &Unit,
        staged: &Self::Staged,
        fresh: &ReprotectView<'_>,
    ) -> Result<(), NvStxError> {
        let _ = (unit, staged, fresh);
        Ok(())
    }

    /// The rows to write once `staged` is durable, each guarded by its row's revision as read. `view` is the fresh
    /// view of the transaction (a re-grade sets field 16 coverage and the layout from it).
    ///
    /// # Errors
    /// A staged result that does not fit the unit (for example, a receipt for another record): the engine abandons.
    fn writes(
        &self,
        unit: &Unit,
        staged: &Self::Staged,
        view: &ReprotectView<'_>,
    ) -> Result<Vec<CasWrite>, NvStxError>;

    /// Releases what [`stage`](Self::stage) staged (`AbandonStage` on each peer: the CAS was lost, a re-check refused,
    /// or the commit failed).
    fn abandon(&self, staged: Self::Staged);
}

// S4.32 S6e (a): the EC rebuild step (a lost piece decoded from k members, staged on a target within the caps)
pub(crate) mod ec_rebuild;

// S4.32 S6e (b): the EC move step (a member's own bytes staged on a server holding none, no decode)
pub(crate) mod ec_move;

// S4.32 S6e (c) part 1: convert an exposed stripe to data copies on two live servers, its parity retired last
pub(crate) mod convert;

#[cfg(test)]
mod tests;
