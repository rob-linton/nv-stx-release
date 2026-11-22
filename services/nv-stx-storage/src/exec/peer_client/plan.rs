//! S4.32 slice S4 (design §3.5): a copy plan whose slots are this node's own pools or peer storage nodes, and the one
//! re-place of a failed peer slot.
//!
//! This is the cross-server plan S5 builds a `replica3-server1` PUT from. It is NOT object-io's node-local
//! `pipeline::ec::CopyPlan` (q125, `m + 1` copies on this node's pools), which the product write path keeps using
//! unchanged: nothing on the product path builds a [`CopyPlan`] in this slice.
//!
//! A failed or timed-out peer slot does not fail the PUT by itself: the coordinator abandons the stage, drops that peer
//! from this PUT's eligible set and re-places the slot ONCE on the next eligible server ([`CopyPlan::replace`]). With
//! none left the slot stays failed; this module only reports it. S5 decides the PUT: on a lone server (no second
//! eligible server holds a copy) the write is refused with 503 and Retry-After (design R1), never acked.

use nv_stx_object_io::pipeline::drive_io::DriveId;
use nv_stx_types::id::NodeId;

/// Where one copy goes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum CopyTarget {
    /// One of this node's pools (written by the local PUT session, as today).
    Local(DriveId),
    /// A peer storage node (staged over C4 PEER, [`super::stage_peer_slots`]).
    Peer(NodeId),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Slot {
    target: CopyTarget,
    /// The slot was re-placed once already (design §3.5: one re-place per slot).
    replaced: bool,
}

/// A PUT's copy slots, all distinct, none a peer slot on the coordinator's own node.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct CopyPlan {
    /// The coordinator's own node: never a `Peer` target (S4.32 M1).
    me: NodeId,
    slots: Vec<Slot>,
    /// Peers that failed a slot of this PUT: never a target of it again.
    excluded: Vec<NodeId>,
}

/// Why [`CopyPlan::new`] refused a plan.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PlanError {
    /// No target at all.
    Empty,
    /// One target named twice (INV-IO-16's distinctness, here across servers too).
    Duplicate,
    /// A `Peer` slot names the coordinator's own node: two copies on one server would count as cross-server through a
    /// loopback C4 (S4.32 M1).
    OwnNode,
}

/// What [`CopyPlan::replace`] did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Replace {
    /// The slot now targets this peer.
    Replaced(NodeId),
    /// No eligible peer is left: the slot stays failed.
    NoneLeft,
    /// The slot was re-placed once already: it stays failed.
    AlreadyReplaced,
    /// The slot is local or out of range: nothing to re-place over C4.
    NotPeer,
}

impl CopyPlan {
    /// A plan of `targets` for the coordinator on node `me`.
    ///
    /// # Errors
    /// [`PlanError::Empty`] with no target, [`PlanError::OwnNode`] when a `Peer` slot is `me`, and
    /// [`PlanError::Duplicate`] when one target is named twice.
    pub(crate) fn new(me: NodeId, targets: &[CopyTarget]) -> Result<Self, PlanError> {
        if targets.is_empty() {
            return Err(PlanError::Empty);
        }
        // S4.32 M1: this node is never its own peer, so a local copy and a "peer" copy never share one server
        if targets.contains(&CopyTarget::Peer(me)) {
            return Err(PlanError::OwnNode);
        }
        for (i, t) in targets.iter().enumerate() {
            if targets.get(..i).is_some_and(|before| before.contains(t)) {
                return Err(PlanError::Duplicate);
            }
        }
        Ok(Self {
            me,
            slots: targets
                .iter()
                .map(|t| Slot {
                    target: *t,
                    replaced: false,
                })
                .collect(),
            excluded: Vec::new(),
        })
    }

    /// The slots' current targets, in slot order.
    pub(crate) fn targets(&self) -> Vec<CopyTarget> {
        self.slots.iter().map(|s| s.target).collect()
    }

    /// Slot `slot`'s target.
    pub(crate) fn target(&self, slot: usize) -> Option<CopyTarget> {
        self.slots.get(slot).map(|s| s.target)
    }

    /// The peer slots, in slot order.
    pub(crate) fn peer_slots(&self) -> Vec<(usize, NodeId)> {
        self.slots
            .iter()
            .enumerate()
            .filter_map(|(i, s)| match s.target {
                CopyTarget::Peer(n) => Some((i, n)),
                CopyTarget::Local(_) => None,
            })
            .collect()
    }

    /// Whether any slot is a peer (a plan of local slots only is today's node-local path).
    pub(crate) fn has_peer(&self) -> bool {
        self.slots
            .iter()
            .any(|s| matches!(s.target, CopyTarget::Peer(_)))
    }

    /// The peers excluded from this PUT so far.
    pub(crate) fn excluded(&self) -> &[NodeId] {
        &self.excluded
    }

    /// Slot `slot`'s peer failed: excludes it from this PUT and re-places the slot once on the first peer of
    /// `eligible` (the W4 snapshot, in its deterministic order) that is neither excluded, nor already a slot's target,
    /// nor the coordinator's own node (S4.32 M1: an `eligible` naming this node never makes it a peer).
    pub(crate) fn replace(&mut self, slot: usize, eligible: &[NodeId]) -> Replace {
        let Some(s) = self.slots.get(slot).copied() else {
            return Replace::NotPeer;
        };
        let CopyTarget::Peer(failed) = s.target else {
            return Replace::NotPeer;
        };
        if !self.excluded.contains(&failed) {
            self.excluded.push(failed);
        }
        if s.replaced {
            return Replace::AlreadyReplaced;
        }
        let taken: Vec<CopyTarget> = self.targets();
        let me = self.me;
        let next = eligible.iter().copied().find(|n| {
            *n != me && !self.excluded.contains(n) && !taken.contains(&CopyTarget::Peer(*n))
        });
        let Some(slot_ref) = self.slots.get_mut(slot) else {
            return Replace::NotPeer;
        };
        slot_ref.replaced = true;
        match next {
            Some(n) => {
                slot_ref.target = CopyTarget::Peer(n);
                Replace::Replaced(n)
            }
            None => Replace::NoneLeft,
        }
    }
}
