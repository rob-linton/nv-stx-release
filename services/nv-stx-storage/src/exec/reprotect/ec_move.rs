//! S4.32 slice S6e (b) (DESIGN §3.7 step 4 "EC (S6e)" (b)): the re-protect step that MOVES one member of an
//! erasure-coded stripe onto a server that holds none (E3 to E6 once the cluster has 6 or more servers, or a rebalance
//! onto a joined server), [`EcMove`], a [`ReprotectStep`] of kind [`StepKind::EcMove`]. No decode: the member's own
//! stored bytes are staged on the new server, then the one CAS names them. The engine that drives it (scope, owner,
//! throttle, the one transaction and its all-rows guard) is S6r part 2.
//!
//! - [`EcMove::applies`]: the unit is one whole raw-layout stripe (as (a)'s, `ec_rebuild::stripe_members`), EVERY
//!   member live with a known server (a stripe with a lost member is (a)'s), and [`move_choice`] finds a move that
//!   improves the stripe's server spread under the namespace's CURRENT target.
//! - [`move_choice`] (pure): a member of a server holding more than one member moves to an eligible live bound server
//!   holding none, by the moved row's rotation (`ec_rebuild::rebuild_target`'s "new server" class only); a member on
//!   THIS node first (its bytes are local: one transfer), else one on the most loaded server, then the lowest member
//!   index. Never this node as the target (a C4 stage goes to a peer only), never an unknown-server or absent node,
//!   never a pool holding a member, never over the layout's `max_slots_per_domain`; and only when
//!   `nv_stx_topology::layout::ec_coverage` counts more distinct servers after the move and no fewer tolerated ones.
//! - [`EcMove::stage`]: reads the member's stored record (local, or `FetchSource{Repair}` from its holder through the
//!   injected [`RebuildIo`]), checks it against its row (kind, stored length, CRC32C), and stages it as one EC fragment
//!   on the target through the #4068 pin form, as the rebuild does (`ec_rebuild::stage_member`).
//! - [`EcMove::recheck`] (in the transaction, FRESH view): the stripe as written (the moved member at its target)
//!   passes `exec::ec::recheck_pieces`, then ONE `StageStatus` probe ([`super::ec_rebuild::confirm_staged`]); anything
//!   but `Durable` refuses.
//! - [`EcMove::writes`]: ONE CasWrite on the moved member's row, its placement replaced by the target's (placement
//!   generation kept), field 16 and `member_count` recounted for every row from the members as written, at the stripe
//!   floor only. The old copy is then named by no row: its holder's reclaim sweep sees it as a moved copy and unlinks it
//!   after the reclamation grace (`nv_stx_object_io::pipeline::reclaim`), never before the CAS: until then the row names
//!   it. That is "RETIRING for the reclaimer" (no new marker).
//! - [`EcMove::abandon`]: `AbandonStage` on the target.
//!
//! A member that is not on this node is fetched to this node and then staged on the target: two transfers of its bytes
//! (the holder could stage it itself in one, a later step's choice), still no decode.

use std::cmp::Reverse;
use std::collections::BTreeMap;
use std::sync::Arc;

use nv_stx_errors::{NvStxError, err, io};
use nv_stx_topology::layout::ec_coverage;
use nv_stx_topology::placement::ProtectionPolicyId;
use nv_stx_topology::protection::ProtectionPolicy;
use nv_stx_types::id::{NodeId, ServerId};

use super::ec_rebuild::{
    Member, MemberStage, RebuildIo, RebuildStaged, RebuildTarget, abandon_staged, header_tlvs,
    is_raw, read_checked, rebuild_target, recheck_staged, refuse, stage_member, staged_writes,
    stripe_members,
};
use super::{CasWrite, ReprotectStep, ReprotectView, StageFuture, StepKind, Unit, row_rotation};

/// What [`EcMove::stage`] leaves: the moved member's receipt on its target, the members as they will be written, the
/// pass's snapshot and the stager holding the stage (the rebuild's form).
pub(crate) type MoveStaged = RebuildStaged;

/// One move: member `member` goes to `target`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Move {
    pub(crate) member: usize,
    pub(crate) target: RebuildTarget,
}

/// The [`Move`] that improves the spread of `members` (member order) in `view`, if any (module doc): under the layout
/// `policy` (its cap `cap`) and the namespace's `target`, never onto `me`, by `rotation` of the moved member's row.
pub(crate) fn move_choice(
    members: &[Member],
    cap: u8,
    (policy, target): (ProtectionPolicyId, ProtectionPolicyId),
    me: NodeId,
    view: &ReprotectView<'_>,
    rotation: impl Fn(usize) -> u64,
) -> Option<Move> {
    // a stripe with a member not live is (a)'s; SEAM-11 INV-TOP-04: an unknown server cannot be counted
    let servers: Vec<ServerId> = members
        .iter()
        .map(|x| x.server.filter(|_| x.live))
        .collect::<Option<_>>()?;
    let mut on: BTreeMap<ServerId, usize> = BTreeMap::new();
    for s in &servers {
        *on.entry(*s).or_default() += 1;
    }
    let held = |i: usize| servers.get(i).and_then(|s| on.get(s)).copied().unwrap_or(0);
    // a member of a server holding more than one; this node's first (its bytes are local), then the most loaded server
    let mut movable: Vec<usize> = (0..members.len()).filter(|i| held(*i) > 1).collect();
    movable.sort_by_key(|i| {
        let local = members.get(*i).is_some_and(|x| x.node == me);
        (!local, Reverse(held(*i)), *i)
    });
    let (policy, target) = (
        ProtectionPolicy::catalogue(policy)?,
        ProtectionPolicy::catalogue(target)?,
    );
    let before = ec_coverage(&target, &policy, &servers)?;
    for i in movable {
        // SEAM-11 INV-TOP-08: only onto a server holding no member (one member then, within any cap)
        let Some(t) = rebuild_target(members, i, cap, me, view, rotation(i))
            .filter(|t| !on.contains_key(&t.server))
        else {
            continue;
        };
        let mut after = servers.clone();
        if let Some(s) = after.get_mut(i) {
            *s = t.server;
        }
        let after = ec_coverage(&target, &policy, &after)?;
        // never a move that leaves the stripe worse or equal
        if after.distinct_servers > before.distinct_servers
            && after.tolerated_servers >= before.tolerated_servers
        {
            return Some(Move {
                member: i,
                target: t,
            });
        }
    }
    None
}

/// S4.32 S6e (b): the EC move step (module doc).
pub(crate) struct EcMove {
    /// This node (the unit's owner): the reader of its own members, never a target.
    me: NodeId,
    /// The stripe layout's policy (its `k + m` and per-server cap).
    policy: ProtectionPolicyId,
    /// The namespace's current target policy: the spread is improved, and field 16 counted, under it.
    target: ProtectionPolicyId,
    io: Arc<dyn RebuildIo>,
}

/// One move as [`EcMove::applies`] found it.
struct Plan {
    shape: (u8, u8, u8),
    members: Vec<Member>,
    chosen: Move,
}

impl EcMove {
    /// The step of node `me` for stripes of the layout `policy`, moving under the namespace's `target`.
    pub(crate) fn new(
        me: NodeId,
        (policy, target): (ProtectionPolicyId, ProtectionPolicyId),
        io: Arc<dyn RebuildIo>,
    ) -> Self {
        Self {
            me,
            policy,
            target,
            io,
        }
    }

    fn plan(&self, unit: &Unit, view: &ReprotectView<'_>) -> Option<Plan> {
        let (k, m, cap, members) = stripe_members(self.policy, unit, view)?;
        let rotation = |i: usize| unit.rows.get(i).map_or(0, |u| row_rotation(&u.row));
        let chosen = move_choice(
            &members,
            cap,
            (self.policy, self.target),
            self.me,
            view,
            rotation,
        )?;
        Some(Plan {
            shape: (k, m, cap),
            members,
            chosen,
        })
    }

    async fn stage_now(
        &self,
        unit: &Unit,
        view: &ReprotectView<'_>,
    ) -> Result<MoveStaged, NvStxError> {
        let Some(p) = self.plan(unit, view) else {
            return Err(refuse(io::IO_ADMISSION_REJECTED));
        };
        let i = p.chosen.member;
        let row = &unit
            .rows
            .get(i)
            .ok_or_else(|| refuse(err::ERR_INTERNAL))?
            .row;
        // (b) moves a raw stripe's member, as (a) rebuilds one; a sealed or transformed one is refused before any read
        if !is_raw(row.representation.as_ref()) || row.logical_length != row.stored_length {
            tracing::warn!(
                ec.member = i,
                "S4.32 S6e: the member to move is not a raw record; not moved here"
            );
            return Err(refuse(err::ERR_UNSUPPORTED));
        }
        let staging_lease = self
            .io
            .staging_lease(unit)
            .ok_or_else(|| refuse(err::ERR_INTERNAL))?;
        let local = p.members.get(i).is_some_and(|x| x.node == self.me);
        // the read (local, or one FetchSource from its holder) comes BEFORE the stage opens, as the rebuild's
        let piece = read_checked(&*self.io, unit, i, view.deadline).await?;
        tracing::debug!(
            ec.member = i,
            ec.local = local,
            ec.node = ?p.chosen.target.node,
            "S4.32 S6e: moving an EC member's stored bytes to a server holding none"
        );
        stage_member(
            &*self.io,
            self.me,
            unit,
            MemberStage {
                kind: StepKind::EcMove,
                shape: p.shape,
                members: &p.members,
                member: i,
                target: p.chosen.target,
                payload: piece.payload,
                tlvs: header_tlvs(&piece.tlvs),
                staging_lease,
            },
            view,
        )
        .await
    }
}

impl ReprotectStep for EcMove {
    type Staged = MoveStaged;

    fn kind(&self) -> StepKind {
        StepKind::EcMove
    }

    fn applies(&self, unit: &Unit, view: &ReprotectView<'_>) -> bool {
        self.plan(unit, view).is_some()
    }

    fn stage<'a>(
        &'a self,
        unit: &'a Unit,
        view: &'a ReprotectView<'a>,
    ) -> StageFuture<'a, Self::Staged> {
        Box::pin(self.stage_now(unit, view))
    }

    fn recheck(
        &self,
        unit: &Unit,
        staged: &MoveStaged,
        fresh: &ReprotectView<'_>,
    ) -> Result<(), NvStxError> {
        let _ = unit;
        // SEAM-11 INV-TOP-41: the stripe as written (every member, the moved one at its target) over the FRESH view,
        // then the one stage-pin probe; nothing is committed unless the moved copy is still Durable and pinned
        recheck_staged(StepKind::EcMove, self.policy, staged, fresh)
    }

    fn writes(
        &self,
        unit: &Unit,
        staged: &MoveStaged,
        view: &ReprotectView<'_>,
    ) -> Result<Vec<CasWrite>, NvStxError> {
        // a live piece is never dropped before its replacement: the old placement leaves the row only in the write
        // that names the durable, confirmed copy (the old copy then a moved copy for its holder's sweep)
        staged_writes(
            StepKind::EcMove,
            (self.policy, self.target),
            unit,
            staged,
            view,
        )
    }

    fn abandon(&self, staged: MoveStaged) {
        abandon_staged(staged);
    }
}

#[cfg(test)]
mod tests;
