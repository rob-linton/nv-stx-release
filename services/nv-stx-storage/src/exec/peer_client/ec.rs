//! S4.32 slice S4e (design §3.3, §3.5, §3.7 step 1): the COORDINATOR side of an erasure-coded stripe whose members sit
//! on PEER servers. It mirrors slice S4's copies machinery ([`super::plan::CopyPlan`], [`super::stage_peer_slots`])
//! for EC members, over the same C4 `StageProtected` and the same per-slot [`super::attempt`]:
//!
//! - [`PiecePlan`] is one stripe's members as `select_layout` placed them (E3: at most 2 per server, E6: 1; distinct
//!   pools; member 0 on the coordinator), plus the spare slots of the W4 snapshot, and the one re-place per member
//!   within the layout's caps (design §3.5);
//! - [`PeerEcStager`] is object-io's injected [`PeerPieces`]: for each peer member it sends one `StageProtected` (role
//!   Fragment, the member index as its index) with the coordinator kernel's `ReplicaWrite` token for that member's
//!   allocation, under the slot deadline and the per-peer breaker of [`super::breaker::PeerHealth`], inside the PUT's
//!   one budget (MED-3). The receipt is checked by S2's `validate_stage_receipt` against the session's VERIFIED peer
//!   and the SHA-256 of the bytes sent (a digest mismatch is refused, never counted, and the stage is abandoned at the
//!   target), and handed back in its SEAM-04 form. A failed member is re-placed once on a spare that keeps the caps;
//!   with none left it answers a retryable `IO_ADMISSION_REJECTED` (503) and the session fails the stripe: nothing of
//!   the PUT is acknowledged (SEAM-05 INV-IO-01).
//!
//! Each member's durable time (send to receipt) is logged at debug (S4.32 S5k).
//!
//! (S4.32 S5e part 3) `route_put`'s EC write path stages its peer members here over the cross-server copier's
//! per-peer lanes ([`PieceLanes`], `exec::copier::ec_stager`), behind the closed EC gate, so every product PUT is
//! unchanged; the shared-connector form ([`PeerEcStager::new`]) is the S4e harness's.
#![cfg_attr(
    not(test),
    allow(
        dead_code,
        reason = "S4.32 S4e: the shared-connector stager is the tests'; S5e part 3's EC write path uses the lanes form"
    )
)]

use std::sync::Mutex;

use aws_lc_rs::digest;
use nv_stx_auth::capability::SessionCapKey;
use nv_stx_encoded_store::receipt::DurabilityReceipt;
use nv_stx_encoded_store::store::StoreScope;
use nv_stx_errors::{NvStxError, err, io};
use nv_stx_format::desc::{FlushProfile, Qualification};
use nv_stx_format::locator::decode_locator;
use nv_stx_kernel::authority::replica_write::ReplicaTarget;
use nv_stx_object_io::pipeline::drive_io::{DriveId, OwnedRecord};
use nv_stx_object_io::pipeline::ec::{EcMember, PeerDurable, PeerPiece, PeerPieces};
use nv_stx_rpc::peer;
use nv_stx_rpc::proto;
use nv_stx_rpc::proto::peer as pp;
use nv_stx_rpc::proto::response_envelope::Body as Resp;
use nv_stx_rpc::status::RpcStatus;
use nv_stx_types::artifact::ArtifactDigest;
use nv_stx_types::id::{
    AllocationId, NamespaceId, NodeId, RecordId, ScopedCapabilityId, SecurityDomainId, ServerId,
    StagingLeaseId, TenantId,
};

use super::breaker::PeerHealth;
use super::{
    CallError, MintFor, Minted, PeerConnector, PeerScope, PutBudget, SlotRequest, StageError,
    attempt,
};
use crate::exec::peer_stage::{id16, representation_of, representation_wire};

/// Where one member of a stripe goes: a node, its server (from the W4 snapshot's binding, never the node's claim), one
/// of that node's pools and the node's allocation of the namespace on it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct PieceSlot {
    pub(crate) node: NodeId,
    pub(crate) server: ServerId,
    pub(crate) pool: DriveId,
    pub(crate) allocation: AllocationId,
}

/// Why [`PiecePlan::new`] refused a plan.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PiecePlanError {
    /// Not `k + m` members, or `k` or `m` is 0.
    Width,
    /// Two members on one pool (INV-IO-16).
    Duplicate,
    /// More members on one server than the layout's `max_slots_per_domain` (SEAM-11 INV-TOP-08).
    OverCap,
    /// (S4.32 S6e (c)) A replica plan's one slot is on the coordinator's own node (a C4 stage goes to a peer only).
    OwnNode,
}

/// What [`PiecePlan::replace`] did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PieceReplace {
    /// The member now goes to this spare.
    Replaced(PieceSlot),
    /// No spare keeps the caps: the member stays failed.
    NoneLeft,
    /// The member was re-placed once already: it stays failed.
    AlreadyReplaced,
    /// The member is the coordinator's own (written by the local session) or out of range.
    NotPeer,
}

/// One stripe's members across servers and the spares a failed peer member may be re-placed on.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PiecePlan {
    me: NodeId,
    k: u8,
    m: u8,
    /// The layout's most members on one server (`max_slots_per_domain`: 2 for `ec4p2-server1`, 1 for `-server2`).
    cap: u8,
    members: Vec<PieceSlot>,
    /// (S4.32 S5e, S4e-2 review M1) Each member's slot as first planned. Object-io keeps the stripe's members as the plan
    /// first gave them for every stripe of the PUT, so a later stripe still names a re-placed member's first slot: the
    /// stager takes it as that member and stages it on the member's current slot ([`Self::current`]).
    planned: Vec<PieceSlot>,
    /// Eligible slots no member uses, in (server, pool) order; never on the coordinator's node.
    spares: Vec<PieceSlot>,
    /// Peers that failed a member of this PUT: never a target of it again.
    excluded: Vec<NodeId>,
    replaced: Vec<bool>,
    /// (S4.32 S6e (c)) `Some(index)`: a REPLICA plan ([`Self::replica`]), its one slot a whole copy staged with
    /// `StageProtected.role` Replica and `index` as its replica index; `None`: a stripe's members (role Fragment).
    replica: Option<u32>,
}

impl PiecePlan {
    /// The plan of `members` (member `i` = `members[i]`) for the coordinator `me` under a `k + m` layout of at most
    /// `cap` members per server, with `spares` for re-placing (those on `me` or on a member's pool are dropped).
    ///
    /// # Errors
    /// [`PiecePlanError`] when the members are not a whole stripe within the caps.
    pub(crate) fn new(
        me: NodeId,
        (k, m, cap): (u8, u8, u8),
        members: Vec<PieceSlot>,
        spares: Vec<PieceSlot>,
    ) -> Result<Self, PiecePlanError> {
        if k == 0 || m == 0 || members.len() != usize::from(k) + usize::from(m) {
            return Err(PiecePlanError::Width);
        }
        for (i, s) in members.iter().enumerate() {
            let before = members.get(..i).unwrap_or_default();
            // SEAM-05 INV-IO-16: distinct pools, across servers too
            if before.iter().any(|b| b.pool == s.pool) {
                return Err(PiecePlanError::Duplicate);
            }
        }
        // SEAM-11 INV-TOP-08: one server's loss removes at most `cap` members
        if members
            .iter()
            .any(|s| on_server(&members, s.server, None) > usize::from(cap))
        {
            return Err(PiecePlanError::OverCap);
        }
        let spares = spares
            .into_iter()
            .filter(|s| s.node != me && !members.iter().any(|x| x.pool == s.pool))
            .collect();
        Ok(Self {
            me,
            k,
            m,
            cap,
            replaced: vec![false; members.len()],
            planned: members.clone(),
            members,
            spares,
            excluded: Vec::new(),
            replica: None,
        })
    }

    /// (S4.32 S6e (c), DESIGN §3.7 step 4 (c)) The plan of ONE whole copy of a converted stripe's data member on
    /// `slot`, staged as `StageProtected{Replica}` with replica index `index` (the copy's place among the member's
    /// placements), by the coordinator `me`. Any member index names its one slot ([`Self::current`]); no spare, so a
    /// failed copy is never re-placed (the step re-plans on its next pass). The EC caps do not apply: the record is a
    /// copy of a member, its pool may hold another member's record, and its server is checked by the caller.
    ///
    /// # Errors
    /// [`PiecePlanError::OwnNode`] when `slot` is on `me`.
    pub(crate) fn replica(me: NodeId, slot: PieceSlot, index: u32) -> Result<Self, PiecePlanError> {
        // SEAM-11 INV-TOP-12: a C4 stage goes to a peer, never to this node
        if slot.node == me {
            return Err(PiecePlanError::OwnNode);
        }
        Ok(Self {
            me,
            k: 1,
            m: 0,
            cap: 1,
            members: vec![slot],
            planned: vec![slot],
            spares: Vec::new(),
            excluded: Vec::new(),
            replaced: vec![false],
            replica: Some(index),
        })
    }

    /// (S4.32 S6e (c)) `StageProtected`'s `(index, role)` for member `member`: the replica index and role Replica on a
    /// replica plan, else the member index and role Fragment.
    fn wire(&self, member: usize) -> (usize, u32) {
        match self.replica {
            Some(index) => (
                usize::try_from(index).unwrap_or(usize::MAX),
                peer::role::REPLICA,
            ),
            None => (member, peer::role::FRAGMENT),
        }
    }

    /// `(k, m)`.
    pub(crate) fn shape(&self) -> (u8, u8) {
        (self.k, self.m)
    }

    /// The members' current slots, in member order.
    pub(crate) fn members(&self) -> &[PieceSlot] {
        &self.members
    }

    /// Member `member`'s current slot for a piece object-io names at (`node`, `allocation`): that member's current slot
    /// or the slot first planned for it (a member re-placed in an earlier stripe of the same PUT), never another
    /// member's. `None` for any other target, which is a wiring fault.
    pub(crate) fn current(
        &self,
        member: usize,
        node: NodeId,
        allocation: AllocationId,
    ) -> Option<PieceSlot> {
        let named = |s: &PieceSlot| s.node == node && s.allocation == allocation;
        // (S4.32 S6e (c)) a replica plan's one slot, whichever member's copy it is
        let member = if self.replica.is_some() { 0 } else { member };
        let now = self.members.get(member).copied()?;
        (named(&now) || self.planned.get(member).is_some_and(named)).then_some(now)
    }

    /// The peers excluded from this PUT so far.
    pub(crate) fn excluded(&self) -> &[NodeId] {
        &self.excluded
    }

    /// The members as object-io's plan takes them: the coordinator's own as [`EcMember::Local`] on its WRITE scope in
    /// `scopes` (the kernel-minted scopes of this node's pools that take the namespace's writes), every other as
    /// [`EcMember::Peer`]. `None` when a local member's pool has no scope.
    pub(crate) fn ec_members(&self, scopes: &[(DriveId, StoreScope)]) -> Option<Vec<EcMember>> {
        self.members
            .iter()
            .map(|s| {
                if s.node == self.me {
                    let (pool, scope) = scopes.iter().find(|(p, _)| *p == s.pool)?.clone();
                    Some(EcMember::Local { pool, scope })
                } else {
                    Some(EcMember::Peer {
                        node: s.node,
                        allocation: s.allocation,
                    })
                }
            })
            .collect()
    }

    /// Member `member`'s peer failed: excludes that peer from this PUT and re-places the member ONCE on the first spare
    /// that is live (`live`, the breaker's view now), on a node neither excluded nor the coordinator, on a pool no
    /// member uses, and on a server that then holds at most `cap` members (design §3.5: within the layout's caps).
    pub(crate) fn replace(
        &mut self,
        member: usize,
        live: &dyn Fn(&NodeId) -> bool,
    ) -> PieceReplace {
        let Some(failed) = self.members.get(member).copied() else {
            return PieceReplace::NotPeer;
        };
        if failed.node == self.me {
            return PieceReplace::NotPeer;
        }
        if !self.excluded.contains(&failed.node) {
            self.excluded.push(failed.node);
        }
        match self.replaced.get_mut(member) {
            Some(true) | None => return PieceReplace::AlreadyReplaced,
            Some(r) => *r = true,
        }
        let pick = self.spares.iter().position(|s| {
            s.node != self.me
                && !self.excluded.contains(&s.node)
                && live(&s.node)
                && !self.members.iter().any(|x| x.pool == s.pool)
                // SEAM-11 INV-TOP-08: the re-placed stripe keeps at most `cap` members per server
                && on_server(&self.members, s.server, Some(member)) < usize::from(self.cap)
        });
        match pick {
            Some(i) => {
                let s = self.spares.remove(i);
                if let Some(slot) = self.members.get_mut(member) {
                    *slot = s;
                }
                PieceReplace::Replaced(s)
            }
            None => PieceReplace::NoneLeft,
        }
    }
}

/// The members on `server`, not counting member `skip`.
fn on_server(members: &[PieceSlot], server: ServerId, skip: Option<usize>) -> usize {
    members
        .iter()
        .enumerate()
        .filter(|(i, s)| s.server == server && Some(*i) != skip)
        .count()
}

/// What the coordinator kernel mints for one member's stage: a `ReplicaWrite` (kind 6) for `node`'s `allocation`,
/// binding the member's one record, under the session's capability key.
pub(crate) struct PieceMint<'a> {
    pub(crate) node: NodeId,
    pub(crate) member: u8,
    pub(crate) allocation: AllocationId,
    pub(crate) record_id: RecordId,
    pub(crate) cap_key: &'a SessionCapKey,
    /// (S4.32 S5e part 3) The session's VERIFIED holder facts ([`super::PeerCall::replica_target`]): the token's target.
    pub(crate) replica_target: Option<ReplicaTarget>,
}

/// The caller's issuer (`nv_stx_kernel::authority::replica_write`); `None` when it refuses.
pub(crate) type PieceMinter<'a> = dyn FnMut(&PieceMint<'_>) -> Option<Minted> + Send + 'a;

/// (S4.32 S5e part 3) Where one PUT's member stages run: each peer's C4 connector and breaker. The product's is the
/// cross-server copier's per-peer lanes (`exec::copier::CopierLanes`: one lane held only while its stage runs); a test
/// may share one connector and breaker across its peers ([`SharedLane`]).
pub(crate) trait PieceLanes: Send {
    /// Runs `f` with `node`'s connector and breaker.
    fn with_lane(
        &mut self,
        node: NodeId,
        f: &mut dyn FnMut(&mut dyn PeerConnector, &mut PeerHealth),
    );
    /// Whether `node`'s breaker admits it at `now` (a spare's test before a re-place).
    fn eligible(&self, node: &NodeId, now: u64) -> bool;
}

/// One connector and one breaker for every peer (the S4e harness's).
pub(crate) struct SharedLane<'a> {
    pub(crate) connector: &'a mut (dyn PeerConnector + Send),
    pub(crate) health: &'a mut PeerHealth,
}

impl PieceLanes for SharedLane<'_> {
    fn with_lane(
        &mut self,
        _node: NodeId,
        f: &mut dyn FnMut(&mut dyn PeerConnector, &mut PeerHealth),
    ) {
        f(&mut *self.connector, &mut *self.health);
    }
    fn eligible(&self, node: &NodeId, now: u64) -> bool {
        self.health.eligible(node, now)
    }
}

struct Inner<'a> {
    plan: PiecePlan,
    lanes: Box<dyn PieceLanes + 'a>,
    now_ms: Box<dyn FnMut() -> u64 + Send + 'a>,
    mint: Box<PieceMinter<'a>>,
    /// (S4.32 S5e part 3) `(node, stage)` of every member a target answered with a receipt: what a PUT that does not
    /// commit abandons, and what the stage-pin confirm ([`PeerEcStager::confirm`]) probes.
    held: Vec<(NodeId, [u8; 16])>,
}

/// The fixed part of every member's stage of one PUT.
pub(crate) struct PieceScope {
    pub(crate) scope: PeerScope,
    pub(crate) placement_generation: u64,
    pub(crate) topology_generation: u64,
}

/// Object-io's [`PeerPieces`] over C4: one stripe's peer members staged as EC fragments (module doc).
pub(crate) struct PeerEcStager<'a> {
    inner: Mutex<Inner<'a>>,
    fixed: PieceScope,
}

impl<'a> PeerEcStager<'a> {
    /// A stager of `plan`'s peer members over `connector`'s sessions, under `health`'s slot deadline and breaker on the
    /// injected clock `now_ms`, each member's token minted by `mint`.
    pub(crate) fn new(
        plan: PiecePlan,
        fixed: PieceScope,
        connector: &'a mut (dyn PeerConnector + Send),
        health: &'a mut PeerHealth,
        now_ms: &'a mut (dyn FnMut() -> u64 + Send),
        mint: &'a mut PieceMinter<'a>,
    ) -> Self {
        Self::with_lanes(
            plan,
            fixed,
            Box::new(SharedLane { connector, health }),
            Box::new(now_ms),
            Box::new(mint),
        )
    }

    /// (S4.32 S5e part 3) A stager of `plan`'s peer members over `lanes` (each peer's connector and breaker), on the
    /// clock `now_ms`, each member's token minted by `mint`.
    pub(crate) fn with_lanes(
        plan: PiecePlan,
        fixed: PieceScope,
        lanes: Box<dyn PieceLanes + 'a>,
        now_ms: Box<dyn FnMut() -> u64 + Send + 'a>,
        mint: Box<PieceMinter<'a>>,
    ) -> Self {
        Self {
            inner: Mutex::new(Inner {
                plan,
                lanes,
                now_ms,
                mint,
                held: Vec::new(),
            }),
            fixed,
        }
    }

    /// The plan as it stands (members re-placed so far, peers excluded).
    pub(crate) fn plan(&self) -> Option<PiecePlan> {
        self.inner.lock().ok().map(|g| g.plan.clone())
    }

    /// (S4.32 S5e part 3) Abandons every member stage this PUT holds (a PUT that did not commit), each within
    /// min(its peer's slot deadline, `within_ms`); a stage that cannot be reached stays an orphan under its expired
    /// staging lease for the reclaimer (SEAM-05 §3.25).
    pub(crate) fn abandon_all(&self, within_ms: u64) {
        let Ok(mut g) = self.inner.lock() else {
            return;
        };
        let held = core::mem::take(&mut g.held);
        let lanes = &mut g.lanes;
        for (node, stage) in held {
            lanes.with_lane(node, &mut |connector, health| {
                let within = health
                    .slot_deadline_ms(0, within_ms)
                    .min(within_ms)
                    .max(1);
                match connector.session(node, within) {
                    Ok(call) => super::abandon(call, &self.fixed.scope, stage, within),
                    Err(e) => tracing::warn!(
                        peer = ?node,
                        error = ?e,
                        "S4.32 S5e: an EC member stage cannot be abandoned (no session); its record stays an orphan \
                         for the reclaimer"
                    ),
                }
            });
        }
    }

    /// (S4.32 S5e part 3, stage 2: the stage-pin confirm, nv-stx7's #4068 contract) Probes `StageStatus` ONCE for every
    /// member stage this PUT holds ([`confirm_held`]) on its own thread (C4 I/O blocks, as [`PeerPieces::stage`]'s),
    /// all within `within_ms` (what is left of the PUT's context deadline), each call within [`PROBE_CALL_MS`].
    ///
    /// # Errors
    /// Why the PUT may not publish: a stage not answered `Durable`, a refused or unanswered probe, no session, no
    /// time left, or no thread. The caller then publishes nothing and abandons every stage held.
    pub(crate) fn confirm(&self, within_ms: u64) -> Result<(), &'static str> {
        std::thread::scope(|s| {
            std::thread::Builder::new()
                .name("nvstx-c4-probe".into())
                .spawn_scoped(s, || {
                    let mut g = self.inner.lock().map_err(|_| "stager-poisoned")?;
                    let Inner { lanes, held, .. } = &mut *g;
                    confirm_held(held, &mut **lanes, &self.fixed.scope, within_ms)
                })
                .ok()
                .and_then(|h| h.join().ok())
        })
        .unwrap_or(Err("no-probe-thread"))
    }
}

/// (S4.32 S5e part 3, stage 2) The most one `StageStatus` probe may take (it never runs past the PUT's time left).
pub(crate) const PROBE_CALL_MS: u64 = 5_000;

/// (S4.32 S5e part 3, stage 2) The stage-pin confirm over `held` (`(node, stage)` of every member a target answered
/// with a receipt, the receipt's `stage_id`, which `validate_stage_receipt` checked is the stage sent): ONE
/// `StageStatus` per target node (a target answers every stage of the commit that this coordinator opened, so one
/// probe covers all of that node's members and none is probed twice), on that node's lane, each call within
/// min([`PROBE_CALL_MS`], what is left of `within_ms`). `Ok` only when every held stage is answered `Durable`.
///
/// A `Durable` answer holds the stage's pin [`crate::exec::peer_stage::PROBE_HOLD`] (120 s) from this probe, past the
/// commit that follows within the context deadline (at most 60 s); a REPEAT probe does not extend it (#4068 review
/// M1), so nothing here is ever retried, and the first refusal ends the confirm (no later node is probed).
///
/// # Errors
/// The first reason the PUT may not publish (see [`PeerEcStager::confirm`]).
pub(crate) fn confirm_held(
    held: &[(NodeId, [u8; 16])],
    lanes: &mut dyn PieceLanes,
    scope: &PeerScope,
    within_ms: u64,
) -> Result<(), &'static str> {
    let started = std::time::Instant::now();
    let mut nodes: Vec<NodeId> = Vec::new();
    for (node, _) in held {
        if !nodes.contains(node) {
            nodes.push(*node);
        }
    }
    for node in nodes {
        let stages: Vec<[u8; 16]> = held
            .iter()
            .filter(|(n, _)| *n == node)
            .map(|(_, s)| *s)
            .collect();
        let spent = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
        let call_ms = within_ms.saturating_sub(spent).min(PROBE_CALL_MS);
        // SEAM-05 INV-IO-01: the probe never runs past the PUT's deadline; with no time left nothing is published
        if call_ms == 0 {
            tracing::warn!(
                peer = ?node,
                "S4.32 S5e: the stage-pin confirm has no time left before the PUT deadline; refused"
            );
            return Err("probe-deadline");
        }
        let mut out = Err("probe-no-session");
        lanes.with_lane(node, &mut |connector, _health| {
            out = match connector.session(node, call_ms) {
                Ok(call) => match super::stage_status(call, scope, call_ms) {
                    Ok(r) => answered_durable(&r, &stages),
                    Err(e) => {
                        tracing::warn!(
                            peer = ?node,
                            error = ?e,
                            call_ms,
                            "S4.32 S5e: an EC member's StageStatus probe went unanswered; never retried, refused"
                        );
                        Err("probe-unanswered")
                    }
                },
                Err(e) => {
                    tracing::warn!(
                        peer = ?node,
                        error = ?e,
                        "S4.32 S5e: no session for an EC member's StageStatus probe; refused"
                    );
                    Err("probe-no-session")
                }
            };
        });
        out?;
    }
    Ok(())
}

/// Whether `r` is an Ok `StageStatusAnswer` naming every stage of `stages` `Durable`.
fn answered_durable(r: &proto::ResponseEnvelope, stages: &[[u8; 16]]) -> Result<(), &'static str> {
    if r.status != RpcStatus::Ok.to_wire() {
        tracing::warn!(
            status = r.status,
            code = r.error.as_ref().map_or(0, |e| e.code),
            "S4.32 S5e: an EC member's StageStatus probe was refused by its target; refused"
        );
        return Err("probe-refused");
    }
    let Some(Resp::StageStatusAnswer(a)) = r.body.as_ref() else {
        tracing::warn!(
            "S4.32 S5e: an EC member's StageStatus answer has no StageStatusAnswer body; refused"
        );
        return Err("probe-malformed");
    };
    for want in stages {
        let state = a
            .stages
            .iter()
            .find(|s| s.stage_id.as_slice() == want.as_slice())
            .map(|s| s.state);
        // SEAM-05 INV-IO-01: (#4068) a staged piece counts only while its target answers it Durable (its pin held)
        if state != Some(peer::state::DURABLE) {
            tracing::warn!(
                state = ?state,
                "S4.32 S5e: an EC member's stage is not Durable at commit time (its pin lapsed, it was reclaimed or \
                 abandoned); nothing is published"
            );
            return Err("stage-not-durable");
        }
    }
    Ok(())
}

impl PeerPieces for PeerEcStager<'_> {
    fn stage(
        &self,
        pieces: Vec<PeerPiece>,
        budget_ms: u64,
    ) -> Vec<Result<PeerDurable, NvStxError>> {
        // (S4.32 S5e part 3) C4 I/O blocks: the members are staged on their own thread, never on the caller's (the PUT's
        // ingest runs on an async runtime), as the copier's jobs are (`exec::copier::PeerDrives`)
        let n = pieces.len();
        std::thread::scope(|s| {
            std::thread::Builder::new()
                .name("nvstx-c4-ec".into())
                .spawn_scoped(s, || self.stage_here(pieces, budget_ms))
                .ok()
                .and_then(|h| h.join().ok())
        })
        .unwrap_or_else(|| {
            tracing::error!(
                "S4.32 S5e: no thread for an EC stripe's peer members; the PUT is refused"
            );
            (0..n).map(|_| Err(refuse(err::ERR_INTERNAL))).collect()
        })
    }
}

impl PeerEcStager<'_> {
    /// [`PeerPieces::stage`] on the calling thread.
    fn stage_here(
        &self,
        pieces: Vec<PeerPiece>,
        budget_ms: u64,
    ) -> Vec<Result<PeerDurable, NvStxError>> {
        let Ok(mut g) = self.inner.lock() else {
            return pieces
                .iter()
                .map(|_| Err(refuse(err::ERR_INTERNAL)))
                .collect();
        };
        let Inner {
            plan,
            lanes,
            now_ms,
            mint,
            held,
        } = &mut *g;
        // (MED-3) every member, re-place and abandon of the stripe runs inside the PUT's one budget
        let mut budget = PutBudget::new(&mut **now_ms, budget_ms);
        pieces
            .into_iter()
            .map(|p| {
                stage_piece(
                    plan,
                    &mut **lanes,
                    &mut budget,
                    &mut **mint,
                    &self.fixed,
                    p,
                    held,
                )
            })
            .collect()
    }
}

fn refuse(code: nv_stx_errors::ErrorCode) -> NvStxError {
    NvStxError::builder(code).build()
}

/// One peer member: staged on its planned slot, re-placed once on a failure, its receipt in SEAM-04 form.
fn stage_piece(
    plan: &mut PiecePlan,
    lanes: &mut dyn PieceLanes,
    budget: &mut PutBudget<'_>,
    mint: &mut PieceMinter<'_>,
    fixed: &PieceScope,
    piece: PeerPiece,
    held: &mut Vec<(NodeId, [u8; 16])>,
) -> Result<PeerDurable, NvStxError> {
    let member = usize::from(piece.member);
    let record_id = piece.record.record_id;
    // the session's target is the plan's: a piece the plan does not hold is a wiring fault. (S4.32 S5e, S4e-2 review
    // M1) A member re-placed in an earlier stripe of this PUT is still named at its first slot by the later stripes
    // (object-io keeps the members it began with); it goes to its current slot, never back to the excluded peer
    let Some(mut slot) = plan.current(member, piece.node, piece.allocation) else {
        return Err(refuse(err::ERR_INTERNAL));
    };
    let Some(record) = staged_record(piece.record) else {
        return Err(refuse(err::ERR_INTERNAL));
    };
    let bytes = u64::try_from(record.payload.len()).unwrap_or(u64::MAX);
    // (S4.32 S6e (c)) a replica plan's copy is a whole copy (role Replica), else an EC member (role Fragment)
    let wire = plan.wire(member);
    let records = [record];
    let req = SlotRequest {
        scope: &fixed.scope,
        placement_generation: fixed.placement_generation,
        topology_generation: fixed.topology_generation,
        records: &records,
        // the budget is the caller's (`budget`), carried across every member of the stripe
        put_deadline_ms: 0,
    };
    loop {
        if budget.left_ms() == 0 {
            tracing::warn!(
                ec.member = member,
                "C4 EC member not staged: the PUT deadline passed"
            );
            return Err(refuse(err::ERR_DEADLINE_EXCEEDED));
        }
        let now = budget.now();
        let sent = std::time::Instant::now();
        let (node, allocation) = (slot.node, slot.allocation);
        // (S4.32 S5e part 3) only this member's peer's lane is held while its stage runs
        let mut result = Err(StageError::Call(CallError::Unreachable));
        lanes.with_lane(node, &mut |connector, health| {
            let (admitted, transition) = health.admit(&node, now);
            if let Some(t) = transition {
                tracing::warn!(peer = ?node, transition = ?t, "C4 peer breaker transition");
            }
            result = if admitted {
                let mut minter = |f: &MintFor<'_>| -> Option<Minted> {
                    let minted = mint(&PieceMint {
                        node: f.node,
                        member: piece.member,
                        allocation,
                        record_id,
                        cap_key: f.cap_key,
                        replica_target: f.replica_target,
                    })?;
                    // the token binds the allocation the plan chose for this member, never another
                    (minted.allocation == *allocation.as_bytes()).then_some(minted)
                };
                attempt(
                    health,
                    budget,
                    connector,
                    &mut minter,
                    &req,
                    wire,
                    node,
                    bytes,
                )
            } else {
                // an open breaker: not a target (no failure counted), re-placed like a failed member
                Err(StageError::Call(CallError::Unreachable))
            };
        });
        let durable_us = u64::try_from(sent.elapsed().as_micros()).unwrap_or(u64::MAX);
        match result {
            Ok(receipt) => {
                // checked by `validate_stage_receipt` against the session's verified peer and the digest sent; the
                // decoded receipt must name that peer too
                let Some(d) = receipt
                    .receipts
                    .first()
                    .and_then(durability_receipt)
                    .filter(|d| d.node == slot.node && d.record_id == record_id)
                else {
                    tracing::error!(
                        ec.member = member,
                        "C4 EC member's receipt does not decode as this member's; not counted"
                    );
                    return Err(refuse(err::ERR_INTERNAL));
                };
                // (S4.32 S5e part 3) the member's stage, for an abandon and the stage-pin confirm
                held.push((
                    slot.node,
                    <[u8; 16]>::try_from(receipt.stage_id.as_slice()).unwrap_or([0; 16]),
                ));
                // S4.32 S5k: each member's durable time, at debug
                tracing::debug!(
                    ec.member = member,
                    ec.peer = true,
                    ec.node = ?slot.node,
                    ec.durable_us = durable_us,
                    "C4 EC member durable on its peer"
                );
                return Ok(PeerDurable {
                    node: slot.node,
                    receipt: d,
                    durable_us,
                });
            }
            // the coordinator's own input or its kernel's refusal fails on every peer alike: no re-place
            Err(StageError::Input(_) | StageError::Mint) => return Err(refuse(err::ERR_INTERNAL)),
            // a member over the inline bound needs the coordinator's windowed send, not built: refused, never acked
            Err(StageError::NeedsS2b) => return Err(refuse(err::ERR_UNSUPPORTED)),
            Err(e) => {
                let now = budget.now();
                let live = |n: &NodeId| lanes.eligible(n, now);
                match plan.replace(member, &live) {
                    PieceReplace::Replaced(s) => {
                        tracing::warn!(
                            ec.member = member,
                            from = ?slot.node,
                            to = ?s.node,
                            error = ?e,
                            "C4 EC member re-placed once within the layout's caps"
                        );
                        slot = s;
                    }
                    other => {
                        tracing::warn!(
                            ec.member = member,
                            error = ?e,
                            replace = ?other,
                            "C4 EC member has no target within the layout's caps; the PUT is refused 503, never acked"
                        );
                        return Err(refuse(io::IO_ADMISSION_REJECTED));
                    }
                }
            }
        }
    }
}

fn sha256(b: &[u8]) -> [u8; 32] {
    let d = digest::digest(&digest::SHA256, b);
    let mut out = [0u8; 32];
    out.copy_from_slice(d.as_ref());
    out
}

/// One member's record as its SEAM-04 `RecordWrite` wire form (its payload moved, never copied); `None` for a record
/// carried as window parts, or empty.
fn staged_record(r: OwnedRecord) -> Option<pp::StagedRecord> {
    if !r.parts.is_empty() || r.payload.is_empty() {
        return None;
    }
    let payload_sha256 = sha256(&r.payload).to_vec();
    Some(pp::StagedRecord {
        record_id: r.record_id.as_bytes().to_vec(),
        kind: u32::from(r.kind.code()),
        security_domain: r.security_domain.as_bytes().to_vec(),
        representation: Some(representation_wire(&r.representation)),
        logical_length: r.logical_length,
        staging_lease: r.staging_lease.as_bytes().to_vec(),
        payload: r.payload,
        payload_sha256,
        tlvs: r
            .tlvs
            .into_iter()
            .map(|t| pp::RecordTlv {
                typ: u32::from(t.typ),
                flags: u32::from(t.flags),
                value: t.value,
            })
            .collect(),
        payload_len: 0,
    })
}

/// The SEAM-04 receipt of its wire form (the inverse of the target's `receipt_wire`); `None` for any field that does
/// not decode.
pub(crate) fn durability_receipt(d: &pp::DurabilityReceipt) -> Option<DurabilityReceipt> {
    let u16_of = |v: u32| u16::try_from(v).ok();
    Some(DurabilityReceipt {
        receipt_version: u16_of(d.receipt_version)?,
        record_id: RecordId::from_bytes(id16(&d.record_id)?).ok()?,
        tenant: TenantId::from_bytes(id16(&d.tenant)?).ok()?,
        namespace: NamespaceId::from_bytes(id16(&d.namespace)?).ok()?,
        security_domain: SecurityDomainId::from_bytes(id16(&d.security_domain)?).ok()?,
        node: NodeId::from_bytes(id16(&d.node)?).ok()?,
        locator: decode_locator(&d.locator).ok()?,
        allocation_generation: d.allocation_generation,
        logical_length: d.logical_length,
        stored_length: d.stored_length,
        prefix_crc32c: d.prefix_crc32c,
        payload_crc32c: d.payload_crc32c,
        representation: representation_of(d.representation.as_ref()?)?,
        flush_profile: FlushProfile::from_code(u16_of(d.flush_profile)?).ok()?,
        qualification: Qualification::from_code(u16_of(d.qualification)?).ok()?,
        sync_seq: d.sync_seq,
        writer_epoch: d.writer_epoch,
        staging_lease_id: StagingLeaseId::from_bytes(id16(&d.staging_lease_id)?).ok()?,
        provider_digest: ArtifactDigest::from_cbe(
            <[u8; 32]>::try_from(d.provider_digest.as_slice()).ok()?,
        ),
        scope_capability: ScopedCapabilityId::from_bytes(id16(&d.scope_capability)?).ok()?,
    })
}
