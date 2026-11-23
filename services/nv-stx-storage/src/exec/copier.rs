//! S4.32 slice S5 part 2 (DESIGN §3.5, §3.6): the cross-server copier. A PUT whose W1 placement is bound copies (C3, or
//! D2 on two servers) is written as Rob q125's copies (`PutSession::set_copies`), with each slot a pool of
//! [`PeerDrives`]: slot 0 the session's home pool, a D2 slot on the coordinator's own node its named local pool, and each
//! peer slot one synthetic pool per peer, whose ID is that peer's own pool (the pool its receipts name).
//!
//! - [`PeerDrives::write_job`] on a peer slot stages the job's records on the slot's node through
//!   [`super::peer_client::stage_peer_slots`] (the slot deadline, the per-peer breaker, `AbandonStage` on a failed
//!   stage; windowed above the inline bound on a session that carries windows), under a `ReplicaWrite` (kind 6) token
//!   the coordinator kernel's issuer mints from the session's VERIFIED holder facts ([`PeerCall::replica_target`]) and
//!   the peer's allocation ([`PeerAllocations`]). It runs on its own thread (C4 I/O blocks), so the PUT's runtime never
//!   waits on it. The receipts come back as the target's SEAM-04 `DurabilityReceipt`s, each naming the slot's node.
//! - A failed peer stage fails its job, so the PUT fails retryable (`IO_ADMISSION_REJECTED` with Retry-After), never
//!   acked with fewer copies (SEAM-05 INV-IO-17); every stage it held is then abandoned ([`PeerPut::abandon_all`]).
//! - The ONE re-place of a failed slot (DESIGN §3.5) happens at the W1 pin, before any byte ([`prepare`]): a peer whose
//!   session cannot be opened, or whose breaker is open, is re-placed once on the next eligible node of the W4 snapshot
//!   that no other slot holds. After that the slot's pool is fixed: object-io holds each copy's receipts to the pool
//!   its job was sent to (`InFlight::receipts`), so a slot that fails mid-PUT is never re-placed.
//! - [`PeerPut::w6`] is the W6 re-check (DESIGN §3.5 rule 2): each record's held copies against the placement as
//!   re-placed, under the layout's OWN caps, over a snapshot read again; a refusal publishes nothing.
//!
//! [`PeerCall::replica_target`]: super::peer_client::PeerCall::replica_target
#![cfg_attr(
    not(test),
    allow(
        dead_code,
        reason = "S4.32 S5 part 2: no live start supplies a copier (no product W1Source, no peer allocation source) \
                  until S5b; tests inject one"
    )
)]

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Instant;

use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use nv_stx_auth::capability::{MAX_REPLICA_RECORDS, ReplicaAllocation};
use nv_stx_encoded_store::receipt::DurabilityReceipt;
use nv_stx_encoded_store::store::{StoreOps, StoreScope, WriteIo};
use nv_stx_errors::{NvStxError, err, io};
use nv_stx_format::desc::MediaClass;
use nv_stx_format::segment::LaneClass;
use nv_stx_kernel::authority::replica_write::{ReplicaWriteIssue, issue_replica_write};
use nv_stx_object_io::pipeline::drive_io::{
    DriveFuture, DriveId, DynDriveIo, OwnedRecord, WriteDone, WriteJob,
};
use nv_stx_object_io::pipeline::ec::CopyRows;
use nv_stx_rpc::proto::peer as pp;
use nv_stx_types::context::RequestContext;
use nv_stx_types::generation::PlacementGeneration;
use nv_stx_types::id::{AllocationId, CommitId, NodeId, RecordId, ScopedCapabilityId, ServerId};
use nv_stx_types::scope::NamespaceScope;
use nv_stx_types::topology::InstanceRef;

use super::cross_server::{REFUSE_RETRY_AFTER_S, ResolvedPlacement, W1View, W6Refusal};
use super::peer_client::breaker::{PeerHealth, Tuning};
use super::peer_client::ec::{PeerEcStager, PieceLanes, PieceMint, PiecePlan, PieceScope};
use super::peer_client::plan::{CopyPlan as PeerPlan, CopyTarget, Replace};
use super::peer_client::{
    MintFor, Minted, PeerConnector, PeerScope, SlotOutcome, SlotRequest, abandon, stage_peer_slots,
};
use super::peer_stage::{receipt_from_wire, staged_from_owned};

/// Where a peer node keeps the namespace's writes: the pool its copy's job is sent to (with a named allocation, the
/// pool ID its receipts' locators name; with the target-chosen marker, a synthetic ID that only routes the job,
/// [`target_chosen_pool`]) and the allocation `StageProtected.allocation` and the token bind: the peer's OWN allocation
/// of the namespace, or the target-chosen marker.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct PeerPool {
    pub(crate) pool: DriveId,
    pub(crate) allocation: ReplicaAllocation,
}

/// (S4.32 S5 part 3) The synthetic pool a target-chosen copy's job on peer `node` is routed by: a fixed tag over the
/// node's own bytes, never written to and never recorded (the receipts name the peer's real pool). The bed W1 source's
/// snapshot gives each peer this pool too, so the evaluator can count it.
pub(crate) fn target_chosen_pool(node: &NodeId) -> DriveId {
    let mut b = *node.as_bytes();
    b[0] ^= 0xA5;
    b[15] ^= 0x5A;
    if b == *node.as_bytes() || b == [0; 16] {
        b[1] ^= 0xFF;
    }
    b
}

/// (S4.32 S5 part 3) The live [`PeerAllocations`]: every peer chooses its own current write allocation of the
/// namespace (SEAM-08 co-owner nv-stx8's ruling (a)), so the copier needs no prior knowledge of a peer's pools. The
/// receipt's locator is then the location of record.
pub(crate) struct TargetChosenAllocations;

impl PeerAllocations for TargetChosenAllocations {
    fn locate(
        &self,
        node: &NodeId,
        _pool: Option<&DriveId>,
        _scope: &NamespaceScope,
    ) -> Option<PeerPool> {
        Some(PeerPool {
            pool: target_chosen_pool(node),
            allocation: ReplicaAllocation::TargetChosen,
        })
    }
}

/// The coordinator's source of each peer's allocation of a namespace. No SEAM-08 message, `0x22` entry or bed source
/// carries a peer's allocation (it is drawn at the peer's pool init and lives in its `ALLOC.desc`): the live source is
/// [`TargetChosenAllocations`] (the marker), and a test may name a peer's allocation instead.
pub(crate) trait PeerAllocations: Send + Sync {
    /// `node`'s pool and allocation of `scope`'s namespace; `pool` names the pool when the layout does (D2), else the
    /// node's own choice (C3). `None`: the node cannot take the slot.
    fn locate(
        &self,
        node: &NodeId,
        pool: Option<&DriveId>,
        scope: &NamespaceScope,
    ) -> Option<PeerPool>;
}

/// (S4.32 S5 part 3, item 4; DESIGN §3.5) What one copied PUT's protection is, filled by the copier when its W6
/// re-check passes, immediately before the publication: in memory only (never written to the wire; the durable evidence
/// stays the 0x22 placements), read by the report surfaces ([`Copier::last_receipt`], the DEBUG line).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ProtectionReceipt {
    /// The DESIGN §3.6 case of the placement (C3, D2).
    pub(crate) case: nv_stx_topology::layout::Case,
    /// Each slot's durable copy, slot 0 the coordinator's.
    pub(crate) slots: Vec<ReceiptSlot>,
    /// How the PUT is acknowledged: a copied PUT is two-sync (the S9 holders' one-sync is later).
    pub(crate) ack_mode: nv_stx_metadata::catalog::AckMode,
    /// Below the cluster's target policy (D2: UNDER_PROTECTED).
    pub(crate) below_policy: bool,
}

/// One slot of a [`ProtectionReceipt`]: its node, and its location from the receipts' locators (the location of
/// record, never the marker), with the digest of what it holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ReceiptSlot {
    pub(crate) node: NodeId,
    pub(crate) pool: DriveId,
    pub(crate) allocation: [u8; 16],
    /// SHA-256 over each record the slot holds, in order: its ID, logical length and payload CRC-32C. Equal on every
    /// slot of a PUT whose copies hold the same records.
    pub(crate) digest: [u8; 32],
}

fn slot_of(receipts: &[&DurabilityReceipt]) -> Option<ReceiptSlot> {
    let first = receipts.first()?;
    let mut ctx = aws_lc_rs::digest::Context::new(&aws_lc_rs::digest::SHA256);
    for r in receipts {
        ctx.update(r.record_id.as_bytes());
        ctx.update(&r.logical_length.to_be_bytes());
        ctx.update(&r.payload_crc32c.to_be_bytes());
    }
    let digest = <[u8; 32]>::try_from(ctx.finish().as_ref()).ok()?;
    Some(ReceiptSlot {
        node: first.node,
        pool: first.locator.pool_id,
        allocation: first.locator.allocation_id,
        digest,
    })
}

/// The [`ProtectionReceipt`] of `placement` over each record's receipt (slot 0) and its copies (slots 1.., in slot
/// order); `None` when a record lacks a slot's copy.
fn protection_receipt(
    placement: &ResolvedPlacement,
    receipts: &[DurabilityReceipt],
    copies: Option<&CopyRows>,
) -> Option<ProtectionReceipt> {
    let n = placement.slots().len().max(1);
    let mut per_slot: Vec<Vec<&DurabilityReceipt>> = vec![Vec::new(); n];
    for r in receipts {
        per_slot.first_mut()?.push(r);
        let extra = copies.map(|c| c.of(&r.record_id)).unwrap_or_default();
        if extra.len() + 1 != n {
            return None;
        }
        for (i, c) in extra.iter().enumerate() {
            per_slot.get_mut(i + 1)?.push(c);
        }
    }
    Some(ProtectionReceipt {
        case: placement.case(),
        slots: per_slot.iter().map(|s| slot_of(s)).collect::<Option<_>>()?,
        ack_mode: nv_stx_metadata::catalog::AckMode::TwoSync,
        below_policy: placement.below_policy(),
    })
}

/// (S4.32 S5 part 3, MED-2) One peer's lane: its own C4 connector (its session) and its own breaker, under its own
/// lock, so a stage to one peer never waits on another's (a C4 session carries one REQUEST at a time anyway).
struct Lane {
    connector: Box<dyn PeerConnector + Send>,
    health: PeerHealth,
}

/// (S4.32 S5 part 3, MED-2) Opens one peer's connector: the live start's dials that peer only, under its E-08 grant.
pub(crate) type ConnectorFactory =
    Box<dyn Fn(NodeId) -> Box<dyn PeerConnector + Send> + Send + Sync>;

/// This node's cross-server copier: one lane per peer (its C4 session and breaker), and the peers' allocations.
pub(crate) struct Copier {
    me: NodeId,
    /// This coordinator kernel's SEAM-11 instance (the token's issuer).
    issuer: InstanceRef,
    factory: ConnectorFactory,
    tuning: Tuning,
    /// (MED-2) This lock is held only to find or open a peer's lane, never across a stage or a session open.
    lanes: Mutex<BTreeMap<NodeId, Arc<Mutex<Lane>>>>,
    allocations: Arc<dyn PeerAllocations>,
    /// The breaker's monotonic clock origin.
    epoch: Instant,
    /// Each copied PUT's C4 budget: every stage, re-place and `AbandonStage` of it runs inside this many ms.
    put_budget_ms: u64,
    /// (item 4) The last copied PUT's [`ProtectionReceipt`], for the report surfaces.
    last_receipt: Mutex<Option<ProtectionReceipt>>,
}

/// How many peer copies (one per peer slot job) the copier held since the start.
static COPIES_PLACED: AtomicU64 = AtomicU64::new(0);
/// How many peer slots were re-placed (once each, at the W1 pin) since the start.
static SLOTS_REPLACED: AtomicU64 = AtomicU64::new(0);
/// How many copied PUTs were placed below the cluster's target policy (D2: UNDER_PROTECTED) since the start.
static BELOW_POLICY: AtomicU64 = AtomicU64::new(0);
/// The last coverage label the copier logged: 0 none yet, 1 protected, 2 under_protected.
static LABEL: AtomicU8 = AtomicU8::new(0);

/// Peer copies held since the start.
pub(crate) fn copies_placed_count() -> u64 {
    COPIES_PLACED.load(Ordering::Relaxed)
}

/// Peer slots re-placed since the start.
pub(crate) fn slots_replaced_count() -> u64 {
    SLOTS_REPLACED.load(Ordering::Relaxed)
}

/// Copied PUTs placed below policy (UNDER_PROTECTED) since the start.
pub(crate) fn below_policy_count() -> u64 {
    BELOW_POLICY.load(Ordering::Relaxed)
}

/// DESIGN §3.6 reporting: one WARN per level change of the copied PUTs' coverage (protected / under_protected), never
/// one per PUT, and the below-policy count.
fn report_coverage(p: &ResolvedPlacement) {
    let below = p.below_policy();
    if below {
        BELOW_POLICY.fetch_add(1, Ordering::Relaxed);
    }
    let now = if below { 2 } else { 1 };
    if LABEL.swap(now, Ordering::AcqRel) != now {
        let c = p.coverage();
        tracing::warn!(
            case = p.case().as_str(),
            label = if below {
                "under_protected"
            } else {
                "protected"
            },
            below_policy = below,
            distinct_servers = c.distinct_servers,
            tolerated_servers = c.tolerated_servers,
            "S4.32 S5: cross-server copies now written at this coverage level"
        );
    }
}

fn random16() -> Option<[u8; 16]> {
    let mut b = [0u8; 16];
    SystemRandom::new().fill(&mut b).ok()?;
    // an all-zero id is refused (SEAM-02); one fixed bit keeps a random id non-zero
    b[0] |= 1;
    Some(b)
}

/// The answer to a refused job: `code` with the PUT's Retry-After, and the job's payloads handed back unchanged.
fn refused(job: WriteJob, code: nv_stx_errors::ErrorCode) -> WriteDone {
    WriteDone {
        receipts: Err(NvStxError::builder(code)
            .retry_after(REFUSE_RETRY_AFTER_S * 1000)
            .build()),
        payloads: job.records.into_iter().map(|r| r.payload).collect(),
    }
}

impl Copier {
    /// The copier of node `me` (its kernel instance `issuer`), each peer's lane opened by `factory` with a breaker of
    /// `tuning`, the peers' allocations from `allocations`, and `put_budget_ms` of C4 time per PUT.
    pub(crate) fn new(
        me: NodeId,
        issuer: InstanceRef,
        factory: ConnectorFactory,
        tuning: Tuning,
        allocations: Arc<dyn PeerAllocations>,
        put_budget_ms: u64,
    ) -> Self {
        Self {
            me,
            issuer,
            factory,
            tuning,
            lanes: Mutex::new(BTreeMap::new()),
            allocations,
            epoch: Instant::now(),
            put_budget_ms,
            last_receipt: Mutex::new(None),
        }
    }

    /// (item 4) The [`ProtectionReceipt`] of the last copied PUT whose W6 re-check passed (the report surfaces read it).
    pub(crate) fn last_receipt(&self) -> Option<ProtectionReceipt> {
        self.last_receipt
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    fn now_ms(&self) -> u64 {
        u64::try_from(self.epoch.elapsed().as_millis()).unwrap_or(u64::MAX)
    }

    /// (MED-2) `node`'s lane, opened on first use (its breaker starts closed); the lanes' lock is released on return.
    fn lane(&self, node: NodeId) -> Arc<Mutex<Lane>> {
        let mut lanes = self.lanes.lock().unwrap_or_else(PoisonError::into_inner);
        Arc::clone(lanes.entry(node).or_insert_with(|| {
            let mut health = PeerHealth::new(self.tuning);
            health.add_peer(node);
            Arc::new(Mutex::new(Lane {
                connector: (self.factory)(node),
                health,
            }))
        }))
    }

    /// Whether `node` can take a slot now: its breaker admits it and its C4 session opens within `within_ms`. A session
    /// that cannot be opened is charged to the peer's breaker, as a failed stage is.
    fn reachable(&self, node: NodeId, within_ms: u64) -> bool {
        let now = self.now_ms();
        let lane = self.lane(node);
        let mut g = lane.lock().unwrap_or_else(PoisonError::into_inner);
        let Lane { connector, health } = &mut *g;
        if !health.eligible(&node, now) {
            return false;
        }
        match connector.session(node, within_ms) {
            Ok(_) => true,
            Err(e) => {
                tracing::warn!(peer = ?node, error = ?e, "S4.32 S5: a peer slot's C4 session cannot be opened");
                if let Some(t) = health.on_failure(&node, now) {
                    tracing::warn!(peer = ?node, transition = ?t, "C4 peer breaker transition");
                }
                false
            }
        }
    }
}

/// One peer slot of a copied PUT, fixed at the W1 pin.
#[derive(Clone, Copy, Debug)]
struct PeerSlot {
    index: u8,
    node: NodeId,
    pool: DriveId,
    allocation: ReplicaAllocation,
}

/// One copied PUT's peer side: its slots, the token's facts, and the stages it holds.
pub(crate) struct PeerPut {
    copier: Arc<Copier>,
    ctx: Arc<RequestContext>,
    commit: CommitId,
    scope: PeerScope,
    placement_generation: u64,
    topology_generation: u64,
    /// The placement as re-placed at the W1 pin: what [`Self::w6`] holds the copies to.
    placement: ResolvedPlacement,
    slots: Vec<PeerSlot>,
    /// `(node, stage)` of every stage a target answered with a receipt.
    held: Mutex<Vec<(NodeId, [u8; 16])>>,
    /// A peer stage failed (the PUT is then answered retryable).
    failed: AtomicBool,
    started: Instant,
}

impl PeerPut {
    /// What is left of this PUT's C4 budget.
    fn left_ms(&self) -> u64 {
        let spent = u64::try_from(self.started.elapsed().as_millis()).unwrap_or(u64::MAX);
        self.copier.put_budget_ms.saturating_sub(spent)
    }

    /// Whether a peer stage of this PUT failed.
    pub(crate) fn failed(&self) -> bool {
        self.failed.load(Ordering::Acquire)
    }

    /// The placement the copies are held to (re-placed at the W1 pin).
    pub(crate) fn placement(&self) -> &ResolvedPlacement {
        &self.placement
    }

    /// The `(node, stage)` of every stage this PUT holds.
    pub(crate) fn held(&self) -> Vec<(NodeId, [u8; 16])> {
        self.held
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    fn mint(&self, m: &MintFor<'_>, slot: &PeerSlot, ids: &[RecordId]) -> Option<Minted> {
        // SEAM-14 INV-AUZ-34: the token's holder is the session's VERIFIED peer, the slot's node, never another
        let target = m.replica_target?;
        if target.service.node != m.node || m.node != slot.node {
            return None;
        }
        let placement = PlacementGeneration::new(self.placement_generation)?;
        let stage_id = random16()?;
        let capability_id = ScopedCapabilityId::from_bytes(random16()?).ok()?;
        let issued = issue_replica_write(
            &ReplicaWriteIssue {
                ctx: &self.ctx,
                commit_id: self.commit,
                // SEAM-14 INV-AUZ-32: the slot's allocation as StageProtected carries it: the marker or the named one
                allocation: slot.allocation,
                placement,
                record_ids: ids,
                target,
                issuer: self.copier.issuer,
                issued_at_ms: 0,
                ttl_ms: None,
            },
            capability_id,
            m.cap_key,
        )
        .ok()?;
        Some(Minted {
            stage_id,
            allocation: slot.allocation.to_wire(),
            capability: issued.token().to_vec(),
        })
    }

    /// Stages `job`'s records on `slot`'s node (blocking: the caller's own thread) and answers its receipts.
    fn stage_job(&self, slot: PeerSlot, job: WriteJob) -> WriteDone {
        let staged: Option<Vec<pp::StagedRecord>> =
            job.records.iter().map(staged_from_owned).collect();
        let ids: Vec<RecordId> = job.records.iter().map(|r| r.record_id).collect();
        let Some(staged) = staged.filter(|_| (1..=MAX_REPLICA_RECORDS).contains(&ids.len())) else {
            tracing::error!(
                records = ids.len(),
                "S4.32 S5: a copy job has no wire form (an empty record, or more records than one token binds)"
            );
            self.failed.store(true, Ordering::Release);
            return refused(job, err::ERR_INTERNAL);
        };
        // the slot at its own index; the slots before it are the PUT's other copies, never staged here
        let mut targets: Vec<CopyTarget> = (0..slot.index)
            .map(|i| CopyTarget::Local([0xF0 ^ i; 16]))
            .collect();
        targets.push(CopyTarget::Peer(slot.node));
        let Ok(mut plan) = PeerPlan::new(self.copier.me, &targets) else {
            self.failed.store(true, Ordering::Release);
            return refused(job, err::ERR_INTERNAL);
        };
        let outcome = {
            // (MED-2) only this slot's peer's lane is held while its stage runs: the PUT's other slots and the node's
            // other PUTs stage to other peers at the same time
            let lane = self.copier.lane(slot.node);
            let mut g = lane.lock().unwrap_or_else(PoisonError::into_inner);
            let Lane { connector, health } = &mut *g;
            let copier = &self.copier;
            let mut now = || copier.now_ms();
            let mut mint = |m: &MintFor<'_>| self.mint(m, &slot, &ids);
            // no re-place mid-PUT (module doc): the slot's pool is fixed, so no eligible peer is offered
            stage_peer_slots(
                &mut plan,
                &[],
                health,
                &mut now,
                connector.as_mut(),
                &mut mint,
                &SlotRequest {
                    scope: &self.scope,
                    placement_generation: self.placement_generation,
                    topology_generation: self.topology_generation,
                    records: &staged,
                    put_deadline_ms: self.left_ms(),
                },
            )
        };
        match outcome.into_iter().next() {
            Some(SlotOutcome::Held { node, receipt, .. }) => {
                let stage = <[u8; 16]>::try_from(receipt.stage_id.as_slice()).unwrap_or([0; 16]);
                self.held
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .push((node, stage));
                // SEAM-08 INV-RPC-31: the target's own SEAM-04 receipts, carried unchanged; each names the slot's node
                let receipts: Option<Vec<DurabilityReceipt>> = receipt
                    .receipts
                    .iter()
                    .map(|w| {
                        receipt_from_wire(w)
                            .map(|(d, _)| d)
                            .filter(|d| d.node == slot.node)
                    })
                    .collect();
                match receipts.filter(|r| one_location(r, slot.allocation)) {
                    Some(r) if r.len() == ids.len() => {
                        COPIES_PLACED.fetch_add(1, Ordering::Relaxed);
                        WriteDone {
                            receipts: Ok(r),
                            payloads: job.records.into_iter().map(|r| r.payload).collect(),
                        }
                    }
                    _ => {
                        tracing::error!(
                            peer = ?slot.node,
                            "S4.32 S5: a peer's receipts do not decode, name another node, or disagree on their \
                             allocation; no copy is counted"
                        );
                        self.failed.store(true, Ordering::Release);
                        refused(job, io::IO_ADMISSION_REJECTED)
                    }
                }
            }
            Some(SlotOutcome::Failed { error, .. }) => {
                tracing::warn!(
                    peer = ?slot.node,
                    slot = slot.index,
                    error = ?error,
                    "S4.32 S5: a peer copy failed; the PUT is refused retryable, never acked with fewer copies"
                );
                self.failed.store(true, Ordering::Release);
                refused(job, io::IO_ADMISSION_REJECTED)
            }
            None => {
                self.failed.store(true, Ordering::Release);
                refused(job, err::ERR_INTERNAL)
            }
        }
    }

    /// Abandons every stage this PUT holds (a PUT that did not commit), inside what is left of its budget; with none
    /// left the records stay orphans under the expired staging lease (SEAM-05 §3.25).
    pub(crate) fn abandon_all(&self) {
        let held: Vec<_> =
            core::mem::take(&mut *self.held.lock().unwrap_or_else(PoisonError::into_inner));
        if held.is_empty() {
            return;
        }
        let left = self.left_ms();
        if left == 0 {
            tracing::warn!(
                stages = held.len(),
                "S4.32 S5: the PUT's budget has passed; its peer stages stay orphans for the reclaimer"
            );
            return;
        }
        for (node, stage) in held {
            let lane = self.copier.lane(node);
            let mut g = lane.lock().unwrap_or_else(PoisonError::into_inner);
            // (LOW-4) each abandon within min(the peer's slot deadline, what is left), so one hung peer never spends
            // the budget of the others' abandons
            let within = g.health.slot_deadline_ms(0, left).min(left).max(1);
            match g.connector.session(node, within) {
                Ok(call) => abandon(call, &self.scope, stage, within),
                Err(e) => tracing::warn!(
                    peer = ?node,
                    error = ?e,
                    "S4.32 S5: a peer stage cannot be abandoned (no session); its records stay orphans for the \
                     reclaimer"
                ),
            }
        }
    }

    /// The W6 re-check (DESIGN §3.5 rule 2) over each record's receipt and its copies, against `view` read again:
    /// every record held on exactly the placement's slots (as re-placed), the layout's own per-server cap, distinct
    /// pools and as many servers as placed. No view refuses (fail closed).
    ///
    /// # Errors
    /// The first record's [`W6Refusal`].
    pub(crate) fn w6(
        &self,
        view: Option<W1View>,
        receipts: &[DurabilityReceipt],
        copies: Option<&CopyRows>,
    ) -> Result<(), W6Refusal> {
        let Some(view) = view else {
            return Err(W6Refusal::NotMember);
        };
        for r in receipts {
            let mut held = vec![(r.node, r.locator.pool_id)];
            if let Some(c) = copies {
                held.extend(
                    c.of(&r.record_id)
                        .iter()
                        .map(|c| (c.node, c.locator.pool_id)),
                );
            }
            self.placement.recheck(&view.snapshot, &held)?;
        }
        // (item 4) the PUT's protection, from the receipts it is published with
        let Some(receipt) = protection_receipt(&self.placement, receipts, copies) else {
            return Err(W6Refusal::NotTheLayout);
        };
        tracing::debug!(
            case = receipt.case.as_str(),
            slots = receipt.slots.len(),
            ack_mode = receipt.ack_mode.as_str(),
            below_policy = receipt.below_policy,
            "S4.32 S5: a copied PUT's protection receipt"
        );
        *self
            .copier
            .last_receipt
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(receipt);
        Ok(())
    }
}

/// (S4.32 S5 part 3) Whether the receipts of one peer job name ONE location: every record at the same pool, allocation
/// and allocation generation, and, for a named allocation, that allocation. A receipt set that disagrees is refused
/// before the slot counts (the receipt's locator is the location of record, never the marker).
pub(crate) fn one_location(receipts: &[DurabilityReceipt], allocation: ReplicaAllocation) -> bool {
    let Some(first) = receipts.first() else {
        return false;
    };
    // SEAM-08 INV-RPC-22: a copy counts only as the durable receipts of one location the target wrote
    let named = match allocation {
        ReplicaAllocation::Named(a) => first.locator.allocation_id == *a.as_bytes(),
        // S4.32 S5 part 3 (XO MAJOR, nv-stx8 LOW): a target answering the marker as its location names no allocation
        ReplicaAllocation::TargetChosen => {
            first.locator.allocation_id != nv_stx_auth::capability::TARGET_CHOSEN_WIRE
        }
    };
    named
        && receipts.iter().all(|r| {
            r.locator.pool_id == first.locator.pool_id
                && r.locator.allocation_id == first.locator.allocation_id
                && r.allocation_generation == first.allocation_generation
        })
}

/// A copied PUT's pools: the node's own drives, and one synthetic pool per peer slot (its ID the peer's own pool).
pub(crate) struct PeerDrives<'a> {
    local: &'a dyn DynDriveIo,
    ids: Vec<DriveId>,
    put: Arc<PeerPut>,
}

impl PeerDrives<'_> {
    /// The PUT's peer side.
    pub(crate) fn put(&self) -> &Arc<PeerPut> {
        &self.put
    }
}

impl DynDriveIo for PeerDrives<'_> {
    fn pool_ids(&self) -> &[DriveId] {
        &self.ids
    }

    /// (S4.32 S5 part 3) A peer slot under the target-chosen marker: its receipts name the peer's own location.
    fn target_chosen(&self, pool: DriveId) -> bool {
        self.put
            .slots
            .iter()
            .any(|s| s.pool == pool && s.allocation == ReplicaAllocation::TargetChosen)
    }

    fn write_job(&self, pool: DriveId, job: WriteJob) -> DriveFuture<'_> {
        let Some(slot) = self.put.slots.iter().copied().find(|s| s.pool == pool) else {
            return self.local.write_job(pool, job);
        };
        let put = Arc::clone(&self.put);
        Box::pin(async move {
            let (tx, rx) = tokio::sync::oneshot::channel();
            let spawned = std::thread::Builder::new()
                .name("nvstx-c4-stage".into())
                .spawn(move || {
                    let _ = tx.send(put.stage_job(slot, job));
                });
            if spawned.is_err() {
                tracing::error!(
                    "S4.32 S5: no thread for a peer copy job; the PUT is refused retryable"
                );
                return WriteDone {
                    receipts: Err(NvStxError::builder(io::IO_ADMISSION_REJECTED)
                        .retry_after(REFUSE_RETRY_AFTER_S * 1000)
                        .build()),
                    payloads: Vec::new(),
                };
            }
            rx.await.unwrap_or_else(|_| WriteDone {
                receipts: Err(NvStxError::builder(err::ERR_INTERNAL).build()),
                payloads: Vec::new(),
            })
        })
    }
}

/// The PEER scope of `ctx`'s commit `commit` (SEAM-08 §3.4): every field from the coordinator's own verified context.
fn peer_scope(ctx: &RequestContext, commit: CommitId) -> PeerScope {
    let s = ctx.scope();
    let p = ctx.profile();
    PeerScope {
        tenant: *s.tenant.as_bytes(),
        namespace: *s.namespace.as_bytes(),
        profile_id: *p.profile_id.as_bytes(),
        profile_version: p.profile_version.get(),
        policy_generation: ctx.policy_generation().get(),
        namespace_epoch: ctx.fencing().namespace_epoch.get(),
        storage_format_version: u32::from(ctx.storage_format().0),
        request_id: *ctx.request_id().as_bytes(),
        commit_id: *commit.as_bytes(),
        // the PUT's own trace context is not threaded to the copier in this slice: an empty W3C context
        trace: vec![0u8; nv_stx_rpc::exec::TRACE_LEN],
        config_generation: 1,
    }
}

/// Why [`prepare`] refused a bound copies PUT before any byte (answered 503 with Retry-After).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum CopierRefusal {
    /// A coordinator slot names a pool this node does not write the namespace on.
    LocalPool,
    /// A peer slot's node cannot take it and no other eligible node could (its one re-place found none, or failed).
    NoPeer,
    /// A peer's pool collides with another slot's.
    PoolClash,
    /// The placement's slots do not start with the coordinator's own copy.
    NotTheLayout,
}

impl CopierRefusal {
    /// The reason as log text.
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::LocalPool => "coordinator-pool-not-writable",
            Self::NoPeer => "no-peer-for-a-slot",
            Self::PoolClash => "two-slots-on-one-pool",
            Self::NotTheLayout => "not-the-placed-layout",
        }
    }
}

/// What a copied PUT is written with: its pools for `PutSession::set_copies` (slot order, slot 0 the home pool), the
/// [`PeerDrives`] they are written through, and the node-local copy pools beyond the home (their streams end with the
/// PUT's).
pub(crate) struct Prepared<'a> {
    pub(crate) drives: PeerDrives<'a>,
    pub(crate) pools: Vec<(DriveId, StoreScope)>,
    pub(crate) local_extra: Vec<StoreScope>,
}

/// The cross-server copies of one PUT (commit `commit` of `ctx`, pinned at placement generation
/// `placement_generation`) under `placement` (C3 or D2, from `view`), over this node's `local` drives and their write
/// `scopes` (`home` the session's own). Each peer slot's node must be reachable now; one that is not is re-placed ONCE
/// on the first eligible node of `view` that no slot holds (DESIGN §3.5), or the PUT is refused.
///
/// # Errors
/// [`CopierRefusal`]: the PUT is answered 503 with Retry-After before any byte.
#[allow(
    clippy::too_many_arguments,
    reason = "one PUT's W1 facts, each borrowed from route_put"
)]
pub(crate) fn prepare<'a>(
    copier: &Arc<Copier>,
    placement: &ResolvedPlacement,
    view: &W1View,
    ctx: &Arc<RequestContext>,
    commit: CommitId,
    placement_generation: u64,
    local: &'a dyn DynDriveIo,
    scopes: &[(DriveId, StoreScope)],
    home: usize,
) -> Result<Prepared<'a>, CopierRefusal> {
    let me = copier.me;
    let (home_pool, home_scope) = scopes.get(home).cloned().ok_or(CopierRefusal::LocalPool)?;
    let slots = placement.slots();
    let first = slots.first().ok_or(CopierRefusal::NotTheLayout)?;
    if first.node != me {
        return Err(CopierRefusal::NotTheLayout);
    }
    let ns = *ctx.scope();
    let mut effective = placement.clone();
    let mut pools: Vec<(DriveId, StoreScope)> = vec![(home_pool, home_scope.clone())];
    let mut local_extra = Vec::new();
    let mut peer_slots = Vec::new();
    // the nodes the slots hold, so a re-place never lands on one of them
    let mut holding: Vec<NodeId> = slots.iter().map(|s| s.node).collect();
    for s in slots.iter().skip(1) {
        if s.node == me {
            // a D2 copy on this node's own named pool; the layout's slot-0 pool stands in when it names the home pool
            let want = match s.pool {
                Some(p) if p == home_pool => first.pool.ok_or(CopierRefusal::LocalPool)?,
                Some(p) => p,
                None => return Err(CopierRefusal::LocalPool),
            };
            let scope = scopes
                .iter()
                .find(|(p, _)| *p == want)
                .map(|(_, sc)| sc.clone())
                .ok_or(CopierRefusal::LocalPool)?;
            local_extra.push(scope.clone());
            pools.push((want, scope));
            continue;
        }
        let mut node = s.node;
        let mut located = copier
            .allocations
            .locate(&node, s.pool.as_ref(), &ns)
            .filter(|_| copier.reachable(node, copier.put_budget_ms));
        if located.is_none() {
            // DESIGN §3.5: the slot is re-placed ONCE, on the first eligible node no slot holds, before any byte
            let mut plan =
                PeerPlan::new(me, &[CopyTarget::Peer(node)]).map_err(|_| CopierRefusal::NoPeer)?;
            // (LOW-3) never a node another slot holds, nor one on a server another slot already holds
            let taken: Vec<ServerId> = effective
                .slots()
                .iter()
                .filter(|o| o.index != s.index)
                .map(|o| o.server)
                .collect();
            let free: Vec<NodeId> = view
                .eligible
                .iter()
                .copied()
                .filter(|n| !holding.contains(n))
                .filter(|n| {
                    view.snapshot
                        .node(n)
                        .and_then(|v| v.server)
                        .is_some_and(|sv| !taken.contains(&sv))
                })
                .collect();
            let Replace::Replaced(next) = plan.replace(0, &free) else {
                tracing::warn!(slot = s.index, peer = ?node, "S4.32 S5: a peer slot has no re-place; the PUT is refused");
                return Err(CopierRefusal::NoPeer);
            };
            let server: ServerId = view
                .snapshot
                .node(&next)
                .and_then(|v| v.server)
                .ok_or(CopierRefusal::NoPeer)?;
            tracing::warn!(slot = s.index, from = ?node, to = ?next, "S4.32 S5: a peer slot re-placed once, before any byte");
            SLOTS_REPLACED.fetch_add(1, Ordering::Relaxed);
            node = next;
            located = copier
                .allocations
                .locate(&node, None, &ns)
                .filter(|_| copier.reachable(node, copier.put_budget_ms));
            let Some(l) = located else {
                return Err(CopierRefusal::NoPeer);
            };
            effective = effective
                .with_slot(s.index, node, server, Some(l.pool))
                .ok_or(CopierRefusal::NotTheLayout)?;
            holding.push(node);
        }
        let l = located.ok_or(CopierRefusal::NoPeer)?;
        // SEAM-05 INV-IO-16: every copy on its own pool (a peer's pool ID colliding with another slot's is refused)
        if pools.iter().any(|(p, _)| *p == l.pool) || local.pool_ids().contains(&l.pool) {
            return Err(CopierRefusal::PoolClash);
        }
        // the scope only routes the job (the peer writes under its own); a target-chosen slot has no allocation of its
        // own to name here, so its synthetic pool ID stands in, never sent and never recorded
        let named = match l.allocation {
            ReplicaAllocation::Named(a) => a,
            ReplicaAllocation::TargetChosen => {
                AllocationId::from_bytes(l.pool).map_err(|_| CopierRefusal::NoPeer)?
            }
        };
        let scope = StoreScope {
            capability: home_scope.capability,
            tenant: ns.tenant,
            namespace: ns.namespace,
            allocation: named,
            allocation_generation: home_scope.allocation_generation,
            ops: StoreOps::WRITE,
            // the target writes under its own placement epoch; this scope only names the copy's allocation
            writer_epoch: Some(1),
        };
        pools.push((l.pool, scope));
        peer_slots.push(PeerSlot {
            index: s.index,
            node,
            pool: l.pool,
            allocation: l.allocation,
        });
    }
    report_coverage(&effective);
    let mut ids: Vec<DriveId> = local.pool_ids().to_vec();
    ids.extend(peer_slots.iter().map(|s| s.pool));
    let put = Arc::new(PeerPut {
        copier: Arc::clone(copier),
        ctx: Arc::clone(ctx),
        commit,
        scope: peer_scope(ctx, commit),
        placement_generation,
        topology_generation: crate::exec::topology_generation().get(),
        placement: effective,
        slots: peer_slots,
        held: Mutex::new(Vec::new()),
        failed: AtomicBool::new(false),
        started: Instant::now(),
    });
    Ok(Prepared {
        drives: PeerDrives { local, ids, put },
        pools,
        local_extra,
    })
}

impl Copier {
    /// (S4.32 S5e part 3) Each PUT's C4 budget (ms): an EC PUT's member abandons run inside it.
    pub(crate) fn put_budget_ms(&self) -> u64 {
        self.put_budget_ms
    }

    /// (S4.32 S5e part 3) Whether `node`'s breaker admits it at `now` on this copier's clock; a peer with no lane yet
    /// has a closed breaker. The lanes' lock is released on return; no lane is opened.
    fn peer_eligible(&self, node: &NodeId, now: u64) -> bool {
        let lane = self
            .lanes
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(node)
            .cloned();
        lane.is_none_or(|l| {
            l.lock()
                .unwrap_or_else(PoisonError::into_inner)
                .health
                .eligible(node, now)
        })
    }

    /// (S4.32 S5e part 3) The NAMED allocation of `scope`'s namespace on `node`'s pool `pool`, from the peers'
    /// allocations source: an EC member is staged under its own allocation. A target-chosen location (the SEAM-08
    /// marker) or another pool answers `None`, and the stripe is then refused (503), never written elsewhere.
    pub(crate) fn named_allocation(
        &self,
        node: &NodeId,
        pool: &DriveId,
        scope: &NamespaceScope,
    ) -> Option<AllocationId> {
        match self.allocations.locate(node, Some(pool), scope)? {
            PeerPool {
                pool: p,
                allocation: ReplicaAllocation::Named(a),
            } if p == *pool => Some(a),
            _ => None,
        }
    }
}

/// (S4.32 S5e part 3) The copier's per-peer lanes as an EC stripe's [`PieceLanes`]: a member's stage holds only its
/// peer's lane (its C4 session and breaker) while it runs, as a copy's does (MED-2).
struct CopierLanes(Arc<Copier>);

impl PieceLanes for CopierLanes {
    fn with_lane(
        &mut self,
        node: NodeId,
        f: &mut dyn FnMut(&mut dyn PeerConnector, &mut PeerHealth),
    ) {
        let lane = self.0.lane(node);
        let mut g = lane.lock().unwrap_or_else(PoisonError::into_inner);
        let Lane { connector, health } = &mut *g;
        f(connector.as_mut(), health);
    }

    fn eligible(&self, node: &NodeId, now: u64) -> bool {
        self.0.peer_eligible(node, now)
    }
}

/// (S4.32 S5e part 3) The C4 stager of one erasure-coded PUT's peer members (commit `commit` of `ctx`, pinned at
/// placement generation `placement_generation`, written under `topology_generation`): `plan`'s members staged through
/// this copier's lanes on its clock, each under a `ReplicaWrite` (kind 6) token the coordinator kernel mints for that
/// member's NAMED allocation and its one record, held by the session's VERIFIED peer.
pub(crate) fn ec_stager(
    copier: &Arc<Copier>,
    ctx: &Arc<RequestContext>,
    commit: CommitId,
    placement_generation: u64,
    topology_generation: u64,
    plan: PiecePlan,
) -> PeerEcStager<'static> {
    let clock = Arc::clone(copier);
    let (ctx_m, issuer) = (Arc::clone(ctx), copier.issuer);
    let mint = move |m: &PieceMint<'_>| -> Option<Minted> {
        // SEAM-14 INV-AUZ-34: the token's holder is the session's VERIFIED peer, the member's node, never another
        let target = m.replica_target?;
        if target.service.node != m.node {
            return None;
        }
        let placement = PlacementGeneration::new(placement_generation)?;
        let stage_id = random16()?;
        let capability_id = ScopedCapabilityId::from_bytes(random16()?).ok()?;
        let issued = issue_replica_write(
            &ReplicaWriteIssue {
                ctx: &ctx_m,
                commit_id: commit,
                // SEAM-14 INV-AUZ-32: the member's named allocation, never the marker
                allocation: ReplicaAllocation::Named(m.allocation),
                placement,
                record_ids: &[m.record_id],
                target,
                issuer,
                issued_at_ms: 0,
                ttl_ms: None,
            },
            capability_id,
            m.cap_key,
        )
        .ok()?;
        Some(Minted {
            stage_id,
            allocation: *m.allocation.as_bytes(),
            capability: issued.token().to_vec(),
        })
    };
    PeerEcStager::with_lanes(
        plan,
        PieceScope {
            scope: peer_scope(ctx, commit),
            placement_generation,
            topology_generation,
        },
        Box::new(CopierLanes(Arc::clone(copier))),
        Box::new(move || clock.now_ms()),
        Box::new(mint),
    )
}

/// (S4.32 S6e (c) part 2, XO ruling of 24 November 2026) A re-protect copy of ONE member record on this node's own pool
/// `pool` of `drives`, written exactly as the PUT path writes the coordinator's own EC members (object-io `put_ec`'s
/// member job: the record alone on the pool's own writer threads, lane `LargeSequential`, media `Nvme`, the pool's
/// `WriteIo::Pool` path) under the kernel's WRITE `scope` of the namespace there. The future answers the store's SEAM-04
/// receipt after the pool's `fdatasync` (INV-PF-11), or its refusal. Callable only with a
/// [`LocalCopyKey`](crate::exec::reprotect::ec_rebuild::LocalCopyKey), which only
/// `exec::reprotect::ec_rebuild::stage_local` can build, from the pin it takes on the record against this node's sweep
/// before calling it (#4113 review M1).
pub(crate) fn local_copy<'a>(
    _key: crate::exec::reprotect::ec_rebuild::LocalCopyKey<'_>,
    drives: &'a dyn DynDriveIo,
    pool: DriveId,
    scope: StoreScope,
    record: OwnedRecord,
) -> DriveFuture<'a> {
    drives.write_job(
        pool,
        WriteJob {
            scope,
            lane: LaneClass::LargeSequential,
            media: MediaClass::Nvme,
            records: vec![record],
            stream: None,
            // as an EC member's own write: the pool's path (SEAM-04 owner's condition 3)
            io: WriteIo::Pool,
        },
    )
}

/// The breaker tuning a copier starts with (the design's defaults).
pub(crate) fn default_tuning() -> Tuning {
    Tuning::default()
}
