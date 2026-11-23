//! S4.32 slice S6r part 2 (DESIGN §3.7 step 4): the copies re-protect pass. One pass over one namespace, on one node:
//!
//! 1. **Authority.** One `ProtectionCensus` grant per pass (consumed by its one snapshot), and per unit a fresh repair
//!    write context from the kernel (`mint_repair_write_context`: access Write, operation `PROTECTION_REPAIR`, bound to
//!    the namespace; SEAM-14 owner nv-stx7's ruling). Before any act, each context must name the grant's tenant,
//!    namespace and namespace epoch (SEAM-03 Q2 (b)); a mismatch ends the pass.
//! 2. **Candidates (Q2).** The census read path (`ReadSnapshot::scan_directory_census` under the grant's read-only
//!    scope): copies rows (no stripe) in state Protected or UnderProtected (M3: never Retiring or Retired) that name a
//!    placement on this node, filtered by [`scope`] and [`owner`] `== self` on the cluster facts. A census row gives a
//!    candidate's record ID only: nothing read there is written or used as a revision (Q2 (c)). A page failure
//!    (`MD_SNAPSHOT_TOO_OLD` included) ends the scan only; the candidates found so far are still acted on, each under its
//!    own deadline (Q2 (d)).
//! 3. **The act (Q1).** Under `MetadataScope::for_maintenance` of the unit's context (purpose GcPlanning): the row is
//!    read through its RecordOwner `0x2B` intent (the unit and its revision), re-checked (scope, owner, M3) on a fresh
//!    view, the step applies, the step stages, then ONE transaction: the RecordOwner and the row are locked
//!    (`get_for_update`), the revision must still be the unit's (M4), scope, owner and the copy target rule are run
//!    again on the FRESH row and a FRESH view, the step's re-check runs, the step's commit-time probe confirms every
//!    target still holds the staged bytes pinned (M1, below), and each of the step's writes is a
//!    `put_if_revision` on one of the unit's rows at the unit's revision. No blind put, no delete. The commit carries the
//!    unit's own standalone marker (its CommitId, the one the ReplicaWrite token bound). A changed or vanished row is
//!    skipped, never counted repaired, and its stage abandoned (M5: `abandon` spawns its own work).
//! 4. **Throttle.** Per source `protection.repair_max_mib_s` (100 MiB/s, DESIGN §3.7 "Throttle"): each unit's stored
//!    bytes are paced on the runtime's clock ([`Throttle`]), and a pass stops at [`PASS_SECONDS`] of that rate.
//!
//! **M1 of the #4088 review (XO HARD condition, MAJOR): a stripe is one unit, guarded whole.** A row naming a stripe (an EC
//! member) is acted on only as EVERY member row of its stripe ([`read_unit`]: the StripeDescriptor `0x25` row's member
//! list, each member through its RecordOwner intent, in member order, each with its key and revision), and only when
//! every member was read (a partial stripe is skipped and logged, never acted on). The act's transaction locks and
//! re-checks every one of those rows, written or not, so two owners that each rebuild a different member of one stripe
//! onto the same server cannot both commit: the later one reads the earlier one's write under its lock and is refused
//! (M4), and a step's commit-time `recheck` counts its caps over rows that are, by revision, the rows as locked. The
//! census still yields copies rows only, and no EC step is wired in a product start (S6e plugs its steps in).
//!
//! The copy step ([`CopyStep`]) reads the local copy whole (as `repair_copy` does: the directory's record, byte for
//! byte, INV-PF-20) and stages it on the target with `StageProtected` role Replica over the copier's C4 lanes
//! (`stage_peer_slots`, its slot deadline and breaker), on its own thread (C4 I/O blocks; never a runtime worker), under
//! a `ReplicaWrite` token minted from the unit's repair context, for the record and the target node only. The staged
//! record keeps the stored record's staging lease (peer.proto field 6), which has long ended: a stage no row comes to
//! name is an orphan for the target's reclaimer.
//!
//! **M1 (XO MAJOR of 23 November 2026): the staged copy is pinned, and probed under the row lock.** The record already
//! has a row, so to the target's sweep the staged copy is a *moved* copy (the row names it elsewhere), taken once its
//! sighting is past the grace; a sighting of the same record and segment left by an earlier abandoned attempt can make
//! it due at once. The target therefore pins the stage's records from its open, before the write, until the stage is
//! abandoned or `peer_stage::STAGE_PIN_TTL` ends, and its sweep never takes a pinned record's copy (checked again under
//! its row lock, before any unlink). Inside the act's transaction, with the row locked, [`CopyStep`]'s
//! `confirm` asks the target `StageStatus`: it answers `Durable` only while the pin holds, and holds it
//! `peer_stage::PROBE_HOLD` from the probe, longer than any unit. So the row is written only while the copy is pinned,
//! and once it names the copy the copy is no longer moved. A target that answers anything else, or nothing, writes no
//! row and the stage is abandoned.
#![cfg_attr(
    not(test),
    allow(
        dead_code,
        reason = "S4.32 S6r part 2: no live start supplies the pass's W1 facts or its peer lanes until S5b (no product \
                  W1Source, no peer connector factory); tests drive it in process"
    )
)]

use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use nv_stx_auth::capability::ReplicaAllocation;
use nv_stx_encoded_store::receipt::DurabilityReceipt;
use nv_stx_encoded_store::store::{EncodedStore, ReadRequest, Representation, StoreScope};
use nv_stx_errors::{Deadline, ErrorCode, NvStxError, err, md};
use nv_stx_format::crc32c::crc32c;
use nv_stx_format::locator::{RecordLocatorV1, decode_locator, encode_locator};
use nv_stx_kernel::authority::replica_write::{ReplicaWriteIssue, issue_replica_write};
use nv_stx_metadata::authority::{
    CensusPart, GuardedTxn, MAX_SCAN_READ, MarkerPut, MetadataAuthority, MetadataScope,
    ReadSnapshot, RecordDirectoryKey, RecordOwnerKey, StripeDescriptorKey, TxnOptions, Versioned,
    commit_placed,
};
use nv_stx_metadata::records::cluster_membership::ClusterMembership;
use nv_stx_metadata::records::member_lease::MemberLease;
use nv_stx_metadata::records::publication::{MarkerOutcome, PublicationMarker};
use nv_stx_metadata::records::record_directory::{
    Placement, ProtectionState, RecordDirectoryEntry, RecordOwner, StripeDescriptorBody, StripeRef,
};
use nv_stx_object_io::pipeline::drive_io::OwnedRecord;
use nv_stx_object_io::pipeline::get::SnapshotSource;
use nv_stx_rpc::peer::{method, state};
use nv_stx_rpc::proto::envelope::Body as ReqBody;
use nv_stx_rpc::proto::peer as pp;
use nv_stx_rpc::proto::response_envelope::Body as RespBody;
use nv_stx_rpc::status::RpcStatus;
use nv_stx_types::context::{ProtectionCensusGrant, RequestContext};
use nv_stx_types::generation::{NamespaceEpoch, PlacementGeneration};
use nv_stx_types::id::{
    ClusterId, CommitId, EcGroupId, NodeId, RecordId, RequestId, ScopedCapabilityId,
    SecurityDomainId, ServerId, StagingLeaseId,
};
use nv_stx_types::name::ObjectKey;
use nv_stx_types::scope::NamespaceScope;
use nv_stx_types::topology::InstanceRef;

use super::super::copier::{ConnectorFactory, one_location, peer_scope};
use super::super::cross_server::W1Source;
use super::super::member_clock::WindowClock;
use super::super::membership::{LeaseWatch, MembershipPort};
use super::super::outbox_scan::GrantLive;
use super::super::peer_client::breaker::{PeerHealth, Tuning};
use super::super::peer_client::plan::{CopyPlan, CopyTarget as PlanTarget};
use super::super::peer_client::{
    MintFor, Minted, PeerConnector, PeerScope, SlotOutcome, SlotRequest, abandon, envelope,
    stage_peer_slots,
};
use super::super::peer_stage::{receipt_from_wire, staged_from_owned};
use super::{
    CasWrite, CopyTarget, ReprotectStep, ReprotectView, Scope, StageFuture, StepKind, Unit,
    UnitRow, copy_target, holders, owner, scope,
};

/// DESIGN §3.7 step 4 "Throttle": the per-source repair rate, `protection.repair_max_mib_s` (a constant until the key
/// lands with the AIMD of S6r part 3).
pub(crate) const REPAIR_MAX_MIB_S: u64 = 100;
/// How long one pass may stage at [`REPAIR_MAX_MIB_S`]: the pass stops there, the rest waits for the next pass.
pub(crate) const PASS_SECONDS: u64 = 60;
/// The copies target: three live servers (replica3-server1). A row below it, with a free target, gets one more copy.
pub(crate) const TARGET_SERVERS: usize = 3;
/// The most placements a 0x22 row holds (SEAM-03 R11, 1..=8).
const MAX_PLACEMENTS: usize = 8;
/// What one unit's repair context lives (the kernel caps it at `REPAIR_WRITE_MAX_DEADLINE`).
const UNIT_DEADLINE: Duration = Duration::from_secs(30);
/// What a census grant lives (the kernel caps it at `PROTECTION_CENSUS_GRANT_MAX`).
const GRANT_DEADLINE: Duration = Duration::from_secs(120);
/// What one spawned `AbandonStage` may take.
const ABANDON_BUDGET_MS: u64 = 5_000;
/// (M1) The most a commit-time `StageStatus` probe takes (and never past the unit's deadline).
const CONFIRM_BUDGET_MS: u64 = 5_000;
// M1: a probed pin outlives any unit (its context's deadline bounds stage, probe and commit)
const _: () = assert!(
    super::super::peer_stage::PROBE_HOLD.as_secs() >= 2 * UNIT_DEADLINE.as_secs()
        && super::super::peer_stage::STAGE_PIN_TTL.as_secs() >= 10 * UNIT_DEADLINE.as_secs()
);
/// The most raw rows one pass's census reads.
pub(crate) const PASS_MAX_ROWS: u64 = 1_000_000;

fn refuse(code: ErrorCode) -> NvStxError {
    NvStxError::builder(code).build()
}

fn random16() -> Option<[u8; 16]> {
    let mut b = [0u8; 16];
    SystemRandom::new().fill(&mut b).ok()?;
    // an all-zero id is refused (SEAM-02); one fixed bit keeps a random id non-zero
    b[0] |= 1;
    Some(b)
}

fn node_bytes(n: &NodeId) -> Vec<u8> {
    n.as_bytes().to_vec()
}

// ---------------------------------------------------------------------------------------------------------------------
// The cluster facts (M1, M2)

/// The cluster as one pass (or one transaction's re-check) reads it on this node.
#[derive(Clone, Debug)]
pub(crate) struct Facts {
    pub(crate) snapshot: nv_stx_topology::placement::TopologySnapshot,
    /// This node and the members whose lease is live.
    pub(crate) live: BTreeSet<NodeId>,
    /// The protection-absent nodes ([`Absence::judge`], M2).
    pub(crate) absent: BTreeSet<NodeId>,
    /// The nodes a new placement may go to, none absent.
    pub(crate) eligible: Vec<NodeId>,
    pub(crate) multi_member: bool,
}

impl Facts {
    /// The view over these facts, its steps cut to `deadline`.
    pub(crate) fn view(&self, deadline: Deadline) -> ReprotectView<'_> {
        ReprotectView {
            snapshot: &self.snapshot,
            live: &self.live,
            absent: &self.absent,
            eligible: &self.eligible,
            multi_member: self.multi_member,
            deadline,
        }
    }
}

/// Where the pass reads the cluster facts. `holders` are the nodes the rows at hand name: one the membership record
/// does not list at all (forgotten) is absent (M2).
pub(crate) trait FactsSource: Send + Sync {
    /// The facts now; `None` (no pass, no act: fail closed) when they cannot be read. A future: the pass runs on the
    /// runtime, and a source over a blocking store port must never block a runtime worker (#4097 review M3).
    fn facts<'a>(&'a self, holders: &'a BTreeSet<NodeId>) -> FactsFuture<'a>;
}

/// What [`FactsSource::facts`] answers.
pub(crate) type FactsFuture<'a> = Pin<Box<dyn Future<Output = Option<Facts>> + 'a>>;

/// The membership record, its counted members other than `own`, and their MemberLease rows in that order: the
/// [`MembershipPort`] reads [`MemberFacts`] makes, run on the blocking pool.
type MemberRead = (ClusterMembership, Vec<NodeId>, Vec<Option<MemberLease>>);

fn read_members(port: &dyn MembershipPort, own: NodeId) -> Result<Option<MemberRead>, NvStxError> {
    let Some((rec, _)) = port.read()? else {
        return Ok(None);
    };
    let subjects: Vec<NodeId> = super::super::lost_rows::counted_members(&rec)
        .into_iter()
        .filter(|n| n != own.as_bytes())
        .filter_map(|n| NodeId::from_bytes(n).ok())
        .collect();
    let rows = port.leases(&subjects)?;
    Ok(Some((rec, subjects, rows)))
}

/// M2 (part 1 review): which members are protection-absent, on this node's monotonic clock.
#[derive(Debug, Default)]
pub(crate) struct Absence {
    /// Each member seen without a live lease, and when this node first saw it so.
    since: BTreeMap<[u8; 16], Duration>,
}

impl Absence {
    /// `(live, absent)` at `now`, `after` being `protection.absent_after_ms`. Never this node (`own`) absent. A node is
    /// absent when the record lists it released or out (Fenced, Removed, Drained or Declared-api: it holds nothing it
    /// may serve), when the record does not list it at all (forgotten; asked only of `holders`), or when it has been
    /// seen with no live lease for at least `after`. Live: this node, and each listed member not held dead whose lease
    /// is live.
    pub(crate) fn judge(
        &mut self,
        own: NodeId,
        rec: &ClusterMembership,
        lease_live: &BTreeSet<[u8; 16]>,
        holders: &BTreeSet<NodeId>,
        now: Duration,
        after: Duration,
    ) -> (BTreeSet<NodeId>, BTreeSet<NodeId>) {
        let own_b = *own.as_bytes();
        let mut live = BTreeSet::from([own]);
        let mut absent = BTreeSet::new();
        let mut silent: BTreeSet<[u8; 16]> = BTreeSet::new();
        for m in &rec.members {
            let Ok(b) = <[u8; 16]>::try_from(m.node.as_slice()) else {
                continue;
            };
            if b == own_b {
                continue;
            }
            let Ok(n) = NodeId::from_bytes(b) else {
                continue;
            };
            if m.member_state().holds_no_ack() {
                absent.insert(n);
                continue;
            }
            if lease_live.contains(&b) {
                live.insert(n);
                continue;
            }
            silent.insert(b);
            let since = *self.since.entry(b).or_insert(now);
            if now.saturating_sub(since) >= after {
                absent.insert(n);
            }
        }
        self.since.retain(|n, _| silent.contains(n));
        for h in holders {
            if *h != own && rec.member(h.as_bytes()).is_none() {
                absent.insert(*h);
            }
        }
        (live, absent)
    }
}

/// The product's facts: the W1 source's snapshot and eligible nodes, the membership record and this node's own lease
/// judgement ([`LeaseWatch`], one lease read per call: a member is live only once this node has seen its lease change
/// within its TTL, so the first call of a process finds no peer live, and nothing is owned: fail safe).
pub(crate) struct MemberFacts {
    pub(crate) own: NodeId,
    pub(crate) w1: Arc<dyn W1Source>,
    pub(crate) port: Arc<dyn MembershipPort>,
    pub(crate) clock: Arc<dyn WindowClock>,
    pub(crate) watch: LeaseWatch,
    pub(crate) absence: Mutex<Absence>,
    /// `protection.absent_after_ms`.
    pub(crate) absent_after: Duration,
}

impl FactsSource for MemberFacts {
    fn facts<'a>(&'a self, holders: &'a BTreeSet<NodeId>) -> FactsFuture<'a> {
        Box::pin(self.facts_now(holders))
    }
}

impl MemberFacts {
    async fn facts_now(&self, holders: &BTreeSet<NodeId>) -> Option<Facts> {
        let w1 = self.w1.view()?;
        // #4097 review M3: the product port (`MdMembership`) answers through `Handle::block_on`, which panics on a
        // runtime worker; its reads run on the blocking pool, never inline in the pass
        let port = Arc::clone(&self.port);
        let own = self.own;
        let (rec, subjects, rows) = match tokio::task::spawn_blocking(move || {
            read_members(port.as_ref(), own)
        })
        .await
        {
            Ok(Ok(Some(read))) => read,
            Ok(Ok(None)) => return None,
            Ok(Err(e)) => {
                tracing::debug!(code = %e.code(), "storage: re-protect: the membership or its leases were not read; no facts");
                return None;
            }
            Err(e) => {
                tracing::warn!(error = %e, "storage: re-protect: the membership read did not finish; no facts");
                return None;
            }
        };
        if rows.len() != subjects.len() {
            return None;
        }
        let t = self.clock.now();
        let lease_live = self.watch.observe(&subjects, &rows, t);
        let (live, absent) = self
            .absence
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .judge(self.own, &rec, &lease_live, holders, t, self.absent_after);
        let eligible = w1
            .eligible
            .into_iter()
            .filter(|n| !absent.contains(n))
            .collect();
        Some(Facts {
            snapshot: w1.snapshot,
            live,
            absent,
            eligible,
            multi_member: super::super::lost_rows::counted_members(&rec).len() > 1,
        })
    }
}

/// M1 (part 1 review): the nodes of `view.eligible` with an `Active` pool ([`ReprotectView::eligible_pools`]) that has
/// at least `need` free bytes.
pub(crate) fn nodes_with_room(view: &ReprotectView<'_>, need: u64) -> Vec<NodeId> {
    let pools = view.eligible_pools();
    view.eligible
        .iter()
        .copied()
        .filter(|n| {
            view.snapshot
                .pools
                .iter()
                .any(|p| p.node == *n && p.free_bytes >= need && pools.contains(&(p.node, p.pool)))
        })
        .collect()
}

/// [`copy_target`] of `row` among the nodes with room for `need` bytes (M1).
pub(crate) fn target_with_room(
    row: &RecordDirectoryEntry,
    view: &ReprotectView<'_>,
    need: u64,
) -> Option<CopyTarget> {
    let roomy = nodes_with_room(view, need);
    copy_target(
        row,
        &ReprotectView {
            eligible: &roomy,
            ..*view
        },
    )
}

/// The copy target rule, run again at commit on the fresh row and view: `node` is an eligible live non-holder with
/// room for `need`, on a bound server no live holder uses (any such node, not only the rotation's pick).
pub(crate) fn still_a_target(
    row: &RecordDirectoryEntry,
    view: &ReprotectView<'_>,
    node: NodeId,
    need: u64,
) -> bool {
    let held = holders(row);
    let taken: BTreeSet<ServerId> = held
        .iter()
        .filter(|n| view.is_live(n))
        .filter_map(|n| view.server(n))
        .collect();
    !held.contains(&node)
        && view.is_live(&node)
        && nodes_with_room(view, need).contains(&node)
        && view.server(&node).is_some_and(|s| !taken.contains(&s))
}

/// M3 (part 1 review): a row the copies pass may act on: no stripe, state Protected or UnderProtected (never Staged,
/// Retiring or Retired, nor a state that does not decode).
pub(crate) fn copies_row(row: &RecordDirectoryEntry) -> bool {
    row.stripe.is_none()
        && matches!(
            row.state(),
            Ok(ProtectionState::Protected | ProtectionState::UnderProtected)
        )
}

/// The distinct bound servers of `row`'s live holders.
fn live_servers(row: &RecordDirectoryEntry, view: &ReprotectView<'_>) -> BTreeSet<ServerId> {
    holders(row)
        .iter()
        .filter(|n| view.is_live(n))
        .filter_map(|n| view.server(n))
        .collect()
}

// ---------------------------------------------------------------------------------------------------------------------
// Authority (SEAM-14 ruling; SEAM-03 Q2 (b))

/// What [`PassAuthority`] answers.
pub(crate) type MintFuture<'a, T> = Pin<Box<dyn Future<Output = Option<T>> + 'a>>;

/// The kernel's grants for one pass.
pub(crate) trait PassAuthority {
    /// The pass's one `ProtectionCensus` grant of `ns`.
    fn census_grant(&self, ns: NamespaceScope) -> MintFuture<'_, ProtectionCensusGrant>;
    /// A fresh repair write context of `ns` for one unit.
    fn repair_ctx(&self, ns: NamespaceScope) -> MintFuture<'_, Arc<RequestContext>>;
}

/// [`PassAuthority`] from the kernel's mints, each over a live view read now.
pub(crate) struct KernelAuthority {
    pub(crate) grants: Box<dyn GrantLive>,
    /// This instance's own admitted cluster.
    pub(crate) cluster: ClusterId,
}

impl PassAuthority for KernelAuthority {
    fn census_grant(&self, ns: NamespaceScope) -> MintFuture<'_, ProtectionCensusGrant> {
        Box::pin(async move {
            let live = self.grants.live(ns).await.ok()?;
            nv_stx_kernel::authority::mint_protection_census_grant(
                &*live,
                &self.grants.local(),
                ns,
                Deadline::after(Instant::now(), GRANT_DEADLINE),
            )
            .map_err(|e| {
                tracing::warn!(namespace = %ns.namespace, refusal = ?e, "storage: re-protect: the kernel refused the census grant");
            })
            .ok()
        })
    }

    fn repair_ctx(&self, ns: NamespaceScope) -> MintFuture<'_, Arc<RequestContext>> {
        Box::pin(async move {
            let live = self.grants.live(ns).await.ok()?;
            let request = RequestId::from_bytes(random16()?).ok()?;
            nv_stx_kernel::authority::mint_repair_write_context(
                &*live,
                &self.grants.local(),
                ns,
                self.cluster,
                request,
                Deadline::after(Instant::now(), UNIT_DEADLINE),
            )
            .map_err(|e| {
                tracing::warn!(namespace = %ns.namespace, refusal = ?e, "storage: re-protect: the kernel refused the repair context");
            })
            .ok()
        })
    }
}

/// SEAM-03 Q2 (b): the census grant's tenant, namespace and epoch, kept before the grant is consumed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct GrantFacts {
    pub(crate) scope: NamespaceScope,
    pub(crate) epoch: NamespaceEpoch,
}

impl GrantFacts {
    pub(crate) fn of(g: &ProtectionCensusGrant) -> Self {
        Self {
            scope: g.scope(),
            epoch: g.namespace_epoch(),
        }
    }

    /// Whether `ctx` names the same tenant, namespace and namespace epoch (a moved epoch refuses).
    pub(crate) fn matches(&self, ctx: &RequestContext) -> bool {
        *ctx.scope() == self.scope && ctx.fencing().namespace_epoch == self.epoch
    }
}

/// One unit's authority: its repair context and its CommitId (the ReplicaWrite token's, the stage envelopes' and the
/// CAS transaction's standalone marker's: one reconcile identity per unit).
#[derive(Clone, Debug)]
pub(crate) struct UnitAuthority {
    pub(crate) ctx: Arc<RequestContext>,
    pub(crate) commit: CommitId,
}

/// Builds the step that acts on one unit under its authority.
pub(crate) trait StepFactory: Send + Sync {
    type Step: ReprotectStep;
    fn step(&self, auth: UnitAuthority) -> Self::Step;
}

// ---------------------------------------------------------------------------------------------------------------------
// The throttle

/// DESIGN §3.7 "Throttle", per source: units paced to `rate` bytes per second on the runtime's clock, at most `cap`
/// bytes per pass.
#[derive(Debug)]
pub(crate) struct Throttle {
    rate: u64,
    cap: u64,
    started: Instant,
    spent: u64,
}

impl Throttle {
    /// [`REPAIR_MAX_MIB_S`] for [`PASS_SECONDS`].
    pub(crate) fn per_source() -> Self {
        Self::new(REPAIR_MAX_MIB_S << 20, PASS_SECONDS)
    }

    pub(crate) fn new(rate: u64, seconds: u64) -> Self {
        let rate = rate.max(1);
        Self {
            rate,
            cap: rate.saturating_mul(seconds.max(1)),
            started: Instant::now(),
            spent: 0,
        }
    }

    /// Admits `bytes` at `now`: `None` when this pass's cap is spent (one unit always fits a fresh pass); else how long
    /// to wait first so the rate holds.
    pub(crate) fn admit(&mut self, bytes: u64, now: Instant) -> Option<Duration> {
        if self.spent > 0 && self.spent.saturating_add(bytes) > self.cap {
            return None;
        }
        // the time the bytes before this unit take at the rate: this unit starts no earlier
        let due_ns = u128::from(self.spent).saturating_mul(1_000_000_000) / u128::from(self.rate);
        self.spent = self.spent.saturating_add(bytes);
        let due = Duration::from_nanos(u64::try_from(due_ns).unwrap_or(u64::MAX));
        Some(due.saturating_sub(now.saturating_duration_since(self.started)))
    }

    /// Bytes admitted so far.
    pub(crate) fn spent(&self) -> u64 {
        self.spent
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// The pass

/// What one pass over one namespace did.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Report {
    /// Raw rows the census read.
    pub(crate) scanned: u64,
    /// Rows this node owns in scope.
    pub(crate) candidates: usize,
    /// Rows the pass committed one more placement on.
    pub(crate) repaired: usize,
    /// Rows whose step did not apply (no free target, at target, out of scope or owner on a fresh read, M3).
    pub(crate) skipped: usize,
    /// Rows changed or gone between the unit's read and its commit (M4): never counted repaired.
    pub(crate) changed: usize,
    /// Stages that failed (nothing to abandon) or were refused after staging (abandoned).
    pub(crate) failed: usize,
    /// Stages handed to `abandon`.
    pub(crate) abandoned: usize,
    /// Why the scan ended early (a census page failure: the candidates before it were still acted on).
    pub(crate) scan_ended: Option<ErrorCode>,
    /// Why the pass was refused or stopped (no grant, no context, a grant and context mismatch, no facts, the cap).
    pub(crate) refused: Option<&'static str>,
}

/// One pass of node `me` over one namespace (module docs).
pub(crate) struct Pass<'a, M, S, F> {
    pub(crate) me: NodeId,
    pub(crate) md: &'a M,
    pub(crate) snaps: &'a S,
    pub(crate) facts: &'a dyn FactsSource,
    pub(crate) authority: &'a dyn PassAuthority,
    pub(crate) steps: &'a F,
    pub(crate) max_rows: u64,
}

/// What [`Pass::act`] did with one candidate.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Acted {
    Repaired,
    /// The row was gone at the unit's read (nothing staged).
    Gone,
    Skipped,
    Changed,
    Failed,
    Abandoned,
}

impl<M, S, F> Pass<'_, M, S, F>
where
    M: MetadataAuthority,
    S: SnapshotSource,
    F: StepFactory,
{
    /// One pass over `ns`, paced by `throttle`.
    pub(crate) async fn run(&self, ns: NamespaceScope, throttle: &mut Throttle) -> Report {
        let mut report = Report::default();
        // Q2 (e): one census grant per pass, consumed by its one snapshot
        let Some(grant) = self.authority.census_grant(ns).await else {
            report.refused = Some("no census grant");
            return report;
        };
        let pinned = GrantFacts::of(&grant);
        // Q2 (b): before any act, the grant and the maintenance context name the same tenant, namespace and epoch
        let Some(first) = self.authority.repair_ctx(ns).await else {
            report.refused = Some("no repair context");
            return report;
        };
        if !pinned.matches(&first) {
            tracing::warn!(namespace = %ns.namespace, "storage: re-protect: the census grant and the repair context disagree on the namespace or its epoch; no pass");
            report.refused = Some("grant and context disagree");
            return report;
        }
        let records = self.candidates(grant, &mut report).await;
        report.candidates = records.len();
        let mut ctx = Some(first);
        for record in records {
            let ctx = match ctx.take() {
                Some(c) => c,
                None => match self.authority.repair_ctx(ns).await {
                    Some(c) => c,
                    None => {
                        report.refused = Some("no repair context");
                        break;
                    }
                },
            };
            if !pinned.matches(&ctx) {
                tracing::warn!(namespace = %ns.namespace, "storage: re-protect: the namespace epoch moved during the pass; the pass stops");
                report.refused = Some("grant and context disagree");
                break;
            }
            let Some(commit) = random16().and_then(|b| CommitId::from_bytes(b).ok()) else {
                report.refused = Some("no commit id");
                break;
            };
            match self
                .act(UnitAuthority { ctx, commit }, record, throttle)
                .await
            {
                Ok(Acted::Repaired) => report.repaired += 1,
                Ok(Acted::Gone) => report.changed += 1,
                Ok(Acted::Skipped) => report.skipped += 1,
                Ok(Acted::Changed) => {
                    report.changed += 1;
                    report.abandoned += 1;
                }
                Ok(Acted::Failed) => report.failed += 1,
                Ok(Acted::Abandoned) => {
                    report.failed += 1;
                    report.abandoned += 1;
                }
                Err(why) => {
                    report.refused = Some(why);
                    break;
                }
            }
        }
        tracing::info!(
            tenant = %ns.tenant,
            namespace = %ns.namespace,
            scanned = report.scanned,
            candidates = report.candidates,
            repaired = report.repaired,
            skipped = report.skipped,
            changed = report.changed,
            failed = report.failed,
            abandoned = report.abandoned,
            bytes = throttle.spent(),
            scan_ended = ?report.scan_ended.map(|c| c.to_string()),
            refused = report.refused,
            "storage: re-protect pass"
        );
        report
    }

    /// Q2: the record IDs of the copies rows this node owns in scope, from the census read under `grant` (consumed).
    async fn candidates(&self, grant: ProtectionCensusGrant, report: &mut Report) -> Vec<RecordId> {
        // SEAM-03 INV-MD-02: (Q2 (a)) the census scope reads snapshots only, narrowed to 0x22
        let scope = MetadataScope::for_protection_census(grant);
        let mut snap = match self.snaps.open_snapshot(&scope).await {
            Ok(s) => s,
            Err(e) => {
                report.scan_ended = Some(e.code());
                return Vec::new();
            }
        };
        let me = node_bytes(&self.me);
        let mut seen: Vec<(RecordId, RecordDirectoryEntry)> = Vec::new();
        'parts: for part in [CensusPart::Plain, CensusPart::Grouped] {
            let mut after = None;
            loop {
                let left = self.max_rows.saturating_sub(report.scanned);
                if left == 0 {
                    report.scan_ended = Some(err::ERR_LIMIT_EXCEEDED);
                    break 'parts;
                }
                let limit =
                    u32::try_from(left.min(u64::from(MAX_SCAN_READ))).unwrap_or(MAX_SCAN_READ);
                let page = match snap.scan_directory_census(part, after.take(), limit).await {
                    Ok(p) => p,
                    Err(e) => {
                        // Q2 (d): a page failure (MD_SNAPSHOT_TOO_OLD included) ends the scan, never the acts
                        report.scan_ended = Some(e.code());
                        break 'parts;
                    }
                };
                report.scanned = report.scanned.saturating_add(u64::from(page.scanned));
                for (id, row) in page.rows {
                    let row = row.record;
                    if copies_row(&row) && row.placements.iter().any(|p| p.node_id == me) {
                        seen.push((id, row));
                    }
                }
                match page.next {
                    Some(c) => after = Some(c),
                    None => break,
                }
            }
        }
        drop(snap);
        if seen.is_empty() {
            return Vec::new();
        }
        let named: BTreeSet<NodeId> = seen.iter().flat_map(|(_, r)| holders(r)).collect();
        let Some(facts) = self.facts.facts(&named).await else {
            report.refused = Some("no cluster facts");
            return Vec::new();
        };
        let view = facts.view(Deadline::after(Instant::now(), UNIT_DEADLINE));
        // Q2 (c): the census row is a filter only; the unit is read again, and acted on, under its own scope
        seen.into_iter()
            .filter(|(_, r)| scope_and_owner(r, &view, self.me))
            .map(|(id, _)| id)
            .collect()
    }

    /// The act on one candidate (module docs, step 3). `Err` stops the pass.
    async fn act(
        &self,
        auth: UnitAuthority,
        record: RecordId,
        throttle: &mut Throttle,
    ) -> Result<Acted, &'static str> {
        // SEAM-03 INV-MD-02: (Q1 (b)) tenant and namespace from the minted context only: the unit's maintenance scope
        let mscope = MetadataScope::for_maintenance(&auth.ctx, auth.ctx.deadline());
        let deadline = auth.ctx.deadline();
        let commit = auth.commit;
        let step = self.steps.step(auth);
        // the unit and its revisions: a read of its own, never the census row (Q2 (c)); a stripe member's unit is
        // every member row of its stripe, read in this one transaction (M1 of #4088, below)
        let read = async {
            let mut txn = self
                .md
                .begin(&mscope, TxnOptions::publication(mscope.deadline()))
                .await?;
            let got = read_unit(&mut txn, record).await;
            let _ = txn.rollback().await;
            got
        }
        .await;
        let unit = match read {
            Ok(UnitRead::Whole(unit)) => unit,
            Ok(UnitRead::Gone) => return Ok(Acted::Gone),
            Ok(UnitRead::Partial(why)) => {
                // never a partial stripe: the commit could not guard the rows a member's per-server count rests on
                tracing::warn!(record = ?record, why, "storage: re-protect: the stripe unit was not read whole; it is not acted on");
                return Ok(Acted::Skipped);
            }
            Err(e) => {
                tracing::debug!(code = %e.code(), record = ?record, "storage: re-protect: the row was not read");
                return Ok(Acted::Failed);
            }
        };
        if unit.rows.is_empty() {
            return Ok(Acted::Skipped);
        }
        // the throttle's bytes: the largest row of the unit (a copy stages one row; a rebuild one member)
        let need = unit
            .rows
            .iter()
            .map(|u| u.row.stored_length)
            .max()
            .unwrap_or(0);
        let named: BTreeSet<NodeId> = unit.rows.iter().flat_map(|u| holders(&u.row)).collect();
        let Some(facts) = self.facts.facts(&named).await else {
            return Err("no cluster facts");
        };
        let view = facts.view(deadline);
        let rows: Vec<&RecordDirectoryEntry> = unit.rows.iter().map(|u| &u.row).collect();
        if !unit_scope_and_owner(&rows, &view, self.me) {
            return Ok(Acted::Skipped);
        }
        if !step.applies(&unit, &view) {
            return Ok(Acted::Skipped);
        }
        match throttle.admit(need, Instant::now()) {
            None => return Err("the pass's repair budget is spent"),
            Some(wait) if !wait.is_zero() => tokio::time::sleep(wait).await,
            Some(_) => {}
        }
        let staged = match step.stage(&unit, &view).await {
            Ok(s) => s,
            Err(e) => {
                tracing::warn!(code = %e.code(), record = ?record, "storage: re-protect: the stage failed; nothing is committed");
                return Ok(Acted::Failed);
            }
        };
        // ONE transaction: lock, M4, fresh re-check, the step's writes under put_if_revision, the unit's marker
        let mut txn = match self
            .md
            .begin(&mscope, TxnOptions::publication(mscope.deadline()))
            .await
        {
            Ok(t) => t,
            Err(e) => {
                tracing::warn!(code = %e.code(), "storage: re-protect: no transaction; the stage is abandoned");
                step.abandon(staged);
                return Ok(Acted::Abandoned);
            }
        };
        let checked = self
            .recheck_and_write(&mut txn, &step, &unit, &staged, deadline, need)
            .await;
        let bucket = match checked {
            Ok(Ok(bucket)) => bucket,
            Ok(Err((why, changed))) => {
                let _ = txn.rollback().await;
                tracing::info!(record = ?record, why, "storage: re-protect: the row was not written; the stage is abandoned");
                step.abandon(staged);
                return Ok(if changed {
                    Acted::Changed
                } else {
                    Acted::Abandoned
                });
            }
            Err(e) => {
                let _ = txn.rollback().await;
                tracing::warn!(code = %e.code(), record = ?record, "storage: re-protect: the transaction failed; the stage is abandoned");
                step.abandon(staged);
                return Ok(Acted::Abandoned);
            }
        };
        let marker = PublicationMarker {
            commit_id: commit.as_bytes().to_vec(),
            outcome: MarkerOutcome::Committed as i32,
            bucket_id: bucket.to_vec(),
            key: Vec::new(),
            generation: commit.as_bytes().to_vec(),
            expires_after_ns: 0,
        };
        // as a repair's: no object is published, so the marker stays at `0x16 commit_id`
        match commit_placed(txn, MarkerPut::standalone, marker).await {
            Ok(_) => {
                tracing::warn!(record = ?record, kind = ?step.kind(), "storage: re-protect: a row gained a placement");
                Ok(Acted::Repaired)
            }
            Err(e) if matches!(e.code(), md::MD_CONFLICT | md::MD_SCOPE_VIOLATION) => {
                tracing::warn!(code = %e.code(), record = ?record, "storage: re-protect: the commit was refused; the stage is abandoned");
                step.abandon(staged);
                Ok(Acted::Abandoned)
            }
            Err(e) => {
                // the outcome may be unknown: a copy the row may name is never abandoned; if the commit did not land, the
                // staged record is an orphan for the target's reclaimer (no row names it, its staging lease has ended)
                tracing::warn!(code = %e.code(), record = ?record, "storage: re-protect: the commit's outcome is unknown; the stage is kept");
                Ok(Acted::Failed)
            }
        }
    }

    /// Inside the act's transaction: answers the bucket the marker names, `Ok(Err((why, changed)))` for a refusal
    /// (nothing written), `Err` for a store failure.
    async fn recheck_and_write<T: GuardedTxn>(
        &self,
        txn: &mut T,
        step: &F::Step,
        unit: &Unit,
        staged: &<F::Step as ReprotectStep>::Staged,
        deadline: Deadline,
        need: u64,
    ) -> Result<Result<[u8; 16], (&'static str, bool)>, NvStxError> {
        // M1 of #4088 (XO MAJOR): EVERY row of the unit is locked and its revision checked here, written or not, so a
        // stripe's commit is guarded by each member a step's per-server count rests on. On CP-019 a locking read is a
        // pessimistic lock held to commit (`TikvAuthority::txn_options`), and a lock taken after another transaction
        // committed the row answers its newest value (`TikvTxn::read_raw`), so of two owners that each write another
        // member of one stripe, the later one reads the earlier one's write here and is refused (M4); rows are locked
        // in member order, so two such units never lock in opposite orders
        let mut fresh_rows: Vec<(RecordDirectoryKey, RecordDirectoryEntry)> = Vec::new();
        for u in &unit.rows {
            let Ok(record) = <[u8; 16]>::try_from(u.row.record_id.as_slice())
                .map_err(|_| ())
                .and_then(|b| RecordId::from_bytes(b).map_err(|_| ()))
            else {
                return Ok(Err(("the unit row names no record", false)));
            };
            // SEAM-05 INV-IO-33: locked (0x2B, then 0x22) and rechecked in the transaction that writes it
            let Some((key, now)) = owned_entry_keyed(txn, record, true).await? else {
                return Ok(Err(("the row is gone", true)));
            };
            // M4: every unit row read is guarded by its revision as read
            if key != u.key || now.revision != u.revision {
                return Ok(Err(("the row changed since the unit was read", true)));
            }
            fresh_rows.push((key, now.record));
        }
        let named: BTreeSet<NodeId> = fresh_rows.iter().flat_map(|(_, r)| holders(r)).collect();
        let Some(facts) = self.facts.facts(&named).await else {
            return Ok(Err(("no cluster facts at commit", false)));
        };
        let fresh = facts.view(deadline);
        let rows: Vec<&RecordDirectoryEntry> = fresh_rows.iter().map(|(_, r)| r).collect();
        if !unit_scope_and_owner(&rows, &fresh, self.me) {
            return Ok(Err((
                "scope or owner no longer hold on the fresh rows",
                false,
            )));
        }
        if let Err(e) = step.recheck(unit, staged, &fresh) {
            tracing::info!(code = %e.code(), "storage: re-protect: the step's commit-time re-check refused");
            return Ok(Err(("the step's re-check refused", false)));
        }
        // M1 (XO MAJOR of 23 November 2026): with the rows locked, every target still holds the staged bytes, pinned
        // against its reclaimer, so the row never names a copy its target's sweep took (no grace is relied on)
        if let Err(e) = step.confirm(unit, staged, deadline).await {
            tracing::warn!(code = %e.code(), "storage: re-protect: a target no longer holds the staged copy; nothing is written");
            return Ok(Err(("a target no longer holds the staged copy", false)));
        }
        let writes = match step.writes(unit, staged, &fresh) {
            Ok(w) if !w.is_empty() => w,
            Ok(_) => return Ok(Err(("the step wrote nothing", false))),
            Err(e) => {
                tracing::info!(code = %e.code(), "storage: re-protect: the step's writes do not fit the unit");
                return Ok(Err(("the step's writes do not fit the unit", false)));
            }
        };
        for w in &writes {
            let Some(u) = unit.rows.iter().find(|u| u.key == w.key) else {
                return Ok(Err(("a write names a row outside the unit", false)));
            };
            if w.expected != u.revision {
                return Ok(Err(("a write is not guarded by its row's revision", false)));
            }
            let Some((_, now)) = fresh_rows.iter().find(|(k, _)| *k == w.key) else {
                return Ok(Err(("a write names a row not read", false)));
            };
            if step.kind() == StepKind::Copy {
                // the copy step only adds: every placement kept, each new one on a node the target rule still admits
                let kept = now.placements.iter().all(|p| w.next.placements.contains(p));
                let added: Vec<&Placement> = w
                    .next
                    .placements
                    .iter()
                    .filter(|p| !now.placements.contains(p))
                    .collect();
                let targets_ok = added.iter().all(|p| {
                    <[u8; 16]>::try_from(p.node_id.as_slice())
                        .ok()
                        .and_then(|b| NodeId::from_bytes(b).ok())
                        .is_some_and(|n| still_a_target(now, &fresh, n, need))
                });
                if !kept || added.is_empty() || !targets_ok {
                    return Ok(Err((
                        "the copy target rule refuses on the fresh view",
                        false,
                    )));
                }
            }
        }
        for w in &writes {
            // SEAM-03 INV-MD-02: (Q1 (c)) put_if_revision on every row written; no blind put, no delete
            txn.put_if_revision(&w.key, &w.next, Some(w.expected))?;
        }
        let bucket = unit
            .rows
            .first()
            .map(|u| *u.key.bucket.as_bytes())
            .ok_or_else(|| refuse(err::ERR_INTERNAL))?;
        Ok(Ok(bucket))
    }
}

/// [`scope`] is not out and this node is the row's [`owner`].
fn scope_and_owner(row: &RecordDirectoryEntry, view: &ReprotectView<'_>, me: NodeId) -> bool {
    scope(row, view) != Scope::Out && owner(row, view) == Some(me)
}

/// M3 for a stripe member: a row naming a stripe, in state Protected or UnderProtected.
fn stripe_member_row(row: &RecordDirectoryEntry) -> bool {
    row.stripe.is_some()
        && matches!(
            row.state(),
            Ok(ProtectionState::Protected | ProtectionState::UnderProtected)
        )
}

/// Whether this node acts on a unit of `rows` (as read, or as locked at commit) in `view`:
/// - a copies unit (one row, no stripe): [`copies_row`] (M3), in [`scope`], and this node its [`owner`];
/// - a stripe unit (every member row of one stripe, [`read_unit`]): every member [`stripe_member_row`] (M3), at least
///   one in scope, and this node the stripe's owner, the lowest-ordered live holder over every member's placements
///   (§3.7 "Owner" over the whole unit, so one view names one owner per stripe, never one per member).
fn unit_scope_and_owner(
    rows: &[&RecordDirectoryEntry],
    view: &ReprotectView<'_>,
    me: NodeId,
) -> bool {
    match rows {
        [] => false,
        [one] if one.stripe.is_none() => copies_row(one) && scope_and_owner(one, view, me),
        _ => {
            if !rows.iter().all(|r| stripe_member_row(r))
                || rows.iter().all(|r| scope(r, view) == Scope::Out)
            {
                return false;
            }
            let all = RecordDirectoryEntry {
                placements: rows
                    .iter()
                    .flat_map(|r| r.placements.iter().cloned())
                    .collect(),
                ..RecordDirectoryEntry::default()
            };
            owner(&all, view) == Some(me)
        }
    }
}

/// What [`read_unit`] found.
#[derive(Debug)]
enum UnitRead {
    /// The record has no RecordOwner intent or no directory row.
    Gone,
    /// A stripe whose member rows were not all read (the reason): never acted on.
    Partial(&'static str),
    /// The whole unit, each row with its key and revision as read.
    Whole(Unit),
}

/// The unit of `record`, read in `txn` without locks: its one row for a copies record; for a stripe member (field 13,
/// SEAM-03 `StripeRef`), EVERY member row of its stripe in member order (S6e's [`Unit`] shape: row `i` is member `i`).
///
/// The stripe's members are linked by its StripeDescriptor `0x25` row (keyed by the stripe ID), whose member list names
/// each member's RecordId in member order; every member lives under the same object (as the GET's `read_stripe` reads
/// them) and is read through its own RecordOwner `0x2B` intent, as the seed is. The unit is [`UnitRead::Whole`] only
/// when the descriptor reads and names the stripe, the seed is the member at its own index, and every member row is
/// read, names the same stripe at its own index, and lives under the seed's object; anything else is
/// [`UnitRead::Partial`].
async fn read_unit<T: GuardedTxn>(txn: &mut T, record: RecordId) -> Result<UnitRead, NvStxError> {
    let Some((key, row)) = owned_entry_keyed(txn, record, false).await? else {
        return Ok(UnitRead::Gone);
    };
    let Some(stripe) = row.record.stripe.clone() else {
        return Ok(UnitRead::Whole(Unit {
            rows: vec![UnitRow {
                key,
                row: row.record,
                revision: row.revision,
            }],
        }));
    };
    stripe_unit(txn, record, (key, row), &stripe).await
}

/// [`read_unit`] of a stripe member `seed` (the row of `record`, naming `stripe`).
async fn stripe_unit<T: GuardedTxn>(
    txn: &mut T,
    record: RecordId,
    seed: (RecordDirectoryKey, Versioned<RecordDirectoryEntry>),
    stripe: &StripeRef,
) -> Result<UnitRead, NvStxError> {
    let Some(id) = <[u8; 16]>::try_from(stripe.stripe_id.as_slice())
        .ok()
        .and_then(|b| EcGroupId::from_bytes(b).ok())
    else {
        return Ok(UnitRead::Partial("the stripe id is not an EcGroupId"));
    };
    let Some(body) = txn
        .get::<StripeDescriptorBody>(&StripeDescriptorKey { stripe: id })
        .await?
    else {
        return Ok(UnitRead::Partial("the stripe has no descriptor"));
    };
    // SEAM-04 INV-PF-04: SEAM-04's strict decoder (CRC, then every field rule), v1 or v2, never a local re-parse. Only
    // the member list is used, to choose which rows to read and lock, and each row must name this stripe at its own
    // index itself, so a descriptor can make a unit partial (skipped), never add a row of another stripe; no byte is
    // read through it, so a v2 tag is left to the read path that hands bytes out (as the census and the reclaimer do)
    let Ok((d, _tag)) =
        nv_stx_format::stripe::decode_stripe_descriptor_authenticated(body.record.as_bytes())
    else {
        return Ok(UnitRead::Partial("the stripe descriptor does not decode"));
    };
    if d.stripe_id != *id.as_bytes() {
        return Ok(UnitRead::Partial(
            "the stripe descriptor names another stripe",
        ));
    }
    let at = usize::try_from(stripe.member_index).ok();
    if at.and_then(|i| d.members.get(i)).map(|m| m.record_id) != Some(*record.as_bytes()) {
        return Ok(UnitRead::Partial(
            "the descriptor does not name the row at its index",
        ));
    }
    let (seed_key, seed_row) = seed;
    let mut rows = Vec::with_capacity(d.members.len());
    for (i, m) in d.members.iter().enumerate() {
        let got = if Some(i) == at {
            Some((seed_key.clone(), seed_row.clone()))
        } else {
            let Ok(member) = RecordId::from_bytes(m.record_id) else {
                return Ok(UnitRead::Partial("a member is not a RecordId"));
            };
            owned_entry_keyed(txn, member, false).await?
        };
        let Some((k, v)) = got else {
            return Ok(UnitRead::Partial("a member row was not read"));
        };
        let names_it = v.record.stripe.as_ref().is_some_and(|s| {
            s.stripe_id == stripe.stripe_id && usize::try_from(s.member_index).ok() == Some(i)
        });
        if !names_it
            || v.record.record_id.as_slice() != m.record_id.as_slice()
            || k.bucket != seed_key.bucket
            || k.key != seed_key.key
        {
            return Ok(UnitRead::Partial(
                "a member row does not name its stripe at its index",
            ));
        }
        rows.push(UnitRow {
            key: k,
            row: v.record,
            revision: v.revision,
        });
    }
    Ok(UnitRead::Whole(Unit { rows }))
}

/// A record's directory entry through its RecordOwner `0x2B` intent (as object-io's `owned_entry_keyed`): `None` when
/// the record has no intent or no entry. With `lock`, both reads are `get_for_update` (SEAM-05 INV-IO-33).
async fn owned_entry_keyed<T: GuardedTxn>(
    txn: &mut T,
    record: RecordId,
    lock: bool,
) -> Result<Option<(RecordDirectoryKey, Versioned<RecordDirectoryEntry>)>, NvStxError> {
    let owner = RecordOwnerKey { record };
    let intent = if lock {
        txn.get_for_update::<RecordOwner>(&owner).await?
    } else {
        txn.get::<RecordOwner>(&owner).await?
    };
    let Some(intent) = intent else {
        return Ok(None);
    };
    let bucket = <[u8; 16]>::try_from(intent.record.bucket_id.as_slice())
        .ok()
        .and_then(|b| nv_stx_types::id::BucketId::from_bytes(b).ok())
        .ok_or_else(|| refuse(err::ERR_INTERNAL))?;
    let key =
        ObjectKey::from_wire_bytes(&intent.record.key).map_err(|_| refuse(err::ERR_INTERNAL))?;
    let entry = RecordDirectoryKey {
        bucket,
        key,
        record,
    };
    let row = if lock {
        txn.get_for_update::<RecordDirectoryEntry>(&entry).await?
    } else {
        txn.get::<RecordDirectoryEntry>(&entry).await?
    };
    Ok(row.map(|r| (entry, r)))
}

// ---------------------------------------------------------------------------------------------------------------------
// The local copy

/// What [`LocalCopies::read_whole`] answers.
pub(crate) type ReadFuture<'a> =
    Pin<Box<dyn Future<Output = Result<OwnedRecord, NvStxError>> + Send + 'a>>;

/// This node's stored copies.
pub(crate) trait LocalCopies: Send + Sync {
    /// The record `record` (`domain`) at `locator` in `ns`, read whole as stored (never decoded), with its header's
    /// kind, representation, logical length, TLVs and staging lease.
    fn read_whole(
        &self,
        ns: NamespaceScope,
        record: RecordId,
        domain: SecurityDomainId,
        locator: RecordLocatorV1,
        stored_length: u64,
    ) -> ReadFuture<'_>;
}

/// The READ scope of the allocation a locator names, in a namespace.
pub(crate) type ReadScopeOf =
    Box<dyn Fn(&NamespaceScope, &RecordLocatorV1) -> Option<StoreScope> + Send + Sync>;

/// [`LocalCopies`] over an encoded store and the READ scope of each allocation.
pub(crate) struct StoreCopies<S> {
    pub(crate) store: Arc<S>,
    pub(crate) scope_of: ReadScopeOf,
}

impl<S: EncodedStore + Send + Sync + 'static> LocalCopies for StoreCopies<S> {
    fn read_whole(
        &self,
        ns: NamespaceScope,
        record: RecordId,
        domain: SecurityDomainId,
        locator: RecordLocatorV1,
        stored_length: u64,
    ) -> ReadFuture<'_> {
        Box::pin(async move {
            let scope = (self.scope_of)(&ns, &locator).ok_or_else(|| refuse(err::ERR_INTERNAL))?;
            let len = usize::try_from(stored_length).map_err(|_| refuse(err::ERR_INTERNAL))?;
            let mut buf = vec![0u8; len];
            let rec = self
                .store
                .read_record(
                    &scope,
                    ReadRequest {
                        record_id: record,
                        security_domain: domain,
                        locator,
                        range: None,
                    },
                    &mut buf,
                )
                .await?;
            let h = &rec.header;
            let staging_lease = StagingLeaseId::from_bytes(h.staging_lease_id)
                .map_err(|_| refuse(err::ERR_INTERNAL))?;
            Ok(OwnedRecord {
                record_id: RecordId::from_bytes(h.record_id)
                    .map_err(|_| refuse(err::ERR_INTERNAL))?,
                kind: h.kind,
                security_domain: domain,
                representation: Representation::of(h),
                logical_length: h.logical_length,
                payload: rec.payload.to_vec(),
                parts: Vec::new(),
                tlvs: h.tlvs.clone(),
                staging_lease,
            })
        })
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// The copier's lanes, for repair stages

/// One peer's lane: its own C4 connector and breaker, under its own lock (as the copier's).
struct Lane {
    connector: Box<dyn PeerConnector + Send>,
    health: PeerHealth,
}

/// This node's repair lanes, one per peer.
pub(crate) struct Peers {
    factory: ConnectorFactory,
    tuning: Tuning,
    /// Held only to find or open a lane, never across a stage.
    lanes: Mutex<BTreeMap<NodeId, Arc<Mutex<Lane>>>>,
    epoch: Instant,
}

impl Peers {
    pub(crate) fn new(factory: ConnectorFactory, tuning: Tuning) -> Self {
        Self {
            factory,
            tuning,
            lanes: Mutex::new(BTreeMap::new()),
            epoch: Instant::now(),
        }
    }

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

    fn now_ms(&self) -> u64 {
        u64::try_from(self.epoch.elapsed().as_millis()).unwrap_or(u64::MAX)
    }

    /// Stages `req` on `node` as slot 1 (slot 0 is this node's own copy, never staged) under the lane's slot deadline and
    /// breaker, with no re-place (the target was chosen by the rule; a failed stage fails the unit). Blocking.
    fn stage(
        &self,
        me: NodeId,
        node: NodeId,
        req: &SlotRequest<'_>,
        mint: &mut dyn FnMut(&MintFor<'_>) -> Option<Minted>,
    ) -> Option<SlotOutcome> {
        let mut plan =
            CopyPlan::new(me, &[PlanTarget::Local([0xF0; 16]), PlanTarget::Peer(node)]).ok()?;
        let lane = self.lane(node);
        let mut g = lane.lock().unwrap_or_else(PoisonError::into_inner);
        let Lane { connector, health } = &mut *g;
        let mut now = || self.now_ms();
        stage_peer_slots(
            &mut plan,
            &[],
            health,
            &mut now,
            connector.as_mut(),
            mint,
            req,
        )
        .into_iter()
        .next()
    }

    /// `AbandonStage` of `stage` on `node`, within `budget_ms`. Blocking.
    fn abandon(&self, node: NodeId, scope: &PeerScope, stage: [u8; 16], budget_ms: u64) {
        let lane = self.lane(node);
        let mut g = lane.lock().unwrap_or_else(PoisonError::into_inner);
        let within = g
            .health
            .slot_deadline_ms(0, budget_ms)
            .min(budget_ms)
            .max(1);
        match g.connector.session(node, within) {
            Ok(call) => abandon(call, scope, stage, within),
            Err(e) => tracing::warn!(
                peer = ?node,
                error = ?e,
                "storage: re-protect: a stage cannot be abandoned (no session); its record stays an orphan for the target's reclaimer"
            ),
        }
    }
}

impl Peers {
    /// (M1) The state `node` answers for `stage` of `scope`'s commit (C4 `StageStatus`), within `budget_ms`; `None` when
    /// it answers nothing for it (no session, no answer, a refusal, or no such stage). Blocking.
    fn status(
        &self,
        node: NodeId,
        scope: &PeerScope,
        stage: [u8; 16],
        budget_ms: u64,
    ) -> Option<u32> {
        let lane = self.lane(node);
        let mut g = lane.lock().unwrap_or_else(PoisonError::into_inner);
        let within = g
            .health
            .slot_deadline_ms(0, budget_ms)
            .min(budget_ms)
            .max(1);
        let call = g.connector.session(node, within).ok()?;
        let env = envelope(
            scope,
            method::STAGE_STATUS,
            within,
            ReqBody::StageStatus(pp::StageStatus {}),
        );
        let r = call.call(&env, within).ok()?;
        match &r.body {
            Some(RespBody::StageStatusAnswer(a)) if r.status == RpcStatus::Ok.to_wire() => a
                .stages
                .iter()
                .find(|x| x.stage_id.as_slice() == stage.as_slice())
                .map(|x| x.state),
            _ => None,
        }
    }
}

/// M5: `AbandonStage` from a thread of its own (never the caller's runtime worker).
fn abandon_spawned(peers: Arc<Peers>, node: NodeId, scope: PeerScope, stage: [u8; 16]) {
    let spawned = std::thread::Builder::new()
        .name("nvstx-reprotect-abandon".into())
        .spawn(move || peers.abandon(node, &scope, stage, ABANDON_BUDGET_MS));
    if spawned.is_err() {
        tracing::warn!(
            peer = ?node,
            "storage: re-protect: no thread to abandon a stage; its record stays an orphan for the target's reclaimer"
        );
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// The copy step (S6r)

/// The copy steps of node `me` (its kernel instance `issuer`): its repair lanes, its stored copies and the placement
/// generation the targets are validated under.
pub(crate) struct CopySteps {
    pub(crate) me: NodeId,
    pub(crate) issuer: InstanceRef,
    pub(crate) peers: Arc<Peers>,
    pub(crate) local: Arc<dyn LocalCopies>,
    pub(crate) placement_generation: u64,
}

impl StepFactory for CopySteps {
    type Step = CopyStep;
    fn step(&self, auth: UnitAuthority) -> CopyStep {
        CopyStep {
            me: self.me,
            issuer: self.issuer,
            peers: Arc::clone(&self.peers),
            local: Arc::clone(&self.local),
            placement_generation: self.placement_generation,
            auth,
        }
    }
}

/// S6r's step on one copies row: one more copy, from this node's own copy, on [`target_with_room`].
pub(crate) struct CopyStep {
    me: NodeId,
    issuer: InstanceRef,
    peers: Arc<Peers>,
    local: Arc<dyn LocalCopies>,
    placement_generation: u64,
    auth: UnitAuthority,
}

/// What a copy step staged: the target's receipt for the one record.
#[derive(Debug)]
pub(crate) struct Staged {
    pub(crate) node: NodeId,
    pub(crate) stage: [u8; 16],
    pub(crate) receipt: DurabilityReceipt,
    scope: PeerScope,
}

/// The one row of a copies unit.
fn one_row(unit: &Unit) -> Result<&UnitRow, NvStxError> {
    match unit.rows.as_slice() {
        [r] => Ok(r),
        _ => Err(refuse(err::ERR_INTERNAL)),
    }
}

/// The ReplicaWrite token for one target, from the unit's repair context: the record and the target node only.
#[allow(
    clippy::too_many_arguments,
    reason = "one token's facts, each the unit's or the session's"
)]
fn mint_for(
    m: &MintFor<'_>,
    ctx: &RequestContext,
    commit: CommitId,
    issuer: InstanceRef,
    placement: u64,
    target: NodeId,
    ids: &[RecordId],
) -> Option<Minted> {
    // SEAM-14 INV-AUZ-34: the token's holder is the session's VERIFIED peer, the chosen target, never another
    let t = m.replica_target?;
    if t.service.node != m.node || m.node != target {
        return None;
    }
    let placement = PlacementGeneration::new(placement)?;
    let stage_id = random16()?;
    let capability_id = ScopedCapabilityId::from_bytes(random16()?).ok()?;
    let issued = issue_replica_write(
        &ReplicaWriteIssue {
            ctx,
            commit_id: commit,
            // the target picks its own current write allocation of the namespace (SEAM-08 ruling (a), as the copier's)
            allocation: ReplicaAllocation::TargetChosen,
            placement,
            record_ids: ids,
            target: t,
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
        allocation: ReplicaAllocation::TargetChosen.to_wire(),
        capability: issued.token().to_vec(),
    })
}

/// The new placement a receipt names, keeping the source copy's placement generation (SEAM-05 INV-IO-35 reading).
fn placement_of(receipt: &DurabilityReceipt, placement_generation: u64) -> Option<Placement> {
    Some(Placement {
        node_id: node_bytes(&receipt.node),
        pool_id: receipt.locator.pool_id.to_vec(),
        locator: encode_locator(&receipt.locator).ok()?.to_vec(),
        placement_generation,
        allocation_generation: receipt.allocation_generation,
        flush_profile: u32::from(receipt.flush_profile.code()),
        qualification: u32::from(receipt.qualification.code()),
        writer_epoch: receipt.writer_epoch,
    })
}

impl CopyStep {
    /// The record's ID, security domain and this node's own placement of `row`.
    fn source<'r>(
        &self,
        row: &'r RecordDirectoryEntry,
    ) -> Result<(RecordId, SecurityDomainId, &'r Placement), NvStxError> {
        let bad = || refuse(err::ERR_INTERNAL);
        let record = <[u8; 16]>::try_from(row.record_id.as_slice())
            .ok()
            .and_then(|b| RecordId::from_bytes(b).ok())
            .ok_or_else(bad)?;
        let domain = <[u8; 16]>::try_from(row.security_domain.as_slice())
            .ok()
            .and_then(|b| SecurityDomainId::from_bytes(b).ok())
            .ok_or_else(bad)?;
        let me = node_bytes(&self.me);
        let p = row
            .placements
            .iter()
            .find(|p| p.node_id == me)
            .ok_or_else(bad)?;
        Ok((record, domain, p))
    }
}

impl ReprotectStep for CopyStep {
    type Staged = Staged;

    fn kind(&self) -> StepKind {
        StepKind::Copy
    }

    fn applies(&self, unit: &Unit, view: &ReprotectView<'_>) -> bool {
        let Ok(r) = one_row(unit) else {
            return false;
        };
        let row = &r.row;
        copies_row(row)
            && row.placements.len() < MAX_PLACEMENTS
            && self.source(row).is_ok()
            && live_servers(row, view).len() < TARGET_SERVERS
            && target_with_room(row, view, row.stored_length).is_some()
    }

    fn stage<'a>(
        &'a self,
        unit: &'a Unit,
        view: &'a ReprotectView<'a>,
    ) -> StageFuture<'a, Self::Staged> {
        Box::pin(async move {
            let row = &one_row(unit)?.row;
            let (record, domain, local) = self.source(row)?;
            let locator = decode_locator(&local.locator).map_err(|_| refuse(err::ERR_INTERNAL))?;
            let rec = self
                .local
                .read_whole(
                    *self.auth.ctx.scope(),
                    record,
                    domain,
                    locator,
                    row.stored_length,
                )
                .await?;
            // SEAM-04 INV-PF-20: the source is the directory's record, byte for byte
            let crc = crc32c(&rec.payload);
            if rec.record_id != record
                || u64::try_from(rec.payload.len()).ok() != Some(row.stored_length)
                || crc != row.payload_crc32c
            {
                tracing::warn!(record = ?record, "storage: re-protect: the local copy is not the directory's record; not staged");
                return Err(refuse(err::ERR_INTERNAL));
            }
            let target = target_with_room(row, view, row.stored_length)
                .ok_or_else(|| refuse(nv_stx_errors::io::IO_ADMISSION_REJECTED))?;
            let wire: pp::StagedRecord =
                staged_from_owned(&rec).ok_or_else(|| refuse(err::ERR_INTERNAL))?;
            let scope = peer_scope(&self.auth.ctx, self.auth.commit);
            let left = view
                .deadline
                .remaining(Instant::now())
                .filter(|d| !d.is_zero())
                .ok_or_else(|| refuse(err::ERR_DEADLINE_EXCEEDED))?;
            let left_ms = u64::try_from(left.as_millis()).unwrap_or(u64::MAX);
            // C4 I/O blocks: the stage runs on its own thread, never a runtime worker (the S4f M1 lesson)
            let (tx, rx) = tokio::sync::oneshot::channel();
            let (peers, ctx, me, issuer) = (
                Arc::clone(&self.peers),
                Arc::clone(&self.auth.ctx),
                self.me,
                self.issuer,
            );
            let (commit, placement, node, sc) = (
                self.auth.commit,
                self.placement_generation,
                target.node,
                scope.clone(),
            );
            let spawned = std::thread::Builder::new()
                .name("nvstx-reprotect-stage".into())
                .spawn(move || {
                    let ids = [record];
                    let mut mint =
                        |m: &MintFor<'_>| mint_for(m, &ctx, commit, issuer, placement, node, &ids);
                    let records = [wire];
                    let outcome = peers.stage(
                        me,
                        node,
                        &SlotRequest {
                            scope: &sc,
                            placement_generation: placement,
                            topology_generation: crate::exec::topology_generation().get(),
                            records: &records,
                            put_deadline_ms: left_ms,
                        },
                        &mut mint,
                    );
                    let held = match outcome {
                        Some(SlotOutcome::Held { node, receipt, .. }) => Ok((node, receipt)),
                        Some(SlotOutcome::Failed { error, .. }) => Err(format!("{error:?}")),
                        None => Err("no slot".to_owned()),
                    };
                    // the unit gave up waiting (its deadline): what was staged is abandoned here, never left held
                    if let Err(Ok((n, receipt))) = tx.send(held) {
                        let stage =
                            <[u8; 16]>::try_from(receipt.stage_id.as_slice()).unwrap_or([0; 16]);
                        peers.abandon(n, &sc, stage, ABANDON_BUDGET_MS);
                    }
                });
            if spawned.is_err() {
                return Err(refuse(err::ERR_INTERNAL));
            }
            let (held_node, receipt) = match tokio::time::timeout(left, rx).await {
                Ok(Ok(Ok(h))) => h,
                Ok(Ok(Err(why))) => {
                    tracing::warn!(peer = ?target.node, why, "storage: re-protect: the target did not take the copy");
                    return Err(refuse(nv_stx_errors::io::IO_ADMISSION_REJECTED));
                }
                Ok(Err(_)) => return Err(refuse(err::ERR_INTERNAL)),
                Err(_) => return Err(refuse(err::ERR_DEADLINE_EXCEEDED)),
            };
            let stage = <[u8; 16]>::try_from(receipt.stage_id.as_slice()).unwrap_or([0; 16]);
            // SEAM-08 INV-RPC-31: the target's own SEAM-04 receipt, carried unchanged; it names the target and the record
            let d = match receipt.receipts.as_slice() {
                [w] => receipt_from_wire(w).map(|(d, _)| d),
                _ => None,
            }
            .filter(|d| {
                held_node == target.node
                    && d.node == target.node
                    && d.record_id == record
                    && d.logical_length == rec.logical_length
                    && d.payload_crc32c == crc
                    && one_location(core::slice::from_ref(d), ReplicaAllocation::TargetChosen)
            });
            let Some(d) = d else {
                tracing::error!(peer = ?target.node, "storage: re-protect: the target's receipt does not name the copy; abandoned");
                abandon_spawned(Arc::clone(&self.peers), held_node, scope, stage);
                return Err(refuse(nv_stx_errors::io::IO_ADMISSION_REJECTED));
            };
            Ok(Staged {
                node: target.node,
                stage,
                receipt: d,
                scope,
            })
        })
    }

    fn confirm<'a>(
        &'a self,
        _unit: &'a Unit,
        staged: &'a Self::Staged,
        deadline: Deadline,
    ) -> StageFuture<'a, ()> {
        Box::pin(async move {
            let left = deadline
                .remaining(Instant::now())
                .filter(|d| !d.is_zero())
                .ok_or_else(|| refuse(err::ERR_DEADLINE_EXCEEDED))?
                .min(Duration::from_millis(CONFIRM_BUDGET_MS));
            let left_ms = u64::try_from(left.as_millis()).unwrap_or(u64::MAX);
            // C4 I/O blocks: the probe runs on its own thread, never a runtime worker
            let (tx, rx) = tokio::sync::oneshot::channel();
            let (peers, node, scope, stage) = (
                Arc::clone(&self.peers),
                staged.node,
                staged.scope.clone(),
                staged.stage,
            );
            let spawned = std::thread::Builder::new()
                .name("nvstx-reprotect-probe".into())
                .spawn(move || {
                    let _ = tx.send(peers.status(node, &scope, stage, left_ms));
                });
            if spawned.is_err() {
                return Err(refuse(err::ERR_INTERNAL));
            }
            match tokio::time::timeout(left, rx).await {
                Ok(Ok(Some(state::DURABLE))) => Ok(()),
                Ok(Ok(got)) => {
                    tracing::warn!(peer = ?staged.node, state = ?got, "storage: re-protect: the target does not hold the stage durable and pinned");
                    Err(refuse(nv_stx_errors::io::IO_CANDIDATE_ABANDONED))
                }
                Ok(Err(_)) => Err(refuse(err::ERR_INTERNAL)),
                Err(_) => Err(refuse(err::ERR_DEADLINE_EXCEEDED)),
            }
        })
    }

    fn writes(
        &self,
        unit: &Unit,
        staged: &Self::Staged,
        view: &ReprotectView<'_>,
    ) -> Result<Vec<CasWrite>, NvStxError> {
        let r = one_row(unit)?;
        let (record, _, local) = self.source(&r.row)?;
        if staged.receipt.record_id != record || staged.receipt.node != staged.node {
            return Err(refuse(err::ERR_INTERNAL));
        }
        let added = placement_of(&staged.receipt, local.placement_generation)
            .ok_or_else(|| refuse(err::ERR_INTERNAL))?;
        let mut next = r.row.clone();
        next.placements.push(added);
        // field 16, where the row carries it (it was written where coverage_writable held): re-graded on the fresh view
        let servers = u32::try_from(live_servers(&next, view).len()).unwrap_or(u32::MAX);
        if let Some(c) = next.coverage.as_mut() {
            c.distinct_servers = servers;
            c.tolerated_servers = servers.saturating_sub(1);
            c.below_policy = usize::try_from(servers).unwrap_or(usize::MAX) < TARGET_SERVERS;
        }
        Ok(vec![CasWrite {
            key: r.key.clone(),
            next,
            expected: r.revision,
        }])
    }

    fn abandon(&self, staged: Self::Staged) {
        // M5: the abandon's C4 call runs on a thread of its own
        abandon_spawned(
            Arc::clone(&self.peers),
            staged.node,
            staged.scope,
            staged.stage,
        );
    }
}

#[cfg(test)]
pub(crate) mod tests;
