//! Placement proposals and their kernel validation (SEAM-11 §3.20), the `local-dev` subset of WP-D0-15 task 5.
//!
//! The traits live here because their arguments are topology types (OD-TOP-05 interim (a)). A provider (CP-013)
//! implements [`PlacementPolicy`] and only proposes; `nv-stx-kernel` implements [`PlacementGuard`] and alone decides
//! (INV-TOP-12). This subset carries only what the one-node development profile needs:
//! - one placed protection policy, `local-dev` (§3.12 catalogue v1 row 1); the planner and guard refuse every other
//!   policy as unsupported (`replica3-server1`, `ec4p2-server2` and `ec4p2-server1` parse, and [`crate::protection`]
//!   evaluates them);
//! - the pool views travel in [`TopologySnapshot`] and the namespace's pool grants in [`NamespacePlacement`], because
//!   the §3.20 `validate` signature has no other input that carries them;
//! - [`ha_claim`] never claims more than `HaClaim::None` (§3.14): this subset evaluates no feasibility, quorum or
//!   ingress report, and any `NotEvaluated` dimension yields no claim.

use nv_stx_types::generation::{
    ClusterEpoch, NodePlacementEpoch, PlacementGeneration, TopologyGeneration,
};
use nv_stx_types::id::{NodeId, ServerId};

/// The pool high-water mark: new allocation stops once a pool's used bytes would pass this share of its usable bytes
/// (§3.20, §3.28 `pool.high_water_pct`).
// SEAM-11 INV-TOP-11 OD-TOP-11: the 80% default, before the topology capacity model replaces it
pub const POOL_HIGH_WATER_PCT: u8 = 80;

/// The cluster repair reserve: the share of a pool's usable bytes above high-water that only a write class which
/// [`WriteClass::may_use_repair_reserve`] may fill (§3.20 check 5, §3.28 `cluster.repair_reserve_pct`).
// SEAM-11 INV-TOP-11 OD-TOP-11: the 20% planning reserve, before the topology capacity model replaces it
pub const CLUSTER_REPAIR_RESERVE_PCT: u8 = 20;

// The reserve is exactly the room above high-water: on one pool the two lines coincide.
const _: () = assert!(POOL_HIGH_WATER_PCT as u16 + CLUSTER_REPAIR_RESERVE_PCT as u16 == 100);

/// WP-D3-05 slice 5 (§3.20 check 5, OD-TOP-11): whether `need` more bytes of a new protected write keep the free
/// capacity of the eligible pools at or above the cluster repair reserve, [`CLUSTER_REPAIR_RESERVE_PCT`] of their
/// usable bytes, summed over every `Active` pool of known, consistent size: a shared reserve counted once. On one pool
/// it is that pool's high-water line. `None` when no such pool is given: nothing is known, so the caller's per-pool
/// verdict stays the authority.
pub fn cluster_reserve_kept(
    pools: impl IntoIterator<Item = PoolCapacityView>,
    need: u64,
) -> Option<bool> {
    let (mut usable, mut free, mut known) = (0u128, 0u128, false);
    for p in pools {
        // SEAM-11 INV-TOP-11 OD-TOP-11: an inactive pool, or one of unknown or inconsistent size, is never room
        if p.state != PoolState::Active || p.usable_bytes == 0 || p.free_bytes > p.usable_bytes {
            continue;
        }
        usable += u128::from(p.usable_bytes);
        free += u128::from(p.free_bytes);
        known = true;
    }
    known.then(|| {
        free.checked_sub(u128::from(need))
            .is_some_and(|left| left * 100 >= usable * u128::from(CLUSTER_REPAIR_RESERVE_PCT))
    })
}

/// An opaque pool handle (§3.20): the pool's registration ID, never a path.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct OpaquePoolRef([u8; 16]);

impl OpaquePoolRef {
    /// The handle of the pool with this registration ID.
    pub const fn new(id: [u8; 16]) -> Self {
        Self(id)
    }

    /// The registration ID.
    pub const fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }
}

/// An opaque namespace handle (§3.17, §3.20).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct OpaqueNamespaceRef([u8; 16]);

impl OpaqueNamespaceRef {
    /// The handle of the namespace with this ID.
    pub const fn new(id: [u8; 16]) -> Self {
        Self(id)
    }

    /// The namespace ID.
    pub const fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }
}

/// A protection-policy ID of the §3.12 catalogue. This subset knows `local-dev`, `replica3-server1`, `ec4p2-server2` and
/// `ec4p2-server1`. Only `local-dev` is placed by CP-013 and accepted by the kernel guard so far; the server policies
/// are evaluated by [`crate::protection`] and selected by [`crate::layout`] (S4.32), and the planner and guard refuse
/// them until their wiring lands.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ProtectionPolicyId {
    /// `local-dev`: `Replicas{1..n}` on one node, domain `Node`, f 0, `SingleDomainDevelopment`; never HA.
    LocalDev,
    /// `replica3-server1`: `Replicas{3}`, domain `Server`, f 1, 3 distinct servers, at most 1 slot per server,
    /// `NodeOnly` (catalogue v1 row 2; the OD-TOP-21 (a) default of a multi-member cluster).
    Replica3Server1,
    /// `ec4p2-server2`: `Ec{4,2}`, domain `Server`, f 2, 6 distinct servers, at most 1 slot per server, `NodeOnly`
    /// (catalogue v1 row 4). Case E6 of [`crate::layout::select_layout`] (S4.32 DESIGN §3.2).
    Ec4p2Server2,
    /// `ec4p2-server1`: `Ec{4,2}`, domain `Server`, f 1, 3 distinct servers, at most 2 slots per server on distinct
    /// pools, `NodeOnly` (S4.32 S1e; q169). Case E3 of [`crate::layout::select_layout`] on 3-5 servers.
    Ec4p2Server1,
}

impl ProtectionPolicyId {
    /// The catalogue text form.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::LocalDev => "local-dev",
            Self::Replica3Server1 => "replica3-server1",
            Self::Ec4p2Server2 => "ec4p2-server2",
            Self::Ec4p2Server1 => "ec4p2-server1",
        }
    }

    /// The policy with this exact text form; `None` for any other spelling or a policy this subset does not carry.
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "local-dev" => Some(Self::LocalDev),
            "replica3-server1" => Some(Self::Replica3Server1),
            "ec4p2-server2" => Some(Self::Ec4p2Server2),
            "ec4p2-server1" => Some(Self::Ec4p2Server1),
            _ => None,
        }
    }

    /// The policy's label (§3.12).
    pub const fn label(self) -> PolicyLabel {
        match self {
            Self::LocalDev => PolicyLabel::SingleDomainDevelopment,
            // SEAM-11 INV-TOP-11: a node-only policy is labelled NodeOnly in every API and report
            Self::Replica3Server1 | Self::Ec4p2Server2 | Self::Ec4p2Server1 => {
                PolicyLabel::NodeOnly
            }
        }
    }
}

/// A policy's label (§3.12); shown in every API and report.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PolicyLabel {
    /// One development domain; never HA.
    SingleDomainDevelopment,
    /// Independent servers only, no rack awareness.
    NodeOnly,
    /// Distinct racks.
    RackAware,
    /// Distinct sites.
    SiteAware,
}

/// The policy and revision a placement is made under (§3.12; used by SEAM-04 receipts).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ProtectionPolicyRef {
    /// The catalogue ID.
    pub id: ProtectionPolicyId,
    /// The policy's revision.
    pub revision: u32,
}

/// What a slot is written for (§3.20).
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum WriteClass {
    /// Ingest of a new object.
    ActiveIngest,
    /// A manifest page.
    Manifest,
    /// A data segment.
    Segment,
    /// Repair of lost protection.
    Repair,
    /// Migration or rebalance.
    Migration,
}

impl WriteClass {
    /// Whether the class may write into the cluster repair reserve ([`CLUSTER_REPAIR_RESERVE_PCT`]): repair, and
    /// relocation (compaction, migration), which rebuild protection or net space and reuse the repair machinery
    /// (§3.20, §3.28). Every other class stops at high-water.
    pub const fn may_use_repair_reserve(self) -> bool {
        matches!(self, Self::Repair | Self::Migration)
    }
}

/// A pool's SEAM-04 state, as the inventory sees it (§3.4 `PoolRef.state`). Only `Active` takes new allocation.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PoolState {
    /// Failed: no allocation, no reads planned.
    Failed,
    /// Read-only.
    ReadOnly,
    /// Degraded.
    Degraded,
    /// Retired.
    Retired,
    /// Draining.
    Draining,
    /// Discovered, not yet approved.
    Discovered,
    /// Approved, not yet active.
    Approved,
    /// Active: takes new allocation.
    Active,
}

/// One pool as a placement planner sees it: opaque, no paths (§3.20 `ScopedInventory.pools`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PoolCapacityView {
    /// The pool.
    pub pool: OpaquePoolRef,
    /// The node it is attached to.
    pub node: NodeId,
    /// Its state.
    pub state: PoolState,
    /// Usable bytes (the filesystem's size).
    pub usable_bytes: u64,
    /// Free bytes available to allocation.
    pub free_bytes: u64,
}

/// A node's lifecycle (§3.9). Only `Member` is eligible for new allocation.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum NodeLifecycle {
    /// Removed.
    Removed,
    /// Quarantined after returning fenced.
    Quarantined,
    /// Fenced.
    Fenced,
    /// Draining.
    Draining,
    /// In local development mode outside cluster membership.
    Development,
    /// Activated: identity created.
    Activated,
    /// Registered with a console.
    Registered,
    /// Enrolled in a cluster.
    Enrolled,
    /// Admitted by the verifier.
    Admitted,
    /// A member of the cluster (DEV-0: the single member, OD-TOP-09 (b)).
    Member,
}

/// One node in a topology snapshot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NodeView {
    /// The node.
    pub node: NodeId,
    /// Its lifecycle.
    pub lifecycle: NodeLifecycle,
    /// Its storage instance is `Active` and ready at its current admission (§3.9 selection eligibility, collapsed).
    pub instance_ready: bool,
    /// Its current placement epoch.
    pub placement_epoch: NodePlacementEpoch,
    /// The physical server it sits in (§3.4 `Node.server_id`), as the coordinator read it from the infrastructure
    /// catalog or, on a bed, from the bed source's `servers[]` stand-in (OD-MD-29 style, bed-only); never from the
    /// node's own claim (HELLO or self-report). `None` is `Unknown`: it counts as `SameDomain` with every other node,
    /// so a Server-domain policy never counts the node as an independent slot. `local-dev` never reads it.
    pub server: Option<ServerId>,
}

/// The topology a proposal is made from or validated against.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TopologySnapshot {
    /// The topology generation.
    pub generation: TopologyGeneration,
    /// The cluster epoch for new allocations (SEAM-02).
    pub cluster_epoch: ClusterEpoch,
    /// Every node.
    pub nodes: Vec<NodeView>,
    /// Every pool.
    pub pools: Vec<PoolCapacityView>,
}

impl TopologySnapshot {
    /// The node, if the snapshot has it.
    pub fn node(&self, node: &NodeId) -> Option<&NodeView> {
        self.nodes.iter().find(|n| n.node == *node)
    }

    /// The pool, if the snapshot has it.
    pub fn pool(&self, pool: &OpaquePoolRef) -> Option<&PoolCapacityView> {
        self.pools.iter().find(|p| p.pool == *pool)
    }
}

/// One namespace's grants: the pools it may allocate on, and nothing of another namespace (§3.20).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NamespaceGrantView {
    /// The namespace.
    pub namespace: OpaqueNamespaceRef,
    /// Its granted pools.
    pub pools: Vec<OpaquePoolRef>,
}

impl NamespaceGrantView {
    /// Whether the namespace holds a grant on `pool`.
    pub fn holds(&self, pool: &OpaquePoolRef) -> bool {
        self.pools.contains(pool)
    }
}

/// What a planner may see: scoped, opaque; no paths, no foreign allocations, no object data (§3.20).
#[derive(Clone, Copy, Debug)]
pub struct ScopedInventory<'a> {
    /// The topology snapshot.
    pub snapshot: &'a TopologySnapshot,
    /// The pools the planner may choose from.
    pub pools: &'a [PoolCapacityView],
    /// This namespace's grants only.
    pub namespace_grants: &'a NamespaceGrantView,
    /// The one authoritative epoch for new allocations (SEAM-02).
    pub cluster_epoch: ClusterEpoch,
}

/// A request for new slots (§3.20).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AllocationRequest {
    /// The namespace.
    pub namespace: OpaqueNamespaceRef,
    /// Its placement generation, pinned at write step 1.
    pub placement_generation: PlacementGeneration,
    /// The protection policy.
    pub policy: ProtectionPolicyRef,
    /// Bytes per slot.
    pub slot_bytes: u64,
    /// Slots wanted.
    pub slots: u8,
    /// What the slots are written for.
    pub class: WriteClass,
}

/// One proposed slot (§3.20).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SlotTarget {
    /// The slot's index in the request.
    pub index: u8,
    /// The node.
    pub node: NodeId,
    /// The pool on it.
    pub pool: OpaquePoolRef,
    /// The node's placement epoch the proposal was made under.
    pub node_epoch: NodePlacementEpoch,
}

/// Why a planner proposed what it did.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProposalRationale {
    /// `local-dev`: every slot on the one eligible node's one granted active pool below high-water.
    SingleNodeLocalDev,
}

/// A planner's proposal; nothing until the kernel validates it (§3.20).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AllocationProposal {
    /// The slots.
    pub slots: Vec<SlotTarget>,
    /// The topology generation the proposal was made from.
    pub topology_generation: TopologyGeneration,
    /// The cluster epoch it was made under.
    pub cluster_epoch: ClusterEpoch,
    /// Why.
    pub rationale: ProposalRationale,
}

/// A request to move existing slots (§3.29).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RelocationRequest {
    /// The new slots wanted.
    pub base: AllocationRequest,
    /// The slots being moved.
    pub current: Vec<SlotTarget>,
}

/// Why a planner made no proposal. Never a weaker proposal instead (INV-TOP-11).
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PlacementError {
    /// The planner does not implement the requested policy.
    UnsupportedPolicy,
    /// The request is malformed (no slots, or a size that overflows).
    InvalidRequest,
    /// The grants given are another namespace's.
    GrantMismatch,
    /// The policy needs exactly one eligible (member, ready) node and the snapshot does not have exactly one.
    NotOneEligibleNode,
    /// No active pool on the eligible node is in the namespace's grants.
    NoEligiblePool,
    /// The eligible node's active, granted pools all pass high-water after the request (or their size is unknown).
    /// For a class that [`WriteClass::may_use_repair_reserve`], the limit is the pools' usable bytes instead.
    OverHighWater,
    /// The planner does not relocate.
    RelocationUnsupported,
}

impl PlacementError {
    /// The reason as log text.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::UnsupportedPolicy => "unsupported-policy",
            Self::InvalidRequest => "invalid-request",
            Self::GrantMismatch => "grant-mismatch",
            Self::NotOneEligibleNode => "not-one-eligible-node",
            Self::NoEligiblePool => "no-eligible-pool",
            Self::OverHighWater => "over-high-water",
            Self::RelocationUnsupported => "relocation-unsupported",
        }
    }
}

/// A placement planner (CP-013). It proposes; it never commits (INV-TOP-12).
pub trait PlacementPolicy: Send + Sync {
    /// New slots for `req`, from `inv`.
    ///
    /// # Errors
    /// [`PlacementError`] when no proposal satisfies the request's policy.
    fn propose_allocation(
        &self,
        req: &AllocationRequest,
        inv: &ScopedInventory<'_>,
    ) -> Result<AllocationProposal, PlacementError>;

    /// New slots for existing ones.
    ///
    /// # Errors
    /// [`PlacementError`] when no proposal satisfies the request's policy.
    fn propose_relocation(
        &self,
        req: &RelocationRequest,
        inv: &ScopedInventory<'_>,
    ) -> Result<AllocationProposal, PlacementError>;
}

/// A namespace's placement policy (§3.17 subset).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NamespacePlacement {
    /// The namespace.
    pub namespace: OpaqueNamespaceRef,
    /// Its current placement generation.
    pub generation: PlacementGeneration,
    /// Its policy.
    pub default_policy: ProtectionPolicyRef,
    /// Its eligible pool set (part of what `PlacementGeneration` versions, §3.10): the grants check 6 reads.
    pub grants: NamespaceGrantView,
}

/// The outcome of one kernel check that has nothing to evaluate under the policy.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CheckOutcome {
    /// The check ran and passed.
    Passed,
    /// The policy gives the check no input (check 4 under `local-dev`: no racks, residency or execution class).
    NotApplicable,
}

/// A proposal the kernel accepted (§3.20). Only `nv-stx-kernel` builds one from a proposal.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ValidatedPlacement {
    /// The accepted slots.
    pub slots: Vec<SlotTarget>,
    /// The policy they satisfy.
    pub policy: ProtectionPolicyRef,
    /// Its label, carried into every report (INV-TOP-11).
    pub label: PolicyLabel,
    /// The topology generation validated against.
    pub topology_generation: TopologyGeneration,
    /// The cluster epoch validated against.
    pub cluster_epoch: ClusterEpoch,
    /// Check 4 (approved racks, residency, media tiers, execution class).
    pub check_4: CheckOutcome,
}

/// Why the kernel refused a proposal; never a weakened acceptance (§3.20).
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PlacementReject {
    /// Check 1: the proposal's cluster epoch is not current.
    StaleClusterEpoch,
    /// Check 1: the proposal's topology generation is not current.
    StaleTopologyGeneration,
    /// Check 1: the request's placement generation is not the namespace's current one.
    StalePlacementGeneration,
    /// Check 1: a slot's node epoch is not the node's current one.
    StaleNodeEpoch,
    /// Check 2: a slot names a node the snapshot does not have.
    UnknownNode,
    /// Check 2: a slot's node is not `Member`.
    NodeNotMember,
    /// Check 2: a slot's node has no ready, active storage instance.
    InstanceNotReady,
    /// Check 2: a slot names a pool the snapshot does not have, or one on another node.
    UnknownPool,
    /// Check 2: a slot's pool is not `Active`.
    PoolNotActive,
    /// Check 3: the request's policy is not the namespace's, or not one the kernel validates.
    PolicyMismatch,
    /// Check 3: the slots are not exactly the request's, indexed `0..slots`.
    SlotMismatch,
    /// Check 3: `local-dev` slots on more than one node.
    NotOneNode,
    /// Check 5: a pool would pass high-water.
    OverHighWater,
    /// Check 5: a pool would pass its usable bytes under a class that may use the repair reserve: the reserve is spent.
    ReserveExhausted,
    /// Check 6: the request is for another namespace than the placement validated against.
    NamespaceMismatch,
    /// Check 6: a slot's pool is not in the namespace's grants.
    PoolNotGranted,
}

impl PlacementReject {
    /// The §3.20 kernel check that refused.
    pub const fn check(self) -> u8 {
        match self {
            Self::StaleClusterEpoch
            | Self::StaleTopologyGeneration
            | Self::StalePlacementGeneration
            | Self::StaleNodeEpoch => 1,
            Self::UnknownNode
            | Self::NodeNotMember
            | Self::InstanceNotReady
            | Self::UnknownPool
            | Self::PoolNotActive => 2,
            Self::PolicyMismatch | Self::SlotMismatch | Self::NotOneNode => 3,
            Self::OverHighWater | Self::ReserveExhausted => 5,
            Self::NamespaceMismatch | Self::PoolNotGranted => 6,
        }
    }

    /// The reason as log text.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::StaleClusterEpoch => "stale-cluster-epoch",
            Self::StaleTopologyGeneration => "stale-topology-generation",
            Self::StalePlacementGeneration => "stale-placement-generation",
            Self::StaleNodeEpoch => "stale-node-epoch",
            Self::UnknownNode => "unknown-node",
            Self::NodeNotMember => "node-not-member",
            Self::InstanceNotReady => "instance-not-ready",
            Self::UnknownPool => "unknown-pool",
            Self::PoolNotActive => "pool-not-active",
            Self::PolicyMismatch => "policy-mismatch",
            Self::SlotMismatch => "slot-mismatch",
            Self::NotOneNode => "not-one-node",
            Self::OverHighWater => "over-high-water",
            Self::ReserveExhausted => "reserve-exhausted",
            Self::NamespaceMismatch => "namespace-mismatch",
            Self::PoolNotGranted => "pool-not-granted",
        }
    }
}

/// The kernel's validation of a proposal. Implemented in `nv-stx-kernel`; never by a provider (§3.20).
pub trait PlacementGuard {
    /// Accepts `p` for `req` against the current topology `now` and the namespace's placement `ns`.
    ///
    /// # Errors
    /// The first [`PlacementReject`] found; a failure rejects, never weakens.
    fn validate(
        &self,
        p: &AllocationProposal,
        req: &AllocationRequest,
        now: &TopologySnapshot,
        ns: &NamespacePlacement,
    ) -> Result<ValidatedPlacement, PlacementReject>;
}

/// The availability claim of a cluster (§3.14, §3.29).
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum HaClaim {
    /// No HA claim.
    None,
    /// Survives this many node losses.
    NodeLoss(u8),
    /// Survives this many rack losses.
    RackLoss(u8),
    /// Survives this many site losses.
    SiteLoss(u8),
}

impl HaClaim {
    /// The claim's kind as status text.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::NodeLoss(_) => "node-loss",
            Self::RackLoss(_) => "rack-loss",
            Self::SiteLoss(_) => "site-loss",
        }
    }
}

/// The HA claim of `snapshot`. A one-node shape (`OneNodeDevelopment`) is `HaClaim::None`; so is every other shape in
/// this subset, which evaluates no feasibility, quorum or ingress surviving-capacity report (§3.14: a `NotEvaluated`
/// dimension yields no claim).
pub fn ha_claim(snapshot: &TopologySnapshot) -> HaClaim {
    let members = snapshot
        .nodes
        .iter()
        .filter(|n| n.lifecycle == NodeLifecycle::Member)
        .count();
    match members {
        // SEAM-11 INV-TOP-33: the one-node development profile is never advertised as HA
        0 | 1 => HaClaim::None,
        // a larger shape needs the feasibility, quorum and surviving-capacity verdicts this subset never evaluates
        _ => HaClaim::None,
    }
}
