//! CT-TOP-12 (SEAM-11 §10, unit level): the kernel placement guard rejects proposals with a stale generation or epoch,
//! an inactive pool or a foreign allocation reference; CT-TOP-11 (unit level): an infeasible `local-dev` proposal (two
//! nodes) is rejected, never downgraded. Every negative mutates one field of [`Fixture::new`], which
//! `ct_top_12_a_current_local_dev_proposal_is_accepted` shows the guard accepts, so no rejection passes vacuously.
#![allow(clippy::unwrap_used)] // an integration-test file; SEAM-01 §3.11 allows these in tests

use nv_stx_kernel::placement::KernelPlacementGuard;
use nv_stx_topology::placement::{
    AllocationProposal, AllocationRequest, CheckOutcome, NamespaceGrantView, NamespacePlacement,
    NodeLifecycle, NodeView, OpaqueNamespaceRef, OpaquePoolRef, PlacementGuard, PlacementReject,
    PolicyLabel, PoolCapacityView, PoolState, ProposalRationale, ProtectionPolicyId,
    ProtectionPolicyRef, SlotTarget, TopologySnapshot, ValidatedPlacement, WriteClass,
};
use nv_stx_types::generation::{
    ClusterEpoch, NodePlacementEpoch, PlacementGeneration, TopologyGeneration,
};
use nv_stx_types::id::NodeId;

const GIB: u64 = 1 << 30;
const NS: OpaqueNamespaceRef = OpaqueNamespaceRef::new([0x0a; 16]);
const POOL: OpaquePoolRef = OpaquePoolRef::new([0x0b; 16]);
const LOCAL_DEV: ProtectionPolicyRef = ProtectionPolicyRef {
    id: ProtectionPolicyId::LocalDev,
    revision: 1,
};

fn node_id(b: u8) -> NodeId {
    NodeId::from_bytes([b; 16]).unwrap()
}

fn epoch(v: u64) -> NodePlacementEpoch {
    NodePlacementEpoch::new(v).unwrap()
}

/// One member node (byte 1), one active 100 GiB pool with 50 GiB free, a namespace granted that pool, and a two-slot
/// 1 GiB proposal on it made from the current snapshot.
struct Fixture {
    p: AllocationProposal,
    req: AllocationRequest,
    now: TopologySnapshot,
    ns: NamespacePlacement,
}

impl Fixture {
    fn new() -> Self {
        let now = TopologySnapshot {
            generation: TopologyGeneration::new(7).unwrap(),
            cluster_epoch: ClusterEpoch::new(5).unwrap(),
            nodes: vec![NodeView {
                node: node_id(1),
                lifecycle: NodeLifecycle::Member,
                instance_ready: true,
                placement_epoch: epoch(3),
                server: None,
            }],
            pools: vec![PoolCapacityView {
                pool: POOL,
                node: node_id(1),
                state: PoolState::Active,
                usable_bytes: 100 * GIB,
                free_bytes: 50 * GIB,
            }],
        };
        let req = AllocationRequest {
            namespace: NS,
            placement_generation: PlacementGeneration::new(2).unwrap(),
            policy: LOCAL_DEV,
            slot_bytes: GIB,
            slots: 2,
            class: WriteClass::Segment,
        };
        let p = AllocationProposal {
            slots: (0..2)
                .map(|index| SlotTarget {
                    index,
                    node: node_id(1),
                    pool: POOL,
                    node_epoch: epoch(3),
                })
                .collect(),
            topology_generation: now.generation,
            cluster_epoch: now.cluster_epoch,
            rationale: ProposalRationale::SingleNodeLocalDev,
        };
        let ns = NamespacePlacement {
            namespace: NS,
            generation: PlacementGeneration::new(2).unwrap(),
            default_policy: LOCAL_DEV,
            grants: NamespaceGrantView {
                namespace: NS,
                pools: vec![POOL],
            },
        };
        Self { p, req, now, ns }
    }

    fn validate(&self) -> Result<ValidatedPlacement, PlacementReject> {
        KernelPlacementGuard.validate(&self.p, &self.req, &self.now, &self.ns)
    }

    fn rejected(&self) -> PlacementReject {
        self.validate().unwrap_err()
    }

    /// A second member node (byte 2) with its own active pool, granted to the namespace.
    fn with_second_node(mut self) -> Self {
        let other = OpaquePoolRef::new([0x0e; 16]);
        self.now.nodes.push(NodeView {
            node: node_id(2),
            lifecycle: NodeLifecycle::Member,
            instance_ready: true,
            placement_epoch: epoch(3),
            server: None,
        });
        self.now.pools.push(PoolCapacityView {
            pool: other,
            node: node_id(2),
            state: PoolState::Active,
            usable_bytes: 100 * GIB,
            free_bytes: 100 * GIB,
        });
        self.ns.grants.pools.push(other);
        self
    }
}

#[test]
fn ct_top_12_a_current_local_dev_proposal_is_accepted() {
    let f = Fixture::new();
    let v = f.validate().unwrap();
    assert_eq!(v.slots, f.p.slots);
    assert_eq!(v.policy, LOCAL_DEV);
    assert_eq!(v.label, PolicyLabel::SingleDomainDevelopment);
    assert_eq!(v.topology_generation, f.now.generation);
    assert_eq!(v.cluster_epoch, f.now.cluster_epoch);
    // check 4 has no input under local-dev: recorded, never reported as passed
    assert_eq!(v.check_4, CheckOutcome::NotApplicable);
}

#[test]
fn ct_top_12_a_stale_cluster_epoch_is_rejected() {
    let mut f = Fixture::new();
    f.now.cluster_epoch = f.now.cluster_epoch.next().unwrap();
    assert_eq!(f.rejected(), PlacementReject::StaleClusterEpoch);
    assert_eq!(f.rejected().check(), 1);
}

/// CT-TOP-12, and CT-RPC-40 (unit part): a placement at a stale topology generation is rejected.
#[test]
fn ct_top_12_a_stale_topology_generation_is_rejected() {
    let mut f = Fixture::new();
    f.now.generation = f.now.generation.next().unwrap();
    assert_eq!(f.rejected(), PlacementReject::StaleTopologyGeneration);
}

#[test]
fn ct_top_12_a_stale_placement_generation_is_rejected() {
    let mut f = Fixture::new();
    f.ns.generation = f.ns.generation.next().unwrap();
    assert_eq!(f.rejected(), PlacementReject::StalePlacementGeneration);
}

#[test]
fn ct_top_12_a_stale_node_epoch_is_rejected() {
    // the node was fenced after the proposal: its epoch moved on
    let mut f = Fixture::new();
    f.now.nodes[0].placement_epoch = epoch(4);
    assert_eq!(f.rejected(), PlacementReject::StaleNodeEpoch);
    // and a slot carrying an epoch ahead of the node's is no better
    let mut f = Fixture::new();
    f.p.slots[1].node_epoch = epoch(4);
    assert_eq!(f.rejected(), PlacementReject::StaleNodeEpoch);
}

#[test]
fn ct_top_12_a_pool_that_is_not_active_is_rejected() {
    for state in [
        PoolState::Draining,
        PoolState::Failed,
        PoolState::ReadOnly,
        PoolState::Degraded,
        PoolState::Retired,
        PoolState::Discovered,
        PoolState::Approved,
    ] {
        let mut f = Fixture::new();
        f.now.pools[0].state = state;
        assert_eq!(f.rejected(), PlacementReject::PoolNotActive, "{state:?}");
        assert_eq!(f.rejected().check(), 2);
    }
}

#[test]
fn ct_top_12_a_node_that_is_not_member_and_ready_is_rejected() {
    for lifecycle in [
        NodeLifecycle::Fenced,
        NodeLifecycle::Quarantined,
        NodeLifecycle::Draining,
        NodeLifecycle::Development,
        NodeLifecycle::Admitted,
    ] {
        let mut f = Fixture::new();
        f.now.nodes[0].lifecycle = lifecycle;
        assert_eq!(
            f.rejected(),
            PlacementReject::NodeNotMember,
            "{lifecycle:?}"
        );
    }
    let mut f = Fixture::new();
    f.now.nodes[0].instance_ready = false;
    assert_eq!(f.rejected(), PlacementReject::InstanceNotReady);
    let mut f = Fixture::new();
    f.now.nodes.clear();
    assert_eq!(f.rejected(), PlacementReject::UnknownNode);
}

#[test]
fn ct_top_12_a_pool_unknown_or_on_another_node_is_rejected() {
    let mut f = Fixture::new();
    f.now.pools.clear();
    assert_eq!(f.rejected(), PlacementReject::UnknownPool);
    // the pool exists but is attached to node 2: a slot on node 1 cannot name it
    let mut f = Fixture::new().with_second_node();
    f.now.pools[0].node = node_id(2);
    assert_eq!(f.rejected(), PlacementReject::UnknownPool);
}

#[test]
fn ct_top_12_a_pool_outside_the_namespaces_grants_is_rejected() {
    // another namespace's pool: active and with room, but not this namespace's grant
    let mut f = Fixture::new();
    f.ns.grants.pools = vec![OpaquePoolRef::new([0x0c; 16])];
    assert_eq!(f.rejected(), PlacementReject::PoolNotGranted);
    assert_eq!(f.rejected().check(), 6);
    // a request for another namespace, or grants of another namespace, are never this namespace's placement
    let mut f = Fixture::new();
    f.req.namespace = OpaqueNamespaceRef::new([0x0d; 16]);
    assert_eq!(f.rejected(), PlacementReject::NamespaceMismatch);
    let mut f = Fixture::new();
    f.ns.grants.namespace = OpaqueNamespaceRef::new([0x0d; 16]);
    assert_eq!(f.rejected(), PlacementReject::NamespaceMismatch);
}

#[test]
fn a_proposal_past_high_water_is_rejected() {
    // 50 GiB used of 100; high-water is 80 GiB: 2 slots of 15 GiB reach it exactly and pass, one byte more does not
    let mut f = Fixture::new();
    f.req.slot_bytes = 15 * GIB;
    assert!(f.validate().is_ok());
    f.req.slot_bytes = 15 * GIB + 1;
    assert_eq!(f.rejected(), PlacementReject::OverHighWater);
    assert_eq!(f.rejected().check(), 5);
    // an unknown (zero) or inconsistent (free above usable) size is never room
    let mut f = Fixture::new();
    f.now.pools[0].usable_bytes = 0;
    f.now.pools[0].free_bytes = 0;
    assert_eq!(f.rejected(), PlacementReject::OverHighWater);
    let mut f = Fixture::new();
    f.now.pools[0].free_bytes = 101 * GIB;
    assert_eq!(f.rejected(), PlacementReject::OverHighWater);
}

/// Every write class, ordinary ones first: only these two may use the repair reserve.
const RESERVE_CLASSES: [WriteClass; 2] = [WriteClass::Repair, WriteClass::Migration];
const ORDINARY_CLASSES: [WriteClass; 3] = [
    WriteClass::Segment,
    WriteClass::ActiveIngest,
    WriteClass::Manifest,
];

#[test]
fn every_write_class_is_sorted_into_reserve_or_ordinary() {
    for c in RESERVE_CLASSES {
        assert!(c.may_use_repair_reserve(), "{c:?}");
    }
    for c in ORDINARY_CLASSES {
        assert!(!c.may_use_repair_reserve(), "{c:?}");
    }
    assert_eq!(
        nv_stx_topology::placement::POOL_HIGH_WATER_PCT
            + nv_stx_topology::placement::CLUSTER_REPAIR_RESERVE_PCT,
        100
    );
}

/// S4.5 slice 3 DENY: an ordinary write (every non-reserve class) inside the repair reserve is rejected by check 5,
/// exactly as before: 50 GiB used of 100, 2 x 20 GiB would reach 90 %.
#[test]
fn ct_top_12_s45_deny_an_ordinary_write_inside_the_repair_reserve_is_rejected() {
    for class in ORDINARY_CLASSES {
        let mut f = Fixture::new();
        f.req.class = class;
        f.req.slot_bytes = 15 * GIB;
        assert!(f.validate().is_ok(), "{class:?} up to high-water");
        f.req.slot_bytes = 20 * GIB;
        assert_eq!(f.rejected(), PlacementReject::OverHighWater, "{class:?}");
        assert_eq!(f.rejected().check(), 5);
    }
}

/// S4.5 slice 3 ALLOW: repair and migration fill the reserve up to usable (2 x 20 GiB to 90 %, 2 x 25 GiB to exactly
/// 100 %), and one byte past usable is `ReserveExhausted` (check 5). An unknown (zero) or inconsistent (free above
/// usable) size is still never room.
#[test]
fn ct_top_12_s45_allow_repair_and_migration_fill_the_reserve_up_to_usable() {
    for class in RESERVE_CLASSES {
        let mut f = Fixture::new();
        f.req.class = class;
        f.req.slot_bytes = 20 * GIB;
        assert!(f.validate().is_ok(), "{class:?} inside the reserve");
        f.req.slot_bytes = 25 * GIB;
        assert!(f.validate().is_ok(), "{class:?} up to usable");
        f.req.slot_bytes = 25 * GIB + 1;
        assert_eq!(f.rejected(), PlacementReject::ReserveExhausted, "{class:?}");
        assert_eq!(f.rejected().check(), 5);
        assert_eq!(f.rejected().as_str(), "reserve-exhausted");
        let mut f = Fixture::new();
        f.req.class = class;
        f.now.pools[0].usable_bytes = 0;
        f.now.pools[0].free_bytes = 0;
        assert_eq!(
            f.rejected(),
            PlacementReject::ReserveExhausted,
            "{class:?} unknown size"
        );
        let mut f = Fixture::new();
        f.req.class = class;
        f.now.pools[0].free_bytes = 101 * GIB;
        assert_eq!(
            f.rejected(),
            PlacementReject::ReserveExhausted,
            "{class:?} inconsistent size"
        );
    }
}

/// S4.5 slice 3 PRESERVE: below high-water a repair is validated exactly as a segment write is.
#[test]
fn ct_top_12_s45_a_repair_below_high_water_validates_as_a_segment_does() {
    let segment = Fixture::new().validate().unwrap();
    for class in RESERVE_CLASSES {
        let mut f = Fixture::new();
        f.req.class = class;
        assert_eq!(f.validate().unwrap(), segment, "{class:?}");
    }
}

#[test]
fn ct_top_11_local_dev_slots_on_a_second_node_are_rejected() {
    let mut f = Fixture::new().with_second_node();
    f.p.slots[1].node = node_id(2);
    f.p.slots[1].pool = OpaquePoolRef::new([0x0e; 16]);
    // both nodes are members, current and granted: only the local-dev shape refuses it
    assert_eq!(f.rejected(), PlacementReject::NotOneNode);
    assert_eq!(f.rejected().check(), 3);
}

// S4.32 S1: the server policies now parse, but this guard validates local-dev only; a namespace and request under one of
// them, even on three member nodes, are refused, never accepted under the local-dev shape
#[test]
fn ct_top_11_server_policies_are_not_accepted_before_their_checks_land() {
    for id in [
        ProtectionPolicyId::Replica3Server1,
        ProtectionPolicyId::Ec4p2Server2,
    ] {
        let mut f = Fixture::new().with_second_node();
        let policy = ProtectionPolicyRef { id, revision: 1 };
        f.req.policy = policy;
        f.ns.default_policy = policy;
        f.p.slots[1].node = node_id(2);
        f.p.slots[1].pool = OpaquePoolRef::new([0x0e; 16]);
        assert_eq!(f.rejected(), PlacementReject::PolicyMismatch, "{id:?}");
    }
}

#[test]
fn a_policy_other_than_the_namespaces_or_other_slots_are_rejected() {
    let mut f = Fixture::new();
    f.ns.default_policy.revision = 2;
    assert_eq!(f.rejected(), PlacementReject::PolicyMismatch);
    // fewer slots than requested, more, none, or out of order
    let mut f = Fixture::new();
    f.p.slots.pop();
    assert_eq!(f.rejected(), PlacementReject::SlotMismatch);
    let mut f = Fixture::new();
    f.req.slots = 3;
    assert_eq!(f.rejected(), PlacementReject::SlotMismatch);
    let mut f = Fixture::new();
    f.req.slots = 0;
    f.p.slots.clear();
    assert_eq!(f.rejected(), PlacementReject::SlotMismatch);
    let mut f = Fixture::new();
    f.p.slots.swap(0, 1);
    assert_eq!(f.rejected(), PlacementReject::SlotMismatch);
}
