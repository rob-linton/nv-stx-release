//! CP-013's `local-dev` proposals (SEAM-11 §3.20). The kernel's acceptance of them is tested in nv-stx-storage, the
//! one package that links both (a provider never links the kernel, SEAM-01 §3.3).

use nv_stx_topology::placement::{
    AllocationRequest, NamespaceGrantView, NodeLifecycle, NodeView, OpaqueNamespaceRef,
    OpaquePoolRef, PlacementError, PlacementPolicy, PoolCapacityView, PoolState, ProposalRationale,
    ProtectionPolicyId, ProtectionPolicyRef, RelocationRequest, ScopedInventory, SlotTarget,
    TopologySnapshot, WriteClass,
};
use nv_stx_types::generation::{
    ClusterEpoch, NodePlacementEpoch, PlacementGeneration, TopologyGeneration,
};
use nv_stx_types::id::NodeId;

use super::{HomeBasis, LocalDevPlacement, pick_home};

const GIB: u64 = 1 << 30;
const NS: OpaqueNamespaceRef = OpaqueNamespaceRef::new([0x0a; 16]);
const POOL: OpaquePoolRef = OpaquePoolRef::new([0x0b; 16]);

fn node_id(b: u8) -> NodeId {
    NodeId::from_bytes([b; 16]).unwrap()
}

fn node(b: u8) -> NodeView {
    NodeView {
        node: node_id(b),
        lifecycle: NodeLifecycle::Member,
        instance_ready: true,
        placement_epoch: NodePlacementEpoch::new(3).unwrap(),
        server: None,
    }
}

/// One member node (byte 1) with one active 100 GiB pool, 50 GiB free.
fn one_node() -> TopologySnapshot {
    TopologySnapshot {
        generation: TopologyGeneration::new(7).unwrap(),
        cluster_epoch: ClusterEpoch::new(5).unwrap(),
        nodes: vec![node(1)],
        pools: vec![PoolCapacityView {
            pool: POOL,
            node: node_id(1),
            state: PoolState::Active,
            usable_bytes: 100 * GIB,
            free_bytes: 50 * GIB,
        }],
    }
}

fn grants() -> NamespaceGrantView {
    NamespaceGrantView {
        namespace: NS,
        pools: vec![POOL],
    }
}

fn request(slots: u8, slot_bytes: u64) -> AllocationRequest {
    AllocationRequest {
        namespace: NS,
        placement_generation: PlacementGeneration::FIRST,
        policy: ProtectionPolicyRef {
            id: ProtectionPolicyId::LocalDev,
            revision: 1,
        },
        slot_bytes,
        slots,
        class: WriteClass::Segment,
    }
}

fn propose(
    req: &AllocationRequest,
    s: &TopologySnapshot,
    g: &NamespaceGrantView,
) -> Result<nv_stx_topology::placement::AllocationProposal, PlacementError> {
    let inv = ScopedInventory {
        snapshot: s,
        pools: &s.pools,
        namespace_grants: g,
        cluster_epoch: s.cluster_epoch,
    };
    LocalDevPlacement.propose_allocation(req, &inv)
}

#[test]
fn proposes_every_slot_on_the_one_local_pool() {
    let s = one_node();
    let p = propose(&request(3, GIB), &s, &grants()).unwrap();
    assert_eq!(p.slots.len(), 3);
    for (i, slot) in p.slots.iter().enumerate() {
        assert_eq!(usize::from(slot.index), i);
        assert_eq!(slot.node, node_id(1));
        assert_eq!(slot.pool, POOL);
        assert_eq!(slot.node_epoch, NodePlacementEpoch::new(3).unwrap());
    }
    assert_eq!(p.topology_generation, TopologyGeneration::new(7).unwrap());
    assert_eq!(p.cluster_epoch, ClusterEpoch::new(5).unwrap());
    assert_eq!(p.rationale, ProposalRationale::SingleNodeLocalDev);
}

#[test]
fn refuses_a_request_that_would_pass_high_water() {
    // 50 GiB used of 100: high-water (80%) leaves 30 GiB; exactly 30 fits, one byte more does not
    let s = one_node();
    assert!(propose(&request(1, 30 * GIB), &s, &grants()).is_ok());
    assert_eq!(
        propose(&request(1, 30 * GIB + 1), &s, &grants()),
        Err(PlacementError::OverHighWater)
    );
    // slots multiply: 3 x 10 GiB fits, 3 x (10 GiB + 1) does not
    assert!(propose(&request(3, 10 * GIB), &s, &grants()).is_ok());
    assert_eq!(
        propose(&request(3, 10 * GIB + 1), &s, &grants()),
        Err(PlacementError::OverHighWater)
    );
}

/// S4.5 slice 3: repair and migration are proposed inside the repair reserve, up to usable, and never past it; every
/// other class still stops at high-water. An unknown or inconsistent size is still no proposal.
#[test]
fn s45_a_reserve_class_is_proposed_up_to_usable_and_an_ordinary_one_stops_at_high_water() {
    // 50 GiB used of 100: high-water leaves 30 GiB, usable 50 GiB
    let s = one_node();
    let class = |c: WriteClass, bytes: u64| AllocationRequest {
        class: c,
        ..request(1, bytes)
    };
    for c in [
        WriteClass::Segment,
        WriteClass::ActiveIngest,
        WriteClass::Manifest,
    ] {
        assert!(propose(&class(c, 30 * GIB), &s, &grants()).is_ok(), "{c:?}");
        assert_eq!(
            propose(&class(c, 30 * GIB + 1), &s, &grants()),
            Err(PlacementError::OverHighWater),
            "{c:?}"
        );
    }
    for c in [WriteClass::Repair, WriteClass::Migration] {
        assert!(
            propose(&class(c, 30 * GIB + 1), &s, &grants()).is_ok(),
            "{c:?}"
        );
        assert!(propose(&class(c, 50 * GIB), &s, &grants()).is_ok(), "{c:?}");
        assert_eq!(
            propose(&class(c, 50 * GIB + 1), &s, &grants()),
            Err(PlacementError::OverHighWater),
            "{c:?} past usable"
        );
        let mut unknown = one_node();
        unknown.pools[0].usable_bytes = 0;
        unknown.pools[0].free_bytes = 0;
        assert_eq!(
            propose(&class(c, 1), &unknown, &grants()),
            Err(PlacementError::OverHighWater),
            "{c:?} unknown size"
        );
        let mut inconsistent = one_node();
        inconsistent.pools[0].free_bytes = 101 * GIB;
        assert_eq!(
            propose(&class(c, 1), &inconsistent, &grants()),
            Err(PlacementError::OverHighWater),
            "{c:?} inconsistent size"
        );
    }
}

#[test]
fn refuses_a_pool_of_unknown_or_inconsistent_size() {
    let mut s = one_node();
    s.pools[0].usable_bytes = 0;
    s.pools[0].free_bytes = 0;
    assert_eq!(
        propose(&request(1, 1), &s, &grants()),
        Err(PlacementError::OverHighWater)
    );
    s.pools[0].usable_bytes = GIB;
    s.pools[0].free_bytes = 2 * GIB;
    assert_eq!(
        propose(&request(1, 1), &s, &grants()),
        Err(PlacementError::OverHighWater)
    );
}

#[test]
fn refuses_a_pool_that_is_not_active() {
    for state in [
        PoolState::Draining,
        PoolState::Failed,
        PoolState::ReadOnly,
        PoolState::Degraded,
        PoolState::Retired,
        PoolState::Discovered,
        PoolState::Approved,
    ] {
        let mut s = one_node();
        s.pools[0].state = state;
        assert_eq!(
            propose(&request(1, GIB), &s, &grants()),
            Err(PlacementError::NoEligiblePool),
            "{state:?}"
        );
    }
}

#[test]
fn refuses_a_pool_the_namespace_holds_no_grant_on() {
    let s = one_node();
    let other = NamespaceGrantView {
        namespace: NS,
        pools: vec![OpaquePoolRef::new([0x0c; 16])],
    };
    assert_eq!(
        propose(&request(1, GIB), &s, &other),
        Err(PlacementError::NoEligiblePool)
    );
    // grants handed over for another namespace are never used for this one
    let foreign = NamespaceGrantView {
        namespace: OpaqueNamespaceRef::new([0x0d; 16]),
        pools: vec![POOL],
    };
    assert_eq!(
        propose(&request(1, GIB), &s, &foreign),
        Err(PlacementError::GrantMismatch)
    );
}

#[test]
fn refuses_two_eligible_nodes_and_none() {
    let mut two = one_node();
    two.nodes.push(node(2));
    let mut second = two.pools[0];
    second.node = node_id(2);
    second.pool = OpaquePoolRef::new([0x0e; 16]);
    two.pools.push(second);
    let mut g = grants();
    g.pools.push(second.pool);
    assert_eq!(
        propose(&request(1, GIB), &two, &g),
        Err(PlacementError::NotOneEligibleNode)
    );
    for (lifecycle, ready) in [
        (NodeLifecycle::Member, false),
        (NodeLifecycle::Fenced, true),
        (NodeLifecycle::Development, true),
        (NodeLifecycle::Draining, true),
    ] {
        let mut s = one_node();
        s.nodes[0].lifecycle = lifecycle;
        s.nodes[0].instance_ready = ready;
        assert_eq!(
            propose(&request(1, GIB), &s, &grants()),
            Err(PlacementError::NotOneEligibleNode),
            "{lifecycle:?} ready={ready}"
        );
    }
}

// S4.32 S1: `replica3-server1` and `ec4p2-server2` now parse; this local-dev planner refuses them, never placing their
// slots on its one node
#[test]
fn refuses_the_server_policies() {
    let s = one_node();
    for id in [
        ProtectionPolicyId::Replica3Server1,
        ProtectionPolicyId::Ec4p2Server2,
    ] {
        let mut req = request(3, GIB);
        req.policy = ProtectionPolicyRef { id, revision: 1 };
        assert_eq!(
            propose(&req, &s, &grants()),
            Err(PlacementError::UnsupportedPolicy),
            "{id:?}"
        );
    }
}

#[test]
fn refuses_empty_or_overflowing_requests_and_relocation() {
    let s = one_node();
    assert_eq!(
        propose(&request(0, GIB), &s, &grants()),
        Err(PlacementError::InvalidRequest)
    );
    assert_eq!(
        propose(&request(2, u64::MAX), &s, &grants()),
        Err(PlacementError::InvalidRequest)
    );
    let g = grants();
    let inv = ScopedInventory {
        snapshot: &s,
        pools: &s.pools,
        namespace_grants: &g,
        cluster_epoch: s.cluster_epoch,
    };
    // WP-D3-05 slice 5: a relocation must name the slots it moves, one per requested slot
    let reloc = RelocationRequest {
        base: request(1, GIB),
        current: Vec::new(),
    };
    assert_eq!(
        LocalDevPlacement.propose_relocation(&reloc, &inv),
        Err(PlacementError::InvalidRequest)
    );
    // the one pool holds the moved slot: nowhere else to go
    let reloc = relocation(1, GIB, WriteClass::Migration, POOL);
    assert_eq!(
        LocalDevPlacement.propose_relocation(&reloc, &inv),
        Err(PlacementError::NoEligiblePool)
    );
}

/// A relocation of `slots` slots of `slot_bytes` of `class`, all now on `from`.
fn relocation(
    slots: u8,
    slot_bytes: u64,
    class: WriteClass,
    from: OpaquePoolRef,
) -> RelocationRequest {
    let mut base = request(slots, slot_bytes);
    base.class = class;
    let n = node(1);
    RelocationRequest {
        base,
        current: (0..slots)
            .map(|index| SlotTarget {
                index,
                node: n.node,
                pool: from,
                node_epoch: n.placement_epoch,
            })
            .collect(),
    }
}

/// WP-D3-05 slice 5: the destination of a relocation off pool 1 (past high-water) is the granted pool with the most
/// room left, never the pool the slots are on, never an ungranted, inactive or full one; every slot goes there.
#[test]
fn s45_5_a_relocation_goes_to_the_granted_pool_with_most_room() {
    let mut s = one_node();
    let draining = PoolCapacityView {
        state: PoolState::Draining,
        ..sized(5, 100, 99)
    };
    s.pools = vec![
        sized(1, 100, 5),   // the source, 95 % used
        sized(2, 100, 40),  // granted, 60 % used
        sized(3, 200, 120), // granted, 40 % used: the most room
        sized(4, 100, 99),  // not granted
        draining,           // granted, not active
    ];
    let g = NamespaceGrantView {
        namespace: NS,
        pools: [1, 2, 3, 5].map(|b| OpaquePoolRef::new([b; 16])).to_vec(),
    };
    let inv = ScopedInventory {
        snapshot: &s,
        pools: &s.pools,
        namespace_grants: &g,
        cluster_epoch: s.cluster_epoch,
    };
    let from = OpaquePoolRef::new([1; 16]);
    for class in [WriteClass::Migration, WriteClass::Segment] {
        let p = LocalDevPlacement
            .propose_relocation(&relocation(2, GIB, class, from), &inv)
            .unwrap();
        assert_eq!(p.slots.len(), 2);
        assert!(
            p.slots
                .iter()
                .enumerate()
                .all(|(i, t)| t.pool == OpaquePoolRef::new([3; 16]) && usize::from(t.index) == i),
            "{class:?}: {p:?}"
        );
        assert_eq!(p.topology_generation, s.generation);
    }
    // only the source and pool 2 granted: pool 2
    let g2 = NamespaceGrantView {
        namespace: NS,
        pools: vec![from, OpaquePoolRef::new([2; 16])],
    };
    let inv2 = ScopedInventory {
        namespace_grants: &g2,
        ..inv
    };
    let p = LocalDevPlacement
        .propose_relocation(&relocation(1, GIB, WriteClass::Migration, from), &inv2)
        .unwrap();
    assert_eq!(p.slots[0].pool, OpaquePoolRef::new([2; 16]));
    // pool 2 too full for 30 GiB under high-water, but a migration may use its reserve: refused for a segment only
    assert_eq!(
        LocalDevPlacement
            .propose_relocation(&relocation(1, 30 * GIB, WriteClass::Segment, from), &inv2),
        Err(PlacementError::OverHighWater)
    );
    assert!(
        LocalDevPlacement
            .propose_relocation(&relocation(1, 30 * GIB, WriteClass::Migration, from), &inv2)
            .is_ok()
    );
    // another namespace's grants: no proposal
    let other = NamespaceGrantView {
        namespace: OpaqueNamespaceRef::new([0x0c; 16]),
        ..g2.clone()
    };
    let inv3 = ScopedInventory {
        namespace_grants: &other,
        ..inv
    };
    assert_eq!(
        LocalDevPlacement
            .propose_relocation(&relocation(1, GIB, WriteClass::Migration, from), &inv3),
        Err(PlacementError::GrantMismatch)
    );
}

/// A pool of `usable` GiB with `free` GiB free on node 1.
fn sized(b: u8, usable: u64, free: u64) -> PoolCapacityView {
    PoolCapacityView {
        pool: OpaquePoolRef::new([b; 16]),
        node: node_id(1),
        state: PoolState::Active,
        usable_bytes: usable * GIB,
        free_bytes: free * GIB,
    }
}

/// The home index of `pools` (each `None` = unknown) at every cursor `0..4n`, with its basis.
fn homes(pools: &[Option<PoolCapacityView>]) -> Vec<(usize, HomeBasis)> {
    (0..4 * pools.len())
        .map(|c| {
            let p = pick_home(pools.len(), |i| pools.get(i).copied().flatten(), GIB, c);
            (p.index, p.basis)
        })
        .collect()
}

#[test]
fn equal_pools_rotate_exactly_as_the_plain_rotation() {
    let pools = [
        Some(sized(1, 100, 60)),
        Some(sized(2, 100, 60)),
        Some(sized(3, 100, 60)),
    ];
    for (c, (index, basis)) in homes(&pools).into_iter().enumerate() {
        assert_eq!((index, basis), (c % 3, HomeBasis::Headroom));
    }
}

#[test]
fn unequal_mounts_send_every_home_to_the_pool_with_most_headroom() {
    // 100 GiB with 90 free (headroom 69 GiB after the 1 GiB write) beside 1 TiB with 900 free (about 694 GiB)
    let pools = [Some(sized(1, 100, 90)), Some(sized(2, 1024, 900))];
    assert!(homes(&pools).iter().all(|&h| h == (1, HomeBasis::Headroom)));
    // within the 10% band both share the rotation again: 71 vs 69 GiB headroom
    let pools = [Some(sized(1, 100, 90)), Some(sized(2, 100, 92))];
    let got: Vec<usize> = homes(&pools).into_iter().map(|(i, _)| i).collect();
    assert_eq!(got, [0, 1, 0, 1, 0, 1, 0, 1]);
}

#[test]
fn unknown_inactive_or_full_pools_are_never_room() {
    // the emptiest pool is unknown, draining or past high-water: the known one with room takes every home
    let mut draining = sized(1, 1024, 1000);
    draining.state = PoolState::Draining;
    let full = sized(1, 100, 20); // 80 GiB used: one more GiB passes high-water
    for other in [None, Some(draining), Some(full)] {
        let pools = [other, Some(sized(2, 100, 50))];
        assert!(
            homes(&pools).iter().all(|&h| h == (1, HomeBasis::Headroom)),
            "{other:?}"
        );
    }
}

#[test]
fn no_known_room_falls_back_to_the_plain_rotation() {
    let full = sized(1, 100, 20);
    for pools in [[None, None], [Some(full), None], [Some(full), Some(full)]] {
        for (c, h) in homes(&pools).into_iter().enumerate() {
            assert_eq!(h, (c % 2, HomeBasis::RoundRobin), "{pools:?}");
        }
    }
    assert_eq!(pick_home(0, |_| None, GIB, 7).index, 0);
}
