//! The `local-dev` placement subset's own rules (SEAM-11 §3.12, §3.14, §3.20): the one-node HA claim, the policy text
//! form and the reject-to-check map. The kernel guard's checks are tested in `nv-stx-kernel`, CP-013's proposals in
//! `nv-stx-cp-013-placement`, and the two together in `nv-stx-storage`.
#![allow(clippy::unwrap_used)] // an integration-test file; SEAM-01 §3.11 allows these in tests

use nv_stx_topology::placement::{
    HaClaim, NodeLifecycle, NodeView, OpaquePoolRef, POOL_HIGH_WATER_PCT, PlacementReject,
    PolicyLabel, PoolCapacityView, PoolState, ProtectionPolicyId, TopologySnapshot,
    cluster_reserve_kept, ha_claim,
};
use nv_stx_types::generation::{ClusterEpoch, NodePlacementEpoch, TopologyGeneration};
use nv_stx_types::id::NodeId;

fn node(b: u8, lifecycle: NodeLifecycle) -> NodeView {
    NodeView {
        node: NodeId::from_bytes([b; 16]).unwrap(),
        lifecycle,
        instance_ready: true,
        placement_epoch: NodePlacementEpoch::FIRST,
        server: None,
    }
}

fn snapshot(nodes: Vec<NodeView>) -> TopologySnapshot {
    let pools = nodes
        .iter()
        .map(|n| PoolCapacityView {
            pool: OpaquePoolRef::new(*n.node.as_bytes()),
            node: n.node,
            state: PoolState::Active,
            usable_bytes: 1 << 40,
            free_bytes: 1 << 40,
        })
        .collect();
    TopologySnapshot {
        generation: TopologyGeneration::FIRST,
        cluster_epoch: ClusterEpoch::FIRST,
        nodes,
        pools,
    }
}

#[test]
fn ha_claim_of_the_one_node_shape_is_none() {
    let one = snapshot(vec![node(1, NodeLifecycle::Member)]);
    assert_eq!(ha_claim(&one), HaClaim::None);
    assert_eq!(ha_claim(&one).as_str(), "none");
}

#[test]
fn ha_claim_never_exceeds_none_without_an_evaluated_shape() {
    // three members are the ThreeNode shape, whose claim needs a feasibility and a quorum verdict this subset never
    // computes; extra processes or pools on one card never raise the claim either (INV-TOP-33)
    let three = snapshot(vec![
        node(1, NodeLifecycle::Member),
        node(2, NodeLifecycle::Member),
        node(3, NodeLifecycle::Member),
    ]);
    assert_eq!(ha_claim(&three), HaClaim::None);
    let mut one_with_two_pools = snapshot(vec![node(1, NodeLifecycle::Member)]);
    let mut second = one_with_two_pools.pools[0];
    second.pool = OpaquePoolRef::new([9; 16]);
    one_with_two_pools.pools.push(second);
    assert_eq!(ha_claim(&one_with_two_pools), HaClaim::None);
    assert_eq!(ha_claim(&snapshot(Vec::new())), HaClaim::None);
}

#[test]
fn only_the_carried_catalogue_texts_parse() {
    assert_eq!(
        ProtectionPolicyId::parse("local-dev"),
        Some(ProtectionPolicyId::LocalDev)
    );
    assert_eq!(ProtectionPolicyId::LocalDev.as_str(), "local-dev");
    assert_eq!(
        ProtectionPolicyId::LocalDev.label(),
        PolicyLabel::SingleDomainDevelopment
    );
    // S4.32 S1: the two server policies of catalogue v1 parse, round-trip and are labelled NodeOnly
    for (text, id) in [
        ("replica3-server1", ProtectionPolicyId::Replica3Server1),
        ("ec4p2-server2", ProtectionPolicyId::Ec4p2Server2),
        // S4.32 S1e: the catalogue v1 row ec4p2-server1
        ("ec4p2-server1", ProtectionPolicyId::Ec4p2Server1),
    ] {
        assert_eq!(ProtectionPolicyId::parse(text), Some(id));
        assert_eq!(id.as_str(), text);
        assert_eq!(id.label(), PolicyLabel::NodeOnly);
    }
    for other in [
        "Local-Dev",
        " local-dev",
        "local_dev",
        "Replica3-Server1",
        "replica3-server1 ",
        "replica3_server1",
        "replica3-rack1",
        "ec4p2-rack1",
        "ec4p2-rack2",
        "EC4P2-SERVER2",
        "EC4P2-SERVER1",
        "ec4p2-server1 ",
        "ec4p2_server1",
        "",
    ] {
        assert_eq!(ProtectionPolicyId::parse(other), None, "{other:?}");
    }
}

#[test]
fn every_reject_names_its_kernel_check() {
    use PlacementReject as R;
    let cases = [
        (R::StaleClusterEpoch, 1),
        (R::StaleTopologyGeneration, 1),
        (R::StalePlacementGeneration, 1),
        (R::StaleNodeEpoch, 1),
        (R::UnknownNode, 2),
        (R::NodeNotMember, 2),
        (R::InstanceNotReady, 2),
        (R::UnknownPool, 2),
        (R::PoolNotActive, 2),
        (R::PolicyMismatch, 3),
        (R::SlotMismatch, 3),
        (R::NotOneNode, 3),
        (R::OverHighWater, 5),
        (R::ReserveExhausted, 5),
        (R::NamespaceMismatch, 6),
        (R::PoolNotGranted, 6),
    ];
    for (r, check) in cases {
        assert_eq!(r.check(), check, "{r:?}");
        assert!(!r.as_str().is_empty());
    }
    // check 4 has no input under local-dev, so no reject maps to it
    assert!(cases.iter().all(|(r, _)| r.check() != 4));
}

const GIB: u64 = 1 << 30;

fn sized(state: PoolState, usable_gib: u64, free_gib: u64) -> PoolCapacityView {
    PoolCapacityView {
        pool: OpaquePoolRef::new([1; 16]),
        node: NodeId::from_bytes([1; 16]).unwrap(),
        state,
        usable_bytes: usable_gib * GIB,
        free_bytes: free_gib * GIB,
    }
}

/// WP-D3-05 slice 5 (S11:1160, OD-TOP-11): on one pool the cluster reserve is exactly the pool's high-water line, to
/// the byte; the same per-pool arithmetic the kernel's check 5 uses for an ordinary write.
#[test]
fn s45_5_on_one_pool_the_cluster_reserve_is_its_high_water_line() {
    for free in [19 * GIB, 20 * GIB, 20 * GIB + 1, 21 * GIB, 50 * GIB] {
        let p = PoolCapacityView {
            free_bytes: free,
            ..sized(PoolState::Active, 100, 0)
        };
        for need in [0, 1, GIB, GIB + 1] {
            let used = p.usable_bytes - free;
            let below = (u128::from(used) + u128::from(need)) * 100
                <= u128::from(p.usable_bytes) * u128::from(POOL_HIGH_WATER_PCT);
            assert_eq!(
                cluster_reserve_kept([p], need),
                Some(below),
                "free {free} need {need}"
            );
        }
    }
}

/// WP-D3-05 slice 5 (S11:1160): a pool that filled its reserve spends the shared reserve for every pool. A 98 % pool
/// next to a 70 % one refuses a new protected write that each pool's own high-water line would let onto the second.
#[test]
fn s45_5_a_pool_inside_its_reserve_spends_the_shared_reserve() {
    let full = sized(PoolState::Active, 100, 2);
    assert_eq!(
        cluster_reserve_kept([full, sized(PoolState::Active, 100, 30)], GIB),
        Some(false)
    );
    assert_eq!(
        cluster_reserve_kept([full, sized(PoolState::Active, 100, 50)], GIB),
        Some(true)
    );
    // inactive, unknown (usable 0) or inconsistent (free above usable) pools are never room, and add no reserve
    for other in [
        sized(PoolState::Draining, 100, 100),
        sized(PoolState::Active, 0, 0),
        sized(PoolState::Active, 100, 101),
    ] {
        assert_eq!(
            cluster_reserve_kept([full, other], GIB),
            Some(false),
            "{other:?}"
        );
        assert_eq!(cluster_reserve_kept([other], GIB), None, "{other:?}");
    }
    assert_eq!(cluster_reserve_kept([], GIB), None);
    // a need past the free bytes never wraps
    assert_eq!(
        cluster_reserve_kept([sized(PoolState::Active, 100, 2)], u64::MAX),
        Some(false)
    );
}
