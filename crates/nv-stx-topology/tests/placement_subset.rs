//! The `local-dev` placement subset's own rules (SEAM-11 §3.12, §3.14, §3.20): the one-node HA claim, the policy text
//! form and the reject-to-check map. The kernel guard's checks are tested in `nv-stx-kernel`, CP-013's proposals in
//! `nv-stx-cp-013-placement`, and the two together in `nv-stx-storage`.
#![allow(clippy::unwrap_used)] // an integration-test file; SEAM-01 §3.11 allows these in tests

use nv_stx_topology::placement::{
    HaClaim, NodeLifecycle, NodeView, OpaquePoolRef, PlacementReject, PolicyLabel,
    PoolCapacityView, PoolState, ProtectionPolicyId, TopologySnapshot, ha_claim,
};
use nv_stx_types::generation::{ClusterEpoch, NodePlacementEpoch, TopologyGeneration};
use nv_stx_types::id::NodeId;

fn node(b: u8, lifecycle: NodeLifecycle) -> NodeView {
    NodeView {
        node: NodeId::from_bytes([b; 16]).unwrap(),
        lifecycle,
        instance_ready: true,
        placement_epoch: NodePlacementEpoch::FIRST,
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
fn local_dev_is_the_only_policy_text_this_subset_accepts() {
    assert_eq!(
        ProtectionPolicyId::parse("local-dev"),
        Some(ProtectionPolicyId::LocalDev)
    );
    assert_eq!(ProtectionPolicyId::LocalDev.as_str(), "local-dev");
    assert_eq!(
        ProtectionPolicyId::LocalDev.label(),
        PolicyLabel::SingleDomainDevelopment
    );
    for other in [
        "Local-Dev",
        " local-dev",
        "local_dev",
        "replica3-server1",
        "ec4p2-rack1",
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
