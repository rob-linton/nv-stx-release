//! S4.32 S5: the W1 placement (`resolve`), its two ack-mode facts (`one_sync_holders`, `below_policy`) and the W6
//! re-check under each layout's own caps.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use nv_stx_topology::layout::{Case, DefaultLayout, PutView, Refusal};
use nv_stx_topology::placement::{
    NodeLifecycle, NodeView, OpaquePoolRef, PoolCapacityView, PoolState, ProtectionPolicyId,
    TopologySnapshot,
};
use nv_stx_types::generation::{ClusterEpoch, NodePlacementEpoch, TopologyGeneration};
use nv_stx_types::id::{CommitId, NodeId, ServerId};

use super::{REFUSE_RETRY_AFTER_S, ResolvedPlacement, W6Refusal, resolve, rotation};

fn node_id(b: u8) -> NodeId {
    NodeId::from_bytes([b; 16]).unwrap()
}

fn server(b: u8) -> ServerId {
    ServerId::from_bytes([0x50, b, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]).unwrap()
}

fn pool_of(b: u8, p: u8) -> [u8; 16] {
    let mut id = [b; 16];
    id[15] = p;
    id
}

/// Nodes `1..=n`, node `b` on server `srv(b)` (`None`: unbound) with `pools` active pools each.
fn snapshot(n: u8, pools: u8, srv: impl Fn(u8) -> Option<u8>) -> TopologySnapshot {
    let nodes = (1..=n)
        .map(|b| NodeView {
            node: node_id(b),
            lifecycle: NodeLifecycle::Member,
            instance_ready: true,
            placement_epoch: NodePlacementEpoch::FIRST,
            server: srv(b).map(server),
        })
        .collect();
    let pools = (1..=n)
        .flat_map(|b| {
            (0..pools).map(move |p| PoolCapacityView {
                pool: OpaquePoolRef::new(pool_of(b, p)),
                node: node_id(b),
                state: PoolState::Active,
                usable_bytes: 1 << 40,
                free_bytes: 1 << 40,
            })
        })
        .collect();
    TopologySnapshot {
        generation: TopologyGeneration::new(9).unwrap(),
        cluster_epoch: ClusterEpoch::FIRST,
        nodes,
        pools,
    }
}

fn commit() -> CommitId {
    CommitId::from_bytes([0xC0; 16]).unwrap()
}

/// `resolve` of node 1 with every other node of `snap` eligible, under target `t`.
fn at(snap: &TopologySnapshot, t: ProtectionPolicyId) -> Result<ResolvedPlacement, Refusal> {
    let eligible: Vec<NodeId> = snap.nodes.iter().map(|n| n.node).skip(1).collect();
    let voters: Vec<NodeId> = snap.nodes.iter().map(|n| n.node).take(3).collect();
    let put = PutView {
        snapshot: snap,
        eligible: &eligible,
        coordinator: node_id(1),
        rotation: rotation(commit()),
        voters: &voters,
    };
    resolve(DefaultLayout::default(), t, &put).map_err(|r| r.refusal)
}

/// The held (node, pool) of each slot: a C3 slot's copy on its node's pool 0, a D2 slot's on its named pool.
fn held(p: &ResolvedPlacement) -> Vec<(NodeId, [u8; 16])> {
    p.slots()
        .iter()
        .map(|s| {
            (
                s.node,
                s.pool.unwrap_or_else(|| pool_of(s.node.as_bytes()[0], 0)),
            )
        })
        .collect()
}

/// Slice G's call: the distinct holder nodes. C3 ⇒ 3, D2 ⇒ 2, local-dev ⇒ 1, U ⇒ 1, R refused before it.
#[test]
fn s432_s5_one_sync_holders_per_case() {
    let c3 = at(&snapshot(3, 1, Some), ProtectionPolicyId::Replica3Server1).unwrap();
    assert_eq!(c3.case(), Case::C3);
    assert_eq!(c3.one_sync_holders(), 3);
    // the three placements are on three node ids (the S5 row's first test, at the plan)
    let nodes: std::collections::BTreeSet<NodeId> = c3.slots().iter().map(|s| s.node).collect();
    assert_eq!(nodes.len(), 3);
    assert_eq!(c3.slots()[0].node, node_id(1), "slot 0 is the writer's own");

    let d2 = at(&snapshot(2, 1, Some), ProtectionPolicyId::Replica3Server1).unwrap();
    assert_eq!(d2.case(), Case::D2);
    assert_eq!(d2.one_sync_holders(), 2);
    // D2 with 2 pools each: 3 copies on 3 pools of 2 nodes, still 2 holders
    let d2p = at(&snapshot(2, 2, Some), ProtectionPolicyId::Replica3Server1).unwrap();
    assert_eq!((d2p.case(), d2p.slots().len()), (Case::D2, 3));
    assert_eq!(d2p.one_sync_holders(), 2);

    let one = at(&snapshot(1, 1, Some), ProtectionPolicyId::LocalDev).unwrap();
    assert_eq!(one.case(), Case::LocalDev);
    assert_eq!(one.one_sync_holders(), 1);
    assert!(
        !one.bound_copies(),
        "1-member PRESERVE: local-dev keeps main's path"
    );

    let u = at(
        &snapshot(3, 1, |_| None),
        ProtectionPolicyId::Replica3Server1,
    )
    .unwrap();
    assert_eq!(u.case(), Case::U);
    assert_eq!(u.one_sync_holders(), 1);
    assert!(!u.bound_copies(), "Q1 (a): U keeps main's path");

    // R: a lone bound server among members is refused before any holder count exists
    let lone = snapshot(3, 1, |b| (b == 1).then_some(1));
    let eligible: Vec<NodeId> = Vec::new();
    let put = PutView {
        snapshot: &lone,
        eligible: &eligible,
        coordinator: node_id(1),
        rotation: 0,
        voters: &[],
    };
    let r = resolve(
        DefaultLayout::default(),
        ProtectionPolicyId::Replica3Server1,
        &put,
    )
    .unwrap_err();
    assert!(
        matches!(
            r.refusal,
            Refusal::R {
                eligible_servers: 1
            }
        ),
        "{r:?}"
    );
    assert_eq!(r.retry_after_ms(), REFUSE_RETRY_AFTER_S * 1000);
    assert_eq!(r.retry_after_ms(), 5_000, "Retry-After: 5");
}

/// Slice G's second call: C3 is at policy, D2 below it (UNDER_PROTECTED), from the evaluator's own coverage.
#[test]
fn s432_s5_below_policy_c3_false_d2_true() {
    let c3 = at(&snapshot(3, 1, Some), ProtectionPolicyId::Replica3Server1).unwrap();
    assert!(!c3.below_policy());
    assert_eq!(c3.coverage().tolerated_servers, 2);
    let d2 = at(&snapshot(2, 1, Some), ProtectionPolicyId::Replica3Server1).unwrap();
    assert!(d2.below_policy(), "2 servers ⇒ D2, UNDER_PROTECTED");
    assert_eq!(d2.coverage().distinct_servers, 2);
    assert_eq!(d2.coverage().tolerated_servers, 1);
    assert!(c3.bound_copies() && d2.bound_copies());
}

/// W6 under D2's OWN caps (nv-stx3 #3895 LOW-4): ALLOW 2 copies on one server on distinct pools; DENY 3 on one server,
/// DENY one pool twice, DENY a holder fenced since W4. C3 keeps max 1 per server.
#[test]
fn s432_s5_w6_recheck_uses_the_layouts_own_caps() {
    let snap = snapshot(2, 2, Some);
    let d2 = at(&snap, ProtectionPolicyId::Replica3Server1).unwrap();
    assert_eq!(d2.slots().len(), 3);
    let ok = held(&d2);
    // ALLOW: the placed D2 (2 on one server, distinct pools) passes W6; a max-1 check would refuse it
    assert!(d2.recheck(&snap, &ok).unwrap().below_policy);
    // DENY: one pool twice (the two copies D2 put on one node, given one pool)
    let mut same_pool = ok.clone();
    let (i, j) = (0..3)
        .flat_map(|i| (i + 1..3).map(move |j| (i, j)))
        .find(|&(i, j)| same_pool[i].0 == same_pool[j].0)
        .expect("D2 with 3 copies on 2 nodes puts two on one node");
    same_pool[j].1 = same_pool[i].1;
    assert_eq!(d2.recheck(&snap, &same_pool), Err(W6Refusal::SamePool));
    // DENY: a holder fenced after W4
    let mut fenced = snap.clone();
    fenced.nodes[1].lifecycle = NodeLifecycle::Fenced;
    assert_eq!(d2.recheck(&fenced, &ok), Err(W6Refusal::NotMember));
    // DENY: 3 copies on one server (both nodes rebound to one server at W6)
    let mut one_server = snap.clone();
    for n in &mut one_server.nodes {
        n.server = Some(server(1));
    }
    assert_eq!(d2.recheck(&one_server, &ok), Err(W6Refusal::PerServerCap));

    // C3: max 1 per server; two of its nodes on one server at W6 is refused
    let snap3 = snapshot(3, 1, Some);
    let c3 = at(&snap3, ProtectionPolicyId::Replica3Server1).unwrap();
    let ok3 = held(&c3);
    assert!(!c3.recheck(&snap3, &ok3).unwrap().below_policy);
    let mut shared = snap3.clone();
    shared.nodes[2].server = shared.nodes[1].server;
    assert_eq!(c3.recheck(&shared, &ok3), Err(W6Refusal::PerServerCap));
    // DENY: a missing copy is not the layout
    assert_eq!(c3.recheck(&snap3, &ok3[..2]), Err(W6Refusal::NotTheLayout));
}

/// The lone-bound-server refusal of [`s432_s5_one_sync_holders_per_case`] (case R).
fn refused() -> super::RefusedPlacement {
    let lone = snapshot(3, 1, |b| (b == 1).then_some(1));
    let put = PutView {
        snapshot: &lone,
        eligible: &[],
        coordinator: node_id(1),
        rotation: 0,
        voters: &[],
    };
    resolve(
        DefaultLayout::default(),
        ProtectionPolicyId::Replica3Server1,
        &put,
    )
    .unwrap_err()
}

/// S4.32 S5m: `nvstx_io_put_layout_total{case}` counts each W1 outcome once under its case: C3, D2, U, local-dev
/// from real placements, R from the pin's refusal. DENY: a case no PUT took (E6, E3: the EC gate is closed) stays 0.
#[test]
fn s432_s5m_layout_counts_each_case_once_per_put() {
    use crate::exec::protection_metrics::LayoutCounts;
    let counts = LayoutCounts::new();
    let c3 = at(&snapshot(3, 1, Some), ProtectionPolicyId::Replica3Server1).unwrap();
    let d2 = at(&snapshot(2, 1, Some), ProtectionPolicyId::Replica3Server1).unwrap();
    let u = at(
        &snapshot(3, 1, |_| None),
        ProtectionPolicyId::Replica3Server1,
    )
    .unwrap();
    let one = at(&snapshot(1, 1, Some), ProtectionPolicyId::LocalDev).unwrap();
    for p in [c3, d2, u, one] {
        counts.record(&Ok(p));
    }
    counts.record(&Err(refused()));
    for (case, want) in [
        ("E6", 0),
        ("E3", 0),
        ("C3", 1),
        ("D2", 1),
        ("U", 1),
        ("local-dev", 1),
        ("R", 1),
    ] {
        assert_eq!(counts.get(case), Some(want), "{case}");
    }
    // a second R PUT is a second count
    counts.record(&Err(refused()));
    assert_eq!(counts.get("R"), Some(2));
    assert_eq!(counts.get("X"), None, "no such case");
}

/// S4.32 S5m: the W1 pin's `report_level` (once per PUT) records into the process's layout counter, the one the STATUS
/// line reads. It ends on a served level, as the R test of `put_tests` expects to find it.
#[test]
fn s432_s5m_report_level_counts_into_the_process_counter() {
    use crate::exec::protection_metrics::PUT_LAYOUT_COUNTS;
    let _pin = super::W1_PIN_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let (r0, c0) = (
        PUT_LAYOUT_COUNTS.get("R").unwrap(),
        PUT_LAYOUT_COUNTS.get("C3").unwrap(),
    );
    super::report_level(&Err(refused()));
    super::report_level(&Ok(at(
        &snapshot(3, 1, Some),
        ProtectionPolicyId::Replica3Server1,
    )
    .unwrap()));
    assert_eq!(PUT_LAYOUT_COUNTS.get("R").unwrap(), r0 + 1);
    assert_eq!(PUT_LAYOUT_COUNTS.get("C3").unwrap(), c0 + 1);
}

/// The rotation is the commit's and deterministic (DESIGN §3.3).
#[test]
fn s432_s5_rotation_is_deterministic() {
    assert_eq!(rotation(commit()), rotation(commit()));
    assert_ne!(
        rotation(commit()),
        rotation(CommitId::from_bytes([0xC1; 16]).unwrap())
    );
}
