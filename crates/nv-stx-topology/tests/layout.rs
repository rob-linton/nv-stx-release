//! The S4.32 per-PUT layout evaluators (DESIGN §3.2-§3.6).
//! - Slice S1b: `degraded_layout` (cases C3, D2, R and U), the tolerated servers, `below_policy` and the metadata
//!   tolerance, with the breaker as an input (the caller's eligible set).
//! - Slice S1e: `select_layout` (E6, E3 and the exact fill order of §3.3, the CT-TOP-57 table as proposed), the key
//!   `protection.default_layout` and the EC gate, and `target_policy` (T from membership with `forget_after_ms`).
#![allow(clippy::unwrap_used)] // an integration-test file; SEAM-01 §3.11 allows these in tests

use std::collections::BTreeSet;

use nv_stx_topology::layout::{
    BodyClass, Case, Coverage, DEFAULT_FORGET_AFTER_MS, DefaultLayout, EcLayout, Layout,
    MemberFacts, PieceTarget, PutView, Refusal, Selected, degraded_layout,
    metadata_tolerated_servers, select_layout, target_policy,
};
use nv_stx_topology::placement::{
    NodeLifecycle, NodeView, OpaquePoolRef, PoolCapacityView, PoolState, ProtectionPolicyId,
    SlotTarget, TopologySnapshot,
};
use nv_stx_topology::protection::{
    DataVerdict, DomainLevel, LayoutRefusal, ProtectionPolicy, check, select_copies,
};
use nv_stx_types::generation::{ClusterEpoch, NodePlacementEpoch, TopologyGeneration};
use nv_stx_types::id::{NodeId, ServerId};

fn node_id(b: u8) -> NodeId {
    NodeId::from_bytes([b; 16]).unwrap()
}

fn server(b: u8) -> ServerId {
    ServerId::from_bytes([0x50, b, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]).unwrap()
}

/// Pool `p` of node `b`.
fn pool_of(b: u8, p: u8) -> OpaquePoolRef {
    let mut id = [b; 16];
    id[15] = p;
    OpaquePoolRef::new(id)
}

fn view(b: u8, srv: Option<u8>) -> NodeView {
    NodeView {
        node: node_id(b),
        lifecycle: NodeLifecycle::Member,
        instance_ready: true,
        placement_epoch: NodePlacementEpoch::FIRST,
        server: srv.map(server),
    }
}

/// A snapshot of `nodes`, node `nodes[i]` with `pools[i]` active pools.
fn snapshot_pools(nodes: Vec<NodeView>, pools: &[u8]) -> TopologySnapshot {
    let pools = nodes
        .iter()
        .zip(pools)
        .flat_map(|(n, &count)| {
            let b = n.node.as_bytes()[0];
            (0..count).map(move |p| PoolCapacityView {
                pool: pool_of(b, p),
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

/// Node `b` on server `b`, for `b` in 1..=`servers`, each with `pools` pools.
fn servers(servers: u8, pools: u8) -> TopologySnapshot {
    snapshot_pools(
        (1..=servers).map(|b| view(b, Some(b))).collect(),
        &vec![pools; usize::from(servers)],
    )
}

fn policy(id: ProtectionPolicyId) -> ProtectionPolicy {
    ProtectionPolicy::catalogue(id).unwrap()
}

fn replica3() -> ProtectionPolicy {
    policy(ProtectionPolicyId::Replica3Server1)
}

fn ec4p2() -> ProtectionPolicy {
    policy(ProtectionPolicyId::Ec4p2Server2)
}

fn others(servers: u8) -> Vec<NodeId> {
    (2..=servers).map(node_id).collect()
}

fn pooled(s: &Selected) -> &[PieceTarget] {
    let Layout::PooledCopies(l) = &s.layout else {
        unreachable!("not D2: {:?}", s.layout)
    };
    &l.targets
}

/// Asserts the D2 invariants: slot 0 on the coordinator, indexes in order, distinct pools, at most 2 per server, both
/// servers used.
fn assert_d2_shape(t: &[PieceTarget], coordinator: NodeId) {
    assert_eq!(t[0].node, coordinator);
    assert!(t.iter().zip(0u8..).all(|(x, i)| x.index == i));
    let pools: BTreeSet<[u8; 16]> = t.iter().map(|x| *x.pool.as_bytes()).collect();
    assert_eq!(pools.len(), t.len(), "distinct pools");
    let srv: BTreeSet<ServerId> = t.iter().map(|x| x.server).collect();
    assert_eq!(srv.len(), 2);
    for s in &srv {
        assert!(t.iter().filter(|x| x.server == *s).count() <= 2);
    }
}

// --- D2 --------------------------------------------------------------------------------------------------------------

/// S1b: S = 2 with p = 1/2/3 pools per server ⇒ D2: two copies (one per server) when the two servers hold 2 pools in
/// total, else three copies on three distinct pools with at most two on one server. Always below policy, tolerating
/// one server.
#[test]
fn s1b_two_servers_with_1_2_3_pools_are_d2() {
    for p in 1..=3u8 {
        let s = servers(2, p);
        for target in [replica3(), ec4p2()] {
            for rotation in 0..4 {
                let sel =
                    degraded_layout(&target, &s, &others(2), node_id(1), rotation, &[]).unwrap();
                assert_eq!(sel.case, Case::D2, "p={p}");
                let t = pooled(&sel);
                assert_eq!(t.len(), if p == 1 { 2 } else { 3 }, "p={p}");
                assert_d2_shape(t, node_id(1));
                assert_eq!(
                    sel.coverage,
                    Coverage {
                        below_policy: true,
                        distinct_servers: 2,
                        max_per_server: if p == 1 { 1 } else { 2 },
                        tolerated_servers: 1,
                        level: DomainLevel::Server,
                    },
                    "p={p}"
                );
                assert!(!sel.gate_forced_copies);
                // the D2 copies stay labelled as the replica3-server1 copies they are below
                let Layout::PooledCopies(l) = &sel.layout else {
                    unreachable!()
                };
                assert_eq!(l.policy.id, ProtectionPolicyId::Replica3Server1);
                assert_eq!(l.topology_generation, s.generation);
            }
        }
    }
}

/// D2 fill (§3.3): the coordinator's server takes two copies when it has two pools (its lowest two), else one and the
/// other server takes two.
#[test]
fn s1b_d2_fill_order() {
    let s = servers(2, 2);
    let t =
        pooled(&degraded_layout(&replica3(), &s, &others(2), node_id(1), 0, &[]).unwrap()).to_vec();
    let got: Vec<(NodeId, OpaquePoolRef)> = t.iter().map(|x| (x.node, x.pool)).collect();
    assert_eq!(
        got,
        vec![
            (node_id(1), pool_of(1, 0)),
            (node_id(1), pool_of(1, 1)),
            (node_id(2), pool_of(2, 0)),
        ]
    );
    // the coordinator has one pool: it takes copy 0 alone, server 2 takes 1 and 2
    let s = snapshot_pools(vec![view(1, Some(1)), view(2, Some(2))], &[1, 3]);
    let t =
        pooled(&degraded_layout(&replica3(), &s, &others(2), node_id(1), 0, &[]).unwrap()).to_vec();
    let got: Vec<(NodeId, OpaquePoolRef)> = t.iter().map(|x| (x.node, x.pool)).collect();
    assert_eq!(
        got,
        vec![
            (node_id(1), pool_of(1, 0)),
            (node_id(2), pool_of(2, 0)),
            (node_id(2), pool_of(2, 1)),
        ]
    );
}

/// Two nodes in the coordinator's server: the coordinator's own pool is copy 0 even when the other node's pool ID is
/// lower; the second copy there is the lowest remaining pool of that server.
#[test]
fn s1b_d2_the_coordinators_copy_is_local() {
    // node 3 (server 1) has pool IDs [3; 16]..: node 5 shares server 1 with node 3, node 4 is on server 2
    let s = snapshot_pools(
        vec![view(3, Some(1)), view(5, Some(1)), view(4, Some(2))],
        &[1, 1, 1],
    );
    let sel = degraded_layout(
        &replica3(),
        &s,
        &[node_id(3), node_id(4)],
        node_id(5),
        0,
        &[],
    )
    .unwrap();
    let t = pooled(&sel);
    assert_eq!(sel.case, Case::D2);
    assert_eq!((t[0].node, t[0].pool), (node_id(5), pool_of(5, 0)));
    assert_eq!((t[1].node, t[1].pool), (node_id(3), pool_of(3, 0)));
    assert_eq!((t[2].node, t[2].server), (node_id(4), server(2)));
    assert_eq!(sel.coverage.distinct_servers, 2);
}

// --- R ---------------------------------------------------------------------------------------------------------------

/// S1b: S = 1 ⇒ R (R1), whether the peers are gone or share the coordinator's server; never local-dev, never one copy.
#[test]
fn s1b_one_server_is_refused_r1() {
    let s = servers(3, 2);
    for eligible in [vec![], vec![node_id(1)]] {
        assert_eq!(
            degraded_layout(&replica3(), &s, &eligible, node_id(1), 0, &[]),
            Err(Refusal::R {
                eligible_servers: 1
            })
        );
    }
    // three nodes, all in server 1
    let s = snapshot_pools(
        vec![view(1, Some(1)), view(2, Some(1)), view(3, Some(1))],
        &[2, 2, 2],
    );
    let r = degraded_layout(&replica3(), &s, &others(3), node_id(1), 0, &[]);
    assert_eq!(
        r,
        Err(Refusal::R {
            eligible_servers: 1
        })
    );
    assert_eq!(r.unwrap_err().as_str(), "fewer-than-2-eligible-servers");
}

/// S1b: the breaker is an input: a peer the caller's breaker excludes is absent from `eligible`, so S drops by one
/// (C3 → D2 → R), and the evaluator never targets it.
#[test]
fn s1b_a_breaker_excluded_peer_gives_s_minus_1() {
    let s = servers(3, 1);
    let all = degraded_layout(&replica3(), &s, &others(3), node_id(1), 0, &[]).unwrap();
    assert_eq!(all.case, Case::C3);
    for open in [2u8, 3] {
        let eligible: Vec<NodeId> = others(3)
            .into_iter()
            .filter(|n| *n != node_id(open))
            .collect();
        let sel = degraded_layout(&replica3(), &s, &eligible, node_id(1), 0, &[]).unwrap();
        assert_eq!(sel.case, Case::D2, "breaker open on {open}");
        assert!(pooled(&sel).iter().all(|t| t.node != node_id(open)));
        assert_eq!(sel.coverage.distinct_servers, 2);
    }
    let s = servers(2, 2);
    assert_eq!(
        degraded_layout(&replica3(), &s, &[], node_id(1), 0, &[]),
        Err(Refusal::R {
            eligible_servers: 1
        })
    );
}

// --- C3 --------------------------------------------------------------------------------------------------------------

/// PRESERVE: at S ≥ 3 the copies are exactly `select_copies`' layout (one per server, strict), full under every
/// server policy T: 3 distinct servers, tolerating 2.
#[test]
fn s1b_three_or_more_servers_are_select_copies_c3() {
    for n in 3..=7u8 {
        for p in 1..=3u8 {
            let s = servers(n, p);
            for rotation in 0..u64::from(n) * 2 {
                let expect =
                    select_copies(&replica3(), &s, &others(n), node_id(1), rotation).unwrap();
                for target in [replica3(), ec4p2()] {
                    let sel = degraded_layout(&target, &s, &others(n), node_id(1), rotation, &[])
                        .unwrap();
                    assert_eq!(sel.case, Case::C3);
                    assert_eq!(sel.layout, Layout::Copies(expect.clone()));
                    assert_eq!(
                        sel.coverage,
                        Coverage {
                            below_policy: false,
                            distinct_servers: 3,
                            max_per_server: 1,
                            tolerated_servers: 2,
                            level: DomainLevel::Server,
                        }
                    );
                }
            }
        }
    }
}

/// A node with no `Active` pool is not a target and adds no server; a coordinator with none cannot hold slot 0.
#[test]
fn s1b_nodes_without_an_active_pool_are_not_targets() {
    let mut s = servers(3, 1);
    s.pools.retain(|p| p.node != node_id(3));
    let sel = degraded_layout(&replica3(), &s, &others(3), node_id(1), 0, &[]).unwrap();
    assert_eq!(sel.case, Case::D2);
    let mut s = servers(3, 1);
    for p in &mut s.pools {
        if p.node == node_id(1) {
            p.state = PoolState::ReadOnly;
        }
    }
    assert_eq!(
        degraded_layout(&replica3(), &s, &others(3), node_id(1), 0, &[]),
        Err(Refusal::Layout(LayoutRefusal::CoordinatorNotEligible))
    );
}

// --- U and partly bound clusters -------------------------------------------------------------------------------------

/// S1b: U on an unbound 2-member cluster: main's path, never refused, below policy, level Node, no server tolerated.
#[test]
fn s1b_an_unbound_two_member_cluster_is_u() {
    for members in 2..=4u8 {
        let s = snapshot_pools(
            (1..=members).map(|b| view(b, None)).collect(),
            &[1, 1, 1, 1],
        );
        for eligible in [others(members), vec![]] {
            let sel = degraded_layout(&replica3(), &s, &eligible, node_id(1), 0, &[]).unwrap();
            assert_eq!(sel.case, Case::U);
            assert_eq!(sel.layout, Layout::Unbound);
            assert_eq!(
                sel.coverage,
                Coverage {
                    below_policy: true,
                    distinct_servers: 0,
                    max_per_server: 0,
                    tolerated_servers: 0,
                    level: DomainLevel::Node,
                }
            );
            assert_eq!(sel.cluster_tolerated_servers(), 0);
        }
    }
}

/// DENY: in a partly bound cluster an unbound node is never a target nor a server, and an unbound coordinator keeps
/// `select_copies`' `CoordinatorServerUnknown` refusal.
#[test]
fn s1b_deny_unbound_nodes_in_a_partly_bound_cluster() {
    // nodes 1, 2 bound to servers 1, 2; nodes 3, 4 unbound
    let s = snapshot_pools(
        vec![
            view(1, Some(1)),
            view(2, Some(2)),
            view(3, None),
            view(4, None),
        ],
        &[2, 2, 2, 2],
    );
    let sel = degraded_layout(&replica3(), &s, &others(4), node_id(1), 0, &[]).unwrap();
    assert_eq!(sel.case, Case::D2);
    assert!(
        pooled(&sel)
            .iter()
            .all(|t| t.node == node_id(1) || t.node == node_id(2))
    );
    // with one bound peer gone, the unbound nodes do not make up S = 2
    assert_eq!(
        degraded_layout(
            &replica3(),
            &s,
            &[node_id(3), node_id(4)],
            node_id(1),
            0,
            &[]
        ),
        Err(Refusal::R {
            eligible_servers: 1
        })
    );
    let r = degraded_layout(&replica3(), &s, &others(4), node_id(3), 0, &[]);
    assert_eq!(
        r,
        Err(Refusal::Layout(LayoutRefusal::CoordinatorServerUnknown))
    );
}

/// A one-member snapshot is not U (it needs two members) and, at S = 1, is R: `degraded_layout` never runs `local-dev`
/// (the caller's T for a one-member cluster has no catalogue row).
#[test]
fn s1b_one_member_is_never_u() {
    let s = snapshot_pools(vec![view(1, None)], &[1]);
    assert_eq!(
        degraded_layout(&replica3(), &s, &[], node_id(1), 0, &[]),
        Err(Refusal::Layout(LayoutRefusal::CoordinatorServerUnknown))
    );
    let s = snapshot_pools(vec![view(1, Some(1))], &[1]);
    assert_eq!(
        degraded_layout(&replica3(), &s, &[], node_id(1), 0, &[]),
        Err(Refusal::R {
            eligible_servers: 1
        })
    );
}

// --- metadata tolerance ----------------------------------------------------------------------------------------------

/// S1b voter-split fixture: 2 servers holding 3 voters ⇒ the metadata tolerates 0 servers, reported beside the data
/// coverage (D2 tolerates 1), and the cluster level is the minimum.
#[test]
fn s1b_voter_split_two_servers_three_voters_tolerate_zero() {
    let s = servers(2, 2);
    let voters = [node_id(1), node_id(2), node_id(3)];
    // voter 3 sits in server 1 with voter 1
    let mut s3 = s.clone();
    s3.nodes.push(view(3, Some(1)));
    assert_eq!(metadata_tolerated_servers(&s3, &voters), 0);
    let sel = degraded_layout(&replica3(), &s3, &others(2), node_id(1), 0, &voters).unwrap();
    assert_eq!(sel.coverage.tolerated_servers, 1);
    assert_eq!(sel.metadata_tolerated_servers, 0);
    assert_eq!(sel.cluster_tolerated_servers(), 0);
}

#[test]
fn metadata_tolerance_counts_voters_per_server() {
    let s = servers(5, 1);
    let v = |bs: &[u8]| bs.iter().map(|&b| node_id(b)).collect::<Vec<_>>();
    // 3 voters on 3 servers: one loss leaves 2 of 3
    assert_eq!(metadata_tolerated_servers(&s, &v(&[1, 2, 3])), 1);
    // 5 voters on 5 servers: two losses leave 3 of 5
    assert_eq!(metadata_tolerated_servers(&s, &v(&[1, 2, 3, 4, 5])), 2);
    // duplicates count once; no voters tolerate nothing
    assert_eq!(metadata_tolerated_servers(&s, &v(&[1, 1, 2, 2, 3])), 1);
    assert_eq!(metadata_tolerated_servers(&s, &[]), 0);
    assert_eq!(metadata_tolerated_servers(&s, &v(&[1])), 0);
    // an unbound or unknown voter is lost with any server: 3 voters, one unbound ⇒ one loss leaves 1 of 3
    let mut u = s.clone();
    u.nodes.push(view(9, None));
    assert_eq!(metadata_tolerated_servers(&u, &v(&[1, 2, 9])), 0);
    assert_eq!(metadata_tolerated_servers(&s, &v(&[1, 2, 8])), 0);
    // 5 voters, 2 on server 1: the worst single loss leaves 3 of 5, the worst double 2 of 5
    let mut w = s.clone();
    w.nodes.push(view(6, Some(1)));
    assert_eq!(metadata_tolerated_servers(&w, &v(&[1, 6, 2, 3, 4])), 1);
}

// --- determinism -----------------------------------------------------------------------------------------------------

/// SEAM-11 CT-TOP-46: the same inputs in another order give the same layout.
#[test]
fn ct_top_46_degraded_layout_ignores_input_order_and_duplicates() {
    for (n, p) in [(2u8, 1u8), (2, 2), (2, 3), (3, 1), (4, 2)] {
        let a = servers(n, p);
        let mut b = a.clone();
        b.nodes.reverse();
        b.pools.reverse();
        let e1 = others(n);
        let mut e2 = others(n);
        e2.reverse();
        e2.extend(others(n));
        let v2 = e2.clone();
        e2.push(node_id(1));
        for rotation in 0..6 {
            assert_eq!(
                degraded_layout(&replica3(), &a, &e1, node_id(1), rotation, &e1),
                degraded_layout(&replica3(), &b, &e2, node_id(1), rotation, &v2),
                "n={n} p={p} r={rotation}"
            );
        }
    }
}

// === S1e: select_layout and target_policy ============================================================================

const ALL_KEYS: [DefaultLayout; 3] = [
    DefaultLayout::Ec4p2,
    DefaultLayout::Ec4p2From6,
    DefaultLayout::Replica3,
];

fn every_node_but_1(s: &TopologySnapshot) -> Vec<NodeId> {
    s.nodes
        .iter()
        .map(|n| n.node)
        .filter(|n| *n != node_id(1))
        .collect()
}

/// `select_layout` with coordinator node 1, `eligible` and `voters`.
#[allow(clippy::too_many_arguments)] // a test helper spelling out every input of one call
fn select_with(
    key: DefaultLayout,
    gate: bool,
    target: ProtectionPolicyId,
    body: BodyClass,
    s: &TopologySnapshot,
    eligible: &[NodeId],
    rotation: u64,
    voters: &[NodeId],
) -> Result<Selected, Refusal> {
    select_layout(
        key,
        gate,
        target,
        body,
        &PutView {
            snapshot: s,
            eligible,
            coordinator: node_id(1),
            rotation,
            voters,
        },
    )
}

/// `select_layout` under `ec4p2` with the gate open, every node eligible, T from the snapshot's own membership.
fn select_open(s: &TopologySnapshot, body: BodyClass, rotation: u64) -> Result<Selected, Refusal> {
    let t = target_of(DefaultLayout::Ec4p2, true, s);
    select_with(
        DefaultLayout::Ec4p2,
        true,
        t,
        body,
        s,
        &every_node_but_1(s),
        rotation,
        &[],
    )
}

fn members_of(s: &TopologySnapshot) -> Vec<(NodeId, MemberFacts)> {
    s.nodes
        .iter()
        .map(|n| {
            (
                n.node,
                MemberFacts {
                    lifecycle: n.lifecycle,
                    server: n.server,
                    fenced_at_ms: None,
                },
            )
        })
        .collect()
}

fn target_of(key: DefaultLayout, gate: bool, s: &TopologySnapshot) -> ProtectionPolicyId {
    target_policy(
        key,
        gate,
        &members_of(s),
        &s.pools,
        0,
        DEFAULT_FORGET_AFTER_MS,
    )
    .policy
}

fn ec_of(s: &Selected) -> &EcLayout {
    let Layout::Ec(l) = &s.layout else {
        unreachable!("not EC: {:?}", s.layout)
    };
    l
}

/// The `(server, pool)` of each piece, in index order (asserting the indexes are 0..).
fn fill_of(s: &Selected) -> Vec<(ServerId, OpaquePoolRef)> {
    let l = ec_of(s);
    assert!(l.pieces.iter().zip(0u8..).all(|(p, i)| p.index == i));
    l.pieces.iter().map(|p| (p.server, p.pool)).collect()
}

/// `(server b, pool p of node b)` pairs: node b sits on server b in these fixtures.
fn at(pairs: &[(u8, u8)]) -> Vec<(ServerId, OpaquePoolRef)> {
    pairs
        .iter()
        .map(|&(b, p)| (server(b), pool_of(b, p)))
        .collect()
}

fn as_slots(pieces: &[PieceTarget]) -> Vec<SlotTarget> {
    pieces
        .iter()
        .map(|p| SlotTarget {
            index: p.index,
            node: p.node,
            pool: p.pool,
            node_epoch: NodePlacementEpoch::FIRST,
        })
        .collect()
}

/// Every EC layout passes `check` under its own catalogue policy (the W6 re-check would accept it).
fn assert_stripe_feasible(sel: &Selected, s: &TopologySnapshot) {
    let l = ec_of(sel);
    let r = check(&policy(l.policy.id), &as_slots(&l.pieces), s);
    assert_eq!(r.data, DataVerdict::Pass, "{l:?}");
}

/// `count` servers, node b on server b, each with `pools` pools.
fn uniform(count: u8, pools: u8) -> TopologySnapshot {
    servers(count, pools)
}

/// SEAM-11 CT-TOP-57 (as proposed) fill order at S = 3, 4, 5 (E3, 2 pools each) and S = 6 (E6), rotation 0: r0 is the
/// coordinator's server and takes pieces 0 and 1; the first 6 − S servers take two pieces each.
#[test]
fn ct_top_57_e3_and_e6_fill_order_at_s_3_4_5_6() {
    let cases: [(u8, &[(u8, u8)]); 3] = [
        (3, &[(1, 0), (1, 1), (2, 0), (2, 1), (3, 0), (3, 1)]),
        (4, &[(1, 0), (1, 1), (2, 0), (2, 1), (3, 0), (4, 0)]),
        (5, &[(1, 0), (1, 1), (2, 0), (3, 0), (4, 0), (5, 0)]),
    ];
    for (n, want) in cases {
        let s = uniform(n, 2);
        let sel = select_open(&s, BodyClass::Coded, 0).unwrap();
        assert_eq!(sel.case, Case::E3, "S={n}");
        assert_eq!(ec_of(&sel).policy.id, ProtectionPolicyId::Ec4p2Server1);
        assert_eq!(fill_of(&sel), at(want), "S={n}");
        assert_eq!(ec_of(&sel).pieces[0].node, node_id(1));
        assert_stripe_feasible(&sel, &s);
    }
    for pools in 1..=3 {
        let s = uniform(6, pools);
        let sel = select_open(&s, BodyClass::Coded, 0).unwrap();
        assert_eq!(sel.case, Case::E6);
        assert_eq!(ec_of(&sel).policy.id, ProtectionPolicyId::Ec4p2Server2);
        assert_eq!(
            fill_of(&sel),
            at(&[(1, 0), (2, 0), (3, 0), (4, 0), (5, 0), (6, 0)])
        );
        assert_stripe_feasible(&sel, &s);
    }
}

/// The fill walks the §3.3 rotation: r0 the coordinator's server, then from `rotation mod S` over the sorted servers.
#[test]
fn ct_top_57_fill_follows_the_rotation() {
    // S = 4, rotation 2: sorted [1, 2, 3, 4] from index 2 is 3, 4, 1, 2; r0 = 1, so r = [1, 3, 4, 2]
    let s = uniform(4, 2);
    let sel = select_open(&s, BodyClass::Coded, 2).unwrap();
    assert_eq!(
        fill_of(&sel),
        at(&[(1, 0), (1, 1), (3, 0), (3, 1), (4, 0), (2, 0)])
    );
    // S = 7, rotation 3: from index 3 is 4, 5, 6, 7, 1, 2, 3; r = [1, 4, 5, 6, 7, 2], server 3 holds no piece
    let s = uniform(7, 1);
    let sel = select_open(&s, BodyClass::Coded, 3).unwrap();
    assert_eq!(sel.case, Case::E6);
    assert_eq!(
        fill_of(&sel),
        at(&[(1, 0), (4, 0), (5, 0), (6, 0), (7, 0), (2, 0)])
    );
    assert_eq!(
        select_open(&s, BodyClass::Coded, 3 + 7),
        select_open(&s, BodyClass::Coded, 3)
    );
}

/// CT-TOP-57: an r0 with one pool takes piece 0 alone, and the two-piece servers are the next ones with two pools.
#[test]
fn ct_top_57_an_r0_with_one_pool() {
    let s = snapshot_pools((1..=4).map(|b| view(b, Some(b))).collect(), &[1, 2, 2, 2]);
    let sel = select_open(&s, BodyClass::Coded, 0).unwrap();
    assert_eq!(sel.case, Case::E3);
    assert_eq!(
        fill_of(&sel),
        at(&[(1, 0), (2, 0), (2, 1), (3, 0), (3, 1), (4, 0)])
    );
    let s = snapshot_pools(
        (1..=5).map(|b| view(b, Some(b))).collect(),
        &[1, 2, 2, 2, 2],
    );
    let sel = select_open(&s, BodyClass::Coded, 0).unwrap();
    assert_eq!(
        fill_of(&sel),
        at(&[(1, 0), (2, 0), (2, 1), (3, 0), (4, 0), (5, 0)])
    );
    // a one-pool r1 is skipped too: the two-piece servers are r2 and r3
    let s = snapshot_pools((1..=4).map(|b| view(b, Some(b))).collect(), &[1, 1, 2, 2]);
    let sel = select_open(&s, BodyClass::Coded, 0).unwrap();
    assert_eq!(
        fill_of(&sel),
        at(&[(1, 0), (2, 0), (3, 0), (3, 1), (4, 0), (4, 1)])
    );
    assert_stripe_feasible(&sel, &s);
    // S = 3 with r0 on one pool: n2 = 5 < 6, so C3
    let s = snapshot_pools((1..=3).map(|b| view(b, Some(b))).collect(), &[1, 2, 2]);
    assert_eq!(select_open(&s, BodyClass::Coded, 0).unwrap().case, Case::C3);
}

/// The expected case of the §3.2 per-PUT table under `ec4p2` with the gate open.
fn table_case(servers: u8, pools: u8, body: BodyClass) -> Option<Case> {
    let n2 = u16::from(servers) * u16::from(pools.min(2));
    match (servers, body) {
        (0 | 1, _) => None,
        (2, _) => Some(Case::D2),
        (3..=5, BodyClass::Coded) if n2 >= 6 => Some(Case::E3),
        (6.., BodyClass::Coded) => Some(Case::E6),
        _ => Some(Case::C3),
    }
}

/// SEAM-11 CT-TOP-57 (as proposed): the §3.2 per-PUT table over S = 1..7 live servers, p_s = 1..3 and both body
/// classes, with its coverage. Two memberships: 7 servers (T = `ec4p2-server2`, so E3 is below policy) and the live
/// servers themselves (T = `ec4p2-server1` at 3-5 servers, so E3 is full).
#[test]
fn ct_top_57_the_per_put_table() {
    for pools in 1..=3u8 {
        let all = uniform(7, pools);
        for live in 1..=7u8 {
            let eligible: Vec<NodeId> = (2..=live).map(node_id).collect();
            for body in [BodyClass::Coded, BodyClass::Uncoded] {
                for own_membership in [false, true] {
                    let s = if own_membership {
                        uniform(live, pools)
                    } else {
                        all.clone()
                    };
                    let t = target_of(DefaultLayout::Ec4p2, true, &s);
                    let got = select_with(
                        DefaultLayout::Ec4p2,
                        true,
                        t,
                        body,
                        &s,
                        &eligible,
                        u64::from(live),
                        &[],
                    );
                    let ctx = format!("S={live} p={pools} {body:?} own={own_membership} T={t:?}");
                    if own_membership && live == 1 {
                        // a one-member cluster is local-dev, never R
                        assert_eq!(got.unwrap().case, Case::LocalDev, "{ctx}");
                        continue;
                    }
                    let Some(case) = table_case(live, pools, body) else {
                        assert_eq!(
                            got,
                            Err(Refusal::R {
                                eligible_servers: 1
                            }),
                            "{ctx}"
                        );
                        continue;
                    };
                    let sel = got.unwrap();
                    assert_eq!(sel.case, case, "{ctx}");
                    assert!(!sel.gate_forced_copies);
                    let c = sel.coverage;
                    let want = match case {
                        Case::E6 => (false, 6, 1, 2),
                        // E3 is below policy iff T = ec4p2-server2
                        Case::E3 => (t == ProtectionPolicyId::Ec4p2Server2, live, 2, 1),
                        Case::C3 => (false, 3, 1, 2),
                        Case::D2 => (true, 2, if pools == 1 { 1 } else { 2 }, 1),
                        other => unreachable!("{other:?}"),
                    };
                    assert_eq!(
                        (
                            c.below_policy,
                            c.distinct_servers,
                            c.max_per_server,
                            c.tolerated_servers
                        ),
                        want,
                        "{ctx}"
                    );
                    assert_eq!(c.level, DomainLevel::Server);
                    match case {
                        Case::E6 | Case::E3 => assert_stripe_feasible(&sel, &s),
                        Case::C3 => assert_eq!(
                            sel.layout,
                            Layout::Copies(
                                select_copies(
                                    &replica3(),
                                    &s,
                                    &eligible,
                                    node_id(1),
                                    u64::from(live)
                                )
                                .unwrap()
                            ),
                            "{ctx}"
                        ),
                        _ => {}
                    }
                }
            }
        }
    }
}

/// DENY: an unbound node is never counted as a server nor made a target, whatever its pools: 3 bound servers and 3
/// unbound nodes are E3 on the 3, 5 bound and 1 unbound are never E6, 2 bound and 4 unbound are D2; T ignores them too.
#[test]
fn s1e_deny_an_unbound_node_counted_as_a_server() {
    let bound_unbound = |bound: u8, unbound: u8, pools: u8| {
        let nodes: Vec<NodeView> = (1..=bound)
            .map(|b| view(b, Some(b)))
            .chain((bound + 1..=bound + unbound).map(|b| view(b, None)))
            .collect();
        let count = nodes.len();
        snapshot_pools(nodes, &vec![pools; count])
    };
    let s = bound_unbound(3, 3, 2);
    let sel = select_open(&s, BodyClass::Coded, 0).unwrap();
    assert_eq!(sel.case, Case::E3);
    assert_eq!(sel.coverage.distinct_servers, 3);
    assert!(ec_of(&sel).pieces.iter().all(|p| p.node.as_bytes()[0] <= 3));
    let s = bound_unbound(5, 1, 2);
    let sel = select_open(&s, BodyClass::Coded, 0).unwrap();
    assert_eq!(sel.case, Case::E3);
    assert_eq!(sel.coverage.distinct_servers, 5);
    let s = bound_unbound(2, 4, 3);
    let sel = select_open(&s, BodyClass::Coded, 0).unwrap();
    assert_eq!(sel.case, Case::D2);
    // T: 5 bound and 3 unbound members are S_m = 5, never ec4p2-server2
    let s = bound_unbound(5, 3, 2);
    let t = target_policy(
        DefaultLayout::Ec4p2,
        true,
        &members_of(&s),
        &s.pools,
        0,
        DEFAULT_FORGET_AFTER_MS,
    );
    assert_eq!(
        (t.policy, t.members, t.servers, t.n2),
        (ProtectionPolicyId::Ec4p2Server1, 8, 5, 10)
    );
}

/// PRESERVE per key value and gate state: a closed gate gives copies for every value, with the flag set for the EC
/// values; an open gate gives EC per the value (`ec4p2` from 3 servers, `ec4p2-from6` from 6, `replica3` never).
#[test]
fn s1e_preserve_per_key_value_and_gate_state() {
    for key in ALL_KEYS {
        for gate in [false, true] {
            for (n, pools) in [(3u8, 2u8), (4, 2), (6, 1), (7, 2)] {
                let s = uniform(n, pools);
                let t = target_of(key, gate, &s);
                let sel = select_with(
                    key,
                    gate,
                    t,
                    BodyClass::Coded,
                    &s,
                    &every_node_but_1(&s),
                    0,
                    &[],
                )
                .unwrap();
                let ctx = format!("{} gate={gate} S={n}", key.as_str());
                let want = match (gate, key) {
                    (true, DefaultLayout::Ec4p2) if n >= 6 => Case::E6,
                    (true, DefaultLayout::Ec4p2) => Case::E3,
                    (true, DefaultLayout::Ec4p2From6) if n >= 6 => Case::E6,
                    _ => Case::C3,
                };
                assert_eq!(sel.case, want, "{ctx}");
                assert_eq!(
                    sel.gate_forced_copies,
                    !gate && key != DefaultLayout::Replica3,
                    "{ctx}"
                );
                if want == Case::C3 {
                    assert_eq!(
                        sel.layout,
                        Layout::Copies(
                            select_copies(&replica3(), &s, &every_node_but_1(&s), node_id(1), 0)
                                .unwrap()
                        ),
                        "{ctx}"
                    );
                }
                // T follows the same switch: no EC target unless the gate is open and the value allows it
                let t_ec = matches!(
                    t,
                    ProtectionPolicyId::Ec4p2Server1 | ProtectionPolicyId::Ec4p2Server2
                );
                assert_eq!(t_ec, matches!(want, Case::E3 | Case::E6), "{ctx} T={t:?}");
            }
            // a closed gate never selects EC at any size, D2 and R keep their meaning
            if !gate {
                for n in 2..=7u8 {
                    let s = uniform(n, 3);
                    let sel = select_with(
                        key,
                        gate,
                        ProtectionPolicyId::Ec4p2Server2,
                        BodyClass::Coded,
                        &s,
                        &every_node_but_1(&s),
                        0,
                        &[],
                    )
                    .unwrap();
                    assert!(!matches!(sel.layout, Layout::Ec(_)), "{key:?} S={n}");
                }
            }
        }
    }
}

/// PRESERVE `local-dev`: a one-member cluster's T is `local-dev` under every key value and gate state, and
/// `select_layout` answers it with `Layout::LocalDev`, never a server layout, a refusal or the gate flag.
#[test]
fn s1e_preserve_local_dev() {
    let one = snapshot_pools(vec![view(1, None)], &[2]);
    let one_bound = snapshot_pools(vec![view(1, Some(1))], &[2]);
    for key in ALL_KEYS {
        for gate in [false, true] {
            for s in [&one, &one_bound] {
                assert_eq!(target_of(key, gate, s), ProtectionPolicyId::LocalDev);
                let sel = select_with(
                    key,
                    gate,
                    ProtectionPolicyId::LocalDev,
                    BodyClass::Coded,
                    s,
                    &[],
                    0,
                    &[],
                )
                .unwrap();
                assert_eq!(sel.layout, Layout::LocalDev);
                assert_eq!(sel.case, Case::LocalDev);
                assert_eq!(sel.case.as_str(), "local-dev");
                assert!(!sel.gate_forced_copies);
                assert!(!sel.coverage.below_policy);
                assert_eq!(sel.coverage.level, DomainLevel::Node);
            }
        }
    }
    assert_eq!(
        ProtectionPolicy::catalogue(ProtectionPolicyId::LocalDev),
        None
    );
}

/// An uncoded body never takes EC: at every size it is `degraded_layout`'s answer.
#[test]
fn s1e_an_uncoded_body_never_takes_ec() {
    for n in 2..=7u8 {
        for pools in 1..=3u8 {
            let s = uniform(n, pools);
            let t = target_of(DefaultLayout::Ec4p2, true, &s);
            let sel = select_open(&s, BodyClass::Uncoded, 1).unwrap();
            assert!(matches!(sel.case, Case::C3 | Case::D2), "S={n} p={pools}");
            assert_eq!(
                Ok(sel),
                degraded_layout(&policy(t), &s, &every_node_but_1(&s), node_id(1), 1, &[])
            );
        }
    }
}

/// The metadata tolerance rides beside the EC coverage: E3 on 3 servers with 3 voters on them tolerates 1 and 1.
#[test]
fn s1e_select_layout_reports_the_metadata_tolerance() {
    let s = uniform(3, 2);
    let voters = [node_id(1), node_id(2), node_id(3)];
    let t = target_of(DefaultLayout::Ec4p2, true, &s);
    let sel = select_with(
        DefaultLayout::Ec4p2,
        true,
        t,
        BodyClass::Coded,
        &s,
        &every_node_but_1(&s),
        0,
        &voters,
    )
    .unwrap();
    assert_eq!(sel.case, Case::E3);
    assert_eq!(
        (
            sel.coverage.tolerated_servers,
            sel.metadata_tolerated_servers
        ),
        (1, 1)
    );
    // voters on 2 of the servers (2 + 1): metadata tolerates 0, so the cluster does
    let voters = [node_id(1), node_id(2), node_id(4)];
    let mut s4 = s.clone();
    s4.nodes.push(view(4, Some(1)));
    let sel = select_with(
        DefaultLayout::Ec4p2,
        true,
        t,
        BodyClass::Coded,
        &s4,
        &every_node_but_1(&s),
        0,
        &voters,
    )
    .unwrap();
    assert_eq!(sel.metadata_tolerated_servers, 0);
    assert_eq!(sel.cluster_tolerated_servers(), 0);
}

// --- target_policy -----------------------------------------------------------------------------------------------------

fn member(
    b: u8,
    srv: Option<u8>,
    lifecycle: NodeLifecycle,
    fenced_at_ms: Option<u64>,
) -> (NodeId, MemberFacts) {
    (
        node_id(b),
        MemberFacts {
            lifecycle,
            server: srv.map(server),
            fenced_at_ms,
        },
    )
}

/// T counts a Fenced member until `fenced_at + forget_after_ms`, then drops it (§3.2, §3.4): at 6 servers with one
/// fenced, T stays `ec4p2-server2` for the horizon and then falls to the 5-server row.
#[test]
fn s1e_target_policy_counts_a_fenced_member_until_forget_after() {
    let fenced_at = 1_000_000u64;
    let forget = DEFAULT_FORGET_AFTER_MS;
    for (pools, after) in [
        (1u8, ProtectionPolicyId::Replica3Server1),
        (2, ProtectionPolicyId::Ec4p2Server1),
    ] {
        let s = uniform(6, pools);
        let mut members: Vec<(NodeId, MemberFacts)> = (1..=5)
            .map(|b| member(b, Some(b), NodeLifecycle::Member, None))
            .collect();
        members.push(member(6, Some(6), NodeLifecycle::Fenced, Some(fenced_at)));
        let t = |m: &[(NodeId, MemberFacts)], now| {
            target_policy(DefaultLayout::Ec4p2, true, m, &s.pools, now, forget)
        };
        for now in [0, fenced_at, fenced_at + forget - 1] {
            let got = t(&members, now);
            assert_eq!(
                (got.policy, got.servers),
                (ProtectionPolicyId::Ec4p2Server2, 6),
                "now={now}"
            );
        }
        for now in [fenced_at + forget, u64::MAX] {
            let got = t(&members, now);
            assert_eq!(
                (got.policy, got.servers, got.members),
                (after, 5, 6),
                "now={now}"
            );
        }
        // a fenced member with no fenced_at counts
        members[5].1.fenced_at_ms = None;
        assert_eq!(
            t(&members, u64::MAX).policy,
            ProtectionPolicyId::Ec4p2Server2
        );
        // a Removed member never counts, as a server or a member
        members[5].1.lifecycle = NodeLifecycle::Removed;
        let got = t(&members, 0);
        assert_eq!((got.policy, got.servers, got.members), (after, 5, 5));
    }
    // two members, one forgotten: still not local-dev (membership has 2), and T is replica3-server1 (S_m = 1)
    let members = [
        member(1, Some(1), NodeLifecycle::Member, None),
        member(2, Some(2), NodeLifecycle::Fenced, Some(0)),
    ];
    let s = uniform(2, 2);
    let got = target_policy(
        DefaultLayout::Ec4p2,
        true,
        &members,
        &s.pools,
        forget,
        forget,
    );
    assert_eq!(
        (got.policy, got.members, got.servers),
        (ProtectionPolicyId::Replica3Server1, 2, 1)
    );
}

/// The n2 = Σ min(2, p_s) ≥ 6 threshold at 5 (and 3) servers, only `Active` pools counting.
#[test]
fn s1e_target_policy_n2_threshold_at_5_servers() {
    let t = |pools: &[u8]| {
        let n = u8::try_from(pools.len()).unwrap();
        let s = snapshot_pools((1..=n).map(|b| view(b, Some(b))).collect(), pools);
        target_policy(
            DefaultLayout::Ec4p2,
            true,
            &members_of(&s),
            &s.pools,
            0,
            DEFAULT_FORGET_AFTER_MS,
        )
    };
    let got = t(&[2, 1, 1, 1, 1]);
    assert_eq!((got.policy, got.n2), (ProtectionPolicyId::Ec4p2Server1, 6));
    let got = t(&[1, 1, 1, 1, 1]);
    assert_eq!(
        (got.policy, got.n2),
        (ProtectionPolicyId::Replica3Server1, 5)
    );
    let got = t(&[3, 3, 3, 3, 3]);
    assert_eq!((got.policy, got.n2), (ProtectionPolicyId::Ec4p2Server1, 10));
    assert_eq!(t(&[2, 2, 2]).policy, ProtectionPolicyId::Ec4p2Server1);
    assert_eq!(t(&[3, 2, 1]).policy, ProtectionPolicyId::Replica3Server1);
    assert_eq!(t(&[3, 3]).policy, ProtectionPolicyId::Replica3Server1);
    assert_eq!(t(&[1; 6]).policy, ProtectionPolicyId::Ec4p2Server2);
    // a ReadOnly pool does not count: [2, 1, 1, 1, 1] with one of server 1's pools ReadOnly is n2 = 5
    let mut s = snapshot_pools(
        (1..=5).map(|b| view(b, Some(b))).collect(),
        &[2, 1, 1, 1, 1],
    );
    s.pools[1].state = PoolState::ReadOnly;
    let got = target_policy(
        DefaultLayout::Ec4p2,
        true,
        &members_of(&s),
        &s.pools,
        0,
        DEFAULT_FORGET_AFTER_MS,
    );
    assert_eq!(
        (got.policy, got.n2),
        (ProtectionPolicyId::Replica3Server1, 5)
    );
    // the live side applies the same threshold at 5 servers
    let s = snapshot_pools(
        (1..=5).map(|b| view(b, Some(b))).collect(),
        &[2, 1, 1, 1, 1],
    );
    assert_eq!(select_open(&s, BodyClass::Coded, 0).unwrap().case, Case::E3);
    let s = uniform(5, 1);
    assert_eq!(select_open(&s, BodyClass::Coded, 0).unwrap().case, Case::C3);
}

/// T under each key value and gate state at 5 and 6 servers.
#[test]
fn s1e_target_policy_per_key_value_and_gate_state() {
    for (n, open_ec4p2, open_from6) in [
        (
            5u8,
            ProtectionPolicyId::Ec4p2Server1,
            ProtectionPolicyId::Replica3Server1,
        ),
        (
            6,
            ProtectionPolicyId::Ec4p2Server2,
            ProtectionPolicyId::Ec4p2Server2,
        ),
        (
            2,
            ProtectionPolicyId::Replica3Server1,
            ProtectionPolicyId::Replica3Server1,
        ),
    ] {
        let s = uniform(n, 2);
        assert_eq!(target_of(DefaultLayout::Ec4p2, true, &s), open_ec4p2);
        assert_eq!(target_of(DefaultLayout::Ec4p2From6, true, &s), open_from6);
        for key in ALL_KEYS {
            assert_eq!(
                target_of(key, false, &s),
                ProtectionPolicyId::Replica3Server1
            );
        }
        assert_eq!(
            target_of(DefaultLayout::Replica3, true, &s),
            ProtectionPolicyId::Replica3Server1
        );
    }
}

#[test]
fn s1e_default_layout_text_forms() {
    assert_eq!(DefaultLayout::default(), DefaultLayout::Ec4p2);
    for key in ALL_KEYS {
        assert_eq!(DefaultLayout::parse(key.as_str()), Some(key));
    }
    assert_eq!(
        ALL_KEYS.map(DefaultLayout::as_str),
        ["ec4p2", "ec4p2-from6", "replica3"]
    );
    for other in [
        "",
        "EC4P2",
        "ec4p2 ",
        "ec4p2_from6",
        "replica-3",
        "ec4p2-server1",
    ] {
        assert_eq!(DefaultLayout::parse(other), None, "{other:?}");
    }
}

/// SEAM-11 CT-TOP-46: `select_layout` gives the same layout for the same inputs in any order.
#[test]
fn ct_top_46_select_layout_ignores_input_order_and_duplicates() {
    for (n, p) in [(3u8, 2u8), (4, 2), (5, 2), (6, 1), (7, 3)] {
        let a = uniform(n, p);
        let mut b = a.clone();
        b.nodes.reverse();
        b.pools.reverse();
        let e1 = every_node_but_1(&a);
        let mut e2 = e1.clone();
        e2.reverse();
        e2.extend(e1.clone());
        let t = target_of(DefaultLayout::Ec4p2, true, &a);
        assert_eq!(t, target_of(DefaultLayout::Ec4p2, true, &b));
        for rotation in 0..8 {
            assert_eq!(
                select_with(
                    DefaultLayout::Ec4p2,
                    true,
                    t,
                    BodyClass::Coded,
                    &a,
                    &e1,
                    rotation,
                    &e1
                ),
                select_with(
                    DefaultLayout::Ec4p2,
                    true,
                    t,
                    BodyClass::Coded,
                    &b,
                    &e2,
                    rotation,
                    &e2
                ),
                "n={n} p={p} r={rotation}"
            );
        }
    }
}
