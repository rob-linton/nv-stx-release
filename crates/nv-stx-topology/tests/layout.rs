//! The S4.32 per-PUT layout evaluators (DESIGN §3.2-§3.6). Slice S1b: `degraded_layout` (cases C3, D2, R and U), the
//! tolerated servers, `below_policy` and the metadata tolerance, with the breaker as an input (the caller's eligible set).
#![allow(clippy::unwrap_used)] // an integration-test file; SEAM-01 §3.11 allows these in tests

use std::collections::BTreeSet;

use nv_stx_topology::layout::{
    Case, Coverage, Layout, PieceTarget, Refusal, Selected, degraded_layout,
    metadata_tolerated_servers,
};
use nv_stx_topology::placement::{
    NodeLifecycle, NodeView, OpaquePoolRef, PoolCapacityView, PoolState, ProtectionPolicyId,
    TopologySnapshot,
};
use nv_stx_topology::protection::{DomainLevel, LayoutRefusal, ProtectionPolicy, select_copies};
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
