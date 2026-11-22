//! The failure-domain feasibility evaluator and the `replica3-server1` copies layout (SEAM-11 §3.11, §3.12; S4.32 slice
//! S1). CT-TOP-08 (EC feasibility, exhaustive), CT-TOP-09 (replica feasibility), CT-TOP-11 (infeasible is refused,
//! never downgraded; NodeOnly carried), CT-TOP-46 (pure and deterministic) and the shared-server fixture proposed as
//! CT-TOP-57; the unit parts of CT-TOP-13 (re-evaluation on a corrected tag) and CT-DM-20 (cards in one server, missing
//! rack tags) for S5.14.
#![allow(clippy::unwrap_used)] // an integration-test file; SEAM-01 §3.11 allows these in tests

use std::collections::BTreeSet;

use nv_stx_topology::placement::{
    NodeLifecycle, NodeView, OpaquePoolRef, PolicyLabel, PoolCapacityView, PoolState,
    ProtectionPolicyId, SlotTarget, TopologySnapshot,
};
use nv_stx_topology::protection::{
    DataVerdict, DomainLevel, Infeasibility, LayoutRefusal, MetadataVerdict, ProtectionPolicy,
    ProtectionScheme, check, select_copies,
};
use nv_stx_types::generation::{ClusterEpoch, NodePlacementEpoch, TopologyGeneration};
use nv_stx_types::id::{NodeId, ServerId};

fn node_id(b: u8) -> NodeId {
    NodeId::from_bytes([b; 16]).unwrap()
}

fn server(b: u8) -> ServerId {
    ServerId::from_bytes([0x50, b, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]).unwrap()
}

/// The first pool of node `b`; pool `p` of the node is `pool_of(b, p)`.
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

/// A snapshot of `nodes`, each with `pools` active pools.
fn snapshot_with_pools(nodes: Vec<NodeView>, pools: u8) -> TopologySnapshot {
    let pools = nodes
        .iter()
        .flat_map(|n| {
            let b = n.node.as_bytes()[0];
            (0..pools).map(move |p| PoolCapacityView {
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

fn snapshot(nodes: Vec<NodeView>) -> TopologySnapshot {
    snapshot_with_pools(nodes, 1)
}

fn slot(index: u8, b: u8) -> SlotTarget {
    SlotTarget {
        index,
        node: node_id(b),
        pool: pool_of(b, 0),
        node_epoch: NodePlacementEpoch::FIRST,
    }
}

/// Slots 0.. on nodes `bs`, each on the node's first pool.
fn slots(bs: &[u8]) -> Vec<SlotTarget> {
    bs.iter().zip(0u8..).map(|(&b, i)| slot(i, b)).collect()
}

fn replica3() -> ProtectionPolicy {
    ProtectionPolicy::catalogue(ProtectionPolicyId::Replica3Server1).unwrap()
}

fn ec4p2() -> ProtectionPolicy {
    ProtectionPolicy::catalogue(ProtectionPolicyId::Ec4p2Server2).unwrap()
}

fn fails(v: &DataVerdict) -> &[Infeasibility] {
    match v {
        DataVerdict::Fail(why) => why,
        DataVerdict::Pass => &[],
    }
}

// --- catalogue -------------------------------------------------------------------------------------------------------

#[test]
fn catalogue_rows_match_seam_11_catalogue_v1() {
    let r = replica3();
    assert_eq!(r.scheme, ProtectionScheme::Replicas { copies: 3 });
    assert_eq!(
        (
            r.domain,
            r.tolerated_failures,
            r.min_distinct_domains,
            r.max_slots_per_domain
        ),
        (DomainLevel::Server, 1, 3, 1)
    );
    assert_eq!(r.label, PolicyLabel::NodeOnly);
    assert_eq!(r.reference().id.as_str(), "replica3-server1");
    assert_eq!(r.reference().revision, 1);
    let e = ec4p2();
    assert_eq!(e.scheme, ProtectionScheme::Ec { k: 4, m: 2 });
    assert_eq!(
        (
            e.domain,
            e.tolerated_failures,
            e.min_distinct_domains,
            e.max_slots_per_domain
        ),
        (DomainLevel::Server, 2, 6, 1)
    );
    assert_eq!(e.label, PolicyLabel::NodeOnly);
    // PRESERVE: local-dev has no catalogue row here; the kernel's one-node check alone validates it
    assert_eq!(
        ProtectionPolicy::catalogue(ProtectionPolicyId::LocalDev),
        None
    );
}

// --- check: CT-TOP-09 (copies) ---------------------------------------------------------------------------------------

#[test]
fn ct_top_09_allow_three_copies_on_three_distinct_servers_pass() {
    let s = snapshot(vec![view(1, Some(1)), view(2, Some(2)), view(3, Some(3))]);
    let r = check(&replica3(), &slots(&[1, 2, 3]), &s);
    assert_eq!(r.data, DataVerdict::Pass);
    assert!(r.data_feasible());
    // the metadata verdict is separate (INV-TOP-10), and the NodeOnly label is carried (INV-TOP-11)
    assert_eq!(r.metadata, MetadataVerdict::NotEvaluated);
    assert_eq!(r.label, PolicyLabel::NodeOnly);
    assert_eq!(
        r.per_domain_counts,
        vec![(server(1), 1), (server(2), 1), (server(3), 1)]
    );
    assert_eq!((r.unknown_slots, r.worst_case_loss), (0, 1));
    assert_eq!(r.worst_case_set, vec![server(1)]);
    assert_eq!(r.topology_generation, s.generation);
}

#[test]
fn ct_top_09_deny_a_slot_without_a_server_binding_is_infeasible() {
    let s = snapshot(vec![view(1, Some(1)), view(2, Some(2)), view(3, None)]);
    let r = check(&replica3(), &slots(&[1, 2, 3]), &s);
    assert!(!r.data_feasible());
    assert_eq!(
        fails(&r.data),
        &[
            Infeasibility::ServerUnknown { index: 2 },
            Infeasibility::TooFewDomains { have: 2, need: 3 },
        ]
    );
    // the Unknown slot is lost with the worst-case server
    assert_eq!((r.unknown_slots, r.worst_case_loss), (1, 2));
}

#[test]
fn ct_top_57_deny_two_nodes_sharing_a_server_are_infeasible() {
    let s = snapshot(vec![view(1, Some(1)), view(2, Some(2)), view(3, Some(2))]);
    let r = check(&replica3(), &slots(&[1, 2, 3]), &s);
    assert_eq!(
        fails(&r.data),
        &[
            Infeasibility::SharedServer {
                server: server(2),
                slots: 2
            },
            Infeasibility::TooFewDomains { have: 2, need: 3 },
            Infeasibility::TooManyPerDomain {
                server: server(2),
                slots: 2,
                max: 1
            },
        ]
    );
    assert_eq!(r.worst_case_set, vec![server(2)]);
    assert_eq!(r.worst_case_loss, 2);
}

#[test]
fn ct_top_05_deny_two_pools_on_one_node_are_one_server() {
    let s = snapshot_with_pools(vec![view(1, Some(1)), view(2, Some(2))], 2);
    let mut sl = slots(&[1, 1, 2]);
    sl[1].pool = pool_of(1, 1);
    let r = check(&replica3(), &sl, &s);
    assert!(fails(&r.data).contains(&Infeasibility::SharedServer {
        server: server(1),
        slots: 2
    }));
}

#[test]
fn ct_top_09_deny_two_servers_never_pass_however_the_slots_fall() {
    let s = snapshot(vec![view(1, Some(1)), view(2, Some(2)), view(3, Some(1))]);
    let r = check(&replica3(), &slots(&[1, 2, 3]), &s);
    assert!(!r.data_feasible());
    let r = check(&replica3(), &slots(&[1, 2]), &s);
    assert!(fails(&r.data).contains(&Infeasibility::SlotCount { want: 3, got: 2 }));
    assert!(fails(&r.data).contains(&Infeasibility::TooFewDomains { have: 2, need: 3 }));
}

/// Every assignment of 4 nodes to servers {1..4} or none, and every 3-node slot set over them: the evaluator passes
/// exactly when the 3 slot nodes have bindings that are pairwise different (oracle: direct pairwise comparison).
#[test]
fn ct_top_09_exhaustive_over_server_bindings() {
    let choices: [Option<u8>; 5] = [None, Some(1), Some(2), Some(3), Some(4)];
    let mut passes = 0;
    for a in choices {
        for b in choices {
            for c in choices {
                for d in choices {
                    let bind = [a, b, c, d];
                    let s = snapshot(
                        bind.iter()
                            .zip(1u8..)
                            .map(|(&srv, n)| view(n, srv))
                            .collect(),
                    );
                    for set in [[1u8, 2, 3], [1, 2, 4], [1, 3, 4], [2, 3, 4]] {
                        let srv: Vec<Option<u8>> =
                            set.iter().map(|&n| bind[usize::from(n) - 1]).collect();
                        let oracle = srv.iter().all(Option::is_some)
                            && srv[0] != srv[1]
                            && srv[0] != srv[2]
                            && srv[1] != srv[2];
                        let r = check(&replica3(), &slots(&set), &s);
                        assert_eq!(r.data_feasible(), oracle, "{bind:?} {set:?}");
                        passes += usize::from(oracle);
                    }
                }
            }
        }
    }
    // 4 slot sets x (4*3*2 distinct bindings of the 3 slot nodes) x 5 choices for the fourth node
    assert_eq!(passes, 4 * 24 * 5);
}

// --- check: CT-TOP-08 (EC) -------------------------------------------------------------------------------------------

#[test]
fn ct_top_08_ec4p2_server2_six_servers_pass_five_fail() {
    let six = snapshot((1..=6).map(|b| view(b, Some(b))).collect());
    let r = check(&ec4p2(), &slots(&[1, 2, 3, 4, 5, 6]), &six);
    assert_eq!(r.data, DataVerdict::Pass);
    assert_eq!(r.worst_case_loss, 2);
    assert_eq!(r.worst_case_set, vec![server(1), server(2)]);
    // two fragments on server 5: a server pair (5 and any) removes 3 > m
    let five = snapshot((1..=6).map(|b| view(b, Some(b.min(5)))).collect());
    let r = check(&ec4p2(), &slots(&[1, 2, 3, 4, 5, 6]), &five);
    let why = fails(&r.data);
    assert!(why.contains(&Infeasibility::SharedServer {
        server: server(5),
        slots: 2
    }));
    assert!(why.contains(&Infeasibility::TooFewDomains { have: 5, need: 6 }));
    assert!(why.contains(&Infeasibility::LossExceedsParity { loss: 3, m: 2 }));
}

/// Every assignment of 6 fragments' nodes to servers {1..6} (6^6 placements). Oracle, computed independently: at least
/// 6 distinct servers, at most 1 fragment per server, and every pair of lost servers removes at most m = 2 fragments.
#[test]
fn ct_top_08_exhaustive_over_generated_placements() {
    let mut passes = 0usize;
    for code in 0..6u32.pow(6) {
        let mut x = code;
        let bind: Vec<u8> = (0..6)
            .map(|_| {
                let v = (x % 6) as u8 + 1;
                x /= 6;
                v
            })
            .collect();
        let s = snapshot(
            bind.iter()
                .zip(1u8..)
                .map(|(&srv, n)| view(n, Some(srv)))
                .collect(),
        );
        let per = |srv: u8| bind.iter().filter(|&&b| b == srv).count();
        let distinct = bind.iter().collect::<BTreeSet<_>>().len();
        let mut pair_ok = true;
        for p in 1..=6u8 {
            for q in (p + 1)..=6u8 {
                pair_ok &= per(p) + per(q) <= 2;
            }
        }
        let oracle = distinct >= 6 && (1..=6).all(|srv| per(srv) <= 1) && pair_ok;
        let r = check(&ec4p2(), &slots(&[1, 2, 3, 4, 5, 6]), &s);
        assert_eq!(r.data_feasible(), oracle, "{bind:?}");
        passes += usize::from(oracle);
    }
    assert_eq!(passes, 720); // 6! permutations
}

// --- check: step 1 and levels ----------------------------------------------------------------------------------------

#[test]
fn ct_top_11_every_step_1_failure_is_reported_never_downgraded() {
    let mut s = snapshot(vec![view(1, Some(1)), view(2, Some(2)), view(3, Some(3))]);
    s.nodes[0].lifecycle = NodeLifecycle::Draining;
    s.nodes[1].instance_ready = false;
    s.pools[2].state = PoolState::ReadOnly;
    let mut sl = slots(&[1, 2, 3]);
    sl[1].node_epoch = NodePlacementEpoch::new(5).unwrap();
    let r = check(&replica3(), &sl, &s);
    assert_eq!(
        fails(&r.data),
        &[
            Infeasibility::NodeNotMember { index: 0 },
            Infeasibility::InstanceNotReady { index: 1 },
            Infeasibility::StaleNodeEpoch { index: 1 },
            Infeasibility::PoolNotActive { index: 2 },
        ]
    );
    assert_eq!(r.label, PolicyLabel::NodeOnly);

    // a pool on another node, a pool nobody has, a node nobody has
    let s = snapshot(vec![view(1, Some(1)), view(2, Some(2)), view(3, Some(3))]);
    let mut sl = slots(&[1, 2, 3]);
    sl[0].pool = pool_of(2, 0);
    sl[1].pool = pool_of(9, 0);
    sl[2].node = node_id(9);
    let r = check(&replica3(), &sl, &s);
    let why = fails(&r.data);
    assert_eq!(why[0], Infeasibility::UnknownPool { index: 0 });
    assert_eq!(why[1], Infeasibility::UnknownPool { index: 1 });
    assert_eq!(why[2], Infeasibility::UnknownNode { index: 2 });
    assert_eq!(r.unknown_slots, 1);
}

/// CT-TOP-11, and CT-DM-20 (unit part): a rack-protected policy is refused while the snapshot carries no rack tags.
#[test]
fn ct_top_11_a_rack_level_policy_is_never_passed_without_rack_tags() {
    let mut rack = replica3();
    rack.domain = DomainLevel::Rack;
    let s = snapshot(vec![view(1, Some(1)), view(2, Some(2)), view(3, Some(3))]);
    let r = check(&rack, &slots(&[1, 2, 3]), &s);
    assert_eq!(fails(&r.data), &[Infeasibility::DomainNotEvaluated]);
}

// --- check: CT-TOP-13 (unit part) and CT-DM-20 (unit part) ----------------------------------------------------------

/// CT-TOP-13 (unit part): a corrected server tag is re-evaluated from the new snapshot alone. The placement that passed
/// under the old bindings fails once node 3 is corrected onto server 2, and the old label (server 3) is not counted
/// anywhere in the new verdict. The drain and the under-protection report are not built yet (S5.14 PR2, on S4.32).
#[test]
fn ct_top_13_a_corrected_server_tag_is_re_evaluated_and_the_old_label_not_counted() {
    let before = snapshot(vec![view(1, Some(1)), view(2, Some(2)), view(3, Some(3))]);
    let sl = slots(&[1, 2, 3]);
    assert_eq!(check(&replica3(), &sl, &before).data, DataVerdict::Pass);

    let mut after = snapshot(vec![view(1, Some(1)), view(2, Some(2)), view(3, Some(2))]);
    after.generation = TopologyGeneration::new(10).unwrap();
    let r = check(&replica3(), &sl, &after);
    assert!(!r.data_feasible());
    assert!(fails(&r.data).contains(&Infeasibility::SharedServer {
        server: server(2),
        slots: 2
    }));
    assert!(fails(&r.data).contains(&Infeasibility::TooFewDomains { have: 2, need: 3 }));
    assert_eq!(r.per_domain_counts, vec![(server(1), 1), (server(2), 2)]);
    assert!(r.per_domain_counts.iter().all(|(s, _)| *s != server(3)));
    // the verdict names the snapshot it was evaluated on
    assert_eq!(r.topology_generation, after.generation);
}

/// CT-DM-20 (unit part): two cards (two `NodeId`s) declared in one server share its `ServerId` and count as one
/// failure domain. Deriving the shared `ServerId` from the cards' server tags is S4.32's server binding (S5.14 PR2).
#[test]
fn ct_dm_20_deny_two_cards_in_one_server_are_one_failure_domain() {
    let s = snapshot(vec![view(1, Some(1)), view(2, Some(7)), view(3, Some(7))]);
    let r = check(&replica3(), &slots(&[1, 2, 3]), &s);
    assert!(fails(&r.data).contains(&Infeasibility::SharedServer {
        server: server(7),
        slots: 2
    }));
    assert_eq!(r.per_domain_counts, vec![(server(1), 1), (server(7), 2)]);
    // ALLOW: the same three cards in three servers pass
    let ok = snapshot(vec![view(1, Some(1)), view(2, Some(7)), view(3, Some(8))]);
    assert_eq!(
        check(&replica3(), &slots(&[1, 2, 3]), &ok).data,
        DataVerdict::Pass
    );
}

#[test]
fn ct_top_46_check_ignores_snapshot_order() {
    let a = snapshot(vec![view(1, Some(1)), view(2, Some(2)), view(3, Some(2))]);
    let mut b = a.clone();
    b.nodes.reverse();
    b.pools.reverse();
    let sl = slots(&[3, 1, 2]);
    assert_eq!(check(&replica3(), &sl, &a), check(&replica3(), &sl, &b));
    let good = snapshot(vec![view(1, Some(3)), view(2, Some(1)), view(3, Some(2))]);
    let mut good_rev = good.clone();
    good_rev.nodes.rotate_left(1);
    assert_eq!(
        check(&replica3(), &sl, &good),
        check(&replica3(), &sl, &good_rev)
    );
}

// --- select_copies ---------------------------------------------------------------------------------------------------

fn target_servers(l: &nv_stx_topology::protection::CopiesLayout) -> Vec<ServerId> {
    l.targets.iter().map(|t| t.server).collect()
}

#[test]
fn allow_three_servers_give_three_copies_on_three_servers() {
    let s = snapshot(vec![view(1, Some(1)), view(2, Some(2)), view(3, Some(3))]);
    let l = select_copies(&replica3(), &s, &[node_id(2), node_id(3)], node_id(1), 0).unwrap();
    assert_eq!(l.targets.len(), 3);
    assert_eq!(l.targets[0].node, node_id(1));
    assert_eq!(l.targets[0].server, server(1));
    assert_eq!(
        l.targets.iter().map(|t| t.index).collect::<Vec<_>>(),
        vec![0, 1, 2]
    );
    let distinct: BTreeSet<ServerId> = target_servers(&l).into_iter().collect();
    assert_eq!(distinct, [server(1), server(2), server(3)].into());
    assert_eq!(l.label, PolicyLabel::NodeOnly);
    assert_eq!(l.policy, replica3().reference());
    assert_eq!(l.topology_generation, s.generation);
    // the layout, once each target names its pool, passes the evaluator
    let sl: Vec<SlotTarget> = l
        .targets
        .iter()
        .map(|t| slot(t.index, t.node.as_bytes()[0]))
        .collect();
    assert_eq!(check(&replica3(), &sl, &s).data, DataVerdict::Pass);
}

#[test]
fn deny_two_servers_or_one_refuse() {
    let s = snapshot(vec![view(1, Some(1)), view(2, Some(2))]);
    assert_eq!(
        select_copies(&replica3(), &s, &[node_id(2)], node_id(1), 0),
        Err(LayoutRefusal::InsufficientDomains {
            eligible_servers: 2,
            need: 3
        })
    );
    // PRESERVE-adjacent: a 1-member cluster gets no replica3-server1 layout either (the policy is chosen by membership
    // size in S5; this function never falls back to local-dev)
    let one = snapshot(vec![view(1, Some(1))]);
    assert_eq!(
        select_copies(&replica3(), &one, &[], node_id(1), 0),
        Err(LayoutRefusal::InsufficientDomains {
            eligible_servers: 1,
            need: 3
        })
    );
    let r = LayoutRefusal::InsufficientDomains {
        eligible_servers: 1,
        need: 3,
    };
    assert_eq!(r.as_str(), "insufficient-domains");
}

#[test]
fn ct_top_57_deny_three_nodes_on_two_servers_refuse() {
    let s = snapshot(vec![view(1, Some(1)), view(2, Some(2)), view(3, Some(2))]);
    assert_eq!(
        select_copies(&replica3(), &s, &[node_id(2), node_id(3)], node_id(1), 0),
        Err(LayoutRefusal::InsufficientDomains {
            eligible_servers: 2,
            need: 3
        })
    );
    // the coordinator sharing a server with a peer: still two servers
    let s = snapshot(vec![view(1, Some(1)), view(2, Some(1)), view(3, Some(2))]);
    assert_eq!(
        select_copies(&replica3(), &s, &[node_id(2), node_id(3)], node_id(1), 0),
        Err(LayoutRefusal::InsufficientDomains {
            eligible_servers: 2,
            need: 3
        })
    );
}

#[test]
fn deny_unknown_server_bindings_never_count() {
    // one of three unbound: two known servers, refused
    let s = snapshot(vec![view(1, Some(1)), view(2, Some(2)), view(3, None)]);
    assert_eq!(
        select_copies(&replica3(), &s, &[node_id(2), node_id(3)], node_id(1), 0),
        Err(LayoutRefusal::InsufficientDomains {
            eligible_servers: 2,
            need: 3
        })
    );
    // an unbound coordinator
    let s = snapshot(vec![view(1, None), view(2, Some(2)), view(3, Some(3))]);
    assert_eq!(
        select_copies(&replica3(), &s, &[node_id(2), node_id(3)], node_id(1), 0),
        Err(LayoutRefusal::CoordinatorServerUnknown)
    );
    // three bound and one unbound: the unbound node is never a target, whatever the rotation
    let s = snapshot(vec![
        view(1, Some(1)),
        view(2, Some(2)),
        view(3, Some(3)),
        view(4, None),
    ]);
    for rotation in 0..8 {
        let l = select_copies(
            &replica3(),
            &s,
            &[node_id(2), node_id(3), node_id(4)],
            node_id(1),
            rotation,
        )
        .unwrap();
        assert!(l.targets.iter().all(|t| t.node != node_id(4)));
    }
}

#[test]
fn only_eligible_ready_members_are_targets() {
    let mut s = snapshot(vec![
        view(1, Some(1)),
        view(2, Some(2)),
        view(3, Some(3)),
        view(4, Some(4)),
        view(5, Some(5)),
    ]);
    s.nodes[3].lifecycle = NodeLifecycle::Draining; // node 4
    s.nodes[4].instance_ready = false; // node 5
    // node 3 is a ready member but not in the eligible set (no live session); node 9 is not in the snapshot
    let eligible = [node_id(2), node_id(4), node_id(5), node_id(9)];
    assert_eq!(
        select_copies(&replica3(), &s, &eligible, node_id(1), 0),
        Err(LayoutRefusal::InsufficientDomains {
            eligible_servers: 2,
            need: 3
        })
    );
    // a coordinator that is not a ready member
    let mut s = snapshot(vec![view(1, Some(1)), view(2, Some(2)), view(3, Some(3))]);
    s.nodes[0].lifecycle = NodeLifecycle::Fenced;
    assert_eq!(
        select_copies(&replica3(), &s, &[node_id(2), node_id(3)], node_id(1), 0),
        Err(LayoutRefusal::CoordinatorNotEligible)
    );
    assert_eq!(
        select_copies(&replica3(), &s, &[node_id(2)], node_id(9), 0),
        Err(LayoutRefusal::CoordinatorNotEligible)
    );
}

/// nv-stx5 MED-1: until narrowing lands, a strict cluster of S = 4 or S = 6 servers, with 1 to 3 pools per server, gets
/// m + 1 = 3 whole copies on 3 distinct servers, never EC (an EC stripe across servers could not be rebuilt by today's
/// local-members-only reconstruct).
#[test]
fn med_1_strict_s4_and_s6_get_three_copies_never_ec() {
    for servers in [4u8, 6] {
        for pools in 1..=3u8 {
            let s = snapshot_with_pools((1..=servers).map(|b| view(b, Some(b))).collect(), pools);
            let eligible: Vec<NodeId> = (2..=servers).map(node_id).collect();
            for rotation in 0..u64::from(servers) * 2 {
                let l = select_copies(&replica3(), &s, &eligible, node_id(1), rotation).unwrap();
                assert_eq!(l.policy.id, ProtectionPolicyId::Replica3Server1);
                assert_eq!(l.targets.len(), 3, "S={servers} p={pools} r={rotation}");
                let distinct: BTreeSet<ServerId> = target_servers(&l).into_iter().collect();
                assert_eq!(distinct.len(), 3, "S={servers} p={pools} r={rotation}");
                assert_eq!(l.targets[0].node, node_id(1));
            }
            // no layout is ever selected under the EC policy
            assert_eq!(
                select_copies(&ec4p2(), &s, &eligible, node_id(1), 0),
                Err(LayoutRefusal::UnsupportedPolicy)
            );
        }
    }
}

#[test]
fn the_rotation_is_the_design_3_3_rotation_over_sorted_servers() {
    // nodes listed out of server order: node 1 on server 1 (coordinator), node 2 on 4, node 3 on 2, node 4 on 3
    let s = snapshot(vec![
        view(2, Some(4)),
        view(1, Some(1)),
        view(4, Some(3)),
        view(3, Some(2)),
    ]);
    let eligible = [node_id(4), node_id(2), node_id(3), node_id(3)];
    let pick = |rotation| {
        target_servers(&select_copies(&replica3(), &s, &eligible, node_id(1), rotation).unwrap())
    };
    // sorted servers [1, 2, 3, 4]; start = rotation mod 4; the coordinator's server 1 is skipped
    assert_eq!(pick(0), vec![server(1), server(2), server(3)]);
    assert_eq!(pick(1), vec![server(1), server(2), server(3)]);
    assert_eq!(pick(2), vec![server(1), server(3), server(4)]);
    assert_eq!(pick(3), vec![server(1), server(4), server(2)]);
    assert_eq!(pick(4), pick(0));
    assert_eq!(pick(u64::MAX), pick(3)); // u64::MAX mod 4 = 3
}

#[test]
fn ct_top_46_select_copies_ignores_input_order_and_duplicates() {
    let a = snapshot(vec![
        view(1, Some(1)),
        view(2, Some(2)),
        view(3, Some(3)),
        view(4, Some(4)),
        view(5, Some(3)),
    ]);
    let mut b = a.clone();
    b.nodes.reverse();
    b.pools.reverse();
    let e1 = [node_id(2), node_id(3), node_id(4), node_id(5)];
    let e2 = [node_id(5), node_id(4), node_id(4), node_id(3), node_id(2)];
    for rotation in 0..10 {
        let x = select_copies(&replica3(), &a, &e1, node_id(1), rotation);
        assert_eq!(x, select_copies(&replica3(), &b, &e2, node_id(1), rotation));
        // server 3 holds nodes 3 and 5: its target is always the lower node ID
        for t in x.unwrap().targets {
            if t.server == server(3) {
                assert_eq!(t.node, node_id(3));
            }
        }
    }
}

#[test]
fn a_policy_that_is_not_strict_server_copies_is_unsupported() {
    let s = snapshot(vec![view(1, Some(1)), view(2, Some(2)), view(3, Some(3))]);
    let e = [node_id(2), node_id(3)];
    let mut p = replica3();
    p.domain = DomainLevel::Rack;
    assert_eq!(
        select_copies(&p, &s, &e, node_id(1), 0),
        Err(LayoutRefusal::UnsupportedPolicy)
    );
    let mut p = replica3();
    p.max_slots_per_domain = 2;
    assert_eq!(
        select_copies(&p, &s, &e, node_id(1), 0),
        Err(LayoutRefusal::UnsupportedPolicy)
    );
    let mut p = replica3();
    p.scheme = ProtectionScheme::Replicas { copies: 0 };
    assert_eq!(
        select_copies(&p, &s, &e, node_id(1), 0),
        Err(LayoutRefusal::UnsupportedPolicy)
    );
}

// --- S4.32 S1e: ec4p2-server1 and step 2 per policy ------------------------------------------------------------------

fn ec4p2_server1() -> ProtectionPolicy {
    ProtectionPolicy::catalogue(ProtectionPolicyId::Ec4p2Server1).unwrap()
}

/// Slots 0.. on `(node, pool)` pairs.
fn pooled_slots(at: &[(u8, u8)]) -> Vec<SlotTarget> {
    at.iter()
        .zip(0u8..)
        .map(|(&(b, p), index)| SlotTarget {
            index,
            node: node_id(b),
            pool: pool_of(b, p),
            node_epoch: NodePlacementEpoch::FIRST,
        })
        .collect()
}

#[test]
fn s1e_the_ec4p2_server1_catalogue_row() {
    let e = ec4p2_server1();
    assert_eq!(e.scheme, ProtectionScheme::Ec { k: 4, m: 2 });
    assert_eq!(
        (
            e.domain,
            e.tolerated_failures,
            e.min_distinct_domains,
            e.max_slots_per_domain
        ),
        (DomainLevel::Server, 1, 3, 2)
    );
    assert_eq!(e.label, PolicyLabel::NodeOnly);
    assert_eq!(e.reference().id.as_str(), "ec4p2-server1");
    assert_eq!(e.reference().revision, 1);
}

/// ALLOW: under `ec4p2-server1`, 2 + 2 + 2 pieces on 3 servers (distinct pools) and 2 + 1 + 1 + 1 + 1 on 5 pass.
#[test]
fn s1e_allow_two_pieces_per_server_on_distinct_pools() {
    let s = snapshot_with_pools((1..=5).map(|b| view(b, Some(b))).collect(), 2);
    let r = check(
        &ec4p2_server1(),
        &pooled_slots(&[(1, 0), (1, 1), (2, 0), (2, 1), (3, 0), (3, 1)]),
        &s,
    );
    assert_eq!(r.data, DataVerdict::Pass);
    assert_eq!(r.worst_case_loss, 2);
    let r = check(
        &ec4p2_server1(),
        &pooled_slots(&[(1, 0), (1, 1), (2, 0), (3, 0), (4, 0), (5, 0)]),
        &s,
    );
    assert_eq!(r.data, DataVerdict::Pass);
    // two nodes in one server, one piece each, are two pieces on that server: allowed at max 2
    let s = snapshot(vec![
        view(1, Some(1)),
        view(2, Some(1)),
        view(3, Some(2)),
        view(4, Some(2)),
        view(5, Some(3)),
        view(6, Some(3)),
    ]);
    let r = check(&ec4p2_server1(), &slots(&[1, 2, 3, 4, 5, 6]), &s);
    assert_eq!(r.data, DataVerdict::Pass);
}

/// DENY: 3 pieces on one server under `ec4p2-server1` (nv-stx3 LOW-1 restated per policy): too many for the server
/// and one loss removes 3 > m pieces.
#[test]
fn s1e_deny_three_pieces_on_one_server_under_ec4p2_server1() {
    let s = snapshot_with_pools((1..=4).map(|b| view(b, Some(b))).collect(), 3);
    let r = check(
        &ec4p2_server1(),
        &pooled_slots(&[(1, 0), (1, 1), (1, 2), (2, 0), (3, 0), (4, 0)]),
        &s,
    );
    assert_eq!(
        fails(&r.data),
        &[
            Infeasibility::TooManyPerDomain {
                server: server(1),
                slots: 3,
                max: 2
            },
            Infeasibility::LossExceedsParity { loss: 3, m: 2 },
        ]
    );
    // three nodes in one server, one piece each, are the same three pieces on one server
    let s = snapshot(vec![
        view(1, Some(1)),
        view(2, Some(1)),
        view(3, Some(1)),
        view(4, Some(2)),
        view(5, Some(3)),
        view(6, Some(4)),
    ]);
    let r = check(&ec4p2_server1(), &slots(&[1, 2, 3, 4, 5, 6]), &s);
    assert!(fails(&r.data).contains(&Infeasibility::TooManyPerDomain {
        server: server(1),
        slots: 3,
        max: 2
    }));
    assert!(!r.data_feasible());
}

/// DENY: two pieces on one pool are one slot, never two, under `ec4p2-server1`.
#[test]
fn s1e_deny_two_pieces_on_one_pool_under_ec4p2_server1() {
    let s = snapshot_with_pools((1..=3).map(|b| view(b, Some(b))).collect(), 2);
    let r = check(
        &ec4p2_server1(),
        &pooled_slots(&[(1, 0), (1, 0), (2, 0), (2, 1), (3, 0), (3, 1)]),
        &s,
    );
    assert_eq!(fails(&r.data), &[Infeasibility::SharedPool { index: 1 }]);
}

/// DENY: 2 slots on one server under each max-1 policy (nv-stx3 LOW-1 restated per policy; one test per policy for the
/// shared `server_id` case): the step 2 per-policy rule keeps the max-1 policies strict.
#[test]
fn s1e_deny_two_slots_on_one_server_under_every_max_1_policy() {
    // replica3-server1: nodes 2 and 3 share server 2
    let s = snapshot(vec![
        view(1, Some(1)),
        view(2, Some(2)),
        view(3, Some(2)),
        view(4, Some(3)),
    ]);
    let r = check(&replica3(), &slots(&[1, 2, 3]), &s);
    assert!(fails(&r.data).contains(&Infeasibility::SharedServer {
        server: server(2),
        slots: 2
    }));
    // ec4p2-server2: six slots on six nodes, nodes 6 and 7 share server 6
    let s = snapshot((1..=7).map(|b| view(b, Some(b.min(6)))).collect());
    let r = check(&ec4p2(), &slots(&[1, 2, 3, 4, 6, 7]), &s);
    assert!(fails(&r.data).contains(&Infeasibility::SharedServer {
        server: server(6),
        slots: 2
    }));
    assert!(fails(&r.data).contains(&Infeasibility::TooManyPerDomain {
        server: server(6),
        slots: 2,
        max: 1
    }));
    // and two pools of one node under ec4p2-server2
    let s = snapshot_with_pools((1..=6).map(|b| view(b, Some(b))).collect(), 2);
    let r = check(
        &ec4p2(),
        &pooled_slots(&[(1, 0), (1, 1), (2, 0), (3, 0), (4, 0), (5, 0)]),
        &s,
    );
    assert!(fails(&r.data).contains(&Infeasibility::SharedServer {
        server: server(1),
        slots: 2
    }));
}
