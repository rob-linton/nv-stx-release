//! S4.32 S5 part 3 (item 2): the bed `servers[]` W1 source feeds cross_server's resolution.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use std::sync::Arc;

use nv_stx_topology::layout::Case;
use nv_stx_types::id::{CommitId, NodeId, ServerId};

use super::{BedServers, peer_pool};
use crate::acceptor::peer_admitted::PeerAdmittedSet;
use crate::exec::cross_server::W1Source;

fn node(b: u8) -> NodeId {
    NodeId::from_bytes([b; 16]).unwrap()
}

fn server(b: u8) -> ServerId {
    ServerId::from_bytes([0x5E, b, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]).unwrap()
}

fn commit() -> CommitId {
    CommitId::from_bytes([0xC3; 16]).unwrap()
}

/// The coordinator node 1 on server 1 with pools 0x91..=0x96, peers `peers` (node, server), all admitted.
fn bed(peers: &[(u8, u8)]) -> BedServers {
    let admitted = Arc::new(PeerAdmittedSet::new(peers.iter().map(|(n, _)| node(*n))));
    let list: Vec<(NodeId, Option<ServerId>)> = peers
        .iter()
        .map(|(n, s)| (node(*n), Some(server(*s))))
        .collect();
    let b = BedServers::new(node(1), Some(server(1)), &list, admitted).expect("bound");
    let pools: Vec<[u8; 16]> = (0..6u8).map(|i| [0x91 + i; 16]).collect();
    b.note_own_pools(&pools);
    b
}

/// ALLOW (C3): the node and two peers on three labelled servers resolve to three copies on three distinct nodes and
/// servers, at policy.
#[test]
fn s432_s5_three_servers_from_labels_resolve_c3() {
    let b = bed(&[(2, 2), (3, 3)]);
    let p = b.view().expect("a bound view").resolve(commit()).unwrap();
    assert_eq!(p.case(), Case::C3, "{p:?}");
    assert!(!p.below_policy());
    assert_eq!(p.one_sync_holders(), 3);
    let servers: std::collections::BTreeSet<_> = p.slots().iter().map(|s| s.server).collect();
    assert_eq!(servers.len(), 3, "three servers");
    assert!(p.bound_copies());
}

/// D2: two labelled servers (both peers share one) resolve to copies on two servers, below policy; so does one peer
/// the 0x22 record no longer admits (it is no target, only two servers stay eligible).
#[test]
fn s432_s5_two_servers_from_labels_resolve_d2() {
    let b = bed(&[(2, 2), (3, 2)]);
    let p = b.view().unwrap().resolve(commit()).unwrap();
    assert_eq!(p.case(), Case::D2, "{p:?}");
    assert!(p.below_policy() && p.bound_copies());
    let b = bed(&[(2, 2), (3, 3)]);
    b.admitted.update(
        [node(2)]
            .into_iter()
            .collect::<std::collections::BTreeSet<_>>(),
    );
    let v = b.view().unwrap();
    assert_eq!(
        v.eligible,
        vec![node(2)],
        "the unadmitted peer is not eligible"
    );
    let p = v.resolve(commit()).unwrap();
    assert_eq!(p.case(), Case::D2, "{p:?}");
    assert!(
        p.slots().iter().all(|s| s.node != node(3)),
        "never a target"
    );
}

/// PRESERVE (U): no label anywhere builds no source, so the W1 pin has no bound view and every PUT takes main's path;
/// a half-labelled peer list builds none either.
#[test]
fn s432_s5_no_labels_build_no_source() {
    let admitted = Arc::new(PeerAdmittedSet::new([node(2)]));
    assert!(BedServers::new(node(1), None, &[(node(2), None)], Arc::clone(&admitted)).is_none());
    assert!(
        BedServers::new(node(1), Some(server(1)), &[(node(2), None)], admitted).is_none(),
        "half bound: no source"
    );
}

/// The synthetic peer pool is never one of the coordinator's and differs per peer.
#[test]
fn s432_s5_a_peer_pool_is_synthetic_and_distinct() {
    let a = peer_pool(&node(2));
    assert_ne!(a, peer_pool(&node(3)));
    assert_ne!(a, *node(2).as_bytes());
    assert_ne!(a, [0; 16]);
}

/// nv-stx7 MINOR: the start-up line names the W1 view's own target (an independent read through `view()`) when the
/// node's server is bound, and `"none"` when it is not (case U).
#[test]
fn startup_line_names_the_w1_views_cross_server_target() {
    let three = bed(&[(2, 2), (3, 3)]);
    let v = three.view().unwrap();
    assert_eq!(v.target.as_str(), "replica3-server1");
    assert_eq!(super::cross_server_target(true, true), v.target.as_str());
    assert_eq!(super::cross_server_target(true, false), "local-dev");
    assert_eq!(super::cross_server_target(false, true), "none");
    assert_eq!(super::cross_server_target(false, false), "none");
}
