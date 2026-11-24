//! S4.32 S6r part 1: the re-protect core's scope, owner and copy-target rules (DESIGN §3.7 step 4).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use std::collections::BTreeSet;
use std::time::{Duration, Instant};

use nv_stx_errors::Deadline;
use nv_stx_metadata::records::record_directory::{
    Placement, ProtectionCoverage, RecordDirectoryEntry,
};
use nv_stx_topology::placement::{
    NodeLifecycle, NodeView, OpaquePoolRef, PoolCapacityView, PoolState, TopologySnapshot,
};
use nv_stx_types::generation::{ClusterEpoch, NodePlacementEpoch, TopologyGeneration};
use nv_stx_types::id::{NodeId, ServerId};

use super::{CopyTarget, ReprotectView, Scope, copy_target, holders, owner, scope};

fn node(b: u8) -> NodeId {
    NodeId::from_bytes([b; 16]).unwrap()
}

fn server(b: u8) -> ServerId {
    ServerId::from_bytes([0x50, b, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]).unwrap()
}

/// Nodes `nodes`, node `b` on server `srv(b)` (`None`: unbound).
fn snapshot(nodes: &[u8], srv: impl Fn(u8) -> Option<u8>) -> TopologySnapshot {
    TopologySnapshot {
        generation: TopologyGeneration::new(9).unwrap(),
        cluster_epoch: ClusterEpoch::FIRST,
        nodes: nodes
            .iter()
            .map(|&b| NodeView {
                node: node(b),
                lifecycle: NodeLifecycle::Member,
                instance_ready: true,
                placement_epoch: NodePlacementEpoch::FIRST,
                server: srv(b).map(server),
            })
            .collect(),
        pools: Vec::new(),
    }
}

fn row(on: &[u8], coverage: Option<bool>) -> RecordDirectoryEntry {
    RecordDirectoryEntry {
        placements: on
            .iter()
            .map(|&b| Placement {
                node_id: vec![b; 16],
                pool_id: vec![b; 16],
                ..Placement::default()
            })
            .collect(),
        coverage: coverage.map(|below_policy| ProtectionCoverage {
            below_policy,
            ..ProtectionCoverage::default()
        }),
        ..RecordDirectoryEntry::default()
    }
}

fn set(of: &[u8]) -> BTreeSet<NodeId> {
    of.iter().map(|&b| node(b)).collect()
}

struct World {
    snapshot: TopologySnapshot,
    live: BTreeSet<NodeId>,
    absent: BTreeSet<NodeId>,
    eligible: Vec<NodeId>,
    multi: bool,
}

impl World {
    /// Nodes 1..=n, each on its own server (node b on server b), all live and eligible.
    fn new(n: u8) -> Self {
        let all: Vec<u8> = (1..=n).collect();
        Self {
            snapshot: snapshot(&all, Some),
            live: set(&all),
            absent: BTreeSet::new(),
            eligible: all.iter().map(|&b| node(b)).collect(),
            multi: n > 1,
        }
    }

    /// Node `b` is protection-absent: not live, not eligible.
    fn lose(mut self, b: u8) -> Self {
        self.live.remove(&node(b));
        self.absent.insert(node(b));
        self.eligible.retain(|n| *n != node(b));
        self
    }

    fn view(&self) -> ReprotectView<'_> {
        ReprotectView {
            snapshot: &self.snapshot,
            live: &self.live,
            absent: &self.absent,
            eligible: &self.eligible,
            multi_member: self.multi,
            deadline: Deadline::after(Instant::now(), Duration::from_secs(10)),
            protocol_floor: 5,
        }
    }
}

#[test]
fn s432_s6r_scope_placement_on_an_absent_member_wins_over_the_stored_field() {
    let w = World::new(4).lose(3);
    // stored below_policy false (published before the loss), yet a placement is on node 3: in scope (S6.23 Q2)
    assert_eq!(
        scope(&row(&[1, 2, 3], Some(false)), &w.view()),
        Scope::OnAbsent(set(&[3]))
    );
    assert_eq!(scope(&row(&[1, 2, 4], Some(false)), &w.view()), Scope::Out);
    assert_eq!(
        scope(&row(&[1, 2], Some(true)), &w.view()),
        Scope::BelowPolicy
    );
}

#[test]
fn s432_s6r_scope_fieldless_rows_only_on_a_multi_member_cluster() {
    let multi = World::new(3);
    assert_eq!(scope(&row(&[1], None), &multi.view()), Scope::Fieldless);
    let single = World::new(1);
    assert_eq!(scope(&row(&[1], None), &single.view()), Scope::Out);
}

#[test]
fn s432_s6r_owner_is_the_lowest_live_holder_by_server_id_not_node_id() {
    // node 1 on server 9, node 2 on server 5, node 3 on server 7: server order is 2, 3, 1
    let mut w = World::new(3);
    w.snapshot = snapshot(&[1, 2, 3], |b| Some([9, 5, 7][usize::from(b - 1)]));
    assert_eq!(owner(&row(&[1, 2, 3], None), &w.view()), Some(node(2)));
    // the lowest holder lost: the next live one owns it; an absent holder never owns
    let w = w.lose(2);
    assert_eq!(owner(&row(&[1, 2, 3], None), &w.view()), Some(node(3)));
}

#[test]
fn s432_s6r_owner_orders_unbound_holders_last_and_none_when_no_holder_is_live() {
    let mut w = World::new(3);
    w.snapshot = snapshot(&[1, 2, 3], |b| (b != 1).then_some(b));
    assert_eq!(
        owner(&row(&[1, 3], None), &w.view()),
        Some(node(3)),
        "unbound node 1 orders after bound node 3"
    );
    let w = World::new(3).lose(1).lose(2);
    assert_eq!(owner(&row(&[1, 2], None), &w.view()), None);
}

#[test]
fn s432_s6r_copy_target_is_a_live_eligible_non_holder_on_a_free_server() {
    // C3 on 1,2,3; node 3 lost; nodes 4 and 5 free: one of them, on its own server
    let w = World::new(5).lose(3);
    let t = copy_target(&row(&[1, 2, 3], Some(false)), &w.view()).unwrap();
    assert!([4, 5].map(node).contains(&t.node), "{t:?}");
    assert_eq!(
        Some(t.server),
        w.snapshot.node(&t.node).and_then(|n| n.server)
    );
}

#[test]
fn s432_s6r_copy_targets_rotate_per_row_and_spread_over_the_free_servers() {
    // 64 servers; every row held on 1, 2, 3 and node 3 lost: 61 free servers (4..=64)
    let w = World::new(64).lose(3);
    let mut seen = BTreeSet::new();
    for i in 0..400u32 {
        let mut r = row(&[1, 2, 3], Some(false));
        r.record_id = i.to_be_bytes().repeat(4);
        let t = copy_target(&r, &w.view()).unwrap();
        assert!(![1, 2, 3].map(node).contains(&t.node), "{t:?}");
        assert_eq!(
            copy_target(&r, &w.view()),
            Some(t),
            "the same row always picks the same target"
        );
        seen.insert(t.server);
    }
    // a lowest-first pick would use one server (pilot review HIGH-1); the rotation reaches most of the 61
    assert!(seen.len() >= 40, "{} distinct targets", seen.len());
}

#[test]
fn s432_s6r_copy_target_never_on_a_live_holders_server_an_unbound_node_or_an_ineligible_one() {
    let mut w = World::new(5).lose(3);
    // node 4 shares server 1 with holder node 1; node 5 is unbound: no target
    w.snapshot = snapshot(&[1, 2, 3, 4, 5], |b| match b {
        4 => Some(1),
        5 => None,
        b => Some(b),
    });
    assert_eq!(copy_target(&row(&[1, 2, 3], Some(false)), &w.view()), None);
    // a live node outside the eligible set is never a target
    let mut w = World::new(4).lose(3);
    w.eligible.retain(|n| *n != node(4));
    assert_eq!(copy_target(&row(&[1, 2, 3], Some(false)), &w.view()), None);
}

#[test]
fn s432_s6r_copy_target_may_reuse_the_server_only_an_absent_holder_used() {
    // node 3 (server 3) lost; node 4 sits on server 3 too: that server holds no live copy any more
    let mut w = World::new(4).lose(3);
    w.snapshot = snapshot(&[1, 2, 3, 4], |b| Some(if b == 4 { 3 } else { b }));
    assert_eq!(
        copy_target(&row(&[1, 2, 3], Some(false)), &w.view()),
        Some(CopyTarget {
            node: node(4),
            server: server(3)
        })
    );
}

#[test]
fn s432_s6r_a_placement_whose_node_id_does_not_decode_names_no_holder() {
    let mut r = row(&[1, 2], None);
    r.placements[1].node_id = vec![0; 3];
    assert_eq!(holders(&r), vec![node(1)]);
}

#[test]
fn s432_s6r_eligible_pools_are_active_pools_on_eligible_live_nodes_only() {
    let mut w = World::new(4).lose(3);
    w.eligible.retain(|n| *n != node(4));
    let pool = |b: u8, p: u8, state: PoolState| PoolCapacityView {
        pool: OpaquePoolRef::new([b, p, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]),
        node: node(b),
        state,
        usable_bytes: 1 << 40,
        free_bytes: 1 << 40,
    };
    w.snapshot.pools = vec![
        pool(1, 0, PoolState::Active),
        pool(1, 1, PoolState::Draining), // not writable
        pool(2, 0, PoolState::Active),
        pool(3, 0, PoolState::Active), // node 3 absent
        pool(4, 0, PoolState::Active), // node 4 live but not eligible
    ];
    let got: Vec<(NodeId, OpaquePoolRef)> = w.view().eligible_pools();
    assert_eq!(
        got,
        vec![
            (
                node(1),
                OpaquePoolRef::new([1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1])
            ),
            (
                node(2),
                OpaquePoolRef::new([2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1])
            ),
        ]
    );
}
