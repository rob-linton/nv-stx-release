//! S4.32 S6e (c) part 1: the convert step's pure rules: where a data member's next copy goes ([`copy_to`]) and when a
//! stripe's parity may be retired ([`retire_ready`]). The staged conversion over real C4 targets, with its crash and
//! restart runs, is `exec::serve::drive_tests::peer_client_tests::s4e::s4f::s6e::convert`.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

use std::collections::BTreeSet;
use std::time::{Duration, Instant};

use nv_stx_errors::Deadline;
use nv_stx_format::locator::{RecordLocatorV1, encode_locator};
use nv_stx_metadata::authority::RecordDirectoryKey;
use nv_stx_metadata::records::record_directory::{
    Placement, ProtectionState, RecordDirectoryEntry, StripeRef,
};
use nv_stx_topology::placement::{
    NodeLifecycle, NodeView, OpaquePoolRef, PoolCapacityView, PoolState, ProtectionPolicyId,
    TopologySnapshot,
};
use nv_stx_types::generation::{ClusterEpoch, NodePlacementEpoch, TopologyGeneration};
use nv_stx_types::id::{BucketId, NodeId, RecordId, ServerId};
use nv_stx_types::name::ObjectKey;

use super::super::{ReprotectView, Unit, UnitRow};
use super::{Held, copy_to, retire_ready};

const S1: ProtectionPolicyId = ProtectionPolicyId::Ec4p2Server1;

fn node(b: u8) -> NodeId {
    NodeId::from_bytes([b; 16]).unwrap()
}

fn server(b: u8) -> ServerId {
    ServerId::from_bytes([0x50, b, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]).unwrap()
}

/// Pool `j` (1-based) of node `b`.
fn pool(b: u8, j: u8) -> [u8; 16] {
    let mut p = [b; 16];
    p[15] = 0xE0 + j;
    p
}

struct Facts {
    snapshot: TopologySnapshot,
    live: BTreeSet<NodeId>,
    absent: BTreeSet<NodeId>,
    eligible: Vec<NodeId>,
}

impl Facts {
    /// Nodes `nodes`, node `b` on `srv(b)`, each with pools 1 and 2, all Active, every node live and eligible.
    fn new(nodes: &[u8], srv: impl Fn(u8) -> Option<u8>) -> Self {
        Self {
            snapshot: TopologySnapshot {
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
                pools: nodes
                    .iter()
                    .flat_map(|&b| {
                        [1, 2].map(|j| PoolCapacityView {
                            pool: OpaquePoolRef::new(pool(b, j)),
                            node: node(b),
                            state: PoolState::Active,
                            usable_bytes: 1 << 40,
                            free_bytes: 1 << 40,
                        })
                    })
                    .collect(),
            },
            live: nodes.iter().map(|&b| node(b)).collect(),
            absent: BTreeSet::new(),
            eligible: nodes.iter().map(|&b| node(b)).collect(),
        }
    }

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
            multi_member: true,
            deadline: Deadline::after(Instant::now(), Duration::from_secs(10)),
            protocol_floor: 5,
        }
    }

    /// `placements` (node, pool) as the view reads them.
    fn held(&self, placements: &[(u8, u8)]) -> Vec<Held> {
        let v = self.view();
        placements
            .iter()
            .map(|&(b, j)| Held {
                node: node(b),
                pool: pool(b, j),
                server: v.server(&node(b)),
                live: v.placed_live(&node(b), &pool(b, j)),
            })
            .collect()
    }
}

/// The six rows of a stripe whose member `i` has the placements `shape[i]`, every row `Protected`.
fn unit(shape: &[&[(u8, u8)]]) -> Unit {
    Unit {
        rows: shape
            .iter()
            .enumerate()
            .map(|(i, placements)| {
                let mut id = [0x7C; 16];
                id[15] = i as u8;
                UnitRow {
                    key: RecordDirectoryKey {
                        bucket: BucketId::from_bytes([0xB0; 16]).unwrap(),
                        key: ObjectKey::from_wire_bytes(b"s6e/convert").unwrap(),
                        record: RecordId::from_bytes(id).unwrap(),
                    },
                    row: RecordDirectoryEntry {
                        record_id: id.to_vec(),
                        placements: placements
                            .iter()
                            .map(|&(b, j)| Placement {
                                node_id: vec![b; 16],
                                pool_id: pool(b, j).to_vec(),
                                locator: encode_locator(&RecordLocatorV1 {
                                    span_len: 100,
                                    offset: 4096,
                                    segment_generation: 1,
                                    pool_id: pool(b, j),
                                    allocation_id: [0xA0 ^ b; 16],
                                    segment_id: [0x5E; 16],
                                    prefix_crc: 0,
                                })
                                .unwrap()
                                .to_vec(),
                                ..Placement::default()
                            })
                            .collect(),
                        stripe: Some(StripeRef {
                            stripe_id: vec![0xEC; 16],
                            member_index: i as u32,
                            member_count: 6,
                        }),
                        protection_state: ProtectionState::Protected as i32,
                        ..RecordDirectoryEntry::default()
                    },
                    revision: 1,
                }
            })
            .collect(),
    }
}

/// ALLOW (DESIGN §3.7 step 4 (c)): a copy goes to a live eligible node on a server holding no LIVE copy of the member;
/// a server only an absent placement used is free. DENY: never this node, never a node the row already names, never an
/// unknown-server or absent node, never a server already holding a live copy; with none left, `None`.
#[test]
fn s432_s6e_convert_copy_target_rules() {
    let none = BTreeSet::new();
    // 3 servers, node 2 lost; node 4 a second node of server 1 (this node's)
    let f = Facts::new(&[1, 2, 3, 4], |b| Some(if b == 4 { 1 } else { b })).lose(2);
    let v = f.view();
    // member on this node (server 1): only server 3 is free (node 4 shares server 1)
    for r in 0..4 {
        let t = copy_to(&f.held(&[(1, 1)]), &none, (node(1), false), &v, r).unwrap();
        assert_eq!((t.node, t.server), (node(3), server(3)), "rotation {r}");
    }
    // a lost member (its one placement on the absent node 2): server 2 holds no live copy, but node 2 is absent and
    // never a target; servers 1 (via node 4, never node 1 = this node) and 3 are candidates
    let lost = f.held(&[(2, 1)]);
    let picks: BTreeSet<NodeId> = (0..4)
        .map(|r| copy_to(&lost, &none, (node(1), false), &v, r).unwrap().node)
        .collect();
    assert_eq!(picks, [node(3), node(4)].into_iter().collect());
    // once copied to node 3, the next copy is on server 1, node 4 only
    let t = copy_to(&f.held(&[(2, 1), (3, 1)]), &none, (node(1), false), &v, 7).unwrap();
    assert_eq!(t.node, node(4));
    // on two live servers already: nowhere new (server 2 is absent)
    assert_eq!(
        copy_to(
            &f.held(&[(2, 1), (3, 1), (4, 1)]),
            &none,
            (node(1), false),
            &v,
            0
        ),
        None
    );
    // node 4 with an unknown server: never a target, so the lost member's second copy has none
    let fu = Facts::new(&[1, 2, 3, 4], |b| (b != 4).then_some(b)).lose(2);
    assert_eq!(
        copy_to(
            &fu.held(&[(2, 1), (3, 1)]),
            &none,
            (node(1), false),
            &fu.view(),
            0
        ),
        None,
        "an unknown server is never a target, nor is this node"
    );
    // a pool holding no placement of the stripe is preferred on the chosen node
    let used: BTreeSet<[u8; 16]> = [pool(3, 1)].into_iter().collect();
    let t = copy_to(&f.held(&[(1, 1)]), &used, (node(1), false), &v, 0).unwrap();
    assert_eq!(t.pool, pool(3, 2));
}

/// S4.32 S6e (c) part 2 (XO rulings of 24 November 2026): with this node's local write, its OWN server is a candidate
/// when no peer node of it qualifies, through one of its own Active pools by the peer rule.
/// - ALLOW: one node per server, a lost member already copied to server 3: its second copy goes to this node (node 1),
///   on its lowest pool holding no placement of the stripe, else (every pool holds another member's record) its
///   lowest Active pool; the first copy's rotation spreads over both survivors.
/// - PRESERVE: a peer node of this node's server (node 4) is still taken first; without the local write, nothing.
/// - DENY: every pool of this node not Active (Failed), or this node already holding a placement of the member (a
///   second copy of one member on one pool or node), or this node not a ready member: no target.
#[test]
fn s432_s6e_convert_copy_target_local_rules() {
    let none = BTreeSet::new();
    let f = Facts::new(&[1, 2, 3], Some).lose(2);
    let v = f.view();
    let lost_once = f.held(&[(2, 1), (3, 1)]);
    // ALLOW: the only candidate left is this node's own server, through its own pool
    let t = copy_to(&lost_once, &none, (node(1), true), &v, 5).unwrap();
    assert_eq!((t.node, t.server, t.pool), (node(1), server(1), pool(1, 1)));
    let busy: BTreeSet<[u8; 16]> = [pool(1, 1)].into_iter().collect();
    assert_eq!(
        copy_to(&lost_once, &busy, (node(1), true), &v, 5).map(|t| t.pool),
        Some(pool(1, 2)),
        "a pool holding no placement of the stripe"
    );
    let picks: BTreeSet<NodeId> = (0..4)
        .map(|r| {
            copy_to(&f.held(&[(2, 1)]), &none, (node(1), true), &v, r)
                .unwrap()
                .node
        })
        .collect();
    assert_eq!(picks, [node(1), node(3)].into_iter().collect(), "rotation");
    // PRESERVE: without the local write, the gap of part 1
    assert_eq!(copy_to(&lost_once, &none, (node(1), false), &v, 5), None);
    // PRESERVE: a peer node of this node's server first
    let f4 = Facts::new(&[1, 2, 3, 4], |b| Some(if b == 4 { 1 } else { b })).lose(2);
    let t = copy_to(
        &f4.held(&[(2, 1), (3, 1)]),
        &none,
        (node(1), true),
        &f4.view(),
        5,
    )
    .unwrap();
    assert_eq!(t.node, node(4));
    // ALLOW: both own pools hold another member's record: the lowest of them (counted per server)
    let full: BTreeSet<[u8; 16]> = [pool(1, 1), pool(1, 2)].into_iter().collect();
    assert_eq!(
        copy_to(&lost_once, &full, (node(1), true), &v, 5).map(|t| (t.node, t.pool)),
        Some((node(1), pool(1, 1))),
        "no free pool: a pool holding another member's record"
    );
    // the free pool is not Active: the other, though it holds another member's record
    let mut failed = Facts::new(&[1, 2, 3], Some).lose(2);
    for p in failed.snapshot.pools.iter_mut() {
        if p.node == node(1) && *p.pool.as_bytes() == pool(1, 2) {
            p.state = PoolState::Failed;
        }
    }
    assert_eq!(
        copy_to(&lost_once, &busy, (node(1), true), &failed.view(), 5).map(|t| t.pool),
        Some(pool(1, 1)),
        "never a Failed pool"
    );
    // DENY: every own pool Failed
    let mut all_failed = Facts::new(&[1, 2, 3], Some).lose(2);
    for p in all_failed.snapshot.pools.iter_mut() {
        if p.node == node(1) {
            p.state = PoolState::Failed;
        }
    }
    assert_eq!(
        copy_to(&lost_once, &none, (node(1), true), &all_failed.view(), 5),
        None,
        "every own pool Failed"
    );
    // DENY: this node already named by the member's row (its placement on a Failed pool is not live, still named)
    let named = failed.held(&[(1, 2), (3, 1)]);
    assert!(
        !named[0].live,
        "a placement on a Failed pool is not live (M2)"
    );
    assert_eq!(
        copy_to(&named, &none, (node(1), true), &failed.view(), 5),
        None
    );
    // DENY: this node draining
    let mut draining = Facts::new(&[1, 2, 3], Some).lose(2);
    draining.snapshot.nodes[0].lifecycle = NodeLifecycle::Draining;
    assert_eq!(
        copy_to(&lost_once, &none, (node(1), true), &draining.view(), 5),
        None
    );
}

/// ALLOW: the parity may be retired once every data member is on two distinct LIVE servers: field 16 distinct 2,
/// tolerating 1, below policy. DENY: a data member on one live server only (its other placement on the absent node,
/// still listed: never counted), a pinned parity record, or parity already Retiring.
#[test]
fn s432_s6e_convert_retire_needs_every_data_member_on_two_live_servers() {
    let f = Facts::new(&[1, 2, 3, 4], |b| Some(if b == 4 { 1 } else { b })).lose(2);
    let done: [&[(u8, u8)]; 6] = [
        &[(1, 1), (3, 1)],
        &[(1, 2), (3, 2)],
        &[(2, 1), (4, 1), (3, 1)],
        &[(2, 2), (3, 2), (4, 2)],
        &[(3, 1)],
        &[(3, 2)],
    ];
    let cov = retire_ready(S1, &unit(&done), &f.view()).expect("ready");
    assert!(cov.below_policy);
    assert_eq!((cov.distinct_servers, cov.tolerated_servers), (2, 1));
    // member 3's second copy only on the absent node 2: one live server
    let mut short = done;
    short[3] = &[(2, 2), (3, 2)];
    assert!(
        retire_ready(S1, &unit(&short), &f.view()).is_err(),
        "member 3 short"
    );
    // two placements on ONE server (nodes 1 and 4 share server 1) are one live server
    let mut one_server = done;
    one_server[0] = &[(1, 1), (4, 1)];
    assert!(
        retire_ready(S1, &unit(&one_server), &f.view()).is_err(),
        "one server"
    );
    // S6e (c) M2: a copy on a live node whose pool is Failed is not live: member 0 on one live server, refused
    let mut failed = Facts::new(&[1, 2, 3, 4], |b| Some(if b == 4 { 1 } else { b })).lose(2);
    for p in failed.snapshot.pools.iter_mut() {
        if p.node == node(3) && *p.pool.as_bytes() == pool(3, 1) {
            p.state = PoolState::Failed;
        }
    }
    let mut on_failed = done;
    on_failed[0] = &[(1, 1), (3, 1)];
    on_failed[1] = &[(1, 2), (3, 2)];
    assert!(
        retire_ready(S1, &unit(&on_failed), &failed.view()).is_err(),
        "a copy on a Failed pool"
    );
    // and absent from the snapshot
    let mut gone = Facts::new(&[1, 2, 3, 4], |b| Some(if b == 4 { 1 } else { b })).lose(2);
    gone.snapshot
        .pools
        .retain(|p| *p.pool.as_bytes() != pool(3, 1));
    assert!(
        retire_ready(S1, &unit(&on_failed), &gone.view()).is_err(),
        "a copy on a pool absent from the snapshot"
    );
    let mut pinned = unit(&done);
    pinned.rows[4].row.pin_count_hint = 1;
    assert!(
        retire_ready(S1, &pinned, &f.view()).is_err(),
        "pinned parity"
    );
    let mut retired = unit(&done);
    for r in &mut retired.rows[4..] {
        r.row.protection_state = ProtectionState::Retiring as i32;
        r.row.retiring_since_ts = Some(1);
    }
    assert!(
        retire_ready(S1, &retired, &f.view()).is_err(),
        "already converted"
    );
    // half the parity Retiring is no stripe the step knows
    retired.rows[5].row.protection_state = ProtectionState::Protected as i32;
    retired.rows[5].row.retiring_since_ts = None;
    assert!(
        retire_ready(S1, &retired, &f.view()).is_err(),
        "half retired"
    );
}
