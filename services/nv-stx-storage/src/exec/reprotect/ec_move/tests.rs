//! S4.32 S6e (b): the EC move step's pure rules: which member moves where ([`move_choice`]) and when the step applies.
//! The staged move over real C4 targets is `exec::serve::drive_tests::peer_client_tests::s4e::s4f::s6e::moves`.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::{Duration, Instant};

use nv_stx_errors::Deadline;
use nv_stx_format::locator::{RecordLocatorV1, encode_locator};
use nv_stx_metadata::authority::RecordDirectoryKey;
use nv_stx_metadata::records::record_directory::{Placement, RecordDirectoryEntry, StripeRef};
use nv_stx_topology::placement::{
    NodeLifecycle, NodeView, OpaquePoolRef, PoolCapacityView, PoolState, ProtectionPolicyId,
    TopologySnapshot,
};
use nv_stx_types::generation::{ClusterEpoch, NodePlacementEpoch, TopologyGeneration};
use nv_stx_types::id::{AllocationId, BucketId, NodeId, RecordId, ServerId};
use nv_stx_types::name::ObjectKey;

use super::super::ec_rebuild::{Member, PieceFuture, RebuildIo, RebuildTarget};
use super::super::{ReprotectStep, ReprotectView, Unit, UnitRow};
use super::{EcMove, Move, move_choice};
use crate::exec::peer_client::ec::{PeerEcStager, PiecePlan};

const S1: ProtectionPolicyId = ProtectionPolicyId::Ec4p2Server1;
const S2: ProtectionPolicyId = ProtectionPolicyId::Ec4p2Server2;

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

/// The cluster as the pass sees it: nodes `nodes`, node `b` on `srv(b)`, each with pools 1 and 2, all Active.
struct Facts {
    snapshot: TopologySnapshot,
    live: BTreeSet<NodeId>,
    absent: BTreeSet<NodeId>,
    eligible: Vec<NodeId>,
}

impl Facts {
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

    /// Node `b` is protection-absent: not live, not eligible.
    fn lose(mut self, b: u8) -> Self {
        self.live.remove(&node(b));
        self.absent.insert(node(b));
        self.eligible.retain(|n| *n != node(b));
        self
    }

    /// Node `b` is live but not eligible (draining, breaker open).
    fn ineligible(mut self, b: u8) -> Self {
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
}

/// E3 at S = 3: 2, 2, 2 (members 0, 1 on node 1; 2, 3 on node 2; 4, 5 on node 3).
const E3: [(u8, u8); 6] = [(1, 1), (1, 2), (2, 1), (2, 2), (3, 1), (3, 2)];
/// E3 at S = 4: 2, 2, 1, 1.
const E3_4: [(u8, u8); 6] = [(1, 1), (1, 2), (2, 1), (2, 2), (3, 1), (4, 1)];
/// One member per server on six servers.
const E6: [(u8, u8); 6] = [(1, 1), (2, 1), (3, 1), (4, 1), (5, 1), (6, 1)];

fn members(shape: &[(u8, u8)], f: &Facts) -> Vec<Member> {
    let v = f.view();
    shape
        .iter()
        .map(|&(b, j)| Member {
            node: node(b),
            pool: pool(b, j),
            allocation: AllocationId::from_bytes([0xA0 ^ b; 16]).unwrap(),
            server: v.server(&node(b)),
            live: v.is_live(&node(b)),
        })
        .collect()
}

fn choice(
    shape: &[(u8, u8)],
    f: &Facts,
    me: u8,
    target: ProtectionPolicyId,
    rot: u64,
) -> Option<Move> {
    move_choice(
        &members(shape, f),
        2,
        (S1, target),
        node(me),
        &f.view(),
        |_| rot,
    )
}

/// ALLOW (DESIGN §3.7 step 4 (b), E3 to E6): E3 on 3 servers (2, 2, 2) after the cluster grew to 6 servers. The owner's
/// own member moves first (local bytes, one transfer), onto one of the three empty servers by the rotation (each of
/// them reached by some rotation, never this node, never a server holding a member). With the owner holding one member,
/// a member of the most loaded server moves (to be fetched), its lowest index.
#[test]
fn s432_s6e_move_choice_local_first_onto_an_empty_server_by_rotation() {
    let f = Facts::new(&[1, 2, 3, 4, 5, 6], Some);
    let mut reached = BTreeSet::new();
    for rot in 0..6 {
        let mv = choice(&E3, &f, 1, S2, rot).expect("a move");
        assert!(mv.member < 2, "the owner's own member: {mv:?}");
        assert!([4, 5, 6].map(node).contains(&mv.target.node), "{mv:?}");
        assert_eq!(mv.target.server, server(mv.target.node.as_bytes()[0]));
        reached.insert(mv.target.node);
    }
    assert_eq!(
        reached.len(),
        3,
        "the rotation spreads moves over every empty server"
    );
    // the owner on node 3: its own members (4, 5) move first
    let mv = choice(&E3, &f, 3, S2, 0).unwrap();
    assert_eq!(mv.member, 4);
    // the owner holds one member (2, 2, 1, 1 on 4 of 6 servers, owner node 3): the lowest member of a doubled server
    let mv = choice(&E3_4, &f, 3, S2, 0).unwrap();
    assert_eq!(mv.member, 0, "fetched from a doubled server");
    assert!([5, 6].map(node).contains(&mv.target.node), "{mv:?}");
    // ALLOW (rebalance onto a joined server at S = 5, target ec4p2-server1): one move off a doubled server
    let f5 = Facts::new(&[1, 2, 3, 4, 5], Some);
    let mv = choice(&E3_4, &f5, 1, S1, 7).unwrap();
    assert!(mv.member < 2);
    assert_eq!(
        mv.target,
        RebuildTarget {
            node: node(5),
            server: server(5),
            pool: pool(5, 0x01),
        },
        "the joined server's lowest pool"
    );
}

/// DENY: no move when none improves the spread: no server holds two members (E6, even with a seventh server), no
/// server holds none (2, 2, 1, 1 at S = 4), a member is lost (that stripe is (a)'s), the only empty server's node is
/// absent, not eligible, unbound (an unknown server is never a target), or this node.
#[test]
fn s432_s6e_move_choice_never_worse_or_equal_never_lost_never_unusable_target() {
    let f7 = Facts::new(&[1, 2, 3, 4, 5, 6, 7], Some);
    assert_eq!(choice(&E6, &f7, 1, S2, 0), None, "already one per server");
    let f4 = Facts::new(&[1, 2, 3, 4], Some);
    assert_eq!(choice(&E3_4, &f4, 1, S1, 0), None, "no empty server");
    let lost = Facts::new(&[1, 2, 3, 4, 5], Some).lose(4);
    assert_eq!(choice(&E3_4, &lost, 1, S1, 0), None, "a lost member: (a)'s");
    let absent = Facts::new(&[1, 2, 3, 4, 5], Some).lose(5);
    assert_eq!(
        choice(&E3_4, &absent, 1, S1, 0),
        None,
        "the empty server absent"
    );
    let off = Facts::new(&[1, 2, 3, 4, 5], Some).ineligible(5);
    assert_eq!(
        choice(&E3_4, &off, 1, S1, 0),
        None,
        "the empty server not eligible"
    );
    let unbound = Facts::new(&[1, 2, 3, 4, 5], |b| (b != 5).then_some(b));
    assert_eq!(
        choice(&E3_4, &unbound, 1, S1, 0),
        None,
        "an unknown server is never a target"
    );
    // the step's own node is never a target: node 5 as `me` (a hypothetical owner off the stripe)
    let f5 = Facts::new(&[1, 2, 3, 4, 5], Some);
    assert_eq!(choice(&E3_4, &f5, 5, S1, 0), None, "never this node");
    // a member with no known server: nothing is counted
    let f = Facts::new(&[1, 2, 3, 4, 5], |b| (b != 4).then_some(b));
    assert_eq!(
        choice(&E3_4, &f, 1, S1, 0),
        None,
        "a member's server unknown"
    );
}

/// An IO the pure tests never reach: `applies` and a refused `stage` read, stage and allocate nothing.
struct NoIo;

impl RebuildIo for NoIo {
    fn read<'a>(&'a self, _: &'a Unit, _: usize, _: Deadline) -> PieceFuture<'a> {
        panic!("a member read")
    }
    fn staging_lease(&self, _: &Unit) -> Option<nv_stx_types::id::StagingLeaseId> {
        panic!("a lease read")
    }
    fn allocation(&self, _: &Unit, _: &NodeId, _: &[u8; 16]) -> Option<AllocationId> {
        panic!("an allocation read")
    }
    fn stager(&self, _: &Unit, _: PiecePlan) -> Option<PeerEcStager<'static>> {
        panic!("a stage")
    }
}

/// The six member rows of `shape`.
fn unit(shape: &[(u8, u8)]) -> Unit {
    Unit {
        rows: shape
            .iter()
            .enumerate()
            .map(|(i, &(b, j))| {
                let mut id = [0x7F; 16];
                id[15] = i as u8;
                let locator = encode_locator(&RecordLocatorV1 {
                    span_len: 100,
                    offset: 4096,
                    segment_generation: 1,
                    pool_id: pool(b, j),
                    allocation_id: [0xA0 ^ b; 16],
                    segment_id: [0x5E; 16],
                    prefix_crc: 0,
                })
                .unwrap();
                UnitRow {
                    key: RecordDirectoryKey {
                        bucket: BucketId::from_bytes([0xB0; 16]).unwrap(),
                        key: ObjectKey::from_wire_bytes(b"s6e/move").unwrap(),
                        record: RecordId::from_bytes(id).unwrap(),
                    },
                    row: RecordDirectoryEntry {
                        record_id: id.to_vec(),
                        placements: vec![Placement {
                            node_id: vec![b; 16],
                            pool_id: pool(b, j).to_vec(),
                            locator: locator.to_vec(),
                            ..Placement::default()
                        }],
                        stripe: Some(StripeRef {
                            stripe_id: vec![0xEC; 16],
                            member_index: i as u32,
                            member_count: 6,
                        }),
                        ..RecordDirectoryEntry::default()
                    },
                    revision: 1,
                }
            })
            .collect(),
    }
}

fn step(me: u8, target: ProtectionPolicyId) -> EcMove {
    EcMove::new(node(me), (S1, target), Arc::new(NoIo) as Arc<dyn RebuildIo>)
}

/// ALLOW: E3 on 3 of 6 servers applies under `ec4p2-server2`. DENY: with no empty server, a lost member, or a unit that
/// is not one whole stripe, the step does not apply and a stage of it is refused before any read or stage (the IO
/// panics if reached).
#[test]
fn s432_s6e_move_applies_only_to_a_whole_live_stripe_with_an_empty_server() {
    let f6 = Facts::new(&[1, 2, 3, 4, 5, 6], Some);
    let u = unit(&E3);
    assert!(step(1, S2).applies(&u, &f6.view()));
    assert_eq!(step(1, S2).kind(), super::super::StepKind::EcMove);
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let refused = |s: &EcMove, f: &Facts, u: &Unit, what: &str| {
        assert!(!s.applies(u, &f.view()), "{what}: applies");
        let v = f.view();
        let e = rt.block_on(s.stage(u, &v)).expect_err(what);
        assert_eq!(e.code(), nv_stx_errors::io::IO_ADMISSION_REJECTED, "{what}");
    };
    refused(
        &step(1, S2),
        &Facts::new(&[1, 2, 3], Some),
        &u,
        "no empty server",
    );
    refused(
        &step(1, S2),
        &f6.ineligible(4).ineligible(5).ineligible(6),
        &u,
        "no eligible empty server",
    );
    let f6 = Facts::new(&[1, 2, 3, 4, 5, 6], Some);
    refused(
        &step(1, S2),
        &Facts::new(&[1, 2, 3, 4, 5, 6], Some).lose(3),
        &u,
        "a lost member",
    );
    refused(&step(1, S2), &f6, &unit(&E6), "already one per server");
    let mut short = u.clone();
    short.rows.pop();
    refused(&step(1, S2), &f6, &short, "not a whole stripe");
}
