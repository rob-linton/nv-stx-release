//! S4.32 S6e (a): the EC rebuild step's pure rules: the target rule ([`rebuild_target`]), the regeneration of a lost
//! member's bytes ([`regenerate`]) and when the step applies. The staged rebuild over real C4 targets is
//! `exec::serve::drive_tests::peer_client_tests::s4e::s4f::s6e`.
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
use nv_stx_object_io::pipeline::ec::CoderBufs;
use nv_stx_topology::placement::{
    NodeLifecycle, NodeView, OpaquePoolRef, PoolCapacityView, PoolState, ProtectionPolicyId,
    TopologySnapshot,
};
use nv_stx_types::generation::{ClusterEpoch, NodePlacementEpoch, TopologyGeneration};
use nv_stx_types::id::{AllocationId, BucketId, NodeId, RecordId, ServerId};
use nv_stx_types::name::ObjectKey;

use super::super::{ReprotectStep, ReprotectView, Unit, UnitRow};
use super::{EcRebuild, Member, PieceFuture, RebuildIo, RebuildTarget, rebuild_target, regenerate};
use crate::exec::peer_client::ec::{PeerEcStager, PiecePlan};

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

/// The E3 stripe of these tests, 2, 2, 1, 1 over servers 1..4: members 0, 1 on node 1 (pools 1, 2), 2, 3 on node 2,
/// 4 on node 3's pool 1, 5 on node 4's pool 1.
const E3: [(u8, u8); 6] = [(1, 1), (1, 2), (2, 1), (2, 2), (3, 1), (4, 1)];

fn members(f: &Facts) -> Vec<Member> {
    let v = f.view();
    E3.iter()
        .map(|&(b, j)| Member {
            node: node(b),
            pool: pool(b, j),
            allocation: AllocationId::from_bytes([0xA0 ^ b; 16]).unwrap(),
            server: v.server(&node(b)),
            live: v.is_live(&node(b)),
        })
        .collect()
}

fn target(b: u8, j: u8) -> RebuildTarget {
    RebuildTarget {
        node: node(b),
        server: server(b),
        pool: pool(b, j),
    }
}

/// ALLOW (DESIGN §3.7 step 4 (a): "a new server first, else a distinct pool on a survivor"): with server 4's only node
/// absent, no new server exists, so the lost member goes to the spare pool of the other one-member survivor (node 3's
/// pool 2: 2, 2, 2), never the absent node's own spare pool, never a pool a member holds. With a fifth server up, the
/// new server is chosen over that spare.
#[test]
fn s432_s6e_target_a_new_server_first_else_a_survivors_spare_within_the_cap() {
    let f = Facts::new(&[1, 2, 3, 4], Some).lose(4);
    let m = members(&f);
    for rotation in [0, 1, 7, u64::MAX] {
        assert_eq!(
            rebuild_target(&m, 5, 2, node(1), &f.view(), rotation),
            Some(target(3, 2)),
            "the survivor's spare pool, the only one within the cap"
        );
    }
    let f = Facts::new(&[1, 2, 3, 4, 5], Some).lose(4);
    let m = members(&f);
    assert_eq!(
        rebuild_target(&m, 5, 2, node(1), &f.view(), 3),
        Some(target(5, 1)),
        "a new server is preferred over a survivor's spare"
    );
}

/// DENY (SEAM-11 INV-TOP-04/05/08): the target is never this node (its member would not be a C4 stage), never a node
/// whose server is unknown, never an absent node, and never a server already at the cap: with node 3 the step's own
/// node, or a policy of one member per server (`ec4p2-server2`), there is no target at all; a fifth node with no
/// bound server is never one.
#[test]
fn s432_s6e_target_never_me_never_unknown_server_never_absent_never_over_cap() {
    let f = Facts::new(&[1, 2, 3, 4], Some).lose(4);
    let m = members(&f);
    assert_eq!(
        rebuild_target(&m, 5, 2, node(3), &f.view(), 0),
        None,
        "this node is never a target"
    );
    assert_eq!(
        rebuild_target(&m, 5, 1, node(1), &f.view(), 0),
        None,
        "every survivor is at the cap of one per server"
    );
    // a fifth node, unbound: never a target, so the survivor's spare is still the one
    let f = Facts::new(&[1, 2, 3, 4, 5], |b| (b != 5).then_some(b)).lose(4);
    let m = members(&f);
    assert_eq!(
        rebuild_target(&m, 5, 2, node(1), &f.view(), 0),
        Some(target(3, 2))
    );
    // node 4 absent but its server's spare pool would otherwise be "new": never chosen
    for rotation in 0..8 {
        let t = rebuild_target(&m, 5, 2, node(1), &f.view(), rotation).unwrap();
        assert_ne!(t.node, node(4), "never an absent node");
        assert!(
            !m.iter().any(|x| x.pool == t.pool),
            "never a pool a member holds"
        );
    }
}

/// An `n`-byte deterministic fragment.
fn bytes(n: usize, seed: u8) -> Vec<u8> {
    (0..n)
        .map(|i| (i as u8).wrapping_mul(31).wrapping_add(seed))
        .collect()
}

/// ALLOW: every member of a 4 + 2 stripe (the last data member shorter than the fragment length) regenerates
/// byte-equal to the PUT's own encoding from any 4 others: a data member by reconstruction, a parity member by
/// re-encoding (from the data members directly, or after a reconstruction). DENY: other than `k` inputs is refused.
#[test]
fn s432_s6e_regenerate_any_member_from_k_others() {
    let coder = crate::ec::tests::test_coder();
    let frag = 100usize;
    let data: Vec<Vec<u8>> = vec![bytes(frag, 1), bytes(frag, 2), bytes(frag, 3), bytes(60, 4)];
    let inputs = data
        .iter()
        .map(|d| {
            let mut v = d.clone();
            v.resize(frag, 0);
            v.into_boxed_slice()
        })
        .collect();
    let outputs = (0..2).map(|_| vec![0u8; frag].into_boxed_slice()).collect();
    let parity = coder
        .encode(4, 2, CoderBufs { inputs, outputs })
        .unwrap()
        .outputs;
    let all: Vec<Vec<u8>> = data
        .iter()
        .cloned()
        .chain(parity.iter().map(|p| p.to_vec()))
        .collect();
    for lost in 0..6 {
        for skip in 0..6 {
            if skip == lost {
                continue;
            }
            let have: Vec<(usize, Vec<u8>)> = (0..6)
                .filter(|i| *i != lost && *i != skip)
                .map(|i| (i, all[i].clone()))
                .collect();
            let got = regenerate(&*coder, (4, 2), &have, lost, frag, all[lost].len()).unwrap();
            assert_eq!(got, all[lost], "member {lost} without {skip}");
        }
    }
    let three: Vec<(usize, Vec<u8>)> = (0..3).map(|i| (i, all[i].clone())).collect();
    assert!(regenerate(&*coder, (4, 2), &three, 5, frag, frag).is_err());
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
    fn allocation(
        &self,
        _: &Unit,
        _: &NodeId,
        _: &[u8; 16],
    ) -> Option<nv_stx_types::id::AllocationId> {
        panic!("an allocation read")
    }
    fn stager(&self, _: &Unit, _: PiecePlan) -> Option<PeerEcStager<'static>> {
        panic!("a stage")
    }
}

/// The [`E3`] stripe's six member rows.
fn unit() -> Unit {
    unit_of(&E3)
}

/// A stripe's six member rows, member `i` on node `layout[i].0`'s pool `layout[i].1`.
fn unit_of(layout: &[(u8, u8)]) -> Unit {
    Unit {
        rows: layout
            .iter()
            .enumerate()
            .map(|(i, &(b, j))| {
                let mut id = [0x7E; 16];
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
                        key: ObjectKey::from_wire_bytes(b"s6e/unit").unwrap(),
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

fn step(me: u8, policy: ProtectionPolicyId) -> EcRebuild {
    EcRebuild::new(
        node(me),
        (policy, policy),
        crate::ec::tests::test_coder(),
        Arc::new(NoIo) as Arc<dyn RebuildIo>,
    )
}

/// ALLOW: a whole E3 stripe with one member's node absent applies. DENY: fewer than `k` live members (nodes 2 and 3
/// absent: 3 of 6 left), a stripe with no member lost, no target within the caps (`ec4p2-server2`'s one per server,
/// or the only spare on this node), a unit that is not one whole stripe of the layout: the step does not apply, and a
/// stage of it is refused before any read or stage (the IO panics if reached).
#[test]
fn s432_s6e_applies_only_to_a_decodable_stripe_with_a_target() {
    let u = unit();
    let f = Facts::new(&[1, 2, 3, 4], Some).lose(4);
    assert!(step(1, ProtectionPolicyId::Ec4p2Server1).applies(&u, &f.view()));

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let refused = |s: &EcRebuild, f: &Facts, u: &Unit, what: &str| {
        assert!(!s.applies(u, &f.view()), "{what}: applies");
        let v = f.view();
        let e = rt.block_on(s.stage(u, &v)).expect_err(what);
        assert_eq!(e.code(), nv_stx_errors::io::IO_ADMISSION_REJECTED, "{what}");
    };
    let s1 = step(1, ProtectionPolicyId::Ec4p2Server1);
    refused(
        &s1,
        &Facts::new(&[1, 2, 3, 4], Some).lose(2).lose(3),
        &u,
        "fewer than k live",
    );
    refused(&s1, &Facts::new(&[1, 2, 3, 4], Some), &u, "nothing lost");
    refused(
        &step(1, ProtectionPolicyId::Ec4p2Server2),
        &f,
        &u,
        "no target within one per server",
    );
    refused(
        &step(3, ProtectionPolicyId::Ec4p2Server1),
        &f,
        &u,
        "the only spare is this node's",
    );
    let mut short = u.clone();
    short.rows.pop();
    refused(&s1, &f, &short, "not a whole stripe");
    let mut mixed = u.clone();
    mixed.rows[2].row.stripe.as_mut().unwrap().stripe_id = vec![0xED; 16];
    refused(&s1, &f, &mixed, "two stripes");
    let mut unbound = u;
    unbound.rows[0].row.placements[0].node_id = vec![9; 16];
    refused(
        &s1,
        &Facts::new(&[1, 2, 3, 4, 9], |b| (b != 9).then_some(b)).lose(4),
        &unbound,
        "a member with no known server",
    );
}

/// (#4113 review M1) `exec::copier::local_copy` writes any record to any local pool, so it is reachable only through
/// [`super::LocalCopyKey`], whose field is private to `ec_rebuild` (the compiler refuses a key built anywhere else). This
/// holds the parts the compiler cannot: the key's field stays private (a `pub` field would let any module build one),
/// the key is built only in `ec_rebuild.rs` (its `of`, from the pin `stage_local` holds), and outside it only copier.rs
/// (the definition) names `local_copy` at all. Code only: `//` comments are dropped, and a name counts only as a whole
/// identifier; this file is skipped (its literals spell the needles).
#[test]
fn local_copy_key_is_minted_only_by_stage_local() {
    fn rs_files(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
        for e in std::fs::read_dir(dir).unwrap() {
            let p = e.unwrap().path();
            if p.is_dir() {
                rs_files(&p, out);
            } else if p.extension().is_some_and(|x| x == "rs") {
                out.push(p);
            }
        }
    }
    let names = |code: &str, name: &str| {
        let ident = |c: char| c.is_alphanumeric() || c == '_';
        code.match_indices(name).any(|(i, _)| {
            !code[..i].chars().next_back().is_some_and(ident)
                && !code[i + name.len()..].chars().next().is_some_and(ident)
        })
    };
    let src = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut files = Vec::new();
    rs_files(&src, &mut files);
    let (mut users, mut builders) = (BTreeSet::new(), BTreeSet::new());
    for f in &files {
        let rel = f.strip_prefix(&src).unwrap().to_string_lossy().into_owned();
        // this file spells the needles in its own literals
        if rel == "exec/reprotect/ec_rebuild/tests.rs" {
            continue;
        }
        let code: String = std::fs::read_to_string(f)
            .unwrap()
            .lines()
            .map(|l| l.split("//").next().unwrap_or_default())
            .collect::<Vec<_>>()
            .join("\n");
        if names(&code, "local_copy") {
            users.insert(rel.clone());
        }
        if code.contains("LocalCopyKey(") || code.contains("LocalCopyKey::of(") {
            builders.insert(rel);
        }
    }
    assert!(files.len() > 100, "the scan found the crate's sources");
    assert_eq!(
        users,
        BTreeSet::from([
            "exec/copier.rs".to_string(),
            "exec/reprotect/ec_rebuild.rs".to_string()
        ]),
        "only copier.rs (its definition) and ec_rebuild.rs (stage_local) name local_copy"
    );
    assert_eq!(
        builders,
        BTreeSet::from(["exec/reprotect/ec_rebuild.rs".to_string()]),
        "only ec_rebuild.rs builds a LocalCopyKey"
    );
    let own = std::fs::read_to_string(src.join("exec/reprotect/ec_rebuild.rs")).unwrap();
    assert!(
        own.contains(
            "pub(crate) struct LocalCopyKey<'p>(std::marker::PhantomData<&'p RecordPin>);"
        ),
        "the key's one field stays private (no `pub` on it)"
    );
    assert_eq!(
        own.matches("LocalCopyKey::of(").count(),
        1,
        "the key is built once, in stage_local"
    );
}

/// ALLOW (#4127 two-lost review M2, XO MAJOR: both steps make progress): `ec4p2-server2` (one member per server) over
/// servers 1..6, a seventh node on server 6. Members 4 (node 5) and 5 (node 6) are lost. Member 4 has no target: every
/// other server holds a member (server 6 counts the lost member 5 where it is), while member 5 has one (node 7, on its
/// own server, then empty). ConvertToCopies stands down while any lost member has a target, so the rebuild applies for
/// member 5 instead of stopping at member 4.
#[test]
fn s432_s6e_applies_for_a_later_lost_member_when_the_first_has_no_target() {
    let e6 = [(1, 1), (2, 1), (3, 1), (4, 1), (5, 1), (6, 1)];
    let u = unit_of(&e6);
    let f = Facts::new(&[1, 2, 3, 4, 5, 6, 7], |b| Some(if b == 7 { 6 } else { b }))
        .lose(5)
        .lose(6);
    let v = f.view();
    let members: Vec<Member> = e6
        .iter()
        .map(|&(b, j)| Member {
            node: node(b),
            pool: pool(b, j),
            allocation: AllocationId::from_bytes([0xA0 ^ b; 16]).unwrap(),
            server: v.server(&node(b)),
            live: v.is_live(&node(b)),
        })
        .collect();
    assert!(
        rebuild_target(&members, 4, 1, node(1), &v, 0).is_none(),
        "harness: the first lost member has no target"
    );
    assert_eq!(
        rebuild_target(&members, 5, 1, node(1), &v, 0).map(|t| t.node),
        Some(node(7)),
        "harness: the later lost member has one"
    );
    assert!(step(1, ProtectionPolicyId::Ec4p2Server2).applies(&u, &v));
}
