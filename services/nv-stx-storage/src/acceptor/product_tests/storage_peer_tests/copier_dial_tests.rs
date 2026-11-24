//! S4.32 S5 part 2: the cross-server copier over the REAL `storage.rpc` acceptor and the REAL dial
//! ([`crate::acceptor::peer_dial`]), each acceptor a storage node of its own (its own leaf, decision and instance) with a
//! real C4 target on its own real CP-014 pool behind it, the target answering as the identity its acceptor presents.
//!
//! - ALLOW (item 1): a dialled session's `ReplicaWrite` holder facts (`PeerCall::replica_target`) equal the acceptor's
//!   own, computed here from its provisioning material (the instance it was started with, its decision's admission,
//!   SEAM-14's device digest over decision keys 30 and 33), and a token minted from them stages at the real target.
//! - DENY (item 1): the same token with another device context digest is refused `AUZ_CAPABILITY_INVALID`.
//! - ALLOW, then release: the copier's peer drives stage a job on two dialled peers (receipts naming each peer, on its
//!   pool), and the PUT's release sends `AbandonStage` over each session: both targets show the stages ABANDONED.

use super::*;

use nv_stx_auth::capability::device_context_digest;
use nv_stx_object_io::pipeline::drive_io::OwnedRecord;
use nv_stx_rpc::peer::state;
use nv_stx_topology::placement::{
    NodeLifecycle, NodeView, OpaquePoolRef, PoolCapacityView, PoolState, ProtectionPolicyId,
    TopologySnapshot,
};
use nv_stx_types::generation::{ClusterEpoch, NodePlacementEpoch, TopologyGeneration};
use nv_stx_types::id::{AdmissionId, ServerId};

use crate::exec::copier::{Copier, PeerAllocations, PeerPool, prepare};
use crate::exec::cross_server::W1View;
use crate::exec::peer_stage::owned_record;
use crate::exec::serve::drive_tests::peer_stage_tests::acceptor_kit::{Holder, holder};

const COORD: [u8; 16] = [0xC8; 16];
const B: [u8; 16] = [0xB2; 16];
const C: [u8; 16] = [0xB3; 16];

/// The holder facts storage node `p` presents when started as instance `inst`, from its provisioning material alone:
/// the instance, its decision's admission (`World::decision`: id [`ADMISSION`], generation 1) and SEAM-14's device digest
/// over its node, the decision's device admission (key 30, `[0xD1; 16]`) and its leaf's SPKI digest (key 33).
fn facts(p: &Peer, inst: u8) -> ReplicaTarget {
    let n = node(p.node);
    let service = ServiceInstanceRef {
        node: n,
        role: ServiceRole::Storage,
    };
    let spki = leaf_spki_sha256(&p.chain[0]).unwrap();
    ReplicaTarget {
        instance: InstanceRef {
            id: tid(inst),
            generation: InstanceGeneration::new(1).unwrap(),
        },
        service,
        admission: AdmissionRef {
            admission: AdmissionId::from_bytes(ADMISSION).unwrap(),
            generation: AdmissionGeneration::new(1).unwrap(),
            service,
        },
        device_context_digest: device_context_digest(
            &n,
            &AdmissionId::from_bytes([0xD1; 16]).unwrap(),
            &spki,
        ),
    }
}

/// A storage node `n` of `w`: its acceptor (started as instance `inst`, admitting the coordinator) with a real target
/// answering as the facts it presents, on its own pool `pool` with allocation `alloc`.
struct Node {
    holder: Holder,
    facts: ReplicaTarget,
    addr: std::net::SocketAddr,
    _acc: TcpAcceptor,
}

fn storage_node(
    w: &World,
    tag: &str,
    n: [u8; 16],
    inst: u8,
    pa: ([u8; 16], [u8; 16]),
    rt: &tokio::runtime::Runtime,
) -> Node {
    storage_node_for(w, tag, n, COORD, inst, pa, rt)
}

/// [`storage_node`] admitting the coordinator `coord`.
fn storage_node_for(
    w: &World,
    tag: &str,
    n: [u8; 16],
    coord: [u8; 16],
    inst: u8,
    (pool, alloc): ([u8; 16], [u8; 16]),
    rt: &tokio::runtime::Runtime,
) -> Node {
    let p = peer(w, tag, n, "storage", STORAGE_ROLE);
    let f = facts(&p, inst);
    let h = holder(tag, n, pool, alloc, rt, &f);
    let store = peer_store(w, &p, tag);
    let ident = Identity::load_product(&store, at_now, "test").unwrap();
    let cfg = ident.rpc_tls_config().unwrap();
    let path = w.dir.join(format!("rpc-{tag}.sock"));
    let peers = StoragePeers::new(
        vec![node(coord)],
        Arc::new(PeerAdmittedSet::new([node(coord)])),
        Arc::clone(&h.serve),
    );
    let ctx = Arc::new(
        product_ctx_from(ident, &path)
            .with_storage_peers(Arc::new(peers))
            .with_instance(f.instance),
    );
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let acc = TcpAcceptor::spawn(listener, ctx, cfg, true).unwrap();
    Node {
        holder: h,
        facts: f,
        addr,
        _acc: acc,
    }
}

/// (S4.32 S5 part 3, XO) The start-level fixture of [`crate::serve::copier_binding`]: real storage nodes (each its own
/// leaf, decision and instance, its `storage.rpc` acceptor on loopback TCP admitting the coordinator, a real C4 target
/// on its own real CP-014 pool behind it), and the coordinator's own `ProcessCtx` built from its loaded product identity
/// as the start builds it, whose `dial_identity` the start's copier dials with.
#[cfg(feature = "bed-config-source")]
pub(crate) struct StartPeers {
    pub(crate) ctx: Arc<ProcessCtx>,
    /// The instance the coordinator was started as.
    pub(crate) instance: InstanceRef,
    /// Each peer's node, address and target (its own pool and allocation).
    pub(crate) peers: Vec<(NodeId, std::net::SocketAddr, Holder)>,
    /// The coordinator's key-store directory (removing it fails its C4 client configuration).
    pub(crate) coordinator_keys: std::path::PathBuf,
    _acceptors: Vec<TcpAcceptor>,
    w: World,
}

#[cfg(feature = "bed-config-source")]
impl Drop for StartPeers {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.w.dir);
    }
}

/// [`StartPeers`] of coordinator `coord` and storage nodes `peers` (pool `0xD0 + i`, allocation `0x60 + i`).
#[cfg(feature = "bed-config-source")]
pub(crate) fn start_peers(
    tag: &str,
    coord: [u8; 16],
    peers: &[[u8; 16]],
    rt: &tokio::runtime::Runtime,
) -> StartPeers {
    let w = World::new_tls(tag);
    let mut out = Vec::new();
    let mut acceptors = Vec::new();
    for (i, n) in peers.iter().enumerate() {
        let i = u8::try_from(i).unwrap();
        let s = storage_node_for(
            &w,
            &format!("{tag}-{i}"),
            *n,
            coord,
            0x50 + i,
            ([0xD0 + i; 16], [0x60 + i; 16]),
            rt,
        );
        out.push((node(*n), s.addr, s.holder));
        acceptors.push(s._acc);
    }
    let ctag = format!("{tag}-coord");
    let pc = peer(&w, &ctag, coord, "storage", STORAGE_ROLE);
    let f = facts(&pc, 0x4D);
    let store = peer_store(&w, &pc, &ctag);
    let ident = Identity::load_product(&store, at_now, "test").unwrap();
    let ctx = Arc::new(
        product_ctx_from(ident, &w.dir.join(format!("rpc-{ctag}.sock"))).with_instance(f.instance),
    );
    StartPeers {
        ctx,
        instance: f.instance,
        peers: out,
        coordinator_keys: w.dir.join(format!("peer-keys-{ctag}")),
        _acceptors: acceptors,
        w,
    }
}

/// A bed configuration of this build, parsed by its own parser: this node's `server` label `own` (`None`: no label
/// anywhere) and one `[[storage_peers]]` entry per `(node, addr, label)` of `peers` (the label dropped with `own`).
#[cfg(feature = "bed-config-source")]
pub(crate) fn bed_config(
    tag: &str,
    own: Option<&str>,
    peers: &[(NodeId, std::net::SocketAddr, &str)],
) -> crate::config::StorageConfig {
    let entries: Vec<serde_json::Value> = peers
        .iter()
        .map(|(n, a, l)| {
            let mut e = serde_json::json!({
                "node": n.as_bytes().iter().map(|b| format!("{b:02x}")).collect::<String>(),
                "addr": format!("tcp://{a}"),
            });
            if own.is_some() {
                e["server"] = serde_json::json!(l);
            }
            e
        })
        .collect();
    crate::config::tests::config_with(tag, |v| {
        if let Some(l) = own {
            v["server"] = serde_json::json!(l);
        }
        v["storage_peers"] = serde_json::Value::Array(entries);
    })
    .expect("a valid bed configuration")
}

/// The egress policy a start-level test dials its loopback peers through ([`LoopbackForTest`]).
#[cfg(feature = "bed-config-source")]
pub(crate) fn loopback_policy() -> Arc<dyn EgressPolicy + Send + Sync> {
    Arc::new(LoopbackForTest)
}

/// The coordinator's dial identity (its own storage leaf and decision for [`COORD`]), admitting `peers`.
fn coordinator(w: &World, peers: &[[u8; 16]]) -> DialIdentity {
    let pc = peer(w, "coord", COORD, "storage", STORAGE_ROLE);
    let mut me = dial_identity(w, &pc);
    me.admitted = Arc::new(PeerAdmittedSet::new(peers.iter().copied().map(node)));
    me
}

/// The coordinator kernel's `ReplicaWrite` for record `staged()` of [`COMMIT`] on `target`'s allocation `alloc`.
fn mint_from(target: ReplicaTarget, alloc: [u8; 16], key: &SessionCapKey) -> Vec<u8> {
    let ids = [RecordId::from_bytes([0x7E; 16]).unwrap()];
    let c = write_ctx();
    issue_replica_write(
        &ReplicaWriteIssue {
            ctx: &c,
            commit_id: CommitId::from_bytes(COMMIT).unwrap(),
            allocation: nv_stx_auth::capability::ReplicaAllocation::Named(
                AllocationId::from_bytes(alloc).unwrap(),
            ),
            placement: PlacementGeneration::new(1).unwrap(),
            record_ids: &ids,
            target,
            issuer: InstanceRef {
                id: tid(0x42),
                generation: InstanceGeneration::new(1).unwrap(),
            },
            issued_at_ms: 0,
            ttl_ms: None,
        },
        tid(0x99),
        key,
    )
    .unwrap()
    .token()
    .to_vec()
}

fn stage_with(
    conn: &mut PeerConn,
    capability: Vec<u8>,
    alloc: [u8; 16],
    stage_id: u8,
) -> Result<pp::StageReceipt, StageError> {
    let recs = [staged()];
    let sc = scope();
    stage_once(
        conn,
        &StageInput {
            scope: &sc,
            stage_id: [stage_id; 16],
            allocation: alloc,
            role: nv_stx_rpc::peer::role::REPLICA,
            index: 1,
            placement_generation: 1,
            topology_generation: 1,
            capability,
            records: &recs,
        },
        20_000,
    )
}

/// Item 1 ALLOW and DENY over the real acceptor and dial: the session's holder facts are the acceptor's own; a token
/// minted from them stages (a receipt naming the dialled node, on its own pool), one with a wrong device context
/// digest is refused `AUZ_CAPABILITY_INVALID` before any byte is written.
#[test]
fn s432_s5_a_dialled_sessions_replica_target_is_the_acceptors_own() {
    let rt = rt();
    let w = World::new_tls("s5-rtgt");
    let b = storage_node(&w, "s5-rtgt-b", B, 0x4B, ([0xD2; 16], [0x62; 16]), &rt);
    let me = coordinator(&w, &[B]);
    let mut conn = dial_at(&me, node(B), b.addr).expect("a Ready C4 session");
    let got = conn
        .replica_target()
        .expect("the verified HELLO carries every fact");
    // the oracle: the acceptor's provisioning material, never the session's own reading of it
    assert_eq!(got.instance, b.facts.instance, "the acceptor's instance");
    assert_eq!(got.service, b.facts.service, "{{B, Storage}}");
    assert_eq!(got.admission, b.facts.admission, "its decision's admission");
    assert_eq!(
        got.device_context_digest, b.facts.device_context_digest,
        "device_context_digest(node, key 30, key 33)"
    );
    // DENY: another device digest binds another holder
    let mut wrong = got;
    wrong.device_context_digest = [0x77; 16];
    let token = mint_from(wrong, b.holder.alloc, conn.cap_key());
    let denied = stage_with(&mut conn, token, b.holder.alloc, 0x61);
    assert!(
        matches!(
            denied,
            Err(StageError::Refused(_, c)) if c == nv_stx_errors::auz::AUZ_CAPABILITY_INVALID.get()
        ),
        "a wrong device digest: {denied:?}"
    );
    assert!(
        b.holder.stages().is_empty(),
        "nothing opened for the refused token"
    );
    // ALLOW: the session's own facts
    let token = mint_from(got, b.holder.alloc, conn.cap_key());
    let rc = stage_with(&mut conn, token, b.holder.alloc, 0x62).expect("a receipt");
    assert_eq!(rc.target_node, B.to_vec());
    let loc = nv_stx_format::locator::decode_locator(&rc.receipts[0].locator).unwrap();
    assert_eq!(loc.pool_id, b.holder.pool, "on the dialled node's own pool");
    drop(conn);
    let _ = std::fs::remove_dir_all(&w.dir);
}

/// Each peer's pool and allocation (the injected source).
struct Allocs(Vec<(NodeId, PeerPool)>);

impl PeerAllocations for Allocs {
    fn locate(
        &self,
        n: &NodeId,
        _: Option<&[u8; 16]>,
        _: &nv_stx_types::scope::NamespaceScope,
    ) -> Option<PeerPool> {
        self.0.iter().find(|(x, _)| x == n).map(|(_, p)| *p)
    }
}

fn srv(b: u8) -> ServerId {
    ServerId::from_bytes([0x50, b, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]).unwrap()
}

/// The copier over the real dial: a C3 placement of the coordinator and two dialled peers; its peer drives stage one
/// job on each peer (each receipt the peer's own, on its pool, under a token minted from the session's verified facts);
/// then the PUT's release abandons both stages over their sessions, and each target shows them ABANDONED. PRESERVE:
/// the named-allocation path (each peer's allocation given to the copier).
#[test]
fn s432_s5_the_copier_stages_and_releases_over_the_real_dial() {
    copier_over_the_real_dial("s5-cdial", false);
}

/// S4.32 S5 part 3 (item 3) ALLOW over the real dial and acceptor: the live allocation source
/// (`TargetChosenAllocations`, the marker in both `StageProtected.allocation` and the token) needs no knowledge of a
/// peer: each peer stages into ITS OWN allocation on its own pool, and the receipt's locator names that location (the
/// location of record), never the job's synthetic routing pool.
#[test]
fn s432_s5_the_copier_stages_target_chosen_over_the_real_dial() {
    copier_over_the_real_dial("s5-cdtc", true);
}

fn copier_over_the_real_dial(tag: &str, target_chosen: bool) {
    let rt = rt();
    let w = World::new_tls(tag);
    let b = storage_node(
        &w,
        &format!("{tag}-b"),
        B,
        0x4B,
        ([0xD2; 16], [0x62; 16]),
        &rt,
    );
    let c = storage_node(
        &w,
        &format!("{tag}-c"),
        C,
        0x4C,
        ([0xD3; 16], [0x63; 16]),
        &rt,
    );
    // the coordinator's own pool, written by its local drives
    let own = facts(
        &peer(&w, &format!("{tag}-own"), COORD, "storage", STORAGE_ROLE),
        0x4D,
    );
    let local = holder(
        &format!("{tag}-own"),
        COORD,
        [0xD1; 16],
        [0x61; 16],
        &rt,
        &own,
    );
    // (MED-2) one dialler per peer lane, each under that peer's E-08 grant
    let me = coordinator(&w, &[B, C]);
    let directory = PeerDirectory::new(
        vec![(node(B), b.addr), (node(C), c.addr)],
        ConfigGeneration::FIRST,
    );
    let named = |h: &Holder| PeerPool {
        pool: h.pool,
        allocation: nv_stx_auth::capability::ReplicaAllocation::Named(
            AllocationId::from_bytes(h.alloc).unwrap(),
        ),
    };
    let allocations: Arc<dyn PeerAllocations> = if target_chosen {
        Arc::new(crate::exec::copier::TargetChosenAllocations)
    } else {
        Arc::new(Allocs(vec![
            (node(B), named(&b.holder)),
            (node(C), named(&c.holder)),
        ]))
    };
    let copier = Arc::new(Copier::new(
        node(COORD),
        InstanceRef {
            id: tid(0x42),
            generation: InstanceGeneration::new(1).unwrap(),
        },
        Box::new(move |_| {
            Box::new(DialConnector::new(
                me.clone(),
                directory.clone(),
                Arc::new(LoopbackForTest),
                10_000,
            )) as Box<dyn crate::exec::peer_client::PeerConnector + Send>
        }),
        crate::exec::copier::default_tuning(),
        allocations,
        30_000,
    ));
    let members = [
        (COORD, 1u8, local.pool),
        (B, 2, b.holder.pool),
        (C, 3, c.holder.pool),
    ];
    let view = W1View {
        snapshot: TopologySnapshot {
            generation: TopologyGeneration::new(9).unwrap(),
            cluster_epoch: ClusterEpoch::FIRST,
            nodes: members
                .iter()
                .map(|(n, s, _)| NodeView {
                    node: node(*n),
                    lifecycle: NodeLifecycle::Member,
                    instance_ready: true,
                    placement_epoch: NodePlacementEpoch::FIRST,
                    server: Some(srv(*s)),
                })
                .collect(),
            pools: members
                .iter()
                .map(|(n, _, p)| PoolCapacityView {
                    pool: OpaquePoolRef::new(*p),
                    node: node(*n),
                    state: PoolState::Active,
                    usable_bytes: 1 << 40,
                    free_bytes: 1 << 40,
                })
                .collect(),
        },
        eligible: vec![node(B), node(C)],
        coordinator: node(COORD),
        voters: members.iter().map(|(n, _, _)| node(*n)).collect(),
        target: ProtectionPolicyId::Replica3Server1,
        default_layout: nv_stx_topology::layout::DefaultLayout::default(),
        protocol_floor: 0,
    };
    let commit = CommitId::from_bytes(COMMIT).unwrap();
    let placement = view.resolve(commit).expect("C3 on three servers");
    assert!(placement.bound_copies(), "harness: C3");
    let home = (
        local.pool,
        nv_stx_encoded_store::store::StoreScope {
            capability: tid(0x99),
            tenant: ctx().scope().tenant,
            namespace: ctx().scope().namespace,
            allocation: AllocationId::from_bytes(local.alloc).unwrap(),
            allocation_generation: 1,
            ops: nv_stx_encoded_store::store::StoreOps::WRITE,
            writer_epoch: Some(1),
        },
    );
    let ctx = Arc::new(write_ctx());
    let prepared = prepare(
        &copier,
        &placement,
        &view,
        &ctx,
        commit,
        1,
        &*local.set,
        &[home],
        0,
    )
    .expect("every slot placed");
    assert_eq!(prepared.pools.len(), 3, "slot 0 and two peer slots");
    let record: OwnedRecord = owned_record(staged()).unwrap();
    for (pool, scope) in prepared.pools.iter().skip(1) {
        let done = rt.block_on(nv_stx_object_io::pipeline::drive_io::DynDriveIo::write_job(
            &prepared.drives,
            *pool,
            nv_stx_object_io::pipeline::drive_io::WriteJob {
                scope: scope.clone(),
                lane: nv_stx_format::segment::LaneClass::LargeSequential,
                media: nv_stx_format::desc::MediaClass::Nvme,
                records: vec![record.clone()],
                stream: None,
                io: nv_stx_encoded_store::store::WriteIo::Pool,
            },
        ));
        let receipts = done.receipts.expect("the peer's receipt");
        assert_eq!(receipts.len(), 1);
        let r = &receipts[0];
        let h = if *r.node.as_bytes() == B {
            &b.holder
        } else {
            &c.holder
        };
        assert!([B, C].contains(r.node.as_bytes()), "the peer's own receipt");
        assert_eq!(r.locator.pool_id, h.pool, "on the peer's own pool");
        assert_eq!(r.locator.allocation_id, h.alloc, "in its own allocation");
        if target_chosen {
            assert_ne!(*pool, h.pool, "the job was routed by a synthetic pool only");
            assert!(
                nv_stx_object_io::pipeline::drive_io::DynDriveIo::target_chosen(
                    &prepared.drives,
                    *pool
                )
            );
        } else {
            assert_eq!(*pool, h.pool);
            assert_eq!(r.locator.allocation_id, *scope.allocation.as_bytes());
        }
    }
    let put = Arc::clone(prepared.drives.put());
    assert!(!put.failed());
    assert_eq!(put.held().len(), 2, "one stage held on each peer");
    for n in [&b, &c] {
        let st = n.holder.status(node(COORD), COMMIT);
        assert_eq!(st.len(), 1);
        assert_eq!(st[0].1, state::DURABLE);
    }
    // the PUT did not commit: every held stage is abandoned over its own session
    put.abandon_all();
    for n in [&b, &c] {
        let st = n.holder.status(node(COORD), COMMIT);
        assert_eq!(st.len(), 1);
        assert_eq!(st[0].1, state::ABANDONED, "released on {:?}", n.holder.node);
        assert_eq!(n.holder.staged_bytes(), 0);
    }
    let _ = std::fs::remove_dir_all(&w.dir);
}

/// S4.32 S5 part 3, MED-C (XO, part 3 review): a start whose config binds servers but cannot wire the copier REFUSES
/// (exit 78, the cause named), never running case U under labels (an S6.26 OUTCOME never counts single-copy writes as
/// copies). ALLOW: with every input the start has, the binding builds. DENY, one cause each: no own node, no bed
/// instance, no C4 target (storage_peers' acceptor did not open), no exec host, a label with no storage_peers entry, and
/// no C4 client configuration (the coordinator's key gone). PRESERVE: no labels is case U, `Ok` with nothing present.
#[cfg(feature = "bed-config-source")]
#[test]
fn s432_s5_a_labelled_start_that_cannot_wire_the_copier_refuses() {
    use crate::serve::{StartError, copier_binding, wire_copier};
    let rt = rt();
    let sp = start_peers("s5-medc", COORD, &[B, C], &rt);
    let labels: Vec<(NodeId, std::net::SocketAddr, &str)> = sp
        .peers
        .iter()
        .zip(["srv-b", "srv-c"])
        .map(|((n, a, _), l)| (*n, *a, l))
        .collect();
    let cfg = bed_config("s5-medc", Some("srv-a"), &labels);
    let admitted = Arc::new(PeerAdmittedSet::new([node(B), node(C)]));
    let refused = |r: Result<(), StartError>, want: &str| match r {
        Err(e @ StartError::Config(_)) => {
            let m = e.to_string();
            assert!(m.contains(want), "{want}: {m}");
            assert!(m.contains("refusing to start"), "{m}");
            assert_eq!(e.exit_code(), 78);
        }
        Err(e) => panic!("{want}: not a config refusal: {e}"),
        Ok(()) => panic!("{want}: the start was not refused"),
    };
    let bind = |own: Option<[u8; 16]>,
                inst: Option<InstanceRef>,
                adm: Option<&Arc<PeerAdmittedSet>>,
                cfg: &crate::config::StorageConfig| {
        copier_binding(cfg, own, inst, &sp.ctx, adm, loopback_policy()).map(|b| {
            assert!(b.is_some(), "a labelled binding");
        })
    };
    // ALLOW
    bind(Some(COORD), Some(sp.instance), Some(&admitted), &cfg)
        .expect("every input present: wired");
    // DENY
    refused(
        bind(None, Some(sp.instance), Some(&admitted), &cfg),
        "no own node",
    );
    refused(
        bind(Some(COORD), None, Some(&admitted), &cfg),
        "no bed instance",
    );
    refused(
        bind(Some(COORD), Some(sp.instance), None, &cfg),
        "C4 target",
    );
    refused(
        wire_copier(
            &cfg,
            Some(COORD),
            Some(sp.instance),
            &sp.ctx,
            None,
            Some(&admitted),
        ),
        "no exec data path",
    );
    let lone = bed_config("s5-medc-lone", Some("srv-a"), &[]);
    refused(
        bind(Some(COORD), Some(sp.instance), Some(&admitted), &lone),
        "no storage_peers entry",
    );
    // PRESERVE: no labels anywhere is case U, whatever else the start lacks
    let plain = bed_config("s5-medc-u", None, &labels);
    assert!(matches!(
        copier_binding(&plain, None, None, &sp.ctx, None, loopback_policy()),
        Ok(None)
    ));
    assert!(wire_copier(&plain, None, None, &sp.ctx, None, None).is_ok());
    // DENY: the coordinator's C4 client configuration cannot be built (its key-store key gone)
    std::fs::remove_dir_all(&sp.coordinator_keys).unwrap();
    refused(
        bind(Some(COORD), Some(sp.instance), Some(&admitted), &cfg),
        "no C4 client configuration",
    );
}
