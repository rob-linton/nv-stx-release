//! S4.32 slice S4e: an erasure-coded PUT whose stripe sits on three (or four) storage servers, in process. The
//! coordinator's real PUT session (`PutSession::set_ec` over `exec::ec::cluster_plan`) writes its own members on its
//! real CP-014 pools and hands the others to the C4 stager (`exec::peer_client::ec::PeerEcStager`), whose sessions'
//! `call` is each target's own S2 `serve` (a real `PeerTarget` over its own real pools and allocations). The layout is
//! `select_layout`'s, from a bound snapshot of the servers, with the EC gate passed open as a test input (the product
//! constant stays closed).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::collections::{BTreeMap, BTreeSet};

use nv_stx_encoded_store::receipt::DurabilityReceipt;
use nv_stx_errors::NvStxError;
use nv_stx_metadata::records::record_directory::RecordDirectoryEntry;
use nv_stx_object_io::pipeline::ec::{EcMember, EcPlan, ec_limits};
use nv_stx_object_io::pipeline::engine::EngineLimits;
use nv_stx_object_io::pipeline::put::{PutReady, PutSession, RecordIds};
use nv_stx_topology::layout::{BodyClass, DefaultLayout, Layout, PutView, Selected};
use nv_stx_topology::placement::{
    NodeLifecycle, NodeView, OpaquePoolRef, PoolCapacityView, PoolState, ProtectionPolicyId,
    TopologySnapshot,
};
use nv_stx_types::generation::{ClusterEpoch, NodePlacementEpoch, TopologyGeneration};
use nv_stx_types::id::{
    AuditEventId, EcGroupId, ManifestId, OutboxEventId, ServerId, StagingLeaseId,
};

use nv_stx_object_io::pipeline::publication::{PublishRequest, publish};

use super::super::peer_stage_tests::Owners;
use super::super::{CAP, publish_request_default, put_req, real_pool_on};
use super::*;

// S4.32 S5e: the EC write path's layout, write choice, W6 re-check and field 16 over this module's cross-server PUT
#[cfg(test)]
mod s5e;

// S4.32 S4f: the GET of this module's cross-server stripe, from each holder, through the FetchSource client
#[cfg(test)]
mod s4f;
use crate::exec::audit_sealer::run_tests::Mem;
use crate::exec::ec::{
    ClusterWrite, GateReport, cluster_plan, cluster_write, select_cluster_layout,
};
use crate::exec::peer_client::ec::{PeerEcStager, PieceMint, PiecePlan, PieceScope};
use crate::exec::peer_stage::fetch::{RecordOwners, StoredReader};
use crate::exec::serve::write_scopes;

// S4.32 S4e-3 (SEAM-04 OD-PF-14 (b)): the cluster coder after a switch to replica3, and a degraded GET of this stripe
#[cfg(test)]
mod s4e3;

/// One storage node with `n` pools, each with the namespace's allocation: its own node, server and C4 target.
struct Node {
    node: [u8; 16],
    pools: Vec<(DriveId, [u8; 16])>,
    _roots: Vec<Root>,
    set: Arc<DriveSet<nv_stx_cp_014_xfs_store::store::XfsStore>>,
    /// The node's RecordOwner `0x2B` rows, which its fetch target checks a record's object generation against.
    owners: Arc<Owners>,
    target: PeerTarget<PoolsStageHost>,
}

fn pool_data(pools: &[(DriveId, [u8; 16])]) -> Vec<PoolData> {
    pools
        .iter()
        .map(|(p, a)| PoolData {
            id: *p,
            allocations: vec![allocation(*a)],
            placement: None,
        })
        .collect()
}

fn storage_node(tag: &str, n: [u8; 16], count: u8) -> Node {
    let ids = Arc::new(SegIds(AtomicU64::new(0)));
    let mut pools = Vec::new();
    let mut roots = Vec::new();
    let mut stores = Vec::new();
    for j in 0..count {
        let mut pool = [n[0]; 16];
        pool[14] = 0xE0;
        pool[15] = j;
        let mut alloc = [n[0] ^ 0xA0; 16];
        alloc[15] = j;
        let (root, store) = real_pool_on(&format!("s4e-{tag}-{j}"), pool, alloc, &ids, 1 << 26, n);
        roots.push(root);
        stores.push(store);
        pools.push((pool, alloc));
    }
    let set = Arc::new(DriveSet::new(stores, DriveConfig::GENERIC).unwrap());
    for (p, a) in &pools {
        set.bind_allocation(*a, *p).unwrap();
    }
    // S4.32 S2f's holder side (merged in under S4f): the node serves a FetchSource of its own records through its drive
    // set, checking each record's object generation against its RecordOwner rows (filled by the test that publishes)
    let owners = Arc::new(Owners::default());
    let host = PoolsStageHost {
        pools: pool_data(&pools),
        drives: Arc::clone(&set) as Arc<dyn DynDriveIo>,
        placement: PlacementGeneration::new(1).unwrap(),
        reader: Some(Arc::clone(&set) as Arc<dyn StoredReader>),
        owners: Some(Arc::clone(&owners) as Arc<dyn RecordOwners>),
    };
    Node {
        node: n,
        pools,
        _roots: roots,
        set,
        owners,
        target: PeerTarget::new(node(n), instance(), DEVICE, admission_of(n), host),
    }
}

fn server(i: u8) -> ServerId {
    ServerId::from_bytes([0x50, i, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]).unwrap()
}

/// The coordinator (node [`COORD`]) and its peers, each node its own server.
struct Cluster {
    coord: Node,
    peers: Vec<Node>,
}

fn cluster(tag: &str, peers: u8, pools: u8) -> Cluster {
    Cluster {
        coord: storage_node(&format!("{tag}-c"), COORD, pools),
        peers: (0..peers)
            .map(|i| storage_node(&format!("{tag}-p{i}"), [0x21 + i * 0x10; 16], pools))
            .collect(),
    }
}

impl Cluster {
    fn nodes(&self) -> Vec<&Node> {
        std::iter::once(&self.coord).chain(&self.peers).collect()
    }

    /// The W4 snapshot: every node a ready member, bound to its own server, every pool Active.
    fn snapshot(&self) -> TopologySnapshot {
        let nodes = self.nodes();
        TopologySnapshot {
            generation: TopologyGeneration::new(1).unwrap(),
            cluster_epoch: ClusterEpoch::FIRST,
            nodes: nodes
                .iter()
                .zip(1u8..)
                .map(|(n, i)| NodeView {
                    node: node(n.node),
                    lifecycle: NodeLifecycle::Member,
                    instance_ready: true,
                    placement_epoch: NodePlacementEpoch::FIRST,
                    server: Some(server(i)),
                })
                .collect(),
            pools: nodes
                .iter()
                .flat_map(|n| {
                    n.pools.iter().map(|(p, _)| PoolCapacityView {
                        pool: OpaquePoolRef::new(*p),
                        node: node(n.node),
                        state: PoolState::Active,
                        usable_bytes: 1 << 40,
                        free_bytes: 1 << 40,
                    })
                })
                .collect(),
        }
    }

    /// The catalog's allocation of `n`'s pool `p`.
    fn allocation_of(&self, n: &NodeId, p: &DriveId) -> Option<AllocationId> {
        let node = self.nodes().into_iter().find(|x| x.node == *n.as_bytes())?;
        let (_, a) = node.pools.iter().find(|(q, _)| q == p)?;
        AllocationId::from_bytes(*a).ok()
    }

    fn server_of(&self, n: &NodeId) -> ServerId {
        let i = self
            .nodes()
            .iter()
            .position(|x| x.node == *n.as_bytes())
            .unwrap();
        server(u8::try_from(i).unwrap() + 1)
    }
}

/// The coordinator's session to one in-process target, whose `serve` runs on the targets' runtime on a scoped thread
/// (the coordinator's PUT is itself driven by a runtime, and one runtime is never entered from another's thread).
struct Call<'a> {
    rt: &'a tokio::runtime::Runtime,
    target: &'a Node,
    session: PeerSession,
    key: SessionCapKey,
    /// Tampers each StageReceipt's first payload digest (a torn or wrong write as the coordinator sees it).
    tamper: bool,
    calls: Vec<u32>,
}

impl PeerCall for Call<'_> {
    fn peer_node(&self) -> NodeId {
        node(self.target.node)
    }
    fn cap_key(&self) -> &SessionCapKey {
        &self.key
    }
    fn negotiated(&self) -> FeatureSet {
        negotiated()
    }
    fn call(
        &mut self,
        env: &proto::Envelope,
        _deadline_ms: u64,
    ) -> Result<proto::ResponseEnvelope, CallError> {
        self.calls.push(env.method);
        let (rt, target, session) = (self.rt, self.target, &mut self.session);
        let mut r = std::thread::scope(|s| {
            s.spawn(move || rt.block_on(target.target.serve(session, env)))
                .join()
                .unwrap()
        });
        if self.tamper
            && let Some(Resp::StageReceipt(x)) = r.body.as_mut()
            && let Some(d) = x.receipts.first_mut()
        {
            d.payload_sha256[0] ^= 1;
        }
        Ok(r)
    }
}

/// The coordinator's sessions; a node in `dead` answers no session (a lost server).
struct Conn<'a> {
    sessions: HashMap<[u8; 16], Call<'a>>,
    dead: Vec<[u8; 16]>,
}

impl PeerConnector for Conn<'_> {
    fn session(&mut self, n: NodeId, _within_ms: u64) -> Result<&mut dyn PeerCall, CallError> {
        if self.dead.contains(n.as_bytes()) {
            return Err(CallError::Unreachable);
        }
        self.sessions
            .get_mut(n.as_bytes())
            .map(|s| s as &mut dyn PeerCall)
            .ok_or(CallError::Unreachable)
    }
    fn drop_session(&mut self, _: &NodeId) {}
}

/// Record IDs `[tag, n, 0x7B, ...]` and one stripe ID.
struct PieceIds(u8, u8);

impl RecordIds for PieceIds {
    fn record_id(&mut self) -> Result<RecordId, NvStxError> {
        self.1 += 1;
        let mut id = [0x7B; 16];
        id[0] = self.0;
        id[1] = self.1;
        Ok(RecordId::from_bytes(id).unwrap())
    }
    fn ec_group_id(&mut self) -> Result<EcGroupId, NvStxError> {
        // (S4.32 S5e) one ID per stripe: a body of several stripes names each its own
        self.1 += 1;
        let mut id = [0xEC; 16];
        id[15] = self.1;
        Ok(EcGroupId::from_bytes(id).unwrap())
    }
}

/// The coordinator kernel's `ReplicaWrite` for one member: its target node's allocation, its one record.
fn piece_token(m: &PieceMint<'_>) -> Vec<u8> {
    let c = write_ctx();
    issue_replica_write(
        &ReplicaWriteIssue {
            ctx: &c,
            commit_id: CommitId::from_bytes(COMMIT).unwrap(),
            allocation: nv_stx_auth::capability::ReplicaAllocation::Named(m.allocation),
            placement: PlacementGeneration::new(1).unwrap(),
            record_ids: &[m.record_id],
            target: ReplicaTarget {
                instance: instance(),
                service: ServiceInstanceRef {
                    node: m.node,
                    role: ServiceRole::Storage,
                },
                admission: admission_of(*m.node.as_bytes()),
                device_context_digest: DEVICE,
            },
            issuer: InstanceRef {
                id: tid(0x42),
                generation: InstanceGeneration::new(1).unwrap(),
            },
            issued_at_ms: 0,
            ttl_ms: None,
        },
        tid(0x99),
        m.cap_key,
    )
    .unwrap()
    .token()
    .to_vec()
}

/// A deterministic body of `len` bytes.
fn body_of(len: usize) -> Vec<u8> {
    let mut x: u64 = 0x2545_F491_4F6C_DD1D;
    (0..len)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            (x >> 24) as u8
        })
        .collect()
}

/// 160000 bytes: one 4+2 stripe of four 40000-byte records, each within one inline C4 stage.
const LEN: usize = 160_000;

/// What to break in a run: nothing, the node holding member `i` dead, or its receipts' digests tampered.
#[derive(Clone, Copy, Debug)]
enum Fault {
    None,
    DeadHolderOf(usize),
    TamperHolderOf(usize),
}

/// One cross-server PUT's outcome.
struct Run {
    ready: Result<PutReady, NvStxError>,
    /// (S4.32 S5e) The layout the PUT was written under.
    selected: Selected,
    planned: PiecePlan,
    after: PiecePlan,
    faulty: Option<[u8; 16]>,
    calls: HashMap<[u8; 16], Vec<u32>>,
    /// Each peer's stage states for the commit after the PUT.
    states: HashMap<[u8; 16], Vec<(Vec<u8>, u32)>>,
    log: String,
}

/// Every line `f` logged on this thread at DEBUG or above.
fn logged_debug<T>(f: impl FnOnce() -> T) -> (T, String) {
    #[derive(Clone, Default)]
    struct Log(Arc<std::sync::Mutex<Vec<u8>>>);
    impl std::io::Write for Log {
        fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(b);
            Ok(b.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let log = Log::default();
    let w = log.clone();
    let sub = tracing_subscriber::fmt()
        .with_writer(move || w.clone())
        .with_ansi(false)
        .with_max_level(tracing::Level::DEBUG)
        .finish();
    let out = tracing::subscriber::with_default(sub, f);
    let text = String::from_utf8(log.0.lock().unwrap().clone()).unwrap();
    (out, text)
}

/// The PUT of `body` coordinated by [`COORD`] on `c` under target `target`, with `fault`.
fn put_across(c: &Cluster, target: ProtectionPolicyId, fault: Fault, body: &[u8]) -> Run {
    put_across_with(c, target, fault, body, &EngineLimits::DEFAULT)
}

/// [`put_across`] under `limits` (S4.32 S5e: a `record_size` that cuts the body into several stripes).
fn put_across_with(
    c: &Cluster,
    target: ProtectionPolicyId,
    fault: Fault,
    body: &[u8],
    limits: &EngineLimits,
) -> Run {
    let rt_targets = rt();
    let rt_coord = rt();
    let snapshot = c.snapshot();
    let eligible: Vec<NodeId> = c.peers.iter().map(|p| node(p.node)).collect();
    // S4.32 S5e: the layout and the write it asks for go through the EC write path's own selection (the gate passed
    // open as a test input; the product constant is closed) and its layout-keyed choice
    let coder = crate::ec::tests::test_coder();
    let sel = select_cluster_layout(
        &GateReport::new(),
        DefaultLayout::Ec4p2,
        true,
        target,
        BodyClass::Coded,
        &PutView {
            snapshot: &snapshot,
            eligible: &eligible,
            coordinator: node(COORD),
            rotation: 0,
            voters: &[],
        },
    )
    .unwrap();
    assert!(matches!(sel.layout, Layout::Ec(_)), "{:?}", sel.case);
    let alloc_of = |n: &NodeId, p: &DriveId| c.allocation_of(n, p);
    let planned = match cluster_write(
        &sel,
        Some(&coder),
        &snapshot,
        &eligible,
        node(COORD),
        &alloc_of,
    ) {
        ClusterWrite::Pieces(p) => p,
        other => panic!("{other:?}"),
    };
    let faulty = match fault {
        Fault::None => None,
        Fault::DeadHolderOf(i) | Fault::TamperHolderOf(i) => {
            Some(*planned.members()[i].node.as_bytes())
        }
    };
    let tampered = matches!(fault, Fault::TamperHolderOf(_));
    let mut conn = Conn {
        sessions: c
            .peers
            .iter()
            .map(|p| {
                (
                    p.node,
                    Call {
                        rt: &rt_targets,
                        target: p,
                        session: PeerSession::new(
                            ServiceRole::Storage,
                            node(COORD),
                            key(),
                            negotiated(),
                        ),
                        key: key(),
                        tamper: tampered && Some(p.node) == faulty,
                        calls: Vec::new(),
                    },
                )
            })
            .collect(),
        dead: match fault {
            Fault::DeadHolderOf(_) => faulty.into_iter().collect(),
            _ => Vec::new(),
        },
    };
    let mut health = PeerHealth::new(Tuning::default());
    for e in &eligible {
        health.add_peer(*e);
    }
    let t0 = std::time::Instant::now();
    let mut clock = move || u64::try_from(t0.elapsed().as_millis()).unwrap();
    let mut count = 0u8;
    let mut mint = move |m: &PieceMint<'_>| -> Option<Minted> {
        count += 1;
        let mut stage = [0x70; 16];
        stage[0] = m.member;
        stage[1] = count;
        Some(Minted {
            stage_id: stage,
            allocation: *m.allocation.as_bytes(),
            capability: piece_token(m),
        })
    };
    let ctx = ctx();
    let scopes = write_scopes(&pool_data(&c.coord.pools), &ctx, CAP).unwrap();
    let stager = PeerEcStager::new(
        planned.clone(),
        PieceScope {
            scope: scope(),
            placement_generation: 1,
            topology_generation: 1,
        },
        &mut conn,
        &mut health,
        &mut clock,
        &mut mint,
    );
    let plan = cluster_plan(&planned, &coder, &*c.coord.set, &scopes, &stager, 1).unwrap();
    let req = put_req(body.len() as u64, b"s4e/across");
    let limits = ec_limits(body.len() as u64, 4, limits).unwrap();
    let home = scopes
        .iter()
        .find(|(p, _)| *p == planned.members()[0].pool)
        .unwrap()
        .1
        .clone();
    let mut s = PutSession::begin(
        &ctx,
        &*c.coord.set,
        home,
        &req,
        &limits,
        StagingLeaseId::from_bytes([0x41; 16]).unwrap(),
    )
    .unwrap();
    assert!(s.set_ec(&ctx, plan).unwrap());
    let mut ids = PieceIds(0xB0, 0);
    let (written, log) = logged_debug(|| {
        rt_coord.block_on(async {
            for w in body.chunks(1 << 20) {
                s.write(w, &mut ids).await?;
            }
            Ok::<(), NvStxError>(())
        })
    });
    let ready = written.and_then(|()| s.finish());
    let after = stager.plan().unwrap();
    drop(stager);
    let mut states = HashMap::new();
    for (n, call) in &mut conn.sessions {
        let env = envelope(
            &scope(),
            method::STAGE_STATUS,
            1_000,
            Req::StageStatus(pp::StageStatus {}),
        );
        let answer = call.call(&env, 1_000).unwrap();
        let got = match answer.body.as_ref() {
            Some(Resp::StageStatusAnswer(a)) => a
                .stages
                .iter()
                .map(|x| (x.stage_id.clone(), x.state))
                .collect(),
            other => panic!("{other:?}"),
        };
        states.insert(*n, got);
    }
    let calls = conn
        .sessions
        .iter()
        .map(|(n, c)| (*n, c.calls.clone()))
        .collect();
    Run {
        ready,
        selected: sel,
        planned,
        after,
        faulty,
        calls,
        states,
        log,
    }
}

/// Every receipt of the stripe in member order: the data records', then the parity records'.
fn stripe_receipts(ready: &PutReady) -> Vec<DurabilityReceipt> {
    let rows = ready.ec().expect("an erasure-coded PUT");
    assert_eq!(rows.stripes().len(), 1, "one stripe");
    ready
        .receipts()
        .iter()
        .chain(rows.stripes()[0].parity())
        .cloned()
        .collect()
}

/// The stripe's shape on the servers: members per server, all on distinct pools.
fn per_server(c: &Cluster, receipts: &[DurabilityReceipt]) -> BTreeMap<ServerId, usize> {
    let pools: BTreeSet<DriveId> = receipts.iter().map(|r| r.locator.pool_id).collect();
    assert_eq!(pools.len(), receipts.len(), "every member on its own pool");
    let mut m = BTreeMap::new();
    for r in receipts {
        *m.entry(c.server_of(&r.node)).or_insert(0) += 1;
    }
    m
}

/// A member's bytes read back from the node that holds it, through its receipt's locator.
fn read_member(rt: &tokio::runtime::Runtime, n: &Node, r: &DurabilityReceipt) -> Vec<u8> {
    let c = ctx();
    let sc = c.scope();
    let scope = StoreScope {
        capability: tid(0x99),
        tenant: sc.tenant,
        namespace: sc.namespace,
        allocation: AllocationId::from_bytes(r.locator.allocation_id).unwrap(),
        allocation_generation: 1,
        ops: StoreOps::READ,
        writer_epoch: None,
    };
    let mut buf = vec![0u8; usize::try_from(r.stored_length).unwrap() + 4096];
    let got = rt
        .block_on(n.set.read_record(
            &scope,
            ReadRequest {
                record_id: r.record_id,
                security_domain: r.security_domain,
                locator: r.locator,
                range: None,
            },
            &mut buf,
        ))
        .unwrap();
    got.payload[..usize::try_from(r.logical_length).unwrap()].to_vec()
}

/// (1) ALLOW: a stripe on 3 servers × 2 pools (E3, `ec4p2-server1`) gives 6 receipts on 3 nodes and 6 distinct pools,
/// at most 2 per server, the coordinator's 2 members local; every peer data member reads back from its peer byte-equal
/// to its slice of the body; the publication commits one member row per receipt, naming the node that holds it.
/// (4) Each member's durable time is logged at debug, once per member (S4.32 S5k).
#[test]
fn s432_s4e_a_stripe_on_three_servers_gives_six_receipts_on_three_nodes() {
    let c = cluster("three", 2, 2);
    let body = body_of(LEN);
    let run = put_across(&c, ProtectionPolicyId::Ec4p2Server1, Fault::None, &body);
    let ready = run.ready.expect("the stripe is durable on 3 servers");
    let receipts = stripe_receipts(&ready);
    assert_eq!(receipts.len(), 6);
    let nodes: BTreeSet<NodeId> = receipts.iter().map(|r| r.node).collect();
    assert_eq!(nodes.len(), 3, "6 receipts on 3 nodes");
    let shape = per_server(&c, &receipts);
    assert_eq!(shape.len(), 3);
    assert!(
        shape.values().all(|n| *n == 2),
        "at most 2 per server: {shape:?}"
    );
    assert_eq!(
        receipts
            .iter()
            .filter(|r| r.node == node(COORD))
            .map(|r| r.record_id)
            .collect::<Vec<_>>(),
        receipts[..2]
            .iter()
            .map(|r| r.record_id)
            .collect::<Vec<_>>(),
        "members 0 and 1 on the coordinator"
    );
    assert_eq!(run.after, run.planned, "nothing re-placed");
    // the peer data members are the body's bytes on the peers' own pools
    let rt = rt();
    let rs = LEN / 4;
    for (i, r) in receipts.iter().enumerate().take(4) {
        let holder = c
            .nodes()
            .into_iter()
            .find(|n| node(n.node) == r.node)
            .unwrap();
        assert_eq!(
            read_member(&rt, holder, r),
            body[i * rs..(i + 1) * rs],
            "member {i}"
        );
    }
    // the publication's member rows name the holders
    let sha = *ready.sha256().expect("whole digest");
    let commit = CommitId::from_bytes([0x61; 16]).unwrap();
    let req = put_req(LEN as u64, b"s4e/across");
    let verdict = ready.verdict(commit, [0x5A; 16], LEN as u64, &sha).unwrap();
    let ctx = ctx();
    let md = Mem::default();
    rt.block_on(publish(
        &md,
        &PublishRequest {
            commit_id: commit,
            manifest_id: ManifestId::from_bytes([0x71; 16]).unwrap(),
            receipts: ready.receipts(),
            etag: b"\"e\"".to_vec(),
            committed_at_ns: 1,
            ec: ready.ec(),
            audit_event_id: AuditEventId::from_bytes([0xA3; 16]).unwrap(),
            outbox_event_id: OutboxEventId::from_bytes([0x22; 16]).unwrap(),
            ..publish_request_default(&ctx, &req, &verdict)
        },
    ))
    .unwrap();
    let entries = md.rows_of::<RecordDirectoryEntry>();
    assert_eq!(entries.len(), 6, "one row per member");
    let placed: BTreeSet<Vec<u8>> = entries
        .iter()
        .flat_map(|e| e.placements.iter().map(|p| p.node_id.clone()))
        .collect();
    assert_eq!(
        placed,
        nodes.iter().map(|n| n.as_bytes().to_vec()).collect(),
        "the rows name the 3 holders"
    );
    // (4) each member's durable time at debug, once per member
    let durable: Vec<&str> = run
        .log
        .lines()
        .filter(|l| l.contains("an erasure-coded member is durable"))
        .collect();
    assert_eq!(durable.len(), 6, "{}", run.log);
    for i in 0..6 {
        assert!(
            durable
                .iter()
                .any(|l| l.contains(&format!("ec.member={i} ")) && l.contains("ec.durable_us=")),
            "member {i}: {durable:?}"
        );
    }
    assert!(durable.iter().all(|l| l.contains("DEBUG")));
}

/// (2) ALLOW: on 4 servers × 2 pools (E3 at S = 4: 2, 2, 1, 1) the server holding members 2 and 3 is lost: each is
/// re-placed once on a spare pool of a server that stays within the cap of 2, so the stripe is whole on 3 servers, the
/// lost node holds none of it, and it is excluded from the PUT.
#[test]
fn s432_s4e_a_failed_peer_member_is_re_placed_within_the_caps() {
    let c = cluster("replace", 3, 2);
    let body = body_of(LEN);
    let run = put_across(
        &c,
        ProtectionPolicyId::Ec4p2Server1,
        Fault::DeadHolderOf(2),
        &body,
    );
    let dead = node(run.faulty.unwrap());
    let ready = run.ready.expect("re-placed within the caps");
    let receipts = stripe_receipts(&ready);
    assert_eq!(receipts.len(), 6);
    assert!(
        receipts.iter().all(|r| r.node != dead),
        "nothing on the lost server"
    );
    let shape = per_server(&c, &receipts);
    assert!(shape.values().all(|n| *n <= 2), "{shape:?}");
    assert_eq!(run.after.excluded(), &[dead]);
    assert_ne!(run.after, run.planned);
}

/// 320,000 bytes cut into 40,000-byte records: two 4+2 stripes, every record within one inline C4 stage.
const LEN2: usize = 320_000;

/// [`EngineLimits::DEFAULT`] with 40,000-byte records, so a [`LEN2`] body is two stripes.
fn two_stripe_limits() -> EngineLimits {
    EngineLimits {
        record_size: 40_000,
        ..EngineLimits::DEFAULT
    }
}

/// Every stripe's receipts in member order (data, then parity), stripe by stripe.
fn stripes_of(ready: &PutReady) -> Vec<Vec<DurabilityReceipt>> {
    let rows = ready.ec().expect("an erasure-coded PUT");
    let k = ready.receipts().len() / rows.stripes().len();
    rows.stripes()
        .iter()
        .zip(ready.receipts().chunks(k))
        .map(|(s, data)| data.iter().chain(s.parity()).cloned().collect())
        .collect()
}

/// S4.32 S5e, must-fix 1 (S4e-2 review M1): a member re-placed in the FIRST stripe of a PUT no longer breaks the next
/// stripe. On 4 servers × 2 pools (E3: 2, 2, 1, 1) the server holding members 2 and 3 is lost; stripe 0 re-places both
/// once within the caps, and stripe 1 (whose members object-io still names at their first slots) stages them on the
/// same replacements instead of failing with an internal error (500). The PUT completes with two stripes, no member on
/// the lost server, at most 2 per server in each stripe, and every stripe's data members read back from their holders
/// SHA-256-equal to the body.
#[test]
fn s432_s5e_m1_a_member_re_placed_mid_object_completes_and_every_stripe_reads_back() {
    let c = cluster("replace2", 3, 2);
    let body = body_of(LEN2);
    let run = put_across_with(
        &c,
        ProtectionPolicyId::Ec4p2Server1,
        Fault::DeadHolderOf(2),
        &body,
        &two_stripe_limits(),
    );
    let dead = node(run.faulty.unwrap());
    let ready = run
        .ready
        .expect("the PUT completes with a member re-placed mid-object");
    let stripes = stripes_of(&ready);
    assert_eq!(stripes.len(), 2, "two stripes");
    let rt = rt();
    let mut data = Vec::new();
    for (j, receipts) in stripes.iter().enumerate() {
        assert_eq!(receipts.len(), 6, "stripe {j}");
        assert!(
            receipts.iter().all(|r| r.node != dead),
            "stripe {j}: nothing on the lost server"
        );
        let shape = per_server(&c, receipts);
        assert!(shape.values().all(|n| *n <= 2), "stripe {j}: {shape:?}");
        for r in receipts.iter().take(4) {
            let holder = c
                .nodes()
                .into_iter()
                .find(|n| node(n.node) == r.node)
                .unwrap();
            data.extend(read_member(&rt, holder, r));
        }
    }
    // the same replacement for both stripes: members 2 and 3 sit on the same nodes in stripe 0 and stripe 1
    for i in [2, 3] {
        assert_eq!(stripes[0][i].node, stripes[1][i].node, "member {i}");
    }
    assert_eq!(
        sha(&data),
        sha(&body),
        "every stripe reads back sha256-equal"
    );
    assert_eq!(run.after.excluded(), &[dead]);
}

/// (2) DENY: on 3 servers × 2 pools no spare keeps the caps, so a lost peer's members are not re-placed: the PUT is
/// refused with the retryable `IO_ADMISSION_REJECTED` (503) and never acknowledged (no finished body, nothing to
/// publish).
#[test]
fn s432_s4e_a_lost_peer_with_no_spare_is_503_never_acked() {
    let c = cluster("lone", 2, 2);
    let run = put_across(
        &c,
        ProtectionPolicyId::Ec4p2Server1,
        Fault::DeadHolderOf(2),
        &body_of(LEN),
    );
    let Err(e) = run.ready else {
        panic!("acknowledged with a lost peer and no spare")
    };
    assert_eq!(e.code(), nv_stx_errors::io::IO_ADMISSION_REJECTED);
}

/// (3) DENY, digest mismatch: a peer whose receipts' synced digest is not the digest sent never has its member counted;
/// the coordinator abandons each such stage at the target, and with no spare within the caps the PUT is refused 503,
/// never acknowledged.
#[test]
fn s432_s4e_a_digest_mismatch_abandons_the_stage() {
    let c = cluster("digest", 2, 2);
    let run = put_across(
        &c,
        ProtectionPolicyId::Ec4p2Server1,
        Fault::TamperHolderOf(2),
        &body_of(LEN),
    );
    let Err(e) = run.ready else {
        panic!("acknowledged over a digest mismatch")
    };
    assert_eq!(e.code(), nv_stx_errors::io::IO_ADMISSION_REJECTED);
    let bad = run.faulty.unwrap();
    let calls = &run.calls[&bad];
    assert!(
        calls
            .windows(2)
            .any(|w| w == [method::STAGE_PROTECTED, method::ABANDON_STAGE]),
        "{calls:?}"
    );
    let states = &run.states[&bad];
    assert!(!states.is_empty());
    assert!(
        states.iter().all(|(_, s)| *s == state::ABANDONED),
        "every stage at the tampering peer is abandoned: {states:?}"
    );
}

/// DENY: a plan with a peer member and no peer coordinator is a wiring fault, refused before any byte.
#[test]
fn s432_s4e_a_peer_member_without_a_coordinator_is_refused() {
    let c = cluster("nocoord", 1, 6);
    let ctx = ctx();
    let scopes = write_scopes(&pool_data(&c.coord.pools), &ctx, CAP).unwrap();
    let mut members: Vec<EcMember> = scopes
        .iter()
        .take(5)
        .map(|(pool, scope)| EcMember::Local {
            pool: *pool,
            scope: scope.clone(),
        })
        .collect();
    members.push(EcMember::Peer {
        node: node(c.peers[0].node),
        allocation: AllocationId::from_bytes(c.peers[0].pools[0].1).unwrap(),
    });
    let req = put_req(LEN as u64, b"s4e/nocoord");
    let limits = ec_limits(LEN as u64, 4, &EngineLimits::DEFAULT).unwrap();
    let mut s = PutSession::begin(
        &ctx,
        &*c.coord.set,
        scopes[0].1.clone(),
        &req,
        &limits,
        StagingLeaseId::from_bytes([0x41; 16]).unwrap(),
    )
    .unwrap();
    let e = s
        .set_ec(
            &ctx,
            EcPlan {
                k: 4,
                m: 2,
                coder: crate::ec::tests::test_coder(),
                drives: &*c.coord.set,
                members,
                peers: None,
                topology_generation: 1,
            },
        )
        .unwrap_err();
    assert_eq!(e.code(), nv_stx_errors::err::ERR_INTERNAL);
}
