//! S4.32 slice S4: the C4 coordinator ([`crate::exec::peer_client`]) against real S2 targets ([`PeerTarget`]) on real
//! CP-014 pools, in process: two (or three) storages, each its own node, pool and allocation. The connector hands
//! the coordinator a session per target node whose `call` is the target's own `serve` (the wire session is the
//! acceptor's test, `acceptor::product_tests::storage_peer_tests`).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::AtomicU64;

use nv_stx_auth::capability::SessionCapKey;
use nv_stx_encoded_store::store::{EncodedStore, ReadRequest, StoreOps, StoreScope};
use nv_stx_format::locator::decode_locator;
use nv_stx_kernel::authority::replica_write::{
    ReplicaTarget, ReplicaWriteIssue, issue_replica_write,
};
use nv_stx_object_io::pipeline::drive_io::{DriveId, DriveIo, DynDriveIo, WriteDone, WriteJob};
use nv_stx_object_io::pipeline::put::RAW;
use nv_stx_rpc::features::{Feature, FeatureSet};
use nv_stx_rpc::peer::{method, state};
use nv_stx_rpc::proto;
use nv_stx_rpc::proto::envelope::Body as Req;
use nv_stx_rpc::proto::peer as pp;
use nv_stx_rpc::proto::response_envelope::Body as Resp;
use nv_stx_rpc::status::RpcStatus;
use nv_stx_types::context::AdmissionRef;
use nv_stx_types::generation::{AdmissionGeneration, InstanceGeneration, PlacementGeneration};
use nv_stx_types::id::{AllocationId, CommitId, NodeId, RecordId, SecurityDomainId};
use nv_stx_types::topology::{InstanceRef, ServiceInstanceRef, ServiceRole};

use super::super::{PoolData, PoolsStageHost};
use super::{Root, SegIds, allocation, real_pool_on};
use crate::drives::{DriveConfig, DriveSet};
use crate::exec::audit_sealer::run_tests::{ctx, tid, write_ctx};
use crate::exec::peer_client::breaker::{PeerHealth, Tuning};
use crate::exec::peer_client::plan::{CopyPlan, CopyTarget};
use crate::exec::peer_client::{
    CallError, MintFor, Minted, PeerCall, PeerConnector, PeerScope, SlotOutcome, SlotRequest,
    StageError, StageInput, envelope, stage_once, stage_peer_slots,
};
use crate::exec::peer_stage::{PeerSession, PeerTarget};

// S4.32 S4e: an erasure-coded stripe across three or four in-process storage servers, on this module's targets
#[cfg(test)]
mod s4e;

const COORD: [u8; 16] = [0xC1; 16];
const COMMIT: [u8; 16] = [0xC0; 16];
const DEVICE: [u8; 16] = [0xDD; 16];

fn node(b: [u8; 16]) -> NodeId {
    NodeId::from_bytes(b).unwrap()
}

fn instance() -> InstanceRef {
    InstanceRef {
        id: tid(0x40),
        generation: InstanceGeneration::new(1).unwrap(),
    }
}

fn admission_of(n: [u8; 16]) -> AdmissionRef {
    AdmissionRef {
        admission: tid(0x41),
        generation: AdmissionGeneration::new(2).unwrap(),
        service: ServiceInstanceRef {
            node: node(n),
            role: ServiceRole::Storage,
        },
    }
}

/// The C4 session key both ends hold (the TLS exporter's, on a real session).
fn key() -> SessionCapKey {
    SessionCapKey::new(77, [0x5A; 32])
}

fn negotiated() -> FeatureSet {
    FeatureSet::default()
        .with(Feature::CORE_V1)
        .with(Feature::PEER_PROTECT_V1)
}

fn payload(n: u8) -> Vec<u8> {
    (0..16_000u32)
        .map(|i| (i as u8).wrapping_mul(29).wrapping_add(n))
        .collect()
}

fn sha(b: &[u8]) -> Vec<u8> {
    aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, b)
        .as_ref()
        .to_vec()
}

fn record_id(n: u8) -> [u8; 16] {
    let mut b = [0x7E; 16];
    b[15] = n;
    b
}

/// The SEAM-04 §3.9 PROFILE_CONTEXT TLV of the test context (as S2's target tests write it).
fn profile_context() -> pp::RecordTlv {
    let mut v = vec![0u8; 40];
    v[..16].copy_from_slice(tid::<nv_stx_types::id::NamespaceProfileKind>(0x09).as_bytes());
    v[16..24].copy_from_slice(&3u64.to_le_bytes());
    v[24..26].copy_from_slice(&1u16.to_le_bytes());
    v[32..40].copy_from_slice(&4u64.to_le_bytes());
    pp::RecordTlv {
        typ: u32::from(nv_stx_format::record::TLV_PROFILE_CONTEXT),
        flags: u32::from(nv_stx_format::record::TLV_CRITICAL | nv_stx_format::record::TLV_IN_AAD),
        value: v,
    }
}

fn staged(n: u8) -> pp::StagedRecord {
    let p = payload(n);
    pp::StagedRecord {
        record_id: record_id(n).to_vec(),
        kind: 1,
        security_domain: [0x0F; 16].to_vec(),
        representation: Some(pp::Representation {
            representation_version: u32::from(RAW.representation_version),
            chunking_code: u32::from(RAW.chunking.code),
            chunking_version: u32::from(RAW.chunking.version),
            checksum_code: u32::from(RAW.checksum_code),
            compression_code: u32::from(RAW.compression.code),
            compression_version: u32::from(RAW.compression.version),
            encryption_code: u32::from(RAW.encryption.code),
            encryption_version: u32::from(RAW.encryption.version),
        }),
        logical_length: p.len() as u64,
        staging_lease: [0x5A; 16].to_vec(),
        payload_len: 0,
        payload_sha256: sha(&p),
        payload: p,
        tlvs: vec![profile_context()],
    }
}

fn records() -> Vec<pp::StagedRecord> {
    vec![staged(1), staged(2)]
}

fn scope() -> PeerScope {
    let c = ctx();
    let s = c.scope();
    PeerScope {
        tenant: *s.tenant.as_bytes(),
        namespace: *s.namespace.as_bytes(),
        profile_id: [0x09; 16],
        profile_version: 3,
        policy_generation: 4,
        namespace_epoch: 1,
        storage_format_version: 1,
        request_id: [0x44; 16],
        commit_id: COMMIT,
        trace: vec![0xAA; 32],
        config_generation: 7,
    }
}

/// The coordinator kernel's `ReplicaWrite` for `target`'s allocation `alloc` (records 1 and 2 of [`COMMIT`]).
fn mint_for(target: [u8; 16], alloc: [u8; 16], k: &SessionCapKey) -> Vec<u8> {
    let service = ServiceInstanceRef {
        node: node(target),
        role: ServiceRole::Storage,
    };
    let ids: Vec<RecordId> = [1u8, 2]
        .iter()
        .map(|n| RecordId::from_bytes(record_id(*n)).unwrap())
        .collect();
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
            target: ReplicaTarget {
                instance: instance(),
                service,
                admission: admission_of(target),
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
        k,
    )
    .unwrap()
    .token()
    .to_vec()
}

/// Every write fails as a pool whose `fdatasync` fails (the target answers its code and no receipt).
struct FailingDrives(Vec<DriveId>);

impl DriveIo for FailingDrives {
    fn pools(&self) -> &[DriveId] {
        &self.0
    }

    async fn write(&self, _pool: DriveId, job: WriteJob) -> WriteDone {
        WriteDone {
            receipts: Err(
                nv_stx_errors::NvStxError::builder(nv_stx_errors::pf::PF_FLUSH_FAILED).build(),
            ),
            payloads: job.records.into_iter().map(|r| r.payload).collect(),
        }
    }
}

/// One storage node as a C4 target: its own node, pool and allocation.
struct Storage {
    node: [u8; 16],
    alloc: [u8; 16],
    pool: DriveId,
    _root: Root,
    set: Arc<DriveSet<nv_stx_cp_014_xfs_store::store::XfsStore>>,
    target: PeerTarget<PoolsStageHost>,
}

fn storage(tag: &str, n: [u8; 16], failing: bool) -> Storage {
    let pool = [n[0] ^ 0xE0; 16];
    let alloc = [n[0] ^ 0xA0; 16];
    let ids = Arc::new(SegIds(AtomicU64::new(0)));
    let (root, store) = real_pool_on(&format!("s432s4-{tag}"), pool, alloc, &ids, 1 << 26, n);
    let set = Arc::new(DriveSet::new(vec![store], DriveConfig::GENERIC).unwrap());
    let real: Arc<dyn DynDriveIo> = Arc::clone(&set) as Arc<dyn DynDriveIo>;
    let drives: Arc<dyn DynDriveIo> = if failing {
        Arc::new(FailingDrives(vec![pool]))
    } else {
        real
    };
    let host = PoolsStageHost {
        pools: vec![PoolData {
            id: pool,
            allocations: vec![allocation(alloc)],
            placement: None,
        }],
        drives,
        placement: PlacementGeneration::new(1).unwrap(),
        reader: None,
        owners: None,
    };
    Storage {
        node: n,
        alloc,
        pool,
        _root: root,
        set,
        target: PeerTarget::new(node(n), instance(), DEVICE, admission_of(n), host),
    }
}

/// The coordinator's session to one in-process target: `call` is the target's `serve` on its own runtime.
struct InProc<'a> {
    rt: &'a tokio::runtime::Runtime,
    target: &'a Storage,
    session: PeerSession,
    key: SessionCapKey,
    /// Tampers each StageReceipt's first payload digest (a torn or wrong write as the coordinator sees it).
    tamper: bool,
    calls: Vec<u32>,
}

impl PeerCall for InProc<'_> {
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
        let mut r = self
            .rt
            .block_on(self.target.target.serve(&mut self.session, env));
        if self.tamper
            && let Some(Resp::StageReceipt(x)) = r.body.as_mut()
            && let Some(d) = x.receipts.first_mut()
        {
            d.payload_sha256[0] ^= 1;
        }
        Ok(r)
    }
}

fn in_proc<'a>(rt: &'a tokio::runtime::Runtime, target: &'a Storage, tamper: bool) -> InProc<'a> {
    InProc {
        rt,
        target,
        session: PeerSession::new(ServiceRole::Storage, node(COORD), key(), negotiated()),
        key: key(),
        tamper,
        calls: Vec::new(),
    }
}

/// The coordinator's sessions to every in-process target; a node without one is unreachable.
struct Connector<'a> {
    sessions: HashMap<[u8; 16], InProc<'a>>,
    dials: Vec<[u8; 16]>,
}

impl PeerConnector for Connector<'_> {
    fn session(&mut self, n: NodeId, _within_ms: u64) -> Result<&mut dyn PeerCall, CallError> {
        self.dials.push(*n.as_bytes());
        self.sessions
            .get_mut(n.as_bytes())
            .map(|s| s as &mut dyn PeerCall)
            .ok_or(CallError::Unreachable)
    }
    fn drop_session(&mut self, _: &NodeId) {}
}

fn rt() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap()
}

/// The stage states `s` holds for [`COMMIT`], as the coordinator asks for them.
fn states(s: &mut InProc<'_>) -> Vec<(Vec<u8>, u32)> {
    let env = envelope(
        &scope(),
        method::STAGE_STATUS,
        1_000,
        Req::StageStatus(pp::StageStatus {}),
    );
    match s.call(&env, 1_000).unwrap().body.as_ref() {
        Some(Resp::StageStatusAnswer(a)) => a
            .stages
            .iter()
            .cloned()
            .map(|x| (x.stage_id, x.state))
            .collect(),
        other => panic!("{other:?}"),
    }
}

/// Reads a record's copy back from `s`'s own pool through its receipt's locator.
fn read_back(rt: &tokio::runtime::Runtime, s: &Storage, d: &pp::DurabilityReceipt) -> Vec<u8> {
    let loc = decode_locator(&d.locator).unwrap();
    assert_eq!(
        loc.allocation_id, s.alloc,
        "a copy in the peer's own allocation"
    );
    assert_eq!(loc.pool_id, s.pool);
    let c = ctx();
    let sc = c.scope();
    let scope = StoreScope {
        capability: tid(0x99),
        tenant: sc.tenant,
        namespace: sc.namespace,
        allocation: AllocationId::from_bytes(s.alloc).unwrap(),
        allocation_generation: 1,
        ops: StoreOps::READ,
        writer_epoch: None,
    };
    let mut buf = vec![0u8; usize::try_from(d.stored_length).unwrap() + 4096];
    let rid = <[u8; 16]>::try_from(d.record_id.as_slice()).unwrap();
    let got = rt
        .block_on(s.set.read_record(
            &scope,
            ReadRequest {
                record_id: RecordId::from_bytes(rid).unwrap(),
                security_domain: SecurityDomainId::from_bytes([0x0F; 16]).unwrap(),
                locator: loc,
                range: None,
            },
            &mut buf,
        ))
        .unwrap();
    got.payload[..usize::try_from(d.logical_length).unwrap()].to_vec()
}

/// ALLOW, 2 storages in process: the coordinator's StageProtected to the peer yields a receipt that names the PEER
/// node (the session's verified peer, checked by S2's `validate_stage_receipt`), each record's synced digest equal to
/// the SHA-256 of the payload the coordinator sent, and the copy reads back byte-equal from the peer's own pool (q117:
/// peer copy bytes = local copy bytes).
#[test]
fn s432_s4_a_peer_copy_yields_a_receipt_naming_the_peer() {
    let rt = rt();
    let peer = storage("allow", [0x12; 16], false);
    let mut s = in_proc(&rt, &peer, false);
    let recs = records();
    let sc = scope();
    let cap = mint_for(peer.node, peer.alloc, &key());
    let r = stage_once(
        &mut s,
        &StageInput {
            scope: &sc,
            stage_id: [0x51; 16],
            allocation: peer.alloc,
            role: nv_stx_rpc::peer::role::REPLICA,
            index: 1,
            placement_generation: 1,
            topology_generation: 1,
            capability: cap,
            records: &recs,
        },
        5_000,
    )
    .expect("a held receipt");
    assert_eq!(r.target_node, peer.node.to_vec());
    assert_eq!(r.receipts.len(), 2);
    for (d, rec) in r.receipts.iter().zip(&recs) {
        assert_eq!(d.node, peer.node.to_vec(), "each receipt names the peer");
        assert_eq!(d.payload_sha256, sha(&rec.payload));
        let got = read_back(&rt, &peer, d);
        assert_eq!(
            got, rec.payload,
            "the peer's copy is the coordinator's bytes"
        );
    }
    assert_eq!(
        s.calls,
        vec![method::STAGE_PROTECTED],
        "no abandon on success"
    );
    assert_eq!(states(&mut s), vec![([0x51; 16].to_vec(), state::DURABLE)]);
}

/// DENY, digest mismatch: a receipt whose synced digest is not the digest sent is refused by the coordinator's
/// check, never counted, and the stage is abandoned at the target.
#[test]
fn s432_s4_a_digest_mismatch_is_refused_and_abandoned() {
    let rt = rt();
    let peer = storage("digest", [0x13; 16], false);
    let mut s = in_proc(&rt, &peer, true);
    let recs = records();
    let sc = scope();
    let got = stage_once(
        &mut s,
        &StageInput {
            scope: &sc,
            stage_id: [0x52; 16],
            allocation: peer.alloc,
            role: nv_stx_rpc::peer::role::REPLICA,
            index: 1,
            placement_generation: 1,
            topology_generation: 1,
            capability: mint_for(peer.node, peer.alloc, &key()),
            records: &recs,
        },
        5_000,
    );
    assert_eq!(
        got,
        Err(StageError::BadReceipt(
            "the synced payload digest is not the digest sent"
        ))
    );
    assert_eq!(
        s.calls,
        vec![method::STAGE_PROTECTED, method::ABANDON_STAGE]
    );
    assert_eq!(
        states(&mut s),
        vec![([0x52; 16].to_vec(), state::ABANDONED)]
    );
    // DENY, the coordinator's own input: a record whose stated digest is not its payload's is never sent
    let mut bad = records();
    bad[0].payload_sha256[0] ^= 1;
    let mut fresh = in_proc(&rt, &peer, false);
    assert!(matches!(
        stage_once(
            &mut fresh,
            &StageInput {
                scope: &sc,
                stage_id: [0x53; 16],
                allocation: peer.alloc,
                role: nv_stx_rpc::peer::role::REPLICA,
                index: 1,
                placement_generation: 1,
                topology_generation: 1,
                capability: mint_for(peer.node, peer.alloc, &key()),
                records: &bad,
            },
            5_000,
        ),
        Err(StageError::Input(_))
    ));
    assert!(fresh.calls.is_empty(), "nothing sent");
}

fn allocs(storages: &[&Storage]) -> HashMap<[u8; 16], [u8; 16]> {
    storages.iter().map(|s| (s.node, s.alloc)).collect()
}

fn mint_on(by_node: HashMap<[u8; 16], [u8; 16]>) -> impl FnMut(&MintFor<'_>) -> Option<Minted> {
    move |m: &MintFor<'_>| {
        let alloc = *by_node.get(m.node.as_bytes())?;
        let mut stage = [0x60; 16];
        stage[0] = m.node.as_bytes()[0];
        Some(Minted {
            stage_id: stage,
            allocation: alloc,
            capability: mint_for(*m.node.as_bytes(), alloc, m.cap_key),
        })
    }
}

/// A peer failing mid-stage (its fdatasync fails, so it answers no receipt): the coordinator abandons that stage,
/// counts the failure against the peer's breaker, drops it from this PUT's eligible set and re-places the slot ONCE on
/// the next eligible server, whose receipt it holds. The other slot is untouched. With no server left (2 servers),
/// the slot stays failed and nothing is held beyond the receipts in hand.
#[test]
fn s432_s4_a_peer_failing_mid_stage_is_abandoned_and_re_placed_once() {
    let rt = rt();
    let bad = storage("midfail", [0x21; 16], true);
    let good = storage("good", [0x22; 16], false);
    let spare = storage("spare", [0x23; 16], false);
    let mut conn = Connector {
        sessions: [&bad, &good, &spare]
            .into_iter()
            .map(|s| (s.node, in_proc(&rt, s, false)))
            .collect(),
        dials: Vec::new(),
    };
    let eligible = [node(bad.node), node(good.node), node(spare.node)];
    let mut health = PeerHealth::new(Tuning::default());
    for e in &eligible {
        health.add_peer(*e);
    }
    let mut plan = CopyPlan::new(
        node(COORD),
        &[
            CopyTarget::Local([0xEE; 16]),
            CopyTarget::Peer(node(bad.node)),
            CopyTarget::Peer(node(good.node)),
        ],
    )
    .unwrap();
    let recs = records();
    let sc = scope();
    let mut clock = 0u64;
    let mut now = || {
        clock += 10;
        clock
    };
    let mut mint = mint_on(allocs(&[&bad, &good, &spare]));
    let out = stage_peer_slots(
        &mut plan,
        &eligible,
        &mut health,
        &mut now,
        &mut conn,
        &mut mint,
        &SlotRequest {
            scope: &sc,
            placement_generation: 1,
            topology_generation: 1,
            records: &recs,
            put_deadline_ms: 30_000,
        },
    );
    assert_eq!(out.len(), 2);
    match &out[0] {
        SlotOutcome::Held {
            slot: 1,
            node: n,
            receipt,
        } => {
            assert_eq!(
                *n,
                node(spare.node),
                "re-placed on the next eligible server"
            );
            assert_eq!(receipt.target_node, spare.node.to_vec());
        }
        other => panic!("{other:?}"),
    }
    assert!(matches!(&out[1], SlotOutcome::Held { slot: 2, node: n, .. } if *n == node(good.node)));
    assert_eq!(
        plan.targets(),
        vec![
            CopyTarget::Local([0xEE; 16]),
            CopyTarget::Peer(node(spare.node)),
            CopyTarget::Peer(node(good.node))
        ]
    );
    assert_eq!(plan.excluded(), &[node(bad.node)]);
    let b = conn.sessions.get_mut(&bad.node).unwrap();
    assert_eq!(
        b.calls,
        vec![method::STAGE_PROTECTED, method::ABANDON_STAGE]
    );
    let mut stage = [0x60; 16];
    stage[0] = bad.node[0];
    assert_eq!(states(b), vec![(stage.to_vec(), state::ABANDONED)]);

    // 2 servers: the one peer fails and nobody is left; the slot fails, no receipt is invented
    let lone_bad = storage("lone", [0x31; 16], true);
    let mut conn = Connector {
        sessions: [(lone_bad.node, in_proc(&rt, &lone_bad, false))]
            .into_iter()
            .collect(),
        dials: Vec::new(),
    };
    let mut plan = CopyPlan::new(
        node(COORD),
        &[
            CopyTarget::Local([0xEE; 16]),
            CopyTarget::Peer(node(lone_bad.node)),
        ],
    )
    .unwrap();
    let mut health = PeerHealth::new(Tuning::default());
    health.add_peer(node(lone_bad.node));
    let mut mint = mint_on(allocs(&[&lone_bad]));
    let out = stage_peer_slots(
        &mut plan,
        &[node(lone_bad.node)],
        &mut health,
        &mut now,
        &mut conn,
        &mut mint,
        &SlotRequest {
            scope: &sc,
            placement_generation: 1,
            topology_generation: 1,
            records: &recs,
            put_deadline_ms: 30_000,
        },
    );
    assert!(matches!(
        &out[..],
        [SlotOutcome::Failed {
            slot: 1,
            error: StageError::Refused(RpcStatus::Failed, _)
        }]
    ));
}

/// The breaker excludes a peer that keeps failing: after 3 failed slots (3 PUTs) its breaker is open, and the 4th PUT
/// never dials it (its slot is re-placed without a call).
#[test]
fn s432_s4_an_open_breaker_keeps_the_peer_out_of_later_puts() {
    let rt = rt();
    let bad = storage("brk-bad", [0x41; 16], true);
    let good = storage("brk-good", [0x42; 16], false);
    let mut conn = Connector {
        sessions: [&bad, &good]
            .into_iter()
            .map(|s| (s.node, in_proc(&rt, s, false)))
            .collect(),
        dials: Vec::new(),
    };
    // the failing peer is the only eligible one, so every slot it fails stays failed (no re-place to count against
    // another peer); the good peer is reachable but never a target
    let eligible = [node(bad.node)];
    let mut health = PeerHealth::new(Tuning::default());
    health.add_peer(node(bad.node));
    health.add_peer(node(good.node));
    let recs = records();
    let sc = scope();
    let mut clock = 0u64;
    let mut now = || {
        clock += 10;
        clock
    };
    let mut mint = mint_on(allocs(&[&bad, &good]));
    for put in 0..4 {
        conn.dials.clear();
        let mut plan = CopyPlan::new(
            node(COORD),
            &[
                CopyTarget::Local([0xEE; 16]),
                CopyTarget::Peer(node(bad.node)),
            ],
        )
        .unwrap();
        let out = stage_peer_slots(
            &mut plan,
            &eligible,
            &mut health,
            &mut now,
            &mut conn,
            &mut mint,
            &SlotRequest {
                scope: &sc,
                placement_generation: 1,
                topology_generation: 1,
                records: &recs,
                put_deadline_ms: 30_000,
            },
        );
        assert!(matches!(&out[..], [SlotOutcome::Failed { slot: 1, .. }]));
        if put < 3 {
            assert!(conn.dials.contains(&bad.node), "PUT {put} dialled the peer");
        } else {
            assert!(
                !conn.dials.contains(&bad.node),
                "the open breaker kept the failing peer out"
            );
        }
    }
    assert_eq!(health.open_count(), 1);
}

/// #3672 review H1 (REGRESSION, end to end): a half-open peer's probe that ends `NeedsS2b` sends nothing and hands the
/// probe back, so the peer stays eligible and the next PUT's probe stages to it (Held): it never wedges half-open.
#[test]
fn s432_s4_a_needs_s2b_probe_does_not_wedge_a_half_open_peer() {
    let rt = rt();
    let peer = storage("h1-peer", [0x46; 16], false);
    let mut conn = Connector {
        sessions: [&peer]
            .into_iter()
            .map(|s| (s.node, in_proc(&rt, s, false)))
            .collect(),
        dials: Vec::new(),
    };
    let p = node(peer.node);
    let eligible = [p];
    let mut health = PeerHealth::new(Tuning::default());
    health.add_peer(p);
    for t in [0u64, 1, 2] {
        health.on_failure(&p, t);
    }
    assert!(!health.eligible(&p, 3), "open");
    let sc = scope();
    let mut clock = 600_000u64; // past any open period: the next admit goes half-open and takes the probe
    let mut now = || {
        clock += 10;
        clock
    };
    let mut mint = mint_on(allocs(&[&peer]));
    let mut big = staged(1);
    big.payload = vec![0x5B; 70 * 1024];
    big.payload_sha256 = sha(&big.payload);
    big.logical_length = big.payload.len() as u64;
    for (recs, want_held) in [(vec![big], false), (records(), true)] {
        let mut plan = CopyPlan::new(
            node(COORD),
            &[CopyTarget::Local([0xEE; 16]), CopyTarget::Peer(p)],
        )
        .unwrap();
        let out = stage_peer_slots(
            &mut plan,
            &eligible,
            &mut health,
            &mut now,
            &mut conn,
            &mut mint,
            &SlotRequest {
                scope: &sc,
                placement_generation: 1,
                topology_generation: 1,
                records: &recs,
                put_deadline_ms: 30_000,
            },
        );
        if want_held {
            assert!(
                matches!(&out[..], [SlotOutcome::Held { slot: 1, .. }]),
                "the released probe staged: {out:?}"
            );
        } else {
            assert!(matches!(
                &out[..],
                [SlotOutcome::Failed {
                    slot: 1,
                    error: StageError::NeedsS2b
                }]
            ));
            assert!(
                health.eligible(&p, 600_000),
                "the NeedsS2b probe was handed back: the peer is still eligible"
            );
        }
    }
}

/// DENY, fail closed: a record over the derived inline bound (`MAX_STAGED_PAYLOAD`), and a stage whose records each
/// fit but whose frame does not fit `FRAME_BODY_MAX` (SEAM-08 §3.3, 64 KiB), are refused `NeedsS2b` before anything
/// is sent (the windowed path is slice S2b's).
#[test]
fn s432_s4_an_over_bound_stage_needs_s2b_and_is_never_sent() {
    let rt = rt();
    let peer = storage("s2b", [0x14; 16], false);
    let mut s = in_proc(&rt, &peer, false);
    let mut big = staged(1);
    big.payload = vec![0x5B; 70 * 1024];
    big.payload_sha256 = sha(&big.payload);
    big.logical_length = big.payload.len() as u64;
    let recs = [big];
    let sc = scope();
    let got = stage_once(
        &mut s,
        &StageInput {
            scope: &sc,
            stage_id: [0x54; 16],
            allocation: peer.alloc,
            role: nv_stx_rpc::peer::role::REPLICA,
            index: 1,
            placement_generation: 1,
            topology_generation: 1,
            capability: mint_for(peer.node, peer.alloc, &key()),
            records: &recs,
        },
        5_000,
    );
    assert_eq!(got, Err(StageError::NeedsS2b));
    // two records, each within MAX_STAGED_PAYLOAD, whose frame together is over 64 KiB
    let mut a = staged(1);
    a.payload = vec![0x5C; nv_stx_rpc::peer::MAX_STAGED_PAYLOAD];
    a.payload_sha256 = sha(&a.payload);
    a.logical_length = a.payload.len() as u64;
    let mut b = a.clone();
    b.record_id = record_id(2).to_vec();
    let two = [a, b];
    let got = stage_once(
        &mut s,
        &StageInput {
            scope: &sc,
            stage_id: [0x55; 16],
            allocation: peer.alloc,
            role: nv_stx_rpc::peer::role::REPLICA,
            index: 1,
            placement_generation: 1,
            topology_generation: 1,
            capability: mint_for(peer.node, peer.alloc, &key()),
            records: &two,
        },
        5_000,
    );
    assert_eq!(got, Err(StageError::NeedsS2b));
    assert!(s.calls.is_empty(), "nothing sent");
}

// ---- S4.32 S5 prerequisite MED-3: one PUT deadline across slots, attempts and abandons ----

/// One PEER call a [`Slow`] peer saw: its method, the shared clock when it arrived, and the deadline it was given.
type Seen = (u32, u64, u64);

/// MED-3's peer, on a clock shared with the coordinator (no sleeps): each `StageProtected` either hangs, spending its
/// whole deadline and answering nothing (`answer_after_ms` `None`), or is refused `FAILED` after `answer_after_ms`; an
/// `AbandonStage` answers in 1 ms. Every call is logged.
struct Slow {
    peer: [u8; 16],
    clock: std::rc::Rc<std::cell::Cell<u64>>,
    answer_after_ms: Option<u64>,
    key: SessionCapKey,
    log: std::rc::Rc<std::cell::RefCell<Vec<Seen>>>,
}

impl PeerCall for Slow {
    fn peer_node(&self) -> NodeId {
        node(self.peer)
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
        deadline_ms: u64,
    ) -> Result<proto::ResponseEnvelope, CallError> {
        let at = self.clock.get();
        self.log.borrow_mut().push((env.method, at, deadline_ms));
        if env.method != method::STAGE_PROTECTED {
            self.clock.set(at + 1);
            return Ok(proto::ResponseEnvelope {
                status: RpcStatus::Ok.to_wire(),
                error: None,
                required: None,
                body: Some(Resp::StageAbandoned(pp::StageAbandoned { abandoned: 1 })),
            });
        }
        match self.answer_after_ms {
            Some(d) if d < deadline_ms => {
                self.clock.set(at + d);
                Ok(proto::ResponseEnvelope {
                    status: RpcStatus::Failed.to_wire(),
                    error: Some(
                        nv_stx_errors::NvStxError::builder(nv_stx_errors::err::ERR_INTERNAL)
                            .build()
                            .to_status()
                            .into(),
                    ),
                    required: None,
                    body: None,
                })
            }
            _ => {
                self.clock.set(at + deadline_ms);
                Err(CallError::Deadline)
            }
        }
    }
}

struct SlowConnector {
    sessions: HashMap<[u8; 16], Slow>,
}

impl PeerConnector for SlowConnector {
    fn session(&mut self, n: NodeId, _within_ms: u64) -> Result<&mut dyn PeerCall, CallError> {
        self.sessions
            .get_mut(n.as_bytes())
            .map(|s| s as &mut dyn PeerCall)
            .ok_or(CallError::Unreachable)
    }
    fn drop_session(&mut self, _: &NodeId) {}
}

/// The coordinator side of a PUT of `peers` (node, answer_after_ms), every peer eligible and one slot each, staged
/// under `put_deadline_ms` from clock 1 000: the outcomes, the clock at the end, the calls the peers saw and the
/// breaker state.
fn slow_put(
    peers: &[([u8; 16], Option<u64>)],
    put_deadline_ms: u64,
) -> (Vec<SlotOutcome>, u64, Vec<Seen>, PeerHealth) {
    let clock = std::rc::Rc::new(std::cell::Cell::new(1_000u64));
    let log = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
    let mut conn = SlowConnector {
        sessions: peers
            .iter()
            .map(|(n, after)| {
                (
                    *n,
                    Slow {
                        peer: *n,
                        clock: std::rc::Rc::clone(&clock),
                        answer_after_ms: *after,
                        key: key(),
                        log: std::rc::Rc::clone(&log),
                    },
                )
            })
            .collect(),
    };
    let eligible: Vec<NodeId> = peers.iter().map(|(n, _)| node(*n)).collect();
    let mut health = PeerHealth::new(Tuning::default());
    for e in &eligible {
        health.add_peer(*e);
    }
    let mut targets = vec![CopyTarget::Local([0xEE; 16])];
    targets.extend(eligible.iter().map(|n| CopyTarget::Peer(*n)));
    let mut plan = CopyPlan::new(node(COORD), &targets).unwrap();
    let recs = records();
    let sc = scope();
    let c = std::rc::Rc::clone(&clock);
    let mut now = move || c.get();
    let mut mint = |m: &MintFor<'_>| {
        Some(Minted {
            stage_id: [m.node.as_bytes()[0]; 16],
            allocation: [0xA5; 16],
            capability: vec![0x01],
        })
    };
    let out = stage_peer_slots(
        &mut plan,
        &eligible,
        &mut health,
        &mut now,
        &mut conn,
        &mut mint,
        &SlotRequest {
            scope: &sc,
            placement_generation: 1,
            topology_generation: 1,
            records: &recs,
            put_deadline_ms,
        },
    );
    let log = log.borrow().clone();
    (out, clock.get(), log, health)
}

/// DENY (MED-3, design §3.5): two hung peer slots of one PUT run one after another, each with a ~2 s slot deadline,
/// under a 3 s PUT deadline. Together they never outlast it: the first slot gets its full slot deadline, the second
/// only what is left, the first slot's abandon runs inside the remainder, and no call of the PUT (stage or abandon)
/// has a deadline reaching past the PUT's end. The first peer's timeout counts against its breaker; the second's, cut
/// short by the PUT's own budget, does not (no health signal).
#[test]
fn s432_put_deadline_spans_slots() {
    let (a, b) = ([0x71; 16], [0x72; 16]);
    let (out, end, log, health) = slow_put(&[(a, None), (b, None)], 3_000);
    let put_end = 1_000 + 3_000;
    assert!(
        matches!(
            &out[..],
            [
                SlotOutcome::Failed {
                    slot: 1,
                    error: StageError::Call(CallError::Deadline)
                },
                SlotOutcome::Failed {
                    slot: 2,
                    error: StageError::Call(CallError::Deadline)
                }
            ]
        ),
        "{out:?}"
    );
    assert!(
        end <= put_end,
        "the slots together never outlast the PUT deadline: ended at {end}, deadline {put_end}"
    );
    for (m, at, d) in &log {
        assert!(
            at + d <= put_end,
            "a call (method {m}) at {at} with deadline {d} reaches past the PUT's end {put_end}: {log:?}"
        );
    }
    let stages: Vec<&Seen> = log
        .iter()
        .filter(|(m, _, _)| *m == method::STAGE_PROTECTED)
        .collect();
    assert_eq!(stages.len(), 2, "{log:?}");
    assert_eq!(stages[0].2, 2_000, "the first slot: its own slot deadline");
    assert!(
        stages[1].2 < 2_000,
        "the second slot: only what was left, {log:?}"
    );
    assert_eq!(health.failures(&node(a)), 1, "a full slot deadline missed");
    assert_eq!(
        health.failures(&node(b)),
        0,
        "a deadline the PUT's own budget cut short is not the peer's failure"
    );
}

/// DENY (S4.32 S5, #3900 M1): an `AbandonStage` gets at most its slot's own deadline, never the rest of a long PUT
/// budget: a peer that refuses after 100 ms of a 60 s PUT gets its abandon with the 2 s slot deadline, so a hung peer
/// that ignores the abandon cannot use up the PUT.
#[test]
fn s432_s5_abandon_gets_min_of_slot_and_left() {
    let p = [0x74; 16];
    let (out, _, log, _) = slow_put(&[(p, Some(100))], 60_000);
    assert!(
        matches!(
            &out[..],
            [SlotOutcome::Failed {
                slot: 1,
                error: StageError::Refused(RpcStatus::Failed, _)
            }]
        ),
        "{out:?}"
    );
    let stage = log[0].2;
    assert!(stage < 60_000, "the stage has its slot deadline: {log:?}");
    assert_eq!(
        log,
        vec![
            (method::STAGE_PROTECTED, 1_000, stage),
            (method::ABANDON_STAGE, 1_100, stage)
        ],
        "the abandon gets min(slot, left) = the slot deadline, not the 59.9 s left"
    );
}

/// S4.32 S5 (#3900 L1): a Deadline the PUT's budget cut short is charged to the peer when the cut deadline still gave
/// it at least the base slot deadline of an empty stage (a blackholed peer under tight budgets still trips its
/// breaker: DENY), and is not charged when the cut left it less than that (PRESERVE MED-3's "no health signal").
#[test]
fn s432_s5_a_budget_cut_deadline_is_charged_only_past_the_base_slot_deadline() {
    let p = [0x75; 16];
    let base = PeerHealth::new(Tuning::default()).slot_deadline_ms(0, u64::MAX);
    let (out, _, _, health) = slow_put(&[(p, None)], base);
    assert!(
        matches!(
            &out[..],
            [SlotOutcome::Failed {
                error: StageError::Call(CallError::Deadline),
                ..
            }]
        ),
        "{out:?}"
    );
    assert_eq!(
        health.failures(&node(p)),
        1,
        "DENY: a full base slot deadline missed is the peer's failure"
    );
    let (_, _, _, health) = slow_put(&[(p, None)], base - 500);
    assert_eq!(
        health.failures(&node(p)),
        0,
        "PRESERVE: a deadline cut below the base is not the peer's failure"
    );
}

/// DENY (MED-3; #3672 review L1): an `AbandonStage` gets no fresh budget of its own. A peer that refuses after 1.2 s of
/// a 1.5 s PUT gets its abandon with the 0.3 s left, never a second full deadline; a peer that hangs through the whole
/// PUT deadline gets no abandon at all (nothing is left; its records stay orphans for the reclaimer). Either way no
/// call reaches past the PUT's end.
#[test]
fn s432_abandon_stays_inside_put_deadline() {
    let p = [0x73; 16];
    let put_end = 1_000 + 1_500;
    // refused after 1.2 s: the abandon gets the rest
    let (out, end, log, _) = slow_put(&[(p, Some(1_200))], 1_500);
    assert!(
        matches!(
            &out[..],
            [SlotOutcome::Failed {
                slot: 1,
                error: StageError::Refused(RpcStatus::Failed, _)
            }]
        ),
        "{out:?}"
    );
    assert_eq!(
        log,
        vec![
            (method::STAGE_PROTECTED, 1_000, 1_500),
            (method::ABANDON_STAGE, 2_200, 300)
        ],
        "the abandon runs inside the 300 ms left"
    );
    assert!(end <= put_end);
    // hung through the whole deadline: nothing left, no abandon sent
    let (out, end, log, _) = slow_put(&[(p, None)], 1_500);
    assert!(
        matches!(
            &out[..],
            [SlotOutcome::Failed {
                slot: 1,
                error: StageError::Call(CallError::Deadline)
            }]
        ),
        "{out:?}"
    );
    assert_eq!(
        log,
        vec![(method::STAGE_PROTECTED, 1_000, 1_500)],
        "no abandon past the PUT deadline"
    );
    assert_eq!(end, put_end);
}
