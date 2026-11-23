//! S4.32 slice S2: the C4 PEER target (`exec::peer_stage`) over a real CP-014 pool (real `pwritev` and `fdatasync`),
//! with `ReplicaWrite` tokens from the coordinator kernel's own issuer (`authority::replica_write`).
//!
//! - ALLOW: a legitimate stage yields a `StageReceipt` naming the target node, each record's synced digest equal to the
//!   staged payload's, and the copy reads back from the target's own allocation.
//! - DENY: an lb-role session; a token for another namespace, node or allocation; an allocation not on this node; an
//!   expired placement generation; a payload whose digest is not the coordinator's; a failed write and a failed
//!   `fdatasync` (no receipt before sync); a store receipt naming another node; another peer abandoning the stage;
//!   the issuer's own refusals (R1 a read context, R2 a non-storage or unbound target, R4 a lifetime out of bounds);
//!   a validly MACed token of any kind but 6 (#3643 review, MAJOR keys).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::sync::Arc;
use std::sync::atomic::AtomicU64;

use nv_stx_auth::capability::SessionCapKey;
use nv_stx_encoded_store::store::{EncodedStore, ReadRequest, StoreOps, StoreScope};
use nv_stx_errors::{ErrorCode, auz, err, io};
use nv_stx_format::locator::decode_locator;
use nv_stx_kernel::authority::replica_write::{
    ReplicaTarget, ReplicaWriteIssue, issue_replica_write,
};
use nv_stx_object_io::pipeline::drive_io::{DriveId, DriveIo, DynDriveIo, WriteDone, WriteJob};
use nv_stx_object_io::pipeline::put::RAW;
use nv_stx_rpc::exec::service;
use nv_stx_rpc::features::{Feature, FeatureSet};
use nv_stx_rpc::peer::{ReceiptExpect, method, role, state, validate_stage_receipt};
use nv_stx_rpc::proto;
use nv_stx_rpc::proto::envelope::Body as Req;
use nv_stx_rpc::proto::peer as pp;
use nv_stx_rpc::proto::response_envelope::Body as Resp;
use nv_stx_rpc::status::RpcStatus;
use nv_stx_types::context::AdmissionRef;
use nv_stx_types::generation::{AdmissionGeneration, InstanceGeneration, PlacementGeneration};
use nv_stx_types::id::{
    AllocationId, CommitId, InternalGenerationId, NodeId, RecordId, SecurityDomainId,
};
use nv_stx_types::scope::NamespaceScope;
use nv_stx_types::topology::{InstanceRef, ServiceInstanceRef, ServiceRole};

use super::super::{PoolData, PoolsStageHost};
use super::{Root, SegIds, allocation, real_pool, walk};
use crate::drives::{DriveConfig, DriveSet};
use crate::exec::audit_sealer::run_tests::{ctx, tid, write_ctx};
use crate::exec::peer_stage::fetch::{OwnerFuture, RecordOwners, StoredReader};
use crate::exec::peer_stage::{PeerSession, PeerTarget};

/// The target node: the node every real test pool's store names (`open_store`).
const NODE: [u8; 16] = [8; 16];
/// The coordinator's node.
const COORD: [u8; 16] = [0xC1; 16];
const ALLOC: [u8; 16] = [0xA5; 16];
const COMMIT: [u8; 16] = [0xC0; 16];
const STAGE: [u8; 16] = [0x51; 16];

fn node(b: [u8; 16]) -> NodeId {
    NodeId::from_bytes(b).unwrap()
}

fn me() -> ServiceInstanceRef {
    ServiceInstanceRef {
        node: node(NODE),
        role: ServiceRole::Storage,
    }
}

fn instance() -> InstanceRef {
    InstanceRef {
        id: tid(0x40),
        generation: InstanceGeneration::new(1).unwrap(),
    }
}

fn admission() -> AdmissionRef {
    AdmissionRef {
        admission: tid(0x41),
        generation: AdmissionGeneration::new(2).unwrap(),
        service: me(),
    }
}

const DEVICE: [u8; 16] = [0xDD; 16];

/// The C4 session key both ends hold (the TLS exporter's, on a real session).
fn key() -> SessionCapKey {
    SessionCapKey::new(77, [0x5A; 32])
}

fn pg(n: u64) -> PlacementGeneration {
    PlacementGeneration::new(n).unwrap()
}

/// 16 KiB: two records and the stage's metadata fit one 64 KiB frame body (SEAM-08 INV-RPC-28,
/// `nv_stx_rpc::peer::MAX_STAGED_PAYLOAD`).
fn payload(n: u8) -> Vec<u8> {
    (0..16_384u32)
        .map(|i| (i as u8).wrapping_mul(31).wrapping_add(n))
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
        payload_sha256: sha(&p),
        payload: p,
        tlvs: vec![profile_context()],
        payload_len: 0,
    }
}

/// The SEAM-04 §3.9 PROFILE_CONTEXT TLV the coordinator's records carry (every record needs one), as object-io's
/// `profile_context` writes it for the test context: profile 0x09 version 3, trusted-infrastructure, policy 4.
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

/// What the coordinator's kernel binds: the namespace of its write context, and these.
struct Grant {
    target_node: [u8; 16],
    allocation: [u8; 16],
    placement: u64,
}

impl Grant {
    fn ok() -> Self {
        Self {
            target_node: NODE,
            allocation: ALLOC,
            placement: 1,
        }
    }
}

/// A token from the coordinator kernel's issuer for records 1 and 2 of [`COMMIT`].
fn token(g: &Grant) -> Vec<u8> {
    let service = ServiceInstanceRef {
        node: node(g.target_node),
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
            // S4.32 S5 part 3: an all-zero grant allocation is the target-chosen marker
            allocation: nv_stx_auth::capability::ReplicaAllocation::from_wire(g.allocation)
                .unwrap(),
            placement: pg(g.placement),
            record_ids: &ids,
            target: ReplicaTarget {
                instance: instance(),
                service,
                admission: AdmissionRef {
                    service,
                    ..admission()
                },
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
        &key(),
    )
    .unwrap()
    .token()
    .to_vec()
}

fn stage_body(capability: Vec<u8>, allocation: [u8; 16], placement: u64) -> pp::StageProtected {
    pp::StageProtected {
        stage_id: STAGE.to_vec(),
        allocation: allocation.to_vec(),
        role: role::REPLICA,
        index: 1,
        placement_generation: placement,
        topology_generation: 1,
        capability,
        records: vec![staged(1), staged(2)],
    }
}

fn negotiated() -> FeatureSet {
    FeatureSet::default()
        .with(Feature::CORE_V1)
        .with(Feature::PEER_PROTECT_V1)
}

fn envelope(method: u32, body: Req, namespace: [u8; 16]) -> proto::Envelope {
    let c = ctx();
    let s = c.scope();
    proto::Envelope {
        service: service::PEER,
        method,
        required: Some(negotiated().into()),
        ids: Some(proto::RequestIds {
            request_id: vec![0x44; 16],
            route_attempt: 1,
            delegation_depth: 1,
            commit_id: COMMIT.to_vec(),
        }),
        scope: Some(proto::EnvelopeScope {
            tenant: s.tenant.as_bytes().to_vec(),
            namespace: namespace.to_vec(),
            profile_id: vec![0x09; 16],
            profile_version: 3,
            policy_generation: 4,
            namespace_epoch: 1,
            storage_format_version: 1,
        }),
        budget_ms: 5_000,
        trace: vec![0xAA; 32],
        config_generation: 7,
        ext: vec![],
        body: Some(body),
    }
}

fn own_namespace() -> [u8; 16] {
    *ctx().scope().namespace.as_bytes()
}

fn stage_env(body: pp::StageProtected) -> proto::Envelope {
    envelope(
        method::STAGE_PROTECTED,
        Req::StageProtected(body),
        own_namespace(),
    )
}

fn session(role: ServiceRole, peer: [u8; 16]) -> PeerSession {
    PeerSession::new(role, node(peer), key(), negotiated())
}

/// One real pool holding [`ALLOC`] of the context's namespace, behind a target at placement generation `placement`.
struct Bed {
    root: Root,
    pool: DriveId,
    set: Arc<DriveSet<nv_stx_cp_014_xfs_store::store::XfsStore>>,
    target: PeerTarget<PoolsStageHost>,
    /// S2f: the bed's RecordOwner rows.
    owners: Arc<Owners>,
}

/// S2f: the bed's RecordOwner `0x2B` rows, (namespace, record) → the `InternalGenerationId` it was written under, as
/// CP-019's point read answers them (a record with no row answers `None`).
#[derive(Default)]
pub(in crate::exec::serve::drive_tests) struct Owners(std::sync::Mutex<Vec<OwnerRow>>);

/// One RecordOwner row of the bed: namespace, record, the generation it was written under.
type OwnerRow = ([u8; 16], [u8; 16], InternalGenerationId);

impl Owners {
    pub(in crate::exec::serve::drive_tests) fn insert(
        &self,
        scope: &NamespaceScope,
        record: RecordId,
        g: InternalGenerationId,
    ) {
        let mut m = self.0.lock().unwrap();
        let (ns, r) = (*scope.namespace.as_bytes(), *record.as_bytes());
        m.retain(|(n, id, _)| (*n, *id) != (ns, r));
        m.push((ns, r, g));
    }

    fn remove(&self, scope: &NamespaceScope, record: RecordId) {
        let (ns, r) = (*scope.namespace.as_bytes(), *record.as_bytes());
        self.0
            .lock()
            .unwrap()
            .retain(|(n, id, _)| (*n, *id) != (ns, r));
    }
}

impl RecordOwners for Owners {
    fn written_under<'a>(&'a self, scope: &'a NamespaceScope, record: RecordId) -> OwnerFuture<'a> {
        let (ns, r) = (*scope.namespace.as_bytes(), *record.as_bytes());
        let g = self
            .0
            .lock()
            .unwrap()
            .iter()
            .find(|(n, id, _)| (*n, *id) == (ns, r))
            .map(|(_, _, g)| *g);
        Box::pin(async move { Ok(g) })
    }
}

fn bed_with(tag: &str, pool: DriveId, placement: u64, drives: Option<Arc<dyn DynDriveIo>>) -> Bed {
    let ids = Arc::new(SegIds(AtomicU64::new(0)));
    let (root, store) = real_pool(&format!("s432s2-{tag}"), pool, ALLOC, &ids);
    let set = Arc::new(DriveSet::new(vec![store], DriveConfig::GENERIC).unwrap());
    let drives = drives.unwrap_or_else(|| Arc::clone(&set) as Arc<dyn DynDriveIo>);
    let owners = Arc::new(Owners::default());
    let host = PoolsStageHost {
        pools: vec![PoolData {
            id: pool,
            allocations: vec![allocation(ALLOC)],
            placement: None,
        }],
        drives,
        placement: pg(placement),
        reader: Some(Arc::clone(&set) as Arc<dyn StoredReader>),
        owners: Some(Arc::clone(&owners) as Arc<dyn RecordOwners>),
    };
    Bed {
        root,
        pool,
        set,
        target: PeerTarget::new(node(NODE), instance(), DEVICE, admission(), host),
        owners,
    }
}

fn bed(tag: &str, pool: DriveId) -> Bed {
    bed_with(tag, pool, 1, None)
}

fn refusal(r: &proto::ResponseEnvelope) -> (RpcStatus, u32) {
    assert!(r.body.is_none(), "a refusal carries no body: {r:?}");
    (
        RpcStatus::from_wire(r.status).unwrap(),
        r.error.as_ref().expect("an ErrorStatus").code,
    )
}

fn code(c: ErrorCode) -> u32 {
    c.get()
}

async fn stage_state(b: &Bed, s: &mut PeerSession) -> Vec<(Vec<u8>, u32)> {
    let env = envelope(
        method::STAGE_STATUS,
        Req::StageStatus(pp::StageStatus {}),
        own_namespace(),
    );
    match &b.target.serve(s, &env).await.body {
        Some(Resp::StageStatusAnswer(a)) => a
            .stages
            .iter()
            .cloned()
            .map(|x| (x.stage_id, x.state))
            .collect(),
        other => panic!("{other:?}"),
    }
}

/// ALLOW: a legitimate stage yields a receipt naming the target node, after the store's fdatasync; each receipt's
/// digest is the SHA-256 of the payload staged (LOW-c), the coordinator's own check passes, and the copy is in the
/// target's own allocation and reads back byte-equal.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn s432_s2_allow_a_legitimate_stage_yields_a_receipt_naming_the_target_node() {
    let b = bed("allow", [0xE1; 16]);
    let mut s = session(ServiceRole::Storage, COORD);
    let body = stage_body(token(&Grant::ok()), ALLOC, 1);
    let sent: Vec<([u8; 16], [u8; 32])> = body
        .records
        .iter()
        .map(|r| {
            (
                r.record_id.as_slice().try_into().unwrap(),
                r.payload_sha256.as_slice().try_into().unwrap(),
            )
        })
        .collect();
    let r = b.target.serve(&mut s, &stage_env(body.clone())).await;
    assert_eq!(r.status, RpcStatus::Ok.to_wire(), "{r:?}");
    let Some(Resp::StageReceipt(receipt)) = r.body.as_ref() else {
        panic!("{r:?}")
    };
    let receipt = receipt.clone();
    assert_eq!(receipt.target_node, NODE.to_vec());
    assert_eq!(receipt.receipts.len(), 2);
    for (d, rec) in receipt.receipts.iter().zip(&body.records) {
        assert_eq!(d.node, NODE.to_vec(), "every receipt names the target node");
        assert_eq!(d.record_id, rec.record_id);
        // LOW-c: the synced digest is the staged payload's
        assert_eq!(d.payload_sha256, sha(&rec.payload));
        assert!(d.sync_seq >= 1, "issued after an fdatasync");
        assert_eq!(d.writer_epoch, 1);
        let loc = decode_locator(&d.locator).unwrap();
        assert_eq!(
            loc.allocation_id, ALLOC,
            "a copy in the target's own allocation"
        );
        assert_eq!(loc.pool_id, b.pool);
        // the copy reads back from the target's own pool
        let read_scope = StoreScope {
            capability: tid(0x99),
            tenant: ctx().scope().tenant,
            namespace: ctx().scope().namespace,
            allocation: AllocationId::from_bytes(ALLOC).unwrap(),
            allocation_generation: 1,
            ops: StoreOps::READ,
            writer_epoch: None,
        };
        let mut buf = vec![0u8; d.stored_length as usize + 4096];
        let got = b
            .set
            .read_record(
                &read_scope,
                ReadRequest {
                    record_id: RecordId::from_bytes(record_id(rec.record_id[15])).unwrap(),
                    security_domain: SecurityDomainId::from_bytes([0x0F; 16]).unwrap(),
                    locator: loc,
                    range: None,
                },
                &mut buf,
            )
            .await
            .unwrap();
        assert_eq!(&got.payload[..rec.payload.len()], rec.payload.as_slice());
    }
    let stage_id = STAGE;
    let x = ReceiptExpect {
        stage_id: &stage_id,
        target_node: &NODE,
        placement_generation: 1,
        topology_generation: 1,
        records: &sent,
    };
    assert_eq!(validate_stage_receipt(&receipt, &x), Ok(()));
    assert_eq!(
        b.target
            .serve(
                &mut s,
                &envelope(
                    method::STAGE_STATUS,
                    Req::StageStatus(pp::StageStatus {}),
                    own_namespace()
                )
            )
            .await
            .body,
        Some(Resp::StageStatusAnswer(pp::StageStatusAnswer {
            stages: vec![pp::StageState {
                stage_id: STAGE.to_vec(),
                state: state::DURABLE
            }]
        }))
    );
}

/// DENY: an lb-role session sending PEER is refused METHOD_UNSUPPORTED before anything is parsed or written, even
/// with a valid token and stage.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn s432_s2_deny_an_lb_role_session_sending_peer() {
    let b = bed("lb", [0xE2; 16]);
    let before = walk(&b.root.0);
    let mut lb = session(ServiceRole::Lb, COORD);
    let r = b
        .target
        .serve(
            &mut lb,
            &stage_env(stage_body(token(&Grant::ok()), ALLOC, 1)),
        )
        .await;
    assert_eq!(
        refusal(&r),
        (RpcStatus::MethodUnsupported, code(err::ERR_UNSUPPORTED))
    );
    for (m, body) in [
        (
            method::ABANDON_STAGE,
            Req::AbandonStage(pp::AbandonStage { stage_id: vec![] }),
        ),
        (method::STAGE_STATUS, Req::StageStatus(pp::StageStatus {})),
    ] {
        let r = b
            .target
            .serve(&mut lb, &envelope(m, body, own_namespace()))
            .await;
        assert_eq!(refusal(&r).0, RpcStatus::MethodUnsupported, "method {m}");
    }
    assert_eq!(walk(&b.root.0), before, "nothing written");
}

/// DENY: a capability for another namespace, another node or another allocation stages nothing
/// (AUZ_CAPABILITY_INVALID); an allocation the token names but this node does not hold is refused at the write scope
/// (IO_ADMISSION_REJECTED). Nothing is written in any case.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn s432_s2_deny_a_capability_for_another_namespace_node_or_allocation() {
    let b = bed("scope", [0xE3; 16]);
    let before = walk(&b.root.0);
    let invalid = (
        RpcStatus::CapabilityInvalid,
        code(auz::AUZ_CAPABILITY_INVALID),
    );
    let mut s = session(ServiceRole::Storage, COORD);
    // another namespace: the token binds the coordinator context's namespace, the envelope names another
    let env = envelope(
        method::STAGE_PROTECTED,
        Req::StageProtected(stage_body(token(&Grant::ok()), ALLOC, 1)),
        [0xEE; 16],
    );
    assert_eq!(
        refusal(&b.target.serve(&mut s, &env).await),
        invalid,
        "another namespace"
    );
    // another node
    let t = token(&Grant {
        target_node: [9; 16],
        ..Grant::ok()
    });
    let r = b
        .target
        .serve(&mut s, &stage_env(stage_body(t, ALLOC, 1)))
        .await;
    assert_eq!(refusal(&r), invalid, "another node");
    // another allocation: the token binds one, the stage names this node's
    let t = token(&Grant {
        allocation: [0xA6; 16],
        ..Grant::ok()
    });
    let r = b
        .target
        .serve(&mut s, &stage_env(stage_body(t.clone(), ALLOC, 1)))
        .await;
    assert_eq!(refusal(&r), invalid, "another allocation");
    // token and stage agree on an allocation this node does not hold: never a write into someone else's allocation
    let r = b
        .target
        .serve(&mut s, &stage_env(stage_body(t, [0xA6; 16], 1)))
        .await;
    assert_eq!(
        refusal(&r),
        (RpcStatus::Failed, code(io::IO_ADMISSION_REJECTED)),
        "an allocation not on this node"
    );
    assert_eq!(walk(&b.root.0), before, "nothing written");
}

/// S4.32 S5 part 3 (item 3, the SEAM-08 co-owner nv-stx8's ruling (a)) at the target:
/// - DENY: a marker stage under a token naming an allocation, and a named stage under a marker token: each
///   AUZ_CAPABILITY_INVALID, nothing written (never a wildcard either way);
/// - ALLOW: marker/marker stages into THIS node's own current write allocation of the namespace, and every receipt's
///   locator names it (this node's pool and allocation), so the coordinator records the location, never the marker;
/// - DENY: the marker on a node with no write allocation of the namespace is IO_ADMISSION_REJECTED, nothing written
///   and no receipt.
/// The named path is unchanged: `s432_s2_allow_a_legitimate_stage_yields_a_receipt_naming_the_target_node`, and
/// `s432_s2_deny_a_capability_for_another_namespace_node_or_allocation` (a named allocation this node does not hold).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn s432_s5_the_target_chosen_marker_at_the_target() {
    let marker = [0u8; 16];
    let b = bed("marker", [0xE7; 16]);
    let before = walk(&b.root.0);
    let invalid = (
        RpcStatus::CapabilityInvalid,
        code(auz::AUZ_CAPABILITY_INVALID),
    );
    let mut s = session(ServiceRole::Storage, COORD);
    let named = token(&Grant::ok());
    let r = b
        .target
        .serve(&mut s, &stage_env(stage_body(named, marker, 1)))
        .await;
    assert_eq!(refusal(&r), invalid, "a marker stage under a named token");
    let mt = token(&Grant {
        allocation: marker,
        ..Grant::ok()
    });
    let r = b
        .target
        .serve(&mut s, &stage_env(stage_body(mt.clone(), ALLOC, 1)))
        .await;
    assert_eq!(refusal(&r), invalid, "a named stage under a marker token");
    assert_eq!(walk(&b.root.0), before, "nothing written");
    // ALLOW: marker/marker, a fresh session (the token is first-seen per session)
    let mut s = session(ServiceRole::Storage, COORD);
    let r = b
        .target
        .serve(&mut s, &stage_env(stage_body(mt, marker, 1)))
        .await;
    let Some(Resp::StageReceipt(rc)) = &r.body else {
        panic!("a receipt: {r:?}");
    };
    assert_eq!(rc.receipts.len(), 2);
    for w in &rc.receipts {
        let loc = decode_locator(&w.locator).unwrap();
        assert_eq!(loc.pool_id, b.pool, "this node's own pool");
        assert_eq!(loc.allocation_id, ALLOC, "this node's own allocation");
        assert_eq!(w.node, NODE.to_vec());
    }
    // DENY: no write allocation of the namespace on this node
    let ids = Arc::new(SegIds(AtomicU64::new(0)));
    let (root, store) = real_pool("s432s2-marker-none", [0xE8; 16], ALLOC, &ids);
    let set = Arc::new(DriveSet::new(vec![store], DriveConfig::GENERIC).unwrap());
    let host = PoolsStageHost {
        pools: vec![PoolData {
            id: [0xE8; 16],
            allocations: Vec::new(),
            placement: None,
        }],
        drives: Arc::clone(&set) as Arc<dyn DynDriveIo>,
        placement: pg(1),
        reader: None,
        owners: None,
    };
    let none = PeerTarget::new(node(NODE), instance(), DEVICE, admission(), host);
    let before = walk(&root.0);
    let mut s = session(ServiceRole::Storage, COORD);
    let mt = token(&Grant {
        allocation: marker,
        ..Grant::ok()
    });
    let r = none
        .serve(&mut s, &stage_env(stage_body(mt, marker, 1)))
        .await;
    assert_eq!(
        refusal(&r),
        (RpcStatus::Failed, code(io::IO_ADMISSION_REJECTED)),
        "no allocation of the namespace here"
    );
    assert_eq!(walk(&root.0), before, "nothing written");
    assert!(none.stages().is_empty(), "no stage, no receipt");
}

/// DENY: an expired placement generation. The coordinator validated this target under generation 2, but the target is
/// at 1 (or the reverse): step 6 refuses it as stale (AUZ_STALE_GENERATION); a stage naming another generation than its
/// token is invalid. Nothing is written.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn s432_s2_deny_an_expired_placement_generation() {
    let b = bed_with("placement", [0xE4; 16], 3, None);
    let before = walk(&b.root.0);
    let mut s = session(ServiceRole::Storage, COORD);
    for old in [1u64, 2] {
        let t = token(&Grant {
            placement: old,
            ..Grant::ok()
        });
        let r = b
            .target
            .serve(&mut s, &stage_env(stage_body(t, ALLOC, old)))
            .await;
        assert_eq!(
            refusal(&r),
            (RpcStatus::StaleGeneration, code(auz::AUZ_STALE_GENERATION)),
            "generation {old} against the target's 3"
        );
    }
    let t = token(&Grant {
        placement: 3,
        ..Grant::ok()
    });
    let r = b
        .target
        .serve(&mut s, &stage_env(stage_body(t, ALLOC, 2)))
        .await;
    assert_eq!(
        refusal(&r).0,
        RpcStatus::CapabilityInvalid,
        "the stage names another generation"
    );
    assert_eq!(walk(&b.root.0), before, "nothing written");
}

/// DENY: a payload whose bytes are not those the coordinator's digest names is never written (IO_INTEGRITY_FAILURE).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn s432_s2_deny_a_payload_that_does_not_match_its_digest() {
    let b = bed("digest", [0xE5; 16]);
    let before = walk(&b.root.0);
    let mut s = session(ServiceRole::Storage, COORD);
    let mut body = stage_body(token(&Grant::ok()), ALLOC, 1);
    body.records[1].payload[100] ^= 0xFF;
    let r = b.target.serve(&mut s, &stage_env(body)).await;
    assert_eq!(
        refusal(&r),
        (RpcStatus::PayloadInvalid, code(io::IO_INTEGRITY_FAILURE))
    );
    assert_eq!(walk(&b.root.0), before, "nothing written");
}

/// `token` with its `CapHeader` kind byte set to `kind` and its MAC recomputed under [`key`]'s bytes (HMAC-SHA256 over
/// `NXCAP1` ‖ header ‖ body, SEAM-14 §3.15): a token valid in every respect but its kind.
fn rekind(token: &[u8], kind: u8) -> Vec<u8> {
    // CapHeader: struct code (u16), schema version (u16), CAPABILITY_VERSION (u8), then the kind (u8)
    const KIND_AT: usize = 5;
    const TAG: usize = 32;
    let mut t = token[..token.len() - TAG].to_vec();
    t[KIND_AT] = kind;
    let k = aws_lc_rs::hmac::Key::new(aws_lc_rs::hmac::HMAC_SHA256, &[0x5A; 32]);
    let mut mac = aws_lc_rs::hmac::Context::with_key(&k);
    mac.update(b"NXCAP1");
    mac.update(&t);
    t.extend_from_slice(mac.sign().as_ref());
    t
}

/// DENY (#3643 review, MAJOR keys, runtime half): a PEER stage accepts kind 6 `ReplicaWrite` only. The kernel's token
/// with its kind set to any other value (ObjectRead, ObjectStage, ObjectPublish, MetadataRead, ObjectDelete, the
/// BucketAdmin and WriterLock kinds, and every unassigned one) and its MAC recomputed under the session key, so the
/// kind is the only difference (`rekind(t, 6)` is `t` byte for byte), is refused AUZ_CAPABILITY_INVALID and stages
/// nothing. ALLOW: the unmodified token then stages on the same session.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn s432_s2_deny_any_other_capability_kind_on_a_peer_stage() {
    let b = bed("other-kind", [0xEA; 16]);
    let before = walk(&b.root.0);
    let mut s = session(ServiceRole::Storage, COORD);
    let t = token(&Grant::ok());
    assert_eq!(t[5], 6, "the issuer's token is kind 6");
    assert_eq!(
        rekind(&t, 6),
        t,
        "the re-signing oracle reproduces the kernel's MAC"
    );
    let invalid = (
        RpcStatus::CapabilityInvalid,
        code(auz::AUZ_CAPABILITY_INVALID),
    );
    for kind in (0..=u8::MAX).filter(|k| *k != 6) {
        let r = b
            .target
            .serve(&mut s, &stage_env(stage_body(rekind(&t, kind), ALLOC, 1)))
            .await;
        assert_eq!(refusal(&r), invalid, "kind {kind}");
    }
    assert_eq!(walk(&b.root.0), before, "nothing written");
    let r = b
        .target
        .serve(&mut s, &stage_env(stage_body(t, ALLOC, 1)))
        .await;
    assert_eq!(r.status, RpcStatus::Ok.to_wire(), "{r:?}");
    assert!(matches!(r.body, Some(Resp::StageReceipt(_))), "{r:?}");
}

/// A drive set whose every write job fails as a pool whose `fdatasync` fails does (`PF_FLUSH_FAILED`, no receipt), or
/// whose receipts name another node.
struct Faulty {
    inner: Arc<DriveSet<nv_stx_cp_014_xfs_store::store::XfsStore>>,
    foreign_node: bool,
}

impl DriveIo for Faulty {
    fn pools(&self) -> &[DriveId] {
        DriveIo::pools(&*self.inner)
    }

    fn write(
        &self,
        pool: DriveId,
        job: WriteJob,
    ) -> impl core::future::Future<Output = WriteDone> + Send {
        let foreign = self.foreign_node;
        let inner = Arc::clone(&self.inner);
        async move {
            if !foreign {
                return WriteDone {
                    receipts: Err(nv_stx_errors::NvStxError::builder(
                        nv_stx_errors::pf::PF_FLUSH_FAILED,
                    )
                    .build()),
                    payloads: job.records.into_iter().map(|r| r.payload).collect(),
                };
            }
            let mut done = DriveIo::write(&*inner, pool, job).await;
            if let Ok(r) = done.receipts.as_mut() {
                for d in r {
                    d.node = NodeId::from_bytes([9; 16]).unwrap();
                }
            }
            done
        }
    }
}

fn faulty_bed(tag: &str, pool: DriveId, foreign_node: bool) -> Bed {
    let ids = Arc::new(SegIds(AtomicU64::new(0)));
    let (root, store) = real_pool(&format!("s432s2-{tag}"), pool, ALLOC, &ids);
    let set = Arc::new(DriveSet::new(vec![store], DriveConfig::GENERIC).unwrap());
    let drives: Arc<dyn DynDriveIo> = Arc::new(Faulty {
        inner: Arc::clone(&set),
        foreign_node,
    });
    let host = PoolsStageHost {
        pools: vec![PoolData {
            id: pool,
            allocations: vec![allocation(ALLOC)],
            placement: None,
        }],
        drives,
        placement: pg(1),
        reader: None,
        owners: None,
    };
    Bed {
        root,
        pool,
        set,
        target: PeerTarget::new(node(NODE), instance(), DEVICE, admission(), host),
        owners: Arc::new(Owners::default()),
    }
}

/// DENY: no receipt before sync. A write whose flush fails answers the store's code and no receipt, and the stage is
/// Abandoned (never re-opened under its ID). A store receipt naming another node is never forwarded.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn s432_s2_deny_a_receipt_before_sync_or_naming_another_node() {
    let b = faulty_bed("flush", [0xE6; 16], false);
    let mut s = session(ServiceRole::Storage, COORD);
    let r = b
        .target
        .serve(
            &mut s,
            &stage_env(stage_body(token(&Grant::ok()), ALLOC, 1)),
        )
        .await;
    assert_eq!(
        refusal(&r),
        (RpcStatus::Failed, code(nv_stx_errors::pf::PF_FLUSH_FAILED))
    );
    assert_eq!(
        stage_state(&b, &mut s).await,
        vec![(STAGE.to_vec(), state::ABANDONED)]
    );
    let r = b
        .target
        .serve(
            &mut s,
            &stage_env(stage_body(token(&Grant::ok()), ALLOC, 1)),
        )
        .await;
    assert_eq!(
        refusal(&r),
        (RpcStatus::Conflict, code(io::IO_CANDIDATE_ABANDONED)),
        "an abandoned stage never comes back"
    );
    let b = faulty_bed("foreign", [0xE7; 16], true);
    let mut s = session(ServiceRole::Storage, COORD);
    let r = b
        .target
        .serve(
            &mut s,
            &stage_env(stage_body(token(&Grant::ok()), ALLOC, 1)),
        )
        .await;
    assert_eq!(refusal(&r), (RpcStatus::Failed, code(err::ERR_INTERNAL)));
}

/// DENY (the real failpoint): `pf.lane.fdatasync` armed on the target's pool: the lane's fdatasync fails without
/// running, CP-014 issues no receipt, and the target sends none.
#[cfg(feature = "failpoints-pf")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn s432_s2_deny_no_receipt_when_the_targets_fdatasync_fails() {
    use nv_stx_cp_014_xfs_store::failpoints::{Failpoint, arm, disarm, remaining};
    let pool = [0xE8; 16];
    let b = bed("fdatasync", pool);
    arm(pool, Failpoint::Fdatasync, 1);
    let mut s = session(ServiceRole::Storage, COORD);
    let r = b
        .target
        .serve(
            &mut s,
            &stage_env(stage_body(token(&Grant::ok()), ALLOC, 1)),
        )
        .await;
    let fired = remaining(pool, Failpoint::Fdatasync) == 0;
    disarm(pool);
    assert!(fired, "the armed fdatasync point fired");
    let (status, _) = refusal(&r);
    assert_eq!(status, RpcStatus::Failed, "{r:?}");
    assert_eq!(
        stage_state(&b, &mut s).await,
        vec![(STAGE.to_vec(), state::ABANDONED)]
    );
}

/// DENY: one coordinator never abandons or reads another's stage; ALLOW: the owner abandons its own.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn s432_s2_abandon_and_status_act_only_on_the_peers_own_stages() {
    let b = bed("abandon", [0xE9; 16]);
    let mut owner = session(ServiceRole::Storage, COORD);
    let r = b
        .target
        .serve(
            &mut owner,
            &stage_env(stage_body(token(&Grant::ok()), ALLOC, 1)),
        )
        .await;
    assert_eq!(r.status, RpcStatus::Ok.to_wire());
    let abandon = envelope(
        method::ABANDON_STAGE,
        Req::AbandonStage(pp::AbandonStage { stage_id: vec![] }),
        own_namespace(),
    );
    let mut other = session(ServiceRole::Storage, [0xC2; 16]);
    let r = b.target.serve(&mut other, &abandon).await;
    assert_eq!(
        r.body,
        Some(Resp::StageAbandoned(pp::StageAbandoned { abandoned: 0 }))
    );
    assert_eq!(
        stage_state(&b, &mut other).await,
        vec![],
        "another peer sees none of it"
    );
    let r = b.target.serve(&mut owner, &abandon).await;
    assert_eq!(
        r.body,
        Some(Resp::StageAbandoned(pp::StageAbandoned { abandoned: 1 }))
    );
    assert_eq!(
        stage_state(&b, &mut owner).await,
        vec![(STAGE.to_vec(), state::ABANDONED)]
    );
}

/// One issuance for record 1 of [`COMMIT`] to this node's storage worker, under `c`, with these record IDs.
fn issue_req<'a>(
    c: &'a nv_stx_types::context::RequestContext,
    ids: &'a [RecordId],
) -> ReplicaWriteIssue<'a> {
    ReplicaWriteIssue {
        ctx: c,
        commit_id: CommitId::from_bytes(COMMIT).unwrap(),
        allocation: nv_stx_auth::capability::ReplicaAllocation::Named(
            AllocationId::from_bytes(ALLOC).unwrap(),
        ),
        placement: pg(1),
        record_ids: ids,
        target: ReplicaTarget {
            instance: instance(),
            service: me(),
            admission: admission(),
            device_context_digest: DEVICE,
        },
        issuer: InstanceRef {
            id: tid(0x42),
            generation: InstanceGeneration::new(1).unwrap(),
        },
        issued_at_ms: 0,
        ttl_ms: None,
    }
}

/// The coordinator kernel's issuer rules (`authority::replica_write`), one row each. DENY, nothing minted
/// (`AUZ_CAPABILITY_INVALID`): R1 a context that is not a write context (`AccessClass::Read`); R2 a target that is not a
/// storage worker, an admission naming another service, an all-zero device context digest; R4 a lifetime of 0 or above
/// 300,000 ms. ALLOW: the same issuance with a write context, at both lifetime bounds. The issued token's `Debug` shows
/// its id and length, never its bytes (SEAM-14 INV-AUZ-42).
#[test]
fn s432_s2_deny_the_issuers_refusal_rules() {
    let ids = [RecordId::from_bytes(record_id(1)).unwrap()];
    let (w, r) = (write_ctx(), ctx());
    // ALLOW
    for ttl_ms in [None, Some(1), Some(300_000)] {
        let req = ReplicaWriteIssue {
            ttl_ms,
            ..issue_req(&w, &ids)
        };
        let issued = issue_replica_write(&req, tid(0x99), &key()).expect("issued");
        let dbg = format!("{issued:?}");
        assert!(dbg.contains("token_len"), "{dbg}");
        assert!(
            !dbg.contains("token:") && !dbg.contains(&format!("{:?}", issued.token())),
            "the token bytes reached Debug: {dbg}"
        );
    }
    // DENY, one rule per row
    let lb = ServiceInstanceRef {
        role: ServiceRole::Lb,
        ..me()
    };
    let other = ServiceInstanceRef {
        node: node(COORD),
        ..me()
    };
    type Edit = fn(&mut ReplicaWriteIssue<'_>, ServiceInstanceRef, ServiceInstanceRef);
    #[rustfmt::skip]
    let rows: [(&str, Edit); 5] = [
        ("R2 target not a storage worker", |q, lb, _| {
            q.target.service = lb;
            q.target.admission.service = lb;
        }),
        ("R2 admission names another service", |q, _, o| q.target.admission.service = o),
        ("R2 zero device context digest", |q, _, _| q.target.device_context_digest = [0; 16]),
        ("R4 lifetime 0", |q, _, _| q.ttl_ms = Some(0)),
        ("R4 lifetime above 300,000 ms", |q, _, _| q.ttl_ms = Some(300_001)),
    ];
    let r1 = issue_replica_write(&issue_req(&r, &ids), tid(0x99), &key());
    assert!(
        matches!(r1, Err(nv_stx_auth::error::AuthError::CapabilityInvalid)),
        "R1 a read context: {r1:?}"
    );
    for (name, edit) in rows {
        let mut q = issue_req(&w, &ids);
        edit(&mut q, lb, other);
        let got = issue_replica_write(&q, tid(0x99), &key());
        assert!(
            matches!(got, Err(nv_stx_auth::error::AuthError::CapabilityInvalid)),
            "{name}: {got:?}"
        );
    }
}

// S4.32 S2b: the windowed stage through the real session machines
mod window_tests;

// S4.32 S2f: the holder's FetchSource through the real session machines (test-only: its fixture writes records)
#[cfg(test)]
mod fetch_tests;

// S4.32 S2f round 2 (5): this bed behind the real acceptor (`acceptor::product_tests::storage_peer_tests`)
#[cfg(test)]
pub(crate) mod acceptor_kit;

// S4.32 S5 copier: the coordinator's inverses of the target's wire conversions, over a real stage's receipts
#[cfg(test)]
mod copier_wire_tests;
