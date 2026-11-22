//! S4.32 slice S4: the Storage-role HELLO admission over the real `storage.rpc` mTLS acceptor, dialled by the
//! coordinator's real initiator ([`crate::acceptor::peer_dial`]), with S2's real C4 target behind it.
//!
//! - ALLOW: an admitted storage peer opens a C4 session; PEER reaches the target; a `ReplicaWrite` minted under the
//!   initiator's TLS capability exporter verifies at the target (both ends hold the same C4 key), one minted under
//!   another key does not.
//! - DENY: an lb (its decision role Lb), a storage peer the bed source does not admit, and a dial to an address that
//!   answers as another node.
//! - PRESERVE: a process given no storage peers refuses a Storage-role HELLO `ID_ROLE_MISMATCH`, as before S4.
#![cfg(feature = "data-path")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use std::sync::Arc;

use aws_lc_rs::signature::KeyPair;
use nv_stx_auth::capability::SessionCapKey;
use nv_stx_identity::decision::{
    DecisionKind, DecisionMode, MemberKey, VerifiedDecision, VerifyContext, verify_decision,
};
use nv_stx_identity::evidence::IdCode;
use nv_stx_identity::keystore::{FileKeyStore, ServiceKeyStore};
use nv_stx_identity::peer_binding::leaf_spki_sha256;
use nv_stx_identity::service_peer::{
    DEFAULT_MAX_STALENESS_MS, NVRPC_ALPN, ServicePeerPolicy, ServicePeerServerVerifier,
    service_peer_client_config,
};
use nv_stx_identity::tls::mgmt::KeyStoreTlsKey;
use nv_stx_kernel::authority::replica_write::{
    ReplicaTarget, ReplicaWriteIssue, issue_replica_write,
};
use nv_stx_object_io::pipeline::drive_io::{DriveId, DriveIo, DynDriveIo, WriteDone, WriteJob};
use nv_stx_object_io::pipeline::put::RAW;
use nv_stx_rpc::peer::method;
use nv_stx_rpc::proto;
use nv_stx_rpc::proto::envelope::Body as Req;
use nv_stx_rpc::proto::peer as pp;
use nv_stx_rpc::proto::response_envelope::Body as Resp;
use nv_stx_rpc::status::RpcStatus;
use nv_stx_types::context::AdmissionRef;
use nv_stx_types::generation::{AdmissionGeneration, InstanceGeneration, PlacementGeneration};
use nv_stx_types::id::{AllocationId, ClusterId, CommitId, NodeId, RecordId, ScopedCapabilityId};
use nv_stx_types::topology::{InstanceRef, ServiceInstanceRef, ServiceRole};
use rustls::pki_types::CertificateDer;

use super::{
    ADMISSION, CLUSTER, Identity, LB_NODE, MEMBER_ID, NOW_MS, NOW_S, STORAGE_NODE, TD, TLS_NB,
    World, adm_uri, at_now, pki, product_ctx_from, uri,
};
use nv_stx_net::egress::{
    self, Destination, EgressGrant, EgressOwner, EgressPermit, EgressPolicy, EgressPurpose,
    ResolvedDestination, ServerIdentity,
};
use nv_stx_net::error::NetError;
use nv_stx_net::plane::NetworkPlane;
use nv_stx_types::generation::ConfigGeneration;

use crate::acceptor::peer_dial::{
    DialConnector, DialError, DialIdentity, DialTrust, PeerConn, PeerDirectory, dial,
};
use crate::acceptor::storage_peer::{BlockingTarget, StoragePeers};
use crate::acceptor::{LB_ROLE, STORAGE_ROLE, tcp::TcpAcceptor};
use crate::exec::audit_sealer::run_tests::{ctx, tid, write_ctx};
use crate::exec::peer_client::{CallError, PeerConnector};
use crate::exec::peer_client::{PeerCall, PeerScope, StageError, StageInput, envelope, stage_once};
use crate::exec::peer_stage::{PeerTarget, StageHost};

const PEER_NODE: [u8; 16] = [0x3D; 16];
const STRANGER_NODE: [u8; 16] = [0x3E; 16];
const PEER_KEY: &str = "peer-storage";
const DEVICE: [u8; 16] = [0xDD; 16];
const ALLOC: [u8; 16] = [0xA5; 16];
const COMMIT: [u8; 16] = [0xC0; 16];

fn node(b: [u8; 16]) -> NodeId {
    NodeId::from_bytes(b).unwrap()
}

/// Test only: the acceptor listens on 127.0.0.1, which [`egress::ProductionPolicy`] never admits; this policy admits a
/// loopback address and judges every other one by the production policy unchanged (the lb's bed allowance, here in a
/// test build only).
struct LoopbackForTest;

impl EgressPolicy for LoopbackForTest {
    fn authorize(
        &self,
        owner: &EgressOwner,
        dest: &ResolvedDestination,
    ) -> Result<EgressPermit, NetError> {
        if dest.addr().ip().is_loopback() {
            return Ok(EgressPermit::for_resolved(dest));
        }
        egress::ProductionPolicy.authorize(owner, dest)
    }
}

/// The E-08 grant of a one-row directory `(n, addr)`.
fn grant_for(n: NodeId, addr: std::net::SocketAddr) -> EgressGrant {
    PeerDirectory::new(vec![(n, addr)], ConfigGeneration::FIRST)
        .grant(&n)
        .unwrap()
        .0
}

/// `dial` of `n` at `addr` under its directory row's E-08 grant, loopback admitted.
fn dial_at(
    me: &DialIdentity,
    n: NodeId,
    addr: std::net::SocketAddr,
) -> Result<PeerConn, DialError> {
    dial(me, n, &grant_for(n, addr), addr, &LoopbackForTest, 10_000)
}

/// A plain TCP listener that only records whether anything connected (nonblocking: `accept` never waits).
fn bare_listener() -> (std::net::TcpListener, std::net::SocketAddr) {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    l.set_nonblocking(true).unwrap();
    let a = l.local_addr().unwrap();
    (l, a)
}

/// No TCP connection ever reached `l` (a completed connect sits in the accept queue before `connect` returns).
fn assert_never_connected(l: &std::net::TcpListener, what: &str) {
    match l.accept() {
        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
        other => panic!("{what}: the listener saw a connection: {other:?}"),
    }
}

/// No pool: every write scope is refused (`IO_ADMISSION_REJECTED`), after the capability verified.
struct NoDrives;

impl DriveIo for NoDrives {
    fn pools(&self) -> &[DriveId] {
        &[]
    }
    async fn write(&self, _: DriveId, job: WriteJob) -> WriteDone {
        WriteDone {
            receipts: Err(
                nv_stx_errors::NvStxError::builder(nv_stx_errors::err::ERR_INTERNAL).build(),
            ),
            payloads: job.records.into_iter().map(|r| r.payload).collect(),
        }
    }
}

struct NoPools(NoDrives);

impl StageHost for NoPools {
    fn write_scope(
        &self,
        _: &nv_stx_types::scope::NamespaceScope,
        _: AllocationId,
        _: ScopedCapabilityId,
    ) -> Option<(DriveId, nv_stx_encoded_store::store::StoreScope)> {
        None
    }
    fn placement_generation(&self) -> Option<PlacementGeneration> {
        PlacementGeneration::new(1)
    }
    fn drives(&self) -> &dyn DynDriveIo {
        &self.0
    }
}

fn target_instance() -> InstanceRef {
    InstanceRef {
        id: tid(0x40),
        generation: InstanceGeneration::new(1).unwrap(),
    }
}

fn target_admission() -> AdmissionRef {
    AdmissionRef {
        admission: tid(0x41),
        generation: AdmissionGeneration::new(2).unwrap(),
        service: ServiceInstanceRef {
            node: node(STORAGE_NODE),
            role: ServiceRole::Storage,
        },
    }
}

/// A peer of `w`'s cluster: a key-store key, a §3.12 leaf naming `node` as `role` (and the admission), and a member
/// decision for `decision_role` naming the same node.
struct Peer {
    store: Arc<FileKeyStore>,
    chain: Vec<Vec<u8>>,
    decision: Vec<u8>,
    node: [u8; 16],
}

fn peer(w: &World, tag: &str, n: [u8; 16], role: &str, decision_role: u16) -> Peer {
    let store = FileKeyStore::create(w.dir.join(format!("peer-keys-{tag}"))).unwrap();
    let spki = store.generate(PEER_KEY).unwrap();
    let leaf = w
        .svc_ca
        .issue_leaf_with_uris(
            pki::p256_point(&spki).unwrap(),
            role,
            &[&uri(n, role), &adm_uri()],
            (TLS_NB, NOW_S + 86_400),
        )
        .unwrap();
    let d = w.decision(
        decision_role,
        leaf_spki_sha256(&leaf).unwrap(),
        n,
        DecisionMode::Production,
    );
    Peer {
        store: Arc::new(store),
        chain: vec![leaf],
        decision: w.sign(&w.member, &d),
        node: n,
    }
}

/// The coordinator's trust: `w`'s admission member, at the test clock.
struct Trust(Vec<u8>);

impl DialTrust for Trust {
    fn verify_decision(
        &self,
        admission_result: &[u8],
        leaf_spki_sha256: Option<[u8; 32]>,
    ) -> Result<VerifiedDecision, IdCode> {
        let keys = [MemberKey {
            member_id: MEMBER_ID,
            public_key: &self.0,
        }];
        let never = |_: &[u8; 16], _: u64| false;
        verify_decision(
            admission_result,
            &VerifyContext {
                trust_domain: TD,
                cluster_id: CLUSTER,
                audience: "peers",
                expected_kind: DecisionKind::Service,
                now_ms: NOW_MS,
                member_keys: &keys,
                require_production: true,
                is_revoked: &never,
                presented_spki_sha256: leaf_spki_sha256,
            },
        )
        .map_err(|e| e.code())
    }
}

fn dial_identity(w: &World, p: &Peer) -> DialIdentity {
    let key = KeyStoreTlsKey::new(
        Arc::clone(&p.store) as Arc<dyn ServiceKeyStore + Send + Sync>,
        PEER_KEY,
    )
    .unwrap();
    let certs = p
        .chain
        .iter()
        .map(|c| CertificateDer::from(c.clone()))
        .collect();
    let leaf = Arc::new(rustls::sign::CertifiedKey::new(certs, Arc::new(key)));
    let cluster = ClusterId::from_bytes(CLUSTER).unwrap();
    let point = w.member.public_key().as_ref().to_vec();
    let policy = ServicePeerPolicy::new(
        TD,
        cluster,
        cluster,
        vec![CertificateDer::from(w.svc_ca.cert_der().to_vec())],
        &[MemberKey {
            member_id: MEMBER_ID,
            public_key: &point,
        }],
        vec![(ServiceRole::Storage, None)],
        DEFAULT_MAX_STALENESS_MS,
    )
    .unwrap();
    let client = service_peer_client_config(
        leaf,
        Arc::new(ServicePeerServerVerifier::new(Arc::new(policy))),
        NVRPC_ALPN,
    )
    .unwrap();
    DialIdentity {
        node_id: p.node,
        instance_id: [0x1D; 16],
        instance_generation: 1,
        topology: proto::Topology {
            site: "s1".into(),
            rack: "r1".into(),
            server: "peer-0".into(),
            topology_generation: 1,
        },
        keystore: Arc::clone(&p.store) as Arc<dyn ServiceKeyStore + Send + Sync>,
        key_name: PEER_KEY.into(),
        bundle_generation: 3,
        decision: p.decision.clone(),
        admission_ref: proto::AdmissionRef {
            admission_id: ADMISSION.to_vec(),
            generation: 1,
            service: Some(proto::ServiceInstanceRef {
                node_id: p.node.to_vec(),
                // the dialler always claims Storage in its HELLO; an lb's decision then says otherwise
                role: u32::from(STORAGE_ROLE),
            }),
        },
        client: Arc::new(client),
        trust: Arc::new(Trust(point)),
    }
}

/// Storage's `storage.rpc` acceptor (node `STORAGE_NODE`) admitting `admitted` as storage peers (`None`: none given),
/// with S2's target behind it on `rt`.
fn acceptor(
    w: &World,
    admitted: Option<Vec<[u8; 16]>>,
    rt: &tokio::runtime::Runtime,
) -> (TcpAcceptor, std::net::SocketAddr) {
    let ident = Identity::load_product(&w.storage_tls(&w.content()), at_now, "test").unwrap();
    let cfg = ident.rpc_tls_config().unwrap();
    let path = w.dir.join("rpc.sock");
    let mut ctx = product_ctx_from(ident, &path);
    if let Some(a) = admitted {
        let target = PeerTarget::new(
            node(STORAGE_NODE),
            target_instance(),
            DEVICE,
            target_admission(),
            NoPools(NoDrives),
        );
        ctx = ctx.with_storage_peers(Arc::new(StoragePeers::new(
            a.into_iter().map(node).collect(),
            Arc::new(BlockingTarget {
                target,
                rt: rt.handle().clone(),
            }),
        )));
    }
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let a = TcpAcceptor::spawn(listener, Arc::new(ctx), cfg, true).unwrap();
    (a, addr)
}

fn rt() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap()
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

fn staged() -> pp::StagedRecord {
    let p: Vec<u8> = (0..4096u32).map(|i| i as u8).collect();
    let mut tlv = vec![0u8; 40];
    tlv[..16].copy_from_slice(tid::<nv_stx_types::id::NamespaceProfileKind>(0x09).as_bytes());
    tlv[16..24].copy_from_slice(&3u64.to_le_bytes());
    tlv[24..26].copy_from_slice(&1u16.to_le_bytes());
    tlv[32..40].copy_from_slice(&4u64.to_le_bytes());
    pp::StagedRecord {
        record_id: [0x7E; 16].to_vec(),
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
        payload_sha256: aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &p)
            .as_ref()
            .to_vec(),
        payload: p,
        tlvs: vec![pp::RecordTlv {
            typ: u32::from(nv_stx_format::record::TLV_PROFILE_CONTEXT),
            flags: u32::from(
                nv_stx_format::record::TLV_CRITICAL | nv_stx_format::record::TLV_IN_AAD,
            ),
            value: tlv,
        }],
    }
}

/// The coordinator kernel's `ReplicaWrite` for the acceptor's node, under `key`.
fn token(key: &SessionCapKey) -> Vec<u8> {
    let service = ServiceInstanceRef {
        node: node(STORAGE_NODE),
        role: ServiceRole::Storage,
    };
    let ids = [RecordId::from_bytes([0x7E; 16]).unwrap()];
    let c = write_ctx();
    issue_replica_write(
        &ReplicaWriteIssue {
            ctx: &c,
            commit_id: CommitId::from_bytes(COMMIT).unwrap(),
            allocation: AllocationId::from_bytes(ALLOC).unwrap(),
            placement: PlacementGeneration::new(1).unwrap(),
            record_ids: &ids,
            target: ReplicaTarget {
                instance: target_instance(),
                service,
                admission: target_admission(),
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
        key,
    )
    .unwrap()
    .token()
    .to_vec()
}

fn stage(
    conn: &mut PeerConn,
    capability: Vec<u8>,
    stage_id: u8,
) -> Result<pp::StageReceipt, StageError> {
    let recs = [staged()];
    let sc = scope();
    stage_once(
        conn,
        &StageInput {
            scope: &sc,
            stage_id: [stage_id; 16],
            allocation: ALLOC,
            role: nv_stx_rpc::peer::role::REPLICA,
            index: 1,
            placement_generation: 1,
            topology_generation: 1,
            capability,
            records: &recs,
        },
        5_000,
    )
}

/// ALLOW: an admitted storage peer completes HELLO / HELLO_ACK / HELLO_FINISH as `Side::Initiator` against the real
/// acceptor over loopback mTLS, held to the node it dialled; PEER `StageStatus` reaches S2's target (which serves only
/// a session whose verified peer is a storage); a `ReplicaWrite` minted under the initiator's C4 key passes the
/// target's capability check (its refusal is the next step's, no pool here: `IO_ADMISSION_REJECTED`), and one minted
/// under another key is `AUZ_CAPABILITY_INVALID`.
#[test]
fn s432_s4_allow_an_admitted_storage_peer_opens_a_c4_session() {
    let w = World::new_tls("s4-allow");
    let rt = rt();
    let (acc, addr) = acceptor(&w, Some(vec![PEER_NODE]), &rt);
    let p = peer(&w, "allow", PEER_NODE, "storage", STORAGE_ROLE);
    let me = dial_identity(&w, &p);
    let mut conn = dial_at(&me, node(STORAGE_NODE), addr).expect("a Ready C4 session");
    assert_eq!(conn.peer_node(), node(STORAGE_NODE));
    let st = envelope(
        &scope(),
        method::STAGE_STATUS,
        5_000,
        Req::StageStatus(pp::StageStatus {}),
    );
    let r = conn.call(&st, 5_000).unwrap();
    assert_eq!(r.status, RpcStatus::Ok.to_wire(), "{r:?}");
    assert!(matches!(r.body, Some(Resp::StageStatusAnswer(_))));
    let good = token(conn.cap_key());
    assert_eq!(
        stage(&mut conn, good, 0x51),
        Err(StageError::Refused(
            RpcStatus::Failed,
            nv_stx_errors::io::IO_ADMISSION_REJECTED.get()
        )),
        "the capability verified under the session's C4 key"
    );
    let other = token(&SessionCapKey::new(77, [0x11; 32]));
    let got = stage(&mut conn, other, 0x52);
    assert!(
        matches!(got, Err(StageError::Refused(_, c)) if c == nv_stx_errors::auz::AUZ_CAPABILITY_INVALID.get()),
        "{got:?}"
    );
    // DENY on the coordinator's side: the address answers as STORAGE_NODE, not the node the directory named
    assert_eq!(
        dial_at(&me, node(STRANGER_NODE), addr).unwrap_err(),
        DialError::Identity(IdCode::AdmissionMissing)
    );
    drop(acc);
    let _ = std::fs::remove_dir_all(&w.dir);
}

/// DENY, one input each from the ALLOW: an lb (leaf role lb, decision role Lb) sending a Storage-role HELLO is
/// `ID_ROLE_MISMATCH`; a storage peer the bed source does not admit is `ID_ADMISSION_MISSING`; never Ready.
/// PRESERVE: with no storage peers given (every product start in this slice), even an admitted-looking storage peer
/// is refused `ID_ROLE_MISMATCH`, as before S4.
#[test]
fn s432_s4_deny_an_lb_or_unadmitted_peer_cannot_open_a_storage_session() {
    let w = World::new_tls("s4-deny");
    let rt = rt();
    let (acc, addr) = acceptor(&w, Some(vec![PEER_NODE]), &rt);
    let lb = peer(&w, "lb", LB_NODE, "lb", LB_ROLE);
    assert_eq!(
        dial_at(&dial_identity(&w, &lb), node(STORAGE_NODE), addr).unwrap_err(),
        DialError::Refused(nv_stx_errors::id::ID_ROLE_MISMATCH.get())
    );
    let stranger = peer(&w, "stranger", STRANGER_NODE, "storage", STORAGE_ROLE);
    assert_eq!(
        dial_at(&dial_identity(&w, &stranger), node(STORAGE_NODE), addr).unwrap_err(),
        DialError::Refused(nv_stx_errors::id::ID_ADMISSION_MISSING.get())
    );
    drop(acc);
    let _ = std::fs::remove_dir_all(&w.dir);
    let w = World::new_tls("s4-preserve");
    let (acc, addr) = acceptor(&w, None, &rt);
    let p = peer(&w, "preserve", PEER_NODE, "storage", STORAGE_ROLE);
    assert_eq!(
        dial_at(&dial_identity(&w, &p), node(STORAGE_NODE), addr).unwrap_err(),
        DialError::Refused(nv_stx_errors::id::ID_ROLE_MISMATCH.get())
    );
    drop(acc);
    let _ = std::fs::remove_dir_all(&w.dir);
}

/// S4.32 S5 prerequisite (the XO's ruling (b) on #3672), SEAM-12 INV-NET-28 DENY: a C4 dial with no E-08 grant
/// covering its target is refused before any TCP connect, and the listener at the target never sees a connection:
/// (a) the directory has no row for the node; (b) the grant covers another address than the one dialled; (c) the
/// production policy refuses the (loopback) address the row names; (d) a grant of another egress row (the lb's E-07)
/// for the exact address.
#[test]
fn s432_c4_dial_without_grant_is_refused() {
    let w = World::new_tls("s432-egress-deny");
    let p = peer(&w, "egress-deny", PEER_NODE, "storage", STORAGE_ROLE);
    let me = dial_identity(&w, &p);
    let (l, addr) = bare_listener();
    let (other, other_addr) = bare_listener();

    // (a) no row for STORAGE_NODE (only STRANGER_NODE has one): no grant, no dial
    let mut c = DialConnector::new(
        dial_identity(&w, &p),
        PeerDirectory::new(
            vec![(node(STRANGER_NODE), other_addr)],
            ConfigGeneration::FIRST,
        ),
        Arc::new(LoopbackForTest),
        10_000,
    );
    assert_eq!(
        c.session(node(STORAGE_NODE)).err(),
        Some(CallError::Unreachable)
    );
    assert_never_connected(&other, "no row");
    assert_never_connected(&l, "no row");

    // (b) the grant names `other_addr`; the dial targets `addr`
    assert_eq!(
        dial(
            &me,
            node(STORAGE_NODE),
            &grant_for(node(STORAGE_NODE), other_addr),
            addr,
            &LoopbackForTest,
            10_000
        )
        .unwrap_err(),
        DialError::Connect
    );
    assert_never_connected(&l, "an address outside the grant");
    assert_never_connected(&other, "an address outside the grant");

    // (c) the row's grant covers `addr`, but the production policy never admits loopback
    assert_eq!(
        dial(
            &me,
            node(STORAGE_NODE),
            &grant_for(node(STORAGE_NODE), addr),
            addr,
            &egress::ProductionPolicy,
            10_000
        )
        .unwrap_err(),
        DialError::Connect
    );
    let mut prod = DialConnector::new(
        dial_identity(&w, &p),
        PeerDirectory::new(vec![(node(STORAGE_NODE), addr)], ConfigGeneration::FIRST),
        Arc::new(egress::ProductionPolicy),
        10_000,
    );
    assert_eq!(
        prod.session(node(STORAGE_NODE)).err(),
        Some(CallError::Unreachable)
    );
    assert_never_connected(&l, "a policy refusal");

    // (d) the exact address, but under the lb's E-07 grant: not a storage E-08 grant
    let e07 = EgressGrant::new(
        None,
        EgressOwner::Lb,
        EgressPurpose::E07,
        NetworkPlane::Control,
        Destination::Addr(addr),
        ServerIdentity {
            dns_name: addr.ip().to_string(),
            trust_anchor: "svc-plane".to_owned(),
        },
        ConfigGeneration::FIRST,
    );
    assert_eq!(
        dial(
            &me,
            node(STORAGE_NODE),
            &e07,
            addr,
            &LoopbackForTest,
            10_000
        )
        .unwrap_err(),
        DialError::Connect
    );
    assert_never_connected(&l, "another row's grant");
    let _ = std::fs::remove_dir_all(&w.dir);
}

/// S4.32 S5 prerequisite, SEAM-12 INV-NET-28 ALLOW (one input from the DENY: the directory row of the node dialled,
/// whose grant covers the acceptor's address, under a policy that admits it): the connector dials through the egress
/// funnel and the C4 session reaches Ready, held to the node dialled, and serves PEER.
#[test]
fn s432_c4_granted_dial_connects() {
    let w = World::new_tls("s432-egress-allow");
    let rt = rt();
    let (acc, addr) = acceptor(&w, Some(vec![PEER_NODE]), &rt);
    let p = peer(&w, "egress-allow", PEER_NODE, "storage", STORAGE_ROLE);
    let mut c = DialConnector::new(
        dial_identity(&w, &p),
        PeerDirectory::new(vec![(node(STORAGE_NODE), addr)], ConfigGeneration::FIRST),
        Arc::new(LoopbackForTest),
        10_000,
    );
    let conn = c
        .session(node(STORAGE_NODE))
        .expect("a Ready C4 session under the row's E-08 grant");
    assert_eq!(conn.peer_node(), node(STORAGE_NODE));
    let st = envelope(
        &scope(),
        method::STAGE_STATUS,
        5_000,
        Req::StageStatus(pp::StageStatus {}),
    );
    let r = conn.call(&st, 5_000).unwrap();
    assert_eq!(r.status, RpcStatus::Ok.to_wire(), "{r:?}");
    drop(c);
    drop(acc);
    let _ = std::fs::remove_dir_all(&w.dir);
}

/// S4.32 M1 DENY: a coordinator never dials its own node, even when the directory has a row (and so a grant) for it
/// and the policy admits the address: the connector answers `CallError::OwnNode` and `dial` `DialError::OwnNode`, and
/// the listener at the row's address never sees a connection.
#[test]
fn s432_c4_dial_to_own_node_is_refused() {
    let w = World::new_tls("s432-own-node");
    let p = peer(&w, "own-node", PEER_NODE, "storage", STORAGE_ROLE);
    let (l, addr) = bare_listener();
    let mut c = DialConnector::new(
        dial_identity(&w, &p),
        PeerDirectory::new(vec![(node(PEER_NODE), addr)], ConfigGeneration::FIRST),
        Arc::new(LoopbackForTest),
        10_000,
    );
    assert_eq!(c.session(node(PEER_NODE)).err(), Some(CallError::OwnNode));
    assert_eq!(
        dial_at(&dial_identity(&w, &p), node(PEER_NODE), addr).unwrap_err(),
        DialError::OwnNode
    );
    assert_never_connected(&l, "this node's own id");
    let _ = std::fs::remove_dir_all(&w.dir);
}

/// S5.6-3a-R1 DENY (SEAM-08 INV-RPC-16), over the real mTLS acceptor: with one admitted storage peer the C4 budget is
/// 2 sessions; the peer's 3rd HELLO is closed with no SESSION_ERROR (the over-cap close) and never Ready, while its two
/// sessions still serve PEER. ALLOW: once one of them ends, the peer opens a session again.
#[test]
fn s56_3ar1_deny_a_third_c4_session_from_one_peer_over_the_real_acceptor() {
    let w = World::new_tls("s56-3ar1-peer-cap");
    let rt = rt();
    let (acc, addr) = acceptor(&w, Some(vec![PEER_NODE]), &rt);
    let p = peer(&w, "cap", PEER_NODE, "storage", STORAGE_ROLE);
    let me = dial_identity(&w, &p);
    let mut held: Vec<PeerConn> = (0..2)
        .map(|_| dial_at(&me, node(STORAGE_NODE), addr).expect("within the C4 budget"))
        .collect();
    assert_eq!(
        dial_at(&me, node(STORAGE_NODE), addr).unwrap_err(),
        DialError::Refused(0),
        "the 3rd C4 session from one peer is closed at HELLO"
    );
    let st = envelope(
        &scope(),
        method::STAGE_STATUS,
        5_000,
        Req::StageStatus(pp::StageStatus {}),
    );
    for c in &mut held {
        let r = c.call(&st, 5_000).unwrap();
        assert_eq!(r.status, RpcStatus::Ok.to_wire(), "{r:?}");
    }
    drop(held.pop());
    // the acceptor releases the charge when the session thread sees the close (within its receive slice)
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    let again = loop {
        match dial_at(&me, node(STORAGE_NODE), addr) {
            Ok(c) => break c,
            Err(e) if std::time::Instant::now() >= deadline => {
                panic!("the freed C4 slot was never reusable: {e:?}")
            }
            Err(_) => std::thread::sleep(std::time::Duration::from_millis(50)),
        }
    };
    drop((again, held));
    drop(acc);
    let _ = std::fs::remove_dir_all(&w.dir);
}

/// S5.6-3a-R1 (nv-stx7's request as the S4.32 owner): `PeerServe::end` releases the session's C4 peer charge at once.
/// ALLOW: with a peer budget of 1, a second admit of the same role succeeds right after `end()`, while the ended
/// session is still alive. DENY (no double release): dropping the ended session, and ending it again, release nothing,
/// so the second session's charge is still counted and the count never underflows.
#[test]
fn s56_3ar1_peer_serve_end_releases_the_c4_charge_once() {
    use crate::acceptor::session_budget::{BudgetRole, SessionBudget};
    use crate::acceptor::storage_peer::PeerServe;
    use crate::exec::peer_stage::PeerSession;
    use nv_stx_rpc::features::{Feature, FeatureSet};

    let rt = rt();
    let target = BlockingTarget {
        target: PeerTarget::new(
            node(STORAGE_NODE),
            target_instance(),
            DEVICE,
            target_admission(),
            NoPools(NoDrives),
        ),
        rt: rt.handle().clone(),
    };
    let budget = Arc::new(SessionBudget::with_caps(1, 1));
    let first = budget
        .admit(BudgetRole::Peer, node(PEER_NODE))
        .expect("the one C4 slot");
    assert!(
        budget.admit(BudgetRole::Peer, node(PEER_NODE)).is_none(),
        "the peer budget of 1 is full"
    );
    let mut session = PeerSession::new(
        ServiceRole::Storage,
        node(PEER_NODE),
        SessionCapKey::new(77, [0x5A; 32]),
        FeatureSet::default()
            .with(Feature::CORE_V1)
            .with(Feature::PEER_PROTECT_V1),
    )
    .with_charge(first);
    assert_eq!(budget.held(), (0, 1));

    target.end(&mut session);
    assert_eq!(budget.held(), (0, 0), "end() released the charge at once");
    let second = budget
        .admit(BudgetRole::Peer, node(PEER_NODE))
        .expect("the slot end() freed");
    assert_eq!(budget.held(), (0, 1));

    // ending again and dropping the ended session release nothing a second time
    target.end(&mut session);
    drop(session);
    assert_eq!(budget.held(), (0, 1), "no double release");
    assert!(
        budget.admit(BudgetRole::Peer, node(PEER_NODE)).is_none(),
        "the second session still holds the one slot"
    );
    drop(second);
    assert_eq!(budget.held(), (0, 0));
}
