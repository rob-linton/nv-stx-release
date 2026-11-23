//! S4.32 slice S4: the Storage-role HELLO admission over the real `storage.rpc` mTLS acceptor, dialled by the
//! coordinator's real initiator ([`crate::acceptor::peer_dial`]), with S2's real C4 target behind it.
//!
//! - ALLOW: an admitted storage peer opens a C4 session; PEER reaches the target; a `ReplicaWrite` minted under the
//!   initiator's TLS capability exporter verifies at the target (both ends hold the same C4 key), one minted under
//!   another key does not.
//! - DENY: an lb (its decision role Lb), a storage peer the bed source does not admit, and a dial to an address that
//!   answers as another node.
//! - PRESERVE: a process given no storage peers refuses a Storage-role HELLO `ID_ROLE_MISMATCH`, as before S4.
//!
//! S4.32 S5 prerequisites (`s432_c4_*`): MED-4, a Ready C4 session ends on either side's revocation or expiry; S5.6
//! 3a-R2, C4 refuses Fenced and Removed members at HELLO in both directions and closes a departed peer's live sessions.
#![cfg(feature = "data-path")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use std::collections::BTreeSet;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering::SeqCst};
use std::time::{Duration, Instant};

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

use nv_stx_identity::cert::UnixTime;
use nv_stx_identity::decision::AdmissionDecision;
use nv_stx_identity::revocation::client::FeedClient;
use nv_stx_identity::revocation::{RevocationEntry, Subject};
use nv_stx_metadata::records::cluster_membership::{ClusterMembership, Member, MemberState};

use crate::acceptor::peer_admitted::PeerAdmittedSet;
use crate::acceptor::peer_dial::{
    DialConnector, DialError, DialIdentity, DialTrust, PeerConn, PeerDirectory, dial,
};
use crate::acceptor::storage_peer::{BlockingTarget, PeerServe, StoragePeers};
use crate::acceptor::{
    Clock, ExecAdmission, HeldDecision, OwnDecision, ProcessCtx, RunningFeed, tcp::TcpAcceptor,
};
use crate::acceptor::{LB_ROLE, STORAGE_ROLE};
use crate::config::IdentityStore;
use crate::exec::audit_sealer::run_tests::{ctx, tid, write_ctx};
use crate::exec::peer_client::breaker::{Breaker, PeerHealth, Tuning};
use crate::exec::peer_client::plan::{CopyPlan, CopyTarget};
use crate::exec::peer_client::{
    CallError, MintFor, Minted, PeerConnector, SlotOutcome, SlotRequest, stage_peer_slots,
};
use crate::exec::peer_client::{PeerCall, PeerScope, StageError, StageInput, envelope, stage_once};
use crate::exec::peer_stage::{PeerSession, PeerTarget, StageHost};
use nv_stx_rpc::machine::SessionConfig;

const PEER_NODE: [u8; 16] = [0x3D; 16];
const STRANGER_NODE: [u8; 16] = [0x3E; 16];
/// A peer's key under storage's own key name, so its key store can also back a storage identity (an acceptor).
const PEER_KEY: &str = crate::acceptor::KEY_NAME;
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
    fn drives(&self) -> Option<&dyn DynDriveIo> {
        Some(&self.0)
    }
}

fn target_instance() -> InstanceRef {
    InstanceRef {
        id: tid(0x40),
        generation: InstanceGeneration::new(1).unwrap(),
    }
}

fn target_admission() -> AdmissionRef {
    target_admission_of(STORAGE_NODE)
}

fn target_admission_of(me: [u8; 16]) -> AdmissionRef {
    AdmissionRef {
        admission: tid(0x41),
        generation: AdmissionGeneration::new(2).unwrap(),
        service: ServiceInstanceRef {
            node: node(me),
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
    peer_until(w, tag, n, role, decision_role, None)
}

/// [`peer`] whose decision's `not_after_ms` is `not_after_ms` (`None`: the world's one day).
fn peer_until(
    w: &World,
    tag: &str,
    n: [u8; 16],
    role: &str,
    decision_role: u16,
    not_after_ms: Option<u64>,
) -> Peer {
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
    let mut d = w.decision(
        decision_role,
        leaf_spki_sha256(&leaf).unwrap(),
        n,
        DecisionMode::Production,
    );
    if let Some(t) = not_after_ms {
        d.common.not_after_ms = t;
    }
    Peer {
        store: Arc::new(store),
        chain: vec![leaf],
        decision: w.sign(&w.member, &d),
        node: n,
    }
}

/// `admission_result` verified under `w`'s admission member (`point`) at the test clock.
fn verify_under(
    point: &[u8],
    admission_result: &[u8],
    leaf_spki_sha256: Option<[u8; 32]>,
) -> Result<VerifiedDecision, IdCode> {
    let keys = [MemberKey {
        member_id: MEMBER_ID,
        public_key: point,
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

/// The coordinator's trust: `w`'s admission member, at the test clock; and (MED-4) the session check's inputs, the
/// coordinator's own current decision on `clock` and its revocation feed, if any.
struct Trust {
    point: Vec<u8>,
    own: Arc<HeldDecision>,
    clock: Clock,
    feed: Option<Arc<RunningFeed>>,
}

impl DialTrust for Trust {
    fn verify_decision(
        &self,
        admission_result: &[u8],
        leaf_spki_sha256: Option<[u8; 32]>,
    ) -> Result<VerifiedDecision, IdCode> {
        verify_under(&self.point, admission_result, leaf_spki_sha256)
    }

    fn session_admission(&self, peer: &AdmissionDecision) -> ExecAdmission {
        ExecAdmission::of_peer(Arc::clone(&self.own), self.clock, peer, self.feed.clone())
    }
}

/// `p`'s trust as a coordinator ([`Trust`]), with `feed`.
fn trust(w: &World, p: &Peer, feed: Option<Arc<RunningFeed>>) -> Arc<Trust> {
    let point = w.member.public_key().as_ref().to_vec();
    let v = verify_under(&point, &p.decision, leaf_spki_sha256(&p.chain[0])).unwrap();
    let own = OwnDecision::of(p.decision.clone(), &v, false).unwrap();
    Arc::new(Trust {
        point,
        own: Arc::new(HeldDecision::new(own)),
        clock: at_now,
        feed,
    })
}

/// A revocation feed with no thread over an empty view (stale, never read), fed through the view's own enforce path:
/// the stand-in for a verified feed message (SEAM-13 §3.16).
fn test_feed() -> Arc<RunningFeed> {
    Arc::new(RunningFeed {
        client: FeedClient::test_detached(TD, CLUSTER, 120_000, || NOW_MS),
        max_staleness_ms: 120_000,
        lifetime_short: AtomicBool::new(false),
    })
}

/// An entry revoking every decision of `n` (subject `Node`), applied to `feed`.
fn revoke(feed: &RunningFeed, n: [u8; 16]) {
    feed.client
        .test_enforce(&[RevocationEntry {
            id: [n[0] ^ 0xE6; 16],
            subject: Subject::Node {
                node_id: n,
                below_key_epoch: None,
            },
            reason: 1,
            effective_generation: 1,
            effective_from_ms: NOW_MS - 1,
            issued_by: MEMBER_ID,
        }])
        .unwrap();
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
        trust: trust(w, p, None),
        // the acceptor's node and a stranger (for the wrong-node DENY); the 3a-R2 tests set their own
        admitted: Arc::new(PeerAdmittedSet::new([
            node(STORAGE_NODE),
            node(STRANGER_NODE),
        ])),
    }
}

/// S2's real target for node `me` on `rt`.
fn s2_target(me: [u8; 16], rt: &tokio::runtime::Runtime) -> BlockingTarget<NoPools> {
    BlockingTarget {
        target: PeerTarget::new(
            node(me),
            target_instance(),
            DEVICE,
            target_admission_of(me),
            NoPools(NoDrives),
        ),
        rt: rt.handle().clone(),
    }
}

/// S2's target behind a probe: every PEER request is counted, and while `hold` is set each one waits (at most 10 s)
/// before the target serves it, with `entered` set: a stage in flight.
struct Probe {
    inner: BlockingTarget<NoPools>,
    served: AtomicUsize,
    entered: AtomicBool,
    hold: AtomicBool,
}

impl Probe {
    fn new(me: [u8; 16], rt: &tokio::runtime::Runtime) -> Arc<Self> {
        Arc::new(Self {
            inner: s2_target(me, rt),
            served: AtomicUsize::new(0),
            entered: AtomicBool::new(false),
            hold: AtomicBool::new(false),
        })
    }

    fn wait_entered(&self) {
        let until = Instant::now() + Duration::from_secs(5);
        while !self.entered.load(SeqCst) && Instant::now() < until {
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(self.entered.load(SeqCst), "harness: the stage is in flight");
    }
}

impl PeerServe for Probe {
    fn serve(
        &self,
        session: &mut PeerSession,
        stream: u64,
        env: &proto::Envelope,
    ) -> proto::ResponseEnvelope {
        self.served.fetch_add(1, SeqCst);
        self.entered.store(true, SeqCst);
        let until = Instant::now() + Duration::from_secs(10);
        while self.hold.load(SeqCst) && Instant::now() < until {
            std::thread::sleep(Duration::from_millis(5));
        }
        self.inner.serve(session, stream, env)
    }

    fn event(
        &self,
        session: &mut PeerSession,
        stream: u64,
        ev: &nv_stx_rpc::proto::exec::StreamEvent,
    ) -> crate::exec::peer_stage::PeerStep {
        self.inner.event(session, stream, ev)
    }

    fn end(&self, session: &mut PeerSession) {
        self.inner.end(session);
    }

    fn cancel(&self, session: &mut PeerSession, stream: u64) {
        self.inner.cancel(session, stream);
    }

    fn half_close(
        &self,
        session: &mut PeerSession,
        stream: u64,
    ) -> Option<proto::ResponseEnvelope> {
        self.inner.half_close(session, stream)
    }

    fn expire_stalled(&self, session: &mut PeerSession) -> Option<(u64, proto::ResponseEnvelope)> {
        self.inner.expire_stalled(session)
    }
}

/// A `storage.rpc` acceptor over the identity in `store` (on `clock`, with `feed`), given `peers` (`None`: none).
fn acceptor_on(
    w: &World,
    store: &IdentityStore,
    clock: Clock,
    feed: Option<Arc<RunningFeed>>,
    peers: Option<StoragePeers>,
) -> (TcpAcceptor, std::net::SocketAddr, Arc<ProcessCtx>) {
    acceptor_with(w, store, clock, feed, peers, SessionConfig::default())
}

/// [`acceptor_on`] whose sessions run `session` (MED-2's short liveness).
fn acceptor_with(
    w: &World,
    store: &IdentityStore,
    clock: Clock,
    feed: Option<Arc<RunningFeed>>,
    peers: Option<StoragePeers>,
    session: SessionConfig,
) -> (TcpAcceptor, std::net::SocketAddr, Arc<ProcessCtx>) {
    let mut ident = Identity::load_product(store, clock, "test").unwrap();
    ident.feed = feed;
    let cfg = ident.rpc_tls_config().unwrap();
    let path = w.dir.join("rpc.sock");
    let mut ctx = product_ctx_from(ident, &path).with_session_config(session);
    if let Some(p) = peers {
        ctx = ctx.with_storage_peers(Arc::new(p));
    }
    let ctx = Arc::new(ctx);
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let a = TcpAcceptor::spawn(listener, Arc::clone(&ctx), cfg, true).unwrap();
    (a, addr, ctx)
}

/// Storage's `storage.rpc` acceptor (node `STORAGE_NODE`) admitting `admitted` as storage peers (`None`: none given;
/// its admitted set the same nodes), with S2's target behind it on `rt`.
fn acceptor(
    w: &World,
    admitted: Option<Vec<[u8; 16]>>,
    rt: &tokio::runtime::Runtime,
) -> (TcpAcceptor, std::net::SocketAddr) {
    let peers = admitted.map(|a| {
        let set = Arc::new(PeerAdmittedSet::new(a.iter().copied().map(node)));
        StoragePeers::new(
            a.into_iter().map(node).collect(),
            set,
            Arc::new(s2_target(STORAGE_NODE, rt)),
        )
    });
    let (a, addr, _) = acceptor_on(w, &w.storage_tls(&w.content()), at_now, None, peers);
    (a, addr)
}

/// The storage peers an acceptor admits, and its C4 target.
type AdmittedPeers = (
    Vec<[u8; 16]>,
    Arc<dyn crate::acceptor::storage_peer::PeerServe>,
);

/// Storage's `storage.rpc` acceptor (node `STORAGE_NODE`) admitting the given storage peers (its admitted set the same
/// nodes) with `target` behind it (`None`: no storage peers given).
fn acceptor_target(w: &World, peers: Option<AdmittedPeers>) -> (TcpAcceptor, std::net::SocketAddr) {
    let peers = peers.map(|(a, target)| {
        let set = Arc::new(PeerAdmittedSet::new(a.iter().copied().map(node)));
        StoragePeers::new(a.into_iter().map(node).collect(), set, target)
    });
    let (a, addr, _) = acceptor_on(w, &w.storage_tls(&w.content()), at_now, None, peers);
    (a, addr)
}

/// Storage node `STORAGE_NODE`'s acceptor with its holders `[PEER_NODE]`, admitted `set`, `feed` and `clock`, and a
/// [`Probe`] in front of S2's target.
fn probed_acceptor(
    w: &World,
    set: &Arc<PeerAdmittedSet>,
    feed: Option<Arc<RunningFeed>>,
    clock: Clock,
    rt: &tokio::runtime::Runtime,
) -> (
    TcpAcceptor,
    std::net::SocketAddr,
    Arc<ProcessCtx>,
    Arc<Probe>,
) {
    let probe = Probe::new(STORAGE_NODE, rt);
    let peers = StoragePeers::new(
        vec![node(PEER_NODE)],
        Arc::clone(set),
        Arc::clone(&probe) as Arc<dyn PeerServe>,
    );
    let (a, addr, ctx) = acceptor_on(w, &w.storage_tls(&w.content()), clock, feed, Some(peers));
    (a, addr, ctx, probe)
}

/// `p`'s material as a storage node's `identity.store` (its key store is `p`'s, created by [`peer`] with `tag`), so `p`
/// can also accept C4 sessions.
fn peer_store(w: &World, p: &Peer, tag: &str) -> IdentityStore {
    let dir = w.dir.join(format!("peer-store-{tag}"));
    std::fs::create_dir_all(&dir).unwrap();
    let s = IdentityStore {
        root_spki_sha256: w.root.pin().unwrap(),
        trust_bundle: dir.join("bundle"),
        service_cert_chain: dir.join("chain.pem"),
        key_store: w.dir.join(format!("peer-keys-{tag}")),
        admission_result: dir.join("decision"),
        meta: None,
        secret_rings: None,
        ring_key: crate::config::DEFAULT_RING_KEY.to_owned(),
        bootstrap_statement: None,
    };
    std::fs::write(&s.trust_bundle, w.root.sign_bundle(&w.content()).unwrap()).unwrap();
    std::fs::write(&s.service_cert_chain, pki::cert_pem(&p.chain[0])).unwrap();
    std::fs::write(&s.admission_result, &p.decision).unwrap();
    s
}

/// A `0x22` record naming each `(node, state)`.
fn record(members: &[([u8; 16], MemberState)]) -> ClusterMembership {
    ClusterMembership {
        cluster_epoch: 1,
        protocol_floor: 3,
        members: members
            .iter()
            .map(|(n, s)| Member {
                node: n.to_vec(),
                state: *s as i32,
                instance_generation: 1,
                protocol: 4,
                ..Default::default()
            })
            .collect(),
        ..Default::default()
    }
}

/// The admitted set `own` derives from a `0x22` record naming each `(node, state)`.
fn set_from(own: [u8; 16], members: &[([u8; 16], MemberState)]) -> Arc<PeerAdmittedSet> {
    let set = Arc::new(PeerAdmittedSet::default());
    set.refresh_from_record(&record(members), &node(own));
    set
}

/// A PEER `StageStatus` (no capability, no records).
fn stage_status() -> proto::Envelope {
    envelope(
        &scope(),
        method::STAGE_STATUS,
        5_000,
        Req::StageStatus(pp::StageStatus {}),
    )
}

fn assert_ok(r: &Result<proto::ResponseEnvelope, CallError>, what: &str) {
    match r {
        Ok(r) => assert_eq!(r.status, RpcStatus::Ok.to_wire(), "{what}: {r:?}"),
        Err(e) => panic!("{what}: {e:?}"),
    }
}

/// Whether `ctx`'s C4 peer budget falls back to `want` held sessions within `d` (a session thread ending releases its
/// charge at once, `PeerServe::end`).
fn peer_sessions_within(ctx: &ProcessCtx, want: usize, d: Duration) -> bool {
    let until = Instant::now() + d;
    loop {
        if ctx.budget.held().1 == want {
            return true;
        }
        if Instant::now() >= until {
            return false;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

const MISSING: u32 = nv_stx_errors::id::ID_ADMISSION_MISSING.get();
const REVOKED: u32 = nv_stx_errors::id::ID_ADMISSION_REVOKED.get();
const EXPIRED: u32 = nv_stx_errors::id::ID_ADMISSION_EXPIRED.get();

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
            allocation: nv_stx_auth::capability::ReplicaAllocation::Named(
                AllocationId::from_bytes(ALLOC).unwrap(),
            ),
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

/// S4.32 S5 (#3900 M2): the dial is bounded by min(connect_ms, the slot's time left). A granted peer address that
/// accepts TCP and never answers the handshake (a hung peer) ends the session attempt within the slot's 300 ms, never
/// the connector's 10 s connect bound; the connection was made (the grant is honoured), only its wait is cut.
#[test]
fn s432_s5_the_dial_is_bounded_by_the_slots_time_left() {
    let w = World::new_tls("s432-dial-bound");
    let p = peer(&w, "dial-bound", PEER_NODE, "storage", STORAGE_ROLE);
    let (l, addr) = bare_listener();
    let mut c = DialConnector::new(
        dial_identity(&w, &p),
        PeerDirectory::new(vec![(node(STORAGE_NODE), addr)], ConfigGeneration::FIRST),
        Arc::new(LoopbackForTest),
        10_000,
    );
    let t = Instant::now();
    assert_eq!(
        c.session(node(STORAGE_NODE), 300).err(),
        Some(CallError::Unreachable)
    );
    let took = t.elapsed();
    assert!(
        took < Duration::from_secs(3),
        "bounded by the slot's 300 ms, not connect_ms 10 s: {took:?}"
    );
    assert!(l.accept().is_ok(), "the granted address was dialled");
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
        c.session(node(STORAGE_NODE), 10_000).err(),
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
        prod.session(node(STORAGE_NODE), 10_000).err(),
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
        .session(node(STORAGE_NODE), 10_000)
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
    assert_eq!(
        c.session(node(PEER_NODE), 10_000).err(),
        Some(CallError::OwnNode)
    );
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

// ---- S4.32 S5 prerequisite MED-4: a Ready C4 session ends on revocation or expiry, on both sides ----

/// One PEER `StageStatus` on `conn` from another thread while the target holds it (a stage in flight); `release` lets
/// the target answer once `between` ran. Gives the connection back with the call's result.
fn in_flight(
    mut conn: PeerConn,
    probe: &Probe,
    between: impl FnOnce(),
) -> (PeerConn, Result<proto::ResponseEnvelope, CallError>) {
    probe.entered.store(false, SeqCst);
    probe.hold.store(true, SeqCst);
    let t = std::thread::spawn(move || {
        let r = conn.call(&stage_status(), 10_000);
        (conn, r)
    });
    probe.wait_entered();
    between();
    probe.hold.store(false, SeqCst);
    t.join().unwrap()
}

/// MED-4 DENY (SEAM-13 INV-ID-11, over the real mTLS acceptor and the real dialler, each with a revocation feed):
/// (a) the dialler's feed revokes the acceptor's node mid-session: its next stage is refused before it is sent
/// (`NotAdmitted(ID_ADMISSION_REVOKED)`, the target never sees it) and the session ends (the acceptor's C4 charge is
/// released); (b) the acceptor's feed revokes the dialler's node while a stage is in flight: the stage the target
/// answered OK is never delivered, the dialler gets `NotAdmitted(ID_ADMISSION_REVOKED)` from the acceptor's
/// SESSION_ERROR, the session ends, the next stage is refused and a new HELLO is `ID_ADMISSION_REVOKED`; (c) the
/// target's OWN node revoked on its feed closes an idle session within the feed's tick, with no request to trigger it.
/// The ALLOW pair is `s432_c4_current_peer_keeps_session`.
#[test]
fn s432_c4_revoked_peer_mid_session_is_refused() {
    use nv_stx_identity::revocation::watch::WATCH_TICK;
    let w = World::new_tls("s432-med4-revoked");
    let rt = rt();
    let set = Arc::new(PeerAdmittedSet::new([node(PEER_NODE)]));
    let acc_feed = test_feed();
    let (acc, addr, ctx, probe) =
        probed_acceptor(&w, &set, Some(Arc::clone(&acc_feed)), at_now, &rt);
    let p = peer(&w, "med4-revoked", PEER_NODE, "storage", STORAGE_ROLE);

    // (a) the dialler's own feed revokes the acceptor
    let dial_feed = test_feed();
    let mut me = dial_identity(&w, &p);
    me.trust = trust(&w, &p, Some(Arc::clone(&dial_feed)));
    let mut conn = dial_at(&me, node(STORAGE_NODE), addr).expect("a Ready C4 session");
    assert_ok(
        &conn.call(&stage_status(), 5_000),
        "(a) before the revocation",
    );
    let served = probe.served.load(SeqCst);
    revoke(&dial_feed, STORAGE_NODE);
    assert_eq!(
        conn.call(&stage_status(), 5_000).unwrap_err(),
        CallError::NotAdmitted(REVOKED),
        "(a) DENY: the next stage is refused before it is sent"
    );
    assert_eq!(probe.served.load(SeqCst), served, "(a) never sent");
    assert!(
        peer_sessions_within(&ctx, 0, Duration::from_secs(2)),
        "(a) the session ended"
    );
    drop(conn);

    // (b) the acceptor's feed revokes the dialler while a stage is in flight
    let me = dial_identity(&w, &p);
    let mut conn = dial_at(&me, node(STORAGE_NODE), addr).expect("a Ready C4 session");
    assert_ok(
        &conn.call(&stage_status(), 5_000),
        "(b) before the revocation",
    );
    let (mut conn, r) = in_flight(conn, &probe, || revoke(&acc_feed, PEER_NODE));
    assert_eq!(
        r.unwrap_err(),
        CallError::NotAdmitted(REVOKED),
        "(b) DENY: the in-flight stage ends with the typed error, never the target's OK"
    );
    assert!(
        peer_sessions_within(&ctx, 0, Duration::from_secs(2)),
        "(b) the session ended"
    );
    assert!(
        conn.call(&stage_status(), 2_000).is_err(),
        "(b) DENY: the next stage on it is refused"
    );
    assert_eq!(
        dial_at(&me, node(STORAGE_NODE), addr).unwrap_err(),
        DialError::Refused(REVOKED),
        "(b) DENY: and a new HELLO"
    );
    drop((conn, acc));
    let _ = std::fs::remove_dir_all(&w.dir);

    // (c) the target's own node revoked, the session idle
    let w = World::new_tls("s432-med4-own");
    let set = Arc::new(PeerAdmittedSet::new([node(PEER_NODE)]));
    let own_feed = test_feed();
    let (acc, addr, ctx, probe) =
        probed_acceptor(&w, &set, Some(Arc::clone(&own_feed)), at_now, &rt);
    let p = peer(&w, "med4-own", PEER_NODE, "storage", STORAGE_ROLE);
    let mut conn = dial_at(&dial_identity(&w, &p), node(STORAGE_NODE), addr).expect("Ready");
    assert_ok(
        &conn.call(&stage_status(), 5_000),
        "(c) before the revocation",
    );
    assert_eq!(ctx.budget.held(), (0, 1));
    revoke(&own_feed, STORAGE_NODE);
    assert!(
        peer_sessions_within(&ctx, 0, WATCH_TICK),
        "(c) DENY: the idle session closed on its own within the feed's tick"
    );
    let served = probe.served.load(SeqCst);
    assert!(
        conn.call(&stage_status(), 2_000).is_err(),
        "(c) DENY: the next stage is refused"
    );
    assert_eq!(probe.served.load(SeqCst), served, "(c) never served");
    drop((conn, acc));
    let _ = std::fs::remove_dir_all(&w.dir);
}

/// The acceptor's clock in [`s432_c4_expired_admission_closes_session`] (its own test only).
static EXPIRY_NOW_MS: AtomicU64 = AtomicU64::new(NOW_MS);

fn expiry_clock() -> (u64, UnixTime) {
    let ms = EXPIRY_NOW_MS.load(SeqCst);
    (ms, UnixTime::since_unix_epoch(Duration::from_millis(ms)))
}

/// MED-4 DENY (SEAM-13 INV-ID-09, INV-ID-11): the dialler's decision lasts one minute; two Ready sessions serve PEER
/// until the acceptor's clock passes it. Then the idle session is closed by the acceptor within one receive slice, with
/// no request; the stage in flight on the other ends with `NotAdmitted(ID_ADMISSION_EXPIRED)` (the acceptor's
/// SESSION_ERROR), never the target's OK; both sessions' C4 charges are released, the next stage is refused, and a new
/// HELLO is `ID_ADMISSION_EXPIRED`. Storage's own decision (one day) is still valid throughout.
#[test]
fn s432_c4_expired_admission_closes_session() {
    let w = World::new_tls("s432-med4-expired");
    let rt = rt();
    EXPIRY_NOW_MS.store(NOW_MS, SeqCst);
    let set = Arc::new(PeerAdmittedSet::new([node(PEER_NODE)]));
    let (acc, addr, ctx, probe) = probed_acceptor(&w, &set, None, expiry_clock, &rt);
    let p = peer_until(
        &w,
        "med4-expired",
        PEER_NODE,
        "storage",
        STORAGE_ROLE,
        Some(NOW_MS + 60_000),
    );
    let me = dial_identity(&w, &p);
    let mut idle = dial_at(&me, node(STORAGE_NODE), addr).expect("Ready");
    let busy = dial_at(&me, node(STORAGE_NODE), addr).expect("Ready");
    assert_ok(
        &idle.call(&stage_status(), 5_000),
        "ALLOW inside the lifetime",
    );
    assert_eq!(ctx.budget.held(), (0, 2));
    let (mut busy, r) = in_flight(busy, &probe, || {
        EXPIRY_NOW_MS.store(NOW_MS + 120_000, SeqCst);
        // the idle session closes on its own, the busy one is held in its stage
        assert!(
            peer_sessions_within(&ctx, 1, Duration::from_secs(2)),
            "DENY: the idle session closed within one slice of the expiry"
        );
    });
    assert_eq!(
        r.unwrap_err(),
        CallError::NotAdmitted(EXPIRED),
        "DENY: the in-flight stage ends with the typed error"
    );
    assert!(
        peer_sessions_within(&ctx, 0, Duration::from_secs(2)),
        "DENY: both sessions ended"
    );
    assert!(idle.call(&stage_status(), 2_000).is_err(), "DENY idle");
    assert!(busy.call(&stage_status(), 2_000).is_err(), "DENY busy");
    assert_eq!(
        dial_at(&me, node(STORAGE_NODE), addr).unwrap_err(),
        DialError::Refused(EXPIRED),
        "DENY: a new HELLO"
    );
    drop((idle, busy, acc));
    let _ = std::fs::remove_dir_all(&w.dir);
}

/// MED-4 ALLOW (one input from each DENY: the entries revoke another node, the clock stays inside every lifetime, and
/// the admitted set changes but keeps the peer): both feeds applied an entry, yet the session keeps serving PEER across
/// several receive slices, from both ends' checks, and its C4 charge stays held.
#[test]
fn s432_c4_current_peer_keeps_session() {
    let w = World::new_tls("s432-med4-current");
    let rt = rt();
    let set = Arc::new(PeerAdmittedSet::new([node(PEER_NODE)]));
    let acc_feed = test_feed();
    let (acc, addr, ctx, probe) =
        probed_acceptor(&w, &set, Some(Arc::clone(&acc_feed)), at_now, &rt);
    let p = peer(&w, "med4-current", PEER_NODE, "storage", STORAGE_ROLE);
    let dial_feed = test_feed();
    let mut me = dial_identity(&w, &p);
    me.trust = trust(&w, &p, Some(Arc::clone(&dial_feed)));
    let mut conn = dial_at(&me, node(STORAGE_NODE), addr).expect("Ready");
    revoke(&acc_feed, STRANGER_NODE);
    revoke(&dial_feed, STRANGER_NODE);
    set.update([node(PEER_NODE), node(STRANGER_NODE)].into_iter().collect());
    for i in 0..3 {
        std::thread::sleep(Duration::from_millis(300));
        assert_ok(&conn.call(&stage_status(), 5_000), &format!("ALLOW {i}"));
    }
    assert_eq!(probe.served.load(SeqCst), 3);
    assert_eq!(
        ctx.budget.held(),
        (0, 1),
        "ALLOW: the session is still held"
    );
    drop((conn, acc));
    let _ = std::fs::remove_dir_all(&w.dir);
}

// ---- S4.32 S5 prerequisite S5.6 3a-R2: Fenced and Removed members refused at HELLO in both directions, close on leave

/// A HELLO from `PEER_NODE`, a holder whose `0x22` entry is `state`, is refused `ID_ADMISSION_MISSING` before any
/// request (the target sees none, no C4 charge is taken); the check the HELLO runs logs one warn naming the role and the
/// node.
fn refused_on_accept(tag: &str, state: MemberState) {
    let w = World::new_tls(tag);
    let rt = rt();
    let set = set_from(
        STORAGE_NODE,
        &[(STORAGE_NODE, MemberState::Active), (PEER_NODE, state)],
    );
    let (acc, addr, ctx, probe) = probed_acceptor(&w, &set, None, at_now, &rt);
    let p = peer(&w, tag, PEER_NODE, "storage", STORAGE_ROLE);
    assert_eq!(
        dial_at(&dial_identity(&w, &p), node(STORAGE_NODE), addr).unwrap_err(),
        DialError::Refused(MISSING),
        "DENY {state:?}: the HELLO is refused"
    );
    assert_eq!(
        probe.served.load(SeqCst),
        0,
        "DENY {state:?}: before any request"
    );
    assert_eq!(ctx.budget.held(), (0, 0), "DENY {state:?}: no C4 charge");
    let peers = ctx.storage_peers.as_deref().unwrap();
    let (r, logs) =
        crate::exec::tests::captured(|| peers.link_admitted(node(PEER_NODE)).map(|_| ()));
    assert!(r.is_err());
    let warns: Vec<&str> = logs.lines().filter(|l| l.starts_with("WARN")).collect();
    assert_eq!(warns.len(), 1, "DENY {state:?}: one warn\n{logs}");
    assert!(
        warns[0].contains("role=\"storage\"") && warns[0].contains(&node(PEER_NODE).to_text()),
        "DENY {state:?}: the warn names the role and the node\n{logs}"
    );
    drop(acc);
    let _ = std::fs::remove_dir_all(&w.dir);
}

/// S5.6 3a-R2 DENY: a Fenced member's HELLO is refused on accept.
#[test]
fn s432_c4_hello_from_fenced_peer_is_refused_on_accept() {
    refused_on_accept("s432-r2-fenced", MemberState::Fenced);
}

/// S5.6 3a-R2 DENY: a Removed member's HELLO is refused on accept.
#[test]
fn s432_c4_hello_from_removed_peer_is_refused_on_accept() {
    refused_on_accept("s432-r2-removed", MemberState::Removed);
}

/// S5.6 3a-R2 DENY, the dial side: with the acceptor's node Fenced, then Removed, in the dialler's `0x22` view, `dial`
/// is `DialError::NotAdmitted` and the connector `CallError::NotAdmitted(ID_ADMISSION_MISSING)`, even with a directory
/// row (so a grant) and a policy that admits the address; the listener at the row's address never sees a connection.
#[test]
fn s432_c4_dial_to_fenced_or_removed_peer_is_refused() {
    let w = World::new_tls("s432-r2-dial");
    let p = peer(&w, "r2-dial", PEER_NODE, "storage", STORAGE_ROLE);
    let (l, addr) = bare_listener();
    for state in [MemberState::Fenced, MemberState::Removed] {
        let set = set_from(
            PEER_NODE,
            &[(PEER_NODE, MemberState::Active), (STORAGE_NODE, state)],
        );
        let mut me = dial_identity(&w, &p);
        me.admitted = Arc::clone(&set);
        assert_eq!(
            dial_at(&me, node(STORAGE_NODE), addr).unwrap_err(),
            DialError::NotAdmitted,
            "DENY {state:?}: dial"
        );
        let mut c = DialConnector::new(
            me,
            PeerDirectory::new(vec![(node(STORAGE_NODE), addr)], ConfigGeneration::FIRST),
            Arc::new(LoopbackForTest),
            10_000,
        );
        assert_eq!(
            c.session(node(STORAGE_NODE), 10_000).err(),
            Some(CallError::NotAdmitted(MISSING)),
            "DENY {state:?}: the connector"
        );
        assert_never_connected(&l, "a Fenced or Removed peer");
    }
    let _ = std::fs::remove_dir_all(&w.dir);
}

/// S4.32 S5 (`storage_peers` ruling): the dialler's admitted set fed from `0x22` for the CONFIGURED peers only. DENY: a
/// configured peer the record shows Fenced, or Declared (seeded), is refused before any connect. ALLOW: the same peer
/// Active (instance generation 1) connects to the real acceptor and answers a StageStatus.
#[test]
fn s432_s5_a_configured_peer_connects_only_while_0x22_shows_it_active() {
    let w = World::new_tls("s5-cfg-peer");
    let rt = rt();
    let (acc, addr) = acceptor(&w, Some(vec![PEER_NODE]), &rt);
    let p = peer(&w, "s5-cfg-peer", PEER_NODE, "storage", STORAGE_ROLE);
    let configured = [node(STORAGE_NODE)];
    for state in [MemberState::Fenced, MemberState::DeclaredSeeded] {
        let set = Arc::new(PeerAdmittedSet::default());
        set.refresh_configured(
            &record(&[(PEER_NODE, MemberState::Active), (STORAGE_NODE, state)]),
            &node(PEER_NODE),
            &configured,
        );
        let mut me = dial_identity(&w, &p);
        me.admitted = set;
        assert_eq!(
            dial_at(&me, node(STORAGE_NODE), addr).unwrap_err(),
            DialError::NotAdmitted,
            "DENY {state:?}"
        );
    }
    let set = Arc::new(PeerAdmittedSet::default());
    set.refresh_configured(
        &record(&[
            (PEER_NODE, MemberState::Active),
            (STORAGE_NODE, MemberState::Active),
        ]),
        &node(PEER_NODE),
        &configured,
    );
    let mut me = dial_identity(&w, &p);
    me.admitted = set;
    let mut conn =
        dial_at(&me, node(STORAGE_NODE), addr).expect("ALLOW: an Active configured peer");
    assert_ok(&conn.call(&stage_status(), 5_000), "ALLOW: StageStatus");
    drop(conn);
    drop(acc);
    let _ = std::fs::remove_dir_all(&w.dir);
}

/// S5.6 3a-R2 DENY: a membership update that drops the peer closes its live C4 sessions within one refresh, and a stage
/// in flight ends with a typed error, never the success the target produced:
/// (a) the acceptor's set drops the dialler (Fenced) while a stage is held in the target: the dialler gets
///     `NotAdmitted(ID_ADMISSION_MISSING)` from the acceptor's SESSION_ERROR, the C4 charge is released, a new HELLO is
///     refused;
/// (b) the acceptor's set drops the dialler (Removed) while its session is idle: the session closes on its own within a
///     second, and the next stage is refused;
/// (c) the dialler's set drops the acceptor (Removed) while a stage is held: the hook shuts the dialler's stream down,
///     the call ends at once with `NotAdmitted(ID_ADMISSION_MISSING)` before the target even answers, and the connector
///     refuses a new session before any connect.
#[test]
fn s432_c4_live_session_closes_when_peer_leaves_admitted_set() {
    use MemberState::{Active, Fenced, Removed};
    let w = World::new_tls("s432-r2-leave");
    let rt = rt();
    let both = [(STORAGE_NODE, Active), (PEER_NODE, Active)];
    let acc_set = set_from(STORAGE_NODE, &both);
    let (acc, addr, ctx, probe) = probed_acceptor(&w, &acc_set, None, at_now, &rt);
    let p = peer(&w, "r2-leave", PEER_NODE, "storage", STORAGE_ROLE);
    let mut me = dial_identity(&w, &p);
    me.admitted = set_from(PEER_NODE, &both);

    // (a)
    let conn = dial_at(&me, node(STORAGE_NODE), addr).expect("Ready");
    let mut refreshed = Instant::now();
    let (mut conn, r) = in_flight(conn, &probe, || {
        refreshed = Instant::now();
        let gone = acc_set.refresh_from_record(
            &record(&[(STORAGE_NODE, Active), (PEER_NODE, Fenced)]),
            &node(STORAGE_NODE),
        );
        assert_eq!(gone, vec![node(PEER_NODE)]);
    });
    assert_eq!(
        r.unwrap_err(),
        CallError::NotAdmitted(MISSING),
        "(a) DENY: the in-flight stage ends with the typed error"
    );
    assert!(
        peer_sessions_within(&ctx, 0, Duration::from_secs(1)),
        "(a) DENY: the session closed within one refresh"
    );
    assert!(refreshed.elapsed() < Duration::from_secs(3));
    assert!(conn.call(&stage_status(), 2_000).is_err(), "(a) closed");
    assert_eq!(
        dial_at(&me, node(STORAGE_NODE), addr).unwrap_err(),
        DialError::Refused(MISSING),
        "(a) DENY: a new HELLO"
    );
    drop(conn);

    // (b) back in the set, then dropped while idle
    acc_set.refresh_from_record(&record(&both), &node(STORAGE_NODE));
    let mut conn = dial_at(&me, node(STORAGE_NODE), addr).expect("Ready again");
    assert_ok(
        &conn.call(&stage_status(), 5_000),
        "(b) ALLOW once re-admitted",
    );
    acc_set.refresh_from_record(
        &record(&[(STORAGE_NODE, Active), (PEER_NODE, Removed)]),
        &node(STORAGE_NODE),
    );
    assert!(
        peer_sessions_within(&ctx, 0, Duration::from_secs(1)),
        "(b) DENY: the idle session closed on its own within one refresh"
    );
    let served = probe.served.load(SeqCst);
    assert!(conn.call(&stage_status(), 2_000).is_err(), "(b) closed");
    assert_eq!(probe.served.load(SeqCst), served, "(b) never served");
    drop(conn);

    // (c) the dialler's own view drops the acceptor
    acc_set.refresh_from_record(&record(&both), &node(STORAGE_NODE));
    let dial_set = Arc::clone(&me.admitted);
    let conn = dial_at(&me, node(STORAGE_NODE), addr).expect("Ready again");
    probe.entered.store(false, SeqCst);
    probe.hold.store(true, SeqCst);
    let t = std::thread::spawn(move || {
        let mut conn = conn;
        let r = conn.call(&stage_status(), 10_000);
        (conn, r)
    });
    probe.wait_entered();
    let left = Instant::now();
    dial_set.refresh_from_record(
        &record(&[(PEER_NODE, Active), (STORAGE_NODE, Removed)]),
        &node(PEER_NODE),
    );
    let until = Instant::now() + Duration::from_secs(2);
    while !t.is_finished() && Instant::now() < until {
        std::thread::sleep(Duration::from_millis(5));
    }
    assert!(
        t.is_finished(),
        "(c) DENY: the in-flight call ended at once, the target still holding its answer"
    );
    let took = left.elapsed();
    probe.hold.store(false, SeqCst);
    let (_conn, r) = t.join().unwrap();
    assert_eq!(
        r.unwrap_err(),
        CallError::NotAdmitted(MISSING),
        "(c) DENY: the typed error ({took:?})"
    );
    let mut c = DialConnector::new(
        me,
        PeerDirectory::new(vec![(node(STORAGE_NODE), addr)], ConfigGeneration::FIRST),
        Arc::new(LoopbackForTest),
        10_000,
    );
    assert_eq!(
        c.session(node(STORAGE_NODE), 10_000).err(),
        Some(CallError::NotAdmitted(MISSING)),
        "(c) DENY: no new session"
    );
    drop(acc);
    let _ = std::fs::remove_dir_all(&w.dir);
}

/// S5.6 3a-R2 ALLOW, both directions: nodes A (`STORAGE_NODE`) and B (`PEER_NODE`) are each Active in the other's
/// `0x22` view; A's dialler reaches B's acceptor and B's dialler reaches A's, each Ready and served PEER, through the
/// connector (A to B) and `dial` (B to A).
#[test]
fn s432_c4_active_peer_connects_both_directions() {
    use MemberState::Active;
    let w = World::new_tls("s432-r2-both");
    let rt = rt();
    let both = [(STORAGE_NODE, Active), (PEER_NODE, Active)];
    let set_a = set_from(STORAGE_NODE, &both);
    let set_b = set_from(PEER_NODE, &both);
    let (acc_a, addr_a, _) = acceptor_on(
        &w,
        &w.storage_tls(&w.content()),
        at_now,
        None,
        Some(StoragePeers::new(
            vec![node(PEER_NODE)],
            Arc::clone(&set_a),
            Arc::new(s2_target(STORAGE_NODE, &rt)),
        )),
    );
    let pb = peer(&w, "r2-b", PEER_NODE, "storage", STORAGE_ROLE);
    let (acc_b, addr_b, _) = acceptor_on(
        &w,
        &peer_store(&w, &pb, "r2-b"),
        at_now,
        None,
        Some(StoragePeers::new(
            vec![node(STORAGE_NODE)],
            Arc::clone(&set_b),
            Arc::new(s2_target(PEER_NODE, &rt)),
        )),
    );
    // B to A
    let mut b = dial_identity(&w, &pb);
    b.admitted = Arc::clone(&set_b);
    let mut to_a = dial_at(&b, node(STORAGE_NODE), addr_a).expect("ALLOW: B to A");
    assert_eq!(to_a.peer_node(), node(STORAGE_NODE));
    assert_ok(&to_a.call(&stage_status(), 5_000), "ALLOW: B to A");
    // A to B (A's dialler presents its own storage leaf for STORAGE_NODE)
    let pa = peer(&w, "r2-a", STORAGE_NODE, "storage", STORAGE_ROLE);
    let mut a = dial_identity(&w, &pa);
    a.admitted = Arc::clone(&set_a);
    let mut c = DialConnector::new(
        a,
        PeerDirectory::new(vec![(node(PEER_NODE), addr_b)], ConfigGeneration::FIRST),
        Arc::new(LoopbackForTest),
        10_000,
    );
    let to_b = c.session(node(PEER_NODE), 10_000).expect("ALLOW: A to B");
    assert_eq!(to_b.peer_node(), node(PEER_NODE));
    assert_ok(&to_b.call(&stage_status(), 5_000), "ALLOW: A to B");
    drop((to_a, c, acc_a, acc_b));
    let _ = std::fs::remove_dir_all(&w.dir);
}

/// S5.6 3a-R2 PRESERVE: on a process with storage peers, an lb's HELLO over `storage.rpc` is Ready and served exactly
/// as before whether the admitted set is empty, grows (the lb's own node included) or loses every node.
#[test]
fn s432_lb_hello_unaffected_by_peer_admitted_set() {
    let w = World::new_tls("s432-r2-lb");
    let rt = rt();
    let set = Arc::new(PeerAdmittedSet::default());
    let (acc, addr, _ctx, _probe) = probed_acceptor(&w, &set, None, at_now, &rt);
    let lb = w.lb_tls("r2-lb", &w.svc_ca, (LB_NODE, "lb"), LB_ROLE, &w.member);
    let served = super::TcpSaw::Ready {
        statuses: vec![RpcStatus::MethodUnsupported.to_wire()],
    };
    assert_eq!(
        super::tcp_session(&w, &lb, addr, None),
        served,
        "PRESERVE: empty set"
    );
    set.update(
        [node(PEER_NODE), node(super::LB_NODE)]
            .into_iter()
            .collect::<BTreeSet<_>>(),
    );
    assert_eq!(
        super::tcp_session(&w, &lb, addr, None),
        served,
        "PRESERVE: the set grew"
    );
    set.update(BTreeSet::new());
    assert_eq!(
        super::tcp_session(&w, &lb, addr, None),
        served,
        "PRESERVE: every node left"
    );
    drop(acc);
    let _ = std::fs::remove_dir_all(&w.dir);
}

// ---- S4.32 S5 prerequisites from #3672's and the base PR's reviews: MED-2 (idle sessions) and the in-flight check ----

/// MED-4 follow-up DENY (SEAM-13 INV-ID-11, over the real mTLS acceptor and the real dialler): the peer is revoked by
/// the dialler's own feed (a), or leaves the dialler's admitted set (b), AFTER the request was sent and before its
/// response is read. The acceptor, which sees neither, serves the request and answers OK; the dialler's call is still
/// `NotAdmitted` (`ID_ADMISSION_REVOKED`, `ID_ADMISSION_MISSING`), never `Ok`, and the session ends.
#[test]
fn s432_c4_in_flight_response_after_revocation_is_not_admitted() {
    let w = World::new_tls("s432-inflight");
    let rt = rt();
    let set = Arc::new(PeerAdmittedSet::new([node(PEER_NODE)]));
    let (acc, addr, ctx, probe) = probed_acceptor(&w, &set, None, at_now, &rt);
    let p = peer(&w, "inflight", PEER_NODE, "storage", STORAGE_ROLE);

    // (a) the dialler's own feed revokes the acceptor's node while the request is in flight
    let dial_feed = test_feed();
    let mut me = dial_identity(&w, &p);
    me.trust = trust(&w, &p, Some(Arc::clone(&dial_feed)));
    let mut conn = dial_at(&me, node(STORAGE_NODE), addr).expect("a Ready C4 session");
    assert_ok(&conn.call(&stage_status(), 5_000), "(a) ALLOW before");
    let served = probe.served.load(SeqCst);
    let (conn, r) = in_flight(conn, &probe, || revoke(&dial_feed, STORAGE_NODE));
    assert_eq!(
        r.unwrap_err(),
        CallError::NotAdmitted(REVOKED),
        "(a) DENY: the target's answer after the revocation is never a success"
    );
    assert_eq!(
        probe.served.load(SeqCst),
        served + 1,
        "(a) the request was sent and served: the refusal is the dialler's check after the response"
    );
    assert!(
        peer_sessions_within(&ctx, 0, Duration::from_secs(2)),
        "(a) the session ended"
    );
    drop(conn);

    // (b) the acceptor's node leaves the dialler's admitted set while the request is in flight
    let me = dial_identity(&w, &p);
    let admitted = Arc::clone(&me.admitted);
    let conn = dial_at(&me, node(STORAGE_NODE), addr).expect("a Ready C4 session");
    let (conn, r) = in_flight(conn, &probe, || {
        admitted.update([node(STRANGER_NODE)].into_iter().collect());
    });
    assert_eq!(
        r.unwrap_err(),
        CallError::NotAdmitted(MISSING),
        "(b) DENY: never a success once the peer left"
    );
    assert!(
        peer_sessions_within(&ctx, 0, Duration::from_secs(2)),
        "(b) the session ended"
    );
    drop((conn, acc));
    let _ = std::fs::remove_dir_all(&w.dir);
}

/// MED-2's target: answers each `StageProtected` with a receipt the coordinator's own check accepts (this node, the
/// stage, its generations, each record's id and the digest sent) and counts them; every other request, and the
/// session's end, go to S2's target. The subject is the coordinator's session and breaker, not the target's write
/// (S2's tests own that), so no pool is needed.
struct Receipts {
    inner: BlockingTarget<NoPools>,
    staged: AtomicUsize,
}

impl PeerServe for Receipts {
    fn serve(
        &self,
        session: &mut PeerSession,
        stream: u64,
        env: &proto::Envelope,
    ) -> proto::ResponseEnvelope {
        let Some(Req::StageProtected(b)) = env.body.as_ref() else {
            return self.inner.serve(session, stream, env);
        };
        self.staged.fetch_add(1, SeqCst);
        proto::ResponseEnvelope {
            status: RpcStatus::Ok.to_wire(),
            error: None,
            required: None,
            body: Some(Resp::StageReceipt(pp::StageReceipt {
                stage_id: b.stage_id.clone(),
                target: Some(proto::InstanceRef {
                    instance_id: vec![0x42; 16],
                    generation: 1,
                }),
                placement_generation: b.placement_generation,
                topology_generation: b.topology_generation,
                receipts: b
                    .records
                    .iter()
                    .map(|r| pp::DurabilityReceipt {
                        record_id: r.record_id.clone(),
                        node: STORAGE_NODE.to_vec(),
                        locator: vec![0; nv_stx_rpc::peer::LOCATOR_LEN],
                        writer_epoch: 1,
                        payload_sha256: r.payload_sha256.clone(),
                        ..Default::default()
                    })
                    .collect(),
                target_node: STORAGE_NODE.to_vec(),
            })),
        }
    }

    fn event(
        &self,
        session: &mut PeerSession,
        stream: u64,
        ev: &nv_stx_rpc::proto::exec::StreamEvent,
    ) -> crate::exec::peer_stage::PeerStep {
        self.inner.event(session, stream, ev)
    }

    fn end(&self, session: &mut PeerSession) {
        self.inner.end(session);
    }

    fn cancel(&self, session: &mut PeerSession, stream: u64) {
        self.inner.cancel(session, stream);
    }

    fn half_close(
        &self,
        session: &mut PeerSession,
        stream: u64,
    ) -> Option<proto::ResponseEnvelope> {
        self.inner.half_close(session, stream)
    }

    fn expire_stalled(&self, session: &mut PeerSession) -> Option<(u64, proto::ResponseEnvelope)> {
        self.inner.expire_stalled(session)
    }
}

/// MED-2 DENY-style (S4.32 S5 prerequisite; SEAM-08 §3.6 rule 10), over the real mTLS acceptor running a short
/// liveness (PING every 100 ms, closed after 2 missed; the product's is 5 s and 3, so about 20 s) and the real
/// [`DialConnector`] holding its idle bound from that same configuration (`c4_idle_redial_ms`, 200 ms here, 15 s in
/// product): no 20 s sleep.
///
/// A PUT stages on a fresh C4 session (held). The coordinator then sits idle and reads nothing, so it never answers
/// the acceptor's PINGs, and the acceptor closes the session on its own (its C4 charge is released: the independent
/// oracle). A control session dialled beside it and idle as long shows what a reuse would meet: its next call fails as
/// a Transport fault. The next PUT through the connector redials the idle session first, without charging the
/// breaker: the stage is held, the peer's breaker counted no failure and stays closed, and the acceptor holds exactly
/// the one new session.
#[test]
fn s432_c4_idle_session_redials_without_breaker_failure() {
    let w = World::new_tls("s432-med2-idle");
    let rt = rt();
    let short = SessionConfig {
        ping_interval_ms: 100,
        ping_miss_limit: 2,
        ..SessionConfig::default()
    };
    let set = Arc::new(PeerAdmittedSet::new([node(PEER_NODE)]));
    let target = Arc::new(Receipts {
        inner: s2_target(STORAGE_NODE, &rt),
        staged: AtomicUsize::new(0),
    });
    let peers = StoragePeers::new(
        vec![node(PEER_NODE)],
        Arc::clone(&set),
        Arc::clone(&target) as Arc<dyn PeerServe>,
    );
    let (acc, addr, ctx) = acceptor_with(
        &w,
        &w.storage_tls(&w.content()),
        at_now,
        None,
        Some(peers),
        short,
    );
    let p = peer(&w, "med2-idle", PEER_NODE, "storage", STORAGE_ROLE);
    let mut conn = DialConnector::new(
        dial_identity(&w, &p),
        PeerDirectory::new(vec![(node(STORAGE_NODE), addr)], ConfigGeneration::FIRST),
        Arc::new(LoopbackForTest),
        10_000,
    )
    .with_acceptor_config(&short);
    let peer_node = node(STORAGE_NODE);
    let mut health = PeerHealth::new(Tuning::default());
    health.add_peer(peer_node);
    let started = Instant::now();
    let mut now = move || u64::try_from(started.elapsed().as_millis()).unwrap();
    let mut mint = |m: &MintFor<'_>| {
        Some(Minted {
            stage_id: [u8::try_from(m.slot).unwrap() + 0x60; 16],
            allocation: ALLOC,
            capability: vec![0x01],
        })
    };
    let recs = [staged()];
    let sc = scope();
    let mut put = |conn: &mut DialConnector, health: &mut PeerHealth| {
        let mut plan = CopyPlan::new(
            node(PEER_NODE),
            &[CopyTarget::Local([0xEE; 16]), CopyTarget::Peer(peer_node)],
        )
        .unwrap();
        stage_peer_slots(
            &mut plan,
            &[peer_node],
            health,
            &mut now,
            conn,
            &mut mint,
            &SlotRequest {
                scope: &sc,
                placement_generation: 1,
                topology_generation: 1,
                records: &recs,
                put_deadline_ms: 10_000,
            },
        )
    };

    let first = put(&mut conn, &mut health);
    assert!(
        matches!(&first[..], [SlotOutcome::Held { slot: 1, .. }]),
        "harness: the first PUT's stage is held: {first:?}"
    );
    let mut control = dial_at(&dial_identity(&w, &p), peer_node, addr).expect("Ready");
    assert_ok(
        &control.call(&stage_status(), 5_000),
        "control before idling",
    );
    assert_eq!(ctx.budget.held(), (0, 2), "both sessions held");
    assert_eq!(health.failures(&peer_node), 0);

    // idle: the acceptor's unanswered PINGs close both sessions on its side
    assert!(
        peer_sessions_within(&ctx, 0, Duration::from_secs(5)),
        "the acceptor closed both idle sessions (its liveness)"
    );
    assert_eq!(
        control.call(&stage_status(), 2_000).unwrap_err(),
        CallError::Transport,
        "the premise: a session reused after the acceptor's liveness close fails as a Transport fault"
    );

    let second = put(&mut conn, &mut health);
    assert!(
        matches!(&second[..], [SlotOutcome::Held { slot: 1, node: n, .. }] if *n == peer_node),
        "DENY-style: the stage after the idle period is held, on a redialled session: {second:?}"
    );
    assert_eq!(
        target.staged.load(SeqCst),
        2,
        "both stages reached the target"
    );
    assert_eq!(
        health.failures(&peer_node),
        0,
        "the idle session cost the breaker nothing"
    );
    assert_eq!(health.breaker(&peer_node), Some(Breaker::Closed));
    assert_eq!(
        ctx.budget.held(),
        (0, 1),
        "the acceptor holds exactly the redialled session"
    );
    drop((conn, control, acc));
    let _ = std::fs::remove_dir_all(&w.dir);
}

// S4.32 S2f round 2 (5): the PEER EVENT routing end to end through this acceptor
mod event_routing_tests;

// S4.32 S5 part 2: the copier's holder facts and its stages over this acceptor and the real dial
#[cfg(test)]
pub(crate) mod copier_dial_tests;
