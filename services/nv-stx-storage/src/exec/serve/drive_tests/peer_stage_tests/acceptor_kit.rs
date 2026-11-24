//! S4.32 S2f round 2 (item 5): this module's real-pool C4 target for the end-to-end PEER tests through the real
//! acceptor (`acceptor::product_tests::storage_peer_tests`): a [`PeerTarget`] over a real CP-014 pool (records written
//! by the local write path, their RecordOwner rows under the bed's object generation) behind the acceptor's
//! [`BlockingTarget`], and the envelopes of a windowed stage and of a fetch whose tokens the coordinator kernel's
//! issuers mint under the dialled session's C4 key.

use crate::acceptor::storage_peer::{BlockingTarget, PeerServe};

use super::fetch_tests::{FetchGrant, fetch_body, fetch_env, fetch_token_under, store};
use super::window_tests::{check_receipt, payload_of, windowed_body_under};
use super::*;

/// The most bytes one `WindowPosted` carries (a coordinator cuts a windowed record into these).
pub(crate) const WINDOW_POST: usize = nv_stx_rpc::peer::MAX_WINDOW_POST as usize;

/// A target over one real pool, and the locators of the records written into it.
pub(crate) struct PooledTarget {
    pub(crate) target: Arc<dyn PeerServe>,
    pub(crate) locators: Vec<Vec<u8>>,
    _root: Root,
}

/// A target over a fresh real pool `pool` holding `recs` (`(n, payload)`, record `n`), its async calls on `rt`.
pub(crate) fn pooled_target(
    tag: &str,
    pool: [u8; 16],
    rt: &tokio::runtime::Runtime,
    recs: &[(u8, &[u8])],
) -> PooledTarget {
    let b = bed(tag, pool);
    let locators = rt.block_on(store(&b, recs));
    let Bed { root, target, .. } = b;
    PooledTarget {
        target: Arc::new(BlockingTarget {
            target,
            rt: rt.handle().clone(),
        }),
        locators,
        _root: root,
    }
}

/// A `Read` fetch of records `(n, locator)` with a `PeerFetch` token minted under `key`.
pub(crate) fn fetch_envelope(key: &SessionCapKey, recs: &[(u8, &[u8])]) -> proto::Envelope {
    let ids: Vec<u8> = recs.iter().map(|(n, _)| *n).collect();
    let p = nv_stx_auth::capability::FetchPurpose::Read;
    fetch_env(fetch_body(
        fetch_token_under(&FetchGrant::ok(p, &ids), key),
        u32::from(p.code()),
        1,
        recs,
    ))
}

/// A windowed `StageProtected` `stage` of records `(n, payload)` (lengths and digests declared, no bytes) with a
/// `ReplicaWrite` token minted under `key`.
pub(crate) fn windowed_stage_envelope(
    key: &SessionCapKey,
    stage: u8,
    recs: &[(u8, &[u8])],
) -> proto::Envelope {
    stage_env(windowed_body_under(stage, recs, key))
}

/// The target's receipt for `stage` holds every record's synced digest, for this node and generation.
pub(crate) fn check_stage_receipt(r: &proto::ResponseEnvelope, stage: u8, recs: &[(u8, &[u8])]) {
    check_receipt(r, stage, recs);
}

/// A deterministic payload of `len` bytes.
pub(crate) fn payload(len: usize, seed: u8) -> Vec<u8> {
    payload_of(len, seed)
}

/// Record `n`'s 16-byte ID, as [`pooled_target`] wrote it.
pub(crate) fn record_id(n: u8) -> [u8; 16] {
    super::record_id(n)
}

/// (S4.32 S5) The coordinator's own view of [`windowed_stage_envelope`]'s stage, for `stage_once`: the envelope's scope
/// as a `PeerScope` and the records inline (their payloads, `payload_len` absent), the token minted under `key`.
pub(crate) fn stage_parts(
    key: &SessionCapKey,
    stage: u8,
    recs: &[(u8, &[u8])],
) -> (crate::exec::peer_client::PeerScope, pp::StageProtected) {
    let env = windowed_stage_envelope(key, stage, recs);
    let (Some(ids), Some(s), Some(Req::StageProtected(mut body))) = (env.ids, env.scope, env.body)
    else {
        panic!("a StageProtected envelope")
    };
    for (r, (_, p)) in body.records.iter_mut().zip(recs) {
        r.payload = p.to_vec();
        r.payload_len = 0;
    }
    let b16 = |v: &[u8]| <[u8; 16]>::try_from(v).unwrap();
    let scope = crate::exec::peer_client::PeerScope {
        tenant: b16(&s.tenant),
        namespace: b16(&s.namespace),
        profile_id: b16(&s.profile_id),
        profile_version: s.profile_version,
        policy_generation: s.policy_generation,
        namespace_epoch: s.namespace_epoch,
        storage_format_version: s.storage_format_version,
        request_id: b16(&ids.request_id),
        commit_id: b16(&ids.commit_id),
        trace: env.trace,
        config_generation: env.config_generation,
    };
    (scope, body)
}

/// The node [`pooled_target`]'s target answers as (its bed's, which its receipts name): not the acceptor's TLS identity
/// node, so a test that checks receipts against the dialled node maps it here.
pub(crate) fn target_node() -> NodeId {
    node(NODE)
}

/// (S4.32 S5 copier) A C4 target over one real CP-014 pool of node `me`, answering as the identity `facts` names (its
/// instance, admission and device context digest: the facts a dialled session reads from this node's HELLO_ACK and
/// decision), so a token minted from those facts verifies here and the receipts name `me`.
pub(crate) struct Holder {
    pub(crate) serve: Arc<dyn PeerServe>,
    inner: Arc<BlockingTarget<PoolsStageHost>>,
    pub(crate) set: Arc<DriveSet<nv_stx_cp_014_xfs_store::store::XfsStore>>,
    pub(crate) node: NodeId,
    pub(crate) pool: DriveId,
    pub(crate) alloc: [u8; 16],
    /// (S4.32 S6r M1) This node's reclaimer's leases and pin set (the target pins each stage's records in it, as a
    /// product start does): a test drives this node's sweep with it.
    pub(crate) live: Arc<nv_stx_object_io::pipeline::reclaim::LiveLeases>,
    _root: Root,
}

/// [`Holder`] of node `me` on a fresh pool `pool` holding allocation `alloc` of the test namespace, at placement
/// generation 1, its async calls on `rt`.
pub(crate) fn holder(
    tag: &str,
    me: [u8; 16],
    pool: DriveId,
    alloc: [u8; 16],
    rt: &tokio::runtime::Runtime,
    facts: &ReplicaTarget,
) -> Holder {
    let ids = Arc::new(super::super::SegIds(AtomicU64::new(0)));
    let (root, store) =
        super::super::real_pool_on(&format!("s5h-{tag}"), pool, alloc, &ids, 1 << 26, me);
    let set = Arc::new(DriveSet::new(vec![store], DriveConfig::GENERIC).unwrap());
    let host = PoolsStageHost {
        pools: vec![PoolData {
            id: pool,
            allocations: vec![allocation(alloc)],
            placement: None,
        }],
        drives: Arc::clone(&set) as Arc<dyn DynDriveIo>,
        placement: pg(1),
        reader: Some(Arc::clone(&set) as Arc<dyn StoredReader>),
        owners: None,
    };
    let live = Arc::new(nv_stx_object_io::pipeline::reclaim::LiveLeases::default());
    let inner = Arc::new(BlockingTarget {
        target: PeerTarget::new(
            node(me),
            facts.instance,
            facts.device_context_digest,
            facts.admission,
            host,
        )
        .with_pins(live.stage_pins()),
        rt: rt.handle().clone(),
    });
    Holder {
        serve: Arc::clone(&inner) as Arc<dyn PeerServe>,
        inner,
        set,
        node: node(me),
        pool,
        alloc,
        live,
        _root: root,
    }
}

impl Holder {
    /// Every stage this target remembers: (commit, stage, state).
    pub(crate) fn stages(&self) -> Vec<([u8; 16], [u8; 16], u32)> {
        self.inner.target.stages()
    }

    /// The node's windowed peer-stage bytes held now.
    pub(crate) fn staged_bytes(&self) -> u64 {
        self.inner.target.staged_bytes()
    }

    /// `StageStatus` of `commit` as the coordinator node `coordinator` sees it (each stage it opened, and its state),
    /// served by this target to a session of that node.
    pub(crate) fn status(&self, coordinator: NodeId, commit: [u8; 16]) -> Vec<([u8; 16], u32)> {
        let mut s = PeerSession::new(ServiceRole::Storage, coordinator, key(), negotiated());
        let mut env = envelope(
            method::STAGE_STATUS,
            Req::StageStatus(pp::StageStatus {}),
            own_namespace(),
        );
        if let Some(ids) = env.ids.as_mut() {
            ids.commit_id = commit.to_vec();
        }
        let r = self.serve.serve(&mut s, 1, &env);
        match r.body {
            Some(Resp::StageStatusAnswer(ref a)) => a
                .stages
                .iter()
                .map(|x| {
                    (
                        <[u8; 16]>::try_from(x.stage_id.as_slice()).unwrap(),
                        x.state,
                    )
                })
                .collect(),
            _ => panic!("StageStatus: {r:?}"),
        }
    }

    /// (S4.32 S6r M1) Ends the time of every pin this target holds (its stages' pins as if their TTL had passed).
    pub(crate) fn expire_pins(&self) {
        self.inner.target.expire_pins();
    }

    /// The stored bytes of the record at `locator` (`record`, `domain`) read back from this node's own pool.
    pub(crate) fn read(
        &self,
        rt: &tokio::runtime::Runtime,
        record: RecordId,
        domain: SecurityDomainId,
        locator: nv_stx_format::locator::RecordLocatorV1,
        len: usize,
    ) -> Vec<u8> {
        let scope = StoreScope {
            capability: tid(0x99),
            tenant: ctx().scope().tenant,
            namespace: ctx().scope().namespace,
            allocation: AllocationId::from_bytes(self.alloc).unwrap(),
            allocation_generation: 1,
            ops: StoreOps::READ,
            writer_epoch: None,
        };
        let mut buf = vec![0u8; len + 4096];
        let got = rt
            .block_on(self.set.read_record(
                &scope,
                ReadRequest {
                    record_id: record,
                    security_domain: domain,
                    locator,
                    range: None,
                },
                &mut buf,
            ))
            .unwrap();
        got.payload[..len].to_vec()
    }
}

/// (S4.32 S5 copier) What an in-process connector does to one node: `down` makes it unreachable (no session opens);
/// `fail_stage` > 0 fails that many next `StageProtected` calls as a lost session (Transport), sending nothing.
#[derive(Default)]
pub(crate) struct NodeFault {
    pub(crate) down: std::sync::atomic::AtomicBool,
    pub(crate) fail_stage: std::sync::atomic::AtomicUsize,
    /// The session carries no verified holder facts (`PeerCall::replica_target` is `None`).
    pub(crate) no_facts: std::sync::atomic::AtomicBool,
    /// `StageProtected` calls that reached the target.
    pub(crate) staged: std::sync::atomic::AtomicUsize,
    /// (S4.32 S5 part 3, MED-2) When set, each `StageProtected` to this node first waits (at most its bound) at the
    /// rendezvous until every party has arrived: two slots' stages meet there only if both are in flight at once.
    pub(crate) rendezvous: std::sync::Mutex<Option<Arc<Rendezvous>>>,
    /// (S4.32 S5e part 3 stage 2) `StageStatus` calls sent to this node (counted before any fault).
    pub(crate) status_calls: std::sync::atomic::AtomicUsize,
    /// (S4.32 S5e part 3 stage 2) The largest deadline a `StageStatus` call to this node was given, in ms.
    pub(crate) status_deadline_ms: std::sync::atomic::AtomicU64,
    /// (S4.32 S5e part 3 stage 2) When set, every `StageStatus` to this node goes unanswered (`CallError::Deadline`),
    /// as a probe that timed out; nothing reaches the target.
    pub(crate) fail_status: std::sync::atomic::AtomicBool,
}

/// (S4.32 S5 part 3, MED-2) `parties` stages meet here: each arrival waits until all have arrived or `bound` passed.
pub(crate) struct Rendezvous {
    parties: usize,
    bound: std::time::Duration,
    arrived: std::sync::Mutex<usize>,
    cv: std::sync::Condvar,
    /// Every arrival that saw all parties in flight with it.
    pub(crate) met: std::sync::atomic::AtomicUsize,
}

impl Rendezvous {
    pub(crate) fn new(parties: usize, bound: std::time::Duration) -> Arc<Self> {
        Arc::new(Self {
            parties,
            bound,
            arrived: std::sync::Mutex::new(0),
            cv: std::sync::Condvar::new(),
            met: std::sync::atomic::AtomicUsize::new(0),
        })
    }

    fn arrive(&self) {
        let mut n = self.arrived.lock().unwrap();
        *n += 1;
        self.cv.notify_all();
        let (n, _) = self
            .cv
            .wait_timeout_while(n, self.bound, |n| *n < self.parties)
            .unwrap();
        if *n >= self.parties {
            self.met.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
    }
}

/// One in-process session to a [`Holder`]: its `call` is the target's own `serve` (the real C4 target machine, no
/// TLS), its holder facts the target's.
pub(crate) struct InProcCall {
    serve: Arc<dyn PeerServe>,
    session: PeerSession,
    /// The key the target's session holds (both ends of a real session hold the TLS exporter's).
    key: SessionCapKey,
    node: NodeId,
    facts: ReplicaTarget,
    fault: Arc<NodeFault>,
}

impl crate::exec::peer_client::PeerCall for InProcCall {
    fn peer_node(&self) -> NodeId {
        self.node
    }
    fn cap_key(&self) -> &SessionCapKey {
        &self.key
    }
    fn negotiated(&self) -> FeatureSet {
        negotiated()
    }
    fn replica_target(&self) -> Option<ReplicaTarget> {
        (!self
            .fault
            .no_facts
            .load(std::sync::atomic::Ordering::SeqCst))
        .then_some(self.facts)
    }
    fn call(
        &mut self,
        env: &proto::Envelope,
        deadline_ms: u64,
    ) -> Result<proto::ResponseEnvelope, crate::exec::peer_client::CallError> {
        use std::sync::atomic::Ordering::SeqCst;
        if env.method == method::STAGE_STATUS {
            self.fault.status_calls.fetch_add(1, SeqCst);
            self.fault.status_deadline_ms.fetch_max(deadline_ms, SeqCst);
            if self.fault.fail_status.load(SeqCst) {
                return Err(crate::exec::peer_client::CallError::Deadline);
            }
        }
        if env.method == method::STAGE_PROTECTED {
            let n = self.fault.fail_stage.load(SeqCst);
            if n > 0 {
                self.fault.fail_stage.store(n - 1, SeqCst);
                return Err(crate::exec::peer_client::CallError::Transport);
            }
            self.fault.staged.fetch_add(1, SeqCst);
            let meet = self.fault.rendezvous.lock().unwrap().clone();
            if let Some(r) = meet {
                r.arrive();
            }
        }
        Ok(self.serve.serve(&mut self.session, 1, env))
    }
}

/// One holder an [`InProcConnector`] reaches: its target, node, holder facts and fault.
type InProcNode = (Arc<dyn PeerServe>, NodeId, ReplicaTarget, Arc<NodeFault>);

/// The coordinator `coordinator`'s in-process sessions to its holders, each with its [`NodeFault`].
pub(crate) struct InProcConnector {
    coordinator: NodeId,
    nodes: Vec<InProcNode>,
    open: Vec<InProcCall>,
}

impl InProcConnector {
    pub(crate) fn new(coordinator: NodeId) -> Self {
        Self {
            coordinator,
            nodes: Vec::new(),
            open: Vec::new(),
        }
    }

    /// (S4.32 S5 part 3, MED-2) A copier's connector factory over this connector's holders: each peer's lane gets its own
    /// connector to the same targets (its own sessions), as a live copier gets one dialler per peer.
    pub(crate) fn factory(self) -> crate::exec::copier::ConnectorFactory {
        let (coordinator, nodes) = (self.coordinator, self.nodes);
        Box::new(move |_peer| {
            Box::new(InProcConnector {
                coordinator,
                nodes: nodes.clone(),
                open: Vec::new(),
            }) as Box<dyn crate::exec::peer_client::PeerConnector + Send>
        })
    }

    /// Adds `h` (its holder facts `facts`) with a fresh fault, returned.
    pub(crate) fn with(&mut self, h: &Holder, facts: ReplicaTarget) -> Arc<NodeFault> {
        let f = Arc::new(NodeFault::default());
        self.nodes
            .push((Arc::clone(&h.serve), h.node, facts, Arc::clone(&f)));
        f
    }
}

impl crate::exec::peer_client::PeerConnector for InProcConnector {
    fn session(
        &mut self,
        n: NodeId,
        _within_ms: u64,
    ) -> Result<&mut dyn crate::exec::peer_client::PeerCall, crate::exec::peer_client::CallError>
    {
        use crate::exec::peer_client::CallError;
        if n == self.coordinator {
            return Err(CallError::OwnNode);
        }
        let Some((serve, node, facts, fault)) = self.nodes.iter().find(|x| x.1 == n).cloned()
        else {
            return Err(CallError::Unreachable);
        };
        if fault.down.load(std::sync::atomic::Ordering::SeqCst) {
            self.open.retain(|c| c.node != n);
            return Err(CallError::Unreachable);
        }
        if let Some(i) = self.open.iter().position(|c| c.node == n) {
            return Ok(&mut self.open[i]);
        }
        self.open.push(InProcCall {
            serve,
            session: PeerSession::new(ServiceRole::Storage, self.coordinator, key(), negotiated()),
            key: key(),
            node,
            facts,
            fault,
        });
        Ok(self.open.last_mut().unwrap())
    }

    fn drop_session(&mut self, n: &NodeId) {
        self.open.retain(|c| c.node != *n);
    }
}

/// The holder facts of node `me` in these tests (its instance, admission and device digest).
pub(crate) fn facts_of(me: [u8; 16]) -> ReplicaTarget {
    let service = ServiceInstanceRef {
        node: node(me),
        role: ServiceRole::Storage,
    };
    ReplicaTarget {
        instance: instance(),
        service,
        admission: AdmissionRef {
            service,
            ..admission()
        },
        device_context_digest: DEVICE,
    }
}
