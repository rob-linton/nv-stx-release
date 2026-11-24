//! S4.32 slice S4f: the GET of an erasure-coded stripe whose members sit on three storage servers, in process. S4e's
//! cross-server PUT (`put_across`: the coordinator's real PUT session, real CP-014 pools on every node, each peer's
//! S2 target) writes the stripe and the publication commits its rows; then each node's own GET engine (its own drive
//! set and READ scopes, the test coder, and `exec::peer_client::fetch::PeerMemberFetcher` as its member fetcher) reads
//! the object. The fetcher's sessions call each holder's real S2f `FetchSource` target (`PeerTarget::serve_on` and
//! `on_fetch_event`) under a `PeerFetch` token from the coordinator kernel's issuer (`issue_peer_fetch`), so every
//! fetch passes the holder's capability steps, its RecordOwner check and its own allocation's read. The EC gate stays
//! closed: the stripe is built with S4e-2's callable API, as `s4e.rs` builds it.

use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

use nv_stx_auth::capability::FetchPurpose;
use nv_stx_encoded_store::store::{Representation, WriteIo};
use nv_stx_format::desc::MediaClass;
use nv_stx_format::locator::encode_locator;
use nv_stx_format::record::TLV_SEGMENT_BINDING;
use nv_stx_format::segment::LaneClass;
use nv_stx_format::stripe::{decode_stripe_descriptor, encode_stripe_descriptor};
use nv_stx_kernel::authority::peer_fetch::{FetchHolder, PeerFetchIssue, issue_peer_fetch};
use nv_stx_kernel::resources::buffers::{HostPool, PoolConfig};
use nv_stx_metadata::records::publication::ObjectVersion;
use nv_stx_metadata::records::record_directory::{Placement, StripeDescriptorBody};
use nv_stx_object_io::pipeline::drive_io::OwnedRecord;
use nv_stx_object_io::pipeline::ec_fetch::{MemberFetch, MemberFetcher};
use nv_stx_object_io::pipeline::engine::{GetRequest, VersionSelector};
use nv_stx_object_io::pipeline::get::{GetEngine, GetError, Integrity, ReadScopes};
use nv_stx_object_io::pipeline::read::ReadConfig;
use nv_stx_rpc::proto::exec as px;
use nv_stx_types::context::{BucketEncryptionSummary, EncryptionSummary};
use nv_stx_types::generation::ExecutionGeneration;
use nv_stx_types::id::{InternalGenerationId, ScopedCapabilityId};
use nv_stx_types::scope::NamespaceScope;

use super::super::super::{Snaps, store_scope_only};
use super::*;
use crate::exec::audit_sealer::run_tests::ctx_for;
use crate::exec::peer_client::fetch::{
    FETCH_EXCHANGE_MS, FetchCall, FetchConnector, FetchMint, FetchMinter, FetchReply, FetchScopeOf,
    PeerMemberFetcher,
};
use crate::exec::peer_stage::fetch::FetchStep;

// S4.32 S6e (a): the EC rebuild step over this module's published stripe: its inputs fetched by `FetchSource{Repair}`,
// the lost member staged on a real C4 target through the pin form
#[cfg(test)]
mod s6e;

/// One FetchSource a holder was asked: the holder, the records named, whether it accepted, and the windows it posted.
#[derive(Clone, Debug)]
struct Asked {
    holder: [u8; 16],
    records: Vec<[u8; 16]>,
    accepted: bool,
    posted: usize,
}

/// Every fetch of a run, in order, across all its fetchers.
type Ledger = Arc<Mutex<Vec<Asked>>>;

/// (S4.32 S5e) Holders whose sessions misbehave: a `hung` holder answers nothing until the exchange's deadline passes
/// (then the session reports a deadline), a `slow` one serves its fetch only after [`SLOW_MS`].
#[derive(Default)]
struct Faults {
    hung: Mutex<Vec<[u8; 16]>>,
    slow: Mutex<Vec<[u8; 16]>>,
    /// (S4.32 S5e part 2) Records their holder refuses to serve, answering at once (`SourceMoved`, `IO_NOT_FOUND`, as a
    /// holder answers a record not there): the session is fine, only that record is refused.
    refuse: Mutex<Vec<[u8; 16]>>,
}

/// How long a `slow` holder takes to accept a fetch.
const SLOW_MS: u64 = 2_000;

/// The fetching node's session to one holder: the holder's real S2f target, run on the holders' runtime on a scoped
/// thread (the GET runs on a runtime of its own), and the C4 session state the target keeps for this peer.
struct HolderCall {
    c: Arc<Cluster>,
    holder: usize,
    rt: Arc<tokio::runtime::Runtime>,
    session: PeerSession,
    key: SessionCapKey,
    stream: u64,
    ledger: Ledger,
    faults: Arc<Faults>,
}

impl HolderCall {
    fn target(&self) -> &Node {
        self.c.nodes()[self.holder]
    }
}

impl FetchCall for HolderCall {
    fn peer_node(&self) -> NodeId {
        node(self.target().node)
    }
    fn cap_key(&self) -> &SessionCapKey {
        &self.key
    }
    fn open_fetch(
        &mut self,
        env: &proto::Envelope,
        deadline_ms: u64,
    ) -> Result<proto::ResponseEnvelope, CallError> {
        self.stream += 2;
        let sid = self.stream;
        let records = match env.body.as_ref() {
            Some(Req::FetchSource(b)) => b
                .records
                .iter()
                .map(|r| r.record_id.as_slice().try_into().unwrap())
                .collect(),
            _ => Vec::new(),
        };
        let holder = self.target().node;
        if self.faults.hung.lock().unwrap().contains(&holder) {
            // a hung holder: nothing arrives within the exchange's budget
            std::thread::sleep(std::time::Duration::from_millis(deadline_ms));
            self.ledger.lock().unwrap().push(Asked {
                holder,
                records,
                accepted: false,
                posted: 0,
            });
            return Err(CallError::Deadline);
        }
        if self.faults.slow.lock().unwrap().contains(&holder) {
            std::thread::sleep(std::time::Duration::from_millis(SLOW_MS));
        }
        let refused = {
            let refuse = self.faults.refuse.lock().unwrap();
            records.iter().any(|r| refuse.contains(r))
        };
        if refused {
            self.ledger.lock().unwrap().push(Asked {
                holder,
                records,
                accepted: false,
                posted: 0,
            });
            return Ok(proto::ResponseEnvelope {
                status: RpcStatus::SourceMoved.to_wire(),
                error: Some(proto::errors::ErrorStatus {
                    code: nv_stx_errors::io::IO_NOT_FOUND.get(),
                    ..Default::default()
                }),
                ..Default::default()
            });
        }
        let (rt, c, i, session) = (&self.rt, &self.c, self.holder, &mut self.session);
        let r = std::thread::scope(|s| {
            s.spawn(move || rt.block_on(c.nodes()[i].target.serve_on(session, sid, env)))
                .join()
                .unwrap()
        });
        self.ledger.lock().unwrap().push(Asked {
            holder,
            records,
            accepted: r.status == RpcStatus::Ok.to_wire(),
            posted: 0,
        });
        Ok(r)
    }
    fn exchange(
        &mut self,
        ev: &px::StreamEvent,
        _end: bool,
        _deadline_ms: u64,
    ) -> Result<FetchReply, CallError> {
        let sid = self.stream;
        let step = self.c.nodes()[self.holder]
            .target
            .on_fetch_event(&mut self.session, sid, ev);
        Ok(match step {
            FetchStep::Events { events, end } => {
                let posts = events
                    .iter()
                    .filter(|e| matches!(e.event, Some(px::stream_event::Event::WindowPosted(_))))
                    .count();
                if let Some(a) = self.ledger.lock().unwrap().last_mut() {
                    a.posted += posts;
                }
                FetchReply::Events { events, end }
            }
            FetchStep::Done(r) => FetchReply::Refused(r),
        })
    }
}

/// One node's fetch sessions to every other node; a node in `dead` answers no session (a lost server).
struct HolderConn {
    me: [u8; 16],
    calls: HashMap<[u8; 16], Box<dyn FetchCall + Send>>,
    dead: Arc<Mutex<Vec<[u8; 16]>>>,
}

impl FetchConnector for HolderConn {
    fn take_session(&mut self, n: NodeId) -> Result<Box<dyn FetchCall + Send>, CallError> {
        if *n.as_bytes() == self.me {
            return Err(CallError::OwnNode);
        }
        if self.dead.lock().unwrap().contains(n.as_bytes()) {
            return Err(CallError::Unreachable);
        }
        // taken out for the fetch: a second fetch to the same holder at once finds no session (one GET's fetches from
        // one holder take turns, object-io's `Holders`)
        self.calls
            .remove(n.as_bytes())
            .ok_or(CallError::Unreachable)
    }
    fn give_back(&mut self, n: NodeId, call: Box<dyn FetchCall + Send>) {
        self.calls.insert(*n.as_bytes(), call);
    }
    fn drop_session(&mut self, _: &NodeId) {}
}

/// The coordinator kernel's `PeerFetch` issuer for each member fetch (purpose `Read`), each token its own capability ID.
fn minter() -> Box<FetchMinter> {
    let n = AtomicU64::new(0);
    Box::new(move |m: &FetchMint<'_>| {
        let i = n.fetch_add(1, Ordering::Relaxed) + 1;
        let mut id = [0x97u8; 16];
        id[8..].copy_from_slice(&i.to_be_bytes());
        let service = ServiceInstanceRef {
            node: m.node,
            role: ServiceRole::Storage,
        };
        issue_peer_fetch(
            &PeerFetchIssue {
                ctx: m.ctx,
                purpose: FetchPurpose::Read,
                read_generation: PlacementGeneration::new(m.read_generation)?,
                generation: m.generation,
                record_ids: &[m.record_id],
                holder: FetchHolder {
                    instance: instance(),
                    service,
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
            ScopedCapabilityId::from_bytes(id).ok()?,
            m.cap_key,
        )
        .ok()
        .map(|t| t.token().to_vec())
    })
}

/// The envelope scope of a GET's fetches: the test's authority view (the namespace is overwritten from the context by
/// the fetcher itself).
fn scope_of() -> FetchScopeOf {
    FetchScopeOf(Box::new(|_ctx| scope()))
}

/// A published cross-server stripe on a shared cluster, with the holders' runtime and the run's fault switches.
struct Stripe {
    c: Arc<Cluster>,
    md: Mem,
    body: Vec<u8>,
    receipts: Vec<DurabilityReceipt>,
    generation: InternalGenerationId,
    rt: Arc<tokio::runtime::Runtime>,
    dead: Arc<Mutex<Vec<[u8; 16]>>>,
    ledger: Ledger,
}

/// S4e's cross-server PUT of a 160,000-byte body on `peers + 1` servers × `pools`, published into a fresh [`Mem`], and
/// each member's RecordOwner row on its holder (the object generation the publication committed).
fn published(tag: &str, peers: u8, pools: u8) -> Stripe {
    published_with(tag, peers, pools, LEN, &EngineLimits::DEFAULT)
}

/// [`published`] of a `len`-byte body under `limits` (S4.32 S5e: several stripes); `receipts` holds every stripe's
/// members, stripe by stripe (data then parity).
fn published_with(tag: &str, peers: u8, pools: u8, len: usize, limits: &EngineLimits) -> Stripe {
    let c = cluster(tag, peers, pools);
    let body = body_of(len);
    let run = put_across_with(
        &c,
        ProtectionPolicyId::Ec4p2Server1,
        Fault::None,
        &body,
        limits,
    );
    let ready = run.ready.expect("the stripe is durable on 3 servers");
    let receipts = stripes_of(&ready).concat();
    let sha = *ready.sha256().expect("whole digest");
    let commit = CommitId::from_bytes([0x61; 16]).unwrap();
    let req = put_req(len as u64, b"s4e/across");
    let verdict = ready.verdict(commit, [0x5A; 16], len as u64, &sha).unwrap();
    let ctx = ctx();
    let md = Mem::default();
    let (published, log) = logged_debug(|| {
        rt().block_on(publish(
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
    });
    if let Err(e) = published {
        panic!("publish: {e:?}\n{log}");
    }
    let versions = md.rows_of::<ObjectVersion>();
    assert_eq!(versions.len(), 1);
    let generation =
        InternalGenerationId::from_bytes(versions[0].generation.as_slice().try_into().unwrap())
            .unwrap();
    // the E3 shape every test below relies on: members 0-1, 2-3 and 4-5 (parity) each on one server
    assert_eq!(receipts.len() % 6, 0);
    for pair in receipts.chunks(2) {
        assert_eq!(pair[0].node, pair[1].node, "{receipts:?}");
    }
    assert_eq!(
        receipts[0].node,
        node(COORD),
        "members 0 and 1 on the coordinator"
    );
    for r in &receipts {
        let holder = c
            .nodes()
            .into_iter()
            .find(|n| node(n.node) == r.node)
            .unwrap();
        holder.owners.insert(ctx.scope(), r.record_id, generation);
    }
    Stripe {
        c: Arc::new(c),
        md,
        body,
        receipts,
        generation,
        rt: Arc::new(rt()),
        dead: Arc::new(Mutex::new(Vec::new())),
        ledger: Arc::new(Mutex::new(Vec::new())),
    }
}

/// The rows of `md` in a fresh [`Mem`] (each GET engine reads its own copy).
fn copy_of(md: &Mem) -> Mem {
    let m = Mem::default();
    *m.rows.lock().unwrap() = md.rows.lock().unwrap().clone();
    m
}

impl Stripe {
    fn index_of(&self, n: [u8; 16]) -> usize {
        self.c.nodes().iter().position(|x| x.node == n).unwrap()
    }

    /// The node holding member `i`.
    fn holder_of(&self, i: usize) -> [u8; 16] {
        *self.receipts[i].node.as_bytes()
    }

    /// Node `at`'s member fetcher: a session to every other node's target.
    fn fetcher(&self, at: [u8; 16]) -> Arc<dyn MemberFetcher> {
        self.fetcher_with(at, Arc::new(Faults::default()), FETCH_EXCHANGE_MS)
    }

    /// [`Self::fetcher`] whose sessions misbehave as `faults` says, each exchange within `exchange_ms`.
    fn fetcher_with(
        &self,
        at: [u8; 16],
        faults: Arc<Faults>,
        exchange_ms: u64,
    ) -> Arc<dyn MemberFetcher> {
        let calls = self
            .c
            .nodes()
            .iter()
            .enumerate()
            .filter(|(_, n)| n.node != at)
            .map(|(i, n)| {
                (
                    n.node,
                    Box::new(HolderCall {
                        c: Arc::clone(&self.c),
                        holder: i,
                        rt: Arc::clone(&self.rt),
                        session: PeerSession::new(
                            ServiceRole::Storage,
                            node(at),
                            key(),
                            negotiated(),
                        ),
                        key: key(),
                        stream: 1,
                        ledger: Arc::clone(&self.ledger),
                        faults: Arc::clone(&faults),
                    }) as Box<dyn FetchCall + Send>,
                )
            })
            .collect();
        Arc::new(PeerMemberFetcher::with_exchange_ms(
            node(at),
            HolderConn {
                me: at,
                calls,
                dead: Arc::clone(&self.dead),
            },
            1,
            scope_of(),
            minter(),
            exchange_ms,
        ))
    }

    /// The whole object read by node `at`'s GET engine under `ctx`, with `fetcher` injected (`None`: S4.12's GET):
    /// the bytes handed out, the error that ended the GET, and whether a further item followed that error.
    fn get_as(
        &self,
        at: [u8; 16],
        ctx: Arc<nv_stx_types::context::RequestContext>,
        fetcher: Option<Arc<dyn MemberFetcher>>,
    ) -> (Vec<u8>, Option<GetError>, bool) {
        let get_rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(4)
            .enable_all()
            .build()
            .unwrap();
        get_rt.block_on(self.read_at(at, ctx, fetcher))
    }

    /// [`Self::get_as`] on the caller's runtime (S4.32 S5e: two GETs at once on one thread).
    async fn read_at(
        &self,
        at: [u8; 16],
        ctx: Arc<nv_stx_types::context::RequestContext>,
        fetcher: Option<Arc<dyn MemberFetcher>>,
    ) -> (Vec<u8>, Option<GetError>, bool) {
        let n = self.c.nodes()[self.index_of(at)];
        let md = copy_of(&self.md);
        {
            let slots = HostPool::new(PoolConfig {
                slots: 8,
                slot_bytes: crate::pools::GET_SLOT_BYTES,
                align: 64,
            })
            .unwrap();
            let engine = GetEngine::start(
                Snaps(md, None),
                Arc::clone(&n.set),
                slots,
                ReadConfig {
                    read_workers: 2,
                    verify_workers: 2,
                    decode_workers: 1,
                    depth: 4,
                    max_streams: 2,
                    readahead: 2,
                    respawn: nv_stx_object_io::pipeline::stage::DEFAULT_RESPAWN,
                },
            );
            assert!(engine.set_parity_coder(crate::ec::tests::test_coder()));
            if let Some(f) = fetcher {
                assert!(engine.set_member_fetcher(f));
            }
            // the node's own kernel READ scopes, of the publication's namespace (the host mints them; a GET under
            // another context is refused at admission or finds nothing in its own snapshot)
            let own = crate::exec::audit_sealer::run_tests::ctx();
            let pools = pool_data(&n.pools);
            let scopes = ReadScopes::new(
                pools.iter().map(|p| store_scope_only(p, &own)).collect(),
                pools.iter().map(|p| p.id).collect(),
            )
            .unwrap();
            let req = put_req(LEN as u64, b"s4e/across");
            let get = GetRequest {
                bucket: req.bucket,
                key: req.key.clone(),
                version: VersionSelector::Current,
                range: None.into(),
            };
            let exec = ExecutionGeneration::new(1).unwrap();
            let mut g = match engine.get(ctx, &get, scopes, exec).await {
                Ok(g) => g,
                Err(e) => return (Vec::new(), Some(e), false),
            };
            let mut got = Vec::new();
            while let Some(item) = g.next().await {
                match item {
                    Ok(lease) => got.extend_from_slice(lease.view()),
                    Err(e) => {
                        let more = g.next().await.is_some();
                        return (got, Some(e), more);
                    }
                }
            }
            (got, None, false)
        }
    }

    /// [`Self::get_as`] under the publication's own context, with node `at`'s fetcher.
    fn get(&self, at: [u8; 16]) -> (Vec<u8>, Option<GetError>) {
        let (got, e, _) = self.get_as(at, ctx(), Some(self.fetcher(at)));
        (got, e)
    }

    fn kill(&self, n: [u8; 16]) {
        self.dead.lock().unwrap().push(n);
    }

    fn revive(&self) {
        self.dead.lock().unwrap().clear();
    }

    /// The fetches made since the last call, and the ledger cleared.
    fn asked(&self) -> Vec<Asked> {
        std::mem::take(&mut *self.ledger.lock().unwrap())
    }

    /// The record of member `i`.
    fn record(&self, i: usize) -> [u8; 16] {
        *self.receipts[i].record_id.as_bytes()
    }
}

fn sha256_of(b: &[u8]) -> Vec<u8> {
    sha(b)
}

/// (1) ALLOW: a GET served by each of the three holders returns the body, SHA-256-equal: the coordinator (data members
/// 0 and 1) and the first peer (2 and 3) read their own members and fetch the others' data members only (no parity is
/// fetched, nothing is decoded); the parity-only holder (4 and 5) fetches all four data members. Every fetch is
/// accepted by the holder its placement names, and no node fetches from itself.
#[test]
fn s432_s4f_a_get_from_each_holder_is_sha256_equal() {
    let s = published("each", 2, 2);
    let want = sha256_of(&s.body);
    let data: Vec<[u8; 16]> = (0..4).map(|i| s.record(i)).collect();
    for at in [s.holder_of(0), s.holder_of(2), s.holder_of(4)] {
        let (got, e) = s.get(at);
        assert!(e.is_none(), "GET at {at:?}: {e:?}");
        assert_eq!(sha256_of(&got), want, "GET at {at:?}: sha256-equal");
        let asked = s.asked();
        assert!(
            asked.iter().all(|a| a.accepted && a.holder != at),
            "{asked:?}"
        );
        let fetched: BTreeSet<[u8; 16]> = asked.iter().flat_map(|a| a.records.clone()).collect();
        let remote: BTreeSet<[u8; 16]> = (0..4)
            .filter(|i| s.holder_of(*i) != at)
            .map(|i| s.record(i))
            .collect();
        assert_eq!(
            fetched, remote,
            "GET at {at:?}: only the remote data members are fetched"
        );
        assert!(
            fetched.iter().all(|r| data.contains(r)),
            "no parity fetched"
        );
        for a in &asked {
            assert_eq!(
                a.holder,
                s.holder_of(data.iter().position(|d| *d == a.records[0]).unwrap())
            );
        }
    }
}

/// (2) ALLOW: the server holding data members 2 and 3 is dead: the coordinator's GET cannot fetch them, decodes them
/// from its own members 0 and 1 and the parity members fetched from the third server, and answers 200 with the body,
/// SHA-256-equal. The dead holder is never reached; only the live parity holder is fetched from.
#[test]
fn s432_s4f_one_piece_holder_dead_decodes_and_answers_200() {
    let s = published("dead", 2, 2);
    let (coord, dead, parity) = (s.holder_of(0), s.holder_of(2), s.holder_of(4));
    s.kill(dead);
    let (got, e) = s.get(coord);
    assert!(e.is_none(), "decoded, 200: {e:?}");
    assert_eq!(sha256_of(&got), sha256_of(&s.body));
    let asked = s.asked();
    assert!(
        asked.iter().all(|a| a.holder == parity && a.accepted),
        "{asked:?}"
    );
    let fetched: BTreeSet<[u8; 16]> = asked.iter().flat_map(|a| a.records.clone()).collect();
    assert_eq!(fetched, [s.record(4), s.record(5)].into_iter().collect());
    // PRESERVE beside it: with the holder back, the same GET fetches the data members again, no parity
    s.revive();
    let (got, e) = s.get(coord);
    assert!(e.is_none());
    assert_eq!(got, s.body);
    let fetched: BTreeSet<[u8; 16]> = s.asked().iter().flat_map(|a| a.records.clone()).collect();
    assert_eq!(fetched, [s.record(2), s.record(3)].into_iter().collect());
}

/// Design §3.7 step 4(c) as its end state: every data member also written whole to a pool of another server (one more
/// placement on its directory row, the record byte-identical, its RecordOwner row on that server), so each data member
/// has two placements on two distinct servers: the coordinator's members 0 and 1 on the first peer's spare pool, the
/// first peer's members 2 and 3 on the parity holder's spare pool.
fn convert(s: &Stripe) {
    let ctx = ctx();
    let sc = ctx.scope();
    for i in 0..4 {
        let r = &s.receipts[i];
        let from = s.c.nodes()[s.index_of(*r.node.as_bytes())];
        let to_node = if i < 2 {
            s.holder_of(2)
        } else {
            s.holder_of(4)
        };
        let to = s.c.nodes()[s.index_of(to_node)];
        // the copy target's spare pool: one holding no member of the stripe
        let used: BTreeSet<DriveId> = s.receipts.iter().map(|x| x.locator.pool_id).collect();
        let (pool, alloc) = *to.pools.iter().find(|(p, _)| !used.contains(p)).unwrap();
        // the record as its holder stored it: its header (less its physical segment binding) and payload
        let mut buf = vec![0u8; usize::try_from(r.stored_length).unwrap() + 4096];
        let read = StoreScope {
            capability: tid(0x99),
            tenant: sc.tenant,
            namespace: sc.namespace,
            allocation: AllocationId::from_bytes(r.locator.allocation_id).unwrap(),
            allocation_generation: 1,
            ops: StoreOps::READ,
            writer_epoch: None,
        };
        let (header, payload) = {
            let rec =
                s.rt.block_on(from.set.read_record(
                    &read,
                    ReadRequest {
                        record_id: r.record_id,
                        security_domain: r.security_domain,
                        locator: r.locator,
                        range: None,
                    },
                    &mut buf,
                ))
                .unwrap();
            (rec.header.clone(), rec.payload.to_vec())
        };
        let write = StoreScope {
            capability: tid(0x98),
            tenant: sc.tenant,
            namespace: sc.namespace,
            allocation: AllocationId::from_bytes(alloc).unwrap(),
            allocation_generation: 1,
            ops: StoreOps::WRITE,
            writer_epoch: Some(1),
        };
        let job = WriteJob {
            scope: write,
            lane: LaneClass::LargeSequential,
            media: MediaClass::Nvme,
            records: vec![OwnedRecord {
                record_id: r.record_id,
                kind: header.kind,
                security_domain: r.security_domain,
                representation: Representation::of(&header),
                logical_length: header.logical_length,
                payload,
                parts: Vec::new(),
                tlvs: header
                    .tlvs
                    .iter()
                    .filter(|t| t.typ != TLV_SEGMENT_BINDING)
                    .cloned()
                    .collect(),
                staging_lease: StagingLeaseId::from_bytes(header.staging_lease_id).unwrap(),
            }],
            stream: None,
            io: WriteIo::Pool,
        };
        let done = s.rt.block_on(DriveIo::write(&*to.set, pool, job));
        let copy = done.receipts.unwrap().remove(0);
        to.owners.insert(sc, r.record_id, s.generation);
        let rid = r.record_id.as_bytes().to_vec();
        let (node_id, pool_id) = (to.node.to_vec(), pool.to_vec());
        let locator = encode_locator(&copy.locator).unwrap().to_vec();
        assert_eq!(
            s.md.replace_all::<RecordDirectoryEntry>(|mut e| {
                if e.record_id == rid {
                    let first = e.placements[0].clone();
                    e.placements.push(Placement {
                        node_id: node_id.clone(),
                        pool_id: pool_id.clone(),
                        locator: locator.clone(),
                        ..first
                    });
                }
                e
            }),
            6
        );
    }
    let rows = s.md.rows_of::<RecordDirectoryEntry>();
    for i in 0..4 {
        let e = rows
            .iter()
            .find(|e| e.record_id == s.record(i).to_vec())
            .unwrap();
        let nodes: BTreeSet<Vec<u8>> = e.placements.iter().map(|p| p.node_id.clone()).collect();
        assert_eq!(nodes.len(), 2, "member {i}: two placements on two servers");
    }
}

/// (3) ALLOW, a converted stripe (design §3.7 step 4(c): every data member on two live servers): a GET reads each data
/// member from EITHER copy. With the first copy's holder dead, the coordinator fetches members 2 and 3 from their second
/// copy; with the second copy's holder dead, from their first. A node holding a member's second copy reads it through
/// its own scope (the third server's GET with the coordinator dead reads 2 and 3 locally and fetches 0 and 1 from their
/// second copy). Each answer is SHA-256-equal, and no parity member is ever fetched (nothing is decoded).
#[test]
fn s432_s4f_a_converted_stripe_reads_from_either_copy() {
    let s = published("conv", 2, 3);
    convert(&s);
    let (coord, p0, p1) = (s.holder_of(0), s.holder_of(2), s.holder_of(4));
    let data: BTreeSet<[u8; 16]> = (0..4).map(|i| s.record(i)).collect();
    let want = sha256_of(&s.body);
    for (at, dead, from) in [(coord, p0, p1), (coord, p1, p0), (p1, coord, p0)] {
        s.revive();
        s.kill(dead);
        let (got, e) = s.get(at);
        assert!(e.is_none(), "GET at {at:?}, {dead:?} dead: {e:?}");
        assert_eq!(sha256_of(&got), want, "GET at {at:?}, {dead:?} dead");
        let asked = s.asked();
        assert!(!asked.is_empty());
        assert!(
            asked.iter().all(|a| a.holder == from && a.accepted),
            "{asked:?}"
        );
        assert!(
            asked
                .iter()
                .flat_map(|a| a.records.iter())
                .all(|r| data.contains(r)),
            "only data members fetched, nothing decoded: {asked:?}"
        );
    }
}

/// (4) DENY, a failure after the first byte is never a splice: both peers are dead, so the coordinator's GET hands out
/// its own data members 0 and 1, then cannot fetch member 2 nor decode it (its own two members are fewer than k = 4).
/// The GET ends there, terminated (`IO_STREAM_TERMINATED`, its cause the stripe's `IO_INTEGRITY_FAILURE`; SEAM-05
/// INV-IO-28: past the first byte nothing fails over to another source): what was handed out is exactly the
/// body's first two records, nothing after the failure is handed out, and no byte comes from another source or version.
/// ALLOW beside it: with the peers back, the same GET answers the whole body.
#[test]
fn s432_s4f_a_failure_after_the_first_byte_is_no_splice() {
    let s = published("splice", 2, 2);
    let coord = s.holder_of(0);
    s.kill(s.holder_of(2));
    s.kill(s.holder_of(4));
    let (got, e, more) = s.get_as(coord, ctx(), Some(s.fetcher(coord)));
    let e = e.expect("the GET is terminated");
    // after the first byte the failure is the stream's termination, its cause the stripe that could not rebuild
    assert!(matches!(e, GetError::Terminated { .. }), "{e:?}");
    assert!(
        matches!(e.cause(), GetError::Integrity(Integrity::Stripe)),
        "{e:?}"
    );
    assert_eq!(
        e.into_error().code(),
        nv_stx_errors::io::IO_STREAM_TERMINATED
    );
    assert!(!more, "nothing is handed out after the failure");
    let rs = LEN / 4;
    assert_eq!(
        got.len(),
        2 * rs,
        "the first byte went out: the two local records"
    );
    assert!(
        got == s.body[..2 * rs],
        "a prefix of the body, never spliced"
    );
    s.revive();
    let (got, e) = s.get(coord);
    assert!(e.is_none());
    assert_eq!(got, s.body);
}

/// (5) Isolation (tenancy, both halves).
/// DENY (a): the holder refuses another namespace's fetch of this stripe's member: a token the kernel minted from a
/// context of another namespace of the tenant, or of another tenant, names that namespace (never the placement's), and
/// the holder finds no record of it (`SOURCE_MOVED`, `IO_NOT_FOUND`): no window is posted, no byte returned.
/// DENY (b): a stripe whose descriptor names another namespace is refused at open (`IO_INTEGRITY_FAILURE`), before any
/// member is fetched (the parity-only holder, which would fetch every data member, asks no holder anything).
/// ALLOW: the stripe's own namespace's GET at that holder fetches and answers the body, SHA-256-equal.
#[test]
fn s432_s4f_isolation_another_tenants_stripe_is_never_fetched() {
    let s = published("iso", 2, 2);
    let (p1, member) = (s.holder_of(4), 2usize);
    let fetcher = s.fetcher(p1);
    let r = &s.receipts[member];
    let fetch = MemberFetch {
        node: r.node,
        record_id: r.record_id,
        security_domain: r.security_domain,
        locator: r.locator,
        span: r.stored_length,
    };
    let enc = || BucketEncryptionSummary {
        id: tid(0x0E),
        mode: EncryptionSummary::None,
        security_domain: tid(0x0F),
    };
    let other_ns = ctx_for(
        NamespaceScope {
            tenant: ctx().scope().tenant,
            namespace: tid(0x03),
        },
        enc(),
    );
    let other_tenant = ctx_for(
        NamespaceScope {
            tenant: tid(0x05),
            namespace: tid(0x06),
        },
        enc(),
    );
    for other in [&other_ns, &other_tenant] {
        let got = s.rt.block_on(fetcher.fetch(other, &s.generation, &fetch));
        let refused = got.expect_err("another namespace's fetch is refused");
        assert_eq!(refused.0, nv_stx_errors::io::IO_NOT_FOUND);
        let asked = s.asked();
        assert_eq!(asked.len(), 1);
        assert!(!asked[0].accepted && asked[0].posted == 0, "{asked:?}");
    }
    // ALLOW beside (a): the stripe's own namespace fetches the member, its bytes the record's
    let mine =
        s.rt.block_on(fetcher.fetch(&ctx(), &s.generation, &fetch))
            .unwrap();
    assert_eq!(
        mine.payload,
        s.body[member * (LEN / 4)..(member + 1) * (LEN / 4)]
    );
    assert!(s.asked().iter().all(|a| a.accepted && a.posted > 0));
    // ALLOW: the GET at the parity-only holder fetches the four data members and answers the body
    let (got, e) = s.get(p1);
    assert!(e.is_none(), "{e:?}");
    assert_eq!(sha256_of(&got), sha256_of(&s.body));
    assert_eq!(s.asked().len(), 4);
    // DENY (b): the stripe's descriptor rewritten to name another namespace
    s.md.replace_all::<StripeDescriptorBody>(|b| {
        let mut d = decode_stripe_descriptor(b.as_bytes()).unwrap();
        // the context's namespace is `tid(0x02)`; this names `tid(0x03)` of the same tenant
        d.namespace_id[15] = 0x03;
        StripeDescriptorBody::new(encode_stripe_descriptor(&d).unwrap()).unwrap()
    });
    let (got, e) = s.get(p1);
    assert!(got.is_empty(), "nothing handed out");
    assert!(
        matches!(e, Some(GetError::Integrity(Integrity::Stripe))),
        "{e:?}"
    );
    assert!(
        s.asked().is_empty(),
        "no member of another namespace's stripe is fetched"
    );
}

/// (6) PRESERVE, the closed gate's GET: the same cross-server stripe read by a GET engine with no member fetcher (S4.12's
/// node-local GET, as every product GET is today) never reaches a peer: the coordinator's members 2 and 3 are on
/// another node's pools, so it rebuilds them from what it holds or refuses before any byte, exactly as before S4f
/// (here: two local members are fewer than k, `IO_INTEGRITY_FAILURE` at open, nothing handed out, nothing fetched).
#[test]
fn s432_s4f_preserve_without_a_fetcher_nothing_is_fetched() {
    let s = published("nofetch", 2, 2);
    let (got, e, _) = s.get_as(s.holder_of(0), ctx(), None);
    assert!(got.is_empty());
    assert!(
        matches!(e, Some(GetError::Integrity(Integrity::Stripe))),
        "{e:?}"
    );
    assert!(s.asked().is_empty());
}

/// S4.32 S5e, must-fix 3 (S4f review M1): a fetch's blocking C4 exchange never runs on the thread that polls the GET,
/// and no lock is held across it. Two GETs run at once on ONE thread (a `current_thread` runtime): GET A, at the first
/// peer, fetches data members 0 and 1 from the coordinator, whose sessions take [`SLOW_MS`] to accept; GET B, at the
/// coordinator, needs no fetch from the coordinator (it fetches members 2 and 3 from the peer). B completes within half
/// of [`SLOW_MS`] while A's slow fetch is outstanding (A ends after it), and both bodies are SHA-256-equal. Before the
/// fix A's fetch ran inside `fetch()` on the runtime's only thread, so B waited the whole [`SLOW_MS`].
#[test]
fn s432_s5e_m3_a_slow_holder_blocks_no_other_get_on_one_thread() {
    let s = published("slow", 2, 2);
    let want = sha256_of(&s.body);
    let (coord, peer) = (s.holder_of(0), s.holder_of(2));
    let faults = Arc::new(Faults::default());
    faults.slow.lock().unwrap().push(coord);
    let fa = s.fetcher_with(peer, faults, FETCH_EXCHANGE_MS + SLOW_MS);
    let fb = s.fetcher(coord);
    let one = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let t0 = std::time::Instant::now();
    let ((a, a_took), (b, b_took)) = one.block_on(async {
        let a = async {
            let r = s.read_at(peer, ctx(), Some(fa)).await;
            (r, t0.elapsed())
        };
        let b = async {
            let r = s.read_at(coord, ctx(), Some(fb)).await;
            (r, t0.elapsed())
        };
        tokio::join!(a, b)
    });
    assert!(a.1.is_none() && b.1.is_none(), "{:?} {:?}", a.1, b.1);
    assert_eq!(sha256_of(&a.0), want, "GET A sha256-equal");
    assert_eq!(sha256_of(&b.0), want, "GET B sha256-equal");
    let slow = std::time::Duration::from_millis(SLOW_MS);
    assert!(a_took >= slow, "A waited for its slow holder: {a_took:?}");
    assert!(
        b_took < slow / 2,
        "B completed while A's slow fetch was outstanding: B {b_took:?}, A {a_took:?}"
    );
}

/// S4.32 S5e, must-fix 4 (S4f review M2): a dead holder costs one GET one attempt and about one exchange budget, not
/// one per window. A two-stripe object (8 data records, two windows per stripe on the hung holder) is read at the
/// coordinator while the peer holding members 2 and 3 of both stripes is hung (nothing answers until the exchange's
/// budget passes): the GET makes exactly one attempt to it, decodes every member it holds from the stripes' other
/// members (the second window of a stripe from that stripe's cached rebuild), returns the body SHA-256-equal, and takes
/// well under two exchange budgets. Before the fix it asked the hung holder three times per stripe (six budgets).
#[test]
fn s432_s5e_m4_a_hung_holder_costs_one_attempt_per_get_not_one_per_window() {
    const EXCHANGE_MS: u64 = 600;
    let s = published_with("hung", 2, 2, LEN2, &two_stripe_limits());
    assert_eq!(s.receipts.len(), 12, "two stripes");
    let want = sha256_of(&s.body);
    let (coord, peer) = (s.holder_of(0), s.holder_of(2));
    assert_eq!(
        s.holder_of(8),
        peer,
        "members 2 and 3 of stripe 1 on the same peer"
    );
    let faults = Arc::new(Faults::default());
    faults.hung.lock().unwrap().push(peer);
    let f = s.fetcher_with(coord, faults, EXCHANGE_MS);
    s.asked();
    let t0 = std::time::Instant::now();
    let (got, e, _) = s.get_as(coord, ctx(), Some(f));
    let took = t0.elapsed();
    assert!(e.is_none(), "{e:?}");
    assert_eq!(sha256_of(&got), want, "sha256-equal");
    let asked = s.asked();
    let to_hung = asked.iter().filter(|a| a.holder == peer).count();
    assert_eq!(to_hung, 1, "one attempt to the hung holder: {asked:?}");
    assert!(
        asked
            .iter()
            .filter(|a| a.holder != peer)
            .all(|a| a.accepted),
        "{asked:?}"
    );
    assert!(
        took < std::time::Duration::from_millis(2 * EXCHANGE_MS + 300),
        "about one exchange budget, not one per window: {took:?}"
    );
}

/// S4.32 S5e part 2 (#4028 review M1), ALLOW: a holder that REFUSES one member (it answers `IO_NOT_FOUND` for data
/// member 2 of the first stripe; its session is fine) is still asked for its other members in the same GET, after the
/// refusal, and serves them; member 2 is decoded from its stripe (a parity member fetched from the third server) and the
/// two-stripe body is SHA-256-equal. Before the fix the refusal dropped the holder for the rest of the GET: nothing was
/// asked of it after the refusal. The DENY half (a dead or hung holder is asked once) is
/// `s432_s5e_m4_a_hung_holder_costs_one_attempt_per_get_not_one_per_window` and
/// `s432_s4f_one_piece_holder_dead_decodes_and_answers_200`, unchanged.
#[test]
fn s432_s5e2_a_holder_refusing_one_member_is_asked_for_its_next() {
    let s = published_with("refuse", 2, 2, LEN2, &two_stripe_limits());
    assert_eq!(s.receipts.len(), 12, "two stripes");
    let want = sha256_of(&s.body);
    let (coord, peer, parity) = (s.holder_of(0), s.holder_of(2), s.holder_of(4));
    assert_eq!(
        (s.holder_of(3), s.holder_of(8), s.holder_of(9)),
        (peer, peer, peer),
        "members 2 and 3 of both stripes on the same peer"
    );
    let faults = Arc::new(Faults::default());
    faults.refuse.lock().unwrap().push(s.record(2));
    let f = s.fetcher_with(coord, faults, FETCH_EXCHANGE_MS);
    s.asked();
    let (got, e, _) = s.get_as(coord, ctx(), Some(f));
    assert!(e.is_none(), "decoded, 200: {e:?}");
    assert_eq!(sha256_of(&got), want, "sha256-equal");
    let asked = s.asked();
    let refused_at = asked
        .iter()
        .position(|a| a.holder == peer && a.records == [s.record(2)] && !a.accepted)
        .unwrap_or_else(|| panic!("member 2 asked of its holder and refused: {asked:?}"));
    assert!(
        asked[refused_at + 1..]
            .iter()
            .any(|a| a.holder == peer && a.accepted),
        "the same holder still asked for a member after the refusal, and served it: {asked:?}"
    );
    assert!(
        asked.iter().any(|a| a.holder == parity && a.accepted),
        "member 2 decoded from a parity member: {asked:?}"
    );
}
