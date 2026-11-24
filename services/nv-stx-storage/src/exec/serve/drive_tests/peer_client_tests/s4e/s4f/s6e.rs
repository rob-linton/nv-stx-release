//! S4.32 slice S6e (a): the EC rebuild step (`exec::reprotect::ec_rebuild::EcRebuild`) over S4e's cross-server stripe,
//! in process. The stripe is written by S4e's real PUT session on 4 servers × 2 pools (E3: 2, 2, 1, 1) and published;
//! then a member's node goes absent and the stripe's owner (the coordinator) rebuilds the member: its inputs read
//! locally or fetched from each holder's real S2f target by `PeerMemberFetcher` with purpose `Repair` (tokens from the
//! coordinator kernel's `issue_peer_fetch`, checked by the holder against its RecordOwner rows), decoded with the test
//! coder, and staged by `PeerEcStager` on a real C4 target that pins its stages (`PeerTarget::with_pins`, the #4068
//! form). The EC gate stays closed: nothing here is reached from a product path.

use std::collections::BTreeSet;

use nv_stx_errors::Deadline;
use nv_stx_metadata::authority::RecordDirectoryKey;
use nv_stx_metadata::records::record_directory::{CoverageLevel, ProtectionCoverage, RecordOwner};
use nv_stx_object_io::pipeline::reclaim::{LiveLeases, StagePins};

use super::*;
use crate::exec::peer_client::ec::{PeerEcStager, PieceLanes, PiecePlan, PieceScope};
use crate::exec::peer_stage::fetch::StoredReader;
use crate::exec::reprotect::ec_rebuild::{EcRebuild, LocalDrives, Piece, PieceFuture, RebuildIo};
use crate::exec::reprotect::{CasWrite, ReprotectStep, ReprotectView, Unit, UnitRow, owner};

// S4.32 S6e (b): the EC move step over this module's bed (E3 to E6 on growth, a rebalance onto a joined server)
mod moves;

// S4.32 S6e (c) part 1: the convert-to-copies step over this module's bed, with its crash and restart runs
mod convert;

/// The node the extra (fifth) server's node is: added after the PUT, so it holds no member.
const SPARE5: [u8; 16] = [0x61; 16];

/// Node `n` whose target pins every stage it opens in its own reclaimer's leases (as a product start does).
fn pinned(mut n: Node) -> (Node, Arc<LiveLeases>) {
    let live = Arc::new(LiveLeases::default());
    n.target = n.target.with_pins(live.stage_pins());
    (n, live)
}

/// The coordinator kernel's `PeerFetch` issuer, minting each token for the purpose the fetcher names.
fn repair_minter() -> Box<FetchMinter> {
    let n = AtomicU64::new(0);
    Box::new(move |m: &FetchMint<'_>| {
        let i = n.fetch_add(1, Ordering::Relaxed) + 1;
        let mut id = [0x98u8; 16];
        id[8..].copy_from_slice(&i.to_be_bytes());
        let service = ServiceInstanceRef {
            node: m.node,
            role: ServiceRole::Storage,
        };
        issue_peer_fetch(
            &PeerFetchIssue {
                ctx: m.ctx,
                purpose: m.purpose,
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

/// What the rebuild's C4 sessions and the test share: the nodes no session reaches, every `StageStatus` sent (by
/// node), and every stage the rebuild's stagers opened.
#[derive(Default)]
struct Wire {
    dead: Arc<Mutex<Vec<[u8; 16]>>>,
    probes: Mutex<Vec<[u8; 16]>>,
    stages: Mutex<Vec<[u8; 16]>>,
}

/// The coordinator's C4 session to one target for the rebuild's stage and probe: the target's own `serve`, run on the
/// targets' runtime on a scoped thread.
struct PinCall {
    c: Arc<Cluster>,
    holder: usize,
    rt: Arc<tokio::runtime::Runtime>,
    session: PeerSession,
    key: SessionCapKey,
    wire: Arc<Wire>,
}

impl PeerCall for PinCall {
    fn peer_node(&self) -> NodeId {
        node(self.c.nodes()[self.holder].node)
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
        let n = self.c.nodes()[self.holder].node;
        if env.method == method::STAGE_STATUS {
            self.wire.probes.lock().unwrap().push(n);
        }
        let (rt, c, i, session) = (&self.rt, &self.c, self.holder, &mut self.session);
        Ok(std::thread::scope(|s| {
            s.spawn(move || rt.block_on(c.nodes()[i].target.serve(session, env)))
                .join()
                .unwrap()
        }))
    }
}

/// The rebuild's sessions; a node in `wire.dead` answers none.
struct Sessions {
    c: Arc<Cluster>,
    rt: Arc<tokio::runtime::Runtime>,
    calls: HashMap<[u8; 16], PinCall>,
    wire: Arc<Wire>,
}

impl PeerConnector for Sessions {
    fn session(&mut self, n: NodeId, _within_ms: u64) -> Result<&mut dyn PeerCall, CallError> {
        let b = *n.as_bytes();
        if b == COORD {
            return Err(CallError::OwnNode);
        }
        if self.wire.dead.lock().unwrap().contains(&b) {
            return Err(CallError::Unreachable);
        }
        let holder = self
            .c
            .nodes()
            .iter()
            .position(|x| x.node == b)
            .ok_or(CallError::Unreachable)?;
        let (c, rt, wire) = (
            Arc::clone(&self.c),
            Arc::clone(&self.rt),
            Arc::clone(&self.wire),
        );
        Ok(self.calls.entry(b).or_insert_with(|| PinCall {
            c,
            holder,
            rt,
            session: PeerSession::new(ServiceRole::Storage, node(COORD), key(), negotiated()),
            key: key(),
            wire,
        }))
    }
    fn drop_session(&mut self, n: &NodeId) {
        self.calls.remove(n.as_bytes());
    }
}

/// One connector and breaker for every target of a rebuild's stage.
struct Lanes {
    sessions: Sessions,
    health: PeerHealth,
}

impl PieceLanes for Lanes {
    fn with_lane(
        &mut self,
        _node: NodeId,
        f: &mut dyn FnMut(&mut dyn PeerConnector, &mut PeerHealth),
    ) {
        f(&mut self.sessions, &mut self.health);
    }
    fn eligible(&self, node: &NodeId, now: u64) -> bool {
        self.health.eligible(node, now)
    }
}

/// The coordinator's [`RebuildIo`]: its own members read from its drive set, a peer's fetched under `ctx`'s namespace
/// (`FetchSource{Repair}`), each stage on a real target.
struct KitIo {
    c: Arc<Cluster>,
    rt: Arc<tokio::runtime::Runtime>,
    ctx: Arc<nv_stx_types::context::RequestContext>,
    generation: InternalGenerationId,
    lease: StagingLeaseId,
    fetcher: Arc<dyn MemberFetcher>,
    wire: Arc<Wire>,
    /// (S4.32 S6e (c) part 2) The coordinator's reclaim pins (its own drives are `c.coord.set`).
    local_pins: StagePins,
    /// (S4.32 S6e (c) part 2) The coordinator offers its local write (`false`: a node without one).
    local: bool,
}

impl RebuildIo for KitIo {
    fn read<'a>(&'a self, unit: &'a Unit, member: usize, _until: Deadline) -> PieceFuture<'a> {
        Box::pin(async move {
            let row = &unit.rows[member].row;
            let p = &row.placements[0];
            let n: [u8; 16] = p.node_id.as_slice().try_into().unwrap();
            let record_id =
                RecordId::from_bytes(row.record_id.as_slice().try_into().unwrap()).unwrap();
            let security_domain =
                SecurityDomainId::from_bytes(row.security_domain.as_slice().try_into().unwrap())
                    .unwrap();
            let locator = decode_locator(&p.locator).unwrap();
            if n == COORD {
                let own = ctx();
                let sc = own.scope();
                let scope = StoreScope {
                    capability: tid(0x99),
                    tenant: sc.tenant,
                    namespace: sc.namespace,
                    allocation: AllocationId::from_bytes(locator.allocation_id).unwrap(),
                    allocation_generation: 1,
                    ops: StoreOps::READ,
                    writer_epoch: None,
                };
                let got = StoredReader::read_stored(
                    &*self.c.coord.set,
                    scope,
                    ReadRequest {
                        record_id,
                        security_domain,
                        locator,
                        range: None,
                    },
                    locator.span_len as usize,
                )
                .await
                .map_err(|_| NvStxError::builder(nv_stx_errors::io::IO_NOT_FOUND).build())?;
                return Ok(Piece {
                    kind: got.header.kind.code(),
                    tlvs: got.header.tlvs,
                    payload: got.payload,
                });
            }
            let m = MemberFetch {
                node: node(n),
                record_id,
                security_domain,
                locator,
                span: row.stored_length,
            };
            let got = self
                .fetcher
                .fetch(&self.ctx, &self.generation, &m)
                .await
                .map_err(|r| NvStxError::builder(r.0).build())?;
            Ok(Piece {
                kind: got.kind,
                tlvs: got.tlvs,
                payload: got.payload,
            })
        })
    }

    fn staging_lease(&self, _: &Unit) -> Option<StagingLeaseId> {
        Some(self.lease)
    }

    fn allocation(&self, _: &Unit, n: &NodeId, pool: &DriveId) -> Option<AllocationId> {
        self.c.allocation_of(n, pool)
    }

    fn local_drives(&self) -> Option<LocalDrives> {
        self.local.then_some(())?;
        Some(LocalDrives {
            drives: Arc::clone(&self.c.coord.set) as Arc<dyn DynDriveIo>,
            pins: self.local_pins.clone(),
        })
    }

    /// The coordinator's kernel WRITE scope of `ctx`'s namespace on its pool `pool` (the PUT's `write_scopes`).
    fn local_scope(&self, _: &Unit, pool: &DriveId) -> Option<StoreScope> {
        write_scopes(&pool_data(&self.c.coord.pools), &self.ctx, CAP)
            .ok()?
            .into_iter()
            .find(|(p, _)| p == pool)
            .map(|(_, scope)| scope)
    }

    fn stager(&self, _: &Unit, plan: PiecePlan) -> Option<PeerEcStager<'static>> {
        let mut health = PeerHealth::new(Tuning::default());
        for n in self.c.nodes() {
            if n.node != COORD {
                health.add_peer(node(n.node));
            }
        }
        let lanes = Lanes {
            sessions: Sessions {
                c: Arc::clone(&self.c),
                rt: Arc::clone(&self.rt),
                calls: HashMap::new(),
                wire: Arc::clone(&self.wire),
            },
            health,
        };
        let wire = Arc::clone(&self.wire);
        let mint = move |m: &PieceMint<'_>| -> Option<Minted> {
            let mut stages = wire.stages.lock().unwrap();
            let mut stage = [0x6E; 16];
            stage[0] = m.member;
            stage[1] = u8::try_from(stages.len()).unwrap();
            stages.push(stage);
            Some(Minted {
                stage_id: stage,
                allocation: *m.allocation.as_bytes(),
                capability: piece_token(m),
            })
        };
        let t0 = std::time::Instant::now();
        Some(PeerEcStager::with_lanes(
            plan,
            PieceScope {
                scope: scope(),
                placement_generation: 1,
                topology_generation: 1,
            },
            Box::new(lanes),
            Box::new(move || u64::try_from(t0.elapsed().as_millis()).unwrap()),
            Box::new(mint),
        ))
    }
}

/// A published E3 stripe on 4 servers × 2 pools (2, 2, 1, 1) whose peer targets pin their stages, optionally with a
/// fifth server's node added after the PUT.
struct Bed6 {
    c: Arc<Cluster>,
    pins: Vec<([u8; 16], Arc<LiveLeases>)>,
    md: Mem,
    /// The stripe's receipts, in member order.
    receipts: Vec<DurabilityReceipt>,
    generation: InternalGenerationId,
    lease: StagingLeaseId,
    rt: Arc<tokio::runtime::Runtime>,
    wire: Arc<Wire>,
    ledger: Ledger,
}

/// The rebuild's view: `absent` lost, every other node live and eligible, at record floor `floor`.
struct Facts {
    snapshot: TopologySnapshot,
    live: BTreeSet<NodeId>,
    absent: BTreeSet<NodeId>,
    eligible: Vec<NodeId>,
}

impl Facts {
    fn view(&self, floor: u32) -> ReprotectView<'_> {
        ReprotectView {
            snapshot: &self.snapshot,
            live: &self.live,
            absent: &self.absent,
            eligible: &self.eligible,
            multi_member: true,
            deadline: Deadline::after(
                std::time::Instant::now(),
                std::time::Duration::from_secs(30),
            ),
            protocol_floor: floor,
        }
    }
}

fn bed6(tag: &str, extra: bool) -> Bed6 {
    let grow: &[[u8; 16]] = if extra { &[SPARE5] } else { &[] };
    bed_grown(tag, 3, grow)
}

/// (S4.32 S6e (b)) A published stripe written by the coordinator and `peers` peers (each its own server, 2 pools), the
/// cluster then grown by one node per entry of `grow` (each its own new server, 2 pools, holding no member).
/// `bed_grown(tag, 3, ..)` is [`bed6`]'s E3 at S = 4 (2, 2, 1, 1); `bed_grown(tag, 2, ..)` an E3 at S = 3 (2, 2, 2).
fn bed_grown(tag: &str, peers: u8, grow: &[[u8; 16]]) -> Bed6 {
    bed_with(tag, peers, 2, grow)
}

/// (S4.32 S6e (c) part 2) [`bed_grown`] with `coord_pools` pools on the coordinator (every peer 2), its reclaim pins
/// registered as a peer's are ([`Bed6::pins_of`]).
fn bed_with(tag: &str, peers: u8, coord_pools: u8, grow: &[[u8; 16]]) -> Bed6 {
    let mut c = cluster(tag, peers, 2);
    let mut pins = Vec::new();
    if coord_pools != 2 {
        c.coord = storage_node(&format!("{tag}-c{coord_pools}"), COORD, coord_pools);
    }
    let (coord, coord_live) = pinned(c.coord);
    c.coord = coord;
    pins.push((COORD, coord_live));
    c.peers = c
        .peers
        .into_iter()
        .map(|n| {
            let (n, live) = pinned(n);
            pins.push((n.node, live));
            n
        })
        .collect();
    let body = body_of(LEN);
    let run = put_across(&c, ProtectionPolicyId::Ec4p2Server1, Fault::None, &body);
    let ready = run
        .ready
        .expect("harness: the stripe is durable on 4 servers");
    let receipts = stripes_of(&ready).concat();
    assert_eq!(receipts.len(), 6, "harness: one stripe");
    let sha = *ready.sha256().expect("whole digest");
    let commit = CommitId::from_bytes([0x61; 16]).unwrap();
    let req = put_req(LEN as u64, b"s4e/across");
    let verdict = ready.verdict(commit, [0x5A; 16], LEN as u64, &sha).unwrap();
    let ctx = ctx();
    let md = Mem::default();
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
    .expect("harness: published");
    let versions = md.rows_of::<ObjectVersion>();
    let generation =
        InternalGenerationId::from_bytes(versions[0].generation.as_slice().try_into().unwrap())
            .unwrap();
    // RecordOwner `0x2B` is one cluster-wide row per record (SEAM-03 D37 K-2); each node's double holds every one, so a
    // member a rebuild moved is fetched from its new holder as from its first
    let stamp = |n: &Node| {
        for r in &receipts {
            n.owners.insert(ctx.scope(), r.record_id, generation);
        }
    };
    c.nodes().into_iter().for_each(stamp);
    // the lease every member was written under, from the publication's RecordOwner rows (never the step's word)
    let owners = md.rows_of::<RecordOwner>();
    let lease = owners
        .iter()
        .find(|o| o.record_id.as_slice() == receipts[0].record_id.as_bytes())
        .map(|o| {
            StagingLeaseId::from_bytes(o.staging_lease.as_slice().try_into().unwrap()).unwrap()
        })
        .expect("harness: the stripe's RecordOwner row");
    for (i, g) in grow.iter().enumerate() {
        let name = if i == 0 {
            format!("{tag}-x")
        } else {
            format!("{tag}-x{i}")
        };
        let (n, live) = pinned(storage_node(&name, *g, 2));
        pins.push((n.node, live));
        stamp(&n);
        c.peers.push(n);
    }
    Bed6 {
        c: Arc::new(c),
        pins,
        md,
        receipts,
        generation,
        lease,
        rt: Arc::new(rt()),
        wire: Arc::new(Wire::default()),
        ledger: Arc::new(Mutex::new(Vec::new())),
    }
}

impl Bed6 {
    fn holder_of(&self, i: usize) -> [u8; 16] {
        *self.receipts[i].node.as_bytes()
    }

    /// The members node `n` holds.
    fn members_on(&self, n: [u8; 16]) -> Vec<usize> {
        (0..self.receipts.len())
            .filter(|i| self.holder_of(*i) == n)
            .collect()
    }

    fn node_of(&self, n: [u8; 16]) -> &Node {
        self.c.nodes().into_iter().find(|x| x.node == n).unwrap()
    }

    fn pins_of(&self, n: [u8; 16]) -> &LiveLeases {
        &self.pins.iter().find(|(x, _)| *x == n).unwrap().1
    }

    /// The stripe's six rows as the pass reads them, in member order, each at revision `10 + i`.
    fn unit(&self) -> Unit {
        let req = put_req(LEN as u64, b"s4e/across");
        let mut rows = self.md.rows_of::<RecordDirectoryEntry>();
        rows.sort_by_key(|e| e.stripe.as_ref().unwrap().member_index);
        assert_eq!(rows.len(), 6);
        Unit {
            rows: rows
                .into_iter()
                .enumerate()
                .map(|(i, row)| UnitRow {
                    key: RecordDirectoryKey {
                        bucket: req.bucket,
                        key: req.key.clone(),
                        record: RecordId::from_bytes(row.record_id.as_slice().try_into().unwrap())
                            .unwrap(),
                    },
                    row,
                    revision: 10 + i as u64,
                })
                .collect(),
        }
    }

    /// Node `n` is lost: no session reaches it, and the view has it absent.
    fn lose(&self, n: [u8; 16]) -> Facts {
        self.lose_all(&[n])
    }

    /// Every node of `lost` is lost: no session reaches one, and the view has each absent.
    fn lose_all(&self, lost: &[[u8; 16]]) -> Facts {
        self.wire.dead.lock().unwrap().extend_from_slice(lost);
        let gone: BTreeSet<NodeId> = lost.iter().map(|n| node(*n)).collect();
        let all: Vec<NodeId> = self.c.nodes().iter().map(|x| node(x.node)).collect();
        Facts {
            snapshot: self.c.snapshot(),
            live: all.iter().copied().filter(|x| !gone.contains(x)).collect(),
            absent: gone.clone(),
            eligible: all.into_iter().filter(|x| !gone.contains(x)).collect(),
        }
    }

    /// The coordinator's rebuild IO, fetching under `ctx`'s namespace, with its local write.
    fn io(&self, ctx: Arc<nv_stx_types::context::RequestContext>) -> Arc<dyn RebuildIo> {
        self.io_local(ctx, true)
    }

    /// (S4.32 S6e (c) part 2) [`Self::io`], with the coordinator's local write offered only when `local`.
    fn io_local(
        &self,
        ctx: Arc<nv_stx_types::context::RequestContext>,
        local: bool,
    ) -> Arc<dyn RebuildIo> {
        let calls = self
            .c
            .nodes()
            .iter()
            .enumerate()
            .filter(|(_, n)| n.node != COORD)
            .map(|(i, n)| {
                (
                    n.node,
                    Box::new(HolderCall {
                        c: Arc::clone(&self.c),
                        holder: i,
                        rt: Arc::clone(&self.rt),
                        session: PeerSession::new(
                            ServiceRole::Storage,
                            node(COORD),
                            key(),
                            negotiated(),
                        ),
                        key: key(),
                        stream: 1,
                        ledger: Arc::clone(&self.ledger),
                        faults: Arc::new(Faults::default()),
                    }) as Box<dyn FetchCall + Send>,
                )
            })
            .collect();
        let fetcher = PeerMemberFetcher::new(
            node(COORD),
            HolderConn {
                me: COORD,
                calls,
                dead: Arc::clone(&self.wire.dead),
            },
            1,
            scope_of(),
            repair_minter(),
        )
        .with_purpose(FetchPurpose::Repair);
        Arc::new(KitIo {
            c: Arc::clone(&self.c),
            rt: Arc::clone(&self.rt),
            ctx,
            generation: self.generation,
            lease: self.lease,
            fetcher: Arc::new(fetcher),
            wire: Arc::clone(&self.wire),
            local_pins: self.pins_of(COORD).stage_pins(),
            local,
        })
    }

    /// Every stage the coordinator opened on `n` for [`COMMIT`], and its state.
    fn states(&self, n: [u8; 16]) -> Vec<([u8; 16], u32)> {
        let target = &self.node_of(n).target;
        let mut s = PeerSession::new(ServiceRole::Storage, node(COORD), key(), negotiated());
        let env = envelope(
            &scope(),
            method::STAGE_STATUS,
            1_000,
            Req::StageStatus(pp::StageStatus {}),
        );
        let rt = &self.rt;
        let r = std::thread::scope(|sc| {
            sc.spawn(|| rt.block_on(target.serve(&mut s, &env)))
                .join()
                .unwrap()
        });
        match r.body.as_ref() {
            Some(Resp::StageStatusAnswer(a)) => a
                .stages
                .iter()
                .map(|x| (x.stage_id.as_slice().try_into().unwrap(), x.state))
                .collect(),
            other => panic!("{other:?}"),
        }
    }

    /// The state on `n` of the last stage a rebuild opened.
    fn last_stage_state(&self, n: [u8; 16]) -> Option<u32> {
        let last = *self.wire.stages.lock().unwrap().last()?;
        self.states(n)
            .into_iter()
            .find(|(s, _)| *s == last)
            .map(|(_, st)| st)
    }

    fn probes(&self) -> Vec<[u8; 16]> {
        std::mem::take(&mut *self.wire.probes.lock().unwrap())
    }
}

/// The step of the stripe's owner, the coordinator, for `ec4p2-server1` stripes under that target.
fn step(io: Arc<dyn RebuildIo>) -> EcRebuild {
    EcRebuild::new(
        node(COORD),
        (
            ProtectionPolicyId::Ec4p2Server1,
            ProtectionPolicyId::Ec4p2Server1,
        ),
        crate::ec::tests::test_coder(),
        io,
    )
}

/// The runtime the step runs on (the targets' is the bed's own).
fn step_rt() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap()
}

/// `unit` with `writes` applied (each row's next value at its revision + 1).
fn apply(unit: &mut Unit, writes: &[CasWrite]) {
    for w in writes {
        let u = unit
            .rows
            .iter_mut()
            .find(|u| u.key.record == w.key.record)
            .unwrap();
        assert_eq!(w.expected, u.revision, "guarded by the revision read");
        u.row = w.next.clone();
        u.revision += 1;
    }
}

/// The member count per server of `unit`'s rows (by each row's one placement), sorted.
fn spread(b: &Bed6, unit: &Unit) -> Vec<usize> {
    let mut per: BTreeMap<ServerId, usize> = BTreeMap::new();
    for u in &unit.rows {
        assert_eq!(u.row.placements.len(), 1);
        let n: [u8; 16] = u.row.placements[0].node_id.as_slice().try_into().unwrap();
        *per.entry(b.c.server_of(&node(n))).or_default() += 1;
    }
    let mut counts: Vec<usize> = per.into_values().collect();
    counts.sort_unstable();
    counts
}

fn server_coverage(below_policy: bool, distinct: u32) -> ProtectionCoverage {
    ProtectionCoverage {
        below_policy,
        distinct_servers: distinct,
        tolerated_servers: 1,
        level: CoverageLevel::Server as i32,
    }
}

/// The harness's E3 shape: 2, 2, 1, 1, the coordinator holding two members; the two one-member nodes, the one holding
/// member 5 first.
fn singles(b: &Bed6) -> ([u8; 16], [u8; 16]) {
    assert_eq!(
        b.members_on(COORD).len(),
        2,
        "harness: the coordinator holds 2"
    );
    let mut ones: Vec<[u8; 16]> =
        b.c.peers
            .iter()
            .map(|p| p.node)
            .filter(|n| b.members_on(*n).len() == 1)
            .collect();
    assert_eq!(ones.len(), 2, "harness: E3 at S = 4 is 2, 2, 1, 1");
    ones.sort_by_key(|n| core::cmp::Reverse(b.members_on(*n)[0]));
    (ones[0], ones[1])
}

/// ALLOW (DESIGN §3.7 step 4 (a); a lost PARITY member): E3 on 4 servers (2, 2, 1, 1); the one-member server holding
/// parity member 5 loses its node. The owner (the coordinator) rebuilds the member from 4 live members (its own two
/// read locally, the others fetched with purpose `Repair`) and stages it on the spare pool of the other one-member
/// survivor: the stripe as written is 2, 2, 2. The staged bytes, read back from the target, are SHA-256-equal to the
/// ORIGINAL member's bytes read from its holder before it went absent (an independent oracle). Between the stage and
/// the CAS the target pins the record (the sweep's `is_pinned`, so a sweep keeps it). The commit-time re-check probes
/// the target exactly once; the writes name the new placement under the lost row's revision, and every row's field 16
/// says 3 distinct servers, tolerating 1, not below policy. PRESERVE: at record floor 4 only the lost row is written,
/// and no field 16.
#[test]
fn s432_s6e_allow_a_lost_parity_member_rebuilds_onto_a_survivors_spare_2_2_2() {
    let b = bed6("s6e-allow", false);
    let (lost_node, spare) = singles(&b);
    let lost = b.members_on(lost_node)[0];
    assert_eq!(
        lost, 5,
        "harness: the lost one-member server holds parity member 5"
    );
    let original = read_member(&b.rt, b.node_of(lost_node), &b.receipts[lost]);
    let f = b.lose(lost_node);
    let u = b.unit();
    assert_eq!(
        owner(&u.rows[lost].row, &f.view(5)),
        None,
        "the lost row's only holder is absent"
    );
    assert_eq!(owner(&u.rows[0].row, &f.view(5)), Some(node(COORD)));
    let s = step(b.io(ctx()));
    assert!(s.applies(&u, &f.view(5)));
    let srt = step_rt();
    let v = f.view(5);
    let staged = srt.block_on(s.stage(&u, &v)).expect("staged");
    assert_eq!(staged.member, lost);
    assert_eq!(staged.target.node, node(spare), "the survivor's spare pool");
    // the independent oracle: the target's stored bytes are the original member's
    let back = read_member(&b.rt, b.node_of(spare), &staged.receipt);
    assert_eq!(sha(&back), sha(&original), "sha256-equal to the original");
    // the inputs were fetched for Repair, from live holders only, never from this node or the lost one
    let asked = b.ledger.lock().unwrap().clone();
    assert!(
        !asked.is_empty() && asked.iter().all(|a| a.accepted && a.posted > 0),
        "{asked:?}"
    );
    assert!(
        asked
            .iter()
            .all(|a| a.holder != lost_node && a.holder != COORD)
    );
    // mirror (#4068): between the stage and the CAS the target pins the record, so its sweep keeps the copy
    assert!(b.pins_of(spare).is_pinned(staged.receipt.record_id));
    assert!(b.probes().is_empty(), "no probe before the commit");
    s.recheck(&u, &staged, &f.view(5))
        .expect("re-check and confirm");
    assert_eq!(b.probes(), vec![spare], "probed exactly once, the target");
    let writes = s.writes(&u, &staged, &f.view(5)).expect("writes");
    let w = writes
        .iter()
        .find(|w| w.key.record == staged.receipt.record_id)
        .expect("the lost row is written");
    assert_eq!(w.expected, u.rows[lost].revision);
    let p = &w.next.placements;
    assert_eq!(p.len(), 1, "the lost placement swapped, never added beside");
    assert_eq!(p[0].node_id, spare.to_vec());
    assert_eq!(p[0].pool_id, staged.target.pool.to_vec());
    assert_eq!(
        p[0].placement_generation, u.rows[lost].row.placements[0].placement_generation,
        "the placement generation is kept"
    );
    assert_eq!(writes.len(), 6, "field 16 changes on every row");
    let mut after = u.clone();
    apply(&mut after, &writes);
    assert_eq!(spread(&b, &after), vec![2, 2, 2], "2, 2, 2 as written");
    for r in &after.rows {
        assert_eq!(r.row.coverage, Some(server_coverage(false, 3)), "field 16");
        assert_eq!(r.row.stripe.as_ref().unwrap().member_count, 6);
    }
    // PRESERVE: below the stripe floor, one write and no field 16
    let low = s.writes(&u, &staged, &f.view(4)).unwrap();
    assert_eq!(low.len(), 1);
    assert_eq!(low[0].next.coverage, None);
    assert_eq!(low[0].next.stripe, u.rows[lost].row.stripe);
}

/// ALLOW (DESIGN §3.7 step 4 (a): "a new server first"): a fifth server's node joined after the PUT. The node holding
/// DATA members 2 and 3 is lost; the owner rebuilds them one step at a time (each from 4 live members), the first onto
/// the NEW server (never a survivor's spare while a new server exists), the second within the caps; each staged member
/// is SHA-256-equal to its original. The stripe as written is 2, 2, 1, 1 on 4 servers again, field 16 says 4 distinct,
/// tolerating 1.
#[test]
fn s432_s6e_allow_lost_data_members_rebuild_a_new_server_first() {
    let b = bed6("s6e-new", true);
    let lost_node = b.holder_of(2);
    assert_ne!(lost_node, COORD);
    let lost = b.members_on(lost_node);
    assert_eq!(
        lost,
        vec![2, 3],
        "harness: one node holds data members 2 and 3"
    );
    let originals: Vec<Vec<u8>> = lost
        .iter()
        .map(|i| read_member(&b.rt, b.node_of(lost_node), &b.receipts[*i]))
        .collect();
    let f = b.lose(lost_node);
    let mut u = b.unit();
    let s = step(b.io(ctx()));
    let srt = step_rt();
    let mut targets = Vec::new();
    while s.applies(&u, &f.view(5)) {
        let v = f.view(5);
        let staged = srt.block_on(s.stage(&u, &v)).expect("staged");
        let k = lost.iter().position(|i| *i == staged.member).unwrap();
        let back = read_member(
            &b.rt,
            b.node_of(*staged.target.node.as_bytes()),
            &staged.receipt,
        );
        assert_eq!(
            sha(&back),
            sha(&originals[k]),
            "member {} sha256-equal",
            staged.member
        );
        s.recheck(&u, &staged, &f.view(5))
            .expect("re-check and confirm");
        assert_eq!(b.probes(), vec![*staged.target.node.as_bytes()]);
        let writes = s.writes(&u, &staged, &f.view(5)).unwrap();
        apply(&mut u, &writes);
        targets.push(*staged.target.node.as_bytes());
        assert!(targets.len() <= 2, "{targets:?}");
    }
    assert_eq!(targets.len(), 2, "both lost members rebuilt");
    assert_eq!(
        targets[0], SPARE5,
        "a new server is preferred over a survivor's spare"
    );
    assert_eq!(spread(&b, &u), vec![1, 1, 2, 2]);
    for r in &u.rows {
        assert_eq!(r.row.coverage, Some(server_coverage(false, 4)));
    }
}

/// How a lost (protection-absent) node shows in the topology snapshot of a rebuild's views.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Shown {
    /// (a) still a ready Member, its pools Active (the bed's own snapshot).
    AsIs,
    /// (b) its instance not ready.
    NotReady,
    /// (c) released: its lifecycle `Removed`.
    Released,
    /// (c) fenced: its lifecycle `Fenced`.
    Fenced,
    /// (d) its placement epoch moved between the pass and the commit (the pass saw the old one).
    EpochMoved,
    /// (e) its pools not Active (Failed).
    PoolsDown,
    /// (f) (#4127 review M1, XO MAJOR) gone from the snapshot: neither the node nor its pools are named, so its server
    /// is unknown.
    Forgotten,
    /// (f') only the LAST node of the lost list is gone from the snapshot (the others shown as they are): two lost, the
    /// second one's node missing (the caller orders the list so the forgotten node holds the higher member).
    SecondForgotten,
}

const SHOWN: [Shown; 8] = [
    Shown::AsIs,
    Shown::NotReady,
    Shown::Released,
    Shown::Fenced,
    Shown::EpochMoved,
    Shown::PoolsDown,
    Shown::Forgotten,
    Shown::SecondForgotten,
];

impl Facts {
    /// These facts with every node of `lost` shown as `how`; `commit` is the transaction's (fresh) view, else the
    /// pass's.
    fn shown(&self, lost: &[[u8; 16]], how: Shown, commit: bool) -> Facts {
        let mut snapshot = self.snapshot.clone();
        for (j, n) in lost.iter().enumerate() {
            let n = node(*n);
            if how == Shown::Forgotten || (how == Shown::SecondForgotten && j + 1 == lost.len()) {
                snapshot.nodes.retain(|x| x.node != n);
                snapshot.pools.retain(|p| p.node != n);
                continue;
            }
            let v = snapshot.nodes.iter_mut().find(|x| x.node == n).unwrap();
            match how {
                Shown::AsIs => {}
                Shown::NotReady => v.instance_ready = false,
                Shown::Released => v.lifecycle = NodeLifecycle::Removed,
                Shown::Fenced => v.lifecycle = NodeLifecycle::Fenced,
                Shown::EpochMoved if commit => {
                    v.placement_epoch = v.placement_epoch.next().unwrap()
                }
                Shown::EpochMoved => {}
                Shown::PoolsDown => snapshot
                    .pools
                    .iter_mut()
                    .filter(|p| p.node == n)
                    .for_each(|p| p.state = PoolState::Failed),
                Shown::Forgotten | Shown::SecondForgotten => {}
            }
        }
        Facts {
            snapshot,
            live: self.live.clone(),
            absent: self.absent.clone(),
            eligible: self.eligible.clone(),
        }
    }
}

fn coverage_of(below_policy: bool, distinct: u32, tolerated: u32) -> ProtectionCoverage {
    ProtectionCoverage {
        below_policy,
        distinct_servers: distinct,
        tolerated_servers: tolerated,
        level: CoverageLevel::Server as i32,
    }
}

/// The member count per server of `unit`'s rows whose one placement is NOT on a node of `lost` (the members that hold
/// their bytes), from the bed's own server map (independent of the step's view).
fn holding_spread(b: &Bed6, unit: &Unit, lost: &[[u8; 16]]) -> BTreeMap<ServerId, usize> {
    let mut per: BTreeMap<ServerId, usize> = BTreeMap::new();
    for u in &unit.rows {
        let n: [u8; 16] = u.row.placements[0].node_id.as_slice().try_into().unwrap();
        if !lost.contains(&n) {
            *per.entry(b.c.server_of(&node(n))).or_default() += 1;
        }
    }
    per
}

/// M2 (#4088 review): a stripe that lost TWO members (on the nodes `lost`), the lost nodes shown as `how` in the views.
/// Both members must be rebuilt, one step each: each step's staged bytes SHA-256-equal to the original member's, the
/// commit-time re-check passing with exactly one probe of the target, the stripe as written within the caps, and field
/// 16 counting only the members that hold bytes (`first`: after the first step, `end`: after the second, each
/// `(below_policy, distinct, tolerated)`). `Err` names the first refusal (the evidence of a red variant).
fn two_lost(
    tag: &str,
    extra: bool,
    pick: impl Fn(&Bed6) -> Vec<[u8; 16]>,
    how: Shown,
    (first, end): ((bool, u32, u32), (bool, u32, u32)),
) -> Result<(), String> {
    let b = bed6(&format!("{tag}-{how:?}"), extra);
    let lost_nodes = pick(&b);
    let mut lost: Vec<usize> = lost_nodes.iter().flat_map(|n| b.members_on(*n)).collect();
    lost.sort_unstable();
    assert_eq!(lost.len(), 2, "harness: two members lost");
    let originals: BTreeMap<usize, Vec<u8>> = lost
        .iter()
        .map(|i| {
            (
                *i,
                read_member(&b.rt, b.node_of(b.holder_of(*i)), &b.receipts[*i]),
            )
        })
        .collect();
    let base = b.lose_all(&lost_nodes);
    let (pass, fresh) = (
        base.shown(&lost_nodes, how, false),
        base.shown(&lost_nodes, how, true),
    );
    let mut u = b.unit();
    let s = step(b.io(ctx()));
    let srt = step_rt();
    let mut done = Vec::new();
    for round in 0..2 {
        if !s.applies(&u, &pass.view(5)) {
            return Err(format!("{how:?} round {round}: applies refused"));
        }
        let v = pass.view(5);
        let staged = srt
            .block_on(s.stage(&u, &v))
            .map_err(|e| format!("{how:?} round {round}: stage refused: {:?}", e.code()))?;
        assert!(
            lost.contains(&staged.member) && !done.contains(&staged.member),
            "{how:?} round {round}: member {} rebuilt",
            staged.member
        );
        let t = *staged.target.node.as_bytes();
        assert!(t != COORD && !lost_nodes.contains(&t), "a live peer target");
        let back = read_member(&b.rt, b.node_of(t), &staged.receipt);
        assert_eq!(
            sha(&back),
            sha(&originals[&staged.member]),
            "{how:?} member {} sha256-equal to the original",
            staged.member
        );
        if let Err(e) = s.recheck(&u, &staged, &fresh.view(5)) {
            // the evidence: what the protection check says of the members as `staged.members` names them
            let why = crate::exec::ec::recheck_pieces(
                ProtectionPolicyId::Ec4p2Server1,
                &staged.members,
                &staged.selected_at,
                Some(&fresh.snapshot),
            );
            s.abandon(staged);
            return Err(format!(
                "{how:?} round {round}: commit-time re-check refused ({:?}); recheck_pieces over the members as \
                 staged: {why:?}",
                e.code()
            ));
        }
        assert_eq!(
            b.probes(),
            vec![t],
            "{how:?}: probed exactly once, the target"
        );
        let writes = s.writes(&u, &staged, &fresh.view(5)).unwrap();
        apply(&mut u, &writes);
        done.push(staged.member);
        // SEAM-11 INV-TOP-08: the stripe as written within the caps (every member, the lost one where it still is)
        assert!(
            spread(&b, &u).iter().all(|n| *n <= 2),
            "{how:?}: {:?}",
            spread(&b, &u)
        );
        // SEAM-03 INV-MD-38: field 16 counts only the members holding bytes, never overstates
        let holding = holding_spread(&b, &u, &lost_nodes);
        let want = if round == 0 { first } else { end };
        for r in &u.rows {
            let c = r.row.coverage.clone().unwrap();
            assert_eq!(
                c,
                coverage_of(want.0, want.1, want.2),
                "{how:?} round {round}: field 16"
            );
            assert_eq!(
                usize::try_from(c.distinct_servers).unwrap(),
                holding.len(),
                "{how:?}: distinct = the holding servers"
            );
            assert_eq!(
                c.below_policy,
                holding.values().sum::<usize>() < 6 || c.tolerated_servers < 1,
                "{how:?}: below policy while a member is missing"
            );
        }
    }
    assert!(!s.applies(&u, &pass.view(5)), "{how:?}: nothing left");
    // every member live: each row's one placement on a live node
    for r in &u.rows {
        let n: [u8; 16] = r.row.placements[0].node_id.as_slice().try_into().unwrap();
        assert!(pass.live.contains(&node(n)) && !lost_nodes.contains(&n));
    }
    Ok(())
}

/// Runs [`two_lost`] for every [`SHOWN`] variant and fails listing every red one.
fn two_lost_all(
    tag: &str,
    extra: bool,
    pick: impl Fn(&Bed6) -> Vec<[u8; 16]> + Copy,
    want: ((bool, u32, u32), (bool, u32, u32)),
) {
    let red: Vec<String> = SHOWN
        .iter()
        .filter_map(|how| two_lost(tag, extra, pick, *how, want).err())
        .collect();
    assert!(red.is_empty(), "red variants:\n{}", red.join("\n"));
}

/// ALLOW (M2, the XO: a stripe that lost 2 members is the most exposed one): the node holding data members 2 and 3 (a
/// two-member server, the cap-2 case) is lost, no new server: the owner rebuilds both, one step each, onto the two
/// one-member survivors (2, 2, 2), whatever the lost node shows in the views (still a ready Member, not ready, released,
/// fenced, at a moved placement epoch, with failed pools, or gone from the snapshot). After the first step field 16 counts the 5 members that
/// hold bytes (3 servers, tolerating 0, below policy), after the second 2, 2, 2 (3, tolerating 1).
#[test]
fn s432_s6e_allow_two_lost_on_one_server_rebuild_both_however_the_lost_node_shows() {
    two_lost_all(
        "s6e-2l1",
        false,
        |b| vec![b.holder_of(2)],
        ((true, 3, 0), (false, 3, 1)),
    );
}

/// ALLOW (M2, "a new server first"): as above with a fifth server's node: the first member goes to the NEW server
/// (field 16 then 4 servers, tolerating 0), the second within the caps (2, 2, 1, 1: 4 servers, tolerating 1).
#[test]
fn s432_s6e_allow_two_lost_on_one_server_rebuild_both_with_a_new_server() {
    two_lost_all(
        "s6e-2l1x",
        true,
        |b| vec![b.holder_of(2)],
        ((true, 4, 0), (false, 4, 1)),
    );
}

/// ALLOW (M2, two servers): the two one-member servers' nodes are lost (4 live members, exactly k), with a fifth
/// server's node: the first member goes to the new server (2, 2, 1: 3 servers, tolerating 0), the second onto its
/// other pool (2, 2, 2: 3 servers, tolerating 1), whatever the lost nodes show.
#[test]
fn s432_s6e_allow_two_lost_on_two_servers_rebuild_both() {
    two_lost_all(
        "s6e-2l2x",
        true,
        |b| {
            // the lower member's node first, so SecondForgotten forgets the higher member's (the M1 shape)
            let (x, y) = singles(b);
            vec![y, x]
        },
        ((true, 3, 0), (false, 3, 1)),
    );
}

/// ALLOW (#4127 review M1, XO MAJOR: S6e does not tick without it): two members lost on two servers, the SECOND lost
/// node gone from the snapshot (its server unknown), the first shown as it is. Re-protection must not sit idle: both
/// members are rebuilt, one step each, sha256-equal to the originals, within the caps, field 16 from the holding
/// members (2, 2, 1: 3 servers, tolerating 0; then 2, 2, 2: 3, tolerating 1). Before the fix the rebuild refused (the
/// other lost member's server unknown) while ConvertToCopies saw a rebuild target, so neither step acted.
#[test]
fn s432_s6e_allow_two_lost_the_second_node_missing_from_the_snapshot_rebuilds_both() {
    two_lost(
        "s6e-2l2f",
        true,
        |b| {
            // `singles` gives the higher member's node first: the LAST node of the list, the one forgotten, holds the
            // higher member, so the first lost member is shown as it is and a LATER one is gone (the M1 shape)
            let (x, y) = singles(b);
            vec![y, x]
        },
        Shown::SecondForgotten,
        ((true, 3, 0), (false, 3, 1)),
    )
    .unwrap();
}

/// DENY (M2's bound, SEAM-11 INV-TOP-41): with two members lost (the lost node released), the commit-time re-check
/// still covers every member that holds bytes: a LIVE member's placement epoch moved since the pass, or the target's
/// pool no longer Active, refuses before any probe, and the stage is abandoned. Only the other lost member is exempt.
#[test]
fn s432_s6e_deny_two_lost_a_live_member_or_the_target_failing_the_recheck_refuses() {
    for live_member in [true, false] {
        let b = bed6(&format!("s6e-2ld-{live_member}"), false);
        let lost_node = b.holder_of(2);
        let f = b
            .lose(lost_node)
            .shown(&[lost_node], Shown::Released, false);
        let u = b.unit();
        let s = step(b.io(ctx()));
        let srt = step_rt();
        let v = f.view(5);
        let staged = srt.block_on(s.stage(&u, &v)).expect("staged");
        let t = staged.target.node;
        let mut moved = f.shown(&[lost_node], Shown::Released, true);
        if live_member {
            let n = moved
                .snapshot
                .nodes
                .iter_mut()
                .find(|x| x.node == node(COORD))
                .unwrap();
            n.placement_epoch = n.placement_epoch.next().unwrap();
        } else {
            let pool = OpaquePoolRef::new(staged.target.pool);
            moved
                .snapshot
                .pools
                .iter_mut()
                .filter(|p| p.pool == pool)
                .for_each(|p| p.state = PoolState::Failed);
        }
        assert!(
            s.recheck(&u, &staged, &moved.view(5)).is_err(),
            "live member {live_member}: refused"
        );
        assert!(b.probes().is_empty(), "refused before any probe");
        // PRESERVE: the same staged rebuild passes against the view without the change
        s.recheck(
            &u,
            &staged,
            &f.shown(&[lost_node], Shown::Released, true).view(5),
        )
        .expect("the other lost member alone never refuses");
        assert_eq!(b.probes(), vec![*t.as_bytes()]);
        s.abandon(staged);
        assert_eq!(b.last_stage_state(*t.as_bytes()), Some(state::ABANDONED));
    }
}

/// DENY (SEAM-11 INV-TOP-41): the target's placement epoch moved between the pass and the commit: the re-check against
/// the fresh view refuses before any probe, and the stage is abandoned on the target. DENY (a receipt that does not
/// fit): a staged receipt naming another record, or another node, is never written.
#[test]
fn s432_s6e_deny_target_epoch_moved_or_a_foreign_receipt_writes_nothing() {
    let b = bed6("s6e-epoch", false);
    let (lost_node, spare) = singles(&b);
    let f = b.lose(lost_node);
    let u = b.unit();
    let s = step(b.io(ctx()));
    let srt = step_rt();
    let v = f.view(5);
    let mut staged = srt.block_on(s.stage(&u, &v)).expect("staged");
    assert_eq!(staged.target.node, node(spare));
    // a receipt for another record, then for another node: refused
    let own = staged.receipt.clone();
    staged.receipt.record_id = b.receipts[0].record_id;
    assert!(s.writes(&u, &staged, &f.view(5)).is_err(), "another record");
    staged.receipt = own.clone();
    staged.receipt.node = node(COORD);
    assert!(s.writes(&u, &staged, &f.view(5)).is_err(), "another node");
    staged.receipt = own;
    // the fresh view has the target at its next placement epoch
    let mut moved = Facts {
        snapshot: f.snapshot.clone(),
        live: f.live.clone(),
        absent: f.absent.clone(),
        eligible: f.eligible.clone(),
    };
    let t = moved
        .snapshot
        .nodes
        .iter_mut()
        .find(|x| x.node == node(spare))
        .unwrap();
    t.placement_epoch = t.placement_epoch.next().unwrap();
    assert!(s.recheck(&u, &staged, &moved.view(5)).is_err(), "refused");
    assert!(b.probes().is_empty(), "refused before any probe");
    assert_eq!(
        b.last_stage_state(spare),
        Some(state::DURABLE),
        "harness: still held"
    );
    s.abandon(staged);
    assert_eq!(
        b.last_stage_state(spare),
        Some(state::ABANDONED),
        "abandoned"
    );
}

/// DENY (#4068, the mirror of nv-stx7's pin form): the target's pin on the rebuilt record lapses before the commit
/// (its time ended): the record is no longer pinned (a sweep may take it), the commit-time confirm probes the target
/// exactly once and refuses, so the copy is never named by any write, and the stage is abandoned.
#[test]
fn s432_s6e_deny_pin_lapsed_before_commit_refuses_probed_once_and_abandons() {
    let b = bed6("s6e-pin", false);
    let (lost_node, spare) = singles(&b);
    let f = b.lose(lost_node);
    let u = b.unit();
    let s = step(b.io(ctx()));
    let srt = step_rt();
    let v = f.view(5);
    let staged = srt.block_on(s.stage(&u, &v)).expect("staged");
    let record = staged.receipt.record_id;
    assert!(b.pins_of(spare).is_pinned(record), "pinned from the stage");
    b.node_of(spare).target.expire_pins();
    assert!(!b.pins_of(spare).is_pinned(record), "the pin lapsed");
    assert!(
        s.recheck(&u, &staged, &f.view(5)).is_err(),
        "refused at commit"
    );
    assert_eq!(b.probes(), vec![spare], "probed exactly once");
    s.abandon(staged);
    assert_eq!(b.last_stage_state(spare), Some(state::ABANDONED));
}

/// DENY (SEAM-14 INV-AUZ-31, isolation): a rebuild whose fetches are minted from another namespace's context (of the
/// same tenant, or of another tenant) is refused by the holder (`IO_NOT_FOUND`, no window posted): no member is
/// staged anywhere. ALLOW beside it: the stripe's own namespace's rebuild fetches and stages.
#[test]
fn s432_s6e_isolation_another_namespaces_fetch_is_refused_and_nothing_is_staged() {
    let b = bed6("s6e-iso", false);
    let (lost_node, spare) = singles(&b);
    let f = b.lose(lost_node);
    let u = b.unit();
    let srt = step_rt();
    let enc = || BucketEncryptionSummary {
        id: tid(0x0E),
        mode: EncryptionSummary::None,
        security_domain: tid(0x0F),
    };
    for other in [
        ctx_for(
            NamespaceScope {
                tenant: ctx().scope().tenant,
                namespace: tid(0x03),
            },
            enc(),
        ),
        ctx_for(
            NamespaceScope {
                tenant: tid(0x05),
                namespace: tid(0x06),
            },
            enc(),
        ),
    ] {
        let s = step(b.io(other));
        let v = f.view(5);
        let e = srt.block_on(s.stage(&u, &v)).expect_err("refused");
        assert_eq!(e.code(), nv_stx_errors::io::IO_NOT_FOUND);
        let asked = std::mem::take(&mut *b.ledger.lock().unwrap());
        assert!(
            !asked.is_empty() && asked.iter().all(|a| !a.accepted && a.posted == 0),
            "{asked:?}"
        );
        assert!(b.wire.stages.lock().unwrap().is_empty(), "nothing staged");
    }
    let s = step(b.io(ctx()));
    let v = f.view(5);
    let staged = srt
        .block_on(s.stage(&u, &v))
        .expect("the own namespace's rebuild stages");
    assert_eq!(staged.target.node, node(spare));
    s.abandon(staged);
}
