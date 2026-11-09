//! D36 D9-3b: the PUT executor (`exec::put`; plan `PLANS/implementation/notes/D36-D9-3-put-admission-permit-plan.md`
//! §13.2, §13.3 and §21). A child of `exec::tests`, so every stream is admitted by the real `admit` over D9-3a's
//! fixtures (kernel `test-doubles`) and verified by the real `capability::verify` and `reverify_publish`.
//!
//! Oracles come from outside the product: the permit tags, the MAC input and the ETags are
//! `tools/fixture-ref/d93_put_permit_ref.py`'s (`tests/vectors/put-permit-v1.txt`, Python `hmac`/`hashlib`); the
//! zero-length digests are the FIPS 180-2 and RFC 1321 constants; the interim code's kind and retry are read from
//! `schemas/errors/dm.v1.toml` and SEAM-20 §3.6's `TR_PERMIT_MISMATCH` row.
//!
//! The store double answers each record with a receipt; the `Publish` double records every publication and every
//! marker read (with its scope) and answers as scripted. Every DENY is paired with a PRESERVE on the same fixture.
//!
//! GOAWAY. A received GOAWAY's drain budget is enforced in `nv-stx-rpc`'s session machine, which D9-3b does not change
//! and which D9-4 wires to `PutExec`. Here, after a GOAWAY with reason DRAIN, a re-run inside the budget publishes (the
//! drain stops new admissions, never the session key); after the session closes, its key is gone and a re-run fails
//! step 2 (the teardown DENY). Owed elsewhere and consumed here, never tested here: GOAWAY REVOKED drain budget 0:
//! the SEAM-08 0.15 §3.6 rule 11 in nv-stx-rpc `on_goaway`, lane nv-stx's SEAM-03 0.32 PR; D9-3b consumes it.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::cast_possible_truncation
)]

use super::*;

use std::cell::RefCell;
use std::future::Future;
use std::pin::pin;
use std::task::{Context, Poll, Waker};

use nv_stx_encoded_store::receipt::DurabilityReceipt;
use nv_stx_encoded_store::store::{
    EncodedRecord, EncodedStore, ReadRequest, SegmentRef, StoreOps, StoreScope, WriteBatch,
};
use nv_stx_errors::{Effect, ErrorKind, NvStxError, ReconcileRef, io};
use nv_stx_format::desc::{FlushProfile, Qualification};
use nv_stx_format::locator::RecordLocatorV1;
use nv_stx_object_io::pipeline::engine::{EngineLimits, PutRequest};
use nv_stx_object_io::pipeline::multipart::{PartCommitRequest, PartOutcome};
use nv_stx_object_io::pipeline::publication::{GateFacts, PublishOutcome, PublishRequest};
use nv_stx_rpc::exec::server::{PutState, Timeouts};
use nv_stx_rpc::exec::{CANCEL_CLIENT_ABORT, DIGEST_SHA256};
use nv_stx_rpc::permit::{PERMIT_ALG_HMAC_SHA256, permit_mac_input, sign_permit};
use nv_stx_types::ArtifactDigest;
use nv_stx_types::id::{
    AllocationId, BucketId, CommitId, IdEntropy, InternalGenerationId, NodeId, RecordId,
    ScopedCapabilityId,
};

use crate::exec::put::{
    Outcome, PERMIT_MISMATCH_INTERIM, Publish, PutAnswer, PutCheck, PutExec, PutRefused, Reconciled,
};

const PERMIT_VECTORS: &str = include_str!("../../tests/vectors/put-permit-v1.txt");
/// FIPS 180-2: SHA-256 of the empty message.
const SHA256_EMPTY: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
/// FIPS 180-2 Appendix B.1: SHA-256 ("abc").
const SHA256_ABC: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
/// RFC 1321 §A.5: MD5 ("") .
const MD5_EMPTY: &str = "d41d8cd98f00b204e9800998ecf8427e";
/// The caller's `Last-Modified` time (D9-4 reads it from SEAM-06 trusted time; `PutExec` reads no clock).
const LAST_MODIFIED_NS: i64 = 1_762_000_000_000_000_000;

fn pv(name: &str) -> Vec<u8> {
    let hex = PERMIT_VECTORS
        .lines()
        .find_map(|l| l.strip_prefix(&format!("{name}=")))
        .unwrap_or_else(|| panic!("no vector {name}"));
    unhex(hex)
}

fn unhex(hex: &str) -> Vec<u8> {
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect()
}

fn block_on<F: Future>(f: F) -> F::Output {
    let mut f = pin!(f);
    let mut cx = Context::from_waker(Waker::noop());
    loop {
        if let Poll::Ready(v) = f.as_mut().poll(&mut cx) {
            return v;
        }
    }
}

// ---- doubles --------------------------------------------------------------------------------------------------------

/// Deterministic entropy: each draw is 16 copies of the next byte, from `first` (0xC1: commit C1, manifest C2, staging
/// lease C3, then the records), so the permits the oracle signed bind this stream's commit.
struct Seq(u8);

impl IdEntropy for Seq {
    fn fill(&mut self, out: &mut [u8; 16]) -> Result<(), DomainError> {
        *out = [self.0; 16];
        self.0 = self.0.wrapping_add(1);
        Ok(())
    }
}

/// Entropy that always fails.
struct Dry;

impl IdEntropy for Dry {
    fn fill(&mut self, _: &mut [u8; 16]) -> Result<(), DomainError> {
        Err(DomainError::InvalidId)
    }
}

/// One record the store wrote: its id, its payload and its staging lease.
type Written = (RecordId, Vec<u8>, [u8; 16]);

/// Records every payload written and answers each record with a receipt (`EncodedStore` is `Sync`, hence the mutex).
#[derive(Default)]
struct MemStore {
    written: Mutex<Vec<Written>>,
    /// BENCH ARM (A): the OBJECT_META TLV value (type 0x0008) of each record that carries one, with its record ID.
    metas: Mutex<Vec<(RecordId, Vec<u8>)>>,
}

impl EncodedStore for MemStore {
    async fn write_records(
        &self,
        scope: &StoreScope,
        batch: WriteBatch<'_>,
    ) -> Result<Vec<DurabilityReceipt>, NvStxError> {
        let mut w = self.written.lock().unwrap();
        let mut out = Vec::new();
        for r in batch.records {
            let n = w.len() as u64;
            w.push((r.record_id, r.payload.to_vec(), *r.staging_lease.as_bytes()));
            if let Some(t) = r.tlvs.iter().find(|t| t.typ == 0x0008) {
                self.metas
                    .lock()
                    .unwrap()
                    .push((r.record_id, t.value.clone()));
            }
            out.push(DurabilityReceipt {
                receipt_version: 1,
                record_id: r.record_id,
                tenant: scope.tenant,
                namespace: scope.namespace,
                security_domain: r.security_domain,
                node: NodeId::from_bytes([8; 16]).unwrap(),
                locator: RecordLocatorV1 {
                    span_len: 8192,
                    offset: (n + 1) * 8192,
                    segment_generation: 1,
                    pool_id: [0x31; 16],
                    allocation_id: *scope.allocation.as_bytes(),
                    segment_id: [0x33; 16],
                    prefix_crc: 7,
                },
                allocation_generation: scope.allocation_generation,
                logical_length: r.logical_length,
                stored_length: r.logical_length,
                prefix_crc32c: 1,
                payload_crc32c: 2,
                representation: r.representation,
                flush_profile: FlushProfile::XfsBufferedFdatasync,
                qualification: Qualification::DevelopmentOnly,
                sync_seq: n + 1,
                writer_epoch: scope.writer_epoch.unwrap(),
                staging_lease_id: r.staging_lease,
                provider_digest: ArtifactDigest::from_cbe([0x42; 32]),
                scope_capability: scope.capability,
            });
        }
        Ok(out)
    }

    async fn read_record<'b>(
        &self,
        _: &StoreScope,
        _: ReadRequest,
        _: &'b mut [u8],
    ) -> Result<EncodedRecord<&'b mut [u8]>, NvStxError> {
        Err(NvStxError::builder(err::ERR_UNSUPPORTED).build())
    }
}

/// What a marker read answers when the publication was ambiguous.
#[derive(Clone, Copy, Debug)]
enum Mark {
    Committed,
    /// A committed version at the generation whose `commit_id` is another stream's.
    OtherCommit,
    Abandoned,
    /// D9 S1.13: the reconcile found no marker and wrote `Abandoned` itself.
    Withdrawn,
    Absent,
    ReadFails,
}

/// How the publisher answers.
#[derive(Clone, Copy, Debug)]
enum Then {
    Commit,
    Fail(ErrorCode),
    Ambiguous(Mark),
    /// `Ok` naming another commit.
    OkOtherCommit,
}

/// One publication as the publisher saw it.
#[derive(Debug)]
struct Seen {
    generation: InternalGenerationId,
    commit: CommitId,
    manifest: [u8; 16],
    digest: [u8; 32],
    len: u64,
    etag: Vec<u8>,
    placement: u64,
    committed_at_ns: i64,
    records: Vec<RecordId>,
    leases: Vec<[u8; 16]>,
    /// B4: the inline body publication received.
    inline: Option<Vec<u8>>,
    /// WP-D2-02 slice 2: the metadata the version stores.
    metadata: nv_stx_object_io::pipeline::engine::PutMetadata,
}

/// One marker read: the scope, bucket, key and generation it was made under, and the commit it asked about.
type Read = (
    NamespaceScope,
    BucketId,
    Vec<u8>,
    InternalGenerationId,
    CommitId,
);

struct Pub {
    then: Then,
    seen: RefCell<Vec<Seen>>,
    reads: RefCell<Vec<Read>>,
    committed: RefCell<Vec<CommitId>>,
    /// (WP-D0-13 task 6 PR-2) When set, whether each publication's lease was held live while it ran.
    live: Option<std::rc::Rc<nv_stx_object_io::pipeline::reclaim::LiveLeases>>,
    live_at_publish: RefCell<Vec<bool>>,
    /// The D36 fold: what each publication attempt read (the BucketRecord, NsPolicy stripe 0), in attempt order. A
    /// request with a gate runs it once per entry, as the real attempt loop does: every entry but the last stands for
    /// an attempt that then conflicted (rolled back, nothing written), and a refusal ends the publication there.
    attempts: RefCell<Vec<Attempt>>,
    /// Gate runs so far.
    gate_runs: core::cell::Cell<usize>,
    /// (WP-D2-03 task 4, Q3 (b)) `gate_facts` reads so far: each answers with the first attempt's reads, and with no
    /// attempt the read fails.
    facts_reads: core::cell::Cell<usize>,
}

/// One publication attempt's reads, as `GateFacts` borrows them.
type Attempt = (
    Option<nv_stx_metadata::records::policy_state::BucketRecord>,
    Option<nv_stx_metadata::records::publication::PolicyStripe>,
);

/// The attempt facts a `Pub` starts with: the bed fixture's records (bucket Active, stripe 0 at 4), one attempt.
fn default_attempts() -> Vec<Attempt> {
    #[cfg(feature = "bed-config-source")]
    {
        use crate::exec::tests::bed_view;
        vec![(
            Some(bed_view::bucket_record(
                nv_stx_metadata::records::policy_state::BucketState::Active,
            )),
            Some(bed_view::stripe0(4)),
        )]
    }
    #[cfg(not(feature = "bed-config-source"))]
    Vec::new()
}

fn other_commit() -> CommitId {
    CommitId::from_bytes([0xEE; 16]).unwrap()
}

/// What the real publication returns for an ambiguous commit: effect `unknown` with the commit that resolves it
/// (SEAM-20 INV-ERR-13; the builder refuses an `unknown` effect without one).
fn ambiguous(commit_id: CommitId) -> NvStxError {
    NvStxError::builder(io::IO_COMMIT_AMBIGUOUS)
        .effect(Effect::Unknown)
        .reconcile(ReconcileRef::Commit {
            commit_id: u128::from_be_bytes(*commit_id.as_bytes()),
        })
        .build()
}

impl Pub {
    fn new(then: Then) -> Self {
        Self {
            then,
            seen: RefCell::new(Vec::new()),
            reads: RefCell::new(Vec::new()),
            committed: RefCell::new(Vec::new()),
            live: None,
            live_at_publish: RefCell::new(Vec::new()),
            attempts: RefCell::new(default_attempts()),
            gate_runs: core::cell::Cell::new(0),
            facts_reads: core::cell::Cell::new(0),
        }
    }

    /// With the attempts' reads `attempts` (see [`Pub::attempts`]).
    fn with_attempts(self, attempts: Vec<Attempt>) -> Self {
        *self.attempts.borrow_mut() = attempts;
        self
    }

    fn count(&self) -> usize {
        self.seen.borrow().len()
    }

    fn committed(&self, c: CommitId) -> bool {
        self.committed.borrow().contains(&c)
    }
}

impl Publish for Pub {
    async fn publish(&self, req: &PublishRequest<'_>) -> Result<PublishOutcome, NvStxError> {
        // object-io's own rule: no gate with chunks (ERR_INTERNAL before any transaction, publication.rs)
        if req.gate.is_some() && !req.chunks.is_empty() {
            return Err(NvStxError::builder(nv_stx_errors::err::ERR_INTERNAL).build());
        }
        // the D36 fold: the gate runs in each attempt before its first write; a refusal publishes nothing
        if let Some(gate) = req.gate {
            let attempts = self.attempts.borrow();
            assert!(!attempts.is_empty(), "a gated publication needs attempts");
            for (bucket, stripe0) in attempts.iter() {
                self.gate_runs.set(self.gate_runs.get() + 1);
                gate.admit(&GateFacts {
                    bucket: bucket.as_ref(),
                    policy_stripe0: stripe0.as_ref(),
                })?;
            }
        }
        if let Some(live) = &self.live {
            self.live_at_publish.borrow_mut().extend(
                req.receipts
                    .iter()
                    .map(|r| live.is_live(r.staging_lease_id)),
            );
        }
        self.seen.borrow_mut().push(Seen {
            generation: req.put.generation,
            commit: req.commit_id,
            manifest: *req.manifest_id.as_bytes(),
            digest: *req.verdict.digest(),
            len: req.verdict.actual_len(),
            etag: req.etag.clone(),
            placement: req.placement_generation,
            committed_at_ns: req.committed_at_ns,
            records: req.receipts.iter().map(|r| r.record_id).collect(),
            leases: req
                .receipts
                .iter()
                .map(|r| *r.staging_lease_id.as_bytes())
                .collect(),
            inline: req.inline.map(|b| b.bytes().to_vec()),
            metadata: req.put.metadata.clone(),
        });
        let ok = |commit_id| PublishOutcome {
            generation: req.put.generation,
            version_seq: 1,
            commit_id,
            commit_ts: 7,
            superseded: None,
            audit: Some(nv_stx_metadata::authority::OutboxPosition {
                partition: 3,
                commit_order: 1,
            }),
        };
        match self.then {
            Then::Commit => {
                self.committed.borrow_mut().push(req.commit_id);
                Ok(ok(req.commit_id))
            }
            Then::OkOtherCommit => Ok(ok(other_commit())),
            Then::Fail(c) => Err(NvStxError::builder(c).build()),
            Then::Ambiguous(m) => {
                if matches!(m, Mark::Committed) {
                    self.committed.borrow_mut().push(req.commit_id);
                }
                Err(ambiguous(req.commit_id))
            }
        }
    }

    async fn reconcile(
        &self,
        ctx: &RequestContext,
        put: &PutRequest,
        commit_id: CommitId,
    ) -> Result<Reconciled, NvStxError> {
        self.reads.borrow_mut().push((
            *ctx.scope(),
            put.bucket,
            put.key.as_bytes().to_vec(),
            put.generation,
            commit_id,
        ));
        let committed = |version_commit| Reconciled::Committed {
            version_commit,
            generation: put.generation,
            version_seq: 1,
            commit_ts: 7,
        };
        let mark = match self.then {
            Then::Ambiguous(m) => m,
            _ if self.committed(commit_id) => Mark::Committed,
            _ => Mark::Absent,
        };
        match mark {
            Mark::Committed if self.committed(commit_id) => Ok(committed(commit_id)),
            Mark::Committed | Mark::Absent => Ok(Reconciled::Absent),
            Mark::OtherCommit => Ok(committed(other_commit())),
            Mark::Abandoned => Ok(Reconciled::Abandoned),
            Mark::Withdrawn => Ok(Reconciled::Withdrawn),
            Mark::ReadFails => Err(NvStxError::builder(md::MD_AUTHORITY_UNAVAILABLE).build()),
        }
    }

    async fn gate_facts(
        &self,
        _: &nv_stx_types::context::RequestContext,
        _: nv_stx_types::id::BucketId,
    ) -> Result<super::put::GateRead, NvStxError> {
        self.facts_reads.set(self.facts_reads.get() + 1);
        self.attempts
            .borrow()
            .first()
            .cloned()
            .ok_or_else(|| NvStxError::builder(md::MD_AUTHORITY_UNAVAILABLE).build())
    }
}

// ---- fixtures -------------------------------------------------------------------------------------------------------

type Put<'s> = PutExec<'s, MemStore, Seq>;

/// The session peer's verified HELLO instance, the only issuer a permit may name (the oracle's 0x29 at generation 1).
fn lb_peer() -> proto::InstanceRef {
    proto::InstanceRef {
        instance_id: raw(0x29).to_vec(),
        generation: 1,
    }
}

/// Namespace A's write scope on its allocation.
fn store_scope() -> StoreScope {
    StoreScope {
        capability: ScopedCapabilityId::from_bytes(raw(CAP)).unwrap(),
        tenant: tid(0x01),
        namespace: tid(A),
        allocation: AllocationId::from_bytes([0x21; 16]).unwrap(),
        allocation_generation: 1,
        ops: StoreOps::WRITE,
        writer_epoch: Some(1),
    }
}

fn cap(n: u8) -> ScopedCapabilityId {
    ScopedCapabilityId::from_bytes(raw(n)).unwrap()
}

/// Admits a PUT of `len` bytes presenting `token` on route attempt `attempt` at 1 ms, and accepts it.
fn open_with<'s>(
    fx: &mut Fx,
    store: &'s MemStore,
    token: Vec<u8>,
    len: u64,
    attempt: u32,
    entropy: Seq,
) -> Put<'s> {
    let g = reserve_write(fx, A, attempt);
    let mut env = put_with(A, &lb_put_claim(A), token, GEN, Some(len), g);
    set_attempt(&mut env, attempt);
    let a = admitted(fx.admit(&env, fx.at(1)));
    accept(fx, a, store, entropy)
}

fn accept<'s>(fx: &Fx, a: Admitted, store: &'s MemStore, entropy: Seq) -> Put<'s> {
    accept_limits(fx, a, store, entropy, &RECORD_PATH)
}

/// The server's limits with B4's inline bodies off: every body is written as records, the path these tests watch.
const RECORD_PATH: EngineLimits = EngineLimits {
    inline_max: 0,
    ..EngineLimits::DEFAULT
};

fn accept_limits<'s>(
    fx: &Fx,
    a: Admitted,
    store: &'s MemStore,
    entropy: Seq,
    limits: &EngineLimits,
) -> Put<'s> {
    PutExec::accept(
        &fx.s,
        a,
        store,
        store_scope(),
        lb_peer(),
        Timeouts::default(),
        limits,
        entropy,
        fx.at(1),
    )
    .unwrap()
}

/// The standard stream: token-put-stage-a, `len` bytes, the first draw (execution 1, commit C1).
fn open<'s>(fx: &mut Fx, store: &'s MemStore, len: u64) -> Put<'s> {
    open_with(fx, store, v("token-put-stage-a"), len, 1, Seq(0xC1))
}

/// One window of `bytes` (none for an empty body), then `StreamEnd`.
fn send(fx: &Fx, put: &mut Put<'_>, bytes: &[u8]) {
    if !bytes.is_empty() {
        let w = px::WindowPosted {
            seq: 0,
            logical_offset: 0,
            len: bytes.len() as u32,
            ..px::WindowPosted::default()
        };
        block_on(put.window(&fx.s, &w, bytes, fx.at(2))).unwrap();
    }
    let e = px::StreamEnd {
        total_len: bytes.len() as u64,
    };
    put.stream_end(&fx.s, &e, fx.at(2)).unwrap();
}

/// The oracle's permit (`d93_put_permit_ref.py` `mac_input`) for `len` bytes with these digests and tag.
fn permit(len: u64, sha256: Vec<u8>, md5: Vec<u8>, tag: Vec<u8>) -> px::FinalValidationPermit {
    px::FinalValidationPermit {
        permit_id: vec![0xD1; 16],
        tenant: raw(0x01).to_vec(),
        namespace: raw(A).to_vec(),
        target: Some(px::PermitTarget {
            kind: Some(px::permit_target::Kind::Put(px::PermitPut {
                commit_id: vec![0xC1; 16],
            })),
        }),
        exec: Some(px::ExecutionRef {
            worker: raw(0x28).to_vec(),
            instance_generation: 3,
            execution_generation: 1,
        }),
        actual_len: len,
        digest: Some(px::Digest {
            alg: DIGEST_SHA256,
            value: sha256,
        }),
        content_md5: md5,
        checksums: vec![],
        validated: 0,
        issuer: Some(lb_peer()),
        auth: Some(px::PermitAuth {
            alg: PERMIT_ALG_HMAC_SHA256,
            key_ref: vec![0x60; 16],
            value: tag,
            key_generation: 7,
        }),
    }
}

fn permit_abc() -> px::FinalValidationPermit {
    permit(3, pv("sha256-abc"), pv("md5-abc"), pv("permit-abc-tag"))
}

fn audit_ok() -> px::AuditEvidence {
    px::AuditEvidence {
        required: false,
        persisted: vec![],
    }
}

fn run(fx: &Fx, put: &mut Put<'_>, p: &px::FinalValidationPermit, publisher: &Pub) -> PutAnswer {
    run_at(fx, put, p, publisher, fx.at(3))
}

fn run_at(
    fx: &Fx,
    put: &mut Put<'_>,
    p: &px::FinalValidationPermit,
    publisher: &Pub,
    at: Instant,
) -> PutAnswer {
    block_on(put.permit(
        &fx.s,
        fx.source(),
        p,
        audit_ok(),
        LAST_MODIFIED_NS,
        publisher,
        at,
    ))
}

#[track_caller]
fn completed(a: PutAnswer) -> px::Completed {
    match a {
        PutAnswer::Completed(c) => *c,
        other => panic!("not Completed: {other:?}"),
    }
}

#[track_caller]
fn refused(a: PutAnswer, check: PutCheck, status: RpcStatus, code: ErrorCode) -> PutRefused {
    match a {
        PutAnswer::Refused(r) => {
            assert_eq!(
                (r.check, r.status, r.error.code()),
                (check, status, code),
                "{r:?}"
            );
            // MED-B1 (a): only the step's own status and code are rendered
            let wire = r.to_response();
            assert_eq!(wire.status, status.to_wire());
            assert_eq!(wire.error.as_ref().map(|e| e.code), Some(code.get()));
            assert!(wire.body.is_none());
            r
        }
        other => panic!("not refused: {other:?}"),
    }
}

#[track_caller]
fn committed_put(c: &px::Completed) -> &px::CommittedOutcome {
    match c.outcome.as_ref().and_then(|o| o.kind.as_ref()) {
        Some(px::outcome::Kind::Committed(o)) => o,
        other => panic!("not Committed: {other:?}"),
    }
}

/// A stream that never publishes: nothing published, the candidate abandoned on `WorkerPut` and in `PutExec`.
#[track_caller]
fn nothing_published(put: &Put<'_>, publisher: &Pub) {
    assert_eq!(publisher.count(), 0, "publish was called");
    assert!(!publisher.committed(put.commit_id()));
    assert_eq!(put.state(), PutState::Abandoned);
    assert_eq!(put.outcome(), Outcome::Resolved);
}

// =====================================================================================================================
// §13.2 PRESERVE: the oracle permit publishes, once
// =====================================================================================================================

/// PRESERVE (CT-RPC-53 (c) / CT-IO-59, §13.2; M25's single-token PRESERVE): "abc" with the oracle permit publishes
/// once under `PutTarget.generation`, the verdict carries the engine's own digest and length, the ETag is the oracle's,
/// and `Completed` names the stream's commit. The permit frame carries no token: the re-run's MAC passes over the
/// admitted bytes. The signer and the oracle agree on the MAC input and the tag. After `Completed`, a late copy of the
/// permit is ignored (one publish) and the commit reads back as committed (MED-B1 (b)).
/// B4 PRESERVE: with the server's limits, "abc" is carried inline: nothing reaches the store, and publication receives
/// exactly the body (no record, no lease), under the same oracle permit and digest as the record path.
#[test]
fn put_abc_inline_writes_no_record_and_publishes_its_bytes() {
    let mut fx = Fx::std();
    let store = MemStore::default();
    let g = reserve_write(&mut fx, A, 1);
    let mut env = put_with(A, &lb_put_claim(A), v("token-put-stage-a"), GEN, Some(3), g);
    set_attempt(&mut env, 1);
    let a = admitted(fx.admit(&env, fx.at(1)));
    let mut put = accept_limits(&fx, a, &store, Seq(0xC1), &EngineLimits::DEFAULT);
    send(&fx, &mut put, b"abc");
    let publisher = Pub::new(Then::Commit);
    let c = completed(run(&fx, &mut put, &permit_abc(), &publisher));
    assert_eq!(committed_put(&c).internal_generation, raw(GEN).to_vec());
    assert!(
        store.written.lock().unwrap().is_empty(),
        "no record written"
    );
    let seen = publisher.seen.borrow();
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].inline.as_deref(), Some(&b"abc"[..]));
    assert!(seen[0].records.is_empty() && seen[0].leases.is_empty());
    assert_eq!(seen[0].digest.to_vec(), pv("sha256-abc"));
}

#[test]
fn put_abc_publishes_with_the_oracle_permit() {
    let mut fx = Fx::std();
    let store = MemStore::default();
    let mut put = open(&mut fx, &store, 3);
    let accepted = put.accepted();
    assert_eq!(accepted.commit_id, vec![0xC1; 16]);
    send(&fx, &mut put, b"abc");
    let p = permit_abc();
    // the signer and the independent oracle agree
    assert_eq!(permit_mac_input(&p).unwrap(), pv("permit-abc-mac-input"));
    let mut signed = p.clone();
    sign_permit(&mut signed, &permit_key()).unwrap();
    assert_eq!(signed.auth.as_ref().unwrap().value, pv("permit-abc-tag"));

    let publisher = Pub::new(Then::Commit);
    let c = completed(run(&fx, &mut put, &p, &publisher));
    let o = committed_put(&c);
    assert_eq!(o.internal_generation, raw(GEN).to_vec());
    // WP-D0-11 (e): the Completed names the publication's T1 audit record, at the outbox position the publication
    // returned, as a SEAM-18 AuditRef its own codec reads back
    let audit = c.audit.as_ref().unwrap();
    assert!(audit.required);
    let r = nv_stx_telemetry::audit::decode_audit_ref(&audit.persisted).unwrap();
    let stream = r.stream.as_ref().unwrap();
    assert_eq!(
        stream.stream_kind,
        nv_stx_telemetry::audit::proto::StreamKind::T1 as i32
    );
    assert_eq!(stream.partition, vec![0, 3]);
    assert!(matches!(
        r.position,
        Some(nv_stx_telemetry::audit::proto::audit_ref::Position::Outbox(ref at))
            if at.partition == 3 && at.commit_order == 1
    ));
    assert_eq!(o.commit_id, accepted.commit_id);
    assert_eq!(o.public_version_id, b"null".to_vec());
    assert_eq!(o.etag, pv("etag-abc"));
    assert_eq!(put.state(), PutState::Committed);
    assert_eq!(put.outcome(), Outcome::Resolved);

    let seen = publisher.seen.borrow();
    assert_eq!(seen.len(), 1);
    let s = &seen[0];
    assert_eq!(s.generation.as_bytes(), &raw(GEN));
    assert_eq!(s.commit.as_bytes().to_vec(), accepted.commit_id);
    assert_eq!(s.digest.to_vec(), pv("sha256-abc"));
    assert_eq!(s.len, 3);
    assert_eq!(s.etag, pv("etag-abc"));
    assert_eq!(s.placement, 1, "pins.placement");
    assert_eq!(
        s.committed_at_ns, LAST_MODIFIED_NS,
        "the caller's time, no clock read"
    );
    // the bytes stored are the body; generation, commit, manifest, lease and record IDs are pairwise distinct
    let written = store.written.lock().unwrap();
    assert_eq!(written.len(), 1);
    assert_eq!(written[0].1, b"abc".to_vec());
    assert_eq!(s.records, vec![written[0].0]);
    assert_eq!(s.leases, vec![[0xC3; 16]]);
    let ids = [
        *s.generation.as_bytes(),
        *s.commit.as_bytes(),
        s.manifest,
        s.leases[0],
        *s.records[0].as_bytes(),
    ];
    let distinct: std::collections::BTreeSet<_> = ids.iter().collect();
    assert_eq!(distinct.len(), ids.len(), "{ids:?}");
    drop(seen);

    // a late copy after Completed is ignored; still one publish
    assert!(matches!(
        run(&fx, &mut put, &p, &publisher),
        PutAnswer::Ignored
    ));
    assert_eq!(publisher.count(), 1);
    // the result reads back afterwards (MED-B1 (b))
    assert!(publisher.committed(put.commit_id()));
}

// =====================================================================================================================
// §13.2 DENY: Completed only after commit; the marker reconcile (step 5a)
// =====================================================================================================================

fn published_after(then: Then) -> (Fx, Pub, PutAnswer, Outcome, PutState, CommitId) {
    let mut fx = Fx::std();
    let store = MemStore::default();
    let publisher = Pub::new(then);
    let mut put = open(&mut fx, &store, 3);
    send(&fx, &mut put, b"abc");
    let a = run(&fx, &mut put, &permit_abc(), &publisher);
    let (outcome, state, commit) = (put.outcome(), put.state(), put.commit_id());
    drop(put);
    (fx, publisher, a, outcome, state, commit)
}

/// DENY (M9): a definite publisher error gives no `Completed`; the candidate is abandoned with the error's own
/// status (`MD_CONFLICT` is `overloaded`, so 23 `FAILED`, never 22).
#[test]
fn deny_publisher_error_no_completed() {
    let (_fx, publisher, a, outcome, state, _) = published_after(Then::Fail(md::MD_CONFLICT));
    refused(a, PutCheck::Publish, RpcStatus::Failed, md::MD_CONFLICT);
    assert_eq!(publisher.count(), 1);
    assert_eq!((outcome, state), (Outcome::Resolved, PutState::Abandoned));
}

/// DENY: `IO_GENERATION_EXISTS` gives 22 and abandons (a definite failure, nothing published).
#[test]
fn deny_generation_exists_abandons() {
    let (_fx, _publisher, a, outcome, state, _) =
        published_after(Then::Fail(io::IO_GENERATION_EXISTS));
    refused(
        a,
        PutCheck::Publish,
        RpcStatus::Internal,
        io::IO_GENERATION_EXISTS,
    );
    assert_eq!((outcome, state), (Outcome::Resolved, PutState::Abandoned));
}

#[track_caller]
fn still_unknown(a: PutAnswer, commit: CommitId) {
    let r = refused(
        a,
        PutCheck::Reconcile,
        RpcStatus::OutcomeUnknown,
        io::IO_COMMIT_AMBIGUOUS,
    );
    assert_eq!(r.error.effect(), Effect::Unknown);
    assert_eq!(
        r.error.reconcile(),
        Some(&ReconcileRef::Commit {
            commit_id: u128::from_be_bytes(*commit.as_bytes())
        })
    );
}

/// DENY (M9, M14b's red test): an ambiguous commit whose marker is absent stays unknown: 11, `IO_COMMIT_AMBIGUOUS`,
/// effect `unknown`, `ReconcileRef::Commit` naming the stream's commit; publish was called once and never replayed.
#[test]
fn deny_ambiguous_with_an_absent_marker_stays_unknown() {
    let (_fx, publisher, a, outcome, state, commit) =
        published_after(Then::Ambiguous(Mark::Absent));
    still_unknown(a, commit);
    assert_eq!(publisher.count(), 1);
    assert_eq!(publisher.reads.borrow().len(), 1);
    assert_eq!(outcome, Outcome::Publishing);
    assert_eq!(state, PutState::ReadyToPublish);
}

/// DENY: an ambiguous commit whose marker read fails is the same unknown answer, never a definite failure.
#[test]
fn deny_ambiguous_with_a_failed_marker_read_stays_unknown() {
    let (_fx, publisher, a, outcome, _, commit) = published_after(Then::Ambiguous(Mark::ReadFails));
    still_unknown(a, commit);
    assert_eq!(publisher.count(), 1);
    assert_eq!(outcome, Outcome::Publishing);
}

/// DENY (M14's second red test): an ambiguous commit whose marker says abandoned: no `Completed`, 22 +
/// `IO_CANDIDATE_ABANDONED` with effect `none`, and the candidate abandoned.
#[test]
fn deny_ambiguous_with_an_abandoned_marker() {
    let (_fx, publisher, a, outcome, state, _) = published_after(Then::Ambiguous(Mark::Abandoned));
    let r = refused(
        a,
        PutCheck::Reconcile,
        RpcStatus::Internal,
        io::IO_CANDIDATE_ABANDONED,
    );
    assert_eq!(r.error.effect(), Effect::None);
    assert_eq!(publisher.count(), 1);
    assert_eq!((outcome, state), (Outcome::Resolved, PutState::Abandoned));
}

/// D9 S1.13: an ambiguous commit the reconcile withdrew (no marker, `Abandoned` written by CAS) is the definite,
/// retryable answer of an unavailable store: AUTHORITY_UNAVAILABLE + `MD_QUORUM_UNAVAILABLE` (S3 503, never the 500 of
/// an unknown outcome), effect `none`, the candidate abandoned and publish never replayed.
#[test]
fn ambiguous_withdrawn_by_the_reconcile_is_a_retryable_503() {
    let (_fx, publisher, a, outcome, state, _) = published_after(Then::Ambiguous(Mark::Withdrawn));
    let r = refused(
        a,
        PutCheck::Reconcile,
        RpcStatus::AuthorityUnavailable,
        md::MD_QUORUM_UNAVAILABLE,
    );
    assert_eq!(r.error.effect(), Effect::None);
    assert_eq!(
        nv_stx_errors::map::s3::to_s3(&r.error, nv_stx_errors::map::s3::S3Resource::Object).http,
        503
    );
    assert_eq!(publisher.count(), 1);
    assert_eq!((outcome, state), (Outcome::Resolved, PutState::Abandoned));
}

/// PRESERVE (CT-IO-07, CT-ERR-19 unit parts; M14's red test, M14b's paired positive): an ambiguous commit whose marker
/// says committed with the stream's commit gives exactly one `Completed`, with no replay.
#[test]
fn preserve_ambiguous_reconciled_committed() {
    let (_fx, publisher, a, outcome, state, commit) =
        published_after(Then::Ambiguous(Mark::Committed));
    let c = completed(a);
    let o = committed_put(&c);
    assert_eq!(o.commit_id, commit.as_bytes().to_vec());
    assert_eq!(o.internal_generation, raw(GEN).to_vec());
    assert_eq!(publisher.count(), 1, "never replayed");
    assert_eq!((outcome, state), (Outcome::Resolved, PutState::Committed));
}

/// DENY (F5): a committed version at the generation whose `commit_id` is not the stream's is never this stream's
/// success: 22 + `IO_INTEGRITY_FAILURE`, and the outcome stays open. The marker read used only the stream's scope,
/// bucket, key, generation and commit.
#[test]
fn deny_reconciled_version_of_another_commit() {
    let (_fx, publisher, a, outcome, _, commit) =
        published_after(Then::Ambiguous(Mark::OtherCommit));
    refused(
        a,
        PutCheck::Reconcile,
        RpcStatus::Internal,
        io::IO_INTEGRITY_FAILURE,
    );
    assert_eq!(outcome, Outcome::Publishing);
    let reads = publisher.reads.borrow();
    assert_eq!(
        *reads,
        vec![(
            ns(A),
            tid(BUCKET),
            KEY.to_vec(),
            InternalGenerationId::from_bytes(raw(GEN)).unwrap(),
            commit
        )]
    );
}

/// DENY (F5): a publish `Ok` naming another commit is never this stream's success.
#[test]
fn deny_publish_ok_for_another_commit() {
    let (_fx, _publisher, a, outcome, _, _) = published_after(Then::OkOtherCommit);
    refused(
        a,
        PutCheck::Publish,
        RpcStatus::Internal,
        io::IO_INTEGRITY_FAILURE,
    );
    assert_eq!(outcome, Outcome::Publishing);
}

/// DENY (D9): `audit.required` with no persisted evidence is refused before anything is published (count 0).
#[test]
fn deny_audit_required_without_evidence_publishes_nothing() {
    let mut fx = Fx::std();
    let store = MemStore::default();
    let publisher = Pub::new(Then::Commit);
    let mut put = open(&mut fx, &store, 3);
    send(&fx, &mut put, b"abc");
    let audit = px::AuditEvidence {
        required: true,
        persisted: vec![],
    };
    let a = block_on(put.permit(
        &fx.s,
        fx.source(),
        &permit_abc(),
        audit,
        LAST_MODIFIED_NS,
        &publisher,
        fx.at(3),
    ));
    refused(a, PutCheck::Audit, RpcStatus::Internal, err::ERR_INTERNAL);
    nothing_published(&put, &publisher);
}

/// DENY (D7): a stream dropped after its verdict and before `publish` publishes nothing; PRESERVE: the records it
/// wrote are durable (one receipt), and the prepared verdict was the engine's.
#[test]
fn deny_prepared_then_dropped_publishes_nothing() {
    let mut fx = Fx::std();
    let store = MemStore::default();
    let publisher = Pub::new(Then::Commit);
    let mut put = open(&mut fx, &store, 3);
    send(&fx, &mut put, b"abc");
    let prepared = put
        .prepare(&fx.s, fx.source(), &permit_abc(), fx.at(3))
        .unwrap();
    assert!(prepared.is_some());
    assert_eq!(put.state(), PutState::ReadyToPublish);
    drop(prepared);
    drop(put);
    assert_eq!(publisher.count(), 0);
    assert_eq!(store.written.lock().unwrap().len(), 1);
}

// =====================================================================================================================
// §13.3: the permit DENY table (each on the §13.2 fixture)
// =====================================================================================================================

#[track_caller]
fn deny_permit(
    edit: impl FnOnce(&mut px::FinalValidationPermit),
    check: PutCheck,
    status: RpcStatus,
    code: ErrorCode,
) {
    let mut fx = Fx::std();
    let store = MemStore::default();
    let publisher = Pub::new(Then::Commit);
    let mut put = open(&mut fx, &store, 3);
    send(&fx, &mut put, b"abc");
    let mut p = permit_abc();
    edit(&mut p);
    let r = refused(run(&fx, &mut put, &p, &publisher), check, status, code);
    assert!(!r.security_event);
    nothing_published(&put, &publisher);
}

fn auth(p: &mut px::FinalValidationPermit) -> &mut px::PermitAuth {
    p.auth.as_mut().unwrap()
}

fn other_key(key_ref: u8) -> PermitKey {
    PermitKey::new(
        [key_ref; 16],
        core::num::NonZeroU64::new(7).unwrap(),
        [0x6C; 32],
    )
}

/// DENY (M1's targets): fields only the MAC covers, and a wrong key under the session's `key_ref`: `Tag`, 15.
#[test]
fn deny_permit_mac_only_fields_and_wrong_key_bytes() {
    let tag = |e: fn(&mut px::FinalValidationPermit)| {
        deny_permit(
            e,
            PutCheck::Tag,
            RpcStatus::PermitMismatch,
            PERMIT_MISMATCH_INTERIM,
        )
    };
    tag(|p| sign_permit(p, &other_key(0x60)).unwrap());
    tag(|p| p.permit_id = vec![0xD2; 16]);
    tag(|p| p.content_md5[0] ^= 1);
    tag(|p| p.validated = 1);
    tag(|p| {
        p.checksums.push(px::ChecksumValue {
            algorithm: b"CRC32C".to_vec(),
            value: vec![0; 4],
        })
    });
}

/// DENY (M7a's targets): another session's key, a later key generation: `KeyUnknown`; `alg` 0 and 2: `Alg`.
#[test]
fn deny_permit_unknown_key_and_alg() {
    for e in [
        (|p: &mut px::FinalValidationPermit| sign_permit(p, &other_key(0x61)).unwrap())
            as fn(&mut px::FinalValidationPermit),
        |p| auth(p).key_generation = 8,
    ] {
        deny_permit(
            e,
            PutCheck::KeyUnknown,
            RpcStatus::PermitMismatch,
            PERMIT_MISMATCH_INTERIM,
        );
    }
    for e in [
        (|p: &mut px::FinalValidationPermit| auth(p).alg = 0) as fn(&mut px::FinalValidationPermit),
        |p| auth(p).alg = 2,
    ] {
        deny_permit(
            e,
            PutCheck::Alg,
            RpcStatus::PermitMismatch,
            PERMIT_MISMATCH_INTERIM,
        );
    }
}

/// DENY: a flipped tenant or namespace: 5 + `DM_OWNERSHIP`, `Binding`.
#[test]
fn deny_permit_scope() {
    for e in [
        (|p: &mut px::FinalValidationPermit| p.tenant = raw(0x09).to_vec())
            as fn(&mut px::FinalValidationPermit),
        |p| p.namespace = raw(B).to_vec(),
    ] {
        deny_permit(
            e,
            PutCheck::Binding,
            RpcStatus::NamespaceMismatch,
            dm::DM_OWNERSHIP,
        );
    }
}

/// DENY: the commit, each `exec` field, `actual_len`, and an issuer other than the session peer (or the peer at another
/// generation, F3): `Binding`, 15, before the MAC.
#[test]
fn deny_permit_binding_fields() {
    let rows: [fn(&mut px::FinalValidationPermit); 8] = [
        // bit 18: an alg-2 permit on a dispatch that declared SHA-256, under a valid MAC
        |p| {
            p.digest = Some(px::Digest {
                alg: nv_stx_rpc::exec::DIGEST_CRC32C,
                value: nv_stx_format::crc32c::crc32c(b"abc").to_be_bytes().to_vec(),
            });
            sign_permit(p, &permit_key()).unwrap();
        },
        |p| {
            p.target = Some(px::PermitTarget {
                kind: Some(px::permit_target::Kind::Put(px::PermitPut {
                    commit_id: vec![0xC2; 16],
                })),
            })
        },
        |p| p.exec.as_mut().unwrap().worker = raw(0x27).to_vec(),
        |p| p.exec.as_mut().unwrap().instance_generation = 4,
        |p| p.exec.as_mut().unwrap().execution_generation = 2,
        |p| p.actual_len = 4,
        |p| p.issuer.as_mut().unwrap().instance_id = raw(0x2A).to_vec(),
        |p| p.issuer.as_mut().unwrap().generation = 2,
    ];
    for e in rows {
        deny_permit(
            e,
            PutCheck::Binding,
            RpcStatus::PermitMismatch,
            PERMIT_MISMATCH_INTERIM,
        );
    }
}

/// An alg-2 (CRC-32C, SEAM-08 bit 18) PUT of 3 bytes: an unsigned `UNSIGNED-PAYLOAD` dispatch declaring
/// `digest_alg` 2 with bit 18 required, admitted on a session that negotiated it.
fn open_crc32c<'s>(fx: &mut Fx, store: &'s MemStore) -> Put<'s> {
    let g = reserve_write(fx, A, 1);
    let mut env = put(A, "token-put-stage-a", GEN, Some(3), g);
    let set = negotiated().with(Feature::PERMIT_CRC32C);
    env.required = Some(set.into());
    let d = dmut(&mut env);
    d.transport.as_mut().unwrap().digest_alg = nv_stx_rpc::exec::DIGEST_CRC32C;
    let ev = d.evidence.as_mut().unwrap();
    ev.method = b"PUT".to_vec();
    ev.signed_header_names
        .push(b"x-amz-content-sha256".to_vec());
    ev.signed_header_values.push(b"UNSIGNED-PAYLOAD".to_vec());
    let Ok(ExecRequest::Dispatch(d, kind)) = validate_envelope(&env, set) else {
        panic!("a valid alg-2 Dispatch");
    };
    let live = fx.live.clone();
    let source: AuthoritySource<'_> = live.as_deref().map(|l| l as &dyn ExecAuthority);
    let at = fx.at(1);
    let a = admitted(admit(&mut fx.s, source, &env, d, kind, at));
    assert_eq!(a.digest_alg, nv_stx_rpc::exec::DIGEST_CRC32C);
    accept(fx, a, store, Seq(0xC1))
}

/// Posts `windows` in order, each with its own CRC-32C (route_put's `window_ok` verified it), then `StreamEnd`.
fn send_windows(fx: &Fx, put: &mut Put<'_>, windows: &[&[u8]]) {
    let mut at = 0u64;
    for (seq, w) in windows.iter().enumerate() {
        let posted = px::WindowPosted {
            seq: seq as u32,
            logical_offset: at,
            len: w.len() as u32,
            crc32c: nv_stx_format::crc32c::crc32c(w),
            ..px::WindowPosted::default()
        };
        block_on(put.window(&fx.s, &posted, w, fx.at(2))).unwrap();
        at += w.len() as u64;
    }
    put.stream_end(&fx.s, &px::StreamEnd { total_len: at }, fx.at(2))
        .unwrap();
}

/// The lb's alg-2 permit for the bytes its validator decoded: `crc` = their CRC-32C, signed under the session key.
fn permit_crc32c(crc: u32) -> px::FinalValidationPermit {
    let mut p = permit_abc();
    p.digest = Some(px::Digest {
        alg: nv_stx_rpc::exec::DIGEST_CRC32C,
        value: crc.to_be_bytes().to_vec(),
    });
    sign_permit(&mut p, &permit_key()).unwrap();
    p
}

/// PRESERVE (bit 18): "abc" posted as "ab" + "c" with the lb's CRC-32C of "abc" commits once. The worker matched the
/// combine of its verified window CRCs, and the version's digest is still the engine's own SHA-256 of "abc".
/// DENY on the same fixture: the lb decoded "abc", but storage received the windows swapped ("c" + "ab"), a window
/// duplicated in place of another ("ab" + "a") or a changed byte ("ab" + "d"), each window with a correct CRC of its
/// own bytes: `OwnDigest`, 15, nothing published.
#[test]
fn crc32c_permit_matches_the_combined_window_crcs_and_refuses_reordered_or_changed_bytes() {
    let want = nv_stx_format::crc32c::crc32c(b"abc");
    let mut fx = Fx::std();
    let store = MemStore::default();
    let publisher = Pub::new(Then::Commit);
    let mut put = open_crc32c(&mut fx, &store);
    send_windows(&fx, &mut put, &[b"ab", b"c"]);
    let c = completed(run(&fx, &mut put, &permit_crc32c(want), &publisher));
    assert_eq!(committed_put(&c).commit_id, vec![0xC1; 16]);
    let seen = publisher.seen.borrow();
    assert_eq!(seen.len(), 1);
    // FIPS 180-2's SHA-256("abc"), the engine's own: an alg-2 permit never replaces what the version records
    assert_eq!(seen[0].digest.to_vec(), unhex(SHA256_ABC));
    assert_eq!(seen[0].len, 3);
    drop(seen);

    for windows in [&[&b"c"[..], b"ab"][..], &[b"ab", b"a"], &[b"ab", b"d"]] {
        let mut fx = Fx::std();
        let store = MemStore::default();
        let publisher = Pub::new(Then::Commit);
        let mut put = open_crc32c(&mut fx, &store);
        send_windows(&fx, &mut put, windows);
        refused(
            run(&fx, &mut put, &permit_crc32c(want), &publisher),
            PutCheck::OwnDigest,
            RpcStatus::PermitMismatch,
            PERMIT_MISMATCH_INTERIM,
        );
        nothing_published(&put, &publisher);
    }
}

/// DENY (bit 18): on an alg-2 dispatch, a SHA-256 permit (even the oracle's, for the right bytes) is a binding refusal:
/// the permit's algorithm is the dispatch's, never the permit's own choice.
#[test]
fn crc32c_dispatch_refuses_a_sha256_permit() {
    let mut fx = Fx::std();
    let store = MemStore::default();
    let publisher = Pub::new(Then::Commit);
    let mut put = open_crc32c(&mut fx, &store);
    send_windows(&fx, &mut put, &[b"abc"]);
    refused(
        run(&fx, &mut put, &permit_abc(), &publisher),
        PutCheck::Binding,
        RpcStatus::PermitMismatch,
        PERMIT_MISMATCH_INTERIM,
    );
    nothing_published(&put, &publisher);
}

/// DENY (M7b's target: `check` would move to `Verdict`): a digest that is not the worker's own under a valid MAC, both
/// re-signed and the oracle's permit for the bytes "abd": `OwnDigest`, 15.
#[test]
fn deny_permit_digest_not_the_workers_own() {
    let rows: [fn(&mut px::FinalValidationPermit); 2] = [
        |p| {
            p.digest.as_mut().unwrap().value[0] ^= 1;
            sign_permit(p, &permit_key()).unwrap();
        },
        |p| {
            *p = permit(
                3,
                pv("sha256-other"),
                pv("md5-other"),
                pv("permit-other-tag"),
            )
        },
    ];
    for e in rows {
        deny_permit(
            e,
            PutCheck::OwnDigest,
            RpcStatus::PermitMismatch,
            PERMIT_MISMATCH_INTERIM,
        );
    }
}

/// DENY (F1): a 15-byte `content_md5` is a malformed permit: 21 + `ERR_MALFORMED_MESSAGE`, `Malformed`, abandoned,
/// publish count 0.
#[test]
fn deny_a_short_content_md5_is_malformed() {
    deny_permit(
        |p| {
            p.content_md5.pop();
        },
        PutCheck::Malformed,
        RpcStatus::ProtocolViolation,
        err::ERR_MALFORMED_MESSAGE,
    );
}

/// DENY (M8's target): the same permit twice on one stream: the second reaches `WorkerPut`'s one-permit guard,
/// `Order` (21), and the candidate is abandoned; the first prepared verdict then publishes nothing.
#[test]
fn deny_the_same_permit_twice_on_one_stream() {
    let mut fx = Fx::std();
    let store = MemStore::default();
    let publisher = Pub::new(Then::Commit);
    let mut put = open(&mut fx, &store, 3);
    send(&fx, &mut put, b"abc");
    let first = put
        .prepare(&fx.s, fx.source(), &permit_abc(), fx.at(3))
        .unwrap()
        .unwrap();
    let again = put
        .prepare(&fx.s, fx.source(), &permit_abc(), fx.at(3))
        .unwrap_err();
    assert_eq!(
        (again.check, again.status, again.error.code()),
        (
            PutCheck::Order,
            RpcStatus::ProtocolViolation,
            err::ERR_MALFORMED_MESSAGE
        )
    );
    assert!(matches!(
        block_on(put.publish_prepared(first, audit_ok(), LAST_MODIFIED_NS, &publisher)),
        PutAnswer::Ignored
    ));
    nothing_published(&put, &publisher);
}

/// DENY: stream 1's permit on stream 2 of the same session (its own commit and execution): `Binding` (`commit_id`);
/// PRESERVE: stream 1 still publishes with it.
#[test]
fn deny_stream_ones_permit_on_stream_two() {
    let mut fx = Fx::std();
    let store = MemStore::default();
    let publisher = Pub::new(Then::Commit);
    let mut one = open(&mut fx, &store, 3);
    send(&fx, &mut one, b"abc");
    let mut two = open_with(&mut fx, &store, v("token-put-stage-a"), 3, 2, Seq(0xE1));
    send(&fx, &mut two, b"abc");
    refused(
        run(&fx, &mut two, &permit_abc(), &publisher),
        PutCheck::Binding,
        RpcStatus::PermitMismatch,
        PERMIT_MISMATCH_INTERIM,
    );
    nothing_published(&two, &publisher);
    completed(run(&fx, &mut one, &permit_abc(), &publisher));
    assert_eq!(publisher.count(), 1);
}

/// DENY: the first session's permit on a new session with its own permit key: `KeyUnknown`.
#[test]
fn deny_a_permit_on_a_new_session() {
    let mut fx = Fx::from(Spec {
        permit_key: other_key(0x61),
        ..spec()
    });
    let store = MemStore::default();
    let publisher = Pub::new(Then::Commit);
    let mut put = open(&mut fx, &store, 3);
    send(&fx, &mut put, b"abc");
    refused(
        run(&fx, &mut put, &permit_abc(), &publisher),
        PutCheck::KeyUnknown,
        RpcStatus::PermitMismatch,
        PERMIT_MISMATCH_INTERIM,
    );
    nothing_published(&put, &publisher);
}

/// DENY: a permit before `StreamEnd`: `Order` (21), abandoned.
#[test]
fn deny_a_permit_before_stream_end() {
    let mut fx = Fx::std();
    let store = MemStore::default();
    let publisher = Pub::new(Then::Commit);
    let mut put = open(&mut fx, &store, 3);
    let w = px::WindowPosted {
        len: 3,
        ..px::WindowPosted::default()
    };
    block_on(put.window(&fx.s, &w, b"abc", fx.at(2))).unwrap();
    refused(
        run(&fx, &mut put, &permit_abc(), &publisher),
        PutCheck::Order,
        RpcStatus::ProtocolViolation,
        err::ERR_MALFORMED_MESSAGE,
    );
    nothing_published(&put, &publisher);
}

/// DENY (M10's second target): a token without `PUBLISH` is admitted for staging, and its re-run refuses:
/// `Publication`, 4 + `AUZ_CAPABILITY_INVALID`.
#[test]
fn deny_a_token_without_publish() {
    let mut fx = Fx::std();
    let store = MemStore::default();
    let publisher = Pub::new(Then::Commit);
    let mut put = open_with(
        &mut fx,
        &store,
        pv("token-put-stage-only-a"),
        3,
        1,
        Seq(0xC1),
    );
    send(&fx, &mut put, b"abc");
    refused(
        run(&fx, &mut put, &permit_abc(), &publisher),
        PutCheck::Publication,
        RpcStatus::CapabilityInvalid,
        auz::AUZ_CAPABILITY_INVALID,
    );
    nothing_published(&put, &publisher);
}

// =====================================================================================================================
// F2: once publish was called, nothing reaches WorkerPut until the outcome resolves
// =====================================================================================================================

/// DENY (F2; M19's target): after an ambiguous publish with an absent marker, a late permit and a `Cancel` are both
/// answered with the unresolved `IO_COMMIT_AMBIGUOUS`; `WorkerPut` stays `ReadyToPublish` and publish count stays 1.
#[test]
fn deny_late_permit_and_cancel_while_unresolved() {
    let mut fx = Fx::std();
    let store = MemStore::default();
    let publisher = Pub::new(Then::Ambiguous(Mark::Absent));
    let mut put = open(&mut fx, &store, 3);
    send(&fx, &mut put, b"abc");
    let commit = put.commit_id();
    still_unknown(run(&fx, &mut put, &permit_abc(), &publisher), commit);
    still_unknown(run(&fx, &mut put, &permit_abc(), &publisher), commit);
    assert_eq!(put.state(), PutState::ReadyToPublish);
    let c = px::Cancel {
        reason: CANCEL_CLIENT_ABORT,
        ..px::Cancel::default()
    };
    still_unknown(put.cancel(&c), commit);
    assert_eq!(put.state(), PutState::ReadyToPublish);
    assert_eq!(put.outcome(), Outcome::Publishing);
    assert_eq!(publisher.count(), 1);
}

/// PRESERVE (F2): before any permit, a `Cancel` abandons the stream with 10 + `ERR_CANCELLED`.
#[test]
fn preserve_a_cancel_before_the_permit_abandons() {
    let mut fx = Fx::std();
    let store = MemStore::default();
    let publisher = Pub::new(Then::Commit);
    let mut put = open(&mut fx, &store, 3);
    send(&fx, &mut put, b"abc");
    let c = px::Cancel {
        reason: CANCEL_CLIENT_ABORT,
        ..px::Cancel::default()
    };
    let r = refused(
        put.cancel(&c),
        PutCheck::Cancelled,
        RpcStatus::Cancelled,
        err::ERR_CANCELLED,
    );
    assert!(!r.security_event);
    assert!(matches!(
        run(&fx, &mut put, &permit_abc(), &publisher),
        PutAnswer::Ignored
    ));
    nothing_published(&put, &publisher);
}

/// SEAM-04 0.14 stream lanes: a 100-byte PUT at 4-byte records and the full page width is 25 records, so chunked.
fn open_chunked<'s>(fx: &mut Fx, store: &'s MemStore) -> Put<'s> {
    let g = reserve_write(fx, A, 1);
    let mut env = put_with(
        A,
        &lb_put_claim(A),
        v("token-put-stage-a"),
        GEN,
        Some(100),
        g,
    );
    set_attempt(&mut env, 1);
    let a = admitted(fx.admit(&env, fx.at(1)));
    PutExec::accept(
        &fx.s,
        a,
        store,
        store_scope(),
        lb_peer(),
        Timeouts::default(),
        &EngineLimits {
            record_size: 4,
            max_inline_records: EngineLimits::DEFAULT.max_inline_records,
            // the record path (B4's inline bodies are proven in object-io and `put_abc_inline_*`)
            inline_max: 0,
        },
        Seq(0xC1),
        fx.at(1),
    )
    .unwrap()
}

/// DENY (SEAM-04 0.14 §3.18 "Abandoned stream segments"; SEAM-05 INV-IO-23): a chunked PUT cancelled mid-body, before
/// any publication, names for reclaim exactly the segment its receipts name, on its own stream (every record the
/// store saw carries that stream's lease).
#[test]
fn deny_a_cancelled_chunked_put_names_its_stream_segments_for_reclaim() {
    let mut fx = Fx::std();
    let store = MemStore::default();
    let mut put = open_chunked(&mut fx, &store);
    let w = px::WindowPosted {
        seq: 0,
        logical_offset: 0,
        len: 80,
        ..px::WindowPosted::default()
    };
    block_on(put.window(&fx.s, &w, &[7u8; 80], fx.at(2))).unwrap();
    let c = px::Cancel {
        reason: CANCEL_CLIENT_ABORT,
        ..px::Cancel::default()
    };
    let _ = put.cancel(&c);
    let (stream, segments) = put
        .stream_release(false)
        .expect("a chunked PUT has a stream");
    assert_eq!(
        segments,
        [SegmentRef {
            segment_id: [0x33; 16],
            segment_generation: 1
        }]
    );
    let w = store.written.lock().unwrap();
    assert_eq!(w.len(), 20, "20 whole 4-byte records were written");
    assert!(w.iter().all(|(_, _, lease)| lease == stream.as_bytes()));
}

/// PRESERVE: a completed chunked PUT keeps its stream's segments (released with nothing to reclaim), and a PUT of one
/// page has no stream at all.
#[test]
fn preserve_a_completed_chunked_put_and_a_one_page_put_reclaim_nothing() {
    let mut fx = Fx::std();
    let store = MemStore::default();
    let mut put = open_chunked(&mut fx, &store);
    let w = px::WindowPosted {
        seq: 0,
        logical_offset: 0,
        len: 8,
        ..px::WindowPosted::default()
    };
    block_on(put.window(&fx.s, &w, &[7u8; 8], fx.at(2))).unwrap();
    let (_, segments) = put
        .stream_release(true)
        .expect("a chunked PUT has a stream");
    assert!(segments.is_empty());
    let mut fx = Fx::std();
    let store = MemStore::default();
    let mut small = open(&mut fx, &store, 3);
    send(&fx, &mut small, b"abc");
    assert!(small.stream_release(false).is_none());
}

// =====================================================================================================================
// F6, LOW-2 and aws-chunked: the length the token binds is the decoded one
// =====================================================================================================================

/// PRESERVE (F6; LOW-2's PRESERVE): the zero-length PUT publishes with the empty-body digests, checked against the FIPS
/// 180-2 and RFC 1321 constants (never the engine's), with no record written and the oracle's empty ETag.
#[test]
fn preserve_a_zero_length_put_publishes() {
    assert_eq!(pv("permit-empty-tag").len(), 32);
    let mut fx = Fx::std();
    let store = MemStore::default();
    let publisher = Pub::new(Then::Commit);
    let mut put = open(&mut fx, &store, 0);
    send(&fx, &mut put, b"");
    let p = permit(
        0,
        unhex(SHA256_EMPTY),
        unhex(MD5_EMPTY),
        pv("permit-empty-tag"),
    );
    let c = completed(run(&fx, &mut put, &p, &publisher));
    assert_eq!(committed_put(&c).etag, pv("etag-empty"));
    let seen = publisher.seen.borrow();
    assert_eq!(seen[0].digest.to_vec(), unhex(SHA256_EMPTY));
    assert_eq!(seen[0].len, 0);
    assert!(seen[0].records.is_empty());
    assert!(store.written.lock().unwrap().is_empty());
}

/// DENY (nv-stx's #699 LOW-2): a zero-length PUT whose token range starts at 1 is refused at step 5 (range [0, 0) is
/// not inside [1, 1024)): 4 + `AUZ_CAPABILITY_INVALID`, nothing accepted.
#[test]
fn deny_zero_length_put_with_a_range_from_one() {
    let mut fx = Fx::std();
    let g = reserve_write(&mut fx, A, 1);
    let env = put_with(
        A,
        &lb_put_claim(A),
        pv("token-put-a-range-from-1"),
        GEN,
        Some(0),
        g,
    );
    deny_capability(fx.admit(&env, fx.at(1)));
    assert_eq!(fx.executions.last(), 0);
}

/// PRESERVE (F6, nv-stx8's aws-chunked case): the signed wire `Content-Length` (1100, past the token's range) differs
/// from the decoded `declared_len` (3); the token binds the decoded length, so the PUT publishes.
#[test]
fn preserve_aws_chunked_the_decoded_length_binds() {
    let mut fx = Fx::std();
    let store = MemStore::default();
    let publisher = Pub::new(Then::Commit);
    let g = reserve_write(&mut fx, A, 1);
    let mut env = put(A, "token-put-stage-a", GEN, Some(3), g);
    let ev = dmut(&mut env).evidence.as_mut().unwrap();
    ev.method = b"PUT".to_vec();
    for (n, val) in [
        (&b"content-length"[..], &b"1100"[..]),
        (b"x-amz-decoded-content-length", b"3"),
    ] {
        ev.signed_header_names.push(n.to_vec());
        ev.signed_header_values.push(val.to_vec());
    }
    let a = admitted(fx.admit(&env, fx.at(1)));
    let mut put = accept(&fx, a, &store, Seq(0xC1));
    send(&fx, &mut put, b"abc");
    completed(run(&fx, &mut put, &permit_abc(), &publisher));
    assert_eq!(publisher.seen.borrow()[0].len, 3);
}

/// DENY (the aws-chunked pair): a decoded length outside the token's range is refused at admission.
#[test]
fn deny_aws_chunked_a_decoded_length_past_the_range() {
    let mut fx = Fx::std();
    let g = reserve_write(&mut fx, A, 1);
    deny_capability(fx.admit(&put(A, "token-put-stage-a", GEN, Some(1100), g), fx.at(1)));
}

// =====================================================================================================================
// CT-AUZ-62's 0.25 clause at storage: the PUBLISH re-run and the revocation list
// =====================================================================================================================

/// DENY (M10, M23b, M24 inside `ttl_ms`; F4): a `revoke` between admission and the permit refuses the re-run at step 7:
/// `Publication`, 4 + `AUZ_CAPABILITY_INVALID`, before `verdict_persisted`, with publish count 0. After it, the commit
/// reads unpublished, and a late permit or a lost session publishes nothing (MED-B1 (a)).
#[test]
fn deny_revoked_between_admit_and_rerun() {
    let mut fx = Fx::std();
    let store = MemStore::default();
    let publisher = Pub::new(Then::Commit);
    let mut put = open(&mut fx, &store, 3);
    send(&fx, &mut put, b"abc");
    fx.s.revoke(&cap(CAP)).unwrap();
    let r = refused(
        run(&fx, &mut put, &permit_abc(), &publisher),
        PutCheck::Publication,
        RpcStatus::CapabilityInvalid,
        auz::AUZ_CAPABILITY_INVALID,
    );
    assert!(!r.security_event);
    nothing_published(&put, &publisher);
    assert!(matches!(
        run(&fx, &mut put, &permit_abc(), &publisher),
        PutAnswer::Ignored
    ));
    put.session_lost();
    assert_eq!(publisher.count(), 0);
    assert!(!publisher.committed(put.commit_id()));
}

/// PRESERVE (the pair of the DENY above): a `revoke` of another id leaves the re-run passing.
#[test]
fn preserve_revoke_of_another_id_still_publishes() {
    let mut fx = Fx::std();
    let store = MemStore::default();
    let publisher = Pub::new(Then::Commit);
    let mut put = open(&mut fx, &store, 3);
    send(&fx, &mut put, b"abc");
    fx.s.revoke(&cap(CAP2)).unwrap();
    completed(run(&fx, &mut put, &permit_abc(), &publisher));
    assert_eq!(publisher.count(), 1);
}

/// DENY (M18, M24 after `ttl_ms`): a revoked token stays revoked past its `ttl_ms`: the re-run at 40 s is refused.
#[test]
fn deny_revoked_then_rerun_after_ttl() {
    let mut fx = Fx::std();
    let store = MemStore::default();
    let publisher = Pub::new(Then::Commit);
    let mut put = open(&mut fx, &store, 3);
    send(&fx, &mut put, b"abc");
    fx.s.revoke(&cap(CAP)).unwrap();
    let late = fx.at(40_000);
    refused(
        run_at(&fx, &mut put, &permit_abc(), &publisher, late),
        PutCheck::Publication,
        RpcStatus::CapabilityInvalid,
        auz::AUZ_CAPABILITY_INVALID,
    );
    nothing_published(&put, &publisher);
}

/// DENY (CT-AUZ-62's step-6 policy DENY at storage; E3: no cached view): a policy change between admission and the
/// permit (the bucket's guard digest moves) refuses the re-run at step 6: `Publication`, 3 + `AUZ_STALE_GENERATION`,
/// nothing published. The re-run read the guard afresh: the double's read count moved during it. PRESERVE:
/// `put_abc_publishes_with_the_oracle_permit`, the same stream on the unchanged authority.
#[test]
fn deny_policy_change_between_admit_and_rerun() {
    let mut fx = Fx::std();
    let store = MemStore::default();
    let publisher = Pub::new(Then::Commit);
    let mut put = open(&mut fx, &store, 3);
    send(&fx, &mut put, b"abc");
    *authority(&fx).guard_after.lock().unwrap() = Some(Ok([0x22; 16]));
    let before = authority(&fx).reads.load(Ordering::Relaxed);
    refused(
        run(&fx, &mut put, &permit_abc(), &publisher),
        PutCheck::Publication,
        RpcStatus::StaleGeneration,
        auz::AUZ_STALE_GENERATION,
    );
    assert!(
        authority(&fx).reads.load(Ordering::Relaxed) > before,
        "the re-run read live authority"
    );
    nothing_published(&put, &publisher);
}

/// DENY (E3: `ReadFailed` is always 12): a guard read that fails at the re-run refuses with 12 `AUTHORITY_UNAVAILABLE` +
/// `AUZ_DEPENDENCY_UNAVAILABLE` (never "not yours", "no version" or "no fence"), nothing published. PRESERVE:
/// `put_abc_publishes_with_the_oracle_permit`.
#[test]
fn deny_a_failed_guard_read_at_the_rerun_is_12() {
    let mut fx = Fx::std();
    let store = MemStore::default();
    let publisher = Pub::new(Then::Commit);
    let mut put = open(&mut fx, &store, 3);
    send(&fx, &mut put, b"abc");
    *authority(&fx).guard_after.lock().unwrap() = Some(Err(ReadFailed));
    let r = refused(
        run(&fx, &mut put, &permit_abc(), &publisher),
        PutCheck::Publication,
        RpcStatus::AuthorityUnavailable,
        auz::AUZ_DEPENDENCY_UNAVAILABLE,
    );
    assert_eq!(r.status.to_wire(), 12);
    nothing_published(&put, &publisher);
}

/// DENY (D9 E3: the permit's view read failed, so the caller passes `None`): the re-run refuses with 12
/// `AUTHORITY_UNAVAILABLE` + `MD_AUTHORITY_UNAVAILABLE` and nothing is published; the admission's authority never
/// stands in for it. PRESERVE: `put_abc_publishes_with_the_oracle_permit`, the same stream with a view.
#[test]
fn deny_a_permit_without_a_view_is_12() {
    let mut fx = Fx::std();
    let store = MemStore::default();
    let publisher = Pub::new(Then::Commit);
    let mut put = open(&mut fx, &store, 3);
    send(&fx, &mut put, b"abc");
    let a = block_on(put.permit(
        &fx.s,
        None,
        &permit_abc(),
        audit_ok(),
        LAST_MODIFIED_NS,
        &publisher,
        fx.at(3),
    ));
    let r = refused(
        a,
        PutCheck::Publication,
        RpcStatus::AuthorityUnavailable,
        md::MD_AUTHORITY_UNAVAILABLE,
    );
    assert_eq!(r.status.to_wire(), 12);
    nothing_published(&put, &publisher);
}

/// DENY (D9 E3: no cached view): the re-run reads the view passed with the permit, not the admission's: a view whose
/// guard digest moved refuses at step 6 (3 + `AUZ_STALE_GENERATION`) although the admitting authority is unchanged,
/// and only the permit's view was read. PRESERVE: `put_abc_publishes_with_the_oracle_permit`.
#[test]
fn deny_the_rerun_reads_the_permits_own_view() {
    let mut fx = Fx::std();
    let store = MemStore::default();
    let publisher = Pub::new(Then::Commit);
    let mut put = open(&mut fx, &store, 3);
    send(&fx, &mut put, b"abc");
    let admitting = authority(&fx).reads.load(Ordering::Relaxed);
    let fresh = live();
    *fresh.guard_after.lock().unwrap() = Some(Ok([0x22; 16]));
    let a = block_on(put.permit(
        &fx.s,
        Some(&fresh),
        &permit_abc(),
        audit_ok(),
        LAST_MODIFIED_NS,
        &publisher,
        fx.at(3),
    ));
    refused(
        a,
        PutCheck::Publication,
        RpcStatus::StaleGeneration,
        auz::AUZ_STALE_GENERATION,
    );
    assert!(
        fresh.reads.load(Ordering::Relaxed) > 0,
        "the permit's view was read"
    );
    assert_eq!(
        authority(&fx).reads.load(Ordering::Relaxed),
        admitting,
        "the admission's authority was not read again"
    );
    nothing_published(&put, &publisher);
}

/// The bed's CP-019 view at the re-run (D9 E3; `bed-config-source` only).
#[cfg(feature = "bed-config-source")]
mod bed_rerun {
    use super::*;

    use nv_stx_metadata::records::policy_state::BucketState;

    use crate::exec::bed_authority::ExecReads;
    use crate::exec::tests::bed_view;

    fn permit_over(
        fx: &Fx,
        put: &mut Put<'_>,
        reads: &ExecReads<
            nv_stx_cp_019_tikv_metadata::test_doubles::MemPolicyStore,
            &nv_stx_cp_019_tikv_metadata::test_doubles::LbAdapterFixture,
        >,
        publisher: &Pub,
    ) -> PutAnswer {
        bed_view::block(put.permit_over_reads(
            &fx.s,
            reads,
            lb_service().admission,
            &permit_abc(),
            audit_ok(),
            LAST_MODIFIED_NS,
            publisher,
            fx.at(3),
        ))
    }

    fn active(generation: u64) -> Attempt {
        (
            Some(bed_view::bucket_record(BucketState::Active)),
            Some(bed_view::stripe0(generation)),
        )
    }

    /// PRESERVE (the D36 permit-view fold; D9-4 pilot `PilotView`): a PUT's permit reads no view of its own (no
    /// snapshot, so no TSO). The re-run runs once, inside the publication attempt, on that attempt's BucketRecord and
    /// NsPolicy stripe 0, with step 6 over the admitted guard digest, and the PUT publishes once.
    #[test]
    fn the_folded_rerun_reads_no_view_of_its_own_and_publishes() {
        let stand_ins = bed_view::fixture();
        let reads = ExecReads::new(bed_view::store(BucketState::Active), &stand_ins);
        let mut fx = Fx::std();
        let store = MemStore::default();
        let publisher = Pub::new(Then::Commit);
        let mut put = open(&mut fx, &store, 3);
        send(&fx, &mut put, b"abc");
        let c = completed(permit_over(&fx, &mut put, &reads, &publisher));
        assert_eq!(committed_put(&c).etag, pv("etag-abc"));
        assert_eq!(reads.store().snapshots(), 0, "no permit snapshot");
        assert_eq!(
            publisher.gate_runs.get(),
            1,
            "the re-run ran in the attempt"
        );
        assert_eq!(publisher.count(), 1);
        assert_eq!(put.state(), PutState::Committed);
    }

    /// DENY (E3: an attempt whose reads make no view is 12): NsPolicy stripe 0 absent at the attempt (a structural key,
    /// so malformed state) refuses the re-run with 12 + `MD_AUTHORITY_UNAVAILABLE`, never "not yours", before any write.
    #[test]
    fn deny_an_attempt_whose_reads_make_no_view_is_12() {
        let stand_ins = bed_view::fixture();
        let reads = ExecReads::new(bed_view::store(BucketState::Active), &stand_ins);
        let mut fx = Fx::std();
        let store = MemStore::default();
        let publisher = Pub::new(Then::Commit).with_attempts(vec![(
            Some(bed_view::bucket_record(BucketState::Active)),
            None,
        )]);
        let mut put = open(&mut fx, &store, 3);
        send(&fx, &mut put, b"abc");
        let r = refused(
            permit_over(&fx, &mut put, &reads, &publisher),
            PutCheck::Publication,
            RpcStatus::AuthorityUnavailable,
            md::MD_AUTHORITY_UNAVAILABLE,
        );
        assert_eq!(r.status.to_wire(), 12);
        nothing_published(&put, &publisher);
    }

    /// DENY (SEAM-05 owner ruling (b): the guard-digest/step-6 change after the permit, before publication): the
    /// bucket is `Deleting` at the attempt, so step 6 has no bucket to bind the admitted guard digest to and refuses
    /// as authority unavailable, before any write. Its PRESERVE twin is `the_folded_rerun_reads_no_view_of_its_own_
    /// and_publishes` (the same records with the bucket Active).
    #[test]
    fn deny_a_bucket_deleted_before_the_attempt_is_refused_in_it() {
        let stand_ins = bed_view::fixture();
        let reads = ExecReads::new(bed_view::store(BucketState::Active), &stand_ins);
        let mut fx = Fx::std();
        let store = MemStore::default();
        let publisher = Pub::new(Then::Commit).with_attempts(vec![(
            Some(bed_view::bucket_record(BucketState::Deleting)),
            Some(bed_view::stripe0(4)),
        )]);
        let mut put = open(&mut fx, &store, 3);
        send(&fx, &mut put, b"abc");
        refused(
            permit_over(&fx, &mut put, &reads, &publisher),
            PutCheck::Publication,
            RpcStatus::AuthorityUnavailable,
            auz::AUZ_DEPENDENCY_UNAVAILABLE,
        );
        nothing_published(&put, &publisher);
    }

    /// SEAM-14 owner ruling (i) and the XO's test (7 November 2026). DENY: the first attempt passes the re-run and then
    /// conflicts; the policy changes before the retry (NsPolicy stripe 0 4 -> 5), and the retry's re-run, at its own
    /// start timestamp, refuses `AUZ_STALE_GENERATION` before any write: nothing is published.
    #[test]
    fn deny_a_policy_change_between_conflict_attempts_is_refused_on_the_retry() {
        let stand_ins = bed_view::fixture();
        let reads = ExecReads::new(bed_view::store(BucketState::Active), &stand_ins);
        let mut fx = Fx::std();
        let store = MemStore::default();
        let publisher = Pub::new(Then::Commit).with_attempts(vec![active(4), active(5)]);
        let mut put = open(&mut fx, &store, 3);
        send(&fx, &mut put, b"abc");
        refused(
            permit_over(&fx, &mut put, &reads, &publisher),
            PutCheck::Publication,
            RpcStatus::StaleGeneration,
            auz::AUZ_STALE_GENERATION,
        );
        assert_eq!(publisher.gate_runs.get(), 2, "the retry re-ran");
        nothing_published(&put, &publisher);
    }

    /// SEAM-14 owner ruling (i). ALLOW: a plain conflict retry re-runs with the same pass (a conflict never consumes
    /// it, and the retry is no replay) and commits once.
    #[test]
    fn a_plain_conflict_retry_reruns_with_the_same_pass_and_commits() {
        let stand_ins = bed_view::fixture();
        let reads = ExecReads::new(bed_view::store(BucketState::Active), &stand_ins);
        let mut fx = Fx::std();
        let store = MemStore::default();
        let publisher = Pub::new(Then::Commit).with_attempts(vec![active(4), active(4)]);
        let mut put = open(&mut fx, &store, 3);
        send(&fx, &mut put, b"abc");
        completed(permit_over(&fx, &mut put, &reads, &publisher));
        assert_eq!(publisher.gate_runs.get(), 2);
        assert_eq!(publisher.count(), 1);
        assert_eq!(put.state(), PutState::Committed);
    }

    /// The pilot's PUT arm (`route_put`) over a scripted Dispatch stream.
    mod route {
        use std::collections::VecDeque;

        use super::*;

        use nv_stx_errors::dm;
        use nv_stx_metadata::crc32c::crc32c;
        use nv_stx_rpc::exec::{TargetKind, validate_accepted};
        use nv_stx_rpc::proto::exec::stream_event::Event;

        use crate::exec::route_put::{
            CREDITS, PutArgs, PutFailure, PutMeters, StreamClosed, StreamIo, route_put_with,
        };
        use nv_stx_kms_client::KeyProviderHandle;

        #[derive(Default)]
        struct Script {
            inbox: VecDeque<px::StreamEvent>,
            sent: Vec<px::StreamEvent>,
            /// (D36 (c)) The Dispatch's `early_windows`, and the window sequences the session read before `Accepted`.
            early: u32,
            held: Vec<u32>,
            /// How many events were read after the first sent event (`Accepted`), and before it.
            read_before_sent: usize,
        }

        impl StreamIo for Script {
            fn recv_event(&mut self) -> Result<px::StreamEvent, StreamClosed> {
                if self.sent.is_empty() {
                    self.read_before_sent += 1;
                }
                self.inbox.pop_front().ok_or(StreamClosed)
            }
            fn held_windows(&self) -> Vec<u32> {
                self.held.clone()
            }
            fn send_event(&mut self, ev: px::StreamEvent) -> bool {
                self.sent.push(ev);
                true
            }
        }

        fn ev(e: Event) -> px::StreamEvent {
            px::StreamEvent { event: Some(e) }
        }

        fn window(bytes: &[u8], crc: u32) -> px::StreamEvent {
            ev(Event::WindowPosted(px::WindowPosted {
                seq: 0,
                logical_offset: 0,
                len: bytes.len() as u32,
                window: bytes.to_vec(),
                crc32c: crc,
            }))
        }

        /// Serves one admitted 3-byte PUT over `script`; also returns the Dispatch's envelope scope.
        fn serve(
            script: &mut Script,
            publisher: &Pub,
        ) -> (Result<px::Completed, PutFailure>, proto::EnvelopeScope) {
            serve_on(script, publisher, None)
        }

        /// [`serve`] with the bucket's context replaced by `bucket` (in the authority and the lb's claim alike).
        fn serve_on(
            script: &mut Script,
            publisher: &Pub,
            bucket: Option<BucketContext>,
        ) -> (Result<px::Completed, PutFailure>, proto::EnvelopeScope) {
            serve_metered(script, publisher, bucket, &PutMeters::default(), None)
        }

        /// [`serve_on`] recording on `meters`.
        fn serve_metered(
            script: &mut Script,
            publisher: &Pub,
            bucket: Option<BucketContext>,
            meters: &PutMeters,
            live: Option<&nv_stx_object_io::pipeline::reclaim::LiveLeases>,
        ) -> (Result<px::Completed, PutFailure>, proto::EnvelopeScope) {
            serve_gated(script, publisher, bucket, meters, live, None)
        }

        /// [`serve_metered`] with `pre_publish` as the PutArgs' `object.pre-publish` gate (WP-D2-02).
        fn serve_gated(
            script: &mut Script,
            publisher: &Pub,
            bucket: Option<BucketContext>,
            meters: &PutMeters,
            live: Option<&nv_stx_object_io::pipeline::reclaim::LiveLeases>,
            pre_publish: Option<crate::exec::pre_publish::PrePublishGate>,
        ) -> (Result<px::Completed, PutFailure>, proto::EnvelopeScope) {
            let stand_ins = bed_view::fixture();
            let reads = ExecReads::new(bed_view::store(BucketState::Active), &stand_ins);
            let mut sp = spec();
            let mut claim = lb_put_claim(A);
            if let Some(b) = bucket {
                if let Some(m) = sp.live.as_mut() {
                    m.buckets.insert((ns(A), tid(BUCKET)), b.clone());
                }
                claim.bucket = Some(b);
            }
            let mut fx = Fx::from(sp);
            let store = MemStore::default();
            let g = reserve_write(&mut fx, A, 1);
            let mut env = put_with(A, &claim, v("token-put-stage-a"), GEN, Some(3), g);
            set_attempt(&mut env, 1);
            let scope = env.scope.clone().unwrap();
            let a = admitted(fx.admit(&env, fx.at(1)));
            let rt = tokio::runtime::Builder::new_current_thread()
                .build()
                .unwrap();
            let r = route_put_with(
                PutArgs {
                    session: &fx.s,
                    admitted: a,
                    lb: lb_peer(),
                    lb_admission: lb_service().admission,
                    reads: &reads,
                    store: &store,
                    scope: store_scope(),
                    reclaim: None,
                    publisher,
                    rt: rt.handle(),
                    keys: &KeyProviderHandle::Absent,
                    meters,
                    live,
                    // the record path: this test watches the records' staging lease
                    limits: RECORD_PATH,
                    #[cfg(feature = "bed-config-source")]
                    bench: None,
                    early_windows: script.early,
                    pre_publish,
                    put_inspect: None,
                    part_ready: None,
                },
                script,
                Seq(0xC1),
            );
            (r, scope)
        }

        fn three_byte_put(s: &mut Script) {
            s.inbox.extend([
                window(b"abc", crc32c(b"abc")),
                ev(Event::StreamEnd(px::StreamEnd { total_len: 3 })),
                ev(Event::FinalValidationPermit(permit_abc())),
            ]);
        }

        /// D36 (c), nv-stx8 C3/C6 and nv-stx's item 4. ALLOW: a PUT that declared one early window, held by the
        /// session before `Accepted`, is read only after `Accepted`, ingested byte-exact and matched by the permit,
        /// and commits; `Accepted` names `first_granted_seq` 1 and grants 1..CREDITS (the early window holds the first
        /// credit). Bitless (k = 0, nothing held) is unchanged: `first_granted_seq` 0 and grants 0..CREDITS.
        #[test]
        fn an_early_window_is_read_after_accepted_and_accepted_grants_from_k() {
            for k in [0, 1] {
                let mut s = Script {
                    early: k,
                    held: (0..k).collect(),
                    ..Script::default()
                };
                three_byte_put(&mut s);
                let publisher = Pub::new(Then::Commit);
                let (r, _) = serve(&mut s, &publisher);
                assert_eq!(committed_put(&r.unwrap()).etag, pv("etag-abc"), "k = {k}");
                assert_eq!(s.read_before_sent, 0, "nothing read before Accepted");
                let Some(Event::Accepted(a)) = s.sent.first().and_then(|e| e.event.clone()) else {
                    panic!("Accepted first");
                };
                assert_eq!(a.first_granted_seq, k);
                let seqs: Vec<u32> = a.windows.iter().map(|w| w.window_seq).collect();
                assert_eq!(seqs, (k..CREDITS).collect::<Vec<_>>());
            }
        }

        /// D36 (c), nv-stx8 C6. DENY (PROTOCOL_VIOLATION, no Accepted, nothing published): more windows held before
        /// `Accepted` than the Dispatch declared, one at a sequence >= k, and one on a Dispatch that declared none.
        #[test]
        fn deny_early_windows_beyond_k_or_undeclared_are_protocol_violations() {
            for (k, held) in [(1, vec![0, 1]), (1, vec![1]), (0, vec![0])] {
                let mut s = Script {
                    early: k,
                    held: held.clone(),
                    ..Script::default()
                };
                three_byte_put(&mut s);
                let publisher = Pub::new(Then::Commit);
                let (r, _) = serve(&mut s, &publisher);
                let f = r.expect_err("refused");
                assert_eq!(
                    f.status,
                    RpcStatus::ProtocolViolation,
                    "k {k} held {held:?}"
                );
                assert!(s.sent.is_empty(), "no Accepted");
                assert!(publisher.seen.borrow().is_empty(), "nothing published");
                assert_eq!(s.inbox.len(), 3, "no window read");
            }
        }

        /// WP-D0-13 task 6 PR-2 (SEAM-05 INV-IO-23): the request holds its staging lease live while it writes and
        /// publishes, so CP-017 never takes its records as orphans, and releases it when it returns, committed or
        /// refused, so an abandoned request's records become orphans after the grace.
        #[test]
        fn a_put_holds_its_staging_lease_live_until_it_returns() {
            let live = std::rc::Rc::new(nv_stx_object_io::pipeline::reclaim::LiveLeases::default());
            for commits in [true, false] {
                let mut s = Script::default();
                three_byte_put(&mut s);
                let mut publisher = Pub::new(if commits {
                    Then::Commit
                } else {
                    Then::Fail(io::IO_PUBLISH_CONFLICT)
                });
                publisher.live = Some(live.clone());
                let (r, _) =
                    serve_metered(&mut s, &publisher, None, &PutMeters::default(), Some(&live));
                assert_eq!(r.is_ok(), commits);
                let at = publisher.live_at_publish.borrow().clone();
                assert!(
                    !at.is_empty() && at.iter().all(|l| *l),
                    "live while publishing"
                );
                let seen = publisher.seen.borrow();
                for lease in &seen[0].leases {
                    assert!(
                        !live
                            .is_live(nv_stx_types::id::StagingLeaseId::from_bytes(*lease).unwrap()),
                        "released when the request returned"
                    );
                }
            }
        }

        /// A pre-publish gate double: one fixed answer for every candidate (WP-D2-02).
        struct OneAnswer(
            Result<
                nv_stx_extension_api::dispatch::PrePublishOutcome,
                nv_stx_extension_api::errors::ExtError,
            >,
        );

        impl nv_stx_extension_api::dispatch::HookDispatcher for OneAnswer {
            fn plan(
                &self,
                _: &nv_stx_types::context::RequestContext,
                _: nv_stx_extension_api::plan::PlanOperation,
            ) -> Result<nv_stx_extension_api::plan::PlanRef, nv_stx_extension_api::errors::ExtError>
            {
                Ok(nv_stx_extension_api::plan::PlanRef::Empty)
            }
            fn metadata_gate(
                &self,
                _: &nv_stx_types::context::RequestContext,
                _: nv_stx_extension_api::hooks::HookId,
                _: nv_stx_extension_api::dispatch::MetadataView<'_>,
                _: std::time::Duration,
            ) -> Result<
                nv_stx_extension_api::hooks::GateOutcome,
                nv_stx_extension_api::errors::ExtError,
            > {
                panic!("route_put asks put.admit through the host, never this gate")
            }
            fn pre_publish(
                &self,
                _: &nv_stx_types::context::RequestContext,
                _: nv_stx_extension_api::hooks::HookId,
                _: nv_stx_extension_api::dispatch::CandidateView<'_>,
                _: std::time::Duration,
            ) -> Result<
                nv_stx_extension_api::dispatch::PrePublishOutcome,
                nv_stx_extension_api::errors::ExtError,
            > {
                self.0.clone()
            }
        }

        fn gate(
            answer: Result<
                nv_stx_extension_api::dispatch::PrePublishOutcome,
                nv_stx_extension_api::errors::ExtError,
            >,
        ) -> Option<crate::exec::pre_publish::PrePublishGate> {
            Some(crate::exec::pre_publish::PrePublishGate {
                gate: std::sync::Arc::new(OneAnswer(answer)),
                package: [0x5A; 32],
                optional: false,
                receipts: None,
            })
        }

        /// WP-D2-02 (#1592's MED: the wiring): a PUT served through `route_put` with the gate in its `PutArgs`, as the
        /// exec server builds them from `ExecHost::with_pre_publish`. DENY: refused with `EXT_HOOK_DENIED` and nothing
        /// published; a lost worker likewise (`EXT_WORKER_CRASHED`). ALLOW: published once, with the prefixed proposal.
        #[test]
        fn route_put_runs_a_bound_pre_publish_gate() {
            use nv_stx_extension_api::dispatch::PrePublishOutcome;
            use nv_stx_extension_api::errors::ExtError;
            for (answer, want) in [
                (
                    Ok(PrePublishOutcome::Deny {
                        reason: nv_stx_extension_api::hooks::BoundedReason::new("schema"),
                    }),
                    nv_stx_errors::ext::EXT_HOOK_DENIED,
                ),
                (
                    Err(ExtError::WorkerCrashed),
                    nv_stx_errors::ext::EXT_WORKER_CRASHED,
                ),
            ] {
                let mut s = Script::default();
                three_byte_put(&mut s);
                let publisher = Pub::new(Then::Commit);
                let (r, _) = serve_gated(
                    &mut s,
                    &publisher,
                    None,
                    &PutMeters::default(),
                    None,
                    gate(answer),
                );
                let f = r.expect_err("a refused pre-publish gate fails the PUT");
                assert_eq!((f.status, f.error.code()), (RpcStatus::Failed, want));
                assert_eq!(publisher.count(), 0, "nothing published");
            }
            let mut s = Script::default();
            three_byte_put(&mut s);
            let publisher = Pub::new(Then::Commit);
            let allow = Ok(PrePublishOutcome::Publish {
                metadata: vec![(b"schema-version".to_vec(), b"3".to_vec())],
            });
            let (r, _) = serve_gated(
                &mut s,
                &publisher,
                None,
                &PutMeters::default(),
                None,
                gate(allow),
            );
            assert!(r.is_ok(), "{r:?}");
            let seen = publisher.seen.borrow();
            assert_eq!(seen.len(), 1);
            assert!(
                seen[0]
                    .metadata
                    .user_metadata
                    .contains(&(b"x-nvstx-plugin-dev-schema-version".to_vec(), b"3".to_vec()))
            );
            // PRESERVE: no gate, no hook
            let mut s = Script::default();
            three_byte_put(&mut s);
            let publisher = Pub::new(Then::Commit);
            let (r, _) = serve_gated(&mut s, &publisher, None, &PutMeters::default(), None, None);
            assert!(r.is_ok());
            assert!(publisher.seen.borrow()[0].metadata.user_metadata.is_empty());
        }

        /// WP-D0-11 PR-2a: a completed PUT records its window on `Stage::Stage` and its body on `Stage::Publish`; a
        /// refused one records no publish.
        #[test]
        fn a_completed_put_is_metered_on_stage_and_publish() {
            let meters = PutMeters::default();
            let mut s = Script::default();
            three_byte_put(&mut s);
            let publisher = Pub::new(Then::Commit);
            let (r, _) = serve_metered(&mut s, &publisher, None, &meters, None);
            assert!(r.is_ok());
            let (stage, publish) = (meters.stage.snapshot(), meters.publish.snapshot());
            assert_eq!((stage.bytes, stage.ops), (3, 1));
            assert_eq!((publish.bytes, publish.ops), (3, 1));
            let stages: Vec<_> = meters.sources().iter().map(|s| s.stage.name()).collect();
            assert_eq!(stages, ["stage", "publish"]);

            let refused = PutMeters::default();
            let mut s = Script::default();
            s.inbox.extend([
                window(b"abc", crc32c(b"abc")),
                ev(Event::StreamEnd(px::StreamEnd { total_len: 3 })),
            ]);
            let (r, _) = serve_metered(&mut s, &publisher, None, &refused, None);
            assert!(r.is_err());
            assert_eq!(refused.publish.snapshot().ops, 0);
        }

        /// SEAM-15 INV-KEY-01 / WP-D0-13 task 7, ALLOW: with the `Absent` key provider a PUT to a raw bucket (profile
        /// `none`) is served to `Completed` and publishes once; the raw path makes no key call.
        #[test]
        fn allow_absent_key_provider_serves_a_raw_bucket_put() {
            let mut s = Script::default();
            three_byte_put(&mut s);
            let publisher = Pub::new(Then::Commit);
            let (r, _) = serve(&mut s, &publisher);
            assert_eq!(committed_put(&r.unwrap()).etag, pv("etag-abc"));
            assert_eq!(publisher.count(), 1);
            assert_eq!(KeyProviderHandle::Absent.status().as_str(), "not_used");
        }

        /// SEAM-15 §3.9 / WP-D0-13 task 7, DENY: the same PUT to a bucket whose profile selects encryption is refused
        /// with `ERR_FEATURE_NOT_INSTALLED` before `Accepted`: nothing is sent, nothing published, never a raw write.
        #[test]
        fn deny_absent_key_provider_refuses_an_encrypted_bucket_put() {
            let mut b = bucket_ctx(BUCKET);
            b.encryption.mode = EncryptionSummary::encrypted(nv_stx_types::ReprTag {
                code: 0x0202,
                version: 1,
            })
            .unwrap();
            let mut s = Script::default();
            three_byte_put(&mut s);
            let publisher = Pub::new(Then::Commit);
            let (r, _) = serve_on(&mut s, &publisher, Some(b));
            let f = r.unwrap_err();
            assert_eq!(f.error.code(), err::ERR_FEATURE_NOT_INSTALLED);
            assert_eq!(f.status, RpcStatus::Failed);
            assert!(s.sent.is_empty(), "{:?}", s.sent);
            assert_eq!(publisher.count(), 0);
        }

        /// PRESERVE, the arm end to end: `Accepted` carries the four grants and a `payload_bind` that
        /// `validate_accepted` takes; two inline windows ("ab", "c") are written, each released and re-granted at
        /// `seq + CREDITS`; the permit's re-run over a fresh bed view (`PilotView`) passes and the PUT publishes once,
        /// answered with `Completed` and the oracle's ETag.
        #[test]
        fn route_put_serves_a_two_window_put_to_completed() {
            let mut s = Script::default();
            let mut second = window(b"c", crc32c(b"c"));
            if let Some(Event::WindowPosted(w)) = second.event.as_mut() {
                w.seq = 1;
                w.logical_offset = 2;
            }
            s.inbox.extend([
                window(b"ab", crc32c(b"ab")),
                second,
                ev(Event::StreamEnd(px::StreamEnd { total_len: 3 })),
                ev(Event::FinalValidationPermit(permit_abc())),
            ]);
            let publisher = Pub::new(Then::Commit);
            let (r, scope) = serve(&mut s, &publisher);
            let c = r.unwrap();
            assert_eq!(committed_put(&c).etag, pv("etag-abc"));
            assert_eq!(publisher.count(), 1);
            assert_eq!(s.sent.len(), 5, "{:?}", s.sent);
            let Some(Event::Accepted(a)) = &s.sent[0].event else {
                panic!("not Accepted: {:?}", s.sent[0]);
            };
            assert_eq!(
                a.windows.iter().map(|w| w.window_seq).collect::<Vec<_>>(),
                (0..CREDITS).collect::<Vec<_>>()
            );
            validate_accepted(a, TargetKind::Put, &scope).unwrap();
            for (i, seq) in [(1, 0), (3, 1)] {
                assert_eq!(
                    s.sent[i].event,
                    Some(Event::WindowReleased(px::WindowReleased { seq }))
                );
                assert_eq!(
                    s.sent[i + 1].event,
                    Some(Event::WindowGrant(px::WindowGrant {
                        grants: vec![px::WindowGrantEntry {
                            window_seq: seq + CREDITS,
                            remote_window: Vec::new(),
                        }],
                    }))
                );
            }
        }

        /// DENY: an inline window whose CRC-32C does not match its bytes is refused with 16 + `DM_MALFORMED_ENCODING`
        /// before a byte reaches the engine: no release, no grant, nothing published.
        #[test]
        fn deny_route_put_refuses_a_window_with_a_bad_crc32c() {
            let mut s = Script::default();
            s.inbox.push_back(window(b"abc", crc32c(b"abc") ^ 1));
            let publisher = Pub::new(Then::Commit);
            let (r, _) = serve(&mut s, &publisher);
            let f = r.unwrap_err();
            assert_eq!(
                (f.status, f.error.code()),
                (RpcStatus::PayloadInvalid, dm::DM_MALFORMED_ENCODING)
            );
            assert_eq!(s.sent.len(), 1, "only Accepted: {:?}", s.sent);
            assert_eq!(publisher.count(), 0);
        }

        /// BENCH CEILING ONLY, NOT CRASH-SAFE (XO GO 8 November 2026): the PUT arm under an active bench start.
        #[cfg(feature = "bed-config-source")]
        mod bench {
            use super::*;

            use std::sync::atomic::{AtomicBool, Ordering as AtomicOrdering};
            use std::sync::{Arc, Condvar, Mutex};

            use nv_stx_object_io::pipeline::engine::PutCondition;

            use crate::exec::bench_ack::{BenchAck, BenchPut, BgPublish, READ_BARRIER};
            use crate::exec::put::Early;
            use crate::exec::reclaim::Reclaimer;

            /// What one background publication carried: its commit, generation, ETag, and whether every record's staging
            /// lease was still live when it ran.
            type Published = (CommitId, InternalGenerationId, Vec<u8>, bool);

            /// A background publication port that holds every publication until [`Held::release`], then records it and
            /// commits it.
            #[derive(Default)]
            struct Held {
                open: Mutex<bool>,
                cv: Condvar,
                seen: Mutex<Vec<Published>>,
                live: Option<Arc<Reclaimer>>,
            }

            impl Held {
                fn release(&self) {
                    *self.open.lock().unwrap() = true;
                    self.cv.notify_all();
                }

                fn seen(&self) -> Vec<Published> {
                    self.seen.lock().unwrap().clone()
                }
            }

            impl Publish for Held {
                async fn publish(
                    &self,
                    req: &PublishRequest<'_>,
                ) -> Result<PublishOutcome, NvStxError> {
                    let mut open = self.open.lock().unwrap();
                    while !*open {
                        open = self.cv.wait(open).unwrap();
                    }
                    drop(open);
                    let live = self.live.as_ref().is_some_and(|l| {
                        !req.receipts.is_empty()
                            && req
                                .receipts
                                .iter()
                                .all(|r| l.live().is_live(r.staging_lease_id))
                    });
                    self.seen.lock().unwrap().push((
                        req.commit_id,
                        req.put.generation,
                        req.etag.clone(),
                        live,
                    ));
                    Ok(PublishOutcome {
                        generation: req.put.generation,
                        version_seq: 1,
                        commit_id: req.commit_id,
                        commit_ts: 7,
                        superseded: None,
                        audit: None,
                    })
                }

                async fn reconcile(
                    &self,
                    _: &RequestContext,
                    _: &PutRequest,
                    _: CommitId,
                ) -> Result<Reconciled, NvStxError> {
                    Ok(Reconciled::Absent)
                }
            }

            fn runtime() -> tokio::runtime::Runtime {
                tokio::runtime::Builder::new_current_thread()
                    .build()
                    .unwrap()
            }

            fn bench(
                ack: &Arc<BenchAck>,
                held: &Arc<Held>,
                live: Option<&Arc<Reclaimer>>,
                rt: &tokio::runtime::Runtime,
            ) -> BenchPut {
                BenchPut {
                    ack: Arc::clone(ack),
                    publisher: Arc::clone(held) as Arc<dyn BgPublish>,
                    live: live.cloned(),
                    rt: rt.handle().clone(),
                }
            }

            /// One admitted 3-byte PUT over `script` under `bench`, with `limits`, on `rt` (the caller keeps it for the
            /// background publication); `publisher` is the normal path's port.
            fn serve_bench(
                script: &mut Script,
                publisher: &Pub,
                bench: Option<BenchPut>,
                rt: &tokio::runtime::Runtime,
                limits: EngineLimits,
            ) -> Result<px::Completed, PutFailure> {
                serve_bench_on(script, publisher, bench, rt, limits, &MemStore::default())
            }

            /// [`serve_bench`] over the caller's `store`, so a test reads what it wrote.
            fn serve_bench_on(
                script: &mut Script,
                publisher: &Pub,
                bench: Option<BenchPut>,
                rt: &tokio::runtime::Runtime,
                limits: EngineLimits,
                store: &MemStore,
            ) -> Result<px::Completed, PutFailure> {
                let stand_ins = bed_view::fixture();
                let reads = ExecReads::new(bed_view::store(BucketState::Active), &stand_ins);
                let mut fx = Fx::from(spec());
                let g = reserve_write(&mut fx, A, 1);
                let mut env =
                    put_with(A, &lb_put_claim(A), v("token-put-stage-a"), GEN, Some(3), g);
                set_attempt(&mut env, 1);
                let a = admitted(fx.admit(&env, fx.at(1)));
                let meters = PutMeters::default();
                route_put_with(
                    PutArgs {
                        session: &fx.s,
                        admitted: a,
                        lb: lb_peer(),
                        lb_admission: lb_service().admission,
                        reads: &reads,
                        store,
                        scope: store_scope(),
                        reclaim: None,
                        publisher,
                        rt: rt.handle(),
                        keys: &KeyProviderHandle::Absent,
                        meters: &meters,
                        live: None,
                        limits,
                        bench,
                        early_windows: 0,
                        pre_publish: None,
                        put_inspect: None,
                        part_ready: None,
                    },
                    script,
                    Seq(0xC1),
                )
            }

            /// The hard gate's behaviour half, ALLOW: under an active bench start an eligible PUT is answered with its
            /// `Completed` while its publication is still held (nothing published on either port); its staging lease
            /// stays live after the request returned; a GET of its bucket (the exec read barrier's wait) does not go
            /// ahead of the publication; and the publication, once released, is the answered commit, generation and
            /// ETag, counted as published.
            #[test]
            fn an_eligible_put_is_answered_before_its_publication_commits() {
                let rt = runtime();
                let live = Arc::new(Reclaimer::new(Duration::from_secs(3600)));
                let held = Arc::new(Held {
                    live: Some(Arc::clone(&live)),
                    ..Held::default()
                });
                let ack = Arc::new(BenchAck::default());
                let sync = Pub::new(Then::Commit);
                let mut s = Script::default();
                three_byte_put(&mut s);
                let c = serve_bench(
                    &mut s,
                    &sync,
                    Some(bench(&ack, &held, Some(&live), &rt)),
                    &rt,
                    RECORD_PATH,
                )
                .unwrap();
                let answered = committed_put(&c).clone();
                assert_eq!(answered.etag, pv("etag-abc"));
                // answered while the publication is held: nothing is published on either port yet
                assert!(held.seen().is_empty());
                assert_eq!(sync.count(), 0);
                let b: BucketId = tid(BUCKET);
                assert_eq!(ack.pending(b), 1);
                let done = AtomicBool::new(false);
                std::thread::scope(|sc| {
                    let get = sc.spawn(|| {
                        let ok = ack.wait_bucket(b, READ_BARRIER);
                        done.store(true, AtomicOrdering::SeqCst);
                        ok
                    });
                    std::thread::sleep(Duration::from_millis(200));
                    assert!(
                        !done.load(AtomicOrdering::SeqCst),
                        "a GET of the bucket went ahead of the publication"
                    );
                    held.release();
                    assert!(get.join().unwrap());
                });
                let seen = held.seen();
                assert_eq!(seen.len(), 1);
                let (commit, generation, etag, lease_live) = &seen[0];
                assert_eq!(commit.as_bytes().as_slice(), answered.commit_id.as_slice());
                assert_eq!(
                    generation.as_bytes().as_slice(),
                    answered.internal_generation.as_slice()
                );
                assert_eq!(etag, &answered.etag);
                assert!(
                    lease_live,
                    "the staging lease stayed live until the publication"
                );
                assert_eq!(ack.counts(), (1, 0));
                assert_eq!(sync.count(), 0, "the normal port published nothing");
            }

            /// Option (A) 1-sync: an eligible one-record PUT writes nothing until its verdict, then exactly one
            /// record, its data, whose header carries the OBJECT_META naming itself as the whole object (no record
            /// list), before the answer; the publication (still held at the answer) gets that record's receipt.
            #[cfg(feature = "bed-config-source")]
            #[test]
            fn one_sync_the_data_record_carries_the_mark_under_one_write() {
                use nv_stx_format::object_meta::ObjectMetaV1;
                let rt = runtime();
                let held = Arc::new(Held::default());
                let ack = crate::exec::bench_ack::object_meta_gate(None, true).unwrap();
                let sync = Pub::new(Then::Commit);
                let store = MemStore::default();
                let mut s = Script::default();
                three_byte_put(&mut s);
                let c = serve_bench_on(
                    &mut s,
                    &sync,
                    Some(bench(&ack, &held, None, &rt)),
                    &rt,
                    RECORD_PATH,
                    &store,
                )
                .unwrap();
                let answered = committed_put(&c).clone();
                assert!(held.seen().is_empty(), "answered before the publication");
                let written = store.written.lock().unwrap().clone();
                let metas = store.metas.lock().unwrap().clone();
                assert_eq!(written.len(), 1, "one record, one write: {written:?}");
                assert_eq!(written[0].1, b"abc");
                assert_eq!(metas.len(), 1);
                assert_eq!(metas[0].0, written[0].0, "the data record carries the mark");
                let m = ObjectMetaV1::decode(&metas[0].1).unwrap();
                assert!(m.carrier_is_object && m.records.is_empty());
                assert_eq!(
                    m.generation.as_slice(),
                    answered.internal_generation.as_slice()
                );
                assert_eq!(m.etag, answered.etag);
                assert_eq!(m.logical_length, 3);
                held.release();
                let b: BucketId = tid(BUCKET);
                assert!(ack.wait_bucket(b, READ_BARRIER));
                assert_eq!(held.seen().len(), 1, "published in the background");
                assert_eq!(sync.count(), 0);
            }

            /// Option (A) 1-sync, the fallback: with every early place taken (the 256 pending), a held PUT takes
            /// the synchronous path; its record is written first as a plain data record (no mark: nothing early was
            /// answered), and the normal port publishes it with that record before the answer.
            #[cfg(feature = "bed-config-source")]
            #[test]
            fn one_sync_a_held_put_without_an_early_place_writes_a_plain_record_then_publishes() {
                let rt = runtime();
                let held = Arc::new(Held::default());
                held.release();
                let ack = crate::exec::bench_ack::object_meta_gate(None, true).unwrap();
                let b: BucketId = tid(BUCKET);
                let full: Vec<_> = (0..crate::exec::bench_ack::MAX_PENDING)
                    .map(|_| ack.admit(b, b"another-key").expect("harness: a place"))
                    .collect();
                assert!(ack.admit(b, b"another-key").is_none(), "harness: full");
                let sync = Pub::new(Then::Commit);
                let store = MemStore::default();
                let mut s = Script::default();
                three_byte_put(&mut s);
                let c = serve_bench_on(
                    &mut s,
                    &sync,
                    Some(bench(&ack, &held, None, &rt)),
                    &rt,
                    RECORD_PATH,
                    &store,
                )
                .unwrap();
                assert_eq!(committed_put(&c).etag, pv("etag-abc"));
                let written = store.written.lock().unwrap().clone();
                assert_eq!(written.len(), 1);
                assert!(
                    store.metas.lock().unwrap().is_empty(),
                    "no mark on the fallback"
                );
                assert_eq!(sync.count(), 1, "published before its answer");
                assert_eq!(sync.seen.borrow()[0].records, vec![written[0].0]);
                assert!(held.seen().is_empty());
                for t in &full {
                    ack.finish(t);
                }
            }

            /// DENY (never answered early): a PUT the ceiling does not cover takes the normal synchronous path under an
            /// active bench start. Here a B4 inline body (the server's default limits): the normal port publishes it
            /// before its answer, and nothing is queued in the background.
            #[test]
            fn an_ineligible_put_takes_the_normal_path() {
                let rt = runtime();
                let held = Arc::new(Held::default());
                held.release();
                let ack = Arc::new(BenchAck::default());
                let sync = Pub::new(Then::Commit);
                let mut s = Script::default();
                three_byte_put(&mut s);
                let c = serve_bench(
                    &mut s,
                    &sync,
                    Some(bench(&ack, &held, None, &rt)),
                    &rt,
                    EngineLimits::DEFAULT,
                )
                .unwrap();
                assert_eq!(committed_put(&c).etag, pv("etag-abc"));
                assert_eq!(sync.count(), 1, "published before its answer");
                assert!(
                    sync.seen.borrow()[0].inline.is_some(),
                    "harness: the inline body"
                );
                assert!(held.seen().is_empty());
                assert_eq!(ack.pending(tid(BUCKET)), 0);
                assert_eq!(ack.counts(), (0, 0));
            }

            /// DENY: an eligible PUT whose permit fails (a wrong tag) is refused exactly as on the normal path, before
            /// any answer; its background publication never runs and its place is released.
            #[test]
            fn an_eligible_put_with_a_bad_permit_is_refused_and_publishes_nothing() {
                let rt = runtime();
                let held = Arc::new(Held::default());
                held.release();
                let ack = Arc::new(BenchAck::default());
                let sync = Pub::new(Then::Commit);
                let mut p = permit_abc();
                auth(&mut p).value[0] ^= 1;
                let mut s = Script::default();
                s.inbox.extend([
                    window(b"abc", crc32c(b"abc")),
                    ev(Event::StreamEnd(px::StreamEnd { total_len: 3 })),
                    ev(Event::FinalValidationPermit(p)),
                ]);
                let f = serve_bench(
                    &mut s,
                    &sync,
                    Some(bench(&ack, &held, None, &rt)),
                    &rt,
                    RECORD_PATH,
                )
                .unwrap_err();
                assert_eq!(f.status, RpcStatus::PermitMismatch);
                assert!(
                    ack.wait_bucket(tid(BUCKET), READ_BARRIER),
                    "its place is released"
                );
                assert!(held.seen().is_empty());
                assert_eq!(sync.count(), 0);
                assert_eq!(ack.counts(), (0, 0));
            }

            /// DENY: a PUT with a precondition (`If-None-Match` or `If-Match`, guard G3) is never answered early: it is
            /// not eligible, and `permit_early` refuses it rather than answer it. PRESERVE: its unconditional twin is
            /// eligible and is answered with a job holding its one record.
            #[test]
            fn a_precondition_put_is_never_answered_early() {
                let stand_ins = bed_view::fixture();
                let reads = ExecReads::new(bed_view::store(BucketState::Active), &stand_ins);
                for condition in [
                    PutCondition::IfNoneMatchAny,
                    PutCondition::IfMatch(b"\"etag\"".to_vec()),
                ] {
                    let mut fx = Fx::std();
                    let store = MemStore::default();
                    let mut put = open(&mut fx, &store, 3);
                    send(&fx, &mut put, b"abc");
                    assert!(
                        put.early_eligible(),
                        "harness: the unconditional stream is eligible"
                    );
                    put.with_condition(condition);
                    assert!(!put.early_eligible());
                    let early = bed_view::block(put.permit_early(
                        &fx.s,
                        &reads,
                        lb_service().admission,
                        &permit_abc(),
                        audit_ok(),
                        LAST_MODIFIED_NS,
                        fx.at(3),
                    ));
                    assert!(
                        matches!(early, Early::Answer(PutAnswer::Refused(_))),
                        "{early:?}"
                    );
                }
                let mut fx = Fx::std();
                let store = MemStore::default();
                let mut put = open(&mut fx, &store, 3);
                send(&fx, &mut put, b"abc");
                match bed_view::block(put.permit_early(
                    &fx.s,
                    &reads,
                    lb_service().admission,
                    &permit_abc(),
                    audit_ok(),
                    LAST_MODIFIED_NS,
                    fx.at(3),
                )) {
                    Early::Acked(c, job) => {
                        assert_eq!(committed_put(&c).etag, pv("etag-abc"));
                        assert_eq!(job.ready.receipts().len(), 1);
                        assert_eq!(job.commit_id, put.commit_id());
                    }
                    other => panic!("not answered: {other:?}"),
                }
                assert_eq!(put.state(), PutState::Committed);
            }
        }
    }
}

/// DENY (SEAM-08 INV-RPC-01 at the re-run): a permit presented on a session whose authenticated peer does not
/// authorize the PUT's namespace gets the concealed answer, 5 + `DM_OWNERSHIP`, and nothing is published (the session
/// key and permit key are the fixture's, so only the peer check refuses). PRESERVE: the admitting session's re-run,
/// `put_abc_publishes_with_the_oracle_permit`.
#[test]
fn deny_rerun_on_a_session_whose_peer_does_not_authorize_the_scope() {
    let mut fx = Fx::std();
    let other = Fx::from(Spec {
        peer: vec![B],
        ..spec()
    });
    let store = MemStore::default();
    let publisher = Pub::new(Then::Commit);
    let mut put = open(&mut fx, &store, 3);
    send(&fx, &mut put, b"abc");
    refused(
        run(&other, &mut put, &permit_abc(), &publisher),
        PutCheck::Publication,
        RpcStatus::NamespaceMismatch,
        dm::DM_OWNERSHIP,
    );
    nothing_published(&put, &publisher);
}

/// PRESERVE (i) (M16's red test): a body that streams longer than `ttl_ms` publishes while the token's first-sight entry
/// is still held: the re-run never runs step 4.
#[test]
fn preserve_rerun_after_ttl_with_the_entry_held() {
    let mut fx = Fx::std();
    let store = MemStore::default();
    let publisher = Pub::new(Then::Commit);
    let mut put = open(&mut fx, &store, 3);
    send(&fx, &mut put, b"abc");
    assert_eq!(fx.s.seen.len(), 1, "the entry is held");
    let late = fx.at(40_000);
    completed(run_at(&fx, &mut put, &permit_abc(), &publisher, late));
    assert_eq!(fx.s.seen.len(), 1);
}

/// PRESERVE (SEAM-14 step 4 at the head only; the SEAM-14 owner nv-stx7's condition on the lb's 5 s object-token
/// TTL, 7 November 2026): a PUT whose token lives 5 s (`DATA_TOKEN_TTL_MS`) publishes when its permit arrives 5 s + 1 ms
/// after the Dispatch head: the PUBLISH re-run never repeats step 4. The head refuses the same token at that time, so
/// the token really is a 5 s one.
#[test]
fn preserve_a_5s_token_publishes_after_its_ttl() {
    let mut fx = Fx::std();
    let store = MemStore::default();
    let publisher = Pub::new(Then::Commit);
    let mut put = open_with(
        &mut fx,
        &store,
        v("token-put-stage-a-ttl5s"),
        3,
        1,
        Seq(0xC1),
    );
    send(&fx, &mut put, b"abc");
    let late = fx.at(5_002);
    completed(run_at(&fx, &mut put, &permit_abc(), &publisher, late));
    assert_eq!(publisher.count(), 1);
    let g = fx.reserve_class(A, 2, 2, late).unwrap().grant_id;
    let mut env = put_with(
        A,
        &lb_put_claim(A),
        v("token-put-stage-a-ttl5s"),
        GEN,
        Some(3),
        g,
    );
    set_attempt(&mut env, 2);
    deny_capability(fx.admit(&env, late));
}

/// PRESERVE (ii) (M22's red test): the entry has been reclaimed and the one-entry table refilled with a live entry (a
/// GET of capability 64 admitted after the PUT token's `ttl_ms`), and the PUT still publishes: the re-run takes no
/// `SeenTable`.
#[test]
fn preserve_rerun_after_ttl_with_the_entry_reclaimed() {
    let mut fx = Fx::from(Spec {
        limits: ExecLimits {
            seen_entries: 1,
            ..ExecLimits::default()
        },
        ..spec()
    });
    let store = MemStore::default();
    let publisher = Pub::new(Then::Commit);
    let mut put = open(&mut fx, &store, 3);
    send(&fx, &mut put, b"abc");
    let after = fx.at(31_001);
    let g = fx.reserve(A, 2, after);
    let mut env = get(A, "token-get-a-cap2", g);
    set_attempt(&mut env, 2);
    dmut(&mut env).capability_id = raw(CAP2).to_vec();
    admitted(fx.admit(&env, after));
    // the table holds one entry and it is capability 64's: the PUT token's was reclaimed to admit it
    assert_eq!(fx.s.seen.len(), 1);
    completed(run_at(
        &fx,
        &mut put,
        &permit_abc(),
        &publisher,
        fx.at(31_002),
    ));
    assert_eq!(publisher.count(), 1);
}

/// PRESERVE (GOAWAY reason DRAIN): after a drain GOAWAY, a re-run inside the drain budget, on the still-live session
/// (a drain stops new admissions, never the session key), publishes. The "after the session closes" half is
/// `deny_rerun_after_teardown`: closing drops the session key, so the re-run fails step 2.
#[test]
fn preserve_goaway_drain_rerun_publishes_while_the_session_lives() {
    let mut fx = Fx::std();
    let store = MemStore::default();
    let publisher = Pub::new(Then::Commit);
    let mut put = open(&mut fx, &store, 3);
    send(&fx, &mut put, b"abc");
    assert!(!fx.s.torn_down());
    completed(run(&fx, &mut put, &permit_abc(), &publisher));
}

/// Fills the session's revocation list with `n` distinct ids that are neither capability 63 nor 64.
fn fill(s: &mut ExecSession, n: usize) -> Vec<ScopedCapabilityId> {
    let ids: Vec<ScopedCapabilityId> = (0..n)
        .map(|i| {
            let mut b = [0xF0; 16];
            b[14] = (i >> 8) as u8;
            b[15] = i as u8;
            ScopedCapabilityId::from_bytes(b).unwrap()
        })
        .collect();
    for id in &ids {
        s.revoke(id).unwrap();
    }
    ids
}

/// DENY (M23's target) and PRESERVE (an insert at exactly the bound): the list takes `REVOCATION_LIST_MAX` ids; the next
/// new id tears the session down, and no entry is evicted.
#[test]
fn revoke_overflow_tears_down_and_evicts_nothing() {
    let mut fx = Fx::std();
    let ids = fill(&mut fx.s, REVOCATION_LIST_MAX);
    assert!(!fx.s.torn_down(), "an insert at exactly the bound succeeds");
    assert_eq!(fx.s.revoked_len(), REVOCATION_LIST_MAX);
    assert!(fx.s.revoke(&cap(CAP2)).is_err());
    assert!(fx.s.torn_down());
    assert_eq!(fx.s.revoked_len(), REVOCATION_LIST_MAX);
    assert!(
        fx.s.revoked.contains(ids[0].as_bytes()),
        "the oldest entry is kept"
    );
    assert!(!fx.s.revoked.contains(&raw(CAP2)));
    // a torn-down session answers every later revoke the same way
    assert!(fx.s.revoke(&ids[1]).is_err());
}

/// DENY (LOW-B1's pair): on a full list a new id tears down; PRESERVE: re-inserting a listed id is `Ok` and uses no
/// room.
#[test]
fn revoke_reinsert_on_a_full_list_is_ok() {
    let mut fx = Fx::std();
    let ids = fill(&mut fx.s, REVOCATION_LIST_MAX);
    fx.s.revoke(&ids[0]).unwrap();
    fx.s.revoke(&ids[REVOCATION_LIST_MAX - 1]).unwrap();
    assert!(!fx.s.torn_down());
    assert_eq!(fx.s.revoked_len(), REVOCATION_LIST_MAX);
    assert!(fx.s.revoke(&cap(CAP)).is_err());
    assert!(fx.s.torn_down());
}

/// DENY (condition 1): a revoked id fails step 7 on its next presentation; PRESERVE (LOW-B5): a queued request under
/// another `capability_id` is admitted after the revoke.
#[test]
fn revoke_denies_the_next_presentation_and_admits_another_id() {
    let mut fx = Fx::std();
    fx.s.revoke(&cap(CAP)).unwrap();
    let g = fx.reserve(A, 1, fx.t0);
    deny_capability(fx.admit(&get(A, "token-get-a", g), fx.at(1)));
    let g = fx.reserve(A, 2, fx.t0);
    let mut env = get(A, "token-get-a-cap2", g);
    set_attempt(&mut env, 2);
    dmut(&mut env).capability_id = raw(CAP2).to_vec();
    admitted(fx.admit(&env, fx.at(1)));
}

/// DENY (M26's target, MED-B3; GOAWAY's "after the session closes" half): after a teardown the in-flight re-run is
/// refused at step 2 (no `HolderContext` can be built without the session key): `Publication`, 4, nothing published.
#[test]
fn deny_rerun_after_teardown() {
    let mut fx = Fx::std();
    let store = MemStore::default();
    let publisher = Pub::new(Then::Commit);
    let mut put = open(&mut fx, &store, 3);
    send(&fx, &mut put, b"abc");
    fill(&mut fx.s, REVOCATION_LIST_MAX);
    assert!(fx.s.revoke(&cap(CAP2)).is_err());
    refused(
        run(&fx, &mut put, &permit_abc(), &publisher),
        PutCheck::Publication,
        RpcStatus::CapabilityInvalid,
        auz::AUZ_CAPABILITY_INVALID,
    );
    nothing_published(&put, &publisher);
}

/// DENY (M26's paired check, which stays green): after a teardown every new admission fails step 2, a token never
/// revoked included.
#[test]
fn deny_admit_after_teardown() {
    let mut fx = Fx::std();
    fill(&mut fx.s, REVOCATION_LIST_MAX);
    assert!(fx.s.revoke(&cap(CAP2)).is_err());
    let g = fx.reserve(A, 1, fx.t0);
    deny_capability(fx.admit(&get(A, "token-get-a", g), fx.at(1)));
}

/// DENY: a duplicate `Dispatch` attaches and draws nothing, so no second stream (and no second pass) exists; PRESERVE:
/// the first stream publishes, once.
#[test]
fn a_duplicate_attaches_and_the_first_stream_publishes_once() {
    let mut fx = Fx::std();
    let store = MemStore::default();
    let publisher = Pub::new(Then::Commit);
    let g = reserve_write(&mut fx, A, 1);
    let env = put(A, "token-put-stage-a", GEN, Some(3), g);
    let a = admitted(fx.admit(&env, fx.at(1)));
    assert!(matches!(
        fx.admit(&env, fx.at(2)),
        Ok(Admission::Duplicate(_))
    ));
    assert_eq!(fx.executions.last(), 1);
    let mut put = accept(&fx, a, &store, Seq(0xC1));
    send(&fx, &mut put, b"abc");
    completed(run(&fx, &mut put, &permit_abc(), &publisher));
    assert_eq!(publisher.count(), 1);
}

/// DENY: an entropy failure refuses the accept with nothing written (`Engine`); PRESERVE: `Seq` accepts (above).
#[test]
fn deny_an_entropy_failure_writes_nothing() {
    let mut fx = Fx::std();
    let store = MemStore::default();
    let g = reserve_write(&mut fx, A, 1);
    let a = admitted(fx.admit(&put(A, "token-put-stage-a", GEN, Some(3), g), fx.at(1)));
    let r = PutExec::accept(
        &fx.s,
        a,
        &store,
        store_scope(),
        lb_peer(),
        Timeouts::default(),
        &EngineLimits::DEFAULT,
        Dry,
        fx.at(1),
    )
    .unwrap_err();
    assert_eq!(r.check, PutCheck::Engine);
    assert!(store.written.lock().unwrap().is_empty());
}

// =====================================================================================================================
// Redaction and the interim code
// =====================================================================================================================

/// `PutExec`'s and the session's `Debug` show neither the permit key's bytes nor the permit's tag (M12's target).
#[test]
fn put_debug_shows_no_key_or_tag() {
    let mut fx = Fx::std();
    let store = MemStore::default();
    let publisher = Pub::new(Then::Commit);
    let mut put = open(&mut fx, &store, 3);
    send(&fx, &mut put, b"abc");
    let tag = pv("permit-abc-tag");
    let tag_dec = format!("{}, {}, {}", tag[0], tag[1], tag[2]);
    let tag_hex = format!("{:02x}, {:02x}", tag[0], tag[1]);
    for text in [format!("{put:?}"), format!("{:?}", fx.s)] {
        for needle in ["6b, 6b", "107, 107", tag_dec.as_str(), tag_hex.as_str()] {
            assert!(!text.contains(needle), "{needle} in {text}");
        }
    }
    let a = run(&fx, &mut put, &permit_abc(), &publisher);
    assert!(!format!("{a:?}").contains(&tag_dec));
}

/// The value of `key = "…"` in a TOML entry.
fn field<'a>(entry: &'a str, key: &str) -> Option<&'a str> {
    entry.lines().find_map(|l| {
        let (k, v) = l.split_once('=')?;
        (k.trim() == key).then(|| v.trim().trim_matches('"'))
    })
}

/// The Q7 interim (§21.4): every status 15 carries `DM_MALFORMED_ENCODING`, whose kind and retry are
/// `TR_PERMIT_MISMATCH`'s (SEAM-20 §3.6). Pinned against `dm.v1.toml` and the SEAM-20 row, the oracle of the owed swap.
#[test]
fn put_permit_interim_code_kind_and_retry() {
    assert_eq!(PERMIT_MISMATCH_INTERIM, dm::DM_MALFORMED_ENCODING);
    let registry = include_str!("../../../../schemas/errors/dm.v1.toml");
    let entry = registry
        .split("[[code]]")
        .find(|e| field(e, "name") == Some("DM_MALFORMED_ENCODING"))
        .expect("DM_MALFORMED_ENCODING in dm.v1.toml");
    assert_eq!(field(entry, "kind"), Some("payload_invalid"));
    assert_eq!(field(entry, "retry"), Some("no"));
    let seam20 = include_str!("../../../../PLANS/architecture/seams/SEAM-20-errors-retries.md");
    assert!(
        seam20
            .lines()
            .any(|l| l == "| `TR_PERMIT_MISMATCH` | `payload_invalid` | `no` |"),
        "SEAM-20 §3.6 TR_PERMIT_MISMATCH row"
    );
    let e = NvStxError::builder(PERMIT_MISMATCH_INTERIM).build();
    assert_eq!(e.kind(), ErrorKind::PayloadInvalid);
}

// =====================================================================================================================
// PILOT multipart S1: an UploadPart through PutExec (admitted by the real `admit`, the real permit MAC and re-run)
// =====================================================================================================================

/// The `Publish` double of a part stream: it records every part commit and answers as scripted; `publish` is never
/// a part's step, so it fails loudly.
struct PartPub {
    answer: Result<u64, ErrorCode>,
    ambiguous: bool,
    parts: RefCell<Vec<PartSeen>>,
}

/// One part commit the double saw: upload, part number, commit, generation and ETag.
type PartSeen = (UploadId, u16, CommitId, InternalGenerationId, Vec<u8>);

impl PartPub {
    fn new(answer: Result<u64, ErrorCode>) -> Self {
        Self {
            answer,
            ambiguous: false,
            parts: RefCell::new(Vec::new()),
        }
    }
}

impl Publish for PartPub {
    async fn publish(&self, _req: &PublishRequest<'_>) -> Result<PublishOutcome, NvStxError> {
        panic!("a part is never published")
    }
    async fn reconcile(
        &self,
        _ctx: &RequestContext,
        _put: &PutRequest,
        _commit_id: CommitId,
    ) -> Result<Reconciled, NvStxError> {
        panic!("a part is never reconciled in the pilot")
    }
    async fn commit_part(&self, req: &PartCommitRequest<'_>) -> Result<PartOutcome, NvStxError> {
        self.parts.borrow_mut().push((
            req.upload_id,
            req.part_number,
            req.staged.commit_id,
            req.staged.put.generation,
            req.staged.etag.clone(),
        ));
        if self.ambiguous {
            return Err(ambiguous(req.staged.commit_id));
        }
        match self.answer {
            Ok(part_generation) => Ok(PartOutcome {
                part_generation,
                commit_ts: 7,
            }),
            Err(c) => Err(NvStxError::builder(c).build()),
        }
    }
}

/// Admits part 2 of `UPLOAD` (3 bytes, the UploadPart stage token and claim) and accepts it.
fn open_part<'s>(fx: &mut Fx, store: &'s MemStore) -> Put<'s> {
    let g = reserve_write(fx, A, 1);
    let a = admitted(fx.admit(&part_with(A, "token-part-stage-a", Some(3), g), fx.at(1)));
    accept(fx, a, store, Seq(0xC1))
}

/// "abc"'s permit with `target` in place of the Put target, signed with the session's permit key.
fn permit_for(target: px::permit_target::Kind) -> px::FinalValidationPermit {
    let mut p = permit_abc();
    p.target = Some(px::PermitTarget { kind: Some(target) });
    sign_permit(&mut p, &permit_key()).unwrap();
    p
}

fn part_permit(part_number: u32) -> px::FinalValidationPermit {
    permit_for(px::permit_target::Kind::Part(px::PermitPart {
        commit_id: vec![0xC1; 16],
        upload_id: raw(UPLOAD).to_vec(),
        part_number,
        generation: raw(GEN).to_vec(),
    }))
}

fn run_part(fx: &Fx, put: &mut Put<'_>, p: &px::FinalValidationPermit, pb: &PartPub) -> PutAnswer {
    block_on(put.permit(
        &fx.s,
        fx.source(),
        p,
        audit_ok(),
        LAST_MODIFIED_NS,
        pb,
        fx.at(3),
    ))
}

/// ALLOW: a part streams like a PUT; with its own Part permit it is committed through `commit_part` (never
/// published), and `Completed` is `PartStaged` (its upload, number, the committed part generation, the PUT ETag rule,
/// the Accepted commit), which the lb's `validate_completed` accepts for a part.
#[test]
fn pilot_part_commits_through_commit_part_and_answers_part_staged() {
    let mut fx = Fx::std();
    let store = MemStore::default();
    let mut put = open_part(&mut fx, &store);
    let accepted = put.accepted();
    send(&fx, &mut put, b"abc");
    let pb = PartPub::new(Ok(2));
    let c = completed(run_part(&fx, &mut put, &part_permit(2), &pb));
    let Some(px::outcome::Kind::PartStaged(s)) = c.outcome.as_ref().and_then(|o| o.kind.as_ref())
    else {
        panic!("not PartStaged: {c:?}");
    };
    assert_eq!(s.upload_id, raw(UPLOAD).to_vec());
    assert_eq!(s.part_number, 2);
    assert_eq!(s.part_generation, 2);
    assert_eq!(s.etag, pv("etag-abc"));
    assert_eq!(s.commit_id, accepted.commit_id);
    nv_stx_rpc::exec::validate_completed(&c, TargetKind::Part, &accepted.commit_id).unwrap();
    assert_eq!(put.state(), PutState::Committed);
    let parts = pb.parts.borrow();
    assert_eq!(parts.len(), 1);
    let (u, n, commit, g, etag) = &parts[0];
    assert_eq!(u.as_bytes(), &raw(UPLOAD));
    assert_eq!(*n, 2);
    assert_eq!(commit.as_bytes().to_vec(), accepted.commit_id);
    assert_eq!(g.as_bytes(), &raw(GEN));
    assert_eq!(*etag, pv("etag-abc"));
}

/// DENY (INV-RPC-06): a part takes only its own Part permit. A Put permit, or a Part permit naming another part
/// number, is refused as a permit binding failure (15), and nothing is committed. PRESERVE: a PUT still refuses a Part
/// permit the same way, and still publishes with its own.
#[test]
fn deny_pilot_part_with_a_put_permit_or_another_parts_permit() {
    for p in [permit_abc(), part_permit(3)] {
        let mut fx = Fx::std();
        let store = MemStore::default();
        let mut put = open_part(&mut fx, &store);
        send(&fx, &mut put, b"abc");
        let pb = PartPub::new(Ok(1));
        refused(
            run_part(&fx, &mut put, &p, &pb),
            PutCheck::Binding,
            RpcStatus::PermitMismatch,
            PERMIT_MISMATCH_INTERIM,
        );
        assert!(pb.parts.borrow().is_empty());
        assert_eq!(put.state(), PutState::Abandoned);
    }
    let mut fx = Fx::std();
    let store = MemStore::default();
    let mut put = open(&mut fx, &store, 3);
    send(&fx, &mut put, b"abc");
    let publisher = Pub::new(Then::Commit);
    refused(
        run(&fx, &mut put, &part_permit(2), &publisher),
        PutCheck::Binding,
        RpcStatus::PermitMismatch,
        PERMIT_MISMATCH_INTERIM,
    );
    nothing_published(&put, &publisher);
    let mut fx = Fx::std();
    let mut put = open(&mut fx, &store, 3);
    send(&fx, &mut put, b"abc");
    completed(run(&fx, &mut put, &permit_abc(), &publisher));
}

/// DENY: a part whose upload is gone (absent, aborted, another key's) is the concealed `ERR_CONCEALED_NOT_FOUND`,
/// FAILED 23 with that code; an ambiguous part commit is never a success (unresolved `IO_COMMIT_AMBIGUOUS`, pilot: no
/// reconcile).
#[test]
fn deny_pilot_part_upload_missing_or_commit_ambiguous() {
    let mut fx = Fx::std();
    let store = MemStore::default();
    let mut put = open_part(&mut fx, &store);
    send(&fx, &mut put, b"abc");
    let pb = PartPub::new(Err(err::ERR_CONCEALED_NOT_FOUND));
    refused(
        run_part(&fx, &mut put, &part_permit(2), &pb),
        PutCheck::Publish,
        RpcStatus::Failed,
        err::ERR_CONCEALED_NOT_FOUND,
    );
    assert_eq!(put.outcome(), Outcome::Resolved);

    let mut fx = Fx::std();
    let mut put = open_part(&mut fx, &store);
    send(&fx, &mut put, b"abc");
    let mut pb = PartPub::new(Ok(1));
    pb.ambiguous = true;
    refused(
        run_part(&fx, &mut put, &part_permit(2), &pb),
        PutCheck::Reconcile,
        RpcStatus::OutcomeUnknown,
        io::IO_COMMIT_AMBIGUOUS,
    );
    assert_eq!(put.outcome(), Outcome::Publishing);
}

// =====================================================================================================================
// WP-D2-02 slice 2: object.pre-publish at W5 on a real PUT (SEAM-16 §3.9 0x0006, §3.10.4 `deny` policy)
// =====================================================================================================================

#[cfg(feature = "bed-config-source")]
mod pre_publish_w5 {
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use nv_stx_errors::ext;
    use nv_stx_extension_api::dispatch::{
        CandidateView, HookDispatcher, MetadataView, PrePublishOutcome,
    };
    use nv_stx_extension_api::errors::ExtError;
    use nv_stx_extension_api::hooks::{BoundedReason, GateOutcome, HookId};
    use nv_stx_extension_api::plan::{PlanOperation, PlanRef};
    use nv_stx_types::context::RequestContext;

    use super::*;
    use crate::exec::pre_publish::PrePublishGate;

    /// What the gate saw of one candidate: hook code, key, size, content type, request metadata.
    type Candidate = (u16, Vec<u8>, u64, Vec<u8>, Vec<(Vec<u8>, Vec<u8>)>);

    /// A pre-publish gate that answers with one result and records each candidate it was shown.
    struct Gate(Result<PrePublishOutcome, ExtError>, Mutex<Vec<Candidate>>);

    impl HookDispatcher for Gate {
        fn plan(&self, _: &RequestContext, _: PlanOperation) -> Result<PlanRef, ExtError> {
            Ok(PlanRef::Empty)
        }
        fn metadata_gate(
            &self,
            _: &RequestContext,
            _: HookId,
            _: MetadataView<'_>,
            _: Duration,
        ) -> Result<GateOutcome, ExtError> {
            panic!("W5 never asks put.admit")
        }
        fn pre_publish(
            &self,
            _: &RequestContext,
            hook: HookId,
            c: CandidateView<'_>,
            deadline: Duration,
        ) -> Result<PrePublishOutcome, ExtError> {
            assert_eq!(deadline, Duration::from_secs(2), "SEAM-16 §3.9's default");
            self.1.lock().unwrap().push((
                hook.code(),
                c.key.to_vec(),
                c.size,
                c.content_type.to_vec(),
                c.user_metadata
                    .iter()
                    .map(|(n, v)| (n.to_vec(), v.to_vec()))
                    .collect(),
            ));
            self.0.clone()
        }
    }

    /// One PUT of "abc" through `PutExec` with `answer` as its pre-publish gate: the answer, the publisher, the PUT and
    /// what the gate saw.
    fn put_through(
        answer: Result<PrePublishOutcome, ExtError>,
    ) -> (
        PutAnswer,
        Pub,
        Fx,
        Vec<Candidate>,
        CommitId,
        PutState,
        Outcome,
    ) {
        let mut fx = Fx::std();
        let store = MemStore::default();
        let mut put = open(&mut fx, &store, 3);
        let gate = Arc::new(Gate(answer, Mutex::new(Vec::new())));
        put.set_pre_publish(Some(PrePublishGate {
            gate: gate.clone(),
            package: [0x5A; 32],
            optional: false,
            receipts: None,
        }));
        send(&fx, &mut put, b"abc");
        let publisher = Pub::new(Then::Commit);
        let a = run(&fx, &mut put, &permit_abc(), &publisher);
        if matches!(a, PutAnswer::Refused(_)) {
            nothing_published(&put, &publisher);
        }
        let seen = gate.1.lock().unwrap().clone();
        let (commit, state, outcome) = (put.commit_id(), put.state(), put.outcome());
        (a, publisher, fx, seen, commit, state, outcome)
    }

    fn publish(p: &[(&str, &str)]) -> Result<PrePublishOutcome, ExtError> {
        Ok(PrePublishOutcome::Publish {
            metadata: p
                .iter()
                .map(|(n, v)| (n.as_bytes().to_vec(), v.as_bytes().to_vec()))
                .collect(),
        })
    }

    /// ALLOW: the gate is shown the exact candidate once, and the published version carries the request's metadata
    /// plus the proposal under `x-nvstx-plugin-dev-`, in name order.
    #[test]
    fn an_allowing_gate_publishes_once_with_the_prefixed_proposal() {
        let (a, publisher, _fx, seen, commit, state, _) =
            put_through(publish(&[("schema-version", "3"), ("checked", "yes")]));
        let c = completed(a);
        assert_eq!(committed_put(&c).commit_id, commit.as_bytes().to_vec());
        assert_eq!(state, PutState::Committed);
        assert_eq!(seen.len(), 1, "one pre-publish call per PUT");
        let (hook, key, size, _, request_md) = &seen[0];
        assert_eq!(*hook, 0x0006);
        assert!(!key.is_empty());
        assert_eq!(*size, 3);
        let published = publisher.seen.borrow();
        assert_eq!(published.len(), 1);
        let md = &published[0].metadata.user_metadata;
        for (n, v) in request_md {
            assert!(
                md.contains(&(n.clone(), v.clone())),
                "the request's own metadata is kept"
            );
        }
        assert!(md.contains(&(b"x-nvstx-plugin-dev-schema-version".to_vec(), b"3".to_vec())));
        assert!(md.contains(&(b"x-nvstx-plugin-dev-checked".to_vec(), b"yes".to_vec())));
        assert_eq!(md.len(), request_md.len() + 2);
        assert!(md.windows(2).all(|w| w[0].0 < w[1].0), "strictly ascending");
    }

    /// WP-D2-03 task 1 ALLOW: with reuse on, a second PUT of the same bytes and metadata, in the same namespace and
    /// binding domain under the same policy generation, is satisfied by the first PUT's allowing receipt: the gate is
    /// asked once, and both versions carry the proposal. PRESERVE: with reuse off (the default) the gate is asked for
    /// each PUT. (The DENY halves, one per predicate field, are `receipts::tests` and the extension-api unit tests.)
    #[test]
    fn an_identical_re_put_reuses_the_allowing_receipt_only_when_reuse_is_on() {
        use crate::exec::receipts::ReceiptBook;
        use nv_stx_types::id::NodeId;
        for (reuse, calls) in [(Some(60_000), 1), (None, 2)] {
            let gate = Arc::new(Gate(publish(&[("checked", "yes")]), Mutex::new(Vec::new())));
            let book = Arc::new(
                ReceiptBook::new(
                    NodeId::from_bytes([0x11; 16]).unwrap(),
                    [0x5A; 32],
                    1,
                    reuse,
                )
                .unwrap(),
            );
            let mut published = Vec::new();
            for _ in 0..2 {
                let mut fx = Fx::std();
                let store = MemStore::default();
                let mut put = open(&mut fx, &store, 3);
                put.set_pre_publish(Some(PrePublishGate {
                    gate: gate.clone(),
                    package: [0x5A; 32],
                    optional: false,
                    receipts: Some(book.clone()),
                }));
                send(&fx, &mut put, b"abc");
                let publisher = Pub::new(Then::Commit);
                completed(run(&fx, &mut put, &permit_abc(), &publisher));
                published.push(publisher.seen.borrow()[0].metadata.clone());
            }
            assert_eq!(gate.1.lock().unwrap().len(), calls, "{reuse:?}");
            assert_eq!(published[0], published[1]);
            assert!(
                published[1]
                    .user_metadata
                    .contains(&(b"x-nvstx-plugin-dev-checked".to_vec(), b"yes".to_vec()))
            );
        }
    }

    /// WP-D2-03 task 2 DENY: the gate allows, but its receipt has expired by the time the kernel decides (a clock that
    /// jumps past the receipt's lifetime between mint and decision), so the candidate is not released: the PUT is
    /// abandoned at W5 with nothing published, never published on the answer alone. The ALLOW half is the re-PUT test
    /// above, whose every publication passes the release decision.
    #[test]
    fn an_allow_without_a_releasing_receipt_publishes_nothing() {
        use crate::exec::receipts::ReceiptBook;
        use nv_stx_types::id::NodeId;
        use std::sync::atomic::{AtomicU64, Ordering};
        static T: AtomicU64 = AtomicU64::new(1_000);
        fn jumping() -> u64 {
            T.fetch_add(10, Ordering::SeqCst)
        }
        let gate = Arc::new(Gate(publish(&[]), Mutex::new(Vec::new())));
        let book = Arc::new(
            ReceiptBook::with_clock(
                NodeId::from_bytes([0x11; 16]).unwrap(),
                [0x5A; 32],
                1,
                Some(1),
                jumping,
            )
            .unwrap(),
        );
        let mut fx = Fx::std();
        let store = MemStore::default();
        let mut put = open(&mut fx, &store, 3);
        put.set_pre_publish(Some(PrePublishGate {
            gate: gate.clone(),
            package: [0x5A; 32],
            optional: true,
            receipts: Some(book),
        }));
        send(&fx, &mut put, b"abc");
        let publisher = Pub::new(Then::Commit);
        let a = run(&fx, &mut put, &permit_abc(), &publisher);
        assert!(matches!(a, PutAnswer::Refused(_)), "{a:?}");
        nothing_published(&put, &publisher);
        assert_eq!(
            gate.1.lock().unwrap().len(),
            1,
            "the gate was asked and allowed"
        );
    }

    /// WP-D2-03 task 4 (XO: a proposal whose guard generation changed must be refused): the gate's answer is rechecked
    /// inside every publication attempt against the attempt's own BucketRecord and NsPolicy stripe 0. ALLOW: the
    /// admission's generations still hold, so the recheck runs and the PUT publishes with the proposal. DENY: a bucket
    /// pipeline generation or a namespace policy generation that moved since the answer, or a missing record, refuses
    /// with nothing published, after the gate was asked once.
    #[test]
    fn a_proposal_whose_guard_generation_changed_is_refused_at_the_commit() {
        use crate::exec::tests::bed_view;
        use nv_stx_metadata::records::policy_state::BucketState;
        let current = || {
            (
                Some(bed_view::bucket_record(BucketState::Active)),
                Some(bed_view::stripe0(4)),
            )
        };
        let mut moved_pipeline = current();
        if let Some(b) = moved_pipeline.0.as_mut() {
            b.pipeline_generation += 1;
        }
        let cases = [
            (current(), true),
            (moved_pipeline, false),
            ((current().0, Some(bed_view::stripe0(5))), false),
            ((None, current().1), false),
            ((current().0, None), false),
        ];
        for (attempt, publishes) in cases {
            let mut fx = Fx::std();
            let store = MemStore::default();
            let mut put = open(&mut fx, &store, 3);
            let gate = Arc::new(Gate(publish(&[("checked", "yes")]), Mutex::new(Vec::new())));
            put.set_pre_publish(Some(PrePublishGate {
                gate: gate.clone(),
                package: [0x5A; 32],
                optional: false,
                receipts: None,
            }));
            send(&fx, &mut put, b"abc");
            let publisher = Pub::new(Then::Commit).with_attempts(vec![attempt]);
            let a = run(&fx, &mut put, &permit_abc(), &publisher);
            assert_eq!(gate.1.lock().unwrap().len(), 1, "the gate was asked once");
            assert_eq!(
                publisher.gate_runs.get(),
                1,
                "the recheck ran in the attempt"
            );
            if publishes {
                completed(a);
                let md = &publisher.seen.borrow()[0].metadata.user_metadata;
                assert!(md.contains(&(b"x-nvstx-plugin-dev-checked".to_vec(), b"yes".to_vec())));
            } else {
                assert!(matches!(a, PutAnswer::Refused(_)), "{a:?}");
                nothing_published(&put, &publisher);
            }
        }
    }

    /// WP-D2-03 task 4, Q3 (b): a chunked PUT (object-io takes no gate with chunks) rechecks its answer's pipeline and
    /// policy generations on one fresh read just before it publishes. ALLOW: both still hold, so it publishes the
    /// proposal, with no gate on the publication. DENY: a bucket pipeline or namespace policy generation that moved
    /// since the answer, a missing record or a failed read refuses with nothing published, after one read.
    #[test]
    fn a_chunked_proposal_whose_guard_generation_changed_is_refused_before_it_publishes() {
        use crate::exec::tests::bed_view;
        use nv_stx_metadata::records::policy_state::BucketState;
        let current = || {
            (
                Some(bed_view::bucket_record(BucketState::Active)),
                Some(bed_view::stripe0(4)),
            )
        };
        let mut moved_pipeline = current();
        if let Some(b) = moved_pipeline.0.as_mut() {
            b.pipeline_generation += 1;
        }
        let cases = [
            (Some(current()), true),
            (Some(moved_pipeline), false),
            (Some((current().0, Some(bed_view::stripe0(5)))), false),
            (Some((None, current().1)), false),
            (Some((current().0, None)), false),
            // the read itself fails
            (None, false),
        ];
        let body = [0x07u8; 100];
        let p = permit(
            100,
            pv("sha256-chunked100"),
            pv("md5-chunked100"),
            pv("permit-chunked100-tag"),
        );
        for (attempt, publishes) in cases {
            let mut fx = Fx::std();
            let store = MemStore::default();
            let mut put = open_chunked(&mut fx, &store);
            let gate = Arc::new(Gate(publish(&[("checked", "yes")]), Mutex::new(Vec::new())));
            put.set_pre_publish(Some(PrePublishGate {
                gate: gate.clone(),
                package: [0x5A; 32],
                optional: false,
                receipts: None,
            }));
            send(&fx, &mut put, &body);
            let publisher = Pub::new(Then::Commit).with_attempts(attempt.into_iter().collect());
            let a = run(&fx, &mut put, &p, &publisher);
            assert_eq!(gate.1.lock().unwrap().len(), 1, "the gate was asked once");
            assert_eq!(
                publisher.facts_reads.get(),
                1,
                "one fresh read before publishing"
            );
            assert_eq!(
                publisher.gate_runs.get(),
                0,
                "no gate rides a chunked publication"
            );
            if publishes {
                completed(a);
                let md = &publisher.seen.borrow()[0].metadata.user_metadata;
                assert!(md.contains(&(b"x-nvstx-plugin-dev-checked".to_vec(), b"yes".to_vec())));
            } else {
                assert!(matches!(a, PutAnswer::Refused(_)), "{a:?}");
                nothing_published(&put, &publisher);
            }
        }
    }

    /// PRESERVE: an empty proposal publishes the request's metadata unchanged.
    #[test]
    fn an_empty_proposal_publishes_the_request_metadata_unchanged() {
        let (a, publisher, _fx, seen, ..) = put_through(publish(&[]));
        completed(a);
        assert_eq!(publisher.seen.borrow()[0].metadata.user_metadata, seen[0].4);
    }

    /// DENY and every non-answer: the PUT is abandoned at W5 with nothing published, under SEAM-16 §6.1's code.
    #[test]
    fn every_answer_but_an_accepted_proposal_abandons_the_put_unpublished() {
        let r = || BoundedReason::new("schema");
        let cases = [
            (
                Ok(PrePublishOutcome::Deny { reason: r() }),
                ext::EXT_HOOK_DENIED,
            ),
            (
                Ok(PrePublishOutcome::Indeterminate { reason: r() }),
                ext::EXT_HOOK_INDETERMINATE,
            ),
            (Err(ExtError::HookError), ext::EXT_HOOK_ERROR),
            (Err(ExtError::HookTimeout), ext::EXT_HOOK_TIMEOUT),
            (Err(ExtError::WorkerCrashed), ext::EXT_WORKER_CRASHED),
            (Err(ExtError::ProviderMissing), ext::EXT_PROVIDER_MISSING),
            (
                Err(ExtError::ProviderUnavailable),
                ext::EXT_PROVIDER_UNAVAILABLE,
            ),
            // out of bounds: the recheck refuses what the SDK would, and a proposal into another namespace
            (
                publish(&[("x-amz-acl", "public-read")]),
                ext::EXT_HOOK_ERROR,
            ),
            (publish(&[("k", "a\r\nb")]), ext::EXT_HOOK_ERROR),
            (publish(&[("k", " edge")]), ext::EXT_HOOK_ERROR),
            (
                publish(&[
                    ("k", &"v".repeat(256)),
                    ("l", &"v".repeat(256)),
                    ("m", &"v".repeat(256)),
                    ("n", &"v".repeat(256)),
                    ("o", &"v".repeat(256)),
                    ("p", &"v".repeat(256)),
                    ("q", &"v".repeat(256)),
                    ("r", &"v".repeat(200)),
                ]),
                ext::EXT_HOOK_ERROR,
            ),
        ];
        for (answer, want) in cases {
            let (a, publisher, _fx, seen, _, state, outcome) = put_through(answer.clone());
            refused(a, PutCheck::PrePublish, RpcStatus::Failed, want);
            assert_eq!(publisher.count(), 0, "{answer:?}");
            assert_eq!((state, outcome), (PutState::Abandoned, Outcome::Resolved));
            assert_eq!(seen.len(), 1, "{answer:?}");
        }
    }

    /// PRESERVE: without a bound gate no pre-publish hook runs and the request's metadata publishes as sent.
    #[test]
    fn no_gate_runs_no_hook() {
        let mut fx = Fx::std();
        let store = MemStore::default();
        let mut put = open(&mut fx, &store, 3);
        put.set_pre_publish(None);
        send(&fx, &mut put, b"abc");
        let publisher = Pub::new(Then::Commit);
        completed(run(&fx, &mut put, &permit_abc(), &publisher));
        assert_eq!(publisher.count(), 1);
    }
}

/// WP-D2-02 slice 2 (the XO's HIGH on L4): a client PUT whose `x-amz-meta-*` names a binding's `x-nvstx-plugin-*`
/// namespace is refused at accept, before any byte, with no gate bound (DENY); a PUT with ordinary metadata, including
/// a name that only contains the text, is accepted (ALLOW).
#[test]
fn a_client_put_into_the_plugin_metadata_namespace_is_refused_without_a_gate() {
    let with_metadata = |name: &[u8]| {
        let mut fx = Fx::std();
        let g = reserve_write(&mut fx, A, 1);
        let mut env = put_with(A, &lb_put_claim(A), v("token-put-stage-a"), GEN, Some(3), g);
        set_attempt(&mut env, 1);
        let Some(proto::envelope::Body::Dispatch(d)) = env.body.as_mut() else {
            unreachable!("put_with builds a Dispatch")
        };
        let Some(px::target_identity::Kind::Put(t)) =
            d.target.as_mut().and_then(|t| t.kind.as_mut())
        else {
            unreachable!("put_with targets a PUT")
        };
        t.user_metadata = vec![px::UserMetadataEntry {
            name: name.to_vec(),
            value: b"yes".to_vec(),
        }];
        let a = admitted(fx.admit(&env, fx.at(1)));
        let store = MemStore::default();
        let r = PutExec::accept(
            &fx.s,
            a,
            &store,
            store_scope(),
            lb_peer(),
            Timeouts::default(),
            &RECORD_PATH,
            Seq(0xC1),
            fx.at(1),
        )
        .map(|_| ());
        (r, store.written.lock().unwrap().len())
    };
    for forged in [
        &b"x-nvstx-plugin-dev-checked"[..],
        b"x-nvstx-plugin-other-binding-k",
        b"x-nvstx-plugin-",
    ] {
        let (r, written) = with_metadata(forged);
        let e = r.expect_err("a forged plugin annotation is refused");
        assert_eq!(
            (e.check, e.status, e.error.code()),
            (
                PutCheck::ReservedMetadata,
                RpcStatus::Failed,
                nv_stx_errors::dm::DM_INVALID_NAME
            )
        );
        assert_eq!(written, 0, "nothing staged");
    }
    for ordinary in [
        &b"checked"[..],
        b"my-x-nvstx-plugin-note",
        b"x-nvstx-pluginx",
    ] {
        assert!(with_metadata(ordinary).0.is_ok(), "{ordinary:?}");
    }
}

// =====================================================================================================================
// WP-D2-03 task 3: put.inspect at W2 on a whole PUT's first window (SEAM-16 §3.9 0x0002, M1 bounded inspection)
// =====================================================================================================================

#[cfg(feature = "bed-config-source")]
mod put_inspect_w2 {
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use nv_stx_errors::ext;
    use nv_stx_extension_api::dispatch::{HookDispatcher, MetadataView, WindowView};
    use nv_stx_extension_api::errors::ExtError;
    use nv_stx_extension_api::hooks::{BoundedReason, GateOutcome, HookId};
    use nv_stx_extension_api::plan::{PlanOperation, PlanRef};
    use nv_stx_types::context::RequestContext;

    use super::*;
    use crate::exec::pre_publish::PrePublishGate;

    /// What the gate saw of one window: hook code, size, offset, eos, bytes, digest.
    type Seen = (u16, u64, u64, bool, Vec<u8>, [u8; 32]);

    /// A put.inspect gate that answers with one result and records each window it was shown.
    struct Inspector(Result<GateOutcome, ExtError>, Mutex<Vec<Seen>>);

    impl HookDispatcher for Inspector {
        fn plan(&self, _: &RequestContext, _: PlanOperation) -> Result<PlanRef, ExtError> {
            Ok(PlanRef::Empty)
        }
        fn metadata_gate(
            &self,
            _: &RequestContext,
            _: HookId,
            _: MetadataView<'_>,
            _: Duration,
        ) -> Result<GateOutcome, ExtError> {
            panic!("W2 never asks put.admit")
        }
        fn pre_publish(
            &self,
            _: &RequestContext,
            _: HookId,
            _: nv_stx_extension_api::dispatch::CandidateView<'_>,
            _: Duration,
        ) -> Result<nv_stx_extension_api::dispatch::PrePublishOutcome, ExtError> {
            panic!("W2 never asks object.pre-publish")
        }
        fn inspect_window(
            &self,
            _: &RequestContext,
            hook: HookId,
            w: WindowView<'_>,
            _: Duration,
        ) -> Result<GateOutcome, ExtError> {
            self.1.lock().unwrap().push((
                hook.code(),
                w.size,
                w.offset,
                w.eos,
                w.bytes.to_vec(),
                w.sha256,
            ));
            self.0.clone()
        }
    }

    /// One PUT of "abc" with `answer` as its put.inspect gate: the window's result, the PUT and what the gate saw.
    fn window_through(
        answer: Result<GateOutcome, ExtError>,
    ) -> (Result<(), PutRefused>, PutState, Vec<Seen>) {
        let mut fx = Fx::std();
        let store = MemStore::default();
        let mut put = open(&mut fx, &store, 3);
        let gate = Arc::new(Inspector(answer, Mutex::new(Vec::new())));
        put.set_put_inspect(Some(PrePublishGate {
            gate: gate.clone(),
            package: [0x5A; 32],
            optional: false,
            receipts: None,
        }));
        let w = px::WindowPosted {
            seq: 0,
            logical_offset: 0,
            len: 3,
            ..px::WindowPosted::default()
        };
        let r = block_on(put.window(&fx.s, &w, b"abc", fx.at(2)));
        let seen = gate.1.lock().unwrap().clone();
        (r, put.state(), seen)
    }

    /// ALLOW: the gate is shown the whole first window once (offset 0, end of stream, its bytes and SHA-256), and the
    /// PUT goes on to commit.
    #[test]
    fn a_continue_lets_the_window_stage_and_the_put_commit() {
        let mut fx = Fx::std();
        let store = MemStore::default();
        let mut put = open(&mut fx, &store, 3);
        let gate = Arc::new(Inspector(Ok(GateOutcome::Continue), Mutex::new(Vec::new())));
        put.set_put_inspect(Some(PrePublishGate {
            gate: gate.clone(),
            package: [0x5A; 32],
            optional: false,
            receipts: None,
        }));
        send(&fx, &mut put, b"abc");
        let publisher = Pub::new(Then::Commit);
        completed(run(&fx, &mut put, &permit_abc(), &publisher));
        assert_eq!(publisher.count(), 1);
        let seen = gate.1.lock().unwrap().clone();
        assert_eq!(seen.len(), 1, "one put.inspect call per PUT");
        let (hook, size, offset, eos, bytes, sha) = &seen[0];
        assert_eq!((*hook, *size, *offset, *eos), (0x0002, 3, 0, true));
        assert_eq!(bytes.as_slice(), b"abc");
        let want = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, b"abc");
        assert_eq!(sha.as_slice(), want.as_ref());
    }

    /// DENY and every failure: the window is refused under SEAM-16 §6.1's code and the PUT is abandoned before it is
    /// staged (policy `deny`, INV-EXT-18).
    #[test]
    fn a_veto_or_a_failed_gate_abandons_the_put_at_w2() {
        let r = || BoundedReason::new("virus");
        let cases = [
            (Ok(GateOutcome::Deny { reason: r() }), ext::EXT_HOOK_DENIED),
            // as for put.admit (`put_admit::gate_failure`): a hook error, an oversize window included, is unavailable
            (Err(ExtError::HookError), ext::EXT_PROVIDER_UNAVAILABLE),
            (Err(ExtError::HookTimeout), ext::EXT_HOOK_TIMEOUT),
            (Err(ExtError::ProviderMissing), ext::EXT_PROVIDER_MISSING),
            (
                Err(ExtError::ProviderUnavailable),
                ext::EXT_PROVIDER_UNAVAILABLE,
            ),
        ];
        for (answer, want) in cases {
            let (r, state, seen) = window_through(answer.clone());
            let Err(r) = r else {
                panic!("{answer:?} let the window through")
            };
            assert_eq!(
                (r.check, r.status, r.error.code()),
                (PutCheck::PutInspect, RpcStatus::Failed, want),
                "{answer:?}"
            );
            assert_eq!(state, PutState::Abandoned, "{answer:?}");
            assert_eq!(seen.len(), 1, "{answer:?}");
        }
    }

    /// DENY (nv-stx6's condition 1): a dispatcher that does not implement put.inspect (any provider but the dev-gate
    /// family) refuses the window by the trait's default, so the PUT is abandoned and no byte is forwarded.
    #[test]
    fn a_dispatcher_without_inspection_refuses_the_window() {
        struct Plain;
        impl HookDispatcher for Plain {
            fn plan(&self, _: &RequestContext, _: PlanOperation) -> Result<PlanRef, ExtError> {
                Ok(PlanRef::Empty)
            }
            fn metadata_gate(
                &self,
                _: &RequestContext,
                _: HookId,
                _: MetadataView<'_>,
                _: Duration,
            ) -> Result<GateOutcome, ExtError> {
                panic!("W2 never asks put.admit")
            }
            fn pre_publish(
                &self,
                _: &RequestContext,
                _: HookId,
                _: nv_stx_extension_api::dispatch::CandidateView<'_>,
                _: Duration,
            ) -> Result<nv_stx_extension_api::dispatch::PrePublishOutcome, ExtError> {
                panic!("W2 never asks object.pre-publish")
            }
        }
        let mut fx = Fx::std();
        let store = MemStore::default();
        let mut put = open(&mut fx, &store, 3);
        put.set_put_inspect(Some(PrePublishGate {
            gate: Arc::new(Plain),
            package: [0x5A; 32],
            optional: false,
            receipts: None,
        }));
        let w = px::WindowPosted {
            seq: 0,
            logical_offset: 0,
            len: 3,
            ..px::WindowPosted::default()
        };
        let Err(r) = block_on(put.window(&fx.s, &w, b"abc", fx.at(2))) else {
            panic!("the default inspect_window let a window through")
        };
        assert_eq!(
            (r.check, r.error.code()),
            (PutCheck::PutInspect, ext::EXT_PROVIDER_UNAVAILABLE)
        );
        assert_eq!(put.state(), PutState::Abandoned);
    }

    /// A 0-byte PUT with `answer` as its put.inspect gate: its `StreamEnd`'s result, the publisher's count after a
    /// permit when the stream ended, the PUT's state and what the gate saw.
    fn empty_through(
        answer: Result<GateOutcome, ExtError>,
    ) -> (Result<(), PutRefused>, usize, PutState, Vec<Seen>) {
        let mut fx = Fx::std();
        let store = MemStore::default();
        let mut put = open(&mut fx, &store, 0);
        let gate = Arc::new(Inspector(answer, Mutex::new(Vec::new())));
        put.set_put_inspect(Some(PrePublishGate {
            gate: gate.clone(),
            package: [0x5A; 32],
            optional: false,
            receipts: None,
        }));
        let end = put.stream_end(&fx.s, &px::StreamEnd { total_len: 0 }, fx.at(2));
        let publisher = Pub::new(Then::Commit);
        if end.is_ok() {
            let p = permit(
                0,
                unhex(SHA256_EMPTY),
                unhex(MD5_EMPTY),
                pv("permit-empty-tag"),
            );
            completed(run(&fx, &mut put, &p, &publisher));
        }
        let seen = gate.1.lock().unwrap().clone();
        (end, publisher.count(), put.state(), seen)
    }

    /// DENY (the XO's HIGH on M1, fail closed): a 0-byte PUT posts no window, yet the gate is shown one empty window,
    /// and a missing provider, a failure or a veto abandons the PUT with nothing published.
    #[test]
    fn a_zero_byte_put_with_its_provider_down_or_a_veto_publishes_nothing() {
        let cases = [
            (Err(ExtError::ProviderMissing), ext::EXT_PROVIDER_MISSING),
            (
                Err(ExtError::ProviderUnavailable),
                ext::EXT_PROVIDER_UNAVAILABLE,
            ),
            (
                Ok(GateOutcome::Deny {
                    reason: BoundedReason::new("empty objects refused"),
                }),
                ext::EXT_HOOK_DENIED,
            ),
        ];
        for (answer, want) in cases {
            let (end, published, state, seen) = empty_through(answer.clone());
            let Err(r) = end else {
                panic!("{answer:?} let a 0-byte PUT through")
            };
            assert_eq!(
                (r.check, r.error.code()),
                (PutCheck::PutInspect, want),
                "{answer:?}"
            );
            assert_eq!((published, state), (0, PutState::Abandoned), "{answer:?}");
            assert_eq!(seen.len(), 1, "{answer:?}");
        }
    }

    /// ALLOW: a 0-byte PUT the gate continues is shown one empty, final window with the SHA-256 of nothing, and
    /// publishes once.
    #[test]
    fn a_zero_byte_put_the_gate_continues_is_shown_an_empty_window_and_publishes() {
        let (end, published, state, seen) = empty_through(Ok(GateOutcome::Continue));
        assert!(end.is_ok());
        assert_eq!((published, state), (1, PutState::Committed));
        assert_eq!(seen.len(), 1);
        let (hook, size, offset, eos, bytes, sha) = &seen[0];
        assert_eq!((*hook, *size, *offset, *eos), (0x0002, 0, 0, true));
        assert!(bytes.is_empty());
        assert_eq!(sha.to_vec(), unhex(SHA256_EMPTY));
    }

    /// WP-D2-03 task 5 (SEAM-16 §3.10.4 `skip-on-timeout`): an optional gate's failure is skipped and the PUT commits
    /// as with no gate (ALLOW), while its veto still refuses and a required gate's failure still abandons (DENY).
    #[test]
    fn an_optional_gate_skips_its_failure_but_never_its_veto() {
        let through = |answer: Result<GateOutcome, ExtError>, optional: bool| {
            let mut fx = Fx::std();
            let store = MemStore::default();
            let mut put = open(&mut fx, &store, 3);
            let gate = Arc::new(Inspector(answer, Mutex::new(Vec::new())));
            put.set_put_inspect(Some(PrePublishGate {
                gate: gate.clone(),
                package: [0x5A; 32],
                optional,
                receipts: None,
            }));
            let w = px::WindowPosted {
                seq: 0,
                logical_offset: 0,
                len: 3,
                ..px::WindowPosted::default()
            };
            let r = block_on(put.window(&fx.s, &w, b"abc", fx.at(2)));
            let published = if r.is_ok() {
                let e = px::StreamEnd { total_len: 3 };
                put.stream_end(&fx.s, &e, fx.at(2)).unwrap();
                let publisher = Pub::new(Then::Commit);
                completed(run(&fx, &mut put, &permit_abc(), &publisher));
                publisher.count()
            } else {
                0
            };
            (
                r.map_err(|r| r.error.code()),
                published,
                gate.1.lock().unwrap().len(),
            )
        };
        for failure in [
            ExtError::HookTimeout,
            ExtError::WorkerCrashed,
            ExtError::ProviderMissing,
        ] {
            assert_eq!(through(Err(failure), true), (Ok(()), 1, 1), "{failure:?}");
            assert!(
                through(Err(failure), false).0.is_err(),
                "required {failure:?}"
            );
        }
        let veto = Ok(GateOutcome::Deny {
            reason: BoundedReason::new("virus"),
        });
        assert_eq!(through(veto, true), (Err(ext::EXT_HOOK_DENIED), 0, 1));
        // XO HIGH (fail closed): a failed HELLO or an impostor on the provider socket is ProviderUnavailable, and an
        // optional gate refuses it, nothing published
        assert_eq!(
            through(Err(ExtError::ProviderUnavailable), true),
            (Err(ext::EXT_PROVIDER_UNAVAILABLE), 0, 1)
        );
    }

    /// PRESERVE: without a bound gate no put.inspect runs.
    #[test]
    fn no_gate_runs_no_inspection() {
        let mut fx = Fx::std();
        let store = MemStore::default();
        let mut put = open(&mut fx, &store, 3);
        put.set_put_inspect(None);
        send(&fx, &mut put, b"abc");
        let publisher = Pub::new(Then::Commit);
        completed(run(&fx, &mut put, &permit_abc(), &publisher));
        assert_eq!(publisher.count(), 1);
    }
}

// =====================================================================================================================
// WP-D2-03 task 3: multipart.part-ready on a staged part before its commit (SEAM-16 §3.9 0x0004, M1: no part bytes)
// =====================================================================================================================

#[cfg(feature = "bed-config-source")]
mod part_ready_gate {
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use nv_stx_errors::ext;
    use nv_stx_extension_api::dispatch::{
        CandidateView, HookDispatcher, MetadataView, PartView, PrePublishOutcome,
    };
    use nv_stx_extension_api::errors::ExtError;
    use nv_stx_extension_api::hooks::{BoundedReason, GateOutcome, HookId};
    use nv_stx_extension_api::plan::{PlanOperation, PlanRef};
    use nv_stx_types::context::RequestContext;

    use super::*;
    use crate::exec::pre_publish::PrePublishGate;

    /// What the gate saw of one part: hook code, upload ID text, part number, size.
    type Seen = (u16, Vec<u8>, u16, u64);

    /// A part-ready gate that answers with one result and records each part it was shown; `part_gate: false` leaves
    /// the trait's default (a dispatcher that does not implement the hook).
    struct PartGate(Result<GateOutcome, ExtError>, Mutex<Vec<Seen>>, bool);

    impl HookDispatcher for PartGate {
        fn plan(&self, _: &RequestContext, _: PlanOperation) -> Result<PlanRef, ExtError> {
            Ok(PlanRef::Empty)
        }
        fn metadata_gate(
            &self,
            _: &RequestContext,
            _: HookId,
            _: MetadataView<'_>,
            _: Duration,
        ) -> Result<GateOutcome, ExtError> {
            panic!("a part never asks put.admit here")
        }
        fn pre_publish(
            &self,
            _: &RequestContext,
            _: HookId,
            _: CandidateView<'_>,
            _: Duration,
        ) -> Result<PrePublishOutcome, ExtError> {
            panic!("a part never asks object.pre-publish")
        }
        fn part_gate(
            &self,
            ctx: &RequestContext,
            hook: HookId,
            p: PartView<'_>,
            deadline: Duration,
        ) -> Result<GateOutcome, ExtError> {
            if !self.2 {
                return Err(ExtError::ProviderUnavailable);
            }
            let _ = (ctx, deadline);
            self.1
                .lock()
                .unwrap()
                .push((hook.code(), p.upload_id.to_vec(), p.part_number, p.size));
            self.0.clone()
        }
    }

    /// Part 2 of `UPLOAD` ("abc") with `gate` bound: the answer, the part commits seen and the PUT's state.
    fn part_through(gate: Arc<PartGate>) -> (PutAnswer, usize, PutState) {
        let mut fx = Fx::std();
        let store = MemStore::default();
        let mut put = open_part(&mut fx, &store);
        put.set_part_ready(Some(PrePublishGate {
            gate,
            package: [0x5A; 32],
            optional: false,
            receipts: None,
        }));
        send(&fx, &mut put, b"abc");
        let pb = PartPub::new(Ok(2));
        let a = run_part(&fx, &mut put, &part_permit(2), &pb);
        let commits = pb.parts.borrow().len();
        (a, commits, put.state())
    }

    /// ALLOW: the gate is shown the staged part once (its upload, number and length) before the part commit, and a
    /// `continue` lets the part commit.
    #[test]
    fn a_continue_lets_the_part_commit() {
        let gate = Arc::new(PartGate(
            Ok(GateOutcome::Continue),
            Mutex::new(Vec::new()),
            true,
        ));
        let (a, commits, state) = part_through(gate.clone());
        completed(a);
        assert_eq!((commits, state), (1, PutState::Committed));
        let seen = gate.1.lock().unwrap().clone();
        assert_eq!(seen.len(), 1, "one part-ready call per part");
        let (hook, upload, number, size) = &seen[0];
        assert_eq!((*hook, *number, *size), (0x0004, 2, 3));
        assert!(!upload.is_empty());
    }

    /// DENY and every failure, the trait default included: the part is refused under SEAM-16 §6.1's code with no part
    /// commit (policy `deny`, INV-EXT-18).
    #[test]
    fn a_veto_a_failure_or_a_dispatcher_without_the_hook_refuses_the_part_uncommitted() {
        let cases = [
            (
                Ok(GateOutcome::Deny {
                    reason: BoundedReason::new("part too small"),
                }),
                true,
                ext::EXT_HOOK_DENIED,
            ),
            (Err(ExtError::HookTimeout), true, ext::EXT_HOOK_TIMEOUT),
            (
                Err(ExtError::ProviderMissing),
                true,
                ext::EXT_PROVIDER_MISSING,
            ),
            (
                Ok(GateOutcome::Continue),
                false,
                ext::EXT_PROVIDER_UNAVAILABLE,
            ),
        ];
        for (answer, implemented, want) in cases {
            let gate = Arc::new(PartGate(
                answer.clone(),
                Mutex::new(Vec::new()),
                implemented,
            ));
            let (a, commits, state) = part_through(gate);
            refused(a, PutCheck::PartReady, RpcStatus::Failed, want);
            assert_eq!((commits, state), (0, PutState::Abandoned), "{answer:?}");
        }
    }

    /// PRESERVE: a whole PUT never asks multipart.part-ready, even with the gate bound.
    #[test]
    fn a_whole_put_never_asks_the_part_gate() {
        let mut fx = Fx::std();
        let store = MemStore::default();
        let mut put = open(&mut fx, &store, 3);
        let gate = Arc::new(PartGate(
            Err(ExtError::ProviderUnavailable),
            Mutex::new(Vec::new()),
            true,
        ));
        put.set_part_ready(Some(PrePublishGate {
            gate: gate.clone(),
            package: [0x5A; 32],
            optional: false,
            receipts: None,
        }));
        send(&fx, &mut put, b"abc");
        let publisher = Pub::new(Then::Commit);
        completed(run(&fx, &mut put, &permit_abc(), &publisher));
        assert!(gate.1.lock().unwrap().is_empty());
    }
}

/// WP-D2-03 task 6 (SEAM-16 INV-EXT-22, SEAM-08 INV-RPC-03): with gates bound, a Dispatch whose pinned binding
/// generation is not the one storage's gates run under is refused at admission (row c2), before any gate runs or any
/// byte is staged, so nothing is committed (DENY). The current pin admits, and the PUT commits through storage's own
/// gates (ALLOW). With no gate bound no binding pin is checked (PRESERVE, the zero-plugin host).
#[test]
fn a_stale_binding_pin_is_refused_while_gates_are_bound() {
    use nv_stx_errors::dm;
    let put_env = |fx: &mut Fx| {
        let g = reserve_write(fx, A, 1);
        let mut env = put_with(A, &lb_put_claim(A), v("token-put-stage-a"), GEN, Some(3), g);
        set_attempt(&mut env, 1);
        env
    };
    // DENY: the fixtures pin binding 1; storage's gates run under generation 2
    let mut fx = Fx::std();
    fx.s.set_bindings(Some(2));
    let env = put_env(&mut fx);
    deny(
        fx.admit(&env, fx.at(1)),
        AdmitCheck::Binding,
        RpcStatus::StaleGeneration,
        dm::DM_STALE_GENERATION,
    );
    assert_eq!(
        fx.s.dedupe_len(),
        0,
        "nothing admitted, so nothing can be staged or committed"
    );
    // ALLOW: the current pin admits, and the PUT commits
    let mut fx = Fx::std();
    fx.s.set_bindings(Some(1));
    let store = MemStore::default();
    let mut put = open(&mut fx, &store, 3);
    send(&fx, &mut put, b"abc");
    let publisher = Pub::new(Then::Commit);
    completed(run(&fx, &mut put, &permit_abc(), &publisher));
    assert_eq!(publisher.count(), 1);
    // PRESERVE: no gate bound, no binding pin checked
    let mut fx = Fx::std();
    fx.s.set_bindings(None);
    let env = put_env(&mut fx);
    admitted(fx.admit(&env, fx.at(1)));
}
