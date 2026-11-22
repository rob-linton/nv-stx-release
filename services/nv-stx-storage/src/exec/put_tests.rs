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
use nv_stx_kernel::resources::admission::{QuotaCommit, QuotaMode};
use nv_stx_object_io::pipeline::engine::{EngineLimits, PutRequest};
use nv_stx_object_io::pipeline::multipart::{PartCommitRequest, PartOutcome};
use nv_stx_object_io::pipeline::publication::{GateFacts, PublishOutcome, PublishRequest};
use nv_stx_object_io::pipeline::quota::{ReleaseRequest, Released, ReserveRequest};
use nv_stx_rpc::exec::server::{PutState, Timeouts};
use nv_stx_rpc::exec::{CANCEL_CLIENT_ABORT, DIGEST_SHA256};
use nv_stx_rpc::permit::{PERMIT_ALG_HMAC_SHA256, permit_mac_input, sign_permit};
use nv_stx_types::ArtifactDigest;
use nv_stx_types::id::ReservationId;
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
    /// E3: the receipt of each record that carries an OBJECT_META, in `metas` order (what a CP-014 scan rebuilds).
    meta_receipts: Mutex<Vec<DurabilityReceipt>>,
    /// E3a: every TLV of each record that carries an OBJECT_META, in `metas` order (a test rewrites the carrier into a
    /// real CP-014 store with the product's own PROFILE_CONTEXT).
    meta_tlvs: Mutex<Vec<Vec<nv_stx_format::record::Tlv>>>,
    /// Option (A): answer a record that carries an OBJECT_META with a receipt whose `logical_length` is off by one, a
    /// step after the durable write that fails (`push_deferred_receipt` refuses it).
    meta_receipt_off: std::sync::atomic::AtomicBool,
    /// Option (A): answer a record that carries an OBJECT_META with a receipt naming another record (the store wrote
    /// it; `DeferredRecord::write` then refuses the receipt).
    meta_receipt_foreign: std::sync::atomic::AtomicBool,
    /// S6.20 E3b-2: when set, a batch holding a record that carries an OBJECT_META fails as its fdatasync would
    /// (`PF_FLUSH_FAILED`), before anything of it is recorded (the carrier never became durable).
    fail_marked: std::sync::atomic::AtomicBool,
    /// S6.27: every `write_records` call (a gathered call's own included: the double joins and writes through it), the
    /// `write_records_gathered` calls, and each gathered record's parts as (address, length).
    write_calls: std::sync::atomic::AtomicUsize,
    gathered_calls: std::sync::atomic::AtomicUsize,
    gathered_parts: Mutex<Vec<Vec<(usize, usize)>>>,
}

impl MemStore {
    /// S6.27: the `write_records` calls made directly, with a joined (flat) payload.
    fn flat_calls(&self) -> usize {
        self.write_calls.load(std::sync::atomic::Ordering::SeqCst)
            - self
                .gathered_calls
                .load(std::sync::atomic::Ordering::SeqCst)
    }
}

impl EncodedStore for MemStore {
    async fn write_records(
        &self,
        scope: &StoreScope,
        batch: WriteBatch<'_>,
    ) -> Result<Vec<DurabilityReceipt>, NvStxError> {
        self.write_calls
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        if self.fail_marked.load(std::sync::atomic::Ordering::SeqCst)
            && batch
                .records
                .iter()
                .any(|r| r.tlvs.iter().any(|t| t.typ == 0x0008))
        {
            return Err(NvStxError::builder(nv_stx_errors::pf::PF_FLUSH_FAILED).build());
        }
        let mut w = self.written.lock().unwrap();
        let mut out = Vec::new();
        for r in batch.records {
            let n = w.len() as u64;
            w.push((r.record_id, r.payload.to_vec(), *r.staging_lease.as_bytes()));
            let meta = r.tlvs.iter().find(|t| t.typ == 0x0008);
            if let Some(t) = meta {
                self.metas
                    .lock()
                    .unwrap()
                    .push((r.record_id, t.value.clone()));
            }
            let receipt = DurabilityReceipt {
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
                // the stored payload's own length, as CP-014's lane issues it (the logical length for a raw record;
                // S6.21 T1: shorter for a compressed one)
                stored_length: r.payload.len() as u64,
                prefix_crc32c: 1,
                // the whole stored payload's CRC-32C, as CP-014's lane issues it (q79 slice 3: the OBJECT_META v7/v8
                // entries carry it)
                payload_crc32c: nv_stx_format::crc32c::crc32c(r.payload),
                representation: r.representation,
                flush_profile: FlushProfile::XfsBufferedFdatasync,
                qualification: Qualification::DevelopmentOnly,
                sync_seq: n + 1,
                writer_epoch: scope.writer_epoch.unwrap(),
                staging_lease_id: r.staging_lease,
                provider_digest: ArtifactDigest::from_cbe([0x42; 32]),
                scope_capability: scope.capability,
            };
            if meta.is_some() {
                self.meta_receipts.lock().unwrap().push(receipt.clone());
                self.meta_tlvs.lock().unwrap().push(r.tlvs.to_vec());
            }
            let mut receipt = receipt;
            if meta.is_some()
                && self
                    .meta_receipt_off
                    .load(std::sync::atomic::Ordering::Relaxed)
            {
                receipt.logical_length += 1;
            }
            if meta.is_some()
                && self
                    .meta_receipt_foreign
                    .load(std::sync::atomic::Ordering::Relaxed)
            {
                receipt.record_id = RecordId::from_bytes([0x5A; 16]).unwrap();
            }
            out.push(receipt);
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

    // S6.27: records where the parts live, then stores their bytes through `write_records` (joined by the test)
    async fn write_records_gathered(
        &self,
        scope: &StoreScope,
        batch: nv_stx_encoded_store::store::GatherBatch<'_>,
    ) -> Result<Vec<DurabilityReceipt>, NvStxError> {
        self.gathered_calls
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        self.gathered_parts
            .lock()
            .unwrap()
            .extend(batch.records.iter().map(|r| {
                r.parts
                    .iter()
                    .map(|p| (p.as_ptr() as usize, p.len()))
                    .collect()
            }));
        let joined: Vec<Vec<u8>> = batch.records.iter().map(|r| r.parts.concat()).collect();
        let records: Vec<nv_stx_encoded_store::store::RecordWrite<'_>> = batch
            .records
            .iter()
            .zip(&joined)
            .map(|(r, p)| r.with_payload(p))
            .collect();
        self.write_records(
            scope,
            WriteBatch {
                lane: batch.lane,
                media: batch.media,
                records: &records,
                stream: batch.stream,
                io: nv_stx_encoded_store::store::WriteIo::Pool,
            },
        )
        .await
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
    digest: Option<[u8; 32]>,
    /// q143 = B: what the verdict matched, in the permit's own algorithm.
    matched: nv_stx_object_io::pipeline::put::Matched,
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
    /// S4.6 slice 3: the writer lock the publication was asked to hold (`Guard::WriterLockHeld`), if any.
    writer: Option<nv_stx_object_io::pipeline::publication::HeldWriter>,
    /// S6.22 A2: the request's head-order flag, and whether it carried no condition (no head-age guard).
    tso_ordered: bool,
    unconditional: bool,
    /// S4.7 folder ACL slice B: the G3 `HeadIs` pin the publication was asked to hold.
    expected_head: Option<nv_stx_object_io::pipeline::engine::ExpectedHead>,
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
    /// The committing attempt's bucket record said Unversioned (`PublishOutcome::unversioned`); `false` by default, a
    /// versioned or suspended bucket.
    unversioned: core::cell::Cell<bool>,
    /// Gate runs so far.
    gate_runs: core::cell::Cell<usize>,
    /// SEAM-21 slice 2: what W1 answers (`None`: an unlimited bucket, the port's default).
    w1: Option<W1>,
    /// SEAM-21 slice 2: `quota_ceiling` probes so far.
    ceiling_reads: core::cell::Cell<usize>,
    /// SEAM-21 slice 2: `quota_reserve` calls so far.
    reserves: core::cell::Cell<usize>,
    /// SEAM-21 slice 2: when set, `quota_ceiling` fails (a CP-019 read that did not answer).
    ceiling_fails: bool,
    /// The quota decision each publication carried, in order.
    quotas: RefCell<Vec<Option<QuotaCommit>>>,
    /// Every release asked for: (reservation, the PUT's CommitId).
    released: RefCell<Vec<(ReservationId, CommitId)>>,
    /// (WP-D2-03 task 4, Q3 (b)) `gate_facts` reads so far: each answers with the first attempt's reads, and with no
    /// attempt the read fails.
    facts_reads: core::cell::Cell<usize>,
}

/// A fake W1's answer (the route tests are bed-only).
#[derive(Clone, Copy)]
#[cfg_attr(not(feature = "bed-config-source"), allow(dead_code))]
enum W1 {
    /// The decision.
    Decide(QuotaCommit),
    /// A refusal with this code (nothing written).
    Refuse(ErrorCode),
    /// An ambiguous W1 commit.
    Ambiguous,
}

/// The fake W1's durable reservation.
#[cfg_attr(not(feature = "bed-config-source"), allow(dead_code))]
fn reservation_id() -> ReservationId {
    ReservationId::from_bytes([0x5A; 16]).unwrap()
}

/// A durable W1 reservation of `amount` bytes under a 100-byte ceiling.
#[cfg_attr(not(feature = "bed-config-source"), allow(dead_code))]
fn reserved_quota(amount: u64) -> QuotaCommit {
    QuotaCommit {
        ceiling: 100,
        mode: QuotaMode::Reserved {
            reservation: Some(reservation_id()),
            amount,
        },
    }
}

/// One publication attempt's reads, as `GateFacts` borrows them.
type Attempt = (
    Option<nv_stx_metadata::records::policy_state::BucketRecord>,
    Option<nv_stx_metadata::records::publication::PolicyStripe>,
);

/// The attempt facts a `Pub` starts with: the bed fixture's records (bucket Active, stripe 0 at 4), one attempt.
fn default_attempts() -> Vec<Attempt> {
    #[cfg(feature = "data-path")]
    {
        use crate::exec::tests::bed_view;
        vec![(
            Some(bed_view::bucket_record(
                nv_stx_metadata::records::policy_state::BucketState::Active,
            )),
            Some(bed_view::stripe0(4)),
        )]
    }
    #[cfg(not(feature = "data-path"))]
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
            unversioned: core::cell::Cell::new(false),
            gate_runs: core::cell::Cell::new(0),
            w1: None,
            ceiling_reads: core::cell::Cell::new(0),
            reserves: core::cell::Cell::new(0),
            ceiling_fails: false,
            quotas: RefCell::new(Vec::new()),
            released: RefCell::new(Vec::new()),
            facts_reads: core::cell::Cell::new(0),
        }
    }

    /// With W1 answering `w1`.
    #[cfg_attr(not(feature = "bed-config-source"), allow(dead_code))]
    fn with_w1(mut self, w1: W1) -> Self {
        self.w1 = Some(w1);
        self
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
        self.quotas.borrow_mut().push(req.quota);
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
            digest: req.verdict.digest().copied(),
            matched: req.verdict.matched(),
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
            writer: req.writer,
            tso_ordered: req.tso_ordered,
            unconditional: matches!(
                req.put.conditional,
                nv_stx_object_io::pipeline::engine::PutCondition::None
            ),
            expected_head: req.put.expected_head,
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
            outbox_events: 1,
            versioned: false,
            unversioned: self.unversioned.get(),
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
            versioned: false,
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

    async fn quota_reserve(
        &self,
        req: &ReserveRequest<'_>,
    ) -> Result<Option<QuotaCommit>, NvStxError> {
        self.reserves.set(self.reserves.get() + 1);
        match self.w1 {
            None => Ok(None),
            Some(W1::Decide(q)) => Ok(Some(q)),
            Some(W1::Refuse(c)) => Err(NvStxError::builder(c).build()),
            Some(W1::Ambiguous) => Err(ambiguous(req.commit_id)),
        }
    }

    // a scripted W1 marks the bucket limited, so the gated reserve runs (and answers the script)
    async fn quota_ceiling(
        &self,
        ctx: &RequestContext,
        bucket: BucketId,
    ) -> Result<Option<u64>, NvStxError> {
        let _ = (ctx, bucket);
        self.ceiling_reads.set(self.ceiling_reads.get() + 1);
        if self.ceiling_fails {
            return Err(NvStxError::builder(md::MD_AUTHORITY_UNAVAILABLE).build());
        }
        Ok(match self.w1 {
            None => None,
            Some(W1::Decide(q)) => Some(q.ceiling),
            Some(W1::Refuse(_) | W1::Ambiguous) => Some(u64::MAX),
        })
    }

    async fn quota_release(&self, req: &ReleaseRequest<'_>) -> Result<Released, NvStxError> {
        self.released
            .borrow_mut()
            .push((req.reservation, req.anchor));
        Ok(Released::Released)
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
    assert_eq!(seen[0].digest.map(|d| d.to_vec()), Some(pv("sha256-abc")));
}

/// The warp-mixed fix (b): ALLOW, a PUT whose publication read an Unversioned bucket record names no version (the
/// client gets no `x-amz-version-id`, as AWS answers a never-versioned bucket). PRESERVE: the default publisher (a
/// bucket that is not Unversioned) still names `null`, in `put_abc_publishes_with_the_oracle_permit`.
#[test]
fn a_never_versioned_buckets_put_names_no_version() {
    let mut fx = Fx::std();
    let store = MemStore::default();
    let mut put = open(&mut fx, &store, 3);
    send(&fx, &mut put, b"abc");
    let publisher = Pub::new(Then::Commit);
    publisher.unversioned.set(true);
    let c = completed(run(&fx, &mut put, &permit_abc(), &publisher));
    let o = committed_put(&c);
    assert_eq!(o.internal_generation, raw(GEN).to_vec());
    assert!(o.public_version_id.is_empty(), "no version named");
    assert_eq!(put.state(), PutState::Committed);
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
    // S6.22 A2 (nv-stx's condition): a PUT stamped from no raw TSO (option (A) off) writes a pre-TSO head
    assert!(!publisher.seen.borrow()[0].tso_ordered);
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
    assert_eq!(s.digest.map(|d| d.to_vec()), Some(pv("sha256-abc")));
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

/// S4.7 folder ACL slice B: a PUT whose `PutTarget` carries `pin`, admitted and accepted as [`open`]'s standard stream.
fn open_pinned<'s>(
    fx: &mut Fx,
    store: &'s MemStore,
    pin: nv_stx_rpc::proto::exec::put_target::ExpectedHead,
) -> Put<'s> {
    let g = reserve_write(fx, A, 1);
    let mut env = put_with(A, &lb_put_claim(A), v("token-put-stage-a"), GEN, Some(3), g);
    let Some(nv_stx_rpc::proto::envelope::Body::Dispatch(d)) = env.body.as_mut() else {
        unreachable!("put_with builds a Dispatch")
    };
    let Some(px::target_identity::Kind::Put(t)) = d.target.as_mut().and_then(|t| t.kind.as_mut())
    else {
        unreachable!("put_with targets a PUT")
    };
    t.expected_head = Some(pin);
    let a = admitted(fx.admit(&env, fx.at(1)));
    accept(fx, a, store, Seq(0xC1))
}

/// S4.7 folder ACL slice B (SEAM-05 G3 `HeadIs`, the carriage half; the guard itself is object-io's):
/// - ALLOW: the lb's pin (a generation, or "no version") reaches the publication unchanged, and an unpinned PUT asks
///   for none (the bucket with no folder, unchanged);
/// - DENY: a publication refusing `IO_SELECTION_MOVED` gives no `Completed`: 23 `FAILED` with that code (never 22, never
///   412's code), the candidate abandoned and the publisher called once (never retried by the exec server).
#[test]
fn s47_folder_put_the_pin_reaches_the_publication_and_a_moved_head_abandons() {
    use nv_stx_object_io::pipeline::engine::ExpectedHead;
    use nv_stx_rpc::proto::exec::put_target::ExpectedHead as Wire;
    for (wire, want) in [
        (
            Wire::ExpectedGeneration(vec![0x7E; 16]),
            ExpectedHead::Version(InternalGenerationId::from_bytes([0x7E; 16]).unwrap()),
        ),
        (Wire::ExpectedNone(true), ExpectedHead::NoVersion),
    ] {
        let mut fx = Fx::std();
        let store = MemStore::default();
        let publisher = Pub::new(Then::Commit);
        let mut put = open_pinned(&mut fx, &store, wire);
        send(&fx, &mut put, b"abc");
        completed(run(&fx, &mut put, &permit_abc(), &publisher));
        assert_eq!(
            publisher.seen.borrow()[0].expected_head,
            Some(want),
            "ALLOW: the pin reaches G3"
        );
    }
    let (_fx, publisher, a, _, _, _) = published_after(Then::Commit);
    completed(a);
    assert_eq!(publisher.seen.borrow()[0].expected_head, None, "no pin");
    let mut fx = Fx::std();
    let store = MemStore::default();
    let publisher = Pub::new(Then::Fail(io::IO_SELECTION_MOVED));
    let mut put = open_pinned(&mut fx, &store, Wire::ExpectedNone(true));
    send(&fx, &mut put, b"abc");
    let a = run(&fx, &mut put, &permit_abc(), &publisher);
    refused(
        a,
        PutCheck::Publish,
        RpcStatus::Failed,
        io::IO_SELECTION_MOVED,
    );
    assert_eq!(publisher.count(), 1, "never retried by the exec server");
    assert_eq!(
        (put.outcome(), put.state()),
        (Outcome::Resolved, PutState::Abandoned),
        "DENY: abandoned, nothing published"
    );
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
    open_crc32c_with(fx, store, (v("token-put-stage-a"), 1024), 3, &RECORD_PATH)
}

/// [`open_crc32c`] for a PUT of `len` bytes presenting `token` under a claim of `range`, under `limits` (q143 = B).
fn open_crc32c_with<'s>(
    fx: &mut Fx,
    store: &'s MemStore,
    token: (Vec<u8>, u64),
    len: u64,
    limits: &EngineLimits,
) -> Put<'s> {
    let a = admit_crc32c(fx, token, len);
    accept_limits(fx, a, store, Seq(0xC1), limits)
}

/// The admitted alg-2 PUT of [`open_crc32c_with`]: `len` bytes presenting `token` under a claim of `range`.
fn admit_crc32c(fx: &mut Fx, token: (Vec<u8>, u64), len: u64) -> Admitted {
    admit_crc32c_in(fx, token, len, None)
}

/// [`admit_crc32c`] with the lb claim's bucket context `bucket` (S6.21 T1: a compressed bucket's); the live authority
/// `fx` was built from must hold the same context ([`fx_with_bucket`]).
fn admit_crc32c_in(
    fx: &mut Fx,
    (token, range): (Vec<u8>, u64),
    len: u64,
    bucket: Option<&BucketContext>,
) -> Admitted {
    let g = reserve_write(fx, A, 1);
    let mut claim = lb_claim_ranged(A, BUCKET, KEY, REQUEST, ByteRange::new(0, range));
    if let Some(b) = bucket {
        claim.bucket = Some(b.clone());
    }
    claim.operation = OperationCode(20);
    claim.access = AccessClass::Write;
    let mut env = put_with(A, &claim, token, GEN, Some(len), g);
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
    a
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
    permit_crc32c_len(crc, 3)
}

/// [`permit_crc32c`] for a body of `len` bytes (q143 = B).
fn permit_crc32c_len(crc: u32, len: u64) -> px::FinalValidationPermit {
    let mut p = permit_abc();
    p.actual_len = len;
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
    assert_eq!(seen[0].digest.map(|d| d.to_vec()), Some(unhex(SHA256_ABC)));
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

/// q143 = B: a CRC-32C PUT of `len` bytes of `body`, posted in 64 KiB windows each with its own CRC-32C, under `limits`,
/// with `gate` as its pre-publish gate; the publisher's record of it.
#[cfg(feature = "data-path")]
fn q143_crc_put(
    b: &[u8],
    limits: &EngineLimits,
    gate: Option<crate::exec::pre_publish::PrePublishGate>,
) -> (Pub, CommitId) {
    let mut fx = Fx::std();
    let store = MemStore::default();
    let publisher = Pub::new(Then::Commit);
    // the d93 reference's [0, 1 MiB) token, under a claim of that range: the standard one's ends at 1024 bytes
    let mut put = open_crc32c_with(
        &mut fx,
        &store,
        (pv("token-put-a-range-1m"), 1 << 20),
        b.len() as u64,
        limits,
    );
    put.set_pre_publish(gate);
    let windows: Vec<&[u8]> = b.chunks(64 << 10).collect();
    send_windows(&fx, &mut put, &windows);
    let crc = nv_stx_format::crc32c::crc32c(b);
    let c = completed(run(
        &fx,
        &mut put,
        &permit_crc32c_len(crc, b.len() as u64),
        &publisher,
    ));
    assert_eq!(committed_put(&c).commit_id, vec![0xC1; 16]);
    (publisher, put.commit_id())
}

/// q143 = B (a), the owner's test "a CRC PUT past the bound stores an empty field 21". A CRC-32C PUT of 200 KiB (past
/// the 128 KiB bound) commits with no whole SHA-256: the verdict the publication receives has no digest (field 21 is
/// written empty from it) and records the CRC-32C it matched, never a SHA-256. PRESERVE on the same path: the 3-byte
/// CRC-32C PUT (within the bound) keeps FIPS 180-2's SHA-256("abc").
#[cfg(feature = "data-path")]
#[test]
fn q143_a_crc_put_past_the_bound_publishes_no_whole_sha() {
    let b: Vec<u8> = (0..200u32 << 10).map(|i| (i % 251) as u8).collect();
    let (publisher, _) = q143_crc_put(&b, &RECORD_PATH, None);
    let seen = publisher.seen.borrow();
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].len, b.len() as u64);
    assert_eq!(
        seen[0].digest, None,
        "no whole SHA-256, so field 21 is empty"
    );
    assert_eq!(
        seen[0].matched,
        nv_stx_object_io::pipeline::put::Matched::Crc32c(nv_stx_format::crc32c::crc32c(&b))
    );
    drop(seen);
    let (publisher, _) = q143_crc_put(b"abc", &RECORD_PATH, None);
    assert_eq!(
        publisher.seen.borrow()[0].digest.map(|d| d.to_vec()),
        Some(unhex(SHA256_ABC))
    );
}

/// q143 = B (c), the owner's test "an inline CRC PUT stores its SHA". A 3-byte CRC-32C PUT under the server's default
/// limits (inline bodies on) is published inline with the engine's SHA-256 of its bytes (FIPS 180-2's "abc"), never a
/// value derived from the CRC-32C, which stays the verdict's matched digest.
#[cfg(feature = "data-path")]
#[test]
fn q143_c_an_inline_crc_put_publishes_its_sha() {
    let (publisher, _) = q143_crc_put(b"abc", &EngineLimits::DEFAULT, None);
    let seen = publisher.seen.borrow();
    assert_eq!(seen[0].inline.as_deref(), Some(&b"abc"[..]));
    assert_eq!(seen[0].digest.map(|d| d.to_vec()), Some(unhex(SHA256_ABC)));
    assert_eq!(
        seen[0].matched,
        nv_stx_object_io::pipeline::put::Matched::Crc32c(nv_stx_format::crc32c::crc32c(b"abc"))
    );
}

/// q143 = B (e), rule 3: a pre-publish gate forces the whole SHA-256 on. The same 200 KiB CRC-32C PUT with an allowing
/// `object.pre-publish` gate commits with the SHA-256 of its bytes (aws-lc's one-shot digest of the body, not the
/// session's running one), so the receipt binding is unchanged; without the gate it has none
/// ([`q143_a_crc_put_past_the_bound_publishes_no_whole_sha`]).
#[cfg(feature = "data-path")]
#[test]
fn q143_e_a_pre_publish_gate_forces_the_whole_sha_on() {
    use nv_stx_extension_api::dispatch::{
        CandidateView, HookDispatcher, MetadataView, PrePublishOutcome,
    };
    use nv_stx_extension_api::errors::ExtError;
    use nv_stx_extension_api::hooks::{GateOutcome, HookId};
    use nv_stx_extension_api::plan::{PlanOperation, PlanRef};

    struct Allow;
    impl HookDispatcher for Allow {
        fn plan(&self, _: &RequestContext, _: PlanOperation) -> Result<PlanRef, ExtError> {
            Ok(PlanRef::Empty)
        }
        fn metadata_gate(
            &self,
            _: &RequestContext,
            _: HookId,
            _: MetadataView<'_>,
            _: core::time::Duration,
        ) -> Result<GateOutcome, ExtError> {
            panic!("W5 never asks put.admit")
        }
        fn pre_publish(
            &self,
            _: &RequestContext,
            _: HookId,
            _: CandidateView<'_>,
            _: core::time::Duration,
        ) -> Result<PrePublishOutcome, ExtError> {
            Ok(PrePublishOutcome::Publish {
                metadata: Vec::new(),
            })
        }
    }
    let b: Vec<u8> = (0..200u32 << 10).map(|i| (i % 251) as u8).collect();
    let gate = crate::exec::pre_publish::PrePublishGate {
        gate: std::sync::Arc::new(Allow),
        package: [0x5A; 32],
        optional: false,
        receipts: None,
    };
    let (publisher, _) = q143_crc_put(&b, &RECORD_PATH, Some(gate));
    let want = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &b);
    assert_eq!(
        publisher.seen.borrow()[0].digest.map(|d| d.to_vec()),
        Some(want.as_ref().to_vec())
    );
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
            direct_min_object_bytes: 0,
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
    assert_eq!(
        seen[0].digest.map(|d| d.to_vec()),
        Some(unhex(SHA256_EMPTY))
    );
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

/// The bed's CP-019 view at the re-run (D9 E3; `data-path` builds).
#[cfg(feature = "data-path")]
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

        use crate::exec::quota_cache::{CeilingKey, QUOTA_CEILING_TTL, QuotaCeilingCache};
        use crate::exec::route_put::{
            CREDITS, PutArgs, PutFailure, PutMeters, StreamClosed, StreamIo, quota_w1,
            route_put_with,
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
            serve_with(
                script,
                publisher,
                bucket,
                meters,
                live,
                crate::stamp::tests::ANY,
                pre_publish,
            )
        }

        /// [`serve_metered`] with the host's stamp clock `stamp` (P3b-2 S2).
        fn serve_stamped(
            script: &mut Script,
            publisher: &Pub,
            bucket: Option<BucketContext>,
            meters: &PutMeters,
            live: Option<&nv_stx_object_io::pipeline::reclaim::LiveLeases>,
            stamp: crate::stamp::StampClock,
        ) -> (Result<px::Completed, PutFailure>, proto::EnvelopeScope) {
            serve_with(script, publisher, bucket, meters, live, stamp, None)
        }

        /// [`serve_metered`] with the host's stamp clock `stamp` and `pre_publish` as the PutArgs' gate.
        fn serve_with(
            script: &mut Script,
            publisher: &Pub,
            bucket: Option<BucketContext>,
            meters: &PutMeters,
            live: Option<&nv_stx_object_io::pipeline::reclaim::LiveLeases>,
            stamp: crate::stamp::StampClock,
            pre_publish: Option<crate::exec::pre_publish::PrePublishGate>,
        ) -> (Result<px::Completed, PutFailure>, proto::EnvelopeScope) {
            let store = MemStore::default();
            serve_keyed(
                script,
                publisher,
                bucket,
                meters,
                live,
                stamp,
                pre_publish,
                &KeyProviderHandle::Absent,
                &store,
            )
        }

        /// [`serve_with`] with the host's key provider `keys`, writing into `store` (WP-M0-20 4c slice 2b).
        #[allow(
            clippy::too_many_arguments,
            reason = "serve_with's inputs and the two the key path adds"
        )]
        fn serve_keyed(
            script: &mut Script,
            publisher: &Pub,
            bucket: Option<BucketContext>,
            meters: &PutMeters,
            live: Option<&nv_stx_object_io::pipeline::reclaim::LiveLeases>,
            stamp: crate::stamp::StampClock,
            pre_publish: Option<crate::exec::pre_publish::PrePublishGate>,
            keys: &KeyProviderHandle,
            store: &MemStore,
        ) -> (Result<px::Completed, PutFailure>, proto::EnvelopeScope) {
            serve_crossed(
                script,
                publisher,
                bucket,
                meters,
                live,
                stamp,
                pre_publish,
                keys,
                store,
                None,
            )
        }

        /// S4.32 S5: [`serve_keyed`] whose W1 pin reads `cross` (the cluster's bound view).
        #[allow(
            clippy::too_many_arguments,
            reason = "serve_keyed's inputs and the W1 view S5 adds"
        )]
        fn serve_crossed(
            script: &mut Script,
            publisher: &Pub,
            bucket: Option<BucketContext>,
            meters: &PutMeters,
            live: Option<&nv_stx_object_io::pipeline::reclaim::LiveLeases>,
            stamp: crate::stamp::StampClock,
            pre_publish: Option<crate::exec::pre_publish::PrePublishGate>,
            keys: &KeyProviderHandle,
            store: &MemStore,
            cross: Option<&dyn crate::exec::cross_server::W1Source>,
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
                    store,
                    scope: store_scope(),
                    reclaim: None,
                    stripe: None,
                    ec: None,
                    publisher,
                    rt: rt.handle(),
                    keys,
                    meters,
                    live,
                    // the record path: this test watches the records' staging lease
                    limits: RECORD_PATH,
                    quota_ceilings: &QuotaCeilingCache::default(),
                    #[cfg(feature = "data-path")]
                    bench: None,
                    stamp,
                    early_windows: script.early,
                    pre_publish,
                    put_inspect: None,
                    part_ready: None,
                    prior: Vec::new(),
                    hook_audit: None,
                    put_zero_copy: false,
                    cross_server: cross,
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

        /// S4.32 S5: a W1 view of `servers` bound servers (node `b` on server `b`, one pool each), node 1 the writer,
        /// every other node eligible; `live` turns the view on and off.
        struct BoundView {
            servers: std::sync::atomic::AtomicU8,
        }

        impl crate::exec::cross_server::W1Source for BoundView {
            fn view(&self) -> Option<crate::exec::cross_server::W1View> {
                use nv_stx_topology::placement::{
                    NodeLifecycle, NodeView, OpaquePoolRef, PoolCapacityView, PoolState,
                    ProtectionPolicyId, TopologySnapshot,
                };
                use nv_stx_types::generation::{
                    ClusterEpoch, NodePlacementEpoch, TopologyGeneration,
                };
                let n = self.servers.load(std::sync::atomic::Ordering::Acquire);
                let id = |b: u8| nv_stx_types::id::NodeId::from_bytes([b; 16]).unwrap();
                let srv = |b: u8| {
                    nv_stx_types::id::ServerId::from_bytes([
                        0x50, b, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1,
                    ])
                    .unwrap()
                };
                // three members always (T = replica3-server1); only the first `n` are eligible and bound
                let snapshot = TopologySnapshot {
                    generation: TopologyGeneration::new(9).unwrap(),
                    cluster_epoch: ClusterEpoch::FIRST,
                    nodes: (1..=3)
                        .map(|b| NodeView {
                            node: id(b),
                            lifecycle: NodeLifecycle::Member,
                            instance_ready: true,
                            placement_epoch: NodePlacementEpoch::FIRST,
                            server: Some(srv(b)),
                        })
                        .collect(),
                    pools: (1..=3)
                        .map(|b| PoolCapacityView {
                            pool: OpaquePoolRef::new([b; 16]),
                            node: id(b),
                            state: PoolState::Active,
                            usable_bytes: 1 << 40,
                            free_bytes: 1 << 40,
                        })
                        .collect(),
                };
                Some(crate::exec::cross_server::W1View {
                    snapshot,
                    eligible: (2..=n).map(id).collect(),
                    coordinator: id(1),
                    voters: (1..=3).map(id).collect(),
                    target: ProtectionPolicyId::Replica3Server1,
                    default_layout: nv_stx_topology::layout::DefaultLayout::default(),
                })
            }
        }

        /// S4.32 S5 (the S5 row, DESIGN §3.6 R1): a lone server (the two peers gone from the eligible set) refuses the
        /// PUT at its W1 pin with FAILED `IO_ADMISSION_REJECTED` (the lb's 503 SlowDown) carrying `retry_after_ms`
        /// 5000 (`Retry-After: 5`), before `Accepted`, the W1 reservation and any byte; one ERROR on entering R, never
        /// one per PUT. A peer back (2 servers, D2) clears R with one WARN and no operator step; with the cross-server
        /// copier not wired the D2 PUT is still refused retryable (fail closed), never acked as one local copy. No
        /// view (every product build today) PRESERVEs main's path.
        #[cfg(feature = "data-path")]
        #[test]
        fn s432_s5_a_lone_server_refuses_503_retry_after_5_before_any_byte() {
            use crate::exec::cross_server::{copier_missing_count, refused_count};
            fn captured_log<T>(f: impl FnOnce() -> T) -> (T, String) {
                #[derive(Clone, Default)]
                struct Log(Arc<Mutex<Vec<u8>>>);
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
                    .with_max_level(tracing::Level::WARN)
                    .finish();
                let out = tracing::subscriber::with_default(sub, f);
                let text = String::from_utf8(log.0.lock().unwrap().clone()).unwrap();
                (out, text)
            }
            // the R level is process-wide: no other test's W1 pin runs while this one counts its log lines
            let _pin = crate::exec::cross_server::W1_PIN_LOCK
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let view = BoundView {
                servers: std::sync::atomic::AtomicU8::new(1),
            };
            let put = |cross: Option<&dyn crate::exec::cross_server::W1Source>| {
                let publisher = Pub::new(Then::Commit);
                let store = MemStore::default();
                let mut s = Script::default();
                three_byte_put(&mut s);
                let (r, _) = serve_crossed(
                    &mut s,
                    &publisher,
                    None,
                    &PutMeters::default(),
                    None,
                    crate::stamp::tests::ANY,
                    None,
                    &KeyProviderHandle::Absent,
                    &store,
                    cross,
                );
                let written = store.written.lock().unwrap().len();
                (r, s.sent.len(), written, publisher.count())
            };
            let refused0 = refused_count();
            let ((), log) = captured_log(|| {
                for _ in 0..2 {
                    let (r, sent, written, published) = put(Some(&view));
                    let f = r.unwrap_err();
                    assert_eq!(f.status, RpcStatus::Failed);
                    assert_eq!(f.error.code(), io::IO_ADMISSION_REJECTED);
                    assert_eq!(
                        f.error.to_status().retry_after_ms,
                        5_000,
                        "RpcStatus carries Retry-After: 5"
                    );
                    assert_eq!(
                        (sent, written, published),
                        (0, 0, 0),
                        "before Accepted and any byte"
                    );
                }
            });
            assert!(refused_count() >= refused0 + 2);
            assert_eq!(
                log.matches("writes refused: fewer than 2 eligible servers")
                    .count(),
                1,
                "one ERROR on entering R, not one per PUT: {log}"
            );
            // a peer comes back: R clears by itself, one WARN; the D2 PUT is refused retryable (no copier wired)
            view.servers.store(2, std::sync::atomic::Ordering::Release);
            let missing0 = copier_missing_count();
            let ((), log) = captured_log(|| {
                let (r, sent, written, _) = put(Some(&view));
                let f = r.unwrap_err();
                assert_eq!(f.error.code(), io::IO_ADMISSION_REJECTED);
                assert_eq!(f.error.to_status().retry_after_ms, 5_000);
                assert_eq!((sent, written), (0, 0), "never one local copy");
            });
            assert!(log.contains("writes resume"), "{log}");
            assert!(copier_missing_count() > missing0);
            // PRESERVE: no view is main's path, served
            let (r, _, _, _) = put(None);
            assert_eq!(committed_put(&r.unwrap()).etag, pv("etag-abc"));
        }

        /// S6.27: [`serve_with`]'s admitted 3-byte PUT, on the record path, over `store`, with `put_zero_copy` set to
        /// `zero_copy`.
        fn serve_zero_copy(
            script: &mut Script,
            publisher: &Pub,
            store: &MemStore,
            zero_copy: bool,
        ) -> Result<px::Completed, PutFailure> {
            let stand_ins = bed_view::fixture();
            let reads = ExecReads::new(bed_view::store(BucketState::Active), &stand_ins);
            let claim = lb_put_claim(A);
            let mut fx = Fx::from(spec());
            let g = reserve_write(&mut fx, A, 1);
            let mut env = put_with(A, &claim, v("token-put-stage-a"), GEN, Some(3), g);
            set_attempt(&mut env, 1);
            let a = admitted(fx.admit(&env, fx.at(1)));
            let rt = tokio::runtime::Builder::new_current_thread()
                .build()
                .unwrap();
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
                    stripe: None,
                    ec: None,
                    publisher,
                    rt: rt.handle(),
                    keys: &KeyProviderHandle::Absent,
                    meters: &meters,
                    live: None,
                    limits: RECORD_PATH,
                    quota_ceilings: &QuotaCeilingCache::default(),
                    #[cfg(feature = "data-path")]
                    bench: None,
                    stamp: crate::stamp::tests::ANY,
                    early_windows: script.early,
                    pre_publish: None,
                    put_inspect: None,
                    part_ready: None,
                    prior: Vec::new(),
                    hook_audit: None,
                    put_zero_copy: zero_copy,
                    cross_server: None,
                },
                script,
                Seq(0xC1),
            )
        }

        /// S6.27: "abc" in two windows, "a" (seq 0) and "bc" (seq 1), then `StreamEnd` and the permit. Returns where
        /// the two windows' bytes live, (address, length): the memory the lb's frames would have been received into.
        fn split_abc_put(s: &mut Script) -> Vec<(usize, usize)> {
            let (a, bc) = (b"a".to_vec(), b"bc".to_vec());
            let at = vec![(a.as_ptr() as usize, 1), (bc.as_ptr() as usize, 2)];
            s.inbox.extend([
                ev(Event::WindowPosted(px::WindowPosted {
                    seq: 0,
                    logical_offset: 0,
                    len: 1,
                    window: a,
                    crc32c: crc32c(b"a"),
                })),
                ev(Event::WindowPosted(px::WindowPosted {
                    seq: 1,
                    logical_offset: 1,
                    len: 2,
                    window: bc,
                    crc32c: crc32c(b"bc"),
                })),
                ev(Event::StreamEnd(px::StreamEnd { total_len: 3 })),
                ev(Event::FinalValidationPermit(permit_abc())),
            ]);
            at
        }

        /// S6.27 (the PUT copy-cut, the XO's acceptance), bytes identical and no copy, end to end through the PUT arm
        /// (`route_put` → ingest thread → `PutExec::window_shared` → `PutSession::write_shared` → the store):
        /// - the same two-window PUT with `put_zero_copy` off and on commits both times and stores the same record (the
        ///   same ID, the same bytes "abc", the same staging lease) and the same `Completed`;
        /// - on, the store is handed the record as the windows' own memory, the two windows' allocations at their
        ///   lengths, in order, and nothing through the flat (joined) write: a copy anywhere between the session's
        ///   received window and the store moves an address and fails this;
        /// - off (DENY, the oracle discriminates): the store is handed one joined buffer through the flat write, and no
        ///   part at the windows' addresses.
        #[test]
        fn s627_put_zero_copy_writes_the_same_bytes_from_the_received_windows_own_memory() {
            let (off_store, on_store) = (MemStore::default(), MemStore::default());
            let (off_pub, on_pub) = (Pub::new(Then::Commit), Pub::new(Then::Commit));
            let mut off = Script::default();
            let _ = split_abc_put(&mut off);
            let off_done = serve_zero_copy(&mut off, &off_pub, &off_store, false)
                .unwrap_or_else(|f| panic!("off: {:?} {:?}", f.status, f.error.code()));
            let mut on = Script::default();
            let windows = split_abc_put(&mut on);
            let on_done = serve_zero_copy(&mut on, &on_pub, &on_store, true)
                .unwrap_or_else(|f| panic!("on: {:?} {:?}", f.status, f.error.code()));
            // bytes identical: the same record, byte for byte, and the same answer
            let (off_w, on_w) = (
                off_store.written.lock().unwrap().clone(),
                on_store.written.lock().unwrap().clone(),
            );
            assert_eq!(on_w, off_w, "the same records written");
            assert_eq!(on_w.len(), 1);
            assert_eq!(on_w[0].1, b"abc".to_vec());
            assert_eq!(on_done, off_done, "the same Completed");
            let kinds = |s: &Script| -> Vec<String> {
                s.sent
                    .iter()
                    .map(|e| match &e.event {
                        Some(Event::WindowReleased(r)) => format!("released {}", r.seq),
                        Some(Event::WindowGrant(g)) => format!("grant {:?}", g.grants),
                        Some(Event::Accepted(_)) => "accepted".to_owned(),
                        other => format!("{other:?}"),
                    })
                    .collect()
            };
            assert_eq!(
                kinds(&on),
                kinds(&off),
                "the same events sent (Accepted, releases, grants)"
            );
            // no copy: the record reached the store as the windows' own memory
            assert_eq!(
                *on_store.gathered_parts.lock().unwrap(),
                vec![windows],
                "the store got the received windows' memory"
            );
            assert_eq!(on_store.flat_calls(), 0, "nothing joined");
            // DENY: off, one joined buffer through the flat write
            assert!(off_store.gathered_parts.lock().unwrap().is_empty());
            assert!(off_store.flat_calls() >= 1);
        }

        /// SEAM-21 slice 2 W1 (R3), DENY: a PUT whose growth does not fit its bucket's `logical_total_bytes` ceiling is
        /// FAILED with `ADM_QUOTA_EXCEEDED` (kind quota_exceeded: S3 403 QuotaExceeded) before `Accepted`: no window
        /// read, nothing published, nothing to release. ALLOW: a PUT that fits commits, and its publication carries
        /// W1's decision to E8 (R4); an unlimited bucket's carries none.
        #[test]
        fn w1_refuses_a_put_over_its_bucket_quota_before_accepted_and_one_under_it_commits() {
            use nv_stx_errors::map::s3::{S3Resource, to_s3};
            let mut s = Script::default();
            three_byte_put(&mut s);
            let publisher =
                Pub::new(Then::Commit).with_w1(W1::Refuse(nv_stx_errors::adm::ADM_QUOTA_EXCEEDED));
            let (r, _) = serve(&mut s, &publisher);
            let f = r.expect_err("over the ceiling");
            assert_eq!(f.status, RpcStatus::Failed);
            assert_eq!(f.error.code(), nv_stx_errors::adm::ADM_QUOTA_EXCEEDED);
            let m = to_s3(&f.error, S3Resource::Object);
            assert_eq!((m.code, m.http), ("QuotaExceeded", 403));
            assert!(s.sent.is_empty(), "no Accepted");
            assert_eq!(s.inbox.len(), 3, "no window read");
            assert!(publisher.seen.borrow().is_empty(), "nothing published");
            assert!(publisher.released.borrow().is_empty());

            for w1 in [None, Some(W1::Decide(reserved_quota(3)))] {
                let mut s = Script::default();
                three_byte_put(&mut s);
                let mut publisher = Pub::new(Then::Commit);
                publisher.w1 = w1;
                let (r, _) = serve(&mut s, &publisher);
                assert_eq!(committed_put(&r.unwrap()).etag, pv("etag-abc"));
                let carried = w1.map(|_| reserved_quota(3));
                assert_eq!(*publisher.quotas.borrow(), vec![carried]);
                assert!(
                    publisher.released.borrow().is_empty(),
                    "a committed PUT keeps its bytes"
                );
            }
        }

        /// One W1 (`quota_w1`, no bench start) of a fresh 3-byte PUT on its own session, under `ceilings` at `now`; with
        /// the PUT's cache key.
        fn w1_at(
            publisher: &Pub,
            ceilings: &QuotaCeilingCache,
            now: std::time::Instant,
        ) -> (Result<(), PutRefused>, CeilingKey) {
            let mut fx = Fx::std();
            let store = MemStore::default();
            let mut put = open(&mut fx, &store, 3);
            let rt = tokio::runtime::Builder::new_current_thread()
                .build()
                .unwrap();
            let r = quota_w1(&mut put, publisher, rt.handle(), ceilings, now, None);
            (r, put.read_scope())
        }

        /// (probes, reserves) the publisher saw.
        fn w1_calls(p: &Pub) -> (usize, usize) {
            (p.ceiling_reads.get(), p.reserves.get())
        }

        /// SEAM-21 slice 2 W1 ceiling cache, ALLOW: an unlimited bucket makes zero ceiling reads while its cache entry
        /// is fresh: eight PUTs inside the TTL make exactly one probe in total and no reserve, and each is admitted.
        #[test]
        fn an_unlimited_bucket_makes_no_ceiling_read_while_cached() {
            let publisher = Pub::new(Then::Commit);
            let ceilings = QuotaCeilingCache::default();
            let t0 = std::time::Instant::now();
            for i in 0..8u32 {
                let at = t0 + QUOTA_CEILING_TTL / 8 * i;
                assert!(w1_at(&publisher, &ceilings, at).0.is_ok());
            }
            assert_eq!(w1_calls(&publisher), (1, 0), "one probe, no reserve");
        }

        /// SEAM-21 slice 2 W1 ceiling cache, DENY: a limit set after a W1 is enforced within the TTL. A bucket cached
        /// as unlimited gets a limit (here: over it); inside the TTL the cached reading still admits (the R2 window);
        /// once the TTL passed the next PUT probes, sees the limit and takes the reserve, which refuses it; a limited
        /// bucket is never served from the cache (probed and reserved every time). The same process's PutBucketLimits
        /// invalidation (`QuotaCeilingCache::invalidate`, what op 64 calls) makes the very next PUT probe.
        #[test]
        fn a_limit_set_after_w1_is_enforced_within_the_ttl() {
            let over = W1::Refuse(nv_stx_errors::adm::ADM_QUOTA_EXCEEDED);
            let mut publisher = Pub::new(Then::Commit);
            let ceilings = QuotaCeilingCache::default();
            let t0 = std::time::Instant::now();
            assert!(w1_at(&publisher, &ceilings, t0).0.is_ok());
            assert_eq!(w1_calls(&publisher), (1, 0));
            publisher.w1 = Some(over);
            assert!(
                w1_at(&publisher, &ceilings, t0 + QUOTA_CEILING_TTL / 2)
                    .0
                    .is_ok(),
                "inside the TTL (R2)"
            );
            assert_eq!(w1_calls(&publisher), (1, 0));
            for n in 1..=2 {
                let r = w1_at(&publisher, &ceilings, t0 + QUOTA_CEILING_TTL).0;
                assert_eq!(
                    r.unwrap_err().error.code(),
                    nv_stx_errors::adm::ADM_QUOTA_EXCEEDED
                );
                assert_eq!(w1_calls(&publisher), (1 + n, n), "probed and reserved");
            }

            // op 64 on this process: the very next PUT, well inside the TTL, probes and is refused
            let mut publisher = Pub::new(Then::Commit);
            let ceilings = QuotaCeilingCache::default();
            let (r, key) = w1_at(&publisher, &ceilings, t0);
            assert!(r.is_ok());
            publisher.w1 = Some(over);
            ceilings.invalidate(key);
            let r = w1_at(&publisher, &ceilings, t0 + QUOTA_CEILING_TTL / 10).0;
            assert_eq!(
                r.unwrap_err().error.code(),
                nv_stx_errors::adm::ADM_QUOTA_EXCEEDED
            );
            assert_eq!(w1_calls(&publisher), (2, 1));
        }

        /// SEAM-21 slice 2 W1 ceiling cache: a limited bucket is probed on every PUT and its reserve always runs (the
        /// decision is the reserve's); a failed probe is never cached and takes the reserve (fail closed), so the next
        /// PUT probes again.
        #[test]
        fn a_limited_bucket_and_a_failed_probe_always_take_the_reserve() {
            let publisher = Pub::new(Then::Commit).with_w1(W1::Decide(reserved_quota(3)));
            let ceilings = QuotaCeilingCache::default();
            let t0 = std::time::Instant::now();
            for n in 1..=3 {
                assert!(w1_at(&publisher, &ceilings, t0).0.is_ok());
                assert_eq!(w1_calls(&publisher), (n, n));
            }

            let mut publisher = Pub::new(Then::Commit);
            publisher.ceiling_fails = true;
            let ceilings = QuotaCeilingCache::default();
            for n in 1..=2 {
                let (r, key) = w1_at(&publisher, &ceilings, t0);
                assert!(r.is_ok(), "the reserve answered unlimited");
                assert_eq!(w1_calls(&publisher), (n, n));
                assert!(!ceilings.fresh_unlimited(key, t0), "nothing cached");
            }
            assert_eq!(ceilings.len(), 0);
        }

        /// SEAM-21 slice 2 R5: a reserved PUT refused at its publication releases its reservation once (anchored on its
        /// own CommitId); an unresolved ambiguous publication (IO_COMMIT_AMBIGUOUS, marker absent) keeps it (its holder
        /// is not fenced); an ambiguous W1 commit refuses the PUT before Accepted (503-class, never "unknown") and
        /// releases what may have landed.
        #[test]
        fn a_refused_put_releases_its_reservation_and_an_ambiguous_one_keeps_it() {
            let mut s = Script::default();
            three_byte_put(&mut s);
            let publisher = Pub::new(Then::Fail(io::IO_PRECONDITION_FAILED))
                .with_w1(W1::Decide(reserved_quota(3)));
            let (r, _) = serve(&mut s, &publisher);
            assert_eq!(r.unwrap_err().error.code(), io::IO_PRECONDITION_FAILED);
            let released = publisher.released.borrow().clone();
            assert_eq!(released.len(), 1, "{released:?}");
            assert_eq!(released[0].0, reservation_id());
            let Some(Event::Accepted(a)) = s.sent.first().and_then(|e| e.event.clone()) else {
                panic!("Accepted first");
            };
            assert_eq!(
                released[0].1.as_bytes().to_vec(),
                a.commit_id,
                "anchored on the PUT's commit"
            );

            let mut s = Script::default();
            three_byte_put(&mut s);
            let publisher =
                Pub::new(Then::Ambiguous(Mark::Absent)).with_w1(W1::Decide(reserved_quota(3)));
            let (r, _) = serve(&mut s, &publisher);
            assert_eq!(r.unwrap_err().error.code(), io::IO_COMMIT_AMBIGUOUS);
            assert!(
                publisher.released.borrow().is_empty(),
                "an open outcome is not released"
            );

            let mut s = Script::default();
            three_byte_put(&mut s);
            let publisher = Pub::new(Then::Commit).with_w1(W1::Ambiguous);
            let (r, _) = serve(&mut s, &publisher);
            let f = r.unwrap_err();
            assert_eq!(f.status, RpcStatus::AuthorityUnavailable);
            assert_eq!(f.error.code(), md::MD_AUTHORITY_UNAVAILABLE);
            assert!(s.sent.is_empty(), "no Accepted");
            assert!(publisher.seen.borrow().is_empty(), "nothing published");
            assert_eq!(
                publisher.released.borrow().len(),
                1,
                "what may have landed is released"
            );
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

        /// P3b-2 S2 (XO ruling, 10 November 2026: informational stamps only from the synced kernel clock, never a
        /// silent fallback). DENY: a two-sync PUT whose host clock is the kernel clock while it is unsynchronised is
        /// refused `AuthorityUnavailable` + `AUZ_TIME_UNTRUSTED` (retryable) at its permit, before its publication:
        /// nothing is published and nothing is answered `Completed`. ALLOW: the same PUT with a synced reading
        /// publishes once and is answered, its `Last-Modified` stamp from that reading (the process's commit clock may
        /// lift it, never lower it).
        #[test]
        fn product_put_with_an_unsynced_clock_is_refused_retryable() {
            use crate::stamp::{StampClock, tests as clock};
            let mut s = Script::default();
            three_byte_put(&mut s);
            let publisher = Pub::new(Then::Commit);
            let unsynced = StampClock::Synced {
                read: clock::unsync_status,
            };
            let (r, _) = serve_stamped(
                &mut s,
                &publisher,
                None,
                &PutMeters::default(),
                None,
                unsynced,
            );
            let f = r.unwrap_err();
            assert_eq!(f.status, RpcStatus::AuthorityUnavailable);
            assert_eq!(f.error.code(), nv_stx_errors::auz::AUZ_TIME_UNTRUSTED);
            assert_eq!(
                f.error.kind(),
                nv_stx_errors::ErrorKind::FreshnessUnavailable
            );
            assert_eq!(publisher.count(), 0, "nothing published");
            // ALLOW: the synced reading
            let mut s = Script::default();
            three_byte_put(&mut s);
            let publisher = Pub::new(Then::Commit);
            let synced = StampClock::Synced {
                read: clock::synced,
            };
            let (r, _) = serve_stamped(
                &mut s,
                &publisher,
                None,
                &PutMeters::default(),
                None,
                synced,
            );
            assert_eq!(committed_put(&r.unwrap()).etag, pv("etag-abc"));
            assert_eq!(publisher.count(), 1);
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
            let store = MemStore::default();
            let (r, _) = serve_keyed(
                &mut s,
                &publisher,
                Some(b),
                &PutMeters::default(),
                None,
                crate::stamp::tests::ANY,
                None,
                &KeyProviderHandle::Absent,
                &store,
            );
            let f = r.unwrap_err();
            assert_eq!(f.error.code(), err::ERR_FEATURE_NOT_INSTALLED);
            assert_eq!(f.status, RpcStatus::Failed);
            assert!(s.sent.is_empty(), "{:?}", s.sent);
            assert_eq!(publisher.count(), 0);
            // WP-M0-20 4c slice 2b: nothing reached the store either, in this build and in a `provider-cp-011` one
            assert!(
                store.written.lock().unwrap().is_empty(),
                "a record was written"
            );
            assert_eq!(store.flat_calls(), 0);
        }

        /// WP-M0-20 4c slice 2b (SEAM-15 INV-KEY-03), DENY, `provider-cp-011` builds: a configured data-KMS whose
        /// last connect failed refuses the same encrypted-bucket PUT with `ERR_DEPENDENCY_UNAVAILABLE` before
        /// `Accepted`, nothing written or published (the UploadPart refusal is `cp011::tests`'s `sealer_for` case).
        /// ALLOW: the same unavailable KMS still serves a raw bucket's PUT (no key call on the raw path, INV-KEY-01).
        #[cfg(feature = "provider-cp-011")]
        #[test]
        fn deny_unavailable_kms_refuses_an_encrypted_bucket_put_and_serves_a_raw_one() {
            let keys = crate::cp011::tests::unreachable_keys("put-deny");
            let mut b = bucket_ctx(BUCKET);
            b.encryption.mode = EncryptionSummary::encrypted(nv_stx_types::ReprTag {
                code: 0x0202,
                version: 1,
            })
            .unwrap();
            let mut s = Script::default();
            three_byte_put(&mut s);
            let publisher = Pub::new(Then::Commit);
            let store = MemStore::default();
            let (r, _) = serve_keyed(
                &mut s,
                &publisher,
                Some(b),
                &PutMeters::default(),
                None,
                crate::stamp::tests::ANY,
                None,
                &keys,
                &store,
            );
            let f = r.unwrap_err();
            assert_eq!(f.error.code(), err::ERR_DEPENDENCY_UNAVAILABLE);
            assert_eq!(f.status, RpcStatus::Failed);
            assert!(s.sent.is_empty(), "{:?}", s.sent);
            assert_eq!(publisher.count(), 0);
            assert!(
                store.written.lock().unwrap().is_empty(),
                "a record was written"
            );
            // ALLOW: the raw path makes no key call, so the unavailable KMS does not stop it
            let mut s = Script::default();
            three_byte_put(&mut s);
            let publisher = Pub::new(Then::Commit);
            let store = MemStore::default();
            let (r, _) = serve_keyed(
                &mut s,
                &publisher,
                None,
                &PutMeters::default(),
                None,
                crate::stamp::tests::ANY,
                None,
                &keys,
                &store,
            );
            assert_eq!(committed_put(&r.unwrap()).etag, pv("etag-abc"));
            assert_eq!(publisher.count(), 1);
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
        #[cfg(feature = "data-path")]
        mod bench {
            use super::*;

            use std::sync::atomic::{AtomicBool, Ordering as AtomicOrdering};
            use std::sync::{Arc, Condvar, Mutex};

            use nv_stx_object_io::pipeline::engine::PutCondition;
            use nv_stx_types::id::{AuditEventId, RequestId};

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
                /// E3: each publication's T1 `io.object.published` inputs, `(event_id, request_id)` (the event's
                /// `trace_id` is its request ID, `published_audit::event_of`).
                events: Mutex<Vec<(AuditEventId, RequestId)>>,
                /// S6.20 E3b-3: each publication's kernel-minted context (a test builds a restart's live view from it).
                ctxs: Mutex<Vec<RequestContext>>,
                /// S6.21: whether each background publication carried its body inline (B4).
                inlined: Mutex<Vec<bool>>,
                /// q143 = B: each background publication's verdict digest (field 21's source; `None` writes it empty).
                digests: Mutex<Vec<Option<[u8; 32]>>>,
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
                    self.inlined.lock().unwrap().push(req.inline.is_some());
                    self.digests
                        .lock()
                        .unwrap()
                        .push(req.verdict.digest().copied());
                    self.seen.lock().unwrap().push((
                        req.commit_id,
                        req.put.generation,
                        req.etag.clone(),
                        live,
                    ));
                    self.events
                        .lock()
                        .unwrap()
                        .push((req.audit_event_id, req.ctx.request_id()));
                    self.ctxs.lock().unwrap().push(req.ctx.clone());
                    Ok(PublishOutcome {
                        generation: req.put.generation,
                        version_seq: 1,
                        commit_id: req.commit_id,
                        commit_ts: 7,
                        superseded: None,
                        audit: None,
                        outbox_events: 1,
                        versioned: false,
                        unversioned: false,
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
                    // nothing armed: the product's behaviour
                    #[cfg(feature = "dev-failpoints")]
                    failpoints: Arc::default(),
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
                serve_bench_target(script, publisher, bench, rt, limits, store, |_| {})
            }

            /// [`serve_bench_on`] with the Dispatch's `PutTarget` edited by `edit` first (its metadata, E3's fit).
            fn serve_bench_target(
                script: &mut Script,
                publisher: &Pub,
                bench: Option<BenchPut>,
                rt: &tokio::runtime::Runtime,
                limits: EngineLimits,
                store: &MemStore,
                edit: impl FnOnce(&mut px::PutTarget),
            ) -> Result<px::Completed, PutFailure> {
                serve_bench_policy(
                    script,
                    publisher,
                    bench,
                    rt,
                    limits,
                    store,
                    bed_view::store(BucketState::Active),
                    edit,
                )
            }

            /// [`serve_bench_target`] over the caller's policy-state store `policy` (S6.22 A2: a planted head).
            #[allow(clippy::too_many_arguments, reason = "the harness's inputs, one each")]
            fn serve_bench_policy(
                script: &mut Script,
                publisher: &Pub,
                bench: Option<BenchPut>,
                rt: &tokio::runtime::Runtime,
                limits: EngineLimits,
                store: &MemStore,
                policy: impl nv_stx_cp_019_tikv_metadata::lb_adapter::PolicyStateStore,
                edit: impl FnOnce(&mut px::PutTarget),
            ) -> Result<px::Completed, PutFailure> {
                serve_bench_wired(script, publisher, bench, rt, limits, policy, edit, |_| {
                    Wiring {
                        store,
                        scope: store_scope(),
                        stripe: None,
                        ec: None,
                    }
                })
            }

            /// The PUT arm's store wiring (`PutArgs`' store, home WRITE scope, stripe plan and EC plan): the one-pool
            /// double with no plan, or (S4.12 review M1) six real CP-014 pools and the arm's own plans
            /// (`drive_tests::ec_tests::route_wiring`).
            struct Wiring<'w, St> {
                store: &'w St,
                scope: StoreScope,
                stripe: Option<nv_stx_object_io::pipeline::put::StripePlan<'w>>,
                ec: Option<crate::exec::ec::EcWiring<'w>>,
            }

            /// [`serve_bench_policy`] over any store and publication port, wired by `wire` from the PUT's admission (as
            /// the PUT arm builds its plans from the admitted context and placement generation).
            #[allow(clippy::too_many_arguments, reason = "the harness's inputs, one each")]
            fn serve_bench_wired<'w, St: EncodedStore, Pb: Publish>(
                script: &mut Script,
                publisher: &Pb,
                bench: Option<BenchPut>,
                rt: &tokio::runtime::Runtime,
                limits: EngineLimits,
                policy: impl nv_stx_cp_019_tikv_metadata::lb_adapter::PolicyStateStore,
                edit: impl FnOnce(&mut px::PutTarget),
                wire: impl FnOnce(&crate::exec::Admitted) -> Wiring<'w, St>,
            ) -> Result<px::Completed, PutFailure> {
                serve_bench_keyed(
                    script,
                    publisher,
                    bench,
                    rt,
                    limits,
                    policy,
                    edit,
                    None,
                    wire,
                    (0xC1, GEN),
                )
            }

            /// S4.12b C2b-2: what a PUT of an encrypted bucket adds to [`serve_bench_wired`]: the host's key provider,
            /// the bucket's context (its encryption profile), and the namespace's StorageFormatVersion.
            #[cfg_attr(not(feature = "provider-cp-011"), allow(dead_code))]
            struct Keyed<'k> {
                keys: &'k KeyProviderHandle,
                bucket: BucketContext,
                storage_format: u16,
            }

            /// [`serve_bench_wired`]; with `keyed`, the PUT's bucket and namespace are `keyed`'s in the live authority,
            /// the lb's claim and the envelope (the three admission compares, `exec.rs` d2), and `PutArgs.keys` is its
            /// provider.
            #[allow(clippy::too_many_arguments, reason = "the harness's inputs, one each")]
            fn serve_bench_keyed<'w, St: EncodedStore, Pb: Publish>(
                script: &mut Script,
                publisher: &Pb,
                bench: Option<BenchPut>,
                rt: &tokio::runtime::Runtime,
                limits: EngineLimits,
                policy: impl nv_stx_cp_019_tikv_metadata::lb_adapter::PolicyStateStore,
                edit: impl FnOnce(&mut px::PutTarget),
                keyed: Option<Keyed<'_>>,
                wire: impl FnOnce(&crate::exec::Admitted) -> Wiring<'w, St>,
                ids: (u8, u8),
            ) -> Result<px::Completed, PutFailure> {
                serve_bench_crossed(
                    script, publisher, bench, rt, limits, policy, edit, keyed, wire, ids, None,
                )
            }

            /// S4.32 S5 part 2: [`serve_bench_keyed`] whose W1 pin reads `cross` (the cluster's bound view and, when it
            /// supplies one, its copier).
            #[allow(clippy::too_many_arguments, reason = "the harness's inputs, one each")]
            fn serve_bench_crossed<'w, St: EncodedStore, Pb: Publish>(
                script: &mut Script,
                publisher: &Pb,
                bench: Option<BenchPut>,
                rt: &tokio::runtime::Runtime,
                limits: EngineLimits,
                policy: impl nv_stx_cp_019_tikv_metadata::lb_adapter::PolicyStateStore,
                edit: impl FnOnce(&mut px::PutTarget),
                keyed: Option<Keyed<'_>>,
                wire: impl FnOnce(&crate::exec::Admitted) -> Wiring<'w, St>,
                (seq, generation): (u8, u8),
                cross: Option<&dyn crate::exec::cross_server::W1Source>,
            ) -> Result<px::Completed, PutFailure> {
                let stand_ins = bed_view::fixture();
                let reads = ExecReads::new(policy, &stand_ins);
                let mut sp = spec();
                let mut claim = lb_put_claim(A);
                if let Some(k) = &keyed {
                    let m = sp
                        .live
                        .as_mut()
                        .expect("harness: spec() has a live authority");
                    m.buckets.insert((ns(A), tid(BUCKET)), k.bucket.clone());
                    m.namespaces
                        .get_mut(&ns(A))
                        .expect("harness: live() holds namespace A")
                        .storage_format = StorageFormatVersion(k.storage_format);
                    claim.bucket = Some(k.bucket.clone());
                    claim.storage_format = StorageFormatVersion(k.storage_format);
                }
                let mut fx = Fx::from(sp);
                let g = reserve_write(&mut fx, A, 1);
                // S6.24: the PUT's generation (the capability binds it) and the session's ID entropy
                let token = if generation == GEN {
                    v("token-put-stage-a")
                } else {
                    put_token_for(generation)
                };
                let mut env = put_with(A, &claim, token, generation, Some(3), g);
                if let Some(k) = &keyed {
                    env.scope
                        .as_mut()
                        .expect("harness: put_with sets the envelope scope")
                        .storage_format_version = u32::from(k.storage_format);
                }
                let absent = KeyProviderHandle::Absent;
                let keys = keyed.as_ref().map_or(&absent, |k| k.keys);
                set_attempt(&mut env, 1);
                if let Some(proto::envelope::Body::Dispatch(d)) = env.body.as_mut()
                    && let Some(px::target_identity::Kind::Put(t)) =
                        d.target.as_mut().and_then(|t| t.kind.as_mut())
                {
                    edit(t);
                } else {
                    panic!("harness: put_with builds a PUT Dispatch");
                }
                let a = admitted(fx.admit(&env, fx.at(1)));
                let w = wire(&a);
                let meters = PutMeters::default();
                route_put_with(
                    PutArgs {
                        session: &fx.s,
                        admitted: a,
                        lb: lb_peer(),
                        lb_admission: lb_service().admission,
                        reads: &reads,
                        store: w.store,
                        scope: w.scope,
                        reclaim: None,
                        stripe: w.stripe,
                        ec: w.ec,
                        publisher,
                        rt: rt.handle(),
                        keys,
                        meters: &meters,
                        live: None,
                        limits,
                        quota_ceilings: &QuotaCeilingCache::default(),
                        bench,
                        stamp: crate::stamp::tests::ANY,
                        early_windows: 0,
                        pre_publish: None,
                        put_inspect: None,
                        part_ready: None,
                        prior: Vec::new(),
                        hook_audit: None,
                        put_zero_copy: false,
                        cross_server: cross,
                    },
                    script,
                    // S6.24: the session's ID entropy (its first draw is the PUT's CommitId)
                    Seq(seq),
                )
            }

            /// S4.32 S5 part 2: a bound copies PUT through the REAL `route_put_with` (its W1 pin, the q125 copies write
            /// path, the W6 re-check and the real publication into the bed's metadata), the coordinator's copy on six
            /// real CP-014 pools of node [8; 16], each peer slot staged by the copier over C4 to a REAL C4 target
            /// (`exec::peer_stage::PeerTarget`) on its own real CP-014 pool and node, through an in-process connector
            /// whose `call` is the target's own `serve` (the wire session is `storage_peer_tests::copier_dial_tests`).
            mod s432_copier {
                use super::*;

                use std::sync::atomic::Ordering::SeqCst;

                use nv_stx_metadata::records::record_directory::RecordDirectoryEntry;
                use nv_stx_rpc::peer::state;
                use nv_stx_topology::placement::{
                    NodeLifecycle, NodeView, OpaquePoolRef, PoolCapacityView, PoolState,
                    ProtectionPolicyId, TopologySnapshot,
                };
                use nv_stx_types::generation::{
                    ClusterEpoch, NodePlacementEpoch, TopologyGeneration,
                };
                use nv_stx_types::id::{NodeId, ServerId};

                use crate::exec::copier::{
                    Copier, PeerAllocations, PeerPool, TargetChosenAllocations, below_policy_count,
                    copies_placed_count, slots_replaced_count,
                };
                use crate::exec::cross_server::{W1Source, W1View};
                use crate::exec::serve::drive_tests::ec_tests::{
                    Bed, bed as six_pools, ec_plain_body, route_wiring_any, stored_bytes,
                };
                use crate::exec::serve::drive_tests::peer_stage_tests::acceptor_kit::{
                    Holder, InProcConnector, NodeFault, Rendezvous, facts_of, holder,
                };

                /// The coordinator: the node every bed pool's store names.
                const COORD: [u8; 16] = [8; 16];
                const B: [u8; 16] = [0xB2; 16];
                const C: [u8; 16] = [0xB3; 16];

                fn id(b: [u8; 16]) -> NodeId {
                    NodeId::from_bytes(b).unwrap()
                }

                fn srv(b: u8) -> ServerId {
                    ServerId::from_bytes([0x50, b, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1])
                        .unwrap()
                }

                /// Each peer's pool and allocation of the test namespace (the injected source no live start has).
                struct Allocs(Vec<(NodeId, PeerPool)>);

                impl PeerAllocations for Allocs {
                    fn locate(
                        &self,
                        node: &NodeId,
                        _pool: Option<&[u8; 16]>,
                        _scope: &nv_stx_types::scope::NamespaceScope,
                    ) -> Option<PeerPool> {
                        self.0.iter().find(|(n, _)| n == node).map(|(_, p)| *p)
                    }
                }

                /// The cluster's W1 facts: `members` (node, server byte, pools), the peers `eligible` now, and the copier.
                struct Cluster {
                    members: Vec<([u8; 16], u8, Vec<[u8; 16]>)>,
                    eligible: Mutex<Vec<[u8; 16]>>,
                    copier: Option<Arc<Copier>>,
                    /// (S4.32 S5 part 3, MED-1) `(n, node)`: from the n-th view on (0 is the W1 pin's, 1 the W6
                    /// re-check's), `node` reads Fenced.
                    fence_from: Mutex<Option<(usize, [u8; 16])>>,
                    views: std::sync::atomic::AtomicUsize,
                }

                impl W1Source for Cluster {
                    fn view(&self) -> Option<W1View> {
                        let call = self.views.fetch_add(1, SeqCst);
                        let fenced = (*self.fence_from.lock().unwrap())
                            .filter(|(from, _)| call >= *from)
                            .map(|(_, n)| n);
                        let snapshot = TopologySnapshot {
                            generation: TopologyGeneration::new(9).unwrap(),
                            cluster_epoch: ClusterEpoch::FIRST,
                            nodes: self
                                .members
                                .iter()
                                .map(|(n, s, _)| NodeView {
                                    node: id(*n),
                                    lifecycle: if fenced == Some(*n) {
                                        NodeLifecycle::Fenced
                                    } else {
                                        NodeLifecycle::Member
                                    },
                                    instance_ready: true,
                                    placement_epoch: NodePlacementEpoch::FIRST,
                                    server: Some(srv(*s)),
                                })
                                .collect(),
                            pools: self
                                .members
                                .iter()
                                .flat_map(|(n, _, pools)| {
                                    pools.iter().map(|p| PoolCapacityView {
                                        pool: OpaquePoolRef::new(*p),
                                        node: id(*n),
                                        state: PoolState::Active,
                                        usable_bytes: 1 << 40,
                                        free_bytes: 1 << 40,
                                    })
                                })
                                .collect(),
                        };
                        Some(W1View {
                            snapshot,
                            eligible: self
                                .eligible
                                .lock()
                                .unwrap()
                                .iter()
                                .copied()
                                .map(id)
                                .collect(),
                            coordinator: id(COORD),
                            voters: self.members.iter().map(|(n, _, _)| id(*n)).collect(),
                            // a one-member cluster's target is `local-dev` (OD-TOP-21 (a): replica3-server1 above one)
                            target: if self.members.len() == 1 {
                                ProtectionPolicyId::LocalDev
                            } else {
                                ProtectionPolicyId::Replica3Server1
                            },
                            default_layout: nv_stx_topology::layout::DefaultLayout::default(),
                        })
                    }

                    fn copier(&self) -> Option<Arc<Copier>> {
                        self.copier.clone()
                    }
                }

                /// The coordinator's bed, its peers (each a real target on its own pool) with their faults, and the
                /// cluster of the coordinator and `peers` (one server each).
                struct World {
                    /// The W1 level is process-wide (`cross_server::W1_PIN_LOCK`).
                    _pin: std::sync::MutexGuard<'static, ()>,
                    bed: Bed,
                    holders: Vec<Holder>,
                    faults: Vec<Arc<NodeFault>>,
                    cluster: Cluster,
                }

                fn world(tag: &str, peers: &[[u8; 16]], rt: &tokio::runtime::Runtime) -> World {
                    let placed: Vec<([u8; 16], u8)> = peers
                        .iter()
                        .enumerate()
                        .map(|(i, p)| (*p, 2 + i as u8))
                        .collect();
                    world_with(tag, &placed, rt, false)
                }

                /// [`world`] with each peer on the server byte it names, and (S4.32 S5 part 3) the copier's peer
                /// allocations target-chosen (the live source, the SEAM-08 marker) or named (each holder's own).
                fn world_with(
                    tag: &str,
                    peers: &[([u8; 16], u8)],
                    rt: &tokio::runtime::Runtime,
                    target_chosen: bool,
                ) -> World {
                    let pin = crate::exec::cross_server::W1_PIN_LOCK
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    let bed = six_pools(&format!("s5c-{tag}"));
                    let mut conn = InProcConnector::new(id(COORD));
                    let mut holders = Vec::new();
                    let mut faults = Vec::new();
                    let mut allocs = Vec::new();
                    let mut members =
                        vec![(COORD, 1u8, (0..6u8).map(|i| [0x90 + i; 16]).collect())];
                    for (i, (p, server)) in peers.iter().enumerate() {
                        let i = i as u8;
                        let (pool, alloc) = ([0xD0 + i; 16], [0x60 + i; 16]);
                        let h = holder(&format!("{tag}-{i}"), *p, pool, alloc, rt, &facts_of(*p));
                        faults.push(conn.with(&h, facts_of(*p)));
                        allocs.push((
                            id(*p),
                            PeerPool {
                                pool,
                                allocation: nv_stx_auth::capability::ReplicaAllocation::Named(
                                    nv_stx_types::id::AllocationId::from_bytes(alloc).unwrap(),
                                ),
                            },
                        ));
                        members.push((*p, *server, vec![pool]));
                        holders.push(h);
                    }
                    let allocations: Arc<dyn PeerAllocations> = if target_chosen {
                        Arc::new(TargetChosenAllocations)
                    } else {
                        Arc::new(Allocs(allocs))
                    };
                    let copier = Copier::new(
                        id(COORD),
                        nv_stx_types::topology::InstanceRef {
                            id: tid(0x42),
                            generation: nv_stx_types::generation::InstanceGeneration::new(1)
                                .unwrap(),
                        },
                        conn.factory(),
                        crate::exec::copier::default_tuning(),
                        allocations,
                        30_000,
                    );
                    World {
                        _pin: pin,
                        bed,
                        holders,
                        faults,
                        cluster: Cluster {
                            members,
                            eligible: Mutex::new(peers.iter().map(|(p, _)| *p).collect()),
                            copier: Some(Arc::new(copier)),
                            fence_from: Mutex::new(None),
                            views: std::sync::atomic::AtomicUsize::new(0),
                        },
                    }
                }

                fn mt() -> tokio::runtime::Runtime {
                    tokio::runtime::Builder::new_multi_thread()
                        .worker_threads(4)
                        .enable_all()
                        .build()
                        .unwrap()
                }

                /// One PUT of `body` at `limits` on `w`'s coordinator, its W1 pin reading `w.cluster`.
                fn put(
                    rt: &tokio::runtime::Runtime,
                    w: &World,
                    body: &[u8],
                    limits: EngineLimits,
                ) -> (Result<px::Completed, PutFailure>, Arc<Outbox>) {
                    ec_plain_route_put_crossed(
                        rt,
                        body,
                        limits,
                        None,
                        |a| {
                            let (store, scope, _ec, stripe, _n) =
                                route_wiring_any(&w.bed, &a.ctx, a.placement, None);
                            Wiring {
                                store,
                                scope,
                                stripe: Some(stripe),
                                ec: None,
                            }
                        },
                        Some(&w.cluster),
                    )
                }

                /// [`put`] with its W1 pin reading `src` and the start's `ack`.
                fn put_via(
                    rt: &tokio::runtime::Runtime,
                    w: &World,
                    body: &[u8],
                    src: &dyn W1Source,
                    ack: Arc<crate::exec::bench_ack::BenchAck>,
                ) -> (Result<px::Completed, PutFailure>, Arc<Outbox>) {
                    ec_plain_route_put_acked(
                        rt,
                        body,
                        RECORD_PATH,
                        None,
                        |a| {
                            let (store, scope, _ec, stripe, _n) =
                                route_wiring_any(&w.bed, &a.ctx, a.placement, None);
                            Wiring {
                                store,
                                scope,
                                stripe: Some(stripe),
                                ec: None,
                            }
                        },
                        Some(src),
                        ack,
                    )
                }

                fn retryable_503(r: &Result<px::Completed, PutFailure>, what: &str) {
                    let f = r
                        .as_ref()
                        .err()
                        .unwrap_or_else(|| panic!("{what}: acknowledged"));
                    assert_eq!(f.status, RpcStatus::Failed, "{what}");
                    assert_eq!(
                        f.error.code(),
                        nv_stx_errors::io::IO_ADMISSION_REJECTED,
                        "{what}"
                    );
                    assert_eq!(
                        f.error.to_status().retry_after_ms,
                        5_000,
                        "{what}: Retry-After: 5"
                    );
                }

                fn nodes_of(e: &RecordDirectoryEntry) -> std::collections::BTreeSet<Vec<u8>> {
                    e.placements.iter().map(|p| p.node_id.clone()).collect()
                }

                fn sha(b: &[u8]) -> Vec<u8> {
                    aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, b)
                        .as_ref()
                        .to_vec()
                }

                /// S4.32 S5 (C3) ALLOW: with 3 eligible servers the PUT is acknowledged only with every copy durable,
                /// and its published RecordDirectory entry names 3 placements on 3 distinct NODES (the coordinator's
                /// and the two peers', each from its own receipt) on 3 distinct pools; each peer's target holds the
                /// stage DURABLE. Kill one (any one holder lost): the copies left read back from their own pools are
                /// SHA-256-equal to the body.
                #[test]
                fn s432_s5_c3_put_publishes_three_placements_on_three_nodes() {
                    let rt = mt();
                    let w = world("c3", &[B, C], &rt);
                    let body = ec_plain_body(1000, 0x5C3);
                    let placed0 = copies_placed_count();
                    let (r, md) = put(&rt, &w, &body, RECORD_PATH);
                    r.expect("acknowledged with every copy durable");
                    let entries = md.mem.rows_of::<RecordDirectoryEntry>();
                    assert_eq!(entries.len(), 1, "one record: {entries:?}");
                    let e = &entries[0];
                    assert_eq!(e.placements.len(), 3, "3 placements: {e:?}");
                    let want: std::collections::BTreeSet<Vec<u8>> =
                        [COORD, B, C].iter().map(|n| n.to_vec()).collect();
                    assert_eq!(nodes_of(e), want, "on 3 distinct nodes");
                    let pools: std::collections::BTreeSet<_> =
                        e.placements.iter().map(|p| p.pool_id.clone()).collect();
                    assert_eq!(pools.len(), 3, "on 3 distinct pools");
                    assert!(
                        copies_placed_count() >= placed0 + 2,
                        "two peer copies counted"
                    );
                    for h in &w.holders {
                        let st = h.stages();
                        assert_eq!(st.len(), 1, "one stage on {:?}", h.node);
                        assert_eq!(st[0].2, state::DURABLE, "held durable");
                    }
                    // kill one: each holder in turn is lost, the other two still hold SHA-256-equal bytes
                    let record =
                        RecordId::from_bytes(<[u8; 16]>::try_from(e.record_id.as_slice()).unwrap())
                            .unwrap();
                    let domain = nv_stx_types::id::SecurityDomainId::from_bytes(
                        <[u8; 16]>::try_from(e.security_domain.as_slice()).unwrap(),
                    )
                    .unwrap();
                    let read = |p: &nv_stx_metadata::records::record_directory::Placement| {
                        let loc = nv_stx_format::locator::decode_locator(&p.locator).unwrap();
                        if p.node_id == COORD.to_vec() {
                            rt.block_on(stored_bytes(&w.bed, record, domain, loc, body.len()))
                        } else {
                            let h = w
                                .holders
                                .iter()
                                .find(|h| h.node.as_bytes().to_vec() == p.node_id)
                                .unwrap();
                            h.read(&rt, record, domain, loc, body.len())
                        }
                    };
                    for lost in 0..3 {
                        for (i, p) in e.placements.iter().enumerate() {
                            if i != lost {
                                assert_eq!(
                                    sha(&read(p)),
                                    sha(&body),
                                    "lost {lost}: copy {i} SHA-256-equal"
                                );
                            }
                        }
                    }
                }

                /// S4.32 S5 (D2): with 2 eligible servers the PUT is written as D2 copies on 2 servers (3 copies on 3
                /// distinct pools, 2 of them on the coordinator's own pools) and counted below policy
                /// (UNDER_PROTECTED); every copy is durable before the ack.
                #[test]
                fn s432_s5_two_servers_write_d2_below_policy() {
                    let rt = mt();
                    let w = world("d2", &[B, C], &rt);
                    *w.cluster.eligible.lock().unwrap() = vec![B];
                    let below0 = below_policy_count();
                    let body = ec_plain_body(1000, 0x5D2);
                    let (r, md) = put(&rt, &w, &body, RECORD_PATH);
                    r.expect("acknowledged");
                    let e = &md.mem.rows_of::<RecordDirectoryEntry>()[0];
                    let want: std::collections::BTreeSet<Vec<u8>> =
                        [COORD, B].iter().map(|n| n.to_vec()).collect();
                    assert_eq!(nodes_of(e), want, "on 2 servers: {e:?}");
                    let pools: std::collections::BTreeSet<_> =
                        e.placements.iter().map(|p| p.pool_id.clone()).collect();
                    assert_eq!(
                        pools.len(),
                        e.placements.len(),
                        "every copy on its own pool"
                    );
                    assert!((2..=3).contains(&e.placements.len()), "D2: {e:?}");
                    assert!(
                        below_policy_count() > below0,
                        "reported below policy (UNDER_PROTECTED)"
                    );
                    assert!(
                        w.holders[1].stages().is_empty(),
                        "the ineligible peer took nothing"
                    );
                }

                /// S4.32 S5 (release mid-PUT) DENY: a PUT of 3 records whose second peer's stage fails after the first
                /// peer's stage is held is refused retryable (503, Retry-After 5), publishes nothing, and abandons every
                /// peer stage it held: each target's StageStatus shows them ABANDONED and no staged byte is held.
                #[test]
                fn s432_s5_a_failed_peer_copy_abandons_every_held_stage() {
                    let rt = mt();
                    let w = world("rel", &[B, C], &rt);
                    w.faults[1].fail_stage.store(1, SeqCst);
                    // at most 1000 bytes: the bed's PUT token authorizes no more
                    let body = ec_plain_body(1000, 0x5AB);
                    let limits = EngineLimits {
                        record_size: 400,
                        ..RECORD_PATH
                    };
                    let (r, md) = put(&rt, &w, &body, limits);
                    retryable_503(&r, "a peer copy failed");
                    assert!(
                        md.mem.rows_of::<RecordDirectoryEntry>().is_empty(),
                        "nothing published"
                    );
                    let held = w.holders[0].stages();
                    assert!(
                        !held.is_empty(),
                        "harness: the first peer held a stage before the failure"
                    );
                    for h in &w.holders {
                        let commits: std::collections::BTreeSet<[u8; 16]> =
                            h.stages().iter().map(|(c, _, _)| *c).collect();
                        for c in commits {
                            for (stage, st) in h.status(id(COORD), c) {
                                assert_eq!(st, state::ABANDONED, "stage {stage:?} on {:?}", h.node);
                            }
                        }
                        assert_eq!(h.staged_bytes(), 0, "no staged byte held on {:?}", h.node);
                    }
                }

                /// S4.32 S5 (writes resume) DENY then ALLOW: a peer down (its session cannot open; no other server to
                /// re-place it on) refuses the PUT retryable before any byte (503, Retry-After 5; no stage reached any
                /// target, nothing published); the peer back, the next PUT succeeds on 3 nodes with no operator step.
                #[test]
                fn s432_s5_writes_resume_when_the_peer_returns() {
                    let rt = mt();
                    let w = world("resume", &[B, C], &rt);
                    w.faults[1].down.store(true, SeqCst);
                    let body = ec_plain_body(1000, 0x5E5);
                    let (r, md) = put(&rt, &w, &body, RECORD_PATH);
                    retryable_503(&r, "a peer down");
                    assert!(
                        md.mem.rows_of::<RecordDirectoryEntry>().is_empty(),
                        "nothing published"
                    );
                    for f in &w.faults {
                        assert_eq!(f.staged.load(SeqCst), 0, "before any byte");
                    }
                    w.faults[1].down.store(false, SeqCst);
                    let (r, md) = put(&rt, &w, &body, RECORD_PATH);
                    r.expect("the peer is back: acknowledged");
                    let e = &md.mem.rows_of::<RecordDirectoryEntry>()[0];
                    assert_eq!(nodes_of(e).len(), 3, "on 3 nodes again");
                }

                /// S4.32 S5 DENY (SEAM-14 INV-AUZ-34): a peer session with no verified holder facts gets no
                /// `ReplicaWrite` token: nothing is staged on it and the PUT is refused retryable, never acked on fewer
                /// copies. ALLOW is the C3 test above (the facts present, the token verified by the real target).
                #[test]
                fn s432_s5_a_peer_without_verified_facts_gets_no_token() {
                    let rt = mt();
                    let w = world("nofacts", &[B, C], &rt);
                    w.faults[0].no_facts.store(true, SeqCst);
                    let body = ec_plain_body(1000, 0x5F0);
                    let (r, md) = put(&rt, &w, &body, RECORD_PATH);
                    retryable_503(&r, "no holder facts");
                    assert!(
                        md.mem.rows_of::<RecordDirectoryEntry>().is_empty(),
                        "nothing published"
                    );
                    assert_eq!(
                        w.faults[0].staged.load(SeqCst),
                        0,
                        "no stage sent without a token"
                    );
                    assert!(w.holders[0].stages().is_empty());
                }

                /// S4.32 S5 PRESERVE (`local-dev`): a one-member cluster takes main's path unchanged: the PUT is
                /// acknowledged with its one placement on the coordinator and the copier is never used.
                #[test]
                fn s432_s5_one_member_preserves_local_dev() {
                    let rt = mt();
                    let mut w = world("ld", &[], &rt);
                    w.cluster.members.truncate(1);
                    let body = ec_plain_body(1000, 0x5DD);
                    let (r, md) = put(&rt, &w, &body, RECORD_PATH);
                    r.expect("acknowledged");
                    let e = &md.mem.rows_of::<RecordDirectoryEntry>()[0];
                    assert_eq!(e.placements.len(), 1, "main's one placement");
                    assert_eq!(e.placements[0].node_id, COORD.to_vec());
                    assert!(
                        w.holders.is_empty() && w.faults.is_empty(),
                        "harness: no peer"
                    );
                }

                /// The peer placements of `e`, each `(node, pool, allocation)` from its locator.
                fn peer_locations(e: &RecordDirectoryEntry) -> Vec<([u8; 16], [u8; 16], [u8; 16])> {
                    e.placements
                        .iter()
                        .filter(|p| p.node_id != COORD.to_vec())
                        .map(|p| {
                            let loc = nv_stx_format::locator::decode_locator(&p.locator).unwrap();
                            (
                                <[u8; 16]>::try_from(p.node_id.as_slice()).unwrap(),
                                loc.pool_id,
                                loc.allocation_id,
                            )
                        })
                        .collect()
                }

                /// S4.32 S5 part 3 (item 3) ALLOW through the REAL route_put: with the live allocation source (the
                /// target-chosen marker) the copier knows nothing of its peers' pools, yet the C3 PUT is acknowledged
                /// with every copy durable, and each peer placement the publication records is that peer's OWN
                /// location (its pool and allocation, from its receipt's locator), never the marker or the synthetic
                /// routing pool.
                #[test]
                fn s432_s5_target_chosen_c3_records_each_peers_own_location() {
                    let rt = mt();
                    let w = world_with("tc3", &[(B, 2), (C, 3)], &rt, true);
                    let body = ec_plain_body(1000, 0x5C7);
                    let (r, md) = put(&rt, &w, &body, RECORD_PATH);
                    r.expect("acknowledged with every copy durable");
                    let e = &md.mem.rows_of::<RecordDirectoryEntry>()[0];
                    assert_eq!(nodes_of(e).len(), 3, "3 nodes: {e:?}");
                    let got = peer_locations(e);
                    assert_eq!(got.len(), 2);
                    for (node, pool, alloc) in got {
                        let h = w
                            .holders
                            .iter()
                            .find(|h| *h.node.as_bytes() == node)
                            .unwrap();
                        assert_eq!(
                            (pool, alloc),
                            (h.pool, h.alloc),
                            "{node:?}: its own location"
                        );
                        assert_ne!(alloc, [0; 16], "never the marker");
                        assert_ne!(
                            pool,
                            crate::exec::copier::target_chosen_pool(&h.node),
                            "never the routing pool"
                        );
                    }
                    // (item 4) the PUT's ProtectionReceipt, built at W6 from the receipts it is published with
                    let pr = w
                        .cluster
                        .copier
                        .as_ref()
                        .unwrap()
                        .last_receipt()
                        .expect("a protection receipt");
                    assert_eq!(pr.case, nv_stx_topology::layout::Case::C3);
                    assert_eq!(pr.ack_mode, nv_stx_metadata::catalog::AckMode::TwoSync);
                    assert!(!pr.below_policy);
                    assert_eq!(pr.slots.len(), 3);
                    assert_eq!(pr.slots[0].node, id(COORD), "slot 0 the coordinator's");
                    let slot_nodes: std::collections::BTreeSet<_> =
                        pr.slots.iter().map(|s| s.node).collect();
                    assert_eq!(slot_nodes.len(), 3);
                    for sl in &pr.slots[1..] {
                        let h = w.holders.iter().find(|h| h.node == sl.node).unwrap();
                        assert_eq!(
                            (sl.pool, sl.allocation),
                            (h.pool, h.alloc),
                            "from the locator"
                        );
                    }
                    assert!(
                        pr.slots.windows(2).all(|x| x[0].digest == x[1].digest),
                        "every slot holds the same records"
                    );
                }

                /// S4.32 S5 part 3 (MED-1 (i)) DENY: a holder fenced between W1 and W6 (the W6 re-check reads the
                /// snapshot again) refuses the PUT with PutCheck::Protection: retryable 503 (Retry-After 5), nothing
                /// published, and every peer stage the PUT held abandoned.
                #[test]
                fn s432_s5_a_w6_refusal_publishes_nothing_and_abandons() {
                    let rt = mt();
                    let w = world("w6", &[B, C], &rt);
                    *w.cluster.fence_from.lock().unwrap() = Some((1, C));
                    let body = ec_plain_body(1000, 0x5F6);
                    let (r, md) = put(&rt, &w, &body, RECORD_PATH);
                    retryable_503(&r, "W6 refused");
                    assert!(
                        w.cluster.views.load(SeqCst) >= 2,
                        "harness: W1 and W6 both read the view"
                    );
                    assert!(
                        md.mem.rows_of::<RecordDirectoryEntry>().is_empty(),
                        "nothing published"
                    );
                    for h in &w.holders {
                        let st = h.stages();
                        assert_eq!(st.len(), 1, "harness: each peer held its stage before W6");
                        assert_eq!(st[0].2, state::ABANDONED, "abandoned on {:?}", h.node);
                    }
                }

                /// S4.32 S5 part 3 (MED-1 (ii)) ALLOW: a peer slot whose node is down at the W1 pin is re-placed
                /// ONCE, before any byte, on the free eligible node of a free server; the re-placed PUT is acknowledged,
                /// its publication names the re-placed node, and the W6 re-check (held to the slots as re-placed)
                /// passes. The first PUT, with every peer up, shows which nodes the placement picks.
                #[test]
                fn s432_s5_a_replaced_slot_publishes_and_passes_w6() {
                    const D: [u8; 16] = [0xB4; 16];
                    let rt = mt();
                    let peers = [(B, 2), (C, 3), (D, 4)];
                    let body = ec_plain_body(1000, 0x5E7);
                    let first = {
                        let w = world_with("rp0", &peers, &rt, false);
                        let (r, md) = put(&rt, &w, &body, RECORD_PATH);
                        r.expect("harness: acknowledged");
                        nodes_of(&md.mem.rows_of::<RecordDirectoryEntry>()[0])
                    };
                    let down = [B, C, D]
                        .into_iter()
                        .find(|n| first.contains(n.as_slice()))
                        .unwrap();
                    let spare = [B, C, D]
                        .into_iter()
                        .find(|n| !first.contains(n.as_slice()))
                        .unwrap();
                    let w = world_with("rp1", &peers, &rt, false);
                    let i = peers.iter().position(|(n, _)| *n == down).unwrap();
                    w.faults[i].down.store(true, SeqCst);
                    let replaced0 = slots_replaced_count();
                    let (r, md) = put(&rt, &w, &body, RECORD_PATH);
                    r.expect("the re-placed PUT is acknowledged (W6 passed)");
                    let e = &md.mem.rows_of::<RecordDirectoryEntry>()[0];
                    let nodes = nodes_of(e);
                    assert!(
                        nodes.contains(spare.as_slice()),
                        "on the re-placed node: {e:?}"
                    );
                    assert!(!nodes.contains(down.as_slice()), "not on the down node");
                    assert_eq!(nodes.len(), 3);
                    assert!(slots_replaced_count() > replaced0, "counted as re-placed");
                }

                /// S4.32 S5 part 3 (LOW-3) DENY: a re-place never lands on a server another slot already holds. B is
                /// the only node of server 2; C and D share server 3. With B down, the only free node is on server 3,
                /// which holds a slot: no re-place, the PUT is refused retryable BEFORE any byte (no stage reached any
                /// target), never written and then refused at W6.
                #[test]
                fn s432_s5_a_replace_never_lands_on_a_held_server() {
                    const D: [u8; 16] = [0xB4; 16];
                    let rt = mt();
                    let w = world_with("rps", &[(B, 2), (C, 3), (D, 3)], &rt, false);
                    w.faults[0].down.store(true, SeqCst);
                    let replaced0 = slots_replaced_count();
                    let body = ec_plain_body(1000, 0x5E8);
                    let (r, md) = put(&rt, &w, &body, RECORD_PATH);
                    retryable_503(&r, "no re-place on a free server");
                    assert!(md.mem.rows_of::<RecordDirectoryEntry>().is_empty());
                    for f in &w.faults {
                        assert_eq!(f.staged.load(SeqCst), 0, "before any byte");
                    }
                    assert_eq!(slots_replaced_count(), replaced0, "nothing re-placed");
                }

                /// S4.32 S5 part 3 (MED-2): a C3 PUT's two peer slots stage CONCURRENTLY: each stage waits at a
                /// rendezvous of two, and both meet there (both in flight before either ends), so no lock is held
                /// across one peer's stage. The PUT is acknowledged on three nodes.
                #[test]
                fn s432_s5_c3_slots_stage_concurrently() {
                    let rt = mt();
                    let w = world("conc", &[B, C], &rt);
                    let meet = Rendezvous::new(2, std::time::Duration::from_secs(10));
                    for f in &w.faults {
                        *f.rendezvous.lock().unwrap() = Some(Arc::clone(&meet));
                    }
                    let body = ec_plain_body(1000, 0x5CC);
                    let (r, md) = put(&rt, &w, &body, RECORD_PATH);
                    r.expect("acknowledged");
                    assert_eq!(
                        meet.met.load(SeqCst),
                        2,
                        "both stages were in flight at once"
                    );
                    assert_eq!(
                        nodes_of(&md.mem.rows_of::<RecordDirectoryEntry>()[0]).len(),
                        3
                    );
                }

                /// S4.32 S5 part 3 (item 6), slice G's decision through the REAL route_put with the bed-opened gate,
                /// `protection.ack_mode = one-sync-holders` and an unversioned bucket:
                /// - ALLOW (C3): 3 holders at policy: G's decision keeps the write's own one-sync decision (no
                ///   below-policy, gate-closed, too-few-holders or versioned two-sync is counted); the copied PUT is
                ///   acknowledged with every copy durable (S9 brings the holders' one-sync answer);
                /// - DENY (D2): below policy: refused one-sync, two-sync counted `below_policy`, acknowledged two-sync.
                #[cfg(feature = "bed-config-source")]
                #[test]
                fn s432_s5_g_c3_gate_open_keeps_one_sync_and_d2_is_two_sync() {
                    use nv_stx_metadata::catalog::AckMode;
                    let rt = mt();
                    let w = world("g6", &[B, C], &rt);
                    let ack = crate::exec::bench_ack::object_meta_gate(None, true).unwrap();
                    ack.open_cross_server_gate_on_bed();
                    ack.set_ack_mode(AckMode::OneSyncHolders);
                    assert!(ack.cross_server_gate_open(), "harness: bed-opened");
                    let counts = |a: &crate::exec::bench_ack::BenchAck| {
                        (
                            a.below_policy_two_sync_count(),
                            a.ack_mode_two_sync_count(),
                            a.too_few_holders_two_sync_count(),
                            a.versioned_holders_two_sync_count(),
                        )
                    };
                    let body = ec_plain_body(1000, 0x5C6);
                    let (r, md) = put_via(&rt, &w, &body, &w.cluster, Arc::clone(&ack));
                    r.expect("C3 acknowledged");
                    assert_eq!(
                        nodes_of(&md.mem.rows_of::<RecordDirectoryEntry>()[0]).len(),
                        3
                    );
                    assert_eq!(counts(&ack), (0, 0, 0, 0), "C3: one-sync allowed by G");
                    *w.cluster.eligible.lock().unwrap() = vec![B];
                    let (r, _) = put_via(&rt, &w, &body, &w.cluster, Arc::clone(&ack));
                    r.expect("D2 acknowledged two-sync");
                    assert_eq!(counts(&ack), (1, 0, 0, 0), "D2: two-sync, below policy");
                    let pr = w.cluster.copier.as_ref().unwrap().last_receipt().unwrap();
                    assert_eq!(pr.case, nv_stx_topology::layout::Case::D2);
                    assert!(pr.below_policy, "the receipt says below policy");
                }

                /// S4.32 S5 part 3 (XO, item 1 (a)) START LEVEL: the start's own wiring (`serve::copier_binding`, the
                /// function `wire_copier` calls before READY) over a bed config parsed by this build's parser that labels
                /// three servers (this node `srv-a`, `[[storage_peers]]` B on `srv-b` and C on `srv-c`, at their real
                /// `storage.rpc` addresses), this node's `ProcessCtx` from its loaded product identity (its
                /// `dial_identity`), and the C4 admitted set; the egress policy is the test's loopback allowance (the
                /// start's `ProductionPolicy` refuses loopback; MINOR-LOG 22 Nov). A C3 PUT through the real
                /// `route_put_with`, its W1 pin reading the wired `BedServers`, is ACKNOWLEDGED through the wired copier
                /// over the real dial and acceptors: its ProtectionReceipt has 3 slots on 3 nodes, each peer's at its own
                /// location (the target-chosen marker), and the published entry names the same 3 nodes.
                #[cfg(feature = "bed-config-source")]
                #[test]
                fn s432_s5_the_start_wiring_acks_c3_through_the_wired_copier() {
                    use crate::acceptor::peer_admitted::PeerAdmittedSet;
                    use crate::acceptor::product_tests::storage_peer_tests::copier_dial_tests::{
                        bed_config, loopback_policy, start_peers,
                    };
                    let rt = mt();
                    // the coordinator's six real pools (node COORD), no in-process peer
                    let w = world_with("start", &[], &rt, true);
                    let sp = start_peers("s5-start", COORD, &[B, C], &rt);
                    let labels: Vec<(NodeId, std::net::SocketAddr, &str)> = sp
                        .peers
                        .iter()
                        .zip(["srv-b", "srv-c"])
                        .map(|((n, a, _), l)| (*n, *a, l))
                        .collect();
                    let cfg = bed_config("s5-start", Some("srv-a"), &labels);
                    let admitted = Arc::new(PeerAdmittedSet::new([id(B), id(C)]));
                    let bed = crate::serve::copier_binding(
                        &cfg,
                        Some(COORD),
                        Some(sp.instance),
                        &sp.ctx,
                        Some(&admitted),
                        loopback_policy(),
                    )
                    .expect("the start wires")
                    .expect("three labelled servers bind");
                    // as the PUT arm does before its W1 pin
                    let own: Vec<[u8; 16]> = (0..6u8).map(|i| [0x90 + i; 16]).collect();
                    bed.note_own_pools(&own);
                    let ack = crate::exec::bench_ack::object_meta_gate(None, true).unwrap();
                    let body = ec_plain_body(1000, 0x57A);
                    let (r, md) = put_via(&rt, &w, &body, &*bed, ack);
                    r.expect("C3 acknowledged through the wired copier");
                    let pr = bed
                        .copier()
                        .expect("the start set the copier")
                        .last_receipt()
                        .expect("its ProtectionReceipt");
                    assert_eq!(pr.case, nv_stx_topology::layout::Case::C3, "{pr:?}");
                    assert!(!pr.below_policy);
                    assert_eq!(pr.slots.len(), 3, "3 slots");
                    let nodes: std::collections::BTreeSet<_> =
                        pr.slots.iter().map(|s| *s.node.as_bytes()).collect();
                    assert_eq!(nodes, [COORD, B, C].into_iter().collect(), "on 3 nodes");
                    assert!(
                        pr.slots.windows(2).all(|p| p[0].digest == p[1].digest),
                        "every slot holds the same records"
                    );
                    for (n, _, h) in &sp.peers {
                        let slot = pr.slots.iter().find(|s| s.node == *n).unwrap();
                        assert_eq!(
                            (slot.pool, slot.allocation),
                            (h.pool, h.alloc),
                            "its own location"
                        );
                    }
                    let e = &md.mem.rows_of::<RecordDirectoryEntry>()[0];
                    let want: std::collections::BTreeSet<Vec<u8>> =
                        [COORD, B, C].iter().map(|n| n.to_vec()).collect();
                    assert_eq!(
                        nodes_of(e),
                        want,
                        "the published entry names the same 3 nodes"
                    );
                }

                /// S4.32 S5 part 3 (XO, item 1 (b)) in a production build (no `bed-config-source`): the exec host's
                /// W1 source cell is set only by the bed-only `set_cross_server` (`serve::wire_copier`, bed-only), so
                /// the PUT arm passes `cross_server: None`, and the PUT takes main's path: acknowledged with one
                /// placement, on this node; no peer is staged and the copier writes nothing, though the cluster would
                /// resolve C3 for a bound view. Its binary half is `storage_start`'s
                /// `s432_s5_a_production_build_boots_with_copies_off`.
                #[cfg(not(feature = "bed-config-source"))]
                #[test]
                fn s432_s5_a_production_put_takes_mains_path_with_no_w1_source() {
                    let rt = mt();
                    let w = world("prod", &[B, C], &rt);
                    let bound = w
                        .cluster
                        .view()
                        .unwrap()
                        .resolve(nv_stx_types::id::CommitId::from_bytes([0xC3; 16]).unwrap())
                        .unwrap();
                    assert!(
                        bound.bound_copies(),
                        "harness: a bound view would copy (C3)"
                    );
                    let body = ec_plain_body(1000, 0x9D0);
                    let (r, md) = ec_plain_route_put_crossed(
                        &rt,
                        &body,
                        RECORD_PATH,
                        None,
                        |a| {
                            let (store, scope, _ec, stripe, _n) =
                                route_wiring_any(&w.bed, &a.ctx, a.placement, None);
                            Wiring {
                                store,
                                scope,
                                stripe: Some(stripe),
                                ec: None,
                            }
                        },
                        None,
                    );
                    r.expect("acknowledged on main's path");
                    let e = &md.mem.rows_of::<RecordDirectoryEntry>()[0];
                    let want: std::collections::BTreeSet<Vec<u8>> =
                        [COORD.to_vec()].into_iter().collect();
                    assert_eq!(nodes_of(e), want, "one placement, on this node");
                    for h in &w.holders {
                        assert_eq!(h.staged_bytes(), 0, "no peer staged");
                    }
                    assert!(
                        w.cluster.copier.as_ref().unwrap().last_receipt().is_none(),
                        "the copier wrote nothing"
                    );
                }

                /// S4.32 S5 part 3 (items 2, 3 and 5) END TO END on a bed build: the W1 view comes from the bed's
                /// `server` labels (`BedServers`: this node and two peers on three labelled servers, both admitted by
                /// the 0x22-fed set), the copier stages with the live target-chosen allocations, and the refusal is
                /// lifted for bed builds (`COPIER_ACKS`): the PUT resolves C3 and is ACKNOWLEDGED with three
                /// placements on three nodes, each peer's at its own location. PRESERVE: the same bed with no labels
                /// builds no source, so the W1 pin has no bound view and the PUT takes main's one placement.
                #[cfg(feature = "bed-config-source")]
                #[test]
                fn s432_s5_a_bed_with_server_labels_acks_c3_copies_end_to_end() {
                    use crate::acceptor::peer_admitted::PeerAdmittedSet;
                    use crate::config::server_of_label;
                    use crate::exec::bed_servers::BedServers;
                    const {
                        assert!(
                            crate::exec::cross_server::COPIER_ACKS,
                            "lifted for bed builds"
                        )
                    };
                    let rt = mt();
                    let w = world_with("bed", &[(B, 2), (C, 3)], &rt, true);
                    let admitted = Arc::new(PeerAdmittedSet::new([id(B), id(C)]));
                    let peers = [
                        (id(B), server_of_label("srv-b")),
                        (id(C), server_of_label("srv-c")),
                    ];
                    let bed = BedServers::new(
                        id(COORD),
                        server_of_label("srv-a"),
                        &peers,
                        Arc::clone(&admitted),
                    )
                    .expect("three labelled servers");
                    let own: Vec<[u8; 16]> = (0..6u8).map(|i| [0x90 + i; 16]).collect();
                    bed.note_own_pools(&own);
                    bed.set_copier(Arc::clone(w.cluster.copier.as_ref().unwrap()));
                    let ack = crate::exec::bench_ack::object_meta_gate(None, true).unwrap();
                    let body = ec_plain_body(1000, 0x5BE);
                    let (r, md) = put_via(&rt, &w, &body, &bed, ack);
                    r.expect("C3 acknowledged with every copy durable");
                    let e = &md.mem.rows_of::<RecordDirectoryEntry>()[0];
                    let want: std::collections::BTreeSet<Vec<u8>> =
                        [COORD, B, C].iter().map(|n| n.to_vec()).collect();
                    assert_eq!(nodes_of(e), want, "3 placements on 3 nodes");
                    for (node, pool, alloc) in peer_locations(e) {
                        let h = w
                            .holders
                            .iter()
                            .find(|h| *h.node.as_bytes() == node)
                            .unwrap();
                        assert_eq!((pool, alloc), (h.pool, h.alloc), "its own location");
                    }
                    // PRESERVE: no labels, no source, main's path
                    assert!(
                        BedServers::new(id(COORD), None, &[(id(B), None), (id(C), None)], admitted)
                            .is_none()
                    );
                }
            }

            /// S5.9 task 7 (CT-IO-52 tier A): the SEAM-05 §3.29 write-phase failpoints (W1..W5), armed by the bed's
            /// `NVSTX_BED_FAILPOINTS` parse and handed to the PUT arm by the port (`Publish::phase_points`, as
            /// `MdPublisher` does), on the whole arm (`route_put_with` → W1 → ingest thread → `StreamEnd` → permit).
            mod s59_write_phases {
                use super::*;

                use crate::exec::failpoint::Failpoints;
                use crate::exec::phase_point::{PhaseSet, Wp};

                /// `inner` with the write-phase arms of the bed spec `fp` (every other step `inner`'s).
                struct Armed<'p> {
                    inner: &'p Pub,
                    fp: Failpoints,
                }

                impl Publish for Armed<'_> {
                    async fn publish(
                        &self,
                        req: &PublishRequest<'_>,
                    ) -> Result<PublishOutcome, NvStxError> {
                        self.inner.publish(req).await
                    }
                    fn phase_points(&self, key: &nv_stx_types::name::ObjectKey) -> PhaseSet {
                        self.fp.phases(key)
                    }
                    async fn reconcile(
                        &self,
                        ctx: &RequestContext,
                        put: &PutRequest,
                        commit_id: CommitId,
                    ) -> Result<Reconciled, NvStxError> {
                        self.inner.reconcile(ctx, put, commit_id).await
                    }
                    async fn quota_reserve(
                        &self,
                        req: &ReserveRequest<'_>,
                    ) -> Result<Option<QuotaCommit>, NvStxError> {
                        self.inner.quota_reserve(req).await
                    }
                    async fn quota_ceiling(
                        &self,
                        ctx: &RequestContext,
                        bucket: BucketId,
                    ) -> Result<Option<u64>, NvStxError> {
                        self.inner.quota_ceiling(ctx, bucket).await
                    }
                    async fn quota_release(
                        &self,
                        req: &ReleaseRequest<'_>,
                    ) -> Result<Released, NvStxError> {
                        self.inner.quota_release(req).await
                    }
                }

                /// The admitted PUT of `k` (the fixture's key) with `body` as its windows, one record per byte,
                /// under the bed spec `spec` over `publisher`: its answer and the records it wrote.
                fn run(
                    spec: &str,
                    publisher: &Pub,
                    body: fn(&mut Script),
                ) -> (Result<px::Completed, PutFailure>, usize) {
                    let rt = runtime();
                    let store = MemStore::default();
                    let armed = Armed {
                        inner: publisher,
                        fp: Failpoints::parse(spec),
                    };
                    let mut s = Script::default();
                    body(&mut s);
                    let one_byte = EngineLimits {
                        record_size: 1,
                        ..RECORD_PATH
                    };
                    let r = serve_bench_wired(
                        &mut s,
                        &armed,
                        None,
                        &rt,
                        one_byte,
                        bed_view::store(BucketState::Active),
                        |_| {},
                        |_| Wiring {
                            store: &store,
                            scope: store_scope(),
                            stripe: None,
                            ec: None,
                        },
                    );
                    let written = store.written.lock().unwrap().len();
                    (r, written)
                }

                fn two_windows(s: &mut Script) {
                    let _ = split_abc_put(s);
                }

                /// For EACH point, armed on the key's prefix: the two-window PUT fails at that phase with
                /// `IO_CANDIDATE_ABANDONED`, effect `none` (definitely not applied: no reconcile), and nothing
                /// is published; W1 fires for an unlimited bucket (no reserve) and for a limited one, whose
                /// reservation is then released; the records written show the phase (none at W1, never the
                /// second window at W2, at least one at W4 local, the whole body from W4 all on). PRESERVE: the
                /// same PUT with the point armed on a prefix the key does not start with commits, published once.
                #[test]
                fn s59_each_write_phase_point_fails_an_armed_put_at_its_phase_with_nothing_published()
                 {
                    let key = String::from_utf8(KEY.to_vec()).unwrap();
                    for p in Wp::ALL {
                        for w1 in [None, Some(W1::Decide(reserved_quota(3)))] {
                            let mut publisher = Pub::new(Then::Commit);
                            publisher.w1 = w1;
                            let (r, written) =
                                run(&format!("{}={key}", p.name()), &publisher, two_windows);
                            let f = r.expect_err(p.name());
                            assert_eq!(f.error.code(), io::IO_CANDIDATE_ABANDONED, "{}", p.name());
                            assert_eq!(f.error.effect(), Effect::None, "{}", p.name());
                            assert!(f.error.reconcile().is_none(), "{}", p.name());
                            assert_eq!(f.status, RpcStatus::Internal, "{}", p.name());
                            assert_eq!(publisher.count(), 0, "{}: nothing published", p.name());
                            assert!(
                                publisher.reads.borrow().is_empty(),
                                "{}: no marker reconcile",
                                p.name()
                            );
                            // a reservation taken at W1 is returned: the PUT ended unpublished
                            let released = publisher.released.borrow().len();
                            assert_eq!(released, usize::from(w1.is_some()), "{}", p.name());
                            match p {
                                Wp::AfterReserve => assert_eq!(written, 0, "before any byte"),
                                Wp::MidStream => {
                                    assert!(
                                        written < 3,
                                        "the second window is never written: {written}"
                                    );
                                }
                                // the three records are one batch (one fdatasync), durable with the second window
                                Wp::AfterLocalReceipt => {
                                    assert!(written >= 1, "a record is durable: {written}");
                                }
                                Wp::AfterAllReceipts
                                | Wp::AfterManifestStaged
                                | Wp::AfterValidate => {
                                    assert_eq!(written, 3, "{}: the whole body durable", p.name());
                                }
                            }
                        }
                        // PRESERVE: a key matching no armed prefix runs as today
                        let publisher = Pub::new(Then::Commit);
                        let (r, written) =
                            run(&format!("{}=zz-{key}", p.name()), &publisher, two_windows);
                        assert_eq!(
                            committed_put(&r.unwrap_or_else(|f| panic!(
                                "{} unarmed key: {:?}",
                                p.name(),
                                f.error.code()
                            )))
                            .etag,
                            pv("etag-abc")
                        );
                        assert_eq!((publisher.count(), written), (1, 3), "{}", p.name());
                    }
                }

                /// `io.w2.mid_stream` fires only once a window has been received: a one-window body never reaches it
                /// and commits, while the two-window one is refused at its second window.
                #[test]
                fn s59_mid_stream_needs_a_second_window() {
                    let key = String::from_utf8(KEY.to_vec()).unwrap();
                    let spec = format!("io.w2.mid_stream={key}");
                    let publisher = Pub::new(Then::Commit);
                    let (r, written) = run(&spec, &publisher, three_byte_put);
                    assert!(r.is_ok(), "one window: W2 never reached");
                    assert_eq!((publisher.count(), written), (1, 3));
                    let publisher = Pub::new(Then::Commit);
                    let (r, _) = run(&spec, &publisher, two_windows);
                    assert_eq!(r.unwrap_err().error.code(), io::IO_CANDIDATE_ABANDONED);
                    assert_eq!(publisher.count(), 0);
                }
            }

            /// S6.24: `token-put-stage-a` for generation `raw(generation)` instead of `GEN`, tagged as the published
            /// vector's reference tags it (`tools/fixture-ref/d91_dispatch_admission_ref.py` `token()`: HMAC-SHA256 under
            /// the published test key `[0x5A; 32]` over `NXCAP1 || header || body`); the binding's generation follows
            /// the object key `k` (u16 length 1, `0x6b`).
            fn put_token_for(generation: u8) -> Vec<u8> {
                let mut t = v("token-put-stage-a");
                let mut at_gen = [0u8; 19];
                at_gen[..3].copy_from_slice(&[0x00, 0x01, 0x6b]);
                at_gen[3..].copy_from_slice(&raw(GEN));
                let body = t.len() - 32;
                let i = t[..body]
                    .windows(at_gen.len())
                    .position(|w| w == at_gen)
                    .expect("harness: the vector binds k at GEN");
                t[i + 18] = generation;
                let key = aws_lc_rs::hmac::Key::new(aws_lc_rs::hmac::HMAC_SHA256, &[0x5A; 32]);
                let mut msg = b"NXCAP1".to_vec();
                msg.extend_from_slice(&t[..body]);
                let tag = aws_lc_rs::hmac::sign(&key, &msg);
                t[body..].copy_from_slice(tag.as_ref());
                t
            }

            /// The hard gate's behaviour half, ALLOW: under an active bench start an eligible PUT is answered with its
            /// `Completed` while its publication is still held (nothing published on either port); its staging lease
            /// stays live after the request returned; a GET of its bucket (the exec read barrier's wait) does not go
            /// ahead of the publication; and the publication, once released, is the answered commit, generation and
            /// ETag, counted as published.
            #[test]
            fn an_eligible_put_is_answered_before_its_publication_commits() {
                let rt = runtime();
                let live = Arc::new(Reclaimer::new(
                    Duration::from_secs(3600),
                    crate::stamp::tests::ANY,
                ));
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
                // S6.23 (q81): the lag from the answer to the publication is measured, and covers the time it was held
                assert_eq!(ack.lag().count(), 1);
                let p50 = ack.lag().quantile_us(500).unwrap();
                assert!(
                    (200_000..10_000_000).contains(&p50),
                    "the measured lag {p50} µs covers the 200 ms the publication was held"
                );
                assert!(ack.lag().max_us() >= 200_000);
            }

            /// Option (A) 1-sync: an eligible one-record PUT writes nothing until its verdict, then exactly one
            /// record, its data, whose header carries the OBJECT_META naming itself as the whole object (no record
            /// list), before the answer; the publication (still held at the answer) gets that record's receipt.
            #[cfg(feature = "data-path")]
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

            /// q79 slice 3 (SEAM-05 ruling (a) of lane nv-stx on #2169), with `object_meta_one_sync_multi_record` on:
            /// a PUT of three one-byte records writes the first two, then its LAST record carrying the OBJECT_META
            /// that lists them in order (record ID, locator, and since q79 slice 3 option (a) each one's logical length
            /// and whole-payload CRC-32C: version 7, since q143 version 9, the CRC-32C/ISCSI of "a" and "b" from a
            /// Python bit-loop oracle), before the answer; it is published in the background.
            #[cfg(feature = "data-path")]
            #[test]
            fn q79_a_multi_record_put_is_answered_one_sync_with_its_last_record_carrying_v5() {
                use nv_stx_format::object_meta::{EntryCheck, ObjectMetaV1};
                /// Python: the reflected CRC-32C (poly 0x82F63B78, init and xorout 0xFFFFFFFF) of b"a" and b"b".
                const CRC_A: u32 = 0xC1D0_4330;
                const CRC_B: u32 = 0xD280_B0C4;
                let rt = runtime();
                let held = Arc::new(Held::default());
                let ack = crate::exec::bench_ack::object_meta_gate(None, true).unwrap();
                ack.set_multi_record(true);
                let sync = Pub::new(Then::Commit);
                let store = MemStore::default();
                let mut s = Script::default();
                three_byte_put(&mut s);
                let one_byte = nv_stx_object_io::pipeline::engine::EngineLimits {
                    record_size: 1,
                    ..RECORD_PATH
                };
                let c = serve_bench_on(
                    &mut s,
                    &sync,
                    Some(bench(&ack, &held, None, &rt)),
                    &rt,
                    one_byte,
                    &store,
                )
                .unwrap();
                let answered = committed_put(&c).clone();
                assert!(held.seen().is_empty(), "answered before the publication");
                let written = store.written.lock().unwrap().clone();
                let metas = store.metas.lock().unwrap().clone();
                let payloads: Vec<Vec<u8>> = written.iter().map(|w| w.1.clone()).collect();
                assert_eq!(payloads, vec![b"a".to_vec(), b"b".to_vec(), b"c".to_vec()]);
                assert_eq!(metas.len(), 1);
                assert_eq!(metas[0].0, written[2].0, "the last record carries the mark");
                // q79 slice 3: CRC entries, never v5's SHA-256 ones; q143 = B: in v9 (v7's carrier-2 shape)
                assert_eq!(metas[0].1.get(8..10), Some(&[9u8, 0][..]), "a v9 value");
                let m = ObjectMetaV1::decode(&metas[0].1).unwrap();
                assert!(
                    !m.carrier_is_object && m.records.is_empty(),
                    "a carrier-2 value"
                );
                let ids: Vec<[u8; 16]> = m.earlier.iter().map(|e| e.record_id).collect();
                assert_eq!(
                    ids,
                    vec![*written[0].0.as_bytes(), *written[1].0.as_bytes()]
                );
                let checks: Vec<EntryCheck> = m.earlier.iter().map(|e| e.check).collect();
                assert_eq!(
                    checks,
                    vec![
                        EntryCheck::Crc {
                            logical_length: 1,
                            payload_crc32c: CRC_A
                        },
                        EntryCheck::Crc {
                            logical_length: 1,
                            payload_crc32c: CRC_B
                        },
                    ]
                );
                assert_eq!((m.logical_length, &m.etag), (3, &answered.etag));
                held.release();
                assert!(ack.wait_bucket(tid(BUCKET), READ_BARRIER));
                assert_eq!(held.seen().len(), 1, "published in the background");
                assert_eq!(sync.count(), 0);
            }

            /// [`serve_bench_wired`]'s one-pool PUT over `store`, admitted as an alg-2 (CRC-32C) PUT of `len` bytes under
            /// the d93 reference's [0, 1 MiB) token (q143 = B).
            #[cfg(feature = "data-path")]
            fn serve_bench_crc32c(
                script: &mut Script,
                publisher: &Pub,
                bench: Option<BenchPut>,
                rt: &tokio::runtime::Runtime,
                store: &MemStore,
                len: u64,
            ) -> Result<px::Completed, PutFailure> {
                serve_bench_crc32c_in(script, publisher, bench, rt, store, len, RECORD_PATH, None)
            }

            /// [`serve_bench_crc32c`] at `limits`, into `bucket` when `Some` (S6.21 T1: a compressed bucket), whose
            /// context the live authority and the lb claim both hold (the admission compares them).
            #[cfg(feature = "data-path")]
            #[allow(clippy::too_many_arguments, reason = "the harness's inputs, one each")]
            fn serve_bench_crc32c_in(
                script: &mut Script,
                publisher: &Pub,
                bench: Option<BenchPut>,
                rt: &tokio::runtime::Runtime,
                store: &MemStore,
                len: u64,
                limits: EngineLimits,
                bucket: Option<BucketContext>,
            ) -> Result<px::Completed, PutFailure> {
                let stand_ins = bed_view::fixture();
                let reads = ExecReads::new(bed_view::store(BucketState::Active), &stand_ins);
                let mut sp = spec();
                if let Some(b) = &bucket {
                    sp.live
                        .as_mut()
                        .expect("harness: spec() has a live authority")
                        .buckets
                        .insert((ns(A), tid(BUCKET)), b.clone());
                }
                let mut fx = Fx::from(sp);
                let a = admit_crc32c_in(
                    &mut fx,
                    (pv("token-put-a-range-1m"), 1 << 20),
                    len,
                    bucket.as_ref(),
                );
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
                        stripe: None,
                        ec: None,
                        publisher,
                        rt: rt.handle(),
                        keys: &KeyProviderHandle::Absent,
                        meters: &meters,
                        live: None,
                        limits,
                        quota_ceilings: &QuotaCeilingCache::default(),
                        bench,
                        stamp: crate::stamp::tests::ANY,
                        early_windows: 0,
                        pre_publish: None,
                        put_inspect: None,
                        part_ready: None,
                        prior: Vec::new(),
                        hook_audit: None,
                        put_zero_copy: false,
                        cross_server: None,
                    },
                    script,
                    Seq(0xC1),
                )
            }

            /// q143 = B, the owner's test "a CRC PUT past the bound stores an empty field 21 and is never compared", at
            /// the carrier: a one-sync (held) CRC-32C PUT of 200 KiB (past the 128 KiB keep bound), posted in 60 KiB
            /// windows each with its own CRC-32C, writes its OBJECT_META as v9 with the whole-SHA flag (`sections` bit 1)
            /// clear and the 32 `sha256` bytes zero, which decodes to no digest; its background publication's verdict has
            /// no digest, so field 21 is written empty. PRESERVE on the same path: the 3-byte CRC-32C PUT's carrier has
            /// the flag set and FIPS 180-2's SHA-256("abc"), and its verdict carries that digest.
            #[cfg(feature = "data-path")]
            #[test]
            fn q143_a_a_held_crc_put_past_the_bound_writes_v9_with_the_whole_sha_flag_clear() {
                use nv_stx_format::object_meta::{FIXED, ObjectMetaV1};
                let carrier = |b: &[u8]| {
                    let rt = runtime();
                    let held = Arc::new(Held::default());
                    let ack = crate::exec::bench_ack::object_meta_gate(None, true).unwrap();
                    let sync = Pub::new(Then::Commit);
                    let store = MemStore::default();
                    let mut s = Script::default();
                    let mut at = 0u64;
                    // route_put's MAX_WINDOW is 60 KiB
                    for (seq, w) in b.chunks(60 << 10).enumerate() {
                        s.inbox.push_back(ev(Event::WindowPosted(px::WindowPosted {
                            seq: seq as u32,
                            logical_offset: at,
                            len: w.len() as u32,
                            window: w.to_vec(),
                            crc32c: crc32c(w),
                        })));
                        at += w.len() as u64;
                    }
                    s.inbox.extend([
                        ev(Event::StreamEnd(px::StreamEnd { total_len: at })),
                        ev(Event::FinalValidationPermit(permit_crc32c_len(
                            crc32c(b),
                            at,
                        ))),
                    ]);
                    let c = serve_bench_crc32c(
                        &mut s,
                        &sync,
                        Some(bench(&ack, &held, None, &rt)),
                        &rt,
                        &store,
                        at,
                    )
                    .unwrap();
                    committed_put(&c);
                    let metas = store.metas.lock().unwrap().clone();
                    assert_eq!(metas.len(), 1, "one carrier");
                    held.release();
                    assert!(ack.wait_bucket(tid(BUCKET), READ_BARRIER));
                    assert_eq!(held.seen().len(), 1, "published in the background");
                    assert_eq!(sync.count(), 0);
                    let digests = held.digests.lock().unwrap().clone();
                    (metas[0].1.clone(), digests[0])
                };
                let b: Vec<u8> = (0..200u32 << 10).map(|i| (i % 251) as u8).collect();
                let (value, digest) = carrier(&b);
                assert_eq!(value.get(8..10), Some(&[9u8, 0][..]), "a v9 value");
                assert_eq!(value[FIXED] & 0b10, 0, "the whole-SHA flag is clear");
                assert_eq!(
                    value.get(112..144),
                    Some(&[0u8; 32][..]),
                    "zero bytes, no digest"
                );
                let m = ObjectMetaV1::decode(&value).unwrap();
                assert_eq!((m.sha256, m.logical_length), (None, b.len() as u64));
                assert_eq!(digest, None, "field 21 empty");
                // PRESERVE: within the bound the carrier and the verdict keep the body's SHA-256
                let (value, digest) = carrier(b"abc");
                assert_eq!(value.get(8..10), Some(&[9u8, 0][..]));
                assert_eq!(value[FIXED] & 0b10, 0b10, "the whole-SHA flag is set");
                let m = ObjectMetaV1::decode(&value).unwrap();
                assert_eq!(m.sha256.map(|d| d.to_vec()), Some(unhex(SHA256_ABC)));
                assert_eq!(digest.map(|d| d.to_vec()), Some(unhex(SHA256_ABC)));
            }

            /// S6.21 T1: the fixtures' bucket with the built-in CP-010 codec selected (compression its only transform).
            fn s621_compressed_bucket() -> BucketContext {
                let mut b = bucket_ctx(BUCKET);
                b.compression = nv_stx_types::profile::Selection::Selected(
                    nv_stx_types::profile::CodecSelection::new(
                        nv_stx_types::profile::BUILTIN_CP010_PROVIDER,
                        nv_stx_types::profile::BUILTIN_CP010_CODEC,
                    )
                    .unwrap(),
                );
                b
            }

            /// S6.21 T1: 64 KiB of repetitive text (LZ4 shrinks it), as `cp010_e2e`'s bodies.
            #[cfg(feature = "provider-cp-010")]
            fn s621_text() -> Vec<u8> {
                b"nv-stx stores objects on BlueField DPUs; lz4 shrinks repetitive records. "
                    .iter()
                    .copied()
                    .cycle()
                    .take(64 << 10)
                    .collect()
            }

            /// ALLOW (S6.21 T1, the SEAM-05 owner's ruling of 22 November 2026), `provider-cp-010` builds: a whole,
            /// unconditional PutObject into a compressed bucket is answered one-sync, as a raw bucket's is. As one
            /// record (64 KiB of text) it writes exactly one record in one `write_records` call (one fdatasync)
            /// before its answer, with nothing published yet. With `object_meta_one_sync_multi_record` on, as four
            /// 16 KiB records, its last record is the carrier, written after the three earlier ones. Either way every
            /// record is stored LZ4 (the receipt's code 0x0102 v3, fewer stored than logical bytes) and CP-010's
            /// decoder turns each record's stored bytes back into its slice of the body (the test's own bytes). Only
            /// the last record carries the OBJECT_META, a v9 value of the body's length and the answered ETag, naming
            /// the carrier as the whole object (one record) or listing the three earlier records with their logical
            /// length and the CRC-32C of their stored bytes (the byte-table reference CRC). The PUT is then published
            /// in the background.
            #[cfg(feature = "provider-cp-010")]
            #[test]
            fn s621_a_compressed_put_is_answered_one_sync_with_its_carrier_compressed() {
                use nv_stx_format::object_meta::{EntryCheck, ObjectMetaV1};
                let lz4 = nv_stx_types::profile::BUILTIN_CP010_CODEC;
                let decode = |stored: &[u8], n: usize| {
                    let mut out = vec![0u8; n];
                    crate::cp010::decoder()
                        .decode(lz4, stored, &mut out)
                        .unwrap();
                    out
                };
                let body = s621_text();
                for (multi, record) in [(false, 64usize << 10), (true, 16 << 10)] {
                    let rt = runtime();
                    let held = Arc::new(Held::default());
                    let ack = crate::exec::bench_ack::object_meta_gate(None, true).unwrap();
                    ack.set_multi_record(multi);
                    let sync = Pub::new(Then::Commit);
                    let store = MemStore::default();
                    let mut s = Script::default();
                    let mut at = 0u64;
                    // route_put's MAX_WINDOW is 60 KiB
                    for (seq, w) in body.chunks(60 << 10).enumerate() {
                        s.inbox.push_back(ev(Event::WindowPosted(px::WindowPosted {
                            seq: seq as u32,
                            logical_offset: at,
                            len: w.len() as u32,
                            window: w.to_vec(),
                            crc32c: crc32c(w),
                        })));
                        at += w.len() as u64;
                    }
                    s.inbox.extend([
                        ev(Event::StreamEnd(px::StreamEnd { total_len: at })),
                        ev(Event::FinalValidationPermit(permit_crc32c_len(
                            crc32c(&body),
                            at,
                        ))),
                    ]);
                    let limits = EngineLimits {
                        record_size: record as u64,
                        ..RECORD_PATH
                    };
                    let c = serve_bench_crc32c_in(
                        &mut s,
                        &sync,
                        Some(bench(&ack, &held, None, &rt)),
                        &rt,
                        &store,
                        at,
                        limits,
                        Some(s621_compressed_bucket()),
                    )
                    .unwrap_or_else(|f| panic!("{multi}: refused {:?}", f.error.code()));
                    let answered = committed_put(&c).clone();
                    assert!(
                        held.seen().is_empty(),
                        "{multi}: answered before the publication"
                    );
                    let written = store.written.lock().unwrap().clone();
                    let metas = store.metas.lock().unwrap().clone();
                    let carriers = store.meta_receipts.lock().unwrap().clone();
                    let n = body.len() / record;
                    assert_eq!(written.len(), n, "{multi}: {n} records");
                    if !multi {
                        assert_eq!(
                            store.flat_calls(),
                            1,
                            "one record, one write, one fdatasync"
                        );
                    }
                    for (k, w) in written.iter().enumerate() {
                        assert!(
                            w.1.len() < record / 4,
                            "{multi}: record {k} stored compressed"
                        );
                        assert!(
                            decode(&w.1, record) == body[k * record..(k + 1) * record],
                            "{multi}: record {k} decodes to its slice of the body"
                        );
                    }
                    assert_eq!(metas.len(), 1, "{multi}: one carrier");
                    assert_eq!(
                        metas[0].0,
                        written[n - 1].0,
                        "{multi}: the last record carries the mark"
                    );
                    let r = &carriers[0];
                    assert_eq!(
                        r.representation.compression, lz4,
                        "{multi}: the carrier is LZ4"
                    );
                    assert_eq!(
                        (r.logical_length, r.stored_length),
                        (record as u64, written[n - 1].1.len() as u64),
                        "{multi}"
                    );
                    assert_eq!(
                        metas[0].1.get(8..10),
                        Some(&[9u8, 0][..]),
                        "{multi}: a v9 value"
                    );
                    let m = ObjectMetaV1::decode(&metas[0].1).unwrap();
                    assert_eq!(
                        (m.logical_length, &m.etag),
                        (body.len() as u64, &answered.etag)
                    );
                    if multi {
                        assert!(!m.carrier_is_object && m.records.is_empty());
                        let want: Vec<EntryCheck> = written[..n - 1]
                            .iter()
                            .map(|w| EntryCheck::Crc {
                                logical_length: record as u64,
                                payload_crc32c: nv_stx_format::crc32c::crc32c_table(0, &w.1),
                            })
                            .collect();
                        let got: Vec<EntryCheck> = m.earlier.iter().map(|e| e.check).collect();
                        assert_eq!(got, want, "the earlier records' entries");
                    } else {
                        assert!(m.carrier_is_object && m.earlier.is_empty());
                    }
                    held.release();
                    assert!(ack.wait_bucket(tid(BUCKET), READ_BARRIER));
                    assert_eq!(held.seen().len(), 1, "{multi}: published in the background");
                    assert_eq!(sync.count(), 0, "{multi}");
                }
            }

            /// DENY (S6.21 T1; SEAM-05 INV-IO-09): a compressed bucket's whole PUT with no codec (as a build without
            /// CP-010 has none) is refused `ERR_UNSUPPORTED` at accept, before any byte and before the one-sync hold is
            /// considered: nothing is written, so no partial record. PRESERVE: the same PUT into the fixtures' raw
            /// bucket is accepted and holds its one record (nothing written either).
            #[test]
            fn s621_a_compressed_put_without_a_codec_is_refused_before_any_write() {
                for (bucket, accepted) in [(Some(s621_compressed_bucket()), false), (None, true)] {
                    let mut sp = spec();
                    if let Some(b) = &bucket {
                        sp.live
                            .as_mut()
                            .expect("harness: spec() has a live authority")
                            .buckets
                            .insert((ns(A), tid(BUCKET)), b.clone());
                    }
                    let mut fx = Fx::from(sp);
                    let a = admit_crc32c_in(
                        &mut fx,
                        (pv("token-put-a-range-1m"), 1 << 20),
                        1000,
                        bucket.as_ref(),
                    );
                    let store = MemStore::default();
                    let put = PutExec::accept(
                        &fx.s,
                        a,
                        &store,
                        store_scope(),
                        lb_peer(),
                        Timeouts::default(),
                        &RECORD_PATH,
                        Seq(0xC1),
                        fx.at(1),
                    );
                    match (put, accepted) {
                        (Err(r), false) => assert_eq!(r.error.code(), err::ERR_UNSUPPORTED),
                        #[cfg(feature = "data-path")]
                        (Ok(mut p), true) => {
                            assert!(p.defer_for_bench(false, false), "a raw PUT holds")
                        }
                        #[cfg(not(feature = "data-path"))]
                        (Ok(_), true) => {}
                        (Err(r), true) => panic!("the raw PUT was refused: {:?}", r.error.code()),
                        (Ok(_), false) => panic!("a compressed PUT with no codec was accepted"),
                    }
                    assert!(store.written.lock().unwrap().is_empty(), "nothing written");
                    assert_eq!(store.flat_calls(), 0);
                }
            }

            /// PRESERVE (S6.21 T1 scope: compression only): `one_sync_transforms`, which `early_candidate`,
            /// `early_eligible` and `defer_for_bench` all ask, admits a raw bucket's PutObject and UploadPart (as
            /// before) and a compressed-only bucket's PutObject. It refuses a compressed bucket's UploadPart, and every
            /// bucket that selects encryption or dedup, with or without compression, whole PUT or part, so these stay
            /// two-sync; and a request with no bucket. (Erasure coding: a compressed PUT under an EC layout is refused
            /// before any byte by `route_put`'s `compression_codec`, `s48_a_cp010_build_compresses_a_whole_put_only`,
            /// and `defer_for_bench` is never asked under an EC layout.)
            #[test]
            fn s621_only_compression_joins_raw_buckets_on_the_one_sync_path() {
                use crate::exec::put::one_sync_transforms;
                use nv_stx_types::profile::{DedupSelection, Selection};
                let encrypted = |mut b: BucketContext| {
                    b.encryption.mode = nv_stx_types::context::EncryptionSummary::encrypted(
                        nv_stx_types::ReprTag {
                            code: 0x0202,
                            version: 1,
                        },
                    )
                    .unwrap();
                    b
                };
                let deduplicated = |mut b: BucketContext| {
                    b.deduplication = Selection::Selected(
                        DedupSelection::new(
                            nv_stx_types::profile::BUILTIN_CP010_PROVIDER,
                            nv_stx_types::ReprTag {
                                code: 0x0302,
                                version: 1,
                            },
                        )
                        .unwrap(),
                    );
                    b
                };
                let raw = bucket_ctx(BUCKET);
                let compressed = s621_compressed_bucket();
                // (bucket, whole PutObject one-sync, UploadPart one-sync)
                let cases = [
                    ("raw", raw.clone(), true, true),
                    ("compressed", compressed.clone(), true, false),
                    ("encrypted", encrypted(raw.clone()), false, false),
                    (
                        "compressed and encrypted",
                        encrypted(compressed.clone()),
                        false,
                        false,
                    ),
                    ("dedup", deduplicated(raw.clone()), false, false),
                    (
                        "compressed and dedup",
                        deduplicated(compressed),
                        false,
                        false,
                    ),
                ];
                for (name, b, whole, part) in cases {
                    assert_eq!(
                        one_sync_transforms(Some(&b), false),
                        whole,
                        "{name}: PutObject"
                    );
                    assert_eq!(
                        one_sync_transforms(Some(&b), true),
                        part,
                        "{name}: UploadPart"
                    );
                }
                assert!(!one_sync_transforms(None, false), "no bucket");
            }

            /// q79, DENY: with `object_meta_one_sync_multi_record = false` (the start never turns it on), the same
            /// three-record PUT holds nothing and takes the synchronous publication: no record carries a mark and
            /// nothing is answered early.
            #[cfg(feature = "data-path")]
            #[test]
            fn q79_with_the_key_off_a_multi_record_put_takes_two_sync() {
                let rt = runtime();
                let held = Arc::new(Held::default());
                held.release();
                let ack = crate::exec::bench_ack::object_meta_gate(None, true).unwrap();
                assert!(!ack.multi_record(), "off until the start turns it on");
                let sync = Pub::new(Then::Commit);
                let store = MemStore::default();
                let mut s = Script::default();
                three_byte_put(&mut s);
                let one_byte = nv_stx_object_io::pipeline::engine::EngineLimits {
                    record_size: 1,
                    ..RECORD_PATH
                };
                serve_bench_on(
                    &mut s,
                    &sync,
                    Some(bench(&ack, &held, None, &rt)),
                    &rt,
                    one_byte,
                    &store,
                )
                .unwrap();
                assert!(store.metas.lock().unwrap().is_empty(), "no mark");
                assert_eq!(store.written.lock().unwrap().len(), 3);
                assert!(held.seen().is_empty(), "nothing answered early");
                assert_eq!(sync.count(), 1, "the synchronous publication");
            }

            /// S6.20 E3, ALLOW (SEAM-18 INV-TEL-02): unarmed, a one-sync PUT's background publication writes exactly
            /// one T1 event, whose event ID and request ID are the ones its durable OBJECT_META (v2) carries; and the
            /// request ID is the admitted request's own.
            #[cfg(feature = "data-path")]
            #[test]
            fn e3_the_normal_one_sync_path_publishes_one_event_with_the_records_ids() {
                use nv_stx_format::object_meta::ObjectMetaV1;
                let rt = runtime();
                let held = Arc::new(Held::default());
                let ack = crate::exec::bench_ack::object_meta_gate(None, true).unwrap();
                let sync = Pub::new(Then::Commit);
                let store = MemStore::default();
                let mut s = Script::default();
                three_byte_put(&mut s);
                serve_bench_on(
                    &mut s,
                    &sync,
                    Some(bench(&ack, &held, None, &rt)),
                    &rt,
                    RECORD_PATH,
                    &store,
                )
                .unwrap();
                let metas = store.metas.lock().unwrap().clone();
                assert_eq!(metas.len(), 1);
                let carried = ObjectMetaV1::decode(&metas[0].1)
                    .unwrap()
                    .audit
                    .expect("a v2 value");
                held.release();
                assert!(ack.wait_bucket(tid(BUCKET), READ_BARRIER));
                let events = held.events.lock().unwrap().clone();
                assert_eq!(events.len(), 1, "exactly one T1 event");
                assert_eq!(*events[0].0.as_bytes(), carried.audit_event_id);
                assert_eq!(*events[0].1.as_bytes(), carried.request_id);
                assert_eq!(events[0].1, request_id(), "the admitted request's own ID");
                assert_eq!(sync.count(), 0);
            }

            /// The admitted PUT's request ID (the fixture's claim, `lb_claim_for`).
            fn request_id() -> RequestId {
                tid(REQUEST)
            }

            /// The names, in ascending order, of a user-metadata set whose fit term (`object_meta_fits`: 4 + name + value
            /// per entry) is exactly `t` while names plus values stay within the 2,048-byte rule: the fewest entries
            /// that can reach `t` (one-byte names, then two-byte ones), the rest of `t` in the first entry's value.
            fn metadata_of_fit_term(t: usize) -> Vec<px::UserMetadataEntry> {
                let names = (0..=255u8)
                    .map(|a| vec![a])
                    .chain((0..=255u8).flat_map(|a| (0..=255u8).map(move |b| vec![a, b])));
                let c = (t - 2048).div_ceil(4);
                let mut chosen: Vec<Vec<u8>> = names.take(c).collect();
                let names_len: usize = chosen.iter().map(Vec::len).sum();
                let value = t - 4 * c - names_len;
                assert!(names_len + value <= 2048, "harness: within the 2 KiB rule");
                chosen.sort();
                chosen
                    .into_iter()
                    .enumerate()
                    .map(|(i, name)| px::UserMetadataEntry {
                        name,
                        value: if i == 0 {
                            vec![b'v'; value]
                        } else {
                            Vec::new()
                        },
                    })
                    .collect()
            }

            /// S6.20 E3, the fit boundary (owner addendum): with a 1 KiB content type, user metadata whose fit term is
            /// the v2 maximum less one and the maximum is held and written with its OBJECT_META (one sync, answered
            /// before its publication); one byte more never fits, so the PUT is not held, takes the synchronous
            /// publication (two syncs, no mark) and is still answered with success, never refused.
            #[cfg(feature = "data-path")]
            #[test]
            fn e3_metadata_past_the_v2_bound_falls_back_to_two_sync_and_still_succeeds() {
                use nv_stx_format::object_meta::{
                    FIXED, MAX_OBJECT_META_LEN, MAX_PRINCIPAL, ObjectMetaV1,
                };
                let content_type = vec![b'x'; 1024];
                let max = MAX_OBJECT_META_LEN
                    - FIXED
                    - MAX_PRINCIPAL
                    - 64
                    - KEY.len()
                    - content_type.len();
                for (t, one_sync) in [(max - 1, true), (max, true), (max + 1, false)] {
                    let rt = runtime();
                    let held = Arc::new(Held::default());
                    held.release();
                    let ack = crate::exec::bench_ack::object_meta_gate(None, true).unwrap();
                    let sync = Pub::new(Then::Commit);
                    let store = MemStore::default();
                    let mut s = Script::default();
                    three_byte_put(&mut s);
                    let md = metadata_of_fit_term(t);
                    let ct = content_type.clone();
                    let c = serve_bench_target(
                        &mut s,
                        &sync,
                        Some(bench(&ack, &held, None, &rt)),
                        &rt,
                        RECORD_PATH,
                        &store,
                        move |p| {
                            p.content_type = ct;
                            p.user_metadata = md;
                        },
                    )
                    .unwrap_or_else(|f| panic!("term {t}: refused {f:?}"));
                    assert_eq!(committed_put(&c).etag, pv("etag-abc"), "term {t}");
                    let metas = store.metas.lock().unwrap().clone();
                    assert_eq!(store.written.lock().unwrap().len(), 1, "term {t}");
                    if one_sync {
                        assert_eq!(metas.len(), 1, "term {t}: held and marked");
                        let m = ObjectMetaV1::decode(&metas[0].1).unwrap();
                        assert!(m.audit.is_some(), "term {t}: v2");
                        let term: usize = m
                            .user_metadata
                            .iter()
                            .map(|(n, v)| 4 + n.len() + v.len())
                            .sum();
                        assert_eq!(term, t, "harness: the fit term written");
                        assert!(ack.wait_bucket(tid(BUCKET), READ_BARRIER));
                        assert_eq!(
                            held.seen().len(),
                            1,
                            "term {t}: published in the background"
                        );
                        assert_eq!(sync.count(), 0, "term {t}");
                    } else {
                        assert!(metas.is_empty(), "term {t}: no mark");
                        assert_eq!(sync.count(), 1, "term {t}: published before its answer");
                        assert!(held.seen().is_empty(), "term {t}");
                        // the two-sync fallback's Completed names the publication's T1 audit record (`t1_evidence`):
                        // required, and an AuditRef at the outbox position the publication returned (`Pub`: 3, 1)
                        let audit = c
                            .audit
                            .as_ref()
                            .unwrap_or_else(|| panic!("term {t}: no audit evidence"));
                        assert!(audit.required, "term {t}: required:true");
                        let r = nv_stx_telemetry::audit::decode_audit_ref(&audit.persisted)
                            .unwrap_or_else(|e| panic!("term {t}: AuditRef {e:?}"));
                        let stream = r.stream.as_ref().unwrap();
                        assert_eq!(
                            stream.stream_kind,
                            nv_stx_telemetry::audit::proto::StreamKind::T1 as i32,
                            "term {t}: stream T1"
                        );
                        assert_eq!(stream.partition, vec![0, 3], "term {t}");
                        assert!(
                            matches!(
                                r.position,
                                Some(nv_stx_telemetry::audit::proto::audit_ref::Position::Outbox(ref at))
                                    if at.partition == 3 && at.commit_order == 1
                            ),
                            "term {t}: the outbox position"
                        );
                    }
                }
            }

            /// S6.20 E3, DENY (SEAM-18 INV-TEL-02; SEAM-05 owner conditions (c) and (d)): a crash right after the
            /// answer. With `io.w7.after_ack` armed the one-sync PUT is answered and its background publication is held,
            /// never sent; the process state is then dropped (the job, the bench state, the failpoints), leaving only
            /// what the store made durable: the record and its OBJECT_META. The start's replay over that record runs the
            /// REAL publication (`MdPublisher` → `publication::publish`, its E11 row built by `published_audit::draft`)
            /// over an in-memory metadata store, and the test reads back what that store committed. Condition (c) in
            /// full:
            /// - exactly one publication, under the ORIGINAL CommitId and generation, with the ORIGINAL T1
            ///   `io.object.published` event ID and request ID (those the held job was about to publish: an oracle
            ///   independent of the record's bytes), and `trace_id == request_id` in the event and its outbox envelope
            ///   (SEAM-18 INV-TEL-45);
            /// - the client's acked ETag, generation, CommitId and version EQUAL the published version row's and E11
            ///   event's (never a literal);
            /// - after EACH replay the store holds exactly one version, one marker and one E11 row: a second replay
            ///   (the version current) and a third (the head gone, the marker `Committed`, as after
            ///   `io.w6.after_commit_before_reply`) add none, counted, not left to a double's panic.
            #[cfg(feature = "dev-failpoints")]
            #[test]
            fn e3_a_crash_after_the_ack_replays_the_same_audit_event_once() {
                use nv_stx_format::object_meta::ObjectMetaV1;
                use nv_stx_kernel::authority::{LiveNamespace, LocalService};
                use nv_stx_metadata::records::publication::{ObjectHead, ObjectVersion};
                use nv_stx_telemetry::audit::proto::audit_details::Details as AuditDetail;
                use nv_stx_types::context::AdmissionRef;
                use nv_stx_types::topology::{ServiceInstanceRef, ServiceRole};

                use crate::exec::bench_replay::{RecoveryLive, replay_namespace};
                use crate::exec::failpoint::Failpoints;

                let rt = runtime();
                let held = Arc::new(Held::default());
                held.release();
                let ack = crate::exec::bench_ack::object_meta_gate(None, true).unwrap();
                let sync = Pub::new(Then::Commit);
                let store = MemStore::default();
                let fp = Arc::new(Failpoints::parse(&format!(
                    "io.w7.after_ack={}",
                    String::from_utf8(KEY.to_vec()).unwrap()
                )));
                let mut b = bench(&ack, &held, None, &rt);
                b.failpoints = Arc::clone(&fp);
                let mut s = Script::default();
                three_byte_put(&mut s);
                let c = serve_bench_on(&mut s, &sync, Some(b), &rt, RECORD_PATH, &store).unwrap();
                let answered = committed_put(&c).clone();
                // the failpoint held the publication: it never ran on either port
                let mut kept = fp.take_held();
                assert_eq!(kept.len(), 1, "the publication is held");
                let (slot, job) = kept.pop().unwrap();
                let original = (
                    job.audit_event_id,
                    job.ctx.request_id(),
                    job.commit_id,
                    job.put.generation,
                    job.etag.clone(),
                );
                let ctx = Arc::clone(&job.ctx);
                // E3b-2: the resolver's marker read names the job's context and request (read only)
                let (rctx, rput) = ((*job.ctx).clone(), job.put.clone());
                // E3b-2: the acked Completed carries the T1 carried ref of the held job's event and commit
                let acked_ref = c.audit.clone().expect("audit evidence").persisted;
                let (ref_partition, ref_event, ref_commit) = carried_parts(&acked_ref);
                assert_eq!(ref_event, original.0.as_bytes().to_vec(), "the job's event");
                assert_eq!(ref_commit, original.2, "the job's commit");
                assert_eq!(ref_partition, key_partition());
                // the crash: the process state is gone; its thread ends with nothing published
                drop((slot, job, fp, ack));
                assert!(held.seen().is_empty() && held.events.lock().unwrap().is_empty());
                assert_eq!(sync.count(), 0);
                assert_eq!(
                    original.2.as_bytes().as_slice(),
                    answered.commit_id.as_slice()
                );
                assert_eq!(
                    original.3.as_bytes().as_slice(),
                    answered.internal_generation.as_slice()
                );
                assert_eq!(original.4, answered.etag);
                assert_eq!(original.1, request_id());

                // what survived: the carrier record's OBJECT_META and its receipt (the CP-014 scan's output)
                let metas: Vec<_> = store
                    .metas
                    .lock()
                    .unwrap()
                    .iter()
                    .zip(store.meta_receipts.lock().unwrap().iter())
                    .map(|((_, v), r)| (ObjectMetaV1::decode(v).unwrap(), r.clone()))
                    .collect();
                assert_eq!(metas.len(), 1);
                // the restarted node's live view (its own admission, the namespace and bucket as they are)
                let issuer = ServiceInstanceRef {
                    node: ctx.issuer().node,
                    role: ServiceRole::Storage,
                };
                let local = LocalService {
                    issuer,
                    admission: AdmissionRef {
                        service: issuer,
                        ..*ctx.admission()
                    },
                };
                let bucket = ctx.bucket().cloned().unwrap();
                let live = RecoveryLive {
                    local,
                    // the restarted node is admitted now (its decision verifies), given explicitly
                    admission: Some(local.admission),
                    scope: *ctx.scope(),
                    namespace: Some(LiveNamespace {
                        profile: *ctx.profile(),
                        policy_generation: ctx.policy_generation(),
                        storage_format: ctx.storage_format(),
                        namespace_epoch: ctx.fencing().namespace_epoch,
                    }),
                    buckets: std::collections::HashMap::from([(bucket.bucket, bucket)]),
                    versioned: Default::default(),
                };
                drop(ctx);
                let md = Outbox::default();
                let replay = |md: &Outbox| {
                    let mut n = 0u8;
                    replay_namespace(
                        md,
                        &live,
                        metas.clone(),
                        &crate::exec::bench_replay::deadline,
                        &mut || {
                            // fresh IDs, as a start mints them: never the original
                            n += 1;
                            Ok((
                                AuditEventId::from_bytes([0xE0 + n; 16]).unwrap(),
                                nv_stx_types::id::OutboxEventId::from_bytes([0xF0 + n; 16])
                                    .unwrap(),
                                nv_stx_types::id::OutboxEventId::from_bytes([0xD0 + n; 16])
                                    .unwrap(),
                            ))
                        },
                        &mut |_| false,
                    )
                    .unwrap()
                };
                // E3b-2: before the replay the acked ref resolves to Pending (no marker: the carrier holds the event)
                assert_eq!(
                    resolve_carried(&md, rt.handle(), &rctx, &rput, &acked_ref),
                    Resolved::Pending,
                    "before the replay"
                );
                let first = replay(&md);
                assert_eq!((first.published, first.v1_audit_ids_reminted), (1, 0));
                assert_eq!(
                    md.counts(),
                    (1, 1, 1),
                    "after the first replay: one version, one marker, one E11 row"
                );
                // E3b-2: after it, to the same event exactly once, at the E11 row the replay wrote
                let e11 = md.e11_rows().pop().unwrap();
                let resolved_once = Resolved::Committed(vec![(ref_partition, e11.commit_order)]);
                assert_eq!(e11.partition, u32::from(ref_partition));
                assert_eq!(
                    resolve_carried(&md, rt.handle(), &rctx, &rput, &acked_ref),
                    resolved_once,
                    "after the replay"
                );

                // what the real publication committed, read back from the store
                let outcomes = md.outcomes.lock().unwrap().clone();
                assert_eq!(outcomes.len(), 1, "one committed publication");
                let published = outcomes[0];
                let version = md.mem.rows_of::<ObjectVersion>().pop().unwrap();
                let marker = md.mem.markers.lock().unwrap()[0].clone();
                let envelope = md.e11_rows().pop().unwrap();
                let decoded = nv_stx_telemetry::audit::decode(&envelope.data).unwrap();
                let event = decoded.event();
                let Some(AuditDetail::IoObjectPublished(details)) =
                    event.details.as_ref().and_then(|d| d.details.as_ref())
                else {
                    panic!("an io.object.published event");
                };

                // the ORIGINAL identities, from the held job (independent of the record's bytes)
                assert_eq!(published.commit_id, original.2, "the ORIGINAL CommitId");
                assert_eq!(published.generation, original.3, "the ORIGINAL generation");
                assert_eq!(marker.key().commit(), original.2, "the marker's commit");
                assert_eq!(version.commit_id, original.2.as_bytes().to_vec());
                assert_eq!(version.generation, original.3.as_bytes().to_vec());
                assert_eq!(version.etag, original.4, "the job's ETag published");
                assert_eq!(
                    event.kind_code,
                    nv_stx_telemetry::audit::kinds::IO_OBJECT_PUBLISHED
                );
                assert_eq!(
                    event.event_id,
                    original.0.as_bytes().to_vec(),
                    "the ORIGINAL event ID"
                );
                assert_eq!(
                    event.request_id,
                    original.1.as_bytes().to_vec(),
                    "the ORIGINAL request ID"
                );
                // SEAM-18 INV-TEL-45: the root trace is the request ID, in the event and its outbox envelope
                assert_eq!(event.trace_id, event.request_id, "trace_id == request_id");
                assert_eq!(envelope.trace_id, event.request_id);
                assert_eq!(
                    envelope.r#type,
                    nv_stx_metadata::records::outbox::event_type(
                        nv_stx_metadata::outbox::EventClass::AuditRequired
                    )
                );
                assert_eq!(envelope.commit_id, original.2.as_bytes().to_vec());
                assert_eq!(details.commit_id, original.2.as_bytes().to_vec());
                assert_eq!(details.internal_generation, original.3.as_bytes().to_vec());
                assert_eq!(details.version_seq, published.version_seq);
                assert_eq!(version.version_seq, published.version_seq);

                // the client's ack EQUALS what the publication produced (never a literal)
                assert_eq!(answered.etag, version.etag, "acked ETag = published");
                assert_eq!(
                    answered.internal_generation, version.generation,
                    "acked generation = published"
                );
                assert_eq!(
                    answered.commit_id, version.commit_id,
                    "acked CommitId = published"
                );
                // the warp-mixed fix (b): a one-sync ack is of a never-versioned bucket (a versioned one is two-sync),
                // so it names no version, as AWS answers; the event and the version row still record the null version
                assert!(
                    answered.public_version_id.is_empty(),
                    "a never-versioned bucket's ack names no version"
                );
                assert_eq!(
                    details.public_version_id, "null",
                    "the published event's version is the null version"
                );
                assert_eq!(
                    version.public_version,
                    nv_stx_metadata::records::publication::PublicVersionKind::Null as i32,
                    "the version row is the unversioned (null) version"
                );

                // a second replay: the version is current, nothing is added
                let second = replay(&md);
                assert_eq!((second.published, second.current), (0, 1));
                assert_eq!(
                    md.counts(),
                    (1, 1, 1),
                    "after the second replay: still one version, one marker, one E11 row"
                );
                // a third: the head gone, the marker Committed (as after io.w6.after_commit_before_reply)
                assert_eq!(
                    md.mem.remove_all::<ObjectHead>(),
                    1,
                    "harness: the head removed"
                );
                let third = replay(&md);
                assert_eq!((third.published, third.settled), (0, 1));
                assert_eq!(
                    md.counts(),
                    (1, 1, 1),
                    "after the third replay: still one version, one marker, one E11 row"
                );
                assert_eq!(
                    md.outcomes.lock().unwrap().len(),
                    1,
                    "no second publication"
                );
                // E3b-2: replays two and three add no second event with the ref's ID
                assert_eq!(
                    resolve_carried(&md, rt.handle(), &rctx, &rput, &acked_ref),
                    resolved_once,
                    "after the third replay"
                );
            }

            /// E3a: `tags` as the Dispatch's `PutTarget` 7 carries them.
            fn px_tags(tags: &[(Vec<u8>, Vec<u8>)]) -> Vec<px::Tag> {
                tags.iter()
                    .map(|(k, v)| px::Tag {
                        key: k.clone(),
                        value: v.clone(),
                    })
                    .collect()
            }

            /// E3a: what a tagged one-sync PUT leaves after a crash right after its answer (`io.w7.after_ack` held its
            /// publication; the bench state and failpoints are gone): the client's ack, the held job (the live
            /// publication the crash lost, kept as the test's oracle of "before the kill"), the store's durable carrier
            /// and the restarted node's live view.
            #[cfg(feature = "dev-failpoints")]
            struct TaggedCrash {
                answered: px::CommittedOutcome,
                job: Box<crate::exec::bench_ack::Job>,
                store: MemStore,
                live: crate::exec::bench_replay::RecoveryLive,
            }

            /// E3a: one 3-byte PUT of `KEY` with tag set `tags` (S3's rule: ascending, unique keys), answered one-sync
            /// and then crashed as the E3 DENY crashes it: nothing published on either port.
            #[cfg(feature = "dev-failpoints")]
            fn tagged_crash(tags: &[(Vec<u8>, Vec<u8>)]) -> TaggedCrash {
                use nv_stx_kernel::authority::{LiveNamespace, LocalService};
                use nv_stx_types::context::AdmissionRef;
                use nv_stx_types::topology::{ServiceInstanceRef, ServiceRole};

                use crate::exec::failpoint::Failpoints;

                let rt = runtime();
                let held = Arc::new(Held::default());
                held.release();
                let ack = crate::exec::bench_ack::object_meta_gate(None, true).unwrap();
                let sync = Pub::new(Then::Commit);
                let store = MemStore::default();
                let fp = Arc::new(Failpoints::parse(&format!(
                    "io.w7.after_ack={}",
                    String::from_utf8(KEY.to_vec()).unwrap()
                )));
                let mut b = bench(&ack, &held, None, &rt);
                b.failpoints = Arc::clone(&fp);
                let mut s = Script::default();
                three_byte_put(&mut s);
                let sent = px_tags(tags);
                let c = serve_bench_target(
                    &mut s,
                    &sync,
                    Some(b),
                    &rt,
                    RECORD_PATH,
                    &store,
                    move |p| p.tags = sent,
                )
                .unwrap();
                let answered = committed_put(&c).clone();
                let mut kept = fp.take_held();
                assert_eq!(
                    kept.len(),
                    1,
                    "harness: the publication is held (the PUT took the one-sync path)"
                );
                let (slot, job) = kept.pop().unwrap();
                // the crash: the process state is gone; its thread ends with nothing published
                drop((slot, fp, ack));
                assert!(held.seen().is_empty() && held.events.lock().unwrap().is_empty());
                assert_eq!(sync.count(), 0);
                let ctx = &job.ctx;
                let issuer = ServiceInstanceRef {
                    node: ctx.issuer().node,
                    role: ServiceRole::Storage,
                };
                let bucket = ctx.bucket().cloned().unwrap();
                let local = LocalService {
                    issuer,
                    admission: AdmissionRef {
                        service: issuer,
                        ..*ctx.admission()
                    },
                };
                let live = crate::exec::bench_replay::RecoveryLive {
                    local,
                    // the restarted node is admitted now (its decision verifies), given explicitly
                    admission: Some(local.admission),
                    scope: *ctx.scope(),
                    namespace: Some(LiveNamespace {
                        profile: *ctx.profile(),
                        policy_generation: ctx.policy_generation(),
                        storage_format: ctx.storage_format(),
                        namespace_epoch: ctx.fencing().namespace_epoch,
                    }),
                    buckets: std::collections::HashMap::from([(bucket.bucket, bucket)]),
                    versioned: Default::default(),
                };
                TaggedCrash {
                    answered,
                    job,
                    store,
                    live,
                }
            }

            /// E3a: the carriers `store` holds, decoded, with their receipts (what the CP-014 scan lists).
            fn carriers_of(
                store: &MemStore,
            ) -> Vec<(nv_stx_format::object_meta::ObjectMetaV1, DurabilityReceipt)> {
                store
                    .metas
                    .lock()
                    .unwrap()
                    .iter()
                    .zip(store.meta_receipts.lock().unwrap().iter())
                    .map(|((_, v), r)| {
                        (
                            nv_stx_format::object_meta::ObjectMetaV1::decode(v).unwrap(),
                            r.clone(),
                        )
                    })
                    .collect()
            }

            /// E3a: the start's replay of `metas` into `md` (fresh IDs per run, as a start mints them).
            fn replay_into(
                md: &Outbox,
                live: &crate::exec::bench_replay::RecoveryLive,
                metas: Vec<(nv_stx_format::object_meta::ObjectMetaV1, DurabilityReceipt)>,
            ) -> Result<crate::exec::bench_replay::Replayed, NvStxError> {
                let mut n = 0u8;
                crate::exec::bench_replay::replay_namespace(
                    md,
                    live,
                    metas,
                    &crate::exec::bench_replay::deadline,
                    &mut || {
                        n = n.wrapping_add(1);
                        Ok((
                            AuditEventId::from_bytes([0xE0 | (n & 0x0F); 16]).unwrap(),
                            nv_stx_types::id::OutboxEventId::from_bytes([0xB0 | (n & 0x0F); 16])
                                .unwrap(),
                            nv_stx_types::id::OutboxEventId::from_bytes([0xC0 | (n & 0x0F); 16])
                                .unwrap(),
                        ))
                    },
                    &mut |_| false,
                )
            }

            /// E3a: the tag set GetObjectTagging answers for (`bucket`, `key`) from `md`, read the way the read plan
            /// reads it (`pipeline::get`): the head's current generation, then that version's ObjectTags `0x15` row
            /// under (bucket, key, generation). `None`: no head, or no tag row (no tags).
            #[cfg(feature = "dev-failpoints")]
            fn stored_tags(
                md: &Outbox,
                ctx: &RequestContext,
                bucket: BucketId,
                key: &nv_stx_types::name::ObjectKey,
            ) -> Option<Vec<(Vec<u8>, Vec<u8>)>> {
                use nv_stx_metadata::authority::{
                    MetadataScope, ObjectHeadKey, ObjectTagsKey, ScopePurpose,
                };
                use nv_stx_metadata::records::object_tags::ObjectTags;
                use nv_stx_metadata::records::publication::ObjectHead;
                let scope = MetadataScope::from_verified(ctx, ScopePurpose::ObjectIo).unwrap();
                let head = md.mem.get::<ObjectHead>(
                    &scope,
                    &ObjectHeadKey {
                        bucket,
                        key: key.clone(),
                    },
                )?;
                let generation = InternalGenerationId::from_bytes(
                    <[u8; 16]>::try_from(head.current.as_slice()).unwrap(),
                )
                .unwrap();
                let row = md.mem.get::<ObjectTags>(
                    &scope,
                    &ObjectTagsKey {
                        bucket,
                        key: key.clone(),
                        generation,
                    },
                )?;
                Some(row.tags.into_iter().map(|t| (t.key, t.value)).collect())
            }

            /// E3a, TEST-ONLY: a tag-conditioned decision, allow iff the object's tag set holds `key` with exactly
            /// `value` (the shape of an `s3:ExistingObjectTag/<key>` StringEquals condition). No product evaluator reads
            /// object tags yet (nv-stx-auth names only the tagging actions; cp-018 none), so the test asserts the input
            /// such a decision would consume and decides it with this predicate.
            #[cfg(feature = "dev-failpoints")]
            fn tag_condition(tags: &[(Vec<u8>, Vec<u8>)], key: &[u8], value: &[u8]) -> bool {
                tags.iter().any(|(k, v)| k == key && v == value)
            }

            /// E3a, DENY (S4.6 under the XO's fail-closed rule: object tags can feed authorization): a tagged one-sync
            /// PUT is answered and then lost with the process right after the 200 (the E3 DENY's crash). Its replay
            /// from the carrier alone publishes the ORIGINAL commit and generation with the IDENTICAL tag set (same
            /// pairs, same order, same bytes), read as GetObjectTagging reads it, and against two oracles: the literal
            /// set the client sent, and the row the lost live publication commits (the held job published by
            /// `publish_settled` into a store of its own: "before the kill"). A tag-conditioned allow/deny gives the
            /// same verdict before and after; a changed value denies on both. Exactly one version, marker, E11 row and
            /// tag row after each replay (a second adds none).
            #[cfg(feature = "dev-failpoints")]
            #[test]
            fn e3a_a_tagged_crash_after_the_ack_replays_the_acked_tag_set_with_authz_parity() {
                use nv_stx_metadata::records::object_tags::ObjectTags;
                use nv_stx_metadata::records::publication::ObjectVersion;

                let tags = vec![
                    (b"dept".to_vec(), b"eng".to_vec()),
                    (b"env".to_vec(), b"prod".to_vec()),
                    (b"team".to_vec(), Vec::new()),
                ];
                let crash = tagged_crash(&tags);
                let reader = Arc::clone(&crash.job.ctx);
                let bucket = reader.bucket().unwrap().bucket;
                let key = crash.job.put.key.clone();
                assert_eq!(
                    crash.job.put.metadata.tags, tags,
                    "the lost job carries the set"
                );
                let original = (crash.job.commit_id, crash.job.put.generation);

                // BEFORE the kill: the row the live one-sync publication commits for this very job
                let before = Outbox::default();
                <Outbox as crate::exec::bench_replay::ReplayPort>::publish(&before, &crash.job)
                    .unwrap();
                assert_eq!(
                    before.counts(),
                    (1, 1, 1),
                    "harness: the live publication ran"
                );
                let before_tags = stored_tags(&before, &reader, bucket, &key)
                    .expect("the live publication writes the tag row");
                drop(crash.job);

                // what survived: the carrier record's OBJECT_META v2, with the set
                let metas = carriers_of(&crash.store);
                assert_eq!(metas.len(), 1);
                assert!(metas[0].0.audit.is_some(), "a v2 value");
                assert_eq!(metas[0].0.tags, tags, "the carrier names the acked set");

                let md = Outbox::default();
                let first = replay_into(&md, &crash.live, metas.clone()).unwrap();
                assert_eq!(first.published, 1);
                assert_eq!(
                    md.counts(),
                    (1, 1, 1),
                    "one version, one marker, one E11 row"
                );
                assert_eq!(md.mem.rows_of::<ObjectTags>().len(), 1, "one tag row");
                let version = md.mem.rows_of::<ObjectVersion>().pop().unwrap();
                assert_eq!(version.commit_id, original.0.as_bytes().to_vec());
                assert_eq!(version.generation, original.1.as_bytes().to_vec());
                assert_eq!(crash.answered.internal_generation, version.generation);
                let after_tags =
                    stored_tags(&md, &reader, bucket, &key).expect("the replay writes the tag row");
                // identical: the client's literal set, and the live publication's row
                assert_eq!(after_tags, tags, "replayed = sent (pairs, order, bytes)");
                assert_eq!(
                    after_tags, before_tags,
                    "replayed = the live publication's row"
                );

                // authz parity: one matching tag allows, a changed value denies, before and after alike
                for (k, v, want) in [
                    ("env", "prod", true),
                    ("env", "dev", false),
                    ("team", "", true),
                    ("team", "x", false),
                    ("owner", "", false),
                ] {
                    let pre = tag_condition(&before_tags, k.as_bytes(), v.as_bytes());
                    let post = tag_condition(&after_tags, k.as_bytes(), v.as_bytes());
                    assert_eq!(pre, want, "before the kill: {k:?}={v:?}");
                    assert_eq!(post, pre, "after the replay = before the kill: {k:?}={v:?}");
                }

                // a second replay: the version is current; nothing added, the set unchanged
                let second = replay_into(&md, &crash.live, metas).unwrap();
                assert_eq!((second.published, second.current), (0, 1));
                assert_eq!(md.counts(), (1, 1, 1));
                assert_eq!(md.mem.rows_of::<ObjectTags>().len(), 1);
                assert_eq!(stored_tags(&md, &reader, bucket, &key), Some(tags));
            }

            /// E3a, PRESERVE (the tagged DENY's pair): an untagged one-sync PUT crashed the same way still carries a v2
            /// value whose tag count is 0 and nothing after the metadata (the only byte change E3a makes to it), and
            /// its replay publishes one version with no tag row: a tag-conditioned allow is denied, as it was before.
            #[cfg(feature = "dev-failpoints")]
            #[test]
            fn e3a_an_untagged_crash_replays_with_no_tag_row() {
                use nv_stx_format::object_meta::FIXED;
                use nv_stx_metadata::records::object_tags::ObjectTags;

                let crash = tagged_crash(&[]);
                let reader = Arc::clone(&crash.job.ctx);
                let bucket = reader.bucket().unwrap().bucket;
                let key = crash.job.put.key.clone();
                drop(crash.job);
                let raw = crash.store.metas.lock().unwrap()[0].1.clone();
                assert_eq!(
                    raw.get(FIXED - 2..FIXED),
                    Some(&[0u8, 0][..]),
                    "tag_count 0"
                );
                let metas = carriers_of(&crash.store);
                assert!(metas[0].0.tags.is_empty());
                let md = Outbox::default();
                assert_eq!(replay_into(&md, &crash.live, metas).unwrap().published, 1);
                assert_eq!(md.counts(), (1, 1, 1));
                assert!(md.mem.rows_of::<ObjectTags>().is_empty(), "no tag row");
                assert_eq!(stored_tags(&md, &reader, bucket, &key), None);
                assert!(!tag_condition(&[], b"env", b"prod"));
            }

            /// E3a: a fresh pool root for one real CP-014 store; removed on drop.
            #[cfg(feature = "dev-failpoints")]
            struct RealPool(std::path::PathBuf);

            #[cfg(feature = "dev-failpoints")]
            impl Drop for RealPool {
                fn drop(&mut self) {
                    let _ = std::fs::remove_dir_all(&self.0);
                }
            }

            /// E3a: segment IDs for the real store (distinct, non-zero; test-only, never a CSPRNG stand-in claim).
            #[cfg(feature = "dev-failpoints")]
            struct SegIds(std::sync::atomic::AtomicU64);

            #[cfg(feature = "dev-failpoints")]
            impl nv_stx_cp_014_xfs_store::store::SegmentIdSource for SegIds {
                fn segment_id(&self) -> Result<[u8; 16], NvStxError> {
                    let n = self.0.fetch_add(1, AtomicOrdering::Relaxed) + 1;
                    let mut id = [0x5E; 16];
                    id[8..].copy_from_slice(&n.to_le_bytes());
                    Ok(id)
                }
            }

            /// E3a: the product's carrier rewritten into a fresh REAL CP-014 store (`XfsStore` over a temporary root,
            /// with the product's raw registry `BaselineRepr`): the same record ID, payload, staging lease, security
            /// domain, representation and TLVs the one-sync PUT wrote (its PROFILE_CONTEXT included), once per entry of
            /// `carriers`, in order, each with its own record ID and its value as the OBJECT_META. The store frames and
            /// checksums each, so every record is CRC-valid whatever its value holds. Returns the pool, the store, its
            /// READ scope and each carrier's (segment, offset), the record name a replay refusal and a quarantine carry.
            #[cfg(feature = "dev-failpoints")]
            fn real_carriers(
                product: &MemStore,
                carriers: &[(RecordId, &[u8])],
                tag: &str,
            ) -> (
                RealPool,
                nv_stx_cp_014_xfs_store::store::XfsStore,
                StoreScope,
                Vec<crate::exec::bench_replay::RecordAt>,
            ) {
                real_carriers_on(product, carriers, tag, 1)
            }

            /// [`real_carriers`] on a store with `lanes` small-record lanes per key (CP-014 lane fan-out).
            #[cfg(feature = "dev-failpoints")]
            fn real_carriers_on(
                product: &MemStore,
                carriers: &[(RecordId, &[u8])],
                tag: &str,
                lanes: u8,
            ) -> (
                RealPool,
                nv_stx_cp_014_xfs_store::store::XfsStore,
                StoreScope,
                Vec<crate::exec::bench_replay::RecordAt>,
            ) {
                use nv_stx_cp_014_xfs_store::lane::allocation_dir;
                use nv_stx_cp_014_xfs_store::store::{BaselineRepr, XfsStore, XfsStoreConfig};
                use nv_stx_encoded_store::store::RecordWrite;
                use nv_stx_format::desc::{
                    AllocationDescriptorV1, AllocationState, MediaClass,
                    encode_allocation_descriptor,
                };
                use nv_stx_format::record::{RecordKind, Tlv};
                use nv_stx_format::segment::LaneClass;

                let r = product.meta_receipts.lock().unwrap()[0].clone();
                let product_tlvs = product.meta_tlvs.lock().unwrap()[0].clone();
                let tlvs_with = |meta: &[u8]| -> Vec<Tlv> {
                    product_tlvs
                        .iter()
                        .map(|t| {
                            if t.typ == nv_stx_format::object_meta::TLV_OBJECT_META {
                                Tlv {
                                    value: meta.to_vec(),
                                    ..t.clone()
                                }
                            } else {
                                t.clone()
                            }
                        })
                        .collect()
                };
                let payload = product
                    .written
                    .lock()
                    .unwrap()
                    .iter()
                    .find(|(id, _, _)| *id == r.record_id)
                    .map(|(_, p, _)| p.clone())
                    .unwrap();
                let path =
                    std::env::temp_dir().join(format!("nvstx-e3a-{tag}-{}", std::process::id()));
                let _ = std::fs::remove_dir_all(&path);
                let pool = RealPool(path.clone());
                let alloc = r.locator.allocation_id;
                std::fs::create_dir_all(path.join(allocation_dir(&alloc)))
                    .unwrap_or_else(|e| panic!("harness: cannot create {}: {e}", path.display()));
                let image = encode_allocation_descriptor(&AllocationDescriptorV1 {
                    optional_features: 0,
                    xfs_project_id: 0,
                    allocation_id: alloc,
                    pool_id: r.locator.pool_id,
                    tenant_id: *r.tenant.as_bytes(),
                    namespace_id: *r.namespace.as_bytes(),
                    allocation_generation: r.allocation_generation,
                    segment_generation_reserved_to: 1024,
                    state: AllocationState::Active,
                    granted_by_capability: *r.scope_capability.as_bytes(),
                    descriptor_seq: 1,
                    tlvs: Vec::new(),
                })
                .unwrap();
                std::fs::write(
                    path.join(format!("{}/ALLOC.desc", allocation_dir(&alloc))),
                    image,
                )
                .unwrap();
                std::fs::create_dir(path.join("t")).unwrap();
                let root = std::os::fd::OwnedFd::from(std::fs::File::open(&path).unwrap());
                let st = XfsStore::new(
                    root,
                    XfsStoreConfig {
                        node: r.node,
                        pool_id: r.locator.pool_id,
                        flush_profile: r.flush_profile,
                        qualification: r.qualification,
                        provider_digest: r.provider_digest,
                        record_alignment: 4096,
                        check_block_size: 4096,
                        target_size_bytes: 1 << 20,
                        first_segment_generation: 1,
                    },
                    Arc::new(SegIds(std::sync::atomic::AtomicU64::new(0))),
                    Arc::new(BaselineRepr),
                )
                .with_small_record_lanes(lanes);
                let write = StoreScope {
                    capability: r.scope_capability,
                    tenant: r.tenant,
                    namespace: r.namespace,
                    allocation: AllocationId::from_bytes(alloc).unwrap(),
                    allocation_generation: r.allocation_generation,
                    ops: StoreOps::WRITE.union(StoreOps::READ),
                    writer_epoch: Some(r.writer_epoch),
                };
                let mut offsets = Vec::new();
                for (record_id, meta) in carriers {
                    let tlvs = tlvs_with(meta);
                    let rec = [RecordWrite {
                        record_id: *record_id,
                        kind: RecordKind::DataChunk,
                        security_domain: r.security_domain,
                        representation: r.representation,
                        logical_length: r.logical_length,
                        payload: &payload,
                        tlvs: &tlvs,
                        staging_lease: r.staging_lease_id,
                    }];
                    let written = block_on(st.write_records(
                        &write,
                        WriteBatch {
                            lane: LaneClass::SmallActiveIngest,
                            media: MediaClass::Nvme,
                            records: &rec,
                            stream: None,
                            io: nv_stx_encoded_store::store::WriteIo::Pool,
                        },
                    ))
                    .unwrap();
                    offsets.push((written[0].locator.segment_id, written[0].locator.offset));
                }
                let read = StoreScope {
                    ops: StoreOps::READ,
                    writer_epoch: None,
                    ..write
                };
                (pool, st, read, offsets)
            }

            /// C0b, end to end (XO ruling, 13 November 2026: tested through the real consumer, both ways). A start whose
            /// scan meets a carrier with an OBJECT_META version this build cannot read (the product's own value with
            /// its version field set to 5, as a newer build's v5 after a rollback) refuses it `PF_FORMAT_UNSUPPORTED`
            /// and quarantines it after `POISON_ATTEMPTS`, as the product start runs (`scan_replay` under
            /// `replay_until_done`). The product's `hold_scan_regions` then keeps the namespace's row-less records: the
            /// product reclaimer at a zero delay unlinks none of the records on the namespace's OTHER segments (three
            /// records of other keys stand in for the carrier's earlier records; the reclaimer's metadata has no row
            /// for any of them). ALLOW: the same start with the carrier unforged quarantines nothing, and the same
            /// reclaimer reclaims those records.
            #[cfg(feature = "dev-failpoints")]
            #[test]
            fn c0b_a_start_that_quarantines_a_v5_carrier_keeps_the_namespaces_row_less_records() {
                use crate::exec::bench_ack::{POISON_ATTEMPTS, replay_until_done};
                use crate::exec::reclaim::Reclaimer;
                use nv_stx_format::object_meta::ObjectMetaV1;
                let crash = tagged_crash(&[]);
                let ctx = Arc::clone(&crash.job.ctx);
                let v = crash.store.metas.lock().unwrap()[0].1.clone();
                let m = ObjectMetaV1::decode(&v).unwrap();
                let main_id = crash.store.meta_receipts.lock().unwrap()[0].record_id;
                // three stand-ins of other keys, each its own record (row-less: the reclaimer's metadata names none)
                let stand_ins: Vec<(RecordId, Vec<u8>)> = (1..=3u8)
                    .map(|k| {
                        let mut n = m.clone();
                        n.key = vec![b'e', b'0' + k];
                        n.generation[15] ^= k;
                        n.commit_id[15] ^= k;
                        let mut id = *main_id.as_bytes();
                        id[14] ^= k;
                        (RecordId::from_bytes(id).unwrap(), n.encode().unwrap())
                    })
                    .collect();
                let mut v5 = v.clone();
                v5[8..10].copy_from_slice(&5u16.to_le_bytes());
                assert!(
                    ObjectMetaV1::decode(&v5).is_err(),
                    "harness: this build cannot read it"
                );
                for forged in [true, false] {
                    let carrier: &[u8] = if forged { &v5 } else { &v };
                    let mut records: Vec<(RecordId, &[u8])> =
                        stand_ins.iter().map(|(id, b)| (*id, &b[..])).collect();
                    records.push((main_id, carrier));
                    let tag = if forged { "c0b-v5" } else { "c0b-ok" };
                    let (_pool, st, read, at) = real_carriers_on(&crash.store, &records, tag, 4);
                    let carrier_segment = at[3].0;
                    let elsewhere: Vec<RecordId> = stand_ins
                        .iter()
                        .zip(&at)
                        .filter(|(_, a)| a.0 != carrier_segment)
                        .map(|((id, _), _)| *id)
                        .collect();
                    assert!(
                        !elsewhere.is_empty(),
                        "harness: {tag}: a stand-in sits on another segment than the carrier"
                    );
                    let mut attempts = 0u32;
                    let scan = replay_until_done(
                        |q| {
                            attempts += 1;
                            crate::exec::serve::scan_replay(&st, &read, &crash.live.scope, q)
                        },
                        |_| std::time::Duration::from_micros(50),
                    );
                    let reclaim = Reclaimer::new(Duration::ZERO, crate::stamp::tests::ANY);
                    crate::exec::serve::hold_scan_regions(&reclaim, &crash.live.scope, &scan);
                    if forged {
                        assert_eq!(
                            attempts,
                            POISON_ATTEMPTS + 1,
                            "{tag}: quarantined after the refusals"
                        );
                        assert_eq!(
                            scan.quarantined.len(),
                            1,
                            "{tag}: the v5 carrier is quarantined"
                        );
                    } else {
                        assert_eq!((attempts, scan.quarantined.len()), (1, 0), "{tag}");
                    }
                    reclaim.note(&ctx, *read.capability.as_bytes());
                    let md = crate::exec::audit_sealer::run_tests::Mem::default();
                    let sweep = StoreScope {
                        ops: StoreOps::RECLAIM,
                        ..read.clone()
                    };
                    let mut unlinked = 0;
                    for _ in 0..4 {
                        unlinked += block_on(
                            reclaim.run_once(&md, &st, |_, _| vec![(read.clone(), sweep.clone())]),
                        )
                        .unlinked_segments;
                    }
                    let on: Vec<RecordId> = block_on(st.scan_segments(&read))
                        .unwrap()
                        .iter()
                        .flat_map(|g| g.records.iter().map(|r| r.record_id))
                        .collect();
                    if forged {
                        assert_eq!(unlinked, 0, "{tag}: nothing unlinked");
                        assert!(
                            elsewhere.iter().all(|id| on.contains(id)),
                            "{tag}: every row-less record on another segment survives the delay"
                        );
                    } else {
                        assert!(unlinked > 0, "{tag}: the sweep runs");
                        assert!(
                            elsewhere.iter().all(|id| !on.contains(id)),
                            "{tag}: with no quarantine those records are reclaimed"
                        );
                    }
                }
            }

            /// q79 C6 (XO condition on C5 review M1: merges before C10 turns chained answers on). A start that leaves an
            /// OBJECT_META v6 carrier unpublished (refused or quarantined) keeps its whole chain from the sweep: the
            /// carrier's v6 names only its final chunk and its last link record, so the rest of the chain's records,
            /// row-less on other segments, are held by the namespace's orphan hold that the start's
            /// [`crate::exec::serve::Unpublished`] takes. DENY: with the v6 carrier unpublished, the product reclaimer at a
            /// zero delay unlinks none of the row-less records on segments the v6 does not name, over four passes.
            /// ALLOW: the same start with the same carrier unchained (a v1 meta) holds only the segments it names, and
            /// the same reclaimer reclaims those records.
            #[cfg(feature = "dev-failpoints")]
            #[test]
            fn q79_c6_an_unpublished_v6_carriers_chain_survives_the_sweep() {
                use crate::exec::reclaim::Reclaimer;
                use nv_stx_format::object_meta::{MetaChain, MetaEarlierRecord, ObjectMetaV1};
                let crash = tagged_crash(&[]);
                let ctx = Arc::clone(&crash.job.ctx);
                let v = crash.store.metas.lock().unwrap()[0].1.clone();
                let m = ObjectMetaV1::decode(&v).unwrap();
                let main_id = crash.store.meta_receipts.lock().unwrap()[0].record_id;
                // three stand-ins for the chain's records before its final chunk, each its own record (row-less: the
                // reclaimer's metadata names none)
                let stand_ins: Vec<(RecordId, Vec<u8>)> = (1..=3u8)
                    .map(|k| {
                        let mut n = m.clone();
                        n.key = vec![b'l', b'0' + k];
                        n.generation[15] ^= k;
                        n.commit_id[15] ^= k;
                        let mut id = *main_id.as_bytes();
                        id[14] ^= k;
                        (RecordId::from_bytes(id).unwrap(), n.encode().unwrap())
                    })
                    .collect();
                for chained in [true, false] {
                    let tag = if chained { "c6-v6" } else { "c6-v1" };
                    let mut records: Vec<(RecordId, &[u8])> =
                        stand_ins.iter().map(|(id, b)| (*id, &b[..])).collect();
                    records.push((main_id, &v[..]));
                    let (_pool, st, read, at) = real_carriers_on(&crash.store, &records, tag, 4);
                    // the carrier as the start's scan lists it: its receipt at its own place
                    let mut r = crash.store.meta_receipts.lock().unwrap()[0].clone();
                    r.locator.segment_id = at[3].0;
                    r.locator.offset = at[3].1;
                    let mut carrier = m.clone();
                    if chained {
                        // the v6 names stand-in 0 as its last link record; the other two only the chain reaches
                        let mut prev = r.locator;
                        prev.segment_id = at[0].0;
                        prev.offset = at[0].1;
                        carrier.carrier_is_object = false;
                        carrier.chain = Some(MetaChain {
                            chunks: 2,
                            final_commit_id: [0xD1; 16],
                            final_manifest_id: [0xE1; 16],
                            prev: MetaEarlierRecord {
                                record_id: *stand_ins[0].0.as_bytes(),
                                locator: prev,
                                check: nv_stx_format::object_meta::EntryCheck::Crc {
                                    logical_length: 1,
                                    payload_crc32c: 1,
                                },
                            },
                        });
                    }
                    let named = [at[3].0, at[0].0];
                    let elsewhere: Vec<RecordId> = stand_ins
                        .iter()
                        .zip(&at)
                        .filter(|(_, a)| !named.contains(&a.0))
                        .map(|((id, _), _)| *id)
                        .collect();
                    assert!(
                        !elsewhere.is_empty(),
                        "harness: {tag}: a stand-in sits on a segment the carrier does not name"
                    );
                    let reclaim = Reclaimer::new(Duration::ZERO, crate::stamp::tests::ANY);
                    crate::exec::serve::Unpublished::of(&[(carrier, r)])
                        .hold(&reclaim, &crash.live.scope);
                    reclaim.note(&ctx, *read.capability.as_bytes());
                    let md = crate::exec::audit_sealer::run_tests::Mem::default();
                    let sweep = StoreScope {
                        ops: StoreOps::RECLAIM,
                        ..read.clone()
                    };
                    let mut unlinked = 0;
                    for _ in 0..4 {
                        unlinked += block_on(
                            reclaim.run_once(&md, &st, |_, _| vec![(read.clone(), sweep.clone())]),
                        )
                        .unlinked_segments;
                    }
                    let on: Vec<RecordId> = block_on(st.scan_segments(&read))
                        .unwrap()
                        .iter()
                        .flat_map(|g| g.records.iter().map(|r| r.record_id))
                        .collect();
                    if chained {
                        assert_eq!(unlinked, 0, "{tag}: nothing unlinked");
                        assert!(
                            elsewhere.iter().all(|id| on.contains(id)),
                            "{tag}: every row-less chain record survives the delay"
                        );
                    } else {
                        assert!(unlinked > 0, "{tag}: the sweep runs");
                        assert!(
                            elsewhere.iter().all(|id| !on.contains(id)),
                            "{tag}: unchained, those records are reclaimed"
                        );
                    }
                }
            }

            /// One start attempt's result: the replay's counts, and from the scan the quarantined regions, the carriers
            /// it listed (by segment and offset) and the segments it would settle on the replay floor.
            #[cfg(feature = "dev-failpoints")]
            struct StartAttempt {
                replayed: crate::exec::bench_replay::Replayed,
                quarantined: Vec<nv_stx_cp_014_xfs_store::store::ScanRegion>,
                listed: Vec<crate::exec::bench_replay::RecordAt>,
                scanned: Vec<[u8; 16]>,
            }

            /// E3a: one attempt of the start's replay of one allocation, the two steps `ExecHost::bench_replay` runs,
            /// in its order, with the records quarantined so far: `serve::scan_replay` (the CP-014 bounded quarantining
            /// scan, its report on the log), then `replay_namespace_quarantining` over what it listed (fresh IDs per
            /// attempt, as a start mints them). The start runs it under `bench_ack::replay_until_done`.
            #[cfg(feature = "dev-failpoints")]
            fn start_replay(
                st: &nv_stx_cp_014_xfs_store::store::XfsStore,
                read: &StoreScope,
                md: &Outbox,
                live: &crate::exec::bench_replay::RecoveryLive,
                quarantine: &crate::exec::bench_replay::Quarantine,
            ) -> Result<StartAttempt, crate::exec::bench_replay::ReplayFailure> {
                let scan = crate::exec::serve::scan_replay(st, read, &live.scope, quarantine)?;
                let listed = scan
                    .metas
                    .iter()
                    .map(|(_, r)| (r.locator.segment_id, r.locator.offset))
                    .collect();
                let mut n = 0u8;
                let replayed = crate::exec::bench_replay::replay_namespace_quarantining(
                    md,
                    live,
                    scan.metas,
                    &crate::exec::bench_replay::deadline,
                    &mut || {
                        n = n.wrapping_add(1);
                        Ok((
                            AuditEventId::from_bytes([0xE0 | (n & 0x0F); 16]).unwrap(),
                            nv_stx_types::id::OutboxEventId::from_bytes([0xB0 | (n & 0x0F); 16])
                                .unwrap(),
                            nv_stx_types::id::OutboxEventId::from_bytes([0xC0 | (n & 0x0F); 16])
                                .unwrap(),
                        ))
                    },
                    &mut |_| false,
                    quarantine,
                    &[],
                )?;
                Ok(StartAttempt {
                    replayed,
                    quarantined: scan.quarantined,
                    listed,
                    scanned: scan.scanned,
                })
            }

            /// Lane fan-out, spread replay (XO, 10 Nov 2026): four answered one-sync PUTs of ONE key, crashed before any
            /// publication, their carriers on a REAL CP-014 store with four lanes per key, so each sits on its own
            /// lane's segment, written in `committed_at_ns` order 2, 4, 1, 3. The start replay (`scan_replay` +
            /// `replay_namespace_quarantining`, as the product runs it) lists every lane's carrier and the newest
            /// `committed_at_ns` is the key's current version: lane order is never an ordering.
            #[cfg(feature = "dev-failpoints")]
            #[test]
            fn a_keys_answered_puts_spread_over_every_lane_replay_with_the_newest_current() {
                use crate::exec::bench_replay::ReplayPort as _;
                use nv_stx_format::object_meta::{MetaAudit, ObjectMetaV1};
                let crash = tagged_crash(&[]);
                let reader = Arc::clone(&crash.job.ctx);
                let bucket = reader.bucket().unwrap().bucket;
                let key = crash.job.put.key.clone();
                drop(crash.job);
                let v = crash.store.metas.lock().unwrap()[0].1.clone();
                let m = ObjectMetaV1::decode(&v).unwrap();
                let main_id = crash.store.meta_receipts.lock().unwrap()[0].record_id;
                let t = m.committed_at_ns;
                let ats = [t + 2, t + 4, t + 1, t + 3];
                // four versions of the key, each with its own generation, commit, manifest and T1 IDs and record
                let versions: Vec<(RecordId, Vec<u8>, [u8; 16])> = ats
                    .iter()
                    .zip([0x81u8, 0x82, 0x83, 0x84])
                    .map(|(at, x)| {
                        // byte 0 (the harness IDs are small integers, so a byte-15 flip could zero one)
                        let flip = |mut id: [u8; 16]| {
                            id[0] ^= x;
                            id
                        };
                        let mut n = m.clone();
                        n.generation = flip(n.generation);
                        n.commit_id = flip(n.commit_id);
                        n.manifest_id = flip(n.manifest_id);
                        n.audit = n.audit.map(|a| MetaAudit {
                            request_id: flip(a.request_id),
                            audit_event_id: flip(a.audit_event_id),
                        });
                        n.committed_at_ns = *at;
                        (
                            RecordId::from_bytes(flip(*main_id.as_bytes())).unwrap(),
                            n.encode().unwrap(),
                            n.generation,
                        )
                    })
                    .collect();
                let carriers: Vec<(RecordId, &[u8])> =
                    versions.iter().map(|(id, b, _)| (*id, &b[..])).collect();
                let (_pool, st, read, at) = real_carriers_on(&crash.store, &carriers, "spread", 4);
                let segs: std::collections::HashSet<_> = at.iter().map(|(s, _)| *s).collect();
                assert_eq!(
                    segs.len(),
                    4,
                    "harness: each carrier on its own lane's segment"
                );
                let md = Outbox::default();
                let out = start_replay(&st, &read, &md, &crash.live, &Default::default())
                    .map_err(|f| f.error)
                    .unwrap();
                assert!(out.quarantined.is_empty(), "nothing quarantined");
                assert_eq!(out.listed.len(), 4, "the scan lists every lane's carrier");
                let head = md
                    .head(&reader, bucket, &key)
                    .unwrap()
                    .expect("the key has a head");
                assert_eq!(
                    head.generation, versions[1].2,
                    "the newest committed_at_ns is current"
                );
                assert_eq!(head.committed_at_ns, Some(ats[1]));
            }

            /// `f`'s result and every line it logged at WARN or above, as plain text.
            #[cfg(feature = "dev-failpoints")]
            fn logged<T>(f: impl FnOnce() -> T) -> (T, String) {
                #[derive(Clone, Default)]
                struct Log(Arc<Mutex<Vec<u8>>>);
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
                    .with_max_level(tracing::Level::WARN)
                    .finish();
                let out = tracing::subscriber::with_default(sub, f);
                let text = String::from_utf8(log.0.lock().unwrap().clone()).unwrap();
                (out, text)
            }

            /// E3a, DENY (fail closed): a CRC-valid carrier on a REAL CP-014 store whose v2 tag section is out of its
            /// bounds (11 tags, key_len 0, key_len 129, value_len 257, a section cut short) never publishes the object,
            /// with or without its tags. Each forged value is the product's own value from a tagged one-sync PUT,
            /// patched at the field with every length kept consistent, so only the broken bound refuses it. A healthy
            /// carrier of another key sits before it in the same segment (XO addition). The start runs as the product
            /// runs it: attempts of `scan_replay` + `replay_namespace_quarantining` under
            /// `bench_ack::replay_until_done` (the poison-record quarantine, option (A)).
            /// - Attempts 1..`POISON_ATTEMPTS`: CP-014 refuses the OBJECT_META (`store.rs`, the decode's
            ///   `malformed()`) with `PF_FORMAT_UNSUPPORTED`, the failure names the record's (segment, offset), the
            ///   stop is logged with them, and nothing is published for either key (the scan fails the attempt before
            ///   any replay).
            /// - Then the record is quarantined (one ERROR naming its segment, offset and attempts): the next attempt's
            ///   scan reports it in `quarantined` (its own span and record ID: CP-014's undecodable-carrier branch),
            ///   never lists it, and keeps its segment off the replay floor. The damaged key has no head, version, marker, E11 row or tag row: never
            ///   published with its tags dropped.
            /// - The neighbour publishes with its tag set: one version, marker, E11 row and tag row.
            ///
            /// The base raises no audit event for a quarantine; the ERROR log lines name the record, never the key.
            /// PRESERVE: the neighbour next to the unpatched value, through the same harness: both publish, each with
            /// its tag set, nothing quarantined.
            #[cfg(feature = "dev-failpoints")]
            #[test]
            fn e3a_an_out_of_bounds_tag_section_is_quarantined_and_its_neighbour_publishes() {
                use crate::exec::bench_ack::{POISON_ATTEMPTS, replay_until_done};
                use nv_stx_format::object_meta::{FIXED, ObjectMetaV1};
                use nv_stx_metadata::records::object_tags::ObjectTags;

                let tags: Vec<(Vec<u8>, Vec<u8>)> = (0..10u8)
                    .map(|i| (vec![b't', b'0' + i], b"v".to_vec()))
                    .collect();
                let crash = tagged_crash(&tags);
                let reader = Arc::clone(&crash.job.ctx);
                let bucket = reader.bucket().unwrap().bucket;
                let key = crash.job.put.key.clone();
                drop(crash.job);
                let v = crash.store.metas.lock().unwrap()[0].1.clone();
                let m = ObjectMetaV1::decode(&v).unwrap();
                assert_eq!(m.tags, tags, "harness: the product wrote the set");
                // the tag section, by offset (the module table): after the metadata entries, ending the value;
                // the `+ 1` is v9's `sections` byte, always right after `tag_count`
                let at = FIXED
                    + 1
                    + m.etag.len()
                    + m.key.len()
                    + m.content_type.len()
                    + m.principal.len()
                    + m.user_metadata
                        .iter()
                        .map(|(n, val)| 4 + n.len() + val.len())
                        .sum::<usize>();
                assert_eq!(
                    v.len() - at,
                    10 * (4 + 2 + 1),
                    "harness: the section ends the value"
                );
                let count = |b: &mut Vec<u8>, n: u16| {
                    b[FIXED - 2..FIXED].copy_from_slice(&n.to_le_bytes());
                };
                let one_tag = |k: &[u8], val: &[u8]| {
                    let mut b = v[..at].to_vec();
                    b.extend_from_slice(&u16::try_from(k.len()).unwrap().to_le_bytes());
                    b.extend_from_slice(&u16::try_from(val.len()).unwrap().to_le_bytes());
                    b.extend_from_slice(k);
                    b.extend_from_slice(val);
                    b
                };
                let mut eleven = v.clone();
                eleven.extend_from_slice(&[1, 0, 1, 0, b'z', b'v']);
                count(&mut eleven, 11);
                let mut key0 = v.clone();
                key0[at..at + 4].copy_from_slice(&[0, 0, 3, 0]);
                let mut key129 = one_tag(&[b'k'; 129], b"v");
                count(&mut key129, 1);
                let mut value257 = one_tag(b"k", &[b'v'; 257]);
                count(&mut value257, 1);
                let truncated = v[..v.len() - 1].to_vec();

                // a healthy neighbour in the same namespace replay (XO addition): the product's own value re-encoded
                // for another key, with its own generation, commit, manifest and T1 IDs and its own record
                let flip = |mut id: [u8; 16]| {
                    id[15] ^= 0x5A;
                    id
                };
                let mut n = m.clone();
                n.key = b"n".to_vec();
                n.generation = flip(n.generation);
                n.commit_id = flip(n.commit_id);
                n.manifest_id = flip(n.manifest_id);
                n.audit = n.audit.map(|a| nv_stx_format::object_meta::MetaAudit {
                    request_id: flip(a.request_id),
                    audit_event_id: flip(a.audit_event_id),
                });
                let side = vec![(b"side".to_vec(), b"ok".to_vec())];
                n.tags = side.clone();
                let neighbour = n.encode().unwrap();
                let neighbour_key = nv_stx_types::name::ObjectKey::from_wire_bytes(b"n").unwrap();
                let main_id = crash.store.meta_receipts.lock().unwrap()[0].record_id;
                let neighbour_id = RecordId::from_bytes(flip(*main_id.as_bytes())).unwrap();

                // PRESERVE: the neighbour next to the product's own value, through the same real store and start: both
                // keys publish, each with its own tag set
                let (_pool, st, read, _) = real_carriers(
                    &crash.store,
                    &[(neighbour_id, &neighbour[..]), (main_id, &v[..])],
                    "ok",
                );
                let md = Outbox::default();
                let out = start_replay(&st, &read, &md, &crash.live, &Default::default())
                    .map_err(|f| f.error)
                    .unwrap();
                assert!(out.quarantined.is_empty(), "nothing quarantined");
                assert_eq!(
                    out.replayed.published, 2,
                    "both well-formed tagged carriers are published"
                );
                assert_eq!(
                    md.counts(),
                    (2, 2, 2),
                    "one version, marker and E11 row per key"
                );
                assert_eq!(stored_tags(&md, &reader, bucket, &key), Some(tags.clone()));
                assert_eq!(
                    stored_tags(&md, &reader, bucket, &neighbour_key),
                    Some(side.clone())
                );

                for (name, forged) in [
                    ("tag_count-11", eleven),
                    ("key_len-0", key0),
                    ("key_len-129", key129),
                    ("value_len-257", value257),
                    ("truncated", truncated),
                ] {
                    // harness, by bytes (never through the decoder this test watches): the forged value differs from
                    // the product's only from the tag section on
                    assert_eq!(forged[..FIXED - 2], v[..FIXED - 2], "harness: {name}");
                    assert_ne!(forged, v, "harness: {name}");
                    let (_pool, st, read, at) = real_carriers(
                        &crash.store,
                        &[(neighbour_id, &neighbour[..]), (main_id, &forged[..])],
                        name,
                    );
                    let (neighbour_at, damaged_at) = (at[0], at[1]);
                    assert_eq!(
                        neighbour_at.0, damaged_at.0,
                        "harness: {name}: one segment, the neighbour first"
                    );
                    let md = Outbox::default();
                    let mut attempts = 0u32;
                    let mut seen: Vec<usize> = Vec::new();
                    let (done, log) = logged(|| {
                        replay_until_done(
                            |q| {
                                attempts += 1;
                                seen.push(q.len());
                                let r = start_replay(&st, &read, &md, &crash.live, q);
                                if let Err(f) = &r {
                                    // 1. before the quarantine: refused, naming that record; nothing published for
                                    // either key
                                    assert_eq!(
                                        f.error.code(),
                                        nv_stx_errors::pf::PF_FORMAT_UNSUPPORTED,
                                        "{name}: attempt {attempts}: refused as unsupported"
                                    );
                                    assert_eq!(
                                        f.record,
                                        Some(damaged_at),
                                        "{name}: attempt {attempts}: the refusal names the damaged carrier"
                                    );
                                    assert_eq!(
                                        md.counts(),
                                        (0, 0, 0),
                                        "{name}: attempt {attempts}: nothing published"
                                    );
                                    assert!(md.mem.rows_of::<ObjectTags>().is_empty(), "{name}");
                                    assert!(md.outcomes.lock().unwrap().is_empty(), "{name}");
                                    assert_eq!(stored_tags(&md, &reader, bucket, &key), None);
                                    assert_eq!(
                                        stored_tags(&md, &reader, bucket, &neighbour_key),
                                        None,
                                        "{name}: attempt {attempts}: the neighbour waits for the attempt"
                                    );
                                }
                                r
                            },
                            |_| std::time::Duration::from_micros(50),
                        )
                    });
                    // 2. quarantined after three refusals in a row; the fourth attempt answers
                    assert_eq!(attempts, POISON_ATTEMPTS + 1, "{name}");
                    assert_eq!(
                        seen,
                        vec![0, 0, 0, 1],
                        "{name}: quarantined after three refusals in a row"
                    );
                    // CP-014's carrier branch (`store.rs` `scan_object_meta`): an OBJECT_META that does not decode
                    // quarantines only its own span, with the record ID its verified prefix carries
                    assert_eq!(
                        done.quarantined
                            .iter()
                            .map(|q| (q.segment_id, q.offset, q.record_id))
                            .collect::<Vec<_>>(),
                        vec![(damaged_at.0, damaged_at.1, Some(*main_id.as_bytes()))],
                        "{name}: reported as quarantined"
                    );
                    assert!(
                        done.quarantined[0].len > 0,
                        "{name}: only its span is quarantined"
                    );
                    assert_eq!(
                        done.listed,
                        vec![neighbour_at],
                        "{name}: the damaged carrier is never listed for the replay"
                    );
                    assert!(
                        !done.scanned.contains(&damaged_at.0),
                        "{name}: its segment stays off the replay floor"
                    );
                    // the damaged key: no head, so never published, with or without its tags
                    let scope = nv_stx_metadata::authority::MetadataScope::from_verified(
                        &reader,
                        nv_stx_metadata::authority::ScopePurpose::ObjectIo,
                    )
                    .unwrap();
                    assert!(
                        md.mem
                            .get::<nv_stx_metadata::records::publication::ObjectHead>(
                                &scope,
                                &nv_stx_metadata::authority::ObjectHeadKey {
                                    bucket,
                                    key: key.clone(),
                                },
                            )
                            .is_none(),
                        "{name}: the damaged key is never published (no head)"
                    );
                    // 3. the neighbour publishes with its tag set; every row the store holds is the neighbour's, so
                    // the damaged key has zero versions, markers, E11 rows and tag rows
                    assert_eq!(done.replayed.published, 1, "{name}");
                    assert_eq!(
                        md.counts(),
                        (1, 1, 1),
                        "{name}: one version, marker and E11 row"
                    );
                    assert_eq!(
                        md.mem.rows_of::<ObjectTags>().len(),
                        1,
                        "{name}: one tag row"
                    );
                    assert_eq!(
                        md.outcomes
                            .lock()
                            .unwrap()
                            .iter()
                            .map(|o| *o.generation.as_bytes())
                            .collect::<Vec<_>>(),
                        vec![n.generation],
                        "{name}: the one publication is the neighbour's"
                    );
                    assert_eq!(
                        stored_tags(&md, &reader, bucket, &neighbour_key),
                        Some(side.clone()),
                        "{name}: the neighbour's tag set"
                    );
                    // 4. the reports the start leaves (the base raises no audit event for a quarantine; its ERROR
                    // lines name the record by segment and offset, never the key)
                    let seg = damaged_at
                        .0
                        .iter()
                        .map(|b| format!("{b:02x}"))
                        .collect::<String>();
                    let stops: Vec<&str> = log
                        .lines()
                        .filter(|l| {
                            l.contains("a record whose framing verified cannot be accepted")
                        })
                        .collect();
                    assert_eq!(
                        stops.len(),
                        3,
                        "{name}: one stop report per refused attempt: {log}"
                    );
                    for l in &stops {
                        assert!(l.contains("ERROR"), "{name}: {l}");
                        assert!(l.contains(&format!("segment={seg}")), "{name}: {l}");
                        assert!(
                            l.contains(&format!("offset={}", damaged_at.1)),
                            "{name}: {l}"
                        );
                        assert!(l.contains("PF_FORMAT_UNSUPPORTED"), "{name}: {l}");
                    }
                    let quarantine_line = log
                        .lines()
                        .find(|l| {
                            l.contains(
                                "refused permanently on consecutive start attempts is quarantined",
                            )
                        })
                        .unwrap_or_else(|| panic!("{name}: the quarantine is logged: {log}"));
                    assert!(
                        quarantine_line.contains("ERROR"),
                        "{name}: {quarantine_line}"
                    );
                    assert!(
                        quarantine_line.contains(&format!("segment={seg}")),
                        "{name}"
                    );
                    assert!(
                        quarantine_line.contains(&format!("offset={}", damaged_at.1)),
                        "{name}"
                    );
                    assert!(quarantine_line.contains("attempts=3"), "{name}");
                    assert!(quarantine_line.contains("PF_FORMAT_UNSUPPORTED"), "{name}");
                    assert!(
                        log.lines().any(|l| l.contains("BENCH REPLAY: quarantined:")
                            && l.contains(&format!("segment={seg}"))
                            && l.contains(&format!("offset={}", damaged_at.1))),
                        "{name}: the attempt that goes on reports the quarantined record: {log}"
                    );
                }
            }

            /// E3a, DENY (fail closed; review MED-1, raised to HIGH because object tags can feed authorization): a
            /// CRC-valid carrier on a REAL CP-014 store whose v2 tag section keeps every byte bound the codec checks
            /// but breaks the tag-set rule (unordered keys, a duplicate key, a non-UTF-8 key). The codec applies no
            /// order, dedup or UTF-8 rule, so CP-014's decode accepts and lists it. The publication would refuse it only
            /// inside the commit (`ObjectTags` `encode_body`: `MD_VALUE_MALFORMED`, which names no record, so the start
            /// retried without end); the replay step (`bench_replay::replay_one`) applies the same `tag_set_rule` first
            /// and refuses it as the record's own content. The start runs as the product runs it (`start_replay` under
            /// `bench_ack::replay_until_done`), with the out-of-bounds test's healthy neighbour in the same namespace
            /// replay; the damaged key (`k`) replays before it (`n`).
            /// - Attempts 1..`POISON_ATTEMPTS`: writes are refused at the gate (`replay_write_gate`, retryable
            ///   `MD_AUTHORITY_UNAVAILABLE`); the attempt is refused with `IO_INTEGRITY_FAILURE` naming the record's
            ///   (segment, offset) as its own (the quarantine allow-list); nothing is published for either key.
            /// - Then the record is quarantined: the next attempt still lists it (it decodes), never replays it
            ///   (`Replayed::quarantined`), and keeps the replay floor back. The damaged key has no head, version,
            ///   marker, E11 row or tag row: never published without its tags, nor with the refused set.
            /// - The neighbour publishes with its tag set, and the write gate opens.
            ///
            /// Bounded: a start that never quarantines would retry without end (writes held at 503); the test stops it
            /// after `POISON_ATTEMPTS + 1` attempts and reports every row's refusals. PRESERVE: the neighbour next to
            /// the unpatched value (both publish, each with its tag set, nothing quarantined), and a valid set at the
            /// rule's edges (ten tags, 128-byte keys, empty values) is never refused by the pre-check.
            #[cfg(feature = "dev-failpoints")]
            #[test]
            fn e3a_a_tag_set_the_codec_accepts_but_the_publication_refuses_is_quarantined() {
                use crate::exec::bench_ack::{
                    POISON_ATTEMPTS, replay_until_done, replay_write_gate,
                };
                use crate::exec::bench_replay::{RecordAt, floor_may_advance};
                use nv_stx_format::object_meta::{FIXED, ObjectMetaV1};
                use nv_stx_metadata::records::object_tags::{ObjectTags, tag_set_rule};
                use nv_stx_rpc::proto::exec as px;

                let put = px::target_identity::Kind::Put(px::PutTarget::default());
                type Pairs = Vec<(Vec<u8>, Vec<u8>)>;
                let tags: Pairs = vec![
                    (b"a".to_vec(), b"1".to_vec()),
                    (b"b".to_vec(), b"2".to_vec()),
                ];
                let crash = tagged_crash(&tags);
                let reader = Arc::clone(&crash.job.ctx);
                let bucket = reader.bucket().unwrap().bucket;
                let key = crash.job.put.key.clone();
                drop(crash.job);
                let v = crash.store.metas.lock().unwrap()[0].1.clone();
                let m = ObjectMetaV1::decode(&v).unwrap();
                assert_eq!(m.tags, tags, "harness: the product wrote the set");
                // `+ 1`: v9's `sections` byte, always right after `tag_count`
                let at = FIXED
                    + 1
                    + m.etag.len()
                    + m.key.len()
                    + m.content_type.len()
                    + m.principal.len()
                    + m.user_metadata
                        .iter()
                        .map(|(n, val)| 4 + n.len() + val.len())
                        .sum::<usize>();
                assert_eq!(
                    v.len() - at,
                    2 * (4 + 1 + 1),
                    "harness: the section ends the value"
                );
                // the product's value with its tag section replaced by `pairs`, count and lengths kept consistent
                let section = |pairs: &Pairs| {
                    let mut b = v[..at].to_vec();
                    b[FIXED - 2..FIXED]
                        .copy_from_slice(&u16::try_from(pairs.len()).unwrap().to_le_bytes());
                    for (k, val) in pairs {
                        b.extend_from_slice(&u16::try_from(k.len()).unwrap().to_le_bytes());
                        b.extend_from_slice(&u16::try_from(val.len()).unwrap().to_le_bytes());
                        b.extend_from_slice(k);
                        b.extend_from_slice(val);
                    }
                    b
                };
                let rows: [(&str, Pairs); 3] = [
                    (
                        "unordered",
                        vec![
                            (b"b".to_vec(), b"2".to_vec()),
                            (b"a".to_vec(), b"1".to_vec()),
                        ],
                    ),
                    (
                        "duplicate",
                        vec![
                            (b"a".to_vec(), b"1".to_vec()),
                            (b"a".to_vec(), b"2".to_vec()),
                        ],
                    ),
                    (
                        "not-utf8",
                        vec![(vec![0xff], b"1".to_vec()), (b"b".to_vec(), b"2".to_vec())],
                    ),
                ];

                // the out-of-bounds test's healthy neighbour: the product's value re-encoded for key `n`, with its
                // own generation, commit, manifest, T1 IDs, record and tag set
                let flip = |mut id: [u8; 16]| {
                    id[15] ^= 0x5A;
                    id
                };
                let mut n = m.clone();
                n.key = b"n".to_vec();
                n.generation = flip(n.generation);
                n.commit_id = flip(n.commit_id);
                n.manifest_id = flip(n.manifest_id);
                n.audit = n.audit.map(|a| nv_stx_format::object_meta::MetaAudit {
                    request_id: flip(a.request_id),
                    audit_event_id: flip(a.audit_event_id),
                });
                let side = vec![(b"side".to_vec(), b"ok".to_vec())];
                n.tags = side.clone();
                let neighbour = n.encode().unwrap();
                let neighbour_key = nv_stx_types::name::ObjectKey::from_wire_bytes(b"n").unwrap();
                let main_id = crash.store.meta_receipts.lock().unwrap()[0].record_id;
                let neighbour_id = RecordId::from_bytes(flip(*main_id.as_bytes())).unwrap();
                assert!(
                    key.as_bytes() < neighbour_key.as_bytes(),
                    "harness: the damaged key replays first"
                );
                let scope = nv_stx_metadata::authority::MetadataScope::from_verified(
                    &reader,
                    nv_stx_metadata::authority::ScopePurpose::ObjectIo,
                )
                .unwrap();
                let has_head = |md: &Outbox, k: &nv_stx_types::name::ObjectKey| {
                    md.mem
                        .get::<nv_stx_metadata::records::publication::ObjectHead>(
                            &scope,
                            &nv_stx_metadata::authority::ObjectHeadKey {
                                bucket,
                                key: k.clone(),
                            },
                        )
                        .is_some()
                };

                // PRESERVE: a valid set at the rule's edges (ten tags, 128-byte keys, empty values), written by the
                // product's own tagged PUT, replays through the pre-check and publishes with its whole set
                let wide: Pairs = (0..10u8)
                    .map(|i| (vec![b'a' + i; 128], Vec::new()))
                    .collect();
                assert!(
                    tag_set_rule(wide.iter().map(|(k, val)| (k.as_slice(), val.as_slice())))
                        .is_ok(),
                    "harness: the rule accepts the edge set"
                );
                let wide_crash = tagged_crash(&wide);
                let wide_reader = Arc::clone(&wide_crash.job.ctx);
                let wide_key = wide_crash.job.put.key.clone();
                drop(wide_crash.job);
                let wide_v = wide_crash.store.metas.lock().unwrap()[0].1.clone();
                assert_eq!(
                    ObjectMetaV1::decode(&wide_v).unwrap().tags,
                    wide,
                    "harness: the product wrote the edge set"
                );
                let wide_id = wide_crash.store.meta_receipts.lock().unwrap()[0].record_id;
                let (_pool, st, read, _) =
                    real_carriers(&wide_crash.store, &[(wide_id, &wide_v[..])], "rule-wide");
                let md = Outbox::default();
                let out = start_replay(&st, &read, &md, &wide_crash.live, &Default::default())
                    .map_err(|f| f.error)
                    .unwrap();
                assert_eq!(
                    (out.replayed.published, out.replayed.quarantined),
                    (1, 0),
                    "the edge set is never refused by the pre-check"
                );
                assert_eq!(md.counts(), (1, 1, 1));
                assert_eq!(
                    stored_tags(
                        &md,
                        &wide_reader,
                        wide_reader.bucket().unwrap().bucket,
                        &wide_key
                    ),
                    Some(wide.clone()),
                    "published with its whole set"
                );

                // PRESERVE: the neighbour next to the product's own value, through the same store and start
                let (_pool, st, read, _) = real_carriers(
                    &crash.store,
                    &[(neighbour_id, &neighbour[..]), (main_id, &v[..])],
                    "rule-ok",
                );
                let md = Outbox::default();
                let out = start_replay(&st, &read, &md, &crash.live, &Default::default())
                    .map_err(|f| f.error)
                    .unwrap();
                assert!(out.quarantined.is_empty(), "nothing quarantined");
                assert_eq!(out.replayed.published, 2, "both carriers are published");
                assert_eq!(out.replayed.quarantined, 0);
                assert_eq!(
                    md.counts(),
                    (2, 2, 2),
                    "one version, marker and E11 row per key"
                );
                assert_eq!(stored_tags(&md, &reader, bucket, &key), Some(tags.clone()));
                assert_eq!(
                    stored_tags(&md, &reader, bucket, &neighbour_key),
                    Some(side.clone())
                );

                let mut problems: Vec<String> = Vec::new();
                for (name, pairs) in rows {
                    let forged = section(&pairs);
                    // harness: the value differs from the product's only from the tag section on; the codec
                    // accepts exactly this set (inside its byte bounds) and the tag-set rule refuses it
                    assert_eq!(forged[..FIXED - 2], v[..FIXED - 2], "harness: {name}");
                    assert_eq!(
                        ObjectMetaV1::decode(&forged).map(|d| d.tags).ok(),
                        Some(pairs.clone()),
                        "harness: {name}: the codec accepts it"
                    );
                    assert!(
                        tag_set_rule(pairs.iter().map(|(k, val)| (k.as_slice(), val.as_slice())))
                            .is_err(),
                        "harness: {name}: the tag-set rule refuses it"
                    );
                    let (_pool, st, read, at) = real_carriers(
                        &crash.store,
                        &[(neighbour_id, &neighbour[..]), (main_id, &forged[..])],
                        name,
                    );
                    let (neighbour_at, damaged_at) = (at[0], at[1]);
                    assert_eq!(
                        neighbour_at.0, damaged_at.0,
                        "harness: {name}: one segment, the neighbour first"
                    );
                    let md = Outbox::default();
                    let mut attempts = 0u32;
                    let mut seen: Vec<usize> = Vec::new();
                    let mut refusals: Vec<(nv_stx_errors::ErrorCode, Option<RecordAt>)> =
                        Vec::new();
                    let (done, log) = logged(|| {
                        replay_until_done(
                            |q| {
                                attempts += 1;
                                seen.push(q.len());
                                if attempts > POISON_ATTEMPTS + 1 {
                                    // bounded: the product would retry without end
                                    return Ok(None);
                                }
                                // while any attempt is outstanding, writes are refused retryable (the 503)
                                assert_eq!(
                                    replay_write_gate(Some(&put), false).map_err(|e| e.code()),
                                    Err(nv_stx_errors::md::MD_AUTHORITY_UNAVAILABLE),
                                    "{name}: attempt {attempts}: no write while replaying"
                                );
                                let r = start_replay(&st, &read, &md, &crash.live, q);
                                match r {
                                    Ok(a) => Ok(Some(a)),
                                    Err(f) => {
                                        // before the quarantine: nothing published for either key, with or without
                                        // its tags
                                        assert_eq!(
                                            md.counts(),
                                            (0, 0, 0),
                                            "{name}: attempt {attempts}: nothing published"
                                        );
                                        assert!(
                                            md.mem.rows_of::<ObjectTags>().is_empty(),
                                            "{name}"
                                        );
                                        assert!(md.outcomes.lock().unwrap().is_empty(), "{name}");
                                        assert_eq!(stored_tags(&md, &reader, bucket, &key), None);
                                        assert_eq!(
                                            stored_tags(&md, &reader, bucket, &neighbour_key),
                                            None,
                                            "{name}: attempt {attempts}: the neighbour waits for the attempt"
                                        );
                                        refusals.push((f.error.code(), f.record));
                                        Err(f)
                                    }
                                }
                            },
                            |_| std::time::Duration::from_micros(50),
                        )
                    });
                    // fail closed in every case: the damaged key never gets a head
                    assert!(
                        !has_head(&md, &key),
                        "{name}: the damaged key is never published (no head)"
                    );
                    let Some(done) = done else {
                        problems.push(format!(
                            "{name}: NOT quarantined after {} refused start attempts (the product retries without \
                             end, writes held at 503); refusals (code, record named) {refusals:?}; quarantine size \
                             per attempt {seen:?}",
                            POISON_ATTEMPTS + 1
                        ));
                        continue;
                    };
                    // 1. three refusals in a row, each by the replay's pre-check and naming the record as its own
                    assert_eq!(
                        refusals,
                        vec![
                            (io::IO_INTEGRITY_FAILURE, Some(damaged_at));
                            POISON_ATTEMPTS as usize
                        ],
                        "{name}: refused before the commit, the record's own failure"
                    );
                    // 2. quarantined after three refusals in a row; the fourth attempt answers
                    assert_eq!(attempts, POISON_ATTEMPTS + 1, "{name}");
                    assert_eq!(
                        seen,
                        vec![0, 0, 0, 1],
                        "{name}: quarantined after three refusals"
                    );
                    // the scan has nothing to report (the carrier decodes) and still lists it; the replay skips it
                    assert!(done.quarantined.is_empty(), "{name}: no scan quarantine");
                    assert_eq!(done.listed, vec![neighbour_at, damaged_at], "{name}");
                    assert_eq!(
                        done.replayed.quarantined, 1,
                        "{name}: the replay quarantines it"
                    );
                    assert!(
                        !floor_may_advance(&done.replayed),
                        "{name}: the floor stays back"
                    );
                    // 3. the neighbour publishes with its tag set; every row the store holds is the neighbour's
                    assert_eq!(done.replayed.published, 1, "{name}");
                    assert_eq!(
                        md.counts(),
                        (1, 1, 1),
                        "{name}: one version, marker and E11 row"
                    );
                    assert_eq!(
                        md.mem.rows_of::<ObjectTags>().len(),
                        1,
                        "{name}: one tag row"
                    );
                    assert_eq!(
                        md.outcomes
                            .lock()
                            .unwrap()
                            .iter()
                            .map(|o| *o.generation.as_bytes())
                            .collect::<Vec<_>>(),
                        vec![n.generation],
                        "{name}: the one publication is the neighbour's"
                    );
                    assert_eq!(stored_tags(&md, &reader, bucket, &key), None, "{name}");
                    assert_eq!(
                        stored_tags(&md, &reader, bucket, &neighbour_key),
                        Some(side.clone()),
                        "{name}: the neighbour's tag set"
                    );
                    // the replay answered, so the start sets its flag and the write gate opens
                    assert!(
                        replay_write_gate(Some(&put), true).is_ok(),
                        "{name}: writes open"
                    );
                    // 4. the quarantine is logged with the record and the refusal's code
                    let seg = damaged_at
                        .0
                        .iter()
                        .map(|b| format!("{b:02x}"))
                        .collect::<String>();
                    let quarantine_line = log
                        .lines()
                        .find(|l| {
                            l.contains(
                                "refused permanently on consecutive start attempts is quarantined",
                            )
                        })
                        .unwrap_or_else(|| panic!("{name}: the quarantine is logged: {log}"));
                    assert!(
                        quarantine_line.contains("ERROR"),
                        "{name}: {quarantine_line}"
                    );
                    assert!(
                        quarantine_line.contains(&format!("segment={seg}")),
                        "{name}"
                    );
                    assert!(
                        quarantine_line.contains(&format!("offset={}", damaged_at.1)),
                        "{name}"
                    );
                    assert!(quarantine_line.contains("attempts=3"), "{name}");
                    assert!(
                        quarantine_line.contains("IO_INTEGRITY_FAILURE"),
                        "{name}: {quarantine_line}"
                    );
                    assert!(
                        log.lines().any(|l| l.contains("BENCH REPLAY: quarantined:")
                            && l.contains(&format!("segment={seg}"))
                            && l.contains(&format!("offset={}", damaged_at.1))),
                        "{name}: the attempt that goes on reports the quarantined record: {log}"
                    );
                }
                assert!(problems.is_empty(), "{}", problems.join("\n"));
            }

            /// E3a, the fit with tags (the brief's Fit row): with ten tags at the codec's byte bounds (key 128, value
            /// 256), a 1 KiB content type and user metadata whose fit term is the rest of the v2 bound, the PUT is held
            /// and written with its OBJECT_META carrying the ten tags (one sync); one byte more never fits, so the PUT
            /// takes the synchronous publication (two syncs, no mark) and still succeeds. A tag S3 accepts but the
            /// codec cannot carry (a 128-character key of 2-byte characters: 256 bytes) is never held either: two syncs,
            /// success, never the refusal a held PUT whose value does not encode would get.
            #[cfg(feature = "data-path")]
            #[test]
            fn e3a_a_tagged_put_past_the_v2_bound_falls_back_to_two_sync_and_still_succeeds() {
                use nv_stx_format::object_meta::{
                    FIXED, MAX_OBJECT_META_LEN, MAX_PRINCIPAL, ObjectMetaV1,
                };
                let tags: Vec<(Vec<u8>, Vec<u8>)> = (0..10u8)
                    .map(|i| (vec![b'a' + i; 128], vec![b'v'; 256]))
                    .collect();
                let tag_term: usize = tags.iter().map(|(k, v)| 4 + k.len() + v.len()).sum();
                let content_type = vec![b'x'; 1024];
                let max = MAX_OBJECT_META_LEN
                    - FIXED
                    - MAX_PRINCIPAL
                    - 64
                    - KEY.len()
                    - content_type.len()
                    - tag_term;
                let wide = "\u{e9}".repeat(128).into_bytes();
                assert_eq!(wide.len(), 256, "harness: 128 characters, 256 bytes");
                let cases = [
                    (Some(max), tags.clone(), true),
                    (Some(max + 1), tags.clone(), false),
                    (None, vec![(wide, b"v".to_vec())], false),
                ];
                for (n, (term, set, one_sync)) in cases.into_iter().enumerate() {
                    let rt = runtime();
                    let held = Arc::new(Held::default());
                    held.release();
                    let ack = crate::exec::bench_ack::object_meta_gate(None, true).unwrap();
                    let sync = Pub::new(Then::Commit);
                    let store = MemStore::default();
                    let mut s = Script::default();
                    three_byte_put(&mut s);
                    let ct = content_type.clone();
                    let sent = px_tags(&set);
                    let c = serve_bench_target(
                        &mut s,
                        &sync,
                        Some(bench(&ack, &held, None, &rt)),
                        &rt,
                        RECORD_PATH,
                        &store,
                        move |p| {
                            if let Some(t) = term {
                                p.content_type = ct;
                                p.user_metadata = metadata_of_fit_term(t);
                            }
                            p.tags = sent;
                        },
                    )
                    .unwrap_or_else(|f| panic!("case {n}: refused {f:?}"));
                    assert_eq!(committed_put(&c).etag, pv("etag-abc"), "case {n}");
                    assert_eq!(store.written.lock().unwrap().len(), 1, "case {n}");
                    let metas = store.metas.lock().unwrap().clone();
                    if one_sync {
                        assert_eq!(metas.len(), 1, "case {n}: held and marked");
                        let m = ObjectMetaV1::decode(&metas[0].1).unwrap();
                        assert_eq!(m.tags, set, "case {n}: the ten tags ride the mark");
                        assert!(ack.wait_bucket(tid(BUCKET), READ_BARRIER));
                        assert_eq!(
                            held.seen().len(),
                            1,
                            "case {n}: published in the background"
                        );
                        assert_eq!(sync.count(), 0, "case {n}");
                    } else {
                        assert!(metas.is_empty(), "case {n}: no mark");
                        assert_eq!(sync.count(), 1, "case {n}: published before its answer");
                        assert!(held.seen().is_empty(), "case {n}");
                    }
                }
            }

            /// S6.20 E3, PRESERVE (the DENY's pair): with `io.w7.after_ack` armed for ANOTHER key prefix, a one-sync PUT
            /// of an unarmed key is answered, nothing is held, and its background publication runs as normal: one
            /// publication under the answered CommitId, generation and ETag, one T1 event with the record's IDs.
            #[cfg(feature = "dev-failpoints")]
            #[test]
            fn e3_an_unarmed_key_put_completes_normally_while_another_key_is_armed_after_ack() {
                use nv_stx_format::object_meta::ObjectMetaV1;

                use crate::exec::failpoint::Failpoints;

                assert!(
                    !KEY.starts_with(b"zz-armed/"),
                    "harness: the PUT's key is unarmed"
                );
                let rt = runtime();
                let held = Arc::new(Held::default());
                held.release();
                let ack = crate::exec::bench_ack::object_meta_gate(None, true).unwrap();
                let sync = Pub::new(Then::Commit);
                let store = MemStore::default();
                let fp = Arc::new(Failpoints::parse("io.w7.after_ack=zz-armed/"));
                let mut b = bench(&ack, &held, None, &rt);
                b.failpoints = Arc::clone(&fp);
                let mut s = Script::default();
                three_byte_put(&mut s);
                let c = serve_bench_on(&mut s, &sync, Some(b), &rt, RECORD_PATH, &store).unwrap();
                let answered = committed_put(&c).clone();
                assert_eq!(answered.etag, pv("etag-abc"));
                assert!(fp.take_held().is_empty(), "nothing held for an unarmed key");
                assert!(ack.wait_bucket(tid(BUCKET), READ_BARRIER));
                let seen = held.seen();
                assert_eq!(seen.len(), 1, "published in the background");
                assert_eq!(seen[0].0.as_bytes().to_vec(), answered.commit_id);
                assert_eq!(seen[0].1.as_bytes().to_vec(), answered.internal_generation);
                assert_eq!(seen[0].2, answered.etag);
                assert_eq!(sync.count(), 0, "one sync: not the synchronous port");
                let metas = store.metas.lock().unwrap().clone();
                assert_eq!(metas.len(), 1);
                let carried = ObjectMetaV1::decode(&metas[0].1)
                    .unwrap()
                    .audit
                    .expect("a v2 value");
                let events = held.events.lock().unwrap().clone();
                assert_eq!(events.len(), 1, "exactly one T1 event");
                assert_eq!(*events[0].0.as_bytes(), carried.audit_event_id);
                assert_eq!(*events[0].1.as_bytes(), carried.request_id);
            }

            /// S2.13 PR-3 (nv-stx's SEAM-05 §3.29 condition 5, the owner's condition 3): `io.w7.after_ack` armed over the
            /// supervisor channel (`FaultArm` into the registry the PUT arm fires) for the PUT's namespace, bucket and
            /// key prefix holds a real one-sync PUT's publication after its answer (ALLOW: armed and matching); armed
            /// for ANOTHER bucket of the same namespace and prefix, the same PUT is answered and published as normal
            /// (DENY: never another bucket's write); after the disarm the matching PUT is published again.
            #[cfg(feature = "dev-failpoints")]
            #[test]
            fn s213_an_scc_armed_after_ack_point_holds_only_its_selectors_put() {
                use crate::exec::failpoint::{DevFaults, Failpoints};
                use nv_stx_mgmt_api::scc::{
                    FaultArm, FaultDisarm, FaultSelector, FaultState, fault_id,
                };

                let arm_for = |seq: u32, bucket: [u8; 16]| FaultArm {
                    id: fault_id([0x5A; 16], seq).to_vec(),
                    failpoint: "io.w7.after_ack".into(),
                    selector: Some(FaultSelector {
                        namespace_id: raw(A).to_vec(),
                        bucket_id: bucket.to_vec(),
                        key_prefix: KEY.to_vec(),
                    }),
                    max_hits: 10,
                    expires_ms: 60_000,
                    request_id: vec![0x61; 16],
                };
                let run = |fp: &Arc<Failpoints>| {
                    let rt = runtime();
                    let held = Arc::new(Held::default());
                    held.release();
                    let ack = crate::exec::bench_ack::object_meta_gate(None, true).unwrap();
                    let sync = Pub::new(Then::Commit);
                    let store = MemStore::default();
                    let mut b = bench(&ack, &held, None, &rt);
                    b.failpoints = Arc::clone(fp);
                    let mut s = Script::default();
                    three_byte_put(&mut s);
                    let c =
                        serve_bench_on(&mut s, &sync, Some(b), &rt, RECORD_PATH, &store).unwrap();
                    let answered = committed_put(&c).clone();
                    let taken = fp.take_held();
                    let published = taken.is_empty() && ack.wait_bucket(tid(BUCKET), READ_BARRIER);
                    (answered, taken.len(), published, held.seen().len())
                };
                let reg = Arc::new(DevFaults::default());
                let fp = Arc::new(Failpoints::with_dev(Arc::clone(&reg)));
                // DENY: armed for another bucket of the same namespace and prefix
                let other = arm_for(1, raw(BUCKET + 1));
                let r = reg.arm(&other, std::time::Instant::now());
                assert_eq!(r.state, FaultState::Armed as i32, "harness: armed");
                let (_, held_n, published, seen) = run(&fp);
                assert_eq!(
                    (held_n, published, seen),
                    (0, true, 1),
                    "another bucket's point fired"
                );
                // ALLOW: armed for the PUT's own namespace, bucket and prefix
                let own = arm_for(2, raw(BUCKET));
                reg.arm(&own, std::time::Instant::now());
                let (answered, held_n, _, seen) = run(&fp);
                assert!(!answered.commit_id.is_empty(), "the PUT is answered");
                assert_eq!(
                    (held_n, seen),
                    (1, 0),
                    "the armed point did not hold the publication"
                );
                // after the disarm the same PUT is published again
                let d = reg.disarm(
                    &FaultDisarm {
                        id: own.id.clone(),
                        all: false,
                        request_id: Vec::new(),
                    },
                    std::time::Instant::now(),
                );
                assert_eq!((d.state, d.hits), (FaultState::Disarmed as i32, 1));
                let (_, held_n, published, seen) = run(&fp);
                assert_eq!((held_n, published, seen), (0, true, 1));
            }

            /// S6.24 (slice 1's rule, flipped by slice 2's gate: ALLOW/DENY in every data-path build). The permit view at
            /// the PUT's `T` reads its bucket's versioning (real CP-019 reads of the BucketRecord):
            /// - ALLOW: an Enabled bucket's PUT is answered one-sync (before its publication, published in the
            ///   background) and its answer names its own version ID (the generation's token);
            /// - DENY: a Suspended bucket's PUT takes two-sync (published before its answer, counted);
            /// - PRESERVE: an Unversioned bucket's PUT is one-sync and names no version, as before.
            #[test]
            fn s624_an_enabled_buckets_put_is_one_sync_in_every_build() {
                use crate::exec::tests::bed_view;
                use nv_stx_metadata::records::policy_state::Versioning;
                for (v, one_sync) in [
                    (Versioning::Unversioned, true),
                    (Versioning::Enabled, true),
                    (Versioning::Suspended, false),
                ] {
                    let rt = runtime();
                    let held = Arc::new(Held::default());
                    held.release();
                    let ack = crate::exec::bench_ack::object_meta_gate(None, true).unwrap();
                    let sync = Pub::new(Then::Commit);
                    let mut s = Script::default();
                    three_byte_put(&mut s);
                    let c = serve_bench_policy(
                        &mut s,
                        &sync,
                        Some(bench(&ack, &held, None, &rt)),
                        &rt,
                        RECORD_PATH,
                        &MemStore::default(),
                        bed_view::store_versioned(BucketState::Active, v as i32),
                        |_| {},
                    )
                    .unwrap_or_else(|f| panic!("{v:?}: {:?} {}", f.status, f.error.code()));
                    let o = committed_put(&c).clone();
                    assert!(ack.wait_bucket(tid(BUCKET), READ_BARRIER));
                    if one_sync {
                        assert_eq!(
                            (held.seen().len(), sync.count()),
                            (1, 0),
                            "{v:?}: answered early, published in the background"
                        );
                        assert_eq!(ack.versioned_two_sync_count(), 0, "{v:?}");
                        let want = if v == Versioning::Unversioned {
                            Vec::new()
                        } else {
                            crate::exec::put::public_version_text(
                                InternalGenerationId::from_bytes(raw(GEN)).unwrap(),
                                true,
                            )
                        };
                        assert_eq!(o.public_version_id, want, "{v:?}: the answer's version");
                    } else {
                        assert_eq!(
                            (held.seen().len(), sync.count()),
                            (0, 1),
                            "{v:?}: two-sync, published before its answer"
                        );
                        assert_eq!(ack.versioned_two_sync_count(), 1, "{v:?}: counted");
                    }
                }
            }

            /// S6.24 slice 1, over the REAL publication ([`Outbox`]: object-io's `publication::publish` over
            /// the in-memory metadata store, the bucket's record Enabled there and in the permit view, the reference
            /// version-lifecycle provider installed). SEAM-05 owner condition on (b): the version ID answered at the ack is
            /// EXACTLY the version its publication commits, never re-minted.
            /// - Two PUTs of key k, A then B: both answers carry their own, distinct version ID (each its generation's
            ///   token); they publish in stamp order; the version rows hold both, B latest (the head) and A noncurrent;
            ///   A's version ID resolves (token -> generation, read under the exact key, as a GET by versionId does) to
            ///   A's own version.
            /// - (i) each background publication committed the version its answer named (the row's ID is the answer's).
            /// - (ii) a third PUT C answers V, then crashes before its publication (held, never published); the start's
            ///   replay of the carriers publishes exactly V (the row's ID equals V, GET by V finds it), settles A by its
            ///   Committed marker under the newer head (never Superseded, never published twice) and finds B current.
            #[test]
            fn s624_versioned_one_sync_puts_answer_the_version_their_publication_and_replay_commit()
            {
                s624_versioned_one_sync_case(false);
            }

            /// S6.24 slice 2 (XO V2, 19 November 2026), the user's path: a bucket created Unversioned (so the start's
            /// read keeps it one-sync), then PutBucketVersioning Enabled at run time: the drain sends it to two-sync, the
            /// commit turns its record Enabled (in the publication's store and in the permit view), and the known commit
            /// lifts the two-sync on this single-holder start (`VersioningChange::lift`). Then the same two PUTs as the
            /// slice-1 test: both answered one-sync (nothing published before its answer), each with its own version ID,
            /// both versions kept (B latest, A noncurrent), each readable by its version ID, and the crash replay of a
            /// third publishes exactly the version it answered.
            #[test]
            fn s624_slice2_a_bucket_changed_to_enabled_at_run_time_answers_its_puts_one_sync_and_keeps_every_version()
             {
                s624_versioned_one_sync_case(true);
            }

            /// The body of the two S6.24 tests above; `changed`: the bucket starts Unversioned and is changed to Enabled
            /// at run time (slice 2) rather than read Enabled at the start (slice 1).
            fn s624_versioned_one_sync_case(changed: bool) {
                use nv_stx_kernel::authority::{LiveNamespace, LocalService};
                use nv_stx_metadata::authority::{
                    BucketRecordKey, GuardedTxn, MarkerPut, MetadataAuthority, MetadataScope,
                    ObjectHeadKey, ObjectVersionKey, PolicyStripeKey, ScopePurpose, StripeScope,
                    TxnOptions, commit_placed,
                };
                use nv_stx_metadata::records::policy_state::Versioning;
                use nv_stx_metadata::records::publication::{
                    MarkerOutcome, ObjectHead, ObjectVersion, PublicVersionKind, PublicationMarker,
                };
                use nv_stx_types::context::AdmissionRef;
                use nv_stx_types::topology::{ServiceInstanceRef, ServiceRole};
                use nv_stx_types::version::PublicVersionId;

                use crate::exec::audit_sealer::run_tests::ctx;
                use crate::exec::bench_replay::{RecoveryLive, replay_namespace};
                use crate::exec::put::public_version_text;
                use crate::exec::tests::bed_view;

                // harness oracle: the retag reproduces the published vector exactly at GEN
                assert_eq!(put_token_for(GEN), v("token-put-stage-a"));
                let rt = tokio::runtime::Builder::new_multi_thread()
                    .worker_threads(4)
                    .enable_all()
                    .build()
                    .unwrap();
                let bucket: BucketId = tid(BUCKET);
                let enabled = Versioning::Enabled as i32;
                let key = nv_stx_types::name::ObjectKey::from_wire_bytes(KEY).unwrap();
                let generation = |g: u8| InternalGenerationId::from_bytes(raw(g)).unwrap();
                let id = |g: u8| public_version_text(generation(g), true);
                // harness: the namespace's NsPolicy stripe 0 and its bucket's record, Active and Enabled, in the
                // publication's store (the permit view's store holds the same record, `store_versioned`)
                let md = Arc::new(Outbox::default());
                let write_record = |versioning: i32, commit: u8| {
                    let record = nv_stx_metadata::records::policy_state::BucketRecord {
                        versioning,
                        ..bed_view::bucket_record(BucketState::Active)
                    };
                    let sc = MetadataScope::from_verified(&ctx(), ScopePurpose::ObjectIo).unwrap();
                    let mut t = rt
                        .block_on(md.mem.begin(&sc, TxnOptions::publication(sc.deadline())))
                        .unwrap();
                    let stripe0 = PolicyStripeKey {
                        scope: StripeScope::Namespace,
                        stripe: 0,
                    };
                    t.put(&stripe0, &bed_view::stripe0(4)).unwrap();
                    t.put(&BucketRecordKey { bucket }, &record).unwrap();
                    rt.block_on(commit_placed(
                        t,
                        MarkerPut::standalone,
                        PublicationMarker {
                            commit_id: raw(commit).to_vec(),
                            outcome: MarkerOutcome::Committed as i32,
                            bucket_id: bucket.as_bytes().to_vec(),
                            key: Vec::new(),
                            generation: raw(commit).to_vec(),
                            expires_after_ns: 0,
                        },
                    ))
                    .unwrap();
                };
                write_record(
                    if changed {
                        Versioning::Unversioned as i32
                    } else {
                        enabled
                    },
                    0x67,
                );
                let store = MemStore::default();
                // one one-sync PUT of "abc" to k under `bench`, with CommitId [seq; 16] and generation `g`
                let put = |bench: BenchPut, seq: u8, g: u8| -> px::CommittedOutcome {
                    let mut p = permit(3, pv("sha256-abc"), pv("md5-abc"), Vec::new());
                    if let Some(px::permit_target::Kind::Put(t)) =
                        p.target.as_mut().and_then(|t| t.kind.as_mut())
                    {
                        t.commit_id = vec![seq; 16];
                    }
                    sign_permit(&mut p, &permit_key()).unwrap();
                    let mut s = Script::default();
                    s.inbox.extend([
                        window(b"abc", crc32c(b"abc")),
                        ev(Event::StreamEnd(px::StreamEnd { total_len: 3 })),
                        ev(Event::FinalValidationPermit(p)),
                    ]);
                    let c = serve_bench_keyed(
                        &mut s,
                        &*md,
                        Some(bench),
                        &rt,
                        RECORD_PATH,
                        bed_view::store_versioned(BucketState::Active, enabled),
                        |_| {},
                        None,
                        |_| Wiring {
                            store: &store,
                            scope: store_scope(),
                            stripe: None,
                            ec: None,
                        },
                        (seq, g),
                    )
                    .unwrap_or_else(|f| panic!("PUT {g:#x}: {:?} {}", f.status, f.error.code()));
                    committed_put(&c).clone()
                };
                let ack = crate::exec::bench_ack::object_meta_gate(None, true).unwrap();
                if changed {
                    // a single-holder start whose read found the bucket Unversioned: one-sync, nothing versioned
                    crate::exec::bench_ack::OneSyncFallback::default().apply(&ack);
                    let early = |k: &[u8]| ack.admit(bucket, k).map(|t| ack.finish(&t));
                    assert!(
                        early(b"before").is_some(),
                        "harness: one-sync while Unversioned"
                    );
                    // PutBucketVersioning Enabled: the drain (S6.25) sends the bucket to two-sync before the commit
                    let change = rt
                        .block_on(crate::exec::bench_ack::versioning_drain(
                            Some(&ack),
                            true,
                            bucket,
                            nv_stx_errors::Deadline::after(std::time::Instant::now(), READ_BARRIER),
                        ))
                        .unwrap()
                        .expect("the change's hold");
                    assert!(
                        early(b"during").is_none(),
                        "two-sync while the change is in flight"
                    );
                    // its commit: the record turns Enabled (the permit views below read Enabled), outcome known
                    write_record(enabled, 0x68);
                    assert!(
                        change.lift(Versioning::Enabled),
                        "a known commit to Enabled lifted"
                    );
                }
                let live_bench = || BenchPut {
                    ack: Arc::clone(&ack),
                    publisher: Arc::clone(&md) as Arc<dyn BgPublish>,
                    live: None,
                    rt: rt.handle().clone(),
                    #[cfg(feature = "dev-failpoints")]
                    failpoints: Arc::default(),
                };
                let (ga, gb, gc) = (0x6A, 0x6B, 0x6C);
                let a = put(live_bench(), 0x10, ga);
                let b = put(live_bench(), 0x40, gb);
                assert!(ack.wait_bucket(bucket, READ_BARRIER));
                assert_eq!(ack.counts(), (2, 0), "both answered early and published");
                assert_eq!(ack.versioned_two_sync_count(), 0, "neither took two-sync");
                // both answers carry their own version ID: the generation's token, distinct
                assert_eq!(a.public_version_id, id(ga), "A's answer");
                assert_eq!(b.public_version_id, id(gb), "B's answer");
                assert_ne!(a.public_version_id, b.public_version_id);
                // published in stamp order, each the version its answer named
                let outs = md.outcomes.lock().unwrap().clone();
                assert_eq!(
                    outs.iter().map(|o| o.generation).collect::<Vec<_>>(),
                    vec![generation(ga), generation(gb)],
                    "A then B"
                );
                assert!(outs[0].version_seq < outs[1].version_seq, "stamp order");
                assert!(outs.iter().all(|o| o.versioned && !o.unversioned));
                let pctx = md.requests.lock().unwrap()[0].0.clone();
                let sc = MetadataScope::from_verified(&pctx, ScopePurpose::ObjectIo).unwrap();
                let by_id = |v: &[u8]| -> ObjectVersion {
                    let Ok(PublicVersionId::Versioned(t)) =
                        core::str::from_utf8(v).unwrap().parse::<PublicVersionId>()
                    else {
                        panic!("a version ID of its own");
                    };
                    md.mem
                        .get::<ObjectVersion>(
                            &sc,
                            &ObjectVersionKey {
                                bucket,
                                key: key.clone(),
                                generation: t.generation(),
                            },
                        )
                        .expect("the version its ID names")
                };
                let row_id = |row: &ObjectVersion| {
                    public_version_text(
                        InternalGenerationId::from_bytes(
                            <[u8; 16]>::try_from(row.generation.as_slice()).unwrap(),
                        )
                        .unwrap(),
                        row.public_version == PublicVersionKind::Versioned as i32,
                    )
                };
                // the version rows: both kept, B latest (the head), A noncurrent
                assert_eq!(md.mem.rows_of::<ObjectVersion>().len(), 2, "two versions");
                let head = md
                    .mem
                    .get::<ObjectHead>(
                        &sc,
                        &ObjectHeadKey {
                            bucket,
                            key: key.clone(),
                        },
                    )
                    .expect("a head");
                assert_eq!(head.current, raw(gb).to_vec(), "B is latest");
                // GET by A's version ID: A's own version (noncurrent)
                for (o, g) in [(&a, ga), (&b, gb)] {
                    let row = by_id(&o.public_version_id);
                    assert_eq!(row.generation, raw(g).to_vec());
                    assert_eq!(row.commit_id, o.commit_id, "{g:#x}: its own commit");
                    assert_eq!(row.etag, o.etag);
                    assert_eq!(row.public_version, PublicVersionKind::Versioned as i32);
                    // (i) the committed version's ID is the answered one
                    assert_eq!(row_id(&row), o.public_version_id, "{g:#x}: (i)");
                }

                // (ii) C answers V and the process crashes before its publication (held, never released until the end)
                let held = Arc::new(Held::default());
                let crashed = crate::exec::bench_ack::object_meta_gate(None, true).unwrap();
                let c = put(bench(&crashed, &held, None, &rt), 0x70, gc);
                assert_eq!(c.public_version_id, id(gc), "C's answer V");
                assert!(held.seen().is_empty(), "C never published");
                assert_eq!(md.outcomes.lock().unwrap().len(), 2);
                // the restart: the carriers the store made durable, the live view of the namespace and its versioned
                // bucket
                let metas: Vec<_> = store
                    .metas
                    .lock()
                    .unwrap()
                    .iter()
                    .zip(store.meta_receipts.lock().unwrap().iter())
                    .map(|((_, v), r)| {
                        (
                            nv_stx_format::object_meta::ObjectMetaV1::decode(v).unwrap(),
                            r.clone(),
                        )
                    })
                    .collect();
                assert_eq!(metas.len(), 3, "three carriers");
                let issuer = ServiceInstanceRef {
                    node: pctx.issuer().node,
                    role: ServiceRole::Storage,
                };
                let local = LocalService {
                    issuer,
                    admission: AdmissionRef {
                        service: issuer,
                        ..*pctx.admission()
                    },
                };
                let bc = pctx.bucket().cloned().unwrap();
                let live = RecoveryLive {
                    local,
                    admission: Some(local.admission),
                    scope: *pctx.scope(),
                    namespace: Some(LiveNamespace {
                        profile: *pctx.profile(),
                        policy_generation: pctx.policy_generation(),
                        storage_format: pctx.storage_format(),
                        namespace_epoch: pctx.fencing().namespace_epoch,
                    }),
                    buckets: std::collections::HashMap::from([(bc.bucket, bc)]),
                    versioned: std::collections::HashSet::from([bucket]),
                };
                let mut n = 0u8;
                let r = replay_namespace(
                    &*md,
                    &live,
                    metas,
                    &crate::exec::bench_replay::deadline,
                    &mut || {
                        n += 1;
                        Ok((
                            AuditEventId::from_bytes([0xE0 + n; 16]).unwrap(),
                            nv_stx_types::id::OutboxEventId::from_bytes([0xF0 + n; 16]).unwrap(),
                            nv_stx_types::id::OutboxEventId::from_bytes([0xD0 + n; 16]).unwrap(),
                        ))
                    },
                    &mut |_| false,
                )
                .unwrap();
                assert_eq!(
                    (
                        r.published,
                        r.current,
                        r.settled,
                        r.superseded,
                        r.kept_versioned
                    ),
                    (1, 1, 1, 0, 0),
                    "C published, B current, A settled by its marker"
                );
                let outs = md.outcomes.lock().unwrap().clone();
                assert_eq!(outs.len(), 3, "one more publication: C's");
                assert_eq!(
                    outs[2].generation,
                    generation(gc),
                    "the generation decided at T"
                );
                let row = by_id(&c.public_version_id);
                assert_eq!(row.commit_id, c.commit_id, "C's own commit");
                assert_eq!(
                    row_id(&row),
                    c.public_version_id,
                    "(ii) the replayed version is V"
                );
                assert_eq!(md.mem.rows_of::<ObjectVersion>().len(), 3);
                held.release();
            }

            /// The replay's metadata port for E3: the REAL publication ([`crate::exec::route_put::MdPublisher`], so
            /// object-io's `publication::publish` and its E11 row from `published_audit::draft`) over the storage tests'
            /// in-memory `MetadataAuthority` ([`crate::exec::audit_sealer::run_tests::Mem`]), which keeps every
            /// committed row, its record type and each commit's marker. The port records each committed outcome
            /// (version, generation, CommitId); the version rows, markers and `audit.required` outbox rows are read back
            /// from what the store committed. Test-only, never integration evidence (the real-TiKV half is the bed).
            /// Since S6.20 E3b-2 also the background publisher of the carried-ref ALLOW (bed-config-source), so it
            /// records each publication's context and request, for the test resolver's marker read.
            #[derive(Default)]
            struct Outbox {
                mem: crate::exec::audit_sealer::run_tests::Mem,
                outcomes: Mutex<Vec<PublishOutcome>>,
                /// E3b-2: each publication's (context, request), in publication order.
                requests: Mutex<Vec<(RequestContext, PutRequest)>>,
            }

            impl Outbox {
                /// The committed `audit.required` outbox rows (each an E11 event's envelope).
                fn e11_rows(&self) -> Vec<nv_stx_metadata::records::outbox::OutboxEvent> {
                    let class = nv_stx_metadata::records::outbox::event_type(
                        nv_stx_metadata::outbox::EventClass::AuditRequired,
                    );
                    self.mem
                        .rows_of::<nv_stx_metadata::records::outbox::OutboxEvent>()
                        .into_iter()
                        .filter(|e| e.r#type == class)
                        // an E11 row is a publication's audit; a start replay's quarantine audit (same class) is not
                        .filter(|e| {
                            nv_stx_telemetry::audit::decode(&e.data)
                                .map(|d| {
                                    d.event().kind_code
                                        != nv_stx_telemetry::audit::kinds::IO_REPLAY_RECORD_QUARANTINED
                                })
                                .unwrap_or(true)
                        })
                        .collect()
                }

                /// (version rows, markers, E11 rows) the store holds
                fn counts(&self) -> (usize, usize, usize) {
                    (
                        self.mem
                            .rows_of::<nv_stx_metadata::records::publication::ObjectVersion>()
                            .len(),
                        // a publication's markers: the start replay's quarantine audit commits a standalone one of its own
                        self.mem
                            .markers
                            .lock()
                            .unwrap()
                            .iter()
                            .filter(|m| {
                                matches!(
                                    m.key(),
                                    nv_stx_metadata::authority::PublicationMarkerKey::Object { .. }
                                )
                            })
                            .count(),
                        self.e11_rows().len(),
                    )
                }
            }

            impl Publish for Outbox {
                async fn publish(
                    &self,
                    req: &PublishRequest<'_>,
                ) -> Result<PublishOutcome, NvStxError> {
                    self.requests
                        .lock()
                        .unwrap()
                        .push((req.ctx.clone(), req.put.clone()));
                    let out = crate::exec::route_put::MdPublisher(
                        &self.mem,
                        None,
                        None,
                        None,
                        None,
                        None,
                        nv_stx_kernel::resources::metering::Metering::Disabled,
                    )
                    .publish(req)
                    .await?;
                    self.outcomes.lock().unwrap().push(out);
                    Ok(out)
                }

                async fn reconcile(
                    &self,
                    _: &RequestContext,
                    _: &PutRequest,
                    _: CommitId,
                ) -> Result<Reconciled, NvStxError> {
                    panic!("the replay never reconciles (an absent marker would be withdrawn)");
                }

                async fn marker(
                    &self,
                    _: &RequestContext,
                    _: &PutRequest,
                    commit_id: CommitId,
                ) -> Result<nv_stx_object_io::pipeline::reconcile::MarkerState, NvStxError>
                {
                    use nv_stx_object_io::pipeline::reconcile::MarkerState;
                    // a marker the store committed (every publication commit writes one, INV-MD-60)
                    let committed = self
                        .mem
                        .markers
                        .lock()
                        .unwrap()
                        .iter()
                        .any(|m| m.key().commit() == commit_id);
                    Ok(if committed {
                        MarkerState::Committed
                    } else {
                        MarkerState::Absent
                    })
                }
            }

            impl crate::exec::bench_replay::ReplayPort for Outbox {
                /// The stored head of (`bucket`, `key`) and its current version's commit time, as the product's
                /// `resolve` reads them.
                fn head(
                    &self,
                    ctx: &RequestContext,
                    bucket: BucketId,
                    key: &nv_stx_types::name::ObjectKey,
                ) -> Result<Option<crate::exec::bench_replay::Head>, NvStxError> {
                    use nv_stx_metadata::authority::{
                        MetadataScope, ObjectHeadKey, ObjectVersionKey, ScopePurpose,
                    };
                    use nv_stx_metadata::records::publication::{ObjectHead, ObjectVersion};
                    let scope = MetadataScope::from_verified(ctx, ScopePurpose::ObjectIo)?;
                    let head_key = ObjectHeadKey {
                        bucket,
                        key: key.clone(),
                    };
                    let Some(head) = self.mem.get::<ObjectHead>(&scope, &head_key) else {
                        return Ok(None);
                    };
                    let generation = <[u8; 16]>::try_from(head.current.as_slice()).unwrap();
                    let version_key = ObjectVersionKey {
                        bucket,
                        key: key.clone(),
                        generation: InternalGenerationId::from_bytes(generation).unwrap(),
                    };
                    let version = self.mem.get::<ObjectVersion>(&scope, &version_key);
                    Ok(Some(crate::exec::bench_replay::Head {
                        generation,
                        committed_at_ns: version.map(|v| v.committed_at_ns),
                    }))
                }

                fn publish(
                    &self,
                    job: &crate::exec::bench_ack::Job,
                ) -> Result<crate::exec::bench_ack::Published, NvStxError> {
                    // with a timer: the real publication's conflict backoff sleeps on it (SEAM-05 INV-IO-52)
                    let rt = tokio::runtime::Builder::new_current_thread()
                        .enable_time()
                        .build()
                        .unwrap();
                    crate::exec::bench_ack::publish_settled(self, rt.handle(), job)
                        .map(|()| crate::exec::bench_ack::Published::Committed)
                }

                fn marker(
                    &self,
                    job: &crate::exec::bench_ack::Job,
                ) -> Result<nv_stx_object_io::pipeline::reconcile::MarkerState, NvStxError>
                {
                    block_on(<Self as Publish>::marker(
                        self,
                        &job.ctx,
                        &job.put,
                        job.commit_id,
                    ))
                }

                /// The product's own quarantine-audit commit (`commit_quarantine_audit`) over the in-memory store: the
                /// event lands as an `audit.required` outbox row, which [`Outbox::e11_rows`] leaves out (not a
                /// publication's).
                fn audit_quarantine(
                    &self,
                    scope_ctx: &RequestContext,
                    draft: nv_stx_metadata::authority::OutboxEventDraft,
                ) -> Result<(), NvStxError> {
                    let sealer = crate::exec::audit_sealer::AuditSealer::new(
                        [1; 16],
                        None,
                        None,
                        crate::stamp::tests::ANY,
                    );
                    block_on(crate::exec::bench_replay::commit_quarantine_audit(
                        &self.mem, &sealer, scope_ctx, draft,
                    ))
                }
            }

            /// S6.20 E3b-2: what a T1 carried `AuditRef` resolves to at read time (owner ruling B2), as
            /// [`resolve_carried`] reads it.
            #[derive(Debug, PartialEq, Eq)]
            enum Resolved {
                /// No marker: the carrier holds the event, and the start's replay publishes it under the same ID.
                Pending,
                /// The marker is Abandoned: an integrity alarm (unreachable under C1).
                Lost,
                /// The marker is Committed: `(partition, commit_order)` of every committed `audit.required` row of the
                /// ref's partition whose event is the ref's event.
                Committed(Vec<(u16, u64)>),
            }

            /// A carried `AuditRef`'s parts, decoded by the SEAM-18 codec and checked to be the T1 carried form:
            /// (stream partition, event ID, commit).
            fn carried_parts(persisted: &[u8]) -> (u16, Vec<u8>, CommitId) {
                use nv_stx_telemetry::audit::proto;
                let r = nv_stx_telemetry::audit::decode_audit_ref(persisted)
                    .unwrap_or_else(|e| panic!("a canonical AuditRef: {e:?}"));
                let stream = r.stream.expect("a stream");
                assert_eq!(
                    stream.stream_kind,
                    proto::StreamKind::T1 as i32,
                    "stream T1"
                );
                let Some(proto::audit_ref::Position::Carried(c)) = r.position else {
                    panic!("a carried position, got {:?}", r.position);
                };
                let partition = u16::from_be_bytes(
                    <[u8; 2]>::try_from(stream.partition.as_slice()).expect("a 2-byte partition"),
                );
                let commit =
                    CommitId::from_bytes(<[u8; 16]>::try_from(c.commit_id.as_slice()).unwrap())
                        .unwrap();
                (partition, r.event_id, commit)
            }

            /// The test resolver of owner ruling B2 over `md` (never product code; B3: the SEAM-18 audit reader owns
            /// resolution): the ref's commit's marker, read only (`BgPublish::marker_on`); for a Committed one, the
            /// ref's event looked up among the committed `audit.required` rows of the ref's partition, each decoded.
            fn resolve_carried(
                md: &Outbox,
                rt: &tokio::runtime::Handle,
                ctx: &RequestContext,
                put: &PutRequest,
                persisted: &[u8],
            ) -> Resolved {
                use nv_stx_object_io::pipeline::reconcile::MarkerState;
                let (partition, event_id, commit) = carried_parts(persisted);
                match md.marker_on(rt, ctx, put, commit).expect("a marker read") {
                    MarkerState::Absent => Resolved::Pending,
                    MarkerState::Abandoned => Resolved::Lost,
                    MarkerState::Committed => Resolved::Committed(
                        md.e11_rows()
                            .into_iter()
                            .filter(|row| row.partition == u32::from(partition))
                            .filter(|row| {
                                nv_stx_telemetry::audit::decode(&row.data)
                                    .unwrap()
                                    .event()
                                    .event_id
                                    == event_id
                            })
                            .map(|row| (partition, row.commit_order))
                            .collect(),
                    ),
                }
            }

            /// The partition the PUT's E11 row lands in, from object-io's own stripe function (`partition_of`).
            fn key_partition() -> u16 {
                nv_stx_object_io::pipeline::committed_event::partition_of(
                    tid(BUCKET),
                    &nv_stx_types::name::ObjectKey::from_wire_bytes(KEY).unwrap(),
                )
            }

            /// S6.20 E3b-2, ALLOW (SEAM-18 INV-TEL-02; SEAM-05 INV-IO-48 as its owner accepted it, 9 November 2026): a
            /// one-sync PUT's `Completed`, answered before its publication, carries `required: true` with a T1 carried
            /// `AuditRef` whose partition is `partition_of(bucket, key)`, whose event is the one the durable
            /// OBJECT_META carries, and whose commit is the stream's. Once the background publication (the REAL one,
            /// `MdPublisher` over the in-memory store, on the `publish_settled` arm) lands, the ref resolves: the
            /// marker is Committed, exactly one `audit.required` event with that ID sits in that partition, and its
            /// (partition, commit_order) is the E11 row's and the position the publication itself returned.
            #[test]
            fn e3b_one_sync_completed_carries_the_resolvable_ref() {
                use nv_stx_format::object_meta::ObjectMetaV1;
                use nv_stx_object_io::pipeline::reconcile::MarkerState;
                let rt = runtime();
                let md = Arc::new(Outbox::default());
                let ack = crate::exec::bench_ack::object_meta_gate(None, true).unwrap();
                let sync = Pub::new(Then::Commit);
                let store = MemStore::default();
                let mut s = Script::default();
                three_byte_put(&mut s);
                let b = BenchPut {
                    ack: Arc::clone(&ack),
                    publisher: Arc::clone(&md) as Arc<dyn BgPublish>,
                    live: None,
                    rt: rt.handle().clone(),
                    #[cfg(feature = "dev-failpoints")]
                    failpoints: Arc::default(),
                };
                let c = serve_bench_on(&mut s, &sync, Some(b), &rt, RECORD_PATH, &store).unwrap();
                let answered = committed_put(&c).clone();
                let audit = c.audit.clone().expect("audit evidence");
                assert!(audit.required, "required:true");
                let (partition, event_id, commit) = carried_parts(&audit.persisted);
                assert_eq!(
                    partition,
                    key_partition(),
                    "partition = partition_of(bucket, key)"
                );
                let metas = store.metas.lock().unwrap().clone();
                assert_eq!(metas.len(), 1, "one carrier record");
                let meta = ObjectMetaV1::decode(&metas[0].1).unwrap();
                let carried = meta.audit.expect("a v2 value with its MetaAudit");
                assert_eq!(
                    event_id,
                    carried.audit_event_id.to_vec(),
                    "the OBJECT_META's audit_event_id"
                );
                assert_eq!(commit.as_bytes().as_slice(), answered.commit_id.as_slice());
                assert_eq!(*commit.as_bytes(), meta.commit_id, "the stream's commit");
                let r = nv_stx_telemetry::audit::decode_audit_ref(&audit.persisted).unwrap();
                let scope = r.stream.unwrap().scope.unwrap();

                // let the publication land
                assert!(ack.wait_bucket(tid(BUCKET), READ_BARRIER));
                let requests = md.requests.lock().unwrap().clone();
                assert_eq!(requests.len(), 1, "one publication");
                let (ctx, put) = requests[0].clone();
                assert_eq!(
                    scope.namespace_id,
                    ctx.scope().namespace.as_bytes().to_vec()
                );
                assert_eq!(scope.tenant_id, ctx.scope().tenant.as_bytes().to_vec());
                assert_eq!(sync.count(), 0, "the normal port published nothing");
                assert_eq!(ack.counts(), (1, 0));
                assert_eq!(
                    md.marker_on(rt.handle(), &ctx, &put, commit).unwrap(),
                    MarkerState::Committed,
                    "marker_on reads Committed"
                );
                // the E11 row, read independently of the resolver
                let rows = md.e11_rows();
                assert_eq!(rows.len(), 1, "one audit.required row");
                let row = &rows[0];
                assert_eq!(
                    nv_stx_telemetry::audit::decode(&row.data)
                        .unwrap()
                        .event()
                        .event_id,
                    event_id,
                    "the E11 row is the carried event"
                );
                assert_eq!(row.partition, u32::from(partition), "in partition p");
                assert_eq!(row.commit_id, commit.as_bytes().to_vec());
                // the publication's own return (what the two-sync answer's t1_evidence names)
                let at = md.outcomes.lock().unwrap()[0]
                    .audit
                    .expect("the publication's outbox position");
                assert_eq!(
                    (at.partition, at.commit_order),
                    (partition, row.commit_order)
                );
                assert_eq!(
                    resolve_carried(&md, rt.handle(), &ctx, &put, &audit.persisted),
                    Resolved::Committed(vec![(partition, row.commit_order)]),
                    "exactly one event with that ID in partition p, at the E11 row"
                );
            }

            /// S4.12 review M1 (XO): a PUT through the REAL `route_put_with` with the default start's bench port, option
            /// (A) one-sync ON (`object_meta_gate(None, true)`, as serve.rs builds it from `object_meta_one_sync`'s
            /// default), `drive_writers` on, over six real CP-014 pools with the PUT arm's own scopes and plans
            /// (`drive_tests::ec_tests::route_wiring`). Both ports are the REAL publication ([`Outbox`]: `MdPublisher`
            /// over the in-memory store), and a GET engine with the test coder injected reads the object back from the
            /// pools. The body is 1000 bytes (the admission vectors' token range is [0, 1024)) on the record path
            /// (`inline_max = 0`, the B4 profile switch), so it is a one-stripe body.
            /// ALLOW (`ec_layout = "4+2"`): never held and never answered early (published before the answer: no
            /// background publication, no place, no fallback), published once with its stripe: four 250-byte data
            /// records on pools 0..4 and two parity records on pools 4 and 5, one record per pool; one StripeDescriptor
            /// (0x25) row, scheme 0x8001, k 4, m 2, naming the six directory rows' records; each directory row names
            /// the stripe and its member. A GET returns the exact bytes, and again with a data and a parity pool lost.
            /// PRESERVE (the key off, same setup): answered early with one background publication, as before; one plain
            /// record on the home pool, no StripeDescriptor row and no stripe in any directory row; a GET returns the
            /// exact bytes.
            #[test]
            fn s412_m1_a_coded_put_under_the_default_one_sync_start_is_stored_as_k_plus_m() {
                use std::collections::BTreeSet;

                use nv_stx_cp_019_tikv_metadata::record_value::encode_owned;
                use nv_stx_format::stripe::{
                    CODING_SCHEME_SOFTWARE_CAUCHY_PROVISIONAL, decode_stripe_descriptor,
                };
                use nv_stx_metadata::authority::{
                    BucketRecordKey, GuardedTxn, MarkerPut, MetadataAuthority, MetadataScope,
                    NamespaceKey, PolicyStripeKey, ScopePurpose, StripeScope, TxnOptions,
                    commit_placed,
                };
                use nv_stx_metadata::records::policy_state::Versioning;
                use nv_stx_metadata::records::publication::{
                    MarkerOutcome, ObjectVersion, PublicationMarker,
                };
                use nv_stx_metadata::records::record_directory::{
                    RecordDirectoryEntry, StripeDescriptorBody,
                };

                use crate::exec::audit_sealer::run_tests::{Mem, ctx};
                use crate::exec::serve::drive_tests::ec_tests::{
                    bed as six_pools, read_back, route_wiring,
                };
                use crate::exec::tests::bed_view;

                const LEN: usize = 1000;
                let body: Vec<u8> = (0..LEN).map(|i| (i * 131 % 251) as u8).collect();
                let sha = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &body)
                    .as_ref()
                    .to_vec();
                let md5 = vec![0x3D; 16];
                let etag = format!("\"{}\"", "3d".repeat(16)).into_bytes();
                let rt = tokio::runtime::Builder::new_multi_thread()
                    .worker_threads(4)
                    .enable_all()
                    .build()
                    .unwrap();
                let pool = |i: usize| vec![0x90 + i as u8; 16];
                let on = |e: &RecordDirectoryEntry| {
                    assert_eq!(e.placements.len(), 1, "one placement per record");
                    e.placements[0].pool_id.clone()
                };
                let bucket: BucketId = tid(BUCKET);
                // harness: the namespace's NsPolicy stripe 0 and its bucket's record, Active and unversioned (a
                // versioned bucket's PUTs take two-sync at a default start, `bench_ack::catalog_fallback`), in the
                // permit view's store and in the publication's, as the product reads both from one store (the
                // synchronous path's fold builds its view from what the publication read, `FoldedView`)
                let mut record = bed_view::bucket_record(BucketState::Active);
                record.versioning = Versioning::Unversioned as i32;
                let bucket_key = BucketRecordKey { bucket };
                let policy = || {
                    let mut m = bed_view::store(BucketState::Active);
                    let key = bucket_key.encode_in(&ns(A)).unwrap();
                    let value = encode_owned(&ns(A), &key, &record).unwrap();
                    m.insert(key, value);
                    m
                };
                let seed = |md: &Outbox| {
                    let sc = MetadataScope::from_verified(&ctx(), ScopePurpose::ObjectIo).unwrap();
                    let mut t = rt
                        .block_on(md.mem.begin(&sc, TxnOptions::publication(sc.deadline())))
                        .unwrap();
                    let stripe0 = PolicyStripeKey {
                        scope: StripeScope::Namespace,
                        stripe: 0,
                    };
                    t.put(&stripe0, &bed_view::stripe0(4)).unwrap();
                    t.put(&bucket_key, &record).unwrap();
                    rt.block_on(commit_placed(
                        t,
                        MarkerPut::standalone,
                        PublicationMarker {
                            commit_id: raw(0x67).to_vec(),
                            outcome: MarkerOutcome::Committed as i32,
                            bucket_id: bucket.as_bytes().to_vec(),
                            key: Vec::new(),
                            generation: raw(0x67).to_vec(),
                            expires_after_ns: 0,
                        },
                    ))
                    .unwrap();
                };
                for coded in [true, false] {
                    let bed = six_pools(if coded { "m1-ec" } else { "m1-off" });
                    let md = Arc::new(Outbox::default());
                    seed(&md);
                    let ack = crate::exec::bench_ack::object_meta_gate(None, true).unwrap();
                    assert!(ack.one_sync(), "the default start's one-sync arm");
                    let b = BenchPut {
                        ack: Arc::clone(&ack),
                        publisher: Arc::clone(&md) as Arc<dyn BgPublish>,
                        live: None,
                        rt: rt.handle().clone(),
                        #[cfg(feature = "dev-failpoints")]
                        failpoints: Arc::default(),
                    };
                    let mut p = permit(LEN as u64, sha.clone(), md5.clone(), Vec::new());
                    sign_permit(&mut p, &permit_key()).unwrap();
                    let mut s = Script::default();
                    s.inbox.extend([
                        window(&body, crc32c(&body)),
                        ev(Event::StreamEnd(px::StreamEnd {
                            total_len: LEN as u64,
                        })),
                        ev(Event::FinalValidationPermit(p)),
                    ]);
                    // the PUT arm's WARN lines, shown with a refusal
                    let (r, log) = captured_log(|| {
                        serve_bench_wired(
                            &mut s,
                            &*md,
                            Some(b),
                            &rt,
                            RECORD_PATH,
                            policy(),
                            |t| t.declared_len = Some(LEN as u64),
                            |a| {
                                let (store, scope, ec, stripe) =
                                    route_wiring(&bed, &a.ctx, a.placement, coded);
                                assert_eq!(
                                    ec.as_ref().is_some_and(|w| w.coded.is_some()),
                                    coded,
                                    "the arm's EC plan"
                                );
                                Wiring {
                                    store,
                                    scope,
                                    stripe: Some(stripe),
                                    ec,
                                }
                            },
                        )
                    });
                    let c = r.unwrap_or_else(|f| {
                        panic!(
                            "coded {coded}: {:?} {}; log: {log}",
                            f.status,
                            f.error.code()
                        )
                    });
                    let o = committed_put(&c).clone();
                    assert_eq!(o.commit_id, vec![0xC1; 16], "coded {coded}");
                    assert_eq!(o.etag, etag, "coded {coded}");
                    if coded {
                        // published before the answer: no early place, no background publication, no fallback counted
                        assert_eq!(
                            md.outcomes.lock().unwrap().len(),
                            1,
                            "published before the answer"
                        );
                        assert_eq!(ack.pending(bucket), 0, "no early place");
                        assert_eq!(ack.counts(), (0, 0), "no background publication");
                        assert_eq!(ack.fallbacks(), 0, "never eligible for an early answer");
                    } else {
                        assert!(ack.wait_bucket(bucket, READ_BARRIER));
                        assert_eq!(
                            ack.counts(),
                            (1, 0),
                            "answered early and published in the background, as before"
                        );
                        assert_eq!(md.outcomes.lock().unwrap().len(), 1, "published once");
                    }
                    assert_eq!(
                        md.mem.rows_of::<ObjectVersion>().len(),
                        1,
                        "coded {coded}: one version"
                    );
                    let descriptors = md.mem.rows_of::<StripeDescriptorBody>();
                    let entries = md.mem.rows_of::<RecordDirectoryEntry>();
                    if coded {
                        assert_eq!(descriptors.len(), 1, "one StripeDescriptor (0x25) row");
                        let d = decode_stripe_descriptor(descriptors[0].as_bytes()).unwrap();
                        assert_eq!(
                            (d.coding_scheme, d.k, d.m),
                            (CODING_SCHEME_SOFTWARE_CAUCHY_PROVISIONAL, 4, 2)
                        );
                        assert_eq!(d.coding_scheme, 0x8001);
                        assert_eq!(d.stripe_data_length, LEN as u64);
                        assert_eq!(d.fragment_length, 250);
                        assert_eq!(d.members.len(), 6);
                        assert_eq!(entries.len(), 6, "4 data and 2 parity records");
                        let stripes: BTreeSet<Vec<u8>> = entries
                            .iter()
                            .map(|e| {
                                e.stripe
                                    .as_ref()
                                    .expect("every record names its stripe")
                                    .stripe_id
                                    .clone()
                            })
                            .collect();
                        assert_eq!(stripes.len(), 1, "one stripe");
                        let mut members: Vec<(usize, &RecordDirectoryEntry)> = entries
                            .iter()
                            .map(|e| (e.stripe.as_ref().unwrap().member_index as usize, e))
                            .collect();
                        members.sort_unstable_by_key(|(i, _)| *i);
                        assert_eq!(
                            members.iter().map(|(i, _)| *i).collect::<Vec<_>>(),
                            (0..6).collect::<Vec<_>>()
                        );
                        for (i, e) in members {
                            // member i on pool i: data 0..4 on four distinct pools, parity on pools 4 and 5
                            assert_eq!(on(e), pool(i), "member {i}'s pool");
                            assert_eq!(
                                e.record_id,
                                d.members[i].record_id.to_vec(),
                                "the descriptor names member {i}'s record"
                            );
                            if i < 4 {
                                assert_eq!(e.logical_length, 250, "data record {i}");
                            }
                        }
                    } else {
                        assert!(
                            descriptors.is_empty(),
                            "the key off writes no StripeDescriptor"
                        );
                        assert_eq!(entries.len(), 1, "one plain record");
                        assert!(entries[0].stripe.is_none(), "the key off names no stripe");
                        assert_eq!(on(&entries[0]), pool(0), "on the home pool");
                        assert_eq!(entries[0].logical_length, LEN as u64);
                    }
                    // a GET over what the publications committed, from the pools
                    let rows = || {
                        let m = Mem::default();
                        *m.rows.lock().unwrap() = md.mem.rows.lock().unwrap().clone();
                        m
                    };
                    let losses: &[&[usize]] = if coded { &[&[], &[1, 4]] } else { &[&[]] };
                    for lost in losses {
                        let (got, e) = rt.block_on(read_back(&bed, rows(), KEY, LEN as u64, lost));
                        assert!(e.is_none(), "coded {coded}, lost {lost:?}: {e:?}");
                        assert!(
                            got == body,
                            "coded {coded}, lost {lost:?}: {} bytes back, not the PUT's",
                            got.len()
                        );
                    }
                }
            }

            /// S4.32 S9 (DESIGN §3.8, §7 Q11; nv-stx5 rulings 5(a)-(c)): an EC-layout PUT (`ec_layout = "4+2"`, the
            /// coded one-stripe body of `s412_m1_..._is_stored_as_k_plus_m`) under the default one-sync start is
            /// two-sync under `protection.ack_mode = one-sync-holders` and under the default alike: never held, never
            /// answered early (published before the answer: no place, no background publication), no HeldKeyMarker
            /// `0x1D` row and nothing in the held set, stored as its stripe; never counted as the gate-closed fallback.
            #[test]
            fn s432_s9_an_ec_put_is_two_sync_and_writes_no_held_marker_under_every_ack_mode() {
                use nv_stx_cp_019_tikv_metadata::record_value::encode_owned;
                use nv_stx_metadata::authority::{
                    BucketRecordKey, GuardedTxn, MarkerPut, MetadataAuthority, MetadataScope,
                    NamespaceKey, PolicyStripeKey, ScopePurpose, StripeScope, TxnOptions,
                    commit_placed,
                };
                use nv_stx_metadata::catalog::AckMode;
                use nv_stx_metadata::records::held_key_marker::HeldKeyMarker;
                use nv_stx_metadata::records::policy_state::Versioning;
                use nv_stx_metadata::records::publication::{
                    MarkerOutcome, ObjectVersion, PublicationMarker,
                };
                use nv_stx_metadata::records::record_directory::StripeDescriptorBody;

                use crate::exec::audit_sealer::run_tests::ctx;
                use crate::exec::serve::drive_tests::ec_tests::{bed as six_pools, route_wiring};
                use crate::exec::tests::bed_view;

                const LEN: usize = 1000;
                let body: Vec<u8> = (0..LEN).map(|i| (i * 131 % 251) as u8).collect();
                let sha = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &body)
                    .as_ref()
                    .to_vec();
                let md5 = vec![0x3D; 16];
                let rt = tokio::runtime::Builder::new_multi_thread()
                    .worker_threads(4)
                    .enable_all()
                    .build()
                    .unwrap();
                let bucket: BucketId = tid(BUCKET);
                // harness: the namespace's NsPolicy stripe 0 and its unversioned, Active bucket record in both stores
                let mut record = bed_view::bucket_record(BucketState::Active);
                record.versioning = Versioning::Unversioned as i32;
                let bucket_key = BucketRecordKey { bucket };
                let policy = || {
                    let mut m = bed_view::store(BucketState::Active);
                    let key = bucket_key.encode_in(&ns(A)).unwrap();
                    let value = encode_owned(&ns(A), &key, &record).unwrap();
                    m.insert(key, value);
                    m
                };
                let seed = |md: &Outbox| {
                    let sc = MetadataScope::from_verified(&ctx(), ScopePurpose::ObjectIo).unwrap();
                    let mut t = rt
                        .block_on(md.mem.begin(&sc, TxnOptions::publication(sc.deadline())))
                        .unwrap();
                    let stripe0 = PolicyStripeKey {
                        scope: StripeScope::Namespace,
                        stripe: 0,
                    };
                    t.put(&stripe0, &bed_view::stripe0(4)).unwrap();
                    t.put(&bucket_key, &record).unwrap();
                    rt.block_on(commit_placed(
                        t,
                        MarkerPut::standalone,
                        PublicationMarker {
                            commit_id: raw(0x67).to_vec(),
                            outcome: MarkerOutcome::Committed as i32,
                            bucket_id: bucket.as_bytes().to_vec(),
                            key: Vec::new(),
                            generation: raw(0x67).to_vec(),
                            expires_after_ns: 0,
                        },
                    ))
                    .unwrap();
                };
                for mode in [AckMode::OneSyncHolders, AckMode::TwoSync] {
                    let bed = six_pools(&format!("s9-ec-{}", mode.as_str()));
                    let md = Arc::new(Outbox::default());
                    seed(&md);
                    let ack = crate::exec::bench_ack::object_meta_gate(None, true).unwrap();
                    assert!(ack.one_sync(), "the default start's one-sync arm");
                    // bound copies too: EC wins over the gate-closed fallback (never counted as it)
                    ack.set_bound_copies(true);
                    let b = BenchPut {
                        ack: Arc::clone(&ack),
                        publisher: Arc::clone(&md) as Arc<dyn BgPublish>,
                        live: None,
                        rt: rt.handle().clone(),
                        #[cfg(feature = "dev-failpoints")]
                        failpoints: Arc::default(),
                    };
                    let mut p = permit(LEN as u64, sha.clone(), md5.clone(), Vec::new());
                    sign_permit(&mut p, &permit_key()).unwrap();
                    let mut s = Script::default();
                    s.inbox.extend([
                        window(&body, crc32c(&body)),
                        ev(Event::StreamEnd(px::StreamEnd {
                            total_len: LEN as u64,
                        })),
                        ev(Event::FinalValidationPermit(p)),
                    ]);
                    let (r, log) = captured_log(|| {
                        ack.set_ack_mode(mode);
                        serve_bench_wired(
                            &mut s,
                            &*md,
                            Some(b),
                            &rt,
                            RECORD_PATH,
                            policy(),
                            |t| t.declared_len = Some(LEN as u64),
                            |a| {
                                let (store, scope, ec, stripe) =
                                    route_wiring(&bed, &a.ctx, a.placement, true);
                                assert!(
                                    ec.as_ref().is_some_and(|w| w.coded.is_some()),
                                    "the arm's EC plan"
                                );
                                Wiring {
                                    store,
                                    scope,
                                    stripe: Some(stripe),
                                    ec,
                                }
                            },
                        )
                    });
                    let m = mode.as_str();
                    let c = r.unwrap_or_else(|f| {
                        panic!("{m}: {:?} {}; log: {log}", f.status, f.error.code())
                    });
                    assert_eq!(committed_put(&c).commit_id, vec![0xC1; 16], "{m}");
                    assert_eq!(
                        md.outcomes.lock().unwrap().len(),
                        1,
                        "{m}: published before the answer"
                    );
                    assert_eq!(ack.pending(bucket), 0, "{m}: no early place");
                    assert_eq!(ack.counts(), (0, 0), "{m}: no background publication");
                    assert_eq!(
                        ack.fallbacks(),
                        0,
                        "{m}: never eligible for an early answer"
                    );
                    assert!(ack.held.is_empty(), "{m}: nothing held");
                    assert!(
                        md.mem.rows_of::<HeldKeyMarker>().is_empty(),
                        "{m}: no HeldKeyMarker 0x1D row"
                    );
                    assert_eq!(
                        ack.ack_mode_two_sync_count(),
                        0,
                        "{m}: an EC write is not the gate-closed fallback"
                    );
                    // the only ERROR is the change to one-sync-holders's own line, none from the EC write
                    let errors = usize::from(mode == AckMode::OneSyncHolders);
                    assert_eq!(log.matches("ERROR").count(), errors, "{m}: {log}");
                    assert_eq!(
                        md.mem.rows_of::<ObjectVersion>().len(),
                        1,
                        "{m}: one version"
                    );
                    assert_eq!(
                        md.mem.rows_of::<StripeDescriptorBody>().len(),
                        1,
                        "{m}: stored as its stripe (EC)"
                    );
                }
            }

            /// q79 C7 (XO ruling of 13 November 2026: paged two-sync parts reachable from S3). ALLOW: an UploadPart of 63
            /// records (1,000 bytes in 16-byte records: four leaf pages of 16, 16, 16 and 15; paging is by record count,
            /// and the fixture's oracle-signed stage token binds [0, 1024), so the 128 MiB shape is the C9 bed run's)
            /// through the REAL `route_put_with` (exec admit, permit, the two-sync part commit through the REAL
            /// `MdPublisher` over the in-memory store) on six real CP-014 pools is answered `PartStaged` only once its
            /// part row is committed. The pools are then reopened from disk (a restart after
            /// the ack: nothing in memory survives but the metadata store), the upload is completed over that part, and
            /// the object's GET reads the part back byte for byte (oracle: the body itself). DENY (the leaf bound): a
            /// part whose leaves would not fit one Interior root is refused at accept with `ERR_UNSUPPORTED` before any
            /// byte; PRESERVE: one at the bound is accepted.
            #[test]
            fn c7_a_paged_two_sync_part_round_trips_through_complete_and_get_after_a_restart() {
                use nv_stx_cp_019_tikv_metadata::record_value::encode_owned;
                use nv_stx_metadata::authority::{
                    BucketRecordKey, GuardedTxn, MarkerPut, MetadataAuthority, MetadataScope,
                    NamespaceKey, PolicyStripeKey, ScopePurpose, StripeScope, TxnOptions,
                    commit_placed,
                };
                use nv_stx_metadata::records::multipart::{MultipartPart, UploadState};
                use nv_stx_metadata::records::policy_state::Versioning;
                use nv_stx_metadata::records::publication::{MarkerOutcome, PublicationMarker};
                use nv_stx_object_io::pipeline::multipart::{
                    CompleteAudit, CompleteRequest, ListedPart, UploadRequest, complete_upload,
                    create_upload,
                };

                use crate::exec::audit_sealer::run_tests::{Mem, ctx};
                use crate::exec::serve::drive_tests::ec_tests::{
                    bed as six_pools, read_back, route_wiring,
                };
                use crate::exec::tests::bed_view;

                const LEN: usize = 1000;
                const WINDOW: usize = 256;
                let body: Vec<u8> = (0..LEN).map(|i| ((i % 251) ^ (i >> 20)) as u8).collect();
                let sha = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &body)
                    .as_ref()
                    .to_vec();
                let rt = tokio::runtime::Builder::new_multi_thread()
                    .worker_threads(4)
                    .enable_all()
                    .build()
                    .unwrap();
                let bucket: BucketId = tid(BUCKET);
                let key = nv_stx_types::name::ObjectKey::from_wire_bytes(KEY).unwrap();
                let mut record = bed_view::bucket_record(BucketState::Active);
                record.versioning = Versioning::Unversioned as i32;
                let bucket_key = BucketRecordKey { bucket };
                let mut policy = bed_view::store(BucketState::Active);
                {
                    let k = bucket_key.encode_in(&ns(A)).unwrap();
                    let v = encode_owned(&ns(A), &k, &record).unwrap();
                    policy.insert(k, v);
                }
                bed_view::with_upload(&mut policy, UploadState::Initiated, 0);
                // the metadata store: the bucket (unversioned, Active) and its initiated upload, as CreateBucket and
                // CreateMultipartUpload write them
                let mem = Mem::default();
                let c = ctx();
                {
                    let sc = MetadataScope::from_verified(&c, ScopePurpose::ObjectIo).unwrap();
                    let mut t = rt
                        .block_on(mem.begin(&sc, TxnOptions::publication(sc.deadline())))
                        .unwrap();
                    let stripe0 = PolicyStripeKey {
                        scope: StripeScope::Namespace,
                        stripe: 0,
                    };
                    t.put(&stripe0, &bed_view::stripe0(4)).unwrap();
                    t.put(&bucket_key, &record).unwrap();
                    rt.block_on(commit_placed(
                        t,
                        MarkerPut::standalone,
                        PublicationMarker {
                            commit_id: raw(0x67).to_vec(),
                            outcome: MarkerOutcome::Committed as i32,
                            bucket_id: bucket.as_bytes().to_vec(),
                            key: Vec::new(),
                            generation: raw(0x67).to_vec(),
                            expires_after_ns: 0,
                        },
                    ))
                    .unwrap();
                }
                rt.block_on(create_upload(
                    &mem,
                    &UploadRequest {
                        ctx: &c,
                        bucket,
                        key: &key,
                        upload_id: nv_stx_types::id::UploadId::from_bytes(raw(UPLOAD)).unwrap(),
                        generation: InternalGenerationId::from_bytes(raw(0x71)).unwrap(),
                        commit_id: tid(0x72),
                        now_ns: 1,
                        placement_generation: 1,
                        checksum_alg: 0,
                        handoff_event_id: tid(0x74),
                        versioning: None,
                        retention_time: None,
                    },
                ))
                .expect("harness: the upload is Initiated");
                // the part through the exec PUT arm, two-sync (no bench start)
                let bed = six_pools("c7-paged-part");
                let stand_ins = bed_view::fixture();
                let reads = ExecReads::new(policy, &stand_ins);
                let mut fx = Fx::from(spec());
                let g = reserve_write(&mut fx, A, 1);
                let env = part_with(A, "token-part-stage-a", Some(LEN as u64), g);
                let a = admitted(fx.admit(&env, fx.at(1)));
                let (set, home, _, _) = route_wiring(&bed, &a.ctx, 1, false);
                let mut p = permit(LEN as u64, sha, vec![0x3D; 16], Vec::new());
                p.target = Some(px::PermitTarget {
                    kind: Some(px::permit_target::Kind::Part(px::PermitPart {
                        commit_id: vec![0xC1; 16],
                        upload_id: raw(UPLOAD).to_vec(),
                        part_number: 2,
                        generation: raw(GEN).to_vec(),
                    })),
                });
                sign_permit(&mut p, &permit_key()).unwrap();
                let mut s = Script::default();
                for (i, w) in body.chunks(WINDOW).enumerate() {
                    s.inbox.push_back(ev(Event::WindowPosted(px::WindowPosted {
                        seq: i as u32,
                        logical_offset: (i * WINDOW) as u64,
                        len: w.len() as u32,
                        window: w.to_vec(),
                        crc32c: nv_stx_format::crc32c::crc32c(w),
                    })));
                }
                s.inbox.extend([
                    ev(Event::StreamEnd(px::StreamEnd {
                        total_len: LEN as u64,
                    })),
                    ev(Event::FinalValidationPermit(p)),
                ]);
                let publisher = crate::exec::route_put::MdPublisher(
                    &mem,
                    None,
                    None,
                    None,
                    None,
                    None,
                    nv_stx_kernel::resources::metering::Metering::Disabled,
                );
                let meters = PutMeters::default();
                let (done, log) = captured_log(|| {
                    route_put_with(
                        PutArgs {
                            session: &fx.s,
                            admitted: a,
                            lb: lb_peer(),
                            lb_admission: lb_service().admission,
                            reads: &reads,
                            store: set,
                            scope: home,
                            reclaim: None,
                            stripe: None,
                            ec: None,
                            publisher: &publisher,
                            rt: rt.handle(),
                            keys: &KeyProviderHandle::Absent,
                            meters: &meters,
                            live: None,
                            limits: EngineLimits {
                                record_size: 16,
                                ..RECORD_PATH
                            },
                            quota_ceilings: &QuotaCeilingCache::default(),
                            bench: None,
                            stamp: crate::stamp::tests::ANY,
                            early_windows: 0,
                            pre_publish: None,
                            put_inspect: None,
                            part_ready: None,
                            prior: Vec::new(),
                            hook_audit: None,
                            put_zero_copy: false,
                            cross_server: None,
                        },
                        &mut s,
                        Seq(0xC1),
                    )
                });
                let done = done
                    .unwrap_or_else(|f| panic!("{:?} {}; log: {log}", f.status, f.error.code()));
                let Some(px::outcome::Kind::PartStaged(staged)) =
                    done.outcome.as_ref().and_then(|o| o.kind.as_ref())
                else {
                    panic!("not PartStaged: {done:?}");
                };
                assert_eq!(staged.part_number, 2);
                let pages =
                    mem.rows_of::<nv_stx_metadata::records::record_directory::ManifestPageBody>();
                assert_eq!(pages.len(), 5, "four leaf pages and the Interior root");
                // answered after its commit: the part row is there when the answer is
                assert_eq!(
                    mem.rows_of::<MultipartPart>().len(),
                    1,
                    "the part row committed"
                );
                // a restart after the ack: the pools as they are on disk
                let bed = bed.reopen();
                let generation = InternalGenerationId::from_bytes(raw(0x75)).unwrap();
                let parts = [ListedPart {
                    part_number: 2,
                    etag: &staged.etag,
                    checksum_alg: 0,
                    checksum: &[],
                }];
                let out = rt
                    .block_on(complete_upload(
                        &mem,
                        &CompleteRequest {
                            expected_head: None,
                            if_none_match_any: false,
                            ctx: &c,
                            bucket,
                            key: &key,
                            upload_id: nv_stx_types::id::UploadId::from_bytes(raw(UPLOAD)).unwrap(),
                            generation,
                            commit_id: tid(0x76),
                            manifest_id: tid(0x77),
                            parts: &parts,
                            committed_at_ns: 2,
                            placement_generation: 1,
                            handoff_event_id: tid(0x78),
                            committed_event_id: None,
                            audit: CompleteAudit {
                                audit_event_id: tid(0x79),
                                outbox_event_id: tid(0x7A),
                            },
                            metadata: None,
                            gated: None,
                            gate: None,
                            release: None,
                            versioning: None,
                            retention_time: None,
                            metered: false,
                        },
                    ))
                    .expect("the Complete over the paged part commits");
                assert_eq!(out.logical_length, LEN as u64);
                let rows = Mem::default();
                *rows.rows.lock().unwrap() = mem.rows.lock().unwrap().clone();
                let (got, e) = rt.block_on(read_back(&bed, rows, KEY, LEN as u64, &[]));
                assert!(e.is_none(), "{e:?}");
                assert!(got == body, "{} bytes back, not the part's", got.len());
                // DENY / PRESERVE: the leaf bound accept applies (16-byte records: one leaf per 256 bytes); the
                // fixture's tokens bind [0, 1024), so it is asked directly
                use crate::exec::put::part_leaves_admitted;
                let limits = EngineLimits {
                    record_size: 16,
                    ..RECORD_PATH
                };
                let bound = (nv_stx_object_io::pipeline::publication::MAX_PART_LEAVES * 256) as u64;
                assert!(part_leaves_admitted(bound, &limits), "at the bound");
                assert!(!part_leaves_admitted(bound + 1, &limits), "past the bound");
                assert!(
                    part_leaves_admitted(5 << 30, &EngineLimits::DEFAULT),
                    "S3's 5 GiB part at the product's record size"
                );
            }

            /// EC-PLAIN-CASE (Rob q125): a 1000-byte PutObject (the admission vectors' stage token binds [0, 1024))
            /// through the REAL `route_put_with` at the default one-sync start, set up as
            /// `s412_m1_a_coded_put_under_the_default_one_sync_start_is_stored_as_k_plus_m` sets it up (bucket
            /// unversioned and Active, REAL publication `Outbox`), with `limits`, wired by `wire`. Its background
            /// publication, if any, is waited for. The answer and the metadata store.
            fn ec_plain_route_put<'w, St: EncodedStore>(
                rt: &tokio::runtime::Runtime,
                body: &[u8],
                limits: EngineLimits,
                wire: impl FnOnce(&crate::exec::Admitted) -> Wiring<'w, St>,
            ) -> (Result<px::Completed, PutFailure>, Arc<Outbox>) {
                ec_plain_route_put_keyed(rt, body, limits, None, wire)
            }

            /// [`ec_plain_route_put`] through [`serve_bench_keyed`] with `keyed` (S4.12b C2b-2).
            fn ec_plain_route_put_keyed<'w, St: EncodedStore>(
                rt: &tokio::runtime::Runtime,
                body: &[u8],
                limits: EngineLimits,
                keyed: Option<Keyed<'_>>,
                wire: impl FnOnce(&crate::exec::Admitted) -> Wiring<'w, St>,
            ) -> (Result<px::Completed, PutFailure>, Arc<Outbox>) {
                ec_plain_route_put_crossed(rt, body, limits, keyed, wire, None)
            }

            /// S4.32 S5 part 2: [`ec_plain_route_put_keyed`] whose W1 pin reads `cross`.
            fn ec_plain_route_put_crossed<'w, St: EncodedStore>(
                rt: &tokio::runtime::Runtime,
                body: &[u8],
                limits: EngineLimits,
                keyed: Option<Keyed<'_>>,
                wire: impl FnOnce(&crate::exec::Admitted) -> Wiring<'w, St>,
                cross: Option<&dyn crate::exec::cross_server::W1Source>,
            ) -> (Result<px::Completed, PutFailure>, Arc<Outbox>) {
                let ack = crate::exec::bench_ack::object_meta_gate(None, true).unwrap();
                ec_plain_route_put_acked(rt, body, limits, keyed, wire, cross, ack)
            }

            /// [`ec_plain_route_put_crossed`] under the start's `ack` (S4.32 S5 part 3: its ack mode and gate set by the
            /// test).
            fn ec_plain_route_put_acked<'w, St: EncodedStore>(
                rt: &tokio::runtime::Runtime,
                body: &[u8],
                limits: EngineLimits,
                keyed: Option<Keyed<'_>>,
                wire: impl FnOnce(&crate::exec::Admitted) -> Wiring<'w, St>,
                cross: Option<&dyn crate::exec::cross_server::W1Source>,
                ack: Arc<crate::exec::bench_ack::BenchAck>,
            ) -> (Result<px::Completed, PutFailure>, Arc<Outbox>) {
                use nv_stx_cp_019_tikv_metadata::record_value::encode_owned;
                use nv_stx_metadata::authority::{
                    BucketRecordKey, GuardedTxn, MarkerPut, MetadataAuthority, MetadataScope,
                    NamespaceKey, PolicyStripeKey, ScopePurpose, StripeScope, TxnOptions,
                    commit_placed,
                };
                use nv_stx_metadata::records::policy_state::Versioning;
                use nv_stx_metadata::records::publication::{MarkerOutcome, PublicationMarker};

                use crate::exec::audit_sealer::run_tests::ctx;
                use crate::exec::tests::bed_view;

                let len = body.len();
                let sha = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, body)
                    .as_ref()
                    .to_vec();
                let bucket: BucketId = tid(BUCKET);
                let mut record = bed_view::bucket_record(BucketState::Active);
                record.versioning = Versioning::Unversioned as i32;
                let bucket_key = BucketRecordKey { bucket };
                let mut policy = bed_view::store(BucketState::Active);
                {
                    let key = bucket_key.encode_in(&ns(A)).unwrap();
                    let value = encode_owned(&ns(A), &key, &record).unwrap();
                    policy.insert(key, value);
                }
                let md = Arc::new(Outbox::default());
                {
                    let sc = MetadataScope::from_verified(&ctx(), ScopePurpose::ObjectIo).unwrap();
                    let mut t = rt
                        .block_on(md.mem.begin(&sc, TxnOptions::publication(sc.deadline())))
                        .unwrap();
                    let stripe0 = PolicyStripeKey {
                        scope: StripeScope::Namespace,
                        stripe: 0,
                    };
                    t.put(&stripe0, &bed_view::stripe0(4)).unwrap();
                    t.put(&bucket_key, &record).unwrap();
                    rt.block_on(commit_placed(
                        t,
                        MarkerPut::standalone,
                        PublicationMarker {
                            commit_id: raw(0x67).to_vec(),
                            outcome: MarkerOutcome::Committed as i32,
                            bucket_id: bucket.as_bytes().to_vec(),
                            key: Vec::new(),
                            generation: raw(0x67).to_vec(),
                            expires_after_ns: 0,
                        },
                    ))
                    .unwrap();
                }
                let b = BenchPut {
                    ack: Arc::clone(&ack),
                    publisher: Arc::clone(&md) as Arc<dyn BgPublish>,
                    live: None,
                    rt: rt.handle().clone(),
                    #[cfg(feature = "dev-failpoints")]
                    failpoints: Arc::default(),
                };
                let mut p = permit(len as u64, sha, vec![0x3D; 16], Vec::new());
                sign_permit(&mut p, &permit_key()).unwrap();
                let mut s = Script::default();
                s.inbox.extend([
                    window(body, crc32c(body)),
                    ev(Event::StreamEnd(px::StreamEnd {
                        total_len: len as u64,
                    })),
                    ev(Event::FinalValidationPermit(p)),
                ]);
                let r = serve_bench_crossed(
                    &mut s,
                    &*md,
                    Some(b),
                    rt,
                    limits,
                    policy,
                    |t| t.declared_len = Some(len as u64),
                    keyed,
                    wire,
                    (0xC1, GEN),
                    cross,
                );
                if r.is_ok() {
                    // a PUT answered before its publication is published by now (none under the EC layout)
                    ack.wait_bucket(bucket, READ_BARRIER);
                }
                (r, md)
            }

            /// The EC wiring of `ec`, with what the decision needs checked: the stripe built (`coded`) or not.
            fn wiring_coded(ec: &Option<crate::exec::ec::EcWiring<'_>>) -> bool {
                ec.as_ref().is_some_and(|w| w.coded.is_some())
            }

            /// S4.12b A1 through the REAL `route_put_with` (`exec::ec::limits` -> `ec_limits`) on six real CP-014 pools
            /// with the PUT arm's own wiring, at a scaled record size: a 1000-byte body with `record_size = 200` is
            /// more than one stripe (`ceil(1000 / 4) = 250 > 200`; before A1 it was `MultiStripe` and 3 copies) and is
            /// now coded as 2 stripes of the even cut (8 records of 125 bytes): 2 StripeDescriptor rows, 8 data and 4
            /// parity records, one placement each, two records per pool by CP-014's scan, one copy of its bytes on
            /// disk, read back whole and with its first data record's pool lost.
            #[test]
            fn s412b_a1_route_two_stripes_at_a_scaled_record_size() {
                use crate::exec::serve::drive_tests::ec_tests::{
                    bed as six_pools, ec_plain_body, ec_plain_measure, route_wiring,
                };
                let rt = tokio::runtime::Builder::new_multi_thread()
                    .worker_threads(4)
                    .enable_all()
                    .build()
                    .unwrap();
                let body = ec_plain_body(1000, 0xA11C_E5ED_0000_00A2);
                let bed = six_pools("s412b-a1-route");
                let (r, md) = ec_plain_route_put(
                    &rt,
                    &body,
                    EngineLimits {
                        record_size: 200,
                        ..RECORD_PATH
                    },
                    |a| {
                        let (store, scope, ec, stripe) =
                            route_wiring(&bed, &a.ctx, a.placement, true);
                        Wiring {
                            store,
                            scope,
                            stripe: Some(stripe),
                            ec,
                        }
                    },
                );
                r.expect("acknowledged");
                let m = rt.block_on(ec_plain_measure(&bed, &md.mem, KEY, &body));
                assert!(m.coded && m.descriptors == 2, "two stripes: {m:?}");
                assert_eq!((m.data, m.parity), (8, 4), "{m:?}");
                assert!(
                    m.placements.iter().all(|p| p.len() == 1),
                    "no copies: {m:?}"
                );
                assert_eq!(
                    m.scanned,
                    vec![2; 6],
                    "one record per pool per stripe: {m:?}"
                );
                assert_eq!(m.copies, 1, "one copy of its bytes on disk: {m:?}");
                assert_eq!(m.get, "ok", "{m:?}");
                assert!(m.lost.iter().all(|(_, got)| got == "ok"), "{m:?}");
            }

            /// S4.12b C2b-2 (XO M3), the product wiring against a real `nv-stx-kms serve` (`cp011_e2e`'s bed, its
            /// `manifest-auth` genesis pinned to namespace A): the host's ONE authenticator,
            /// `stripe_auth::for_keys(&keys)` over the bed's `Present` provider, reaches the PUT through the REAL
            /// `exec::ec::wiring` (`EcWiring.auth`) and the REAL `route_put_with` (`PutArgs.keys` the same provider, so
            /// `cp011::sealer_for` seals), and the GET engine as `ExecHost` injects it (`set_descriptor_auth`, CP-011's
            /// opener). The 1000-byte PUT of an encrypted bucket (0x0202, the bed's BEP and security domain) of a
            /// StorageFormatVersion 2 namespace on six CP-014 pools with CP-011's representations, at
            /// `record_size = 250`, is exactly one 4+2 stripe and is acknowledged.
            /// ALLOW (tagged): its one StripeDescriptor row is v2, tagged under the bed's manifest-auth working key
            /// (`working_id=` of bed.txt, version 1), and verifies under the authenticator; its 4 data records are
            /// sealed (0x0202), its 2 parity records raw. ALLOW (GET): a GET with the authenticator reads the body back
            /// byte-identical. DENY: the same stored object read by a GET engine without an authenticator (as
            /// `ExecHost` runs with no key provider) is refused `IO_INTEGRITY_FAILURE` before any byte.
            #[cfg(feature = "provider-cp-011")]
            #[test]
            fn c2b2_product_wiring_a_coded_sealed_put_is_tagged_and_a_get_verifies_with_the_kms_authenticator()
             {
                use nv_stx_format::ec_fragment::STORAGE_FORMAT_V2;
                use nv_stx_format::stripe::decode_stripe_descriptor_authenticated;
                use nv_stx_metadata::records::record_directory::{
                    RecordDirectoryEntry, StripeDescriptorBody,
                };
                use nv_stx_object_io::pipeline::get::{GetError, Integrity};
                use nv_stx_object_io::pipeline::seal::RecordOpener;
                use nv_stx_object_io::pipeline::stripe_auth::check_descriptor;
                use nv_stx_types::context::{BucketEncryptionSummary, EncryptionSummary};

                use crate::exec::audit_sealer::run_tests::{Mem, ctx_for_format};
                use crate::exec::serve::drive_tests::cp011_e2e::start_bed_with;
                use crate::exec::serve::drive_tests::ec_tests::{
                    bed_with_repr, ec_plain_body, read_back_as, route_wiring_auth,
                };

                let (kms, f) = start_bed_with(Some("manifest-auth"), Some(ns(A)));
                let auth = crate::stripe_auth::for_keys(&f.keys)
                    .expect("a Present provider builds the authenticator");
                let working = f
                    .working_id
                    .expect("harness: a manifest-auth bed names its working key");
                let enc = BucketEncryptionSummary {
                    id: f.bep,
                    mode: EncryptionSummary::encrypted(crate::cp011::SUITE).unwrap(),
                    security_domain: f.security_domain,
                };
                let mut bucket = bucket_ctx(BUCKET);
                bucket.encryption = enc;
                let rt = tokio::runtime::Builder::new_multi_thread()
                    .worker_threads(4)
                    .enable_all()
                    .build()
                    .unwrap();
                let body = ec_plain_body(1000, 0xC2B2_0000_5EA1_ED42);
                let bed = bed_with_repr("c2b2-route", Arc::new(crate::cp011::Cp011Repr));
                let (r, md) = ec_plain_route_put_keyed(
                    &rt,
                    &body,
                    EngineLimits {
                        record_size: 250,
                        ..RECORD_PATH
                    },
                    Some(Keyed {
                        keys: &f.keys,
                        bucket,
                        storage_format: STORAGE_FORMAT_V2,
                    }),
                    |a| {
                        let (store, scope, ec, stripe) =
                            route_wiring_auth(&bed, &a.ctx, a.placement, true, Some(&auth));
                        Wiring {
                            store,
                            scope,
                            stripe: Some(stripe),
                            ec,
                        }
                    },
                );
                r.expect("acknowledged");

                // ALLOW (tagged): one stripe, its descriptor v2 under the bed's working key, verified by the authenticator
                let descriptors = md.mem.rows_of::<StripeDescriptorBody>();
                assert_eq!(descriptors.len(), 1, "exactly one 4+2 stripe");
                for row in &descriptors {
                    let (d, tag) = decode_stripe_descriptor_authenticated(row.as_bytes()).unwrap();
                    let tag = tag.expect("a sealed stripe's descriptor is v2");
                    assert_eq!((d.k, d.m), (4, 2), "coded 4+2");
                    assert_eq!(
                        (tag.key.key_id, tag.key.key_version),
                        (working, 1),
                        "tagged under the domain's manifest-auth working key, version 1"
                    );
                    assert_eq!(
                        check_descriptor(row.as_bytes(), true, Some(&*auth)).ok(),
                        Some(d),
                        "the tag verifies under the host's authenticator"
                    );
                }
                let entries = md.mem.rows_of::<RecordDirectoryEntry>();
                assert_eq!(entries.len(), 6, "4 data and 2 parity records");
                for e in &entries {
                    let i = e
                        .stripe
                        .as_ref()
                        .map(|s| s.member_index)
                        .expect("every record names the stripe");
                    let code = e
                        .representation
                        .as_ref()
                        .and_then(|r| r.encryption.as_ref())
                        .map(|t| t.code);
                    let want = if i < 4 { 0x0202 } else { 0x0201 };
                    assert_eq!(code, Some(want), "member {i}: data sealed, parity raw");
                }

                let rows = || {
                    let m = Mem::default();
                    *m.rows.lock().unwrap() = md.mem.rows.lock().unwrap().clone();
                    m
                };
                let get_ctx = ctx_for_format(ns(A), enc, STORAGE_FORMAT_V2);
                let opener = || {
                    Some(Arc::new(crate::cp011::Cp011Opener::new(f.keys.clone()))
                        as Arc<dyn RecordOpener>)
                };
                // ALLOW (GET): the host's authenticator verifies the tag; the body reads back byte-identical
                let (got, e) = rt.block_on(read_back_as(
                    &bed,
                    rows(),
                    Arc::clone(&get_ctx),
                    (KEY, body.len() as u64),
                    opener(),
                    Some(Arc::clone(&auth)),
                ));
                assert!(e.is_none(), "{e:?}");
                assert!(got == body, "{} bytes back, not the PUT's", got.len());
                // DENY: no authenticator, the sealed stripe's tag cannot be checked: refused before any byte
                let (got, e) = rt.block_on(read_back_as(
                    &bed,
                    rows(),
                    get_ctx,
                    (KEY, body.len() as u64),
                    opener(),
                    None,
                ));
                assert!(got.is_empty(), "{} bytes handed out", got.len());
                let e = e.expect("a GET without an authenticator is refused");
                assert!(matches!(e, GetError::Integrity(Integrity::Stripe)), "{e:?}");
                assert_eq!(e.into_error().code(), io::IO_INTEGRITY_FAILURE);
                drop(kms);
            }

            /// EC-PLAIN-CASE (a), a body over one page, through the REAL `route_put_with` (`exec::ec::limits` ->
            /// `ec_limits`) on six real CP-014 pools with the PUT arm's own wiring (`route_wiring`, stripe built), at a
            /// scaled record size: the 1000-byte body is cut with `record_size = 50` into 5 stripes of 4, 20 records,
            /// over the page's 16 (at the 4 MiB default: a body over 64 MiB), so the PUT takes the stream lane and is
            /// published in 2 chunks. S4.12b A2 (expectation changed by design: before A2 this was `MultiStripe`,
            /// acknowledged as 3 full copies of each record on pools 0, 1 and 2): ALLOW and GET-LOSS, coded as 5 stripes,
            /// 5 StripeDescriptor rows, 20 data and 10 parity records with one placement each, five records per pool by
            /// CP-014's scan, one copy of its bytes on disk, read back whole and with its first data record's pool
            /// lost.
            #[test]
            fn ec_plain_case_a_route_multistripe() {
                use crate::exec::serve::drive_tests::ec_tests::{
                    bed as six_pools, ec_plain_body, ec_plain_measure, route_wiring,
                };
                let rt = tokio::runtime::Builder::new_multi_thread()
                    .worker_threads(4)
                    .enable_all()
                    .build()
                    .unwrap();
                let body = ec_plain_body(1000, 0xA11C_E5ED_0000_00A1);
                let limits = EngineLimits {
                    record_size: 50,
                    ..RECORD_PATH
                };
                assert_eq!(
                    nv_stx_object_io::pipeline::ec::ec_limits(1000, 4, &limits)
                        .map(|l| l.record_size),
                    Ok(50),
                    "harness: 20 records, more than one page"
                );
                let bed = six_pools("ecp-a-route");
                let mut plan_built = false;
                let (r, md) = ec_plain_route_put(&rt, &body, limits, |a| {
                    let (store, scope, ec, stripe) = route_wiring(&bed, &a.ctx, a.placement, true);
                    plan_built = wiring_coded(&ec);
                    Wiring {
                        store,
                        scope,
                        stripe: Some(stripe),
                        ec,
                    }
                });
                assert!(plan_built, "harness: the arm built the stripe");
                r.expect("acknowledged");
                let m = rt.block_on(ec_plain_measure(&bed, &md.mem, KEY, &body));
                assert!(m.coded && m.descriptors == 5, "five stripes: {m:?}");
                assert_eq!((m.data, m.parity), (20, 10), "{m:?}");
                assert!(
                    m.placements.iter().all(|p| p.len() == 1),
                    "no copies: {m:?}"
                );
                assert_eq!(
                    m.scanned,
                    vec![5; 6],
                    "one record per pool per stripe: {m:?}"
                );
                assert_eq!(m.copies, 1, "one copy of its bytes on disk: {m:?}");
                assert_eq!(m.get, "ok", "{m:?}");
                assert!(m.lost.iter().all(|(_, got)| got == "ok"), "{m:?}");
            }

            /// EC-PLAIN-CASE control (the oracle's own check, unchanged by Rob q125): the same route, wiring and
            /// measurement as (a) and (d) on six pools that all take the writes, at the record path, with the 1000-byte
            /// body `s412_m1` asserts is coded 4+2: coded, 4 data and 2 parity records, one placement each on six
            /// distinct pools, one record per pool by CP-014's scan, read back with the pool of its first data record
            /// lost. If it does not read so, the measurement is wrong, not the cases.
            #[test]
            fn ec_plain_case_control_route_coded() {
                use crate::exec::serve::drive_tests::ec_tests::{
                    bed as six_pools, ec_plain_body, ec_plain_measure, route_wiring,
                };
                let rt = tokio::runtime::Builder::new_multi_thread()
                    .worker_threads(4)
                    .enable_all()
                    .build()
                    .unwrap();
                let body = ec_plain_body(1000, 0xA11C_E5ED_0000_00C0);
                let bed = six_pools("ecp-control");
                let (r, md) = ec_plain_route_put(&rt, &body, RECORD_PATH, |a| {
                    let (store, scope, ec, stripe) = route_wiring(&bed, &a.ctx, a.placement, true);
                    Wiring {
                        store,
                        scope,
                        stripe: Some(stripe),
                        ec,
                    }
                });
                r.expect("acknowledged");
                let m = rt.block_on(ec_plain_measure(&bed, &md.mem, KEY, &body));
                assert!(m.coded && m.descriptors == 1, "coded: {m:?}");
                assert_eq!((m.data, m.parity), (4, 2), "{m:?}");
                assert!(m.placements.iter().all(|p| p.len() == 1), "{m:?}");
                assert_eq!(m.scanned, vec![1; 6], "one record per pool: {m:?}");
                assert_eq!(m.get, "ok", "{m:?}");
                assert_eq!(m.lost.len(), 1, "{m:?}");
                assert_eq!(
                    m.lost[0].1, "ok",
                    "its first data record's pool lost: {m:?}"
                );
            }

            /// S4.12 D1 oracle of an object `body` (1000 bytes) the route acknowledged on `bed`, `n` of whose pools (0..n)
            /// took the namespace's writes: coded as ONE `k' + 2` stripe with `k' = n - 2`, never copied. The decoded
            /// StripeDescriptor (`0x25`) carries k' and m 2 over the whole body; one directory entry per member with one
            /// placement, member `i` on pool `i`; CP-014's own scan finds member `i`'s record on pool `i` and nothing on
            /// the refused pools; the stored spans are `len + 2 x ceil(len / k')`. A GET reads it back exact with every
            /// pool open and with EVERY pair of the `n` write pools lost. DENY: three of them lost is refused
            /// `IO_INTEGRITY_FAILURE` and releases no byte.
            fn d1_assert_route_coded(
                rt: &tokio::runtime::Runtime,
                bed: &crate::exec::serve::drive_tests::ec_tests::Bed,
                mem: &crate::exec::audit_sealer::run_tests::Mem,
                body: &[u8],
                n: usize,
            ) {
                use nv_stx_format::stripe::{
                    CODING_SCHEME_SOFTWARE_CAUCHY_PROVISIONAL, decode_stripe_descriptor,
                };
                use nv_stx_metadata::records::record_directory::{
                    RecordDirectoryEntry, StripeDescriptorBody,
                };

                use crate::exec::audit_sealer::run_tests::Mem;
                use crate::exec::serve::drive_tests::ec_tests::{
                    ec_plain_measure, on_pools, read_back,
                };

                let len = body.len() as u64;
                let k = u8::try_from(n - 2).unwrap();
                let descriptors = mem.rows_of::<StripeDescriptorBody>();
                assert_eq!(descriptors.len(), 1, "one StripeDescriptor (0x25) row");
                let d = decode_stripe_descriptor(descriptors[0].as_bytes()).unwrap();
                assert_eq!(
                    (d.coding_scheme, d.k, d.m),
                    (CODING_SCHEME_SOFTWARE_CAUCHY_PROVISIONAL, k, 2),
                    "k' = n - m, m kept"
                );
                assert_eq!(d.stripe_data_length, len, "the stripe is the whole body");
                let rs = len.div_ceil(u64::from(k));
                assert_eq!(d.fragment_length, rs);
                assert_eq!(d.members.len(), n);
                let spans: u64 = d.members.iter().map(|m| u64::from(m.span)).sum();
                assert_eq!(spans, len + 2 * rs, "k' data members and m parity of rs");
                let entries = mem.rows_of::<RecordDirectoryEntry>();
                assert_eq!(
                    entries.len(),
                    n,
                    "k' data and m parity records, nothing else"
                );
                for e in &entries {
                    let s = e.stripe.as_ref().expect("every record names its stripe");
                    let i = s.member_index as usize;
                    assert_eq!(e.record_id, d.members[i].record_id.to_vec(), "member {i}");
                    assert_eq!(e.placements.len(), 1, "member {i}: one placement");
                    assert_eq!(
                        e.placements[0].pool_id,
                        vec![0x90 + i as u8; 16],
                        "member {i}'s pool"
                    );
                }
                // CP-014's own scan: member i's record on pool i, nothing on a refused pool
                let scanned = rt.block_on(on_pools(bed));
                for (p, held) in scanned.iter().enumerate() {
                    if p < n {
                        assert_eq!(held.len(), 1, "pool {p} holds one record: {scanned:?}");
                        assert_eq!(held[0].as_bytes(), &d.members[p].record_id, "pool {p}");
                    } else {
                        assert!(
                            held.is_empty(),
                            "refused pool {p} took a write: {scanned:?}"
                        );
                    }
                }
                let m = rt.block_on(ec_plain_measure(bed, mem, KEY, body));
                assert!(
                    m.coded && m.descriptors == 1 && m.data == n - 2 && m.parity == 2,
                    "coded k'+2, never copied: {m:?}"
                );
                assert_eq!(m.get, "ok", "healthy GET: {m:?}");
                let rows = || {
                    let r = Mem::default();
                    *r.rows.lock().unwrap() = mem.rows.lock().unwrap().clone();
                    r
                };
                for a in 0..n {
                    for b in a + 1..n {
                        let (got, e) = rt.block_on(read_back(bed, rows(), KEY, len, &[a, b]));
                        assert!(e.is_none(), "pools {a} and {b} lost: {e:?}");
                        assert!(
                            got == body,
                            "pools {a} and {b} lost: {} bytes back",
                            got.len()
                        );
                    }
                }
                for lost in [[0, 1, 2], [n - 3, n - 2, n - 1], [0, 2, n - 1]] {
                    let (got, e) = rt.block_on(read_back(bed, rows(), KEY, len, &lost));
                    assert!(
                        got.is_empty(),
                        "{lost:?} lost: {} bytes released",
                        got.len()
                    );
                    let e = e.unwrap_or_else(|| panic!("{lost:?} lost: read back whole"));
                    assert_eq!(
                        e.into_error().code(),
                        nv_stx_errors::io::IO_INTEGRITY_FAILURE,
                        "{lost:?} lost"
                    );
                }
            }

            /// S4.12b B2 oracle (nv-stx5's, 15 November 2026; group digests per R-F) of an object `body` the route
            /// acknowledged on `bed` as one multipart part (completed), `n` of whose pools (0..n) took the namespace's
            /// writes: coded as `stripes` stripes of `k' + 2` (`k' = n - 2`), never copied, its part manifest `leaves`
            /// leaf pages under an Interior root (0: one page). Each decoded StripeDescriptor (`0x25`) row carries k'
            /// and m 2 and one fragment length (`ec_limits`' even cut: `ceil(len / (stripes x k'))`), the stripes'
            /// data lengths add up to the part, the stored spans are the part plus `2 x stripes` fragments (`(k' + 2)
            /// / k'` of the bytes), and the group digest is the part's own SHA-256 for one stripe and none (zero) for
            /// several (R-F, XO ruling of 17 November 2026, option (d)), never the part's then; one directory entry per
            /// member with one placement, member `i` of every stripe on pool `i` (so each stripe's `n` members on `n`
            /// distinct pools); CP-014's own scan finds, on pool `i < n`, exactly the stripes' member `i` records and
            /// nothing on the refused pools. A GET reads it back exact with every pool open and with EVERY pair of the
            /// `n` write pools lost. DENY: three of them lost is refused `IO_INTEGRITY_FAILURE` and releases no byte.
            fn b2_assert_route_striped(
                rt: &tokio::runtime::Runtime,
                bed: &crate::exec::serve::drive_tests::ec_tests::Bed,
                mem: &crate::exec::audit_sealer::run_tests::Mem,
                body: &[u8],
                n: usize,
                stripes: usize,
                leaves: usize,
            ) {
                use nv_stx_format::stripe::{
                    CODING_SCHEME_SOFTWARE_CAUCHY_PROVISIONAL, decode_stripe_descriptor,
                };
                use nv_stx_metadata::records::record_directory::{
                    ManifestPageBody, RecordDirectoryEntry, StripeDescriptorBody,
                };

                use crate::exec::audit_sealer::run_tests::Mem;
                use crate::exec::serve::drive_tests::ec_tests::{
                    ec_plain_measure, on_pools, read_back,
                };

                let sha = |b: &[u8]| {
                    aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, b)
                        .as_ref()
                        .to_vec()
                };
                let len = body.len() as u64;
                let k = u8::try_from(n - 2).unwrap();
                let rs = len.div_ceil(stripes as u64 * u64::from(k));
                let ds: Vec<_> = mem
                    .rows_of::<StripeDescriptorBody>()
                    .iter()
                    .map(|d| decode_stripe_descriptor(d.as_bytes()).unwrap())
                    .collect();
                assert_eq!(
                    ds.len(),
                    stripes,
                    "one StripeDescriptor (0x25) row per stripe"
                );
                let mut total = 0u64;
                let mut spans = 0u64;
                for d in &ds {
                    assert_eq!(
                        (d.coding_scheme, d.k, d.m, d.members.len()),
                        (CODING_SCHEME_SOFTWARE_CAUCHY_PROVISIONAL, k, 2, n),
                        "k' = n - m, m kept"
                    );
                    assert_eq!(d.fragment_length, rs, "the even cut");
                    total += d.stripe_data_length;
                    spans += d.members.iter().map(|m| u64::from(m.span)).sum::<u64>();
                    if stripes == 1 {
                        assert_eq!(d.group_sha256.to_vec(), sha(body), "one stripe: the part's");
                    } else {
                        assert_eq!(
                            d.group_sha256, [0u8; 32],
                            "R-F: none for a raw stripe of several"
                        );
                    }
                }
                assert_eq!(total, len, "the stripes are the whole part");
                assert_eq!(
                    spans,
                    len + 2 * stripes as u64 * rs,
                    "k' data members and m parity of rs per stripe: (k' + 2) / k' of the part"
                );
                // the part's manifest: one page, or `leaves` leaf pages under its Interior root; and Complete's root
                assert_eq!(
                    mem.rows_of::<ManifestPageBody>().len(),
                    if leaves == 0 { 2 } else { 2 + leaves },
                    "the part's pages and the assembly root"
                );
                let entries = mem.rows_of::<RecordDirectoryEntry>();
                assert_eq!(
                    entries.len(),
                    stripes * n,
                    "k' data and m parity records per stripe, nothing else"
                );
                for e in &entries {
                    let s = e.stripe.as_ref().expect("every record names its stripe");
                    let i = s.member_index as usize;
                    let d = ds
                        .iter()
                        .find(|d| d.stripe_id.to_vec() == s.stripe_id)
                        .expect("its stripe has a descriptor");
                    assert_eq!(e.record_id, d.members[i].record_id.to_vec(), "member {i}");
                    assert_eq!(
                        e.placements.len(),
                        1,
                        "member {i}: one placement, no copies"
                    );
                    assert_eq!(
                        e.placements[0].pool_id,
                        vec![0x90 + i as u8; 16],
                        "member {i}'s pool"
                    );
                }
                // CP-014's own scan: pool p holds member p of every stripe, nothing on a refused pool
                let scanned = rt.block_on(on_pools(bed));
                for (p, held) in scanned.iter().enumerate() {
                    if p < n {
                        let mut want: Vec<[u8; 16]> =
                            ds.iter().map(|d| d.members[p].record_id).collect();
                        let mut got: Vec<[u8; 16]> = held.iter().map(|r| *r.as_bytes()).collect();
                        want.sort_unstable();
                        got.sort_unstable();
                        assert_eq!(got, want, "pool {p}: member {p} of every stripe");
                    } else {
                        assert!(
                            held.is_empty(),
                            "refused pool {p} took a write: {scanned:?}"
                        );
                    }
                }
                let m = rt.block_on(ec_plain_measure(bed, mem, KEY, body));
                assert!(
                    m.coded
                        && m.descriptors == stripes
                        && m.data == stripes * (n - 2)
                        && m.parity == stripes * 2,
                    "coded k'+2 in {stripes} stripes, never copied: {m:?}"
                );
                assert_eq!(m.get, "ok", "healthy GET: {m:?}");
                let rows = || {
                    let r = Mem::default();
                    *r.rows.lock().unwrap() = mem.rows.lock().unwrap().clone();
                    r
                };
                for a in 0..n {
                    for b in a + 1..n {
                        let (got, e) = rt.block_on(read_back(bed, rows(), KEY, len, &[a, b]));
                        assert!(e.is_none(), "pools {a} and {b} lost: {e:?}");
                        assert!(
                            got == body,
                            "pools {a} and {b} lost: {} bytes back",
                            got.len()
                        );
                    }
                }
                for lost in [[0, 1, 2], [n - 3, n - 2, n - 1], [0, 2, n - 1]] {
                    let (got, e) = rt.block_on(read_back(bed, rows(), KEY, len, &lost));
                    assert!(
                        got.is_empty(),
                        "{lost:?} lost: {} bytes released",
                        got.len()
                    );
                    let e = e.unwrap_or_else(|| panic!("{lost:?} lost: read back whole"));
                    assert_eq!(
                        e.into_error().code(),
                        nv_stx_errors::io::IO_INTEGRITY_FAILURE,
                        "{lost:?} lost"
                    );
                }
            }

            /// EC-PLAIN-CASE (d), CONVERTED by S4.12 D1 (operator q127, XO 15 November 2026; it asserted the interim
            /// 3 copies for five write pools): through the REAL `route_put_with` on six real CP-014 pools (so the
            /// start's `parse_layout` accepts 4+2: six pool roots) of which pool 5 is past its 80 % high-water (the
            /// placement tests' `Disk` fake, refused `PF_NO_CAPACITY`): `write_scopes` gives five, and `exec::ec::plan`
            /// answers a narrower 3+2 stripe. A 1000-byte body at the record path, the same body `s412_m1` codes 4+2
            /// on six. ALLOW and GET-LOSS: coded 3+2 on pools 0..5 (CP-014's scan: pool 5 holds nothing), read back
            /// with any 2 of the 5 lost; DENY: 3 of them lost releases nothing ([`d1_assert_route_coded`]).
            #[test]
            fn ec_plain_case_d_route_five_write_pools_code_3_plus_2() {
                use crate::exec::serve::drive_tests::ec_tests::{
                    bed as six_pools, ec_plain_body, past_high_water, route_wiring_any,
                };
                let rt = tokio::runtime::Builder::new_multi_thread()
                    .worker_threads(4)
                    .enable_all()
                    .build()
                    .unwrap();
                let body = ec_plain_body(1000, 0xA11C_E5ED_0000_00D1);
                let mut bed = six_pools("ecp-d-route");
                let _free = past_high_water(&mut bed, 5);
                let mut wiring = (0, false);
                let (r, md) = ec_plain_route_put(&rt, &body, RECORD_PATH, |a| {
                    let (store, scope, ec, stripe, n) =
                        route_wiring_any(&bed, &a.ctx, a.placement, None);
                    wiring = (n, wiring_coded(&ec));
                    Wiring {
                        store,
                        scope,
                        stripe: Some(stripe),
                        ec,
                    }
                });
                assert_eq!(wiring, (5, true), "harness: five write pools, a stripe");
                r.expect("acknowledged");
                d1_assert_route_coded(&rt, &bed, &md.mem, &body, 5);
            }

            /// S4.12 D1, through the REAL `route_put_with`: pools 4 and 5 past high-water, so four write pools. ALLOW
            /// and GET-LOSS: the 1000-byte body is coded 2+2 on pools 0..4 (k' = 4 - 2), read back with any 2 of the 4
            /// lost; DENY: 3 of them lost releases nothing ([`d1_assert_route_coded`]).
            #[test]
            fn s412_d1_route_four_write_pools_code_2_plus_2() {
                use crate::exec::serve::drive_tests::ec_tests::{
                    bed as six_pools, ec_plain_body, past_high_water, route_wiring_any,
                };
                let rt = tokio::runtime::Builder::new_multi_thread()
                    .worker_threads(4)
                    .enable_all()
                    .build()
                    .unwrap();
                let body = ec_plain_body(1000, 0xA11C_E5ED_0000_00D4);
                let mut bed = six_pools("d1-route-four");
                let _f4 = past_high_water(&mut bed, 4);
                let _f5 = past_high_water(&mut bed, 5);
                let mut wiring = (0, false);
                let (r, md) = ec_plain_route_put(&rt, &body, RECORD_PATH, |a| {
                    let (store, scope, ec, stripe, n) =
                        route_wiring_any(&bed, &a.ctx, a.placement, None);
                    wiring = (n, wiring_coded(&ec));
                    Wiring {
                        store,
                        scope,
                        stripe: Some(stripe),
                        ec,
                    }
                });
                assert_eq!(wiring, (4, true), "harness: four write pools, a stripe");
                r.expect("acknowledged");
                d1_assert_route_coded(&rt, &bed, &md.mem, &body, 4);
            }

            /// S4.12 D1, PRESERVE (the #2413 path, unchanged: k' = 3 - 2 = 1 is never a stripe), through the REAL
            /// `route_put_with`: pools 3, 4 and 5 past high-water, so three write pools (= m + 1): the EC wiring builds
            /// no stripe, and the 1000-byte body is acknowledged as 3 full copies on pools 0, 1 and 2 (no descriptor,
            /// no parity), read back with any 2 of them lost and refused with all 3.
            #[test]
            fn s412_d1_route_three_write_pools_are_three_copies() {
                use crate::exec::serve::drive_tests::ec_tests::{
                    assert_three_copies, bed as six_pools, ec_plain_body, ec_plain_measure,
                    past_high_water, route_wiring_any,
                };
                let rt = tokio::runtime::Builder::new_multi_thread()
                    .worker_threads(4)
                    .enable_all()
                    .build()
                    .unwrap();
                let body = ec_plain_body(1000, 0xA11C_E5ED_0000_00D3);
                let mut bed = six_pools("d1-route-three");
                let _f: Vec<_> = (3..6).map(|i| past_high_water(&mut bed, i)).collect();
                let mut wiring = (0, true);
                let (r, md) = ec_plain_route_put(&rt, &body, RECORD_PATH, |a| {
                    let (store, scope, ec, stripe, n) =
                        route_wiring_any(&bed, &a.ctx, a.placement, None);
                    wiring = (n, wiring_coded(&ec));
                    Wiring {
                        store,
                        scope,
                        stripe: Some(stripe),
                        ec,
                    }
                });
                assert_eq!(wiring, (3, false), "harness: three write pools, no stripe");
                r.expect("acknowledged");
                let m = rt.block_on(ec_plain_measure(&bed, &md.mem, KEY, &body));
                assert_three_copies(&m, 1, "three write pools");
            }

            /// Rob q125 DENY: under `ec_layout = "4+2"` on six pool roots of which only 2 take the namespace's writes
            /// (pools 2..5 not placed), fewer than m + 1 = 3, a 1000-byte PutObject through the REAL `route_put_with`
            /// is refused FAILED `IO_ADMISSION_REJECTED`, which renders S3 `503 SlowDown`, before any byte: nothing is
            /// on any pool by CP-014's own scan and no version row exists. Never written with fewer copies. S4.12 D1
            /// adds the same DENY with pools 2..5 past their 80 % high-water (the `Disk` fake, `PF_NO_CAPACITY`), the
            /// runtime state D1 narrows the stripe on: two write pools are never a stripe (k' = 0) and never copies.
            #[test]
            fn q125_deny_fewer_than_m_plus_1_write_pools_is_refused_slowdown_and_writes_nothing() {
                for past in [false, true] {
                    q125_deny_two_write_pools(past);
                }
            }

            /// [`q125_deny_fewer_than_m_plus_1_write_pools_is_refused_slowdown_and_writes_nothing`] with pools 2..5
            /// refused as not placed, or (`past`) past high-water.
            fn q125_deny_two_write_pools(past: bool) {
                use crate::exec::serve::drive_tests::ec_tests::{
                    bed as six_pools, ec_plain_body, not_placed_for_writes, on_pools,
                    past_high_water, route_wiring_any,
                };
                use nv_stx_errors::map::s3::{S3Resource, to_s3};
                use nv_stx_metadata::records::record_directory::RecordDirectoryEntry;
                let rt = tokio::runtime::Builder::new_multi_thread()
                    .worker_threads(4)
                    .enable_all()
                    .build()
                    .unwrap();
                let body = ec_plain_body(1000, 0xA11C_E5ED_0000_00E1);
                let mut bed = six_pools(if past { "d1-deny" } else { "q125-deny" });
                let mut knobs = Vec::new();
                for i in 2..6 {
                    if past {
                        knobs.push(past_high_water(&mut bed, i));
                    } else {
                        not_placed_for_writes(&mut bed, i);
                    }
                }
                let mut n = 0;
                let (r, md) = ec_plain_route_put(&rt, &body, RECORD_PATH, |a| {
                    let (store, scope, ec, stripe, pools) =
                        route_wiring_any(&bed, &a.ctx, a.placement, None);
                    n = pools;
                    assert!(
                        ec.as_ref()
                            .is_some_and(|w| w.coded.is_none() && w.copies.is_none()),
                        "harness: neither a stripe nor 3 copy pools"
                    );
                    Wiring {
                        store,
                        scope,
                        stripe: Some(stripe),
                        ec,
                    }
                });
                assert_eq!(n, 2, "harness: two write pools");
                let f = r.expect_err("fewer than m + 1 pools: refused");
                assert_eq!(f.status, RpcStatus::Failed);
                assert_eq!(f.error.code(), nv_stx_errors::io::IO_ADMISSION_REJECTED);
                let s3 = to_s3(&f.error, S3Resource::Object);
                assert_eq!((s3.code, s3.http), ("SlowDown", 503));
                let pools = rt.block_on(on_pools(&bed));
                assert!(
                    pools.iter().all(Vec::is_empty),
                    "nothing is on any pool: {pools:?}"
                );
                assert!(
                    md.mem.rows_of::<RecordDirectoryEntry>().is_empty(),
                    "nothing is published"
                );
            }

            /// Rob q125 INLINE (XO ruling of 14 November 2026), ALLOW: with PD reporting `max-replicas` 3 (= m + 1, a
            /// test reader), a 1000-byte PutObject at the default limits (inline up to 16 KiB) through the REAL
            /// `route_put_with` stays inline in its version row: acknowledged, no record on any pool by CP-014's scan,
            /// no RecordDirectory entry, and it reads back exact.
            #[test]
            fn q125_inline_body_stays_inline_when_pd_keeps_m_plus_1_replicas() {
                use crate::exec::serve::drive_tests::ec_tests::{
                    bed as six_pools, ec_plain_body, ec_plain_measure, on_pools, route_wiring_any,
                };
                let rt = tokio::runtime::Builder::new_multi_thread()
                    .worker_threads(4)
                    .enable_all()
                    .build()
                    .unwrap();
                let body = ec_plain_body(1000, 0xA11C_E5ED_0000_00F3);
                let bed = six_pools("q125-inline3");
                let (r, md) = ec_plain_route_put(&rt, &body, EngineLimits::DEFAULT, |a| {
                    let (store, scope, ec, stripe, _) =
                        route_wiring_any(&bed, &a.ctx, a.placement, Some(3));
                    Wiring {
                        store,
                        scope,
                        stripe: Some(stripe),
                        ec,
                    }
                });
                r.expect("acknowledged");
                let pools = rt.block_on(on_pools(&bed));
                assert!(pools.iter().all(Vec::is_empty), "no record: {pools:?}");
                let m = rt.block_on(ec_plain_measure(&bed, &md.mem, KEY, &body));
                assert!(m.placements.is_empty() && !m.coded, "inline: {m:?}");
                assert_eq!(m.get, "ok", "{m:?}");
            }

            /// Rob q125 INLINE, DENY of the inline path: with PD reporting `max-replicas` 1 (below m + 1 = 3), the same
            /// 1000-byte PutObject is not inlined: it is acknowledged as 3 full copies on pools 0, 1 and 2 (never
            /// refused for this), reads back with any 2 of them lost and is refused with all 3. PD's count unreadable
            /// (`None`, the product reader today) is treated the same way.
            #[test]
            fn q125_inline_sized_body_is_three_copies_when_pd_keeps_fewer_replicas() {
                use crate::exec::serve::drive_tests::ec_tests::{
                    assert_three_copies, bed as six_pools, ec_plain_body, ec_plain_measure,
                    route_wiring_any,
                };
                for (replicas, tag) in [(Some(1), 0xF1), (None, 0xF0)] {
                    let rt = tokio::runtime::Builder::new_multi_thread()
                        .worker_threads(4)
                        .enable_all()
                        .build()
                        .unwrap();
                    let body = ec_plain_body(1000, 0xA11C_E5ED_0000_0000 | tag);
                    let bed = six_pools(&format!("q125-inline-{tag:x}"));
                    let (r, md) = ec_plain_route_put(&rt, &body, EngineLimits::DEFAULT, |a| {
                        let (store, scope, ec, stripe, _) =
                            route_wiring_any(&bed, &a.ctx, a.placement, replicas);
                        Wiring {
                            store,
                            scope,
                            stripe: Some(stripe),
                            ec,
                        }
                    });
                    r.expect("acknowledged, never refused for this");
                    let m = rt.block_on(ec_plain_measure(&bed, &md.mem, KEY, &body));
                    assert_three_copies(
                        &m,
                        1,
                        &format!("inline-sized, PD max-replicas {replicas:?}"),
                    );
                }
            }

            /// S4.12 B1 harness (EC-PLAIN-CASE (b)'s setup, which asserted the interim m + 1 copies of every part): an
            /// UploadPart of 1000 bytes (the admission vectors' token range is [0, 1024)) under `ec_layout = "4+2"`
            /// through the REAL `route_put_with` (`exec::ec::limits`) at `limits`, on six real CP-014 pools (`tag`)
            /// with the PUT arm's own wiring (`route_wiring`, EC wiring and stripe plan built, as serve.rs builds them
            /// for PUT and UploadPart alike), set up and committed two-sync as `c7_*` drives a part (REAL `MdPublisher`
            /// over the in-memory store), its upload `Initiated`. Returns the pools, the metadata rows, the part's body,
            /// the runtime and the part's ETag (as `PartStaged` answered it).
            fn b1_route_part(
                tag: &str,
                limits: EngineLimits,
            ) -> (
                crate::exec::serve::drive_tests::ec_tests::Bed,
                crate::exec::audit_sealer::run_tests::Mem,
                Vec<u8>,
                tokio::runtime::Runtime,
                Vec<u8>,
            ) {
                b1_route_part_on(tag, limits, &[])
            }

            /// [`b1_route_part`] with the pools `refused` past their 80 % high-water (S4.12 D1: the placement tests'
            /// `Disk` fake, `PF_NO_CAPACITY`), so `write_scopes` gives the other pools only and the arm's EC wiring
            /// plans a narrower `k' = n - m` stripe.
            fn b1_route_part_on(
                tag: &str,
                limits: EngineLimits,
                refused: &[usize],
            ) -> (
                crate::exec::serve::drive_tests::ec_tests::Bed,
                crate::exec::audit_sealer::run_tests::Mem,
                Vec<u8>,
                tokio::runtime::Runtime,
                Vec<u8>,
            ) {
                use nv_stx_cp_019_tikv_metadata::record_value::encode_owned;
                use nv_stx_metadata::authority::{
                    BucketRecordKey, GuardedTxn, MarkerPut, MetadataAuthority, MetadataScope,
                    NamespaceKey, PolicyStripeKey, ScopePurpose, StripeScope, TxnOptions,
                    commit_placed,
                };
                use nv_stx_metadata::records::multipart::UploadState;
                use nv_stx_metadata::records::policy_state::Versioning;
                use nv_stx_metadata::records::publication::{MarkerOutcome, PublicationMarker};
                use nv_stx_object_io::pipeline::multipart::{UploadRequest, create_upload};

                use crate::exec::audit_sealer::run_tests::{Mem, ctx};
                use crate::exec::serve::drive_tests::ec_tests::{
                    bed as six_pools, ec_plain_body, past_high_water, route_wiring_any,
                };
                use crate::exec::tests::bed_view;

                const LEN: usize = 1000;
                let body = ec_plain_body(LEN, 0xA11C_E5ED_0000_00B1);
                let sha = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &body)
                    .as_ref()
                    .to_vec();
                let rt = tokio::runtime::Builder::new_multi_thread()
                    .worker_threads(4)
                    .enable_all()
                    .build()
                    .unwrap();
                let bucket: BucketId = tid(BUCKET);
                let key = nv_stx_types::name::ObjectKey::from_wire_bytes(KEY).unwrap();
                let mut record = bed_view::bucket_record(BucketState::Active);
                record.versioning = Versioning::Unversioned as i32;
                let bucket_key = BucketRecordKey { bucket };
                let mut policy = bed_view::store(BucketState::Active);
                {
                    let k = bucket_key.encode_in(&ns(A)).unwrap();
                    let v = encode_owned(&ns(A), &k, &record).unwrap();
                    policy.insert(k, v);
                }
                bed_view::with_upload(&mut policy, UploadState::Initiated, 0);
                let mem = Mem::default();
                let c = ctx();
                {
                    let sc = MetadataScope::from_verified(&c, ScopePurpose::ObjectIo).unwrap();
                    let mut t = rt
                        .block_on(mem.begin(&sc, TxnOptions::publication(sc.deadline())))
                        .unwrap();
                    let stripe0 = PolicyStripeKey {
                        scope: StripeScope::Namespace,
                        stripe: 0,
                    };
                    t.put(&stripe0, &bed_view::stripe0(4)).unwrap();
                    t.put(&bucket_key, &record).unwrap();
                    rt.block_on(commit_placed(
                        t,
                        MarkerPut::standalone,
                        PublicationMarker {
                            commit_id: raw(0x67).to_vec(),
                            outcome: MarkerOutcome::Committed as i32,
                            bucket_id: bucket.as_bytes().to_vec(),
                            key: Vec::new(),
                            generation: raw(0x67).to_vec(),
                            expires_after_ns: 0,
                        },
                    ))
                    .unwrap();
                }
                rt.block_on(create_upload(
                    &mem,
                    &UploadRequest {
                        ctx: &c,
                        bucket,
                        key: &key,
                        upload_id: nv_stx_types::id::UploadId::from_bytes(raw(UPLOAD)).unwrap(),
                        generation: InternalGenerationId::from_bytes(raw(0x71)).unwrap(),
                        commit_id: tid(0x72),
                        now_ns: 1,
                        placement_generation: 1,
                        checksum_alg: 0,
                        handoff_event_id: tid(0x74),
                        versioning: None,
                        retention_time: None,
                    },
                ))
                .expect("harness: the upload is Initiated");
                let mut bed = six_pools(tag);
                for i in refused {
                    let _knob = past_high_water(&mut bed, *i);
                }
                let stand_ins = bed_view::fixture();
                let reads = ExecReads::new(policy, &stand_ins);
                let mut fx = Fx::from(spec());
                let g = reserve_write(&mut fx, A, 1);
                let env = part_with(A, "token-part-stage-a", Some(LEN as u64), g);
                let a = admitted(fx.admit(&env, fx.at(1)));
                let placement = a.placement;
                let (set, home, ec, stripe, n) = route_wiring_any(&bed, &a.ctx, placement, None);
                assert_eq!(
                    n,
                    6 - refused.len(),
                    "harness: the pools that take the writes"
                );
                assert!(
                    ec.as_ref().is_some_and(|w| w.coded.is_some()),
                    "harness: the arm built the stripe"
                );
                let mut p = permit(LEN as u64, sha, vec![0x3D; 16], Vec::new());
                p.target = Some(px::PermitTarget {
                    kind: Some(px::permit_target::Kind::Part(px::PermitPart {
                        commit_id: vec![0xC1; 16],
                        upload_id: raw(UPLOAD).to_vec(),
                        part_number: 2,
                        generation: raw(GEN).to_vec(),
                    })),
                });
                sign_permit(&mut p, &permit_key()).unwrap();
                let mut s = Script::default();
                s.inbox.extend([
                    window(&body, crc32c(&body)),
                    ev(Event::StreamEnd(px::StreamEnd {
                        total_len: LEN as u64,
                    })),
                    ev(Event::FinalValidationPermit(p)),
                ]);
                let publisher = crate::exec::route_put::MdPublisher(
                    &mem,
                    None,
                    None,
                    None,
                    None,
                    None,
                    nv_stx_kernel::resources::metering::Metering::Disabled,
                );
                let meters = PutMeters::default();
                let done = {
                    route_put_with(
                        PutArgs {
                            session: &fx.s,
                            admitted: a,
                            lb: lb_peer(),
                            lb_admission: lb_service().admission,
                            reads: &reads,
                            store: set,
                            scope: home,
                            reclaim: None,
                            stripe: Some(stripe),
                            ec,
                            publisher: &publisher,
                            rt: rt.handle(),
                            keys: &KeyProviderHandle::Absent,
                            meters: &meters,
                            live: None,
                            limits,
                            quota_ceilings: &QuotaCeilingCache::default(),
                            bench: None,
                            stamp: crate::stamp::tests::ANY,
                            early_windows: 0,
                            pre_publish: None,
                            put_inspect: None,
                            part_ready: None,
                            prior: Vec::new(),
                            hook_audit: None,
                            put_zero_copy: false,
                            cross_server: None,
                        },
                        &mut s,
                        Seq(0xC1),
                    )
                };
                let staged = done
                    .expect("the part is acknowledged")
                    .outcome
                    .and_then(|o| o.kind);
                let Some(px::outcome::Kind::PartStaged(staged)) = staged else {
                    panic!("the part is acknowledged PartStaged: {staged:?}");
                };
                (bed, mem, body, rt, staged.etag)
            }

            /// [`b1_route_part`], then CompleteMultipartUpload over that one part (`complete_upload`, which references the
            /// part's manifest unchanged). Returns the pools, the metadata rows and the part's body.
            fn b1_route_part_and_complete(
                tag: &str,
                limits: EngineLimits,
            ) -> (
                crate::exec::serve::drive_tests::ec_tests::Bed,
                crate::exec::audit_sealer::run_tests::Mem,
                Vec<u8>,
                tokio::runtime::Runtime,
            ) {
                b1_route_part_and_complete_on(tag, limits, &[])
            }

            /// [`b1_route_part_on`] (the pools `refused`), then the Complete of [`b1_route_part_and_complete`].
            fn b1_route_part_and_complete_on(
                tag: &str,
                limits: EngineLimits,
                refused: &[usize],
            ) -> (
                crate::exec::serve::drive_tests::ec_tests::Bed,
                crate::exec::audit_sealer::run_tests::Mem,
                Vec<u8>,
                tokio::runtime::Runtime,
            ) {
                use nv_stx_object_io::pipeline::multipart::{
                    CompleteAudit, CompleteRequest, ListedPart, complete_upload,
                };

                use crate::exec::audit_sealer::run_tests::ctx;

                const LEN: usize = 1000;
                let (bed, mem, body, rt, etag) = b1_route_part_on(tag, limits, refused);
                let c = ctx();
                let bucket: BucketId = tid(BUCKET);
                let key = nv_stx_types::name::ObjectKey::from_wire_bytes(KEY).unwrap();
                let parts = [ListedPart {
                    part_number: 2,
                    etag: &etag,
                    checksum_alg: 0,
                    checksum: &[],
                }];
                let completed = rt.block_on(complete_upload(
                    &mem,
                    &CompleteRequest {
                        expected_head: None,
                        if_none_match_any: false,
                        ctx: &c,
                        bucket,
                        key: &key,
                        upload_id: nv_stx_types::id::UploadId::from_bytes(raw(UPLOAD)).unwrap(),
                        generation: InternalGenerationId::from_bytes(raw(0x75)).unwrap(),
                        commit_id: tid(0x76),
                        manifest_id: tid(0x77),
                        parts: &parts,
                        committed_at_ns: 2,
                        placement_generation: 1,
                        handoff_event_id: tid(0x78),
                        committed_event_id: None,
                        audit: CompleteAudit {
                            audit_event_id: tid(0x79),
                            outbox_event_id: tid(0x7A),
                        },
                        metadata: None,
                        gated: None,
                        gate: None,
                        release: None,
                        versioning: None,
                        retention_time: None,
                        metered: false,
                    },
                ));
                assert_eq!(
                    completed.expect("Complete commits").logical_length,
                    LEN as u64
                );
                (bed, mem, body, rt)
            }

            /// S4.7 folder ACL slice B (nv-stx's SEAM-08 ruling of 16 November 2026), the bed arm: a Complete carrying
            /// `CompleteTarget.expected_head` never takes the one-sync early answer, and its two-sync publication holds
            /// the head to the pin.
            /// - Routing: `complete_sync::may_try_one_sync` (the bed arm's gate in `SessionExec::complete`) refuses
            ///   every pinned Complete and keeps an unpinned one's early path as before; `complete_early` itself
            ///   answers a pinned request `TwoSync` without planning or writing a carrier; the bed arm passes the pin
            ///   to the gate (pinned in the source: the arm has no in-process serve harness, as `c8a_*` notes).
            /// - DENY: over a part staged through the REAL `route_put_with`, a Complete pinned to a version while the
            ///   key has no head (the head moved off it) is `IO_SELECTION_MOVED`: no head, no version and the upload
            ///   still `Initiated` (nothing published, the upload open for the client's retry).
            /// - ALLOW: the same Complete pinned to "no version" (the head unchanged) commits and the head selects it.
            #[cfg(feature = "bed-config-source")]
            #[test]
            fn s47_folder_put_a_pinned_complete_never_answers_early_and_a_moved_head_publishes_nothing()
             {
                use nv_stx_metadata::records::multipart::{MultipartUpload, UploadState};
                use nv_stx_metadata::records::publication::{ObjectHead, ObjectVersion};
                use nv_stx_object_io::pipeline::engine::ExpectedHead;
                use nv_stx_object_io::pipeline::multipart::{
                    CompleteAudit, CompleteRequest, ListedPart, complete_upload,
                };

                use crate::exec::audit_sealer::run_tests::ctx;
                use crate::exec::complete_sync::may_try_one_sync;

                // routing: pinned never; unpinned exactly as before (the switch on, no gate)
                for (object_meta, gate, pinned, one_sync) in [
                    (true, false, true, false),
                    (true, true, true, false),
                    (false, false, true, false),
                    (true, false, false, true),
                    (true, true, false, false),
                    (false, false, false, false),
                ] {
                    assert_eq!(
                        may_try_one_sync(object_meta, gate, pinned),
                        one_sync,
                        "object_meta {object_meta}, gate {gate}, pinned {pinned}"
                    );
                }
                let src = include_str!("serve.rs");
                let arm = src
                    .split("    fn complete(\n")
                    .nth(1)
                    .expect("SessionExec::complete");
                let gate = arm
                    .find("may_try_one_sync(")
                    .expect("the bed arm asks may_try_one_sync");
                assert!(
                    arm[gate..].starts_with(
                        "may_try_one_sync(\n            self.host.bench.as_ref().is_some_and(|b| b.object_meta()),\n            self.host.pre_publish.is_some(),\n            expected_head.is_some() || t.if_none_match_any || a.writer.is_some(),\n        )"
                    ),
                    "the bed arm passes the Complete's pin, its If-None-Match and (S5.12 step 2b) the lock holder's \
                     writer to the gate"
                );
                assert!(
                    gate < arm
                        .find("self.complete_one_sync(")
                        .expect("the one-sync call"),
                    "gated before the one-sync arm"
                );

                let (_bed, mem, _body, rt, etag) = b1_route_part("s47-pin", RECORD_PATH);
                let c = ctx();
                let bucket: BucketId = tid(BUCKET);
                let key = nv_stx_types::name::ObjectKey::from_wire_bytes(KEY).unwrap();
                let parts = [ListedPart {
                    part_number: 2,
                    etag: &etag,
                    checksum_alg: 0,
                    checksum: &[],
                }];
                let req = |commit: u8, pin| CompleteRequest {
                    expected_head: Some(pin),
                    if_none_match_any: false,
                    ctx: &c,
                    bucket,
                    key: &key,
                    upload_id: nv_stx_types::id::UploadId::from_bytes(raw(UPLOAD)).unwrap(),
                    generation: InternalGenerationId::from_bytes(raw(0x75)).unwrap(),
                    commit_id: tid(commit),
                    manifest_id: tid(0x77),
                    parts: &parts,
                    committed_at_ns: 2,
                    placement_generation: 1,
                    handoff_event_id: tid(0x78),
                    committed_event_id: None,
                    audit: CompleteAudit {
                        audit_event_id: tid(0x79),
                        outbox_event_id: tid(0x7A),
                    },
                    metadata: None,
                    gated: None,
                    gate: None,
                    release: None,
                    versioning: None,
                    retention_time: None,
                    metered: false,
                };
                let initiated = |mem: &crate::exec::audit_sealer::run_tests::Mem| {
                    mem.rows_of::<MultipartUpload>()
                        .iter()
                        .all(|u| u.upload_state().ok() == Some(UploadState::Initiated))
                };
                // DENY: the decision saw a version; the head selects none
                let moved =
                    ExpectedHead::Version(InternalGenerationId::from_bytes(raw(0x99)).unwrap());
                let e = rt
                    .block_on(complete_upload(&mem, &req(0x76, moved)))
                    .expect_err("a moved head publishes nothing");
                assert_eq!(e.code(), io::IO_SELECTION_MOVED);
                assert!(mem.rows_of::<ObjectHead>().is_empty(), "no head");
                assert!(mem.rows_of::<ObjectVersion>().is_empty(), "no version");
                assert!(initiated(&mem), "the upload stays open");
                // ALLOW: the head still selects nothing, as decided
                let out = rt
                    .block_on(complete_upload(&mem, &req(0x7B, ExpectedHead::NoVersion)))
                    .expect("an unmoved head commits");
                assert_eq!(
                    out.generation,
                    InternalGenerationId::from_bytes(raw(0x75)).unwrap()
                );
                let heads = mem.rows_of::<ObjectHead>();
                assert_eq!(heads.len(), 1);
                assert_eq!(heads[0].current, raw(0x75).to_vec());
            }

            /// S4.12 B1 test (1), through the REAL `route_put_with` ([`b1_route_part_and_complete`] at the record path,
            /// `inline_max = 0`, 4 MiB records). ALLOW: an UploadPart of 1000 bytes under `ec_layout = "4+2"` (at most
            /// one stripe, k x the record size) takes the coded plan, not copies: acknowledged `PartStaged` with its
            /// stripe committed by the part commit (one StripeDescriptor `0x25` row, scheme 0x8001, k 4, m 2, covering
            /// the part's 1000 bytes), four 250-byte data records on four distinct pools and two parity records on the
            /// other two, one record and one placement each, member `i` on pool `i` (CP-014's scan finds one record
            /// on each of the six pools; the oracle is the scan and the decoded descriptor, not the rows alone). After
            /// CompleteMultipartUpload (which references the part manifest unchanged), the object reads back exact
            /// with every pool open and with EVERY pair of the six pools lost. DENY: with three pools lost (beyond m)
            /// the GET is refused `IO_INTEGRITY_FAILURE` and no byte is released. Before B1 this part was 3 copies.
            #[test]
            fn s412_b1_a_coded_part_is_4_plus_2_and_reads_back_after_complete_with_any_two_pools_lost()
             {
                use nv_stx_format::stripe::{
                    CODING_SCHEME_SOFTWARE_CAUCHY_PROVISIONAL, decode_stripe_descriptor,
                };
                use nv_stx_metadata::records::record_directory::{
                    RecordDirectoryEntry, StripeDescriptorBody,
                };

                use crate::exec::audit_sealer::run_tests::Mem;
                use crate::exec::serve::drive_tests::ec_tests::{
                    ec_plain_measure, on_pools, read_back,
                };

                let (bed, mem, body, rt) = b1_route_part_and_complete("b1-coded", RECORD_PATH);
                let len = body.len() as u64;
                let descriptors = mem.rows_of::<StripeDescriptorBody>();
                assert_eq!(descriptors.len(), 1, "one StripeDescriptor (0x25) row");
                let d = decode_stripe_descriptor(descriptors[0].as_bytes()).unwrap();
                assert_eq!(
                    (d.coding_scheme, d.k, d.m),
                    (CODING_SCHEME_SOFTWARE_CAUCHY_PROVISIONAL, 4, 2)
                );
                assert_eq!(d.stripe_data_length, len, "the stripe is the whole part");
                assert_eq!(d.fragment_length, 250);
                assert_eq!(d.members.len(), 6);
                let entries = mem.rows_of::<RecordDirectoryEntry>();
                assert_eq!(
                    entries.len(),
                    6,
                    "4 data and 2 parity records, nothing else"
                );
                for e in &entries {
                    let s = e.stripe.as_ref().expect("every record names its stripe");
                    let i = s.member_index as usize;
                    assert_eq!(s.stripe_id, d.stripe_id.to_vec(), "member {i}: the stripe");
                    assert_eq!(
                        e.record_id,
                        d.members[i].record_id.to_vec(),
                        "the descriptor names member {i}'s record"
                    );
                    assert_eq!(e.placements.len(), 1, "member {i}: one placement");
                    // member i on pool i: data 0..4 on four distinct pools, parity on pools 4 and 5
                    assert_eq!(
                        e.placements[0].pool_id,
                        vec![0x90 + i as u8; 16],
                        "member {i}'s pool"
                    );
                }
                // CP-014's own scan: one record on each of the six pools, the descriptor's member there
                let scanned = rt.block_on(on_pools(&bed));
                for (i, held) in scanned.iter().enumerate() {
                    assert_eq!(held.len(), 1, "pool {i} holds one record");
                    assert_eq!(
                        held[0].as_bytes(),
                        &d.members[i].record_id,
                        "pool {i} holds member {i}"
                    );
                }
                let m = rt.block_on(ec_plain_measure(&bed, &mem, KEY, &body));
                assert!(
                    m.coded && m.descriptors == 1 && m.data == 4 && m.parity == 2,
                    "coded 4+2, never copied: {m:?}"
                );
                assert_eq!(m.get, "ok", "healthy GET: {m:?}");
                let rows = || {
                    let r = Mem::default();
                    *r.rows.lock().unwrap() = mem.rows.lock().unwrap().clone();
                    r
                };
                for a in 0..6 {
                    for b in a + 1..6 {
                        let (got, e) = rt.block_on(read_back(&bed, rows(), KEY, len, &[a, b]));
                        assert!(e.is_none(), "pools {a} and {b} lost: {e:?}");
                        assert!(
                            got == body,
                            "pools {a} and {b} lost: {} bytes back",
                            got.len()
                        );
                    }
                }
                for lost in [[0, 1, 2], [3, 4, 5], [0, 2, 5]] {
                    let (got, e) = rt.block_on(read_back(&bed, rows(), KEY, len, &lost));
                    assert!(
                        got.is_empty(),
                        "{lost:?} lost: {} bytes released",
                        got.len()
                    );
                    let e = e.unwrap_or_else(|| panic!("{lost:?} lost: read back whole"));
                    assert_eq!(
                        e.into_error().code(),
                        nv_stx_errors::io::IO_INTEGRITY_FAILURE,
                        "{lost:?} lost"
                    );
                }
            }

            /// S4.12 B1 test (4), CONVERTED by S4.12b B2 (nv-stx5's conversion of 15 November 2026; it asserted B1's
            /// interim rule, a part over one stripe stays 3 copies; B2 codes a part in several stripes), through the
            /// REAL `route_put_with` ([`b1_route_part_and_complete`] at 128-byte records, so one stripe is 512 bytes).
            /// ALLOW: an UploadPart of 1000 bytes, over one stripe and within one page (`ec_limits`: 2 stripes of 4
            /// records of 125 bytes), is coded by its part commit as two 4+2 stripes, never copied: two `0x25` rows,
            /// each stripe's 6 members on the 6 pools (CP-014's scan); after CompleteMultipartUpload the object reads
            /// back exact with every pair of the six pools lost. DENY: three lost releases nothing
            /// ([`b2_assert_route_striped`]).
            #[test]
            fn s412b_b2_a_part_over_one_stripe_is_coded_as_two_4_plus_2_stripes() {
                let limits = EngineLimits {
                    record_size: 128,
                    ..RECORD_PATH
                };
                assert_eq!(
                    nv_stx_object_io::pipeline::ec::ec_limits(1000, 4, &limits)
                        .map(|l| 1000u64.div_ceil(l.record_size)),
                    Ok(8),
                    "harness: the part is two stripes within one page"
                );
                assert!(1000 > 4 * limits.record_size, "harness: over one stripe");
                let (bed, mem, body, rt) = b1_route_part_and_complete("b2-over", limits);
                b2_assert_route_striped(&rt, &bed, &mem, &body, 6, 2, 0);
            }

            /// S4.12b B2 (part over one page, riding A2's chunk rule), through the REAL `route_put_with`
            /// ([`b1_route_part_and_complete`] at 50-byte records): an UploadPart of 1000 bytes needs 20 records, 5
            /// stripes, more than one page holds (at the 4 MiB default: a part over 64 MiB). Before B2 it was 3 full
            /// copies (`MultiStripe`). ALLOW: the arm codes it as five 4+2 stripes and its part commit stages two leaf
            /// pages (16 + 4 records) under an Interior root, each stripe's rows with the leaf of its last data record;
            /// never copied; after CompleteMultipartUpload it reads back exact with every pair of the six pools lost.
            /// DENY: three lost releases nothing ([`b2_assert_route_striped`]).
            #[test]
            fn s412b_b2_a_part_over_one_page_is_five_4_plus_2_stripes_over_two_leaf_pages() {
                let limits = EngineLimits {
                    record_size: 50,
                    ..RECORD_PATH
                };
                assert_eq!(
                    nv_stx_object_io::pipeline::ec::ec_limits(1000, 4, &limits)
                        .map(|l| 1000u64.div_ceil(l.record_size)),
                    Ok(20),
                    "harness: 5 stripes, 20 records, over one page"
                );
                let (bed, mem, body, rt) = b1_route_part_and_complete("b2-page", limits);
                b2_assert_route_striped(&rt, &bed, &mem, &body, 6, 5, 2);
            }

            /// S4.12 D1 x B1, through the REAL `route_put_with` ([`b1_route_part_and_complete_on`] at the record path,
            /// pool 5 past high-water, so five write pools). ALLOW: an UploadPart of 1000 bytes, which fits one k' = 3
            /// stripe (`ec_limits` with the plan's k: 3 records of 334 bytes), is coded 3+2 by its part commit on pools
            /// 0..5 (CP-014's scan: nothing on pool 5); after CompleteMultipartUpload the object reads back with any 2
            /// of the 5 lost; DENY: 3 of them lost releases nothing ([`d1_assert_route_coded`]).
            #[test]
            fn s412_d1_a_part_on_five_write_pools_that_fits_k_prime_records_is_coded_3_plus_2() {
                let (bed, mem, body, rt) =
                    b1_route_part_and_complete_on("d1-part-coded", RECORD_PATH, &[5]);
                d1_assert_route_coded(&rt, &bed, &mem, &body, 5);
            }

            /// S4.12 D1 x B1, CONVERTED by S4.12b B2 (nv-stx5's conversion; it asserted that a part over one k' stripe
            /// stays 3 copies; B2 codes a part in several stripes of the plan's own k'), through the REAL
            /// `route_put_with` at 300-byte records with pool 5 past high-water (five write pools). ALLOW: the
            /// 1000-byte part is over one 3+2 stripe (3 x 300 < 1000) and within one page, so `ec_limits` with k' = 3
            /// cuts it into 2 stripes of 3 records of 167 bytes, and its part commit codes it as two 3+2 stripes on
            /// pools 0..5, nothing on pool 5 (CP-014's scan), never copied; after Complete it reads back with every
            /// pair of the 5 lost. DENY: 3 of them lost releases nothing ([`b2_assert_route_striped`]).
            #[test]
            fn s412b_b2_a_part_on_five_write_pools_over_one_k_prime_stripe_is_two_3_plus_2_stripes()
            {
                use nv_stx_object_io::pipeline::ec::ec_limits;

                let limits = EngineLimits {
                    record_size: 300,
                    ..RECORD_PATH
                };
                assert!(
                    1000 > 3 * limits.record_size,
                    "harness: the part is over one 3+2 stripe"
                );
                assert_eq!(
                    ec_limits(1000, 3, &limits).map(|l| l.record_size),
                    Ok(167),
                    "harness: two stripes of 3 records"
                );
                let (bed, mem, body, rt) =
                    b1_route_part_and_complete_on("b2-d1-part", limits, &[5]);
                b2_assert_route_striped(&rt, &bed, &mem, &body, 5, 2, 0);
            }

            /// S4.12b B2 x D1, a part over one page at a k' that does not divide 16, through the REAL `route_put_with`
            /// at 50-byte records with pool 5 past high-water (five write pools, so 3+2): the 1000-byte part cuts into
            /// 7 stripes of 3 records of 48 bytes, 21 records over two leaf pages (16 + 5), so stripe 5 (records
            /// 15..18) spans the leaves and its rows commit with the second. ALLOW: coded as seven 3+2 stripes on pools
            /// 0..5, nothing on pool 5, never copied; after Complete it reads back exact with every pair of the 5 lost.
            /// DENY: 3 of them lost releases nothing ([`b2_assert_route_striped`]).
            #[test]
            fn s412b_b2_a_part_over_one_page_on_five_write_pools_is_seven_3_plus_2_stripes_spanning_its_leaves()
             {
                use nv_stx_object_io::pipeline::ec::ec_limits;

                let limits = EngineLimits {
                    record_size: 50,
                    ..RECORD_PATH
                };
                assert_eq!(
                    ec_limits(1000, 3, &limits)
                        .map(|l| (l.record_size, 1000u64.div_ceil(l.record_size))),
                    Ok((48, 21)),
                    "harness: 7 stripes of 3, 21 records over one page"
                );
                let (bed, mem, body, rt) =
                    b1_route_part_and_complete_on("b2-d1-page", limits, &[5]);
                b2_assert_route_striped(&rt, &bed, &mem, &body, 5, 7, 2);
            }

            /// q79 C4 (design note S6.19-q79-design-chunked), with `object_meta_one_sync_multi_record` on: a PutObject
            /// of 40 records (16-byte records, a 640-byte body in the admission vectors' range) through the REAL
            /// `route_put_with` and the REAL publication port (`MdPublisher` over the in-memory store) is held as a
            /// chain and answered one-sync. ALLOW: its final record carries OBJECT_META v6 (chain of 3 chunks, the final
            /// chunk's 7 earlier records listed); the background publication publishes ONE version chunked under the
            /// identities minted at admit (the v6's final chunk manifest is a staged page), with an answered kind-6
            /// handoff and no kind 4. DENY (review HIGH on C4): with multi-record one-sync on but
            /// `object_meta_one_sync_chained` off (its default until the replay reads v6, C5) the same body takes
            /// two-sync (no mark, published before the answer).
            #[test]
            fn q79_c4_a_chained_body_is_answered_one_sync_and_published_chunked() {
                use nv_stx_cp_019_tikv_metadata::record_value::encode_owned;
                use nv_stx_format::object_meta::ObjectMetaV1;
                use nv_stx_metadata::authority::{
                    BucketRecordKey, GuardedTxn, MarkerPut, MetadataAuthority, MetadataScope,
                    NamespaceKey, PolicyStripeKey, ScopePurpose, StripeScope, TxnOptions,
                    commit_placed,
                };
                use nv_stx_metadata::records::outbox::{OutboxEvent, event_type};
                use nv_stx_metadata::records::policy_state::Versioning;
                use nv_stx_metadata::records::publication::{
                    MarkerOutcome, ObjectVersion, PublicationMarker,
                };
                use nv_stx_metadata::records::record_directory::ManifestPageBody;
                use nv_stx_object_io::pipeline::gc_handoff::Handoff;

                use crate::exec::audit_sealer::run_tests::ctx;
                use crate::exec::tests::bed_view;

                const LEN: usize = 640;
                let body: Vec<u8> = (0..LEN).map(|i| (i * 131 % 251) as u8).collect();
                let sha = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &body)
                    .as_ref()
                    .to_vec();
                let md5 = vec![0x3D; 16];
                let limits = EngineLimits {
                    record_size: 16,
                    ..RECORD_PATH
                };
                let rt = tokio::runtime::Builder::new_multi_thread()
                    .worker_threads(4)
                    .enable_all()
                    .build()
                    .unwrap();
                let bucket: BucketId = tid(BUCKET);
                let mut record = bed_view::bucket_record(BucketState::Active);
                record.versioning = Versioning::Unversioned as i32;
                let bucket_key = BucketRecordKey { bucket };
                let policy = || {
                    let mut m = bed_view::store(BucketState::Active);
                    let key = bucket_key.encode_in(&ns(A)).unwrap();
                    let value = encode_owned(&ns(A), &key, &record).unwrap();
                    m.insert(key, value);
                    m
                };
                let seed = |md: &Outbox| {
                    let sc = MetadataScope::from_verified(&ctx(), ScopePurpose::ObjectIo).unwrap();
                    let mut t = rt
                        .block_on(md.mem.begin(&sc, TxnOptions::publication(sc.deadline())))
                        .unwrap();
                    let stripe0 = PolicyStripeKey {
                        scope: StripeScope::Namespace,
                        stripe: 0,
                    };
                    t.put(&stripe0, &bed_view::stripe0(4)).unwrap();
                    t.put(&bucket_key, &record).unwrap();
                    rt.block_on(commit_placed(
                        t,
                        MarkerPut::standalone,
                        PublicationMarker {
                            commit_id: raw(0x67).to_vec(),
                            outcome: MarkerOutcome::Committed as i32,
                            bucket_id: bucket.as_bytes().to_vec(),
                            key: Vec::new(),
                            generation: raw(0x67).to_vec(),
                            expires_after_ns: 0,
                        },
                    ))
                    .unwrap();
                };
                for on in [true, false] {
                    let md = Arc::new(Outbox::default());
                    seed(&md);
                    let ack = crate::exec::bench_ack::object_meta_gate(None, true).unwrap();
                    ack.set_multi_record(true);
                    ack.set_chained(on);
                    let b = BenchPut {
                        ack: Arc::clone(&ack),
                        publisher: Arc::clone(&md) as Arc<dyn BgPublish>,
                        live: None,
                        rt: rt.handle().clone(),
                        #[cfg(feature = "dev-failpoints")]
                        failpoints: Arc::default(),
                    };
                    let mut p = permit(LEN as u64, sha.clone(), md5.clone(), Vec::new());
                    sign_permit(&mut p, &permit_key()).unwrap();
                    let mut s = Script::default();
                    s.inbox.extend([
                        window(&body, crc32c(&body)),
                        ev(Event::StreamEnd(px::StreamEnd {
                            total_len: LEN as u64,
                        })),
                        ev(Event::FinalValidationPermit(p)),
                    ]);
                    let store = MemStore::default();
                    let (r, log) = captured_log(|| {
                        serve_bench_wired(
                            &mut s,
                            &*md,
                            Some(b),
                            &rt,
                            limits,
                            policy(),
                            |t| t.declared_len = Some(LEN as u64),
                            |_| Wiring {
                                store: &store,
                                scope: store_scope(),
                                stripe: None,
                                ec: None,
                            },
                        )
                    });
                    let c = r.unwrap_or_else(|f| {
                        panic!("on {on}: {:?} {}; log: {log}", f.status, f.error.code())
                    });
                    let o = committed_put(&c).clone();
                    assert_eq!(o.commit_id, vec![0xC1; 16], "on {on}");
                    let written = store.written.lock().unwrap().clone();
                    assert_eq!(written.len(), 40, "on {on}: every record written");
                    let metas = store.metas.lock().unwrap().clone();
                    if on {
                        assert!(ack.wait_bucket(bucket, READ_BARRIER));
                        assert_eq!(
                            ack.counts(),
                            (1, 0),
                            "answered early, published in the background"
                        );
                        assert_eq!(metas.len(), 1, "one carrier");
                        let m = ObjectMetaV1::decode(&metas[0].1).unwrap();
                        let chain = m.chain.clone().expect("a v6 carrier");
                        assert_eq!(chain.chunks, 3);
                        assert_eq!(m.earlier.len(), 7, "the final chunk's earlier records");
                        assert_eq!(m.logical_length, LEN as u64);
                        let pages = md.mem.rows_of::<ManifestPageBody>();
                        assert!(
                            pages.len() >= 3,
                            "three staged chunk pages (and the version's root): {}",
                            pages.len()
                        );
                        let handoffs: Vec<Handoff> = md
                            .mem
                            .rows_of::<OutboxEvent>()
                            .into_iter()
                            .filter(|e| {
                                e.r#type
                                    == event_type(nv_stx_metadata::outbox::EventClass::GcHandoff)
                            })
                            .filter_map(|e| Handoff::decode(&e.data))
                            .collect();
                        assert!(
                            handoffs.iter().any(|h| matches!(
                                h,
                                Handoff::AnsweredStagedChunks { chunks, .. }
                                    if chunks.len() == 3
                                        && chunks[2].as_bytes() == &chain.final_manifest_id
                            )),
                            "the answered kind-6 handoff names the admit identities: {handoffs:?}"
                        );
                        assert!(
                            !handoffs
                                .iter()
                                .any(|h| matches!(h, Handoff::StagedChunks { .. })),
                            "never kind 4 for an answered PUT"
                        );
                    } else {
                        assert!(metas.is_empty(), "the chained key off: no mark");
                        assert_eq!(ack.counts(), (0, 0), "no background publication");
                    }
                    assert_eq!(
                        md.mem.rows_of::<ObjectVersion>().len(),
                        1,
                        "on {on}: one version"
                    );
                    assert_eq!(
                        md.outcomes.lock().unwrap().len(),
                        1,
                        "on {on}: published once"
                    );
                }
            }

            /// E3b-2 HIGH fix: what a background publication was asked to publish, recorded on entry (before any hold):
            /// the answered PUT's own job, rebuilt, and the template a test's key writer builds its version of the same
            /// key from.
            #[derive(Clone)]
            struct Entered {
                ctx: RequestContext,
                put: PutRequest,
                receipt: DurabilityReceipt,
                len: u64,
                sha256: Option<[u8; 32]>,
                etag: Vec<u8>,
                placement: u64,
                commit_id: CommitId,
                manifest_id: nv_stx_types::id::ManifestId,
                committed_at_ns: i64,
                audit_event_id: AuditEventId,
                outbox_event_id: nv_stx_types::id::OutboxEventId,
                handoff_event_id: nv_stx_types::id::OutboxEventId,
            }

            impl Entered {
                fn of(req: &PublishRequest<'_>) -> Self {
                    Self {
                        ctx: req.ctx.clone(),
                        put: req.put.clone(),
                        receipt: req.receipts[0].clone(),
                        len: req.verdict.actual_len(),
                        sha256: req.verdict.digest().copied(),
                        etag: req.etag.clone(),
                        placement: req.placement_generation,
                        commit_id: req.commit_id,
                        manifest_id: req.manifest_id,
                        committed_at_ns: req.committed_at_ns,
                        audit_event_id: req.audit_event_id,
                        outbox_event_id: req.outbox_event_id,
                        handoff_event_id: req.handoff_event_id,
                    }
                }

                /// The answered PUT's own background job, as `PutExec::permit_early` built it.
                fn own_job(&self) -> crate::exec::bench_ack::Job {
                    let (ready, verdict) = nv_stx_object_io::pipeline::put::PutReady::recovered(
                        self.commit_id,
                        self.len,
                        self.sha256,
                        self.receipt.clone(),
                    )
                    .unwrap();
                    crate::exec::bench_ack::Job {
                        ctx: Arc::new(self.ctx.clone()),
                        put: self.put.clone(),
                        verdict,
                        ready,
                        commit_id: self.commit_id,
                        manifest_id: self.manifest_id,
                        etag: self.etag.clone(),
                        committed_at_ns: self.committed_at_ns,
                        // S6.23 A2: a live early answer's stamp is a raw TSO of this process
                        tso_ordered: true,
                        placement_generation: self.placement,
                        audit_event_id: self.audit_event_id,
                        outbox_event_id: self.outbox_event_id,
                        handoff_event_id: self.handoff_event_id,
                        chunks: Vec::new(),
                        staged_event_id: None,
                        // slice 2 of SEAM-21: an unlimited bucket, no W1 decision and no in-process hold
                        quota: None,
                        hold: None,
                        part: None,
                        complete: None,
                        disposition: None,
                    }
                }

                /// Another version of the same key: generation, commit, record and event IDs from `g`, committed at
                /// `at_ns`, unconditional (a key writer's commit: a normal-path PUT's or a Complete's).
                fn writer_job(&self, g: u8, at_ns: i64) -> crate::exec::bench_ack::Job {
                    let commit_id: CommitId = tid(g);
                    let mut receipt = self.receipt.clone();
                    receipt.record_id = tid(g);
                    let (ready, verdict) = nv_stx_object_io::pipeline::put::PutReady::recovered(
                        commit_id,
                        self.len,
                        self.sha256,
                        receipt,
                    )
                    .unwrap();
                    crate::exec::bench_ack::Job {
                        ctx: Arc::new(self.ctx.clone()),
                        put: PutRequest {
                            generation: InternalGenerationId::from_bytes(raw(g)).unwrap(),
                            conditional: PutCondition::None,
                            ..self.put.clone()
                        },
                        verdict,
                        ready,
                        commit_id,
                        manifest_id: tid(g),
                        etag: self.etag.clone(),
                        committed_at_ns: at_ns,
                        // S6.23 A2: the key writer's commit time is a raw TSO of this process
                        tso_ordered: true,
                        placement_generation: self.placement,
                        audit_event_id: tid(g),
                        outbox_event_id: tid(g),
                        handoff_event_id: tid(g.wrapping_add(1)),
                        chunks: Vec::new(),
                        staged_event_id: None,
                        // slice 2 of SEAM-21: an unlimited bucket, no W1 decision and no in-process hold
                        quota: None,
                        hold: None,
                        part: None,
                        complete: None,
                        disposition: None,
                    }
                }
            }

            /// E3b-2 HIGH fix: the background port of an answered PUT over the REAL publication ([`Outbox`]): it records
            /// each request on entry ([`Entered`]), holds it until [`Gate::release`] (the harness's hold, as [`Held`]),
            /// then publishes it over `md` and records when that returned.
            struct Gate {
                md: Arc<Outbox>,
                open: Mutex<bool>,
                cv: Condvar,
                entered: Mutex<Vec<Entered>>,
                landed: Mutex<Option<std::time::Instant>>,
            }

            impl Gate {
                fn new(md: &Arc<Outbox>) -> Self {
                    Self {
                        md: Arc::clone(md),
                        open: Mutex::new(false),
                        cv: Condvar::new(),
                        entered: Mutex::new(Vec::new()),
                        landed: Mutex::new(None),
                    }
                }

                fn release(&self) {
                    *self.open.lock().unwrap() = true;
                    self.cv.notify_all();
                }

                /// Blocks until [`Self::release`].
                fn wait_open(&self) {
                    let mut open = self.open.lock().unwrap();
                    while !*open {
                        open = self.cv.wait(open).unwrap();
                    }
                }

                /// The first request the port entered, waited for (the answered PUT's thread reaches it after its turn).
                fn first_entered(&self) -> Entered {
                    let until = std::time::Instant::now() + READ_BARRIER;
                    loop {
                        if let Some(e) = self.entered.lock().unwrap().first() {
                            return e.clone();
                        }
                        assert!(
                            std::time::Instant::now() < until,
                            "harness: the publication never began"
                        );
                        std::thread::sleep(Duration::from_millis(2));
                    }
                }
            }

            impl Publish for Gate {
                async fn publish(
                    &self,
                    req: &PublishRequest<'_>,
                ) -> Result<PublishOutcome, NvStxError> {
                    self.entered.lock().unwrap().push(Entered::of(req));
                    self.wait_open();
                    let out = self.md.publish(req).await;
                    *self.landed.lock().unwrap() = Some(std::time::Instant::now());
                    out
                }

                async fn reconcile(
                    &self,
                    ctx: &RequestContext,
                    put: &PutRequest,
                    commit_id: CommitId,
                ) -> Result<Reconciled, NvStxError> {
                    self.md.reconcile(ctx, put, commit_id).await
                }

                async fn marker(
                    &self,
                    ctx: &RequestContext,
                    put: &PutRequest,
                    commit_id: CommitId,
                ) -> Result<nv_stx_object_io::pipeline::reconcile::MarkerState, NvStxError>
                {
                    self.md.marker(ctx, put, commit_id).await
                }
            }

            /// One-sync PUT A over `gate` under `ack`: answered with its carried ref while its publication is held.
            /// Answers A's `Completed` and what its publication was asked to publish.
            fn answered_and_held(
                ack: &Arc<BenchAck>,
                gate: &Arc<Gate>,
                rt: &tokio::runtime::Runtime,
            ) -> (px::Completed, Entered) {
                let sync = Pub::new(Then::Commit);
                let mut s = Script::default();
                three_byte_put(&mut s);
                let b = BenchPut {
                    ack: Arc::clone(ack),
                    publisher: Arc::clone(gate) as Arc<dyn BgPublish>,
                    live: None,
                    rt: rt.handle().clone(),
                    #[cfg(feature = "dev-failpoints")]
                    failpoints: Arc::default(),
                };
                let c = serve_bench_on(
                    &mut s,
                    &sync,
                    Some(b),
                    rt,
                    RECORD_PATH,
                    &MemStore::default(),
                )
                .unwrap();
                assert!(
                    c.audit.as_ref().is_some_and(|a| a.required),
                    "a carried ref"
                );
                assert_eq!(sync.count(), 0, "harness: answered early");
                let a = gate.first_entered();
                assert_eq!(
                    a.commit_id.as_bytes().as_slice(),
                    committed_put(&c).commit_id.as_slice()
                );
                (c, a)
            }

            /// A runtime with a timer (the real publication's conflict backoff sleeps on it, SEAM-05 INV-IO-52).
            fn timed_runtime() -> tokio::runtime::Runtime {
                tokio::runtime::Builder::new_current_thread()
                    .enable_time()
                    .build()
                    .unwrap()
            }

            /// The committed `audit.required` rows of `md` whose event is `event_id`.
            fn e11_rows_of(md: &Outbox, event_id: &[u8]) -> usize {
                md.e11_rows()
                    .into_iter()
                    .filter(|row| {
                        nv_stx_telemetry::audit::decode(&row.data)
                            .unwrap()
                            .event()
                            .event_id
                            == event_id
                    })
                    .count()
            }

            /// `f`'s result and every line it logged on this thread at WARN or above, as plain text.
            fn captured_log<T>(f: impl FnOnce() -> T) -> (T, String) {
                #[derive(Clone, Default)]
                struct Log(Arc<Mutex<Vec<u8>>>);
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
                    .with_max_level(tracing::Level::WARN)
                    .finish();
                let out = tracing::subscriber::with_default(sub, f);
                let text = String::from_utf8(log.0.lock().unwrap().clone()).unwrap();
                (out, text)
            }

            /// E3b-2 HIGH fix, test 1 (DENY; SEAM-18 INV-TEL-02, SEAM-05 INV-IO-45 and INV-IO-48): a one-sync PUT A is
            /// answered with T_A and its carried ref while its background publication is held. A key writer C of the
            /// same key (a normal-path PUT or a CompleteMultipartUpload: `bench_ack::fence_key_writer`, then its commit
            /// time through `route_put::commit_time_under` from a fresh TSO, then its unconditional commit, exactly as
            /// both product paths take them) starts, and does not take T_C while A is unpublished. Once A's publication
            /// is released, A commits first: its marker is Committed, exactly one E11 row carries A's event, and its
            /// carried ref resolves; then C commits with T_C > T_A (the publication order is A, C), and no
            /// superseded alarm was raised. Both publications are the REAL one over the in-memory store.
            /// Falsification: a fence that does not mark or wait lets C take T_C and commit first, and A's late
            /// publication is superseded: "A never audited / ref Pending".
            #[test]
            fn e3b2_a_key_writer_never_supersedes_an_answered_put_before_its_publication() {
                use crate::exec::bench_ack::{fence_key_writer, publish_job};
                use nv_stx_object_io::pipeline::reconcile::MarkerState;
                let rt = runtime();
                let md = Arc::new(Outbox::default());
                let gate = Arc::new(Gate::new(&md));
                let ack = crate::exec::bench_ack::object_meta_gate(None, true).unwrap();
                let (c, a) = answered_and_held(&ack, &gate, &rt);
                let audit = c.audit.clone().unwrap();
                let (_, a_event, a_commit) = carried_parts(&audit.persisted);
                assert_eq!(ack.pending(tid(BUCKET)), 1, "A answered, unpublished");
                let c_committed = AtomicBool::new(false);
                let ((t_c, c_commit), c_waited) = std::thread::scope(|sc| {
                    let writer = sc.spawn(|| {
                        let stand_ins = bed_view::fixture();
                        let reads =
                            ExecReads::new(bed_view::store(BucketState::Active), &stand_ins);
                        let crt = timed_runtime();
                        let fence = fence_key_writer(
                            Some(&ack),
                            tid(BUCKET),
                            KEY,
                            nv_stx_errors::Deadline::after(
                                std::time::Instant::now(),
                                Duration::from_secs(30),
                            ),
                        )
                        .expect("granted once A settled");
                        let t_c = crate::exec::route_put::commit_time_under(
                            &reads,
                            crt.handle(),
                            a.ctx.scope(),
                            true,
                            crate::stamp::tests::ANY,
                            fence.as_ref(),
                        )
                        .expect("a TSO");
                        let job = a.writer_job(0x61, t_c);
                        publish_job(&*md, crt.handle(), &job).expect("C commits");
                        c_committed.store(true, AtomicOrdering::SeqCst);
                        drop(fence);
                        (t_c, job.commit_id)
                    });
                    std::thread::sleep(Duration::from_millis(200));
                    let waited = !c_committed.load(AtomicOrdering::SeqCst);
                    gate.release();
                    (writer.join().unwrap(), waited)
                });
                assert!(ack.wait_bucket(tid(BUCKET), READ_BARRIER));
                let resolved = resolve_carried(&md, rt.handle(), &a.ctx, &a.put, &audit.persisted);
                let a_rows = e11_rows_of(&md, &a_event);
                assert!(
                    matches!(&resolved, Resolved::Committed(at) if at.len() == 1) && a_rows == 1,
                    "A never audited / ref Pending: resolved {resolved:?}, {a_rows} E11 row(s) of A's event, \
                     superseded alarms {}",
                    ack.answered_publications_superseded()
                );
                assert_eq!(
                    md.marker_on(rt.handle(), &a.ctx, &a.put, a_commit).unwrap(),
                    MarkerState::Committed
                );
                assert!(c_waited, "C committed before A's publication was released");
                assert!(t_c > a.committed_at_ns, "T_C > T_A");
                let order: Vec<CommitId> = md
                    .outcomes
                    .lock()
                    .unwrap()
                    .iter()
                    .map(|o| o.commit_id)
                    .collect();
                assert_eq!(order, vec![a_commit, c_commit], "A commits, then C");
                assert_eq!(
                    ack.answered_publications_superseded(),
                    0,
                    "no superseded alarm"
                );
                assert_eq!(ack.counts(), (1, 0));
            }

            /// The Dispatch edit that makes a PUT of the same key ineligible for an early answer (its OBJECT_META past
            /// the v2 bound, as `e3_metadata_past_the_v2_bound_falls_back_to_two_sync_and_still_succeeds`), so it is a
            /// normal-path PUT: a key writer.
            fn past_the_v2_bound(p: &mut px::PutTarget) {
                use nv_stx_format::object_meta::{FIXED, MAX_OBJECT_META_LEN, MAX_PRINCIPAL};
                let content_type = vec![b'x'; 1024];
                let max = MAX_OBJECT_META_LEN
                    - FIXED
                    - MAX_PRINCIPAL
                    - 64
                    - KEY.len()
                    - content_type.len();
                p.content_type = content_type;
                p.user_metadata = metadata_of_fit_term(max + 1);
            }

            /// E3b-2 HIGH fix, test 1 through the PUT arm (the wiring of `route_put::bench_permit`): with A answered and
            /// its publication held, a normal-path PUT C of the same key (ineligible: its OBJECT_META does not fit) does
            /// not publish while A is unpublished; once A's publication is released and lands, C publishes, with
            /// `committed_at_ns` later than T_A, and both are answered. PRESERVE: A's ref resolves, no alarm.
            #[test]
            fn e3b2_a_normal_path_put_of_the_key_waits_for_the_answered_put_through_the_put_arm() {
                let rt = runtime();
                let md = Arc::new(Outbox::default());
                let gate = Arc::new(Gate::new(&md));
                let ack = crate::exec::bench_ack::object_meta_gate(None, true).unwrap();
                let (c, a) = answered_and_held(&ack, &gate, &rt);
                let audit = c.audit.clone().unwrap();
                let c_done = AtomicBool::new(false);
                let (c_result, c_times, c_waited) = std::thread::scope(|sc| {
                    let writer = sc.spawn(|| {
                        let crt = runtime();
                        let sync = Pub::new(Then::Commit);
                        let mut s = Script::default();
                        three_byte_put(&mut s);
                        let b = BenchPut {
                            ack: Arc::clone(&ack),
                            publisher: Arc::clone(&gate) as Arc<dyn BgPublish>,
                            live: None,
                            rt: crt.handle().clone(),
                            #[cfg(feature = "dev-failpoints")]
                            failpoints: Arc::default(),
                        };
                        let r = serve_bench_target(
                            &mut s,
                            &sync,
                            Some(b),
                            &crt,
                            RECORD_PATH,
                            &MemStore::default(),
                            past_the_v2_bound,
                        );
                        let published_at = std::time::Instant::now();
                        c_done.store(true, AtomicOrdering::SeqCst);
                        let times: Vec<i64> = sync
                            .seen
                            .borrow()
                            .iter()
                            .map(|s| s.committed_at_ns)
                            .collect();
                        (r.map(|c| c.audit.is_some()), (times, published_at))
                    });
                    std::thread::sleep(Duration::from_millis(200));
                    let waited = !c_done.load(AtomicOrdering::SeqCst);
                    gate.release();
                    let (r, t) = writer.join().unwrap();
                    (r, t, waited)
                });
                assert!(
                    c_waited,
                    "the normal-path PUT published before the answered PUT's publication"
                );
                assert!(c_result.is_ok(), "C answered: {c_result:?}");
                let (times, published_at) = c_times;
                assert_eq!(times.len(), 1, "C published once, on the normal port");
                assert!(times[0] > a.committed_at_ns, "T_C > T_A");
                let landed = gate.landed.lock().unwrap().expect("A's publication landed");
                assert!(landed <= published_at, "A landed before C returned");
                assert!(ack.wait_bucket(tid(BUCKET), READ_BARRIER));
                assert!(matches!(
                    resolve_carried(&md, rt.handle(), &a.ctx, &a.put, &audit.persisted),
                    Resolved::Committed(at) if at.len() == 1
                ));
                assert_eq!(ack.answered_publications_superseded(), 0);
            }

            /// E3b-2 HIGH fix, item 6 (nv-stx5's question). Once a key writer C has fenced the key (and taken T_C), a
            /// later eligible one-sync PUT A' of the key gets no early place: it takes the normal path (a key writer
            /// itself, granted at once since the key holds no answered place) and is answered after its own
            /// synchronous publication with the two-sync answer (its T1 outbox ref), never a new error: the same answer
            /// two normal-path writers of one key get today. PRESERVE: with C's fence gone, the same PUT is answered
            /// early again.
            #[test]
            fn e3b2_a_one_sync_put_while_a_key_writer_is_pending_takes_the_normal_path() {
                use crate::exec::bench_ack::fence_key_writer;
                let rt = runtime();
                let held = Arc::new(Held::default());
                held.release();
                let ack = crate::exec::bench_ack::object_meta_gate(None, true).unwrap();
                let c_fence = fence_key_writer(
                    Some(&ack),
                    tid(BUCKET),
                    KEY,
                    nv_stx_errors::Deadline::after(
                        std::time::Instant::now(),
                        Duration::from_secs(5),
                    ),
                )
                .unwrap()
                .expect("C's fence");
                // the SEAM-05 owner's ruling (b): C's raw stamp (the earliest TSO); no answered PUT of the key, so it
                // is granted
                let t_c = c_fence
                    .issue(crate::exec::bench_ack::CommitAt::Tso(0))
                    .expect("no answered stamp of the key");
                let sync = Pub::new(Then::Commit);
                let mut s = Script::default();
                three_byte_put(&mut s);
                let c = serve_bench(
                    &mut s,
                    &sync,
                    Some(bench(&ack, &held, None, &rt)),
                    &rt,
                    RECORD_PATH,
                )
                .expect("A' answered, as two normal-path writers are today");
                assert_eq!(
                    sync.count(),
                    1,
                    "A' published on the normal path before its answer"
                );
                assert!(held.seen().is_empty(), "no early answer while C is pending");
                assert_eq!(ack.counts(), (0, 0));
                assert!(
                    sync.seen.borrow()[0].committed_at_ns > t_c,
                    "A' took its time after C's"
                );
                let audit = c.audit.expect("the two-sync answer's evidence");
                assert!(audit.required);
                assert!(matches!(
                    nv_stx_telemetry::audit::decode_audit_ref(&audit.persisted)
                        .unwrap()
                        .position,
                    Some(nv_stx_telemetry::audit::proto::audit_ref::Position::Outbox(
                        _
                    ))
                ));
                drop(c_fence);
                // PRESERVE: C's commit ended; the key's PUTs are answered early again
                let sync = Pub::new(Then::Commit);
                let mut s = Script::default();
                three_byte_put(&mut s);
                serve_bench(
                    &mut s,
                    &sync,
                    Some(bench(&ack, &held, None, &rt)),
                    &rt,
                    RECORD_PATH,
                )
                .unwrap();
                assert_eq!(sync.count(), 0, "answered early");
                assert!(ack.wait_bucket(tid(BUCKET), READ_BARRIER));
                assert_eq!(held.seen().len(), 1);
            }

            /// E3b-2 HIGH fix, test 4 (the safety net; owner condition 3), live path only. A one-sync PUT whose
            /// background publication is superseded (its port answers G3's `IO_PRECONDITION_FAILED`) still ends `Ok` on
            /// its thread (counted published, not lost; the process does not stop) and raises the integrity alarm (its
            /// counter). Over the REAL publication, with a newer version of the key committed first without the fence
            /// (the HIGH's shape), the live arm (`publish_answered`) answers `Ok`, logs one ERROR naming
            /// `IO_INTEGRITY_FAILURE`, counts it, and publishes nothing (no marker: terminal, no retry, no withdraw).
            /// DENY of a false alarm: the crash replay's entry (`publish_settled`) over the same superseded job answers
            /// `Ok` with no alarm and no count, and a live publication that commits raises none.
            #[test]
            fn e3b2_a_superseded_answered_publication_raises_the_integrity_alarm_and_stays_ok() {
                use crate::exec::bench_ack::{publish_answered, publish_job, publish_settled};
                use nv_stx_object_io::pipeline::reconcile::MarkerState;
                /// A background port that records the request and answers what G3 answers over a newer head.
                #[derive(Default)]
                struct Superseding(Mutex<Vec<Entered>>);
                impl Publish for Superseding {
                    async fn publish(
                        &self,
                        req: &PublishRequest<'_>,
                    ) -> Result<PublishOutcome, NvStxError> {
                        self.0.lock().unwrap().push(Entered::of(req));
                        Err(NvStxError::builder(io::IO_PRECONDITION_FAILED).build())
                    }
                    async fn reconcile(
                        &self,
                        _: &RequestContext,
                        _: &PutRequest,
                        _: CommitId,
                    ) -> Result<Reconciled, NvStxError> {
                        panic!("the settling arm never reconciles");
                    }
                    async fn marker(
                        &self,
                        _: &RequestContext,
                        _: &PutRequest,
                        _: CommitId,
                    ) -> Result<nv_stx_object_io::pipeline::reconcile::MarkerState, NvStxError>
                    {
                        panic!("a superseded publication reads no marker");
                    }
                }
                let rt = runtime();
                let port = Arc::new(Superseding::default());
                let ack = crate::exec::bench_ack::object_meta_gate(None, true).unwrap();
                let sync = Pub::new(Then::Commit);
                let mut s = Script::default();
                three_byte_put(&mut s);
                let b = BenchPut {
                    ack: Arc::clone(&ack),
                    publisher: Arc::clone(&port) as Arc<dyn BgPublish>,
                    live: None,
                    rt: rt.handle().clone(),
                    #[cfg(feature = "dev-failpoints")]
                    failpoints: Arc::default(),
                };
                serve_bench(&mut s, &sync, Some(b), &rt, RECORD_PATH).expect("answered early");
                assert!(ack.wait_bucket(tid(BUCKET), READ_BARRIER));
                assert_eq!(
                    ack.answered_publications_superseded(),
                    1,
                    "the background thread's alarm counted"
                );
                assert_eq!(ack.counts(), (1, 0), "Ok on its thread: not lost, no stop");
                // over the REAL publication, on this thread (a log subscriber is per thread)
                let a = port.0.lock().unwrap()[0].clone();
                let mrt = timed_runtime();
                let md = Outbox::default();
                let newer = crate::exec::route_put::COMMIT_CLOCK.issue(a.committed_at_ns);
                publish_job(&md, mrt.handle(), &a.writer_job(0x62, newer))
                    .expect("C commits first");
                let job = a.own_job();
                let (out, log) = captured_log(|| publish_answered(&md, mrt.handle(), &job, &ack));
                out.expect("Ok: the client already has its answer");
                assert_eq!(
                    ack.answered_publications_superseded(),
                    2,
                    "the alarm counted"
                );
                assert!(
                    log.contains("ERROR")
                        && log.contains("IO_INTEGRITY_FAILURE")
                        && log.contains("INTEGRITY ALARM"),
                    "the integrity alarm: {log}"
                );
                assert_eq!(
                    md.marker_on(mrt.handle(), &a.ctx, &a.put, a.commit_id)
                        .unwrap(),
                    MarkerState::Absent,
                    "terminal: nothing published, nothing withdrawn"
                );
                assert_eq!(e11_rows_of(&md, a.audit_event_id.as_bytes()), 0);
                // DENY of a false alarm: the crash replay's entry over the same superseded job
                let (out, log) = captured_log(|| publish_settled(&md, mrt.handle(), &job));
                out.unwrap();
                assert_eq!(
                    ack.answered_publications_superseded(),
                    2,
                    "the replay's Superseded is never an alarm"
                );
                assert!(!log.contains("INTEGRITY ALARM"), "{log}");
                // PRESERVE: a live publication that commits raises none
                let fresh = Outbox::default();
                let (out, log) =
                    captured_log(|| publish_answered(&fresh, mrt.handle(), &job, &ack));
                out.unwrap();
                assert_eq!(ack.answered_publications_superseded(), 2);
                assert!(!log.contains("INTEGRITY ALARM"), "{log}");
                assert_eq!(
                    fresh
                        .marker_on(mrt.handle(), &a.ctx, &a.put, a.commit_id)
                        .unwrap(),
                    MarkerState::Committed
                );
            }

            /// S6.24 slice 1 (c), live path, over the REAL publication. An answered PUT whose publication meets a newer
            /// head (a newer version of the key committed first, without the fence; G3 refuses it):
            /// - DENY of a drop: answered under a versioned disposition, it is kept (never dropped): `Ok` on its thread,
            ///   nothing published (its marker absent, never withdrawn), counted kept and not superseded, its namespace's
            ///   segments held off the replay floor so the next start reads it again, and one ERROR alarm naming its
            ///   bucket, its key (redacted: no key bytes in a system log, SEAM-18 INV-TEL-10) and its generation;
            /// - PRESERVE: the same job answered unversioned takes the old superseded path, unchanged (its alarm and
            ///   count, no floor hold, no S6.24 alarm).
            #[test]
            fn s624_c_a_versioned_answered_put_meeting_a_newer_head_is_kept_never_dropped() {
                use crate::exec::bench_ack::{Job, publish_answered, publish_job};
                use nv_stx_object_io::pipeline::reconcile::MarkerState;
                use nv_stx_object_io::pipeline::versioning::{
                    PublicVersion, PublishDisposition, Supersede,
                };
                /// A background port that records the request and answers what G3 answers over a newer head.
                #[derive(Default)]
                struct Superseding(Mutex<Vec<Entered>>);
                impl Publish for Superseding {
                    async fn publish(
                        &self,
                        req: &PublishRequest<'_>,
                    ) -> Result<PublishOutcome, NvStxError> {
                        self.0.lock().unwrap().push(Entered::of(req));
                        Err(NvStxError::builder(io::IO_PRECONDITION_FAILED).build())
                    }
                    async fn reconcile(
                        &self,
                        _: &RequestContext,
                        _: &PutRequest,
                        _: CommitId,
                    ) -> Result<Reconciled, NvStxError> {
                        panic!("the settling arm never reconciles");
                    }
                }
                let rt = runtime();
                let port = Arc::new(Superseding::default());
                let ack = crate::exec::bench_ack::object_meta_gate(None, true).unwrap();
                let sync = Pub::new(Then::Commit);
                let mut s = Script::default();
                three_byte_put(&mut s);
                let b = BenchPut {
                    ack: Arc::clone(&ack),
                    publisher: Arc::clone(&port) as Arc<dyn BgPublish>,
                    live: None,
                    rt: rt.handle().clone(),
                    #[cfg(feature = "dev-failpoints")]
                    failpoints: Arc::default(),
                };
                serve_bench(&mut s, &sync, Some(b), &rt, RECORD_PATH).expect("answered early");
                assert!(ack.wait_bucket(tid(BUCKET), READ_BARRIER));
                let a = port.0.lock().unwrap()[0].clone();
                let superseded = ack.answered_publications_superseded();
                let mrt = timed_runtime();
                let md = Outbox::default();
                let newer = crate::exec::route_put::COMMIT_CLOCK.issue(a.committed_at_ns);
                publish_job(&md, mrt.handle(), &a.writer_job(0x62, newer))
                    .expect("C commits first");
                let scope = *a.ctx.scope();
                let (tenant, namespace) = (*scope.tenant.as_bytes(), *scope.namespace.as_bytes());
                assert!(
                    !ack.floor_holds(&tenant, &namespace),
                    "harness: nothing held yet"
                );
                // DENY of a drop: a versioned job is kept
                let versioned = Job {
                    disposition: Some(PublishDisposition {
                        version: PublicVersion::Versioned,
                        supersede: Supersede::Nothing,
                    }),
                    ..a.own_job()
                };
                assert!(versioned.versioned());
                let (out, log) = crate::exec::tests::captured(|| {
                    publish_answered(&md, mrt.handle(), &versioned, &ack)
                });
                out.expect("Ok: the client already has its answer");
                assert_eq!(ack.answered_versioned_kept(), 1, "kept, counted");
                // S6.24 V3 (c): the operator sees the held floor on the STATUS line (counts only, no key)
                let status = crate::exec::bench_ack::kept_floor_status();
                assert!(
                    status.contains("replay_floor=held") && !status.contains("redacted"),
                    "{status}"
                );
                assert_eq!(
                    ack.answered_publications_superseded(),
                    superseded,
                    "never the superseded drop"
                );
                assert!(
                    ack.floor_holds(&tenant, &namespace),
                    "its segments stay off the replay floor: the next start reads it again"
                );
                assert_eq!(
                    md.marker_on(mrt.handle(), &a.ctx, &a.put, a.commit_id)
                        .unwrap(),
                    MarkerState::Absent,
                    "nothing published, nothing withdrawn"
                );
                assert!(
                    log.contains("ERROR")
                        && log.contains("S6.24 INTEGRITY ALARM")
                        && log.contains("bucket=")
                        && log.contains("key=<redacted len=1>")
                        && log.contains("generation="),
                    "the alarm names bucket, key and generation: {log}"
                );
                // PRESERVE: the same job answered unversioned takes the old superseded path
                let ack2 = crate::exec::bench_ack::object_meta_gate(None, true).unwrap();
                let unversioned = a.own_job();
                assert!(!unversioned.versioned());
                let (out, log) = crate::exec::tests::captured(|| {
                    publish_answered(&md, mrt.handle(), &unversioned, &ack2)
                });
                out.unwrap();
                assert_eq!(ack2.answered_publications_superseded(), 1);
                assert_eq!(ack2.answered_versioned_kept(), 0);
                assert!(!ack2.floor_holds(&tenant, &namespace));
                assert!(!log.contains("S6.24"), "{log}");
                assert!(log.contains("INTEGRITY ALARM"), "the old alarm: {log}");
            }

            /// S6.24 slice 3 (XO ruling (B)): a background port over the in-memory store whose publications a writer
            /// lock refuses (`LK_LOCK_HELD`, nothing written) while `held` is set or `left` refusals remain.
            struct LockedOutbox<'a> {
                inner: &'a Outbox,
                held: std::sync::atomic::AtomicBool,
                left: std::sync::atomic::AtomicU32,
                refused: std::sync::atomic::AtomicU32,
            }
            impl<'a> LockedOutbox<'a> {
                fn new(inner: &'a Outbox, held: bool, left: u32) -> Self {
                    Self {
                        inner,
                        held: std::sync::atomic::AtomicBool::new(held),
                        left: std::sync::atomic::AtomicU32::new(left),
                        refused: std::sync::atomic::AtomicU32::new(0),
                    }
                }
                fn refuses(&self) -> bool {
                    use std::sync::atomic::Ordering::SeqCst;
                    let r = self.held.load(SeqCst)
                        || self
                            .left
                            .fetch_update(SeqCst, SeqCst, |n| n.checked_sub(1))
                            .is_ok();
                    if r {
                        self.refused.fetch_add(1, SeqCst);
                    }
                    r
                }
                fn refused(&self) -> u32 {
                    self.refused.load(std::sync::atomic::Ordering::SeqCst)
                }
            }
            impl Publish for LockedOutbox<'_> {
                async fn publish(
                    &self,
                    req: &PublishRequest<'_>,
                ) -> Result<PublishOutcome, NvStxError> {
                    if self.refuses() {
                        return Err(NvStxError::builder(nv_stx_errors::lk::LK_LOCK_HELD).build());
                    }
                    Publish::publish(self.inner, req).await
                }
                async fn reconcile(
                    &self,
                    ctx: &RequestContext,
                    put: &PutRequest,
                    commit_id: CommitId,
                ) -> Result<Reconciled, NvStxError> {
                    Publish::reconcile(self.inner, ctx, put, commit_id).await
                }
                async fn marker(
                    &self,
                    ctx: &RequestContext,
                    put: &PutRequest,
                    commit_id: CommitId,
                ) -> Result<nv_stx_object_io::pipeline::reconcile::MarkerState, NvStxError>
                {
                    Publish::marker(self.inner, ctx, put, commit_id).await
                }
            }

            /// S6.24 slice 3: an answered one-sync PUT `a` of `KEY` (its publication recorded, never landed), and a
            /// versioned job built from it.
            fn s624_slice3_answered() -> (Entered, crate::exec::bench_ack::Job) {
                use nv_stx_object_io::pipeline::versioning::{
                    PublicVersion, PublishDisposition, Supersede,
                };
                #[derive(Default)]
                struct Recording(Mutex<Vec<Entered>>);
                impl Publish for Recording {
                    async fn publish(
                        &self,
                        req: &PublishRequest<'_>,
                    ) -> Result<PublishOutcome, NvStxError> {
                        self.0.lock().unwrap().push(Entered::of(req));
                        Err(NvStxError::builder(io::IO_PRECONDITION_FAILED).build())
                    }
                    async fn reconcile(
                        &self,
                        _: &RequestContext,
                        _: &PutRequest,
                        _: CommitId,
                    ) -> Result<Reconciled, NvStxError> {
                        panic!("the settling arm never reconciles");
                    }
                }
                let rt = runtime();
                let port = Arc::new(Recording::default());
                let ack = crate::exec::bench_ack::object_meta_gate(None, true).unwrap();
                let sync = Pub::new(Then::Commit);
                let mut s = Script::default();
                three_byte_put(&mut s);
                let b = BenchPut {
                    ack: Arc::clone(&ack),
                    publisher: Arc::clone(&port) as Arc<dyn BgPublish>,
                    live: None,
                    rt: rt.handle().clone(),
                    #[cfg(feature = "dev-failpoints")]
                    failpoints: Arc::default(),
                };
                serve_bench(&mut s, &sync, Some(b), &rt, RECORD_PATH).expect("answered early");
                assert!(ack.wait_bucket(tid(BUCKET), READ_BARRIER));
                let a = port.0.lock().unwrap()[0].clone();
                let versioned = crate::exec::bench_ack::Job {
                    disposition: Some(PublishDisposition {
                        version: PublicVersion::Versioned,
                        supersede: Supersede::Nothing,
                    }),
                    ..a.own_job()
                };
                assert!(versioned.versioned());
                (a, versioned)
            }

            /// S6.24 slice 3 (XO ruling (B)), live path over the REAL publication. Key K's older versioned answer A is
            /// refused by a writer lock while a newer version B of K and an answer C of another key are queued:
            /// - ALLOW (in order): A is retried while it holds K's turn and commits once the lock goes; B, behind it,
            ///   commits after it: both markers Committed, nothing kept, no floor hold, no lock-refused count;
            /// - per-key only: while A is refused, B is not at K's front, and C (another key) takes its turn and
            ///   commits.
            /// - the lock's own operations of K (a heartbeat through `serve::fenced_lock_txn`) pass at once while A's
            ///   retry is pending; a PUT key writer of K still waits.
            #[test]
            fn s624_slice3_a_refused_older_version_commits_before_the_newer_one_and_other_keys_go_on()
             {
                use crate::exec::bench_ack::{Job, publish_answered};
                use nv_stx_object_io::pipeline::reconcile::MarkerState;
                let (a, older) = s624_slice3_answered();
                let mrt = timed_runtime();
                let md = Outbox::default();
                let locked = LockedOutbox::new(&md, true, 0);
                let ack = crate::exec::bench_ack::object_meta_gate(None, true).unwrap();
                let clock = &crate::exec::route_put::COMMIT_CLOCK;
                let newer = Job {
                    disposition: older.disposition,
                    ..a.writer_job(0x62, clock.issue(a.committed_at_ns))
                };
                let other = {
                    let j = a.writer_job(0x63, clock.issue(a.committed_at_ns));
                    Job {
                        put: PutRequest {
                            key: nv_stx_types::name::ObjectKey::from_wire_bytes(
                                b"s624-slice3-other",
                            )
                            .unwrap(),
                            ..j.put.clone()
                        },
                        ..j
                    }
                };
                let key = older.put.key.as_bytes().to_vec();
                let ta = ack.admit(older.put.bucket, &key).expect("A's place");
                let tb = ack.admit(older.put.bucket, &key).expect("B's place");
                let tc = ack
                    .admit(other.put.bucket, other.put.key.as_bytes())
                    .expect("C's place");
                std::thread::scope(|sc| {
                    let h = sc.spawn(|| {
                        ack.wait_turn(&ta);
                        let out = publish_answered(&locked, mrt.handle(), &older, &ack);
                        ack.finish(&ta);
                        out
                    });
                    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
                    while locked.refused() < 2 {
                        assert!(std::time::Instant::now() < deadline, "A was never retried");
                        std::thread::sleep(std::time::Duration::from_millis(5));
                    }
                    assert!(
                        !ack.is_turn(&tb),
                        "B waits behind A, which is still refused"
                    );
                    assert!(ack.is_turn(&tc), "another key keeps its turn");
                    // XO MAJOR ruling on #3253: the lock's own operations (heartbeat, release) of K never wait on
                    // A's retry, while every other key writer of K still does
                    let soon = || {
                        nv_stx_errors::Deadline::after(
                            std::time::Instant::now(),
                            std::time::Duration::from_secs(2),
                        )
                    };
                    let t0 = std::time::Instant::now();
                    let hb = crate::exec::serve::fenced_lock_txn(
                        Some(&ack),
                        older.put.bucket,
                        &older.put.key,
                        soon(),
                        || Ok(()),
                    );
                    assert!(
                        matches!(hb, Ok(Ok(()))),
                        "a heartbeat of K's lock passes while A's retry is pending: {hb:?}"
                    );
                    assert!(
                        t0.elapsed() < std::time::Duration::from_millis(500),
                        "at once, never waiting on the retry"
                    );
                    assert!(
                        crate::exec::bench_ack::fence_key_writer(
                            Some(&ack),
                            older.put.bucket,
                            &key,
                            nv_stx_errors::Deadline::after(
                                std::time::Instant::now(),
                                std::time::Duration::from_millis(200),
                            ),
                        )
                        .is_err(),
                        "a PUT key writer of K still waits behind A"
                    );
                    publish_answered(&md, mrt.handle(), &other, &ack).expect("C commits");
                    ack.finish(&tc);
                    assert!(!h.is_finished(), "A is still being retried");
                    locked
                        .held
                        .store(false, std::sync::atomic::Ordering::SeqCst);
                    h.join().unwrap().expect("A settles");
                });
                assert!(ack.is_turn(&tb), "A done: B's turn");
                publish_answered(&md, mrt.handle(), &newer, &ack).expect("B commits");
                ack.finish(&tb);
                for (j, what) in [(&older, "A"), (&newer, "B"), (&other, "C")] {
                    assert_eq!(
                        md.marker_on(mrt.handle(), &j.ctx, &j.put, j.commit_id)
                            .unwrap(),
                        MarkerState::Committed,
                        "{what} committed"
                    );
                }
                let scope = *older.ctx.scope();
                assert_eq!(ack.answered_versioned_kept(), 0, "nothing kept");
                assert!(!ack.floor_holds(scope.tenant.as_bytes(), scope.namespace.as_bytes()));
            }

            /// S6.24 slice 3, the bound (XO must-have 1): a lock that never goes. A is retried until the bound is spent,
            /// then kept as before (fail closed: marker absent, floor held, the lock-refused count and ONE alarm naming
            /// the in-order bound), and its key is released.
            #[test]
            fn s624_slice3_a_lock_held_past_the_bound_falls_back_to_kept_and_releases_the_key() {
                use crate::exec::bench_ack::publish_answered_within;
                use nv_stx_object_io::pipeline::reconcile::MarkerState;
                let (_, older) = s624_slice3_answered();
                let mrt = timed_runtime();
                let md = Outbox::default();
                let locked = LockedOutbox::new(&md, true, 0);
                let ack = crate::exec::bench_ack::object_meta_gate(None, true).unwrap();
                let t = std::time::Instant::now();
                let (out, log) = crate::exec::tests::captured(|| {
                    publish_answered_within(
                        &locked,
                        mrt.handle(),
                        &older,
                        &ack,
                        std::time::Duration::from_millis(400),
                    )
                });
                out.expect("Ok: the client already has its answer");
                assert!(t.elapsed() < std::time::Duration::from_secs(10), "bounded");
                assert!(locked.refused() >= 2, "retried before the fallback");
                assert_eq!(
                    md.marker_on(mrt.handle(), &older.ctx, &older.put, older.commit_id)
                        .unwrap(),
                    MarkerState::Absent,
                    "nothing published, nothing withdrawn"
                );
                let scope = *older.ctx.scope();
                assert!(
                    ack.floor_holds(scope.tenant.as_bytes(), scope.namespace.as_bytes()),
                    "kept off the replay floor for the next start"
                );
                assert_eq!(
                    log.matches("OPTION (A) INTEGRITY ALARM").count(),
                    1,
                    "one alarm, raised at the bound: {log}"
                );
                assert!(log.contains("in-order retry bound"), "{log}");
                let key = older.put.key.as_bytes().to_vec();
                let next = ack.admit(older.put.bucket, &key).expect("a place");
                assert!(ack.is_turn(&next), "the key is released to later versions");
                ack.finish(&next);
            }

            /// E3b-2 HIGH fix, the Complete race pinned (SEAM-05 owner: "pin with a test at least the Complete race"):
            /// the exec Complete arm's key writer step (`serve::complete_commit_time`, the fence and commit time
            /// `SessionExec::complete` takes just before `complete_upload`; the arm itself is concrete over the TiKV
            /// authority, so the step is driven over the in-memory reads). A one-sync PUT A of the key is answered and
            /// its publication held.
            /// - DENY (timeout half): a Complete of the same key with a 150 ms deadline is refused with
            ///   `MD_AUTHORITY_UNAVAILABLE`, retry backoff, effect none, before any commit: the store holds no version and
            ///   no marker, A's place is intact (the bucket's one pending publication), and the key's mark is cleared
            ///   (a place of the key can be taken again).
            /// - Wait half: a Complete with a 30 s deadline started while A is held does not take its commit time until
            ///   A's publication has landed; then it is granted with T_C > T_A, and A's marker is Committed with its one
            ///   E11 row and a resolving carried ref.
            ///
            /// Falsification: without the fence call in `complete_commit_time` the Complete takes its time at once.
            #[test]
            fn e3b2_a_complete_of_the_key_is_fenced_behind_an_answered_put() {
                use crate::exec::serve::complete_commit_time;
                use nv_stx_errors::{Deadline, Effect, RetryClass};
                use nv_stx_object_io::pipeline::reconcile::MarkerState;
                let rt = runtime();
                let md = Arc::new(Outbox::default());
                let gate = Arc::new(Gate::new(&md));
                let ack = crate::exec::bench_ack::object_meta_gate(None, true).unwrap();
                let (c, a) = answered_and_held(&ack, &gate, &rt);
                let audit = c.audit.clone().unwrap();
                let (_, a_event, a_commit) = carried_parts(&audit.persisted);
                let stand_ins = bed_view::fixture();
                let reads = ExecReads::new(bed_view::store(BucketState::Active), &stand_ins);
                let crt = timed_runtime();
                let key = nv_stx_types::name::ObjectKey::from_wire_bytes(KEY).unwrap();
                let in_ = |d: Duration| Deadline::after(std::time::Instant::now(), d);
                // DENY: the timeout half
                let t0 = std::time::Instant::now();
                let e = complete_commit_time(
                    Some(&ack),
                    &reads,
                    crt.handle(),
                    a.ctx.scope(),
                    tid(BUCKET),
                    &key,
                    in_(Duration::from_millis(150)),
                    crate::stamp::tests::ANY,
                )
                .expect_err("the Complete took its commit time while A was unpublished");
                let waited = t0.elapsed();
                assert_eq!(e.code(), nv_stx_errors::md::MD_AUTHORITY_UNAVAILABLE);
                assert_eq!(e.retry(), RetryClass::Backoff, "retryable");
                assert_eq!(e.effect(), Effect::None, "nothing written");
                assert!(
                    waited >= Duration::from_millis(140) && waited < READ_BARRIER,
                    "bounded by its deadline ({waited:?})"
                );
                assert!(md.outcomes.lock().unwrap().is_empty(), "no publication");
                assert!(md.mem.markers.lock().unwrap().is_empty(), "no marker");
                assert!(
                    md.mem
                        .rows_of::<nv_stx_metadata::records::publication::ObjectVersion>()
                        .is_empty(),
                    "no version"
                );
                assert_eq!(ack.pending(tid(BUCKET)), 1, "A's place is intact");
                let t = ack
                    .admit(tid(BUCKET), KEY)
                    .expect("the Complete's mark is cleared");
                ack.finish(&t);
                assert_eq!(ack.pending(tid(BUCKET)), 1);
                // the wait half: a Complete with time to spare waits for A, then is granted after it
                let granted = AtomicBool::new(false);
                let (fence, t_c, granted_at) = std::thread::scope(|sc| {
                    let complete = sc.spawn(|| {
                        let out = complete_commit_time(
                            Some(&ack),
                            &reads,
                            crt.handle(),
                            a.ctx.scope(),
                            tid(BUCKET),
                            &key,
                            in_(Duration::from_secs(30)),
                            crate::stamp::tests::ANY,
                        );
                        let at = std::time::Instant::now();
                        granted.store(true, AtomicOrdering::SeqCst);
                        let (fence, t_c) = out.expect("granted once A settled");
                        (fence, t_c, at)
                    });
                    std::thread::sleep(Duration::from_millis(200));
                    assert!(
                        !granted.load(AtomicOrdering::SeqCst),
                        "the Complete took its commit time while A was unpublished"
                    );
                    gate.release();
                    complete.join().unwrap()
                });
                assert!(
                    fence.is_some(),
                    "the Complete holds its fence to its commit"
                );
                assert!(t_c > a.committed_at_ns, "T_C > T_A");
                let landed = gate.landed.lock().unwrap().expect("A's publication landed");
                assert!(
                    landed <= granted_at,
                    "granted only after A's publication landed"
                );
                drop(fence);
                assert!(ack.wait_bucket(tid(BUCKET), READ_BARRIER));
                assert_eq!(
                    md.marker_on(rt.handle(), &a.ctx, &a.put, a_commit).unwrap(),
                    MarkerState::Committed
                );
                assert_eq!(e11_rows_of(&md, &a_event), 1);
                assert!(matches!(
                    resolve_carried(&md, rt.handle(), &a.ctx, &a.put, &audit.persisted),
                    Resolved::Committed(at) if at.len() == 1
                ));
                assert_eq!(ack.answered_publications_superseded(), 0);
            }

            /// One-sync PUT A over `gate` under `ack` ([`answered_and_held`]) on a thread of its own, held by the
            /// TEST-ONLY hook `bench_ack::AFTER_PERMIT_VIEW` right after its permit view was read and before its commit
            /// time is issued. `during` runs on this thread while A is held there; A is then let go, and its answer is
            /// returned with `during`'s result.
            fn held_between_view_and_issue<T>(
                ack: &Arc<BenchAck>,
                gate: &Arc<Gate>,
                rt: &tokio::runtime::Runtime,
                during: impl FnOnce() -> T,
            ) -> ((px::Completed, Entered), T) {
                use std::sync::mpsc;
                std::thread::scope(|sc| {
                    let (at_view, at_view_rx) = mpsc::channel::<()>();
                    let (go, go_rx) = mpsc::channel::<()>();
                    let put = sc.spawn(move || {
                        crate::exec::bench_ack::AFTER_PERMIT_VIEW.with(|h| {
                            *h.borrow_mut() = Some(Box::new(move || {
                                let _ = at_view.send(());
                                let _ = go_rx.recv();
                            }));
                        });
                        answered_and_held(ack, gate, rt)
                    });
                    at_view_rx
                        .recv_timeout(READ_BARRIER)
                        .expect("harness: the PUT never read its permit view");
                    let out = during();
                    drop(go);
                    (put.join().unwrap(), out)
                })
            }

            /// E3b-2 HIGH-2 fix, test 1 (DENY; E1, SEAM-05 INV-IO-01): a one-sync PUT A is held between its permit view
            /// read (the bucket Active at T) and its commit-time issue. A DeleteBucket of the bucket then runs its gate
            /// (`bench_ack::delete_bucket_gate`, the exec arm's first step; CP-019's emptiness probe sees no published
            /// head, so a gate that passes means the DeleteBucket commits and drops its fence). A is then let go.
            /// Outcome the code gives: A's place was taken BEFORE its view, so the gate sees it pending and refuses the
            /// DeleteBucket `MD_BUCKET_NOT_EMPTY` (409, nothing committed); A is answered 200 and its publication commits
            /// (marker Committed). Never both a committed DeleteBucket and an answered A (the acked write lost).
            /// Falsification: the place taken after the view (the first HIGH fix's order) lets the gate pass with 0
            /// pending, and A is answered after the DeleteBucket committed.
            #[test]
            fn e3b2_high2_a_delete_bucket_while_a_put_is_between_its_view_and_its_issue_never_loses_it()
             {
                use crate::exec::bench_ack::delete_bucket_gate;
                use nv_stx_object_io::pipeline::reconcile::MarkerState;
                let rt = runtime();
                let md = Arc::new(Outbox::default());
                let gate = Arc::new(Gate::new(&md));
                let ack = crate::exec::bench_ack::object_meta_gate(None, true).unwrap();
                let ((c, a), (pending_at_gate, deleted)) =
                    held_between_view_and_issue(&ack, &gate, &rt, || {
                        let pending = ack.pending(tid(BUCKET));
                        // the DeleteBucket: its gate; passed, CP-019 commits it and the fence is dropped at its end
                        let deleted = delete_bucket_gate(Some(&ack), true, tid(BUCKET)).map(drop);
                        (pending, deleted)
                    });
                let answered = committed_put(&c).commit_id == a.commit_id.as_bytes().to_vec();
                assert!(
                    !(deleted.is_ok() && answered),
                    "an acked write lost: the DeleteBucket committed (its gate saw {pending_at_gate} pending place(s)) \
                     and the PUT was then answered 200"
                );
                assert_eq!(pending_at_gate, 1, "A's place was taken before its view");
                assert_eq!(
                    deleted.unwrap_err().code(),
                    nv_stx_errors::md::MD_BUCKET_NOT_EMPTY,
                    "the gate refuses while A is pending"
                );
                // PRESERVE: A answered and published
                assert!(answered, "A answered");
                gate.release();
                assert!(ack.wait_bucket(tid(BUCKET), READ_BARRIER));
                assert_eq!(
                    md.marker_on(rt.handle(), &a.ctx, &a.put, a.commit_id)
                        .unwrap(),
                    MarkerState::Committed
                );
                assert_eq!(ack.pending(tid(BUCKET)), 0);
                // PRESERVE: with A published and nothing pending, a DeleteBucket passes the gate (CP-019 then judges)
                assert!(delete_bucket_gate(Some(&ack), true, tid(BUCKET)).is_ok());
                assert_eq!(ack.counts(), (1, 0));
            }

            /// E3b-2 HIGH-2 fix, test 2 (DENY; G2, SEAM-05 OD-IO-05): the same shape with a bucket policy change in place
            /// of the DeleteBucket. A one-sync PUT A is held between its permit view read (decided under the old policy
            /// at T) and its issue; the policy change commits at C > T, then drains this process's places of the bucket
            /// (`BenchAck::wait_bucket`, the drain an answered one-sync PUT needs: its publication runs with no gate,
            /// `publish_request`'s `gate: None`). Outcome: A's place was taken BEFORE its view, so the drain waits
            /// while A is held and unpublished, and finishes only after A's publication landed, so A is never decided
            /// under the old policy and published after the change was answered.
            ///
            /// SCOPE: #1631's own drain (`TikvAuthority::drain_writers_before`, PR/g2-writer-drain, not on this branch)
            /// waits for TiKV guarded transactions started before C; it does not read BenchAck places, and A's
            /// publication starts its transaction after its answer. This test proves the order the drain needs, not
            /// that #1631 calls it. Falsification: the place taken after the view lets the drain finish at once.
            #[test]
            fn e3b2_high2_a_bucket_drain_after_a_policy_change_waits_for_a_put_between_its_view_and_its_issue()
             {
                use nv_stx_object_io::pipeline::reconcile::MarkerState;
                let rt = runtime();
                let md = Arc::new(Outbox::default());
                let gate = Arc::new(Gate::new(&md));
                let ack = crate::exec::bench_ack::object_meta_gate(None, true).unwrap();
                let drained = Arc::new(Mutex::new(None::<std::time::Instant>));
                let ((c, a), finished_while_held) = std::thread::scope(|sc| {
                    let mut drain = None;
                    let out = held_between_view_and_issue(&ack, &gate, &rt, || {
                        // the policy change has committed (at C, after A's view at T): its drain starts
                        let (d_ack, d_drained) = (Arc::clone(&ack), Arc::clone(&drained));
                        drain = Some(sc.spawn(move || {
                            let done = d_ack.wait_bucket(tid(BUCKET), READ_BARRIER);
                            *d_drained.lock().unwrap() = Some(std::time::Instant::now());
                            done
                        }));
                        std::thread::sleep(Duration::from_millis(200));
                        drained.lock().unwrap().is_some()
                    });
                    // A is let go: answered, its publication held at the gate; the drain still waits
                    std::thread::sleep(Duration::from_millis(100));
                    let still = drained.lock().unwrap().is_none();
                    gate.release();
                    let done = drain.unwrap().join().unwrap();
                    assert!(done, "the drain finished within its bound");
                    (out.0, (out.1, still))
                });
                let (while_held, while_unpublished) = finished_while_held;
                assert!(
                    !while_held,
                    "the drain finished while A (decided under the old policy) was between its view and its issue"
                );
                assert!(
                    while_unpublished,
                    "the drain finished while A was answered and unpublished"
                );
                let landed = gate.landed.lock().unwrap().expect("A's publication landed");
                let drained_at = drained.lock().unwrap().expect("the drain finished");
                assert!(
                    landed <= drained_at,
                    "the drain ended after A's publication"
                );
                // PRESERVE: A answered 200 and published
                assert_eq!(committed_put(&c).commit_id, a.commit_id.as_bytes().to_vec());
                assert_eq!(
                    md.marker_on(rt.handle(), &a.ctx, &a.put, a.commit_id)
                        .unwrap(),
                    MarkerState::Committed
                );
                assert_eq!(ack.answered_publications_superseded(), 0);
            }

            /// E3b-2 owner condition 2, pinning (SEAM-18 INV-TEL-02): a DELETE takes no commit time today, so it is out
            /// of the race the key fence closes. With a one-sync PUT A answered and unpublished, a DELETE of the key's
            /// current version (object-io's `delete_current`, the exec DELETE arm's commit) commits first; A's
            /// publication then still lands: its marker is Committed, exactly one E11 row carries A's event, its carried
            /// ref resolves, A is the key's current version, and no superseded alarm is raised. If this ever fails (a
            /// DELETE that takes a commit time, S6.23), the DELETE must call `bench_ack::fence_key_writer` first.
            #[test]
            fn e3b_a_delete_before_the_publication_keeps_its_audit() {
                use crate::exec::bench_ack::publish_job;
                use nv_stx_object_io::pipeline::delete::{DeleteRequest, delete_current};
                use nv_stx_object_io::pipeline::reconcile::MarkerState;
                let rt = runtime();
                let md = Arc::new(Outbox::default());
                let gate = Arc::new(Gate::new(&md));
                let ack = crate::exec::bench_ack::object_meta_gate(None, true).unwrap();
                let (c, a) = answered_and_held(&ack, &gate, &rt);
                let audit = c.audit.clone().unwrap();
                let (_, a_event, a_commit) = carried_parts(&audit.persisted);
                let mrt = timed_runtime();
                // harness: the store holds the bucket's record (an unversioned, Active bucket), as CreateBucket writes
                // it; the PUT publication reads it fenced and tolerates its absence, a key DELETE refuses without it
                {
                    use nv_stx_metadata::authority::{
                        BucketRecordKey, GuardedTxn, MarkerPut, MetadataAuthority, MetadataScope,
                        ScopePurpose, TxnOptions, commit_placed,
                    };
                    use nv_stx_metadata::records::policy_state::{
                        BucketState as RecordState, Versioning,
                    };
                    use nv_stx_metadata::records::publication::{MarkerOutcome, PublicationMarker};
                    let sc = MetadataScope::from_verified(&a.ctx, ScopePurpose::ObjectIo).unwrap();
                    let mut t = mrt
                        .block_on(md.mem.begin(&sc, TxnOptions::publication(sc.deadline())))
                        .unwrap();
                    let b: BucketId = tid(BUCKET);
                    // the exec tests' own bucket record (bed_view), unversioned: R2's key DELETE
                    let mut record =
                        crate::exec::tests::bed_view::bucket_record(RecordState::Active);
                    record.versioning = Versioning::Unversioned as i32;
                    t.put(&BucketRecordKey { bucket: b }, &record).unwrap();
                    let seed: CommitId = tid(0x67);
                    mrt.block_on(commit_placed(
                        t,
                        MarkerPut::standalone,
                        PublicationMarker {
                            commit_id: seed.as_bytes().to_vec(),
                            outcome: MarkerOutcome::Committed as i32,
                            bucket_id: b.as_bytes().to_vec(),
                            key: Vec::new(),
                            generation: raw(0x67).to_vec(),
                            expires_after_ns: 0,
                        },
                    ))
                    .unwrap();
                }
                // P: the key's current version, older than A
                let p = a.writer_job(0x63, a.committed_at_ns - 1);
                publish_job(&*md, mrt.handle(), &p).expect("P commits");
                let key = nv_stx_types::name::ObjectKey::from_wire_bytes(KEY).unwrap();
                let deleted = mrt
                    .block_on(delete_current(
                        &md.mem,
                        &DeleteRequest {
                            ctx: &a.ctx,
                            bucket: tid(BUCKET),
                            key: &key,
                            generation: p.put.generation,
                            commit_id: tid(0x65),
                            handoff_event_id: tid(0x66),
                            now_ns: 0,
                            removed_event_id: None,
                            withdraw: &[],
                            withdraw_ids: &[],
                            withdraw_chunks: &[],
                            // an Unversioned bucket: no version provider, no delete marker
                            versioning: None,
                            marker_generation: None,
                            bypass_governance: false,
                            metered: false,
                        },
                    ))
                    .expect("the DELETE commits while A is unpublished");
                assert_eq!(deleted.generation, p.put.generation);
                gate.release();
                assert!(ack.wait_bucket(tid(BUCKET), READ_BARRIER));
                assert_eq!(
                    md.marker_on(rt.handle(), &a.ctx, &a.put, a_commit).unwrap(),
                    MarkerState::Committed,
                    "A published after the DELETE"
                );
                assert_eq!(
                    e11_rows_of(&md, &a_event),
                    1,
                    "exactly one E11 row of A's event"
                );
                assert!(matches!(
                    resolve_carried(&md, rt.handle(), &a.ctx, &a.put, &audit.persisted),
                    Resolved::Committed(at) if at.len() == 1
                ));
                assert_eq!(ack.answered_publications_superseded(), 0);
                assert_eq!(ack.counts(), (1, 0));
            }

            #[cfg(feature = "bed-config-source")]
            /// S6.20 E3b-3 (SEAM-03 co-owner, no undercount): a committed DELETE's outbox event (its gc.handoff)
            /// moves its namespace's T1 reserve reading up by at least one at once, before any sealer pass runs (no
            /// sealer thread exists here). The exec DELETE arm's commit and post-commit steps
            /// (`serve::delete_commit`, extracted from the arm, which is concrete over TiKV) run over the real
            /// in-memory store; the store's own gc.handoff row is the independent count. Falsification: without the
            /// `sealer.committed` call in `delete_commit` the reading does not move.
            #[test]
            fn e3b3_a_committed_delete_counts_in_the_reserve_before_any_seal() {
                use crate::exec::audit_reserve::ns_key;
                use crate::exec::audit_sealer::AuditSealer;
                use crate::exec::bench_ack::publish_job;
                use crate::exec::serve::delete_commit;
                use nv_stx_metadata::authority::{
                    BucketRecordKey, GuardedTxn, MarkerPut, MetadataAuthority, MetadataScope,
                    ScopePurpose, TxnOptions, commit_placed,
                };
                use nv_stx_metadata::records::policy_state::{
                    BucketState as RecordState, Versioning,
                };
                use nv_stx_metadata::records::publication::{MarkerOutcome, PublicationMarker};
                use nv_stx_object_io::pipeline::delete::DeleteRequest;
                let rt = runtime();
                let md = Arc::new(Outbox::default());
                let gate = Arc::new(Gate::new(&md));
                let ack = crate::exec::bench_ack::object_meta_gate(None, true).unwrap();
                let (_c, a) = answered_and_held(&ack, &gate, &rt);
                let mrt = timed_runtime();
                let b: BucketId = tid(BUCKET);
                // harness: the bucket's record (unversioned, Active), as CreateBucket writes it; a key DELETE refuses
                // without it (as in `e3b_a_delete_before_the_publication_keeps_its_audit`)
                {
                    let sc = MetadataScope::from_verified(&a.ctx, ScopePurpose::ObjectIo).unwrap();
                    let mut t = mrt
                        .block_on(md.mem.begin(&sc, TxnOptions::publication(sc.deadline())))
                        .unwrap();
                    let mut record =
                        crate::exec::tests::bed_view::bucket_record(RecordState::Active);
                    record.versioning = Versioning::Unversioned as i32;
                    t.put(&BucketRecordKey { bucket: b }, &record).unwrap();
                    let seed: CommitId = tid(0x67);
                    mrt.block_on(commit_placed(
                        t,
                        MarkerPut::standalone,
                        PublicationMarker {
                            commit_id: seed.as_bytes().to_vec(),
                            outcome: MarkerOutcome::Committed as i32,
                            bucket_id: b.as_bytes().to_vec(),
                            key: Vec::new(),
                            generation: raw(0x67).to_vec(),
                            expires_after_ns: 0,
                        },
                    ))
                    .unwrap();
                }
                // P: the key's current version, the one the DELETE removes
                let p = a.writer_job(0x63, a.committed_at_ns - 1);
                publish_job(&*md, mrt.handle(), &p).expect("P commits");
                let handoffs = || {
                    let class = nv_stx_metadata::records::outbox::event_type(
                        nv_stx_metadata::outbox::EventClass::GcHandoff,
                    );
                    md.mem
                        .rows_of::<nv_stx_metadata::records::outbox::OutboxEvent>()
                        .into_iter()
                        .filter(|e| e.r#type == class)
                        .count()
                };
                let handoffs_before = handoffs();
                // the reserve: known, with no sealer thread (nothing seals between the two readings)
                let sealer = AuditSealer::new([1; 16], None, None, crate::stamp::tests::ANY);
                sealer.reserve().preload(0);
                sealer.reserve().note(&a.ctx, b);
                let ns = ns_key(&a.ctx);
                let before = sealer.reserve().unsealed(ns).expect("harness: known");
                let key = nv_stx_types::name::ObjectKey::from_wire_bytes(KEY).unwrap();
                let reclaim = Reclaimer::new(Duration::from_secs(60), crate::stamp::tests::ANY);
                let (deleted, _root, _marker) = delete_commit(
                    &md.mem,
                    mrt.handle(),
                    None,
                    &reclaim,
                    &sealer,
                    [0x5A; 16],
                    &DeleteRequest {
                        ctx: &a.ctx,
                        bucket: b,
                        key: &key,
                        generation: p.put.generation,
                        commit_id: tid(0x65),
                        handoff_event_id: tid(0x66),
                        now_ns: 0,
                        // no built-in index: no object.version-deleted event (main's S4.2 (h) field)
                        removed_event_id: None,
                        versioning: None,
                        marker_generation: None,
                        bypass_governance: false,
                        withdraw: &[],
                        withdraw_ids: &[],
                        withdraw_chunks: &[],
                        metered: false,
                    },
                )
                .expect("the DELETE commits");
                assert_eq!(deleted, p.put.generation);
                // the independent oracle: the store holds the DELETE's committed outbox event
                assert_eq!(
                    handoffs(),
                    handoffs_before + 1,
                    "harness: the DELETE committed its gc.handoff"
                );
                let after = sealer.reserve().unsealed(ns).expect("still known");
                assert!(
                    after > before,
                    "a committed DELETE's outbox event did not move the reserve reading before any seal \
                     (before {before}, after {after})"
                );
                // harness: A's held publication lands before the test ends
                gate.release();
                assert!(ack.wait_bucket(b, READ_BARRIER));
            }

            #[cfg(feature = "bed-config-source")]
            /// S6.20 E3b-3 residual (nv-stx2's L3 on #1972, no undercount): a blind DELETE's withdrawal of two given-up
            /// PUTs (S6.23 D2-3) commits one `io.object.withdrawn` record each, and the namespace's T1 reserve reading
            /// moves up by at least that many at once, before any sealer pass runs (no sealer thread exists here), as a
            /// key DELETE's does. The exec arm's commit and post-commit step (`serve::withdraw_commit`) run over the
            /// real in-memory store; the store's own outbox rows are the independent count. Falsification: without the
            /// `sealer.committed` calls in `withdraw_commit` (main at a2ce28cac) the reading does not move.
            #[test]
            fn e3b3_a_blind_delete_withdrawal_counts_its_records_in_the_reserve() {
                use crate::exec::audit_reserve::ns_key;
                use crate::exec::audit_sealer::AuditSealer;
                use crate::exec::serve::withdraw_commit;
                use nv_stx_object_io::pipeline::delete::{WithdrawRequest, WithdrawalIds};
                use nv_stx_types::id::InternalGenerationId;
                let rt = runtime();
                let md = Arc::new(Outbox::default());
                let gate = Arc::new(Gate::new(&md));
                let ack = crate::exec::bench_ack::object_meta_gate(None, true).unwrap();
                let (_c, a) = answered_and_held(&ack, &gate, &rt);
                let mrt = timed_runtime();
                let b: BucketId = tid(BUCKET);
                let events = || {
                    md.mem
                        .rows_of::<nv_stx_metadata::records::outbox::OutboxEvent>()
                        .len()
                };
                let events_before = events();
                // the reserve: known, with no sealer thread (nothing seals between the two readings)
                let sealer = AuditSealer::new([1; 16], None, None, crate::stamp::tests::ANY);
                sealer.reserve().preload(0);
                sealer.reserve().note(&a.ctx, b);
                let ns = ns_key(&a.ctx);
                let before = sealer.reserve().unsealed(ns).expect("harness: known");
                let key = nv_stx_types::name::ObjectKey::from_wire_bytes(KEY).unwrap();
                // two given-up PUTs of the key, never published (no marker yet)
                let withdraw: [(CommitId, InternalGenerationId); 2] =
                    [(tid(0x71), tid(0x72)), (tid(0x73), tid(0x74))];
                let ids = [
                    WithdrawalIds {
                        audit_event_id: tid(0x75),
                        outbox_event_id: tid(0x76),
                        wake: None,
                    },
                    WithdrawalIds {
                        audit_event_id: tid(0x77),
                        outbox_event_id: tid(0x78),
                        wake: None,
                    },
                ];
                let done = withdraw_commit(
                    &md.mem,
                    mrt.handle(),
                    &sealer,
                    &WithdrawRequest {
                        ctx: &a.ctx,
                        bucket: b,
                        key: &key,
                        withdraw: &withdraw,
                        withdraw_ids: &ids,
                        withdraw_chunks: &[],
                        // the audit record's time (an all-zero time is refused)
                        now_ns: 1_762_000_000_000_000_000,
                    },
                )
                .expect("the withdrawal commits");
                assert_eq!(done.withdrawn, vec![withdraw[0].0, withdraw[1].0]);
                // the independent oracle: the store holds the withdrawal's committed outbox events
                let written = u64::try_from(events() - events_before).unwrap();
                assert_eq!(
                    written, 2,
                    "harness: one io.object.withdrawn record per given-up PUT"
                );
                let after = sealer.reserve().unsealed(ns).expect("still known");
                assert!(
                    after >= before + written,
                    "a blind DELETE's {written} withdrawal records moved the reserve reading by only {} before any \
                     seal (before {before}, after {after})",
                    after - before
                );
                // harness: A's held publication lands before the test ends
                gate.release();
                assert!(ack.wait_bucket(b, READ_BARRIER));
            }

            #[cfg(feature = "bed-config-source")]
            /// S6.20 E3b-3 (nv-stx6's finding, no undercount): with the built-in index, a committed DELETE writes two
            /// outbox events in its object's partition (its gc.handoff and the S4.2 (h) `object.version-deleted`), and
            /// the namespace's T1 reserve reading moves up by at least that many at once, before any sealer pass runs
            /// (no sealer thread exists here). The store's own outbox rows are the independent count. Falsification:
            /// `delete_commit` counting one event (main at 0a837c0eb) moves the reading by 1 and fails.
            #[test]
            fn e3b3_an_indexed_delete_counts_every_outbox_event_in_the_reserve() {
                use crate::exec::audit_reserve::ns_key;
                use crate::exec::audit_sealer::AuditSealer;
                use crate::exec::bench_ack::publish_job;
                use crate::exec::serve::delete_commit;
                use nv_stx_metadata::authority::{
                    BucketRecordKey, GuardedTxn, MarkerPut, MetadataAuthority, MetadataScope,
                    ScopePurpose, TxnOptions, commit_placed,
                };
                use nv_stx_metadata::records::policy_state::{
                    BucketState as RecordState, Versioning,
                };
                use nv_stx_metadata::records::publication::{MarkerOutcome, PublicationMarker};
                use nv_stx_object_io::pipeline::delete::DeleteRequest;
                let rt = runtime();
                let md = Arc::new(Outbox::default());
                let gate = Arc::new(Gate::new(&md));
                let ack = crate::exec::bench_ack::object_meta_gate(None, true).unwrap();
                let (_c, a) = answered_and_held(&ack, &gate, &rt);
                let mrt = timed_runtime();
                let b: BucketId = tid(BUCKET);
                // harness: the bucket's record (unversioned, Active), as in the DELETE test above
                {
                    let sc = MetadataScope::from_verified(&a.ctx, ScopePurpose::ObjectIo).unwrap();
                    let mut t = mrt
                        .block_on(md.mem.begin(&sc, TxnOptions::publication(sc.deadline())))
                        .unwrap();
                    let mut record =
                        crate::exec::tests::bed_view::bucket_record(RecordState::Active);
                    record.versioning = Versioning::Unversioned as i32;
                    t.put(&BucketRecordKey { bucket: b }, &record).unwrap();
                    let seed: CommitId = tid(0x67);
                    mrt.block_on(commit_placed(
                        t,
                        MarkerPut::standalone,
                        PublicationMarker {
                            commit_id: seed.as_bytes().to_vec(),
                            outcome: MarkerOutcome::Committed as i32,
                            bucket_id: b.as_bytes().to_vec(),
                            key: Vec::new(),
                            generation: raw(0x67).to_vec(),
                            expires_after_ns: 0,
                        },
                    ))
                    .unwrap();
                }
                // P: the key's current version, the one the DELETE removes
                let p = a.writer_job(0x63, a.committed_at_ns - 1);
                publish_job(&*md, mrt.handle(), &p).expect("P commits");
                let events = || {
                    md.mem
                        .rows_of::<nv_stx_metadata::records::outbox::OutboxEvent>()
                        .len()
                };
                let events_before = events();
                // the reserve: known, with no sealer thread (nothing seals between the two readings)
                let sealer = AuditSealer::new([1; 16], None, None, crate::stamp::tests::ANY);
                sealer.reserve().preload(0);
                sealer.reserve().note(&a.ctx, b);
                let ns = ns_key(&a.ctx);
                let before = sealer.reserve().unsealed(ns).expect("harness: known");
                let key = nv_stx_types::name::ObjectKey::from_wire_bytes(KEY).unwrap();
                let reclaim = Reclaimer::new(Duration::from_secs(60), crate::stamp::tests::ANY);
                let (deleted, _root, _marker) = delete_commit(
                    &md.mem,
                    mrt.handle(),
                    None,
                    &reclaim,
                    &sealer,
                    [0x5A; 16],
                    &DeleteRequest {
                        ctx: &a.ctx,
                        bucket: b,
                        key: &key,
                        generation: p.put.generation,
                        commit_id: tid(0x65),
                        handoff_event_id: tid(0x66),
                        now_ns: 0,
                        // a node with the built-in index: the DELETE also commits object.version-deleted
                        removed_event_id: Some(tid(0x68)),
                        versioning: None,
                        marker_generation: None,
                        bypass_governance: false,
                        withdraw: &[],
                        withdraw_ids: &[],
                        withdraw_chunks: &[],
                        metered: false,
                    },
                )
                .expect("the DELETE commits");
                assert_eq!(deleted, p.put.generation);
                // the independent oracle: the store holds the DELETE's committed outbox events
                let written = u64::try_from(events() - events_before).unwrap();
                assert_eq!(
                    written, 2,
                    "harness: the DELETE committed its gc.handoff and object.version-deleted"
                );
                let after = sealer.reserve().unsealed(ns).expect("still known");
                assert!(
                    after >= before + written,
                    "an indexed DELETE's {written} outbox events moved the reserve reading by only {} before any \
                     seal (before {before}, after {after})",
                    after - before
                );
                // harness: A's held publication lands before the test ends
                gate.release();
                assert!(ack.wait_bucket(b, READ_BARRIER));
            }

            #[cfg(feature = "bed-config-source")]
            /// S6.20 E3b-3 (review MED-3, no undercount): a committed AbortMultipartUpload's outbox event (its
            /// gc.handoff) moves its namespace's T1 reserve reading up by at least one at once, before any sealer pass
            /// runs (no sealer thread exists here), as a DELETE's. The exec Abort arm's commit and post-commit steps
            /// (`serve::abort_commit`, extracted from the arm, which is concrete over TiKV) run over the real in-memory
            /// store; the store's own gc.handoff row is the independent count. Falsification: without the
            /// `sealer.committed` call in `abort_commit` the reading does not move.
            #[test]
            fn e3b3_a_committed_abort_counts_in_the_reserve_before_any_seal() {
                use crate::exec::audit_reserve::ns_key;
                use crate::exec::audit_sealer::AuditSealer;
                use crate::exec::serve::abort_commit;
                use nv_stx_metadata::authority::{
                    BucketRecordKey, GuardedTxn, MarkerPut, MetadataAuthority, MetadataScope,
                    ScopePurpose, TxnOptions, commit_placed,
                };
                use nv_stx_metadata::records::policy_state::{
                    BucketState as RecordState, Versioning,
                };
                use nv_stx_metadata::records::publication::{MarkerOutcome, PublicationMarker};
                use nv_stx_object_io::pipeline::multipart::{UploadRequest, create_upload};
                let rt = runtime();
                let md = Arc::new(Outbox::default());
                let gate = Arc::new(Gate::new(&md));
                let ack = crate::exec::bench_ack::object_meta_gate(None, true).unwrap();
                let (_c, a) = answered_and_held(&ack, &gate, &rt);
                let mrt = timed_runtime();
                let b: BucketId = tid(BUCKET);
                // harness: the bucket's record (unversioned, Active), as CreateBucket writes it; CreateMultipartUpload
                // refuses without it (as in the DELETE test above)
                {
                    let sc = MetadataScope::from_verified(&a.ctx, ScopePurpose::ObjectIo).unwrap();
                    let mut t = mrt
                        .block_on(md.mem.begin(&sc, TxnOptions::publication(sc.deadline())))
                        .unwrap();
                    let mut record =
                        crate::exec::tests::bed_view::bucket_record(RecordState::Active);
                    record.versioning = Versioning::Unversioned as i32;
                    t.put(&BucketRecordKey { bucket: b }, &record).unwrap();
                    let seed: CommitId = tid(0x67);
                    mrt.block_on(commit_placed(
                        t,
                        MarkerPut::standalone,
                        PublicationMarker {
                            commit_id: seed.as_bytes().to_vec(),
                            outcome: MarkerOutcome::Committed as i32,
                            bucket_id: b.as_bytes().to_vec(),
                            key: Vec::new(),
                            generation: raw(0x67).to_vec(),
                            expires_after_ns: 0,
                        },
                    ))
                    .unwrap();
                }
                let key = nv_stx_types::name::ObjectKey::from_wire_bytes(KEY).unwrap();
                let upload = |commit: u8| UploadRequest {
                    ctx: &a.ctx,
                    bucket: b,
                    key: &key,
                    upload_id: tid(0x70),
                    generation: InternalGenerationId::from_bytes(raw(0x71)).unwrap(),
                    commit_id: tid(commit),
                    now_ns: 1,
                    placement_generation: 1,
                    checksum_alg: 0,
                    handoff_event_id: tid(0x74),
                    versioning: None,
                    retention_time: None,
                };
                mrt.block_on(create_upload(&md.mem, &upload(0x72)))
                    .expect("harness: the upload is Initiated");
                let handoffs = || {
                    let class = nv_stx_metadata::records::outbox::event_type(
                        nv_stx_metadata::outbox::EventClass::GcHandoff,
                    );
                    md.mem
                        .rows_of::<nv_stx_metadata::records::outbox::OutboxEvent>()
                        .into_iter()
                        .filter(|e| e.r#type == class)
                        .count()
                };
                let handoffs_before = handoffs();
                // the reserve: known, with no sealer thread (nothing seals between the two readings)
                let sealer = AuditSealer::new([1; 16], None, None, crate::stamp::tests::ANY);
                sealer.reserve().preload(0);
                sealer.reserve().note(&a.ctx, b);
                let ns = ns_key(&a.ctx);
                let before = sealer.reserve().unsealed(ns).expect("harness: known");
                let reclaim = Reclaimer::new(Duration::from_secs(60), crate::stamp::tests::ANY);
                abort_commit(
                    &md.mem,
                    mrt.handle(),
                    &reclaim,
                    &sealer,
                    [0x5A; 16],
                    &upload(0x73),
                )
                .expect("the Abort commits");
                // the independent oracle: the store holds the Abort's committed outbox event
                assert_eq!(
                    handoffs(),
                    handoffs_before + 1,
                    "harness: the Abort committed its gc.handoff"
                );
                let after = sealer.reserve().unsealed(ns).expect("still known");
                assert!(
                    after > before,
                    "a committed Abort's outbox event did not move the reserve reading before any seal \
                     (before {before}, after {after})"
                );
                // harness: A's held publication lands before the test ends
                gate.release();
                assert!(ack.wait_bucket(b, READ_BARRIER));
            }

            #[cfg(feature = "bed-config-source")]
            /// S6.20 E3b-3 (SEAM-20 INV-ERR-13, no guessed count): a DELETE whose outcome is undetermined and whose
            /// reconcile then fails may have committed its gc.handoff at an unknown outbox position, so its
            /// namespace's T1 reserve reading turns Unknown at once, before any sealer pass runs (no sealer thread
            /// exists here). `serve::delete_commit` runs over the in-memory store: the W6 `BeforeCommit` failpoint
            /// leaves the outcome Unknown, and a Committed marker under the DELETE's `CommitId` that names another
            /// generation makes the reconcile refuse with `IO_INTEGRITY_FAILURE` (SEAM-05 INV-IO-44; not retried).
            /// Falsification: without the `sealer.committed_somewhere` call in `delete_commit` the reading stays known.
            #[test]
            fn e3b3_a_delete_whose_reconcile_fails_turns_the_reserve_unknown_before_any_seal() {
                use crate::exec::audit_reserve::ns_key;
                use crate::exec::audit_sealer::AuditSealer;
                use crate::exec::audit_sealer::run_tests::{Mem, ctx};
                use crate::exec::failpoint::W6;
                use crate::exec::serve::delete_commit;
                use nv_stx_metadata::authority::{
                    GuardedTxn, MarkerPut, MetadataAuthority, MetadataScope, PublicationMarkerKey,
                    ScopePurpose, TxnOptions, commit_placed,
                };
                use nv_stx_metadata::records::publication::{MarkerOutcome, PublicationMarker};
                use nv_stx_object_io::pipeline::delete::DeleteRequest;
                let mrt = timed_runtime();
                let mem = Mem::default();
                let c = ctx();
                let b: BucketId = tid(BUCKET);
                let commit: CommitId = tid(0x65);
                let generation = InternalGenerationId::from_bytes(raw(0x63)).unwrap();
                let key = nv_stx_types::name::ObjectKey::from_wire_bytes(KEY).unwrap();
                // harness: the DELETE's CommitId already names another candidate (generation 0x64). The double keeps
                // a commit's own marker apart from its rows, so the marker is put as the row the reconcile reads; the
                // transaction carries a standalone seed marker, as the double's commit requires one.
                {
                    let sc = MetadataScope::from_verified(&c, ScopePurpose::ObjectIo).unwrap();
                    let mut t = mrt
                        .block_on(mem.begin(&sc, TxnOptions::publication(sc.deadline())))
                        .unwrap();
                    t.put(
                        &PublicationMarkerKey::Object {
                            bucket: b,
                            key: key.clone(),
                            commit,
                        },
                        &PublicationMarker {
                            commit_id: commit.as_bytes().to_vec(),
                            outcome: MarkerOutcome::Committed as i32,
                            bucket_id: b.as_bytes().to_vec(),
                            key: KEY.to_vec(),
                            generation: raw(0x64).to_vec(),
                            expires_after_ns: 0,
                        },
                    )
                    .unwrap();
                    let seed: CommitId = tid(0x67);
                    mrt.block_on(commit_placed(
                        t,
                        MarkerPut::standalone,
                        PublicationMarker {
                            commit_id: seed.as_bytes().to_vec(),
                            outcome: MarkerOutcome::Committed as i32,
                            bucket_id: b.as_bytes().to_vec(),
                            key: Vec::new(),
                            generation: raw(0x67).to_vec(),
                            expires_after_ns: 0,
                        },
                    ))
                    .unwrap();
                }
                // the reserve: known, with no sealer thread (nothing seals or reloads between the two readings)
                let sealer = AuditSealer::new([1; 16], None, None, crate::stamp::tests::ANY);
                sealer.reserve().preload(0);
                sealer.reserve().note(&c, b);
                let ns = ns_key(&c);
                assert!(
                    sealer.reserve().unsealed(ns).is_some(),
                    "harness: the reading is known"
                );
                let reclaim = Reclaimer::new(Duration::from_secs(60), crate::stamp::tests::ANY);
                let e = delete_commit(
                    &mem,
                    mrt.handle(),
                    Some(W6::BeforeCommit),
                    &reclaim,
                    &sealer,
                    [0x5A; 16],
                    &DeleteRequest {
                        ctx: &c,
                        bucket: b,
                        key: &key,
                        generation,
                        commit_id: commit,
                        handoff_event_id: tid(0x66),
                        now_ns: 0,
                        // no built-in index: no object.version-deleted event (main's S4.2 (h) field)
                        removed_event_id: None,
                        versioning: None,
                        marker_generation: None,
                        bypass_governance: false,
                        withdraw: &[],
                        withdraw_ids: &[],
                        withdraw_chunks: &[],
                        metered: false,
                    },
                )
                .expect_err("the DELETE's reconcile fails");
                // the independent oracle: the error is the reconcile's own refusal, not the failpoint's
                assert_eq!(
                    e.code(),
                    io::IO_INTEGRITY_FAILURE,
                    "harness: the reconcile failed"
                );
                assert_eq!(
                    sealer.reserve().unsealed(ns),
                    None,
                    "a DELETE whose reconcile failed left the reserve reading known before any seal"
                );
            }

            #[cfg(feature = "bed-config-source")]
            /// S6.20 E3b-3 (SEAM-20 INV-ERR-13, no guessed count): a CompleteMultipartUpload whose commit failed with
            /// an error naming a reconcile may have committed its outbox events, so its namespace's T1 reserve reading
            /// turns Unknown at once, before any sealer pass runs (no sealer thread exists here). The exec Complete
            /// arm's error step (`serve::complete_failed`, extracted from the arm, which is concrete over TiKV) runs
            /// on the W6 failpoint's ambiguous error, the one a lost commit answer gives. PRESERVE: a definite failure
            /// (no reconcile) committed nothing and leaves the reading known. Falsification: without the
            /// `sealer.publish_failed` call in `complete_failed` the reading stays known.
            #[test]
            fn e3b3_an_ambiguous_complete_turns_the_reserve_unknown_before_any_seal() {
                use crate::exec::audit_reserve::ns_key;
                use crate::exec::audit_sealer::AuditSealer;
                use crate::exec::audit_sealer::run_tests::ctx;
                use crate::exec::failpoint::{W6, ambiguous};
                use crate::exec::serve::complete_failed;
                let c = ctx();
                let b: BucketId = tid(BUCKET);
                let known = || {
                    let sealer = AuditSealer::new([1; 16], None, None, crate::stamp::tests::ANY);
                    sealer.reserve().preload(0);
                    sealer.reserve().note(&c, b);
                    assert!(
                        sealer.reserve().unsealed(ns_key(&c)).is_some(),
                        "harness: the reading is known"
                    );
                    sealer
                };
                // PRESERVE: a definite refusal committed nothing; the reading stays known
                let sealer = known();
                complete_failed(
                    &sealer,
                    &c,
                    b,
                    &NvStxError::builder(io::IO_CANDIDATE_ABANDONED).build(),
                );
                assert_eq!(
                    sealer.reserve().unsealed(ns_key(&c)),
                    Some(0),
                    "a definite Complete failure moved the reserve reading"
                );
                // the ambiguous commit: Unknown at once
                let sealer = known();
                let e = ambiguous(W6::BeforeCommit, tid(0x65));
                assert!(
                    e.reconcile().is_some(),
                    "harness: the error names a reconcile"
                );
                complete_failed(&sealer, &c, b, &e);
                assert_eq!(
                    sealer.reserve().unsealed(ns_key(&c)),
                    None,
                    "a Complete whose commit is ambiguous left the reserve reading known before any seal"
                );
            }

            /// S6.20 E3b-2, DENY (false-safe, owner ruling B4): with OBJECT_META off (the bench ceiling: no carrier
            /// record is written) an early answer claims no reference: `required: false`, `persisted` empty. PRESERVE
            /// (the paired positive): the same PUT with OBJECT_META on writes its carrier and claims the carried ref.
            #[test]
            fn e3b_no_carrier_record_never_claims_a_ref() {
                for object_meta in [false, true] {
                    let rt = runtime();
                    let held = Arc::new(Held::default());
                    held.release();
                    let ack = if object_meta {
                        crate::exec::bench_ack::object_meta_gate(None, true).unwrap()
                    } else {
                        Arc::new(BenchAck::default())
                    };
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
                    let audit = c.audit.clone().unwrap_or_default();
                    assert!(ack.wait_bucket(tid(BUCKET), READ_BARRIER));
                    assert_eq!(
                        held.seen().len(),
                        1,
                        "{object_meta}: published in the background"
                    );
                    assert_eq!(sync.count(), 0, "{object_meta}: answered early");
                    let metas = store.metas.lock().unwrap().len();
                    if object_meta {
                        assert_eq!(metas, 1, "the carrier record");
                        assert!(audit.required, "PRESERVE: the carried ref is claimed");
                        assert_eq!(carried_parts(&audit.persisted).0, key_partition());
                    } else {
                        assert_eq!(metas, 0, "no carrier record");
                        assert!(!audit.required, "DENY: required:false");
                        assert!(audit.persisted.is_empty(), "DENY: no reference");
                    }
                }
            }

            /// S6.20 E3b-2, DENY (owner ruling B4): a store error when the carrier record is flushed (its fdatasync
            /// fails) refuses the PUT: no `Completed`, so no reference, and nothing is published. PRESERVE: the same
            /// store without the fault answers with the carried ref.
            #[test]
            fn e3b_flush_failure_refuses() {
                for fail in [true, false] {
                    let rt = runtime();
                    let held = Arc::new(Held::default());
                    held.release();
                    let ack = crate::exec::bench_ack::object_meta_gate(None, true).unwrap();
                    let sync = Pub::new(Then::Commit);
                    let store = MemStore::default();
                    store
                        .fail_marked
                        .store(fail, std::sync::atomic::Ordering::SeqCst);
                    let mut s = Script::default();
                    three_byte_put(&mut s);
                    let r = serve_bench_on(
                        &mut s,
                        &sync,
                        Some(bench(&ack, &held, None, &rt)),
                        &rt,
                        RECORD_PATH,
                        &store,
                    );
                    assert!(ack.wait_bucket(tid(BUCKET), READ_BARRIER));
                    if fail {
                        let f =
                            r.expect_err("DENY: a failed carrier flush is refused, never answered");
                        assert_eq!(f.error.code(), nv_stx_errors::pf::PF_FLUSH_FAILED);
                        assert!(store.metas.lock().unwrap().is_empty(), "no carrier record");
                        assert!(held.seen().is_empty(), "nothing published");
                        assert_eq!(sync.count(), 0, "nothing published");
                    } else {
                        let c = r.expect("PRESERVE: answered");
                        let audit = c.audit.clone().unwrap();
                        assert!(audit.required);
                        assert_eq!(carried_parts(&audit.persisted).0, key_partition());
                        assert_eq!(held.seen().len(), 1);
                    }
                }
            }

            /// E3b-2 (C1): a background port whose first publication is ambiguous (the commit did not land) and whose
            /// later ones commit. It counts reconciles (the withdrawing arm's CAS: it answers `Withdrawn`, as the real
            /// reconcile does over an absent marker) and read-only marker reads (the settling arm's).
            #[derive(Default)]
            struct Flaky {
                publishes: std::sync::atomic::AtomicUsize,
                reconciles: std::sync::atomic::AtomicUsize,
                markers: std::sync::atomic::AtomicUsize,
                committed: Mutex<Vec<CommitId>>,
            }

            impl Publish for Flaky {
                async fn publish(
                    &self,
                    req: &PublishRequest<'_>,
                ) -> Result<PublishOutcome, NvStxError> {
                    if self.publishes.fetch_add(1, AtomicOrdering::SeqCst) == 0 {
                        return Err(ambiguous(req.commit_id));
                    }
                    self.committed.lock().unwrap().push(req.commit_id);
                    Ok(PublishOutcome {
                        generation: req.put.generation,
                        version_seq: 1,
                        commit_id: req.commit_id,
                        commit_ts: 7,
                        superseded: None,
                        audit: None,
                        outbox_events: 1,
                        versioned: false,
                        unversioned: false,
                    })
                }

                async fn reconcile(
                    &self,
                    _: &RequestContext,
                    _: &PutRequest,
                    _: CommitId,
                ) -> Result<Reconciled, NvStxError> {
                    self.reconciles.fetch_add(1, AtomicOrdering::SeqCst);
                    Ok(Reconciled::Withdrawn)
                }

                async fn marker(
                    &self,
                    _: &RequestContext,
                    _: &PutRequest,
                    commit_id: CommitId,
                ) -> Result<nv_stx_object_io::pipeline::reconcile::MarkerState, NvStxError>
                {
                    use nv_stx_object_io::pipeline::reconcile::MarkerState;
                    self.markers.fetch_add(1, AtomicOrdering::SeqCst);
                    Ok(if self.committed.lock().unwrap().contains(&commit_id) {
                        MarkerState::Committed
                    } else {
                        MarkerState::Absent
                    })
                }
            }

            /// S6.20 E3b-2, DENY (SEAM-05 owner condition C1): on the `publish_job` arm (OBJECT_META off), whose
            /// reconcile withdraws an ambiguous commit, the answer is `required: false` with no carried ref, and the
            /// arm is shown to be that one (the ambiguity was reconciled, the marker never read). PRESERVE: on the
            /// `publish_settled` arm the same ambiguity is never reconciled (the marker is only read, the retry
            /// commits) and the answer carries the ref of the commit that landed.
            #[test]
            fn e3b_c1_the_publish_job_arm_never_mints_a_carried_ref() {
                for settles in [false, true] {
                    let rt = runtime();
                    let flaky = Arc::new(Flaky::default());
                    let ack = if settles {
                        crate::exec::bench_ack::object_meta_gate(None, true).unwrap()
                    } else {
                        Arc::new(BenchAck::default())
                    };
                    assert_eq!(ack.settles().is_some(), settles, "harness: the arm");
                    let sync = Pub::new(Then::Commit);
                    let mut s = Script::default();
                    three_byte_put(&mut s);
                    let b = BenchPut {
                        ack: Arc::clone(&ack),
                        publisher: Arc::clone(&flaky) as Arc<dyn BgPublish>,
                        live: None,
                        rt: rt.handle().clone(),
                        #[cfg(feature = "dev-failpoints")]
                        failpoints: Arc::default(),
                    };
                    let c = serve_bench(&mut s, &sync, Some(b), &rt, RECORD_PATH).unwrap();
                    let audit = c.audit.clone().unwrap_or_default();
                    assert!(ack.wait_bucket(tid(BUCKET), READ_BARRIER));
                    let reconciles = flaky.reconciles.load(AtomicOrdering::SeqCst);
                    let markers = flaky.markers.load(AtomicOrdering::SeqCst);
                    if settles {
                        assert_eq!(reconciles, 0, "PRESERVE: the settling arm never withdraws");
                        assert!(markers >= 1, "PRESERVE: the marker was read");
                        assert_eq!(flaky.publishes.load(AtomicOrdering::SeqCst), 2);
                        assert!(audit.required, "PRESERVE: the carried ref");
                        let (_, _, commit) = carried_parts(&audit.persisted);
                        assert_eq!(*flaky.committed.lock().unwrap(), vec![commit]);
                        assert_eq!(ack.counts(), (1, 0));
                    } else {
                        assert_eq!(reconciles, 1, "harness: the publish_job arm reconciled");
                        assert_eq!(markers, 0);
                        assert!(!audit.required, "DENY: required:false");
                        assert!(audit.persisted.is_empty(), "DENY: no carried ref");
                        assert_eq!(ack.counts(), (0, 1), "the ceiling's named loss");
                    }
                }
            }

            /// D36 (q66) with option (A) 1-sync on (the default of every bed-config-source build, q76): an armed
            /// eligible PUT answered early counts its permit re-run as one awaited metadata reply, as the normal path
            /// does, and its background publication (on its own unarmed thread) counts nothing.
            #[cfg(feature = "bed-config-source")]
            #[test]
            fn one_sync_the_early_ack_permit_wait_counts_for_the_warm_worker() {
                let rt = runtime();
                let w = crate::exec::warm::WarmWorker::start(
                    rt.handle(),
                    Duration::from_secs(3600),
                    Duration::ZERO,
                );
                let held = Arc::new(Held::default());
                let ack = crate::exec::bench_ack::object_meta_gate(None, true).unwrap();
                let sync = Pub::new(Then::Commit);
                let mut s = Script::default();
                three_byte_put(&mut s);
                let armed = w.arm();
                serve_bench(
                    &mut s,
                    &sync,
                    Some(bench(&ack, &held, None, &rt)),
                    &rt,
                    RECORD_PATH,
                )
                .unwrap();
                drop(armed);
                assert!(held.seen().is_empty(), "answered before the publication");
                let at_answer = w.begun();
                assert!(at_answer >= 1, "the early-ack permit wait was not counted");
                held.release();
                let b: BucketId = tid(BUCKET);
                assert!(ack.wait_bucket(b, READ_BARRIER));
                assert_eq!(held.seen().len(), 1, "published in the background");
                assert_eq!(
                    w.begun(),
                    at_answer,
                    "the background publication counted a wait"
                );
            }

            /// The same count on the normal path (no early place: `bench` absent), so both PUT paths keep the worker
            /// awake through their permit wait.
            #[cfg(feature = "bed-config-source")]
            #[test]
            fn the_normal_path_permit_wait_counts_for_the_warm_worker() {
                let rt = runtime();
                let w = crate::exec::warm::WarmWorker::start(
                    rt.handle(),
                    Duration::from_secs(3600),
                    Duration::ZERO,
                );
                let sync = Pub::new(Then::Commit);
                let mut s = Script::default();
                three_byte_put(&mut s);
                let armed = w.arm();
                serve_bench(&mut s, &sync, None, &rt, RECORD_PATH).unwrap();
                drop(armed);
                assert_eq!(sync.count(), 1, "published on the normal path");
                assert!(
                    w.begun() >= 1,
                    "the normal path's permit wait was not counted"
                );
            }

            /// Option (A) 1-sync, the fallback: with every early place taken (the 256 pending), a held PUT takes
            /// the synchronous path; its record is written first as a plain data record (no mark: nothing early was
            /// answered), and the normal port publishes it with that record before the answer.
            #[cfg(feature = "data-path")]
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

            #[cfg(feature = "bed-config-source")]
            /// S6.20 E3b-3: a one-sync start whose host set `sealer`, its T1 reserve budget 10 and, when `preload` is set,
            /// every namespace known at once with that many unsealed events (the sealer paused: nothing drains it).
            fn reserved(
                preload: Option<u64>,
            ) -> (Arc<BenchAck>, Arc<crate::exec::audit_sealer::AuditSealer>) {
                let sealer = Arc::new(crate::exec::audit_sealer::AuditSealer::new(
                    [1; 16],
                    None,
                    None,
                    crate::stamp::tests::ANY,
                ));
                sealer.reserve().set_budget(10);
                if let Some(n) = preload {
                    sealer.reserve().preload(n);
                }
                let ack = crate::exec::bench_ack::object_meta_gate(None, true).unwrap();
                ack.set_sealer(Arc::clone(&sealer));
                (ack, sealer)
            }

            #[cfg(feature = "bed-config-source")]
            /// E3b-3 tests 1 and 2, the fail-closed pair (SEAM-18 INV-TEL-02; budget 10, sealer paused). DENY: at the
            /// floor (9 unsealed: mutation-floor) a one-sync-eligible PUT is refused with `TEL_AUDIT_RESERVE_FULL`
            /// (`Effect::None`), with no carrier mark, no publication on either port (no marker, no version, no E11
            /// row), no place left, and the fallback count rises. ALLOW: one event below the floor (8: warn) the same
            /// PUT is answered one-sync with its carried ref, and its publication runs in the background.
            #[test]
            fn e3b3_a_one_sync_put_at_the_floor_is_refused_and_one_below_is_acked() {
                for (unsealed, refused) in [(9u64, true), (8, false)] {
                    let rt = runtime();
                    let held = Arc::new(Held::default());
                    let (ack, _sealer) = reserved(Some(unsealed));
                    let sync = Pub::new(Then::Commit);
                    let store = MemStore::default();
                    let mut s = Script::default();
                    three_byte_put(&mut s);
                    let before = ack.fallbacks();
                    let r = serve_bench_on(
                        &mut s,
                        &sync,
                        Some(bench(&ack, &held, None, &rt)),
                        &rt,
                        RECORD_PATH,
                        &store,
                    );
                    if refused {
                        let f = r.expect_err("DENY: refused at the floor, never answered");
                        assert_eq!(f.error.code(), nv_stx_errors::tel::TEL_AUDIT_RESERVE_FULL);
                        assert_eq!(f.error.effect(), Effect::None);
                        assert_eq!(ack.fallbacks(), before + 1, "fell_back counts it");
                        assert_eq!(ack.pending(tid(BUCKET)), 0, "no early place");
                        held.release();
                        assert!(ack.wait_bucket(tid(BUCKET), READ_BARRIER));
                        assert!(store.metas.lock().unwrap().is_empty(), "no carrier mark");
                        assert!(held.seen().is_empty(), "no background publication");
                        assert_eq!(sync.count(), 0, "no publication: no version, no E11 row");
                    } else {
                        let c = r.expect("ALLOW: one below the floor is acked one-sync");
                        let audit = c.audit.clone().unwrap();
                        assert!(audit.required, "the one-sync answer carries its ref");
                        assert_eq!(ack.fallbacks(), before);
                        assert_eq!(store.metas.lock().unwrap().len(), 1, "its carrier");
                        assert_eq!(sync.count(), 0, "answered before its publication");
                        held.release();
                        assert!(ack.wait_bucket(tid(BUCKET), READ_BARRIER));
                        assert_eq!(held.seen().len(), 1);
                    }
                }
            }

            #[cfg(feature = "bed-config-source")]
            /// E3b-3 test 3 (Unknown = two-sync): with no reading loaded the same PUT is neither refused nor answered
            /// one-sync: it takes the normal path, is published before its answer and succeeds, with no carrier mark
            /// and nothing in the background.
            #[test]
            fn e3b3_an_unknown_reserve_takes_two_sync_and_succeeds() {
                let rt = runtime();
                let held = Arc::new(Held::default());
                held.release();
                let (ack, _sealer) = reserved(None);
                let sync = Pub::new(Then::Commit);
                let store = MemStore::default();
                let mut s = Script::default();
                three_byte_put(&mut s);
                let before = ack.fallbacks();
                let c = serve_bench_on(
                    &mut s,
                    &sync,
                    Some(bench(&ack, &held, None, &rt)),
                    &rt,
                    RECORD_PATH,
                    &store,
                )
                .expect("Unknown never refuses");
                assert!(committed_put(&c).etag == pv("etag-abc"));
                assert_eq!(sync.count(), 1, "two-sync: published before its answer");
                assert!(held.seen().is_empty(), "nothing answered one-sync");
                assert!(store.metas.lock().unwrap().is_empty(), "no carrier mark");
                assert_eq!(ack.fallbacks(), before + 1);
            }

            #[cfg(feature = "bed-config-source")]
            /// E3b-3 test 4 (relief): after a refusal at the floor the sealer, kicked by the refusal, drains the
            /// namespace's backlog on its next pass, and the next PUT is acked one-sync. The backlog is 9 audit events
            /// in partition 0 of the in-memory metadata double; nothing but the kick queues the namespace.
            #[test]
            fn e3b3_after_a_refusal_the_kicked_sealer_drains_and_the_next_put_is_acked() {
                use crate::exec::audit_sealer::run_tests::Mem;
                let rt = runtime();
                let held = Arc::new(Held::default());
                held.release();
                let (ack, sealer) = reserved(Some(9));
                let mem = Mem::default();
                for order in 1..=9 {
                    mem.publish(0, order);
                }
                let sync = Pub::new(Then::Commit);
                let mut s = Script::default();
                three_byte_put(&mut s);
                let f = serve_bench(
                    &mut s,
                    &sync,
                    Some(bench(&ack, &held, None, &rt)),
                    &rt,
                    RECORD_PATH,
                )
                .expect_err("at the floor");
                assert_eq!(f.error.code(), nv_stx_errors::tel::TEL_AUDIT_RESERVE_FULL);
                // bounded: three sealer ticks, never an open wait
                let mut drained = 0;
                for _ in 0..3 {
                    drained += rt.block_on(sealer.run_once(&mem)).events;
                    if drained >= 9 {
                        break;
                    }
                }
                assert_eq!(drained, 9, "the kicked sealer drained the backlog");
                let mut s = Script::default();
                three_byte_put(&mut s);
                let c = serve_bench(
                    &mut s,
                    &sync,
                    Some(bench(&ack, &held, None, &rt)),
                    &rt,
                    RECORD_PATH,
                )
                .expect("relieved: acked");
                assert!(c.audit.clone().unwrap().required, "one-sync");
                assert!(ack.wait_bucket(tid(BUCKET), READ_BARRIER));
                assert_eq!(held.seen().len(), 1);
                assert_eq!(sync.count(), 0);
            }

            #[cfg(feature = "bed-config-source")]
            /// The reserve under a sustained arrival against a drain this harness controls, tick by tick (no sleep, no
            /// sealer thread): each tick `arrive` T1 events reach the reserve through the sealer's own `committed` hook
            /// (one per publication, partition 0, the PUT's namespace), one real one-sync PUT is offered, then the drain
            /// acks at most `drain` events through the hook a committed seal calls (`AuditReserve::sealed`). Budget 100
            /// (mutation-floor from 90 `used`), no pending place at any verdict (each acked PUT's background publication
            /// is waited for). Answers the tick of the first refusal, if any, and the reading then.
            fn drain_vs_arrival(arrive: u64, drain: u64, ticks: u64) -> Option<(u64, u64)> {
                use crate::exec::audit_reserve::ns_key;
                let rt = runtime();
                let held = Arc::new(Held::default());
                held.release();
                let (ack, sealer) = reserved(Some(0));
                sealer.reserve().set_budget(100);
                let sync = Pub::new(Then::Commit);
                let put = || {
                    let mut s = Script::default();
                    three_byte_put(&mut s);
                    serve_bench(
                        &mut s,
                        &sync,
                        Some(bench(&ack, &held, None, &rt)),
                        &rt,
                        RECORD_PATH,
                    )
                };
                // harness: one PUT at an empty reserve, acked one-sync, gives the namespace's kernel-minted context
                let c = put().expect("harness: an empty reserve acks");
                assert!(c.audit.clone().unwrap().required, "harness: one-sync");
                assert!(ack.wait_bucket(tid(BUCKET), READ_BARRIER));
                let ctx = held.ctxs.lock().unwrap()[0].clone();
                let ns = ns_key(&ctx);
                assert_eq!(
                    sealer.reserve().unsealed(ns),
                    Some(0),
                    "harness: known, empty"
                );
                let (mut arrived, mut acked) = (0u64, 0u64);
                for tick in 0..ticks {
                    for _ in 0..arrive {
                        sealer.committed(&ctx, tid(BUCKET), 0);
                    }
                    arrived += arrive;
                    let used = sealer.reserve().unsealed(ns).expect("known");
                    assert_eq!(used, arrived - acked, "the reading is the unsealed count");
                    match put() {
                        Ok(c) => {
                            assert!(c.audit.clone().unwrap().required, "acked one-sync");
                            assert!(ack.wait_bucket(tid(BUCKET), READ_BARRIER));
                        }
                        Err(f) => {
                            assert_eq!(f.error.code(), nv_stx_errors::tel::TEL_AUDIT_RESERVE_FULL);
                            assert_eq!(f.error.effect(), Effect::None);
                            assert_eq!(ack.pending(tid(BUCKET)), 0, "no place left");
                            // the refusal's kick queues partitions; it moves nothing (nothing drains faster)
                            assert_eq!(sealer.reserve().unsealed(ns), Some(used));
                            return Some((tick, used));
                        }
                    }
                    acked = (acked + drain).min(arrived);
                    sealer.reserve().sealed(ns, 0, acked);
                    assert_eq!(sealer.reserve().unsealed(ns), Some(arrived - acked));
                }
                None
            }

            #[cfg(feature = "bed-config-source")]
            /// The reserve under a sustained arrival against the REAL sealer (its `run_once` over the in-memory metadata
            /// double), on a paused tokio clock (virtual time: no wall sleep, deterministic). The sealer thread's loop
            /// runs as a task: sleep `SEAL_TICK`, one pass, again. Every commit of the double takes `SEAL_TICK / 28` (the
            /// metadata store's commit latency), so a sealer sealing one partition at a time commits at most 28 batches a
            /// tick. Each tick, 32 audit events arrive, each in the next of the 256 outbox partitions (in the double's
            /// outbox with their head rows, and through the sealer's own `committed` hook), one real one-sync PUT is
            /// offered, and the clock moves one tick. Budget 100 (mutation-floor from 90 `used`), no pending place at
            /// any verdict. Answers the tick and reading of the first refusal, if any, and the peak reading at a PUT.
            fn sealer_vs_arrival(inflight: usize, ticks: u64) -> (Option<(u64, u64)>, u64) {
                use crate::exec::audit_reserve::{PARTITIONS, ns_key};
                use crate::exec::audit_sealer::run_tests::{Mem, Pace, scope};
                use crate::exec::audit_sealer::{AuditSealer, SEAL_TICK};
                const ARRIVE: u64 = 32;
                const SINGLE_SEALER_CAPACITY: u32 = 28;
                let rt = runtime();
                let held = Arc::new(Held::default());
                held.release();
                let sealer = Arc::new(
                    AuditSealer::new([1; 16], None, None, crate::stamp::tests::ANY)
                        .with_inflight(inflight),
                );
                sealer.reserve().set_budget(100);
                sealer.reserve().preload(0);
                let ack = crate::exec::bench_ack::object_meta_gate(None, true).unwrap();
                ack.set_sealer(Arc::clone(&sealer));
                let sync = Pub::new(Then::Commit);
                let put = || {
                    let mut s = Script::default();
                    three_byte_put(&mut s);
                    serve_bench(
                        &mut s,
                        &sync,
                        Some(bench(&ack, &held, None, &rt)),
                        &rt,
                        RECORD_PATH,
                    )
                };
                // harness: one PUT at an empty reserve, acked one-sync, gives the namespace's kernel-minted context
                let c = put().expect("harness: an empty reserve acks");
                assert!(c.audit.clone().unwrap().required, "harness: one-sync");
                assert!(ack.wait_bucket(tid(BUCKET), READ_BARRIER));
                let ctx = held.ctxs.lock().unwrap()[0].clone();
                let ns = ns_key(&ctx);
                assert_eq!(
                    sealer.reserve().unsealed(ns),
                    Some(0),
                    "harness: known, empty"
                );
                let mem = Arc::new(Mem::default());
                mem.set_pace(Pace {
                    yields: false,
                    commit_delay: Some(SEAL_TICK / SINGLE_SEALER_CAPACITY),
                });
                let md = scope(&ctx);
                let sim = tokio::runtime::Builder::new_current_thread()
                    .enable_time()
                    .start_paused(true)
                    .build()
                    .unwrap();
                {
                    let (sealer, mem) = (Arc::clone(&sealer), Arc::clone(&mem));
                    sim.spawn(async move {
                        loop {
                            tokio::time::sleep(SEAL_TICK).await;
                            sealer.run_once(&*mem).await;
                        }
                    });
                }
                let mut orders = vec![0u64; usize::from(PARTITIONS)];
                let (mut next, mut peak) = (0u16, 0u64);
                for tick in 0..ticks {
                    for _ in 0..ARRIVE {
                        let p = next;
                        next = (next + 1) % PARTITIONS;
                        orders[usize::from(p)] += 1;
                        mem.publish_with_head(&md, p, orders[usize::from(p)]);
                        sealer.committed(&ctx, tid(BUCKET), p);
                    }
                    let used = sealer.reserve().unsealed(ns).expect("known");
                    peak = peak.max(used);
                    match put() {
                        Ok(c) => {
                            assert!(c.audit.clone().unwrap().required, "acked one-sync");
                            assert!(ack.wait_bucket(tid(BUCKET), READ_BARRIER));
                        }
                        Err(f) => {
                            assert_eq!(f.error.code(), nv_stx_errors::tel::TEL_AUDIT_RESERVE_FULL);
                            assert_eq!(f.error.effect(), Effect::None);
                            assert_eq!(ack.pending(tid(BUCKET)), 0, "no place left");
                            return (Some((tick, used)), peak);
                        }
                    }
                    // one tick of the sealer's time
                    sim.block_on(async { tokio::time::sleep(SEAL_TICK).await });
                }
                (None, peak)
            }

            #[cfg(feature = "bed-config-source")]
            /// The drain fix, replacing the reproduction of the c32 one-sync finding (offered 3,116 PUT/s, the one
            /// sealer drained about 2.7k events/s, PUTs refused `TEL_AUDIT_RESERVE_FULL`). Same ratio, 32 events in a
            /// tick against a single sealer's 28 commits a tick ([`sealer_vs_arrival`]), with the real sealer:
            /// - positive control, the sealer before the fix (one partition at a time): the reading grows past
            ///   mutation-floor within the 40 ticks and a one-sync PUT is refused (`Effect::None`), so this harness can
            ///   refuse;
            /// - the sealer as built (`SEAL_INFLIGHT` partitions at once): no one-sync PUT is refused over 40 ticks, and
            ///   the reading at a PUT never passes two ticks' arrival (64: a pass every tick and a little, each sealing
            ///   everything queued in one or two commit latencies).
            #[test]
            fn e3b3_one_sync_put_is_never_refused_at_32_to_28_when_partitions_seal_concurrently() {
                use nv_stx_telemetry::audit::proto::ReserveTier;
                use nv_stx_telemetry::audit::reserve::tier_of;
                let (serial, _) = sealer_vs_arrival(1, 40);
                let (tick, used) =
                    serial.expect("positive control: one partition at a time falls behind");
                assert!(
                    matches!(
                        tier_of(used, 100),
                        ReserveTier::MutationFloor | ReserveTier::RecoveryFloor
                    ),
                    "refused at tick {tick} below the floors ({used})"
                );
                let (refused, peak) =
                    sealer_vs_arrival(crate::exec::audit_sealer::SEAL_INFLIGHT, 40);
                assert_eq!(refused, None, "a one-sync PUT was refused (peak {peak})");
                assert!(peak <= 64, "the reading reached {peak}");
            }

            #[cfg(feature = "bed-config-source")]
            /// The pair: with the drain at or above the arrival (32 in, 32 out; and 32 in, 40 out) the reading never
            /// passes one tick's arrival, and no one-sync PUT is refused over the same 40 ticks.
            #[test]
            fn e3b3_one_sync_put_is_never_refused_when_the_drain_keeps_up_with_arrival() {
                assert_eq!(drain_vs_arrival(32, 32, 40), None);
                assert_eq!(drain_vs_arrival(32, 40, 40), None);
            }

            /// S6.20 E3b-3: a restarted node's live view of `ctx`'s namespace and bucket (its own admission), as the
            /// E3a crash tests build it.
            fn live_of(ctx: &RequestContext) -> crate::exec::bench_replay::RecoveryLive {
                use nv_stx_kernel::authority::{LiveNamespace, LocalService};
                use nv_stx_types::context::AdmissionRef;
                use nv_stx_types::topology::{ServiceInstanceRef, ServiceRole};
                let issuer = ServiceInstanceRef {
                    node: ctx.issuer().node,
                    role: ServiceRole::Storage,
                };
                let bucket = ctx.bucket().cloned().unwrap();
                let local = LocalService {
                    issuer,
                    admission: AdmissionRef {
                        service: issuer,
                        ..*ctx.admission()
                    },
                };
                crate::exec::bench_replay::RecoveryLive {
                    local,
                    // the restarted node is admitted now, given explicitly (as the E3a crash tests do)
                    admission: Some(local.admission),
                    scope: *ctx.scope(),
                    namespace: Some(LiveNamespace {
                        profile: *ctx.profile(),
                        policy_generation: ctx.policy_generation(),
                        storage_format: ctx.storage_format(),
                        namespace_epoch: ctx.fencing().namespace_epoch,
                    }),
                    buckets: std::collections::HashMap::from([(bucket.bucket, bucket)]),
                    versioned: Default::default(),
                }
            }

            #[cfg(feature = "bed-config-source")]
            /// E3b-3 test 5 (re-check, false-safe fix): the reserve is below the floor at the check before the place (8)
            /// and crosses it (9) between the permit (its view read) and the re-check, which runs IMMEDIATELY BEFORE the
            /// carrier's flush. DENY: the PUT is refused `TEL_AUDIT_RESERVE_FULL` (`Effect::None`), and that claim is
            /// true: no record and no OBJECT_META carrier was written for it, no marker, version or E11 row exists, its
            /// place is released, and a restart's replay (the E3a harness: `carriers_of` + `replay_into` over the real
            /// publication port) publishes nothing. Oracle (positive control): the same fixture's PUT with nothing
            /// crossing is acked one-sync, and that replay publishes its carrier (one version, marker and E11 row), so
            /// the empty DENY replay is not a harness that cannot publish.
            #[test]
            fn e3b3_a_floor_crossed_before_the_answer_refuses_and_abandons_the_carrier() {
                let rt = runtime();
                // the oracle: 8 unsealed, nothing crosses; acked one-sync, its carrier on disk, its context recorded
                let (oracle_store, live) = {
                    let held = Arc::new(Held::default());
                    held.release();
                    let (ack, _sealer) = reserved(Some(8));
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
                    .expect("harness: the oracle PUT is acked");
                    assert!(c.audit.clone().unwrap().required, "harness: one-sync");
                    assert!(ack.wait_bucket(tid(BUCKET), READ_BARRIER));
                    let ctx = held
                        .ctxs
                        .lock()
                        .unwrap()
                        .pop()
                        .expect("harness: its background publication ran");
                    (store, live_of(&ctx))
                };
                let oracle_md = Outbox::default();
                let oracle = replay_into(&oracle_md, &live, carriers_of(&oracle_store)).unwrap();
                assert_eq!(
                    (oracle.published, oracle_md.counts()),
                    (1, (1, 1, 1)),
                    "harness: the replay publishes a carrier of this fixture"
                );

                // the DENY: 8 at the check before the place, 9 at the re-check
                let held = Arc::new(Held::default());
                let (ack, sealer) = reserved(Some(8));
                let sync = Pub::new(Then::Commit);
                let store = MemStore::default();
                let mut s = Script::default();
                three_byte_put(&mut s);
                let grow = Arc::clone(&sealer);
                crate::exec::bench_ack::AFTER_PERMIT_VIEW.with(|h| {
                    *h.borrow_mut() = Some(Box::new(move || grow.reserve().grow_all(1)));
                });
                let f = serve_bench_on(
                    &mut s,
                    &sync,
                    Some(bench(&ack, &held, None, &rt)),
                    &rt,
                    RECORD_PATH,
                    &store,
                )
                .expect_err("DENY: the re-check refuses, never an ack");
                assert_eq!(f.error.code(), nv_stx_errors::tel::TEL_AUDIT_RESERVE_FULL);
                assert_eq!(f.error.effect(), Effect::None);
                assert_eq!(ack.pending(tid(BUCKET)), 0, "the place is released");
                held.release();
                assert!(ack.wait_bucket(tid(BUCKET), READ_BARRIER));
                assert!(held.seen().is_empty(), "no background publication");
                assert_eq!(
                    sync.count(),
                    0,
                    "no publication: no marker, version or E11 row"
                );
                assert!(
                    store.metas.lock().unwrap().is_empty()
                        && store.meta_receipts.lock().unwrap().is_empty(),
                    "a refused PUT left a durable carrier (the re-check ran after the flush)"
                );
                assert!(
                    store.written.lock().unwrap().is_empty(),
                    "a refused PUT left a durable record"
                );
                // the restart: the replay over every carrier the store holds publishes nothing for it
                let md = Outbox::default();
                let replayed = replay_into(&md, &live, carriers_of(&store)).unwrap();
                assert_eq!(
                    (replayed.published, md.counts()),
                    (0, (0, 0, 0)),
                    "the replay published it: told nothing happened, and it happened"
                );
            }

            #[cfg(feature = "bed-config-source")]
            /// E3b-3 (review MED-1): the reserve is Below at the check before the place (0 unsealed) and turns Unknown
            /// between the permit view and the re-check (`ambiguous`, through the after-permit-view hook). The
            /// re-check sets `publish_first`, so the PUT's publication runs before its answer. The publication port
            /// opens only 500 ms after the PUT starts, so an answer sent ahead of its publication (one-sync) returns
            /// while the publication is still held: then nothing is published at the answer and the early place is
            /// still taken. Falsification: without the `publish_before_answer` branch in `route_put::bench_permit`,
            /// both are seen.
            #[test]
            fn e3b3_unknown_at_the_recheck_publishes_before_the_answer() {
                let rt = runtime();
                let held = Arc::new(Held::default());
                let (ack, sealer) = reserved(Some(0));
                let sync = Pub::new(Then::Commit);
                let store = MemStore::default();
                let mut s = Script::default();
                three_byte_put(&mut s);
                let turn = Arc::clone(&sealer);
                crate::exec::bench_ack::AFTER_PERMIT_VIEW.with(|h| {
                    *h.borrow_mut() = Some(Box::new(move || turn.reserve().ambiguous_all()));
                });
                let opener = Arc::clone(&held);
                let opens = std::thread::spawn(move || {
                    std::thread::sleep(Duration::from_millis(500));
                    opener.release();
                });
                let c = serve_bench_on(
                    &mut s,
                    &sync,
                    Some(bench(&ack, &held, None, &rt)),
                    &rt,
                    RECORD_PATH,
                    &store,
                )
                .expect("Unknown never refuses");
                // read at the answer, before any wait
                let published_at_answer = held.seen();
                let places_at_answer = ack.pending(tid(BUCKET));
                opens.join().unwrap();
                assert!(ack.wait_bucket(tid(BUCKET), READ_BARRIER));
                assert_eq!(
                    store.metas.lock().unwrap().len(),
                    1,
                    "harness: the re-check passed the flush (its carrier is durable)"
                );
                assert_eq!(
                    published_at_answer.len(),
                    1,
                    "the publication did not run before the answer (answered one-sync)"
                );
                assert_eq!(
                    published_at_answer[0].0.as_bytes().as_slice(),
                    committed_put(&c).commit_id.as_slice(),
                    "the answered commit is the published one"
                );
                assert_eq!(
                    places_at_answer, 0,
                    "the place is released before the answer"
                );
                assert_eq!(
                    sync.count(),
                    0,
                    "the early arm's port, never the normal path's"
                );
                assert_eq!(held.seen().len(), 1, "published once");
            }

            /// S6.23 C1, the writer lease on a cluster (a lease installed on the process's `BenchAck`), checked at the
            /// admission and immediately before the ack, on a fake clock.
            #[cfg(feature = "bed-config-source")]
            mod writer_lease {
                use super::*;

                use crate::exec::node_window::WindowClock;
                use crate::exec::writer_lease::{
                    DEFAULT_RENEW_MS, DEFAULT_TTL_MS, LeaseCas, LeasePort, Renewal, WriterLease,
                };
                use nv_stx_types::id::NodeId;

                /// A clock that moves only when told.
                #[derive(Default)]
                struct Clock(Mutex<Duration>);

                impl WindowClock for Clock {
                    fn now(&self) -> Duration {
                        *self.0.lock().unwrap()
                    }
                    fn sleep(&self, d: Duration) {
                        *self.0.lock().unwrap() += d;
                    }
                }

                /// A metadata store that grants every write of the lease row.
                struct Grant;

                impl LeasePort for Grant {
                    fn acquire(
                        &self,
                        _: NodeId,
                        _: [u8; 16],
                        _: u32,
                        _: u32,
                    ) -> Result<LeaseCas, NvStxError> {
                        Ok(LeaseCas::Written {
                            generation: 1,
                            revision: 1,
                            took_over: false,
                        })
                    }
                    fn renew(
                        &self,
                        _: NodeId,
                        _: [u8; 16],
                        generation: u64,
                        _: Option<u64>,
                    ) -> Result<LeaseCas, NvStxError> {
                        Ok(LeaseCas::Written {
                            generation,
                            revision: 2,
                            took_over: false,
                        })
                    }
                }

                /// A one-sync `BenchAck` on a cluster whose lease is written at clock 0 when `renewed`, else never.
                fn leased(renewed: bool) -> (Arc<BenchAck>, Arc<Clock>) {
                    let clock = Arc::new(Clock::default());
                    let lease = Arc::new(WriterLease::with_clock(
                        true,
                        NodeId::from_bytes([0x4E; 16]).unwrap(),
                        [0xA1; 16],
                        DEFAULT_TTL_MS,
                        DEFAULT_RENEW_MS,
                        Arc::clone(&clock) as Arc<dyn WindowClock>,
                    ));
                    if renewed {
                        assert_eq!(lease.renew_once(&Grant), Renewal::Renewed);
                    }
                    let ack = crate::exec::bench_ack::object_meta_gate(None, true).unwrap();
                    ack.set_lease(lease);
                    (ack, clock)
                }

                /// ALLOW: a held lease at the admission and at the ack: the PUT is acked one-sync (answered while its
                /// publication is held), nothing counted as a lapse or a no-lease two-sync.
                #[test]
                fn c1_a_held_lease_acks_one_sync() {
                    let rt = runtime();
                    let held = Arc::new(Held::default());
                    let (ack, clock) = leased(true);
                    *clock.0.lock().unwrap() = Duration::from_millis(18_900);
                    let sync = Pub::new(Then::Commit);
                    let mut s = Script::default();
                    three_byte_put(&mut s);
                    let c = serve_bench(
                        &mut s,
                        &sync,
                        Some(bench(&ack, &held, None, &rt)),
                        &rt,
                        RECORD_PATH,
                    )
                    .expect("a held lease acks");
                    assert!(c.audit.clone().unwrap().required, "one-sync");
                    assert!(held.seen().is_empty(), "answered before its publication");
                    assert_eq!(ack.pending(tid(BUCKET)), 1);
                    held.release();
                    assert!(ack.wait_bucket(tid(BUCKET), READ_BARRIER));
                    assert_eq!(held.seen().len(), 1);
                    assert_eq!(
                        held.seen()[0].0.as_bytes().as_slice(),
                        committed_put(&c).commit_id.as_slice()
                    );
                    assert_eq!((sync.count(), ack.no_lease_count()), (0, 0));
                }

                /// DENY (check 2): the lease lapses between the admission (held) and the ack (the clock moves past
                /// TTL - margin after the permit view is read). The answer is outcome unknown (`IO_COMMIT_AMBIGUOUS`,
                /// effect unknown, retry `reconcile`, `ReconcileRef::Commit` naming the write), never Ok and never a
                /// definite failure; its durable carrier is still handed to its publication, whose place stays held
                /// until it ran, and that publication commits exactly the answered commit (the key reads back).
                /// Falsification: without the check the PUT is answered Ok one-sync with no lease.
                #[test]
                fn c1_a_lease_lapsed_before_the_ack_answers_unknown_and_still_publishes() {
                    let rt = runtime();
                    let held = Arc::new(Held::default());
                    let (ack, clock) = leased(true);
                    let store = MemStore::default();
                    let lapse = Arc::clone(&clock);
                    crate::exec::bench_ack::AFTER_PERMIT_VIEW.with(|h| {
                        *h.borrow_mut() = Some(Box::new(move || {
                            *lapse.0.lock().unwrap() = Duration::from_millis(19_000);
                        }));
                    });
                    let sync = Pub::new(Then::Commit);
                    let mut s = Script::default();
                    three_byte_put(&mut s);
                    let f = serve_bench_on(
                        &mut s,
                        &sync,
                        Some(bench(&ack, &held, None, &rt)),
                        &rt,
                        RECORD_PATH,
                        &store,
                    )
                    .expect_err("DENY: no one-sync ack without a held lease");
                    assert_eq!(
                        clock.now(),
                        Duration::from_millis(19_000),
                        "harness: the lease lapsed after the admission"
                    );
                    assert_eq!(f.error.code(), io::IO_COMMIT_AMBIGUOUS);
                    assert_eq!(f.error.effect(), Effect::Unknown);
                    assert_eq!(f.error.retry(), nv_stx_errors::RetryClass::Reconcile);
                    assert_eq!(f.status, RpcStatus::OutcomeUnknown);
                    let Some(ReconcileRef::Commit { commit_id }) = f.error.reconcile() else {
                        panic!("no reconcile identity: {:?}", f.error.reconcile());
                    };
                    let commit_id = *commit_id;
                    // the carrier was durable before the answer, and the place is still held by its publication
                    assert_eq!(
                        store.metas.lock().unwrap().len(),
                        1,
                        "harness: past the flush"
                    );
                    assert!(held.seen().is_empty(), "harness: the publication is held");
                    assert_eq!(ack.pending(tid(BUCKET)), 1, "the place was released");
                    held.release();
                    assert!(ack.wait_bucket(tid(BUCKET), READ_BARRIER));
                    let seen = held.seen();
                    assert_eq!(seen.len(), 1, "the lapsed write was never published");
                    assert_eq!(u128::from_be_bytes(*seen[0].0.as_bytes()), commit_id);
                    assert_eq!(ack.counts(), (1, 0), "its publication committed");
                    assert_eq!(sync.count(), 0, "never the normal path");
                }

                /// DENY (check 1): a lease not held at the admission (required, never written) takes no place: the PUT
                /// takes two-sync (published before its answer on the normal path), counted.
                #[test]
                fn c1_no_lease_at_the_admission_takes_two_sync_and_is_counted() {
                    let rt = runtime();
                    let held = Arc::new(Held::default());
                    held.release();
                    let (ack, _clock) = leased(false);
                    let sync = Pub::new(Then::Commit);
                    let mut s = Script::default();
                    three_byte_put(&mut s);
                    let c = serve_bench(
                        &mut s,
                        &sync,
                        Some(bench(&ack, &held, None, &rt)),
                        &rt,
                        RECORD_PATH,
                    )
                    .expect("two-sync succeeds");
                    assert_eq!(sync.count(), 1, "published on the normal path");
                    assert!(held.seen().is_empty(), "no background publication");
                    assert_eq!(ack.pending(tid(BUCKET)), 0);
                    assert_eq!(ack.no_lease_count(), 1, "counted");
                    assert!(!committed_put(&c).commit_id.is_empty());
                }
            }

            /// A background port whose publication answers another commit than the one asked: the early arm turns that
            /// into `IO_INTEGRITY_FAILURE` (`Effect::None`, retry `after_change`, not transient) at once, on either
            /// arm. Records the commit it was asked to publish.
            #[derive(Default)]
            struct Foreign {
                asked: Mutex<Vec<CommitId>>,
            }

            impl Publish for Foreign {
                async fn publish(
                    &self,
                    req: &PublishRequest<'_>,
                ) -> Result<PublishOutcome, NvStxError> {
                    self.asked.lock().unwrap().push(req.commit_id);
                    Ok(PublishOutcome {
                        generation: req.put.generation,
                        version_seq: 1,
                        commit_id: tid(0x99),
                        commit_ts: 7,
                        superseded: None,
                        audit: None,
                        outbox_events: 1,
                        versioned: false,
                        unversioned: false,
                    })
                }

                async fn reconcile(
                    &self,
                    _: &RequestContext,
                    _: &PutRequest,
                    _: CommitId,
                ) -> Result<Reconciled, NvStxError> {
                    Ok(Reconciled::Withdrawn)
                }

                async fn marker(
                    &self,
                    _: &RequestContext,
                    _: &PutRequest,
                    _: CommitId,
                ) -> Result<nv_stx_object_io::pipeline::reconcile::MarkerState, NvStxError>
                {
                    Ok(nv_stx_object_io::pipeline::reconcile::MarkerState::Absent)
                }
            }

            #[cfg(feature = "bed-config-source")]
            /// E3b-3 (review MED-2, false-safe after durability): the same Unknown-at-the-re-check PUT whose
            /// publication then fails with a non-transient `Effect::None` error (`Foreign`). Its carrier and commit
            /// mark are durable, so the next start's replay may publish it: the answer is never a definite failure,
            /// but `Effect::Unknown` with `ReconcileRef::Commit` of the PUT's own commit (`IO_COMMIT_AMBIGUOUS`: the
            /// registry allows no `unknown` effect on `IO_INTEGRITY_FAILURE`). Falsification: without the remap
            /// (`route_put::unknown_after_flush`) the answer is `IO_INTEGRITY_FAILURE` with `Effect::None`.
            #[test]
            fn e3b3_a_failed_publication_after_the_flush_is_answered_unknown_by_its_commit() {
                let rt = runtime();
                let foreign = Arc::new(Foreign::default());
                let (ack, sealer) = reserved(Some(0));
                let sync = Pub::new(Then::Commit);
                let store = MemStore::default();
                let mut s = Script::default();
                three_byte_put(&mut s);
                let turn = Arc::clone(&sealer);
                crate::exec::bench_ack::AFTER_PERMIT_VIEW.with(|h| {
                    *h.borrow_mut() = Some(Box::new(move || turn.reserve().ambiguous_all()));
                });
                let b = BenchPut {
                    ack: Arc::clone(&ack),
                    publisher: Arc::clone(&foreign) as Arc<dyn BgPublish>,
                    live: None,
                    rt: rt.handle().clone(),
                    #[cfg(feature = "dev-failpoints")]
                    failpoints: Arc::default(),
                };
                let f = serve_bench_on(&mut s, &sync, Some(b), &rt, RECORD_PATH, &store)
                    .expect_err("harness: the publication failed");
                assert!(ack.wait_bucket(tid(BUCKET), READ_BARRIER));
                let asked = foreign.asked.lock().unwrap().clone();
                assert_eq!(asked.len(), 1, "harness: published once, before the answer");
                assert_eq!(
                    store.metas.lock().unwrap().len(),
                    1,
                    "harness: the carrier (with its commit mark) is durable"
                );
                assert_eq!(
                    f.error.effect(),
                    Effect::Unknown,
                    "a durable carrier answered {} with effect {:?}: told nothing happened, and the replay makes \
                     it happen",
                    f.error.code(),
                    f.error.effect()
                );
                let commit = u128::from_be_bytes(*asked[0].as_bytes());
                assert!(
                    matches!(f.error.reconcile(), Some(ReconcileRef::Commit { commit_id }) if *commit_id == commit),
                    "the answer is reconciled by the PUT's own commit: {:?}",
                    f.error.reconcile()
                );
                assert_eq!(f.error.code(), io::IO_COMMIT_AMBIGUOUS);
                assert_eq!(sync.count(), 0);
            }

            #[cfg(feature = "bed-config-source")]
            /// E3b-3 (false-safe after durability, the thread-gone arm): a one-sync PUT (reserve below the floor) whose
            /// background publication thread is gone when its job is handed over (`bench_ack::PUBLISHER_THREAD_GONE`:
            /// the thread ends with nothing published), so the request publishes it inline after the carrier's flush,
            /// and that publication fails non-transiently with `Effect::None` (`Foreign`: `IO_INTEGRITY_FAILURE`). The
            /// carrier and commit mark are durable and the next start's replay may publish it: the answer is
            /// `Effect::Unknown` with `ReconcileRef::Commit` of the PUT's own commit (`IO_COMMIT_AMBIGUOUS`).
            /// Falsification: without the remap (`route_put::unknown_after_flush`) on that arm the answer is
            /// `IO_INTEGRITY_FAILURE` with `Effect::None`.
            #[test]
            fn e3b3_a_failed_inline_publication_after_the_thread_is_gone_is_answered_unknown_by_its_commit()
             {
                let rt = runtime();
                let foreign = Arc::new(Foreign::default());
                let (ack, _sealer) = reserved(Some(0));
                let sync = Pub::new(Then::Commit);
                let store = MemStore::default();
                let mut s = Script::default();
                three_byte_put(&mut s);
                crate::exec::bench_ack::PUBLISHER_THREAD_GONE.with(|g| g.set(true));
                let b = BenchPut {
                    ack: Arc::clone(&ack),
                    publisher: Arc::clone(&foreign) as Arc<dyn BgPublish>,
                    live: None,
                    rt: rt.handle().clone(),
                    #[cfg(feature = "dev-failpoints")]
                    failpoints: Arc::default(),
                };
                let f = serve_bench_on(&mut s, &sync, Some(b), &rt, RECORD_PATH, &store)
                    .expect_err("harness: the inline publication failed");
                assert!(
                    !crate::exec::bench_ack::PUBLISHER_THREAD_GONE.with(core::cell::Cell::get),
                    "harness: the hand-over found the thread gone"
                );
                assert!(ack.wait_bucket(tid(BUCKET), READ_BARRIER));
                let asked = foreign.asked.lock().unwrap().clone();
                assert_eq!(
                    asked.len(),
                    1,
                    "harness: published once, inline (the gone thread published nothing)"
                );
                assert_eq!(
                    store.metas.lock().unwrap().len(),
                    1,
                    "harness: the carrier (with its commit mark) is durable"
                );
                assert_eq!(
                    f.error.effect(),
                    Effect::Unknown,
                    "a durable carrier answered {} with effect {:?}: told nothing happened, and the replay makes \
                     it happen",
                    f.error.code(),
                    f.error.effect()
                );
                let commit = u128::from_be_bytes(*asked[0].as_bytes());
                assert!(
                    matches!(f.error.reconcile(), Some(ReconcileRef::Commit { commit_id }) if *commit_id == commit),
                    "the answer is reconciled by the PUT's own commit: {:?}",
                    f.error.reconcile()
                );
                assert_eq!(f.error.code(), io::IO_COMMIT_AMBIGUOUS);
                assert_eq!(
                    sync.count(),
                    0,
                    "the early arm's port, never the normal path's"
                );
            }

            /// E3b-3: a background port whose first two publications CP-019 refuses with `MD_OUTBOX_BACKPRESSURE`
            /// (SEAM-03's byte headroom, OD-BIL-08, not the T1 tier) and whose third commits. It counts reconciles (a
            /// withdrawal) and read-only marker reads.
            #[derive(Default)]
            struct Backpressured {
                publishes: std::sync::atomic::AtomicUsize,
                reconciles: std::sync::atomic::AtomicUsize,
                markers: std::sync::atomic::AtomicUsize,
                committed: Mutex<Vec<CommitId>>,
            }

            impl Publish for Backpressured {
                async fn publish(
                    &self,
                    req: &PublishRequest<'_>,
                ) -> Result<PublishOutcome, NvStxError> {
                    if self.publishes.fetch_add(1, AtomicOrdering::SeqCst) < 2 {
                        return Err(
                            NvStxError::builder(nv_stx_errors::md::MD_OUTBOX_BACKPRESSURE).build(),
                        );
                    }
                    self.committed.lock().unwrap().push(req.commit_id);
                    Ok(PublishOutcome {
                        generation: req.put.generation,
                        version_seq: 1,
                        commit_id: req.commit_id,
                        commit_ts: 7,
                        superseded: None,
                        audit: None,
                        outbox_events: 1,
                        versioned: false,
                        unversioned: false,
                    })
                }

                async fn reconcile(
                    &self,
                    _: &RequestContext,
                    _: &PutRequest,
                    _: CommitId,
                ) -> Result<Reconciled, NvStxError> {
                    self.reconciles.fetch_add(1, AtomicOrdering::SeqCst);
                    Ok(Reconciled::Withdrawn)
                }

                async fn marker(
                    &self,
                    _: &RequestContext,
                    _: &PutRequest,
                    commit_id: CommitId,
                ) -> Result<nv_stx_object_io::pipeline::reconcile::MarkerState, NvStxError>
                {
                    use nv_stx_object_io::pipeline::reconcile::MarkerState;
                    self.markers.fetch_add(1, AtomicOrdering::SeqCst);
                    Ok(if self.committed.lock().unwrap().contains(&commit_id) {
                        MarkerState::Committed
                    } else {
                        MarkerState::Absent
                    })
                }
            }

            #[cfg(feature = "bed-config-source")]
            /// E3b-3 test 6 (two budgets): a background publication CP-019 refuses with `MD_OUTBOX_BACKPRESSURE` after a
            /// one-sync answer stays Absent (Pending: its marker is only read, never reconciled), is published again
            /// under the same commit and lands; it is never withdrawn and never counted lost. The code is `transient`,
            /// the class the start's replay waits out rather than quarantining.
            #[test]
            fn e3b3_outbox_backpressure_after_a_one_sync_answer_stays_pending_and_is_never_withdrawn()
             {
                let backpressure =
                    NvStxError::builder(nv_stx_errors::md::MD_OUTBOX_BACKPRESSURE).build();
                assert!(crate::exec::bench_ack::transient(&backpressure));
                let rt = runtime();
                let (ack, _sealer) = reserved(Some(0));
                let port = Arc::new(Backpressured::default());
                let b = BenchPut {
                    ack: Arc::clone(&ack),
                    publisher: Arc::clone(&port) as Arc<dyn BgPublish>,
                    live: None,
                    rt: rt.handle().clone(),
                    #[cfg(feature = "dev-failpoints")]
                    failpoints: Arc::default(),
                };
                let sync = Pub::new(Then::Commit);
                let mut s = Script::default();
                three_byte_put(&mut s);
                let c = serve_bench(&mut s, &sync, Some(b), &rt, RECORD_PATH).expect("answered");
                let answered = committed_put(&c).commit_id.clone();
                assert!(c.audit.clone().unwrap().required, "one-sync");
                assert!(ack.wait_bucket(tid(BUCKET), READ_BARRIER));
                assert_eq!(port.publishes.load(AtomicOrdering::SeqCst), 3);
                assert_eq!(
                    port.markers.load(AtomicOrdering::SeqCst),
                    2,
                    "Absent: Pending"
                );
                assert_eq!(
                    port.reconciles.load(AtomicOrdering::SeqCst),
                    0,
                    "never withdrawn"
                );
                let committed = port.committed.lock().unwrap().clone();
                assert_eq!(committed.len(), 1);
                assert_eq!(committed[0].as_bytes().as_slice(), answered.as_slice());
                assert_eq!(ack.counts(), (1, 0), "published, never lost");
                assert_eq!(sync.count(), 0);
            }

            /// Option (A) 1-sync, a PUT refused after its mark became durable (`push_deferred_receipt` refuses the
            /// receipt): what it answers when the route's withdrawal of its `CommitId` settles as `mark`, the
            /// `CommitId`s the route reconciled, and the one its durable mark carries.
            #[cfg(feature = "bed-config-source")]
            fn refused_after_the_mark(mark: Mark) -> (PutFailure, Vec<CommitId>, CommitId) {
                use nv_stx_format::object_meta::ObjectMetaV1;
                let rt = runtime();
                let held = Arc::new(Held::default());
                held.release();
                let ack = crate::exec::bench_ack::object_meta_gate(None, true).unwrap();
                let sync = Pub::new(Then::Ambiguous(mark));
                let store = MemStore::default();
                store
                    .meta_receipt_off
                    .store(true, std::sync::atomic::Ordering::Relaxed);
                let mut s = Script::default();
                three_byte_put(&mut s);
                let f = serve_bench_on(
                    &mut s,
                    &sync,
                    Some(bench(&ack, &held, None, &rt)),
                    &rt,
                    RECORD_PATH,
                    &store,
                )
                .unwrap_err();
                let metas = store.metas.lock().unwrap().clone();
                assert_eq!(metas.len(), 1, "the mark was written");
                let carried =
                    CommitId::from_bytes(ObjectMetaV1::decode(&metas[0].1).unwrap().commit_id)
                        .unwrap();
                assert!(
                    ack.wait_bucket(tid(BUCKET), READ_BARRIER),
                    "its place is released"
                );
                assert!(held.seen().is_empty(), "no background publication");
                assert_eq!(sync.count(), 0);
                let reconciled = sync.reads.borrow().iter().map(|r| r.4).collect();
                (f, reconciled, carried)
            }

            /// DENY (the XO, #1722 M1: a DELETE answered after this PUT must never be undone at restart): the route
            /// withdraws the durable mark's `CommitId` (the marker reconcile writes `Abandoned`) before the answer,
            /// so the replay never publishes it, and the refusal is definite, never outcome-unknown. The replay half is
            /// `bench_replay_tests::a_put_refused_after_its_mark_stays_deleted_after_a_delete_and_a_crash`.
            #[cfg(feature = "bed-config-source")]
            #[test]
            fn one_sync_a_refusal_after_the_mark_withdraws_its_commit_before_the_answer() {
                for mark in [Mark::Withdrawn, Mark::Abandoned] {
                    let (f, reconciled, carried) = refused_after_the_mark(mark);
                    assert_eq!(reconciled, vec![carried], "the mark's own CommitId, once");
                    assert_eq!(f.status, RpcStatus::Internal, "a definite refusal");
                    assert_ne!(f.error.code(), io::IO_COMMIT_AMBIGUOUS);
                    assert_ne!(f.error.effect(), Effect::Unknown);
                }
            }

            /// ALLOW (SEAM-20 INV-ERR-13): a withdrawal that cannot settle the marker (it stays absent, or the store
            /// does not answer) keeps the outcome open: outcome-unknown with the PUT's `CommitId`, never a definite
            /// refusal, since the next start publishes the mark once (the replay half: an absent marker is published).
            #[cfg(feature = "bed-config-source")]
            #[test]
            fn one_sync_an_unsettled_withdrawal_answers_outcome_unknown() {
                for mark in [Mark::Absent, Mark::ReadFails] {
                    let (f, reconciled, carried) = refused_after_the_mark(mark);
                    assert_eq!(reconciled, vec![carried]);
                    assert_eq!(f.status, RpcStatus::OutcomeUnknown);
                    assert_eq!(f.error.code(), io::IO_COMMIT_AMBIGUOUS);
                    assert_eq!(f.error.effect(), Effect::Unknown);
                    assert_eq!(
                        f.error.reconcile(),
                        Some(&ReconcileRef::Commit {
                            commit_id: u128::from_be_bytes(*carried.as_bytes()),
                        })
                    );
                }
            }

            /// q79 slice 3 (SEAM-05 ruling (a) condition 4): a held LAST record whose carrier write fails its
            /// `fdatasync` leaves the mark's durability unknown, so the PUT is never refused definitely for the write
            /// itself: the route withdraws the commit through its marker, and a withdrawal that cannot settle answers
            /// outcome-unknown with the PUT's `CommitId` (ERR_OUTCOME_UNKNOWN class, `IO_COMMIT_AMBIGUOUS`); one that
            /// settles (`Withdrawn`) is a definite refusal. Either way nothing is answered early or published.
            #[cfg(feature = "bed-config-source")]
            #[test]
            fn q79_a_failed_carrier_sync_answers_outcome_unknown_until_withdrawn() {
                for mark in [Mark::Absent, Mark::Withdrawn] {
                    let rt = runtime();
                    let held = Arc::new(Held::default());
                    held.release();
                    let ack = crate::exec::bench_ack::object_meta_gate(None, true).unwrap();
                    ack.set_multi_record(true);
                    let sync = Pub::new(Then::Ambiguous(mark));
                    let store = MemStore::default();
                    store
                        .fail_marked
                        .store(true, std::sync::atomic::Ordering::Relaxed);
                    let mut s = Script::default();
                    three_byte_put(&mut s);
                    let one_byte = nv_stx_object_io::pipeline::engine::EngineLimits {
                        record_size: 1,
                        ..RECORD_PATH
                    };
                    let f = serve_bench_on(
                        &mut s,
                        &sync,
                        Some(bench(&ack, &held, None, &rt)),
                        &rt,
                        one_byte,
                        &store,
                    )
                    .unwrap_err();
                    assert_eq!(
                        store.written.lock().unwrap().len(),
                        2,
                        "the earlier records"
                    );
                    assert!(
                        store.metas.lock().unwrap().is_empty(),
                        "no carrier became durable"
                    );
                    let reconciled: Vec<CommitId> =
                        sync.reads.borrow().iter().map(|r| r.4).collect();
                    assert_eq!(
                        reconciled.len(),
                        1,
                        "{mark:?}: the commit is withdrawn once"
                    );
                    if matches!(mark, Mark::Absent) {
                        assert_eq!(f.status, RpcStatus::OutcomeUnknown);
                        assert_eq!(f.error.code(), io::IO_COMMIT_AMBIGUOUS);
                        assert_eq!(f.error.effect(), Effect::Unknown);
                        assert_eq!(
                            f.error.reconcile(),
                            Some(&ReconcileRef::Commit {
                                commit_id: u128::from_be_bytes(*reconciled[0].as_bytes()),
                            })
                        );
                    } else {
                        assert_eq!(f.status, RpcStatus::Internal, "settled: a definite refusal");
                    }
                    assert!(ack.wait_bucket(tid(BUCKET), READ_BARRIER));
                    assert!(
                        held.seen().is_empty(),
                        "{mark:?}: no background publication"
                    );
                    assert_eq!(sync.count(), 0);
                }
            }

            /// An eligible one-sync PUT over `store` whose step after the marked write fails (the caller arms the
            /// fault): its answer, and the `CommitId` its durable mark carries.
            #[cfg(feature = "bed-config-source")]
            fn fault_after_the_mark(store: &MemStore) -> (PutFailure, CommitId) {
                use nv_stx_format::object_meta::ObjectMetaV1;
                let rt = runtime();
                let held = Arc::new(Held::default());
                held.release();
                let ack = crate::exec::bench_ack::object_meta_gate(None, true).unwrap();
                let sync = Pub::new(Then::Commit);
                let mut s = Script::default();
                three_byte_put(&mut s);
                let f = serve_bench_on(
                    &mut s,
                    &sync,
                    Some(bench(&ack, &held, None, &rt)),
                    &rt,
                    RECORD_PATH,
                    store,
                )
                .unwrap_err();
                let metas = store.metas.lock().unwrap().clone();
                assert_eq!(metas.len(), 1, "the mark was written");
                assert!(
                    ack.wait_bucket(tid(BUCKET), READ_BARRIER),
                    "its place is released"
                );
                assert!(held.seen().is_empty(), "no background publication");
                assert_eq!(sync.count(), 0);
                let carried =
                    CommitId::from_bytes(ObjectMetaV1::decode(&metas[0].1).unwrap().commit_id)
                        .unwrap();
                (f, carried)
            }

            /// The answer the next start's replay cannot contradict: outcome-unknown, reconciled by the mark's own
            /// `CommitId` (the replay publishes an absent marker's mark once:
            /// `bench_replay_tests::t1_an_unpublished_answered_put_is_published`).
            #[cfg(feature = "bed-config-source")]
            #[track_caller]
            fn open_for_the_mark(f: &PutFailure, carried: CommitId) {
                assert_eq!(f.status, RpcStatus::OutcomeUnknown);
                assert_eq!(f.error.code(), io::IO_COMMIT_AMBIGUOUS);
                assert_eq!(f.error.effect(), Effect::Unknown);
                assert_eq!(
                    f.error.reconcile(),
                    Some(&ReconcileRef::Commit {
                        commit_id: u128::from_be_bytes(*carried.as_bytes()),
                    })
                );
            }

            /// #1722 L1 (a): `worker.committed` failing after the marked flush (injected) answers outcome-unknown with
            /// the mark's `CommitId`, never the definite `internal(Audit)`.
            #[cfg(feature = "bed-config-source")]
            #[test]
            fn one_sync_a_failed_committed_after_the_mark_answers_outcome_unknown() {
                struct Reset;
                impl Drop for Reset {
                    fn drop(&mut self) {
                        crate::exec::put::FAIL_EARLY_COMMITTED.with(|f| f.set(false));
                    }
                }
                let _reset = Reset;
                crate::exec::put::FAIL_EARLY_COMMITTED.with(|f| f.set(true));
                let store = MemStore::default();
                let (f, carried) = fault_after_the_mark(&store);
                open_for_the_mark(&f, carried);
            }

            /// #1722 L1 (b): the store answers the marked write as done, but its receipt names another record
            /// (`DeferredRecord::write` refuses it, `written`): outcome-unknown with the mark's `CommitId`, never a
            /// definite refusal.
            #[cfg(feature = "bed-config-source")]
            #[test]
            fn one_sync_a_mismatched_receipt_of_the_marked_write_answers_outcome_unknown() {
                let store = MemStore::default();
                store
                    .meta_receipt_foreign
                    .store(true, std::sync::atomic::Ordering::Relaxed);
                let (f, carried) = fault_after_the_mark(&store);
                open_for_the_mark(&f, carried);
            }

            /// #1722 L1 (c): an answered-early PUT whose inline publication (its background thread gone) failed
            /// definitely: marked, the outcome is open with its `CommitId`; unmarked, the failure stands as it was.
            #[cfg(feature = "bed-config-source")]
            #[test]
            fn one_sync_a_failed_inline_publication_of_a_marked_put_answers_outcome_unknown() {
                let commit: CommitId = tid(0x77);
                let definite = || NvStxError::builder(io::IO_GENERATION_EXISTS).build();
                let f = crate::exec::put::inline_publication_failed(true, commit, definite());
                open_for_the_mark(&f, commit);
                let f = crate::exec::put::inline_publication_failed(false, commit, definite());
                assert_eq!(f.error.code(), io::IO_GENERATION_EXISTS);
                assert_ne!(f.status, RpcStatus::OutcomeUnknown);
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

            /// S6.21 (q79, objects of 16 KiB and under, inline carried in the same sync): with one-sync on, a small PUT
            /// under the server's default limits (B4 inline on) writes its bytes as one record carrying its OBJECT_META,
            /// is answered after that record's one fdatasync, before its publication, and is then published inline, so
            /// GET reads it from its version as on the two-sync path (the record is only the mark and the replay's copy).
            #[cfg(feature = "data-path")]
            #[test]
            fn one_sync_a_small_put_is_answered_after_one_sync_and_published_inline() {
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
                    EngineLimits::DEFAULT,
                    &store,
                )
                .unwrap();
                let answered = committed_put(&c).clone();
                assert_eq!(answered.etag, pv("etag-abc"));
                assert!(held.seen().is_empty(), "answered before the publication");
                assert_eq!(sync.count(), 0, "no synchronous (inline) publication");
                let written = store.written.lock().unwrap().clone();
                let metas = store.metas.lock().unwrap().clone();
                assert_eq!(written.len(), 1, "one record: {written:?}");
                assert_eq!(written[0].1, b"abc");
                assert_eq!(metas.len(), 1);
                assert_eq!(metas[0].0, written[0].0, "the data record carries the mark");
                let m = ObjectMetaV1::decode(&metas[0].1).unwrap();
                assert!(m.carrier_is_object && m.logical_length == 3);
                held.release();
                assert!(ack.wait_bucket(tid(BUCKET), READ_BARRIER));
                assert_eq!(held.seen().len(), 1, "published in the background");
                assert_eq!(
                    *held.inlined.lock().unwrap(),
                    vec![true],
                    "published inline, never as its record"
                );
            }

            /// S6.21, PRESERVE: a small PUT of a bucket (versioned) or a process (multi-node) that fell back to
            /// two-sync keeps B4 inline under the default limits: no record, published before its answer.
            #[cfg(feature = "data-path")]
            #[test]
            fn one_sync_a_small_put_after_a_two_sync_fallback_stays_inline() {
                for process in [false, true] {
                    let rt = runtime();
                    let held = Arc::new(Held::default());
                    held.release();
                    let ack = crate::exec::bench_ack::object_meta_gate(None, true).unwrap();
                    if process {
                        ack.two_sync_process("test: multi-node");
                    } else {
                        ack.two_sync_bucket(tid(BUCKET));
                    }
                    let sync = Pub::new(Then::Commit);
                    let store = MemStore::default();
                    let mut s = Script::default();
                    three_byte_put(&mut s);
                    let c = serve_bench_on(
                        &mut s,
                        &sync,
                        Some(bench(&ack, &held, None, &rt)),
                        &rt,
                        EngineLimits::DEFAULT,
                        &store,
                    )
                    .unwrap();
                    assert_eq!(committed_put(&c).etag, pv("etag-abc"));
                    assert_eq!(sync.count(), 1, "published before its answer");
                    assert!(sync.seen.borrow()[0].inline.is_some(), "inline kept");
                    assert!(store.written.lock().unwrap().is_empty(), "no record");
                    assert!(held.seen().is_empty());
                }
            }

            /// S4.32 S9 (DESIGN §3.8), the gate-closed fallback: with `protection.ack_mode = one-sync-holders`, the S6.26
            /// cross-server gate closed and this node's writes over bound copies (the S5 copies wiring's flag, set here
            /// by the harness), each small PUT a default one-sync start would hold and answer early is served two-sync
            /// (published before its answer, no held record, no background publication), counted once per PUT, with ONE
            /// ERROR, at the change, for the three PUTs; the process keeps serving. Live change: the next PUT's W1 pin
            /// reads a change back to `two-sync`, which S4.32 S5 makes two-sync for bound copies as well (nv-stx5
            /// MED-2; counted no more), and a change to `one-sync-holders` again logs its ERROR once more and sends the
            /// next PUT to two-sync.
            #[cfg(feature = "data-path")]
            #[test]
            fn s432_s9_one_sync_holders_with_the_gate_closed_takes_two_sync_and_a_live_change_applies_to_the_next_put()
             {
                use nv_stx_metadata::catalog::AckMode;
                assert!(
                    !crate::exec::bench_ack::cross_server_one_sync_open(),
                    "the S6.26 cross-server gate is closed"
                );
                let rt = runtime();
                let held = Arc::new(Held::default());
                let ack = crate::exec::bench_ack::object_meta_gate(None, true).unwrap();
                ack.set_bound_copies(true);
                let sync = Pub::new(Then::Commit);
                let store = MemStore::default();
                let put = || {
                    let mut s = Script::default();
                    three_byte_put(&mut s);
                    let c = serve_bench_on(
                        &mut s,
                        &sync,
                        Some(bench(&ack, &held, None, &rt)),
                        &rt,
                        EngineLimits::DEFAULT,
                        &store,
                    )
                    .unwrap();
                    assert_eq!(committed_put(&c).etag, pv("etag-abc"), "served");
                };
                let ((), log) = captured_log(|| {
                    ack.set_ack_mode(AckMode::OneSyncHolders);
                    for n in 1..=3 {
                        put();
                        assert_eq!(sync.count(), n, "PUT {n}: published before its answer");
                        assert_eq!(ack.ack_mode_two_sync_count(), n as u64, "PUT {n}: counted");
                    }
                });
                assert!(store.written.lock().unwrap().is_empty(), "no held record");
                assert!(held.seen().is_empty(), "no background publication");
                assert_eq!(ack.counts(), (0, 0));
                assert_eq!(
                    log.matches("ERROR").count(),
                    1,
                    "one ERROR, not one per PUT: {log}"
                );
                assert!(
                    log.contains("protection.ack_mode") && log.contains("two-sync is used"),
                    "{log}"
                );
                // a live change back to the default: S4.32 S5 (nv-stx5 MED-2) ends the q90 single-copy one-sync for
                // bound copies, so the next PUT over them takes two-sync too, published before its answer, and the
                // default counts nothing (a case U write keeps q90 one-sync: the PRESERVE test below)
                let ((), log) = captured_log(|| {
                    ack.set_ack_mode(AckMode::TwoSync);
                    put();
                });
                assert_eq!(
                    sync.count(),
                    4,
                    "S5: bound copies under two-sync are published before the answer"
                );
                assert!(store.written.lock().unwrap().is_empty(), "no held record");
                assert!(held.seen().is_empty(), "no background publication");
                assert_eq!(
                    ack.ack_mode_two_sync_count(),
                    3,
                    "the default counts nothing"
                );
                assert!(!log.contains("ERROR"), "{log}");
                // and a change to one-sync-holders again logs its ERROR once more (once per change of the value)
                let ((), log) = captured_log(|| {
                    ack.set_ack_mode(AckMode::OneSyncHolders);
                    put();
                });
                assert_eq!(sync.count(), 5, "two-sync again");
                assert_eq!(ack.ack_mode_two_sync_count(), 4);
                assert_eq!(log.matches("ERROR").count(), 1, "{log}");
            }

            /// S4.32 S9, nv-stx7's ruling (2) (PRESERVE): a case U write (no server binding: on main, every multi-node
            /// write, and a single node's) keeps main's q90 single-copy one-sync exactly, under `one-sync-holders` as
            /// under the default: the small PUT is held, answered after its one sync before its publication, published
            /// in the background, and never counted as the gate-closed fallback. `one-sync-holders` still logs its one
            /// ERROR at the change (the gate is closed for the writes it governs).
            #[cfg(feature = "data-path")]
            #[test]
            fn s432_s9_a_case_u_write_keeps_q90_one_sync_under_every_ack_mode() {
                use nv_stx_metadata::catalog::AckMode;
                for mode in [AckMode::OneSyncHolders, AckMode::TwoSync] {
                    let m = mode.as_str();
                    let rt = runtime();
                    let held = Arc::new(Held::default());
                    let ack = crate::exec::bench_ack::object_meta_gate(None, true).unwrap();
                    let sync = Pub::new(Then::Commit);
                    let store = MemStore::default();
                    let ((), log) = captured_log(|| {
                        ack.set_ack_mode(mode);
                        let mut s = Script::default();
                        three_byte_put(&mut s);
                        let c = serve_bench_on(
                            &mut s,
                            &sync,
                            Some(bench(&ack, &held, None, &rt)),
                            &rt,
                            EngineLimits::DEFAULT,
                            &store,
                        )
                        .unwrap();
                        assert_eq!(committed_put(&c).etag, pv("etag-abc"), "{m}");
                    });
                    assert!(
                        held.seen().is_empty(),
                        "{m}: answered before the publication"
                    );
                    assert_eq!(sync.count(), 0, "{m}: no synchronous publication");
                    assert_eq!(
                        store.written.lock().unwrap().len(),
                        1,
                        "{m}: its one held record"
                    );
                    held.release();
                    assert!(ack.wait_bucket(tid(BUCKET), READ_BARRIER));
                    assert_eq!(held.seen().len(), 1, "{m}: published in the background");
                    assert_eq!(ack.counts(), (1, 0), "{m}");
                    assert_eq!(
                        ack.ack_mode_two_sync_count(),
                        0,
                        "{m}: not the gate-closed fallback"
                    );
                    let errors = usize::from(mode == AckMode::OneSyncHolders);
                    assert_eq!(log.matches("ERROR").count(), errors, "{m}: {log}");
                }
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

            /// S6.22 slice A2 (XO required test 1, the route half; object-io's
            /// `a2_a_two_sync_publication_replaces_a_pre_tso_head_stamped_ahead_of_pd` is the publication half). DENY:
            /// over a head stamped before A2 (`tso_ordered` false) 2 s ahead of PD, an eligible PUT is not answered
            /// early: it takes the two-sync path once (counted), whose publication carries no head-age guard, is
            /// TSO-ordered and is stamped by PD behind the planted head. ALLOW: the key's next PUT, over the
            /// TSO-ordered head that publication wrote, is answered after one sync and published in the background.
            #[test]
            fn a2_a_put_over_a_pre_tso_head_takes_two_sync_once_then_one_sync() {
                use nv_stx_cp_019_tikv_metadata::record_value::encode_owned;
                use nv_stx_cp_019_tikv_metadata::test_doubles::mem_tso;
                use nv_stx_metadata::authority::{NamespaceKey as _, ObjectHeadKey};
                use nv_stx_metadata::records::publication::{EntryKind, HeadSummary, ObjectHead};
                let head_key = ObjectHeadKey {
                    bucket: tid(BUCKET),
                    key: nv_stx_types::name::ObjectKey::from_wire_bytes(KEY).unwrap(),
                }
                .encode_in(&ns(A))
                .unwrap();
                let policy_with = |tso_ordered: bool, at: i64| {
                    let mut p = bed_view::store(BucketState::Active);
                    let head = ObjectHead {
                        current: raw(0x71).to_vec(),
                        current_kind: EntryKind::Object as i32,
                        last_version_seq: 1,
                        summary: Some(HeadSummary {
                            logical_length: 3,
                            etag: b"\"e\"".to_vec(),
                            last_modified_ns: at,
                            storage_class: 0,
                            tso_ordered,
                        }),
                        head_revision: 1,
                        last_commit_id: vec![0x99; 16],
                        payload_inline: true,
                        ..Default::default()
                    };
                    p.insert(
                        head_key.clone(),
                        encode_owned(&ns(A), &head_key, &head).unwrap(),
                    );
                    p
                };
                let ahead = super::route_put::tso_ns(mem_tso()) + 2_000_000_000;
                let rt = runtime();
                let held = Arc::new(Held::default());
                held.release();
                let ack = crate::exec::bench_ack::object_meta_gate(None, true).unwrap();
                let sync = Pub::new(Then::Commit);
                let mut s = Script::default();
                three_byte_put(&mut s);
                serve_bench_policy(
                    &mut s,
                    &sync,
                    Some(bench(&ack, &held, None, &rt)),
                    &rt,
                    RECORD_PATH,
                    &MemStore::default(),
                    policy_with(false, ahead),
                    |_| {},
                )
                .unwrap();
                assert_eq!(ack.pre_tso_count(), 1, "counted once");
                assert!(ack.wait_bucket(tid(BUCKET), READ_BARRIER));
                assert!(held.seen().is_empty(), "never published in the background");
                assert_eq!(sync.count(), 1, "published two-sync");
                let (unconditional, tso_ordered, at) = {
                    let seen = sync.seen.borrow();
                    (
                        seen[0].unconditional,
                        seen[0].tso_ordered,
                        seen[0].committed_at_ns,
                    )
                };
                assert!(
                    unconditional,
                    "the two-sync publication carries no head-age guard"
                );
                assert!(tso_ordered, "its head is TSO-ordered");
                assert!(at < ahead, "stamped by PD, behind the planted head");
                let mut s = Script::default();
                three_byte_put(&mut s);
                serve_bench_policy(
                    &mut s,
                    &sync,
                    Some(bench(&ack, &held, None, &rt)),
                    &rt,
                    RECORD_PATH,
                    &MemStore::default(),
                    policy_with(true, at),
                    |_| {},
                )
                .unwrap();
                assert!(ack.wait_bucket(tid(BUCKET), READ_BARRIER));
                assert_eq!(held.seen().len(), 1, "the next PUT is one-sync");
                assert_eq!(sync.count(), 1);
                assert_eq!(ack.pre_tso_count(), 1, "two-sync once");
            }

            /// S6.25: the WriterLock `0x12` key of (`BUCKET`, `KEY`) in namespace `A`.
            fn s625_lock_key() -> Vec<u8> {
                use nv_stx_metadata::authority::{NamespaceKey as _, WriterLockKey};
                WriterLockKey {
                    bucket: tid(BUCKET),
                    key: nv_stx_types::name::ObjectKey::from_wire_bytes(KEY).unwrap(),
                }
                .encode_in(&ns(A))
                .unwrap()
            }

            /// S6.25: a decodable lock record in SEAM-06 §3.6 `state` (1 active, 2 orphaned, 3 recovery-blocked,
            /// 4 released, another a newer format), encoded at [`s625_lock_key`] as CP-019 stores it.
            fn s625_lock_row(state: u32) -> Vec<u8> {
                use nv_stx_cp_019_tikv_metadata::record_value::encode_owned;
                use nv_stx_metadata::records::writer_lock::WriterLock;
                let lock = WriterLock {
                    format_version: 1,
                    kind: 1,
                    state,
                    owner_principal: vec![8; 16],
                    owner_session: vec![9; 16],
                    fencing_counter: 1,
                    acquired_epoch: 1,
                    lock_policy_generation: 1,
                    token_key_generation: 1,
                    heartbeat_interval_ms: 10_000,
                    orphan_after_ms: 60_000,
                    ..Default::default()
                };
                encode_owned(&ns(A), &s625_lock_key(), &lock).unwrap()
            }

            /// S6.25: one eligible 3-byte PUT whose permit view holds `row` at the key's lock key (none: no row), with
            /// the normal path's port answering `then`. Answers the PUT's result, the background publications, the
            /// normal-path publications and the start's locked count.
            fn s625_put_over(
                row: Option<Vec<u8>>,
                then: Then,
            ) -> (Result<px::Completed, PutFailure>, usize, usize, u64) {
                let rt = runtime();
                let held = Arc::new(Held::default());
                held.release();
                let ack = crate::exec::bench_ack::object_meta_gate(None, true).unwrap();
                let sync = Pub::new(then);
                let mut policy = bed_view::store(BucketState::Active);
                if let Some(v) = row {
                    policy.insert(s625_lock_key(), v);
                }
                let mut s = Script::default();
                three_byte_put(&mut s);
                let r = serve_bench_policy(
                    &mut s,
                    &sync,
                    Some(bench(&ack, &held, None, &rt)),
                    &rt,
                    RECORD_PATH,
                    &MemStore::default(),
                    policy,
                    |_| {},
                );
                assert!(ack.wait_bucket(tid(BUCKET), READ_BARRIER));
                (r, held.seen().len(), sync.count(), ack.locked_count())
            }

            /// S6.28 A′: a policy-state store a test changes while a PUT's body streams (a revoke), read as
            /// [`MemPolicyStore`] snapshots it.
            struct Revocable(Arc<Mutex<nv_stx_cp_019_tikv_metadata::test_doubles::MemPolicyStore>>);

            impl nv_stx_cp_019_tikv_metadata::lb_adapter::PolicyStateStore for Revocable {
                type Snapshot = nv_stx_cp_019_tikv_metadata::test_doubles::MemSnapshot;
                fn snapshot(
                    &self,
                ) -> impl core::future::Future<
                    Output = Result<Self::Snapshot, nv_stx_metadata::authority::MdError>,
                > + Send {
                    // an in-memory snapshot is ready at once: taken under the lock, never held across an await
                    let snap = {
                        let m = self.0.lock().unwrap();
                        let mut f = core::pin::pin!(m.snapshot());
                        match f.as_mut().poll(&mut core::task::Context::from_waker(
                            core::task::Waker::noop(),
                        )) {
                            core::task::Poll::Ready(s) => s,
                            core::task::Poll::Pending => panic!("an in-memory snapshot waited"),
                        }
                    };
                    async move { snap }
                }
            }

            /// S6.28 A′: one eligible 3-byte PUT over a [`Revocable`] copy of `bed_view::store`, its early view used
            /// only within `bound`, under `limits`, with `during` run while its body streams (given the store and the
            /// BenchAck). Answers the PUT's result, the store's snapshots, the background publications and the
            /// normal-path publications.
            fn a_prime_put(
                bound: Duration,
                limits: EngineLimits,
                during: impl FnOnce(
                    &Mutex<nv_stx_cp_019_tikv_metadata::test_doubles::MemPolicyStore>,
                    &BenchAck,
                ) + 'static,
            ) -> (Result<px::Completed, PutFailure>, usize, usize, usize) {
                let rt = runtime();
                let held = Arc::new(Held::default());
                held.release();
                let ack = crate::exec::bench_ack::object_meta_gate(None, true).unwrap();
                let sync = Pub::new(Then::Commit);
                let policy = Arc::new(Mutex::new(bed_view::store(BucketState::Active)));
                let (hooked, hooked_ack) = (Arc::clone(&policy), Arc::clone(&ack));
                crate::exec::route_put::DURING_BODY.with(|h| {
                    *h.borrow_mut() = Some(Box::new(move || during(&hooked, &hooked_ack)));
                });
                crate::exec::put::EARLY_VIEW_BOUND.with(|b| b.set(Some(bound)));
                let mut s = Script::default();
                three_byte_put(&mut s);
                let r = serve_bench_policy(
                    &mut s,
                    &sync,
                    Some(bench(&ack, &held, None, &rt)),
                    &rt,
                    limits,
                    &MemStore::default(),
                    Revocable(Arc::clone(&policy)),
                    |_| {},
                );
                crate::exec::put::EARLY_VIEW_BOUND.with(|b| b.set(None));
                assert!(ack.wait_bucket(tid(BUCKET), READ_BARRIER));
                let snapshots = policy.lock().unwrap().snapshots();
                (r, snapshots, held.seen().len(), sync.count())
            }

            /// S6.28 A′: the namespace's policy moved (NsPolicy stripe 0 from 4, the PUT's carried generation, to 5): a
            /// revoke of what the PUT was admitted under.
            fn revoke(m: &Mutex<nv_stx_cp_019_tikv_metadata::test_doubles::MemPolicyStore>) {
                use nv_stx_cp_019_tikv_metadata::record_value::encode_owned;
                use nv_stx_metadata::authority::{NamespaceKey as _, PolicyStripeKey, StripeScope};
                let key = PolicyStripeKey {
                    scope: StripeScope::Namespace,
                    stripe: 0,
                }
                .encode_in(&ns(A))
                .unwrap();
                let value = encode_owned(&ns(A), &key, &bed_view::stripe0(5)).unwrap();
                m.lock().unwrap().insert(key, value);
            }

            /// S6.28 A′ (XO ruling (a), (d); SEAM-14 INV-AUZ-29). ALLOW: a valid permit passes: the PUT is answered
            /// early from the permit view read while its body streamed (one snapshot: the permit read nothing more)
            /// and published in the background; with no time left in the bound the early view is discarded and the
            /// view is read after the body as before (two snapshots), and the PUT still passes. DENY: a revoke while
            /// the body streams, with the body outlasting the bound, is refused: the view read after the body sees the
            /// moved policy, and nothing is answered early or published on either port.
            #[test]
            fn s628_a_prime_a_revoke_during_a_body_past_the_bound_is_refused_and_a_valid_permit_passes()
             {
                // ALLOW: the early view answers (no other snapshot)
                let (r, snapshots, background, sync) =
                    a_prime_put(Duration::from_secs(2), RECORD_PATH, |_, _| {});
                assert!(r.is_ok(), "{r:?}");
                assert_eq!(
                    snapshots, 1,
                    "the permit used the view read while the body streamed"
                );
                assert_eq!(
                    (background, sync),
                    (1, 0),
                    "answered early, published in the background"
                );
                // ALLOW: past the bound the early view is discarded and read again after the body (the fallback)
                let (r, snapshots, background, sync) =
                    a_prime_put(Duration::ZERO, RECORD_PATH, |_, _| {});
                assert!(r.is_ok(), "{r:?}");
                assert_eq!(
                    snapshots, 2,
                    "the stale early view was discarded and the view read after the body"
                );
                assert_eq!((background, sync), (1, 0));
                // DENY: a revoke while the body streams, the body held past the bound
                let (r, snapshots, background, sync) =
                    a_prime_put(Duration::from_millis(20), RECORD_PATH, |m, _| {
                        revoke(m);
                        std::thread::sleep(Duration::from_millis(60));
                    });
                assert!(
                    r.is_err(),
                    "a PUT whose policy was revoked during its body was answered"
                );
                assert_eq!(snapshots, 2, "the view was read again after the body");
                assert_eq!(
                    (background, sync),
                    (0, 0),
                    "nothing answered early or published"
                );
            }

            /// S6.28 A′ review MED-1 (XO, 12 Nov 2026). DENY: an overwrite larger than one held record takes no early
            /// place, so a GET of its key while its body streams is not held behind it: the GET's read barrier
            /// (`bench_ack::read_barrier`, `wait_key`) passes at once, where before the fix it waited out
            /// `READ_BARRIER` (5 s) and the GET was answered 503. The overwrite still succeeds, on the normal path.
            /// PRESERVE: a one-record PUT still takes its early place at admit, and the same probe sees that place
            /// while its body streams (so the probe watches places), and it is still answered early.
            #[test]
            fn s628_a_prime_a_get_during_a_larger_overwrite_is_not_held_by_its_place() {
                let probe = |seen: Arc<Mutex<Option<bool>>>| {
                    move |_: &Mutex<_>, ack: &BenchAck| {
                        let passed = ack.wait_key(
                            tid(BUCKET),
                            crate::exec::tests::KEY,
                            Duration::from_millis(50),
                        );
                        *seen.lock().unwrap() = Some(passed);
                    }
                };
                // DENY: a 3-byte body planned as two 2-byte records is not held as one record
                let seen = Arc::new(Mutex::new(None));
                let larger = EngineLimits {
                    record_size: 2,
                    ..RECORD_PATH
                };
                let (r, _, background, sync) =
                    a_prime_put(Duration::from_secs(2), larger, probe(Arc::clone(&seen)));
                assert!(r.is_ok(), "{r:?}");
                assert_eq!(
                    *seen.lock().unwrap(),
                    Some(true),
                    "a GET of the key waited on the place of a larger overwrite while its body streamed"
                );
                assert_eq!((background, sync), (0, 1), "published on the normal path");
                // PRESERVE: one held record: the early place is there while the body streams
                let seen = Arc::new(Mutex::new(None));
                let (r, _, background, sync) = a_prime_put(
                    Duration::from_secs(2),
                    RECORD_PATH,
                    probe(Arc::clone(&seen)),
                );
                assert!(r.is_ok(), "{r:?}");
                assert_eq!(
                    *seen.lock().unwrap(),
                    Some(false),
                    "a one-record PUT's early place is held while its body streams"
                );
                assert_eq!((background, sync), (1, 0), "answered early");
            }

            /// S6.25 slice 1 item 1, H1 (SEAM-06 §3.9 rows 9-13, INV-LK-04, INV-LK-47). DENY: a one-sync-eligible PUT
            /// of a key whose permit view (at its `T`) holds an `active`, `orphaned`, `recovery-blocked` or newer-format
            /// writer lock, or a lock row that does not decode, is never answered before its publication: it takes
            /// the two-sync path once (counted), the normal port's refusal is its answer (here the code CP-019's
            /// `Guard::NoWriterLock` answers for that row: `LK_LOCK_HELD`, `LK_LOCK_ORPHANED`,
            /// `LK_LOCK_RECOVERY_BLOCKED`, `LK_UNSUPPORTED_RECORD`, and the row's own MD class), and nothing is
            /// published in the background. Before item 1 every case was answered `Completed` early and its background
            /// publication then met the lock: an acked write lost (H1). PRESERVE: no lock row and a `released` one stay
            /// one-sync: answered early, published in the background, the normal port untouched, nothing counted.
            #[test]
            fn s625_h1_a_put_to_a_locked_key_is_never_answered_one_sync() {
                use nv_stx_errors::{lk, md};
                for (row, code, what) in [
                    (s625_lock_row(1), lk::LK_LOCK_HELD, "active"),
                    (s625_lock_row(2), lk::LK_LOCK_ORPHANED, "orphaned"),
                    (
                        s625_lock_row(3),
                        lk::LK_LOCK_RECOVERY_BLOCKED,
                        "recovery-blocked",
                    ),
                    (
                        s625_lock_row(9),
                        lk::LK_UNSUPPORTED_RECORD,
                        "a newer format",
                    ),
                    (
                        vec![0xFF; 9],
                        md::MD_VALUE_MALFORMED,
                        "a row that does not decode",
                    ),
                ] {
                    let (r, background, normal, locked) =
                        s625_put_over(Some(row), Then::Fail(code));
                    let f = r.expect_err(what);
                    assert_eq!(
                        f.error.code(),
                        code,
                        "{what}: the publication guard's answer"
                    );
                    assert_eq!(
                        background, 0,
                        "{what}: never answered before its publication"
                    );
                    assert_eq!(normal, 1, "{what}: published two-sync, once");
                    assert_eq!(locked, 1, "{what}: counted");
                }
                // PRESERVE: lock-free and released keys stay one-sync (eligibility unchanged)
                for (row, what) in [
                    (None, "no lock row"),
                    (Some(s625_lock_row(4)), "a released lock"),
                ] {
                    let (r, background, normal, locked) = s625_put_over(row, Then::Commit);
                    r.expect(what);
                    assert_eq!(
                        background, 1,
                        "{what}: answered early, published in the background"
                    );
                    assert_eq!(normal, 0, "{what}: the normal port untouched");
                    assert_eq!(locked, 0, "{what}: not counted");
                }
            }

            /// OL2 D1: a bucket field 64 (a ProviderAttachment) holding `bytes` as provider bytes.
            fn ol2_field64(bytes: Vec<u8>) -> Vec<u8> {
                use nv_stx_types::id::{PackageId, ReleaseId};
                use nv_stx_types::{ArtifactDigest, ProviderAttachment, ProviderRef};
                let provider = ProviderRef {
                    package: PackageId::from_bytes([0x4C; 16]).unwrap(),
                    release: ReleaseId::from_bytes([0x4D; 16]).unwrap(),
                    release_digest: ArtifactDigest::from_cbe([0x4E; 32]),
                };
                ProviderAttachment::new(provider, 1, bytes)
                    .unwrap()
                    .to_cbe_vec()
            }

            /// OL2 D1: one eligible 3-byte PUT whose permit view holds the bucket record with field 64 `field64`
            /// (empty: none), the normal path's port answering `then`. Answers the PUT's result, the background
            /// publications, the normal-path publications and the start's lock-enabled count.
            fn ol2_put_over(
                field64: Vec<u8>,
                then: Then,
            ) -> (Result<px::Completed, PutFailure>, usize, usize, u64) {
                use nv_stx_cp_019_tikv_metadata::record_value::encode_owned;
                use nv_stx_metadata::authority::{BucketRecordKey, NamespaceKey as _};
                let rt = runtime();
                let held = Arc::new(Held::default());
                held.release();
                let ack = crate::exec::bench_ack::object_meta_gate(None, true).unwrap();
                let sync = Pub::new(then);
                let mut policy = bed_view::store(BucketState::Active);
                if !field64.is_empty() {
                    let mut record = bed_view::bucket_record(BucketState::Active);
                    record.provider_attachment = field64;
                    let key = BucketRecordKey {
                        bucket: tid(BUCKET),
                    }
                    .encode_in(&ns(A))
                    .unwrap();
                    let value = encode_owned(&ns(A), &key, &record).unwrap();
                    policy.insert(key, value);
                }
                let mut s = Script::default();
                three_byte_put(&mut s);
                let r = serve_bench_policy(
                    &mut s,
                    &sync,
                    Some(bench(&ack, &held, None, &rt)),
                    &rt,
                    RECORD_PATH,
                    &MemStore::default(),
                    policy,
                    |_| {},
                );
                assert!(ack.wait_bucket(tid(BUCKET), READ_BARRIER));
                (r, held.seen().len(), sync.count(), ack.lock_enabled_count())
            }

            /// S4.6 Object Lock slice 2 step 2d, the reconciled D1 condition (nv-stx5 + nv-stx-8c, 10 November 2026):
            /// one-sync is off for lock-enabled buckets. DENY: with one-sync on, a one-sync-eligible PUT into a bucket
            /// whose permit view (at its `T`) holds field 64 is never answered before its publication: it takes the
            /// two-sync path (counted), nothing is published in the background, and the normal path's answer is its
            /// answer, whether the publication commits (no default rule) or G11 refuses it (here the port answers
            /// `LK_TIME_UNQUALIFIED`, as G11 does for a rule): so a G11 refusal never meets an acknowledged PUT.
            /// PRESERVE: the same PUT into an unlocked bucket stays one-sync: answered early, published in the
            /// background, the normal port untouched, nothing counted.
            #[test]
            fn ol2_d1_a_lock_enabled_buckets_put_is_never_answered_one_sync() {
                let no_rule = ol2_field64(vec![0xB1, 0, 0, 0, 0, 0, 0]);
                let rule = ol2_field64(vec![0xB1, 1, 1, 0, 0, 0, 30]);
                // DENY of the one-sync path, the publication committing (a lock-enabled bucket with no rule)
                let (r, background, normal, counted) = ol2_put_over(no_rule, Then::Commit);
                r.expect("answered after its publication");
                assert_eq!(background, 0, "never answered before its publication");
                assert_eq!(normal, 1, "published two-sync, once");
                assert_eq!(counted, 1, "counted");
                // DENY, G11 refusing at publication: the refusal is the answer, never a lost acknowledged PUT
                let (r, background, normal, counted) =
                    ol2_put_over(rule, Then::Fail(nv_stx_errors::lk::LK_TIME_UNQUALIFIED));
                let f = r.expect_err("G11's refusal is the answer");
                assert_eq!(f.error.code(), nv_stx_errors::lk::LK_TIME_UNQUALIFIED);
                assert_eq!(background, 0, "nothing answered or published early");
                assert_eq!(normal, 1, "two-sync, once");
                assert_eq!(counted, 1, "counted");
                // PRESERVE: an unlocked bucket stays one-sync
                let (r, background, normal, counted) = ol2_put_over(Vec::new(), Then::Commit);
                r.expect("one-sync");
                assert_eq!(background, 1, "answered early, published in the background");
                assert_eq!(normal, 0, "the normal port untouched");
                assert_eq!(counted, 0, "not counted");
            }

            /// S6.25: the BucketRecord the lock transaction reads (fenced), written to `mem` under `ctx`'s scope as a
            /// bucket create commits it (with its own marker).
            fn s625_seed_bucket(
                mem: &crate::exec::audit_sealer::run_tests::Mem,
                ctx: &RequestContext,
                rt: &tokio::runtime::Runtime,
            ) {
                use nv_stx_metadata::authority::{
                    BucketRecordKey, GuardedTxn as _, MarkerPut, MetadataAuthority as _,
                    MetadataScope, ScopePurpose, TxnOptions,
                };
                use nv_stx_metadata::records::publication::{MarkerOutcome, PublicationMarker};
                let scope = MetadataScope::from_verified(ctx, ScopePurpose::ObjectIo).unwrap();
                rt.block_on(async {
                    let mut txn = mem
                        .begin(&scope, TxnOptions::publication(ctx.deadline()))
                        .await
                        .unwrap();
                    txn.put(
                        &BucketRecordKey {
                            bucket: tid(BUCKET),
                        },
                        // unversioned: the S6.25 tests drain one-sync PUTs, and a versioned record with no lifecycle
                        // provider bound (every build without `provider-version-lifecycle`) refuses their publication
                        &nv_stx_metadata::records::policy_state::BucketRecord {
                            versioning:
                                nv_stx_metadata::records::policy_state::Versioning::Unversioned
                                    as i32,
                            ..bed_view::bucket_record(BucketState::Active)
                        },
                    )
                    .unwrap();
                    let marker = MarkerPut::standalone(PublicationMarker {
                        commit_id: vec![0x5E; 16],
                        outcome: MarkerOutcome::Committed as i32,
                        bucket_id: raw(BUCKET).to_vec(),
                        key: Vec::new(),
                        generation: vec![0x5F; 16],
                        expires_after_ns: 0,
                    })
                    .unwrap();
                    txn.commit(Some(marker)).await.unwrap();
                });
            }

            /// S6.25: the REAL object-io acquire (`pipeline::writer_lock`) of (`BUCKET`, `KEY`) over `mem`, under
            /// `ctx` (the PUT's: its bucket and key), its BucketRecord seeded first.
            fn s625_acquire(
                mem: &crate::exec::audit_sealer::run_tests::Mem,
                ctx: &RequestContext,
                key: &nv_stx_types::name::ObjectKey,
            ) -> Result<nv_stx_object_io::pipeline::writer_lock::LockOutcome, NvStxError>
            {
                use nv_stx_object_io::pipeline::writer_lock::{LockOp, LockRequest, writer_lock};
                let rt = timed_runtime();
                s625_seed_bucket(mem, ctx, &rt);
                let req = LockRequest {
                    ctx,
                    bucket: tid(BUCKET),
                    key,
                    caller: ctx.principal().principal,
                    now: nv_stx_locks::time::UnixMillis::from_millis(0),
                    commit_id: tid(0x5A),
                    marker_generation: tid(0x5B),
                    occurred_at_ns: 1,
                    events: nv_stx_object_io::pipeline::writer_lock_events::LockEventIds {
                        lock_changed: [tid(0x70), tid(0x71)],
                        audit_outbox: [tid(0x72), tid(0x73)],
                        audit: [tid(0x74), tid(0x75)],
                    },
                    window: None,
                };
                let op = LockOp::Acquire {
                    session: tid(0x5C),
                    idempotency_key_digest: [0x5D; 32],
                    token_key_generation: nv_stx_types::generation::LockTokenKeyGeneration::new(1)
                        .unwrap(),
                };
                rt.block_on(writer_lock(mem, &req, &op))
            }

            /// S6.25 slice 1 item 2, H2 (plan DENY: "an acquire with a pending ticket on the key returns only after
            /// that publication landed, and the lock's record shows it"; SEAM-06 INV-LK-04). A one-sync PUT A of the
            /// key is answered and its background publication (the REAL one over the in-memory store) is held. An
            /// acquire of the same key, through the storage handler's step (`serve::fenced_lock_txn`, then the REAL
            /// object-io acquire transaction over the same store), does not run its transaction while A is unpublished;
            /// once A is released, A lands first, then the transaction runs, and the lock record's `base_generation`
            /// (read from the head inside the lock transaction, an oracle independent of the fence) is A's generation.
            /// No post-ack lock refusal was raised, and A's marker is Committed. Falsification: without the fence the
            /// transaction runs at once and its `base_generation` is `None` (A not yet published under the lock).
            #[test]
            fn s625_h2_an_acquire_waits_for_the_keys_answered_put_and_its_record_shows_it() {
                use crate::exec::serve::fenced_lock_txn;
                use nv_stx_object_io::pipeline::reconcile::MarkerState;
                let rt = runtime();
                let md = Arc::new(Outbox::default());
                let gate = Arc::new(Gate::new(&md));
                let ack = crate::exec::bench_ack::object_meta_gate(None, true).unwrap();
                let (_, a) = answered_and_held(&ack, &gate, &rt);
                let done = AtomicBool::new(false);
                let (out, began, waited) = std::thread::scope(|sc| {
                    let acquire = sc.spawn(|| {
                        let began = Mutex::new(None);
                        let out = fenced_lock_txn(
                            Some(&ack),
                            tid(BUCKET),
                            &a.put.key,
                            nv_stx_errors::Deadline::after(
                                std::time::Instant::now(),
                                Duration::from_secs(30),
                            ),
                            || {
                                *began.lock().unwrap() = Some(std::time::Instant::now());
                                s625_acquire(&md.mem, &a.ctx, &a.put.key)
                            },
                        );
                        done.store(true, AtomicOrdering::SeqCst);
                        (out, began.into_inner().unwrap())
                    });
                    std::thread::sleep(Duration::from_millis(200));
                    let waited = !done.load(AtomicOrdering::SeqCst);
                    gate.release();
                    let (out, began) = acquire.join().unwrap();
                    (out, began, waited)
                });
                assert!(
                    waited,
                    "the acquire ran while the answered PUT was unpublished"
                );
                let lock = out.expect("the fence granted").expect("acquired");
                assert_eq!(
                    lock.record.base_generation,
                    Some(a.put.generation),
                    "the lock was taken over the answered PUT's published version"
                );
                let landed = gate.landed.lock().unwrap().expect("A's publication landed");
                assert!(
                    landed <= began.expect("the lock transaction ran"),
                    "A landed before the lock transaction began"
                );
                assert_eq!(
                    md.marker_on(rt.handle(), &a.ctx, &a.put, a.commit_id)
                        .unwrap(),
                    MarkerState::Committed
                );
                assert_eq!(ack.answered_publications_lock_refused(), 0);
                assert_eq!(ack.answered_publications_superseded(), 0);
            }

            // ------------------------------------------------ S6.25 slice 2b: `writer_lock::lock_change`, the handler's
            // one call, over the in-memory store (the handler itself is concrete over CP-019's TiKV authority)

            fn s625_node(n: u8) -> nv_stx_types::id::NodeId {
                nv_stx_types::id::NodeId::from_bytes([n; 16]).unwrap()
            }

            /// S6.25 slice 2b: a kernel-minted write context for (`BUCKET`, `KEY`) in namespace `A` (as the exec tests'
            /// `put_ctx`), with a 30 s deadline; `lock_change` takes its own deadline.
            fn s625_ctx() -> Arc<RequestContext> {
                let parts = RequestParts {
                    request_id: tid(REQUEST),
                    target_scope: ns(A),
                    operation: OperationCode(21),
                    access: AccessClass::Write,
                    bucket: Some(OwnedBucket {
                        scope: BucketScope {
                            ns: ns(A),
                            bucket: tid(BUCKET),
                        },
                        context: bucket_ctx(BUCKET),
                    }),
                    object: Some(ObjectTarget::Unresolved {
                        key: ObjectKey::from_wire_bytes(KEY).unwrap(),
                        selector: PublicVersionSelector::Current,
                    }),
                    authorized_range: None,
                    writer: None,
                    placement: None,
                    deadline: Deadline::after(std::time::Instant::now(), Duration::from_secs(30)),
                };
                mint_request_context(&lb_authority(A), &lb_service(), parts).unwrap()
            }

            /// S6.25 slice 2b: node `n`'s NodeWindow `0x1B` row listing `buckets`, committed to `mem` under `ctx`'s
            /// scope (as that node's writer commits it; the store keeps its record type, so [`S625Rows`] reads it).
            // the q90 window: a bed's, and (S6.29-P4a) a multi-holder product node's (`exec::node_window`)
            fn s625_put_window(
                mem: &crate::exec::audit_sealer::run_tests::Mem,
                ctx: &RequestContext,
                rt: &tokio::runtime::Runtime,
                n: u8,
                buckets: &[BucketId],
                s: u64,
            ) {
                use nv_stx_metadata::authority::{
                    GuardedTxn as _, MarkerPut, MetadataAuthority as _, MetadataScope,
                    NodeWindowKey, ScopePurpose, TxnOptions,
                };
                use nv_stx_metadata::records::node_window::NodeWindow;
                use nv_stx_metadata::records::publication::{MarkerOutcome, PublicationMarker};
                let scope = MetadataScope::from_verified(ctx, ScopePurpose::ObjectIo).unwrap();
                rt.block_on(async {
                    let mut txn = mem
                        .begin(&scope, TxnOptions::publication(ctx.deadline()))
                        .await
                        .unwrap();
                    txn.put(
                        &NodeWindowKey { node: s625_node(n) },
                        &NodeWindow {
                            node: vec![n; 16],
                            s,
                            mark: s,
                            buckets: buckets.iter().map(|b| b.as_bytes().to_vec()).collect(),
                            epoch: 1,
                            seen: 0,
                            features: 0,
                        },
                    )
                    .unwrap();
                    let marker = MarkerPut::standalone(PublicationMarker {
                        commit_id: vec![0x6E; 16],
                        outcome: MarkerOutcome::Committed as i32,
                        bucket_id: raw(BUCKET).to_vec(),
                        key: Vec::new(),
                        generation: vec![0x6F; 16],
                        expires_after_ns: 0,
                    })
                    .unwrap();
                    txn.commit(Some(marker)).await.unwrap();
                });
            }

            /// S6.25 slice 2b: the q90 window port over the SAME store the lock transaction reads: the barrier and the
            /// in-transaction check see one world. Each `rows` read takes a TSO counting up by 10 from 1000.
            struct S625Rows {
                md: Arc<Outbox>,
                tso: std::sync::atomic::AtomicU64,
            }

            impl crate::exec::node_window::WindowPort for S625Rows {
                fn tso(&self) -> Result<u64, NvStxError> {
                    Ok(self.tso.fetch_add(10, AtomicOrdering::SeqCst) + 1_010)
                }
                fn read(
                    &self,
                    _: &nv_stx_types::NamespaceScope,
                    _: nv_stx_types::id::NodeId,
                ) -> Result<
                    Option<(nv_stx_metadata::records::node_window::NodeWindow, u64)>,
                    NvStxError,
                > {
                    Ok(None)
                }
                fn rows(
                    &self,
                    _: &nv_stx_types::NamespaceScope,
                ) -> Result<(u64, Vec<nv_stx_metadata::records::node_window::NodeWindow>), NvStxError>
                {
                    Ok((
                        self.tso()?,
                        self.md
                            .mem
                            .rows_of::<nv_stx_metadata::records::node_window::NodeWindow>(),
                    ))
                }
                fn write(
                    &self,
                    _: &nv_stx_types::NamespaceScope,
                    _: &nv_stx_metadata::records::node_window::NodeWindow,
                    _: Option<u64>,
                ) -> Result<u64, NvStxError> {
                    Err(NvStxError::builder(nv_stx_errors::err::ERR_UNSUPPORTED).build())
                }
            }

            /// S6.25 slice 2b: a one-sync `BenchAck` of node 1 with its q90 window over `md` (more than one storage
            /// node on the bed).
            fn s625_windowed_ack(md: &Arc<Outbox>) -> Arc<BenchAck> {
                let ack = crate::exec::bench_ack::object_meta_gate(None, true).unwrap();
                ack.set_window(Arc::new(crate::exec::node_window::NodeWindows::new(
                    s625_node(1),
                    Arc::new(S625Rows {
                        md: Arc::clone(md),
                        tso: std::sync::atomic::AtomicU64::new(0),
                    }),
                )));
                ack
            }

            /// S6.23 M3: the bed's fresh row source over the SAME store the lock transaction reads (CP-019's
            /// `bed_node_windows` on a bed): every NodeWindow row committed to `mem`.
            struct S625Fresh<'a>(&'a crate::exec::audit_sealer::run_tests::Mem);

            impl core::fmt::Debug for S625Fresh<'_> {
                fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                    f.debug_struct("S625Fresh").finish_non_exhaustive()
                }
            }

            impl nv_stx_object_io::pipeline::writer_lock::FreshWindows for S625Fresh<'_> {
                fn rows(
                    &self,
                ) -> core::pin::Pin<
                    Box<
                        dyn core::future::Future<
                                Output = Result<
                                    Vec<nv_stx_metadata::records::node_window::NodeWindow>,
                                    NvStxError,
                                >,
                            > + Send
                            + '_,
                    >,
                > {
                    let rows = self
                        .0
                        .rows_of::<nv_stx_metadata::records::node_window::NodeWindow>();
                    Box::pin(async move { Ok(rows) })
                }
            }

            /// S6.25 slice 2b: `op` on (`BUCKET`, `key`) through `writer_lock::lock_change` over `mem` (the bucket seeded
            /// first), with the bed's row source `windows` (S6.23 M3; `None`: a product start) and a deadline `within`
            /// from now; the outcome and how long it took.
            #[allow(clippy::too_many_arguments)]
            fn s625_change(
                mem: &crate::exec::audit_sealer::run_tests::Mem,
                ctx: &RequestContext,
                key: &nv_stx_types::name::ObjectKey,
                ack: Option<&Arc<BenchAck>>,
                windows: Option<&dyn nv_stx_object_io::pipeline::writer_lock::FreshWindows>,
                within: Duration,
                op: &nv_stx_object_io::pipeline::writer_lock::LockOp<'_>,
                commit: u8,
            ) -> (
                Result<nv_stx_object_io::pipeline::writer_lock::LockOutcome, NvStxError>,
                Duration,
            ) {
                s625_change_as(
                    mem,
                    ctx,
                    key,
                    ack,
                    windows,
                    false,
                    Some(s625_node(1)),
                    within,
                    op,
                    commit,
                )
            }

            /// [`s625_change`] as the node `own` (`None`: a node that cannot name itself); `membership`: a multi-holder
            /// product node's fence (S6.29-P4b), `false` a bed's.
            #[allow(clippy::too_many_arguments)]
            fn s625_change_as(
                mem: &crate::exec::audit_sealer::run_tests::Mem,
                ctx: &RequestContext,
                key: &nv_stx_types::name::ObjectKey,
                ack: Option<&Arc<BenchAck>>,
                windows: Option<&dyn nv_stx_object_io::pipeline::writer_lock::FreshWindows>,
                membership: bool,
                own: Option<nv_stx_types::id::NodeId>,
                within: Duration,
                op: &nv_stx_object_io::pipeline::writer_lock::LockOp<'_>,
                commit: u8,
            ) -> (
                Result<nv_stx_object_io::pipeline::writer_lock::LockOutcome, NvStxError>,
                Duration,
            ) {
                use nv_stx_object_io::pipeline::writer_lock::LockRequest;
                let rt = timed_runtime();
                s625_seed_bucket(mem, ctx, &rt);
                let req = LockRequest {
                    ctx,
                    bucket: tid(BUCKET),
                    key,
                    caller: ctx.principal().principal,
                    now: nv_stx_locks::time::UnixMillis::from_millis(0),
                    commit_id: tid(commit),
                    marker_generation: tid(commit.wrapping_add(1)),
                    occurred_at_ns: 1,
                    // slice 3 step 2's event IDs, apart per commit (the tests' commit bytes are 0x5A, 0x60, 0x62)
                    events: nv_stx_object_io::pipeline::writer_lock_events::LockEventIds {
                        lock_changed: [tid(commit ^ 0x80), tid(commit ^ 0x81)],
                        audit_outbox: [tid(commit ^ 0xC0), tid(commit ^ 0xC1)],
                        audit: [tid(commit ^ 0x40), tid(commit ^ 0x41)],
                    },
                    window: None,
                };
                let began = std::time::Instant::now();
                let out = crate::exec::writer_lock::lock_change(
                    mem,
                    rt.handle(),
                    ack,
                    windows,
                    membership,
                    own,
                    nv_stx_errors::Deadline::after(began, within),
                    req,
                    op,
                );
                (out, began.elapsed())
            }

            fn s625_acquire_op() -> nv_stx_object_io::pipeline::writer_lock::LockOp<'static> {
                nv_stx_object_io::pipeline::writer_lock::LockOp::Acquire {
                    session: tid(0x5C),
                    idempotency_key_digest: [0x5D; 32],
                    token_key_generation: nv_stx_types::generation::LockTokenKeyGeneration::new(1)
                        .unwrap(),
                }
            }

            /// The lock record of (`BUCKET`, `key`) the store holds, if any.
            fn s625_lock_record(
                mem: &crate::exec::audit_sealer::run_tests::Mem,
                ctx: &RequestContext,
                key: &nv_stx_types::name::ObjectKey,
            ) -> Option<nv_stx_metadata::records::writer_lock::WriterLock> {
                use nv_stx_metadata::authority::{MetadataScope, ScopePurpose, WriterLockKey};
                mem.get::<nv_stx_metadata::records::writer_lock::WriterLock>(
                    &MetadataScope::from_verified(ctx, ScopePurpose::ObjectIo).unwrap(),
                    &WriterLockKey {
                        bucket: tid(BUCKET),
                        key: key.clone(),
                    },
                )
            }

            /// S6.25 slice 2b DENY (plan item 1's original test, now over the handler's function; SEAM-06 INV-LK-04): a
            /// one-sync PUT A of the key is answered and its REAL background publication held. An acquire through
            /// `lock_change` (one storage node: no window) is still waiting 200 ms later; once A is released A lands
            /// first, and the lock record's `base_generation` (read from the head inside the lock transaction, an oracle
            /// independent of the fence) is A's generation, with no post-ack lock refusal. Falsification: a
            /// `lock_change` that runs the transaction unfenced acquires at once, `base_generation` `None`.
            #[test]
            fn s625_2b_lock_change_waits_for_the_keys_answered_put_on_this_node() {
                use nv_stx_object_io::pipeline::reconcile::MarkerState;
                let rt = runtime();
                let md = Arc::new(Outbox::default());
                let gate = Arc::new(Gate::new(&md));
                let ack = crate::exec::bench_ack::object_meta_gate(None, true).unwrap();
                let (_, a) = answered_and_held(&ack, &gate, &rt);
                let done = AtomicBool::new(false);
                let (out, waited) = std::thread::scope(|sc| {
                    let acquire = sc.spawn(|| {
                        let (out, _) = s625_change(
                            &md.mem,
                            &a.ctx,
                            &a.put.key,
                            Some(&ack),
                            None,
                            Duration::from_secs(30),
                            &s625_acquire_op(),
                            0x5A,
                        );
                        done.store(true, AtomicOrdering::SeqCst);
                        out
                    });
                    std::thread::sleep(Duration::from_millis(200));
                    let waited = !done.load(AtomicOrdering::SeqCst);
                    gate.release();
                    (acquire.join().unwrap(), waited)
                });
                assert!(
                    waited,
                    "the lock change ran while the answered PUT was unpublished"
                );
                let lock = out.expect("acquired");
                assert_eq!(
                    lock.record.base_generation,
                    Some(a.put.generation),
                    "the lock was taken over the answered PUT's published version"
                );
                assert_eq!(
                    md.marker_on(rt.handle(), &a.ctx, &a.put, a.commit_id)
                        .unwrap(),
                    MarkerState::Committed
                );
                assert_eq!(ack.answered_publications_lock_refused(), 0);
            }

            /// S6.25 slice 2b PRESERVE (E4): another key's answered PUT is never waited for. With A's publication held,
            /// an acquire of another key of the bucket through `lock_change` commits at once (well before the 200 ms
            /// the DENY above waits).
            #[test]
            fn s625_2b_lock_change_never_waits_for_another_keys_answered_put() {
                let rt = runtime();
                let md = Arc::new(Outbox::default());
                let gate = Arc::new(Gate::new(&md));
                let ack = crate::exec::bench_ack::object_meta_gate(None, true).unwrap();
                let (_, a) = answered_and_held(&ack, &gate, &rt);
                let other =
                    nv_stx_types::name::ObjectKey::from_wire_bytes(b"s625-other-key").unwrap();
                let (out, took) = s625_change(
                    &md.mem,
                    &a.ctx,
                    &other,
                    Some(&ack),
                    None,
                    Duration::from_secs(30),
                    &s625_acquire_op(),
                    0x5A,
                );
                gate.release();
                assert_eq!(out.expect("acquired").record.base_generation, None);
                assert!(took < Duration::from_millis(150), "waited {took:?}");
            }

            /// S6.29-P4b DENY/ALLOW (ruling 1, membership off): a multi-holder product node's lock change, through
            /// `lock_change` with its rows and `membership` on, while node 2's row lists the bucket and no ClusterMembership
            /// record exists (node 2 counts as live): refused `MD_AUTHORITY_UNAVAILABLE` (retryable 503) within its bound,
            /// nothing written, its transaction having point-read the `0x22` record; with this node's own window kept or
            /// without. ALLOW: once node 2's row settles, the acquire commits at once.
            #[test]
            fn p4b_product_lock_change_refuses_while_a_live_nodes_row_lists_the_bucket() {
                for windowed in [false, true] {
                    let rt = timed_runtime();
                    let md = Arc::new(Outbox::default());
                    let ack = if windowed {
                        s625_windowed_ack(&md)
                    } else {
                        crate::exec::bench_ack::object_meta_gate(None, true).unwrap()
                    };
                    let ctx = s625_ctx();
                    let key = nv_stx_types::name::ObjectKey::from_wire_bytes(KEY).unwrap();
                    let fresh = S625Fresh(&md.mem);
                    s625_put_window(&md.mem, &ctx, &rt, 2, &[tid(BUCKET)], 5);
                    let (out, took) = s625_change_as(
                        &md.mem,
                        &ctx,
                        &key,
                        Some(&ack),
                        Some(&fresh),
                        true,
                        Some(s625_node(1)),
                        Duration::from_millis(400),
                        &s625_acquire_op(),
                        0x5A,
                    );
                    let e = out.expect_err("refused while node 2 lists the bucket");
                    assert_eq!(
                        e.code(),
                        md::MD_AUTHORITY_UNAVAILABLE,
                        "windowed {windowed}"
                    );
                    assert!(
                        took < Duration::from_secs(2),
                        "windowed {windowed}: {took:?}"
                    );
                    assert!(
                        s625_lock_record(&md.mem, &ctx, &key).is_none(),
                        "windowed {windowed}: nothing written"
                    );
                    if !windowed {
                        assert!(
                            md.mem.membership_reads.load(AtomicOrdering::SeqCst) > 0,
                            "the lock transaction read the 0x22 record"
                        );
                    }
                    s625_put_window(&md.mem, &ctx, &rt, 2, &[], 6);
                    let (out, took) = s625_change_as(
                        &md.mem,
                        &ctx,
                        &key,
                        Some(&ack),
                        Some(&fresh),
                        true,
                        Some(s625_node(1)),
                        Duration::from_secs(30),
                        &s625_acquire_op(),
                        0x5A,
                    );
                    assert!(out.is_ok(), "windowed {windowed}: {out:?}");
                    assert!(
                        took < Duration::from_millis(150),
                        "windowed {windowed}: {took:?}"
                    );
                }
            }

            /// S6.29-P4b ruling 2: node 2's row lists the bucket and the ClusterMembership record names node 2 Fenced:
            /// the product lock change skips the row and commits (ALLOW). Named Active instead (a may-hold-ack member,
            /// whatever its lease: the test runs no lease, so its lease is as stale as can be): refused
            /// `MD_AUTHORITY_UNAVAILABLE`, nothing written (DENY, fail closed). PRESERVE: the bed's fence (`membership`
            /// off) counts the Fenced member's row and reads no record.
            #[test]
            fn p4b_product_lock_change_skips_only_rows_of_members_that_hold_no_ack() {
                use nv_stx_metadata::records::cluster_membership::{
                    ClusterMembership, Member, MemberState,
                };
                let record = |s: MemberState| ClusterMembership {
                    cluster_epoch: 1,
                    protocol_floor: 1,
                    created_on_empty: false,
                    members: [(1u8, MemberState::Active), (2, s)]
                        .into_iter()
                        .map(|(n, s)| Member {
                            node: vec![n; 16],
                            state: s as i32,
                            instance_generation: 1,
                            protocol: 1,
                            fenced_at_generation: 0,
                            windowless_acks: false,
                            pending_buckets: Vec::new(),
                            pending_all: false,
                        })
                        .collect(),
                };
                for (s, membership, allowed) in [
                    (MemberState::Fenced, true, true),
                    (MemberState::Active, true, false),
                    (MemberState::Fenced, false, false),
                ] {
                    let rt = timed_runtime();
                    let md = Arc::new(Outbox::default());
                    let ack = crate::exec::bench_ack::object_meta_gate(None, true).unwrap();
                    let ctx = s625_ctx();
                    let key = nv_stx_types::name::ObjectKey::from_wire_bytes(KEY).unwrap();
                    let fresh = S625Fresh(&md.mem);
                    *md.mem.membership.lock().unwrap() = Some(record(s));
                    s625_put_window(&md.mem, &ctx, &rt, 2, &[tid(BUCKET)], 5);
                    let (out, _) = s625_change_as(
                        &md.mem,
                        &ctx,
                        &key,
                        Some(&ack),
                        Some(&fresh),
                        membership,
                        Some(s625_node(1)),
                        Duration::from_millis(400),
                        &s625_acquire_op(),
                        0x5A,
                    );
                    let what = format!("{s:?}, membership {membership}");
                    if allowed {
                        assert!(out.is_ok(), "{what}: {out:?}");
                    } else {
                        assert_eq!(
                            out.expect_err(&what).code(),
                            md::MD_AUTHORITY_UNAVAILABLE,
                            "{what}"
                        );
                        assert!(s625_lock_record(&md.mem, &ctx, &key).is_none(), "{what}");
                    }
                    if !membership {
                        assert_eq!(
                            md.mem.membership_reads.load(AtomicOrdering::SeqCst),
                            0,
                            "{what}"
                        );
                    }
                }
            }

            /// S6.29-P4b ALLOW (ruling 4, no single-node change): a lone product node passes no rows source and
            /// `membership` off (`bench_ack::product_fences` is false on a single-holder catalog), so its lock change is the
            /// transaction alone: it commits, and makes no NodeWindow read and no `0x22` read, even with another node's
            /// row listing the bucket in the store.
            #[test]
            fn p4b_a_lone_product_nodes_lock_change_reads_no_window_or_membership() {
                let rt = timed_runtime();
                let md = Arc::new(Outbox::default());
                let ack = crate::exec::bench_ack::object_meta_gate(None, true).unwrap();
                assert!(!crate::exec::bench_ack::product_fences(
                    crate::exec::node_window::product_multi_holder(Some(1), ack.lease().as_deref()),
                    false
                ));
                let ctx = s625_ctx();
                let key = nv_stx_types::name::ObjectKey::from_wire_bytes(KEY).unwrap();
                s625_put_window(&md.mem, &ctx, &rt, 2, &[tid(BUCKET)], 5);
                let (out, _) = s625_change_as(
                    &md.mem,
                    &ctx,
                    &key,
                    Some(&ack),
                    None,
                    false,
                    Some(s625_node(1)),
                    Duration::from_secs(30),
                    &s625_acquire_op(),
                    0x5A,
                );
                assert!(out.is_ok(), "{out:?}");
                assert_eq!(md.mem.window_reads.load(AtomicOrdering::SeqCst), 0);
                assert_eq!(md.mem.membership_reads.load(AtomicOrdering::SeqCst), 0);
            }

            /// S6.29-P4c (P4b review M3) DENY: a product node on a two-holder catalog that keeps NO window of its own
            /// (one-sync off: no `BenchAck` at all) still takes the product fence, decided from the catalog
            /// (`node_window::product_multi_holder`), never from its window: while node 2's row lists the bucket its
            /// lock change is refused `MD_AUTHORITY_UNAVAILABLE` (retryable), nothing written, its transaction having
            /// read the rows and the `0x22` record; with no node identity it is refused as well (fail closed). ALLOW
            /// (no single-node change): the same node on a one-holder catalog takes no fence, commits, and makes no
            /// NodeWindow or `0x22` read. Red with `product_fences` back on the node's own window (the windowless
            /// multi-holder acquire commits over node 2's listing).
            #[test]
            fn p4c_a_windowless_multi_holder_product_node_still_fences_its_lock_change() {
                use crate::exec::bench_ack::product_fences;
                use crate::exec::node_window::product_multi_holder;
                for (catalog, own) in [
                    (2usize, Some(s625_node(1))),
                    (2, None),
                    (1, Some(s625_node(1))),
                ] {
                    let what = format!("catalog {catalog}, identity {}", own.is_some());
                    let rt = timed_runtime();
                    let md = Arc::new(Outbox::default());
                    let ctx = s625_ctx();
                    let key = nv_stx_types::name::ObjectKey::from_wire_bytes(KEY).unwrap();
                    let fresh = S625Fresh(&md.mem);
                    s625_put_window(&md.mem, &ctx, &rt, 2, &[tid(BUCKET)], 5);
                    // as the handler decides it: no BenchAck, so no lease and no window of its own
                    let product = product_fences(product_multi_holder(Some(catalog), None), false);
                    assert_eq!(product, catalog > 1, "{what}");
                    let windows: Option<
                        &dyn nv_stx_object_io::pipeline::writer_lock::FreshWindows,
                    > = if product { Some(&fresh) } else { None };
                    let (out, took) = s625_change_as(
                        &md.mem,
                        &ctx,
                        &key,
                        None,
                        windows,
                        product,
                        own,
                        Duration::from_millis(400),
                        &s625_acquire_op(),
                        0x5A,
                    );
                    if product {
                        assert_eq!(
                            out.expect_err(&what).code(),
                            md::MD_AUTHORITY_UNAVAILABLE,
                            "{what}"
                        );
                        assert!(took < Duration::from_secs(2), "{what}: {took:?}");
                        assert!(s625_lock_record(&md.mem, &ctx, &key).is_none(), "{what}");
                        if own.is_some() {
                            assert!(
                                md.mem.membership_reads.load(AtomicOrdering::SeqCst) > 0,
                                "{what}: the lock transaction read the 0x22 record"
                            );
                        }
                    } else {
                        assert!(out.is_ok(), "{what}: {out:?}");
                        assert_eq!(md.mem.window_reads.load(AtomicOrdering::SeqCst), 0);
                        assert_eq!(md.mem.membership_reads.load(AtomicOrdering::SeqCst), 0);
                    }
                }
            }

            /// S6.23 M3 DENY (supersedes slice 2b's one-node PRESERVE, which skipped every row on a one-holder bed): the
            /// bed's `holders[]` names node 1 only, yet node 2 (a joiner, or any node outside the seed) lists the bucket
            /// for a pending one-sync PUT: an acquire through `lock_change` on node 1 is refused `MD_AUTHORITY_UNAVAILABLE`
            /// (retryable) within its bound and nothing is written, with a window of its own or without. ALLOW: once
            /// node 2's row lists nothing (its PUT published), the acquire commits at once. No holders[] reaches
            /// `lock_change` at all: the set is the rows. Red with `lock_change` back on holders[] (the first acquire
            /// commits over node 2's pending PUT).
            #[cfg(feature = "bed-config-source")]
            #[test]
            fn s623_m3_a_node_outside_holders_listing_the_bucket_refuses_the_lock_change() {
                for windowed in [false, true] {
                    let rt = timed_runtime();
                    let md = Arc::new(Outbox::default());
                    let ack = if windowed {
                        s625_windowed_ack(&md)
                    } else {
                        crate::exec::bench_ack::object_meta_gate(None, true).unwrap()
                    };
                    let ctx = s625_ctx();
                    let key = nv_stx_types::name::ObjectKey::from_wire_bytes(KEY).unwrap();
                    let fresh = S625Fresh(&md.mem);
                    s625_put_window(&md.mem, &ctx, &rt, 2, &[tid(BUCKET)], 5);
                    let (out, took) = s625_change(
                        &md.mem,
                        &ctx,
                        &key,
                        Some(&ack),
                        Some(&fresh),
                        Duration::from_millis(400),
                        &s625_acquire_op(),
                        0x5A,
                    );
                    let e = out.expect_err("refused while node 2 lists the bucket");
                    assert_eq!(
                        e.code(),
                        md::MD_AUTHORITY_UNAVAILABLE,
                        "windowed {windowed}"
                    );
                    assert!(
                        took < Duration::from_secs(2),
                        "windowed {windowed}: bounded: {took:?}"
                    );
                    assert!(
                        s625_lock_record(&md.mem, &ctx, &key).is_none(),
                        "windowed {windowed}: nothing written"
                    );
                    // node 2's PUT published: its row lists nothing
                    s625_put_window(&md.mem, &ctx, &rt, 2, &[], 6);
                    let (out, took) = s625_change(
                        &md.mem,
                        &ctx,
                        &key,
                        Some(&ack),
                        Some(&fresh),
                        Duration::from_secs(30),
                        &s625_acquire_op(),
                        0x5A,
                    );
                    assert!(out.is_ok(), "windowed {windowed}: {out:?}");
                    assert!(
                        took < Duration::from_millis(150),
                        "windowed {windowed}: {took:?}"
                    );
                }
            }

            /// S6.25 slice 2b DENY (plan item 4; SEAM-06 INV-LK-04): node 2 cannot be drained (down, or its replay
            /// pending: its row lists the bucket and is never rewritten). An acquire through `lock_change` on node 1 is
            /// refused `MD_AUTHORITY_UNAVAILABLE` within its bound, `min(READ_BARRIER, deadline)` = the 400 ms
            /// deadline, never the 5 s READ_BARRIER, and nothing is written: no lock record. Never "acquired over unknown
            /// pendings". Falsification: a `lock_change` without the cross-node half acquires.
            ///
            /// The same row then refuses a release of a lock taken before it appeared, the record unchanged; a heartbeat
            /// of that lock is never held by it (PRESERVE: a heartbeat changes no state, so a busy bucket elsewhere
            /// never orphans a live lock).
            #[cfg(feature = "bed-config-source")]
            #[test]
            fn s625_2b_an_undrainable_node_refuses_the_lock_change_within_its_bound() {
                use nv_stx_object_io::pipeline::writer_lock::LockOp;
                let rt = timed_runtime();
                let md = Arc::new(Outbox::default());
                let ack = s625_windowed_ack(&md);
                let ctx = s625_ctx();
                let key = nv_stx_types::name::ObjectKey::from_wire_bytes(KEY).unwrap();
                let fresh = S625Fresh(&md.mem);
                s625_put_window(&md.mem, &ctx, &rt, 2, &[tid(BUCKET)], 5);
                let (out, took) = s625_change(
                    &md.mem,
                    &ctx,
                    &key,
                    Some(&ack),
                    Some(&fresh),
                    Duration::from_millis(400),
                    &s625_acquire_op(),
                    0x5A,
                );
                let e = out.expect_err("refused while node 2 is undrainable");
                assert_eq!(e.code(), md::MD_AUTHORITY_UNAVAILABLE);
                assert!(
                    took >= Duration::from_millis(250) && took < Duration::from_secs(2),
                    "bounded by the deadline: {took:?}"
                );
                assert!(
                    s625_lock_record(&md.mem, &ctx, &key).is_none(),
                    "nothing written"
                );
                // a lock taken while node 2 lists nothing, then node 2 lists the bucket and never settles
                s625_put_window(&md.mem, &ctx, &rt, 2, &[], 5);
                let (taken, _) = s625_change(
                    &md.mem,
                    &ctx,
                    &key,
                    Some(&ack),
                    Some(&fresh),
                    Duration::from_secs(30),
                    &s625_acquire_op(),
                    0x5A,
                );
                let r = taken.expect("acquired while node 2 lists nothing").record;
                s625_put_window(&md.mem, &ctx, &rt, 2, &[tid(BUCKET)], 5);
                let before = s625_lock_record(&md.mem, &ctx, &key).unwrap();
                let p = nv_stx_locks::token::LockTokenPayload {
                    workflow: true,
                    identity_digest: [0; 32],
                    namespace_epoch: r.acquired_epoch,
                    fencing_counter: r.fencing_counter,
                    lock_session_id: r.owner_session,
                    owner_principal_id: r.owner_principal,
                    issued_at_ms: 0,
                };
                let (hb, _) = s625_change(
                    &md.mem,
                    &ctx,
                    &key,
                    Some(&ack),
                    Some(&fresh),
                    Duration::from_millis(400),
                    &LockOp::Heartbeat { presented: &p },
                    0x60,
                );
                assert_eq!(
                    hb.expect("a heartbeat is never held").record.heartbeat_seq,
                    1
                );
                let after_hb = s625_lock_record(&md.mem, &ctx, &key).unwrap();
                let (rel, _) = s625_change(
                    &md.mem,
                    &ctx,
                    &key,
                    Some(&ack),
                    Some(&fresh),
                    Duration::from_millis(400),
                    &LockOp::Release { presented: &p },
                    0x62,
                );
                assert_eq!(
                    rel.expect_err("a release is drained as an acquire").code(),
                    md::MD_AUTHORITY_UNAVAILABLE
                );
                assert_eq!(
                    s625_lock_record(&md.mem, &ctx, &key).unwrap(),
                    after_hb,
                    "the release wrote nothing"
                );
                assert_eq!(before.state, after_hb.state);
            }

            /// S6.25 slice 2b PRESERVE: a node that settles within the bound is waited for, then the change commits.
            /// Pilot review HIGH-1. DENY: a node with no window of its own still drains the others. Node 1 serves the
            /// acquire with one-sync off (no `BenchAck`), or with a `BenchAck` that never got a window (two-sync at its
            /// start); node 2 lists the bucket (an answered one-sync PUT there, unpublished): the acquire is refused
            /// 503 `MD_AUTHORITY_UNAVAILABLE` within its bound with no lock record, never committed over node 2's
            /// pending. A node that cannot name itself is refused the same way, at once. PRESERVE: once node 2 lists
            /// nothing, the same windowless node acquires.
            #[cfg(feature = "bed-config-source")]
            #[test]
            fn s625_2b_a_node_without_its_own_window_still_drains_the_others() {
                let rt = timed_runtime();
                let md = Arc::new(Outbox::default());
                let ctx = s625_ctx();
                let key = nv_stx_types::name::ObjectKey::from_wire_bytes(KEY).unwrap();
                let fresh = S625Fresh(&md.mem);
                s625_put_window(&md.mem, &ctx, &rt, 2, &[tid(BUCKET)], 5);
                let two_sync = crate::exec::bench_ack::object_meta_gate(None, true).expect("on");
                for (what, ack) in [
                    ("one-sync off", None),
                    ("two-sync, no window", Some(&two_sync)),
                ] {
                    let (out, took) = s625_change(
                        &md.mem,
                        &ctx,
                        &key,
                        ack,
                        Some(&fresh),
                        Duration::from_millis(400),
                        &s625_acquire_op(),
                        0x5A,
                    );
                    let e = out.expect_err(what);
                    assert_eq!(e.code(), md::MD_AUTHORITY_UNAVAILABLE, "{what}");
                    assert!(
                        took >= Duration::from_millis(250) && took < Duration::from_secs(2),
                        "{what}: bounded by the deadline: {took:?}"
                    );
                    assert!(
                        s625_lock_record(&md.mem, &ctx, &key).is_none(),
                        "{what}: nothing written"
                    );
                }
                let (out, took) = s625_change_as(
                    &md.mem,
                    &ctx,
                    &key,
                    None,
                    Some(&fresh),
                    false,
                    None,
                    Duration::from_secs(30),
                    &s625_acquire_op(),
                    0x5A,
                );
                assert_eq!(
                    out.expect_err("no identity").code(),
                    md::MD_AUTHORITY_UNAVAILABLE
                );
                assert!(took < Duration::from_secs(1), "refused at once: {took:?}");
                assert!(s625_lock_record(&md.mem, &ctx, &key).is_none());
                // PRESERVE: node 2 settled (lists nothing), the windowless node acquires
                s625_put_window(&md.mem, &ctx, &rt, 2, &[], 6);
                let (out, _) = s625_change(
                    &md.mem,
                    &ctx,
                    &key,
                    None,
                    Some(&fresh),
                    Duration::from_secs(3),
                    &s625_acquire_op(),
                    0x5A,
                );
                out.expect("acquired once node 2 lists nothing");
                assert!(s625_lock_record(&md.mem, &ctx, &key).is_some());
            }

            /// Node 2 lists the bucket; 300 ms later its writer rewrites the row without it. The acquire through
            /// `lock_change` (deadline 3 s) commits after that, not before.
            #[cfg(feature = "bed-config-source")]
            #[test]
            fn s625_2b_a_node_that_settles_within_the_bound_lets_the_lock_change_commit() {
                let rt = timed_runtime();
                let md = Arc::new(Outbox::default());
                let ack = s625_windowed_ack(&md);
                let ctx = s625_ctx();
                let key = nv_stx_types::name::ObjectKey::from_wire_bytes(KEY).unwrap();
                s625_put_window(&md.mem, &ctx, &rt, 2, &[tid(BUCKET)], 5);
                let (out, took) = std::thread::scope(|sc| {
                    sc.spawn(|| {
                        std::thread::sleep(Duration::from_millis(300));
                        s625_put_window(&md.mem, &ctx, &timed_runtime(), 2, &[], 2_000);
                    });
                    s625_change(
                        &md.mem,
                        &ctx,
                        &key,
                        Some(&ack),
                        Some(&S625Fresh(&md.mem)),
                        Duration::from_secs(3),
                        &s625_acquire_op(),
                        0x5A,
                    )
                });
                assert!(out.is_ok(), "{out:?}");
                assert!(
                    took >= Duration::from_millis(250),
                    "waited for node 2: {took:?}"
                );
            }

            /// S6.25 slice 1 (plan DENY: "io.w7.after_ack failpoint plus an acquire: the acked PUT is visible, never
            /// refused"). With `io.w7.after_ack` armed the one-sync PUT is answered and its publication held, as if the
            /// process died right after the answer. An acquire of the key in that process is refused
            /// `MD_AUTHORITY_UNAVAILABLE` (the answered PUT never settles; a short deadline bounds the wait) and its
            /// transaction never runs: no lock is taken over an unpublished acknowledged write. After the crash the
            /// start's replay publishes the acked PUT (the REAL publication over the in-memory store; acquires answer
            /// 503 until it has, `serve::writer_lock_switch`), and the acquire that follows is granted at once and
            /// its record's `base_generation` is the acked generation: the acked PUT is visible, never refused.
            #[cfg(feature = "dev-failpoints")]
            #[test]
            fn s625_an_acquire_over_an_after_ack_hold_is_refused_and_the_acked_put_stays_visible() {
                use crate::exec::bench_replay::{RecoveryLive, replay_namespace};
                use crate::exec::failpoint::Failpoints;
                use crate::exec::serve::fenced_lock_txn;
                use nv_stx_format::object_meta::ObjectMetaV1;
                use nv_stx_kernel::authority::{LiveNamespace, LocalService};
                use nv_stx_types::context::AdmissionRef;
                use nv_stx_types::topology::{ServiceInstanceRef, ServiceRole};
                let rt = runtime();
                let held = Arc::new(Held::default());
                held.release();
                let ack = crate::exec::bench_ack::object_meta_gate(None, true).unwrap();
                let sync = Pub::new(Then::Commit);
                let store = MemStore::default();
                let fp = Arc::new(Failpoints::parse(&format!(
                    "io.w7.after_ack={}",
                    String::from_utf8(KEY.to_vec()).unwrap()
                )));
                let mut b = bench(&ack, &held, None, &rt);
                b.failpoints = Arc::clone(&fp);
                let mut s = Script::default();
                three_byte_put(&mut s);
                let c = serve_bench_on(&mut s, &sync, Some(b), &rt, RECORD_PATH, &store).unwrap();
                let answered = committed_put(&c).clone();
                let mut kept = fp.take_held();
                let (slot, job) = kept.pop().expect("the publication is held");
                let ctx = Arc::clone(&job.ctx);
                let key = job.put.key.clone();
                let ran = AtomicBool::new(false);
                let refused = fenced_lock_txn(
                    Some(&ack),
                    tid(BUCKET),
                    &key,
                    nv_stx_errors::Deadline::after(
                        std::time::Instant::now(),
                        Duration::from_millis(300),
                    ),
                    || {
                        ran.store(true, AtomicOrdering::SeqCst);
                        Ok(())
                    },
                )
                .expect_err("refused while the acked PUT is unpublished");
                assert_eq!(refused.code(), nv_stx_errors::md::MD_AUTHORITY_UNAVAILABLE);
                assert!(!ran.load(AtomicOrdering::SeqCst), "no lock transaction ran");
                // the crash: the process state is gone; only the record and its OBJECT_META survive
                drop((slot, job, fp, ack, kept));
                assert!(held.seen().is_empty());
                let metas: Vec<_> = store
                    .metas
                    .lock()
                    .unwrap()
                    .iter()
                    .zip(store.meta_receipts.lock().unwrap().iter())
                    .map(|((_, v), r)| (ObjectMetaV1::decode(v).unwrap(), r.clone()))
                    .collect();
                assert_eq!(metas.len(), 1);
                let issuer = ServiceInstanceRef {
                    node: ctx.issuer().node,
                    role: ServiceRole::Storage,
                };
                let local = LocalService {
                    issuer,
                    admission: AdmissionRef {
                        service: issuer,
                        ..*ctx.admission()
                    },
                };
                let bucket = ctx.bucket().cloned().unwrap();
                let live = RecoveryLive {
                    local,
                    admission: Some(local.admission),
                    scope: *ctx.scope(),
                    namespace: Some(LiveNamespace {
                        profile: *ctx.profile(),
                        policy_generation: ctx.policy_generation(),
                        storage_format: ctx.storage_format(),
                        namespace_epoch: ctx.fencing().namespace_epoch,
                    }),
                    buckets: std::collections::HashMap::from([(bucket.bucket, bucket)]),
                    versioned: Default::default(),
                };
                let md = Outbox::default();
                let mut n = 0u8;
                let replayed = replay_namespace(
                    &md,
                    &live,
                    metas,
                    &crate::exec::bench_replay::deadline,
                    &mut || {
                        n += 1;
                        Ok((
                            AuditEventId::from_bytes([0xE0 + n; 16]).unwrap(),
                            nv_stx_types::id::OutboxEventId::from_bytes([0xF0 + n; 16]).unwrap(),
                            nv_stx_types::id::OutboxEventId::from_bytes([0xD0 + n; 16]).unwrap(),
                        ))
                    },
                    &mut |_| false,
                )
                .unwrap();
                assert_eq!(
                    replayed.published, 1,
                    "the acked PUT is published by the replay"
                );
                // the restarted process: no answered PUT pending, so the acquire is granted at once
                let fresh = crate::exec::bench_ack::object_meta_gate(None, true).unwrap();
                let lock = fenced_lock_txn(
                    Some(&fresh),
                    tid(BUCKET),
                    &key,
                    nv_stx_errors::Deadline::after(
                        std::time::Instant::now(),
                        Duration::from_secs(30),
                    ),
                    || s625_acquire(&md.mem, &ctx, &key),
                )
                .expect("granted")
                .expect("acquired");
                assert_eq!(
                    lock.record.base_generation.map(|g| g.as_bytes().to_vec()),
                    Some(answered.internal_generation.clone()),
                    "the lock was taken over the acked PUT's version: visible, never refused"
                );
            }

            /// S6.25 note 1 (nv-stx5 and the XO; S6.22 v5 §8): a background port over the REAL marker path of
            /// `md` whose publication is FORCED to meet a writer lock: every publication answers `code` (what CP-019's
            /// `Guard::NoWriterLock` answers from inside the transaction) and writes nothing; reconcile and marker
            /// reads are the real ones (`MdPublisher` over `md`'s in-memory store), and `reconciles` counts the
            /// reconcile calls (the CAS path, which the lock arm must never take). A marker the read should find is
            /// seeded as a row ([`Self::seed_marker`]).
            struct LockRefusing {
                md: Outbox,
                code: ErrorCode,
                entered: Mutex<Vec<Entered>>,
                reconciles: std::sync::atomic::AtomicUsize,
                /// When set, every marker read fails transiently (`MD_AUTHORITY_UNAVAILABLE`).
                marker_fails: std::sync::atomic::AtomicBool,
                marker_reads: std::sync::atomic::AtomicUsize,
            }

            impl LockRefusing {
                fn new(code: ErrorCode) -> Self {
                    Self {
                        md: Outbox::default(),
                        code,
                        entered: Mutex::new(Vec::new()),
                        reconciles: std::sync::atomic::AtomicUsize::new(0),
                        marker_fails: std::sync::atomic::AtomicBool::new(false),
                        marker_reads: std::sync::atomic::AtomicUsize::new(0),
                    }
                }

                /// Writes `job`'s own marker row (`0x16` under its bucket, key and CommitId) with `outcome`, as an
                /// earlier commit or abandonment would have, then zeroes the store's transaction counters, so a later
                /// [`Self::store_commits`] counts only what the settle wrote.
                fn seed_marker(
                    &self,
                    job: &crate::exec::bench_ack::Job,
                    outcome: nv_stx_metadata::records::publication::MarkerOutcome,
                    rt: &tokio::runtime::Runtime,
                ) {
                    use nv_stx_metadata::authority::{
                        GuardedTxn as _, MarkerPut, MetadataAuthority as _, MetadataScope,
                        PublicationMarkerKey, ScopePurpose, TxnOptions,
                    };
                    use nv_stx_metadata::records::publication::{MarkerOutcome, PublicationMarker};
                    let scope =
                        MetadataScope::from_verified(&job.ctx, ScopePurpose::ObjectIo).unwrap();
                    rt.block_on(async {
                        let mut txn = self
                            .md
                            .mem
                            .begin(&scope, TxnOptions::publication(job.ctx.deadline()))
                            .await
                            .unwrap();
                        txn.put(
                            &PublicationMarkerKey::Object {
                                bucket: job.put.bucket,
                                key: job.put.key.clone(),
                                commit: job.commit_id,
                            },
                            &PublicationMarker {
                                commit_id: job.commit_id.as_bytes().to_vec(),
                                outcome: outcome as i32,
                                bucket_id: job.put.bucket.as_bytes().to_vec(),
                                key: job.put.key.as_bytes().to_vec(),
                                generation: job.put.generation.as_bytes().to_vec(),
                                expires_after_ns: 0,
                            },
                        )
                        .unwrap();
                        // the double's commit carries a marker of its own (another CommitId)
                        let own = MarkerPut::standalone(PublicationMarker {
                            commit_id: vec![0x5D; 16],
                            outcome: MarkerOutcome::Committed as i32,
                            bucket_id: job.put.bucket.as_bytes().to_vec(),
                            key: Vec::new(),
                            generation: vec![0x5C; 16],
                            expires_after_ns: 0,
                        })
                        .unwrap();
                        txn.commit(Some(own)).await.unwrap();
                    });
                    let _ = self.md.mem.counts();
                }

                /// The transactions the store committed since the last count (each marker write or CAS commits one;
                /// a marker read rolls back), zeroing the counters.
                fn store_commits(&self) -> usize {
                    self.md.mem.counts().1
                }

                /// The `outcome` codes of the markers the store holds for `commit_id`.
                fn markers_of(&self, commit_id: CommitId) -> Vec<i32> {
                    self.md
                        .mem
                        .markers
                        .lock()
                        .unwrap()
                        .iter()
                        .filter(|m| m.key().commit() == commit_id)
                        .map(|m| m.body().outcome)
                        .collect()
                }

                /// (version rows, head rows, E11 rows) the store holds: nothing a publication writes.
                fn published_rows(&self) -> (usize, usize, usize) {
                    use nv_stx_metadata::records::publication::{ObjectHead, ObjectVersion};
                    (
                        self.md.mem.rows_of::<ObjectVersion>().len(),
                        self.md.mem.rows_of::<ObjectHead>().len(),
                        self.md.e11_rows().len(),
                    )
                }
            }

            impl Publish for LockRefusing {
                async fn publish(
                    &self,
                    req: &PublishRequest<'_>,
                ) -> Result<PublishOutcome, NvStxError> {
                    self.entered.lock().unwrap().push(Entered::of(req));
                    Err(NvStxError::builder(self.code).build())
                }

                async fn reconcile(
                    &self,
                    ctx: &RequestContext,
                    put: &PutRequest,
                    commit_id: CommitId,
                ) -> Result<Reconciled, NvStxError> {
                    self.reconciles.fetch_add(1, AtomicOrdering::SeqCst);
                    crate::exec::route_put::MdPublisher(
                        &self.md.mem,
                        None,
                        None,
                        None,
                        None,
                        None,
                        nv_stx_kernel::resources::metering::Metering::Disabled,
                    )
                    .reconcile(ctx, put, commit_id)
                    .await
                }

                async fn marker(
                    &self,
                    ctx: &RequestContext,
                    put: &PutRequest,
                    commit_id: CommitId,
                ) -> Result<nv_stx_object_io::pipeline::reconcile::MarkerState, NvStxError>
                {
                    self.marker_reads.fetch_add(1, AtomicOrdering::SeqCst);
                    if self.marker_fails.load(AtomicOrdering::SeqCst) {
                        return Err(NvStxError::builder(
                            nv_stx_errors::md::MD_AUTHORITY_UNAVAILABLE,
                        )
                        .build());
                    }
                    crate::exec::route_put::MdPublisher(
                        &self.md.mem,
                        None,
                        None,
                        None,
                        None,
                        None,
                        nv_stx_kernel::resources::metering::Metering::Disabled,
                    )
                    .marker(ctx, put, commit_id)
                    .await
                }
            }

            /// S6.25 note 1: a one-sync PUT answered early over a [`LockRefusing`] port whose background publication
            /// meets the lock (FORCED: items 1 and 2 make it unreachable in the product). Answers the port, the gate
            /// and the answered job, once that publication settled and released its place (and the runtime it ran on).
            fn s625_lock_refused_answer() -> (
                Arc<LockRefusing>,
                Arc<crate::exec::bench_ack::BenchAck>,
                crate::exec::bench_ack::Job,
                tokio::runtime::Runtime,
            ) {
                let rt = runtime();
                let port = Arc::new(LockRefusing::new(nv_stx_errors::lk::LK_LOCK_HELD));
                let ack = crate::exec::bench_ack::object_meta_gate(None, true).unwrap();
                let sync = Pub::new(Then::Commit);
                let mut s = Script::default();
                three_byte_put(&mut s);
                let b = BenchPut {
                    ack: Arc::clone(&ack),
                    publisher: Arc::clone(&port) as Arc<dyn BgPublish>,
                    live: None,
                    rt: rt.handle().clone(),
                    #[cfg(feature = "dev-failpoints")]
                    failpoints: Arc::default(),
                };
                serve_bench(&mut s, &sync, Some(b), &rt, RECORD_PATH).expect("answered early");
                assert!(
                    ack.wait_bucket(tid(BUCKET), READ_BARRIER),
                    "settled, its place released"
                );
                let job = port.entered.lock().unwrap()[0].own_job();
                (port, ack, job, rt)
            }

            /// DENY (S6.25 note 1; SEAM-05 owner ruling (c), C1: an answered PUT's marker is never written): a
            /// post-ack `Guard::NoWriterLock` refusal reads the marker and never writes it. On the publication's own
            /// thread and again on this one (whose log is captured), each settle:
            /// - publishes exactly once: never retried, never re-queued (before note 1 `LK_LOCK_HELD`, a `backoff`
            ///   code, was retried without end);
            /// - leaves the marker Absent with ZERO marker writes or CAS calls: no committed transaction in the store,
            ///   no marker under its CommitId, and no reconcile call (the CAS path);
            /// - leaves the head untouched: no version, head or E11 row in the store;
            /// - logs one ERROR `INTEGRITY ALARM` with the commit_id, the code and `audit_kind` `0x00020003`, and adds
            ///   one to the counter; it still ends `Ok` (the client has its answer; the process does not stop).
            ///
            /// Each of the four guard codes settles the same way, on the live arm and the crash replay's entry
            /// (`publish_settled`, which does not count).
            #[test]
            fn s625_a_post_ack_lock_refusal_alarms_and_never_writes_the_marker() {
                use crate::exec::bench_ack::{publish_answered, publish_settled};
                use nv_stx_errors::lk;
                let (port, ack, job, _rt) = s625_lock_refused_answer();
                assert_eq!(
                    port.entered.lock().unwrap().len(),
                    1,
                    "published once, never retried"
                );
                assert_eq!(
                    port.reconciles.load(AtomicOrdering::SeqCst),
                    0,
                    "no reconcile CAS"
                );
                assert_eq!(port.store_commits(), 0, "no marker write or CAS committed");
                assert_eq!(ack.answered_publications_lock_refused(), 1, "counted once");
                assert_eq!(ack.counts(), (1, 0), "Ok on its thread: not lost, no stop");
                assert!(
                    port.markers_of(job.commit_id).is_empty(),
                    "the marker Absent"
                );
                assert_eq!(port.published_rows(), (0, 0, 0), "the head untouched");
                // the same job settled again on this thread: the alarm's line, once, still no retry or write
                let mrt = timed_runtime();
                let (out, log) =
                    captured_log(|| publish_answered(&*port, mrt.handle(), &job, &ack));
                out.expect("Ok: the client already has its answer");
                assert!(
                    log.contains("ERROR")
                        && log.contains("LK_LOCK_HELD")
                        && log.contains("commit_id")
                        && log.contains("0x00020003"),
                    "the alarm: {log}"
                );
                assert_eq!(
                    log.matches("INTEGRITY ALARM").count(),
                    1,
                    "one alarm: {log}"
                );
                assert_eq!(
                    ack.answered_publications_lock_refused(),
                    2,
                    "one more count"
                );
                assert_eq!(
                    port.entered.lock().unwrap().len(),
                    2,
                    "one more publication, not a loop"
                );
                assert_eq!(port.reconciles.load(AtomicOrdering::SeqCst), 0);
                assert_eq!(port.store_commits(), 0, "no marker write or CAS committed");
                assert!(
                    port.markers_of(job.commit_id).is_empty(),
                    "the marker Absent"
                );
                assert_eq!(port.published_rows(), (0, 0, 0), "the head untouched");
                // every guard code settles the same way, on the live arm and the replay's entry
                for code in [
                    lk::LK_LOCK_HELD,
                    lk::LK_LOCK_ORPHANED,
                    lk::LK_LOCK_RECOVERY_BLOCKED,
                    lk::LK_UNSUPPORTED_RECORD,
                ] {
                    for replay in [false, true] {
                        let p = LockRefusing::new(code);
                        let before = ack.answered_publications_lock_refused();
                        if replay {
                            publish_settled(&p, mrt.handle(), &job).expect("settled");
                        } else {
                            publish_answered(&p, mrt.handle(), &job, &ack).expect("settled");
                        }
                        assert_eq!(p.entered.lock().unwrap().len(), 1, "{code}: never retried");
                        assert_eq!(p.reconciles.load(AtomicOrdering::SeqCst), 0, "{code}");
                        assert_eq!(p.store_commits(), 0, "{code}: no marker write or CAS");
                        assert!(p.markers_of(job.commit_id).is_empty(), "{code}: Absent");
                        assert_eq!(p.published_rows(), (0, 0, 0), "{code}: the head untouched");
                        assert_eq!(
                            ack.answered_publications_lock_refused(),
                            before + u64::from(!replay),
                            "{code}: counted on the live arm only"
                        );
                    }
                }
            }

            /// PRESERVE (S6.25 note 1, ruling (c)): when the marker read finds this job's own `Committed` marker (an
            /// earlier attempt landed), a post-ack lock refusal settles it as done: `Ok`, no alarm, no count, one
            /// publication, and nothing written (the marker is the seeded one, read back by the REAL marker read).
            #[test]
            fn s625_a_post_ack_lock_refusal_over_a_committed_marker_settles_with_no_alarm() {
                use crate::exec::bench_ack::publish_answered;
                use nv_stx_metadata::records::publication::MarkerOutcome;
                let (_, ack, job, _rt) = s625_lock_refused_answer();
                let mrt = timed_runtime();
                let landed = LockRefusing::new(nv_stx_errors::lk::LK_LOCK_HELD);
                landed.seed_marker(&job, MarkerOutcome::Committed, &mrt);
                let before = ack.answered_publications_lock_refused();
                let (out, log) =
                    captured_log(|| publish_answered(&landed, mrt.handle(), &job, &ack));
                out.expect("Committed");
                assert!(!log.contains("INTEGRITY ALARM"), "{log}");
                assert_eq!(ack.answered_publications_lock_refused(), before, "no count");
                assert_eq!(landed.entered.lock().unwrap().len(), 1, "never retried");
                assert_eq!(landed.reconciles.load(AtomicOrdering::SeqCst), 0);
                assert_eq!(landed.store_commits(), 0, "nothing written");
            }

            /// S6.25 note 1, ruling (c): a post-ack lock refusal whose marker read finds this job's marker `Abandoned`
            /// (withdrawn elsewhere) is an integrity breach: one ERROR `INTEGRITY ALARM` with the commit_id, the code and
            /// `audit_kind` `0x00020003`, the job ends `IO_INTEGRITY_FAILURE` (as an Abandoned marker always has here),
            /// and nothing is written: no store commit, no reconcile, no publication rows.
            #[test]
            fn s625_a_post_ack_lock_refusal_over_an_abandoned_marker_alarms_and_writes_nothing() {
                use crate::exec::bench_ack::publish_answered;
                use nv_stx_metadata::records::publication::MarkerOutcome;
                let (_, ack, job, _rt) = s625_lock_refused_answer();
                let mrt = timed_runtime();
                let withdrawn = LockRefusing::new(nv_stx_errors::lk::LK_LOCK_HELD);
                withdrawn.seed_marker(&job, MarkerOutcome::Abandoned, &mrt);
                let before = ack.answered_publications_lock_refused();
                let (out, log) =
                    captured_log(|| publish_answered(&withdrawn, mrt.handle(), &job, &ack));
                assert_eq!(
                    out.expect_err("an integrity breach").code(),
                    io::IO_INTEGRITY_FAILURE
                );
                assert!(
                    log.contains("ERROR")
                        && log.contains("LK_LOCK_HELD")
                        && log.contains("commit_id")
                        && log.contains("0x00020003"),
                    "the alarm: {log}"
                );
                assert_eq!(
                    log.matches("INTEGRITY ALARM").count(),
                    1,
                    "one alarm: {log}"
                );
                assert_eq!(ack.answered_publications_lock_refused(), before, "no count");
                assert_eq!(withdrawn.entered.lock().unwrap().len(), 1, "never retried");
                assert_eq!(withdrawn.reconciles.load(AtomicOrdering::SeqCst), 0);
                assert_eq!(withdrawn.store_commits(), 0, "nothing written");
                assert!(withdrawn.markers_of(job.commit_id).is_empty());
                assert_eq!(withdrawn.published_rows(), (0, 0, 0), "the head untouched");
            }

            /// DENY (SEAM-05 owner condition on ruling (c)): after a post-ack lock refusal, a marker read that keeps
            /// failing (transiently) is only re-read, never re-published, reconciled or written, and only within the
            /// settle budget; once that is spent the job ends as an absent marker does: one alarm naming the read
            /// failure, `Ok`, nothing written, the head untouched.
            #[test]
            fn s625_a_post_ack_lock_refusal_whose_marker_read_keeps_failing_ends_as_absent_within_the_budget()
             {
                use crate::exec::bench_ack::publish_settled_with;
                let (_, _ack, job, _rt) = s625_lock_refused_answer();
                let mrt = timed_runtime();
                let refusing = LockRefusing::new(nv_stx_errors::lk::LK_LOCK_HELD);
                refusing.marker_fails.store(true, AtomicOrdering::SeqCst);
                let started = std::time::Instant::now();
                let (out, log) = captured_log(|| {
                    publish_settled_with(
                        &refusing,
                        mrt.handle(),
                        &job,
                        std::time::Duration::from_millis(60),
                        |_| std::time::Duration::from_millis(5),
                    )
                });
                assert!(out.is_ok(), "ends as an absent marker does: {out:?}");
                assert!(
                    started.elapsed() < std::time::Duration::from_secs(5),
                    "bounded by the budget, never an endless hold"
                );
                assert!(
                    refusing.marker_reads.load(AtomicOrdering::SeqCst) > 1,
                    "a failed read is re-read"
                );
                assert_eq!(
                    log.matches("INTEGRITY ALARM").count(),
                    1,
                    "one alarm: {log}"
                );
                assert!(
                    log.contains("MD_AUTHORITY_UNAVAILABLE") && log.contains("0x00020003"),
                    "the alarm names the read failure and the audit kind: {log}"
                );
                assert_eq!(
                    refusing.entered.lock().unwrap().len(),
                    1,
                    "never re-published"
                );
                assert_eq!(refusing.reconciles.load(AtomicOrdering::SeqCst), 0);
                assert_eq!(refusing.store_commits(), 0, "nothing written");
                assert!(refusing.markers_of(job.commit_id).is_empty());
                assert_eq!(refusing.published_rows(), (0, 0, 0), "the head untouched");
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
                // S6.22 slice A: a TSO taken before the permit; the PUT's order stamp is its permit view's own, later
                let before = nv_stx_cp_019_tikv_metadata::test_doubles::mem_tso();
                match bed_view::block(put.permit_early(
                    &fx.s,
                    &reads,
                    lb_service().admission,
                    &permit_abc(),
                    audit_ok(),
                    fx.at(3),
                )) {
                    Early::Acked(c, job) => {
                        assert_eq!(committed_put(&c).etag, pv("etag-abc"));
                        assert!(
                            job.committed_at_ns > super::route_put::tso_ns(before),
                            "ordered after a TSO taken before its permit"
                        );
                        assert_eq!(job.ready.receipts().len(), 1);
                        assert_eq!(job.commit_id, put.commit_id());
                    }
                    other => panic!("not answered: {other:?}"),
                }
                assert_eq!(put.state(), PutState::Committed);
            }

            /// S4.32 S5 part 3 (item 1, nv-stx5's slice G MED): a BOUND write (C3/D2) re-reads its bucket's versioning
            /// at COMMIT time, from the permit view its guards are decided in, never from the W1 view's held state.
            /// - DENY: the W1 view held the bucket unversioned (G's W1 decision lets it keep one-sync: gate open, 3
            ///   holders, at policy, `versioned` false) but the permit view at commit reads Enabled (and Suspended):
            ///   `Early::BoundVersioned`, nothing answered and nothing prepared, so the PUT takes two-sync; the reason
            ///   is counted apart.
            /// - ALLOW: unversioned at both reads: the bound write keeps G's one-sync path (answered early).
            /// - PRESERVE: an UNBOUND write into the Enabled bucket keeps S6.24's one-sync answer.
            #[test]
            fn s432_s5_a_bound_write_rereads_versioning_at_commit() {
                use crate::exec::bench_ack::{AckModeEffect, ack_mode_effect};
                use nv_stx_metadata::catalog::AckMode;
                use nv_stx_metadata::records::policy_state::Versioning;
                // the stale W1 view: G's decision at W1 (unversioned as held) keeps the write's own one-sync decision
                assert_eq!(
                    ack_mode_effect(AckMode::OneSyncHolders, false, true, false, 3, false, true),
                    AckModeEffect::Unchanged,
                    "harness: W1 alone would allow one-sync"
                );
                let stand_ins = bed_view::fixture();
                let run = |state: Versioning, bound: bool| {
                    let reads = ExecReads::new(
                        bed_view::store_versioned(BucketState::Active, state as i32),
                        &stand_ins,
                    );
                    let mut fx = Fx::std();
                    let store = MemStore::default();
                    let mut put = open(&mut fx, &store, 3);
                    send(&fx, &mut put, b"abc");
                    put.set_bound_copies(bound);
                    assert!(put.early_eligible(), "harness: {state:?} eligible");
                    let early = bed_view::block(put.permit_early(
                        &fx.s,
                        &reads,
                        lb_service().admission,
                        &permit_abc(),
                        audit_ok(),
                        fx.at(3),
                    ));
                    (early, put.state())
                };
                for state in [Versioning::Enabled, Versioning::Suspended] {
                    let (early, st) = run(state, true);
                    assert!(
                        matches!(early, Early::BoundVersioned),
                        "{state:?} at commit: two-sync, {early:?}"
                    );
                    assert_ne!(st, PutState::Committed, "{state:?}: nothing answered");
                }
                let (early, st) = run(Versioning::Unversioned, true);
                assert!(
                    matches!(early, Early::Acked(..)),
                    "unversioned at both: G's one-sync path, {early:?}"
                );
                assert_eq!(st, PutState::Committed);
                let (early, _) = run(Versioning::Enabled, false);
                assert!(
                    matches!(early, Early::Acked(..)),
                    "an unbound write keeps S6.24's one-sync: {early:?}"
                );
                // counted as its own reason, apart from G's W1 Versioned count
                let ack = crate::exec::bench_ack::BenchAck::default();
                ack.bound_versioned_at_commit();
                assert_eq!(
                    (
                        ack.bound_versioned_at_commit_count(),
                        ack.versioned_holders_two_sync_count()
                    ),
                    (1, 0)
                );
            }

            /// S6.22 slice A, DENY (XO): a PUT whose permit view took no TSO of its own is refused retryable
            /// (`AuthorityUnavailable`, `MD_AUTHORITY_UNAVAILABLE`), never answered and never stamped from a clock; and
            /// with option (A) configured a two-sync PUT or Complete with no TSO gets no commit time (`commit_time`
            /// answers `MD_AUTHORITY_UNAVAILABLE`: refused, never the wall clock). PRESERVE: the same PUT over a store that takes a TSO is answered
            /// early (`a_precondition_put_is_never_answered_early`), and with option (A) off the commit time is
            /// answered as before.
            #[test]
            fn a_put_with_no_tso_is_refused_retryable_and_never_stamped_from_the_wall_clock() {
                let stand_ins = bed_view::fixture();
                let mut store = bed_view::store(BucketState::Active);
                store.set_no_tso(true);
                let reads = ExecReads::new(store, &stand_ins);
                let mut fx = Fx::std();
                let data = MemStore::default();
                let mut put = open(&mut fx, &data, 3);
                send(&fx, &mut put, b"abc");
                assert!(put.early_eligible(), "harness: the stream is eligible");
                match bed_view::block(put.permit_early(
                    &fx.s,
                    &reads,
                    lb_service().admission,
                    &permit_abc(),
                    audit_ok(),
                    fx.at(3),
                )) {
                    Early::Answer(PutAnswer::Refused(r)) => {
                        assert_eq!(r.status, RpcStatus::AuthorityUnavailable);
                        assert_eq!(r.error.code(), nv_stx_errors::md::MD_AUTHORITY_UNAVAILABLE);
                    }
                    other => panic!("answered with no TSO: {other:?}"),
                }
                assert_ne!(put.state(), PutState::Committed);
                let rt = tokio::runtime::Runtime::new().unwrap();
                let scope = put.read_scope().0;
                let bed = crate::stamp::tests::ANY;
                assert_eq!(
                    super::route_put::commit_time(&reads, rt.handle(), &scope, true, bed),
                    Err(nv_stx_errors::md::MD_AUTHORITY_UNAVAILABLE),
                    "option (A) configured: no TSO, no commit time"
                );
                assert!(
                    super::route_put::commit_time(&reads, rt.handle(), &scope, false, bed).is_ok(),
                    "option (A) off: the commit time as before"
                );
            }

            /// q87 MP1 ALLOW: with one-sync on, an UploadPart whose upload the view finds `Initiated` holds its one
            /// record and is answered `PartStaged` before its commit, its part generation its view's TSO stamp (the
            /// order its background commit is ruled by), with a job naming its upload and part.
            #[test]
            fn mp1_a_one_sync_part_is_answered_part_staged_at_its_order_stamp() {
                use nv_stx_metadata::records::multipart::UploadState;
                let stand_ins = bed_view::fixture();
                let mut store = bed_view::store(BucketState::Active);
                bed_view::with_upload(&mut store, UploadState::Initiated, 0);
                let reads = ExecReads::new(store, &stand_ins);
                let mut fx = Fx::std();
                let data = MemStore::default();
                let mut put = open_part(&mut fx, &data);
                assert!(
                    put.defer_for_bench(false, false),
                    "the part's one record is held"
                );
                send(&fx, &mut put, b"abc");
                assert!(put.early_eligible());
                let before = nv_stx_cp_019_tikv_metadata::test_doubles::mem_tso();
                match bed_view::block(put.permit_early(
                    &fx.s,
                    &reads,
                    lb_service().admission,
                    &part_permit(2),
                    audit_ok(),
                    fx.at(3),
                )) {
                    Early::Acked(c, job) => {
                        let Some(px::outcome::Kind::PartStaged(s)) =
                            c.outcome.as_ref().and_then(|o| o.kind.as_ref())
                        else {
                            panic!("not PartStaged: {c:?}");
                        };
                        assert_eq!(s.part_number, 2);
                        assert_eq!(s.part_generation, job.committed_at_ns as u64);
                        assert!(job.committed_at_ns > super::route_put::tso_ns(before));
                        let part = job.part.as_ref().expect("a part job");
                        assert_eq!(part.upload_id.as_bytes(), &raw(UPLOAD));
                        assert_eq!(part.part_number, 2);
                        assert_eq!(job.ready.receipts().len(), 1);
                    }
                    other => panic!("not answered: {other:?}"),
                }
                assert_eq!(put.state(), PutState::Committed);
            }

            /// q87 MP1 DENY: a part whose upload the view finds absent or aborted is never answered early: it takes
            /// two-sync (`Early::Normal`), whose commit refuses it as before. PRESERVE (one-sync off): a part that was not held is not eligible, so the two-sync path
            /// (`pilot_part_commits_through_commit_part_and_answers_part_staged`) is unchanged.
            #[test]
            fn mp1_a_part_without_its_initiated_upload_is_never_answered_early() {
                use nv_stx_metadata::records::multipart::UploadState;
                let stand_ins = bed_view::fixture();
                for state in [None, Some(UploadState::Aborted)] {
                    let mut store = bed_view::store(BucketState::Active);
                    if let Some(state) = state {
                        bed_view::with_upload(&mut store, state, 0);
                    }
                    let reads = ExecReads::new(store, &stand_ins);
                    let mut fx = Fx::std();
                    let data = MemStore::default();
                    let mut put = open_part(&mut fx, &data);
                    assert!(put.defer_for_bench(false, false));
                    send(&fx, &mut put, b"abc");
                    let p = part_permit(2);
                    let early = bed_view::block(put.permit_early(
                        &fx.s,
                        &reads,
                        lb_service().admission,
                        &p,
                        audit_ok(),
                        fx.at(3),
                    ));
                    assert!(matches!(early, Early::Normal), "{state:?}: {early:?}");
                    assert_ne!(put.state(), PutState::Committed);
                }
                let mut fx = Fx::std();
                let data = MemStore::default();
                let mut put = open_part(&mut fx, &data);
                send(&fx, &mut put, b"abc");
                assert!(!put.early_eligible(), "one-sync off: a part is never early");
            }

            /// q79 C8b DENY: with `object_meta_one_sync_chained` off (explicitly; on by default since C10) an UploadPart
            /// of more than one page (40 16-byte records) is admitted as C7's paged two-sync part and never held as a
            /// chain, nothing written at accept. ALLOW: with it
            /// on, the same part is held as a chain (3 chunks) and answered `PartStaged` one-sync: its carrier's
            /// OBJECT_META is v6 with the part section, and its job carries the part, the chain's admit identities and a
            /// staged event ID (so its background commit stages the chain's chunk commits as the part's leaves, kind 9).
            #[test]
            fn c8b_a_part_over_one_page_is_held_as_a_chain_only_with_the_chained_key() {
                use nv_stx_format::object_meta::ObjectMetaV1;
                use nv_stx_metadata::records::multipart::UploadState;
                const LEN: usize = 640;
                let body: Vec<u8> = (0..LEN).map(|i| (i * 131 % 251) as u8).collect();
                let sha = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &body)
                    .as_ref()
                    .to_vec();
                let limits = EngineLimits {
                    record_size: 16,
                    ..RECORD_PATH
                };
                let stand_ins = bed_view::fixture();
                let mut store = bed_view::store(BucketState::Active);
                bed_view::with_upload(&mut store, UploadState::Initiated, 0);
                let reads = ExecReads::new(store, &stand_ins);
                let admit = |fx: &mut Fx| {
                    let g = reserve_write(fx, A, 1);
                    admitted(fx.admit(
                        &part_with(A, "token-part-stage-a", Some(LEN as u64), g),
                        fx.at(1),
                    ))
                };
                // DENY: the key off, the part is admitted (C7's paged two-sync part) but never held as a chain
                let mut fx = Fx::std();
                let data = MemStore::default();
                let a = admit(&mut fx);
                let mut put = PutExec::accept(
                    &fx.s,
                    a,
                    &data,
                    store_scope(),
                    lb_peer(),
                    Timeouts::default(),
                    &limits,
                    Seq(0xC1),
                    fx.at(1),
                )
                .unwrap();
                assert!(
                    !put.defer_for_bench(false, false),
                    "not held with the key off"
                );
                assert!(data.written.lock().unwrap().is_empty(), "nothing written");
                // ALLOW: the key on
                let mut fx = Fx::std();
                let data = MemStore::default();
                let a = admit(&mut fx);
                let mut put = PutExec::accept(
                    &fx.s,
                    a,
                    &data,
                    store_scope(),
                    lb_peer(),
                    Timeouts::default(),
                    &limits,
                    Seq(0xC1),
                    fx.at(1),
                )
                .unwrap();
                assert!(put.defer_for_bench(false, true), "held as a chain");
                send_windows(&fx, &mut put, &[&body]);
                assert!(put.early_eligible());
                let mut p = permit(LEN as u64, sha, vec![0x3D; 16], Vec::new());
                p.target = Some(px::PermitTarget {
                    kind: Some(px::permit_target::Kind::Part(px::PermitPart {
                        commit_id: vec![0xC1; 16],
                        upload_id: raw(UPLOAD).to_vec(),
                        part_number: 2,
                        generation: raw(GEN).to_vec(),
                    })),
                });
                sign_permit(&mut p, &permit_key()).unwrap();
                match bed_view::block(put.permit_early(
                    &fx.s,
                    &reads,
                    lb_service().admission,
                    &p,
                    audit_ok(),
                    fx.at(3),
                )) {
                    Early::Acked(c, job) => {
                        assert!(
                            matches!(
                                c.outcome.as_ref().and_then(|o| o.kind.as_ref()),
                                Some(px::outcome::Kind::PartStaged(_))
                            ),
                            "{c:?}"
                        );
                        let part = job.part.as_ref().expect("a part job");
                        assert_eq!(part.part_number, 2);
                        assert_eq!(job.chunks.len(), 3, "the chain's admit identities");
                        assert!(job.staged_event_id.is_some(), "a staged event ID");
                        assert_eq!(job.ready.receipts().len(), 40);
                    }
                    other => panic!("not answered: {other:?}"),
                }
                assert_eq!(
                    data.written.lock().unwrap().len(),
                    40,
                    "every record written"
                );
                let metas = data.metas.lock().unwrap().clone();
                assert_eq!(metas.len(), 1, "one carrier");
                let m = ObjectMetaV1::decode(&metas[0].1).unwrap();
                assert_eq!(m.chain.expect("a v6 carrier").chunks, 3);
                assert_eq!(m.part.expect("the part section").part_number, 2);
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
    /// S5.12 step 2b: each part commit's `staged.writer` (the holding it commits under; `None`: token-less).
    writers: RefCell<Vec<Option<nv_stx_object_io::pipeline::publication::HeldWriter>>>,
}

/// One part commit the double saw: upload, part number, commit, generation and ETag.
type PartSeen = (UploadId, u16, CommitId, InternalGenerationId, Vec<u8>);

impl PartPub {
    fn new(answer: Result<u64, ErrorCode>) -> Self {
        Self {
            answer,
            ambiguous: false,
            parts: RefCell::new(Vec::new()),
            writers: RefCell::new(Vec::new()),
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
        self.writers.borrow_mut().push(req.staged.writer);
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

/// S5.12 step 2b (SEAM-06 §3.9): the holder's part. ALLOW: a part presenting the holder's token under its io fingerprint
/// (PartTarget field 8) is admitted with the proof; with the writer the handler opens from it (`open_writer`, set here
/// as the PUT test sets it: the open is `put_lock::the_opened_token_names_its_fence_and_the_requesting_owner`), the part
/// is never answered early and commits through `commit_part` with that holding in `staged.writer`, which object-io
/// admits only under that exact holding. PRESERVE: a token-less part commits with none.
#[cfg(feature = "bed-config-source")]
#[test]
fn a_holders_part_is_never_early_and_commits_under_its_lock() {
    use nv_stx_object_io::pipeline::publication::HeldWriter;
    use nv_stx_types::generation::{FencingCounter, NamespaceEpoch, WriterFenceRef};
    let held = HeldWriter {
        fence: WriterFenceRef {
            identity_digest: [0x1D; 32],
            fencing_counter: FencingCounter::new(4).unwrap(),
            session: nv_stx_types::id::LockSessionId::from_bytes([0x5E; 16]).unwrap(),
            namespace_epoch: NamespaceEpoch::new(1).unwrap(),
        },
        owner: nv_stx_types::id::PrincipalId::from_bytes(raw(0x08)).unwrap(),
    };
    let mut fx = Fx::std();
    let store = MemStore::default();
    let g = reserve_write(&mut fx, A, 1);
    let mut env = part_with(A, "token-part-stage-a-io-fp", Some(3), g);
    match env.body.as_mut() {
        Some(Body::Dispatch(d)) => match d.target.as_mut().and_then(|t| t.kind.as_mut()) {
            Some(px::target_identity::Kind::Part(t)) => t.lock_token = v("put-lock-token"),
            _ => unreachable!("part_with targets a part"),
        },
        _ => unreachable!("part_with builds a Dispatch"),
    }
    let mut a = admitted(fx.admit(&env, fx.at(1)));
    assert!(a.lock.is_some(), "harness: the fingerprints match");
    a.writer = Some(held);
    let mut put = accept(&fx, a, &store, Seq(0xC1));
    send(&fx, &mut put, b"abc");
    assert!(!put.early_eligible(), "the holder's part is two-sync");
    let pb = PartPub::new(Ok(2));
    completed(run_part(&fx, &mut put, &part_permit(2), &pb));
    assert_eq!(*pb.writers.borrow(), vec![Some(held)]);

    // PRESERVE: the token-less part
    let mut fx = Fx::std();
    let store = MemStore::default();
    let mut put = open_part(&mut fx, &store);
    send(&fx, &mut put, b"abc");
    let pb = PartPub::new(Ok(2));
    completed(run_part(&fx, &mut put, &part_permit(2), &pb));
    assert_eq!(*pb.writers.borrow(), vec![None]);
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

    /// DENY: a PUT with a bound pre-publish gate is never answered before its publication (the early job runs no
    /// gate): it is not eligible, `permit_early` refuses it, and the gate was not asked. ALLOW: its ungated twin is
    /// eligible (SEAM-16 INV-EXT-18, SEAM-05 INV-IO-01).
    #[test]
    fn a_pre_published_put_is_never_answered_early() {
        use crate::exec::bed_authority::ExecReads;
        use crate::exec::put::Early;
        use crate::exec::tests::bed_view;
        use nv_stx_metadata::records::policy_state::BucketState;
        let stand_ins = bed_view::fixture();
        let reads = ExecReads::new(bed_view::store(BucketState::Active), &stand_ins);
        let mut fx = Fx::std();
        let store = MemStore::default();
        let mut put = open(&mut fx, &store, 3);
        send(&fx, &mut put, b"abc");
        assert!(
            put.early_eligible(),
            "ALLOW: the ungated stream is eligible"
        );
        let gate = Arc::new(Gate(publish(&[]), Mutex::new(Vec::new())));
        put.set_pre_publish(Some(PrePublishGate {
            gate: gate.clone(),
            package: [0x5A; 32],
            optional: false,
            receipts: None,
        }));
        assert!(!put.early_eligible(), "DENY: a gated PUT is not eligible");
        let early = bed_view::block(put.permit_early(
            &fx.s,
            &reads,
            lb_service().admission,
            &permit_abc(),
            audit_ok(),
            fx.at(3),
        ));
        assert!(
            matches!(early, Early::Answer(PutAnswer::Refused(_))),
            "{early:?}"
        );
        assert!(gate.1.lock().unwrap().is_empty(), "the gate was not asked");
    }

    /// S3.7 task 4b (`ext.hook.denied` via S1): DENY: a whole PUT the W5 pre-publish gate vetoes hands exactly one
    /// `object.pre-publish` refusal to the audit sink (the code it answers with) and publishes nothing. ALLOW: a PUT
    /// the gate publishes hands nothing over.
    #[test]
    fn s37_4b_a_vetoed_put_hands_one_pre_publish_denial_over_and_a_published_one_none() {
        use crate::exec::hook_denied::{DenialSink, Recorded};
        let one = |answer: Result<PrePublishOutcome, ExtError>| {
            let mut fx = Fx::std();
            let store = MemStore::default();
            let mut put = open(&mut fx, &store, 3);
            let rec = Arc::new(Recorded::default());
            put.set_pre_publish(Some(PrePublishGate {
                gate: Arc::new(Gate(answer, Mutex::new(Vec::new()))),
                package: [0x5A; 32],
                optional: false,
                receipts: None,
            }));
            put.set_hook_audit(Some(rec.clone() as Arc<dyn DenialSink>));
            send(&fx, &mut put, b"abc");
            let publisher = Pub::new(Then::Commit);
            let a = run(&fx, &mut put, &permit_abc(), &publisher);
            if matches!(a, PutAnswer::Refused(_)) {
                nothing_published(&put, &publisher);
            }
            let got = rec.0.lock().unwrap().clone();
            (a, got)
        };
        let (a, got) = one(Ok(PrePublishOutcome::Deny {
            reason: nv_stx_extension_api::hooks::BoundedReason::new("no"),
        }));
        assert!(matches!(a, PutAnswer::Refused(_)), "{a:?}");
        assert_eq!(got.len(), 1, "one veto, one hand-over");
        assert_eq!(
            (got[0].hook, got[0].code),
            ("object.pre-publish", "EXT_HOOK_DENIED")
        );
        let (a, got) = one(publish(&[]));
        assert!(!matches!(a, PutAnswer::Refused(_)), "{a:?}");
        assert!(got.is_empty(), "nothing for a published PUT");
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

// =====================================================================================================================
// WP-D2-08 slice 2 (S3.8): the reference plugin CP-007's object.pre-publish gate at W5 on a real PUT
// =====================================================================================================================

#[cfg(feature = "dev-worker")]
mod cp007_pre_publish {
    use nv_stx_errors::ext;

    use super::*;
    use crate::exec::pre_publish::PrePublishGate;

    /// User metadata as (name, value) bytes.
    type Metadata = Vec<(Vec<u8>, Vec<u8>)>;

    /// One PUT of "abc" (`text/csv`, user metadata `md`) through `PutExec` with `gate` as its pre-publish gate (`None`:
    /// no pre-publish gate bound): `Ok` is the user metadata of the one publication (what the version's commit writes),
    /// `Err` the refusal's status and code, after checking that the refusal is W5's and that nothing was published.
    fn put(
        gate: Option<&PrePublishGate>,
        md: &[(&str, &str)],
    ) -> Result<Metadata, (RpcStatus, ErrorCode)> {
        put_through(gate, md, None)
    }

    /// [`put`]; with `admit_first`, the same PUT's `put.admit` runs first on `gate`'s dispatcher under the admitted
    /// context, as the PutObject arm runs it, must admit the PUT, and is followed by the call `admit_first` (S3.7).
    /// `admit_first` needs a bound `gate` (its dispatcher).
    fn put_through(
        gate: Option<&PrePublishGate>,
        md: &[(&str, &str)],
        admit_first: Option<&dyn Fn()>,
    ) -> Result<Metadata, (RpcStatus, ErrorCode)> {
        let mut fx = Fx::std();
        let store = MemStore::default();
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
        t.content_type = b"text/csv".to_vec();
        t.user_metadata = md
            .iter()
            .map(|(name, value)| px::UserMetadataEntry {
                name: name.as_bytes().to_vec(),
                value: value.as_bytes().to_vec(),
            })
            .collect();
        let target = t.clone();
        let a = admitted(fx.admit(&env, fx.at(1)));
        if let Some(after) = admit_first {
            let gate = gate.expect("harness: admit_first needs a bound gate (its dispatcher)");
            assert_eq!(
                crate::exec::put_admit::run(
                    &*gate.gate,
                    Some(gate.package),
                    false,
                    &a.ctx,
                    &target
                ),
                Ok(()),
                "put.admit refused the PUT"
            );
            after();
        }
        let mut put = accept(&fx, a, &store, Seq(0xC1));
        put.set_pre_publish(gate.cloned());
        send(&fx, &mut put, b"abc");
        let publisher = Pub::new(Then::Commit);
        match run(&fx, &mut put, &permit_abc(), &publisher) {
            PutAnswer::Completed(c) => {
                assert_eq!(
                    committed_put(&c).commit_id,
                    put.commit_id().as_bytes().to_vec()
                );
                let seen = publisher.seen.borrow();
                assert_eq!(seen.len(), 1, "published once");
                Ok(seen[0].metadata.user_metadata.clone())
            }
            PutAnswer::Refused(r) => {
                assert_eq!(r.check, PutCheck::PrePublish, "{r:?}");
                nothing_published(&put, &publisher);
                Err((r.status, r.error.code()))
            }
            other => panic!("neither Completed nor Refused: {other:?}"),
        }
    }

    /// S3.7 (the XO's MAJOR on #2582 MED-1): `ext.worker.kill@object.pre-publish` on the PUT's key, on the
    /// `[dev_worker]` route with the real CP-007 worker answering both hooks of each PUT:
    /// - the PUT's `put.admit` is untouched: it admits the PUT, on the worker that is then asked its pre-publish;
    /// - its `object.pre-publish` is killed mid-call: `EXT_WORKER_CRASHED` at W5, nothing published, the worker gone;
    /// - the next PUT is served by a fresh worker (its `put.admit` admits; its pre-publish is killed again);
    /// - PRESERVE: a kill armed on another hook leaves a full PUT alone, and `put.admit` alone on the armed key is
    ///   admitted on one worker.
    ///
    /// Local development launch, never isolation evidence (SEAM-16 §3.21).
    #[cfg(feature = "dev-failpoints")]
    #[test]
    fn s37_a_pre_publish_qualified_kill_leaves_put_admit_alone_and_fires_at_pre_publish() {
        use nv_stx_extension::supervisor::{LocalDevLauncher, SupervisedGate, WorkerKey};
        let (exe, digest) = crate::exec::tests::put_admit_gate::build_cp007();
        let scratch =
            std::env::temp_dir().join(format!("nvstx-storage-s37-pp-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&scratch);
        std::fs::create_dir(&scratch).unwrap();
        let valid = [
            ("classification", "internal"),
            ("dataset-id", "ds-7"),
            ("record-count", "42"),
        ];
        let gate_with = |spec: &str| {
            Arc::new(
                crate::exec::failpoint::ExtArms::parse(spec).apply(SupervisedGate::new(
                    LocalDevLauncher::new(exe.clone(), scratch.clone()).unwrap(),
                    WorkerKey {
                        binding: crate::exec::put_admit::DEV_WORKER_BINDING,
                        generation: 1,
                        digest,
                        namespace: None,
                    },
                )),
            )
        };
        let pp = |s: &Arc<SupervisedGate<LocalDevLauncher>>| PrePublishGate {
            gate: s.clone(),
            package: digest,
            optional: false,
            receipts: None,
        };
        // PRESERVE: a kill armed on another hook (put.inspect, never dispatched here) leaves a full PUT alone
        let other = gate_with("ext.worker.kill@put.inspect=k");
        let mut want = pairs(&valid);
        want.push((b"x-nvstx-plugin-dev-schema-version".to_vec(), b"1".to_vec()));
        assert_eq!(
            put_through(Some(&pp(&other)), &valid, Some(&|| ())),
            Ok(want)
        );
        drop(other);
        // the fixture's object key is `k`: arm the kill on its pre-publish only
        let s = gate_with("ext.worker.kill@object.pre-publish=k");
        let gate = pp(&s);
        let pid = || s.supervisor().worker_pid();
        let seen = std::cell::RefCell::new(Vec::new());
        let record = || seen.borrow_mut().push(pid());
        // two armed PUTs: each put.admit admits (and is recorded), each pre-publish is killed with nothing published
        for _ in 0..2 {
            assert_eq!(
                put_through(Some(&gate), &valid, Some(&record)),
                Err((RpcStatus::Failed, ext::EXT_WORKER_CRASHED))
            );
            assert_eq!(pid(), None, "the killed worker was kept");
        }
        let seen = seen.into_inner();
        let [Some(pid1), Some(pid2)] = seen[..] else {
            panic!("put.admit ran on no worker: {seen:?}")
        };
        // a fresh worker served the second PUT's put.admit; the first one's was killed at its pre-publish
        assert_ne!(pid1, pid2);
        for p in [pid1, pid2] {
            assert!(
                !std::path::Path::new(&format!("/proc/{p}")).exists(),
                "the killed worker {p} is still there"
            );
        }
        // PRESERVE: put.admit alone on the armed key is admitted, twice on one fresh worker, never killed
        let ctx = crate::exec::tests::put_admit_gate::put_ctx();
        let t = px::PutTarget {
            content_type: b"text/csv".to_vec(),
            user_metadata: valid
                .iter()
                .map(|(n, v)| px::UserMetadataEntry {
                    name: n.as_bytes().to_vec(),
                    value: v.as_bytes().to_vec(),
                })
                .collect(),
            ..px::PutTarget::default()
        };
        assert_eq!(
            crate::exec::put_admit::run(&*gate.gate, Some(digest), false, &ctx, &t),
            Ok(())
        );
        let pid3 = pid().expect("a fresh worker serves put.admit on the armed key");
        assert!(pid3 != pid1 && pid3 != pid2);
        assert_eq!(
            crate::exec::put_admit::run(&*gate.gate, Some(digest), false, &ctx, &t),
            Ok(())
        );
        assert_eq!(
            pid(),
            Some(pid3),
            "put.admit on the armed key replaced the worker"
        );
        drop(gate);
        drop(s);
        let _ = std::fs::remove_dir_all(scratch);
    }

    fn pairs(md: &[(&str, &str)]) -> Metadata {
        md.iter()
            .map(|(n, v)| (n.as_bytes().to_vec(), v.as_bytes().to_vec()))
            .collect()
    }

    /// WP-D2-08 slice 2 (S3.8): the checked-in `plugins/cp-007-validator`, built from the nested `plugins/` workspace
    /// with its committed lock, answers `object.pre-publish` for a PutObject's exact candidate at W5, and storage's
    /// recheck, prefix and refusal mapping (`exec/pre_publish.rs`) turn its answer into the publication.
    /// - ALLOW: metadata that matches CP-007's schema publishes once, carrying the request's own metadata plus the
    ///   proposal stored as `x-nvstx-plugin-dev-schema-version: 1`, in name order.
    /// - DENY: a missing required key, a non-integer `record-count` and a `classification` outside its enum are each
    ///   CP-007's veto at pre-publish (`EXT_HOOK_DENIED`), with nothing published. On a full PUT `put.admit` refuses
    ///   the same metadata first (the same schema); W5 is driven here without it, so the veto is pre-publish's own.
    /// - ALLOW after a veto: the same worker still serves.
    ///
    /// Local development launch, never isolation evidence (SEAM-16 §3.21).
    #[test]
    fn s3_8_cp007_pre_publish_proposes_schema_version_or_denies_with_nothing_published() {
        let (exe, digest) = crate::exec::tests::put_admit_gate::build_cp007();
        let scratch =
            std::env::temp_dir().join(format!("nvstx-storage-s3-8-pp-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&scratch);
        std::fs::create_dir(&scratch).unwrap();
        // storage's own `[dev_worker]` route: the supervised gate serve.rs installs for `pre_publish = true`
        let worker = crate::exec::put_admit::supervised_gate(&crate::config::DevWorkerConfig {
            exe,
            scratch: scratch.clone(),
            release_digest: digest,
            slot: None,
            committed: false,
            capabilities: Vec::new(),
            webhooks: None,
            pre_publish: true,
            get_admit: false,
            put_inspect: false,
            output_grant: None,
        })
        .unwrap_or_else(|e| panic!("harness: the launcher thread did not start (NO DATA): {e}"));
        let gate = PrePublishGate {
            gate: worker,
            package: digest,
            optional: false,
            receipts: None,
        };
        // ALLOW
        let valid = [
            ("classification", "internal"),
            ("dataset-id", "ds-7"),
            ("record-count", "42"),
        ];
        let mut want = pairs(&valid);
        want.push((b"x-nvstx-plugin-dev-schema-version".to_vec(), b"1".to_vec()));
        assert_eq!(put(Some(&gate), &valid), Ok(want));
        // DENY: each kind of mismatch is CP-007's veto at pre-publish, and nothing is published
        for md in [
            &[("classification", "public")][..],
            &[
                ("classification", "public"),
                ("dataset-id", "ds-7"),
                ("record-count", "many"),
            ][..],
            &[("classification", "secret"), ("dataset-id", "ds-7")][..],
        ] {
            assert_eq!(
                put(Some(&gate), md),
                Err((RpcStatus::Failed, ext::EXT_HOOK_DENIED)),
                "{md:?}"
            );
        }
        // ALLOW after a veto: the worker still serves
        let again = [("classification", "restricted"), ("dataset-id", "ds-8")];
        let mut want = pairs(&again);
        want.push((b"x-nvstx-plugin-dev-schema-version".to_vec(), b"1".to_vec()));
        assert_eq!(put(Some(&gate), &again), Ok(want));
        drop(gate);
        let _ = std::fs::remove_dir_all(scratch);
    }

    /// S3.8 correlated state (WP-D2-08; SEAM-16 §3.11, the request context shared by one request's ordered hooks): the
    /// real CP-007 worker on storage's own `[dev_worker]` route, granted `state.private`. Its `put.admit` records what
    /// it admitted under the request's correlation key (the request's ID), and the same request's `object.pre-publish`
    /// checks the candidate against it.
    /// - ALLOW: a PUT through `PutExec`, its `put.admit` first under the admitted context, publishes with
    ///   `schema-version`; a candidate whose request recorded nothing (no `put.admit` ran) is judged on its own.
    /// - DENY: a candidate whose user metadata is not what the request's `put.admit` admitted, though valid on its
    ///   own, is Indeterminate (a required gate fails closed): it is not the admitted object.
    /// - Without the grant, CP-007 runs as before it had correlated state: the same mismatch publishes.
    ///
    /// Local development launch, never isolation evidence (SEAM-16 §3.21).
    #[test]
    fn s3_8_cp007_pre_publish_checks_the_candidate_against_the_requests_admission() {
        use nv_stx_extension_api::dispatch::{CandidateView, MetadataView, PrePublishOutcome};
        use nv_stx_extension_api::hooks::{GateOutcome, HookId};
        let (exe, digest) = crate::exec::tests::put_admit_gate::build_cp007();
        let gate_with = |tag: &str, capabilities: Vec<String>| {
            let scratch = std::env::temp_dir().join(format!(
                "nvstx-storage-s3-8-cs-{tag}-{}",
                std::process::id()
            ));
            let _ = std::fs::remove_dir_all(&scratch);
            std::fs::create_dir(&scratch).unwrap();
            let worker = crate::exec::put_admit::supervised_gate(&crate::config::DevWorkerConfig {
                exe: exe.clone(),
                scratch: scratch.clone(),
                release_digest: digest,
                slot: None,
                committed: false,
                capabilities,
                webhooks: None,
                pre_publish: true,
                get_admit: false,
                put_inspect: false,
                output_grant: None,
            })
            .unwrap_or_else(|e| {
                panic!("harness: the launcher thread did not start (NO DATA): {e}")
            });
            (
                PrePublishGate {
                    gate: worker,
                    package: digest,
                    optional: false,
                    receipts: None,
                },
                scratch,
            )
        };
        let admit = HookId::from_name("put.admit").unwrap();
        let pre = HookId::from_name("object.pre-publish").unwrap();
        const ADMITTED: &[(&[u8], &[u8])] =
            &[(b"classification", b"internal"), (b"dataset-id", b"ds-7")];
        const OTHER: &[(&[u8], &[u8])] =
            &[(b"classification", b"public"), (b"dataset-id", b"ds-7")];
        let candidate = |md: &'static [(&'static [u8], &'static [u8])]| CandidateView {
            bucket: b"b",
            key: b"k",
            size: 3,
            content_type: b"text/csv",
            user_metadata: md,
        };
        let d = std::time::Duration::from_secs(5);
        let (gate, scratch) = gate_with("granted", vec!["state.private".to_owned()]);
        // ALLOW: the whole PUT, put.admit first under the admitted context, then W5
        let valid = [("classification", "internal"), ("dataset-id", "ds-7")];
        let mut want = pairs(&valid);
        want.push((b"x-nvstx-plugin-dev-schema-version".to_vec(), b"1".to_vec()));
        assert_eq!(put_through(Some(&gate), &valid, Some(&|| {})), Ok(want));
        // DENY: the request admitted one candidate; another, valid on its own, is not the admitted object
        let ctx = crate::exec::tests::put_admit_gate::put_ctx();
        let view = MetadataView {
            content_type: b"text/csv",
            user_metadata: ADMITTED,
        };
        assert_eq!(
            gate.gate.metadata_gate(&ctx, admit, view, d),
            Ok(GateOutcome::Continue)
        );
        match gate.gate.pre_publish(&ctx, pre, candidate(OTHER), d) {
            Ok(PrePublishOutcome::Indeterminate { reason }) => assert!(
                reason.as_str().contains("not what put.admit admitted"),
                "{reason:?}"
            ),
            other => panic!("the mismatched candidate was answered {other:?}"),
        }
        // ALLOW: pre-publish took the request's context, so a candidate whose request recorded nothing is judged alone
        assert!(matches!(
            gate.gate.pre_publish(&ctx, pre, candidate(OTHER), d),
            Ok(PrePublishOutcome::Publish { .. })
        ));
        drop(gate);
        let _ = std::fs::remove_dir_all(scratch);
        // without the grant: no correlated state, so the same mismatch publishes (as before S3.8)
        let (gate, scratch) = gate_with("ungranted", Vec::new());
        assert_eq!(
            gate.gate.metadata_gate(&ctx, admit, view, d),
            Ok(GateOutcome::Continue)
        );
        assert!(matches!(
            gate.gate.pre_publish(&ctx, pre, candidate(OTHER), d),
            Ok(PrePublishOutcome::Publish { .. })
        ));
        drop(gate);
        let _ = std::fs::remove_dir_all(scratch);
    }

    /// WP-D2-08 slice 4 (S3.8): CP-007's optional `deny-read` feature, its `get.admit` gate, on storage's own
    /// `[dev_worker]` route with `pre_publish = true` and `get_admit = true`: one supervised worker answers both hooks,
    /// each a required gate, as serve.rs installs them (`with_pre_publish`, `with_get_admit`). A GET runs
    /// `put_admit::run_get_admit`, the GET arm's own step before `Accepted`, on the stored head of a version this test
    /// published through `PutExec`.
    /// - ALLOW: a version published through CP-007's pre-publish carries `x-nvstx-plugin-dev-schema-version: 1`, and a
    ///   GET of it is admitted.
    /// - DENY: a version published with no pre-publish gate bound has no schema-version, and a version whose stored
    ///   value is another schema version (seeded here: a client cannot write the binding's namespace, see
    ///   `a_client_put_into_the_plugin_metadata_namespace_is_refused_without_a_gate`); a GET of either is CP-007's veto
    ///   (`EXT_HOOK_DENIED`), so the GET arm answers before `Accepted`, with no byte.
    /// - ALLOW after a veto: the same worker still serves.
    ///
    /// The bytes of an admitted GET are not read here: no test harness drives the whole GET arm (`ExecHost::get`).
    /// Local development launch, never isolation evidence (SEAM-16 §3.21).
    #[test]
    fn s3_8_cp007_deny_read_admits_a_get_only_of_a_version_with_the_schema_version() {
        let (exe, digest) = crate::exec::tests::put_admit_gate::build_cp007();
        let scratch =
            std::env::temp_dir().join(format!("nvstx-storage-s3-8-dr-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&scratch);
        std::fs::create_dir(&scratch).unwrap();
        let worker = crate::exec::put_admit::supervised_gate(&crate::config::DevWorkerConfig {
            exe,
            scratch: scratch.clone(),
            release_digest: digest,
            slot: None,
            committed: false,
            capabilities: Vec::new(),
            webhooks: None,
            pre_publish: true,
            get_admit: true,
            put_inspect: false,
            output_grant: None,
        })
        .unwrap_or_else(|e| panic!("harness: the launcher thread did not start (NO DATA): {e}"));
        // as `with_pre_publish` and `with_get_admit` install the one supervised gate: required, no receipts on GET
        let pre_publish = PrePublishGate {
            gate: worker.clone(),
            package: digest,
            optional: false,
            receipts: None,
        };
        let get_admit = PrePublishGate {
            gate: worker,
            package: digest,
            optional: false,
            receipts: None,
        };
        let ctx = crate::exec::tests::put_admit_gate::put_ctx();
        let get = |user_metadata: &Metadata| {
            let head = nv_stx_object_io::pipeline::get::GetHead {
                etag: b"\"etag\"".to_vec(),
                content_type: b"text/csv".to_vec(),
                user_metadata: user_metadata.clone(),
                tag_count: 0,
                last_modified_ms: 1,
                versioned: false,
            };
            crate::exec::put_admit::run_get_admit(&get_admit, &ctx, &head)
        };
        let denied = Err((RpcStatus::Failed, ext::EXT_HOOK_DENIED));
        let valid = [("classification", "internal"), ("dataset-id", "ds-7")];
        let version = (b"x-nvstx-plugin-dev-schema-version".to_vec(), b"1".to_vec());
        // ALLOW: the version pre-publish annotated
        let annotated = put(Some(&pre_publish), &valid).expect("published");
        assert!(annotated.contains(&version), "{annotated:?}");
        assert_eq!(get(&annotated), Ok(()));
        // DENY: a version published with no pre-publish gate carries no schema-version
        let bare = put(None, &valid).expect("published");
        assert_eq!(bare, pairs(&valid), "no proposal without the gate");
        assert_eq!(get(&bare), denied);
        // DENY: another stored schema version
        let other: Metadata = annotated
            .iter()
            .map(|(n, v)| {
                let v = if *n == version.0 {
                    b"2".to_vec()
                } else {
                    v.clone()
                };
                (n.clone(), v)
            })
            .collect();
        assert_ne!(other, annotated, "harness: the value was replaced");
        assert_eq!(get(&other), denied);
        // ALLOW after a veto: the worker still serves
        assert_eq!(get(&annotated), Ok(()));
        drop((pre_publish, get_admit));
        let _ = std::fs::remove_dir_all(scratch);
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
            (
                Ok(GateOutcome::Deny {
                    reason: r(),
                    code: None,
                }),
                ext::EXT_HOOK_DENIED,
            ),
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

    /// S3.8 slice 8 (WP-D2-08 inspect-body): the real CP-007 worker on storage's own `[dev_worker]` route with
    /// `put_inspect = true`, the supervised gate serve.rs installs as the PUT's put.inspect gate, asked at W2 on a
    /// whole PutObject's first window before it is staged.
    /// - ALLOW: a body of records (one flat JSON object per line) that match CP-007's schema stages its window.
    /// - DENY: a record missing a required field, or of a wrong type, is CP-007's veto (`EXT_HOOK_DENIED`), and the PUT
    ///   is abandoned before a byte is staged.
    /// - S3.8 limits, under the binding's default settings: ALLOW a record of exactly 16 KiB (`max_record_bytes`'s
    ///   default); DENY one byte more, CP-007's `record.length` veto.
    ///
    /// Local development launch, never isolation evidence (SEAM-16 §3.21). It needs `dev-worker` too (the module is
    /// `bed-config-source` only): the bed-features build has no `[dev_worker]` route.
    #[cfg(feature = "dev-worker")]
    #[test]
    fn s3_8_cp007_inspect_body_checks_the_records_on_the_first_window() {
        let (exe, digest) = crate::exec::tests::put_admit_gate::build_cp007();
        let scratch =
            std::env::temp_dir().join(format!("nvstx-storage-s3-8-ib-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&scratch);
        std::fs::create_dir(&scratch).unwrap();
        let worker = crate::exec::put_admit::supervised_gate(&crate::config::DevWorkerConfig {
            exe,
            scratch: scratch.clone(),
            release_digest: digest,
            slot: None,
            committed: false,
            capabilities: Vec::new(),
            webhooks: None,
            pre_publish: false,
            get_admit: false,
            put_inspect: true,
            output_grant: None,
        })
        .unwrap_or_else(|e| panic!("harness: the launcher thread did not start (NO DATA): {e}"));
        let gate = PrePublishGate {
            gate: worker,
            package: digest,
            optional: false,
            receipts: None,
        };
        let window = |body: &[u8]| {
            let mut fx = Fx::std();
            let store = MemStore::default();
            // the d93 reference's [0, 1 MiB) token: the standard one binds [0, 1024), short of a 16 KiB record
            let mut put = open_crc32c_with(
                &mut fx,
                &store,
                (pv("token-put-a-range-1m"), 1 << 20),
                body.len() as u64,
                &RECORD_PATH,
            );
            put.set_put_inspect(Some(gate.clone()));
            let w = px::WindowPosted {
                seq: 0,
                logical_offset: 0,
                len: u32::try_from(body.len()).unwrap(),
                ..px::WindowPosted::default()
            };
            let r = block_on(put.window(&fx.s, &w, body, fx.at(2)));
            (r, put.state())
        };
        // ALLOW
        let good: &[u8] = b"{\"classification\":\"public\",\"dataset-id\":\"ds-7\"}\n{\"classification\":\"internal\",\"dataset-id\":\"ds-8\",\"record-count\":2}\n";
        let (r, state) = window(good);
        assert!(
            r.is_ok(),
            "a body of valid records was refused: {:?}",
            r.err().map(|r| r.error.code())
        );
        assert_ne!(state, PutState::Abandoned);
        // a record of `len` bytes (its newline not counted)
        let record = |len: usize| {
            let head = b"{\"classification\":\"public\",\"dataset-id\":\"";
            let pad = len - head.len() - 2;
            [&head[..], &vec![b'a'; pad], b"\"}\n"].concat()
        };
        let (r, state) = window(&record(16 * 1024));
        assert!(
            r.is_ok(),
            "a 16 KiB record was refused: {:?}",
            r.err().map(|r| r.error.code())
        );
        assert_ne!(state, PutState::Abandoned);
        // DENY
        let too_long = record(16 * 1024 + 1);
        for bad in [
            &b"{\"classification\":\"public\",\"dataset-id\":\"ds-7\"}\n{\"classification\":\"public\"}\n"[..],
            b"{\"classification\":\"public\",\"dataset-id\":7}\n",
            &too_long,
        ] {
            let (r, state) = window(bad);
            let Err(r) = r else {
                panic!("CP-007 let an invalid record through")
            };
            assert_eq!(
                (r.check, r.status, r.error.code()),
                (PutCheck::PutInspect, RpcStatus::Failed, ext::EXT_HOOK_DENIED)
            );
            assert_eq!(state, PutState::Abandoned);
        }
        drop(gate);
        let _ = std::fs::remove_dir_all(scratch);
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
                    code: None,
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
            code: None,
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
                    code: None,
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

    /// One one-sync UploadPart (part 2 of an `Initiated` UPLOAD, "abc", its one record held as `route_put` holds it
    /// when one-sync is on) with `gate` bound or not, taken the way `route_put` takes it: `permit_early` when
    /// `early_eligible`, else the synchronous permit. Returns whether it went early, the answer, the part commits on
    /// the synchronous port and the PUT's state.
    fn one_sync_part(gate: Option<Arc<PartGate>>) -> (bool, PutAnswer, usize, PutState) {
        use crate::exec::bed_authority::ExecReads;
        use crate::exec::put::Early;
        use crate::exec::tests::bed_view;
        use nv_stx_metadata::records::multipart::UploadState;
        use nv_stx_metadata::records::policy_state::BucketState;
        let stand_ins = bed_view::fixture();
        let mut md = bed_view::store(BucketState::Active);
        bed_view::with_upload(&mut md, UploadState::Initiated, 0);
        let reads = ExecReads::new(md, &stand_ins);
        let mut fx = Fx::std();
        let store = MemStore::default();
        let mut put = open_part(&mut fx, &store);
        assert!(
            put.defer_for_bench(false, false),
            "harness: the part's one record is held"
        );
        put.set_part_ready(gate.map(|gate| PrePublishGate {
            gate,
            package: [0x5A; 32],
            optional: false,
            receipts: None,
        }));
        send(&fx, &mut put, b"abc");
        let pb = PartPub::new(Ok(2));
        if put.early_eligible() {
            match bed_view::block(put.permit_early(
                &fx.s,
                &reads,
                lb_service().admission,
                &part_permit(2),
                audit_ok(),
                fx.at(3),
            )) {
                Early::Acked(c, _job) => {
                    let commits = pb.parts.borrow().len();
                    (true, PutAnswer::Completed(c), commits, put.state())
                }
                other => panic!("an eligible part was not answered early: {other:?}"),
            }
        } else {
            let a = run_part(&fx, &mut put, &part_permit(2), &pb);
            let commits = pb.parts.borrow().len();
            (false, a, commits, put.state())
        }
    }

    /// #1804 review finding (SEAM-16 INV-EXT-17, INV-EXT-18): the part-ready gate runs only on the synchronous path,
    /// so a one-sync part with the gate bound must never be answered `PartStaged` early. DENY: with a gate that
    /// refuses, the part is not eligible, the gate is asked once and the part is refused under `EXT_HOOK_DENIED` with
    /// no part commit. ALLOW: with a gate that continues, the part still takes the synchronous path and commits once
    /// after the gate; with no gate bound, the one-sync early path answers `PartStaged` as before.
    #[test]
    fn a_one_sync_part_with_a_part_ready_gate_is_never_answered_early() {
        let deny = Arc::new(PartGate(
            Ok(GateOutcome::Deny {
                reason: BoundedReason::new("part too small"),
                code: None,
            }),
            Mutex::new(Vec::new()),
            true,
        ));
        let (early, a, commits, state) = one_sync_part(Some(deny.clone()));
        assert!(
            !early,
            "DENY: a part-ready-gated part is never answered early"
        );
        refused(
            a,
            PutCheck::PartReady,
            RpcStatus::Failed,
            ext::EXT_HOOK_DENIED,
        );
        assert_eq!((commits, state), (0, PutState::Abandoned));
        assert_eq!(deny.1.lock().unwrap().len(), 1, "the gate was asked once");

        let allow = Arc::new(PartGate(
            Ok(GateOutcome::Continue),
            Mutex::new(Vec::new()),
            true,
        ));
        let (early, a, commits, state) = one_sync_part(Some(allow.clone()));
        assert!(!early, "a gated part takes the synchronous path");
        completed(a);
        assert_eq!((commits, state), (1, PutState::Committed));
        assert_eq!(allow.1.lock().unwrap().len(), 1, "the gate was asked once");

        let (early, a, _, state) = one_sync_part(None);
        assert!(early, "ALLOW: an ungated one-sync part is answered early");
        let c = completed(a);
        assert!(matches!(
            c.outcome.as_ref().and_then(|o| o.kind.as_ref()),
            Some(px::outcome::Kind::PartStaged(_))
        ));
        assert_eq!(state, PutState::Committed);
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
    // S3.3 task 6 (XO MAJOR on #2912 review M1): a pin above the configured generation (the bucket's head row after a
    // binding disable/enable) admits here; the gate step compares it with the head row
    // (`s33_a_dev_gate_bucket_after_a_binding_cycle_is_served_at_its_head_generation`)
    let mut fx = Fx::std();
    fx.s.set_bindings(Some(1));
    let mut env = put_env(&mut fx);
    dmut(&mut env).pins.as_mut().unwrap().binding = 2;
    admitted(fx.admit(&env, fx.at(1)));
}

/// S4.6 slice 2: the version a Committed names is SEAM-02's text (§3.4, OD-DM-02 (a)): `null` for a null version, and
/// `1` plus the generation's 26 Crockford base32 digits for a versioned one. The oracle is hand-computed: the generation
/// 0x00..01 is 25 zero digits and a `1` (128 bits in 26 five-bit digits).
#[test]
fn a_committed_version_is_seam_02_text() {
    let mut b = [0u8; 16];
    b[15] = 1;
    let g = nv_stx_types::id::InternalGenerationId::from_bytes(b).unwrap();
    assert_eq!(crate::exec::put::public_version_text(g, false), b"null");
    let want = format!("1{}1", "0".repeat(25));
    assert_eq!(
        crate::exec::put::public_version_text(g, true),
        want.as_bytes()
    );
}

/// S4.6 slice 3 (SEAM-06 §3.9, nv-stx7's ruling): the holder's PutObject. Its admission matched its token with the
/// capability's io fingerprint; once the handler opened it (`writer`, set here as `serve` sets it), the PUT is never
/// answered before its publication (no one-sync) and its publication is asked to hold exactly that lock
/// (`Guard::WriterLockHeld`). PRESERVE: the unlocked twin stays eligible and publishes with no lock (`NoWriterLock`).
#[cfg(feature = "bed-config-source")]
#[test]
fn a_locked_put_is_never_early_and_publishes_under_its_lock() {
    use nv_stx_object_io::pipeline::publication::HeldWriter;
    use nv_stx_types::generation::{FencingCounter, NamespaceEpoch, WriterFenceRef};
    let held = HeldWriter {
        fence: WriterFenceRef {
            identity_digest: [0x1D; 32],
            fencing_counter: FencingCounter::new(4).unwrap(),
            session: nv_stx_types::id::LockSessionId::from_bytes([0x5E; 16]).unwrap(),
            namespace_epoch: NamespaceEpoch::new(1).unwrap(),
        },
        owner: nv_stx_types::id::PrincipalId::from_bytes(raw(0x08)).unwrap(),
    };
    let mut fx = Fx::std();
    let store = MemStore::default();
    let g = reserve_write(&mut fx, A, 1);
    let mut env = put_with(
        A,
        &lb_put_claim(A),
        v("token-put-stage-a-io-fp"),
        GEN,
        Some(3),
        g,
    );
    match env.body.as_mut() {
        Some(Body::Dispatch(d)) => match d.target.as_mut().and_then(|t| t.kind.as_mut()) {
            Some(px::target_identity::Kind::Put(t)) => t.lock_token = v("put-lock-token"),
            _ => unreachable!("put_with targets a PUT"),
        },
        _ => unreachable!("put_with builds a Dispatch"),
    }
    set_attempt(&mut env, 1);
    let mut a = admitted(fx.admit(&env, fx.at(1)));
    assert!(a.lock.is_some(), "harness: the fingerprints match");
    a.writer = Some(held);
    let mut put = accept(&fx, a, &store, Seq(0xC1));
    send(&fx, &mut put, b"abc");
    assert!(!put.early_eligible(), "a locked PUT is two-sync");
    let publisher = Pub::new(Then::Commit);
    completed(run(&fx, &mut put, &permit_abc(), &publisher));
    assert_eq!(publisher.seen.borrow()[0].writer, Some(held));

    // PRESERVE: the unlocked PUT
    let mut fx = Fx::std();
    let store = MemStore::default();
    let mut put = open(&mut fx, &store, 3);
    send(&fx, &mut put, b"abc");
    assert!(put.early_eligible());
    let publisher = Pub::new(Then::Commit);
    completed(run(&fx, &mut put, &permit_abc(), &publisher));
    assert_eq!(publisher.seen.borrow()[0].writer, None);
}

/// P3b-2 S2 (XO ruling, 10 November 2026: background loops never stamp without the synced kernel clock). DENY: a
/// reclaimer timed by the kernel clock while it is unsynchronised skips its pass: no handoff is consumed, no sweep is
/// planned (the namespace it noted is never visited), nothing is retired or unlinked. ALLOW: the same reclaimer with a
/// synchronised reading runs the pass and visits the namespace. (The tick thread of a product host: P3b-2 S4/S5.)
#[cfg(feature = "data-path")]
#[test]
fn background_tick_skips_without_a_synced_stamp() {
    use crate::exec::audit_sealer::run_tests::{Mem, block_on, ctx};
    use crate::exec::reclaim::{ReclaimRun, Reclaimer};
    use crate::stamp::{StampClock, tests as clock};
    let (md, store) = (Mem::default(), MemStore::default());
    for (read, visits) in [
        (clock::unsync_status as crate::stamp::ReadKernelClock, false),
        (clock::synced, true),
    ] {
        let r = Reclaimer::new(Duration::from_secs(3600), StampClock::Synced { read });
        r.note(&ctx(), [0x5A; 16]);
        let visited = std::cell::Cell::new(0);
        let run = block_on(r.run_once(&md, &store, |_, _| {
            visited.set(visited.get() + 1);
            Vec::new()
        }));
        assert_eq!(run, ReclaimRun::default(), "nothing retired or unlinked");
        assert_eq!(
            visited.get() > 0,
            visits,
            "the noted namespace's sweep visits"
        );
    }
}

/// S4.3 C2 (SEAM-03 ruling R-S43C1-c): the G and D storage hands object-io's publication guard are the KMS's own
/// retirement numbers (`nv_stx_kms_client::retire`, which the KMS's RetireKey gate reads), and, as a second oracle,
/// the ruling's literal values (G = 3 600 s, D = 30 s); a body with no lease deadline gets no guard.
#[test]
fn s43c2_storage_passes_the_retire_g_and_d_to_the_publication_guard() {
    use nv_stx_kms_client::retire;
    use nv_stx_object_io::pipeline::lease_guard::PublicationTiming;
    let g = super::super::put::lease_guard(Some(7)).expect("a deadline is guarded");
    assert_eq!(
        g.timing(),
        PublicationTiming {
            grace_ms: retire::PUBLISH_GRACE_MS,
            commit_max_ms: retire::PUBLICATION_COMMIT_MAX_MS,
        }
    );
    assert_eq!(
        (g.timing().grace_ms, g.timing().commit_max_ms),
        (3_600_000, 30_000)
    );
    assert_eq!(g.oldest_deadline_ns(), 7);
    assert!(super::super::put::lease_guard(None).is_none());
    // the guard's clock is CLOCK_BOOTTIME: it never runs backwards and is past boot
    use nv_stx_locks::time::MonotonicClock;
    let c = super::super::put::LeaseClock;
    let (a, b) = (c.boottime_ns(), c.boottime_ns());
    assert!(a > 0 && b >= a);
}
