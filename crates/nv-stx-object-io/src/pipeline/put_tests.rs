//! X5-b2 PUT session tests (`PLANS/implementation/notes/D36-X5-b2-publication-plan.md` §6). The store double records
//! every write and returns a receipt per record. Digest oracles are literals from outside the product: the FIPS 180-2
//! known answers and Python `hashlib` digests of the generated bodies, never a value aws-lc-rs computes in the test.
//! PRESERVE: windows of any size become the planned records, the bytes stored equal the body, the engine's SHA-256
//! equals the known answers, a matching permit yields a verdict carrying the engine's own values, and end to end the
//! session's receipts publish under the `PutRequest`'s generation. DENY: a foreign store scope, a selected transform or
//! a confidential profile write nothing; an over-length or short body and a store error end the session; a permit
//! whose length or digest differs yields no verdict and so no version (D11a); a failed commit gives no outcome.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use super::*;

use std::sync::{Arc, Mutex};

use nv_stx_encoded_store::store::{
    EncodedRecord, ReadRequest, StoredRange, VerifiedBlocks, WriteIo,
};
use nv_stx_errors::io;
use nv_stx_format::desc::{FlushProfile, Qualification};
use nv_stx_format::locator::RecordLocatorV1;
use nv_stx_format::record::RecordHeaderV1;
use nv_stx_metadata::authority::ObjectVersionKey;
use nv_stx_metadata::records::publication::{ObjectHead, ObjectVersion};
use nv_stx_types::ArtifactDigest;
use nv_stx_types::context::{BucketContext, PayloadSuite};
use nv_stx_types::id::{
    AllocationId, BucketId, InternalGenerationId, ManifestId, NamespaceId, NodeId, PackageId,
    ReleaseId, ScopedCapabilityId, TenantId,
};
use nv_stx_types::name::ObjectKey;
use nv_stx_types::profile::{CodecSelection, DedupSelection, ProviderRef};

use crate::pipeline::engine::{PutCondition, PutMetadata, PutRequest};
use crate::pipeline::publication::tests::{
    Mem, block_on, bucket_ctx, context, context_at, context_with, head_key, hex, read,
    resolve_current,
};
use crate::pipeline::publication::{ChunkIds, PublishRequest, chunk_count, publish};

#[derive(Default)]
struct Written {
    payloads: Vec<Vec<u8>>,
    /// Every record's TLVs, in order.
    tlvs: Vec<Vec<Tlv>>,
    fail: bool,
    /// The record count of every `write_records` call, in order.
    batches: Vec<usize>,
    /// Fails (writing nothing, as a failed `fdatasync` leaves no receipt) the call whose batch holds the body's record
    /// at this index.
    fail_record: Option<usize>,
    /// S6.27: every `write_records` call (a gathered call's own included: the double joins and writes through it), the
    /// `write_records_gathered` calls, and every gathered record's parts as (address, length), in order.
    write_calls: usize,
    gathered_calls: usize,
    parts: Vec<Vec<(usize, usize)>>,
    /// S6.29 q121: the write hint of every stored batch, in order.
    ios: Vec<WriteIo>,
}

impl Written {
    /// S6.27: the `write_records` calls made directly, with a joined (flat) payload.
    fn flat_calls(&self) -> usize {
        self.write_calls - self.gathered_calls
    }
}

#[derive(Clone, Default)]
struct MemStore(Arc<Mutex<Written>>);

impl EncodedStore for MemStore {
    async fn write_records(
        &self,
        scope: &StoreScope,
        batch: WriteBatch<'_>,
    ) -> Result<Vec<DurabilityReceipt>, NvStxError> {
        let mut w = self.0.lock().unwrap();
        w.write_calls += 1;
        if w.fail {
            return Err(refuse(err::ERR_DEPENDENCY_UNAVAILABLE));
        }
        let first = w.payloads.len();
        if w.fail_record
            .is_some_and(|k| (first..first + batch.records.len()).contains(&k))
        {
            return Err(refuse(err::ERR_DEPENDENCY_UNAVAILABLE));
        }
        w.batches.push(batch.records.len());
        w.ios.push(batch.io);
        let mut out = Vec::new();
        for r in batch.records {
            let n = w.payloads.len() as u64;
            w.payloads.push(r.payload.to_vec());
            w.tlvs.push(r.tlvs.to_vec());
            out.push(DurabilityReceipt {
                receipt_version: 1,
                record_id: r.record_id,
                tenant: scope.tenant,
                namespace: scope.namespace,
                security_domain: r.security_domain,
                node: NodeId::from_bytes([8; 16]).unwrap(),
                locator: RecordLocatorV1 {
                    span_len: 8192,
                    // past the segment header block (SEAM-04 FIRST_RECORD_OFFSET), as a real store places it
                    offset: (n + 1) * 8192,
                    segment_generation: 1,
                    pool_id: [0x31; 16],
                    allocation_id: *scope.allocation.as_bytes(),
                    segment_id: [0x33; 16],
                    prefix_crc: 7,
                },
                allocation_generation: scope.allocation_generation,
                logical_length: r.logical_length,
                // raw framing: the stored payload is the logical payload (CP-014 lane)
                stored_length: r.logical_length,
                prefix_crc32c: 1,
                // the whole stored payload's CRC-32C, as CP-014's lane issues it (q79 slice 3: an OBJECT_META v7/v8
                // or CHUNK_LINK v2 entry carries it)
                payload_crc32c: nv_stx_format::crc32c::crc32c(r.payload),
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
        _scope: &StoreScope,
        _req: ReadRequest,
        _buf: &'b mut [u8],
    ) -> Result<EncodedRecord<&'b mut [u8]>, NvStxError> {
        Err(refuse(err::ERR_UNSUPPORTED))
    }

    // S6.27: records where the parts live, then stores their bytes through `write_records` (joined here, by the test)
    async fn write_records_gathered(
        &self,
        scope: &StoreScope,
        batch: GatherBatch<'_>,
    ) -> Result<Vec<DurabilityReceipt>, NvStxError> {
        {
            let mut w = self.0.lock().unwrap();
            w.gathered_calls += 1;
            w.parts
                .extend(batch.records.iter().map(|r| ptr_ranges(r.parts)));
        }
        let joined: Vec<Vec<u8>> = batch.records.iter().map(|r| r.parts.concat()).collect();
        let records: Vec<RecordWrite<'_>> = batch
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
                io: batch.io,
            },
        )
        .await
    }
}

/// S6.27: each part's (address, length): where its bytes live, not what they are.
fn ptr_ranges<B: AsRef<[u8]>>(parts: &[B]) -> Vec<(usize, usize)> {
    parts
        .iter()
        .map(|p| (p.as_ref().as_ptr() as usize, p.as_ref().len()))
        .collect()
}

// S6.27: the PUT copy-cut's session tests (shared windows, `write_shared`)
#[path = "put_zero_copy_tests.rs"]
mod zero_copy_tests;

#[cfg(feature = "object-meta")]
#[path = "put_defer_last_tests.rs"]
mod defer_last_tests;

// q79 C2: chunked bodies held as a chain (CHUNK_LINK link records, the final record held with the chain's tail)
#[cfg(feature = "object-meta")]
#[path = "put_chain_tests.rs"]
mod chain_tests;

// q79 C3: a chunked publication resumed under the same identities (skipped chunks, the Protected backstop)
#[path = "put_resume_tests.rs"]
mod resume_tests;

// q143 = B: the whole-body SHA-256 opt-in (bounded sessions, field 21, the matched verdict)
#[path = "put_digest_tests.rs"]
mod digest_tests;

// S4.8 task 3: a compressed bucket's PUT and GET through the injected record codec
#[path = "put_compress_tests.rs"]
mod compress_tests;

struct Counter(u8);
impl RecordIds for Counter {
    fn record_id(&mut self) -> Result<RecordId, NvStxError> {
        self.0 += 1;
        Ok(RecordId::from_bytes([self.0; 16]).unwrap())
    }
}

fn scope(namespace: u8) -> StoreScope {
    StoreScope {
        capability: ScopedCapabilityId::from_bytes([20; 16]).unwrap(),
        tenant: TenantId::from_bytes([1; 16]).unwrap(),
        namespace: NamespaceId::from_bytes([namespace; 16]).unwrap(),
        allocation: AllocationId::from_bytes([21; 16]).unwrap(),
        allocation_generation: 1,
        ops: StoreOps::WRITE,
        writer_epoch: Some(1),
    }
}

const LIMITS: EngineLimits = EngineLimits {
    record_size: 4096,
    max_inline_records: 16,
    inline_max: nv_stx_metadata::value::INLINE_PAYLOAD_MAX as u64,
    direct_min_object_bytes: 0,
};

/// The FIPS 180-2 known answers.
const SHA256_ABC: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
const SHA256_EMPTY: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
/// Python `hashlib.sha256(bytes(i % 251 for i in range(n))).hexdigest()` for n = 3 * 4096 + 7 and n = 5000.
const SHA256_BODY_12295: &str = "64395b229351004e018bc68a702565105d3b23187d0229c8683711b52c14bb3f";
const SHA256_BODY_5000: &str = "69dbee893909fa17d1be397e0c07691336fe42049c29d403467d3d4a1fc3b5a1";

fn put_req(len: u64) -> PutRequest {
    PutRequest {
        bucket: BucketId::from_bytes([3; 16]).unwrap(),
        key: ObjectKey::from_wire_bytes(b"photos/a.jpg").unwrap(),
        len,
        conditional: PutCondition::None,
        generation: InternalGenerationId::from_bytes([0x11; 16]).unwrap(),
        metadata: PutMetadata::default(),
        expected_head: None,
    }
}

fn body(n: usize) -> Vec<u8> {
    (0..n).map(|i| (i % 251) as u8).collect()
}

fn lease() -> StagingLeaseId {
    StagingLeaseId::from_bytes([0x41; 16]).unwrap()
}

fn commit() -> CommitId {
    CommitId::from_bytes([0x61; 16]).unwrap()
}

fn unhex(s: &str) -> [u8; 32] {
    let mut out = [0u8; 32];
    for (i, o) in out.iter_mut().enumerate() {
        *o = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap();
    }
    out
}

fn session_over(st: &MemStore, b: &[u8], window: usize) -> PutReady {
    let ctx = context();
    let mut s = PutSession::begin(
        &ctx,
        st,
        scope(2),
        &put_req(b.len() as u64),
        &LIMITS,
        lease(),
    )
    .unwrap();
    let mut ids = Counter(0);
    for w in b.chunks(window.max(1)) {
        block_on(s.write(w, &mut ids)).unwrap();
    }
    s.finish().unwrap()
}

/// PRESERVE: the engine's digest equals the FIPS 180-2 "abc" known answer, through windows of one byte.
#[test]
fn preserve_digest_known_answer() {
    let st = MemStore::default();
    let r = session_over(&st, b"abc", 1);
    assert_eq!(hex(r.sha256().expect("whole digest")), SHA256_ABC);
    assert_eq!(r.logical_length(), 3);
    assert_eq!(r.receipts().len(), 1);
}

/// PRESERVE: an empty body is no record and the SHA-256 of the empty input.
#[test]
fn preserve_empty_body_known_answer() {
    let st = MemStore::default();
    let r = session_over(&st, b"", 1);
    assert_eq!(hex(r.sha256().expect("whole digest")), SHA256_EMPTY);
    assert_eq!((r.logical_length(), r.receipts().len()), (0, 0));
    assert!(st.0.lock().unwrap().payloads.is_empty());
}

/// PRESERVE: windows that do not align with records still store exactly the body, record by record, and the digest
/// equals the Python `hashlib` literal of the whole body.
#[test]
fn preserve_windows_become_the_planned_records() {
    let st = MemStore::default();
    let b = body(3 * 4096 + 7);
    let r = session_over(&st, &b, 5000);
    let stored: Vec<u8> = st.0.lock().unwrap().payloads.concat();
    assert_eq!(stored, b);
    assert_eq!(r.receipts().len(), 4);
    assert_eq!(
        r.receipts().iter().map(|x| x.logical_length).sum::<u64>(),
        b.len() as u64
    );
    assert_eq!(hex(r.sha256().expect("whole digest")), SHA256_BODY_12295);
}

/// PRESERVE (G12): a permit whose length and digest equal the engine's yields a verdict carrying the engine's own
/// values and the permit's identity.
#[test]
fn preserve_matching_permit_yields_the_engines_verdict() {
    let st = MemStore::default();
    let r = session_over(&st, b"abc", 2);
    let v = r
        .verdict(commit(), [0x5A; 16], 3, &unhex(SHA256_ABC))
        .unwrap();
    assert_eq!(hex(v.digest().expect("whole digest")), SHA256_ABC);
    assert_eq!(
        (v.actual_len(), v.commit_id(), v.permit_id()),
        (3, commit(), [0x5A; 16])
    );
}

/// D11a DENY (INV-IO-19, INV-IO-20): a permit whose digest is not the SHA-256 of the received bytes (a client value
/// relayed through the permit), or whose length differs, yields no verdict, so nothing can be published: no version,
/// and so no field 21 (`PublishRequest` takes a verdict and no other digest, D11b).
#[test]
fn deny_permit_mismatch_yields_no_verdict() {
    let st = MemStore::default();
    let r = session_over(&st, b"abc", 3);
    let mut other = unhex(SHA256_ABC);
    other[31] ^= 1;
    assert!(r.verdict(commit(), [0x5A; 16], 3, &other).is_none());
    assert!(
        r.verdict(commit(), [0x5A; 16], 3, &unhex(SHA256_EMPTY))
            .is_none()
    );
    assert!(
        r.verdict(commit(), [0x5A; 16], 4, &unhex(SHA256_ABC))
            .is_none()
    );
    assert!(
        r.verdict(commit(), [0x5A; 16], 2, &unhex(SHA256_ABC))
            .is_none()
    );
}

/// G12 for a CRC-32C permit (SEAM-08 bit 18). PRESERVE: the engine's own length and a permit CRC equal to the worker's
/// received CRC (RFC 3720's check value of "123456789" stands in: G12 compares, it does not compute) yield a verdict
/// whose digest is still the engine's own SHA-256. DENY: another CRC, or another length, yields none.
#[test]
fn g12_crc32c_matches_length_and_received_crc_and_keeps_the_engines_sha256() {
    let st = MemStore::default();
    let r = session_over(&st, b"abc", 2);
    let v = r
        .verdict_crc32c(commit(), [0x5A; 16], 3, 0xE306_9283, 0xE306_9283)
        .unwrap();
    assert_eq!(hex(v.digest().expect("whole digest")), SHA256_ABC);
    assert_eq!((v.actual_len(), v.commit_id()), (3, commit()));
    assert!(
        r.verdict_crc32c(commit(), [0x5A; 16], 3, 0xE306_9283, 0xE306_9282)
            .is_none()
    );
    assert!(r.verdict_crc32c(commit(), [0x5A; 16], 4, 7, 7).is_none());
    assert!(r.verdict_crc32c(commit(), [0x5A; 16], 2, 7, 7).is_none());
}

/// DENY: a store scope of another namespace is refused before any write.
#[test]
fn deny_foreign_store_scope_writes_nothing() {
    let ctx = context();
    let st = MemStore::default();
    let e = PutSession::begin(&ctx, &st, scope(9), &put_req(10), &LIMITS, lease()).unwrap_err();
    assert_eq!(e.code(), err::ERR_INTERNAL);
    assert!(st.0.lock().unwrap().payloads.is_empty());
}

fn provider() -> ProviderRef {
    ProviderRef {
        package: PackageId::from_bytes([0x21; 16]).unwrap(),
        release: ReleaseId::from_bytes([0x22; 16]).unwrap(),
        release_digest: ArtifactDigest::from_cbe([0x23; 32]),
    }
}

fn tag(code: u16) -> ReprTag {
    ReprTag { code, version: 1 }
}

/// DENY (INV-IO-09): a selected dedup, compression or encryption, or a confidential profile, is refused with
/// `ERR_UNSUPPORTED` before any write; never written raw.
#[test]
fn deny_selected_transform_writes_nothing() {
    let mut cases: Vec<(&str, BucketContext, TrustClass)> = Vec::new();
    let mut b = bucket_ctx();
    b.deduplication = Selection::Selected(DedupSelection::new(provider(), tag(0x0302)).unwrap());
    cases.push(("dedup", b, TrustClass::TrustedInfrastructure));
    let mut b = bucket_ctx();
    b.compression = Selection::Selected(CodecSelection::new(provider(), tag(0x0102)).unwrap());
    cases.push(("compression", b, TrustClass::TrustedInfrastructure));
    let mut b = bucket_ctx();
    b.encryption.mode = EncryptionSummary::Encrypted {
        suite: PayloadSuite::new(tag(0x0202)).unwrap(),
    };
    cases.push(("encryption", b, TrustClass::TrustedInfrastructure));
    cases.push((
        "confidential",
        bucket_ctx(),
        TrustClass::ConfidentialNamespace,
    ));
    for (name, b, trust) in cases {
        let ctx = context_with(b, trust);
        let st = MemStore::default();
        let e = PutSession::begin(&ctx, &st, scope(2), &put_req(10), &LIMITS, lease()).unwrap_err();
        assert_eq!(e.code(), err::ERR_UNSUPPORTED, "{name}");
        assert!(st.0.lock().unwrap().payloads.is_empty(), "{name}");
        // B4: the inline door refuses it too, so a transformed (encrypted, compressed) body never lands in TiKV
        // as an inline plaintext value
        let e = PutSession::begin_object(&ctx, &st, scope(2), &put_req(10), &LIMITS, lease())
            .unwrap_err();
        assert_eq!(e.code(), err::ERR_UNSUPPORTED, "{name} (inline)");
        assert!(st.0.lock().unwrap().payloads.is_empty(), "{name} (inline)");
    }
}

/// DENY: a body longer than declared ends the session; nothing after it is accepted, and it cannot finish.
#[test]
fn deny_over_length_body_ends_the_session() {
    let ctx = context();
    let st = MemStore::default();
    let mut s = PutSession::begin(&ctx, &st, scope(2), &put_req(4), &LIMITS, lease()).unwrap();
    let mut ids = Counter(0);
    let e = block_on(s.write(b"12345", &mut ids)).unwrap_err();
    assert_eq!(e.code(), err::ERR_MALFORMED_MESSAGE);
    assert_eq!(
        block_on(s.write(b"", &mut ids)).unwrap_err().code(),
        err::ERR_INTERNAL
    );
    assert_eq!(s.finish().unwrap_err().code(), err::ERR_INTERNAL);
    assert!(st.0.lock().unwrap().payloads.is_empty());
}

/// DENY: a body shorter than declared cannot finish, so it has no digest and no verdict.
#[test]
fn deny_short_body_cannot_finish() {
    let ctx = context();
    let st = MemStore::default();
    let mut s = PutSession::begin(&ctx, &st, scope(2), &put_req(10), &LIMITS, lease()).unwrap();
    let mut ids = Counter(0);
    block_on(s.write(b"123456789", &mut ids)).unwrap();
    assert_eq!(s.finish().unwrap_err().code(), err::ERR_MALFORMED_MESSAGE);
}

/// DENY: a store error is returned unchanged and ends the session.
#[test]
fn deny_store_error_ends_the_session() {
    let ctx = context();
    let st = MemStore::default();
    st.0.lock().unwrap().fail = true;
    let mut s = PutSession::begin(&ctx, &st, scope(2), &put_req(4096), &LIMITS, lease()).unwrap();
    let mut ids = Counter(0);
    let e = block_on(s.write(&body(4096), &mut ids)).unwrap_err();
    assert_eq!(e.code(), err::ERR_DEPENDENCY_UNAVAILABLE);
    assert_eq!(s.finish().unwrap_err().code(), err::ERR_INTERNAL);
}

/// Writes `b` in windows of `window` through a session on `budget`; the session's `finish`, and the store's batches.
fn gathered_over(
    st: &MemStore,
    b: &[u8],
    window: usize,
    budget: &'static GatherBudget,
) -> (Result<PutReady, NvStxError>, Option<NvStxError>) {
    let ctx = context();
    let mut s = PutSession::begin_with(
        &ctx,
        st,
        scope(2),
        &put_req(b.len() as u64),
        &LIMITS,
        lease(),
        budget,
    )
    .unwrap();
    let mut ids = Counter(0);
    let mut first_err = None;
    for w in b.chunks(window) {
        if let Err(e) = block_on(s.write(w, &mut ids)) {
            first_err = Some(e);
            break;
        }
    }
    (s.finish(), first_err)
}

/// PRESERVE: with gather budget, ten records go to the store as batches of four, four and two (one `fdatasync` each),
/// the last one written by the window that completes the body; every record has its receipt in order, the bytes stored
/// equal the body, and the budget is whole again once the session ends.
#[test]
fn preserve_records_are_written_in_batches_with_the_last_inside_the_final_write() {
    static BUDGET: GatherBudget = GatherBudget::new(1 << 20);
    let st = MemStore::default();
    let b = body(9 * 4096 + 7);
    let (r, err) = gathered_over(&st, &b, 5000, &BUDGET);
    assert!(err.is_none());
    let r = r.unwrap();
    let w = st.0.lock().unwrap();
    assert_eq!(w.batches, vec![4, 4, 2]);
    assert_eq!(w.payloads.concat(), b);
    assert_eq!(r.receipts().len(), 10);
    let ids: Vec<u8> = r
        .receipts()
        .iter()
        .map(|x| x.record_id.as_bytes()[0])
        .collect();
    assert_eq!(
        ids,
        (1..=10).collect::<Vec<u8>>(),
        "receipts in object order"
    );
    assert_eq!(
        BUDGET.left.load(core::sync::atomic::Ordering::Acquire),
        1 << 20,
        "the hold is returned"
    );
}

/// S6.18: `batch` reports the records per `write_records` call, the number storage sizes its window queue by:
/// `BATCH_RECORDS` with a gather hold, 1 without one.
#[test]
fn the_session_reports_its_batch() {
    static BUDGET: GatherBudget = GatherBudget::new(1 << 20);
    static EMPTY: GatherBudget = GatherBudget::new(0);
    let ctx = context();
    let st = MemStore::default();
    let b = body(9 * 4096 + 7);
    let req = put_req(b.len() as u64);
    let held =
        PutSession::begin_with(&ctx, &st, scope(2), &req, &LIMITS, lease(), &BUDGET).unwrap();
    assert_eq!(held.batch(), BATCH_RECORDS);
    let none = PutSession::begin_with(&ctx, &st, scope(2), &req, &LIMITS, lease(), &EMPTY).unwrap();
    assert_eq!(none.batch(), 1);
}

/// PRESERVE: with the gather budget used up, a PUT still completes, writing record by record as before.
#[test]
fn preserve_a_put_without_gather_budget_writes_record_by_record() {
    static EMPTY: GatherBudget = GatherBudget::new(0);
    let st = MemStore::default();
    let b = body(9 * 4096 + 7);
    let (r, err) = gathered_over(&st, &b, 5000, &EMPTY);
    assert!(err.is_none());
    assert_eq!(r.unwrap().receipts().len(), 10);
    let w = st.0.lock().unwrap();
    assert_eq!(w.batches, vec![1; 10]);
    assert_eq!(w.payloads.concat(), b);
}

/// S6.29 q121, the PUT size gate: every data batch a session writes carries the one hint its declared length selects
/// ([`EngineLimits::write_io_for`]): `Pool` with the gate off, `Buffered` below the gate, `Direct` at it. This holds
/// with gather budget (batches of four, four and two, through `write_records_gathered`) and without it (record by
/// record), and [`PutSession::set_write_io`] replaces it for every later batch. The bytes and the batching are the
/// ungated PUT's: the hint never changes what is written.
#[test]
fn s629_every_data_batch_of_a_put_carries_its_declared_lengths_hint() {
    static BUDGET: GatherBudget = GatherBudget::new(1 << 20);
    static EMPTY: GatherBudget = GatherBudget::new(0);
    let b = body(9 * 4096 + 7);
    let n = b.len() as u64;
    for (budget, batches) in [(&BUDGET, vec![4, 4, 2]), (&EMPTY, vec![1; 10])] {
        for (gate, want) in [
            (0, WriteIo::Pool),
            (n + 1, WriteIo::Buffered),
            (n, WriteIo::Direct),
        ] {
            let limits = EngineLimits {
                direct_min_object_bytes: gate,
                ..LIMITS
            };
            let st = MemStore::default();
            let ctx = context();
            let mut s =
                PutSession::begin_with(&ctx, &st, scope(2), &put_req(n), &limits, lease(), budget)
                    .unwrap();
            assert_eq!(s.write_io(), want, "gate {gate}");
            let mut ids = Counter(0);
            for w in b.chunks(5000) {
                block_on(s.write(w, &mut ids)).unwrap();
            }
            assert_eq!(s.finish().unwrap().receipts().len(), 10);
            let w = st.0.lock().unwrap();
            assert_eq!(w.batches, batches, "gate {gate}: the ungated batching");
            assert_eq!(w.payloads.concat(), b, "gate {gate}");
            assert!(
                w.ios.iter().all(|io| *io == want),
                "gate {gate}: every batch {want:?}: {:?}",
                w.ios
            );
        }
    }
    // the caller's override (a part's own length) applies to every later batch
    let st = MemStore::default();
    let ctx = context();
    let mut s =
        PutSession::begin_with(&ctx, &st, scope(2), &put_req(n), &LIMITS, lease(), &EMPTY).unwrap();
    s.set_write_io(WriteIo::Direct);
    let mut ids = Counter(0);
    for w in b.chunks(5000) {
        block_on(s.write(w, &mut ids)).unwrap();
    }
    assert_eq!(s.finish().unwrap().receipts().len(), 10);
    assert_eq!(st.0.lock().unwrap().ios, vec![WriteIo::Direct; 10]);
}

/// DENY (SEAM-05 INV-IO-01; SEAM-04 INV-PF-11): a failed batch, here failing on the second record it holds, fails
/// the PUT: the window's write returns the store's error, and `finish` gives no `PutReady`, so there is no verdict and
/// nothing to publish. Both the first batch (records 0-3) and the last, written inside the final window (records 8-9).
#[test]
fn deny_a_failed_batch_fails_the_put_with_nothing_to_publish() {
    static BUDGET: GatherBudget = GatherBudget::new(1 << 20);
    for (k, written_before) in [(1usize, 0usize), (9, 8)] {
        let st = MemStore::default();
        st.0.lock().unwrap().fail_record = Some(k);
        let b = body(9 * 4096 + 7);
        let (r, err) = gathered_over(&st, &b, 5000, &BUDGET);
        assert_eq!(
            err.map(|e| e.code()),
            Some(err::ERR_DEPENDENCY_UNAVAILABLE),
            "record {k}"
        );
        assert_eq!(r.unwrap_err().code(), err::ERR_INTERNAL, "record {k}");
        assert_eq!(
            st.0.lock().unwrap().payloads.len(),
            written_before,
            "record {k}"
        );
    }
}

fn publish_req<'a>(
    ctx: &'a RequestContext,
    put: &'a PutRequest,
    r: &'a PutReady,
    v: &'a PermitVerdict,
) -> PublishRequest<'a> {
    PublishRequest {
        commit_id: commit(),
        receipts: r.receipts(),
        key_refs: &[],
        inline: r.inline(),
        etag: b"\"e\"".to_vec(),
        committed_at_ns: 1,
        ..PublishRequest::test_default(ctx, put, v)
    }
}

/// P7 PRESERVE (SEAM-03 0.24 R19; INV-IO-19): end to end, ObjectVersion field 21 is the engine's own SHA-256 of the
/// bytes it received, read back through the record and through the GET's `ReadSnapshot::resolve`. The oracles are
/// literals: the FIPS 180-2 known answers for "abc" (one record, one-byte windows) and the empty body (no record, one
/// empty ROOT leaf), and Python `hashlib` for a two-record body.
#[test]
fn preserve_payload_sha256_is_the_engines_own_digest() {
    let cases: [(Vec<u8>, usize, &str); 3] = [
        (b"abc".to_vec(), 1, SHA256_ABC),
        (Vec::new(), 1, SHA256_EMPTY),
        (body(5000), 777, SHA256_BODY_5000),
    ];
    for (b, window, want) in cases {
        let ctx = context();
        let st = MemStore::default();
        let md = Mem::default();
        let put = put_req(b.len() as u64);
        let mut s = PutSession::begin(&ctx, &st, scope(2), &put, &LIMITS, lease()).unwrap();
        let mut ids = Counter(0);
        for w in b.chunks(window) {
            block_on(s.write(w, &mut ids)).unwrap();
        }
        let ready = s.finish().unwrap();
        let v = ready
            .verdict(commit(), [0x5A; 16], b.len() as u64, &unhex(want))
            .unwrap();
        block_on(publish(&md, &publish_req(&ctx, &put, &ready, &v))).unwrap();
        let ver = read::<ObjectVersion>(
            &md,
            &ctx,
            &ObjectVersionKey {
                bucket: put.bucket,
                key: put.key.clone(),
                generation: put.generation,
            },
        )
        .unwrap()
        .record;
        assert_eq!(
            hex(&ver.payload_sha256),
            want,
            "field 21, {} bytes",
            b.len()
        );
        let view = resolve_current(&md, &ctx);
        assert_eq!(
            view.payload_sha256,
            Some(unhex(want)),
            "resolve, {} bytes",
            b.len()
        );
        assert_eq!(view.logical_length, Some(b.len() as u64));
    }
}

/// PRESERVE end to end: session, permit verdict, publish. The head names the `PutRequest`'s generation (never the
/// commit, manifest or record bytes) and the length.
#[test]
fn preserve_end_to_end_put_publishes() {
    let ctx = context();
    let st = MemStore::default();
    let md = Mem::default();
    let put = put_req(5000);
    let mut s = PutSession::begin(&ctx, &st, scope(2), &put, &LIMITS, lease()).unwrap();
    let mut ids = Counter(0);
    block_on(s.write(&body(5000), &mut ids)).unwrap();
    let ready = s.finish().unwrap();
    assert_eq!(hex(ready.sha256().expect("whole digest")), SHA256_BODY_5000);
    let v = ready
        .verdict(commit(), [0x5A; 16], 5000, &unhex(SHA256_BODY_5000))
        .unwrap();
    let out = block_on(publish(&md, &publish_req(&ctx, &put, &ready, &v))).unwrap();
    assert_eq!((out.version_seq, out.generation), (1, put.generation));
    let h = read::<ObjectHead>(&md, &ctx, &head_key()).unwrap();
    assert_eq!(h.record.current, vec![0x11; 16]);
    assert_eq!(h.record.summary.as_ref().unwrap().logical_length, 5000);
    let ver = read::<ObjectVersion>(
        &md,
        &ctx,
        &ObjectVersionKey {
            bucket: put.bucket,
            key: put.key.clone(),
            generation: put.generation,
        },
    )
    .unwrap();
    assert_eq!(ver.record.generation, vec![0x11; 16]);
    assert_eq!(ver.record.commit_id, vec![0x61; 16]);
}

/// A real PUT (session, permit verdict, publish) through the metered publication: the committed version's evidence.
fn metered_put(
    metering: nv_stx_kernel::resources::metering::Metering,
    seed: bool,
) -> Result<
    (
        crate::pipeline::publication::PublishOutcome,
        Option<nv_stx_kernel::resources::metering::LifecycleDelta>,
    ),
    NvStxError,
> {
    use crate::pipeline::multipart::tests::seed_bucket;
    use nv_stx_metadata::records::policy_state::Versioning;
    let ctx = context();
    let st = MemStore::default();
    let md = Mem::default();
    if seed {
        seed_bucket(&md, &ctx, Versioning::Unversioned);
    }
    let put = put_req(5000);
    let mut s = PutSession::begin(&ctx, &st, scope(2), &put, &LIMITS, lease()).unwrap();
    let mut ids = Counter(0);
    block_on(s.write(&body(5000), &mut ids)).unwrap();
    let ready = s.finish().unwrap();
    let v = ready
        .verdict(commit(), [0x5A; 16], 5000, &unhex(SHA256_BODY_5000))
        .unwrap();
    let mut req = publish_req(&ctx, &put, &ready, &v);
    // S6.25 item 1(b): an enabled publication names its metering.evidence event (the caller mints it)
    req.metering_event_id = Some(nv_stx_types::id::OutboxEventId::from_bytes([0x25; 16]).unwrap());
    block_on(crate::pipeline::publication::publish_metered(
        &md, &req, metering,
    ))
}

/// SEAM-25 §3.8 (WP-D0-13 task 8), enabled: one PUT's publication captures exactly one `LifecycleDelta`, with the
/// bucket owner read in the transaction, the actor, `+5000` logical bytes, `+1` version and the commit identity.
#[test]
fn preserve_metering_enabled_captures_one_lifecycle_delta_for_a_put() {
    use nv_stx_kernel::resources::metering::{
        LevelDelta, LifecycleTransition, Metering, STORAGE_LOGICAL_RETAINED, STORAGE_VERSIONS,
    };
    let (out, evidence) = metered_put(Metering::Enabled, true).unwrap();
    let d = evidence.expect("one record");
    assert_eq!(d.bucket, put_req(5000).bucket);
    assert_eq!(d.owner_principal, vec![6; 16]);
    assert_eq!(d.actor_principal, context().principal().principal);
    assert_eq!(d.transition, LifecycleTransition::VersionPublished);
    assert_eq!(
        d.deltas,
        vec![
            LevelDelta {
                meter_ordinal: STORAGE_LOGICAL_RETAINED,
                delta: 5000
            },
            LevelDelta {
                meter_ordinal: STORAGE_VERSIONS,
                delta: 1
            },
        ]
    );
    assert_eq!(d.commit_ref, out.commit_id);
    // owner ruling STOP-1: the commit time in whole milliseconds (`publish_req`'s 1 ns is 0 ms), Unqualified
    assert_eq!((d.effective_ms, d.time_quality), (0, 2));
    // S6.25 item 1(b): the audit event and the evidence event, in one emit
    assert_eq!(out.outbox_events, 2);
}

/// SEAM-25 §3.22.4 (the DEV-0 state), disabled: the same PUT publishes and captures nothing, and needs no bucket
/// record (none is seeded here, which the enabled capture refuses).
#[test]
fn preserve_metering_disabled_captures_nothing_for_a_put() {
    use nv_stx_kernel::resources::metering::Metering;
    let (out, evidence) = metered_put(Metering::default(), false).unwrap();
    assert_eq!(evidence, None);
    assert_eq!(out.version_seq, 1);
    let e = metered_put(Metering::Enabled, false).unwrap_err();
    assert_eq!(e.code(), err::ERR_INTERNAL);
}

/// DENY end to end (M-ack): the records are durable, but an undetermined commit yields no outcome and no head.
#[test]
fn deny_end_to_end_failed_commit_yields_no_outcome() {
    let ctx = context();
    let st = MemStore::default();
    let md = Mem::default();
    md.0.lock().unwrap().ambiguous_on.insert(1);
    let put = put_req(3);
    let mut s = PutSession::begin(&ctx, &st, scope(2), &put, &LIMITS, lease()).unwrap();
    let mut ids = Counter(0);
    block_on(s.write(b"abc", &mut ids)).unwrap();
    let ready = s.finish().unwrap();
    let v = ready
        .verdict(commit(), [0x5A; 16], 3, &unhex(SHA256_ABC))
        .unwrap();
    let e = block_on(publish(&md, &publish_req(&ctx, &put, &ready, &v))).unwrap_err();
    assert_eq!(e.code(), io::IO_COMMIT_AMBIGUOUS);
    assert!(md.0.lock().unwrap().markers.is_empty());
    assert!(read::<ObjectHead>(&md, &ctx, &head_key()).is_none());
}

// ---------------------------------------------------------------- PUT then GET (X5-b2 publish, X5-c3 get)

/// A store double that keeps what it wrote and reads it back as CP-014 does: the receipt carries the real CRC-32C of
/// the stored payload (SEAM-04 `nv_stx_format::crc32c`), and `read_record` returns the header the write stated and
/// checks the scope's owner and allocation (INV-PF-09). The GET's sealed verifier then checks those against the
/// directory entry X5-b2 published.
#[derive(Default)]
struct RoundTripStore {
    recs: Mutex<StoredRecords>,
    /// S6.21 T1: every `write_records` call (so every `fdatasync`), in order: each record's ID and the TLV types it
    /// carried.
    #[cfg_attr(
        not(feature = "object-meta"),
        allow(dead_code, reason = "read by the one-sync tests only")
    )]
    calls: Mutex<Vec<WriteCall>>,
}

/// S6.21 T1: one `write_records` call of [`RoundTripStore`]: each record's ID and the TLV types it carried.
type WriteCall = Vec<(RecordId, Vec<u16>)>;

/// Record ID → (the header the write stated, the stored payload, its block table computed once at write time).
type StoredRecords = std::collections::HashMap<[u8; 16], (RecordHeaderV1, Vec<u8>, Vec<u32>)>;

impl EncodedStore for RoundTripStore {
    async fn write_records(
        &self,
        scope: &StoreScope,
        batch: WriteBatch<'_>,
    ) -> Result<Vec<DurabilityReceipt>, NvStxError> {
        scope.ops.check(StoreOps::WRITE)?;
        self.calls.lock().unwrap().push(
            batch
                .records
                .iter()
                .map(|r| (r.record_id, r.tlvs.iter().map(|t| t.typ).collect()))
                .collect(),
        );
        let mut recs = self.recs.lock().unwrap();
        let mut out = Vec::new();
        for r in batch.records {
            let seq = recs.len() as u64;
            let header = RecordHeaderV1 {
                required_features: 0,
                optional_features: 0,
                kind: r.kind,
                representation_version: r.representation.representation_version,
                chunking_code: r.representation.chunking.code,
                chunking_version: r.representation.chunking.version,
                checksum_code: r.representation.checksum_code,
                compression_code: r.representation.compression.code,
                compression_version: r.representation.compression.version,
                encryption_code: r.representation.encryption.code,
                encryption_version: r.representation.encryption.version,
                tenant: *scope.tenant.as_bytes(),
                namespace: *scope.namespace.as_bytes(),
                security_domain: *r.security_domain.as_bytes(),
                record_id: *r.record_id.as_bytes(),
                allocation_id: *scope.allocation.as_bytes(),
                allocation_generation: scope.allocation_generation,
                segment_generation: 1,
                logical_length: r.logical_length,
                stored_length: r.payload.len() as u64,
                check_block_size: 4096,
                record_sequence: seq,
                staging_lease_id: *r.staging_lease.as_bytes(),
                tlvs: Vec::new(),
            };
            let table = r
                .payload
                .chunks(header.check_block_size as usize)
                .map(nv_stx_format::crc32c::crc32c)
                .collect();
            recs.insert(*r.record_id.as_bytes(), (header, r.payload.to_vec(), table));
            out.push(DurabilityReceipt {
                receipt_version: 1,
                record_id: r.record_id,
                tenant: scope.tenant,
                namespace: scope.namespace,
                security_domain: r.security_domain,
                node: NodeId::from_bytes([8; 16]).unwrap(),
                locator: RecordLocatorV1 {
                    span_len: 8192,
                    offset: (seq + 1) * 8192,
                    segment_generation: 1,
                    pool_id: [0x31; 16],
                    allocation_id: *scope.allocation.as_bytes(),
                    segment_id: [0x33; 16],
                    prefix_crc: 7,
                },
                allocation_generation: scope.allocation_generation,
                logical_length: r.logical_length,
                stored_length: r.payload.len() as u64,
                prefix_crc32c: 1,
                payload_crc32c: nv_stx_format::crc32c::crc32c(r.payload),
                representation: r.representation,
                flush_profile: FlushProfile::XfsBufferedFdatasync,
                qualification: Qualification::DevelopmentOnly,
                sync_seq: seq + 1,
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
        scope: &StoreScope,
        req: ReadRequest,
        buf: &'b mut [u8],
    ) -> Result<EncodedRecord<&'b mut [u8]>, NvStxError> {
        scope.ops.check(StoreOps::READ)?;
        let recs = self.recs.lock().unwrap();
        let mismatch = || NvStxError::builder(nv_stx_errors::pf::PF_OWNERSHIP_MISMATCH).build();
        let (header, payload, table) = recs.get(req.record_id.as_bytes()).ok_or_else(mismatch)?;
        if header.tenant != *scope.tenant.as_bytes()
            || header.namespace != *scope.namespace.as_bytes()
            || header.allocation_id != *scope.allocation.as_bytes()
            || req.locator.allocation_id != *scope.allocation.as_bytes()
            || header.security_domain != *req.security_domain.as_bytes()
        {
            return Err(mismatch());
        }
        // Rule (SEAM-04 §3.17 step 4, 0.12), as CP-014 does: a whole read is the payload with no blocks; a range read
        // is its covering block window with the window's CRCs from the table computed at write time (never from the
        // current bytes). The round trip's 4 MiB records are read in 1 MiB pieces since S6.9. Errors, never panics: a
        // panic in a read-stage worker leaves the GET stream open (the #624 gate's M-whole-range mutant hung)
        let stored = payload.len() as u64;
        let overflow = || NvStxError::builder(nv_stx_errors::pf::PF_LENGTH_OVERFLOW).build();
        let cbs = header.check_block_size;
        let whole = StoredRange {
            start: 0,
            len: stored,
        };
        let (range, blocks) = match req.range {
            None => (whole, None),
            Some(r) => {
                let w = r.covering_window(cbs, stored)?;
                let first = w.start / u64::from(cbs);
                let count = w.len.div_ceil(u64::from(cbs)) as usize;
                let crcs = table
                    .get(first as usize..first as usize + count)
                    .ok_or_else(overflow)?;
                (w, Some(VerifiedBlocks::from_table(cbs, first, crcs)?))
            }
        };
        let end = range.end_within(stored)?;
        let (out, _) = buf
            .split_at_mut_checked(range.len as usize)
            .ok_or_else(overflow)?;
        out.copy_from_slice(&payload[range.start as usize..end as usize]);
        Ok(EncodedRecord {
            header: header.clone(),
            payload: out,
            verified: range,
            blocks,
        })
    }
}

/// PRESERVE end to end, PUT then GET (X5-b2 then X5-c3; coordinator, 4 November 2026): a two-record body is written by
/// the PUT session, published, and read back through `pipeline::get` from the same stores. The GET returns exactly the
/// body, the version it resolved is the PUT's generation, and its whole-object check ends `DigestVerified`: the GET's
/// own SHA-256 of the bytes it served equals field 21, which equals the Python `hashlib` literal. The empty body reads
/// back as an empty stream whose field 21 is the FIPS 180-2 empty-input answer.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn preserve_put_then_get_round_trip() {
    use crate::pipeline::engine::{GetRequest, VersionSelector};
    use crate::pipeline::get::{GetEngine, PayloadCheck};
    use crate::pipeline::read::ReadConfig;
    use nv_stx_kernel::resources::buffers::{HostPool, PoolConfig};
    use nv_stx_types::generation::ExecutionGeneration;

    for (b, want) in [(body(5000), SHA256_BODY_5000), (Vec::new(), SHA256_EMPTY)] {
        let ctx = context();
        let md = Mem::default();
        let store = Arc::new(RoundTripStore::default());
        let put = put_req(b.len() as u64);
        let mut s =
            PutSession::begin(&ctx, store.as_ref(), scope(2), &put, &LIMITS, lease()).unwrap();
        let mut ids = Counter(0);
        for w in b.chunks(1000) {
            s.write(w, &mut ids).await.unwrap();
        }
        let ready = s.finish().unwrap();
        let v = ready
            .verdict(commit(), [0x5A; 16], b.len() as u64, &unhex(want))
            .unwrap();
        publish(&md, &publish_req(&ctx, &put, &ready, &v))
            .await
            .unwrap();
        let ver = read::<ObjectVersion>(
            &md,
            &ctx,
            &ObjectVersionKey {
                bucket: put.bucket,
                key: put.key.clone(),
                generation: put.generation,
            },
        )
        .unwrap()
        .record;
        assert_eq!(hex(&ver.payload_sha256), want);

        let pool = HostPool::new(PoolConfig {
            slots: 8,
            slot_bytes: 8192,
            align: 64,
        })
        .unwrap();
        let engine = GetEngine::start(
            md.clone(),
            Arc::clone(&store),
            pool,
            ReadConfig {
                read_workers: 1,
                verify_workers: 1,
                decode_workers: 1,
                depth: 4,
                max_streams: 2,
                readahead: 2,
                respawn: crate::pipeline::stage::DEFAULT_RESPAWN,
            },
        );
        let mut read_scope = scope(2);
        read_scope.ops = StoreOps::READ;
        read_scope.writer_epoch = None;
        let req = GetRequest {
            bucket: put.bucket,
            key: put.key.clone(),
            version: VersionSelector::Current,
            range: None.into(),
        };
        let mut g = engine
            .get(
                Arc::clone(&ctx),
                &req,
                read_scope,
                ExecutionGeneration::new(1).unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(g.meta().generation, put.generation);
        assert_eq!(g.meta().logical_length, b.len() as u64);
        let mut got = Vec::new();
        while let Some(item) = g.next().await {
            got.extend_from_slice(item.unwrap().view());
        }
        assert_eq!(got, b, "the GET returns exactly the PUT's bytes");
        assert_eq!(
            g.payload_check(),
            PayloadCheck::DigestVerified,
            "the GET's own digest equals field 21 ({} bytes)",
            b.len()
        );
    }
}

/// B4 PRESERVE end to end: a one-record whole PUT begun with `begin_object` carries its body inline. Nothing reaches
/// the store, the publication writes the bytes into ObjectVersion field 22 (no manifest page, no directory row), the
/// head says inline, and `pipeline::get` serves the bytes from the version alone: whole (checked against field 21,
/// `DigestVerified`) and by a range (`RecordCrcs`). A two-record body under `begin_object` is still written as records.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn preserve_inline_put_then_get_round_trip() {
    use crate::pipeline::engine::{GetRequest, VersionSelector};
    use crate::pipeline::get::{GetEngine, PayloadCheck};
    use crate::pipeline::read::ReadConfig;
    use nv_stx_kernel::resources::buffers::{HostPool, PoolConfig};
    use nv_stx_metadata::authority::{ManifestPageKey, ObjectHeadKey};
    use nv_stx_metadata::records::publication::ObjectHead;
    use nv_stx_metadata::records::record_directory::ManifestPageBody;
    use nv_stx_types::generation::ExecutionGeneration;

    let ctx = context();
    let md = Mem::default();
    let store = Arc::new(RoundTripStore::default());
    let b = body(4000);
    let put = put_req(b.len() as u64);
    let mut s =
        PutSession::begin_object(&ctx, store.as_ref(), scope(2), &put, &LIMITS, lease()).unwrap();
    let mut ids = Counter(0);
    for w in b.chunks(1000) {
        s.write(w, &mut ids).await.unwrap();
    }
    let ready = s.finish().unwrap();
    assert!(
        ready.receipts().is_empty(),
        "an inline body writes no record"
    );
    assert_eq!(ready.inline().map(|i| i.bytes().to_vec()), Some(b.clone()));
    assert_eq!(ids.0, 0, "no record ID is drawn");
    assert!(
        store.recs.lock().unwrap().is_empty(),
        "nothing reaches the store"
    );
    let digest = *ready.sha256().expect("whole digest");
    let v = ready
        .verdict(commit(), [0x5A; 16], b.len() as u64, &digest)
        .unwrap();
    publish(&md, &publish_req(&ctx, &put, &ready, &v))
        .await
        .unwrap();
    let ver = read::<ObjectVersion>(
        &md,
        &ctx,
        &ObjectVersionKey {
            bucket: put.bucket,
            key: put.key.clone(),
            generation: put.generation,
        },
    )
    .unwrap()
    .record;
    assert_eq!(ver.inline_payload, b);
    assert!(ver.manifest_root.is_none());
    assert_eq!(ver.payload_sha256, digest.to_vec());
    let head = read::<ObjectHead>(
        &md,
        &ctx,
        &ObjectHeadKey {
            bucket: put.bucket,
            key: put.key.clone(),
        },
    )
    .unwrap()
    .record;
    assert!(head.payload_inline && head.manifest_root.is_none());
    let page = read::<ManifestPageBody>(
        &md,
        &ctx,
        &ManifestPageKey {
            bucket: put.bucket,
            key: put.key.clone(),
            manifest: ManifestId::from_bytes([0x71; 16]).unwrap(),
            page: 0,
        },
    );
    assert!(page.is_none(), "an inline version writes no manifest page");

    let pool = HostPool::new(PoolConfig {
        slots: 8,
        slot_bytes: 8192,
        align: 64,
    })
    .unwrap();
    let engine = GetEngine::start(
        md.clone(),
        Arc::clone(&store),
        pool,
        ReadConfig {
            read_workers: 1,
            verify_workers: 1,
            decode_workers: 1,
            depth: 4,
            max_streams: 2,
            readahead: 2,
            respawn: crate::pipeline::stage::DEFAULT_RESPAWN,
        },
    );
    for (range, want, check) in [
        (None, b.clone(), PayloadCheck::DigestVerified),
        (
            nv_stx_types::ByteRange::new(100, 1100),
            b[100..1100].to_vec(),
            PayloadCheck::RecordCrcs,
        ),
    ] {
        let mut read_scope = scope(2);
        read_scope.ops = StoreOps::READ;
        read_scope.writer_epoch = None;
        let req = GetRequest {
            bucket: put.bucket,
            key: put.key.clone(),
            version: VersionSelector::Current,
            range: range.into(),
        };
        let mut g = engine
            .get(
                Arc::clone(&ctx),
                &req,
                read_scope,
                ExecutionGeneration::new(1).unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(g.meta().generation, put.generation);
        let mut got = Vec::new();
        while let Some(item) = g.next().await {
            got.extend_from_slice(item.unwrap().view());
        }
        assert_eq!(got, want, "the GET serves the inline bytes ({range:?})");
        assert_eq!(g.payload_check(), check);
    }

    // a body of more than one record is never inline, even under begin_object
    let two = body(5000);
    let put2 = put_req(two.len() as u64);
    let mut s =
        PutSession::begin_object(&ctx, store.as_ref(), scope(2), &put2, &LIMITS, lease()).unwrap();
    for w in two.chunks(1000) {
        s.write(w, &mut ids).await.unwrap();
    }
    let ready2 = s.finish().unwrap();
    assert!(ready2.inline().is_none());
    assert_eq!(ready2.receipts().len(), 2);
}

/// B4 DENY (INV-IO-19): publication refuses an inline body the verdict did not match (its digest is not the
/// verdict's), before any transaction, and writes nothing.
#[test]
fn deny_inline_body_without_its_verdict_publishes_nothing() {
    let ctx = context();
    let md = Mem::default();
    let st = MemStore::default();
    let b = body(4000);
    let put = put_req(b.len() as u64);
    let mut s = PutSession::begin_object(&ctx, &st, scope(2), &put, &LIMITS, lease()).unwrap();
    block_on(s.write(&b, &mut Counter(0))).unwrap();
    let ready = s.finish().unwrap();
    assert!(ready.inline().is_some());
    // a verdict for this commit and length whose digest is not the body's
    let v = PermitVerdict::for_test(commit(), b.len() as u64);
    let err = block_on(publish(&md, &publish_req(&ctx, &put, &ready, &v))).unwrap_err();
    assert_eq!(err.code(), err::ERR_INTERNAL);
    assert!(
        read::<ObjectVersion>(
            &md,
            &ctx,
            &ObjectVersionKey {
                bucket: put.bucket,
                key: put.key.clone(),
                generation: put.generation,
            },
        )
        .is_none(),
        "nothing is published"
    );
}

/// PRESERVE end to end, multipart (PILOT S2; the path `aws s3 cp` takes for a large object): two parts are written by
/// the PUT session and committed by `commit_part`, the upload is completed by `complete_upload`, and the assembled
/// object is read back through `pipeline::get` from the same stores, whole and by a range that crosses the part
/// boundary. Nothing is built by hand: the part pages, the directory rows, the ASSEMBLY root and the version are the
/// ones those functions wrote. The GET returns exactly the parts' bytes, at the Complete's generation, checked by
/// record CRCs (a multipart version has no `payload_sha256`; SEAM-05 INV-IO-24, INV-IO-28).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn preserve_complete_then_get_round_trip() {
    use crate::pipeline::engine::{GetRequest, VersionSelector};
    use crate::pipeline::get::{GetEngine, PayloadCheck};
    use crate::pipeline::multipart::tests::{seed_bucket, upload_id};
    use crate::pipeline::multipart::{
        CompleteRequest, ListedPart, MIN_PART_SIZE, PartCommitRequest, UploadRequest, commit_part,
        complete_upload, create_upload,
    };
    use crate::pipeline::read::ReadConfig;
    use md5::{Digest as _, Md5};
    use nv_stx_kernel::resources::buffers::{HostPool, PoolConfig};
    use nv_stx_metadata::records::policy_state::Versioning;
    use nv_stx_types::generation::ExecutionGeneration;
    use nv_stx_types::handle::ByteRange;

    const MIB: u64 = 1 << 20;
    // 1 MiB records: part 1 (the 5 MiB non-final minimum) is five records, part 2 one short record
    let limits = EngineLimits {
        record_size: MIB,
        max_inline_records: 16,
        inline_max: 0,
        direct_min_object_bytes: 0,
    };
    let parts: [Vec<u8>; 2] = [
        body(MIN_PART_SIZE as usize),
        (0..3000).map(|i| (i * 7 % 253) as u8).collect(),
    ];
    let all = parts.concat();
    let ctx = context();
    let md = Mem::default();
    let store = Arc::new(RoundTripStore::default());
    let okey = ObjectKey::from_wire_bytes(b"photos/a.jpg").unwrap();
    let bucket = BucketId::from_bytes([3; 16]).unwrap();
    let now_ns = 1_762_000_000_000_000_000;

    seed_bucket(&md, &ctx, Versioning::Unversioned);
    create_upload(
        &md,
        &UploadRequest {
            ctx: &ctx,
            bucket,
            key: &okey,
            upload_id: upload_id(),
            generation: InternalGenerationId::from_bytes([0xCE; 16]).unwrap(),
            commit_id: CommitId::from_bytes([0xC1; 16]).unwrap(),
            now_ns,
            placement_generation: 7,
            checksum_alg: 0,
            handoff_event_id: nv_stx_types::id::OutboxEventId::from_bytes([0x25; 16]).unwrap(),
            versioning: None,
            retention_time: None,
        },
    )
    .await
    .unwrap();

    // each part through the PUT session and its permit verdict, then commit_part; one record-ID counter, so no two
    // parts share a record
    let mut ids = Counter(0);
    let mut etags = Vec::new();
    for (i, p) in parts.iter().enumerate() {
        let n = i as u8;
        let mut put = put_req(p.len() as u64);
        put.generation = InternalGenerationId::from_bytes([0x21 + n; 16]).unwrap();
        let mut s =
            PutSession::begin(&ctx, store.as_ref(), scope(2), &put, &limits, lease()).unwrap();
        for w in p.chunks(64 * 1024) {
            s.write(w, &mut ids).await.unwrap();
        }
        let ready = s.finish().unwrap();
        let commit_id = CommitId::from_bytes([0x31 + n; 16]).unwrap();
        let v = ready
            .verdict(
                commit_id,
                [0x5A; 16],
                p.len() as u64,
                ready.sha256().expect("whole digest"),
            )
            .unwrap();
        let etag = format!("\"{}\"", hex(Md5::digest(p).as_slice())).into_bytes();
        let staged = PublishRequest {
            commit_id,
            manifest_id: ManifestId::from_bytes([0x81 + n; 16]).unwrap(),
            receipts: ready.receipts(),
            etag: etag.clone(),
            committed_at_ns: now_ns as i64,
            placement_generation: 7,
            ..PublishRequest::test_default(&ctx, &put, &v)
        };
        commit_part(
            &md,
            &PartCommitRequest {
                leaves: &[],
                staged: &staged,
                upload_id: upload_id(),
                part_number: u16::from(n) + 1,
                checksum_alg: 0,
                checksum: None,
            },
        )
        .await
        .unwrap();
        etags.push(etag);
    }

    let listed: Vec<ListedPart<'_>> = etags
        .iter()
        .zip(1..)
        .map(|(e, n)| ListedPart {
            part_number: n,
            etag: e,
            checksum_alg: 0,
            checksum: &[],
        })
        .collect();
    let generation = InternalGenerationId::from_bytes([0xA7; 16]).unwrap();
    let out = complete_upload(
        &md,
        &CompleteRequest {
            expected_head: None,
            if_none_match_any: false,
            ctx: &ctx,
            bucket,
            key: &okey,
            upload_id: upload_id(),
            generation,
            commit_id: CommitId::from_bytes([0xC5; 16]).unwrap(),
            manifest_id: ManifestId::from_bytes([0xA8; 16]).unwrap(),
            parts: &listed,
            committed_at_ns: now_ns as i64 + 1,
            placement_generation: 7,
            handoff_event_id: nv_stx_types::id::OutboxEventId::from_bytes([0x27; 16]).unwrap(),
            committed_event_id: None,
            audit: crate::pipeline::multipart::tests::complete_audit(),
            metadata: None,
            gated: None,
            gate: None,
            release: None,
            versioning: None,
            retention_time: None,
            metered: false,
            metering_event_id: None,
        },
    )
    .await
    .unwrap();
    assert_eq!(out.generation, generation);
    assert_eq!(out.logical_length, all.len() as u64);
    let mut binary = Vec::new();
    for p in &parts {
        binary.extend_from_slice(Md5::digest(p).as_slice());
    }
    assert_eq!(
        out.etag,
        format!("\"{}-2\"", hex(Md5::digest(&binary).as_slice())).into_bytes()
    );

    let pool = HostPool::new(PoolConfig {
        slots: 8,
        slot_bytes: MIB,
        align: 64,
    })
    .unwrap();
    let engine = GetEngine::start(
        md.clone(),
        Arc::clone(&store),
        pool,
        ReadConfig {
            read_workers: 1,
            verify_workers: 1,
            decode_workers: 1,
            depth: 4,
            max_streams: 2,
            readahead: 2,
            respawn: crate::pipeline::stage::DEFAULT_RESPAWN,
        },
    );
    // whole; then from part 1's last record to the end of part 2 (whole records on both sides of the boundary, as this
    // store serves whole-record reads only)
    for (range, want) in [
        (None, &all[..]),
        (
            ByteRange::new(4 * MIB, all.len() as u64),
            &all[4 * MIB as usize..],
        ),
    ] {
        let mut read_scope = scope(2);
        read_scope.ops = StoreOps::READ;
        read_scope.writer_epoch = None;
        let req = GetRequest {
            bucket,
            key: okey.clone(),
            version: VersionSelector::Current,
            range: range.into(),
        };
        let mut g = engine
            .get(
                Arc::clone(&ctx),
                &req,
                read_scope,
                ExecutionGeneration::new(1).unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(g.meta().generation, generation);
        assert_eq!(g.meta().logical_length, all.len() as u64);
        let mut got = Vec::new();
        while let Some(item) = g.next().await {
            got.extend_from_slice(item.unwrap().view());
        }
        assert_eq!(got.len(), want.len(), "{range:?}");
        assert!(
            got == want,
            "the GET returns exactly the parts' bytes ({range:?})"
        );
        assert_eq!(g.payload_check(), PayloadCheck::RecordCrcs);
    }
}

// ---------------------------------------------------------------- PILOT chunked PUT (above one inline page)

/// Record IDs past the `u8` [`Counter`]'s 255: a 1 GiB PUT has 256 records.
struct Seq(u32);
impl RecordIds for Seq {
    fn record_id(&mut self) -> Result<RecordId, NvStxError> {
        self.0 += 1;
        let mut b = [0xEE; 16];
        b[..4].copy_from_slice(&self.0.to_be_bytes());
        Ok(RecordId::from_bytes(b).unwrap())
    }
}

/// `n` kernel-minted chunk identity pairs, none equal to the PUT's commit (0x61) or manifest (0x71).
fn chunk_ids(n: usize) -> Vec<ChunkIds> {
    chunk_ids_at(n, 0)
}

/// [`chunk_ids`] shifted by `from`, for a second attempt's fresh identities.
fn chunk_ids_at(n: usize, from: u8) -> Vec<ChunkIds> {
    (0..n)
        .map(|i| ChunkIds {
            commit_id: CommitId::from_bytes([0x90 + from + i as u8; 16]).unwrap(),
            manifest_id: ManifestId::from_bytes([0xB0 + from + i as u8; 16]).unwrap(),
        })
        .collect()
}

/// Python: `hashlib.sha256(bytes(i % 251 for i in range(1 << 30))).hexdigest()`, streamed (the body is [`body`]'s
/// pattern at 1 GiB).
const SHA256_BODY_1GIB: &str = "9cc5601236c455c6af19a76e64d2d95953a93b10eeb8b8b756a57090e1499b3e";

/// PRESERVE end to end, a 1 GiB single PUT (PILOT, the XO's GO of 6 November 2026): 4 MiB records, so 256 records in
/// 16 chunk sub-manifests of 16 records under one ASSEMBLY root. The session writes the body in 1 MiB windows (never
/// held whole), `publish` stages each chunk in its own transaction with its own marker and then publishes the version,
/// whose root page is the ASSEMBLY of the 16 chunk manifests and whose field 21 is the engine's whole-object SHA-256
/// (equal to the Python literal). The GET reads it back from the same stores: whole, byte-equal, with the whole-object
/// digest verified (`DigestVerified`); and by a range that crosses the first chunk boundary, checked by record CRCs.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn preserve_chunked_put_round_trip_one_gib() {
    use crate::pipeline::engine::{GetRequest, VersionSelector};
    use crate::pipeline::get::{GetEngine, PayloadCheck};
    use crate::pipeline::read::ReadConfig;
    use nv_stx_format::manifest::{AuthTagPolicy, Entries, decode_manifest_page};
    use nv_stx_kernel::resources::buffers::{HostPool, PoolConfig};
    use nv_stx_metadata::authority::ManifestPageKey;
    use nv_stx_metadata::records::record_directory::ManifestPageBody;
    use nv_stx_types::generation::ExecutionGeneration;
    use nv_stx_types::handle::ByteRange;

    const MIB: u64 = 1 << 20;
    const LEN: u64 = 1 << 30;
    // the pattern of `body`, long enough for any piece (a 1 MiB PUT window, a 4 MiB GET record) at any offset mod 251
    let pattern = body((4 * MIB + 251) as usize);
    let at = |off: u64, len: u64| {
        let s = (off % 251) as usize;
        &pattern[s..s + len as usize]
    };

    let ctx = context();
    let md = Mem::default();
    let store = Arc::new(RoundTripStore::default());
    let put = put_req(LEN);
    let mut s = PutSession::begin(
        &ctx,
        store.as_ref(),
        scope(2),
        &put,
        &EngineLimits::DEFAULT,
        lease(),
    )
    .unwrap();
    let mut ids = Seq(0);
    let mut off = 0;
    while off < LEN {
        s.write(at(off, MIB), &mut ids).await.unwrap();
        off += MIB;
    }
    let ready = s.finish().unwrap();
    assert_eq!(ready.receipts().len(), 256);
    assert_eq!(hex(ready.sha256().expect("whole digest")), SHA256_BODY_1GIB);
    let v = ready
        .verdict(commit(), [0x5A; 16], LEN, &unhex(SHA256_BODY_1GIB))
        .unwrap();
    let chunks = chunk_ids(chunk_count(ready.receipts().len()));
    assert_eq!(chunks.len(), 16);
    let manifest_id = ManifestId::from_bytes([0x71; 16]).unwrap();
    let out = publish(
        &md,
        &PublishRequest {
            commit_id: commit(),
            manifest_id,
            receipts: ready.receipts(),
            etag: b"\"e\"".to_vec(),
            committed_at_ns: 1,
            chunks: &chunks,
            ..PublishRequest::test_default(&ctx, &put, &v)
        },
    )
    .await
    .unwrap();
    assert_eq!((out.version_seq, out.generation), (1, put.generation));
    // 16 chunk commits, each with its own marker, then the version's
    let markers: Vec<Vec<u8>> =
        md.0.lock()
            .unwrap()
            .markers
            .iter()
            .map(|m| m.commit_id.clone())
            .collect();
    assert_eq!(markers.len(), 17);
    assert_eq!(markers[16], commit().as_bytes().to_vec());
    // the version's root is the ASSEMBLY of the 16 chunk manifests, each covering 64 MiB
    let root = read::<ManifestPageBody>(
        &md,
        &ctx,
        &ManifestPageKey {
            bucket: put.bucket,
            key: put.key.clone(),
            manifest: manifest_id,
            page: 0,
        },
    )
    .unwrap();
    let page = decode_manifest_page(root.record.as_bytes(), AuthTagPolicy::Absent).unwrap();
    assert!(page.root && page.assembly);
    assert_eq!(page.object_logical_length, LEN);
    let Entries::Part(parts) = &page.entries else {
        panic!("an ASSEMBLY root holds part entries");
    };
    assert_eq!(parts.len(), 16);
    for (i, (p, c)) in parts.iter().zip(&chunks).enumerate() {
        assert_eq!(p.part_manifest_id, *c.manifest_id.as_bytes());
        assert_eq!(
            (p.logical_start, p.logical_end),
            (i as u64 * 64 * MIB, (i as u64 + 1) * 64 * MIB)
        );
    }
    let ver = read::<ObjectVersion>(
        &md,
        &ctx,
        &ObjectVersionKey {
            bucket: put.bucket,
            key: put.key.clone(),
            generation: put.generation,
        },
    )
    .unwrap()
    .record;
    assert_eq!(hex(&ver.payload_sha256), SHA256_BODY_1GIB);

    let pool = HostPool::new(PoolConfig {
        slots: 8,
        slot_bytes: 4 * MIB,
        align: 64,
    })
    .unwrap();
    let engine = GetEngine::start(
        md.clone(),
        Arc::clone(&store),
        pool,
        ReadConfig {
            read_workers: 1,
            verify_workers: 1,
            decode_workers: 1,
            depth: 4,
            max_streams: 2,
            readahead: 2,
            respawn: crate::pipeline::stage::DEFAULT_RESPAWN,
        },
    );
    // whole; then records 15 and 16, across the boundary of chunks 0 and 1 (this store serves whole records only)
    for (range, start, end, check) in [
        (None, 0, LEN, PayloadCheck::DigestVerified),
        (
            ByteRange::new(60 * MIB, 68 * MIB),
            60 * MIB,
            68 * MIB,
            PayloadCheck::RecordCrcs,
        ),
    ] {
        let mut read_scope = scope(2);
        read_scope.ops = StoreOps::READ;
        read_scope.writer_epoch = None;
        let req = GetRequest {
            bucket: put.bucket,
            key: put.key.clone(),
            version: VersionSelector::Current,
            range: range.into(),
        };
        // each GET is its own request with its own 5 s deadline: the 1 GiB PUT above can outlast the PUT's context
        // on a slow (aarch64 debug) build, and a read must not inherit a deadline the write already spent
        let mut g = engine
            .get(
                context(),
                &req,
                read_scope,
                ExecutionGeneration::new(1).unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(g.meta().generation, put.generation);
        assert_eq!(g.meta().logical_length, LEN);
        // compared as it streams: the 1 GiB body is never held twice
        let mut off = start;
        while let Some(item) = g.next().await {
            let item = item.unwrap();
            let got = item.view();
            assert!(
                got == at(off, got.len() as u64),
                "the GET returns exactly the PUT's bytes at {off} ({range:?})"
            );
            off += got.len() as u64;
        }
        assert_eq!(off, end, "{range:?}");
        assert_eq!(g.payload_check(), check, "{range:?}");
    }
}

/// DENY (PILOT chunked PUT): a crash after a chunk leaves only unreferenced staging. Twenty 4 KiB records are two
/// chunks; the second chunk's commit is undetermined (as a crash between the chunks would leave it). The PUT ends
/// definitely, `IO_CANDIDATE_ABANDONED`, never an unknown outcome: the version transaction never began, so no head,
/// version or PUT marker exists, and the first chunk's page and directory rows are staged with nothing referencing
/// them (their reclaim is CP-017's). The same holds when every chunk is staged and the version transaction then fails
/// (conflicting past the retries): `IO_PUBLISH_CONFLICT`, both chunks staged, nothing published. PRESERVE: the same
/// body under fresh identities then publishes on the same store.
#[test]
fn deny_crash_after_a_chunk_leaves_only_unreferenced_staging() {
    use nv_stx_metadata::authority::{ManifestPageKey, RecordDirectoryKey};
    use nv_stx_metadata::records::record_directory::{ManifestPageBody, RecordDirectoryEntry};

    let b = body(4096 * 20);
    let ctx = context();
    let st = MemStore::default();
    let put = put_req(b.len() as u64);
    let mut s = PutSession::begin(&ctx, &st, scope(2), &put, &LIMITS, lease()).unwrap();
    let mut ids = Counter(0);
    block_on(s.write(&b, &mut ids)).unwrap();
    let ready = s.finish().unwrap();
    let v = ready
        .verdict(
            commit(),
            [0x5A; 16],
            b.len() as u64,
            ready.sha256().expect("whole digest"),
        )
        .unwrap();
    let chunks = chunk_ids(chunk_count(ready.receipts().len()));
    assert_eq!(chunks.len(), 2);
    let req = || PublishRequest {
        commit_id: commit(),
        receipts: ready.receipts(),
        etag: b"\"e\"".to_vec(),
        committed_at_ns: 1,
        chunks: &chunks,
        ..PublishRequest::test_default(&ctx, &put, &v)
    };
    // D37 K2: a chunk's page and its records' directory entries sit in the PUT's object group
    let page = |md: &Mem, c: &ChunkIds| {
        read::<ManifestPageBody>(
            md,
            &ctx,
            &ManifestPageKey {
                bucket: put.bucket,
                key: put.key.clone(),
                manifest: c.manifest_id,
                page: 0,
            },
        )
        .is_some()
    };
    let directory = |md: &Mem, i: usize| {
        read::<RecordDirectoryEntry>(
            md,
            &ctx,
            &RecordDirectoryKey {
                bucket: put.bucket,
                key: put.key.clone(),
                record: ready.receipts()[i].record_id,
            },
        )
        .is_some()
    };
    let version = |md: &Mem| {
        read::<ObjectVersion>(
            md,
            &ctx,
            &ObjectVersionKey {
                bucket: put.bucket,
                key: put.key.clone(),
                generation: put.generation,
            },
        )
    };

    // the second chunk's commit is undetermined
    let md = Mem::default();
    md.0.lock().unwrap().ambiguous_on.insert(2);
    let e = block_on(publish(&md, &req())).unwrap_err();
    assert_eq!(e.code(), io::IO_CANDIDATE_ABANDONED);
    assert!(read::<ObjectHead>(&md, &ctx, &head_key()).is_none());
    assert!(version(&md).is_none());
    {
        let s = md.0.lock().unwrap();
        // one marker, the first chunk's; never the PUT's
        assert_eq!(s.markers.len(), 1);
        assert_eq!(
            s.markers[0].commit_id,
            chunks[0].commit_id.as_bytes().to_vec()
        );
        assert_eq!(s.begins, 2, "the version transaction never began");
    }
    assert!(page(&md, &chunks[0]) && (0..16).all(|i| directory(&md, i)));
    assert!(!page(&md, &chunks[1]) && (16..20).all(|i| !directory(&md, i)));
    // WP-D0-13 task 6 (XO ruling, 7 November 2026): the first chunk's own transaction committed the durable handoff
    // of every chunk the PUT meant to stage, so CP-017 learns of the staged rows although no version names them
    let staged = |md: &Mem| {
        crate::pipeline::publication::tests::handoffs(md, &ctx)
            .into_iter()
            .filter(|(_, _, h)| {
                matches!(h, crate::pipeline::gc_handoff::Handoff::StagedChunks { .. })
            })
            .collect::<Vec<_>>()
    };
    let expected = |cs: &[ChunkIds], lease: StagingLeaseId| {
        crate::pipeline::gc_handoff::Handoff::StagedChunks {
            bucket: put.bucket,
            key: put.key.clone(),
            generation: put.generation,
            lease,
            chunks: cs.iter().map(|c| c.manifest_id).collect(),
        }
    };
    let p = crate::pipeline::gc_handoff::partition(put.bucket, &put.key);
    assert_eq!(
        staged(&md),
        vec![(
            p,
            1,
            expected(&chunks, ready.receipts()[0].staging_lease_id)
        )]
    );

    // PRESERVE on the same store: the client's restart is a new attempt (new records, commit, manifest and chunks),
    // and the abandoned chunk's staging does not stand in its way
    let restart_commit = CommitId::from_bytes([0x62; 16]).unwrap();
    let mut s = PutSession::begin(&ctx, &st, scope(2), &put, &LIMITS, lease()).unwrap();
    let mut fresh = Counter(100);
    block_on(s.write(&b, &mut fresh)).unwrap();
    let again = s.finish().unwrap();
    let v2 = again
        .verdict(
            restart_commit,
            [0x5A; 16],
            b.len() as u64,
            again.sha256().expect("whole digest"),
        )
        .unwrap();
    let restart_chunks = chunk_ids_at(2, 0x10);
    let out = block_on(publish(
        &md,
        &PublishRequest {
            commit_id: restart_commit,
            manifest_id: ManifestId::from_bytes([0x72; 16]).unwrap(),
            receipts: again.receipts(),
            etag: b"\"e\"".to_vec(),
            committed_at_ns: 1,
            chunks: &restart_chunks,
            ..PublishRequest::test_default(&ctx, &put, &v2)
        },
    ))
    .unwrap();
    assert_eq!(out.commit_id, restart_commit);
    assert!(version(&md).is_some());

    // every chunk staged, then the version transaction conflicts past its retries
    let md = Mem::default();
    md.0.lock().unwrap().conflict_on = (3..=6).collect();
    let e = block_on(publish(&md, &req())).unwrap_err();
    assert_eq!(e.code(), io::IO_PUBLISH_CONFLICT);
    assert!(read::<ObjectHead>(&md, &ctx, &head_key()).is_none());
    assert!(version(&md).is_none());
    assert!(chunks.iter().all(|c| page(&md, c)) && (0..20).all(|i| directory(&md, i)));
    // the handoff committed once, with the first chunk; the later chunks and the failed version wrote none
    assert_eq!(
        staged(&md),
        vec![(
            p,
            1,
            expected(&chunks, ready.receipts()[0].staging_lease_id)
        )]
    );
}

/// PRESERVE (the XO's check while the chunk reclaimer is deferred, 6 November 2026): a chunked PUT that dies after its
/// first chunk (the second chunk's commit undetermined, as a storage kill between them leaves it) leaves unreferenced
/// staging behind; a NEW PUT of the same key (a fresh generation, commit, manifest, chunks and records, as the lb and a
/// restarted storage mint them) still publishes over it, and a GET of the key returns exactly the new object, at the new
/// generation, with its whole-object digest verified.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn preserve_a_new_put_after_a_failed_chunked_put_publishes_and_reads_back() {
    use crate::pipeline::engine::{GetRequest, VersionSelector};
    use crate::pipeline::get::{GetEngine, PayloadCheck};
    use crate::pipeline::read::ReadConfig;
    use nv_stx_kernel::resources::buffers::{HostPool, PoolConfig};
    use nv_stx_types::generation::ExecutionGeneration;

    let ctx = context();
    let md = Mem::default();
    let store = Arc::new(RoundTripStore::default());

    // the failed PUT: twenty 4 KiB records, two chunks; the second chunk's commit is undetermined
    let old = body(4096 * 20);
    let put = put_req(old.len() as u64);
    let mut s = PutSession::begin(&ctx, store.as_ref(), scope(2), &put, &LIMITS, lease()).unwrap();
    let mut ids = Seq(0);
    s.write(&old, &mut ids).await.unwrap();
    let ready = s.finish().unwrap();
    let v = ready
        .verdict(
            commit(),
            [0x5A; 16],
            old.len() as u64,
            ready.sha256().expect("whole digest"),
        )
        .unwrap();
    let chunks = chunk_ids(2);
    md.0.lock().unwrap().ambiguous_on.insert(2);
    let e = publish(
        &md,
        &PublishRequest {
            tso_ordered: false,
            chunks: &chunks,
            audit_event_id: nv_stx_types::id::AuditEventId::from_bytes([0xA3; 16]).unwrap(),
            outbox_event_id: nv_stx_types::id::OutboxEventId::from_bytes([0x22; 16]).unwrap(),
            handoff_event_id: nv_stx_types::id::OutboxEventId::from_bytes([0x23; 16]).unwrap(),
            staged_event_id: Some(nv_stx_types::id::OutboxEventId::from_bytes([0x24; 16]).unwrap()),
            answered: false,
            committed_event_id: None,
            metering_event_id: None,
            gate: None,
            job: None,
            backup: None,
            versioning: None,
            ..publish_req(&ctx, &put, &ready, &v)
        },
    )
    .await
    .unwrap_err();
    assert_eq!(e.code(), io::IO_CANDIDATE_ABANDONED);
    assert!(read::<ObjectHead>(&md, &ctx, &head_key()).is_none());

    // the new PUT of the same key: another body and length, every identity fresh
    let new: Vec<u8> = (0..4096 * 19 + 123).map(|i| (i * 7 % 253) as u8).collect();
    let mut put2 = put_req(new.len() as u64);
    put2.generation = InternalGenerationId::from_bytes([0x12; 16]).unwrap();
    let commit2 = CommitId::from_bytes([0x62; 16]).unwrap();
    let mut s = PutSession::begin(&ctx, store.as_ref(), scope(2), &put2, &LIMITS, lease()).unwrap();
    let mut ids2 = Seq(1000);
    for w in new.chunks(5000) {
        s.write(w, &mut ids2).await.unwrap();
    }
    let ready2 = s.finish().unwrap();
    let v2 = ready2
        .verdict(
            commit2,
            [0x5A; 16],
            new.len() as u64,
            ready2.sha256().expect("whole digest"),
        )
        .unwrap();
    let chunks2 = chunk_ids_at(2, 0x10);
    let out = publish(
        &md,
        &PublishRequest {
            commit_id: commit2,
            manifest_id: ManifestId::from_bytes([0x72; 16]).unwrap(),
            receipts: ready2.receipts(),
            etag: b"\"e2\"".to_vec(),
            committed_at_ns: 2,
            chunks: &chunks2,
            ..PublishRequest::test_default(&ctx, &put2, &v2)
        },
    )
    .await
    .unwrap();
    assert_eq!((out.generation, out.commit_id), (put2.generation, commit2));

    let pool = HostPool::new(PoolConfig {
        slots: 8,
        slot_bytes: 8192,
        align: 64,
    })
    .unwrap();
    let engine = GetEngine::start(
        md.clone(),
        Arc::clone(&store),
        pool,
        ReadConfig {
            read_workers: 1,
            verify_workers: 1,
            decode_workers: 1,
            depth: 4,
            max_streams: 2,
            readahead: 2,
            respawn: crate::pipeline::stage::DEFAULT_RESPAWN,
        },
    );
    let mut read_scope = scope(2);
    read_scope.ops = StoreOps::READ;
    read_scope.writer_epoch = None;
    let req = GetRequest {
        bucket: put2.bucket,
        key: put2.key.clone(),
        version: VersionSelector::Current,
        range: None.into(),
    };
    let mut g = engine
        .get(
            Arc::clone(&ctx),
            &req,
            read_scope,
            ExecutionGeneration::new(1).unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(g.meta().generation, put2.generation);
    assert_eq!(g.meta().logical_length, new.len() as u64);
    let mut got = Vec::new();
    while let Some(item) = g.next().await {
        got.extend_from_slice(item.unwrap().view());
    }
    assert!(got == new, "the GET returns exactly the new object");
    assert_eq!(g.payload_check(), PayloadCheck::DigestVerified);
}

/// DENY (PILOT chunked PUT): chunk identities that are missing, miscounted or reused are refused before any
/// transaction; a multipart part (no chunk identities) keeps the one-page bound.
#[test]
fn deny_chunk_identities_that_do_not_fit() {
    let b = body(4096 * 20);
    let ctx = context();
    let st = MemStore::default();
    let put = put_req(b.len() as u64);
    let mut s = PutSession::begin(&ctx, &st, scope(2), &put, &LIMITS, lease()).unwrap();
    let mut ids = Counter(0);
    block_on(s.write(&b, &mut ids)).unwrap();
    let ready = s.finish().unwrap();
    let v = ready
        .verdict(
            commit(),
            [0x5A; 16],
            b.len() as u64,
            ready.sha256().expect("whole digest"),
        )
        .unwrap();
    let two = chunk_ids(2);
    let mut reused = chunk_ids(2);
    reused[1].manifest_id = reused[0].manifest_id;
    let mut own = chunk_ids(2);
    own[0].commit_id = commit();
    for (chunks, want) in [
        (Vec::new(), err::ERR_UNSUPPORTED),
        (chunk_ids(1), err::ERR_INTERNAL),
        (chunk_ids(3), err::ERR_INTERNAL),
        (reused, err::ERR_INTERNAL),
        (own, err::ERR_INTERNAL),
    ] {
        let md = Mem::default();
        let e = block_on(publish(
            &md,
            &PublishRequest {
                tso_ordered: false,
                chunks: &chunks,
                audit_event_id: nv_stx_types::id::AuditEventId::from_bytes([0xA3; 16]).unwrap(),
                outbox_event_id: nv_stx_types::id::OutboxEventId::from_bytes([0x22; 16]).unwrap(),
                handoff_event_id: nv_stx_types::id::OutboxEventId::from_bytes([0x23; 16]).unwrap(),
                staged_event_id: Some(
                    nv_stx_types::id::OutboxEventId::from_bytes([0x24; 16]).unwrap(),
                ),
                answered: false,
                ..publish_req(&ctx, &put, &ready, &v)
            },
        ))
        .unwrap_err();
        assert_eq!(e.code(), want, "{} chunk ids", chunks.len());
        assert_eq!(md.0.lock().unwrap().begins, 0);
    }
    // PRESERVE: the right identities publish
    let md = Mem::default();
    block_on(publish(
        &md,
        &PublishRequest {
            tso_ordered: false,
            chunks: &two,
            audit_event_id: nv_stx_types::id::AuditEventId::from_bytes([0xA3; 16]).unwrap(),
            outbox_event_id: nv_stx_types::id::OutboxEventId::from_bytes([0x22; 16]).unwrap(),
            handoff_event_id: nv_stx_types::id::OutboxEventId::from_bytes([0x23; 16]).unwrap(),
            staged_event_id: Some(nv_stx_types::id::OutboxEventId::from_bytes([0x24; 16]).unwrap()),
            answered: false,
            committed_event_id: None,
            metering_event_id: None,
            gate: None,
            job: None,
            backup: None,
            versioning: None,
            ..publish_req(&ctx, &put, &ready, &v)
        },
    ))
    .unwrap();
    // a one-page PUT given chunk identities is a wiring fault
    let small = put_req(5000);
    let mut s = PutSession::begin(&ctx, &st, scope(2), &small, &LIMITS, lease()).unwrap();
    block_on(s.write(&body(5000), &mut ids)).unwrap();
    let r = s.finish().unwrap();
    let v = r
        .verdict(commit(), [0x5A; 16], 5000, &unhex(SHA256_BODY_5000))
        .unwrap();
    let e = block_on(publish(
        &Mem::default(),
        &PublishRequest {
            tso_ordered: false,
            chunks: &two,
            audit_event_id: nv_stx_types::id::AuditEventId::from_bytes([0xA3; 16]).unwrap(),
            outbox_event_id: nv_stx_types::id::OutboxEventId::from_bytes([0x22; 16]).unwrap(),
            handoff_event_id: nv_stx_types::id::OutboxEventId::from_bytes([0x23; 16]).unwrap(),
            staged_event_id: Some(nv_stx_types::id::OutboxEventId::from_bytes([0x24; 16]).unwrap()),
            answered: false,
            committed_event_id: None,
            metering_event_id: None,
            gate: None,
            job: None,
            backup: None,
            versioning: None,
            ..publish_req(&ctx, &small, &r, &v)
        },
    ))
    .unwrap_err();
    assert_eq!(e.code(), err::ERR_INTERNAL);
}

/// The PROFILE_CONTEXT of every record a PUT under policy generation `policy` writes.
fn profile_contexts_at(policy: u64) -> Vec<Vec<u8>> {
    let st = MemStore::default();
    let ctx = context_at(
        bucket_ctx(),
        nv_stx_types::profile::TrustClass::TrustedInfrastructure,
        policy,
    );
    let b = body(3 * 4096);
    let mut s = PutSession::begin(
        &ctx,
        &st,
        scope(2),
        &put_req(b.len() as u64),
        &LIMITS,
        lease(),
    )
    .unwrap();
    let mut ids = Counter(0);
    block_on(s.write(&b, &mut ids)).unwrap();
    s.finish().unwrap();
    let w = st.0.lock().unwrap();
    assert!(!w.tlvs.is_empty());
    w.tlvs
        .iter()
        .map(|t| {
            let pc: Vec<&Tlv> = t.iter().filter(|x| x.typ == TLV_PROFILE_CONTEXT).collect();
            assert_eq!(pc.len(), 1, "exactly one PROFILE_CONTEXT per record");
            assert_eq!(
                pc[0].flags,
                TLV_CRITICAL | TLV_IN_AAD,
                "critical and in the AAD"
            );
            pc[0].value.clone()
        })
        .collect()
}

/// SEAM-04 §3.9: every record's PROFILE_CONTEXT carries the request's policy generation at bytes 32..40 (u64 LE), the
/// IN_AAD input an encrypted record's associated data takes from the record's own bytes (§3.11). Two PUTs under
/// generations 4 and 9 write the same context except those eight bytes; the reserved bytes 26..32 stay zero.
#[test]
fn preserve_profile_context_carries_the_policy_generation() {
    let (at4, at9) = (profile_contexts_at(4), profile_contexts_at(9));
    for (a, b) in at4.iter().zip(&at9) {
        assert_eq!(a.len(), 40);
        assert_eq!(a[32..40], 4u64.to_le_bytes());
        assert_eq!(b[32..40], 9u64.to_le_bytes());
        assert_eq!(a[..32], b[..32], "only the generation differs");
        assert!(a[26..32].iter().all(|x| *x == 0), "reserved bytes zero");
    }
}

/// WP-D0-13 task 6 PR-2 (the XO's condition 3): a chunked PUT that fails between its chunk staging and its version
/// commit (the second chunk's commit undetermined) leaves its first chunk's rows `Protected` and its StagedChunks
/// handoff. CP-017's outbox consumer waits while a request still holds the PUT's lease; once none does, it retires
/// exactly those rows, and its persisted cursor makes a second pass a no-op. PRESERVE: a chunked PUT that published
/// hands the same event over, and the consumer retires nothing of it (its version references the chunks).
#[test]
fn staged_rows_of_a_chunked_put_that_never_published_retire_through_the_outbox_consumer() {
    use crate::pipeline::gc_handoff::partition;
    use crate::pipeline::reclaim::{LiveLeases, consume_handoffs};
    use nv_stx_errors::Deadline;
    use nv_stx_metadata::authority::RecordDirectoryKey;
    use nv_stx_metadata::records::record_directory::{ProtectionState, RecordDirectoryEntry};

    let b = body(4096 * 20);
    let ctx = context();
    let st = MemStore::default();
    let put = put_req(b.len() as u64);
    let mut s = PutSession::begin(&ctx, &st, scope(2), &put, &LIMITS, lease()).unwrap();
    let mut ids = Counter(0);
    block_on(s.write(&b, &mut ids)).unwrap();
    let ready = s.finish().unwrap();
    let v = ready
        .verdict(
            commit(),
            [0x5A; 16],
            b.len() as u64,
            ready.sha256().expect("whole digest"),
        )
        .unwrap();
    let chunks = chunk_ids(chunk_count(ready.receipts().len()));
    let req = || PublishRequest {
        commit_id: commit(),
        receipts: ready.receipts(),
        etag: b"\"e\"".to_vec(),
        committed_at_ns: 1,
        chunks: &chunks,
        ..PublishRequest::test_default(&ctx, &put, &v)
    };
    // D37 K2: the staged chunks' directory entries sit in the PUT's object group
    let state = |md: &Mem, i: usize| {
        read::<RecordDirectoryEntry>(
            md,
            &ctx,
            &RecordDirectoryKey {
                bucket: put.bucket,
                key: put.key.clone(),
                record: ready.receipts()[i].record_id,
            },
        )
        .map(|r| r.record.protection_state)
    };
    let next = std::cell::Cell::new(0u8);
    let mint = || {
        next.set(next.get() + 1);
        Ok(
            CommitId::from_bytes([0xE7, next.get(), 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1])
                .unwrap(),
        )
    };
    let maint = nv_stx_metadata::authority::MetadataScope::for_maintenance(
        &ctx,
        Deadline::after(
            std::time::Instant::now(),
            std::time::Duration::from_secs(30),
        ),
    );
    let p = partition(put.bucket, &put.key);
    let live = LiveLeases::default();
    let consume = |md: &Mem| {
        block_on(consume_handoffs(
            md,
            &maint,
            p,
            put.bucket,
            &live,
            u64::MAX,
            7_000,
            mint,
        ))
        .unwrap()
    };

    // the failed PUT: the first chunk is staged, the second chunk's commit is undetermined
    let md = Mem::default();
    md.0.lock().unwrap().ambiguous_on.insert(2);
    assert_eq!(
        block_on(publish(&md, &req())).unwrap_err().code(),
        io::IO_CANDIDATE_ABANDONED
    );
    let protected = Some(ProtectionState::Protected as i32);
    assert!((0..16).all(|i| state(&md, i) == protected));
    // a request still holds the lease (the PUT could still publish): the consumer waits, its cursor unmoved
    let hold = live.hold(lease());
    let c = consume(&md);
    assert!(c.stopped && c.events == 0 && c.retired_rows == 0);
    assert!((0..16).all(|i| state(&md, i) == protected));
    drop(hold);
    // no holder: exactly the staged rows retire, and the cursor moves past the handoff
    let c = consume(&md);
    assert_eq!((c.events, c.retired_rows, c.stopped), (1, 16, false));
    let retiring = Some(ProtectionState::Retiring as i32);
    assert!((0..16).all(|i| state(&md, i) == retiring));
    assert!((16..20).all(|i| state(&md, i).is_none()), "never staged");
    // the persisted cursor: a second pass reads nothing new
    assert_eq!(consume(&md), Default::default());

    // PRESERVE: the PUT that published hands the same event over; nothing of it retires
    let md = Mem::default();
    block_on(publish(&md, &req())).unwrap();
    let c = consume(&md);
    assert_eq!(
        (c.events, c.retired_rows, c.stopped),
        (2, 0, false),
        "the handoff and the audit event"
    );
    assert!((0..20).all(|i| state(&md, i) == protected));
}

/// B4 M1 PRESERVE: an unversioned overwrite of an inline object frees the old inline value. Two inline PUTs at one
/// key; the second commits the `gc.handoff` of the first, and CP-017's consumer, on that handoff, deletes the first
/// version's rows (version, order, release), so its bytes no longer sit in TiKV. The current version is untouched
/// and still inline, and a second pass deletes nothing (the cursor persisted, the rows are gone).
#[test]
fn an_overwrite_frees_the_old_inline_value() {
    use crate::pipeline::gc_handoff::partition;
    use crate::pipeline::multipart::tests::seed_bucket;
    use crate::pipeline::reclaim::{LiveLeases, consume_handoffs};
    use nv_stx_errors::Deadline;
    use nv_stx_metadata::authority::{MetadataScope, ObjectVersionOrderKey, VersionReleaseRowKey};
    use nv_stx_metadata::records::policy_state::Versioning;
    use nv_stx_metadata::records::publication::{ObjectVersionOrder, VersionReleaseRow};
    use std::time::{Duration, Instant};

    let ctx = context();
    let md = Mem::default();
    seed_bucket(&md, &ctx, Versioning::Unversioned);
    let st = MemStore::default();
    let first = put_req(4000);
    let mut second = put_req(3000);
    second.generation = InternalGenerationId::from_bytes([0x12; 16]).unwrap();
    for (put, n) in [(&first, 0x61u8), (&second, 0x62)] {
        let b = body(put.len as usize);
        let mut s = PutSession::begin_object(&ctx, &st, scope(2), put, &LIMITS, lease()).unwrap();
        block_on(s.write(&b, &mut Counter(0))).unwrap();
        let ready = s.finish().unwrap();
        assert!(ready.inline().is_some(), "{n:#x} is inline");
        let id = CommitId::from_bytes([n; 16]).unwrap();
        let digest = *ready.sha256().expect("whole digest");
        let v = ready.verdict(id, [0x5A; 16], put.len, &digest).unwrap();
        let req = PublishRequest {
            tso_ordered: false,
            commit_id: id,
            manifest_id: ManifestId::from_bytes([n.wrapping_add(0x10); 16]).unwrap(),
            audit_event_id: nv_stx_types::id::AuditEventId::from_bytes([n.wrapping_add(0x20); 16])
                .unwrap(),
            outbox_event_id: nv_stx_types::id::OutboxEventId::from_bytes(
                [n.wrapping_add(0x30); 16],
            )
            .unwrap(),
            handoff_event_id: nv_stx_types::id::OutboxEventId::from_bytes(
                [n.wrapping_add(0x40); 16],
            )
            .unwrap(),
            staged_event_id: None,
            answered: false,
            ..publish_req(&ctx, put, &ready, &v)
        };
        block_on(publish(&md, &req)).unwrap();
    }
    let version = |p: &PutRequest| {
        read::<ObjectVersion>(
            &md,
            &ctx,
            &ObjectVersionKey {
                bucket: p.bucket,
                key: p.key.clone(),
                generation: p.generation,
            },
        )
        .map(|v| v.record)
    };
    let old = version(&first).expect("the overwritten version is still there before the sweep");
    assert_eq!(old.inline_payload, body(4000));
    let order = ObjectVersionOrderKey {
        bucket: first.bucket,
        key: first.key.clone(),
        version_seq: old.version_seq,
    };
    let release = VersionReleaseRowKey {
        bucket: first.bucket,
        key: first.key.clone(),
        generation: first.generation,
    };
    assert!(read::<ObjectVersionOrder>(&md, &ctx, &order).is_some());
    assert!(read::<VersionReleaseRow>(&md, &ctx, &release).is_some());

    let scope = MetadataScope::for_maintenance(
        &ctx,
        Deadline::after(Instant::now(), Duration::from_secs(30)),
    );
    let mut next = 0u8;
    let mut mint = || -> Result<CommitId, NvStxError> {
        next += 1;
        Ok(CommitId::from_bytes([0xE0, next, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1]).unwrap())
    };
    let live = LiveLeases::default();
    let p = partition(first.bucket, &first.key);
    let c = block_on(consume_handoffs(
        &md,
        &scope,
        p,
        first.bucket,
        &live,
        u64::MAX,
        1_000,
        &mut mint,
    ))
    .unwrap();
    // two audit events and one handoff; the handoff deletes the three rows of the inline version
    assert_eq!((c.events, c.retired_rows, c.stopped), (3, 3, false));
    assert!(version(&first).is_none(), "the old inline value is freed");
    assert!(read::<ObjectVersionOrder>(&md, &ctx, &order).is_none());
    assert!(read::<VersionReleaseRow>(&md, &ctx, &release).is_none());
    let cur = version(&second).expect("the current version is untouched");
    assert_eq!(cur.inline_payload, body(3000));
    let again = block_on(consume_handoffs(
        &md,
        &scope,
        p,
        first.bucket,
        &live,
        u64::MAX,
        1_000,
        &mut mint,
    ))
    .unwrap();
    assert_eq!(again.retired_rows, 0, "nothing is left to free");
}

/// S3.5 slice 2, condition 5 (SEAM-16 §3.17): the supersede and reclaim path of a derived (inline) version. An
/// unversioned overwrite supersedes it: that commit removes neither its version row nor its DerivedArtifact 0x17 row
/// (only the `gc.handoff`), so the two stay together; CP-017's consumer then deletes the version's rows and its lineage
/// row in one transaction, leaving no orphan. PRESERVE: the current (ordinary) version is untouched and has no row.
#[test]
fn s35_a_superseded_derived_version_and_its_lineage_row_are_reclaimed_together() {
    use crate::pipeline::gc_handoff::partition;
    use crate::pipeline::multipart::tests::seed_bucket;
    use crate::pipeline::publication::tests::{has_lineage_row, make_derived};
    use crate::pipeline::reclaim::{LiveLeases, consume_handoffs};
    use nv_stx_errors::Deadline;
    use nv_stx_metadata::authority::MetadataScope;
    use nv_stx_metadata::records::policy_state::Versioning;
    use std::time::{Duration, Instant};

    let ctx = context();
    let md = Mem::default();
    seed_bucket(&md, &ctx, Versioning::Unversioned);
    let st = MemStore::default();
    let first = put_req(4000);
    let mut second = put_req(3000);
    second.generation = InternalGenerationId::from_bytes([0x12; 16]).unwrap();
    let version = |p: &PutRequest| {
        read::<ObjectVersion>(
            &md,
            &ctx,
            &ObjectVersionKey {
                bucket: p.bucket,
                key: p.key.clone(),
                generation: p.generation,
            },
        )
        .map(|v| v.record)
    };
    for (put, n) in [(&first, 0x61u8), (&second, 0x62)] {
        let b = body(put.len as usize);
        let mut s = PutSession::begin_object(&ctx, &st, scope(2), put, &LIMITS, lease()).unwrap();
        block_on(s.write(&b, &mut Counter(0))).unwrap();
        let ready = s.finish().unwrap();
        assert!(ready.inline().is_some(), "{n:#x} is inline");
        let id = CommitId::from_bytes([n; 16]).unwrap();
        let digest = *ready.sha256().expect("whole digest");
        let v = ready.verdict(id, [0x5A; 16], put.len, &digest).unwrap();
        let req = PublishRequest {
            tso_ordered: false,
            commit_id: id,
            manifest_id: ManifestId::from_bytes([n.wrapping_add(0x10); 16]).unwrap(),
            audit_event_id: nv_stx_types::id::AuditEventId::from_bytes([n.wrapping_add(0x20); 16])
                .unwrap(),
            outbox_event_id: nv_stx_types::id::OutboxEventId::from_bytes(
                [n.wrapping_add(0x30); 16],
            )
            .unwrap(),
            handoff_event_id: nv_stx_types::id::OutboxEventId::from_bytes(
                [n.wrapping_add(0x40); 16],
            )
            .unwrap(),
            staged_event_id: None,
            ..publish_req(&ctx, put, &ready, &v)
        };
        block_on(publish(&md, &req)).unwrap();
        if n == 0x61 {
            // the first version is a derived one: field 24 and its 0x17 row, as its publication commits them
            make_derived(&md, &ctx, 0x11);
        }
    }
    // the supersede left the derived version and its row in place, together
    assert!(version(&first).is_some_and(|v| v.lineage().is_some()));
    assert!(has_lineage_row(&md, &ctx, 0x11));
    let scope = MetadataScope::for_maintenance(
        &ctx,
        Deadline::after(Instant::now(), Duration::from_secs(30)),
    );
    let mut next = 0u8;
    let mut mint = || -> Result<CommitId, NvStxError> {
        next += 1;
        Ok(CommitId::from_bytes([0xE0, next, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1]).unwrap())
    };
    let commits = md.0.lock().unwrap().commits;
    let c = block_on(consume_handoffs(
        &md,
        &scope,
        partition(first.bucket, &first.key),
        first.bucket,
        &LiveLeases::default(),
        u64::MAX,
        1_000,
        &mut mint,
    ))
    .unwrap();
    assert!(!c.stopped);
    assert!(
        version(&first).is_none(),
        "the derived version is reclaimed"
    );
    assert!(!has_lineage_row(&md, &ctx, 0x11), "with its lineage row");
    assert!(
        md.0.lock().unwrap().commits > commits,
        "reclaim committed (the version and its row in its one drop transaction)"
    );
    let cur = version(&second).expect("the current version is untouched");
    assert!(cur.lineage().is_none());
    assert!(!has_lineage_row(&md, &ctx, 0x12));
}

/// A CompleteMultipartUpload that replaces an inline object frees the old inline value: the Complete commits the
/// `gc.handoff` of the inline version it supersedes, and CP-017's consumer deletes that version's three rows.
#[test]
fn a_complete_over_an_inline_object_frees_its_value() {
    use crate::pipeline::gc_handoff::partition;
    use crate::pipeline::multipart::tests::{E1, complete, create, part, seed_bucket};
    use crate::pipeline::reclaim::{LiveLeases, consume_handoffs};
    use nv_stx_errors::Deadline;
    use nv_stx_metadata::authority::MetadataScope;
    use nv_stx_metadata::records::policy_state::Versioning;
    use std::time::{Duration, Instant};

    let ctx = context();
    let md = Mem::default();
    seed_bucket(&md, &ctx, Versioning::Unversioned);
    let st = MemStore::default();
    let put = put_req(4000);
    let b = body(4000);
    let mut s = PutSession::begin_object(&ctx, &st, scope(2), &put, &LIMITS, lease()).unwrap();
    block_on(s.write(&b, &mut Counter(0))).unwrap();
    let ready = s.finish().unwrap();
    assert!(ready.inline().is_some());
    let digest = *ready.sha256().expect("whole digest");
    let v = ready
        .verdict(commit(), [0x5A; 16], put.len, &digest)
        .unwrap();
    block_on(publish(&md, &publish_req(&ctx, &put, &ready, &v))).unwrap();
    let old = ObjectVersionKey {
        bucket: put.bucket,
        key: put.key.clone(),
        generation: put.generation,
    };
    assert!(read::<ObjectVersion>(&md, &ctx, &old).is_some());

    let k = put.key.as_bytes().to_vec();
    create(&md, &ctx, &k).unwrap();
    part(&md, &ctx, 1, 0x21, 0x31).unwrap();
    let out = complete(&md, &ctx, &k, &[(1, E1)], 0xC5).unwrap();
    let scope = MetadataScope::for_maintenance(
        &ctx,
        Deadline::after(Instant::now(), Duration::from_secs(30)),
    );
    let c = block_on(consume_handoffs(
        &md,
        &scope,
        partition(put.bucket, &put.key),
        put.bucket,
        &LiveLeases::default(),
        u64::MAX,
        1_000,
        {
            let mut n = 0u8;
            move || -> Result<CommitId, NvStxError> {
                n += 1;
                Ok(
                    CommitId::from_bytes([0xE7, n, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1])
                        .unwrap(),
                )
            }
        },
    ))
    .unwrap();
    assert_eq!((c.retired_rows, c.stopped), (3, false));
    assert!(
        read::<ObjectVersion>(&md, &ctx, &old).is_none(),
        "the old inline value is freed"
    );
    let cur = ObjectVersionKey {
        generation: out.generation,
        ..old
    };
    assert!(
        read::<ObjectVersion>(&md, &ctx, &cur).is_some(),
        "the completed object is untouched"
    );
}

// ---- S6.27: striping over a two-pool DriveIo double ------------------------------------------------------------

const POOL_A: DriveId = [0xA1; 16];
const POOL_B: DriveId = [0xB2; 16];

/// What the drive double saw.
#[derive(Default)]
struct DriveLog {
    /// Every job in submission order: its pool and its records' ID bytes.
    jobs: Vec<(DriveId, Vec<u8>)>,
    /// Whether each job (same order) names a stream.
    streams: Vec<bool>,
    /// Every record's payload by its ID byte.
    payloads: Vec<(u8, Vec<u8>)>,
    /// S6.27: every record of parts by its ID byte: each part's (address, length), in order (its payload above is the
    /// parts joined, by the test).
    parts: Vec<(u8, Vec<(usize, usize)>)>,
    /// The records submitted so far.
    records: usize,
    /// The jobs submitted and not yet answered, now and at most.
    live: usize,
    most: usize,
    /// The order jobs were answered in (indices into `jobs`).
    answered: Vec<usize>,
    /// A job held past its gate this many polls was released anyway (the test would otherwise hang).
    forced: bool,
}

/// A node's drives, one pool each. A job is submitted at its first poll and answered at a later one; `gate` holds a job
/// until a later job is submitted or every record is, `slow` holds one pool's jobs for a few extra polls, `fail` refuses
/// one pool's jobs and `liar` answers with receipts naming the other pool.
struct FakeDrives {
    pools: Vec<DriveId>,
    log: Arc<Mutex<DriveLog>>,
    planned: usize,
    gate: bool,
    slow: Option<DriveId>,
    fail: Option<DriveId>,
    liar: bool,
}

impl FakeDrives {
    fn new(planned: usize) -> Self {
        Self {
            pools: vec![POOL_A, POOL_B],
            log: Arc::default(),
            planned,
            gate: false,
            slow: None,
            fail: None,
            liar: false,
        }
    }
    fn log(&self) -> std::sync::MutexGuard<'_, DriveLog> {
        self.log.lock().unwrap()
    }
}

fn drive_receipt(scope: &StoreScope, r: &OwnedRecord, pool: DriveId) -> DurabilityReceipt {
    DurabilityReceipt {
        receipt_version: 1,
        record_id: r.record_id,
        tenant: scope.tenant,
        namespace: scope.namespace,
        security_domain: r.security_domain,
        node: NodeId::from_bytes([8; 16]).unwrap(),
        locator: RecordLocatorV1 {
            span_len: 8192,
            offset: 8192,
            segment_generation: 1,
            pool_id: pool,
            allocation_id: *scope.allocation.as_bytes(),
            segment_id: [0x33; 16],
            prefix_crc: 7,
        },
        allocation_generation: scope.allocation_generation,
        logical_length: r.logical_length,
        stored_length: r.logical_length,
        prefix_crc32c: 1,
        // the whole stored payload's CRC-32C (one buffer, or the shared parts in order), as CP-014's lane issues it
        payload_crc32c: r
            .parts
            .iter()
            .fold(nv_stx_format::crc32c::crc32c(&r.payload), |c, p| {
                nv_stx_format::crc32c::crc32c_append(c, p)
            }),
        representation: r.representation,
        flush_profile: FlushProfile::XfsBufferedFdatasync,
        qualification: Qualification::DevelopmentOnly,
        sync_seq: 1,
        writer_epoch: scope.writer_epoch.unwrap(),
        staging_lease_id: r.staging_lease,
        provider_digest: ArtifactDigest::from_cbe([0x42; 32]),
        scope_capability: scope.capability,
    }
}

impl crate::pipeline::drive_io::DriveIo for FakeDrives {
    fn pools(&self) -> &[DriveId] {
        &self.pools
    }

    async fn write(&self, pool: DriveId, job: WriteJob) -> WriteDone {
        let index = {
            let mut l = self.log();
            l.jobs.push((
                pool,
                job.records
                    .iter()
                    .map(|r| r.record_id.as_bytes()[0])
                    .collect(),
            ));
            l.streams.push(job.stream.is_some());
            l.records += job.records.len();
            l.live += 1;
            l.most = l.most.max(l.live);
            l.jobs.len() - 1
        };
        let mut polls = 0u32;
        core::future::poll_fn(|cx| {
            let mut l = self.log();
            let gated = self.gate && l.jobs.len() <= index + 1 && l.records < self.planned;
            let slow = self.slow == Some(pool) && polls < 3;
            // a job is never answered at the poll that submits it, as a drive's worker never is
            if (gated || slow || polls == 0) && polls < 10_000 {
                polls += 1;
                cx.waker().wake_by_ref();
                return core::task::Poll::Pending;
            }
            l.forced |= gated;
            l.live -= 1;
            l.answered.push(index);
            core::task::Poll::Ready(())
        })
        .await;
        if self.fail == Some(pool) {
            return WriteDone {
                receipts: Err(refuse(err::ERR_DEPENDENCY_UNAVAILABLE)),
                payloads: job.records.into_iter().map(|r| r.payload).collect(),
            };
        }
        let named = if self.liar {
            *self.pools.iter().find(|p| **p != pool).unwrap()
        } else {
            pool
        };
        let receipts = job
            .records
            .iter()
            .map(|r| drive_receipt(&job.scope, r, named))
            .collect();
        let mut l = self.log();
        for r in &job.records {
            l.payloads
                .push((r.record_id.as_bytes()[0], r.payload.clone()));
            // S6.27: a record of parts: its parts joined (by the test), and where they live
            if !r.parts.is_empty() {
                if let Some(last) = l.payloads.last_mut() {
                    last.1 = r.parts.concat();
                }
                l.parts
                    .push((r.record_id.as_bytes()[0], ptr_ranges(&r.parts)));
            }
        }
        WriteDone {
            receipts: Ok(receipts),
            payloads: job.records.into_iter().map(|r| r.payload).collect(),
        }
    }
}

/// The session's scope (`scope(2)`, allocation 21) and the same namespace's allocation on the other pool (22).
fn other_pool_scope() -> StoreScope {
    StoreScope {
        allocation: AllocationId::from_bytes([22; 16]).unwrap(),
        ..scope(2)
    }
}

/// A plan over [`POOL_A`] and [`POOL_B`] whose home (the session's scope) is index `start`.
fn plan(drives: &FakeDrives, start: usize, mode: StripeMode) -> StripePlan<'_> {
    let mut scopes = vec![(POOL_A, other_pool_scope()), (POOL_B, other_pool_scope())];
    scopes[start].1 = scope(2);
    StripePlan {
        drives,
        scopes,
        start,
        mode,
    }
}

/// Writes `b` in windows of `window` through a session on `budget` striped by `plan`; whether the stripe applied, the
/// first write error, and `finish`.
fn striped_over(
    st: &MemStore,
    b: &[u8],
    window: usize,
    budget: &'static GatherBudget,
    plan: StripePlan<'_>,
) -> (bool, Option<NvStxError>, Result<PutReady, NvStxError>) {
    let ctx = context();
    let mut s = PutSession::begin_with(
        &ctx,
        st,
        scope(2),
        &put_req(b.len() as u64),
        &LIMITS,
        lease(),
        budget,
    )
    .unwrap();
    let on = s.set_stripe(&ctx, plan).unwrap();
    assert_eq!(on, s.on_drives());
    let mut ids = Counter(0);
    let mut first_err = None;
    for w in b.chunks(window) {
        if let Err(e) = block_on(s.write(w, &mut ids)) {
            first_err = Some(e);
            break;
        }
    }
    (on, first_err, s.finish())
}

/// The pools each record went to, by record ID byte (1-based, as `Counter` mints them).
fn record_pools(log: &DriveLog) -> Vec<DriveId> {
    let mut by_record: Vec<(u8, DriveId)> = log
        .jobs
        .iter()
        .flat_map(|(p, rs)| rs.iter().map(move |r| (*r, *p)))
        .collect();
    by_record.sort_unstable();
    by_record.into_iter().map(|(_, p)| p).collect()
}

/// S4.32 S5k (debug only): a single-node 4+2 one-stripe PUT logs exactly one `io.put: an erasure-coded member is
/// durable` line per member at DEBUG: members 0..5 once each, all naming the one PUT (`ec.put`) and its stripe
/// (`ec.stripe`, the ID the minter drew), `ec.k = 4`, `ec.m = 2`, the local node, and each `ec.put_us` within the PUT's
/// own elapsed time (the oracle: the test's clock, started before `set_ec` and read after `finish`).
#[cfg(feature = "ec-provisional")]
#[test]
fn s5k_ec_put_single_node_logs_one_durable_line_per_member() {
    use crate::pipeline::ec::{CoderBufs, EcMember, EcPlan, ParityCoder};
    use nv_stx_format::stripe::{
        CODING_MATRIX_VERSION_1, CODING_SCHEME_SOFTWARE_CAUCHY_PROVISIONAL,
    };
    use nv_stx_types::id::EcGroupId;

    /// The provisional scheme's code with zero parity: the durable lines are under test, not the arithmetic.
    struct ZeroParity;
    impl ParityCoder for ZeroParity {
        fn scheme(&self) -> (u16, u16) {
            (
                CODING_SCHEME_SOFTWARE_CAUCHY_PROVISIONAL,
                CODING_MATRIX_VERSION_1,
            )
        }
        fn encode(&self, _: u8, _: u8, bufs: CoderBufs) -> Result<CoderBufs, NvStxError> {
            Ok(bufs)
        }
        fn reconstruct(&self, _: u8, _: u8, _: u64, _: CoderBufs) -> Result<CoderBufs, NvStxError> {
            Err(refuse(err::ERR_UNSUPPORTED))
        }
    }
    /// [`Counter`]'s record IDs, and one stripe ID.
    struct StripeIds(Counter);
    impl RecordIds for StripeIds {
        fn record_id(&mut self) -> Result<RecordId, NvStxError> {
            self.0.record_id()
        }
        fn ec_group_id(&mut self) -> Result<EcGroupId, NvStxError> {
            Ok(EcGroupId::from_bytes([0xEC; 16]).unwrap())
        }
    }
    static BUDGET: GatherBudget = GatherBudget::new(1 << 20);
    const POOLS: [DriveId; 6] = [
        [0xC0; 16], [0xC1; 16], [0xC2; 16], [0xC3; 16], [0xC4; 16], [0xC5; 16],
    ];
    const DURABLE: &str = "io.put: an erasure-coded member is durable";

    let (capture, _logs) = crate::pipeline::capture::Capture::install();
    let st = MemStore::default();
    let drives = FakeDrives {
        pools: POOLS.to_vec(),
        ..FakeDrives::new(4)
    };
    // four records of 4096 (the last short): one stripe of k = 4
    let b = body(3 * 4096 + 100);
    let ctx = context();
    let begun = std::time::Instant::now();
    let mut s = PutSession::begin_with(
        &ctx,
        &st,
        scope(2),
        &put_req(b.len() as u64),
        &LIMITS,
        lease(),
        &BUDGET,
    )
    .unwrap();
    let plan = EcPlan {
        k: 4,
        m: 2,
        coder: Arc::new(ZeroParity),
        drives: &drives,
        members: POOLS
            .iter()
            .map(|p| EcMember::Local {
                pool: *p,
                scope: scope(2),
            })
            .collect(),
        peers: None,
        topology_generation: 1,
    };
    assert!(s.set_ec(&ctx, plan).unwrap(), "erasure-coded");
    let mut ids = StripeIds(Counter(0));
    block_on(s.write(&b, &mut ids)).unwrap();
    let ready = s.finish().unwrap();
    let elapsed_us = u64::try_from(begun.elapsed().as_micros()).unwrap();
    assert_eq!(ready.receipts().len(), 4, "the stripe's 4 data receipts");
    assert_eq!(drives.log().jobs.len(), 6, "one job per member");

    let lines = capture.matching(&[("message", DURABLE)]);
    assert_eq!(lines.len(), 6, "one line per member: {lines:?}");
    let field = |l: &crate::pipeline::capture::Fields, k: &str| {
        l.get(k)
            .unwrap_or_else(|| panic!("{k} missing: {l:?}"))
            .clone()
    };
    let mut members: Vec<u64> = lines
        .iter()
        .map(|l| field(l, "ec.member").parse().unwrap())
        .collect();
    members.sort_unstable();
    assert_eq!(members, vec![0, 1, 2, 3, 4, 5], "members 0..5 once each");
    let put = field(&lines[0], "ec.put");
    let stripe = EcGroupId::from_bytes([0xEC; 16]).unwrap().to_string();
    let node = format!("{:?}", NodeId::from_bytes([8; 16]).unwrap());
    for l in &lines {
        assert_eq!(field(l, "level"), "DEBUG", "{l:?}");
        assert_eq!(field(l, "ec.put"), put, "one PUT: {l:?}");
        assert_eq!(field(l, "ec.stripe"), stripe, "its stripe: {l:?}");
        assert_eq!(field(l, "ec.stripes"), "1", "{l:?}");
        assert_eq!(field(l, "ec.k"), "4", "{l:?}");
        assert_eq!(field(l, "ec.m"), "2", "{l:?}");
        assert_eq!(field(l, "ec.node"), node, "the local node: {l:?}");
        let put_us: u64 = field(l, "ec.put_us").parse().unwrap();
        assert!(
            put_us <= elapsed_us,
            "durable at {put_us} us, after the PUT's {elapsed_us} us: {l:?}"
        );
    }
}

/// PRESERVE, variant (i) (S6.27 design §3, record-level): record k of a ten-record PUT goes alone to pool
/// `(h + k) mod 2`, for h = 0 and h = 1; nothing reaches the session's own store; the stored bytes in record order are
/// the body; the receipts are one per record in object order, each naming its pool; the four jobs of a gathered batch
/// are in flight at once.
#[test]
fn stripe_record_places_record_k_on_pool_h_plus_k() {
    static BUDGET: GatherBudget = GatherBudget::new(1 << 20);
    for start in [0usize, 1] {
        let st = MemStore::default();
        let drives = FakeDrives::new(10);
        let b = body(9 * 4096 + 7);
        let (on, err, r) = striped_over(
            &st,
            &b,
            5000,
            &BUDGET,
            plan(&drives, start, StripeMode::Record),
        );
        assert!(on && err.is_none(), "h={start}: {err:?}");
        let r = r.unwrap();
        let pools = [POOL_A, POOL_B];
        let want: Vec<DriveId> = (0..10).map(|k| pools[(start + k) % 2]).collect();
        let log = drives.log();
        assert_eq!(record_pools(&log), want, "h={start}");
        assert!(
            log.jobs.iter().all(|(_, rs)| rs.len() == 1),
            "one record per job"
        );
        assert_eq!(log.most, 4, "a gathered batch's jobs run at once");
        let mut stored = log.payloads.clone();
        stored.sort_by_key(|(id, _)| *id);
        assert_eq!(
            stored.into_iter().flat_map(|(_, p)| p).collect::<Vec<u8>>(),
            b
        );
        assert!(
            st.0.lock().unwrap().payloads.is_empty(),
            "the store wrote nothing"
        );
        assert_eq!(
            r.receipts()
                .iter()
                .map(|x| x.record_id.as_bytes()[0])
                .collect::<Vec<u8>>(),
            (1..=10).collect::<Vec<u8>>(),
            "receipts in object order"
        );
        assert_eq!(
            r.receipts()
                .iter()
                .map(|x| x.locator.pool_id)
                .collect::<Vec<_>>(),
            want,
            "each receipt names its record's pool"
        );
    }
}

/// PRESERVE, variant (ii) (whole batches): batch b of a ten-record PUT (4, 4 and 2 records) goes to pool
/// `(h + b) mod 2`, for h = 0 and h = 1; two batches are in flight at once (the double holds each job until a later one
/// is submitted, so a session that awaited every batch alone would never see two), all answered before the last write
/// returns; the receipts are in object order and the gather budget is whole again after the session.
#[test]
fn stripe_batch_places_batch_b_on_pool_h_plus_b_with_two_in_flight() {
    static BUDGET: GatherBudget = GatherBudget::new(1 << 20);
    for start in [0usize, 1] {
        let st = MemStore::default();
        let mut drives = FakeDrives::new(10);
        drives.gate = true;
        let b = body(9 * 4096 + 7);
        let (on, err, r) = striped_over(
            &st,
            &b,
            5000,
            &BUDGET,
            plan(&drives, start, StripeMode::Batch),
        );
        assert!(on && err.is_none(), "h={start}: {err:?}");
        let r = r.unwrap();
        let pools = [POOL_A, POOL_B];
        let log = drives.log();
        assert_eq!(
            log.jobs,
            vec![
                (pools[start % 2], vec![1, 2, 3, 4]),
                (pools[(start + 1) % 2], vec![5, 6, 7, 8]),
                (pools[start % 2], vec![9, 10]),
            ],
            "h={start}"
        );
        assert_eq!(log.most, 2, "two batches in flight");
        assert!(!log.forced, "no job was released by the harness");
        assert_eq!(log.live, 0, "every job answered before finish");
        assert_eq!(
            r.receipts()
                .iter()
                .map(|x| x.record_id.as_bytes()[0])
                .collect::<Vec<u8>>(),
            (1..=10).collect::<Vec<u8>>()
        );
    }
    assert_eq!(
        BUDGET.left.load(core::sync::atomic::Ordering::Acquire),
        1 << 20,
        "the holds are returned"
    );
}

/// PRESERVE (base batch): a process session pipelines on its own in-flight budget, never on the gather budget that
/// pays every later PUT's 4-record batch (review MED: at c32 pipelining on GATHER left later PUTs at batch 1, 16 syncs
/// per 64 MiB instead of 4).
#[test]
fn a_process_session_pipelines_on_the_inflight_budget_not_the_gather_budget() {
    let st = MemStore::default();
    let s = PutSession::begin(
        &context(),
        &st,
        scope(2),
        &put_req(9 * 4096 + 7),
        &LIMITS,
        lease(),
    )
    .unwrap();
    assert!(core::ptr::eq(s.budget, &INFLIGHT));
    assert!(!core::ptr::eq(s.budget, &GATHER));
}

/// PRESERVE (ii) without budget for a second batch: the stripe still rotates pools, one batch in flight at a time.
#[test]
fn stripe_batch_without_budget_keeps_one_batch_in_flight() {
    // exactly the session's own gather hold (3 extra records), nothing for the stripe's second batch
    static BUDGET: GatherBudget = GatherBudget::new(3 * 4096);
    let st = MemStore::default();
    let drives = FakeDrives::new(10);
    let b = body(9 * 4096 + 7);
    let (on, err, r) = striped_over(&st, &b, 5000, &BUDGET, plan(&drives, 0, StripeMode::Batch));
    assert!(on && err.is_none());
    assert_eq!(r.unwrap().receipts().len(), 10);
    let log = drives.log();
    assert_eq!(log.most, 1);
    assert_eq!(
        log.jobs.iter().map(|(p, _)| *p).collect::<Vec<_>>(),
        vec![POOL_A, POOL_B, POOL_A]
    );
}

/// PRESERVE (receipt order): with pool B's jobs answered last, the jobs complete out of record order, yet the receipts
/// are in object order under both variants.
#[test]
fn stripe_receipts_stay_in_object_order_when_jobs_answer_out_of_order() {
    static BUDGET: GatherBudget = GatherBudget::new(1 << 20);
    for mode in [StripeMode::Record, StripeMode::Batch] {
        let st = MemStore::default();
        let mut drives = FakeDrives::new(10);
        drives.slow = Some(POOL_A);
        let b = body(9 * 4096 + 7);
        let (_, err, r) = striped_over(&st, &b, 5000, &BUDGET, plan(&drives, 0, mode));
        assert!(err.is_none(), "{mode:?}");
        let log = drives.log();
        assert_ne!(
            log.answered,
            (0..log.jobs.len()).collect::<Vec<_>>(),
            "{mode:?}: the harness answered out of order"
        );
        assert_eq!(
            r.unwrap()
                .receipts()
                .iter()
                .map(|x| x.record_id.as_bytes()[0])
                .collect::<Vec<u8>>(),
            (1..=10).collect::<Vec<u8>>(),
            "{mode:?}"
        );
    }
}

/// DENY (SEAM-05 INV-IO-01; S6.27 R2): a refused job on one pool fails the PUT under both variants: the window's write
/// returns the drive's error, every later write is refused, and `finish` gives no `PutReady`, so nothing is published.
#[test]
fn stripe_a_failed_pool_fails_the_put_with_nothing_to_publish() {
    static BUDGET: GatherBudget = GatherBudget::new(1 << 20);
    for mode in [StripeMode::Record, StripeMode::Batch] {
        let st = MemStore::default();
        let mut drives = FakeDrives::new(10);
        drives.fail = Some(POOL_B);
        let ctx = context();
        let b = body(9 * 4096 + 7);
        let mut s = PutSession::begin_with(
            &ctx,
            &st,
            scope(2),
            &put_req(b.len() as u64),
            &LIMITS,
            lease(),
            &BUDGET,
        )
        .unwrap();
        assert!(s.set_stripe(&ctx, plan(&drives, 0, mode)).unwrap());
        let mut ids = Counter(0);
        let mut first = None;
        for w in b.chunks(5000) {
            if let Err(e) = block_on(s.write(w, &mut ids)) {
                first = Some(e);
                break;
            }
        }
        assert_eq!(
            first.map(|e| e.code()),
            Some(err::ERR_DEPENDENCY_UNAVAILABLE),
            "{mode:?}"
        );
        assert_eq!(
            block_on(s.write(b"", &mut ids)).unwrap_err().code(),
            err::ERR_INTERNAL,
            "{mode:?}"
        );
        assert_eq!(
            s.finish().unwrap_err().code(),
            err::ERR_INTERNAL,
            "{mode:?}"
        );
    }
}

/// DENY (SEAM-04 INV-PF-11): a job answered with receipts that name another pool than the one it was sent to is not
/// durable where the body says: the PUT fails.
#[test]
fn stripe_a_receipt_naming_another_pool_fails_the_put() {
    static BUDGET: GatherBudget = GatherBudget::new(1 << 20);
    for mode in [StripeMode::Record, StripeMode::Batch] {
        let st = MemStore::default();
        let mut drives = FakeDrives::new(10);
        drives.liar = true;
        let b = body(9 * 4096 + 7);
        let (_, err, r) = striped_over(&st, &b, 5000, &BUDGET, plan(&drives, 0, mode));
        assert_eq!(err.map(|e| e.code()), Some(err::ERR_INTERNAL), "{mode:?}");
        assert_eq!(r.unwrap_err().code(), err::ERR_INTERNAL, "{mode:?}");
    }
}

/// PRESERVE (the XO's default write path, 12 November 2026): with ONE pool every record still goes through the drives,
/// never the session's own store, and variant (ii) keeps two batches in flight (`max(N, 2)`); the receipts are in
/// object order. A one-record PUT goes whole to the home pool.
#[test]
fn drives_carry_every_write_at_one_pool_with_two_batches_in_flight() {
    static BUDGET: GatherBudget = GatherBudget::new(1 << 20);
    let st = MemStore::default();
    let mut drives = FakeDrives::new(10);
    drives.gate = true;
    let b = body(9 * 4096 + 7);
    let one = StripePlan {
        drives: &drives,
        scopes: vec![(POOL_A, scope(2))],
        start: 0,
        mode: StripeMode::Batch,
    };
    let (on, err, r) = striped_over(&st, &b, 5000, &BUDGET, one);
    assert!(on && err.is_none(), "{err:?}");
    assert_eq!(
        r.unwrap()
            .receipts()
            .iter()
            .map(|x| x.record_id.as_bytes()[0])
            .collect::<Vec<u8>>(),
        (1..=10).collect::<Vec<u8>>()
    );
    assert!(st.0.lock().unwrap().payloads.is_empty(), "nothing inline");
    {
        let log = drives.log();
        assert_eq!(
            log.jobs,
            vec![
                (POOL_A, vec![1, 2, 3, 4]),
                (POOL_A, vec![5, 6, 7, 8]),
                (POOL_A, vec![9, 10]),
            ]
        );
        assert_eq!(log.most, 2, "two batches in flight on one pool");
        assert!(!log.forced);
    }
    // one record, on the home pool (h = 1: pool B)
    let st = MemStore::default();
    let drives = FakeDrives::new(1);
    let (on, err, r) = striped_over(
        &st,
        &body(4000),
        5000,
        &BUDGET,
        plan(&drives, 1, StripeMode::Record),
    );
    assert!(on && err.is_none());
    assert_eq!(r.unwrap().receipts().len(), 1);
    assert_eq!(drives.log().jobs, vec![(POOL_B, vec![1])]);
    assert!(st.0.lock().unwrap().payloads.is_empty());
}

/// PRESERVE: a stream-lane PUT (more records than one page) goes through the drives too, but wholly on its home pool
/// (its stream segments on one pool), one job at a time in order on its stream, whatever the variant; it does not
/// spread. An inline body writes no record, so it never takes the drives.
#[test]
fn drives_take_a_stream_put_whole_on_its_home_pool_and_no_inline_body() {
    static BUDGET: GatherBudget = GatherBudget::new(1 << 20);
    let ctx = context();
    for mode in [StripeMode::Record, StripeMode::Batch] {
        let st = MemStore::default();
        let records = LIMITS.max_inline_records as usize + 1;
        let drives = FakeDrives::new(records);
        let (on, err, r) = striped_over(
            &st,
            &body(records * 4096),
            5000,
            &BUDGET,
            plan(&drives, 1, mode),
        );
        assert!(on && err.is_none(), "{mode:?}: {err:?}");
        assert_eq!(r.unwrap().receipts().len(), records, "{mode:?}");
        let log = drives.log();
        assert!(
            log.jobs.iter().all(|(p, _)| *p == POOL_B),
            "{mode:?}: the home pool"
        );
        assert_eq!(
            log.jobs.iter().map(|(_, rs)| rs.len()).collect::<Vec<_>>(),
            vec![4, 4, 4, 4, 1],
            "{mode:?}: whole batches"
        );
        assert!(log.streams.iter().all(|s| *s), "{mode:?}: on its stream");
        assert_eq!(log.most, 1, "{mode:?}: one job at a time");
    }
    let st = MemStore::default();
    let drives = FakeDrives::new(1);
    let mut s =
        PutSession::begin_object(&ctx, &st, scope(2), &put_req(10), &LIMITS, lease()).unwrap();
    assert!(
        !s.set_stripe(&ctx, plan(&drives, 0, StripeMode::Batch))
            .unwrap()
    );
    assert!(drives.log().jobs.is_empty());
}

/// DENY: a plan with another namespace's scope, a scope without WRITE, a pool not open on the node, the same pool
/// twice, or a home scope that is not the session's is refused before any write, and the session stays unstriped.
#[test]
fn stripe_refuses_a_plan_that_is_not_the_requests_own() {
    static BUDGET: GatherBudget = GatherBudget::new(1 << 20);
    let ctx = context();
    let drives = FakeDrives::new(10);
    let read_only = StoreScope {
        ops: StoreOps::READ,
        writer_epoch: None,
        ..other_pool_scope()
    };
    type Case = (&'static str, Vec<(DriveId, StoreScope)>, usize);
    let cases: Vec<Case> = vec![
        (
            "another namespace",
            vec![(POOL_A, scope(2)), (POOL_B, scope(9))],
            0,
        ),
        ("no WRITE", vec![(POOL_A, scope(2)), (POOL_B, read_only)], 0),
        (
            "pool not open",
            vec![(POOL_A, scope(2)), ([0xEE; 16], other_pool_scope())],
            0,
        ),
        (
            "same pool twice",
            vec![(POOL_A, scope(2)), (POOL_A, other_pool_scope())],
            0,
        ),
        (
            "home not the session's",
            vec![(POOL_A, scope(2)), (POOL_B, other_pool_scope())],
            1,
        ),
    ];
    for (name, scopes, start) in cases {
        let st = MemStore::default();
        let mut s = PutSession::begin_with(
            &ctx,
            &st,
            scope(2),
            &put_req(9 * 4096 + 7),
            &LIMITS,
            lease(),
            &BUDGET,
        )
        .unwrap();
        let p = StripePlan {
            drives: &drives,
            scopes,
            start,
            mode: StripeMode::Record,
        };
        assert!(s.set_stripe(&ctx, p).is_err(), "{name}");
        assert!(!s.striped(), "{name}");
    }
    assert!(drives.log().jobs.is_empty());
}

// WP-M0-20 4c slice 2b: sealed PUT sessions (`PutSession::begin_sealed`). The sealer here is a test double (XOR and
// fixed key TLVs): what is proven is the session's contract with any sealer (every record sealed before it is written,
// under the suite and TLVs the sealer set; a failed or no-op seal writes nothing), not the cipher, which storage's
// CP-011 tests prove against a real KMS.

const SEAL_KEY_CONTEXT: [u8; 40] = [0x4B; 40];

#[derive(Default)]
struct XorSealer {
    calls: Arc<Mutex<usize>>,
    /// Fails the seal of this record (1-based).
    fail_at: Option<usize>,
    /// Answers `Ok` without sealing anything.
    noop: bool,
    /// (S4.3 C2) The lease deadline it reports for its n-th seal (1-based: index n - 1); none past the end.
    deadlines: Vec<u64>,
}

impl RecordSealer for XorSealer {
    fn seal(&mut self, header: &mut RecordHeaderV1, buf: &mut [u8]) -> Result<(), NvStxError> {
        let mut n = self.calls.lock().unwrap();
        *n += 1;
        if self.fail_at == Some(*n) {
            return Err(refuse(err::ERR_DEPENDENCY_UNAVAILABLE));
        }
        if self.noop {
            return Ok(());
        }
        buf.iter_mut().for_each(|b| *b ^= 0x5A);
        header.encryption_code = 0x0202;
        header.encryption_version = 1;
        header.tlvs.push(Tlv {
            typ: nv_stx_format::record::TLV_KEY_CONTEXT,
            flags: TLV_CRITICAL | TLV_IN_AAD,
            value: SEAL_KEY_CONTEXT.to_vec(),
        });
        header.tlvs.push(Tlv {
            typ: nv_stx_format::record::TLV_AEAD_PARAMS,
            flags: TLV_CRITICAL,
            value: vec![0x33; 32],
        });
        header.tlvs.push(Tlv {
            typ: nv_stx_format::record::TLV_WRAPPED_DEK,
            flags: TLV_CRITICAL,
            value: vec![0x77; 60],
        });
        Ok(())
    }

    fn last_lease_deadline_boottime_ns(&self) -> Option<u64> {
        let n = *self.calls.lock().unwrap();
        self.deadlines.get(n.checked_sub(1)?).copied()
    }
}

fn encrypted_ctx() -> Arc<RequestContext> {
    let mut b = bucket_ctx();
    b.encryption.mode = EncryptionSummary::Encrypted {
        suite: PayloadSuite::new(tag(0x0202)).unwrap(),
    };
    context_with(b, TrustClass::TrustedInfrastructure)
}

/// PRESERVE: a sealed PUT writes every record sealed (its stored bytes are the sealer's, never the body's), under the
/// suite the sealer applied, with the PROFILE_CONTEXT first and the three key TLVs after it; the digest is the
/// plaintext body's (the Python `hashlib` literal), and windows fed shared are cut and sealed the same way, from the
/// session's own buffers (no gathered write).
#[test]
fn preserve_sealed_put_writes_every_record_sealed_with_its_key_tlvs() {
    let b = body(3 * 4096 + 7);
    for shared in [false, true] {
        let ctx = encrypted_ctx();
        let st = MemStore::default();
        let sealer = XorSealer::default();
        let calls = sealer.calls.clone();
        let mut s = PutSession::begin_sealed(
            &ctx,
            &st,
            scope(2),
            &put_req(b.len() as u64),
            &LIMITS,
            lease(),
            Box::new(sealer),
        )
        .unwrap();
        assert!(s.sealed());
        let mut ids = Counter(0);
        for w in b.chunks(5000) {
            if shared {
                block_on(s.write_shared(bytes::Bytes::from(w.to_vec()), &mut ids)).unwrap();
            } else {
                block_on(s.write(w, &mut ids)).unwrap();
            }
        }
        let r = s.finish().unwrap();
        assert_eq!(
            hex(r.sha256().expect("whole digest")),
            SHA256_BODY_12295,
            "shared={shared}"
        );
        assert_eq!(*calls.lock().unwrap(), 4, "shared={shared}");
        let w = st.0.lock().unwrap();
        assert_eq!(w.gathered_calls, 0, "shared={shared}");
        let stored: Vec<u8> = w.payloads.concat();
        assert_eq!(stored.len(), b.len());
        assert_ne!(
            stored, b,
            "shared={shared}: the body was written as it came"
        );
        let opened: Vec<u8> = stored.iter().map(|x| x ^ 0x5A).collect();
        assert_eq!(opened, b, "shared={shared}");
        assert_eq!(r.receipts().len(), 4);
        for (rc, tlvs) in r.receipts().iter().zip(&w.tlvs) {
            assert_eq!(rc.representation.encryption, tag(0x0202));
            assert_eq!(rc.representation.compression, RAW.compression);
            let types: Vec<u16> = tlvs.iter().map(|t| t.typ).collect();
            assert_eq!(
                types,
                [
                    TLV_PROFILE_CONTEXT,
                    nv_stx_format::record::TLV_KEY_CONTEXT,
                    nv_stx_format::record::TLV_AEAD_PARAMS,
                    nv_stx_format::record::TLV_WRAPPED_DEK
                ],
                "shared={shared}"
            );
            assert_eq!(tlvs[1].value, SEAL_KEY_CONTEXT);
        }
    }
}

/// DENY: a failed seal fails the PUT with nothing of its batch written, and the session accepts nothing after it; a
/// sealer that answers `Ok` without sealing (no suite, no key TLVs) is refused before its buffer is written.
#[test]
fn deny_a_failed_or_noop_seal_writes_nothing() {
    let b = body(2 * 4096);
    for (name, sealer, code) in [
        (
            "failed",
            XorSealer {
                fail_at: Some(2),
                ..XorSealer::default()
            },
            err::ERR_DEPENDENCY_UNAVAILABLE,
        ),
        (
            "noop",
            XorSealer {
                noop: true,
                ..XorSealer::default()
            },
            err::ERR_INTERNAL,
        ),
    ] {
        let ctx = encrypted_ctx();
        let st = MemStore::default();
        let mut s = PutSession::begin_sealed(
            &ctx,
            &st,
            scope(2),
            &put_req(b.len() as u64),
            &LIMITS,
            lease(),
            Box::new(sealer),
        )
        .unwrap();
        let mut ids = Counter(0);
        let e = block_on(s.write(&b, &mut ids)).unwrap_err();
        assert_eq!(e.code(), code, "{name}");
        {
            let w = st.0.lock().unwrap();
            assert!(w.payloads.is_empty(), "{name}: a record was written");
            assert_eq!(w.write_calls, 0, "{name}");
        }
        let e = block_on(s.write(b"x", &mut ids)).unwrap_err();
        assert_eq!(e.code(), err::ERR_INTERNAL, "{name}");
        assert!(s.finish().is_err(), "{name}");
        assert!(st.0.lock().unwrap().payloads.is_empty(), "{name}");
    }
}

/// q79 slice 3 option (a), lane nv-stx's SEAM-05 ruling condition 1 (raw carriers only). DENY: a sealed (keyed)
/// session is never held one-sync: a body of 3 records (shared lane) does not hold its last record, and a body of 33
/// records (a stream lane, 3 chunks) is not chained. Every record is written sealed, `finish_deferred` hands no record
/// over, and no record carries an OBJECT_META or CHUNK_LINK, so no v7/v8 or link v2 entry ever names a keyed record.
/// PRESERVE: a raw session of each body holds (its last record; as a chain).
#[cfg(feature = "object-meta")]
#[test]
fn q79_s3_a_sealed_session_is_never_held_so_no_crc_entry_names_a_keyed_record() {
    static BUDGET: GatherBudget = GatherBudget::new(1 << 20);
    fn hold_of(n: usize, s: &mut PutSession<'_, MemStore>) -> bool {
        if n > 16 {
            s.defer_chained(chunk_ids(chunk_count(n)))
        } else {
            s.defer_last_record()
        }
    }
    for n in [3usize, 33] {
        let b = body((n - 1) * 4096 + 7);
        let ctx = encrypted_ctx();
        let st = MemStore::default();
        let mut s = PutSession::begin_sealed(
            &ctx,
            &st,
            scope(2),
            &put_req(b.len() as u64),
            &LIMITS,
            lease(),
            Box::new(XorSealer::default()),
        )
        .unwrap();
        assert_eq!(s.stream().is_some(), n > 16, "harness: {n}");
        assert!(!hold_of(n, &mut s), "{n}: a sealed session is never held");
        let mut ids = Counter(0);
        for w in b.chunks(5000) {
            block_on(s.write(w, &mut ids)).unwrap();
        }
        let (r, held) = s.finish_deferred().unwrap();
        assert!(
            held.is_none(),
            "{n}: no record handed over, so no carrier and no entry"
        );
        assert_eq!(r.receipts().len(), n);
        let w = st.0.lock().unwrap();
        assert_eq!(w.payloads.len(), n);
        for t in &w.tlvs {
            assert!(
                t.iter()
                    .all(|x| x.typ != nv_stx_format::object_meta::TLV_OBJECT_META
                        && x.typ != nv_stx_format::object_meta::TLV_CHUNK_LINK),
                "{n}: no mark on a sealed record"
            );
            assert!(
                t.iter()
                    .any(|x| x.typ == nv_stx_format::record::TLV_KEY_CONTEXT),
                "{n}: every record sealed"
            );
        }
        drop(w);
        // PRESERVE: a raw session of the same body holds
        let raw_ctx = context();
        let st = MemStore::default();
        let mut s = PutSession::begin_with(
            &raw_ctx,
            &st,
            scope(2),
            &put_req(b.len() as u64),
            &LIMITS,
            lease(),
            &BUDGET,
        )
        .unwrap();
        assert!(hold_of(n, &mut s), "{n}: a raw session holds");
    }
}

/// DENY: a sealed session needs an encrypted bucket that selects nothing else: a raw bucket, an encrypted bucket that
/// also compresses or deduplicates, and a confidential profile are refused with nothing written and no seal.
#[test]
fn deny_begin_sealed_outside_an_encrypted_only_bucket() {
    let suite = || EncryptionSummary::Encrypted {
        suite: PayloadSuite::new(tag(0x0202)).unwrap(),
    };
    let mut cases: Vec<(&str, BucketContext, TrustClass)> = Vec::new();
    cases.push(("raw", bucket_ctx(), TrustClass::TrustedInfrastructure));
    let mut b = bucket_ctx();
    b.encryption.mode = suite();
    b.compression = Selection::Selected(CodecSelection::new(provider(), tag(0x0102)).unwrap());
    cases.push((
        "encrypted+compression",
        b,
        TrustClass::TrustedInfrastructure,
    ));
    let mut b = bucket_ctx();
    b.encryption.mode = suite();
    b.deduplication = Selection::Selected(DedupSelection::new(provider(), tag(0x0302)).unwrap());
    cases.push(("encrypted+dedup", b, TrustClass::TrustedInfrastructure));
    let mut b = bucket_ctx();
    b.encryption.mode = suite();
    cases.push(("confidential", b, TrustClass::ConfidentialNamespace));
    for (name, b, trust) in cases {
        let ctx = context_with(b, trust);
        let st = MemStore::default();
        let sealer = XorSealer::default();
        let calls = sealer.calls.clone();
        let e = PutSession::begin_sealed(
            &ctx,
            &st,
            scope(2),
            &put_req(10),
            &LIMITS,
            lease(),
            Box::new(sealer),
        )
        .unwrap_err();
        assert_eq!(e.code(), err::ERR_UNSUPPORTED, "{name}");
        assert!(st.0.lock().unwrap().payloads.is_empty(), "{name}");
        assert_eq!(*calls.lock().unwrap(), 0, "{name}");
    }
}

/// S4.3 C2 (R-S43C1-c): a sealed session keeps the OLDEST lease deadline its sealer reported over its records (records
/// sealed under batches of different leases), and the publication guard of its ready body guards that one; a sealer
/// that reports none (no leases) leaves the body unguarded.
#[test]
fn s43c2_a_sealed_session_keeps_the_oldest_lease_deadline_over_its_records() {
    use crate::pipeline::lease_guard::LeaseGuard;
    use crate::pipeline::publication::tests::lease_guard_tests::{StepClock, TIMING};
    let b = body(3 * 4096 + 7);
    for (deadlines, want) in [
        (vec![30, 10, 20, 40], Some(10)),
        (vec![50, 60], Some(50)),
        (Vec::new(), None),
    ] {
        let ctx = encrypted_ctx();
        let st = MemStore::default();
        let sealer = XorSealer {
            deadlines: deadlines.clone(),
            ..XorSealer::default()
        };
        let mut s = PutSession::begin_sealed(
            &ctx,
            &st,
            scope(2),
            &put_req(b.len() as u64),
            &LIMITS,
            lease(),
            Box::new(sealer),
        )
        .unwrap();
        let mut ids = Counter(0);
        block_on(s.write(&b, &mut ids)).unwrap();
        let r = s.finish().unwrap();
        assert_eq!(r.receipts().len(), 4);
        assert_eq!(r.oldest_lease_deadline_ns(), want, "{deadlines:?}");
        let clock = StepClock::at(0);
        assert_eq!(
            LeaseGuard::for_ready(&r, TIMING, &clock).map(|g| g.oldest_deadline_ns()),
            want,
            "{deadlines:?}"
        );
    }
}
