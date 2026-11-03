//! X5-b2b PUT session tests (D36-X5 plan §7). The store double records every write and returns a receipt per record.
//! PRESERVE: windows of any size become the planned records, the bytes stored equal the body, and the engine's SHA-256
//! equals a known answer and a one-shot digest; end to end, the session's receipts publish. DENY: a foreign store scope
//! writes nothing, an over-length body and a store error end the session, and a failed commit gives no outcome.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use super::*;

use std::sync::{Arc, Mutex};

use nv_stx_encoded_store::store::{EncodedRecord, ReadRequest};
use nv_stx_errors::md;
use nv_stx_format::desc::{FlushProfile, Qualification};
use nv_stx_format::locator::RecordLocatorV1;
use nv_stx_types::ArtifactDigest;
use nv_stx_types::id::{
    AllocationId, BucketId, CommitId, InternalGenerationId, ManifestId, NamespaceId, NodeId,
    ScopedCapabilityId, TenantId,
};
use nv_stx_types::name::ObjectKey;

use crate::pipeline::engine::{PutCondition, PutRequest};
use crate::pipeline::publication::tests::{Mem, block_on, context, head};
use crate::pipeline::publication::{PublishRequest, publish};

#[derive(Default)]
struct Written {
    payloads: Vec<Vec<u8>>,
    fail: bool,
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
        if w.fail {
            return Err(refuse(err::ERR_DEPENDENCY_UNAVAILABLE));
        }
        let mut out = Vec::new();
        for r in batch.records {
            let n = w.payloads.len() as u64;
            w.payloads.push(r.payload.to_vec());
            out.push(DurabilityReceipt {
                receipt_version: 1,
                record_id: r.record_id,
                tenant: scope.tenant,
                namespace: scope.namespace,
                security_domain: r.security_domain,
                node: NodeId::from_bytes([8; 16]).unwrap(),
                locator: RecordLocatorV1 {
                    span_len: 4096,
                    // past the segment header block (SEAM-04 FIRST_RECORD_OFFSET), as a real store places it
                    offset: (n + 1) * 4096,
                    segment_generation: 1,
                    pool_id: [0x31; 16],
                    allocation_id: *scope.allocation.as_bytes(),
                    segment_id: [0x33; 16],
                    prefix_crc: 7,
                },
                allocation_generation: scope.allocation_generation,
                logical_length: r.logical_length,
                stored_length: r.logical_length + 64,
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
        _scope: &StoreScope,
        _req: ReadRequest,
        _buf: &'b mut [u8],
    ) -> Result<EncodedRecord<&'b mut [u8]>, NvStxError> {
        Err(refuse(err::ERR_UNSUPPORTED))
    }
}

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
};

fn put_req(len: u64) -> PutRequest {
    PutRequest {
        bucket: BucketId::from_bytes([3; 16]).unwrap(),
        key: ObjectKey::from_wire_bytes(b"photos/a.jpg").unwrap(),
        len,
        conditional: PutCondition::None,
    }
}

fn body(n: usize) -> Vec<u8> {
    (0..n).map(|i| (i % 251) as u8).collect()
}

fn lease() -> StagingLeaseId {
    StagingLeaseId::from_bytes([0x41; 16]).unwrap()
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// PRESERVE: a known answer for the engine's digest (SHA-256 of "abc", FIPS 180-2) through windows of one byte.
#[test]
fn preserve_digest_known_answer() {
    let ctx = context();
    let st = MemStore::default();
    let mut s = PutSession::begin(&ctx, &st, scope(2), &put_req(3), &LIMITS, lease()).unwrap();
    let mut ids = Counter(0);
    for b in b"abc" {
        block_on(s.write(&[*b], &mut ids)).unwrap();
    }
    let r = s.finish().unwrap();
    assert_eq!(
        hex(&r.sha256),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    assert_eq!(r.logical_length, 3);
    assert_eq!(r.receipts.len(), 1);
}

/// PRESERVE: windows that do not align with records still store exactly the body, record by record, and the digest
/// equals a one-shot SHA-256 of the whole body.
#[test]
fn preserve_windows_become_the_planned_records() {
    let ctx = context();
    let st = MemStore::default();
    let b = body(3 * 4096 + 7);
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
    for w in b.chunks(5000) {
        block_on(s.write(w, &mut ids)).unwrap();
    }
    let r = s.finish().unwrap();
    let stored: Vec<u8> = st.0.lock().unwrap().payloads.concat();
    assert_eq!(stored, b);
    assert_eq!(r.receipts.len(), 4);
    assert_eq!(
        r.receipts.iter().map(|x| x.logical_length).sum::<u64>(),
        b.len() as u64
    );
    let one_shot = aws_lc_rs::digest::digest(&SHA256, &b);
    assert_eq!(&r.sha256[..], one_shot.as_ref());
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

fn publish_req<'a>(ctx: &'a RequestContext, r: &'a PutReady) -> PublishRequest<'a> {
    PublishRequest {
        ctx,
        key: ObjectKey::from_wire_bytes(b"photos/a.jpg").unwrap(),
        generation: InternalGenerationId::from_bytes([0x11; 16]).unwrap(),
        commit_id: CommitId::from_bytes([0x61; 16]).unwrap(),
        manifest_id: ManifestId::from_bytes([0x71; 16]).unwrap(),
        receipts: &r.receipts,
        logical_length: r.logical_length,
        etag: b"\"e\"".to_vec(),
        committed_at_ns: 1,
        published_under: None,
    }
}

/// PRESERVE end to end: session, finish, publish. The published head names the generation and the length.
#[test]
fn preserve_end_to_end_put_publishes() {
    let ctx = context();
    let st = MemStore::default();
    let md = Mem::default();
    let b = body(5000);
    let mut s = PutSession::begin(&ctx, &st, scope(2), &put_req(5000), &LIMITS, lease()).unwrap();
    let mut ids = Counter(0);
    block_on(s.write(&b, &mut ids)).unwrap();
    let ready = s.finish().unwrap();
    let out = block_on(publish(&md, &publish_req(&ctx, &ready))).unwrap();
    assert_eq!(out.version_seq, 1);
    let h = head(&md, &ctx);
    assert_eq!(h.record.current, vec![0x11; 16]);
    assert_eq!(h.record.summary.as_ref().unwrap().logical_length, 5000);
}

/// DENY end to end (M-ack): records are durable, but an undetermined commit yields no outcome and no head.
#[test]
fn deny_end_to_end_failed_commit_yields_no_outcome() {
    let ctx = context();
    let st = MemStore::default();
    let md = Mem::default();
    md.0.lock().unwrap().fail_commit = true;
    let mut s = PutSession::begin(&ctx, &st, scope(2), &put_req(10), &LIMITS, lease()).unwrap();
    let mut ids = Counter(0);
    block_on(s.write(&body(10), &mut ids)).unwrap();
    let ready = s.finish().unwrap();
    let e = block_on(publish(&md, &publish_req(&ctx, &ready))).unwrap_err();
    assert_eq!(e.code(), md::MD_AMBIGUOUS_COMMIT);
    assert!(md.0.lock().unwrap().markers.is_empty());
}
