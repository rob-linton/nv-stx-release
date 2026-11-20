//! S4.8 task 3 (slice A): a compressed bucket's PUT and GET through object-io's [`RecordCodec`] injection point, over
//! the in-memory round-trip store, with a test codec whose output is known exactly (a run of one byte value encodes to
//! that byte and its length, anything else is incompressible). The oracles are the test's own bytes and the codec's
//! fixed encoding, never the engine's output compared with itself. The real CP-010 codec over a real CP-014 pool is
//! storage's `cp010_e2e`.
use super::*;
use crate::pipeline::codec::{CodecError, Encoded, RecordCodec};
use crate::pipeline::engine::{GetRequest, VersionSelector};
use crate::pipeline::get::{GetEngine, GetError, Integrity, PayloadCheck, Unsupported};
use crate::pipeline::read::ReadConfig;
use nv_stx_kernel::resources::buffers::{HostPool, PoolConfig};
use nv_stx_types::generation::ExecutionGeneration;
use nv_stx_types::handle::ByteRange;

const LZ4_V3: ReprTag = ReprTag {
    code: 0x0102,
    version: 3,
};

/// A run of one byte value (at least 8 bytes) encodes to the byte then its length (u32 LE): 5 stored bytes. Anything
/// else is incompressible. `poison` writes a length one too long, so the record's CRCs are right and its decode fails.
struct RunCodec {
    poison: bool,
}

impl RecordCodec for RunCodec {
    fn tag(&self) -> ReprTag {
        LZ4_V3
    }
    fn encode(&self, plain: &[u8]) -> Result<Encoded, CodecError> {
        match plain.first() {
            Some(&b) if plain.len() >= 8 && plain.iter().all(|&x| x == b) => {
                let n = u32::try_from(plain.len()).unwrap() + u32::from(self.poison);
                let mut out = vec![b];
                out.extend_from_slice(&n.to_le_bytes());
                Ok(Encoded::Compressed(out))
            }
            _ => Ok(Encoded::Incompressible),
        }
    }
    fn decode(&self, tag: ReprTag, stored: &[u8], out: &mut [u8]) -> Result<(), CodecError> {
        if tag != LZ4_V3 {
            return Err(CodecError::Unsupported);
        }
        let [b, n @ ..] = stored else {
            return Err(CodecError::Malformed);
        };
        let n: [u8; 4] = n.try_into().map_err(|_| CodecError::Malformed)?;
        if u32::from_le_bytes(n) as usize != out.len() {
            return Err(CodecError::Malformed);
        }
        out.fill(*b);
        Ok(())
    }
}

fn compressed_bucket(codec: ReprTag) -> BucketContext {
    let mut b = bucket_ctx();
    b.compression = Selection::Selected(CodecSelection::new(provider(), codec).unwrap());
    b
}

/// Three 4 KiB records: a run of `a` (compressible), a pattern (incompressible) and a short run of `b` (compressible).
fn mixed_body() -> Vec<u8> {
    let mut v = vec![b'a'; 4096];
    v.extend(body(4096));
    v.extend(vec![b'b'; 1000]);
    v
}

fn engine_over(md: &Mem, store: &Arc<RoundTripStore>) -> GetEngine<Mem> {
    let pool = HostPool::new(PoolConfig {
        slots: 8,
        slot_bytes: 8192,
        align: 64,
    })
    .unwrap();
    GetEngine::start(
        md.clone(),
        Arc::clone(store),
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
    )
}

fn read_scope() -> StoreScope {
    let mut s = scope(2);
    s.ops = StoreOps::READ;
    s.writer_epoch = None;
    s
}

/// PUTs `b` into `ctx`'s compressed bucket with `codec` and publishes it; the receipts.
async fn put_compressed(
    ctx: &Arc<RequestContext>,
    md: &Mem,
    store: &RoundTripStore,
    b: &[u8],
    codec: Arc<dyn RecordCodec>,
) -> Vec<DurabilityReceipt> {
    let put = put_req(b.len() as u64);
    let mut s =
        PutSession::begin_compressed(ctx, store, scope(2), &put, &LIMITS, lease(), codec).unwrap();
    assert!(s.compressed());
    let mut ids = Counter(0);
    for w in b.chunks(1000) {
        s.write(w, &mut ids).await.unwrap();
    }
    let ready = s.finish().unwrap();
    assert!(
        ready.inline().is_none(),
        "a compressed body is never inline"
    );
    let sha = *ready.sha256().unwrap();
    let v = ready
        .verdict(commit(), [0x5A; 16], b.len() as u64, &sha)
        .unwrap();
    publish(md, &publish_req(ctx, &put, &ready, &v))
        .await
        .unwrap();
    ready.receipts().to_vec()
}

/// What a GET delivered before it ended, and the failure that ended it (at open or mid-stream).
async fn drain(
    engine: &GetEngine<Mem>,
    ctx: &Arc<RequestContext>,
    range: Option<ByteRange>,
) -> (Vec<u8>, Option<GetError>, Option<PayloadCheck>) {
    let put = put_req(0);
    let req = GetRequest {
        bucket: put.bucket,
        key: put.key,
        version: VersionSelector::Current,
        range: range.into(),
    };
    let exec = ExecutionGeneration::new(1).unwrap();
    let mut g = match engine.get(Arc::clone(ctx), &req, read_scope(), exec).await {
        Ok(g) => g,
        Err(e) => return (Vec::new(), Some(e), None),
    };
    let (mut bytes, mut failure) = (Vec::new(), None);
    while let Some(item) = g.next().await {
        match item {
            Ok(v) => bytes.extend_from_slice(v.view()),
            Err(e) => failure = Some(e),
        }
    }
    (bytes, failure, Some(g.payload_check()))
}

/// ALLOW (SEAM-05 W3 "compress", R6; SEAM-02 §3.11): a three-record body into a compressed bucket is written with the
/// representation applied to each record: the two runs under the codec's tag with exactly the codec's 5 stored bytes
/// (stored < logical, logical the record's 4096 and 1000), the pattern raw (`none`, stored == logical). Published, its
/// GET with the codec returns the body byte for byte (`DigestVerified`: the digest is over the logical bytes), and
/// ranges inside a compressed record, across a compressed and a raw record, and across the raw and the last compressed
/// record return exactly those bytes. DENY: the same version's GET without a codec is refused as an unsupported
/// representation before any read, never served as raw.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn s48_compressed_put_writes_the_applied_representation_and_reads_back() {
    let ctx = context_with(compressed_bucket(LZ4_V3), TrustClass::TrustedInfrastructure);
    let md = Mem::default();
    let store = Arc::new(RoundTripStore::default());
    let b = mixed_body();
    let receipts =
        put_compressed(&ctx, &md, &store, &b, Arc::new(RunCodec { poison: false })).await;
    let compressed = Representation {
        compression: LZ4_V3,
        ..RAW
    };
    let got: Vec<(Representation, u64, u64)> = receipts
        .iter()
        .map(|r| (r.representation, r.logical_length, r.stored_length))
        .collect();
    assert_eq!(
        got,
        [
            (compressed, 4096, 5),
            (RAW, 4096, 4096),
            (compressed, 1000, 5)
        ]
    );
    let with_codec = engine_over(&md, &store);
    assert!(with_codec.set_record_codec(Arc::new(RunCodec { poison: false })));
    let (bytes, failure, check) = drain(&with_codec, &ctx, None).await;
    assert!(failure.is_none(), "{failure:?}");
    assert!(bytes == b, "{} bytes back", bytes.len());
    assert_eq!(check, Some(PayloadCheck::DigestVerified));
    for (lo, hi) in [(100, 200), (4000, 4200), (8000, 8500), (0, 9192)] {
        let r = ByteRange::new(lo, hi).unwrap();
        let (bytes, failure, _) = drain(&with_codec, &ctx, Some(r)).await;
        assert!(failure.is_none(), "{lo}..{hi}: {failure:?}");
        assert!(bytes == b[lo as usize..hi as usize], "{lo}..{hi}");
    }
    let without = engine_over(&md, &store);
    let (bytes, failure, _) = drain(&without, &ctx, None).await;
    assert!(bytes.is_empty());
    let e = failure.expect("no codec: refused");
    assert!(
        matches!(e, GetError::Unsupported(Unsupported::Representation)),
        "{e:?}"
    );
    assert_eq!(e.into_error().code(), err::ERR_UNSUPPORTED);
}

/// DENY (SEAM-05 INV-IO-12): a compressed record whose stored bytes pass every CRC but do not decode to exactly its
/// directory's logical length (the poisoned codec's length is one too long) ends the GET with `IO_INTEGRITY_FAILURE`
/// and no byte of it delivered, never wrong or zero-filled bytes.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn s48_a_compressed_record_that_does_not_decode_is_an_integrity_failure() {
    let ctx = context_with(compressed_bucket(LZ4_V3), TrustClass::TrustedInfrastructure);
    let md = Mem::default();
    let store = Arc::new(RoundTripStore::default());
    let b = vec![b'z'; 4096];
    put_compressed(&ctx, &md, &store, &b, Arc::new(RunCodec { poison: true })).await;
    let engine = engine_over(&md, &store);
    assert!(engine.set_record_codec(Arc::new(RunCodec { poison: false })));
    let (bytes, failure, _) = drain(&engine, &ctx, None).await;
    assert!(bytes.is_empty(), "{} bytes delivered", bytes.len());
    let e = failure.expect("the GET fails");
    assert!(matches!(e, GetError::Integrity(Integrity::Decode)), "{e:?}");
    assert_eq!(e.into_error().code(), io::IO_INTEGRITY_FAILURE);
}

/// DENY (SEAM-05 INV-IO-09): a compressed session is begun only for a bucket that selects exactly the codec's tag and
/// no other transform: a raw bucket, a bucket selecting another codec version, and compression together with
/// encryption are each refused `ERR_UNSUPPORTED` with nothing written. A compressed bucket's plain sessions (whole
/// PUT and part) are refused too, so its body is never written raw. PRESERVE (default off): a raw bucket's plain PUT
/// writes raw records.
#[test]
fn s48_compressed_sessions_are_refused_outside_a_compressed_bucket() {
    let codec = || Arc::new(RunCodec { poison: false }) as Arc<dyn RecordCodec>;
    let mut both = compressed_bucket(LZ4_V3);
    both.encryption.mode = EncryptionSummary::Encrypted {
        suite: PayloadSuite::new(tag(0x0202)).unwrap(),
    };
    let cases = [
        ("raw bucket", bucket_ctx()),
        (
            "another codec version",
            compressed_bucket(ReprTag {
                code: 0x0102,
                version: 1,
            }),
        ),
        ("compression with encryption", both),
    ];
    for (name, b) in cases {
        let ctx = context_with(b, TrustClass::TrustedInfrastructure);
        let st = MemStore::default();
        let e = PutSession::begin_compressed(
            &ctx,
            &st,
            scope(2),
            &put_req(10),
            &LIMITS,
            lease(),
            codec(),
        )
        .unwrap_err();
        assert_eq!(e.code(), err::ERR_UNSUPPORTED, "{name}");
        assert!(st.0.lock().unwrap().payloads.is_empty(), "{name}");
    }
    let ctx = context_with(compressed_bucket(LZ4_V3), TrustClass::TrustedInfrastructure);
    let st = MemStore::default();
    for e in [
        PutSession::begin(&ctx, &st, scope(2), &put_req(10), &LIMITS, lease()).unwrap_err(),
        PutSession::begin_object(&ctx, &st, scope(2), &put_req(10), &LIMITS, lease()).unwrap_err(),
    ] {
        assert_eq!(e.code(), err::ERR_UNSUPPORTED);
    }
    assert!(st.0.lock().unwrap().payloads.is_empty());
    // PRESERVE: default off, a raw bucket's two-record PUT is written raw
    let ctx = context();
    let st = Arc::new(RoundTripStore::default());
    let b = body(5000);
    let mut s = PutSession::begin(
        &ctx,
        st.as_ref(),
        scope(2),
        &put_req(5000),
        &LIMITS,
        lease(),
    )
    .unwrap();
    assert!(!s.compressed());
    let mut ids = Counter(0);
    block_on(s.write(&b, &mut ids)).unwrap();
    let ready = s.finish().unwrap();
    assert_eq!(ready.receipts().len(), 2);
    assert!(
        ready
            .receipts()
            .iter()
            .all(|r| r.representation == RAW && r.stored_length == r.logical_length)
    );
}

/// DENY (SEAM-05 INV-IO-11): a version whose record is compressed is published only into a bucket that selects that
/// codec: the same compressed receipts offered to a raw bucket's publication are refused `ERR_INTERNAL` before any
/// metadata write.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn s48_publication_refuses_a_compressed_record_outside_its_bucket() {
    let ctx = context_with(compressed_bucket(LZ4_V3), TrustClass::TrustedInfrastructure);
    let store = RoundTripStore::default();
    let b = vec![b'q'; 4096];
    let put = put_req(4096);
    let mut s = PutSession::begin_compressed(
        &ctx,
        &store,
        scope(2),
        &put,
        &LIMITS,
        lease(),
        Arc::new(RunCodec { poison: false }),
    )
    .unwrap();
    let mut ids = Counter(0);
    s.write(&b, &mut ids).await.unwrap();
    let ready = s.finish().unwrap();
    let sha = *ready.sha256().unwrap();
    let v = ready.verdict(commit(), [0x5A; 16], 4096, &sha).unwrap();
    let raw_ctx = context();
    let md = Mem::default();
    let e = publish(&md, &publish_req(&raw_ctx, &put, &ready, &v))
        .await
        .unwrap_err();
    assert_eq!(e.code(), err::ERR_INTERNAL);
}
