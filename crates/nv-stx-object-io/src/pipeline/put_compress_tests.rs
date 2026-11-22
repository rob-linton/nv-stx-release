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

/// S6.21 T1: the TLV type of a one-sync carrier's commit mark.
#[cfg(feature = "object-meta")]
const META: u16 = nv_stx_format::object_meta::TLV_OBJECT_META;

/// S6.21 T1: a written record's representation, logical length and stored length.
#[cfg(feature = "object-meta")]
type Shape = (Representation, u64, u64);

/// S6.21 T1: PUTs `b` one-sync into `ctx`'s compressed bucket with `codec`. The session holds its one record (a
/// one-record body) or its last one (2..=16 records), hands it over, and it is written with a commit mark; the body is
/// then published into `md`. Returns the receipts in object order and the `write_records` calls made before the
/// carrier's.
#[cfg(feature = "object-meta")]
async fn put_one_sync(
    ctx: &Arc<RequestContext>,
    md: &Mem,
    store: &RoundTripStore,
    b: &[u8],
    codec: Arc<dyn RecordCodec>,
) -> (Vec<DurabilityReceipt>, usize) {
    let put = put_req(b.len() as u64);
    let mut s =
        PutSession::begin_compressed(ctx, store, scope(2), &put, &LIMITS, lease(), codec).unwrap();
    let holds = if s.planned() == 1 {
        s.defer_single_record()
    } else {
        s.defer_last_record()
    };
    assert!(
        holds,
        "a compressed body of {} records is held",
        s.planned()
    );
    let mut ids = Counter(0);
    for w in b.chunks(1000) {
        s.write(w, &mut ids).await.unwrap();
    }
    let (mut ready, held) = s.finish_deferred().unwrap();
    let held = held.expect("the held record is handed over");
    let before = store.calls.lock().unwrap().len();
    let carrier = RecordId::from_bytes([0x77; 16]).unwrap();
    let r = held.write(carrier, Some(b"meta".to_vec())).await.unwrap();
    ready.push_deferred_receipt(r).unwrap();
    let sha = *ready.sha256().unwrap();
    let v = ready
        .verdict(commit(), [0x5A; 16], b.len() as u64, &sha)
        .unwrap();
    publish(md, &publish_req(ctx, &put, &ready, &v))
        .await
        .unwrap();
    (ready.receipts().to_vec(), before)
}

/// ALLOW (S6.21 T1; SEAM-05 owner ruling of 22 November 2026; INV-IO-09, INV-IO-11): a compressed bucket's whole PUT
/// holds its one record, or its last of three, and writes that held record through the session's codec in ONE
/// `write_records` call (one fdatasync) that carries the commit mark, after every earlier record; no earlier record
/// carries a mark, and a one-record body writes nothing before its carrier. The records are the codec's fixed encoding
/// (the test's oracle: a run is 5 stored bytes; a pattern is `none`, stored == logical), and the same as the two-sync
/// path's for the same body, representation, lengths and stored bytes alike. Published, the body reads back byte for
/// byte with the codec, digest verified.
#[cfg(feature = "object-meta")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn s621_a_compressed_put_is_held_one_sync_and_writes_what_two_sync_writes() {
    let compressed = Representation {
        compression: LZ4_V3,
        ..RAW
    };
    let cases: [(&str, Vec<u8>, Vec<Shape>); 3] = [
        (
            "one compressible record",
            vec![b'q'; 4096],
            vec![(compressed, 4096, 5)],
        ),
        (
            "one incompressible record",
            body(4096),
            vec![(RAW, 4096, 4096)],
        ),
        (
            "three records, the held last one compressible",
            mixed_body(),
            vec![
                (compressed, 4096, 5),
                (RAW, 4096, 4096),
                (compressed, 1000, 5),
            ],
        ),
    ];
    let codec = || Arc::new(RunCodec { poison: false }) as Arc<dyn RecordCodec>;
    let shape = |rs: &[DurabilityReceipt]| -> Vec<Shape> {
        rs.iter()
            .map(|r| (r.representation, r.logical_length, r.stored_length))
            .collect()
    };
    let stored = |s: &RoundTripStore, rs: &[DurabilityReceipt]| -> Vec<Vec<u8>> {
        let recs = s.recs.lock().unwrap();
        rs.iter()
            .map(|r| recs[r.record_id.as_bytes()].1.clone())
            .collect()
    };
    for (name, b, want) in cases {
        let ctx = context_with(compressed_bucket(LZ4_V3), TrustClass::TrustedInfrastructure);
        let md = Mem::default();
        let store = Arc::new(RoundTripStore::default());
        let (receipts, before) = put_one_sync(&ctx, &md, &store, &b, codec()).await;
        assert_eq!(shape(&receipts), want, "{name}");
        let calls = store.calls.lock().unwrap().clone();
        assert_eq!(calls.len(), before + 1, "{name}: the carrier is one write");
        let last = receipts.last().unwrap().record_id;
        assert!(
            matches!(&calls[before][..], [(id, tlvs)] if *id == last && tlvs.contains(&META)),
            "{name}: the held record alone carries the mark: {calls:?}"
        );
        assert!(
            calls[..before]
                .iter()
                .flatten()
                .all(|(_, t)| !t.contains(&META)),
            "{name}: earlier records carry no mark"
        );
        if receipts.len() == 1 {
            assert_eq!(before, 0, "{name}: nothing is written before the carrier");
        }
        // the two-sync path's records for the same body
        let store2 = RoundTripStore::default();
        let receipts2 = put_compressed(&ctx, &Mem::default(), &store2, &b, codec()).await;
        assert_eq!(shape(&receipts2), want, "{name}: two-sync");
        assert!(
            stored(&store, &receipts) == stored(&store2, &receipts2),
            "{name}: the one-sync records' stored bytes are the two-sync ones'"
        );
        let engine = engine_over(&md, &store);
        assert!(engine.set_record_codec(codec()));
        let (bytes, failure, check) = drain(&engine, &ctx, None).await;
        assert!(failure.is_none(), "{name}: {failure:?}");
        assert!(bytes == b, "{name}: {} bytes back", bytes.len());
        assert_eq!(check, Some(PayloadCheck::DigestVerified), "{name}");
    }
}

/// PRESERVE (S6.21 T1 scope, compression only): a sealed session never holds a carrier, neither its one record nor its
/// last of three (encryption stays two-sync; its carrier would be keyed); a compressed body over one page (a stream
/// lane) is never held as a chain, nor its records; a raw session's one record is still held, nothing written.
#[cfg(feature = "object-meta")]
#[test]
fn s621_sealed_sessions_and_compressed_chains_are_never_held() {
    for len in [100u64, 3 * 4096] {
        let ctx = encrypted_ctx();
        let st = MemStore::default();
        let mut s = PutSession::begin_sealed(
            &ctx,
            &st,
            scope(2),
            &put_req(len),
            &LIMITS,
            lease(),
            Box::new(XorSealer::default()),
        )
        .unwrap();
        assert!(
            !s.defer_single_record(),
            "{len}: a sealed record is never held"
        );
        assert!(!s.defer_last_record(), "{len}: nor a sealed last record");
        assert!(st.0.lock().unwrap().payloads.is_empty());
    }
    let ctx = context_with(compressed_bucket(LZ4_V3), TrustClass::TrustedInfrastructure);
    let st = MemStore::default();
    let mut s = PutSession::begin_compressed(
        &ctx,
        &st,
        scope(2),
        &put_req(17 * 4096 + 1),
        &LIMITS,
        lease(),
        Arc::new(RunCodec { poison: false }),
    )
    .unwrap();
    assert!(s.stream().is_some(), "harness: a body over one page");
    let ids = (0..chunk_count(s.planned()))
        .map(|i| {
            let i = u8::try_from(i).unwrap();
            ChunkIds {
                commit_id: CommitId::from_bytes([0x61 + i; 16]).unwrap(),
                manifest_id: ManifestId::from_bytes([0x71 + i; 16]).unwrap(),
            }
        })
        .collect();
    assert!(!s.defer_chained(ids), "a compressed chain is never held");
    assert!(!s.defer_single_record() && !s.defer_last_record());
    // PRESERVE: a raw session's one record is held as before
    let ctx = context();
    let st = MemStore::default();
    let mut s = PutSession::begin(&ctx, &st, scope(2), &put_req(100), &LIMITS, lease()).unwrap();
    assert!(s.defer_single_record());
    assert!(st.0.lock().unwrap().payloads.is_empty());
}

/// [`RunCodec`]'s encoding, failing (`CodecError::Encode`) for a record shorter than 4096 bytes.
#[cfg(feature = "object-meta")]
struct ShortFails;

#[cfg(feature = "object-meta")]
impl RecordCodec for ShortFails {
    fn tag(&self) -> ReprTag {
        LZ4_V3
    }
    fn encode(&self, plain: &[u8]) -> Result<Encoded, CodecError> {
        if plain.len() < 4096 {
            return Err(CodecError::Encode);
        }
        RunCodec { poison: false }.encode(plain)
    }
    fn decode(&self, tag: ReprTag, stored: &[u8], out: &mut [u8]) -> Result<(), CodecError> {
        RunCodec { poison: false }.decode(tag, stored, out)
    }
}

/// DENY (S6.21 T1; SEAM-05 INV-IO-09): a held record whose codec fails is refused (`ERR_INTERNAL`) when the session
/// hands it over, before any carrier is written: a one-record body writes nothing at all, and a two-record body only its
/// earlier record, which no mark names. It is never written raw in the codec's place. DENY: with no codec, a compressed
/// bucket's whole PUT session is refused before any write, so nothing is ever held.
#[cfg(feature = "object-meta")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn s621_a_held_record_whose_codec_fails_is_refused_before_its_carrier_is_written() {
    let ctx = context_with(compressed_bucket(LZ4_V3), TrustClass::TrustedInfrastructure);
    let cases = [
        ("one record", vec![b'z'; 1000], 0usize),
        (
            "two records",
            [vec![b'a'; 4096], vec![b'b'; 1000]].concat(),
            1,
        ),
    ];
    for (name, b, written) in cases {
        let store = RoundTripStore::default();
        let put = put_req(b.len() as u64);
        let mut s = PutSession::begin_compressed(
            &ctx,
            &store,
            scope(2),
            &put,
            &LIMITS,
            lease(),
            Arc::new(ShortFails),
        )
        .unwrap();
        let holds = if s.planned() == 1 {
            s.defer_single_record()
        } else {
            s.defer_last_record()
        };
        assert!(holds, "{name}");
        let mut ids = Counter(0);
        for w in b.chunks(1000) {
            s.write(w, &mut ids).await.unwrap();
        }
        let Err(e) = s.finish_deferred() else {
            panic!("{name}: a record the codec failed was handed over");
        };
        assert_eq!(e.code(), err::ERR_INTERNAL, "{name}");
        let calls = store.calls.lock().unwrap().clone();
        assert_eq!(calls.iter().flatten().count(), written, "{name}: {calls:?}");
        assert!(
            calls.iter().flatten().all(|(_, t)| !t.contains(&META)),
            "{name}: no carrier"
        );
        assert_eq!(store.recs.lock().unwrap().len(), written, "{name}");
    }
    // no codec: the plain whole-PUT session of a compressed bucket is refused before any write
    let st = MemStore::default();
    let e = PutSession::begin_object(&ctx, &st, scope(2), &put_req(1000), &LIMITS, lease())
        .unwrap_err();
    assert_eq!(e.code(), err::ERR_UNSUPPORTED);
    assert!(st.0.lock().unwrap().payloads.is_empty());
}
