//! q143 = B (16 November 2026): the whole-body SHA-256 is opt-in, and the permit form is the signal. A session the exec
//! layer bounds (a CRC-32C permit) hashes only while its running byte total stays within the inline and one-stripe
//! bound, so an inline body keeps its digest and a body past the bound records none. Field 21 is storage's SHA-256 of the
//! stored logical bytes, whichever permit kind matched, and empty when there is none; a verdict records what it
//! matched, in the permit's algorithm. The oracles are literals (Python `hashlib` for `body(5000)`) or the session's
//! own observable state, never the engine's digest compared with itself.
use super::*;
use crate::pipeline::engine::{GetRequest, VersionSelector};
use crate::pipeline::get::{GetEngine, PayloadCheck};
use crate::pipeline::read::ReadConfig;
use nv_stx_kernel::resources::buffers::{HostPool, PoolConfig};
use nv_stx_types::generation::ExecutionGeneration;

/// 16 KiB records, so a body of 5000 bytes is one record (inline under `begin_object`) and a body past the bound
/// (128 KiB) still fits one manifest page (at most 16 records), with no chunks.
const LIMITS16: EngineLimits = EngineLimits {
    record_size: 16 << 10,
    ..LIMITS
};

fn version(md: &Mem, ctx: &RequestContext, put: &PutRequest) -> ObjectVersion {
    read::<ObjectVersion>(
        md,
        ctx,
        &ObjectVersionKey {
            bucket: put.bucket,
            key: put.key.clone(),
            generation: put.generation,
        },
    )
    .unwrap()
    .record
}

/// A whole-object GET of the current version through the real GET engine: the bytes and what checked them.
async fn get_whole(
    md: &Mem,
    store: &Arc<RoundTripStore>,
    ctx: &Arc<RequestContext>,
    put: &PutRequest,
) -> (Vec<u8>, PayloadCheck) {
    let pool = HostPool::new(PoolConfig {
        slots: 8,
        slot_bytes: 32 << 10,
        align: 64,
    })
    .unwrap();
    let engine = GetEngine::start(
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
            Arc::clone(ctx),
            &req,
            read_scope,
            ExecutionGeneration::new(1).unwrap(),
        )
        .await
        .unwrap();
    let mut got = Vec::new();
    while let Some(item) = g.next().await {
        got.extend_from_slice(item.unwrap().view());
    }
    (got, g.payload_check())
}

/// q143 (a) and (g), (b) DENY. A CRC-32C body past the bound computes no whole SHA-256: fed in windows, the session
/// holds its context while the total is within the bound and drops it at the window that passes it; fed one window
/// past the bound, it never creates one. `PutReady::sha256` and the verdict's digest are `None`, the verdict records
/// the CRC-32C it matched (never a SHA-256), field 21 is empty (never 32 zero bytes) and the resolved view has no
/// digest. A SHA-256 permit for the right bytes against this session is refused (nothing to compare: refused, never
/// skipped). The whole GET serves every byte and reports `RecordCrcs`: no whole-object comparison is made.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn q143_a_crc_body_past_the_bound_has_no_whole_sha_and_an_empty_field_21() {
    let ctx = context();
    let md = Mem::default();
    let store = Arc::new(RoundTripStore::default());
    let b = body(200 << 10);
    let put = put_req(b.len() as u64);
    let mut s =
        PutSession::begin(&ctx, store.as_ref(), scope(2), &put, &LIMITS16, lease()).unwrap();
    assert!(s.bound_whole_digest(), "bounded before the first byte");
    let mut ids = Counter(0);
    let mut held = Vec::new();
    for w in b.chunks(50 << 10) {
        s.write(w, &mut ids).await.unwrap();
        held.push(s.sha_held());
    }
    // 50, 100 KiB within the bound; 150 KiB past it: dropped there, for good
    assert_eq!(held, [true, true, false, false]);
    assert!(
        !s.bound_whole_digest(),
        "never re-bounded after the first byte"
    );
    let ready = s.finish().unwrap();
    assert_eq!(ready.sha256(), None);
    assert!(ready.inline().is_none());
    // DENY (b): any SHA-256 permit is refused here, the right one included (an unbounded session's digest of the same
    // bytes), because the session has none to match it with; all zeros is never a match either
    let right = {
        let st = MemStore::default();
        let mut u = PutSession::begin(&ctx, &st, scope(2), &put, &LIMITS16, lease()).unwrap();
        u.write(&b, &mut Counter(0)).await.unwrap();
        *u.finish().unwrap().sha256().expect("unbounded")
    };
    for d in [right, [0u8; 32]] {
        assert!(
            ready
                .verdict(commit(), [0x5A; 16], b.len() as u64, &d)
                .is_none()
        );
    }
    let crc = nv_stx_format::crc32c::crc32c(&b);
    let v = ready
        .verdict_crc32c(commit(), [0x5A; 16], b.len() as u64, crc, crc)
        .unwrap();
    assert_eq!(v.digest(), None);
    assert_eq!(v.matched(), Matched::Crc32c(crc));
    publish(&md, &publish_req(&ctx, &put, &ready, &v))
        .await
        .unwrap();
    let ver = version(&md, &ctx, &put);
    assert!(
        ver.payload_sha256.is_empty(),
        "field 21 absent, never zeros"
    );
    assert_eq!(ver.payload_digest(), None);
    // `resolve_current` runs its own runtime: off this one's worker
    let view = tokio::task::block_in_place(|| resolve_current(&md, &ctx));
    assert_eq!(view.payload_sha256, None);
    let (got, check) = get_whole(&md, &store, &ctx, &put).await;
    assert_eq!(got, b);
    assert_eq!(check, PayloadCheck::RecordCrcs, "never compared");

    // one window past the bound: the context is never created
    let st = MemStore::default();
    let mut s = PutSession::begin(&ctx, &st, scope(2), &put, &LIMITS16, lease()).unwrap();
    assert!(s.bound_whole_digest());
    s.write(&b, &mut Counter(0)).await.unwrap();
    assert!(!s.sha_held(), "never created");
    assert_eq!(s.finish().unwrap().sha256(), None);
}

/// q143 (c), the owner's test "an inline CRC PUT stores its SHA and serves it". A bounded session of an inline body
/// (`begin_object`, one 5000-byte record) hashes it whole: its digest is the Python `hashlib` literal, the CRC-32C
/// verdict records the CRC-32C it matched while its digest is storage's own SHA-256 (never derived from the CRC), field
/// 21 is that literal, and the whole GET serves the bytes from the version, `DigestVerified`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn q143_c_an_inline_crc_put_stores_its_sha_and_serves_it() {
    let ctx = context();
    let md = Mem::default();
    let store = Arc::new(RoundTripStore::default());
    let b = body(5000);
    let put = put_req(b.len() as u64);
    let mut s =
        PutSession::begin_object(&ctx, store.as_ref(), scope(2), &put, &LIMITS16, lease()).unwrap();
    assert!(s.bound_whole_digest());
    let mut ids = Counter(0);
    for w in b.chunks(777) {
        s.write(w, &mut ids).await.unwrap();
    }
    let ready = s.finish().unwrap();
    let inline = ready.inline().expect("an inline body");
    assert_eq!(hex(inline.sha256()), SHA256_BODY_5000);
    assert_eq!(ready.sha256(), Some(inline.sha256()));
    let crc = nv_stx_format::crc32c::crc32c(&b);
    let v = ready
        .verdict_crc32c(commit(), [0x5A; 16], b.len() as u64, crc, crc)
        .unwrap();
    assert_eq!(v.matched(), Matched::Crc32c(crc));
    assert_eq!(
        hex(v.digest().expect("storage's own SHA-256")),
        SHA256_BODY_5000
    );
    publish(&md, &publish_req(&ctx, &put, &ready, &v))
        .await
        .unwrap();
    let ver = version(&md, &ctx, &put);
    assert_eq!(ver.inline_payload, b);
    assert_eq!(hex(&ver.payload_sha256), SHA256_BODY_5000);
    let (got, check) = get_whole(&md, &store, &ctx, &put).await;
    assert_eq!(got, b);
    assert_eq!(check, PayloadCheck::DigestVerified);
}

/// q143 rule 2 PRESERVE: a bounded body written as records that ends within the bound keeps its digest whatever it
/// declared (two 4 KiB records, the Python literal), and a SHA-256 permit then matches it as before.
#[test]
fn q143_a_bounded_body_within_the_bound_keeps_its_digest() {
    let ctx = context();
    let st = MemStore::default();
    let b = body(5000);
    let put = put_req(b.len() as u64);
    let mut s = PutSession::begin(&ctx, &st, scope(2), &put, &LIMITS, lease()).unwrap();
    assert!(s.bound_whole_digest());
    block_on(s.write(&b, &mut Counter(0))).unwrap();
    assert!(s.sha_held());
    let ready = s.finish().unwrap();
    assert_eq!(ready.receipts().len(), 2);
    assert_eq!(
        hex(ready.sha256().expect("within the bound")),
        SHA256_BODY_5000
    );
    let v = ready
        .verdict(commit(), [0x5A; 16], 5000, &unhex(SHA256_BODY_5000))
        .unwrap();
    assert_eq!(v.matched(), Matched::Sha256);
}

/// q143 rule 3 (a pre-publish gate forces the digest on). PRESERVE: `need_whole_digest` on a bounded session that has
/// hashed every byte so far hashes the rest, so a body past the bound has the same digest as an unbounded session over
/// the same bytes; left bounded it has none. DENY: once a bounded session dropped its digest, `need_whole_digest`
/// refuses (`ERR_INTERNAL`) and fails the session (its next write is refused), so a gated PUT never publishes without
/// the digest its receipt binds.
#[test]
fn q143_need_whole_digest_forces_it_on_and_refuses_once_dropped() {
    let ctx = context();
    let b = body(200 << 10);
    let put = put_req(b.len() as u64);
    let whole = |bounded: bool, need_after: Option<usize>| {
        let st = MemStore::default();
        let mut s = PutSession::begin(&ctx, &st, scope(2), &put, &LIMITS16, lease()).unwrap();
        if bounded {
            assert!(s.bound_whole_digest());
        }
        let mut ids = Counter(0);
        for (i, w) in b.chunks(50 << 10).enumerate() {
            if need_after == Some(i) {
                s.need_whole_digest()?;
            }
            block_on(s.write(w, &mut ids))?;
        }
        Ok::<_, NvStxError>(s.finish()?.sha256().copied())
    };
    let unbounded = whole(false, None)
        .unwrap()
        .expect("an unbounded session hashes");
    // forced on at admission (before any byte), and after two windows still within the bound
    assert_eq!(whole(true, Some(0)).unwrap(), Some(unbounded));
    assert_eq!(whole(true, Some(2)).unwrap(), Some(unbounded));
    assert_eq!(whole(true, None).unwrap(), None);
    // past the bound the digest is gone: refused, and the session is failed
    let st = MemStore::default();
    let mut s = PutSession::begin(&ctx, &st, scope(2), &put, &LIMITS16, lease()).unwrap();
    assert!(s.bound_whole_digest());
    let mut ids = Counter(0);
    for w in b.chunks(50 << 10).take(3) {
        block_on(s.write(w, &mut ids)).unwrap();
    }
    assert_eq!(s.need_whole_digest().unwrap_err().code(), err::ERR_INTERNAL);
    let last = b.chunks(50 << 10).nth(3).unwrap();
    assert_eq!(
        block_on(s.write(last, &mut ids)).unwrap_err().code(),
        err::ERR_INTERNAL
    );
}
