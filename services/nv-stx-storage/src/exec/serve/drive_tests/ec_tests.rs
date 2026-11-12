//! S4.12 slice 1: a 4+2 erasure-coded PUT over six real CP-014 pools, through the storage EC plan (`exec::ec::plan`)
//! and the test-only GF(2^8)/0x11D Cauchy coder (`crate::ec::tests::test_coder`, cross-checked against the CP-012
//! fixture file), published and read back through the GET engine under the kernel's per-pool READ scopes. A pool is
//! lost by leaving it out of the GET's scopes and open pools (as a pool not open on this node is), or by corrupting its
//! segment file on disk. The key-off control writes plain on the same pools.

use nv_stx_format::stripe::{CODING_SCHEME_SOFTWARE_CAUCHY_PROVISIONAL, decode_stripe_descriptor};
use nv_stx_metadata::records::record_directory::{RecordDirectoryEntry, StripeDescriptorBody};
use nv_stx_object_io::pipeline::ec::ec_limits;
use nv_stx_object_io::pipeline::get::Integrity;
use nv_stx_types::id::EcGroupId;

use super::*;
use crate::drives::DriveSet;

/// 10 MiB and 12345 bytes: one 4+2 stripe of four records of `ceil(LEN / 4)` bytes.
const LEN: usize = (10 << 20) + 12345;
/// The record size of the stripe's data records.
const RS: usize = LEN.div_ceil(4);

/// Record IDs as [`Ids`], and the stripe's ID.
struct EcIds(Ids);

impl RecordIds for EcIds {
    fn record_id(&mut self) -> Result<RecordId, NvStxError> {
        self.0.record_id()
    }
    fn ec_group_id(&mut self) -> Result<EcGroupId, NvStxError> {
        let mut id = [0xEC; 16];
        id[0] = self.0.0;
        Ok(EcGroupId::from_bytes(id).unwrap())
    }
}

/// A deterministic pseudo-random body (xorshift64), so no record is a repeat of another.
fn body() -> Vec<u8> {
    let mut x: u64 = 0x9E37_79B9_7F4A_7C15;
    (0..LEN)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            (x >> 24) as u8
        })
        .collect()
}

/// Six real CP-014 pools of the context's namespace (pool `i` = `[0x90 + i; 16]`) behind one drive set.
pub(in crate::exec) struct Bed {
    roots: Vec<Root>,
    set: Arc<DriveSet<XfsStore>>,
    pools: Vec<PoolData>,
}

pub(in crate::exec) fn bed(tag: &str) -> Bed {
    let ids = Arc::new(SegIds(AtomicU64::new(0)));
    let mut roots = Vec::new();
    let mut stores = Vec::new();
    let mut pools = Vec::new();
    for i in 0..6u8 {
        let (p, a) = ([0x90 + i; 16], [0xA0 + i; 16]);
        let (root, store) = real_pool(&format!("{tag}-{i}"), p, a, &ids);
        roots.push(root);
        stores.push(store);
        pools.push(PoolData {
            id: p,
            allocations: vec![allocation(a)],
            placement: None,
        });
    }
    let set = Arc::new(DriveSet::new(stores, DriveConfig::GENERIC).unwrap());
    for p in &pools {
        for a in &p.allocations {
            set.bind_allocation(a.id, p.id).unwrap();
        }
    }
    Bed { roots, set, pools }
}

/// S4.12 review M1: what the PUT arm (serve.rs's `put`) hands `route_put` on `bed` for a PUT of `ctx` at placement
/// generation `placement`, with `drive_writers` on: the drive set as its store, the home pool's WRITE scope (`h = 0`),
/// the EC plan under `ec_layout = "4+2"` with the test coder injected (`None`: the key off) and the stripe plan, each
/// built as the arm builds it. The route test in `exec::tests::put_tests` drives the real `route_put_with` over it.
pub(in crate::exec) fn route_wiring<'a>(
    bed: &'a Bed,
    ctx: &nv_stx_types::context::RequestContext,
    placement: u64,
    ec: bool,
) -> (
    &'a DriveSet<XfsStore>,
    StoreScope,
    Option<nv_stx_object_io::pipeline::ec::EcPlan<'a>>,
    nv_stx_object_io::pipeline::put::StripePlan<'a>,
) {
    let scopes = write_scopes(&bed.pools, ctx, CAP).unwrap();
    assert_eq!(scopes.len(), 6, "every pool takes the namespace's writes");
    let h = 0;
    let home = scopes[h].1.clone();
    let plan = ec.then(|| {
        let layout = crate::ec::parse_layout("4+2", true, bed.pools.len()).unwrap();
        let setup = crate::ec::setup(Some(layout), Some(crate::ec::tests::test_coder()))
            .unwrap()
            .unwrap();
        crate::exec::ec::plan(&setup, &*bed.set, &scopes, h, placement)
            .expect("six pools take a 4+2 stripe")
    });
    let stripe = drive_plan(&*bed.set, scopes, h, DEFAULT_STRIPE);
    (&*bed.set, home, plan, stripe)
}

/// S4.12 review M1: the whole object at `key` (`len` bytes) read through a GET engine with the test coder injected,
/// over `bed`'s pools without the pools `lost` and the metadata rows of `md` (what the route test's publications
/// committed). The bytes handed out, and the error that ended the GET early.
pub(in crate::exec) async fn read_back(
    bed: &Bed,
    md: Mem,
    key: &[u8],
    len: u64,
    lost: &[usize],
) -> (Vec<u8>, Option<GetError>) {
    let engine = engine(bed, md);
    read(
        &engine,
        &put_req(len, key),
        None,
        scopes_without(&bed.pools, lost),
    )
    .await
}

/// A PUT of `body` at `key`, published into a fresh [`Mem`]: erasure coded under `ec_layout = "4+2"` with the test
/// coder (the storage plan with home `h = 0`, so member `i` is on pool `i`), or plain (the key off).
async fn put(bed: &Bed, key: &[u8], body: &[u8], ec: bool) -> (Mem, PutRequest) {
    put_with(bed, key, body, ec.then(crate::ec::tests::test_coder)).await
}

/// [`put`] with `coder` (`None`: the key off).
async fn put_with(
    bed: &Bed,
    key: &[u8],
    body: &[u8],
    coder: Option<Arc<dyn nv_stx_object_io::pipeline::ec::ParityCoder>>,
) -> (Mem, PutRequest) {
    put_fed(bed, key, body, coder, false).await
}

/// [`put_with`], with the body fed as shared windows (`write_shared`, the S6.27 copy-cut) when `shared`.
async fn put_fed(
    bed: &Bed,
    key: &[u8],
    body: &[u8],
    coder: Option<Arc<dyn nv_stx_object_io::pipeline::ec::ParityCoder>>,
    shared: bool,
) -> (Mem, PutRequest) {
    let ec = coder.is_some();
    let ctx = ctx();
    let scopes = write_scopes(&bed.pools, &ctx, CAP).unwrap();
    assert_eq!(scopes.len(), 6, "every pool takes the namespace's writes");
    let req = put_req(body.len() as u64, key);
    let limits = if ec {
        ec_limits(body.len() as u64, 4, &EngineLimits::DEFAULT).unwrap()
    } else {
        EngineLimits::DEFAULT
    };
    let mut s = PutSession::begin(
        &ctx,
        &*bed.set,
        scopes[0].1.clone(),
        &req,
        &limits,
        StagingLeaseId::from_bytes([0x41; 16]).unwrap(),
    )
    .unwrap();
    if let Some(coder) = coder {
        let layout = crate::ec::parse_layout("4+2", true, bed.pools.len()).unwrap();
        let setup = crate::ec::setup(Some(layout), Some(coder))
            .unwrap()
            .unwrap();
        let plan = crate::exec::ec::plan(&setup, &*bed.set, &scopes, 0, 1).unwrap();
        assert!(s.set_ec(&ctx, plan).unwrap());
    }
    assert_eq!(s.erasure_coded(), ec);
    let mut rids = EcIds(Ids(if ec { 0xE0 } else { 0xF0 }, 0));
    for w in body.chunks(1 << 20) {
        if shared {
            s.write_shared(prost::bytes::Bytes::copy_from_slice(w), &mut rids)
                .await
                .unwrap();
        } else {
            s.write(w, &mut rids).await.unwrap();
        }
    }
    let ready = s.finish().unwrap();
    let on = |rs: &[DurabilityReceipt]| -> Vec<DriveId> {
        rs.iter().map(|r| r.locator.pool_id).collect()
    };
    if ec {
        // the 4 data records on pools 0..4, the 2 parity records on pools 4..6, one record per pool
        assert_eq!(
            on(ready.receipts()),
            (0..4u8).map(|i| [0x90 + i; 16]).collect::<Vec<_>>()
        );
        let rows = ready
            .ec()
            .expect("an erasure-coded PUT has its stripe rows");
        assert_eq!(on(rows.parity()), vec![[0x94; 16], [0x95; 16]]);
        let d = decode_stripe_descriptor(rows.descriptor()).unwrap();
        assert_eq!(
            (d.coding_scheme, d.k, d.m),
            (CODING_SCHEME_SOFTWARE_CAUCHY_PROVISIONAL, 4, 2)
        );
        assert_eq!(d.coding_scheme, 0x8001);
        assert_eq!(d.members.len(), 6);
        assert_eq!(d.stripe_data_length, LEN as u64);
        assert_eq!(d.fragment_length, RS as u64);
        assert_eq!(d.group_sha256, *ready.sha256());
    } else {
        // the base path: 4 MiB records, all on the home pool, no stripe
        assert!(ready.ec().is_none());
        assert_eq!(on(ready.receipts()), vec![[0x90; 16]; 3]);
    }
    let sha = *ready.sha256();
    let commit = CommitId::from_bytes([0x61; 16]).unwrap();
    let verdict = ready.verdict(commit, [0x5A; 16], LEN as u64, &sha).unwrap();
    let md = Mem::default();
    publish(
        &md,
        &PublishRequest {
            tso_ordered: false,
            ctx: &ctx,
            put: &req,
            verdict: &verdict,
            commit_id: commit,
            manifest_id: ManifestId::from_bytes([0x71; 16]).unwrap(),
            receipts: ready.receipts(),
            inline: ready.inline(),
            etag: b"\"e\"".to_vec(),
            committed_at_ns: 1,
            placement_generation: 1,
            chunks: &[],
            audit_event_id: AuditEventId::from_bytes([0xA3; 16]).unwrap(),
            outbox_event_id: OutboxEventId::from_bytes([0x22; 16]).unwrap(),
            handoff_event_id: OutboxEventId::from_bytes([0x23; 16]).unwrap(),
            staged_event_id: Some(OutboxEventId::from_bytes([0x24; 16]).unwrap()),
            committed_event_id: None,
            metering_event_id: None,
            gate: None,
            job: None,
            versioning: None,
            writer: None,
            quota: None,
            retention: Default::default(),
            ec: ready.ec(),
        },
    )
    .await
    .unwrap();
    // the published rows: a stripe's descriptor verbatim and six member entries, or none of either
    let descriptors = md.rows_of::<StripeDescriptorBody>();
    let entries = md.rows_of::<RecordDirectoryEntry>();
    if ec {
        assert_eq!(descriptors.len(), 1);
        assert_eq!(descriptors[0].as_bytes(), ready.ec().unwrap().descriptor());
        let mut members: Vec<u32> = entries
            .iter()
            .map(|e| {
                e.stripe
                    .as_ref()
                    .expect("every member names its stripe")
                    .member_index
            })
            .collect();
        members.sort_unstable();
        assert_eq!(members, (0..6).collect::<Vec<u32>>());
    } else {
        assert!(
            descriptors.is_empty(),
            "the key off writes no StripeDescriptor"
        );
        assert_eq!(entries.len(), 3);
        assert!(
            entries.iter().all(|e| e.stripe.is_none()),
            "the key off names no stripe"
        );
    }
    (md, req)
}

/// A GET engine over `md`'s rows and `bed`'s drives, with the test coder injected (as `ExecHost` injects the host's).
fn engine(bed: &Bed, md: Mem) -> GetEngine<Snaps> {
    engine_with(bed, md, crate::ec::tests::test_coder())
}

/// [`engine`] with `coder` injected.
fn engine_with(
    bed: &Bed,
    md: Mem,
    coder: Arc<dyn nv_stx_object_io::pipeline::ec::ParityCoder>,
) -> GetEngine<Snaps> {
    let slots = nv_stx_kernel::resources::buffers::HostPool::new(
        nv_stx_kernel::resources::buffers::PoolConfig {
            slots: 8,
            slot_bytes: crate::pools::GET_SLOT_BYTES,
            align: 64,
        },
    )
    .unwrap();
    let engine = GetEngine::start(
        Snaps(md),
        Arc::clone(&bed.set),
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
    assert!(engine.set_parity_coder(coder));
    engine
}

/// The GET's READ scopes and open pools without the pools `lost` (a pool not open on this node).
fn scopes_without(pools: &[PoolData], lost: &[usize]) -> ReadScopes {
    let ctx = ctx();
    let kept: Vec<&PoolData> = pools
        .iter()
        .enumerate()
        .filter(|(i, _)| !lost.contains(i))
        .map(|(_, p)| p)
        .collect();
    ReadScopes::new(
        kept.iter().map(|p| store_scope_only(p, &ctx)).collect(),
        kept.iter().map(|p| p.id).collect(),
    )
    .unwrap()
}

/// The bytes a GET of `range` hands out, and the error that ended it early (at open or mid-stream).
async fn read(
    engine: &GetEngine<Snaps>,
    req: &PutRequest,
    range: Option<(usize, usize)>,
    scopes: ReadScopes,
) -> (Vec<u8>, Option<GetError>) {
    let get = GetRequest {
        bucket: req.bucket,
        key: req.key.clone(),
        version: VersionSelector::Current,
        range: range
            .map(|(a, b)| ByteRange::new(a as u64, b as u64).unwrap())
            .into(),
    };
    let exec = ExecutionGeneration::new(1).unwrap();
    let mut g = match engine.get(ctx(), &get, scopes, exec).await {
        Ok(g) => g,
        Err(e) => return (Vec::new(), Some(e)),
    };
    let mut got = Vec::new();
    while let Some(item) = g.next().await {
        match item {
            Ok(lease) => got.extend_from_slice(lease.view()),
            Err(e) => return (got, Some(e)),
        }
    }
    (got, None)
}

/// The whole object and two ranges across record boundaries (records 0|1, and 2|3 to the end) read back exact.
async fn reads_exact(
    engine: &GetEngine<Snaps>,
    req: &PutRequest,
    body: &[u8],
    pools: &[PoolData],
    lost: &[usize],
) {
    for range in [
        None,
        Some((RS - 3000, RS + 5000)),
        Some((3 * RS - 777, LEN)),
    ] {
        let (got, e) = read(engine, req, range, scopes_without(pools, lost)).await;
        assert!(e.is_none(), "lost {lost:?}, {range:?}: {e:?}");
        let want = range.map_or(body, |(a, b)| &body[a..b]);
        assert!(
            got == want,
            "lost {lost:?}, {range:?}: {} bytes back, not the PUT's",
            got.len()
        );
    }
}

/// A GET refused with the typed stripe failure (`IO_INTEGRITY_FAILURE`), and nothing handed out.
fn refused(lost: &str, got: &[u8], e: Option<GetError>) {
    assert!(
        got.is_empty(),
        "{lost}: {} bytes handed out before the refusal",
        got.len()
    );
    let e = e.unwrap_or_else(|| panic!("{lost}: read back whole"));
    assert!(
        matches!(e, GetError::Integrity(Integrity::Stripe)),
        "{lost}: {e:?}"
    );
    assert_eq!(
        e.into_error().code(),
        nv_stx_errors::io::IO_INTEGRITY_FAILURE
    );
}

/// ALLOW: a 4+2 PUT lands its 4 data records on 4 distinct pools and its 2 parity records on the other 2, its descriptor
/// row is the §3.12 bytes (scheme 0x8001, k 4, m 2); a GET reads the same bytes healthy, and with any one pool lost (each
/// data and each parity position) and with two (two data, data and parity, two parity). DENY: three pools lost (beyond
/// m) is refused at open with `IO_INTEGRITY_FAILURE` and no byte.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn s412_a_4_2_stripe_reads_back_with_any_two_pools_lost_and_refuses_a_third() {
    let bed = bed("ec-loss");
    let body = body();
    let (md, req) = put(&bed, b"ec-4-2", &body, true).await;
    for root in &bed.roots {
        assert!(
            walk(&root.0) >= RS as u64,
            "{}: holds its fragment",
            root.0.display()
        );
    }
    let engine = engine(&bed, md);
    reads_exact(&engine, &req, &body, &bed.pools, &[]).await;
    for lost in [
        &[0][..],
        &[1],
        &[2],
        &[3],
        &[4],
        &[5],
        &[0, 1],
        &[2, 4],
        &[3, 5],
        &[4, 5],
    ] {
        reads_exact(&engine, &req, &body, &bed.pools, lost).await;
    }
    // the same bytes again after the losses, healthy
    reads_exact(&engine, &req, &body, &bed.pools, &[]).await;
    for lost in [&[0, 1, 4][..], &[0, 4, 5], &[1, 2, 3], &[0, 1, 2, 3]] {
        for range in [None, Some((RS - 3000, RS + 5000))] {
            let (got, e) = read(&engine, &req, range, scopes_without(&bed.pools, lost)).await;
            refused(&format!("{lost:?} {range:?}"), &got, e);
        }
    }
}

/// Flips one byte inside the first read window of the one record on the pool under `root` (its segment file is the
/// only file over 1 MiB there).
fn corrupt(root: &Root) {
    use std::os::unix::fs::FileExt;
    fn files(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
        for e in std::fs::read_dir(dir).unwrap().flatten() {
            if e.metadata().unwrap().is_dir() {
                files(&e.path(), out);
            } else if e.metadata().unwrap().len() > 1 << 20 {
                out.push(e.path());
            }
        }
    }
    let mut segs = Vec::new();
    files(&root.0, &mut segs);
    assert_eq!(segs.len(), 1, "{}: {segs:?}", root.0.display());
    let f = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&segs[0])
        .unwrap();
    let at = 4096 + 65536;
    let mut b = [0u8; 1];
    f.read_exact_at(&mut b, at).unwrap();
    f.write_all_at(&[b[0] ^ 0x5A], at).unwrap();
    f.sync_all().unwrap();
}

/// ALLOW: a member whose bytes on disk are corrupt fails its own check and is rebuilt from the others (a data record
/// read by the GET; a parity record skipped by a rebuild), whole and by ranges; with a pool lost besides. DENY: a third
/// loss (two corrupt members and a pool not open) fails the record's rebuild with `IO_INTEGRITY_FAILURE`, before any
/// byte of it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn s412_corrupt_members_are_rebuilt_and_a_third_loss_releases_nothing() {
    let bed = bed("ec-rot");
    let body = body();
    let (md, req) = put(&bed, b"ec-rot", &body, true).await;
    let engine = engine(&bed, md);
    reads_exact(&engine, &req, &body, &bed.pools, &[]).await;
    corrupt(&bed.roots[1]);
    reads_exact(&engine, &req, &body, &bed.pools, &[]).await;
    reads_exact(&engine, &req, &body, &bed.pools, &[5]).await;
    corrupt(&bed.roots[4]);
    reads_exact(&engine, &req, &body, &bed.pools, &[]).await;
    // record 0's pool not open, record 1 and parity 4 corrupt: three losses of a 4+2 stripe
    let (got, e) = read(&engine, &req, None, scopes_without(&bed.pools, &[0])).await;
    refused("[0] + corrupt [1, 4]", &got, e);
}

/// PRESERVE (the key off): on the same six pools, a PUT without the EC plan is the base path: 4 MiB records on the
/// home pool, no StripeDescriptor and no stripe in any entry; it reads back exact, and with its pool not open the GET
/// is `NotLocal` as before (a plain record is never rebuilt, even with a coder injected).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn s412_the_key_off_writes_plain_on_the_same_pools() {
    let bed = bed("ec-off");
    let body = body();
    let (md, req) = put(&bed, b"plain", &body, false).await;
    let engine = engine(&bed, md);
    let (got, e) = read(&engine, &req, None, scopes_without(&bed.pools, &[])).await;
    assert!(e.is_none(), "{e:?}");
    assert!(got == body, "{} bytes back", got.len());
    let (got, e) = read(&engine, &req, None, scopes_without(&bed.pools, &[0])).await;
    assert!(got.is_empty());
    assert!(matches!(e, Some(GetError::NotLocal)), "{e:?}");
}

/// S6.27 with S4.12: an erasure-coded PUT fed shared windows (the copy-cut's `write_shared`; its data fragments are
/// joined for the parity computation) stores the same stripe as a copied PUT. ALLOW: it reads back exact, whole and
/// with any two pools lost. DENY: a third loss releases no byte.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn s627_an_erasure_coded_put_fed_shared_windows_reads_back_with_two_pools_lost() {
    let bed = bed("ec-shared");
    let body = body();
    let (md, req) = put_fed(
        &bed,
        b"ec-shared",
        &body,
        Some(crate::ec::tests::test_coder()),
        true,
    )
    .await;
    let engine = engine(&bed, md);
    reads_exact(&engine, &req, &body, &bed.pools, &[]).await;
    for lost in [&[0][..], &[3], &[5], &[0, 1], &[3, 5]] {
        reads_exact(&engine, &req, &body, &bed.pools, lost).await;
    }
    let (got, e) = read(&engine, &req, None, scopes_without(&bed.pools, &[0, 1, 4])).await;
    refused("[0, 1, 4]", &got, e);
}

/// S4.12 review M2. DENY: a GET of an erasure-coded object on a node that holds none of its stripe's pools (only another
/// pool of the namespace) is `NotLocal`, so the lb routes it to the records' holder (E4), never `IO_INTEGRITY_FAILURE`;
/// whole and by range, with no byte. PRESERVE: a node holding one member of the stripe (fewer than k) is still the
/// stripe refusal, and one holding k members rebuilds.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn s412_m2_a_get_on_a_node_without_the_stripes_pools_is_not_local() {
    let bed = bed("ec-m2");
    let body = body();
    let (md, req) = put(&bed, b"ec-m2", &body, true).await;
    let engine = engine(&bed, md);
    let other = PoolData {
        id: [0x9F; 16],
        allocations: vec![allocation([0xAF; 16])],
        placement: None,
    };
    for range in [None, Some((RS - 3000, RS + 5000))] {
        let elsewhere =
            ReadScopes::new(vec![store_scope_only(&other, &ctx())], vec![other.id]).unwrap();
        let (got, e) = read(&engine, &req, range, elsewhere).await;
        assert!(got.is_empty(), "{range:?}: {} bytes", got.len());
        assert!(matches!(e, Some(GetError::NotLocal)), "{range:?}: {e:?}");
    }
    let (got, e) = read(
        &engine,
        &req,
        None,
        scopes_without(&bed.pools, &[0, 1, 2, 3, 4]),
    )
    .await;
    refused("only member 5 here", &got, e);
    reads_exact(&engine, &req, &body, &bed.pools, &[0, 1]).await;
}

/// A snapshot held from an earlier read of the request (storage's exec view, `meta_serve::HeldView`), over the rows
/// published so far; the GET engine scopes it to its own context.
struct HeldRows(std::collections::BTreeMap<Vec<u8>, (u64, Vec<u8>)>);

impl nv_stx_object_io::pipeline::get::HeldRead for HeldRows {
    type Snap = Snap;
    fn scoped(self, scope: &MetadataScope) -> Result<Snap, NvStxError> {
        snapshot_scope(scope, None, std::time::Instant::now()).map(|scope| Snap {
            scope,
            rows: self.0,
        })
    }
}

/// S4.12 review: the held GET with EC on (D37 item 2's `get_held`, the exec view's snapshot; CP-019 leases the
/// StripeDescriptor `0x25` it reads since this slice). ALLOW: from a held snapshot, an erasure-coded object reads back
/// exact, healthy and with a data and a parity pool lost (the descriptor and the member entries read at the held
/// timestamp). DENY: beyond m (three pools lost) it is the stripe refusal with no byte.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn s412_a_held_get_reads_and_rebuilds_an_erasure_coded_object() {
    let bed = bed("ec-held");
    let body = body();
    let (md, req) = put(&bed, b"ec-held", &body, true).await;
    let rows = md.rows.lock().unwrap().clone();
    let engine = engine(&bed, md);
    let get = GetRequest {
        bucket: req.bucket,
        key: req.key.clone(),
        version: VersionSelector::Current,
        range: None.into(),
    };
    let held = |lost: &'static [usize]| {
        let engine = &engine;
        let get = &get;
        let rows = rows.clone();
        let pools = &bed.pools;
        async move {
            let exec = ExecutionGeneration::new(1).unwrap();
            let mut s = match engine
                .get_held(
                    ctx(),
                    get,
                    scopes_without(pools, lost),
                    exec,
                    nv_stx_object_io::pipeline::get::WholeDigest::Verify,
                    HeldRows(rows),
                )
                .await
            {
                Ok(s) => s,
                Err(e) => return (Vec::new(), Some(e)),
            };
            let mut got = Vec::new();
            while let Some(item) = s.next().await {
                match item {
                    Ok(lease) => got.extend_from_slice(lease.view()),
                    Err(e) => return (got, Some(e)),
                }
            }
            (got, None)
        }
    };
    for lost in [&[][..], &[1], &[0, 5]] {
        let (got, e) = held(lost).await;
        assert!(e.is_none(), "held, lost {lost:?}: {e:?}");
        assert!(got == body, "held, lost {lost:?}: {} bytes", got.len());
    }
    let (got, e) = held(&[0, 1, 4]).await;
    refused("held, [0, 1, 4]", &got, e);
}

/// S4.12 slice 2, end to end with the real provider: the 4+2 PUT and GET of this file with CP-012's `nv-stx.ec.v1`
/// library loaded through the provider C ABI (storage's injection point over the pinned library) instead of the test
/// coder. ALLOW: the PUT's stripe descriptor is byte-identical to the test coder's for the same body (same parity CRCs,
/// an independent coder as the oracle), and the GET reads back exact healthy, with any data or parity pool lost and two
/// lost. DENY: three pools lost is the stripe refusal with no byte.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn s412_the_cp012_library_codes_and_rebuilds_a_stripe_through_the_c_abi() {
    let coder = crate::ec::installed_coder(&crate::ec::cabi::tests::cp012_provider()).unwrap();
    let body = body();
    let reference = bed("ec-cabi-ref");
    let (md_ref, _) = put(&reference, b"ec-cabi", &body, true).await;
    let bed = bed("ec-cabi");
    let (md, req) = put_with(&bed, b"ec-cabi", &body, Some(Arc::clone(&coder))).await;
    let ours = md.rows_of::<StripeDescriptorBody>();
    let theirs = md_ref.rows_of::<StripeDescriptorBody>();
    assert_eq!(ours.len(), 1);
    assert!(
        ours[0].as_bytes() == theirs[0].as_bytes(),
        "the CP-012 stripe descriptor differs from the test coder's"
    );
    let engine = engine_with(&bed, md, coder);
    for lost in [&[][..], &[0], &[3], &[4], &[5], &[1, 2], &[0, 5]] {
        reads_exact(&engine, &req, &body, &bed.pools, lost).await;
    }
    let (got, e) = read(&engine, &req, None, scopes_without(&bed.pools, &[0, 1, 4])).await;
    refused("cabi [0, 1, 4]", &got, e);
}
