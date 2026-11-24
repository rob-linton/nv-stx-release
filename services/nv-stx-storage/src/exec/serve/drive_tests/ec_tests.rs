//! S4.12 slice 1: a 4+2 erasure-coded PUT over six real CP-014 pools, through the storage EC plan (`exec::ec::plan`)
//! and the test-only GF(2^8)/0x11D Cauchy coder (`crate::ec::tests::test_coder`, cross-checked against the CP-012
//! fixture file), published and read back through the GET engine under the kernel's per-pool READ scopes. A pool is
//! lost by leaving it out of the GET's scopes and open pools (as a pool not open on this node is), or by corrupting its
//! segment file on disk. The key-off control writes plain on the same pools.

use nv_stx_format::stripe::{
    CODING_SCHEME_SOFTWARE_CAUCHY_PROVISIONAL, decode_stripe_descriptor,
    decode_stripe_descriptor_authenticated,
};
use nv_stx_metadata::records::record_directory::{RecordDirectoryEntry, StripeDescriptorBody};
use nv_stx_object_io::pipeline::ec::ec_limits;
use nv_stx_object_io::pipeline::get::Integrity;
use nv_stx_types::id::EcGroupId;

use super::*;
use crate::drives::DriveSet;

// S4.32 S4e PRESERVE: the node-local PUT paths digested against main's (golden)
#[cfg(test)]
mod s4e_preserve;

/// 10 MiB and 12345 bytes: one 4+2 stripe of four records of `ceil(LEN / 4)` bytes.
const LEN: usize = (10 << 20) + 12345;
/// The record size of the stripe's data records.
const RS: usize = LEN.div_ceil(4);

/// Record IDs as [`Ids`], and each stripe's ID (S4.12b A1: distinct per stripe of one PUT, by the records drawn so
/// far).
struct EcIds(Ids);

impl RecordIds for EcIds {
    fn record_id(&mut self) -> Result<RecordId, NvStxError> {
        self.0.record_id()
    }
    fn ec_group_id(&mut self) -> Result<EcGroupId, NvStxError> {
        let mut id = [0xEC; 16];
        id[0] = self.0.0;
        id[1] = self.0.1;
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

/// (S4.32 S5 copier) The stored bytes (`len` of them) of record `record` (`domain`) at `locator`, read back from the
/// bed's own pool the locator names, under that pool's allocation.
pub(in crate::exec) async fn stored_bytes(
    bed: &Bed,
    record: RecordId,
    domain: nv_stx_types::id::SecurityDomainId,
    locator: nv_stx_format::locator::RecordLocatorV1,
    len: usize,
) -> Vec<u8> {
    let alloc = bed
        .pools
        .iter()
        .find(|p| p.id == locator.pool_id)
        .and_then(|p| p.allocations.first())
        .expect("a placement names one of the bed's pools");
    let scope = StoreScope {
        capability: nv_stx_types::id::ScopedCapabilityId::from_bytes(CAP).unwrap(),
        tenant: nv_stx_types::id::TenantId::from_bytes(alloc.tenant).unwrap(),
        namespace: nv_stx_types::id::NamespaceId::from_bytes(alloc.namespace).unwrap(),
        allocation: nv_stx_types::id::AllocationId::from_bytes(alloc.id).unwrap(),
        allocation_generation: alloc.generation,
        ops: nv_stx_encoded_store::store::StoreOps::READ,
        writer_epoch: None,
    };
    let mut buf = vec![0u8; len + 4096];
    let got = nv_stx_encoded_store::store::EncodedStore::read_record(
        &*bed.set,
        &scope,
        nv_stx_encoded_store::store::ReadRequest {
            record_id: record,
            security_domain: domain,
            locator,
            range: None,
        },
        &mut buf,
    )
    .await
    .unwrap();
    got.payload[..len].to_vec()
}

pub(in crate::exec) fn bed(tag: &str) -> Bed {
    bed_sized(tag, 1 << 26)
}

/// [`bed`] whose segments roll over past `target` bytes.
fn bed_sized(tag: &str, target: u64) -> Bed {
    bed_of(tag, 6, target)
}

/// [`bed_sized`] with `n` pools (S4.12b A2: 7 for a 5+2 layout).
fn bed_of(tag: &str, n: u8, target: u64) -> Bed {
    bed_from(tag, n, target, 0)
}

/// The segment-ID range of a bed whose test arms a CP-014 failpoint keyed by its segment: no other bed in this binary
/// counts from here. Every other bed's IDs count from 0, so every S4.4 scrub test's source segment is the same ID. CP-014's
/// failpoint registry is process-global, so under `cargo test` (one process) `s44_scrub_counts_..._eio`'s armed
/// `pf.scrub.read_eio` fired in whichever scrub test read that ID first (the cp-014 race of arm-main-red 1c394f57243e).
#[cfg(feature = "failpoints-pf")]
const FAILPOINT_IDS: u64 = 0xF417 << 32;

/// [`bed_of`] whose segment IDs count from `first`.
fn bed_from(tag: &str, n: u8, target: u64, first: u64) -> Bed {
    let ids = Arc::new(SegIds(AtomicU64::new(first)));
    let mut roots = Vec::new();
    let mut stores = Vec::new();
    let mut pools = Vec::new();
    for i in 0..n {
        let (p, a) = ([0x90 + i; 16], [0xA0 + i; 16]);
        let (root, store) = real_pool_sized(&format!("{tag}-{i}"), p, a, &ids, target);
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
impl Bed {
    /// The drive set over the six pools, owned (S4.18 T2-1c-2: a writer port holds its store).
    pub(in crate::exec) fn drives(&self) -> Arc<DriveSet<XfsStore>> {
        Arc::clone(&self.set)
    }

    /// The same pools reopened from their roots on disk, as a restart reopens them: the drive set and every store are
    /// dropped first, so only what the pools synced is read back (q79 C7: a paged part kept after its ack).
    pub(in crate::exec) fn reopen(self) -> Bed {
        let Bed { roots, set, pools } = self;
        drop(set);
        // segment IDs past the first run's, so a write after the restart never reuses one
        let ids = Arc::new(SegIds(AtomicU64::new(1 << 32)));
        let stores = roots
            .iter()
            .zip(&pools)
            .map(|(r, p)| open_store(&r.0, p.id, &ids, 1 << 26))
            .collect();
        let set = Arc::new(DriveSet::new(stores, DriveConfig::GENERIC).unwrap());
        for p in &pools {
            for a in &p.allocations {
                set.bind_allocation(a.id, p.id).unwrap();
            }
        }
        Bed { roots, set, pools }
    }
}

pub(in crate::exec) fn route_wiring<'a>(
    bed: &'a Bed,
    ctx: &nv_stx_types::context::RequestContext,
    placement: u64,
    ec: bool,
) -> (
    &'a DriveSet<XfsStore>,
    StoreScope,
    Option<crate::exec::ec::EcWiring<'a>>,
    nv_stx_object_io::pipeline::put::StripePlan<'a>,
) {
    route_wiring_auth(bed, ctx, placement, ec, None)
}

/// [`route_wiring`] whose EC wiring carries the host's stripe-descriptor authenticator `auth`, as the PUT arm passes
/// `ExecHost::descriptor_auth` to `exec::ec::wiring` (S4.12b C2b-2).
pub(in crate::exec) fn route_wiring_auth<'a>(
    bed: &'a Bed,
    ctx: &nv_stx_types::context::RequestContext,
    placement: u64,
    ec: bool,
    auth: Option<&'a Arc<dyn nv_stx_object_io::pipeline::stripe_auth::DescriptorAuth>>,
) -> (
    &'a DriveSet<XfsStore>,
    StoreScope,
    Option<crate::exec::ec::EcWiring<'a>>,
    nv_stx_object_io::pipeline::put::StripePlan<'a>,
) {
    let scopes = write_scopes(&bed.pools, ctx, CAP).unwrap();
    assert_eq!(scopes.len(), 6, "every pool takes the namespace's writes");
    let h = 0;
    let home = scopes[h].1.clone();
    let plan = ec.then(|| {
        let w = ec_wiring_auth(bed, ctx, &scopes, h, placement, None, auth);
        assert!(w.coded.is_some(), "six pools take a 4+2 stripe");
        w
    });
    let stripe = drive_plan(&*bed.set, scopes, h, DEFAULT_STRIPE);
    (&*bed.set, home, plan, stripe)
}

/// Rob q125: a PD `max-replicas` reader that reports a fixed count (`None`: unreadable), as a test injects one.
pub(in crate::exec) struct FixedReplicas(pub(in crate::exec) Option<u64>);

impl crate::ec::PdReplicas for FixedReplicas {
    fn max_replicas(&self) -> Option<u64> {
        self.0
    }
}

/// The EC wiring the PUT arm builds (`exec::ec::wiring`) under `ec_layout = "4+2"` with the test coder injected, PD's
/// `max-replicas` reported as `replicas`, over `scopes` from home `h`, each copy pool's RECLAIM scope minted as the arm
/// mints it (`store_scope` under RECLAIM).
pub(in crate::exec) fn ec_wiring<'a>(
    bed: &'a Bed,
    ctx: &nv_stx_types::context::RequestContext,
    scopes: &[(DriveId, StoreScope)],
    h: usize,
    placement: u64,
    replicas: Option<u64>,
) -> crate::exec::ec::EcWiring<'a> {
    ec_wiring_auth(bed, ctx, scopes, h, placement, replicas, None)
}

/// [`ec_wiring`] with the host's stripe-descriptor authenticator `auth` (S4.12b C2b-2).
fn ec_wiring_auth<'a>(
    bed: &'a Bed,
    ctx: &nv_stx_types::context::RequestContext,
    scopes: &[(DriveId, StoreScope)],
    h: usize,
    placement: u64,
    replicas: Option<u64>,
    auth: Option<&'a Arc<dyn nv_stx_object_io::pipeline::stripe_auth::DescriptorAuth>>,
) -> crate::exec::ec::EcWiring<'a> {
    let layout = crate::ec::parse_layout("4+2", true, bed.pools.len()).unwrap();
    let mut setup = crate::ec::setup(Some(layout), Some(crate::ec::tests::test_coder()))
        .unwrap()
        .unwrap();
    setup.replicas = Arc::new(FixedReplicas(replicas));
    crate::exec::ec::wiring(
        &setup,
        &*bed.set,
        scopes,
        h,
        placement,
        |pool| {
            let p = bed.pools.iter().find(|p| p.id == *pool)?;
            super::super::store_scope(&p.allocations, ctx, CAP, StoreOps::RECLAIM)
        },
        auth,
    )
}

/// S4.12b C2b-2: the whole object at `key` (`len` bytes) read under `ctx` through a GET engine with the test coder,
/// `opener` and the descriptor authenticator `auth` injected as `ExecHost` injects the host's (`None`: not injected),
/// over all of `bed`'s pools and the rows of `md`. The bytes handed out, and the error that ended the GET early.
#[cfg_attr(not(feature = "provider-cp-011"), allow(dead_code))]
pub(in crate::exec) async fn read_back_as(
    bed: &Bed,
    md: Mem,
    ctx: Arc<nv_stx_types::context::RequestContext>,
    (key, len): (&[u8], u64),
    opener: Option<Arc<dyn nv_stx_object_io::pipeline::seal::RecordOpener>>,
    auth: Option<Arc<dyn nv_stx_object_io::pipeline::stripe_auth::DescriptorAuth>>,
) -> (Vec<u8>, Option<GetError>) {
    let engine = engine_bare(bed, md, crate::ec::tests::test_coder());
    if let Some(o) = opener {
        assert!(engine.set_record_opener(o));
    }
    if let Some(a) = auth {
        assert!(engine.set_descriptor_auth(a));
    }
    read_version_as(
        &engine,
        ctx,
        &put_req(len, key),
        VersionSelector::Current,
        None,
        scopes_without(&bed.pools, &[]),
    )
    .await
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
    put_fed_held(bed, key, body, coder, shared, false).await
}

/// [`put_fed`]; with `held`, the session first holds its last record one-sync, as storage does at admit when
/// `object_meta_one_sync_multi_record` is on (q79 slice 4: before the EC plan, which must release that hold).
async fn put_fed_held(
    bed: &Bed,
    key: &[u8],
    body: &[u8],
    coder: Option<Arc<dyn nv_stx_object_io::pipeline::ec::ParityCoder>>,
    shared: bool,
    held: bool,
) -> (Mem, PutRequest) {
    put_fed_digest(bed, key, body, coder, shared, held, false).await
}

/// [`put_fed_held`]; with `bounded`, the session's whole SHA-256 is bounded first, as storage bounds a CRC-32C permit's
/// PUT at accept, before its EC plan (q143 = B).
async fn put_fed_digest(
    bed: &Bed,
    key: &[u8],
    body: &[u8],
    coder: Option<Arc<dyn nv_stx_object_io::pipeline::ec::ParityCoder>>,
    shared: bool,
    held: bool,
    bounded: bool,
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
    if bounded {
        assert!(s.bound_whole_digest());
    }
    if held {
        assert!(
            s.defer_last_record(),
            "harness: the body is held one-sync first"
        );
    }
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
    // q79 slice 3 option (a), ruling condition 1 (raw carriers only): a held session the EC plan superseded hands no
    // record over, so no OBJECT_META v7/v8 carrier and no CRC entry is ever built for an erasure-coded body
    let ready = if held {
        let (ready, deferred) = s.finish_deferred().unwrap();
        assert!(
            deferred.is_none() || !ec,
            "an erasure-coded body is never held: no carrier, no entry"
        );
        assert!(
            deferred.is_none(),
            "harness: held is only exercised under EC"
        );
        ready
    } else {
        s.finish().unwrap()
    };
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
        assert_eq!(rows.stripes().len(), 1, "one stripe");
        let rows = &rows.stripes()[0];
        assert_eq!(on(rows.parity()), vec![[0x94; 16], [0x95; 16]]);
        let d = decode_stripe_descriptor(rows.descriptor()).unwrap();
        assert_eq!(
            (d.coding_scheme, d.k, d.m),
            (CODING_SCHEME_SOFTWARE_CAUCHY_PROVISIONAL, 4, 2)
        );
        assert_eq!(d.coding_scheme, 0x8001);
        assert_eq!(d.members.len(), 6);
        assert_eq!(d.stripe_data_length, body.len() as u64);
        assert_eq!(d.fragment_length, body.len().div_ceil(4) as u64);
        assert_eq!(d.group_sha256, *ready.sha256().expect("whole digest"));
    } else {
        // the base path: 4 MiB records, all on the home pool, no stripe
        assert!(ready.ec().is_none());
        assert_eq!(on(ready.receipts()), vec![[0x90; 16]; 3]);
    }
    let md = publish_ready(&ctx, &req, &ready).await;
    // the published rows: a stripe's descriptor verbatim and six member entries, or none of either
    let descriptors = md.rows_of::<StripeDescriptorBody>();
    let entries = md.rows_of::<RecordDirectoryEntry>();
    if ec {
        assert_eq!(descriptors.len(), 1);
        assert_eq!(
            descriptors[0].as_bytes(),
            ready.ec().unwrap().stripes()[0].descriptor()
        );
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

/// (S4.18 T2-1e-1b) Plain PUTs of `objects` (key, body) of the context's namespace through the PUT path onto `bed`'s
/// home pool, each published into its own [`Mem`] (record IDs `[tag + i, n, 0x77..]`, so no two objects share one):
/// every RecordDirectory row published, with its stored key, in object order.
pub(in crate::exec) async fn put_rows(
    bed: &Bed,
    objects: &[(&[u8], &[u8])],
    tag: u8,
) -> Vec<(Vec<u8>, RecordDirectoryEntry)> {
    let ctx = ctx();
    let scopes = write_scopes(&bed.pools, &ctx, CAP).unwrap();
    let mut out = Vec::new();
    for (i, (key, body)) in objects.iter().enumerate() {
        let req = put_req(body.len() as u64, key);
        let mut s = PutSession::begin(
            &ctx,
            &*bed.set,
            scopes[0].1.clone(),
            &req,
            &EngineLimits::DEFAULT,
            StagingLeaseId::from_bytes([0x41; 16]).unwrap(),
        )
        .unwrap();
        let mut rids = Ids(tag + u8::try_from(i).unwrap(), 0);
        for w in body.chunks(1 << 20) {
            s.write(w, &mut rids).await.unwrap();
        }
        let ready = s.finish().unwrap();
        assert!(ready.ec().is_none());
        let md = publish_ready(&ctx, &req, &ready).await;
        out.extend(md.keyed_rows_of::<RecordDirectoryEntry>());
    }
    out
}

/// (S4.18 T2-1e-1b) The kernel READ store scope of the context's namespace on each of `bed`'s pools (as
/// `DataPath::backup_read_scopes` builds them).
pub(in crate::exec) fn read_scopes(bed: &Bed) -> Vec<StoreScope> {
    let ctx = ctx();
    bed.pools
        .iter()
        .filter_map(|p| super::super::store_scope(&p.allocations, &ctx, CAP, StoreOps::READ))
        .collect()
}

/// [`publish`] of the finished PUT `ready` of `req` into a fresh [`Mem`] (fixed event IDs: one publication per `Mem`).
async fn publish_ready(
    ctx: &nv_stx_types::context::RequestContext,
    req: &PutRequest,
    ready: &nv_stx_object_io::pipeline::put::PutReady,
) -> Mem {
    let sha = *ready.sha256().expect("whole digest");
    let commit = CommitId::from_bytes([0x61; 16]).unwrap();
    let verdict = ready.verdict(commit, [0x5A; 16], req.len, &sha).unwrap();
    // S4.12b A2: a body over one page is published in chunks of 16 records, each its own commit and manifest
    let chunks: Vec<nv_stx_object_io::pipeline::publication::ChunkIds> = (0
        ..nv_stx_object_io::pipeline::publication::chunk_count(ready.receipts().len()))
        .map(|i| {
            let i = u8::try_from(i).unwrap();
            nv_stx_object_io::pipeline::publication::ChunkIds {
                commit_id: CommitId::from_bytes([
                    0x62, i, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
                ])
                .unwrap(),
                manifest_id: ManifestId::from_bytes([
                    0x72, i, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
                ])
                .unwrap(),
            }
        })
        .collect();
    let md = Mem::default();
    publish(
        &md,
        &PublishRequest {
            commit_id: commit,
            receipts: ready.receipts(),
            // as storage's route publishes it (`exec::put`): the sealed records' creation keys
            key_refs: ready.key_refs(),
            inline: ready.inline(),
            etag: b"\"e\"".to_vec(),
            committed_at_ns: 1,
            chunks: &chunks,
            ec: ready.ec(),
            copies: ready.copies(),
            ..publish_request_default(ctx, req, &verdict)
        },
    )
    .await
    .unwrap();
    md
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
    let engine = engine_bare(bed, md, coder);
    // S4.12b C2: a sealed stripe's tagged descriptor is checked with the test authenticator (a raw one needs none)
    assert!(engine.set_descriptor_auth(Arc::new(TestDescriptorAuth)));
    engine
}

/// [`engine_with`] without a descriptor authenticator (S4.12b C2b-2: the caller injects the host's, or none).
fn engine_bare(
    bed: &Bed,
    md: Mem,
    coder: Arc<dyn nv_stx_object_io::pipeline::ec::ParityCoder>,
) -> GetEngine<Snaps> {
    engine_on(bed, Snaps(md, None), coder)
}

/// [`engine_bare`] over the snapshot source `snaps` (S4.12b C3: one with a probe).
fn engine_on(
    bed: &Bed,
    snaps: Snaps,
    coder: Arc<dyn nv_stx_object_io::pipeline::ec::ParityCoder>,
) -> GetEngine<Snaps> {
    let engine = engine_uncoded(bed, snaps);
    assert!(engine.set_parity_coder(coder));
    engine
}

/// A GET engine over `snaps` and `bed`'s drives with no parity coder injected (S4.32 S4e-3: a host that loaded no
/// decoder).
fn engine_uncoded(bed: &Bed, snaps: Snaps) -> GetEngine<Snaps> {
    let slots = nv_stx_kernel::resources::buffers::HostPool::new(
        nv_stx_kernel::resources::buffers::PoolConfig {
            slots: 8,
            slot_bytes: crate::pools::GET_SLOT_BYTES,
            align: 64,
        },
    )
    .unwrap();
    GetEngine::start(
        snaps,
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
    )
}

/// S4.12b C2: a test-only manifest-auth authenticator (this module is `cfg(test)`, never a product build):
/// HMAC-SHA-384 under a fixed key per key version, standing in for the lease-backed one storage injects (C2b-2).
struct TestDescriptorAuth;

impl TestDescriptorAuth {
    fn key(version: u32) -> aws_lc_rs::hmac::Key {
        let mut k = [0x40u8; 48];
        k[0] = u8::try_from(version).unwrap_or(u8::MAX);
        aws_lc_rs::hmac::Key::new(aws_lc_rs::hmac::HMAC_SHA384, &k)
    }
}

impl nv_stx_object_io::pipeline::stripe_auth::DescriptorAuth for TestDescriptorAuth {
    fn signing_key(
        &self,
        _d: &nv_stx_format::stripe::StripeDescriptorV1,
    ) -> Result<nv_stx_format::stripe::StripeAuthKey, nv_stx_errors::NvStxError> {
        Ok(nv_stx_format::stripe::StripeAuthKey {
            key_id: [0x7E; 16],
            key_version: 1,
        })
    }
    fn mac(
        &self,
        _d: &nv_stx_format::stripe::StripeDescriptorV1,
        k: &nv_stx_format::stripe::StripeAuthKey,
        input: &[u8],
    ) -> Result<[u8; nv_stx_format::stripe::STRIPE_AUTH_TAG_LEN], nv_stx_errors::NvStxError> {
        let t = aws_lc_rs::hmac::sign(&Self::key(k.key_version), input);
        let mut out = [0u8; nv_stx_format::stripe::STRIPE_AUTH_TAG_LEN];
        out.copy_from_slice(t.as_ref());
        Ok(out)
    }
    fn verify(
        &self,
        _d: &nv_stx_format::stripe::StripeDescriptorV1,
        k: &nv_stx_format::stripe::StripeAuthKey,
        input: &[u8],
        tag: &[u8; nv_stx_format::stripe::STRIPE_AUTH_TAG_LEN],
    ) -> Result<bool, nv_stx_errors::NvStxError> {
        Ok(aws_lc_rs::hmac::verify(&Self::key(k.key_version), input, tag).is_ok())
    }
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
    read_version(engine, req, VersionSelector::Current, range, scopes).await
}

/// [`read`] of the version `version` selects.
async fn read_version(
    engine: &GetEngine<Snaps>,
    req: &PutRequest,
    version: VersionSelector,
    range: Option<(usize, usize)>,
    scopes: ReadScopes,
) -> (Vec<u8>, Option<GetError>) {
    read_version_as(engine, ctx(), req, version, range, scopes).await
}

/// [`read_version`] under the request context `ctx` (S4.12b C2b-2: an encrypted bucket's GET).
async fn read_version_as(
    engine: &GetEngine<Snaps>,
    ctx: Arc<nv_stx_types::context::RequestContext>,
    req: &PutRequest,
    version: VersionSelector,
    range: Option<(usize, usize)>,
    scopes: ReadScopes,
) -> (Vec<u8>, Option<GetError>) {
    let get = GetRequest {
        bucket: req.bucket,
        key: req.key.clone(),
        version,
        range: range
            .map(|(a, b)| ByteRange::new(a as u64, b as u64).unwrap())
            .into(),
    };
    let exec = ExecutionGeneration::new(1).unwrap();
    let mut g = match engine.get(ctx, &get, scopes, exec).await {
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

/// S4.12b C2 (the SEAM-04 owner's C2 condition 1, the injection direction), DENY: a raw stripe whose StripeDescriptor
/// row is replaced by a tagged (v2) descriptor of the same stripe, CRC-valid, is refused `IO_INTEGRITY_FAILURE` at open
/// with no byte, healthy and with a data pool lost: a raw stripe never carries a tag. ALLOW: the same write with its own
/// v1 descriptor reads back exact, healthy and degraded ([`s412_a_4_2_stripe_reads_back_with_any_two_pools_lost_and_refuses_a_third`],
/// unchanged by C2). The sealed direction (a v1 descriptor on a sealed stripe, a tampered tag) needs C1's sealed
/// stripes; its DENY/ALLOW are object-io's `stripe_auth` tests.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn s412b_c2_a_raw_stripe_with_an_injected_tagged_descriptor_is_refused_before_any_byte() {
    use nv_stx_format::stripe::{
        StripeAuthKey, decode_stripe_descriptor, encode_stripe_descriptor_v2,
    };
    let bed = bed("ec-c2-inject");
    let body = body();
    let (md, req) = put(&bed, b"ec-c2", &body, true).await;
    // DENY: the same stripe's descriptor re-encoded as v2 (any key and tag: a raw stripe refuses a tag outright)
    let replaced = md.replace_all::<StripeDescriptorBody>(|row| {
        let d = decode_stripe_descriptor(row.as_bytes()).unwrap();
        let key = StripeAuthKey {
            key_id: [0x7E; 16],
            key_version: 1,
        };
        let v2 = encode_stripe_descriptor_v2(&d, key, |_| Ok::<_, ()>([0x5A; 48]))
            .unwrap()
            .unwrap();
        StripeDescriptorBody::new(v2).unwrap()
    });
    assert_eq!(replaced, 1);
    let engine = engine(&bed, md);
    for lost in [&[][..], &[0]] {
        for range in [None, Some((RS - 3000, RS + 5000))] {
            let (got, e) = read(&engine, &req, range, scopes_without(&bed.pools, lost)).await;
            refused(&format!("injected tag, lost {lost:?} {range:?}"), &got, e);
        }
    }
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

/// q143 = B (d): a one-stripe 4+2 PUT whose whole SHA-256 is bounded (a CRC-32C permit) is still hashed whole (the
/// body is within the one-stripe bound, `k` records of at most 16 MiB), so its descriptor's group digest is the body's
/// SHA-256 and publication_ec's one-stripe check is unchanged (`put_fed_digest` asserts both); the GET reads the same
/// bytes healthy and with two pools lost.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn q143_d_a_bounded_one_stripe_put_keeps_its_group_digest_and_reads_back() {
    let bed = bed("ec-q143");
    let body = body();
    let (md, req) = put_fed_digest(
        &bed,
        b"ec-q143",
        &body,
        Some(crate::ec::tests::test_coder()),
        false,
        false,
        true,
    )
    .await;
    let engine = engine(&bed, md);
    reads_exact(&engine, &req, &body, &bed.pools, &[]).await;
    for lost in [&[0, 1][..], &[2, 4], &[4, 5]] {
        reads_exact(&engine, &req, &body, &bed.pools, lost).await;
    }
}

/// S4.12b C3: an opener a GET of unencrypted records never calls.
struct NeverOpener;

impl nv_stx_object_io::pipeline::seal::RecordOpener for NeverOpener {
    fn open(
        &self,
        _: &nv_stx_types::context::RequestContext,
        _: &nv_stx_format::record::RecordHeaderV1,
        _: Option<&nv_stx_object_io::pipeline::seal::Superseding>,
        _: &mut [u8],
    ) -> Result<(), nv_stx_object_io::pipeline::seal::OpenError> {
        panic!("an unencrypted record is never opened")
    }
}

/// S4.12b C3 (XO check, 15 November 2026: CP-011 in every shipped build leaves an unencrypted request's path as it
/// was). On a keyed node the GET engine holds an opener and a stripe-descriptor authenticator; an unencrypted 4+2 GET
/// clones neither. A probe in the metadata snapshot runs on every read of the GET's plan (the stripe descriptor's
/// included, read while the plan's stripe cache is alive) and records both strong counts: each stays at 2, this test's
/// reference and the engine's. Never vacuous: the probe ran, and the GET reads the body back whole and degraded.
/// The PUT half: [`crate::exec::route_put::descriptor_auth_for`] clones the host's authenticator for a sealed coded
/// session only (DENY: an unencrypted PUT, coded or not, takes none and the count is unchanged; ALLOW: a sealed coded
/// one takes exactly one).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn c3_an_unencrypted_request_on_a_keyed_node_clones_no_opener_or_authenticator() {
    use crate::exec::route_put::descriptor_auth_for;
    use nv_stx_object_io::pipeline::seal::RecordOpener;
    use nv_stx_object_io::pipeline::stripe_auth::DescriptorAuth;
    let auth: Arc<dyn DescriptorAuth> = Arc::new(TestDescriptorAuth);
    let opener: Arc<dyn RecordOpener> = Arc::new(NeverOpener);
    // PUT: the session's authenticator, by its (coded, sealed) answer
    for (coded, sealed) in [(false, false), (true, false), (false, true)] {
        let took = descriptor_auth_for(coded, sealed, Some(&auth));
        assert!(took.is_none(), "coded {coded} sealed {sealed}: none taken");
        assert_eq!(
            Arc::strong_count(&auth),
            1,
            "coded {coded} sealed {sealed}: no clone"
        );
    }
    let took = descriptor_auth_for(true, true, Some(&auth)).expect("a sealed coded PUT takes it");
    assert_eq!(Arc::strong_count(&auth), 2, "exactly one clone");
    drop(took);
    assert!(
        descriptor_auth_for(true, true, None).is_none(),
        "no host authenticator: none"
    );
    // GET: an unencrypted 4+2 object on an engine holding both
    let bed = bed("ec-c3-keyed");
    let body = body();
    let (md, req) = put(&bed, b"ec-c3-keyed", &body, true).await;
    let seen = Arc::new(Mutex::new(Vec::<(usize, usize)>::new()));
    let probe: super::SnapProbe = {
        let (a, o, seen) = (
            Arc::downgrade(&auth),
            Arc::downgrade(&opener),
            Arc::clone(&seen),
        );
        Arc::new(move || {
            seen.lock()
                .unwrap()
                .push((a.strong_count(), o.strong_count()));
        })
    };
    let engine = engine_on(&bed, Snaps(md, Some(probe)), crate::ec::tests::test_coder());
    assert!(engine.set_descriptor_auth(Arc::clone(&auth)));
    assert!(engine.set_record_opener(Arc::clone(&opener)));
    reads_exact(&engine, &req, &body, &bed.pools, &[]).await;
    reads_exact(&engine, &req, &body, &bed.pools, &[0, 4]).await;
    let seen = seen.lock().unwrap().clone();
    assert!(
        seen.len() >= 2,
        "harness: NO DATA, the probe ran {} times",
        seen.len()
    );
    assert!(
        seen.iter().all(|&c| c == (2, 2)),
        "an unencrypted GET cloned the opener or the authenticator: {seen:?}"
    );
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

/// 16 MiB: one 4+2 stripe of four 4 MiB records (the default record size), as the EC kit's C6 GET object.
const LEN16: usize = 16 << 20;

/// A deterministic pseudo-random body of `len` bytes (xorshift64, another seed than [`body`]).
fn body_of(len: usize) -> Vec<u8> {
    let mut x: u64 = 0xD1B5_4A32_D192_ED03;
    (0..len)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            (x >> 24) as u8
        })
        .collect()
}

/// Truncates to 0 every segment file (every file over 1 MiB) of the pool under `root`, as the EC kit's C6 drive fault
/// does to the segment files of one drive.
fn truncate_segments(root: &Root) {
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
    assert!(!segs.is_empty(), "{}: no segment file", root.0.display());
    for s in segs {
        let f = std::fs::OpenOptions::new().write(true).open(&s).unwrap();
        f.set_len(0).unwrap();
        f.sync_all().unwrap();
    }
}

/// A GET engine as storage runs it (`pools::GET_READ`: 32 streams with their readahead; `pools::GET_POOL`, its lease
/// pool), over `md`'s rows and `bed`'s drives, with the test coder injected.
fn engine_as_storage(bed: &Bed, md: Mem) -> GetEngine<Snaps> {
    let slots = nv_stx_kernel::resources::buffers::HostPool::new(crate::pools::GET_POOL).unwrap();
    let engine = GetEngine::start(
        Snaps(md, None),
        Arc::clone(&bed.set),
        slots,
        crate::pools::GET_READ,
    );
    assert!(engine.set_parity_coder(crate::ec::tests::test_coder()));
    engine
}

/// The relay's slot ledger as storage binds it (acceptor.rs, R-E read-into-slot): `slots` slots of the engine's read
/// window (`MAX_READ_WINDOW`, 1 MiB), reused within the namespace.
fn relay_slots(slots: u32) -> nv_stx_kernel::resources::buffers::HostPool {
    nv_stx_kernel::resources::buffers::HostPool::with_reuse(
        nv_stx_kernel::resources::buffers::PoolConfig {
            slots,
            slot_bytes: nv_stx_encoded_store::store::MAX_READ_WINDOW,
            align: 64,
        },
        nv_stx_kernel::resources::buffers::Reuse::SameNamespace,
    )
    .unwrap()
}

/// A relayed whole-object GET as serve.rs runs it in slot mode: bound to its own relay slot ledger of 4 slots, each
/// slot granted at the start and granted again once the lb has sent its window. The bytes handed out, and the error
/// that ended the GET early (at open or mid-stream).
async fn read_slotted(
    engine: &GetEngine<Snaps>,
    req: &PutRequest,
    scopes: ReadScopes,
) -> (Vec<u8>, Option<GetError>) {
    let get = GetRequest {
        bucket: req.bucket,
        key: req.key.clone(),
        version: VersionSelector::Current,
        range: None.into(),
    };
    let exec = ExecutionGeneration::new(1).unwrap();
    let mut g = match engine.get(ctx(), &get, scopes, exec).await {
        Ok(g) => g,
        Err(e) => return (Vec::new(), Some(e)),
    };
    assert!(
        g.bind_slots(relay_slots(4)),
        "a whole-object GET of 1 MiB pieces binds the relay's 1 MiB slots"
    );
    for i in 0..4 {
        g.grant_slot(i);
    }
    let mut got = Vec::new();
    while let Some(item) = g.next().await {
        match item {
            Ok(lease) => {
                got.extend_from_slice(lease.view());
                let i = lease.hand_off();
                g.grant_slot(i);
            }
            Err(e) => return (got, Some(e)),
        }
    }
    (got, None)
}

/// `n` GETs in flight at once on `engine`, GET `i` relayed in slot mode when `slotted`, else read into the engine's
/// own leases with range `ranges[i % ranges.len()]`. Every GET that did not hand out exactly its part of `body`: its
/// index, the error that ended it and the bytes it handed out.
async fn concurrent(
    engine: &Arc<GetEngine<Snaps>>,
    req: &PutRequest,
    pools: &[PoolData],
    body: &Arc<Vec<u8>>,
    n: usize,
    slotted: bool,
    ranges: &[Option<(usize, usize)>],
) -> Vec<(usize, Option<GetError>, usize)> {
    let mut set = tokio::task::JoinSet::new();
    for i in 0..n {
        let (engine, req, body) = (Arc::clone(engine), req.clone(), Arc::clone(body));
        let scopes = scopes_without(pools, &[]);
        let range = ranges[i % ranges.len()];
        set.spawn(async move {
            let (got, e) = if slotted {
                read_slotted(&engine, &req, scopes).await
            } else {
                read(&engine, &req, range, scopes).await
            };
            let want = range
                .filter(|_| !slotted)
                .map_or(&body[..], |(a, b)| &body[a..b]);
            (i, e, got.len(), got == want)
        });
    }
    let mut failed = Vec::new();
    while let Some(r) = set.join_next().await {
        let (i, e, len, exact) = r.unwrap();
        if e.is_some() || !exact {
            failed.push((i, e, len));
        }
    }
    failed.sort_by_key(|f| f.0);
    failed
}

/// The soft `RLIMIT_NOFILE` the fd-budget child runs under: a quarter of the arm builder's 1,024, the limit the test
/// binary inherited when the arm main leg hit EMFILE.
const FD_TEST_LIMIT: u64 = 256;

/// Operator order (Rob, 19 November 2026: "artificially throttling because of a file handle limit is crazy"): the fd
/// budget of a c32 load, measured. A child copy of this test binary runs under a soft `RLIMIT_NOFILE` of
/// [`FD_TEST_LIMIT`] (nothing else in it opens files): 32 concurrent 4+2 PUTs on one six-pool bed, then 32 concurrent
/// GETs of one object (relayed whole in slot mode, then into the engine's leases whole and by ranges). Every PUT and
/// GET completes with no client-visible error, and the child reports its fd counts (the process at start, with the bed,
/// and the peak of each phase, sampled every millisecond); the parent prints them to the test log.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
#[allow(clippy::print_stderr)] // a measurement reports its figures to the test log (SEAM-01 §3.11)
async fn fd_budget_c32_puts_and_gets_complete_under_a_low_nofile_limit() {
    const CHILD: &str = "NV_STX_FD_BUDGET_CHILD";
    const NAME: &str = "exec::serve::drive_tests::ec_tests::fd_budget_c32_puts_and_gets_complete_under_a_low_nofile_limit";
    if std::env::var_os(CHILD).is_some() {
        return fd_budget_child().await;
    }
    let out = std::process::Command::new("sh")
        .arg("-c")
        .arg(format!("ulimit -Sn {FD_TEST_LIMIT} && exec \"$0\" \"$@\""))
        .arg(std::env::current_exe().unwrap())
        .args(["--exact", NAME, "--nocapture", "--test-threads=1"])
        .env(CHILD, "1")
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    // `--nocapture` prints the test's name first, on the same line
    let figures = stdout
        .lines()
        .find_map(|l| l.find("FD_BUDGET ").map(|at| &l[at..]))
        .unwrap_or_default();
    eprintln!("{figures}");
    assert!(
        out.status.success() && !figures.is_empty(),
        "the c32 child failed under a soft limit of {FD_TEST_LIMIT}:\n{stdout}\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// The child half of [`fd_budget_c32_puts_and_gets_complete_under_a_low_nofile_limit`].
#[allow(clippy::print_stdout)] // the figures go to the parent on stdout (SEAM-01 §3.11)
async fn fd_budget_child() {
    use std::sync::atomic::{AtomicBool, AtomicUsize};
    let count = || std::fs::read_dir("/proc/self/fd").map_or(0, |d| d.count().saturating_sub(1));
    let limit = rustix::process::getrlimit(rustix::process::Resource::Nofile).current;
    assert_eq!(
        limit,
        Some(FD_TEST_LIMIT),
        "the child runs under the test limit"
    );
    let start = count();
    let bed = Arc::new(bed("fd-budget"));
    let with_bed = count();
    // `bed` raised the soft limit to the hard one (`raise_nofile`, once per process): the load runs under the test
    // limit again
    let nofile = rustix::process::Resource::Nofile;
    let hard = rustix::process::getrlimit(nofile).maximum;
    rustix::process::setrlimit(
        nofile,
        rustix::process::Rlimit {
            current: Some(FD_TEST_LIMIT),
            maximum: hard,
        },
    )
    .unwrap();
    assert_eq!(
        rustix::process::getrlimit(nofile).current,
        Some(FD_TEST_LIMIT),
        "the c32 load runs under the test limit"
    );
    let peak = Arc::new(AtomicUsize::new(0));
    let stop = Arc::new(AtomicBool::new(false));
    let sampler = {
        let (peak, stop) = (Arc::clone(&peak), Arc::clone(&stop));
        std::thread::spawn(move || {
            while !stop.load(Ordering::Acquire) {
                peak.fetch_max(count(), Ordering::AcqRel);
                std::thread::sleep(std::time::Duration::from_millis(1));
            }
        })
    };
    // 32 PUTs in flight
    let mut set = tokio::task::JoinSet::new();
    for i in 0..32u8 {
        let bed = Arc::clone(&bed);
        set.spawn(async move {
            let body = small_body(0x40 + i);
            let key = format!("fd-budget-{i}");
            let (md, req) = put(&bed, key.as_bytes(), &body, true).await;
            (md, req, body)
        });
    }
    let mut objects = Vec::new();
    while let Some(r) = set.join_next().await {
        objects.push(r.expect("a PUT completes with no client-visible error"));
    }
    let put_peak = peak.swap(0, Ordering::AcqRel);
    // 32 GETs in flight, each mode
    let (md, req, body) = objects.swap_remove(0);
    let body = Arc::new(body);
    let engine = Arc::new(engine_as_storage(&bed, md));
    let rs = SMALL / 4;
    let ranges = [
        None,
        Some((rs - 3000, rs + 5000)),
        Some((3 * rs - 777, SMALL)),
    ];
    let mut failed = Vec::new();
    for slotted in [true, false] {
        failed.extend(concurrent(&engine, &req, &bed.pools, &body, 32, slotted, &ranges).await);
    }
    let get_peak = peak.load(Ordering::Acquire);
    stop.store(true, Ordering::Release);
    sampler.join().unwrap();
    println!(
        "FD_BUDGET limit={FD_TEST_LIMIT} start={start} with_bed={with_bed} put_c32_peak={put_peak} \
         get_c32_peak={get_peak} gets_failed={}",
        failed.len()
    );
    assert!(failed.is_empty(), "no GET failed: {failed:?}");
    assert_eq!(
        rustix::process::getrlimit(nofile).current,
        Some(FD_TEST_LIMIT),
        "nothing raised the limit during the load"
    );
    assert!(
        put_peak.max(get_peak) < FD_TEST_LIMIT as usize,
        "the c32 peaks stay under the limit"
    );
}

/// S4.12 C6 (rehearsal 3: the c32 degraded GET pass answered 501 × 42, 503 × 4 and 124 connection resets, while the
/// single oracle GET read back). ALLOW: a 16 MiB 4+2 object whose data member's pool has had its segment files
/// truncated to 0 (the kit's drive fault; nothing heals it) reads back whole and exact under 32 GETs in flight, on a GET
/// engine configured as storage's: relayed whole-object GETs in slot mode (the relay's 1 MiB slots, the path a warp GET
/// takes), and GETs into the engine's own leases, whole and by ranges. The healthy object passes the same rounds first,
/// so a failure is the fault's.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn s412_c6_a_truncated_member_is_rebuilt_under_32_concurrent_gets() {
    let bed = bed("ec-c6");
    let body = Arc::new(body_of(LEN16));
    let (md, req) = put(&bed, b"ec-c6", &body, true).await;
    let engine = Arc::new(engine_as_storage(&bed, md));
    let rs = LEN16 / 4;
    let ranges = [
        None,
        Some((rs - 3000, rs + 5000)),
        Some((rs + 123, 2 * rs - 77)),
        Some((3 * rs - 777, LEN16)),
    ];
    for fault in [false, true] {
        if fault {
            truncate_segments(&bed.roots[1]);
        }
        let tag = if fault {
            "member 1 truncated"
        } else {
            "healthy"
        };
        for slotted in [true, false] {
            let failed = concurrent(&engine, &req, &bed.pools, &body, 32, slotted, &ranges).await;
            assert!(
                failed.is_empty(),
                "{tag}, 32 in flight, {}: {} of 32 failed (index, error, bytes): {failed:?}",
                if slotted {
                    "relayed whole (slot mode)"
                } else {
                    "own leases, whole and ranges"
                },
                failed.len()
            );
        }
    }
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
            probe: None,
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

// ---- S4.12 M3: deleting or overwriting an erasure-coded object frees its parity records ------------------------

/// Segments that hold one fragment record each (a fragment is `RS`, about 2.5 MiB; two pass 3 MiB, and so does a
/// fragment beside the plain record), so a dead record's segment holds no live neighbour: a segment shared with a live
/// record keeps its bytes until compaction (SEAM-04 §3.18), whatever the record.
const M3_SEGMENT: u64 = 3 << 20;
/// The plain object's length: one record.
const M3_PLAIN: usize = 1_500_000;

fn id16(fill: u8, tag: u8) -> [u8; 16] {
    let mut b = [fill; 16];
    b[0] = tag;
    b
}

/// The context's bucket record, unversioned and Active, as CreateBucket writes it: a DELETE refuses without one, and a
/// publication hands its superseded version to CP-017 only with one.
fn seed_unversioned_bucket(md: &Mem) {
    seed_bucket(
        md,
        nv_stx_metadata::records::policy_state::Versioning::Unversioned,
    );
}

/// [`seed_unversioned_bucket`] with the bucket's versioning state `versioning`.
fn seed_bucket(md: &Mem, versioning: nv_stx_metadata::records::policy_state::Versioning) {
    use nv_stx_metadata::authority::{BucketRecordKey, Record, RecordKey, ScopePurpose};
    use nv_stx_metadata::records::policy_state::{BucketRecord, BucketState};
    use nv_stx_types::Cbe;
    let c = ctx();
    let b = c.bucket().unwrap();
    let rec = BucketRecord {
        bucket_id: b.bucket.as_bytes().to_vec(),
        name: b"photos".to_vec(),
        owner_principal: vec![6; 16],
        created_at_ns: 1,
        versioning: versioning as i32,
        encryption_profile: b.encryption.id.as_bytes().to_vec(),
        pipeline_generation: b.pipeline_generation.get(),
        bucket_policy_generation: 1,
        state: BucketState::Active as i32,
        context: b.to_cbe_vec(),
        provider_attachment: Vec::new(),
        folders_ever: false,
        require_whole_sha256: false,
    };
    let scope = MetadataScope::from_verified(&c, ScopePurpose::ObjectIo).unwrap();
    let key = BucketRecordKey { bucket: b.bucket }.encode(&scope).unwrap();
    let mut body = Vec::new();
    rec.encode_body(&mut body).unwrap();
    md.rows.lock().unwrap().insert(key, (1, body));
}

/// A PUT of `body` at `key` published into `md` beside the PUTs before it, built as [`put_with`] builds it (4+2 with the
/// test coder and home pool 0, so member `i` is on pool `i`, when `ec`; else plain on the home pool), at generation
/// `[generation; 16]`, with record, stripe, lease, commit and event IDs tagged `tag`. Returns the request and the record
/// IDs the PUT's own receipts name (the oracle): its data records in order, then its parity records.
async fn put_into(
    bed: &Bed,
    md: &Mem,
    key: &[u8],
    body: &[u8],
    ec: bool,
    tag: u8,
    generation: u8,
) -> (PutRequest, Vec<RecordId>) {
    put_into_with(bed, md, key, body, ec, tag, generation, None).await
}

/// [`put_into`] published under the version-lifecycle provider `versioning` (`None`: the unversioned row).
#[allow(
    clippy::too_many_arguments,
    reason = "put_into's arguments and the provider"
)]
async fn put_into_with(
    bed: &Bed,
    md: &Mem,
    key: &[u8],
    body: &[u8],
    ec: bool,
    tag: u8,
    generation: u8,
    versioning: Option<&dyn nv_stx_object_io::pipeline::versioning::VersionPolicy>,
) -> (PutRequest, Vec<RecordId>) {
    let ctx = ctx();
    let scopes = write_scopes(&bed.pools, &ctx, CAP).unwrap();
    let mut req = put_req(body.len() as u64, key);
    req.generation = InternalGenerationId::from_bytes([generation; 16]).unwrap();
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
        StagingLeaseId::from_bytes(id16(0x41, tag)).unwrap(),
    )
    .unwrap();
    if ec {
        let layout = crate::ec::parse_layout("4+2", true, bed.pools.len()).unwrap();
        let setup = crate::ec::setup(Some(layout), Some(crate::ec::tests::test_coder()))
            .unwrap()
            .unwrap();
        let plan = crate::exec::ec::plan(&setup, &*bed.set, &scopes, 0, 1).unwrap();
        assert!(s.set_ec(&ctx, plan).unwrap());
    }
    assert_eq!(s.erasure_coded(), ec);
    let mut rids = EcIds(Ids(tag, 0));
    for w in body.chunks(1 << 20) {
        s.write(w, &mut rids).await.unwrap();
    }
    let ready = s.finish().unwrap();
    let mut records: Vec<RecordId> = ready.receipts().iter().map(|r| r.record_id).collect();
    if let Some(rows) = ready.ec() {
        records.extend(
            rows.stripes()
                .iter()
                .flat_map(|s| s.parity())
                .map(|r| r.record_id),
        );
    }
    assert_eq!(
        records.len(),
        if ec { 6 } else { 1 },
        "harness: the PUT's records"
    );
    let sha = *ready.sha256().expect("whole digest");
    let commit = CommitId::from_bytes(id16(0x61, tag)).unwrap();
    let verdict = ready
        .verdict(commit, [0x5A; 16], body.len() as u64, &sha)
        .unwrap();
    publish(
        md,
        &PublishRequest {
            commit_id: commit,
            manifest_id: ManifestId::from_bytes(id16(0x71, tag)).unwrap(),
            receipts: ready.receipts(),
            key_refs: &[],
            inline: ready.inline(),
            etag: b"\"e\"".to_vec(),
            committed_at_ns: i64::from(tag),
            audit_event_id: AuditEventId::from_bytes(id16(0xA3, tag)).unwrap(),
            outbox_event_id: OutboxEventId::from_bytes(id16(0x22, tag)).unwrap(),
            handoff_event_id: OutboxEventId::from_bytes(id16(0x23, tag)).unwrap(),
            staged_event_id: Some(OutboxEventId::from_bytes(id16(0x24, tag)).unwrap()),
            versioning,
            ec: ready.ec(),
            copies: ready.copies(),
            ..publish_request_default(&ctx, &req, &verdict)
        },
    )
    .await
    .unwrap();
    (req, records)
}

/// Every record each of `bed`'s pools holds, by pool, from CP-014's own segment scan (no metadata row is read).
pub(in crate::exec) async fn on_pools(bed: &Bed) -> Vec<Vec<RecordId>> {
    let ctx = ctx();
    let mut out = Vec::new();
    for p in &bed.pools {
        let segments = bed
            .set
            .scan_segments(&store_scope_only(p, &ctx))
            .await
            .unwrap();
        out.push(
            segments
                .iter()
                .flat_map(|s| s.records.iter().map(|r| r.record_id))
                .collect(),
        );
    }
    out
}

/// The product reclaimer's passes over `bed` (`Reclaimer::run_once`, each pool swept under its own READ and RECLAIM
/// scopes as `spawn_reclaimer` builds them) until a pass retires and unlinks nothing; the segments unlinked.
/// Boxed so the large inner future is not awaited by value in the tests (clippy `large_futures`, as #3184).
fn reclaim_passes<'a>(
    bed: &'a Bed,
    md: &'a Mem,
    r: &'a crate::exec::reclaim::Reclaimer,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = usize> + 'a>> {
    Box::pin(reclaim_passes_inner(bed, md, r))
}

async fn reclaim_passes_inner(bed: &Bed, md: &Mem, r: &crate::exec::reclaim::Reclaimer) -> usize {
    let mut unlinked = 0;
    for _ in 0..4 {
        let run = Box::pin(r.run_once(md, &*bed.set, |ctx, cap| {
            bed.pools
                .iter()
                .filter_map(|p| {
                    Some((
                        super::super::store_scope(&p.allocations, ctx, cap, StoreOps::READ)?,
                        super::super::store_scope(&p.allocations, ctx, cap, StoreOps::RECLAIM)?,
                    ))
                })
                .collect()
        }))
        .await;
        unlinked += run.unlinked_segments;
        if run.retired_rows == 0 && run.unlinked_segments == 0 {
            break;
        }
    }
    unlinked
}

/// Member `i` of a 4+2 stripe's record list (data `0..4`, parity `4..6`), or the plain object's record.
fn role(records: &[RecordId], i: usize) -> &'static str {
    match (records.len(), i) {
        (6, 0..4) => "data",
        (6, _) => "parity",
        _ => "plain",
    }
}

/// Every one of `records` is on no pool.
fn gone(pools: &[Vec<RecordId>], records: &[RecordId], what: &str) {
    for (i, r) in records.iter().enumerate() {
        assert!(
            pools.iter().all(|p| !p.contains(r)),
            "{what}: its {} record {i} is still on its pool",
            role(records, i)
        );
    }
}

/// Every one of `records` is still on a pool (a 4+2 member `i` on pool `i`).
fn kept(pools: &[Vec<RecordId>], records: &[RecordId], what: &str) {
    for (i, r) in records.iter().enumerate() {
        let on = if records.len() == 6 {
            pools[i].contains(r)
        } else {
            pools.iter().any(|p| p.contains(r))
        };
        assert!(on, "{what}: its {} record {i} is gone", role(records, i));
    }
}

/// The whole object of `req` reads back as `want` through the GET engine, every pool open.
async fn reads_back(
    bed: &Bed,
    engine: &GetEngine<Snaps>,
    req: &PutRequest,
    want: &[u8],
    what: &str,
) {
    let (got, e) = read(engine, req, None, scopes_without(&bed.pools, &[])).await;
    assert!(e.is_none(), "{what}: {e:?}");
    assert!(
        got == want,
        "{what}: {} bytes back, not the PUT's",
        got.len()
    );
}

/// S4.12 M3 (XO): deleting an erasure-coded object frees its parity records. ALLOW: a 4+2 PUT, deleted through the exec
/// DELETE arm's commit (`serve::delete_commit`, which commits the gc.handoff and notes the namespace for CP-017), then
/// the product reclaimer's passes: every one of the stripe's six records (their IDs from the PUT's own receipts), the
/// four data and the two parity, is gone from its pool by CP-014's own scan, six segments unlinked. PRESERVE, in the
/// same passes: a live 4+2 object's six records and a plain object's record stay, and both read back exact.
/// Falsification: without `reclaim::stripe_parity` the parity rows stay `Protected` and their two segments are kept.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn s412_m3_deleting_an_erasure_coded_object_frees_its_parity_records() {
    use crate::exec::audit_sealer::AuditSealer;
    use crate::exec::reclaim::Reclaimer;
    use nv_stx_object_io::pipeline::delete::DeleteRequest;
    let bed = bed_sized("ec-m3-del", M3_SEGMENT);
    let md = Mem::default();
    seed_unversioned_bucket(&md);
    let body = body();
    let live_body: Vec<u8> = body.iter().rev().copied().collect();
    let plain_body = &body[..M3_PLAIN];
    let (gone_req, deleted) = put_into(&bed, &md, b"m3-gone", &body, true, 0xE1, 0x21).await;
    let (live_req, live) = put_into(&bed, &md, b"m3-live", &live_body, true, 0xE2, 0x22).await;
    let (plain_req, plain) = put_into(&bed, &md, b"m3-plain", plain_body, false, 0xF1, 0x23).await;
    let before = on_pools(&bed).await;
    kept(&before, &deleted, "harness: the 4+2 object to delete");
    kept(&before, &live, "harness: the live 4+2 object");
    kept(&before, &plain, "harness: the plain object");
    let reclaim = Reclaimer::new(Duration::ZERO, crate::stamp::tests::ANY);
    let sealer = AuditSealer::new([1; 16], None, None, crate::stamp::tests::ANY);
    let c = ctx();
    let (generation, _, _) = tokio::task::block_in_place(|| {
        super::super::delete_commit(
            &md,
            &tokio::runtime::Handle::current(),
            None,
            &reclaim,
            &sealer,
            CAP,
            &DeleteRequest {
                ctx: &c,
                bucket: gone_req.bucket,
                key: &gone_req.key,
                generation: gone_req.generation,
                commit_id: CommitId::from_bytes(id16(0x65, 0xD1)).unwrap(),
                handoff_event_id: OutboxEventId::from_bytes(id16(0x66, 0xD1)).unwrap(),
                now_ns: 0,
                removed_event_id: None,
                versioning: None,
                marker_generation: None,
                bypass_governance: false,
                withdraw: &[],
                withdraw_ids: &[],
                withdraw_chunks: &[],
                metered: false,
                metering_event_id: None,
            },
        )
    })
    .expect("the DELETE commits");
    assert_eq!(generation, gone_req.generation);
    let unlinked = Box::pin(reclaim_passes(&bed, &md, &reclaim)).await;
    let after = on_pools(&bed).await;
    gone(&after, &deleted, "the deleted 4+2 object");
    kept(&after, &live, "the live 4+2 object");
    kept(&after, &plain, "the plain object");
    assert_eq!(
        unlinked, 6,
        "one segment per record of the deleted stripe, and no other"
    );
    let engine = engine(&bed, md);
    reads_back(&bed, &engine, &live_req, &live_body, "the live 4+2 object").await;
    reads_back(&bed, &engine, &plain_req, plain_body, "the plain object").await;
}

/// S4.12 M3 (XO): overwriting an erasure-coded object frees the old version's parity records. ALLOW: a 4+2 PUT, then a
/// second 4+2 PUT over the same key (its publication commits the old version's gc.handoff; the PUT arm notes the
/// namespace for CP-017), then the product reclaimer's passes: every one of the old stripe's six records (IDs from that
/// PUT's own receipts), parity included, is gone from its pool by CP-014's own scan, six segments unlinked. PRESERVE, in
/// the same passes: the new version's six records and a plain object's record stay, and both read back exact.
/// Falsification: without `reclaim::stripe_parity` the old parity's two segments are kept.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn s412_m3_overwriting_an_erasure_coded_object_frees_the_old_parity_records() {
    use crate::exec::reclaim::Reclaimer;
    let bed = bed_sized("ec-m3-over", M3_SEGMENT);
    let md = Mem::default();
    seed_unversioned_bucket(&md);
    let body = body();
    let new_body: Vec<u8> = body.iter().rev().copied().collect();
    let plain_body = &body[..M3_PLAIN];
    let (_, old) = put_into(&bed, &md, b"m3-key", &body, true, 0xE3, 0x31).await;
    let (plain_req, plain) = put_into(&bed, &md, b"m3-plain", plain_body, false, 0xF3, 0x33).await;
    let (new_req, new) = put_into(&bed, &md, b"m3-key", &new_body, true, 0xE4, 0x32).await;
    let before = on_pools(&bed).await;
    kept(&before, &old, "harness: the overwritten version");
    kept(&before, &new, "harness: the new version");
    kept(&before, &plain, "harness: the plain object");
    let reclaim = Reclaimer::new(Duration::ZERO, crate::stamp::tests::ANY);
    // as the PUT arm does after its commit (serve.rs `put`)
    reclaim.note(&ctx(), CAP);
    let unlinked = Box::pin(reclaim_passes(&bed, &md, &reclaim)).await;
    let after = on_pools(&bed).await;
    gone(&after, &old, "the overwritten 4+2 version");
    kept(&after, &new, "the new 4+2 version");
    kept(&after, &plain, "the plain object");
    assert_eq!(
        unlinked, 6,
        "one segment per record of the overwritten stripe, and no other"
    );
    let engine = engine(&bed, md);
    reads_back(&bed, &engine, &new_req, &new_body, "the new 4+2 version").await;
    reads_back(&bed, &engine, &plain_req, plain_body, "the plain object").await;
}

/// q79 slice 4 (review MED on #2182, lane nv-stx's flip-blocker test (1)): with multi-record one-sync on, storage holds
/// a PutObject's last record at admit, before its EC plan. A 4+2 PUT held that way is still erasure-coded: the plan
/// releases the hold, the stripe keeps its two parity records on pools 4 and 5 (`put_fed_held` asserts the rows), and
/// the object reads back exactly with any two data pools lost; a third loss is refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn q79_a_held_4_2_put_keeps_its_parity_and_reads_with_two_data_pools_lost() {
    let bed = bed("ec-q79-held");
    let body = body();
    let (md, req) = put_fed_held(
        &bed,
        b"ec-held",
        &body,
        Some(crate::ec::tests::test_coder()),
        false,
        true,
    )
    .await;
    let engine = engine(&bed, md);
    reads_exact(&engine, &req, &body, &bed.pools, &[]).await;
    for lost in [&[0, 1][..], &[2, 3], &[0, 3], &[1, 2]] {
        reads_exact(&engine, &req, &body, &bed.pools, lost).await;
    }
    let (got, e) = read(&engine, &req, None, scopes_without(&bed.pools, &[0, 1, 2])).await;
    refused("[0, 1, 2]", &got, e);
}

// ---- SEAM-05 INV-IO-40: an erasure-coded PUT is never written plain for want of gather budget ---------------------

/// 1 MiB and 12345 bytes: one 4+2 stripe of four records of `ceil(SMALL / 4)` bytes, small enough to run many at once.
const SMALL: usize = (1 << 20) + 12345;

/// The gather budget one 4+2 PUT of `SMALL` bytes takes from a budget that serves both its halves: its batch beyond its
/// first record (3 records, at `begin`) and its 2 parity buffers (at `set_ec`), or all 5 at `set_ec`.
const SMALL_STRIPE_BUDGET: u64 = 5 * SMALL.div_ceil(4) as u64;

/// `SMALL` bytes of [`body_of`], each byte offset by `tag`, so concurrent PUTs store different bodies.
fn small_body(tag: u8) -> Vec<u8> {
    body_of(SMALL).into_iter().map(|b| b ^ tag).collect()
}

/// A 4+2 session for a PUT of `req` on `bed` (home pool 0) against `budget`, before its EC plan.
fn ec_session<'b>(
    bed: &'b Bed,
    ctx: &nv_stx_types::context::RequestContext,
    req: &PutRequest,
    budget: &'static nv_stx_object_io::pipeline::put::GatherBudget,
) -> PutSession<'b, DriveSet<XfsStore>> {
    let scopes = write_scopes(&bed.pools, ctx, CAP).unwrap();
    let limits = ec_limits(req.len, 4, &EngineLimits::DEFAULT).unwrap();
    PutSession::begin_with(
        ctx,
        &*bed.set,
        scopes[0].1.clone(),
        req,
        &limits,
        StagingLeaseId::from_bytes([0x41; 16]).unwrap(),
        budget,
    )
    .unwrap()
}

/// The storage EC plan under `ec_layout = "4+2"` with the test coder, member `i` on pool `i`.
fn ec_plan_of<'b>(
    bed: &'b Bed,
    ctx: &nv_stx_types::context::RequestContext,
) -> nv_stx_object_io::pipeline::ec::EcPlan<'b> {
    ec_plan_with(bed, ctx, "4+2")
}

/// [`ec_plan_of`] under `layout` (`"k+m"`).
fn ec_plan_with<'b>(
    bed: &'b Bed,
    ctx: &nv_stx_types::context::RequestContext,
    layout: &str,
) -> nv_stx_object_io::pipeline::ec::EcPlan<'b> {
    let scopes = write_scopes(&bed.pools, ctx, CAP).unwrap();
    let layout = crate::ec::parse_layout(layout, true, bed.pools.len()).unwrap();
    let setup = crate::ec::setup(Some(layout), Some(crate::ec::tests::test_coder()))
        .unwrap()
        .unwrap();
    crate::exec::ec::plan(&setup, &*bed.set, &scopes, 0, 1).unwrap()
}

/// Feeds `body` in 1 MiB windows and finishes the session.
async fn feed(
    mut s: PutSession<'_, DriveSet<XfsStore>>,
    body: &[u8],
    tag: u8,
) -> nv_stx_object_io::pipeline::put::PutReady {
    let mut ids = EcIds(Ids(tag, 0));
    for w in body.chunks(1 << 20) {
        s.write(w, &mut ids).await.unwrap();
    }
    s.finish().unwrap()
}

/// A coded PUT's oracle, from its own receipts and rows: its 4 data records on pools 0..4 and its 2 parity records on
/// pools 4 and 5 (one record per pool), and a 4+2 descriptor of the provisional scheme over the whole body.
fn assert_coded(ready: &nv_stx_object_io::pipeline::put::PutReady, len: usize, what: &str) {
    let on = |rs: &[DurabilityReceipt]| -> Vec<DriveId> {
        rs.iter().map(|r| r.locator.pool_id).collect()
    };
    assert_eq!(
        on(ready.receipts()),
        (0..4u8).map(|i| [0x90 + i; 16]).collect::<Vec<_>>(),
        "{what}: the data records"
    );
    let rows = ready
        .ec()
        .unwrap_or_else(|| panic!("{what}: acknowledged without its stripe"));
    assert_eq!(rows.stripes().len(), 1, "{what}: one stripe");
    let rows = &rows.stripes()[0];
    assert_eq!(on(rows.parity()), vec![[0x94; 16], [0x95; 16]], "{what}");
    let d = decode_stripe_descriptor(rows.descriptor()).unwrap();
    assert_eq!(
        (d.coding_scheme, d.k, d.m, d.members.len()),
        (CODING_SCHEME_SOFTWARE_CAUCHY_PROVISIONAL, 4, 2, 6),
        "{what}"
    );
    assert_eq!(d.stripe_data_length, len as u64, "{what}");
}

/// SEAM-05 INV-IO-40 (XO and SEAM-05 owner ruling). DENY: a 4+2 PUT whose stripe finds no gather budget (a budget of 0
/// bytes) waits its bounded time and is refused `IO_ADMISSION_REJECTED`, which renders S3 `503 SlowDown` and which the
/// storage PUT route answers FAILED with that code; it is never written plain. Nothing is on any pool by CP-014's own
/// scan, and the session writes and finishes nothing more, so no head or version can be published. PRESERVE: any other
/// refusal of the plan is still the route's `ERR_INTERNAL`. Falsification: the old `EcPlain::NoBudget` fallback answers
/// `Ok(false)` and the body lands plain on pool 0.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ec_a_put_without_gather_budget_waits_bounded_then_is_refused_slowdown_never_plain() {
    use nv_stx_errors::map::s3::{S3Resource, to_s3};
    use nv_stx_object_io::pipeline::put::{EC_BUDGET_WAIT, GatherBudget};
    static EMPTY: GatherBudget = GatherBudget::new(0);
    let bed = bed("ec-no-budget");
    let ctx = ctx();
    let body = small_body(0);
    let req = put_req(SMALL as u64, b"ec-no-budget");
    let mut s = ec_session(&bed, &ctx, &req, &EMPTY);
    let at = std::time::Instant::now();
    let bound = ctx
        .deadline()
        .remaining(at)
        .map_or(Duration::ZERO, |r| r.min(EC_BUDGET_WAIT));
    assert!(
        bound >= Duration::from_millis(500),
        "harness: the context leaves the wait room to run ({bound:?})"
    );
    let e = tokio::task::block_in_place(|| s.set_ec(&ctx, ec_plan_of(&bed, &ctx)))
        .expect_err("no gather budget: refused, never written plain");
    let waited = at.elapsed();
    assert_eq!(e.code(), nv_stx_errors::io::IO_ADMISSION_REJECTED);
    assert!(
        waited + Duration::from_millis(50) >= bound,
        "it waited for budget ({waited:?} of {bound:?})"
    );
    assert!(
        waited < EC_BUDGET_WAIT + Duration::from_secs(1),
        "the wait is bounded ({waited:?})"
    );
    let s3 = to_s3(&e, S3Resource::Object);
    assert_eq!((s3.code, s3.http), ("SlowDown", 503));
    let f = crate::exec::route_put::ec_refusal(&e);
    assert_eq!(
        (f.status, f.error.code()),
        (
            nv_stx_rpc::status::RpcStatus::Failed,
            nv_stx_errors::io::IO_ADMISSION_REJECTED
        )
    );
    let other = crate::exec::route_put::ec_refusal(&NvStxError::builder(err::ERR_INTERNAL).build());
    assert_eq!(
        other.error.code(),
        err::ERR_INTERNAL,
        "PRESERVE: a host bug"
    );
    // the refused session takes no byte and publishes nothing
    assert!(!s.erasure_coded());
    let mut ids = EcIds(Ids(0x30, 0));
    assert!(s.write(&body[..1 << 20], &mut ids).await.is_err());
    assert!(s.finish().is_err(), "no PutReady, so no head or version");
    for (i, p) in on_pools(&bed).await.iter().enumerate() {
        assert!(
            p.is_empty(),
            "pool {i} holds {} records of a refused PUT",
            p.len()
        );
    }
}

/// SEAM-05 INV-IO-40. ALLOW: with exactly one stripe's gather budget, a 4+2 PUT is coded (four data and two parity
/// records, one per pool, by CP-014's own scan; one StripeDescriptor row published) and reads back exact, whole and with
/// two pools lost; its session returns the budget, so a second PUT against the same budget is coded too.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ec_a_put_with_gather_budget_is_coded_and_reads_back() {
    use nv_stx_object_io::pipeline::put::GatherBudget;
    static ONE: GatherBudget = GatherBudget::new(SMALL_STRIPE_BUDGET);
    let bed = bed("ec-budget");
    let ctx = ctx();
    for (n, key) in [&b"ec-budget-1"[..], &b"ec-budget-2"[..]]
        .into_iter()
        .enumerate()
    {
        let tag = 0x31 + u8::try_from(n).unwrap();
        let body = small_body(tag);
        let req = put_req(SMALL as u64, key);
        let mut s = ec_session(&bed, &ctx, &req, &ONE);
        assert!(tokio::task::block_in_place(|| s.set_ec(&ctx, ec_plan_of(&bed, &ctx))).unwrap());
        let ready = feed(s, &body, tag).await;
        assert_coded(&ready, SMALL, "the PUT with budget");
        for (i, p) in on_pools(&bed).await.iter().enumerate() {
            assert_eq!(p.len(), n + 1, "pool {i}: one record per coded PUT");
        }
        let md = publish_ready(&ctx, &req, &ready).await;
        assert_eq!(md.rows_of::<StripeDescriptorBody>().len(), 1);
        let engine = engine(&bed, md);
        reads_back(&bed, &engine, &req, &body, "the coded PUT").await;
        let (got, e) = read(&engine, &req, None, scopes_without(&bed.pools, &[0, 4])).await;
        assert!(e.is_none() && got == body, "two pools lost: {e:?}");
    }
}

/// SEAM-05 INV-IO-40 under load. 24 concurrent 4+2 PUTs, each on its own session thread as storage runs them, against a
/// budget of one stripe (24 times over-subscribed; the product's 384 MiB budget is over-subscribed the same way by
/// 64 concurrent 16 MiB PUTs, the counted A/B run that wrote 21.7 % of its bodies plain). All take their plan at once
/// (a barrier after `begin`). Every PUT is coded or refused `IO_ADMISSION_REJECTED`, none is plain: by CP-014's own scan
/// every pool holds exactly one record per acknowledged PUT, the acknowledged PUTs' member `i` on pool `i`, and each
/// publishes one StripeDescriptor row and reads back exact. The wait works: only one stripe fits the budget at a time,
/// so every acknowledgement after the first came out of the wait, and there are several.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ec_concurrent_puts_beyond_the_gather_budget_are_coded_or_refused_never_plain() {
    use nv_stx_object_io::pipeline::put::GatherBudget;
    static ONE: GatherBudget = GatherBudget::new(SMALL_STRIPE_BUDGET);
    const PUTS: u8 = 24;
    let bed = bed("ec-budget-load");
    let barrier = std::sync::Barrier::new(usize::from(PUTS));
    let outcomes: Vec<_> = tokio::task::block_in_place(|| {
        std::thread::scope(|sc| {
            let handles: Vec<_> = (0..PUTS)
                .map(|i| {
                    let (bed, barrier) = (&bed, &barrier);
                    sc.spawn(move || {
                        let rt = tokio::runtime::Builder::new_current_thread()
                            .enable_all()
                            .build()
                            .unwrap();
                        let ctx = ctx();
                        let tag = 0x40 + i;
                        let key = format!("ec-load-{i}");
                        let req = put_req(SMALL as u64, key.as_bytes());
                        let body = small_body(tag);
                        let mut s = ec_session(bed, &ctx, &req, &ONE);
                        barrier.wait();
                        match s.set_ec(&ctx, ec_plan_of(bed, &ctx)) {
                            Ok(true) => {
                                let ready = rt.block_on(feed(s, &body, tag));
                                Ok((ctx, req, body, ready))
                            }
                            Ok(false) => panic!("PUT {i} was written plain under the EC layout"),
                            Err(e) => {
                                assert!(s.finish().is_err(), "a refused session finishes nothing");
                                Err(e.code())
                            }
                        }
                    })
                })
                .collect();
            handles.into_iter().map(|h| h.join().unwrap()).collect()
        })
    });
    let mut acked = Vec::new();
    for o in outcomes {
        match o {
            Ok(a) => acked.push(a),
            Err(code) => assert_eq!(code, nv_stx_errors::io::IO_ADMISSION_REJECTED),
        }
    }
    assert!(
        acked.len() >= 2,
        "PUTs that waited for budget were acknowledged ({} of {PUTS})",
        acked.len()
    );
    let pools = on_pools(&bed).await;
    for (i, p) in pools.iter().enumerate() {
        assert_eq!(
            p.len(),
            acked.len(),
            "pool {i}: one record per acknowledged PUT, nothing plain"
        );
    }
    for (ctx, req, body, ready) in &acked {
        assert_coded(ready, SMALL, "an acknowledged PUT");
        let members: Vec<RecordId> = ready
            .receipts()
            .iter()
            .chain(ready.ec().unwrap().stripes()[0].parity())
            .map(|r| r.record_id)
            .collect();
        kept(&pools, &members, "an acknowledged PUT");
        let md = publish_ready(ctx, req, ready).await;
        assert_eq!(md.rows_of::<StripeDescriptorBody>().len(), 1);
        reads_back(&bed, &engine(&bed, md), req, body, "an acknowledged PUT").await;
    }
}

/// S4.3 slice 2 (WP-D3-03 task 2, XO 13 November 2026): after DELETEs, the space of a mostly-dead segment comes back and
/// every surviving object still reads byte-identical. Five plain PUTs land in one segment of pool 0; three are deleted
/// through the exec DELETE arm's commit (`serve::delete_commit`). The product reclaimer's passes, under the scopes the
/// reclaimer thread builds (`serve::reclaim_scope`, which carries the compaction ops): one pass retires the three and
/// compacts the segment (its two live records copied out by CP-014's relocation, their rows switched in one
/// transaction), and a later pass reclaims the source through the dead-segment sweep once its copies are moved.
/// Oracles independent of the reclaimer's own counters: CP-014's segment scan (the deleted records are on no pool, the
/// survivors are), the source segment's file is gone from the pool directory, the pool's bytes on disk shrink, and the
/// GET engine reads both survivors back exact. Falsification: without the row switch the source keeps live rows and is
/// never unlinked; without the moved rule the sweep never takes the source's stale copies.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn s43_compaction_after_deletes_returns_a_segments_space_and_survivors_read_back() {
    use crate::exec::audit_sealer::AuditSealer;
    use crate::exec::reclaim::Reclaimer;
    use nv_stx_object_io::pipeline::delete::DeleteRequest;
    let bed = bed("s43-compact");
    let md = Mem::default();
    seed_unversioned_bucket(&md);
    let bodies: Vec<Vec<u8>> = (0..5u8)
        .map(|i| {
            body_of(300_000)
                .iter()
                .map(|b| b ^ i.wrapping_mul(0x3B))
                .collect()
        })
        .collect();
    let mut objects = Vec::new();
    for (i, b) in bodies.iter().enumerate() {
        let i = u8::try_from(i).unwrap();
        let key = format!("s43-{i}");
        objects.push(put_into(&bed, &md, key.as_bytes(), b, false, 0xC0 + i, 0x30 + i).await);
    }
    let ctx = ctx();
    let pool0 = store_scope_only(&bed.pools[0], &ctx);
    let before = bed.set.scan_segments(&pool0).await.unwrap();
    let all: Vec<RecordId> = objects.iter().flat_map(|(_, r)| r.clone()).collect();
    let source: Vec<_> = before
        .iter()
        .filter(|s| s.records.iter().any(|r| all.contains(&r.record_id)))
        .collect();
    assert_eq!(source.len(), 1, "harness: the five PUTs share one segment");
    let source = source[0].segment;
    let alloc = bed.pools[0].allocations[0].id;
    let source_file = bed.roots[0]
        .0
        .join(nv_stx_cp_014_xfs_store::lane::segment_path(
            &alloc,
            &source.segment_id,
        ));
    assert!(source_file.exists(), "harness: the source segment's file");
    let bytes_before = walk(&bed.roots[0].0);
    let reclaim = Reclaimer::new(Duration::ZERO, crate::stamp::tests::ANY);
    let sealer = AuditSealer::new([1; 16], None, None, crate::stamp::tests::ANY);
    for (n, (req, _)) in objects.iter().take(3).enumerate() {
        let tag = 0xD0 + u8::try_from(n).unwrap();
        tokio::task::block_in_place(|| {
            super::super::delete_commit(
                &md,
                &tokio::runtime::Handle::current(),
                None,
                &reclaim,
                &sealer,
                CAP,
                &DeleteRequest {
                    ctx: &ctx,
                    bucket: req.bucket,
                    key: &req.key,
                    generation: req.generation,
                    commit_id: CommitId::from_bytes(id16(0x65, tag)).unwrap(),
                    handoff_event_id: OutboxEventId::from_bytes(id16(0x66, tag)).unwrap(),
                    now_ns: 0,
                    removed_event_id: None,
                    versioning: None,
                    marker_generation: None,
                    bypass_governance: false,
                    withdraw: &[],
                    withdraw_ids: &[],
                    withdraw_chunks: &[],
                    metered: false,
                    metering_event_id: None,
                },
            )
        })
        .expect("the DELETE commits");
    }
    let (mut relocated, mut unlinked) = (0, 0);
    for _ in 0..4 {
        let run = Box::pin(reclaim.run_once(&md, &*bed.set, |ctx, cap| {
            bed.pools
                .iter()
                .filter_map(|p| {
                    Some((
                        super::super::store_scope(&p.allocations, ctx, cap, StoreOps::READ)?,
                        super::super::reclaim_scope(&p.allocations, ctx, cap)?,
                    ))
                })
                .collect()
        }))
        .await;
        relocated += run.relocated_records;
        unlinked += run.unlinked_segments;
    }
    assert_eq!(
        relocated, 2,
        "the segment's two live records were relocated"
    );
    assert_eq!(
        unlinked, 1,
        "the source segment, and no other, was reclaimed"
    );
    let after = on_pools(&bed).await;
    for (i, (_, records)) in objects.iter().enumerate() {
        if i < 3 {
            gone(&after, records, "a deleted object");
        } else {
            kept(&after, records, "a surviving object");
        }
    }
    assert!(!source_file.exists(), "the source segment's file is gone");
    let bytes_after = walk(&bed.roots[0].0);
    assert!(
        bytes_after < bytes_before,
        "the pool's bytes on disk shrink: {bytes_before} -> {bytes_after}"
    );
    let engine = engine(&bed, md);
    for (i, (req, _)) in objects.iter().enumerate().skip(3) {
        reads_back(&bed, &engine, req, &bodies[i], "a surviving object").await;
    }
}

/// The S4.3 bed: five plain PUTs in one segment of pool 0 (`tag`), three DELETEd through the exec DELETE arm, so the
/// segment is mostly dead with two live records.
struct MostlyDead {
    bed: Bed,
    md: Mem,
    objects: Vec<(PutRequest, Vec<RecordId>)>,
    bodies: Vec<Vec<u8>>,
    pool0: StoreScope,
    source: nv_stx_encoded_store::store::SegmentRef,
    source_file: std::path::PathBuf,
}

async fn mostly_dead(tag: &str, reclaim: &crate::exec::reclaim::Reclaimer) -> MostlyDead {
    Box::pin(mostly_dead_from(tag, reclaim, 0)).await
}

/// [`mostly_dead`] over a bed whose segment IDs count from `first`.
async fn mostly_dead_from(
    tag: &str,
    reclaim: &crate::exec::reclaim::Reclaimer,
    first: u64,
) -> MostlyDead {
    use crate::exec::audit_sealer::AuditSealer;
    use nv_stx_object_io::pipeline::delete::DeleteRequest;
    let bed = bed_from(tag, 6, 1 << 26, first);
    let md = Mem::default();
    seed_unversioned_bucket(&md);
    let bodies: Vec<Vec<u8>> = (0..5u8)
        .map(|i| {
            body_of(300_000)
                .iter()
                .map(|b| b ^ i.wrapping_mul(0x5B))
                .collect()
        })
        .collect();
    let mut objects = Vec::new();
    for (i, b) in bodies.iter().enumerate() {
        let i = u8::try_from(i).unwrap();
        let key = format!("s44-{i}");
        objects.push(put_into(&bed, &md, key.as_bytes(), b, false, 0xC8 + i, 0x38 + i).await);
    }
    let ctx = ctx();
    let pool0 = store_scope_only(&bed.pools[0], &ctx);
    let all: Vec<RecordId> = objects.iter().flat_map(|(_, r)| r.clone()).collect();
    let before = bed.set.scan_segments(&pool0).await.unwrap();
    let source: Vec<_> = before
        .iter()
        .filter(|s| s.records.iter().any(|r| all.contains(&r.record_id)))
        .collect();
    assert_eq!(source.len(), 1, "harness: the five PUTs share one segment");
    let source = source[0].segment;
    let source_file = bed.roots[0]
        .0
        .join(nv_stx_cp_014_xfs_store::lane::segment_path(
            &bed.pools[0].allocations[0].id,
            &source.segment_id,
        ));
    let sealer = AuditSealer::new([1; 16], None, None, crate::stamp::tests::ANY);
    for (n, (req, _)) in objects.iter().take(3).enumerate() {
        let tag = 0xD8 + u8::try_from(n).unwrap();
        tokio::task::block_in_place(|| {
            super::super::delete_commit(
                &md,
                &tokio::runtime::Handle::current(),
                None,
                reclaim,
                &sealer,
                CAP,
                &DeleteRequest {
                    bypass_governance: false,
                    ctx: &ctx,
                    bucket: req.bucket,
                    key: &req.key,
                    generation: req.generation,
                    commit_id: CommitId::from_bytes(id16(0x65, tag)).unwrap(),
                    handoff_event_id: OutboxEventId::from_bytes(id16(0x66, tag)).unwrap(),
                    now_ns: 0,
                    removed_event_id: None,
                    versioning: None,
                    marker_generation: None,
                    withdraw: &[],
                    withdraw_ids: &[],
                    withdraw_chunks: &[],
                    metered: false,
                    metering_event_id: None,
                },
            )
        })
        .expect("the DELETE commits");
    }
    MostlyDead {
        bed,
        md,
        objects,
        bodies,
        pool0,
        source,
        source_file,
    }
}

/// `n` product reclaimer passes over `bed`, summed.
async fn compaction_passes(
    reclaim: &crate::exec::reclaim::Reclaimer,
    md: &Mem,
    bed: &Bed,
    n: usize,
) -> crate::exec::reclaim::ReclaimRun {
    let mut total = crate::exec::reclaim::ReclaimRun::default();
    for _ in 0..n {
        let run = Box::pin(reclaim.run_once(md, &*bed.set, |ctx, cap| {
            bed.pools
                .iter()
                .filter_map(|p| {
                    Some((
                        super::super::store_scope(&p.allocations, ctx, cap, StoreOps::READ)?,
                        super::super::reclaim_scope(&p.allocations, ctx, cap)?,
                    ))
                })
                .collect()
        }))
        .await;
        total.relocated_records += run.relocated_records;
        total.unlinked_segments += run.unlinked_segments;
        total.compact_candidates += run.compact_candidates;
        total.compact_deferred += run.compact_deferred;
    }
    total
}

/// S4.5 slice 2 (XO 16 November 2026, q134: no operator step): a pool held past high-water by partly-live segments
/// after DELETEs compacts back below the mark and its capacity 503 clears. The S4.3 bed (five plain PUTs in one segment
/// of pool 0, three DELETEd) on a capacity whose used bytes are the pool's bytes on disk and whose usable bytes put
/// one more slot past the 80 % mark now, and back under it once one deleted body's bytes are gone. The placed
/// allocation's next write (one interval on) is refused with the retryable `PF_NO_CAPACITY`; the reclaimer's scope
/// still carries the compaction ops, its passes relocate the two survivors and reclaim the source segment, and the
/// next write after a fresh reading is admitted. Oracles independent of the gate: the source segment's file and the
/// pool's bytes on disk. Falsifier: with compaction off under the refusal (main's `gate.current().is_ok()`), nothing
/// is relocated, the source stays and the write stays refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn s45_a_pool_past_high_water_compacts_below_the_mark_and_its_503_clears() {
    use super::super::placement::{
        Capacity, PoolPlacement, RECHECK_INTERVAL, WriteRefusal, write_allocation,
    };
    use crate::exec::audit_sealer::AuditSealer;
    use crate::exec::reclaim::Reclaimer;
    use nv_stx_object_io::pipeline::delete::DeleteRequest;
    /// `usable` bytes, of which the pool root's bytes on disk are used.
    struct OnDisk {
        root: std::path::PathBuf,
        usable: u64,
    }
    impl Capacity for OnDisk {
        fn sizes(&self) -> Option<(u64, u64)> {
            Some((self.usable, self.usable.saturating_sub(walk(&self.root))))
        }
    }
    const BODY: usize = 300_000;
    let bed = bed("s45-compact");
    let md = Mem::default();
    seed_unversioned_bucket(&md);
    let bodies: Vec<Vec<u8>> = (0..5u8)
        .map(|i| {
            body_of(BODY)
                .iter()
                .map(|b| b ^ i.wrapping_mul(0x5D))
                .collect()
        })
        .collect();
    let mut objects = Vec::new();
    for (i, b) in bodies.iter().enumerate() {
        let i = u8::try_from(i).unwrap();
        let key = format!("s45-{i}");
        objects.push(put_into(&bed, &md, key.as_bytes(), b, false, 0xC8 + i, 0x38 + i).await);
    }
    let ctx = ctx();
    let reclaim = Reclaimer::new(Duration::ZERO, crate::stamp::tests::ANY);
    let sealer = AuditSealer::new([1; 16], None, None, crate::stamp::tests::ANY);
    for (n, (req, _)) in objects.iter().take(3).enumerate() {
        let tag = 0xD8 + u8::try_from(n).unwrap();
        tokio::task::block_in_place(|| {
            super::super::delete_commit(
                &md,
                &tokio::runtime::Handle::current(),
                None,
                &reclaim,
                &sealer,
                CAP,
                &DeleteRequest {
                    ctx: &ctx,
                    bucket: req.bucket,
                    key: &req.key,
                    generation: req.generation,
                    commit_id: CommitId::from_bytes(id16(0x67, tag)).unwrap(),
                    handoff_event_id: OutboxEventId::from_bytes(id16(0x68, tag)).unwrap(),
                    now_ns: 0,
                    removed_event_id: None,
                    versioning: None,
                    marker_generation: None,
                    bypass_governance: false,
                    withdraw: &[],
                    withdraw_ids: &[],
                    withdraw_chunks: &[],
                    metered: false,
                    metering_event_id: None,
                },
            )
        })
        .expect("the DELETE commits");
    }
    let root = bed.roots[0].0.clone();
    let bytes_before = walk(&root);
    let slot = nv_stx_object_io::pipeline::engine::EngineLimits::DEFAULT.record_size;
    let pct = u64::from(nv_stx_topology::placement::POOL_HIGH_WATER_PCT);
    // past the mark by less than one deleted body: (used + slot) * 100 > usable * pct now, and not once a body is gone
    let usable = (bytes_before + slot - u64::try_from(BODY).unwrap()) * 100 / pct;
    let placement = PoolPlacement::new(
        NodeId::from_bytes([1; 16]).unwrap(),
        nv_stx_topology::placement::OpaquePoolRef::new([0x0b; 16]),
        Box::new(OnDisk {
            root: root.clone(),
            usable,
        }),
    );
    placement.refresh();
    let s = ctx.scope();
    let (tenant, namespace) = (*s.tenant.as_bytes(), *s.namespace.as_bytes());
    let allocations = &bed.pools[0].allocations;
    let t1 = std::time::Instant::now() + RECHECK_INTERVAL;
    let refused = write_allocation(allocations, Some(&placement), tenant, namespace, t1);
    let Err(WriteRefusal::Refused(r)) = refused else {
        panic!("harness: the pool is past high-water, yet its write was {refused:?}");
    };
    assert_eq!(r.code(), nv_stx_errors::pf::PF_NO_CAPACITY);
    assert_eq!(
        super::super::reclaim_scope(allocations, &ctx, CAP).map(|s| s.ops),
        Some(nv_stx_object_io::pipeline::reclaim::COMPACTION_OPS),
        "the refused allocation still compacts"
    );
    let (mut relocated, mut unlinked) = (0, 0);
    for _ in 0..4 {
        let run = Box::pin(reclaim.run_once(&md, &*bed.set, |ctx, cap| {
            bed.pools
                .iter()
                .filter_map(|p| {
                    Some((
                        super::super::store_scope(&p.allocations, ctx, cap, StoreOps::READ)?,
                        super::super::reclaim_scope(&p.allocations, ctx, cap)?,
                    ))
                })
                .collect()
        }))
        .await;
        relocated += run.relocated_records;
        unlinked += run.unlinked_segments;
    }
    assert_eq!((relocated, unlinked), (2, 1), "compacted under the refusal");
    let bytes_after = walk(&root);
    assert!(
        bytes_before - bytes_after > u64::try_from(BODY).unwrap(),
        "the pool's bytes on disk drop below the mark: {bytes_before} -> {bytes_after} (usable {usable})"
    );
    placement.refresh();
    let cleared = write_allocation(
        allocations,
        Some(&placement),
        tenant,
        namespace,
        t1 + RECHECK_INTERVAL,
    );
    assert!(
        cleared.is_ok(),
        "the 503 clears below the mark: {cleared:?}"
    );
    let engine = engine(&bed, md);
    for (i, (req, _)) in objects.iter().enumerate().skip(3) {
        reads_back(&bed, &engine, req, &bodies[i], "a surviving object").await;
    }
}

/// S4.4 slice 1 (WP-D3-04 task 3): the CP-017 planner decides whether the reclaimer compacts. The S4.3 bed (five plain
/// PUTs in one segment of pool 0, three DELETEd through the exec DELETE arm) under the product reclaimer's passes:
/// - HELD: under a policy whose byte bucket is empty (burst 0), the mostly-dead segment is proposed every pass and
///   deferred every pass: nothing is relocated, the source's file stays, and the survivors keep their records in it.
/// - TAKEN: the same reclaimer switched to the default policy compacts it (two live records relocated) and a later
///   pass reclaims the source (its file is gone) and both survivors read back exact.
///
/// Oracles independent of the planner: CP-014's segment scan (the source still holds the survivors while held) and the
/// source's file on the pool. Falsifier: with the planner ignored, the held passes relocate 2 and unlink the source.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn s44_the_cp017_planner_holds_then_admits_a_mostly_dead_segments_compaction() {
    use crate::exec::reclaim::Reclaimer;
    use nv_stx_cp_017_gc::compaction::CompactionPolicy;
    let reclaim = Reclaimer::new(Duration::ZERO, crate::stamp::tests::ANY);
    reclaim.set_compaction(CompactionPolicy {
        burst_bytes: 0,
        ..CompactionPolicy::default()
    });
    let MostlyDead {
        bed,
        md,
        objects,
        bodies,
        pool0,
        source,
        source_file,
    } = mostly_dead("s44-planner", &reclaim).await;
    let passes = |n: usize| Box::pin(compaction_passes(&reclaim, &md, &bed, n));
    let held = passes(4).await;
    assert_eq!(held.relocated_records, 0, "HELD: nothing relocated");
    assert_eq!(held.unlinked_segments, 0, "HELD: nothing unlinked");
    assert!(
        held.compact_candidates >= 1 && held.compact_deferred == held.compact_candidates,
        "HELD: proposed and deferred: {held:?}"
    );
    assert!(source_file.exists(), "HELD: the source's file stays");
    let survivors: Vec<RecordId> = objects
        .iter()
        .skip(3)
        .flat_map(|(_, r)| r.clone())
        .collect();
    let still = bed.set.scan_segments(&pool0).await.unwrap();
    let in_source = still
        .iter()
        .find(|s| s.segment == source)
        .expect("HELD: the source is still scanned");
    for r in &survivors {
        assert!(
            in_source.records.iter().any(|s| s.record_id == *r),
            "HELD: a survivor's record is still in the source"
        );
    }
    reclaim.set_compaction(CompactionPolicy::default());
    let taken = passes(4).await;
    assert_eq!(taken.relocated_records, 2, "TAKEN: the two live records");
    assert_eq!(
        taken.unlinked_segments, 1,
        "TAKEN: the source, and no other"
    );
    assert!(!source_file.exists(), "TAKEN: the source's file is gone");
    let engine = engine(&bed, md);
    for (i, (req, _)) in objects.iter().enumerate().skip(3) {
        reads_back(&bed, &engine, req, &bodies[i], "a surviving object").await;
    }
}

/// Flips one payload byte of record `record` in the segment file at `path`, found by walking its record prefixes.
fn flip_record_byte(path: &std::path::Path, record: &RecordId) {
    use nv_stx_format::record::{DecodeOptions, decode_record_prefix, span_len};
    use nv_stx_format::segment::{decode_segment_header, first_record_offset};
    let mut bytes = std::fs::read(path).unwrap();
    let h = decode_segment_header(&bytes[..4096], DecodeOptions::default()).unwrap();
    let mut off = usize::try_from(first_record_offset(h.record_alignment)).unwrap();
    loop {
        let d =
            decode_record_prefix(&bytes[off..], &BaselineRepr, DecodeOptions::default()).unwrap();
        if d.header.record_id == *record.as_bytes() {
            bytes[off + d.prefix_len + 5_000] ^= 0x5A;
            break;
        }
        let span = span_len(
            d.prefix_len as u64,
            d.header.stored_length,
            h.record_alignment,
        );
        off += usize::try_from(span.unwrap()).unwrap();
    }
    std::fs::write(path, bytes).unwrap();
}

/// S4.4 slice 2 (WP-D3-04 task 1): the scrub quarantines a corrupt record's segment from CP-017. The S4.3 bed's mostly
/// dead segment, sealed, with one byte of a surviving record flipped on disk.
/// - CONTROL: before any scrub, the reclaimer proposes the segment for compaction (its planner, burst 0, defers it).
/// - OFF (`bytes_per_s` 0, the default): a pass reads nothing (bytes 0), reports nothing and holds nothing.
/// - ON: one pass reports exactly one corrupt record and holds the segment; the reclaimer, now under the default
///   policy, never proposes it (0 candidates), relocates nothing and keeps its file; a second scrub pass skips it.
///
/// Oracles independent of the scrub: the reclaimer's own candidate count and the source's file on the pool.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn s44_scrub_holds_a_corrupt_segment_out_of_compaction_and_off_reads_nothing() {
    use super::super::scrub::Scrubber;
    use crate::exec::reclaim::Reclaimer;
    use nv_stx_cp_017_gc::compaction::CompactionPolicy;
    let reclaim = Reclaimer::new(Duration::ZERO, crate::stamp::tests::ANY);
    reclaim.set_compaction(CompactionPolicy {
        burst_bytes: 0,
        ..CompactionPolicy::default()
    });
    let m = mostly_dead("s44-scrub", &reclaim).await;
    for (_, st) in m.bed.set.each() {
        st.seal_lanes_blocking(Duration::ZERO).unwrap();
    }
    flip_record_byte(&m.source_file, &m.objects[3].1[0]);
    let control = Box::pin(compaction_passes(&reclaim, &m.md, &m.bed, 1)).await;
    assert!(
        control.compact_candidates >= 1,
        "CONTROL: proposed: {control:?}"
    );
    let pools = || {
        m.bed
            .set
            .each()
            .map(|(_, s)| s)
            .zip(m.bed.pools.iter().map(|p| p.allocations.as_slice()))
    };
    let off = Scrubber::new(0, CAP);
    let run =
        tokio::task::block_in_place(|| off.run_once(pools(), &reclaim, std::time::Instant::now()));
    assert_eq!(
        (run.segments, off.bytes_total(), off.corrupt_total()),
        (0, 0, 0),
        "OFF"
    );
    assert!(!reclaim.is_held(&m.source.segment_id), "OFF: nothing held");
    let on = Scrubber::new(1 << 30, CAP);
    let run =
        tokio::task::block_in_place(|| on.run_once(pools(), &reclaim, std::time::Instant::now()));
    assert_eq!(
        (run.corrupt, on.corrupt_total()),
        (1, 1),
        "ON: one corrupt record"
    );
    assert!(on.bytes_total() > 5 * 300_000, "ON: the segment was read");
    assert!(
        reclaim.is_held(&m.source.segment_id),
        "ON: its segment is held"
    );
    reclaim.set_compaction(CompactionPolicy::default());
    let after = Box::pin(compaction_passes(&reclaim, &m.md, &m.bed, 4)).await;
    assert_eq!(
        (after.compact_candidates, after.relocated_records),
        (0, 0),
        "held: never proposed, nothing relocated"
    );
    assert!(m.source_file.exists(), "held: the source's file stays");
    let again =
        tokio::task::block_in_place(|| on.run_once(pools(), &reclaim, std::time::Instant::now()));
    assert_eq!(again.corrupt, 0, "a held segment is not read again");
    assert_eq!(on.corrupt_total(), 1);
}

/// S4.4 slice 3: the S4.3 bed's mostly dead segment, sealed; CONTROL (taken before `damage`): the reclaimer proposes
/// it. Then `damage` and one ON scrub pass. Returns the run's corrupt records, the counter, whether the segment is held,
/// and the reclaimer's candidates over one pass under the default policy after. Boxed (clippy `large_futures`: the
/// bed's future is over 16 KiB).
fn scrub_after<'a>(tag: &'a str, damage: impl FnOnce(&MostlyDead) + 'a) -> ScrubAfter<'a> {
    Box::pin(scrub_after_unboxed(tag, 0, damage))
}

/// [`scrub_after`] over a bed whose segment IDs count from `first` (a failpoint test: [`FAILPOINT_IDS`]).
#[cfg(feature = "failpoints-pf")]
fn scrub_after_at<'a>(
    tag: &'a str,
    first: u64,
    damage: impl FnOnce(&MostlyDead) + 'a,
) -> ScrubAfter<'a> {
    Box::pin(scrub_after_unboxed(tag, first, damage))
}

/// [`scrub_after`]'s boxed future: (corrupt records, counter, held, candidates).
type ScrubAfter<'a> =
    std::pin::Pin<Box<dyn std::future::Future<Output = (usize, u64, bool, usize)> + 'a>>;

async fn scrub_after_unboxed(
    tag: &str,
    first: u64,
    damage: impl FnOnce(&MostlyDead),
) -> (usize, u64, bool, usize) {
    use super::super::scrub::Scrubber;
    use crate::exec::reclaim::Reclaimer;
    use nv_stx_cp_017_gc::compaction::CompactionPolicy;
    let reclaim = Reclaimer::new(Duration::ZERO, crate::stamp::tests::ANY);
    reclaim.set_compaction(CompactionPolicy {
        burst_bytes: 0,
        ..CompactionPolicy::default()
    });
    let m = Box::pin(mostly_dead_from(tag, &reclaim, first)).await;
    for (_, st) in m.bed.set.each() {
        st.seal_lanes_blocking(Duration::ZERO).unwrap();
    }
    let control = Box::pin(compaction_passes(&reclaim, &m.md, &m.bed, 1)).await;
    assert!(control.compact_candidates >= 1, "CONTROL: {control:?}");
    damage(&m);
    let on = Scrubber::new(1 << 30, CAP);
    let pools = m
        .bed
        .set
        .each()
        .map(|(_, s)| s)
        .zip(m.bed.pools.iter().map(|p| p.allocations.as_slice()));
    let run =
        tokio::task::block_in_place(|| on.run_once(pools, &reclaim, std::time::Instant::now()));
    let held = reclaim.is_held(&m.source.segment_id);
    reclaim.set_compaction(CompactionPolicy::default());
    let after = Box::pin(compaction_passes(&reclaim, &m.md, &m.bed, 1)).await;
    (
        run.corrupt,
        on.corrupt_total(),
        held,
        after.compact_candidates,
    )
}

/// S4.4 slice 3 (M1, a): one flipped segment-header byte counts as one corrupt record through the real scrub pass and
/// holds the segment, so CP-017 (which proposed it in the CONTROL) proposes 0 candidates after.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn s44_scrub_counts_and_holds_a_segment_whose_header_fails() {
    // Box::pin: `MetadataScope` (nv-stx-metadata) grew by the S4.19 `budget_grant` field, which pushed this future over 16 KiB
    let got = Box::pin(scrub_after("s44-hdr", |m| {
        let mut b = std::fs::read(&m.source_file).unwrap();
        b[200] ^= 0x01;
        std::fs::write(&m.source_file, b).unwrap();
    }))
    .await;
    assert_eq!(got, (1, 1, true, 0), "(corrupt, counter, held, candidates)");
}

/// S4.4 slice 3 (XO, q134): two segment files a crash cut short before their header became durable sit beside the
/// source segment when a fresh scrubber (a restart) runs: one shorter than the header block, one an all-zero header
/// followed by zeros. Nothing is counted or held, and CP-017 still proposes the source segment.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn s44_scrub_reports_nothing_for_segments_whose_header_never_became_durable() {
    // Box::pin: `MetadataScope` (nv-stx-metadata) grew by the S4.19 `budget_grant` field, which pushed this future over 16 KiB
    let (corrupt, total, held, candidates) = Box::pin(scrub_after("s44-undurable", |m| {
        for (last, len) in [(0xa1u8, 100usize), (0xa2, 4096 + 8192)] {
            let mut id = m.source.segment_id;
            id[15] = last;
            let name: String = id.iter().map(|b| format!("{b:02x}")).collect();
            let fill = if len < 4096 { 0x11 } else { 0 };
            std::fs::write(
                m.source_file.with_file_name(format!("{name}.seg")),
                vec![fill; len],
            )
            .unwrap();
        }
    }))
    .await;
    assert_eq!(
        (corrupt, total, held),
        (0, 0, false),
        "(corrupt, counter, held)"
    );
    assert!(
        candidates >= 1,
        "CP-017 still proposes the source segment: {candidates}"
    );
}

/// S4.4 slice 3 (M1, b): CP-014's `pf.scrub.read_eio` fails the scrub's first payload read of the segment (EIO): one
/// corrupt record counted, the segment held, CP-017 proposes 0 candidates after.
#[cfg(feature = "failpoints-pf")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn s44_scrub_counts_and_holds_a_segment_whose_payload_read_fails_eio() {
    use nv_stx_cp_014_xfs_store::failpoints::{self, Failpoint};
    // its own segment IDs: the armed failpoint is keyed by the segment (FAILPOINT_IDS); Box::pin keeps the future
    // under 16 KiB (all-features clippy, with the S4.19 `budget_grant` field in `MetadataScope`)
    let got = Box::pin(scrub_after_at("s44-eio", FAILPOINT_IDS, |m| {
        failpoints::arm(m.source.segment_id, Failpoint::ScrubReadEio, 1);
    }))
    .await;
    assert_eq!(got, (1, 1, true, 0), "(corrupt, counter, held, candidates)");
}

/// S4.4 slice 3 (M2): a surviving record's byte is flipped, and the segment file is replaced (a new inode, one header
/// byte different) after the scrub's walk and before its re-check: no count and no hold.
#[cfg(feature = "failpoints-pf")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn s44_scrub_reports_nothing_for_a_segment_replaced_under_its_walk() {
    use nv_stx_cp_014_xfs_store::failpoints;
    // its own segment IDs: the re-check hook is keyed by the segment (FAILPOINT_IDS); Box::pin keeps the future
    // under 16 KiB (all-features clippy, with the S4.19 `budget_grant` field in `MetadataScope`)
    let (corrupt, total, held, _) =
        Box::pin(scrub_after_at("s44-m2", FAILPOINT_IDS + (1 << 16), |m| {
            flip_record_byte(&m.source_file, &m.objects[3].1[0]);
            let path = m.source_file.clone();
            failpoints::before_scrub_recheck(m.source.segment_id, move || {
                let mut b = std::fs::read(&path).unwrap();
                b[200] ^= 0x01;
                let tmp = path.with_extension("new");
                std::fs::write(&tmp, b).unwrap();
                std::fs::rename(&tmp, &path).unwrap();
            });
        }))
        .await;
    assert_eq!(
        (corrupt, total, held),
        (0, 0, false),
        "(corrupt, counter, held)"
    );
}

/// A failpoint armed for a failpoint test's source segment never fires in another scrub test's pass. Under `cargo test`
/// (one process) every default bed's source segment is the same ID, so before [`FAILPOINT_IDS`] a pass over a default
/// bed spent the EIO test's armed hit: (1, 1, true, 0) here, and the EIO test saw nothing.
#[cfg(feature = "failpoints-pf")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn s44_a_scrub_failpoint_armed_for_one_tests_segment_never_fires_in_another() {
    use nv_stx_cp_014_xfs_store::failpoints::{self, Failpoint};
    use std::sync::{Arc, Mutex};
    // A: a failpoint test's bed (its own slot in FAILPOINT_IDS, apart from the EIO and M2 tests')
    let seg_a = Arc::new(Mutex::new([0u8; 16]));
    let s = seg_a.clone();
    let a = Box::pin(scrub_after_at(
        "s44-iso-a",
        FAILPOINT_IDS + (2 << 16),
        move |m| {
            *s.lock().unwrap() = m.source.segment_id;
        },
    ))
    .await;
    let seg_a = *seg_a.lock().unwrap();
    // B: a default bed, scrubbed while A's EIO is armed
    let seg_b = Arc::new(Mutex::new([0u8; 16]));
    let s = seg_b.clone();
    let b = Box::pin(scrub_after("s44-iso-b", move |m| {
        *s.lock().unwrap() = m.source.segment_id;
        failpoints::arm(seg_a, Failpoint::ScrubReadEio, 1);
    }))
    .await;
    let left = failpoints::remaining(seg_a, Failpoint::ScrubReadEio);
    failpoints::disarm(seg_a);
    assert_ne!(
        seg_a,
        *seg_b.lock().unwrap(),
        "A's source segment is its own"
    );
    assert_eq!((b.0, b.1, b.2), (0, 0, false), "B: nothing counted or held");
    assert_eq!(b.3, a.3, "B: CP-017 still proposes its segment");
    assert_eq!(left, 1, "A's armed hit is unspent");
}

/// S4.4 slice 3 (WP-D3-04 task 1): the reclaimer of a slice-3 test, with the repair queue and parity coder the product
/// wires, noted for the test context.
fn s44r_reclaimer() -> (
    crate::exec::reclaim::Reclaimer,
    Arc<nv_stx_object_io::pipeline::repair::RepairQueue>,
) {
    use crate::exec::reclaim::Reclaimer;
    use nv_stx_object_io::pipeline::repair::RepairQueue;
    let queue = Arc::new(RepairQueue::new());
    let reclaim = Reclaimer::new(Duration::ZERO, crate::stamp::tests::ANY);
    assert!(reclaim.set_repair_queue(Arc::clone(&queue)));
    assert!(reclaim.set_parity_coder(crate::ec::tests::test_coder()));
    reclaim.note(&ctx(), CAP);
    (reclaim, queue)
}

/// S4.4 slice 3: one product reclaimer pass over `bed`.
async fn s44r_pass(
    reclaim: &crate::exec::reclaim::Reclaimer,
    md: &Mem,
    bed: &Bed,
) -> crate::exec::reclaim::ReclaimRun {
    Box::pin(reclaim.run_once(md, &*bed.set, |ctx, cap| {
        bed.pools
            .iter()
            .filter_map(|p| {
                Some((
                    super::super::store_scope(&p.allocations, ctx, cap, StoreOps::READ)?,
                    super::super::reclaim_scope(&p.allocations, ctx, cap)?,
                ))
            })
            .collect()
    }))
    .await
}

/// S4.4 slice 3: seals every lane of `bed`, then one CP-016 scrub pass over every pool (the whole budget), handing
/// what it finds to `reclaim`.
fn s44r_scrub(
    bed: &Bed,
    reclaim: &crate::exec::reclaim::Reclaimer,
) -> super::super::scrub::ScrubRun {
    use super::super::scrub::Scrubber;
    for (_, st) in bed.set.each() {
        st.seal_lanes_blocking(Duration::ZERO).unwrap();
    }
    let pools = bed
        .set
        .each()
        .map(|(_, s)| s)
        .zip(bed.pools.iter().map(|p| p.allocations.as_slice()));
    tokio::task::block_in_place(|| {
        Scrubber::new(1 << 30, CAP).run_once(pools, reclaim, std::time::Instant::now())
    })
}

/// S4.4 slice 3 (WP-D3-04 task 1, XO order of 17 November 2026): a corrupt COPY CP-016's segment scrub finds is
/// repaired from another copy. A one-record object stored as 3 copies (pools 0, 1, 2); copy 0 is corrupt on disk and
/// no GET reads the object.
/// - The scrub reports the record and holds its segment. With no reclaimer pass yet, nothing is queued.
/// - The first pass routes it (one queued copy repair); the second rewrites copy 0 on its own pool, in another segment,
///   under the same record ID and placement generation, and changes only that placement.
/// - Oracle independent of the scrub: before the repair, the object with pools 1 and 2 lost is refused
///   (PF_CHECKSUM_MISMATCH); after it, the same read returns the body exact.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn s44r_a_corrupt_copy_the_scrub_finds_is_repaired_from_another_copy() {
    use nv_stx_format::locator::decode_locator;

    let bed = bed("s44r-copy");
    let md = Mem::default();
    seed_unversioned_bucket(&md);
    let body = body_of((2 << 20) + 777);
    let (req, records) = put_copied_into(&bed, &md, b"s44r-copy", &body, 4 << 20, 0xE9, 0x35).await;
    assert_eq!(records.len(), 1, "harness: one record");
    let entry = |md: &Mem| {
        md.rows_of::<RecordDirectoryEntry>()
            .into_iter()
            .find(|e| e.record_id.as_slice() == records[0].as_bytes().as_slice())
            .expect("the record's entry")
    };
    let snapshot = |md: &Mem| {
        let m = Mem::default();
        *m.rows.lock().unwrap() = md.rows.lock().unwrap().clone();
        m
    };
    let before = entry(&md);
    assert_eq!(before.placements.len(), 3, "harness: three copies");
    let (reclaim, queue) = s44r_reclaimer();
    let (reclaim, queue) = (&reclaim, &queue);
    let s = s44r_scrub(&bed, reclaim);
    assert_eq!(s.corrupt, 0, "an intact object: {s:?}");
    corrupt(&bed.roots[0]);
    let s = s44r_scrub(&bed, reclaim);
    assert_eq!(s.corrupt, 1, "the scrub found copy 0: {s:?}");
    assert!(queue.is_empty(), "no GET and no pass yet: nothing queued");
    // the oracle: before the repair, copies 1 and 2 lost leaves only the corrupt copy 0
    let get = engine(&bed, snapshot(&md));
    let (got, e) = read(&get, &req, None, scopes_without(&bed.pools, &[1, 2])).await;
    assert!(got.is_empty(), "{} bytes released", got.len());
    assert_eq!(
        e.expect("before the repair: refused").into_error().code(),
        nv_stx_errors::pf::PF_CHECKSUM_MISMATCH
    );

    let first = Box::pin(s44r_pass(reclaim, &md, &bed)).await;
    assert_eq!(first.scrub_routed, 1, "routed: {first:?}");
    assert_eq!(queue.len(), 1, "queued from another copy");
    let second = Box::pin(s44r_pass(reclaim, &md, &bed)).await;
    assert_eq!(second.repaired_members, 1, "{second:?}");
    assert!(queue.is_empty());
    let after = entry(&md);
    let (old, new) = (
        decode_locator(&before.placements[0].locator).unwrap(),
        decode_locator(&after.placements[0].locator).unwrap(),
    );
    assert_eq!(after.record_id, before.record_id, "the same record");
    assert_eq!(new.pool_id, old.pool_id, "on its own pool");
    assert_ne!(new.segment_id, old.segment_id, "in another segment");
    assert_eq!(
        after.placements[0].placement_generation, before.placements[0].placement_generation,
        "the placement generation is kept"
    );
    assert_eq!(
        after.placements[1..],
        before.placements[1..],
        "the other copies are untouched"
    );
    let get = engine(&bed, snapshot(&md));
    let (got, e) = read(&get, &req, None, scopes_without(&bed.pools, &[1, 2])).await;
    assert!(e.is_none() && got == body, "after the repair: {e:?}");
}

/// S4.4 slice 3, review MED-1 (XO, 17 November 2026: durability): routing stops at a full repair queue and the records
/// it did not route wait for a later pass, never dropped (the scrub never re-reads a held segment). Ten one-record
/// objects stored as 3 copies, every copy on pool 0 corrupt on disk, no GET.
/// - The scrub reports all ten. Pass 1 routes [`REPAIR_QUEUE_CAP`] (8) and keeps the other two waiting.
/// - Pass 2 repairs those 8 and, with the queue drained, routes the 2 that waited. Pass 3 repairs them.
/// - Oracle: every object then reads back exact with pools 1 and 2 lost.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn s44r_d_a_full_repair_queue_defers_routing_to_a_later_pass() {
    use nv_stx_format::locator::decode_locator;
    use nv_stx_object_io::pipeline::repair::REPAIR_QUEUE_CAP;

    let bed = bed("s44r-full");
    let md = Mem::default();
    seed_unversioned_bucket(&md);
    let mut objects = Vec::new();
    for i in 0..10u8 {
        let body: Vec<u8> = body_of(64 << 10).iter().map(|b| b ^ i).collect();
        let key = format!("s44r-full-{i}");
        let (req, records) = put_copied_into(
            &bed,
            &md,
            key.as_bytes(),
            &body,
            4 << 20,
            0xA0 + i,
            0x50 + i,
        )
        .await;
        assert_eq!(records.len(), 1, "harness: one record");
        objects.push((req, records[0], body));
    }
    let (reclaim, queue) = s44r_reclaimer();
    // seal first, so every record sits in a sealed segment, then flip a byte of each record's copy on pool 0
    let s = s44r_scrub(&bed, &reclaim);
    assert_eq!(s.corrupt, 0, "intact: {s:?}");
    for (_, record, _) in &objects {
        let e = md
            .rows_of::<RecordDirectoryEntry>()
            .into_iter()
            .find(|e| e.record_id.as_slice() == record.as_bytes().as_slice())
            .expect("the record's entry");
        assert_eq!(e.placements.len(), 3, "harness: three copies");
        let l = decode_locator(&e.placements[0].locator).unwrap();
        let path = bed.roots[0]
            .0
            .join(nv_stx_cp_014_xfs_store::lane::segment_path(
                &l.allocation_id,
                &l.segment_id,
            ));
        flip_record_byte(&path, record);
    }
    let s = s44r_scrub(&bed, &reclaim);
    assert_eq!(s.corrupt, 10, "the scrub found all ten: {s:?}");

    let first = Box::pin(s44r_pass(&reclaim, &md, &bed)).await;
    assert_eq!(
        (first.scrub_routed, queue.len()),
        (REPAIR_QUEUE_CAP, REPAIR_QUEUE_CAP),
        "pass 1 routes up to the queue's room: {first:?}"
    );
    let second = Box::pin(s44r_pass(&reclaim, &md, &bed)).await;
    assert_eq!(second.repaired_members, REPAIR_QUEUE_CAP, "{second:?}");
    assert_eq!(
        (second.scrub_routed, queue.len()),
        (2, 2),
        "pass 2 routes the two that waited: {second:?}"
    );
    let third = Box::pin(s44r_pass(&reclaim, &md, &bed)).await;
    assert_eq!(third.repaired_members, 2, "{third:?}");
    assert!(queue.is_empty());
    let snapshot = {
        let m = Mem::default();
        *m.rows.lock().unwrap() = md.rows.lock().unwrap().clone();
        m
    };
    let get = engine(&bed, snapshot);
    for (req, _, body) in &objects {
        let (got, e) = read(&get, req, None, scopes_without(&bed.pools, &[1, 2])).await;
        assert!(e.is_none() && got == *body, "after the repair: {e:?}");
    }
}

/// S4.4 task 5a: a synthetic copy intent of record `rec` whose lost copy is in allocation `alloc`, its record having
/// `width` copies (the queue's own logic only: nothing is read or written).
fn s45a_copy(rec: u8, alloc: u8, width: u32) -> nv_stx_object_io::pipeline::repair::CopyIntent {
    use nv_stx_format::locator::RecordLocatorV1;
    let loc = |a: u8| RecordLocatorV1 {
        span_len: 4096,
        offset: 4096,
        segment_generation: 1,
        pool_id: [a; 16],
        allocation_id: [a; 16],
        segment_id: [a; 16],
        prefix_crc: 0,
    };
    let ctx = ctx();
    nv_stx_object_io::pipeline::repair::CopyIntent {
        bucket: ctx.bucket().unwrap().bucket,
        ctx,
        capability: CAP,
        key: put_req(1, b"s45a").key,
        record_id: RecordId::from_bytes(id16(0x90, rec)).unwrap(),
        security_domain: nv_stx_types::id::SecurityDomainId::from_bytes(id16(0x91, 1)).unwrap(),
        replaces: loc(alloc),
        source: loc(0xEE),
        crc: 0,
        stored_length: 1,
        group_width: width,
    }
}

/// S4.4 task 5a (WP-D3-04 task 5; SEAM-05 §3.26 MT1, least protected first): the repair queue admits by urgency (more
/// of the group lost, then fewest good members left).
/// - DENY: a full queue refuses an intent no more urgent than everything queued; nothing is evicted.
/// - ALLOW: a second lost copy of a queued record (2 lost) evicts the newest single-loss intent of another record, and
///   a record with fewer copies left (width 2) evicts the next; each evicted one is handed back (`take_evicted`), with
///   its lost copy's allocation, for the host to route again.
/// - The drain takes the most urgent first: the doubly-lost record's two copies, then the width-2 one, then the rest in
///   arrival order.
#[test]
fn s45a_a_full_repair_queue_admits_by_urgency_and_hands_back_what_it_evicts() {
    use nv_stx_object_io::pipeline::repair::{Admit, REPAIR_QUEUE_CAP, RepairQueue};
    let rid = |r: u8| RecordId::from_bytes(id16(0x90, r)).unwrap();
    let q = RepairQueue::new();
    for r in 1..=u8::try_from(REPAIR_QUEUE_CAP).unwrap() {
        assert_eq!(q.admit_copy(s45a_copy(r, 0xA0, 3)), Admit::Queued);
    }
    // DENY: equal urgency (one lost of three) is refused, and a duplicate is a duplicate
    assert_eq!(q.admit_copy(s45a_copy(9, 0xA0, 3)), Admit::Refused);
    assert_eq!(q.admit_copy(s45a_copy(1, 0xA0, 3)), Admit::Duplicate);
    assert_eq!(q.len(), REPAIR_QUEUE_CAP);
    assert!(q.take_evicted().is_empty(), "nothing evicted");
    // ALLOW: record 1's second lost copy (2 lost) evicts the newest single loss of another record (record 8)
    assert_eq!(q.admit_copy(s45a_copy(1, 0xA1, 3)), Admit::Queued);
    // ALLOW: a record with 2 copies, one lost (1 good left), beats one lost of three (2 good left): record 7 goes
    assert_eq!(q.admit_copy(s45a_copy(10, 0xA2, 2)), Admit::Queued);
    assert_eq!(q.len(), REPAIR_QUEUE_CAP);
    assert_eq!(
        q.take_evicted(),
        vec![([0xA0; 16], rid(8)), ([0xA0; 16], rid(7))],
        "handed back, newest least urgent first"
    );
    let order: Vec<RecordId> = q.take_copies().into_iter().map(|c| c.record_id).collect();
    assert_eq!(
        order,
        vec![
            rid(1),
            rid(1),
            rid(10),
            rid(2),
            rid(3),
            rid(4),
            rid(5),
            rid(6)
        ],
        "most urgent first, then arrival order"
    );
}

/// S4.4 task 5a, the XO's durability condition (17 November 2026): an intent evicted for a more urgent one is routed
/// again by a later pass and repaired, never left to a scrub that skips held segments. Eight one-record objects stored
/// as 3 copies: objects 0-6 with copy 0 corrupt (pool 0), object 7 with copies 1 and 2 corrupt (pools 1 and 2).
/// - Pass 1 routes pool 0's seven, then object 7's copy 1 (the queue is full), then object 7's copy 2: two of its copies
///   lost, so it evicts one single-loss intent (9 routed, 8 queued).
/// - Pass 2 takes the evicted one back into its suspects, repairs the 8 queued (object 7's first) and routes the evicted
///   one again; pass 3 repairs it.
/// - Oracle: objects 0-6 read with pools 1 and 2 lost (their repaired copy 0), object 7 with pools 0 and 2 lost (copy 1)
///   and with pools 0 and 1 lost (copy 2).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn s45a_b_an_evicted_intent_is_repaired_on_a_later_pass() {
    use nv_stx_format::locator::decode_locator;

    let bed = bed("s45a-evict");
    let md = Mem::default();
    seed_unversioned_bucket(&md);
    let mut objects = Vec::new();
    for i in 0..8u8 {
        let body: Vec<u8> = body_of(64 << 10).iter().map(|b| b ^ i).collect();
        let key = format!("s45a-evict-{i}");
        let (req, records) = put_copied_into(
            &bed,
            &md,
            key.as_bytes(),
            &body,
            4 << 20,
            0xC0 + i,
            0x60 + i,
        )
        .await;
        assert_eq!(records.len(), 1, "harness: one record");
        objects.push((req, records[0], body));
    }
    let (reclaim, queue) = s44r_reclaimer();
    let s = s44r_scrub(&bed, &reclaim);
    assert_eq!(s.corrupt, 0, "intact: {s:?}");
    let flip = |record: &RecordId, copy: usize| {
        let e = md
            .rows_of::<RecordDirectoryEntry>()
            .into_iter()
            .find(|e| e.record_id.as_slice() == record.as_bytes().as_slice())
            .expect("the record's entry");
        assert_eq!(e.placements.len(), 3, "harness: three copies");
        let l = decode_locator(&e.placements[copy].locator).unwrap();
        let path = bed.roots[copy]
            .0
            .join(nv_stx_cp_014_xfs_store::lane::segment_path(
                &l.allocation_id,
                &l.segment_id,
            ));
        flip_record_byte(&path, record);
    };
    for (_, record, _) in &objects[..7] {
        flip(record, 0);
    }
    flip(&objects[7].1, 1);
    flip(&objects[7].1, 2);
    let s = s44r_scrub(&bed, &reclaim);
    assert_eq!(s.corrupt, 9, "the scrub found all nine: {s:?}");

    let first = Box::pin(s44r_pass(&reclaim, &md, &bed)).await;
    assert_eq!(
        (first.scrub_routed, queue.len()),
        (9, 8),
        "one eviction: {first:?}"
    );
    let second = Box::pin(s44r_pass(&reclaim, &md, &bed)).await;
    assert_eq!(second.repaired_members, 8, "{second:?}");
    assert_eq!(
        (second.scrub_routed, queue.len()),
        (1, 1),
        "the evicted one routed again: {second:?}"
    );
    let third = Box::pin(s44r_pass(&reclaim, &md, &bed)).await;
    assert_eq!(third.repaired_members, 1, "{third:?}");
    assert!(queue.is_empty());
    let snapshot = {
        let m = Mem::default();
        *m.rows.lock().unwrap() = md.rows.lock().unwrap().clone();
        m
    };
    let get = engine(&bed, snapshot);
    for (req, _, body) in &objects[..7] {
        let (got, e) = read(&get, req, None, scopes_without(&bed.pools, &[1, 2])).await;
        assert!(e.is_none() && got == *body, "copy 0 repaired: {e:?}");
    }
    let (req, _, body) = &objects[7];
    for lost in [[0, 2], [0, 1]] {
        let (got, e) = read(&get, req, None, scopes_without(&bed.pools, &lost)).await;
        assert!(
            e.is_none() && got == *body,
            "object 7 with {lost:?} lost: {e:?}"
        );
    }
}

/// S4.4 slice 3: a corrupt erasure-coded DATA member CP-016's segment scrub finds is routed to its stripe's scrub and
/// repaired. A 4+2 stripe; data member 1 corrupt on disk, no GET. The pass after the scrub routes it (its stripe
/// scrubbed, member 1 queued with its rebuilt bytes); the next repairs it on its own pool in another segment. Oracle:
/// the object reads back exact with members 0 and 4 lost, which needs the repaired member 1.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn s44r_b_a_corrupt_ec_member_the_scrub_finds_is_repaired_through_its_stripe() {
    use nv_stx_format::locator::decode_locator;

    let bed = bed("s44r-ec");
    let body = body();
    let (md, req) = put(&bed, b"s44r-ec", &body, true).await;
    let member = |md: &Mem, i: u32| {
        md.rows_of::<RecordDirectoryEntry>()
            .into_iter()
            .find(|e| e.stripe.as_ref().is_some_and(|s| s.member_index == i))
            .expect("the stripe's member")
    };
    let snapshot = |md: &Mem| {
        let m = Mem::default();
        *m.rows.lock().unwrap() = md.rows.lock().unwrap().clone();
        m
    };
    let (reclaim, queue) = s44r_reclaimer();
    let before = member(&md, 1);
    corrupt(&bed.roots[1]);
    let s = s44r_scrub(&bed, &reclaim);
    assert_eq!(s.corrupt, 1, "the scrub found data member 1: {s:?}");
    let first = Box::pin(s44r_pass(&reclaim, &md, &bed)).await;
    assert_eq!(first.scrub_routed, 1, "routed to its stripe: {first:?}");
    assert_eq!(queue.len(), 1, "member 1 queued");
    let second = Box::pin(s44r_pass(&reclaim, &md, &bed)).await;
    assert_eq!(second.repaired_members, 1, "{second:?}");
    let after = member(&md, 1);
    let (old, new) = (
        decode_locator(&before.placements[0].locator).unwrap(),
        decode_locator(&after.placements[0].locator).unwrap(),
    );
    assert_eq!(after.record_id, before.record_id, "the same record");
    assert_eq!(new.pool_id, old.pool_id, "on its own pool");
    assert_ne!(new.segment_id, old.segment_id, "in another segment");
    let get = engine(&bed, snapshot(&md));
    reads_exact(&get, &req, &body, &bed.pools, &[0, 4]).await;
}

/// S4.4 slice 3: a corrupt SINGLE-copy record CP-016's segment scrub finds is still reported and held, never routed
/// (nothing to repair from). The S4.3 bed's single-copy records on pool 0, one byte of a surviving record flipped.
/// The scrub reports one corrupt record and holds its segment; the reclaimer's passes route nothing, queue nothing and
/// repair nothing, and the segment stays held.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn s44r_c_a_corrupt_single_copy_the_scrub_finds_stays_reported_and_held() {
    let (reclaim, queue) = s44r_reclaimer();
    let m = mostly_dead("s44r-single", &reclaim).await;
    flip_record_byte(&m.source_file, &m.objects[3].1[0]);
    let s = s44r_scrub(&m.bed, &reclaim);
    assert_eq!(s.corrupt, 1, "reported: {s:?}");
    assert!(reclaim.is_held(&m.source.segment_id), "held");
    for _ in 0..2 {
        let run = Box::pin(s44r_pass(&reclaim, &m.md, &m.bed)).await;
        assert_eq!(
            (run.scrub_routed, run.repaired_members),
            (0, 0),
            "a single copy is never routed or repaired: {run:?}"
        );
        assert!(queue.is_empty(), "nothing queued");
    }
    assert!(reclaim.is_held(&m.source.segment_id), "still held");
}

/// S4.4 task 4 (WP-D3-04, CT-EXT-68 (b); SEAM-16 INV-EXT-64, SEAM-05 INV-IO-33): a CP-017 compaction proposal that went
/// stale between plan and apply switches nothing. The S4.3 bed's mostly-dead segment on pool 0 (two survivors), its
/// deletes retired by one held-back reclaimer pass; the compaction is planned once (object-io `plan_pass_from`).
/// - ALLOW: applying the fresh proposal switches both survivors' rows to their copies.
/// - DENY: applying the SAME proposal again (its rows have moved on: each now names its copy, not the planned source)
///   switches nothing and leaves every row as the first apply left it.
/// - Oracle independent of the counts: both survivors read back exact afterwards.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ct_ext_68_b_a_stale_compaction_proposal_switches_nothing() {
    use nv_stx_cp_017_gc::compaction::CompactionPolicy;
    use nv_stx_metadata::authority::MetadataScope;
    use nv_stx_object_io::pipeline::reclaim::{apply_compaction, plan_pass_from};

    let reclaim = crate::exec::reclaim::Reclaimer::new(Duration::ZERO, crate::stamp::tests::ANY);
    reclaim.set_compaction(CompactionPolicy {
        burst_bytes: 0,
        ..CompactionPolicy::default()
    });
    let m = mostly_dead("ct68-stale", &reclaim).await;
    // one pass retires the deletes' rows; the planner (burst 0) compacts nothing
    let control = Box::pin(compaction_passes(&reclaim, &m.md, &m.bed, 1)).await;
    assert!(control.compact_candidates >= 1, "harness: {control:?}");
    assert_eq!(control.relocated_records, 0, "harness: {control:?}");
    let ctx = ctx();
    let deadline =
        || nv_stx_errors::Deadline::after(std::time::Instant::now(), Duration::from_secs(60));
    let scope = MetadataScope::for_maintenance(&ctx, deadline());
    let plan = plan_pass_from(
        &m.md,
        &*m.bed.set,
        &scope,
        &m.pool0,
        u64::MAX / 2,
        0,
        None,
        true,
        0,
    )
    .await
    .unwrap();
    let proposal = plan
        .compact
        .iter()
        .find(|c| c.segment.segment_id == m.source.segment_id)
        .expect("the mostly-dead segment is proposed")
        .clone();
    assert_eq!(proposal.live.len(), 2, "harness: two survivors");
    let rc = super::super::reclaim_scope(&m.bed.pools[0].allocations, &ctx, CAP).unwrap();
    let mut n = 0u8;
    let mut mint = || {
        n += 1;
        Ok(CommitId::from_bytes(id16(0x68, n)).unwrap())
    };
    let rows = |md: &Mem| md.rows_of::<RecordDirectoryEntry>();
    // ALLOW: the fresh proposal
    let switched = apply_compaction(&m.md, &*m.bed.set, &scope, &rc, &proposal, &mut mint)
        .await
        .unwrap();
    assert_eq!(switched, 2, "the fresh proposal switches both survivors");
    let after = rows(&m.md);
    // DENY: the same proposal, now stale
    let scope = MetadataScope::for_maintenance(&ctx, deadline());
    let switched = apply_compaction(&m.md, &*m.bed.set, &scope, &rc, &proposal, &mut mint)
        .await
        .unwrap();
    assert_eq!(switched, 0, "a stale proposal switches nothing");
    assert_eq!(rows(&m.md), after, "and changes no row");
    let snapshot = {
        let s = Mem::default();
        *s.rows.lock().unwrap() = m.md.rows.lock().unwrap().clone();
        s
    };
    let get = engine(&m.bed, snapshot);
    for i in [3usize, 4] {
        let (got, e) = read(
            &get,
            &m.objects[i].0,
            None,
            scopes_without(&m.bed.pools, &[]),
        )
        .await;
        assert!(e.is_none() && got == m.bodies[i], "survivor {i}: {e:?}");
    }
}

/// S4.4 task 4 (WP-D3-04, CT-EXT-68 (c); SEAM-03 INV-MD-02; tenancy): CP-016's repair routing (object-io
/// `repair::suspects`) under another namespace's scope reaches nothing of the owner's record, even naming the owner's
/// allocation and record ID. A one-record object stored as 3 copies.
/// - DENY: under a maintenance scope of another namespace of the same tenant, the owner's record classifies as nothing.
/// - ALLOW: under the owner's scope it classifies as a copy, the corrupt placement being its copy in that allocation
///   and the other two copies its sources.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ct_ext_68_c_scrub_routing_under_another_namespace_reaches_nothing() {
    use crate::exec::audit_sealer::run_tests::{ctx_for, tid};
    use nv_stx_format::locator::decode_locator;
    use nv_stx_metadata::authority::MetadataScope;
    use nv_stx_object_io::pipeline::repair::{Suspect, suspects};
    use nv_stx_types::context::{BucketEncryptionSummary, EncryptionSummary};

    let bed = bed("ct68-foreign");
    let md = Mem::default();
    seed_unversioned_bucket(&md);
    let body = body_of(64 << 10);
    let (_req, records) =
        put_copied_into(&bed, &md, b"ct68-foreign", &body, 4 << 20, 0xB6, 0x46).await;
    assert_eq!(records.len(), 1, "harness: one record");
    let e = md
        .rows_of::<RecordDirectoryEntry>()
        .into_iter()
        .find(|e| e.record_id.as_slice() == records[0].as_bytes().as_slice())
        .expect("the record's entry");
    let copy0 = decode_locator(&e.placements[0].locator).unwrap();
    let owner = ctx();
    let mut other_ns = *owner.scope();
    other_ns.namespace = tid(0x77);
    let other = ctx_for(
        other_ns,
        BucketEncryptionSummary {
            id: tid(0x0E),
            mode: EncryptionSummary::None,
            security_domain: tid(0x0F),
        },
    );
    let deadline =
        || nv_stx_errors::Deadline::after(std::time::Instant::now(), Duration::from_secs(60));
    // DENY: another namespace's scope
    let foreign = suspects(
        &md,
        &MetadataScope::for_maintenance(&other, deadline()),
        copy0.allocation_id,
        &records,
    )
    .await
    .unwrap();
    assert!(
        foreign.is_empty(),
        "another namespace reaches nothing: {foreign:?}"
    );
    // ALLOW: the owner's scope
    let own = suspects(
        &md,
        &MetadataScope::for_maintenance(&owner, deadline()),
        copy0.allocation_id,
        &records,
    )
    .await
    .unwrap();
    assert_eq!(own.len(), 1, "{own:?}");
    assert_eq!(own[0].0, records[0]);
    match &own[0].1 {
        Suspect::Copy {
            replaces, sources, ..
        } => {
            assert_eq!(*replaces, copy0, "the copy in the scrubbed allocation");
            assert_eq!(sources.len(), 2, "the other two copies");
        }
        s => panic!("the owner's record is a copy: {s:?}"),
    }
}

// ---- EC-PLAIN-CASE (Rob q125): the PUTs under `ec_layout` that are not erasure-coded are m + 1 = 3 full copies ----

/// EC-PLAIN-CASE (local measurement): a pseudo-random body of `len` bytes (xorshift64 from `seed`), so no 16-byte window
/// of it repeats and a window's count on disk is its copies.
pub(in crate::exec) fn ec_plain_body(len: usize, seed: u64) -> Vec<u8> {
    let mut x: u64 = seed | 1;
    (0..len)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            (x >> 24) as u8
        })
        .collect()
}

/// EC-PLAIN-CASE (local measurement): a pool of `bed` whose namespace allocation no placement ran for
/// (`WriteGate::not_placed`), so `write_scopes` leaves it out while it stays open and readable, as a pool at high-water or
/// not placed for this namespace does. The node still has `bed.pools.len()` pool roots (the start's `parse_layout` bound).
pub(in crate::exec) fn not_placed_for_writes(bed: &mut Bed, i: usize) {
    for a in &mut bed.pools[i].allocations {
        a.gate = Arc::new(placement::WriteGate::not_placed(std::time::Instant::now()));
    }
}

/// EC-PLAIN-CASE: [`route_wiring`] without its six-pool assertion, the EC wiring as the PUT arm builds it
/// (`exec::ec::wiring`: its stripe `None` when fewer pools than k + m take the namespace's writes, its copies `None`
/// when fewer than m + 1 do), PD's `max-replicas` reported as `replicas`, and the scopes' count.
pub(in crate::exec) fn route_wiring_any<'a>(
    bed: &'a Bed,
    ctx: &nv_stx_types::context::RequestContext,
    placement: u64,
    replicas: Option<u64>,
) -> (
    &'a DriveSet<XfsStore>,
    StoreScope,
    Option<crate::exec::ec::EcWiring<'a>>,
    nv_stx_object_io::pipeline::put::StripePlan<'a>,
    usize,
) {
    let scopes = write_scopes(&bed.pools, ctx, CAP).unwrap();
    let n = scopes.len();
    let h = 0;
    let home = scopes[h].1.clone();
    let w = ec_wiring(bed, ctx, &scopes, h, placement, replicas);
    let stripe = drive_plan(&*bed.set, scopes, h, DEFAULT_STRIPE);
    (&*bed.set, home, Some(w), stripe, n)
}

/// Every byte of every file under `dir`, concatenated.
fn ec_plain_bytes(dir: &std::path::Path, out: &mut Vec<u8>) {
    for e in std::fs::read_dir(dir).unwrap().flatten() {
        let p = e.path();
        if p.is_dir() {
            ec_plain_bytes(&p, out);
        } else {
            out.extend_from_slice(&std::fs::read(&p).unwrap());
        }
    }
}

/// How often `needle` occurs in `hay`.
fn ec_plain_count(hay: &[u8], needle: &[u8]) -> usize {
    hay.windows(needle.len()).filter(|w| *w == needle).count()
}

/// A GET's result in one word: `ok`, `mismatch(<n> bytes)` or `err(<code> <variant>, <n> bytes out)`.
fn ec_plain_get(got: &[u8], e: Option<GetError>, body: &[u8]) -> String {
    match e {
        None if got == body => "ok".to_owned(),
        None => format!("mismatch({} bytes)", got.len()),
        Some(e) => {
            let variant = format!("{e:?}");
            let variant: String = variant.chars().take(60).collect();
            format!(
                "err({} {variant}, {} bytes out)",
                e.into_error().code(),
                got.len()
            )
        }
    }
}

/// EC-PLAIN-CASE: what the object `key` (`body`) published into `md` is on `bed`, each from its own source: coded (a
/// StripeDescriptor 0x25 row and a directory entry naming a stripe), its data and parity records and each entry's
/// placements (the RecordDirectory rows), the records on each pool (CP-014's own segment scan), the copies of its bytes
/// on disk (the most occurrences of any of five 16-byte windows of the body, at offsets 0, len/3, len/2, 2len/3 and
/// len-16, in every file under the pools' roots: a window that spans a record boundary is not contiguous on disk and
/// counts 0; a systematic stripe's data members hold the body verbatim too, so 1 is "one copy", with or without
/// parity), a GET with every pool open, and GETs with pools lost (left out of the GET's scopes and open pools, as the
/// S4.12 tests lose a pool): every pair of the pools holding its first data record, then all of them (one pool: that
/// pool).
#[derive(Debug)]
pub(in crate::exec) struct Measured {
    pub(in crate::exec) coded: bool,
    pub(in crate::exec) descriptors: usize,
    pub(in crate::exec) data: usize,
    pub(in crate::exec) parity: usize,
    /// Each data entry's placements, as pool indexes of `bed`.
    pub(in crate::exec) placements: Vec<Vec<usize>>,
    /// The records each pool holds by CP-014's scan.
    pub(in crate::exec) scanned: Vec<usize>,
    pub(in crate::exec) copies: usize,
    pub(in crate::exec) by_window: Vec<usize>,
    pub(in crate::exec) get: String,
    pub(in crate::exec) lost: Vec<(Vec<usize>, String)>,
}

/// [`Measured`] of the object `key` (`body`) published into `md` on `bed`.
pub(in crate::exec) async fn ec_plain_measure(
    bed: &Bed,
    md: &Mem,
    key: &[u8],
    body: &[u8],
) -> Measured {
    ec_plain_measure_with(bed, md, key, body, None).await
}

/// [`ec_plain_measure`]; with `xor`, the records were sealed by [`EcPlainXorSealer`]: the windows are searched as sealed
/// (each byte XOR `xor`) and the GETs run with [`EcPlainXorOpener`] injected.
async fn ec_plain_measure_with(
    bed: &Bed,
    md: &Mem,
    key: &[u8],
    body: &[u8],
    xor: Option<u8>,
) -> Measured {
    let descriptors = md.rows_of::<StripeDescriptorBody>();
    let entries = md.rows_of::<RecordDirectoryEntry>();
    let k = descriptors
        .first()
        .map(|d| u32::from(decode_stripe_descriptor(d.as_bytes()).unwrap().k));
    let coded = !descriptors.is_empty() && entries.iter().any(|e| e.stripe.is_some());
    let is_parity = |e: &RecordDirectoryEntry| {
        e.stripe
            .as_ref()
            .is_some_and(|s| k.is_some_and(|k| s.member_index >= k))
    };
    let parity = entries.iter().filter(|e| is_parity(e)).count();
    let data = entries.len() - parity;
    let pools_of = |e: &RecordDirectoryEntry| -> Vec<usize> {
        e.placements
            .iter()
            .map(|p| {
                bed.pools
                    .iter()
                    .position(|d| d.id.as_slice() == p.pool_id)
                    .expect("a placement names one of the bed's pools")
            })
            .collect()
    };
    let placements: Vec<Vec<usize>> = entries
        .iter()
        .filter(|e| !is_parity(e))
        .map(pools_of)
        .collect();
    let scanned: Vec<usize> = on_pools(bed).await.iter().map(Vec::len).collect();
    let mut disk = Vec::new();
    for r in &bed.roots {
        ec_plain_bytes(&r.0, &mut disk);
    }
    let len = body.len();
    let windows: Vec<usize> = if len >= 32 {
        vec![0, len / 3, len / 2, 2 * len / 3, len - 16]
    } else {
        vec![0]
    };
    let by_window: Vec<usize> = windows
        .iter()
        .map(|&o| {
            let w: Vec<u8> = body[o..(o + 16).min(len)]
                .iter()
                .map(|b| b ^ xor.unwrap_or(0))
                .collect();
            ec_plain_count(&disk, &w)
        })
        .collect();
    let copies = by_window.iter().copied().max().unwrap_or(0);
    let rows = || {
        let m = Mem::default();
        *m.rows.lock().unwrap() = md.rows.lock().unwrap().clone();
        m
    };
    let get_of = |lost: Vec<usize>| {
        let engine = engine(bed, rows());
        if xor.is_some() {
            assert!(engine.set_record_opener(Arc::new(EcPlainXorOpener)));
        }
        async move {
            read(
                &engine,
                &put_req(len as u64, key),
                None,
                scopes_without(&bed.pools, &lost),
            )
            .await
        }
    };
    let (got, e) = get_of(Vec::new()).await;
    let get = ec_plain_get(&got, e, body);
    // the pools holding the first data record: member 0, or the object's first record
    let holders = entries
        .iter()
        .filter(|e| !is_parity(e))
        .min_by_key(|e| e.stripe.as_ref().map_or(0, |s| s.member_index))
        .map(pools_of)
        .unwrap_or_default();
    let mut sets: Vec<Vec<usize>> = Vec::new();
    for (i, a) in holders.iter().enumerate() {
        for b in &holders[i + 1..] {
            sets.push(vec![*a, *b]);
        }
    }
    if !holders.is_empty() {
        sets.push(holders.clone());
    }
    let mut lost = Vec::new();
    for set in sets {
        let (got, e) = get_of(set.clone()).await;
        lost.push((set, ec_plain_get(&got, e, body)));
    }
    Measured {
        coded,
        descriptors: descriptors.len(),
        data,
        parity,
        placements,
        scanned,
        copies,
        by_window,
        get,
        lost,
    }
}

/// Rob q125's ALLOW and GET-LOSS oracle on `m` for an object of `records` records: acknowledged as 3 full copies, never
/// coded (no descriptor, no parity); every record's entry has 3 placements on 3 distinct pools (the same 3 for every
/// record, the home pool first); CP-014's scan finds the `records` records on each of those 3 pools and nothing on any
/// other; 3 copies of the body's bytes on disk; a GET reads it back exactly with every pool open and with every pair of
/// its 3 pools lost, and is refused with all 3 lost.
pub(in crate::exec) fn assert_three_copies(m: &Measured, records: usize, what: &str) {
    assert!(
        !m.coded && m.descriptors == 0 && m.parity == 0,
        "{what}: never coded: {m:?}"
    );
    assert_eq!(m.data, records, "{what}: its records: {m:?}");
    let holders = m.placements.first().cloned().unwrap_or_default();
    assert_eq!(holders.len(), 3, "{what}: 3 placements: {m:?}");
    assert!(
        holders[0] != holders[1] && holders[1] != holders[2] && holders[0] != holders[2],
        "{what}: on 3 distinct pools: {m:?}"
    );
    assert!(
        m.placements.iter().all(|p| *p == holders),
        "{what}: every record on the same 3 pools: {m:?}"
    );
    for (i, n) in m.scanned.iter().enumerate() {
        let want = if holders.contains(&i) { records } else { 0 };
        assert_eq!(*n, want, "{what}: CP-014's scan of pool {i}: {m:?}");
    }
    assert_eq!(m.copies, 3, "{what}: 3 copies of its bytes on disk: {m:?}");
    assert!(
        m.by_window.iter().all(|&c| c == 0 || c == 3),
        "{what}: every window found 3 times (or spans a record boundary): {m:?}"
    );
    assert_eq!(m.get, "ok", "{what}: GET: {m:?}");
    assert_eq!(m.lost.len(), 4, "{what}: three pairs and all three: {m:?}");
    for (lost, got) in &m.lost {
        if lost.len() < 3 {
            assert_eq!(got, "ok", "{what}: GET with pools {lost:?} lost: {m:?}");
        } else {
            assert!(
                got.starts_with("err("),
                "{what}: GET with all 3 pools lost is refused: {m:?}"
            );
        }
    }
}

/// EC-PLAIN-CASE (a), at the product's own record size, on the object-io session layer as `route_put` drives it: a
/// whole-object PUT of 16 MiB + 1 byte (one byte past k x the 4 MiB record size) under `ec_layout = "4+2"` on six
/// pools. Before S4.12b A1 `ec_limits` answered `MultiStripe` and (Rob q125) it was 3 copies. Now the PUT arm's stripe
/// plan is taken with `ec_limits`' even cut (2 stripes of 4 records of 2 MiB + 1), and the same independent
/// measurement as the copies cases reads it as coded: 2 StripeDescriptor rows, 8 data and 4 parity records with one
/// placement each, two records per pool by CP-014's scan, one copy of its bytes on disk (not 3), read back whole and
/// with its first data record's pool lost. S4.12b A2: bodies over one page of stripes (over 64 MiB) are coded too, in
/// chunks (`put_tests`' `ec_plain_case_a_route_multistripe`, through the route at a scaled record size).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ec_plain_case_a_full_size_session_multistripe() {
    const BIG: usize = (16 << 20) + 1;
    let bed = bed("ecp-a-full");
    let ctx = ctx();
    let body = body_of(BIG);
    let key = b"ecp-a-full";
    let req = put_req(BIG as u64, key);
    let scopes = write_scopes(&bed.pools, &ctx, CAP).unwrap();
    let w = ec_wiring(&bed, &ctx, &scopes, 0, 1, None);
    assert!(w.coded.is_some(), "harness: six pools take a stripe");
    let plan = w.coded.unwrap();
    let limits =
        ec_limits(BIG as u64, 4, &EngineLimits::DEFAULT).expect("16 MiB + 1 is coded (S4.12b A1)");
    assert_eq!(limits.record_size, (2 << 20) + 1, "the even cut");
    let mut s = PutSession::begin(
        &ctx,
        &*bed.set,
        scopes[0].1.clone(),
        &req,
        &limits,
        StagingLeaseId::from_bytes([0x41; 16]).unwrap(),
    )
    .unwrap();
    assert!(tokio::task::block_in_place(|| s.set_ec(&ctx, plan)).unwrap());
    let mut rids = EcIds(Ids(0xA1, 0));
    for w in body.chunks(1 << 20) {
        s.write(w, &mut rids).await.unwrap();
    }
    let ready = s.finish().unwrap();
    assert!(ready.ec().is_some() && ready.copies().is_none());
    let md = publish_ready(&ctx, &req, &ready).await;
    let m = ec_plain_measure(&bed, &md, key, &body).await;
    assert!(m.coded && m.descriptors == 2, "(a-full) two stripes: {m:?}");
    assert_eq!((m.data, m.parity), (8, 4), "(a-full): {m:?}");
    assert!(
        m.placements.iter().all(|p| p.len() == 1),
        "(a-full) no copies: {m:?}"
    );
    assert_eq!(m.scanned, vec![2; 6], "(a-full): {m:?}");
    assert_eq!(m.copies, 1, "(a-full) one copy of its bytes on disk: {m:?}");
    assert_eq!(m.get, "ok", "(a-full): {m:?}");
    assert!(m.lost.iter().all(|(_, got)| got == "ok"), "(a-full): {m:?}");
}

/// The XOR key of [`EcPlainXorSealer`].
const EC_PLAIN_XOR: u8 = 0x5A;

/// A stand-in for CP-011's sealer (object-io's own `XorSealer` test double): XORs the record with [`EC_PLAIN_XOR`] and
/// writes the suite 0x0202 and the three key TLVs `check_sealed` requires, so the measurement needs no KMS. The decision
/// under test (`PutSession::set_ec` refuses any session with a sealer, `put_ec.rs:105`) reads only that a sealer is set.
struct EcPlainXorSealer;

impl nv_stx_object_io::pipeline::seal::RecordSealer for EcPlainXorSealer {
    fn seal(
        &mut self,
        header: &mut nv_stx_format::record::RecordHeaderV1,
        buf: &mut [u8],
    ) -> Result<(), NvStxError> {
        use nv_stx_format::record::{
            TLV_AEAD_PARAMS, TLV_CRITICAL, TLV_IN_AAD, TLV_KEY_CONTEXT, TLV_WRAPPED_DEK, Tlv,
        };
        buf.iter_mut().for_each(|b| *b ^= EC_PLAIN_XOR);
        header.encryption_code = 0x0202;
        header.encryption_version = 1;
        header.tlvs.push(Tlv {
            typ: TLV_KEY_CONTEXT,
            flags: TLV_CRITICAL | TLV_IN_AAD,
            value: vec![0x4B; 40],
        });
        header.tlvs.push(Tlv {
            typ: TLV_AEAD_PARAMS,
            flags: TLV_CRITICAL,
            // nonce and tag (28 bytes), reserved bytes zero (SEAM-04 §3.10)
            value: [vec![0x33; 28], vec![0; 4]].concat(),
        });
        header.tlvs.push(Tlv {
            typ: TLV_WRAPPED_DEK,
            flags: TLV_CRITICAL,
            value: vec![0x77; 60],
        });
        Ok(())
    }
}

/// The pools' representation registry for [`EcPlainXorSealer`]'s records: CP-014's raw baseline and encryption 0x0202
/// v1, as `cp011::Cp011Repr` registers AES-256-GCM v1 in a `provider-cp-011` build's pool stores.
struct EcPlainSealedRepr;

impl nv_stx_format::record::ReprRegistry for EcPlainSealedRepr {
    fn accepts(&self, field: nv_stx_format::record::ReprField, code: u16, version: u16) -> bool {
        BaselineRepr.accepts(field, code, version)
            || (field == nv_stx_format::record::ReprField::Encryption
                && code == 0x0202
                && version == 1)
    }
}

/// [`bed`] whose six stores take [`EcPlainSealedRepr`] (a `provider-cp-011` build's pools take sealed records).
fn ec_plain_sealed_bed(tag: &str) -> Bed {
    bed_with_repr(tag, Arc::new(EcPlainSealedRepr))
}

/// [`bed`] whose six stores take the representation registry `repr` (S4.12b C2b-2: `cp011::Cp011Repr`, as a
/// `provider-cp-011` build's `pools::store_repr` builds them).
pub(in crate::exec) fn bed_with_repr(
    tag: &str,
    repr: Arc<dyn nv_stx_format::record::ReprRegistry + Send + Sync>,
) -> Bed {
    let Bed { roots, set, pools } = bed(tag);
    drop(set);
    let ids = Arc::new(SegIds(AtomicU64::new(1 << 32)));
    let stores = roots
        .iter()
        .zip(&pools)
        .map(|(r, p)| {
            let root = std::os::fd::OwnedFd::from(std::fs::File::open(&r.0).unwrap());
            XfsStore::new(
                root,
                XfsStoreConfig {
                    node: NodeId::from_bytes([8; 16]).unwrap(),
                    pool_id: p.id,
                    flush_profile: FlushProfile::XfsBufferedFdatasync,
                    qualification: Qualification::DevelopmentOnly,
                    provider_digest: ArtifactDigest::from_cbe([0x42; 32]),
                    record_alignment: 4096,
                    check_block_size: 4096,
                    target_size_bytes: 1 << 26,
                    first_segment_generation: 1,
                },
                Arc::clone(&ids) as Arc<dyn SegmentIdSource>,
                Arc::clone(&repr),
            )
        })
        .collect();
    let set = Arc::new(DriveSet::new(stores, DriveConfig::GENERIC).unwrap());
    for p in &pools {
        for a in &p.allocations {
            set.bind_allocation(a.id, p.id).unwrap();
        }
    }
    Bed { roots, set, pools }
}

/// [`EcPlainXorSealer`]'s opener, injected into the GET engine as storage injects CP-011's.
struct EcPlainXorOpener;

impl nv_stx_object_io::pipeline::seal::RecordOpener for EcPlainXorOpener {
    fn open(
        &self,
        _ctx: &nv_stx_types::context::RequestContext,
        _header: &nv_stx_format::record::RecordHeaderV1,
        _superseding: Option<&nv_stx_object_io::pipeline::seal::Superseding>,
        buf: &mut [u8],
    ) -> Result<(), nv_stx_object_io::pipeline::seal::OpenError> {
        buf.iter_mut().for_each(|b| *b ^= EC_PLAIN_XOR);
        Ok(())
    }
}

/// EC-PLAIN-CASE (c), sealed session, on the object-io session layer in `route_put`'s order (in a `provider-cp-011`
/// build): the encrypted bucket's sealer is built first, then `ec::limits` cuts the one-stripe body (10 MiB + 12345
/// bytes) into k records, the session is begun sealed, `set_ec` is offered the 4+2 plan and declines it (a sealed
/// session is written record by record), and (Rob q125) `set_copies` takes the copy plan. The real sealer
/// (`Cp011Sealer`) needs a live KMS (`cp011_e2e`'s nested nv-stx-kms build), so an XOR sealer and opener stand in
/// ([`EcPlainXorSealer`]). In a build without `provider-cp-011` (default, generic, dev-gate) the route refuses the PUT
/// before any byte (`ERR_FEATURE_NOT_INSTALLED`). ALLOW and GET-LOSS: the 4 sealed records are 3 copies of the same
/// ciphertext on pools 0, 1 and 2 (each sealed once), read back and opened with any 2 of them lost.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ec_plain_case_c_sealed_session() {
    use crate::exec::audit_sealer::run_tests::{ctx_for, tid};
    use nv_stx_types::context::{BucketEncryptionSummary, EncryptionSummary};
    let bed = ec_plain_sealed_bed("ecp-c-sealed");
    let enc = ctx_for(
        *ctx().scope(),
        BucketEncryptionSummary {
            id: tid(0x0E),
            mode: EncryptionSummary::encrypted(nv_stx_types::ReprTag {
                code: 0x0202,
                version: 1,
            })
            .unwrap(),
            security_domain: tid(0x0F),
        },
    );
    let body = body();
    let key = b"ecp-c-sealed";
    let req = put_req(LEN as u64, key);
    let limits = ec_limits(LEN as u64, 4, &EngineLimits::DEFAULT).unwrap();
    let scopes = write_scopes(&bed.pools, &enc, CAP).unwrap();
    let w = ec_wiring(&bed, &enc, &scopes, 0, 1, None);
    let mut s = PutSession::begin_sealed(
        &enc,
        &*bed.set,
        scopes[0].1.clone(),
        &req,
        &limits,
        StagingLeaseId::from_bytes([0x41; 16]).unwrap(),
        Box::new(EcPlainXorSealer),
    )
    .unwrap();
    assert!(
        !s.set_ec(&enc, w.coded.unwrap()).unwrap(),
        "S4.12b C1 DENY: a sealed session of a StorageFormatVersion 1 namespace is not coded"
    );
    assert!(
        s.set_copies(&enc, w.copies.unwrap()).unwrap(),
        "a sealed session under the EC layout is copied"
    );
    let mut rids = EcIds(Ids(0xC1, 0));
    for w in body.chunks(1 << 20) {
        s.write(w, &mut rids).await.unwrap();
    }
    let ready = s.finish().unwrap();
    assert!(
        ready
            .receipts()
            .iter()
            .all(|r| r.representation.encryption.code == 0x0202),
        "every record is sealed"
    );
    assert!(
        ready
            .copies()
            .unwrap()
            .extra()
            .iter()
            .flatten()
            .all(|r| r.representation.encryption.code == 0x0202),
        "every copy is sealed"
    );
    let md = publish_ready(&enc, &req, &ready).await;
    let m = ec_plain_measure_with(&bed, &md, key, &body, Some(EC_PLAIN_XOR)).await;
    assert_three_copies(&m, 4, "(c-session) sealed");
}

/// S4.12b C1: a stand-in for CP-011's sealer that binds the SEAM-04 §3.11 AAD as an AEAD does: it sets the suite 0x0202,
/// appends KEY_CONTEXT (IN_AAD, naming the record), computes the AAD of the header so far, and keeps
/// `crc32c(aad ‖ plaintext)` as the "tag" in AEAD_PARAMS; the payload is XORed with the record ID. Its opener
/// ([`AadXorOpener`]) recomputes the tag over the AAD of the header it is handed, so a rebuilt member opens only when it
/// is framed with exactly the header its seal bound (identity, lengths, codes and IN_AAD TLVs in header order).
struct AadXorSealer;

/// The tag [`AadXorSealer`] keeps: CRC32C of the header's AAD then the plaintext.
fn aad_tag(header: &nv_stx_format::record::RecordHeaderV1, plain: &[u8]) -> Option<[u8; 4]> {
    let mut aad = Vec::new();
    nv_stx_format::record::record_aad_into(header, &mut aad).ok()?;
    aad.extend_from_slice(plain);
    Some(nv_stx_format::crc32c::crc32c(&aad).to_le_bytes())
}

/// XORs `buf` with the record ID, repeated.
fn xor_with(buf: &mut [u8], id: &[u8; 16]) {
    for (i, b) in buf.iter_mut().enumerate() {
        *b ^= id[i % 16];
    }
}

impl nv_stx_object_io::pipeline::seal::RecordSealer for AadXorSealer {
    fn seal(
        &mut self,
        header: &mut nv_stx_format::record::RecordHeaderV1,
        buf: &mut [u8],
    ) -> Result<(), NvStxError> {
        use nv_stx_format::record::{
            TLV_AEAD_PARAMS, TLV_CRITICAL, TLV_IN_AAD, TLV_KEY_CONTEXT, TLV_WRAPPED_DEK, Tlv,
        };
        header.encryption_code = 0x0202;
        header.encryption_version = 1;
        header.tlvs.push(Tlv {
            typ: TLV_KEY_CONTEXT,
            flags: TLV_CRITICAL | TLV_IN_AAD,
            value: [&header.record_id[..], &header.record_id[..], &[0x4B; 8]].concat(),
        });
        let tag = aad_tag(header, buf)
            .ok_or_else(|| NvStxError::builder(nv_stx_errors::err::ERR_INTERNAL).build())?;
        xor_with(buf, &header.record_id);
        header.tlvs.push(Tlv {
            typ: TLV_AEAD_PARAMS,
            flags: TLV_CRITICAL,
            // the tag, then nonce bytes; reserved bytes 28..32 zero (SEAM-04 §3.9)
            value: [&tag[..], &[0x33; 24], &[0; 4]].concat(),
        });
        header.tlvs.push(Tlv {
            typ: TLV_WRAPPED_DEK,
            flags: TLV_CRITICAL,
            value: vec![0x77; 60],
        });
        Ok(())
    }
}

/// [`AadXorSealer`]'s opener: undoes the XOR and checks the tag over the AAD of the header it is handed; on a mismatch
/// it zeroes the buffer and refuses (`Authentication`), as an AEAD open does.
struct AadXorOpener;

impl nv_stx_object_io::pipeline::seal::RecordOpener for AadXorOpener {
    fn open(
        &self,
        _ctx: &nv_stx_types::context::RequestContext,
        header: &nv_stx_format::record::RecordHeaderV1,
        _superseding: Option<&nv_stx_object_io::pipeline::seal::Superseding>,
        buf: &mut [u8],
    ) -> Result<(), nv_stx_object_io::pipeline::seal::OpenError> {
        use nv_stx_object_io::pipeline::seal::OpenError;
        let kept = header
            .tlvs
            .iter()
            .find(|t| t.typ == nv_stx_format::record::TLV_AEAD_PARAMS)
            .and_then(|t| t.value.get(..4));
        xor_with(buf, &header.record_id);
        if kept.is_none() || kept != aad_tag(header, buf).as_ref().map(|t| &t[..]) {
            buf.fill(0);
            return Err(OpenError::Authentication);
        }
        Ok(())
    }
}

/// S4.12b C1, ALLOW (a namespace at StorageFormatVersion 2): a sealed one-stripe PUT is coded 4+2, encrypt then code:
/// the 4 data records are sealed (0x0202) and the 2 parity records raw kind 3 with the members' escrow. A GET reads the
/// same bytes healthy, and with any one or two pools lost: every lost data record is rebuilt as ciphertext, checked
/// against the descriptor, framed from a parity record's escrow and opened through the AAD-checking opener (so the
/// escrow reproduces the sealed header, its IN_AAD TLVs in header order). DENY: three pools lost (beyond m) is refused
/// with `IO_INTEGRITY_FAILURE` and no byte. (The StorageFormatVersion 1 DENY, still m + 1 sealed copies, is
/// [`ec_plain_case_c_sealed_session`].)
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn s412b_c1_a_sealed_4_2_stripe_reads_back_with_two_pools_lost_and_refuses_a_third() {
    use crate::exec::audit_sealer::run_tests::{ctx_for_format, tid};
    use nv_stx_types::context::{BucketEncryptionSummary, EncryptionSummary};
    let bed = ec_plain_sealed_bed("ec-c1-sealed");
    let enc = ctx_for_format(
        *ctx().scope(),
        BucketEncryptionSummary {
            id: tid(0x0E),
            mode: EncryptionSummary::encrypted(nv_stx_types::ReprTag {
                code: 0x0202,
                version: 1,
            })
            .unwrap(),
            security_domain: tid(0x0F),
        },
        nv_stx_format::ec_fragment::STORAGE_FORMAT_V2,
    );
    let body = body();
    let key = b"ec-c1-sealed";
    let req = put_req(LEN as u64, key);
    let limits = ec_limits(LEN as u64, 4, &EngineLimits::DEFAULT).unwrap();
    let scopes = write_scopes(&bed.pools, &enc, CAP).unwrap();
    let w = ec_wiring(&bed, &enc, &scopes, 0, 1, None);
    let mut s = PutSession::begin_sealed(
        &enc,
        &*bed.set,
        scopes[0].1.clone(),
        &req,
        &limits,
        StagingLeaseId::from_bytes([0x42; 16]).unwrap(),
        Box::new(AadXorSealer),
    )
    .unwrap();
    assert!(
        s.set_ec(&enc, w.coded.unwrap()).unwrap(),
        "a sealed session of a StorageFormatVersion 2 namespace is coded"
    );
    // S4.12b C2: a sealed stripe's descriptor is tagged (v2), so the session needs an authenticator
    assert!(s.set_descriptor_auth(Arc::new(TestDescriptorAuth)));
    let mut rids = EcIds(Ids(0xC7, 0));
    for w in body.chunks(1 << 20) {
        s.write(w, &mut rids).await.unwrap();
    }
    let ready = s.finish().unwrap();
    assert!(
        ready.ec().is_some() && ready.copies().is_none(),
        "coded, not copied"
    );
    assert!(
        ready.receipts().len() == 4
            && ready
                .receipts()
                .iter()
                .all(|r| r.representation.encryption.code == 0x0202),
        "every data record is sealed"
    );
    let md = publish_ready(&enc, &req, &ready).await;
    // the SEAM-04 owner's ruling on #2514: the one sealed stripe's group is its stored ciphertext's digest (CP-014's own
    // reads), never the body's plaintext digest
    let descriptors = md.rows_of::<StripeDescriptorBody>();
    assert_eq!(descriptors.len(), 1);
    // S4.12b C2: a sealed stripe's descriptor is v2 (tagged)
    let group = decode_stripe_descriptor_authenticated(descriptors[0].as_bytes())
        .unwrap()
        .0
        .group_sha256;
    assert_eq!(group, ciphertext_groups(&bed, &ready, 1).await[0]);
    assert_ne!(group, sha256_of(&body), "never the plaintext digest");
    // the directory: 4 sealed data entries and 2 raw parity entries, all naming the stripe
    let entries = md.rows_of::<RecordDirectoryEntry>();
    let enc_of = |e: &RecordDirectoryEntry| {
        e.representation
            .as_ref()
            .and_then(|r| r.encryption.as_ref())
            .map(|t| t.code)
    };
    let index = |e: &RecordDirectoryEntry| e.stripe.as_ref().map(|s| s.member_index);
    assert_eq!(entries.len(), 6);
    for e in &entries {
        let i = index(e).expect("every record names the stripe");
        let want = if i < 4 { 0x0202 } else { 0x0201 };
        assert_eq!(enc_of(e), Some(want), "member {i}: data sealed, parity raw");
    }
    let engine = engine(&bed, md);
    assert!(engine.set_record_opener(Arc::new(AadXorOpener)));
    reads_exact(&engine, &req, &body, &bed.pools, &[]).await;
    for lost in [
        &[0][..],
        &[3],
        &[4],
        &[0, 1],
        &[0, 4],
        &[2, 3],
        &[1, 5],
        &[4, 5],
    ] {
        reads_exact(&engine, &req, &body, &bed.pools, lost).await;
    }
    for lost in [&[0, 4, 5][..], &[0, 1, 4], &[1, 2, 3]] {
        for range in [None, Some((RS - 3000, RS + 5000))] {
            let (got, e) = read(&engine, &req, range, scopes_without(&bed.pools, lost)).await;
            refused(&format!("{lost:?} {range:?}"), &got, e);
        }
    }
}

/// The `KeyRef v1` [`KeyRefAadXorSealer`] reports for every record it seals: key `0x0D..` version 1 (SEAM-15 layout,
/// key ID at 72..88, version at 88..96).
const EC_KEY_REF: [u8; nv_stx_object_io::pipeline::seal::KEY_REF_LEN] = {
    let mut k = [0x11u8; nv_stx_object_io::pipeline::seal::KEY_REF_LEN];
    let mut i = 72;
    while i < 88 {
        k[i] = 0x0D;
        i += 1;
    }
    k[95] = 1;
    k
};

/// [`AadXorSealer`] that also names the key it sealed under, as CP-011's sealer does (`last_key_ref`).
struct KeyRefAadXorSealer;

impl nv_stx_object_io::pipeline::seal::RecordSealer for KeyRefAadXorSealer {
    fn seal(
        &mut self,
        header: &mut nv_stx_format::record::RecordHeaderV1,
        buf: &mut [u8],
    ) -> Result<(), NvStxError> {
        AadXorSealer.seal(header, buf)
    }

    fn last_key_ref(&self) -> Option<[u8; nv_stx_object_io::pipeline::seal::KEY_REF_LEN]> {
        Some(EC_KEY_REF)
    }
}

/// [`AadXorOpener`] that also checks which envelope the GET hands it: with `Some(v)`, every record must come with its
/// SupersedingEnvelope row, WRAPPED_DEK `v` under the record's own KEY_CONTEXT (a GET that ignored the rewrap's rows
/// fails); with `None`, no record may come with one.
struct RewrapCheckingOpener(Option<Vec<u8>>);

impl nv_stx_object_io::pipeline::seal::RecordOpener for RewrapCheckingOpener {
    fn open(
        &self,
        ctx: &nv_stx_types::context::RequestContext,
        header: &nv_stx_format::record::RecordHeaderV1,
        superseding: Option<&nv_stx_object_io::pipeline::seal::Superseding>,
        buf: &mut [u8],
    ) -> Result<(), nv_stx_object_io::pipeline::seal::OpenError> {
        let own_context = header
            .tlvs
            .iter()
            .find(|t| t.typ == nv_stx_format::record::TLV_KEY_CONTEXT)
            .map(|t| t.value.as_slice());
        let envelope_ok = match (&self.0, superseding) {
            (Some(v), Some(s)) => {
                s.wrapped_dek_value == *v && Some(s.key_context.as_slice()) == own_context
            }
            (None, None) => true,
            _ => false,
        };
        if !envelope_ok {
            buf.fill(0);
            return Err(nv_stx_object_io::pipeline::seal::OpenError::Authentication);
        }
        AadXorOpener.open(ctx, header, superseding, buf)
    }
}

/// S4.3 PR-B on S4.12b C1 (XO, 16 November 2026, keys): a sealed 4+2 stripe records the creation envelope's key of
/// each sealed data member, as a flat sealed PUT does, so a key-retirement census counts it. ALLOW: `PutReady` carries
/// exactly one `key_ref` per sealed data member, the directory entries of the 4 data members name it and the 2 raw
/// parity members name none; the rewrap's read side ([`GetEngine::sealed_records`]) finds all 4 data members with their
/// KEY_CONTEXT and WRAPPED_DEK; its write side ([`write_superseding`]) writes one SupersedingEnvelope row per member
/// (the KMS step between them, `RewrapEnvelopes`, is `cp011_e2e`'s); and the object then reads back exact through the
/// rows, healthy and with two pools lost (a rebuilt member opens under its row too). DENY: a GET that is handed no row
/// after the rewrap, or a row before it, is refused by the checking opener, so the reads above prove the rows are used.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn s43_a_sealed_4_2_stripe_names_its_keys_and_reads_back_after_a_rewrap() {
    use crate::exec::audit_sealer::run_tests::{ctx_for_format, tid};
    use nv_stx_metadata::authority::{MetadataScope, ScopePurpose};
    use nv_stx_metadata::records::record_directory::SupersedingEnvelope;
    use nv_stx_object_io::pipeline::rewrap::{RewrapRow, write_superseding};
    use nv_stx_types::context::{BucketEncryptionSummary, EncryptionSummary};
    let bed = ec_plain_sealed_bed("ec-s43-rewrap");
    let enc = ctx_for_format(
        *ctx().scope(),
        BucketEncryptionSummary {
            id: tid(0x0E),
            mode: EncryptionSummary::encrypted(nv_stx_types::ReprTag {
                code: 0x0202,
                version: 1,
            })
            .unwrap(),
            security_domain: tid(0x0F),
        },
        nv_stx_format::ec_fragment::STORAGE_FORMAT_V2,
    );
    let body = body();
    let key = b"ec-s43-rewrap";
    let req = put_req(LEN as u64, key);
    let limits = ec_limits(LEN as u64, 4, &EngineLimits::DEFAULT).unwrap();
    let scopes = write_scopes(&bed.pools, &enc, CAP).unwrap();
    let w = ec_wiring(&bed, &enc, &scopes, 0, 1, None);
    let mut s = PutSession::begin_sealed(
        &enc,
        &*bed.set,
        scopes[0].1.clone(),
        &req,
        &limits,
        StagingLeaseId::from_bytes([0x42; 16]).unwrap(),
        Box::new(KeyRefAadXorSealer),
    )
    .unwrap();
    assert!(s.set_ec(&enc, w.coded.unwrap()).unwrap(), "coded");
    // S4.12b C2: a sealed stripe's descriptor is tagged (v2), so the session needs an authenticator
    assert!(s.set_descriptor_auth(Arc::new(TestDescriptorAuth)));
    let mut rids = EcIds(Ids(0xC9, 0));
    for w in body.chunks(1 << 20) {
        s.write(w, &mut rids).await.unwrap();
    }
    let ready = s.finish().unwrap();
    // one key ref per sealed data member (the receipts), and only those
    let data: std::collections::BTreeSet<RecordId> =
        ready.receipts().iter().map(|r| r.record_id).collect();
    let named: std::collections::BTreeSet<RecordId> =
        ready.key_refs().iter().map(|(r, _)| *r).collect();
    assert_eq!(data.len(), 4);
    assert_eq!(named, data, "every sealed data member names its key");
    assert_eq!(ready.key_refs().len(), 4);
    assert!(ready.key_refs().iter().all(|(_, k)| *k == EC_KEY_REF));
    let md = publish_ready(&enc, &req, &ready).await;
    let entries = md.rows_of::<RecordDirectoryEntry>();
    assert_eq!(entries.len(), 6);
    for e in &entries {
        let i = e.stripe.as_ref().map(|s| s.member_index).unwrap();
        if i < 4 {
            assert_eq!(
                e.key_ref,
                EC_KEY_REF.to_vec(),
                "data member {i} names its key"
            );
        } else {
            assert!(e.key_ref.is_empty(), "parity member {i} is raw");
        }
    }
    let copy = |md: &Mem| {
        let c = Mem::default();
        *c.rows.lock().unwrap() = md.rows.lock().unwrap().clone();
        c
    };
    let get = GetRequest {
        bucket: req.bucket,
        key: req.key.clone(),
        version: VersionSelector::Current,
        range: None::<ByteRange>.into(),
    };
    // the rewrap's read side: the 4 sealed data members, each with its own envelope (no row yet)
    let before = engine(&bed, copy(&md));
    assert!(before.set_record_opener(Arc::new(RewrapCheckingOpener(None))));
    let sealed = before
        .sealed_records(&ctx(), &get, scopes_without(&bed.pools, &[]), &*bed.set)
        .await
        .unwrap();
    let found: std::collections::BTreeSet<RecordId> = sealed.iter().map(|r| r.record).collect();
    assert_eq!(found, data, "the rewrap reads every sealed data member");
    assert!(
        sealed
            .iter()
            .all(|r| !r.superseded && r.wrapped_dek_value == vec![0x77; 60])
    );
    reads_exact(&before, &req, &body, &bed.pools, &[]).await;
    // the rewrap's write side: one SupersedingEnvelope row per member under key version 2
    let new_value = vec![0x88u8; 60];
    let mut to = EC_KEY_REF;
    to[95] = 2;
    let rows: Vec<RewrapRow> = sealed
        .iter()
        .map(|r| RewrapRow {
            record: r.record,
            live_generation: r.live_generation,
            row: SupersedingEnvelope {
                key_context: r.key_context.clone(),
                wrapped_dek_value: new_value.clone(),
                key_ref: to.to_vec(),
                commit_ts: 0,
                at_ms: 1,
            },
        })
        .collect();
    let scope = MetadataScope::from_verified(&enc, ScopePurpose::ObjectIo).unwrap();
    let written = write_superseding(&md, &scope, req.bucket, &req.key, &rows, || {
        Ok(CommitId::from_bytes([0xD2; 16]).unwrap())
    })
    .await
    .unwrap();
    assert_eq!(written.written, 4);
    // the object reads back through the rows, healthy and with two pools lost
    let after = engine(&bed, copy(&md));
    assert!(after.set_record_opener(Arc::new(RewrapCheckingOpener(Some(new_value.clone())))));
    for lost in [&[][..], &[0, 1], &[2, 4], &[0, 5]] {
        reads_exact(&after, &req, &body, &bed.pools, lost).await;
    }
    let again = after
        .sealed_records(&ctx(), &get, scopes_without(&bed.pools, &[]), &*bed.set)
        .await
        .unwrap();
    assert!(
        again
            .iter()
            .all(|r| r.superseded && r.wrapped_dek_value == new_value)
    );
    // DENY: the pre-rewrap opener refuses the rows, so the reads above used them
    let stale = engine(&bed, copy(&md));
    assert!(stale.set_record_opener(Arc::new(RewrapCheckingOpener(None))));
    let (got, e) = read(&stale, &req, None, scopes_without(&bed.pools, &[])).await;
    assert!(got.is_empty(), "{} bytes handed out", got.len());
    let e = e.expect("the pre-rewrap opener refuses a record handed its row");
    assert!(matches!(e, GetError::Integrity(Integrity::Sealed)), "{e:?}");
    assert_eq!(
        e.into_error().code(),
        nv_stx_errors::io::IO_INTEGRITY_FAILURE
    );
}

/// S4.12b C1 on A1's multi-stripe cut, ALLOW: a sealed 16 MiB + 1 PUT of a StorageFormatVersion 2 namespace is 2 sealed
/// 4+2 stripes (A1's oracle: placement, 1.5x, each stripe's own descriptor and plaintext group digest), each stripe's
/// parity escrowing its own 4 members; a GET through the AAD-checking opener reads it whole, across the stripe boundary
/// and with every pair of pools lost. DENY: three pools lost releases nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn s412b_c1_a_sealed_two_stripe_put_reads_with_every_pair_of_pools_lost() {
    use crate::exec::audit_sealer::run_tests::{ctx_for_format, tid};
    use nv_stx_types::context::{BucketEncryptionSummary, EncryptionSummary};
    let bed = ec_plain_sealed_bed("ec-c1-2s");
    let enc = ctx_for_format(
        *ctx().scope(),
        BucketEncryptionSummary {
            id: tid(0x0E),
            mode: EncryptionSummary::encrypted(nv_stx_types::ReprTag {
                code: 0x0202,
                version: 1,
            })
            .unwrap(),
            security_domain: tid(0x0F),
        },
        nv_stx_format::ec_fragment::STORAGE_FORMAT_V2,
    );
    let body = body_of((16 << 20) + 1);
    let req = put_req(body.len() as u64, b"ec-c1-2s");
    let limits = ec_limits(req.len, 4, &EngineLimits::DEFAULT).unwrap();
    let scopes = write_scopes(&bed.pools, &enc, CAP).unwrap();
    let mut s = PutSession::begin_sealed(
        &enc,
        &*bed.set,
        scopes[0].1.clone(),
        &req,
        &limits,
        StagingLeaseId::from_bytes([0x43; 16]).unwrap(),
        Box::new(AadXorSealer),
    )
    .unwrap();
    assert!(tokio::task::block_in_place(|| s.set_ec(&enc, ec_plan_of(&bed, &enc))).unwrap());
    assert!(s.set_descriptor_auth(Arc::new(TestDescriptorAuth)));
    let ready = feed(s, &body, 0xC2).await;
    assert!(
        ready
            .receipts()
            .iter()
            .all(|r| r.representation.encryption.code == 0x0202),
        "every data record is sealed"
    );
    let md = publish_ready(&enc, &req, &ready).await;
    assert_striped(
        &bed,
        &md,
        &ready,
        &body,
        2,
        Some(&ciphertext_groups(&bed, &ready, 2).await),
    )
    .await;
    let rs = body.len().div_ceil(8);
    let engine = engine(&bed, md);
    assert!(engine.set_record_opener(Arc::new(AadXorOpener)));
    let edge = 4 * rs;
    for range in [None, Some((edge - 4321, edge + 5000))] {
        let (got, e) = read(&engine, &req, range, scopes_without(&bed.pools, &[])).await;
        let want = range.map_or(&body[..], |(a, b)| &body[a..b]);
        assert!(e.is_none() && got == want, "{range:?}: {e:?}");
    }
    for a in 0..6 {
        for b in a + 1..6 {
            let (got, e) = read(&engine, &req, None, scopes_without(&bed.pools, &[a, b])).await;
            assert!(
                e.is_none() && got == body,
                "pools {a} and {b} lost: {e:?}, {} bytes",
                got.len()
            );
        }
    }
    let (got, e) = read(&engine, &req, None, scopes_without(&bed.pools, &[0, 1, 4])).await;
    refused("[0, 1, 4]", &got, e);
}

/// A whole-object PUT of `body` at `key` written as 3 copies (Rob q125: `exec::ec::copy_plan` from home pool 0, so on
/// pools 0, 1 and 2) at `record_size`, published into `md` beside the PUTs before it, at generation
/// `[generation; 16]`, with record, lease, commit and event IDs tagged `tag`. Returns the request and its record IDs
/// (the oracle: its own receipts).
async fn put_copied_into(
    bed: &Bed,
    md: &Mem,
    key: &[u8],
    body: &[u8],
    record_size: u64,
    tag: u8,
    generation: u8,
) -> (PutRequest, Vec<RecordId>) {
    let ctx = ctx();
    let scopes = write_scopes(&bed.pools, &ctx, CAP).unwrap();
    let mut req = put_req(body.len() as u64, key);
    req.generation = InternalGenerationId::from_bytes([generation; 16]).unwrap();
    let mut s = PutSession::begin(
        &ctx,
        &*bed.set,
        scopes[0].1.clone(),
        &req,
        &EngineLimits {
            record_size,
            ..EngineLimits::DEFAULT
        },
        StagingLeaseId::from_bytes(id16(0x41, tag)).unwrap(),
    )
    .unwrap();
    let plan = crate::exec::ec::copy_plan(2, &*bed.set, &scopes, 0).unwrap();
    assert!(s.set_copies(&ctx, plan).unwrap());
    let mut rids = EcIds(Ids(tag, 0));
    for w in body.chunks(1 << 20) {
        s.write(w, &mut rids).await.unwrap();
    }
    let ready = s.finish().unwrap();
    let records: Vec<RecordId> = ready.receipts().iter().map(|r| r.record_id).collect();
    let sha = *ready.sha256().expect("whole digest");
    let commit = CommitId::from_bytes(id16(0x61, tag)).unwrap();
    let verdict = ready
        .verdict(commit, [0x5A; 16], body.len() as u64, &sha)
        .unwrap();
    publish(
        md,
        &PublishRequest {
            commit_id: commit,
            manifest_id: ManifestId::from_bytes(id16(0x71, tag)).unwrap(),
            receipts: ready.receipts(),
            key_refs: &[],
            inline: ready.inline(),
            etag: b"\"e\"".to_vec(),
            committed_at_ns: i64::from(tag),
            audit_event_id: AuditEventId::from_bytes(id16(0xA3, tag)).unwrap(),
            outbox_event_id: OutboxEventId::from_bytes(id16(0x22, tag)).unwrap(),
            handoff_event_id: OutboxEventId::from_bytes(id16(0x23, tag)).unwrap(),
            staged_event_id: Some(OutboxEventId::from_bytes(id16(0x24, tag)).unwrap()),
            copies: ready.copies(),
            ..publish_request_default(&ctx, &req, &verdict)
        },
    )
    .await
    .unwrap();
    (req, records)
}

/// Each of `records` is on exactly the pools `on` by CP-014's scan, and on no other.
fn on_exactly(pools: &[Vec<RecordId>], records: &[RecordId], on: &[usize], what: &str) {
    for r in records {
        let holders: Vec<usize> = (0..pools.len()).filter(|i| pools[*i].contains(r)).collect();
        assert_eq!(holders, on, "{what}: the pools holding {r:?}");
    }
}

/// Rob q125 DELETE: a copied object leaves no copy behind. ALLOW: a 2-record object written as 3 copies (pools 0, 1, 2)
/// is deleted through the exec DELETE arm's commit (`serve::delete_commit`), then the product reclaimer's passes, each
/// pool swept under its own scopes: every copy of both records is gone from all three pools by CP-014's own scan (the
/// row is retired once and every pool's segment holding a copy is unlinked). PRESERVE, in the same passes: a live
/// copied object keeps all three copies of its records and reads back exact, and with any 2 of its pools lost.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn q125_deleting_a_copied_object_frees_every_copy_and_keeps_a_live_ones() {
    use crate::exec::audit_sealer::AuditSealer;
    use crate::exec::reclaim::Reclaimer;
    use nv_stx_object_io::pipeline::delete::DeleteRequest;
    let bed = bed_sized("q125-del", M3_SEGMENT);
    let md = Mem::default();
    seed_unversioned_bucket(&md);
    // two records of 1.25 MiB, written as one batch: each object's batch fills its own 3 MiB segment on each pool, so
    // the deleted object's segments hold nothing live
    let gone_body = body_of(5 << 19);
    let rs = 5 << 18;
    let live_body: Vec<u8> = gone_body.iter().rev().copied().collect();
    let (gone_req, deleted) =
        put_copied_into(&bed, &md, b"q125-gone", &gone_body, rs, 0xE5, 0x31).await;
    let (live_req, live) =
        put_copied_into(&bed, &md, b"q125-live", &live_body, rs, 0xE6, 0x32).await;
    assert_eq!(
        (deleted.len(), live.len()),
        (2, 2),
        "harness: 2 records each"
    );
    let before = on_pools(&bed).await;
    on_exactly(
        &before,
        &deleted,
        &[0, 1, 2],
        "harness: the object to delete",
    );
    on_exactly(&before, &live, &[0, 1, 2], "harness: the live object");
    let reclaim = Reclaimer::new(Duration::ZERO, crate::stamp::tests::ANY);
    let sealer = AuditSealer::new([1; 16], None, None, crate::stamp::tests::ANY);
    let c = ctx();
    tokio::task::block_in_place(|| {
        super::super::delete_commit(
            &md,
            &tokio::runtime::Handle::current(),
            None,
            &reclaim,
            &sealer,
            CAP,
            &DeleteRequest {
                bypass_governance: false,
                ctx: &c,
                bucket: gone_req.bucket,
                key: &gone_req.key,
                generation: gone_req.generation,
                commit_id: CommitId::from_bytes(id16(0x65, 0xD5)).unwrap(),
                handoff_event_id: OutboxEventId::from_bytes(id16(0x66, 0xD5)).unwrap(),
                now_ns: 0,
                removed_event_id: None,
                versioning: None,
                marker_generation: None,
                withdraw: &[],
                withdraw_ids: &[],
                withdraw_chunks: &[],
                metered: false,
                metering_event_id: None,
            },
        )
    })
    .expect("the DELETE commits");
    let unlinked = Box::pin(reclaim_passes(&bed, &md, &reclaim)).await;
    let after = on_pools(&bed).await;
    on_exactly(&after, &deleted, &[], "a deleted copied object");
    on_exactly(&after, &live, &[0, 1, 2], "a live copied object");
    assert_eq!(
        unlinked, 3,
        "the segment of its 2 records on each of its 3 pools, and no other, was unlinked"
    );
    let engine = engine(&bed, md);
    reads_back(
        &bed,
        &engine,
        &live_req,
        &live_body,
        "the live copied object",
    )
    .await;
    for lost in [[0, 1], [0, 2], [1, 2]] {
        let (got, e) = read(&engine, &live_req, None, scopes_without(&bed.pools, &lost)).await;
        assert!(e.is_none() && got == live_body, "lost {lost:?}: {e:?}");
    }
    let (got, e) = read(&engine, &gone_req, None, scopes_without(&bed.pools, &[])).await;
    assert!(got.is_empty() && e.is_some(), "the deleted object is gone");
}

/// Rob q125 GET failover on a checksum failure. ALLOW: a one-record object written as 3 copies (pools 0, 1, 2) whose
/// first copy is corrupt on disk (one flipped byte) reads back exact from the next copy, whole and by a range; with the
/// first two corrupt, from the third. DENY: with all three corrupt it is refused with the last copy's
/// answer, CP-014's `PF_CHECKSUM_MISMATCH` (a corrupt one-copy record's answer today), and no byte of it is released.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn q125_a_corrupt_copy_fails_over_to_the_next_and_three_corrupt_release_nothing() {
    let bed = bed("q125-rot");
    let md = Mem::default();
    seed_unversioned_bucket(&md);
    let body = body_of((2 << 20) + 777);
    let (req, records) = put_copied_into(&bed, &md, b"q125-rot", &body, 4 << 20, 0xE7, 0x33).await;
    assert_eq!(records.len(), 1, "harness: one record");
    let engine = engine(&bed, md);
    let at = 65536 + 100;
    for (n, root) in bed.roots.iter().take(3).enumerate() {
        let (got, e) = read(&engine, &req, None, scopes_without(&bed.pools, &[])).await;
        assert!(e.is_none() && got == body, "{n} copies corrupt: {e:?}");
        let (got, e) = read(
            &engine,
            &req,
            Some((at, at + 4096)),
            scopes_without(&bed.pools, &[]),
        )
        .await;
        assert!(
            e.is_none() && got == body[at..at + 4096],
            "{n} copies corrupt, a range: {e:?}"
        );
        corrupt(root);
    }
    // the last copy's answer, as a corrupt one-copy record's today: CP-014's own block check refuses it
    let (got, e) = read(&engine, &req, None, scopes_without(&bed.pools, &[])).await;
    assert!(got.is_empty(), "{} bytes released", got.len());
    let e = e.expect("all three copies corrupt: refused");
    assert!(matches!(e, GetError::Store(_)), "{e:?}");
    assert_eq!(
        e.into_error().code(),
        nv_stx_errors::pf::PF_CHECKSUM_MISMATCH
    );
}

// ---- S4.12b A1 + A3: a body of several 4+2 stripes within one page (at most 16 records, 64 MiB at 4 MiB) ----

/// A1: the 4+2 PUT of `body` at `key` on `bed` (home pool 0; member `i` of every stripe on pool `i`), its records cut
/// by `ec_limits`' even cut, through the storage EC plan and the test coder; published into a fresh [`Mem`].
async fn put_striped(
    bed: &Bed,
    key: &[u8],
    body: &[u8],
    tag: u8,
) -> (Mem, PutRequest, nv_stx_object_io::pipeline::put::PutReady) {
    put_coded(bed, key, body, tag, 4, &EngineLimits::DEFAULT).await
}

/// [`put_striped`] under the layout `k + (pools - k)` with engine `limits` before the cut (S4.12b A2: 5+2 on seven
/// pools at a scaled record size). A body over one page takes the stream lane at `begin` and, once coded, writes
/// nothing on its stream.
async fn put_coded(
    bed: &Bed,
    key: &[u8],
    body: &[u8],
    tag: u8,
    k: u8,
    limits: &EngineLimits,
) -> (Mem, PutRequest, nv_stx_object_io::pipeline::put::PutReady) {
    let ctx = ctx();
    let req = put_req(body.len() as u64, key);
    let limits = ec_limits(req.len, k, limits).unwrap();
    let scopes = write_scopes(&bed.pools, &ctx, CAP).unwrap();
    let mut s = PutSession::begin(
        &ctx,
        &*bed.set,
        scopes[0].1.clone(),
        &req,
        &limits,
        StagingLeaseId::from_bytes([0x41; 16]).unwrap(),
    )
    .unwrap();
    let over_one_page = s.planned() > 16;
    assert_eq!(
        s.stream().is_some(),
        over_one_page,
        "harness: the stream lane"
    );
    let layout = format!("{k}+{}", bed.pools.len() - usize::from(k));
    assert!(
        tokio::task::block_in_place(|| s.set_ec(&ctx, ec_plan_with(bed, &ctx, &layout))).unwrap()
    );
    assert!(
        s.stream().is_none(),
        "a coded PUT writes nothing on a stream"
    );
    let ready = feed(s, body, tag).await;
    let md = publish_ready(&ctx, &req, &ready).await;
    (md, req, ready)
}

/// SHA-256 of `b` (the test's own digest, from the body it sent: independent of the session's hashers).
fn sha256_of(b: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    out.copy_from_slice(aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, b).as_ref());
    out
}

/// S4.12b C1's oracle for a sealed body's group digests: per stripe, the SHA-256 of its 4 data records' bytes as
/// CP-014 stored them (read back through the drive set under a READ scope, so the ciphertext, unpadded), in member order.
async fn ciphertext_groups(
    bed: &Bed,
    ready: &nv_stx_object_io::pipeline::put::PutReady,
    stripes: usize,
) -> Vec<[u8; 32]> {
    let ctx = ctx();
    let mut out = Vec::with_capacity(stripes);
    for j in 0..stripes {
        let mut group = Vec::new();
        for r in &ready.receipts()[j * 4..j * 4 + 4] {
            let pool = bed
                .pools
                .iter()
                .find(|p| p.id.as_slice() == r.locator.pool_id.as_slice())
                .expect("a receipt names one of the bed's pools");
            let mut buf = vec![0u8; usize::try_from(r.stored_length).unwrap()];
            let rec = nv_stx_encoded_store::store::EncodedStore::read_record(
                &*bed.set,
                &store_scope_only(pool, &ctx),
                nv_stx_encoded_store::store::ReadRequest {
                    record_id: r.record_id,
                    security_domain: r.security_domain,
                    locator: r.locator,
                    range: None,
                },
                &mut buf,
            )
            .await
            .unwrap();
            assert_ne!(rec.header.encryption_code, 0x0201, "a sealed member");
            group.extend_from_slice(rec.payload);
        }
        out.push(sha256_of(&group));
    }
    out
}

/// A1's oracle for a body of `stripes` 4+2 stripes, each from its own source: the even cut's record size; the
/// receipts (data record `i` on pool `i mod 4`) and each stripe's rows (parity on pools 4 and 5; a descriptor of k 4,
/// m 2, its own 4 data records then its parity, its data length, and its `group_sha256` zero for a raw stripe of
/// several (R-F, XO ruling of 17 November 2026, option (d)), the sealed oracle's digest otherwise, never the whole
/// object's); no copies; CP-014's own scan (each of the 6 pools holds exactly one
/// member of every stripe: `stripes` records); bytes stored 1.5x the body by the receipts and in [1.5, 1.6) on disk; the
/// published rows (`stripes` StripeDescriptor rows, each verbatim; every entry one placement and named by its stripe;
/// member `i` of each stripe placed on pool `i`, so 6 distinct pools per stripe).
async fn assert_striped(
    bed: &Bed,
    md: &Mem,
    ready: &nv_stx_object_io::pipeline::put::PutReady,
    body: &[u8],
    stripes: usize,
    sealed_groups: Option<&[[u8; 32]]>,
) {
    assert_stripes(
        bed,
        md,
        ready,
        body,
        stripes,
        4,
        &EngineLimits::DEFAULT,
        sealed_groups,
    )
    .await;
}

/// [`assert_striped`] for a layout `k + m` with `m` = the bed's pools beyond `k` (data record `i` on pool `i mod k`,
/// parity `i` on pool `k + i`), cut from engine `limits`; bytes stored `(k + m) / k` of the body by the receipts and by
/// the non-zero bytes on disk (and, at the product's record size, by the files' lengths as A1 measured).
#[allow(clippy::too_many_arguments)]
async fn assert_stripes(
    bed: &Bed,
    md: &Mem,
    ready: &nv_stx_object_io::pipeline::put::PutReady,
    body: &[u8],
    stripes: usize,
    k8: u8,
    limits: &EngineLimits,
    sealed_groups: Option<&[[u8; 32]]>,
) {
    let k = usize::from(k8);
    let n = bed.pools.len();
    let m = n - k;
    let len = body.len();
    let rs = usize::try_from(ec_limits(len as u64, k8, limits).unwrap().record_size).unwrap();
    assert_eq!(len.div_ceil(rs), stripes * k, "the even cut: n x k records");
    assert!(ready.copies().is_none(), "never copied");
    let pool = |i: usize| [0x90 + u8::try_from(i).unwrap(); 16];
    assert_eq!(ready.receipts().len(), stripes * k);
    for (i, r) in ready.receipts().iter().enumerate() {
        assert_eq!(r.locator.pool_id, pool(i % k), "data record {i}");
    }
    let rows = ready.ec().expect("acknowledged with its stripes");
    assert_eq!(rows.stripes().len(), stripes);
    let whole = sha256_of(body);
    assert_eq!(*ready.sha256().expect("whole digest"), whole);
    let mut stored = 0usize;
    for (j, s) in rows.stripes().iter().enumerate() {
        assert_eq!(
            s.parity()
                .iter()
                .map(|r| r.locator.pool_id)
                .collect::<Vec<_>>(),
            (k..n).map(pool).collect::<Vec<_>>(),
            "stripe {j}'s parity"
        );
        // S4.12b C2: v1 for a raw stripe, v2 (tagged) for a sealed one
        let d = decode_stripe_descriptor_authenticated(s.descriptor())
            .unwrap()
            .0;
        assert_eq!(
            (
                d.coding_scheme,
                usize::from(d.k),
                usize::from(d.m),
                d.members.len()
            ),
            (CODING_SCHEME_SOFTWARE_CAUCHY_PROVISIONAL, k, m, n),
            "stripe {j}"
        );
        assert_eq!(d.stripe_id, *s.stripe_id().as_bytes(), "stripe {j}");
        assert_eq!(d.fragment_length, rs as u64, "stripe {j}");
        let (a, b) = (j * k * rs, ((j + 1) * k * rs).min(len));
        assert_eq!(d.stripe_data_length, (b - a) as u64, "stripe {j}");
        // the group is this stripe's data (owner ruling 1(c)), by the test's own digest of its slice; S4.12b C1: a sealed
        // stripe's is of its stored ciphertext (the caller's, from CP-014's own reads), never the plaintext slice's
        match sealed_groups {
            // R-F (operator q44; XO ruling of 17 November 2026, option (d)): a raw stripe of several has no group digest
            // (zero), so the PUT hashes its bytes once; a raw one-stripe body's group is its whole digest
            None if stripes > 1 => {
                assert_eq!(d.group_sha256, [0u8; 32], "stripe {j}: no group digest")
            }
            None => assert_eq!(
                d.group_sha256,
                sha256_of(&body[a..b]),
                "stripe {j}'s group digest"
            ),
            Some(g) => {
                assert_eq!(d.group_sha256, g[j], "stripe {j}'s ciphertext group digest");
                assert_ne!(
                    d.group_sha256,
                    sha256_of(&body[a..b]),
                    "stripe {j}: never the plaintext digest"
                );
            }
        }
        if stripes > 1 {
            assert_ne!(
                d.group_sha256, whole,
                "stripe {j}: never the whole object's"
            );
        }
        let members: Vec<RecordId> = ready.receipts()[j * k..j * k + k]
            .iter()
            .chain(s.parity())
            .map(|r| r.record_id)
            .collect();
        for (i, (mm, id)) in d.members.iter().zip(&members).enumerate() {
            assert_eq!(mm.record_id, *id.as_bytes(), "stripe {j} member {i}");
        }
        stored += s
            .parity()
            .iter()
            .map(|r| r.stored_length as usize)
            .sum::<usize>();
    }
    stored += ready
        .receipts()
        .iter()
        .map(|r| r.stored_length as usize)
        .sum::<usize>();
    assert_eq!(
        stored,
        len + stripes * m * rs,
        "data plus m parity per stripe"
    );
    let want = n as f64 / k as f64;
    let ratio = stored as f64 / len as f64;
    assert!(
        (want..want + 0.1).contains(&ratio),
        "receipts: {ratio} x the body"
    );
    // A1's file-length oracle, at the product's record size (a small body's ratio is dominated by CP-014's zero-ahead
    // tail, zeros the lane writes past its last record: 6.2 MiB per pool for the 10 MiB 5+2 case)
    if limits.record_size == EngineLimits::DEFAULT.record_size {
        let disk: u64 = bed.roots.iter().map(|r| walk(&r.0)).sum();
        let ratio = disk as f64 / len as f64;
        assert!(
            (want..want + 0.1).contains(&ratio),
            "on disk: {ratio} x the body"
        );
    }
    // S4.12b A2, at any record size: the non-zero bytes on disk (the pseudo-random body and its parity, plus record
    // framing; padding and zero-ahead tails are zeros) are (k + m) / k of the body, less its own zero bytes (1 in 256)
    let nonzero: u64 = bed.roots.iter().map(|r| nonzero_bytes(&r.0)).sum();
    let ratio = nonzero as f64 / len as f64;
    assert!(
        (want * 0.99..want + 0.1).contains(&ratio),
        "non-zero bytes on disk: {ratio} x the body"
    );
    // CP-014's own scan: every pool holds one member of each stripe, and the members are where the receipts say
    let scanned = on_pools(bed).await;
    for (p, held) in scanned.iter().enumerate() {
        assert_eq!(held.len(), stripes, "pool {p}: one member per stripe");
    }
    for (i, r) in ready.receipts().iter().enumerate() {
        assert!(scanned[i % k].contains(&r.record_id), "data record {i}");
    }
    for s in rows.stripes() {
        for (i, p) in s.parity().iter().enumerate() {
            assert!(scanned[k + i].contains(&p.record_id));
        }
    }
    // the published rows
    let descriptors = md.rows_of::<StripeDescriptorBody>();
    assert_eq!(descriptors.len(), stripes, "one 0x25 row per stripe");
    for s in rows.stripes() {
        assert!(
            descriptors.iter().any(|d| d.as_bytes() == s.descriptor()),
            "each descriptor verbatim"
        );
    }
    let entries = md.rows_of::<RecordDirectoryEntry>();
    assert_eq!(
        entries.len(),
        stripes * n,
        "k data and m parity entries per stripe"
    );
    for s in rows.stripes() {
        let mut on: Vec<(u32, Vec<u8>)> = entries
            .iter()
            .filter(|e| {
                e.stripe
                    .as_ref()
                    .expect("every entry names its stripe")
                    .stripe_id
                    == s.stripe_id().as_bytes().to_vec()
            })
            .map(|e| {
                assert_eq!(e.placements.len(), 1, "one placement: no copies");
                (
                    e.stripe.as_ref().unwrap().member_index,
                    e.placements[0].pool_id.clone(),
                )
            })
            .collect();
        on.sort_unstable();
        assert_eq!(
            on,
            (0..n)
                .map(|i| (u32::try_from(i).unwrap(), pool(i).to_vec()))
                .collect::<Vec<_>>(),
            "member i on pool i: k + m distinct pools"
        );
    }
}

/// The non-zero bytes of every file under `dir`.
fn nonzero_bytes(dir: &std::path::Path) -> u64 {
    std::fs::read_dir(dir)
        .unwrap()
        .flatten()
        .map(|e| {
            if e.metadata().unwrap().is_dir() {
                nonzero_bytes(&e.path())
            } else {
                std::fs::read(e.path())
                    .unwrap()
                    .iter()
                    .filter(|b| **b != 0)
                    .count() as u64
            }
        })
        .sum()
}

/// A1 GET oracle: the whole object reads back exact; a range across each stripe boundary reads back exact; and with
/// every pair of the six pools lost (15 pairs: each stripe loses the same two members) the whole object reads back
/// exact, rebuilt stripe by stripe.
async fn reads_striped(bed: &Bed, md: Mem, req: &PutRequest, body: &[u8], stripes: usize) {
    reads_stripes(bed, md, req, body, stripes, 4).await;
}

/// [`reads_striped`] for stripes of `k` data records, with every pair of the bed's pools lost.
async fn reads_stripes(
    bed: &Bed,
    md: Mem,
    req: &PutRequest,
    body: &[u8],
    stripes: usize,
    k: usize,
) {
    let len = body.len();
    let rs = len.div_ceil(stripes * k);
    let n = bed.pools.len();
    let engine = engine(bed, md);
    let (got, e) = read(&engine, req, None, scopes_without(&bed.pools, &[])).await;
    assert!(e.is_none() && got == body, "whole: {e:?}");
    for j in 1..stripes {
        let edge = j * k * rs;
        let range = (edge - 4321, edge + 5000);
        let (got, e) = read(&engine, req, Some(range), scopes_without(&bed.pools, &[])).await;
        assert!(
            e.is_none() && got == body[range.0..range.1],
            "across stripe boundary {j}: {e:?}"
        );
    }
    for a in 0..n {
        for b in a + 1..n {
            let (got, e) = read(&engine, req, None, scopes_without(&bed.pools, &[a, b])).await;
            assert!(
                e.is_none() && got == body,
                "pools {a} and {b} lost: {e:?}, {} bytes",
                got.len()
            );
        }
    }
}

/// S4.12b A1 ALLOW (review M-1's shape): 16 MiB + 1 at 4+2 on six pools is 2 stripes of the even cut (8 records of
/// 2 MiB + 1, the last 2 MiB - 6), each stripe's 6 members on 6 distinct pools, no copies, 1.5x bytes, each stripe its
/// own descriptor row (raw: no group digest, R-F); GET whole, across the stripe boundary and with every pair of pools lost exact.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn s412b_a1_16_mib_plus_1_is_two_4_2_stripes_and_reads_with_every_pair_of_pools_lost() {
    let bed = bed("s412b-a1-16m1");
    let body = body_of((16 << 20) + 1);
    let (md, req, ready) = put_striped(&bed, b"s412b-a1-16m1", &body, 0xB1).await;
    assert_striped(&bed, &md, &ready, &body, 2, None).await;
    reads_striped(&bed, md, &req, &body, 2).await;
}

/// R-F (operator q44, one SHA-256 per PUT byte; XO ruling of 17 November 2026, option (d)): a raw body of two 4+2
/// stripes publishes with no group digest (zero, [`assert_striped`]), and its integrity still rests on its members' own
/// CRCs. ALLOW: one pool's members corrupt on disk (a byte flipped in every segment file there, so one member of EACH
/// stripe) are caught by their CRC and rebuilt: the GET is exact. DENY: with two more pools corrupt the same way, every
/// stripe has three losses and the GET is refused, no byte of a corrupt member released.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rf_raw_stripes_without_a_group_digest_still_catch_a_corrupt_member_by_its_crc() {
    use std::os::unix::fs::FileExt;
    fn flip_every_segment(root: &Root) {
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
        assert!(!segs.is_empty(), "{}: no segment file", root.0.display());
        for s in segs {
            let f = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(&s)
                .unwrap();
            // inside each of the file's records' payloads: the first record's, then every MiB after it
            let len = f.metadata().unwrap().len();
            let mut at = 4096 + 65536;
            while at < len {
                let mut b = [0u8; 1];
                f.read_exact_at(&mut b, at).unwrap();
                f.write_all_at(&[b[0] ^ 0x5A], at).unwrap();
                at += 1 << 20;
            }
            f.sync_all().unwrap();
        }
    }
    let bed = bed("rf-raw-crc");
    let body = body_of((16 << 20) + 1);
    let (md, req, ready) = put_striped(&bed, b"rf-raw-crc", &body, 0xF1).await;
    assert_striped(&bed, &md, &ready, &body, 2, None).await;
    let engine = engine(&bed, md);
    reads_exact(&engine, &req, &body, &bed.pools, &[]).await;
    flip_every_segment(&bed.roots[1]);
    reads_exact(&engine, &req, &body, &bed.pools, &[]).await;
    // record 0's member corrupt too: three losses of stripe 0, refused before its first byte
    flip_every_segment(&bed.roots[0]);
    flip_every_segment(&bed.roots[4]);
    let (got, e) = read(&engine, &req, None, scopes_without(&bed.pools, &[])).await;
    refused("corrupt [0, 1, 4] in both stripes", &got, e);
}

/// S4.12b A1 ALLOW: 64 MiB at 4+2 on six pools is 4 stripes of 4 MiB records: 16 data and 8 parity records, 4 per pool
/// by CP-014's scan, no copies, 1.5x bytes, 4 descriptor rows (raw: no group digest, R-F); GET whole, across each
/// stripe boundary and with every pair of pools lost exact.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn s412b_a1_64_mib_is_four_4_2_stripes_and_reads_with_every_pair_of_pools_lost() {
    let bed = bed("s412b-a1-64m");
    let body = body_of(64 << 20);
    let (md, req, ready) = put_striped(&bed, b"s412b-a1-64m", &body, 0xB2).await;
    assert_eq!(
        (
            ready.receipts().len(),
            ready
                .ec()
                .unwrap()
                .stripes()
                .iter()
                .map(|s| s.parity().len())
                .sum::<usize>()
        ),
        (16, 8),
        "16 data and 8 parity records"
    );
    assert_striped(&bed, &md, &ready, &body, 4, None).await;
    reads_striped(&bed, md, &req, &body, 4).await;
}

/// A drive set that fails every write job to `pool` after its first `after` (as a pool whose `fdatasync` fails does:
/// `PF_FLUSH_FAILED`, the payloads handed back, no receipt); every other job goes to the real drive set.
struct FailAfter {
    inner: Arc<DriveSet<XfsStore>>,
    pool: DriveId,
    after: usize,
    seen: AtomicUsize,
}

impl nv_stx_object_io::pipeline::drive_io::DriveIo for FailAfter {
    fn pools(&self) -> &[DriveId] {
        nv_stx_object_io::pipeline::drive_io::DriveIo::pools(&*self.inner)
    }

    fn write(
        &self,
        pool: DriveId,
        job: nv_stx_object_io::pipeline::drive_io::WriteJob,
    ) -> impl core::future::Future<Output = nv_stx_object_io::pipeline::drive_io::WriteDone> + Send
    {
        let fail = pool == self.pool && self.seen.fetch_add(1, Ordering::SeqCst) >= self.after;
        async move {
            if fail {
                return nv_stx_object_io::pipeline::drive_io::WriteDone {
                    receipts: Err(NvStxError::builder(nv_stx_errors::pf::PF_FLUSH_FAILED).build()),
                    payloads: job.records.into_iter().map(|r| r.payload).collect(),
                };
            }
            nv_stx_object_io::pipeline::drive_io::DriveIo::write(&*self.inner, pool, job).await
        }
    }
}

/// S4.12b A1 DENY (SEAM-05 INV-IO-01): a 2-stripe body (16 MiB + 1) whose second stripe's parity write on pool 5
/// fails: the write that cuts that stripe fails with the store's error, the session takes no more bytes and finishes
/// nothing, so no `PutReady` exists and nothing can be published; the first stripe's records on disk are orphans for the
/// reclaimer. PRESERVE: the same body with every write succeeding is coded (the ALLOW above).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn s412b_a1_deny_a_failed_parity_write_fails_the_put_and_publishes_nothing() {
    let bed = bed("s412b-a1-parity");
    let ctx = ctx();
    let body = body_of((16 << 20) + 1);
    let req = put_req(body.len() as u64, b"s412b-a1-parity");
    let limits = ec_limits(req.len, 4, &EngineLimits::DEFAULT).unwrap();
    let scopes = write_scopes(&bed.pools, &ctx, CAP).unwrap();
    let fail = FailAfter {
        inner: Arc::clone(&bed.set),
        pool: [0x95; 16],
        after: 1,
        seen: AtomicUsize::new(0),
    };
    let layout = crate::ec::parse_layout("4+2", true, bed.pools.len()).unwrap();
    let setup = crate::ec::setup(Some(layout), Some(crate::ec::tests::test_coder()))
        .unwrap()
        .unwrap();
    let plan = crate::exec::ec::plan(&setup, &fail, &scopes, 0, 1).unwrap();
    let mut s = PutSession::begin(
        &ctx,
        &*bed.set,
        scopes[0].1.clone(),
        &req,
        &limits,
        StagingLeaseId::from_bytes([0x41; 16]).unwrap(),
    )
    .unwrap();
    assert!(tokio::task::block_in_place(|| s.set_ec(&ctx, plan)).unwrap());
    let mut ids = EcIds(Ids(0xB3, 0));
    let mut failed = None;
    for (n, w) in body.chunks(1 << 20).enumerate() {
        if let Err(e) = s.write(w, &mut ids).await {
            failed = Some((n, e));
            break;
        }
    }
    let (n, e) = failed.expect("the second stripe's parity write fails the PUT");
    assert_eq!(e.code(), nv_stx_errors::pf::PF_FLUSH_FAILED);
    assert!(
        n >= 8,
        "the first stripe (8 MiB + 4) was written first: window {n}"
    );
    assert!(
        s.write(&body[..1], &mut ids).await.is_err(),
        "no byte after the failure"
    );
    assert!(s.finish().is_err(), "no PutReady, so nothing is published");
    // the first stripe is durable but unpublished (orphans); the second stripe's parity never reached pool 5
    let scanned = on_pools(&bed).await;
    assert_eq!(
        scanned[5].len(),
        1,
        "pool 5 holds only the first stripe's parity"
    );
}

/// S4.12b A1 DENY (SEAM-05 INV-IO-40): a 2-stripe body (16 MiB + 1) that finds no gather budget for its stripe in
/// flight waits its bounded time and is refused `IO_ADMISSION_REJECTED` (S3 `503 SlowDown`) before any byte, never
/// written plain or as copies; nothing is on any pool by CP-014's own scan, and the session finishes nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn s412b_a1_deny_a_multi_stripe_put_without_gather_budget_is_slowdown_and_writes_nothing() {
    use nv_stx_object_io::pipeline::put::GatherBudget;
    static EMPTY: GatherBudget = GatherBudget::new(0);
    let bed = bed("s412b-a1-budget");
    let ctx = ctx();
    let body = body_of((16 << 20) + 1);
    let req = put_req(body.len() as u64, b"s412b-a1-budget");
    let mut s = ec_session(&bed, &ctx, &req, &EMPTY);
    let e = tokio::task::block_in_place(|| s.set_ec(&ctx, ec_plan_of(&bed, &ctx)))
        .expect_err("no gather budget: refused");
    assert_eq!(e.code(), nv_stx_errors::io::IO_ADMISSION_REJECTED);
    assert!(!s.erasure_coded());
    let mut ids = EcIds(Ids(0xB4, 0));
    assert!(s.write(&body[..1 << 20], &mut ids).await.is_err());
    assert!(s.finish().is_err(), "no PutReady, so no head or version");
    for (i, p) in on_pools(&bed).await.iter().enumerate() {
        assert!(p.is_empty(), "pool {i} holds {} records", p.len());
    }
}

/// A3 (dropped GET): a read of this record, once counted, signals the `Notify` and waits for one permit.
type ReadGate = (
    RecordId,
    Arc<tokio::sync::Notify>,
    Arc<tokio::sync::Semaphore>,
);

/// A3: the GET's store, counting every record read (`read_record` and `read_record_for_seal`) and failing reads of the
/// records in `lost` with `PF_CHECKSUM_MISMATCH` (as a corrupt member's read fails), over the bed's drive set.
struct CountingStore {
    inner: Arc<DriveSet<XfsStore>>,
    reads: Mutex<Vec<RecordId>>,
    lost: Mutex<Vec<RecordId>>,
    gate: Mutex<Option<ReadGate>>,
}

impl CountingStore {
    /// Counts the read of `id`; `Err` when `id` is lost.
    fn note(&self, id: RecordId) -> Result<(), PfError> {
        self.reads.lock().unwrap().push(id);
        if self.lost.lock().unwrap().contains(&id) {
            return Err(NvStxError::builder(nv_stx_errors::pf::PF_CHECKSUM_MISMATCH).build());
        }
        Ok(())
    }
    /// Waits (at most 5 s) until no read has reached the store for 200 ms: a refused degraded GET's rebuild may still
    /// issue member reads after the GET returned its error (seen once in A3's PRESERVE: stripe 1's parity reads counted
    /// with the next range's), so a count taken right after it would charge them to the next GET.
    async fn settle(&self) {
        let mut seen = self.reads.lock().unwrap().len();
        for _ in 0..25 {
            tokio::time::sleep(Duration::from_millis(200)).await;
            let now = self.reads.lock().unwrap().len();
            if now == seen {
                return;
            }
            seen = now;
        }
    }

    /// The distinct records read since the last call, and resets the count; `lost` becomes the next GET's losses.
    fn take(&self, lost: &[RecordId]) -> std::collections::BTreeSet<[u8; 16]> {
        *self.lost.lock().unwrap() = lost.to_vec();
        core::mem::take(&mut *self.reads.lock().unwrap())
            .iter()
            .map(|r| *r.as_bytes())
            .collect()
    }
}

impl EncodedStore for CountingStore {
    async fn write_records(
        &self,
        scope: &StoreScope,
        batch: WriteBatch<'_>,
    ) -> Result<Vec<DurabilityReceipt>, PfError> {
        self.inner.write_records(scope, batch).await
    }

    async fn read_record<'b>(
        &self,
        scope: &StoreScope,
        req: ReadRequest,
        buf: &'b mut [u8],
    ) -> Result<EncodedRecord<&'b mut [u8]>, PfError> {
        self.note(req.record_id)?;
        let gate = self.gate.lock().unwrap().clone();
        if let Some((_, hit, release)) = gate.filter(|g| g.0 == req.record_id) {
            hit.notify_one();
            let _ = release.acquire().await.map(|p| p.forget());
        }
        self.inner.read_record(scope, req, buf).await
    }

    async fn read_record_for_seal<'b>(
        &self,
        scope: &StoreScope,
        req: ReadRequest,
        buf: &'b mut [u8],
    ) -> Result<EncodedRecord<&'b mut [u8]>, PfError> {
        self.note(req.record_id)?;
        self.inner.read_record_for_seal(scope, req, buf).await
    }
}

/// A GET engine over `md`'s rows whose store is a [`CountingStore`] over `bed`'s drives, with the test coder injected.
fn counting_engine(bed: &Bed, md: Mem) -> (GetEngine<Snaps>, Arc<CountingStore>) {
    let store = Arc::new(CountingStore {
        inner: Arc::clone(&bed.set),
        reads: Mutex::new(Vec::new()),
        lost: Mutex::new(Vec::new()),
        gate: Mutex::new(None),
    });
    let slots = nv_stx_kernel::resources::buffers::HostPool::new(
        nv_stx_kernel::resources::buffers::PoolConfig {
            slots: 8,
            slot_bytes: crate::pools::GET_SLOT_BYTES,
            align: 64,
        },
    )
    .unwrap();
    let engine = GetEngine::start(
        Snaps(md, None),
        Arc::clone(&store),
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
    (engine, store)
}

/// S4.12b A3 (H1: multi-stripe GET and range rebuild need no change), on a 3-stripe body (33 MiB: 12 records of
/// 2.75 MiB), the GET's every record read counted by its store:
/// - ALLOW (1): a range inside stripe 1 reads exactly the stripe-1 data records it touches, and no member of stripe 0
///   or 2;
/// - ALLOW (2): a degraded range (stripe 1's data member 1 lost) reads the lost record, then only stripe 1's members it
///   needs (data 0, 2 and 3 and the first parity: k = 4 of them, no second parity), and returns the exact bytes;
/// - DENY (3): with m + 1 = 3 members of stripe 1 lost (data 0 and 1, parity 0), a GET of stripe 1 is refused
///   `IO_INTEGRITY_FAILURE` with 0 bytes, having read only stripe 1's members; PRESERVE: ranges confined to the intact
///   stripes 0 and 2 of the same object, and one across their boundaries with stripe 1's healthy data, still read exact.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn s412b_a3_range_and_degraded_reads_touch_only_their_stripe_and_m_plus_1_lost_is_refused() {
    let bed = bed("s412b-a3");
    let body = body_of(33 << 20);
    let (md, req, ready) = put_striped(&bed, b"s412b-a3", &body, 0xB5).await;
    assert_striped(&bed, &md, &ready, &body, 3, None).await;
    let rs = (33usize << 20).div_ceil(12);
    let data: Vec<RecordId> = ready.receipts().iter().map(|r| r.record_id).collect();
    let rows = ready.ec().unwrap();
    let parity: Vec<Vec<RecordId>> = rows
        .stripes()
        .iter()
        .map(|s| s.parity().iter().map(|r| r.record_id).collect())
        .collect();
    let members_of = |j: usize| -> std::collections::BTreeSet<[u8; 16]> {
        data[j * 4..j * 4 + 4]
            .iter()
            .chain(&parity[j])
            .map(|r| *r.as_bytes())
            .collect()
    };
    let set = |ids: &[RecordId]| -> std::collections::BTreeSet<[u8; 16]> {
        ids.iter().map(|r| *r.as_bytes()).collect()
    };
    let (engine, store) = counting_engine(&bed, md);
    let all = || scopes_without(&bed.pools, &[]);
    store.take(&[]);

    // (1) a range inside stripe 1 (its data members 0..=2) reads exactly those records
    let range = (4 * rs + 1000, 6 * rs + 1000);
    let (got, e) = read(&engine, &req, Some(range), all()).await;
    assert!(e.is_none() && got == body[range.0..range.1], "(1): {e:?}");
    let lost1 = [data[5]];
    let read1 = store.take(&lost1);
    assert_eq!(
        read1,
        set(&data[4..7]),
        "(1) only the touched stripe-1 records"
    );

    // (2) stripe 1's data member 1 lost: a range inside it reads it, then k of stripe 1's other members
    let range = (5 * rs + 10, 5 * rs + 5000);
    let (got, e) = read(&engine, &req, Some(range), all()).await;
    assert!(e.is_none() && got == body[range.0..range.1], "(2): {e:?}");
    let lost3 = [data[4], data[5], parity[1][0]];
    let read2 = store.take(&lost3);
    assert!(
        read2.is_subset(&members_of(1)),
        "(2) only stripe 1: {read2:?}"
    );
    assert_eq!(
        read2,
        set(&[data[4], data[5], data[6], data[7], parity[1][0]]),
        "(2) the lost record, then data 0, 2, 3 and one parity (k members), no second parity"
    );

    // (3) DENY: m + 1 members of stripe 1 lost; a GET of stripe 1 is refused with no byte
    let range = (4 * rs, 8 * rs);
    let (got, e) = read(&engine, &req, Some(range), all()).await;
    refused("(3) m + 1 of stripe 1 lost", &got, e);
    store.settle().await;
    let read3 = store.take(&lost3);
    assert!(
        read3.is_subset(&members_of(1)),
        "(3) only stripe 1: {read3:?}"
    );
    // PRESERVE: the intact stripes of the same object still read exact, with stripe 1's three members still lost
    for (what, range) in [
        ("inside stripe 0", (100, 3 * rs + 7)),
        ("inside stripe 2", (8 * rs + 5, 12 * rs - 9)),
        (
            "stripe 1's healthy data into stripe 2",
            (7 * rs + 3, 9 * rs),
        ),
    ] {
        let (got, e) = read(&engine, &req, Some(range), all()).await;
        assert!(
            e.is_none() && got == body[range.0..range.1],
            "(3) PRESERVE {what}: {e:?}"
        );
        let read = store.take(&lost3);
        assert!(
            read.is_disjoint(&set(&lost3)),
            "(3) PRESERVE {what}: a lost member was read: {read:?}"
        );
    }
}

// ---- S4.12b A2: an erasure-coded body over one page (the stream lane), published in chunks of 16 records ----

/// `md`'s rows in a fresh [`Mem`] (a second GET engine over the same publication).
fn rows_copy(md: &Mem) -> Mem {
    let m = Mem::default();
    *m.rows.lock().unwrap() = md.rows.lock().unwrap().clone();
    m
}

/// The version is published in chunks: one ASSEMBLY root over `chunks` chunk entries, and `chunks` leaf pages of 16
/// records each but the last, `records` in all (CP-019's rows, decoded by SEAM-04's own page codec).
fn assert_chunked(md: &Mem, records: usize, chunks: usize) {
    use nv_stx_format::manifest::{AuthTagPolicy, Entries, decode_manifest_page};
    let pages: Vec<_> = md
        .rows_of::<nv_stx_metadata::records::record_directory::ManifestPageBody>()
        .iter()
        .map(|p| decode_manifest_page(p.as_bytes(), AuthTagPolicy::Absent).unwrap())
        .collect();
    assert_eq!(pages.len(), chunks + 1, "the chunks' leaves and the root");
    let roots: Vec<_> = pages.iter().filter(|p| p.assembly).collect();
    assert_eq!(roots.len(), 1, "one ASSEMBLY root");
    assert!(
        matches!(&roots[0].entries, Entries::Part(e) if e.len() == chunks),
        "the root names every chunk"
    );
    let mut leaves: Vec<usize> = pages
        .iter()
        .filter(|p| !p.assembly)
        .map(|p| match &p.entries {
            Entries::Leaf(e) => e.len(),
            _ => panic!("a chunk is a leaf page"),
        })
        .collect();
    leaves.sort_unstable();
    let mut want = vec![16; chunks - 1];
    want.push(records - 16 * (chunks - 1));
    want.sort_unstable();
    assert_eq!(leaves, want, "16 records per chunk, the last the rest");
}

/// S4.12b A2 ALLOW (plan row A2, Rob q125): 64 MiB + 1 at 4+2 on six real pools, one byte past one page, is no longer
/// copied: `ec_limits`' even cut makes 5 stripes of 20 records of 3355444 bytes; the session takes the stream lane at
/// `begin` and, coded, writes nothing on it; publication stages 2 chunks (16 + 4 records) under one ASSEMBLY root. A1's
/// oracle holds per stripe: member `i` on pool `i` (receipts, directory placements, CP-014's scan), one placement each
/// (0 copies), 1.5x bytes by the receipts and in [1.5, 1.6) on disk, no group digest (raw, R-F), 5 descriptor rows
/// verbatim. GET whole, across every stripe boundary (the chunk boundary at record 16 among
/// them) and with every one of the 15 pool pairs lost: exact bytes.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn s412b_a2_64_mib_plus_1_is_five_4_2_stripes_in_two_chunks_and_reads_with_every_pair_of_pools_lost()
 {
    let bed = bed("s412b-a2-64m1");
    let body = body_of((64 << 20) + 1);
    let (md, req, ready) = put_striped(&bed, b"s412b-a2-64m1", &body, 0xC1).await;
    assert_eq!(
        (
            ready.receipts().len(),
            ready
                .ec()
                .unwrap()
                .stripes()
                .iter()
                .map(|s| s.parity().len())
                .sum::<usize>()
        ),
        (20, 10),
        "20 data and 10 parity records"
    );
    assert_striped(&bed, &md, &ready, &body, 5, None).await;
    assert_chunked(&md, 20, 2);
    reads_striped(&bed, md, &req, &body, 5).await;
}

/// S4.12b A2 DENY (SEAM-05 INV-IO-12; plan row A3's rule over pages), on 64 MiB + 1 at 4+2 (5 stripes, 2 chunks):
/// - (1) three pools lost (m + 1 members of every stripe): a whole GET and a GET of the second chunk's stripe 4 alone
///   are refused `IO_INTEGRITY_FAILURE` with 0 bytes;
/// - (2) with only stripe 4 (records 16..20, the second chunk) losing m + 1 = 3 members (data 0 and 1, parity 0, by a
///   counting store), a GET of stripe 4 is refused `IO_INTEGRITY_FAILURE` with 0 bytes, having read only stripe 4's
///   members; PRESERVE: ranges in stripe 0, in stripe 3 (the end of the first chunk) and over stripe 4's healthy data
///   records read exact, reading no lost member.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn s412b_a2_deny_m_plus_1_members_of_a_second_chunk_stripe_lost_is_refused_with_no_byte() {
    let bed = bed("s412b-a2-deny");
    let len = (64usize << 20) + 1;
    let body = body_of(len);
    let (md, req, ready) = put_striped(&bed, b"s412b-a2-deny", &body, 0xC2).await;
    assert_chunked(&md, 20, 2);
    let rs = len.div_ceil(20);

    // (1) three pools lost
    let engine3 = engine(&bed, rows_copy(&md));
    for lost in [[0, 1, 2], [0, 4, 5], [3, 4, 5]] {
        for (what, range) in [("whole", None), ("stripe 4", Some((16 * rs, len)))] {
            let (got, e) = read(&engine3, &req, range, scopes_without(&bed.pools, &lost)).await;
            refused(&format!("(1) pools {lost:?} lost, {what}"), &got, e);
        }
    }

    // (2) m + 1 members of stripe 4 lost
    let data: Vec<RecordId> = ready.receipts().iter().map(|r| r.record_id).collect();
    let parity: Vec<RecordId> = ready.ec().unwrap().stripes()[4]
        .parity()
        .iter()
        .map(|r| r.record_id)
        .collect();
    let set = |ids: &[RecordId]| -> std::collections::BTreeSet<[u8; 16]> {
        ids.iter().map(|r| *r.as_bytes()).collect()
    };
    let members4 = set(&[data[16], data[17], data[18], data[19], parity[0], parity[1]]);
    let lost = [data[16], data[17], parity[0]];
    let (engine, store) = counting_engine(&bed, md);
    let all = || scopes_without(&bed.pools, &[]);
    store.take(&lost);
    let (got, e) = read(&engine, &req, Some((16 * rs, len)), all()).await;
    refused("(2) m + 1 of stripe 4 lost", &got, e);
    store.settle().await;
    let read4 = store.take(&lost);
    assert!(read4.is_subset(&members4), "(2) only stripe 4: {read4:?}");
    for (what, range) in [
        ("inside stripe 0", (5, 4 * rs - 5)),
        (
            "inside stripe 3, the first chunk's end",
            (12 * rs + 7, 16 * rs - 3),
        ),
        ("stripe 4's healthy data", (18 * rs + 1, len)),
    ] {
        let (got, e) = read(&engine, &req, Some(range), all()).await;
        assert!(
            e.is_none() && got == body[range.0..range.1],
            "(2) PRESERVE {what}: {e:?}"
        );
        let r = store.take(&lost);
        assert!(
            r.is_disjoint(&set(&lost)),
            "(2) PRESERVE {what}: a lost member was read: {r:?}"
        );
    }
}

/// S4.12b A2 ALLOW, k that does not divide 16 (plan row A2's 5+2), at a scaled record size (256 KiB, so the debug
/// build stays quick) on seven real pools: 10 MiB + 7 is 9 stripes of 45 records of 233018 bytes, published in 3 chunks
/// (16, 16, 13 records), so stripes 3 (records 15..19) and 6 (30..34) span two chunks. Per stripe: member `i` on pool
/// `i`, 0 copies, 1.4x bytes, no group digest (raw, R-F), 9 descriptor rows; GET whole, across every stripe boundary and with
/// every one of the 21 pairs of the 7 pools lost: exact. DENY: three pools lost is refused with 0 bytes.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn s412b_a2_5_2_spans_chunks_at_a_scaled_record_size_and_reads_with_every_pair_of_seven_pools_lost()
 {
    let bed = bed_of("s412b-a2-5p2", 7, 1 << 26);
    let limits = EngineLimits {
        record_size: 256 << 10,
        ..EngineLimits::DEFAULT
    };
    let body = body_of((10 << 20) + 7);
    let (md, req, ready) = put_coded(&bed, b"s412b-a2-5p2", &body, 0xC3, 5, &limits).await;
    assert_eq!(ready.receipts().len(), 45);
    assert_stripes(&bed, &md, &ready, &body, 9, 5, &limits, None).await;
    assert_chunked(&md, 45, 3);
    let engine3 = engine(&bed, rows_copy(&md));
    reads_stripes(&bed, md, &req, &body, 9, 5).await;
    for lost in [[0, 1, 2], [4, 5, 6], [0, 3, 6]] {
        let (got, e) = read(&engine3, &req, None, scopes_without(&bed.pools, &lost)).await;
        refused(&format!("pools {lost:?} lost"), &got, e);
    }
}

/// S4.12b A3 follow-up (XO MAJOR, 15 Nov 2026; the A3 PRESERVE failure under load): a GET dropped while one of its
/// windows rebuilds a stripe issues no member read after the drop. Data member 0 of stripe 1 is lost, so its windows
/// are rebuilt from members 1, 2, 3 and parity 0, read one after another (`EcStripe::data`). The range spans data members
/// 0 and 1, so the GET streams its windows through the read stages with readahead (a one-window GET reads in place on
/// the caller's task instead). The read of member 2 is held at the store; the GET is dropped (its task aborted, so its
/// session's `live` is cleared); the held read is let go. DENY: no member read whose `live` check comes after the drop
/// reaches the store (before the fix the rebuild went on to member 3 and the parity: wasted disk reads and coder work for
/// bytes nobody reads, competing with live GETs). A read whose check passed just BEFORE the drop is still issued after
/// it: the check precedes the member buffer's allocation (about 100 us apart on b1, flake triage of 16 Nov:
/// records/s412b-a3-flake), so the test lets such reads land, with member 2 still held, before it takes the drop's
/// snapshot. ALLOW: the same GET not dropped reads back exact, with the same members.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn s412b_a3_a_dropped_get_mid_rebuild_issues_no_member_read_after_the_drop() {
    let bed = bed("s412b-a3-drop");
    let body = body_of(33 << 20);
    let (md, req, ready) = put_striped(&bed, b"s412b-a3-drop", &body, 0xB6).await;
    let rs = (33usize << 20).div_ceil(12);
    let data: Vec<RecordId> = ready.receipts().iter().map(|r| r.record_id).collect();
    let store = Arc::new(CountingStore {
        inner: Arc::clone(&bed.set),
        reads: Mutex::new(Vec::new()),
        lost: Mutex::new(Vec::new()),
        gate: Mutex::new(None),
    });
    let slots = nv_stx_kernel::resources::buffers::HostPool::new(
        nv_stx_kernel::resources::buffers::PoolConfig {
            slots: 8,
            slot_bytes: crate::pools::GET_SLOT_BYTES,
            align: 64,
        },
    )
    .unwrap();
    let engine = Arc::new(GetEngine::start(
        Snaps(md, None),
        Arc::clone(&store),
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
    ));
    assert!(engine.set_parity_coder(crate::ec::tests::test_coder()));
    let all = || scopes_without(&bed.pools, &[]);
    // a range across stripe 1's data members 0 (record 4, lost) and 1: more than one window, so it streams
    let range = (4 * rs + 10, 6 * rs - 10);
    let id = |r: &RecordId| *r.as_bytes();

    // ALLOW: not dropped, the rebuild reads back exact
    store.take(&[data[4]]);
    let (got, e) = read(&engine, &req, Some(range), all()).await;
    assert!(e.is_none() && got == body[range.0..range.1], "ALLOW: {e:?}");
    let allowed = store.take(&[data[4]]);
    assert!(
        allowed.contains(&id(&data[6])),
        "ALLOW: the rebuild read member 2: {allowed:?}"
    );

    // DENY: hold member 2's read, drop the GET while it is held, then let it go
    let hit = Arc::new(tokio::sync::Notify::new());
    let release = Arc::new(tokio::sync::Semaphore::new(0));
    *store.gate.lock().unwrap() = Some((data[6], Arc::clone(&hit), Arc::clone(&release)));
    let get = {
        let (engine, req, scopes) = (Arc::clone(&engine), req.clone(), all());
        tokio::spawn(async move {
            let _ = read(&engine, &req, Some(range), scopes).await;
        })
    };
    tokio::time::timeout(Duration::from_secs(30), hit.notified())
        .await
        .expect("the rebuild reached member 2");
    get.abort();
    let joined = tokio::time::timeout(Duration::from_secs(10), get).await;
    if joined.is_err() {
        release.add_permits(64);
        panic!("the GET's task could not be dropped while its member read was held");
    }
    // a read whose `live` check passed before the drop is issued within ~100 us of it (flake triage, 16 Nov); with member
    // 2 still held, let those land so they count before the drop, not after it
    tokio::time::sleep(Duration::from_millis(200)).await;
    let before = store.take(&[data[4]]);
    assert!(
        before.contains(&id(&data[6])),
        "member 2's read was issued before the drop: {before:?}"
    );
    *store.gate.lock().unwrap() = None;
    // every held read goes (a second rebuilding window of the same record may be held at member 2 too)
    release.add_permits(64);
    tokio::time::sleep(Duration::from_millis(500)).await;
    let after = store.take(&[data[4]]);
    assert!(
        after.is_empty(),
        "DENY: a dropped GET's rebuild issued member reads it decided after the drop: {:?}",
        after.iter().map(|i| i[1]).collect::<Vec<_>>()
    );
}

// ---- S4.12 B1: multipart parts of one stripe are coded; their parity is reclaimed with them (plan review M-2) -------

/// S4.12 B1: upload `n`'s ID.
fn b1_upload(n: u8) -> nv_stx_types::id::UploadId {
    nv_stx_types::id::UploadId::from_bytes(id16(0xB1, n)).unwrap()
}

/// S4.12 B1: CreateMultipartUpload of upload `n` at `key` into `md` (its bucket record seeded).
async fn b1_create(md: &Mem, key: &[u8], n: u8) {
    use nv_stx_object_io::pipeline::multipart::{UploadRequest, create_upload};
    let c = ctx();
    create_upload(
        md,
        &UploadRequest {
            ctx: &c,
            bucket: bucket(),
            key: &ObjectKey::from_wire_bytes(key).unwrap(),
            upload_id: b1_upload(n),
            generation: InternalGenerationId::from_bytes(id16(0x81, n)).unwrap(),
            commit_id: CommitId::from_bytes(id16(0x82, n)).unwrap(),
            now_ns: 1,
            placement_generation: 1,
            checksum_alg: 0,
            handoff_event_id: OutboxEventId::from_bytes(id16(0x83, n)).unwrap(),
            versioning: None,
            retention_time: None,
        },
    )
    .await
    .expect("harness: the upload is Initiated");
}

/// S4.12 B1: AbortMultipartUpload of upload `n` at `key` (its `gc.handoff` Aborted event commits with it).
async fn b1_abort(md: &Mem, key: &[u8], n: u8) {
    use nv_stx_object_io::pipeline::multipart::{UploadRequest, abort_upload};
    let c = ctx();
    abort_upload(
        md,
        &UploadRequest {
            ctx: &c,
            bucket: bucket(),
            key: &ObjectKey::from_wire_bytes(key).unwrap(),
            upload_id: b1_upload(n),
            generation: InternalGenerationId::from_bytes(id16(0x84, n)).unwrap(),
            commit_id: CommitId::from_bytes(id16(0x85, n)).unwrap(),
            now_ns: 2,
            placement_generation: 1,
            checksum_alg: 0,
            handoff_event_id: OutboxEventId::from_bytes(id16(0x86, n)).unwrap(),
            versioning: None,
            retention_time: None,
        },
    )
    .await
    .expect("the Abort commits");
}

/// S4.12 B1: one written, not yet committed part (`tag` names its IDs): its request, the session's result and its
/// record IDs from its own receipts (the oracle: data records in order, then parity records).
struct B1Part {
    req: PutRequest,
    ready: nv_stx_object_io::pipeline::put::PutReady,
    records: Vec<RecordId>,
    tag: u8,
}

/// S4.12 B1: a part's ETag (quoted MD5 hex), distinct per `tag`.
fn b1_etag(tag: u8) -> Vec<u8> {
    format!("\"{tag:02x}{}\"", "3d".repeat(15)).into_bytes()
}

/// S4.12 B1: an UploadPart of `body` at `key` written on `bed`, as `exec::ec::limits` routes one: coded, 4+2 stripes of
/// `ec_limits`' even cut (S4.12b B2: one stripe, or several, within one page or over it; the storage plan from home pool
/// 0, member `i` of every stripe on pool `i`); or copied at `record_size`, 3 copies on pools 0, 1 and 2
/// (`exec::ec::copy_plan`, as `exec::ec::limits` copies a part the node cannot code, e.g. where only `m + 1` pools take
/// the writes). IDs tagged `tag`, the part's generation `[0x31, tag, ..]`.
async fn b1_write(
    bed: &Bed,
    key: &[u8],
    body: &[u8],
    coded: bool,
    record_size: u64,
    tag: u8,
) -> B1Part {
    let ctx = ctx();
    let scopes = write_scopes(&bed.pools, &ctx, CAP).unwrap();
    let mut req = put_req(body.len() as u64, key);
    req.generation = InternalGenerationId::from_bytes(id16(0x31, tag)).unwrap();
    let limits = if coded {
        ec_limits(body.len() as u64, 4, &EngineLimits::DEFAULT).expect("harness: a coded cut")
    } else {
        EngineLimits {
            record_size,
            ..EngineLimits::DEFAULT
        }
    };
    let mut s = PutSession::begin(
        &ctx,
        &*bed.set,
        scopes[0].1.clone(),
        &req,
        &limits,
        StagingLeaseId::from_bytes(id16(0x41, tag)).unwrap(),
    )
    .unwrap();
    if coded {
        let layout = crate::ec::parse_layout("4+2", true, bed.pools.len()).unwrap();
        let setup = crate::ec::setup(Some(layout), Some(crate::ec::tests::test_coder()))
            .unwrap()
            .unwrap();
        let plan = crate::exec::ec::plan(&setup, &*bed.set, &scopes, 0, 1).unwrap();
        assert!(s.set_ec(&ctx, plan).unwrap());
    } else {
        let plan = crate::exec::ec::copy_plan(2, &*bed.set, &scopes, 0).unwrap();
        assert!(s.set_copies(&ctx, plan).unwrap());
    }
    let mut rids = EcIds(Ids(tag, 0));
    for w in body.chunks(1 << 20) {
        s.write(w, &mut rids).await.unwrap();
    }
    let ready = s.finish().unwrap();
    let mut records: Vec<RecordId> = ready.receipts().iter().map(|r| r.record_id).collect();
    if let Some(rows) = ready.ec() {
        records.extend(
            rows.stripes()
                .iter()
                .flat_map(|s| s.parity())
                .map(|r| r.record_id),
        );
    }
    assert_eq!(
        (ready.ec().is_some(), ready.copies().is_some()),
        (coded, !coded),
        "harness: the part is coded or copied as asked"
    );
    B1Part {
        req,
        ready,
        records,
        tag,
    }
}

/// S4.12 B1: the part commit (`multipart::commit_part`, two-sync) of `p` as part `part_number` of upload `n`, with its
/// stripe rows (`ec`) or its copies, as `PutExec`'s part arm builds its request. S4.12b B2: a part over one page gets
/// one fresh leaf commit per 16 records (`[0x6C, tag, leaf, ..]`) and its kind-7 handoff ID, as the arm mints them.
async fn b1_commit(
    md: &Mem,
    p: &B1Part,
    n: u8,
    part_number: u16,
) -> Result<nv_stx_object_io::pipeline::multipart::PartOutcome, NvStxError> {
    use nv_stx_object_io::pipeline::multipart::{PartCommitRequest, commit_part};
    use nv_stx_object_io::pipeline::publication::chunk_count;
    let ctx = ctx();
    let tag = p.tag;
    let leaves: Vec<CommitId> = (0..chunk_count(p.ready.receipts().len()))
        .map(|i| {
            let mut id = id16(0x6C, tag);
            id[2] = u8::try_from(i).unwrap();
            CommitId::from_bytes(id).unwrap()
        })
        .collect();
    let staged_event_id =
        (!leaves.is_empty()).then(|| OutboxEventId::from_bytes(id16(0x24, tag)).unwrap());
    let sha = *p.ready.sha256().expect("whole digest");
    let commit = CommitId::from_bytes(id16(0x61, tag)).unwrap();
    let verdict = p
        .ready
        .verdict(commit, [0x5A; 16], p.req.len, &sha)
        .unwrap();
    let staged = PublishRequest {
        commit_id: commit,
        manifest_id: ManifestId::from_bytes(id16(0x71, tag)).unwrap(),
        receipts: p.ready.receipts(),
        etag: b1_etag(tag),
        committed_at_ns: i64::from(tag),
        audit_event_id: AuditEventId::from_bytes(id16(0xA3, tag)).unwrap(),
        outbox_event_id: OutboxEventId::from_bytes(id16(0x22, tag)).unwrap(),
        handoff_event_id: OutboxEventId::from_bytes(id16(0x23, tag)).unwrap(),
        staged_event_id,
        ec: p.ready.ec(),
        copies: p.ready.copies(),
        ..publish_request_default(&ctx, &p.req, &verdict)
    };
    commit_part(
        md,
        &PartCommitRequest {
            staged: &staged,
            upload_id: b1_upload(n),
            part_number,
            checksum_alg: 0,
            checksum: None,
            leaves: &leaves,
        },
    )
    .await
}

/// S4.12 B1: CompleteMultipartUpload of upload `n` at `key` over `parts` (part number, the part's tag), published at
/// generation `[0x75, n, ..]`; the object's length.
async fn b1_complete(md: &Mem, key: &[u8], n: u8, parts: &[(u16, u8)]) -> u64 {
    use nv_stx_object_io::pipeline::multipart::{
        CompleteAudit, CompleteRequest, ListedPart, complete_upload,
    };
    let c = ctx();
    let etags: Vec<Vec<u8>> = parts.iter().map(|(_, t)| b1_etag(*t)).collect();
    let listed: Vec<ListedPart<'_>> = parts
        .iter()
        .zip(&etags)
        .map(|((n, _), etag)| ListedPart {
            part_number: u32::from(*n),
            etag,
            checksum_alg: 0,
            checksum: &[],
        })
        .collect();
    complete_upload(
        md,
        &CompleteRequest {
            expected_head: None,
            if_none_match_any: false,
            ctx: &c,
            bucket: bucket(),
            key: &ObjectKey::from_wire_bytes(key).unwrap(),
            upload_id: b1_upload(n),
            generation: InternalGenerationId::from_bytes(id16(0x75, n)).unwrap(),
            commit_id: CommitId::from_bytes(id16(0x76, n)).unwrap(),
            manifest_id: ManifestId::from_bytes(id16(0x77, n)).unwrap(),
            parts: &listed,
            committed_at_ns: 3,
            placement_generation: 1,
            handoff_event_id: OutboxEventId::from_bytes(id16(0x78, n)).unwrap(),
            committed_event_id: None,
            audit: CompleteAudit {
                audit_event_id: AuditEventId::from_bytes(id16(0x79, n)).unwrap(),
                outbox_event_id: OutboxEventId::from_bytes(id16(0x7A, n)).unwrap(),
            },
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
    .expect("Complete commits")
    .logical_length
}

/// S4.12 B1: CP-017's upload-level gate (object-io `reclaim_upload`) on upload `n` at `key`, with the low-water mark past
/// every stamp. Harness: the product reclaimer takes its low-water mark from a TSO (`exec::reclaim::pass_lwm`), and this
/// in-memory store's every transaction starts at TSO 1, so its own passes never find the upload due; everything else
/// (the stamp, the CAS, the rechecked flips and descriptor drops, the sweep) is the product's.
async fn b1_gate(md: &Mem, key: &[u8], n: u8) -> Option<usize> {
    use nv_stx_object_io::pipeline::reclaim::{AbortedUpload, LiveLeases, reclaim_upload};
    let c = ctx();
    // the maintenance scope the product reclaimer runs the gate under
    let scope = MetadataScope::for_maintenance(
        &c,
        nv_stx_errors::Deadline::after(std::time::Instant::now(), Duration::from_secs(30)),
    );
    let mut next = 0u8;
    reclaim_upload(
        md,
        &scope,
        &AbortedUpload {
            bucket: bucket(),
            key: ObjectKey::from_wire_bytes(key).unwrap(),
            upload: b1_upload(n),
            generation: InternalGenerationId::from_bytes(id16(0x87, n)).unwrap(),
        },
        &LiveLeases::default(),
        u64::MAX,
        1,
        || {
            next = next.wrapping_add(1);
            Ok(CommitId::from_bytes(id16(0x88, next)).unwrap())
        },
    )
    .await
    .expect("the upload gate runs")
}

/// S4.12 B1: `passes` passes of the product reclaimer over `bed` (`Reclaimer::run_once`, as [`reclaim_passes`] runs
/// them, but never stopping early: the upload gate's stamp pass retires nothing); the segments unlinked.
async fn b1_passes(
    bed: &Bed,
    md: &Mem,
    r: &crate::exec::reclaim::Reclaimer,
    passes: usize,
) -> usize {
    let mut unlinked = 0;
    for _ in 0..passes {
        unlinked += Box::pin(r.run_once(md, &*bed.set, |ctx, cap| {
            bed.pools
                .iter()
                .filter_map(|p| {
                    Some((
                        super::super::store_scope(&p.allocations, ctx, cap, StoreOps::READ)?,
                        super::super::store_scope(&p.allocations, ctx, cap, StoreOps::RECLAIM)?,
                    ))
                })
                .collect()
        }))
        .await
        .unlinked_segments;
    }
    unlinked
}

/// The StripeDescriptor `0x25` rows in `md`, by stripe ID.
fn b1_descriptors(md: &Mem) -> Vec<[u8; 16]> {
    let mut out: Vec<[u8; 16]> = md
        .rows_of::<StripeDescriptorBody>()
        .iter()
        .map(|d| decode_stripe_descriptor(d.as_bytes()).unwrap().stripe_id)
        .collect();
    out.sort_unstable();
    out
}

/// The stripe ID [`EcIds`] gives the first (one) stripe of a session tagged `tag` (S4.12b A1: byte 1 is the count of
/// records drawn before the stripe, 0 for the first).
fn b1_stripe(tag: u8) -> [u8; 16] {
    let mut id = [0xEC; 16];
    id[0] = tag;
    id[1] = 0;
    id
}

/// S4.12 B1 test (2), plan review M-2 (the Aborted path never decoded descriptors). DENY (an aborted coded upload keeps
/// nothing): a coded part (one 4+2 stripe, member `i` on pool `i`) committed by its part commit, then a second coded
/// part written while the upload is aborted, before its commit; the Abort commits, and the late part's commit is
/// refused (the upload is no longer Initiated) with nothing of it committed: no StripeDescriptor `0x25` row and no
/// RecordDirectory row for it. Then CP-017's upload gate and the product reclaimer's passes: CP-014's own scan finds
/// none of either part's twelve records on any pool (four data and two parity each; the committed part's through its
/// retired rows, the late part's as orphans), and the committed part's `0x25` row is gone with them. PRESERVE, in the
/// same passes: a live 4+2 object keeps its six records and its `0x25` row, and reads back exact with two pools lost.
/// Falsification: without the gate's parity reclaim the committed part's two parity segments stay (and its `0x25` row
/// without the descriptor drop).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn s412_b1_aborting_a_coded_upload_leaves_no_parity_record_and_no_descriptor() {
    use crate::exec::reclaim::Reclaimer;
    use nv_stx_metadata::records::record_directory::RecordDirectoryEntry as Entry;
    let bed = bed_sized("b1-abort", M3_SEGMENT);
    let md = Mem::default();
    seed_unversioned_bucket(&md);
    let body = body();
    let live_body: Vec<u8> = body.iter().rev().copied().collect();
    let (live_req, live) = put_into(&bed, &md, b"b1-live", &live_body, true, 0xE7, 0x41).await;
    let key: &[u8] = b"b1-abort";
    b1_create(&md, key, 1).await;
    let committed = b1_write(&bed, key, &body, true, 0, 0xB2).await;
    b1_commit(&md, &committed, 1, 1)
        .await
        .expect("the coded part commits");
    assert_eq!(
        b1_descriptors(&md),
        {
            let mut v = vec![b1_stripe(0xE7), b1_stripe(0xB2)];
            v.sort_unstable();
            v
        },
        "the committed part's stripe has its 0x25 row, beside the live object's"
    );
    let late = b1_write(&bed, key, &body[..LEN / 2], true, 0, 0xB3).await;
    b1_abort(&md, key, 1).await;
    let refused = b1_commit(&md, &late, 1, 2).await;
    assert_eq!(
        refused.map(|_| ()).map_err(|e| e.code()),
        Err(err::ERR_CONCEALED_NOT_FOUND),
        "a part committing after the Abort is refused"
    );
    assert!(
        !b1_descriptors(&md).contains(&b1_stripe(0xB3)),
        "the refused part committed no 0x25 row"
    );
    let rows = md.rows_of::<Entry>();
    assert!(
        late.records
            .iter()
            .all(|r| rows.iter().all(|e| e.record_id != r.as_bytes())),
        "the refused part committed no RecordDirectory row"
    );
    let before = on_pools(&bed).await;
    kept(&before, &committed.records, "harness: the committed part");
    kept(&before, &late.records, "harness: the late part");
    kept(&before, &live, "harness: the live 4+2 object");
    let reclaim = Reclaimer::new(Duration::ZERO, crate::stamp::tests::ANY);
    // as the exec Abort arm does after its commit (serve.rs)
    reclaim.note(&ctx(), CAP);
    Box::pin(b1_passes(&bed, &md, &reclaim, 2)).await;
    let flipped = b1_gate(&md, key, 1).await;
    assert_eq!(
        flipped,
        Some(6),
        "the committed part's 4 data and 2 parity rows retire"
    );
    Box::pin(b1_passes(&bed, &md, &reclaim, 3)).await;
    let after = on_pools(&bed).await;
    gone(
        &after,
        &committed.records,
        "the aborted upload's committed coded part",
    );
    gone(
        &after,
        &late.records,
        "the aborted upload's uncommitted coded part",
    );
    kept(&after, &live, "the live 4+2 object");
    assert_eq!(
        b1_descriptors(&md),
        vec![b1_stripe(0xE7)],
        "the aborted part's 0x25 row is dropped; the live object's stays"
    );
    let engine = engine(&bed, md);
    reads_back(&bed, &engine, &live_req, &live_body, "the live 4+2 object").await;
    let (got, e) = read(
        &engine,
        &live_req,
        None,
        scopes_without(&bed.pools, &[0, 5]),
    )
    .await;
    assert!(
        e.is_none() && got == live_body,
        "the live object, 2 pools lost: {e:?}"
    );
}

/// S4.12 B1 test (3), plan review M-2 (mixed copies and coded parts). ALLOW: a multipart object of two parts, part 1
/// coded (one 4+2 stripe of 10 MiB, member `i` on pool `i`) and part 2 copied (5 records of 512 KiB, 3 copies each on
/// pools 0, 1 and 2; S4.12b B2 codes a part over one stripe, so it stands for a part copied on a node where only `m + 1`
/// pools take the writes), completed (it reads back exact, and with pools 1 and 4 lost), then
/// deleted through the exec DELETE arm's commit (`serve::delete_commit`). The removed version is its upload's
/// completion (it owns no record), so CP-017's upload-level gate retires the parts no live completion references, part
/// by part ([`b1_gate`]); then the product reclaimer's passes. CP-014's own scan finds no record of either part on any
/// pool: every data and parity record of the coded part and every copy of the copied part's records, and the coded
/// part's `0x25` row is gone. PRESERVE, in the same passes: a live 4+2 object keeps its six records and its `0x25` row,
/// and reads back exact. Falsification: before B1 this gate never decoded a descriptor, so the coded part's two parity
/// rows stayed `Protected` (9 flips, not 11) and their segments were kept. The copied part's record IDs (`0xC5..`) sort
/// below the coded part's (`0xC6..`), so a rule that let the object's lowest record ID decide would also miss them.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn s412_b1_deleting_a_mixed_copies_and_coded_multipart_object_frees_every_copy_and_parity_record()
 {
    use crate::exec::audit_sealer::AuditSealer;
    use crate::exec::reclaim::Reclaimer;
    use nv_stx_object_io::pipeline::delete::DeleteRequest;
    let bed = bed_sized("b1-mixed", M3_SEGMENT);
    let md = Mem::default();
    seed_unversioned_bucket(&md);
    let body = body();
    let live_body: Vec<u8> = body.iter().rev().copied().collect();
    let (live_req, live) = put_into(&bed, &md, b"b1-live", &live_body, true, 0xE8, 0x42).await;
    let key: &[u8] = b"b1-mixed";
    b1_create(&md, key, 2).await;
    let coded = b1_write(&bed, key, &body, true, 0, 0xC6).await;
    b1_commit(&md, &coded, 2, 1)
        .await
        .expect("the coded part commits");
    // 2.5 MiB in 512 KiB records: 5 records, copied (S4.12b B2: as on a node where only m + 1 pools take the writes);
    // one batch, its own segment on each pool
    let copied_body = body_of(5 << 19);
    let copied = b1_write(&bed, key, &copied_body, false, 1 << 19, 0xC5).await;
    b1_commit(&md, &copied, 2, 2)
        .await
        .expect("the copied part commits");
    assert_eq!(coded.records.len(), 6, "harness: 4 data and 2 parity");
    assert_eq!(copied.records.len(), 5, "harness: 5 records, 3 copies each");
    let before = on_pools(&bed).await;
    kept(&before, &coded.records, "harness: the coded part");
    on_exactly(
        &before,
        &copied.records,
        &[0, 1, 2],
        "harness: the copied part",
    );
    assert!(
        copied.records.iter().max() < coded.records.iter().min(),
        "harness: the copied part's record IDs are the object's lowest"
    );
    let len = b1_complete(&md, key, 2, &[(1, 0xC6), (2, 0xC5)]).await;
    let whole: Vec<u8> = body.iter().chain(&copied_body).copied().collect();
    assert_eq!(len, whole.len() as u64);
    let object = put_req(len, key);
    {
        let rows = Mem::default();
        *rows.rows.lock().unwrap() = md.rows.lock().unwrap().clone();
        let engine = engine(&bed, rows);
        reads_back(&bed, &engine, &object, &whole, "the mixed object").await;
        let (got, e) = read(&engine, &object, None, scopes_without(&bed.pools, &[1, 4])).await;
        assert!(
            e.is_none() && got == whole,
            "the mixed object, pools 1 and 4 lost: {e:?}"
        );
    }
    let reclaim = Reclaimer::new(Duration::ZERO, crate::stamp::tests::ANY);
    let sealer = AuditSealer::new([1; 16], None, None, crate::stamp::tests::ANY);
    let c = ctx();
    tokio::task::block_in_place(|| {
        super::super::delete_commit(
            &md,
            &tokio::runtime::Handle::current(),
            None,
            &reclaim,
            &sealer,
            CAP,
            &DeleteRequest {
                bypass_governance: false,
                ctx: &c,
                bucket: bucket(),
                key: &ObjectKey::from_wire_bytes(key).unwrap(),
                generation: InternalGenerationId::from_bytes(id16(0x75, 2)).unwrap(),
                commit_id: CommitId::from_bytes(id16(0x65, 0xD2)).unwrap(),
                handoff_event_id: OutboxEventId::from_bytes(id16(0x66, 0xD2)).unwrap(),
                now_ns: 0,
                removed_event_id: None,
                versioning: None,
                marker_generation: None,
                withdraw: &[],
                withdraw_ids: &[],
                withdraw_chunks: &[],
                metered: false,
                metering_event_id: None,
            },
        )
    })
    .expect("the DELETE commits");
    // the DELETE hands the upload gate its removed completion (`CompletionRemoved`: the version owns no record), and
    // the product passes stamp the upload `completed_ts`
    Box::pin(b1_passes(&bed, &md, &reclaim, 2)).await;
    let flipped = b1_gate(&md, key, 2).await;
    assert_eq!(
        flipped,
        Some(11),
        "both parts' records retire: the coded part's 4 data and 2 parity, and the copied part's 5"
    );
    Box::pin(b1_passes(&bed, &md, &reclaim, 3)).await;
    let after = on_pools(&bed).await;
    gone(&after, &coded.records, "the deleted object's coded part");
    on_exactly(
        &after,
        &copied.records,
        &[],
        "the deleted object's copied part",
    );
    kept(&after, &live, "the live 4+2 object");
    assert_eq!(
        b1_descriptors(&md),
        vec![b1_stripe(0xE8)],
        "the coded part's 0x25 row is dropped; the live object's stays"
    );
    let engine = engine(&bed, md);
    reads_back(&bed, &engine, &live_req, &live_body, "the live 4+2 object").await;
    let (got, e) = read(&engine, &object, None, scopes_without(&bed.pools, &[])).await;
    assert!(got.is_empty() && e.is_some(), "the deleted object is gone");
}

// ---- S4.12 B1: the SEAM-05 owner's conditions on deleting a StripeDescriptor row (nv-stx, on #2501) ---------------

/// The S3 versioning rows as a test-bound version-lifecycle provider (the reference provider is in no bed build, as for
/// `bench_replay_tests::metering`'s): an Enabled bucket's publication is a version of its own and supersedes only the
/// key's null version, a Suspended one's is the key's null version, an Unversioned one's the unversioned row.
#[derive(Debug)]
struct S3Rows;

impl nv_stx_object_io::pipeline::versioning::VersionPolicy for S3Rows {
    fn on_publish(
        &self,
        state: nv_stx_metadata::records::policy_state::Versioning,
    ) -> nv_stx_object_io::pipeline::versioning::PublishDisposition {
        use nv_stx_metadata::records::policy_state::Versioning;
        use nv_stx_object_io::pipeline::versioning::{
            PublicVersion, PublishDisposition, Supersede, UNVERSIONED_PUBLISH,
        };
        match state {
            Versioning::Enabled => PublishDisposition {
                version: PublicVersion::Versioned,
                supersede: Supersede::NullOnly,
            },
            Versioning::Suspended => PublishDisposition {
                version: PublicVersion::Null,
                supersede: Supersede::NullOnly,
            },
            Versioning::Unversioned | Versioning::Unspecified => UNVERSIONED_PUBLISH,
        }
    }
    fn on_delete(
        &self,
        state: nv_stx_metadata::records::policy_state::Versioning,
    ) -> nv_stx_object_io::pipeline::versioning::DeleteDisposition {
        use nv_stx_metadata::records::policy_state::Versioning;
        use nv_stx_object_io::pipeline::versioning::{DeleteDisposition, PublicVersion};
        match state {
            Versioning::Enabled => DeleteDisposition::Marker(PublicVersion::Versioned),
            Versioning::Suspended => DeleteDisposition::Marker(PublicVersion::Null),
            Versioning::Unversioned | Versioning::Unspecified => DeleteDisposition::RemoveCurrent,
        }
    }
    fn writes_attachment(&self) -> bool {
        false
    }
    fn available(&self) -> bool {
        true
    }
}

/// The bytes a GET of the version `version` selects hands out from the snapshot `rows` held from an earlier read
/// (`get_held`, as storage's exec view serves it), and the error that ended it early.
async fn read_held(
    engine: &GetEngine<Snaps>,
    req: &PutRequest,
    version: VersionSelector,
    rows: std::collections::BTreeMap<Vec<u8>, (u64, Vec<u8>)>,
    scopes: ReadScopes,
) -> (Vec<u8>, Option<GetError>) {
    let get = GetRequest {
        bucket: req.bucket,
        key: req.key.clone(),
        version,
        range: None.into(),
    };
    let exec = ExecutionGeneration::new(1).unwrap();
    let mut s = match engine
        .get_held(
            ctx(),
            &get,
            scopes,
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

/// S4.12 B1, the SEAM-05 owner's condition 1 on #2501 (a StripeDescriptor `0x25` row is deleted only with the version
/// that owns its stripe). DENY: in a versioning-Enabled bucket (the provider bound as [`S3Rows`]; the reference
/// provider is in no bed build), a 4+2 PUT, then a second 4+2 PUT over the same key: a versioned overwrite, so the old
/// version stays noncurrent and readable by its version. The product reclaimer's passes, and then CP-017's retire
/// handed the old version exactly as an unversioned overwrite's `gc.handoff` names it (object-io `reclaim::retire`, the
/// path that deletes a version's descriptor), retire nothing: every row of the old stripe stays `Protected`, both
/// stripes keep their `0x25` rows and all twelve records stay on their pools. The old version, by its generation, then
/// reads back exact with two pools lost (two data members; a data and a parity member): its degraded read still
/// rebuilds. The current version reads back exact. Falsification: a recheck that let an Enabled bucket's noncurrent
/// version out of the head flips its six rows and deletes its `0x25` row, and the degraded GET then reads the lost data
/// members without their stripe.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn s412_b1_deny_a_versioned_overwrite_keeps_the_old_versions_descriptor_and_it_rebuilds() {
    use crate::exec::reclaim::Reclaimer;
    use nv_stx_metadata::records::policy_state::Versioning;
    use nv_stx_metadata::records::record_directory::{
        ProtectionState, RecordDirectoryEntry as Entry,
    };
    use nv_stx_object_io::pipeline::reclaim::{Superseded, retire};
    let bed = bed_sized("b1-versioned", M3_SEGMENT);
    let md = Mem::default();
    seed_bucket(&md, Versioning::Enabled);
    let body = body();
    let new_body: Vec<u8> = body.iter().rev().copied().collect();
    let key: &[u8] = b"b1-versioned";
    let (old_req, old) =
        put_into_with(&bed, &md, key, &body, true, 0xE9, 0x51, Some(&S3Rows)).await;
    let (new_req, new) =
        put_into_with(&bed, &md, key, &new_body, true, 0xEA, 0x52, Some(&S3Rows)).await;
    let both = {
        let mut v = vec![b1_stripe(0xE9), b1_stripe(0xEA)];
        v.sort_unstable();
        v
    };
    assert_eq!(
        b1_descriptors(&md),
        both,
        "harness: both versions' stripes have their 0x25 rows"
    );
    let reclaim = Reclaimer::new(Duration::ZERO, crate::stamp::tests::ANY);
    // as the PUT arm does after its commit (serve.rs `put`)
    reclaim.note(&ctx(), CAP);
    Box::pin(reclaim_passes(&bed, &md, &reclaim)).await;
    let c = ctx();
    let scope = MetadataScope::for_maintenance(
        &c,
        nv_stx_errors::Deadline::after(std::time::Instant::now(), Duration::from_secs(30)),
    );
    let mut next = 0u8;
    let flipped = retire(
        &md,
        &scope,
        &Superseded {
            bucket: old_req.bucket,
            key: old_req.key.clone(),
            generation: old_req.generation,
            root: None,
        },
        1,
        || {
            next = next.wrapping_add(1);
            Ok(CommitId::from_bytes(id16(0x89, next)).unwrap())
        },
    )
    .await
    .expect("the retire runs");
    assert_eq!(
        flipped, 0,
        "a noncurrent version of an Enabled bucket retires nothing"
    );
    let rows = md.rows_of::<Entry>();
    for (i, r) in old.iter().enumerate() {
        let e = rows
            .iter()
            .find(|e| e.record_id.as_slice() == r.as_bytes())
            .unwrap_or_else(|| panic!("the old version's member {i} has its row"));
        assert_eq!(
            e.protection_state,
            ProtectionState::Protected as i32,
            "the old version's member {i} stays Protected"
        );
    }
    assert_eq!(
        b1_descriptors(&md),
        both,
        "the noncurrent version's 0x25 row stays"
    );
    let after = on_pools(&bed).await;
    kept(&after, &old, "the noncurrent version");
    kept(&after, &new, "the current version");
    let engine = engine(&bed, md);
    for lost in [&[0, 1][..], &[2, 5]] {
        let (got, e) = read_version(
            &engine,
            &old_req,
            VersionSelector::Generation(old_req.generation),
            None,
            scopes_without(&bed.pools, lost),
        )
        .await;
        assert!(e.is_none(), "the noncurrent version, lost {lost:?}: {e:?}");
        assert!(
            got == body,
            "the noncurrent version, lost {lost:?}: {} bytes back, not its PUT's",
            got.len()
        );
    }
    reads_back(&bed, &engine, &new_req, &new_body, "the current version").await;
}

/// S4.12 B1, the SEAM-05 owner's condition 2 on #2501 (a reader resolves the StripeDescriptor `0x25` row at its own
/// snapshot, never at the current timestamp). ALLOW: a 4+2 PUT in an unversioned bucket, and a GET snapshot held from
/// then (`get_held`, storage's exec view; this double's snapshot is the rows committed when it was taken, as a TiKV
/// snapshot at its read ts under its §3.14 lease). Then a second 4+2 PUT over the key and the product reclaimer's
/// passes, its reclamation delay still running (no segment is unlinked): the old version's six rows retire and its
/// `0x25` row is deleted, committed (only the new stripe's row is left). The held GET, its snapshot from before the
/// delete, reads the old version back exact with two pools lost (two data members; a data and a parity member): the
/// descriptor and the member entries come from its snapshot. Falsification, the same GET from a snapshot taken after
/// the delete: no stripe is found, and the lost data member is read without it (not local).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn s412_b1_allow_a_get_pinned_before_the_descriptor_drop_rebuilds_after_it() {
    use crate::exec::reclaim::Reclaimer;
    let bed = bed_sized("b1-pinned", M3_SEGMENT);
    let md = Mem::default();
    seed_unversioned_bucket(&md);
    let body = body();
    let new_body: Vec<u8> = body.iter().rev().copied().collect();
    let key: &[u8] = b"b1-pinned";
    let (old_req, old) = put_into(&bed, &md, key, &body, true, 0xEB, 0x53).await;
    // the GET's snapshot, taken before the overwrite and the descriptor's delete
    let pinned = md.rows.lock().unwrap().clone();
    let (new_req, new) = put_into(&bed, &md, key, &new_body, true, 0xEC, 0x54).await;
    let reclaim = Reclaimer::new(Duration::from_secs(3600), crate::stamp::tests::ANY);
    // as the PUT arm does after its commit (serve.rs `put`)
    reclaim.note(&ctx(), CAP);
    let unlinked = Box::pin(reclaim_passes(&bed, &md, &reclaim)).await;
    assert_eq!(
        unlinked, 0,
        "harness: the reclamation delay is still running"
    );
    assert_eq!(
        b1_descriptors(&md),
        vec![b1_stripe(0xEC)],
        "the overwritten version's 0x25 row is deleted, committed; the current one's stays"
    );
    let after = on_pools(&bed).await;
    kept(&after, &old, "the overwritten version, its delay running");
    kept(&after, &new, "the current version");
    // a snapshot taken after the delete (the falsification below)
    let now = md.rows.lock().unwrap().clone();
    let engine = engine(&bed, md);
    for lost in [&[0, 1][..], &[2, 5]] {
        let (got, e) = read_held(
            &engine,
            &old_req,
            VersionSelector::Current,
            pinned.clone(),
            scopes_without(&bed.pools, lost),
        )
        .await;
        assert!(
            e.is_none(),
            "pinned before the delete, lost {lost:?}: {e:?}"
        );
        assert!(
            got == body,
            "pinned before the delete, lost {lost:?}: {} bytes back, not the old version's",
            got.len()
        );
    }
    let (got, e) = read_held(
        &engine,
        &old_req,
        VersionSelector::Generation(old_req.generation),
        now,
        scopes_without(&bed.pools, &[0, 1]),
    )
    .await;
    assert!(
        got.is_empty() && matches!(e, Some(GetError::NotLocal)),
        "taken after the delete, lost [0, 1]: {} bytes, {e:?}",
        got.len()
    );
    reads_back(&bed, &engine, &new_req, &new_body, "the current version").await;
}

// ---- S4.12b R1a: a lost data member is repaired on demand (a degraded GET queues it, the reclaimer's pass repairs) -----

/// S4.12b R1a (plan S4.12b R1; SEAM-05 INV-IO-35, SEAM-04 §3.18 `rewrite_record`). Data member 1's bytes on disk are
/// corrupt. A GET reads the object back exact, rebuilding member 1, and queues it for repair. DENY: the same repair with
/// one rebuilt byte wrong writes nothing and leaves the row as it was. ALLOW: the product reclaimer's pass repairs it: the
/// row names a new copy on member 1's own pool, in another segment, with the same record ID and placement generation;
/// and the object then reads back exact with two OTHER pools lost (members 0 and 2), which needs the repaired member
/// (before the repair, that was three losses of a 4+2 stripe).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn s412b_r1a_a_corrupt_data_member_is_repaired_on_its_own_pool_and_survives_two_more_losses()
{
    use crate::exec::reclaim::Reclaimer;
    use nv_stx_format::locator::decode_locator;
    use nv_stx_object_io::pipeline::reclaim::COMPACTION_OPS;
    use nv_stx_object_io::pipeline::repair::{RepairQueue, Repaired, repair_member};

    let bed = bed("r1a-repair");
    let body = body();
    let (md, req) = put(&bed, b"r1a-repair", &body, true).await;
    let member = |md: &Mem, i: u32| {
        md.rows_of::<RecordDirectoryEntry>()
            .into_iter()
            .find(|e| e.stripe.as_ref().is_some_and(|s| s.member_index == i))
            .expect("the stripe's member")
    };
    // a GET engine reads its own copy of the rows (the snapshot double owns them)
    let copy = |md: &Mem| {
        let m = Mem::default();
        *m.rows.lock().unwrap() = md.rows.lock().unwrap().clone();
        m
    };
    let before = member(&md, 1);
    let old = decode_locator(&before.placements[0].locator).unwrap();
    corrupt(&bed.roots[1]);

    let queue = Arc::new(RepairQueue::new());
    let get = engine(&bed, copy(&md));
    assert!(get.set_repair_queue(Arc::clone(&queue)));
    reads_exact(&get, &req, &body, &bed.pools, &[]).await;
    // the oracle the repair is judged by: before it, members 0 and 2 lost besides the corrupt 1 is three losses
    let (got, e) = read(&get, &req, None, scopes_without(&bed.pools, &[0, 2])).await;
    refused("before the repair: [0, 2] + corrupt 1", &got, e);
    assert_eq!(queue.len(), 1, "the degraded GET queued member 1 once");

    // DENY: a rebuilt fragment that is not the descriptor's bytes is never written
    let c = ctx();
    let rc = super::super::reclaim_scope(&bed.pools[1].allocations, &c, CAP).unwrap();
    assert!(
        rc.ops.contains(COMPACTION_OPS),
        "harness: a writable allocation"
    );
    let mut taken = queue.take_all();
    assert_eq!(taken.len(), 1);
    assert_eq!(taken[0].replaces.allocation_id, old.allocation_id);
    let good = taken.pop().unwrap();
    let mut bad = good.clone();
    bad.payload[7] ^= 1;
    let bytes = walk(&bed.roots[1].0);
    let scope = MetadataScope::for_maintenance(
        &c,
        nv_stx_errors::Deadline::after(std::time::Instant::now(), Duration::from_secs(30)),
    );
    let mut mint = || Ok(CommitId::from_bytes(id16(0x7A, 0x01)).unwrap());
    let refused = repair_member(&md, &*bed.set, &scope, &rc, &bad, &mut mint)
        .await
        .unwrap();
    assert_eq!(refused, Repaired::NotSwitched);
    assert_eq!(walk(&bed.roots[1].0), bytes, "DENY: nothing written");
    assert_eq!(member(&md, 1), before, "DENY: the row is unchanged");

    // ALLOW: the reclaimer's pass repairs it
    assert!(queue.offer(good));
    let reclaim = Reclaimer::new(Duration::ZERO, crate::stamp::tests::ANY);
    assert!(reclaim.set_repair_queue(Arc::clone(&queue)));
    reclaim.note(&c, CAP);
    let run = Box::pin(reclaim.run_once(&md, &*bed.set, |ctx, cap| {
        bed.pools
            .iter()
            .filter_map(|p| {
                Some((
                    super::super::store_scope(&p.allocations, ctx, cap, StoreOps::READ)?,
                    super::super::reclaim_scope(&p.allocations, ctx, cap)?,
                ))
            })
            .collect()
    }))
    .await;
    assert_eq!(run.repaired_members, 1, "{run:?}");
    assert!(queue.is_empty());
    let after = member(&md, 1);
    let new = decode_locator(&after.placements[0].locator).unwrap();
    assert_eq!(after.record_id, before.record_id, "the same record");
    assert_eq!(after.stripe, before.stripe, "the same stripe member");
    assert_eq!(new.pool_id, old.pool_id, "on its own pool");
    assert_ne!(new.segment_id, old.segment_id, "in another segment");
    assert_eq!(
        after.placements[0].placement_generation, before.placements[0].placement_generation,
        "the placement generation is kept (INV-IO-35 reading)"
    );
    // members 0 and 2 lost as well: only the repaired member 1, member 3 and the parity are left
    let get = engine(&bed, copy(&md));
    reads_exact(&get, &req, &body, &bed.pools, &[0, 2]).await;
}

/// S4.12b R1a (XO MAJOR, 16 November 2026). After a restart the reclaimer has noted no namespace, and a namespace that
/// only serves GETs is never noted. A degraded GET of such a namespace queues its lost data member, and the reclaimer's
/// next pass still repairs it, under the relocation scope minted for the intent's own context and capability: the
/// queue never waits on a namespace the pass did not see.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn s412b_r1a_b_after_a_restart_a_get_only_namespace_member_is_still_repaired() {
    use crate::exec::reclaim::Reclaimer;
    use nv_stx_format::locator::decode_locator;
    use nv_stx_object_io::pipeline::repair::RepairQueue;

    let bed = bed("r1a-restart");
    let body = body();
    let (md, req) = put(&bed, b"r1a-restart", &body, true).await;
    let member = |md: &Mem, i: u32| {
        md.rows_of::<RecordDirectoryEntry>()
            .into_iter()
            .find(|e| e.stripe.as_ref().is_some_and(|s| s.member_index == i))
            .expect("the stripe's member")
    };
    let copy = |md: &Mem| {
        let m = Mem::default();
        *m.rows.lock().unwrap() = md.rows.lock().unwrap().clone();
        m
    };
    let before = member(&md, 1);
    let old = decode_locator(&before.placements[0].locator).unwrap();
    corrupt(&bed.roots[1]);

    // the restarted process: a fresh queue and a fresh reclaimer that has noted nothing (no PUT since the start)
    let queue = Arc::new(RepairQueue::new());
    let reclaim = Reclaimer::new(Duration::ZERO, crate::stamp::tests::ANY);
    assert!(reclaim.set_repair_queue(Arc::clone(&queue)));
    let get = engine(&bed, copy(&md));
    assert!(get.set_repair_queue(Arc::clone(&queue)));
    reads_exact(&get, &req, &body, &bed.pools, &[]).await;
    assert_eq!(queue.len(), 1, "the degraded GET queued member 1");

    let run = Box::pin(reclaim.run_once(&md, &*bed.set, |ctx, cap| {
        bed.pools
            .iter()
            .filter_map(|p| {
                Some((
                    super::super::store_scope(&p.allocations, ctx, cap, StoreOps::READ)?,
                    super::super::reclaim_scope(&p.allocations, ctx, cap)?,
                ))
            })
            .collect()
    }))
    .await;
    assert_eq!(run.repaired_members, 1, "{run:?}");
    assert!(queue.is_empty());
    let after = member(&md, 1);
    let new = decode_locator(&after.placements[0].locator).unwrap();
    assert_eq!(after.record_id, before.record_id, "the same record");
    assert_eq!(new.pool_id, old.pool_id, "on its own pool");
    assert_ne!(new.segment_id, old.segment_id, "in another segment");
    let get = engine(&bed, copy(&md));
    reads_exact(&get, &req, &body, &bed.pools, &[0, 2]).await;
}

/// S4.5 slice 3 (XO ruling 17 November 2026: a durability fix). Pool 1 is already past high-water when the data path
/// places its allocation (as `place_pool` does at the start), on a capacity whose used bytes are other data plus the
/// pool root's bytes on disk. Data member 1 is corrupt; a degraded GET queues its repair. DENY: with less than one
/// record free the repair reserve is spent: the reclaimer's scope carries no relocation ops and its pass drops the
/// repair, nothing written. ALLOW: placed with exactly one record free (99.99 % used, inside the reserve), the PUT path
/// is still refused with `PF_NO_CAPACITY`, yet the reclaimer's pass KEEPS the queued repair and COMPLETES it: the row
/// names a new copy on pool 1, the object reads back exact with two other pools lost, and the pool's used bytes rise,
/// past 80 % and never past usable. Falsifier: main's gate (never placed, so plain RECLAIM) drops the repair with "no
/// relocation scope", as the DENY half does.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn s45_a_pool_past_high_water_at_start_keeps_its_queued_repair_and_completes_it_in_the_reserve()
 {
    use super::super::placement::tests::node;
    use super::super::placement::{Capacity, PoolPlacement, WriteRefusal, write_allocation};
    use crate::exec::reclaim::Reclaimer;
    use nv_stx_format::locator::decode_locator;
    use nv_stx_object_io::pipeline::reclaim::REPAIR_OPS;
    use nv_stx_object_io::pipeline::repair::RepairQueue;
    /// `usable` bytes, of which `filler` (other data) and the pool root's bytes on disk are used.
    struct Filled {
        root: std::path::PathBuf,
        usable: u64,
        filler: Arc<AtomicU64>,
    }
    impl Capacity for Filled {
        fn sizes(&self) -> Option<(u64, u64)> {
            let used = self.filler.load(Ordering::SeqCst) + walk(&self.root);
            Some((self.usable, self.usable.saturating_sub(used)))
        }
    }
    let mut bed = bed("s45-reserve");
    let body = body();
    let (md, req) = put(&bed, b"s45-reserve", &body, true).await;
    let member = |md: &Mem, i: u32| {
        md.rows_of::<RecordDirectoryEntry>()
            .into_iter()
            .find(|e| e.stripe.as_ref().is_some_and(|s| s.member_index == i))
            .expect("the stripe's member")
    };
    let copy = |md: &Mem| {
        let m = Mem::default();
        *m.rows.lock().unwrap() = md.rows.lock().unwrap().clone();
        m
    };
    let before = member(&md, 1);
    let old = decode_locator(&before.placements[0].locator).unwrap();
    corrupt(&bed.roots[1]);
    let queue = Arc::new(RepairQueue::new());
    let get = engine(&bed, copy(&md));
    assert!(get.set_repair_queue(Arc::clone(&queue)));
    reads_exact(&get, &req, &body, &bed.pools, &[]).await;
    assert_eq!(queue.len(), 1, "the degraded GET queued member 1");
    let intent = queue.take_all().pop().unwrap();

    let slot = EngineLimits::DEFAULT.record_size;
    let root = bed.roots[1].0.clone();
    let usable = 64 * slot;
    let filler = Arc::new(AtomicU64::new(0));
    bed.pools[1].placement = Some(PoolPlacement::new(
        node(),
        nv_stx_topology::placement::OpaquePoolRef::new(bed.pools[1].id),
        Box::new(Filled {
            root: root.clone(),
            usable,
            filler: Arc::clone(&filler),
        }),
    ));
    // pool 1's allocation placed as the start places it, with `free` bytes free
    let place_at = |bed: &mut Bed, free: u64| {
        filler.store(usable - free - walk(&root), Ordering::SeqCst);
        let allocations = std::mem::take(&mut bed.pools[1].allocations);
        let p = bed.pools[1].placement.as_ref().unwrap();
        let placed = placement::place_pool(p, allocations, std::time::Instant::now());
        bed.pools[1].allocations = placed;
    };
    let c = ctx();
    let (tenant, namespace) = (
        *c.scope().tenant.as_bytes(),
        *c.scope().namespace.as_bytes(),
    );
    let reclaim = Reclaimer::new(Duration::ZERO, crate::stamp::tests::ANY);
    assert!(reclaim.set_repair_queue(Arc::clone(&queue)));
    let pass = |bed: &Bed| {
        bed.pools
            .iter()
            .filter_map(|p| {
                Some((
                    super::super::store_scope(&p.allocations, &c, CAP, StoreOps::READ)?,
                    super::super::reclaim_scope(&p.allocations, &c, CAP)?,
                ))
            })
            .collect::<Vec<_>>()
    };

    // DENY: less than one record free, the reserve is spent: the repair is dropped and nothing is written
    place_at(&mut bed, slot - 1);
    let rc = super::super::reclaim_scope(&bed.pools[1].allocations, &c, CAP).unwrap();
    assert!(!rc.ops.contains(REPAIR_OPS), "DENY: {:?}", rc.ops);
    let bytes = walk(&root);
    assert!(queue.offer(intent.clone()));
    let run = Box::pin(reclaim.run_once(&md, &*bed.set, |_, _| pass(&bed))).await;
    assert_eq!(run.repaired_members, 0, "DENY: {run:?}");
    assert!(queue.is_empty(), "DENY: the repair is dropped, never held");
    assert_eq!(member(&md, 1), before, "DENY: the row is unchanged");
    assert_eq!(walk(&root), bytes, "DENY: nothing written");

    // ALLOW: exactly one record free, past high-water, inside the reserve
    place_at(&mut bed, slot);
    let used_before = filler.load(Ordering::SeqCst) + walk(&root);
    assert_eq!(used_before, usable - slot, "harness: one record free");
    assert!(
        u128::from(used_before) * 100 > u128::from(usable) * 80,
        "harness: past high-water"
    );
    let put = write_allocation(
        &bed.pools[1].allocations,
        bed.pools[1].placement.as_ref(),
        tenant,
        namespace,
        std::time::Instant::now(),
    )
    .map(|_| ());
    assert!(
        matches!(put, Err(WriteRefusal::Refused(r)) if r.code() == nv_stx_errors::pf::PF_NO_CAPACITY),
        "the PUT path stays refused: {put:?}"
    );
    let rc = super::super::reclaim_scope(&bed.pools[1].allocations, &c, CAP).unwrap();
    assert!(rc.ops.contains(REPAIR_OPS), "{:?}", rc.ops);
    assert_eq!(
        rc.allocation.as_bytes(),
        &bed.pools[1].allocations[0].id,
        "the reserve scope is the allocation's own, on its own pool"
    );
    assert!(queue.offer(intent));
    let run = Box::pin(reclaim.run_once(&md, &*bed.set, |_, _| pass(&bed))).await;
    assert_eq!(run.repaired_members, 1, "{run:?}");
    assert!(queue.is_empty());
    let after = member(&md, 1);
    let new = decode_locator(&after.placements[0].locator).unwrap();
    assert_eq!(after.record_id, before.record_id, "the same record");
    assert_eq!(new.pool_id, old.pool_id, "placed on its own pool");
    assert_ne!(new.segment_id, old.segment_id, "in another segment");
    let used_after = filler.load(Ordering::SeqCst) + walk(&root);
    assert!(used_after > used_before, "{used_before} -> {used_after}");
    assert!(
        u128::from(used_after) * 100 > u128::from(usable) * 80,
        "past 80 %: {used_after} of {usable}"
    );
    assert!(
        used_after <= usable,
        "never past usable: {used_after} of {usable}"
    );
    let get = engine(&bed, copy(&md));
    reads_exact(&get, &req, &body, &bed.pools, &[0, 2]).await;
}

/// S4.12b R1b (plan S4.12b R1). Data member 1 and PARITY member 4 are corrupt on disk. A GET reads the object back
/// exact: it rebuilds member 1 from members 0, 2, 3 and 5, finding parity member 4 unreadable on the way, and queues
/// both: member 1 with its rebuilt bytes, member 4 with its parity re-encoded by the stripe's coder. Before the repair,
/// members 0 and 2 lost besides the corrupt 1 and 4 is refused (four losses of a 4+2 stripe). The reclaimer's pass
/// repairs both, each on its own pool in another segment under the same record ID; the object then reads back exact
/// with members 0 and 2 lost, which needs both repaired members (1, 3, 4 and 5 are the only ones left).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn s412b_r1b_a_corrupt_parity_member_found_by_a_rebuild_is_re_encoded_and_repaired() {
    use crate::exec::reclaim::Reclaimer;
    use nv_stx_format::locator::decode_locator;
    use nv_stx_object_io::pipeline::repair::RepairQueue;

    let bed = bed("r1b-parity");
    let body = body();
    let (md, req) = put(&bed, b"r1b-parity", &body, true).await;
    let member = |md: &Mem, i: u32| {
        md.rows_of::<RecordDirectoryEntry>()
            .into_iter()
            .find(|e| e.stripe.as_ref().is_some_and(|s| s.member_index == i))
            .expect("the stripe's member")
    };
    let copy = |md: &Mem| {
        let m = Mem::default();
        *m.rows.lock().unwrap() = md.rows.lock().unwrap().clone();
        m
    };
    let before: Vec<_> = [1, 4].map(|i| member(&md, i)).into();
    corrupt(&bed.roots[1]);
    corrupt(&bed.roots[4]);

    let queue = Arc::new(RepairQueue::new());
    let get = engine(&bed, copy(&md));
    assert!(get.set_repair_queue(Arc::clone(&queue)));
    reads_exact(&get, &req, &body, &bed.pools, &[]).await;
    let (got, e) = read(&get, &req, None, scopes_without(&bed.pools, &[0, 2])).await;
    refused("before the repair: [0, 2] + corrupt 1 and 4", &got, e);
    assert_eq!(
        queue.len(),
        2,
        "the degraded GET queued data member 1 and parity member 4"
    );

    let reclaim = Reclaimer::new(Duration::ZERO, crate::stamp::tests::ANY);
    assert!(reclaim.set_repair_queue(Arc::clone(&queue)));
    let run = Box::pin(reclaim.run_once(&md, &*bed.set, |ctx, cap| {
        bed.pools
            .iter()
            .filter_map(|p| {
                Some((
                    super::super::store_scope(&p.allocations, ctx, cap, StoreOps::READ)?,
                    super::super::reclaim_scope(&p.allocations, ctx, cap)?,
                ))
            })
            .collect()
    }))
    .await;
    assert_eq!(run.repaired_members, 2, "{run:?}");
    assert!(queue.is_empty());
    for (i, b) in [1u32, 4].into_iter().zip(&before) {
        let after = member(&md, i);
        let (old, new) = (
            decode_locator(&b.placements[0].locator).unwrap(),
            decode_locator(&after.placements[0].locator).unwrap(),
        );
        assert_eq!(after.record_id, b.record_id, "member {i}: the same record");
        assert_eq!(new.pool_id, old.pool_id, "member {i}: on its own pool");
        assert_ne!(
            new.segment_id, old.segment_id,
            "member {i}: in another segment"
        );
        assert_eq!(
            after.placements[0].placement_generation, b.placements[0].placement_generation,
            "member {i}: the placement generation is kept"
        );
    }
    let get = engine(&bed, copy(&md));
    reads_exact(&get, &req, &body, &bed.pools, &[0, 2]).await;
}

/// S4.12b R1c (plan S4.12b R1; Rob q125). A one-record object written as 3 copies (pools 0, 1, 2) whose first copy is
/// corrupt on disk. A GET reads it back exact from the second copy and queues the first for repair from it. Before the
/// repair, the object with pools 1 and 2 lost is refused (only the corrupt copy is left). The reclaimer's pass reads the
/// second copy whole and rewrites the first under the same record ID on its own pool, in another segment; only that
/// placement of the row changes. The object then reads back exact with pools 1 and 2 lost, from the repaired copy.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn s412b_r1c_a_corrupt_copy_is_rewritten_from_the_copy_read_and_survives_losing_the_others() {
    use crate::exec::reclaim::Reclaimer;
    use nv_stx_format::locator::decode_locator;
    use nv_stx_object_io::pipeline::repair::RepairQueue;

    let bed = bed("r1c-copy");
    let md = Mem::default();
    seed_unversioned_bucket(&md);
    let body = body_of((2 << 20) + 777);
    let (req, records) = put_copied_into(&bed, &md, b"r1c-copy", &body, 4 << 20, 0xE7, 0x33).await;
    assert_eq!(records.len(), 1, "harness: one record");
    let entry = |md: &Mem| {
        md.rows_of::<RecordDirectoryEntry>()
            .into_iter()
            .find(|e| e.record_id.as_slice() == records[0].as_bytes().as_slice())
            .expect("the record's entry")
    };
    let copy = |md: &Mem| {
        let m = Mem::default();
        *m.rows.lock().unwrap() = md.rows.lock().unwrap().clone();
        m
    };
    let before = entry(&md);
    assert_eq!(before.placements.len(), 3, "harness: three copies");
    corrupt(&bed.roots[0]);

    let queue = Arc::new(RepairQueue::new());
    let get = engine(&bed, copy(&md));
    assert!(get.set_repair_queue(Arc::clone(&queue)));
    let (got, e) = read(&get, &req, None, scopes_without(&bed.pools, &[])).await;
    assert!(e.is_none() && got == body, "the next copy serves it: {e:?}");
    assert_eq!(queue.len(), 1, "the GET queued the corrupt copy");
    // the oracle: before the repair, copies 1 and 2 lost leaves only the corrupt copy 0, refused as q125's last copy
    let (got, e) = read(&get, &req, None, scopes_without(&bed.pools, &[1, 2])).await;
    assert!(got.is_empty(), "{} bytes released", got.len());
    let e = e.expect("before the repair: copies 1 and 2 lost, copy 0 corrupt: refused");
    assert_eq!(
        e.into_error().code(),
        nv_stx_errors::pf::PF_CHECKSUM_MISMATCH
    );

    let reclaim = Reclaimer::new(Duration::ZERO, crate::stamp::tests::ANY);
    assert!(reclaim.set_repair_queue(Arc::clone(&queue)));
    let run = Box::pin(reclaim.run_once(&md, &*bed.set, |ctx, cap| {
        bed.pools
            .iter()
            .filter_map(|p| {
                Some((
                    super::super::store_scope(&p.allocations, ctx, cap, StoreOps::READ)?,
                    super::super::reclaim_scope(&p.allocations, ctx, cap)?,
                ))
            })
            .collect()
    }))
    .await;
    assert_eq!(run.repaired_members, 1, "{run:?}");
    assert!(queue.is_empty());
    let after = entry(&md);
    let (old, new) = (
        decode_locator(&before.placements[0].locator).unwrap(),
        decode_locator(&after.placements[0].locator).unwrap(),
    );
    assert_eq!(new.pool_id, old.pool_id, "on its own pool");
    assert_ne!(new.segment_id, old.segment_id, "in another segment");
    assert_eq!(
        after.placements[0].placement_generation, before.placements[0].placement_generation,
        "the placement generation is kept"
    );
    assert_eq!(
        after.placements[1..],
        before.placements[1..],
        "the other copies are untouched"
    );
    // copies 1 and 2 lost: only the repaired copy 0 is left, read whole and by a range
    let get = engine(&bed, copy(&md));
    let (got, e) = read(&get, &req, None, scopes_without(&bed.pools, &[1, 2])).await;
    assert!(e.is_none() && got == body, "after the repair, whole: {e:?}");
    let at = 65536 + 100;
    let (got, e) = read(
        &get,
        &req,
        Some((at, at + 4096)),
        scopes_without(&bed.pools, &[1, 2]),
    )
    .await;
    assert!(
        e.is_none() && got == body[at..at + 4096],
        "after the repair, a range: {e:?}"
    );
}

/// S4.12b R1e (XO MAJOR, 16 November 2026). Parity member 4 of a 4+2 stripe is corrupt on disk and every data member
/// reads, so a GET reads the object back exact without reading parity and finds nothing (the silent loss of redundancy
/// R1b left). Before the repair, data members 0 and 1 lost (which needs both parity members) is refused. The
/// reclaimer's first pass scrubs the stripe's parity, finds member 4 unreadable, re-encodes it from the data and queues
/// it; its next pass repairs it on its own pool in another segment under the same record ID and placement generation.
/// The object then reads back exact with data members 0 and 1 lost.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn s412b_r1e_a_corrupt_parity_member_no_get_reads_is_found_by_the_scrub_and_repaired() {
    use crate::exec::reclaim::Reclaimer;
    use nv_stx_format::locator::decode_locator;
    use nv_stx_object_io::pipeline::repair::RepairQueue;

    let bed = bed("r1e-scrub");
    let body = body();
    let (md, req) = put(&bed, b"r1e-scrub", &body, true).await;
    let member = |md: &Mem, i: u32| {
        md.rows_of::<RecordDirectoryEntry>()
            .into_iter()
            .find(|e| e.stripe.as_ref().is_some_and(|s| s.member_index == i))
            .expect("the stripe's member")
    };
    let copy = |md: &Mem| {
        let m = Mem::default();
        *m.rows.lock().unwrap() = md.rows.lock().unwrap().clone();
        m
    };
    let before = member(&md, 4);
    corrupt(&bed.roots[4]);

    let queue = Arc::new(RepairQueue::new());
    let get = engine(&bed, copy(&md));
    assert!(get.set_repair_queue(Arc::clone(&queue)));
    reads_exact(&get, &req, &body, &bed.pools, &[]).await;
    assert_eq!(
        queue.len(),
        0,
        "a GET that reads every data member never reads parity"
    );
    let (got, e) = read(&get, &req, None, scopes_without(&bed.pools, &[0, 1])).await;
    refused("before the repair: [0, 1] + corrupt parity 4", &got, e);

    let reclaim = Reclaimer::new(Duration::ZERO, crate::stamp::tests::ANY);
    assert!(reclaim.set_repair_queue(Arc::clone(&queue)));
    assert!(reclaim.set_parity_coder(crate::ec::tests::test_coder()));
    reclaim.note(&ctx(), CAP);
    let scopes = |ctx: &nv_stx_types::context::RequestContext,
                  cap: [u8; 16]|
     -> Vec<(StoreScope, StoreScope)> {
        bed.pools
            .iter()
            .filter_map(|p| {
                Some((
                    super::super::store_scope(&p.allocations, ctx, cap, StoreOps::READ)?,
                    super::super::reclaim_scope(&p.allocations, ctx, cap)?,
                ))
            })
            .collect()
    };
    let first = Box::pin(reclaim.run_once(&md, &*bed.set, scopes)).await;
    assert_eq!(
        first.scrub_bad, 1,
        "the scrub found parity member 4: {first:?}"
    );
    assert_eq!(queue.len(), 1, "and queued it");
    let second = Box::pin(reclaim.run_once(&md, &*bed.set, scopes)).await;
    assert_eq!(second.repaired_members, 1, "{second:?}");
    assert!(queue.is_empty());
    let after = member(&md, 4);
    let (old, new) = (
        decode_locator(&before.placements[0].locator).unwrap(),
        decode_locator(&after.placements[0].locator).unwrap(),
    );
    assert_eq!(after.record_id, before.record_id, "the same record");
    assert_eq!(new.pool_id, old.pool_id, "on its own pool");
    assert_ne!(new.segment_id, old.segment_id, "in another segment");
    assert_eq!(
        after.placements[0].placement_generation, before.placements[0].placement_generation,
        "the placement generation is kept"
    );
    let get = engine(&bed, copy(&md));
    reads_exact(&get, &req, &body, &bed.pools, &[0, 1]).await;
}

/// S4.12b R1e-2 (XO MAJOR, 16 November 2026: the scrub read parity only, so a lost DATA member of a record no request
/// reads stayed one member short until a second fault; MVP §11 L812).
/// - DENY: an intact record: the reclaimer's pass scrubs its stripe and finds and queues nothing.
/// - Then data member 1 of the 4+2 stripe is corrupt on disk, every parity member reads, and no GET touches the record.
///   The first pass scrubs the stripe, finds member 1 unreadable and queues it with its rebuilt bytes; the next pass
///   repairs it on its own pool in another segment under the same record ID and placement generation (SEAM-04
///   INV-PF-20). The object then reads back exact with members 0 and 4 lost, which needs the repaired member 1.
/// - ALLOW (a lost parity member still repairs): `s412b_r1e_a_corrupt_parity_member_no_get_reads_is_found_by_the_scrub_and_repaired`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn s412b_r1e2_a_lost_data_member_no_request_reads_is_found_by_the_scrub_and_repaired() {
    use crate::exec::reclaim::Reclaimer;
    use nv_stx_format::locator::decode_locator;
    use nv_stx_object_io::pipeline::repair::RepairQueue;

    let bed = bed("r1e2-scrub");
    let body = body();
    let (md, req) = put(&bed, b"r1e2-scrub", &body, true).await;
    let member = |md: &Mem, i: u32| {
        md.rows_of::<RecordDirectoryEntry>()
            .into_iter()
            .find(|e| e.stripe.as_ref().is_some_and(|s| s.member_index == i))
            .expect("the stripe's member")
    };
    let copy = |md: &Mem| {
        let m = Mem::default();
        *m.rows.lock().unwrap() = md.rows.lock().unwrap().clone();
        m
    };
    let queue = Arc::new(RepairQueue::new());
    let reclaim = Reclaimer::new(Duration::ZERO, crate::stamp::tests::ANY);
    assert!(reclaim.set_repair_queue(Arc::clone(&queue)));
    assert!(reclaim.set_parity_coder(crate::ec::tests::test_coder()));
    reclaim.note(&ctx(), CAP);
    let scopes = |ctx: &nv_stx_types::context::RequestContext,
                  cap: [u8; 16]|
     -> Vec<(StoreScope, StoreScope)> {
        bed.pools
            .iter()
            .filter_map(|p| {
                Some((
                    super::super::store_scope(&p.allocations, ctx, cap, StoreOps::READ)?,
                    super::super::reclaim_scope(&p.allocations, ctx, cap)?,
                ))
            })
            .collect()
    };

    // DENY: an intact record queues nothing
    let intact = Box::pin(reclaim.run_once(&md, &*bed.set, scopes)).await;
    assert_eq!(intact.scrub_bad, 0, "an intact stripe: {intact:?}");
    assert_eq!(intact.repaired_members, 0, "{intact:?}");
    assert!(queue.is_empty(), "an intact record queues nothing");

    let before = member(&md, 1);
    corrupt(&bed.roots[1]);
    let first = Box::pin(reclaim.run_once(&md, &*bed.set, scopes)).await;
    assert_eq!(
        first.scrub_bad, 1,
        "the scrub found data member 1: {first:?}"
    );
    assert_eq!(queue.len(), 1, "and queued it");
    let second = Box::pin(reclaim.run_once(&md, &*bed.set, scopes)).await;
    assert_eq!(second.repaired_members, 1, "{second:?}");
    assert!(queue.is_empty());
    let after = member(&md, 1);
    let (old, new) = (
        decode_locator(&before.placements[0].locator).unwrap(),
        decode_locator(&after.placements[0].locator).unwrap(),
    );
    assert_eq!(after.record_id, before.record_id, "the same record");
    assert_eq!(new.pool_id, old.pool_id, "on its own pool");
    assert_ne!(new.segment_id, old.segment_id, "in another segment");
    assert_eq!(
        after.placements[0].placement_generation, before.placements[0].placement_generation,
        "the placement generation is kept"
    );
    let get = engine(&bed, copy(&md));
    reads_exact(&get, &req, &body, &bed.pools, &[0, 4]).await;
}

/// S4.12b R1e (XO MAJOR M2, 16 November 2026; SEAM-04 INV-PF-06, SEAM-03 INV-MD-07). The scrub is namespace-bound.
/// Parity member 4 is corrupt, so a scrub that reaches the stripe finds it.
/// - DENY: the scrub under another namespace's context (same tenant), even holding the owner's READ store scopes,
///   reads nothing of the stripe and queues nothing (its metadata scope does not reach the stripe's rows).
/// - ALLOW: the same scrub under the owner's context finds parity member 4 and queues it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn s412b_r1e_b_the_scrub_of_another_namespace_reaches_no_stripe() {
    use crate::exec::audit_sealer::run_tests::{ctx_for, tid};
    use nv_stx_object_io::pipeline::get::scrub_stripe;
    use nv_stx_object_io::pipeline::repair::RepairQueue;
    use nv_stx_types::context::{BucketEncryptionSummary, EncryptionSummary};

    let bed = bed("r1e-deny");
    let body = body();
    let (md, req) = put(&bed, b"r1e-deny", &body, true).await;
    let parity = md
        .rows_of::<RecordDirectoryEntry>()
        .into_iter()
        .find(|e| e.stripe.as_ref().is_some_and(|s| s.member_index == 4))
        .expect("parity member 4");
    let stripe = nv_stx_types::id::EcGroupId::from_bytes(
        <[u8; 16]>::try_from(parity.stripe.unwrap().stripe_id.as_slice()).unwrap(),
    )
    .unwrap();
    corrupt(&bed.roots[4]);

    let owner = ctx();
    let mut other_ns = *owner.scope();
    other_ns.namespace = tid(0x77);
    let other = ctx_for(
        other_ns,
        BucketEncryptionSummary {
            id: tid(0x0E),
            mode: EncryptionSummary::None,
            security_domain: tid(0x0F),
        },
    );
    // the owner's READ scopes on every pool: the worst case, a scrub holding store scopes it should not
    let reads: Vec<Arc<StoreScope>> = bed
        .pools
        .iter()
        .filter_map(|p| super::super::store_scope(&p.allocations, &owner, CAP, StoreOps::READ))
        .map(Arc::new)
        .collect();
    let coder = crate::ec::tests::test_coder();
    let queue = Arc::new(RepairQueue::new());
    let deadline =
        || nv_stx_errors::Deadline::after(std::time::Instant::now(), Duration::from_secs(30));

    // DENY
    let denied = scrub_stripe(
        &md,
        &*bed.set,
        &MetadataScope::for_maintenance(&other, deadline()),
        &coder,
        &queue,
        &other,
        &reads,
        req.bucket,
        &req.key,
        stripe,
        None,
        None,
    )
    .await;
    assert!(
        !matches!(denied, Ok(Some(_))),
        "DENY: another namespace's scrub reached the stripe: {denied:?}"
    );
    assert!(queue.is_empty(), "DENY: nothing queued");

    // ALLOW
    let found = scrub_stripe(
        &md,
        &*bed.set,
        &MetadataScope::for_maintenance(&owner, deadline()),
        &coder,
        &queue,
        &owner,
        &reads,
        req.bucket,
        &req.key,
        stripe,
        None,
        None,
    )
    .await
    .unwrap();
    assert_eq!(
        found,
        Some(vec![4]),
        "ALLOW: the owner's scrub finds parity member 4"
    );
    assert_eq!(queue.len(), 1, "ALLOW: and queues it");
}

/// S4.12b M3 (nv-stx7's M1, M2): the kernel's own scrub context for [`ctx`]'s namespace, minted by
/// `mint_scrub_context` from a live view of this test's storage instance (admitted now, the namespace Active).
pub(in crate::exec) fn scrub_ctx() -> Arc<nv_stx_types::context::RequestContext> {
    use nv_stx_kernel::authority::{LiveNamespace, LocalService, mint_scrub_context};
    let base = ctx();
    let local = LocalService {
        issuer: base.issuer(),
        admission: *base.admission(),
    };
    let live = crate::exec::bench_replay::RecoveryLive {
        local,
        admission: Some(local.admission),
        scope: *base.scope(),
        namespace: Some(LiveNamespace {
            profile: *base.profile(),
            policy_generation: base.policy_generation(),
            storage_format: base.storage_format(),
            namespace_epoch: base.fencing().namespace_epoch,
        }),
        buckets: std::collections::HashMap::new(),
        versioned: Default::default(),
    };
    mint_scrub_context(
        &live,
        &local,
        *base.scope(),
        nv_stx_types::id::ClusterId::from_bytes([0x12; 16]).unwrap(),
        nv_stx_types::id::RequestId::from_bytes([0x5C; 16]).unwrap(),
        nv_stx_errors::Deadline::after(std::time::Instant::now(), Duration::from_secs(600)),
    )
    .expect("the kernel mints the scrub context")
}

/// S4.12b M3: a scrub mint that answers `ctx` (the kernel's, in the product) for every seed, or refuses every one.
struct SeedMint {
    seeds: Vec<nv_stx_types::scope::NamespaceScope>,
    ctx: Option<Arc<nv_stx_types::context::RequestContext>>,
    minted: std::sync::atomic::AtomicUsize,
}

impl crate::exec::reclaim::ScrubMint for SeedMint {
    fn seeds(&self) -> Vec<nv_stx_types::scope::NamespaceScope> {
        self.seeds.clone()
    }
    fn mint(
        &self,
        _scope: nv_stx_types::scope::NamespaceScope,
    ) -> crate::exec::reclaim::ScrubMinted<'_> {
        self.minted
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let got = self
            .ctx
            .clone()
            .map(|ctx| crate::exec::reclaim::ScrubSpace {
                ctx,
                capability: CAP,
            });
        Box::pin(async move { got })
    }
}

/// S4.12b M3 (XO ruling option A, 16 November 2026). The namespace is never noted (no PUT, GET or DELETE reaches this
/// reclaimer, as for an archival namespace after a restart), and parity member 4 of its 4+2 stripe is corrupt. DENY:
/// while the kernel refuses its scrub context, a pass scrubs nothing and queues nothing. ALLOW: with the kernel's scrub
/// context for the namespace with pools (minted by the kernel; its maintenance scope is the restricted ParityScrub, which
/// the harness's scope gate enforces), the first pass scrubs the stripe and queues member 4, the next repairs it
/// (no compaction, sweep or orphan: the namespace is scrubbed only), and the object then reads back exact with data
/// members 0 and 1 lost.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn s412b_m3_an_unnoted_namespace_with_pools_is_scrubbed_and_repaired() {
    use crate::exec::reclaim::Reclaimer;
    use nv_stx_object_io::pipeline::repair::RepairQueue;

    let bed = bed("m3-seed");
    let body = body();
    let (md, req) = put(&bed, b"m3-seed", &body, true).await;
    corrupt(&bed.roots[4]);
    let scopes = |ctx: &nv_stx_types::context::RequestContext,
                  cap: [u8; 16]|
     -> Vec<(StoreScope, StoreScope)> {
        bed.pools
            .iter()
            .filter_map(|p| {
                Some((
                    super::super::store_scope(&p.allocations, ctx, cap, StoreOps::READ)?,
                    super::super::reclaim_scope(&p.allocations, ctx, cap)?,
                ))
            })
            .collect()
    };
    let seeds = vec![*ctx().scope()];

    // DENY: the kernel refuses the namespace's scrub context this pass
    let queue = Arc::new(RepairQueue::new());
    let refused_reclaim = Reclaimer::new(Duration::ZERO, crate::stamp::tests::ANY);
    assert!(refused_reclaim.set_repair_queue(Arc::clone(&queue)));
    assert!(refused_reclaim.set_parity_coder(crate::ec::tests::test_coder()));
    assert!(refused_reclaim.set_scrub_mint(Box::new(SeedMint {
        seeds: seeds.clone(),
        ctx: None,
        minted: std::sync::atomic::AtomicUsize::new(0),
    })));
    let run = Box::pin(refused_reclaim.run_once(&md, &*bed.set, scopes)).await;
    assert_eq!(run.scrub_bad, 0, "a refused mint scrubs nothing: {run:?}");
    assert!(queue.is_empty(), "and queues nothing");

    // ALLOW: the kernel's scrub context for the un-noted namespace
    let queue = Arc::new(RepairQueue::new());
    let reclaim = Reclaimer::new(Duration::ZERO, crate::stamp::tests::ANY);
    assert!(reclaim.set_repair_queue(Arc::clone(&queue)));
    assert!(reclaim.set_parity_coder(crate::ec::tests::test_coder()));
    assert!(reclaim.set_scrub_mint(Box::new(SeedMint {
        seeds,
        ctx: Some(scrub_ctx()),
        minted: std::sync::atomic::AtomicUsize::new(0),
    })));
    let first = Box::pin(reclaim.run_once(&md, &*bed.set, scopes)).await;
    assert_eq!(
        first.scrub_bad, 1,
        "the un-noted namespace's scrub found parity member 4: {first:?}"
    );
    assert_eq!(queue.len(), 1, "and queued it");
    assert_eq!(
        (
            first.unlinked_segments,
            first.relocated_records,
            first.compact_candidates
        ),
        (0, 0, 0),
        "scrubbed only"
    );
    let second = Box::pin(reclaim.run_once(&md, &*bed.set, scopes)).await;
    assert_eq!(second.repaired_members, 1, "{second:?}");
    assert!(queue.is_empty());
    let copy = Mem::default();
    *copy.rows.lock().unwrap() = md.rows.lock().unwrap().clone();
    let get = engine(&bed, copy);
    reads_exact(&get, &req, &body, &bed.pools, &[0, 1]).await;
}

/// S4.12b M3 DENY (SEAM-14 owner nv-stx7's ruling M1, 16 November 2026): read-only is enforced at the scope, not by the
/// reclaimer's scrub-only flag. Under the kernel's scrub context, every destructive step of the reclaimer called
/// directly (handoff retire, outbox trim, sweep, compaction) is MD_SCOPE_VIOLATION; its relocation scope carries no
/// RECLAIM (the pool refuses every unlink); its maintenance scope's gate refuses a delete and any write but a repair's
/// placement switch; and noted as an ordinary namespace (no scrub-only flag), a pass deletes, retires and relocates
/// nothing. PRESERVE: the same steps under the PUT's own context are not refused by the scope.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn s412b_m3_a_scrub_context_deletes_nothing_whatever_the_reclaimer_flag() {
    use crate::exec::reclaim::Reclaimer;
    use nv_stx_encoded_store::store::SegmentRef;
    use nv_stx_metadata::authority::{
        FAMILY_OBJECT_VERSION, FAMILY_OUTBOX_EVENT, FAMILY_PUBLICATION_MARKER,
        FAMILY_RECORD_DIRECTORY, MetadataScope, ScopePurpose,
    };
    use nv_stx_metadata::key::DomainClass;
    use nv_stx_metadata::scope_gate::{FamilyOp, family_admitted};
    use nv_stx_object_io::pipeline::reclaim::{
        CompactSegment, DeadSegment, LiveLeases, apply_compaction, apply_sweep, consume_handoffs,
        trim_outbox,
    };

    let bed = bed("m3-deny");
    let body = body();
    let (md, _req) = put(&bed, b"m3-deny", &body, true).await;
    let rows_before = md.rows.lock().unwrap().clone();
    let scrub = scrub_ctx();
    let deadline =
        || nv_stx_errors::Deadline::after(std::time::Instant::now(), Duration::from_secs(60));
    let scope = MetadataScope::for_maintenance(&scrub, deadline());
    assert_eq!(scope.purpose(), ScopePurpose::ParityScrub);
    let violation = nv_stx_errors::md::MD_SCOPE_VIOLATION;
    let mut mint = || Ok(nv_stx_types::id::CommitId::from_bytes([0x3C; 16]).unwrap());
    let bucket = ctx().bucket().unwrap().bucket;
    let live = LiveLeases::default();
    let e = consume_handoffs(&md, &scope, 0, bucket, &live, 1, 1, &mut mint)
        .await
        .unwrap_err();
    assert_eq!(e.code(), violation, "retire (handoffs)");
    let e = trim_outbox(&md, &scope, 0, &[], &[], bucket, i64::MAX, &mut mint)
        .await
        .unwrap_err();
    assert_eq!(e.code(), violation, "outbox trim");
    let rc = super::super::reclaim_scope(&bed.pools[0].allocations, &scrub, CAP)
        .expect("the scrub's relocation scope");
    assert!(
        !rc.ops.contains(StoreOps::RECLAIM),
        "a scrub relocation scope never unlinks: {:?}",
        rc.ops
    );
    let segment = SegmentRef {
        segment_id: [0x5E; 16],
        segment_generation: 1,
    };
    let dead = DeadSegment {
        segment,
        records: vec![],
        leases: vec![],
    };
    let e = apply_sweep(&md, &*bed.set, &scope, &rc, &dead, u64::MAX, 0, None)
        .await
        .unwrap_err();
    assert_eq!(e.code(), violation, "sweep");
    let compact = CompactSegment {
        segment,
        live: vec![],
        dead: 1,
        live_bytes: 0,
    };
    let e = apply_compaction(&md, &*bed.set, &scope, &rc, &compact, &mut mint)
        .await
        .unwrap_err();
    assert_eq!(e.code(), violation, "compaction");
    // the gate of its maintenance scope: reads, and a repair's switch and marker; nothing else
    let ns = DomainClass::Namespace;
    let p = ScopePurpose::ParityScrub;
    assert!(family_admitted(
        p,
        ns,
        FAMILY_RECORD_DIRECTORY,
        FamilyOp::Put
    ));
    assert!(family_admitted(
        p,
        ns,
        FAMILY_PUBLICATION_MARKER,
        FamilyOp::Put
    ));
    assert!(family_admitted(p, ns, FAMILY_OBJECT_VERSION, FamilyOp::Get));
    assert!(family_admitted(
        p,
        ns,
        FAMILY_RECORD_DIRECTORY,
        FamilyOp::Scan
    ));
    assert!(!family_admitted(
        p,
        ns,
        FAMILY_RECORD_DIRECTORY,
        FamilyOp::Delete
    ));
    assert!(!family_admitted(
        p,
        ns,
        FAMILY_OBJECT_VERSION,
        FamilyOp::Put
    ));
    assert!(!family_admitted(p, ns, FAMILY_OUTBOX_EVENT, FamilyOp::Put));
    assert!(!family_admitted(
        p,
        DomainClass::Administrative,
        FAMILY_RECORD_DIRECTORY,
        FamilyOp::Get
    ));
    // noted as an ordinary namespace (scrub-only flag false): a pass changes no row
    let reclaim = Reclaimer::new(Duration::ZERO, crate::stamp::tests::ANY);
    reclaim.note(&scrub, CAP);
    let run = Box::pin(reclaim.run_once(&md, &*bed.set, |ctx, cap| {
        bed.pools
            .iter()
            .filter_map(|p| {
                Some((
                    super::super::store_scope(&p.allocations, ctx, cap, StoreOps::READ)?,
                    super::super::reclaim_scope(&p.allocations, ctx, cap)?,
                ))
            })
            .collect()
    }))
    .await;
    assert_eq!(
        (
            run.retired_rows,
            run.unlinked_segments,
            run.relocated_records,
            run.trimmed
        ),
        (0, 0, 0, 0),
        "{run:?}"
    );
    assert!(*md.rows.lock().unwrap() == rows_before, "no row changed");
    // PRESERVE: under the PUT's own context the scope refuses none of these steps
    let put_scope = MetadataScope::for_maintenance(&ctx(), deadline());
    assert_eq!(put_scope.purpose(), ScopePurpose::GcPlanning);
    assert!(nv_stx_object_io::pipeline::reclaim::refuse_scrub(&put_scope).is_ok());
}

/// S4.12b R1d / R1d-2: one reclaimer pass with pool `lost` not open (every other pool's READ and relocation scopes).
fn pass_without<'a>(
    bed: &'a Bed,
    md: &'a Mem,
    reclaim: &'a crate::exec::reclaim::Reclaimer,
    lost: Option<usize>,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = crate::exec::reclaim::ReclaimRun> + 'a>> {
    Box::pin(pass_without_inner(bed, md, reclaim, lost))
}

async fn pass_without_inner(
    bed: &Bed,
    md: &Mem,
    reclaim: &crate::exec::reclaim::Reclaimer,
    lost: Option<usize>,
) -> crate::exec::reclaim::ReclaimRun {
    Box::pin(reclaim.run_once(md, &*bed.set, |ctx, cap| {
        bed.pools
            .iter()
            .enumerate()
            .filter(|(i, _)| Some(*i) != lost)
            .filter_map(|(_, p)| {
                Some((
                    super::super::store_scope(&p.allocations, ctx, cap, StoreOps::READ)?,
                    super::super::reclaim_scope(&p.allocations, ctx, cap)?,
                ))
            })
            .collect()
    }))
    .await
}

/// S4.12b R1d / R1d-2: the stripe member rows of stripe `stripe` (all striped rows when `None`), by member index.
fn stripe_rows(md: &Mem, stripe: Option<[u8; 16]>) -> Vec<RecordDirectoryEntry> {
    let mut rows: Vec<RecordDirectoryEntry> = md
        .rows_of::<RecordDirectoryEntry>()
        .into_iter()
        .filter(|e| {
            e.stripe
                .as_ref()
                .is_some_and(|s| stripe.is_none_or(|t| s.stripe_id.as_slice() == t.as_slice()))
        })
        .collect();
    rows.sort_by_key(|e| e.stripe.as_ref().map(|s| s.member_index));
    rows
}

/// S4.12b R1d-2 (SEAM-03 ruling, nv-stx5, 16 November 2026, rules 1, 2 and (b)). Data member 1 is lost and its pool is
/// not open (no spare). A degraded GET queues it; the reclaimer's pass (the GET's context: GcPlanning) marks member 1's
/// own row UnderProtected and nothing else (no member moves onto another member's pool, every other row unchanged, the
/// stripe's descriptor untouched). A second degraded GET and pass is a no-op (already marked). Once the pool is open
/// again, the next degraded GET's repair rewrites member 1 on its own pool and its switch writes it back to Protected.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn s412b_r1d2_a_lost_member_is_marked_under_protected_and_a_repair_restores_protected() {
    use crate::exec::reclaim::Reclaimer;
    use nv_stx_metadata::records::record_directory::{ProtectionState, StripeDescriptorBody};
    use nv_stx_object_io::pipeline::repair::RepairQueue;

    let bed = bed("r1d2-mark");
    let body = body();
    let (md, req) = put(&bed, b"r1d2-mark", &body, true).await;
    let before = stripe_rows(&md, None);
    assert_eq!(before.len(), 6, "a 4+2 stripe");
    let descriptors = md.rows_of::<StripeDescriptorBody>().len();
    corrupt(&bed.roots[1]);
    let queue = Arc::new(RepairQueue::new());
    let reclaim = Reclaimer::new(Duration::ZERO, crate::stamp::tests::ANY);
    assert!(reclaim.set_repair_queue(Arc::clone(&queue)));
    let degraded_get = || async {
        let m = Mem::default();
        *m.rows.lock().unwrap() = md.rows.lock().unwrap().clone();
        let get = engine(&bed, m);
        assert!(get.set_repair_queue(Arc::clone(&queue)));
        reads_exact(&get, &req, &body, &bed.pools, &[]).await;
        assert_eq!(queue.len(), 1, "the degraded GET queued member 1");
    };

    degraded_get().await;
    let run = Box::pin(pass_without(&bed, &md, &reclaim, Some(1))).await;
    assert_eq!(
        (run.under_protected, run.unrecoverable, run.repaired_members),
        (1, 0, 0),
        "{run:?}"
    );
    let marked = stripe_rows(&md, None);
    for (i, (b, a)) in before.iter().zip(&marked).enumerate() {
        if i == 1 {
            assert_eq!(
                a.protection_state,
                ProtectionState::UnderProtected as i32,
                "member 1 marked"
            );
            assert_eq!(
                a.placements, b.placements,
                "member 1 keeps its placement (no spare)"
            );
        } else {
            assert_eq!(a, b, "member {i} unchanged");
        }
    }
    assert_eq!(
        md.rows_of::<StripeDescriptorBody>().len(),
        descriptors,
        "0x25 untouched"
    );

    // already marked: a no-op
    degraded_get().await;
    let run = Box::pin(pass_without(&bed, &md, &reclaim, Some(1))).await;
    assert_eq!(run.under_protected, 1, "{run:?}");
    assert_eq!(stripe_rows(&md, None), marked, "nothing written");

    // the pool is open again: the repair restores Protected
    degraded_get().await;
    let run = Box::pin(pass_without(&bed, &md, &reclaim, None)).await;
    assert_eq!(run.repaired_members, 1, "{run:?}");
    let after = stripe_rows(&md, None);
    assert_eq!(
        after[1].protection_state,
        ProtectionState::Protected as i32,
        "back to Protected"
    );
    assert_ne!(after[1].placements, before[1].placements, "on a new copy");
    let m = Mem::default();
    *m.rows.lock().unwrap() = md.rows.lock().unwrap().clone();
    reads_exact(&engine(&bed, m), &req, &body, &bed.pools, &[0, 2]).await;
}

/// S4.12b R1d-2 (SEAM-03 ruling, nv-stx5, rule 3). An overwritten version whose data member 1 is UnderProtected (its pool
/// was lost) is retired exactly as a Protected one. DENY: after the overwrite and the reclaimer's passes, no row of the
/// old stripe is left Protected or UnderProtected (none left behind), and its 0x25 row is dropped. ALLOW: member 1's
/// row went to Retiring with the others.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn s412b_r1d2_an_under_protected_member_is_retired_with_its_version() {
    use crate::exec::reclaim::Reclaimer;
    use nv_stx_metadata::records::record_directory::ProtectionState;
    use nv_stx_object_io::pipeline::repair::RepairQueue;

    let bed = bed_sized("r1d2-retire", M3_SEGMENT);
    let md = Mem::default();
    seed_unversioned_bucket(&md);
    let body = body();
    let key: &[u8] = b"r1d2-retire";
    let (old_req, _old) = put_into(&bed, &md, key, &body, true, 0xEB, 0x53).await;
    let old_stripe = b1_stripe(0xEB);
    corrupt(&bed.roots[1]);
    let queue = Arc::new(RepairQueue::new());
    let reclaim = Reclaimer::new(Duration::from_secs(3600), crate::stamp::tests::ANY);
    assert!(reclaim.set_repair_queue(Arc::clone(&queue)));
    {
        let m = Mem::default();
        *m.rows.lock().unwrap() = md.rows.lock().unwrap().clone();
        let get = engine(&bed, m);
        assert!(get.set_repair_queue(Arc::clone(&queue)));
        reads_exact(&get, &old_req, &body, &bed.pools, &[]).await;
    }
    let run = Box::pin(pass_without(&bed, &md, &reclaim, Some(1))).await;
    assert_eq!(run.under_protected, 1, "{run:?}");
    assert_eq!(
        stripe_rows(&md, Some(old_stripe))[1].protection_state,
        ProtectionState::UnderProtected as i32,
        "harness: member 1 of the old version is UnderProtected"
    );

    let new_body: Vec<u8> = body.iter().rev().copied().collect();
    let _ = put_into(&bed, &md, key, &new_body, true, 0xEC, 0x54).await;
    // as the PUT arm does after its commit (serve.rs `put`)
    reclaim.note(&ctx(), CAP);
    let _ = Box::pin(reclaim_passes(&bed, &md, &reclaim)).await;
    let old_rows = stripe_rows(&md, Some(old_stripe));
    let held = |s: i32| {
        s == ProtectionState::Protected as i32 || s == ProtectionState::UnderProtected as i32
    };
    assert!(
        old_rows.iter().all(|r| !held(r.protection_state)),
        "no row of the old version is left behind: {:?}",
        old_rows
            .iter()
            .map(|r| r.protection_state)
            .collect::<Vec<_>>()
    );
    assert!(
        old_rows
            .get(1)
            .is_none_or(|r| r.protection_state == ProtectionState::Retiring as i32),
        "member 1 went to Retiring with the others"
    );
    assert!(
        !b1_descriptors(&md).contains(&old_stripe),
        "the old 0x25 row is dropped"
    );
}

/// S4.12b R1d-2 (SEAM-03 ruling, nv-stx5, condition (b)). Parity members 4 and 5 are already UnderProtected (marked by
/// the object-io mark, under the reclaimer's GcPlanning scope), and data member 1's pool is lost too: a 4+2 stripe with
/// three members lost can no longer be rebuilt. The pass still marks member 1, and counts it apart as unrecoverable
/// (logged at ERROR), never hidden among the under-protected. PRESERVE: the first two marks (2 lost, m = 2) are not.
/// DENY: the same mark under the kernel's scrub context is MD_SCOPE_VIOLATION and writes nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn s412b_r1d2_more_lost_members_than_parity_is_counted_unrecoverable() {
    use crate::exec::reclaim::Reclaimer;
    use nv_stx_format::locator::decode_locator;
    use nv_stx_metadata::authority::MetadataScope;
    use nv_stx_metadata::records::record_directory::ProtectionState;
    use nv_stx_object_io::pipeline::repair::{Marked, RepairQueue, mark_under_protected};

    let bed = bed("r1d2-unrecoverable");
    let body = body();
    let (md, req) = put(&bed, b"r1d2-unrecoverable", &body, true).await;
    corrupt(&bed.roots[1]);
    let queue = Arc::new(RepairQueue::new());
    {
        let m = Mem::default();
        *m.rows.lock().unwrap() = md.rows.lock().unwrap().clone();
        let get = engine(&bed, m);
        assert!(get.set_repair_queue(Arc::clone(&queue)));
        reads_exact(&get, &req, &body, &bed.pools, &[]).await;
    }
    let mut taken = queue.take_all();
    assert_eq!(taken.len(), 1, "member 1's intent");
    let one = taken.pop().unwrap();
    let rows = stripe_rows(&md, None);
    let deadline =
        || nv_stx_errors::Deadline::after(std::time::Instant::now(), Duration::from_secs(60));
    let mut mint = || Ok(nv_stx_types::id::CommitId::from_bytes([0x4D; 16]).unwrap());
    for (n, member) in [4usize, 5].into_iter().enumerate() {
        let r = &rows[member];
        let intent = nv_stx_object_io::pipeline::repair::RepairIntent {
            member_index: u32::try_from(member).unwrap(),
            record_id: RecordId::from_bytes(<[u8; 16]>::try_from(r.record_id.as_slice()).unwrap())
                .unwrap(),
            replaces: decode_locator(&r.placements[0].locator).unwrap(),
            ..one.clone()
        };
        let scope = MetadataScope::for_maintenance(&ctx(), deadline());
        let got = mark_under_protected(&md, &scope, &intent, &mut mint)
            .await
            .unwrap();
        assert_eq!(got, Marked::Marked { lost: n + 1, m: 2 }, "member {member}");
    }
    // DENY (the SEAM-14 rule of #2670): the mark under the kernel's own scrub context is refused at entry, nothing
    // written
    let marked_before = stripe_rows(&md, None);
    let scrub = MetadataScope::for_maintenance(&scrub_ctx(), deadline());
    let e = mark_under_protected(&md, &scrub, &one, &mut mint)
        .await
        .unwrap_err();
    assert_eq!(
        e.code(),
        nv_stx_errors::md::MD_SCOPE_VIOLATION,
        "a scrub scope never marks"
    );
    assert_eq!(
        stripe_rows(&md, None),
        marked_before,
        "nothing written under the scrub scope"
    );
    assert!(queue.offer(one), "member 1 queued again");
    let reclaim = Reclaimer::new(Duration::ZERO, crate::stamp::tests::ANY);
    assert!(reclaim.set_repair_queue(Arc::clone(&queue)));
    let run = Box::pin(pass_without(&bed, &md, &reclaim, Some(1))).await;
    assert_eq!((run.under_protected, run.unrecoverable), (1, 1), "{run:?}");
    let after = stripe_rows(&md, None);
    assert_eq!(
        after[1].protection_state,
        ProtectionState::UnderProtected as i32,
        "still marked"
    );
}

/// S4.12b R1g (XO, 16 November 2026: the lost member's header comes from the parity's escrow, never from a sibling). A
/// sealed 4+2 stripe (StorageFormatVersion 2, encrypt then code): sealed data member 1 and parity member 4 are corrupt
/// on disk. A GET reads the object back exact (member 1 rebuilt as ciphertext, framed from the escrow and opened), and
/// queues member 1 and, since S4.12b R1h (XO MAJOR, 17 November 2026), parity member 4 (re-encoded from the stored
/// ciphertext, checked against its descriptor CRC32C, framed from verified parity member 5's header). DENY: before the
/// repair, pool 0 lost as well is refused (three losses). ALLOW: the reclaimer's pass rewrites member 1 on its own pool
/// under the same record ID with its escrowed suite and TLVs, and parity member 4 with its kind-3 header (CP-014's
/// rewrite compares both with the stored header, which still verifies: SEAM-04 INV-PF-20, M2); the object then reads
/// back exact with pool 0 lost, member 1 read healthy and opened from its rewritten header by the AAD-checking opener
/// (the independent check that the header is the one its seal bound), and with pools 0 and 1 lost, which needs the
/// repaired parity member 4 (its EC_FRAGMENT and escrow checked by the read, its escrow opening member 0 and 1).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn s412b_r1g_a_sealed_data_member_is_repaired_with_its_escrowed_header() {
    use crate::exec::audit_sealer::run_tests::{ctx_for_format, tid};
    use crate::exec::reclaim::Reclaimer;
    use nv_stx_format::locator::decode_locator;
    use nv_stx_object_io::pipeline::repair::RepairQueue;
    use nv_stx_types::context::{BucketEncryptionSummary, EncryptionSummary};
    let bed = ec_plain_sealed_bed("r1g-sealed");
    let enc = ctx_for_format(
        *ctx().scope(),
        BucketEncryptionSummary {
            id: tid(0x0E),
            mode: EncryptionSummary::encrypted(nv_stx_types::ReprTag {
                code: 0x0202,
                version: 1,
            })
            .unwrap(),
            security_domain: tid(0x0F),
        },
        nv_stx_format::ec_fragment::STORAGE_FORMAT_V2,
    );
    let body = body();
    let key = b"r1g-sealed";
    let req = put_req(LEN as u64, key);
    let limits = ec_limits(LEN as u64, 4, &EngineLimits::DEFAULT).unwrap();
    let scopes = write_scopes(&bed.pools, &enc, CAP).unwrap();
    let w = ec_wiring(&bed, &enc, &scopes, 0, 1, None);
    let mut s = PutSession::begin_sealed(
        &enc,
        &*bed.set,
        scopes[0].1.clone(),
        &req,
        &limits,
        StagingLeaseId::from_bytes([0x42; 16]).unwrap(),
        Box::new(AadXorSealer),
    )
    .unwrap();
    assert!(s.set_ec(&enc, w.coded.unwrap()).unwrap());
    // S4.12b C2: a sealed stripe's descriptor is tagged (v2), so the session needs an authenticator
    assert!(s.set_descriptor_auth(Arc::new(TestDescriptorAuth)));
    let mut rids = EcIds(Ids(0xC8, 0));
    for w in body.chunks(1 << 20) {
        s.write(w, &mut rids).await.unwrap();
    }
    let ready = s.finish().unwrap();
    let md = publish_ready(&enc, &req, &ready).await;
    let member = |md: &Mem, i: u32| {
        md.rows_of::<RecordDirectoryEntry>()
            .into_iter()
            .find(|e| e.stripe.as_ref().is_some_and(|s| s.member_index == i))
            .expect("the stripe's member")
    };
    let copy = |md: &Mem| {
        let m = Mem::default();
        *m.rows.lock().unwrap() = md.rows.lock().unwrap().clone();
        m
    };
    let before = member(&md, 1);
    let before_parity = member(&md, 4);
    corrupt(&bed.roots[1]);
    corrupt(&bed.roots[4]);

    let queue = Arc::new(RepairQueue::new());
    let get = engine(&bed, copy(&md));
    assert!(get.set_record_opener(Arc::new(AadXorOpener)));
    assert!(get.set_repair_queue(Arc::clone(&queue)));
    reads_exact(&get, &req, &body, &bed.pools, &[]).await;
    assert_eq!(
        queue.len(),
        2,
        "member 1 and (S4.12b R1h) the sealed parity member 4 queued"
    );
    for range in [None, Some((RS - 3000, RS + 5000))] {
        let (got, e) = read(&get, &req, range, scopes_without(&bed.pools, &[0])).await;
        refused(
            &format!("before the repair, [0] + corrupt 1 and 4, {range:?}"),
            &got,
            e,
        );
    }

    let reclaim = Reclaimer::new(Duration::ZERO, crate::stamp::tests::ANY);
    assert!(reclaim.set_repair_queue(Arc::clone(&queue)));
    let run = Box::pin(reclaim.run_once(&md, &*bed.set, |ctx, cap| {
        bed.pools
            .iter()
            .filter_map(|p| {
                Some((
                    super::super::store_scope(&p.allocations, ctx, cap, StoreOps::READ)?,
                    super::super::reclaim_scope(&p.allocations, ctx, cap)?,
                ))
            })
            .collect()
    }))
    .await;
    assert_eq!(run.repaired_members, 2, "{run:?}");
    for (before, what) in [(&before, "member 1"), (&before_parity, "parity member 4")] {
        let i = before.stripe.as_ref().unwrap().member_index;
        let after = member(&md, i);
        let (old, new) = (
            decode_locator(&before.placements[0].locator).unwrap(),
            decode_locator(&after.placements[0].locator).unwrap(),
        );
        assert_eq!(after.record_id, before.record_id, "{what}: the same record");
        assert_eq!(new.pool_id, old.pool_id, "{what}: on its own pool");
        assert_ne!(new.segment_id, old.segment_id, "{what}: in another segment");
        assert_eq!(
            after.representation, before.representation,
            "{what}: the same representation"
        );
    }
    let get = engine(&bed, copy(&md));
    assert!(get.set_record_opener(Arc::new(AadXorOpener)));
    reads_exact(&get, &req, &body, &bed.pools, &[0]).await;
    // S4.12b R1h: pools 0 and 1 lost needs both parity members, the repaired 4 among them
    reads_exact(&get, &req, &body, &bed.pools, &[0, 1]).await;
}

/// S4.12b R1g (XO MAJOR): an opener that refuses the one record `0` (its escrow-framed header does not authenticate:
/// a tampered escrow entry) and opens every other as [`AadXorOpener`] does.
struct TamperedFor([u8; 16]);

impl nv_stx_object_io::pipeline::seal::RecordOpener for TamperedFor {
    fn open(
        &self,
        ctx: &nv_stx_types::context::RequestContext,
        header: &nv_stx_format::record::RecordHeaderV1,
        superseding: Option<&nv_stx_object_io::pipeline::seal::Superseding>,
        buf: &mut [u8],
    ) -> Result<(), nv_stx_object_io::pipeline::seal::OpenError> {
        if header.record_id == self.0 {
            buf.fill(0);
            return Err(nv_stx_object_io::pipeline::seal::OpenError::Authentication);
        }
        AadXorOpener.open(ctx, header, superseding, buf)
    }
}

/// Flips one byte of the record header (past its magic) of the one record on the pool under `root`: its header no
/// longer verifies, so nothing of it can be compared with a rewrite.
fn corrupt_header(root: &Root) {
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
    let at = 4096 + 40;
    let mut b = [0u8; 1];
    f.read_exact_at(&mut b, at).unwrap();
    f.write_all_at(&[b[0] ^ 0x5A], at).unwrap();
    f.sync_all().unwrap();
}

/// S4.12b R1g DENY (XO MAJOR, 16 November 2026; SEAM-15 INV-KEY-28, verify before act). Sealed data member 1's header is
/// unreadable (so no rewrite can be compared with it) and its escrow entry is tampered (its escrow-framed header does
/// not authenticate: modelled by an opener that refuses that one record). A GET rebuilds member 1's ciphertext but its
/// open fails, so it releases nothing, and NO repair is offered: the queue stays empty, and the reclaimer's pass
/// switches no row (member 1's row still names its old copy). PRESERVE: the other members still open (the GET fails on
/// member 1 alone).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn s412b_r1g_a_tampered_escrow_offers_no_repair_and_switches_no_row() {
    use crate::exec::audit_sealer::run_tests::{ctx_for_format, tid};
    use crate::exec::reclaim::Reclaimer;
    use nv_stx_object_io::pipeline::repair::RepairQueue;
    use nv_stx_types::context::{BucketEncryptionSummary, EncryptionSummary};
    let bed = ec_plain_sealed_bed("r1g-tampered");
    let enc = ctx_for_format(
        *ctx().scope(),
        BucketEncryptionSummary {
            id: tid(0x0E),
            mode: EncryptionSummary::encrypted(nv_stx_types::ReprTag {
                code: 0x0202,
                version: 1,
            })
            .unwrap(),
            security_domain: tid(0x0F),
        },
        nv_stx_format::ec_fragment::STORAGE_FORMAT_V2,
    );
    let body = body();
    let key = b"r1g-tampered";
    let req = put_req(LEN as u64, key);
    let limits = ec_limits(LEN as u64, 4, &EngineLimits::DEFAULT).unwrap();
    let scopes = write_scopes(&bed.pools, &enc, CAP).unwrap();
    let w = ec_wiring(&bed, &enc, &scopes, 0, 1, None);
    let mut s = PutSession::begin_sealed(
        &enc,
        &*bed.set,
        scopes[0].1.clone(),
        &req,
        &limits,
        StagingLeaseId::from_bytes([0x42; 16]).unwrap(),
        Box::new(AadXorSealer),
    )
    .unwrap();
    assert!(s.set_ec(&enc, w.coded.unwrap()).unwrap());
    // S4.12b C2: a sealed stripe's descriptor is tagged (v2), so the session needs an authenticator
    assert!(s.set_descriptor_auth(Arc::new(TestDescriptorAuth)));
    let mut rids = EcIds(Ids(0xC9, 0));
    for w in body.chunks(1 << 20) {
        s.write(w, &mut rids).await.unwrap();
    }
    let ready = s.finish().unwrap();
    let md = publish_ready(&enc, &req, &ready).await;
    let member = |md: &Mem, i: u32| {
        md.rows_of::<RecordDirectoryEntry>()
            .into_iter()
            .find(|e| e.stripe.as_ref().is_some_and(|s| s.member_index == i))
            .expect("the stripe's member")
    };
    let before = member(&md, 1);
    let target = <[u8; 16]>::try_from(before.record_id.as_slice()).unwrap();
    corrupt_header(&bed.roots[1]);

    let queue = Arc::new(RepairQueue::new());
    let get = {
        let m = Mem::default();
        *m.rows.lock().unwrap() = md.rows.lock().unwrap().clone();
        engine(&bed, m)
    };
    assert!(get.set_record_opener(Arc::new(TamperedFor(target))));
    assert!(get.set_repair_queue(Arc::clone(&queue)));
    let (got, e) = read(&get, &req, None, scopes_without(&bed.pools, &[])).await;
    assert!(
        got.len() < body.len() && e.is_some(),
        "the GET releases no whole body: {e:?}"
    );
    assert!(
        queue.is_empty(),
        "no repair is offered from an unverified escrow"
    );

    let reclaim = Reclaimer::new(Duration::ZERO, crate::stamp::tests::ANY);
    assert!(reclaim.set_repair_queue(Arc::clone(&queue)));
    let run = Box::pin(reclaim.run_once(&md, &*bed.set, |ctx, cap| {
        bed.pools
            .iter()
            .filter_map(|p| {
                Some((
                    super::super::store_scope(&p.allocations, ctx, cap, StoreOps::READ)?,
                    super::super::reclaim_scope(&p.allocations, ctx, cap)?,
                ))
            })
            .collect()
    }))
    .await;
    assert_eq!(run.repaired_members, 0, "{run:?}");
    assert_eq!(
        member(&md, 1),
        before,
        "no row switch: member 1 still names its old copy"
    );
}

// ---- S4.12b R1h: a sealed stripe's lost parity member, re-encoded with no key and repaired with its kind-3 header ----

/// S4.12b R1h: a sealed (StorageFormatVersion 2, encrypt then code) 4+2 one-stripe PUT of [`body`] at `key` on `bed`
/// under the XOR AAD sealer, as [`s412b_r1g_a_sealed_data_member_is_repaired_with_its_escrowed_header`] writes it,
/// published into a fresh [`Mem`]. Returns the encrypted context, the rows, the request and the body.
async fn r1h_sealed_put(
    bed: &Bed,
    key: &[u8],
    tag: u8,
) -> (
    Arc<nv_stx_types::context::RequestContext>,
    Mem,
    PutRequest,
    Vec<u8>,
) {
    let (enc, md, req, body, _) = r1h_sealed_put_with(bed, key, tag, Box::new(AadXorSealer)).await;
    (enc, md, req, body)
}

/// S4.12b R1i: [`r1h_sealed_put`] sealed by `sealer`, also returning the finished PUT (its receipts and stripe rows).
async fn r1h_sealed_put_with(
    bed: &Bed,
    key: &[u8],
    tag: u8,
    sealer: Box<dyn nv_stx_object_io::pipeline::seal::RecordSealer>,
) -> (
    Arc<nv_stx_types::context::RequestContext>,
    Mem,
    PutRequest,
    Vec<u8>,
    nv_stx_object_io::pipeline::put::PutReady,
) {
    use crate::exec::audit_sealer::run_tests::{ctx_for_format, tid};
    use nv_stx_types::context::{BucketEncryptionSummary, EncryptionSummary};
    let enc = ctx_for_format(
        *ctx().scope(),
        BucketEncryptionSummary {
            id: tid(0x0E),
            mode: EncryptionSummary::encrypted(nv_stx_types::ReprTag {
                code: 0x0202,
                version: 1,
            })
            .unwrap(),
            security_domain: tid(0x0F),
        },
        nv_stx_format::ec_fragment::STORAGE_FORMAT_V2,
    );
    let body = body();
    let req = put_req(LEN as u64, key);
    let limits = ec_limits(LEN as u64, 4, &EngineLimits::DEFAULT).unwrap();
    let scopes = write_scopes(&bed.pools, &enc, CAP).unwrap();
    let w = ec_wiring(bed, &enc, &scopes, 0, 1, None);
    let mut s = PutSession::begin_sealed(
        &enc,
        &*bed.set,
        scopes[0].1.clone(),
        &req,
        &limits,
        StagingLeaseId::from_bytes([0x42; 16]).unwrap(),
        sealer,
    )
    .unwrap();
    assert!(s.set_ec(&enc, w.coded.unwrap()).unwrap());
    assert!(s.set_descriptor_auth(Arc::new(TestDescriptorAuth)));
    let mut rids = EcIds(Ids(tag, 0));
    for w in body.chunks(1 << 20) {
        s.write(w, &mut rids).await.unwrap();
    }
    let ready = s.finish().unwrap();
    let md = publish_ready(&enc, &req, &ready).await;
    (enc, md, req, body, ready)
}

/// S4.12b R1h: a reclaimer that scrubs with the parity coder `coder` and the test descriptor authenticator (a sealed
/// stripe's v2 descriptor is checked with it) into `queue`, with the namespace of `ctx` noted.
fn r1h_scrubber(
    queue: &Arc<nv_stx_object_io::pipeline::repair::RepairQueue>,
    coder: Arc<dyn nv_stx_object_io::pipeline::ec::ParityCoder>,
    ctx: &nv_stx_types::context::RequestContext,
) -> crate::exec::reclaim::Reclaimer {
    let reclaim = crate::exec::reclaim::Reclaimer::new(Duration::ZERO, crate::stamp::tests::ANY);
    assert!(reclaim.set_repair_queue(Arc::clone(queue)));
    assert!(reclaim.set_parity_coder(coder));
    assert!(reclaim.set_descriptor_auth(Arc::new(TestDescriptorAuth)));
    reclaim.note(ctx, CAP);
    reclaim
}

/// S4.12b R1h: one reclaimer pass over every pool of `bed` (READ and reclaim scopes, as the R1e tests run it).
async fn r1h_pass(
    reclaim: &crate::exec::reclaim::Reclaimer,
    bed: &Bed,
    md: &Mem,
) -> crate::exec::reclaim::ReclaimRun {
    Box::pin(reclaim.run_once(md, &*bed.set, |ctx, cap| {
        bed.pools
            .iter()
            .filter_map(|p| {
                Some((
                    super::super::store_scope(&p.allocations, ctx, cap, StoreOps::READ)?,
                    super::super::reclaim_scope(&p.allocations, ctx, cap)?,
                ))
            })
            .collect()
    }))
    .await
}

/// S4.12b R1h ALLOW (XO MAJOR, 17 November 2026: a lost parity member of a sealed stripe was offered by neither the GET
/// nor the scrub). Parity member 4 of a sealed 4+2 stripe is corrupt on disk (payload only, so its stored header still
/// verifies) and every data member reads, so a GET reads the object back exact without reading parity and queues
/// nothing; before the repair, pools 0 and 1 lost (which needs both parity members) is refused. The reclaimer's first
/// pass scrubs the stripe, finds member 4 unreadable, re-encodes it from the stored ciphertext with no key, checks it
/// against the descriptor CRC32C and queues it; the next pass repairs it on its own pool in another segment under the
/// same record ID and placement generation. Independent oracles: CP-014's rewrite refuses unless the rewritten kind,
/// representation, staging lease and TLVs equal the stored header's (SEAM-04 INV-PF-20, owner ruling M2), and the object
/// then reads back exact with pools 0 and 1 lost, which reads the repaired member 4 (kind 3, its EC_FRAGMENT and escrow
/// checked against the stripe) and opens the rebuilt data members 0 and 1 from that member's escrow with the
/// AAD-checking opener.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn s412b_r1h_a_lost_sealed_parity_member_no_get_reads_is_found_by_the_scrub_and_repaired() {
    use nv_stx_format::locator::decode_locator;
    use nv_stx_object_io::pipeline::repair::RepairQueue;
    let bed = ec_plain_sealed_bed("r1h-scrub");
    let (enc, md, req, body) = r1h_sealed_put(&bed, b"r1h-scrub", 0xCA).await;
    let member = |md: &Mem, i: u32| {
        md.rows_of::<RecordDirectoryEntry>()
            .into_iter()
            .find(|e| e.stripe.as_ref().is_some_and(|s| s.member_index == i))
            .expect("the stripe's member")
    };
    let copy = |md: &Mem| {
        let m = Mem::default();
        *m.rows.lock().unwrap() = md.rows.lock().unwrap().clone();
        m
    };
    let before = member(&md, 4);
    corrupt(&bed.roots[4]);

    let queue = Arc::new(RepairQueue::new());
    let get = engine(&bed, copy(&md));
    assert!(get.set_record_opener(Arc::new(AadXorOpener)));
    assert!(get.set_repair_queue(Arc::clone(&queue)));
    reads_exact(&get, &req, &body, &bed.pools, &[]).await;
    assert_eq!(
        queue.len(),
        0,
        "a GET that reads every data member never reads parity"
    );
    let (got, e) = read(&get, &req, None, scopes_without(&bed.pools, &[0, 1])).await;
    refused("before the repair: [0, 1] + corrupt parity 4", &got, e);

    let reclaim = r1h_scrubber(&queue, crate::ec::tests::test_coder(), &enc);
    let first = Box::pin(r1h_pass(&reclaim, &bed, &md)).await;
    assert_eq!(
        first.scrub_bad, 1,
        "the scrub found sealed parity member 4: {first:?}"
    );
    assert_eq!(queue.len(), 1, "and queued it");
    let second = Box::pin(r1h_pass(&reclaim, &bed, &md)).await;
    assert_eq!(second.repaired_members, 1, "{second:?}");
    assert!(queue.is_empty());
    let after = member(&md, 4);
    let (old, new) = (
        decode_locator(&before.placements[0].locator).unwrap(),
        decode_locator(&after.placements[0].locator).unwrap(),
    );
    assert_eq!(after.record_id, before.record_id, "the same record");
    assert_eq!(new.pool_id, old.pool_id, "on its own pool");
    assert_ne!(new.segment_id, old.segment_id, "in another segment");
    assert_eq!(
        after.placements[0].placement_generation, before.placements[0].placement_generation,
        "the placement generation is kept"
    );
    assert_eq!(
        after.representation, before.representation,
        "the same (raw) parity representation"
    );
    let get = engine(&bed, copy(&md));
    assert!(get.set_record_opener(Arc::new(AadXorOpener)));
    reads_exact(&get, &req, &body, &bed.pools, &[0, 1]).await;
}

/// S4.12b R1h DENY: the stripe's own coder (scheme and reconstruct), whose `encode` returns parity one byte off: a
/// re-encode that does not reproduce the bytes the PUT wrote. (Corrupt stored ciphertext never reaches the encoder: each
/// member read and each rebuilt data fragment is checked against its descriptor CRC32C first, so a wrong re-encode is
/// the only way the parity check can see different bytes.)
struct SkewedEncode(Arc<dyn nv_stx_object_io::pipeline::ec::ParityCoder>);

impl nv_stx_object_io::pipeline::ec::ParityCoder for SkewedEncode {
    fn scheme(&self) -> (u16, u16) {
        self.0.scheme()
    }

    fn encode(
        &self,
        k: u8,
        m: u8,
        bufs: nv_stx_object_io::pipeline::ec::CoderBufs,
    ) -> Result<nv_stx_object_io::pipeline::ec::CoderBufs, nv_stx_errors::NvStxError> {
        let mut out = self.0.encode(k, m, bufs)?;
        for p in &mut out.outputs {
            p[0] ^= 0x5A;
        }
        Ok(out)
    }

    fn reconstruct(
        &self,
        k: u8,
        m: u8,
        present: u64,
        bufs: nv_stx_object_io::pipeline::ec::CoderBufs,
    ) -> Result<nv_stx_object_io::pipeline::ec::CoderBufs, nv_stx_errors::NvStxError> {
        self.0.reconstruct(k, m, present, bufs)
    }
}

/// S4.12b R1h DENY (verify before act): the same lost sealed parity member 4 as the ALLOW test, scrubbed with a coder
/// whose re-encode does not match the descriptor CRC32C ([`SkewedEncode`]). The scrub still finds member 4 unreadable,
/// but offers nothing (an integrity finding, logged): the queue stays empty, the next pass repairs nothing, member 4's
/// row still names its old copy, and pools 0 and 1 lost is still refused. PRESERVE: the GET path is unchanged (the
/// object reads back exact with every pool).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn s412b_r1h_deny_a_parity_re_encode_that_misses_its_descriptor_crc_offers_nothing() {
    use nv_stx_object_io::pipeline::repair::RepairQueue;
    let bed = ec_plain_sealed_bed("r1h-deny");
    let (enc, md, req, body) = r1h_sealed_put(&bed, b"r1h-deny", 0xCB).await;
    let member = |md: &Mem, i: u32| {
        md.rows_of::<RecordDirectoryEntry>()
            .into_iter()
            .find(|e| e.stripe.as_ref().is_some_and(|s| s.member_index == i))
            .expect("the stripe's member")
    };
    let copy = |md: &Mem| {
        let m = Mem::default();
        *m.rows.lock().unwrap() = md.rows.lock().unwrap().clone();
        m
    };
    let before = member(&md, 4);
    corrupt(&bed.roots[4]);

    let queue = Arc::new(RepairQueue::new());
    let reclaim = r1h_scrubber(
        &queue,
        Arc::new(SkewedEncode(crate::ec::tests::test_coder())),
        &enc,
    );
    let first = Box::pin(r1h_pass(&reclaim, &bed, &md)).await;
    assert_eq!(
        first.scrub_bad, 1,
        "the scrub found sealed parity member 4: {first:?}"
    );
    assert!(
        queue.is_empty(),
        "a re-encode that misses the descriptor CRC32C is never offered"
    );
    let second = Box::pin(r1h_pass(&reclaim, &bed, &md)).await;
    assert_eq!(second.repaired_members, 0, "{second:?}");
    assert_eq!(
        member(&md, 4),
        before,
        "no row switch: member 4 still names its old copy"
    );
    let get = engine(&bed, copy(&md));
    assert!(get.set_record_opener(Arc::new(AadXorOpener)));
    reads_exact(&get, &req, &body, &bed.pools, &[]).await;
    let (got, e) = read(&get, &req, None, scopes_without(&bed.pools, &[0, 1])).await;
    refused("no repair: [0, 1] + corrupt parity 4", &got, e);
}

/// S4.12b R1i (XO MAJOR, 17 November 2026; behaviour reversal of #2889's R1h deny test, ordered by the XO; SEAM-04
/// owner's ruling, option (c)): BOTH parity members 4 and 5 of a sealed 4+2 stripe are corrupt on disk (payload only)
/// and every data member reads, so no parity record of the stripe checks out. A GET that reads every data member reads
/// the object back exact without parity and queues nothing; before the repair, pools 0 and 1 lost is refused. The
/// reclaimer's first pass scrubs the stripe and counts BOTH parity members unreadable (`scrub_bad` 2: one per lost
/// member, as the single-loss ALLOW test counts 1), derives their frame from the 4 verified data headers (kind 3, raw,
/// staging lease, PROFILE_CONTEXT, the descriptor's EC_FRAGMENT, and EC_ESCROW from each member's record ID, suite and
/// sealed TLVs), re-encodes both from the stored ciphertext with no key, checks each against its descriptor CRC32C and
/// queues both; the next pass repairs both on their own pools in another segment under the same record ID and placement
/// generation. Independent oracles: CP-014's same-ID rewrite refuses unless the derived kind, representation, staging
/// lease and TLVs equal the corrupt record's stored header byte for byte (SEAM-04 INV-PF-20), and the object then reads
/// back exact with pools 0 and 1 lost, which needs both repaired parity members AND their escrow: the rebuilt data
/// members 0 and 1 are framed from it and opened by the AAD-checking opener.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn s412b_r1i_a_sealed_stripe_that_lost_all_parity_is_found_by_the_scrub_and_repaired() {
    use nv_stx_format::locator::decode_locator;
    use nv_stx_object_io::pipeline::repair::RepairQueue;
    let bed = ec_plain_sealed_bed("r1i-noparity");
    let (enc, md, req, body) = r1h_sealed_put(&bed, b"r1i-noparity", 0xCC).await;
    let member = |md: &Mem, i: u32| {
        md.rows_of::<RecordDirectoryEntry>()
            .into_iter()
            .find(|e| e.stripe.as_ref().is_some_and(|s| s.member_index == i))
            .expect("the stripe's member")
    };
    let copy = |md: &Mem| {
        let m = Mem::default();
        *m.rows.lock().unwrap() = md.rows.lock().unwrap().clone();
        m
    };
    let (before4, before5) = (member(&md, 4), member(&md, 5));
    corrupt(&bed.roots[4]);
    corrupt(&bed.roots[5]);

    let queue = Arc::new(RepairQueue::new());
    let get = engine(&bed, copy(&md));
    assert!(get.set_record_opener(Arc::new(AadXorOpener)));
    assert!(get.set_repair_queue(Arc::clone(&queue)));
    reads_exact(&get, &req, &body, &bed.pools, &[]).await;
    assert!(
        queue.is_empty(),
        "a GET that reads every data member never reads parity"
    );

    let (got, e) = read(&get, &req, None, scopes_without(&bed.pools, &[0, 1])).await;
    refused(
        "before the repair: [0, 1] + corrupt parity 4 and 5",
        &got,
        e,
    );

    let reclaim = r1h_scrubber(&queue, crate::ec::tests::test_coder(), &enc);
    let first = Box::pin(r1h_pass(&reclaim, &bed, &md)).await;
    assert_eq!(
        first.scrub_bad, 2,
        "the scrub found sealed parity members 4 and 5: {first:?}"
    );
    assert_eq!(queue.len(), 2, "and queued both");
    let second = Box::pin(r1h_pass(&reclaim, &bed, &md)).await;
    assert_eq!(second.repaired_members, 2, "{second:?}");
    assert!(queue.is_empty());
    for (i, before) in [(4, &before4), (5, &before5)] {
        let after = member(&md, i);
        let (old, new) = (
            decode_locator(&before.placements[0].locator).unwrap(),
            decode_locator(&after.placements[0].locator).unwrap(),
        );
        assert_eq!(
            after.record_id, before.record_id,
            "member {i}: the same record"
        );
        assert_eq!(new.pool_id, old.pool_id, "member {i}: on its own pool");
        assert_ne!(
            new.segment_id, old.segment_id,
            "member {i}: in another segment"
        );
        assert_eq!(
            after.placements[0].placement_generation, before.placements[0].placement_generation,
            "member {i}: the placement generation is kept"
        );
        assert_eq!(
            after.representation, before.representation,
            "member {i}: the same (raw) parity representation"
        );
    }
    let get = engine(&bed, copy(&md));
    assert!(get.set_record_opener(Arc::new(AadXorOpener)));
    reads_exact(&get, &req, &body, &bed.pools, &[0, 1]).await;
}

/// S4.12b R1i: the store's header of record `r` (a receipt's record ID and locator) under `ctx`'s READ scope of its pool.
async fn r1i_header(
    bed: &Bed,
    ctx: &nv_stx_types::context::RequestContext,
    r: &DurabilityReceipt,
) -> nv_stx_format::record::RecordHeaderV1 {
    let pool = bed
        .pools
        .iter()
        .find(|p| p.id.as_slice() == r.locator.pool_id.as_slice())
        .expect("a receipt names one of the bed's pools");
    let mut buf = vec![0u8; usize::try_from(r.stored_length).unwrap()];
    nv_stx_encoded_store::store::EncodedStore::read_record(
        &*bed.set,
        &store_scope_only(pool, ctx),
        nv_stx_encoded_store::store::ReadRequest {
            record_id: r.record_id,
            security_domain: r.security_domain,
            locator: r.locator,
            range: None,
        },
        &mut buf,
    )
    .await
    .unwrap()
    .header
}

/// S4.12b R1i PROOF (XO condition 1): the parity header the scrub derives from a sealed stripe's 4 data headers is byte
/// for byte the one the PUT wrote. A real sealed 4+2 one-stripe PUT on six CP-014 pools; before anything is corrupted,
/// the 4 data headers and both parity headers are read back from the store; `sealed_parity_header_from_data` (the
/// scrub's own derivation) over the data headers and the authenticated descriptor must equal, for parity member 4 and
/// 5, the stored parity header's kind, representation, staging lease and TLVs (SEGMENT_BINDING, physical, left out),
/// and each of PROFILE_CONTEXT, EC_FRAGMENT and EC_ESCROW byte for byte, flags included.
///
/// Suites: the only bucket payload suite is 0x0202 v1 (aes-256-gcm; SEAM-02 registry
/// `schemas/records/dm/representation-codes.v1.json`: 0x0203 is "never a bucket payload suite", 0x0204..0x027F
/// reserved). CP-014's bed registry admits raw and 0x0202 v1 (`EcPlainSealedRepr`). CP-011's real sealer needs a live
/// KMS (`cp011_e2e`), so the bed seals with its two stand-ins, which write different key-TLV shapes under that suite:
/// [`AadXorSealer`] (per-record KEY_CONTEXT, AAD-bound tag) and [`EcPlainXorSealer`] (fixed KEY_CONTEXT and
/// AEAD_PARAMS).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn s412b_r1i_the_derived_parity_header_is_byte_for_byte_the_one_the_put_wrote() {
    use nv_stx_encoded_store::store::Representation;
    use nv_stx_format::record::{
        TLV_EC_ESCROW, TLV_EC_FRAGMENT, TLV_PROFILE_CONTEXT, TLV_SEGMENT_BINDING,
    };
    use nv_stx_object_io::pipeline::get::sealed_parity_header_from_data;
    let sealers: [(
        &str,
        Box<dyn nv_stx_object_io::pipeline::seal::RecordSealer>,
        u8,
    ); 2] = [
        ("AadXorSealer", Box::new(AadXorSealer), 0xCD),
        ("EcPlainXorSealer", Box::new(EcPlainXorSealer), 0xCE),
    ];
    for (name, sealer, tag) in sealers {
        let bed = ec_plain_sealed_bed(&format!("r1i-proof-{tag:02x}"));
        let (enc, _md, _req, _body, ready) =
            r1h_sealed_put_with(&bed, format!("r1i-proof-{name}").as_bytes(), tag, sealer).await;
        let rows = &ready.ec().expect("a coded PUT").stripes()[0];
        let (d, _) = decode_stripe_descriptor_authenticated(rows.descriptor()).unwrap();
        let mut data = Vec::new();
        for r in &ready.receipts()[..4] {
            data.push(r1i_header(&bed, &enc, r).await);
        }
        assert!(
            data.iter().all(|h| h.encryption_code == 0x0202),
            "{name}: sealed data members"
        );
        let parity = rows.parity();
        assert_eq!(parity.len(), 2);
        for (j, r) in parity.iter().enumerate() {
            let index = 4 + u8::try_from(j).unwrap();
            let stored = r1i_header(&bed, &enc, r).await;
            let derived = sealed_parity_header_from_data(&data, &d, index)
                .unwrap_or_else(|| panic!("{name}: member {index} derives"));
            assert_eq!(derived.kind, stored.kind, "{name} {index}: kind");
            assert_eq!(
                derived.representation,
                Representation::of(&stored),
                "{name} {index}: representation"
            );
            assert_eq!(
                *derived.staging_lease.as_bytes(),
                stored.staging_lease_id,
                "{name} {index}: staging lease"
            );
            let logical: Vec<_> = stored
                .tlvs
                .iter()
                .filter(|t| t.typ != TLV_SEGMENT_BINDING)
                .cloned()
                .collect();
            for typ in [TLV_PROFILE_CONTEXT, TLV_EC_FRAGMENT, TLV_EC_ESCROW] {
                let of = |v: &[nv_stx_format::record::Tlv]| {
                    v.iter()
                        .filter(|t| t.typ == typ)
                        .map(|t| (t.flags, t.value.clone()))
                        .collect::<Vec<_>>()
                };
                let want = of(&logical);
                assert_eq!(
                    want.len(),
                    1,
                    "{name} {index}: the PUT wrote one TLV {typ:#06x}"
                );
                assert_eq!(
                    of(&derived.tlvs),
                    want,
                    "{name} {index}: TLV {typ:#06x} byte for byte"
                );
            }
            assert_eq!(derived.tlvs, logical, "{name} {index}: every TLV, in order");
        }
        // the same headers in another order are not the stripe's: nothing is derived
        data.swap(0, 1);
        assert!(
            sealed_parity_header_from_data(&data, &d, 4).is_none(),
            "{name}: a swapped member order derives nothing"
        );
    }
}

/// S4.12b R1i: [`r1h_pass`] over the store `store` (the bed's pools and scopes).
fn r1i_pass_on<'a, S: EncodedStore>(
    reclaim: &'a crate::exec::reclaim::Reclaimer,
    bed: &'a Bed,
    md: &'a Mem,
    store: &'a S,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = crate::exec::reclaim::ReclaimRun> + 'a>> {
    Box::pin(r1i_pass_on_inner(reclaim, bed, md, store))
}

async fn r1i_pass_on_inner<S: EncodedStore>(
    reclaim: &crate::exec::reclaim::Reclaimer,
    bed: &Bed,
    md: &Mem,
    store: &S,
) -> crate::exec::reclaim::ReclaimRun {
    reclaim
        .run_once(md, store, |ctx, cap| {
            bed.pools
                .iter()
                .filter_map(|p| {
                    Some((
                        super::super::store_scope(&p.allocations, ctx, cap, StoreOps::READ)?,
                        super::super::reclaim_scope(&p.allocations, ctx, cap)?,
                    ))
                })
                .collect()
        })
        .await
}

/// S4.12b R1i DENY: the bed's drive set, every read of record `skew` returning its header changed by `mutate` (a header
/// that verified at the store but disagrees with its stripe's other data headers on a stripe-wide field).
struct SkewedHeaderStore {
    inner: Arc<DriveSet<XfsStore>>,
    skew: RecordId,
    mutate: fn(&mut nv_stx_format::record::RecordHeaderV1),
}

impl EncodedStore for SkewedHeaderStore {
    async fn write_records(
        &self,
        scope: &StoreScope,
        batch: WriteBatch<'_>,
    ) -> Result<Vec<DurabilityReceipt>, PfError> {
        self.inner.write_records(scope, batch).await
    }

    async fn read_record<'b>(
        &self,
        scope: &StoreScope,
        req: ReadRequest,
        buf: &'b mut [u8],
    ) -> Result<EncodedRecord<&'b mut [u8]>, PfError> {
        let mut rec = self.inner.read_record(scope, req, buf).await?;
        if req.record_id == self.skew {
            (self.mutate)(&mut rec.header);
        }
        Ok(rec)
    }

    fn scan_segments(
        &self,
        scope: &StoreScope,
    ) -> impl Future<Output = Result<Vec<nv_stx_encoded_store::store::ScannedSegment>, PfError>> + Send
    {
        self.inner.scan_segments(scope)
    }

    fn reclaim_dead_segment(
        &self,
        scope: &StoreScope,
        segment: nv_stx_encoded_store::store::SegmentRef,
        dead: &[RecordId],
    ) -> impl Future<Output = Result<(), PfError>> + Send {
        self.inner.reclaim_dead_segment(scope, segment, dead)
    }

    fn relocate(
        &self,
        scope: &StoreScope,
        plan: &nv_stx_encoded_store::store::RelocationPlan,
    ) -> impl Future<Output = Result<Vec<nv_stx_encoded_store::store::RelocatedRecord>, PfError>> + Send
    {
        self.inner.relocate(scope, plan)
    }

    fn rewrite_record(
        &self,
        scope: &StoreScope,
        rec: nv_stx_encoded_store::store::RewriteRecord<'_>,
    ) -> impl Future<Output = Result<nv_stx_encoded_store::store::RelocatedRecord, PfError>> + Send
    {
        self.inner.rewrite_record(scope, rec)
    }
}

/// S4.12b R1i DENY (fail closed; XO condition 2 and the SEAM-04 owner's conditions): BOTH parity members of a sealed
/// 4+2 stripe corrupt (no parity record verifies), and the data headers do not all verify or do not agree:
/// - data member 1's header comes back from the store with another staging lease, or data member 2's with another suite
///   version (each verified at the store: [`SkewedHeaderStore`]): the scrub counts both lost parity members
///   (`scrub_bad` 2), derives nothing (one warn) and queues nothing;
/// - data member 1 is corrupt too (its read fails its checks, so its header is never used): three members lost, the
///   stripe cannot be rebuilt, and the scrub still counts all three (`scrub_bad` 3) and queues nothing.
///
/// In every case the next pass repairs nothing and both parity rows still name their old copies. (A swapped record ID
/// fails read_member's identity check, as a corrupt member does; get_ec's unit test
/// `s412b_r1i_deny_a_data_header_that_fails_or_disagrees_derives_no_parity_frame` pins it, a namespace, a security
/// domain, a PROFILE_CONTEXT, a raw or kind-3 member and an unescrowable TLV at the derivation.)
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn s412b_r1i_deny_disagreeing_or_unverified_data_headers_derive_no_parity_and_are_counted() {
    use nv_stx_object_io::pipeline::repair::RepairQueue;
    type Mutate = fn(&mut nv_stx_format::record::RecordHeaderV1);
    let cases: [(&str, u32, Option<Mutate>, usize); 3] = [
        (
            "another staging lease on data member 1",
            1,
            Some(|h| h.staging_lease_id = [0x43; 16]),
            2,
        ),
        (
            "another suite version on data member 2",
            2,
            Some(|h| h.encryption_version = 2),
            2,
        ),
        ("data member 1 corrupt", 1, None, 3),
    ];
    for (n, (what, at, mutate, bad)) in cases.into_iter().enumerate() {
        let tag = 0xD0 + u8::try_from(n).unwrap();
        let bed = ec_plain_sealed_bed(&format!("r1i-deny-{tag:02x}"));
        let (enc, md, _req, _body) =
            r1h_sealed_put(&bed, format!("r1i-deny-{n}").as_bytes(), tag).await;
        let member = |md: &Mem, i: u32| {
            md.rows_of::<RecordDirectoryEntry>()
                .into_iter()
                .find(|e| e.stripe.as_ref().is_some_and(|s| s.member_index == i))
                .expect("the stripe's member")
        };
        let (before4, before5) = (member(&md, 4), member(&md, 5));
        corrupt(&bed.roots[4]);
        corrupt(&bed.roots[5]);
        let skew =
            RecordId::from_bytes(member(&md, at).record_id.as_slice().try_into().unwrap()).unwrap();
        let store = SkewedHeaderStore {
            inner: Arc::clone(&bed.set),
            skew,
            mutate: mutate.unwrap_or(|_| {}),
        };
        if mutate.is_none() {
            corrupt(&bed.roots[usize::try_from(at).unwrap()]);
        }

        let queue = Arc::new(RepairQueue::new());
        let reclaim = r1h_scrubber(&queue, crate::ec::tests::test_coder(), &enc);
        let first = Box::pin(r1i_pass_on(&reclaim, &bed, &md, &store)).await;
        assert_eq!(first.scrub_bad, bad, "{what}: counted: {first:?}");
        assert!(queue.is_empty(), "{what}: nothing is queued");
        let second = Box::pin(r1i_pass_on(&reclaim, &bed, &md, &store)).await;
        assert_eq!(second.repaired_members, 0, "{what}: {second:?}");
        assert!(queue.is_empty(), "{what}");
        assert_eq!(
            member(&md, 4),
            before4,
            "{what}: member 4 keeps its old copy"
        );
        assert_eq!(
            member(&md, 5),
            before5,
            "{what}: member 5 keeps its old copy"
        );
    }
}

// ---- S4.12b part (b): the scrub repairs a lost DATA member of a SEALED stripe, with no GET ------------------------------

/// What a [`ScrubDouble`] answers a scrub open.
#[derive(Clone, Copy, Debug)]
enum ScrubAnswer {
    /// Opens as [`AadXorOpener`] does (the AEAD verify over the escrow-framed header), under its revocation sequence.
    Open,
    /// As `Open`, then the revocation sequence advances (a revocation between the unwrap and the offer, R1' test (b)).
    RevokedAfterUnwrap,
    /// The envelope does not authenticate under the granted key (a tampered escrow): `Authentication`.
    Tampered,
    /// The KMS refuses the key: `KeyUnavailable { busy }` (`busy`: RATE_LIMITED or UNAVAILABLE).
    Refused { busy: bool },
    /// The key path refuses with `OpenError::Key(code)` (cp011's own context guard: `ERR_CONCEALED_DENIED`;
    /// `bucket_keys`: `ERR_UNSUPPORTED` or `ERR_INTERNAL`), every call.
    KeyErr(nv_stx_errors::ErrorCode),
    /// As `KeyErr` on the first call, then `Open` (the namespace's next member opens in the same pass).
    KeyErrThenOpen(nv_stx_errors::ErrorCode),
    /// Must never be called (a plain stripe's scrub, a refused context): panics, after counting the call.
    Never,
}

/// S4.12b part (b): the scrub's opener double (design §4: the AAD-checking [`AadXorOpener`] behind the scrub's door).
/// It counts its scrub opens, holds a stand-in DEK only inside each open (a flag set while it lives), and records
/// whether that DEK was alive when the scrub asked whether its key use is still current (the last step before the
/// offer).
struct ScrubDouble {
    answer: Mutex<ScrubAnswer>,
    calls: AtomicUsize,
    seq: AtomicU64,
    dek_alive: Arc<std::sync::atomic::AtomicBool>,
    dek_alive_at_offer: std::sync::atomic::AtomicBool,
    checks: AtomicUsize,
}

impl ScrubDouble {
    fn new(answer: ScrubAnswer) -> Arc<Self> {
        Arc::new(Self {
            answer: Mutex::new(answer),
            calls: AtomicUsize::new(0),
            seq: AtomicU64::new(7),
            dek_alive: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            dek_alive_at_offer: std::sync::atomic::AtomicBool::new(false),
            checks: AtomicUsize::new(0),
        })
    }
    fn set(&self, answer: ScrubAnswer) {
        *self.answer.lock().unwrap() = answer;
    }
    fn calls(&self) -> usize {
        self.calls.load(Ordering::Acquire)
    }
}

/// A stand-in DEK: alive while it exists.
struct DekFlag(Arc<std::sync::atomic::AtomicBool>);

impl DekFlag {
    fn new(flag: &Arc<std::sync::atomic::AtomicBool>) -> Self {
        flag.store(true, Ordering::Release);
        Self(Arc::clone(flag))
    }
}

impl Drop for DekFlag {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

impl nv_stx_object_io::pipeline::seal::RecordOpener for ScrubDouble {
    fn open(
        &self,
        ctx: &nv_stx_types::context::RequestContext,
        header: &nv_stx_format::record::RecordHeaderV1,
        superseding: Option<&nv_stx_object_io::pipeline::seal::Superseding>,
        buf: &mut [u8],
    ) -> Result<(), nv_stx_object_io::pipeline::seal::OpenError> {
        AadXorOpener.open(ctx, header, superseding, buf)
    }

    fn open_for_scrub(
        &self,
        ctx: &nv_stx_types::context::RequestContext,
        header: &nv_stx_format::record::RecordHeaderV1,
        superseding: Option<&nv_stx_object_io::pipeline::seal::Superseding>,
        buf: &mut [u8],
    ) -> Result<nv_stx_object_io::pipeline::seal::KeyUse, nv_stx_object_io::pipeline::seal::OpenError>
    {
        use nv_stx_object_io::pipeline::seal::{KeyUse, OpenError};
        self.calls.fetch_add(1, Ordering::AcqRel);
        let answer = *self.answer.lock().unwrap();
        match answer {
            ScrubAnswer::Never => panic!("the opener was called where it must never be"),
            ScrubAnswer::Tampered => {
                buf.fill(0);
                Err(OpenError::Authentication)
            }
            ScrubAnswer::Refused { busy } => {
                buf.fill(0);
                Err(OpenError::KeyUnavailable { busy })
            }
            ScrubAnswer::KeyErr(code) | ScrubAnswer::KeyErrThenOpen(code) => {
                if matches!(answer, ScrubAnswer::KeyErrThenOpen(_)) {
                    self.set(ScrubAnswer::Open);
                }
                buf.fill(0);
                Err(OpenError::Key(
                    nv_stx_errors::NvStxError::builder(code).build(),
                ))
            }
            ScrubAnswer::Open | ScrubAnswer::RevokedAfterUnwrap => {
                // the "unwrap": a DEK for this one open, under the session's revocation sequence now
                let dek = DekFlag::new(&self.dek_alive);
                let used = KeyUse::at(self.seq.load(Ordering::Acquire));
                let opened = AadXorOpener.open(ctx, header, superseding, buf);
                drop(dek);
                if matches!(answer, ScrubAnswer::RevokedAfterUnwrap) {
                    self.seq.fetch_add(1, Ordering::AcqRel);
                }
                opened.map(|()| used)
            }
        }
    }

    fn key_use_current(
        &self,
        _ctx: &nv_stx_types::context::RequestContext,
        used: nv_stx_object_io::pipeline::seal::KeyUse,
    ) -> bool {
        self.checks.fetch_add(1, Ordering::AcqRel);
        if self.dek_alive.load(Ordering::Acquire) {
            self.dek_alive_at_offer.store(true, Ordering::Release);
        }
        used.revocation_seq() == self.seq.load(Ordering::Acquire)
    }
}

/// S4.12b part (b): the host's scrub mint double. It seeds nothing (the namespace is noted), and its scrub-open mint
/// answers `ctx` (the kernel's scrub-open context in the allow cases; a noted request context or another bucket's or
/// namespace's in the deny cases), counting each mint.
struct OpenMint {
    ctx: Mutex<Option<Arc<nv_stx_types::context::RequestContext>>>,
    opens: AtomicUsize,
}

impl OpenMint {
    fn answering(ctx: Option<Arc<nv_stx_types::context::RequestContext>>) -> Self {
        Self {
            ctx: Mutex::new(ctx),
            opens: AtomicUsize::new(0),
        }
    }
}

impl crate::exec::reclaim::ScrubMint for Arc<OpenMint> {
    fn seeds(&self) -> Vec<nv_stx_types::scope::NamespaceScope> {
        Vec::new()
    }
    fn mint(
        &self,
        _scope: nv_stx_types::scope::NamespaceScope,
    ) -> crate::exec::reclaim::ScrubMinted<'_> {
        Box::pin(async { None })
    }
    fn mint_open(
        &self,
        _scope: nv_stx_types::scope::NamespaceScope,
        _bucket: nv_stx_types::id::BucketId,
    ) -> nv_stx_object_io::pipeline::scrub_open::MintedOpen<
        '_,
        Arc<nv_stx_types::context::RequestContext>,
    > {
        self.opens.fetch_add(1, Ordering::AcqRel);
        let got = self.ctx.lock().unwrap().clone();
        Box::pin(async move { got })
    }
}

/// S4.12b part (b): a sealed one-stripe 4+2 PUT of [`body`] at StorageFormatVersion 2 (encrypt then code, the
/// [`AadXorSealer`]), published; as the R1g tests write it. Returns the bed, the rows, the request and the encrypted
/// bucket's request context.
async fn sealed_stripe(
    tag: &str,
    id: u8,
) -> (
    Bed,
    Mem,
    PutRequest,
    Arc<nv_stx_types::context::RequestContext>,
) {
    use crate::exec::audit_sealer::run_tests::{ctx_for_format, tid};
    use nv_stx_types::context::{BucketEncryptionSummary, EncryptionSummary};
    let bed = ec_plain_sealed_bed(tag);
    let enc = ctx_for_format(
        *ctx().scope(),
        BucketEncryptionSummary {
            id: tid(0x0E),
            mode: EncryptionSummary::encrypted(nv_stx_types::ReprTag {
                code: 0x0202,
                version: 1,
            })
            .unwrap(),
            security_domain: tid(0x0F),
        },
        nv_stx_format::ec_fragment::STORAGE_FORMAT_V2,
    );
    let body = body();
    let req = put_req(LEN as u64, tag.as_bytes());
    let limits = ec_limits(LEN as u64, 4, &EngineLimits::DEFAULT).unwrap();
    let scopes = write_scopes(&bed.pools, &enc, CAP).unwrap();
    let w = ec_wiring(&bed, &enc, &scopes, 0, 1, None);
    let mut s = PutSession::begin_sealed(
        &enc,
        &*bed.set,
        scopes[0].1.clone(),
        &req,
        &limits,
        StagingLeaseId::from_bytes([0x43; 16]).unwrap(),
        Box::new(AadXorSealer),
    )
    .unwrap();
    assert!(s.set_ec(&enc, w.coded.unwrap()).unwrap());
    assert!(s.set_descriptor_auth(Arc::new(TestDescriptorAuth)));
    let mut rids = EcIds(Ids(id, 0));
    for w in body.chunks(1 << 20) {
        s.write(w, &mut rids).await.unwrap();
    }
    let ready = s.finish().unwrap();
    let md = publish_ready(&enc, &req, &ready).await;
    (bed, md, req, enc)
}

/// Member `i` of the one stripe in `md`.
fn stripe_member(md: &Mem, i: u32) -> RecordDirectoryEntry {
    md.rows_of::<RecordDirectoryEntry>()
        .into_iter()
        .find(|e| e.stripe.as_ref().is_some_and(|s| s.member_index == i))
        .expect("the stripe's member")
}

/// S4.12b part (b): a reclaimer that scrubs (repair queue, the stripes' coder and descriptor authenticator), holds the
/// scrub `opener` and the scrub `mint`, and has noted `noted` (the request context of the object's PUT).
fn sealed_scrubber(
    queue: &Arc<nv_stx_object_io::pipeline::repair::RepairQueue>,
    opener: Arc<dyn nv_stx_object_io::pipeline::seal::RecordOpener>,
    mint: &Arc<OpenMint>,
    noted: &nv_stx_types::context::RequestContext,
) -> crate::exec::reclaim::Reclaimer {
    let r = crate::exec::reclaim::Reclaimer::new(Duration::ZERO, crate::stamp::tests::ANY);
    assert!(r.set_repair_queue(Arc::clone(queue)));
    assert!(r.set_parity_coder(crate::ec::tests::test_coder()));
    assert!(r.set_descriptor_auth(Arc::new(TestDescriptorAuth)));
    assert!(r.set_record_opener(opener));
    assert!(r.set_scrub_mint(Box::new(Arc::clone(mint))));
    r.note(noted, CAP);
    r
}

/// The kernel's scrub-open context for the bucket of `enc` (its namespace's).
fn kernel_open_ctx(
    enc: &nv_stx_types::context::RequestContext,
) -> Arc<nv_stx_types::context::RequestContext> {
    crate::exec::audit_sealer::run_tests::scrub_open_ctx_of(
        enc,
        *enc.scope(),
        enc.bucket().unwrap(),
    )
}

/// S4.12b part (b) ALLOW (XO MAJOR; the design's allow test; nv-stx's (d), nv-stx7's R1'): sealed data member 1 of a
/// 4+2 stripe is corrupt on disk and no GET ever reads the object. The first reclaimer pass scrubs the stripe, rebuilds
/// member 1's ciphertext, opens it once under the kernel's scrub-open context (minted for this stripe) and offers the
/// verified ciphertext: `scrub_bad` 1, one queued member, one open, no DEK alive at the offer. The second pass repairs it
/// on its own pool under the same record ID, with the same sealed representation. The object then reads back exact with
/// pool 0 lost (which needs member 1), opened from member 1's rewritten header by the AAD-checking opener.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn s412b_b_the_scrub_repairs_a_lost_sealed_data_member_with_no_get() {
    use nv_stx_format::locator::decode_locator;
    use nv_stx_object_io::pipeline::repair::RepairQueue;
    let (bed, md, req, enc) = sealed_stripe("sb-allow", 0xD1).await;
    let before = stripe_member(&md, 1);
    corrupt(&bed.roots[1]);
    let queue = Arc::new(RepairQueue::new());
    let opener = ScrubDouble::new(ScrubAnswer::Open);
    let mint = Arc::new(OpenMint::answering(Some(kernel_open_ctx(&enc))));
    let reclaim = sealed_scrubber(&queue, Arc::clone(&opener) as _, &mint, &enc);

    let first = Box::pin(pass_without(&bed, &md, &reclaim, None)).await;
    assert_eq!(first.scrub_bad, 1, "the scrub found member 1: {first:?}");
    assert_eq!(first.scrub_unverifiable, 0, "{first:?}");
    assert_eq!(queue.len(), 1, "and offered its verified ciphertext");
    assert_eq!(opener.calls(), 1, "one open");
    assert_eq!(
        mint.opens.load(Ordering::Acquire),
        1,
        "one context, minted for the stripe"
    );
    assert!(
        opener.checks.load(Ordering::Acquire) >= 1,
        "the key use was checked before the offer"
    );
    assert!(
        !opener.dek_alive_at_offer.load(Ordering::Acquire),
        "R1': no DEK alive at the offer"
    );

    let second = Box::pin(pass_without(&bed, &md, &reclaim, None)).await;
    assert_eq!(second.repaired_members, 1, "{second:?}");
    assert!(queue.is_empty());
    let after = stripe_member(&md, 1);
    let (old, new) = (
        decode_locator(&before.placements[0].locator).unwrap(),
        decode_locator(&after.placements[0].locator).unwrap(),
    );
    assert_eq!(after.record_id, before.record_id, "the same record");
    assert_eq!(new.pool_id, old.pool_id, "on its own pool");
    assert_ne!(new.segment_id, old.segment_id, "in another segment");
    assert_eq!(
        after.representation, before.representation,
        "the same sealed representation"
    );
    let get = engine(&bed, rows_copy(&md));
    assert!(get.set_record_opener(Arc::new(AadXorOpener)));
    reads_exact(&get, &req, &body(), &bed.pools, &[0]).await;
}

/// S4.12b part (b) DENY (the design's tampered-escrow deny; nv-stx's (b) and (f)): sealed data member 1's header is
/// unreadable and its escrow entry tampered (its escrow-framed header does not authenticate under the granted key). The
/// scrub's open fails: `scrub_bad` 1 (an integrity finding), nothing queued, and the next pass switches no row.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn s412b_b_a_tampered_escrow_gives_no_scrub_offer_and_an_integrity_finding() {
    use nv_stx_object_io::pipeline::repair::RepairQueue;
    let (bed, md, _req, enc) = sealed_stripe("sb-tamper", 0xD2).await;
    let before = stripe_member(&md, 1);
    corrupt_header(&bed.roots[1]);
    let queue = Arc::new(RepairQueue::new());
    let opener = ScrubDouble::new(ScrubAnswer::Tampered);
    let mint = Arc::new(OpenMint::answering(Some(kernel_open_ctx(&enc))));
    let reclaim = sealed_scrubber(&queue, Arc::clone(&opener) as _, &mint, &enc);
    let first = Box::pin(pass_without(&bed, &md, &reclaim, None)).await;
    assert_eq!(first.scrub_bad, 1, "an integrity finding: {first:?}");
    assert_eq!(first.scrub_unverifiable, 0, "{first:?}");
    assert_eq!(opener.calls(), 1, "the one open failed");
    assert!(queue.is_empty(), "no offer from an unverified escrow");
    let second = Box::pin(pass_without(&bed, &md, &reclaim, None)).await;
    assert_eq!(second.repaired_members, 0, "{second:?}");
    assert_eq!(stripe_member(&md, 1), before, "no row switch");
}

/// S4.12b part (b) DENY (the design's wrong-tenant-or-bucket deny; nv-stx7's condition 2 and test (a); nv-stx's (b)
/// and (f)): sealed data member 1 is corrupt. Whatever the scrub-open mint answers that is not the kernel's scrub-open
/// context of the stripe's bucket and namespace is refused by object-io's guard before any open: the noted tenant
/// request context of the object's own bucket (a), the kernel's scrub-open context of another bucket of the namespace,
/// and one of the same bucket ID in another namespace. Each: zero opener calls, nothing queued, `scrub_bad` 1 (the guard
/// tripping is a finding). PRESERVE on the same stripe: the kernel's own scrub-open context opens and offers.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn s412b_b_a_context_for_another_bucket_or_namespace_or_a_tenant_context_never_opens() {
    use crate::exec::audit_sealer::run_tests::{scrub_open_ctx_of, tid};
    use nv_stx_object_io::pipeline::repair::RepairQueue;
    let (bed, md, _req, enc) = sealed_stripe("sb-guard", 0xD3).await;
    corrupt(&bed.roots[1]);
    let own = enc.bucket().unwrap().clone();
    let mut other_bucket = own.clone();
    other_bucket.bucket = tid(0x5B);
    let mut other_scope = *enc.scope();
    other_scope.namespace = tid(0x77);
    let cases: [(&str, Arc<nv_stx_types::context::RequestContext>); 3] = [
        ("the noted tenant request context", Arc::clone(&enc)),
        (
            "another bucket's scrub-open context",
            scrub_open_ctx_of(&enc, *enc.scope(), &other_bucket),
        ),
        (
            "another namespace's scrub-open context",
            scrub_open_ctx_of(&enc, other_scope, &own),
        ),
    ];
    for (name, wrong) in cases {
        let queue = Arc::new(RepairQueue::new());
        let opener = ScrubDouble::new(ScrubAnswer::Never);
        let mint = Arc::new(OpenMint::answering(Some(wrong)));
        let reclaim = sealed_scrubber(&queue, Arc::clone(&opener) as _, &mint, &enc);
        let run = Box::pin(pass_without(&bed, &md, &reclaim, None)).await;
        assert_eq!(opener.calls(), 0, "{name}: refused before any open");
        assert!(queue.is_empty(), "{name}: nothing offered");
        assert_eq!(
            run.scrub_bad, 1,
            "{name}: the guard tripping is a finding: {run:?}"
        );
        assert_eq!(mint.opens.load(Ordering::Acquire), 1, "{name}");
    }
    // PRESERVE
    let queue = Arc::new(RepairQueue::new());
    let opener = ScrubDouble::new(ScrubAnswer::Open);
    let mint = Arc::new(OpenMint::answering(Some(kernel_open_ctx(&enc))));
    let reclaim = sealed_scrubber(&queue, Arc::clone(&opener) as _, &mint, &enc);
    Box::pin(pass_without(&bed, &md, &reclaim, None)).await;
    assert_eq!((opener.calls(), queue.len()), (1, 1), "PRESERVE");
}

/// S4.12b part (b), nv-stx7's R1' test (b): the revocation sequence advances between the unwrap and the offer. The AEAD
/// verify passed, but nothing is offered: unverifiable this pass (not `scrub_bad`), no DEK alive when it was checked.
/// The next pass, with the sequence steady, offers it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn s412b_b_a_revocation_between_unwrap_and_offer_gives_no_offer() {
    use nv_stx_object_io::pipeline::repair::RepairQueue;
    let (bed, md, _req, enc) = sealed_stripe("sb-revoked", 0xD4).await;
    corrupt(&bed.roots[1]);
    let queue = Arc::new(RepairQueue::new());
    let opener = ScrubDouble::new(ScrubAnswer::RevokedAfterUnwrap);
    let mint = Arc::new(OpenMint::answering(Some(kernel_open_ctx(&enc))));
    let reclaim = sealed_scrubber(&queue, Arc::clone(&opener) as _, &mint, &enc);
    let run = Box::pin(pass_without(&bed, &md, &reclaim, None)).await;
    assert_eq!(opener.calls(), 1);
    assert!(queue.is_empty(), "no offer after the sequence moved");
    assert_eq!(
        (run.scrub_bad, run.scrub_unverifiable),
        (0, 1),
        "unverifiable, never scrub_bad: {run:?}"
    );
    assert_eq!(opener.checks.load(Ordering::Acquire), 1);
    assert!(
        !opener.dek_alive_at_offer.load(Ordering::Acquire),
        "no DEK alive at the check"
    );
    // PRESERVE: the next pass retries and offers
    opener.set(ScrubAnswer::Open);
    let run = Box::pin(pass_without(&bed, &md, &reclaim, None)).await;
    assert_eq!((run.scrub_bad, queue.len()), (1, 1), "{run:?}");
}

/// S4.12b part (b), nv-stx7's condition 5 and test (c): an unwrap the KMS refuses as unavailable or destroyed
/// (`KEY_UNAVAILABLE`, `KeyUnavailable { busy: false }`; the status mapping is cp011's unit test) gives no offer and NO
/// integrity finding: `scrub_bad` 0, counted unverifiable, nothing queued. PRESERVE: once the key is released, the next
/// pass offers.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn s412b_b_an_unwrap_refused_as_unavailable_is_unverifiable_never_scrub_bad() {
    use nv_stx_object_io::pipeline::repair::RepairQueue;
    let (bed, md, _req, enc) = sealed_stripe("sb-refused", 0xD5).await;
    corrupt(&bed.roots[1]);
    let queue = Arc::new(RepairQueue::new());
    let opener = ScrubDouble::new(ScrubAnswer::Refused { busy: false });
    let mint = Arc::new(OpenMint::answering(Some(kernel_open_ctx(&enc))));
    let reclaim = sealed_scrubber(&queue, Arc::clone(&opener) as _, &mint, &enc);
    for _ in 0..2 {
        let run = Box::pin(pass_without(&bed, &md, &reclaim, None)).await;
        assert_eq!(
            (run.scrub_bad, run.scrub_unverifiable),
            (0, 1),
            "no integrity finding: {run:?}"
        );
        assert!(queue.is_empty());
    }
    assert_eq!(
        opener.calls(),
        2,
        "a quiet refusal holds nothing: each pass retries"
    );
    opener.set(ScrubAnswer::Open);
    let run = Box::pin(pass_without(&bed, &md, &reclaim, None)).await;
    assert_eq!((run.scrub_bad, queue.len()), (1, 1), "PRESERVE: {run:?}");
}

/// Arm main red, 19 November 2026 (XO MAJOR, the adversary panel's hypothesis), and the operator order of the same day
/// (Rob: "artificially throttling because of a file handle limit is crazy"). CP-014's `pf.read.open_emfile` fails a
/// HEALTHY sealed data member's segment open as the process's fd limit would (the arm builder's soft NOFILE was 1,024).
/// - One hit: CP-014 closes its idle lanes and opens again inside the call, so nothing reaches the caller: the scrub
///   pass finds nothing and a GET of member 2's bytes reads exact.
/// - Two hits (the retry fails too): the scrub counts member 2 unverifiable, never `scrub_bad`, offers nothing and
///   spends no open; a GET fails as a plain internal error (S3 500 `InternalError`, never a `SlowDown` throttle),
///   rebuilding and offering nothing.
/// - Either way no drive latches, the node's writes are never stopped, and once the fds free everything reads exact.
#[cfg(feature = "failpoints-pf")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn s412b_b_a_member_read_failing_at_the_fd_limit_is_unverifiable_never_scrub_bad() {
    use nv_stx_cp_014_xfs_store::failpoints::{self, Failpoint};
    use nv_stx_format::locator::decode_locator;
    use nv_stx_object_io::pipeline::repair::RepairQueue;
    let (bed, md, req, enc) = sealed_stripe("sb-emfile", 0xD9).await;
    let seg = decode_locator(&stripe_member(&md, 2).placements[0].locator)
        .unwrap()
        .segment_id;
    let queue = Arc::new(RepairQueue::new());
    let opener = ScrubDouble::new(ScrubAnswer::Open);
    let mint = Arc::new(OpenMint::answering(Some(kernel_open_ctx(&enc))));
    let reclaim = sealed_scrubber(&queue, Arc::clone(&opener) as _, &mint, &enc);
    let pass = |hits: u32, want: (usize, usize, usize, usize), what: &'static str| {
        let (bed, md, reclaim, queue, opener) = (&bed, &md, &reclaim, &queue, &opener);
        async move {
            failpoints::arm(seg, Failpoint::ReadOpenEmfile, hits);
            let run = pass_without(bed, md, reclaim, None).await;
            let left = failpoints::remaining(seg, Failpoint::ReadOpenEmfile);
            failpoints::disarm(seg);
            assert_eq!(
                left, 0,
                "{what}: the scrub's read of member 2 spent every hit"
            );
            assert_eq!(
                (
                    run.scrub_bad,
                    run.scrub_unverifiable,
                    queue.len(),
                    opener.calls()
                ),
                want,
                "{what} (scrub_bad, unverifiable, queued, opens); writes stopped: {}; {run:?}",
                bed.set.writes_stopped()
            );
            assert!(
                !bed.set.writes_stopped(),
                "{what}: an fd limit fails no drive"
            );
        }
    };
    Box::pin(pass(1, (0, 0, 0, 0), "one hit, absorbed inside the store")).await;
    Box::pin(pass(2, (0, 1, 0, 0), "two hits, the retry failed too")).await;
    Box::pin(pass(0, (0, 0, 0, 0), "the fds freed")).await;

    let get = engine(&bed, rows_copy(&md));
    assert!(get.set_record_opener(Arc::new(AadXorOpener)));
    let range = (2 * RS + 100, 2 * RS + 200);
    for hits in [1, 2] {
        failpoints::arm(seg, Failpoint::ReadOpenEmfile, hits);
        let (got, e) = read(&get, &req, Some(range), scopes_without(&bed.pools, &[])).await;
        let left = failpoints::remaining(seg, Failpoint::ReadOpenEmfile);
        failpoints::disarm(seg);
        assert_eq!(
            left, 0,
            "{hits} hit(s): the GET's read of member 2 spent every hit"
        );
        if hits == 1 {
            assert!(e.is_none(), "one hit is absorbed: {e:?}");
            assert_eq!(got, body()[range.0..range.1], "and the GET reads exact");
        } else {
            let e = e.expect("refused").into_error();
            assert_eq!(e.code(), nv_stx_errors::err::ERR_INTERNAL, "{e:?}");
            let s3 = nv_stx_errors::map::s3::to_s3(&e, nv_stx_errors::map::s3::S3Resource::Object);
            assert_eq!(
                (s3.code, s3.http),
                ("InternalError", 500),
                "never a throttle"
            );
        }
        assert!(!bed.set.writes_stopped());
    }
    reads_exact(&get, &req, &body(), &bed.pools, &[]).await;
}

/// S4.12b part (b), nv-stx7's R2 (and condition 6): sealed data members 1 and 2 are corrupt and the KMS answers the
/// first unwrap RATE_LIMITED or UNAVAILABLE (busy). The pass stops that namespace's opens at once: one call, member 2 not
/// tried, both unverifiable, nothing queued, no retry. The next full pass, still within the 60 s hold, opens nothing.
/// Once the hold has passed (shortened here), the next pass opens both and offers both.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn s412b_b_a_busy_kms_answer_holds_the_namespace_until_a_later_pass_and_60_s() {
    use nv_stx_object_io::pipeline::repair::RepairQueue;
    let (bed, md, _req, enc) = sealed_stripe("sb-busy", 0xD6).await;
    corrupt(&bed.roots[1]);
    corrupt(&bed.roots[2]);
    let queue = Arc::new(RepairQueue::new());
    let opener = ScrubDouble::new(ScrubAnswer::Refused { busy: true });
    let mint = Arc::new(OpenMint::answering(Some(kernel_open_ctx(&enc))));
    let reclaim = sealed_scrubber(&queue, Arc::clone(&opener) as _, &mint, &enc);
    let run = Box::pin(pass_without(&bed, &md, &reclaim, None)).await;
    assert_eq!(opener.calls(), 1, "stopped after the busy answer, no retry");
    assert_eq!((run.scrub_bad, run.scrub_unverifiable), (0, 2), "{run:?}");
    assert!(queue.is_empty());
    opener.set(ScrubAnswer::Open);
    let run = Box::pin(pass_without(&bed, &md, &reclaim, None)).await;
    assert_eq!(opener.calls(), 1, "the next pass is within 60 s: held");
    assert_eq!((run.scrub_bad, run.scrub_unverifiable), (0, 2), "{run:?}");
    reclaim.set_open_hold(Duration::ZERO);
    let run = Box::pin(pass_without(&bed, &md, &reclaim, None)).await;
    assert_eq!(opener.calls(), 3, "after the hold, both members open");
    assert_eq!((run.scrub_bad, queue.len()), (2, 2), "{run:?}");
}

/// S4.12b part (b), MED-1 of the review of df9c9d8a9 (nv-stx's (f), nv-stx7's R2): the opener's OWN context guard
/// refuses the scrub-open context (cp011's `ERR_CONCEALED_DENIED`). That is a guard trip: `scrub_bad` 1 (an integrity
/// finding), never unverifiable, nothing queued, and NO hold: the very next pass, well inside 60 s, opens again.
/// PRESERVE: once the opener accepts the context, the next pass offers the member.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn s412b_b_the_openers_guard_refusal_is_scrub_bad_and_holds_nothing() {
    use nv_stx_object_io::pipeline::repair::RepairQueue;
    let (bed, md, _req, enc) = sealed_stripe("sb-oguard", 0xD7).await;
    corrupt(&bed.roots[1]);
    let queue = Arc::new(RepairQueue::new());
    let opener = ScrubDouble::new(ScrubAnswer::KeyErr(
        nv_stx_errors::err::ERR_CONCEALED_DENIED,
    ));
    let mint = Arc::new(OpenMint::answering(Some(kernel_open_ctx(&enc))));
    let reclaim = sealed_scrubber(&queue, Arc::clone(&opener) as _, &mint, &enc);
    let run = Box::pin(pass_without(&bed, &md, &reclaim, None)).await;
    assert_eq!(opener.calls(), 1);
    assert_eq!(
        (run.scrub_bad, run.scrub_unverifiable),
        (1, 0),
        "a guard trip is scrub_bad: {run:?}"
    );
    assert!(queue.is_empty(), "nothing offered");
    let run = Box::pin(pass_without(&bed, &md, &reclaim, None)).await;
    assert_eq!(
        opener.calls(),
        2,
        "no hold: the next pass, inside 60 s, opens again"
    );
    assert_eq!((run.scrub_bad, run.scrub_unverifiable), (1, 0), "{run:?}");
    assert!(queue.is_empty());
    // PRESERVE
    opener.set(ScrubAnswer::Open);
    let run = Box::pin(pass_without(&bed, &md, &reclaim, None)).await;
    assert_eq!(
        (opener.calls(), run.scrub_bad, queue.len()),
        (3, 1, 1),
        "PRESERVE: {run:?}"
    );
}

/// S4.10e, nv-stx7's condition 2: a KMS policy deny (DENIED_ROLE) of the scrub's unwrap. cp011's scrub door answers it
/// `ERR_DEPENDENCY_UNAVAILABLE` (the real-KMS `cp011_e2e` proves that mapping on a real DENIED_ROLE), and the scrub
/// counts the member "not checked (key unavailable)": unverifiable, NO integrity finding (`scrub_bad` 0, where the
/// opener's guard trip `ERR_CONCEALED_DENIED` would be 1), nothing offered. The namespace is held as for an unavailable
/// KMS, and a later pass opens the member again: PRESERVE, once the key is released it is checked and offered.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn s410e_a_kms_policy_deny_on_the_scrub_path_records_no_integrity_finding() {
    use nv_stx_object_io::pipeline::repair::RepairQueue;
    let (bed, md, _req, enc) = sealed_stripe("sb-s410e", 0xDA).await;
    corrupt(&bed.roots[1]);
    let queue = Arc::new(RepairQueue::new());
    let opener = ScrubDouble::new(ScrubAnswer::KeyErr(
        nv_stx_errors::err::ERR_DEPENDENCY_UNAVAILABLE,
    ));
    let mint = Arc::new(OpenMint::answering(Some(kernel_open_ctx(&enc))));
    let reclaim = sealed_scrubber(&queue, Arc::clone(&opener) as _, &mint, &enc);
    let run = Box::pin(pass_without(&bed, &md, &reclaim, None)).await;
    assert_eq!(opener.calls(), 1);
    assert_eq!(
        (run.scrub_bad, run.scrub_unverifiable),
        (0, 1),
        "a policy deny is not checked this pass, never an integrity finding: {run:?}"
    );
    assert!(queue.is_empty(), "nothing offered");
    // retried by a later pass (the hold an unavailable KMS sets, shortened here)
    reclaim.set_open_hold(Duration::ZERO);
    opener.set(ScrubAnswer::Open);
    let run = Box::pin(pass_without(&bed, &md, &reclaim, None)).await;
    assert_eq!(opener.calls(), 2, "the member is opened again");
    assert_eq!((run.scrub_bad, queue.len()), (1, 1), "PRESERVE: {run:?}");
}

/// S4.12b part (b), MED-1 of the review of df9c9d8a9 (nv-stx7's R2 and condition 5): sealed data members 1 and 2 are
/// corrupt and the first member's open fails on a NON-busy key error (`bucket_keys`' `ERR_UNSUPPORTED`). That member
/// is unverifiable this pass, never `scrub_bad`, and it holds nothing: the namespace's other member is still opened in
/// the same pass and its verified ciphertext offered. The next pass, well inside 60 s, opens the first member again
/// (no hold) and offers it, while the second is repaired.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn s412b_b_a_non_busy_key_error_is_unverifiable_and_holds_no_other_member() {
    use nv_stx_object_io::pipeline::repair::RepairQueue;
    let (bed, md, _req, enc) = sealed_stripe("sb-keyerr", 0xD8).await;
    corrupt(&bed.roots[1]);
    corrupt(&bed.roots[2]);
    let queue = Arc::new(RepairQueue::new());
    let opener = ScrubDouble::new(ScrubAnswer::KeyErrThenOpen(
        nv_stx_errors::err::ERR_UNSUPPORTED,
    ));
    let mint = Arc::new(OpenMint::answering(Some(kernel_open_ctx(&enc))));
    let reclaim = sealed_scrubber(&queue, Arc::clone(&opener) as _, &mint, &enc);
    let run = Box::pin(pass_without(&bed, &md, &reclaim, None)).await;
    assert_eq!(
        opener.calls(),
        2,
        "the namespace's other member is still opened in the same pass"
    );
    assert_eq!(
        (run.scrub_bad, run.scrub_unverifiable),
        (1, 1),
        "the refused member is unverifiable, the other offered: {run:?}"
    );
    assert_eq!(queue.len(), 1, "the other member's verified ciphertext");
    let run = Box::pin(pass_without(&bed, &md, &reclaim, None)).await;
    assert_eq!(run.repaired_members, 1, "{run:?}");
    assert_eq!(
        opener.calls(),
        3,
        "no hold: the refused member is opened again by the next pass, inside 60 s"
    );
    assert_eq!(
        (run.scrub_bad, run.scrub_unverifiable, queue.len()),
        (1, 0, 1),
        "{run:?}"
    );
}

/// S4.12b part (b), nv-stx's (a) (SEAM-05 INV-IO-10): a PLAIN stripe's lost data member is repaired by the scrub exactly
/// as before, with ZERO opener calls and no scrub-open mint, though the reclaimer holds both (the opener double panics if
/// called).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn s412b_b_a_plain_stripes_scrub_repair_makes_zero_opener_calls() {
    use nv_stx_object_io::pipeline::repair::RepairQueue;
    let bed = bed("sb-plain");
    let body = body();
    let (md, req) = put(&bed, b"sb-plain", &body, true).await;
    corrupt(&bed.roots[1]);
    let queue = Arc::new(RepairQueue::new());
    let opener = ScrubDouble::new(ScrubAnswer::Never);
    let mint = Arc::new(OpenMint::answering(None));
    let reclaim = sealed_scrubber(&queue, Arc::clone(&opener) as _, &mint, &ctx());
    let first = Box::pin(pass_without(&bed, &md, &reclaim, None)).await;
    assert_eq!((first.scrub_bad, queue.len()), (1, 1), "{first:?}");
    let second = Box::pin(pass_without(&bed, &md, &reclaim, None)).await;
    assert_eq!(second.repaired_members, 1, "{second:?}");
    assert_eq!(opener.calls(), 0, "a plain stripe never reaches the opener");
    assert_eq!(
        mint.opens.load(Ordering::Acquire),
        0,
        "nor the scrub-open mint"
    );
    reads_exact(
        &engine(&bed, rows_copy(&md)),
        &req,
        &body,
        &bed.pools,
        &[0, 4],
    )
    .await;
}

// ---- S4.12 D1: a narrower stripe k' = n - m when fewer than k + m pools take the namespace's writes ----------------

/// S4.12 D1: pool `i` of `bed` on the placement tests' `Disk` capacity fake at the 80 % high-water (100 GiB, 20 GiB
/// free), its allocations placed through CP-013 and the kernel guard as `place_pool` places them at open: the capacity
/// refusal (`PF_NO_CAPACITY`) is stored on the allocation, so `write_scopes` leaves the pool out while it stays open and
/// readable, and re-checks it at most once per `RECHECK_INTERVAL`. Returns the free-bytes knob (freeing space clears
/// the refusal on the next re-check).
pub(in crate::exec) fn past_high_water(bed: &mut Bed, i: usize) -> Arc<AtomicU64> {
    use super::super::placement::tests::{AT_HIGH_WATER, Disk, node};
    let free = Arc::new(AtomicU64::new(AT_HIGH_WATER));
    let disk = Disk {
        free: Arc::clone(&free),
        reads: Arc::new(AtomicUsize::new(0)),
    };
    let p = placement::PoolPlacement::new(
        node(),
        nv_stx_topology::placement::OpaquePoolRef::new(bed.pools[i].id),
        Box::new(disk),
    );
    let allocations = std::mem::take(&mut bed.pools[i].allocations);
    bed.pools[i].allocations = placement::place_pool(&p, allocations, std::time::Instant::now());
    bed.pools[i].placement = Some(p);
    let ctx = ctx();
    let gate = placement::write_allocation(
        &bed.pools[i].allocations,
        bed.pools[i].placement.as_ref(),
        *ctx.scope().tenant.as_bytes(),
        *ctx.scope().namespace.as_bytes(),
        std::time::Instant::now(),
    )
    .map(|_| ())
    .map_err(|e| e.code());
    assert_eq!(
        gate,
        Err(nv_stx_errors::pf::PF_NO_CAPACITY),
        "harness: pool {i} is refused for capacity"
    );
    free
}

/// S4.12 D1: a whole-object PUT of `body` at `key` on the pools of `bed` that take the namespace's writes now
/// (`write_scopes`, each placement gate consulted as the PUT arm consults it), under `ec_layout = "4+2"` with the test
/// coder, through the arm's own EC wiring (`exec::ec::wiring`, home `h = 0`) and the stripe sizing `exec::ec::limits`
/// asks for (`ec_limits` with the PLAN's `k`), published into a fresh [`Mem`]. The plan must code it. Returns the
/// rows, the request, the write pools (indexes of `bed`) and the plan's `k`.
async fn d1_put(bed: &Bed, key: &[u8], body: &[u8], tag: u8) -> (Mem, PutRequest, Vec<usize>, u8) {
    let ctx = ctx();
    let scopes = write_scopes(&bed.pools, &ctx, CAP).unwrap();
    let writable: Vec<usize> = scopes
        .iter()
        .map(|(id, _)| bed.pools.iter().position(|p| p.id == *id).unwrap())
        .collect();
    let w = ec_wiring(bed, &ctx, &scopes, 0, 1, None);
    let plan = w.coded.expect("the EC wiring codes this PUT");
    let k = plan.k;
    assert_eq!(plan.m, 2, "parity is never reduced below m");
    assert_eq!(plan.members.len(), usize::from(k) + 2);
    let req = put_req(body.len() as u64, key);
    let limits = ec_limits(body.len() as u64, k, &EngineLimits::DEFAULT).unwrap();
    let mut s = PutSession::begin(
        &ctx,
        &*bed.set,
        scopes[0].1.clone(),
        &req,
        &limits,
        StagingLeaseId::from_bytes([0x41; 16]).unwrap(),
    )
    .unwrap();
    assert!(
        s.set_ec(&ctx, plan).unwrap(),
        "the session takes the stripe"
    );
    let mut rids = EcIds(Ids(tag, 0));
    for w in body.chunks(1 << 20) {
        s.write(w, &mut rids).await.unwrap();
    }
    let ready = s.finish().unwrap();
    assert!(ready.copies().is_none(), "coded, never copied");
    let md = publish_ready(&ctx, &req, &ready).await;
    (md, req, writable, k)
}

/// The bytes each of `bed`'s pool roots holds on disk (every file, from the filesystem's own sizes).
fn d1_disk(bed: &Bed) -> Vec<u64> {
    bed.roots.iter().map(|r| walk(&r.0)).collect()
}

/// S4.12 D1 oracle of a `k + 2` stripe of `body` published into `md` on `bed`'s pools `writable` (member `i` on
/// `writable[i]`, home 0): the decoded descriptor (`k`, m 2, `k + 2` members, `ceil(len / k)` fragments), one directory
/// entry per member with one placement on its pool, CP-014's own scan (each writable pool holds exactly its member's
/// record, every other pool nothing), and the filesystem's bytes the PUT added (`before` to now): at least `(k + 2) /
/// k` of the body and at most 3 % above it (segment headers and record framing), nothing on any other pool.
async fn d1_assert_stripe(
    bed: &Bed,
    md: &Mem,
    body: &[u8],
    writable: &[usize],
    k: u8,
    before: &[u64],
    what: &str,
) {
    let scanned = on_pools(bed).await;
    let len = body.len() as u64;
    let n = usize::from(k) + 2;
    assert_eq!(writable.len(), n, "{what}: k' + m = n write pools");
    let descriptors = md.rows_of::<StripeDescriptorBody>();
    assert_eq!(descriptors.len(), 1, "{what}: one StripeDescriptor row");
    let d = decode_stripe_descriptor(descriptors[0].as_bytes()).unwrap();
    assert_eq!(
        (d.coding_scheme, d.k, d.m),
        (CODING_SCHEME_SOFTWARE_CAUCHY_PROVISIONAL, k, 2),
        "{what}: the descriptor carries k'"
    );
    assert_eq!(d.members.len(), n, "{what}");
    assert_eq!(d.stripe_data_length, len, "{what}");
    let rs = len.div_ceil(u64::from(k));
    assert_eq!(d.fragment_length, rs, "{what}: fragments of ceil(len / k')");
    // the stored bytes by the descriptor: k' data members cut the body, m parity members of rs each
    let spans: u64 = d.members.iter().map(|m| u64::from(m.span)).sum();
    assert_eq!(spans, len + 2 * rs, "{what}: the members' spans");
    let entries = md.rows_of::<RecordDirectoryEntry>();
    assert_eq!(entries.len(), n, "{what}: k' data and m parity entries");
    for e in &entries {
        let s = e.stripe.as_ref().expect("every member names its stripe");
        let i = s.member_index as usize;
        assert_eq!(
            e.record_id,
            d.members[i].record_id.to_vec(),
            "{what}: member {i}"
        );
        assert_eq!(e.placements.len(), 1, "{what}: member {i}: one placement");
        assert_eq!(
            e.placements[0].pool_id,
            bed.pools[writable[i]].id.to_vec(),
            "{what}: member {i} on write pool {}",
            writable[i]
        );
    }
    // CP-014's own scan, no metadata read: each write pool holds its member's record, every other pool nothing, so no
    // two members share a pool
    for (p, held) in scanned.iter().enumerate() {
        match writable.iter().position(|w| *w == p) {
            Some(i) => {
                assert_eq!(
                    held.len(),
                    1,
                    "{what}: pool {p} holds one record: {scanned:?}"
                );
                assert_eq!(
                    held[0].as_bytes(),
                    &d.members[i].record_id,
                    "{what}: pool {p}"
                );
            }
            None => assert!(
                held.is_empty(),
                "{what}: pool {p} takes no write: {scanned:?}"
            ),
        }
    }
    // the filesystem's own sizes: what the PUT added on each pool, against the body (per mille)
    let after = d1_disk(bed);
    let added: Vec<u64> = after.iter().zip(before).map(|(a, b)| a - b).collect();
    for (p, a) in added.iter().enumerate() {
        if !writable.contains(&p) {
            assert_eq!(*a, 0, "{what}: pool {p} gained bytes: {added:?}");
        }
    }
    let total: u64 = added.iter().sum();
    let want = (n as u64) * 1000 / u64::from(k);
    let got = total * 1000 / len;
    assert!(
        got >= want && got <= want + want * 3 / 100,
        "{what}: {total} bytes on disk for {len}: {got} per mille, want {want} (k' + m over k'): {added:?}"
    );
}

/// The whole object and a range across its first two data records read back exact with the pools `lost` gone.
async fn d1_reads_exact(
    engine: &GetEngine<Snaps>,
    req: &PutRequest,
    body: &[u8],
    k: u8,
    pools: &[PoolData],
    lost: &[usize],
) {
    let rs = body.len().div_ceil(usize::from(k));
    for range in [None, Some((rs - 3000, rs + 5000))] {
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

/// S4.12 D1 (operator q127, XO 15 November 2026), ALLOW and GET-LOSS: under `ec_layout = "4+2"` on six real CP-014 pool
/// roots, pool 5 is past its 80 % high-water (the placement tests' `Disk` fake: CP-013 refuses it, `PF_NO_CAPACITY`), so
/// `write_scopes` gives five write pools. A 10 MiB + 12345-byte PUT is coded as a narrower 3+2 stripe: the descriptor
/// carries k 3 and m 2, 3 data and 2 parity records on the five write pools, one each (CP-014's scan: pool 5 holds
/// nothing), and the filesystem holds 5/3 of the body (1.67x, never 3 copies' 3.0x). A GET reads it back with EVERY pair
/// of the five pools lost (any 2 of the 5). DENY: three of the five lost (beyond m) is refused `IO_INTEGRITY_FAILURE`
/// with no byte. Before D1 this PUT was 3 copies.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn s412_d1_five_write_pools_code_3_plus_2_at_five_thirds_and_read_back_with_any_two_lost() {
    let mut bed = bed("d1-five");
    let _free = past_high_water(&mut bed, 5);
    let body = ec_plain_body(LEN, 0xD1D1_0000_0000_0005);
    let before = d1_disk(&bed);
    let (md, req, writable, k) = d1_put(&bed, b"d1-five", &body, 0xD5).await;
    assert_eq!(
        (writable.clone(), k),
        ((0..5).collect::<Vec<_>>(), 3),
        "3+2 on pools 0..5"
    );
    d1_assert_stripe(&bed, &md, &body, &writable, k, &before, "five write pools").await;
    let engine = engine(&bed, md);
    d1_reads_exact(&engine, &req, &body, k, &bed.pools, &[]).await;
    for a in 0..5 {
        for b in a + 1..5 {
            d1_reads_exact(&engine, &req, &body, k, &bed.pools, &[a, b]).await;
        }
    }
    for lost in [&[0, 1, 2][..], &[2, 3, 4], &[0, 3, 4], &[1, 2, 4, 5]] {
        let (got, e) = read(&engine, &req, None, scopes_without(&bed.pools, lost)).await;
        refused(&format!("3+2, {lost:?} lost"), &got, e);
    }
}

/// S4.12 D1, ALLOW and GET-LOSS: pools 4 and 5 past high-water, so four write pools: a 6 MiB + 12345-byte PUT is coded
/// 2+2 (k 2, m 2; 2 data and 2 parity records on pools 0..4, one each by CP-014's scan, 2.0x on disk), and reads back
/// with every pair of the four lost. DENY: three of them lost is refused `IO_INTEGRITY_FAILURE`, no byte.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn s412_d1_four_write_pools_code_2_plus_2_and_read_back_with_any_two_lost() {
    const LEN6: usize = (6 << 20) + 12345;
    let mut bed = bed("d1-four");
    let _f4 = past_high_water(&mut bed, 4);
    let _f5 = past_high_water(&mut bed, 5);
    let body = ec_plain_body(LEN6, 0xD1D1_0000_0000_0004);
    let before = d1_disk(&bed);
    let (md, req, writable, k) = d1_put(&bed, b"d1-four", &body, 0xD4).await;
    assert_eq!(
        (writable.clone(), k),
        ((0..4).collect::<Vec<_>>(), 2),
        "2+2 on pools 0..4"
    );
    d1_assert_stripe(&bed, &md, &body, &writable, k, &before, "four write pools").await;
    let engine = engine(&bed, md);
    d1_reads_exact(&engine, &req, &body, k, &bed.pools, &[]).await;
    for a in 0..4 {
        for b in a + 1..4 {
            d1_reads_exact(&engine, &req, &body, k, &bed.pools, &[a, b]).await;
        }
    }
    for lost in [&[0, 1, 2][..], &[1, 2, 3], &[0, 2, 3]] {
        let (got, e) = read(&engine, &req, None, scopes_without(&bed.pools, lost)).await;
        refused(&format!("2+2, {lost:?} lost"), &got, e);
    }
}

/// S4.12 D1, recovery: pool 5 past high-water, a PUT is coded 3+2 on pools 0..5. Space is freed on pool 5 (its `Disk`
/// reports 50 GiB free) and, after the gate's `RECHECK_INTERVAL`, the next PUT's `write_scopes` re-places the
/// allocation (CP-013 and the kernel guard, a fresh capacity read) and takes all six pools: that PUT is coded 4+2 again,
/// member 5 on pool 5. Both objects read back with two of their own pools lost.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn s412_d1_when_the_refused_pool_frees_space_the_next_put_is_4_plus_2_again() {
    let mut bed = bed("d1-recover");
    let free = past_high_water(&mut bed, 5);
    let first = ec_plain_body(LEN, 0xD1D1_0000_0000_00A1);
    let (md1, req1, writable1, k1) = d1_put(&bed, b"d1-first", &first, 0xA1).await;
    assert_eq!(
        (writable1.len(), k1),
        (5, 3),
        "3+2 while pool 5 is past high-water"
    );
    free.store(50 * super::super::placement::tests::GIB, Ordering::SeqCst);
    tokio::time::sleep(placement::RECHECK_INTERVAL).await;
    let second = ec_plain_body(LEN, 0xD1D1_0000_0000_00A2);
    let (md2, req2, writable2, k2) = d1_put(&bed, b"d1-second", &second, 0xA2).await;
    assert_eq!(
        (writable2.clone(), k2),
        ((0..6).collect::<Vec<_>>(), 4),
        "4+2 once pool 5 has room"
    );
    let d = decode_stripe_descriptor(md2.rows_of::<StripeDescriptorBody>()[0].as_bytes()).unwrap();
    assert_eq!((d.k, d.m, d.members.len()), (4, 2, 6));
    // CP-014's scan: pool 5 holds only the second PUT's member 5 (parity), pools 0..5 one record of each PUT
    let scanned = on_pools(&bed).await;
    assert_eq!(
        scanned.iter().map(Vec::len).collect::<Vec<_>>(),
        vec![2, 2, 2, 2, 2, 1]
    );
    assert_eq!(scanned[5][0].as_bytes(), &d.members[5].record_id);
    let e1 = engine(&bed, md1);
    for lost in [&[][..], &[0, 4], &[3, 4], &[1, 2]] {
        d1_reads_exact(&e1, &req1, &first, k1, &bed.pools, lost).await;
    }
    let e2 = engine(&bed, md2);
    for lost in [&[][..], &[0, 5], &[4, 5], &[2, 3]] {
        d1_reads_exact(&e2, &req2, &second, k2, &bed.pools, lost).await;
    }
}

/// S4.12 D1 x S4.12b A1 (merge of #2511): a 16 MiB + 1-byte whole-object PUT on `bed` with the pools `refused` past
/// high-water, so `n = 6 - refused.len()` write pools and `k' = n - 2`. The even cut takes the PLAN's k: `stripes`
/// stripes of `k'` records of `rs = ceil(len / (stripes x k'))` bytes. Oracle (from the body the test sent and the
/// filesystem, never the session's own digests): `stripes` StripeDescriptor rows, EVERY one k' and m 2 with `k' + 2`
/// members and fragments of `rs`; their (data length, `group_sha256`) pairs are exactly each stripe's slice length and
/// zero (raw, R-F: XO ruling of 17 November 2026, option (d)), never the whole object's digest; `stripes x (k' + 2)` directory entries, one placement each,
/// member `i` of every stripe on write pool `i`; CP-014's scan finds `stripes` records on each write pool and nothing on
/// a refused one; the disk holds `(k' + 2) / k'` of the body (+3 % framing). GET: whole, across every stripe boundary,
/// and with every pair of the write pools lost, exact. DENY: three of them lost is refused, no byte.
async fn d1_multi_stripe(tag: &str, refused_pools: &[usize], want_k: u8, stripes: usize) {
    let mut bed = bed(tag);
    let _free: Vec<_> = refused_pools
        .iter()
        .map(|&i| past_high_water(&mut bed, i))
        .collect();
    let body = body_of((16 << 20) + 1);
    let len = body.len();
    let before = d1_disk(&bed);
    let (md, req, writable, k) = d1_put(&bed, tag.as_bytes(), &body, 0xD7).await;
    let n = 6 - refused_pools.len();
    assert_eq!(
        (writable.clone(), k),
        ((0..n).collect::<Vec<_>>(), want_k),
        "k' = n - m on pools 0..n"
    );
    let kk = usize::from(k);
    let rs = len.div_ceil(stripes * kk);
    assert_eq!(
        len.div_ceil(rs),
        stripes * kk,
        "the even cut: stripes x k' records"
    );
    // every stripe's descriptor carries the same narrowed k' and keeps m
    let descriptors = md.rows_of::<StripeDescriptorBody>();
    assert_eq!(descriptors.len(), stripes, "one 0x25 row per stripe");
    let whole = sha256_of(&body);
    let mut got: Vec<(u64, [u8; 32])> = Vec::new();
    let mut stripe_ids = Vec::new();
    for raw in &descriptors {
        let d = decode_stripe_descriptor(raw.as_bytes()).unwrap();
        assert_eq!(
            (d.coding_scheme, d.k, d.m, d.members.len()),
            (CODING_SCHEME_SOFTWARE_CAUCHY_PROVISIONAL, k, 2, kk + 2),
            "every stripe is k' + m"
        );
        assert_eq!(d.fragment_length, rs as u64, "fragments of the even cut");
        assert_ne!(d.group_sha256, whole, "never the whole object's digest");
        got.push((d.stripe_data_length, d.group_sha256));
        stripe_ids.push(d.stripe_id.to_vec());
    }
    // R-F (operator q44; XO ruling of 17 November 2026, option (d)): a raw stripe of several has no group digest (zero)
    let mut want: Vec<(u64, [u8; 32])> = (0..stripes)
        .map(|j| {
            let (a, b) = (j * kk * rs, ((j + 1) * kk * rs).min(len));
            ((b - a) as u64, [0u8; 32])
        })
        .collect();
    got.sort_unstable();
    want.sort_unstable();
    assert_eq!(
        got, want,
        "each stripe's length, and no group digest on a raw stripe of several"
    );
    // member i of every stripe on write pool i: k' + m distinct pools per stripe
    let entries = md.rows_of::<RecordDirectoryEntry>();
    assert_eq!(
        entries.len(),
        stripes * (kk + 2),
        "k' data and m parity per stripe"
    );
    for id in &stripe_ids {
        let mut on: Vec<(u32, Vec<u8>)> = entries
            .iter()
            .filter(|e| {
                e.stripe
                    .as_ref()
                    .expect("every entry names its stripe")
                    .stripe_id
                    == *id
            })
            .map(|e| {
                assert_eq!(e.placements.len(), 1, "one placement: no copies");
                (
                    e.stripe.as_ref().unwrap().member_index,
                    e.placements[0].pool_id.clone(),
                )
            })
            .collect();
        on.sort_unstable();
        assert_eq!(
            on,
            (0..kk + 2)
                .map(|i| (
                    u32::try_from(i).unwrap(),
                    bed.pools[writable[i]].id.to_vec()
                ))
                .collect::<Vec<_>>(),
            "member i on write pool i"
        );
    }
    // CP-014's own scan and the filesystem's sizes: nothing on a refused pool
    let scanned = on_pools(&bed).await;
    for (p, held) in scanned.iter().enumerate() {
        let want = if p < n { stripes } else { 0 };
        assert_eq!(held.len(), want, "pool {p}: {scanned:?}");
    }
    let added: Vec<u64> = d1_disk(&bed)
        .iter()
        .zip(&before)
        .map(|(a, b)| a - b)
        .collect();
    for (p, a) in added.iter().enumerate().skip(n) {
        assert_eq!(*a, 0, "refused pool {p} gained bytes: {added:?}");
    }
    let total: u64 = added.iter().sum();
    let want = ((kk + 2) * 1000 / kk) as u64;
    let per_mille = total * 1000 / len as u64;
    assert!(
        per_mille >= want && per_mille <= want + want * 3 / 100,
        "{total} bytes on disk for {len}: {per_mille} per mille, want {want}: {added:?}"
    );
    // GET
    let engine = engine(&bed, md);
    let (got, e) = read(&engine, &req, None, scopes_without(&bed.pools, &[])).await;
    assert!(e.is_none() && got == body, "whole: {e:?}");
    for j in 1..stripes {
        let edge = j * kk * rs;
        let range = (edge - 4321, edge + 5000);
        let (got, e) = read(&engine, &req, Some(range), scopes_without(&bed.pools, &[])).await;
        assert!(
            e.is_none() && got == body[range.0..range.1],
            "across stripe boundary {j}: {e:?}"
        );
    }
    for a in 0..n {
        for b in a + 1..n {
            let (got, e) = read(&engine, &req, None, scopes_without(&bed.pools, &[a, b])).await;
            assert!(
                e.is_none() && got == body,
                "pools {a} and {b} lost: {e:?}, {} bytes",
                got.len()
            );
        }
    }
    for lost in [&[0, 1, 2][..], &[n - 3, n - 2, n - 1]] {
        let (got, e) = read(&engine, &req, None, scopes_without(&bed.pools, lost)).await;
        refused(&format!("{k}+2 x {stripes}, {lost:?} lost"), &got, e);
    }
}

/// S4.12 D1 x S4.12b A1, ALLOW, GET-LOSS and DENY: pool 5 past high-water, five write pools: 16 MiB + 1 is TWO 3+2
/// stripes (6 records, 12 MiB per stripe at 4 MiB records), both k' = 3 ([`d1_multi_stripe`]).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn s412_d1_a1_five_write_pools_cut_16_mib_plus_1_into_two_3_plus_2_stripes() {
    d1_multi_stripe("d1-a1-five", &[5], 3, 2).await;
}

/// S4.12 D1 x S4.12b A1, ALLOW, GET-LOSS and DENY: pools 4 and 5 past high-water, four write pools: 16 MiB + 1 is
/// THREE 2+2 stripes (6 records, 8 MiB per stripe), every one k' = 2 ([`d1_multi_stripe`]).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn s412_d1_a1_four_write_pools_cut_16_mib_plus_1_into_three_2_plus_2_stripes() {
    d1_multi_stripe("d1-a1-four", &[4, 5], 2, 3).await;
}

// S4.32 S4e-3 (SEAM-04 OD-PF-14 (b)): degraded reads and repair of existing stripes with no `ec_layout`
#[cfg(test)]
mod s4e3;

// S3.9 slice 3: a job's source read (`serve::source_read::read_pinned`) over real CP-014 pools and real PUTs
#[cfg(feature = "dev-gate")]
mod s3_9_source_read {
    use super::*;
    use crate::exec::audit_sealer::run_tests::{ctx_for, tid};
    use crate::exec::committed_feed::SourceReadError;
    use crate::exec::serve::source_read::{PinnedSource, read_pinned};
    use nv_stx_metadata::records::policy_state::Versioning;
    use nv_stx_types::scope::NamespaceScope;

    async fn read(
        engine: &GetEngine<Snaps>,
        ctx: Arc<nv_stx_types::context::RequestContext>,
        scopes: ReadScopes,
        src: PinnedSource<'_>,
        offset: u64,
        len: u32,
    ) -> Result<Vec<u8>, SourceReadError> {
        let exec = ExecutionGeneration::new(1).unwrap();
        read_pinned(engine, ctx, scopes, exec, src, offset, len).await
    }

    /// S3.9 slice 3 (SEAM-16 INV-EXT-32/33; the XO's condition: exact-range, generation-pinned, no fallback). In a
    /// versioning-Enabled bucket, two real PUTs to one key (generation 1, then generation 2 over it, each plain on the
    /// real pools), read back through the GET engine under the kernel READ scopes.
    /// - ALLOW: generation 1, read after generation 2 was published (so the key's current version is 2), returns
    ///   generation 1's bytes, whole and as an exact sub-range; generation 2 reads its own.
    /// - DENY, each refused with no bytes: an unknown generation of the same key and bucket (never the current version
    ///   in its place); generation 1 named in another bucket (the context is the event's bucket's: refused before any
    ///   read); generation 1 read under a context of another namespace (its READ scopes are not that namespace's);
    ///   a length that is not the version's; a range past the version's end.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn s3_9_source_read_reads_the_events_generation_and_never_another() {
        let bed = bed("s39-source-read");
        let md = Mem::default();
        seed_bucket(&md, Versioning::Enabled);
        let one = body_of(70_000);
        let two: Vec<u8> = one.iter().rev().map(|b| b ^ 0x5A).collect();
        let key: &[u8] = b"s39/k";
        let (r1, _) = put_into_with(&bed, &md, key, &one, false, 0xE1, 0x51, Some(&S3Rows)).await;
        let (r2, _) = put_into_with(&bed, &md, key, &two, false, 0xE2, 0x52, Some(&S3Rows)).await;
        assert_ne!(one, two, "harness: two different bodies");
        let engine = engine(&bed, md);
        let at = |generation: InternalGenerationId, size: usize| PinnedSource {
            bucket: bucket(),
            key,
            generation: *generation.as_bytes(),
            size: size as u64,
        };
        let scopes = || scopes_without(&bed.pools, &[]);
        let whole = |n: usize| u32::try_from(n).unwrap();
        // ALLOW: generation 1 after generation 2 was published, whole and an exact sub-range
        let got = read(
            &engine,
            ctx(),
            scopes(),
            at(r1.generation, one.len()),
            0,
            whole(one.len()),
        )
        .await;
        assert!(
            got.as_deref() == Ok(one.as_slice()),
            "generation 1 whole: {:?}",
            got.map(|b| b.len())
        );
        let got = read(
            &engine,
            ctx(),
            scopes(),
            at(r1.generation, one.len()),
            4_096,
            10_000,
        )
        .await;
        assert!(
            got.as_deref() == Ok(&one[4_096..14_096]),
            "generation 1's range"
        );
        let got = read(
            &engine,
            ctx(),
            scopes(),
            at(r2.generation, two.len()),
            0,
            whole(two.len()),
        )
        .await;
        assert!(got.as_deref() == Ok(two.as_slice()), "generation 2 whole");
        // DENY: an unknown generation of the same key: refused, never the current version's bytes
        let unknown = InternalGenerationId::from_bytes([0x5F; 16]).unwrap();
        let got = read(&engine, ctx(), scopes(), at(unknown, two.len()), 0, 16).await;
        assert_eq!(got, Err(SourceReadError::Refused), "an unknown generation");
        // DENY: generation 1 named in another bucket
        let other_bucket = PinnedSource {
            bucket: tid(0x6B),
            ..at(r1.generation, one.len())
        };
        let got = read(&engine, ctx(), scopes(), other_bucket, 0, 16).await;
        assert_eq!(got, Err(SourceReadError::Refused), "another bucket");
        // DENY: generation 1 under a context of another namespace (same bucket ID and key)
        let other_ns = ctx_for(
            NamespaceScope {
                tenant: tid(0x01),
                namespace: tid(0x03),
            },
            ctx().bucket().unwrap().encryption,
        );
        let got = read(
            &engine,
            other_ns,
            scopes(),
            at(r1.generation, one.len()),
            0,
            16,
        )
        .await;
        assert_eq!(got, Err(SourceReadError::Refused), "another namespace");
        // DENY: a length that is not the version's, and a range past its end
        let got = read(
            &engine,
            ctx(),
            scopes(),
            at(r1.generation, one.len() + 1),
            0,
            16,
        )
        .await;
        assert_eq!(got, Err(SourceReadError::Refused), "another length");
        let got = read(
            &engine,
            ctx(),
            scopes(),
            at(r1.generation, one.len()),
            69_990,
            16,
        )
        .await;
        assert_eq!(got, Err(SourceReadError::Refused), "past the end");
    }
}

// ---- S4.12b B2: every multipart part is coded, in several 4+2 stripes, within one page or over it (its leaf pages) ----
// nv-stx5's B2 tests of 15 November 2026 (6ea8a1691a), group digests per R-F, plus the page-crossing cases on A2's rule

/// [`M3_SEGMENT`]'s rule for the page-crossing reclaim cases, whose 64 MiB + 1 part's records are 3355444 bytes (over
/// `M3_SEGMENT`, which a record must fit): every record of those tests (2 MiB + 1 to about 3.2 MiB) fits, and no two
/// fit together, so each segment holds one record and a dead record's segment no live neighbour.
const B2_SEGMENT: u64 = 4 << 20;

/// S4.12b B2: each stripe of the coded part `p`, from its own session's rows: its ID and its members (data `j × 4..`,
/// then its parity), in object order.
fn b2_stripes(p: &B1Part) -> Vec<([u8; 16], Vec<RecordId>)> {
    let rows = p.ready.ec().expect("harness: a coded part");
    rows.stripes()
        .iter()
        .enumerate()
        .map(|(j, s)| {
            let members = p.ready.receipts()[j * 4..j * 4 + 4]
                .iter()
                .chain(s.parity())
                .map(|r| r.record_id)
                .collect();
            (*s.stripe_id().as_bytes(), members)
        })
        .collect()
}

/// S4.12b B2 oracle of the committed coded part `p` of `body` on `bed` and `md`: `stripes` 4+2 stripes of the even cut,
/// never copied; each stripe's committed StripeDescriptor `0x25` row decodes to k 4, m 2, its own data length, and names
/// its 6 members in order; its group digest is the part's own SHA-256 (the test's) for one stripe and none (zero) for a
/// raw stripe of several (R-F, XO ruling of 17 November 2026, option (d)), never the part's then; every member's
/// RecordDirectory entry names its stripe and member and has one placement, member `i` on pool `i`; and CP-014's own scan
/// finds member `i` of every stripe on pool `i` and on no other pool, so each stripe's 6 members sit on 6 distinct pools.
async fn b2_assert_part_striped(bed: &Bed, md: &Mem, p: &B1Part, body: &[u8], stripes: usize) {
    let len = body.len();
    let rs = usize::try_from(
        ec_limits(len as u64, 4, &EngineLimits::DEFAULT)
            .unwrap()
            .record_size,
    )
    .unwrap();
    assert_eq!(len.div_ceil(rs), stripes * 4, "the even cut: n x k records");
    assert!(p.ready.copies().is_none(), "never copied");
    let ours = b2_stripes(p);
    assert_eq!(ours.len(), stripes, "{stripes} stripes");
    let descriptors: Vec<_> = md
        .rows_of::<StripeDescriptorBody>()
        .iter()
        .map(|d| decode_stripe_descriptor(d.as_bytes()).unwrap())
        .collect();
    let entries = md.rows_of::<RecordDirectoryEntry>();
    let scanned = on_pools(bed).await;
    let whole = sha256_of(body);
    for (j, (id, members)) in ours.iter().enumerate() {
        let d = descriptors
            .iter()
            .find(|d| d.stripe_id == *id)
            .unwrap_or_else(|| panic!("stripe {j}'s 0x25 row committed with its part"));
        assert_eq!(
            (d.coding_scheme, d.k, d.m, d.members.len()),
            (CODING_SCHEME_SOFTWARE_CAUCHY_PROVISIONAL, 4, 2, 6),
            "stripe {j}"
        );
        assert_eq!(d.fragment_length, rs as u64, "stripe {j}");
        let (a, b) = (j * 4 * rs, ((j + 1) * 4 * rs).min(len));
        assert_eq!(d.stripe_data_length, (b - a) as u64, "stripe {j}");
        if stripes == 1 {
            assert_eq!(d.group_sha256, whole, "one stripe: the part's digest");
        } else {
            assert_eq!(d.group_sha256, [0u8; 32], "stripe {j}: no group digest");
        }
        for (i, r) in members.iter().enumerate() {
            assert_eq!(
                d.members[i].record_id,
                *r.as_bytes(),
                "stripe {j} member {i}"
            );
            let e = entries
                .iter()
                .find(|e| e.record_id == r.as_bytes())
                .unwrap_or_else(|| panic!("stripe {j} member {i}: committed with its part"));
            let named = e.stripe.as_ref().expect("names its stripe");
            assert_eq!(
                (named.stripe_id.as_slice(), named.member_index),
                (&id[..], u32::try_from(i).unwrap()),
                "stripe {j} member {i}"
            );
            assert_eq!(e.placements.len(), 1, "stripe {j} member {i}: no copies");
            assert_eq!(
                e.placements[0].pool_id,
                vec![0x90 + u8::try_from(i).unwrap(); 16],
                "stripe {j} member {i}'s pool"
            );
            let on: Vec<usize> = (0..scanned.len())
                .filter(|q| scanned[*q].contains(r))
                .collect();
            assert_eq!(on, vec![i], "stripe {j} member {i}: CP-014's scan");
        }
    }
}

/// S4.12b B2: the stored bytes of the coded parts `parts` (data and parity, by their receipts) and the non-zero bytes
/// on `bed`'s disks (the pseudo-random bodies and their parity, plus framing; padding and zero-ahead tails are zeros),
/// each as a multiple of the parts' bodies: both 1.5x at 4+2 (copies would be 3.0x).
fn b2_ratio(bed: &Bed, parts: &[&B1Part]) -> (f64, f64) {
    let logical: u64 = parts.iter().map(|p| p.req.len).sum();
    let stored: u64 = parts
        .iter()
        .flat_map(|p| {
            p.ready.receipts().iter().chain(
                p.ready
                    .ec()
                    .expect("harness: coded")
                    .stripes()
                    .iter()
                    .flat_map(|s| s.parity()),
            )
        })
        .map(|r| r.stored_length)
        .sum();
    let nonzero: u64 = bed.roots.iter().map(|r| nonzero_bytes(&r.0)).sum();
    (
        stored as f64 / logical as f64,
        nonzero as f64 / logical as f64,
    )
}

/// [`gone`] or [`kept`] for each stripe of `p` (a stripe's 6 members: member `i` on pool `i`).
fn b2_each_stripe(pools: &[Vec<RecordId>], p: &B1Part, keep: bool, what: &str) {
    for (j, (_, members)) in b2_stripes(p).iter().enumerate() {
        let what = format!("{what}, stripe {j}");
        if keep {
            kept(pools, members, &what);
        } else {
            gone(pools, members, &what);
        }
    }
}

/// S4.12b B2 test (1), within one page (nv-stx5's). ALLOW: a multipart upload of a 64 MiB part (4 stripes of 4 records
/// of 4 MiB) and a 16 MiB + 1 part (2 stripes of 4 records of 2 MiB + 1, the last 2 MiB - 6), each written by the PUT
/// session with the storage EC plan (home pool 0) and committed by its part commit: 6 StripeDescriptor `0x25` rows,
/// every stripe's 6 members on the 6 distinct pools by CP-014's scan, one placement each (0 copies), 24 + 12 records,
/// 1.5x the bytes by the receipts and on disk ([`b2_assert_part_striped`], [`b2_ratio`]). After
/// CompleteMultipartUpload the 80 MiB + 1 object reads back exact, whole and across the parts' boundary and a stripe
/// boundary, and with EVERY pair of the six pools lost (15 pairs, each stripe of both parts rebuilt). Before B2 both
/// parts were 3 copies (over one stripe).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn s412b_b2_a_64_mib_part_and_a_16_mib_plus_1_part_are_4_and_2_stripes_and_read_with_every_pair_lost()
 {
    let bed = bed("b2-big");
    let md = Mem::default();
    seed_unversioned_bucket(&md);
    let key: &[u8] = b"b2-big";
    b1_create(&md, key, 0x21).await;
    let big = ec_plain_body(64 << 20, 0x0B2B_0001);
    let odd = ec_plain_body((16 << 20) + 1, 0x0B2B_0002);
    let p1 = b1_write(&bed, key, &big, true, 0, 0xD1).await;
    let p2 = b1_write(&bed, key, &odd, true, 0, 0xD2).await;
    b1_commit(&md, &p1, 0x21, 1)
        .await
        .expect("the 4-stripe part commits");
    b1_commit(&md, &p2, 0x21, 2)
        .await
        .expect("the 2-stripe part commits");
    assert_eq!(
        md.rows_of::<StripeDescriptorBody>().len(),
        6,
        "one 0x25 row per stripe, committed with its part"
    );
    assert_eq!(
        md.rows_of::<RecordDirectoryEntry>().len(),
        24 + 12,
        "16 + 8 data and 8 + 4 parity entries, nothing else"
    );
    b2_assert_part_striped(&bed, &md, &p1, &big, 4).await;
    b2_assert_part_striped(&bed, &md, &p2, &odd, 2).await;
    let scanned = on_pools(&bed).await;
    for (q, held) in scanned.iter().enumerate() {
        assert_eq!(
            held.len(),
            6,
            "pool {q}: one member of each of the 6 stripes"
        );
    }
    let (receipts, disk) = b2_ratio(&bed, &[&p1, &p2]);
    assert!((1.5..1.6).contains(&receipts), "receipts: {receipts} x");
    assert!(
        (1.5 * 0.99..1.6).contains(&disk),
        "non-zero on disk: {disk} x"
    );
    let len = b1_complete(&md, key, 0x21, &[(1, 0xD1), (2, 0xD2)]).await;
    let whole: Vec<u8> = big.iter().chain(&odd).copied().collect();
    assert_eq!(len, whole.len() as u64);
    let object = put_req(len, key);
    let engine = engine(&bed, md);
    reads_back(&bed, &engine, &object, &whole, "the 2-part object").await;
    let p2_rs = ((16usize << 20) + 1).div_ceil(8);
    for range in [
        ((64 << 20) - 4321, (64 << 20) + 5000),
        ((64 << 20) + 4 * p2_rs - 777, (64 << 20) + 4 * p2_rs + 999),
        ((16 << 20) - 3, (16 << 20) + 3),
    ] {
        let (got, e) = read(
            &engine,
            &object,
            Some(range),
            scopes_without(&bed.pools, &[]),
        )
        .await;
        assert!(
            e.is_none() && got == whole[range.0..range.1],
            "{range:?}: {e:?}"
        );
    }
    for a in 0..6 {
        for b in a + 1..6 {
            let (got, e) = read(&engine, &object, None, scopes_without(&bed.pools, &[a, b])).await;
            assert!(
                e.is_none() && got == whole,
                "pools {a} and {b} lost: {e:?}, {} bytes",
                got.len()
            );
        }
    }
}

/// S4.12b B2 test (1b), over one page (A2's chunk rule for a part's leaf pages). ALLOW: a multipart upload of a 200 MiB
/// part (13 stripes, 52 records of 4032985 bytes: four leaf pages of 16, 16, 16 and 4 records under an Interior root,
/// each stripe's rows committed with its leaf) and a 10 MiB final part (one stripe, one page): 14 StripeDescriptor rows,
/// every stripe's 6 members on the 6 distinct pools by CP-014's scan, one placement each (0 copies), 84 records, 1.5x
/// the bytes by the receipts and on disk. After CompleteMultipartUpload the 210 MiB object reads back exact, whole,
/// across a stripe boundary, each leaf-page boundary and the parts' boundary, healthy and with pools 1 and 4 lost, and
/// whole with pools {0, 1}, {2, 5} and {3, 4} lost. DENY (m + 1 lost): with pools {0, 1, 2} or {3, 4, 5} lost the GET is
/// refused `IO_INTEGRITY_FAILURE` with 0 bytes. Before B2 the 200 MiB part was 3 copies (3.0x).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn s412b_b2_a_200_mib_part_over_four_leaf_pages_is_13_4_2_stripes_and_reads_with_two_pools_lost()
 {
    use nv_stx_metadata::records::record_directory::ManifestPageBody;
    const BIG: usize = 200 << 20;
    let bed = bed("b2-200");
    let md = Mem::default();
    seed_unversioned_bucket(&md);
    let key: &[u8] = b"b2-200";
    b1_create(&md, key, 0x26).await;
    let big = ec_plain_body(BIG, 0x0B2B_0200);
    let last = body();
    let p1 = b1_write(&bed, key, &big, true, 0, 0xE1).await;
    let p2 = b1_write(&bed, key, &last, true, 0, 0xE2).await;
    let rs = usize::try_from(
        ec_limits(BIG as u64, 4, &EngineLimits::DEFAULT)
            .unwrap()
            .record_size,
    )
    .unwrap();
    assert_eq!(
        (p1.ready.receipts().len(), rs),
        (52, 4_032_985),
        "harness: 13 stripes of 4 records, over one page"
    );
    b1_commit(&md, &p1, 0x26, 1)
        .await
        .expect("the 200 MiB part commits over its four leaf pages");
    b1_commit(&md, &p2, 0x26, 2)
        .await
        .expect("the one-stripe final part commits");
    assert_eq!(
        md.rows_of::<ManifestPageBody>().len(),
        1 + 4 + 1,
        "part 1: an Interior root over 4 leaf pages; part 2: one page"
    );
    assert_eq!(md.rows_of::<StripeDescriptorBody>().len(), 14);
    assert_eq!(
        md.rows_of::<RecordDirectoryEntry>().len(),
        14 * 6,
        "52 + 4 data and 26 + 2 parity entries, nothing else"
    );
    b2_assert_part_striped(&bed, &md, &p1, &big, 13).await;
    b2_assert_part_striped(&bed, &md, &p2, &last, 1).await;
    let (receipts, disk) = b2_ratio(&bed, &[&p1, &p2]);
    assert!((1.5..1.6).contains(&receipts), "receipts: {receipts} x");
    assert!(
        (1.5 * 0.99..1.6).contains(&disk),
        "non-zero on disk: {disk} x"
    );
    let len = b1_complete(&md, key, 0x26, &[(1, 0xE1), (2, 0xE2)]).await;
    let whole: Vec<u8> = big.iter().chain(&last).copied().collect();
    assert_eq!(len, whole.len() as u64);
    let object = put_req(len, key);
    let engine = engine(&bed, md);
    reads_back(&bed, &engine, &object, &whole, "the 2-part object").await;
    for lost in [&[][..], &[1, 4]] {
        for (what, edge) in [
            ("stripe 0 / 1", 4 * rs),
            ("leaf 1 / 2", 16 * rs),
            ("leaf 2 / 3", 32 * rs),
            ("leaf 3 / 4", 48 * rs),
            ("part 1 / 2", BIG),
        ] {
            let range = (edge - 4321, edge + 5000);
            let (got, e) = read(
                &engine,
                &object,
                Some(range),
                scopes_without(&bed.pools, lost),
            )
            .await;
            assert!(
                e.is_none() && got == whole[range.0..range.1],
                "across {what}, pools {lost:?} lost: {e:?}"
            );
        }
    }
    for lost in [[0, 1], [2, 5], [3, 4]] {
        let (got, e) = read(&engine, &object, None, scopes_without(&bed.pools, &lost)).await;
        assert!(
            e.is_none() && got == whole,
            "pools {lost:?} lost: {e:?}, {} bytes",
            got.len()
        );
    }
    for lost in [[0, 1, 2], [3, 4, 5]] {
        let (got, e) = read(&engine, &object, None, scopes_without(&bed.pools, &lost)).await;
        refused(&format!("pools {lost:?} lost"), &got, e);
    }
}

/// S4.12b B2 test (2), A3's per-stripe behaviour on a coded part (nv-stx5's). A completed object of part 1, 16 MiB + 1
/// coded as 2 stripes, and part 2, 10 MiB coded as 1 stripe; the GET's store fails every read of the lost records
/// ([`CountingStore`]). DENY: m + 1 = 3 members of part 1's stripe 0 lost (data 0 and 1, parity 0): a GET of the whole
/// object, and one of a range inside that stripe, are refused `IO_INTEGRITY_FAILURE` with 0 bytes released. PRESERVE,
/// with the same three still lost: a range inside part 1's intact stripe 1, one inside part 2, and one across their
/// boundary read back exact, and none of them reads a lost member.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn s412b_b2_deny_m_plus_1_lost_in_one_stripe_of_a_part_refuses_it_and_an_intact_stripe_reads()
{
    let bed = bed("b2-deny");
    let md = Mem::default();
    seed_unversioned_bucket(&md);
    let key: &[u8] = b"b2-deny";
    b1_create(&md, key, 0x22).await;
    let first = ec_plain_body((16 << 20) + 1, 0x0B2B_0003);
    let second = body();
    let p1 = b1_write(&bed, key, &first, true, 0, 0xD3).await;
    let p2 = b1_write(&bed, key, &second, true, 0, 0xD4).await;
    b1_commit(&md, &p1, 0x22, 1).await.expect("part 1 commits");
    b1_commit(&md, &p2, 0x22, 2).await.expect("part 2 commits");
    b2_assert_part_striped(&bed, &md, &p1, &first, 2).await;
    b2_assert_part_striped(&bed, &md, &p2, &second, 1).await;
    let len = b1_complete(&md, key, 0x22, &[(1, 0xD3), (2, 0xD4)]).await;
    let whole: Vec<u8> = first.iter().chain(&second).copied().collect();
    assert_eq!(len, whole.len() as u64);
    let object = put_req(len, key);
    let s0 = &b2_stripes(&p1)[0].1;
    let lost = [s0[0], s0[1], s0[4]];
    let (engine, store) = counting_engine(&bed, md);
    let all = || scopes_without(&bed.pools, &[]);
    // harness: with nothing lost the object reads back whole
    store.take(&[]);
    let (got, e) = read(&engine, &object, None, all()).await;
    assert!(e.is_none() && got == whole, "harness, nothing lost: {e:?}");
    store.take(&lost);
    let rs = ((16usize << 20) + 1).div_ceil(8);
    let (got, e) = read(&engine, &object, None, all()).await;
    refused("whole object, m + 1 of part 1's stripe 0 lost", &got, e);
    let (got, e) = read(&engine, &object, Some((1000, 3 * rs)), all()).await;
    refused("a range inside part 1's stripe 0", &got, e);
    store.settle().await;
    store.take(&lost);
    let lost_set: std::collections::BTreeSet<[u8; 16]> =
        lost.iter().map(|r| *r.as_bytes()).collect();
    for (what, range) in [
        ("inside part 1's stripe 1", (4 * rs + 5, 8 * rs - 9)),
        ("inside part 2", (first.len() + 77, whole.len() - 3)),
        (
            "across the parts' boundary",
            (first.len() - 4096, first.len() + 4096),
        ),
    ] {
        let (got, e) = read(&engine, &object, Some(range), all()).await;
        assert!(
            e.is_none() && got == whole[range.0..range.1],
            "PRESERVE {what}: {e:?}"
        );
        store.settle().await;
        let read = store.take(&lost);
        assert!(
            read.is_disjoint(&lost_set),
            "PRESERVE {what}: a lost member was read: {read:?}"
        );
    }
}

/// S4.12b B2 test (3a), plan review M-2 on multi-stripe parts within one page and over it. DENY (an aborted coded upload
/// publishes nothing and keeps nothing): part 1 coded as 2 stripes within one page (16 MiB + 1: 8 data and 4 parity
/// records) and part 2 as 5 stripes over one page (64 MiB + 1: 20 data records in two leaf pages, 10 parity), both
/// committed by their part commits; then a third 2-stripe part written while the upload is aborted, before its commit.
/// The Abort commits and the late part's commit is refused with none of its rows committed; a Complete of the aborted
/// upload is refused and a GET of the key finds nothing. Then the product reclaimer's passes and CP-017's upload gate:
/// part 2's staged leaves retire through the kind-7 handoff its first leaf committed (the upload is aborted, so nothing
/// names its manifest: 30 rows, every stripe's data and parity, and its five `0x25` rows dropped), and the upload gate
/// retires part 1 (12 rows, both stripes). CP-014's own scan then finds none of the three parts' 54 records on any pool,
/// and all seven `0x25` rows are gone. PRESERVE, in the same passes: a live 4+2 object keeps its six records and its
/// `0x25` row, and reads back exact with two pools lost. Falsification: a reclaim that found only a part's first stripe,
/// or a leaf path that retired only data, would leave parity records and `0x25` rows.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn s412b_b2_aborting_an_upload_with_multi_stripe_and_page_crossing_parts_leaves_no_parity_and_no_descriptor()
 {
    use crate::exec::reclaim::Reclaimer;
    let bed = bed_sized("b2-abort", B2_SEGMENT);
    let md = Mem::default();
    seed_unversioned_bucket(&md);
    let live_body: Vec<u8> = body().iter().rev().copied().collect();
    let (live_req, live) = put_into(&bed, &md, b"b2-live", &live_body, true, 0xF1, 0x51).await;
    let key: &[u8] = b"b2-abort";
    b1_create(&md, key, 0x23).await;
    let small = ec_plain_body((16 << 20) + 1, 0x0B2B_0004);
    let paged = ec_plain_body((64 << 20) + 1, 0x0B2B_0014);
    let committed = b1_write(&bed, key, &small, true, 0, 0xD5).await;
    b1_commit(&md, &committed, 0x23, 1)
        .await
        .expect("the 2-stripe part commits");
    let crossing = b1_write(&bed, key, &paged, true, 0, 0xDA).await;
    assert_eq!(
        crossing.ready.receipts().len(),
        20,
        "harness: 5 stripes over one page"
    );
    b1_commit(&md, &crossing, 0x23, 2)
        .await
        .expect("the 5-stripe part commits over its two leaf pages");
    b2_assert_part_striped(&bed, &md, &committed, &small, 2).await;
    b2_assert_part_striped(&bed, &md, &crossing, &paged, 5).await;
    let late = b1_write(&bed, key, &small, true, 0, 0xD6).await;
    assert_eq!(
        b2_stripes(&late).len(),
        2,
        "harness: the late part is 2 stripes"
    );
    b1_abort(&md, key, 0x23).await;
    let refused_part = b1_commit(&md, &late, 0x23, 3).await;
    assert_eq!(
        refused_part.map(|_| ()).map_err(|e| e.code()),
        Err(err::ERR_CONCEALED_NOT_FOUND),
        "a part committing after the Abort is refused"
    );
    let descriptors = b1_descriptors(&md);
    assert!(
        b2_stripes(&late)
            .iter()
            .all(|(id, _)| !descriptors.contains(id)),
        "the refused part committed no 0x25 row"
    );
    let mut want: Vec<[u8; 16]> = b2_stripes(&committed)
        .iter()
        .chain(&b2_stripes(&crossing))
        .map(|(id, _)| *id)
        .collect();
    want.push(b1_stripe(0xF1));
    want.sort_unstable();
    assert_eq!(
        descriptors, want,
        "harness: the committed parts' seven 0x25 rows and the live object's"
    );
    {
        use nv_stx_object_io::pipeline::multipart::{
            CompleteAudit, CompleteRequest, ListedPart, complete_upload,
        };
        let c = ctx();
        let etags = [b1_etag(0xD5), b1_etag(0xDA)];
        let listed: Vec<ListedPart<'_>> = etags
            .iter()
            .zip(1u32..)
            .map(|(etag, n)| ListedPart {
                part_number: n,
                etag,
                checksum_alg: 0,
                checksum: &[],
            })
            .collect();
        let e = complete_upload(
            &md,
            &CompleteRequest {
                expected_head: None,
                if_none_match_any: false,
                ctx: &c,
                bucket: bucket(),
                key: &ObjectKey::from_wire_bytes(key).unwrap(),
                upload_id: b1_upload(0x23),
                generation: InternalGenerationId::from_bytes(id16(0x75, 0x23)).unwrap(),
                commit_id: CommitId::from_bytes(id16(0x76, 0x23)).unwrap(),
                manifest_id: ManifestId::from_bytes(id16(0x77, 0x23)).unwrap(),
                parts: &listed,
                committed_at_ns: 3,
                placement_generation: 1,
                handoff_event_id: OutboxEventId::from_bytes(id16(0x78, 0x23)).unwrap(),
                committed_event_id: None,
                audit: CompleteAudit {
                    audit_event_id: AuditEventId::from_bytes(id16(0x79, 0x23)).unwrap(),
                    outbox_event_id: OutboxEventId::from_bytes(id16(0x7A, 0x23)).unwrap(),
                },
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
        .map(|_| ())
        .unwrap_err();
        assert_eq!(
            e.code(),
            err::ERR_CONCEALED_NOT_FOUND,
            "an aborted upload completes nothing"
        );
    }
    let before = on_pools(&bed).await;
    b2_each_stripe(&before, &committed, true, "harness: the 2-stripe part");
    b2_each_stripe(&before, &crossing, true, "harness: the page-crossing part");
    b2_each_stripe(&before, &late, true, "harness: the late part");
    kept(&before, &live, "harness: the live 4+2 object");
    let reclaim = Reclaimer::new(Duration::ZERO, crate::stamp::tests::ANY);
    reclaim.note(&ctx(), CAP);
    Box::pin(b1_passes(&bed, &md, &reclaim, 2)).await;
    let flipped = b1_gate(&md, key, 0x23).await;
    assert_eq!(
        flipped,
        Some(12),
        "the upload gate retires part 1's 8 data and 4 parity rows (part 2's 30 retired through its kind-7 handoff)"
    );
    Box::pin(b1_passes(&bed, &md, &reclaim, 3)).await;
    let after = on_pools(&bed).await;
    b2_each_stripe(&after, &committed, false, "the aborted 2-stripe part");
    b2_each_stripe(&after, &crossing, false, "the aborted page-crossing part");
    b2_each_stripe(
        &after,
        &late,
        false,
        "the aborted upload's uncommitted part",
    );
    kept(&after, &live, "the live 4+2 object");
    assert_eq!(
        b1_descriptors(&md),
        vec![b1_stripe(0xF1)],
        "all seven of the aborted parts' 0x25 rows are dropped; the live object's stays"
    );
    let engine = engine(&bed, md);
    let (got, e) = read(
        &engine,
        &put_req(1, key),
        None,
        scopes_without(&bed.pools, &[]),
    )
    .await;
    assert!(
        got.is_empty() && e.is_some(),
        "the aborted upload published nothing"
    );
    reads_back(&bed, &engine, &live_req, &live_body, "the live 4+2 object").await;
    let (got, e) = read(
        &engine,
        &live_req,
        None,
        scopes_without(&bed.pools, &[1, 4]),
    )
    .await;
    assert!(
        e.is_none() && got == live_body,
        "the live object, 2 pools lost: {e:?}"
    );
}

/// S4.12b B2 test (3b), q79 C8a's PartReplaced on a page-crossing coded part. ALLOW: part 1 of an upload is committed as
/// 5 stripes over two leaf pages (64 MiB + 1), then re-uploaded as a one-stripe 10 MiB part (its part commit replaces
/// the row and commits the `PartReplaced` handoff). The product reclaimer's passes consume the handoffs (the replaced
/// part's kind 7 and kind 8; no part row names its manifest): CP-014's own scan finds none of the replaced part's 30
/// records (every stripe's data and parity) on any pool, and its five `0x25` rows are gone. PRESERVE: the replacement's
/// 6 records and its `0x25` row stay, and a live 4+2 object's; after Complete the object is the replacement's bytes,
/// exact with pools 0 and 5 lost.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn s412b_b2_replacing_a_page_crossing_part_reclaims_every_stripes_parity_and_descriptor() {
    use crate::exec::reclaim::Reclaimer;
    let bed = bed_sized("b2-replace", B2_SEGMENT);
    let md = Mem::default();
    seed_unversioned_bucket(&md);
    let live_body: Vec<u8> = body().iter().rev().copied().collect();
    let (live_req, live) = put_into(&bed, &md, b"b2-live", &live_body, true, 0xF2, 0x52).await;
    let key: &[u8] = b"b2-replace";
    b1_create(&md, key, 0x24).await;
    let old_body = ec_plain_body((64 << 20) + 1, 0x0B2B_0005);
    let old = b1_write(&bed, key, &old_body, true, 0, 0xD7).await;
    b1_commit(&md, &old, 0x24, 1)
        .await
        .expect("the 5-stripe part commits over its two leaf pages");
    b2_assert_part_striped(&bed, &md, &old, &old_body, 5).await;
    let new_body = body();
    let new = b1_write(&bed, key, &new_body, true, 0, 0xD8).await;
    b1_commit(&md, &new, 0x24, 1)
        .await
        .expect("the re-upload of part 1 commits");
    let before = on_pools(&bed).await;
    b2_each_stripe(&before, &old, true, "harness: the replaced part");
    b2_each_stripe(&before, &new, true, "harness: the replacement");
    let reclaim = Reclaimer::new(Duration::ZERO, crate::stamp::tests::ANY);
    reclaim.note(&ctx(), CAP);
    Box::pin(b1_passes(&bed, &md, &reclaim, 4)).await;
    let after = on_pools(&bed).await;
    b2_each_stripe(&after, &old, false, "the replaced 5-stripe part");
    b2_each_stripe(&after, &new, true, "the replacement");
    kept(&after, &live, "the live 4+2 object");
    let mut want = vec![b1_stripe(0xF2), b2_stripes(&new)[0].0];
    want.sort_unstable();
    assert_eq!(
        b1_descriptors(&md),
        want,
        "all five of the replaced part's 0x25 rows are dropped; the replacement's and the live object's stay"
    );
    let len = b1_complete(&md, key, 0x24, &[(1, 0xD8)]).await;
    assert_eq!(len, new_body.len() as u64);
    let object = put_req(len, key);
    let engine = engine(&bed, md);
    reads_back(
        &bed,
        &engine,
        &object,
        &new_body,
        "the completed replacement",
    )
    .await;
    let (got, e) = read(&engine, &object, None, scopes_without(&bed.pools, &[0, 5])).await;
    assert!(
        e.is_none() && got == new_body,
        "the replacement, 2 pools lost: {e:?}"
    );
    reads_back(&bed, &engine, &live_req, &live_body, "the live 4+2 object").await;
}

/// S4.12b B2 test (mixed object, nv-stx5's). ALLOW: a completed object of three parts, a small coded part (10 MiB, one
/// 4+2 stripe), a multi-stripe coded part (16 MiB + 1, two 4+2 stripes) and a copied part (5 records of 512 KiB, 3
/// copies on pools 0, 1 and 2, as on a node where only `m + 1` pools take the writes), reads back exact whole, across
/// both part boundaries, and with EVERY pair of the six pools lost. Then it is deleted through the exec DELETE arm's
/// commit and CP-017's upload gate retires all three parts (6 + 12 + 5 = 23 rows: every stripe's data and parity, every
/// copied record), and after the product reclaimer's passes CP-014's own scan finds none of their records on any pool
/// and all three `0x25` rows are gone. PRESERVE: a live 4+2 object keeps its six records and its `0x25` row and reads
/// back.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn s412b_b2_a_mixed_object_of_one_stripe_multi_stripe_and_copied_parts_reads_back_and_deletes_clean()
 {
    use crate::exec::audit_sealer::AuditSealer;
    use crate::exec::reclaim::Reclaimer;
    use nv_stx_object_io::pipeline::delete::DeleteRequest;
    let bed = bed_sized("b2-mixed", M3_SEGMENT);
    let md = Mem::default();
    seed_unversioned_bucket(&md);
    let live_body: Vec<u8> = body().iter().rev().copied().collect();
    let (live_req, live) = put_into(&bed, &md, b"b2-live", &live_body, true, 0xF3, 0x53).await;
    let key: &[u8] = b"b2-mixed";
    b1_create(&md, key, 0x25).await;
    let small_body = body();
    let multi_body = ec_plain_body((16 << 20) + 1, 0x0B2B_0006);
    let copied_body = ec_plain_body(5 << 19, 0x0B2B_0007);
    let small = b1_write(&bed, key, &small_body, true, 0, 0xC1).await;
    let multi = b1_write(&bed, key, &multi_body, true, 0, 0xC2).await;
    let copied = b1_write(&bed, key, &copied_body, false, 1 << 19, 0xC3).await;
    for (p, n) in [(&small, 1), (&multi, 2), (&copied, 3)] {
        b1_commit(&md, p, 0x25, n)
            .await
            .unwrap_or_else(|e| panic!("part {n} commits: {e:?}"));
    }
    b2_assert_part_striped(&bed, &md, &small, &small_body, 1).await;
    b2_assert_part_striped(&bed, &md, &multi, &multi_body, 2).await;
    assert_eq!(copied.records.len(), 5, "harness: 5 copied records");
    on_exactly(
        &on_pools(&bed).await,
        &copied.records,
        &[0, 1, 2],
        "harness: the copied part",
    );
    let len = b1_complete(&md, key, 0x25, &[(1, 0xC1), (2, 0xC2), (3, 0xC3)]).await;
    let whole: Vec<u8> = small_body
        .iter()
        .chain(&multi_body)
        .chain(&copied_body)
        .copied()
        .collect();
    assert_eq!(len, whole.len() as u64);
    let object = put_req(len, key);
    {
        let rows = Mem::default();
        *rows.rows.lock().unwrap() = md.rows.lock().unwrap().clone();
        let engine = engine(&bed, rows);
        reads_back(&bed, &engine, &object, &whole, "the mixed object").await;
        let (b1, b2) = (small_body.len(), small_body.len() + multi_body.len());
        for range in [(b1 - 999, b1 + 999), (b2 - 4096, b2 + 4096)] {
            let (got, e) = read(
                &engine,
                &object,
                Some(range),
                scopes_without(&bed.pools, &[]),
            )
            .await;
            assert!(
                e.is_none() && got == whole[range.0..range.1],
                "across a part boundary {range:?}: {e:?}"
            );
        }
        for a in 0..6 {
            for b in a + 1..6 {
                let (got, e) =
                    read(&engine, &object, None, scopes_without(&bed.pools, &[a, b])).await;
                assert!(
                    e.is_none() && got == whole,
                    "the mixed object, pools {a} and {b} lost: {e:?}"
                );
            }
        }
    }
    let reclaim = Reclaimer::new(Duration::ZERO, crate::stamp::tests::ANY);
    let sealer = AuditSealer::new([1; 16], None, None, crate::stamp::tests::ANY);
    let c = ctx();
    tokio::task::block_in_place(|| {
        super::super::delete_commit(
            &md,
            &tokio::runtime::Handle::current(),
            None,
            &reclaim,
            &sealer,
            CAP,
            &DeleteRequest {
                ctx: &c,
                bucket: bucket(),
                key: &ObjectKey::from_wire_bytes(key).unwrap(),
                generation: InternalGenerationId::from_bytes(id16(0x75, 0x25)).unwrap(),
                commit_id: CommitId::from_bytes(id16(0x65, 0xD9)).unwrap(),
                handoff_event_id: OutboxEventId::from_bytes(id16(0x66, 0xD9)).unwrap(),
                now_ns: 0,
                removed_event_id: None,
                versioning: None,
                marker_generation: None,
                bypass_governance: false,
                withdraw: &[],
                withdraw_ids: &[],
                withdraw_chunks: &[],
                metered: false,
                metering_event_id: None,
            },
        )
    })
    .expect("the DELETE commits");
    Box::pin(b1_passes(&bed, &md, &reclaim, 2)).await;
    let flipped = b1_gate(&md, key, 0x25).await;
    assert_eq!(
        flipped,
        Some(23),
        "every part's records retire: 4 + 2, 8 + 4 and the copied part's 5"
    );
    Box::pin(b1_passes(&bed, &md, &reclaim, 3)).await;
    let after = on_pools(&bed).await;
    b2_each_stripe(
        &after,
        &small,
        false,
        "the deleted object's one-stripe part",
    );
    b2_each_stripe(&after, &multi, false, "the deleted object's 2-stripe part");
    on_exactly(
        &after,
        &copied.records,
        &[],
        "the deleted object's copied part",
    );
    kept(&after, &live, "the live 4+2 object");
    assert_eq!(
        b1_descriptors(&md),
        vec![b1_stripe(0xF3)],
        "all three of the deleted object's 0x25 rows are dropped; the live object's stays"
    );
    let engine = engine(&bed, md);
    reads_back(&bed, &engine, &live_req, &live_body, "the live 4+2 object").await;
    let (got, e) = read(&engine, &object, None, scopes_without(&bed.pools, &[])).await;
    assert!(got.is_empty() && e.is_some(), "the deleted object is gone");
}

/// S4.4 task 5b: one reclaimer pass's rebalance of the context's namespace on `bed`, with a fresh pass budget.
async fn rebalance_pass(
    reclaim: &crate::exec::reclaim::Reclaimer,
    md: &Mem,
    bed: &Bed,
    ns: ([u8; 16], [u8; 16]),
    pairs: &[(StoreScope, StoreScope)],
) -> usize {
    let mut b = reclaim.pass_budget().unwrap();
    reclaim
        .rebalance_namespace(md, &*bed.set, &ctx(), ns, pairs, &mut b, 0)
        .await
}

/// S4.4 task 5b: a rebalance hook whose answers the test sets: the allocations past high-water (with their pool) and
/// each one's destination (allocation, pool).
#[derive(Default)]
struct SetRebalance {
    past: std::sync::Mutex<Vec<([u8; 16], [u8; 16])>>,
    to: std::sync::Mutex<Vec<Destination>>,
    pools: Vec<([u8; 16], [u8; 16])>,
}

/// An allocation and the (allocation, pool) its data moves to.
type Destination = ([u8; 16], ([u8; 16], [u8; 16]));

impl crate::exec::reclaim::Rebalance for SetRebalance {
    fn pool_of(&self, allocation: [u8; 16]) -> Option<[u8; 16]> {
        self.pools
            .iter()
            .find(|(a, _)| *a == allocation)
            .map(|(_, p)| *p)
    }

    fn past_high_water(&self, allocation: [u8; 16], _shed: u64) -> bool {
        let past = self.past.lock().unwrap();
        past.iter().any(|(a, _)| *a == allocation)
    }

    fn destination(
        &self,
        allocation: [u8; 16],
        _ns: ([u8; 16], [u8; 16]),
        _need: u64,
    ) -> Option<([u8; 16], [u8; 16])> {
        let to = self.to.lock().unwrap();
        to.iter().find(|(a, _)| *a == allocation).map(|(_, d)| *d)
    }
}

/// The bed's (allocation, pool) pairs: allocation `[0xA0 + i; 16]` on pool `[0x90 + i; 16]`.
fn bed_allocations(bed: &Bed) -> Vec<([u8; 16], [u8; 16])> {
    bed.pools
        .iter()
        .flat_map(|p| p.allocations.iter().map(|a| (a.id, p.id)))
        .collect()
}

/// The (READ, relocation) scope pairs of the context's namespace on every pool of `bed`, as the reclaimer gets them.
fn bed_pairs(bed: &Bed) -> Vec<(StoreScope, StoreScope)> {
    let c = ctx();
    bed.pools
        .iter()
        .map(|p| {
            (
                super::super::store_scope(&p.allocations, &c, CAP, StoreOps::READ).unwrap(),
                super::super::reclaim_scope(&p.allocations, &c, CAP).unwrap(),
            )
        })
        .collect()
}

/// S4.4 task 5b (WP-D3-04 task 5, rebalance; XO L2 of 17 November 2026), on six real CP-014 pools: a plain object's
/// records on pool 0 move to pool 1, its rows switch, and it reads back exact with pool 0 lost.
/// - DENY (no loss window): a migration whose destination scope cannot write moves nothing: every row still names pool
///   0, and the object still needs it.
/// - ALLOW (durable before release): the rebalance moves the segment; pool 1's copies serve the object with pool 0 lost,
///   while pool 0's source copy still reads at its old locator (the sweep releases it only after the grace).
/// - DENY (no ping-pong): with pool 1 now past high-water and pool 0 its destination, nothing moves back within the
///   window (the reverse of the move just made).
/// - ALLOW: once the window has passed, pool 1's records move back to pool 0 and the object reads with pool 1 lost.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn s44_5b_a_rebalance_moves_a_segment_durably_and_never_back_within_the_window() {
    use crate::exec::reclaim::Reclaimer;
    use nv_stx_encoded_store::store::{EncodedStore, ReadRequest};
    use nv_stx_metadata::authority::MetadataScope;
    use nv_stx_object_io::pipeline::reclaim::{apply_migration, plan_migration};

    let bed = bed("s44-5b");
    let body = body();
    let (md, req) = put(&bed, b"s44-5b", &body, false).await;
    let snapshot = |md: &Mem| {
        let copy = Mem::default();
        *copy.rows.lock().unwrap() = md.rows.lock().unwrap().clone();
        engine(&bed, copy)
    };
    let c = ctx();
    let s = c.scope();
    let ns = (*s.tenant.as_bytes(), *s.namespace.as_bytes());
    let pairs = bed_pairs(&bed);
    let (p0, p1, a0, a1) = (bed.pools[0].id, bed.pools[1].id, [0xA0; 16], [0xA1; 16]);
    let (_, e) = read(&snapshot(&md), &req, None, scopes_without(&bed.pools, &[0])).await;
    assert!(e.is_some(), "harness: the object has records on pool 0");
    let deadline =
        || nv_stx_errors::Deadline::after(std::time::Instant::now(), Duration::from_secs(60));
    let scope = MetadataScope::for_maintenance(&c, deadline());
    let seg = plan_migration(&md, &*bed.set, &scope, &pairs[0].0, |_| false, 0)
        .await
        .unwrap()
        .expect("harness: pool 0 holds a whole-live segment of the object");
    // DENY (no loss window): the destination refuses the write, nothing is switched or lost
    let mut mint = || Ok(nv_stx_types::id::CommitId::from_bytes([0x5B; 16]).unwrap());
    let n = apply_migration(
        &md,
        &*bed.set,
        &scope,
        &pairs[0].0,
        &pairs[1].0,
        &seg,
        &mut mint,
        0,
    )
    .await
    .unwrap();
    assert_eq!(n, 0, "a READ-only destination scope writes nothing");
    let (_, e) = read(&snapshot(&md), &req, None, scopes_without(&bed.pools, &[0])).await;
    assert!(e.is_some(), "every row still names pool 0");
    reads_exact(&snapshot(&md), &req, &body, &bed.pools, &[]).await;
    // ALLOW (durable before release): the rebalance moves the segment to pool 1
    let reclaim = Reclaimer::new(Duration::ZERO, crate::stamp::tests::ANY);
    let hook = Arc::new(SetRebalance {
        pools: bed_allocations(&bed),
        ..SetRebalance::default()
    });
    *hook.past.lock().unwrap() = vec![(a0, p0)];
    *hook.to.lock().unwrap() = vec![(a0, (a1, p1)), (a1, (a0, p0))];
    assert!(reclaim.set_rebalance(hook.clone(), u64::MAX));
    let moved = rebalance_pass(&reclaim, &md, &bed, ns, &pairs).await;
    assert_eq!(moved, seg.live.len(), "pool 0's whole-live segment moved");
    reads_exact(&snapshot(&md), &req, &body, &bed.pools, &[0]).await;
    let first = &seg.live[0];
    let mut buf = vec![0u8; usize::try_from(first.locator.span_len).unwrap()];
    let source = bed
        .set
        .read_record(
            &pairs[0].0,
            ReadRequest {
                record_id: first.record_id,
                security_domain: first.security_domain,
                locator: first.locator,
                range: None,
            },
            &mut buf,
        )
        .await;
    assert!(
        source.is_ok(),
        "the source copy is untouched until the sweep: {:?}",
        source.err()
    );
    // DENY (no ping-pong): pool 1 past high-water, pool 0 its destination: nothing moves back within the window
    *hook.past.lock().unwrap() = vec![(a1, p1)];
    assert!(reclaim.moves_back(&p1, &p0, std::time::Instant::now()));
    assert!(
        !reclaim.moves_back(&p0, &p1, std::time::Instant::now()),
        "only the reverse is blocked"
    );
    assert_eq!(
        rebalance_pass(&reclaim, &md, &bed, ns, &pairs).await,
        0,
        "no move back against the one just made"
    );
    reads_exact(&snapshot(&md), &req, &body, &bed.pools, &[0]).await;
    // ALLOW: once the window has passed, pool 1 may move to pool 0
    reclaim.age_moves(reclaim.rebalance_window() + Duration::from_secs(1));
    assert!(
        rebalance_pass(&reclaim, &md, &bed, ns, &pairs).await > 0,
        "after the window the pool past high-water sheds"
    );
    reads_exact(&snapshot(&md), &req, &body, &bed.pools, &[1]).await;
}

/// S4.4 task 5b: a source pool `over` bytes past high-water, as a capacity reading that counts its shed bytes as free.
struct OverBy {
    source: ([u8; 16], [u8; 16]),
    to: ([u8; 16], [u8; 16]),
    over: u64,
    pools: Vec<([u8; 16], [u8; 16])>,
}

impl crate::exec::reclaim::Rebalance for OverBy {
    fn pool_of(&self, allocation: [u8; 16]) -> Option<[u8; 16]> {
        self.pools
            .iter()
            .find(|(a, _)| *a == allocation)
            .map(|(_, p)| *p)
    }

    fn past_high_water(&self, allocation: [u8; 16], shed: u64) -> bool {
        allocation == self.source.0 && shed < self.over
    }

    fn destination(
        &self,
        allocation: [u8; 16],
        _ns: ([u8; 16], [u8; 16]),
        _need: u64,
    ) -> Option<([u8; 16], [u8; 16])> {
        (allocation == self.source.0).then_some(self.to)
    }
}

/// S4.4 task 5b (XO MAJOR of 17 November 2026): a pool well past high-water is brought back below it within a bounded
/// number of passes, each pass moving as many whole-live segments as the per-pass byte budget (`[rebalance]
/// bytes_per_pass`) allows, and no more than it must. Pool 0 holds six plain objects (segments rolled past 3 MiB) and
/// is two segments' bytes past high-water; the budget takes one and a half segments a pass. Every pass moves within
/// the budget, at least two passes move (the budget binds, the source is not capped at one segment), the moved bytes
/// (counted as shed until the sweep) end at or past the excess, the next pass moves nothing, and pool 0 still holds a
/// segment (nothing beyond the excess is moved). The objects read back exact.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn s44_5b_a_pool_well_past_high_water_is_back_below_it_within_bounded_passes() {
    use crate::exec::reclaim::Reclaimer;
    use nv_stx_metadata::authority::MetadataScope;
    use nv_stx_object_io::pipeline::reclaim::plan_migration;

    let bed = bed_sized("s44-5b-drain", M3_SEGMENT);
    let md = Mem::default();
    seed_unversioned_bucket(&md);
    let body = body();
    let plain = &body[..M3_PLAIN];
    let mut reqs = Vec::new();
    for k in 0..6u8 {
        let key = [b'd', b'0' + k];
        reqs.push(
            put_into(&bed, &md, &key, plain, false, 0xD0 + k, 0x50 + k)
                .await
                .0,
        );
    }
    let c = ctx();
    let s = c.scope();
    let ns = (*s.tenant.as_bytes(), *s.namespace.as_bytes());
    let pairs = bed_pairs(&bed);
    // the bytes of pool 0's next whole-live segment, if any
    async fn probe(md: &Mem, bed: &Bed, read: &StoreScope) -> Option<u64> {
        let deadline =
            nv_stx_errors::Deadline::after(std::time::Instant::now(), Duration::from_secs(60));
        let scope = MetadataScope::for_maintenance(&ctx(), deadline);
        plan_migration(md, &*bed.set, &scope, read, |_| false, 0)
            .await
            .unwrap()
            .map(|c| c.live_bytes)
    }
    let seg = probe(&md, &bed, &pairs[0].0)
        .await
        .expect("harness: pool 0 holds whole-live segments");
    let over = 2 * seg;
    let per_pass = seg + seg / 2;
    let reclaim = Reclaimer::new(Duration::ZERO, crate::stamp::tests::ANY);
    let hook = Arc::new(OverBy {
        source: ([0xA0; 16], bed.pools[0].id),
        to: ([0xA1; 16], bed.pools[1].id),
        over,
        pools: bed_allocations(&bed),
    });
    assert!(reclaim.set_rebalance(hook.clone(), per_pass));
    let (mut passes, mut total) = (Vec::new(), 0u64);
    for _ in 0..6 {
        let mut b = reclaim.pass_budget().unwrap();
        reclaim
            .rebalance_namespace(&md, &*bed.set, &c, ns, &pairs, &mut b, 0)
            .await;
        assert!(
            b.moved <= per_pass,
            "a pass moved {} > its budget {per_pass}",
            b.moved
        );
        passes.push(b.moved);
        total += b.moved;
        if b.moved == 0 {
            break;
        }
    }
    let moving = passes.iter().filter(|&&m| m > 0).count();
    assert!(
        moving >= 2,
        "the budget binds, the source is not capped: {passes:?}"
    );
    assert!(
        passes.len() <= 4,
        "back below high-water within bounded passes: {passes:?}"
    );
    assert_eq!(passes.last(), Some(&0), "{passes:?}");
    assert!(total >= over, "the excess is shed: {total} < {over}");
    assert!(
        total < over + seg,
        "nothing beyond the excess moves: {total}"
    );
    assert!(
        probe(&md, &bed, &pairs[0].0).await.is_some(),
        "pool 0 keeps what it need not shed"
    );
    for (k, req) in reqs.iter().enumerate() {
        let copy = Mem::default();
        *copy.rows.lock().unwrap() = md.rows.lock().unwrap().clone();
        let (got, e) = read(
            &engine(&bed, copy),
            req,
            None,
            scopes_without(&bed.pools, &[]),
        )
        .await;
        assert!(e.is_none() && got == plain, "object {k} reads back: {e:?}");
    }
}
