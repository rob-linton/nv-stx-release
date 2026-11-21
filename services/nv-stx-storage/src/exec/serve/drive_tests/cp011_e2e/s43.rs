//! S4.3 slices (a)+(b): the key-rewrap step end to end against the real KMS bed ([`super::start_bed`]), over real
//! CP-014 pools and the metadata double, through the step the SCC handler runs (`crate::cp011::rewrap_step`: the census
//! scan, the per-version kernel context, `rewrap_object`, the rescan). The kernel inputs are minted as the product's
//! are (`mint_retire_census_grant`, `mint_rewrap_context`), from the same live view the scrub tests use.
//!
//! - ALLOW: repeated steps (at most 8 versions each) reach `complete`; each record gets exactly one `0x26` row; not one
//!   pool byte changes; once version 1 is retired every object reads back whole. A repeated step is a no-op.
//! - Race (the SEAM-17/18 owner's addendum (a)): two steps at once rewrap each version exactly once; their `rewrapped`
//!   counts sum to the number of versions.
//! - DENY: namespace B's step naming namespace A's key is refused as an unknown key (concealed), before any work, and
//!   writes nothing in A; a target that is not the key's current Active version is `ERR_REVISION_CONFLICT`, and the
//!   KMS's own `RewrapEnvelopes` refuses a target that is not later (no row written).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use nv_stx_cp_014_xfs_store::store::XfsStore;
use nv_stx_errors::{NvStxError, err};
use nv_stx_kms_client::KeyProviderHandle;
use nv_stx_kms_client::pool::{KeyDomain, KeyRef, KeyVersion, envelope_key_ref};
use nv_stx_kms_client::provider::KeyPurpose;
use nv_stx_object_io::pipeline::engine::{EngineLimits, GetRequest, VersionSelector};
use nv_stx_object_io::pipeline::get::{GetEngine, ReadScopes, SnapshotSource};
use nv_stx_types::context::{RequestContext, RetireCensusGrant};
use nv_stx_types::id::{BucketId, CommitId, KeyId, NamespaceId};
use nv_stx_types::principal::PrincipalHome;
use nv_stx_types::scope::NamespaceScope;

use super::super::{CAP, PoolData, Root, SegIds, Snap, Snaps, read_scopes, write_scopes};
use super::{
    Bed, Fixture, drain, encrypted_ctx, opening_engine, pool_sha256, put_publish, sealed_pool,
    start_bed,
};
use crate::cp011::Cp011Sealer;
use crate::cp011::rewrap_step::{StepHost, check_step, rewrap_step};
use crate::drives::{DriveConfig, DriveSet};
use crate::exec::audit_sealer::run_tests::{Mem, scrub_live};
use crate::scc_metadata::key_rewrap::StepAnswer;

/// The census source over the double's committed rows as they are now (each snapshot copies them at open).
struct Live(Arc<Mem>);

impl SnapshotSource for Live {
    type Snap<'a> = Snap;
    fn open_snapshot<'a>(
        &'a self,
        scope: &'a nv_stx_metadata::authority::MetadataScope,
    ) -> impl Future<Output = Result<Snap, NvStxError>> + Send + 'a {
        let snap =
            nv_stx_metadata::authority::snapshot_scope(scope, None, Instant::now()).map(|scope| {
                Snap {
                    scope,
                    rows: self.0.rows.lock().unwrap().clone(),
                    probe: None,
                }
            });
        std::future::ready(snap)
    }
}

/// The step's kernel inputs for namespace `scope`, minted from the scrub tests' live view of `base`'s instance.
struct Host<'a> {
    base: Arc<RequestContext>,
    scope: NamespaceScope,
    pools: &'a [PoolData],
    commits: AtomicU64,
}

impl Host<'_> {
    fn principal(&self) -> nv_stx_types::principal::PrincipalContext {
        let mut p = *self.base.principal();
        p.home = PrincipalHome::Tenant(self.scope.tenant);
        p
    }
}

impl StepHost for Host<'_> {
    async fn census_grant(&self) -> Result<RetireCensusGrant, NvStxError> {
        let (local, live) = scrub_live(&self.base, self.scope, &[]);
        nv_stx_kernel::authority::mint_retire_census_grant(
            &live,
            &local,
            self.scope,
            nv_stx_errors::Deadline::after(Instant::now(), Duration::from_secs(30)),
        )
        .map_err(|_| NvStxError::builder(err::ERR_CONCEALED_NOT_FOUND).build())
    }

    async fn context(&self, bucket: BucketId) -> Result<Arc<RequestContext>, NvStxError> {
        let ours = self.base.bucket().filter(|b| b.bucket == bucket).cloned();
        let (local, live) = scrub_live(&self.base, self.scope, ours.as_slice());
        nv_stx_kernel::authority::mint_rewrap_context(
            &live,
            &local,
            self.scope,
            bucket,
            self.principal(),
            nv_stx_types::id::RequestId::from_bytes([0x5E; 16]).unwrap(),
            nv_stx_errors::Deadline::after(Instant::now(), Duration::from_secs(30)),
        )
        .map_err(|_| NvStxError::builder(err::ERR_CONCEALED_NOT_FOUND).build())
    }

    fn read_scopes(&self, ctx: &RequestContext) -> Result<ReadScopes, NvStxError> {
        read_scopes(self.pools, ctx, CAP)
            .ok_or_else(|| NvStxError::builder(err::ERR_NOT_AVAILABLE).build())
    }

    fn commit_id(&self) -> Result<CommitId, NvStxError> {
        let n = self.commits.fetch_add(1, Ordering::SeqCst) + 1;
        let mut b = [0xD7; 16];
        b[8..].copy_from_slice(&n.to_be_bytes());
        Ok(CommitId::from_bytes(b).unwrap())
    }
}

/// One bed with objects sealed under key version 1.
struct Setup {
    bed: Bed,
    f: Fixture,
    ctx: Arc<RequestContext>,
    root: Root,
    set: Arc<DriveSet<XfsStore>>,
    pools: Vec<PoolData>,
    md: Arc<Mem>,
    /// Each object's key and body.
    objects: Vec<(Vec<u8>, Vec<u8>)>,
}

/// Object `i`: one record (100,000 B) unless `big`, then three (2 records + 777 B at 256 KiB).
async fn setup(tag: &str, objects: usize, big: bool) -> Setup {
    const RECORD: u64 = 256 << 10;
    let (bed, f) = start_bed(tag);
    let ctx = encrypted_ctx(&f, f.bep);
    let ids = Arc::new(SegIds(AtomicU64::new(0)));
    let (pool_id, alloc) = ([0x95; 16], [0xA5; 16]);
    let (root, store, allocation) = sealed_pool(&f.scope, pool_id, alloc, &ids, tag);
    let set = Arc::new(DriveSet::new(vec![store], DriveConfig::GENERIC).unwrap());
    let pools = vec![PoolData {
        id: pool_id,
        allocations: vec![allocation],
        placement: None,
    }];
    set.bind_allocation(alloc, pool_id).unwrap();
    let home = write_scopes(&pools, &ctx, CAP).unwrap()[0].1.clone();
    let limits = EngineLimits {
        record_size: RECORD,
        ..EngineLimits::DEFAULT
    };
    let md = Arc::new(Mem::default());
    let mut out = Vec::new();
    for i in 0..objects {
        let len = if big && i == 0 {
            (2 * RECORD + 777) as usize
        } else {
            100_000
        };
        let body: Vec<u8> = (0..len).map(|j| (j % 239) as u8 ^ i as u8).collect();
        let key = format!("s43-{i:02}").into_bytes();
        let n = u8::try_from(i).unwrap();
        let sealer = Cp011Sealer::new(f.keys.clone(), &ctx, 3).unwrap();
        put_publish(
            &set,
            home.clone(),
            &ctx,
            &md,
            &key,
            &body,
            &limits,
            Box::new(sealer),
            n,
        )
        .await;
        out.push((key, body));
    }
    Setup {
        bed,
        f,
        ctx,
        root,
        set,
        pools,
        md,
        objects: out,
    }
}

impl Setup {
    /// The census source over this setup's double.
    fn live(&self) -> Live {
        Live(Arc::clone(&self.md))
    }

    fn host(&self, scope: NamespaceScope) -> Host<'_> {
        Host {
            base: Arc::clone(&self.ctx),
            scope,
            pools: &self.pools,
            commits: AtomicU64::new(0),
        }
    }

    fn get(&self, key: &[u8]) -> GetRequest {
        GetRequest {
            bucket: super::super::bucket(),
            key: nv_stx_types::name::ObjectKey::from_wire_bytes(key).unwrap(),
            version: VersionSelector::Current,
            range: None.into(),
        }
    }

    /// The key lineage every object was sealed under (read from the first object's records).
    async fn key_id(&self, keys: &KeyProviderHandle) -> KeyId {
        let domain = KeyDomain::new(
            self.f.scope,
            Some(self.f.security_domain),
            KeyPurpose::ObjectRecord,
        )
        .unwrap();
        let sealed = opening_engine(&self.md, &self.set, keys)
            .sealed_records(
                &self.ctx,
                &self.get(&self.objects[0].0),
                read_scopes(&self.pools, &self.ctx, CAP).unwrap(),
                &*self.set,
            )
            .await
            .unwrap();
        let (_, key_ref) =
            envelope_key_ref(domain, &sealed[0].key_context, &sealed[0].wrapped_dek_value).unwrap();
        *KeyRef::from_bytes(&key_ref).unwrap().key_id()
    }

    /// One step of namespace `scope` with a fresh read engine (the double's rows as committed now).
    async fn step(
        &self,
        host: &Host<'_>,
        keys: &KeyProviderHandle,
        key_id: &KeyId,
        to: u64,
    ) -> Result<StepAnswer, NvStxError> {
        let engine = opening_engine(&self.md, &self.set, keys);
        rewrap_step(
            host,
            &self.live(),
            keys,
            &engine,
            &*self.md,
            &*self.set,
            key_id,
            KeyVersion::new(to).unwrap(),
        )
        .await
    }

    /// The SupersedingEnvelope `0x26` rows of the bed's namespace.
    fn rows_0x26(&self) -> usize {
        let mut prefix = nv_stx_metadata::key::ScopeHeader::namespace(
            self.f.scope.tenant.as_bytes(),
            self.f.scope.namespace.as_bytes(),
        )
        .unwrap()
        .as_bytes()
        .to_vec();
        prefix.push(0x26);
        self.md
            .rows
            .lock()
            .unwrap()
            .keys()
            .filter(|k| k.starts_with(&prefix))
            .count()
    }

    /// Every object reads back whole through the engine with storage's opener on `keys`.
    async fn all_read_back(&self, keys: &KeyProviderHandle, when: &str) {
        let e = opening_engine(&self.md, &self.set, keys);
        for (key, body) in &self.objects {
            let scopes = read_scopes(&self.pools, &self.ctx, CAP).unwrap();
            let (bytes, failure) = drain(&e, &self.ctx, &self.get(key), scopes).await;
            assert!(
                failure.is_none() && bytes == *body,
                "{when}: {key:?}: {failure:?}, {} bytes",
                bytes.len()
            );
        }
    }
}

fn records(s: &Setup) -> u64 {
    s.objects
        .iter()
        .map(|(_, b)| (b.len() as u64).div_ceil(256 << 10))
        .sum()
}

/// ALLOW (condition 12; SEAM-04 CT-PF-45; SEAM-15 INV-KEY-32): eleven object versions (thirteen records) sealed under
/// version 1, the key rotated: the first step rewraps at most 8 versions and reports the rest outstanding, the second
/// completes, the third is a no-op; each record has exactly one `0x26` row; not one pool byte changed; once version 1
/// is retired every object reads back whole.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cp011_e2e_s43_route_step_rewraps_the_namespace_then_retire_keeps_reads() {
    let mut s = setup("s43-steps", 11, true).await;
    let total = records(&s);
    assert_eq!(total, 13);
    s.bed.command("rotate");
    let keys = s.bed.keys();
    let key_id = s.key_id(&keys).await;
    let before = pool_sha256(&s.root.0);
    let host = s.host(s.f.scope);
    check_step(
        &host,
        &s.live(),
        &keys,
        &key_id,
        KeyVersion::new(2).unwrap(),
    )
    .await
    .unwrap();
    let one = s.step(&host, &keys, &key_id, 2).await.unwrap();
    assert!(one.refused.is_empty(), "{one:?}");
    assert!(one.rewrapped >= 8 && one.rewrapped < total, "{one:?}");
    assert_eq!(one.outstanding, total - one.rewrapped, "{one:?}");
    assert!(!one.complete());
    let two = s.step(&host, &keys, &key_id, 2).await.unwrap();
    assert_eq!(one.rewrapped + two.rewrapped, total, "{two:?}");
    assert!(two.complete() && two.outstanding == 0, "{two:?}");
    let three = s.step(&host, &keys, &key_id, 2).await.unwrap();
    assert_eq!(
        three,
        StepAnswer::default(),
        "a step after complete is a no-op"
    );
    assert_eq!(s.rows_0x26() as u64, total, "one 0x26 row per record");
    // CT-PF-45: metadata only
    assert_eq!(pool_sha256(&s.root.0), before, "the pool's bytes changed");
    s.bed.command("retire 1");
    let keys = s.bed.keys();
    s.all_read_back(&keys, "after the retirement").await;
}

/// A repeated step (condition 8): after the step that completed, the next one rewrites nothing, writes no row, changes
/// no byte and answers `{rewrapped: 0, refused: {}, outstanding: 0, complete: true}`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cp011_e2e_s43_a_repeated_step_is_a_no_op() {
    let mut s = setup("s43-noop", 2, false).await;
    s.bed.command("rotate");
    let keys = s.bed.keys();
    let key_id = s.key_id(&keys).await;
    let host = s.host(s.f.scope);
    let first = s.step(&host, &keys, &key_id, 2).await.unwrap();
    assert_eq!((first.rewrapped, first.outstanding), (2, 0), "{first:?}");
    assert!(first.complete());
    let (rows, bytes) = (s.rows_0x26(), pool_sha256(&s.root.0));
    let again = s.step(&host, &keys, &key_id, 2).await.unwrap();
    assert_eq!(again, StepAnswer::default());
    assert!(again.complete());
    assert_eq!((s.rows_0x26(), pool_sha256(&s.root.0)), (rows, bytes));
}

/// The SEAM-17/18 owner's addendum (a), condition 6: two steps of the same key at once, each over its own read engine
/// taken before either wrote, rewrap each version exactly once: one `0x26` row per version, and the two answers'
/// `rewrapped` sum to the number of versions (a lost conflict is skipped, never counted rewrapped or refused).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cp011_e2e_s43_two_steps_at_once_rewrap_each_version_once() {
    const VERSIONS: u64 = 6;
    let mut s = setup("s43-race", VERSIONS as usize, false).await;
    s.bed.command("rotate");
    let keys = s.bed.keys();
    let key_id = s.key_id(&keys).await;
    let (ha, hb) = (s.host(s.f.scope), s.host(s.f.scope));
    let (ea, eb) = (
        opening_engine(&s.md, &s.set, &keys),
        opening_engine(&s.md, &s.set, &keys),
    );
    let rt = tokio::runtime::Handle::current();
    let to = KeyVersion::new(2).unwrap();
    let barrier = std::sync::Barrier::new(2);
    let (md, set, census) = (&*s.md, &*s.set, s.live());
    let run = |host: &Host<'_>, engine: &GetEngine<Snaps>| {
        barrier.wait();
        rt.block_on(rewrap_step(
            host, &census, &keys, engine, md, set, &key_id, to,
        ))
    };
    let (a, b) = std::thread::scope(|t| {
        let (run, ha, hb, ea, eb) = (&run, &ha, &hb, &ea, &eb);
        let a = t.spawn(move || run(ha, ea));
        let b = t.spawn(move || run(hb, eb));
        (a.join().unwrap(), b.join().unwrap())
    });
    let (a, b) = (a.unwrap(), b.unwrap());
    assert!(a.refused.is_empty() && b.refused.is_empty(), "{a:?} {b:?}");
    assert_eq!(a.rewrapped + b.rewrapped, VERSIONS, "{a:?} {b:?}");
    assert_eq!(s.rows_0x26() as u64, VERSIONS, "one 0x26 row per version");
    let after = s.step(&ha, &keys, &key_id, 2).await.unwrap();
    assert_eq!(after, StepAnswer::default());
    s.all_read_back(&keys, "after the race").await;
}

/// DENY (conditions 2, 3 and 12): namespace B's step naming namespace A's key finds no lineage of it in B and is
/// refused `ERR_CONCEALED_NOT_FOUND` (an unknown key's answer) by the check and by the step, before any work; nothing
/// is written in A. PRESERVE: A's own step then rewraps A's records.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cp011_e2e_s43_step_never_touches_another_namespace() {
    let mut s = setup("s43-other-ns", 2, false).await;
    s.bed.command("rotate");
    let keys = s.bed.keys();
    let key_id = s.key_id(&keys).await;
    let b = NamespaceScope {
        tenant: s.f.scope.tenant,
        namespace: NamespaceId::from_bytes([0xB7; 16]).unwrap(),
    };
    let hb = s.host(b);
    let v2 = KeyVersion::new(2).unwrap();
    let e = check_step(&hb, &s.live(), &keys, &key_id, v2)
        .await
        .unwrap_err();
    assert_eq!(e.code(), err::ERR_CONCEALED_NOT_FOUND);
    let e = s.step(&hb, &keys, &key_id, 2).await.unwrap_err();
    assert_eq!(e.code(), err::ERR_CONCEALED_NOT_FOUND);
    assert_eq!(s.rows_0x26(), 0, "B's step wrote a row in A");
    // an unknown key in A is refused the same way
    let unknown = KeyId::from_bytes([0x3C; 16]).unwrap();
    let ha = s.host(s.f.scope);
    let e = check_step(&ha, &s.live(), &keys, &unknown, v2)
        .await
        .unwrap_err();
    assert_eq!(e.code(), err::ERR_CONCEALED_NOT_FOUND);
    // PRESERVE: A's own step
    let a = s.step(&ha, &keys, &key_id, 2).await.unwrap();
    assert_eq!((a.rewrapped, a.outstanding), (2, 0), "{a:?}");
}

/// DENY (condition 4): before the rotation the key's Active version is 1, so a target of 2 is `ERR_REVISION_CONFLICT`
/// (412, never a 500); after it, targets 1 (not later, `DecryptOnly`) and 3 (no such version) are refused the same way
/// and 2 passes. The KMS re-checks too: once the records are under 2, `rewrap_object` asked for version 1 writes
/// nothing (the KMS refuses a target that is not later).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cp011_e2e_s43_a_target_that_is_not_the_active_version_is_refused() {
    let mut s = setup("s43-target", 1, false).await;
    let key_id = s.key_id(&s.f.keys).await;
    assert_eq!(
        check(&s, &s.f.keys, &key_id, 2).await.unwrap_err().code(),
        err::ERR_REVISION_CONFLICT
    );
    check(&s, &s.f.keys, &key_id, 1).await.unwrap();
    s.bed.command("rotate");
    let keys = s.bed.keys();
    for to in [1, 3] {
        assert_eq!(
            check(&s, &keys, &key_id, to).await.unwrap_err().code(),
            err::ERR_REVISION_CONFLICT,
            "target {to}"
        );
    }
    check(&s, &keys, &key_id, 2).await.unwrap();
    let host = s.host(s.f.scope);
    let done = s.step(&host, &keys, &key_id, 2).await.unwrap();
    assert_eq!(done.rewrapped, 1);
    let rows = s.rows_0x26();
    // the KMS's own check: back to version 1 is refused, nothing written
    let ctx = host.context(super::super::bucket()).await.unwrap();
    let back = crate::cp011::rewrap_object(
        &keys,
        &opening_engine(&s.md, &s.set, &keys),
        &*s.md,
        &*s.set,
        &ctx,
        &GetRequest {
            version: VersionSelector::Current,
            ..s.get(&s.objects[0].0)
        },
        read_scopes(&s.pools, &ctx, CAP).unwrap(),
        KeyVersion::new(1).unwrap(),
        || host.commit_id(),
    )
    .await;
    match back {
        Ok(o) => assert_eq!((o.written, o.refused), (0, 1), "{o:?}"),
        Err(e) => assert_ne!(e.code(), err::ERR_INTERNAL),
    }
    assert_eq!(s.rows_0x26(), rows, "a row was written under version 1");
}

/// The pre-admit check of the bed's namespace for target `to`.
async fn check(
    s: &Setup,
    keys: &KeyProviderHandle,
    key_id: &KeyId,
    to: u64,
) -> Result<(), NvStxError> {
    check_step(
        &s.host(s.f.scope),
        &s.live(),
        keys,
        key_id,
        KeyVersion::new(to).unwrap(),
    )
    .await
}
