//! S4.18 T4-3d d1b: the PRODUCT restore read path ([`restore_read`], `ProductStages::read_object` with the live-view
//! read as its future; [`requester_current`], `ProductStages::requester_current`'s body) over CP-019's in-memory
//! backup-read world (`test_doubles::backup_read`: namespace A of the tenant holds the Destination `DEST` and the policy
//! naming the repository, namespace B its own `DEST_B`), a real tokio runtime, a fake exec repository read that blocks
//! on that runtime itself as `ExecRepositoryRead` does (so a read inside the authorization's `block_on` panics), and the
//! kernel's real grant, owner check, decision acceptance and backup read mint. nv-stx7's Q-6 (this is authz;
//! CT-BAK-20):
//!
//! - ALLOW: a listed part of more than the management route's 256 KiB and at most 960 KiB is staged through the
//!   kernel's `BeginStage` → `StageMetadata` → `CompleteStage`, every object read through the product path at
//!   `PART_READ_MAX`, under a context naming the restore's requester.
//! - DENY, each an `Err` with no object read and nothing failed (never `Ok(None)`, which fails the restore as
//!   integrity): a part of another namespace's repository (the record naming B's Destination under A, or a lease of B
//!   naming A's); an absent or revoked RestoreStage grant (no live namespace; this instance's admission revoked); a
//!   requester revoked or moved mid-restore (its Principal row suspended, or at another state generation: the stage
//!   stops at its next read, and goes on once it is back); a requester other than the record's; development off. The
//!   cap: a caller asking more is read at `PART_READ_MAX`, and an object over it is `ERR_LIMIT_EXCEEDED`.
//! - (nv-stx7's ruling, review MED-1) DENY: the requester suspended after the part read and the first staged batch;
//!   the next `StageMetadata` is refused by the per-batch re-check, with no repository re-read and no further row
//!   staged, and the restore stays `Staging` with its one batch, which an abort discards (`discard_pending`, T4-3a).
//! - (review HIGH) The read runs after the authorization's `block_on`, on the calling thread.
//! - A key not in the manifest and a size or SHA-256 mismatch are the kernel's (`super`).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use nv_stx_backup::destination::DestinationProfile;
use nv_stx_cp_019_tikv_metadata::test_doubles::backup_read::{
    BUCKET_NAME, DEST, DEST_B, OTHER, OWNER, PSG, fixture, ns_a, ns_b, principal_row,
    repository as repository_id, store,
};
use nv_stx_cp_019_tikv_metadata::test_doubles::{LbAdapterFixture, MemPolicyStore};
use nv_stx_kernel::authority::{LiveAuthority, LiveNamespace, LocalService};
use nv_stx_metadata::records::cluster_session::{PRINCIPAL_ACTIVE, PRINCIPAL_SUSPENDED};
use nv_stx_types::context::{AdmissionRef, BucketContext, RequestContext, StorageFormatVersion};
use nv_stx_types::id::{BucketId, EgressGrantId, RequestId};
use nv_stx_types::name::{BucketName, ObjectKey};
use nv_stx_types::topology::ServiceInstanceRef;

use super::*;
use crate::recovery_methods::stage::product::{requester_current, restore_read, resume_authorize};
use crate::scc_metadata::repository_get::{Deps, RepositoryRead};

/// The loopback Destination's key prefix.
const PREFIX: &str = "backups/a";
/// The management route's bound (`nv_stx_mgmt_api::dispatch::REPOSITORY_GET_MAX_REPLY_BYTES`), untouched.
const ROUTE_MAX: usize = nv_stx_mgmt_api::dispatch::REPOSITORY_GET_MAX_REPLY_BYTES;
/// Rows of the one big part: 12,000 rows of 73 bytes, about 855 KiB (asserted between the two caps).
const BIG_ROWS: usize = 12_000;

fn profile() -> Vec<u8> {
    nv_stx_backup::destination_codec::encode(&DestinationProfile::development_loopback_v1(
        EgressGrantId::from_bytes([0x49; 16]).unwrap(),
        BucketName::new(BUCKET_NAME).unwrap(),
        PREFIX,
    ))
}

fn local() -> LocalService {
    use nv_stx_types::generation::AdmissionGeneration;
    use nv_stx_types::id::{AdmissionId, NodeId};
    use nv_stx_types::topology::ServiceRole;
    let issuer = ServiceInstanceRef {
        node: NodeId::from_bytes([0x1E; 16]).unwrap(),
        role: ServiceRole::Storage,
    };
    LocalService {
        issuer,
        admission: AdmissionRef {
            admission: AdmissionId::from_bytes([0x1F; 16]).unwrap(),
            generation: AdmissionGeneration::new(2).unwrap(),
            service: issuer,
        },
    }
}

/// The live view the RestoreStage grant is minted on: this instance's admission (`None`: revoked) and the namespaces
/// live and `Active` in it.
#[derive(Clone)]
struct Live {
    local: LocalService,
    admission: Option<AdmissionRef>,
    namespaces: Vec<NamespaceScope>,
}

impl LiveAuthority for Live {
    fn admission(&self, service: &ServiceInstanceRef) -> Option<AdmissionRef> {
        (*service == self.local.issuer)
            .then_some(self.admission)
            .flatten()
    }
    fn namespace(&self, scope: &NamespaceScope) -> Option<LiveNamespace> {
        use nv_stx_types::generation::{NamespaceEpoch, PolicyGeneration, ProfileVersion};
        use nv_stx_types::id::NamespaceProfileId;
        use nv_stx_types::profile::{NamespaceProfileRef, TrustClass};
        self.namespaces.contains(scope).then(|| LiveNamespace {
            profile: NamespaceProfileRef {
                profile_id: NamespaceProfileId::from_bytes([0x91; 16]).unwrap(),
                profile_version: ProfileVersion::new(1).unwrap(),
                trust_class: TrustClass::TrustedInfrastructure,
            },
            policy_generation: PolicyGeneration::new(4).unwrap(),
            storage_format: StorageFormatVersion(1),
            namespace_epoch: NamespaceEpoch::new(1).unwrap(),
        })
    }
    fn endpoint(
        &self,
        _: &NamespaceScope,
        _: nv_stx_types::id::EndpointId,
    ) -> Option<nv_stx_types::generation::EndpointGeneration> {
        None
    }
    fn bucket(&self, _: &NamespaceScope, _: BucketId) -> Option<BucketContext> {
        None
    }
}

/// A fake exec repository read over the repository's objects by repository-relative key (the loopback root stripped),
/// refusing an object over `max` from its length, as the real one does; it records what it was asked.
struct Fake {
    objects: HashMap<String, Vec<u8>>,
    asked: Mutex<Vec<(String, usize)>>,
}

impl RepositoryRead for Fake {
    fn read(
        &self,
        ctx: Arc<RequestContext>,
        bucket: BucketId,
        key: ObjectKey,
        max: usize,
    ) -> Result<Vec<u8>, ErrorCode> {
        // the kernel's context for exactly this bucket, naming the restore's requester (audit attributes the read to it)
        assert_eq!(ctx.bucket().map(|b| b.bucket), Some(bucket));
        assert_eq!(ctx.principal().principal.as_bytes(), &[OWNER; 16]);
        let full = String::from_utf8(key.as_bytes().to_vec()).unwrap();
        let root = format!("{PREFIX}/nvstx-bak/v1/{}/", repository_id());
        let rel = full
            .strip_prefix(&root)
            .expect("a key under the restore's own repository root")
            .to_owned();
        self.asked.lock().unwrap().push((rel.clone(), max));
        let b = self
            .objects
            .get(&rel)
            .cloned()
            .ok_or(nv_stx_errors::io::IO_NOT_FOUND)?;
        if b.len() > max {
            return Err(err::ERR_LIMIT_EXCEEDED);
        }
        Ok(b)
    }
}

/// The exec read's shape (`ExecRepositoryRead::read`): it blocks on the runtime itself, so it panics when called inside
/// a `block_on` of that runtime.
struct Blocking {
    rt: tokio::runtime::Handle,
    fake: Fake,
}

impl RepositoryRead for Blocking {
    fn read(
        &self,
        ctx: Arc<RequestContext>,
        bucket: BucketId,
        key: ObjectKey,
        max: usize,
    ) -> Result<Vec<u8>, ErrorCode> {
        self.rt
            .block_on(async { self.fake.read(ctx, bucket, key, max) })
    }
}

/// The backup-read world, the live view, a real runtime and the blocking fake read the product path reads through.
struct World {
    rt: tokio::runtime::Runtime,
    store: Mutex<MemPolicyStore>,
    fx: Mutex<LbAdapterFixture>,
    live: Mutex<Live>,
    development: bool,
    reader: Blocking,
}

/// The restore row of [`record`]'s restore in A, as CP-019 stores it (`Planned`, requested by the root): what the
/// owner's read of the restore finds.
fn put_restore(m: &mut MemPolicyStore) {
    use nv_stx_metadata::authority::{NamespaceKey as _, RestoreRecordKey};
    use nv_stx_metadata::records::restore::{
        RestoreDependenciesBody, RestoreSelectorBody, SCOPE_NAMESPACE, SELECTOR_LATEST,
        TARGET_REPLACE,
    };
    let k = RestoreRecordKey { restore: rd() }
        .encode_in(&ns_a())
        .unwrap();
    let r = RestoreRecord {
        restore_id: RD.to_vec(),
        policy_id: vec![0xB1; 16],
        dest_id: DEST.to_vec(),
        repository_id: REPO.to_vec(),
        selector: Some(RestoreSelectorBody {
            kind: SELECTOR_LATEST,
            requested_seq: 0,
        }),
        resolved_seq: 1,
        target_mode: TARGET_REPLACE,
        scope: SCOPE_NAMESPACE,
        trust_anchor_spki: vec![0x30; 91],
        trust_anchor_sha256: vec![0xA5; 32],
        checkpoint_id: vec![0xC1; 16],
        manifest_digest: vec![0xD9; 32],
        base_seq: 1,
        plan_digest: vec![0x9D; 32],
        state: RestoreRecordState::Planned as i32,
        dependencies: Some(RestoreDependenciesBody::default()),
        requested_by: vec![OWNER; 16],
        ..RestoreRecord::default()
    };
    let v = nv_stx_cp_019_tikv_metadata::record_value::encode_owned(&ns_a(), &k, &r).unwrap();
    m.insert(k, v);
}

impl World {
    fn new(objects: HashMap<String, Vec<u8>>) -> Self {
        let l = local();
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let mut m = store(profile(), profile());
        put_restore(&mut m);
        Self {
            reader: Blocking {
                rt: rt.handle().clone(),
                fake: Fake {
                    objects,
                    asked: Mutex::new(Vec::new()),
                },
            },
            rt,
            store: Mutex::new(m),
            fx: Mutex::new(fixture(None, true)),
            live: Mutex::new(Live {
                local: l,
                admission: Some(l.admission),
                namespaces: vec![ns_a(), ns_b()],
            }),
            development: true,
        }
    }

    /// The product read of `key` for `lease`'s restore of `record`, asking `max`, from this (non-runtime) thread as the
    /// session thread calls it: the live view a future on the runtime, the read through the blocking fake.
    fn read(
        &self,
        lease: &StageLease,
        record: &RestoreRecord,
        key: &str,
        max: usize,
    ) -> Result<Option<Vec<u8>>, ErrorCode> {
        let store = self.store.lock().unwrap();
        let fx = self.fx.lock().unwrap();
        let fx: &LbAdapterFixture = &fx;
        let live = self.live.lock().unwrap().clone();
        let deps = Deps {
            store: &*store,
            stand_ins: &fx,
            providers: None,
            local: &live.local,
            admission: live.admission,
            development: self.development,
        };
        restore_read(
            self.rt.handle(),
            async { Ok::<_, ErrorCode>(live.clone()) },
            &deps,
            &self.reader,
            lease,
            record,
            key,
            max,
            RequestId::from_bytes([0x41; 16]).unwrap(),
        )
    }

    /// The product requester re-check for `lease`'s restore of `record`, on the runtime as the product port runs it.
    fn requester_current(
        &self,
        lease: &StageLease,
        record: &RestoreRecord,
    ) -> Result<(), ErrorCode> {
        let store = self.store.lock().unwrap();
        let fx = self.fx.lock().unwrap();
        let fx: &LbAdapterFixture = &fx;
        self.rt
            .block_on(requester_current(&*store, &fx, lease, record))
    }

    /// (T4-3f-2b commit C) The product resume's authorization of `record`'s restore in `ns`, on the runtime as the
    /// product port runs it: the guard read, the kernel's resume mint, the live request's grant and policy.
    fn resume(
        &self,
        ns: NamespaceScope,
        restore: RestoreId,
        record: &RestoreRecord,
        pending: Arc<std::sync::atomic::AtomicBool>,
    ) -> Result<StageRequester, ErrorCode> {
        let store = self.store.lock().unwrap();
        let fx = self.fx.lock().unwrap();
        let fx: &LbAdapterFixture = &fx;
        let live = self.live.lock().unwrap().clone();
        let deps = Deps {
            store: &*store,
            stand_ins: &fx,
            providers: None,
            local: &live.local,
            admission: live.admission,
            development: self.development,
        };
        self.rt.block_on(resume_authorize(
            &deps,
            async { Ok::<_, ErrorCode>(live.clone()) },
            ClusterId::from_bytes(CLUSTER).unwrap(),
            ns,
            restore,
            record,
            pending,
            RequestId::from_bytes([0x42; 16]).unwrap(),
        ))
    }

    fn asked(&self) -> Vec<(String, usize)> {
        self.reader.fake.asked.lock().unwrap().clone()
    }

    fn snapshots(&self) -> usize {
        self.store.lock().unwrap().snapshots()
    }

    fn principal(&self, state: u32, generation: u64) {
        principal_row(&mut self.store.lock().unwrap(), OWNER, state, generation);
    }
}

/// The restore's requester: the tenant's root at its session's verified state generation.
fn owner() -> StageRequester {
    requester_of(OWNER, PSG)
}

/// A lease of `rd()` in `scope` at generation 1 for `who`, as the kernel's start records it.
fn lease(scope: NamespaceScope, who: StageRequester) -> StageLease {
    let s = OpenStages::default();
    s.kernel_started(scope, rd(), NonZeroU64::new(1).unwrap(), who);
    s.get(&rd()).unwrap()
}

/// A restore of A's repository through A's Destination, requested by the root.
fn record() -> RestoreRecord {
    RestoreRecord {
        restore_id: RD.to_vec(),
        requested_by: vec![OWNER; 16],
        dest_id: DEST.to_vec(),
        repository_id: REPO.to_vec(),
        ..RestoreRecord::default()
    }
}

fn descriptor_world() -> World {
    let mut objects = HashMap::new();
    objects.insert(verify::DESCRIPTOR_KEY.to_owned(), b"NXBK".to_vec());
    World::new(objects)
}

/// The product port: the scripted CP-019 and ring, and the product read path over [`World`].
struct ProductPort {
    script: Arc<Script>,
    world: World,
}

impl StagePort for ProductPort {
    fn cluster(&self) -> Option<ClusterId> {
        self.script.cluster()
    }
    fn ring(&self) -> &dyn TokenRootRing {
        StagePort::ring(&self.script)
    }
    fn record(&self, lease: &StageLease) -> Result<Option<RestoreRecord>, ErrorCode> {
        StagePort::record(&self.script, lease)
    }
    fn read_object(
        &self,
        lease: &StageLease,
        record: &RestoreRecord,
        key: &str,
        max: usize,
    ) -> Result<Option<Vec<u8>>, ErrorCode> {
        self.world.read(lease, record, key, max)
    }
    fn requester_current(
        &self,
        lease: &StageLease,
        record: &RestoreRecord,
    ) -> Result<(), ErrorCode> {
        self.world.requester_current(lease, record)
    }
    fn stage(
        &self,
        lease: &StageLease,
        fence: &StageFence,
        index: u32,
        frames: &[u8],
        fills: &[RecordFill],
    ) -> Result<StageWritten, ErrorCode> {
        self.script.stage(lease, fence, index, frames, fills)
    }
    fn live_records(
        &self,
        lease: &StageLease,
        keys: &[RecordDirectoryKey],
    ) -> Result<Vec<Option<RecordDirectoryEntry>>, ErrorCode> {
        self.script.live_records(lease, keys)
    }
    fn renew_record_lease(&self, record_lease: StagingLeaseId) {
        self.script.renew_record_lease(record_lease);
    }
    fn restore_records(
        &self,
        lease: &StageLease,
        record_lease: StagingLeaseId,
        records: &[RestoredRecord<'_>],
    ) -> Result<Vec<RestoredCopy>, ErrorCode> {
        self.script.restore_records(lease, record_lease, records)
    }
    fn complete(
        &self,
        lease: &StageLease,
        fence: &StageFence,
        report: &CompleteReport,
    ) -> Result<StageWritten, ErrorCode> {
        self.script.complete(lease, fence, report)
    }
    fn verify(&self, lease: &StageLease, fence: &StageFence) -> Result<Verification, ErrorCode> {
        self.script.verify(lease, fence)
    }
    fn fail(
        &self,
        lease: &StageLease,
        fence: &StageFence,
        code: ErrorCode,
        step: FailStep,
    ) -> Result<(), ErrorCode> {
        self.script.fail(lease, fence, code, step)
    }
    fn staged_records(&self, lease: &StageLease) -> Result<Vec<RecordDirectoryEntry>, ErrorCode> {
        self.script.staged_records(lease)
    }
    fn read_restored(
        &self,
        lease: &StageLease,
        row: &RecordDirectoryEntry,
    ) -> Result<Vec<u8>, ErrorCode> {
        self.script.read_restored(lease, row)
    }
    fn node(&self) -> Option<[u8; 16]> {
        self.script.node()
    }
    fn restart_namespaces(&self) -> Vec<NamespaceScope> {
        self.script.restart_namespaces()
    }
    fn open_staging(&self, scope: NamespaceScope) -> Result<Option<RestoreRecord>, ErrorCode> {
        self.script.open_staging(scope)
    }
    fn resume(
        &self,
        scope: NamespaceScope,
        restore: RestoreId,
        record: &RestoreRecord,
        pending: Arc<std::sync::atomic::AtomicBool>,
    ) -> Result<StageRequester, ErrorCode> {
        *self.script.rec.resumes.lock().unwrap() += 1;
        self.world.resume(scope, restore, record, pending)
    }
    fn fail_at_restart(
        &self,
        scope: NamespaceScope,
        fence: &StageFence,
        why: RestartFail,
    ) -> Result<(), ErrorCode> {
        self.script.fail_at_restart(scope, fence, why)
    }
}

/// (T4-3f-2b commit C) A storage restart: the open stages (every lease and its requester), the re-drive backoffs and
/// the restart sightings are gone; CP-019, the repository and the guard world stay. The restart pass is on.
fn restart(p: &mut Product) {
    p.methods.stages = Arc::new(OpenStages::default());
    p.methods.redrive = Mutex::default();
    p.methods.restart = Mutex::default();
    *p.script.rec.restart_on.lock().unwrap() = true;
}

/// The kernel's stage methods over [`ProductPort`].
struct Product {
    script: Arc<Script>,
    methods: StageMethods<ProductPort>,
    adm: SessionAdmission,
}

/// [`env`]'s restore of `rows`, requested by the root through A's Destination, served by the product read path; the
/// kernel's start recorded the lease for the root.
fn product(rows: &[usize]) -> Product {
    assert_eq!(home(), ns_a());
    assert_eq!(REPO, *repository_id().as_bytes());
    let e = env(rows);
    {
        let mut r = e.script.record.lock().unwrap();
        r.requested_by = vec![OWNER; 16];
        r.dest_id = DEST.to_vec();
    }
    let world = World::new(e.script.objects.lock().unwrap().clone());
    let stages = Arc::new(OpenStages::default());
    stages.kernel_started(home(), rd(), NonZeroU64::new(1).unwrap(), owner());
    let methods = StageMethods {
        port: ProductPort {
            script: Arc::clone(&e.script),
            world,
        },
        clock: e.methods.clock.clone(),
        stages,
        redrive: Mutex::default(),
        restart: Mutex::default(),
        foreign: Mutex::default(),
    };
    Product {
        script: e.script,
        methods,
        adm: e.adm,
    }
}

fn p_call(p: &Product, method: u16, body: Vec<u8>) -> Result<Vec<u8>, ErrorCode> {
    p.methods
        .handle(&p.adm, method, &body)
        .expect("a stage method")
}

fn p_begin(p: &Product) -> Result<StageTicket, ErrorCode> {
    let body = BeginStageRequest {
        restore_id: RD.to_vec(),
        stage_generation: 1,
    }
    .encode_to_vec();
    p_call(p, BEGIN_STAGE, body).map(|b| StageTicket::decode(b.as_slice()).unwrap())
}

fn p_stage(p: &Product, t: &StageTicket, batch: u32, part: u32) -> Result<StageAck, ErrorCode> {
    let body = StageMetadataRequest {
        restore_id: RD.to_vec(),
        handle: t.handle.clone(),
        batch_index: batch,
        part,
    }
    .encode_to_vec();
    p_call(p, STAGE_METADATA, body).map(|b| StageAck::decode(b.as_slice()).unwrap())
}

fn p_complete(p: &Product, t: &StageTicket) -> Result<StageCompleted, ErrorCode> {
    let report = progress(&cursor_of(&p.script.record.lock().unwrap()).unwrap());
    let body = CompleteStageRequest {
        restore_id: RD.to_vec(),
        handle: t.handle.clone(),
        report: Some(report),
    }
    .encode_to_vec();
    p_call(p, COMPLETE_STAGE, body).map(|b| StageCompleted::decode(b.as_slice()).unwrap())
}

fn p_asked(p: &Product) -> Vec<(String, usize)> {
    p.methods.port.world.asked()
}

fn p_staged(p: &Product) -> Vec<u32> {
    p.script.staged.lock().unwrap().clone()
}

/// nv-stx7's Q-6 ALLOW (CT-BAK-20): a listed part over the management route's 256 KiB and within 960 KiB is read
/// through the product path at the restore read path's own cap and staged batch by batch to `Staged`; the seal,
/// manifest and descriptor are read the same way, each object once.
#[test]
fn ct_bak_20_t43d1b_allow_a_listed_part_of_up_to_960_kib_is_staged_through_the_product_read_path() {
    let p = product(&[BIG_ROWS]);
    let part_key = verify::snapshot_part_key(SEQ, &ck(), 0);
    let size = p.script.objects.lock().unwrap()[&part_key].len();
    assert!(
        size > ROUTE_MAX && size <= PART_READ_MAX,
        "the part is {size} bytes"
    );
    let t = p_begin(&p).unwrap();
    assert_eq!(t.parts.len(), 1);
    let (mut batch, mut part, mut acks) = (0, 0, 0);
    loop {
        let a = p_stage(&p, &t, batch, part).unwrap();
        acks += 1;
        if a.done {
            break;
        }
        (batch, part) = (a.next_batch_index, a.next_part);
    }
    assert!(acks > 1, "{acks} batches");
    assert_eq!(p_staged(&p), (0..acks).collect::<Vec<u32>>());
    let c = p_complete(&p, &t).unwrap();
    // d2: the completion commits Staged, then the verify moves it to Verified
    assert_eq!(c.state, RestoreRecordState::Verified as u32);
    assert!(p.script.fails.lock().unwrap().is_empty());
    assert_eq!(
        p_asked(&p),
        vec![
            (verify::seal_key(SEQ), PART_READ_MAX),
            (verify::manifest_key(SEQ, &ck()), PART_READ_MAX),
            (verify::DESCRIPTOR_KEY.to_owned(), PART_READ_MAX),
            (part_key, PART_READ_MAX),
        ]
    );
}

/// nv-stx7's Q-6 DENY: a part of another namespace's repository. The restore of A naming B's Destination, and a lease of
/// B naming A's, are each the concealed answer the repository read gives, with no object read; the control (A's own)
/// reads. Through the kernel the refusal is answered, never read as a missing object: no staging failure, no handle,
/// the restore still staging.
#[test]
fn t43d1b_deny_a_part_of_another_namespaces_repository() {
    let w = descriptor_world();
    let key = verify::DESCRIPTOR_KEY;
    let mut foreign = record();
    foreign.dest_id = DEST_B.to_vec();
    assert_eq!(
        w.read(&lease(ns_a(), owner()), &foreign, key, PART_READ_MAX),
        Err(err::ERR_CONCEALED_NOT_FOUND)
    );
    assert_eq!(
        w.read(&lease(ns_b(), owner()), &record(), key, PART_READ_MAX),
        Err(err::ERR_CONCEALED_NOT_FOUND)
    );
    assert!(w.asked().is_empty());
    // ALLOW, the same world: A's own repository through A's Destination
    assert_eq!(
        w.read(&lease(ns_a(), owner()), &record(), key, PART_READ_MAX),
        Ok(Some(b"NXBK".to_vec()))
    );
    assert_eq!(w.asked().len(), 1);
    let p = product(&[10]);
    p.script.record.lock().unwrap().dest_id = DEST_B.to_vec();
    assert_eq!(p_begin(&p), Err(err::ERR_CONCEALED_NOT_FOUND));
    assert!(p_asked(&p).is_empty());
    assert!(p.script.fails.lock().unwrap().is_empty());
    assert_eq!(
        p.script.record.lock().unwrap().state(),
        RestoreRecordState::Staging
    );
}

/// nv-stx7's Q-6 DENY: an absent or revoked RestoreStage grant. With the namespace not live (absent, or no longer
/// `Active`) or this instance's admission revoked, the kernel mints no grant and the read is concealed before any
/// CP-019 snapshot or object read; development off too. ALLOW: the same world with the grant reads.
#[test]
fn t43d1b_deny_an_absent_or_revoked_restore_stage_grant() {
    let mut w = descriptor_world();
    let key = verify::DESCRIPTOR_KEY;
    let l = lease(ns_a(), owner());
    w.live.lock().unwrap().namespaces = vec![ns_b()];
    assert_eq!(
        w.read(&l, &record(), key, PART_READ_MAX),
        Err(err::ERR_CONCEALED_NOT_FOUND)
    );
    w.live.lock().unwrap().namespaces = vec![ns_a(), ns_b()];
    w.live.lock().unwrap().admission = None;
    assert_eq!(
        w.read(&l, &record(), key, PART_READ_MAX),
        Err(err::ERR_CONCEALED_NOT_FOUND)
    );
    let admitted = local().admission;
    w.live.lock().unwrap().admission = Some(admitted);
    w.development = false;
    assert_eq!(
        w.read(&l, &record(), key, PART_READ_MAX),
        Err(err::ERR_CONCEALED_NOT_FOUND)
    );
    assert_eq!(w.snapshots(), 0);
    assert!(w.asked().is_empty());
    // ALLOW
    w.development = true;
    assert_eq!(
        w.read(&l, &record(), key, PART_READ_MAX),
        Ok(Some(b"NXBK".to_vec()))
    );
}

/// nv-stx7's Q-6 DENY: the read authorizes as the record's requester only. A lease whose requester is not the record's
/// `requested_by` (another member of the tenant) is refused before any snapshot; a requester revoked (suspended) or
/// moved to another state generation is concealed by the owner check, with no object read. ALLOW: back at its
/// verified generation, the root reads.
#[test]
fn t43d1b_deny_a_revoked_or_other_requester() {
    let w = descriptor_world();
    let key = verify::DESCRIPTOR_KEY;
    assert_eq!(
        w.read(
            &lease(ns_a(), requester_of(OTHER, PSG)),
            &record(),
            key,
            PART_READ_MAX
        ),
        Err(err::ERR_CONCEALED_NOT_FOUND)
    );
    assert_eq!(w.snapshots(), 0);
    let l = lease(ns_a(), owner());
    w.principal(PRINCIPAL_SUSPENDED, PSG);
    assert_eq!(
        w.read(&l, &record(), key, PART_READ_MAX),
        Err(err::ERR_CONCEALED_NOT_FOUND)
    );
    w.principal(PRINCIPAL_ACTIVE, PSG + 1);
    assert_eq!(
        w.read(&l, &record(), key, PART_READ_MAX),
        Err(err::ERR_CONCEALED_NOT_FOUND)
    );
    assert!(w.asked().is_empty());
    // ALLOW
    w.principal(PRINCIPAL_ACTIVE, PSG);
    assert_eq!(
        w.read(&l, &record(), key, PART_READ_MAX),
        Ok(Some(b"NXBK".to_vec()))
    );
}

/// (nv-stx7's ruling, review MED-1: each batch is a revalidation boundary) DENY: the part is read and its first batch
/// staged; the root is suspended; the next `StageMetadata` of the SAME cached part is refused by the requester re-check,
/// with no repository re-read and no further row staged, nothing failed. The restore stays `Staging` with its one
/// staged batch, which an abort discards (`discard_pending`; T4-3a's `s418_t43a_abort_runs_the_discard_and_frees_the_slot`
/// and CP-019's `ct_bak_46_abort_discards_only_its_own_rows_in_bounded_steps`). A moved state generation is refused the
/// same way. ALLOW (control): back at its verified generation the same handle stages the rest.
#[test]
fn t43d1b_deny_a_requester_revoked_after_the_first_batch_stops_the_next_one() {
    // 600 rows: batches 0-2 of the one part
    let p = product(&[600]);
    let t = p_begin(&p).unwrap();
    p_stage(&p, &t, 0, 0).unwrap();
    let reads = p_asked(&p);
    assert_eq!(reads.len(), 4, "seal, manifest, descriptor, the part");
    let rows = p.script.record.lock().unwrap().staged_rows;
    p.methods.port.world.principal(PRINCIPAL_SUSPENDED, PSG);
    assert_eq!(p_stage(&p, &t, 1, 0), Err(err::ERR_CONCEALED_NOT_FOUND));
    p.methods.port.world.principal(PRINCIPAL_ACTIVE, PSG + 1);
    assert_eq!(p_stage(&p, &t, 1, 0), Err(err::ERR_CONCEALED_NOT_FOUND));
    assert_eq!(p_staged(&p), vec![0]);
    assert_eq!(p_asked(&p), reads, "no repository re-read");
    assert!(p.script.fails.lock().unwrap().is_empty());
    {
        let r = p.script.record.lock().unwrap();
        assert_eq!(r.state(), RestoreRecordState::Staging);
        assert_eq!((r.staged_batches, r.staged_rows), (1, rows));
    }
    // ALLOW
    p.methods.port.world.principal(PRINCIPAL_ACTIVE, PSG);
    p_stage(&p, &t, 1, 0).unwrap();
    assert!(p_stage(&p, &t, 2, 0).unwrap().done);
    assert_eq!(p_asked(&p), reads);
}

/// (Review HIGH) The product read runs after the authorization's `block_on`, on the calling thread: through a reader that
/// blocks on the same runtime itself (as `ExecRepositoryRead` does) the read answers its bytes. The reader is a real
/// detector: called inside a `block_on` of that runtime, it panics (checked last, so the runtime is not reused).
#[test]
fn t43d1b_the_read_runs_outside_the_authorizations_block_on() {
    let w = descriptor_world();
    assert_eq!(
        w.read(
            &lease(ns_a(), owner()),
            &record(),
            verify::DESCRIPTOR_KEY,
            PART_READ_MAX
        ),
        Ok(Some(b"NXBK".to_vec()))
    );
    assert_eq!(w.asked().len(), 1);
    let nested = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        w.rt.block_on(async { w.reader.rt.block_on(async {}) });
    }));
    assert!(nested.is_err(), "a nested block_on of the runtime panics");
}

/// nv-stx7's Q-6: a revocation mid-restore stops the stage. Part 0 is staged; the root is suspended; the next part's
/// batch is refused (its re-check, before any read), nothing more is staged and nothing fails (the restore still
/// staging). Back to Active, the same handle stages part 1 and completes.
#[test]
fn t43d1b_deny_a_revocation_mid_restore_stops_the_stage_at_its_next_read() {
    let p = product(&[300, 10]);
    let t = p_begin(&p).unwrap();
    p_stage(&p, &t, 0, 0).unwrap();
    p_stage(&p, &t, 1, 0).unwrap();
    p.methods.port.world.principal(PRINCIPAL_SUSPENDED, PSG);
    assert_eq!(p_stage(&p, &t, 2, 1), Err(err::ERR_CONCEALED_NOT_FOUND));
    assert_eq!(p_staged(&p), vec![0, 1]);
    assert!(p.script.fails.lock().unwrap().is_empty());
    assert_eq!(
        p.script.record.lock().unwrap().state(),
        RestoreRecordState::Staging
    );
    // PRESERVE
    p.methods.port.world.principal(PRINCIPAL_ACTIVE, PSG);
    assert!(p_stage(&p, &t, 2, 1).unwrap().done);
    let c = p_complete(&p, &t).unwrap();
    // d2: the completion commits Staged, then the verify moves it to Verified
    assert_eq!(c.state, RestoreRecordState::Verified as u32);
}

/// The restore read path's own cap, in the product port: a caller asking more than 960 KiB is read at `PART_READ_MAX`
/// (never its own figure, never the route's 256 KiB), and an object over the cap is `ERR_LIMIT_EXCEEDED`, never bytes
/// and never a missing object.
#[test]
fn t43d1b_the_product_port_enforces_its_own_960_kib_cap() {
    let mut objects = HashMap::new();
    objects.insert("big".to_owned(), vec![0x42; PART_READ_MAX + 1]);
    objects.insert("fits".to_owned(), vec![0x42; PART_READ_MAX]);
    let w = World::new(objects);
    let l = lease(ns_a(), owner());
    assert_eq!(
        w.read(&l, &record(), "fits", 4 * PART_READ_MAX)
            .unwrap()
            .map(|b| b.len()),
        Some(PART_READ_MAX)
    );
    assert_eq!(
        w.read(&l, &record(), "big", 4 * PART_READ_MAX),
        Err(err::ERR_LIMIT_EXCEEDED)
    );
    assert_eq!(w.read(&l, &record(), "absent", PART_READ_MAX), Ok(None));
    assert_eq!(
        w.asked(),
        vec![
            ("fits".to_owned(), PART_READ_MAX),
            ("big".to_owned(), PART_READ_MAX),
            ("absent".to_owned(), PART_READ_MAX),
        ]
    );
}

/// (S4.18 T4-3f-2b commit C; nv-stx7's Q-S14-2 (1)-(4), operator q134) CT-BAK-20 ALLOW through the product guard: a
/// restart mid-Staging (batch 0 of 3 staged) drops every lease and requester; the restart pass reads the open restore,
/// reads the root at its current generations, mints the kernel's resume context and authorizes the seal's read as a
/// live request would, with no repository read; it dispatches the restore again at its generation, and the session's
/// fresh `BeginStage` resumes at the cursor as the record's requester (the context's principal, op 0x7F06) and stages
/// to Verified with no operator step. Exactly one `bak.restore.resumed` row (cause 1, state 4) rides with the first
/// resumed batch.
#[test]
fn ct_bak_20_t43f2b_c_a_restart_mid_staging_resumes_to_verified_as_the_requester() {
    let mut p = product(&[600]);
    let t = p_begin(&p).unwrap();
    p_stage(&p, &t, 0, 0).unwrap();
    let before = p_asked(&p).len();
    restart(&mut p);
    let starts = Starts::default();
    let run = p.methods.redrive_pass(Some(&starts));
    assert_eq!((run.redispatched, run.failed, run.retried), (1, 0, 0));
    assert_eq!(dispatched(&starts), vec![(RD.to_vec(), 1)]);
    assert_eq!(
        p_asked(&p).len(),
        before,
        "the resume's guard reads no repository object"
    );
    {
        let l = p.methods.stages.get(&rd()).unwrap();
        assert_eq!(l.requester.principal.principal.as_bytes(), &[OWNER; 16]);
        assert_eq!(l.requester.state_generation, PSG);
        let ctx = l
            .requester
            .resumed
            .as_ref()
            .unwrap()
            .context
            .as_ref()
            .unwrap();
        assert_eq!(ctx.restore(), rd());
        assert_eq!(
            ctx.context().operation(),
            nv_stx_kernel::authority::op::RESTORE_RESUME
        );
    }
    let t2 = p_begin(&p).unwrap();
    p_stage(&p, &t2, 1, 0).unwrap();
    assert!(p_stage(&p, &t2, 2, 0).unwrap().done);
    assert_eq!(p_staged(&p), vec![0, 1, 2], "batch 0 is not staged again");
    p_complete(&p, &t2).unwrap();
    assert_eq!(
        p.script.record.lock().unwrap().state(),
        RestoreRecordState::Verified
    );
    assert_eq!(*p.script.rec.resumed_rows.lock().unwrap(), vec![4]);
    assert!(p.script.fails.lock().unwrap().is_empty());
    assert!(p.script.rec.restart_fails.lock().unwrap().is_empty());
}

/// (S4.18 T4-3f-2b commit C; nv-stx7's Q-S14-2 (2)) CT-BAK-20 DENY through the product guard: the requester was
/// suspended, or its Principal row deleted, while storage was down. The restart pass's guard read refuses it at its
/// current generation; the restore is failed closed (Failed, the discard and reservation release owed by CP-019's
/// fail), nothing is dispatched or staged, no repository object is read and no resumed row is written.
#[test]
fn ct_bak_20_t43f2b_c_deny_a_requester_revoked_while_storage_was_down_fails_the_restore() {
    for deleted in [false, true] {
        let mut p = product(&[600]);
        let t = p_begin(&p).unwrap();
        p_stage(&p, &t, 0, 0).unwrap();
        let reads = p_asked(&p);
        restart(&mut p);
        if deleted {
            p.methods.port.world.store.lock().unwrap().remove(
                &nv_stx_cp_019_tikv_metadata::test_doubles::backup_read::principal_key(OWNER),
            );
        } else {
            p.methods.port.world.principal(PRINCIPAL_SUSPENDED, PSG);
        }
        let starts = Starts::default();
        let run = p.methods.redrive_pass(Some(&starts));
        assert_eq!((run.failed, run.redispatched), (1, 0), "deleted {deleted}");
        assert!(dispatched(&starts).is_empty());
        assert_eq!(
            p.script.record.lock().unwrap().state(),
            RestoreRecordState::Failed
        );
        assert_eq!(
            *p.script.rec.restart_fails.lock().unwrap(),
            vec![RestartFail::Refused(err::ERR_CONCEALED_NOT_FOUND)]
        );
        assert_eq!(p_staged(&p), vec![0], "nothing staged after the restart");
        assert_eq!(p_asked(&p), reads, "no repository read");
        assert!(p.script.rec.resumed_rows.lock().unwrap().is_empty());
        assert!(p.methods.stages.get(&rd()).is_none());
        // nothing more to drive
        assert_eq!(p.methods.redrive_pass(Some(&starts)), RedriveRun::default());
    }
}

/// (S4.18 T4-3f-2b commit C; nv-stx7's Q-S14-2 (1), (2)) CT-BAK-20 DENY through the product guard: a restore whose
/// requester holds no grant to it (another member of the tenant, not its root, so never the bucket owner's decision),
/// and a restore whose namespace's RestoreStage grant is gone from the live view: failed closed, nothing dispatched,
/// staged or read.
#[test]
fn ct_bak_20_t43f2b_c_deny_a_principal_without_the_restore_stage_grant_fails_the_restore() {
    for case in ["other requester", "grant gone"] {
        let mut p = product(&[600]);
        restart(&mut p);
        if case == "other requester" {
            p.script.record.lock().unwrap().requested_by = vec![OTHER; 16];
        } else {
            p.methods.port.world.live.lock().unwrap().namespaces = vec![ns_b()];
        }
        let starts = Starts::default();
        let run = p.methods.redrive_pass(Some(&starts));
        assert_eq!((run.failed, run.redispatched), (1, 0), "{case}");
        assert!(dispatched(&starts).is_empty(), "{case}");
        assert_eq!(
            p.script.record.lock().unwrap().state(),
            RestoreRecordState::Failed,
            "{case}"
        );
        assert!(p_staged(&p).is_empty(), "{case}");
        assert!(p_asked(&p).is_empty(), "{case}");
        assert!(
            p.script.rec.resumed_rows.lock().unwrap().is_empty(),
            "{case}"
        );
    }
}

/// (S4.18 T4-3f-2b commit C; nv-stx7's Q-S14-2 (1)) DENY: a resumed lease's context stands only for its own restore. A
/// lease of another restore carrying it is refused by the requester re-check and by the read path (concealed), with no
/// snapshot or object read.
#[test]
fn ct_auz_68_t43f2b_c_deny_the_resume_context_on_another_restores_lease() {
    let w = descriptor_world();
    let requester = w
        .resume(
            ns_a(),
            rd(),
            &RestoreRecord {
                state: RestoreRecordState::Staging as i32,
                stage_generation: 1,
                driver_node: super::NODE_A.to_vec(),
                ..record()
            },
            Arc::new(std::sync::atomic::AtomicBool::new(true)),
        )
        .unwrap();
    let other = RestoreId::from_bytes([0xD7; 16]).unwrap();
    let s = OpenStages::default();
    s.kernel_started(
        ns_a(),
        other,
        NonZeroU64::new(1).unwrap(),
        requester.clone(),
    );
    let l = s.get(&other).unwrap();
    let snaps = w.snapshots();
    assert_eq!(
        w.requester_current(&l, &record()),
        Err(err::ERR_CONCEALED_NOT_FOUND)
    );
    assert_eq!(
        w.read(&l, &record(), verify::DESCRIPTOR_KEY, PART_READ_MAX),
        Err(err::ERR_CONCEALED_NOT_FOUND)
    );
    assert_eq!(w.snapshots(), snaps);
    assert!(w.asked().is_empty());
    // PRESERVE: on its own restore's lease the same requester reads
    let mine = lease(ns_a(), requester);
    assert_eq!(
        w.read(&mine, &record(), verify::DESCRIPTOR_KEY, PART_READ_MAX),
        Ok(Some(b"NXBK".to_vec()))
    );
}
