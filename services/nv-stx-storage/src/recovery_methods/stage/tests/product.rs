//! S4.18 T4-3d d1b: the PRODUCT restore read path ([`restore_read`], the body of `ProductStages::read_object` past its
//! live-view read) over CP-019's in-memory backup-read world (`test_doubles::backup_read`: namespace A of the tenant
//! holds the Destination `DEST` and the policy naming the repository, namespace B its own `DEST_B`), a fake exec
//! repository read, and the kernel's real grant, owner check, decision acceptance and backup read mint. nv-stx7's Q-6
//! (this is authz; CT-BAK-20):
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
//! - A key not in the manifest and a size or SHA-256 mismatch are the kernel's (`super`).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use core::task::{Context, Poll, Waker};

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
use crate::recovery_methods::stage::product::restore_read;
use crate::scc_metadata::repository_get::{Deps, RepositoryRead};

/// The loopback Destination's key prefix.
const PREFIX: &str = "backups/a";
/// The management route's bound (`nv_stx_mgmt_api::dispatch::REPOSITORY_GET_MAX_REPLY_BYTES`), untouched.
const ROUTE_MAX: usize = nv_stx_mgmt_api::dispatch::REPOSITORY_GET_MAX_REPLY_BYTES;
/// Rows of the one big part: 12,000 rows of 73 bytes, about 855 KiB (asserted between the two caps).
const BIG_ROWS: usize = 12_000;

fn run<F: core::future::Future>(f: F) -> F::Output {
    let mut f = core::pin::pin!(f);
    match f.as_mut().poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(v) => v,
        Poll::Pending => panic!("an in-memory read waited"),
    }
}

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

/// The backup-read world, the live view and the fake read the product path reads through.
struct World {
    store: Mutex<MemPolicyStore>,
    fx: Mutex<LbAdapterFixture>,
    live: Mutex<Live>,
    development: bool,
    reader: Fake,
}

impl World {
    fn new(objects: HashMap<String, Vec<u8>>) -> Self {
        let l = local();
        Self {
            store: Mutex::new(store(profile(), profile())),
            fx: Mutex::new(fixture(None, true)),
            live: Mutex::new(Live {
                local: l,
                admission: Some(l.admission),
                namespaces: vec![ns_a(), ns_b()],
            }),
            development: true,
            reader: Fake {
                objects,
                asked: Mutex::new(Vec::new()),
            },
        }
    }

    /// The product read of `key` for `lease`'s restore of `record`, asking `max`.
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
        run(restore_read(
            &deps,
            &self.reader,
            &live,
            lease,
            record,
            key,
            max,
            RequestId::from_bytes([0x41; 16]).unwrap(),
        ))
    }

    fn asked(&self) -> Vec<(String, usize)> {
        self.reader.asked.lock().unwrap().clone()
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
    fn stage(
        &self,
        lease: &StageLease,
        fence: &StageFence,
        index: u32,
        frames: &[u8],
    ) -> Result<StageWritten, ErrorCode> {
        self.script.stage(lease, fence, index, frames)
    }
    fn complete(
        &self,
        lease: &StageLease,
        fence: &StageFence,
        report: &CompleteReport,
    ) -> Result<StageWritten, ErrorCode> {
        self.script.complete(lease, fence, report)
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
    assert_eq!(c.state, RestoreRecordState::Staged as u32);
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

/// nv-stx7's Q-6: a revocation mid-restore stops the stage. Part 0 is staged; the root is suspended; the next part's
/// read is refused, nothing more is staged and nothing fails (the restore still staging). Back to Active, the same
/// handle stages part 1 and completes.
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
    assert_eq!(c.state, RestoreRecordState::Staged as u32);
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
