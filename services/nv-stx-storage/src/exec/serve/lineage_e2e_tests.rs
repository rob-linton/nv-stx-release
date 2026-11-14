//! S3.5 pre-key item 6 (XO, 14 November 2026; SEAM-16 §3.17, INV-EXT-26/27; XO pre-key item 5): the bed's real
//! [`DerivedSink`] publishing with `[dev_gate] lineage` on, end to end over the pinned real TiKV/PD (CP-019's harness,
//! `providers/cp-019-tikv-metadata/tests/real_tikv`, the XO GO of 3 November 2026 for the x86 builder).
//!
//! The sink is built from the same handles `ExecHost::derived_sink` passes: a [`SharedAuthority`] over a
//! `TikvAuthority` connected to the run's PD over its meta-plane mTLS, the exec reads over a [`SharedBedSource`] loaded
//! under the run leaf's verified `dev-*` domain, a [`DataPath`] over one real CP-014 pool (a plain-directory pool in the
//! run directory, opened by CP-014's `bed_plain_dir` lifecycle and hosted by storage's own `GetHost`), the admitted
//! CP-018 release and the dev-gate lineage binding owned by `READER`. The store holds the rows of the CP-018 search
//! fixture (`meta_serve::search_cp018_tests::store`: namespace selecting CP-018, `photos` with its bucket policy that
//! denies `READER` `s3:GetObject` under `secret/`, the objects `photos/1.jpg` and `secret/1`), with `photos`
//! unversioned, its NamespaceFence, an output DestinationGrant and a leased Job, written raw into TiKV.
//!
//! - DENY: the owner may not read the source `secret/1`: `publish` is refused `EXT_LINEAGE_DENIED`, and a raw scan of
//!   the namespace's key range shows every row unchanged, no ObjectHead at the output key, no version under it and no
//!   `0x17` DerivedArtifact row (and no new file in the pool).
//! - REVOKE BETWEEN (S3.5 key-on item 7, XO ruling of 14 November 2026): the owner may read `photos/1.jpg` when its read
//!   is decided, and a test hook (`DerivedSink::between`, `cfg(test)`) commits, between that read and the publication
//!   transaction, (a) a bucket policy change of `photos` (its record and all 16 stripes) and (b) a revoke of the owner's
//!   membership (its stored PrincipalMirror row, generation + 1, inactive). Each publish is refused
//!   `Retry(AUZ_POLICY_CHANGED)` by CP-019's locked `Guard::PolicyGuards` re-read, and the raw scan holds exactly the
//!   revoke's rows and nothing of the output. The redelivery then reads the owner's rights anew and is refused
//!   `EXT_LINEAGE_DENIED`; the membership is restored at a later generation before ALLOW.
//! - ALLOW: the owner may read `photos/1.jpg`: `publish` succeeds, and the raw scan holds the output's head, its version
//!   with field 24 `lineage_ref`, and the `0x17` row it names, recording the source version and the binding.
//!
//! The oracle is the raw scan decoded with nv-stx-metadata's own key and value codecs, never `publish`'s answer.
//! Harness failures (the real-TiKV start, connect, seed, scan) panic `NO DATA`; a product finding panics
//! `PRODUCT FAILURE`. Level generic-host (an x86_64 AWS builder), not a card and not the D35 bed.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::print_stdout,
    clippy::indexing_slicing
)]

#[allow(dead_code)]
#[path = "../../../../../providers/cp-019-tikv-metadata/examples/tikv-pd-fit/config.rs"]
mod config;
#[allow(dead_code)]
#[path = "../../../../../providers/cp-019-tikv-metadata/examples/tikv-pd-fit/health.rs"]
mod health;
#[allow(dead_code)]
#[path = "../../../../../providers/cp-019-tikv-metadata/examples/tikv-pd-fit/pki.rs"]
mod pki;
#[allow(dead_code)]
#[path = "../../../../../providers/cp-019-tikv-metadata/examples/tikv-pd-fit/probe.rs"]
mod probe;
// (its own inner `allow(dead_code)`)
#[path = "../../../../../providers/cp-019-tikv-metadata/tests/real_tikv/mod.rs"]
mod real_tikv;
#[allow(dead_code)]
#[path = "../../../../../providers/cp-019-tikv-metadata/examples/tikv-pd-fit/verify.rs"]
mod verify;

use std::any::Any;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicUsize;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use nv_stx_cp_014_xfs_store::lifecycle::{OpenPool, XfsLifecycle, XfsLifecycleConfig};
use nv_stx_cp_019_tikv_metadata::bed_source::{
    BedConfigSource, DevTrustDomain, SCHEMA, SharedBedSource,
};
use nv_stx_cp_019_tikv_metadata::client::{MetaCaBundle, MetaLink, MetaTls};
use nv_stx_cp_019_tikv_metadata::record_value::encode_owned;
use nv_stx_cp_019_tikv_metadata::test_doubles::{put_raw_rows, scan_raw_rows};
use nv_stx_encoded_store::pool::{Attachment, PoolLifecycle as _, PoolRegistration};
use nv_stx_errors::{auz, ext};
use nv_stx_extension_api::publication::{
    DerivedOutput, DerivedOutputProposal, JobFence, PublicationSink as _, PublishFailure,
    PublishedVersion,
};
use nv_stx_kernel::authority::{
    AuthenticatedNamespaceAuthority, LocalService, OwnedBucket, RequestParts, mint_request_context,
};
use nv_stx_metadata::authority::{
    BucketRecordKey, DerivedArtifactKey, DestinationGrantKey, JobKey, NamespaceFenceKey,
    NamespaceKey as _, ObjectHeadKey, ObjectVersionKey, PolicyStripeKey, PrincipalMirrorKey,
    Record, StripeScope,
};
use nv_stx_metadata::families::validate_key;
use nv_stx_metadata::records::derived_artifact::{DerivedArtifact, SourceDependency};
use nv_stx_metadata::records::destination_grant::{
    ACTION_DERIVED_CREATE, DestinationGrant, GrantState,
};
use nv_stx_metadata::records::job::{JOB_KIND_HOOK_DELIVERY, Job, JobState};
use nv_stx_metadata::records::namespace_fence::NamespaceFence;
use nv_stx_metadata::records::policy_state::{BucketRecord, BucketState, Versioning};
use nv_stx_metadata::records::principal_mirror::PrincipalMirror;
use nv_stx_metadata::records::publication::PolicyStripe;
use nv_stx_metadata::records::publication::{ObjectHead, ObjectVersion, lineage_field_present};
use nv_stx_metadata::value::decode_value;
use nv_stx_object_io::pipeline::engine::EngineLimits;
use nv_stx_object_io::pipeline::get::GetEngine;
use nv_stx_types::Cbe as _;
use nv_stx_types::context::{
    AccessClass, AdmissionRef, BucketContext, BucketEncryptionSummary, EncryptionSummary,
    EndpointBinding, ObjectTarget, OperationCode, StorageFormatVersion,
};
use nv_stx_types::generation::{
    AdmissionGeneration, BucketGeneration, CredentialGeneration, EndpointGeneration,
    NamespaceEpoch, PipelineGeneration, PolicyGeneration, ProfileVersion,
};
use nv_stx_types::handle::ByteRange;
use nv_stx_types::id::{
    BucketEncryptionProfileId, BucketId, ClusterId, CredentialId, DestinationGrantId, EndpointId,
    InternalGenerationId, JobId, NamespaceProfileId, NodeId, PrincipalId, SecurityDomainId,
};
use nv_stx_types::name::ObjectKey;
use nv_stx_types::principal::{
    AuthorityScope, CredentialRef, PrincipalContext, PrincipalHome, PrincipalKind,
};
use nv_stx_types::profile::{NamespaceProfileRef, Selection, TrustClass};
use nv_stx_types::scope::{BucketScope, NamespaceScope};
use nv_stx_types::topology::{ServiceInstanceRef, ServiceRole};
use nv_stx_types::version::PublicVersionSelector;
use rustls::pki_types::{CertificateDer, UnixTime};

use super::{Allocation, DEFAULT_STRIPE, DataPath, DataSink, PoolData, placement};
use crate::drives::DriveSet;
use crate::exec::audit_sealer::AuditSealer;
use crate::exec::bed_authority::ExecReads;
use crate::exec::derived::{BetweenHook, DerivedSink, ExtensionRef, LineageBinding, bed_now_ms};
use crate::exec::reclaim::Reclaimer;
use crate::meta_serve::SharedAuthority;
use crate::meta_serve::search_cp018_tests as fx;
use crate::pools::Host as _;

/// The source the DENY half names: `secret/`, where `photos`' policy denies `READER` `s3:GetObject`.
const DENIED_SOURCE: &[u8] = b"secret/1";
/// The source the ALLOW half names, which `READER` may read.
const ALLOWED_SOURCE: &[u8] = b"photos/1.jpg";
/// Every fixture object's generation (`search_cp018_tests::object`).
const SOURCE_GENERATION: [u8; 16] = [0x77; 16];
const JOB: [u8; 16] = [0x6A; 16];
const FENCE: u64 = 3;
const GRANT: [u8; 16] = [0xD8; 16];
/// The stand-in namespace epoch (`search_cp018_tests::fixture`), which the fence and the source context carry.
const EPOCH: u64 = 3;
const POOL: [u8; 16] = [0x90; 16];
const ALLOC: [u8; 16] = [0xA0; 16];

/// Why the run did not pass: the harness (NO DATA) or the product.
#[derive(Debug)]
enum Failure {
    NoData(String),
    Product(String),
}

fn no_data(what: &str) -> impl FnOnce(String) -> Failure + '_ {
    move |e| Failure::NoData(format!("{what}: {e}"))
}

fn check(ok: bool, what: impl FnOnce() -> String) -> Result<(), Failure> {
    if ok {
        Ok(())
    } else {
        Err(Failure::Product(what()))
    }
}

fn hex(b: &[u8]) -> String {
    use std::fmt::Write as _;
    b.iter().fold(String::new(), |mut s, x| {
        let _ = write!(s, "{x:02x}");
        s
    })
}

fn scope() -> NamespaceScope {
    fx::scope()
}

fn photos() -> BucketId {
    fx::bucket_id()
}

fn reader() -> PrincipalId {
    fx::p(fx::READER)
}

fn ext() -> ExtensionRef {
    ExtensionRef {
        release_digest: [0xD1; 32],
        provider_uid: 1000,
        binding: [0u8; 16],
    }
}

fn service() -> LocalService {
    let issuer = ServiceInstanceRef {
        node: NodeId::from_bytes([0x1E; 16]).unwrap(),
        role: ServiceRole::Storage,
    };
    LocalService {
        issuer,
        admission: AdmissionRef {
            admission: nv_stx_types::id::AdmissionId::from_bytes([0x1F; 16]).unwrap(),
            generation: AdmissionGeneration::new(2).unwrap(),
            service: issuer,
        },
    }
}

/// `photos`' context as the fixture's BucketRecord carries it.
fn photos_context() -> BucketContext {
    BucketContext {
        bucket: photos(),
        bucket_generation: BucketGeneration::new(5).unwrap(),
        pipeline_generation: PipelineGeneration::new(2).unwrap(),
        deduplication: Selection::None,
        compression: Selection::None,
        encryption: BucketEncryptionSummary {
            id: BucketEncryptionProfileId::from_bytes([0x0E; 16]).unwrap(),
            mode: EncryptionSummary::None,
            security_domain: SecurityDomainId::from_bytes([0x0C; 16]).unwrap(),
        },
    }
}

/// The source PUT's context (its `object.committed` event's), minted by this storage at the namespace's epoch.
fn source_ctx() -> Arc<nv_stx_types::context::RequestContext> {
    let s = scope();
    let authority = AuthenticatedNamespaceAuthority::for_test(
        s,
        Some(EndpointBinding {
            endpoint: EndpointId::from_bytes([0x0C; 16]).unwrap(),
            generation: EndpointGeneration::new(1).unwrap(),
        }),
        PrincipalContext {
            principal: fx::p(fx::OWNER),
            kind: PrincipalKind::LocalUser,
            home: PrincipalHome::Tenant(s.tenant),
            credential: CredentialRef {
                id: CredentialId::from_bytes([0x07; 16]).unwrap(),
                generation: CredentialGeneration::new(1).unwrap(),
            },
            authority: AuthorityScope::Cluster(ClusterId::from_bytes([0xC1; 16]).unwrap()),
        },
        NamespaceProfileRef {
            profile_id: NamespaceProfileId::from_bytes([0x60; 16]).unwrap(),
            profile_version: ProfileVersion::new(2).unwrap(),
            trust_class: TrustClass::TrustedInfrastructure,
        },
        PolicyGeneration::new(4).unwrap(),
        StorageFormatVersion(1),
        NamespaceEpoch::new(EPOCH).unwrap(),
    );
    let parts = RequestParts {
        request_id: nv_stx_types::id::RequestId::from_bytes([0x0B; 16]).unwrap(),
        target_scope: s,
        operation: OperationCode(21),
        access: AccessClass::Write,
        bucket: Some(OwnedBucket {
            scope: BucketScope {
                ns: s,
                bucket: photos(),
            },
            context: photos_context(),
        }),
        object: Some(ObjectTarget::Unresolved {
            key: ObjectKey::from_wire_bytes(ALLOWED_SOURCE).unwrap(),
            selector: PublicVersionSelector::Current,
        }),
        authorized_range: ByteRange::new(0, 1 << 30),
        writer: None,
        placement: None,
        deadline: nv_stx_errors::Deadline::after(Instant::now(), Duration::from_secs(60)),
    };
    mint_request_context(&authority, &service(), parts).unwrap()
}

fn out_key(source: &[u8]) -> Vec<u8> {
    [b".nvstx-derived/".as_slice(), source, b".txt"].concat()
}

fn proposal(source: &[u8]) -> DerivedOutputProposal {
    DerivedOutputProposal {
        bucket: photos(),
        source_key: source.to_vec(),
        source_generation: SOURCE_GENERATION,
        output: DerivedOutput {
            key: out_key(source),
            content_type: b"text/plain".to_vec(),
            body: b"derived".to_vec(),
        },
        idempotency: [0x1D; 32],
        job: JobFence {
            job: JOB,
            fence: FENCE,
        },
    }
}

/// `photos`' policy generation as seeded (the CP-018 search fixture's, on its BucketRecord and every bucket stripe).
const BUCKET_POLICY: u64 = 9;

/// `photos`' BucketRecord `0x03` (unversioned: a derived output publishes only there) at bucket policy `generation`,
/// as an encoded `(key, value)` row under the namespace's logical key.
fn photos_record(generation: u64) -> (Vec<u8>, Vec<u8>) {
    let s = scope();
    let k = BucketRecordKey { bucket: photos() }.encode_in(&s).unwrap();
    let rec = BucketRecord {
        bucket_id: photos().as_bytes().to_vec(),
        name: b"photos".to_vec(),
        owner_principal: vec![fx::OWNER; 16],
        created_at_ns: 1,
        versioning: Versioning::Unversioned as i32,
        encryption_profile: vec![0x0E; 16],
        pipeline_generation: 2,
        bucket_policy_generation: generation,
        state: BucketState::Active as i32,
        context: photos_context().to_cbe_vec(),
        provider_attachment: Vec::new(),
        folders_ever: false,
    };
    let v = encode_owned(&s, &k, &rec).unwrap();
    (k, v)
}

/// A bucket policy change of `photos` to `generation`, as a policy writer commits it (SEAM-03 §3.8: the record's
/// `bucket_policy_generation` and all S = 16 bucket stripes, in one transaction), as logical `(key, value)` rows.
fn photos_policy_bump(generation: u64) -> Vec<(Vec<u8>, Vec<u8>)> {
    let s = scope();
    let mut rows = vec![photos_record(generation)];
    for stripe in 0..16 {
        let k = PolicyStripeKey {
            scope: StripeScope::Bucket(photos()),
            stripe,
        }
        .encode_in(&s)
        .unwrap();
        let v = encode_owned(
            &s,
            &k,
            &PolicyStripe {
                policy_generation: generation,
            },
        )
        .unwrap();
        rows.push((k, v));
    }
    rows
}

/// The binding owner's (`READER`'s) stored PrincipalMirror row at `generation`, `active` or not, as a logical row.
fn owner_mirror(generation: u64, active: bool) -> (Vec<u8>, Vec<u8>) {
    let s = scope();
    let k = PrincipalMirrorKey {
        principal: reader(),
    }
    .encode_in(&s)
    .unwrap();
    let row = PrincipalMirror::new(
        &reader(),
        generation,
        PrincipalKind::LocalUser,
        PrincipalHome::Tenant(s.tenant),
        active,
    );
    let v = encode_owned(&s, &k, &row).unwrap();
    (k, v)
}

/// The store: the CP-018 search fixture's rows, `photos` unversioned (a derived output publishes only there), its
/// NamespaceFence at the stand-in epoch, the output DestinationGrant and the leased Job, all as encoded rows.
fn seed_rows(place: nv_stx_cp_019_tikv_metadata::head_place::Placement) -> Vec<(Vec<u8>, Vec<u8>)> {
    let s = scope();
    let mut m = fx::store();
    m.set_placement(place);
    let mut put = |key: Vec<u8>, value: Vec<u8>| m.insert(key, value);
    let (k, v) = photos_record(BUCKET_POLICY);
    put(k, v);
    // S3.5 key-on item 7: the owner's stored OD-MD-24 (a) mirror row (the product's shape, which the bed seed and
    // CreateTenantPrincipal write), at the bed stand-in's generation; the commit re-checks stored records only
    let (k, v) = owner_mirror(4, true);
    put(k, v);
    let k = NamespaceFenceKey.encode_in(&s).unwrap();
    put(
        k.clone(),
        encode_owned(&s, &k, &NamespaceFence::active(EPOCH)).unwrap(),
    );
    let k = DestinationGrantKey {
        grant: DestinationGrantId::from_bytes(GRANT).unwrap(),
    }
    .encode_in(&s)
    .unwrap();
    let grant = DestinationGrant {
        grant_id: GRANT.to_vec(),
        bucket: photos().as_bytes().to_vec(),
        release_digest: ext().release_digest.to_vec(),
        binding_id: Vec::new(),
        binding_generation: 0,
        actions: vec![ACTION_DERIVED_CREATE.into()],
        granted_by: vec![fx::OWNER; 16],
        created_ms: 1_000,
        expires_at_ms: 0,
        generation: 1,
        state: u32::from(GrantState::Active.code()),
        revoked_ms: 0,
    };
    put(k.clone(), encode_owned(&s, &k, &grant).unwrap());
    let k = JobKey {
        job: JobId::from_bytes(JOB).unwrap(),
    }
    .encode_in(&s)
    .unwrap();
    let job = Job {
        job_id: JOB.to_vec(),
        kind: JOB_KIND_HOOK_DELIVERY,
        hook: "object.committed".into(),
        state: u32::from(JobState::Leased.code()),
        fence: FENCE,
        lease_holder: vec![0xA1; 16],
        lease_expires_ms: u64::MAX,
        attempts: 1,
        input_partition: 1,
        input_order: 1,
        input_commit_id: vec![0x21; 16],
        updated_ns: 1,
        idempotency_key: vec![0x1D; 32],
        ..Job::default()
    };
    put(k.clone(), encode_owned(&s, &k, &job).unwrap());
    m.stored_rows()
}

/// The bed file of the namespace, with the stand-ins the CP-018 search fixture holds (`search_cp018_tests::fixture`).
fn bed_doc(domain: &DevTrustDomain) -> Vec<u8> {
    let s = scope();
    let tn = s.tenant.to_text();
    let members: Vec<serde_json::Value> = [fx::OWNER, fx::READER, 0x54]
        .iter()
        .map(|x| {
            serde_json::json!({
                "principal": fx::p(*x).to_text(),
                "generation": 4,
                "kind": "local-user",
                "home": format!("tenant:{tn}"),
                "membership": "active",
            })
        })
        .collect();
    serde_json::to_vec(&serde_json::json!({
        "schema": SCHEMA,
        "trust_domain": domain.as_str(),
        "cluster": ClusterId::from_bytes([0xC1; 16]).unwrap().to_text(),
        "namespaces": [{
            "tenant": tn,
            "namespace": s.namespace.to_text(),
            "tenant_mirror": 6,
            "principal_mirrors": members,
            "default_bucket_profile": "none",
            "namespace_authority": {
                "profile_id": NamespaceProfileId::from_bytes([0x60; 16]).unwrap().to_text(),
                "profile_version": 2,
                "trust_class": "trusted-infrastructure",
                "namespace_epoch": EPOCH,
                "storage_format_version": 1,
                "authz_selection": hex(&Selection::Selected(fx::release()).to_cbe_vec()),
                "read_audit": "not-required",
                "storage_provider_profile_generation": 5,
            },
        }],
    }))
    .unwrap()
}

/// Every file under `dir` (the pool's tree), sorted.
fn files(dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        for e in std::fs::read_dir(&d).into_iter().flatten().flatten() {
            let p = e.path();
            if p.is_dir() {
                stack.push(p);
            } else {
                out.push(p);
            }
        }
    }
    out.sort();
    out
}

/// One real CP-014 pool over a plain directory under `mount` (`POOL.desc`, `t/`, the namespace's allocation and its
/// `ALLOC.desc`, as `bed-pool-init` lays them out), opened by CP-014's `bed_plain_dir` lifecycle.
async fn open_pool(mount: &Path) -> Result<OpenPool, String> {
    use nv_stx_cp_014_xfs_store::discovery::HostRoots;
    use nv_stx_cp_014_xfs_store::lane::allocation_dir;
    use nv_stx_cp_014_xfs_store::probe::POOL_ROOT;
    use nv_stx_cp_014_xfs_store::store::BaselineRepr;
    use nv_stx_format::desc::{
        AllocationDescriptorV1, AllocationState, ClonePolicy, FlushProfile, PoolDescriptorV1,
        Qualification, encode_allocation_descriptor, encode_pool_descriptor,
    };
    let s = scope();
    let (cluster, node, fs_uuid) = ([0xC1; 16], [0x1E; 16], [0xF5; 16]);
    let root = mount.join(POOL_ROOT);
    let alloc_dir = root.join(allocation_dir(&ALLOC));
    std::fs::create_dir_all(&alloc_dir).map_err(|e| e.to_string())?;
    std::fs::create_dir_all(root.join("t")).map_err(|e| e.to_string())?;
    let pool = encode_pool_descriptor(&PoolDescriptorV1 {
        optional_features: 0,
        cluster_id: cluster,
        node_id: node,
        pool_id: POOL,
        fs_uuid,
        media_class: nv_stx_encoded_store::pool::MediaClass::Nvme,
        qualification: Qualification::DevelopmentOnly,
        record_alignment: 4096,
        check_block_size: 65536,
        flush_profile: FlushProfile::DevelopmentUnqualified,
        clone_policy: ClonePolicy::ReflinkBannedInCode,
        pool_generation: 1,
        device_identity_kind: 0,
        device_identity: Vec::new(),
        provisioning_policy_id: [0x9E; 16],
        descriptor_seq: 1,
        tlvs: Vec::new(),
    })
    .map_err(|e| e.to_string())?;
    std::fs::write(root.join("POOL.desc"), pool).map_err(|e| e.to_string())?;
    let alloc = encode_allocation_descriptor(&AllocationDescriptorV1 {
        optional_features: 0,
        xfs_project_id: 0,
        allocation_id: ALLOC,
        pool_id: POOL,
        tenant_id: *s.tenant.as_bytes(),
        namespace_id: *s.namespace.as_bytes(),
        allocation_generation: 1,
        segment_generation_reserved_to: 1024,
        state: AllocationState::Active,
        granted_by_capability: JOB,
        descriptor_seq: 1,
        tlvs: Vec::new(),
    })
    .map_err(|e| e.to_string())?;
    std::fs::write(alloc_dir.join("ALLOC.desc"), alloc).map_err(|e| e.to_string())?;
    let lc = XfsLifecycle::bed_plain_dir(XfsLifecycleConfig {
        host: HostRoots::card(),
        ids: Arc::new(crate::pools::KernelSegmentIds::new()),
        repr: Arc::new(BaselineRepr),
        provider_digest: nv_stx_types::ArtifactDigest([0; 32]),
        target_size_bytes: 1 << 26,
        first_segment_generation: 1,
    });
    lc.open(
        mount,
        &PoolRegistration {
            cluster_id: cluster,
            node_id: node,
            pool_id: POOL,
            fs_uuid,
            attachment: Attachment::Unknown,
        },
    )
    .await
    .map_err(|e| format!("CP-014 open: {:?}", e.code()))
}

/// A type-erased handle, as [`DataSink::hosted`] takes it.
type Erased = Arc<dyn Any + Send + Sync>;

/// The engine and store storage's `GetHost` hands the exec server.
#[derive(Default)]
struct Captured(Mutex<Option<(Erased, Erased)>>);

impl DataSink for Captured {
    fn hosted(&self, engine: Erased, store: Erased) {
        *self.0.lock().unwrap() = Some((engine, store));
    }
}

/// Every `(key, value)` of the namespace's key range, read raw at one fresh timestamp.
async fn scan_ns(meta: &SharedAuthority) -> Result<Vec<(Vec<u8>, Vec<u8>)>, Failure> {
    let s = scope();
    let mut lo = vec![0x01, 0x30];
    lo.extend_from_slice(s.tenant.as_bytes());
    lo.extend_from_slice(s.namespace.as_bytes());
    let hi = nv_stx_metadata::key::strinc(&lo).map_err(|e| Failure::NoData(e.to_string()))?;
    let rows = scan_raw_rows(meta.authority(), lo, hi, 10_000)
        .await
        .map_err(|e| Failure::NoData(format!("raw scan: {:?}", e.code())))?;
    if rows.len() >= 10_000 {
        return Err(Failure::NoData(
            "raw scan: the namespace holds 10,000 rows or more".into(),
        ));
    }
    Ok(rows)
}

/// A stored value decoded by nv-stx-metadata's own codecs (its §3.5 owner check against the key included).
fn decode<R: Record>(key: &[u8], value: &[u8]) -> Result<(R, Vec<u8>), Failure> {
    let bad = |e: String| Failure::Product(format!("a stored row does not decode: {e}"));
    let (kh, _) = validate_key(key).map_err(|e| bad(e.to_string()))?;
    let v = decode_value(
        &kh,
        value,
        nv_stx_cp_019_tikv_metadata::authority::KNOWN_CAPS,
    )
    .map_err(|e| bad(e.to_string()))?;
    if v.header.family != R::FAMILY || v.header.schema_id != R::SCHEMA_ID {
        return Err(bad("another family or schema".into()));
    }
    let r = R::decode_body(&v.body, v.header.schema_version)
        .map_err(|e| bad(format!("{:?}", e.code())))?;
    Ok((r, v.body))
}

fn family_of(key: &[u8]) -> Option<u8> {
    validate_key(key).ok().map(|(h, _)| h.record_family)
}

/// The common prefix of the version keys of `key` (two generations' keys): what any version of `key` starts with.
fn version_prefix(key: &[u8]) -> Vec<u8> {
    let s = scope();
    let k = |g: u8| {
        ObjectVersionKey {
            bucket: photos(),
            key: ObjectKey::from_wire_bytes(key).unwrap(),
            generation: InternalGenerationId::from_bytes([g; 16]).unwrap(),
        }
        .encode_in(&s)
        .unwrap()
    };
    let (a, b) = (k(0x01), k(0x02));
    a.iter()
        .zip(&b)
        .take_while(|(x, y)| x == y)
        .map(|(x, _)| *x)
        .collect()
}

/// A `between` hook that commits `rows` (logical keys, placed by the store's own placement) raw into TiKV once, as the
/// guard's writer would; a failed write is recorded in `failed` (harness: NO DATA), never a panic in the runtime.
fn commit_between(
    meta: &SharedAuthority,
    rows: Vec<(Vec<u8>, Vec<u8>)>,
    failed: Arc<Mutex<Option<String>>>,
    ran: Arc<AtomicUsize>,
) -> BetweenHook {
    let meta = meta.clone();
    Arc::new(move || {
        let (meta, rows, failed, ran) = (meta.clone(), rows.clone(), failed.clone(), ran.clone());
        Box::pin(async move {
            ran.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            if let Err(e) = put_raw_rows(meta.authority(), rows).await {
                *failed.lock().unwrap() = Some(format!("{:?}", e.code()));
            }
        })
    })
}

/// One revoke-between case: `publish` of the `ALLOWED_SOURCE` output with a sink whose hook commits `rows` between the
/// owner read and the publication transaction. The oracle is the raw scan: the store after equals the store before with
/// exactly the hook's rows applied (no output head, version or `0x17` row), and the pool is unchanged.
#[allow(
    clippy::too_many_arguments,
    reason = "the half's handles, each used once"
)]
async fn revoke_between(
    meta: &SharedAuthority,
    sink_with: &impl Fn(Option<BetweenHook>) -> DerivedSink,
    source: &nv_stx_types::context::RequestContext,
    pool_root: &Path,
    case: &str,
    rows: Vec<(Vec<u8>, Vec<u8>)>,
    s: &NamespaceScope,
) -> Result<String, Failure> {
    let placed: Vec<(Vec<u8>, Vec<u8>)> = rows
        .into_iter()
        .map(|(k, v)| (meta.authority().placement().store_key(k), v))
        .collect();
    let failed = Arc::new(Mutex::new(None));
    let ran = Arc::new(AtomicUsize::new(0));
    let sink = sink_with(Some(commit_between(
        meta,
        placed.clone(),
        failed.clone(),
        ran.clone(),
    )));
    let (before, files_before) = (scan_ns(meta).await?, files(pool_root));
    let got = sink
        .publish_derived(source, &proposal(ALLOWED_SOURCE))
        .await;
    if let Some(e) = failed.lock().unwrap().take() {
        return Err(Failure::NoData(format!("{case}: the hook's write: {e}")));
    }
    let (after, files_after) = (scan_ns(meta).await?, files(pool_root));
    let mut expect = before.clone();
    for (k, v) in &placed {
        match expect.iter_mut().find(|(ek, _)| ek == k) {
            Some(row) => row.1 = v.clone(),
            None => expect.push((k.clone(), v.clone())),
        }
    }
    expect.sort_by(|a, b| a.0.cmp(&b.0));
    let out = out_key(ALLOWED_SOURCE);
    let head = meta.authority().placement().store_key(
        ObjectHeadKey {
            bucket: photos(),
            key: ObjectKey::from_wire_bytes(&out).unwrap(),
        }
        .encode_in(s)
        .unwrap(),
    );
    let vp = version_prefix(&out);
    let heads = after.iter().filter(|(k, _)| *k == head).count();
    let versions = after.iter().filter(|(k, _)| k.starts_with(&vp)).count();
    let lineage = after
        .iter()
        .filter(|(k, _)| family_of(k) == Some(<DerivedArtifact as Record>::FAMILY))
        .count();
    let hook_ran = ran.load(std::sync::atomic::Ordering::SeqCst);
    let line = format!(
        "S35-E2E REVOKE-BETWEEN ({case}): hook ran {hook_ran}; publish -> {got:?}; store read (raw scan): rows before \
         {} after {}, after == before + the revoke's {} rows only: {}; ObjectHead at {:?}: {heads}; versions under it: \
         {versions}; 0x17 DerivedArtifact rows: {lineage}; pool files before {} after {}",
        before.len(),
        after.len(),
        placed.len(),
        after == expect,
        String::from_utf8_lossy(&out),
        files_before.len(),
        files_after.len(),
    );
    check(hook_ran == 1, || {
        format!("{case}: the hook ran {hook_ran} times")
    })?;
    check(
        got == Err(PublishFailure::Retry(auz::AUZ_POLICY_CHANGED)),
        || format!("{case}: publish answered {got:?}, not Retry(AUZ_POLICY_CHANGED)"),
    )?;
    check(after == expect, || {
        format!("{case}: the refused publish wrote more than the revoke")
    })?;
    check(heads == 0 && versions == 0 && lineage == 0, || {
        format!("{case}: an output head, version or 0x17 row exists")
    })?;
    check(files_before == files_after, || {
        format!("{case}: the refused publish wrote to the pool")
    })?;
    Ok(line)
}

/// The two halves over one connected store and one built sink.
async fn halves(
    t: &real_tikv::RealTikv,
    rt: tokio::runtime::Handle,
) -> Result<Vec<String>, Failure> {
    let s = scope();
    // the store: CP-019's TikvAuthority over the run's meta-plane mTLS (INV-MD-01: CP-019 alone links the client)
    let tls = MetaTls {
        ca: MetaCaBundle::from_meta_plane_pem(t.ca.clone()),
        cert: t.client_cert.clone(),
        key: t.client_key.clone(),
    };
    let link = MetaLink::Mtls(tls);
    let connect = nv_stx_cp_019_tikv_metadata::authority::TikvAuthority::connect(
        vec![t.pd_addr.to_string()],
        &link,
        Duration::from_secs(10),
        1,
    );
    let authority = tokio::time::timeout(Duration::from_secs(60), connect)
        .await
        .map_err(|_| Failure::NoData("connect: no PD connection in 60 s".into()))?
        .map_err(|e| Failure::NoData(format!("connect: {:?}", e.code())))?;
    let meta = SharedAuthority(Arc::new(authority));
    put_raw_rows(meta.authority(), seed_rows(meta.authority().placement()))
        .await
        .map_err(|e| Failure::NoData(format!("seed: {:?}", e.code())))?;
    let fence_key = NamespaceFenceKey.encode_in(&s).unwrap();
    let lo = [0x01, 0x30]
        .iter()
        .copied()
        .chain(*s.tenant.as_bytes())
        .chain(*s.namespace.as_bytes());
    if !fence_key.starts_with(&lo.collect::<Vec<u8>>()) {
        return Err(Failure::NoData(
            "the namespace key range is not the one scanned".into(),
        ));
    }

    // the bed source, under the verified dev-* domain of the run's CP-019 leaf (what storage's bed start does)
    let leaf = nv_stx_identity::names::VerifiedLeaf::verify(
        &[CertificateDer::from(t.pki.client_meta.cert_der.clone())],
        &[CertificateDer::from(t.pki.meta_ca_der.clone())],
        UnixTime::now(),
        nv_stx_identity::names::LeafUsage::ClientAuth,
    )
    .map_err(|c| Failure::NoData(format!("run leaf: {c:?}")))?;
    let domain = DevTrustDomain::from_verified(&leaf, None)
        .map_err(|e| Failure::NoData(format!("trust domain: {e:?}")))?;
    let bed = SharedBedSource::new(
        BedConfigSource::from_json(&bed_doc(&domain), &domain)
            .map_err(|e| Failure::NoData(format!("bed source: {e:?}")))?,
    );

    // the data path: one real CP-014 pool, hosted by storage's GetHost as a start hosts it
    let mount = t.run.0.join("pool");
    std::fs::create_dir_all(&mount).map_err(|e| Failure::NoData(e.to_string()))?;
    let pool = open_pool(&mount).await.map_err(no_data("pool"))?;
    let captured = Arc::new(Captured::default());
    let _hosted = crate::pools::GetHost::new(meta.clone(), rt)
        .with_sink(Some(captured.clone() as Arc<dyn DataSink>))
        .host(vec![pool]);
    let (engine, store) = captured
        .0
        .lock()
        .unwrap()
        .take()
        .ok_or_else(|| Failure::NoData("GetHost hosted nothing".into()))?;
    let (Ok(engine), Ok(drives)) = (
        engine.downcast::<GetEngine<SharedAuthority>>(),
        store.downcast::<DriveSet<OpenPool>>(),
    ) else {
        return Err(Failure::NoData("GetHost hosted another type".into()));
    };
    drives
        .bind_allocation(ALLOC, POOL)
        .map_err(|e| Failure::NoData(format!("bind allocation: {:?}", e.code())))?;
    let data = Arc::new(OnceLock::new());
    let _ = data.set(DataPath {
        engine,
        drives,
        pools: vec![PoolData {
            id: POOL,
            allocations: vec![Allocation {
                tenant: *s.tenant.as_bytes(),
                namespace: *s.namespace.as_bytes(),
                id: ALLOC,
                generation: 1,
                gate: Arc::new(placement::WriteGate::new(Ok(()), Instant::now())),
            }],
            placement: None,
        }],
        next_start: AtomicUsize::new(0),
        stripe: DEFAULT_STRIPE,
        drive_writers: false,
    });

    // the sink, as `ExecHost::derived_sink` builds it, with the lineage key on and READER owning the binding
    let lineage = LineageBinding::dev_gate(ext().release_digest, 1, reader());
    let reads = Arc::new(ExecReads::new(meta.clone(), bed));
    let sealer = Arc::new(AuditSealer::new(
        [0x1E; 16],
        None,
        None,
        crate::stamp::StampClock::Bed,
    ));
    let reclaim = Arc::new(Reclaimer::new(
        Duration::from_secs(60),
        crate::stamp::StampClock::Bed,
    ));
    // S3.5 key-on item 7: the same sink, with `between` awaited after the owner read and before the publication
    // transaction (the only difference between the halves' sinks)
    let sink_with = |between: Option<BetweenHook>| DerivedSink {
        meta: meta.clone(),
        reads: reads.clone(),
        data: data.clone(),
        service: service(),
        keys: nv_stx_kms_client::KeyProviderHandle::Absent,
        limits: EngineLimits::DEFAULT,
        sealer: sealer.clone(),
        index: None,
        reclaim: reclaim.clone(),
        grant: Some(DestinationGrantId::from_bytes(GRANT).unwrap()),
        now_ms: bed_now_ms,
        stamp: crate::stamp::StampClock::Bed,
        ext: ext(),
        bench: None,
        lineage: Some(lineage),
        authz: Some(crate::meta_serve::cp018_providers(fx::release())),
        between,
    };
    let sink = sink_with(None);
    let source = source_ctx();
    let pool_root = mount.join(nv_stx_cp_014_xfs_store::probe::POOL_ROOT);
    let mut report = Vec::new();

    // DENY: the owner may not read `secret/1`
    let (rows0, files0) = (scan_ns(&meta).await?, files(&pool_root));
    let denied = sink
        .publish_derived(&source, &proposal(DENIED_SOURCE))
        .await;
    let (rows1, files1) = (scan_ns(&meta).await?, files(&pool_root));
    let out = out_key(DENIED_SOURCE);
    let head = ObjectHeadKey {
        bucket: photos(),
        key: ObjectKey::from_wire_bytes(&out).unwrap(),
    }
    .encode_in(&s)
    .unwrap();
    let head = meta.authority().placement().store_key(head);
    let vp = version_prefix(&out);
    let lineage_rows = |rows: &[(Vec<u8>, Vec<u8>)]| {
        rows.iter()
            .filter(|(k, _)| family_of(k) == Some(<DerivedArtifact as Record>::FAMILY))
            .count()
    };
    let heads = rows1.iter().filter(|(k, _)| *k == head).count();
    let versions = rows1.iter().filter(|(k, _)| k.starts_with(&vp)).count();
    let deny_line = format!(
        "S35-E2E DENY: publish -> {denied:?}; store read (raw scan of the namespace range): rows before {} after {} \
         unchanged {}; ObjectHead at {:?}: {heads}; versions under it: {versions}; 0x17 DerivedArtifact rows: {}; pool \
         files before {} after {}",
        rows0.len(),
        rows1.len(),
        rows0 == rows1,
        String::from_utf8_lossy(&out),
        lineage_rows(&rows1),
        files0.len(),
        files1.len(),
    );
    println!("{deny_line}");
    report.push(deny_line);
    check(
        denied == Err(PublishFailure::Refused(ext::EXT_LINEAGE_DENIED)),
        || format!("DENY: publish answered {denied:?}, not Refused(EXT_LINEAGE_DENIED)"),
    )?;
    check(rows0 == rows1, || {
        "DENY: the refused publish changed the store".into()
    })?;
    check(heads == 0 && versions == 0, || {
        "DENY: an output head or version exists".into()
    })?;
    check(lineage_rows(&rows1) == 0, || {
        "DENY: a 0x17 row exists".into()
    })?;
    check(files0 == files1, || {
        "DENY: the refused publish wrote to the pool".into()
    })?;

    // REVOKE BETWEEN (S3.5 key-on item 7, XO ruling of 14 November 2026): the owner may read `photos/1.jpg` when its
    // read is decided, and the hook then commits a change of one owner-read guard (as its writer would) before the
    // publication transaction begins. The commit re-reads that guard locked and refuses: nothing is written
    for (case, rows) in [
        (
            "BucketPolicy photos 9 -> 10",
            photos_policy_bump(BUCKET_POLICY + 1),
        ),
        (
            "PrincipalMirror owner 4 -> 5, membership revoked",
            vec![owner_mirror(5, false)],
        ),
    ] {
        let line = revoke_between(&meta, &sink_with, &source, &pool_root, case, rows, &s).await?;
        println!("{line}");
        report.push(line);
    }
    // the redelivery after the revoke decides anew: the owner is no longer an active member, so no lineage is written
    let (rows3, files3) = (scan_ns(&meta).await?, files(&pool_root));
    let redelivered = sink
        .publish_derived(&source, &proposal(ALLOWED_SOURCE))
        .await;
    let (rows4, files4) = (scan_ns(&meta).await?, files(&pool_root));
    let line = format!(
        "S35-E2E REDELIVERY after the revoke: publish -> {redelivered:?}; rows unchanged {}; pool files unchanged {}",
        rows3 == rows4,
        files3 == files4
    );
    println!("{line}");
    report.push(line);
    check(
        redelivered == Err(PublishFailure::Refused(ext::EXT_LINEAGE_DENIED)),
        || format!("REDELIVERY: publish answered {redelivered:?}, not Refused(EXT_LINEAGE_DENIED)"),
    )?;
    check(rows3 == rows4 && files3 == files4, || {
        "REDELIVERY: the refused publish changed the store or the pool".into()
    })?;
    // the membership is restored (a later generation, active); nothing changes between the ALLOW half's read and commit
    let (k, v) = owner_mirror(6, true);
    put_raw_rows(
        meta.authority(),
        vec![(meta.authority().placement().store_key(k), v)],
    )
    .await
    .map_err(|e| Failure::NoData(format!("restore the mirror: {:?}", e.code())))?;

    // ALLOW: the owner may read `photos/1.jpg`
    let allowed = sink
        .publish_derived(&source, &proposal(ALLOWED_SOURCE))
        .await;
    let rows2 = scan_ns(&meta).await?;
    let published = match &allowed {
        Ok(PublishedVersion {
            generation,
            replayed: false,
            ..
        }) => *generation,
        other => {
            return Err(Failure::Product(format!(
                "ALLOW: publish answered {other:?}, not a fresh version"
            )));
        }
    };
    let out = out_key(ALLOWED_SOURCE);
    let okey = ObjectKey::from_wire_bytes(&out).unwrap();
    let head_key = meta.authority().placement().store_key(
        ObjectHeadKey {
            bucket: photos(),
            key: okey.clone(),
        }
        .encode_in(&s)
        .unwrap(),
    );
    let find = |k: &[u8]| rows2.iter().find(|(rk, _)| rk == k).map(|(_, v)| v.clone());
    let head_v = find(&head_key)
        .ok_or_else(|| Failure::Product("ALLOW: no ObjectHead at the output key".into()))?;
    let (head, _) = decode::<ObjectHead>(&head_key, &head_v)?;
    check(head.current == published.to_vec(), || {
        format!(
            "ALLOW: the head's current {} is not the published {}",
            hex(&head.current),
            hex(&published)
        )
    })?;
    let generation = InternalGenerationId::from_bytes(published).unwrap();
    let version_key = ObjectVersionKey {
        bucket: photos(),
        key: okey.clone(),
        generation,
    }
    .encode_in(&s)
    .unwrap();
    let version_v = find(&version_key).ok_or_else(|| {
        Failure::Product("ALLOW: no ObjectVersion at the published generation".into())
    })?;
    let (version, body) = decode::<ObjectVersion>(&version_key, &version_v)?;
    let field24 = lineage_field_present(&body).map_err(|e| Failure::Product(e.to_string()))?;
    let artifact = version
        .lineage()
        .ok_or_else(|| Failure::Product("ALLOW: the version carries no lineage_ref".into()))?;
    let row_key = DerivedArtifactKey {
        bucket: photos(),
        key: okey,
        generation,
        artifact,
    }
    .encode_in(&s)
    .unwrap();
    let row_v = find(&row_key).ok_or_else(|| {
        Failure::Product("ALLOW: no 0x17 row at the version's lineage_ref".into())
    })?;
    let (row, _) = decode::<DerivedArtifact>(&row_key, &row_v)?;
    let allow_line = format!(
        "S35-E2E ALLOW: publish -> Ok(generation {}); store read (raw scan): ObjectHead current {}; ObjectVersion \
         field 24 present {field24}, lineage_ref {}; 0x17 rows {}: artifact {}, sources [{}], binding {} generation \
         {}, release {}, hop {}",
        hex(&published),
        hex(&head.current),
        hex(&version.lineage_ref),
        lineage_rows(&rows2),
        hex(&row.artifact_id),
        row.sources
            .iter()
            .map(|d| format!(
                "bucket {} key {} generation {}",
                hex(&d.bucket_id),
                String::from_utf8_lossy(&d.key),
                hex(&d.generation)
            ))
            .collect::<Vec<_>>()
            .join("; "),
        hex(&row.binding_id),
        row.binding_generation,
        hex(&row.release_digest),
        row.hop_count,
    );
    println!("{allow_line}");
    report.push(allow_line);
    check(field24, || "ALLOW: the version body has no field 24".into())?;
    check(lineage_rows(&rows2) == 1, || {
        "ALLOW: not exactly one 0x17 row".into()
    })?;
    check(
        row.sources
            == vec![SourceDependency {
                bucket_id: photos().as_bytes().to_vec(),
                key: ALLOWED_SOURCE.to_vec(),
                generation: SOURCE_GENERATION.to_vec(),
            }],
        || "ALLOW: the 0x17 row does not name the source version".into(),
    )?;
    check(
        row.binding_id == lineage.binding.to_vec()
            && row.binding_generation == lineage.binding_generation
            && row.config_digest == lineage.config_digest.to_vec()
            && row.release_digest == ext().release_digest.to_vec()
            && row.hop_count == 1
            && row.artifact_id == artifact.as_bytes().to_vec(),
        || {
            "ALLOW: the 0x17 row does not name the binding, release, hop 1 and its own artifact"
                .into()
        },
    )?;
    Ok(report)
}

/// `<target>/tmp` of this test binary (`<target>/<profile>/deps/<exe>`): the lane's own target space, as
/// `CARGO_TARGET_TMPDIR` is for an integration test (a unit test has none).
fn target_tmp() -> PathBuf {
    std::env::current_exe()
        .ok()
        .and_then(|exe| exe.ancestors().nth(3).map(|t| t.join("tmp")))
        .unwrap_or_else(|| real_tikv::no_data("no target directory for the run"))
}

#[test]
#[ignore = "real TiKV/PD: downloads the pinned x86_64 v8.5.8 and starts PD and TiKV (CP-019's harness); run with --ignored (XO GO 3 Nov 2026)"]
fn s35_lineage_publish_e2e_on_pinned_tikv_pd() {
    let t = real_tikv::start(&target_tmp(), "s35-lineage");
    let rt = fx::runtime();
    let outcome = rt.block_on(Box::pin(async {
        tokio::time::timeout(
            Duration::from_secs(300),
            Box::pin(halves(&t, rt.handle().clone())),
        )
        .await
        .unwrap_or_else(|_| Err(Failure::NoData("the halves exceeded 300 s".into())))
    }));
    let end = t.finish(outcome.is_err());
    let evidence = serde_json::json!({
        "tool": "nv-stx-storage exec::serve::lineage_e2e_tests",
        "host": "generic-host (x86_64 AWS builder; not a card, not the D35 bed)",
        "harness": if end.healthy { "healthy" } else { "unhealthy" },
        "pre_stop": end.pre_stop.err().unwrap_or_else(|| "healthy".into()),
        "outcome": match &outcome { Ok(_) => "pass".to_owned(), Err(f) => format!("{f:?}") },
        "stopped": end.stopped, "data_removed": end.data_removed, "logs_on_failure": end.logs,
    });
    println!("S35-LINEAGE-E2E-EVIDENCE {evidence}");
    if !end.healthy {
        real_tikv::no_data("the PD health probe failed during the run");
    }
    match outcome {
        Ok(_) => {
            assert!(end.stopped, "PD/TiKV did not stop");
            assert!(end.data_removed, "the run directory was not removed");
        }
        Err(Failure::NoData(why)) => real_tikv::no_data(why),
        Err(Failure::Product(why)) => panic!("PRODUCT FAILURE: {why}"),
    }
}
