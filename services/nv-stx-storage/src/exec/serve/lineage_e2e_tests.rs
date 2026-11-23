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
//! - RACE ALLOW and RACE REVOKE (S3.5 key-on (c)): CP-019's guard-held pause (`set_guard_held_pause_for_test`, the
//!   `test-doubles` feature) holds the publication transaction open after its guard keys are locked and checked, while
//!   a separate pessimistic transaction commits. A write no guard names commits inside the pause and the output then
//!   publishes; a bucket policy change of `photos` never interleaves with it: the revoke waits for the guard locks and
//!   commits after the output (read at the revoke's commit ts - 1), or commits first and the publication is refused
//!   `AUZ_POLICY_CHANGED` with nothing written.
//!
//! - CT-AUZ-34 SECOND BUCKET (operator Q11; SEAM-16 owner nv-stx6's ruling): the same source's output under a binding
//!   whose grant is the namespace's second bucket `derived`'s ([`second_bucket_halves`]): revoked between the sink's
//!   first read and the publication transaction (refused, nothing in `derived`), an expiry at an unsynchronised grant
//!   clock (deferred, nothing written), and a live grant (the output, its version and `0x17` row in `derived`, naming
//!   the source bucket, key and version).
//! - S3.9 P5 VERSIONED SOURCE (SEAM-16 owner nv-stx6's ruling; last, as it turns `photos` Enabled):
//!   [`versioned_halves`]: two versions' outputs delivered in reverse order are two keys, each one versioned version
//!   naming its own source versionId; a duplicate delivery writes no second version; a source deleted before the job
//!   publishes nothing.
//!
//! A sibling `#[ignore]` measurement (`s35_stripe0_serialisation_measure_on_pinned_tikv_pd`, never a gate) publishes
//! eight lineage-on outputs concurrently into one bucket, then eight with the key off, and logs the timings.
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
use std::sync::atomic::{AtomicU64, AtomicUsize};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use nv_stx_cp_014_xfs_store::lifecycle::{OpenPool, XfsLifecycle, XfsLifecycleConfig};
use nv_stx_cp_019_tikv_metadata::authority::GuardHeldPause;
use nv_stx_cp_019_tikv_metadata::bed_source::{
    BedConfigSource, DevTrustDomain, SCHEMA, SharedBedSource,
};
use nv_stx_cp_019_tikv_metadata::client::{MetaCaBundle, MetaLink, MetaTls};
use nv_stx_cp_019_tikv_metadata::record_value::encode_owned;
use nv_stx_cp_019_tikv_metadata::test_doubles::{
    put_raw_rows, put_raw_rows_locked, scan_raw_rows, scan_raw_rows_at_version,
};
use nv_stx_encoded_store::pool::{Attachment, PoolLifecycle as _, PoolRegistration};
use nv_stx_errors::{auz, ext, io};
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
    proposal_job(source, (JOB, [0x1D; 32]))
}

// ---- CT-AUZ-34 (operator Q11): derived output into a SECOND bucket of the namespace -------------------------------

/// The second bucket `derived` of the namespace (owned by `OWNER`, unversioned, no folder), where the grants below send
/// the output.
const SECOND: u8 = 0x45;
/// The job's binding, which every second-bucket grant names.
const SECOND_BINDING: [u8; 16] = [0x4B; 16];
/// `derived`'s bucket policy generation as seeded.
const SECOND_POLICY: u64 = 3;
/// The second bucket's grants: revoked between the owner read and the publication; with an expiry (judged at an
/// unsynchronised clock); live (ALLOW).
const GRANT_REVOKED: [u8; 16] = [0xD9; 16];
const GRANT_EXPIRING: [u8; 16] = [0xDA; 16];
const GRANT_LIVE: [u8; 16] = [0xDB; 16];
/// Each second-bucket case's own job (`JOB` with its last byte set).
const SECOND_JOBS: [u8; 3] = [0x60, 0x61, 0x62];

fn second() -> BucketId {
    BucketId::from_bytes([SECOND; 16]).unwrap()
}

fn second_job(i: usize) -> ([u8; 16], [u8; 32]) {
    let (mut job, mut idem) = (JOB, [0x1D; 32]);
    job[15] = SECOND_JOBS[i];
    idem[31] = SECOND_JOBS[i];
    (job, idem)
}

/// `derived`'s context as its BucketRecord carries it.
fn second_context() -> BucketContext {
    BucketContext {
        bucket: second(),
        ..photos_context()
    }
}

/// The rows of `derived`: its catalog entry, record (unversioned, owner `OWNER`), bucket stripe 0 and a policy document
/// naming nobody (the owner-only base decides for its owner), as encoded logical rows.
fn second_bucket_rows() -> Vec<(Vec<u8>, Vec<u8>)> {
    use nv_stx_metadata::authority::{BucketNameKey, BucketPolicyDocumentKey};
    use nv_stx_metadata::records::policy_state::{BucketNameEntry, PolicyDocument};
    let s = scope();
    let row = |k: Vec<u8>, v: Vec<u8>| (k, v);
    let name = BucketNameKey {
        name: b"derived".to_vec(),
    }
    .encode_in(&s)
    .unwrap();
    let record = BucketRecordKey { bucket: second() }.encode_in(&s).unwrap();
    let stripe = PolicyStripeKey {
        scope: StripeScope::Bucket(second()),
        stripe: 0,
    }
    .encode_in(&s)
    .unwrap();
    let doc = BucketPolicyDocumentKey { bucket: second() }
        .encode_in(&s)
        .unwrap();
    vec![
        row(
            name.clone(),
            encode_owned(
                &s,
                &name,
                &BucketNameEntry {
                    bucket_id: vec![SECOND; 16],
                    owner_principal: vec![fx::OWNER; 16],
                    generation: 5,
                    encryption_profile: vec![0x0E; 16],
                },
            )
            .unwrap(),
        ),
        row(
            record.clone(),
            encode_owned(
                &s,
                &record,
                &BucketRecord {
                    bucket_id: vec![SECOND; 16],
                    name: b"derived".to_vec(),
                    owner_principal: vec![fx::OWNER; 16],
                    created_at_ns: 1,
                    versioning: Versioning::Unversioned as i32,
                    encryption_profile: vec![0x0E; 16],
                    pipeline_generation: 2,
                    bucket_policy_generation: SECOND_POLICY,
                    state: BucketState::Active as i32,
                    context: second_context().to_cbe_vec(),
                    provider_attachment: Vec::new(),
                    folders_ever: false,
                    require_whole_sha256: false,
                },
            )
            .unwrap(),
        ),
        row(
            stripe.clone(),
            encode_owned(
                &s,
                &stripe,
                &PolicyStripe {
                    policy_generation: SECOND_POLICY,
                },
            )
            .unwrap(),
        ),
        row(
            doc.clone(),
            encode_owned(
                &s,
                &doc,
                &PolicyDocument {
                    document: br#"{"version":"nv-stx-bucket-policy/1","statements":[]}"#.to_vec(),
                },
            )
            .unwrap(),
        ),
    ]
}

/// A grant `grant` that `derived`'s owner issued for `derived` and the release, claimed at bind by [`SECOND_BINDING`],
/// in `state` at `generation`, expiring at `expires_at_ms` (0: never), as an encoded logical row.
fn second_grant_row(
    grant: [u8; 16],
    state: GrantState,
    generation: u64,
    expires_at_ms: u64,
) -> (Vec<u8>, Vec<u8>) {
    let s = scope();
    let k = DestinationGrantKey {
        grant: DestinationGrantId::from_bytes(grant).unwrap(),
    }
    .encode_in(&s)
    .unwrap();
    let g = DestinationGrant {
        grant_id: grant.to_vec(),
        bucket: second().as_bytes().to_vec(),
        release_digest: ext().release_digest.to_vec(),
        binding_id: SECOND_BINDING.to_vec(),
        binding_generation: 1,
        actions: vec![ACTION_DERIVED_CREATE.into()],
        granted_by: vec![fx::OWNER; 16],
        created_ms: 1_000,
        expires_at_ms,
        generation,
        state: u32::from(state.code()),
        revoked_ms: if state == GrantState::Revoked {
            2_000
        } else {
            0
        },
        // (S3.9 1b) issued for outputs read from `photos`, to the binding owner `READER`, who claimed it at bind
        source_bucket: photos().as_bytes().to_vec(),
        grantee: reader().as_bytes().to_vec(),
    };
    let v = encode_owned(&s, &k, &g).unwrap();
    (k, v)
}

/// The proposal of `ALLOWED_SOURCE`'s output (source in `photos`) by second-bucket case `i`'s job, under the binding
/// [`SECOND_BINDING`] whose field 17 names `grant`.
fn second_proposal(i: usize, grant: [u8; 16]) -> DerivedOutputProposal {
    DerivedOutputProposal {
        grant: nv_stx_extension_api::publication::OutputGrant::Binding {
            grant: Some(DestinationGrantId::from_bytes(grant).unwrap()),
            binding: SECOND_BINDING,
            release_digest: ext().release_digest,
        },
        ..proposal_job(ALLOWED_SOURCE, second_job(i))
    }
}

/// The race halves' and the measurement's own sources (`photos/...`, which `READER` may read), each with its own job.
const RACE_ALLOW: u8 = 1;
const RACE_REVOKE: u8 = 2;
/// The measurement's lineage-on and lineage-off sources: `MEASURE_ON + i` and `MEASURE_OFF + i`, `i < MEASURE_N`.
const MEASURE_ON: u8 = 10;
const MEASURE_OFF: u8 = 30;
const MEASURE_N: u8 = 8;

/// Extra source `i`'s key, its job's id and the job's idempotency key.
fn extra(i: u8) -> (Vec<u8>, ([u8; 16], [u8; 32])) {
    let (mut job, mut idem) = (JOB, [0x1D; 32]);
    job[15] = i;
    idem[31] = i;
    (format!("photos/extra-{i}.jpg").into_bytes(), (job, idem))
}

fn proposal_job(source: &[u8], (job, idempotency): ([u8; 16], [u8; 32])) -> DerivedOutputProposal {
    DerivedOutputProposal {
        bucket: photos(),
        source_key: source.to_vec(),
        source_generation: SOURCE_GENERATION,
        // (S3.9 P5) the delivery's source version: `photos` is unversioned, so its null version
        source_version: Some(nv_stx_types::version::PublicVersionId::Null),
        output: DerivedOutput {
            key: out_key(source),
            content_type: b"text/plain".to_vec(),
            body: b"derived".to_vec(),
        },
        idempotency,
        job: JobFence { job, fence: FENCE },
        // (S4.7, SEAM-14 §3.16, merged from main) the invoking principal's product decision runs before the lineage
        // owner read: the bucket's owner, whose PutObject the CP-018 fixture allows
        invoker: Some(fx::p(fx::OWNER)),
        // the bed's dev gate has no binding record: the sink's own `[dev_gate] output_grant`
        grant: nv_stx_extension_api::publication::OutputGrant::Host,
    }
}

/// `photos`' policy generation as seeded (the CP-018 search fixture's, on its BucketRecord and every bucket stripe).
const BUCKET_POLICY: u64 = 9;

/// `photos`' BucketRecord `0x03` (unversioned; S3.9 P5's halves turn it Enabled last) at bucket policy `generation`,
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
        require_whole_sha256: false,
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
    // S3.5 key-on (c): the race halves' and the measurement's sources, each a committed version at SOURCE_GENERATION
    let extras: Vec<u8> = [RACE_ALLOW, RACE_REVOKE]
        .into_iter()
        .chain((0..MEASURE_N).flat_map(|i| [MEASURE_ON + i, MEASURE_OFF + i]))
        .collect();
    for i in &extras {
        let (src, _) = extra(*i);
        fx::object(&mut m, std::str::from_utf8(&src).unwrap(), "image/jpeg");
    }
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
        source_bucket: Vec::new(),
        grantee: Vec::new(),
    };
    put(k.clone(), encode_owned(&s, &k, &grant).unwrap());
    // CT-AUZ-34: the second bucket and its three grants, all live and each in the state CP-019's claim at bind writes
    // (issued at generation 1, claimed by the binding: its ID, binding generation 1, generation 2; the claim itself is
    // CP-019's `ct_auz_34_*` bind tests)
    for (k, v) in second_bucket_rows() {
        put(k, v);
    }
    for (grant, expires) in [
        (GRANT_REVOKED, 0),
        (GRANT_EXPIRING, 4_102_444_800_000),
        (GRANT_LIVE, 0),
    ] {
        let (k, v) = second_grant_row(grant, GrantState::Active, 2, expires);
        put(k, v);
    }
    for (job, idem) in core::iter::once((JOB, [0x1D; 32]))
        .chain(extras.iter().map(|i| extra(*i).1))
        .chain((0..SECOND_JOBS.len()).map(second_job))
        .chain((0..P5_JOBS.len()).map(p5_job))
    {
        let (k, v) = job_row(job, idem);
        put(k, v);
    }
    m.stored_rows()
}

/// The leased Job `job` (fence `FENCE`, idempotency `idem`) as an encoded row.
fn job_row(job_id: [u8; 16], idem: [u8; 32]) -> (Vec<u8>, Vec<u8>) {
    let s = scope();
    let k = JobKey {
        job: JobId::from_bytes(job_id).unwrap(),
    }
    .encode_in(&s)
    .unwrap();
    let job = Job {
        job_id: job_id.to_vec(),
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
        idempotency_key: idem.to_vec(),
        ..Job::default()
    };
    let v = encode_owned(&s, &k, &job).unwrap();
    (k, v)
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
/// `ALLOC.desc`, as the bed's pool initialiser lays them out), opened by CP-014's `bed_plain_dir` lifecycle.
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
            pool_generation: None,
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
    fn hosted(self: Arc<Self>, engine: Erased, store: Erased) {
        *self.0.lock().unwrap() = Some((engine, store));
    }
}

/// Every `(key, value)` of the namespace's key range, read raw at one fresh timestamp.
async fn scan_ns(meta: &SharedAuthority) -> Result<Vec<(Vec<u8>, Vec<u8>)>, Failure> {
    scan_ns_at(meta, None).await
}

/// [`scan_ns`] at the TSO `at` (`None`: a fresh one).
async fn scan_ns_at(
    meta: &SharedAuthority,
    at: Option<u64>,
) -> Result<Vec<(Vec<u8>, Vec<u8>)>, Failure> {
    let s = scope();
    let mut lo = vec![0x01, 0x30];
    lo.extend_from_slice(s.tenant.as_bytes());
    lo.extend_from_slice(s.namespace.as_bytes());
    let hi = nv_stx_metadata::key::strinc(&lo).map_err(|e| Failure::NoData(e.to_string()))?;
    let rows = match at {
        None => scan_raw_rows(meta.authority(), lo, hi, 10_000).await,
        Some(v) => scan_raw_rows_at_version(meta.authority(), lo, hi, 10_000, v).await,
    }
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
    version_prefix_in(photos(), key)
}

/// [`version_prefix`] of `key` in `bucket` (CT-AUZ-34: the second bucket).
fn version_prefix_in(bucket: BucketId, key: &[u8]) -> Vec<u8> {
    let s = scope();
    let k = |g: u8| {
        ObjectVersionKey {
            bucket,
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
    sink_with: &impl Fn(Option<BetweenHook>) -> DerivedSink<SharedBedSource>,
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
    // (XO ruling (a), 16 Nov 2026, #2384's merge of main) a bucket policy change is also rechecked by S4.7's product
    // decision gate in the same transaction, which may refuse first as Retry(IO_PUBLISH_CONFLICT): either retry refusal
    // before any write is right, and the raw scan below stays the oracle. A membership revoke is the lineage
    // PolicyGuards' alone, so it stays pinned to AUZ_POLICY_CHANGED
    let refused = got == Err(PublishFailure::Retry(auz::AUZ_POLICY_CHANGED))
        || (case.starts_with("BucketPolicy")
            && got == Err(PublishFailure::Retry(io::IO_PUBLISH_CONFLICT)));
    check(refused, || {
        format!(
            "{case}: publish answered {got:?}, not a retry refusal (AUZ_POLICY_CHANGED, or IO_PUBLISH_CONFLICT for a bucket policy change)"
        )
    })?;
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

/// The handles `ExecHost::derived_sink` passes, over one connected and seeded store and one real pool.
struct Bed {
    meta: SharedAuthority,
    reads: Arc<ExecReads<SharedAuthority, SharedBedSource>>,
    data: Arc<OnceLock<DataPath>>,
    sealer: Arc<AuditSealer>,
    reclaim: Arc<Reclaimer>,
    lineage: LineageBinding,
    pool_root: PathBuf,
    /// What storage's `GetHost` hosted (the pool stays open while it lives).
    _hosted: crate::engines::Hosted,
}

impl Bed {
    /// The sink as `ExecHost::derived_sink` builds it, with `lineage` (the key on, `READER` owning the binding) or not,
    /// and the `between` test seam (S3.5 key-on item 7: awaited after the owner read, before the publication
    /// transaction).
    fn sink(
        &self,
        lineage: Option<LineageBinding>,
        between: Option<BetweenHook>,
    ) -> DerivedSink<SharedBedSource> {
        DerivedSink {
            meta: self.meta.clone(),
            reads: self.reads.clone(),
            data: self.data.clone(),
            service: service(),
            keys: nv_stx_kms_client::KeyProviderHandle::Absent,
            limits: EngineLimits::DEFAULT,
            sealer: self.sealer.clone(),
            index: None,
            reclaim: self.reclaim.clone(),
            grant: Some(DestinationGrantId::from_bytes(GRANT).unwrap()),
            now_ms: bed_now_ms,
            stamp: crate::stamp::StampClock::Bed,
            ext: ext(),
            bench: None,
            lineage,
            // (S4.7, merged from main) no bucket here has a folder, so the folder clock is never read
            time: Arc::new(|| None),
            authz: Some(crate::meta_serve::cp018_providers(fx::release())),
            metered: false,
            retention_time: crate::exec::derived::product_retention_time,
            between,
        }
    }
}

/// Connects to the run's PD, seeds the store and opens the pool: the [`Bed`] every half and the measurement use.
async fn bed(t: &real_tikv::RealTikv, rt: tokio::runtime::Handle) -> Result<Bed, Failure> {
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
    let hosted = crate::pools::GetHost::new(meta.clone(), rt)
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
        homes_round_robin: AtomicU64::new(0),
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
    Ok(Bed {
        meta,
        reads,
        data,
        sealer,
        reclaim,
        lineage,
        pool_root: mount.join(nv_stx_cp_014_xfs_store::probe::POOL_ROOT),
        _hosted: hosted,
    })
}

/// The halves over one connected store and one built sink.
async fn halves(
    t: &real_tikv::RealTikv,
    rt: tokio::runtime::Handle,
) -> Result<Vec<String>, Failure> {
    let s = scope();
    let bed = bed(t, rt).await?;
    let (meta, lineage, pool_root) = (bed.meta.clone(), bed.lineage, bed.pool_root.clone());
    // S3.5 key-on item 7: the same sink, with `between` awaited after the owner read and before the publication
    // transaction (the only difference between the halves' sinks)
    let sink_with = |between: Option<BetweenHook>| bed.sink(Some(lineage), between);
    let sink = sink_with(None);
    let source = source_ctx();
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
    let line = check_published(
        &meta,
        &rows2,
        ALLOWED_SOURCE,
        &allowed,
        &lineage,
        "ALLOW",
        1,
    )?;
    report.push(line);

    // S3.5 key-on (c): the races inside the open publication transaction (CP-019's guard-held pause)
    report.push(race_allow(&bed, &source).await?);
    report.push(race_revoke(&bed, &source).await?);
    // CT-AUZ-34: the same source's output into the second bucket of the namespace
    report.extend(second_bucket_halves(&bed, &source).await?);
    // S3.9 P5: last, as it turns `photos` Enabled: derived output from a versioned source into a versioned bucket
    report.extend(versioned_halves(&bed, &source).await?);
    Ok(report)
}

// ---- S3.9 P5 (SEAM-16 owner nv-stx6's ruling): derived output from a VERSIONED source -----------------------------

/// The P5 jobs (`JOB` with its last byte set): version 2's output, version 1's, a deleted source's, and a fresh job
/// re-deriving version 1's output key.
const P5_JOBS: [u8; 4] = [0x70, 0x71, 0x72, 0x73];
/// Versions 1 and 2 of `ALLOWED_SOURCE` once `photos` is Enabled (the deliveries' generations), and a version 3 whose
/// row was gone when its event was read.
const P5_V1: [u8; 16] = [0x71; 16];
const P5_V2: [u8; 16] = [0x72; 16];
const P5_V3: [u8; 16] = [0x73; 16];

fn p5_job(i: usize) -> ([u8; 16], [u8; 32]) {
    let (mut job, mut idem) = (JOB, [0x1D; 32]);
    job[15] = P5_JOBS[i];
    idem[31] = P5_JOBS[i];
    (job, idem)
}

/// CP-008's output key for version `seq` of `ALLOWED_SOURCE` (`.nvstx-derived/cp-008/<key>/v<seq>.summary.json`).
fn cp008_key(seq: u64) -> Vec<u8> {
    format!(".nvstx-derived/cp-008/photos/1.jpg/v{seq}.summary.json").into_bytes()
}

/// P5 job `job`'s proposal of version `seq`'s output, of the source version `generation` of `ALLOWED_SOURCE`; `named`:
/// the host named it (versioned) from its row, else the row was gone when the event was read and it named none.
fn p5_proposal(job: usize, seq: u64, generation: [u8; 16], named: bool) -> DerivedOutputProposal {
    use nv_stx_types::version::{PublicVersionId, VersionToken};
    DerivedOutputProposal {
        source_generation: generation,
        source_version: named.then(|| {
            PublicVersionId::Versioned(VersionToken::of(
                InternalGenerationId::from_bytes(generation).unwrap(),
            ))
        }),
        output: DerivedOutput {
            key: cp008_key(seq),
            content_type: b"application/json".to_vec(),
            body: format!("{{\"version_seq\":{seq}}}").into_bytes(),
        },
        ..proposal_job(ALLOWED_SOURCE, p5_job(job))
    }
}

/// Version `seq`'s output in `rows` (a raw scan): its head and its version rows, decoded.
fn p5_versions(
    meta: &SharedAuthority,
    rows: &[(Vec<u8>, Vec<u8>)],
    seq: u64,
) -> Result<(Option<ObjectHead>, Vec<ObjectVersion>), Failure> {
    let out = cp008_key(seq);
    let head_key = meta.authority().placement().store_key(
        ObjectHeadKey {
            bucket: photos(),
            key: ObjectKey::from_wire_bytes(&out).unwrap(),
        }
        .encode_in(&scope())
        .unwrap(),
    );
    let head = match rows.iter().find(|(k, _)| *k == head_key) {
        Some((k, v)) => Some(decode::<ObjectHead>(k, v)?.0),
        None => None,
    };
    let vp = version_prefix(&out);
    let versions = rows
        .iter()
        .filter(|(k, _)| k.starts_with(&vp))
        .map(|(k, v)| decode::<ObjectVersion>(k, v).map(|(r, _)| r))
        .collect::<Result<Vec<_>, _>>()?;
    Ok((head, versions))
}

/// ALLOW check of version `seq`'s output: `got` is a fresh version, the only version at its key, the head's current, a
/// `versioned` version (public kind 2, the bucket Enabled), whose metadata names `want_id` (the source's versionId,
/// written here by hand from the generation's canonical base32, never by `PublicVersionId`) and kind `versioned`.
fn p5_check(
    meta: &SharedAuthority,
    rows: &[(Vec<u8>, Vec<u8>)],
    seq: u64,
    got: &Result<PublishedVersion, PublishFailure>,
    want_id: &str,
) -> Result<String, Failure> {
    let half = format!("S39-P5 ALLOW (v{seq})");
    let published = match got {
        Ok(PublishedVersion {
            generation,
            replayed: false,
            ..
        }) => *generation,
        other => {
            return Err(Failure::Product(format!(
                "{half}: publish answered {other:?}, not a fresh version"
            )));
        }
    };
    let (head, versions) = p5_versions(meta, rows, seq)?;
    check(
        head.as_ref()
            .is_some_and(|h| h.current == published.to_vec()),
        || format!("{half}: the output key's head does not name the published version"),
    )?;
    let [version] = versions.as_slice() else {
        return Err(Failure::Product(format!(
            "{half}: {} versions at the output key, not one",
            versions.len()
        )));
    };
    check(version.generation == published.to_vec(), || {
        format!("{half}: the one version is not the published one")
    })?;
    // PublicVersionKind 2: versioned (a new versionId), never the unversioned null version
    check(version.public_version == 2, || {
        format!(
            "{half}: public_version {}, not versioned",
            version.public_version
        )
    })?;
    let meta_of: Vec<(&[u8], &[u8])> = version
        .user_metadata
        .iter()
        .map(|e| (e.name.as_slice(), e.value.as_slice()))
        .collect();
    let want: Vec<(&[u8], &[u8])> = vec![
        (b"nvstx-source-version-id", want_id.as_bytes()),
        (b"nvstx-source-version-kind", b"versioned"),
    ];
    check(meta_of == want, || {
        format!(
            "{half}: the output's lineage metadata {meta_of:?} does not name its own source version"
        )
    })?;
    let line = format!(
        "{half} E2E: publish -> Ok(generation {}); store read (raw scan): head current = it, 1 version at the \
         key, public_version {} (versioned), version_seq {}, source versionId {want_id}",
        hex(&published),
        version.public_version,
        version.version_seq,
    );
    println!("{line}");
    Ok(line)
}

/// S3.9 P5 over the real store: `photos` turned Enabled (its stored record with only `versioning` changed), and the
/// sink with lineage off (the source rows are the deliveries' word; the product's lineage metadata is on every output).
/// - ALLOW: two versions of `photos/1.jpg`, delivered in REVERSE order (version 2's job first): two output keys
///   (`…/v2…`, `…/v1…`), each a new versioned version, the only one at its key, naming its own source version.
/// - DENY (duplicate delivery): version 1's job delivered again answers its recorded output (`replayed`), and a fresh
///   job re-deriving the same key is refused `IO_PRECONDITION_FAILED`: still one version at that key.
/// - DENY (deleted before the job): a delivery naming no source version is refused `IO_NOT_FOUND` with the store and the
///   pool unchanged: nothing published, nothing substituted.
async fn versioned_halves(
    bed: &Bed,
    source: &nv_stx_types::context::RequestContext,
) -> Result<Vec<String>, Failure> {
    let s = scope();
    let meta = &bed.meta;
    // `photos` Enabled: its record as stored now, with only `versioning` changed
    let k = BucketRecordKey { bucket: photos() }.encode_in(&s).unwrap();
    let placed = meta.authority().placement().store_key(k.clone());
    let rows = scan_ns(meta).await?;
    let (_, v) = rows
        .iter()
        .find(|(rk, _)| *rk == placed)
        .ok_or_else(|| Failure::NoData("S39-P5: no stored photos BucketRecord".into()))?;
    let (mut rec, _) = decode::<BucketRecord>(&placed, v)?;
    rec.versioning = Versioning::Enabled as i32;
    let v = encode_owned(&s, &k, &rec).unwrap();
    put_raw_rows(meta.authority(), vec![(placed, v)])
        .await
        .map_err(|e| Failure::NoData(format!("S39-P5: turn photos Enabled: {:?}", e.code())))?;
    let sink = bed.sink(None, None);
    let mut report = Vec::new();

    // ALLOW: reverse order, version 2 first, then version 1
    let v2 = sink
        .publish_derived(source, &p5_proposal(0, 2, P5_V2, true))
        .await;
    let v1 = sink
        .publish_derived(source, &p5_proposal(1, 1, P5_V1, true))
        .await;
    let rows = scan_ns(meta).await?;
    report.push(p5_check(
        meta,
        &rows,
        2,
        &v2,
        "13je9s74wkje9s74wkje9s74wkj",
    )?);
    report.push(p5_check(
        meta,
        &rows,
        1,
        &v1,
        "13he5rq2wbhe5rq2wbhe5rq2wbh",
    )?);
    let first = v1.as_ref().map(|v| v.generation).unwrap_or_default();

    // DENY: version 1's delivery again (its job): the recorded output, no second version
    let again = sink
        .publish_derived(source, &p5_proposal(1, 1, P5_V1, true))
        .await;
    // DENY: a fresh job re-deriving version 1's key: refused, no second version
    let fresh = sink
        .publish_derived(source, &p5_proposal(3, 1, P5_V1, true))
        .await;
    let rows = scan_ns(meta).await?;
    let (head, versions) = p5_versions(meta, &rows, 1)?;
    let line = format!(
        "S39-P5 E2E DENY (duplicate delivery): same job -> {again:?}; a fresh job on the same key -> {fresh:?}; store \
         read (raw scan): versions at the v1 key {}, head current {}",
        versions.len(),
        head.as_ref()
            .map_or_else(|| "none".into(), |h| hex(&h.current)),
    );
    println!("{line}");
    check(
        matches!(&again, Ok(PublishedVersion { generation, replayed: true, .. }) if *generation == first),
        || format!("{line}: the same job's redelivery is not its recorded output"),
    )?;
    check(
        fresh == Err(PublishFailure::Refused(io::IO_PRECONDITION_FAILED)),
        || format!("{line}: a fresh job re-deriving the key is not refused IO_PRECONDITION_FAILED"),
    )?;
    check(
        versions.len() == 1 && head.is_some_and(|h| h.current == first.to_vec()),
        || format!("{line}: the v1 output key holds a second version or another current"),
    )?;
    report.push(line);

    // DENY: version 3's row was gone when its event was read (deleted before the job): refused, nothing written
    let (before, files_before) = (scan_ns(meta).await?, files(&bed.pool_root));
    let gone = sink
        .publish_derived(source, &p5_proposal(2, 3, P5_V3, false))
        .await;
    let (after, files_after) = (scan_ns(meta).await?, files(&bed.pool_root));
    let (head3, versions3) = p5_versions(meta, &after, 3)?;
    let line = format!(
        "S39-P5 E2E DENY (source deleted before the job): publish -> {gone:?}; store read (raw scan): after == before \
         {}; v3 key head {} versions {}; pool files before {} after {}",
        after == before,
        head3.is_some(),
        versions3.len(),
        files_before.len(),
        files_after.len(),
    );
    println!("{line}");
    check(
        gone == Err(PublishFailure::Refused(io::IO_NOT_FOUND))
            && after == before
            && files_after == files_before,
        || format!("{line}: a deleted source's output was not refused with nothing written"),
    )?;
    report.push(line);
    Ok(report)
}

/// The grant clock of a host whose clock is not synchronised (`derived::synced_now_ms`'s answer then).
fn unknown_clock() -> u64 {
    crate::exec::derived::CLOCK_UNKNOWN_MS
}

/// CT-AUZ-34 (operator Q11; SEAM-16 owner nv-stx6's ruling), over the real store: `ALLOWED_SOURCE` in `photos` (which
/// the binding owner `READER` may read) published under the binding [`SECOND_BINDING`] whose grant is `derived`'s.
/// - DENY (revoked between bind and publish): the grant is live at the sink's first read and revoked (its row,
///   generation 2) by the `between` hook before the publication transaction: the transaction's locked re-read refuses
///   `EXT_CAPABILITY_DENIED`; the raw scan is the store before plus the revoke only, with nothing in `derived`.
/// - DEFER (unevaluable): a grant with an expiry at a grant clock that is not synchronised: `Retry(ERR_DEPENDENCY_
///   UNAVAILABLE)`, the store unchanged, nothing in `derived`.
/// - DENY (S3.9 1a on 1b, grantee disabled between claim and publish): the grant names source `photos` and grantee
///   `READER`; the hook commits `READER`'s mirror inactive before the publication transaction, whose locked grantee
///   read refuses `EXT_CAPABILITY_DENIED`, nothing in `derived` (lineage off, so no owner-read guard refuses first).
/// - ALLOW: a live grant naming `photos` and `READER`, the grantee an active member again: the output's head, its
///   version with field 24 and its `0x17` row are in `derived`, read back from the raw scan, the row naming the source
///   bucket `photos`, key and version.
async fn second_bucket_halves(
    bed: &Bed,
    source: &nv_stx_types::context::RequestContext,
) -> Result<Vec<String>, Failure> {
    let s = scope();
    let meta = &bed.meta;
    let out = out_key(ALLOWED_SOURCE);
    let head = meta.authority().placement().store_key(
        ObjectHeadKey {
            bucket: second(),
            key: ObjectKey::from_wire_bytes(&out).unwrap(),
        }
        .encode_in(&s)
        .unwrap(),
    );
    let vp = version_prefix_in(second(), &out);
    let in_second = |rows: &[(Vec<u8>, Vec<u8>)]| {
        (
            rows.iter().filter(|(k, _)| *k == head).count(),
            rows.iter().filter(|(k, _)| k.starts_with(&vp)).count(),
        )
    };
    let lineage_rows = |rows: &[(Vec<u8>, Vec<u8>)]| {
        rows.iter()
            .filter(|(k, _)| family_of(k) == Some(<DerivedArtifact as Record>::FAMILY))
            .count()
    };
    let mut report = Vec::new();

    // DENY: the claimed grant revoked between the sink's first read and the publication transaction
    let (k, v) = second_grant_row(GRANT_REVOKED, GrantState::Revoked, 3, 0);
    let placed = vec![(meta.authority().placement().store_key(k), v)];
    let failed = Arc::new(Mutex::new(None));
    let ran = Arc::new(AtomicUsize::new(0));
    let sink = bed.sink(
        Some(bed.lineage),
        Some(commit_between(
            meta,
            placed.clone(),
            failed.clone(),
            ran.clone(),
        )),
    );
    let (before, files_before) = (scan_ns(meta).await?, files(&bed.pool_root));
    let got = sink
        .publish_derived(source, &second_proposal(0, GRANT_REVOKED))
        .await;
    if let Some(e) = failed.lock().unwrap().take() {
        return Err(Failure::NoData(format!(
            "CT-AUZ-34 revoke: the hook's write: {e}"
        )));
    }
    let (after, files_after) = (scan_ns(meta).await?, files(&bed.pool_root));
    let mut expect = before.clone();
    for (k, v) in &placed {
        match expect.iter_mut().find(|(ek, _)| ek == k) {
            Some(row) => row.1 = v.clone(),
            None => expect.push((k.clone(), v.clone())),
        }
    }
    expect.sort_by(|a, b| a.0.cmp(&b.0));
    let line = format!(
        "CT-AUZ-34 E2E DENY (grant revoked between bind and publish): hook ran {}; publish -> {got:?}; store read \
         (raw scan): after == before + the revoke only: {}; in derived (head, versions): {:?}; 0x17 rows before {} \
         after {}; pool files before {} after {}",
        ran.load(std::sync::atomic::Ordering::SeqCst),
        after == expect,
        in_second(&after),
        lineage_rows(&before),
        lineage_rows(&after),
        files_before.len(),
        files_after.len(),
    );
    println!("{line}");
    report.push(line);
    check(ran.load(std::sync::atomic::Ordering::SeqCst) == 1, || {
        "CT-AUZ-34 revoke: the hook did not run once".into()
    })?;
    check(
        got == Err(PublishFailure::Refused(ext::EXT_CAPABILITY_DENIED)),
        || {
            format!(
                "CT-AUZ-34 revoke: publish answered {got:?}, not Refused(EXT_CAPABILITY_DENIED)"
            )
        },
    )?;
    check(after == expect && in_second(&after) == (0, 0), || {
        "CT-AUZ-34 revoke: the refused publish wrote into the store or the second bucket".into()
    })?;
    check(files_before == files_after, || {
        "CT-AUZ-34 revoke: the refused publish wrote to the pool".into()
    })?;

    // DEFER: the expiring grant at a grant clock that is not synchronised
    let mut sink = bed.sink(Some(bed.lineage), None);
    sink.now_ms = unknown_clock;
    let (before, files_before) = (scan_ns(meta).await?, files(&bed.pool_root));
    let got = sink
        .publish_derived(source, &second_proposal(1, GRANT_EXPIRING))
        .await;
    let (after, files_after) = (scan_ns(meta).await?, files(&bed.pool_root));
    let line = format!(
        "CT-AUZ-34 E2E DEFER (unevaluable recheck): publish -> {got:?}; store unchanged {}; in derived (head, \
         versions): {:?}; pool files unchanged {}",
        before == after,
        in_second(&after),
        files_before == files_after,
    );
    println!("{line}");
    report.push(line);
    check(
        got == Err(PublishFailure::Retry(
            nv_stx_errors::err::ERR_DEPENDENCY_UNAVAILABLE,
        )),
        || {
            format!(
                "CT-AUZ-34 defer: publish answered {got:?}, not Retry(ERR_DEPENDENCY_UNAVAILABLE)"
            )
        },
    )?;
    check(
        before == after && in_second(&after) == (0, 0) && files_before == files_after,
        || "CT-AUZ-34 defer: the deferred publish wrote something".into(),
    )?;

    // DENY (S3.9 1a on 1b, nv-stx7's NOD 1): the grantee `READER` disabled between the claim and the publish (its
    // mirror at generation 7, inactive, committed by the hook before the publication transaction). Lineage off, so no
    // owner-read guard stands in for the check: the transaction's locked grantee read refuses, nothing in `derived`
    let disabled = vec![{
        let (k, v) = owner_mirror(7, false);
        (meta.authority().placement().store_key(k), v)
    }];
    let failed = Arc::new(Mutex::new(None));
    let ran = Arc::new(AtomicUsize::new(0));
    let sink = bed.sink(
        None,
        Some(commit_between(
            meta,
            disabled.clone(),
            failed.clone(),
            ran.clone(),
        )),
    );
    let (before, files_before) = (scan_ns(meta).await?, files(&bed.pool_root));
    let got = sink
        .publish_derived(source, &second_proposal(2, GRANT_LIVE))
        .await;
    if let Some(e) = failed.lock().unwrap().take() {
        return Err(Failure::NoData(format!(
            "S39 grantee disabled: the hook's write: {e}"
        )));
    }
    let (after, files_after) = (scan_ns(meta).await?, files(&bed.pool_root));
    let mut expect = before.clone();
    for (k, v) in &disabled {
        match expect.iter_mut().find(|(ek, _)| ek == k) {
            Some(row) => row.1 = v.clone(),
            None => expect.push((k.clone(), v.clone())),
        }
    }
    expect.sort_by(|a, b| a.0.cmp(&b.0));
    let line = format!(
        "S39 E2E DENY (grantee disabled between claim and publish): hook ran {}; publish -> {got:?}; store read (raw \
         scan): after == before + the disable only: {}; in derived (head, versions): {:?}; pool files unchanged {}",
        ran.load(std::sync::atomic::Ordering::SeqCst),
        after == expect,
        in_second(&after),
        files_before == files_after,
    );
    println!("{line}");
    report.push(line);
    check(ran.load(std::sync::atomic::Ordering::SeqCst) == 1, || {
        "S39 grantee disabled: the hook did not run once".into()
    })?;
    check(
        got == Err(PublishFailure::Refused(ext::EXT_CAPABILITY_DENIED)),
        || {
            format!(
                "S39 grantee disabled: publish answered {got:?}, not Refused(EXT_CAPABILITY_DENIED)"
            )
        },
    )?;
    check(
        after == expect && in_second(&after) == (0, 0) && files_before == files_after,
        || {
            "S39 grantee disabled: the refused publish wrote into the second bucket or the pool"
                .into()
        },
    )?;
    // the membership restored (generation 8, active) before the ALLOW
    let (k, v) = owner_mirror(8, true);
    put_raw_rows(
        meta.authority(),
        vec![(meta.authority().placement().store_key(k), v)],
    )
    .await
    .map_err(|e| Failure::NoData(format!("restore the grantee's mirror: {:?}", e.code())))?;

    // ALLOW: the live grant, its grantee an active member
    let sink = bed.sink(Some(bed.lineage), None);
    let count = lineage_rows(&scan_ns(meta).await?);
    let got = sink
        .publish_derived(source, &second_proposal(2, GRANT_LIVE))
        .await;
    let rows = scan_ns(meta).await?;
    let line = check_published_in(
        meta,
        &rows,
        second(),
        ALLOWED_SOURCE,
        &got,
        &bed.lineage,
        "CT-AUZ-34 ALLOW (second bucket)",
        count + 1,
    )?;
    report.push(line);
    Ok(report)
}

/// The published output of `source` in `rows` (a raw scan after `got`): `got` is a fresh version, the output's head
/// names it, its version carries field 24 and the `0x17` row it names records the source version and the binding, and
/// the namespace holds `lineage_count` `0x17` rows in all. Prints and answers the half's line.
fn check_published(
    meta: &SharedAuthority,
    rows2: &[(Vec<u8>, Vec<u8>)],
    source: &[u8],
    got: &Result<PublishedVersion, PublishFailure>,
    lineage: &LineageBinding,
    half: &str,
    lineage_count: usize,
) -> Result<String, Failure> {
    check_published_in(
        meta,
        rows2,
        photos(),
        source,
        got,
        lineage,
        half,
        lineage_count,
    )
}

/// [`check_published`] of an output published into `out_bucket` (CT-AUZ-34: the second bucket), whose source is
/// `source` in `photos`.
#[allow(
    clippy::too_many_arguments,
    reason = "check_published's facts and the output's bucket"
)]
fn check_published_in(
    meta: &SharedAuthority,
    rows2: &[(Vec<u8>, Vec<u8>)],
    out_bucket: BucketId,
    source: &[u8],
    got: &Result<PublishedVersion, PublishFailure>,
    lineage: &LineageBinding,
    half: &str,
    lineage_count: usize,
) -> Result<String, Failure> {
    let s = scope();
    let published = match got {
        Ok(PublishedVersion {
            generation,
            replayed: false,
            ..
        }) => *generation,
        other => {
            return Err(Failure::Product(format!(
                "{half}: publish answered {other:?}, not a fresh version"
            )));
        }
    };
    let lineage_rows = |rows: &[(Vec<u8>, Vec<u8>)]| {
        rows.iter()
            .filter(|(k, _)| family_of(k) == Some(<DerivedArtifact as Record>::FAMILY))
            .count()
    };
    let out = out_key(source);
    let okey = ObjectKey::from_wire_bytes(&out).unwrap();
    let head_key = meta.authority().placement().store_key(
        ObjectHeadKey {
            bucket: out_bucket,
            key: okey.clone(),
        }
        .encode_in(&s)
        .unwrap(),
    );
    let find = |k: &[u8]| rows2.iter().find(|(rk, _)| rk == k).map(|(_, v)| v.clone());
    let head_v = find(&head_key)
        .ok_or_else(|| Failure::Product(format!("{half}: no ObjectHead at the output key")))?;
    let (head, _) = decode::<ObjectHead>(&head_key, &head_v)?;
    check(head.current == published.to_vec(), || {
        format!(
            "{half}: the head's current {} is not the published {}",
            hex(&head.current),
            hex(&published)
        )
    })?;
    let generation = InternalGenerationId::from_bytes(published).unwrap();
    let version_key = ObjectVersionKey {
        bucket: out_bucket,
        key: okey.clone(),
        generation,
    }
    .encode_in(&s)
    .unwrap();
    let version_v = find(&version_key).ok_or_else(|| {
        Failure::Product(format!(
            "{half}: no ObjectVersion at the published generation"
        ))
    })?;
    let (version, body) = decode::<ObjectVersion>(&version_key, &version_v)?;
    let field24 = lineage_field_present(&body).map_err(|e| Failure::Product(e.to_string()))?;
    let artifact = version
        .lineage()
        .ok_or_else(|| Failure::Product(format!("{half}: the version carries no lineage_ref")))?;
    let row_key = DerivedArtifactKey {
        bucket: out_bucket,
        key: okey,
        generation,
        artifact,
    }
    .encode_in(&s)
    .unwrap();
    let row_v = find(&row_key).ok_or_else(|| {
        Failure::Product(format!("{half}: no 0x17 row at the version's lineage_ref"))
    })?;
    let (row, _) = decode::<DerivedArtifact>(&row_key, &row_v)?;
    let allow_line = format!(
        "S35-E2E {half}: publish -> Ok(generation {}); store read (raw scan): ObjectHead current {}; ObjectVersion \
         field 24 present {field24}, lineage_ref {}; 0x17 rows {}: artifact {}, sources [{}], binding {} generation \
         {}, release {}, hop {}",
        hex(&published),
        hex(&head.current),
        hex(&version.lineage_ref),
        lineage_rows(rows2),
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
    check(field24, || {
        format!("{half}: the version body has no field 24")
    })?;
    check(lineage_rows(rows2) == lineage_count, || {
        format!("{half}: not exactly {lineage_count} 0x17 rows")
    })?;
    check(
        row.sources
            == vec![SourceDependency {
                bucket_id: photos().as_bytes().to_vec(),
                key: source.to_vec(),
                generation: SOURCE_GENERATION.to_vec(),
            }],
        || format!("{half}: the 0x17 row does not name the source version"),
    )?;
    check(
        row.binding_id == lineage.binding.to_vec()
            && row.binding_generation == lineage.binding_generation
            && row.config_digest == lineage.config_digest.to_vec()
            && row.release_digest == ext().release_digest.to_vec()
            && row.hop_count == 1
            && row.artifact_id == artifact.as_bytes().to_vec(),
        || {
            format!(
                "{half}: the 0x17 row does not name the binding, release, hop 1 and its own artifact"
            )
        },
    )?;
    Ok(allow_line)
}

/// How long a race half holds the publication paused inside its open transaction: under the pinned client's 2 s
/// async-commit window from the start timestamp (vendored patch 0006: past it TiKV declines the one-phase commit and
/// the product retries the whole transaction in 2PC, seen with a 3 s hold), and well under the guard locks' 20 s TTL.
const HOLD: Duration = Duration::from_millis(1200);
/// How long the separate transaction retries a lock refusal before the race calls the locks stuck.
const WRITER_DEADLINE: Duration = Duration::from_secs(30);

/// What a race half's separate transaction saw.
#[derive(Debug, Default)]
struct Raced {
    attempts: usize,
    /// Each refused attempt's code (a lock it met, once the client's backoff was spent).
    refused: Vec<String>,
    /// Its commit timestamp and when the commit returned.
    committed: Option<(u64, Instant)>,
    gave_up: Option<String>,
    /// When the pause began and ended.
    pause: Option<(Instant, Instant)>,
    /// The namespace read raw at a fresh timestamp at the end of the pause (the publication still open).
    during: Option<Result<Rows, String>>,
}

/// Raw `(key, value)` rows as a scan returns them.
type Rows = Vec<(Vec<u8>, Vec<u8>)>;
/// `(commit ts, inside the pause, ms into the pause, pause ms)`.
type CommitSeen = (u64, bool, u128, u128);

/// One race (S3.5 key-on (c)): publishes extra source `i`'s output while CP-019's guard-held pause is set. When the
/// publication transaction pauses (its guard keys locked and checked, nothing sent or committed), a separate pessimistic
/// transaction starts committing `rows` (retried on a refusal until [`WRITER_DEADLINE`]); the pause ends after [`HOLD`]
/// or once that commit returned. Answers the publish result, how often the pause ran and what the transaction saw.
async fn race(
    bed: &Bed,
    source: &nv_stx_types::context::RequestContext,
    i: u8,
    rows: Vec<(Vec<u8>, Vec<u8>)>,
) -> Result<(Result<PublishedVersion, PublishFailure>, usize, Raced), Failure> {
    use std::sync::atomic::Ordering::SeqCst;
    let placed: Vec<(Vec<u8>, Vec<u8>)> = rows
        .into_iter()
        .map(|(k, v)| (bed.meta.authority().placement().store_key(k), v))
        .collect();
    let seen = Arc::new(Mutex::new(Raced::default()));
    let task: Arc<Mutex<Option<tokio::task::JoinHandle<()>>>> = Arc::default();
    let ran = Arc::new(AtomicUsize::new(0));
    let (meta, seen2, task2, ran2) = (bed.meta.clone(), seen.clone(), task.clone(), ran.clone());
    let pause: GuardHeldPause = Arc::new(move || {
        let (meta, seen, task, ran) = (meta.clone(), seen2.clone(), task2.clone(), ran2.clone());
        let (rows, probe) = (placed.clone(), meta.clone());
        Box::pin(async move {
            if ran.fetch_add(1, SeqCst) > 0 {
                return;
            }
            let start = Instant::now();
            let w = seen.clone();
            let writer = tokio::spawn(async move {
                loop {
                    w.lock().unwrap().attempts += 1;
                    match put_raw_rows_locked(meta.authority(), rows.clone()).await {
                        Ok(ts) => {
                            w.lock().unwrap().committed = Some((ts, Instant::now()));
                            return;
                        }
                        Err(e) if start.elapsed() < WRITER_DEADLINE => {
                            w.lock().unwrap().refused.push(format!("{:?}", e.code()));
                            tokio::time::sleep(Duration::from_millis(100)).await;
                        }
                        Err(e) => {
                            w.lock().unwrap().gave_up = Some(format!("{:?}", e.code()));
                            return;
                        }
                    }
                }
            });
            *task.lock().unwrap() = Some(writer);
            while start.elapsed() < HOLD {
                let done = seen.lock().unwrap().committed.is_some();
                if done {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            // a raw scan at a fresh timestamp, still inside the pause: what any reader sees while the publication is open
            let during = scan_ns(&probe).await.map_err(|f| format!("{f:?}"));
            let mut g = seen.lock().unwrap();
            g.during = Some(during);
            g.pause = Some((start, Instant::now()));
        })
    });
    bed.meta
        .authority()
        .set_guard_held_pause_for_test(Some(pause));
    let sink = bed.sink(Some(bed.lineage), None);
    let (src, job) = extra(i);
    let got = tokio::time::timeout(
        Duration::from_secs(60),
        sink.publish_derived(source, &proposal_job(&src, job)),
    )
    .await;
    bed.meta.authority().set_guard_held_pause_for_test(None);
    let got = got.map_err(|_| Failure::Product("race: publish did not return in 60 s".into()))?;
    let writer = task.lock().unwrap().take();
    if let Some(w) = writer {
        tokio::time::timeout(Duration::from_secs(60), w)
            .await
            .map_err(|_| {
                Failure::Product(
                    "race: the separate transaction did not end 60 s after the publication".into(),
                )
            })?
            .map_err(|e| Failure::NoData(format!("race: the separate transaction's task: {e}")))?;
    }
    let raced = std::mem::take(&mut *seen.lock().unwrap());
    if let Some(e) = &raced.gave_up {
        return Err(Failure::Product(format!(
            "race: the separate transaction never committed ({e}; refusals {:?}): the guard locks outlived the \
             publication",
            raced.refused
        )));
    }
    Ok((got, ran.load(SeqCst), raced))
}

/// `(commit ts, inside the pause, ms into the pause, pause ms)` of a race whose separate transaction committed, and the
/// rows read during the pause.
fn raced_commit<'r>(raced: &'r Raced, half: &str) -> Result<(CommitSeen, &'r Rows), Failure> {
    let during = match &raced.during {
        Some(Ok(rows)) => rows,
        Some(Err(e)) => {
            return Err(Failure::NoData(format!(
                "{half}: the scan in the pause: {e}"
            )));
        }
        None => return Err(Failure::Product(format!("{half}: the pause did not run"))),
    };
    match (raced.committed, raced.pause) {
        (Some((ts, at)), Some((p0, p1))) => Ok((
            (
                ts,
                at <= p1,
                at.saturating_duration_since(p0).as_millis(),
                (p1 - p0).as_millis(),
            ),
            during,
        )),
        _ => Err(Failure::Product(format!(
            "{half}: the pause or the separate commit did not happen (committed {:?}, pause {:?})",
            raced.committed, raced.pause
        ))),
    }
}

/// The output head of `source` (placed) and the prefix of its versions.
fn output_keys(meta: &SharedAuthority, source: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let out = out_key(source);
    let head = ObjectHeadKey {
        bucket: photos(),
        key: ObjectKey::from_wire_bytes(&out).unwrap(),
    }
    .encode_in(&scope())
    .unwrap();
    (
        meta.authority().placement().store_key(head),
        version_prefix(&out),
    )
}

/// `photos`' bucket policy generation in `rows`: its stripe 0's and its BucketRecord's.
fn photos_policy_in(
    meta: &SharedAuthority,
    rows: &[(Vec<u8>, Vec<u8>)],
) -> Result<(Option<u64>, Option<u64>), Failure> {
    let s = scope();
    let place = |k: Vec<u8>| meta.authority().placement().store_key(k);
    let stripe = place(
        PolicyStripeKey {
            scope: StripeScope::Bucket(photos()),
            stripe: 0,
        }
        .encode_in(&s)
        .unwrap(),
    );
    let record = place(BucketRecordKey { bucket: photos() }.encode_in(&s).unwrap());
    let find = |k: &[u8]| rows.iter().find(|(rk, _)| rk == k).map(|(_, v)| v.clone());
    let stripe0 = match find(&stripe) {
        Some(v) => Some(decode::<PolicyStripe>(&stripe, &v)?.0.policy_generation),
        None => None,
    };
    let rec = match find(&record) {
        Some(v) => Some(
            decode::<BucketRecord>(&record, &v)?
                .0
                .bucket_policy_generation,
        ),
        None => None,
    };
    Ok((stripe0, rec))
}

/// RACE ALLOW (S3.5 key-on (c)): while the publication holds its guard locks, a separate transaction commits a write no
/// guard names (principal 0x54's PrincipalMirror row). It commits inside the pause on its first attempt, the store at its
/// commit holds no output (the publication is still open), and the publication then commits its output, field 24 and
/// its `0x17` row.
async fn race_allow(
    bed: &Bed,
    source: &nv_stx_types::context::RequestContext,
) -> Result<String, Failure> {
    let s = scope();
    let other = fx::p(0x54);
    let k = PrincipalMirrorKey { principal: other }
        .encode_in(&s)
        .unwrap();
    let row = PrincipalMirror::new(
        &other,
        4,
        PrincipalKind::LocalUser,
        PrincipalHome::Tenant(s.tenant),
        true,
    );
    let v = encode_owned(&s, &k, &row).unwrap();
    let k54 = bed.meta.authority().placement().store_key(k.clone());
    let (got, ran, raced) = race(bed, source, RACE_ALLOW, vec![(k, v)]).await?;
    let half = "RACE-ALLOW";
    check(ran == 1, || {
        format!("{half}: the guard-held pause ran {ran} times")
    })?;
    let ((ts, inside, into, held), during) = raced_commit(&raced, half)?;
    let (src, _) = extra(RACE_ALLOW);
    let (head, _) = output_keys(&bed.meta, &src);
    let heads_during = during.iter().filter(|(k, _)| *k == head).count();
    let other_during = during.iter().filter(|(k, _)| *k == k54).count();
    // informational: a read at the separate commit's own ts (commit timestamps of two transactions that share no key
    // need not follow their real-time order under 1PC/async commit, so this is not the oracle)
    let then = scan_ns_at(&bed.meta, Some(ts)).await?;
    let heads_then = then.iter().filter(|(k, _)| *k == head).count();
    let line = format!(
        "S35-E2E {half} (a non-guard write while the publication holds its guard locks): pause ran {ran}; the separate \
         transaction's attempts {} (refused {:?}), committed at ts {ts}, {into} ms into a {held} ms pause (inside it: \
         {inside}); raw scan at a fresh ts inside the pause: output heads {heads_during}, the separate row {other_during}; \
         (informational) output heads in a raw scan at the separate commit's ts: {heads_then}; publish -> {got:?}",
        raced.attempts, raced.refused,
    );
    println!("{line}");
    check(inside && raced.attempts == 1, || {
        format!("{half}: the non-guard write did not commit at once inside the pause")
    })?;
    check(heads_during == 0 && other_during == 1, || {
        format!(
            "{half}: inside the pause the output was visible or the committed non-guard row was not (heads \
             {heads_during}, row {other_during})"
        )
    })?;
    let after = scan_ns(&bed.meta).await?;
    let published = check_published(&bed.meta, &after, &src, &got, &bed.lineage, half, 2)?;
    Ok(format!("{line}; {published}"))
}

/// RACE REVOKE (S3.5 key-on (c)): while the publication holds its guard locks (`photos`' bucket policy stripe 0 among
/// them), a separate pessimistic transaction commits a bucket policy change of `photos` (its stored generation + 1: its
/// record and all 16 stripes, as REVOKE BETWEEN's). The two never interleave: either the publication commits first and
/// the revoke after it (a fresh read inside the pause holds neither, and the store just before the revoke's commit holds
/// the output with stripe 0 at the old generation), or the revoke commits first and the publication (the paused attempt
/// or the product's retry of it) is refused `AUZ_POLICY_CHANGED` with nothing of its output written. An output published
/// with the revoke committed before it is a PRODUCT FAILURE.
async fn race_revoke(
    bed: &Bed,
    source: &nv_stx_types::context::RequestContext,
) -> Result<String, Failure> {
    let half = "RACE-REVOKE";
    let from = match photos_policy_in(&bed.meta, &scan_ns(&bed.meta).await?)? {
        (Some(g), Some(r)) if g == r => g,
        other => {
            return Err(Failure::NoData(format!(
                "{half}: photos' stored policy generation is not one number: {other:?}"
            )));
        }
    };
    let (old, new) = ((Some(from), Some(from)), (Some(from + 1), Some(from + 1)));
    let (got, ran, raced) = race(bed, source, RACE_REVOKE, photos_policy_bump(from + 1)).await?;
    let ((ts, inside, into, held), during) = raced_commit(&raced, half)?;
    let (src, _) = extra(RACE_REVOKE);
    let (head, vp) = output_keys(&bed.meta, &src);
    let (before, after) = (
        scan_ns_at(&bed.meta, Some(ts - 1)).await?,
        scan_ns(&bed.meta).await?,
    );
    let heads_during = during.iter().filter(|(k, _)| *k == head).count();
    let policy_during = photos_policy_in(&bed.meta, during)?;
    let heads_before = before.iter().filter(|(k, _)| *k == head).count();
    let (heads, versions) = (
        after.iter().filter(|(k, _)| *k == head).count(),
        after.iter().filter(|(k, _)| k.starts_with(&vp)).count(),
    );
    let lineage = after
        .iter()
        .filter(|(k, _)| family_of(k) == Some(<DerivedArtifact as Record>::FAMILY))
        .count();
    let (policy_before, policy_after) = (
        photos_policy_in(&bed.meta, &before)?,
        photos_policy_in(&bed.meta, &after)?,
    );
    let ordering = if got.is_ok() {
        "publication first: the revoke waited for its guard locks and committed after it"
    } else {
        "revoke first: the publication was refused"
    };
    let line = format!(
        "S35-E2E {half} (photos' bucket policy {from} -> {} while the publication holds its guard locks): pause ran \
         {ran} (more than 1: the product retried the paused transaction); ordering: {ordering}; the revoke's attempts {} (refused {:?}), committed at ts {ts}, {into} ms into a {held} ms \
         pause (inside it: {inside}); raw scan at a fresh ts inside the pause: output heads {heads_during}, photos \
         stripe 0 / record generation {policy_during:?}; publish -> {got:?}; store just before the revoke's commit \
         (raw scan at ts - 1): \
         output heads {heads_before}, photos stripe 0 / record generation {policy_before:?}; store after: output heads \
         {heads}, versions {versions}, 0x17 rows {lineage}, stripe 0 / record generation {policy_after:?}",
        from + 1,
        raced.attempts,
        raced.refused,
    );
    println!("{line}");
    check(ran >= 1, || {
        format!("{half}: the guard-held pause never ran")
    })?;
    check(policy_after == new, || {
        format!("{half}: the revoke's generation is not the stored one")
    })?;
    match &got {
        Ok(_) => {
            check(heads_during == 0 && policy_during == old, || {
                format!(
                    "{half}: inside the pause the output was visible or the revoke's generation was stored, and the \
                     publication still committed"
                )
            })?;
            check(heads_before == 1 && policy_before == old, || {
                format!(
                    "{half}: published, but the store before the revoke's commit lacks the output or holds the new \
                     generation (the revoke committed before the publication)"
                )
            })?;
            let published = check_published(&bed.meta, &after, &src, &got, &bed.lineage, half, 3)?;
            Ok(format!("{line}; {published}"))
        }
        Err(_) => {
            // (XO ruling (a), 16 Nov 2026) the revoke is a bucket policy change: S4.7's gate may refuse it first
            check(
                got == Err(PublishFailure::Retry(auz::AUZ_POLICY_CHANGED))
                    || got == Err(PublishFailure::Retry(io::IO_PUBLISH_CONFLICT)),
                || {
                    format!(
                        "{half}: the revoke committed first, and publish answered {got:?}, not a retry refusal"
                    )
                },
            )?;
            check(heads == 0 && versions == 0 && lineage == 2, || {
                format!("{half}: refused, but an output head, version or 0x17 row exists")
            })?;
            Ok(line)
        }
    }
}

/// The S3.5 stripe-0 serialisation measurement (XO, 14 November 2026; a measurement, never a gate): [`MEASURE_N`]
/// lineage-on derived outputs published concurrently into `photos` (each locks the bucket's and the namespace's policy
/// stripe 0), then [`MEASURE_N`] with the lineage key off (no guard locked). Logs wall time and per-publication p50 and
/// max; asserts no timing.
async fn measure(
    t: &real_tikv::RealTikv,
    rt: tokio::runtime::Handle,
) -> Result<Vec<String>, Failure> {
    let bed = bed(t, rt).await?;
    let source = source_ctx();
    let mut report = Vec::new();
    for (label, lineage, base) in [
        ("lineage on", Some(bed.lineage), MEASURE_ON),
        ("lineage off", None, MEASURE_OFF),
    ] {
        let sink = Arc::new(bed.sink(lineage, None));
        let mut set = tokio::task::JoinSet::new();
        let start = Instant::now();
        for i in 0..MEASURE_N {
            let (sink, source) = (sink.clone(), source.clone());
            set.spawn(async move {
                let (src, job) = extra(base + i);
                let t0 = Instant::now();
                let got = sink
                    .publish_derived(&source, &proposal_job(&src, job))
                    .await;
                (t0.elapsed(), got)
            });
        }
        let (mut took, mut refused) = (Vec::new(), Vec::new());
        while let Some(r) = tokio::time::timeout(Duration::from_secs(120), set.join_next())
            .await
            .map_err(|_| Failure::NoData("measurement: a round exceeded 120 s".into()))?
        {
            let (d, got) = r.map_err(|e| Failure::NoData(format!("measurement task: {e}")))?;
            took.push(d);
            if let Err(e) = got {
                refused.push(format!("{e:?}"));
            }
        }
        let wall = start.elapsed();
        took.sort();
        let ms = |d: Duration| d.as_secs_f64() * 1e3;
        let line = format!(
            "S35-STRIPE0-MEASURE ({label}: {MEASURE_N} concurrent derived outputs into one bucket; generic-host x86_64 \
             builder, pinned TiKV/PD): wall {:.1} ms; per publication p50 {:.1} ms, max {:.1} ms; published {}, \
             refused {refused:?}",
            ms(wall),
            ms(took[took.len() / 2]),
            ms(took.last().copied().unwrap_or_default()),
            took.len() - refused.len(),
        );
        println!("{line}");
        report.push(line);
    }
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
    on_real_tikv("s35-lineage", "S35-LINEAGE-E2E-EVIDENCE", |t, rt| {
        Box::pin(halves(t, rt))
    });
}

#[test]
#[ignore = "real TiKV/PD: a measurement (S3.5 stripe-0 serialisation, XO 14 Nov 2026), never a gate; run with --ignored"]
fn s35_stripe0_serialisation_measure_on_pinned_tikv_pd() {
    on_real_tikv("s35-stripe0", "S35-STRIPE0-MEASURE-EVIDENCE", |t, rt| {
        Box::pin(measure(t, rt))
    });
}

/// What one run does over the started store: the halves' lines, or why it did not pass.
type Run = for<'a> fn(
    &'a real_tikv::RealTikv,
    tokio::runtime::Handle,
) -> core::pin::Pin<
    Box<dyn core::future::Future<Output = Result<Vec<String>, Failure>> + 'a>,
>;

/// Starts the pinned PD/TiKV (CP-019's harness), runs `run` over it within 300 s, stops it and prints the evidence line
/// `tag`. Harness failures panic `NO DATA`, product findings `PRODUCT FAILURE`.
fn on_real_tikv(name: &str, tag: &str, run: Run) {
    let t = real_tikv::start(&target_tmp(), name);
    let rt = fx::runtime();
    // the product's warnings and errors of the run (the halves run on this thread, inside `block_on`)
    let _log = tracing::subscriber::set_default(
        tracing_subscriber::fmt()
            .with_max_level(tracing::Level::WARN)
            .with_test_writer()
            .finish(),
    );
    let outcome = rt.block_on(Box::pin(async {
        tokio::time::timeout(Duration::from_secs(300), run(&t, rt.handle().clone()))
            .await
            .unwrap_or_else(|_| Err(Failure::NoData("the run exceeded 300 s".into())))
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
    println!("{tag} {evidence}");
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
