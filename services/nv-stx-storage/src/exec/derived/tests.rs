//! WP-D2-05 slice 1: the derived-output sink's decisions (test-only). The publication itself (the job fence, the
//! recorded output and the origin marker in one transaction) is object-io's `publication_tests`; the bed runs the whole
//! path over real TiKV and XFS.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use nv_stx_extension_api::publication::{DerivedOutput, JobFence};
use nv_stx_kernel::authority::LocalService;
use nv_stx_metadata::records::job::{JOB_KIND_HOOK_DELIVERY, Job, JobState};
use nv_stx_types::context::{
    AdmissionRef, BucketContext, BucketEncryptionSummary, EncryptionSummary, PayloadSuite,
};
use nv_stx_types::generation::{
    AdmissionGeneration, BucketGeneration, NamespaceEpoch, PipelineGeneration, PolicyGeneration,
    ProfileVersion,
};
use nv_stx_types::principal::PrincipalKind;
use nv_stx_types::profile::{Selection, TrustClass};
use nv_stx_types::repr::ReprTag;
use nv_stx_types::topology::{ServiceInstanceRef, ServiceRole};

use super::*;
use crate::exec::audit_sealer::run_tests::{bucket, ctx, tid};

const SOURCE_KEY: &[u8] = b"photos/a.jpg";
const OUT_KEY: &[u8] = b".nvstx-derived/photos/a.jpg.txt";
const FENCE: u64 = 3;

/// The source context's tenant (0x01) and namespace (0x02), and its bucket.
fn grant() -> OutputGrant {
    OutputGrant {
        tenant: *tid::<nv_stx_types::id::TenantKind>(0x01).as_bytes(),
        namespace: *tid::<nv_stx_types::id::NamespaceKind>(0x02).as_bytes(),
        bucket: *bucket().as_bytes(),
    }
}

fn shared(g: Option<OutputGrant>) -> SharedGrant {
    Arc::new(RwLock::new(g))
}

fn scope() -> NamespaceScope {
    *ctx().scope()
}

fn proposal(bucket: BucketId, key: &[u8], body: usize) -> DerivedOutputProposal {
    DerivedOutputProposal {
        bucket,
        source_key: SOURCE_KEY.to_vec(),
        output: DerivedOutput {
            key: key.to_vec(),
            content_type: b"text/plain".to_vec(),
            body: vec![0x61; body],
        },
        idempotency: [0x1D; 32],
        job: JobFence {
            job: [0x6A; 16],
            fence: FENCE,
        },
    }
}

fn limits() -> EngineLimits {
    EngineLimits::DEFAULT
}

fn ext() -> ExtensionRef {
    ExtensionRef {
        release_digest: [0xD1; 32],
        provider_uid: 1000,
        binding: [0u8; 16],
    }
}

/// The storage service the source context was minted by (`run_tests::ctx`'s).
fn service() -> LocalService {
    let issuer = ServiceInstanceRef {
        node: tid(0x1E),
        role: ServiceRole::Storage,
    };
    LocalService {
        issuer,
        admission: AdmissionRef {
            admission: tid(0x1F),
            generation: AdmissionGeneration::new(2).unwrap(),
            service: issuer,
        },
    }
}

/// The fresh read of the source's namespace (epoch `epoch`) and bucket, the bucket encrypted with `mode`.
fn fresh(epoch: u64, mode: EncryptionSummary) -> JobAuthorityRead {
    JobAuthorityRead {
        profile: NamespaceProfileRef {
            profile_id: tid(0x09),
            profile_version: ProfileVersion::new(3).unwrap(),
            trust_class: TrustClass::TrustedInfrastructure,
        },
        policy_generation: PolicyGeneration::new(5).unwrap(),
        storage_format: StorageFormatVersion(1),
        namespace_epoch: NamespaceEpoch::new(epoch).unwrap(),
        bucket: OwnedBucket {
            scope: BucketScope {
                ns: scope(),
                bucket: bucket(),
            },
            context: BucketContext {
                bucket: bucket(),
                bucket_generation: BucketGeneration::new(1).unwrap(),
                pipeline_generation: PipelineGeneration::new(1).unwrap(),
                deduplication: Selection::None,
                compression: Selection::None,
                encryption: BucketEncryptionSummary {
                    id: tid(0x0E),
                    mode,
                    security_domain: tid(0x0F),
                },
            },
        },
    }
}

fn job_row(state: JobState, fence: u64) -> Job {
    Job {
        job_id: vec![0x6A; 16],
        kind: JOB_KIND_HOOK_DELIVERY,
        hook: "object.committed".into(),
        state: u32::from(state.code()),
        fence,
        lease_holder: vec![0xA1; 16],
        lease_expires_ms: 1,
        attempts: 1,
        input_partition: 1,
        input_order: 1,
        input_commit_id: vec![0x21; 16],
        updated_ns: 1,
        idempotency_key: vec![0x1D; 32],
        ..Job::default()
    }
}

fn storage_job(grant: SharedGrant) -> StorageJob {
    StorageJob::new(
        JobId::from_bytes([0x6A; 16]).unwrap(),
        FENCE,
        scope(),
        bucket(),
        grant,
    )
}

fn generation(n: u8) -> InternalGenerationId {
    InternalGenerationId::from_bytes([n; 16]).unwrap()
}

/// The XO's grant tests (9 November 2026). ALLOW: the granted tenant, namespace and bucket pass. DENY: no grant, a
/// grant naming another tenant or another namespace, and an output into another bucket each refuse with
/// `EXT_CAPABILITY_DENIED` before any read or write.
#[test]
fn deny_an_output_the_grant_does_not_cover_and_allow_one_it_does() {
    let p = proposal(bucket(), OUT_KEY, 4);
    assert_eq!(
        precheck(&shared(Some(grant())), &limits(), &scope(), &p),
        Ok(())
    );
    let denied = Err(PublishFailure::Refused(ext::EXT_CAPABILITY_DENIED));
    assert_eq!(precheck(&shared(None), &limits(), &scope(), &p), denied);
    let other_tenant = OutputGrant {
        tenant: [0x77; 16],
        ..grant()
    };
    assert_eq!(
        precheck(&shared(Some(other_tenant)), &limits(), &scope(), &p),
        denied
    );
    let other_namespace = OutputGrant {
        namespace: [0x77; 16],
        ..grant()
    };
    assert_eq!(
        precheck(&shared(Some(other_namespace)), &limits(), &scope(), &p),
        denied
    );
    let elsewhere = proposal(tid(0x15), OUT_KEY, 4);
    assert_eq!(
        precheck(&shared(Some(grant())), &limits(), &scope(), &elsewhere),
        denied
    );
}

/// The revocation point (SEAM-14, nv-stx7): the grant is read again inside every publication attempt. ALLOW: a
/// granted, leased job records the attempt's generation as its output. DENY: the same job after the grant was removed
/// (between the job's start and its publication) is refused `EXT_CAPABILITY_DENIED`, and the publication maps it to a
/// refusal for good (the job dead-letters, never `Done`).
#[test]
fn deny_a_grant_removed_after_the_job_started() {
    let g = shared(Some(grant()));
    let job = storage_job(g.clone());
    let row = job_row(JobState::Running, FENCE);
    let next = job.admit(Some(&row), generation(0x44)).unwrap();
    assert_eq!(next.output_generation, vec![0x44; 16]);
    assert_eq!(job.seen(), None);
    *g.write().unwrap() = None;
    let e = job.admit(Some(&row), generation(0x45)).unwrap_err();
    assert_eq!(e.code(), ext::EXT_CAPABILITY_DENIED);
    assert_eq!(job.seen(), Some(JobSeen::Denied));
    assert_eq!(
        failure_of(&e, job.seen()),
        Err(PublishFailure::Refused(ext::EXT_CAPABILITY_DENIED))
    );
}

/// SEAM-16 INV-EXT-33 and MKT §10 L499. DENY: no job row, another fence (taken over), and a job no longer leased
/// (finished or dead-lettered) each fence the publication. A job that already recorded its output is a replay: the
/// recorded generation is answered and nothing is published again (two deliveries, one version).
#[test]
fn the_job_check_fences_a_lost_lease_and_replays_a_recorded_output() {
    let job = storage_job(shared(Some(grant())));
    for row in [
        None,
        Some(job_row(JobState::Running, FENCE + 1)),
        Some(job_row(JobState::Succeeded, FENCE)),
        Some(job_row(JobState::DeadLetter, FENCE)),
    ] {
        let job = storage_job(shared(Some(grant())));
        let e = job.admit(row.as_ref(), generation(0x44)).unwrap_err();
        assert_eq!(job.seen(), Some(JobSeen::Fenced), "{row:?}");
        assert_eq!(failure_of(&e, job.seen()), Err(PublishFailure::Fenced));
    }
    let mut done = job_row(JobState::Running, FENCE);
    done.output_generation = vec![0x43; 16];
    let e = job.admit(Some(&done), generation(0x44)).unwrap_err();
    assert_eq!(job.seen(), Some(JobSeen::Published([0x43; 16])));
    assert_eq!(failure_of(&e, job.seen()), Ok(Some([0x43; 16])));
    // a leased (not yet running) job may publish
    let leased = storage_job(shared(Some(grant())));
    assert!(
        leased
            .admit(Some(&job_row(JobState::Leased, FENCE)), generation(0x44))
            .is_ok()
    );
}

/// nv-stx7's derivation (SEAM-14): SHA-256("nvstx-ext-job-principal-v1" ‖ tenant ‖ namespace ‖ release digest ‖ uid
/// u32be ‖ binding), first 16 bytes. The expected value was computed outside Rust (Python `hashlib`, 9 November
/// 2026), so the vector is an independent oracle. DENY: the same release in another tenant or another namespace, or
/// under another binding, is another principal.
#[test]
fn the_job_principal_binds_its_tenant_and_namespace() {
    let p = job_principal(&scope(), &ext()).unwrap();
    let mut want = [0u8; 16];
    for (i, b) in want.iter_mut().enumerate() {
        *b = u8::from_str_radix(&"7a631bb86b1f81a459e200704cce2650"[2 * i..2 * i + 2], 16).unwrap();
    }
    assert_eq!(p.as_bytes(), &want);
    let mut other_tenant = scope();
    other_tenant.tenant = tid(0x03);
    assert_ne!(job_principal(&other_tenant, &ext()).unwrap(), p);
    let mut other_namespace = scope();
    other_namespace.namespace = tid(0x04);
    assert_ne!(job_principal(&other_namespace, &ext()).unwrap(), p);
    let bound = ExtensionRef {
        binding: [0x0B; 16],
        ..ext()
    };
    assert_ne!(job_principal(&scope(), &bound).unwrap(), p);
}

/// The XO's encryption gate. DENY: an output into a bucket whose profile selects encryption is refused
/// `ERR_FEATURE_NOT_INSTALLED` by `admit_job`, which runs before the pool is touched, so nothing is written; so is a
/// namespace whose epoch moved since the source event. ALLOW: a raw bucket mints the job context, under the
/// extension's own principal (never the requester's) and the source's namespace.
#[test]
fn deny_an_encrypted_bucket_before_any_write_and_allow_a_raw_one() {
    let source = ctx();
    let rid = tid(0x5B);
    let suite = EncryptionSummary::Encrypted {
        suite: PayloadSuite::new(ReprTag {
            code: 0x0202,
            version: 1,
        })
        .unwrap(),
    };
    let keys = KeyProviderHandle::Absent;
    assert_eq!(
        admit_job(&service(), &source, &ext(), keys, fresh(1, suite), rid).unwrap_err(),
        PublishFailure::Refused(err::ERR_FEATURE_NOT_INSTALLED)
    );
    assert_eq!(
        admit_job(
            &service(),
            &source,
            &ext(),
            keys,
            fresh(2, EncryptionSummary::None),
            rid
        )
        .unwrap_err(),
        PublishFailure::Refused(nv_stx_errors::lk::LK_NAMESPACE_EPOCH_STALE)
    );
    let c = admit_job(
        &service(),
        &source,
        &ext(),
        keys,
        fresh(1, EncryptionSummary::None),
        rid,
    )
    .unwrap();
    assert_eq!(c.principal().kind, PrincipalKind::ExtensionJob);
    assert_eq!(
        c.principal().principal,
        job_principal(&scope(), &ext()).unwrap()
    );
    assert_ne!(c.principal().principal, source.principal().principal);
    assert_eq!(*c.scope(), scope());
}

/// nv-stx6's bounds (SEAM-16 minor 2). DENY: an output key outside the generated prefix, one equal to the source key,
/// and (slice 1) a body above the engine's inline bound are refused before any read.
#[test]
fn deny_an_output_outside_its_bounds() {
    let g = shared(Some(grant()));
    let unavailable = Err(PublishFailure::Refused(ext::EXT_PROVIDER_UNAVAILABLE));
    assert_eq!(
        precheck(
            &g,
            &limits(),
            &scope(),
            &proposal(bucket(), b"photos/b.txt", 4)
        ),
        unavailable
    );
    let mut same = proposal(bucket(), OUT_KEY, 4);
    same.source_key = OUT_KEY.to_vec();
    assert_eq!(precheck(&g, &limits(), &scope(), &same), unavailable);
    let over = usize::try_from(limits().inline_max).unwrap() + 1;
    assert_eq!(
        precheck(&g, &limits(), &scope(), &proposal(bucket(), OUT_KEY, over)),
        Err(PublishFailure::Refused(err::ERR_UNSUPPORTED))
    );
    let at = usize::try_from(limits().inline_max).unwrap();
    assert_eq!(
        precheck(&g, &limits(), &scope(), &proposal(bucket(), OUT_KEY, at)),
        Ok(())
    );
}

/// S6.22 slice A on main (SEAM-06 INV-LK-31): under option (A) a derived output's commit time is the TSO read for it,
/// never the wall clock. DENY: no TSO (a failed or empty read) refuses the publication retryable, as a PUT's, and no
/// time is stamped. ALLOW: a TSO gives a commit time at or past that TSO's own (the commit clock never goes back).
#[test]
fn an_ordered_output_takes_its_commit_time_from_the_tso_never_the_wall_clock() {
    let retry = |r: Result<i64, PublishFailure>| match r {
        Err(PublishFailure::Retry(c)) => c,
        other => panic!("expected a retryable refusal, got {other:?}"),
    };
    assert_eq!(
        retry(ordered_commit_time::<()>(Ok(None))),
        nv_stx_errors::md::MD_AUTHORITY_UNAVAILABLE
    );
    assert_eq!(
        retry(ordered_commit_time(Err(()))),
        nv_stx_errors::md::MD_AUTHORITY_UNAVAILABLE
    );
    // a TSO one day past the epoch's physical milliseconds, well before any wall clock this test runs at
    let ts = 86_400_000_u64 << 18;
    let t = ordered_commit_time::<()>(Ok(Some(ts))).expect("a TSO gives a commit time");
    assert!(
        t >= crate::exec::route_put::tso_ns(ts),
        "{t} is behind the TSO it was ordered at"
    );
}
