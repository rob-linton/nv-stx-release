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
use nv_stx_metadata::records::destination_grant::{ACTION_DERIVED_CREATE, GrantDenied, GrantState};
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

const GRANT: [u8; 16] = [0xD8; 16];
/// The grant check's clock in these tests.
const NOW_MS: u64 = 5_000;

fn now() -> u64 {
    NOW_MS
}

fn grant_id() -> DestinationGrantId {
    DestinationGrantId::from_bytes(GRANT).unwrap()
}

/// An active grant on the source's bucket for the extension's release, naming `nvstx:derived.create`.
fn active_grant() -> DestinationGrant {
    DestinationGrant {
        grant_id: GRANT.to_vec(),
        bucket: bucket().as_bytes().to_vec(),
        release_digest: ext().release_digest.to_vec(),
        binding_id: Vec::new(),
        binding_generation: 0,
        actions: vec![ACTION_DERIVED_CREATE.into()],
        granted_by: vec![0x08; 16],
        created_ms: 1_000,
        expires_at_ms: 0,
        generation: 1,
        state: u32::from(GrantState::Active.code()),
        revoked_ms: 0,
    }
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

fn storage_job_at(now_ms: fn() -> u64) -> StorageJob {
    StorageJob::new(
        JobId::from_bytes([0x6A; 16]).unwrap(),
        FENCE,
        bucket(),
        grant_id(),
        ext().release_digest,
        now_ms,
    )
}

fn storage_job() -> StorageJob {
    storage_job_at(now)
}

fn generation(n: u8) -> InternalGenerationId {
    InternalGenerationId::from_bytes([n; 16]).unwrap()
}

/// WP-D2-05 slice D (SEAM-14 §3.16, INV-AUZ-36): the DestinationGrant record is the authority. The job names the
/// configured grant's row, which the publication reads locked in each attempt. ALLOW: an active grant on the output's
/// bucket for the extension's release, naming `nvstx:derived.create`, admits the attempt and records its generation.
/// DENY, each `EXT_CAPABILITY_DENIED` with the reason seen, and mapped to a refusal for good (the job dead-letters,
/// never `Done`): revoked, expired, another bucket, another release, no `nvstx:derived.create` action, and no grant
/// row (never created, or another tenant's, which the namespace-scoped read conceals; object-io's publication tests
/// prove the scoped read). And no grant named at all refuses before any read or write.
#[test]
fn deny_every_grant_that_does_not_cover_the_output_and_allow_one_that_does() {
    let job = storage_job();
    assert_eq!(job.grant(), DestinationGrantKey { grant: grant_id() });
    let row = job_row(JobState::Running, FENCE);
    let next = job
        .admit(Some(&row), Some(&active_grant()), generation(0x44))
        .unwrap();
    assert_eq!(next.output_generation, vec![0x44; 16]);
    assert_eq!(job.seen(), None);

    let mut revoked = active_grant();
    revoked.state = u32::from(GrantState::Revoked.code());
    revoked.revoked_ms = 2_000;
    let mut expired = active_grant();
    expired.expires_at_ms = NOW_MS;
    let mut other_bucket = active_grant();
    other_bucket.bucket = tid::<nv_stx_types::id::BucketKind>(0x15)
        .as_bytes()
        .to_vec();
    let mut other_release = active_grant();
    other_release.release_digest = vec![0xD2; 32];
    let mut no_action = active_grant();
    no_action.actions = vec!["s3:PutObject".into()];
    let cases = [
        (Some(revoked), GrantRefusal::Denied(GrantDenied::Revoked)),
        (Some(expired), GrantRefusal::Denied(GrantDenied::Expired)),
        (
            Some(other_bucket),
            GrantRefusal::Denied(GrantDenied::OtherBucket),
        ),
        (
            Some(other_release),
            GrantRefusal::Denied(GrantDenied::OtherRelease),
        ),
        (Some(no_action), GrantRefusal::Denied(GrantDenied::NoAction)),
        (None, GrantRefusal::Absent),
    ];
    for (grant, why) in cases {
        let job = storage_job();
        let e = job
            .admit(Some(&row), grant.as_ref(), generation(0x45))
            .unwrap_err();
        assert_eq!(e.code(), ext::EXT_CAPABILITY_DENIED, "{why:?}");
        assert_eq!(job.seen(), Some(JobSeen::Denied(why)));
        assert_eq!(
            failure_of(&e, job.seen()),
            Err(PublishFailure::Refused(ext::EXT_CAPABILITY_DENIED)),
            "{why:?}"
        );
    }

    let p = proposal(bucket(), OUT_KEY, 4);
    assert_eq!(precheck(Some(grant_id()), &limits(), &p), Ok(grant_id()));
    assert_eq!(
        precheck(None, &limits(), &p),
        Err(PublishFailure::Refused(ext::EXT_CAPABILITY_DENIED))
    );
}

/// PD's `max-replicas` as a test fixes it.
struct Pd(Option<u64>);

impl crate::ec::PdReplicas for Pd {
    fn max_replicas(&self) -> Option<u64> {
        self.0
    }
}

/// Rob q125 interim (XO, 14 November 2026, #2413): under an EC layout a derived output (inline only) publishes only
/// when PD keeps at least m + 1 replicas of its version row. DENY: under 4+2 with PD's count unknown (production's
/// reader today), 1 or 2, the output is refused ERR_UNSUPPORTED, never published with less than the layout's
/// tolerance. ALLOW: PD 3 (= m + 1) or more stays inline as before.
#[test]
fn q125_a_derived_output_under_ec_publishes_inline_only_when_pd_keeps_m_plus_1_replicas() {
    let m = 2;
    for have in [None, Some(1), Some(2)] {
        assert_eq!(
            ec_inline_covered(m, &Pd(have)),
            Err(PublishFailure::Refused(err::ERR_UNSUPPORTED)),
            "PD {have:?} under 4+2"
        );
    }
    assert_eq!(
        ec_inline_covered(m, &crate::ec::UnreadPdReplicas),
        Err(PublishFailure::Refused(err::ERR_UNSUPPORTED)),
        "production's reader reports unknown"
    );
    for have in [3, 5] {
        assert_eq!(ec_inline_covered(m, &Pd(Some(have))), Ok(()), "PD {have}");
    }
}

/// The revocation point is the attempt (SEAM-14, nv-stx7): the grant is checked at the attempt's own time, on the row
/// that attempt read. ALLOW: a grant expiring at 5 000 ms admits an attempt at 4 999. DENY: the same grant refuses an
/// attempt at 5 000 (expired between the job's start and its publication), and the same job refuses once the row it
/// reads is revoked; a grant read once at the job's start would publish both.
#[test]
fn deny_a_grant_that_expired_or_was_revoked_after_the_job_started() {
    fn before() -> u64 {
        NOW_MS - 1
    }
    let mut expiring = active_grant();
    expiring.expires_at_ms = NOW_MS;
    let row = job_row(JobState::Running, FENCE);
    assert!(
        storage_job_at(before)
            .admit(Some(&row), Some(&expiring), generation(0x44))
            .is_ok()
    );
    let job = storage_job_at(now);
    assert!(
        job.admit(Some(&row), Some(&expiring), generation(0x44))
            .is_err()
    );
    assert_eq!(
        job.seen(),
        Some(JobSeen::Denied(GrantRefusal::Denied(GrantDenied::Expired)))
    );
    let job = storage_job();
    assert!(
        job.admit(Some(&row), Some(&active_grant()), generation(0x44))
            .is_ok()
    );
    let mut revoked = active_grant();
    revoked.state = u32::from(GrantState::Revoked.code());
    revoked.revoked_ms = 2_000;
    revoked.generation = 2;
    let e = job
        .admit(Some(&row), Some(&revoked), generation(0x45))
        .unwrap_err();
    assert_eq!(e.code(), ext::EXT_CAPABILITY_DENIED);
    assert_eq!(
        job.seen(),
        Some(JobSeen::Denied(GrantRefusal::Denied(GrantDenied::Revoked)))
    );
}

/// SEAM-16 INV-EXT-33 and MKT §10 L499. DENY: no job row, another fence (taken over), and a job no longer leased
/// (finished or dead-lettered) each fence the publication. A job that already recorded its output is a replay: the
/// recorded generation is answered and nothing is published again (two deliveries, one version).
#[test]
fn the_job_check_fences_a_lost_lease_and_replays_a_recorded_output() {
    let g = active_grant();
    let job = storage_job();
    for row in [
        None,
        Some(job_row(JobState::Running, FENCE + 1)),
        Some(job_row(JobState::Succeeded, FENCE)),
        Some(job_row(JobState::DeadLetter, FENCE)),
    ] {
        let job = storage_job();
        let e = job
            .admit(row.as_ref(), Some(&g), generation(0x44))
            .unwrap_err();
        assert_eq!(job.seen(), Some(JobSeen::Fenced), "{row:?}");
        // S3.4 slice 2: the fenced publication's refusal is the registered EXT_LEASE_FENCED (effect none)
        assert_eq!(e.code(), ext::EXT_LEASE_FENCED, "{row:?}");
        assert_eq!(failure_of(&e, job.seen()), Err(PublishFailure::Fenced));
    }
    let mut done = job_row(JobState::Running, FENCE);
    done.output_generation = vec![0x43; 16];
    let e = job
        .admit(Some(&done), Some(&g), generation(0x44))
        .unwrap_err();
    assert_eq!(job.seen(), Some(JobSeen::Published([0x43; 16])));
    assert_eq!(failure_of(&e, job.seen()), Ok(Some([0x43; 16])));
    // a leased (not yet running) job may publish
    let leased = storage_job();
    assert!(
        leased
            .admit(
                Some(&job_row(JobState::Leased, FENCE)),
                Some(&g),
                generation(0x44)
            )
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
        admit_job(&service(), &source, &ext(), &keys, fresh(1, suite), rid).unwrap_err(),
        PublishFailure::Refused(err::ERR_FEATURE_NOT_INSTALLED)
    );
    assert_eq!(
        admit_job(
            &service(),
            &source,
            &ext(),
            &keys,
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
        &keys,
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

/// nv-stx6's bounds (`nv-stx.dev-gate.v1` minor 5). DENY: an output key outside the generated prefix, one equal to the source key,
/// and (slice 1) a body above the engine's inline bound are refused before any read.
#[test]
fn deny_an_output_outside_its_bounds() {
    let g = Some(grant_id());
    let unavailable = Err(PublishFailure::Refused(ext::EXT_PROVIDER_UNAVAILABLE));
    assert_eq!(
        precheck(g, &limits(), &proposal(bucket(), b"photos/b.txt", 4)),
        unavailable
    );
    let mut same = proposal(bucket(), OUT_KEY, 4);
    same.source_key = OUT_KEY.to_vec();
    assert_eq!(precheck(g, &limits(), &same), unavailable);
    let over = usize::try_from(limits().inline_max).unwrap() + 1;
    assert_eq!(
        precheck(g, &limits(), &proposal(bucket(), OUT_KEY, over)),
        Err(PublishFailure::Refused(err::ERR_UNSUPPORTED))
    );
    let at = usize::try_from(limits().inline_max).unwrap();
    assert_eq!(
        precheck(g, &limits(), &proposal(bucket(), OUT_KEY, at)),
        Ok(grant_id())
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

/// SEAM-21 INV-ADM-02 (XO ruling, 11 November 2026), the limits read of a derived output. DENY: a failed read never
/// lets the output publish uncounted: retryable (`MD_AUTHORITY_UNAVAILABLE`) is retried, any other is refused. ALLOW:
/// an unlimited bucket (`None`) and a limited one (its decision) both proceed to the publication, which counts the
/// limited one at E8 (object-io `quota_tests::a_derived_output_is_counted_and_refused_over_the_limit`).
#[test]
fn deny_a_failed_limits_read_and_allow_an_answered_one() {
    use nv_stx_kernel::resources::admission::{QuotaCommit, QuotaMode};
    let down = NvStxError::builder(nv_stx_errors::md::MD_AUTHORITY_UNAVAILABLE).build();
    assert_eq!(
        quota_decision(Err(down)),
        Err(PublishFailure::Retry(
            nv_stx_errors::md::MD_AUTHORITY_UNAVAILABLE
        ))
    );
    let malformed = NvStxError::builder(nv_stx_errors::md::MD_VALUE_MALFORMED).build();
    assert_eq!(
        quota_decision(Err(malformed)),
        Err(PublishFailure::Refused(
            nv_stx_errors::md::MD_VALUE_MALFORMED
        ))
    );
    assert_eq!(quota_decision(Ok(None)), Ok(None));
    let q = QuotaCommit {
        ceiling: 100,
        mode: QuotaMode::Reserved {
            reservation: None,
            amount: 0,
        },
    };
    assert_eq!(quota_decision(Ok(Some(q))), Ok(Some(q)));
}
