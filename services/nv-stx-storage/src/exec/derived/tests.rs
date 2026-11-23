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

use core::num::NonZeroU64;
use std::sync::atomic::{AtomicUsize, Ordering};

use nv_stx_auth::decision::{
    AuthorizationEvaluator, AuthzDecision, AuthzError, EvaluatorIdentity, OwnerOnlyEvaluator,
    PolicySnapshot as AuthzSnapshot,
};
use nv_stx_cp_019_tikv_metadata::lb_adapter::exec_reads::{OwnerSourceFacts, read_owner_sources};
use nv_stx_types::profile::ProviderRef;
use nv_stx_types::{PolicyGuardKey, PolicyGuardSet};

use super::*;
use crate::exec::audit_sealer::run_tests::{bucket, ctx, tid};

const SOURCE_KEY: &[u8] = b"photos/a.jpg";
/// The source version's generation, as its committed event carries it.
const SOURCE_GENERATION: [u8; 16] = [0x5C; 16];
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
        source_bucket: Vec::new(),
        grantee: Vec::new(),
    }
}

fn scope() -> NamespaceScope {
    *ctx().scope()
}

fn proposal(bucket: BucketId, key: &[u8], body: usize) -> DerivedOutputProposal {
    DerivedOutputProposal {
        bucket,
        source_key: SOURCE_KEY.to_vec(),
        source_generation: SOURCE_GENERATION,
        // (S3.9 P5) the delivery's source version: the null version of an unversioned source
        source_version: Some(nv_stx_types::version::PublicVersionId::Null),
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
        invoker: None,
        grant: OutputGrant::Host,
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
        None,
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

/// S4.23 t5 slice 2 (nv-stx7's SEAM-14 ruling of 19 November 2026, condition 1). ALLOW: a job under a binding is
/// published as (its binding, the release it pins, uid 0), whatever the sink's own extension; a job under none as the
/// sink's own, unchanged. DENY (`EXT_CAPABILITY_DENIED`, before any read or write): a bound job whose binding ID is all
/// zero, and a job under no binding from a uid 0 extension, so a bound principal never equals a bed one.
#[test]
fn s423s2_a_bound_job_is_its_bindings_extension_and_neither_path_takes_the_others_shape() {
    let bound = |binding: [u8; 16]| DerivedOutputProposal {
        grant: OutputGrant::Binding {
            grant: Some(grant_id()),
            binding,
            release_digest: [0xE2; 32],
        },
        ..proposal(bucket(), OUT_KEY, 4)
    };
    // ALLOW
    let want = ExtensionRef {
        release_digest: [0xE2; 32],
        provider_uid: 0,
        binding: [0x0B; 16],
    };
    assert_eq!(job_extension(&ext(), &bound([0x0B; 16])), Ok(want));
    let host = proposal(bucket(), OUT_KEY, 4);
    assert_eq!(
        job_extension(&ext(), &host),
        Ok(ext()),
        "the bed is unchanged"
    );
    assert_ne!(
        job_principal(&scope(), &want),
        job_principal(&scope(), &ext())
    );
    // DENY
    let denied = Err(PublishFailure::Refused(ext::EXT_CAPABILITY_DENIED));
    assert_eq!(
        job_extension(&ext(), &bound([0; 16])),
        denied,
        "an all-zero binding"
    );
    let root = ExtensionRef {
        provider_uid: 0,
        ..ext()
    };
    assert_eq!(
        job_extension(&root, &host),
        denied,
        "a uid 0 extension under no binding"
    );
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

// ---- S3.5 slice 3b-ii: the lineage writer behind `[dev_gate] lineage` (SEAM-16 §3.17) ------------------------------

/// The binding's owner principal (`[dev_gate] owner_principal`).
fn owner() -> PrincipalId {
    tid(0x0E)
}

/// The bed's lineage binding (`[dev_gate] lineage = true`, binding generation 1), owned by [`owner`].
fn lineage_on() -> LineageBinding {
    LineageBinding::dev_gate(ext().release_digest, 1, owner())
}

/// What CP-019 reads for [`owner`] of a source in `bucket` of [`scope`]: every guard owner-only consumes, `bucket_owner`
/// as the bucket's owner, the owner a confirmed member.
fn owner_snapshot(bucket: BucketId, bucket_owner: PrincipalId) -> AuthzSnapshot {
    let g = |n| NonZeroU64::new(n).unwrap();
    AuthzSnapshot {
        role_grants: None,
        scope: scope(),
        bucket: Some(bucket),
        policy_generation: PolicyGeneration::new(5).unwrap(),
        bucket_owner: Some(bucket_owner),
        namespace_owner: None,
        bucket_policy: Some((1, Vec::new())),
        namespace_member: Some(owner()),
        guards: PolicyGuardSet::new(vec![
            (PolicyGuardKey::NsPolicy { stripe: 0 }, g(5)),
            (PolicyGuardKey::PrincipalMirror { principal: owner() }, g(9)),
            (PolicyGuardKey::TenantMirror, g(2)),
            (PolicyGuardKey::BucketPolicy { bucket }, g(1)),
        ])
        .unwrap(),
    }
}

/// An owner read of `sources` under `selection`, each in a bucket `bucket_owner` owns, current, at hop `hop`.
fn read_facts(
    sources: &[LineageSourceRef<'_>],
    selection: Selection<ProviderRef>,
    bucket_owner: PrincipalId,
    hop: u32,
) -> OwnerReadFacts {
    OwnerReadFacts {
        authz_selection: Some(selection),
        owner_mirror_stored: true,
        sources: sources
            .iter()
            .map(|(b, _, _)| OwnerSourceFacts {
                snapshot: Some(owner_snapshot(*b, bucket_owner)),
                folders_ever: false,
                current: true,
                hop: Some(hop),
            })
            .collect(),
    }
}

/// The core owner-only evaluator decides (the namespace selects no provider), and the owner owns every source bucket.
fn allowing(sources: &[LineageSourceRef<'_>]) -> OwnerReadFacts {
    read_facts(sources, Selection::None, owner(), 0)
}

/// [`lineage_of`] for `sources` of an output in [`scope`], whose own buckets are `owned`, with `read`.
fn lineage_with(
    owned: &[BucketId],
    sources: &[LineageSourceRef<'_>],
    read: Option<OwnerRead<'_>>,
) -> Result<Option<DerivedArtifact>, PublishFailure> {
    lineage_of(
        Some(&lineage_on()),
        &scope(),
        owned,
        &scope(),
        sources,
        read,
        ext().release_digest,
        &mut OsEntropy::new(),
    )
}

/// (S3.9 slice 5a, the XO's lineage-on check) The record [`lineage_of`] builds with `[dev_gate] lineage` on for an
/// output a feed proposed for the source `(bucket, key, generation)`, in [`scope`] with `bucket` its own, the owner
/// allowed to read it: what the DerivedSink writes as field 24 and the `0x17` row for that proposal.
pub(crate) fn lineage_on_for(
    bucket: BucketId,
    key: &[u8],
    generation: [u8; 16],
) -> DerivedArtifact {
    let sources = [(bucket, key, generation)];
    let facts = allowing(&sources);
    lineage_of(
        Some(&lineage_on()),
        &scope(),
        &[bucket],
        &scope(),
        &sources,
        Some(OwnerRead {
            facts: &facts,
            admitted: None,
        }),
        ext().release_digest,
        &mut OsEntropy::new(),
    )
    .expect("allowed")
    .expect("the key is on")
}

/// [`lineage_of`] for one source `(bucket, SOURCE_KEY, SOURCE_GENERATION)` of an output in [`scope`]'s `bucket()`, the
/// owner allowed to read it.
fn lineage_one(
    on: Option<&LineageBinding>,
    source_ns: &NamespaceScope,
    source_bucket: BucketId,
) -> Result<Option<DerivedArtifact>, PublishFailure> {
    let sources = [(source_bucket, SOURCE_KEY, SOURCE_GENERATION)];
    let facts = allowing(&sources);
    lineage_of(
        on,
        &scope(),
        &[bucket()],
        source_ns,
        &sources,
        Some(OwnerRead {
            facts: &facts,
            admitted: None,
        }),
        ext().release_digest,
        &mut OsEntropy::new(),
    )
}

/// The tripwire's unit half (S3.5 slice 3b-ii; replaces slice 2's tripwire with `exec::tests`' scan): the one product
/// `lineage()` override, `StorageJob`'s, is `None` unless the `[dev_gate] lineage` key is on. OFF: no record is built
/// (nothing minted or checked) and the job names none, so the publication is the ordinary one (object-io's
/// `s35_the_lineage_writer_is_off_by_default`: no field 24, no `0x17` row). ON: the job names the record, which the
/// publication writes with the version in one transaction (object-io's
/// `s35_a_derived_version_and_its_lineage_row_commit_in_one_transaction`).
#[test]
fn s35_tripwire_storage_jobs_lineage_is_none_unless_the_key_is_on() {
    let job = |lineage| {
        StorageJob::new(
            JobId::from_bytes([0x6A; 16]).unwrap(),
            FENCE,
            bucket(),
            grant_id(),
            ext().release_digest,
            now,
            lineage,
        )
    };
    let off = lineage_one(None, &scope(), bucket()).unwrap();
    assert!(off.is_none(), "key off: no record");
    assert!(job(off).lineage().is_none(), "key off: the job names none");
    assert!(storage_job().lineage().is_none());
    let on = lineage_one(Some(&lineage_on()), &scope(), bucket()).unwrap();
    assert!(on.is_some(), "key on: a record");
    assert_eq!(job(on.clone()).lineage(), on, "key on: the job names it");
}

/// ALLOW (key on): the record names a fresh `DerivedArtifactId` (kind 0x0047, `da_`, minted by the storage marker), the
/// one source version exactly as the committed event names it (bucket, key, generation), the gate's binding, generation
/// and configuration digest (as its receipts name them), the release, hop 1 and `Dependent`; it passes the 0x17 codec,
/// and two outputs never share an artifact.
#[test]
fn s35_the_lineage_record_names_the_source_version_and_the_binding() {
    let b = lineage_on();
    let row = lineage_one(Some(&b), &scope(), bucket()).unwrap().unwrap();
    let artifact = row.artifact().expect("a DerivedArtifactId");
    assert!(
        artifact.to_text().starts_with("da_"),
        "{}",
        artifact.to_text()
    );
    assert_eq!(
        row.sources,
        vec![SourceDependency {
            bucket_id: bucket().as_bytes().to_vec(),
            key: SOURCE_KEY.to_vec(),
            generation: SOURCE_GENERATION.to_vec(),
        }]
    );
    let (binding, config) = crate::exec::receipts::dev_gate_binding(&ext().release_digest, 1);
    assert_eq!(row.binding_id, binding.to_vec());
    assert_ne!(binding, [0u8; 16]);
    assert_eq!(row.binding_generation, 1);
    assert_eq!(row.config_digest, config.to_vec());
    assert_eq!(row.release_digest, ext().release_digest.to_vec());
    assert_eq!(row.hop_count, 1);
    assert_eq!(row.policy, DependencyPolicy::Dependent.code());
    nv_stx_metadata::records::publication::Body::check(&row).unwrap();
    let again = lineage_one(Some(&b), &scope(), bucket()).unwrap().unwrap();
    assert_ne!(again.artifact_id, row.artifact_id, "a fresh artifact each");
    // the binding generation is in the configuration digest
    assert_ne!(
        LineageBinding::dev_gate(ext().release_digest, 2, owner()).config_digest,
        b.config_digest
    );
}

/// DENY (key on), before anything is written: a source of another namespace (another tenant's, or another namespace of
/// this tenant), or in a bucket this publication did not read as the output namespace's own, is `EXT_LINEAGE_DENIED`.
/// ALLOW: the output's own namespace and bucket.
#[test]
fn s35_deny_a_lineage_source_outside_the_outputs_namespace() {
    let on = lineage_on();
    let denied = Err(PublishFailure::Refused(ext::EXT_LINEAGE_DENIED));
    let other_tenant = NamespaceScope {
        tenant: tid(0x71),
        namespace: scope().namespace,
    };
    let other_namespace = NamespaceScope {
        tenant: scope().tenant,
        namespace: tid(0x72),
    };
    assert_eq!(lineage_one(Some(&on), &other_tenant, bucket()), denied);
    assert_eq!(lineage_one(Some(&on), &other_namespace, bucket()), denied);
    assert_eq!(lineage_one(Some(&on), &scope(), tid(0x73)), denied);
    assert!(
        lineage_one(Some(&on), &scope(), bucket())
            .unwrap()
            .is_some()
    );
    // key off: nothing is checked (the publication is the one before the writer)
    assert_eq!(lineage_one(None, &other_tenant, bucket()), Ok(None));
}

/// The M1 bound (key on): 8 distinct source buckets (all read as the output namespace's own) are one record, its
/// sources strictly ascending; 9 are refused `EXT_LINEAGE_DENIED` before anything is written; and the writer's cap is
/// the lb guard's (one constant, `MAX_LINEAGE_SOURCE_BUCKETS` = 8).
#[test]
fn s35_deny_more_than_eight_source_buckets_and_allow_eight() {
    assert_eq!(MAX_LINEAGE_SOURCE_BUCKETS, 8);
    let buckets: Vec<BucketId> = (0..9u8).rev().map(|n| tid(0x80 + n)).collect();
    let sources: Vec<LineageSourceRef<'_>> = buckets
        .iter()
        .map(|b| (*b, SOURCE_KEY, SOURCE_GENERATION))
        .collect();
    let write = |n: usize| {
        let facts = allowing(&sources[..n]);
        lineage_with(
            &buckets,
            &sources[..n],
            Some(OwnerRead {
                facts: &facts,
                admitted: None,
            }),
        )
    };
    let row = write(8).unwrap().unwrap();
    assert_eq!(row.sources.len(), 8);
    assert!(
        row.sources
            .windows(2)
            .all(|w| w[0].bucket_id < w[1].bucket_id),
        "sorted"
    );
    assert_eq!(
        write(9),
        Err(PublishFailure::Refused(ext::EXT_LINEAGE_DENIED))
    );
}

// ---- S3.5 slice 4: the owner read (XO pre-key item 5) and the hop bound (SEAM-16 §3.18.5, INV-EXT-35) ----------------

/// `f`'s result and every line it logged on this thread at WARN or above, as plain text.
fn captured_log<T>(f: impl FnOnce() -> T) -> (T, String) {
    #[derive(Clone, Default)]
    struct Log(Arc<Mutex<Vec<u8>>>);
    impl std::io::Write for Log {
        fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(b);
            Ok(b.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let log = Log::default();
    let w = log.clone();
    let sub = tracing_subscriber::fmt()
        .with_writer(move || w.clone())
        .with_ansi(false)
        .with_max_level(tracing::Level::WARN)
        .finish();
    let out = tracing::subscriber::with_default(sub, f);
    let text = String::from_utf8(log.0.lock().unwrap().clone()).unwrap();
    (out, text)
}

/// A test provider: counts its evaluations and records each action and principal, then decides as owner-only does
/// (or gives no decision when `unavailable`).
#[derive(Default)]
struct Counting {
    calls: AtomicUsize,
    asked: Mutex<Vec<(String, PrincipalId)>>,
    unavailable: bool,
}

impl AuthorizationEvaluator for Counting {
    fn identity(&self) -> EvaluatorIdentity {
        EvaluatorIdentity {
            name: "test.counting".into(),
            generation: 1,
        }
    }
    fn evaluate(
        &self,
        req: &AuthzRequest,
        snap: &AuthzSnapshot,
    ) -> Result<AuthzDecision, AuthzError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.asked
            .lock()
            .unwrap()
            .push((req.action.as_str().to_owned(), req.principal));
        if self.unavailable {
            return Err(AuthzError::Unavailable);
        }
        OwnerOnlyEvaluator.evaluate(req, snap)
    }
}

/// The test provider's release.
fn counting_release() -> ProviderRef {
    ProviderRef {
        package: nv_stx_types::id::PackageId::from_bytes([0x28; 16]).unwrap(),
        release: nv_stx_types::id::ReleaseId::from_bytes([0x29; 16]).unwrap(),
        release_digest: nv_stx_types::ArtifactDigest::from_cbe([0x2a; 32]),
    }
}

/// The host admits `evaluator` as [`counting_release`] (and nothing else).
fn admitting(evaluator: Arc<Counting>) -> AuthzProviders {
    Arc::new(move |p: &ProviderRef| {
        (*p == counting_release()).then(|| evaluator.clone() as Arc<dyn AuthorizationEvaluator>)
    })
}

/// XO pre-key item 5, over a REAL policy snapshot: CP-019's `read_owner_sources` reads the store (the broker search
/// test's `photos`, whose namespace selects CP-018 and whose policy lets READER read everything but `secret/`) and the
/// host's admitted REAL CP-018 `ProductPolicyEvaluator` (`meta_serve::cp018_providers`) decides. DENY: READER owns the
/// binding and the source `secret/1` is in the output's own namespace and bucket, so the refusal is the evaluator's,
/// not the namespace check's: `EXT_LINEAGE_DENIED` from `lineage_of`, which `publish` runs before the pool is first
/// touched, so no derived version and no `0x17` row exist; the refusal is logged with the source's index and the code
/// only, never the key or bucket. ALLOW: the same owner's source `photos/1.jpg` gives a record; and with no CP-018
/// admitted the same namespace is retried (fail closed, never owner-only), with nothing built. S3.5 key-on item (a):
/// the owner's membership is its stored PrincipalMirror row (allow); from the fixture's stand-in only, the same source
/// is refused `EXT_LINEAGE_DENIED` before any evaluator (deny).
#[cfg(feature = "provider-cp-018")]
#[test]
fn s35_deny_a_source_the_owner_may_not_read_and_allow_one_it_may() {
    use crate::meta_serve::search_cp018_tests as fx;
    use nv_stx_metadata::authority::NamespaceKey as _;
    let rt = fx::runtime();
    let guards = fx::fixture();
    let scope = fx::scope();
    let reader = fx::p(fx::READER);
    // S3.5 key-on item (a): the owner's stored PrincipalMirror row (the fixture's stand-in generation), which the
    // publication's PrincipalMirror guard re-reads; the bare fixture store holds a stand-in only
    let mut store = fx::store();
    let mirror_key = nv_stx_metadata::authority::PrincipalMirrorKey { principal: reader }
        .encode_in(&scope)
        .unwrap();
    let mirror = nv_stx_metadata::records::principal_mirror::PrincipalMirror::new(
        &reader,
        4,
        PrincipalKind::LocalUser,
        nv_stx_types::principal::PrincipalHome::Tenant(scope.tenant),
        true,
    );
    let mirror_value =
        nv_stx_cp_019_tikv_metadata::record_value::encode_owned(&scope, &mirror_key, &mirror)
            .unwrap();
    store.insert(mirror_key, mirror_value);
    let admitted = crate::meta_serve::cp018_providers(fx::release());
    let generation = [0x77; 16];
    let decide_in = |store: &nv_stx_cp_019_tikv_metadata::test_doubles::MemPolicyStore,
                     key: &'static [u8],
                     admitted: Option<&AuthzProviders>| {
        let sources = [(fx::bucket_id(), key, generation)];
        let asked = [OwnerSource {
            bucket: fx::bucket_id(),
            key: ObjectKey::from_wire_bytes(key).unwrap(),
            generation: InternalGenerationId::from_bytes(generation).unwrap(),
        }];
        let facts = rt
            .block_on(read_owner_sources(store, &guards, &scope, &reader, &asked))
            .unwrap();
        assert!(facts.sources[0].snapshot.is_some(), "a real snapshot");
        assert!(facts.sources[0].current);
        assert_eq!(facts.sources[0].hop, Some(0));
        let stored = facts.owner_mirror_stored;
        let (got, log) = captured_log(|| {
            lineage_of(
                Some(&LineageBinding::dev_gate(ext().release_digest, 1, reader)),
                &scope,
                &[fx::bucket_id()],
                &scope,
                &sources,
                Some(OwnerRead {
                    facts: &facts,
                    admitted,
                }),
                ext().release_digest,
                &mut OsEntropy::new(),
            )
        });
        (stored, got, log)
    };
    let decide = |key: &'static [u8], admitted: Option<&AuthzProviders>| {
        let (stored, got, log) = decide_in(&store, key, admitted);
        assert!(stored, "the owner's membership is its stored mirror row");
        (got, log)
    };
    // S3.5 key-on item (a) DENY: the same owner and source with a stand-in membership only (no stored mirror row) is
    // refused for good before any evaluator, never left to fail the commit's PrincipalMirror re-read
    let (stored, standin, log) = decide_in(&fx::store(), b"photos/1.jpg", Some(&admitted));
    assert!(!stored, "the bare fixture store holds no mirror row");
    assert_eq!(
        standin,
        Err(PublishFailure::Refused(ext::EXT_LINEAGE_DENIED))
    );
    assert!(log.contains("no stored PrincipalMirror row"), "{log}");
    let (denied, log) = decide(b"secret/1", Some(&admitted));
    assert_eq!(
        denied,
        Err(PublishFailure::Refused(ext::EXT_LINEAGE_DENIED))
    );
    assert!(log.contains("source=0"), "{log}");
    assert!(log.contains("EXT_LINEAGE_DENIED"), "{log}");
    assert!(!log.contains("secret") && !log.contains("photos"), "{log}");
    let (allowed, _) = decide(b"photos/1.jpg", Some(&admitted));
    let row = allowed.unwrap().expect("a lineage record");
    assert_eq!(row.sources[0].key, b"photos/1.jpg".to_vec());
    let (none_admitted, _) = decide(b"photos/1.jpg", None);
    assert_eq!(
        none_admitted,
        Err(PublishFailure::Retry(
            nv_stx_errors::auz::AUZ_EVALUATOR_UNAVAILABLE
        ))
    );
}

/// The owner-read decision's cases, through the namespace's selected provider (a counting stub over owner-only).
/// ALLOW: the owner of every source bucket; a current source is asked `s3:GetObject`, any other `s3:GetObjectVersion`,
/// each for the binding's owner. DENY (`EXT_LINEAGE_DENIED`, nothing built): another bucket owner; no snapshot (the
/// owner is no active member, or the bucket is not the namespace's); a bucket that ever held a folder (its folder ACL
/// layer is not run here); a source version that is gone; no selection; no owner read at all. Transient (retried,
/// nothing built, never an allow): the selected provider is not admitted, or gives no decision.
#[test]
fn s35_the_owner_read_is_decided_per_source_and_fails_closed() {
    let src = [(bucket(), SOURCE_KEY, SOURCE_GENERATION)];
    let denied = Err(PublishFailure::Refused(ext::EXT_LINEAGE_DENIED));
    let selected = Selection::Selected(counting_release());
    let run = |facts: &OwnerReadFacts, evaluator: &Arc<Counting>| {
        let admitted = admitting(evaluator.clone());
        lineage_with(
            &[bucket()],
            &src,
            Some(OwnerRead {
                facts,
                admitted: Some(&admitted),
            }),
        )
    };
    // ALLOW, current then not current
    let ev = Arc::new(Counting::default());
    let mut facts = read_facts(&src, selected.clone(), owner(), 0);
    assert!(run(&facts, &ev).unwrap().is_some());
    facts.sources[0].current = false;
    assert!(run(&facts, &ev).unwrap().is_some());
    assert_eq!(
        *ev.asked.lock().unwrap(),
        vec![
            ("s3:GetObject".to_owned(), owner()),
            ("s3:GetObjectVersion".to_owned(), owner()),
        ]
    );
    // DENY: the evaluator's
    assert_eq!(
        run(&read_facts(&src, selected.clone(), tid(0x0D), 0), &ev),
        denied
    );
    // DENY before the evaluator: no snapshot, a folder bucket, a gone version, no selection
    let ev = Arc::new(Counting::default());
    let mut f = read_facts(&src, selected.clone(), owner(), 0);
    f.sources[0].snapshot = None;
    assert_eq!(run(&f, &ev), denied);
    let mut f = read_facts(&src, selected.clone(), owner(), 0);
    f.sources[0].folders_ever = true;
    assert_eq!(run(&f, &ev), denied);
    let mut f = read_facts(&src, selected.clone(), owner(), 0);
    f.sources[0].hop = None;
    assert_eq!(run(&f, &ev), denied);
    let mut f = read_facts(&src, selected.clone(), owner(), 0);
    f.authz_selection = None;
    assert_eq!(run(&f, &ev), denied);
    // S3.5 key-on item (a): the owner's membership from a stand-in, no stored PrincipalMirror row
    let mut f = read_facts(&src, selected.clone(), owner(), 0);
    f.owner_mirror_stored = false;
    assert_eq!(run(&f, &ev), denied);
    assert_eq!(ev.calls.load(Ordering::SeqCst), 0);
    assert_eq!(
        lineage_with(&[bucket()], &src, None),
        denied,
        "no owner read"
    );
    // transient: retried, nothing built
    let unavailable = Err(PublishFailure::Retry(
        nv_stx_errors::auz::AUZ_EVALUATOR_UNAVAILABLE,
    ));
    let down = Arc::new(Counting {
        unavailable: true,
        ..Counting::default()
    });
    assert_eq!(
        run(&read_facts(&src, selected, owner(), 0), &down),
        unavailable
    );
    let other = Selection::Selected(ProviderRef {
        release: nv_stx_types::id::ReleaseId::from_bytes([0x2b; 16]).unwrap(),
        ..counting_release()
    });
    assert_eq!(run(&read_facts(&src, other, owner(), 0), &ev), unavailable);
}

/// The evaluation cap (SEAM-05 owner's ruling, the lb's `MAX_LINEAGE_POLICY_READS` = 16). ALLOW: 16 distinct (bucket,
/// folder chain) evaluations (16 folders of one bucket) give a record, each source evaluated. DENY: a 17th folder is
/// refused `EXT_LINEAGE_DENIED` before any evaluator call (the counting stub saw none) and before any read
/// (`lineage_bounds`, which `publish` runs before CP-019's read, refuses it alone), so nothing is written; the refusal is
/// logged with the cap and the code. Sources sharing a folder share one evaluation slot: 17 keys in one folder pass.
#[test]
fn s35_seventeen_evaluations_are_refused_before_any_and_sixteen_are_evaluated() {
    assert_eq!(MAX_LINEAGE_POLICY_READS, 16);
    let keys: Vec<Vec<u8>> = (0..17u8)
        .map(|i| format!("f{i:02}/a.jpg").into_bytes())
        .collect();
    let sources: Vec<LineageSourceRef<'_>> = keys
        .iter()
        .map(|k| (bucket(), k.as_slice(), SOURCE_GENERATION))
        .collect();
    let selected = Selection::Selected(counting_release());
    let run = |sources: &[LineageSourceRef<'_>]| {
        let ev = Arc::new(Counting::default());
        let admitted = admitting(ev.clone());
        let facts = read_facts(sources, selected.clone(), owner(), 0);
        let out = captured_log(|| {
            lineage_with(
                &[bucket()],
                sources,
                Some(OwnerRead {
                    facts: &facts,
                    admitted: Some(&admitted),
                }),
            )
        });
        (out, ev.calls.load(Ordering::SeqCst))
    };
    let ((sixteen, _), calls) = run(&sources[..16]);
    assert_eq!(sixteen.unwrap().unwrap().sources.len(), 16);
    assert_eq!(calls, 16);
    let ((seventeen, log), calls) = run(&sources);
    assert_eq!(
        seventeen,
        Err(PublishFailure::Refused(ext::EXT_LINEAGE_DENIED))
    );
    assert_eq!(calls, 0, "no evaluation over the cap");
    assert!(
        log.contains("EXT_LINEAGE_DENIED") && log.contains("cap=16"),
        "{log}"
    );
    assert_eq!(
        lineage_bounds(&scope(), &[bucket()], &scope(), &sources),
        Err(PublishFailure::Refused(ext::EXT_LINEAGE_DENIED)),
        "the pre-read gate"
    );
    assert_eq!(
        lineage_bounds(&scope(), &[bucket()], &scope(), &sources[..16]),
        Ok(())
    );
    // one folder: one slot however many keys
    let same: Vec<Vec<u8>> = (0..17u8)
        .map(|i| format!("f/{i:02}.jpg").into_bytes())
        .collect();
    let same: Vec<LineageSourceRef<'_>> = same
        .iter()
        .map(|k| (bucket(), k.as_slice(), SOURCE_GENERATION))
        .collect();
    let ((one_slot, _), calls) = run(&same);
    assert!(one_slot.unwrap().is_some());
    assert_eq!(calls, 17, "each source still decided on its own key");
}

/// INV-EXT-35, the hop bound (§3.18.5 [PROPOSED] `max_hop_count = 4`; hop = 1 + the sources' greatest). ALLOW: an
/// ordinary source gives hop 1, and a source at hop 3 gives hop 4. DENY: a source at hop 4 would give 5, refused
/// `EXT_FANOUT_EXCEEDED` before anything is written (no record).
#[test]
fn s35_deny_an_output_past_the_hop_bound_and_allow_one_at_it() {
    assert_eq!(MAX_HOP_COUNT, 4);
    let src = [(bucket(), SOURCE_KEY, SOURCE_GENERATION)];
    let at = |hop: u32| {
        let facts = read_facts(&src, Selection::None, owner(), hop);
        lineage_with(
            &[bucket()],
            &src,
            Some(OwnerRead {
                facts: &facts,
                admitted: None,
            }),
        )
    };
    assert_eq!(at(0).unwrap().unwrap().hop_count, 1);
    assert_eq!(at(3).unwrap().unwrap().hop_count, 4);
    assert_eq!(
        at(4),
        Err(PublishFailure::Refused(ext::EXT_FANOUT_EXCEEDED))
    );
}

/// The tripwire's behavioural half (XO ruling: no binding writes lineage without an owner principal). A lineage
/// binding cannot be built without an owner (`LineageBinding::dev_gate` takes one, the field is no `Option`), the
/// evaluator is asked for exactly that owner, and the key on with no owner read refuses: there is no path to a record
/// that skips the owner (the static half is `exec::tests::s35_tripwire_no_binding_writes_lineage_without_an_owner_principal`).
#[test]
fn s35_tripwire_lineage_is_decided_for_the_bindings_owner_only() {
    let src = [(bucket(), SOURCE_KEY, SOURCE_GENERATION)];
    let ev = Arc::new(Counting::default());
    let admitted = admitting(ev.clone());
    let facts = read_facts(&src, Selection::Selected(counting_release()), owner(), 0);
    let read = OwnerRead {
        facts: &facts,
        admitted: Some(&admitted),
    };
    let other = LineageBinding::dev_gate(ext().release_digest, 1, tid(0x0D));
    // another binding's owner does not own the bucket: refused, and it was that owner who was asked
    assert_eq!(
        lineage_of(
            Some(&other),
            &scope(),
            &[bucket()],
            &scope(),
            &src,
            Some(read),
            ext().release_digest,
            &mut OsEntropy::new(),
        ),
        Err(PublishFailure::Refused(ext::EXT_LINEAGE_DENIED))
    );
    assert_eq!(ev.asked.lock().unwrap()[0].1, tid(0x0D));
    assert!(
        lineage_with(&[bucket()], &src, Some(read))
            .unwrap()
            .is_some()
    );
    assert_eq!(ev.asked.lock().unwrap()[1].1, owner());
    assert_eq!(
        lineage_with(&[bucket()], &src, None),
        Err(PublishFailure::Refused(ext::EXT_LINEAGE_DENIED))
    );
}

// ---- S3.5 key-on item 7: the owner read's guards into the publication transaction ---------------------------------

/// The guard digest of SEAM-14 §3.12 from its text (first 16 bytes of SHA-256 over the DM-CBE bytes), via aws-lc-rs.
fn oracle_digest(set: &PolicyGuardSet) -> [u8; 16] {
    use nv_stx_types::Cbe as _;
    let d = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &set.to_cbe_vec());
    let mut out = [0u8; 16];
    out.copy_from_slice(&d.as_ref()[..16]);
    out
}

/// The set the commit re-checks is the owner read's own: NsPolicy stripe 0, the owner's PrincipalMirror and each
/// source's BucketPolicy, at the generations the decision was made on, one pair per key across sources; the
/// TenantMirror stand-in is not carried; the digest is SEAM-14's over that set.
#[test]
fn s35_owner_guards_are_the_owner_reads_stored_guards_with_their_digest() {
    let g = |n| NonZeroU64::new(n).unwrap();
    let other = BucketId::from_bytes([0x5B; 16]).unwrap();
    let src = [
        (bucket(), SOURCE_KEY, SOURCE_GENERATION),
        (other, SOURCE_KEY, SOURCE_GENERATION),
        (bucket(), b"b.jpg".as_slice(), SOURCE_GENERATION),
    ];
    let (set, digest) = owner_guards(&allowing(&src)).unwrap();
    let expected = PolicyGuardSet::new(vec![
        (PolicyGuardKey::NsPolicy { stripe: 0 }, g(5)),
        (PolicyGuardKey::PrincipalMirror { principal: owner() }, g(9)),
        (PolicyGuardKey::BucketPolicy { bucket: bucket() }, g(1)),
        (PolicyGuardKey::BucketPolicy { bucket: other }, g(1)),
    ])
    .unwrap();
    assert_eq!(set, expected);
    assert!(
        !set.pairs()
            .any(|(k, _)| matches!(k, PolicyGuardKey::TenantMirror)),
        "the tenant stand-in is not carried"
    );
    assert_eq!(digest, oracle_digest(&expected));
}

/// Fail closed: a source with no snapshot refuses `EXT_LINEAGE_DENIED`; two snapshots naming one key at two
/// generations (never one snapshot's answer) refuse `ERR_INTERNAL`.
#[test]
fn s35_owner_guards_refuse_a_missing_snapshot_and_a_split_generation() {
    let src = [(bucket(), SOURCE_KEY, SOURCE_GENERATION)];
    let mut facts = allowing(&src);
    facts.sources[0].snapshot = None;
    assert_eq!(
        owner_guards(&facts).map(|_| ()),
        Err(PublishFailure::Refused(ext::EXT_LINEAGE_DENIED))
    );
    let two = [
        (bucket(), SOURCE_KEY, SOURCE_GENERATION),
        (bucket(), b"b.jpg".as_slice(), SOURCE_GENERATION),
    ];
    let mut facts = allowing(&two);
    let mut moved = owner_snapshot(bucket(), owner());
    moved.guards = PolicyGuardSet::new(vec![(
        PolicyGuardKey::BucketPolicy { bucket: bucket() },
        NonZeroU64::new(2).unwrap(),
    )])
    .unwrap();
    facts.sources[1].snapshot = Some(moved);
    assert_eq!(
        owner_guards(&facts).map(|_| ()),
        Err(PublishFailure::Refused(err::ERR_INTERNAL))
    );
}

/// Key-on L1 (nv-stx5's #2342 owner read): a pair of a kind the publication cannot re-check (a folder, a credential,
/// and each administrative kind: `SystemMirror`, `Principal`, `Tenant`, `System`; #2369 LOW) refuses the whole set
/// `ERR_FEATURE_DISABLED`; it is never dropped. The same facts without it are carried (allow).
#[test]
fn s35_owner_guards_refuse_a_kind_the_commit_cannot_recheck() {
    let src = [(bucket(), SOURCE_KEY, SOURCE_GENERATION)];
    assert!(owner_guards(&allowing(&src)).is_ok(), "allow: no such kind");
    let uncarried = [
        PolicyGuardKey::Folder {
            bucket: bucket(),
            prefix: nv_stx_types::name::FolderPrefix::root(),
        },
        PolicyGuardKey::Credential {
            credential: nv_stx_types::id::CredentialId::from_bytes([0x7C; 16]).unwrap(),
        },
        // the administrative kinds (nv-stx5's #2369 LOW)
        PolicyGuardKey::SystemMirror,
        PolicyGuardKey::Principal {
            principal: tid(0x0D),
        },
        PolicyGuardKey::Tenant { tenant: tid(0x1E) },
        PolicyGuardKey::System,
    ];
    for extra in uncarried {
        let mut facts = allowing(&src);
        let snapshot = facts.sources[0].snapshot.as_mut().unwrap();
        let mut pairs: Vec<_> = snapshot
            .guards
            .pairs()
            .map(|(k, g)| (k.clone(), g))
            .collect();
        pairs.push((extra.clone(), NonZeroU64::new(3).unwrap()));
        snapshot.guards = PolicyGuardSet::new(pairs).unwrap();
        assert_eq!(
            owner_guards(&facts).map(|_| ()),
            Err(PublishFailure::Refused(err::ERR_FEATURE_DISABLED)),
            "{extra:?} must refuse, not be skipped"
        );
    }
}

// ---- CT-AUZ-34 (operator Q11; SEAM-16 owner nv-stx6's ruling): derived output into a second bucket ----------------

/// The job's binding (non-zero), which a second bucket's grant must name.
const BINDING: [u8; 16] = [0x43; 16];

/// The second bucket of the namespace (the grant's own).
fn second() -> BucketId {
    tid::<nv_stx_types::id::BucketKind>(0x15)
}

/// (S3.9 1a on 1b) The grantee the second bucket's grant names, who claimed it at bind.
const GRANTEE: [u8; 16] = [0x50; 16];

/// An active grant that the second bucket's owner issued for that bucket and the release, (S3.9 1b) naming the job's
/// source bucket [`bucket`] and [`GRANTEE`], and claimed by [`BINDING`] at bind (binding generation 1).
fn second_grant() -> DestinationGrant {
    DestinationGrant {
        bucket: second().as_bytes().to_vec(),
        binding_id: BINDING.to_vec(),
        binding_generation: 1,
        source_bucket: bucket().as_bytes().to_vec(),
        grantee: GRANTEE.to_vec(),
        ..active_grant()
    }
}

/// The second-bucket facts of a job under [`BINDING`] reading from [`bucket`], for [`GRANTEE`].
fn second_facts() -> SecondBucket {
    SecondBucket {
        binding: BINDING,
        source: bucket(),
        grantee: PrincipalId::from_bytes(GRANTEE).unwrap(),
    }
}

/// The publication's job check for an output into [`second`] under [`BINDING`]'s grant, at the grant clock `now_ms`.
fn second_job_at(now_ms: fn() -> u64) -> StorageJob {
    StorageJob::new(
        JobId::from_bytes([0x6A; 16]).unwrap(),
        FENCE,
        second(),
        grant_id(),
        ext().release_digest,
        now_ms,
        None,
    )
    .with_second_bucket(Some(second_facts()))
}

/// (S3.9 1a on 1b) `principal`'s mirror in the namespace, membership `active`.
fn mirror(
    principal: [u8; 16],
    active: bool,
) -> nv_stx_metadata::records::principal_mirror::PrincipalMirror {
    nv_stx_metadata::records::principal_mirror::PrincipalMirror::new(
        &PrincipalId::from_bytes(principal).unwrap(),
        1,
        PrincipalKind::LocalUser,
        nv_stx_types::principal::PrincipalHome::Tenant(tid(0x1E)),
        active,
    )
}

fn unknown_clock() -> u64 {
    CLOCK_UNKNOWN_MS
}

/// CT-AUZ-34, where the output goes (`output_bucket`). ALLOW: the source's own bucket's grant keeps the source's bucket
/// (bound or not, S3.5 (b) unchanged); another bucket's grant naming the job's binding sends it to that bucket.
/// DENY (`None`, nothing may be written): another bucket's grant naming another binding, naming none, a job under no
/// binding record, and an all-zero binding.
#[test]
fn ct_auz_34_the_output_goes_to_the_source_or_a_second_bucket_bound_to_the_binding() {
    assert_eq!(
        output_bucket(&active_grant(), bucket(), None),
        Some(bucket())
    );
    assert_eq!(
        output_bucket(&active_grant(), bucket(), Some(BINDING)),
        Some(bucket())
    );
    assert_eq!(
        output_bucket(&second_grant(), bucket(), Some(BINDING)),
        Some(second())
    );
    let other_binding = DestinationGrant {
        binding_id: vec![0x44; 16],
        ..second_grant()
    };
    let unbound = DestinationGrant {
        binding_id: Vec::new(),
        binding_generation: 0,
        ..second_grant()
    };
    // (S3.9 1a on 1b) a second bucket's grant naming no source, another source (a re-created bucket of the same name
    // has another ID), or no grantee
    let no_source = DestinationGrant {
        source_bucket: Vec::new(),
        ..second_grant()
    };
    let other_source = DestinationGrant {
        source_bucket: vec![0x16; 16],
        ..second_grant()
    };
    let no_grantee = DestinationGrant {
        grantee: Vec::new(),
        ..second_grant()
    };
    for (g, binding, why) in [
        (&other_binding, Some(BINDING), "another binding's grant"),
        (&unbound, Some(BINDING), "a grant naming no binding"),
        (&second_grant(), None, "a job under no binding record"),
        (&second_grant(), Some([0u8; 16]), "an all-zero binding"),
        (&no_source, Some(BINDING), "a grant naming no source bucket"),
        (
            &other_source,
            Some(BINDING),
            "a grant naming another source bucket",
        ),
        (&no_grantee, Some(BINDING), "a grant naming no grantee"),
    ] {
        assert_eq!(output_bucket(g, bucket(), binding), None, "DENY {why}");
    }
}

/// CT-AUZ-34, the recheck INSIDE the publication transaction, on the grant row the attempt read LOCKED (`StorageJob`).
/// ALLOW: the second bucket's live grant naming the binding admits the attempt and records its generation.
/// DENY, each refused for good with `EXT_CAPABILITY_DENIED` and nothing published: revoked between bind and publish,
/// expired, naming another binding, gone (no row), and a grant of another bucket than the output's.
/// DEFER: an expiring grant whose liveness cannot be judged (no synchronised clock) is `ERR_DEPENDENCY_UNAVAILABLE`,
/// retried, never published; a revoked one is still refused (revoked whatever the clock).
#[test]
fn ct_auz_34_the_locked_grant_recheck_refuses_or_defers_and_never_publishes() {
    let row = job_row(JobState::Running, FENCE);
    let job = second_job_at(now);
    let next = job
        .admit(Some(&row), Some(&second_grant()), generation(0x44))
        .unwrap();
    assert_eq!(next.output_generation, vec![0x44; 16], "ALLOW");
    assert_eq!(job.seen(), None);

    let revoked = DestinationGrant {
        state: u32::from(GrantState::Revoked.code()),
        revoked_ms: 2_000,
        generation: 2,
        ..second_grant()
    };
    let expired = DestinationGrant {
        expires_at_ms: NOW_MS,
        ..second_grant()
    };
    let other_binding = DestinationGrant {
        binding_id: vec![0x44; 16],
        ..second_grant()
    };
    let source_bucket = DestinationGrant {
        bucket: bucket().as_bytes().to_vec(),
        ..second_grant()
    };
    let cases = [
        (
            Some(revoked.clone()),
            JobSeen::Denied(GrantRefusal::Denied(GrantDenied::Revoked)),
        ),
        (
            Some(expired),
            JobSeen::Denied(GrantRefusal::Denied(GrantDenied::Expired)),
        ),
        (Some(other_binding), JobSeen::NotThisBinding),
        (None, JobSeen::Denied(GrantRefusal::Absent)),
        (
            Some(source_bucket),
            JobSeen::Denied(GrantRefusal::Denied(GrantDenied::OtherBucket)),
        ),
        // (S3.9 1a on 1b) the source no longer matches the job's (another bucket, or a re-created one with a new ID),
        // or the grant names none
        (
            Some(DestinationGrant {
                source_bucket: vec![0x16; 16],
                ..second_grant()
            }),
            JobSeen::Denied(GrantRefusal::Denied(GrantDenied::SourceBucket)),
        ),
        (
            Some(DestinationGrant {
                source_bucket: Vec::new(),
                ..second_grant()
            }),
            JobSeen::Denied(GrantRefusal::Denied(GrantDenied::SourceBucket)),
        ),
        // (nv-stx7's NOD 2) not the claim as recorded: another grantee, or another binding generation
        (
            Some(DestinationGrant {
                grantee: vec![0x51; 16],
                ..second_grant()
            }),
            JobSeen::NotThisBinding,
        ),
        (
            Some(DestinationGrant {
                binding_generation: 2,
                ..second_grant()
            }),
            JobSeen::NotThisBinding,
        ),
    ];
    for (grant, why) in cases {
        let job = second_job_at(now);
        let e = job
            .admit(Some(&row), grant.as_ref(), generation(0x45))
            .unwrap_err();
        assert_eq!(e.code(), ext::EXT_CAPABILITY_DENIED, "{why:?}");
        assert_eq!(job.seen(), Some(why));
        assert_eq!(
            failure_of(&e, job.seen()),
            Err(PublishFailure::Refused(ext::EXT_CAPABILITY_DENIED)),
            "{why:?}"
        );
    }

    // DEFER: an expiry that cannot be judged
    let expiring = DestinationGrant {
        expires_at_ms: NOW_MS + 10_000,
        ..second_grant()
    };
    let job = second_job_at(unknown_clock);
    let e = job
        .admit(Some(&row), Some(&expiring), generation(0x46))
        .unwrap_err();
    assert_eq!(e.code(), err::ERR_DEPENDENCY_UNAVAILABLE);
    assert_eq!(job.seen(), Some(JobSeen::Unevaluable));
    assert_eq!(
        failure_of(&e, job.seen()),
        Err(PublishFailure::Retry(err::ERR_DEPENDENCY_UNAVAILABLE))
    );
    // a grant with no expiry needs no clock: still admitted
    assert!(
        second_job_at(unknown_clock)
            .admit(Some(&row), Some(&second_grant()), generation(0x47))
            .is_ok()
    );
    // revoked whatever the clock: refused for good, not deferred
    let job = second_job_at(unknown_clock);
    let revoked_expiring = DestinationGrant {
        expires_at_ms: NOW_MS + 10_000,
        ..revoked
    };
    let e = job
        .admit(Some(&row), Some(&revoked_expiring), generation(0x48))
        .unwrap_err();
    assert_eq!(e.code(), ext::EXT_CAPABILITY_DENIED);
    // the fence is still checked first: a lost lease publishes nothing whatever the grant
    let job = second_job_at(unknown_clock);
    let e = job
        .admit(
            Some(&job_row(JobState::Running, FENCE + 1)),
            Some(&expiring),
            generation(0x49),
        )
        .unwrap_err();
    assert_eq!(failure_of(&e, job.seen()), Err(PublishFailure::Fenced));
}

/// S3.9 1a on 1b (nv-stx7's NOD 1, SEAM-14 INV-AUZ-30): the grantee's liveness, on the principal mirror the publication
/// attempt read LOCKED. ALLOW: the grantee an active member. DENY, each `EXT_CAPABILITY_DENIED` and nothing published
/// (refused for good): the grantee disabled between claim and publish (membership inactive), its mirror gone, and a
/// mirror of another principal. A job into the source's own bucket names no grantee and reads none.
#[test]
fn s39_a_second_buckets_grantee_must_still_be_an_active_member_at_publish() {
    let job = second_job_at(now);
    assert_eq!(
        job.grantee(),
        Some(nv_stx_metadata::authority::PrincipalMirrorKey {
            principal: PrincipalId::from_bytes(GRANTEE).unwrap()
        })
    );
    job.admit_grantee(Some(&mirror(GRANTEE, true))).unwrap();
    assert_eq!(job.seen(), None, "ALLOW");
    for (m, why) in [
        (
            Some(mirror(GRANTEE, false)),
            "disabled between claim and publish",
        ),
        (None, "the mirror gone"),
        (Some(mirror([0x51; 16], true)), "another principal's mirror"),
    ] {
        let job = second_job_at(now);
        let e = job.admit_grantee(m.as_ref()).unwrap_err();
        assert_eq!(e.code(), ext::EXT_CAPABILITY_DENIED, "{why}");
        assert_eq!(job.seen(), Some(JobSeen::GranteeInactive), "{why}");
        assert_eq!(
            failure_of(&e, job.seen()),
            Err(PublishFailure::Refused(ext::EXT_CAPABILITY_DENIED)),
            "{why}"
        );
    }
    let own = storage_job();
    assert_eq!(own.grantee(), None);
    assert!(own.admit_grantee(None).is_ok());
}

/// CT-AUZ-34 tripwire (the source's own bucket is unchanged): a job publishing into the source's bucket checks no
/// binding and keeps S3.5's clock rule (an expiring grant at the unsynchronised clock is expired, refused), and a
/// second bucket's grant never covers it.
#[test]
fn ct_auz_34_tripwire_the_source_buckets_check_is_unchanged() {
    let row = job_row(JobState::Running, FENCE);
    let bound_elsewhere = DestinationGrant {
        binding_id: vec![0x44; 16],
        binding_generation: 1,
        ..active_grant()
    };
    assert!(
        storage_job()
            .admit(Some(&row), Some(&bound_elsewhere), generation(0x44))
            .is_ok(),
        "the source's bucket checks no binding in the transaction (bind refuses a bound grant there)"
    );
    let expiring = DestinationGrant {
        expires_at_ms: NOW_MS + 10_000,
        ..active_grant()
    };
    let job = storage_job_at(unknown_clock);
    assert!(
        job.admit(Some(&row), Some(&expiring), generation(0x45))
            .is_err()
    );
    assert_eq!(
        job.seen(),
        Some(JobSeen::Denied(GrantRefusal::Denied(GrantDenied::Expired)))
    );
    let job = storage_job();
    assert!(
        job.admit(Some(&row), Some(&second_grant()), generation(0x46))
            .is_err()
    );
    assert_eq!(
        job.seen(),
        Some(JobSeen::Denied(GrantRefusal::Denied(
            GrantDenied::OtherBucket
        )))
    );
    // no grant named: refused before any read (a binding without an output publishes nothing)
    let p = DerivedOutputProposal {
        grant: OutputGrant::Binding {
            grant: None,
            binding: BINDING,
            release_digest: ext().release_digest,
        },
        ..proposal(bucket(), OUT_KEY, 4)
    };
    assert_eq!(
        precheck(Some(grant_id()), &limits(), &p),
        Err(PublishFailure::Refused(ext::EXT_CAPABILITY_DENIED))
    );
}

/// The key-off tripwire (lineage off: nothing changes): a `StorageJob` declares no policy guards unless the writer gave
/// it the owner read's set, which it does only with a lineage record (`publish`); with them, it declares exactly those.
#[test]
fn s35_tripwire_storage_jobs_policy_guards_are_none_unless_given() {
    assert!(storage_job().policy_guards().is_none(), "key off: no guard");
    let src = [(bucket(), SOURCE_KEY, SOURCE_GENERATION)];
    let guards = owner_guards(&allowing(&src)).unwrap();
    assert_eq!(
        storage_job()
            .with_guards(Some(guards.clone()))
            .policy_guards(),
        Some(guards)
    );
}

// ---- S3.9 P5 (SEAM-16 owner nv-stx6's ruling): derived output from a VERSIONED source ----------------------------

/// (S3.9 P5) The provider a derived output publishes under decides by the TARGET bucket's own versioning, as a client
/// PUT's does: ALLOW an Enabled bucket's output as a new versioned version (before P5 the sink bound none, so this was
/// `ERR_FEATURE_NOT_INSTALLED`, 501), a Suspended one's as the null version; an Unversioned bucket's is unchanged (the
/// unversioned null publication). The publication reads the state in its own transaction (`publish_disposition` at
/// object-io `publication.rs`); this is the decision on each state it can read.
#[cfg(feature = "provider-version-lifecycle")]
#[test]
fn s39p5_a_derived_output_follows_the_target_buckets_versioning() {
    use nv_stx_metadata::records::policy_state::Versioning;
    use nv_stx_object_io::pipeline::versioning::{
        PublicVersion, UNVERSIONED_PUBLISH, publish_disposition,
    };
    // the disposition, or the refusal's registered code (before P5: `ERR_FEATURE_NOT_INSTALLED` for both versioned states)
    let on =
        |s: Versioning| publish_disposition(output_versioning(), s as i32).map_err(|e| e.code());
    // ALLOW: a versioned bucket's output is a new version with its own versionId, never refused and never None
    assert_eq!(
        on(Versioning::Enabled).map(|d| d.version),
        Ok(PublicVersion::Versioned)
    );
    assert_eq!(
        on(Versioning::Suspended).map(|d| d.version),
        Ok(PublicVersion::Null)
    );
    // ALLOW (unchanged): an unversioned bucket's output is the unversioned publication it always was
    assert_eq!(on(Versioning::Unversioned), Ok(UNVERSIONED_PUBLISH));
}

/// (S3.9 P5, ruling (c)) The output's lineage metadata names the source version the delivery read, in the SEAM-02
/// OD-DM-02 text (oracle: written here by hand from the canonical base32 of the generation, not by `PublicVersionId`).
/// - ALLOW: a versioned source names `1` plus its generation's 26 digits and kind `versioned`; a null source `null`.
/// - DENY: a delivery whose source version was deleted before the job (no version row: `source_version` `None`) is
///   refused `IO_NOT_FOUND` before any read or write: nothing published, and no other version substituted.
#[test]
fn s39p5_the_output_names_its_source_version_and_a_deleted_source_publishes_nothing() {
    use nv_stx_types::version::{PublicVersionId, VersionToken};
    let versioned = DerivedOutputProposal {
        source_version: Some(PublicVersionId::Versioned(VersionToken::of(
            InternalGenerationId::from_bytes(SOURCE_GENERATION).unwrap(),
        ))),
        ..proposal(bucket(), OUT_KEY, 4)
    };
    let m = output_metadata(&versioned).unwrap();
    assert_eq!(m.content_type, b"text/plain");
    assert_eq!(
        m.user_metadata,
        vec![
            (
                b"nvstx-source-version-id".to_vec(),
                b"12wbhe5rq2wbhe5rq2wbhe5rq2w".to_vec()
            ),
            (b"nvstx-source-version-kind".to_vec(), b"versioned".to_vec()),
        ]
    );
    assert!(m.tags.is_empty());
    let null = proposal(bucket(), OUT_KEY, 4);
    assert_eq!(
        output_metadata(&null).unwrap().user_metadata,
        vec![
            (b"nvstx-source-version-id".to_vec(), b"null".to_vec()),
            (b"nvstx-source-version-kind".to_vec(), b"null".to_vec()),
        ]
    );
    // DENY: the source version is gone: refused, never published under another version's name
    let deleted = DerivedOutputProposal {
        source_version: None,
        ..proposal(bucket(), OUT_KEY, 4)
    };
    assert_eq!(
        output_metadata(&deleted).map(|m| m.user_metadata),
        Err(PublishFailure::Refused(nv_stx_errors::io::IO_NOT_FOUND))
    );
}
