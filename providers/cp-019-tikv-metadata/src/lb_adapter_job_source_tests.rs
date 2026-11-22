//! S3.9 slice 5 (nv-stx's ruling (A), nv-stx7's SEAM-14 A1-A4): `read_job_source` over the in-memory store and the
//! backup-read world (namespace A's bucket [`BUCKET`] owned by the root [`OWNER`]; [`OTHER`] an Active member; the
//! source rows of `seed_job_source`). ALLOW: the root names a versioned version and the null version and reads the
//! exact generation, its sequence and length, the R4 guard set and an owner-only allow on `s3:GetObjectVersion`.
//! CONCEALED (`None`, one answer for all): a missing version, a delete marker, a versioned ID naming a null version,
//! the null version of a key with none, another namespace's bucket ID, a principal who is not a member, (5b review M2)
//! a missing or another tenant's namespace (no stand-in). A member who may not read gets the deny decision, for the
//! kernel's acceptance to refuse (and storage to conceal). FAIL CLOSED: no tenant mirror (`AUZ_DEPENDENCY_UNAVAILABLE`).
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use core::task::{Context, Poll, Waker};

use super::*;
use crate::test_doubles::MemPolicyStore;
use crate::test_doubles::backup_read::{
    BUCKET, BUCKET_B, JOB_GEN, JOB_KEY, JOB_MARKER, JOB_NULL, OTHER, OWNER, fixture, ns_a,
    seed_job_source, store,
};
use nv_stx_auth::decision::DecisionEffect;
use nv_stx_types::version::VersionToken;

fn run<F: core::future::Future>(f: F) -> F::Output {
    let mut f = core::pin::pin!(f);
    match f.as_mut().poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(v) => v,
        Poll::Pending => panic!("an in-memory read waited"),
    }
}

fn bucket() -> BucketId {
    BucketId::from_bytes([BUCKET; 16]).unwrap()
}

fn generation(g: u8) -> InternalGenerationId {
    InternalGenerationId::from_bytes([g; 16]).unwrap()
}

fn world(with_null: bool) -> MemPolicyStore {
    let mut m = store(vec![1], vec![2]);
    seed_job_source(&mut m, with_null);
    m
}

fn ask(who: u8, bucket: BucketId, version: PublicVersionId) -> JobSourceAsk {
    JobSourceAsk {
        scope: ns_a(),
        principal: PrincipalId::from_bytes([who; 16]).unwrap(),
        bucket,
        key: ObjectKey::from_wire_bytes(JOB_KEY).unwrap(),
        version,
    }
}

fn versioned(g: u8) -> PublicVersionId {
    PublicVersionId::Versioned(VersionToken::of(generation(g)))
}

fn read(
    m: &MemPolicyStore,
    tenant_mirror: bool,
    a: &JobSourceAsk,
) -> Result<Option<JobSourceView>, MdError> {
    let fx = fixture(None, tenant_mirror);
    run(read_job_source(m, &&fx, None, a))
}

#[test]
fn s39_5_allow_the_owner_reads_the_exact_versioned_and_null_versions() {
    let m = world(true);
    let v = read(&m, true, &ask(OWNER, bucket(), versioned(JOB_GEN)))
        .unwrap()
        .unwrap();
    assert_eq!(v.generation, generation(JOB_GEN));
    assert_eq!((v.version_seq, v.length), (2, 5));
    assert_eq!(v.bucket.bucket, bucket());
    assert_eq!(v.decision.effect, DecisionEffect::Allow);
    assert_eq!(v.guards.pairs().count(), 4);
    // `null` is the head's null version, never the current one (a delete marker here)
    let n = read(&m, true, &ask(OWNER, bucket(), PublicVersionId::Null))
        .unwrap()
        .unwrap();
    assert_eq!(n.generation, generation(JOB_NULL));
    assert_eq!(n.version_seq, 1);
}

#[test]
fn s39_5_deny_every_hidden_or_missing_source_is_the_same_none() {
    let m = world(false);
    for (who, b, version, why) in [
        (OWNER, bucket(), versioned(0x70), "a missing version"),
        (OWNER, bucket(), versioned(JOB_MARKER), "a delete marker"),
        (OWNER, bucket(), PublicVersionId::Null, "no null version"),
        (
            OWNER,
            BucketId::from_bytes([BUCKET_B; 16]).unwrap(),
            versioned(JOB_GEN),
            "another namespace's bucket",
        ),
        (0x77, bucket(), versioned(JOB_GEN), "not a member"),
    ] {
        assert!(
            read(&m, true, &ask(who, b, version)).unwrap().is_none(),
            "{why}"
        );
    }
    // a versioned ID naming a null version
    let m = world(true);
    assert!(
        read(&m, true, &ask(OWNER, bucket(), versioned(JOB_NULL)))
            .unwrap()
            .is_none()
    );
}

#[test]
fn s39_5_deny_a_member_who_may_not_read_gets_the_deny_for_the_kernel() {
    let v = read(
        &world(false),
        true,
        &ask(OTHER, bucket(), versioned(JOB_GEN)),
    )
    .unwrap()
    .unwrap();
    assert_ne!(v.decision.effect, DecisionEffect::Allow);
}

#[test]
fn s39_5_fail_closed_without_a_tenant_mirror() {
    let e = read(
        &world(false),
        false,
        &ask(OWNER, bucket(), versioned(JOB_GEN)),
    )
    .unwrap_err();
    assert_eq!(e.code(), auz::AUZ_DEPENDENCY_UNAVAILABLE);
}

/// 5b review M2 (XO MAJOR of 19 November 2026): a namespace with no stand-in here, missing or another tenant's (the
/// same namespace bytes under another tenant), is the one concealed answer, as a missing source; never a 503 that tells
/// it from a visible namespace. PRESERVE: the visible namespace still reads.
#[test]
fn s39_5b_a_missing_or_foreign_namespace_is_concealed_as_a_missing_source() {
    let m = world(false);
    let mut missing = ask(OWNER, bucket(), versioned(JOB_GEN));
    missing.scope.namespace = nv_stx_types::id::NamespaceId::from_bytes([0x29; 16]).unwrap();
    assert!(read(&m, true, &missing).unwrap().is_none(), "missing");
    let mut foreign = ask(OWNER, bucket(), versioned(JOB_GEN));
    foreign.scope.tenant = nv_stx_types::id::TenantId::from_bytes([0x12; 16]).unwrap();
    assert!(read(&m, true, &foreign).unwrap().is_none(), "foreign");
    assert!(
        read(&m, true, &ask(OWNER, bucket(), versioned(0x70)))
            .unwrap()
            .is_none(),
        "the missing version they look like"
    );
    assert!(
        read(&m, true, &ask(OWNER, bucket(), versioned(JOB_GEN)))
            .unwrap()
            .is_some()
    );
}
