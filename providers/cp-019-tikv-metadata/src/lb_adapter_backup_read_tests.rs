//! S4.18 B3a: `read_backup_target` over the in-memory store. ALLOW: the tenant's root reads its own namespace's
//! loopback bucket through the policy that names the repository, with the R4 guard set and an owner-only allow. DENY
//! (concealed `None`): another namespace's `dest_id`, an unnamed repository, a policy naming another Destination, a
//! Destination another provider holds, a non-root member, a stale session generation, a suspended tenant, a target
//! the caller refuses. FAIL CLOSED: no namespace stand-in, no tenant mirror, a selected provider not admitted
//! (`AUZ_DEPENDENCY_UNAVAILABLE`), quorum loss (`MD_QUORUM_UNAVAILABLE`). A bucket the root does not own is an
//! owner-only deny, returned for the kernel to refuse.
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use core::task::{Context, Poll, Waker};

use super::*;
use crate::test_doubles::MemPolicyStore;
use crate::test_doubles::backup_read::{
    BUCKET, BUCKET_NAME, DEST, DEST_B, OTHER, OWNER, POLICY, PSG, destination, destination_key,
    fixture, ns_a, principal, put_policy, repository, store, tenant_row,
};
use nv_stx_auth::decision::DecisionEffect;
use nv_stx_types::id::{BucketId, NamespaceId};
use nv_stx_types::profile::ProviderRef;

fn run<F: core::future::Future>(f: F) -> F::Output {
    let mut f = core::pin::pin!(f);
    match f.as_mut().poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(v) => v,
        Poll::Pending => panic!("an in-memory read waited"),
    }
}

fn ask(who: u8) -> BackupReadAsk {
    BackupReadAsk {
        scope: ns_a(),
        principal: principal(who),
        principal_state_generation: PSG,
        dest_id: DEST,
        repository: repository(),
    }
}

fn key() -> ObjectKey {
    ObjectKey::from_wire_bytes(format!("nvstx-bak/v1/{}/repository", repository()).as_bytes())
        .unwrap()
}

/// The caller's decode: every Destination names `loopback` and the one key.
fn target(_: &Destination) -> Option<(BucketName, ObjectKey)> {
    Some((BucketName::new(BUCKET_NAME).unwrap(), key()))
}

fn world() -> MemPolicyStore {
    store(vec![1], vec![2])
}

fn read(
    m: &MemPolicyStore,
    provider: Option<ProviderRef>,
    tenant_mirror: bool,
    a: &BackupReadAsk,
) -> Result<Option<BackupReadView>, MdError> {
    let fx = fixture(provider, tenant_mirror);
    run(read_backup_target(m, &&fx, None, a, target))
}

#[test]
fn allow_the_root_reads_its_own_loopback_object_under_the_r4_guards() {
    let v = read(&world(), None, true, &ask(OWNER)).unwrap().unwrap();
    assert_eq!(v.bucket.bucket, BucketId::from_bytes([BUCKET; 16]).unwrap());
    assert_eq!(v.key, key());
    assert_eq!(v.decision.effect, DecisionEffect::Allow);
    assert_eq!(v.namespace.policy_generation.get(), 4);
    let keys: Vec<PolicyGuardKey> = v.guards.pairs().map(|(k, _)| k.clone()).collect();
    assert_eq!(keys.len(), 4);
    for k in [
        PolicyGuardKey::NsPolicy { stripe: 0 },
        PolicyGuardKey::PrincipalMirror {
            principal: principal(OWNER),
        },
        PolicyGuardKey::TenantMirror,
        PolicyGuardKey::BucketPolicy {
            bucket: BucketId::from_bytes([BUCKET; 16]).unwrap(),
        },
    ] {
        assert!(keys.contains(&k), "{k:?}");
    }
}

#[test]
fn deny_another_namespaces_destination_is_concealed() {
    let a = BackupReadAsk {
        dest_id: DEST_B,
        ..ask(OWNER)
    };
    assert!(read(&world(), None, true, &a).unwrap().is_none());
}

#[test]
fn deny_a_repository_no_policy_names_is_concealed() {
    let a = BackupReadAsk {
        repository: RepositoryId::from_bytes([0xB3; 16]).unwrap(),
        ..ask(OWNER)
    };
    assert!(read(&world(), None, true, &a).unwrap().is_none());
}

#[test]
fn deny_a_policy_naming_another_destination_does_not_name_the_repository() {
    let mut m = world();
    m.remove(&crate::test_doubles::backup_read::policy_key(
        &ns_a(),
        POLICY,
    ));
    put_policy(&mut m, &ns_a(), POLICY, [0xD9; 16], 0xB2);
    assert!(read(&m, None, true, &ask(OWNER)).unwrap().is_none());
}

#[test]
fn deny_a_destination_another_provider_holds_is_concealed() {
    let mut m = world();
    let mut d = destination(DEST, vec![1]);
    d.owner_provider = "cp-006".into();
    let k = destination_key(&ns_a(), DEST);
    m.insert(
        k.clone(),
        crate::record_value::encode_owned(&ns_a(), &k, &d).unwrap(),
    );
    assert!(read(&m, None, true, &ask(OWNER)).unwrap().is_none());
}

#[test]
fn deny_a_member_who_is_not_the_root_and_a_stale_session_are_concealed() {
    assert!(read(&world(), None, true, &ask(OTHER)).unwrap().is_none());
    let stale = BackupReadAsk {
        principal_state_generation: PSG + 1,
        ..ask(OWNER)
    };
    assert!(read(&world(), None, true, &stale).unwrap().is_none());
    let mut m = world();
    tenant_row(
        &mut m,
        OWNER,
        nv_stx_metadata::records::tenant_record::TENANT_ACTIVE + 1,
    );
    assert!(read(&m, None, true, &ask(OWNER)).unwrap().is_none());
}

#[test]
fn deny_a_target_the_caller_refuses_reads_no_bucket() {
    let fx = fixture(None, true);
    let m = world();
    let got = run(read_backup_target(&m, &&fx, None, &ask(OWNER), |_| None));
    assert!(got.unwrap().is_none());
}

#[test]
fn fail_closed_without_a_stand_in_a_tenant_mirror_or_an_admitted_provider() {
    let c = BackupReadAsk {
        scope: NamespaceScope {
            namespace: NamespaceId::from_bytes([0x24; 16]).unwrap(),
            ..ns_a()
        },
        ..ask(OWNER)
    };
    let e = read(&world(), None, true, &c).unwrap_err();
    assert_eq!(e.code(), auz::AUZ_DEPENDENCY_UNAVAILABLE);
    let e = read(&world(), None, false, &ask(OWNER)).unwrap_err();
    assert_eq!(e.code(), auz::AUZ_DEPENDENCY_UNAVAILABLE);
    let provider = ProviderRef {
        package: nv_stx_types::id::PackageId::from_bytes([0x21; 16]).unwrap(),
        release: nv_stx_types::id::ReleaseId::from_bytes([0x22; 16]).unwrap(),
        release_digest: nv_stx_types::ArtifactDigest::from_cbe([0x23; 32]),
    };
    let e = read(&world(), Some(provider), true, &ask(OWNER)).unwrap_err();
    assert_eq!(e.code(), auz::AUZ_DEPENDENCY_UNAVAILABLE);
    let mut m = world();
    m.set_down(true);
    let e = read(&m, None, true, &ask(OWNER)).unwrap_err();
    assert_eq!(e.code(), md::MD_QUORUM_UNAVAILABLE);
}

#[test]
fn a_bucket_the_root_does_not_own_is_an_owner_only_deny() {
    let mut m = world();
    crate::test_doubles::backup_read::seed_bucket(&mut m, &ns_a(), BUCKET_NAME, BUCKET, OTHER);
    let v = read(&m, None, true, &ask(OWNER)).unwrap().unwrap();
    assert_ne!(v.decision.effect, DecisionEffect::Allow);
}
