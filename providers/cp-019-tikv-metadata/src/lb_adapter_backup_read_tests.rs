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

fn policy_ask(who: u8, policy: u8) -> PolicyAsk {
    PolicyAsk {
        scope: ns_a(),
        principal: principal(who),
        principal_state_generation: PSG,
        policy: crate::test_doubles::backup_read::policy_id(policy),
    }
}

fn get_policy(m: &MemPolicyStore, a: &PolicyAsk) -> Result<Option<PolicyView>, MdError> {
    let fx = fixture(None, true);
    run(read_backup_policy(m, &&fx, a))
}

/// S4.18 B3a (nv-stx's verify-ids ruling, condition 2). ALLOW: the tenant's root gets its own policy's Destination and
/// repository.
#[test]
fn allow_the_root_gets_its_own_policys_destination_and_repository() {
    let v = get_policy(&world(), &policy_ask(OWNER, POLICY))
        .unwrap()
        .unwrap();
    assert_eq!(v.dest_id, DEST);
    assert_eq!(v.repository, repository());
    assert_eq!(v.destination.dest_id, DEST.to_vec());
    assert_eq!(v.destination.backup_profile, vec![1]);
    assert_eq!(
        v.generation, 1,
        "S4.18 T2-1d-3b: the policy's generation as read"
    );
}

/// The Checkpoint row `ck` (`[ck; 16]`) of policy [`POLICY`] in `s`, `Open` at seq 1.
fn put_checkpoint(m: &mut MemPolicyStore, s: &NamespaceScope, ck: u8) {
    use nv_stx_metadata::records::backup_state::{BarrierBody, CheckpointState, KIND_FULL};
    let checkpoint = CheckpointId::from_bytes([ck; 16]).unwrap();
    let k = CheckpointKey { checkpoint }.encode_in(s).unwrap();
    let c = Checkpoint {
        checkpoint_id: vec![ck; 16],
        attempt: vec![0xA7; 16],
        policy_id: vec![POLICY; 16],
        seq: 1,
        kind: KIND_FULL,
        base_seq: 1,
        barrier: Some(BarrierBody {
            barrier_ts: 77,
            partitions: 1,
            last_order: vec![0],
        }),
        state: CheckpointState::Open as i32,
        ..Checkpoint::default()
    };
    m.insert(
        k.clone(),
        crate::record_value::encode_owned(s, &k, &c).unwrap(),
    );
}

fn checkpoint_ask(who: u8, ck: u8) -> CheckpointAsk {
    CheckpointAsk {
        scope: ns_a(),
        principal: principal(who),
        principal_state_generation: PSG,
        checkpoint: CheckpointId::from_bytes([ck; 16]).unwrap(),
    }
}

fn get_checkpoint(m: &MemPolicyStore, a: &CheckpointAsk) -> Result<Option<Checkpoint>, MdError> {
    let fx = fixture(None, true);
    run(read_backup_checkpoint(m, &&fx, a))
}

/// S4.18 T2-1d-3b (`metadata.backup.get`). ALLOW: the tenant's root reads its namespace's checkpoint as stored. DENY,
/// each the one concealed `None`: a checkpoint of namespace B asked in A, an unknown one, a member who is not the root,
/// a stale session generation. FAIL CLOSED: no stand-in is `AUZ_DEPENDENCY_UNAVAILABLE`, quorum loss
/// `MD_QUORUM_UNAVAILABLE`.
#[test]
fn s418_t21d3b_the_root_reads_its_own_checkpoint_and_nothing_else() {
    let mut m = world();
    put_checkpoint(&mut m, &ns_a(), 0xC1);
    put_checkpoint(&mut m, &crate::test_doubles::backup_read::ns_b(), 0xC2);
    let c = get_checkpoint(&m, &checkpoint_ask(OWNER, 0xC1))
        .unwrap()
        .unwrap();
    assert_eq!((c.checkpoint_id, c.seq), (vec![0xC1; 16], 1));
    assert!(
        get_checkpoint(&m, &checkpoint_ask(OWNER, 0xC2))
            .unwrap()
            .is_none()
    );
    assert!(
        get_checkpoint(&m, &checkpoint_ask(OWNER, 0xC3))
            .unwrap()
            .is_none()
    );
    assert!(
        get_checkpoint(&m, &checkpoint_ask(OTHER, 0xC1))
            .unwrap()
            .is_none()
    );
    let stale = CheckpointAsk {
        principal_state_generation: PSG + 1,
        ..checkpoint_ask(OWNER, 0xC1)
    };
    assert!(get_checkpoint(&m, &stale).unwrap().is_none());
    let foreign = CheckpointAsk {
        scope: NamespaceScope {
            namespace: NamespaceId::from_bytes([0x24; 16]).unwrap(),
            ..ns_a()
        },
        ..checkpoint_ask(OWNER, 0xC1)
    };
    assert_eq!(
        get_checkpoint(&m, &foreign).unwrap_err().code(),
        auz::AUZ_DEPENDENCY_UNAVAILABLE
    );
    m.set_down(true);
    assert_eq!(
        get_checkpoint(&m, &checkpoint_ask(OWNER, 0xC1))
            .unwrap_err()
            .code(),
        md::MD_QUORUM_UNAVAILABLE
    );
}

/// The RestoreRecord row `rd` (`[rd; 16]`) of policy [`POLICY`] in `s`, `Planned` at seq 1.
fn put_restore(m: &mut MemPolicyStore, s: &NamespaceScope, rd: u8) {
    use nv_stx_metadata::records::restore::{
        RestoreDependenciesBody, RestoreRecordState, RestoreSelectorBody, SCOPE_NAMESPACE,
        SELECTOR_LATEST, TARGET_REPLACE,
    };
    let restore = RestoreId::from_bytes([rd; 16]).unwrap();
    let k = RestoreRecordKey { restore }.encode_in(s).unwrap();
    let r = RestoreRecord {
        restore_id: vec![rd; 16],
        policy_id: vec![POLICY; 16],
        dest_id: DEST.to_vec(),
        repository_id: vec![0xB2; 16],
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
    m.insert(
        k.clone(),
        crate::record_value::encode_owned(s, &k, &r).unwrap(),
    );
}

fn restore_ask(who: u8, rd: u8) -> RestoreAsk {
    RestoreAsk {
        scope: ns_a(),
        principal: principal(who),
        principal_state_generation: PSG,
        restore: RestoreId::from_bytes([rd; 16]).unwrap(),
    }
}

fn get_restore(m: &MemPolicyStore, a: &RestoreAsk) -> Result<Option<RestoreRecord>, MdError> {
    let fx = fixture(None, true);
    run(read_restore(m, &&fx, a))
}

/// S4.18 T4-1b (`metadata.restore.get`, SEAM-14 condition (3)). ALLOW: the tenant's root reads its namespace's restore
/// as stored. DENY, each the one concealed `None`: a member who is not the root, a stale session generation, a restore
/// of namespace B asked in A, an unknown restore ID. A foreign tenant's namespace (no stand-in here) reads nothing and
/// fails closed `AUZ_DEPENDENCY_UNAVAILABLE`; quorum loss is `MD_QUORUM_UNAVAILABLE`.
#[test]
fn t41_read_restore_deny_non_owner_foreign_unknown() {
    let mut m = world();
    put_restore(&mut m, &ns_a(), 0xD1);
    put_restore(&mut m, &crate::test_doubles::backup_read::ns_b(), 0xD2);
    // ALLOW: the owner reads its own restore
    let r = get_restore(&m, &restore_ask(OWNER, 0xD1)).unwrap().unwrap();
    assert_eq!((r.restore_id, r.resolved_seq), (vec![0xD1; 16], 1));
    // DENY: a non-owner and a stale session, concealed
    assert!(
        get_restore(&m, &restore_ask(OTHER, 0xD1))
            .unwrap()
            .is_none()
    );
    let stale = RestoreAsk {
        principal_state_generation: PSG + 1,
        ..restore_ask(OWNER, 0xD1)
    };
    assert!(get_restore(&m, &stale).unwrap().is_none());
    // DENY: another namespace's restore and an unknown ID, concealed alike
    assert!(
        get_restore(&m, &restore_ask(OWNER, 0xD2))
            .unwrap()
            .is_none()
    );
    assert!(
        get_restore(&m, &restore_ask(OWNER, 0xD3))
            .unwrap()
            .is_none()
    );
    // DENY: a foreign tenant's namespace (this card holds no authority for it) reads nothing
    let foreign = RestoreAsk {
        scope: NamespaceScope {
            tenant: nv_stx_types::id::TenantId::from_bytes([0x77; 16]).unwrap(),
            ..ns_a()
        },
        ..restore_ask(OWNER, 0xD1)
    };
    assert_eq!(
        get_restore(&m, &foreign).unwrap_err().code(),
        auz::AUZ_DEPENDENCY_UNAVAILABLE
    );
    m.set_down(true);
    assert_eq!(
        get_restore(&m, &restore_ask(OWNER, 0xD1))
            .unwrap_err()
            .code(),
        md::MD_QUORUM_UNAVAILABLE
    );
}

fn resume_ask(who: u8, rd: u8) -> RestoreResumeAsk {
    RestoreResumeAsk {
        scope: ns_a(),
        principal: principal(who),
        restore: RestoreId::from_bytes([rd; 16]).unwrap(),
    }
}

fn get_resume(
    m: &MemPolicyStore,
    a: &RestoreResumeAsk,
) -> Result<Option<RestoreResumeView>, MdError> {
    let fx = fixture(None, true);
    run(read_restore_resume(m, &&fx, a))
}

/// S4.18 T4-3f-2b commit C (SEAM-14 owner nv-stx7's Q-S14-2 (2)): the restart resume's guard read, at CURRENT
/// generations. ALLOW: the record's requester, the tenant's active root, reads its restore with the state generation
/// it has NOW (a moved generation, which a session's check would refuse as stale, is the one read). DENY, each the one
/// `None` that fails the restore closed: a suspended requester, a deleted (absent) one, another principal than the
/// record's requester, another namespace's restore. FAIL CLOSED (retried, never failed): no stand-in
/// (`AUZ_DEPENDENCY_UNAVAILABLE`), quorum loss (`MD_QUORUM_UNAVAILABLE`).
#[test]
fn ct_bak_21_t43f2b_c_resume_guard_reads_the_requester_at_current_generations() {
    use crate::test_doubles::backup_read::{principal_key, principal_row};
    use nv_stx_metadata::records::cluster_session::PRINCIPAL_ACTIVE;
    let mut m = world();
    put_restore(&mut m, &ns_a(), 0xD1);
    put_restore(&mut m, &crate::test_doubles::backup_read::ns_b(), 0xD2);
    // ALLOW: as stored, then at a generation moved since any session
    let v = get_resume(&m, &resume_ask(OWNER, 0xD1)).unwrap().unwrap();
    assert_eq!(v.state_generation, PSG);
    assert_eq!(v.record.restore_id, vec![0xD1; 16]);
    assert_eq!(v.facts.membership, MembershipFact::Active);
    principal_row(&mut m, OWNER, PRINCIPAL_ACTIVE, PSG + 3);
    let v = get_resume(&m, &resume_ask(OWNER, 0xD1)).unwrap().unwrap();
    assert_eq!(v.state_generation, PSG + 3, "the generation read now");
    // DENY: not the record's requester; another namespace's restore
    assert!(get_resume(&m, &resume_ask(OTHER, 0xD1)).unwrap().is_none());
    assert!(get_resume(&m, &resume_ask(OWNER, 0xD2)).unwrap().is_none());
    // DENY: suspended, then deleted
    principal_row(&mut m, OWNER, PRINCIPAL_ACTIVE + 1, PSG + 4);
    assert!(get_resume(&m, &resume_ask(OWNER, 0xD1)).unwrap().is_none());
    principal_row(&mut m, OWNER, PRINCIPAL_ACTIVE, PSG + 5);
    assert!(get_resume(&m, &resume_ask(OWNER, 0xD1)).unwrap().is_some());
    m.remove(&principal_key(OWNER));
    assert!(get_resume(&m, &resume_ask(OWNER, 0xD1)).unwrap().is_none());
    // FAIL CLOSED: a foreign tenant's namespace has no stand-in here; quorum loss
    let foreign = RestoreResumeAsk {
        scope: NamespaceScope {
            tenant: nv_stx_types::id::TenantId::from_bytes([0x77; 16]).unwrap(),
            ..ns_a()
        },
        ..resume_ask(OWNER, 0xD1)
    };
    assert_eq!(
        get_resume(&m, &foreign).unwrap_err().code(),
        auz::AUZ_DEPENDENCY_UNAVAILABLE
    );
    m.set_down(true);
    assert_eq!(
        get_resume(&m, &resume_ask(OWNER, 0xD1)).unwrap_err().code(),
        md::MD_QUORUM_UNAVAILABLE
    );
}

fn source_ask(who: u8) -> ImportSourceAsk {
    ImportSourceAsk {
        scope: ns_a(),
        principal: principal(who),
        principal_state_generation: PSG,
        dest_id: DEST,
    }
}

fn read_source_of(
    m: &MemPolicyStore,
    a: &ImportSourceAsk,
    called: &core::cell::Cell<bool>,
) -> Result<Option<BackupReadView>, MdError> {
    let fx = fixture(None, true);
    run(read_import_source(m, &&fx, None, a, |d| {
        called.set(true);
        target(d)
    }))
}

/// S4.18 T5-2 (nv-stx5's ruling (ii), nv-stx7's SEAM-14 OK). ALLOW: the root's package read through its own cp-005
/// E-11 Destination with NO policy naming any repository (step 3 is the repository read's only), under the R4 guards.
/// DENY, each concealed with the target never decoded: another namespace's Destination, another provider's, a member
/// who is not the root, a stale session generation.
#[test]
fn s418_t52_the_root_reads_its_package_through_its_own_destination_only() {
    let mut m = world();
    m.remove(&crate::test_doubles::backup_read::policy_key(
        &ns_a(),
        POLICY,
    ));
    let called = core::cell::Cell::new(false);
    let v = read_source_of(&m, &source_ask(OWNER), &called)
        .unwrap()
        .unwrap();
    assert!(called.get());
    assert_eq!(v.key, key());
    assert_eq!(v.decision.effect, DecisionEffect::Allow);
    assert_eq!(v.guards.pairs().count(), 4);
    for (name, a) in [
        (
            "another namespace's Destination",
            ImportSourceAsk {
                dest_id: DEST_B,
                ..source_ask(OWNER)
            },
        ),
        ("a member who is not the root", source_ask(OTHER)),
        (
            "a stale session generation",
            ImportSourceAsk {
                principal_state_generation: PSG + 1,
                ..source_ask(OWNER)
            },
        ),
    ] {
        let called = core::cell::Cell::new(false);
        assert!(read_source_of(&m, &a, &called).unwrap().is_none(), "{name}");
        assert!(!called.get(), "{name}: the target was decoded");
    }
    let mut d = destination(DEST, vec![1]);
    d.owner_provider = "cp-006".into();
    let k = destination_key(&ns_a(), DEST);
    m.insert(
        k.clone(),
        crate::record_value::encode_owned(&ns_a(), &k, &d).unwrap(),
    );
    let called = core::cell::Cell::new(false);
    assert!(
        read_source_of(&m, &source_ask(OWNER), &called)
            .unwrap()
            .is_none()
    );
    assert!(!called.get(), "another provider's Destination was decoded");
}

/// The ImportRecord row `im` (`[im; 16]`) in `s`, refused at I3.
fn put_import(m: &mut MemPolicyStore, s: &NamespaceScope, im: u8) {
    use nv_stx_metadata::records::backup_import::STATE_REFUSED;
    let import = ImportId::from_bytes([im; 16]).unwrap();
    let k = ImportRecordKey { import }.encode_in(s).unwrap();
    let r = ImportRecord {
        import_id: vec![im; 16],
        export_id: vec![0xE7; 16],
        dest_id: DEST.to_vec(),
        state: STATE_REFUSED,
        check: 3,
        code: "BAK_TRUST_CLASS_MISMATCH".into(),
        objects_total: 3,
        manifest_digest: vec![0xD9; 32],
        anchor_spki_sha256: vec![0xA5; 32],
        ..ImportRecord::default()
    };
    m.insert(
        k.clone(),
        crate::record_value::encode_owned(s, &k, &r).unwrap(),
    );
}

fn import_ask(who: u8, im: u8) -> ImportAsk {
    ImportAsk {
        scope: ns_a(),
        principal: principal(who),
        principal_state_generation: PSG,
        import: ImportId::from_bytes([im; 16]).unwrap(),
    }
}

fn get_import(m: &MemPolicyStore, a: &ImportAsk) -> Result<Option<ImportRecord>, MdError> {
    let fx = fixture(None, true);
    run(read_import_record(m, &&fx, a))
}

/// S4.18 T5-2 (`metadata.import.get`). ALLOW: the tenant's root reads its namespace's import as stored (refused, with
/// its check and code). DENY, each the one concealed `None`: an import of namespace B asked in A, an unknown one, a
/// member who is not the root, a stale session generation. FAIL CLOSED: no stand-in is `AUZ_DEPENDENCY_UNAVAILABLE`,
/// quorum loss `MD_QUORUM_UNAVAILABLE`.
#[test]
fn s418_t52_the_root_reads_its_own_import_and_nothing_else() {
    let mut m = world();
    put_import(&mut m, &ns_a(), 0x1A);
    put_import(&mut m, &crate::test_doubles::backup_read::ns_b(), 0x1B);
    let r = get_import(&m, &import_ask(OWNER, 0x1A)).unwrap().unwrap();
    assert_eq!(
        (r.import_id, r.check, r.code.as_str()),
        (vec![0x1A; 16], 3, "BAK_TRUST_CLASS_MISMATCH")
    );
    for (name, ask) in [
        ("another namespace's import", import_ask(OWNER, 0x1B)),
        ("an unknown import", import_ask(OWNER, 0x1C)),
        ("a member who is not the root", import_ask(OTHER, 0x1A)),
        (
            "a stale session generation",
            ImportAsk {
                principal_state_generation: PSG + 1,
                ..import_ask(OWNER, 0x1A)
            },
        ),
    ] {
        assert!(get_import(&m, &ask).unwrap().is_none(), "{name}");
    }
    let foreign = ImportAsk {
        scope: NamespaceScope {
            namespace: NamespaceId::from_bytes([0x24; 16]).unwrap(),
            ..ns_a()
        },
        ..import_ask(OWNER, 0x1A)
    };
    assert_eq!(
        get_import(&m, &foreign).unwrap_err().code(),
        auz::AUZ_DEPENDENCY_UNAVAILABLE
    );
    m.set_down(true);
    assert_eq!(
        get_import(&m, &import_ask(OWNER, 0x1A)).unwrap_err().code(),
        md::MD_QUORUM_UNAVAILABLE
    );
}

/// S4.18 B3a (condition 2). DENY, each the one concealed `None`: a policy ID of namespace B asked in A (B holds
/// `0xB3` only), an unknown policy ID, a member that is not the root, a stale session generation, a policy whose
/// Destination is missing or another provider's.
#[test]
fn deny_another_namespaces_policy_a_missing_one_and_a_non_owner_are_concealed() {
    let mut m = world();
    crate::test_doubles::backup_read::put_policy(
        &mut m,
        &crate::test_doubles::backup_read::ns_b(),
        0xB3,
        DEST_B,
        0xB2,
    );
    assert!(get_policy(&m, &policy_ask(OWNER, 0xB3)).unwrap().is_none());
    assert!(get_policy(&m, &policy_ask(OWNER, 0xB4)).unwrap().is_none());
    assert!(
        get_policy(&m, &policy_ask(OTHER, POLICY))
            .unwrap()
            .is_none()
    );
    let stale = PolicyAsk {
        principal_state_generation: PSG + 1,
        ..policy_ask(OWNER, POLICY)
    };
    assert!(get_policy(&m, &stale).unwrap().is_none());
    let mut d = destination(DEST, vec![1]);
    d.owner_provider = "cp-006".into();
    let k = destination_key(&ns_a(), DEST);
    m.insert(
        k.clone(),
        crate::record_value::encode_owned(&ns_a(), &k, &d).unwrap(),
    );
    assert!(
        get_policy(&m, &policy_ask(OWNER, POLICY))
            .unwrap()
            .is_none()
    );
    m.remove(&k);
    assert!(
        get_policy(&m, &policy_ask(OWNER, POLICY))
            .unwrap()
            .is_none()
    );
}

/// S4.18 B3a (condition 2, R3). FAIL CLOSED: no namespace stand-in is `AUZ_DEPENDENCY_UNAVAILABLE`, quorum loss
/// `MD_QUORUM_UNAVAILABLE`; never a concealed `None`.
#[test]
fn the_policy_get_fails_closed_without_a_stand_in_or_quorum() {
    let c = PolicyAsk {
        scope: NamespaceScope {
            namespace: NamespaceId::from_bytes([0x24; 16]).unwrap(),
            ..ns_a()
        },
        ..policy_ask(OWNER, POLICY)
    };
    let e = get_policy(&world(), &c).unwrap_err();
    assert_eq!(e.code(), auz::AUZ_DEPENDENCY_UNAVAILABLE);
    let mut m = world();
    m.set_down(true);
    let e = get_policy(&m, &policy_ask(OWNER, POLICY)).unwrap_err();
    assert_eq!(e.code(), md::MD_QUORUM_UNAVAILABLE);
}

/// S4.18 B3a (nv-stx's verify-ids ruling, condition 4: the race). The get names the policy's Destination and
/// repository; the policy is then deleted; a repository read echoing those IDs is refused (the concealed `None`),
/// because the read re-checks a live policy of the namespace at its own snapshot and never trusts the echoed IDs.
#[test]
fn deny_a_policy_deleted_after_the_get_refuses_the_read() {
    let mut m = world();
    let got = get_policy(&m, &policy_ask(OWNER, POLICY)).unwrap().unwrap();
    let echoed = BackupReadAsk {
        dest_id: got.dest_id,
        repository: got.repository,
        ..ask(OWNER)
    };
    assert!(read(&m, None, true, &echoed).unwrap().is_some());
    m.remove(&crate::test_doubles::backup_read::policy_key(
        &ns_a(),
        POLICY,
    ));
    assert!(read(&m, None, true, &echoed).unwrap().is_none());
}

#[test]
fn a_bucket_the_root_does_not_own_is_an_owner_only_deny() {
    let mut m = world();
    crate::test_doubles::backup_read::seed_bucket(&mut m, &ns_a(), BUCKET_NAME, BUCKET, OTHER);
    let v = read(&m, None, true, &ask(OWNER)).unwrap().unwrap();
    assert_ne!(v.decision.effect, DecisionEffect::Allow);
}

fn write_target(
    m: &MemPolicyStore,
    policy: u8,
    name: &'static str,
) -> Result<Option<BackupWriteView>, MdError> {
    let fx = fixture(None, true);
    run(read_backup_write_target(
        m,
        &&fx,
        &ns_a(),
        crate::test_doubles::backup_read::policy_id(policy),
        |_| BucketName::new(name).ok(),
    ))
}

/// S4.18 T2-1c-1 (SEAM-14 YES, nv-stx7: the Destination bucket is the namespace's own). ALLOW: the ticket's policy in A
/// names its Destination and A's own `loopback` bucket. DENY, each the concealed `None`: a Destination profile naming a
/// bucket only namespace B holds, a policy ID no row of A holds, and a profile the caller refuses. FAIL CLOSED: no
/// stand-in for the namespace.
#[test]
fn a_backup_write_target_is_the_namespaces_own_loopback_bucket_only() {
    let mut m = world();
    let v = write_target(&m, POLICY, BUCKET_NAME).unwrap().unwrap();
    assert_eq!(v.repository, repository());
    assert_eq!(v.destination.dest_id, DEST.to_vec());
    assert_eq!(
        v.facts.bucket.map(|b| b.bucket),
        Some(BucketId::from_bytes([BUCKET; 16]).unwrap())
    );
    assert!(v.facts.namespace.is_some());
    // a bucket only namespace B holds: its name is not under A's key
    crate::test_doubles::backup_read::seed_bucket(
        &mut m,
        &crate::test_doubles::backup_read::ns_b(),
        "only-in-b",
        0x45,
        OWNER,
    );
    assert!(write_target(&m, POLICY, "only-in-b").unwrap().is_none());
    assert!(write_target(&m, 0xB9, BUCKET_NAME).unwrap().is_none());
    let fx = fixture(None, true);
    let refused = run(read_backup_write_target(
        &m,
        &&fx,
        &ns_a(),
        crate::test_doubles::backup_read::policy_id(POLICY),
        |_| None,
    ));
    assert!(refused.unwrap().is_none());
    let none = crate::test_doubles::backup_read::fixture(None, true);
    let other = NamespaceScope {
        tenant: ns_a().tenant,
        namespace: NamespaceId::from_bytes([0x77; 16]).unwrap(),
    };
    let e = run(read_backup_write_target(
        &m,
        &&none,
        &other,
        crate::test_doubles::backup_read::policy_id(POLICY),
        |_| BucketName::new(BUCKET_NAME).ok(),
    ))
    .unwrap_err();
    assert_eq!(e.code(), auz::AUZ_DEPENDENCY_UNAVAILABLE);
}

/// The BackupState row of policy `policy` in `s`, accepted at `seq` (`None`: no accepted checkpoint yet).
fn put_state(m: &mut MemPolicyStore, s: &NamespaceScope, policy: u8, seq: Option<u64>) {
    use nv_stx_metadata::records::backup_state::{AcceptedRefBody, BarrierBody};
    let k = BackupStateKey {
        policy: crate::test_doubles::backup_read::policy_id(policy),
    }
    .encode_in(s)
    .unwrap();
    let st = BackupState {
        policy_id: vec![policy; 16],
        accepted: seq.map(|seq| AcceptedRefBody {
            seq,
            barrier: Some(BarrierBody {
                barrier_ts: 77,
                partitions: 1,
                last_order: vec![0],
            }),
            manifest_digest: vec![0x4D; 32],
            accepted_commit_ts: 9,
        }),
        ..BackupState::default()
    };
    m.insert(
        k.clone(),
        crate::record_value::encode_owned(s, &k, &st).unwrap(),
    );
}

fn get_source(m: &MemPolicyStore, a: &PolicyAsk) -> Result<Option<RestoreSourceView>, MdError> {
    let fx = fixture(None, true);
    run(read_restore_source(m, &&fx, a))
}

/// S4.18 T4-1c (`metadata.restore.create`, the SEAM-14 condition (1)). ALLOW: the tenant's root reads its own policy's
/// repository and destination and its latest accepted sequence (none before the first acceptance). DENY, each the one
/// concealed `None` with no BackupState read for the caller: another namespace's policy asked in A, an unknown policy,
/// a member who is not the root, a stale session. FAIL CLOSED: no stand-in is `AUZ_DEPENDENCY_UNAVAILABLE`.
#[test]
fn s418_t41_the_restore_source_is_the_owners_own_policy_and_accepted_seq() {
    let mut m = world();
    let v = get_source(&m, &policy_ask(OWNER, POLICY)).unwrap().unwrap();
    assert_eq!(
        (v.policy.dest_id, v.policy.repository),
        (DEST, repository())
    );
    assert_eq!(v.accepted_seq, None);
    put_state(&mut m, &ns_a(), POLICY, Some(5));
    let v = get_source(&m, &policy_ask(OWNER, POLICY)).unwrap().unwrap();
    assert_eq!(v.accepted_seq, Some(5));
    let b = crate::test_doubles::backup_read::ns_b();
    crate::test_doubles::backup_read::put_policy(&mut m, &b, 0xB3, DEST_B, 0xB2);
    put_state(&mut m, &b, 0xB3, Some(8));
    assert!(get_source(&m, &policy_ask(OWNER, 0xB3)).unwrap().is_none());
    assert!(get_source(&m, &policy_ask(OWNER, 0xB4)).unwrap().is_none());
    assert!(
        get_source(&m, &policy_ask(OTHER, POLICY))
            .unwrap()
            .is_none()
    );
    let stale = PolicyAsk {
        principal_state_generation: PSG + 1,
        ..policy_ask(OWNER, POLICY)
    };
    assert!(get_source(&m, &stale).unwrap().is_none());
    let unknown_ns = PolicyAsk {
        scope: NamespaceScope {
            namespace: NamespaceId::from_bytes([0x24; 16]).unwrap(),
            ..ns_a()
        },
        ..policy_ask(OWNER, POLICY)
    };
    let e = get_source(&m, &unknown_ns).unwrap_err();
    assert_eq!(e.code(), auz::AUZ_DEPENDENCY_UNAVAILABLE);
}
