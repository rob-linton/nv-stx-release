//! The authority restore (S4.14 slice 3; SEAM-22 §3.21 R3). The source is the export tests' product genesis (2-of-3
//! officers, two namespaces, a rotated lineage), exported with k right shares; each restore goes into a fresh, empty
//! state directory, the "fresh card".
//!
//! ALLOW: the same k shares restore it; the restored member unseals through `seal::unseal::open_store` (the path
//! `serve` takes) with those shares, at epoch + 1 under a new member ID; re-exporting the restored store gives a bundle
//! that verifies under the new AuSK and carries the epoch and the revocation floor (the backup snapshot is the second
//! oracle of the floor); every version of the source is reported lost. DENY (each writes nothing): k - 1 shares, a
//! share of another authority's officer, a state directory that already holds a member (a store, or only a
//! manifest), a tampered bundle and a bundle pinned under another AuSK.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use aws_lc_rs::encoding::AsDer;
use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{ECDSA_P384_SHA384_ASN1_SIGNING, EcdsaKeyPair, KeyPair};
use nv_stx_locks::{TimeEvidenceId, UnixMillis};
use nv_stx_types::generation::TimePolicyGeneration;
use nv_stx_types::id::NodeId;

use super::*;
use crate::backup::export::tests::{
    Product, TempDir, export_with, genesis, genesis_software, slots, software,
};
use crate::backup::export::{ExportRequest, export_bundle, share_arena};
use crate::seal::shamir::Share;
use crate::seal::unseal::open_store;

fn now() -> QualifiedNow {
    QualifiedNow::new(
        UnixMillis::from_millis(1_793_578_000_000),
        UnixMillis::from_millis(1_793_578_001_500),
        TimePolicyGeneration::new(1).unwrap(),
        TimeEvidenceId::new(1).unwrap(),
        NodeId::from_bytes([7; 16]).unwrap(),
    )
    .unwrap()
}

fn restore_with(
    bundle: &[u8],
    ausk_public: &[u8],
    dir: &Path,
    raw: &[&[u8]],
) -> Result<Restored, RestoreRefusal> {
    let arena = share_arena().unwrap();
    let sw = software();
    restore_bundle(
        &RestoreRequest {
            bundle,
            ausk_public,
            state_dir: dir,
            software: &sw,
            now: now(),
        },
        &slots(&arena, raw),
        &SystemRandom::new(),
    )
}

fn bundle_of(p: &Product) -> Vec<u8> {
    export_with(p, &[&p.shares[0][..], &p.shares[1][..]])
        .unwrap()
        .bytes
}

/// The namespace plaintexts of a verified bundle, opened under ARR (section-table order).
fn namespace_layouts(bytes: &[u8], ausk_public: &[u8], arr: &[u8; 32]) -> Vec<NamespaceLayoutV1> {
    let v = verify_bundle(bytes, ausk_public).unwrap();
    v.header
        .sections
        .iter()
        .filter(|e| e.kind == SECTION_NAMESPACE)
        .map(|e| {
            let plain = open_section(
                arr,
                &v.header.section_context(e),
                section_body(bytes, e).unwrap(),
            )
            .unwrap();
            NamespaceLayoutV1::decode(&plain).unwrap()
        })
        .collect()
}

fn entries(dir: &Path) -> Vec<String> {
    let mut v: Vec<String> = fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    v.sort();
    v
}

fn refused(r: Result<Restored, RestoreRefusal>, kind: RestoreRefusalKind) {
    let e = r.unwrap_err();
    assert_eq!(e.kind(), kind, "{e}");
}

/// S4.14 CP-022 (XO order): the backup carries the namespace roots (family 0x15), so after backup, a fresh store and
/// restore, the restored member unseals (its NSK escrow re-wrapped for the new epoch), opens the NRK, and the restored
/// v3 KEK unwraps under it to the very KEK the source generated; v2 too. DENY: the restored store's v3 blob does not
/// open under v2's context, and a roots record with a flipped escrow byte is refused by the re-escrow step.
#[test]
fn restore_carries_the_namespace_roots_so_a_restored_kek_still_unwraps() {
    let p = genesis_software("restore-roots", 2, 3);
    let sw_ns = p.software.as_ref().expect("HARNESS: a software namespace");
    let bundle = bundle_of(&p);
    let fresh = TempDir::new("restore-roots-card");
    let r = restore_with(
        &bundle,
        &p.ausk_public,
        fresh.path(),
        &[&p.shares[0][..], &p.shares[2][..]],
    )
    .unwrap();
    assert!(r.lost_versions.is_empty(), "{:?}", r.lost_versions);
    let m = UnsealManifest::from_cbe_bytes(&fs::read(fresh.path().join(MANIFEST_REL)).unwrap())
        .unwrap();
    assert_eq!(m.epoch, p.m.epoch + 1);
    let pinned = [PinnedKey {
        sig_alg: SigAlg::EcdsaP384Sha384,
        signer_key_id: r.ausk_key_id,
        public_key: &r.ausk_public,
    }];
    let opts = OpenOptions::new(
        KeyAuthorityId::from_bytes(r.authority_id.0).unwrap(),
        software(),
    );
    let shares: Vec<Share> = [&p.shares[1], &p.shares[2]]
        .iter()
        .map(|s| Share::decode(&s[..]).unwrap())
        .collect();
    let opened = open_store(
        &fresh.path().join(STATE_SUBDIR),
        &opts,
        &pinned,
        &m,
        &shares,
    )
    .expect("the restored member unseals: its NSK escrow is the new epoch's");
    assert_eq!(opened.roots.len(), 1);
    let view = opened
        .store
        .view(crate::state::store::ViewContext {
            entry: EntryContext {
                stamp: opened.applied,
                audit: AuditIndex(opened.applied.commit_index()),
                now: now(),
            },
            audit_tier: crate::policy::AuditReserveTier::Normal,
        })
        .unwrap();
    let domain = view.domain_record(&sw_ns.scope).unwrap().unwrap();
    let rec = |v: u64| {
        view.version_record(
            &sw_ns.scope,
            &sw_ns.key_id,
            nv_stx_kms_proto::keyref::KeyVersion::new(v).unwrap(),
        )
        .unwrap()
        .unwrap()
    };
    let (v2, v3) = (rec(2), rec(3));
    drop(view);
    let blob = |r: &crate::state::records::KeyVersionRecord| match &r.material {
        crate::state::records::KeyMaterialRef::Software { blob } => blob.clone(),
        other => panic!("software material expected: {other:?}"),
    };
    let ctx = |r: &crate::state::records::KeyVersionRecord| {
        let k = &r.key;
        let d = k.domain();
        crate::hierarchy::KekWrapContext {
            authority_id: Id16(*k.authority().as_bytes()),
            tenant_id: Id16(*d.scope().tenant.as_bytes()),
            namespace_id: Id16(*d.scope().namespace.as_bytes()),
            security_domain_id: d
                .security_domain()
                .map_or(Id16::ZERO, |x| Id16(*x.as_bytes())),
            purpose: d.purpose().code(),
            kek_key_id: Id16(*k.key_id().as_bytes()),
            kek_version: k.version().get(),
            nrk_version: domain.nrk.version().get(),
        }
    };
    let (k2, k3, cross) = opened
        .roots
        .with_nrk(&sw_ns.scope, |nrk_ref, nrk| {
            assert_eq!(*nrk_ref, domain.nrk);
            let open = |r, b: &[u8]| crate::hierarchy::kwp_ctx_v1_unwrap(nrk, &ctx(r), b);
            (
                open(&v2, &blob(&v2)).unwrap(),
                open(&v3, &blob(&v3)).unwrap(),
                open(&v2, &blob(&v3)).is_err(),
            )
        })
        .expect("the restored namespace has its roots");
    assert_eq!(
        k3.as_slice(),
        sw_ns.keks[2].as_slice(),
        "v3: the source's KEK"
    );
    assert_eq!(
        k2.as_slice(),
        sw_ns.keks[1].as_slice(),
        "v2: the source's KEK"
    );
    assert!(cross, "v3's blob is bound to v3's context");
    drop(opened);

    // DENY: the bundle's roots record with one escrow byte flipped is refused by the re-escrow step (a `Section`
    // refusal, before the store exists); PRESERVE: the untouched records re-escrow, and only the NSK escrow changes
    let arena = SecretArena::new(4096, KEY_LEN).unwrap();
    let mut arr = arena.alloc().unwrap();
    arr.fill(|b| b.copy_from_slice(p.arr.as_slice())).unwrap();
    let mut records = namespace_layouts(&bundle, &p.ausk_public, &p.arr)
        .into_iter()
        .flat_map(|l| l.records)
        .collect::<Vec<_>>();
    let roots_at = records
        .iter()
        .position(|r| r.family == crate::state::families::Family::NamespaceEscrow.code())
        .expect("HARNESS: the bundle carries family 0x15");
    let before =
        crate::state::records::NamespaceRootsRecord::from_record_bytes(&records[roots_at].value)
            .unwrap();
    let mut tampered = records.clone();
    let mut bad = before.clone();
    bad.nsk.wrapped[0] ^= 1;
    tampered[roots_at].value = zeroize::Zeroizing::new(bad.to_record_bytes().unwrap());
    let e = reescrow_roots(&arr, &arena, &p.m, p.m.epoch + 1, &mut tampered).unwrap_err();
    assert_eq!(e.kind(), RestoreRefusalKind::Section, "{e}");
    reescrow_roots(&arr, &arena, &p.m, p.m.epoch + 1, &mut records).unwrap();
    let after =
        crate::state::records::NamespaceRootsRecord::from_record_bytes(&records[roots_at].value)
            .unwrap();
    assert_ne!(after.nsk.wrapped, before.nsk.wrapped);
    assert_eq!(
        (after.nrk, after.nrk_sealed, after.nrk_commitment),
        (before.nrk, before.nrk_sealed, before.nrk_commitment)
    );
}

/// WP-M0-20 task 4c slice 2c, review M2 (HIGH, XO, 13 Nov 2026): a security domain's registered default suite (family
/// 0x11) travels in the bundle, so one security domain keeps one suite across a restore. The CP-023 principal registers
/// (namespace, SD, suite A) with a BEP on the source; the bundle carries that one 0x11 record; after the restore into a
/// fresh card, the restored store holds the same record. DENY: (namespace, SD, suite B) on the restored store is
/// `KMS_STATE_CONFLICT` and writes nothing (row counts of every family op 0x0201 writes). PRESERVE: (namespace, SD,
/// suite A) replays all-false with no new rows. (Without the record, suite B would be recorded as a fresh default.)
#[test]
fn restore_carries_security_domain_defaults_so_another_suite_is_still_a_conflict() {
    use crate::admin::{
        AdminContext, AdminRefusal, AdminRole, Registered, SecurityDomainRegistration,
        VerifiedAdminRequest, handle_register_security_domain,
    };
    use crate::backup::export::tests::open_source;
    use crate::state::records::SecurityDomainRecord;
    use crate::state::store::{AdmittedNonce, ViewContext};
    use nv_stx_types::id::{BucketEncryptionProfileId, PrincipalId, SecurityDomainId};

    const A: (u16, u16) = (0x0202, 1);
    const B: (u16, u16) = (0x0203, 1);
    const FAMILIES: [Family; 6] = [
        Family::Domain,
        Family::SecurityDomain,
        Family::Policy,
        Family::Lineage,
        Family::Version,
        Family::BucketProfile,
    ];
    let p = genesis_software("restore-sd", 2, 3);
    let scope = p
        .software
        .as_ref()
        .expect("HARNESS: a software namespace")
        .scope;
    let bep = BucketEncryptionProfileId::from_bytes([0x4b; 16]).unwrap();
    let entry = |at: AuthorityStamp, i: u64| EntryContext {
        stamp: AuthorityStamp::new(at.term(), at.commit_index() + i, at.member_id()),
        audit: AuditIndex(at.commit_index() + i),
        now: now(),
    };
    fn view(store: &Store, at: AuthorityStamp) -> crate::state::store::StoreView<'_> {
        store
            .view(ViewContext {
                entry: EntryContext {
                    stamp: at,
                    audit: AuditIndex(at.commit_index()),
                    now: now(),
                },
                audit_tier: crate::policy::AuditReserveTier::Normal,
            })
            .unwrap()
    }
    let rows = |store: &Store, at: AuthorityStamp| -> Vec<u64> {
        let v = view(store, at);
        FAMILIES.iter().map(|f| v.row_count(*f).unwrap()).collect()
    };
    let register = |store: &Store,
                    at: AuthorityStamp,
                    i: u64,
                    sd: SecurityDomainId,
                    suite: (u16, u16)|
     -> Result<Registered, AdminRefusal> {
        let e = entry(at, i);
        let mut nonce = [0x5a; 16];
        nonce[8..].copy_from_slice(&i.to_be_bytes());
        let admitted = AdmittedNonce {
            nonce,
            expires_ms: u64::MAX,
            high_water_ms: u64::try_from(e.now.upper().as_millis()).unwrap(),
        };
        let ctx = AdminContext {
            principal: PrincipalId::from_bytes([0xc3; 16]).unwrap(),
            roles: [AdminRole::KeyDomainRegistrar].into_iter().collect(),
            scope,
            entry: e,
            clearance: Err(crate::destroy::ClearanceRefusal::NotIssued),
            backup_key_dependencies: 0,
            retained_kms_backups: 0,
            leader_change_lease_floor: None,
            retention_strict: false,
        };
        let r = SecurityDomainRegistration {
            security_domain: sd,
            bep: Some(bep),
            suite_code: suite.0,
            suite_version: suite.1,
        };
        handle_register_security_domain(
            store,
            VerifiedAdminRequest::seal(ctx, r, u64::MAX, admitted),
            &|_, _| None,
        )
    };

    // the source: (namespace, SD, suite A) with a BEP
    let src = open_source(&p);
    let sd = *view(&src, p.applied)
        .domain_record(&scope)
        .unwrap()
        .unwrap()
        .security_domains
        .first()
        .expect("HARNESS: the software namespace has a security domain");
    assert_eq!(
        register(&src, p.applied, 1, sd, A),
        Ok(Registered {
            domain_created: false,
            security_domain_added: false,
            bep_created: true,
            default_recorded: true,
        })
    );
    let recorded = src.security_domain_record(&scope, &sd).unwrap().unwrap();
    drop(src);

    let bundle = bundle_of(&p);
    let carried: Vec<_> = namespace_layouts(&bundle, &p.ausk_public, &p.arr)
        .into_iter()
        .flat_map(|l| l.records)
        .filter(|r| r.family == Family::SecurityDomain.code())
        .collect();
    assert_eq!(carried.len(), 1, "the bundle carries the one 0x11 record");
    assert_eq!(
        SecurityDomainRecord::from_record_bytes(&carried[0].value).unwrap(),
        recorded
    );

    let fresh = TempDir::new("restore-sd-card");
    let r = restore_with(
        &bundle,
        &p.ausk_public,
        fresh.path(),
        &[&p.shares[0][..], &p.shares[2][..]],
    )
    .unwrap();
    let m = UnsealManifest::from_cbe_bytes(&fs::read(fresh.path().join(MANIFEST_REL)).unwrap())
        .unwrap();
    let pinned = [PinnedKey {
        sig_alg: SigAlg::EcdsaP384Sha384,
        signer_key_id: r.ausk_key_id,
        public_key: &r.ausk_public,
    }];
    let opts = OpenOptions::new(
        KeyAuthorityId::from_bytes(r.authority_id.0).unwrap(),
        software(),
    );
    let shares: Vec<Share> = [&p.shares[0], &p.shares[2]]
        .iter()
        .map(|s| Share::decode(&s[..]).unwrap())
        .collect();
    let opened = open_store(
        &fresh.path().join(STATE_SUBDIR),
        &opts,
        &pinned,
        &m,
        &shares,
    )
    .unwrap();
    let (store, at) = (&opened.store, opened.applied);
    assert_eq!(
        store.security_domain_record(&scope, &sd).unwrap(),
        Some(recorded),
        "the restore brings the registered default back"
    );
    let before = rows(store, at);
    assert_eq!(before[1], 1);

    // DENY: another suite for the restored (namespace, SD)
    let err = register(store, at, 1, sd, B).unwrap_err();
    assert_eq!(err.code(), Some("KMS_STATE_CONFLICT"), "{err:?}");
    assert_eq!(rows(store, at), before, "nothing written");
    assert_eq!(
        store.security_domain_record(&scope, &sd).unwrap(),
        Some(recorded)
    );
    // PRESERVE: the same triple replays as before
    assert_eq!(register(store, at, 2, sd, A), Ok(Registered::default()));
    assert_eq!(rows(store, at), before, "no new rows");
}

/// ALLOW: export, restore into a fresh state directory, unseal with the same shares, re-export.
#[test]
fn restore_rebuilds_the_authority_at_the_next_epoch_under_a_new_member() {
    let p = genesis("restore-ok", 2, 3);
    let bundle = bundle_of(&p);
    let fresh = TempDir::new("restore-ok-card");
    let r = restore_with(
        &bundle,
        &p.ausk_public,
        fresh.path(),
        &[&p.shares[1][..], &p.shares[2][..]],
    )
    .unwrap();
    assert_eq!(r.authority_id, p.m.authority_id);
    assert_eq!(r.epoch, p.m.epoch + 1);
    assert_ne!(&r.member_id.0, p.applied.member_id().as_bytes());
    assert_ne!(r.ausk_public, p.ausk_public);
    assert_eq!(r.namespaces, p.namespaces.len());
    // S4.14 slice 4: a layout-2 bundle restores every version (its records are re-sealed), so none is lost
    assert!(r.lost_versions.is_empty(), "{:?}", r.lost_versions);
    assert!(r.revocation_floor > REVOCATION_JUMP);
    assert_eq!(entries(fresh.path()), ["state", "unseal"]);
    assert_eq!(entries(&fresh.path().join("unseal")), ["manifest.v1"]);

    // the restored member opens as serve opens it, with the SAME officers' shares
    let manifest_bytes = fs::read(fresh.path().join(MANIFEST_REL)).unwrap();
    let m = UnsealManifest::from_cbe_bytes(&manifest_bytes).unwrap();
    assert_eq!(
        (m.epoch, m.officers.clone()),
        (p.m.epoch + 1, p.m.officers.clone())
    );
    let pinned = [PinnedKey {
        sig_alg: SigAlg::EcdsaP384Sha384,
        signer_key_id: r.ausk_key_id,
        public_key: &r.ausk_public,
    }];
    let authority = KeyAuthorityId::from_bytes(r.authority_id.0).unwrap();
    let opts = OpenOptions::new(authority, software());
    let shares: Vec<Share> = [&p.shares[0], &p.shares[2]]
        .iter()
        .map(|s| Share::decode(&s[..]).unwrap())
        .collect();
    let opened = open_store(
        &fresh.path().join(STATE_SUBDIR),
        &opts,
        &pinned,
        &m,
        &shares,
    )
    .unwrap();
    assert_eq!(opened.applied.member_id().as_bytes(), &r.member_id.0);
    assert_eq!(opened.applied.term() >> 40, u64::from(r.epoch));
    assert!(opened.applied.term() > p.applied.term());
    // SEAM-22 INV-KMS-32: the first revocation after the restore is above the floor, and the floor is written once
    let next = |i: u64| EntryContext {
        stamp: AuthorityStamp::new(
            opened.applied.term(),
            opened.applied.commit_index() + i,
            opened.applied.member_id(),
        ),
        audit: AuditIndex(opened.applied.commit_index() + i),
        now: now(),
    };
    let seq = opened
        .store
        .ingest_admission_feed(
            &next(1),
            &crate::state::records::AdmissionFeedRecord {
                feed_generation: 1,
                valid_until: UnixMillis::from_millis(1_793_579_000_000),
            },
            &[(
                nv_stx_types::id::AdmissionId::from_bytes([5; 16]).unwrap(),
                crate::state::records::RevocationReason::AdmissionRevoked,
            )],
        )
        .unwrap();
    assert_eq!(seq.0, r.revocation_floor + 1);
    assert!(matches!(
        opened.store.init_revocation_floor(&next(2), 9),
        Err(StoreError::AlreadyExists("revocation_floor"))
    ));
    drop(opened);

    // second oracle: the restored store exports, under the new AuSK, a bundle of the new epoch and the floor
    let arena = share_arena().unwrap();
    let sw = software();
    let again = export_bundle(
        &ExportRequest {
            state_dir: &fresh.path().join(STATE_SUBDIR),
            manifest: &manifest_bytes,
            software: &sw,
            created_at: 1_793_578_100_000,
            time_quality: nv_stx_locks::TimeQuality::Unqualified,
        },
        &slots(&arena, &[&p.shares[0][..], &p.shares[1][..]]),
        &SystemRandom::new(),
    )
    .unwrap();
    let v = verify_bundle(&again.bytes, &r.ausk_public).unwrap();
    assert_eq!(v.header.epoch, r.epoch);
    let infra = v
        .header
        .sections
        .iter()
        .find(|e| e.kind == SECTION_INFRA)
        .unwrap();
    let arr = p.arr.clone();
    let plain = open_section(
        &arr,
        &v.header.section_context(infra),
        section_body(&again.bytes, infra).unwrap(),
    )
    .unwrap();
    let infra = InfraLayoutV1::decode(&plain).unwrap();
    assert_eq!(infra.revocation_seq, r.revocation_floor + 1);
    assert_eq!(infra.epoch, r.epoch);
    assert_eq!(infra.ausk_public, r.ausk_public);
    // layout 2: the authority's trust domain, custody and transport are the source's, not development stand-ins
    let restored_authority = AuthorityRecord::from_record_bytes(&infra.records[0].value).unwrap();
    let source = InfraLayoutV1::decode(&{
        let v0 = verify_bundle(&bundle, &p.ausk_public).unwrap();
        let e0 = v0
            .header
            .sections
            .iter()
            .find(|e| e.kind == SECTION_INFRA)
            .unwrap()
            .clone();
        open_section(
            &arr,
            &v0.header.section_context(&e0),
            section_body(&bundle, &e0).unwrap(),
        )
        .unwrap()
    })
    .unwrap();
    let source_authority = AuthorityRecord::from_record_bytes(&source.records[0].value).unwrap();
    assert_eq!(
        (
            &restored_authority.trust_domain,
            &restored_authority.custody,
            &restored_authority.admitted_transport
        ),
        (
            &source_authority.trust_domain,
            &source_authority.custody,
            &source_authority.admitted_transport
        )
    );
    // independent oracle: every namespace record of the source comes back byte-identical (domains, policies, lineages,
    // versions with their states and wrapped material, bucket profiles, assignments)
    let before = namespace_layouts(&bundle, &p.ausk_public, &arr);
    let after = namespace_layouts(&again.bytes, &r.ausk_public, &arr);
    assert_eq!(before.len(), p.namespaces.len());
    assert_eq!(after, before);
    let versions: usize = p.namespaces.iter().map(|n| n.states.len()).sum();
    let restored_versions = after
        .iter()
        .flat_map(|n| &n.records)
        .filter(|rec| rec.family == crate::state::families::Family::Version.code())
        .count();
    assert_eq!(restored_versions, versions);
}

/// DENY: `restore_records` writes nothing it cannot place: a family outside the namespace set (a lease), a record
/// keyed under another namespace, a version of another authority, and a namespace already restored.
#[test]
fn restore_records_refuses_what_it_cannot_place() {
    use crate::state::families::Family;
    use crate::state::records::KeyVersionRecord;
    use nv_stx_kms_proto::keyref::KeyRef;
    let p = genesis("restore-records", 2, 3);
    let bundle = bundle_of(&p);
    let fresh = TempDir::new("restore-records-card");
    let r = restore_with(
        &bundle,
        &p.ausk_public,
        fresh.path(),
        &[&p.shares[0][..], &p.shares[1][..]],
    )
    .unwrap();
    let m = UnsealManifest::from_cbe_bytes(&fs::read(fresh.path().join(MANIFEST_REL)).unwrap())
        .unwrap();
    let pinned = [PinnedKey {
        sig_alg: SigAlg::EcdsaP384Sha384,
        signer_key_id: r.ausk_key_id,
        public_key: &r.ausk_public,
    }];
    let authority = KeyAuthorityId::from_bytes(r.authority_id.0).unwrap();
    let shares: Vec<Share> = [&p.shares[0], &p.shares[1]]
        .iter()
        .map(|s| Share::decode(&s[..]).unwrap())
        .collect();
    let opened = open_store(
        &fresh.path().join(STATE_SUBDIR),
        &OpenOptions::new(authority, software()),
        &pinned,
        &m,
        &shares,
    )
    .unwrap();
    let e = EntryContext {
        stamp: AuthorityStamp::new(
            opened.applied.term(),
            opened.applied.commit_index() + 1,
            opened.applied.member_id(),
        ),
        audit: AuditIndex(opened.applied.commit_index() + 1),
        now: now(),
    };
    let layouts = namespace_layouts(&bundle, &p.ausk_public, &p.arr.clone());
    let (a, b) = (&layouts[0], &layouts[1]);
    let scope_of = |n: &NamespaceLayoutV1| NamespaceScope {
        tenant: TenantId::from_bytes(n.tenant_id.0).unwrap(),
        namespace: NamespaceId::from_bytes(n.namespace_id.0).unwrap(),
    };
    let invalid = |res: Result<usize, StoreError>| {
        assert!(matches!(res, Err(StoreError::Invalid(_))), "{res:?}");
    };
    // a lease-family record is never restored
    let mut lease = a.records[0].clone();
    lease.family = Family::Lease.code();
    lease.key[0] = Family::Lease.code();
    invalid(opened.store.restore_records(&e, &scope_of(a), &[lease]));
    // namespace b's records offered under namespace a
    invalid(opened.store.restore_records(&e, &scope_of(a), &b.records));
    // a version naming another authority, at its own key
    let mut foreign = a.records.clone();
    let vi = foreign
        .iter()
        .position(|x| x.family == Family::Version.code())
        .unwrap();
    let mut v = KeyVersionRecord::from_record_bytes(&foreign[vi].value).unwrap();
    v.key = KeyRef::new(
        KeyAuthorityId::from_bytes([0x5a; 16]).unwrap(),
        *v.key.domain(),
        *v.key.key_id(),
        v.key.version(),
    );
    foreign[vi].value = zeroize::Zeroizing::new(v.to_record_bytes().unwrap());
    invalid(opened.store.restore_records(&e, &scope_of(a), &foreign));
    // PRESERVE (control) of the same namespace: already restored, so its records exist
    assert!(matches!(
        opened.store.restore_records(&e, &scope_of(a), &a.records),
        Err(StoreError::AlreadyExists("restore record"))
    ));
}

/// DENY (keys): k - 1 shares are too few, and a share of another authority's officer rebuilds another ARR. Nothing is
/// written.
#[test]
fn restore_refuses_a_short_share_set_or_a_wrong_officer() {
    let p = genesis("restore-short", 2, 3);
    let q = genesis("restore-foreign", 2, 3);
    let bundle = bundle_of(&p);
    let fresh = TempDir::new("restore-short-card");
    refused(
        restore_with(&bundle, &p.ausk_public, fresh.path(), &[&p.shares[0][..]]),
        RestoreRefusalKind::TooFewShares,
    );
    refused(
        restore_with(
            &bundle,
            &p.ausk_public,
            fresh.path(),
            &[&p.shares[0][..], &q.shares[1][..]],
        ),
        RestoreRefusalKind::ArrMismatch,
    );
    assert!(entries(fresh.path()).is_empty());
}

/// DENY: a state directory that holds a member (a restored one, or only an unseal manifest) is never taken over.
#[test]
fn restore_refuses_a_state_directory_that_holds_a_member() {
    let p = genesis("restore-twice", 2, 3);
    let bundle = bundle_of(&p);
    let fresh = TempDir::new("restore-twice-card");
    let two = [&p.shares[0][..], &p.shares[1][..]];
    let first = restore_with(&bundle, &p.ausk_public, fresh.path(), &two).unwrap();
    let before = fs::read(fresh.path().join(MANIFEST_REL)).unwrap();
    refused(
        restore_with(&bundle, &p.ausk_public, fresh.path(), &two),
        RestoreRefusalKind::ExistingState,
    );
    assert_eq!(fs::read(fresh.path().join(MANIFEST_REL)).unwrap(), before);
    assert_eq!(
        UnsealManifest::from_cbe_bytes(&before).unwrap().signatures[0].signer_key_id,
        first.ausk_key_id
    );
    let only_manifest = TempDir::new("restore-manifest-card");
    fs::create_dir(only_manifest.path().join("unseal")).unwrap();
    fs::write(only_manifest.path().join(MANIFEST_REL), b"x").unwrap();
    refused(
        restore_with(&bundle, &p.ausk_public, only_manifest.path(), &two),
        RestoreRefusalKind::ExistingState,
    );
    assert_eq!(entries(only_manifest.path()), ["unseal"]);
}

/// DENY: one flipped bundle byte, or a bundle checked against another AuSK, is refused before any share is used.
#[test]
fn restore_refuses_a_tampered_bundle_or_another_ausk() {
    let p = genesis("restore-tamper", 2, 3);
    let q = genesis("restore-tamper-other", 2, 3);
    let mut bundle = bundle_of(&p);
    let two = [&p.shares[0][..], &p.shares[1][..]];
    let fresh = TempDir::new("restore-tamper-card");
    refused(
        restore_with(&bundle, &q.ausk_public, fresh.path(), &two),
        RestoreRefusalKind::Bundle,
    );
    let last = bundle.len() - 1;
    bundle[last] ^= 0x01;
    refused(
        restore_with(&bundle, &p.ausk_public, fresh.path(), &two),
        RestoreRefusalKind::Bundle,
    );
    assert!(entries(fresh.path()).is_empty());
}

/// The `AuthorityRecord`'s SPKI form of the new AuSK is the DER aws-lc gives for the same point.
#[test]
fn p384_spki_is_the_der_of_the_point() {
    let rng = SystemRandom::new();
    let doc = EcdsaKeyPair::generate_pkcs8(&ECDSA_P384_SHA384_ASN1_SIGNING, &rng).unwrap();
    let kp = EcdsaKeyPair::from_pkcs8(&ECDSA_P384_SHA384_ASN1_SIGNING, doc.as_ref()).unwrap();
    let point = kp.public_key().as_ref().to_vec();
    assert_eq!(point.len(), 97);
    assert_eq!(
        p384_spki(&point),
        kp.public_key().as_der().unwrap().as_ref().to_vec()
    );
}
