//! KMS slice 2e (ii-a1): the forwarded NamespaceSecurityProfile update, `update_namespace_profile`, over the in-memory
//! double (nv-stx5's SEAM-03 ruling, condition 6). ALLOW: the `If-Match + 1` append, read back. DENY, each with nothing
//! written: a stale `If-Match`, a second append against the same version, a scope that is not the grant's (or not
//! self-marked), a body the record refuses, and another namespace's rows.
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use super::*;
use crate::namespace_profile::update_namespace_profile;
use nv_stx_metadata::authority::NamespaceSecurityProfileKey;
use nv_stx_metadata::records::namespace_security_profile::{
    ENCRYPTION_KIND_SELECTED, EncryptionDefaultBody, KeyAuthorityRefBody, NamespaceSecurityProfile,
    ProfileRefBody, ProviderRefBody,
};

fn selected() -> EncryptionDefaultBody {
    let pr = |id: &str| {
        Some(ProfileRefBody {
            id: id.to_string(),
            version: 1,
        })
    };
    EncryptionDefaultBody {
        kind: ENCRYPTION_KIND_SELECTED,
        provider: Some(ProviderRefBody {
            package: vec![0x40; 16],
            release: vec![0x41; 16],
            release_digest: vec![0xD7; 32],
        }),
        suite_code: 0x0202,
        suite_version: 1,
        settings: vec![0xA0],
        settings_digest: vec![0x5E; 32],
        key_authority: Some(KeyAuthorityRefBody {
            authority: vec![0x62; 16],
            custody: pr("kms-custody-dedicated-dpu"),
            transport: pr("hybrid-kms-tls"),
        }),
        security_domain_id: vec![0x0C; 16],
    }
}

/// The grant scope of namespace `ns`, as `MetadataScope::for_namespace_profile` builds it.
fn grant_scope(ns: u8) -> MetadataScope {
    MetadataScope::for_test_namespace_profile(
        TenantId::from_bytes([1; 16]).unwrap(),
        NamespaceId::from_bytes([ns; 16]).unwrap(),
        commit(0x77),
        Deadline::after(Instant::now(), Duration::from_secs(5)),
    )
}

fn seed_v1(mem: &Mem, ns: u8) {
    let s = grant_scope(ns);
    assert_eq!(
        block_on(update_namespace_profile(mem, &s, 0, selected())).unwrap(),
        1
    );
}

fn stored(mem: &Mem, ns: u8, v: u64) -> Option<NamespaceSecurityProfile> {
    mem.get::<NamespaceSecurityProfile>(
        &grant_scope(ns),
        &NamespaceSecurityProfileKey { profile_version: v },
    )
    .map(|r| r.record)
}

#[test]
fn allow_the_next_version_is_appended_and_reads_back() {
    let mem = Mem::default();
    // a namespace with no profile row (created before slice 2e) reads as version 0
    seed_v1(&mem, A);
    let s = grant_scope(A);
    assert_eq!(
        block_on(update_namespace_profile(&mem, &s, 1, selected())).unwrap(),
        2
    );
    let v2 = stored(&mem, A, 2).expect("version 2 stored");
    assert_eq!(v2.profile_version, 2);
    let (_, sd) = v2.encryption_default().unwrap();
    assert_eq!(sd.map(|d| *d.as_bytes()), Some([0x0C; 16]));
    // version 1 is kept as it was (every version is retained)
    assert_eq!(stored(&mem, A, 1).unwrap().profile_version, 1);
}

#[test]
fn deny_a_stale_if_match_writes_nothing() {
    let mem = Mem::default();
    seed_v1(&mem, A);
    let before = mem.snapshot();
    let s = grant_scope(A);
    for stale in [0, 2, 9] {
        assert_eq!(
            code(block_on(update_namespace_profile(
                &mem,
                &s,
                stale,
                selected()
            ))),
            err::ERR_REVISION_CONFLICT,
            "If-Match {stale}"
        );
    }
    assert_eq!(mem.snapshot(), before);
    // a second append against the version the first one already moved past is stale too: never an overwrite of v2
    assert_eq!(
        block_on(update_namespace_profile(&mem, &s, 1, selected())).unwrap(),
        2
    );
    let after = mem.snapshot();
    assert_eq!(
        code(block_on(update_namespace_profile(&mem, &s, 1, selected()))),
        err::ERR_REVISION_CONFLICT
    );
    assert_eq!(mem.snapshot(), after);
}

#[test]
fn deny_any_scope_but_the_self_marked_grant_scope() {
    let mem = Mem::default();
    seed_v1(&mem, A);
    let before = mem.snapshot();
    let begins = mem.begins();
    // a principal's bucket-admin scope of the same namespace
    let admin = scope(A, OWNER, Some(OP_CREATE_BUCKET));
    assert_eq!(
        code(block_on(update_namespace_profile(
            &mem,
            &admin,
            1,
            selected()
        ))),
        md::MD_SCOPE_VIOLATION
    );
    // the right purpose without the grant's reconcile identity
    let unmarked = MetadataScope::for_grant_test(
        TenantId::from_bytes([1; 16]).unwrap(),
        NamespaceId::from_bytes([A; 16]).unwrap(),
        ScopePurpose::NamespaceProfileAdmin,
        None,
        Deadline::after(Instant::now(), Duration::from_secs(5)),
    );
    assert_eq!(
        code(block_on(update_namespace_profile(
            &mem,
            &unmarked,
            1,
            selected()
        ))),
        md::MD_SCOPE_VIOLATION
    );
    // refused before any transaction began, and nothing written
    assert_eq!(mem.begins(), begins);
    assert_eq!(mem.snapshot(), before);
}

#[test]
fn deny_a_body_the_record_refuses() {
    let mem = Mem::default();
    seed_v1(&mem, A);
    let before = mem.snapshot();
    let s = grant_scope(A);
    let mut bad_suite = selected();
    bad_suite.suite_version = 2;
    let mut no_domain = selected();
    no_domain.security_domain_id = vec![];
    let mut bad_kind = selected();
    bad_kind.kind = 9;
    for (why, body) in [
        ("suite version 2", bad_suite),
        ("no security domain", no_domain),
        ("kind 9", bad_kind),
    ] {
        assert_eq!(
            code(block_on(update_namespace_profile(&mem, &s, 1, body))),
            md::MD_VALUE_MALFORMED,
            "{why}"
        );
    }
    assert_eq!(mem.snapshot(), before);
}

#[test]
fn another_namespace_is_neither_read_nor_written() {
    let mem = Mem::default();
    seed_v1(&mem, A);
    // B has no profile: A's version 1 is not B's, so If-Match 1 is stale for B
    let b = grant_scope(B);
    assert_eq!(
        code(block_on(update_namespace_profile(&mem, &b, 1, selected()))),
        err::ERR_REVISION_CONFLICT
    );
    // B's own first version is written under B's keys only; A's rows are unchanged
    let a_rows = stored(&mem, A, 1);
    assert_eq!(
        block_on(update_namespace_profile(&mem, &b, 0, selected())).unwrap(),
        1
    );
    assert_eq!(stored(&mem, A, 1), a_rows);
    assert!(stored(&mem, A, 2).is_none());
    assert!(stored(&mem, B, 1).is_some());
}
