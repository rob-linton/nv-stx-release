//! (S1.18 cluster session verifier, step 3; nv-stx5's SEAM-03 ruling of 13 November 2026, conditions 1-4) The
//! `ClusterSessionRead` gate: its table written out by hand (family codes as literals, never derived from the gate's
//! own table), the expected key bytes written out by hand, and one deny test per way out of the ruled set.

use super::*;
use crate::authority::{ClusterSessionKey, CredentialHashIndexKey, PrincipalKey};
use crate::key::{AdminScope, KeyBuf};
use crate::records::cluster_bootstrap::ClusterBootstrap;
use crate::records::cluster_session::{
    ClusterSessionRecord, CredentialHashIndexRecord, PrincipalRecord,
};
use nv_stx_types::id::{CredentialId, PrincipalId};

const HASH: [u8; 32] = [0x5A; 32];

fn read_scope() -> MetadataScope {
    MetadataScope::for_test_cluster_session_read(deadline())
}
fn index_key(s: &MetadataScope) -> Vec<u8> {
    CredentialHashIndexKey {
        credential_kind: 1,
        token_hash: HASH,
    }
    .encode(s)
    .unwrap()
}
fn session_key(s: &MetadataScope) -> Vec<u8> {
    ClusterSessionKey {
        session_id: CredentialId::from_bytes([0x28; 16]).unwrap(),
    }
    .encode(s)
    .unwrap()
}
fn principal_key(s: &MetadataScope, home: Option<TenantId>) -> Vec<u8> {
    PrincipalKey {
        home,
        principal: PrincipalId::from_bytes([0x04; 16]).unwrap(),
    }
    .encode(s)
    .unwrap()
}

/// The table: the administrative CredentialHashIndex 0x29, Session 0x28 and Principal 0x04 rows, point gets only.
/// Nothing else in any domain, no range read, no write, no delete.
#[test]
fn s118_cluster_session_read_table_is_three_administrative_point_gets() {
    const ALLOWS: &[(u8, FamilyOp)] = &[(0x04, Get), (0x28, Get), (0x29, Get)];
    let mut admitted = 0usize;
    for domain in DOMAINS {
        for family in 0..=u8::MAX {
            for op in OPS {
                let want = domain == DomainClass::Administrative && ALLOWS.contains(&(family, op));
                assert_eq!(
                    family_admitted(ScopePurpose::ClusterSessionRead, domain, family, op),
                    want,
                    "{domain:?} family {family:#04x} {op:?}"
                );
                admitted += usize::from(want);
            }
        }
    }
    assert_eq!(admitted, ALLOWS.len());
    assert!(restricts(ScopePurpose::ClusterSessionRead));
}

/// ALLOW: the three exact gets, the principal under the system scope and under a tenant's; the keys are the §3.4.6
/// bytes written out by hand.
#[test]
fn s118_cluster_session_read_admits_the_three_exact_gets() {
    let s = read_scope();
    let g = ScopeGate::new(&s).unwrap();
    let idx = index_key(&s);
    let mut want = vec![0x01, 0x20, 0x00, 0x29, 0x01, 0x01];
    want.extend_from_slice(&HASH);
    assert_eq!(idx, want);
    g.get::<CredentialHashIndexRecord>(&idx).unwrap();
    let ses = session_key(&s);
    let mut want = vec![0x01, 0x20, 0x00, 0x28];
    want.extend_from_slice(&[0x28; 16]);
    assert_eq!(ses, want);
    g.get::<ClusterSessionRecord>(&ses).unwrap();
    let sys = principal_key(&s, None);
    let mut want = vec![0x01, 0x20, 0x00, 0x04];
    want.extend_from_slice(&[0x04; 16]);
    assert_eq!(sys, want);
    g.get::<PrincipalRecord>(&sys).unwrap();
    let ten = principal_key(&s, Some(tenant()));
    let mut want = vec![0x01, 0x20, 0x01];
    want.extend_from_slice(&[1; 16]);
    want.push(0x04);
    want.extend_from_slice(&[0x04; 16]);
    assert_eq!(ten, want);
    g.get::<PrincipalRecord>(&ten).unwrap();
}

/// DENY: a 0x29 range read (by family, typed, or as a prefix, truncated or widened key), a 0x29 key of another
/// credential kind, the index or session row under a tenant's scope, and a scope-level snapshot or resolve.
#[test]
fn s118_cluster_session_read_refuses_a_0x29_range_read() {
    let s = read_scope();
    let g = ScopeGate::new(&s).unwrap();
    scope_violation(g.scan(0x29), "a 0x29 range read by family");
    scope_violation(
        g.scan_of::<CredentialHashIndexRecord>(),
        "a typed 0x29 range read",
    );
    scope_violation(
        g.scan_of::<ClusterSessionRecord>(),
        "a typed 0x28 range read",
    );
    scope_violation(g.scan_of::<PrincipalRecord>(), "a typed 0x04 range read");
    let idx = index_key(&s);
    // the kind-1 prefix of every hash: what a range read's start bound would be
    scope_violation(
        g.get::<CredentialHashIndexRecord>(&idx[..6]),
        "a 0x29 prefix as a key",
    );
    scope_violation(
        g.get::<CredentialHashIndexRecord>(&idx[..idx.len() - 1]),
        "a truncated hash",
    );
    let mut longer = idx.clone();
    longer.push(0x00);
    scope_violation(
        g.get::<CredentialHashIndexRecord>(&longer),
        "a trailing byte",
    );
    let mut kind2 = idx.clone();
    kind2[4] = 2;
    scope_violation(
        g.get::<CredentialHashIndexRecord>(&kind2),
        "credential kind 2",
    );
    let mut tenant_idx = KeyBuf::administrative(AdminScope::Tenant([1; 16]), 0x29).unwrap();
    tenant_idx.u8(1).digest_sha256(&HASH);
    scope_violation(
        g.get::<CredentialHashIndexRecord>(&tenant_idx.finish().unwrap()),
        "a tenant-scope 0x29 key",
    );
    let mut tenant_ses = KeyBuf::administrative(AdminScope::Tenant([1; 16]), 0x28).unwrap();
    tenant_ses.id(&[0x28; 16]).unwrap();
    scope_violation(
        g.get::<ClusterSessionRecord>(&tenant_ses.finish().unwrap()),
        "a tenant-scope 0x28 key",
    );
    scope_violation(
        refuse_grant_scope(&s),
        "a snapshot or resolve under the scope",
    );
}

/// DENY: every write: a put (plain or insert-if-absent) and a delete of each row, a marker, an unchecked op.
#[test]
fn s118_cluster_session_read_refuses_a_write() {
    let s = read_scope();
    let mut g = ScopeGate::new(&s).unwrap();
    let idx = index_key(&s);
    let row = CredentialHashIndexRecord {
        credential_kind: 1,
        token_hash: HASH.to_vec(),
        credential_id: vec![0x28; 16],
        principal_id: vec![0x04; 16],
    };
    scope_violation(g.put(&idx, &row, None), "a 0x29 put");
    scope_violation(g.put(&idx, &row, Some(None)), "a 0x29 insert-if-absent");
    scope_violation(g.delete::<CredentialHashIndexRecord>(&idx), "a 0x29 delete");
    scope_violation(
        g.delete::<ClusterSessionRecord>(&session_key(&s)),
        "a 0x28 delete",
    );
    scope_violation(
        g.delete::<PrincipalRecord>(&principal_key(&s, None)),
        "a 0x04 delete",
    );
    scope_violation(g.marker(&standalone()), "a marker row");
    scope_violation(g.unchecked(), "an unchecked op");
}

/// DENY: another family: the administrative ClusterBootstrap 0x2B latch, a 0x2A key, and one admitted family's key
/// read as another's record (a 0x28 key as a 0x29 row, a 0x04 key as a 0x28 row).
#[test]
fn s118_cluster_session_read_refuses_another_family() {
    let s = read_scope();
    let g = ScopeGate::new(&s).unwrap();
    let latch = KeyBuf::administrative(AdminScope::System, 0x2B)
        .unwrap()
        .finish()
        .unwrap();
    scope_violation(g.get::<ClusterBootstrap>(&latch), "the bootstrap latch");
    scope_violation(
        g.get::<CredentialHashIndexRecord>(&session_key(&s)),
        "a 0x28 key as a 0x29 row",
    );
    scope_violation(
        g.get::<ClusterSessionRecord>(&principal_key(&s, None)),
        "a 0x04 key as a 0x28 row",
    );
    let mut other = KeyBuf::administrative(AdminScope::System, 0x2A).unwrap();
    other.id(&[0x28; 16]).unwrap();
    scope_violation(
        g.get::<ClusterSessionRecord>(&other.finish().unwrap()),
        "a 0x2A key",
    );
}

/// DENY: a namespace key: the namespace domain's 0x28 (SegmentInventory) and 0x04 (BucketIdTombstone) codes, the
/// staging domain's 0x28, and a namespace ObjectHead.
#[test]
fn s118_cluster_session_read_refuses_a_namespace_key() {
    let s = read_scope();
    let g = ScopeGate::new(&s).unwrap();
    let mut ns28 = KeyBuf::namespace(&[1; 16], &[2; 16], 0x28).unwrap();
    ns28.id(&[0x28; 16]).unwrap();
    scope_violation(
        g.get::<ClusterSessionRecord>(&ns28.finish().unwrap()),
        "a namespace 0x28 key",
    );
    let mut ns04 = KeyBuf::namespace(&[1; 16], &[2; 16], 0x04).unwrap();
    ns04.id(&[0x04; 16]).unwrap();
    scope_violation(
        g.get::<PrincipalRecord>(&ns04.finish().unwrap()),
        "a namespace 0x04 key",
    );
    let mut st28 = KeyBuf::staging(&[1; 16], &[2; 16], &[3; 16], 0x28).unwrap();
    st28.id(&[0x28; 16]).unwrap();
    scope_violation(
        g.get::<ClusterSessionRecord>(&st28.finish().unwrap()),
        "a staging 0x28 key",
    );
    let ns_scope =
        MetadataScope::for_grant_test(tenant(), ns(2), ScopePurpose::ObjectIo, None, deadline());
    let head = ObjectHeadKey {
        bucket: BucketId::from_bytes([3; 16]).unwrap(),
        key: ObjectKey::from_wire_bytes(b"k").unwrap(),
    }
    .encode(&ns_scope)
    .unwrap();
    scope_violation(g.get::<ObjectHead>(&head), "a namespace ObjectHead");
}

/// DENY: a scope without the purpose (ObjectIo, ClusterBootstrap) builds none of the three keys (S4.2-D: for the
/// bootstrap scope, a tenant-home `0x04`; its system-root step builds the system-home one), and the bootstrap scope's
/// gate, handed the read scope's exact keys, admits none of the three. PRESERVE: the read scope builds
/// them (the allow test above).
#[test]
fn s118_a_scope_without_the_purpose_reaches_no_session_row() {
    use nv_stx_types::generation::CredentialGeneration;
    use nv_stx_types::id::{ClusterId, CommitId};
    use nv_stx_types::principal::{
        AuthorityScope, CredentialRef, PrincipalContext, PrincipalHome, PrincipalKind,
    };
    let principal = PrincipalContext {
        principal: PrincipalId::from_bytes([0x61; 16]).unwrap(),
        kind: PrincipalKind::LocalUser,
        home: PrincipalHome::Tenant(tenant()),
        credential: CredentialRef {
            id: CredentialId::from_bytes([7; 16]).unwrap(),
            generation: CredentialGeneration::new(1).unwrap(),
        },
        authority: AuthorityScope::Cluster(ClusterId::from_bytes([18; 16]).unwrap()),
    };
    let boot = MetadataScope::for_test_cluster_bootstrap(
        principal,
        deadline(),
        CommitId::from_bytes([0xC1; 16]).unwrap(),
    );
    let object_io =
        MetadataScope::for_grant_test(tenant(), ns(2), ScopePurpose::ObjectIo, None, deadline());
    for (other, what) in [(&boot, "ClusterBootstrap"), (&object_io, "ObjectIo")] {
        let k = CredentialHashIndexKey {
            credential_kind: 1,
            token_hash: HASH,
        };
        scope_violation(k.encode(other).map(|_| ()), what);
        let k = ClusterSessionKey {
            session_id: CredentialId::from_bytes([0x28; 16]).unwrap(),
        };
        scope_violation(k.encode(other).map(|_| ()), what);
        // (S4.2-D) the bootstrap scope with no latched tenant builds a system-home 0x04 (the system-root step's,
        // `tests_system_root.rs`), never a tenant-home one; ObjectIo builds neither
        let k = PrincipalKey {
            home: Some(tenant()),
            principal: PrincipalId::from_bytes([0x04; 16]).unwrap(),
        };
        scope_violation(k.encode(other).map(|_| ()), what);
    }
    let k = PrincipalKey {
        home: None,
        principal: PrincipalId::from_bytes([0x04; 16]).unwrap(),
    };
    scope_violation(k.encode(&object_io).map(|_| ()), "ObjectIo");
    let s = read_scope();
    let g = ScopeGate::new(&boot).unwrap();
    scope_violation(
        g.get::<CredentialHashIndexRecord>(&index_key(&s)),
        "0x29 under ClusterBootstrap",
    );
    scope_violation(
        g.get::<ClusterSessionRecord>(&session_key(&s)),
        "0x28 under ClusterBootstrap",
    );
    scope_violation(
        g.get::<PrincipalRecord>(&principal_key(&s, Some(tenant()))),
        "a tenant 0x04 under ClusterBootstrap",
    );
}

/// DENY (nv-stx5's rider 3): every other purpose there is (the list the 0xC0 scan test walks) builds none of the three
/// key types; and every other restricting purpose's gate, handed the read scope's exact keys, refuses all three.
#[test]
fn s118_every_other_purpose_is_refused_for_the_three_key_types() {
    let read = read_scope();
    let mut others = 0usize;
    for p in EVERY_PURPOSE {
        if p == ScopePurpose::ClusterSessionRead {
            continue;
        }
        others += 1;
        let s = scope(p, 2);
        let what = format!("{p:?}");
        let k = CredentialHashIndexKey {
            credential_kind: 1,
            token_hash: HASH,
        };
        scope_violation(k.encode(&s).map(|_| ()), &what);
        let k = ClusterSessionKey {
            session_id: CredentialId::from_bytes([0x28; 16]).unwrap(),
        };
        scope_violation(k.encode(&s).map(|_| ()), &what);
        for home in [None, Some(tenant())] {
            let k = PrincipalKey {
                home,
                principal: PrincipalId::from_bytes([0x04; 16]).unwrap(),
            };
            // (S4.19 PR-A, /usage owners[]) a namespace target's LimitsAdmin scope builds a principal's key homed in
            // its own tenant (one exact key; the system home stays refused, and its gate test pins the rest)
            // (S4.19 T1 slice 3, nv-stx5's yes, purpose 42, C3) the tenant inventory read names a principal homed in its
            // own tenant by design (tests_inventory.rs pins it); its system-home key stays refused here
            if (p == ScopePurpose::LimitsAdmin && home.is_some())
                || (p == ScopePurpose::TenantInventoryRead && home == Some(tenant()))
            {
                k.encode(&s).unwrap();
                continue;
            }
            scope_violation(k.encode(&s).map(|_| ()), &what);
        }
        if restricts(p) {
            let g = ScopeGate::new(&s).unwrap();
            scope_violation(g.get::<CredentialHashIndexRecord>(&index_key(&read)), &what);
            scope_violation(g.get::<ClusterSessionRecord>(&session_key(&read)), &what);
            // (S1.18 issuer) the account lookup and the session issue read the principal's exact 0x04 row too
            // (nv-stx5's rulings Q2 and Q3); their own tests (tests_cluster_issue.rs) pin that read
            let issuer = matches!(
                p,
                ScopePurpose::ClusterAccountLookup | ScopePurpose::ClusterSessionIssue
            );
            let principal = g.get::<PrincipalRecord>(&principal_key(&read, None));
            if issuer {
                principal.unwrap();
            } else {
                scope_violation(principal, &what);
            }
        }
    }
    // harness: every purpose but the read one was walked
    assert_eq!(others, EVERY_PURPOSE.len() - 1);
}
