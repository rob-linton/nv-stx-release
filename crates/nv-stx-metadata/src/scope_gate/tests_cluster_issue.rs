//! (S1.18 cluster session issuer; nv-stx5's SEAM-03 rulings Q2 and Q3 of 13 November 2026) The `ClusterAccountLookup`
//! and `ClusterSessionIssue` gates: their tables written out by hand (family codes as literals, never derived from the
//! gate's own table), the expected key bytes written out by hand, one ALLOW per purpose (the legitimate gets and
//! inserts pass) and one DENY per way out of the ruled set (a family outside the gate, a range read, an overwrite, a
//! widened or forged key, a marker).

use super::*;
use crate::authority::{
    ClusterSessionKey, CredentialHashIndexKey, LocalCredentialKey, LoginNameKey, PrincipalKey,
    ProductRealmKey,
};
use crate::key::{AdminScope, KeyBuf};
use crate::records::cluster_bootstrap::ClusterBootstrap;
use crate::records::cluster_session::{
    ClusterSessionRecord, CredentialHashIndexRecord, PrincipalRecord,
};
use crate::records::local_account::{LocalCredentialBody, LoginNameEntry, ProductRealmBody};
use nv_stx_types::id::{CommitId, CredentialId, PrincipalId};

const REALM: [u8; 16] = [0x71; 16];
const HASH: [u8; 32] = [0x5A; 32];

fn lookup_scope() -> MetadataScope {
    MetadataScope::for_test_cluster_account_lookup(deadline())
}
fn issue_scope() -> MetadataScope {
    MetadataScope::for_test_cluster_session_issue(
        deadline(),
        CommitId::from_bytes([0xC1; 16]).unwrap(),
    )
}
fn principal() -> PrincipalId {
    PrincipalId::from_bytes([0x04; 16]).unwrap()
}
fn credential() -> CredentialId {
    CredentialId::from_bytes([0x25; 16]).unwrap()
}
fn realm_key(s: &MetadataScope) -> Vec<u8> {
    ProductRealmKey { realm_id: REALM }.encode(s).unwrap()
}
fn login_key(s: &MetadataScope) -> Vec<u8> {
    LoginNameKey {
        realm_id: REALM,
        login: b"root".to_vec(),
    }
    .encode(s)
    .unwrap()
}
fn principal_key(s: &MetadataScope) -> Vec<u8> {
    PrincipalKey {
        home: Some(tenant()),
        principal: principal(),
    }
    .encode(s)
    .unwrap()
}
fn credential_key(s: &MetadataScope) -> Vec<u8> {
    LocalCredentialKey {
        home: Some(tenant()),
        principal: principal(),
        credential: credential(),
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
fn index_key(s: &MetadataScope) -> Vec<u8> {
    CredentialHashIndexKey {
        credential_kind: 1,
        token_hash: HASH,
    }
    .encode(s)
    .unwrap()
}
fn index_row() -> CredentialHashIndexRecord {
    CredentialHashIndexRecord {
        credential_kind: 1,
        token_hash: HASH.to_vec(),
        credential_id: vec![0x28; 16],
        principal_id: vec![0x04; 16],
    }
}
fn session_row() -> ClusterSessionRecord {
    ClusterSessionRecord {
        session_id: vec![0x28; 16],
        principal_id: vec![0x04; 16],
        ..ClusterSessionRecord::default()
    }
}
fn credential_row() -> LocalCredentialBody {
    LocalCredentialBody {
        credential_id: vec![0x25; 16],
        principal_id: vec![0x04; 16],
        realm_id: REALM.to_vec(),
        verifier: "$argon2id$v=19$m=65536,t=3,p=1$c2FsdA$aGFzaA".to_owned(),
        generation: 1,
        must_change: false,
        state: 1,
    }
}

/// The tables. ClusterAccountLookup: point gets of administrative 0x03, 0x05, 0x04 and 0x25, nothing else.
/// ClusterSessionIssue: point reads of 0x25 and 0x04, writes of 0x28 and 0x29, nothing else. Neither in any other
/// domain, no range read, no delete.
#[test]
fn s118_issuer_tables_are_the_ruled_sets() {
    const LOOKUP: &[(u8, FamilyOp)] = &[(0x03, Get), (0x04, Get), (0x05, Get), (0x25, Get)];
    const ISSUE: &[(u8, FamilyOp)] = &[(0x04, Get), (0x25, Get), (0x28, Put), (0x29, Put)];
    for (purpose, allows) in [
        (ScopePurpose::ClusterAccountLookup, LOOKUP),
        (ScopePurpose::ClusterSessionIssue, ISSUE),
    ] {
        assert!(restricts(purpose));
        let mut admitted = 0usize;
        for domain in DOMAINS {
            for family in 0..=u8::MAX {
                for op in OPS {
                    let want =
                        domain == DomainClass::Administrative && allows.contains(&(family, op));
                    assert_eq!(
                        family_admitted(purpose, domain, family, op),
                        want,
                        "{purpose:?} {domain:?} family {family:#04x} {op:?}"
                    );
                    admitted += usize::from(want);
                }
            }
        }
        assert_eq!(admitted, allows.len(), "{purpose:?}");
    }
}

/// ALLOW (ClusterAccountLookup): the four exact gets; the keys are the §3.4.6 bytes written out by hand (the 0x05 key
/// is the codecs slice's pinned one).
#[test]
fn s118_account_lookup_admits_the_four_exact_gets() {
    let s = lookup_scope();
    let g = ScopeGate::new(&s).unwrap();
    let k = realm_key(&s);
    let mut want = vec![0x01, 0x20, 0x00, 0x03];
    want.extend_from_slice(&REALM);
    assert_eq!(k, want);
    g.get::<ProductRealmBody>(&k).unwrap();
    let k = login_key(&s);
    let mut want = vec![0x01, 0x20, 0x00, 0x05];
    want.extend_from_slice(&REALM);
    want.extend_from_slice(&[0x72, 0x6f, 0x6f, 0x74, 0x00, 0x01]);
    assert_eq!(k, want);
    g.get::<LoginNameEntry>(&k).unwrap();
    let k = principal_key(&s);
    let mut want = vec![0x01, 0x20, 0x01];
    want.extend_from_slice(&[1; 16]);
    want.push(0x04);
    want.extend_from_slice(&[0x04; 16]);
    assert_eq!(k, want);
    g.get::<PrincipalRecord>(&k).unwrap();
    let k = credential_key(&s);
    let mut want = vec![0x01, 0x20, 0x01];
    want.extend_from_slice(&[1; 16]);
    want.push(0x25);
    want.extend_from_slice(&[0x04; 16]);
    want.extend_from_slice(&[0x25; 16]);
    assert_eq!(k, want);
    g.get::<LocalCredentialBody>(&k).unwrap();
}

/// DENY (ClusterAccountLookup): a family outside the gate (0x28, 0x29, the 0x2B latch), every range read, a 0x05
/// prefix (the realm's whole login range), a truncated or widened key, a 0x03 or 0x05 key under a tenant's scope,
/// every write and delete, a marker, an unchecked op and a scope-level snapshot.
#[test]
fn s118_account_lookup_refuses_everything_else() {
    let s = lookup_scope();
    let mut g = ScopeGate::new(&s).unwrap();
    let read = MetadataScope::for_test_cluster_session_read(deadline());
    scope_violation(
        g.get::<ClusterSessionRecord>(&session_key(&read)),
        "a 0x28 get",
    );
    scope_violation(
        g.get::<CredentialHashIndexRecord>(&index_key(&read)),
        "a 0x29 get",
    );
    let latch = KeyBuf::administrative(AdminScope::System, 0x2B)
        .unwrap()
        .finish()
        .unwrap();
    scope_violation(g.get::<ClusterBootstrap>(&latch), "the bootstrap latch");
    for (r, what) in [
        (g.scan_of::<ProductRealmBody>(), "a 0x03 range read"),
        (g.scan_of::<LoginNameEntry>(), "a 0x05 range read"),
        (g.scan_of::<PrincipalRecord>(), "a 0x04 range read"),
        (g.scan_of::<LocalCredentialBody>(), "a 0x25 range read"),
        (g.scan(0x05), "a 0x05 range read by family"),
    ] {
        scope_violation(r, what);
    }
    let login = login_key(&s);
    // the realm's prefix: what a range read over every login of the realm would start at
    scope_violation(
        g.get::<LoginNameEntry>(&login[..20]),
        "a 0x05 realm prefix as a key",
    );
    scope_violation(
        g.get::<LoginNameEntry>(&login[..login.len() - 1]),
        "a 0x05 key missing its terminator",
    );
    let mut longer = credential_key(&s);
    longer.push(0);
    scope_violation(
        g.get::<LocalCredentialBody>(&longer),
        "a 0x25 key with a trailing byte",
    );
    let cred = credential_key(&s);
    scope_violation(
        g.get::<LocalCredentialBody>(&cred[..cred.len() - 16]),
        "a 0x25 principal prefix",
    );
    let mut tenant_realm = KeyBuf::administrative(AdminScope::Tenant([1; 16]), 0x03).unwrap();
    tenant_realm.id(&REALM).unwrap();
    scope_violation(
        g.get::<ProductRealmBody>(&tenant_realm.finish().unwrap()),
        "a tenant-scope 0x03 key",
    );
    let mut tenant_login = KeyBuf::administrative(AdminScope::Tenant([1; 16]), 0x05).unwrap();
    tenant_login.id(&REALM).unwrap().esc(b"root");
    scope_violation(
        g.get::<LoginNameEntry>(&tenant_login.finish().unwrap()),
        "a tenant-scope 0x05 key",
    );
    scope_violation(
        g.get::<LoginNameEntry>(&principal_key(&s)),
        "a 0x04 key read as a 0x05 row",
    );
    let row = credential_row();
    scope_violation(g.put(&cred, &row, None), "a 0x25 put");
    scope_violation(g.put(&cred, &row, Some(None)), "a 0x25 insert");
    scope_violation(g.delete::<LocalCredentialBody>(&cred), "a 0x25 delete");
    scope_violation(g.delete::<LoginNameEntry>(&login), "a 0x05 delete");
    scope_violation(g.marker(&standalone()), "a marker");
    scope_violation(g.unchecked(), "an unchecked op");
    scope_violation(refuse_grant_scope(&s), "a snapshot or resolve");
}

/// ALLOW (ClusterSessionIssue): the credential's and the principal's exact reads at the home, then the session's and its
/// index's inserts (expected absent).
#[test]
fn s118_session_issue_admits_the_two_reads_and_the_two_inserts() {
    let s = issue_scope();
    let mut g = ScopeGate::new(&s).unwrap();
    g.get::<LocalCredentialBody>(&credential_key(&s)).unwrap();
    g.get::<PrincipalRecord>(&principal_key(&s)).unwrap();
    g.put(&session_key(&s), &session_row(), Some(None)).unwrap();
    g.put(&index_key(&s), &index_row(), Some(None)).unwrap();
    // the keys are the read scope's bytes: one session row, one index row, wherever they are built
    let read = MetadataScope::for_test_cluster_session_read(deadline());
    assert_eq!(session_key(&s), session_key(&read));
    assert_eq!(index_key(&s), index_key(&read));
}

/// DENY (ClusterSessionIssue): an overwrite (a plain put, a compare-and-set at a revision) of 0x28 or 0x29, a write
/// of 0x25 or 0x04, a read of 0x28, 0x29, 0x03 or 0x05 (families outside the gate), every range read and delete, a
/// 0x29 key of another kind or under a tenant, a marker even after an admitted write, an unchecked op.
#[test]
fn s118_session_issue_refuses_everything_else() {
    let s = issue_scope();
    let mut g = ScopeGate::new(&s).unwrap();
    let (ses, idx) = (session_key(&s), index_key(&s));
    scope_violation(g.put(&ses, &session_row(), None), "a plain 0x28 put");
    scope_violation(g.put(&idx, &index_row(), None), "a plain 0x29 put");
    scope_violation(
        g.put(&idx, &index_row(), Some(Some(3))),
        "a 0x29 compare-and-set",
    );
    scope_violation(
        g.put(&credential_key(&s), &credential_row(), Some(None)),
        "a 0x25 write",
    );
    let p = PrincipalRecord {
        principal_id: vec![0x04; 16],
        kind: 1,
        home_tenant_id: vec![1; 16],
        state: 1,
        state_generation: 1,
    };
    scope_violation(g.put(&principal_key(&s), &p, Some(None)), "a 0x04 write");
    scope_violation(g.get::<ClusterSessionRecord>(&ses), "a 0x28 read");
    scope_violation(g.get::<CredentialHashIndexRecord>(&idx), "a 0x29 read");
    let lookup = lookup_scope();
    scope_violation(
        g.get::<ProductRealmBody>(&realm_key(&lookup)),
        "a 0x03 read",
    );
    scope_violation(g.get::<LoginNameEntry>(&login_key(&lookup)), "a 0x05 read");
    for (r, what) in [
        (g.scan_of::<LocalCredentialBody>(), "a 0x25 range read"),
        (g.scan_of::<PrincipalRecord>(), "a 0x04 range read"),
        (g.scan_of::<ClusterSessionRecord>(), "a 0x28 range read"),
        (
            g.scan_of::<CredentialHashIndexRecord>(),
            "a 0x29 range read",
        ),
    ] {
        scope_violation(r, what);
    }
    scope_violation(g.delete::<ClusterSessionRecord>(&ses), "a 0x28 delete");
    scope_violation(g.delete::<CredentialHashIndexRecord>(&idx), "a 0x29 delete");
    let mut kind2 = idx.clone();
    kind2[4] = 2;
    scope_violation(
        g.put(&kind2, &index_row(), Some(None)),
        "a 0x29 key of kind 2",
    );
    let mut tenant_idx = KeyBuf::administrative(AdminScope::Tenant([1; 16]), 0x29).unwrap();
    tenant_idx.u8(1).digest_sha256(&HASH);
    scope_violation(
        g.put(&tenant_idx.finish().unwrap(), &index_row(), Some(None)),
        "a tenant-scope 0x29 key",
    );
    // the marker stays refused once an admitted insert was queued: the commit is self-marked
    g.put(&ses, &session_row(), Some(None)).unwrap();
    scope_violation(g.marker(&standalone()), "a marker after a write");
    scope_violation(g.unchecked(), "an unchecked op");
    scope_violation(refuse_grant_scope(&s), "a snapshot or resolve");
}

/// The key builders. DENY: the read scope (ClusterSessionRead) builds no 0x03, 0x05 or 0x25 key; the lookup scope no
/// 0x28 or 0x29 key; the issue scope no 0x03 or 0x05 key; a namespace scope of either purpose (no kernel grant) none.
/// ALLOW: each builds its own (the allow tests above).
#[test]
fn s118_issuer_key_builders_follow_the_purposes() {
    let read = MetadataScope::for_test_cluster_session_read(deadline());
    scope_violation(
        ProductRealmKey { realm_id: REALM }
            .encode(&read)
            .map(|_| ()),
        "0x03 under ClusterSessionRead",
    );
    scope_violation(
        LoginNameKey {
            realm_id: REALM,
            login: b"root".to_vec(),
        }
        .encode(&read)
        .map(|_| ()),
        "0x05 under ClusterSessionRead",
    );
    scope_violation(
        LocalCredentialKey {
            home: Some(tenant()),
            principal: principal(),
            credential: credential(),
        }
        .encode(&read)
        .map(|_| ()),
        "0x25 under ClusterSessionRead",
    );
    let lookup = lookup_scope();
    scope_violation(
        ClusterSessionKey {
            session_id: CredentialId::from_bytes([0x28; 16]).unwrap(),
        }
        .encode(&lookup)
        .map(|_| ()),
        "0x28 under ClusterAccountLookup",
    );
    scope_violation(
        CredentialHashIndexKey {
            credential_kind: 1,
            token_hash: HASH,
        }
        .encode(&lookup)
        .map(|_| ()),
        "0x29 under ClusterAccountLookup",
    );
    let issue = issue_scope();
    scope_violation(
        ProductRealmKey { realm_id: REALM }
            .encode(&issue)
            .map(|_| ()),
        "0x03 under ClusterSessionIssue",
    );
    scope_violation(
        LoginNameKey {
            realm_id: REALM,
            login: b"root".to_vec(),
        }
        .encode(&issue)
        .map(|_| ()),
        "0x05 under ClusterSessionIssue",
    );
    for p in [
        ScopePurpose::ClusterAccountLookup,
        ScopePurpose::ClusterSessionIssue,
    ] {
        let ns_scope = scope(p, 2);
        scope_violation(
            LocalCredentialKey {
                home: Some(tenant()),
                principal: principal(),
                credential: credential(),
            }
            .encode(&ns_scope)
            .map(|_| ()),
            "0x25 under a namespace scope",
        );
        scope_violation(
            PrincipalKey {
                home: Some(tenant()),
                principal: principal(),
            }
            .encode(&ns_scope)
            .map(|_| ()),
            "0x04 under a namespace scope",
        );
    }
}
