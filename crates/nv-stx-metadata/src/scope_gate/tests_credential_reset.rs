//! (S4.10 P2 (a), purpose 61) The `CredentialReset` gate. The table and every key are written out by hand (family codes
//! as literals, keys built with `KeyBuf`, never with the gate's own encoders).
//!
//! - Table: Administrative only; 0x04 get; 0x25 get, range read and put; 0x27 and 0x05 get and put. No delete, nothing
//!   in any other domain or family.
//! - Keys: the target's own 0x04 and 0x25 rows under the scope's tenant, the tenant's 0x27 rows and System 0x05 rows.
//!   DENY: another principal, another tenant, the system home, a widened key.
//! - Writes: a 0x05 only insert-if-absent (nv-stx7's condition (a1)); a 0x25 and a 0x27 insert-if-absent or
//!   compare-and-set, never a plain put; no delete, no marker.
//! - Range: exactly the target's whole 0x25 prefix, as `ScopedRange::reset_target_credentials` builds it; another
//!   principal's, a narrowed or a widened one is refused, and a scan asked without bounds is refused.
//! - Shape: a tenantless scope opens no gate.
use super::*;
use crate::authority::ScopedRange;
use crate::key::KeyBuf;
use crate::records::cluster_session::PrincipalRecord;
use crate::records::credential_reset::CredentialReset;
use crate::records::local_account::{LocalCredentialBody, LoginNameEntry};
use nv_stx_types::id::{CommitId, PrincipalId};

const TA: [u8; 16] = [0xA1; 16];
const TB: [u8; 16] = [0xA2; 16];
const TARGET: [u8; 16] = [0x5A; 16];
const OTHER: [u8; 16] = [0x5B; 16];
const CRED: [u8; 16] = [0x25; 16];

/// CredentialReset, Administrative only.
const RESET_ALLOWS: &[(u8, FamilyOp)] = &[
    (0x04, Get),
    (0x25, Get),
    (0x25, Scan),
    (0x25, Put),
    (0x27, Get),
    (0x27, Put),
    (0x05, Get),
    (0x05, Put),
];

fn rscope(t: Option<[u8; 16]>) -> MetadataScope {
    MetadataScope::for_test_credential_reset(
        t.map(|t| TenantId::from_bytes(t).unwrap()),
        PrincipalId::from_bytes(TARGET).unwrap(),
        deadline(),
        CommitId::from_bytes([0xC0; 16]).unwrap(),
    )
}
fn key(home: Option<[u8; 16]>, family: u8, ids: &[[u8; 16]]) -> Vec<u8> {
    let scope = home.map_or(AdminScope::System, AdminScope::Tenant);
    let mut k = KeyBuf::administrative(scope, family).unwrap();
    for id in ids {
        k.id(id).unwrap();
    }
    k.finish().unwrap()
}
fn login_key() -> Vec<u8> {
    let mut k = KeyBuf::administrative(AdminScope::System, 0x05).unwrap();
    k.id(&[0x71; 16]).unwrap().esc(b"root");
    k.finish().unwrap()
}
fn cred_prefix(t: [u8; 16], p: [u8; 16]) -> Vec<u8> {
    let k = key(Some(t), 0x25, &[p, CRED]);
    k[..k.len() - 16].to_vec()
}

#[test]
fn p2a_purpose_61_admits_exactly_its_table() {
    assert_eq!(ScopePurpose::CredentialReset as u8, 61);
    assert!(restricts(ScopePurpose::CredentialReset));
    let mut allowed = 0usize;
    for domain in DOMAINS {
        for family in 0..=u8::MAX {
            for op in OPS {
                let want =
                    domain == DomainClass::Administrative && RESET_ALLOWS.contains(&(family, op));
                assert_eq!(
                    family_admitted(ScopePurpose::CredentialReset, domain, family, op),
                    want,
                    "{domain:?} family {family:#04x} {op:?}"
                );
                allowed += usize::from(want);
            }
        }
    }
    assert_eq!(allowed, RESET_ALLOWS.len());
}

#[test]
fn p2a_purpose_61_reads_only_its_targets_rows() {
    let g = ScopeGate::new(&rscope(Some(TA))).unwrap();
    // ALLOW: the target's 0x04 and 0x25, the tenant's 0x27, a System 0x05
    g.get::<PrincipalRecord>(&key(Some(TA), 0x04, &[TARGET]))
        .unwrap();
    g.get::<LocalCredentialBody>(&key(Some(TA), 0x25, &[TARGET, CRED]))
        .unwrap();
    g.get::<CredentialReset>(&key(Some(TA), 0x27, &[CRED]))
        .unwrap();
    g.get::<LoginNameEntry>(&login_key()).unwrap();
    // DENY: another principal, another tenant, the system home, a widened key
    for (k, what) in [
        (key(Some(TA), 0x04, &[OTHER]), "another principal's 0x04"),
        (key(Some(TB), 0x04, &[TARGET]), "another tenant's 0x04"),
        (key(None, 0x04, &[TARGET]), "a system-home 0x04"),
        (key(Some(TA), 0x04, &[TARGET, CRED]), "a widened 0x04"),
    ] {
        scope_violation(g.get::<PrincipalRecord>(&k), what);
    }
    for (k, what) in [
        (
            key(Some(TA), 0x25, &[OTHER, CRED]),
            "another principal's 0x25",
        ),
        (
            key(Some(TB), 0x25, &[TARGET, CRED]),
            "another tenant's 0x25",
        ),
        (key(None, 0x25, &[TARGET, CRED]), "a system-home 0x25"),
        (key(Some(TA), 0x25, &[TARGET]), "a 0x25 prefix"),
    ] {
        scope_violation(g.get::<LocalCredentialBody>(&k), what);
    }
    for (k, what) in [
        (key(Some(TB), 0x27, &[CRED]), "another tenant's 0x27"),
        (key(None, 0x27, &[CRED]), "a system 0x27"),
        (key(Some(TA), 0x27, &[CRED, CRED]), "a widened 0x27"),
    ] {
        scope_violation(g.get::<CredentialReset>(&k), what);
    }
    let mut tenant_login = KeyBuf::administrative(AdminScope::Tenant(TA), 0x05).unwrap();
    tenant_login.id(&[0x71; 16]).unwrap().esc(b"root");
    scope_violation(
        g.get::<LoginNameEntry>(&tenant_login.finish().unwrap()),
        "a tenant-scope 0x05",
    );
    // a tenantless scope opens no gate
    assert!(ScopeGate::new(&rscope(None)).is_err());
}

#[test]
fn p2a_purpose_61_writes_only_by_insert_or_compare_and_set() {
    let mut g = ScopeGate::new(&rscope(Some(TA))).unwrap();
    let login = login_key();
    let entry = LoginNameEntry {
        principal_id: TARGET.to_vec(),
        credential_id: CRED.to_vec(),
        home_tenant_id: TA.to_vec(),
    };
    g.put(&login, &entry, Some(None)).unwrap();
    for expected in [None, Some(Some(1))] {
        scope_violation(
            g.put(&login, &entry, expected),
            &format!("0x05 {expected:?}"),
        );
    }
    let cred = key(Some(TA), 0x25, &[TARGET, CRED]);
    let body = LocalCredentialBody {
        credential_id: CRED.to_vec(),
        principal_id: TARGET.to_vec(),
        realm_id: vec![0x71; 16],
        verifier: "$argon2id$x".into(),
        generation: 1,
        must_change: false,
        state: 1,
    };
    g.put(&cred, &body, Some(None)).unwrap();
    g.put(&cred, &body, Some(Some(4))).unwrap();
    scope_violation(g.put(&cred, &body, None), "a 0x25 plain put");
    scope_violation(
        g.put(&key(Some(TA), 0x25, &[OTHER, CRED]), &body, Some(None)),
        "another principal's 0x25",
    );
    scope_violation(
        g.put(
            &key(Some(TA), 0x04, &[TARGET]),
            &PrincipalRecord::default(),
            Some(Some(1)),
        ),
        "a 0x04 write",
    );
    scope_violation(g.delete::<LocalCredentialBody>(&cred), "a 0x25 delete");
    scope_violation(
        g.delete::<CredentialReset>(&key(Some(TA), 0x27, &[CRED])),
        "a 0x27 delete",
    );
    scope_violation(g.marker(&standalone()), "a marker");
}

#[test]
fn p2a_purpose_61_scans_exactly_its_targets_credential_prefix() {
    let s = rscope(Some(TA));
    let g = ScopeGate::new(&s).unwrap();
    let own = cred_prefix(TA, TARGET);
    let end = crate::key::strinc(&own).unwrap();
    let built = ScopedRange::<LocalCredentialBody>::reset_target_credentials()
        .bounds(&s)
        .unwrap();
    assert_eq!(
        (built.start.clone(), built.end.clone()),
        (own.clone(), end.clone())
    );
    g.scan_range::<LocalCredentialBody>(&built).unwrap();
    let r = |start: Vec<u8>, end: Vec<u8>| crate::key::KeyRange { start, end };
    for (range, what) in [
        (
            r(
                cred_prefix(TA, OTHER),
                crate::key::strinc(&cred_prefix(TA, OTHER)).unwrap(),
            ),
            "another principal",
        ),
        (
            r(
                cred_prefix(TB, TARGET),
                crate::key::strinc(&cred_prefix(TB, TARGET)).unwrap(),
            ),
            "another tenant",
        ),
        (
            r(key(Some(TA), 0x25, &[TARGET, CRED]), end.clone()),
            "a narrowed range",
        ),
        (
            r(own[..own.len() - 16].to_vec(), end.clone()),
            "a widened range",
        ),
    ] {
        scope_violation(g.scan_range::<LocalCredentialBody>(&range), what);
    }
    scope_violation(
        g.scan_range::<PrincipalRecord>(&r(own.clone(), end)),
        "another family's range",
    );
    scope_violation(g.scan_of::<LocalCredentialBody>(), "a scan without bounds");
    // the codec builds no other range under this scope, and this range under no other scope
    assert!(
        ScopedRange::<LocalCredentialBody>::family()
            .bounds(&s)
            .is_err()
    );
    let other = MetadataScope::for_test_cluster_account_lookup(deadline());
    assert!(
        ScopedRange::<LocalCredentialBody>::reset_target_credentials()
            .bounds(&other)
            .is_err()
    );
}
