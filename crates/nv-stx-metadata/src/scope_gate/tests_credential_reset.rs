//! (S4.10 P2 (a), purpose 61) The `CredentialReset` gate. The table and every key are written out by hand (family codes
//! as literals, keys built with `KeyBuf`, never with the gate's own encoders).
//!
//! - Table: Administrative only; 0x04 get and (P2 (c)) compare-and-set; 0x25 get, range read and put; 0x27 and 0x05 get and put. No delete, nothing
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
    // (S4.10 P2 (c), nv-stx7's M1) the reset's state-generation advance, compare-and-set only
    (0x04, Put),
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
    // (S4.10 P2 (c), nv-stx7's M1) ALLOW: the target's 0x04 replaced at the revision read; DENY: an insert, a plain
    // put, another principal's 0x04
    let own = key(Some(TA), 0x04, &[TARGET]);
    g.put(&own, &PrincipalRecord::default(), Some(Some(1)))
        .unwrap();
    for expected in [None, Some(None)] {
        scope_violation(
            g.put(&own, &PrincipalRecord::default(), expected),
            &format!("0x04 {expected:?}"),
        );
    }
    scope_violation(
        g.put(
            &key(Some(TA), 0x04, &[OTHER]),
            &PrincipalRecord::default(),
            Some(Some(1)),
        ),
        "another principal's 0x04",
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

// (S4.10 P2 (b), purpose 62; nv-stx7's condition M2) the issue scope and the redeem scope never do each other's writes

const ADMIN: [u8; 16] = [0xAD; 16];

fn iscope() -> MetadataScope {
    MetadataScope::for_test_credential_reset_issue(
        TenantId::from_bytes(TA).unwrap(),
        PrincipalId::from_bytes(TARGET).unwrap(),
        PrincipalId::from_bytes(ADMIN).unwrap(),
        CommitId::from_bytes([0xC1; 16]).unwrap(),
        deadline(),
    )
}
fn reset(state: u32) -> CredentialReset {
    CredentialReset {
        credential_id: CRED.to_vec(),
        target_principal_id: TARGET.to_vec(),
        home_tenant_id: TA.to_vec(),
        issued_by: ADMIN.to_vec(),
        issued_at_ms: 1_000,
        expires_at_ms: 3_601_000,
        secret_hash: vec![0x77; 32],
        single_use: true,
        realm_id: vec![0x71; 16],
        login_name: String::new(),
        state,
        commit_id: vec![0xC1; 16],
        consumed_commit_id: if state == 2 || state == 3 {
            vec![0xC2; 16]
        } else {
            Vec::new()
        },
    }
}
fn idem_key(actor: [u8; 16]) -> Vec<u8> {
    let mut k = KeyBuf::administrative(AdminScope::System, 0x0B).unwrap();
    k.id(&actor).unwrap().esc(b"k-0123456789abcdef");
    k.finish().unwrap()
}

#[test]
fn p2b_the_issue_scope_never_redeems_and_the_redeem_scope_never_issues() {
    use crate::records::credential_reset::{RESET_CONSUMED, RESET_OUTSTANDING, RESET_SUPERSEDED};
    assert_eq!(ScopePurpose::CredentialResetIssue as u8, 62);
    assert!(restricts(ScopePurpose::CredentialResetIssue));
    let admin = DomainClass::Administrative;
    // the tables: 62 writes no credential, login or principal; 61 reaches no decision, idempotency or audit row
    for (family, op) in [(0x25, Put), (0x05, Put), (0x04, Put), (0x27, Delete)] {
        assert!(
            !family_admitted(ScopePurpose::CredentialResetIssue, admin, family, op),
            "62 {family:#04x} {op:?}"
        );
    }
    for (family, op) in [
        (0x0B, Put),
        (0x06, Get),
        (0x06, Scan),
        (0x20, Put),
        (0x21, Get),
        (0x27, Scan),
    ] {
        assert!(
            !family_admitted(ScopePurpose::CredentialReset, admin, family, op),
            "61 {family:#04x} {op:?}"
        );
    }
    let r27 = key(Some(TA), 0x27, &[CRED]);
    // 62: an Outstanding reset inserted or replaced at a revision; never a Consumed one, never a plain put
    let mut g = ScopeGate::new(&iscope()).unwrap();
    g.put(&r27, &reset(RESET_OUTSTANDING), Some(None)).unwrap();
    g.put(&r27, &reset(RESET_OUTSTANDING), Some(Some(3)))
        .unwrap();
    scope_violation(
        g.put(&r27, &reset(RESET_CONSUMED), Some(Some(3))),
        "62 consumes a reset",
    );
    scope_violation(g.put(&r27, &reset(RESET_OUTSTANDING), None), "62 plain put");
    // (the XO's MED2 fix) 62 moves its target's earlier reset to Superseded by compare-and-set only, and never writes a
    // reset of another target or tenant
    g.put(&r27, &reset(RESET_SUPERSEDED), Some(Some(3)))
        .unwrap();
    for (expected, what) in [
        (Some(None), "62 inserts a superseded reset"),
        (None, "62 supersedes by a plain put"),
    ] {
        scope_violation(g.put(&r27, &reset(RESET_SUPERSEDED), expected), what);
    }
    for state in [RESET_OUTSTANDING, RESET_SUPERSEDED] {
        let mut other = reset(state);
        other.target_principal_id = OTHER.to_vec();
        scope_violation(
            g.put(&r27, &other, Some(Some(3))),
            "62 writes another target's reset",
        );
        let mut foreign = reset(state);
        foreign.home_tenant_id = TB.to_vec();
        scope_violation(
            g.put(&r27, &foreign, Some(Some(3))),
            "62 writes another home's reset",
        );
    }
    let body = LocalCredentialBody {
        credential_id: CRED.to_vec(),
        principal_id: TARGET.to_vec(),
        ..LocalCredentialBody::default()
    };
    scope_violation(
        g.put(&key(Some(TA), 0x25, &[TARGET, CRED]), &body, Some(None)),
        "62 writes a credential",
    );
    scope_violation(
        g.put(&login_key(), &LoginNameEntry::default(), Some(None)),
        "62 writes a login name",
    );
    // 61: only a compare-and-set to Consumed; never an insert, never an Outstanding (re-armed) reset
    let mut r = ScopeGate::new(&rscope(Some(TA))).unwrap();
    r.put(&r27, &reset(RESET_CONSUMED), Some(Some(3))).unwrap();
    for (v, expected, what) in [
        (RESET_OUTSTANDING, Some(None), "61 issues a reset"),
        (RESET_OUTSTANDING, Some(Some(3)), "61 re-arms a reset"),
        (RESET_CONSUMED, Some(None), "61 inserts a consumed reset"),
        (RESET_CONSUMED, None, "61 plain put"),
        (RESET_SUPERSEDED, Some(Some(3)), "61 supersedes a reset"),
    ] {
        scope_violation(r.put(&r27, &reset(v), expected), what);
    }
    scope_violation(
        r.put(
            &idem_key([0xAD; 16]),
            &crate::authority::AdminIdempotencyRecord(Default::default()),
            Some(None),
        ),
        "61 writes an idempotency record",
    );
}

#[test]
fn p2b_the_issue_scope_reads_its_decision_and_writes_its_own_system_rows_only() {
    use crate::records::role_binding::RoleBinding;
    let mut g = ScopeGate::new(&iscope()).unwrap();
    // ALLOW: the actor's system-home 0x04 and the target's, a System 0x06, its actor's 0x0B under the System header
    g.get::<PrincipalRecord>(&key(None, 0x04, &[ADMIN]))
        .unwrap();
    g.get::<PrincipalRecord>(&key(Some(TA), 0x04, &[TARGET]))
        .unwrap();
    g.get::<RoleBinding>(&key(None, 0x06, &[[0xB6; 16]]))
        .unwrap();
    let own = idem_key(ADMIN);
    g.get::<crate::authority::AdminIdempotencyRecord>(&own)
        .unwrap();
    let rec = crate::authority::AdminIdempotencyRecord(Default::default());
    g.put(&own, &rec, Some(None)).unwrap();
    scope_violation(g.put(&own, &rec, Some(Some(1))), "a 0x0B overwrite");
    // DENY: another system principal, the target at the system home, a tenant's 0x06, another actor's or the tenant's
    // 0x0B
    for (k, what) in [
        (key(None, 0x04, &[OTHER]), "another system principal"),
        (key(None, 0x04, &[TARGET]), "the target at the system home"),
        (key(Some(TA), 0x04, &[ADMIN]), "the actor under the tenant"),
    ] {
        scope_violation(g.get::<PrincipalRecord>(&k), what);
    }
    scope_violation(
        g.get::<RoleBinding>(&key(Some(TA), 0x06, &[[0xB6; 16]])),
        "a tenant's 0x06",
    );
    let mut tenant_idem = KeyBuf::administrative(AdminScope::Tenant(TA), 0x0B).unwrap();
    tenant_idem.id(&ADMIN).unwrap().esc(b"k-0123456789abcdef");
    for (k, what) in [
        (idem_key(OTHER), "another actor's 0x0B"),
        (tenant_idem.finish().unwrap(), "the tenant's 0x0B"),
    ] {
        scope_violation(g.get::<crate::authority::AdminIdempotencyRecord>(&k), what);
    }
    // the System 0x06 range only, never a tenant's
    let sys = KeyBuf::administrative(AdminScope::System, 0x06)
        .unwrap()
        .as_bytes()
        .to_vec();
    let ten = KeyBuf::administrative(AdminScope::Tenant(TA), 0x06)
        .unwrap()
        .as_bytes()
        .to_vec();
    let r = |p: Vec<u8>| crate::key::KeyRange {
        end: crate::key::strinc(&p).unwrap(),
        start: p,
    };
    g.scan_range::<RoleBinding>(&r(sys)).unwrap();
    scope_violation(
        g.scan_range::<RoleBinding>(&r(ten)),
        "a tenant's 0x06 range",
    );
    // (the XO's MED2 fix) the issue's one reset range: its own tenant's 0x27 prefix, from its start or a resume point
    // inside it; never another tenant's, the System header's or a narrowed one; the redeem scope has none
    let resets = |t: AdminScope| KeyBuf::administrative(t, 0x27).unwrap().as_bytes().to_vec();
    let own = resets(AdminScope::Tenant(TA));
    g.scan_range::<CredentialReset>(&r(own.clone())).unwrap();
    let mut resumed = key(Some(TA), 0x27, &[CRED]);
    resumed.push(0);
    g.scan_range::<CredentialReset>(&crate::key::KeyRange {
        start: resumed,
        end: crate::key::strinc(&own).unwrap(),
    })
    .unwrap();
    for (range, what) in [
        (
            r(resets(AdminScope::Tenant(TB))),
            "another tenant's 0x27 range",
        ),
        (r(resets(AdminScope::System)), "the System 0x27 range"),
        (r(key(Some(TA), 0x27, &[CRED])), "a narrowed 0x27 range"),
    ] {
        scope_violation(g.scan_range::<CredentialReset>(&range), what);
    }
    let redeem = ScopeGate::new(&rscope(Some(TA))).unwrap();
    scope_violation(
        redeem.scan_range::<CredentialReset>(&r(own)),
        "61 range-reads 0x27",
    );
}
