//! (S4.19 T1 slice 3; SEAM-03 owner nv-stx5's yes of 18 November 2026, purpose 42, C1-C3) The `TenantInventoryRead`
//! gate. The table is written out by hand (family codes as literals, never derived from the gate's own table).
//!
//! - C1, read-only IN THE GATE: every Put and every Delete of every family (the audit/T2 families and the purpose's own
//!   two included) is refused, by the table and by `ScopeGate::put` / `delete` on the very keys it may read; no marker,
//!   no unchecked operation, no scope-level call.
//! - C2: the range read of Principal `0x04` lies inside the scope tenant's own `01 20 01 ‖ tenant ‖ 04` prefix (start
//!   inside, end at most `strinc`, not empty). ALLOW: the whole own prefix, hand-built and as `ScopedRange` builds it,
//!   and the bound probe after a row. DENY: the system-home prefix, another tenant's prefix (both neighbours of the own
//!   tenant ID), an end past `strinc`, a start before the prefix, an empty range, another family's range, a tenantless
//!   scope.
//! - C3: point gets of exactly the scope tenant's `0x01` and of one `0x04` row homed in that tenant (the actor's or
//!   another of its users). DENY: a system-home or another tenant's `0x04`, another tenant's `0x01`, LocalCredential
//!   `0x25`, the PrincipalByLoginName `0x05` index, a widened and a prefix key.
use super::*;
use crate::authority::ScopedRange;
use crate::key::KeyBuf;
use crate::records::cluster_session::PrincipalRecord;
use crate::records::local_account::{LocalCredentialBody, LoginNameEntry};
use crate::records::tenant_record::TenantRecord;
use nv_stx_types::id::PrincipalId;

const TA: [u8; 16] = [0xA1; 16];
const ACTOR: [u8; 16] = [0x5A; 16];
const USER: [u8; 16] = [0x5C; 16];

/// TenantInventoryRead, Administrative domain only: TenantRecord 0x01 get, Principal 0x04 get and range read. Nothing
/// else: no put, no delete, no 0x05, no 0x25, no audit family.
const INVENTORY_ALLOWS: &[(u8, FamilyOp)] = &[(0x01, Get), (0x04, Get), (0x04, Scan)];

fn tid(t: [u8; 16]) -> TenantId {
    TenantId::from_bytes(t).unwrap()
}
fn pid(p: [u8; 16]) -> PrincipalId {
    PrincipalId::from_bytes(p).unwrap()
}
fn iscope(t: Option<[u8; 16]>) -> MetadataScope {
    MetadataScope::for_test_tenant_inventory_read(t.map(tid), deadline(), pid(ACTOR))
}
fn gate() -> ScopeGate {
    ScopeGate::new(&iscope(Some(TA))).unwrap()
}
fn range(start: Vec<u8>, end: Vec<u8>) -> crate::key::KeyRange {
    crate::key::KeyRange { start, end }
}
fn strinc(p: &[u8]) -> Vec<u8> {
    crate::key::strinc(p).unwrap()
}
/// A Principal `0x04` key, hand-built: `01 20 00 04 ‖ id` (system home) or `01 20 01 ‖ tenant ‖ 04 ‖ id`.
fn principal_key(home: Option<[u8; 16]>, p: [u8; 16]) -> Vec<u8> {
    let scope = match home {
        Some(t) => AdminScope::Tenant(t),
        None => AdminScope::System,
    };
    let mut k = KeyBuf::administrative(scope, 0x04).unwrap();
    k.id(&p).unwrap();
    k.finish().unwrap()
}
/// The tenant-home `0x04` prefix of `home`: a principal key less its 16-byte ID, checked against the independent facts
/// that it ends in the family byte and (for a tenant) carries the tenant ID.
fn principal_prefix(home: Option<[u8; 16]>) -> Vec<u8> {
    let k = principal_key(home, USER);
    let p = k[..k.len() - 16].to_vec();
    assert_eq!(p.last(), Some(&0x04));
    if let Some(t) = home {
        assert!(
            p.windows(16).any(|w| w == t),
            "the tenant ID is in the header"
        );
    }
    p
}
fn tenant_record_key(t: [u8; 16]) -> Vec<u8> {
    KeyBuf::administrative(AdminScope::Tenant(t), 0x01)
        .unwrap()
        .finish()
        .unwrap()
}
fn principal_row(p: [u8; 16]) -> PrincipalRecord {
    PrincipalRecord {
        principal_id: p.to_vec(),
        kind: 1,
        home_tenant_id: TA.to_vec(),
        state: crate::records::cluster_session::PRINCIPAL_ACTIVE,
        state_generation: 3,
    }
}

/// C1 (table): every family code in every domain under every op against the hand-written list: only the three reads,
/// in the Administrative domain. Every Put and every Delete is refused, whatever the family (the audit/T2 families
/// 0x20-0x22, the credential 0x25, the login index 0x05 and the purpose's own 0x01 and 0x04 included).
#[test]
fn s419_t1c_purpose_42_admits_exactly_three_reads_and_no_write_of_any_family() {
    assert_eq!(ScopePurpose::TenantInventoryRead as u8, 42);
    assert!(restricts(ScopePurpose::TenantInventoryRead));
    let mut allowed = 0usize;
    for domain in DOMAINS {
        for family in 0..=u8::MAX {
            for op in OPS {
                let want = domain == DomainClass::Administrative
                    && INVENTORY_ALLOWS.contains(&(family, op));
                assert_eq!(
                    family_admitted(ScopePurpose::TenantInventoryRead, domain, family, op),
                    want,
                    "{domain:?} family {family:#04x} {op:?}"
                );
                if matches!(op, Put | Delete) {
                    assert!(!want, "C1: no write of {family:#04x}");
                }
                allowed += usize::from(want);
            }
        }
    }
    assert_eq!(allowed, INVENTORY_ALLOWS.len());
}

/// C1 (in the gate, on the keys it may read): a put (plain, insert-if-absent and compare-and-set) and a delete of the
/// scope tenant's own 0x01 and of an own-tenant 0x04 row are refused; so are a marker, the unchecked operations and the
/// scope-level calls.
#[test]
fn s419_t1c_purpose_42_refuses_every_write_even_on_its_own_rows() {
    let mut g = gate();
    let own_user = principal_key(Some(TA), USER);
    let own_tenant = tenant_record_key(TA);
    // the reads these keys stand for are admitted (the DENY below is the write, not the key)
    g.get::<PrincipalRecord>(&own_user).unwrap();
    g.get::<TenantRecord>(&own_tenant).unwrap();
    let t = TenantRecord {
        tenant_id: TA.to_vec(),
        root_principal: ACTOR.to_vec(),
        state: crate::records::tenant_record::TENANT_ACTIVE,
        state_generation: 1,
        name: "acme".into(),
    };
    for expected in [None, Some(None), Some(Some(1))] {
        scope_violation(
            g.put(&own_user, &principal_row(USER), expected),
            &format!("0x04 put {expected:?}"),
        );
        scope_violation(
            g.put(&own_tenant, &t, expected),
            &format!("0x01 put {expected:?}"),
        );
    }
    scope_violation(g.delete::<PrincipalRecord>(&own_user), "0x04 delete");
    scope_violation(g.delete::<TenantRecord>(&own_tenant), "0x01 delete");
    scope_violation(g.unchecked(), "unchecked");
    scope_violation(refuse_grant_scope(&iscope(Some(TA))), "a scope-level call");
    scope_violation(g.marker(&standalone()), "a marker");
}

/// C2 ALLOW: the whole own tenant-home 0x04 prefix, hand-built and exactly as `ScopedRange::family()` builds it under
/// the scope, the list's bound probe strictly after a row, and a sub-range inside the prefix.
#[test]
fn s419_t1c_purpose_42_scans_its_own_tenant_home_prefix() {
    let s = iscope(Some(TA));
    let g = ScopeGate::new(&s).unwrap();
    let p = principal_prefix(Some(TA));
    g.scan_range::<PrincipalRecord>(&range(p.clone(), strinc(&p)))
        .unwrap();
    let built = ScopedRange::<PrincipalRecord>::family().bounds(&s).unwrap();
    assert_eq!(
        (built.start.clone(), built.end.clone()),
        (p.clone(), strinc(&p))
    );
    g.scan_range::<PrincipalRecord>(&built).unwrap();
    let after = ScopedRange::<PrincipalRecord>::family()
        .after(crate::authority::PrincipalKey {
            home: Some(tid(TA)),
            principal: pid(USER),
        })
        .bounds(&s)
        .unwrap();
    g.scan_range::<PrincipalRecord>(&after).unwrap();
    g.scan_range::<PrincipalRecord>(&range(
        principal_key(Some(TA), [0x10; 16]),
        principal_key(Some(TA), [0x20; 16]),
    ))
    .unwrap();
}

/// C2 DENY: under tenant A, the system-home 0x04 prefix, the prefixes of the tenants one byte below and above A (the
/// closest foreign homes in key order), a start in A's prefix with an end in a foreign one, an end past strinc(own
/// prefix), a start before the prefix, an empty and an inverted range, a 0x04 read over A's 0x01 key and a TenantRecord
/// range read are `MD_SCOPE_VIOLATION`; a tenantless scope opens no gate at all, and its codec builds no range.
#[test]
fn s419_t1c_purpose_42_scan_never_leaves_its_tenant_home_prefix() {
    let g = gate();
    let own = principal_prefix(Some(TA));
    let mut below = TA;
    below[15] -= 1;
    let mut above = TA;
    above[15] += 1;
    for (p, what) in [
        (principal_prefix(None), "the system home"),
        (principal_prefix(Some(below)), "the tenant one below"),
        (principal_prefix(Some(above)), "the tenant one above"),
    ] {
        scope_violation(
            g.scan_range::<PrincipalRecord>(&range(p.clone(), strinc(&p))),
            what,
        );
        scope_violation(
            g.scan_range::<PrincipalRecord>(&range(own.clone(), strinc(&p))),
            &format!("{what}: an end in its prefix"),
        );
    }
    let mut past = strinc(&own);
    past.push(0x00);
    scope_violation(
        g.scan_range::<PrincipalRecord>(&range(own.clone(), past)),
        "an end past strinc(own prefix)",
    );
    scope_violation(
        g.scan_range::<PrincipalRecord>(&range(own[..own.len() - 1].to_vec(), strinc(&own))),
        "a start before the own prefix",
    );
    let k = principal_key(Some(TA), [0x20; 16]);
    scope_violation(
        g.scan_range::<PrincipalRecord>(&range(k.clone(), k.clone())),
        "an empty range",
    );
    scope_violation(
        g.scan_range::<PrincipalRecord>(&range(k, principal_key(Some(TA), [0x10; 16]))),
        "an inverted range",
    );
    let t = tenant_record_key(TA);
    scope_violation(
        g.scan_range::<PrincipalRecord>(&range(t.clone(), strinc(&t))),
        "another family's prefix",
    );
    scope_violation(
        g.scan_range::<TenantRecord>(&range(t.clone(), strinc(&t))),
        "0x01 is point get only",
    );
    scope_violation(
        g.scan_of::<PrincipalRecord>(),
        "a range read without bounds",
    );
    // a tenantless scope (no product constructor builds one) opens no transaction, and builds no range
    let tenantless = iscope(None);
    assert_eq!(
        ScopeGate::new(&tenantless).unwrap_err().code(),
        md::MD_SCOPE_VIOLATION
    );
    assert_eq!(
        ScopedRange::<PrincipalRecord>::family()
            .bounds(&tenantless)
            .unwrap_err()
            .code(),
        md::MD_SCOPE_VIOLATION
    );
}

/// C3 ALLOW: exactly the scope tenant's TenantRecord, the actor's own 0x04 (the owner check's) and another 0x04 row
/// homed in the tenant (the user get's), each by its exact key, also as the key codec encodes them under the scope.
#[test]
fn s419_t1c_purpose_42_gets_its_tenant_and_its_tenant_homed_principals() {
    let s = iscope(Some(TA));
    let g = ScopeGate::new(&s).unwrap();
    g.get::<TenantRecord>(&tenant_record_key(TA)).unwrap();
    for p in [ACTOR, USER] {
        let k = principal_key(Some(TA), p);
        g.get::<PrincipalRecord>(&k).unwrap();
        let encoded = crate::authority::PrincipalKey {
            home: Some(tid(TA)),
            principal: pid(p),
        }
        .encode(&s)
        .unwrap();
        assert_eq!(encoded, k);
    }
    assert_eq!(
        crate::authority::TenantRecordKey { tenant: tid(TA) }
            .encode(&s)
            .unwrap(),
        tenant_record_key(TA)
    );
}

/// C3 DENY: a system-home 0x04 and another tenant's 0x04 (refused by the gate, and never built by the codec under the
/// scope), another tenant's 0x01, the LocalCredential 0x25 of an own user and the PrincipalByLoginName 0x05 index, an
/// own 0x04 key widened by a byte and the bare 0x04 prefix are each `MD_SCOPE_VIOLATION`.
#[test]
fn s419_t1c_purpose_42_never_reaches_credentials_the_login_index_or_other_homes() {
    let s = iscope(Some(TA));
    let g = ScopeGate::new(&s).unwrap();
    let mut other = TA;
    other[15] += 1;
    for (home, what) in [
        (None, "a system-home principal"),
        (Some(other), "another tenant's principal"),
    ] {
        scope_violation(g.get::<PrincipalRecord>(&principal_key(home, USER)), what);
        let built = crate::authority::PrincipalKey {
            home: home.map(tid),
            principal: pid(USER),
        }
        .encode(&s);
        assert_eq!(
            built.unwrap_err().code(),
            md::MD_SCOPE_VIOLATION,
            "{what}: codec"
        );
    }
    scope_violation(
        g.get::<TenantRecord>(&tenant_record_key(other)),
        "another tenant's 0x01",
    );
    // LocalCredential 0x25 of an own user: `01 20 01 ‖ A ‖ 25 ‖ principal ‖ credential`
    let mut cred = KeyBuf::administrative(AdminScope::Tenant(TA), 0x25).unwrap();
    cred.id(&USER).unwrap().id(&[0x6C; 16]).unwrap();
    scope_violation(
        g.get::<LocalCredentialBody>(&cred.finish().unwrap()),
        "C3: never a 0x25 credential",
    );
    // the PrincipalByLoginName 0x05 index (system scope): `01 20 00 05 ‖ realm ‖ login`
    let mut login = KeyBuf::administrative(AdminScope::System, 0x05).unwrap();
    login.id(&[0x7E; 16]).unwrap().esc(b"alice");
    scope_violation(
        g.get::<LoginNameEntry>(&login.finish().unwrap()),
        "C3: never the 0x05 login index",
    );
    let mut widened = principal_key(Some(TA), USER);
    widened.push(0x00);
    scope_violation(g.get::<PrincipalRecord>(&widened), "a widened key");
    scope_violation(
        g.get::<PrincipalRecord>(&principal_prefix(Some(TA))),
        "the bare prefix",
    );
}
