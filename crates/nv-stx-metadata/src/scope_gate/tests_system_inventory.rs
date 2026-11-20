//! (S4.19 T1 slice 5; SEAM-03 owner nv-stx5's yes of 18 November 2026, purpose 44) The `SystemInventoryRead` gate.
//! The table is written out by hand (family codes as literals, never derived from the gate's own table).
//!
//! - Read-only IN THE GATE: every Put and every Delete of every family (the purpose's own two included) is refused, by
//!   the table and by `ScopeGate::put` / `delete` on the very keys it may read; no marker, no unchecked operation, no
//!   scope-level call.
//! - The one range read: TenantNameIndex `0x02` under the System header `01 20 00 02` (start inside, end at most
//!   `strinc`, start before end). ALLOW: the whole prefix, hand-built and as `ScopedRange` builds it, and the resume
//!   bound after a row. DENY: an end past `strinc`, a start before the prefix, an empty and an inverted range, another
//!   family's range (System `0x06`, a tenant's `0x01`), a tenant header's `0x02` prefix, a bounds-free scan.
//! - The one point read: exactly one tenant's TenantRecord `0x01` key, any tenant. DENY: a point get of a `0x02` row, a
//!   tenant's `0x04`, a widened, a prefix and a System-scope `0x01` key.
//! - The scope is the System's alone: a tenant-carrying purpose-44 scope opens no gate; the `0x02` codec (scan bounds
//!   and key parse) answers only purpose 44.
use super::*;
use crate::authority::{ScanKey, ScopedRange, TenantNameIndexKey, TenantRecordKey};
use crate::key::KeyBuf;
use crate::records::cluster_session::PrincipalRecord;
use crate::records::role_binding::RoleBinding;
use crate::records::tenant_name_index::TenantNameIndex;
use crate::records::tenant_record::TenantRecord;
use nv_stx_types::id::PrincipalId;
use nv_stx_types::name::TenantName;

const TA: [u8; 16] = [0xA1; 16];
const TB: [u8; 16] = [0xB2; 16];

/// SystemInventoryRead, Administrative domain only: TenantNameIndex 0x02 range read and TenantRecord 0x01 get. Nothing
/// else: no put, no delete, no 0x02 point get, no 0x01 range read, no other family.
const SYSTEM_INVENTORY_ALLOWS: &[(u8, FamilyOp)] = &[(0x02, Scan), (0x01, Get)];

fn tid(t: [u8; 16]) -> TenantId {
    TenantId::from_bytes(t).unwrap()
}
fn sscope() -> MetadataScope {
    MetadataScope::for_test_system_inventory_read(None, deadline())
}
fn gate() -> ScopeGate {
    ScopeGate::new(&sscope()).unwrap()
}
fn range(start: Vec<u8>, end: Vec<u8>) -> crate::key::KeyRange {
    crate::key::KeyRange { start, end }
}
fn strinc(p: &[u8]) -> Vec<u8> {
    crate::key::strinc(p).unwrap()
}
fn name(n: &str) -> TenantName {
    TenantName::parse(n).unwrap()
}
/// A TenantNameIndex `0x02` key, hand-built: `01 20 00 02 ‖ esc(name)`.
fn name_key(n: &str) -> Vec<u8> {
    let mut k = KeyBuf::administrative(AdminScope::System, 0x02).unwrap();
    k.esc(n.as_bytes());
    k.finish().unwrap()
}
/// The System `0x02` prefix, checked against the independent fact that it is a name key less its escaped name.
fn names_prefix() -> Vec<u8> {
    let p = KeyBuf::administrative(AdminScope::System, 0x02)
        .unwrap()
        .as_bytes()
        .to_vec();
    assert_eq!(p.last(), Some(&0x02));
    assert!(name_key("acme").starts_with(&p));
    p
}
fn tenant_record_key(t: [u8; 16]) -> Vec<u8> {
    KeyBuf::administrative(AdminScope::Tenant(t), 0x01)
        .unwrap()
        .finish()
        .unwrap()
}
fn tenant_row(t: [u8; 16]) -> TenantRecord {
    TenantRecord {
        tenant_id: t.to_vec(),
        root_principal: [0x5A; 16].to_vec(),
        state: crate::records::tenant_record::TENANT_ACTIVE,
        state_generation: 1,
        name: "acme".into(),
    }
}

/// DENY/ALLOW (table): every family code in every domain under every op against the hand-written list: only the two
/// reads, in the Administrative domain. Every Put and every Delete is refused, whatever the family (the purpose's own
/// 0x01 and 0x02 included).
#[test]
fn s419_t1e_purpose_44_admits_exactly_two_reads_and_no_write_of_any_family() {
    assert_eq!(ScopePurpose::SystemInventoryRead as u8, 44);
    assert!(restricts(ScopePurpose::SystemInventoryRead));
    let mut allowed = 0usize;
    for domain in DOMAINS {
        for family in 0..=u8::MAX {
            for op in OPS {
                let want = domain == DomainClass::Administrative
                    && SYSTEM_INVENTORY_ALLOWS.contains(&(family, op));
                assert_eq!(
                    family_admitted(ScopePurpose::SystemInventoryRead, domain, family, op),
                    want,
                    "{domain:?} family {family:#04x} {op:?}"
                );
                if matches!(op, Put | Delete) {
                    assert!(!want, "no write of {family:#04x}");
                }
                allowed += usize::from(want);
            }
        }
    }
    assert_eq!(allowed, SYSTEM_INVENTORY_ALLOWS.len());
}

/// DENY (in the gate, on the keys it may read): a put (plain, insert-if-absent and compare-and-set) and a delete of a
/// tenant's 0x01 row and of a System 0x02 row are refused; so are a marker, the unchecked operations and the
/// scope-level calls.
#[test]
fn s419_t1e_purpose_44_refuses_every_write_to_each_admitted_family() {
    let mut g = gate();
    let tenant = tenant_record_key(TA);
    let index = name_key("acme");
    // the 0x01 read is admitted (the DENY below is the write, not the key)
    g.get::<TenantRecord>(&tenant).unwrap();
    let row = TenantNameIndex {
        tenant_id: TA.to_vec(),
    };
    for expected in [None, Some(None), Some(Some(1))] {
        scope_violation(
            g.put(&tenant, &tenant_row(TA), expected),
            &format!("0x01 put {expected:?}"),
        );
        scope_violation(
            g.put(&index, &row, expected),
            &format!("0x02 put {expected:?}"),
        );
    }
    scope_violation(g.delete::<TenantRecord>(&tenant), "0x01 delete");
    scope_violation(g.delete::<TenantNameIndex>(&index), "0x02 delete");
    scope_violation(g.unchecked(), "unchecked");
    scope_violation(refuse_grant_scope(&sscope()), "a scope-level call");
    scope_violation(g.marker(&standalone()), "a marker");
}

/// ALLOW: the whole System 0x02 prefix, hand-built and exactly as `ScopedRange::family()` builds it under the scope, the
/// list's resume bound strictly after a row, and a sub-range inside the prefix.
#[test]
fn s419_t1e_purpose_44_scans_the_system_tenant_name_prefix() {
    let s = sscope();
    let g = ScopeGate::new(&s).unwrap();
    let p = names_prefix();
    g.scan_range::<TenantNameIndex>(&range(p.clone(), strinc(&p)))
        .unwrap();
    let built = ScopedRange::<TenantNameIndex>::family().bounds(&s).unwrap();
    assert_eq!(
        (built.start.clone(), built.end.clone()),
        (p.clone(), strinc(&p))
    );
    g.scan_range::<TenantNameIndex>(&built).unwrap();
    let after = ScopedRange::<TenantNameIndex>::family()
        .after(TenantNameIndexKey { name: name("acme") })
        .bounds(&s)
        .unwrap();
    let mut want = name_key("acme");
    want.push(0x00);
    assert_eq!(after.start, want);
    g.scan_range::<TenantNameIndex>(&after).unwrap();
    g.scan_range::<TenantNameIndex>(&range(name_key("a"), name_key("m")))
        .unwrap();
    // a scanned key parses back to its canonical name under the scope
    assert_eq!(
        TenantNameIndexKey::decode_under(&s, &name_key("acme"))
            .unwrap()
            .name,
        name("acme")
    );
}

/// DENY: an end past strinc(prefix), a start before the prefix, an empty and an inverted range, the System RoleBinding
/// 0x06 prefix, a tenant's 0x01 range (as a 0x02 read and as a 0x01 read), a tenant header's 0x02 prefix and a
/// bounds-free scan are `MD_SCOPE_VIOLATION`.
#[test]
fn s419_t1e_purpose_44_scan_never_leaves_the_system_tenant_name_prefix() {
    let g = gate();
    let own = names_prefix();
    let mut past = strinc(&own);
    past.push(0x00);
    scope_violation(
        g.scan_range::<TenantNameIndex>(&range(own.clone(), past)),
        "an end past strinc(prefix)",
    );
    scope_violation(
        g.scan_range::<TenantNameIndex>(&range(own[..own.len() - 1].to_vec(), strinc(&own))),
        "a start before the prefix",
    );
    let k = name_key("m");
    scope_violation(
        g.scan_range::<TenantNameIndex>(&range(k.clone(), k.clone())),
        "an empty range",
    );
    scope_violation(
        g.scan_range::<TenantNameIndex>(&range(k, name_key("a"))),
        "an inverted range",
    );
    let bindings = KeyBuf::administrative(AdminScope::System, 0x06)
        .unwrap()
        .as_bytes()
        .to_vec();
    scope_violation(
        g.scan_range::<TenantNameIndex>(&range(bindings.clone(), strinc(&bindings))),
        "the System 0x06 prefix as a 0x02 read",
    );
    scope_violation(
        g.scan_range::<RoleBinding>(&range(bindings.clone(), strinc(&bindings))),
        "a 0x06 range read",
    );
    let t = tenant_record_key(TA);
    scope_violation(
        g.scan_range::<TenantNameIndex>(&range(t.clone(), strinc(&t))),
        "a tenant's 0x01 prefix as a 0x02 read",
    );
    scope_violation(
        g.scan_range::<TenantRecord>(&range(t.clone(), strinc(&t))),
        "0x01 is point get only",
    );
    let tenant_names = KeyBuf::administrative(AdminScope::Tenant(TA), 0x02)
        .unwrap()
        .as_bytes()
        .to_vec();
    scope_violation(
        g.scan_range::<TenantNameIndex>(&range(tenant_names.clone(), strinc(&tenant_names))),
        "a tenant header's 0x02 prefix",
    );
    scope_violation(
        g.scan_of::<TenantNameIndex>(),
        "a range read without bounds",
    );
}

/// ALLOW: the exact TenantRecord 0x01 key of any tenant, also as the key codec encodes it under the scope. DENY: a
/// point get of a 0x02 row, a tenant's 0x04 principal, a widened 0x01 key, the bare tenant header and a System-scope
/// 0x01 key are `MD_SCOPE_VIOLATION`.
#[test]
fn s419_t1e_purpose_44_gets_exactly_one_tenant_record_of_any_tenant() {
    let s = sscope();
    let g = ScopeGate::new(&s).unwrap();
    for t in [TA, TB] {
        g.get::<TenantRecord>(&tenant_record_key(t)).unwrap();
        assert_eq!(
            TenantRecordKey { tenant: tid(t) }.encode(&s).unwrap(),
            tenant_record_key(t)
        );
    }
    scope_violation(
        g.get::<TenantNameIndex>(&name_key("acme")),
        "a 0x02 point get",
    );
    let mut principal = KeyBuf::administrative(AdminScope::Tenant(TA), 0x04).unwrap();
    principal.id(&[0x5C; 16]).unwrap();
    scope_violation(
        g.get::<PrincipalRecord>(&principal.finish().unwrap()),
        "a tenant's 0x04",
    );
    let mut widened = tenant_record_key(TA);
    widened.push(0x00);
    scope_violation(g.get::<TenantRecord>(&widened), "a widened 0x01 key");
    let header = tenant_record_key(TA);
    scope_violation(
        g.get::<TenantRecord>(&header[..header.len() - 1]),
        "the bare tenant header",
    );
    let system_record = KeyBuf::administrative(AdminScope::System, 0x01)
        .unwrap()
        .finish()
        .unwrap();
    scope_violation(
        g.get::<TenantRecord>(&system_record),
        "a System-scope 0x01 key",
    );
}

/// DENY: a purpose-44 scope that carries a tenant opens no gate and builds no 0x02 range; under the tenant inventory
/// read (purpose 42) the 0x02 codec builds no range, encodes no name key and parses no scanned name key.
#[test]
fn s419_t1e_purpose_44_scope_is_the_systems_alone_and_the_name_codec_answers_only_it() {
    let carrying = MetadataScope::for_test_system_inventory_read(Some(tid(TA)), deadline());
    assert_eq!(
        ScopeGate::new(&carrying).unwrap_err().code(),
        md::MD_SCOPE_VIOLATION
    );
    assert_eq!(
        ScopedRange::<TenantNameIndex>::family()
            .bounds(&carrying)
            .unwrap_err()
            .code(),
        md::MD_SCOPE_VIOLATION
    );
    let other = MetadataScope::for_test_tenant_inventory_read(
        Some(tid(TA)),
        deadline(),
        PrincipalId::from_bytes([0x5A; 16]).unwrap(),
    );
    assert_eq!(
        ScopedRange::<TenantNameIndex>::family()
            .bounds(&other)
            .unwrap_err()
            .code(),
        md::MD_SCOPE_VIOLATION
    );
    assert_eq!(
        TenantNameIndexKey { name: name("acme") }
            .encode(&other)
            .unwrap_err()
            .code(),
        md::MD_SCOPE_VIOLATION
    );
    assert!(TenantNameIndexKey::decode_under(&other, &name_key("acme")).is_err());
    assert!(TenantNameIndexKey::decode_under(&carrying, &name_key("acme")).is_err());
    // a key that is not the System 0x02 header does not parse even under the scope
    assert!(TenantNameIndexKey::decode_under(&sscope(), &tenant_record_key(TA)).is_err());
}
