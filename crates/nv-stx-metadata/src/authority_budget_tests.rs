//! S4.19 T3: the BudgetGrant `0x0A` / GrantInstance `0x62` keys, the tenant range, the infrastructure audit rows'
//! stored bytes, and the scope's admin reads.
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use nv_stx_errors::{Deadline, md};
use nv_stx_types::id::{BucketId, CommitId, GrantId, NamespaceId, PrincipalId, TenantId};
use std::time::{Duration, Instant};

use super::*;
use crate::authority::{LimitsConfigKey, PrincipalKey, TenantRecordKey};
use crate::families::validate_key;
use crate::records::admin_audit::{AdminAuditEvent, AdminAuditHead};
use crate::records::infra_audit::{decode_infra_audit_event, decode_infra_audit_head};
use crate::value::{ValueHeader, ValueProtection, encode_value};

fn tenant(b: u8) -> TenantId {
    TenantId::from_bytes([b; 16]).unwrap()
}
fn ns(b: u8) -> NamespaceId {
    NamespaceId::from_bytes([b; 16]).unwrap()
}
fn actor() -> PrincipalId {
    PrincipalId::from_bytes([0x5A; 16]).unwrap()
}
fn deadline() -> Deadline {
    Deadline::after(Instant::now(), Duration::from_secs(30))
}
fn budget_scope(t: u8) -> MetadataScope {
    MetadataScope::for_test_budget_grant_admin(
        tenant(t),
        ns(2),
        GRANT_KIND_NAMESPACE,
        actor(),
        CommitId::from_bytes([0xC3; 16]).unwrap(),
        deadline(),
    )
}
fn object_io_scope() -> MetadataScope {
    MetadataScope::for_grant_test(tenant(1), ns(2), ScopePurpose::ObjectIo, None, deadline())
}
fn violation(r: Result<Vec<u8>, MdError>, what: &str) {
    assert_eq!(r.expect_err(what).code(), md::MD_SCOPE_VIOLATION, "{what}");
}

/// ALLOW: a BudgetGrantAdmin scope of tenant 1 builds its namespace grant's and its envelope's keys, laid out as
/// `01 10 0A ‖ tenant ‖ kind ‖ namespace|zero ‖ user|zero`, which the families table accepts; a body's own key equals
/// them. DENY: another tenant's key, a namespace scope, an unkeyed kind (0x00, 0x04) or a shape that does not match
/// its kind.
#[test]
fn s419_t3_budget_grant_keys_are_built_only_under_the_tenants_scope() {
    let s = budget_scope(1);
    assert_eq!(s.domain(), DomainClass::Infrastructure);
    assert_eq!(s.budget_grant(), Some((ns(2), GRANT_KIND_NAMESPACE)));
    assert_eq!(s.namespace_id(), None);
    assert!(s.self_marked_commit().is_some());
    let g = BudgetGrantKey::namespace_grant(tenant(1), ns(2))
        .encode(&s)
        .unwrap();
    let mut want = vec![0x01, 0x10, 0x0A];
    want.extend_from_slice(&[1; 16]);
    want.push(0x01);
    want.extend_from_slice(&[2; 16]);
    want.extend_from_slice(&[0; 16]);
    assert_eq!(g, want);
    assert_eq!(validate_key(&g).unwrap().1.name, "BudgetGrant");
    let e = BudgetGrantKey::tenant_envelope(tenant(1))
        .encode(&s)
        .unwrap();
    let mut want = vec![0x01, 0x10, 0x0A];
    want.extend_from_slice(&[1; 16]);
    want.push(0x03);
    want.extend_from_slice(&[0; 32]);
    assert_eq!(e, want);
    assert_eq!(validate_key(&e).unwrap().1.name, "BudgetGrant");
    // R9: a body names exactly its key
    let body = BudgetGrant {
        grant_id: vec![0x47; 16],
        grant_kind: u32::from(GRANT_KIND_NAMESPACE),
        tenant_id: vec![1; 16],
        namespace_id: vec![2; 16],
        user_id: vec![0; 16],
        grant_generation: 1,
        fence: 1,
        state: 1,
        ..BudgetGrant::default()
    };
    assert_eq!(body.self_key().unwrap().unwrap().encode(&s).unwrap(), g);
    // DENY
    violation(
        BudgetGrantKey::namespace_grant(tenant(9), ns(2)).encode(&s),
        "another tenant's grant",
    );
    violation(
        BudgetGrantKey::tenant_envelope(tenant(1)).encode(&object_io_scope()),
        "a namespace scope",
    );
    // (S4.19 T3 user grant) 0x04 with a principal and no namespace is keyed now; its broken shapes stay refused
    // (`s419_t3_user_grant_key_shapes_are_exact`)
    for (kind, n, u) in [
        (0x00, None, None),
        (0x04, None, None),
        (0x01, None, None),
        (0x01, Some(ns(2)), Some(actor())),
        (0x03, Some(ns(2)), None),
    ] {
        let k = BudgetGrantKey {
            tenant: tenant(1),
            grant_kind: kind,
            namespace: n,
            user: u,
        };
        assert_eq!(
            k.encode(&s).unwrap_err().code(),
            md::MD_KEY_MALFORMED,
            "kind {kind:#04x} {n:?} {u:?}"
        );
    }
}

fn user() -> PrincipalId {
    PrincipalId::from_bytes([0x77; 16]).unwrap()
}

/// (S4.19 T3 user grant) A kind-0x02 BudgetGrantAdmin scope of tenant 1, namespace 2, target user 0x77.
fn user_budget_scope(t: u8) -> MetadataScope {
    MetadataScope::for_test_principal_budget_grant_admin(
        tenant(t),
        ns(2),
        user(),
        actor(),
        CommitId::from_bytes([0xC4; 16]).unwrap(),
        deadline(),
    )
}

/// (S4.19 T3 user grant) ALLOW: golden key bytes hand-encoded from `key-layout.v1.toml`'s BudgetGrant row
/// `(tenant_id:id128, grant_kind:u8, namespace_id:id128|zero, user_id:id128|zero)` under `01 10 0A`: one
/// PrincipalNamespaceGrant (0x02, namespace and user) and one PrincipalEnvelope (0x04, zero namespace, user); both pass
/// the families table and read back from a scan. DENY: every malformed tuple of the two kinds (0x02 without a namespace
/// or a user; 0x04 with a namespace or without a user), each `MD_KEY_MALFORMED` at encode and at scan decode.
#[test]
fn s419_t3_user_grant_key_shapes_are_exact() {
    let s = user_budget_scope(1);
    assert_eq!(s.target_user(), Some(user()));
    assert_eq!(s.budget_grant(), Some((ns(2), 0x02)));
    let g = BudgetGrantKey::principal_grant(tenant(1), ns(2), user())
        .encode(&s)
        .unwrap();
    let mut want = vec![0x01, 0x10, 0x0A];
    want.extend_from_slice(&[1; 16]);
    want.push(0x02);
    want.extend_from_slice(&[2; 16]);
    want.extend_from_slice(&[0x77; 16]);
    assert_eq!(g, want);
    assert_eq!(validate_key(&g).unwrap().1.name, "BudgetGrant");
    let e = BudgetGrantKey::principal_envelope(tenant(1), user())
        .encode(&s)
        .unwrap();
    let mut want = vec![0x01, 0x10, 0x0A];
    want.extend_from_slice(&[1; 16]);
    want.push(0x04);
    want.extend_from_slice(&[0; 16]);
    want.extend_from_slice(&[0x77; 16]);
    assert_eq!(e, want);
    assert_eq!(validate_key(&e).unwrap().1.name, "BudgetGrant");
    for k in [&g, &e] {
        let back = BudgetGrantKey::decode_under(&s, k).unwrap();
        assert_eq!(back.encode(&s).unwrap(), *k);
    }
    // DENY: each malformed tuple, at encode and when a scanned key carries it
    for (kind, n, u) in [
        (0x02, None, Some(user())),
        (0x02, Some(ns(2)), None),
        (0x02, None, None),
        (0x04, Some(ns(2)), Some(user())),
        (0x04, None, None),
        (0x04, Some(ns(2)), None),
    ] {
        let k = BudgetGrantKey {
            tenant: tenant(1),
            grant_kind: kind,
            namespace: n,
            user: u,
        };
        assert!(!k.well_formed(), "kind {kind:#04x} {n:?} {u:?}");
        assert_eq!(
            k.encode(&s).unwrap_err().code(),
            md::MD_KEY_MALFORMED,
            "kind {kind:#04x} {n:?} {u:?}"
        );
        let mut raw = vec![0x01, 0x10, 0x0A];
        raw.extend_from_slice(&[1; 16]);
        raw.push(kind);
        raw.extend_from_slice(n.as_ref().map_or(&[0; 16], |n| n.as_bytes()));
        raw.extend_from_slice(u.as_ref().map_or(&[0; 16], |u| u.as_bytes()));
        assert_eq!(
            BudgetGrantKey::decode_under(&s, &raw).unwrap_err().code(),
            md::MD_KEY_MALFORMED,
            "scanned kind {kind:#04x} {n:?} {u:?}"
        );
    }
    // a 0x06 UsageCounterShard key: `<ns header> 61 ‖ 06 ‖ principal ‖ dimension:u16 ‖ shard:u16`, golden tail
    let os = object_io_scope();
    let k = crate::authority::UsageCounterShardKey::principal_in_namespace(user(), 4, 0)
        .encode(&os)
        .unwrap();
    assert_eq!(validate_key(&k).unwrap().1.name, "UsageCounterShard");
    let mut tail = vec![0x61, 0x06];
    tail.extend_from_slice(&[0x77; 16]);
    tail.extend_from_slice(&[0x00, 0x04, 0x00, 0x00]);
    assert_eq!(&k[k.len() - tail.len()..], tail.as_slice());
}

/// ALLOW: the tenant range is `[01 10 0A ‖ tenant, strinc(…))`, resumable inside it, and its keys read back.
/// DENY: under a namespace scope, a family range of the infrastructure record, a resume key or scanned key of
/// another tenant.
#[test]
fn s419_t3_the_tenant_range_is_the_scopes_own_prefix_only() {
    let s = budget_scope(1);
    let r = ScopedRange::<BudgetGrant>::tenant_budgets()
        .bounds(&s)
        .unwrap();
    let mut prefix = vec![0x01, 0x10, 0x0A];
    prefix.extend_from_slice(&[1; 16]);
    assert_eq!(r.start, prefix);
    assert_eq!(r.end, crate::key::strinc(&prefix).unwrap());
    let g = BudgetGrantKey::namespace_grant(tenant(1), ns(2));
    let resumed = ScopedRange::<BudgetGrant>::tenant_budgets()
        .after(g)
        .bounds(&s)
        .unwrap();
    assert!(resumed.start > g.encode(&s).unwrap() && resumed.start < r.end);
    assert_eq!(
        BudgetGrantKey::decode_under(&s, &g.encode(&s).unwrap()).unwrap(),
        g
    );
    // DENY
    assert_eq!(
        ScopedRange::<BudgetGrant>::tenant_budgets()
            .bounds(&object_io_scope())
            .unwrap_err()
            .code(),
        md::MD_SCOPE_VIOLATION
    );
    assert_eq!(
        ScopedRange::<BudgetGrant>::family()
            .bounds(&s)
            .unwrap_err()
            .code(),
        md::MD_SCOPE_VIOLATION
    );
    let other = budget_scope(9);
    let foreign = BudgetGrantKey::namespace_grant(tenant(9), ns(2))
        .encode(&other)
        .unwrap();
    assert!(BudgetGrantKey::decode_under(&s, &foreign).is_err());
    assert!(
        ScopedRange::<BudgetGrant>::tenant_budgets()
            .after(BudgetGrantKey::namespace_grant(tenant(9), ns(2)))
            .bounds(&s)
            .is_err()
    );
    assert_eq!(MAX_BUDGET_GRANT_SCAN, 255);
}

/// The GrantInstance key is a namespace key `ns header ‖ 62 ‖ kind ‖ grant_id`, the body's own; the escrow shard keys
/// of a namespace and a bucket keep apart (0x03 vs 0x04).
#[test]
fn s419_t3_grant_instance_and_namespace_shard_keys() {
    let s = object_io_scope();
    let grant = GrantId::from_bytes([0x47; 16]).unwrap();
    let k = GrantInstanceKey {
        grant_kind: GRANT_KIND_NAMESPACE,
        grant,
    }
    .encode(&s)
    .unwrap();
    assert_eq!(validate_key(&k).unwrap().1.name, "GrantInstance");
    assert_eq!(&k[k.len() - 17..], [&[0x01][..], &[0x47; 16][..]].concat());
    let body = GrantInstance {
        grant_kind: 1,
        grant_id: vec![0x47; 16],
        grant_generation: 1,
        fence: 1,
        state: 1,
        ..GrantInstance::default()
    };
    assert_eq!(body.self_key().unwrap().unwrap().encode(&s).unwrap(), k);
    let b = crate::authority::UsageCounterShardKey::bucket(
        BucketId::from_bytes([3; 16]).unwrap(),
        4,
        0,
    )
    .encode(&s)
    .unwrap();
    let n = crate::authority::UsageCounterShardKey::namespace(ns(2), 4, 0)
        .encode(&s)
        .unwrap();
    let at = b.len() - 21;
    assert_eq!((b[at], n[at]), (0x04, 0x03));
    // a 0x03 reservation key reads back as a namespace scope; a 0x02 one is malformed
    let r = crate::authority::QuotaReservationKey {
        scope: crate::authority::QuotaScope::Namespace(ns(2)),
        reservation: nv_stx_types::id::ReservationId::from_bytes([0x51; 16]).unwrap(),
    };
    let rk = r.encode(&s).unwrap();
    assert_eq!(
        crate::authority::QuotaReservationKey::decode_under(&s, &rk).unwrap(),
        r
    );
    assert_eq!(r.bucket_id(), None);
    let mut bad = rk.clone();
    let at = bad.len() - 33;
    bad[at] = 0x02;
    assert_eq!(
        crate::authority::QuotaReservationKey::decode_under(&s, &bad)
            .unwrap_err()
            .code(),
        md::MD_KEY_MALFORMED
    );
}

/// The bytes a generic typed write stores for the infrastructure audit rows (the record's body under the value header
/// CP-019's `header_of` builds: the record's domain, family, schema and version, an all-zero owner) decode with
/// `records::infra_audit`'s raw decoders, so the membership release's reader and this path agree. DENY: the keys are
/// built only under a BudgetGrantAdmin scope.
#[test]
fn s419_t3_typed_infra_audit_rows_decode_with_the_raw_decoders() {
    let s = budget_scope(1);
    fn stored<R: Record>(key: &[u8], v: &R, revision: u64) -> Vec<u8> {
        let mut body = Vec::new();
        v.encode_body(&mut body).unwrap();
        let header = ValueHeader {
            domain: R::DOMAIN,
            family: R::FAMILY,
            protection: ValueProtection::None,
            schema_id: R::SCHEMA_ID,
            schema_version: R::SCHEMA_VERSION,
            flags: 0,
            owner_tenant: [0; 16],
            owner_namespace: [0; 16],
            record_revision: revision,
            required_caps: Vec::new(),
            ext: Vec::new(),
        };
        let (kh, _) = validate_key(key).unwrap();
        encode_value(&kh, &header, &body).unwrap()
    }
    let event = AdminAuditEvent::new(vec![0xA5; 40]).unwrap();
    let ek = InfraAuditEventKey {
        partition: 0,
        seq: 7,
    }
    .encode(&s)
    .unwrap();
    assert_eq!(
        ek,
        crate::records::infra_audit::infra_audit_event_key(0, 7).unwrap()
    );
    let bytes = stored(&ek, &InfraAuditEventRow(event.clone()), 3);
    assert!(decode_infra_audit_event(&ek, &bytes).unwrap() == (event, 3));
    let hk = InfraAuditHeadKey { partition: 0 }.encode(&s).unwrap();
    let bytes = stored(&hk, &InfraAuditHeadRow(AdminAuditHead { next_seq: 8 }), 4);
    let (head, rev) = decode_infra_audit_head(&hk, &bytes).unwrap();
    assert_eq!((head.next_seq, rev), (8, 4));
    // DENY
    violation(
        InfraAuditEventKey {
            partition: 0,
            seq: 7,
        }
        .encode(&object_io_scope()),
        "an event key under a namespace scope",
    );
    violation(
        InfraAuditHeadKey { partition: 0 }.encode(&object_io_scope()),
        "a head key under a namespace scope",
    );
    assert!(
        InfraAuditEventKey {
            partition: 0,
            seq: 0
        }
        .encode(&s)
        .is_err()
    );
}

/// The issue transaction's administrative reads: its tenant's 0x01, its own LimitsConfig document and its actor's
/// 0x04 homed in the tenant. DENY: another tenant's, a namespace's document, another principal, the system home.
#[test]
fn s419_t3_the_admin_reads_are_the_tenants_own() {
    let s = budget_scope(1);
    assert!(TenantRecordKey { tenant: tenant(1) }.encode(&s).is_ok());
    assert!(LimitsConfigKey::tenant(tenant(1)).encode(&s).is_ok());
    let own = PrincipalKey {
        home: Some(tenant(1)),
        principal: actor(),
    };
    assert!(own.encode(&s).is_ok());
    violation(
        TenantRecordKey { tenant: tenant(9) }.encode(&s),
        "another tenant's record",
    );
    violation(
        LimitsConfigKey::tenant(tenant(9)).encode(&s),
        "another tenant's document",
    );
    violation(
        LimitsConfigKey::namespace(ns(2)).encode(&s),
        "a namespace's document",
    );
    violation(
        PrincipalKey {
            home: Some(tenant(1)),
            principal: PrincipalId::from_bytes([0x5B; 16]).unwrap(),
        }
        .encode(&s),
        "another principal",
    );
    violation(
        PrincipalKey {
            home: None,
            principal: actor(),
        }
        .encode(&s),
        "the system home",
    );
}
