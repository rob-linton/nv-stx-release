//! (S3.6 slice 1a, EN-D2-07) The `TenantCreate` scope (purpose 51): its actor's system-home `0x04` and the System `0x06`
//! rows for the decision, the new tenant's `0x01` and root `0x04` under that tenant, the system TenantNameIndex `0x02`,
//! its actor's System AdminIdempotency `0x0B` and the System T2 append. Every ALLOW is paired with the DENY a forged or
//! widened key, another tenant or principal, an overwrite or another purpose gets. Keys are written out from their
//! layout where a forgery is the point (never derived from the gate).

use super::*;
use crate::admin_audit::{
    AdminAuditEventKey, AdminAuditHeadKey, admin_audit_batch_range, created_tenant,
};
use crate::authority::{
    AdminIdempotencyKey, AdminIdempotencyRecord, FAMILY_TENANT_NAME_INDEX, FAMILY_TENANT_RECORD,
    PrincipalKey, RoleBindingKey, ScopedRange, TenantNameIndexKey, TenantRecordKey,
};
use crate::key::{AdminScope, KeyBuf};
use crate::records::admin_audit::{AdminAuditBatch, AdminAuditEvent, AdminAuditHead};
use crate::records::cluster_session::PrincipalRecord;
use crate::records::idempotency::IdempotencyRecord;
use crate::records::role_binding::RoleBinding;
use crate::records::tenant_name_index::TenantNameIndex;
use crate::records::tenant_record::TenantRecord;
use nv_stx_types::id::{CommitId, PrincipalId, RoleBindingId};
use nv_stx_types::name::TenantName;

const ACTOR: [u8; 16] = [0x5A; 16];
const ROOT: [u8; 16] = [0x62; 16];
const NEW: [u8; 16] = [0x61; 16];
const OTHER: [u8; 16] = [0x5B; 16];
const FP: &str = "a1b2c3d401020304";

fn pid(b: [u8; 16]) -> PrincipalId {
    PrincipalId::from_bytes(b).unwrap()
}
fn new_tenant() -> TenantId {
    TenantId::from_bytes(NEW).unwrap()
}
/// The scope storage's kernel grant yields: the new tenant `NEW`, its root `ROOT`, the actor `ACTOR`.
pub(super) fn create_scope() -> MetadataScope {
    MetadataScope::for_test_tenant_create(
        new_tenant(),
        pid(ROOT),
        pid(ACTOR),
        CommitId::from_bytes([0xC3; 16]).unwrap(),
        deadline(),
    )
}
fn admin_key(admin: AdminScope, family: u8, tail: impl FnOnce(&mut KeyBuf)) -> Vec<u8> {
    let mut k = KeyBuf::administrative(admin, family).unwrap();
    tail(&mut k);
    k.finish().unwrap()
}
fn name_key(name: &str) -> Vec<u8> {
    admin_key(AdminScope::System, FAMILY_TENANT_NAME_INDEX, |k| {
        k.esc(name.as_bytes());
    })
}

/// ALLOW: the actor's system-home `0x04`; a System `0x06` row by its exact key and the System `0x06` range; the new
/// tenant's `0x01` (get, insert) and its root's `0x04` under it (get, insert); the system name row (get, insert); the
/// actor's System `0x0B` (get, insert); the system's T2 head (get, compare-and-set), an event insert and the
/// newest-batch range; each key built byte for byte as the layout says.
#[test]
fn s36_the_tenant_create_reaches_its_rows() {
    let s = create_scope();
    assert_eq!(created_tenant(&s), Some(new_tenant()));
    let mut g = ScopeGate::new(&s).unwrap();
    let actor = PrincipalKey {
        home: None,
        principal: pid(ACTOR),
    }
    .encode(&s)
    .unwrap();
    assert_eq!(
        actor,
        admin_key(AdminScope::System, FAMILY_PRINCIPAL, |b| {
            b.id(&ACTOR).unwrap();
        })
    );
    g.get::<PrincipalRecord>(&actor).unwrap();
    let rb = RoleBindingKey {
        binding: RoleBindingId::from_bytes([0xB1; 16]).unwrap(),
    }
    .encode(&s)
    .unwrap();
    g.get::<RoleBinding>(&rb).unwrap();
    g.scan_of::<RoleBinding>().unwrap();
    ScopedRange::<RoleBinding>::family().bounds(&s).unwrap();

    let t = TenantRecordKey {
        tenant: new_tenant(),
    }
    .encode(&s)
    .unwrap();
    assert_eq!(
        t,
        admin_key(AdminScope::Tenant(NEW), FAMILY_TENANT_RECORD, |_| {})
    );
    g.get::<TenantRecord>(&t).unwrap();
    g.put(&t, &TenantRecord::default(), Some(None)).unwrap();
    let root = PrincipalKey {
        home: Some(new_tenant()),
        principal: pid(ROOT),
    }
    .encode(&s)
    .unwrap();
    assert_eq!(
        root,
        admin_key(AdminScope::Tenant(NEW), FAMILY_PRINCIPAL, |b| {
            b.id(&ROOT).unwrap();
        })
    );
    g.get::<PrincipalRecord>(&root).unwrap();
    g.put(&root, &PrincipalRecord::default(), Some(None))
        .unwrap();
    let n = TenantNameIndexKey {
        name: TenantName::parse("acme").unwrap(),
    }
    .encode(&s)
    .unwrap();
    assert_eq!(n, name_key("acme"));
    g.get::<TenantNameIndex>(&n).unwrap();
    g.put(&n, &TenantNameIndex::default(), Some(None)).unwrap();

    let idem = AdminIdempotencyKey {
        actor_id: ACTOR,
        idem_key: FP.into(),
    }
    .encode(&s)
    .unwrap();
    assert_eq!(
        idem,
        admin_key(AdminScope::System, 0x0B, |k| {
            k.id(&ACTOR).unwrap().esc(FP.as_bytes());
        })
    );
    g.get::<AdminIdempotencyRecord>(&idem).unwrap();
    g.put(
        &idem,
        &AdminIdempotencyRecord(IdempotencyRecord::default()),
        Some(None),
    )
    .unwrap();

    let head = AdminAuditHeadKey { partition: 0 }.encode(&s).unwrap();
    assert_eq!(
        head,
        admin_key(AdminScope::System, 0x21, |k| {
            k.u16(0);
        })
    );
    g.get::<AdminAuditHead>(&head).unwrap();
    g.put(&head, &AdminAuditHead { next_seq: 3 }, Some(Some(1)))
        .unwrap();
    let ev = AdminAuditEventKey {
        partition: 0,
        seq: 1,
    }
    .encode(&s)
    .unwrap();
    g.put(&ev, &AdminAuditEvent::new(vec![1]).unwrap(), Some(None))
        .unwrap();
    let r = admin_audit_batch_range(&s, 0).unwrap();
    g.scan_range::<AdminAuditBatch>(&r).unwrap();
}

/// DENY on the same scope: another tenant's `0x01` (codec and forged), another principal's `0x04` at either home, the
/// actor's `0x04` under the new tenant, the root's at the system home, a tenant-header name row, another actor's `0x0B`,
/// the new tenant's own T2 head, a System `0x06` insert, an overwrite or plain put of each inserted row, a plain head
/// put, a delete of each, other families and the unchecked operations and marker.
#[test]
fn s36_the_tenant_create_refuses_every_other_key_and_write() {
    let s = create_scope();
    let mut g = ScopeGate::new(&s).unwrap();
    // another tenant: the codec refuses it; a forged key is refused by the gate
    let other_tenant = TenantId::from_bytes([0x71; 16]).unwrap();
    scope_violation(
        TenantRecordKey {
            tenant: other_tenant,
        }
        .encode(&s)
        .map(|_| ()),
        "another tenant's 0x01 (codec)",
    );
    let forged = admin_key(AdminScope::Tenant([0x71; 16]), FAMILY_TENANT_RECORD, |_| {});
    scope_violation(g.get::<TenantRecord>(&forged), "another tenant's 0x01");
    scope_violation(
        g.put(&forged, &TenantRecord::default(), Some(None)),
        "another tenant's 0x01 insert",
    );
    // principals other than the actor at the system home and the root under the new tenant
    for (admin, who, what) in [
        (AdminScope::System, OTHER, "another system principal"),
        (AdminScope::System, ROOT, "the root at the system home"),
        (
            AdminScope::Tenant(NEW),
            ACTOR,
            "the actor under the new tenant",
        ),
        (
            AdminScope::Tenant(NEW),
            OTHER,
            "another principal of the new tenant",
        ),
        (
            AdminScope::Tenant([0x71; 16]),
            ROOT,
            "the root under another tenant",
        ),
    ] {
        let k = admin_key(admin, FAMILY_PRINCIPAL, |b| {
            b.id(&who).unwrap();
        });
        scope_violation(g.get::<PrincipalRecord>(&k), what);
        scope_violation(g.put(&k, &PrincipalRecord::default(), Some(None)), what);
    }
    scope_violation(
        PrincipalKey {
            home: Some(other_tenant),
            principal: pid(ROOT),
        }
        .encode(&s)
        .map(|_| ()),
        "the root under another tenant (codec)",
    );
    // a name row under a tenant header
    let tenant_name = admin_key(AdminScope::Tenant(NEW), FAMILY_TENANT_NAME_INDEX, |k| {
        k.esc(b"acme");
    });
    scope_violation(
        g.get::<TenantNameIndex>(&tenant_name),
        "a tenant-header name row",
    );
    let other_idem = admin_key(AdminScope::System, 0x0B, |k| {
        k.id(&OTHER).unwrap().esc(FP.as_bytes());
    });
    scope_violation(
        g.get::<AdminIdempotencyRecord>(&other_idem),
        "another actor's 0x0B",
    );
    let tenant_idem = admin_key(AdminScope::Tenant(NEW), 0x0B, |k| {
        k.id(&ACTOR).unwrap().esc(FP.as_bytes());
    });
    scope_violation(
        g.get::<AdminIdempotencyRecord>(&tenant_idem),
        "the actor's 0x0B under the new tenant",
    );
    let tenant_head = admin_key(AdminScope::Tenant(NEW), 0x21, |k| {
        k.u16(0);
    });
    scope_violation(
        g.get::<AdminAuditHead>(&tenant_head),
        "the new tenant's T2 head",
    );
    // the System 0x06 rows are read only
    let rb = RoleBindingKey {
        binding: RoleBindingId::from_bytes([0xB1; 16]).unwrap(),
    }
    .encode(&s)
    .unwrap();
    scope_violation(
        g.put(&rb, &RoleBinding::default(), Some(None)),
        "a System 0x06 insert",
    );
    // overwrites, plain puts and deletes
    let t = TenantRecordKey {
        tenant: new_tenant(),
    }
    .encode(&s)
    .unwrap();
    scope_violation(
        g.put(&t, &TenantRecord::default(), Some(Some(1))),
        "a tenant overwrite",
    );
    scope_violation(g.put(&t, &TenantRecord::default(), None), "a tenant put");
    scope_violation(g.delete::<TenantRecord>(&t), "a tenant delete");
    let n = name_key("acme");
    scope_violation(
        g.put(&n, &TenantNameIndex::default(), Some(Some(1))),
        "a name overwrite",
    );
    scope_violation(g.delete::<TenantNameIndex>(&n), "a name delete");
    let head = AdminAuditHeadKey { partition: 0 }.encode(&s).unwrap();
    scope_violation(
        g.put(&head, &AdminAuditHead { next_seq: 2 }, None),
        "a plain head put",
    );
    scope_violation(g.unchecked(), "unchecked operations");
    scope_violation(g.marker(&standalone()), "commit marker");
    // other families and domains
    for family in [FAMILY_LIMITS_CONFIG, FAMILY_SESSION, 0x2C] {
        for op in OPS {
            assert!(!family_admitted(
                ScopePurpose::TenantCreate,
                DomainClass::Administrative,
                family,
                op
            ));
        }
    }
    for op in OPS {
        assert!(!family_admitted(
            ScopePurpose::TenantCreate,
            DomainClass::Namespace,
            0x10,
            op
        ));
    }
}

/// DENY: a TenantCreate purpose without its exact shape (no actor, no root, no commit, or a namespace) creates no
/// tenant: `created_tenant` is `None`, the tenant keys do not encode, and its gate reaches nothing. And no other
/// restricting purpose's gate reaches the new tenant's `0x01` or the system name row. PRESERVE: the exact scope does.
#[test]
fn s36_only_the_exact_tenant_create_scope_reaches_a_new_tenant() {
    let own = create_scope();
    let t = TenantRecordKey {
        tenant: new_tenant(),
    }
    .encode(&own)
    .unwrap();
    let n = name_key("acme");
    // a shapeless purpose-51 scope (a namespace grant scope of the purpose)
    let shapeless = MetadataScope::for_grant_test(
        new_tenant(),
        ns(2),
        ScopePurpose::TenantCreate,
        None,
        deadline(),
    );
    assert_eq!(created_tenant(&shapeless), None);
    scope_violation(
        TenantNameIndexKey {
            name: TenantName::parse("acme").unwrap(),
        }
        .encode(&shapeless)
        .map(|_| ()),
        "a shapeless scope's name key",
    );
    let g = ScopeGate::new(&shapeless).unwrap();
    scope_violation(g.get::<TenantRecord>(&t), "a shapeless scope's 0x01");
    scope_violation(g.get::<TenantNameIndex>(&n), "a shapeless scope's name row");
    for p in EVERY_PURPOSE {
        if p == ScopePurpose::TenantCreate || !restricts(p) {
            continue;
        }
        let s = scope(p, 2);
        let what = format!("{p:?}");
        let g = ScopeGate::new(&s).unwrap();
        // (S4.19 T1 slice 5, purpose 44) the system inventory read reaches any tenant's 0x01 by its exact key, by design
        // (its own gate tests pin that shape); it still reaches no name row by point get
        if p == ScopePurpose::SystemInventoryRead {
            g.get::<TenantRecord>(&t).unwrap();
        } else {
            scope_violation(g.get::<TenantRecord>(&t), &what);
        }
        scope_violation(g.get::<TenantNameIndex>(&n), &what);
    }
    let g = ScopeGate::new(&own).unwrap();
    g.get::<TenantRecord>(&t).unwrap();
    g.get::<TenantNameIndex>(&n).unwrap();
}
