//! (S4.2-C; nv-stx7's SEAM-14 owner ruling of 18 November 2026, with the SEAM-03 owner's approval) The
//! `SystemRoleBindingAdmin` scope (purpose 38): the System grant's rows under the System header. Every ALLOW is paired
//! with the DENY a forged or widened key, another principal, a tenant's row, an overwrite or another purpose gets. Keys
//! are written out from their layout where a forgery is the point (never derived from the gate).

use super::*;
use crate::admin_audit::{AdminAuditEventKey, AdminAuditHeadKey, admin_audit_batch_range};
use crate::authority::{
    AdminIdempotencyKey, AdminIdempotencyRecord, FAMILY_SYSTEM_FIRST_GRANT, PrincipalKey,
    RoleBindingKey, ScopedRange, SystemFirstGrantKey,
};
use crate::key::{AdminScope, KeyBuf};
use crate::records::admin_audit::{AdminAuditBatch, AdminAuditEvent, AdminAuditHead};
use crate::records::cluster_session::PrincipalRecord;
use crate::records::idempotency::IdempotencyRecord;
use crate::records::role_binding::RoleBinding;
use crate::records::system_first_grant::SystemFirstGrant;
use nv_stx_types::id::{CommitId, PrincipalId, RoleBindingId};

const ACTOR: [u8; 16] = [0x5A; 16];
const SUBJECT: [u8; 16] = [0x5C; 16];
const OTHER: [u8; 16] = [0x5B; 16];
const FP: &str = "a1b2c3d401020304";

fn pid(b: [u8; 16]) -> PrincipalId {
    PrincipalId::from_bytes(b).unwrap()
}
fn grant_scope() -> MetadataScope {
    MetadataScope::for_test_system_role_binding_admin(
        pid(SUBJECT),
        pid(ACTOR),
        CommitId::from_bytes([0xC2; 16]).unwrap(),
        deadline(),
    )
}
fn admin_key(admin: AdminScope, family: u8, tail: impl FnOnce(&mut KeyBuf)) -> Vec<u8> {
    let mut k = KeyBuf::administrative(admin, family).unwrap();
    tail(&mut k);
    k.finish().unwrap()
}
fn marker() -> SystemFirstGrant {
    SystemFirstGrant {
        binding_id: vec![0xB1; 16],
        principal_id: SUBJECT.to_vec(),
        granted_by: ACTOR.to_vec(),
        commit_id: vec![0xC2; 16],
    }
}

/// ALLOW: the actor's and the subject's system-home `0x04`, a System `0x06` row by its exact key and the System `0x06`
/// range, a binding insert, the marker (`01 20 00 2C`, get and insert), the actor's System AdminIdempotency `0x0B`, the
/// system's T2 head (get, compare-and-set), an event insert and the newest-batch range, each built under the System
/// header byte for byte as the layout says.
#[test]
fn s42c_the_system_grant_reaches_its_rows_under_the_system_header() {
    let s = grant_scope();
    let mut g = ScopeGate::new(&s).unwrap();
    for who in [ACTOR, SUBJECT] {
        let k = PrincipalKey {
            home: None,
            principal: pid(who),
        }
        .encode(&s)
        .unwrap();
        assert_eq!(
            k,
            admin_key(AdminScope::System, FAMILY_PRINCIPAL, |b| {
                b.id(&who).unwrap();
            })
        );
        g.get::<PrincipalRecord>(&k).unwrap();
    }
    let rb = RoleBindingKey {
        binding: RoleBindingId::from_bytes([0xB1; 16]).unwrap(),
    }
    .encode(&s)
    .unwrap();
    g.get::<RoleBinding>(&rb).unwrap();
    g.scan_of::<RoleBinding>().unwrap();
    ScopedRange::<RoleBinding>::family().bounds(&s).unwrap();
    g.put(&rb, &RoleBinding::default(), Some(None)).unwrap();

    let m = SystemFirstGrantKey.encode(&s).unwrap();
    assert_eq!(m, [0x01, 0x20, 0x00, FAMILY_SYSTEM_FIRST_GRANT]);
    g.get::<SystemFirstGrant>(&m).unwrap();
    g.put(&m, &marker(), Some(None)).unwrap();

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

/// DENY on the same scope: another principal's `0x04` (system home), the actor's or subject's `0x04` under a tenant
/// home, a tenant's `0x06` row or marker-shaped key, another actor's `0x0B`, a tenant's T2 head, an overwrite of a
/// binding, of the marker and of the `0x0B` record, a plain put of the head, a delete of each, the namespace and
/// LimitsConfig families, and the unchecked operations.
#[test]
fn s42c_the_system_grant_refuses_every_other_key_and_write() {
    let s = grant_scope();
    let mut g = ScopeGate::new(&s).unwrap();
    // the key codec refuses another principal outright; a forged key is refused by the gate
    scope_violation(
        PrincipalKey {
            home: None,
            principal: pid(OTHER),
        }
        .encode(&s)
        .map(|_| ()),
        "another principal's 0x04 (codec)",
    );
    let other = admin_key(AdminScope::System, FAMILY_PRINCIPAL, |b| {
        b.id(&OTHER).unwrap();
    });
    scope_violation(g.get::<PrincipalRecord>(&other), "another principal's 0x04");
    let tenant_home = admin_key(
        AdminScope::Tenant(*tenant().as_bytes()),
        FAMILY_PRINCIPAL,
        |b| {
            b.id(&SUBJECT).unwrap();
        },
    );
    scope_violation(
        g.get::<PrincipalRecord>(&tenant_home),
        "the subject's 0x04 under a tenant home",
    );
    let tenant_rb = admin_key(
        AdminScope::Tenant(*tenant().as_bytes()),
        FAMILY_ROLE_BINDING,
        |b| {
            b.id(&[0xB1; 16]).unwrap();
        },
    );
    scope_violation(g.get::<RoleBinding>(&tenant_rb), "a tenant's 0x06");
    scope_violation(
        g.put(&tenant_rb, &RoleBinding::default(), Some(None)),
        "a tenant's 0x06 insert",
    );
    let tenant_marker = admin_key(
        AdminScope::Tenant(*tenant().as_bytes()),
        FAMILY_SYSTEM_FIRST_GRANT,
        |_| {},
    );
    scope_violation(
        g.get::<SystemFirstGrant>(&tenant_marker),
        "a tenant-header marker",
    );
    let other_idem = admin_key(AdminScope::System, 0x0B, |k| {
        k.id(&OTHER).unwrap().esc(FP.as_bytes());
    });
    scope_violation(
        g.get::<AdminIdempotencyRecord>(&other_idem),
        "another actor's 0x0B",
    );
    let tenant_head = admin_key(AdminScope::Tenant(*tenant().as_bytes()), 0x21, |k| {
        k.u16(0);
    });
    scope_violation(g.get::<AdminAuditHead>(&tenant_head), "a tenant's T2 head");
    // overwrites, plain puts and deletes
    let rb = RoleBindingKey {
        binding: RoleBindingId::from_bytes([0xB1; 16]).unwrap(),
    }
    .encode(&s)
    .unwrap();
    scope_violation(
        g.put(&rb, &RoleBinding::default(), Some(Some(1))),
        "a binding overwrite",
    );
    scope_violation(g.put(&rb, &RoleBinding::default(), None), "a binding put");
    scope_violation(g.delete::<RoleBinding>(&rb), "a binding delete");
    let m = SystemFirstGrantKey.encode(&s).unwrap();
    scope_violation(g.put(&m, &marker(), Some(Some(1))), "a marker overwrite");
    scope_violation(g.delete::<SystemFirstGrant>(&m), "a marker delete");
    let head = AdminAuditHeadKey { partition: 0 }.encode(&s).unwrap();
    scope_violation(
        g.put(&head, &AdminAuditHead { next_seq: 2 }, None),
        "a plain head put",
    );
    scope_violation(g.unchecked(), "unchecked operations");
    // other families
    for family in [FAMILY_LIMITS_CONFIG, FAMILY_TENANT_RECORD, FAMILY_SESSION] {
        assert!(!family_admitted(
            ScopePurpose::SystemRoleBindingAdmin,
            DomainClass::Administrative,
            family,
            FamilyOp::Get
        ));
    }
    for op in OPS {
        assert!(!family_admitted(
            ScopePurpose::SystemRoleBindingAdmin,
            DomainClass::Namespace,
            0x10,
            op
        ));
    }
}

/// DENY: no scope of another purpose builds the marker key, and every other restricting purpose's gate refuses the
/// System grant's exact marker key; a RoleBindingRead scope (read only) never inserts a System binding. PRESERVE: the
/// System grant's own scope builds and reaches both.
#[test]
fn s42c_only_the_system_grant_scope_reaches_the_marker_and_inserts_a_system_binding() {
    let own = grant_scope();
    let marker_key = SystemFirstGrantKey.encode(&own).unwrap();
    for p in EVERY_PURPOSE {
        if p == ScopePurpose::SystemRoleBindingAdmin {
            continue;
        }
        let s = scope(p, 2);
        let what = format!("{p:?}");
        scope_violation(SystemFirstGrantKey.encode(&s).map(|_| ()), &what);
        if restricts(p) {
            scope_violation(
                ScopeGate::new(&s)
                    .unwrap()
                    .get::<SystemFirstGrant>(&marker_key),
                &what,
            );
        }
    }
    let read = scope(ScopePurpose::RoleBindingRead, 2);
    let rb = RoleBindingKey {
        binding: RoleBindingId::from_bytes([0xB1; 16]).unwrap(),
    }
    .encode(&read)
    .unwrap();
    scope_violation(
        ScopeGate::new(&read)
            .unwrap()
            .put(&rb, &RoleBinding::default(), Some(None)),
        "RoleBindingRead inserting a System binding",
    );
    ScopeGate::new(&own)
        .unwrap()
        .put(&rb, &RoleBinding::default(), Some(None))
        .unwrap();
}
