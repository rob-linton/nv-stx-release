//! (S4.2-B, WP-D3-02 task 5; SEAM-03 owner nv-stx5) A TENANT target's `LimitsAdmin` scope beyond its `0x09` document:
//! its role check's System reads (its actor's system-home Principal `0x04`, the System RoleBinding `0x06` rows), its own
//! actor's AdminIdempotency `0x0B` rows and the T2 append's `0x20`-`0x22` rows under its own tenant's header. Every
//! ALLOW is paired with the DENY a forged or widened key, another actor, another tenant, an overwrite or a namespace
//! target gets. Keys are written out from their layout where a forgery is the point (never derived from the gate).

use super::*;
use crate::admin_audit::{AdminAuditEventKey, AdminAuditHeadKey, admin_audit_batch_range};
use crate::authority::{
    AdminIdempotencyKey, AdminIdempotencyRecord, PrincipalKey, RoleBindingKey, ScopedRange,
};
use crate::key::{AdminScope, KeyBuf};
use crate::records::admin_audit::{AdminAuditBatch, AdminAuditEvent, AdminAuditHead};
use crate::records::cluster_session::PrincipalRecord;
use crate::records::idempotency::IdempotencyRecord;
use crate::records::role_binding::RoleBinding;
use nv_stx_types::id::{CommitId, PrincipalId, RoleBindingId};

const ACTOR: [u8; 16] = [0x5A; 16];
const OTHER: [u8; 16] = [0x5B; 16];
const FP: &str = "a1b2c3d401020304";

fn actor() -> PrincipalId {
    PrincipalId::from_bytes(ACTOR).unwrap()
}
fn commit() -> CommitId {
    CommitId::from_bytes([0xC2; 16]).unwrap()
}
fn tenant_target() -> MetadataScope {
    MetadataScope::for_test_limits_admin(tenant(), None, commit(), deadline(), Some(actor()))
}
fn namespace_target() -> MetadataScope {
    MetadataScope::for_test_limits_admin(tenant(), Some(ns(2)), commit(), deadline(), Some(actor()))
}
/// An administrative key of `family` under `admin`, with `tail` appended (a forgery's bytes, from the layout).
fn admin_key(admin: AdminScope, family: u8, tail: impl FnOnce(&mut KeyBuf)) -> Vec<u8> {
    let mut k = KeyBuf::administrative(admin, family).unwrap();
    tail(&mut k);
    k.finish().unwrap()
}
fn binding() -> RoleBindingId {
    RoleBindingId::from_bytes([0xB1; 16]).unwrap()
}
fn idem_rec() -> AdminIdempotencyRecord {
    AdminIdempotencyRecord(IdempotencyRecord::default())
}

/// ALLOW: the tenant target's own actor's AdminIdempotency `0x0B` (get, insert-if-absent), the T2 head (get,
/// compare-and-set), an event insert, the newest-batch range of its own partition, a System `0x06` row by its exact key
/// and the System `0x06` range, and its actor's system-home `0x04`. The key codec builds each under the tenant's own
/// header (or the System header for the role check), byte for byte as the layout says.
#[test]
fn s42b_a_tenant_target_reaches_its_role_check_idempotency_and_t2_rows() {
    let s = tenant_target();
    let mut g = ScopeGate::new(&s).unwrap();
    let idem = AdminIdempotencyKey {
        actor_id: ACTOR,
        idem_key: FP.into(),
    }
    .encode(&s)
    .unwrap();
    let want = admin_key(AdminScope::Tenant(*tenant().as_bytes()), 0x0B, |k| {
        k.id(&ACTOR).unwrap().esc(FP.as_bytes());
    });
    assert_eq!(idem, want);
    g.get::<AdminIdempotencyRecord>(&idem).unwrap();
    g.put(&idem, &idem_rec(), Some(None)).unwrap();

    let head = AdminAuditHeadKey { partition: 0 }.encode(&s).unwrap();
    assert_eq!(
        head,
        admin_key(AdminScope::Tenant(*tenant().as_bytes()), 0x21, |k| {
            k.u16(0);
        })
    );
    g.get::<AdminAuditHead>(&head).unwrap();
    g.put(&head, &AdminAuditHead { next_seq: 2 }, Some(None))
        .unwrap();
    g.put(&head, &AdminAuditHead { next_seq: 3 }, Some(Some(1)))
        .unwrap();
    let ev = AdminAuditEventKey {
        partition: 0,
        seq: 1,
    }
    .encode(&s)
    .unwrap();
    g.put(
        &ev,
        &AdminAuditEvent::new(vec![0x5E; 32]).unwrap(),
        Some(None),
    )
    .unwrap();
    g.scan_range::<AdminAuditBatch>(&admin_audit_batch_range(&s, 0).unwrap())
        .unwrap();

    let rb = RoleBindingKey { binding: binding() }.encode(&s).unwrap();
    assert_eq!(
        rb,
        admin_key(AdminScope::System, 0x06, |k| {
            k.id(binding().as_bytes()).unwrap();
        })
    );
    g.get::<RoleBinding>(&rb).unwrap();
    g.scan_of::<RoleBinding>().unwrap();
    let range = ScopedRange::<RoleBinding>::family().bounds(&s).unwrap();
    let system_06 = admin_key(AdminScope::System, 0x06, |_| {});
    assert_eq!(
        range.start, system_06,
        "the range starts at the System 0x06 header"
    );
    assert!(range.end.as_slice() <= crate::key::strinc(&system_06).unwrap().as_slice());
    // (merge with S4.19 T1 slice 5) the store's range read asks `scan_range`: the codec's bounds pass, a range past
    // the System 0x06 prefix, one before it and an empty one do not
    g.scan_range::<RoleBinding>(&range).unwrap();
    let mut past = crate::key::strinc(&system_06).unwrap();
    past.push(0);
    for (bad, what) in [
        (
            KeyRange {
                start: system_06.clone(),
                end: past,
            },
            "an end past the System 0x06 prefix",
        ),
        (
            KeyRange {
                start: system_06[..system_06.len() - 1].to_vec(),
                end: crate::key::strinc(&system_06).unwrap(),
            },
            "a start before the System 0x06 prefix",
        ),
        (
            KeyRange {
                start: system_06.clone(),
                end: system_06.clone(),
            },
            "an empty range",
        ),
    ] {
        scope_violation(g.scan_range::<RoleBinding>(&bad), what);
    }

    let sys_home = PrincipalKey {
        home: None,
        principal: actor(),
    }
    .encode(&s)
    .unwrap();
    assert_eq!(
        sys_home,
        admin_key(AdminScope::System, 0x04, |k| {
            k.id(&ACTOR).unwrap();
        })
    );
    g.get::<PrincipalRecord>(&sys_home).unwrap();
}

/// DENY under a tenant target: another actor's `0x0B` (the codec refuses it; its forged key is refused), an overwrite
/// of the own `0x0B` or of an event, a batch write, a plain head put, another tenant's or the system's T2 rows, a
/// tenant's own `0x06` row (the role check reads the System's only), a forged `0x06` key with trailing bytes, another
/// principal's system-home `0x04` (codec and forged key), and a delete of anything it may write.
#[test]
fn s42b_a_tenant_target_reaches_nothing_else_of_those_families() {
    let s = tenant_target();
    let mut g = ScopeGate::new(&s).unwrap();
    let t = AdminScope::Tenant(*tenant().as_bytes());
    let other_tenant = AdminScope::Tenant([0x77; 16]);

    scope_violation(
        AdminIdempotencyKey {
            actor_id: OTHER,
            idem_key: FP.into(),
        }
        .encode(&s)
        .map(drop),
        "another actor's 0x0B key",
    );
    let forged_idem = admin_key(t, 0x0B, |k| {
        k.id(&OTHER).unwrap().esc(FP.as_bytes());
    });
    scope_violation(
        g.get::<AdminIdempotencyRecord>(&forged_idem),
        "another actor's 0x0B row",
    );
    let other_tenant_idem = admin_key(other_tenant, 0x0B, |k| {
        k.id(&ACTOR).unwrap().esc(FP.as_bytes());
    });
    scope_violation(
        g.get::<AdminIdempotencyRecord>(&other_tenant_idem),
        "the actor's 0x0B under another tenant",
    );
    let own_idem = admin_key(t, 0x0B, |k| {
        k.id(&ACTOR).unwrap().esc(FP.as_bytes());
    });
    scope_violation(
        g.put(&own_idem, &idem_rec(), Some(Some(2))),
        "a 0x0B overwrite",
    );
    scope_violation(g.put(&own_idem, &idem_rec(), None), "a 0x0B plain put");
    scope_violation(
        g.delete::<AdminIdempotencyRecord>(&own_idem),
        "a 0x0B delete",
    );

    let ev = admin_key(t, 0x20, |k| {
        k.u16(0).u64(1);
    });
    let event = AdminAuditEvent::new(vec![0x5E; 32]).unwrap();
    scope_violation(g.put(&ev, &event, Some(Some(1))), "an event overwrite");
    let head = admin_key(t, 0x21, |k| {
        k.u16(0);
    });
    scope_violation(
        g.put(&head, &AdminAuditHead { next_seq: 2 }, None),
        "a plain head put",
    );
    let batch = admin_key(t, 0x22, |k| {
        k.u16(0).u64(1);
    });
    scope_violation(g.get::<AdminAuditBatch>(&batch), "a batch get");
    scope_violation(g.delete::<AdminAuditHead>(&head), "a head delete");
    for (admin, what) in [
        (other_tenant, "another tenant's"),
        (AdminScope::System, "the system's"),
    ] {
        let h = admin_key(admin, 0x21, |k| {
            k.u16(0);
        });
        scope_violation(g.get::<AdminAuditHead>(&h), what);
        let e = admin_key(admin, 0x20, |k| {
            k.u16(0).u64(1);
        });
        scope_violation(g.put(&e, &event, Some(None)), what);
    }
    let wide = admin_key(t, 0x21, |k| {
        k.u16(0).u8(0);
    });
    scope_violation(
        g.get::<AdminAuditHead>(&wide),
        "a head key with a trailing byte",
    );

    let tenant_06 = admin_key(t, 0x06, |k| {
        k.id(binding().as_bytes()).unwrap();
    });
    scope_violation(
        g.get::<RoleBinding>(&tenant_06),
        "the tenant's own 0x06 row",
    );
    let wide_06 = admin_key(AdminScope::System, 0x06, |k| {
        k.id(binding().as_bytes()).unwrap().u8(0);
    });
    scope_violation(
        g.get::<RoleBinding>(&wide_06),
        "a 0x06 key with a trailing byte",
    );
    let sys_06 = admin_key(AdminScope::System, 0x06, |k| {
        k.id(binding().as_bytes()).unwrap();
    });
    scope_violation(
        g.put(&sys_06, &RoleBinding::default(), Some(None)),
        "a 0x06 write",
    );

    scope_violation(
        PrincipalKey {
            home: None,
            principal: PrincipalId::from_bytes(OTHER).unwrap(),
        }
        .encode(&s)
        .map(drop),
        "another principal's system-home 0x04 key",
    );
    let other_sys = admin_key(AdminScope::System, 0x04, |k| {
        k.id(&OTHER).unwrap();
    });
    scope_violation(
        g.get::<PrincipalRecord>(&other_sys),
        "another principal's system-home 0x04 row",
    );
}

/// DENY under a NAMESPACE target, with the PRESERVE of its own reach: none of the tenant target's new keys builds or
/// passes (the AdminIdempotency `0x0B`, the T2 rows, the System `0x06` row and range, its actor's system-home `0x04`),
/// while its own namespace `0x0B` and its documents still do (the existing test holds the rest).
#[test]
fn s42b_a_namespace_target_reaches_none_of_the_tenant_targets_rows() {
    let s = namespace_target();
    let mut g = ScopeGate::new(&s).unwrap();
    let t = AdminScope::Tenant(*tenant().as_bytes());
    scope_violation(
        AdminIdempotencyKey {
            actor_id: ACTOR,
            idem_key: FP.into(),
        }
        .encode(&s)
        .map(drop),
        "an AdminIdempotency key under a namespace target",
    );
    let idem = admin_key(t, 0x0B, |k| {
        k.id(&ACTOR).unwrap().esc(FP.as_bytes());
    });
    scope_violation(
        g.get::<AdminIdempotencyRecord>(&idem),
        "an AdminIdempotency row under a namespace target",
    );
    scope_violation(
        g.put(&idem, &idem_rec(), Some(None)),
        "an AdminIdempotency insert under a namespace target",
    );
    scope_violation(
        AdminAuditHeadKey { partition: 0 }.encode(&s).map(drop),
        "a T2 head key under a namespace target",
    );
    scope_violation(
        admin_audit_batch_range(&s, 0).map(drop),
        "a T2 batch range under a namespace target",
    );
    let head = admin_key(t, 0x21, |k| {
        k.u16(0);
    });
    scope_violation(g.get::<AdminAuditHead>(&head), "a T2 head row");
    scope_violation(
        g.put(&head, &AdminAuditHead { next_seq: 2 }, Some(None)),
        "a T2 head put",
    );
    let ev = admin_key(t, 0x20, |k| {
        k.u16(0).u64(1);
    });
    scope_violation(
        g.put(
            &ev,
            &AdminAuditEvent::new(vec![0x5E; 32]).unwrap(),
            Some(None),
        ),
        "a T2 event insert",
    );
    let mut forged_range = admin_key(t, 0x22, |k| {
        k.u16(0);
    });
    let end = crate::key::strinc(&forged_range).unwrap();
    scope_violation(
        g.scan_range::<AdminAuditBatch>(&KeyRange {
            start: core::mem::take(&mut forged_range),
            end,
        }),
        "a T2 batch range read",
    );
    scope_violation(
        RoleBindingKey { binding: binding() }.encode(&s).map(drop),
        "a System 0x06 key under a namespace target",
    );
    scope_violation(
        ScopedRange::<RoleBinding>::family().bounds(&s).map(drop),
        "the System 0x06 range under a namespace target",
    );
    scope_violation(g.scan_of::<RoleBinding>(), "a 0x06 range read");
    let system_06 = admin_key(AdminScope::System, 0x06, |_| {});
    scope_violation(
        g.scan_range::<RoleBinding>(&KeyRange {
            start: system_06.clone(),
            end: crate::key::strinc(&system_06).unwrap(),
        }),
        "a bounded System 0x06 range read",
    );
    let sys_06 = admin_key(AdminScope::System, 0x06, |k| {
        k.id(binding().as_bytes()).unwrap();
    });
    scope_violation(g.get::<RoleBinding>(&sys_06), "a System 0x06 row");
    scope_violation(
        PrincipalKey {
            home: None,
            principal: actor(),
        }
        .encode(&s)
        .map(drop),
        "the actor's system-home 0x04 key under a namespace target",
    );
    let sys_home = admin_key(AdminScope::System, 0x04, |k| {
        k.id(&ACTOR).unwrap();
    });
    scope_violation(
        g.get::<PrincipalRecord>(&sys_home),
        "the actor's system-home 0x04 row under a namespace target",
    );
    // PRESERVE: the namespace target's own idempotency row and its document
    let own = crate::authority::IdempotencyRecordKey {
        actor_id: ACTOR,
        idem_key: FP.into(),
    }
    .encode(&s)
    .unwrap();
    g.get::<IdempotencyRecord>(&own).unwrap();
}

/// DENY: other purposes never build the tenant target's keys: an AdminAudit scope (the T2 append's own purpose) still
/// reaches no AdminIdempotency `0x0B` key, and an ObjectIo scope no System `0x06` or AdminIdempotency key.
#[test]
fn s42b_other_purposes_build_none_of_the_new_keys() {
    let audit = MetadataScope::for_test_admin_audit(Some(tenant()), commit(), deadline());
    scope_violation(
        AdminIdempotencyKey {
            actor_id: ACTOR,
            idem_key: FP.into(),
        }
        .encode(&audit)
        .map(drop),
        "an AdminIdempotency key under AdminAudit",
    );
    let io = scope(ScopePurpose::ObjectIo, 2);
    scope_violation(
        AdminIdempotencyKey {
            actor_id: ACTOR,
            idem_key: FP.into(),
        }
        .encode(&io)
        .map(drop),
        "an AdminIdempotency key under ObjectIo",
    );
    scope_violation(
        RoleBindingKey { binding: binding() }.encode(&io).map(drop),
        "a System 0x06 key under ObjectIo",
    );
    // a tenant target with no actor reaches no 0x0B row and no system-home 0x04
    let anon = MetadataScope::for_test_limits_admin(tenant(), None, commit(), deadline(), None);
    scope_violation(
        AdminIdempotencyKey {
            actor_id: ACTOR,
            idem_key: FP.into(),
        }
        .encode(&anon)
        .map(drop),
        "an AdminIdempotency key with no actor",
    );
    let g = ScopeGate::new(&anon).unwrap();
    let sys_home = admin_key(AdminScope::System, 0x04, |k| {
        k.id(&ACTOR).unwrap();
    });
    scope_violation(
        g.get::<PrincipalRecord>(&sys_home),
        "a system-home 0x04 with no actor",
    );
}
