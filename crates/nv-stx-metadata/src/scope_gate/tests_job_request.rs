//! S3.9 slice 5 (nv-stx5's SEAM-03 option (a) and nv-stx7's SEAM-14 condition 2 of 18 November 2026): the
//! `JobRequestAdmin` scope (purpose 43) and the `job.requested` producer rule. One deny and one allow per rule: its
//! actor's 0x0B rows only, inserted; outbox partition 0 only, events inserted and the head moved by compare-and-set;
//! nothing administrative; its events are `audit.required` or `job.requested`; and every other purpose, restricted or
//! not, is refused a `job.requested` event while its other classes are unchanged.

use super::*;
use crate::authority::IdempotencyRecordKey;
use crate::records::cluster_session::PrincipalRecord;
use crate::records::idempotency::IdempotencyRecord;
use crate::records::outbox::event_type;
use nv_stx_types::id::{CommitId, PrincipalId};

fn actor() -> PrincipalId {
    PrincipalId::from_bytes([0x5A; 16]).unwrap()
}
fn job_scope(n: u8) -> MetadataScope {
    MetadataScope::for_test_job_request_admin(
        tenant(),
        ns(n),
        CommitId::from_bytes([0x77; 16]).unwrap(),
        deadline(),
        actor(),
    )
}
fn idem(a: u8, s: &MetadataScope) -> Vec<u8> {
    IdempotencyRecordKey {
        actor_id: [a; 16],
        idem_key: "a1b2c3d401020304".into(),
    }
    .encode(s)
    .unwrap()
}
fn event_key(s: &MetadataScope, p: u16) -> Vec<u8> {
    OutboxEventKey {
        partition: p,
        commit_order: 1,
        event: OutboxEventId::from_bytes([0xE1; 16]).unwrap(),
    }
    .encode(s)
    .unwrap()
}
/// A well-formed event of `class` (the gate reads the class through the record's own codec).
fn event_of(class: EventClass) -> OutboxEvent {
    OutboxEvent {
        id: vec![0xE1; 16],
        r#type: event_type(class),
        time_ns: 1,
        partition: 0,
        commit_order: 1,
        commit_id: vec![0x77; 16],
        policy_generation: 1,
        ..OutboxEvent::default()
    }
}

#[test]
fn s39_5_job_request_admin_inserts_only_its_own_idempotency_record_and_partition_0() {
    let s = job_scope(2);
    let mut g = ScopeGate::new(&s).unwrap();
    let rec = IdempotencyRecord::default();
    let head = |p: u16| OutboxPartitionHeadKey { partition: p }.encode(&s).unwrap();
    let h = OutboxPartitionHead::default();
    // ALLOW: its own actor's 0x0B, read and inserted; partition 0's head read and moved by compare-and-set; one
    // job.requested and one audit.required event inserted there
    g.get::<IdempotencyRecord>(&idem(0x5A, &s)).unwrap();
    g.put::<IdempotencyRecord>(&idem(0x5A, &s), &rec, Some(None))
        .unwrap();
    g.get::<OutboxPartitionHead>(&head(0)).unwrap();
    g.put::<OutboxPartitionHead>(&head(0), &h, Some(Some(4)))
        .unwrap();
    for class in [EventClass::JobRequested, EventClass::AuditRequired] {
        g.put::<OutboxEvent>(&event_key(&s, 0), &event_of(class), Some(None))
            .unwrap();
    }
    // DENY: another actor's 0x0B; an overwrite; a delete; another namespace's row
    scope_violation(
        g.get::<IdempotencyRecord>(&idem(0x5B, &s)),
        "another actor's 0x0B",
    );
    scope_violation(
        g.put::<IdempotencyRecord>(&idem(0x5A, &s), &rec, Some(Some(3))),
        "0x0B overwrite",
    );
    scope_violation(
        g.delete::<IdempotencyRecord>(&idem(0x5A, &s)),
        "0x0B delete",
    );
    scope_violation(
        g.get::<IdempotencyRecord>(&idem(0x5A, &job_scope(3))),
        "another namespace's 0x0B",
    );
    // DENY: a plain head put; another partition; an event overwrite or read; a cursor
    scope_violation(
        g.put::<OutboxPartitionHead>(&head(0), &h, None),
        "plain head put",
    );
    scope_violation(
        g.put::<OutboxEvent>(
            &event_key(&s, 5),
            &event_of(EventClass::JobRequested),
            Some(None),
        ),
        "partition 5 event",
    );
    scope_violation(
        g.put::<OutboxEvent>(
            &event_key(&s, 0),
            &event_of(EventClass::JobRequested),
            Some(Some(1)),
        ),
        "event overwrite",
    );
    scope_violation(g.get::<OutboxEvent>(&event_key(&s, 0)), "event read");
    // DENY: no administrative row but the owner check's two exact ones (5b review HIGH, nv-stx5's ruling of 19
    // November 2026: its own tenant's 0x01 and actor's 0x04, pinned; their ALLOW is
    // `s39_5b_job_request_admin_reads_its_own_role_bindings_and_owner_rows_only`), no marker
    if let Ok(k) = (crate::authority::TenantRecordKey {
        tenant: nv_stx_types::id::TenantId::from_bytes([2; 16]).unwrap(),
    })
    .encode(&s)
    {
        scope_violation(
            g.get::<crate::records::tenant_record::TenantRecord>(&k),
            "another tenant's TenantRecord 0x01",
        );
    }
    let p = crate::authority::PrincipalKey {
        home: Some(tenant()),
        principal: PrincipalId::from_bytes([0x5B; 16]).unwrap(),
    };
    if let Ok(k) = p.encode(&s) {
        scope_violation(g.get::<PrincipalRecord>(&k), "another principal's 0x04");
    }
    scope_violation(g.marker(&standalone()), "commit marker");
    scope_violation(g.unchecked(), "lock ahead / guard / fenced read");
}

#[test]
fn s39_5_job_request_admin_appends_only_its_audit_row_and_job_requested() {
    let s = job_scope(2);
    let mut g = ScopeGate::new(&s).unwrap();
    // DENY: every other registered class, and an event whose type is not a class at all
    for class in EventClass::ALL.iter() {
        if matches!(class, EventClass::JobRequested | EventClass::AuditRequired) {
            continue;
        }
        scope_violation(
            g.put::<OutboxEvent>(&event_key(&s, 0), &event_of(*class), Some(None)),
            class.as_str(),
        );
    }
    scope_violation(
        g.put::<OutboxEvent>(&event_key(&s, 0), &OutboxEvent::default(), Some(None)),
        "an event with no class",
    );
    // ALLOW: the two it writes
    g.put::<OutboxEvent>(
        &event_key(&s, 0),
        &event_of(EventClass::JobRequested),
        Some(None),
    )
    .unwrap();
}

/// nv-stx7's condition 2: OutboxEvent has no producer field, so no purpose but 43 may append a `job.requested` event,
/// restricted (the namespace-admin and LB meter scopes) or not (ObjectIo, Management, Restore, Export and every other
/// pre-existing purpose). PRESERVE: the same purposes still append their own classes.
#[test]
fn s39_5_no_purpose_but_job_request_admin_appends_job_requested() {
    let mut refused = 0usize;
    for p in EVERY_PURPOSE {
        if p == ScopePurpose::JobRequestAdmin {
            continue;
        }
        let s = scope(p, 2);
        let Ok(mut g) = ScopeGate::new(&s) else {
            continue;
        };
        let Ok(key) = OutboxEventKey {
            partition: 0,
            commit_order: 1,
            event: OutboxEventId::from_bytes([0xE1; 16]).unwrap(),
        }
        .encode(&s) else {
            continue;
        };
        scope_violation(
            g.put::<OutboxEvent>(&key, &event_of(EventClass::JobRequested), Some(None)),
            &format!("{p:?} job.requested"),
        );
        refused += 1;
        // PRESERVE: a purpose that could append an audit row before still can
        if !restricts(p) {
            g.put::<OutboxEvent>(&key, &event_of(EventClass::AuditRequired), Some(None))
                .unwrap_or_else(|e| panic!("{p:?} audit.required: {e:?}"));
            g.put::<OutboxEvent>(&key, &event_of(EventClass::ObjectCommitted), Some(None))
                .unwrap_or_else(|e| panic!("{p:?} object.committed: {e:?}"));
        }
    }
    // ObjectIo, the PUT's purpose, is among them: the one that writes object.committed
    assert!(refused > 10, "{refused}");
    let s = scope(ScopePurpose::ObjectIo, 2);
    let mut g = ScopeGate::new(&s).unwrap();
    let key = event_key(&s, 3);
    scope_violation(
        g.put::<OutboxEvent>(&key, &event_of(EventClass::JobRequested), None),
        "ObjectIo plain put of job.requested",
    );
}

/// The route's 403 (no `job.requested` binding with a covering grant) is decided in the write's own transaction. ALLOW:
/// its own namespace's PluginBinding `0x80` head and rows (point get, range read) and a DestinationGrant `0x44` row
/// (point get). DENY: another namespace's; any write or delete of either; a range read of `0x44`.
#[test]
fn s39_5_job_request_admin_reads_its_own_bindings_and_grants_only() {
    use crate::authority::{DestinationGrantKey, PluginBindingKey};
    use crate::records::destination_grant::DestinationGrant;
    use crate::records::plugin_binding::{BindingSetHead, PluginBinding};
    use nv_stx_types::id::{BindingId, BucketId, DestinationGrantId};
    let s = job_scope(2);
    let mut g = ScopeGate::new(&s).unwrap();
    let bucket = BucketId::from_bytes([0xB0; 16]).unwrap();
    let head = |s: &MetadataScope| PluginBindingKey::head(bucket).encode(s).unwrap();
    let row = |s: &MetadataScope| {
        PluginBindingKey::binding(bucket, BindingId::from_bytes([0xB1; 16]).unwrap(), 1)
            .unwrap()
            .encode(s)
            .unwrap()
    };
    let grant = |s: &MetadataScope| {
        DestinationGrantKey {
            grant: DestinationGrantId::from_bytes([0xD8; 16]).unwrap(),
        }
        .encode(s)
        .unwrap()
    };
    // ALLOW
    g.get::<BindingSetHead>(&head(&s)).unwrap();
    g.get::<PluginBinding>(&row(&s)).unwrap();
    g.scan_of::<PluginBinding>().unwrap();
    g.get::<DestinationGrant>(&grant(&s)).unwrap();
    // DENY: another namespace's rows
    let other = job_scope(3);
    scope_violation(
        g.get::<PluginBinding>(&row(&other)),
        "another namespace's binding",
    );
    scope_violation(
        g.get::<DestinationGrant>(&grant(&other)),
        "another namespace's grant",
    );
    // DENY: every write and delete; no range read of grants
    for expected in [None, Some(None), Some(Some(7))] {
        scope_violation(
            g.put::<PluginBinding>(&row(&s), &PluginBinding::default(), expected),
            "binding write",
        );
        scope_violation(
            g.put::<DestinationGrant>(&grant(&s), &DestinationGrant::default(), expected),
            "grant write",
        );
    }
    scope_violation(g.delete::<PluginBinding>(&row(&s)), "binding delete");
    scope_violation(g.delete::<DestinationGrant>(&grant(&s)), "grant delete");
    scope_violation(g.scan(0x44), "grant range read");
}

/// (5b review HIGH, nv-stx5's ruling of 19 November 2026) The route's action check (`mgmt:namespaces.jobs.create`) is
/// decided in the write's own transaction on the profile route's read set. ALLOW: its tenant's `0x01` and its actor's
/// `0x04` (point gets), its own namespace's role bindings `0x43` (point get, range read). DENY: another namespace's
/// `0x43`; another principal's `0x04` or another tenant's `0x01`; any write or delete of `0x43`, `0x01` or `0x04`.
#[test]
fn s39_5b_job_request_admin_reads_its_own_role_bindings_and_owner_rows_only() {
    use crate::authority::{NamespaceRoleBindingKey, PrincipalKey, TenantRecordKey};
    use crate::records::tenant_record::TenantRecord;
    use nv_stx_types::id::{RoleBindingId, TenantId};
    let s = job_scope(2);
    let mut g = ScopeGate::new(&s).unwrap();
    let binding = |s: &MetadataScope| {
        NamespaceRoleBindingKey {
            binding: RoleBindingId::from_bytes([0xB1; 16]).unwrap(),
        }
        .encode(s)
        .unwrap()
    };
    let tenant_key = TenantRecordKey { tenant: tenant() }.encode(&s).unwrap();
    let actor_key = PrincipalKey {
        home: Some(tenant()),
        principal: actor(),
    }
    .encode(&s)
    .unwrap();
    // ALLOW
    g.get::<NamespaceRoleBinding>(&binding(&s)).unwrap();
    g.scan_of::<NamespaceRoleBinding>().unwrap();
    g.get::<TenantRecord>(&tenant_key).unwrap();
    g.get::<PrincipalRecord>(&actor_key).unwrap();
    // DENY: another namespace's binding, another principal's 0x04, another tenant's 0x01
    scope_violation(
        g.get::<NamespaceRoleBinding>(&binding(&job_scope(3))),
        "another namespace's 0x43",
    );
    // another principal's 0x04: its key is not even built under this scope
    let other_principal = PrincipalKey {
        home: Some(tenant()),
        principal: PrincipalId::from_bytes([0x5B; 16]).unwrap(),
    };
    scope_violation(
        other_principal.encode(&s).map(|_| ()),
        "another principal's 0x04 key",
    );
    if let Ok(other_tenant) = (TenantRecordKey {
        tenant: TenantId::from_bytes([2; 16]).unwrap(),
    })
    .encode(&s)
    {
        scope_violation(
            g.get::<TenantRecord>(&other_tenant),
            "another tenant's 0x01",
        );
    }
    // DENY: every write and delete of the three
    for expected in [None, Some(None), Some(Some(7))] {
        scope_violation(
            g.put::<NamespaceRoleBinding>(&binding(&s), &NamespaceRoleBinding::default(), expected),
            "0x43 write",
        );
        scope_violation(
            g.put::<TenantRecord>(&tenant_key, &TenantRecord::default(), expected),
            "0x01 write",
        );
        scope_violation(
            g.put::<PrincipalRecord>(&actor_key, &PrincipalRecord::default(), expected),
            "0x04 write",
        );
    }
    scope_violation(
        g.delete::<NamespaceRoleBinding>(&binding(&s)),
        "0x43 delete",
    );
    scope_violation(g.delete::<TenantRecord>(&tenant_key), "0x01 delete");
    scope_violation(g.delete::<PrincipalRecord>(&actor_key), "0x04 delete");
}
