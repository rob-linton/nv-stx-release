//! S4.3 slices (a)+(b) (the XO's purpose 48; SEAM-03 owner nv-stx5): the `KeyRewrapAdmin` scope of one key-rewrap
//! step's admit and finish. Its table written out by hand (family codes as literals), then one deny and one allow per
//! rule: its own actor's Idempotency 0x0B (get, insert-if-absent, the finish's compare-and-set; never a plain put or a
//! delete), outbox partition 0, its namespace's 0x43 read only, the owner check's exact 0x01 and 0x04 keys; no record,
//! no SupersedingEnvelope, no marker.

use super::*;
use crate::authority::{
    IdempotencyRecordKey, NamespaceRoleBindingKey, OutboxEventKey, OutboxPartitionHeadKey,
    RecordDirectoryKey, SupersedingEnvelopeKey,
};
use crate::records::cluster_session::PrincipalRecord;
use crate::records::idempotency::IdempotencyRecord;
use crate::records::record_directory::{RecordDirectoryEntry, SupersedingEnvelope};
use crate::records::tenant_record::TenantRecord;
use nv_stx_types::id::{CommitId, OutboxEventId, PrincipalId, RecordId, RoleBindingId};

/// The purpose's whole table: the owner check's administrative TenantRecord 0x01 and Principal 0x04 point gets (each
/// further pinned to its exact key by the gate), and in the namespace domain 0x43 read, 0x0B get and write (narrowed by
/// the gate), the outbox event insert and the partition head get and compare-and-set.
const ALLOWS: &[(DomainClass, u8, FamilyOp)] = &[
    (DomainClass::Administrative, 0x01, Get),
    (DomainClass::Administrative, 0x04, Get),
    (DomainClass::Namespace, 0x0B, Get),
    (DomainClass::Namespace, 0x0B, Put),
    (DomainClass::Namespace, 0x43, Get),
    (DomainClass::Namespace, 0x43, Scan),
    (DomainClass::Namespace, 0x70, Put),
    (DomainClass::Namespace, 0x71, Get),
    (DomainClass::Namespace, 0x71, Put),
];

fn actor() -> PrincipalId {
    PrincipalId::from_bytes([0x5A; 16]).unwrap()
}
fn kr_scope(n: u8) -> MetadataScope {
    MetadataScope::for_test_key_rewrap_admin(
        tenant(),
        ns(n),
        CommitId::from_bytes([0x77; 16]).unwrap(),
        deadline(),
        actor(),
    )
}
fn idem(s: &MetadataScope, actor: [u8; 16]) -> Vec<u8> {
    IdempotencyRecordKey {
        actor_id: actor,
        idem_key: "a1a1a1a1a1a1a1a1".into(),
    }
    .encode(s)
    .unwrap()
}

#[test]
fn s43_the_key_rewrap_admin_table_is_exactly_the_ruled_set() {
    assert!(restricts(ScopePurpose::KeyRewrapAdmin));
    assert_eq!(ScopePurpose::KeyRewrapAdmin as u8, 48);
    let mut admitted = 0usize;
    for domain in DOMAINS {
        for family in 0..=u8::MAX {
            for op in OPS {
                let want = ALLOWS.contains(&(domain, family, op));
                assert_eq!(
                    family_admitted(ScopePurpose::KeyRewrapAdmin, domain, family, op),
                    want,
                    "{domain:?} {family:#04x} {op:?}"
                );
                admitted += usize::from(want);
            }
        }
    }
    assert_eq!(admitted, ALLOWS.len());
}

/// ALLOW: the actor's own 0x0B get, insert-if-absent and compare-and-set at a revision; the partition 0 event insert
/// and head compare-and-set. DENY: a plain put (overwrite) and a delete of its own 0x0B, another actor's 0x0B, a
/// partition other than 0, a head plain put, and a marker.
#[test]
fn s43_key_rewrap_admin_writes_its_own_idempotency_record_by_insert_or_compare_and_set() {
    let s = kr_scope(2);
    let mut g = ScopeGate::new(&s).unwrap();
    let own = idem(&s, *actor().as_bytes());
    let row = IdempotencyRecord::default();
    g.get::<IdempotencyRecord>(&own).unwrap();
    g.put(&own, &row, Some(None)).unwrap();
    g.put(&own, &row, Some(Some(3))).unwrap();
    scope_violation(g.put(&own, &row, None), "a 0x0B plain put");
    scope_violation(g.delete::<IdempotencyRecord>(&own), "a 0x0B delete");
    let other = idem(&s, [0x5C; 16]);
    scope_violation(g.get::<IdempotencyRecord>(&other), "another actor's 0x0B");
    scope_violation(
        g.put(&other, &row, Some(None)),
        "another actor's 0x0B insert",
    );
    let event = |p: u16| {
        OutboxEventKey {
            partition: p,
            commit_order: 1,
            event: OutboxEventId::from_bytes([9; 16]).unwrap(),
        }
        .encode(&s)
        .unwrap()
    };
    g.put(
        &event(0),
        &crate::records::outbox::OutboxEvent::default(),
        Some(None),
    )
    .unwrap();
    scope_violation(
        g.put(
            &event(1),
            &crate::records::outbox::OutboxEvent::default(),
            Some(None),
        ),
        "partition 1",
    );
    let head = OutboxPartitionHeadKey { partition: 0 }.encode(&s).unwrap();
    let h = crate::records::outbox::OutboxPartitionHead::default();
    g.put(&head, &h, Some(Some(1))).unwrap();
    scope_violation(g.put(&head, &h, None), "a head plain put");
    scope_violation(g.marker(&standalone()), "commit marker");
    scope_violation(g.marker(&object_marker()), "object marker");
}

/// ALLOW: the owner check's exact rows (its tenant's 0x01, its actor's 0x04) and its namespace's 0x43 read. DENY:
/// another principal's 0x04, a 0x43 write, every record and SupersedingEnvelope row (the step's 0x26 rows are written
/// under a per-version rewrap context, never this scope), another namespace's 0x0B.
#[test]
fn s43_key_rewrap_admin_reads_the_owner_check_and_writes_no_record() {
    let s = kr_scope(2);
    let mut g = ScopeGate::new(&s).unwrap();
    let t = crate::authority::TenantRecordKey { tenant: tenant() }
        .encode(&s)
        .unwrap();
    g.get::<TenantRecord>(&t).unwrap();
    let p = PrincipalKey {
        home: Some(tenant()),
        principal: actor(),
    }
    .encode(&s)
    .unwrap();
    g.get::<PrincipalRecord>(&p).unwrap();
    let stranger = PrincipalKey {
        home: Some(tenant()),
        principal: PrincipalId::from_bytes([0x5C; 16]).unwrap(),
    };
    scope_violation(stranger.encode(&s).map(|_| ()), "another principal's 0x04");
    let rb = NamespaceRoleBindingKey {
        binding: RoleBindingId::from_bytes([0xB1; 16]).unwrap(),
    }
    .encode(&s)
    .unwrap();
    g.get::<NamespaceRoleBinding>(&rb).unwrap();
    g.scan_of::<NamespaceRoleBinding>().unwrap();
    scope_violation(
        g.put(&rb, &NamespaceRoleBinding::default(), Some(None)),
        "a 0x43 insert",
    );
    let record = RecordId::from_bytes([0x5E; 16]).unwrap();
    let dir = RecordDirectoryKey {
        bucket: BucketId::from_bytes([3; 16]).unwrap(),
        key: ObjectKey::from_wire_bytes(b"k").unwrap(),
        record,
    }
    .encode(&s)
    .unwrap();
    scope_violation(g.get::<RecordDirectoryEntry>(&dir), "a 0x22 get");
    let env = SupersedingEnvelopeKey {
        record,
        key_id: [0x4B; 16],
        key_version: 2,
    }
    .encode(&s)
    .unwrap();
    scope_violation(g.get::<SupersedingEnvelope>(&env), "a 0x26 get");
    scope_violation(
        g.put(&env, &SupersedingEnvelope::default(), Some(None)),
        "a 0x26 insert",
    );
    scope_violation(
        g.get::<IdempotencyRecord>(&idem(&kr_scope(3), *actor().as_bytes())),
        "another namespace's 0x0B",
    );
}
