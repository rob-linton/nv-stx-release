//! S4.18 T4-3a: the `RestoreStage` scope (purpose 60), each case through the real `ScopeGate` (the authz pair of
//! ruling Q2 and nv-stx2's SEAM-03 conditions). ALLOW: its own restore's `0x31` rows inserted, range-read (the one range
//! the gate builds) and deleted; its restore's record and its namespace's head by point get and compare-and-set; outbox
//! partition 0. DENY: a `0x31` write under any other purpose (RestoreAdmin, BackupTicket, an unrestricted one), under
//! another restore's, namespace's or tenant's header, a `0x30` key through the staged path, another restore's record,
//! other `0xB0` kinds, idempotency rows, plain puts, deletes of `0xB0` rows, and every typed read of the `0x31` domain.

use super::*;
use crate::authority::{
    BackupPolicyKey, CheckpointKey, IdempotencyRecordKey, OutboxEventKey, OutboxPartitionHeadKey,
    RestoreHeadKey, RestoreRecordKey,
};
use crate::key::KeyBuf;
use crate::records::backup_policy::BackupPolicy;
use crate::records::backup_state::Checkpoint;
use crate::records::idempotency::IdempotencyRecord;
use crate::records::outbox::{OutboxEvent, OutboxPartitionHead};
use crate::records::restore::{RestoreHead, RestoreRecord};
use nv_stx_types::id::{
    BackupPolicyId, CheckpointId, CommitId, OutboxEventId, PrincipalId, RestoreId,
};

const RD: u8 = 0xD6;

fn rd(r: u8) -> RestoreId {
    RestoreId::from_bytes([r; 16]).unwrap()
}
fn st_scope(n: u8, r: u8) -> MetadataScope {
    MetadataScope::for_test_restore_stage(
        tenant(),
        ns(n),
        rd(r),
        CommitId::from_bytes([0x79; 16]).unwrap(),
        deadline(),
    )
}
/// A `0x31` key of restore `r` in namespace `n` of tenant `t`: family `family`, tuple `tail`.
fn staged(t: [u8; 16], n: u8, r: u8, family: u8, tail: &[u8]) -> Vec<u8> {
    let mut k = KeyBuf::staging(&t, &[n; 16], &[r; 16], family)
        .unwrap()
        .finish()
        .unwrap();
    k.extend_from_slice(tail);
    k
}
fn own(family: u8, tail: &[u8]) -> Vec<u8> {
    staged([1; 16], 2, RD, family, tail)
}
fn versioned<R>(record: R, revision: u64) -> Versioned<R> {
    Versioned { record, revision }
}

#[test]
fn t43a_rs_allow_own_restores_staged_rows_insert_scan_delete() {
    assert!(restricts(ScopePurpose::RestoreStage));
    let s = st_scope(2, RD);
    let mut g = ScopeGate::new(&s).unwrap();
    // SEAM-03 INV-MD-02: ALLOW: insert and delete of its own restore's 0x31 rows, any backed-up family
    for family in [0x03, 0x10, 0x11, 0xB0] {
        g.staged_write(&own(family, b"\x01k"), true).unwrap();
        g.staged_write(&own(family, b"\x01k"), false).unwrap();
    }
    // SEAM-03 INV-MD-07: ALLOW: the one range, its own restore's header, built by the gate
    let r = g.staged_range().unwrap();
    let mut header = own(0x00, b"");
    header.pop();
    assert_eq!(r.start, header);
    assert_eq!(r.end, crate::key::strinc(&header).unwrap());
    assert!(own(0xFF, b"\xFF\xFF").as_slice() < r.end.as_slice());
    assert!(staged([1; 16], 2, RD + 1, 0x00, b"").as_slice() >= r.end.as_slice());
}

#[test]
fn t43a_rs_allow_own_record_and_head_by_cas_and_partition_zero() {
    let s = st_scope(2, RD);
    let rec = RestoreRecordKey { restore: rd(RD) }.encode(&s).unwrap();
    let head = RestoreHeadKey { namespace: ns(2) }.encode(&s).unwrap();
    let mut g = ScopeGate::new(&s).unwrap();
    // SEAM-03 INV-MD-02: ALLOW: its record and head read for update and moved by compare-and-set at the revision read
    g.get::<RestoreRecord>(&rec).unwrap();
    g.read::<RestoreRecord>(&rec, Some(&versioned(RestoreRecord::default(), 4)));
    g.put(&rec, &RestoreRecord::default(), Some(Some(4)))
        .unwrap();
    g.get::<RestoreHead>(&head).unwrap();
    g.read::<RestoreHead>(&head, Some(&versioned(RestoreHead::default(), 2)));
    g.put(&head, &RestoreHead::default(), Some(Some(2)))
        .unwrap();
    // SEAM-03 INV-MD-02: ALLOW: partition 0's head moved and an event inserted (the staged audit row)
    let ph = OutboxPartitionHeadKey { partition: 0 }.encode(&s).unwrap();
    g.get::<OutboxPartitionHead>(&ph).unwrap();
    g.put(&ph, &OutboxPartitionHead::default(), Some(Some(1)))
        .unwrap();
    let event = |partition| {
        OutboxEventKey {
            partition,
            commit_order: 1,
            event: OutboxEventId::from_bytes([0xE1; 16]).unwrap(),
        }
        .encode(&s)
        .unwrap()
    };
    g.put(&event(0), &OutboxEvent::default(), Some(None))
        .unwrap();
    // SEAM-03 INV-MD-02: DENY: a stale revision, a plain put, a delete, partition 1
    scope_violation(
        g.put(&rec, &RestoreRecord::default(), Some(Some(3))),
        "compare-and-set at a stale revision",
    );
    scope_violation(
        g.put(&rec, &RestoreRecord::default(), None),
        "plain put of its record",
    );
    scope_violation(g.delete::<RestoreRecord>(&rec), "delete of its record");
    scope_violation(
        g.put(&event(1), &OutboxEvent::default(), Some(None)),
        "partition 1's event",
    );
    scope_violation(g.unchecked(), "unchecked");
}

#[test]
fn t43a_rs_deny_a_staged_write_under_any_other_purpose() {
    let key = own(0x03, b"\x01k");
    // SEAM-03 INV-MD-02: DENY: a 0x31 write without RestoreStage: the restore admin scope, the ticket, unrestricted ones
    let admin = MetadataScope::for_test_restore_admin(
        tenant(),
        ns(2),
        CommitId::from_bytes([0x78; 16]).unwrap(),
        deadline(),
        Some(PrincipalId::from_bytes([0x5A; 16]).unwrap()),
    );
    let ticket = MetadataScope::for_test_backup_ticket(
        tenant(),
        ns(2),
        CommitId::from_bytes([0x77; 16]).unwrap(),
        deadline(),
        None,
    );
    let mut scopes = vec![admin, ticket];
    scopes.extend(UNRESTRICTED.into_iter().map(|p| scope(p, 2)));
    for s in scopes {
        let mut g = ScopeGate::new(&s).unwrap();
        let p = s.purpose();
        scope_violation(g.staged_write(&key, true), &format!("{p:?} 0x31 insert"));
        scope_violation(g.staged_write(&key, false), &format!("{p:?} 0x31 delete"));
        scope_violation(g.staged_range().map(|_| ()), &format!("{p:?} 0x31 range"));
    }
    // SEAM-03 INV-MD-02: DENY: no purpose's table but RestoreStage's names the 0x31 domain among the restricted ones
    for p in [
        ScopePurpose::RestoreAdmin,
        ScopePurpose::BackupTicket,
        ScopePurpose::BackupPolicyAdmin,
    ] {
        for op in OPS {
            assert!(
                !family_admitted(p, DomainClass::NamespaceStaging, 0x03, op),
                "{p:?} {op:?}"
            );
        }
    }
}

#[test]
fn t43a_rs_deny_another_restores_namespaces_or_tenants_header_and_the_0x30_domain() {
    let s = st_scope(2, RD);
    let mut g = ScopeGate::new(&s).unwrap();
    // SEAM-03 INV-MD-02: DENY: another restore's, another namespace's, another tenant's 0x31 header
    for (what, key) in [
        (
            "another restore",
            staged([1; 16], 2, RD + 1, 0x03, b"\x01k"),
        ),
        ("another namespace", staged([1; 16], 3, RD, 0x03, b"\x01k")),
        ("another tenant", staged([9; 16], 2, RD, 0x03, b"\x01k")),
    ] {
        scope_violation(g.staged_write(&key, true), what);
        scope_violation(g.staged_write(&key, false), what);
    }
    // SEAM-03 INV-MD-02: DENY: the bare header and a 0x30 key through the staged path
    let mut header = own(0x00, b"");
    header.pop();
    scope_violation(g.staged_write(&header, true), "the bare header");
    let live = KeyBuf::namespace(&[1; 16], &[2; 16], 0x03)
        .unwrap()
        .finish()
        .unwrap();
    scope_violation(g.staged_write(&live, true), "a 0x30 key");
    scope_violation(g.staged_write(b"\x01", true), "a key that does not decode");
    // SEAM-03 INV-MD-02: DENY: every typed op on the 0x31 domain's point reads (the staged rows are never served)
    assert!(!family_admitted(
        ScopePurpose::RestoreStage,
        DomainClass::NamespaceStaging,
        0x03,
        FamilyOp::Get
    ));
    // a scope whose restore is missing reaches no 0x31 row
    let no_restore = MetadataScope::for_test_backup_ticket(
        tenant(),
        ns(2),
        CommitId::from_bytes([0x77; 16]).unwrap(),
        deadline(),
        None,
    );
    assert_eq!(no_restore.stage_restore(), None);
}

#[test]
fn t43a_rs_deny_another_restores_record_other_kinds_and_idempotency() {
    let s = st_scope(2, RD);
    let mut g = ScopeGate::new(&s).unwrap();
    // SEAM-03 INV-MD-02: DENY: another restore's record, another namespace's head
    let other = RestoreRecordKey {
        restore: rd(RD + 1),
    }
    .encode(&s)
    .unwrap();
    scope_violation(g.get::<RestoreRecord>(&other), "another restore's 0x06");
    scope_violation(
        g.put(&other, &RestoreRecord::default(), Some(None)),
        "another restore's 0x06 insert",
    );
    let foreign = st_scope(3, RD);
    let head3 = RestoreHeadKey { namespace: ns(3) }
        .encode(&foreign)
        .unwrap();
    scope_violation(g.get::<RestoreHead>(&head3), "another namespace's 0x0D");
    // SEAM-03 INV-MD-02: DENY: the policy and checkpoint (the admin scope's reads) and any idempotency row
    scope_violation(
        g.get::<BackupPolicy>(
            &BackupPolicyKey {
                policy: BackupPolicyId::from_bytes([0xB1; 16]).unwrap(),
            }
            .encode(&s)
            .unwrap(),
        ),
        "0xB0 kind 0x01",
    );
    scope_violation(
        g.get::<Checkpoint>(
            &CheckpointKey {
                checkpoint: CheckpointId::from_bytes([0xC4; 16]).unwrap(),
            }
            .encode(&s)
            .unwrap(),
        ),
        "0xB0 kind 0x04",
    );
    let idem = IdempotencyRecordKey {
        actor_id: [0x5A; 16],
        idem_key: "0011223344556677".into(),
    }
    .encode(&s)
    .unwrap();
    scope_violation(g.get::<IdempotencyRecord>(&idem), "0x0B");
    scope_violation(
        g.put(&idem, &IdempotencyRecord::default(), Some(None)),
        "0x0B insert",
    );
    scope_violation(g.scan_of::<RestoreRecord>(), "range read of 0xB0 kind 0x06");
}

#[test]
fn t43b_rs_allow_staged_range_from_own_key() {
    let s = st_scope(2, RD);
    let g = ScopeGate::new(&s).unwrap();
    let whole = g.staged_range().unwrap();
    // SEAM-03 INV-MD-07: ALLOW: a page resumes just after its own last key, inside the same one range
    let last = own(0x11, b"\x01k\x00");
    let r = g.staged_range_from(&last).unwrap();
    let mut start = last.clone();
    start.push(0);
    assert_eq!(r.start, start);
    assert_eq!(r.end, whole.end);
    assert!(r.start.as_slice() > last.as_slice());
}

#[test]
fn t43b_rs_deny_range_from_foreign_key_or_other_purpose() {
    let s = st_scope(2, RD);
    let g = ScopeGate::new(&s).unwrap();
    let mut header = own(0x00, b"");
    header.pop();
    // SEAM-03 INV-MD-07: DENY: a resume key under another restore, namespace or tenant, a 0x30 key, the bare header
    for (what, key) in [
        (
            "another restore",
            staged([1; 16], 2, RD + 1, 0x11, b"\x01k"),
        ),
        ("another namespace", staged([1; 16], 3, RD, 0x11, b"\x01k")),
        ("another tenant", staged([9; 16], 2, RD, 0x11, b"\x01k")),
        (
            "a 0x30 key",
            KeyBuf::namespace(&[1; 16], &[2; 16], 0x11)
                .unwrap()
                .finish()
                .unwrap(),
        ),
        ("the bare header", header),
        ("empty", Vec::new()),
    ] {
        scope_violation(g.staged_range_from(&key).map(|_| ()), what);
    }
    // SEAM-03 INV-MD-02: DENY: no other purpose pages the 0x31 domain, even from a key of this restore
    let admin = MetadataScope::for_test_restore_admin(
        tenant(),
        ns(2),
        CommitId::from_bytes([0x78; 16]).unwrap(),
        deadline(),
        Some(PrincipalId::from_bytes([0x5A; 16]).unwrap()),
    );
    let mut scopes = vec![admin];
    scopes.extend(UNRESTRICTED.into_iter().map(|p| scope(p, 2)));
    for s in scopes {
        let g = ScopeGate::new(&s).unwrap();
        scope_violation(
            g.staged_range_from(&own(0x11, b"\x01k")).map(|_| ()),
            &format!("{:?} 0x31 range from", s.purpose()),
        );
    }
}

/// S4.18 T4-3f-2a (nv-stx2's Q-S03-2 (a)): `reserve_record` reads a restored RecordId's live `0x22` row by its exact
/// key in the scope's own namespace (ALLOW); never writes or range-reads `0x22`, never reads another live family
/// (`0x11`) or another namespace's `0x22` (DENY).
#[test]
fn ct_bak_20_t43f2_rs_live_0x22_point_get_only() {
    use crate::authority::{FAMILY_RECORD_DIRECTORY, ObjectVersionKey, RecordDirectoryKey};
    use crate::records::publication::ObjectVersion;
    use crate::records::record_directory::RecordDirectoryEntry;
    use nv_stx_types::id::{BucketId, InternalGenerationId, RecordId};
    use nv_stx_types::name::ObjectKey;
    let s = st_scope(2, RD);
    let mut g = ScopeGate::new(&s).unwrap();
    let rdk = |scope: &MetadataScope| {
        RecordDirectoryKey {
            bucket: BucketId::from_bytes([3; 16]).unwrap(),
            key: ObjectKey::from_wire_bytes(b"k").unwrap(),
            record: RecordId::from_bytes([0x2A; 16]).unwrap(),
        }
        .encode(scope)
        .unwrap()
    };
    let key = rdk(&s);
    // SEAM-03 INV-MD-02: ALLOW: one live 0x22 row of its own namespace, by its exact key
    g.get::<RecordDirectoryEntry>(&key).unwrap();
    // SEAM-03 INV-MD-02: DENY: a write of it, a range read of the family or of its own prefix
    scope_violation(
        g.put(&key, &RecordDirectoryEntry::default(), Some(None)),
        "0x22 insert",
    );
    scope_violation(g.scan_of::<RecordDirectoryEntry>(), "0x22 range read");
    let mut end = key.clone();
    end.push(0xFF);
    scope_violation(
        g.scan_range::<RecordDirectoryEntry>(&crate::key::KeyRange {
            start: key.clone(),
            end,
        }),
        "0x22 prefix read",
    );
    scope_violation(g.scan(FAMILY_RECORD_DIRECTORY), "0x22 family scan");
    // SEAM-03 INV-MD-02: DENY: another live family (ObjectVersion 0x11) and another namespace's 0x22
    let version = ObjectVersionKey {
        bucket: BucketId::from_bytes([3; 16]).unwrap(),
        key: ObjectKey::from_wire_bytes(b"k").unwrap(),
        generation: InternalGenerationId::from_bytes([0x47; 16]).unwrap(),
    }
    .encode(&s)
    .unwrap();
    scope_violation(g.get::<ObjectVersion>(&version), "0x30 0x11 get");
    scope_violation(
        g.get::<RecordDirectoryEntry>(&rdk(&st_scope(3, RD))),
        "another namespace's 0x22",
    );
}
