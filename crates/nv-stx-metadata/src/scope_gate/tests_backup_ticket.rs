//! S4.18 T2-1b: the `BackupTicket` scope (purpose 35). One deny and one allow per rule: its own namespace's `0xB0`
//! kinds `0x03`, `0x04`, `0x0B` and `0x0C` read and written by insert-if-absent or compare-and-set only, `0x01` and
//! `0x0E` read only, never another `0xB0` kind or another namespace's row; its own actor's Idempotency `0x0B` rows and
//! partition 0 inserted; no range read, delete, plain put, marker, other family or domain.

use super::*;
use crate::authority::{
    BackupCoverageKey, BackupKeyDependencyKey, BackupPolicyKey, BackupStateKey, CheckpointKey,
    DestinationKey, IdempotencyRecordKey, NamespaceSecurityProfileKey, OutboxEventKey,
    OutboxPartitionHeadKey,
};
use crate::records::backup::{BackupCoverage, BackupKeyDependency};
use crate::records::backup_policy::BackupPolicy;
use crate::records::backup_state::{BackupState, Checkpoint};
use crate::records::destination::Destination;
use crate::records::idempotency::IdempotencyRecord;
use crate::records::namespace_security_profile::NamespaceSecurityProfile;
use crate::records::outbox::{OutboxEvent, OutboxPartitionHead};
use nv_stx_types::id::{BackupPolicyId, CheckpointId, CommitId, OutboxEventId, PrincipalId};

fn actor() -> PrincipalId {
    PrincipalId::from_bytes([0x5A; 16]).unwrap()
}
fn bt_scope(n: u8, actor: Option<PrincipalId>) -> MetadataScope {
    MetadataScope::for_test_backup_ticket(
        tenant(),
        ns(n),
        CommitId::from_bytes([0x77; 16]).unwrap(),
        deadline(),
        actor,
    )
}
fn state_key(s: &MetadataScope) -> Vec<u8> {
    BackupStateKey {
        policy: BackupPolicyId::from_bytes([0xB1; 16]).unwrap(),
    }
    .encode(s)
    .unwrap()
}
fn ck_key(s: &MetadataScope) -> Vec<u8> {
    CheckpointKey {
        checkpoint: CheckpointId::from_bytes([0xC4; 16]).unwrap(),
    }
    .encode(s)
    .unwrap()
}
fn idem_key(s: &MetadataScope, who: PrincipalId) -> Vec<u8> {
    IdempotencyRecordKey {
        actor_id: *who.as_bytes(),
        idem_key: "0011223344556677".into(),
    }
    .encode(s)
    .unwrap()
}

#[test]
fn t21b_backup_ticket_reaches_only_its_own_backup_rows() {
    assert!(restricts(ScopePurpose::BackupTicket));
    let s = bt_scope(2, Some(actor()));
    let mut g = ScopeGate::new(&s).unwrap();
    let (state, ck) = (state_key(&s), ck_key(&s));
    let coverage = BackupCoverageKey { namespace: ns(2) }.encode(&s).unwrap();
    let policy = BackupPolicyKey {
        policy: BackupPolicyId::from_bytes([0xB1; 16]).unwrap(),
    }
    .encode(&s)
    .unwrap();
    let dest = DestinationKey {
        dest_id: [0xD1; 16],
    }
    .encode(&s)
    .unwrap();
    // ALLOW: point gets of its kinds, the policy and the destination; writes by insert-if-absent or compare-and-set
    g.get::<BackupState>(&state).unwrap();
    g.get::<Checkpoint>(&ck).unwrap();
    g.get::<BackupCoverage>(&coverage).unwrap();
    g.get::<BackupPolicy>(&policy).unwrap();
    g.get::<Destination>(&dest).unwrap();
    g.put(&state, &BackupState::default(), Some(None)).unwrap();
    g.put(&state, &BackupState::default(), Some(Some(3)))
        .unwrap();
    g.put(&ck, &Checkpoint::default(), Some(None)).unwrap();
    g.put(&coverage, &BackupCoverage::default(), Some(Some(1)))
        .unwrap();
    // DENY: a plain put (an overwrite of what this transaction did not read), a delete, a range read
    scope_violation(
        g.put(&state, &BackupState::default(), None),
        "plain put of 0x03",
    );
    scope_violation(
        g.put(&ck, &Checkpoint::default(), None),
        "plain put of 0x04",
    );
    scope_violation(g.delete::<BackupState>(&state), "delete of 0x03");
    scope_violation(g.delete::<Checkpoint>(&ck), "delete of 0x04");
    scope_violation(g.scan_of::<BackupState>(), "0xB0 range read");
    // DENY: the policy and the destination are read only
    scope_violation(
        g.put(&policy, &BackupPolicy::default(), Some(None)),
        "0x01 write",
    );
    scope_violation(
        g.put(&dest, &Destination::default(), Some(None)),
        "0x0E write",
    );
    // SEAM-03 INV-MD-02: DENY: any other 0xB0 kind (here 0x05), read or written (the kind byte precedes the 16-byte id)
    let mut other_kind = coverage.clone();
    let at = other_kind.len() - 17;
    assert_eq!(other_kind[at], 0x0C);
    other_kind[at] = 0x05;
    scope_violation(g.get::<BackupCoverage>(&other_kind), "0xB0 kind 0x05 get");
    scope_violation(
        g.put(&other_kind, &BackupCoverage::default(), Some(None)),
        "0xB0 kind 0x05 put",
    );
    // DENY: another namespace's rows of the same kinds
    let foreign = bt_scope(3, Some(actor()));
    scope_violation(
        g.get::<BackupState>(&state_key(&foreign)),
        "another namespace's 0x03",
    );
    scope_violation(
        g.put(&ck_key(&foreign), &Checkpoint::default(), Some(None)),
        "another namespace's 0x04",
    );
    // DENY: another family (0xC0) and the unchecked operations, and any marker (self-marked)
    let profile = NamespaceSecurityProfileKey { profile_version: 1 }
        .encode(&s)
        .unwrap();
    scope_violation(g.get::<NamespaceSecurityProfile>(&profile), "0xC0 get");
    scope_violation(g.scan(0xC0), "0xC0 range read");
    scope_violation(g.unchecked(), "unchecked");
}

// Owner ruling of 17 November 2026 (SEAM-03, SEAM-24): the acceptance's key-dependency `0xB0` kind `0x0B` rows (SEAM-24
// INV-BAK-28) under the coverage `0x0C` rules, each case through the real `ScopeGate`.

fn dep_key(s: &MetadataScope) -> Vec<u8> {
    BackupKeyDependencyKey {
        key_id: [0x0D; 16],
        key_version: 1,
    }
    .encode(s)
    .unwrap()
}
fn dep_row(revision: u64) -> Versioned<BackupKeyDependency> {
    Versioned {
        record: BackupKeyDependency::default(),
        revision,
    }
}

#[test]
fn t21b_kd_allow_own_namespace_point_get_insert_if_absent_and_cas() {
    let s = bt_scope(2, None);
    let mut g = ScopeGate::new(&s).unwrap();
    let dep = dep_key(&s);
    // SEAM-03 INV-MD-02: ALLOW: a 0xB0/0x0B point get, an insert-if-absent and a compare-and-set
    g.get::<BackupKeyDependency>(&dep).unwrap();
    g.put(&dep, &BackupKeyDependency::default(), Some(None))
        .unwrap();
    g.put(&dep, &BackupKeyDependency::default(), Some(Some(2)))
        .unwrap();
    // SEAM-03 INV-MD-02: ALLOW: insert-if-absent of a row this transaction read absent
    let mut g = ScopeGate::new(&s).unwrap();
    g.read::<BackupKeyDependency>(&dep, None);
    g.put(&dep, &BackupKeyDependency::default(), Some(None))
        .unwrap();
    // SEAM-03 INV-MD-02: ALLOW: compare-and-set at the revision this transaction read
    let mut g = ScopeGate::new(&s).unwrap();
    g.read::<BackupKeyDependency>(&dep, Some(&dep_row(4)));
    g.put(&dep, &BackupKeyDependency::default(), Some(Some(4)))
        .unwrap();
}

#[test]
fn t21b_kd_deny_another_namespaces_row() {
    let s = bt_scope(2, None);
    let mut g = ScopeGate::new(&s).unwrap();
    // SEAM-03 INV-MD-02: DENY: another namespace's 0x0B, read, inserted or compare-and-set
    let foreign = dep_key(&bt_scope(3, None));
    scope_violation(
        g.get::<BackupKeyDependency>(&foreign),
        "another namespace's 0x0B get",
    );
    scope_violation(
        g.put(&foreign, &BackupKeyDependency::default(), Some(None)),
        "another namespace's 0x0B insert",
    );
    scope_violation(
        g.put(&foreign, &BackupKeyDependency::default(), Some(Some(1))),
        "another namespace's 0x0B compare-and-set",
    );
}

#[test]
fn t21b_kd_deny_plain_put() {
    let s = bt_scope(2, None);
    let mut g = ScopeGate::new(&s).unwrap();
    let dep = dep_key(&s);
    // SEAM-03 INV-MD-02: DENY: a plain put of 0x0B, read first or not
    scope_violation(
        g.put(&dep, &BackupKeyDependency::default(), None),
        "plain put of 0xB0 kind 0x0B",
    );
    g.read::<BackupKeyDependency>(&dep, Some(&dep_row(4)));
    scope_violation(
        g.put(&dep, &BackupKeyDependency::default(), None),
        "plain put of a read 0xB0 kind 0x0B",
    );
}

#[test]
fn t21b_kd_deny_range_scan() {
    let s = bt_scope(2, None);
    let g = ScopeGate::new(&s).unwrap();
    // SEAM-03 INV-MD-02: DENY: a range read of 0x0B (typed or by family)
    scope_violation(
        g.scan_of::<BackupKeyDependency>(),
        "range read of 0xB0 kind 0x0B",
    );
    scope_violation(g.scan(FAMILY_BACKUP_RECORD), "range read of 0xB0");
}

#[test]
fn t21b_kd_deny_overwrite_of_an_existing_row_without_cas() {
    let s = bt_scope(2, None);
    let mut g = ScopeGate::new(&s).unwrap();
    let dep = dep_key(&s);
    // the row exists: this transaction read it at revision 4
    g.read::<BackupKeyDependency>(&dep, Some(&dep_row(4)));
    // SEAM-03 INV-MD-02: DENY: a write at an absent revision (insert-if-absent over the existing row)
    scope_violation(
        g.put(&dep, &BackupKeyDependency::default(), Some(None)),
        "insert-if-absent over an existing 0xB0 kind 0x0B",
    );
    // SEAM-03 INV-MD-02: DENY: a write at a stale revision
    scope_violation(
        g.put(&dep, &BackupKeyDependency::default(), Some(Some(3))),
        "compare-and-set of an existing 0xB0 kind 0x0B at a stale revision",
    );
    // SEAM-03 INV-MD-02: DENY: a row read absent is never compare-and-set at a revision
    let other = BackupKeyDependencyKey {
        key_id: [0x0E; 16],
        key_version: 1,
    }
    .encode(&s)
    .unwrap();
    g.read::<BackupKeyDependency>(&other, None);
    scope_violation(
        g.put(&other, &BackupKeyDependency::default(), Some(Some(1))),
        "compare-and-set of a 0xB0 kind 0x0B read absent",
    );
}

#[test]
fn t21b_kd_deny_delete() {
    let s = bt_scope(2, None);
    let mut g = ScopeGate::new(&s).unwrap();
    // SEAM-03 INV-MD-02: DENY: a delete of 0x0B (the dependency index outlives the acceptance, SEAM-24 INV-BAK-28)
    scope_violation(
        g.delete::<BackupKeyDependency>(&dep_key(&s)),
        "delete of 0xB0 kind 0x0B",
    );
}

#[test]
fn t21b_backup_ticket_writes_its_actors_record_and_partition_0_only() {
    let s = bt_scope(2, Some(actor()));
    let mut g = ScopeGate::new(&s).unwrap();
    let own = idem_key(&s, actor());
    // ALLOW: its actor's record inserted, partition 0's head by compare-and-set and an event in it inserted
    g.get::<IdempotencyRecord>(&own).unwrap();
    g.put(&own, &IdempotencyRecord::default(), Some(None))
        .unwrap();
    let head = OutboxPartitionHeadKey { partition: 0 }.encode(&s).unwrap();
    g.get::<OutboxPartitionHead>(&head).unwrap();
    g.put(&head, &OutboxPartitionHead::default(), Some(Some(4)))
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
    // DENY: another actor's record, an overwrite of its own, another partition's head or event
    let other = PrincipalId::from_bytes([0x5B; 16]).unwrap();
    scope_violation(
        g.get::<IdempotencyRecord>(&idem_key(&s, other)),
        "another actor's 0x0B",
    );
    scope_violation(
        g.put(&own, &IdempotencyRecord::default(), Some(Some(1))),
        "an overwrite of its 0x0B",
    );
    let head1 = OutboxPartitionHeadKey { partition: 1 }.encode(&s).unwrap();
    scope_violation(g.get::<OutboxPartitionHead>(&head1), "partition 1's head");
    scope_violation(
        g.put(&event(1), &OutboxEvent::default(), Some(None)),
        "partition 1's event",
    );
    // DENY: an acceptance scope (no actor) reaches no 0x0B row
    let none = bt_scope(2, None);
    let g0 = ScopeGate::new(&none).unwrap();
    scope_violation(
        g0.get::<IdempotencyRecord>(&idem_key(&none, actor())),
        "0x0B with no actor",
    );
}

/// S4.18 T5-1: the ExportRecord `0xB0` kind `0x07` the export open and close write. ALLOW: a point get, an
/// insert-if-absent and a compare-and-set of its own namespace's row. DENY: a plain put, a delete and another
/// namespace's row.
#[test]
fn t51_backup_ticket_reaches_its_own_export_records_only() {
    use crate::authority::ExportRecordKey;
    use crate::records::backup_state::ExportRecord;
    let key = |s: &MetadataScope| {
        ExportRecordKey {
            export: nv_stx_types::id::ExportId::from_bytes([0x84; 16]).unwrap(),
        }
        .encode(s)
        .unwrap()
    };
    let s = bt_scope(2, Some(actor()));
    let mut g = ScopeGate::new(&s).unwrap();
    let own = key(&s);
    g.get::<ExportRecord>(&own).unwrap();
    g.put(&own, &ExportRecord::default(), Some(None)).unwrap();
    scope_violation(
        g.put(&own, &ExportRecord::default(), None),
        "plain put of 0x07",
    );
    scope_violation(g.delete::<ExportRecord>(&own), "delete of 0x07");
    let foreign = bt_scope(3, Some(actor()));
    scope_violation(
        g.get::<ExportRecord>(&key(&foreign)),
        "another namespace's 0x07",
    );
    scope_violation(
        g.put(&key(&foreign), &ExportRecord::default(), Some(None)),
        "another namespace's 0x07 put",
    );
}
