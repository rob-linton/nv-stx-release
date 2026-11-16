//! S4.18 T2-1b: the `BackupTicket` scope (purpose 33). One deny and one allow per rule: its own namespace's `0xB0`
//! kinds `0x03`, `0x04` and `0x0C` read and written by insert-if-absent or compare-and-set only, `0x01` and `0x0E` read
//! only, never another `0xB0` kind or another namespace's row; its own actor's `0x0B` rows and partition 0 inserted;
//! no range read, delete, plain put, marker, other family or domain.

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
    // DENY: a key-dependency 0x0B kind, read or written (no T2-1 checkpoint has one)
    let dep = BackupKeyDependencyKey {
        key_id: [0x0D; 16],
        key_version: 1,
    }
    .encode(&s)
    .unwrap();
    scope_violation(g.get::<BackupKeyDependency>(&dep), "0xB0 kind 0x0B get");
    scope_violation(
        g.put(&dep, &BackupKeyDependency::default(), Some(None)),
        "0xB0 kind 0x0B put",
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
