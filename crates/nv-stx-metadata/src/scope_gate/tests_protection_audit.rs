//! S4.32 S6r PR C (the lost-rows census's per-transition audit record; XO ruling option 1 of 22 November 2026, purpose
//! 58): the `ProtectionAudit` scope. Its table written out by hand, then one transaction's writes:
//! - ALLOW: partition 0's head read, ONE `top.protection.rows_lost` event by the system actor `storage` inserted into
//!   partition 0, and the head moved by compare-and-set.
//! - DENY: a second event in the same transaction; a second head move; another audit kind; a principal actor; a
//!   non-`audit.required` event; another partition (event or head); an overwrite of an event; a blind head put; any read
//!   of an object row (0x10, 0x11, 0x22) or range read; any delete; another namespace's keys; a marker; the unchecked
//!   operations.
//! - PRESERVE: the census scope (purpose 57) still writes nothing, and the protection audit scope is never it.

use super::*;
use crate::authority::RecordDirectoryKey;
use crate::outbox::EventClass;
use crate::records::outbox::event_type;
use crate::records::record_directory::RecordDirectoryEntry;
use nv_stx_telemetry::audit::kinds::{IO_REPLAY_RECORD_QUARANTINED, TOP_PROTECTION_ROWS_LOST};
use nv_stx_telemetry::audit::proto::{
    self as tp, actor::Actor as ActorForm, audit_details::Details, audit_outcome::Outcome,
    audit_source::Source, mode_stamp::Mode,
};
use nv_stx_types::id::{CommitId, RecordId};

/// The purpose's whole table: 0x70 put, 0x71 get and put, namespace domain. Nothing else in any domain.
const ALLOWS: &[(DomainClass, u8, FamilyOp)] = &[
    (DomainClass::Namespace, 0x70, Put),
    (DomainClass::Namespace, 0x71, Get),
    (DomainClass::Namespace, 0x71, Put),
];

fn audit_scope(n: u8) -> MetadataScope {
    MetadataScope::for_test_protection_audit(
        tenant(),
        ns(n),
        CommitId::from_bytes([0x58; 16]).unwrap(),
        deadline(),
    )
}

/// The shape of the audit event under test.
#[derive(Clone, Copy)]
enum Shape {
    /// `top.protection.rows_lost` by the system actor `storage` (the admitted one), action 155 (raised).
    RowsLost,
    /// `top.protection.rows_lost` by a principal.
    Principal,
    /// Another audit kind of the namespace stream, by the system actor `storage`.
    OtherKind,
}

/// A SEAM-18 event its codec accepts, of `shape`, action 155.
fn audit(shape: Shape) -> Vec<u8> {
    audit_action(shape, 155)
}

/// A SEAM-18 event its codec accepts, of `shape`, with `action`.
fn audit_action(shape: Shape, action: u32) -> Vec<u8> {
    let scope = tp::TelemetryScope {
        kind: tp::ScopeKind::Namespace as i32,
        tenant_id: tenant().as_bytes().to_vec(),
        namespace_id: ns(2).as_bytes().to_vec(),
        ..Default::default()
    };
    let actor = match shape {
        Shape::Principal => ActorForm::Principal(tp::PrincipalActor {
            principal_id: vec![0xA1; 16],
            ..Default::default()
        }),
        Shape::RowsLost | Shape::OtherKind => ActorForm::System(tp::SystemActor {
            service: "storage".into(),
        }),
    };
    let (kind_code, details) = match shape {
        Shape::OtherKind => (
            IO_REPLAY_RECORD_QUARANTINED,
            Some(tp::AuditDetails {
                details: Some(Details::IoReplayRecordQuarantined(
                    tp::IoReplayRecordQuarantined {
                        segment_id: vec![1; 16],
                        offset: 4096,
                        reason_code: 1,
                        ..Default::default()
                    },
                )),
            }),
        ),
        Shape::RowsLost | Shape::Principal => (TOP_PROTECTION_ROWS_LOST, None),
    };
    let ev = tp::AuditEvent {
        schema_version: nv_stx_telemetry::audit::SCHEMA_VERSION,
        event_id: vec![0xE1; 16],
        kind_code,
        stream: Some(tp::AuditStreamRef {
            scope: Some(scope.clone()),
            stream_kind: tp::StreamKind::T1 as i32,
            partition: vec![0, 0],
        }),
        occurred_unix_ns: 1_800_000_000_000_000_000,
        clock: Some(tp::ClockQualityStamp {
            state: tp::ClockState::Unqualified as i32,
            uncertainty_ns: None,
            policy_generation: 0,
        }),
        source: Some(tp::AuditSource {
            source: Some(Source::Live(tp::LiveSource {
                node_id: vec![0x6E; 16],
                service: "storage".into(),
                boot_epoch: 0,
                console_id: Vec::new(),
            })),
        }),
        actor: Some(tp::Actor { actor: Some(actor) }),
        target: Some(tp::AuditTarget {
            scope: Some(scope),
            ..Default::default()
        }),
        action,
        outcome: Some(tp::AuditOutcome {
            outcome: Some(Outcome::Succeeded(tp::Succeeded {})),
        }),
        mode: Some(tp::ModeStamp {
            mode: Some(Mode::Production(tp::Production {})),
        }),
        details,
        ..Default::default()
    };
    nv_stx_telemetry::audit::encode(&ev).unwrap()
}

fn outbox(class: EventClass, partition: u32, data: Vec<u8>) -> OutboxEvent {
    OutboxEvent {
        id: vec![0xE2; 16],
        r#type: event_type(class),
        time_ns: 1,
        partition,
        commit_order: 5,
        policy_generation: 1,
        data,
        ..OutboxEvent::default()
    }
}

fn rows_lost() -> OutboxEvent {
    outbox(EventClass::AuditRequired, 0, audit(Shape::RowsLost))
}

/// [`rows_lost`] whose body names commit order `order`.
fn rows_lost_at(order: u64) -> OutboxEvent {
    OutboxEvent {
        commit_order: order,
        ..rows_lost()
    }
}

fn event_key(partition: u16, order: u64, s: &MetadataScope) -> Vec<u8> {
    OutboxEventKey {
        partition,
        commit_order: order,
        event: OutboxEventId::from_bytes([0xE2; 16]).unwrap(),
    }
    .encode(s)
    .unwrap()
}

fn head_key(partition: u16, s: &MetadataScope) -> Vec<u8> {
    OutboxPartitionHeadKey { partition }.encode(s).unwrap()
}

fn gate() -> (ScopeGate, MetadataScope) {
    let s = audit_scope(2);
    (ScopeGate::new(&s).unwrap(), s)
}

/// A partition head whose next event takes `next_order`, valid under its codec (it names an event past order 1).
fn head(next_order: u64) -> OutboxPartitionHead {
    OutboxPartitionHead {
        next_order,
        last_event_id: if next_order > 1 {
            vec![0xE2; 16]
        } else {
            Vec::new()
        },
        bytes_emitted: Some(64),
    }
}

/// Partition 0's head as `emit` reads it: gated, then read as `head(next_order)` at `revision`.
fn read_head(g: &mut ScopeGate, s: &MetadataScope, next_order: u64, revision: u64) {
    let k = head_key(0, s);
    g.get::<OutboxPartitionHead>(&k).unwrap();
    g.read(
        &k,
        Some(&Versioned {
            record: head(next_order),
            revision,
        }),
    );
}

#[test]
fn s432_s6r_c_the_protection_audit_table_is_exactly_the_ruled_set() {
    assert!(restricts(ScopePurpose::ProtectionAudit));
    assert_eq!(ScopePurpose::ProtectionAudit as u8, 58);
    let mut admitted = 0usize;
    for domain in DOMAINS {
        for family in 0..=u8::MAX {
            for op in OPS {
                let want = ALLOWS.contains(&(domain, family, op));
                assert_eq!(
                    family_admitted(ScopePurpose::ProtectionAudit, domain, family, op),
                    want,
                    "{domain:?} {family:#04x} {op:?}"
                );
                admitted += usize::from(want);
            }
        }
    }
    assert_eq!(admitted, ALLOWS.len());
}

/// The fixture event is the one the gate admits (else every DENY below would pass for the wrong reason).
#[test]
fn s432_s6r_c_fixture_event_is_a_rows_lost_event() {
    assert!(rows_lost_event(&rows_lost()));
    assert!(!rows_lost_event(&outbox(
        EventClass::AuditRequired,
        0,
        audit(Shape::OtherKind)
    )));
}

/// ALLOW: the emit of one event, as CP-019's `emit_all` does it (head read, event inserted, head moved by
/// compare-and-set), and its scope is self-marked with its CommitId.
#[test]
fn s432_s6r_c_one_rows_lost_event_in_partition_0_is_admitted() {
    let (mut g, s) = gate();
    assert_eq!(
        s.self_marked_commit(),
        Some(&CommitId::from_bytes([0x58; 16]).unwrap())
    );
    assert!(s.principal().is_none());
    read_head(&mut g, &s, 5, 4);
    g.put(&event_key(0, 5, &s), &rows_lost(), Some(None))
        .unwrap();
    g.put(&head_key(0, &s), &head(6), Some(Some(4))).unwrap();
    g.at_commit().unwrap();
    // an absent head (read as order 1) is moved by insert-if-absent, also a compare-and-set
    let (mut g, s) = gate();
    g.get::<OutboxPartitionHead>(&head_key(0, &s)).unwrap();
    g.read::<OutboxPartitionHead>(&head_key(0, &s), None);
    g.put(&head_key(0, &s), &head(2), Some(None)).unwrap();
    g.put(&event_key(0, 1, &s), &rows_lost_at(1), Some(None))
        .unwrap();
    g.at_commit().unwrap();
}

/// DENY: a second event and a second head move in the same transaction.
#[test]
fn s432_s6r_c_a_second_write_in_the_same_transaction_is_refused() {
    let (mut g, s) = gate();
    read_head(&mut g, &s, 5, 4);
    g.put(&event_key(0, 5, &s), &rows_lost(), Some(None))
        .unwrap();
    scope_violation(
        g.put(&event_key(0, 5, &s), &rows_lost(), Some(None)),
        "a second event",
    );
    g.put(&head_key(0, &s), &head(6), Some(Some(4))).unwrap();
    scope_violation(
        g.put(&head_key(0, &s), &head(6), Some(Some(4))),
        "a second head move",
    );
}

/// DENY: another kind, a principal actor, a non-audit class, another partition (event and head), an event overwrite
/// and a blind head put.
#[test]
fn s432_s6r_c_only_the_one_kind_in_partition_0_by_insert() {
    let (mut g, s) = gate();
    for (what, ev) in [
        (
            "another audit kind",
            outbox(EventClass::AuditRequired, 0, audit(Shape::OtherKind)),
        ),
        (
            "a principal actor",
            outbox(EventClass::AuditRequired, 0, audit(Shape::Principal)),
        ),
        (
            "a non-audit event",
            outbox(EventClass::GcHandoff, 0, audit(Shape::RowsLost)),
        ),
        (
            "an event that names partition 3",
            outbox(EventClass::AuditRequired, 3, audit(Shape::RowsLost)),
        ),
        (
            "an event whose data is no audit event",
            outbox(EventClass::AuditRequired, 0, vec![0xFF; 8]),
        ),
    ] {
        scope_violation(g.put(&event_key(0, 5, &s), &ev, Some(None)), what);
    }
    scope_violation(
        g.put(&event_key(3, 5, &s), &rows_lost(), Some(None)),
        "an event in partition 3",
    );
    scope_violation(
        g.put(&event_key(0, 5, &s), &rows_lost(), None),
        "an event overwrite",
    );
    scope_violation(
        g.put(&event_key(0, 5, &s), &rows_lost(), Some(Some(1))),
        "an event compare-and-set",
    );
    scope_violation(
        g.get::<OutboxPartitionHead>(&head_key(3, &s)),
        "partition 3's head read",
    );
    // partition 0's head read, so the two head moves below are refused for their partition and their blindness alone
    read_head(&mut g, &s, 5, 4);
    scope_violation(
        g.put(&head_key(3, &s), &head(6), Some(Some(4))),
        "partition 3's head move",
    );
    scope_violation(g.put(&head_key(0, &s), &head(6), None), "a blind head put");
    // PRESERVE on the same gate: nothing above counted as the one event or the one head move, so the real ones are
    // still admitted
    g.put(&event_key(0, 5, &s), &rows_lost(), Some(None))
        .unwrap();
    g.put(&head_key(0, &s), &head(6), Some(Some(4))).unwrap();
    g.at_commit().unwrap();
}

/// DENY: reads of object rows (head, version, directory) and of the outbox; every range read; deletes; another
/// namespace's keys; a marker; the unchecked operations and the scope-level calls.
#[test]
fn s432_s6r_c_no_read_of_object_rows_no_other_namespace_and_no_marker() {
    let (mut g, s) = gate();
    scope_violation(
        g.get::<ObjectHead>(
            &ObjectHeadKey {
                bucket: BucketId::from_bytes([3; 16]).unwrap(),
                key: ObjectKey::from_wire_bytes(b"k").unwrap(),
            }
            .encode(&s)
            .unwrap(),
        ),
        "an object head read",
    );
    scope_violation(
        g.get::<ObjectVersion>(&version_key().encode(&s).unwrap()),
        "an object version read",
    );
    let dir = RecordDirectoryKey {
        bucket: BucketId::from_bytes([3; 16]).unwrap(),
        key: ObjectKey::from_wire_bytes(b"k").unwrap(),
        record: RecordId::from_bytes([0x5E; 16]).unwrap(),
    };
    scope_violation(
        g.get::<RecordDirectoryEntry>(&dir.encode(&s).unwrap()),
        "a record directory read",
    );
    scope_violation(
        g.get::<OutboxEvent>(&event_key(0, 5, &s)),
        "an outbox event read",
    );
    scope_violation(g.scan(0x70), "an outbox range read");
    scope_violation(g.scan(0x22), "a record directory range read");
    scope_violation(g.scan_of::<OutboxEvent>(), "a typed outbox range read");
    scope_violation(
        g.delete::<OutboxEvent>(&event_key(0, 5, &s)),
        "an outbox delete",
    );
    scope_violation(
        g.delete::<OutboxPartitionHead>(&head_key(0, &s)),
        "a head delete",
    );
    let other = audit_scope(3);
    scope_violation(
        g.put(&event_key(0, 5, &other), &rows_lost(), Some(None)),
        "another namespace's event",
    );
    scope_violation(
        g.get::<OutboxPartitionHead>(&head_key(0, &other)),
        "another namespace's head",
    );
    scope_violation(g.unchecked(), "lock ahead / guard / fenced read");
    scope_violation(g.marker(&standalone()), "commit marker");
    scope_violation(g.marker(&object_marker()), "object marker");
    scope_violation(refuse_grant_scope(&s), "resolve");
    // PRESERVE on the same gate: its one event, at the order the head read gives, is still admitted
    read_head(&mut g, &s, 5, 4);
    g.put(&event_key(0, 5, &s), &rows_lost(), Some(None))
        .unwrap();
}

/// The census and the audit scopes stay apart: the census writes nothing (PRESERVE of purpose 57), and the audit scope
/// reads none of the census's rows.
#[test]
fn s432_s6r_c_the_census_and_the_audit_scope_never_stand_in_for_each_other() {
    for (family, op) in [(0x70, Put), (0x71, Get), (0x71, Put)] {
        assert!(family_admitted(
            ScopePurpose::ProtectionAudit,
            DomainClass::Namespace,
            family,
            op
        ));
        assert!(!family_admitted(
            ScopePurpose::ProtectionCensus,
            DomainClass::Namespace,
            family,
            op
        ));
    }
    for (family, op) in [(0x22, Get), (0x22, Scan), (0x25, Get)] {
        assert!(family_admitted(
            ScopePurpose::ProtectionCensus,
            DomainClass::Namespace,
            family,
            op
        ));
        assert!(!family_admitted(
            ScopePurpose::ProtectionAudit,
            DomainClass::Namespace,
            family,
            op
        ));
    }
}

// ---- nv-stx-6e's L1 (MED): pairing at commit, advance by one, the two actions ----

/// DENY at commit: the event without the head move, the head move without the event, and neither. ALLOW: both, in
/// either order.
#[test]
fn s432_s6r_c_l1_the_event_and_the_head_move_commit_together_or_not_at_all() {
    // the event alone
    let (mut g, s) = gate();
    read_head(&mut g, &s, 5, 4);
    g.put(&event_key(0, 5, &s), &rows_lost(), Some(None))
        .unwrap();
    scope_violation(g.at_commit(), "an event without its head move");
    // the head move alone
    let (mut g, s) = gate();
    read_head(&mut g, &s, 5, 4);
    g.put(&head_key(0, &s), &head(6), Some(Some(4))).unwrap();
    scope_violation(g.at_commit(), "a head move without its event");
    // nothing written (the purpose exists only to write the pair)
    let (g, _) = gate();
    scope_violation(g.at_commit(), "an empty commit");
    let (mut g, s) = gate();
    read_head(&mut g, &s, 5, 4);
    scope_violation(g.at_commit(), "a head read and nothing written");
    // ALLOW: both, head first
    let (mut g, s) = gate();
    read_head(&mut g, &s, 5, 4);
    g.put(&head_key(0, &s), &head(6), Some(Some(4))).unwrap();
    g.put(&event_key(0, 5, &s), &rows_lost(), Some(None))
        .unwrap();
    g.at_commit().unwrap();
}

/// DENY: a head move that is not exactly one order past the head this transaction read (by two, by none, backwards),
/// one at a revision other than the one read, and one with no head read at all. ALLOW on the same gate: by one.
#[test]
fn s432_s6r_c_l1_the_head_advances_by_exactly_one_from_the_head_read() {
    let (mut g, s) = gate();
    scope_violation(
        g.put(&head_key(0, &s), &head(6), Some(Some(4))),
        "a head move with no head read",
    );
    read_head(&mut g, &s, 5, 4);
    for (what, next, rev) in [
        ("an advance by two", 7, Some(4)),
        ("an advance by none", 5, Some(4)),
        ("a move backwards", 4, Some(4)),
        ("a move at another revision", 6, Some(3)),
        ("an insert over a head read present", 6, None),
    ] {
        scope_violation(g.put(&head_key(0, &s), &head(next), Some(rev)), what);
    }
    g.put(&head_key(0, &s), &head(6), Some(Some(4))).unwrap();
    // an absent head reads as order 1: its insert must name order 2
    let (mut g, s) = gate();
    g.read::<OutboxPartitionHead>(&head_key(0, &s), None);
    scope_violation(
        g.put(&head_key(0, &s), &head(3), Some(None)),
        "an absent head moved by two",
    );
    scope_violation(
        g.put(&head_key(0, &s), &head(2), Some(Some(1))),
        "an absent head moved at a revision",
    );
    g.put(&head_key(0, &s), &head(2), Some(None)).unwrap();
    // a head read under another partition is no base for partition 0's move
    let (mut g, s) = gate();
    g.read(
        &head_key(3, &s),
        Some(&Versioned {
            record: head(5),
            revision: 4,
        }),
    );
    scope_violation(
        g.put(&head_key(0, &s), &head(6), Some(Some(4))),
        "a base read from partition 3",
    );
}

/// S4.32 S5 (nv-stx-6e's #3770 MED-1). DENY: an event at an order other than the one the head this transaction read
/// gives next (in the key, in the body, or in both, ahead and behind), and an event with no head read at all. ALLOW on
/// the same gate: the event at the head's order, and with an absent head (read as order 1) at order 1.
#[test]
fn s432_s5_the_event_takes_the_order_the_head_read_gives() {
    let (mut g, s) = gate();
    scope_violation(
        g.put(&event_key(0, 5, &s), &rows_lost(), Some(None)),
        "an event with no head read",
    );
    read_head(&mut g, &s, 5, 4);
    for (what, key_order, body_order) in [
        ("key and body far ahead (order 99 under head 5)", 99, 99),
        ("key and body one ahead", 6, 6),
        ("key and body behind", 4, 4),
        ("the key ahead, the body at the head", 6, 5),
        ("the body ahead, the key at the head", 5, 6),
    ] {
        scope_violation(
            g.put(
                &event_key(0, key_order, &s),
                &rows_lost_at(body_order),
                Some(None),
            ),
            what,
        );
    }
    g.put(&event_key(0, 5, &s), &rows_lost_at(5), Some(None))
        .unwrap();
    g.put(&head_key(0, &s), &head(6), Some(Some(4))).unwrap();
    g.at_commit().unwrap();
    // an absent head reads as order 1: the event takes order 1, and order 2 is refused
    let (mut g, s) = gate();
    g.get::<OutboxPartitionHead>(&head_key(0, &s)).unwrap();
    g.read::<OutboxPartitionHead>(&head_key(0, &s), None);
    scope_violation(
        g.put(&event_key(0, 2, &s), &rows_lost_at(2), Some(None)),
        "order 2 under an absent head",
    );
    g.put(&event_key(0, 1, &s), &rows_lost_at(1), Some(None))
        .unwrap();
}

/// DENY: a `top.protection.rows_lost` event whose action is neither 155 (raised) nor 156 (cleared). ALLOW: each of
/// the two.
#[test]
fn s432_s6r_c_l1_only_the_raised_and_cleared_actions_are_admitted() {
    for action in [155, 156] {
        let ev = outbox(
            EventClass::AuditRequired,
            0,
            audit_action(Shape::RowsLost, action),
        );
        assert!(rows_lost_event(&ev), "{action}");
        let (mut g, s) = gate();
        read_head(&mut g, &s, 5, 4);
        g.put(&event_key(0, 5, &s), &ev, Some(None)).unwrap();
    }
    // (action 0 is refused by the SEAM-18 codec itself, before any gate)
    for action in [1, 154, 157] {
        let ev = outbox(
            EventClass::AuditRequired,
            0,
            audit_action(Shape::RowsLost, action),
        );
        assert!(!rows_lost_event(&ev), "{action}");
        let (mut g, s) = gate();
        read_head(&mut g, &s, 5, 4);
        scope_violation(
            g.put(&event_key(0, 5, &s), &ev, Some(None)),
            &format!("action {action}"),
        );
    }
}

/// PRESERVE: every other purpose's commit is unaffected by the commit-time check (it answers `Ok` with nothing
/// written); only the protection audit's is refused.
#[test]
fn s432_s6r_c_l1_the_commit_check_binds_the_protection_audit_only() {
    let mut others = 0usize;
    for p in EVERY_PURPOSE {
        let s = scope(p, 2);
        let Ok(g) = ScopeGate::new(&s) else {
            continue;
        };
        if p == ScopePurpose::ProtectionAudit {
            scope_violation(g.at_commit(), "the protection audit, nothing written");
        } else {
            g.at_commit().unwrap();
            others += 1;
        }
    }
    // every purpose whose test scope opens a gate (49 of them on 22 November 2026)
    assert!(others >= 49, "{others}");
}
