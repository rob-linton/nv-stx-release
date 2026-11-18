//! S3.7 task 4a (SEAM-03 nv-stx5, SEAM-14 nv-stx7 and SEAM-18 nv-stx3 rulings of 18 November 2026): the one outbox
//! write a `FeedDelivery` transaction may make, the `ext.job.finished` audit event of the job step that ends its job.
//! Every refusal is `MD_SCOPE_VIOLATION`, at the write or at commit (`ScopeGate::marker`):
//! - ALLOW: a job read as running (or queued, for a cancel) moved to succeeded, dead-letter or cancelled, partition 0's
//!   head read and moved by compare-and-set, and one event of that job inserted there, in either write order.
//! - DENY (nv-stx3 1-4): an event with no terminal job write; another partition; a non-`audit.required` event; a
//!   blind head put. (nv-stx7) another audit kind; a principal actor; job A's move with job B's event; a move that is
//!   not non-terminal -> terminal (or of a job this transaction never read); an overwrite of an event key.
//!   (nv-stx5) an emit beside a non-terminal move; a second event; a head move without an event; any outbox delete.
//! - PRESERVE: a job step that writes no outbox row commits as before; OutboxScan stays write-free.

use super::*;
use crate::outbox::EventClass;
use crate::records::outbox::event_type;
use nv_stx_telemetry::audit::kinds::{
    EXT_JOB_FINISHED, EXT_JOB_REPLAYED, IO_REPLAY_RECORD_QUARANTINED,
};
use nv_stx_telemetry::audit::proto::{
    self as tp, actor::Actor as ActorForm, audit_details::Details, audit_outcome::Outcome,
    audit_source::Source, mode_stamp::Mode,
};

const JOB_A: [u8; 16] = [7; 16];
const JOB_B: [u8; 16] = [8; 16];

fn code(s: JobState) -> u32 {
    u32::from(s.code())
}

/// A Job `0x82` body its codec accepts (a held lease, fence 2), in `state`.
fn job(id: [u8; 16], state: JobState) -> Job {
    Job {
        job_id: id.to_vec(),
        kind: crate::records::job::JOB_KIND_HOOK_DELIVERY,
        hook: "object.committed".into(),
        state: code(state),
        fence: 2,
        lease_holder: vec![0x48; 16],
        input_order: 5,
        ..Job::default()
    }
}

/// The job fixture decodes, so the moves below are judged on their states.
#[test]
fn s37_4a_fixture_job_decodes() {
    assert_eq!(
        job_of(&job(JOB_A, JobState::Running)).map(|j| j.state),
        Some(code(JobState::Running))
    );
}

fn job_key(id: [u8; 16], s: &MetadataScope) -> Vec<u8> {
    JobKey {
        job: JobId::from_bytes(id).unwrap(),
    }
    .encode(s)
    .unwrap()
}

/// The shape of the audit event under test.
#[derive(Clone, Copy)]
enum Shape {
    /// `ext.job.finished` by the system actor `storage` (the admitted one).
    Finished,
    /// `ext.job.finished` by a principal.
    Principal,
    /// Another audit kind of the namespace stream (`io.replay.record_quarantined`).
    OtherKind,
    /// (S3.7, SEAM-18 ruling R45) `ext.job.replayed` by the system actor `storage`: a dead-letter replay's event.
    Replayed,
}

/// A SEAM-18 event its codec accepts, of `shape`, naming `job`.
fn audit(shape: Shape, job: [u8; 16]) -> Vec<u8> {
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
        Shape::Finished | Shape::OtherKind | Shape::Replayed => {
            ActorForm::System(tp::SystemActor {
                service: "storage".into(),
            })
        }
    };
    let (kind_code, details) = match shape {
        Shape::OtherKind => (
            IO_REPLAY_RECORD_QUARANTINED,
            Details::IoReplayRecordQuarantined(tp::IoReplayRecordQuarantined {
                segment_id: vec![1; 16],
                offset: 4096,
                reason_code: 1,
                ..Default::default()
            }),
        ),
        Shape::Replayed => (
            EXT_JOB_REPLAYED,
            Details::ExtJobReplayed(tp::ExtJobReplayed {
                job_id: job.to_vec(),
                hook: "object.committed".into(),
                replays: 1,
                lease_fence: 2,
                last_outcome_code: "EXT_PROVIDER_UNAVAILABLE".into(),
                ..Default::default()
            }),
        ),
        Shape::Finished | Shape::Principal => (
            EXT_JOB_FINISHED,
            Details::ExtJobFinished(tp::ExtJobFinished {
                job_id: job.to_vec(),
                hook: "object.committed".into(),
                outcome: tp::ExtJobOutcome::Succeeded as i32,
                lease_fence: 2,
                attempts: 1,
                ..Default::default()
            }),
        ),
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
            resource_kind: "bucket".into(),
            resource_id: vec![3; 16],
        }),
        action: 131,
        outcome: Some(tp::AuditOutcome {
            outcome: Some(Outcome::Succeeded(tp::Succeeded {})),
        }),
        mode: Some(tp::ModeStamp {
            mode: Some(Mode::Production(tp::Production {})),
        }),
        details: Some(tp::AuditDetails {
            details: Some(details),
        }),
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

/// The gate of one delivery transaction and its scope.
fn feed() -> (ScopeGate, MetadataScope) {
    let s = scope(ScopePurpose::FeedDelivery, 2);
    (ScopeGate::new(&s).unwrap(), s)
}

/// `job` read at `from` (revision 4) and written at `to` by compare-and-set, as `Jobs::step` does.
fn step(g: &mut ScopeGate, s: &MetadataScope, id: [u8; 16], from: JobState, to: JobState) {
    let k = job_key(id, s);
    g.get::<Job>(&k).unwrap();
    g.read::<Job>(
        &k,
        Some(&Versioned {
            record: job(id, from),
            revision: 4,
        }),
    );
    g.put(&k, &job(id, to), Some(Some(4))).unwrap();
}

/// Partition 0's head read and moved by compare-and-set, as `GuardedTxn::emit` does.
fn head(g: &mut ScopeGate, s: &MetadataScope) {
    let k = head_key(0, s);
    g.get::<OutboxPartitionHead>(&k).unwrap();
    g.put(&k, &OutboxPartitionHead::default(), Some(Some(7)))
        .unwrap();
}

/// The admitted event of `job`, inserted into partition 0.
fn emit(g: &mut ScopeGate, s: &MetadataScope, id: [u8; 16]) -> Result<(), MdError> {
    g.put(
        &event_key(0, 5, s),
        &outbox(EventClass::AuditRequired, 0, audit(Shape::Finished, id)),
        Some(None),
    )
}

/// The fixture's events are ones the SEAM-18 codec accepts, so each DENY below is the gate's rule, not a codec refusal.
#[test]
fn s37_4a_fixture_events_decode() {
    for shape in [
        Shape::Finished,
        Shape::Principal,
        Shape::OtherKind,
        Shape::Replayed,
    ] {
        if let Err(e) = nv_stx_telemetry::audit::decode(&audit(shape, JOB_A)) {
            panic!("fixture refused: {}", e.reason());
        }
    }
}

/// ALLOW: each terminal move of a job this transaction read as non-terminal commits with its one event, whatever the
/// write order (the pairing is checked at commit).
#[test]
fn s37_4a_grant_finish_commits_the_job_and_its_one_audit_event() {
    for (from, to) in [
        (JobState::Running, JobState::Succeeded),
        (JobState::Running, JobState::DeadLetter),
        (JobState::Leased, JobState::Cancelled),
        (JobState::Queued, JobState::Cancelled),
    ] {
        let (mut g, s) = feed();
        step(&mut g, &s, JOB_A, from, to);
        head(&mut g, &s);
        emit(&mut g, &s, JOB_A).unwrap();
        g.marker(&standalone()).unwrap();
        // the event and head first, the job's move last
        let (mut g, s) = feed();
        head(&mut g, &s);
        emit(&mut g, &s, JOB_A).unwrap();
        step(&mut g, &s, JOB_A, from, to);
        g.marker(&standalone()).unwrap();
    }
}

/// PRESERVE: a job step that writes no outbox row (a heartbeat, a checkpoint, a retry) commits as before.
#[test]
fn s37_4a_a_step_without_an_audit_event_is_unchanged() {
    let (mut g, s) = feed();
    step(&mut g, &s, JOB_A, JobState::Running, JobState::Retryable);
    g.marker(&standalone()).unwrap();
    let (mut g, s) = feed();
    step(&mut g, &s, JOB_A, JobState::Running, JobState::Succeeded);
    g.marker(&standalone()).unwrap();
}

/// DENY (nv-stx3 1): an event with no terminal job write in its transaction is refused at commit.
#[test]
fn s37_4a_deny_an_event_without_a_terminal_job_write() {
    let (mut g, s) = feed();
    head(&mut g, &s);
    emit(&mut g, &s, JOB_A).unwrap();
    scope_violation(g.marker(&standalone()), "audit without a job write");
}

/// DENY (nv-stx3 2): another partition's event, head read or head move.
#[test]
fn s37_4a_deny_another_partition() {
    let (mut g, s) = feed();
    step(&mut g, &s, JOB_A, JobState::Running, JobState::Succeeded);
    scope_violation(
        g.put(
            &event_key(1, 5, &s),
            &outbox(EventClass::AuditRequired, 1, audit(Shape::Finished, JOB_A)),
            Some(None),
        ),
        "an event in partition 1",
    );
    scope_violation(
        g.put(
            &event_key(1, 5, &s),
            &outbox(EventClass::AuditRequired, 0, audit(Shape::Finished, JOB_A)),
            Some(None),
        ),
        "a partition-1 key carrying a partition-0 body",
    );
    scope_violation(
        g.get::<OutboxPartitionHead>(&head_key(1, &s)),
        "partition 1's head read",
    );
    scope_violation(
        g.put(
            &head_key(1, &s),
            &OutboxPartitionHead::default(),
            Some(Some(7)),
        ),
        "partition 1's head move",
    );
}

/// DENY (nv-stx3 3): an event of another class, with the same bytes.
#[test]
fn s37_4a_deny_a_non_audit_event() {
    let (mut g, s) = feed();
    step(&mut g, &s, JOB_A, JobState::Running, JobState::Succeeded);
    scope_violation(
        g.put(
            &event_key(0, 5, &s),
            &outbox(
                EventClass::ObjectCommitted,
                0,
                audit(Shape::Finished, JOB_A),
            ),
            Some(None),
        ),
        "an object.committed event",
    );
}

/// DENY (nv-stx3 4, nv-stx5 C2): partition 0's head moved by a plain put, never by compare-and-set; and any delete.
#[test]
fn s37_4a_deny_a_blind_head_put_and_any_outbox_delete() {
    let (mut g, s) = feed();
    scope_violation(
        g.put(&head_key(0, &s), &OutboxPartitionHead::default(), None),
        "a blind head put",
    );
    scope_violation(
        g.delete::<OutboxPartitionHead>(&head_key(0, &s)),
        "a head delete",
    );
    scope_violation(
        g.delete::<OutboxEvent>(&event_key(0, 5, &s)),
        "an event delete",
    );
}

/// DENY (nv-stx7 1): another audit kind, even of the namespace stream by the system actor.
#[test]
fn s37_4a_deny_another_audit_kind() {
    let (mut g, s) = feed();
    step(&mut g, &s, JOB_A, JobState::Running, JobState::Succeeded);
    scope_violation(
        g.put(
            &event_key(0, 5, &s),
            &outbox(EventClass::AuditRequired, 0, audit(Shape::OtherKind, JOB_A)),
            Some(None),
        ),
        "io.replay.record_quarantined",
    );
    // and bytes its codec refuses
    scope_violation(
        g.put(
            &event_key(0, 5, &s),
            &outbox(EventClass::AuditRequired, 0, vec![0xFF; 8]),
            Some(None),
        ),
        "an undecodable event",
    );
}

/// (S3.7, SEAM-18 ruling R45) DENY: a dead-letter replay (dead-letter -> queued) and its `ext.job.replayed` event are
/// never a `FeedDelivery` write: the replay is the feed's timed revive under the maintenance scope, so the grant's one
/// admitted event stays `ext.job.finished` and the gate is unchanged. ALLOW: the maintenance scope (`GcPlanning`, which
/// the revive opens) admits the replay's job write and its event in partition 0, as before.
#[test]
fn s37_r45_deny_a_replayed_event_under_a_grant_and_allow_it_under_maintenance() {
    // DENY
    let (mut g, s) = feed();
    step(&mut g, &s, JOB_A, JobState::DeadLetter, JobState::Queued);
    scope_violation(
        g.put(
            &event_key(0, 5, &s),
            &outbox(EventClass::AuditRequired, 0, audit(Shape::Replayed, JOB_A)),
            Some(None),
        ),
        "ext.job.replayed under FeedDelivery",
    );
    // ALLOW
    let s = scope(ScopePurpose::GcPlanning, 2);
    let mut g = ScopeGate::new(&s).unwrap();
    let k = job_key(JOB_A, &s);
    g.get::<Job>(&k).unwrap();
    g.put(&k, &job(JOB_A, JobState::Queued), Some(Some(4)))
        .unwrap();
    let hk = head_key(0, &s);
    g.get::<OutboxPartitionHead>(&hk).unwrap();
    g.put(&hk, &OutboxPartitionHead::default(), Some(Some(7)))
        .unwrap();
    g.put(
        &event_key(0, 5, &s),
        &outbox(EventClass::AuditRequired, 0, audit(Shape::Replayed, JOB_A)),
        Some(None),
    )
    .unwrap();
    g.marker(&standalone()).unwrap();
}

/// DENY (nv-stx7 2): the event of a grant transaction never names a principal.
#[test]
fn s37_4a_deny_a_principal_actor() {
    let (mut g, s) = feed();
    step(&mut g, &s, JOB_A, JobState::Running, JobState::Succeeded);
    scope_violation(
        g.put(
            &event_key(0, 5, &s),
            &outbox(EventClass::AuditRequired, 0, audit(Shape::Principal, JOB_A)),
            Some(None),
        ),
        "a principal actor",
    );
}

/// DENY (nv-stx7 3, nv-stx5 C3): job A's terminal move with job B's event, refused at commit.
#[test]
fn s37_4a_deny_another_jobs_event() {
    let (mut g, s) = feed();
    step(&mut g, &s, JOB_A, JobState::Running, JobState::Succeeded);
    head(&mut g, &s);
    emit(&mut g, &s, JOB_B).unwrap();
    scope_violation(g.marker(&standalone()), "job A's move, job B's event");
}

/// DENY (nv-stx7 3, nv-stx5 C5 (5)): a move that is not non-terminal -> terminal: running -> retryable, a terminal job
/// rewritten, and a job this transaction never read.
#[test]
fn s37_4a_deny_an_event_beside_a_move_that_does_not_end_the_job() {
    for (from, to) in [
        (JobState::Running, JobState::Retryable),
        (JobState::Running, JobState::Running),
        (JobState::Succeeded, JobState::Succeeded),
        (JobState::DeadLetter, JobState::Cancelled),
    ] {
        let (mut g, s) = feed();
        step(&mut g, &s, JOB_A, from, to);
        head(&mut g, &s);
        emit(&mut g, &s, JOB_A).unwrap();
        scope_violation(g.marker(&standalone()), "not a terminal move");
    }
    let (mut g, s) = feed();
    g.put(
        &job_key(JOB_A, &s),
        &job(JOB_A, JobState::Succeeded),
        Some(Some(4)),
    )
    .unwrap();
    head(&mut g, &s);
    emit(&mut g, &s, JOB_A).unwrap();
    scope_violation(g.marker(&standalone()), "a job never read");
}

/// DENY (nv-stx7, nv-stx5 C5 (7)): an event key is inserted, never overwritten; and one event per transaction.
#[test]
fn s37_4a_deny_an_overwrite_and_a_second_event() {
    let (mut g, s) = feed();
    step(&mut g, &s, JOB_A, JobState::Running, JobState::Succeeded);
    let body = outbox(EventClass::AuditRequired, 0, audit(Shape::Finished, JOB_A));
    scope_violation(
        g.put(&event_key(0, 5, &s), &body, None),
        "a plain event put",
    );
    scope_violation(
        g.put(&event_key(0, 5, &s), &body, Some(Some(3))),
        "an event overwrite",
    );
    emit(&mut g, &s, JOB_A).unwrap();
    scope_violation(
        g.put(&event_key(0, 6, &s), &body, Some(None)),
        "a second event",
    );
}

/// DENY (nv-stx5): partition 0's head moved with no event, refused at commit.
#[test]
fn s37_4a_deny_a_head_move_without_an_event() {
    let (mut g, s) = feed();
    step(&mut g, &s, JOB_A, JobState::Running, JobState::Succeeded);
    head(&mut g, &s);
    scope_violation(g.marker(&standalone()), "a head move without an event");
}

/// PRESERVE (nv-stx7 6): OutboxScan stays write-free, even for the admitted event and a terminal move.
#[test]
fn s37_4a_outbox_scan_still_writes_nothing() {
    let s = scope(ScopePurpose::OutboxScan, 2);
    let mut g = ScopeGate::new(&s).unwrap();
    scope_violation(
        g.get::<OutboxPartitionHead>(&head_key(0, &s)),
        "OutboxScan head read",
    );
    scope_violation(emit(&mut g, &s, JOB_A), "OutboxScan event insert");
    scope_violation(
        g.put(
            &job_key(JOB_A, &s),
            &job(JOB_A, JobState::Succeeded),
            Some(Some(4)),
        ),
        "OutboxScan job write",
    );
}
