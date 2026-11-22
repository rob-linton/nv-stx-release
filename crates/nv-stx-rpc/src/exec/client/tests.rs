//! Both halves of the lb operation machine (SEAM-08 0.6 §3.13, §3.14 "LB-side operation state machine", §3.17,
//! §3.19). Each expected transition is quoted from the seam, not derived from the code.
#![allow(
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use core::num::NonZeroU64;

use super::*;
use crate::permit::PermitKey;
use crate::proto::exec::*;
use crate::proto::{EnvelopeScope, InstanceRef};

const TENANT: [u8; 16] = [0x11; 16];
const NS: [u8; 16] = [0x22; 16];
const COMMIT: [u8; 16] = [0xC0; 16];
const GEN: [u8; 16] = [0x77; 16];

fn scope() -> EnvelopeScope {
    EnvelopeScope {
        tenant: TENANT.to_vec(),
        namespace: NS.to_vec(),
        profile_id: vec![0x33; 16],
        profile_version: 1,
        policy_generation: 4,
        namespace_epoch: 2,
        storage_format_version: 1,
    }
}

fn exec_ref() -> ExecutionRef {
    ExecutionRef {
        worker: vec![0x99; 16],
        instance_generation: 3,
        execution_generation: 41,
    }
}

fn head() -> ResolvedHead {
    ResolvedHead {
        internal_generation: GEN.to_vec(),
        length: 10,
        etag: b"\"e\"".to_vec(),
    }
}

fn token() -> Option<PayloadChannelToken> {
    Some(PayloadChannelToken {
        namespace: NS.to_vec(),
        token: vec![0xAB; 32],
        ttl_ms: 10_000,
    })
}

fn accepted_put() -> Accepted {
    Accepted {
        exec: Some(exec_ref()),
        commit_id: COMMIT.to_vec(),
        windows: vec![WindowGrantEntry {
            window_seq: 0,
            remote_window: vec![],
        }],
        head: None,
        payload_bind: token(),
        served_inline: false,
        first_granted_seq: 0,
    }
}

fn accepted_read(h: &ResolvedHead) -> Accepted {
    Accepted {
        exec: Some(exec_ref()),
        commit_id: vec![],
        windows: vec![],
        head: Some(HeadConfirm {
            internal_generation: h.internal_generation.clone(),
            length: h.length,
            representation: vec![],
            etag: h.etag.clone(),
            ..HeadConfirm::default()
        }),
        payload_bind: token(),
        served_inline: false,
        first_granted_seq: 0,
    }
}

fn grant() -> CreditGrant {
    CreditGrant {
        grant_id: 9,
        credits: 1,
        staging_bytes: 1 << 20,
        ttl_ms: 2_000,
    }
}

fn key() -> PermitKey {
    PermitKey::new([0x6B; 16], NonZeroU64::new(3).expect("nz"), [0x4B; 32])
}

fn permit(actual_len: u64) -> FinalValidationPermit {
    FinalValidationPermit {
        permit_id: vec![0xDD; 16],
        tenant: TENANT.to_vec(),
        namespace: NS.to_vec(),
        target: Some(PermitTarget {
            kind: Some(permit_target::Kind::Put(PermitPut {
                commit_id: COMMIT.to_vec(),
            })),
        }),
        exec: Some(exec_ref()),
        actual_len,
        digest: Some(Digest {
            alg: 1,
            value: vec![0xEE; 32],
        }),
        content_md5: vec![0x5D; 16],
        checksums: vec![],
        validated: 0b11,
        issuer: Some(InstanceRef {
            instance_id: vec![0x12; 16],
            generation: 1,
        }),
        auth: None,
    }
}

fn committed(commit: &[u8]) -> CommittedOutcome {
    CommittedOutcome {
        internal_generation: GEN.to_vec(),
        public_version_id: b"null".to_vec(),
        etag: b"\"e\"".to_vec(),
        commit_id: commit.to_vec(),
        delete_marker: false,
    }
}

fn completed(kind: outcome::Kind) -> Completed {
    Completed {
        outcome: Some(Outcome { kind: Some(kind) }),
        audit: Some(AuditEvidence {
            required: false,
            persisted: vec![],
        }),
    }
}

fn dispatched_put() -> Operation {
    let mut op = Operation::put(scope());
    op.reserve().expect("reserve");
    assert_eq!(op.credit_granted(&grant()), Ok(Step::Dispatch));
    op
}

fn streaming_put() -> Operation {
    let mut op = dispatched_put();
    assert_eq!(op.on_accepted(&accepted_put()), Ok(Step::Continue));
    op
}

fn permit_sent_put() -> Operation {
    let mut op = streaming_put();
    op.window_posted(0, 4).expect("w0");
    op.window_posted(4, 6).expect("w1");
    assert!(matches!(
        op.finish_body(permit(10), &key()),
        Ok(Step::Send(_))
    ));
    op
}

fn streaming_read() -> Operation {
    let mut op = Operation::read(scope(), head(), 10);
    op.reserve().expect("reserve");
    op.credit_granted(&grant()).expect("grant");
    assert_eq!(
        op.on_accepted(&accepted_read(&head())),
        Ok(Step::HeadersMayBeSent)
    );
    op
}

fn posted(offset: u64, len: u32) -> WindowPosted {
    WindowPosted {
        seq: 0,
        logical_offset: offset,
        len,
        window: vec![],
        crc32c: 0,
    }
}

#[test]
fn put_happy_path_reaches_committed() {
    // §3.14: Dispatched → Streaming (Accepted) → PermitSent (body validated) → Completed.
    let mut op = streaming_put();
    op.window_posted(0, 4).expect("w0");
    op.window_posted(4, 6).expect("w1");
    let Ok(Step::Send(events)) = op.finish_body(permit(10), &key()) else {
        panic!("StreamEnd and permit");
    };
    // StreamEnd(total) before the permit, the permit signed under the session key (§3.14, §3.28).
    assert_eq!(
        events[0].event,
        Some(stream_event::Event::StreamEnd(StreamEnd { total_len: 10 }))
    );
    let Some(stream_event::Event::FinalValidationPermit(p)) = &events[1].event else {
        panic!("permit second");
    };
    assert_eq!(p.auth.as_ref().expect("auth").alg, 1);
    assert_eq!(op.state(), State::PermitSent);
    let done = op.on_completed(&completed(outcome::Kind::Committed(committed(&COMMIT))));
    assert_eq!(
        done,
        Ok(Step::Done(outcome::Kind::Committed(committed(&COMMIT))))
    );
    assert_eq!(op.state(), State::Completed);
}

/// OD-RPC-15 (b), bit 12. PRESERVE: `reserve_inline` goes straight to `Dispatched` (no `ReserveCredits` trip); an
/// inline Dispatch's `DECLINED_OVERLOAD` before `Accepted` is the reservation's decline and takes the single
/// alternate, and a second one is an overload. DENY: `reserve_inline` is refused outside `Selecting`, and on an
/// explicit grant's Dispatch a `DECLINED_OVERLOAD` still fails (unchanged).
#[test]
fn an_inline_reservation_dispatches_at_once_and_its_decline_takes_the_alternate() {
    let mut op = Operation::put(scope());
    assert_eq!(op.reserve_inline(), Ok(Step::Dispatch));
    assert_eq!(op.state(), State::Dispatched);
    assert!(op.reserve_inline().is_err(), "only from Selecting");
    assert_eq!(
        op.rejected_before_accepted(RpcStatus::DeclinedOverload),
        Ok(Step::Reselect)
    );
    assert_eq!(op.state(), State::Selecting);
    assert_eq!(op.reserve_inline(), Ok(Step::Dispatch));
    assert_eq!(
        op.rejected_before_accepted(RpcStatus::DeclinedOverload),
        Ok(Step::Overloaded)
    );
    // an explicit grant's Dispatch: an overload refusal is not a reservation decline
    let mut op = dispatched_put();
    assert_eq!(
        op.rejected_before_accepted(RpcStatus::DeclinedOverload),
        Ok(Step::Fail(Failure::Status(RpcStatus::DeclinedOverload)))
    );
}

#[test]
fn the_single_alternate() {
    // §3.19 row 2 and §3.14 "Reserving → Selecting: declined (once; the single alternate)" (PRESERVE) and
    // "Reserving → Overloaded: declined twice" (DENY).
    let mut op = Operation::put(scope());
    op.reserve().expect("reserve");
    assert_eq!(
        op.reserve_declined(RpcStatus::DeclinedOverload),
        Ok(Step::Reselect)
    );
    assert_eq!(op.state(), State::Selecting);
    op.reserve().expect("reserve again");
    assert_eq!(
        op.reserve_declined(RpcStatus::DeclinedIneligible),
        Ok(Step::Overloaded)
    );
    assert_eq!(op.state(), State::Overloaded);
    // §3.19 row 3: a rejection before execution also uses the alternate; after a decline it is an overload.
    for status in [
        RpcStatus::StaleGeneration,
        RpcStatus::Draining,
        RpcStatus::DeclinedIneligible,
    ] {
        let mut op = dispatched_put();
        assert_eq!(op.rejected_before_accepted(status), Ok(Step::Reselect));
        op.reserve().expect("reserve");
        op.credit_granted(&grant()).expect("grant");
        assert_eq!(op.rejected_before_accepted(status), Ok(Step::Overloaded));
    }
    // §3.14 "Dispatched → Failed: FAILED before Accepted (W1 reject)": no alternate for a refusal.
    let mut op = dispatched_put();
    assert_eq!(
        op.rejected_before_accepted(RpcStatus::Failed),
        Ok(Step::Fail(Failure::Status(RpcStatus::Failed)))
    );
    // A decline with an unrelated status fails rather than reselecting.
    let mut op = Operation::put(scope());
    op.reserve().expect("reserve");
    assert_eq!(
        op.reserve_declined(RpcStatus::NamespaceMismatch),
        Ok(Step::Fail(Failure::Status(RpcStatus::NamespaceMismatch)))
    );
    // OK is never a rejection.
    let mut op = dispatched_put();
    assert!(op.rejected_before_accepted(RpcStatus::Ok).is_err());
}

#[test]
fn dispatch_timeout_cancels_then_reselects_once() {
    // §3.19 row 4: no answer within budget → CANCEL; writes without Accepted may reselect; consumes the alternate.
    let mut op = dispatched_put();
    let (c, step) = op.dispatch_timeout().expect("timeout");
    assert_eq!(c.reason, CANCEL_DEADLINE);
    assert_eq!(step, Step::Reselect);
    op.reserve().expect("reserve");
    op.credit_granted(&grant()).expect("grant");
    let (_, step) = op.dispatch_timeout().expect("timeout");
    assert_eq!(step, Step::Overloaded);
}

#[test]
fn get_headers_only_after_a_matching_head() {
    // §3.13: "The LB sends HTTP response headers only after Accepted with a HeadConfirm that matches the resolved
    // head" (PRESERVE), and INV-RPC-14 (DENY: another generation, length or ETag cancels).
    let _ = streaming_read();
    type M = fn(&mut ResolvedHead);
    #[rustfmt::skip]
    let other: &[(&str, M)] = &[
        ("generation", |h| h.internal_generation = vec![0x78; 16]),
        ("length", |h| h.length = 11),
        ("etag", |h| h.etag = b"\"f\"".to_vec()),
    ];
    for (what, m) in other {
        let mut h = head();
        m(&mut h);
        let mut op = Operation::read(scope(), head(), 10);
        op.reserve().expect("reserve");
        op.credit_granted(&grant()).expect("grant");
        let step = op.on_accepted(&accepted_read(&h)).expect(what);
        assert!(
            matches!(step, Step::Cancel(_, Failure::HeadMismatch)),
            "{what}: {step:?}"
        );
        assert_eq!(op.state(), State::Failed, "{what}");
    }
}

#[test]
fn get_happy_path_and_byte_rules() {
    // §3.13: windows, StreamEnd(total_len), Completed(ReadDone).
    let mut op = streaming_read();
    op.on_window_posted(&posted(0, 4)).expect("w0");
    op.client_bytes_sent().expect("first byte");
    op.on_window_posted(&posted(4, 6)).expect("w1");
    op.on_stream_end(&StreamEnd { total_len: 10 }).expect("end");
    let done = op.on_completed(&completed(outcome::Kind::ReadDone(ReadDone {
        bytes_sent: 10,
        checksum_verified: true,
    })));
    assert!(matches!(done, Ok(Step::Done(outcome::Kind::ReadDone(_)))));
    // DENY: a gap, an overlap, past the expected bytes, a short StreamEnd, a ReadDone count that differs.
    let mut op = streaming_read();
    assert!(matches!(
        op.on_window_posted(&posted(1, 4)),
        Err(OrderError::Bytes { .. })
    ));
    let mut op = streaming_read();
    op.on_window_posted(&posted(0, 4)).expect("w0");
    assert!(op.on_window_posted(&posted(2, 4)).is_err(), "overlap");
    assert!(op.on_window_posted(&posted(4, 7)).is_err(), "past 10");
    assert!(
        op.on_stream_end(&StreamEnd { total_len: 4 }).is_err(),
        "short"
    );
    let mut op = streaming_read();
    op.on_window_posted(&posted(0, 10)).expect("all");
    op.on_stream_end(&StreamEnd { total_len: 10 }).expect("end");
    assert!(
        op.on_completed(&completed(outcome::Kind::ReadDone(ReadDone {
            bytes_sent: 9,
            checksum_verified: true,
        })))
        .is_err()
    );
    // A ranged GET counts against the range length, not the object length.
    let mut op = Operation::read(scope(), head(), 3);
    op.reserve().expect("reserve");
    op.credit_granted(&grant()).expect("grant");
    op.on_accepted(&accepted_read(&head())).expect("accepted");
    assert!(
        op.on_window_posted(&posted(0, 4)).is_err(),
        "past the range"
    );
    op.on_window_posted(&posted(0, 3)).expect("range");
    op.on_stream_end(&StreamEnd { total_len: 3 })
        .expect("range end");
    // Per SEAM-09 §3.9, a ranged GET's windows carry the object offset, from the range's first byte
    let ranged = || {
        let mut op = Operation::read_range(scope(), head(), 4, 5);
        op.reserve().expect("reserve");
        op.credit_granted(&grant()).expect("grant");
        op.on_accepted(&accepted_read(&head())).expect("accepted");
        op
    };
    let mut op = ranged();
    op.on_window_posted(&posted(4, 2)).expect("from 4");
    op.on_window_posted(&posted(6, 3)).expect("to 8");
    op.on_stream_end(&StreamEnd { total_len: 5 })
        .expect("ranged end");
    // DENY: a window from object offset 0, or before the range, or past its end
    assert!(ranged().on_window_posted(&posted(0, 2)).is_err(), "from 0");
    assert!(ranged().on_window_posted(&posted(3, 2)).is_err(), "before");
    assert!(ranged().on_window_posted(&posted(4, 6)).is_err(), "past");
}

/// B3: an unresolved GET adopts the worker's `HeadConfirm` at `Accepted` and then holds every window to it: the whole
/// object when `served` is absent, else exactly the served range from its first byte. DENY: windows outside the adopted
/// head, and an Accepted with no head.
#[test]
fn b3_an_unresolved_get_adopts_the_confirmed_head_and_its_served_range() {
    let unresolved = |served: Option<ByteRange>| {
        let mut op = Operation::read_unresolved(scope());
        op.reserve().expect("reserve");
        op.credit_granted(&grant()).expect("grant");
        let mut a = accepted_read(&head());
        if let Some(h) = a.head.as_mut() {
            h.served = served;
        }
        assert_eq!(op.on_accepted(&a), Ok(Step::HeadersMayBeSent));
        op
    };
    // PRESERVE: the whole object (length 10)
    let mut op = unresolved(None);
    op.on_window_posted(&posted(0, 10)).expect("whole");
    op.on_stream_end(&StreamEnd { total_len: 10 })
        .expect("whole end");
    // PRESERVE: the served range [4, 9)
    let range = || {
        unresolved(Some(ByteRange {
            start: 4,
            end_exclusive: 9,
        }))
    };
    let mut op = range();
    op.on_window_posted(&posted(4, 5)).expect("served");
    op.on_stream_end(&StreamEnd { total_len: 5 })
        .expect("served end");
    // DENY: outside the adopted head
    assert!(unresolved(None).on_window_posted(&posted(0, 11)).is_err());
    assert!(range().on_window_posted(&posted(0, 5)).is_err(), "from 0");
    assert!(range().on_window_posted(&posted(4, 6)).is_err(), "past");
    // DENY: an Accepted without a head
    let mut op = Operation::read_unresolved(scope());
    op.reserve().expect("reserve");
    op.credit_granted(&grant()).expect("grant");
    let mut a = accepted_read(&head());
    a.head = None;
    assert!(op.on_accepted(&a).is_err());
}

#[test]
fn a_get_completed_needs_its_audit_evidence() {
    // §3.28 / exec.proto: `Completed.audit` is required on every Completed, a GET's ReadDone included. The b1 shape of 6
    // November 2026: one 4096-byte window, StreamEnd(4096), then Completed(ReadDone{4096}).
    let one_window = || {
        let mut op = Operation::read(scope(), head(), 4096);
        op.reserve().expect("reserve");
        op.credit_granted(&grant()).expect("grant");
        assert_eq!(
            op.on_accepted(&accepted_read(&head())),
            Ok(Step::HeadersMayBeSent)
        );
        op.on_window_posted(&posted(0, 4096)).expect("the window");
        op.on_stream_end(&StreamEnd { total_len: 4096 })
            .expect("end");
        op
    };
    let read_done = outcome::Kind::ReadDone(ReadDone {
        bytes_sent: 4096,
        checksum_verified: false,
    });
    // ALLOW: with audit evidence (required: false, nothing persisted) the read is done
    assert!(matches!(
        one_window().on_completed(&completed(read_done.clone())),
        Ok(Step::Done(outcome::Kind::ReadDone(_)))
    ));
    // DENY: the same Completed with no audit is refused, and the refusal names the field
    let mut bare = completed(read_done);
    bare.audit = None;
    assert_eq!(
        one_window().on_completed(&bare),
        Err(OrderError::Invalid(ExecError::Missing { field: "audit" }))
    );
}

#[test]
fn put_order_rules() {
    // Completed before PermitSent is refused (§3.14: "PermitSent → Completed").
    let mut op = streaming_put();
    assert!(matches!(
        op.on_completed(&completed(outcome::Kind::Committed(committed(&COMMIT)))),
        Err(OrderError::NotNow { .. })
    ));
    // The permit's actual_len must be the bytes posted (§3.14 permit table).
    let mut op = streaming_put();
    op.window_posted(0, 4).expect("w0");
    assert!(matches!(
        op.finish_body(permit(5), &key()),
        Err(OrderError::Invalid(ExecError::PermitBinding {
            field: "actual_len"
        }))
    ));
    assert_eq!(op.state(), State::Streaming, "nothing sent on a refusal");
    // Windows continue the stream and are never empty.
    let mut op = streaming_put();
    assert!(op.window_posted(1, 4).is_err());
    assert!(op.window_posted(0, 0).is_err());
    // finish_body before Accepted, or windows before Accepted, are refused.
    let mut op = dispatched_put();
    assert!(op.window_posted(0, 4).is_err());
    assert!(op.finish_body(permit(0), &key()).is_err());
    // A Completed for another commit is refused.
    let mut op = permit_sent_put();
    assert!(
        op.on_completed(&completed(outcome::Kind::Committed(committed(&[0xC1; 16]))))
            .is_err()
    );
    // Window events: only while streaming; a grant never after StreamEnd.
    let grant_ev = stream_event::Event::WindowGrant(WindowGrant { grants: vec![] });
    let release_ev = stream_event::Event::WindowReleased(WindowReleased { seq: 0 });
    let mut op = dispatched_put();
    assert!(
        op.on_window_event(&grant_ev).is_err(),
        "grant before Accepted"
    );
    let mut op = streaming_put();
    assert_eq!(op.on_window_event(&grant_ev), Ok(Step::Continue));
    assert_eq!(op.on_window_event(&release_ev), Ok(Step::Continue));
    let mut op = permit_sent_put();
    assert!(
        op.on_window_event(&grant_ev).is_err(),
        "grant after StreamEnd"
    );
    assert_eq!(op.on_window_event(&release_ev), Ok(Step::Continue));
    op.on_completed(&completed(outcome::Kind::Committed(committed(&COMMIT))))
        .expect("done");
    assert!(op.on_window_event(&release_ev).is_err(), "after Completed");
}

#[test]
fn uncertain_put_reconciles_and_never_replays() {
    // §3.19 row 7 / INV-RPC-07: permit delivered, session lost → Reconcile(commit_id, fence = true).
    let mut op = permit_sent_put();
    assert_eq!(
        op.session_lost(),
        Ok(Step::Reconcile(Reconcile {
            commit_id: COMMIT.to_vec(),
            fence_if_unpublished: true,
            ..Reconcile::default()
        }))
    );
    assert_eq!(op.state(), State::Uncertain);
    // A body or a window can never be sent again.
    assert!(op.window_posted(10, 1).is_err());
    assert!(op.finish_body(permit(10), &key()).is_err());
    // Committed → Completed.
    let r = ReconcileResult {
        outcome: Some(reconcile_result::Outcome::Committed(committed(&COMMIT))),
    };
    assert!(matches!(op.on_reconcile_result(&r), Ok(Step::Done(_))));
    // Fenced → Failed, nothing published.
    let mut op = permit_sent_put();
    op.deadline()
        .expect("deadline after the permit is uncertain");
    let r = ReconcileResult {
        outcome: Some(reconcile_result::Outcome::Fenced(Fenced {})),
    };
    assert_eq!(op.on_reconcile_result(&r), Ok(Step::Fail(Failure::Fenced)));
    // DENY: another commit, or Pending after a fence, is refused.
    let mut op = permit_sent_put();
    op.session_lost().expect("uncertain");
    let r = ReconcileResult {
        outcome: Some(reconcile_result::Outcome::Committed(committed(&[0xC1; 16]))),
    };
    assert!(op.on_reconcile_result(&r).is_err());
    let r = ReconcileResult {
        outcome: Some(reconcile_result::Outcome::Pending(Pending {})),
    };
    assert!(op.on_reconcile_result(&r).is_err());
    // A Reconcile result outside Uncertain is refused.
    let mut op = permit_sent_put();
    let r = ReconcileResult {
        outcome: Some(reconcile_result::Outcome::Fenced(Fenced {})),
    };
    assert!(op.on_reconcile_result(&r).is_err());
}

#[test]
fn put_lost_before_the_permit_fails_without_reconcile() {
    // §3.19 row 6: windows sent, no permit → no reselect; the request fails; the lb never buffers to replay.
    let mut op = streaming_put();
    op.window_posted(0, 4).expect("w0");
    assert_eq!(
        op.session_lost(),
        Ok(Step::Fail(Failure::SessionLostBeforePermit))
    );
    // Before Accepted the dispatch may reselect (row 4).
    let mut op = dispatched_put();
    assert_eq!(op.session_lost(), Ok(Step::Reselect));
    // Nothing sent yet: selection continues without using the alternate.
    let mut op = Operation::put(scope());
    assert_eq!(op.session_lost(), Ok(Step::Continue));
    op.reserve().expect("reserve");
    assert_eq!(
        op.reserve_declined(RpcStatus::DeclinedOverload),
        Ok(Step::Reselect)
    );
}

#[test]
fn get_retry_only_before_the_first_client_byte() {
    // §3.19 row 5: response bytes not yet sent → reselect on the same pinned generation.
    let mut op = streaming_read();
    op.on_window_posted(&posted(0, 4)).expect("w0");
    assert_eq!(op.session_lost(), Ok(Step::Reselect));
    assert_eq!(op.bytes(), 0, "the retry starts the stream again");
    // §3.19 row 6 / INV-RPC-14: bytes sent → terminate, never another worker or version.
    let mut op = streaming_read();
    op.on_window_posted(&posted(0, 4)).expect("w0");
    op.client_bytes_sent().expect("first byte");
    assert_eq!(op.session_lost(), Ok(Step::Terminate));
    assert_eq!(op.state(), State::Terminated);
}

#[test]
fn aborts_cancel_before_the_permit_and_change_nothing_after() {
    // §3.17 rows 1-2.
    let mut op = streaming_put();
    let Ok(Step::Cancel(c, Failure::ClientAbort)) = op.client_abort() else {
        panic!("client abort cancels");
    };
    assert_eq!(c.reason, CANCEL_CLIENT_ABORT);
    let mut op = streaming_put();
    let Ok(Step::Cancel(c, Failure::PayloadInvalid)) = op.payload_invalid() else {
        panic!("payload invalid cancels");
    };
    assert_eq!(c.reason, CANCEL_PAYLOAD_INVALID);
    // Before dispatch nothing is cancelled on the wire.
    let mut op = Operation::put(scope());
    assert_eq!(op.client_abort(), Ok(Step::Fail(Failure::ClientAbort)));
    // §3.17 row 4: after the permit the outcome is the worker's.
    let mut op = permit_sent_put();
    assert_eq!(op.client_abort(), Ok(Step::Continue));
    assert_eq!(op.state(), State::PermitSent);
    // A GET has no payload_invalid.
    let mut op = streaming_read();
    assert!(op.payload_invalid().is_err());
    // A deadline before the permit cancels with DEADLINE.
    let mut op = streaming_put();
    let Ok(Step::Cancel(c, Failure::Deadline)) = op.deadline() else {
        panic!("deadline cancels");
    };
    assert_eq!(c.reason, CANCEL_DEADLINE);
}

fn delete_committed(generation: &[u8], public: &[u8]) -> Completed {
    delete_outcome(generation, public, false)
}

fn delete_outcome(generation: &[u8], public: &[u8], delete_marker: bool) -> Completed {
    completed(outcome::Kind::Committed(CommittedOutcome {
        internal_generation: generation.to_vec(),
        public_version_id: public.to_vec(),
        etag: Vec::new(),
        commit_id: COMMIT.to_vec(),
        delete_marker,
    }))
}

/// S4.6 slice 2 (nv-stx's SEAM-08 ack). PRESERVE: a DELETE that wrote a delete marker names its version in SEAM-02
/// text, `null` or `1` plus 26 digits. DENY: a marker with no version or an unparseable one (never rendered raw), and a
/// marker on a PUT's Completed.
#[test]
fn a_delete_marker_names_its_version_in_seam_02_text() {
    let versioned = format!("1{}", "0".repeat(25) + "1");
    for v in [b"null".as_slice(), versioned.as_bytes()] {
        assert!(
            matches!(
                dispatched_delete().on_completed(&delete_outcome(&GEN, v, true)),
                Ok(Step::Done(outcome::Kind::Committed(_)))
            ),
            "{}",
            String::from_utf8_lossy(v)
        );
    }
    for v in [b"".as_slice(), b"NULL", b"1short", b"<script>"] {
        assert!(
            dispatched_delete()
                .on_completed(&delete_outcome(&GEN, v, true))
                .is_err(),
            "{}",
            String::from_utf8_lossy(v)
        );
    }
    // a Complete's otherwise valid Completed (its PRESERVE twin passes) refused only for the marker flag
    let complete = || dispatched(Operation::complete(scope(), GEN.to_vec()));
    let mut c = committed(&[0xC1; 16]);
    c.public_version_id = Vec::new();
    assert!(
        complete()
            .on_completed(&completed(outcome::Kind::Committed(c.clone())))
            .is_ok()
    );
    c.delete_marker = true;
    assert!(
        complete()
            .on_completed(&completed(outcome::Kind::Committed(c)))
            .is_err()
    );
}

fn dispatched_delete() -> Operation {
    let mut op = Operation::delete(scope(), GEN.to_vec());
    op.reserve().expect("reserve");
    assert_eq!(op.credit_granted(&grant()), Ok(Step::Dispatch));
    op
}

/// XO ruling R2 (nv-stx6 #739 LOW-2). PRESERVE: a unary DELETE's `Completed` naming the dispatched generation and no
/// public version is its outcome. DENY: another generation, a public version, an `Accepted`, a window event, a
/// `Completed` before the Dispatch, and an upload-body refusal.
#[test]
fn delete_is_unary_and_completes_only_for_its_generation() {
    let mut op = dispatched_delete();
    let done = delete_committed(&GEN, b"");
    assert!(matches!(
        op.on_completed(&done),
        Ok(Step::Done(outcome::Kind::Committed(_)))
    ));
    assert_eq!(op.state(), State::Completed);

    assert!(
        dispatched_delete()
            .on_completed(&delete_committed(&[0x78; 16], b""))
            .is_err(),
        "another generation"
    );
    assert!(
        dispatched_delete()
            .on_completed(&delete_committed(&GEN, b"null"))
            .is_err(),
        "a public version on an unversioned DELETE"
    );
    assert!(dispatched_delete().on_accepted(&accepted_put()).is_err());
    assert!(
        dispatched_delete()
            .on_window_event(&stream_event::Event::WindowReleased(
                WindowReleased::default()
            ))
            .is_err()
    );
    let mut early = Operation::delete(scope(), GEN.to_vec());
    early.reserve().expect("reserve");
    assert!(early.on_completed(&done).is_err(), "before the Dispatch");
    assert!(dispatched_delete().payload_invalid().is_err());
}

/// nv-stx6 #739 MED-1: a session lost after a DELETE's Dispatch reselects (the single alternate) the same
/// generation-bound DELETE, never a re-resolved one; the alternate's Completed must still name that generation.
#[test]
fn a_lost_delete_reselects_the_same_generation_once() {
    let mut op = dispatched_delete();
    assert_eq!(op.session_lost(), Ok(Step::Reselect));
    op.reserve().expect("reserve");
    assert_eq!(op.credit_granted(&grant()), Ok(Step::Dispatch));
    assert!(
        op.clone()
            .on_completed(&delete_committed(&[0x78; 16], b""))
            .is_err()
    );
    assert_eq!(op.session_lost(), Ok(Step::Overloaded));
}

const UPLOAD: [u8; 16] = [0x55; 16];

fn dispatched(mut op: Operation) -> Operation {
    op.reserve().expect("reserve");
    assert_eq!(op.credit_granted(&grant()), Ok(Step::Dispatch));
    op
}

fn part_permit(upload: &[u8], part_number: u32) -> FinalValidationPermit {
    FinalValidationPermit {
        target: Some(PermitTarget {
            kind: Some(permit_target::Kind::Part(PermitPart {
                commit_id: COMMIT.to_vec(),
                upload_id: upload.to_vec(),
                part_number,
                generation: GEN.to_vec(),
            })),
        }),
        ..permit(10)
    }
}

fn staged(upload: &[u8], part_number: u32) -> Completed {
    completed(outcome::Kind::PartStaged(PartStaged {
        upload_id: upload.to_vec(),
        part_number,
        part_generation: 1,
        etag: b"\"5d\"".to_vec(),
        commit_id: COMMIT.to_vec(),
    }))
}

fn streaming_part() -> Operation {
    let mut op = dispatched(Operation::part(scope(), UPLOAD.to_vec(), 2));
    assert_eq!(op.on_accepted(&accepted_put()), Ok(Step::Continue));
    op.window_posted(0, 10).expect("w0");
    op
}

/// Pilot multipart. PRESERVE: an UploadPart streams as a PUT does, its permit is a `PermitPart` for its own upload and
/// part, and its outcome is `PartStaged` naming them. DENY: a `PermitPut`, a permit for another part or upload, and a
/// `PartStaged` naming another part or upload.
#[test]
fn a_part_streams_as_a_put_and_completes_only_for_its_part() {
    let mut op = streaming_part();
    assert!(matches!(
        op.finish_body(part_permit(&UPLOAD, 2), &key()),
        Ok(Step::Send(_))
    ));
    assert!(matches!(
        op.on_completed(&staged(&UPLOAD, 2)),
        Ok(Step::Done(outcome::Kind::PartStaged(_)))
    ));
    for (p, why) in [
        (permit(10), "a PUT's permit"),
        (part_permit(&UPLOAD, 3), "another part"),
        (part_permit(&[0x56; 16], 2), "another upload"),
    ] {
        assert!(streaming_part().finish_body(p, &key()).is_err(), "{why}");
    }
    for (c, why) in [
        (staged(&UPLOAD, 3), "another part"),
        (staged(&[0x56; 16], 2), "another upload"),
    ] {
        let mut op = streaming_part();
        op.finish_body(part_permit(&UPLOAD, 2), &key())
            .expect("permit");
        assert!(op.on_completed(&c).is_err(), "{why}");
    }
}

/// Pilot multipart. PRESERVE: a unary Create or Abort completes with `Meta` naming its upload; a unary Complete with
/// `Committed` naming its generation and no public version. DENY: another upload or generation, a public version, an
/// `Accepted`, and a lost session after the Dispatch, which is an unknown outcome, never a replay.
#[test]
fn unary_multipart_steps_complete_only_for_what_they_name_and_are_never_replayed() {
    let meta = |u: &[u8]| {
        completed(outcome::Kind::Meta(MetaDone {
            upload_id: u.to_vec(),
        }))
    };
    let upload = || dispatched(Operation::upload(scope(), UPLOAD.to_vec()));
    assert!(matches!(
        upload().on_completed(&meta(&UPLOAD)),
        Ok(Step::Done(outcome::Kind::Meta(_)))
    ));
    assert!(upload().on_completed(&meta(&[0x56; 16])).is_err());
    assert!(upload().on_accepted(&accepted_put()).is_err());
    let mut lost = upload();
    assert_eq!(lost.session_lost(), Ok(Step::Fail(Failure::OutcomeUnknown)));
    assert_eq!(lost.state(), State::Failed);

    let complete = || dispatched(Operation::complete(scope(), GEN.to_vec()));
    let mut c = committed(b"\xC1\xC1\xC1\xC1\xC1\xC1\xC1\xC1\xC1\xC1\xC1\xC1\xC1\xC1\xC1\xC1");
    c.public_version_id = Vec::new();
    assert!(matches!(
        complete().on_completed(&completed(outcome::Kind::Committed(c.clone()))),
        Ok(Step::Done(outcome::Kind::Committed(_)))
    ));
    let mut other = c.clone();
    other.internal_generation = vec![0x78; 16];
    assert!(
        complete()
            .on_completed(&completed(outcome::Kind::Committed(other)))
            .is_err()
    );
    let mut versioned = c;
    versioned.public_version_id = b"null".to_vec();
    assert!(
        complete()
            .on_completed(&completed(outcome::Kind::Committed(versioned)))
            .is_err()
    );
    assert_eq!(
        complete().session_lost(),
        Ok(Step::Fail(Failure::OutcomeUnknown))
    );
}

#[test]
fn terminal_states_refuse_everything() {
    let mut op = permit_sent_put();
    op.on_completed(&completed(outcome::Kind::Committed(committed(&COMMIT))))
        .expect("done");
    assert!(op.session_lost().is_err());
    assert!(op.reserve().is_err());
    assert!(op.client_abort().is_err());
    assert!(op.on_accepted(&accepted_put()).is_err());
}

/// D36 (c), feature bit 20. PRESERVE: a PUT that declared k = 2 posts windows 0 and 1 before `Accepted`, and an
/// `Accepted` naming `first_granted_seq` 2 with grants from 2 streams the rest from offset 10 on; with k = 0 (bitless)
/// nothing posts before `Accepted` and an `Accepted` naming 0 is unchanged. DENY: a third early window; an `Accepted`
/// naming another k, or granting a sequence below k; early windows on a part; a rejection or a dispatch timeout after
/// an early window takes no alternate (the windows are never resent).
#[test]
fn early_windows_post_before_accepted_and_accepted_names_k() {
    let early_accepted = |k: u32, first: u32| Accepted {
        first_granted_seq: k,
        windows: vec![WindowGrantEntry {
            window_seq: first,
            remote_window: vec![],
        }],
        ..accepted_put()
    };
    let mut op = dispatched_put();
    op.early_windows(2).expect("k = 2");
    op.window_posted(0, 4).expect("early w0");
    op.window_posted(4, 6).expect("early w1");
    assert!(
        op.window_posted(10, 1).is_err(),
        "a third window before Accepted"
    );
    let mut other_k = op.clone();
    assert!(
        other_k.on_accepted(&early_accepted(1, 2)).is_err(),
        "k mismatch"
    );
    let mut low_grant = op.clone();
    assert!(
        low_grant.on_accepted(&early_accepted(2, 1)).is_err(),
        "a grant below k"
    );
    assert_eq!(op.on_accepted(&early_accepted(2, 2)), Ok(Step::Continue));
    op.window_posted(10, 5).expect("after Accepted");
    assert_eq!(op.bytes(), 15);

    // bitless: unchanged
    let mut plain = dispatched_put();
    assert!(
        plain.window_posted(0, 4).is_err(),
        "no window before Accepted"
    );
    let mut named = plain.clone();
    assert!(named.on_accepted(&early_accepted(2, 2)).is_err(), "k = 0");
    assert_eq!(plain.on_accepted(&accepted_put()), Ok(Step::Continue));

    // a part never posts early
    let mut part = Operation::part(scope(), vec![0x99; 16], 1);
    assert!(part.early_windows(1).is_err());
    assert!(
        dispatched_put()
            .early_windows(crate::hello::MAX_EARLY_WINDOWS + 1)
            .is_err()
    );

    // no alternate after an early window
    let mut refused = dispatched_put();
    refused.early_windows(1).expect("k");
    refused.window_posted(0, 4).expect("w0");
    assert_eq!(
        refused.rejected_before_accepted(RpcStatus::StaleGeneration),
        Ok(Step::Fail(Failure::Status(RpcStatus::StaleGeneration)))
    );
    let mut timed_out = dispatched_put();
    timed_out.early_windows(1).expect("k");
    timed_out.window_posted(0, 4).expect("w0");
    let (_, step) = timed_out.dispatch_timeout().expect("timeout");
    assert_eq!(step, Step::Fail(Failure::Deadline));
    // ...but a declared k with nothing posted yet keeps the single alternate
    let mut unposted = dispatched_put();
    unposted.early_windows(1).expect("k");
    assert_eq!(
        unposted.rejected_before_accepted(RpcStatus::StaleGeneration),
        Ok(Step::Reselect)
    );
}

/// S1.16 (G4 PR-2): a gated Complete's `Accepted` (no body terms) and its body-less permit.
fn accepted_complete() -> Accepted {
    Accepted {
        exec: Some(exec_ref()),
        commit_id: COMMIT.to_vec(),
        ..Accepted::default()
    }
}

fn complete_permit(upload: &[u8], generation: &[u8]) -> FinalValidationPermit {
    FinalValidationPermit {
        target: Some(PermitTarget {
            kind: Some(permit_target::Kind::Complete(PermitComplete {
                commit_id: COMMIT.to_vec(),
                upload_id: upload.to_vec(),
                generation: generation.to_vec(),
            })),
        }),
        digest: Some(Digest {
            alg: exec::DIGEST_SHA256,
            value: exec::COMPLETE_PERMIT_SHA256.to_vec(),
        }),
        content_md5: exec::COMPLETE_PERMIT_MD5.to_vec(),
        validated: 0,
        ..permit(0)
    }
}

fn complete_committed(commit: &[u8]) -> Completed {
    completed(outcome::Kind::Committed(CommittedOutcome {
        public_version_id: Vec::new(),
        ..committed(commit)
    }))
}

/// CT-RPC-14 (unit part), S1.16 G4 PR-2. ALLOW: a gated Complete takes one `Accepted`, sends one signed
/// `PermitComplete` that ends its half, and completes only for the `Accepted` commit; a session lost after the permit is
/// uncertain (a `Reconcile` naming that commit), before it nothing was published. DENY: a second `Accepted`, an
/// `Accepted` with a body term, a permit for another generation or a PUT's permit, and a `Completed` for another
/// commit. PRESERVE: an ungated Complete still completes straight from `Dispatched`.
#[test]
fn ct_rpc_14_a_gated_complete_takes_one_accepted_then_its_permit() {
    let gen_ = GEN.to_vec();
    let fresh = || dispatched(Operation::complete(scope(), gen_.clone()));
    let mut op = fresh();
    assert_eq!(
        op.on_complete_accepted(&accepted_complete()),
        Ok(Step::Continue)
    );
    assert_eq!(op.commit_id(), Some(COMMIT.as_slice()));
    assert!(
        op.clone()
            .on_complete_accepted(&accepted_complete())
            .is_err(),
        "DENY: a second Accepted"
    );
    assert!(
        op.clone()
            .on_completed(&complete_committed(&COMMIT))
            .is_err(),
        "DENY: Completed before the permit"
    );
    for (p, why) in [
        (complete_permit(&UPLOAD, &[0x78; 16]), "another generation"),
        (permit(0), "a PUT's permit"),
    ] {
        assert!(
            op.clone().complete_permit(p, &key()).is_err(),
            "DENY: {why}"
        );
    }
    let Ok(Step::Send(events)) = op.complete_permit(complete_permit(&UPLOAD, &GEN), &key()) else {
        panic!("the permit is sent");
    };
    assert_eq!(events.len(), 1, "the permit alone");
    let Some(stream_event::Event::FinalValidationPermit(p)) = &events[0].event else {
        panic!("a permit event");
    };
    assert!(p.auth.is_some(), "signed");
    assert_eq!(op.state(), State::PermitSent);
    assert!(
        op.clone()
            .on_completed(&complete_committed(&[0xC1; 16]))
            .is_err(),
        "DENY: another commit"
    );
    let Ok(Step::Reconcile(r)) = op.clone().session_lost() else {
        panic!("a cut after the permit is uncertain");
    };
    assert_eq!(r.commit_id, COMMIT.to_vec());
    assert!(r.fence_if_unpublished);
    assert!(matches!(
        op.on_completed(&complete_committed(&COMMIT)),
        Ok(Step::Done(outcome::Kind::Committed(_)))
    ));
    // before the permit: nothing published, never a reconcile
    let mut early = fresh();
    early
        .on_complete_accepted(&accepted_complete())
        .expect("accepted");
    assert_eq!(
        early.session_lost(),
        Ok(Step::Fail(Failure::SessionLostBeforePermit))
    );
    // DENY: an Accepted with a body term (a PUT's, carrying its payload token)
    assert!(fresh().on_complete_accepted(&accepted_put()).is_err());
    // DENY: only a Complete takes it
    assert!(
        dispatched_put()
            .on_complete_accepted(&accepted_complete())
            .is_err()
    );
    // PRESERVE: the ungated Complete is unary, as before
    assert!(matches!(
        fresh().on_completed(&complete_committed(&[0xC1; 16])),
        Ok(Step::Done(outcome::Kind::Committed(_)))
    ));
}
