//! Both halves of the worker stream machines (SEAM-08 0.6 §3.13, §3.14 worker rules and diagram, §3.6 rule 14 (a),
//! §3.17, §3.18). Each expected transition is quoted from the seam, not derived from the code.
#![allow(
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use core::num::NonZeroU64;

use super::*;
use crate::permit::{PermitKey, sign_permit};
use crate::proto::exec::*;
use crate::proto::{EnvelopeScope, InstanceRef};

const TENANT: [u8; 16] = [0x11; 16];
const NS: [u8; 16] = [0x22; 16];
const COMMIT: [u8; 16] = [0xC0; 16];
const DIGEST: [u8; 32] = [0xEE; 32];

fn scope() -> EnvelopeScope {
    EnvelopeScope {
        tenant: TENANT.to_vec(),
        namespace: NS.to_vec(),
        ..Default::default()
    }
}

fn exec_ref() -> ExecutionRef {
    ExecutionRef {
        worker: vec![0x99; 16],
        instance_generation: 3,
        execution_generation: 41,
    }
}

fn key() -> PermitKey {
    PermitKey::new([0x6B; 16], NonZeroU64::new(3).expect("nz"), [0x4B; 32])
}

fn permit(actual_len: u64, digest: [u8; 32], k: &PermitKey) -> FinalValidationPermit {
    let mut p = FinalValidationPermit {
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
            value: digest.to_vec(),
        }),
        content_md5: vec![0x5D; 16],
        checksums: vec![],
        validated: 0b11,
        issuer: Some(InstanceRef {
            instance_id: vec![0x12; 16],
            generation: 1,
        }),
        auth: None,
    };
    sign_permit(&mut p, k).expect("sign");
    p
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

fn committed(commit: &[u8]) -> CommittedOutcome {
    CommittedOutcome {
        internal_generation: vec![0x77; 16],
        public_version_id: b"null".to_vec(),
        etag: b"\"e\"".to_vec(),
        commit_id: commit.to_vec(),
        delete_marker: false,
    }
}

fn audit() -> AuditEvidence {
    AuditEvidence {
        required: false,
        persisted: vec![],
    }
}

fn cancel(reason: u32) -> Cancel {
    Cancel {
        reason,
        transport_reason: None,
        fence_seq: 0,
        detail: String::new(),
    }
}

/// The session peer, the issuer of `permit()`.
fn peer() -> InstanceRef {
    InstanceRef {
        instance_id: vec![0x12; 16],
        generation: 1,
    }
}

fn worker() -> WorkerPut {
    WorkerPut::new(
        scope(),
        exec_ref(),
        COMMIT.to_vec(),
        peer(),
        Timeouts::default(),
        0,
    )
}

fn body_received() -> WorkerPut {
    let mut w = worker();
    assert_eq!(w.on_window(&posted(0, 4), 1), PutStep::Continue);
    assert_eq!(w.on_window(&posted(4, 6), 2), PutStep::Continue);
    assert_eq!(
        w.on_stream_end(&StreamEnd { total_len: 10 }, 3),
        PutStep::Continue
    );
    assert_eq!(w.state(), PutState::BodyReceived);
    w
}

fn matched(w: &mut WorkerPut) -> VerifiedPermit {
    match w.on_permit(&permit(10, DIGEST, &key()), &DIGEST, &key(), 4) {
        PutStep::PersistVerdict(v) => *v,
        other => panic!("matched: {other:?}"),
    }
}

#[test]
fn both_arrival_orders_reach_ready_to_publish_only_with_a_durable_verdict() {
    // §3.14: "receipts and the permit may arrive in either order; publication needs both", and §3.6 rule 14 (a):
    // the verdict is durable before any publication step.
    // Permit first: BodyReceived → PermitMatched → (manifest) → (verdict) → ReadyToPublish.
    let mut w = body_received();
    let v = matched(&mut w);
    assert_eq!(
        (v.commit_id.as_slice(), v.actual_len, v.matched),
        (COMMIT.as_slice(), 10, MatchedDigest::Sha256(DIGEST))
    );
    assert_eq!(v.permit_id, vec![0xDD; 16]);
    assert_eq!(w.state(), PutState::PermitMatched);
    w.manifest_staged().expect("staged");
    assert!(
        !w.ready_to_publish(),
        "not ready until the verdict is durable"
    );
    w.verdict_persisted().expect("durable");
    assert!(w.ready_to_publish());
    // Manifest first: BodyReceived → ManifestStaged → (permit) → (verdict) → ReadyToPublish.
    let mut w = body_received();
    w.manifest_staged().expect("staged");
    assert_eq!(w.state(), PutState::ManifestStaged);
    let _ = matched(&mut w);
    assert!(
        !w.ready_to_publish(),
        "not ready until the verdict is durable"
    );
    w.verdict_persisted().expect("durable");
    assert!(w.ready_to_publish());
    // Committed → Completed, carrying the commit.
    let c = w.committed(committed(&COMMIT), audit()).expect("commit");
    assert!(matches!(
        c.outcome.and_then(|o| o.kind),
        Some(outcome::Kind::Committed(_))
    ));
    assert_eq!(w.state(), PutState::Committed);
    // DENY: a staged manifest alone, or a matched permit alone, is never ready.
    let mut w = body_received();
    w.manifest_staged().expect("staged");
    assert!(w.verdict_persisted().is_err(), "no verdict to persist yet");
    assert!(!w.ready_to_publish());
    assert!(w.committed(committed(&COMMIT), audit()).is_err());
    let mut w = body_received();
    let _ = matched(&mut w);
    w.verdict_persisted().expect("durable");
    assert!(!w.ready_to_publish(), "the manifest is not staged");
}

#[test]
fn every_permit_failure_abandons_and_never_publishes() {
    // §3.14 rule 1 (own length and digest), rule 3 (an invalid stream abandons), INV-RPC-06.
    let other_key = PermitKey::new([0x6B; 16], NonZeroU64::new(3).expect("nz"), [0x4C; 32]);
    let cases: Vec<(&str, FinalValidationPermit, [u8; 32])> = vec![
        // The permit claims another digest than the worker computed.
        ("digest", permit(10, [0xEF; 32], &key()), DIGEST),
        // The worker's own digest differs from a correctly signed permit.
        ("own digest", permit(10, DIGEST, &key()), [0x01; 32]),
        // A tag under another session's key.
        ("tag", permit(10, DIGEST, &other_key), DIGEST),
        // The permit's length differs from the bytes received (binding check).
        ("length", permit(9, DIGEST, &key()), DIGEST),
    ];
    for (what, p, own) in cases {
        let mut w = body_received();
        let step = w.on_permit(&p, &own, &key(), 4);
        assert!(
            matches!(step, PutStep::Abandon(AbandonReason::PermitMismatch(_))),
            "{what}: {step:?}"
        );
        assert_eq!(w.state(), PutState::Abandoned, "{what}");
        assert_eq!(
            AbandonReason::PermitMismatch(PermitFailure::Digest).status(),
            RpcStatus::PermitMismatch
        );
        assert!(w.manifest_staged().is_err(), "{what}");
        assert!(!w.ready_to_publish(), "{what}");
        assert!(w.committed(committed(&COMMIT), audit()).is_err(), "{what}");
    }
    // An unknown key (another key_ref) is refused by verify_permit.
    let mut w = body_received();
    let unknown = PermitKey::new([0x6C; 16], NonZeroU64::new(3).expect("nz"), [0x4B; 32]);
    let step = w.on_permit(&permit(10, DIGEST, &unknown), &DIGEST, &key(), 4);
    assert_eq!(
        step,
        PutStep::Abandon(AbandonReason::PermitMismatch(PermitFailure::Refused(
            ExecError::PermitKeyUnknown
        )))
    );
}

/// Rule (SEAM-08 §3.28, 0.12): the permit's issuer must be the session peer this `WorkerPut` was built with. A permit
/// signed under the session key but issued by another instance abandons the stream (15); the peer's own permit matches.
#[test]
fn the_permit_issuer_is_the_session_peer() {
    // PRESERVE: the peer's permit
    let mut w = body_received();
    let _ = matched(&mut w);
    // DENY: the same permit to a worker whose session peer is another instance, or the peer at another generation
    for (what, other) in [
        (
            "foreign peer",
            InstanceRef {
                instance_id: vec![0x13; 16],
                generation: 1,
            },
        ),
        (
            "peer generation + 1",
            InstanceRef {
                instance_id: vec![0x12; 16],
                generation: 2,
            },
        ),
    ] {
        let mut w = WorkerPut::new(
            scope(),
            exec_ref(),
            COMMIT.to_vec(),
            other,
            Timeouts::default(),
            0,
        );
        w.on_window(&posted(0, 10), 1);
        w.on_stream_end(&StreamEnd { total_len: 10 }, 2);
        let step = w.on_permit(&permit(10, DIGEST, &key()), &DIGEST, &key(), 4);
        assert_eq!(
            step,
            PutStep::Abandon(AbandonReason::PermitMismatch(PermitFailure::Refused(
                ExecError::PermitBinding { field: "issuer" }
            ))),
            "{what}"
        );
        assert!(!w.ready_to_publish(), "{what}");
    }
}

#[test]
fn order_and_byte_rules() {
    // A permit before StreamEnd abandons (the permit follows StreamEnd, §3.14 and §3.28).
    let mut w = worker();
    w.on_window(&posted(0, 10), 1);
    assert_eq!(
        w.on_permit(&permit(10, DIGEST, &key()), &DIGEST, &key(), 2),
        PutStep::Abandon(AbandonReason::Order)
    );
    // A second permit abandons (fail closed).
    let mut w = body_received();
    let _ = matched(&mut w);
    assert_eq!(
        w.on_permit(&permit(10, DIGEST, &key()), &DIGEST, &key(), 5),
        PutStep::Abandon(AbandonReason::Order)
    );
    // A StreamEnd total that is not the bytes received abandons as payload invalid (rule 3).
    let mut w = worker();
    w.on_window(&posted(0, 10), 1);
    assert_eq!(
        w.on_stream_end(&StreamEnd { total_len: 11 }, 2),
        PutStep::Abandon(AbandonReason::PayloadInvalid)
    );
    // A gap, an overlap or an empty window abandons.
    for (o, l) in [(1u64, 4u32), (0, 0)] {
        let mut w = worker();
        assert_eq!(
            w.on_window(&posted(o, l), 1),
            PutStep::Abandon(AbandonReason::PayloadInvalid),
            "{o} {l}"
        );
    }
    let mut w = worker();
    w.on_window(&posted(0, 4), 1);
    assert_eq!(
        w.on_window(&posted(2, 4), 2),
        PutStep::Abandon(AbandonReason::PayloadInvalid)
    );
    // A window after StreamEnd abandons.
    let mut w = body_received();
    assert_eq!(
        w.on_window(&posted(10, 1), 5),
        PutStep::Abandon(AbandonReason::Order)
    );
    // manifest_staged before StreamEnd is a service error, not a transition.
    let mut w = worker();
    assert!(w.manifest_staged().is_err());
    assert_eq!(w.state(), PutState::Reserved);
    // A committed outcome for another commit is refused.
    let mut w = body_received();
    w.manifest_staged().expect("staged");
    let _ = matched(&mut w);
    w.verdict_persisted().expect("durable");
    assert!(w.committed(committed(&[0xC1; 16]), audit()).is_err());
    assert!(w.ready_to_publish(), "a refused commit changes nothing");
}

#[test]
fn cancel_session_loss_and_fencing() {
    // §3.17 row 4: a Cancel after publication committed has no effect.
    let mut w = body_received();
    w.manifest_staged().expect("staged");
    let _ = matched(&mut w);
    w.verdict_persisted().expect("durable");
    w.committed(committed(&COMMIT), audit()).expect("commit");
    assert_eq!(
        w.on_cancel(&cancel(exec::CANCEL_CLIENT_ABORT)),
        PutStep::Continue
    );
    assert_eq!(w.state(), PutState::Committed);
    assert_eq!(w.fenced(), PutStep::Continue);
    // Before it, a Cancel abandons; PAYLOAD_INVALID is reported as such.
    let mut w = body_received();
    assert_eq!(
        w.on_cancel(&cancel(exec::CANCEL_CLIENT_ABORT)),
        PutStep::Abandon(AbandonReason::Cancelled {
            reason: exec::CANCEL_CLIENT_ABORT
        })
    );
    let mut w = worker();
    assert_eq!(
        w.on_cancel(&cancel(CANCEL_PAYLOAD_INVALID)),
        PutStep::Abandon(AbandonReason::PayloadInvalid)
    );
    // A malformed Cancel still abandons (fail closed).
    let mut w = worker();
    assert_eq!(
        w.on_cancel(&cancel(0)),
        PutStep::Abandon(AbandonReason::Order)
    );
    // §3.14: session lost before the permit abandons; after a matched permit publication may still run (rule 6).
    let mut w = body_received();
    assert_eq!(
        w.session_lost(),
        PutStep::Abandon(AbandonReason::SessionLost)
    );
    let mut w = body_received();
    let _ = matched(&mut w);
    assert_eq!(w.session_lost(), PutStep::Continue);
    w.manifest_staged().expect("staged");
    w.verdict_persisted().expect("durable");
    assert!(w.ready_to_publish());
    // ReadyToPublish → Abandoned: guard failure or a commit fenced by Reconcile.
    assert_eq!(w.fenced(), PutStep::Abandon(AbandonReason::Fenced));
    assert!(w.committed(committed(&COMMIT), audit()).is_err());
}

#[test]
fn timeouts_fire_at_their_bounds_and_not_before() {
    // §3.18: exec stream idle 60 000 ms abandons a write; permit wait 30 000 ms after the last window.
    let t = Timeouts::default();
    let mut w = WorkerPut::new(scope(), exec_ref(), COMMIT.to_vec(), peer(), t, 1_000);
    w.on_window(&posted(0, 4), 1_000);
    assert_eq!(w.poll(61_000), PutStep::Continue, "exactly at the bound");
    assert_eq!(w.poll(61_001), PutStep::Abandon(AbandonReason::IdleTimeout));
    let mut w = WorkerPut::new(scope(), exec_ref(), COMMIT.to_vec(), peer(), t, 0);
    w.on_window(&posted(0, 4), 0);
    w.on_stream_end(&StreamEnd { total_len: 4 }, 100);
    assert_eq!(w.poll(30_100), PutStep::Continue, "exactly at the bound");
    assert_eq!(
        w.poll(30_101),
        PutStep::Abandon(AbandonReason::PermitTimeout)
    );
    // A matched permit stops the permit clock.
    let mut w = body_received();
    let _ = matched(&mut w);
    assert_eq!(w.poll(10_000_000), PutStep::Continue);
    // Activity refreshes the idle clock.
    let mut w = WorkerPut::new(scope(), exec_ref(), COMMIT.to_vec(), peer(), t, 0);
    w.on_activity(50_000);
    assert_eq!(w.poll(110_000), PutStep::Continue);
    // §3.18 bounds, each refused just outside and accepted at the edge.
    assert!(Timeouts::new(5_000, 1_000).is_ok());
    assert!(Timeouts::new(600_000, 300_000).is_ok());
    assert_eq!(
        Timeouts::new(4_999, 30_000),
        Err(BadTimeout {
            field: "exec_idle_ms"
        })
    );
    assert_eq!(
        Timeouts::new(600_001, 30_000),
        Err(BadTimeout {
            field: "exec_idle_ms"
        })
    );
    assert_eq!(
        Timeouts::new(60_000, 999),
        Err(BadTimeout {
            field: "permit_wait_ms"
        })
    );
    assert_eq!(
        Timeouts::new(60_000, 300_001),
        Err(BadTimeout {
            field: "permit_wait_ms"
        })
    );
}

#[test]
fn worker_get() {
    // §3.13: windows, StreamEnd(total_len), Completed(ReadDone).
    let t = Timeouts::default();
    let mut g = WorkerGet::new(10, t, 0);
    g.window_posted(0, 4, 1).expect("w0");
    assert!(g.stream_end().is_err(), "StreamEnd before every byte");
    assert!(g.window_posted(4, 7, 2).is_err(), "past the expected bytes");
    assert!(g.window_posted(5, 1, 2).is_err(), "a gap");
    assert!(g.window_posted(4, 0, 2).is_err(), "an empty window");
    assert!(
        g.completed(true, audit()).is_err(),
        "Completed before StreamEnd"
    );
    g.window_posted(4, 6, 2).expect("w1");
    assert_eq!(g.stream_end(), Ok(StreamEnd { total_len: 10 }));
    assert!(g.window_posted(10, 1, 3).is_err(), "after StreamEnd");
    let c = g.completed(true, audit()).expect("done");
    assert_eq!(
        c.outcome.and_then(|o| o.kind),
        Some(outcome::Kind::ReadDone(ReadDone {
            bytes_sent: 10,
            checksum_verified: true
        }))
    );
    assert_eq!(g.state(), GetState::Completed);
    // A required audit without its evidence is never a success.
    let mut g = WorkerGet::new(0, t, 0);
    g.stream_end().expect("empty object");
    assert!(
        g.completed(
            true,
            AuditEvidence {
                required: true,
                persisted: vec![]
            }
        )
        .is_err()
    );
    // Cancel and idle.
    let mut g = WorkerGet::new(10, t, 0);
    g.on_cancel(&cancel(exec::CANCEL_CLIENT_ABORT))
        .expect("cancel");
    assert_eq!(g.state(), GetState::Cancelled);
    assert!(g.window_posted(0, 1, 1).is_err());
    let mut g = WorkerGet::new(10, t, 0);
    assert!(!g.poll(60_000));
    assert!(g.poll(60_001));
    assert_eq!(g.state(), GetState::Cancelled);
}

fn part_staged(commit: &[u8]) -> PartStaged {
    PartStaged {
        upload_id: vec![0x55; 16],
        part_number: 3,
        part_generation: 1,
        etag: b"\"e\"".to_vec(),
        commit_id: commit.to_vec(),
    }
}

/// Pilot multipart: a part's terminal `PartStaged` exists only from `ReadyToPublish` (the permit gate, INV-RPC-06),
/// only under the stream's commit, and passes the lb's `validate_completed` for a part.
#[test]
fn part_staged_only_through_the_permit_gate_and_under_the_streams_commit() {
    // DENY: before the verdict is durable
    let mut w = body_received();
    w.manifest_staged().expect("staged");
    let _ = matched(&mut w);
    assert!(w.part_staged(part_staged(&COMMIT), audit()).is_err());
    w.verdict_persisted().expect("durable");
    // DENY: another commit's part
    assert!(w.part_staged(part_staged(&[0xC1; 16]), audit()).is_err());
    // DENY: a part generation of 0 is not a Completed the lb accepts
    let mut zero = part_staged(&COMMIT);
    zero.part_generation = 0;
    assert!(w.part_staged(zero, audit()).is_err());
    assert!(w.ready_to_publish());
    // ALLOW
    let c = w.part_staged(part_staged(&COMMIT), audit()).expect("part");
    exec::validate_completed(&c, exec::TargetKind::Part, &COMMIT).expect("lb accepts it");
    assert_eq!(w.state(), PutState::Committed);
    assert!(w.part_staged(part_staged(&COMMIT), audit()).is_err());
}

fn crc_permit(crc: u32) -> FinalValidationPermit {
    let mut p = permit(10, DIGEST, &key());
    p.digest = Some(Digest {
        alg: exec::DIGEST_CRC32C,
        value: crc.to_be_bytes().to_vec(),
    });
    sign_permit(&mut p, &key()).expect("sign");
    p
}

/// Bit 18 on the worker's machine. PRESERVE: on an alg-2 stream, a CRC-32C permit equal to the worker's own CRC-32C
/// matches, and the verdict persists the CRC-32C it matched (q143: never relabelled as a SHA-256). DENY: another CRC, or no own CRC (`on_permit`), is
/// a digest mismatch; a SHA-256 permit on the alg-2 stream, and a CRC-32C permit on a SHA-256 stream, are refused by
/// the binding.
#[test]
fn a_crc32c_permit_matches_only_the_workers_own_crc_on_an_alg_2_stream() {
    let crc_stream = || body_received().with_digest_alg(exec::DIGEST_CRC32C);
    let mut w = crc_stream();
    match w.on_permit_with_crc32c(
        &crc_permit(0xE306_9283),
        Some(&DIGEST),
        Some(0xE306_9283),
        &key(),
        4,
    ) {
        PutStep::PersistVerdict(v) => assert_eq!(v.matched, MatchedDigest::Crc32c(0xE306_9283)),
        other => panic!("matched: {other:?}"),
    }
    let digest = |s: PutStep| {
        matches!(
            s,
            PutStep::Abandon(AbandonReason::PermitMismatch(PermitFailure::Digest))
        )
    };
    let refused = |s: PutStep| {
        matches!(
            s,
            PutStep::Abandon(AbandonReason::PermitMismatch(PermitFailure::Refused(_)))
        )
    };
    let mut w = crc_stream();
    assert!(digest(w.on_permit_with_crc32c(
        &crc_permit(1),
        Some(&DIGEST),
        Some(0xE306_9283),
        &key(),
        4
    )));
    let mut w = crc_stream();
    assert!(digest(w.on_permit(
        &crc_permit(0xE306_9283),
        &DIGEST,
        &key(),
        4
    )));
    let mut w = crc_stream();
    assert!(refused(w.on_permit_with_crc32c(
        &permit(10, DIGEST, &key()),
        Some(&DIGEST),
        Some(1),
        &key(),
        4
    )));
    let mut w = body_received();
    assert!(refused(w.on_permit_with_crc32c(
        &crc_permit(7),
        Some(&DIGEST),
        Some(7),
        &key(),
        4
    )));
}

/// q143 = B (owner rule 3). DENY: a SHA-256 permit (the right bytes' digest, a valid MAC) against a worker that computed
/// no SHA-256 of them is a digest mismatch, refused rather than matched by skipping the comparison. PRESERVE: on an
/// alg-2 stream, a worker with no SHA-256 matches the CRC-32C permit on its own CRC, and its verdict records the CRC-32C
/// it matched (never a SHA-256, never 32 zero bytes).
#[test]
fn a_sha256_permit_against_a_worker_with_no_own_sha256_is_refused() {
    let mut w = body_received();
    assert!(matches!(
        w.on_permit_with_crc32c(&permit(10, DIGEST, &key()), None, None, &key(), 4),
        PutStep::Abandon(AbandonReason::PermitMismatch(PermitFailure::Digest))
    ));
    let mut w = body_received().with_digest_alg(exec::DIGEST_CRC32C);
    match w.on_permit_with_crc32c(&crc_permit(0xE306_9283), None, Some(0xE306_9283), &key(), 4) {
        PutStep::PersistVerdict(v) => assert_eq!(v.matched, MatchedDigest::Crc32c(0xE306_9283)),
        other => panic!("matched: {other:?}"),
    }
}
