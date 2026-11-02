//! CT-ERR-03 unit half: the §3.22 decoding rules, each refusal paired with the permitted case.

use super::*;
use crate::{GuardId, md};

const SMALL: usize = 64;
/// A valid `ErrorCode` layout in a domain no registry fragment uses: "unknown" to this release.
const UNKNOWN_CODE: u32 = 0x6E00_0001;

fn every_ref() -> Vec<ReconcileRef> {
    vec![
        ReconcileRef::Commit {
            commit_id: 7 << 64 | 9,
        },
        ReconcileRef::Upload {
            upload_id: 11,
            part: None,
        },
        ReconcileRef::Upload {
            upload_id: 11,
            part: Some(3),
        },
        ReconcileRef::Operation { operation_id: 12 },
        ReconcileRef::Idempotency {
            key_fingerprint: [1, 2, 3, 4, 5, 6, 7, 8],
        },
        ReconcileRef::Job {
            job_id: 13,
            attempt: 2,
        },
        ReconcileRef::ChannelOperation {
            key_fingerprint: [9; 8],
            artifact_digest: None,
        },
        ReconcileRef::ChannelOperation {
            key_fingerprint: [9; 8],
            artifact_digest: Some([0xAB; 32]),
        },
        ReconcileRef::KeyLease { lease_id: 14 },
        ReconcileRef::VendorTask {
            owner: 0xFFFF,
            task: [5; 16],
        },
        ReconcileRef::Checkpoint { checkpoint_id: 15 },
    ]
}

#[test]
fn reconcile_ref_wire_rows() {
    // PRESERVE: every variant round-trips, with the §3.22 kind numbers.
    for (r, kind) in every_ref()
        .into_iter()
        .zip([1, 2, 2, 3, 4, 5, 6, 6, 7, 8, 9])
    {
        let w = r.to_wire();
        assert_eq!(w.kind, kind, "{r:?}");
        assert_eq!(ReconcileRef::from_wire(&w), Some(r));
    }
    // DENY: kind 0 and unknown kinds; a wrong length; a field outside the kind's row.
    let ok = ReconcileRef::Commit { commit_id: 1 }.to_wire();
    let bad = |f: &dyn Fn(&mut WireReconcile)| {
        let mut w = ok.clone();
        f(&mut w);
        ReconcileRef::from_wire(&w)
    };
    assert_eq!(bad(&|w| w.kind = 0), None);
    assert_eq!(bad(&|w| w.kind = 10), None);
    assert_eq!(bad(&|w| w.id.truncate(15)), None);
    assert_eq!(bad(&|w| w.part = 1), None);
    assert_eq!(bad(&|w| w.digest = vec![0; 32]), None);
    assert_eq!(bad(&|w| w.attempt = 1), None);
    let mut up = ReconcileRef::Upload {
        upload_id: 1,
        part: None,
    }
    .to_wire();
    up.attempt = 1;
    assert_eq!(ReconcileRef::from_wire(&up), None);
    let mut ch = every_ref()[7].to_wire();
    ch.digest.truncate(31);
    assert_eq!(ReconcileRef::from_wire(&ch), None);
    let mut idem = every_ref()[4].to_wire();
    idem.id.push(0);
    assert_eq!(ReconcileRef::from_wire(&idem), None);
    let mut vt = every_ref()[9].to_wire();
    vt.part = 0x1_0000;
    assert_eq!(ReconcileRef::from_wire(&vt), None);
    // DENY: an all-zero 16-byte ID, for every kind that carries one; the 8-byte fingerprints are not checked.
    for r in every_ref() {
        let mut w = r.to_wire();
        if w.id.len() == 16 {
            w.id = vec![0; 16];
            assert_eq!(ReconcileRef::from_wire(&w), None, "{r:?}");
        }
    }
    let mut fp = every_ref()[4].to_wire();
    fp.id = vec![0; 8];
    assert!(ReconcileRef::from_wire(&fp).is_some());
}

#[test]
fn to_status_round_trips() {
    let guard = GuardId::new("io.g4").expect("guard");
    for r in every_ref() {
        let e = NvStxError::builder(err::ERR_DEADLINE_EXCEEDED)
            .retry(RetryClass::Reconcile)
            .effect(Effect::Unknown)
            .reconcile(r)
            .guard(guard)
            .retry_after(250)
            .origin("nv-stx-storage/kernel.publication")
            .build();
        let s = e.to_status();
        assert_eq!(s.message_id, "err.deadline_exceeded");
        let d = decode_status(&s, SMALL, Call::Mutation(None));
        assert_eq!(d.code, err::ERR_DEADLINE_EXCEEDED);
        assert_eq!(d.kind, e.kind());
        assert_eq!(
            (d.retry, d.effect),
            (RetryClass::Reconcile, Effect::Unknown)
        );
        assert_eq!(d.reconcile, Some(r));
        assert_eq!(d.guard.as_deref(), Some("io.g4"));
        assert_eq!(
            d.origin.as_deref(),
            Some("nv-stx-storage/kernel.publication")
        );
        assert_eq!(d.retry_after.map(RetryAfter::as_millis), Some(250));
        assert!(d.defects.is_empty(), "{:?}", d.defects);
    }
    // Every registered code keeps its registry classification through the wire, and none decodes as success.
    for entry in registry::entries() {
        let mut b = NvStxError::builder(entry.code());
        if entry.effect() == Effect::Unknown {
            b = b.reconcile(ReconcileRef::Commit { commit_id: 1 });
        }
        let s = b.build().to_status();
        let d = decode_status(&s, SMALL, Call::Read);
        assert_eq!(
            (d.code, d.kind),
            (entry.code(), entry.kind()),
            "{}",
            entry.name()
        );
        assert_eq!(d.retry, entry.retry(), "{}", entry.name());
        assert!(d.defects.is_empty(), "{}: {:?}", entry.name(), d.defects);
    }
}

#[test]
fn known_code_registry_kind_wins() {
    let mut s = NvStxError::builder(err::ERR_CANCELLED).build().to_status();
    // PRESERVE: matching (or absent) wire kind, no defect.
    assert!(decode_status(&s, SMALL, Call::Read).defects.is_empty());
    s.kind = 0;
    assert!(decode_status(&s, SMALL, Call::Read).defects.is_empty());
    // DENY: a different wire kind is a defect and loses.
    s.kind = u32::from(ErrorKind::NotFound.to_wire());
    let d = decode_status(&s, SMALL, Call::Read);
    assert_eq!(d.kind, ErrorKind::Cancelled);
    assert_eq!(d.defects, vec![PeerDefect::KindMismatch { wire: s.kind }]);
    // A retry class outside `retry_allowed` is a defect and takes the default; an allowed one is kept.
    let mut s = NvStxError::builder(err::ERR_DEADLINE_EXCEEDED)
        .build()
        .to_status();
    s.retry = u32::from(RetryClass::Reconcile.to_wire());
    assert_eq!(
        decode_status(&s, SMALL, Call::Read).retry,
        RetryClass::Reconcile
    );
    s.retry = u32::from(RetryClass::Reselect.to_wire());
    let d = decode_status(&s, SMALL, Call::Read);
    assert_eq!(d.retry, RetryClass::Backoff);
    assert_eq!(
        d.defects,
        vec![PeerDefect::RetryNotAllowed { wire: s.retry }]
    );
}

#[test]
fn a_peer_effect_is_never_weakened() {
    let r = ReconcileRef::Commit { commit_id: 5 };
    // ERR_CANCELLED allows none and committed. A wire `unknown` is not allowed for it: on a mutation it stays
    // `unknown` (with the caller's identity), never the registry's `none`.
    let mut s = NvStxError::builder(err::ERR_CANCELLED).build().to_status();
    s.effect = u32::from(Effect::Unknown.to_wire());
    let d = decode_status(&s, SMALL, Call::Mutation(Some(r)));
    assert_eq!(d.effect, Effect::Unknown);
    assert_eq!(d.reconcile, Some(r));
    assert!(
        d.defects
            .contains(&PeerDefect::EffectNotAllowed { wire: s.effect })
    );
    // An allowed effect is kept as sent.
    s.effect = u32::from(Effect::Committed.to_wire());
    let d = decode_status(&s, SMALL, Call::Mutation(Some(r)));
    assert_eq!(d.effect, Effect::Committed);
    assert!(d.defects.is_empty());
    // A read changed nothing, whatever the reply says.
    s.effect = u32::from(Effect::Unknown.to_wire());
    assert_eq!(decode_status(&s, SMALL, Call::Read).effect, Effect::None);
    // Even when the code allows the peer's `unknown`: a read keeps its code, no reconcile, no defect.
    let allowed = NvStxError::builder(err::ERR_DEADLINE_EXCEEDED)
        .effect(Effect::Unknown)
        .reconcile(r)
        .build()
        .to_status();
    let d = decode_status(&allowed, SMALL, Call::Read);
    assert_eq!(
        (d.code, d.effect, d.reconcile),
        (err::ERR_DEADLINE_EXCEEDED, Effect::None, None)
    );
    assert!(d.defects.is_empty(), "{:?}", d.defects);
    // `partial` cannot be carried yet: `unknown` on a mutation, with a defect.
    s.effect = u32::from(Effect::Partial.to_wire());
    let d = decode_status(&s, SMALL, Call::Mutation(Some(r)));
    assert_eq!(d.effect, Effect::Unknown);
    assert!(d.defects.contains(&PeerDefect::PartialUnsupported));
}

#[test]
fn unknown_codes() {
    // Unknown code, known kind: the wire kind, retry and effect.
    let s = ErrorStatus {
        code: UNKNOWN_CODE,
        kind: u32::from(ErrorKind::NotFound.to_wire()),
        retry: u32::from(RetryClass::No.to_wire()),
        effect: u32::from(Effect::None.to_wire()),
        ..ErrorStatus::default()
    };
    let d = decode_status(&s, SMALL, Call::Read);
    assert_eq!(
        (d.code.get(), d.kind, d.retry, d.effect),
        (
            UNKNOWN_CODE,
            ErrorKind::NotFound,
            RetryClass::No,
            Effect::None
        )
    );
    assert!(d.defects.is_empty());
    // Unknown code, unknown kind: ERR_UNKNOWN_CODE (internal, no); unknown effect on a mutation, none on a read.
    let s = ErrorStatus {
        code: UNKNOWN_CODE,
        kind: 999,
        ..ErrorStatus::default()
    };
    let r = ReconcileRef::Operation { operation_id: 3 };
    let d = decode_status(&s, SMALL, Call::Mutation(Some(r)));
    assert_eq!(
        (d.code, d.kind, d.retry, d.effect, d.reconcile),
        (
            err::ERR_UNKNOWN_CODE,
            ErrorKind::Internal,
            RetryClass::No,
            Effect::Unknown,
            Some(r)
        )
    );
    let d = decode_status(&s, SMALL, Call::Read);
    assert_eq!(
        (d.code, d.effect, d.reconcile),
        (err::ERR_UNKNOWN_CODE, Effect::None, None)
    );
    // Code 0 and a code outside the ErrorCode layout are defects and never a known code.
    for code in [0, 0xEE00_0001, 0x1401_001D] {
        let s = ErrorStatus {
            code,
            ..ErrorStatus::default()
        };
        let d = decode_status(&s, SMALL, Call::Read);
        assert_eq!(d.code, err::ERR_UNKNOWN_CODE, "{code:#x}");
        assert!(d.defects.contains(&PeerDefect::InvalidCode), "{code:#x}");
    }
    // Every kind a newer peer may send under a code this release does not know keeps its kind; none becomes
    // `internal` (the FAILED rows of §3.22).
    let mut kinds = 0;
    for v in 1..=u16::MAX {
        let Some(k) = ErrorKind::from_wire(v) else {
            continue;
        };
        kinds += 1;
        let s = ErrorStatus {
            code: UNKNOWN_CODE,
            kind: u32::from(v),
            ..ErrorStatus::default()
        };
        let d = decode_status(&s, SMALL, Call::Read);
        assert_eq!(d.kind, k);
        assert!(k == ErrorKind::Internal || d.kind != ErrorKind::Internal);
    }
    assert!(kinds >= 40, "the kind table has {kinds} kinds");
}

#[test]
fn unknown_effect_needs_a_reconcile_identity() {
    let caller = ReconcileRef::Commit { commit_id: 77 };
    let peer = ReconcileRef::Commit { commit_id: 88 };
    let base = NvStxError::builder(md::MD_AMBIGUOUS_COMMIT)
        .reconcile(peer)
        .build()
        .to_status();
    // PRESERVE: the peer's valid reference wins.
    let d = decode_status(&base, SMALL, Call::Mutation(Some(caller)));
    assert_eq!((d.code, d.reconcile), (md::MD_AMBIGUOUS_COMMIT, Some(peer)));
    assert!(d.defects.is_empty());
    // DENY: without one, a defect, and the caller sees outcome_unknown with its own identity.
    let mut s = base.clone();
    s.reconcile = None;
    let d = decode_status(&s, SMALL, Call::Mutation(Some(caller)));
    assert_eq!(
        (d.code, d.kind, d.retry, d.reconcile),
        (
            err::ERR_OUTCOME_UNKNOWN,
            ErrorKind::OutcomeUnknown,
            RetryClass::Reconcile,
            Some(caller)
        )
    );
    assert!(d.defects.contains(&PeerDefect::UnknownWithoutReconcile));
    // An invalid reference counts as none.
    let mut s = base;
    if let Some(w) = s.reconcile.as_mut() {
        w.id.truncate(3);
    }
    let d = decode_status(&s, SMALL, Call::Mutation(None));
    assert_eq!((d.code, d.reconcile), (err::ERR_OUTCOME_UNKNOWN, None));
    assert!(d.defects.contains(&PeerDefect::InvalidReconcile));
}

#[test]
fn bounds_drop_never_trust() {
    let param = |key: &str, v: WireValue| WireParam {
        key: key.to_owned(),
        value: Some(v),
        owner_scope: Vec::new(),
    };
    let mut s = NvStxError::builder(err::ERR_CANCELLED).build().to_status();
    // Encoded size: at the bound kept, one over dropped (the code is kept).
    s.params = vec![param("limit", WireValue::U(1))];
    assert_eq!(decode_status(&s, MAX_ENCODED, Call::Read).params.len(), 1);
    let d = decode_status(&s, MAX_ENCODED + 1, Call::Read);
    assert!(d.params.is_empty() && d.code == err::ERR_CANCELLED);
    assert!(d.defects.contains(&PeerDefect::Oversize {
        len: MAX_ENCODED + 1
    }));
    // Param count and bytes.
    s.params = (0..MAX_PARAMS)
        .map(|_| param("k", WireValue::I(-1)))
        .collect();
    assert_eq!(
        decode_status(&s, SMALL, Call::Read).params.len(),
        MAX_PARAMS
    );
    s.params.push(param("k", WireValue::I(-1)));
    assert!(decode_status(&s, SMALL, Call::Read).params.is_empty());
    s.params = vec![param("k", WireValue::S("x".repeat(MAX_PARAMS_BYTES - 1)))];
    assert_eq!(decode_status(&s, SMALL, Call::Read).params.len(), 1);
    s.params = vec![param("k", WireValue::Id(vec![0; MAX_PARAMS_BYTES]))];
    let d = decode_status(&s, SMALL, Call::Read);
    assert!(d.params.is_empty() && d.defects.contains(&PeerDefect::ParamsOverBound));
    s.params.clear();
    // Guard: at most MAX_GUARD bytes and the GuardId grammar, whose longest name is 63 bytes (4 + 1 + 58).
    s.guard = format!("abcd.{}", "g".repeat(58));
    assert_eq!(
        decode_status(&s, SMALL, Call::Read).guard.map(|g| g.len()),
        Some(63)
    );
    s.guard.push('g');
    assert!(s.guard.len() <= MAX_GUARD);
    assert!(
        decode_status(&s, SMALL, Call::Read)
            .defects
            .contains(&PeerDefect::BadGuard)
    );
    s.guard = format!("abcd.{}", "g".repeat(MAX_GUARD));
    assert!(
        decode_status(&s, SMALL, Call::Read)
            .defects
            .contains(&PeerDefect::BadGuard)
    );
    s.guard = "IO.G4".to_owned();
    let d = decode_status(&s, SMALL, Call::Read);
    assert!(d.guard.is_none() && d.defects.contains(&PeerDefect::BadGuard));
    s.guard.clear();
    // Origin and vendor.
    s.origin = "o".repeat(MAX_ORIGIN);
    assert!(decode_status(&s, SMALL, Call::Read).origin.is_some());
    s.origin.push('o');
    assert!(
        decode_status(&s, SMALL, Call::Read)
            .defects
            .contains(&PeerDefect::OriginOverBound)
    );
    s.origin.clear();
    s.vendor = vec![1; MAX_VENDOR];
    assert_eq!(
        decode_status(&s, SMALL, Call::Read).vendor.len(),
        MAX_VENDOR
    );
    s.vendor.push(1);
    let d = decode_status(&s, SMALL, Call::Read);
    assert!(d.vendor.is_empty() && d.defects.contains(&PeerDefect::VendorOverBound));
}

/// The 0.14 registry fix: ERR_UNKNOWN_CODE and ERR_MALFORMED_MESSAGE may carry `unknown` (with a reconcile identity),
/// so a receiver can raise them for an uncertain mutation and a peer can relay them without a defect.
#[test]
fn unclassifiable_replies_may_stay_unknown() {
    let r = ReconcileRef::Commit { commit_id: 9 };
    for code in [err::ERR_UNKNOWN_CODE, err::ERR_MALFORMED_MESSAGE] {
        let e = NvStxError::builder(code)
            .effect(Effect::Unknown)
            .reconcile(r)
            .build();
        assert_eq!((e.code(), e.effect()), (code, Effect::Unknown));
        let d = decode_status(&e.to_status(), SMALL, Call::Mutation(None));
        assert_eq!(
            (d.code, d.effect, d.reconcile),
            (code, Effect::Unknown, Some(r))
        );
        assert!(d.defects.is_empty(), "{:?}", d.defects);
        // The default is still `none`.
        assert_eq!(NvStxError::builder(code).build().effect(), Effect::None);
    }
}

#[test]
fn missing_and_malformed() {
    let r = ReconcileRef::Job {
        job_id: 4,
        attempt: 1,
    };
    let d = decode_missing(Call::Read);
    assert_eq!(
        (d.code, d.kind, d.effect),
        (err::ERR_UNKNOWN_CODE, ErrorKind::Internal, Effect::None)
    );
    assert_eq!(d.defects, vec![PeerDefect::MissingStatus]);
    let d = decode_missing(Call::Mutation(Some(r)));
    assert_eq!((d.effect, d.reconcile), (Effect::Unknown, Some(r)));
    let d = decode_malformed(Call::Mutation(Some(r)));
    assert_eq!(
        (d.code, d.kind, d.effect, d.reconcile),
        (
            err::ERR_MALFORMED_MESSAGE,
            ErrorKind::ProtocolViolation,
            Effect::Unknown,
            Some(r)
        )
    );
    let d = decode_malformed(Call::Read);
    assert_eq!(
        (d.code, d.effect),
        (err::ERR_MALFORMED_MESSAGE, Effect::None)
    );
    // A mutation with no identity anywhere: outcome_unknown, nothing to replay against.
    let d = decode_malformed(Call::Mutation(None));
    assert_eq!((d.code, d.reconcile), (err::ERR_OUTCOME_UNKNOWN, None));
}
