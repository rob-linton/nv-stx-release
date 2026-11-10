//! The shared node-authority idempotency helper (SEAM-17 INV-MGT-10; SEAM-20 §3.16): binding, lookup, retention,
//! capacity, record and replay, over hand-built journal frames.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use super::*;
use nv_stx_journal::frame::{FLAG_BATCH_END, FLAG_BATCH_START};

const NODE: [u8; 16] = [0x40, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01];
const KEY: &str = "ik_0123456789ABCDEFGHJKMNPQRS";
const NOW: u64 = 1_762_560_000_000;
const DAY: u64 = 86_400_000;

fn actor(n: u8) -> PrincipalId {
    PrincipalId::from_bytes([n; 16]).unwrap()
}

fn audit() -> AuditEventId {
    AuditEventId::from_bytes([0xA3; 16]).unwrap()
}

fn binding(who: PrincipalId, if_match: &str, body: &[u8]) -> Binding {
    Binding::new(
        NODE,
        who,
        KEY,
        "system.trust.update",
        "/v1/system/trust",
        Some(if_match),
        body_digest(body),
    )
    .unwrap()
}

fn outcome(body: &[u8]) -> Outcome<'_> {
    Outcome {
        status: 200,
        body,
        link: "/v1/system/trust",
        etag: Some("\"6\""),
        resource_id: None,
    }
}

fn frame(seq: u64, r: (u16, u16, Vec<u8>)) -> Frame {
    Frame {
        flags: FLAG_BATCH_START | FLAG_BATCH_END,
        seq,
        record_type: r.0,
        payload_version: r.1,
        payload: r.2,
    }
}

fn frames_of(recs: Vec<(u16, u16, Vec<u8>)>) -> Vec<Frame> {
    recs.into_iter()
        .zip(1u64..)
        .map(|(r, s)| frame(s, r))
        .collect()
}

/// The binding binds every SEAM-20 §3.16 member a node route supplies: the actor, operation, target, If-Match and
/// body; JSON bodies compare by their JCS bytes (key order and whitespace do not matter), others by their raw bytes.
#[test]
fn ct_mgt_10_the_binding_digest_binds_actor_operation_target_if_match_and_body() {
    let b = binding(actor(1), "\"5\"", br#"{"a":1,"b":2}"#);
    assert_eq!(b, binding(actor(1), "\"5\"", b" { \"b\" : 2, \"a\" : 1 } "));
    let other_digest = |x: Binding| assert_ne!(x.digest, b.digest);
    other_digest(binding(actor(2), "\"5\"", br#"{"a":1,"b":2}"#));
    other_digest(binding(actor(1), "\"6\"", br#"{"a":1,"b":2}"#));
    other_digest(binding(actor(1), "\"5\"", br#"{"a":1,"b":3}"#));
    let with = |op: &'static str, target: &str| {
        Binding::new(
            NODE,
            actor(1),
            KEY,
            op,
            target,
            Some("\"5\""),
            body_digest(br#"{"a":1,"b":2}"#),
        )
        .unwrap()
    };
    other_digest(with("system.console_bindings.create", "/v1/system/trust"));
    other_digest(with("system.trust.update", "/v1/system/console-bindings"));
    // not I-JSON (a duplicate key): the raw bytes, so a reordering is another body
    assert_eq!(
        body_digest(b"{\"a\":1,\"a\":2}"),
        sha256(b"{\"a\":1,\"a\":2}")
    );
    assert_ne!(body_digest(b"not json"), body_digest(b"not  json"));
    // DENY: a key outside SEAM-20 §3.16's rule binds nothing
    assert_eq!(
        Binding::new(
            NODE,
            actor(1),
            "short",
            "system.trust.update",
            "/t",
            None,
            [0; 32]
        ),
        Err(err::ERR_IDEMPOTENCY_KEY_INVALID)
    );
}

/// ALLOW: no record is fresh. Replay: the same actor, key and digest. DENY: the same actor and key with another
/// digest is a conflict. Binding: another actor under the same key is a fresh request, never the first answer.
#[test]
fn ct_mgt_10_prior_replays_conflicts_and_keys_by_actor() {
    let body = br#"{"generation":6}"#;
    let b = binding(actor(1), "\"5\"", body);
    assert!(matches!(
        prior(&[], &b, NOW, NODE_CLOCK).unwrap(),
        Prior::Fresh
    ));
    let fs = frames_of(vec![
        record(&b, &outcome(b"{}"), audit(), NOW, NODE_CLOCK).unwrap(),
    ]);
    match prior(&fs, &b, NOW, NODE_CLOCK).unwrap() {
        Prior::Replay(r) => assert_eq!(
            (r.http_status, r.body.clone()),
            (200, ReplayBody::Inline(b"{}".to_vec()))
        ),
        other => panic!("{other:?}"),
    }
    let changed = binding(actor(1), "\"5\"", br#"{"generation":7}"#);
    assert!(matches!(
        prior(&fs, &changed, NOW, NODE_CLOCK).unwrap(),
        Prior::Conflict
    ));
    let other_actor = binding(actor(2), "\"5\"", body);
    assert!(matches!(
        prior(&fs, &other_actor, NOW, NODE_CLOCK).unwrap(),
        Prior::Fresh
    ));
    // the latest record of an actor and key counts
    let later = binding(actor(1), "\"5\"", br#"{"generation":7}"#);
    let fs = frames_of(vec![
        record(&b, &outcome(b"{}"), audit(), NOW, NODE_CLOCK).unwrap(),
        record(&later, &outcome(b"[]"), audit(), NOW, NODE_CLOCK).unwrap(),
    ]);
    assert!(matches!(
        prior(&fs, &b, NOW, NODE_CLOCK).unwrap(),
        Prior::Conflict
    ));
}

/// SEAM-20 §3.16 retention: with qualified time a record is replayed until `created + 24 h` and is gone after (a
/// retry is a fresh request); with unqualified time (this agent's) expiry never runs.
#[test]
fn ct_mgt_10_retention_expires_only_with_qualified_time() {
    let b = binding(actor(1), "\"5\"", b"{}");
    let fs = frames_of(vec![
        record(&b, &outcome(b"{}"), audit(), NOW, TimeQuality::Qualified).unwrap(),
    ]);
    let at = |t: u64, q: TimeQuality| prior(&fs, &b, t, q).unwrap();
    assert!(matches!(
        at(NOW + DAY - 1, TimeQuality::Qualified),
        Prior::Replay(_)
    ));
    assert!(matches!(
        at(NOW + DAY, TimeQuality::Qualified),
        Prior::Fresh
    ));
    assert!(matches!(
        at(NOW + 30 * DAY, TimeQuality::Unqualified),
        Prior::Replay(_)
    ));
    assert_eq!(NODE_CLOCK, TimeQuality::Unqualified);
    let r = rec::decode_idempotency_record(&fs[0].payload, 1).unwrap();
    assert_eq!(
        (r.created_unix_ms, r.expires_unix_ms, r.time_qualified),
        (NOW, NOW + DAY, true)
    );
}

/// DENY (SEAM-20 §3.16, `ERR_IDEMPOTENCY_STORE_UNAVAILABLE`): a `0x0042` frame that does not decode and may be this
/// request's (unreadable, or naming this actor and key) fails the lookup closed, and `admit` refuses. PRESERVE: one
/// that names another actor is passed over.
#[test]
fn an_unreadable_record_fails_the_lookup_closed() {
    let b = binding(actor(1), "\"5\"", b"{}");
    let garbage = frames_of(vec![(rec::RECORD_TYPE, 1, vec![0xFF, 0x00])]);
    assert_eq!(
        prior(&garbage, &b, NOW, NODE_CLOCK).unwrap_err(),
        err::ERR_IDEMPOTENCY_STORE_UNAVAILABLE
    );
    assert_eq!(
        admit(&garbage, &b, NOW, NODE_CLOCK, 100),
        Err(NotAdmitted::Unreadable)
    );
    let ours = record(&b, &outcome(b"{}"), audit(), NOW, NODE_CLOCK).unwrap();
    let theirs = record(
        &binding(actor(2), "\"5\"", b"{}"),
        &outcome(b"{}"),
        audit(),
        NOW,
        NODE_CLOCK,
    )
    .unwrap();
    // an unknown payload_version over a readable record
    let mine_v2 = frames_of(vec![(ours.0, 2, ours.2.clone())]);
    assert_eq!(
        prior(&mine_v2, &b, NOW, NODE_CLOCK).unwrap_err(),
        err::ERR_IDEMPOTENCY_STORE_UNAVAILABLE
    );
    let theirs_v2 = frames_of(vec![(theirs.0, 2, theirs.2.clone())]);
    assert!(matches!(
        prior(&theirs_v2, &b, NOW, NODE_CLOCK).unwrap(),
        Prior::Fresh
    ));
}

/// SEAM-20 OD-ERR-06 capacity: 1,024 live records, or 1 MiB of them, refuse the next (`MGT_LOCAL_PERSIST_FAILED`);
/// records past their expiry with qualified time do not count.
#[test]
fn the_capacity_refuses_the_1025th_record() {
    let mut recs = Vec::new();
    for i in 0..CAPACITY_RECORDS {
        let key = format!("ik_capacity_{i:08}_xx");
        let b = Binding::new(
            NODE,
            actor(1),
            &key,
            "system.trust.update",
            "/t",
            None,
            [0; 32],
        )
        .unwrap();
        recs.push(record(&b, &outcome(b"{}"), audit(), NOW, NODE_CLOCK).unwrap());
    }
    let fs = frames_of(recs);
    let next = binding(actor(9), "\"5\"", b"{}");
    assert_eq!(
        admit(&fs, &next, NOW, NODE_CLOCK, 100),
        Err(NotAdmitted::Full)
    );
    assert_eq!(NotAdmitted::Full.code(), mgt::MGT_LOCAL_PERSIST_FAILED);
    // PRESERVE: one fewer leaves room; expired records with qualified time leave room
    assert!(admit(&fs[1..], &next, NOW, NODE_CLOCK, 100).is_ok());
    assert!(admit(&fs, &next, NOW + DAY, TimeQuality::Qualified, 100).is_ok());
    // the byte bound
    assert!(!room(&fs[..10], NOW, NODE_CLOCK, CAPACITY_BYTES));
    assert!(room(&[], NOW, NODE_CLOCK, CAPACITY_BYTES));
    assert!(!room(&[], NOW, NODE_CLOCK, CAPACITY_BYTES + 1));
}

/// `admit` refuses when the binding's actor and key were recorded meanwhile, whatever the digest.
#[test]
fn admit_refuses_a_binding_recorded_meanwhile() {
    let b = binding(actor(1), "\"5\"", b"{}");
    let fs = frames_of(vec![
        record(&b, &outcome(b"{}"), audit(), NOW, NODE_CLOCK).unwrap(),
    ]);
    assert_eq!(
        admit(&fs, &b, NOW, NODE_CLOCK, 100),
        Err(NotAdmitted::Recorded)
    );
    let other = binding(actor(1), "\"6\"", b"{}");
    assert_eq!(
        admit(&fs, &other, NOW, NODE_CLOCK, 100),
        Err(NotAdmitted::Recorded)
    );
    assert_eq!(
        NotAdmitted::Recorded.code(),
        err::ERR_IDEMPOTENCY_KEY_REUSED
    );
}

/// A body up to 1 KiB is replayed from the record; a longer one is recorded as its digest and link and replayed by the
/// route's renderer only when the rendering hashes to that digest (DENY: another rendering, or none, is
/// `ERR_IDEMPOTENCY_STORE_UNAVAILABLE`, never a second run). The entity tag comes back with the replay.
#[test]
fn ct_mgt_10_replay_inline_and_linked_bodies() {
    let b = binding(actor(1), "\"5\"", b"{}");
    let small = vec![b'x'; MAX_INLINE_BODY];
    let r = rec::decode_idempotency_record(
        &record(&b, &outcome(&small), audit(), NOW, NODE_CLOCK)
            .unwrap()
            .2,
        1,
    )
    .unwrap();
    assert!(matches!(&r.body, ReplayBody::Inline(x) if *x == small));
    match replay(&r, &[], &no_render) {
        Answer::ReplayedTagged(200, body, tag) => {
            assert_eq!((body, tag.as_str()), (small, "\"6\""))
        }
        _ => panic!("not a tagged replay"),
    }
    let big = vec![b'y'; MAX_INLINE_BODY + 1];
    let r = rec::decode_idempotency_record(
        &record(&b, &outcome(&big), audit(), NOW, NODE_CLOCK)
            .unwrap()
            .2,
        1,
    )
    .unwrap();
    assert!(
        matches!(&r.body, ReplayBody::Linked { link, .. } if link == "/v1/system/trust"),
        "{:?}",
        r.body
    );
    let same = big.clone();
    let render = move |_: &[Frame], link: &str, tag: Option<&str>| {
        (link == "/v1/system/trust" && tag == Some("\"6\"")).then(|| same.clone())
    };
    assert!(
        matches!(replay(&r, &[], &render), Answer::ReplayedTagged(200, ref body, _) if *body == big)
    );
    let wrong = |_: &[Frame], _: &str, _: Option<&str>| Some(b"other".to_vec());
    for a in [replay(&r, &[], &wrong), replay(&r, &[], &no_render)] {
        match a {
            Answer::Refused(f) => {
                assert_eq!(f, Refusal::problem(err::ERR_IDEMPOTENCY_STORE_UNAVAILABLE))
            }
            _ => panic!("not refused"),
        }
    }
    // without an entity tag, a plain replay
    let plain = Outcome {
        etag: None,
        status: 202,
        resource_id: Some([0xC1; 16]),
        ..outcome(b"{}")
    };
    let r =
        rec::decode_idempotency_record(&record(&b, &plain, audit(), NOW, NODE_CLOCK).unwrap().2, 1)
            .unwrap();
    assert_eq!(r.resource_id, Some([0xC1; 16]));
    assert!(
        matches!(replay(&r, &[], &no_render), Answer::Replayed(202, ref body) if body == b"{}")
    );
}
