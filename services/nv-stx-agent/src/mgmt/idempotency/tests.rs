//! The shared node-authority idempotency helper (SEAM-17 INV-MGT-10; SEAM-20 §3.16): binding, lookup, retention on
//! the boot clock (XO ruling, 10 November 2026), capacity, record and replay, over hand-built journal frames.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use super::*;
use nv_stx_journal::frame::{FLAG_BATCH_END, FLAG_BATCH_START};

const NODE: [u8; 16] = [0x40, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01];
const OTHER_NODE: [u8; 16] = [0x40, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x02];
const KEY: &str = "ik_0123456789ABCDEFGHJKMNPQRS";
const NOW: u64 = 1_762_560_000_000;
const DAY: u64 = 86_400_000;
const BOOT_A: [u8; 16] = [0xA1; 16];
const BOOT_B: [u8; 16] = [0xB2; 16];
/// An hour into a boot, in nanoseconds.
const HOUR_NS: u64 = 3_600_000_000_000;

// The hand-built frame sets below all number their seqs from 1, so each scan gets a fresh decode cache.
fn prior(fs: &[Frame], b: &Binding, at: &At) -> Result<Prior, ErrorCode> {
    super::prior(&Decoded::default(), fs, b, at)
}
fn admit(fs: &[Frame], b: &Binding, at: &At, len: usize) -> Result<(), NotAdmitted> {
    super::admit(&Decoded::default(), fs, b, at, len)
}
fn room(fs: &[Frame], at: &At, extra: usize) -> bool {
    super::room(&Decoded::default(), fs, at, extra)
}
fn live_usage(fs: &[Frame], at: &At) -> (usize, usize) {
    super::live_usage(&Decoded::default(), fs, at)
}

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

fn stamp(boot_id: [u8; 16], boottime_ns: u64) -> Option<BootNow> {
    Some(BootNow {
        boot_id,
        boottime_ns,
    })
}

/// A scan on this node (agent and journal both [`NODE`]) at boot clock `boot`.
fn here(boot: Option<BootNow>) -> At {
    At {
        boot,
        node: ThisNode {
            agent: Some(NODE),
            journal: Some(NODE),
        },
    }
}

/// A record of `b` stamped `boot`.
fn rec_at(b: &Binding, boot: Option<BootNow>) -> (u16, u16, Vec<u8>) {
    record(b, &outcome(b"{}"), audit(), NOW, boot).unwrap()
}

fn decoded(r: &(u16, u16, Vec<u8>)) -> IdempotencyRecord {
    rec::decode_idempotency_record(&r.2, r.1).unwrap()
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
    let at = here(stamp(BOOT_A, HOUR_NS));
    let body = br#"{"generation":6}"#;
    let b = binding(actor(1), "\"5\"", body);
    assert!(matches!(prior(&[], &b, &at).unwrap(), Prior::Fresh));
    let fs = frames_of(vec![rec_at(&b, at.boot)]);
    match prior(&fs, &b, &at).unwrap() {
        Prior::Replay(r) => assert_eq!(
            (r.http_status, r.body.clone()),
            (200, ReplayBody::Inline(b"{}".to_vec()))
        ),
        other => panic!("{other:?}"),
    }
    let changed = binding(actor(1), "\"5\"", br#"{"generation":7}"#);
    assert!(matches!(
        prior(&fs, &changed, &at).unwrap(),
        Prior::Conflict
    ));
    let other_actor = binding(actor(2), "\"5\"", body);
    assert!(matches!(
        prior(&fs, &other_actor, &at).unwrap(),
        Prior::Fresh
    ));
    // the latest record of an actor and key counts
    let later = binding(actor(1), "\"5\"", br#"{"generation":7}"#);
    let fs = frames_of(vec![
        rec_at(&b, at.boot),
        record(&later, &outcome(b"[]"), audit(), NOW, at.boot).unwrap(),
    ]);
    assert!(matches!(prior(&fs, &b, &at).unwrap(), Prior::Conflict));
}

/// The record is stamped with the boot clock at its terminal outcome (keys 18 and 19), and the wall-clock members are
/// informational: `time_qualified` is false (no trusted time, SEAM-06). With no clock the record is unstamped.
#[test]
fn ct_mgt_10_the_record_carries_the_boot_stamp() {
    let b = binding(actor(1), "\"5\"", b"{}");
    let r = decoded(&rec_at(&b, stamp(BOOT_A, 7 * HOUR_NS)));
    assert_eq!(r.boot, stamp(BOOT_A, 7 * HOUR_NS));
    assert_eq!(
        (r.created_unix_ms, r.expires_unix_ms, r.time_qualified),
        (NOW, NOW + DAY, false)
    );
    assert_eq!(decoded(&rec_at(&b, None)).boot, None);
}

/// Same boot (brief test 2, the helper half). ALLOW: replayed while `now - boottime < R`. DENY of a replay: at
/// `now - boottime >= R` the record has expired, so the same request is fresh and the same key with another body is
/// fresh too (never a conflict); the expired record no longer blocks `admit`.
#[test]
fn ct_mgt_10_retention_same_boot_expires_after_r() {
    let b = binding(actor(1), "\"5\"", b"{}");
    let written = 2 * HOUR_NS;
    let fs = frames_of(vec![rec_at(&b, stamp(BOOT_A, written))]);
    let at = |ns: u64| here(stamp(BOOT_A, ns));
    let r = decoded(&rec_at(&b, stamp(BOOT_A, written)));
    assert_eq!(
        expired(&r, stamp(BOOT_A, written + RETENTION_NS - 1), at(0).node),
        Expiry::Live
    );
    assert_eq!(
        expired(&r, stamp(BOOT_A, written + RETENTION_NS), at(0).node),
        Expiry::Expired
    );
    assert!(matches!(
        prior(&fs, &b, &at(written + RETENTION_NS - 1)).unwrap(),
        Prior::Replay(_)
    ));
    assert!(matches!(
        prior(&fs, &b, &at(written + RETENTION_NS)).unwrap(),
        Prior::Fresh
    ));
    let other_body = binding(actor(1), "\"5\"", b"[1]");
    assert!(matches!(
        prior(&fs, &other_body, &at(written + RETENTION_NS)).unwrap(),
        Prior::Fresh
    ));
    assert_eq!(
        admit(&fs, &b, &at(written + RETENTION_NS - 1), 100),
        Err(NotAdmitted::Recorded)
    );
    assert!(admit(&fs, &b, &at(written + RETENTION_NS), 100).is_ok());
    // a clock that went backwards within one boot never expires a record
    assert_eq!(expired(&r, stamp(BOOT_A, 0), at(0).node), Expiry::Live);
    assert_eq!(RETENTION_NS, 86_400_000_000_000, "SEAM-20 OD-ERR-06: 24 h");
}

/// An earlier boot (brief test 3). ALLOW: a record from boot A replays in boot B while B's clock is under `R`, however
/// late in boot A it was written. DENY of a replay: once B's clock reaches `R` it has expired.
#[test]
fn ct_mgt_10_retention_earlier_boot_expires_once_this_boot_passes_r() {
    let b = binding(actor(1), "\"5\"", b"{}");
    for written in [0, HOUR_NS, 30 * 24 * HOUR_NS] {
        let fs = frames_of(vec![rec_at(&b, stamp(BOOT_A, written))]);
        assert!(
            matches!(
                prior(&fs, &b, &here(stamp(BOOT_B, RETENTION_NS - 1))).unwrap(),
                Prior::Replay(_)
            ),
            "written at {written}"
        );
        assert!(
            matches!(
                prior(&fs, &b, &here(stamp(BOOT_B, RETENTION_NS))).unwrap(),
                Prior::Fresh
            ),
            "written at {written}"
        );
    }
}

/// Fail to keep (XO and SEAM-20 owner, 10 November 2026). DENY of expiry: a legacy unstamped record, an unreadable
/// boot ID or boot clock, a journal of another node, and an unknown node never expire a record, however late the
/// clock: it still replays and still counts against the capacity. PRESERVE: the same record on this node with a
/// readable clock expires.
#[test]
fn ct_mgt_10_fail_to_keep_unstamped_unreadable_and_foreign_records() {
    let b = binding(actor(1), "\"5\"", b"{}");
    let late = 10 * RETENTION_NS;
    let stamped = frames_of(vec![rec_at(&b, stamp(BOOT_A, 0))]);
    let legacy = frames_of(vec![rec_at(&b, None)]);
    let foreign = |agent: Option<[u8; 16]>, journal: Option<[u8; 16]>| At {
        boot: stamp(BOOT_A, late),
        node: ThisNode { agent, journal },
    };
    let cases: [(&str, &[Frame], At, Kept); 7] = [
        (
            "legacy unstamped",
            &legacy,
            here(stamp(BOOT_A, late)),
            Kept::Unstamped,
        ),
        (
            "legacy unstamped, another boot",
            &legacy,
            here(stamp(BOOT_B, late)),
            Kept::Unstamped,
        ),
        ("unreadable boot clock", &stamped, here(None), Kept::NoClock),
        (
            "foreign journal",
            &stamped,
            foreign(Some(NODE), Some(OTHER_NODE)),
            Kept::ForeignNode,
        ),
        (
            "agent node unknown",
            &stamped,
            foreign(None, Some(NODE)),
            Kept::ForeignNode,
        ),
        (
            "journal node unknown",
            &stamped,
            foreign(Some(NODE), None),
            Kept::ForeignNode,
        ),
        (
            "both foreign",
            &stamped,
            foreign(Some(OTHER_NODE), Some(NODE)),
            Kept::ForeignNode,
        ),
    ];
    for (what, fs, at, why) in cases {
        let r = rec::decode_idempotency_record(&fs[0].payload, 1).unwrap();
        assert_eq!(expired(&r, at.boot, at.node), Expiry::Kept(why), "{what}");
        assert!(
            matches!(prior(fs, &b, &at).unwrap(), Prior::Replay(_)),
            "{what}: kept, so replayed"
        );
        assert_eq!(live_usage(fs, &at).0, 1, "{what}: kept, so counted");
    }
    // the unreadable boot ID through the retention clock: a source whose boot ID cannot be read gives no clock
    let src = FakeBoot::at(BOOT_A, late);
    let retention = Retention::new(src.clone(), NODE);
    assert!(matches!(
        prior(&stamped, &b, &retention.at(Some(NODE))).unwrap(),
        Prior::Fresh
    ));
    src.set(None, Some(late));
    assert_eq!(retention.now(), None);
    assert!(matches!(
        prior(&stamped, &b, &retention.at(Some(NODE))).unwrap(),
        Prior::Replay(_)
    ));
    src.set(Some(BOOT_A), None);
    assert_eq!(retention.now(), None);
    assert!(matches!(
        prior(&stamped, &b, &retention.at(Some(NODE))).unwrap(),
        Prior::Replay(_)
    ));
    // an unwired host never stamps and never expires
    assert_eq!(Retention::unwired().now(), None);
    assert!(matches!(
        prior(&stamped, &b, &Retention::unwired().at(Some(NODE))).unwrap(),
        Prior::Replay(_)
    ));
    // PRESERVE: this node, readable clock, past R
    assert!(matches!(
        prior(&stamped, &b, &here(stamp(BOOT_A, late))).unwrap(),
        Prior::Fresh
    ));
}

/// DENY (SEAM-20 §3.16, `ERR_IDEMPOTENCY_STORE_UNAVAILABLE`): a `0x0042` frame that does not decode and may be this
/// request's (unreadable, or naming this actor and key) fails the lookup closed, and `admit` refuses. PRESERVE: one
/// that names another actor is passed over.
#[test]
fn an_unreadable_record_fails_the_lookup_closed() {
    let at = here(stamp(BOOT_A, HOUR_NS));
    let b = binding(actor(1), "\"5\"", b"{}");
    let garbage = frames_of(vec![(rec::RECORD_TYPE, 1, vec![0xFF, 0x00])]);
    assert_eq!(
        prior(&garbage, &b, &at).unwrap_err(),
        err::ERR_IDEMPOTENCY_STORE_UNAVAILABLE
    );
    assert_eq!(admit(&garbage, &b, &at, 100), Err(NotAdmitted::Unreadable));
    let ours = rec_at(&b, at.boot);
    let theirs = rec_at(&binding(actor(2), "\"5\"", b"{}"), at.boot);
    // an unknown payload_version over a readable record
    let mine_v2 = frames_of(vec![(ours.0, 2, ours.2.clone())]);
    assert_eq!(
        prior(&mine_v2, &b, &at).unwrap_err(),
        err::ERR_IDEMPOTENCY_STORE_UNAVAILABLE
    );
    let theirs_v2 = frames_of(vec![(theirs.0, 2, theirs.2.clone())]);
    assert!(matches!(prior(&theirs_v2, &b, &at).unwrap(), Prior::Fresh));
    // an undecodable frame cannot be proven expired, so it counts against the capacity at any clock
    assert_eq!(
        live_usage(&garbage, &here(stamp(BOOT_A, 10 * RETENTION_NS))).0,
        1
    );
}

fn capacity_records(boot: Option<BootNow>) -> Vec<Frame> {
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
        recs.push(record(&b, &outcome(b"{}"), audit(), NOW, boot).unwrap());
    }
    frames_of(recs)
}

/// SEAM-20 OD-ERR-06 capacity (brief test 5): 1,024 unexpired records, or 1 MiB of them, refuse the next
/// (`MGT_LOCAL_PERSIST_FAILED`). PRESERVE: one fewer leaves room, and so do 1,024 expired records.
#[test]
fn the_capacity_refuses_the_1025th_record() {
    let written = stamp(BOOT_A, HOUR_NS);
    let fs = capacity_records(written);
    let within = here(stamp(BOOT_A, HOUR_NS + RETENTION_NS - 1));
    let next = binding(actor(9), "\"5\"", b"{}");
    assert_eq!(admit(&fs, &next, &within, 100), Err(NotAdmitted::Full));
    assert_eq!(NotAdmitted::Full.code(), mgt::MGT_LOCAL_PERSIST_FAILED);
    assert!(admit(&fs[1..], &next, &within, 100).is_ok());
    let past = here(stamp(BOOT_A, HOUR_NS + RETENTION_NS));
    assert!(admit(&fs, &next, &past, 100).is_ok());
    // the byte bound
    assert!(!room(&fs[..10], &within, CAPACITY_BYTES));
    assert!(room(&[], &within, CAPACITY_BYTES));
    assert!(!room(&[], &within, CAPACITY_BYTES + 1));
}

/// The capacity counts only unexpired records (the review's HIGH, helper half). ALLOW: 1,024 expired records, of this
/// boot or an earlier one, leave the full capacity: 0 counted. DENY: 1,024 unstamped ones, or 1,024 on an unreadable
/// clock, still fill it.
#[test]
fn ct_mgt_10_capacity_counts_only_unexpired_records() {
    let next = binding(actor(9), "\"5\"", b"{}");
    let same_boot = capacity_records(stamp(BOOT_A, 0));
    let past = here(stamp(BOOT_A, RETENTION_NS));
    assert_eq!(live_usage(&same_boot, &past), (0, 0));
    assert!(admit(&same_boot, &next, &past, 100).is_ok());
    assert_eq!(
        live_usage(&same_boot, &here(stamp(BOOT_B, RETENTION_NS))).0,
        0
    );
    assert_eq!(
        admit(&same_boot, &next, &here(None), 100),
        Err(NotAdmitted::Full)
    );
    let legacy = capacity_records(None);
    assert_eq!(
        admit(&legacy, &next, &here(stamp(BOOT_B, 10 * RETENTION_NS)), 100),
        Err(NotAdmitted::Full)
    );
}

/// `admit` refuses when the binding's actor and key were recorded meanwhile, whatever the digest.
#[test]
fn admit_refuses_a_binding_recorded_meanwhile() {
    let at = here(stamp(BOOT_A, HOUR_NS));
    let b = binding(actor(1), "\"5\"", b"{}");
    let fs = frames_of(vec![rec_at(&b, at.boot)]);
    assert_eq!(admit(&fs, &b, &at, 100), Err(NotAdmitted::Recorded));
    let other = binding(actor(1), "\"6\"", b"{}");
    assert_eq!(admit(&fs, &other, &at, 100), Err(NotAdmitted::Recorded));
    assert_eq!(
        NotAdmitted::Recorded.code(),
        err::ERR_IDEMPOTENCY_KEY_REUSED
    );
}

/// The kernel's boot ID text parses to its 16 bytes; any other text, or an all-zero ID, is no boot ID (so nothing
/// expires). `/proc/uptime`'s first field parses to nanoseconds.
#[test]
fn the_boot_id_and_uptime_parse() {
    assert_eq!(
        parse_boot_id("3f0c2a5e-9b7d-4c61-a8e2-f1d07b6c5a49\n"),
        Some([
            0x3f, 0x0c, 0x2a, 0x5e, 0x9b, 0x7d, 0x4c, 0x61, 0xa8, 0xe2, 0xf1, 0xd0, 0x7b, 0x6c,
            0x5a, 0x49
        ])
    );
    assert!(parse_boot_id("3F0C2A5E-9B7D-4C61-A8E2-F1D07B6C5A49").is_some());
    for bad in [
        "",
        "\n",
        "3f0c2a5e9b7d4c61a8e2f1d07b6c5a49",
        "3f0c2a5e-9b7d-4c61-a8e2-f1d07b6c5a4",
        "3f0c2a5e-9b7d-4c61-a8e2-f1d07b6c5a49x",
        "3f0c2a5e-9b7d-4c61-a8e2-f1d07b6c5ag9",
        "+f0c2a5e-9b7d-4c61-a8e2-f1d07b6c5a49",
        "00000000-0000-0000-0000-000000000000\n",
        "3f0c2a5e-9b7d-4c61-a8e2-f1d07b6c5a49\n\n",
    ] {
        assert_eq!(parse_boot_id(bad), None, "{bad:?}");
    }
    assert_eq!(
        parse_uptime_ns("350735.47 234388.90\n"),
        Some(350_735_470_000_000)
    );
    assert_eq!(parse_uptime_ns("0.00 0.00\n"), Some(0));
    assert_eq!(parse_uptime_ns("12 3"), Some(12_000_000_000));
    assert_eq!(parse_uptime_ns("1.123456789 0"), Some(1_123_456_789));
    for bad in [
        "",
        "abc 1",
        "-1.0 2",
        "1.1234567890 0",
        ".5 1",
        "99999999999999999999.0 1",
    ] {
        assert_eq!(parse_uptime_ns(bad), None, "{bad:?}");
    }
    // on this host, both read (the builder and the card are Linux)
    let sys = SystemBoot::read();
    assert!(sys.boot_id().is_some(), "the host's boot ID");
    assert!(
        sys.boottime_ns().is_some_and(|n| n > 0),
        "the host's boot clock"
    );
}

/// The decode cache answers what a fresh decode answers: one memo across a growing journal gives the same lookups and
/// counts as a fresh one at every step, and a frame whose payload differs under a cached seq (length or version) is
/// decoded again, never served from the cache.
#[test]
fn the_decode_cache_answers_as_a_fresh_decode() {
    let memo = Decoded::default();
    let at = here(stamp(BOOT_A, HOUR_NS));
    let b = binding(actor(1), "\"5\"", b"{}");
    let mut fs = Vec::new();
    for i in 0..20u8 {
        let key = format!("ik_cache_{i:08}_xxxxxx");
        let bi = Binding::new(
            NODE,
            actor(1),
            &key,
            "system.trust.update",
            "/t",
            None,
            [0; 32],
        )
        .unwrap();
        fs.push(frame(u64::from(i) + 1, rec_at(&bi, at.boot)));
        assert_eq!(
            super::live_usage(&memo, &fs, &at),
            live_usage(&fs, &at),
            "step {i}"
        );
    }
    assert!(matches!(
        super::prior(&memo, &fs, &b, &at).unwrap(),
        Prior::Fresh
    ));
    // seq 21 cached as another actor's record; then the same seq carries this binding's record (another length)
    let other = rec_at(&binding(actor(2), "\"5\"", b"{}"), at.boot);
    fs.push(frame(21, other));
    assert!(matches!(
        super::prior(&memo, &fs, &b, &at).unwrap(),
        Prior::Fresh
    ));
    let mine = record(&b, &outcome(b"{\"x\":1}"), audit(), NOW, at.boot).unwrap();
    assert_ne!(mine.2.len(), fs[20].payload.len());
    fs[20] = frame(21, mine.clone());
    assert!(matches!(
        super::prior(&memo, &fs, &b, &at).unwrap(),
        Prior::Replay(_)
    ));
    // the same bytes under another payload_version are decoded again (and refused)
    fs[20] = frame(21, (mine.0, 2, mine.2));
    assert_eq!(
        super::prior(&memo, &fs, &b, &at).unwrap_err(),
        err::ERR_IDEMPOTENCY_STORE_UNAVAILABLE
    );
}

/// A body up to 1 KiB is replayed from the record; a longer one is recorded as its digest and link and replayed by the
/// route's renderer only when the rendering hashes to that digest (DENY: another rendering, or none, is
/// `ERR_IDEMPOTENCY_STORE_UNAVAILABLE`, never a second run). The entity tag comes back with the replay.
#[test]
fn ct_mgt_10_replay_inline_and_linked_bodies() {
    let boot = stamp(BOOT_A, HOUR_NS);
    let b = binding(actor(1), "\"5\"", b"{}");
    let small = vec![b'x'; MAX_INLINE_BODY];
    let r = decoded(&record(&b, &outcome(&small), audit(), NOW, boot).unwrap());
    assert!(matches!(&r.body, ReplayBody::Inline(x) if *x == small));
    match replay(&r, &[], &no_render) {
        Answer::ReplayedTagged(200, body, tag) => {
            assert_eq!((body, tag.as_str()), (small, "\"6\""))
        }
        _ => panic!("not a tagged replay"),
    }
    let big = vec![b'y'; MAX_INLINE_BODY + 1];
    let r = decoded(&record(&b, &outcome(&big), audit(), NOW, boot).unwrap());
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
    let r = decoded(&record(&b, &plain, audit(), NOW, boot).unwrap());
    assert_eq!(r.resource_id, Some([0xC1; 16]));
    assert!(
        matches!(replay(&r, &[], &no_render), Answer::Replayed(202, ref body) if body == b"{}")
    );
}
