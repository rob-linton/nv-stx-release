//! The `0x0042` IdempotencyRecord codec (SEAM-17 §3.6 "Storage"; SEAM-20 §3.16 "Record") against the golden vectors
//! of the independent reference `tools/fixture-ref/mgt_idempotency_ref.py` (written from the CDDL, never from this
//! codec): accept vectors decode to the values the reference states and re-encode byte for byte; refuse vectors are
//! refused with the class it names. Plus the length boundaries the vectors leave to this file and the encoder's
//! refusals (the encoder never writes what the decoder refuses).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::BTreeMap;

use nv_stx_mgmt_api::idempotency::{
    BootStamp, IdempotencyRecord, IdempotencyState, MAX_INLINE_BODY, ReplayBody, actor_key_of,
    decode_idempotency_record, encode_idempotency_record,
};
use nv_stx_types::id::{AuditEventId, OperationId, PrincipalId};

const VECTORS: &str = include_str!("vectors/host-journal-mgt-idempotency-v1.txt");

fn hex(s: &str) -> Vec<u8> {
    assert!(s.len().is_multiple_of(2), "odd hex length");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn h16(s: &str) -> [u8; 16] {
    hex(s).try_into().unwrap()
}

fn h32(s: &str) -> [u8; 32] {
    hex(s).try_into().unwrap()
}

/// (kind, label, third field, bytes) of every vector line.
fn vectors() -> Vec<(String, String, String, Vec<u8>)> {
    VECTORS
        .lines()
        .filter(|l| !l.starts_with('#') && !l.is_empty())
        .map(|l| {
            let p: Vec<&str> = l.split(' ').collect();
            assert_eq!(p.len(), 4, "vector line: {l}");
            (p[0].to_owned(), p[1].to_owned(), p[2].to_owned(), hex(p[3]))
        })
        .collect()
}

fn opt(v: &str) -> Option<&str> {
    (v != "-").then_some(v)
}

fn expected(expect: &str) -> IdempotencyRecord {
    let f: BTreeMap<&str, &str> = expect
        .split(';')
        .map(|kv| kv.split_once('=').unwrap())
        .collect();
    let state = match (f["state"], opt(f["opid"])) {
        ("1", Some(op)) => IdempotencyState::Accepted(OperationId::from_bytes(h16(op)).unwrap()),
        ("2", None) => IdempotencyState::Completed,
        other => panic!("state {other:?}"),
    };
    let body = match (opt(f["body"]), opt(f["sha"]), opt(f["link"])) {
        (Some(b), None, None) => ReplayBody::Inline(hex(b)),
        (None, Some(s), Some(l)) => ReplayBody::Linked {
            sha256: h32(s),
            link: l.to_owned(),
        },
        other => panic!("body {other:?}"),
    };
    let boot = match (opt(f["boot"]), opt(f["bt"])) {
        (Some(id), Some(t)) => Some(BootStamp {
            boot_id: h16(id),
            boottime_ns: t.parse().unwrap(),
        }),
        (None, None) => None,
        other => panic!("boot {other:?}"),
    };
    IdempotencyRecord {
        key: f["key"].to_owned(),
        actor: PrincipalId::from_bytes(h16(f["actor"])).unwrap(),
        operation: f["op"].to_owned(),
        binding_digest: h32(f["digest"]),
        state,
        http_status: f["status"].parse().unwrap(),
        resource_id: opt(f["res"]).map(h16),
        body,
        etag: opt(f["etag"]).map(str::to_owned),
        location: opt(f["loc"]).map(str::to_owned),
        created_unix_ms: f["created"].parse().unwrap(),
        expires_unix_ms: f["expires"].parse().unwrap(),
        time_qualified: f["tq"] == "1",
        audit_ref: AuditEventId::from_bytes(h16(f["audit"])).unwrap(),
        boot,
    }
}

fn accepts() -> Vec<(String, IdempotencyRecord, Vec<u8>)> {
    vectors()
        .into_iter()
        .filter(|v| v.0 == "accept")
        .map(|(_, label, e, bytes)| (label, expected(&e), bytes))
        .collect()
}

fn by_label(label: &str) -> IdempotencyRecord {
    accepts()
        .into_iter()
        .find(|(l, _, _)| l == label)
        .map(|(_, r, _)| r)
        .unwrap_or_else(|| panic!("no accept vector {label}"))
}

/// PRESERVE: every accept vector decodes to the stated record and the codec reproduces its bytes exactly; the
/// actor and key read alone agree.
#[test]
fn ct_mgt_10_idempotency_record_preserve_accept_vectors_decode_and_encode_byte_for_byte() {
    let all = accepts();
    for (label, want, bytes) in &all {
        let got = decode_idempotency_record(bytes, 1).unwrap_or_else(|e| panic!("{label}: {e}"));
        assert_eq!(&got, want, "{label}");
        assert_eq!(
            &encode_idempotency_record(want).unwrap(),
            bytes,
            "{label}: the codec does not reproduce the reference bytes"
        );
        assert_eq!(
            actor_key_of(bytes),
            Some((want.actor, want.key.clone())),
            "{label}"
        );
    }
    assert_eq!(all.len(), 12, "accept vectors read");
    for label in [
        "completed-inline",
        "completed-linked-etag",
        "completed-202-resource-inline",
        "accepted-202-operation-location",
        "unstamped-no-boot",
        "boottime-zero",
        "boottime-u64-max",
    ] {
        assert!(all.iter().any(|(l, _, _)| l == label), "{label} missing");
    }
    // the boot stamp decodes as the reference states it, and an unstamped record decodes with none
    assert_eq!(by_label("unstamped-no-boot").boot, None);
    assert_eq!(
        by_label("completed-inline").boot.map(|b| b.boottime_ns),
        Some(5_000_000_000_000)
    );
}

/// DENY: every refuse vector is refused with the reference's class.
#[test]
fn ct_mgt_10_idempotency_record_deny_refuse_vectors_by_class() {
    let mut n = 0;
    for (_, label, class, bytes) in vectors().iter().filter(|v| v.0 == "refuse") {
        let err = decode_idempotency_record(bytes, 1)
            .expect_err(&format!("{label}: a refuse vector decoded"));
        assert_eq!(err.class(), class, "{label}: {err}");
        n += 1;
    }
    assert_eq!(n, 47, "refuse vectors read");
}

/// DENY: payload_version 0 and 2 are refused before the bytes are read, even over a valid v1 record.
#[test]
fn ct_mgt_10_idempotency_record_deny_other_payload_versions() {
    let mut n = 0;
    for (_, label, version, bytes) in vectors().iter().filter(|v| v.0 == "refuse-version") {
        let v: u16 = version.parse().unwrap();
        let err = decode_idempotency_record(bytes, v).unwrap_err();
        assert_eq!(err.class(), "UnknownPayloadVersion", "{label}");
        assert!(decode_idempotency_record(bytes, 1).is_ok(), "{label}");
        n += 1;
    }
    assert_eq!(n, 2);
}

/// The length boundaries the vectors leave here (each a 1 KiB or 512-byte member): an inline body of exactly
/// [`MAX_INLINE_BODY`] bytes, and a link and `Location` of 512 bytes, round-trip; one byte more is refused by the
/// encoder (so it is never written) and by the decoder of a hand-patched encoding.
#[test]
fn ct_mgt_10_idempotency_record_length_boundaries() {
    let base = by_label("completed-inline");
    let at = |body: Vec<u8>| IdempotencyRecord {
        body: ReplayBody::Inline(body),
        ..base.clone()
    };
    let ok = at(vec![b'b'; MAX_INLINE_BODY]);
    let bytes = encode_idempotency_record(&ok).unwrap();
    assert_eq!(decode_idempotency_record(&bytes, 1).unwrap(), ok);
    let over = at(vec![b'b'; MAX_INLINE_BODY + 1]);
    assert_eq!(
        encode_idempotency_record(&over).unwrap_err().class(),
        "Rule"
    );
    // the decoder refuses the 1025-byte body too: 0x59 0x0400 b*1024 becomes 0x59 0x0401 b*1025 (one map entry)
    let mut patched = bytes.clone();
    let head = [0x09u8, 0x59, 0x04, 0x00];
    let at_head = patched
        .windows(4)
        .position(|w| w == head)
        .expect("the body's head");
    patched[at_head + 3] = 0x01;
    patched.insert(at_head + 4, b'b');
    assert_eq!(
        decode_idempotency_record(&patched, 1).unwrap_err().class(),
        "Rule"
    );

    let linked = |link: String, location: Option<String>| IdempotencyRecord {
        body: ReplayBody::Linked {
            sha256: [0xEE; 32],
            link,
        },
        location,
        ..base.clone()
    };
    let l512 = format!("/{}", "l".repeat(511));
    let ok = linked(l512.clone(), Some(l512.clone()));
    assert_eq!(
        decode_idempotency_record(&encode_idempotency_record(&ok).unwrap(), 1).unwrap(),
        ok
    );
    let l513 = format!("/{}", "l".repeat(512));
    for bad in [
        linked(l513.clone(), None),
        linked(l512.clone(), Some(l513.clone())),
    ] {
        assert_eq!(encode_idempotency_record(&bad).unwrap_err().class(), "Rule");
    }
}

/// DENY: the encoder refuses every record the decoder would (a refusal status, an accepted record that is not 202,
/// an all-zero resource, a key outside the rule, the retention bounds), so no such record reaches the journal.
#[test]
fn ct_mgt_10_idempotency_record_encoder_refuses_what_the_decoder_refuses() {
    let base = by_label("completed-inline");
    let op = OperationId::from_bytes([0x17; 16]).unwrap();
    let bad = [
        IdempotencyRecord {
            http_status: 409,
            ..base.clone()
        },
        IdempotencyRecord {
            http_status: 199,
            ..base.clone()
        },
        IdempotencyRecord {
            state: IdempotencyState::Accepted(op),
            ..base.clone()
        },
        IdempotencyRecord {
            resource_id: Some([0; 16]),
            ..base.clone()
        },
        IdempotencyRecord {
            key: "short-key".to_owned(),
            ..base.clone()
        },
        IdempotencyRecord {
            key: "has space 0123456789".to_owned(),
            ..base.clone()
        },
        IdempotencyRecord {
            operation: String::new(),
            ..base.clone()
        },
        IdempotencyRecord {
            expires_unix_ms: base.created_unix_ms + 3_599_999,
            ..base.clone()
        },
        IdempotencyRecord {
            expires_unix_ms: base.created_unix_ms + 604_800_001,
            ..base.clone()
        },
        IdempotencyRecord {
            expires_unix_ms: base.created_unix_ms - 1,
            ..base.clone()
        },
        IdempotencyRecord {
            etag: Some(String::new()),
            ..base.clone()
        },
        IdempotencyRecord {
            boot: Some(BootStamp {
                boot_id: [0; 16],
                boottime_ns: 1,
            }),
            ..base.clone()
        },
    ];
    for (i, r) in bad.iter().enumerate() {
        assert_eq!(
            encode_idempotency_record(r).unwrap_err().class(),
            "Rule",
            "case {i}"
        );
    }
    // PRESERVE: the accepted form with 202 encodes
    let accepted = IdempotencyRecord {
        state: IdempotencyState::Accepted(op),
        http_status: 202,
        ..base
    };
    let b = encode_idempotency_record(&accepted).unwrap();
    assert_eq!(decode_idempotency_record(&b, 1).unwrap(), accepted);
}
