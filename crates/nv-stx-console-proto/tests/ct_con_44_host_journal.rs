//! CT-CON-44 (one deterministic encoding, pinned by golden fixtures) for the card's console-binding journal payloads:
//! the `0x8021` `ConsoleBinding` (SEAM-23 §3.5.1), the `0x8023` console-claim-v1 body (ruling R1) and the `0x8020`
//! `ConsumedClaim` (slice 3b), payload version 1.
//!
//! The vectors come from `tools/fixture-ref/con_host_journal_ref.py`, a stdlib hand-encoder written from
//! `schemas/records/con/host-journal-con.v1.cddl`, never from this codec. Each `accept` line decodes to the expectation
//! the reference wrote and re-encodes byte-identically; each `refuse` line is refused with its class; each
//! `refuse-version` line is refused as an unknown payload version. The two size boundaries whose frames run to 4-5 KB
//! (2048/2049-byte URL, 64/65 clamps) are built here from `nv-stx-dcbor` values, again never through the binding
//! encoder. Every DENY has a PRESERVE partner, so a decoder that refused everything fails the suite.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use nv_stx_console_proto::binding::{
    BindingState, CodecError, ConsoleBinding, ConsoleClaim, ConsoleRole, ConsumedClaim, MAX_CLAMPS,
    MAX_CONSOLE_URL, PAYLOAD_VERSION, TrustRef, decode_binding, decode_console_claim,
    decode_consumed_claim, encode_binding, encode_console_claim, encode_consumed_claim,
};
use nv_stx_dcbor::{DValue, encode};

const VECTORS: &str = include_str!("vectors/host-journal-con-v1.txt");

fn unhex(s: &str) -> Vec<u8> {
    assert!(s.len().is_multiple_of(2), "harness: odd hex length");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("harness: hex"))
        .collect()
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn short(t: &str) -> String {
    if t.len() <= 64 {
        t.to_owned()
    } else {
        format!("#{}", t.len())
    }
}

fn opt(v: Option<u64>) -> String {
    v.map_or_else(|| "-".to_owned(), |n| n.to_string())
}

fn joined(codes: impl Iterator<Item = u8>, sep: &str) -> String {
    let s: Vec<String> = codes.map(|c| c.to_string()).collect();
    if s.is_empty() {
        "-".to_owned()
    } else {
        s.join(sep)
    }
}

/// The expectation of an `0x8021` line, rendered by the reference's rules (its docstring).
fn binding_expect(b: &ConsoleBinding) -> String {
    let trust = match b.console_pin.trust {
        TrustRef::Provisioned => "0".to_owned(),
        TrustRef::CaSha256(d) => hex(&d),
    };
    let spki = b
        .console_pin
        .spki_sha256
        .map_or_else(|| "-".to_owned(), |d| hex(&d));
    let est = b.established.as_ref().map_or_else(
        || "-".to_owned(),
        |e| {
            let role = match e.console_role {
                ConsoleRole::Production => 0,
                ConsoleRole::Pdk => 1,
            };
            [
                hex(e.console_id.as_bytes()),
                e.credential_generation.to_string(),
                e.key_epoch.to_string(),
                e.credential_chain.len().to_string(),
                e.credential_not_after.to_string(),
                joined(e.delegated_actions.iter().map(|g| g.code()), "+"),
                e.delegation_revision.to_string(),
                role.to_string(),
                hex(&e.desired_state_key),
                e.established_at.to_string(),
            ]
            .join("/")
        },
    );
    let (floor, clamps) = match &b.reservation {
        None => ("-".to_owned(), "-".to_owned()),
        Some(r) => {
            let entries: Vec<String> = r
                .clamps
                .iter()
                .map(|c| {
                    format!(
                        "{}/{}/{}/{}",
                        hex(&c.id),
                        hex(&c.subject),
                        c.signed_bound,
                        c.clamp
                    )
                })
                .collect();
            let s = if entries.is_empty() {
                "-".to_owned()
            } else if entries.len() <= 4 {
                entries.join(",")
            } else {
                format!(
                    "{}:{}..{}",
                    entries.len(),
                    entries[0],
                    entries[entries.len() - 1]
                )
            };
            (r.binding_floor.to_string(), s)
        }
    };
    [
        format!("id={}", hex(b.binding_id.as_bytes())),
        format!("url={}", short(&b.console_url)),
        format!("ident={}", short(&b.console_identity)),
        format!("trust={trust}"),
        format!("spki={spki}"),
        format!("g={}", b.binding_generation),
        format!("est={est}"),
        format!(
            "ceiling={}",
            joined(b.card_ceiling.iter().map(|g| g.code()), ",")
        ),
        format!("state={}", b.state.code()),
        format!("ch={}", u8::from(b.channel_enabled)),
        format!(
            "dr={}",
            b.last_desired_revision.map_or_else(
                || "-".to_owned(),
                |d| format!("{}/{}", d.revision, hex(&d.digest))
            )
        ),
        format!("rf={}", opt(b.revoked_credential_floor)),
        format!("floor={floor}"),
        format!("clamps={clamps}"),
    ]
    .join(";")
}

fn claim_expect(c: &ConsoleClaim) -> String {
    let (sealed, sek) = c.sealed.as_ref().map_or_else(
        || ("-".to_owned(), "-".to_owned()),
        |s| (hex(&s.sealed), s.seal_key_epoch.to_string()),
    );
    let (exp, cs, role) = c.issued.as_ref().map_or_else(
        || ("-".to_owned(), "-".to_owned(), "-".to_owned()),
        |i| {
            (
                i.expires_at_unix_ms.to_string(),
                hex(i.console_id.as_bytes()),
                i.console_role.code().to_string(),
            )
        },
    );
    let cause = c
        .cause
        .map_or_else(|| "-".to_owned(), |k| k.code().to_string());
    format!(
        "k={};id={};b={};rq={};st={};rev={};sealed={sealed};sek={sek};exp={exp};cs={cs};role={role};cause={cause}",
        c.kind.code(),
        hex(c.claim_id.as_bytes()),
        hex(c.binding_id.as_bytes()),
        hex(c.request_id.as_bytes()),
        c.state.code(),
        c.rev
    )
}

fn consumed_expect(c: &ConsumedClaim) -> String {
    format!(
        "id={};k={};rk={};cs={};at={};pnb={}",
        hex(c.claim_id.as_bytes()),
        c.kind.code(),
        hex(&c.request_key),
        hex(c.console_id.as_bytes()),
        c.consumed_at,
        c.prune_not_before
    )
}

/// Decodes `bytes` as the named record under `version`, discarding the value.
fn decode_as(record: &str, bytes: &[u8], version: u16) -> Result<(), CodecError> {
    match record {
        "8021" => decode_binding(bytes, version).map(|_| ()),
        "8023" => decode_console_claim(bytes, version).map(|_| ()),
        "8020" => decode_consumed_claim(bytes, version).map(|_| ()),
        other => panic!("harness: record {other}"),
    }
}

struct Line<'a> {
    verb: &'a str,
    record: &'a str,
    label: &'a str,
    expect: &'a str,
    bytes: Vec<u8>,
}

fn lines() -> Vec<Line<'static>> {
    VECTORS
        .lines()
        .filter(|l| !l.starts_with('#') && !l.is_empty())
        .map(|l| {
            let f: Vec<&str> = l.split(' ').collect();
            assert_eq!(f.len(), 5, "harness: five fields in {l}");
            Line {
                verb: f[0],
                record: f[1],
                label: f[2],
                expect: f[3],
                bytes: unhex(f[4]),
            }
        })
        .collect()
}

/// Every vector line is one of the three verbs over one of the three records, and each kind of line is present.
#[test]
fn ct_con_44_vectors_cover_every_record_and_every_verb() {
    let all = lines();
    for verb in ["accept", "refuse", "refuse-version"] {
        for rec in ["8021", "8023", "8020"] {
            assert!(
                all.iter().any(|l| l.verb == verb && l.record == rec),
                "no {verb} {rec} line"
            );
        }
    }
    assert!(
        all.iter()
            .all(|l| ["accept", "refuse", "refuse-version"].contains(&l.verb))
    );
    assert!(
        all.iter()
            .all(|l| ["8021", "8023", "8020"].contains(&l.record))
    );
}

/// PRESERVE: each accepted `0x8021` decodes to the reference's expectation and re-encodes to the same bytes.
#[test]
fn ct_con_44_binding_vectors_decode_and_reencode_byte_identically() {
    let mut n = 0;
    for l in lines()
        .iter()
        .filter(|l| l.verb == "accept" && l.record == "8021")
    {
        let b = decode_binding(&l.bytes, PAYLOAD_VERSION)
            .unwrap_or_else(|e| panic!("{}: refused: {e}", l.label));
        assert_eq!(binding_expect(&b), l.expect, "{}", l.label);
        assert_eq!(
            encode_binding(&b).unwrap(),
            l.bytes,
            "{}: re-encoding",
            l.label
        );
        n += 1;
    }
    assert!(n >= 15, "accept 8021 lines: {n}");
}

/// PRESERVE: each accepted `0x8023` console claim decodes to the expectation and re-encodes to the same bytes.
#[test]
fn ct_con_44_claim_vectors_decode_and_reencode_byte_identically() {
    let mut n = 0;
    for l in lines()
        .iter()
        .filter(|l| l.verb == "accept" && l.record == "8023")
    {
        let c = decode_console_claim(&l.bytes, PAYLOAD_VERSION)
            .unwrap_or_else(|e| panic!("{}: refused: {e}", l.label));
        assert_eq!(claim_expect(&c), l.expect, "{}", l.label);
        assert_eq!(
            encode_console_claim(&c).unwrap(),
            l.bytes,
            "{}: re-encoding",
            l.label
        );
        n += 1;
    }
    // four pending claims, three authorized ones (R-S1, OQ-3) and three failed ones (OQ-4)
    assert_eq!(n, 10);
}

/// PRESERVE: each accepted `0x8020` consumed claim decodes to the expectation and re-encodes to the same bytes.
#[test]
fn ct_con_44_consumed_vectors_decode_and_reencode_byte_identically() {
    let mut n = 0;
    for l in lines()
        .iter()
        .filter(|l| l.verb == "accept" && l.record == "8020")
    {
        let c = decode_consumed_claim(&l.bytes, PAYLOAD_VERSION)
            .unwrap_or_else(|e| panic!("{}: refused: {e}", l.label));
        assert_eq!(consumed_expect(&c), l.expect, "{}", l.label);
        assert_eq!(
            encode_consumed_claim(&c).unwrap(),
            l.bytes,
            "{}: re-encoding",
            l.label
        );
        n += 1;
    }
    assert_eq!(n, 4);
}

/// DENY: each refused frame is refused with the reference's class, never decoded.
#[test]
fn ct_con_44_refused_vectors_get_their_class() {
    let mut n = 0;
    let mut consumed = 0;
    for l in lines().iter().filter(|l| l.verb == "refuse") {
        let e = decode_as(l.record, &l.bytes, PAYLOAD_VERSION).expect_err(l.label);
        assert_eq!(e.class(), l.expect, "{} {}: {e}", l.record, l.label);
        n += 1;
        consumed += usize::from(l.record == "8020");
    }
    assert!(n >= 120, "refuse lines: {n}");
    assert!(consumed >= 18, "refuse 8020 lines: {consumed}");
}

/// DENY: payload versions 0 and 2 are refused as unknown, never read as version 1 (their bytes are a valid version-1
/// frame, so the PRESERVE half is the same bytes decoding under version 1).
#[test]
fn ct_con_44_unknown_payload_versions_are_refused() {
    let mut n = 0;
    for l in lines().iter().filter(|l| l.verb == "refuse-version") {
        let v: u16 = l.expect.parse().unwrap();
        let refused = decode_as(l.record, &l.bytes, v);
        let preserved = decode_as(l.record, &l.bytes, PAYLOAD_VERSION);
        assert_eq!(
            refused,
            Err(CodecError::UnknownPayloadVersion(v)),
            "{}",
            l.label
        );
        assert_eq!(preserved, Ok(()), "{}: version 1", l.label);
        n += 1;
    }
    assert_eq!(n, 6);
}

// ---- the size boundaries, built from nv-stx-dcbor values (never the binding encoder)

fn u(n: u64) -> DValue {
    DValue::Uint(n)
}

fn id16(tag: u8) -> Vec<u8> {
    let mut b = vec![0u8; 16];
    b[0] = 0x40;
    b[15] = tag;
    b
}

/// A pending `0x8021` frame per §3.5.1 with the given URL and clamp count (each clamp {id n, subject 0x10} => [5, 3]).
fn pending_frame(url: &str, clamps: u8) -> Vec<u8> {
    let clamp_map = (1..=clamps)
        .map(|t| {
            (
                DValue::Array(vec![DValue::Bytes(id16(t)), DValue::Bytes(id16(0x10))]),
                DValue::Array(vec![u(5), u(3)]),
            )
        })
        .collect();
    let map = vec![
        (u(1), DValue::Bytes(id16(0x1A))),
        (u(2), DValue::Text(url.to_owned())),
        (u(3), DValue::Text("c.test".to_owned())),
        (u(4), DValue::Map(vec![(u(1), u(0))])),
        (u(6), u(9)),
        (u(12), DValue::Array((1..=7).map(u).collect())),
        (u(14), u(0)),
        (u(15), u(1)),
        (u(22), u(8)),
        (u(23), DValue::Map(clamp_map)),
    ];
    encode(&DValue::Map(map)).unwrap()
}

fn url_of(len: usize) -> String {
    let mut s = "https://".to_owned();
    s.push_str(&"c".repeat(len - s.len()));
    s
}

/// PRESERVE a 2048-byte URL (the §3.5.1 maximum); DENY 2049 bytes as a rule.
#[test]
fn ct_con_44_console_url_boundary() {
    let at = decode_binding(&pending_frame(&url_of(MAX_CONSOLE_URL), 0), PAYLOAD_VERSION).unwrap();
    assert_eq!(at.console_url.len(), 2048);
    assert_eq!(at.state, BindingState::Pending);
    let over = decode_binding(
        &pending_frame(&url_of(MAX_CONSOLE_URL + 1), 0),
        PAYLOAD_VERSION,
    );
    assert!(matches!(over, Err(CodecError::Rule(_))), "{over:?}");
}

/// PRESERVE a clamp map of 64 entries (the cap) and its byte-identical re-encoding; DENY 65 as a rule.
#[test]
fn ct_con_44_clamp_map_cap() {
    assert_eq!(MAX_CLAMPS, 64);
    let frame = pending_frame("https://c.test/e", 64);
    let at = decode_binding(&frame, PAYLOAD_VERSION).unwrap();
    let r = at.reservation.as_ref().unwrap();
    assert_eq!(r.clamps.len(), 64);
    assert_eq!((r.binding_floor, at.binding_generation), (8, 9));
    assert_eq!(encode_binding(&at).unwrap(), frame);
    let over = decode_binding(&pending_frame("https://c.test/e", 65), PAYLOAD_VERSION);
    assert!(matches!(over, Err(CodecError::Rule(_))), "{over:?}");
}
