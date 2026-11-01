//! CT-MD-17 (unit half, payload side): the SEAM-03 §3.10 continuation payload v1 (0.2).
//!
//! - Golden: the fixtures under `schemas/records/md/fixtures/list-token/v1/` are hand-laid by the independent reference
//!   `tools/fixture-ref/md_token.py` (F24). Every `ok` fixture decodes to the fields its `fields:` line states and
//!   re-encodes byte for byte; every negative is `MD_TOKEN_INVALID`.
//! - Both halves of the token binding: a matching request is accepted (PRESERVE); another principal, query or list
//!   kind, or bytes presented under another `token_kind`, are refused (DENY), and every refusal renders identically.
//! - Bounds: `resume` at the 2,048-byte limit is accepted, one byte more is refused.
//!
//! The real-card half (a broker issuing and redeeming sealed tokens) is NOT_AVAILABLE: the card is down, and it is
//! received by the WP-M0-11 task 3 card window.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use nv_stx_errors::NvStxError;
use nv_stx_metadata::MdCodecError;
use nv_stx_metadata::token::{
    ContinuationPayload, Expected, FIXED_LEN, LEASE_LEN, ListSubKind, MAX_PAYLOAD, ResumeFlags,
    TokenKind, check_payload, decode_payload, encode_payload,
};
use std::path::PathBuf;

struct Fixture {
    name: String,
    meta: Vec<(String, String)>,
    bytes: Vec<u8>,
}

fn hex(s: &str) -> Vec<u8> {
    s.split_whitespace()
        .map(|t| u8::from_str_radix(t, 16).unwrap())
        .collect()
}

fn unhex(s: &str) -> Vec<u8> {
    if s == "-" {
        return Vec::new();
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn load() -> Vec<Fixture> {
    let d = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../schemas/records/md/fixtures/list-token/v1");
    let mut out = Vec::new();
    for e in std::fs::read_dir(&d).unwrap_or_else(|e| panic!("{}: {e}", d.display())) {
        let p = e.unwrap().path();
        let text = std::fs::read_to_string(&p).unwrap();
        let mut meta = Vec::new();
        let mut bytes = Vec::new();
        for line in text.lines() {
            if let Some(m) = line.strip_prefix("# ") {
                if let Some((k, v)) = m.split_once(": ") {
                    meta.push((k.to_string(), v.to_string()));
                }
            } else {
                bytes.extend(hex(line.split('#').next().unwrap()));
            }
        }
        out.push(Fixture {
            name: p.file_name().unwrap().to_string_lossy().into(),
            meta,
            bytes,
        });
    }
    out.sort_by(|a, b| a.name.cmp(&b.name));
    // harness health: the whole set is present and every file's byte count is the one its generator stated
    assert_eq!(out.len(), 26, "fixture set changed or missing");
    for f in &out {
        let n: usize = get(f, "length").parse().unwrap();
        assert_eq!(f.bytes.len(), n, "{}: fixture did not parse whole", f.name);
    }
    out
}

fn get<'a>(f: &'a Fixture, k: &str) -> &'a str {
    &f.meta
        .iter()
        .find(|(mk, _)| mk == k)
        .unwrap_or_else(|| panic!("{}: no {k}", f.name))
        .1
}

fn kind_of(f: &Fixture) -> TokenKind {
    TokenKind::from_code(get(f, "token_kind").parse().unwrap()).unwrap()
}

/// The `fields:` line, read as an independent statement of what the bytes mean.
fn stated(f: &Fixture) -> std::collections::BTreeMap<String, String> {
    get(f, "fields")
        .split(' ')
        .map(|kv| {
            let (k, v) = kv.split_once('=').unwrap();
            (k.to_string(), v.to_string())
        })
        .collect()
}

#[test]
fn ct_md_17_golden_positive_fixtures_decode_to_their_stated_fields_and_reencode() {
    let fx = load();
    let ok: Vec<_> = fx.iter().filter(|f| get(f, "expect") == "ok").collect();
    assert_eq!(ok.len(), 9);
    for f in ok {
        let kind = kind_of(f);
        let p = decode_payload(kind, &f.bytes).unwrap_or_else(|e| panic!("{}: {e}", f.name));
        let s = stated(f);
        assert_eq!(
            p.sub_kind.map_or(0, |k| k as u8).to_string(),
            s["sub_kind"],
            "{}",
            f.name
        );
        assert_eq!(p.resume, unhex(&s["resume"]), "{}", f.name);
        let flags = u8::from(p.resume_flags.exclusive)
            | (u8::from(p.resume_flags.after_common_prefix) << 1);
        assert_eq!(flags.to_string(), s["flags"], "{}", f.name);
        assert_eq!(
            p.policy_generation.to_string(),
            s["policy_generation"],
            "{}",
            f.name
        );
        assert_eq!(
            p.snapshot_lease_id.map(Vec::from).unwrap_or_default(),
            unhex(&s["lease"]),
            "{}",
            f.name
        );
        assert_eq!(&p.principal_hash[..], &f.bytes[1..33], "{}", f.name);
        assert_eq!(&p.query_fingerprint[..], &f.bytes[33..65], "{}", f.name);
        assert_eq!(
            encode_payload(kind, &p).unwrap(),
            f.bytes,
            "{}: re-encode",
            f.name
        );
    }
}

#[test]
fn ct_md_17_golden_negative_fixtures_are_md_token_invalid_and_render_alike() {
    let fx = load();
    let bad: Vec<_> = fx.iter().filter(|f| get(f, "expect") != "ok").collect();
    assert_eq!(bad.len(), 17);
    let mut shown = std::collections::BTreeSet::new();
    for f in bad {
        assert_eq!(get(f, "expect"), "MD_TOKEN_INVALID", "{}", f.name);
        let e = decode_payload(kind_of(f), &f.bytes)
            .err()
            .unwrap_or_else(|| panic!("{}: accepted", f.name));
        assert!(
            matches!(e, MdCodecError::TokenInvalid(_)),
            "{}: {e:?}",
            f.name
        );
        assert_eq!(e.code(), "MD_TOKEN_INVALID");
        let n: NvStxError = e.into();
        shown.insert(n.to_string());
    }
    // §3.10: the caller cannot tell which check failed
    assert_eq!(shown.len(), 1, "refusals render differently: {shown:?}");
}

fn page2() -> ContinuationPayload {
    ContinuationPayload {
        sub_kind: Some(ListSubKind::ListObjectsV2),
        principal_hash: [0xA0; 32],
        query_fingerprint: [0x40; 32],
        resume: b"photos/2026/a.jpg\x00\x01".to_vec(),
        resume_flags: ResumeFlags {
            exclusive: true,
            after_common_prefix: false,
        },
        policy_generation: 7,
        snapshot_lease_id: None,
    }
}

fn want() -> Expected {
    Expected {
        sub_kind: Some(ListSubKind::ListObjectsV2),
        principal_hash: [0xA0; 32],
        query_fingerprint: [0x40; 32],
    }
}

#[test]
fn ct_md_17_preserve_matching_request_and_later_pages_are_accepted() {
    let bytes = encode_payload(TokenKind::ListContinuation, &page2()).unwrap();
    let p = decode_payload(TokenKind::ListContinuation, &bytes).unwrap();
    check_payload(&p, &want()).unwrap();
    assert_eq!(p.resume, page2().resume, "the real resume point comes back");
    // a later page: the next resume point, same principal and query (max-keys, start-after and the token itself are
    // outside the fingerprint, §3.10), is accepted too
    let mut p3 = page2();
    p3.resume = b"photos/2026/z.jpg\x00\x01".to_vec();
    let b3 = encode_payload(TokenKind::ListContinuation, &p3).unwrap();
    check_payload(
        &decode_payload(TokenKind::ListContinuation, &b3).unwrap(),
        &want(),
    )
    .unwrap();
    // search and catalog cursors bind with no sub-kind
    let mut s = page2();
    s.sub_kind = None;
    let w = Expected {
        sub_kind: None,
        ..want()
    };
    for (kind, lease) in [
        (TokenKind::SearchCursor, None),
        (TokenKind::CatalogSnapshot, Some([0x5A; 16])),
    ] {
        s.snapshot_lease_id = lease;
        let b = encode_payload(kind, &s).unwrap();
        let d = decode_payload(kind, &b).unwrap();
        check_payload(&d, &w).unwrap();
        assert_eq!(d.snapshot_lease_id, lease);
    }
}

#[test]
fn ct_md_17_deny_other_principal_query_or_list_kind_and_cross_kind_bytes() {
    let p = decode_payload(
        TokenKind::ListContinuation,
        &encode_payload(TokenKind::ListContinuation, &page2()).unwrap(),
    )
    .unwrap();
    let mut refusals = Vec::new();
    // another principal presents the token
    refusals.push(
        check_payload(
            &p,
            &Expected {
                principal_hash: [0xA1; 32],
                ..want()
            },
        )
        .unwrap_err(),
    );
    // the same principal with another prefix, delimiter or bucket (another fingerprint)
    let mut q = [0x40; 32];
    q[31] = 0x41;
    refusals.push(
        check_payload(
            &p,
            &Expected {
                query_fingerprint: q,
                ..want()
            },
        )
        .unwrap_err(),
    );
    // a ListObjectsV2 token replayed on ListObjectVersions
    refusals.push(
        check_payload(
            &p,
            &Expected {
                sub_kind: Some(ListSubKind::ListVersions),
                ..want()
            },
        )
        .unwrap_err(),
    );
    // a list token presented as a search cursor
    refusals.push(
        check_payload(
            &p,
            &Expected {
                sub_kind: None,
                ..want()
            },
        )
        .unwrap_err(),
    );
    // kind-1 bytes decoded under kind 6 or 7 (route mismatch past the envelope)
    let b1 = encode_payload(TokenKind::ListContinuation, &page2()).unwrap();
    refusals.push(decode_payload(TokenKind::SearchCursor, &b1).unwrap_err());
    refusals.push(decode_payload(TokenKind::CatalogSnapshot, &b1).unwrap_err());
    // an envelope token_kind that carries no MD payload
    refusals.push(TokenKind::from_code(2).unwrap_err());
    let shown: std::collections::BTreeSet<String> = refusals
        .into_iter()
        .map(|e| {
            assert_eq!(e.code(), "MD_TOKEN_INVALID", "{e:?}");
            NvStxError::from(e).to_string()
        })
        .collect();
    assert_eq!(shown.len(), 1, "refusals render differently: {shown:?}");
}

#[test]
fn ct_md_17_bounds_resume_at_the_limit_is_accepted_and_one_more_byte_is_refused() {
    for (kind, sub, lease, room) in [
        (
            TokenKind::ListContinuation,
            Some(ListSubKind::ListParts),
            None,
            MAX_PAYLOAD - FIXED_LEN,
        ),
        (TokenKind::SearchCursor, None, None, MAX_PAYLOAD - FIXED_LEN),
        (
            TokenKind::CatalogSnapshot,
            None,
            Some([1; 16]),
            MAX_PAYLOAD - FIXED_LEN - LEASE_LEN,
        ),
    ] {
        let mut p = page2();
        p.sub_kind = sub;
        p.snapshot_lease_id = lease;
        p.resume = vec![0x61; room];
        let b = encode_payload(kind, &p).unwrap();
        assert_eq!(b.len(), MAX_PAYLOAD);
        assert_eq!(decode_payload(kind, &b).unwrap(), p);
        p.resume.push(0x61);
        assert!(matches!(
            encode_payload(kind, &p),
            Err(MdCodecError::TokenInvalid(_))
        ));
        // the same oversized payload laid by hand is refused on decode too
        let mut over = b.clone();
        over.push(0);
        assert!(decode_payload(kind, &over).is_err());
    }
    // a resume longer than u16 can state is refused, never truncated
    let mut p = page2();
    p.resume = vec![0; usize::from(u16::MAX) + 1];
    assert!(encode_payload(TokenKind::ListContinuation, &p).is_err());
}

#[test]
fn ct_md_17_encoder_refuses_what_decode_would_refuse() {
    let mut p = page2();
    p.sub_kind = None;
    assert!(encode_payload(TokenKind::ListContinuation, &p).is_err());
    let mut p = page2();
    p.snapshot_lease_id = Some([0; 16]);
    assert!(encode_payload(TokenKind::ListContinuation, &p).is_err());
    assert!(encode_payload(TokenKind::SearchCursor, &page2()).is_err());
    let mut p = page2();
    p.sub_kind = None;
    assert!(encode_payload(TokenKind::CatalogSnapshot, &p).is_err());
}

/// SEAM-02 value rules carried by the payload (owner ruling on #188): `policy_generation` is a DM generation, never 0
/// (INV-DM-22), and `snapshot_lease_id` is an `MvccLeaseId` TypedId, never all zero (INV-DM-24). Each refusal is paired
/// with the smallest value that is accepted.
#[test]
fn ct_md_17_dm_value_rules_generation_zero_and_zero_lease_are_refused() {
    let mut p = page2();
    p.policy_generation = 0;
    assert!(matches!(
        encode_payload(TokenKind::ListContinuation, &p),
        Err(MdCodecError::TokenInvalid(_))
    ));
    p.policy_generation = 1;
    let b = encode_payload(TokenKind::ListContinuation, &p).unwrap();
    assert_eq!(decode_payload(TokenKind::ListContinuation, &b).unwrap(), p);

    let mut c = page2();
    c.sub_kind = None;
    c.snapshot_lease_id = Some([0; 16]);
    assert!(matches!(
        encode_payload(TokenKind::CatalogSnapshot, &c),
        Err(MdCodecError::TokenInvalid(_))
    ));
    let mut one = [0; 16];
    one[15] = 1;
    c.snapshot_lease_id = Some(one);
    let b = encode_payload(TokenKind::CatalogSnapshot, &c).unwrap();
    assert_eq!(decode_payload(TokenKind::CatalogSnapshot, &b).unwrap(), c);
}
