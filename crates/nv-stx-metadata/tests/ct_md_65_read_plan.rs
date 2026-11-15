//! CT-MD-65 (unit half, read plans): the SEAM-03 §3.16 "LB adapter types v1" (0.5).
//!
//! - Golden: `schemas/records/md/fixtures/read-plan/v1/` is hand-laid by the independent reference
//!   `tools/fixture-ref/md_read_plan.py` (F24). Every `ok` fixture decodes to the fields its `fields:` line states and
//!   re-encodes byte for byte; every negative is `MD_TOKEN_INVALID` and all refusals render alike.
//! - `PageWindow` (rulings 2 (a) and 2 (b)): a window inside the plan for the still-resolving generation is accepted
//!   (PRESERVE); a foreign bucket, a window past the last page or overflowing, a count of 0 or 17, and a generation
//!   that no longer resolves are refused (DENY). Advancing moves only `next_page`.
//! - Shapes at limit and limit + 1: `ResolveRead` key and window, `PageWindow` count, `PageSummary` candidates,
//!   `LayoutTag` length and version byte, `LbReadPlan` confidence. Object keys never reach `Debug`.
//! - `ReleaseState` proto3 codes 1..6 round-trip; 0 and 7 are `MD_VALUE_MALFORMED`.
//!
//! The real-card half (CP-019 sealing, opening and serving windows) is NOT_AVAILABLE: no adapter server exists yet
//! and the card is held.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::num::NonZeroU64;
use std::path::PathBuf;

use nv_stx_errors::NvStxError;
use nv_stx_metadata::MdCodecError;
use nv_stx_metadata::lb_adapter::{
    CandidateHolder, LayoutTag, LbReadPlan, LbVerifiedContext, PageSummary, PageWindow,
    READ_PLAN_TOKEN_MAX, ReadPlanToken, ResolveRead, release_state_code, release_state_from_code,
};
use nv_stx_metadata::read_plan::{
    KEY_MAX, ReadPlanPayload, TOKEN_KIND_READ_PLAN, check_window, decode, encode,
};
use nv_stx_metadata::token::TokenKind;
use nv_stx_types::generation::{
    CredentialGeneration, EndpointGeneration, InstanceGeneration, PolicyGeneration,
};
use nv_stx_types::id::{
    BucketId, CredentialId, EndpointId, InstanceId, InternalGenerationId, NamespaceId, PrincipalId,
    TenantId,
};
use nv_stx_types::processing::ReleaseState;
use nv_stx_types::{
    ByteRange, CredentialRef, InstanceRef, NamespaceScope, PolicyGuardKey, PolicyGuardSet,
    PublicVersionSelector, VersionKind, VersionSeq,
};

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
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn get<'a>(f: &'a Fixture, k: &str) -> &'a str {
    &f.meta
        .iter()
        .find(|(mk, _)| mk == k)
        .unwrap_or_else(|| panic!("{}: no {k}", f.name))
        .1
}

fn load() -> Vec<Fixture> {
    let d = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../schemas/records/md/fixtures/read-plan/v1");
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
    // harness health: the whole set is present, each file parsed whole, and every fixture is token_kind 8
    assert_eq!(out.len(), 19, "fixture set changed or missing");
    for f in &out {
        let n: usize = get(f, "length").parse().unwrap();
        assert_eq!(f.bytes.len(), n, "{}: fixture did not parse whole", f.name);
        assert_eq!(get(f, "token_kind"), TOKEN_KIND_READ_PLAN.to_string());
    }
    out
}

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
fn ct_md_65_golden_positive_read_plans_decode_to_their_stated_fields_and_reencode() {
    let fx = load();
    let ok: Vec<_> = fx.iter().filter(|f| get(f, "expect") == "ok").collect();
    assert_eq!(ok.len(), 6);
    for f in ok {
        let p = decode(&f.bytes).unwrap_or_else(|e| panic!("{}: {e:?}", f.name));
        let s = stated(f);
        assert_eq!(
            p.bucket().as_bytes().to_vec(),
            unhex(&s["bucket"]),
            "{}",
            f.name
        );
        assert_eq!(p.key(), unhex(&s["key"]), "{}", f.name);
        assert_eq!(
            p.generation().as_bytes().to_vec(),
            unhex(&s["generation"]),
            "{}",
            f.name
        );
        let r = p.range().map_or("-".to_string(), |r| {
            format!("{}-{}", r.start(), r.end_exclusive())
        });
        assert_eq!(r, s["range"], "{}", f.name);
        assert_eq!(p.page_count().to_string(), s["page_count"], "{}", f.name);
        assert_eq!(p.next_page().to_string(), s["next_page"], "{}", f.name);
        assert_eq!(encode(&p).unwrap(), f.bytes, "{}: re-encode", f.name);
    }
}

#[test]
fn ct_md_65_golden_negative_read_plans_are_md_token_invalid_and_render_alike() {
    let fx = load();
    let bad: Vec<_> = fx.iter().filter(|f| get(f, "expect") != "ok").collect();
    assert_eq!(bad.len(), 13);
    let mut shown = std::collections::BTreeSet::new();
    for f in bad {
        assert_eq!(get(f, "expect"), "MD_TOKEN_INVALID", "{}", f.name);
        let e = decode(&f.bytes)
            .err()
            .unwrap_or_else(|| panic!("{}: accepted", f.name));
        assert!(
            matches!(e, MdCodecError::TokenInvalid(_)),
            "{}: {e:?}",
            f.name
        );
        let n: NvStxError = e.into();
        shown.insert(n.to_string());
    }
    // §3.16 via §3.10: the caller cannot tell which check failed
    assert_eq!(shown.len(), 1, "refusals render differently: {shown:?}");
}

fn bucket(b: u8) -> BucketId {
    BucketId::from_bytes([b; 16]).unwrap()
}
fn generation(b: u8) -> InternalGenerationId {
    InternalGenerationId::from_bytes([b; 16]).unwrap()
}
fn plan(pages: u32) -> ReadPlanPayload {
    ReadPlanPayload::new(
        bucket(0x30),
        b"photos/2026/a.jpg".to_vec(),
        generation(0x70),
        ByteRange::new(0, 1 << 20),
        pages,
        1,
    )
    .unwrap()
}

fn is_token_invalid(r: Result<(), MdCodecError>) -> bool {
    matches!(r, Err(MdCodecError::TokenInvalid(_)))
}

#[test]
fn ct_md_65_page_window_preserve_a_window_inside_the_plan_for_the_current_generation() {
    let p = plan(40);
    let g = generation(0x70);
    // PRESERVE: the first window, a middle window, the exact last window, and a re-read below next_page
    for (from, count) in [(1, 16), (16, 8), (24, 16), (0, 1), (39, 1)] {
        assert!(
            check_window(&p, &bucket(0x30), from, count, Some(&g)).is_ok(),
            "window ({from}, {count}) refused"
        );
    }
}

#[test]
fn ct_md_65_page_window_deny_foreign_bucket_out_of_plan_windows_and_stale_generation() {
    let p = plan(40);
    let g = generation(0x70);
    // positive control for this exact call shape
    assert!(check_window(&p, &bucket(0x30), 24, 16, Some(&g)).is_ok());
    // DENY: the envelope was sealed for another bucket (INV-MD-02)
    assert!(is_token_invalid(check_window(
        &p,
        &bucket(0x31),
        24,
        16,
        Some(&g)
    )));
    // DENY: one page past the plan; an overflowing end; count 0 and 17 (ruling 2 (a))
    assert!(is_token_invalid(check_window(
        &p,
        &bucket(0x30),
        25,
        16,
        Some(&g)
    )));
    assert!(is_token_invalid(check_window(
        &p,
        &bucket(0x30),
        40,
        1,
        Some(&g)
    )));
    assert!(is_token_invalid(check_window(
        &p,
        &bucket(0x30),
        u32::MAX,
        1,
        Some(&g)
    )));
    assert!(is_token_invalid(check_window(
        &p,
        &bucket(0x30),
        0,
        0,
        Some(&g)
    )));
    assert!(is_token_invalid(check_window(
        &p,
        &bucket(0x30),
        0,
        17,
        Some(&g)
    )));
    // DENY: the generation no longer resolves (deleted or reclaimed), or resolves to another one (ruling 2 (a))
    assert!(is_token_invalid(check_window(
        &p,
        &bucket(0x30),
        24,
        16,
        None
    )));
    assert!(is_token_invalid(check_window(
        &p,
        &bucket(0x30),
        24,
        16,
        Some(&generation(0x71))
    )));
}

#[test]
fn ct_md_65_page_window_advance_moves_only_the_cursor() {
    let p = plan(40);
    let q = p.advanced(1, 16).unwrap();
    assert_eq!(q.next_page(), 17);
    assert_eq!(
        (q.bucket(), q.key(), q.generation()),
        (p.bucket(), p.key(), p.generation())
    );
    assert_eq!((q.range(), q.page_count()), (p.range(), p.page_count()));
    // the end of the plan is reachable, never passed
    assert_eq!(p.advanced(24, 16).unwrap().next_page(), 40);
    assert!(p.advanced(25, 16).is_err());
}

#[test]
fn ct_md_65_read_plan_payload_constructor_refuses_what_decode_refuses() {
    let mk = |key: Vec<u8>, pages, next| {
        ReadPlanPayload::new(bucket(1), key, generation(2), None, pages, next)
    };
    assert!(mk(vec![b'a'; KEY_MAX], 1, 1).is_ok());
    assert!(mk(vec![b'a'; KEY_MAX + 1], 1, 1).is_err());
    assert!(mk(Vec::new(), 1, 1).is_err());
    assert!(mk(b"k".to_vec(), 0, 0).is_err());
    assert!(mk(b"k".to_vec(), 3, 4).is_err());
    // the largest payload fits the 2,048-byte envelope bound with room to spare (why the key is length-prefixed)
    let big = ReadPlanPayload::new(
        bucket(1),
        vec![0; KEY_MAX],
        generation(2),
        ByteRange::new(0, 1),
        1,
        1,
    )
    .unwrap();
    assert_eq!(encode(&big).unwrap().len(), 1083);
}

#[test]
fn ct_md_65_read_plan_kind_is_not_a_continuation_kind() {
    assert_eq!(TOKEN_KIND_READ_PLAN, 8);
    // the §3.10 continuation decoder refuses kind 8; the two payloads never cross
    assert!(TokenKind::from_code(TOKEN_KIND_READ_PLAN).is_err());
    assert!(TokenKind::from_code(1).is_ok());
}

fn ctx() -> LbVerifiedContext {
    LbVerifiedContext {
        endpoint: EndpointId::from_bytes([0x15; 16]).unwrap(),
        endpoint_generation: EndpointGeneration::new(3).unwrap(),
        scope: NamespaceScope {
            tenant: TenantId::from_bytes([0x01; 16]).unwrap(),
            namespace: NamespaceId::from_bytes([0x02; 16]).unwrap(),
        },
        principal: PrincipalId::from_bytes([0x0F; 16]).unwrap(),
        credential: CredentialRef {
            id: CredentialId::from_bytes([0x18; 16]).unwrap(),
            generation: CredentialGeneration::new(4).unwrap(),
        },
        policy_generation: PolicyGeneration::new(9).unwrap(),
        guards: PolicyGuardSet::new(vec![(
            PolicyGuardKey::NsPolicy { stripe: 2 },
            NonZeroU64::new(9).unwrap(),
        )])
        .unwrap(),
    }
}

fn resolve(key: Vec<u8>, window_pages: u16) -> ResolveRead {
    ResolveRead {
        ctx: ctx(),
        bucket: bucket(0x30),
        key,
        version: PublicVersionSelector::Current,
        range: None,
        window_pages,
        lineage_aware: true,
        expected_generation: None,
    }
}

#[test]
fn ct_md_65_resolve_read_and_page_window_shapes() {
    // PRESERVE: limits
    assert!(resolve(b"a".to_vec(), 1).check_shape().is_ok());
    assert!(resolve(vec![b'a'; KEY_MAX], 16).check_shape().is_ok());
    // DENY: limit + 1, empty key, invalid UTF-8
    assert!(resolve(vec![b'a'; KEY_MAX + 1], 16).check_shape().is_err());
    assert!(resolve(Vec::new(), 1).check_shape().is_err());
    assert!(resolve(vec![0xFF, 0xFE], 1).check_shape().is_err());
    assert!(resolve(b"a".to_vec(), 0).check_shape().is_err());
    assert!(resolve(b"a".to_vec(), 17).check_shape().is_err());

    let w = |n: usize, count| PageWindow {
        plan: ReadPlanToken(vec![0; n]),
        from_page: 0,
        count,
    };
    assert!(w(READ_PLAN_TOKEN_MAX, 16).check_shape().is_ok());
    assert!(w(READ_PLAN_TOKEN_MAX + 1, 16).check_shape().is_err());
    assert!(w(10, 0).check_shape().is_err());
    assert!(w(10, 17).check_shape().is_err());
}

#[test]
fn ct_md_65_object_keys_never_reach_debug() {
    let key = b"secret-tenant/payroll.xlsx".to_vec();
    let shown = format!("{:?}", resolve(key.clone(), 4));
    assert!(!shown.contains("payroll"), "key leaked: {shown}");
    assert!(shown.contains("key_len: 26"), "{shown}");
    let p = ReadPlanPayload::new(bucket(1), key, generation(2), None, 1, 1).unwrap();
    let shown = format!("{p:?}");
    assert!(!shown.contains("payroll"), "key leaked: {shown}");
    assert!(shown.contains("next_page: 1"), "{shown}");
}

fn holder(i: u8) -> CandidateHolder {
    CandidateHolder {
        worker: InstanceRef {
            id: InstanceId::from_bytes([i; 16]).unwrap(),
            generation: InstanceGeneration::new(1).unwrap(),
        },
        local_encoded_bytes: 4096,
    }
}

fn summary(n: u8) -> PageSummary {
    PageSummary {
        page: 0,
        logical_start: 0,
        logical_len: 1 << 20,
        candidates: (1..=n).map(holder).collect(),
        layout: LayoutTag::new(vec![1, 0xAA]).unwrap(),
    }
}

#[test]
fn ct_md_65_layout_tag_page_summary_and_plan_shapes() {
    // LayoutTag: 1..=64 bytes, version byte 1..=255
    assert!(LayoutTag::new(vec![1]).is_ok());
    assert!(LayoutTag::new(vec![255; 64]).is_ok());
    assert!(LayoutTag::new(Vec::new()).is_err());
    assert!(LayoutTag::new(vec![0, 1]).is_err());
    assert!(LayoutTag::new(vec![1; 65]).is_err());
    // PageSummary: at most 4 candidates
    assert!(summary(4).check_shape().is_ok());
    assert!(summary(5).check_shape().is_err());

    let mut lp = LbReadPlan {
        plan: ReadPlanToken(vec![0; 200]),
        generation: generation(0x70),
        version_seq: VersionSeq::new(1).unwrap(),
        kind: VersionKind::Object,
        logical_length: 1 << 20,
        etag: b"\"abc\"".to_vec(),
        release_state: ReleaseState::Released,
        pages: vec![summary(4), summary(1)],
        placement_generation: 7,
        ttl_ms: 5_000,
        confidence: 100,
        // 0.22 fields: the null version, no content type, no user metadata
        public_version: None,
        last_modified_ms: NonZeroU64::new(1).unwrap(),
        content_type: vec![],
        user_metadata: vec![],
        tags: vec![],
        lineage_ref: None,
        lineage_sources: vec![],
    };
    assert!(lp.check_shape(2).is_ok());
    assert!(lp.check_shape(1).is_err(), "more pages than the window");
    lp.confidence = 101;
    assert!(lp.check_shape(2).is_err());
    lp.confidence = 100;
    lp.pages[1] = summary(5);
    assert!(lp.check_shape(2).is_err(), "a page with 5 candidates");
}

#[test]
fn ct_md_65_release_state_codes_round_trip_and_unspecified_is_refused() {
    let all = [
        ReleaseState::Released,
        ReleaseState::Pending,
        ReleaseState::Denied,
        ReleaseState::Indeterminate,
        ReleaseState::Error,
        ReleaseState::Expired,
    ];
    // codes 1..6 in the order SEAM-16 lists the states, written by hand
    for (i, s) in all.into_iter().enumerate() {
        let c = release_state_code(s);
        assert_eq!(c, u32::try_from(i).unwrap() + 1);
        assert_eq!(release_state_from_code(c).unwrap(), s);
    }
    for c in [0, 7, u32::MAX] {
        let e = release_state_from_code(c).unwrap_err();
        assert_eq!(e.code(), "MD_VALUE_MALFORMED", "code {c}");
    }
}
