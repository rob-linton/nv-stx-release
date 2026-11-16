//! CT-MD-65 wire half, SEAM-03 §3.16 (0.22): the largest valid `LbReadPlan` fits the META-1 response carriage bound.
//!
//! - **The bound.** SEAM-08 §3.20 "META bodies" table, row "1 `ResolveRead`": the response member
//!   `nvstx.md.lb.v1.LbReadPlan` is carried in at most 16,384 bytes (`PLANS/architecture/seams/SEAM-08-lb-storage-rpc.md`
//!   L1502; `nv_stx_rpc::meta::MAX_LB_READ_PLAN`). nv-stx-metadata has no nv-stx-rpc edge (SEAM-01 §3.3), so the
//!   number is stated here with that cite; `crates/nv-stx-rpc/src/meta/tests.rs` is the independent carriage half.
//! - **The worst case** models the protobuf framing per field, not raw byte counts. The user metadata is the
//!   dominant term: §3.6.11 R3 bounds names plus values at 2,048 bytes, and (0.22) a name is never empty, so the
//!   most entries is 2,048 one-byte names with empty values, about 5 wire bytes each. Every other field is at its
//!   bound and every varint at its maximum.
//! - **Non-vacuity.** The paired negatives show encode refuses one entry more and an empty name, so the bound cannot
//!   hold only because the rule is missing.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::print_stdout,
    clippy::arithmetic_side_effects
)]

use core::num::NonZeroU64;
use nv_stx_metadata::lb_adapter::wire::ETAG_MAX;
use nv_stx_metadata::lb_adapter::wire::{decode_lb_read_plan, encode_lb_read_plan};
use nv_stx_metadata::lb_adapter::{
    CANDIDATES_MAX, CONTENT_TYPE_MAX, CandidateHolder, LAYOUT_TAG_MAX, LINEAGE_SOURCES_MAX,
    LayoutTag, LbReadPlan, LineageSource, PageSummary, READ_PLAN_TOKEN_MAX, ReadPlanToken,
    TagEntry, USER_METADATA_MAX, UserMetadataEntry,
};
use nv_stx_types::generation::InstanceGeneration;
use nv_stx_types::id::{BucketId, InstanceId, InternalGenerationId};
use nv_stx_types::processing::ReleaseState;
use nv_stx_types::{InstanceRef, PublicVersionId, VersionKind, VersionSeq, VersionToken};

/// The META-1 response carriage bound: 126 KiB since S3.5 slice 3b-i, whose field 18 (64 lineage sources, each a
/// 1,024-byte key, a 63-byte bucket name and a version ID: up to 73,152 wire bytes) takes the largest valid plan past
/// the 32,768 S4.6 set (field 16's tag set, up to 15,460 wire bytes, over the 13,872 bytes the 16,384 bound of SEAM-08
/// §3.20, doc L1745, was sized for). `nv_stx_rpc::meta::MAX_LB_READ_PLAN` inside the 128 KiB ResolveRead response frame
/// (`nv_stx_rpc::exec::RESOLVE_READ_BODY_MAX`), as a `PolicyStateAnswer` is carried; the §3.20 rows are owed in the
/// daily docs PR.
const META_1_RESPONSE_BOUND: usize = 126 * 1_024;

/// S3.5 slice 3b-i: 64 sources (the lineage row's bound), each at every field's maximum: a 1,024-byte key (distinct,
/// as the row's are), a 63-byte bucket name and a Versioned public version ID (27 characters, longer than `null`).
fn worst_sources() -> Vec<LineageSource> {
    let generation = InternalGenerationId::from_bytes([0xFF; 16]).unwrap();
    (0..LINEAGE_SOURCES_MAX)
        .map(|i| {
            let mut key = format!("{i:02}").into_bytes();
            key.resize(1_024, b'k');
            LineageSource {
                bucket: BucketId::from_bytes([0xFE; 16]).unwrap(),
                bucket_name: vec![b'b'; 63],
                key,
                version_id: Some(PublicVersionId::Versioned(VersionToken::of(generation))),
                generation,
            }
        })
        .collect()
}

/// S4.6: ten tags, each key 128 and each value 256 four-byte characters (S3 bounds Unicode characters, not bytes),
/// keys strictly ascending.
fn worst_tags() -> Vec<TagEntry> {
    (0..10u32)
        .map(|i| TagEntry {
            key: char::from_u32(0x1_0000 + i)
                .unwrap()
                .to_string()
                .repeat(128)
                .into_bytes(),
            value: '\u{10FFFF}'.to_string().repeat(256).into_bytes(),
        })
        .collect()
}

fn worst_case(entries: usize) -> LbReadPlan {
    let generation = InternalGenerationId::from_bytes([0xFF; 16]).unwrap();
    let candidate = |i: u8| CandidateHolder {
        worker: InstanceRef {
            id: InstanceId::from_bytes([0xF0 | i; 16]).unwrap(),
            generation: InstanceGeneration::new(u64::MAX).unwrap(),
        },
        local_encoded_bytes: u64::MAX,
    };
    LbReadPlan {
        plan: ReadPlanToken(vec![0xA5; READ_PLAN_TOKEN_MAX]),
        generation,
        version_seq: VersionSeq::new(u64::MAX).unwrap(),
        kind: VersionKind::Object,
        logical_length: u64::MAX,
        etag: vec![0x45; ETAG_MAX],
        // the largest release-state code (6)
        release_state: ReleaseState::Expired,
        pages: vec![PageSummary {
            page: u32::MAX,
            logical_start: u64::MAX,
            logical_len: u64::MAX,
            candidates: (0..u8::try_from(CANDIDATES_MAX).unwrap())
                .map(candidate)
                .collect(),
            layout: LayoutTag::new(vec![0xFF; LAYOUT_TAG_MAX]).unwrap(),
        }],
        placement_generation: u64::MAX,
        ttl_ms: u32::MAX,
        confidence: 100,
        public_version: Some(PublicVersionId::Versioned(VersionToken::of(generation))),
        last_modified_ms: NonZeroU64::new(u64::MAX).unwrap(),
        content_type: vec![0x74; CONTENT_TYPE_MAX],
        user_metadata: (0..entries)
            .map(|i| UserMetadataEntry {
                name: vec![b'a' + u8::try_from(i % 26).unwrap()],
                value: vec![],
            })
            .collect(),
        tags: worst_tags(),
        // S3.5 slice 3a: a derived version carries its lineage link (field 17)
        lineage_ref: Some(nv_stx_types::id::DerivedArtifactId::from_bytes([0xFF; 16]).unwrap()),
        // S3.5 slice 3b-i: and its 64 sources (field 18)
        lineage_sources: worst_sources(),
    }
}

#[test]
fn ct_md_65_lb_read_plan_worst_case_fits_the_meta_1_bound() {
    // the bound CP-019 refuses past (SEAM-03 owner's condition 3) is the cited carriage bound
    assert_eq!(
        nv_stx_metadata::lb_adapter::LB_READ_PLAN_ENCODED_MAX,
        META_1_RESPONSE_BOUND
    );
    // 2,048 one-byte names fill the R3 total exactly
    let p = worst_case(USER_METADATA_MAX);
    let bytes = encode_lb_read_plan(&p, 1).unwrap();
    println!(
        "worst-case LbReadPlan: {} bytes (bound {META_1_RESPONSE_BOUND}; token {READ_PLAN_TOKEN_MAX}, {} user-metadata entries)",
        bytes.len(),
        p.user_metadata.len()
    );
    assert!(
        bytes.len() <= META_1_RESPONSE_BOUND,
        "worst-case LbReadPlan is {} bytes, above the SEAM-08 §3.20 META-1 bound {META_1_RESPONSE_BOUND}",
        bytes.len()
    );
    // the worst case is a valid answer: it decodes back to itself
    assert_eq!(decode_lb_read_plan(&bytes, 1).unwrap(), p);
    // the user metadata really is the dominant term (5 wire bytes per entry), so the case is not vacuous
    assert!(bytes.len() > 5 * USER_METADATA_MAX, "{}", bytes.len());
    // An independent count of the protobuf framing (tag + length prefix + body per field; 1-byte tags for fields
    // 1-15; a u64::MAX varint is 10 bytes, u32::MAX 5):
    //   plan 1+2+2,169 = 2,172 | generation 1+1+16 = 18 | version_seq 1+10 = 11 | kind 2 | logical_length 11
    //   etag 1+1+64 = 66 | release_state 2 | page 1+2+270 = 273 (page 6, start 11, len 11, 4 candidates of
    //   1+1+(worker 1+1+29, bytes 11) = 44 each, layout 1+1+64 = 66) | placement_generation 11 | ttl_ms 6
    //   confidence 2 | public_version 1+1+18 = 20 | last_modified_ms 11 | content_type 1+2+1,024 = 1,027
    //   user_metadata 2,048 x (1+1+(1+1+1)) = 10,240
    //   tags (S4.6, field 16: a 2-byte tag) 10 x (2+2+(key 1+2+512, value 1+2+1,024)) = 10 x 1,546 = 15,460
    //   lineage_ref (S3.5 slice 3a, field 17: a 2-byte tag) 2+1+16 = 19
    //   lineage_sources (S3.5 slice 3b-i, field 18: a 2-byte tag) 64 x (2+2+(bucket_id 1+1+16, key 1+2+1,024,
    //   version_id 1+1+27, bucket_name 1+1+63, generation (S4.7 task 3, the lineage pin) 1+1+16 = 1,157)) =
    //   64 x 1,161 = 74,304
    // = 103,655. A drift here means a field, a tag width or a bound moved; recount before changing the number.
    assert_eq!(bytes.len(), 103_655);
}

/// S3.5 slice 3b-i: the lineage sources alone, at their bound, on an otherwise ordinary-sized plan, fit; one source more
/// is refused by the writer (so the worst case above is the largest plan, not one the rule forgot).
#[test]
fn ct_md_65_lb_read_plan_lineage_sources_are_bounded() {
    let mut p = worst_case(0);
    assert_eq!(p.lineage_sources.len(), 64);
    assert!(encode_lb_read_plan(&p, 1).unwrap().len() <= META_1_RESPONSE_BOUND);
    p.lineage_sources.push(LineageSource {
        key: b"one-more".to_vec(),
        ..p.lineage_sources[0].clone()
    });
    assert!(encode_lb_read_plan(&p, 1).is_err(), "a 65th source");
    // a source key above 1,024 bytes is refused too, never truncated
    let mut p = worst_case(0);
    p.lineage_sources[0].key.push(b'k');
    assert!(
        encode_lb_read_plan(&p, 1).is_err(),
        "a 1,025-byte source key"
    );
}

#[test]
fn ct_md_65_lb_read_plan_tags_beyond_the_rule_are_refused() {
    // DENY: an eleventh tag, a key of 129 characters, a duplicate key; PRESERVE: the worst case itself encodes
    let mut p = worst_case(0);
    assert!(encode_lb_read_plan(&p, 1).is_ok());
    p.tags.push(TagEntry {
        key: vec![0xF4, 0x8F, 0xBF, 0xBF],
        value: vec![],
    });
    assert!(encode_lb_read_plan(&p, 1).is_err());
    let mut p = worst_case(0);
    p.tags[9].key.extend_from_slice("\u{10009}".as_bytes());
    assert!(encode_lb_read_plan(&p, 1).is_err());
    let mut p = worst_case(0);
    p.tags[1].key = p.tags[0].key.clone();
    assert!(encode_lb_read_plan(&p, 1).is_err());
}

#[test]
fn ct_md_65_lb_read_plan_beyond_the_worst_case_is_refused() {
    // one entry more: 2,049 bytes of names
    assert!(encode_lb_read_plan(&worst_case(USER_METADATA_MAX + 1), 1).is_err());
    // an empty name, which would let empty entries grow past every byte bound
    let mut p = worst_case(USER_METADATA_MAX - 1);
    p.user_metadata.push(UserMetadataEntry {
        name: vec![],
        value: vec![],
    });
    assert!(encode_lb_read_plan(&p, 1).is_err());
    // PRESERVE: the same plan with a one-byte name instead encodes
    p.user_metadata.last_mut().unwrap().name = vec![b'z'];
    assert!(encode_lb_read_plan(&p, 1).is_ok());
}
