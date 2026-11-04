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
    CANDIDATES_MAX, CONTENT_TYPE_MAX, CandidateHolder, LAYOUT_TAG_MAX, LayoutTag, LbReadPlan,
    PageSummary, READ_PLAN_TOKEN_MAX, ReadPlanToken, USER_METADATA_MAX, UserMetadataEntry,
};
use nv_stx_types::generation::InstanceGeneration;
use nv_stx_types::id::{InstanceId, InternalGenerationId};
use nv_stx_types::processing::ReleaseState;
use nv_stx_types::{InstanceRef, PublicVersionId, VersionKind, VersionSeq, VersionToken};

/// The META-1 response carriage bound (SEAM-08 §3.20, doc L1502).
const META_1_RESPONSE_BOUND: usize = 16_384;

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
    }
}

#[test]
fn ct_md_65_lb_read_plan_worst_case_fits_the_meta_1_bound() {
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
    // = 13,872. A drift here means a field, a tag width or a bound moved; recount before changing the number.
    assert_eq!(bytes.len(), 13_872);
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
