//! S3.9 1b rollout (nv-stx5 condition 5): a DestinationGrant `0x44` naming a source bucket (field 14) or a grantee
//! (field 15), read by a node from before S3.9 1b, is refused loudly, never read as a grant naming no source (an
//! unrestricted one).
//!
//! Such a node decodes the body through a mirror with fields 1-13 only, in `decode_body`: wire decode, then R4, the
//! canonical re-encode check, which refuses any body whose re-encode differs from its bytes as `MD_VALUE_MALFORMED`.
//! Two halves prove it:
//! 1. the old mirror decodes the new bytes but re-encodes them without field 14 or 15, so R4's condition holds;
//! 2. `decode_body` (the same R4 code, unchanged since before field 14) refuses exactly that condition, a body with a
//!    field its message does not know, as `MD_VALUE_MALFORMED`.
//!
//! The mirror is a plain prost message, not an MD `Body`: the schema-id scans (`md_schema_id_unique`, `md_registry.py`)
//! fail closed on any fake `Body` sharing a real `schema_id`, by design.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use nv_stx_metadata::records::destination_grant::{
    ACTION_DERIVED_CREATE, DestinationGrant, GrantState,
};
use nv_stx_metadata::records::publication::{decode_body, encode_body};
use prost::Message as _;

const BUCKET: [u8; 16] = [0x14; 16];

/// The DestinationGrant message as a node before S3.9 1b knows it: fields 1-13, no field 14 or 15.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
struct OldDestinationGrant {
    #[prost(bytes = "vec", tag = "1")]
    grant_id: Vec<u8>,
    #[prost(bytes = "vec", tag = "2")]
    bucket: Vec<u8>,
    #[prost(bytes = "vec", tag = "3")]
    release_digest: Vec<u8>,
    #[prost(bytes = "vec", tag = "4")]
    binding_id: Vec<u8>,
    #[prost(uint64, tag = "5")]
    binding_generation: u64,
    #[prost(string, repeated, tag = "6")]
    actions: Vec<String>,
    #[prost(bytes = "vec", tag = "8")]
    granted_by: Vec<u8>,
    #[prost(uint64, tag = "9")]
    created_ms: u64,
    #[prost(uint64, tag = "10")]
    expires_at_ms: u64,
    #[prost(uint64, tag = "11")]
    generation: u64,
    #[prost(uint32, tag = "12")]
    state: u32,
    #[prost(uint64, tag = "13")]
    revoked_ms: u64,
}

fn active() -> DestinationGrant {
    DestinationGrant {
        grant_id: vec![0xD8; 16],
        bucket: BUCKET.to_vec(),
        release_digest: vec![0xD1; 32],
        binding_id: Vec::new(),
        binding_generation: 0,
        actions: vec![ACTION_DERIVED_CREATE.into()],
        granted_by: vec![0x08; 16],
        created_ms: 1_000,
        expires_at_ms: 0,
        generation: 1,
        state: u32::from(GrantState::Active.code()),
        revoked_ms: 0,
        source_bucket: Vec::new(),
        grantee: Vec::new(),
    }
}

/// Whether an old node's R4 refuses `bytes`: its mirror decodes them, and the re-encode differs.
fn old_node_r4_refuses(bytes: &[u8]) -> bool {
    let old = OldDestinationGrant::decode(bytes).expect("the old mirror decodes the wire form");
    old.encode_to_vec() != bytes
}

/// DENY (half 1): a grant naming another source bucket and a grantee, one naming its own bucket as source, and one
/// naming a grantee alone, each encoded by this release, fail the old node's R4 condition. PRESERVE: a grant with
/// fields 14 and 15 empty (main's bytes, unchanged) passes it and decodes to the same fields.
#[test]
fn an_old_node_mirror_fails_r4_on_a_grant_with_field_14_or_15() {
    for (what, g) in [
        (
            "a cross-bucket grant",
            DestinationGrant {
                source_bucket: vec![0x41; 16],
                grantee: vec![0x50; 16],
                ..active()
            },
        ),
        (
            "a same-bucket source",
            DestinationGrant {
                source_bucket: BUCKET.to_vec(),
                ..active()
            },
        ),
        (
            "a grantee alone",
            DestinationGrant {
                grantee: vec![0x50; 16],
                ..active()
            },
        ),
    ] {
        assert!(old_node_r4_refuses(&encode_body(&g).unwrap()), "{what}");
    }
    let plain = encode_body(&active()).unwrap();
    assert!(
        !old_node_r4_refuses(&plain),
        "main's bytes pass R4 on an old node"
    );
    let old = OldDestinationGrant::decode(plain.as_slice()).unwrap();
    assert_eq!((old.bucket, old.generation), (BUCKET.to_vec(), 1));
}

/// DENY (half 2): `decode_body`'s R4 refuses a body carrying a field its message does not know as
/// `MD_VALUE_MALFORMED` (field 16 appended to a valid grant: what an old node sees in field 14). PRESERVE: the same body
/// without the extra field decodes.
#[test]
fn r4_refuses_an_unknown_field_as_value_malformed() {
    let mut bytes = encode_body(&active()).unwrap();
    assert_eq!(decode_body::<DestinationGrant>(&bytes).unwrap(), active());
    // field 16, wire type 2 (bytes), 16 bytes of 0x41: the shape of field 14 one tag past what this release knows
    bytes.extend_from_slice(&[0x82, 0x01, 0x10]);
    bytes.extend_from_slice(&[0x41; 16]);
    let e = decode_body::<DestinationGrant>(&bytes).expect_err("an unknown field is refused");
    assert_eq!(e.code(), "MD_VALUE_MALFORMED");
}
