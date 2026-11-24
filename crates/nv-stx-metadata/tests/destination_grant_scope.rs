//! WP-D2-05 task 2: a DestinationGrant `0x44` as a scoped read sees it (SEAM-03 §3.4, §3.5; SEAM-14 §3.16). The grant
//! check runs on a row read under the output's own namespace, so the two denials that are not the body's are the read's:
//! - DENY, no grant: the key of a grant ID under another tenant's scope is another key, so that scope's read finds no
//!   row there, and an absent row grants nothing;
//! - DENY, a wrong tenant: a grant row written for one tenant and found under another tenant's key fails the value
//!   header's owner check (`MD_OWNERSHIP_MISMATCH`, INV-MD-05) before its body is released.
//!
//! ALLOW: the owner's own row decodes under its own key, and its body covers the granted output.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use nv_stx_metadata::authority::{DestinationGrantKey, NamespaceKey as _, Record};
use nv_stx_metadata::key::read_header;
use nv_stx_metadata::records::destination_grant::{
    ACTION_DERIVED_CREATE, DestinationGrant, GrantState,
};
use nv_stx_metadata::value::{ValueHeader, ValueProtection, decode_value, encode_value};
use nv_stx_types::NamespaceScope;
use nv_stx_types::id::{DestinationGrantId, NamespaceId, TenantId};

const GRANT: [u8; 16] = [0xD8; 16];
const BUCKET: [u8; 16] = [0x14; 16];
const RELEASE: [u8; 32] = [0xD1; 32];

fn scope(tenant: u8) -> NamespaceScope {
    NamespaceScope {
        tenant: TenantId::from_bytes([tenant; 16]).unwrap(),
        namespace: NamespaceId::from_bytes([0x02; 16]).unwrap(),
    }
}

fn key(s: &NamespaceScope) -> Vec<u8> {
    DestinationGrantKey {
        grant: DestinationGrantId::from_bytes(GRANT).unwrap(),
    }
    .encode_in(s)
    .unwrap()
}

fn grant() -> DestinationGrant {
    DestinationGrant {
        grant_id: GRANT.to_vec(),
        bucket: BUCKET.to_vec(),
        release_digest: RELEASE.to_vec(),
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

/// The stored value of `grant()` owned by `owner`, for the row at `at`.
fn value(at: &[u8], owner: &NamespaceScope) -> Vec<u8> {
    let (kh, _) = read_header(at).unwrap();
    let mut body = Vec::new();
    grant().encode_body(&mut body).unwrap();
    let h = ValueHeader {
        domain: kh.domain,
        family: <DestinationGrant as Record>::FAMILY,
        protection: ValueProtection::None,
        schema_id: <DestinationGrant as Record>::SCHEMA_ID,
        schema_version: <DestinationGrant as Record>::SCHEMA_VERSION,
        flags: 0,
        owner_tenant: *owner.tenant.as_bytes(),
        owner_namespace: *owner.namespace.as_bytes(),
        record_revision: 1,
        required_caps: Vec::new(),
        ext: Vec::new(),
    };
    encode_value(&kh, &h, &body).unwrap()
}

#[test]
fn a_destination_grant_is_read_only_under_its_owners_scope() {
    let (a, b) = (scope(0x01), scope(0x03));
    // ALLOW: the owner's row under its own key decodes and covers the granted output
    let at_a = key(&a);
    let (kh, _) = read_header(&at_a).unwrap();
    let v = decode_value(&kh, &value(&at_a, &a), &[]).unwrap();
    let g = DestinationGrant::decode_body(&v.body, v.header.schema_version).unwrap();
    assert_eq!(g.covers(&BUCKET, &RELEASE, 5_000), Ok(()));
    // DENY, no grant: tenant B's read of the same grant ID addresses another key, where no row is
    let at_b = key(&b);
    assert_ne!(at_a, at_b, "the tenant is part of the key");
    // DENY, a wrong tenant: tenant A's row found under tenant B's key is refused before its body is released
    let (kh_b, _) = read_header(&at_b).unwrap();
    let e = decode_value(&kh_b, &value(&at_a, &a), &[]).unwrap_err();
    assert_eq!(e.code(), "MD_OWNERSHIP_MISMATCH");
    // DENY, a body naming another grant: the store compares the body's own key with the row's key (INV-MD-38), so a
    // row a revoke by grant ID would miss is refused, never covered; ALLOW: the body names its own key
    assert_eq!(grant().self_key_in(&a).unwrap(), Some(at_a.clone()));
    let mut other = grant();
    other.grant_id = vec![0xD9; 16];
    assert_ne!(other.self_key_in(&a).unwrap(), Some(at_a));
    other.grant_id = vec![0xD9; 15];
    assert!(other.self_key_in(&a).is_err());
}
