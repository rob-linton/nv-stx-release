//! CT-NVP-01 (SEAM-26 §10), the infra-key half: the infrastructure-catalog key of family `0x10`
//! PlatformResourceOwnership, `01 10 10 <kind:u16 BE> esc(node_id[16] || selector)` (SEAM-26 §3.6; tuple
//! `resource_kind:u16, resource_id:esc` in `key-layout.v1.toml`), built with this crate's key codec from the
//! `nv-stx-types` platform types and compared with `schemas/records/nvp/fixtures/infra-key-esw.hex`, which is copied by
//! hand from the seam document's worked example (an oracle independent of the codec).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use nv_stx_metadata::families::validate_key;
use nv_stx_metadata::key::KeyBuf;
use nv_stx_types::id::NodeId;
use nv_stx_types::platform::{PlatformResourceKind, ResourceId, Selector};

const FIXTURE: &str = include_str!("../../../schemas/records/nvp/fixtures/infra-key-esw.hex");
const FAMILY_PLATFORM_RESOURCE_OWNERSHIP: u8 = 0x10;

fn fixture_bytes() -> Vec<u8> {
    FIXTURE
        .lines()
        .filter(|l| !l.trim_start().starts_with('#'))
        .flat_map(str::split_whitespace)
        .map(|h| u8::from_str_radix(h, 16).expect("hex byte"))
        .collect()
}

fn ownership_key(kind: PlatformResourceKind, rid: &ResourceId) -> Vec<u8> {
    let mut k = KeyBuf::infrastructure(FAMILY_PLATFORM_RESOURCE_OWNERSHIP);
    k.u16(kind.code()).esc(&rid.key_bytes());
    k.as_bytes().to_vec()
}

fn example() -> ResourceId {
    let mut node = [0u8; 16];
    if let Some(last) = node.last_mut() {
        *last = 1;
    }
    ResourceId {
        node: NodeId::from_bytes(node).expect("non-zero"),
        selector: Selector::parse("esw/0000:03:00.0").expect("canonical"),
    }
}

#[test]
fn ct_nvp_01_platform_ownership_key_matches_the_seam_example() {
    let key = ownership_key(PlatformResourceKind::SteeringDomain, &example());
    assert_eq!(key, fixture_bytes());
    // The key is a well-formed family 0x10 key of the SEAM-03 registry.
    let (_, family) = validate_key(&key).expect("valid infrastructure key");
    assert_eq!(family.name, "PlatformResourceOwnership");
}

#[test]
fn ct_nvp_01_kind_and_node_separate_keys() {
    let rid = example();
    let esw = ownership_key(PlatformResourceKind::SteeringDomain, &rid);
    // DENY: another kind over the same bytes, or another node with the same selector, never shares the key.
    assert_ne!(
        esw,
        ownership_key(PlatformResourceKind::NetworkFunction, &rid)
    );
    let mut other = rid.clone();
    other.node = NodeId::from_bytes([2; 16]).expect("non-zero");
    assert_ne!(
        esw,
        ownership_key(PlatformResourceKind::SteeringDomain, &other)
    );
    // PRESERVE: the same resource always gives the same bytes.
    assert_eq!(
        esw,
        ownership_key(PlatformResourceKind::SteeringDomain, &example())
    );
}
