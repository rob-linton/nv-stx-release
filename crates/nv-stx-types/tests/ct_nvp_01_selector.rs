//! CT-NVP-01 (SEAM-26 §10), the `nv-stx-types` half: the selector grammar and the `ResourceId` canonical form against
//! the golden vectors in `schemas/formats/nvp/fixtures/selectors.json`, written from the seam document's grammar
//! (SEAM-26 §3.2; SEAM-02 §3.7a). The infra-key bytes half is `nv-stx-metadata`'s `ct_nvp_01_infra_key`.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)] // an integration-test file (SEAM-01 §3.11)

use nv_stx_types::canon::{Cbe, Reader};
use nv_stx_types::id::NodeId;
use nv_stx_types::platform::{PlatformResourceKind, ResourceId, SELECTOR_MAX, Selector};

const VECTORS: &str = include_str!("../../../schemas/formats/nvp/fixtures/selectors.json");

fn vectors() -> serde_json::Value {
    serde_json::from_str(VECTORS).expect("selectors.json is JSON")
}

#[test]
fn ct_nvp_01_canonical_selectors_parse_and_name_their_kind() {
    let v = vectors();
    let rows = v["canonical"].as_array().expect("canonical rows");
    assert!(rows.len() >= 20);
    for row in rows {
        let text = row["selector"].as_str().expect("selector");
        let code = u16::try_from(row["kind"].as_u64().expect("kind")).expect("u16 kind");
        let sel = Selector::parse(text).unwrap_or_else(|e| panic!("{text} refused: {e}"));
        assert_eq!(sel.as_str(), text);
        let kind = PlatformResourceKind::from_code(code).expect("registered kind");
        assert!(kind.admits(&sel), "{text} is not a {kind:?} selector");
        for other in PlatformResourceKind::ALL.into_iter().filter(|k| *k != kind) {
            assert!(!other.admits(&sel), "{text} also admitted by {other:?}");
        }
    }
}

#[test]
fn ct_nvp_01_refused_selectors_are_refused() {
    let v = vectors();
    let rows = v["refused"].as_array().expect("refused rows");
    assert!(rows.len() >= 30);
    for row in rows {
        let text = row["selector"].as_str().expect("selector");
        assert!(
            Selector::parse(text).is_err(),
            "{text} parsed but must be refused ({})",
            row["why"]
        );
    }
}

#[test]
fn ct_nvp_01_length_limits_hold_at_their_edges() {
    let nqn = |n: usize| "a".repeat(n);
    // "blk/nvmeof." (11) + 178 + "/" + 10 digits = 200: the SEAM-02 §3.7a cap exactly.
    let max = format!("blk/nvmeof.{}/1234567890", nqn(178));
    assert_eq!(max.len(), SELECTOR_MAX);
    assert!(Selector::parse(&max).is_ok());
    assert!(Selector::parse(&format!("blk/nvmeof.{}/1", nqn(179))).is_err());
    assert!(Selector::parse(&format!("blk/mmc.acpipath.{}", nqn(120))).is_ok());
    assert!(Selector::parse(&format!("blk/mmc.acpipath.{}", nqn(121))).is_err());
    assert!(Selector::parse(&format!("blk/mmc.dt.{}", nqn(150))).is_ok());
    assert!(Selector::parse(&format!("blk/mmc.dt.{}", nqn(151))).is_err());
    assert!(Selector::parse(&format!("blk/wwn.{}", "f".repeat(64))).is_ok());
    assert!(Selector::parse(&format!("blk/wwn.{}", "f".repeat(65))).is_err());
    assert!(Selector::parse(&format!("blk/mmc.acpi.{}:{}", nqn(8), nqn(16))).is_ok());
    assert!(Selector::parse(&format!("blk/mmc.acpi.{}:1", nqn(9))).is_err());
}

fn example_node() -> NodeId {
    let mut b = [0u8; 16];
    b[15] = 1;
    NodeId::from_bytes(b).expect("non-zero")
}

#[test]
fn ct_nvp_01_resource_id_display_form_is_node_text_then_selector() {
    // The example of SEAM-26 §3.2, on the §3.6 example node.
    let text = "nd_00000000000000000000000001:esw/0000:03:00.0";
    let rid: ResourceId = text.parse().expect("the seam's example parses");
    assert_eq!(rid.node, example_node());
    assert_eq!(rid.selector.as_str(), "esw/0000:03:00.0");
    assert_eq!(rid.to_string(), text);
    assert!(
        "nd_00000000000000000000000001:fn/p0"
            .parse::<ResourceId>()
            .is_err()
    );
    assert!("esw/0000:03:00.0".parse::<ResourceId>().is_err());
}

#[test]
fn ct_nvp_01_resource_id_dm_cbe_is_node_length_selector() {
    let rid = ResourceId {
        node: example_node(),
        selector: Selector::parse("clock/system").expect("canonical"),
    };
    let bytes = rid.to_cbe_vec();
    let mut want = example_node().as_bytes().to_vec();
    want.push(12);
    want.extend_from_slice(b"clock/system");
    assert_eq!(bytes, want);
    let mut r = Reader::new(&bytes);
    assert_eq!(ResourceId::decode(&mut r), Ok(rid.clone()));
    assert!(r.finish().is_ok());
    assert_eq!(
        rid.key_bytes(),
        [example_node().as_bytes().as_slice(), b"clock/system"].concat()
    );

    // DENY: a non-canonical selector in otherwise well-formed bytes is refused on decode.
    let mut bad = example_node().as_bytes().to_vec();
    bad.push(7);
    bad.extend_from_slice(b"rec/BMC");
    assert!(ResourceId::decode(&mut Reader::new(&bad)).is_err());
    // DENY: a length beyond the input.
    let mut short = example_node().as_bytes().to_vec();
    short.extend_from_slice(&[40, b'r']);
    assert!(ResourceId::decode(&mut Reader::new(&short)).is_err());
}
