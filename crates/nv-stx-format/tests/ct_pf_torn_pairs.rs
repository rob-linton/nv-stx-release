//! SEAM-04 0.3, the principle lane nv-stx ruled on #72: only evidence of an incomplete write (a CRC, length or
//! trailer mismatch) makes a record torn; a structure whose CRC or digest verified and that breaks a field rule is
//! `PF_FORMAT_UNSUPPORTED` and is never discarded. Every golden fixture for such a rule has a `torn-tail-` sibling: the
//! same bytes with the CRC (or digest) broken, which must stay an incomplete-write failure. This test checks the
//! pairing across every PF fixture directory, so a pair cannot be forgotten. The decode tests assert each fixture's
//! exact code; this one asserts that the two halves of each pair disagree in the right direction.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::collections::BTreeMap;
use std::path::PathBuf;

fn expect_of(path: &std::path::Path) -> String {
    std::fs::read_to_string(path)
        .unwrap()
        .lines()
        .find_map(|l| l.strip_prefix("# expect: ").map(str::to_owned))
        .unwrap_or_else(|| panic!("{}: no expect line", path.display()))
}

#[test]
fn every_torn_tail_fixture_pairs_a_crc_valid_rule_break() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../schemas/formats/fixtures/pf");
    let mut pairs = BTreeMap::new();
    for dir in std::fs::read_dir(&root).unwrap() {
        let structure = dir.unwrap().path();
        let mut n = 0;
        // S4.12b C2: a structure with a second layout version (the stripe descriptor's v2) pairs its fixtures too
        let versions = ["v1", "v2"]
            .into_iter()
            .map(|v| structure.join(v))
            .filter(|d| d.is_dir());
        for (d, f) in versions.flat_map(|d| {
            std::fs::read_dir(&d)
                .unwrap()
                .map(move |f| (d.clone(), f))
                .collect::<Vec<_>>()
        }) {
            let p = f.unwrap().path();
            let name = p.file_name().unwrap().to_string_lossy().into_owned();
            let Some(sibling) = name.strip_prefix("torn-tail-") else {
                continue;
            };
            let valid = d.join(sibling);
            // the record-prefix pair of #72 is named after the flag, not the file
            let valid = if sibling == "reserved-flag.hex" {
                d.join("reserved-tlv-flag-bit.hex")
            } else {
                valid
            };
            if sibling == "n-blocks-overflow.hex" {
                // a span that cannot be located has no CRC-valid sibling: it is torn on its own (review on #72 item 4)
                assert_eq!(expect_of(&p), "PF_TORN_RECORD", "{name}");
                continue;
            }
            assert!(
                valid.exists(),
                "{name}: no CRC-valid sibling {}",
                valid.display()
            );
            let (torn, ok) = (expect_of(&p), expect_of(&valid));
            assert!(
                ["PF_CHECKSUM_MISMATCH", "PF_TORN_RECORD"].contains(&torn.as_str()),
                "{name}: the torn half must be an incomplete-write failure, got {torn}"
            );
            assert!(
                ["PF_FORMAT_UNSUPPORTED", "PF_LENGTH_OVERFLOW"].contains(&ok.as_str()),
                "{sibling}: the CRC-valid half must be rejected explicitly, got {ok}"
            );
            n += 1;
        }
        pairs.insert(
            structure
                .file_name()
                .unwrap()
                .to_string_lossy()
                .into_owned(),
            n,
        );
    }
    // the pair count per directory is pinned, so a deleted pair fails here, not silently
    let want: BTreeMap<String, usize> = [
        ("alloc-desc", 3),
        ("manifest-page", 22),
        ("pool-desc", 7),
        ("record-locator", 4),
        ("record-prefix", 13),
        ("record-trailer", 0),
        ("seal-block", 8),
        ("seal-index", 4),
        ("seal-index-record", 2),
        ("segment-header", 13),
        ("stripe-descriptor", 3),
    ]
    .into_iter()
    .map(|(k, v)| (k.to_owned(), v))
    .collect();
    assert_eq!(pairs, want);
}
