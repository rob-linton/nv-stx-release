//! SEAM-25 §3.7 request classes v1: [`REQUEST_CLASSES_V1`] equals `request-classes.v1.toml` and the seam document's
//! §3.7 table (40 operations, the bucket-policy codes 8, 9 and 13 in `requests.other`; the pilot code 55 is pending
//! in the document, see `PILOT_PENDING_DOC`), each parsed independently. The
//! "every S3 operation has exactly one class" half of CT-BIL-05 runs in nv-stx-lb, which sees SEAM-07's enum.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)] // an integration-test file; SEAM-01 §3.11

use std::collections::BTreeMap;

use nv_stx_billing::meter::by_ordinal;
use nv_stx_billing::request_class::{OTHER, REQUEST_CLASSES_V1, class_of};

const SCHEMA: &str = include_str!("../../../schemas/records/bil/request-classes.v1.toml");
const SEAM: &str = include_str!("../../../PLANS/architecture/seams/SEAM-25-billing-metering.md");

/// The Rust table as code → meter ID.
fn ours() -> BTreeMap<u16, String> {
    REQUEST_CLASSES_V1
        .iter()
        .map(|&(c, m)| (c, by_ordinal(m).unwrap().id.as_str().to_owned()))
        .collect()
}

#[test]
fn the_classes_equal_the_schema_file() {
    let v: toml::Table = SCHEMA.parse().unwrap();
    let file: BTreeMap<u16, String> = v["classes"]
        .as_table()
        .unwrap()
        .iter()
        .map(|(k, m)| (k.parse().unwrap(), m.as_str().unwrap().to_owned()))
        .collect();
    assert_eq!(file, ours());
}

#[test]
fn the_classes_equal_the_seam_table() {
    let mut seam = BTreeMap::new();
    for line in SEAM.lines() {
        let cells: Vec<&str> = line.split('|').map(str::trim).collect();
        // §3.7: | `requests.<class>` | Op (code), Op (code; note), ... |
        if cells.len() != 4 || !cells[1].starts_with("`requests.") || !cells[2].contains('(') {
            continue;
        }
        let meter = cells[1].trim_matches('`');
        for op in cells[2].split("), ") {
            let code = op.split('(').nth(1).unwrap();
            let code: u16 = code
                .split([')', ';'])
                .next()
                .unwrap()
                .trim()
                .parse()
                .unwrap();
            assert!(
                seam.insert(code, meter.to_owned()).is_none(),
                "code {code} listed twice"
            );
        }
    }
    // §3.7 classifies all 40 operations, the bucket-policy codes 8, 9 and 13 included (daily docs PR #977), and the
    // pilot codes 55, 56 and 57, the writer-lock codes 58-62, the bucket-limits codes 63 and 64 and the
    // identity-mapping codes 65-68 and the folder-security codes 69-71 once the docs PR lists them (PILOT_PENDING_DOC
    // below)
    assert_eq!(
        seam.keys().filter(|c| !(55..=71).contains(*c)).count(),
        40,
        "SEAM-25 §3.7 lists {} operations",
        seam.len()
    );
    for code in [8, 9, 13] {
        assert_eq!(
            seam.get(&code).map(String::as_str),
            Some("requests.other"),
            "code {code}"
        );
    }
    // (S1.14 task 3, pilot; XO ruling of 7 November 2026) CreateTenantPrincipal 55 is classified in code and in
    // `request-classes.v1.toml` (`requests.other`), and its §3.7 cell rides lane nv-stx's daily docs PR (pilot rule 3:
    // no seam-doc edit in a code PR). Every other code is compared exactly. A pending code is in the code table with
    // its meter, and the document either does not list it yet or lists it with the same meter, so the docs PR can land
    // in either order without turning main red; after it lands, PILOT_PENDING_DOC is emptied.
    // WP-D2-05 task 2 PR-2 (pilot): CreateDestinationGrant 56 and RevokeDestinationGrant 57 likewise
    // The S4.6 writer-lock codes 58-62 (pilot; 61 and 62 since slice 3) follow the same rule.
    // Slice 1 of SEAM-21 (pilot): GetBucketLimits 63 and PutBucketLimits 64 likewise, and so do the S4.7
    // identity-mapping codes 65-68 and the S4.7 folder-security codes 69-71 (WP-D3-07).
    const PILOT_PENDING_DOC: &[(u16, &str)] = &[
        (55, "requests.other"),
        (56, "requests.other"),
        (57, "requests.other"),
        (58, "requests.other"),
        (59, "requests.other"),
        (60, "requests.other"),
        (61, "requests.other"),
        (62, "requests.other"),
        (63, "requests.other"),
        (64, "requests.other"),
        (65, "requests.other"),
        (66, "requests.other"),
        (67, "requests.other"),
        (68, "requests.other"),
        (69, "requests.other"),
        (70, "requests.other"),
        (71, "requests.other"),
    ];
    let mut ours = ours();
    for &(code, meter) in PILOT_PENDING_DOC {
        assert_eq!(ours.remove(&code).as_deref(), Some(meter), "code {code}");
        if let Some(listed) = seam.remove(&code) {
            assert_eq!(listed, meter, "SEAM-25 §3.7 classes {code} differently");
        }
    }
    assert_eq!(seam, ours);
}

#[test]
fn lookups() {
    assert!(REQUEST_CLASSES_V1.windows(2).all(|w| w[0].0 < w[1].0));
    for &(c, m) in REQUEST_CLASSES_V1 {
        assert_eq!(class_of(c), Some(m));
        assert!(by_ordinal(m).unwrap().id.as_str().starts_with("requests."));
    }
    // unassigned codes (55 is CreateTenantPrincipal since S1.14 task 3, 56 and 57 the destination-grant writes since
    // WP-D2-05 task 2 PR-2, 58-62 the S4.6 writer-lock operations, 63-64 the bucket-limits operations of slice 1
    // of SEAM-21, 65-68 the S4.7 identity-mapping operations and 69-71 the S4.7 folder-security operations, so the
    // probe past the last code is 72)
    for c in [0, 14, 19, 29, 37, 46, 72, 0x7FFF, u16::MAX] {
        assert_eq!(class_of(c), None, "{c}");
    }
    assert_eq!(class_of(8), Some(OTHER));
}
