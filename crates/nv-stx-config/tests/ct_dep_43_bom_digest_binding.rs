//! CT-DEP-43, the preset → BOM binding (SEAM-19 §3.27, 0.29): `bom::digest_of` and `bom::load_bound`.
//!
//! The oracle is independent of the Rust code: the digest of the committed fsp01 BOM r2 as
//! `python3 -I tests/benchmarks/m0/bom/bom-digest.py --check evidence/bom/bf3-b3220-fsp01-dev-r2/bom.json.raw` prints it
//! (`bom_digest ok 040bc8c1…cfe0`, run 4 November 2026), and the record's own `bom_digest`, written by that tool.
//! - PRESERVE: the recomputed digest equals the oracle, and the bound load reads the record's preflight dimensions.
//! - DENY: the file-byte SHA-256 is not the digest (the named mutant "digest over the file bytes"); a changed value,
//!   another reference, a duplicate key, a float, an integer beyond 2^53, a missing or malformed `bom_digest` are each
//!   refused with their own error.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // an integration-test file; SEAM-01 §3.11

use nv_stx_config::bom::{BoundBomError, digest_of, load_bound};
use serde_json::{Value, json};

/// `bom-digest.py --check` on the committed r2 record (the independent oracle).
const R2_DIGEST: &str = "040bc8c16077fba497b278b9c6861685365afda3f217f312e74bbd981979cfe0";

fn r2_text() -> String {
    std::fs::read_to_string(format!(
        "{}/../../evidence/bom/bf3-b3220-fsp01-dev-r2/bom.json.raw",
        env!("CARGO_MANIFEST_DIR")
    ))
    .unwrap_or_else(|e| panic!("harness: the committed fsp01 BOM r2 is unreadable (NO DATA): {e}"))
}

fn r2_value() -> Value {
    serde_json::from_str(&r2_text()).unwrap()
}

#[test]
fn ct_dep_43_bom_digest_is_the_canonical_digest_never_the_file_sha() {
    let text = r2_text();
    let v = r2_value();
    assert_eq!(digest_of(&v).unwrap(), R2_DIGEST);
    // the record carries the same value (the oracle tool wrote it)
    assert_eq!(v["bom_digest"], json!(R2_DIGEST));
    // DENY the named mutant: the SHA-256 of the file's bytes is another value
    let file_sha: String = {
        use std::fmt::Write as _;
        let d = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, text.as_bytes());
        d.as_ref().iter().fold(String::new(), |mut s, b| {
            let _ = write!(s, "{b:02x}");
            s
        })
    };
    assert_ne!(file_sha, R2_DIGEST);
    // the digest does not depend on key order or whitespace, only on the canonical form
    let reordered = serde_json::to_string_pretty(&v).unwrap();
    assert_eq!(
        digest_of(&serde_json::from_str(&reordered).unwrap()).unwrap(),
        R2_DIGEST
    );
    let bom = load_bound(&text, R2_DIGEST).unwrap();
    assert_eq!(bom.facts.kernel, "6.8.0-1030-bluefield");
    assert_eq!(bom.card_slug, "bf3-b3220");
}

/// `bom-digest.py --check` on the committed r3 record (the independent oracle; run 7 November 2026, `bom_digest ok
/// c2bd9cec…626a`).
const R3_DIGEST: &str = "c2bd9cecdb0b1619f4f294a9ed9af161e515ad2056083b087ee421cf4ceb626a";

/// r3 (EX-D0-02, the XO's rulings (a) and (b) of 7 November 2026) is r2 with `card.part_number` in the DMI form: its
/// digest is the tool's, it loads bound to its own digest with that part number, and r2 and r3 never stand in for each
/// other (DENY: each loaded under the other's digest is a reference mismatch).
#[test]
fn ct_dep_43_r3_is_bound_by_its_own_digest_with_the_dmi_part_number() {
    let text = std::fs::read_to_string(format!(
        "{}/../../evidence/bom/bf3-b3220-fsp01-dev-r3/bom.json.raw",
        env!("CARGO_MANIFEST_DIR")
    ))
    .unwrap_or_else(|e| panic!("harness: the committed fsp01 BOM r3 is unreadable (NO DATA): {e}"));
    let v: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(digest_of(&v).unwrap(), R3_DIGEST);
    assert_eq!(v["bom_digest"], json!(R3_DIGEST));
    let r3 = load_bound(&text, R3_DIGEST).unwrap();
    assert_eq!(r3.facts.part_number, "900-9D3B6-00CV-AA0");
    let r2 = load_bound(&r2_text(), R2_DIGEST).unwrap();
    assert_eq!(r2.facts.part_number, "900-9D3B6-00CV-A_Ax");
    // everything else the preflight reads is r2's
    let mut same = r3.clone();
    same.facts.part_number = r2.facts.part_number.clone();
    assert_eq!(same, r2);
    assert!(matches!(
        load_bound(&text, R2_DIGEST),
        Err(BoundBomError::ReferenceMismatch { .. })
    ));
    assert!(matches!(
        load_bound(&r2_text(), R3_DIGEST),
        Err(BoundBomError::ReferenceMismatch { .. })
    ));
}

/// `bom-digest.py --check` on the committed r4 record (the independent oracle; run 8 November 2026, `bom_digest ok
/// e8bf6b7e…5eac`).
const R4_DIGEST: &str = "e8bf6b7ea00c8a2ca337ba9cf247cfbcdf42703d92ebd060fa8221b699fd5eac";

/// r4 (WP-M0-05 tasks 2 and 3) is r3 with `third_party` (the pins row) and `debugger` filled and `toolchain` bound to
/// the main commit the pins came from. None of these is a preflight dimension, so r4 loads bound to its own digest with exactly r3's facts; the two never stand in for each
/// other (DENY: each loaded under the other's digest is a reference mismatch).
#[test]
fn ct_dep_43_r4_adds_pins_and_debugger_without_changing_the_preflight_facts() {
    let read = |rev: &str| {
        std::fs::read_to_string(format!(
            "{}/../../evidence/bom/bf3-b3220-fsp01-dev-{rev}/bom.json.raw",
            env!("CARGO_MANIFEST_DIR")
        ))
        .unwrap_or_else(|e| {
            panic!("harness: the committed fsp01 BOM {rev} is unreadable (NO DATA): {e}")
        })
    };
    let (t3, t4) = (read("r3"), read("r4"));
    let v: Value = serde_json::from_str(&t4).unwrap();
    assert_eq!(digest_of(&v).unwrap(), R4_DIGEST);
    assert_eq!(v["bom_digest"], json!(R4_DIGEST));
    assert!(v["third_party"].as_array().is_some_and(|a| a.len() == 11));
    assert_eq!(
        v["debugger"]["build_id"],
        json!("18bebb75e5c3c5c43d25615d2fbdfa1642fe2d00")
    );
    let r4 = load_bound(&t4, R4_DIGEST).unwrap();
    assert_eq!(r4, load_bound(&t3, R3_DIGEST).unwrap());
    assert!(matches!(
        load_bound(&t4, R3_DIGEST),
        Err(BoundBomError::ReferenceMismatch { .. })
    ));
    assert!(matches!(
        load_bound(&t3, R4_DIGEST),
        Err(BoundBomError::ReferenceMismatch { .. })
    ));
}

/// `bom-digest.py --check` on the committed r5 record (the independent oracle; run 8 November 2026, `bom_digest ok
/// d83bac53…4ef3`).
const R5_DIGEST: &str = "d83bac53429a92800672d02a9adf1da296d51eb1ba6e3d38fa655de96df74ef3";

/// r5 (WP-M0-05 task 2) is r4 with the DTS and DMS pins added to `third_party`; nothing else changes. It loads bound to
/// its own digest with exactly r4's preflight facts, and the two never stand in for each other.
#[test]
fn ct_dep_43_r5_adds_the_dts_dms_pins_without_changing_the_preflight_facts() {
    let read = |rev: &str| {
        std::fs::read_to_string(format!(
            "{}/../../evidence/bom/bf3-b3220-fsp01-dev-{rev}/bom.json.raw",
            env!("CARGO_MANIFEST_DIR")
        ))
        .unwrap_or_else(|e| {
            panic!("harness: the committed fsp01 BOM {rev} is unreadable (NO DATA): {e}")
        })
    };
    let (t4, t5) = (read("r4"), read("r5"));
    let (v4, v5): (Value, Value) = (
        serde_json::from_str(&t4).unwrap(),
        serde_json::from_str(&t5).unwrap(),
    );
    assert_eq!(digest_of(&v5).unwrap(), R5_DIGEST);
    assert_eq!(v5["bom_digest"], json!(R5_DIGEST));
    let names: Vec<&str> = v5["third_party"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| p["name"].as_str().unwrap())
        .collect();
    assert_eq!(names.len(), 13);
    assert!(names.contains(&"doca-dms") && names.contains(&"doca-telemetry"));
    // every other field is r4's
    let (o4, o5) = (v4.as_object().unwrap(), v5.as_object().unwrap());
    assert_eq!(o4.keys().collect::<Vec<_>>(), o5.keys().collect::<Vec<_>>());
    for (k, val) in o4 {
        if k != "third_party" && k != "bom_digest" {
            assert_eq!(val, &o5[k], "{k}");
        }
    }
    assert_eq!(
        load_bound(&t5, R5_DIGEST).unwrap(),
        load_bound(&t4, R4_DIGEST).unwrap()
    );
    assert!(matches!(
        load_bound(&t5, R4_DIGEST),
        Err(BoundBomError::ReferenceMismatch { .. })
    ));
    assert!(matches!(
        load_bound(&t4, R5_DIGEST),
        Err(BoundBomError::ReferenceMismatch { .. })
    ));
}

#[test]
fn ct_dep_43_bound_bom_refusals() {
    let text = r2_text();
    // another reference: the preset names a different BOM
    let other = "1".repeat(64);
    assert!(matches!(
        load_bound(&text, &other),
        Err(BoundBomError::ReferenceMismatch { .. })
    ));
    // a value changed without re-digesting: the record's bom_digest no longer matches
    let mut v = r2_value();
    v["os"]["kernel"] = json!("6.8.0-9999-bluefield");
    assert!(matches!(
        load_bound(&v.to_string(), R2_DIGEST),
        Err(BoundBomError::DigestMismatch { .. })
    ));
    // missing and malformed bom_digest
    let mut v = r2_value();
    v.as_object_mut().unwrap().remove("bom_digest");
    assert_eq!(
        load_bound(&v.to_string(), R2_DIGEST).unwrap_err(),
        BoundBomError::NoRecordedDigest
    );
    let mut v = r2_value();
    v["bom_digest"] = json!(R2_DIGEST.to_uppercase());
    assert_eq!(
        load_bound(&v.to_string(), R2_DIGEST).unwrap_err(),
        BoundBomError::NoRecordedDigest
    );
    // a duplicate key: refused (bom-digest.py refuses it too), never "last one wins"
    let dup = text.replacen("{", "{\"schema\": \"x\", ", 1);
    assert!(matches!(
        load_bound(&dup, R2_DIGEST),
        Err(BoundBomError::Syntax(_))
    ));
    // outside the canonical subset: a float, an integer beyond 2^53, a non-ASCII string, a non-object
    for bad in [json!(1.5), json!(9_007_199_254_740_993_u64), json!("é")] {
        let mut v = r2_value();
        v["os"]["page_size_bytes"] = bad.clone();
        assert!(
            matches!(digest_of(&v), Err(BoundBomError::NotCanonicalSubset(_))),
            "{bad}"
        );
    }
    let mut v = r2_value();
    v["os"]["page_size_bytes"] = json!(9_007_199_254_740_992_u64);
    assert!(digest_of(&v).is_ok(), "2^53 itself is exact");
    assert!(matches!(
        digest_of(&json!([1])),
        Err(BoundBomError::NotCanonicalSubset(_))
    ));
}
