//! The Rust mirrors of the provider C ABI v1 against the golden `schemas/ffi/ext-provider-abi.v1.layout.json`: the
//! third independent source beside the C11 and C++17 units of CT-EXT-86 (SEAM-16 0.19, CT-EXT-93). Same key set on
//! both sides, every value equal.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // an integration-test file; SEAM-01 §3.11

use std::collections::BTreeMap;

use nv_stx_provider_abi::abi;

/// The golden's `layout` object: `"<key>": <value>,` lines.
fn golden() -> BTreeMap<String, usize> {
    let text = include_str!("../../../schemas/ffi/ext-provider-abi.v1.layout.json");
    let body = text
        .split("\"layout\"")
        .nth(1)
        .expect("a layout object in the golden");
    let mut out = BTreeMap::new();
    for line in body.lines() {
        let l = line.trim().trim_end_matches(',');
        let Some((k, v)) = l.split_once(':') else {
            continue;
        };
        let k = k.trim().trim_matches('"');
        let Ok(v) = v.trim().parse::<usize>() else {
            continue;
        };
        out.insert(k.to_owned(), v);
    }
    out
}

#[test]
fn ct_ext_93_rust_layout_equals_the_golden() {
    let golden = golden();
    assert!(
        golden.len() >= 20,
        "harness: the golden has {} keys",
        golden.len()
    );
    let rust: BTreeMap<String, usize> = abi::layout()
        .into_iter()
        .map(|(k, v)| (k.to_owned(), v))
        .collect();
    assert_eq!(
        rust.keys().collect::<Vec<_>>(),
        golden.keys().collect::<Vec<_>>(),
        "key sets"
    );
    for (k, v) in &golden {
        assert_eq!(rust[k], *v, "{k}");
    }
}
