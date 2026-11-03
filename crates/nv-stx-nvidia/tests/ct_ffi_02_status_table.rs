//! CT-FFI-02 (SEAM-10 §3.5, 0.7): the status table round-trips between three independent sources, compared pairwise:
//! - the C header `native/include/nvstx_common.h` (`#define NVSTX_OK` / `NVSTX_E_*`), read as text;
//! - `schemas/errors/nvstx-shim-status.v1.json`;
//! - `ShimStatus::from_raw` / `raw` in this crate.
//!
//! It also checks that 0 is the only success (INV-FFI-04), that a value outside the table is `Unknown` (an error), and
//! that the JSON's message ids equal `native/nvidia-shim/src/messages.hpp`'s, which are append-only.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // test code

use std::collections::BTreeMap;

use nv_stx_nvidia::ShimStatus;

const HEADER: &str = include_str!("../../../native/include/nvstx_common.h");
const JSON: &str = include_str!("../../../schemas/errors/nvstx-shim-status.v1.json");
const MESSAGES: &str = include_str!("../../../native/nvidia-shim/src/messages.hpp");

/// `#define NVSTX_OK 0` and `#define NVSTX_E_X (-n)` lines of the header, by name.
fn header_statuses() -> BTreeMap<String, i32> {
    HEADER
        .lines()
        .filter_map(|l| {
            let rest = l.trim().strip_prefix("#define ")?;
            let mut parts = rest.split_whitespace();
            let name = parts.next()?;
            if name != "NVSTX_OK" && !name.starts_with("NVSTX_E_") {
                return None;
            }
            let v = parts.next()?.trim_start_matches('(').trim_end_matches(')');
            Some((
                name.to_owned(),
                v.parse().expect("a status value is an integer"),
            ))
        })
        .collect()
}

fn json() -> serde_json::Value {
    serde_json::from_str(JSON).expect("the status table parses")
}

fn json_statuses() -> BTreeMap<String, i32> {
    json()["statuses"]
        .as_array()
        .expect("statuses")
        .iter()
        .map(|s| {
            let v = i32::try_from(s["value"].as_i64().expect("value")).expect("i32");
            (s["name"].as_str().expect("name").to_owned(), v)
        })
        .collect()
}

#[test]
fn ct_ffi_02_header_json_and_shim_status_agree() {
    let header = header_statuses();
    let json = json_statuses();
    assert!(
        header.len() >= 26,
        "harness: the header parse found only {} statuses",
        header.len()
    );
    assert_eq!(
        header, json,
        "the header and the JSON list the same statuses with the same values"
    );
    for (name, &v) in &header {
        let s = ShimStatus::from_raw(v);
        assert!(
            !matches!(s, ShimStatus::Unknown(_)),
            "{name} ({v}) is not a known ShimStatus"
        );
        assert_eq!(s.raw(), v, "{name} round-trips");
        assert_eq!(
            s.is_success(),
            v == 0,
            "{name}: only 0 is success (INV-FFI-04)"
        );
    }
    assert_eq!(header.get("NVSTX_E_PANIC"), Some(&-63), "0.7 allocates -63");
}

#[test]
fn ct_ffi_02_a_value_outside_the_table_is_an_unknown_error() {
    let known: Vec<i32> = header_statuses().into_values().collect();
    for v in [-64, -7, 1, 63, i32::MIN, i32::MAX] {
        assert!(!known.contains(&v));
        let s = ShimStatus::from_raw(v);
        assert_eq!(s, ShimStatus::Unknown(v));
        assert!(!s.is_success());
        assert_eq!(s.raw(), v);
    }
}

#[test]
fn ct_ffi_02_message_ids_match_the_shim() {
    let hpp: BTreeMap<u32, String> = MESSAGES
        .lines()
        .filter_map(|l| {
            let rest = l.trim().strip_prefix("constexpr uint32_t k")?;
            let (name, v) = rest.split_once('=')?;
            let v = v.trim().split(';').next()?.trim().parse().ok()?;
            Some((v, name.trim().to_owned()))
        })
        .collect();
    let json: BTreeMap<u32, String> = json()["messages"]
        .as_array()
        .expect("messages")
        .iter()
        .map(|m| {
            let id = u32::try_from(m["id"].as_u64().expect("id")).expect("u32");
            (id, m["name"].as_str().expect("name").to_owned())
        })
        .collect();
    assert!(
        hpp.len() >= 39,
        "harness: messages.hpp parse found only {}",
        hpp.len()
    );
    assert_eq!(
        hpp, json,
        "messages.hpp and the JSON hold the same ids and names"
    );
    let ids: Vec<u32> = json.keys().copied().collect();
    assert_eq!(
        ids,
        (0..u32::try_from(ids.len()).unwrap()).collect::<Vec<_>>(),
        "ids are dense from 0, never renumbered"
    );
}
