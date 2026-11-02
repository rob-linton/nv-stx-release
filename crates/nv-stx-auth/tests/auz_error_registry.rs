//! The AUZ error codes (SEAM-14 0.9 §6) are registered in SEAM-20's registry (`schemas/errors/auz.v1.toml`, domain
//! `0x0E`) with exactly the kind and retry class of the §6 kind-and-retry table, in that table's order, and nothing is
//! registered that the table lacks. The oracle is the SEAM-14 document itself, parsed here, not the fragment.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use nv_stx_auth::AuthError;
use nv_stx_errors::registry::{entries, lookup_name};

const SEAM14: &str = include_str!("../../../PLANS/architecture/seams/SEAM-14-authn-authz.md");

/// `(code, kind, retry)` rows of the §6 kind-and-retry table, in document order.
fn kind_table() -> Vec<(String, String, String)> {
    let start = SEAM14
        .find("| Code | Kind | Retry |")
        .expect("§6 kind-and-retry table");
    let ticked = |cell: &str| cell.split('`').nth(1).unwrap_or("").to_owned();
    SEAM14[start..]
        .lines()
        .skip(2)
        .take_while(|l| l.starts_with("| `AUZ_"))
        .map(|l| {
            let c: Vec<&str> = l.split('|').collect();
            (ticked(c[1]), ticked(c[2]), ticked(c[3]))
        })
        .collect()
}

#[test]
fn auz_codes_are_registered_with_the_section_6_kind_and_retry() {
    let table = kind_table();
    // harness health: the table parsed (30 codes in 0.9), else NO DATA rather than a vacuous pass
    assert_eq!(
        table.len(),
        30,
        "NO DATA: expected the 30-row §6 kind-and-retry table"
    );
    let mut ordinal = 0u16;
    for (code, kind, retry) in &table {
        let e = lookup_name(code).unwrap_or_else(|| panic!("{code} is not registered"));
        if code == "AUZ_RATE_LIMITED" {
            // classified later, so it took the next free ordinal (30) once the generator gained SEAM-20 §3.21
            // per-code http support, and it carries the approved `http = 429` (signed off by the SEAM-14 owner)
            assert_eq!(e.kind().public_code(), kind, "{code}: kind");
            assert_eq!(e.retry().name(), retry, "{code}: retry");
            assert_eq!(e.code().domain(), 0x0E, "{code}: domain");
            assert_eq!(e.code().ordinal(), 30, "{code}: ordinal");
            assert_eq!(e.http_override(), Some(429), "{code}: http");
            continue;
        }
        // every other AUZ code renders its kind's management status
        assert_eq!(e.http_override(), None, "{code}: http");
        assert_eq!(e.kind().public_code(), kind, "{code}: kind");
        assert_eq!(e.retry().name(), retry, "{code}: retry");
        assert!(
            e.retry_allowed().contains(&e.retry()),
            "{code}: retry_allowed"
        );
        assert_eq!(e.code().domain(), 0x0E, "{code}: domain");
        // ordinals 1-29 follow the table order (AUZ_RATE_LIMITED skipped: it took the next free, 30)
        ordinal += 1;
        assert_eq!(e.code().ordinal(), ordinal, "{code}: ordinal");
    }
    // nothing registered in domain 0x0E that the table lacks
    let registered: Vec<&str> = entries()
        .filter(|e| e.code().domain() == 0x0E)
        .map(|e| e.name())
        .collect();
    assert_eq!(registered.len(), 30);
    for name in registered {
        assert!(
            table.iter().any(|(c, _, _)| c == name),
            "{name} registered but not in SEAM-14 §6"
        );
    }
}

/// Every code `nv_stx_auth::AuthError` raises is registered (so it can travel as an `NvStxError`).
#[test]
fn auth_error_codes_are_registered() {
    for e in AuthError::ALL {
        if let Some(code) = e.code() {
            assert!(lookup_name(code).is_some(), "{code}");
        }
    }
}
