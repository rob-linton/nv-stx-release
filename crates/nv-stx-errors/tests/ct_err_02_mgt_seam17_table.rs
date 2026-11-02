//! CT-ERR-02, the MGT domain against its owner's text: every live row of SEAM-17 §3.8's `MGT_*` table is registered
//! with the table's ordinal, kind and default retry, and renders the table's HTTP status; the retired ordinal is never
//! registered (SEAM-20 0.13 §3.6 "MGT registration"). The table is read from the seam document, so neither the
//! fragment nor the hand-written golden fixture is this test's source.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // an integration-test file; SEAM-01 §3.11

// `map::problem` (the §3.21 HTTP table) exists only with the crate's `serde` feature, which nv-stx-mgmt-api enables in
// every workspace build; a standalone `cargo test -p nv-stx-errors` still checks name, ordinal, kind and retry.
#[cfg(feature = "serde")]
use nv_stx_errors::map::problem::http_status;
use nv_stx_errors::registry::{entries, lookup_name};

/// The rows of the `MGT_*` table: (ordinal, name, kind, http, retry); kind is `-` on a retired row.
fn seam17_rows() -> Vec<(u16, String, String, String, String)> {
    let path = format!(
        "{}/../../PLANS/architecture/seams/SEAM-17-management-api.md",
        env!("CARGO_MANIFEST_DIR")
    );
    let text = std::fs::read_to_string(&path).unwrap();
    let start = text
        .find("`MGT_*` codes [PROPOSED]")
        .expect("SEAM-17 §3.8 MGT table");
    let rest = &text[start..];
    let end = rest
        .find("Former catalogue names")
        .expect("end of the MGT table");
    rest[..end]
        .lines()
        .filter(|l| l.starts_with("| ") && !l.starts_with("| Ordinal"))
        .map(|l| {
            let c: Vec<String> = l
                .trim_matches('|')
                .split('|')
                .map(|x| x.trim().trim_matches('`').to_owned())
                .collect();
            (
                c[0].parse().expect("ordinal"),
                c[1].clone(),
                c[2].clone(),
                c[3].clone(),
                c[4].clone(),
            )
        })
        .collect()
}

#[test]
fn ct_err_02_mgt_registry_equals_seam17_table() {
    let rows = seam17_rows();
    assert_eq!(rows.len(), 18, "SEAM-17 §3.8 lists ordinals 1-18");
    let mut live = 0;
    for (ordinal, name, kind, http, retry) in &rows {
        let registered = lookup_name(name);
        if kind == "-" {
            // DENY: a retired-before-first-use row is never registered, by name or by ordinal.
            assert!(registered.is_none(), "{name} is retired but registered");
            assert!(
                !entries().any(|e| e.code().domain() == 0x11 && e.code().ordinal() == *ordinal),
                "retired MGT ordinal {ordinal} is registered"
            );
            continue;
        }
        // PRESERVE: every live row is registered exactly as the owner's table says.
        let e =
            registered.unwrap_or_else(|| panic!("{name} is in SEAM-17 §3.8 but not registered"));
        assert_eq!(e.code().domain(), 0x11, "{name} domain");
        assert_eq!(e.code().ordinal(), *ordinal, "{name} ordinal");
        assert_eq!(e.kind().public_code(), kind, "{name} kind");
        assert_eq!(e.retry().name(), retry, "{name} retry");
        #[cfg(feature = "serde")]
        assert_eq!(http_status(e.kind()).to_string(), *http, "{name} HTTP");
        #[cfg(not(feature = "serde"))]
        let _ = http;
        live += 1;
    }
    assert_eq!(live, 17);
    assert_eq!(
        entries().filter(|e| e.code().domain() == 0x11).count(),
        live,
        "no MGT code is registered outside SEAM-17 §3.8"
    );
}
