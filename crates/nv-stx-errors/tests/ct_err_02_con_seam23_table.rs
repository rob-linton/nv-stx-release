//! CT-ERR-02, the CON domain against its owner's text: every row of SEAM-23 §6.1's table is registered with the
//! table's ordinal, kind and default retry, and the codes §6.1's HTTP paragraph gives a per-code `http` override carry
//! exactly that status, while every other CON code carries none and renders its kind's status (SEAM-20 0.17 §3.6
//! "CON registration"; §3.21). The table and the override statuses are read from the seam document, so neither the
//! fragment nor the hand-written golden fixture is this test's source.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // an integration-test file; SEAM-01 §3.11

use std::collections::BTreeMap;

#[cfg(feature = "serde")]
use nv_stx_errors::map::problem::{http_status, http_status_for};
use nv_stx_errors::registry::{entries, lookup_name};

const DOMAIN: u8 = 0x17;

fn seam23() -> String {
    let path = format!(
        "{}/../../PLANS/architecture/seams/SEAM-23-console-distribution.md",
        env!("CARGO_MANIFEST_DIR")
    );
    std::fs::read_to_string(&path).unwrap()
}

/// The §6.1 rows: (ordinal, name, kind, retry).
fn rows(text: &str) -> Vec<(u16, String, String, String)> {
    let start = text
        .find("### 6.1 Error codes")
        .expect("SEAM-23 §6.1 table");
    let rest = &text[start..];
    let end = rest
        .find("HTTP status: every CON code")
        .expect("end of the §6.1 table");
    rest[..end]
        .lines()
        .filter(|l| l.starts_with("| ") && !l.starts_with("| Ord"))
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
            )
        })
        .collect()
}

/// The per-code `http` overrides §6.1's HTTP paragraph declares: each backticked `CON_*` name and the first number
/// that follows it ("`CON_AUTHORIZATION_PENDING` 400 and ...").
fn overrides(text: &str) -> BTreeMap<String, u16> {
    let start = text
        .find("HTTP status: every CON code")
        .expect("§6.1 HTTP paragraph");
    let rest = &text[start..];
    let end = rest
        .find("Reused codes:")
        .expect("end of the HTTP paragraph");
    let parts: Vec<&str> = rest[..end].split('`').collect();
    parts
        .iter()
        .enumerate()
        .filter(|(i, w)| {
            i % 2 == 1
                && w.starts_with("CON_")
                && w.chars().all(|c| c.is_ascii_uppercase() || c == '_')
        })
        .map(|(i, w)| {
            let status = parts[i + 1]
                .split(|c: char| !c.is_ascii_digit())
                .find(|t| !t.is_empty())
                .unwrap_or_else(|| panic!("no status after {w} in SEAM-23 §6.1"))
                .parse()
                .expect("status");
            ((*w).to_owned(), status)
        })
        .collect()
}

#[test]
fn ct_err_02_con_registry_equals_seam23_table() {
    let text = seam23();
    let rows = rows(&text);
    let http = overrides(&text);
    assert_eq!(rows.len(), 33, "SEAM-23 §6.1 lists ordinals 1-33");
    assert_eq!(
        http.len(),
        4,
        "SEAM-23 §6.1 names four per-code http overrides: {http:?}"
    );
    for (name, status) in &http {
        assert!(
            rows.iter().any(|r| &r.1 == name),
            "{name} has an http override but no §6.1 row"
        );
        assert!(
            (400..600).contains(status),
            "{name} override {status} is not an error status"
        );
    }
    for (ordinal, name, kind, retry) in &rows {
        // Every row is registered exactly as the owner's table says.
        let e = lookup_name(name)
            .unwrap_or_else(|| panic!("{name} is in SEAM-23 §6.1 but not registered"));
        assert_eq!(e.code().domain(), DOMAIN, "{name} domain");
        assert_eq!(e.code().ordinal(), *ordinal, "{name} ordinal");
        assert_eq!(e.kind().public_code(), kind, "{name} kind");
        assert_eq!(e.retry().name(), retry, "{name} retry");
        match http.get(name) {
            // The four overridden codes carry the owner's status, and it is what a problem document renders.
            Some(status) => {
                assert_eq!(e.http_override(), Some(*status), "{name} http override");
                #[cfg(feature = "serde")] // `map::problem` needs the `serde` feature
                assert_eq!(http_status_for(e), *status, "{name} rendered status");
            }
            // Every other code carries no override and renders its kind's status.
            None => {
                assert_eq!(
                    e.http_override(),
                    None,
                    "{name} must not carry an http override"
                );
                #[cfg(feature = "serde")]
                assert_eq!(
                    http_status_for(e),
                    http_status(e.kind()),
                    "{name} rendered status"
                );
            }
        }
    }
    assert_eq!(
        entries().filter(|e| e.code().domain() == DOMAIN).count(),
        rows.len(),
        "no CON code is registered outside SEAM-23 §6.1"
    );
    assert_eq!(
        entries()
            .filter(|e| e.code().domain() == DOMAIN && e.http_override().is_some())
            .count(),
        http.len(),
        "exactly the §6.1 overrides carry an http status"
    );
}
