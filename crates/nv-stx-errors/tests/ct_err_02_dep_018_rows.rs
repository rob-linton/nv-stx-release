//! CT-ERR-02, the DEP codes SEAM-20 classifies by row since 0.20, against the owner's text: each `DEP_*` code named in
//! a §3.6 row marked `(0.20, ordinal N)` (or `ordinals N and M`), or with a later classifying version in the same form
//! (`(0.25, ordinal 26)`, `DEP_HELPER_REFUSED`), is registered with that row's ordinal, kind and retry. The rows are
//! read from the seam document, so neither the fragment nor the generated table is this test's source. The default
//! effect follows the rows too: `unknown` for `outcome_unknown`, `none` otherwise, and `partial` is allowed exactly for
//! the two post-boundary codes and `DEP_HELPER_REFUSED`. The rows' ordinals must also be exactly 20, 21, … with no gap
//! or reuse (INV-ERR-03).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // an integration-test file; SEAM-01 §3.11

use nv_stx_errors::Effect;
use nv_stx_errors::registry::lookup_name;

const DOMAIN: u8 = 0x13;

/// The row markers this test reads, one per SEAM-20 version that classified DEP codes by row.
const MARKERS: [&str; 2] = ["(0.20, ordinal", "(0.25, ordinal"];

fn marker_at(cell: &str) -> Option<usize> {
    MARKERS.iter().filter_map(|m| cell.find(m)).min()
}

fn seam20() -> String {
    let path = format!(
        "{}/../../PLANS/architecture/seams/SEAM-20-errors-retries.md",
        env!("CARGO_MANIFEST_DIR")
    );
    std::fs::read_to_string(&path).unwrap()
}

/// The marked DEP rows: (name, ordinal, kind, retry), one entry per named code, in the row's order.
fn rows(text: &str) -> Vec<(String, u16, String, String)> {
    let mut out = Vec::new();
    for l in text
        .lines()
        .filter(|l| l.starts_with("| `DEP_") && marker_at(l).is_some())
    {
        let c: Vec<&str> = l.trim_matches('|').split('|').map(str::trim).collect();
        let names: Vec<String> = c[0]
            .split(',')
            .map(|n| n.trim().trim_matches('`').to_owned())
            .collect();
        let kind = c[1].trim_matches('`').to_owned();
        let retry = c[2].trim_matches('`').to_owned();
        // "(0.20, ordinal 20)" or "(0.20, ordinals 23 and 24)": only the parenthetical, so a citation later in the
        // cell (`L115`, `exits 69`) is never read as an ordinal; the digits start after the version's comma
        let from = &c[3][marker_at(c[3]).unwrap()..];
        let note = &from[..=from.find(')').unwrap()];
        let digits: Vec<u16> = note[note.find(',').unwrap()..]
            .split(|ch: char| !ch.is_ascii_digit())
            .filter(|s| !s.is_empty())
            .map(|s| s.parse().unwrap())
            .collect();
        assert_eq!(digits.len(), names.len(), "ordinals for {names:?}");
        for (n, o) in names.into_iter().zip(digits) {
            out.push((n, o, kind.clone(), retry.clone()));
        }
    }
    out
}

#[test]
fn ct_err_02_dep_018_rows_equal_the_registry() {
    let text = seam20();
    let rows = rows(&text);
    let names: Vec<&str> = rows.iter().map(|r| r.0.as_str()).collect();
    assert_eq!(
        names,
        [
            "DEP_CONFIG_UNKNOWN_KEY",
            "DEP_ACTIVATION_UNCERTAIN",
            "DEP_UPGRADE_INTERRUPTED",
            "DEP_LOADED_DIGEST_MISMATCH",
            "DEP_INSTALL_INCOMPLETE",
            "DEP_PLATFORM_UNSUPPORTED",
            "DEP_HELPER_REFUSED",
        ],
        "SEAM-20 §3.6 classifies exactly these by row (0.20; 0.25), in this order"
    );
    let ordinals: Vec<u16> = rows.iter().map(|r| r.1).collect();
    assert_eq!(
        ordinals,
        (20..20 + rows.len() as u16).collect::<Vec<_>>(),
        "the row-classified ordinals follow 19 with no gap"
    );
    for (name, ordinal, kind, retry) in &rows {
        let e =
            lookup_name(name).unwrap_or_else(|| panic!("{name} is classified but not registered"));
        assert_eq!(e.code().domain(), DOMAIN, "{name} domain");
        assert_eq!(e.code().ordinal(), *ordinal, "{name} ordinal");
        assert_eq!(e.kind().public_code(), kind, "{name} kind");
        assert_eq!(e.retry().name(), retry, "{name} retry");
        let want_effect = if kind == "outcome_unknown" {
            Effect::Unknown
        } else {
            Effect::None
        };
        assert_eq!(e.effect(), want_effect, "{name} default effect");
        let partial = matches!(
            name.as_str(),
            "DEP_LOADED_DIGEST_MISMATCH" | "DEP_INSTALL_INCOMPLETE" | "DEP_HELPER_REFUSED"
        );
        assert_eq!(
            e.effect_allowed().contains(&Effect::Partial),
            partial,
            "{name} partial allowed"
        );
    }
}
