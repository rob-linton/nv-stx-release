//! CT-ERR-04 (unit half), the per-code S3 overrides against their owners' text.
//!
//! For every code whose owning seam documents an S3 rendering, the effective mapping must equal that rendering. The
//! effective mapping is the fragment's `s3` override if set, else the SEAM-20 §3.20 default of the code's kind.
//! - SEAM-07 §3.23 documents the S3-domain codes (its `s3` override column).
//! - SEAM-14 §6 documents the AUZ codes (its "S3 rendering" column).
//!
//! Every table is read from its seam document and every fragment is read as text. Neither the generated registry
//! nor `map::s3` is this test's source. The test compares that oracle with two things: the fragments' effective
//! rendering, and what `map::s3::to_s3_entry` renders for the registered entry, code and status, the status taken
//! from SEAM-07 §3.23's catalogue (SEAM-20 §3.20; C2a).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // an integration-test file; SEAM-01 §3.11

use std::collections::BTreeMap;

use nv_stx_errors::map::s3::{S3Resource, to_s3_entry};
use nv_stx_errors::registry::lookup_name;

fn repo(rel: &str) -> String {
    let path = format!("{}/../../{rel}", env!("CARGO_MANIFEST_DIR"));
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {path}: {e}"))
}

/// The cells of one Markdown table row, split on unescaped `|`.
fn cells(line: &str) -> Vec<String> {
    let inner = line.trim().trim_start_matches('|').trim_end_matches('|');
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut prev_backslash = false;
    for ch in inner.chars() {
        if ch == '|' && !prev_backslash {
            out.push(cur.trim().to_owned());
            cur.clear();
        } else {
            cur.push(ch);
        }
        prev_backslash = ch == '\\';
    }
    out.push(cur.trim().to_owned());
    out
}

/// The backticked tokens of a cell, in order.
fn ticks(cell: &str) -> Vec<String> {
    cell.split('`')
        .enumerate()
        .filter(|(i, _)| i % 2 == 1)
        .map(|(_, s)| s.to_owned())
        .collect()
}

/// The table rows after the first line that starts with `header`, up to the first line that is not a table row.
fn table_after(text: &str, header: &str) -> Vec<Vec<String>> {
    let start = text
        .find(header)
        .unwrap_or_else(|| panic!("table header {header:?}"));
    text[start..]
        .lines()
        .skip(2) // the header and the separator
        .take_while(|l| l.starts_with('|'))
        .map(cells)
        .collect()
}

/// SEAM-20 §3.20: kind -> default S3 code. `by_resource` for `not_found`; absent for "not used on S3".
fn seam20_kind_defaults() -> BTreeMap<String, String> {
    seam20_kind_rows()
        .into_iter()
        .map(|(k, (code, _, _))| (k, code))
        .collect()
}

/// SEAM-20 §3.20: kind -> (default S3 code, status, `Retry-After` rule).
/// - The code is the default cell's first backticked token, and the status the first number after it; `not_found` is
///   `by_resource` with 404.
/// - The rule is "always" for `Retry-After`, "when_hint_known" for "optional" or "when hint known", else "never".
/// - A "not used on S3" kind is absent.
fn seam20_kind_rows() -> BTreeMap<String, (String, u16, String)> {
    let text = repo("PLANS/architecture/seams/SEAM-20-errors-retries.md");
    let section = &text[text.find("### 3.20 Mapping to S3").expect("SEAM-20 §3.20")..];
    let mut out = BTreeMap::new();
    for row in table_after(section, "| Kind | Default S3 code / HTTP |") {
        let (default, http) = if row[1].starts_with("by resource") {
            ("by_resource".to_owned(), 404)
        } else if row[1].starts_with("not used") {
            continue;
        } else {
            let code = ticks(&row[1])
                .into_iter()
                .next()
                .unwrap_or_else(|| panic!("§3.20 default cell {:?}", row[1]));
            let after = &row[1][row[1].find(&format!("`{code}`")).unwrap() + code.len() + 2..];
            let http = after
                .split(|c: char| !c.is_ascii_digit())
                .find(|w| !w.is_empty())
                .and_then(|w| w.parse().ok())
                .unwrap_or_else(|| panic!("§3.20 default cell {:?} has no status", row[1]));
            (code, http)
        };
        let retry = match row[3].as_str() {
            "`Retry-After`" => "always",
            "optional" | "when hint known" => "when_hint_known",
            _ => "never",
        };
        for kind in ticks(&row[0]) {
            out.insert(kind, (default.clone(), http, retry.to_owned()));
        }
    }
    out
}

/// `schemas/errors/s3-mapping.v1.toml`'s `[[kind]]` rows, read as text: kind -> (s3, http, retry_after).
fn mapping_rows() -> BTreeMap<String, (String, u16, String)> {
    let text = repo("schemas/errors/s3-mapping.v1.toml");
    let mut out = BTreeMap::new();
    // a table header is a line of its own; the header comment also says "[[kind]]"
    for block in text.split("\n[[kind]]\n").skip(1) {
        let block = block.split("\n[").next().unwrap_or(block);
        let value = |key: &str| -> String {
            block
                .lines()
                .find_map(|l| {
                    let (k, v) = l.split_once('=')?;
                    (k.trim() == key).then(|| v.trim().trim_matches('"').to_owned())
                })
                .unwrap_or_else(|| panic!("s3-mapping row without {key}: {block}"))
        };
        let prev = out.insert(
            value("code"),
            (
                value("s3"),
                value("http").parse().unwrap(),
                value("retry_after"),
            ),
        );
        assert!(prev.is_none(), "a kind has two rows");
    }
    out
}

/// SEAM-07 §3.23's code table: code name -> its documented `s3` override.
fn seam07_overrides() -> BTreeMap<String, String> {
    let text = repo("PLANS/architecture/seams/SEAM-07-s3-api.md");
    let section = &text[text
        .find("### 3.23 S3 error catalogue")
        .expect("SEAM-07 §3.23")..];
    let mut out = BTreeMap::new();
    for row in table_after(section, "| Ordinal | Code | Kind | `s3` override |") {
        let (Some(code), Some(s3)) = (
            ticks(&row[1]).into_iter().next(),
            ticks(&row[3]).into_iter().next(),
        ) else {
            continue; // a retired ordinal's row names no code
        };
        out.insert(code, s3);
    }
    out
}

/// SEAM-14 §6: AUZ code name -> its documented S3 rendering.
/// - `n/a`, "per SEAM-07" (by resource) and "internal retry" mean no override (nv-stx7, 5 November 2026).
/// - A row naming several codes with a `/`-separated cell pairs them in order (L2224).
/// - Otherwise each code takes the cell's first backticked `NNN Code` token.
fn seam14_overrides() -> BTreeMap<String, String> {
    let text = repo("PLANS/architecture/seams/SEAM-14-authn-authz.md");
    let section = &text[text.find("## 6 Failure semantics").expect("SEAM-14 §6")..];
    let mut out = BTreeMap::new();
    for row in table_after(section, "| Code | Meaning | Retry | S3 rendering |") {
        let codes = ticks(&row[0]);
        let parts: Vec<&str> = if codes.len() > 1 && row[3].contains(" / ") {
            row[3].split(" / ").collect()
        } else {
            vec![row[3].as_str(); codes.len()]
        };
        assert_eq!(parts.len(), codes.len(), "SEAM-14 §6 row {:?}", row[0]);
        for (code, cell) in codes.iter().zip(parts) {
            // "internal retry" alone renders nothing to the client; "internal retry, then `403 X`" renders X
            if cell.starts_with("n/a")
                || cell.contains("per SEAM-07")
                || (cell.contains("internal retry") && !cell.contains('`'))
            {
                continue;
            }
            let token = ticks(cell)
                .into_iter()
                .next()
                .unwrap_or_else(|| panic!("SEAM-14 §6 S3 cell {cell:?} for {code}"));
            let name = token
                .split_whitespace()
                .find(|w| w.parse::<u16>().is_err())
                .unwrap_or_else(|| panic!("no S3 code in {token:?}"))
                .to_owned();
            out.insert(code.clone(), name);
        }
    }
    out
}

/// SEAM-07 §3.23's catalogue table: S3 code -> HTTP status, read from the document (cell 1's first backticked token,
/// cell 2's number).
fn seam07_catalogue_status() -> BTreeMap<String, u16> {
    let text = repo("PLANS/architecture/seams/SEAM-07-s3-api.md");
    let section = &text[text
        .find("### 3.23 S3 error catalogue")
        .expect("SEAM-07 §3.23")..];
    let mut out = BTreeMap::new();
    for row in table_after(section, "| S3 code | HTTP | When | SEAM-20 kind |") {
        let code = ticks(&row[0]).into_iter().next().unwrap();
        out.insert(code, row[1].parse().unwrap());
    }
    assert!(out.len() >= 50, "the §3.23 catalogue parsed: {}", out.len());
    out
}

/// Every registered code in `schemas/errors/*.v1.toml`: name -> (kind, `s3` override or "").
fn fragments() -> BTreeMap<String, (String, String)> {
    let dir = format!("{}/../../schemas/errors", env!("CARGO_MANIFEST_DIR"));
    let mut out = BTreeMap::new();
    for entry in std::fs::read_dir(&dir).unwrap() {
        let path = entry.unwrap().path();
        let file = path.file_name().unwrap().to_string_lossy().into_owned();
        if !file.ends_with(".v1.toml")
            || file == "kinds.v1.toml"
            || !file.chars().next().unwrap().is_ascii_lowercase()
        {
            continue;
        }
        let text = std::fs::read_to_string(&path).unwrap();
        for block in text.split("[[code]]").skip(1) {
            let block = block.split("\n[[").next().unwrap_or(block);
            let value = |key: &str| -> String {
                block
                    .lines()
                    .find_map(|l| {
                        let (k, v) = l.split_once('=')?;
                        (k.trim() == key).then(|| v.trim().trim_matches('"').to_owned())
                    })
                    .unwrap_or_default()
            };
            let name = value("name");
            if !name.is_empty() {
                out.insert(name, (value("kind"), value("s3")));
            }
        }
    }
    out
}

#[test]
fn ct_err_04_s3_overrides_follow_their_owners() {
    let defaults = seam20_kind_defaults();
    let fragments = fragments();
    let mut documented = seam07_overrides();
    documented.extend(seam14_overrides());
    assert!(
        documented.len() >= 30,
        "the owner tables parsed: {}",
        documented.len()
    );

    let catalogue = seam07_catalogue_status();
    let mut wrong = Vec::new();
    for (code, want) in &documented {
        // what map::s3 renders for the registered entry: code and catalogue status
        let entry = lookup_name(code)
            .unwrap_or_else(|| panic!("{code} is documented but not in the generated registry"));
        let m = to_s3_entry(entry, S3Resource::Object);
        let want_http = *catalogue
            .get(want)
            .unwrap_or_else(|| panic!("{want} ({code}) is not a SEAM-07 §3.23 catalogue code"));
        if (m.code, m.http) != (want.as_str(), want_http) {
            wrong.push(format!(
                "{code}: to_s3 renders {} {}, owner documents {want} {want_http}",
                m.code, m.http
            ));
        }
        let (kind, s3) = fragments.get(code).unwrap_or_else(|| {
            panic!("{code} is documented with an S3 rendering but not registered")
        });
        let default = defaults
            .get(kind)
            .unwrap_or_else(|| panic!("kind {kind} of {code} has no SEAM-20 §3.20 row"));
        let effective = if s3.is_empty() { default } else { s3 };
        if effective != want {
            wrong.push(format!("{code}: effective {effective} (fragment s3 {s3:?}, kind {kind} default {default}), owner documents {want}"));
        }
    }
    assert!(
        wrong.is_empty(),
        "{} code(s) render other than their owners document:\n{}",
        wrong.len(),
        wrong.join("\n")
    );
}

/// CT-ERR-04: the machine form equals the document. Every `s3-mapping.v1.toml` row has the code, status and
/// `Retry-After` rule of its SEAM-20 §3.20 row, every §3.20 kind has a machine row, and the one kind §3.20 does not
/// use on S3 (`idempotency_conflict`) carries the defensive `InternalError` 500.
#[test]
fn ct_err_04_s3_mapping_equals_section_3_20() {
    let doc = seam20_kind_rows();
    let map = mapping_rows();
    assert!(doc.len() >= 43, "§3.20 parsed: {}", doc.len());
    for (kind, want) in &doc {
        assert_eq!(
            map.get(kind),
            Some(want),
            "kind {kind}: §3.20 says {want:?}"
        );
    }
    for (kind, got) in &map {
        if !doc.contains_key(kind) {
            assert_eq!(kind, "idempotency_conflict", "{kind} has no §3.20 row");
            assert_eq!(got, &("InternalError".to_owned(), 500, "never".to_owned()));
        }
    }
}

/// CT-ERR-04, paired with the test above: the text reader is not vacuous. A §3.20 row it skips or misreads would show
/// as a missing or different value, so the reader must find the rows the C2a overrides rely on.
#[test]
fn ct_err_04_section_3_20_reader_reads_known_rows() {
    let doc = seam20_kind_rows();
    let row = |k: &str| doc.get(k).cloned().unwrap();
    assert_eq!(
        row("overloaded"),
        ("SlowDown".to_owned(), 503, "always".to_owned())
    );
    assert_eq!(
        row("misdirected"),
        ("MisdirectedRequest".to_owned(), 421, "never".to_owned())
    );
    assert_eq!(
        row("not_ready"),
        (
            "ServiceUnavailable".to_owned(),
            503,
            "when_hint_known".to_owned()
        )
    );
    assert_eq!(row("not_found").0, "by_resource");
    assert_eq!(row("feature_not_installed").1, 501);
    assert!(!doc.contains_key("idempotency_conflict"));
}

#[test]
fn ct_err_04_every_kind_has_a_section_3_20_row() {
    let defaults = seam20_kind_defaults();
    let kinds = repo("schemas/errors/kinds.v1.toml");
    for line in kinds
        .lines()
        .filter(|l| l.trim_start().starts_with("{ value ="))
    {
        let code = line
            .split("code = \"")
            .nth(1)
            .and_then(|s| s.split('"').next())
            .unwrap();
        // "not used on S3" is the one row with no default (idempotency_conflict)
        assert!(
            defaults.contains_key(code) || code == "idempotency_conflict",
            "kind {code} has no SEAM-20 §3.20 default"
        );
    }
}
