//! Generator `errors-registry` (SEAM-20 §3.1, §3.3-§3.5; OD-ERR-02 (a); CT-ERR-01, CT-ERR-02).
//!
//! Reads `schemas/errors/kinds.v1.toml` and every registry fragment `schemas/errors/<code>.v1.toml` (a TOML file with
//! a `domain` key), validates them (CT-ERR-01) and renders `crates/nv-stx-errors/src/generated/kinds.rs` and one
//! `generated/<code>.rs` per fragment. Every lint failure is reported; nothing is written unless all pass.

use crate::codegen::header_for;
use crate::seams::Catalogue;
use crate::util::{read, sha256_hex};
use anyhow::{Result, bail};
use regex::Regex;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::path::Path;
use toml::Value;

/// Generator name in the `@generated` header.
pub const NAME: &str = "errors-registry";
/// Generator version in the `@generated` header.
pub const VERSION: &str = "1";
/// Directory the generator owns (every file in it is a generator output).
pub const OUT_DIR: &str = "crates/nv-stx-errors/src/generated";
/// Hand-written module file that declares the generated modules and the domain table.
pub const WIRING: &str = "crates/nv-stx-errors/src/generated.rs";
pub const KINDS: &str = "schemas/errors/kinds.v1.toml";

/// SEAM-20 §3.10 `RetryClass` names, in wire order (1-7).
pub const RETRY: [&str; 7] = [
    "no",
    "after_change",
    "backoff",
    "reselect",
    "refresh",
    "reconcile",
    "client_restart",
];
/// SEAM-20 §3.8 `Effect` names, in wire order (1-4).
pub const EFFECT: [&str; 4] = ["none", "unknown", "partial", "committed"];

/// One validated `ErrorKind` row.
#[derive(Debug, Clone)]
pub struct Kind {
    value: i64,
    code: String,
    family: String,
    retry: String,
    effect: String,
    effect_allowed: Vec<String>,
    title: String,
}

/// The SEAM-20 §3.21 problem title of a kind code (0.10): the code in sentence case, with no exceptions.
pub fn sentence_case_title(code: &str) -> String {
    let spaced = code.replace('_', " ");
    let mut chars = spaced.chars();
    match chars.next() {
        Some(first) => first.to_ascii_uppercase().to_string() + chars.as_str(),
        None => String::new(),
    }
}

/// Longest problem title (SEAM-20 §3.21).
const MAX_TITLE: usize = 120;

/// The validated kind table.
#[derive(Debug, Clone, Default)]
pub struct Kinds {
    families: Vec<String>,
    rows: Vec<Kind>,
}

impl Kinds {
    fn has(&self, code: &str) -> bool {
        self.rows.iter().any(|k| k.code == code)
    }
}

/// One validated code entry of a fragment.
#[derive(Debug, Clone)]
struct Code {
    name: String,
    ordinal: i64,
    kind: String,
    retry: String,
    retry_allowed: Vec<String>,
    effect: String,
    effect_allowed: Vec<String>,
    message_id: String,
    message: String,
    status: String,
    source: String,
    /// The SEAM-20 §3.21 approved management HTTP status, or 0 for the kind's.
    http: i64,
    /// The SEAM-20 §3.20 per-code S3 override and its SEAM-07 §3.23 status, or `None` for the kind's default.
    s3: Option<(String, i64)>,
}

/// One row of SEAM-20 §3.21's "Approved per-code `http` overrides" table: (code name, kind public code, status).
pub type ApprovedHttp = (String, String, i64);

/// SEAM-20's document, whose §3.21 table is the only source of approved per-code `http` overrides (CT-ERR-01).
pub const SEAM20_DOC: &str = "PLANS/architecture/seams/SEAM-20-errors-retries.md";

/// Reads §3.21's "Approved per-code `http` overrides" table: every row's code names (a row may list several, each in
/// backticks), its kind and its status. A missing table, an empty one or a status outside 400-599 is an error, never
/// an empty list taken as "nothing approved".
pub fn parse_approved_http(doc: &str) -> Result<Vec<ApprovedHttp>, String> {
    let start = doc
        .find("Approved per-code `http` overrides")
        .ok_or("SEAM-20 §3.21: no \"Approved per-code `http` overrides\" table")?;
    let rest = &doc[start..];
    let head = rest.find("| Code | Kind | HTTP | Reason |").ok_or(
        "SEAM-20 §3.21: the approved table has no `| Code | Kind | HTTP | Reason |` header",
    )?;
    let mut out = vec![];
    for line in rest[head..]
        .lines()
        .skip(2)
        .take_while(|l| l.starts_with("| "))
    {
        let cells: Vec<&str> = line.trim_matches('|').split('|').map(str::trim).collect();
        let [codes, kind, http, _reason] = cells.as_slice() else {
            return Err(format!(
                "SEAM-20 §3.21: an approved row is not four cells: {line}"
            ));
        };
        let status: i64 = http
            .parse()
            .map_err(|_| format!("SEAM-20 §3.21: status `{http}` is not a number: {line}"))?;
        if !(400..=599).contains(&status) {
            return Err(format!(
                "SEAM-20 §3.21: status {status} is not 400-599: {line}"
            ));
        }
        let kind = kind.trim_matches('`').to_owned();
        for name in codes.split(',').map(|n| n.trim().trim_matches('`')) {
            out.push((name.to_owned(), kind.clone(), status));
        }
    }
    if out.is_empty() {
        return Err("SEAM-20 §3.21: the approved per-code `http` table has no rows".to_owned());
    }
    Ok(out)
}

/// SEAM-07's document, whose §3.23 table is the S3 error catalogue: the only source of S3 codes and their statuses
/// (SEAM-20 §3.20). The generator reads it as it reads SEAM-20 §3.21, so it holds no copy of the catalogue.
pub const SEAM07_DOC: &str = "PLANS/architecture/seams/SEAM-07-s3-api.md";
/// SEAM-20 §3.20's machine form: the kind defaults and the `not_found` resource table.
pub const S3_MAPPING: &str = "schemas/errors/s3-mapping.v1.toml";

/// One SEAM-07 §3.23 catalogue row: (S3 code, HTTP status, the backticked tokens of its "SEAM-20 kind" cell).
pub type S3CatalogueRow = (String, i64, Vec<String>);

/// The cells of one Markdown table row, split on unescaped `|` (a `\|` stays inside its cell).
fn md_cells(line: &str) -> Vec<String> {
    let inner = line.trim().trim_start_matches('|').trim_end_matches('|');
    let mut out = vec![];
    let mut cur = String::new();
    let mut escaped = false;
    for ch in inner.chars() {
        if ch == '|' && !escaped {
            out.push(cur.trim().to_owned());
            cur.clear();
        } else {
            cur.push(ch);
        }
        escaped = ch == '\\';
    }
    out.push(cur.trim().to_owned());
    out
}

/// The backticked tokens of a Markdown cell, in order.
fn md_ticks(cell: &str) -> Vec<String> {
    cell.split('`')
        .skip(1)
        .step_by(2)
        .map(str::to_owned)
        .collect()
}

/// A Markdown cell with every parenthesised aside removed (nesting counted; an unbalanced `)` is kept as text).
fn without_parens(cell: &str) -> String {
    let mut depth = 0usize;
    let mut out = String::new();
    for ch in cell.chars() {
        match ch {
            '(' => depth += 1,
            ')' if depth > 0 => depth -= 1,
            _ if depth == 0 => out.push(ch),
            _ => {}
        }
    }
    out
}

/// Reads SEAM-07 §3.23's catalogue table: per row, the one backticked S3 code of cell 1, the integer status of cell 2
/// and the backticked tokens of cell 4. A missing section or header, an empty table, a row without exactly one code, a
/// status that is not a number or a duplicated code is an error, never a shorter catalogue.
pub fn parse_s3_catalogue(doc: &str) -> Result<Vec<S3CatalogueRow>, String> {
    let start = doc
        .find("### 3.23 S3 error catalogue")
        .ok_or("SEAM-07 §3.23: no `### 3.23 S3 error catalogue` section")?;
    let rest = &doc[start..];
    let head = rest
        .find("| S3 code | HTTP | When | SEAM-20 kind |")
        .ok_or("SEAM-07 §3.23: no `| S3 code | HTTP | When | SEAM-20 kind |` header")?;
    let mut out: Vec<S3CatalogueRow> = vec![];
    for line in rest[head..]
        .lines()
        .skip(2)
        .take_while(|l| l.starts_with('|'))
    {
        let cells = md_cells(line);
        let [code_cell, http, _when, kinds, ..] = cells.as_slice() else {
            return Err(format!(
                "SEAM-07 §3.23: a row has fewer than four cells: {line}"
            ));
        };
        let [code] = md_ticks(code_cell)
            .try_into()
            .map_err(|_| format!("SEAM-07 §3.23: a row does not name exactly one code: {line}"))?;
        let status: i64 = http
            .parse()
            .map_err(|_| format!("SEAM-07 §3.23: status `{http}` is not a number: {line}"))?;
        if out.iter().any(|(c, _, _)| *c == code) {
            return Err(format!("SEAM-07 §3.23: `{code}` is listed twice"));
        }
        // a parenthetical in the kind cell is an aside, never a listed kind: the ServiceUnavailable row's
        // "(`overloaded` is `SlowDown`)" names the one kind that row excludes
        out.push((code, status, md_ticks(&without_parens(kinds))));
    }
    if out.is_empty() {
        return Err("SEAM-07 §3.23: the catalogue table has no rows".to_owned());
    }
    Ok(out)
}

/// Every `map::s3::S3Resource`, in declaration order: the keys of `s3-mapping.v1.toml`'s `[not_found]` table.
pub const S3_RESOURCES: [&str; 7] = [
    "Object",
    "Bucket",
    "Upload",
    "Version",
    "ObjectLockConfiguration",
    "ObjectLockSetting",
    "Service",
];
/// The `retry_after` values of `s3-mapping.v1.toml` (`map::s3::RetryAfterRule`).
const S3_RETRY_AFTER: [&str; 3] = ["never", "always", "when_hint_known"];
/// The name prefix of the concealed codes (SEAM-20 §3.9: `ERR_CONCEALED_NOT_FOUND`, `ERR_CONCEALED_DENIED`). They render
/// exactly as their own-scope kind, so no code with this prefix takes an `s3` override, including one added later.
const CONCEALED_PREFIX: &str = "ERR_CONCEALED_";

/// The validated SEAM-20 §3.20 machine form.
#[derive(Debug, Clone, Default)]
struct S3Map {
    /// Kind code → (S3 code, status, `retry_after`); `not_found` maps by resource and is absent.
    defaults: BTreeMap<String, (String, i64, String)>,
    /// (resource, S3 code, status), in [`S3_RESOURCES`] order.
    not_found: Vec<(String, String, i64)>,
}

/// The S3 inputs of the fragment check: the SEAM-07 §3.23 catalogue and the §3.20 kind defaults.
struct S3Inputs<'a> {
    catalogue: &'a [S3CatalogueRow],
    map: &'a S3Map,
}

fn catalogue_status(catalogue: &[S3CatalogueRow], code: &str) -> Option<i64> {
    catalogue
        .iter()
        .find(|(c, _, _)| c == code)
        .map(|(_, h, _)| *h)
}

/// Parses and validates `s3-mapping.v1.toml` (CT-ERR-01): one row per kind, each S3 code a SEAM-07 §3.23 code with the
/// row's status, every status 400-599, and a `[not_found]` table with exactly one row per resource.
fn parse_s3_mapping(
    text: &str,
    kinds: &Kinds,
    catalogue: &[S3CatalogueRow],
    errs: &mut Vec<String>,
) -> S3Map {
    let path = S3_MAPPING;
    let t: toml::Table = match toml::from_str(text) {
        Ok(t) => t,
        Err(e) => {
            errs.push(format!("{path}: not valid TOML: {e}"));
            return S3Map::default();
        }
    };
    unknown_keys(
        &t,
        &[
            "x-nv-stx-seam",
            "x-nv-stx-seam-version",
            "kind",
            "not_found",
        ],
        path,
        errs,
    );
    let (seam, _) = header_keys(&t, path, errs);
    if seam != "SEAM-20" {
        errs.push(format!(
            "{path}: the S3 mapping belongs to SEAM-20, not `{seam}`"
        ));
    }
    let mut map = S3Map::default();
    let mut seen = BTreeSet::new();
    let rows = t
        .get("kind")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    for (i, row) in rows.iter().enumerate() {
        let what = format!("{path}: kind[{i}]");
        let Some(row) = row.as_table() else {
            errs.push(format!("{what}: not a table"));
            continue;
        };
        unknown_keys(row, &["code", "s3", "http", "retry_after"], &what, errs);
        let code = get_str(row, "code", &what, errs);
        let s3 = get_str(row, "s3", &what, errs);
        let http = get_int(row, "http", &what, errs);
        let retry_after = get_str(row, "retry_after", &what, errs);
        if !kinds.has(&code) {
            errs.push(format!("{what}: `{code}` is not a kinds.v1.toml kind"));
        }
        if !seen.insert(code.clone()) {
            errs.push(format!("{what}: kind `{code}` has two rows"));
        }
        if !S3_RETRY_AFTER.contains(&retry_after.as_str()) {
            errs.push(format!(
                "{what}: retry_after `{retry_after}` is not one of {S3_RETRY_AFTER:?}"
            ));
        }
        match (code.as_str(), s3.as_str()) {
            ("not_found", "by_resource") if http == 404 => {}
            ("not_found", _) => errs.push(format!(
                "{what}: not_found maps by resource: s3 = \"by_resource\", http = 404"
            )),
            (_, "by_resource") => errs.push(format!("{what}: only not_found maps by resource")),
            _ => match catalogue_status(catalogue, &s3) {
                None => errs.push(format!(
                    "{what}: `{s3}` is not a SEAM-07 §3.23 catalogue code"
                )),
                Some(h) if h != http => errs.push(format!(
                    "{what}: http = {http}, but SEAM-07 §3.23 gives `{s3}` status {h}"
                )),
                Some(_) => {}
            },
        }
        if !(400..=599).contains(&http) {
            errs.push(format!(
                "{what}: http = {http}; an error renders 400-599 (INV-ERR-01)"
            ));
        }
        if code != "not_found" {
            map.defaults.insert(code, (s3, http, retry_after));
        }
    }
    for k in &kinds.rows {
        if !seen.contains(&k.code) {
            errs.push(format!(
                "{path}: kind `{}` has no row (§3.20 maps every kind)",
                k.code
            ));
        }
    }
    match t.get("not_found").and_then(Value::as_table) {
        None => errs.push(format!("{path}: no [not_found] table")),
        Some(nf) => {
            let what = format!("{path}: [not_found]");
            unknown_keys(nf, &S3_RESOURCES, &what, errs);
            for r in S3_RESOURCES {
                let s3 = get_str(nf, r, &what, errs);
                match catalogue_status(catalogue, &s3) {
                    Some(h) if (400..=599).contains(&h) => {
                        map.not_found.push((r.to_owned(), s3, h));
                    }
                    Some(h) => errs.push(format!(
                        "{what}: {r} = `{s3}` has status {h}; an error renders 400-599 (INV-ERR-01)"
                    )),
                    None => errs.push(format!(
                        "{what}: {r} = `{s3}` is not a SEAM-07 §3.23 catalogue code"
                    )),
                }
            }
        }
    }
    map
}

/// SEAM-20 §3.20 (CT-ERR-01): a fragment's per-code `s3` override is accepted only if it is a SEAM-07 §3.23 catalogue
/// code with status 400-599 whose "SEAM-20 kind" column lists the code's kind, it differs from the kind's default, and
/// the code is not a concealed one (INV-ERR-06). Returns the override's status.
fn check_s3_override(
    name: &str,
    kind: &str,
    s3: &str,
    inputs: &S3Inputs<'_>,
) -> Result<i64, String> {
    // SEAM-20 INV-ERR-06: a not_found code maps by resource like ERR_CONCEALED_NOT_FOUND; a fixed override would
    // render it differently from the concealed refusal for some resource.
    if kind == "not_found" {
        return Err(
            "a not_found code maps by resource (SEAM-20 §3.20) and renders exactly as ERR_CONCEALED_NOT_FOUND \
             (INV-ERR-06), so it takes no s3 override"
                .to_owned(),
        );
    }
    if name.starts_with(CONCEALED_PREFIX) {
        return Err(
            "a concealed code renders exactly as its own-scope kind (SEAM-20 §3.9, INV-ERR-06), so it takes no s3 override"
                .to_owned(),
        );
    }
    let Some((_, http, kinds)) = inputs.catalogue.iter().find(|(c, _, _)| c == s3) else {
        return Err(format!(
            "s3 = \"{s3}\" is not a SEAM-07 §3.23 catalogue code"
        ));
    };
    if !(400..=599).contains(http) {
        return Err(format!(
            "s3 = \"{s3}\" has status {http}; an error renders 400-599 (INV-ERR-01)"
        ));
    }
    if !kinds.iter().any(|k| k == kind) {
        return Err(format!(
            "SEAM-07 §3.23's kind column for `{s3}` does not list this code's kind `{kind}`"
        ));
    }
    if inputs
        .map
        .defaults
        .get(kind)
        .is_some_and(|(d, _, _)| d == s3)
    {
        return Err(format!(
            "s3 = \"{s3}\" is kind `{kind}`'s default; an override is written only where it differs (SEAM-20 §3.20)"
        ));
    }
    Ok(*http)
}

/// Renders `generated/s3_mapping.rs` from the validated §3.20 machine form.
fn render_s3_mapping(m: &S3Map, kinds: &Kinds, source_sha: &str) -> Result<String> {
    let mut b = String::new();
    writeln!(
        b,
        "//! The SEAM-20 §3.20 kind defaults and `not_found` resource table, generated from `{S3_MAPPING}`."
    )?;
    writeln!(b)?;
    writeln!(b, "use crate::generated::kinds::ErrorKind;")?;
    writeln!(b, "use crate::map::s3::{{RetryAfterRule, S3Resource}};")?;
    writeln!(b)?;
    writeln!(
        b,
        "/// The default S3 code, status and `Retry-After` rule of a kind; `None` for `not_found`, which maps by resource."
    )?;
    writeln!(
        b,
        "pub(crate) const fn kind_default(kind: ErrorKind) -> Option<(&'static str, u16, RetryAfterRule)> {{"
    )?;
    writeln!(b, "    match kind {{")?;
    for k in &kinds.rows {
        match m.defaults.get(&k.code) {
            Some((s3, http, ra)) => writeln!(
                b,
                "        ErrorKind::{} => Some(({s3:?}, {http}, RetryAfterRule::{})),",
                camel(&k.code),
                camel(ra)
            )?,
            None => writeln!(b, "        ErrorKind::{} => None,", camel(&k.code))?,
        }
    }
    writeln!(b, "    }}")?;
    writeln!(b, "}}")?;
    writeln!(b)?;
    writeln!(
        b,
        "/// The S3 code and status of a `not_found` error by resource."
    )?;
    writeln!(
        b,
        "pub(crate) const fn not_found(resource: S3Resource) -> (&'static str, u16) {{"
    )?;
    writeln!(b, "    match resource {{")?;
    for (r, s3, http) in &m.not_found {
        writeln!(b, "        S3Resource::{r} => ({s3:?}, {http}),")?;
    }
    writeln!(b, "    }}")?;
    writeln!(b, "}}")?;
    let h = header_for(NAME, VERSION, S3_MAPPING, source_sha, &b);
    Ok(wrap(h, b))
}

/// One validated fragment.
#[derive(Debug, Clone)]
struct Fragment {
    path: String,
    sha: String,
    module: String,
    domain: i64,
    codes: Vec<Code>,
    reserved: Vec<i64>,
}

fn camel(snake: &str) -> String {
    snake
        .split('_')
        .map(|w| {
            let mut c = w.chars();
            c.next()
                .map(|f| f.to_ascii_uppercase().to_string() + c.as_str())
                .unwrap_or_default()
        })
        .collect()
}

/// Escapes text for a `///` doc comment (no intra-doc links from `[PROPOSED]`-style tags).
fn doc(text: &str) -> String {
    text.replace('[', "\\[").replace(']', "\\]")
}

fn str_list(v: Option<&Value>, what: &str, errs: &mut Vec<String>) -> Vec<String> {
    match v {
        None => vec![],
        Some(Value::Array(a)) => a
            .iter()
            .filter_map(|x| match x.as_str() {
                Some(s) => Some(s.to_owned()),
                None => {
                    errs.push(format!("{what}: list items must be strings"));
                    None
                }
            })
            .collect(),
        Some(_) => {
            errs.push(format!("{what}: must be a list"));
            vec![]
        }
    }
}

fn get_str(t: &toml::Table, key: &str, what: &str, errs: &mut Vec<String>) -> String {
    match t.get(key).map(Value::as_str) {
        Some(Some(s)) => s.to_owned(),
        Some(None) => {
            errs.push(format!("{what}: `{key}` must be a string"));
            String::new()
        }
        None => {
            errs.push(format!("{what}: `{key}` is required"));
            String::new()
        }
    }
}

fn get_int(t: &toml::Table, key: &str, what: &str, errs: &mut Vec<String>) -> i64 {
    match t.get(key).map(Value::as_integer) {
        Some(Some(i)) => i,
        Some(None) => {
            errs.push(format!("{what}: `{key}` must be an integer"));
            0
        }
        None => {
            errs.push(format!("{what}: `{key}` is required"));
            0
        }
    }
}

fn unknown_keys(t: &toml::Table, allowed: &[&str], what: &str, errs: &mut Vec<String>) {
    for k in t.keys() {
        if !allowed.contains(&k.as_str()) {
            errs.push(format!("{what}: unknown key `{k}`"));
        }
    }
}

fn header_keys(t: &toml::Table, what: &str, errs: &mut Vec<String>) -> (String, String) {
    (
        get_str(t, "x-nv-stx-seam", what, errs),
        get_str(t, "x-nv-stx-seam-version", what, errs),
    )
}

/// Parses and validates `kinds.v1.toml` (CT-ERR-01, kind table half).
pub fn parse_kinds(path: &str, text: &str, errs: &mut Vec<String>) -> Kinds {
    let t: toml::Table = match toml::from_str(text) {
        Ok(t) => t,
        Err(e) => {
            errs.push(format!("{path}: not valid TOML: {e}"));
            return Kinds::default();
        }
    };
    unknown_keys(
        &t,
        &[
            "x-nv-stx-seam",
            "x-nv-stx-seam-version",
            "families",
            "kind",
            "reserved",
        ],
        path,
        errs,
    );
    let (seam, _) = header_keys(&t, path, errs);
    if !seam.is_empty() && seam != "SEAM-20" {
        errs.push(format!("{path}: kinds belong to SEAM-20, not {seam}"));
    }
    let families = str_list(t.get("families"), &format!("{path}: families"), errs);
    if families.is_empty() {
        errs.push(format!("{path}: `families` must list at least one family"));
    }
    let fam_set: BTreeSet<&String> = families.iter().collect();
    if fam_set.len() != families.len() {
        errs.push(format!("{path}: duplicate family"));
    }
    let snake = Regex::new(r"^[a-z][a-z0-9]*(_[a-z0-9]+)*$").ok();
    let mut ranges: Vec<(i64, i64)> = vec![];
    if let Some(r) = t.get("reserved") {
        for (i, row) in r.as_array().into_iter().flatten().enumerate() {
            let what = format!("{path}: reserved[{i}]");
            let Some(row) = row.as_table() else {
                errs.push(format!("{what}: must be a table"));
                continue;
            };
            unknown_keys(row, &["from", "to", "note"], &what, errs);
            let (from, to) = (
                get_int(row, "from", &what, errs),
                get_int(row, "to", &what, errs),
            );
            get_str(row, "note", &what, errs);
            if from < 1 || to < from || to > i64::from(u16::MAX) {
                errs.push(format!("{what}: invalid range {from}..={to}"));
            }
            ranges.push((from, to));
        }
    }
    let mut rows = vec![];
    let mut values = BTreeSet::new();
    let mut codes = BTreeSet::new();
    for (i, row) in t
        .get("kind")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .enumerate()
    {
        let what = format!("{path}: kind[{i}]");
        let Some(row) = row.as_table() else {
            errs.push(format!("{what}: must be a table"));
            continue;
        };
        unknown_keys(
            row,
            &[
                "value",
                "code",
                "family",
                "retry",
                "effect",
                "effect_allowed",
                "title",
            ],
            &what,
            errs,
        );
        let k = Kind {
            value: get_int(row, "value", &what, errs),
            code: get_str(row, "code", &what, errs),
            family: get_str(row, "family", &what, errs),
            retry: get_str(row, "retry", &what, errs),
            effect: get_str(row, "effect", &what, errs),
            effect_allowed: str_list(row.get("effect_allowed"), &what, errs),
            title: get_str(row, "title", &what, errs),
        };
        let what = format!("{path}: kind `{}`", k.code);
        // The §3.21 title rule (SEAM-20 0.10): no exceptions; ASCII, bounded, derived from the code alone.
        if row.contains_key("title") {
            if !k.title.is_ascii() || k.title.len() > MAX_TITLE {
                errs.push(format!(
                    "{what}: title must be ASCII and at most {MAX_TITLE} characters"
                ));
            } else if k.title != sentence_case_title(&k.code) {
                errs.push(format!(
                    "{what}: title {:?} must be the code in sentence case, {:?} (SEAM-20 §3.21)",
                    k.title,
                    sentence_case_title(&k.code)
                ));
            }
        }
        if !(1..=1023).contains(&k.value) {
            errs.push(format!("{what}: value {} outside 1..=1023", k.value));
        }
        if ranges.iter().any(|(a, b)| (*a..=*b).contains(&k.value)) {
            errs.push(format!("{what}: value {} is reserved", k.value));
        }
        if !values.insert(k.value) {
            errs.push(format!("{what}: duplicate value {}", k.value));
        }
        if !codes.insert(k.code.clone()) {
            errs.push(format!("{what}: duplicate code"));
        }
        if !snake.as_ref().is_some_and(|r| r.is_match(&k.code)) {
            errs.push(format!("{what}: code must be snake_case"));
        }
        if !fam_set.contains(&k.family) {
            errs.push(format!("{what}: unknown family `{}`", k.family));
        }
        if !RETRY.contains(&k.retry.as_str()) {
            errs.push(format!("{what}: unknown retry class `{}`", k.retry));
        }
        check_effects(&k.effect, &k.effect_allowed, &what, errs);
        rows.push(k);
    }
    if rows.is_empty() {
        errs.push(format!("{path}: no kinds"));
    }
    rows.sort_by_key(|k| k.value);
    Kinds { families, rows }
}

fn check_effects(effect: &str, allowed: &[String], what: &str, errs: &mut Vec<String>) {
    if !EFFECT.contains(&effect) {
        errs.push(format!("{what}: unknown effect `{effect}`"));
    }
    if effect == "partial" {
        errs.push(format!(
            "{what}: default effect `partial` needs a PartialOutcome (SEAM-20 §3.18); not registrable as a default"
        ));
    }
    let set: BTreeSet<&String> = allowed.iter().collect();
    if set.len() != allowed.len() {
        errs.push(format!("{what}: duplicate effect_allowed entry"));
    }
    for e in allowed {
        if !EFFECT.contains(&e.as_str()) {
            errs.push(format!("{what}: unknown effect `{e}` in effect_allowed"));
        }
        if e == effect {
            errs.push(format!(
                "{what}: effect_allowed repeats the default effect `{e}`"
            ));
        }
    }
}

/// Parses and validates one fragment (CT-ERR-01). `catalogue_code` is the owning seam's code from
/// `seam-catalogue.toml`, used as the independent check of `prefix`.
fn parse_fragment(
    path: &str,
    text: &str,
    kinds: &Kinds,
    catalogue_code: &dyn Fn(&str) -> Option<String>,
    approved: &[ApprovedHttp],
    s3: &S3Inputs<'_>,
    errs: &mut Vec<String>,
) -> Option<Fragment> {
    let t: toml::Table = match toml::from_str(text) {
        Ok(t) => t,
        Err(e) => {
            errs.push(format!("{path}: not valid TOML: {e}"));
            return None;
        }
    };
    t.get("domain")?;
    unknown_keys(
        &t,
        &[
            "x-nv-stx-seam",
            "x-nv-stx-seam-version",
            "domain",
            "prefix",
            "code",
            "reserved",
        ],
        path,
        errs,
    );
    let (seam, _) = header_keys(&t, path, errs);
    let domain = get_int(&t, "domain", path, errs);
    let prefix = get_str(&t, "prefix", path, errs);
    if !(1..=0x7E).contains(&domain) {
        errs.push(format!(
            "{path}: domain {domain:#04x} outside 0x01..=0x7E (0x7F is plugin-local, 0x80+ invalid; §3.4)"
        ));
    }
    let seam_no = seam
        .strip_prefix("SEAM-")
        .and_then(|n| n.parse::<i64>().ok());
    if domain <= 0x6F && seam_no != Some(domain) {
        errs.push(format!(
            "{path}: domain {domain:#04x} is not the seam number of {seam} (§3.4: domain byte = seam number)"
        ));
    }
    match catalogue_code(&seam) {
        Some(c) if c == prefix => {}
        Some(c) => errs.push(format!(
            "{path}: prefix `{prefix}` is not {seam}'s catalogue code `{c}`"
        )),
        None => errs.push(format!("{path}: {seam} is not in seam-catalogue.toml")),
    }
    let module = prefix.to_ascii_lowercase();
    let expect = format!("schemas/errors/{module}.v1.toml");
    if path != expect {
        errs.push(format!(
            "{path}: a {prefix} fragment must be named {expect} (OD-ERR-02 (a))"
        ));
    }
    let mut reserved = vec![];
    for (i, row) in t
        .get("reserved")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .enumerate()
    {
        let what = format!("{path}: reserved[{i}]");
        let Some(row) = row.as_table() else {
            errs.push(format!("{what}: must be a table"));
            continue;
        };
        unknown_keys(row, &["ordinal", "note"], &what, errs);
        let o = get_int(row, "ordinal", &what, errs);
        if get_str(row, "note", &what, errs).is_empty() {
            errs.push(format!("{what}: note must not be empty"));
        }
        if !(1..=65535).contains(&o) {
            errs.push(format!("{what}: ordinal {o} outside 1..=65535"));
        }
        if reserved.contains(&o) {
            errs.push(format!("{what}: ordinal {o} reserved twice"));
        }
        reserved.push(o);
    }
    let name_re = Regex::new(r"^[A-Z][A-Z0-9]{1,3}_[A-Z0-9_]{2,60}$").ok();
    let msgid_re = Regex::new(r"^[a-z0-9]+(\.[a-z0-9_]+)+$").ok();
    let guard_re = Regex::new(r"^[a-z0-9]{2,4}\.[a-z0-9_.]{1,58}$").ok();
    let since_re = Regex::new(r"^[0-9]+\.[0-9]+$").ok();
    let mut codes = vec![];
    let mut names = BTreeSet::new();
    let mut ordinals = BTreeSet::new();
    for (i, row) in t
        .get("code")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .enumerate()
    {
        let what = format!("{path}: code[{i}]");
        let Some(row) = row.as_table() else {
            errs.push(format!("{what}: must be a table"));
            continue;
        };
        unknown_keys(
            row,
            &[
                "name",
                "ordinal",
                "kind",
                "retry",
                "retry_allowed",
                "effect",
                "effect_allowed",
                "message_id",
                "message",
                "params",
                "guards",
                "s3",
                "http",
                "sdk",
                "status",
                "since",
                "source",
            ],
            &what,
            errs,
        );
        let mut c = Code {
            name: get_str(row, "name", &what, errs),
            ordinal: get_int(row, "ordinal", &what, errs),
            kind: get_str(row, "kind", &what, errs),
            retry: get_str(row, "retry", &what, errs),
            retry_allowed: str_list(row.get("retry_allowed"), &what, errs),
            effect: get_str(row, "effect", &what, errs),
            effect_allowed: str_list(row.get("effect_allowed"), &what, errs),
            message_id: get_str(row, "message_id", &what, errs),
            message: get_str(row, "message", &what, errs),
            status: get_str(row, "status", &what, errs),
            source: get_str(row, "source", &what, errs),
            http: 0,
            s3: None,
        };
        if row.get("retry_allowed").is_none() {
            errs.push(format!("{what}: `retry_allowed` is required"));
        }
        let what = format!("{path}: {}", c.name);
        if !name_re.as_ref().is_some_and(|r| r.is_match(&c.name)) {
            errs.push(format!(
                "{what}: name does not match ^[A-Z][A-Z0-9]{{1,3}}_[A-Z0-9_]{{2,60}}$"
            ));
        }
        if !c.name.starts_with(&format!("{prefix}_")) {
            errs.push(format!("{what}: name must start with `{prefix}_`"));
        }
        if !names.insert(c.name.clone()) {
            errs.push(format!("{what}: duplicate name"));
        }
        if !(1..=65535).contains(&c.ordinal) {
            errs.push(format!("{what}: ordinal {} outside 1..=65535", c.ordinal));
        }
        if !ordinals.insert(c.ordinal) {
            errs.push(format!("{what}: duplicate ordinal {}", c.ordinal));
        }
        if reserved.contains(&c.ordinal) {
            errs.push(format!(
                "{what}: ordinal {} is reserved and never reused",
                c.ordinal
            ));
        }
        if !kinds.has(&c.kind) {
            errs.push(format!("{what}: kind `{}` is not in kinds.v1.toml", c.kind));
        }
        if !RETRY.contains(&c.retry.as_str()) {
            errs.push(format!("{what}: unknown retry class `{}`", c.retry));
        }
        let ra: BTreeSet<&String> = c.retry_allowed.iter().collect();
        if ra.len() != c.retry_allowed.len() {
            errs.push(format!("{what}: duplicate retry_allowed entry"));
        }
        for r in &c.retry_allowed {
            if !RETRY.contains(&r.as_str()) {
                errs.push(format!(
                    "{what}: unknown retry class `{r}` in retry_allowed"
                ));
            }
        }
        if !c.retry_allowed.contains(&c.retry) {
            errs.push(format!(
                "{what}: default retry `{}` is not in retry_allowed",
                c.retry
            ));
        }
        check_effects(&c.effect, &c.effect_allowed, &what, errs);
        if !msgid_re.as_ref().is_some_and(|r| r.is_match(&c.message_id)) {
            errs.push(format!(
                "{what}: message_id `{}` is not a dotted lowercase ID",
                c.message_id
            ));
        }
        if c.message.is_empty() || c.message.len() > 512 {
            errs.push(format!("{what}: message must be 1..=512 bytes"));
        }
        let params = str_list(row.get("params"), &what, errs);
        if !params.is_empty() {
            errs.push(format!(
                "{what}: params need schemas/errors/detail-keys.v1.toml (SEAM-20 §3.9), which is not registered yet"
            ));
        }
        if c.message.contains('{') || c.message.contains('}') {
            errs.push(format!(
                "{what}: message placeholders must name a declared param"
            ));
        }
        for g in str_list(row.get("guards"), &what, errs) {
            if !guard_re.as_ref().is_some_and(|r| r.is_match(&g)) {
                errs.push(format!(
                    "{what}: guard `{g}` is not `<seam-code-lower>.<guard>`"
                ));
            }
        }
        // SEAM-20 INV-ERR-06: §3.20 (CT-ERR-01), a per-code S3 override only as a SEAM-07 §3.23 row for the code's kind.
        match row.get("s3") {
            None => {}
            Some(Value::String(s)) if s.is_empty() => {}
            Some(Value::String(s)) => match check_s3_override(&c.name, &c.kind, s, s3) {
                Ok(http) => c.s3 = Some((s.clone(), http)),
                Err(e) => errs.push(format!("{what}: {e}")),
            },
            Some(_) => errs.push(format!("{what}: s3 must be a string")),
        }
        // SEAM-20 OD-ERR-04: §3.21 (CT-ERR-01), a per-code management status only as a row of the approved table, with the row's
        // kind and status; an approved code must declare it, or it would render its kind's status.
        let row_ok = approved.iter().find(|(n, _, _)| *n == c.name);
        match (row.get("http"), row_ok) {
            (None | Some(Value::Integer(0)), None) => {}
            (None | Some(Value::Integer(0)), Some((_, _, s))) => errs.push(format!(
                "{what}: SEAM-20 §3.21 approves http = {s} for this code, so the fragment must declare it"
            )),
            (Some(Value::Integer(h)), Some((_, k, s))) if h == s && *k == c.kind => c.http = *h,
            (Some(v), Some((_, k, s))) => errs.push(format!(
                "{what}: http = {v} with kind `{}` is not SEAM-20 §3.21's approved row (kind `{k}`, http {s})",
                c.kind
            )),
            (Some(_), None) => errs.push(format!(
                "{what}: a per-code http override must be a row of SEAM-20 §3.21's approved table"
            )),
        }
        if row.get("sdk").is_some_and(|v| !v.is_bool()) {
            errs.push(format!("{what}: sdk must be a boolean"));
        }
        if !["active", "retired"].contains(&c.status.as_str()) {
            errs.push(format!("{what}: status must be active or retired"));
        }
        let since = get_str(row, "since", &what, errs);
        if !since_re.as_ref().is_some_and(|r| r.is_match(&since)) {
            errs.push(format!("{what}: since `{since}` is not a document version"));
        }
        if c.source.is_empty() {
            errs.push(format!("{what}: source must cite [ARCH] or say [PROPOSED]"));
        }
        codes.push(c);
    }
    if codes.is_empty() {
        errs.push(format!("{path}: no codes"));
    }
    codes.sort_by_key(|c| c.ordinal);
    Some(Fragment {
        path: path.to_owned(),
        sha: sha256_hex(text.as_bytes()),
        module,
        domain,
        codes,
        reserved,
    })
}

fn variant_list(names: &[String]) -> String {
    names
        .iter()
        .map(|n| format!("{}::{}", "RetryClass", camel(n)))
        .collect::<Vec<_>>()
        .join(", ")
}

fn effect_list(names: &[String]) -> String {
    names
        .iter()
        .map(|n| format!("Effect::{}", camel(n)))
        .collect::<Vec<_>>()
        .join(", ")
}

fn wrap(header: String, body: String) -> String {
    format!("{header}\n{body}")
}

/// Renders `generated/kinds.rs`.
fn render_kinds(k: &Kinds, source_rel: &str, source_sha: &str) -> Result<String> {
    let mut b = String::new();
    writeln!(
        b,
        "//! `ErrorKind` and `ErrorFamily` (SEAM-20 §3.3), generated from `{source_rel}`."
    )?;
    writeln!(b)?;
    writeln!(b, "use crate::effect::Effect;")?;
    writeln!(b, "use crate::retry::RetryClass;")?;
    writeln!(b)?;
    writeln!(b, "/// Family of an [`ErrorKind`] (SEAM-20 §3.3).")?;
    writeln!(b, "#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]")?;
    writeln!(b, "pub enum ErrorFamily {{")?;
    for f in &k.families {
        writeln!(b, "    /// `{f}`")?;
        writeln!(b, "    {},", camel(f))?;
    }
    writeln!(b, "}}")?;
    writeln!(b)?;
    writeln!(b, "impl ErrorFamily {{")?;
    writeln!(b, "    /// Stable snake-case name.")?;
    writeln!(b, "    pub const fn name(self) -> &'static str {{")?;
    writeln!(b, "        match self {{")?;
    for f in &k.families {
        writeln!(b, "            Self::{} => {f:?},", camel(f))?;
    }
    writeln!(b, "        }}")?;
    writeln!(b, "    }}")?;
    writeln!(b, "}}")?;
    writeln!(b)?;
    writeln!(
        b,
        "/// The closed error class vocabulary (SEAM-20 §3.3). The wire value is the discriminant; `0` and"
    )?;
    writeln!(
        b,
        "/// unknown values decode to `None` ([`ErrorKind::from_wire`]). Non-exhaustive towards later minor versions."
    )?;
    writeln!(b, "#[repr(u16)]")?;
    writeln!(b, "#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]")?;
    writeln!(b, "#[non_exhaustive]")?;
    writeln!(b, "pub enum ErrorKind {{")?;
    for r in &k.rows {
        writeln!(b, "    /// `{}` ({} family)", r.code, r.family)?;
        writeln!(b, "    {} = {},", camel(&r.code), r.value)?;
    }
    writeln!(b, "}}")?;
    writeln!(b)?;
    writeln!(b, "impl ErrorKind {{")?;
    writeln!(b, "    /// Every kind, in wire order.")?;
    writeln!(b, "    pub const ALL: [ErrorKind; {}] = [", k.rows.len())?;
    for r in &k.rows {
        writeln!(b, "        Self::{},", camel(&r.code))?;
    }
    writeln!(b, "    ];")?;
    writeln!(b)?;
    writeln!(
        b,
        "    /// Stable public management `code` (SEAM-20 §3.21), for example `provider_unavailable`."
    )?;
    writeln!(b, "    pub const fn public_code(self) -> &'static str {{")?;
    writeln!(b, "        match self {{")?;
    for r in &k.rows {
        writeln!(b, "            Self::{} => {:?},", camel(&r.code), r.code)?;
    }
    writeln!(b, "        }}")?;
    writeln!(b, "    }}")?;
    writeln!(b)?;
    writeln!(b, "    /// The kind's family.")?;
    writeln!(b, "    pub const fn family(self) -> ErrorFamily {{")?;
    writeln!(b, "        match self {{")?;
    for r in &k.rows {
        writeln!(
            b,
            "            Self::{} => ErrorFamily::{},",
            camel(&r.code),
            camel(&r.family)
        )?;
    }
    writeln!(b, "        }}")?;
    writeln!(b, "    }}")?;
    writeln!(b)?;
    writeln!(
        b,
        "    /// Problem document `title` (SEAM-20 §3.21 \"Problem title per kind\"): the code in sentence case."
    )?;
    writeln!(b, "    pub const fn title(self) -> &'static str {{")?;
    writeln!(b, "        match self {{")?;
    for r in &k.rows {
        writeln!(b, "            Self::{} => {:?},", camel(&r.code), r.title)?;
    }
    writeln!(b, "        }}")?;
    writeln!(b, "    }}")?;
    writeln!(b)?;
    writeln!(b, "    /// Default retry class of the kind (§3.3).")?;
    writeln!(b, "    pub const fn default_retry(self) -> RetryClass {{")?;
    writeln!(b, "        match self {{")?;
    for r in &k.rows {
        writeln!(
            b,
            "            Self::{} => RetryClass::{},",
            camel(&r.code),
            camel(&r.retry)
        )?;
    }
    writeln!(b, "        }}")?;
    writeln!(b, "    }}")?;
    writeln!(b)?;
    writeln!(b, "    /// Default effect of the kind (§3.3).")?;
    writeln!(b, "    pub const fn default_effect(self) -> Effect {{")?;
    writeln!(b, "        match self {{")?;
    for r in &k.rows {
        writeln!(
            b,
            "            Self::{} => Effect::{},",
            camel(&r.code),
            camel(&r.effect)
        )?;
    }
    writeln!(b, "        }}")?;
    writeln!(b, "    }}")?;
    writeln!(b)?;
    writeln!(
        b,
        "    /// Further effects the kind's §3.3 row names besides the default."
    )?;
    writeln!(
        b,
        "    pub const fn effect_allowed(self) -> &'static [Effect] {{"
    )?;
    writeln!(b, "        match self {{")?;
    for r in &k.rows {
        writeln!(
            b,
            "            Self::{} => &[{}],",
            camel(&r.code),
            effect_list(&r.effect_allowed)
        )?;
    }
    writeln!(b, "        }}")?;
    writeln!(b, "    }}")?;
    writeln!(b)?;
    writeln!(
        b,
        "    /// Decodes a wire value; `0`, reserved and unknown values give `None`."
    )?;
    writeln!(b, "    pub const fn from_wire(v: u16) -> Option<Self> {{")?;
    writeln!(b, "        match v {{")?;
    for r in &k.rows {
        writeln!(
            b,
            "            {} => Some(Self::{}),",
            r.value,
            camel(&r.code)
        )?;
    }
    writeln!(b, "            _ => None,")?;
    writeln!(b, "        }}")?;
    writeln!(b, "    }}")?;
    writeln!(b)?;
    writeln!(b, "    /// Wire value (never 0).")?;
    writeln!(b, "    pub const fn to_wire(self) -> u16 {{")?;
    writeln!(b, "        self as u16")?;
    writeln!(b, "    }}")?;
    writeln!(b, "}}")?;
    let h = header_for(NAME, VERSION, source_rel, source_sha, &b);
    Ok(wrap(h, b))
}

/// Renders `generated/<code>.rs` for one fragment.
fn render_fragment(fr: &Fragment) -> Result<String> {
    let mut b = String::new();
    writeln!(
        b,
        "//! Registered codes of domain {:#04x}, generated from `{}` (SEAM-20 §3.4).",
        fr.domain, fr.path
    )?;
    writeln!(b)?;
    writeln!(b, "use crate::code::ErrorCode;")?;
    writeln!(b, "use crate::effect::Effect;")?;
    writeln!(b, "use crate::generated::kinds::ErrorKind;")?;
    writeln!(b, "use crate::registry::{{CodeEntry, CodeStatus}};")?;
    writeln!(b, "use crate::retry::RetryClass;")?;
    writeln!(b)?;
    writeln!(b, "/// Domain byte of this fragment.")?;
    writeln!(b, "pub const DOMAIN: u8 = {:#04x};", fr.domain)?;
    writeln!(b)?;
    writeln!(
        b,
        "/// Ordinals reserved in this domain: never raised and never reused."
    )?;
    writeln!(
        b,
        "pub const RESERVED: &[u16] = &[{}];",
        fr.reserved
            .iter()
            .map(i64::to_string)
            .collect::<Vec<_>>()
            .join(", ")
    )?;
    for c in fr.codes.iter().filter(|c| c.status == "active") {
        writeln!(b)?;
        writeln!(b, "/// {} Kind `{}`.", doc(&c.message), c.kind)?;
        writeln!(b, "///")?;
        writeln!(b, "/// Source: {}", doc(&c.source))?;
        writeln!(
            b,
            "pub const {}: ErrorCode = ErrorCode::registered(DOMAIN, {});",
            c.name, c.ordinal
        )?;
    }
    writeln!(b)?;
    writeln!(
        b,
        "/// Registry entries of this domain, sorted by ordinal (active and retired)."
    )?;
    writeln!(
        b,
        "pub(crate) static ENTRIES: [CodeEntry; {}] = [",
        fr.codes.len()
    )?;
    for c in &fr.codes {
        let code = if c.status == "active" {
            c.name.clone()
        } else {
            format!("ErrorCode::registered(DOMAIN, {})", c.ordinal)
        };
        writeln!(b, "    CodeEntry::new(")?;
        writeln!(b, "        {code},")?;
        writeln!(b, "        {:?},", c.name)?;
        writeln!(b, "        ErrorKind::{},", camel(&c.kind))?;
        writeln!(b, "        RetryClass::{},", camel(&c.retry))?;
        writeln!(b, "        &[{}],", variant_list(&c.retry_allowed))?;
        writeln!(b, "        Effect::{},", camel(&c.effect))?;
        writeln!(b, "        &[{}],", effect_list(&c.effect_allowed))?;
        writeln!(b, "        {:?},", c.message_id)?;
        writeln!(b, "        {:?},", c.message)?;
        writeln!(b, "        CodeStatus::{},", camel(&c.status))?;
        // SEAM-20 OD-ERR-04: §3.21, only an approved row reaches `with_http` (parse_fragment), and only a checked §3.20
        // override reaches `with_s3`; an entry with neither is unchanged.
        let mut tail = vec![];
        if c.http != 0 {
            tail.push(format!(".with_http({})", c.http));
        }
        if let Some((s3, http)) = &c.s3 {
            tail.push(format!(".with_s3({s3:?}, {http})"));
        }
        if tail.is_empty() {
            writeln!(b, "    ),")?;
        } else {
            writeln!(b, "    )")?;
            writeln!(b, "    {},", tail.join("\n    "))?;
        }
    }
    writeln!(b, "];")?;
    let h = header_for(NAME, VERSION, &fr.path, &fr.sha, &b);
    Ok(wrap(h, b))
}

/// Checks that the hand-written wiring module declares every generated module and lists its entries.
fn check_wiring(wiring: &str, modules: &[String], errs: &mut Vec<String>) {
    for m in ["kinds", "s3_mapping"] {
        if !wiring.contains(&format!("mod {m};")) {
            errs.push(format!("{WIRING}: does not declare `mod {m};`"));
        }
    }
    for m in modules {
        if !wiring.contains(&format!("mod {m};")) || !wiring.contains(&format!("{m}::ENTRIES")) {
            errs.push(format!(
                "{WIRING}: fragment schemas/errors/{m}.v1.toml is not wired (`mod {m};` and `{m}::ENTRIES` in DOMAINS)"
            ));
        }
    }
}

/// Validates `kinds` plus fragments given as `(path, text)` and renders every output as `(path, text)`.
/// `wiring` is the text of [`WIRING`], `s3_mapping` the text of [`S3_MAPPING`] and `s3_catalogue` SEAM-07 §3.23
/// ([`parse_s3_catalogue`]). Errors carry every lint finding.
pub fn generate_from(
    kinds_text: &str,
    fragments: &[(String, String)],
    wiring: &str,
    catalogue_code: &dyn Fn(&str) -> Option<String>,
    approved: &[ApprovedHttp],
    s3_mapping: &str,
    s3_catalogue: &[S3CatalogueRow],
) -> Result<Vec<(String, String)>> {
    let mut errs = vec![];
    let kinds = parse_kinds(KINDS, kinds_text, &mut errs);
    let s3_map = parse_s3_mapping(s3_mapping, &kinds, s3_catalogue, &mut errs);
    let s3 = S3Inputs {
        catalogue: s3_catalogue,
        map: &s3_map,
    };
    let mut frags = vec![];
    let mut domains = BTreeMap::new();
    for (p, t) in fragments {
        if let Some(f) = parse_fragment(p, t, &kinds, catalogue_code, approved, &s3, &mut errs) {
            if let Some(prev) = domains.insert(f.domain, p.clone()) {
                errs.push(format!(
                    "{p}: domain {:#04x} already used by {prev}",
                    f.domain
                ));
            }
            frags.push(f);
        }
    }
    let modules: Vec<String> = frags.iter().map(|f| f.module.clone()).collect();
    check_wiring(wiring, &modules, &mut errs);
    if !errs.is_empty() {
        bail!("CT-ERR-01: {}", errs.join("\n  "));
    }
    let mut out = vec![(
        format!("{OUT_DIR}/kinds.rs"),
        render_kinds(&kinds, KINDS, &sha256_hex(kinds_text.as_bytes()))?,
    )];
    for f in &frags {
        out.push((format!("{OUT_DIR}/{}.rs", f.module), render_fragment(f)?));
    }
    out.push((
        format!("{OUT_DIR}/s3_mapping.rs"),
        render_s3_mapping(&s3_map, &kinds, &sha256_hex(s3_mapping.as_bytes()))?,
    ));
    Ok(out)
}

/// Whether `schemas/errors/<name>` is a registry fragment (`Ok(true)`), a side file such as a status mapping
/// (`Ok(false)`), or a fragment named after a seam code that forgot `domain` (`Err`: it would otherwise be
/// skipped silently, leaving its codes unregistered, INV-ERR-02).
pub fn classify(name: &str, text: &str, seam_codes: &[String]) -> Result<bool, String> {
    let Ok(t) = toml::from_str::<toml::Table>(text) else {
        return Ok(true); // invalid TOML: let the fragment parser report it
    };
    if t.contains_key("domain") {
        return Ok(true);
    }
    let stem = name.strip_suffix(".v1.toml").unwrap_or(name);
    if seam_codes.iter().any(|c| c.to_ascii_lowercase() == stem) {
        return Err(format!(
            "CT-ERR-01: schemas/errors/{name}: a registry fragment must declare `domain` and `prefix` (SEAM-20 §3.4)"
        ));
    }
    Ok(false)
}

/// Reads the inputs from the workspace and renders every output (paths relative to `root`).
pub fn generate(root: &Path) -> Result<Vec<(String, String)>> {
    let dir = root.join("schemas/errors");
    let names: Vec<String> = std::fs::read_dir(&dir)?
        .filter_map(|e| e.ok())
        .filter(|e| e.path().is_file())
        .filter_map(|e| e.file_name().to_str().map(str::to_owned))
        .collect();
    generate_with(&|p: &str| read(&root.join(p)), &names)
}

/// [`generate`] over any view of the tree: `read` maps a repository path to its text and `names` lists
/// `schemas/errors/` (SEAM-01 0.57: seam-stamp regenerates on its in-memory stamped view, plan-check M2).
pub fn generate_with(
    read: &dyn Fn(&str) -> Result<String>,
    names: &[String],
) -> Result<Vec<(String, String)>> {
    let cat = Catalogue::parse(&read(crate::seam_stamp::CATALOGUE)?)?;
    let kinds_text = read(KINDS)?;
    let mut fragments = vec![];
    let mut names: Vec<String> = names
        .iter()
        .filter(|n| n.ends_with(".v1.toml") && *n != "kinds.v1.toml")
        .cloned()
        .collect();
    names.sort();
    let codes: Vec<String> = cat.seam.iter().map(|s| s.code.clone()).collect();
    for n in names {
        let rel = format!("schemas/errors/{n}");
        let text = read(&rel)?;
        // Only registry fragments carry `domain`; side files (status mappings) are skipped.
        match classify(&n, &text, &codes) {
            Ok(true) => fragments.push((rel, text)),
            Ok(false) => {}
            Err(e) => bail!(e),
        }
    }
    let wiring = read(WIRING).unwrap_or_default();
    let approved =
        parse_approved_http(&read(SEAM20_DOC)?).map_err(|e| anyhow::anyhow!("CT-ERR-01: {e}"))?;
    let s3_catalogue =
        parse_s3_catalogue(&read(SEAM07_DOC)?).map_err(|e| anyhow::anyhow!("CT-ERR-01: {e}"))?;
    generate_from(
        &kinds_text,
        &fragments,
        &wiring,
        &|seam| cat.get(seam).map(|e| e.code.clone()),
        &approved,
        &read(S3_MAPPING)?,
        &s3_catalogue,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    const KINDS_OK: &str = r#"x-nv-stx-seam = "SEAM-20"
x-nv-stx-seam-version = "0.2"
families = ["internal", "lifecycle"]
kind = [
  { value = 1, code = "internal", family = "internal", retry = "no", effect = "none", effect_allowed = [], title = "Internal" },
  { value = 2, code = "outcome_unknown", family = "lifecycle", retry = "reconcile", effect = "unknown", title = "Outcome unknown" },
]
reserved = [{ from = 45, to = 511, note = "later" }]
"#;

    const FRAG_OK: &str = r#"x-nv-stx-seam = "SEAM-20"
x-nv-stx-seam-version = "0.2"
domain = 0x14
prefix = "ERR"

[[code]]
name = "ERR_INTERNAL"
ordinal = 1
kind = "internal"
retry = "no"
retry_allowed = ["no"]
effect = "none"
message_id = "err.internal"
message = "Internal error."
status = "active"
since = "0.1"
source = "[PROPOSED]"

[[code]]
name = "ERR_OUTCOME_UNKNOWN"
ordinal = 3
kind = "outcome_unknown"
retry = "reconcile"
retry_allowed = ["reconcile"]
effect = "unknown"
message_id = "err.outcome_unknown"
message = "Unknown."
status = "active"
since = "0.1"
source = "(MVP §9 L597)"

[[reserved]]
ordinal = 2
note = "never used"
"#;

    const WIRING_OK: &str =
        "mod kinds;\nmod err;\nmod s3_mapping;\nstatic DOMAINS = &[&err::ENTRIES];\n";

    const MAP_OK: &str = r#"x-nv-stx-seam = "SEAM-20"
x-nv-stx-seam-version = "0.2"

[[kind]]
code = "internal"
s3 = "InternalError"
http = 500
retry_after = "never"

[[kind]]
code = "outcome_unknown"
s3 = "InternalError"
http = 500
retry_after = "never"

[not_found]
Object = "NoSuchKey"
Bucket = "NoSuchBucket"
Upload = "NoSuchKey"
Version = "NoSuchKey"
ObjectLockConfiguration = "NoSuchKey"
ObjectLockSetting = "NoSuchKey"
Service = "InternalError"
"#;

    /// A small SEAM-07 §3.23 stand-in: `TestOverride` lists kind `internal`, `SlowDown` does not, `NotModified` is
    /// a 304.
    fn s3_cat() -> Vec<S3CatalogueRow> {
        let row = |c: &str, h: i64, k: &[&str]| -> S3CatalogueRow {
            (c.to_owned(), h, k.iter().map(|s| (*s).to_owned()).collect())
        };
        vec![
            row("InternalError", 500, &["internal", "outcome_unknown"]),
            row("TestOverride", 503, &["internal"]),
            row("SlowDown", 503, &["overloaded"]),
            row("NotModified", 304, &["internal"]),
            row("NoSuchKey", 404, &["not_found"]),
            row("NoSuchBucket", 404, &["not_found"]),
        ]
    }

    fn cat(seam: &str) -> Option<String> {
        match seam {
            "SEAM-20" => Some("ERR".into()),
            "SEAM-03" => Some("MD".into()),
            _ => None,
        }
    }

    fn run(kinds: &str, frag: &str, wiring: &str) -> Result<Vec<(String, String)>> {
        run_approved(kinds, frag, wiring, &[])
    }

    fn run_approved(
        kinds: &str,
        frag: &str,
        wiring: &str,
        approved: &[ApprovedHttp],
    ) -> Result<Vec<(String, String)>> {
        run_s3(kinds, frag, wiring, approved, MAP_OK)
    }

    fn run_s3(
        kinds: &str,
        frag: &str,
        wiring: &str,
        approved: &[ApprovedHttp],
        map: &str,
    ) -> Result<Vec<(String, String)>> {
        generate_from(
            kinds,
            &[("schemas/errors/err.v1.toml".to_owned(), frag.to_owned())],
            wiring,
            &cat,
            approved,
            map,
            &s3_cat(),
        )
    }

    /// FRAG_OK with `line` added to ERR_INTERNAL (the first code).
    fn with_line(line: &str) -> String {
        FRAG_OK.replacen(
            "status = \"active\"\nsince = \"0.1\"\nsource = \"[PROPOSED]\"",
            &format!("status = \"active\"\nsince = \"0.1\"\nsource = \"[PROPOSED]\"\n{line}"),
            1,
        )
    }

    /// SEAM-20 §3.20 (CT-ERR-01), the per-code `s3` override, both halves. PRESERVE: a §3.23 code whose kind column
    /// lists the code's kind is emitted as `.with_s3(code, status)` with the catalogue's status, after any
    /// `.with_http`, and the other entry is unchanged. DENY: a code outside the catalogue, a kind the column does not
    /// list, a status below 400, the kind's own default, an override on a concealed code and a non-string value.
    #[test]
    fn ct_err_01_s3_override_only_from_the_catalogue() {
        let out = run(KINDS_OK, &with_line("s3 = \"TestOverride\""), WIRING_OK).unwrap();
        let err_rs = &out.iter().find(|(p, _)| p.ends_with("/err.rs")).unwrap().1;
        assert_eq!(err_rs.matches(".with_s3(").count(), 1, "{err_rs}");
        assert!(
            err_rs.contains("    )\n    .with_s3(\"TestOverride\", 503),\n"),
            "{err_rs}"
        );
        let approved = vec![("ERR_INTERNAL".to_owned(), "internal".to_owned(), 503)];
        let both = run_approved(
            KINDS_OK,
            &with_line("http = 503\ns3 = \"TestOverride\""),
            WIRING_OK,
            &approved,
        )
        .unwrap();
        let err_rs = &both.iter().find(|(p, _)| p.ends_with("/err.rs")).unwrap().1;
        assert!(
            err_rs.contains("    )\n    .with_http(503)\n    .with_s3(\"TestOverride\", 503),\n"),
            "{err_rs}"
        );
        let plain = run(KINDS_OK, FRAG_OK, WIRING_OK).unwrap();
        assert!(!plain.iter().any(|(_, t)| t.contains(".with_s3(")));
        assert!(
            run(KINDS_OK, &with_line("s3 = \"\""), WIRING_OK).is_ok(),
            "an empty s3 is no override"
        );
        for (line, needle) in [
            ("s3 = \"NoSuchThing\"", "not a SEAM-07 §3.23 catalogue code"),
            (
                "s3 = \"SlowDown\"",
                "does not list this code's kind `internal`",
            ),
            ("s3 = \"NotModified\"", "has status 304"),
            ("s3 = \"InternalError\"", "is kind `internal`'s default"),
            ("s3 = 503", "s3 must be a string"),
        ] {
            let e = run(KINDS_OK, &with_line(line), WIRING_OK).expect_err(needle);
            assert!(e.to_string().contains(needle), "{needle} not in: {e}");
        }
        let concealed =
            with_line("s3 = \"TestOverride\"").replace("ERR_INTERNAL", "ERR_CONCEALED_DENIED");
        let e = run(KINDS_OK, &concealed, WIRING_OK).expect_err("concealed");
        assert!(e.to_string().contains("concealed code"), "{e}");
        assert!(
            run(
                KINDS_OK,
                &FRAG_OK.replace("ERR_INTERNAL", "ERR_CONCEALED_DENIED"),
                WIRING_OK
            )
            .is_ok()
        );
        // INV-ERR-06: a not_found code takes no override, even a catalogue code whose column lists not_found;
        // PRESERVE: the same check accepts a listed override on another kind.
        let (cat, map) = (s3_cat(), S3Map::default());
        let inputs = S3Inputs {
            catalogue: &cat,
            map: &map,
        };
        // a concealed code added later is covered by its prefix, not by a list
        let e = check_s3_override("ERR_CONCEALED_LATER", "internal", "TestOverride", &inputs)
            .unwrap_err();
        assert!(e.contains("concealed code"), "{e}");
        let e = check_s3_override("ERR_X", "not_found", "NoSuchKey", &inputs).unwrap_err();
        assert!(e.contains("maps by resource"), "{e}");
        assert_eq!(
            check_s3_override("ERR_X", "internal", "TestOverride", &inputs),
            Ok(503)
        );
    }

    /// SEAM-20 §3.20 (CT-ERR-01), `s3-mapping.v1.toml`, both halves. PRESERVE: MAP_OK renders one arm per kind and
    /// one per resource. DENY: a missing kind row, a status that differs from the catalogue, a code outside it, a
    /// status below 400, an unknown `retry_after`, a missing or unknown resource and a misplaced `by_resource`.
    #[test]
    fn ct_err_01_s3_mapping_rules() {
        let out = run(KINDS_OK, FRAG_OK, WIRING_OK).unwrap();
        let m = &out
            .iter()
            .find(|(p, _)| p.ends_with("/s3_mapping.rs"))
            .unwrap()
            .1;
        assert!(m.starts_with(
            "// @generated by errors-registry 1; source: schemas/errors/s3-mapping.v1.toml sha256:"
        ));
        assert!(m.contains(
            "        ErrorKind::Internal => Some((\"InternalError\", 500, RetryAfterRule::Never)),\n"
        ));
        assert!(m.contains("        S3Resource::Service => (\"InternalError\", 500),\n"));
        // one match arm per resource (the `use` line names the type without `::`)
        assert_eq!(m.matches("S3Resource::").count(), S3_RESOURCES.len());
        let second = "\n[[kind]]\ncode = \"outcome_unknown\"\ns3 = \"InternalError\"\nhttp = 500\nretry_after = \"never\"\n";
        for (map, needle) in [
            (
                MAP_OK.replace(second, ""),
                "kind `outcome_unknown` has no row",
            ),
            (
                MAP_OK.replacen("http = 500", "http = 503", 1),
                "SEAM-07 §3.23 gives `InternalError` status 500",
            ),
            (
                MAP_OK.replacen("s3 = \"InternalError\"", "s3 = \"Nope\"", 1),
                "`Nope` is not a SEAM-07 §3.23 catalogue code",
            ),
            (
                MAP_OK.replacen(
                    "s3 = \"InternalError\"\nhttp = 500",
                    "s3 = \"NotModified\"\nhttp = 304",
                    1,
                ),
                "an error renders 400-599",
            ),
            (
                MAP_OK.replacen("retry_after = \"never\"", "retry_after = \"sometimes\"", 1),
                "retry_after `sometimes`",
            ),
            (
                MAP_OK.replace("Service = \"InternalError\"\n", ""),
                "[not_found]: `Service` is required",
            ),
            (
                MAP_OK.replace("Service = ", "Galaxy = \"NoSuchKey\"\nService = "),
                "unknown key `Galaxy`",
            ),
            (
                MAP_OK.replacen("s3 = \"InternalError\"", "s3 = \"by_resource\"", 1),
                "only not_found maps by resource",
            ),
            (
                MAP_OK.replace("[not_found]", "[elsewhere]"),
                "no [not_found] table",
            ),
            (
                MAP_OK.replace(
                    "[not_found]",
                    "[[kind]]\ncode = \"internal\"\ns3 = \"InternalError\"\nhttp = 500\nretry_after = \"never\"\n\n[not_found]",
                ),
                "kind `internal` has two rows",
            ),
            (
                MAP_OK.replace(
                    "[not_found]",
                    "[[kind]]\ncode = \"not_found\"\ns3 = \"by_resource\"\nhttp = 500\nretry_after = \"never\"\n\n[not_found]",
                ),
                "not_found maps by resource: s3 = \"by_resource\", http = 404",
            ),
        ] {
            let e = run_s3(KINDS_OK, FRAG_OK, WIRING_OK, &[], &map).expect_err(needle);
            assert!(e.to_string().contains(needle), "{needle} not in: {e}");
        }
        let e =
            run(KINDS_OK, FRAG_OK, "mod kinds;\nmod err;\nerr::ENTRIES\n").expect_err("unwired");
        assert!(e.to_string().contains("`mod s3_mapping;`"), "{e}");
    }

    /// The §3.23 reader, both halves: escaped pipes stay in their cell, a `(HTTP 421)` suffix is ignored, and a
    /// missing section, header or status, an empty table and a duplicate are errors.
    #[test]
    fn ct_err_01_reads_the_s3_catalogue() {
        let doc = "### 3.23 S3 error catalogue\n\ntext\n\n| S3 code | HTTP | When | SEAM-20 kind | Guidance |\n|---|---|---|---|---|\n| `A` | 403 | x | `unauthenticated` \\| `payload_invalid` (y) | z |\n| `B` (HTTP 421) | 421 | x | `misdirected` | z |\n\nAfter.\n";
        let rows = parse_s3_catalogue(doc).unwrap();
        assert_eq!(
            rows,
            vec![
                (
                    "A".to_owned(),
                    403,
                    vec!["unauthenticated".to_owned(), "payload_invalid".to_owned()]
                ),
                ("B".to_owned(), 421, vec!["misdirected".to_owned()]),
            ]
        );
        assert!(parse_s3_catalogue("no section").is_err());
        assert!(parse_s3_catalogue(&doc.replace("| S3 code |", "| Code |")).is_err());
        assert!(parse_s3_catalogue(&doc.replace("| 403 |", "| n/a |")).is_err());
        assert!(parse_s3_catalogue(&doc.replace("`B` (HTTP 421)", "`A`")).is_err());
        assert!(parse_s3_catalogue(&doc.replace("`B` (HTTP 421)", "B")).is_err());
        // a backticked kind inside a parenthetical is an aside, never a listed kind (SEAM-07's ServiceUnavailable row)
        let aside = doc.replace(
            "`misdirected` |",
            "`misdirected` (`overloaded` is `SlowDown`) |",
        );
        assert_eq!(
            parse_s3_catalogue(&aside).unwrap()[1].2,
            vec!["misdirected".to_owned()]
        );
    }

    /// The real SEAM-07 document: the catalogue reader finds the codes C2a's overrides rely on, with their statuses.
    #[test]
    fn ct_err_01_the_seam07_catalogue_reads() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let rows = parse_s3_catalogue(&read(&root.join(SEAM07_DOC)).unwrap()).unwrap();
        let get = |c: &str| rows.iter().find(|(n, _, _)| n == c).cloned().unwrap();
        assert!(rows.len() >= 50, "{}", rows.len());
        let (_, h, k) = get("SignatureDoesNotMatch");
        assert_eq!(h, 403);
        assert!(
            k.contains(&"unauthenticated".to_owned()) && k.contains(&"payload_invalid".to_owned())
        );
        assert_eq!(get("MisdirectedRequest").1, 421);
        assert_eq!(get("MissingContentLength").1, 411);
        assert_eq!(get("NotModified").1, 304);
        // DENY (nv-stx L1): ServiceUnavailable lists the availability kinds, never `overloaded` (that is SlowDown),
        // so the generator refuses s3 = "ServiceUnavailable" on an overloaded code
        let (_, _, k) = get("ServiceUnavailable");
        assert!(k.contains(&"not_ready".to_owned()), "{k:?}");
        assert!(!k.contains(&"overloaded".to_owned()), "{k:?}");
        let map = S3Map::default();
        let inputs = S3Inputs {
            catalogue: &rows,
            map: &map,
        };
        let e =
            check_s3_override("X_SLOW", "overloaded", "ServiceUnavailable", &inputs).unwrap_err();
        assert!(
            e.contains("does not list this code's kind `overloaded`"),
            "{e}"
        );
    }

    /// SEAM-20 §3.21 (CT-ERR-01), both halves. PRESERVE: an approved row's code with the row's kind and status is
    /// accepted and emitted with `.with_http(N)`, and the other entry of the same fragment is emitted unchanged. DENY:
    /// another status, another kind, an approved code without its `http`, and an `http` on a code the table does not
    /// list are each refused.
    #[test]
    fn ct_err_01_http_only_from_the_approved_table() {
        let approved = vec![("ERR_INTERNAL".to_owned(), "internal".to_owned(), 503)];
        let with = |h: &str| {
            FRAG_OK.replacen(
                "status = \"active\"\nsince = \"0.1\"\nsource = \"[PROPOSED]\"",
                &format!("status = \"active\"\nsince = \"0.1\"\nsource = \"[PROPOSED]\"\n{h}"),
                1,
            )
        };
        let out = run_approved(KINDS_OK, &with("http = 503"), WIRING_OK, &approved).unwrap();
        let err_rs = &out.iter().find(|(p, _)| p.ends_with("/err.rs")).unwrap().1;
        assert_eq!(err_rs.matches(".with_http(").count(), 1, "{err_rs}");
        assert!(err_rs.contains("    )\n    .with_http(503),\n"), "{err_rs}");
        let plain = run(KINDS_OK, FRAG_OK, WIRING_OK).unwrap();
        assert!(!plain.iter().any(|(_, t)| t.contains(".with_http(")));
        for (frag, approved, needle) in [
            (
                with("http = 429"),
                approved.clone(),
                "not SEAM-20 §3.21's approved row",
            ),
            (
                with("http = 503"),
                vec![("ERR_INTERNAL".to_owned(), "outcome_unknown".to_owned(), 503)],
                "not SEAM-20 §3.21's approved row",
            ),
            (FRAG_OK.to_owned(), approved.clone(), "must declare it"),
            (with("http = 503"), vec![], "approved table"),
        ] {
            let e = run_approved(KINDS_OK, &frag, WIRING_OK, &approved).expect_err(needle);
            assert!(e.to_string().contains(needle), "{needle} not in: {e}");
        }
    }

    /// The §3.21 table reader: a row may name several codes; a missing table, an empty one or a status that is not an
    /// HTTP error is an error, never "nothing approved".
    #[test]
    fn ct_err_01_reads_the_approved_table() {
        let doc = "x\nApproved per-code `http` overrides [PROPOSED] (y):\n\n| Code | Kind | HTTP | Reason |\n|---|---|---|---|\n| `A_X`, `A_Y` | `overloaded` | 429 | r |\n| `B_Z` | `not_ready` | 400 | r |\n\nAfter.\n";
        assert_eq!(
            parse_approved_http(doc).unwrap(),
            vec![
                ("A_X".to_owned(), "overloaded".to_owned(), 429),
                ("A_Y".to_owned(), "overloaded".to_owned(), 429),
                ("B_Z".to_owned(), "not_ready".to_owned(), 400),
            ]
        );
        assert!(parse_approved_http("no table here").is_err());
        assert!(
            parse_approved_http(
                &doc.replace("| `B_Z` | `not_ready` | 400 | r |\n", "")
                    .replace("| `A_X`, `A_Y` | `overloaded` | 429 | r |\n", "")
            )
            .is_err()
        );
        assert!(parse_approved_http(&doc.replace("429", "200")).is_err());
    }

    /// The real document: SEAM-20 §3.21 approves exactly the seven codes of its table.
    #[test]
    fn ct_err_01_the_seam_document_approves_seven_codes() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let a = parse_approved_http(&read(&root.join(SEAM20_DOC)).unwrap()).unwrap();
        assert_eq!(a.len(), 7, "{a:?}");
    }

    #[test]
    fn ct_err_01_fragment_without_domain_is_not_skipped_silently() {
        let codes = vec!["ERR".to_owned(), "KEY".to_owned()];
        let no_domain = "x-nv-stx-seam = \"SEAM-20\"\nx-nv-stx-seam-version = \"0.2\"\n[[code]]\nname = \"ERR_X\"\n";
        let e = classify("err.v1.toml", no_domain, &codes).expect_err("must not be skipped");
        assert!(e.contains("must declare `domain`"), "{e}");
        // Paired positives: a real fragment is kept; a side file named after no seam code is skipped.
        assert_eq!(classify("err.v1.toml", FRAG_OK, &codes), Ok(true));
        assert_eq!(classify("key-status.v1.toml", "x = 1\n", &codes), Ok(false));
    }

    fn fails_with(frag: &str, needle: &str) {
        let e = run(KINDS_OK, frag, WIRING_OK).expect_err("lint must fail");
        assert!(e.to_string().contains(needle), "{needle} not in: {e}");
    }

    #[test]
    fn ct_err_01_valid_fragment_generates() {
        let out = run(KINDS_OK, FRAG_OK, WIRING_OK).expect("valid input");
        assert_eq!(out.len(), 3);
        assert_eq!(out[2].0, "crates/nv-stx-errors/src/generated/s3_mapping.rs");
        assert_eq!(out[0].0, "crates/nv-stx-errors/src/generated/kinds.rs");
        assert_eq!(out[1].0, "crates/nv-stx-errors/src/generated/err.rs");
        assert!(out[0].1.starts_with(
            "// @generated by errors-registry 1; source: schemas/errors/kinds.v1.toml sha256:"
        ));
        assert!(
            out[1]
                .1
                .contains("pub const ERR_INTERNAL: ErrorCode = ErrorCode::registered(DOMAIN, 1);")
        );
        assert!(out[1].1.contains("pub const RESERVED: &[u16] = &[2];"));
        assert!(out[0].1.contains("2 => Some(Self::OutcomeUnknown),"));
        // Deterministic: same input, same bytes.
        assert_eq!(out, run(KINDS_OK, FRAG_OK, WIRING_OK).expect("valid input"));
    }

    #[test]
    fn ct_err_01_duplicate_ordinal_rejected() {
        fails_with(
            &FRAG_OK.replace("ordinal = 3", "ordinal = 1"),
            "duplicate ordinal 1",
        );
    }

    #[test]
    fn ct_err_01_reserved_ordinal_never_reused() {
        fails_with(
            &FRAG_OK.replace("ordinal = 3", "ordinal = 2"),
            "is reserved and never reused",
        );
    }

    #[test]
    fn ct_err_01_prefix_and_domain_rules() {
        fails_with(
            &FRAG_OK.replace("ERR_OUTCOME_UNKNOWN", "MD_OUTCOME_UNKNOWN"),
            "must start with `ERR_`",
        );
        fails_with(
            &FRAG_OK.replace("domain = 0x14", "domain = 0x03"),
            "not the seam number of SEAM-20",
        );
        fails_with(
            &FRAG_OK.replace("prefix = \"ERR\"", "prefix = \"ERX\""),
            "not SEAM-20's catalogue code `ERR`",
        );
        fails_with(
            &FRAG_OK.replace("domain = 0x14", "domain = 0x7F"),
            "outside 0x01..=0x7E",
        );
        fails_with(
            &FRAG_OK.replace("ERR_INTERNAL", "ERR_internal"),
            "name does not match",
        );
    }

    #[test]
    fn ct_err_01_kind_retry_effect_rules() {
        fails_with(
            &FRAG_OK.replace("kind = \"internal\"", "kind = \"internal_error\""),
            "not in kinds.v1.toml",
        );
        fails_with(
            &FRAG_OK.replace("retry = \"no\"", "retry = \"backoff\""),
            "default retry `backoff` is not in retry_allowed",
        );
        fails_with(
            &FRAG_OK.replace(
                "retry_allowed = [\"no\"]",
                "retry_allowed = [\"no\", \"sometimes\"]",
            ),
            "unknown retry class `sometimes`",
        );
        fails_with(
            &FRAG_OK.replace("effect = \"none\"", "effect = \"partial\""),
            "needs a PartialOutcome",
        );
        fails_with(
            &FRAG_OK.replace(
                "effect = \"none\"",
                "effect = \"none\"\neffect_allowed = [\"none\"]",
            ),
            "repeats the default effect",
        );
    }

    #[test]
    fn ct_err_01_overrides_params_and_keys() {
        fails_with(
            &FRAG_OK.replace(
                "status = \"active\"\nsince = \"0.1\"\nsource = \"[PROPOSED]\"",
                "status = \"active\"\nsince = \"0.1\"\nsource = \"[PROPOSED]\"\nhttp = 418",
            ),
            "http override",
        );
        fails_with(
            &FRAG_OK.replace(
                "message = \"Internal error.\"",
                "message = \"Internal error.\"\nparams = [\"limit\"]",
            ),
            "detail-keys.v1.toml",
        );
        fails_with(
            &FRAG_OK.replace(
                "message = \"Internal error.\"",
                "message = \"Internal {x}.\"",
            ),
            "placeholders",
        );
        fails_with(
            &FRAG_OK.replace(
                "message = \"Internal error.\"",
                "message = \"Internal error.\"\ncolour = 1",
            ),
            "unknown key `colour`",
        );
        fails_with(
            &FRAG_OK.replace(
                "status = \"active\"\nsince = \"0.1\"\nsource = \"[PROPOSED]\"",
                "status = \"gone\"\nsince = \"0.1\"\nsource = \"[PROPOSED]\"",
            ),
            "status must be active or retired",
        );
    }

    #[test]
    fn ct_err_01_kind_table_rules() {
        let e = run(
            &KINDS_OK.replace("value = 2,", "value = 1,"),
            FRAG_OK,
            WIRING_OK,
        )
        .expect_err("dup");
        assert!(e.to_string().contains("duplicate value 1"), "{e}");
        let e = run(
            &KINDS_OK.replace("value = 2,", "value = 45,"),
            FRAG_OK,
            WIRING_OK,
        )
        .expect_err("reserved");
        assert!(e.to_string().contains("value 45 is reserved"), "{e}");
        let e = run(
            &KINDS_OK.replace("family = \"lifecycle\"", "family = \"weather\""),
            FRAG_OK,
            WIRING_OK,
        )
        .expect_err("family");
        assert!(e.to_string().contains("unknown family `weather`"), "{e}");
    }

    #[test]
    fn ct_err_01_kind_title_rules() {
        // Paired positive: the titled fixture generates, and title() carries the titles.
        let out = run(KINDS_OK, FRAG_OK, WIRING_OK).expect("titled kinds generate");
        let kinds_rs = &out
            .iter()
            .find(|(p, _)| p.ends_with("kinds.rs"))
            .expect("kinds.rs")
            .1;
        assert!(
            kinds_rs.contains("pub const fn title(self) -> &'static str"),
            "{kinds_rs}"
        );
        assert!(
            kinds_rs.contains("Self::OutcomeUnknown => \"Outcome unknown\","),
            "{kinds_rs}"
        );
        for (bad, why) in [
            (", title = \"Outcome unknown\"", "`title` is required"),
            (
                "title = \"Outcome unknown\"",
                "must be the code in sentence case",
            ),
        ] {
            let kinds = if why.contains("required") {
                KINDS_OK.replace(bad, "")
            } else {
                KINDS_OK.replace(bad, "title = \"Outcome Unknown\"")
            };
            let e = run(&kinds, FRAG_OK, WIRING_OK).expect_err(why);
            assert!(e.to_string().contains(why), "{e}");
        }
        let e = run(
            &KINDS_OK.replace("title = \"Internal\"", "title = \"Intérnal\""),
            FRAG_OK,
            WIRING_OK,
        )
        .expect_err("non-ascii");
        assert!(e.to_string().contains("must be ASCII"), "{e}");
        let e = run(
            &KINDS_OK.replace("title = \"Internal\"", "title = \"\""),
            FRAG_OK,
            WIRING_OK,
        )
        .expect_err("empty");
        assert!(e.to_string().contains("sentence case"), "{e}");
    }

    #[test]
    fn sentence_case_rule() {
        assert_eq!(
            sentence_case_title("quorum_unavailable"),
            "Quorum unavailable"
        );
        assert_eq!(
            sentence_case_title("runtime_abi_incompatible"),
            "Runtime abi incompatible"
        );
        assert_eq!(sentence_case_title("internal"), "Internal");
        assert_eq!(sentence_case_title(""), "");
    }

    #[test]
    fn ct_err_01_unwired_fragment_rejected() {
        let e = run(KINDS_OK, FRAG_OK, "mod kinds;\n").expect_err("unwired");
        assert!(e.to_string().contains("is not wired"), "{e}");
    }

    #[test]
    fn camel_case() {
        assert_eq!(camel("after_change"), "AfterChange");
        assert_eq!(camel("no"), "No");
    }
}
