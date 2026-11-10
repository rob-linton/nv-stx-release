//! Generator `metrics-registry` (SEAM-18 §3.11-§3.12, INV-TEL-47; CT-TEL-20): `schemas/telemetry/metrics.v1.toml` and
//! `schemas/telemetry/histogram-buckets.v1.toml` → `crates/nv-stx-telemetry/src/metric/generated/metrics.rs`.
//!
//! The registry is linted before anything is rendered (owner ruling S422-R4); a violation fails `cargo xtask codegen`
//! and `--check`, and each finding names its rule in brackets:
//! - `[name-grammar]` `nvstx_<subsystem>_<name>[_<unit>][_total]`; `[subsystem]` a §3.11 token; `[name-length]` ≤ 96;
//! - `[counter-total]` a counter ends in `_total` and nothing else does;
//! - `[unit-suffix]` the suffix agrees with `unit`, `_ratio` only on gauges; `[unit-forbidden]` no milliseconds or
//!   percent anywhere;
//! - `[histogram-set]` a histogram names a known set of its own unit, and only a histogram names one;
//! - `[undeclared-label]` a label key is registry-wide or declared on its row (never redeclared there);
//! - `[domain-size]` an enum or interned domain over 32 values needs a `justify`;
//! - `[forbidden-label]` the INV-TEL-08 / §3.11 keys; `[label-scope]` a registry-wide key only on rows of its scopes;
//! - `[duplicate-name]`; `[closed-column]` the closed columns and literal-safe text.
//!
//! The emission half of CT-TEL-20 is [`scan_sources`]: every `nvstx_<subsystem>_…` token in the Rust sources of
//! `crates/`, `services/`, `providers/` and `tools/` (outside `generated/` and `vendor/`) must be a registered name.
//! `codegen` runs it after the generators.

use crate::codegen::header_for;
use crate::util::{read, rel, sha256_hex, walk};
use anyhow::{Result, bail};
use regex::Regex;
use serde::Deserialize;
use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::path::Path;

/// Generator name in the header.
pub const NAME: &str = "metrics-registry";
/// Generator version in the header.
pub const VERSION: &str = "1";
/// Output directory (its own: codegen gives each generator a directory that holds only its outputs).
pub const OUT_DIR: &str = "crates/nv-stx-telemetry/src/metric/generated";
/// Source schema (named in the output's header).
pub const SOURCE: &str = "schemas/telemetry/metrics.v1.toml";
/// The histogram sets the source refers to.
pub const BUCKETS: &str = "schemas/telemetry/histogram-buckets.v1.toml";

/// §3.11 subsystem tokens.
pub const SUBSYSTEMS: [&str; 27] = [
    "s3",
    "lb",
    "storage",
    "rpc",
    "transport",
    "native",
    "io",
    "md",
    "pf",
    "lk",
    "topo",
    "net",
    "id",
    "auth",
    "kms",
    "ext",
    "plugin",
    "mgmt",
    "core",
    "tel",
    "rack",
    "adm",
    "backup",
    "billing",
    "platform",
    "console",
    "err",
];
/// Label keys that are never labels (INV-TEL-08; §3.11 "Labels"; `tenant` and `namespace` are resource attributes).
const FORBIDDEN_KEYS: [&str; 14] = [
    "request_id",
    "transfer_id",
    "object",
    "key",
    "object_key",
    "chunk",
    "chunk_id",
    "upload_id",
    "client_ip",
    "ip",
    "key_id",
    "user",
    "tenant",
    "namespace",
];
/// The longest name (§3.11).
const MAX_NAME: usize = 96;
/// The default cap on a domain (§3.11), above which a row must justify the size.
const MAX_VALUES: u32 = 32;
const TYPES: [(&str, &str); 4] = [
    ("counter", "Counter"),
    ("gauge", "Gauge"),
    ("histogram", "Histogram"),
    ("info", "Info"),
];
const UNITS: [(&str, &str); 5] = [
    ("seconds", "Seconds"),
    ("bytes", "Bytes"),
    ("ratio", "Ratio"),
    ("count", "Count"),
    ("none", "Unitless"),
];
const SCOPES: [(&str, &str); 3] = [("ns", "Namespace"), ("sys", "System"), ("opq", "Opaque")];

/// The registry document.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Registry {
    #[serde(rename = "x-nv-stx-seam")]
    seam: String,
    #[serde(rename = "x-nv-stx-seam-version")]
    seam_version: String,
    /// Registry-wide label keys.
    #[serde(default)]
    pub label: Vec<LabelDecl>,
    /// Registered metrics.
    #[serde(default)]
    pub metric: Vec<Metric>,
}

/// A label key declaration: registry-wide (`[[label]]`, with `scopes`) or on one row (`[[metric.key]]`).
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LabelDecl {
    /// The key.
    pub key: String,
    /// `enum` or `interned:<what>`.
    pub domain: String,
    /// The values of an `enum`.
    #[serde(default)]
    pub values: Vec<String>,
    /// The bound of an `interned:` domain.
    #[serde(default)]
    pub bound: Option<u32>,
    /// Scope classes a registry-wide key may be used in.
    #[serde(default)]
    pub scopes: Vec<String>,
    /// Why the domain may exceed 32 values.
    #[serde(default)]
    pub justify: Option<String>,
    /// The domain is owed by its seam.
    #[serde(default)]
    pub todo_domain: bool,
    /// Free text.
    #[serde(default)]
    pub note: Option<String>,
}

/// `ns`, or `["ns", "sys"]`.
#[derive(Debug, Deserialize)]
#[serde(untagged)]
pub enum Scopes {
    /// One class.
    One(String),
    /// Several classes.
    Many(Vec<String>),
}

impl Scopes {
    fn list(&self) -> Vec<&str> {
        match self {
            Self::One(s) => vec![s.as_str()],
            Self::Many(v) => v.iter().map(String::as_str).collect(),
        }
    }
}

/// One registered metric.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Metric {
    /// The full name.
    pub name: String,
    /// `counter | gauge | histogram | info`.
    #[serde(rename = "type")]
    pub ty: String,
    /// `seconds | bytes | ratio | count | none`.
    pub unit: String,
    /// The bucket set of a histogram.
    #[serde(default)]
    pub histogram_set: Option<String>,
    /// Label keys, in rendering order.
    pub labels: Vec<String>,
    /// Scope classes.
    pub scope: Scopes,
    /// `SEAM-NN`.
    pub owner_seam: String,
    /// Emitting service(s).
    pub source_service: String,
    /// Architecture citation (the Prometheus `# HELP` text).
    pub basis: String,
    /// A label domain is owed.
    #[serde(default)]
    pub todo_domain: bool,
    /// What had to be inferred.
    #[serde(default)]
    pub note: Option<String>,
    /// Per-metric label keys.
    #[serde(default)]
    pub key: Vec<LabelDecl>,
}

/// The histogram-set document.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BucketFile {
    #[serde(rename = "x-nv-stx-seam")]
    seam: String,
    #[serde(rename = "x-nv-stx-seam-version")]
    seam_version: String,
    /// The sets.
    #[serde(default)]
    pub set: Vec<BucketSet>,
}

/// One histogram set.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BucketSet {
    /// `<word>_v<N>`.
    pub name: String,
    /// `seconds | bytes | count`.
    pub unit: String,
    /// Upper bounds, the last `inf`.
    pub bounds: Vec<f64>,
}

/// Text rendered into a generated string literal or `///` comment: printable, no `"`, `\` or `*/`.
fn literal_safe(s: &str) -> bool {
    !s.chars().any(char::is_control) && !s.contains(['"', '\\']) && !s.contains("*/")
}

/// The unit a name's suffix states (`None` = no unit suffix).
fn suffix_unit(name: &str) -> Option<&'static str> {
    let stem = name.strip_suffix("_total").unwrap_or(name);
    [
        ("_seconds", "seconds"),
        ("_bytes", "bytes"),
        ("_ratio", "ratio"),
    ]
    .into_iter()
    .find(|(s, _)| stem.ends_with(s))
    .map(|(_, u)| u)
}

/// The problems of one domain declaration; a size problem starts with `[domain-size]`.
fn domain_problems(d: &LabelDecl) -> Vec<String> {
    let mut e = vec![];
    let n = if d.domain == "enum" {
        if d.values.is_empty() || d.bound.is_some() {
            e.push("an `enum` domain lists `values` and has no `bound`".to_owned());
        }
        let distinct: BTreeSet<&String> = d.values.iter().collect();
        if distinct.len() != d.values.len() {
            e.push("an enum value is listed twice".to_owned());
        }
        u32::try_from(d.values.len()).unwrap_or(u32::MAX)
    } else if let Some(what) = d.domain.strip_prefix("interned:") {
        if what.is_empty() || !d.values.is_empty() {
            e.push("an `interned:<what>` domain names what and lists no values".to_owned());
        }
        match d.bound {
            Some(b) if b > 0 => b,
            _ => {
                e.push("an `interned:` domain needs an explicit bound > 0".to_owned());
                0
            }
        }
    } else {
        e.push(format!(
            "domain `{}` is neither `enum` nor `interned:<what>`",
            d.domain
        ));
        0
    };
    if n > MAX_VALUES && d.justify.as_deref().is_none_or(|j| j.trim().is_empty()) {
        e.push(format!(
            "[domain-size] {n} values exceed {MAX_VALUES} without a `justify`"
        ));
    }
    e
}

/// Every rule violation in `r` (with the sets of `b`), each prefixed `CT-TEL-20 [<rule>]:`; empty when valid.
#[allow(clippy::too_many_lines)] // one pass over the rules of S422-R4, in their order
pub fn validate(r: &Registry, b: &BucketFile) -> Vec<String> {
    let mut e = vec![];
    let mut err = |rule: &str, s: String| e.push(format!("CT-TEL-20 [{rule}]: {SOURCE}: {s}"));
    for (what, seam, version) in [
        (SOURCE, &r.seam, &r.seam_version),
        (BUCKETS, &b.seam, &b.seam_version),
    ] {
        if seam != "SEAM-18" || !literal_safe(version) {
            err(
                "closed-column",
                format!("{what}: x-nv-stx-seam is not SEAM-18 or its version is not one line"),
            );
        }
    }
    let (Ok(name_re), Ok(key_re), Ok(set_re), Ok(seam_re)) = (
        Regex::new(r"^nvstx_([a-z][a-z0-9]*)_[a-z][a-z0-9_]*$"),
        Regex::new(r"^[a-z][a-z0-9_]*$"),
        Regex::new(r"^[a-z][a-z0-9]*_v[0-9]+$"),
        Regex::new(r"^SEAM-\d{2}$"),
    ) else {
        err(
            "closed-column",
            "internal: a pattern does not compile".into(),
        );
        return e;
    };
    // histogram sets
    let mut sets: Vec<(&str, &str)> = vec![];
    for s in &b.set {
        let what = format!("{BUCKETS}: set `{}`", s.name);
        if !set_re.is_match(&s.name) || sets.iter().any(|(n, _)| *n == s.name) {
            err(
                "histogram-set",
                format!("{what}: malformed or duplicate name"),
            );
        }
        if !["seconds", "bytes", "count"].contains(&s.unit.as_str()) {
            err(
                "histogram-set",
                format!("{what}: unit `{}` is not seconds, bytes or count", s.unit),
            );
        }
        let increasing = s.bounds.windows(2).all(|w| matches!(w, [x, y] if x < y));
        if !increasing || s.bounds.last().is_none_or(|l| !l.is_infinite()) || s.bounds.len() < 2 {
            err(
                "histogram-set",
                format!("{what}: bounds are not strictly increasing finite values ending in inf"),
            );
        }
        sets.push((&s.name, &s.unit));
    }
    // registry-wide keys
    let mut wide: Vec<(&str, Vec<&str>)> = vec![];
    for l in &r.label {
        let what = format!("label `{}`", l.key);
        if !key_re.is_match(&l.key) || wide.iter().any(|(k, _)| *k == l.key) {
            err(
                "closed-column",
                format!("{what}: malformed or declared twice"),
            );
        }
        if FORBIDDEN_KEYS.contains(&l.key.as_str()) {
            err(
                "forbidden-label",
                format!("{what}: never a label (INV-TEL-08)"),
            );
        }
        for p in domain_problems(l) {
            let rule = if p.starts_with("[domain-size]") {
                "domain-size"
            } else {
                "closed-column"
            };
            err(
                rule,
                format!("{what}: {}", p.trim_start_matches("[domain-size] ")),
            );
        }
        if l.scopes.is_empty()
            || l.scopes
                .iter()
                .any(|s| !SCOPES.iter().any(|(c, _)| *c == s.as_str()))
        {
            err(
                "closed-column",
                format!("{what}: scopes are not a non-empty list of ns, sys, opq"),
            );
        }
        if l.values.iter().any(|v| !literal_safe(v))
            || l.note.as_deref().is_some_and(|t| !literal_safe(t))
        {
            err("closed-column", format!("{what}: text is not literal-safe"));
        }
        wide.push((&l.key, l.scopes.iter().map(String::as_str).collect()));
    }
    let mut names = BTreeSet::new();
    for m in &r.metric {
        let what = format!("metric `{}`", m.name);
        if !names.insert(m.name.as_str()) {
            err("duplicate-name", format!("{what}: registered twice"));
        }
        match name_re.captures(&m.name) {
            Some(c) if !m.name.ends_with('_') && !m.name.contains("__") => {
                let sub = c.get(1).map_or("", |s| s.as_str());
                if !SUBSYSTEMS.contains(&sub) {
                    err(
                        "subsystem",
                        format!("{what}: `{sub}` is not a §3.11 subsystem token"),
                    );
                }
            }
            _ => err(
                "name-grammar",
                format!("{what}: not nvstx_<subsystem>_<name>[_<unit>][_total]"),
            ),
        }
        if m.name.len() > MAX_NAME {
            err(
                "name-length",
                format!("{what}: {} bytes > {MAX_NAME}", m.name.len()),
            );
        }
        let ty = TYPES.iter().find(|(t, _)| *t == m.ty).map(|(t, _)| *t);
        let unit = UNITS.iter().find(|(u, _)| *u == m.unit).map(|(u, _)| *u);
        if ty.is_none() || unit.is_none() {
            err(
                "closed-column",
                format!(
                    "{what}: type `{}` or unit `{}` is not registered",
                    m.ty, m.unit
                ),
            );
        }
        let total = m.name.ends_with("_total");
        if ty == Some("counter") && !total {
            err(
                "counter-total",
                format!("{what}: a counter ends in `_total`"),
            );
        }
        if ty.is_some_and(|t| t != "counter") && total {
            err("counter-total", format!("{what}: `_total` on a {}", m.ty));
        }
        let lower = m.name.to_ascii_lowercase();
        if lower.contains("milli")
            || lower.contains("percent")
            || lower.split('_').any(|s| s == "ms" || s == "pct")
        {
            err(
                "unit-forbidden",
                format!("{what}: milliseconds or percent in a name"),
            );
        }
        match (suffix_unit(&m.name), unit) {
            (Some(s), Some(u)) if s != u => {
                err(
                    "unit-suffix",
                    format!("{what}: suffix says {s}, unit is {u}"),
                );
            }
            (None, Some(u)) if !["count", "none"].contains(&u) => {
                err(
                    "unit-suffix",
                    format!("{what}: unit {u} without its `_{u}` suffix"),
                );
            }
            _ => {}
        }
        if unit == Some("ratio") && ty != Some("gauge") {
            err("unit-suffix", format!("{what}: `_ratio` only on gauges"));
        }
        match (&m.histogram_set, ty == Some("histogram")) {
            (None, true) => err(
                "histogram-set",
                format!("{what}: a histogram names its set"),
            ),
            (Some(s), false) => err("histogram-set", format!("{what}: set `{s}` on a {}", m.ty)),
            (Some(s), true) => match sets.iter().find(|(n, _)| *n == s.as_str()) {
                None => err(
                    "histogram-set",
                    format!("{what}: set `{s}` is not registered"),
                ),
                Some((_, su)) if Some(*su) != unit => err(
                    "histogram-set",
                    format!("{what}: set `{s}` is in {su}, the metric in {}", m.unit),
                ),
                Some(_) => {}
            },
            (None, false) => {}
        }
        let scopes = m.scope.list();
        if scopes.is_empty() || scopes.iter().any(|s| !SCOPES.iter().any(|(c, _)| c == s)) {
            err(
                "closed-column",
                format!("{what}: scope is not ns, sys, opq or a list of them"),
            );
        }
        let mut seen = BTreeSet::new();
        for k in &m.labels {
            if !seen.insert(k.as_str()) {
                err("closed-column", format!("{what}: label `{k}` listed twice"));
            }
            if FORBIDDEN_KEYS.contains(&k.as_str()) {
                err(
                    "forbidden-label",
                    format!("{what}: `{k}` is never a label (INV-TEL-08)"),
                );
                continue;
            }
            if k == "le" {
                err(
                    "undeclared-label",
                    format!("{what}: `le` is added by the renderer, never listed"),
                );
                continue;
            }
            let own = m.key.iter().any(|d| d.key == *k);
            match wide.iter().find(|(w, _)| *w == k.as_str()) {
                Some((_, allowed)) => {
                    for s in &scopes {
                        if !allowed.contains(s) {
                            err(
                                "label-scope",
                                format!("{what}: registry-wide `{k}` is not allowed in scope {s}"),
                            );
                        }
                    }
                }
                None if own => {}
                None => err(
                    "undeclared-label",
                    format!("{what}: `{k}` is neither registry-wide nor declared on the row"),
                ),
            }
        }
        let mut declared = BTreeSet::new();
        for d in &m.key {
            if !declared.insert(d.key.as_str()) || !key_re.is_match(&d.key) || !d.scopes.is_empty()
            {
                err(
                    "closed-column",
                    format!(
                        "{what}: key `{}` is malformed, declared twice or has scopes",
                        d.key
                    ),
                );
            }
            if wide.iter().any(|(w, _)| *w == d.key) {
                err(
                    "undeclared-label",
                    format!(
                        "{what}: `{}` redeclares a registry-wide key (§3.11: a different domain takes a different key)",
                        d.key
                    ),
                );
            }
            if FORBIDDEN_KEYS.contains(&d.key.as_str()) {
                err(
                    "forbidden-label",
                    format!("{what}: `{}` is never a label (INV-TEL-08)", d.key),
                );
            }
            if !m.labels.contains(&d.key) {
                err(
                    "undeclared-label",
                    format!("{what}: key `{}` is declared but not in `labels`", d.key),
                );
            }
            for p in domain_problems(d) {
                let rule = if p.starts_with("[domain-size]") {
                    "domain-size"
                } else {
                    "closed-column"
                };
                err(
                    rule,
                    format!(
                        "{what}: key `{}`: {}",
                        d.key,
                        p.trim_start_matches("[domain-size] ")
                    ),
                );
            }
            if d.values
                .iter()
                .any(|v| !literal_safe(v) || v.is_empty() || v.len() > 64)
            {
                err(
                    "closed-column",
                    format!(
                        "{what}: key `{}`: a value is empty, over 64 bytes or not literal-safe",
                        d.key
                    ),
                );
            }
        }
        if !seam_re.is_match(&m.owner_seam) {
            err(
                "closed-column",
                format!("{what}: owner_seam `{}` is not SEAM-NN", m.owner_seam),
            );
        }
        if m.basis.trim().is_empty() || m.source_service.trim().is_empty() {
            err(
                "closed-column",
                format!("{what}: basis or source_service is empty"),
            );
        }
        let texts = [&m.name, &m.basis, &m.source_service, &m.owner_seam];
        if texts.iter().any(|t| !literal_safe(t))
            || m.note.as_deref().is_some_and(|t| !literal_safe(t))
        {
            err(
                "closed-column",
                format!("{what}: a field is not one printable line without `\"`, `\\` or `*/`"),
            );
        }
    }
    e
}

/// `nvstx_s3_request_duration_seconds` → `S3_REQUEST_DURATION_SECONDS`.
fn const_name(name: &str) -> String {
    name.strip_prefix("nvstx_")
        .unwrap_or(name)
        .to_ascii_uppercase()
}

/// `nvstx_s3_request_duration_seconds` → `S3RequestDurationSeconds`.
fn handle_name(name: &str) -> String {
    name.strip_prefix("nvstx_")
        .unwrap_or(name)
        .split('_')
        .map(|s| {
            let mut c = s.chars();
            c.next().map_or_else(String::new, |f| {
                f.to_ascii_uppercase().to_string() + c.as_str()
            })
        })
        .collect()
}

fn variant(table: &[(&str, &'static str)], key: &str) -> &'static str {
    table
        .iter()
        .find(|(k, _)| *k == key)
        .map_or("Unknown", |(_, v)| v)
}

fn render_domain(d: &LabelDecl) -> String {
    match d.domain.strip_prefix("interned:") {
        Some(what) => format!(
            "LabelDomain::Interned {{ what: \"{what}\", bound: {} }}",
            d.bound.unwrap_or(0)
        ),
        None => {
            let vs: Vec<String> = d.values.iter().map(|v| format!("\"{v}\"")).collect();
            format!("LabelDomain::Enum(&[{}])", vs.join(", "))
        }
    }
}

fn render_scopes(scopes: &[&str]) -> String {
    let v: Vec<String> = scopes
        .iter()
        .map(|s| variant(&SCOPES, s).to_owned())
        .collect();
    format!("&[{}]", v.join(", "))
}

/// `latency_v1` → `BUCKETS_LATENCY_V1`.
fn bucket_const(set: &str) -> String {
    format!("BUCKETS_{}", set.to_ascii_uppercase())
}

/// The per-metric key consts: `(rendered declaration, const name)` in first-use order (metrics by name), one per
/// distinct declaration, so rows that share a domain share a const.
fn key_consts(metrics: &[&Metric]) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = vec![];
    for m in metrics {
        for d in &m.key {
            let text = render_label(d, false, &[]);
            if !out.iter().any(|(t, _)| *t == text) {
                let k = d.key.to_ascii_uppercase();
                let n = out
                    .iter()
                    .filter(|(_, c)| c.starts_with(&format!("KEY_{k}_")))
                    .count();
                out.push((text, format!("KEY_{k}_{}", n.saturating_add(1))));
            }
        }
    }
    out
}

fn render_bounds(bounds: &[f64]) -> String {
    let v: Vec<String> = bounds
        .iter()
        .map(|b| {
            if b.is_infinite() {
                "f64::INFINITY".to_owned()
            } else {
                format!("{b:?}")
            }
        })
        .collect();
    format!("&[{}]", v.join(", "))
}

fn render_label(d: &LabelDecl, wide: bool, scopes: &[&str]) -> String {
    format!(
        "LabelDesc {{ key: \"{}\", domain: {}, registry_wide: {wide}, scopes: {}, todo_domain: {} }}",
        d.key,
        render_domain(d),
        render_scopes(scopes),
        d.todo_domain
    )
}

/// Renders `metrics.rs` from a valid registry.
///
/// # Errors
/// A formatting failure.
pub fn render(r: &Registry, b: &BucketFile, source_sha: &str) -> Result<String> {
    let mut o = String::new();
    // No seam version in the body: the stamp rewrites only line 1 of a generated file.
    writeln!(
        o,
        "// The metric registry of SEAM-18 §3.11-§3.12, generated from {SOURCE} and {BUCKETS}."
    )?;
    writeln!(
        o,
        "// Declared as `crate::metric::generated::metrics`; read as `nv_stx_telemetry::metric::metrics`."
    )?;
    writeln!(o)?;
    writeln!(
        o,
        "use crate::metric::{{LabelDesc, LabelDomain, MetricDesc, handle}};"
    )?;
    writeln!(
        o,
        "use crate::metric::MetricType::{{Counter, Gauge, Histogram, Info}};"
    )?;
    writeln!(
        o,
        "use crate::metric::ScopeClass::{{Namespace, Opaque, System}};"
    )?;
    writeln!(
        o,
        "use crate::metric::Unit::{{Bytes, Count, Ratio, Seconds, Unitless}};"
    )?;
    for s in &b.set {
        writeln!(o)?;
        writeln!(
            o,
            "/// Histogram set `{}` ({}): upper bounds ending in +Inf.",
            s.name, s.unit
        )?;
        writeln!(
            o,
            "pub const {}: &[f64] = {};",
            bucket_const(&s.name),
            render_bounds(&s.bounds)
        )?;
    }
    let mut wide: Vec<&LabelDecl> = r.label.iter().collect();
    wide.sort_by(|a, c| a.key.cmp(&c.key));
    for l in &wide {
        writeln!(o)?;
        writeln!(o, "/// Registry-wide label key `{}`.", l.key)?;
        let scopes: Vec<&str> = l.scopes.iter().map(String::as_str).collect();
        writeln!(
            o,
            "pub const LABEL_{}: LabelDesc = {};",
            l.key.to_ascii_uppercase(),
            render_label(l, true, &scopes)
        )?;
    }
    writeln!(o)?;
    writeln!(o, "/// Every registry-wide label key, by key.")?;
    writeln!(o, "pub const REGISTRY_LABELS: &[LabelDesc] = &[")?;
    for l in &wide {
        writeln!(o, "    LABEL_{},", l.key.to_ascii_uppercase())?;
    }
    writeln!(o, "];")?;
    writeln!(o)?;
    writeln!(
        o,
        "/// Every histogram set `(name, upper bounds ending in +Inf)`, in file order."
    )?;
    writeln!(o, "pub const HISTOGRAM_SETS: &[(&str, &[f64])] = &[")?;
    for s in &b.set {
        writeln!(o, "    (\"{}\", {}),", s.name, bucket_const(&s.name))?;
    }
    writeln!(o, "];")?;
    let mut metrics: Vec<&Metric> = r.metric.iter().collect();
    metrics.sort_by(|a, c| a.name.cmp(&c.name));
    let keys = key_consts(&metrics);
    writeln!(o)?;
    writeln!(
        o,
        "// Per-metric label keys, one const per distinct declaration."
    )?;
    for (text, name) in &keys {
        writeln!(o, "const {name}: LabelDesc = {text};")?;
    }
    for m in &metrics {
        let c = const_name(&m.name);
        let h = handle_name(&m.name);
        let labels: Vec<String> = m
            .labels
            .iter()
            .map(|k| match m.key.iter().find(|d| d.key == *k) {
                Some(d) => {
                    let text = render_label(d, false, &[]);
                    keys.iter()
                        .find(|(t, _)| *t == text)
                        .map_or_else(|| text.clone(), |(_, n)| n.clone())
                }
                None => format!("LABEL_{}", k.to_ascii_uppercase()),
            })
            .collect();
        let (set, buckets) = match &m.histogram_set {
            Some(s) => (format!("Some(\"{s}\")"), bucket_const(s)),
            None => ("None".to_owned(), "&[]".to_owned()),
        };
        writeln!(o)?;
        writeln!(o, "/// `{}` (owner {}).", m.name, m.owner_seam)?;
        writeln!(
            o,
            "pub const {c}: MetricDesc = MetricDesc {{ name: \"{}\", help: \"{}\", ty: {}, unit: {}, \
             histogram_set: {set}, buckets: {buckets}, labels: &[{}], scopes: {}, owner_seam: \"{}\", \
             source_service: \"{}\", todo_domain: {} }};",
            m.name,
            m.basis,
            variant(&TYPES, &m.ty),
            variant(&UNITS, &m.unit),
            labels.join(", "),
            render_scopes(&m.scope.list()),
            m.owner_seam,
            m.source_service,
            m.todo_domain
        )?;
        writeln!(o, "handle!({h}, {c});")?;
    }
    writeln!(o)?;
    writeln!(o, "/// Every registered metric, by name.")?;
    writeln!(o, "pub const ALL: &[&MetricDesc] = &[")?;
    for m in &metrics {
        writeln!(o, "    &{},", const_name(&m.name))?;
    }
    writeln!(o, "];")?;
    let h = header_for(NAME, VERSION, SOURCE, source_sha, &o);
    Ok(format!("{h}\n{o}"))
}

/// Parses and lints both texts.
///
/// # Errors
/// A parse failure or any [`validate`] finding.
pub fn parse(text: &str, buckets: &str) -> Result<(Registry, BucketFile)> {
    let r: Registry = toml::from_str(text)?;
    let b: BucketFile = toml::from_str(buckets)?;
    let e = validate(&r, &b);
    if !e.is_empty() {
        bail!("{}", e.join("\n"));
    }
    Ok((r, b))
}

/// Validates the texts and renders the output.
///
/// # Errors
/// As [`parse`].
pub fn generate_from(text: &str, buckets: &str) -> Result<Vec<(String, String)>> {
    let (r, b) = parse(text, buckets)?;
    Ok(vec![(
        format!("{OUT_DIR}/metrics.rs"),
        render(&r, &b, &sha256_hex(text.as_bytes()))?,
    )])
}

/// Reads the registry from the workspace and renders the output.
///
/// # Errors
/// As [`generate_from`], plus a read failure.
pub fn generate(root: &Path) -> Result<Vec<(String, String)>> {
    generate_from(&read(&root.join(SOURCE))?, &read(&root.join(BUCKETS))?)
}

/// The exposition names of a registry: every registered name, plus a histogram's `_bucket`, `_sum` and `_count`
/// series (the Prometheus mapping renders those, so a golden exposition names them).
pub fn exposition_names(r: &Registry) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    for m in &r.metric {
        if m.ty == "histogram" {
            for s in ["_bucket", "_sum", "_count"] {
                out.insert(format!("{}{s}", m.name));
            }
        }
        out.insert(m.name.clone());
    }
    out
}

/// The exposition names of the workspace's (valid) registry.
///
/// # Errors
/// As [`generate`].
pub fn registered_names(root: &Path) -> Result<BTreeSet<String>> {
    let (r, _) = parse(&read(&root.join(SOURCE))?, &read(&root.join(BUCKETS))?)?;
    Ok(exposition_names(&r))
}

/// The roots whose Rust sources the emission scan reads.
pub const SCAN_ROOTS: [&str; 4] = ["crates", "services", "providers", "tools"];

/// CT-TEL-20, emission half: every `nvstx_<subsystem>_…` token (a §3.11 subsystem token as the first segment) in a
/// `.rs` file under [`SCAN_ROOTS`], outside `generated/` and `vendor/`, is a registered name. A token ending in `_`
/// (a pattern such as `nvstx_md_*` in prose) is not a name, nor is one glued to a preceding identifier character.
/// Returns one finding per unregistered token, as `file:line`.
pub fn scan_sources(root: &Path, registered: &BTreeSet<String>) -> Vec<String> {
    let mut out = vec![];
    let Ok(re) = Regex::new(&format!(r"nvstx_(?:{})_[a-z0-9_]+", SUBSYSTEMS.join("|"))) else {
        return vec!["CT-TEL-20: internal: the scan pattern does not compile".to_owned()];
    };
    for dir in SCAN_ROOTS {
        for p in walk(&root.join(dir)) {
            let r = rel(root, &p);
            if !r.ends_with(".rs") || r.contains("/generated/") || r.contains("/vendor/") {
                continue;
            }
            let Ok(text) = std::fs::read_to_string(&p) else {
                out.push(format!("CT-TEL-20: {r}: unreadable"));
                continue;
            };
            for (i, line) in text.lines().enumerate() {
                for m in re.find_iter(line) {
                    let before = line.get(..m.start()).and_then(|s| s.chars().last());
                    if before.is_some_and(|c| c.is_ascii_alphanumeric() || c == '_') {
                        continue;
                    }
                    let tok = m.as_str();
                    if tok.ends_with('_') || registered.contains(tok) {
                        continue;
                    }
                    out.push(format!(
                        "CT-TEL-20: {r}:{}: `{tok}` is not a registered metric name ({SOURCE})",
                        i.saturating_add(1)
                    ));
                }
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    // Fixture names are written `@<rest>` and expanded to the `nvstx_` prefix at run time, so the emission scan never
    // reads an unregistered name in this file.
    fn n(s: &str) -> String {
        s.replace('@', "nvstx_")
    }

    const BKT: &str = "x-nv-stx-seam = \"SEAM-18\"\nx-nv-stx-seam-version = \"1.0\"\n\
        [[set]]\nname = \"latency_v1\"\nunit = \"seconds\"\nbounds = [0.1, 1.0, inf]\n";

    const HEAD: &str = "x-nv-stx-seam = \"SEAM-18\"\nx-nv-stx-seam-version = \"1.0\"\n\
        [[label]]\nkey = \"op\"\ndomain = \"interned:operation_class\"\nbound = 64\njustify = \"closed registry\"\n\
        scopes = [\"ns\", \"sys\", \"opq\"]\n\
        [[label]]\nkey = \"rack\"\ndomain = \"interned:RackId\"\nbound = 32\nscopes = [\"sys\", \"ns\"]\n";

    fn row(name: &str, ty: &str, unit: &str, labels: &str, extra: &str) -> String {
        format!(
            "[[metric]]\nname = \"{}\"\ntype = \"{ty}\"\nunit = \"{unit}\"\nlabels = [{labels}]\nscope = \"ns\"\n\
             owner_seam = \"SEAM-18\"\nsource_service = \"lb\"\nbasis = \"MVP §16 L1093\"\n{extra}",
            n(name)
        )
    }

    fn c(name: &str) -> String {
        row(name, "counter", "count", "", "")
    }

    fn valid() -> Vec<String> {
        vec![
            row(
                "@s3_request_duration_seconds",
                "histogram",
                "seconds",
                "\"op\"",
                "histogram_set = \"latency_v1\"\n",
            ),
            row("@lb_retries_total", "counter", "count", "\"rack\"", ""),
            row(
                "@storage_logical_bytes",
                "gauge",
                "bytes",
                "\"state\"",
                "[[metric.key]]\nkey = \"state\"\ndomain = \"enum\"\nvalues = [\"committed\", \"staging\"]\n",
            ),
        ]
    }

    fn reg(rows: &[String]) -> String {
        format!("{HEAD}{}", rows.concat())
    }

    fn errs(text: &str) -> String {
        match generate_from(text, BKT) {
            Ok(_) => String::new(),
            Err(e) => format!("{e:#}"),
        }
    }

    /// Asserts that `bad` (one more row on the valid set) is refused naming `rule`, and that `good` is accepted.
    fn deny(rule: &str, good: &str, bad: &str) {
        let mut rows = valid();
        rows.push(good.to_owned());
        assert_eq!(errs(&reg(&rows)), "", "paired valid row for [{rule}]");
        rows.pop();
        rows.push(bad.to_owned());
        let e = errs(&reg(&rows));
        assert!(
            e.contains(&format!("CT-TEL-20 [{rule}]")),
            "[{rule}] not named: {e}"
        );
    }

    /// CT-TEL-20 PRESERVE: a valid registry renders consts, handles, labels and buckets.
    #[test]
    fn ct_tel_20_valid_registry_renders() {
        let out = generate_from(&reg(&valid()), BKT).unwrap();
        let t = &out[0].1;
        assert!(t.starts_with(
            "// @generated by metrics-registry 1; source: schemas/telemetry/metrics.v1.toml"
        ));
        assert!(t.contains(&format!(
            "pub const S3_REQUEST_DURATION_SECONDS: MetricDesc = MetricDesc {{ name: \"{}\",",
            n("@s3_request_duration_seconds")
        )));
        assert!(t.contains("handle!(S3RequestDurationSeconds, S3_REQUEST_DURATION_SECONDS);"));
        assert!(t.contains("pub const BUCKETS_LATENCY_V1: &[f64] = &[0.1, 1.0, f64::INFINITY];"));
        assert!(t.contains(
            "histogram_set: Some(\"latency_v1\"), buckets: BUCKETS_LATENCY_V1, labels: &[LABEL_OP],"
        ));
        assert!(t.contains(
            "const KEY_STATE_1: LabelDesc = LabelDesc { key: \"state\", domain: LabelDomain::Enum(&[\"committed\", \"staging\"])"
        ));
        assert!(t.contains("labels: &[KEY_STATE_1], scopes: &[Namespace],"));
    }

    #[test]
    fn ct_tel_20_name_grammar_refused() {
        deny("name-grammar", &c("@lb_x_total"), &c("@lb_X_total"));
        deny("name-grammar", &c("@lb_y_total"), &c("@lb__y_total"));
        deny("name-grammar", &c("@lb_z_total"), &c("lb_z_total"));
    }

    #[test]
    fn ct_tel_20_unknown_subsystem_refused() {
        deny("subsystem", &c("@kms_x_total"), &c("@kmsx_x_total"));
    }

    #[test]
    fn ct_tel_20_name_over_96_bytes_refused() {
        let ok = format!("@lb_{}_total", "a".repeat(96 - 15));
        let long = format!("@lb_{}_total", "a".repeat(97 - 15));
        assert_eq!(n(&ok).len(), 96);
        deny("name-length", &c(&ok), &c(&long));
    }

    #[test]
    fn ct_tel_20_counter_total_rule() {
        deny("counter-total", &c("@lb_a_total"), &c("@lb_a"));
        deny(
            "counter-total",
            &row("@lb_b", "gauge", "count", "", ""),
            &row("@lb_b_total", "gauge", "count", "", ""),
        );
    }

    #[test]
    fn ct_tel_20_unit_suffix_disagreement_refused() {
        let g = |name: &str, unit: &str| row(name, "gauge", unit, "", "");
        deny(
            "unit-suffix",
            &g("@lb_a_seconds", "seconds"),
            &g("@lb_a_seconds", "bytes"),
        );
        deny(
            "unit-suffix",
            &row("@lb_b_bytes_total", "counter", "bytes", "", ""),
            &row("@lb_b_total", "counter", "bytes", "", ""),
        );
        deny(
            "unit-suffix",
            &g("@lb_c_ratio", "ratio"),
            &row("@lb_c_ratio_total", "counter", "ratio", "", ""),
        );
    }

    #[test]
    fn ct_tel_20_milliseconds_and_percent_refused() {
        let g = |name: &str, unit: &str| row(name, "gauge", unit, "", "");
        deny(
            "unit-forbidden",
            &g("@lb_wait_seconds", "seconds"),
            &g("@lb_wait_milliseconds", "count"),
        );
        deny(
            "unit-forbidden",
            &g("@lb_full_ratio", "ratio"),
            &g("@lb_full_percent", "count"),
        );
        deny(
            "unit-forbidden",
            &g("@lb_lag_seconds", "seconds"),
            &g("@lb_lag_ms", "count"),
        );
    }

    #[test]
    fn ct_tel_20_histogram_without_known_set_refused() {
        let set = "histogram_set = \"latency_v1\"\n";
        let good = row("@lb_x_seconds", "histogram", "seconds", "", set);
        deny(
            "histogram-set",
            &good,
            &row("@lb_x_seconds", "histogram", "seconds", "", ""),
        );
        deny(
            "histogram-set",
            &good,
            &row(
                "@lb_x_seconds",
                "histogram",
                "seconds",
                "",
                "histogram_set = \"latency_v9\"\n",
            ),
        );
        deny(
            "histogram-set",
            &good,
            &row("@lb_x_seconds", "gauge", "seconds", "", set),
        );
        deny(
            "histogram-set",
            &good,
            &row("@lb_x_bytes", "histogram", "bytes", "", set),
        );
        // a malformed bucket file
        let bad = BKT.replace("[0.1, 1.0, inf]", "[1.0, 0.1, inf]");
        let e = generate_from(&reg(&valid()), &bad).unwrap_err().to_string();
        assert!(e.contains("[histogram-set]"), "{e}");
        let no_inf = BKT.replace("[0.1, 1.0, inf]", "[0.1, 1.0]");
        let e = generate_from(&reg(&valid()), &no_inf)
            .unwrap_err()
            .to_string();
        assert!(e.contains("[histogram-set]"), "{e}");
    }

    #[test]
    fn ct_tel_20_undeclared_label_refused() {
        let r = |labels: &str, extra: &str| row("@lb_x_total", "counter", "count", labels, extra);
        let decl = "[[metric.key]]\nkey = \"reason\"\ndomain = \"interned:r\"\nbound = 4\n";
        deny(
            "undeclared-label",
            &r("\"reason\"", decl),
            &r("\"reason\"", ""),
        );
        // a row may not redeclare a registry-wide key with its own values
        let shadow = "[[metric.key]]\nkey = \"op\"\ndomain = \"enum\"\nvalues = [\"encode\"]\n";
        deny("undeclared-label", &r("\"op\"", ""), &r("\"op\"", shadow));
        deny("undeclared-label", &r("", ""), &r("\"le\"", ""));
    }

    #[test]
    fn ct_tel_20_oversized_domain_refused() {
        let r = |labels: &str, extra: &str| row("@lb_x_total", "counter", "count", labels, extra);
        let vals = |k: usize| {
            (0..k)
                .map(|i| format!("\"v{i}\""))
                .collect::<Vec<_>>()
                .join(", ")
        };
        let decl = |k: usize, j: &str| {
            format!(
                "[[metric.key]]\nkey = \"mode\"\ndomain = \"enum\"\nvalues = [{}]\n{j}",
                vals(k)
            )
        };
        deny(
            "domain-size",
            &r("\"mode\"", &decl(32, "")),
            &r("\"mode\"", &decl(33, "")),
        );
        let justified = decl(33, "justify = \"closed op registry\"\n");
        deny(
            "domain-size",
            &r("\"mode\"", &justified),
            &r("\"mode\"", &decl(40, "")),
        );
        let interned = |b: u32| {
            format!("[[metric.key]]\nkey = \"pool\"\ndomain = \"interned:pool\"\nbound = {b}\n")
        };
        deny(
            "domain-size",
            &r("\"pool\"", &interned(32)),
            &r("\"pool\"", &interned(33)),
        );
    }

    #[test]
    fn ct_tel_20_forbidden_label_refused() {
        let r = |labels: &str, extra: &str| row("@lb_x_total", "counter", "count", labels, extra);
        let ok_decl = "[[metric.key]]\nkey = \"mode\"\ndomain = \"interned:x\"\nbound = 4\n";
        for k in FORBIDDEN_KEYS {
            let decl =
                format!("[[metric.key]]\nkey = \"{k}\"\ndomain = \"interned:x\"\nbound = 4\n");
            deny(
                "forbidden-label",
                &r("\"mode\"", ok_decl),
                &r(&format!("\"{k}\""), &decl),
            );
        }
        // a forbidden registry-wide key
        let wide = format!(
            "{HEAD}[[label]]\nkey = \"tenant\"\ndomain = \"interned:t\"\nbound = 4\nscopes = [\"ns\"]\n{}",
            valid().concat()
        );
        assert!(errs(&wide).contains("CT-TEL-20 [forbidden-label]"));
    }

    #[test]
    fn ct_tel_20_registry_wide_key_outside_its_scope_refused() {
        let opq = |labels: &str| {
            row("@lb_x_total", "counter", "count", labels, "")
                .replace("scope = \"ns\"", "scope = \"opq\"")
        };
        deny("label-scope", &opq("\"op\""), &opq("\"rack\""));
        let ns = row("@lb_y_total", "counter", "count", "\"rack\"", "");
        let list = ns.replace("scope = \"ns\"", "scope = [\"ns\", \"opq\"]");
        deny("label-scope", &ns, &list);
    }

    #[test]
    fn ct_tel_20_duplicate_name_refused() {
        deny(
            "duplicate-name",
            &c("@lb_other_total"),
            &c("@lb_retries_total"),
        );
    }

    #[test]
    fn ct_tel_20_closed_columns_and_literal_safety() {
        let base = reg(&valid());
        assert_eq!(errs(&base), "");
        let e = |from: &str, to: &str| errs(&base.replacen(from, to, 1));
        assert!(e("type = \"counter\"", "type = \"summary\"").contains("[closed-column]"));
        assert!(e("owner_seam = \"SEAM-18\"", "owner_seam = \"TEL\"").contains("[closed-column]"));
        assert!(e("scope = \"ns\"", "scope = \"global\"").contains("[closed-column]"));
        let injected = "basis = \"x\\\" ; pub fn injected() {} //\"";
        assert!(e("basis = \"MVP §16 L1093\"", injected).contains("[closed-column]"));
        assert!(!e("[[metric]]\n", "[[metric]]\nextra = 1\n").is_empty());
    }

    /// The committed registry is valid and the committed output is what it generates (S422-R4 allow test).
    #[test]
    fn ct_tel_20_committed_registry_is_valid() {
        let root = crate::root();
        let out = generate(&root).unwrap();
        assert_eq!(out.len(), 1);
        let committed = read(&root.join(&out[0].0)).unwrap();
        assert_eq!(committed, out[0].1, "run `cargo xtask codegen`");
    }

    /// Generated consts match the TOML: each row's name, type, label keys (in order) and buckets appear in its const's
    /// block of the committed file, read as text rather than through `render`.
    #[test]
    fn ct_tel_20_generated_consts_match_the_toml() {
        let root = crate::root();
        let (r, b) = parse(
            &read(&root.join(SOURCE)).unwrap(),
            &read(&root.join(BUCKETS)).unwrap(),
        )
        .unwrap();
        let text = read(&root.join(OUT_DIR).join("metrics.rs")).unwrap();
        assert!(r.metric.len() >= 100, "the §3.12 floor has over 100 names");
        let line_of = |prefix: &str| {
            text.lines()
                .find(|l| l.starts_with(prefix))
                .unwrap_or_else(|| panic!("no line {prefix}"))
                .to_owned()
        };
        for s in &b.set {
            let want = format!(
                "pub const {}: &[f64] = {};",
                bucket_const(&s.name),
                render_bounds(&s.bounds)
            );
            assert_eq!(
                line_of(&format!("pub const {}:", bucket_const(&s.name))),
                want
            );
        }
        for m in &r.metric {
            let line = line_of(&format!(
                "pub const {}: MetricDesc = MetricDesc {{",
                const_name(&m.name)
            ));
            assert!(
                line.contains(&format!(" name: \"{}\",", m.name)),
                "{}",
                m.name
            );
            let ty = format!(" ty: {},", variant(&TYPES, &m.ty));
            assert!(line.contains(&ty), "{}: {ty}", m.name);
            let labels = line
                .split(" labels: &[")
                .nth(1)
                .unwrap()
                .split(']')
                .next()
                .unwrap();
            let got: Vec<&str> = labels.split(", ").filter(|s| !s.is_empty()).collect();
            assert_eq!(got.len(), m.labels.len(), "{}", m.name);
            for (k, g) in m.labels.iter().zip(&got) {
                let up = k.to_ascii_uppercase();
                match m.key.iter().find(|d| d.key == *k) {
                    None => assert_eq!(*g, format!("LABEL_{up}"), "{}", m.name),
                    Some(d) => {
                        assert!(g.starts_with(&format!("KEY_{up}_")), "{}: {g}", m.name);
                        let decl = line_of(&format!("const {g}: LabelDesc = "));
                        assert!(
                            decl.contains(&format!("key: \"{k}\", domain: {}", render_domain(d))),
                            "{decl}"
                        );
                    }
                }
            }
            let want = match &m.histogram_set {
                Some(s) => format!(" buckets: {},", bucket_const(s)),
                None => " buckets: &[],".to_owned(),
            };
            assert!(line.contains(&want), "{}", m.name);
        }
    }

    fn scratch(tag: &str) -> std::path::PathBuf {
        let d =
            std::env::temp_dir().join(format!("nvstx-metrics-scan-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    /// CT-TEL-20 DENY: an unregistered `tel_bogus_total` metric in a source fails the scan, naming file:line; the
    /// registered name, a histogram's series, a C symbol, a prose pattern, a glued token and a generated file pass
    /// (paired positives).
    #[test]
    fn ct_tel_20_scan_refuses_an_unregistered_name() {
        let root = scratch("deny");
        let src = root.join("services/svc/src");
        std::fs::create_dir_all(&src).unwrap();
        std::fs::create_dir_all(root.join("crates/c/src/generated")).unwrap();
        let ok = n(
            "// @tel_spans_dropped_total, @s3_x_seconds_bucket, nvstx_shim_query_api, @md_* and x@tel_y_total\n",
        );
        std::fs::write(src.join("ok.rs"), &ok).unwrap();
        std::fs::write(
            root.join("crates/c/src/generated/g.rs"),
            n("@tel_gen_total\n"),
        )
        .unwrap();
        let rows = [
            c("@tel_spans_dropped_total"),
            row(
                "@s3_x_seconds",
                "histogram",
                "seconds",
                "",
                "histogram_set = \"latency_v1\"\n",
            ),
        ];
        let (r, _) = parse(&reg(&rows), BKT).unwrap();
        let registered = exposition_names(&r);
        assert!(registered.contains(&n("@s3_x_seconds_count")));
        let found = scan_sources(&root, &registered);
        assert!(found.is_empty(), "{found:?}");
        std::fs::write(
            src.join("bad.rs"),
            n("fn f() {}\nlet x = \"@tel_bogus_total\";\n"),
        )
        .unwrap();
        let found = scan_sources(&root, &registered);
        assert_eq!(found.len(), 1, "{found:?}");
        let want = format!("services/svc/src/bad.rs:2: `{}`", n("@tel_bogus_total"));
        assert!(found[0].contains(&want), "{found:?}");
        let _ = std::fs::remove_dir_all(&root);
    }

    /// CT-TEL-20 allow: the workspace's own sources name only registered metrics.
    #[test]
    fn ct_tel_20_workspace_sources_are_registered() {
        let root = crate::root();
        let names = registered_names(&root).unwrap();
        let found = scan_sources(&root, &names);
        assert!(found.is_empty(), "{found:#?}");
    }
}
