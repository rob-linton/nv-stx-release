//! SEAM-03 §3.5 / §3.6.11: no two MD record bodies share a `schema_id`. A reader picks the body decoder by the value
//! header's `schema_id`, so two bodies under one ID decode each other's bytes (#1669 DestinationGrant and #1655
//! JobIdempotencyEntry both took 0x0321).
//!
//! The oracle is the source text, not a list: every `.rs` file of the workspace (`crates/`, `providers/`, `plugins/`,
//! `services/`; `target/` and dot directories skipped) is scanned for each `const <NAME>SCHEMA_ID: u16 = <value>;`, so
//! a body declared outside `src/records` (CP-019's `READ_LEASE_SCHEMA_ID`) is checked too. A `pub const FOO_SCHEMA_ID`
//! with a literal is a named ID; a `const SCHEMA_ID` inside an MD `impl Body for T` is body `T`, its value a literal or
//! a named ID. An `impl Body for` is MD's only in a crate whose nearest Cargo.toml is nv-stx-metadata's or depends on
//! it (nv-stx-kms-proto has its own prost `Body` trait). An associated `const SCHEMA_ID` outside an MD `Body` impl (a
//! `Record` impl's alias) is not a claim, and a literal there fails the test. Every body and every named ID no body
//! references is one claim, and each claimed value must be claimed once. The scan must also find one `const SCHEMA_ID`
//! per MD `impl Body for`, so a declaration it cannot parse fails the test instead of escaping it. tests/ directories
//! and `#[cfg(test)]` code are scanned, not skipped: none declares a schema_id today, and a fake that shared one would
//! fail here (closed) rather than escape. `tools/fixture-ref/md_registry.py` (`schema_id_dups`) runs the same scan.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

const SCAN_ROOTS: [&str; 4] = ["crates", "providers", "plugins", "services"];

/// The one same-value mirror the scan accepts: nv-stx-telemetry's AuditBatch writer declares the SEAM-18 body's id
/// (0x1201) that `records/audit_batch.rs` declares for MD family 0x90. Both entries must be present with one value,
/// and the pair is one claim. Any other name declared twice, or this one with two values, fails. Never widen this.
const MIRROR: [(&str, &str); 2] = [
    (
        "crates/nv-stx-metadata/src/records/audit_batch.rs",
        "AUDIT_BATCH_SCHEMA_ID",
    ),
    (
        "crates/nv-stx-telemetry/src/audit/batch.rs",
        "AUDIT_BATCH_SCHEMA_ID",
    ),
];

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .unwrap()
}

/// Whether a Cargo.toml is nv-stx-metadata's or names it as a dependency.
fn names_md(cargo_toml: &Path) -> bool {
    std::fs::read_to_string(cargo_toml)
        .unwrap()
        .lines()
        .map(str::trim_start)
        .any(|l| {
            l.strip_prefix("nv-stx-metadata")
                .is_some_and(|r| r.trim_start().starts_with(['=', '.']))
                || l.replace(' ', "") == "name=\"nv-stx-metadata\""
        })
}

/// Every `.rs` file under `dir`, with whether its nearest Cargo.toml makes it an MD crate.
fn rs_files(dir: &Path, md_crate: bool, out: &mut Vec<(PathBuf, bool)>) {
    let manifest = dir.join("Cargo.toml");
    let md_crate = if manifest.is_file() {
        names_md(&manifest)
    } else {
        md_crate
    };
    let mut entries: Vec<PathBuf> = std::fs::read_dir(dir)
        .unwrap_or_else(|e| panic!("read_dir {}: {e}", dir.display()))
        .map(|e| e.unwrap().path())
        .collect();
    entries.sort();
    for p in entries {
        let name = p.file_name().unwrap().to_string_lossy().into_owned();
        if p.is_dir() {
            if name != "target" && !name.starts_with('.') {
                rs_files(&p, md_crate, out);
            }
        } else if p.extension().is_some_and(|x| x == "rs") {
            out.push((p, md_crate));
        }
    }
}

#[derive(Debug)]
enum Value {
    Lit(u16),
    Ref(String),
}

#[derive(Debug)]
struct Decl {
    /// `FOO_SCHEMA_ID`, or `SCHEMA_ID` for an MD `Body` impl's associated constant.
    name: String,
    /// The `impl Body for T` type when `name` is `SCHEMA_ID`.
    body: Option<String>,
    value: Value,
    /// Workspace-relative path of the declaring file.
    file: String,
    at: String,
}

fn parse_value(raw: &str, at: &str) -> Value {
    let v = raw.trim().replace('_', "");
    if let Some(hex) = v.strip_prefix("0x").or_else(|| v.strip_prefix("0X")) {
        return Value::Lit(
            u16::from_str_radix(hex, 16).unwrap_or_else(|e| panic!("{at}: bad hex {raw:?}: {e}")),
        );
    }
    if v.chars().all(|c| c.is_ascii_digit()) && !v.is_empty() {
        return Value::Lit(
            v.parse()
                .unwrap_or_else(|e| panic!("{at}: bad int {raw:?}: {e}")),
        );
    }
    // a path to a named ID (`FOO_SCHEMA_ID`, `super::foo::FOO_SCHEMA_ID`); the scanned set must resolve it
    let last = raw.trim().rsplit("::").next().unwrap().trim().to_string();
    assert!(
        !last.is_empty() && last.chars().all(|c| c.is_ascii_alphanumeric() || c == '_'),
        "{at}: SCHEMA_ID value {raw:?} is neither a literal nor a constant name"
    );
    Value::Ref(last)
}

fn ident(s: &str) -> &str {
    let end = s
        .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '$'))
        .unwrap_or(s.len());
    &s[..end]
}

/// `(trait, type)` of an `impl [<..>] [path::]Trait for Type` line; `None` for an inherent impl or any other line.
fn impl_trait(t: &str) -> Option<(&str, &str)> {
    let mut rest = t.strip_prefix("impl")?;
    if let Some(generics) = rest.strip_prefix('<') {
        rest = &generics[generics.find('>')? + 1..];
    } else if !rest.starts_with(char::is_whitespace) {
        return None;
    }
    let rest = rest.trim_start();
    let path = ident_path(rest);
    let after = rest[path.len()..].trim_start().strip_prefix("for")?;
    if !after.starts_with(char::is_whitespace) {
        return None;
    }
    let ty = ident(after.trim_start());
    let tr = path.rsplit("::").next().unwrap();
    (!tr.is_empty() && !ty.is_empty()).then_some((tr, ty))
}

/// The leading `a::b::C` path of `s`.
fn ident_path(s: &str) -> &str {
    let end = s
        .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == ':'))
        .unwrap_or(s.len());
    &s[..end]
}

/// Every `SCHEMA_ID: u16` declaration in the workspace, and the number of MD `impl Body for` sites seen.
fn scan() -> (Vec<Decl>, usize) {
    let root = root();
    let mut files = Vec::new();
    for top in SCAN_ROOTS {
        rs_files(&root.join(top), false, &mut files);
    }
    assert!(!files.is_empty(), "no .rs file under {}", root.display());
    let (mut decls, mut impls) = (Vec::new(), 0usize);
    for (f, md_crate) in files {
        let rel = f.strip_prefix(&root).unwrap().display().to_string();
        let text = std::fs::read_to_string(&f).unwrap();
        let mut body: Option<String> = None;
        for (i, line) in text.lines().enumerate() {
            let at = format!("{rel}:{}", i + 1);
            let t = line.trim_start();
            if t.starts_with("//") {
                continue;
            }
            match impl_trait(t) {
                Some(("Body", ty)) if md_crate => {
                    impls += 1;
                    body = Some(ty.to_string());
                }
                _ if t.starts_with("impl ") || t.starts_with("impl<") => body = None,
                _ => {}
            }
            let Some(colon) = t.find(": u16 =") else {
                continue;
            };
            let Some(kw) = t[..colon].rfind("const ") else {
                continue;
            };
            let name = t[kw + "const ".len()..colon].trim().to_string();
            if !name.ends_with("SCHEMA_ID") {
                continue;
            }
            let tail = &t[colon + ": u16 =".len()..];
            let semi = tail
                .find(';')
                .unwrap_or_else(|| panic!("{at}: {name} declaration does not end on its line"));
            let value = parse_value(&tail[..semi], &at);
            if name == "SCHEMA_ID" && body.is_none() {
                // a `Record` (or other trait) impl's alias of an ID declared elsewhere: not a claim
                assert!(
                    matches!(value, Value::Ref(_)),
                    "{at}: literal `const SCHEMA_ID` outside an MD `impl Body for`"
                );
                continue;
            }
            let body = (name == "SCHEMA_ID").then(|| body.clone().unwrap());
            decls.push(Decl {
                name,
                body,
                value,
                file: rel.clone(),
                at,
            });
        }
    }
    (decls, impls)
}

/// `schema_id -> claims` (a claim is a body, or a named ID no scanned body references).
fn claims(decls: &[Decl]) -> BTreeMap<u16, Vec<String>> {
    let mut named: BTreeMap<&str, Vec<(&Decl, u16)>> = BTreeMap::new();
    for d in decls.iter().filter(|d| d.body.is_none()) {
        let Value::Lit(v) = d.value else {
            panic!("{}: named ID {} is an alias, not a literal", d.at, d.name);
        };
        named.entry(d.name.as_str()).or_default().push((d, v));
    }
    let mirror: BTreeSet<(&str, &str)> = MIRROR.into_iter().collect();
    for (n, ds) in &named {
        if ds.len() > 1 {
            let sites: BTreeSet<(&str, &str)> =
                ds.iter().map(|(d, _)| (d.file.as_str(), *n)).collect();
            let ats: Vec<&str> = ds.iter().map(|(d, _)| d.at.as_str()).collect();
            assert!(
                sites == mirror && ds.len() == 2 && ds[0].1 == ds[1].1,
                "named ID {n} declared {} times: {}",
                ds.len(),
                ats.join("; ")
            );
        }
    }
    let mut out: BTreeMap<u16, Vec<String>> = BTreeMap::new();
    let mut used = BTreeSet::new();
    for d in decls.iter().filter(|d| d.body.is_some()) {
        let body = d.body.as_deref().unwrap();
        let (v, via) = match &d.value {
            Value::Lit(v) => (*v, String::new()),
            Value::Ref(n) => {
                let ds = named.get(n.as_str()).unwrap_or_else(|| {
                    panic!(
                        "{}: {body} names {n}, not declared in {}",
                        d.at,
                        SCAN_ROOTS.join(", ")
                    )
                });
                used.insert(n.clone());
                (ds[0].1, format!(" = {n} ({})", ds[0].0.at))
            }
        };
        out.entry(v)
            .or_default()
            .push(format!("{body}{via} ({})", d.at));
    }
    for (n, ds) in &named {
        if !used.contains(*n) {
            // the MIRROR pair has one value (asserted above): one claim naming both sites
            let ats: Vec<&str> = ds.iter().map(|(d, _)| d.at.as_str()).collect();
            out.entry(ds[0].1)
                .or_default()
                .push(format!("{n} ({})", ats.join(" = ")));
        }
    }
    out
}

#[test]
fn every_md_body_schema_id_is_unique() {
    let (decls, impls) = scan();
    let bodies = decls.iter().filter(|d| d.body.is_some()).count();
    assert_eq!(
        bodies, impls,
        "{impls} MD `impl Body for` sites but {bodies} `const SCHEMA_ID` declarations were parsed"
    );
    let by_id = claims(&decls);
    let total: usize = by_id.values().map(Vec::len).sum();
    // a floor, not a list: main had 36 bodies and 38 claims when this test landed; a broken scan finds far fewer
    assert!(
        total >= 30,
        "only {total} schema_id claims found in {}",
        SCAN_ROOTS.join(", ")
    );
    let dups: Vec<String> = by_id
        .iter()
        .filter(|(_, c)| c.len() > 1)
        .map(|(id, c)| {
            format!(
                "schema_id 0x{id:04X} claimed by {}: {}",
                c.len(),
                c.join("; ")
            )
        })
        .collect();
    assert!(
        dups.is_empty(),
        "duplicate MD body schema_id (SEAM-03 §3.5):\n{}",
        dups.join("\n")
    );
}

#[test]
fn impl_lines_parse() {
    assert_eq!(impl_trait("impl Body for Foo {"), Some(("Body", "Foo")));
    assert_eq!(
        impl_trait("impl crate::records::Body for Foo {"),
        Some(("Body", "Foo"))
    );
    assert_eq!(
        impl_trait("impl<T: X> Record for $body {"),
        Some(("Record", "$body"))
    );
    assert_eq!(impl_trait("impl Foo {"), None);
    assert_eq!(impl_trait("implement Body for Foo"), None);
}
