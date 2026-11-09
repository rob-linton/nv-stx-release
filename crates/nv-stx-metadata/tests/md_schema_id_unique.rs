//! SEAM-03 §3.5 / §3.6.11: no two MD record bodies share a `schema_id`. A reader picks the body decoder by the value
//! header's `schema_id`, so two bodies under one ID decode each other's bytes (#1669 DestinationGrant and #1655
//! JobIdempotencyEntry both took 0x0321).
//!
//! The oracle is the source text, not a list: every `.rs` file under `src/records/` is scanned for each
//! `const <NAME>SCHEMA_ID: u16 = <value>;`. A `pub const FOO_SCHEMA_ID` with a literal is a named ID; a
//! `const SCHEMA_ID` inside `impl Body for T` is body `T`, its value a literal or a named ID. Every body and every named
//! ID no body references is one claim, and each claimed value must be claimed once. The scan must also find one
//! `const SCHEMA_ID` per `impl Body for`, so a declaration it cannot parse fails the test instead of escaping it.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

fn rs_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let mut entries: Vec<PathBuf> = std::fs::read_dir(dir)
        .unwrap_or_else(|e| panic!("read_dir {}: {e}", dir.display()))
        .map(|e| e.unwrap().path())
        .collect();
    entries.sort();
    for p in entries {
        if p.is_dir() {
            rs_files(&p, out);
        } else if p.extension().is_some_and(|x| x == "rs") {
            out.push(p);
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
    /// `FOO_SCHEMA_ID`, or `SCHEMA_ID` for a `Body` impl's associated constant.
    name: String,
    /// The `impl Body for T` type when `name` is `SCHEMA_ID`.
    body: Option<String>,
    value: Value,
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

/// Every `SCHEMA_ID: u16` declaration in `src/records/`, and the number of `impl Body for` sites seen.
fn scan() -> (Vec<Decl>, usize) {
    let manifest = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let dir = manifest.join("src/records");
    let mut files = Vec::new();
    rs_files(&dir, &mut files);
    assert!(!files.is_empty(), "no .rs file under {}", dir.display());
    let (mut decls, mut impls) = (Vec::new(), 0usize);
    for f in files {
        let rel = f.strip_prefix(&manifest).unwrap().display().to_string();
        let text = std::fs::read_to_string(&f).unwrap();
        let mut body: Option<String> = None;
        for (i, line) in text.lines().enumerate() {
            let at = format!("{rel}:{}", i + 1);
            let t = line.trim_start();
            if t.starts_with("//") {
                continue;
            }
            if let Some(rest) = t.strip_prefix("impl Body for ") {
                impls += 1;
                let ty: String = rest
                    .chars()
                    .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                    .collect();
                body = Some(ty);
            } else if t.starts_with("impl ") || t.starts_with("impl<") {
                body = None;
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
            let body =
                if name == "SCHEMA_ID" {
                    Some(body.clone().unwrap_or_else(|| {
                        panic!("{at}: `const SCHEMA_ID` outside `impl Body for`")
                    }))
                } else {
                    None
                };
            decls.push(Decl {
                name,
                body,
                value,
                at,
            });
        }
    }
    (decls, impls)
}

/// `schema_id -> claims` (a claim is a body, or a named ID no scanned body references).
fn claims(decls: &[Decl]) -> BTreeMap<u16, Vec<String>> {
    let mut named: BTreeMap<&str, (&Decl, u16)> = BTreeMap::new();
    for d in decls.iter().filter(|d| d.body.is_none()) {
        let Value::Lit(v) = d.value else {
            panic!("{}: named ID {} is an alias, not a literal", d.at, d.name);
        };
        assert!(
            named.insert(d.name.as_str(), (d, v)).is_none(),
            "{}: named ID {} declared twice",
            d.at,
            d.name
        );
    }
    let mut out: BTreeMap<u16, Vec<String>> = BTreeMap::new();
    let mut used = BTreeSet::new();
    for d in decls.iter().filter(|d| d.body.is_some()) {
        let body = d.body.as_deref().unwrap();
        let (v, via) = match &d.value {
            Value::Lit(v) => (*v, String::new()),
            Value::Ref(n) => {
                let (nd, v) = named.get(n.as_str()).unwrap_or_else(|| {
                    panic!("{}: {body} names {n}, not declared under src/records", d.at)
                });
                used.insert(n.clone());
                (*v, format!(" = {n} ({})", nd.at))
            }
        };
        out.entry(v)
            .or_default()
            .push(format!("{body}{via} ({})", d.at));
    }
    for (n, (d, v)) in &named {
        if !used.contains(*n) {
            out.entry(*v).or_default().push(format!("{n} ({})", d.at));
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
        "{impls} `impl Body for` sites but {bodies} `const SCHEMA_ID` declarations were parsed"
    );
    let by_id = claims(&decls);
    let total: usize = by_id.values().map(Vec::len).sum();
    // a floor, not a list: main had 36 bodies and 38 claims when this test landed; a broken scan finds far fewer
    assert!(
        total >= 30,
        "only {total} schema_id claims found under src/records"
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
