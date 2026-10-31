//! `cargo xtask consumers <symbol>` (SEAM-01 §3.20, §3.21; INV-WS-27): the existing tests and reverse dependencies a
//! verification manifest must name and rerun (MVP §18 L1270).

use crate::layers::rust_sources;
use crate::util::{rel, strip_rust_noncode};
use crate::workspace::Workspace;
use anyhow::Result;
use regex::Regex;
use serde_json::json;
use std::collections::BTreeSet;
use std::path::Path;

/// Finds definitions, users and test users of `symbol`, and the reverse dependencies of the defining packages.
pub fn find(ws: &Workspace, root: &Path, symbol: &str) -> Result<serde_json::Value> {
    let word = Regex::new(&format!(r"\b{}\b", regex::escape(symbol)))?;
    let def = Regex::new(&format!(
        r"\b(struct|enum|trait|fn|type|const|static|mod|union|macro_rules!)\s+{}\b",
        regex::escape(symbol)
    ))?;
    let mut defining = BTreeSet::new();
    let mut users = BTreeSet::new();
    let mut tests = BTreeSet::new();
    for p in ws.pkgs.values() {
        for (path, text) in rust_sources(&p.dir) {
            let code = strip_rust_noncode(&text);
            if !word.is_match(&code) {
                continue;
            }
            let r = rel(root, Path::new(&path));
            if def.is_match(&code) {
                defining.insert(p.name.clone());
            }
            if r.contains("/tests/") || r.contains("/benches/") || code.contains("#[cfg(test)]") {
                tests.insert(r.clone());
            }
            users.insert(r);
        }
    }
    let mut rdeps = BTreeSet::new();
    for d in &defining {
        for p in ws.pkgs.values() {
            if p.name != *d && ws.fp_closure(&p.name).contains(d) {
                rdeps.insert(p.name.clone());
            }
        }
    }
    Ok(json!({
        "symbol": symbol,
        "command": format!("cargo xtask consumers {symbol}"),
        "defined_in": defining,
        "reverse_dependencies": rdeps,
        "test_files": tests,
        "files": users,
    }))
}

/// Entry point: prints the JSON fragment for `existing_consumers`.
#[allow(clippy::print_stdout)] // CLI output
pub fn run(root: &Path, symbol: &str) -> Result<bool> {
    let ws = Workspace::load(root)?;
    println!(
        "{}",
        serde_json::to_string_pretty(&find(&ws, root, symbol)?)?
    );
    Ok(true)
}
