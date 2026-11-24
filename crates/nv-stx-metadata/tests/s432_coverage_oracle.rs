//! S4.32 S5a, the per-BINARY oracle for RecordDirectory `0x22` field 16 (`coverage`), the SEAM-03 grant's condition (a):
//! the floor gate (ClusterMembership `protocol_floor` >= 4) covers only processes that join that record, which is
//! nv-stx-storage alone, so no other shipped binary may reach a 0x22 body decode.
//!
//! - **Who names 0x22 bodies.** Every workspace member's non-test source is scanned for the names a 0x22 body decode
//!   needs in the caller: the type itself, or one of nv-stx-metadata's entry points that decode it for the caller
//!   (`pin_record`, `directory_census_page`, `scan_directory_census`, `CensusPage`). Rust generics decode only a type
//!   the caller names, and nv-stx-metadata has no decoder keyed by a runtime family or schema id; the files in
//!   nv-stx-metadata itself that name 0x22 are pinned, so a new dispatcher there shows up here.
//! - **Who links them.** Each binary package's closure over normal (and target) dependencies, read from the workspace
//!   manifests (the same edges `cargo tree -e normal` prints), must not reach a naming crate unless the binary is
//!   gated. Linking nv-stx-metadata alone (the lb, the agent, CP-023) reaches only key layouts and other families.
//! - **No writer.** Nothing outside the record's own module names `ProtectionCoverage`, `CoverageLevel` or
//!   `coverage_writable` yet (S5 adds the writer, behind `coverage_writable`).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn table(path: &Path) -> toml::Table {
    std::fs::read_to_string(path)
        .unwrap_or_else(|e| panic!("{}: {e}", path.display()))
        .parse()
        .unwrap()
}

struct Package {
    dir: String,
    deps: BTreeSet<String>,
    bin: bool,
}

/// Every workspace member: its directory, its normal and target dependency names (renames resolved) and whether it
/// builds a binary.
fn packages() -> BTreeMap<String, Package> {
    let ws = table(&root().join("Cargo.toml"));
    let ws = ws["workspace"].as_table().unwrap();
    let ws_deps = ws.get("dependencies").and_then(|d| d.as_table());
    let mut out = BTreeMap::new();
    for m in ws["members"].as_array().unwrap() {
        let dir = m.as_str().unwrap().to_string();
        let t = table(&root().join(&dir).join("Cargo.toml"));
        let name = t["package"]["name"].as_str().unwrap().to_string();
        let mut tables: Vec<&toml::Table> = t
            .get("dependencies")
            .and_then(|d| d.as_table())
            .into_iter()
            .collect();
        if let Some(targets) = t.get("target").and_then(|d| d.as_table()) {
            for v in targets.values() {
                tables.extend(v.get("dependencies").and_then(|d| d.as_table()));
            }
        }
        let mut deps = BTreeSet::new();
        for tb in tables {
            for (k, v) in tb {
                let renamed = v.get("package").and_then(|p| p.as_str()).or_else(|| {
                    let inherited = v.get("workspace").and_then(|w| w.as_bool()) == Some(true);
                    ws_deps
                        .filter(|_| inherited)
                        .and_then(|d| d.get(k))
                        .and_then(|d| d.get("package"))
                        .and_then(|p| p.as_str())
                });
                deps.insert(renamed.unwrap_or(k).to_string());
            }
        }
        let src = root().join(&dir).join("src");
        let bin = t.contains_key("bin") || src.join("main.rs").exists() || src.join("bin").is_dir();
        out.insert(name, Package { dir, deps, bin });
    }
    out
}

fn closure(all: &BTreeMap<String, Package>, from: &str) -> BTreeSet<String> {
    let mut seen = BTreeSet::new();
    let mut stack = vec![from.to_string()];
    while let Some(p) = stack.pop() {
        if !seen.insert(p.clone()) {
            continue;
        }
        stack.extend(
            all[&p]
                .deps
                .iter()
                .filter(|d| all.contains_key(*d))
                .cloned(),
        );
    }
    seen
}

/// A test-only file by the workspace's naming (`tests.rs`, `*_tests.rs`, `tests_*.rs`, or under a `tests` / `*_tests`
/// directory).
fn test_file(rel: &Path) -> bool {
    let parts: Vec<String> = rel
        .iter()
        .map(|c| c.to_string_lossy().into_owned())
        .collect();
    let (file, dirs) = parts.split_last().unwrap();
    file == "tests.rs"
        || file.ends_with("_tests.rs")
        || file.starts_with("tests_")
        || dirs.iter().any(|d| d == "tests" || d.ends_with("_tests"))
}

fn rs_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(rd) = std::fs::read_dir(dir) else {
        return;
    };
    for e in rd {
        let p = e.unwrap().path();
        if p.is_dir() {
            rs_files(&p, out);
        } else if p.extension().is_some_and(|x| x == "rs") {
            out.push(p);
        }
    }
}

fn word(code: &str, w: &str) -> bool {
    code.match_indices(w).any(|(i, _)| {
        let ident = |c: char| c.is_ascii_alphanumeric() || c == '_';
        !code[..i].chars().next_back().is_some_and(ident)
            && !code[i + w.len()..].chars().next().is_some_and(ident)
    })
}

/// Per package, the non-test source files (relative to the repository) whose code (comments dropped) names a word of
/// `words`.
fn naming(all: &BTreeMap<String, Package>, words: &[&str]) -> BTreeMap<String, BTreeSet<String>> {
    let mut out: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for (name, p) in all {
        let src = root().join(&p.dir).join("src");
        let mut files = Vec::new();
        rs_files(&src, &mut files);
        for f in files {
            if test_file(f.strip_prefix(&src).unwrap()) {
                continue;
            }
            let text = std::fs::read_to_string(&f).unwrap();
            if text.lines().any(|l| {
                let code = l.split("//").next().unwrap_or("");
                words.iter().any(|w| word(code, w))
            }) {
                let rel = format!("{}/src/{}", p.dir, f.strip_prefix(&src).unwrap().display());
                out.entry(name.clone()).or_default().insert(rel);
            }
        }
    }
    out
}

/// The names a 0x22 body decode needs in its caller.
const DECODE_NAMES: [&str; 5] = [
    "RecordDirectoryEntry",
    "pin_record",
    "directory_census_page",
    "scan_directory_census",
    "CensusPage",
];
/// The record's owner: it defines the decoder and decodes only for a caller that names it.
const OWNER: &str = "nv-stx-metadata";
/// The binaries the protocol floor gates: those that join the ClusterMembership record.
const GATED: [&str; 1] = ["nv-stx-storage"];

#[test]
fn s432_s5a_only_gated_binaries_reach_a_0x22_body_decode() {
    let all = packages();
    let named = naming(&all, &DECODE_NAMES);
    // the crates that name 0x22 bodies, as on main at 40e2d93c17 (a new one is a reviewed change to this list)
    let callers: BTreeSet<&str> = named
        .keys()
        .map(String::as_str)
        .filter(|n| *n != OWNER)
        .collect();
    assert_eq!(
        callers,
        BTreeSet::from([
            "nv-stx-cp-019-tikv-metadata",
            "nv-stx-object-io",
            "nv-stx-storage"
        ]),
        "the crates naming 0x22 body decodes changed: {named:?}"
    );
    // inside the owner: the record module, the trait impls and census, the pin path; no family-keyed dispatcher
    assert_eq!(
        named[OWNER],
        BTreeSet::from([
            "crates/nv-stx-metadata/src/authority.rs".to_string(),
            "crates/nv-stx-metadata/src/record_pins.rs".to_string(),
            "crates/nv-stx-metadata/src/records/record_directory.rs".to_string(),
        ]),
        "a new 0x22 decode path inside nv-stx-metadata"
    );
    let mut reaching = BTreeSet::new();
    for (name, p) in &all {
        if !p.bin {
            continue;
        }
        let reach: BTreeSet<&String> = closure(&all, name)
            .iter()
            .filter(|c| callers.contains(c.as_str()))
            .map(|c| named.get_key_value(c).unwrap().0)
            .collect();
        if !reach.is_empty() {
            assert!(
                GATED.contains(&name.as_str()),
                "binary {name} reaches a 0x22 body decode through {reach:?} but is not in the protocol floor gate"
            );
            reaching.insert(name.clone());
        }
    }
    // non-vacuity: storage reaches it, and the lb links the owner (so the check is a real one) without reaching it
    assert_eq!(reaching, BTreeSet::from(["nv-stx-storage".to_string()]));
    for b in ["nv-stx-lb", "nv-stx-agent", "nv-stx-cp-023-admin"] {
        assert!(all[b].bin, "{b}");
        assert!(closure(&all, b).contains(OWNER), "{b} links {OWNER}");
    }
    // the SEAM-03 grant names these two (the lb links both): neither links the owner, so neither can decode a 0x22 body
    for c in ["nv-stx-transport", "nv-stx-kernel-buffers"] {
        assert!(closure(&all, "nv-stx-lb").contains(c), "the lb links {c}");
        assert!(!closure(&all, c).contains(OWNER), "{c} links {OWNER}");
    }
}

#[test]
fn s432_s5a_no_writer_sets_coverage() {
    let all = packages();
    let named = naming(
        &all,
        &[
            "ProtectionCoverage",
            "CoverageLevel",
            "coverage_writable",
            "stripe_coverage_writable",
        ],
    );
    // S4.32 S5e part 3 (nv-stx7 condition (i)): exactly two non-test paths outside the owner: the storage EC write path
    // BUILDS field 16 (behind coverage_writable / stripe_coverage_writable, after the W6 re-check), and the publication
    // passes it through into the row, never computing one. S4.32 S6e (the reprotect steps, SEAM-03 ruling of 24 November
    // 2026): the EC rebuild and the copies conversion also BUILD a stripe row's field 16, each only behind
    // stripe_coverage_writable(protocol_floor) (floor >= 5), as the PUT path does
    assert_eq!(
        named,
        BTreeMap::from([
            (
                OWNER.to_string(),
                BTreeSet::from([
                    "crates/nv-stx-metadata/src/records/record_directory.rs".to_string()
                ])
            ),
            (
                "nv-stx-object-io".to_string(),
                BTreeSet::from(["crates/nv-stx-object-io/src/pipeline/publication.rs".to_string()])
            ),
            (
                "nv-stx-storage".to_string(),
                BTreeSet::from([
                    "services/nv-stx-storage/src/exec/ec.rs".to_string(),
                    "services/nv-stx-storage/src/exec/reprotect/convert.rs".to_string(),
                    "services/nv-stx-storage/src/exec/reprotect/ec_rebuild.rs".to_string(),
                ])
            ),
        ]),
        "field 16 named outside its places: exec/ec.rs and the S6e reprotect steps build it, publication.rs only passes it through"
    );
}
