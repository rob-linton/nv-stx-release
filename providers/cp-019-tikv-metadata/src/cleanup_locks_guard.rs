//! Vendored tikv-client patch 0007 (XO, 9 November 2026): `cleanup_locks` forces lock resolution whatever a lock's TTL
//! (GC semantics: it rolls back running transactions), so it is safe only below a GC safepoint or for a provably dead
//! owner. No product source may call it outside the GC (`gc_safepoint.rs`, which reaches it through the client's
//! `gc`) or bed-only code (a function under `#[cfg(feature = "bed-config-source")]`).
//!
//! The scan covers every non-test `.rs` file of the workspace's crates, providers, services, tools and plugins. It
//! skips the vendored client itself, `tests/`, `examples/` (the tikv-pd-fit scenarios), `benches/`, `fuzz/`, build
//! output and test modules (`*tests.rs`, `test_doubles.rs`). Every needle is built with `concat!`, so the scan never
//! finds its own source.

use std::path::{Path, PathBuf};

/// The call this guard watches.
const CALL: &str = concat!("cleanup", "_locks(");
/// The bed-only gate a calling function must carry.
const BED_ONLY: &str = concat!("cfg(feature = \"bed", "-config-source\")");
/// The one GC source allowed to reach it.
const GC: &str = "providers/cp-019-tikv-metadata/src/gc_safepoint.rs";

fn skipped_dir(name: &str) -> bool {
    matches!(
        name,
        "vendor" | "tests" | "examples" | "benches" | "fuzz" | "target" | ".git" | "node_modules"
    )
}

fn skipped_file(name: &str) -> bool {
    name.ends_with("tests.rs") || name == "test_doubles.rs"
}

fn rs_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for e in entries.flatten() {
        let p = e.path();
        let name = e.file_name().to_string_lossy().into_owned();
        if p.is_dir() {
            if !skipped_dir(&name) {
                rs_files(&p, out);
            }
        } else if p.extension().is_some_and(|x| x == "rs") && !skipped_file(&name) {
            out.push(p);
        }
    }
}

/// Whether the function enclosing line `at` carries the bed-only gate: the nearest `fn` signature at or above it,
/// then the attribute and doc lines directly above that signature.
fn in_bed_only_fn(lines: &[&str], at: usize) -> bool {
    let Some(sig) = (0..=at).rev().find(|&i| {
        let t = lines[i].trim_start();
        [
            "fn ",
            "async fn ",
            "pub fn ",
            "pub async fn ",
            "pub(crate) fn ",
            "pub(crate) async fn ",
        ]
        .iter()
        .any(|p| t.starts_with(p))
    }) else {
        return false;
    };
    lines[..sig]
        .iter()
        .rev()
        .take_while(|l| {
            let t = l.trim_start();
            t.starts_with("#[") || t.starts_with("///")
        })
        .any(|l| l.contains(BED_ONLY))
}

/// The calls outside the GC and outside bed-only functions, as `path:line`.
fn offenders(root: &Path) -> (usize, Vec<String>) {
    let mut files = Vec::new();
    for top in ["crates", "providers", "services", "tools", "plugins"] {
        rs_files(&root.join(top), &mut files);
    }
    let mut bad = Vec::new();
    for f in &files {
        let rel = f
            .strip_prefix(root)
            .unwrap_or(f)
            .to_string_lossy()
            .into_owned();
        let Ok(text) = std::fs::read_to_string(f) else {
            continue;
        };
        if rel == GC || !text.contains(CALL) {
            continue;
        }
        let lines: Vec<&str> = text.lines().collect();
        for (i, l) in lines.iter().enumerate() {
            let code = l.split("//").next().unwrap_or("");
            if code.contains(CALL) && !in_bed_only_fn(&lines, i) {
                bad.push(format!("{rel}:{}", i + 1));
            }
        }
    }
    (files.len(), bad)
}

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

#[test]
fn no_product_code_calls_cleanup_locks_outside_gc_or_bed_only_code() {
    let root = workspace_root();
    let (scanned, bad) = offenders(&root);
    // harness: the scan sees the workspace (the GC source and this crate's sources among them), or it proves nothing
    assert!(root.join(GC).is_file(), "harness: {GC} not found");
    assert!(scanned > 200, "harness: only {scanned} files scanned");
    assert!(
        bad.is_empty(),
        "cleanup_locks (GC semantics, vendored patch 0007) called outside the GC or bed-only code: {bad:?}"
    );
}

/// The whole scan on a planted tree: an ungated product call is reported (DENY); the same call in the GC source, a
/// bed-only function, `tests/`, `examples/` and `vendor/` is not (ALLOW).
#[test]
fn the_scan_reports_a_planted_ungated_call_and_nothing_else() {
    let root = std::env::temp_dir().join(format!("cp019-cleanup-guard-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let call = format!("    c.{CALL}r, &ts, o).await;\n");
    let plant = |rel: &str, body: String| {
        let p = root.join(rel);
        std::fs::create_dir_all(p.parent().expect("parent")).expect("mkdir");
        std::fs::write(p, body).expect("write");
    };
    let ungated = format!("async fn product() {{\n{call}}}\n");
    plant("services/x/src/lib.rs", ungated.clone());
    plant(GC, ungated.clone());
    plant(
        "crates/y/src/bed.rs",
        format!("#[{BED_ONLY}]\nasync fn bed() {{\n{call}}}\n"),
    );
    plant("crates/y/tests/t.rs", ungated.clone());
    plant("providers/z/examples/e.rs", ungated.clone());
    plant("plugins/vendor/v.rs", ungated);
    let (scanned, bad) = offenders(&root);
    let _ = std::fs::remove_dir_all(&root);
    assert_eq!(scanned, 3, "harness: lib.rs, the GC source and bed.rs");
    assert_eq!(bad, vec!["services/x/src/lib.rs:2".to_owned()]);
}

/// The rule's two halves on synthetic sources: a call in an ungated function is refused (DENY); the same call under
/// the bed-only gate, or with a doc comment between the gate and the signature, is accepted (ALLOW).
#[test]
fn the_guard_refuses_an_ungated_call_and_accepts_a_bed_only_one() {
    let call = format!("        self.client.{CALL}range, &ts, o).await");
    let ungated = [
        "impl X {",
        "    pub async fn resolve(&self) {",
        call.as_str(),
        "    }",
        "}",
    ];
    assert!(!in_bed_only_fn(&ungated, 2), "DENY: an ungated call");
    let gate = format!("    #[{BED_ONLY}]");
    let gated = [
        "impl X {",
        "    /// Bed only.",
        gate.as_str(),
        "    /// More doc.",
        "    pub async fn resolve(&self) {",
        call.as_str(),
        "    }",
        "}",
    ];
    assert!(in_bed_only_fn(&gated, 5), "ALLOW: a bed-only call");
    // a gate on an earlier function does not cover a later ungated one
    let earlier = [
        gate.as_str(),
        "    pub fn bed() {}",
        "",
        "    pub async fn product(&self) {",
        call.as_str(),
        "    }",
    ];
    assert!(
        !in_bed_only_fn(&earlier, 4),
        "DENY: the gate of another function"
    );
}
