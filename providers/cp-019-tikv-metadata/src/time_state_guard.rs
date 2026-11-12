//! nv-stx's SEAM-03 ruling (b) condition 1 (10 November 2026): the time-state methods of `TikvAuthority`
//! (`read_time_state`, `cas_time_frontier`, `with_time_writer`, and `put_node_time_status` under the same rules) are
//! CP-019-internal, and only nv-stx-storage calls them.
//! No source outside this crate and `services/nv-stx-storage/` names them, and no source anywhere gives the time bodies
//! a `Record` impl (which would open a scoped, typed path to families 0x0F, 0x16 and 0x18).
//!
//! A method cannot be re-exported under another name, so a caller elsewhere has to name it; nv-stx-storage has no
//! library target, so a storage wrapper cannot hand it on. The scan covers every non-test `.rs` file of the
//! workspace's crates, providers, services, tools and plugins, skipping the vendored client, `tests/`, `examples/`,
//! `benches/`, `fuzz/` and build output. Every needle is built with `concat!`, so the scan never finds its own source.

use std::path::{Path, PathBuf};

/// The names only CP-019 and nv-stx-storage may use.
const METHODS: [&str; 4] = [
    concat!("read_time", "_state("),
    concat!("cas_time", "_frontier("),
    concat!("with_time", "_writer("),
    concat!("put_node_time", "_status("),
];
/// A typed, scoped path to any of the bodies.
const RECORD_IMPLS: [&str; 3] = [
    concat!("Record for Time", "Policy"),
    concat!("Record for Time", "Frontier"),
    concat!("Record for NodeTime", "Status"),
];
/// The trees allowed to call the methods.
const ALLOWED: [&str; 2] = [
    "providers/cp-019-tikv-metadata/",
    "services/nv-stx-storage/",
];

fn skipped_dir(name: &str) -> bool {
    matches!(
        name,
        "vendor" | "tests" | "examples" | "benches" | "fuzz" | "target" | ".git" | "node_modules"
    )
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
        } else if p.extension().is_some_and(|x| x == "rs") {
            out.push(p);
        }
    }
}

/// The offending uses, as `path:line`.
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
        let allowed = ALLOWED.iter().any(|a| rel.starts_with(a));
        for (i, l) in text.lines().enumerate() {
            let code = l.split("//").next().unwrap_or("");
            let method = !allowed && METHODS.iter().any(|m| code.contains(m));
            if method || RECORD_IMPLS.iter().any(|r| code.contains(r)) {
                bad.push(format!("{rel}:{}", i + 1));
            }
        }
    }
    (files.len(), bad)
}

#[test]
fn only_storage_and_cp019_reach_the_time_state_methods() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let (scanned, bad) = offenders(&root);
    // harness: the scan sees the workspace, this crate's time source among it, or it proves nothing
    assert!(
        root.join("providers/cp-019-tikv-metadata/src/time_state.rs")
            .is_file(),
        "harness: the time-state source not found"
    );
    assert!(scanned > 200, "harness: only {scanned} files scanned");
    assert!(
        bad.is_empty(),
        "time state reached outside CP-019/storage: {bad:?}"
    );
}

/// The scan on a planted tree: a call from the lb and a `Record` impl anywhere are reported (DENY); calls from
/// storage and CP-019, and anything under `tests/` or `vendor/`, are not (ALLOW).
#[test]
fn the_scan_reports_a_planted_foreign_caller_and_a_record_impl() {
    let root = std::env::temp_dir().join(format!("cp019-time-guard-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let plant = |rel: &str, body: String| {
        let p = root.join(rel);
        std::fs::create_dir_all(p.parent().expect("parent")).expect("mkdir");
        std::fs::write(p, body).expect("write");
    };
    let call = format!("fn f() {{\n    a.{}None, &n).await;\n}}\n", METHODS[1]);
    plant("services/nv-stx-lb/src/x.rs", call.clone());
    plant("services/nv-stx-storage/src/time.rs", call.clone());
    plant(
        "providers/cp-019-tikv-metadata/src/y.rs",
        format!("{call}impl {} {{}}\n", RECORD_IMPLS[0]),
    );
    plant("crates/z/tests/t.rs", call.clone());
    plant("plugins/vendor/v.rs", call);
    let (scanned, bad) = offenders(&root);
    let _ = std::fs::remove_dir_all(&root);
    assert_eq!(scanned, 3, "harness: lb, storage and cp-019 sources");
    let mut bad = bad;
    bad.sort();
    assert_eq!(
        bad,
        vec![
            "providers/cp-019-tikv-metadata/src/y.rs:4".to_owned(),
            "services/nv-stx-lb/src/x.rs:2".to_owned(),
        ]
    );
}
