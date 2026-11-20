//! nv-stx's SEAM-03 ruling (b) condition 1 (10 November 2026): the time-state methods of `TikvAuthority`
//! (`read_time_state`, `cas_time_frontier`, `with_time_writer`, and `put_node_time_status` under the same rules) are
//! CP-019-internal, and only nv-stx-storage calls them.
//! No source outside this crate and `services/nv-stx-storage/` names them, and no source anywhere gives the time bodies
//! a `Record` impl (which would open a scoped, typed path to families 0x0F, 0x16 and 0x18).
//!
//! Test-clock slice (a) (nv-stx5's SEAM-03 condition 3, 19 November 2026): the test-clock inspect and discard are
//! narrower still. Only storage's `system.time.test_clock_frontier` handler (`services/nv-stx-storage/src/scc_metadata/
//! test_clock_frontier*`) names the two methods, never the lb adapter, a records route or any other storage file; and
//! only that handler and the agent's production re-entry client (`services/nv-stx-agent/src/devmode/test_clock*`) name
//! the operation, so no other agent path (a route, a relay) can send it.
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
/// Test clock (a): the inspect and discard methods, named only by CP-019 and storage's one handler.
const DISCARD_METHODS: [&str; 2] = [
    concat!("inspect_test_clock", "_frontier("),
    concat!("discard_test_clock", "_frontier("),
];
/// The paths allowed to name [`DISCARD_METHODS`].
const DISCARD_ALLOWED: [&str; 2] = [
    "providers/cp-019-tikv-metadata/",
    "services/nv-stx-storage/src/scc_metadata/test_clock_frontier",
];
/// Test clock (a): the SCC operation's name, written only by storage's handler and the agent's re-entry client.
const OPERATION: &str = concat!("\"system.time.test_clock", "_frontier\"");
/// The paths allowed to name [`OPERATION`]. Test clock (c)'s script tests name it only as a wrong operation the
/// script op must refuse (one test file, not the handler).
const OPERATION_ALLOWED: [&str; 3] = [
    "services/nv-stx-storage/src/scc_metadata/test_clock_frontier",
    "services/nv-stx-agent/src/devmode/test_clock",
    "services/nv-stx-storage/src/scc_metadata/test_clock_script/tests.rs",
];
/// SEAM-06 §3.15.5 (nv-stx5's ruling of 20 November 2026): the operator's TimePolicy change, named only by CP-019 and
/// storage's `metadata.time_policy.put` handler.
const UPDATE_METHODS: [&str; 1] = [concat!("update_time", "_policy(")];
/// The paths allowed to name [`UPDATE_METHODS`].
const UPDATE_ALLOWED: [&str; 2] = [
    "providers/cp-019-tikv-metadata/",
    "services/nv-stx-storage/src/scc_metadata/time_policy",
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

/// Whether line `code` of the file at `rel` breaks a rule.
fn offends(rel: &str, code: &str) -> bool {
    let in_any = |allowed: &[&str]| allowed.iter().any(|a| rel.starts_with(a));
    let method = !in_any(&ALLOWED) && METHODS.iter().any(|m| code.contains(m));
    let discard = !in_any(&DISCARD_ALLOWED) && DISCARD_METHODS.iter().any(|m| code.contains(m));
    let operation = !in_any(&OPERATION_ALLOWED) && code.contains(OPERATION);
    let update = !in_any(&UPDATE_ALLOWED) && UPDATE_METHODS.iter().any(|m| code.contains(m));
    method || discard || operation || update || RECORD_IMPLS.iter().any(|r| code.contains(r))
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
        for (i, l) in text.lines().enumerate() {
            let code = l.split("//").next().unwrap_or("");
            if offends(&rel, code) {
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

/// Test clock (a), nv-stx5's condition 3: the discard and inspect methods named outside storage's handler (another
/// storage file, the lb adapter) and the operation named outside the handler and the agent's re-entry client (an
/// agent route, a tool) are reported (DENY); the handler, its tests directory, CP-019 and the agent client are not
/// (ALLOW).
#[test]
fn tclk_a_only_the_storage_handler_reaches_the_discard_and_only_the_reentry_names_its_operation() {
    let root = std::env::temp_dir().join(format!("cp019-tclk-guard-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let plant = |rel: &str, body: String| {
        let p = root.join(rel);
        std::fs::create_dir_all(p.parent().expect("parent")).expect("mkdir");
        std::fs::write(p, body).expect("write");
    };
    let call = format!(
        "fn f() {{\n    a.{}7, &ids).await;\n}}\n",
        DISCARD_METHODS[1]
    );
    let read = format!("fn g() {{\n    a.{}).await;\n}}\n", DISCARD_METHODS[0]);
    let op = format!("const OP: &str = {OPERATION};\n");
    plant(
        "services/nv-stx-storage/src/scc_metadata/test_clock_frontier.rs",
        format!("{call}{op}"),
    );
    plant(
        "services/nv-stx-storage/src/scc_metadata/test_clock_frontier/more.rs",
        read.clone(),
    );
    plant(
        "providers/cp-019-tikv-metadata/src/time_state.rs",
        call.clone(),
    );
    plant(
        "services/nv-stx-agent/src/devmode/test_clock.rs",
        op.clone(),
    );
    plant("services/nv-stx-storage/src/time_sampler.rs", call.clone());
    plant(
        "providers/cp-019-tikv-metadata/src/lb_adapter.rs",
        String::new(),
    );
    plant("services/nv-stx-lb/src/adapter.rs", read);
    plant("services/nv-stx-agent/src/mgmt/routes.rs", op.clone());
    plant("tools/nv-stxctl/src/x.rs", op);
    let (scanned, bad) = offenders(&root);
    let _ = std::fs::remove_dir_all(&root);
    assert_eq!(scanned, 9, "harness: every planted source scanned");
    let mut bad = bad;
    bad.sort();
    assert_eq!(
        bad,
        vec![
            "services/nv-stx-agent/src/mgmt/routes.rs:1".to_owned(),
            "services/nv-stx-lb/src/adapter.rs:2".to_owned(),
            "services/nv-stx-storage/src/time_sampler.rs:2".to_owned(),
            "tools/nv-stxctl/src/x.rs:1".to_owned(),
        ]
    );
}

/// SEAM-06 §3.15.5: the operator's TimePolicy change named outside storage's `metadata.time_policy.put` handler
/// (another storage file, the lb, the agent) is reported (DENY); the handler, its tests and CP-019 are not (ALLOW).
#[test]
fn ttp_only_the_storage_handler_reaches_the_time_policy_change() {
    let root = std::env::temp_dir().join(format!("cp019-ttp-guard-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let plant = |rel: &str, body: String| {
        let p = root.join(rel);
        std::fs::create_dir_all(p.parent().expect("parent")).expect("mkdir");
        std::fs::write(p, body).expect("write");
    };
    let call = format!(
        "fn f() {{\n    a.{}&scope, 1, p, ev).await;\n}}\n",
        UPDATE_METHODS[0]
    );
    plant(
        "services/nv-stx-storage/src/scc_metadata/time_policy.rs",
        call.clone(),
    );
    plant(
        "services/nv-stx-storage/src/scc_metadata/time_policy/tests.rs",
        call.clone(),
    );
    plant(
        "providers/cp-019-tikv-metadata/src/time_state.rs",
        call.clone(),
    );
    plant("services/nv-stx-storage/src/time_sampler.rs", call.clone());
    plant("services/nv-stx-lb/src/adapter.rs", call.clone());
    plant("services/nv-stx-agent/src/mgmt/routes.rs", call);
    let (scanned, bad) = offenders(&root);
    let _ = std::fs::remove_dir_all(&root);
    assert_eq!(scanned, 6, "harness: every planted source scanned");
    let mut bad = bad;
    bad.sort();
    assert_eq!(
        bad,
        vec![
            "services/nv-stx-agent/src/mgmt/routes.rs:2".to_owned(),
            "services/nv-stx-lb/src/adapter.rs:2".to_owned(),
            "services/nv-stx-storage/src/time_sampler.rs:2".to_owned(),
        ]
    );
}
