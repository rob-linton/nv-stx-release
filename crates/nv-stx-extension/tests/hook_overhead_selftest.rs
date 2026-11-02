//! Runs the hook-overhead harness's statistics self-check (`hook_overhead selftest`) and a short smoke run of M3, so
//! `cargo test` exercises the harness (WP-M0-15 task 5, design note §5.2). Example tests do not run under
//! `cargo test`, so the built example is executed. A missing example is a failure, never a skip. The smoke run is a
//! debug build: its numbers are never performance evidence, and the harness itself marks it `NoData`.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // an integration-test file; SEAM-01 §3.11

use std::path::{Path, PathBuf};
use std::process::Command;

/// The built example, which must not be older than its source or than any library source it links: a build that skips
/// examples (`--test`, `--lib`, `--examples`, which builds only the example's test harness) can leave a stale
/// executable, and a run against it proves nothing about the current code. Observed twice: while writing this test,
/// and when a `--examples` run left an example built before a `src/resolver.rs` change, so the zero-allocation
/// falsification read `pass`. Missing or stale is a failure, never a skip.
fn example() -> PathBuf {
    let exe = find_example();
    let dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mtime = |p: &Path| std::fs::metadata(p).and_then(|m| m.modified()).unwrap();
    let mut sources = vec![dir.join("examples/hook_overhead.rs")];
    rust_files(&dir.join("src"), &mut sources);
    let newest = sources.iter().max_by_key(|p| mtime(p)).unwrap();
    assert!(
        mtime(&exe) >= mtime(newest),
        "{} is older than {}: rebuild the examples (run `cargo test -p nv-stx-extension` with all targets)",
        exe.display(),
        newest.display()
    );
    exe
}

/// Every `.rs` file under `dir`, recursively.
fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for e in std::fs::read_dir(dir).unwrap() {
        let p = e.unwrap().path();
        if p.is_dir() {
            rust_files(&p, out);
        } else if p.extension().is_some_and(|x| x == "rs") {
            out.push(p);
        }
    }
}

/// `<target>/<profile>/examples/hook_overhead` (the uplifted name), else the newest `hook_overhead-<hash>`.
fn find_example() -> PathBuf {
    let me = std::env::current_exe().unwrap();
    let dir = me.parent().and_then(Path::parent).unwrap().join("examples");
    if dir.join("hook_overhead").is_file() {
        return dir.join("hook_overhead");
    }
    std::fs::read_dir(&dir)
        .into_iter()
        .flatten()
        .filter_map(Result::ok)
        .filter(|e| {
            let n = e.file_name().to_string_lossy().into_owned();
            n.starts_with("hook_overhead-") && !n.contains('.')
        })
        .filter_map(|e| Some((e.metadata().ok()?.modified().ok()?, e.path())))
        .max()
        .map(|(_, p)| p)
        .unwrap_or_else(|| {
            panic!(
                "no hook_overhead executable in {}: build the examples (run `cargo test` without --lib)",
                dir.display()
            )
        })
}

#[test]
fn hook_overhead_statistics_selftest_passes() {
    let out = Command::new(example()).arg("selftest").output().unwrap();
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success(), "selftest failed:\n{text}");
    assert_eq!(
        text.lines().filter(|l| l.starts_with("ok ")).count(),
        11,
        "{text}"
    );
}

#[test]
fn hook_overhead_m3_smoke_run_reports_no_data_in_debug() {
    let out = Command::new(example())
        .args(["m3", "--batches", "200", "--batch-size", "100"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.contains("\"quantity\":\"M3\""), "{text}");
    assert!(text.contains("\"lookup_failed\":false"), "{text}");
    // T5-02's zero-allocation half (any build): the counter was live and the empty-plan path allocated nothing
    assert!(
        text.contains(
            "\"allocs\":0,\"reallocs\":0,\"bytes\":0,\"control_ok\":true,\"verdict\":\"pass\""
        ),
        "{text}"
    );
    // the test profile is a debug build: never performance evidence
    if cfg!(debug_assertions) {
        assert!(text.contains("\"build\":\"debug\""), "{text}");
        assert!(
            text.contains("\"performance_outcome\":\"NoData\""),
            "{text}"
        );
    }
}

#[test]
fn hook_overhead_m3c_smoke_run_reports_every_arm_and_no_data_in_debug() {
    // design note OP-5: the empty-plan lookup under concurrency, on 1 and 2 threads
    let out = Command::new(example())
        .args([
            "m3c",
            "--batches",
            "20",
            "--batch-size",
            "100",
            "--max-threads",
            "2",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.contains("\"quantity\":\"M3c\""), "{text}");
    // `plan_cache` is the arm CT-EXT-43's concurrency criterion judges (since SEAM-16 0.14)
    assert!(
        text.contains("\"ct_ext_43_concurrency\":{\"arm\":\"plan_cache\""),
        "{text}"
    );
    if cfg!(debug_assertions) {
        assert!(
            text.contains("\"verdict\":\"NoData\",\"evidence\":\"builder evidence"),
            "{text}"
        );
    }
    for arm in [
        "plan_cache",
        "mutex_cache",
        "arc_clone",
        "borrowed",
        "falsify_spin_1us",
    ] {
        // one entry per thread count
        assert_eq!(
            text.matches(&format!("\"{arm}\":{{")).count(),
            2,
            "{arm}: {text}"
        );
    }
    assert!(
        text.contains("{\"threads\":1,") && text.contains("{\"threads\":2,"),
        "{text}"
    );
    assert!(text.contains("\"label\":\"not card evidence"), "{text}");
    if cfg!(debug_assertions) {
        assert!(
            text.contains("\"performance_outcome\":\"NoData\""),
            "{text}"
        );
    }
}

#[test]
fn hook_overhead_rejects_bad_usage() {
    // paired negative: a bad subcommand or option is refused with exit 2, not run with defaults
    for args in [
        vec!["nope"],
        vec!["m3", "--batches", "5"],
        vec!["m3", "--bogus", "1"],
        vec!["m3c", "--max-threads", "0"],
        vec!["m3c", "--batches", "5"],
    ] {
        let out = Command::new(example()).args(&args).output().unwrap();
        assert_eq!(out.status.code(), Some(2), "{args:?}");
    }
}
