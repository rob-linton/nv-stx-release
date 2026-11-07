//! Runs the hook-overhead harness's statistics self-check (`hook_overhead selftest`) and a short smoke run of M3, so
//! `cargo test` exercises the harness (WP-M0-15 task 5, design note §5.2). Example tests do not run under
//! `cargo test`, so the built example is executed. A missing example is a failure, never a skip. The smoke run is a
//! debug build: its numbers are never performance evidence, and the harness itself marks it `NoData`.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // an integration-test file; SEAM-01 §3.11

use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::SystemTime;

// the staleness check shared with the allowlist unit tests (src/sandbox/spawn/tests/allowlist.rs)
#[path = "support/dep_info.rs"]
mod dep_info;
use dep_info::stale_against_dep_info;

const NAME: &str = "hook_overhead";

/// The built example, checked against cargo's dep-info (`support/dep_info.rs`): missing or stale is a failure.
fn example() -> PathBuf {
    dep_info::example(NAME)
}

/// The guard itself (no example involved): a listed source newer than the executable is stale; a newer file that is
/// not listed (a `#[cfg(test)]`-only module) is not; and an empty, foreign or incomplete dep-info never passes.
#[test]
fn stale_guard_compares_only_the_sources_cargo_built_from() {
    use std::fs::File;
    use std::time::Duration;
    let root = std::env::temp_dir().join(format!("hook-guard-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let krate = root.join("my crate");
    std::fs::create_dir_all(krate.join("src/sandbox")).unwrap();
    std::fs::create_dir_all(krate.join("examples")).unwrap();
    // a fixed instant: the test sets every mtime itself, so it needs no clock
    let t0 = SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000);
    let at = |p: &Path, t: SystemTime| {
        File::create(p).unwrap();
        File::options()
            .write(true)
            .open(p)
            .unwrap()
            .set_modified(t)
            .unwrap();
    };
    let example_src = krate.join("examples/hook_overhead.rs");
    let lib = krate.join("src/lib.rs");
    let test_only = krate.join("src/sandbox/tests.rs");
    let exe = root.join("hook_overhead");
    at(&example_src, t0);
    at(&lib, t0);
    at(&test_only, t0);
    at(&exe, t0 + Duration::from_secs(60));
    let esc = |p: &Path| p.display().to_string().replace(' ', "\\ ");
    let dep = format!(
        "{}: {} \\\n {}\n",
        exe.display(),
        esc(&example_src),
        esc(&lib)
    );
    // PRESERVE: everything listed is older than the executable
    assert_eq!(stale_against_dep_info(&exe, &dep, &krate, NAME), Ok(()));
    // PRESERVE: a newer cfg(test)-only file is not listed, so it does not make the example stale (the train's case)
    at(&test_only, t0 + Duration::from_secs(120));
    assert_eq!(stale_against_dep_info(&exe, &dep, &krate, NAME), Ok(()));
    // DENY: a newer listed library source does
    at(&lib, t0 + Duration::from_secs(120));
    let e = stale_against_dep_info(&exe, &dep, &krate, NAME).unwrap_err();
    assert!(e.contains("is older than") && e.contains("lib.rs"), "{e}");
    at(&lib, t0);
    // DENY: an empty dep-info, one for another executable, one missing the library, and a listed file that is gone
    assert!(stale_against_dep_info(&exe, "", &krate, NAME).is_err());
    let other = dep.replacen(&exe.display().to_string(), "/elsewhere/hook_overhead", 1);
    assert!(
        stale_against_dep_info(&exe, &other, &krate, NAME)
            .unwrap_err()
            .contains("names")
    );
    let no_lib = format!("{}: {}\n", exe.display(), esc(&example_src));
    assert!(stale_against_dep_info(&exe, &no_lib, &krate, NAME).is_err());
    let gone = format!(
        "{}: {} {} {}\n",
        exe.display(),
        esc(&example_src),
        esc(&lib),
        esc(&krate.join("src/gone.rs"))
    );
    assert!(
        stale_against_dep_info(&exe, &gone, &krate, NAME)
            .unwrap_err()
            .contains("gone")
    );
    let _ = std::fs::remove_dir_all(&root);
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
fn hook_overhead_m3c_card_context_relabels_the_report_only() {
    // the card window states its context; the builder label must not appear in a card run's report
    let out = Command::new(example())
        .args([
            "m3c",
            "--batches",
            "20",
            "--batch-size",
            "100",
            "--max-threads",
            "1",
            "--context",
            "card",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(
        text.contains("\"label\":\"card run: under card-guard"),
        "{text}"
    );
    assert!(
        text.contains("\"evidence\":\"card evidence only with a real-card run record\""),
        "{text}"
    );
    assert!(!text.contains("not card evidence"), "{text}");
    assert!(text.contains("{\"threads\":1,"), "{text}");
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
        vec!["m3c", "--context", "lab"],
    ] {
        let out = Command::new(example()).args(&args).output().unwrap();
        assert_eq!(out.status.code(), Some(2), "{args:?}");
    }
}
