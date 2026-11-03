//! Runs the hook-overhead harness's statistics self-check (`hook_overhead selftest`) and a short smoke run of M3, so
//! `cargo test` exercises the harness (WP-M0-15 task 5, design note §5.2). Example tests do not run under
//! `cargo test`, so the built example is executed. A missing example is a failure, never a skip. The smoke run is a
//! debug build: its numbers are never performance evidence, and the harness itself marks it `NoData`.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // an integration-test file; SEAM-01 §3.11

use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::SystemTime;

/// The built example, which must not be older than any source it was built from. A build that skips examples
/// (`--test`, `--lib`, `--examples`, which builds only the example's test harness) can leave a stale executable, and a
/// run against it proves nothing about the current code. That was observed twice: while writing this test, and when a
/// `--examples` run left an example built before a `src/resolver.rs` change, so the zero-allocation falsification read
/// `pass`. Missing or stale is a failure, never a skip.
///
/// "Built from" is cargo's own record: the dep-info file cargo writes beside the uplifted executable
/// (`examples/hook_overhead.d`). It lists every source the example and its local dependencies were compiled from. A
/// `#[cfg(test)]`-only module is not among them, and a change to one rightly does not relink the example. Comparing
/// against every file under `src/` instead failed every train whose union changed `src/sandbox/spawn/tests.rs`
/// (train-20261103T021158Z). The comparison is on cargo's own rebuild basis (source mtimes against the build), so it
/// can disagree with cargo only when cargo's freshness is itself wrong.
fn example() -> PathBuf {
    let me = std::env::current_exe().unwrap();
    let dir = me.parent().and_then(Path::parent).unwrap().join("examples");
    let exe = dir.join("hook_overhead");
    let dep_info = dir.join("hook_overhead.d");
    assert!(
        exe.is_file() && dep_info.is_file(),
        "no {} with its dep-info {}: build the examples (run `cargo test -p nv-stx-extension` with all targets)",
        exe.display(),
        dep_info.display()
    );
    let text = std::fs::read_to_string(&dep_info).unwrap();
    if let Err(why) = stale_against_dep_info(&exe, &text, Path::new(env!("CARGO_MANIFEST_DIR"))) {
        panic!(
            "{why}: rebuild the examples (run `cargo test -p nv-stx-extension` with all targets)"
        );
    }
    exe
}

/// The prerequisites of the dep-info rule for `exe`: Makefile syntax, `\ ` an escaped space, `\` + newline a
/// continuation.
fn dep_info_sources(exe: &Path, text: &str) -> Result<Vec<PathBuf>, String> {
    let joined = text.replace("\\\n", " ");
    let rule = joined
        .lines()
        .find(|l| !l.trim().is_empty())
        .ok_or("the dep-info is empty")?;
    let (target, deps) = rule
        .split_once(": ")
        .ok_or_else(|| format!("the dep-info rule has no target: {rule:.80}"))?;
    let canon = |p: &Path| std::fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf());
    if canon(Path::new(target.trim())) != canon(exe) {
        return Err(format!(
            "the dep-info names {}, not {}",
            target.trim(),
            exe.display()
        ));
    }
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut chars = deps.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\\' if chars.peek() == Some(&' ') => {
                cur.push(' ');
                chars.next();
            }
            ' ' | '\t' => {
                if !cur.is_empty() {
                    out.push(PathBuf::from(std::mem::take(&mut cur)));
                }
            }
            _ => cur.push(c),
        }
    }
    if !cur.is_empty() {
        out.push(PathBuf::from(cur));
    }
    Ok(out)
}

/// `Ok` when `exe` is at least as new as every source its dep-info lists. The list must name the example's source and
/// at least one library source of this crate (`crate_dir`), so an empty or foreign list never passes.
fn stale_against_dep_info(exe: &Path, text: &str, crate_dir: &Path) -> Result<(), String> {
    let mtime = |p: &Path| -> Result<SystemTime, String> {
        std::fs::metadata(p)
            .and_then(|m| m.modified())
            .map_err(|e| format!("{}: {e} (built from a file that is gone)", p.display()))
    };
    let sources = dep_info_sources(exe, text)?;
    if !sources.contains(&crate_dir.join("examples/hook_overhead.rs"))
        || !sources.iter().any(|s| s.starts_with(crate_dir.join("src")))
    {
        return Err(format!(
            "the dep-info for {} does not list this crate's example and library sources",
            exe.display()
        ));
    }
    let built = mtime(exe)?;
    for s in &sources {
        if mtime(s)? > built {
            return Err(format!("{} is older than {}", exe.display(), s.display()));
        }
    }
    Ok(())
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
    assert_eq!(stale_against_dep_info(&exe, &dep, &krate), Ok(()));
    // PRESERVE: a newer cfg(test)-only file is not listed, so it does not make the example stale (the train's case)
    at(&test_only, t0 + Duration::from_secs(120));
    assert_eq!(stale_against_dep_info(&exe, &dep, &krate), Ok(()));
    // DENY: a newer listed library source does
    at(&lib, t0 + Duration::from_secs(120));
    let e = stale_against_dep_info(&exe, &dep, &krate).unwrap_err();
    assert!(e.contains("is older than") && e.contains("lib.rs"), "{e}");
    at(&lib, t0);
    // DENY: an empty dep-info, one for another executable, one missing the library, and a listed file that is gone
    assert!(stale_against_dep_info(&exe, "", &krate).is_err());
    let other = dep.replacen(&exe.display().to_string(), "/elsewhere/hook_overhead", 1);
    assert!(
        stale_against_dep_info(&exe, &other, &krate)
            .unwrap_err()
            .contains("names")
    );
    let no_lib = format!("{}: {}\n", exe.display(), esc(&example_src));
    assert!(stale_against_dep_info(&exe, &no_lib, &krate).is_err());
    let gone = format!(
        "{}: {} {} {}\n",
        exe.display(),
        esc(&example_src),
        esc(&lib),
        esc(&krate.join("src/gone.rs"))
    );
    assert!(
        stale_against_dep_info(&exe, &gone, &krate)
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
