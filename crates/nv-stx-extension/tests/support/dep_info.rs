//! The examples' staleness check, shared by `tests/hook_overhead_selftest.rs` (`mod`) and the allowlist unit tests
//! in `src/sandbox/spawn/tests/allowlist.rs` (`#[path]`). Test code only; cargo does not build this file as a target.
//!
//! A test that runs a built example needs that example to be at least as new as every source it was built from. A
//! build that skips examples (`--test`, `--lib`, `--examples`, which builds only the example's test harness, or
//! `--all-targets`, which uplifted neither the executable nor its dep-info in a run of 4 November 2026) can leave a
//! stale or missing executable, and a run against a stale one proves nothing about the current code. That was
//! observed twice: while writing hook_overhead's test, and when a `--examples` run left an example built before a
//! `src/resolver.rs` change, so the zero-allocation falsification read `pass`. Missing or stale is a failure, never a
//! skip.
//!
//! "Built from" is cargo's own record: the dep-info file cargo writes beside the uplifted executable
//! (`examples/<name>.d`). It lists every source the example and its local dependencies were compiled from. A
//! `#[cfg(test)]`-only module is not among them, and a change to one rightly does not relink the example. Comparing
//! against every file under `src/` instead failed every train whose union changed `src/sandbox/spawn/tests.rs`
//! (train-20261103T021158Z). The comparison is on cargo's own rebuild basis (source mtimes against the build), so it
//! can disagree with cargo only when cargo's freshness is itself wrong.

use std::path::{Path, PathBuf};
use std::time::SystemTime;

/// How to get an uplifted, current example. A target-selecting run (`--all-targets`, `--examples`, `--tests`,
/// `--test`, `--lib`) builds no uplifted example or dep-info, or leaves an old one in place; on 4 November 2026 an
/// `--all-targets` run of nv-stx-extension had neither, and every test using an example failed here.
const PLAIN_RUN: &str = "build the examples with a plain `cargo test -p nv-stx-extension` \
                         (no --all-targets, --examples, --tests, --test or --lib)";

/// The built example `name` in `<target>/<profile>/examples/`, beside the test binary's `deps` directory, checked
/// against its dep-info. The plain (uplifted) name and its `.d` file must both exist; a hashed name is never used.
pub(crate) fn example(name: &str) -> PathBuf {
    let me = std::env::current_exe().unwrap();
    let dir = me.parent().and_then(Path::parent).unwrap().join("examples");
    let exe = dir.join(name);
    let dep_info = dir.join(format!("{name}.d"));
    assert!(
        exe.is_file() && dep_info.is_file(),
        "no {} with its dep-info {}: {PLAIN_RUN}",
        exe.display(),
        dep_info.display()
    );
    let text = std::fs::read_to_string(&dep_info).unwrap();
    if let Err(why) =
        stale_against_dep_info(&exe, &text, Path::new(env!("CARGO_MANIFEST_DIR")), name)
    {
        panic!("{why}: {PLAIN_RUN}");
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

/// `Ok` when `exe` is at least as new as every source its dep-info lists. The list must name the example's source
/// (`examples/<name>.rs`) and at least one library source of this crate (`crate_dir`), so an empty or foreign list
/// never passes.
pub(crate) fn stale_against_dep_info(
    exe: &Path,
    text: &str,
    crate_dir: &Path,
    name: &str,
) -> Result<(), String> {
    let mtime = |p: &Path| -> Result<SystemTime, String> {
        std::fs::metadata(p)
            .and_then(|m| m.modified())
            .map_err(|e| format!("{}: {e} (built from a file that is gone)", p.display()))
    };
    let sources = dep_info_sources(exe, text)?;
    if !sources.contains(&crate_dir.join(format!("examples/{name}.rs")))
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
