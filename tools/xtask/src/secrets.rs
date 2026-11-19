//! `cargo xtask check-secrets [path]` — the `xtask ci` step that scans committed evidence (smudged Git LFS content
//! under `evidence/`) with the M0 §6.2 deny patterns (WP-M0-02 task 3, F40). A hit blocks publication. The scan
//! reports file and line only, never the matched text. Since SEAM-01 0.22 it also runs the identifier scan of
//! `crate::identifiers` (INV-WS-58).
//!
//! PROCESS: pilot (A1 review MED-1): with the G-DEV SECURITY gate gone, the gate form (no `path`, and every `xtask ci`
//! run, so every train) also scans every path the change touches, not only `evidence/`: [`scan_changed`] reads each
//! file changed against the merge-base of `base` and `HEAD`, plus untracked files, with [`CHANGED_PATH_PATTERNS`].

use crate::util::{Findings, rel, run_capture, walk_all};
use anyhow::{Context, Result, bail};
use regex::Regex;
use std::path::Path;
use std::process::Command;

/// The deny patterns live in `nv-stx-testkit::secrets`, shared with the run publisher (WP-M0-03 part C).
pub use nv_stx_testkit::secrets::{PATTERNS, scan, scan_with};

/// Compiles every deny pattern; a pattern that does not compile is an error, never a silently skipped check.
pub fn compiled() -> Result<Vec<(&'static str, Regex)>> {
    Ok(nv_stx_testkit::secrets::compiled()?)
}

/// Entry point: the deny-pattern scan of `path` (default `evidence/`), then the identifier scan (SEAM-01 0.22,
/// INV-WS-58) of the tracked text files under `evidence/`, or under `path` when one is given. Both always run; the gate
/// passes only when
/// both do. An identifier scan that cannot list the tree is an error, never a pass.
pub fn run(root: &Path, path: Option<&str>) -> Result<bool> {
    let deny = scan_evidence(root, path)?;
    let ids = crate::identifiers::run(root, path)?;
    Ok(deny && ids)
}

/// The gate form (`xtask ci`, and `check-secrets` with no path): [`run`] over `evidence/`, then [`scan_changed`] against
/// `base`. All scans always run; the gate passes only when every one does.
pub fn run_gate(root: &Path, base: &str) -> Result<bool> {
    let evidence = run(root, None)?;
    let changed = scan_changed(root, base)?;
    Ok(evidence && changed)
}

/// Credential formats scanned in every changed path. Only high-confidence shapes: the broad evidence patterns
/// ([`PATTERNS`]: `password=`, `token:`, `authorization:` and the like) match ordinary code (about 90 files on main
/// outside `evidence/`), so they stay evidence-only. A match that contains `EXAMPLE` is AWS's documented example key
/// pair, which the SigV4 tests use, and is not reported.
pub const CHANGED_PATH_PATTERNS: &[(&str, &str)] = &[
    ("pem-private-key", r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    ("aws-access-key", r"\b(AKIA|ASIA)[0-9A-Z]{16}\b"),
    (
        "aws-secret-key-value",
        r#"(?i)aws_secret_access_key\s*[=:]\s*["']?[A-Za-z0-9/+=]{40}"#,
    ),
    ("github-token", r"\b(ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}\b"),
    ("github-pat", r"\bgithub_pat_[A-Za-z0-9_]{22,}"),
    ("slack-token", r"\bxox[abposr]-[A-Za-z0-9-]{10,}"),
    ("anthropic-api-key", r"\bsk-ant-[A-Za-z0-9_-]{20,}"),
];

/// Scans one text with the compiled [`CHANGED_PATH_PATTERNS`]: (pattern name, line number) hits, never the matched
/// text. A match containing `EXAMPLE` is skipped.
pub fn scan_changed_text(res: &[(&'static str, Regex)], text: &str) -> Vec<(&'static str, usize)> {
    let mut hits = Vec::new();
    for (i, line) in text.lines().enumerate() {
        for (n, r) in res {
            if r.find_iter(line).any(|m| !m.as_str().contains("EXAMPLE")) {
                hits.push((*n, i + 1));
            }
        }
    }
    hits
}

/// Every path changed against the merge-base of `base` and `HEAD` (committed, staged or not), plus untracked files.
/// A git failure is an error, never an empty list: a gate that cannot list the change must not pass.
fn changed_paths(root: &Path, base: &str) -> Result<Vec<String>> {
    let git = |args: &[&str]| run_capture(Command::new("git").current_dir(root).args(args));
    let mb = git(&["merge-base", base, "HEAD"]).with_context(|| {
        format!(
            "check-secrets: no merge-base of {base} and HEAD; the changed paths cannot be listed"
        )
    })?;
    // -z: raw names (git quotes a non-ASCII name otherwise, which would then match no file)
    let diff = git(&["diff", "--name-only", "-z", mb.trim()])?;
    let untracked = git(&["ls-files", "--others", "--exclude-standard", "-z"])?;
    let mut v: Vec<String> = diff
        .split('\0')
        .chain(untracked.split('\0'))
        .filter(|p| !p.is_empty())
        .map(str::to_owned)
        .collect();
    v.sort();
    v.dedup();
    Ok(v)
}

/// The changed-paths scan: each regular file the change adds or modifies (a deleted path holds nothing; a symlink is
/// scanned where its target is changed; a binary file, NUL in its first 8000 bytes, is skipped) is read in full and
/// scanned with [`CHANGED_PATH_PATTERNS`]. In the off-card runner's `git archive` tree (no `.git`, its tracked-file
/// manifest present) there is no base to diff against: the scan is skipped there and says so, because every train
/// runs it on the x86 union's git tree. Reports name the file, line and pattern only.
#[allow(clippy::print_stdout)] // CLI report
pub fn scan_changed(root: &Path, base: &str) -> Result<bool> {
    if std::fs::symlink_metadata(root.join(".git")).is_err()
        && root
            .join(nv_stx_build::pipeline::TRACKED_FILES_MANIFEST)
            .is_file()
    {
        println!(
            "check-secrets (changed paths): skipped: an off-card archive tree has no .git to diff; the x86 train runs it"
        );
        return Ok(true);
    }
    let res = CHANGED_PATH_PATTERNS
        .iter()
        .map(|(n, p)| Ok((*n, Regex::new(p)?)))
        .collect::<Result<Vec<_>, regex::Error>>()?;
    let mut f = Findings::default();
    for p in changed_paths(root, base)? {
        let full = root.join(&p);
        let md = match std::fs::symlink_metadata(&full) {
            Ok(md) => md,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => bail!("check-secrets: {p}: {e}"),
        };
        if !md.is_file() {
            continue;
        }
        let bytes = std::fs::read(&full).with_context(|| format!("check-secrets: reading {p}"))?;
        if bytes.iter().take(8000).any(|b| *b == 0) {
            continue;
        }
        for (name, line) in scan_changed_text(&res, &String::from_utf8_lossy(&bytes)) {
            f.err(format!(
                "changed path {p}:{line}: credential pattern `{name}`"
            ));
        }
    }
    Ok(f.report("check-secrets (changed paths)"))
}

/// The M0 §6.2 deny-pattern scan of `path` (default `evidence/`).
pub fn scan_evidence(root: &Path, path: Option<&str>) -> Result<bool> {
    let dir = root.join(path.unwrap_or("evidence"));
    let res = compiled()?;
    let mut f = Findings::default();
    for p in walk_all(&dir) {
        let Ok(bytes) = std::fs::read(&p) else {
            continue;
        };
        if bytes.starts_with(b"version https://git-lfs.github.com/spec/") {
            f.err(format!(
                "F40: {} is an unsmudged Git LFS pointer; run `git lfs pull` before scanning",
                rel(root, &p)
            ));
            continue;
        }
        let text = String::from_utf8_lossy(&bytes);
        for (name, line) in scan_with(&res, &text) {
            f.err(format!(
                "F40: {}:{line}: deny pattern `{name}`",
                rel(root, &p)
            ));
        }
    }
    Ok(f.report("check-secrets"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scan_reaches_directories_named_build_or_target() {
        let root = std::env::temp_dir().join(format!("nvstx-secrets-{}", std::process::id()));
        for sub in ["evidence/runs/x/build", "evidence/runs/x/target"] {
            std::fs::create_dir_all(root.join(sub)).unwrap();
            std::fs::write(
                root.join(sub).join("cap.txt"),
                concat!("-----BEGIN ", "PRIVATE KEY-----\n"),
            )
            .unwrap();
        }
        let ok = scan_evidence(&root, None).unwrap();
        std::fs::remove_dir_all(&root).ok();
        assert!(!ok, "a key under build/ or target/ must fail the scan");
    }

    fn git(dir: &Path, args: &[&str]) {
        let out = Command::new("git")
            .current_dir(dir)
            .args([
                "-c",
                "user.name=check-secrets",
                "-c",
                "user.email=check-secrets@example.invalid",
                "-c",
                "commit.gpgsign=false",
                "-c",
                "core.hooksPath=/dev/null",
            ])
            .args(args)
            .output()
            .unwrap();
        assert!(out.status.success(), "harness: git {args:?}: {out:?}");
    }

    /// A repo with one commit on `main` (a README), then branch `pr` with `file` = `body` committed on it.
    fn repo_with_change(name: &str, file: &str, body: &str) -> std::path::PathBuf {
        let root =
            std::env::temp_dir().join(format!("nvstx-secrets-{name}-{}", std::process::id()));
        std::fs::remove_dir_all(&root).ok();
        std::fs::create_dir_all(&root).unwrap();
        git(&root, &["init", "-q", "-b", "main"]);
        std::fs::write(root.join("README.md"), "base\n").unwrap();
        git(&root, &["add", "-A"]);
        git(&root, &["commit", "-q", "-m", "base"]);
        git(&root, &["checkout", "-q", "-b", "pr"]);
        let to = root.join(file);
        std::fs::create_dir_all(to.parent().unwrap()).unwrap();
        std::fs::write(&to, body).unwrap();
        git(&root, &["add", "-A"]);
        git(&root, &["commit", "-q", "-m", "change"]);
        root
    }

    /// A1 review MED-1, DENY: a fake AWS access key committed outside evidence/ is refused by the gate's changed-path
    /// scan. The key is built from parts so this source file never holds one.
    #[test]
    fn a_planted_key_outside_evidence_is_refused() {
        let body = format!(
            "pub const K: &str = \"{}\";\n",
            concat!("AKIA", "QX7Z", "M2PL", "R9TW", "V4NB")
        );
        let root = repo_with_change("deny", "crates/demo/src/lib.rs", &body);
        let ok = scan_changed(&root, "main").unwrap();
        std::fs::remove_dir_all(&root).ok();
        assert!(
            !ok,
            "a credential in a changed path outside evidence/ must fail the gate"
        );
    }

    /// A1 review MED-1, ALLOW: a clean change passes, including code the broad evidence patterns would flag
    /// (`password:`, `token:`) and AWS's documented example key, which the SigV4 tests use.
    #[test]
    fn a_clean_change_passes() {
        let body = concat!(
            "pub struct Login { password: String, token: Option<String> }\n",
            "// AWS example: AKIAIOSFODNN7EXAMPLE\n"
        );
        let root = repo_with_change("allow", "crates/demo/src/lib.rs", body);
        let ok = scan_changed(&root, "main").unwrap();
        std::fs::remove_dir_all(&root).ok();
        assert!(ok, "a clean change must pass the changed-path scan");
    }

    /// The aarch64 leg's tree (offcard_build.py CI_GIT_INIT): one commit, `refs/remotes/origin/main` = HEAD. Nothing
    /// is changed against the base, so the scan passes with no git error. A base git cannot resolve is an error, never
    /// a pass (fail closed).
    #[test]
    fn the_arm_legs_one_commit_tree_passes_and_an_unknown_base_fails_closed() {
        let root = repo_with_change("arm", "crates/demo/src/lib.rs", "pub fn f() {}\n");
        git(&root, &["update-ref", "refs/remotes/origin/main", "HEAD"]);
        let ok = scan_changed(&root, "origin/main").unwrap();
        let unknown = scan_changed(&root, "no-such-base");
        std::fs::remove_dir_all(&root).ok();
        assert!(ok, "base = HEAD: no changed path, a pass");
        assert!(unknown.is_err(), "an unresolvable base must be an error");
    }

    #[test]
    fn every_pattern_compiles() {
        assert_eq!(compiled().unwrap().len(), PATTERNS.len());
    }

    #[test]
    fn deny_patterns_hit_and_clean_text_passes() {
        let hit = format!("{}\nkey: x\n", concat!("-----BEGIN ", "PRIVATE KEY-----"));
        assert_eq!(scan(&hit), vec![("pem-private-key", 1)]);
        assert!(!scan(concat!("aws_access_key_id = ", "AKIA", "ABCDEFGHIJKLMNOP")).is_empty());
        assert!(!scan("{\"device_code\": \"x\"}").is_empty());
        assert!(
            scan(
                "{\"schema\": \"nv-stx.evidence.verification-manifest.v1\", \"outcome\": \"Pass\"}"
            )
            .is_empty()
        );
    }

    /// remote-cargo never ships a file whose name or directory its secret rule names (`NEVER_SHIP_ALWAYS_NAMES` and
    /// `NEVER_SHIP_ALWAYS_DIRS` of `tools/build-train/remote_cargo.py`), tracked or not. A tracked one is then missing
    /// from the builder's copy, so every release dist built there records `dirty: true` and every package step refuses
    /// it (`tools/card-kits/r38simd/window.env`, 19 Nov 2026). The rule is read from remote_cargo.py itself, never
    /// copied here, and checked on names it must catch before the tree's listing is checked against it.
    #[test]
    fn no_listed_file_is_one_remote_cargo_never_ships() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let src = std::fs::read_to_string(root.join("tools/build-train/remote_cargo.py")).unwrap();
        let after = |marker: &str| {
            let i = src
                .find(marker)
                .unwrap_or_else(|| panic!("remote_cargo.py has no `{marker}`"));
            &src[i + marker.len()..]
        };
        // `re.compile(r"..." r"...")`: the raw string pieces up to the call's closing parenthesis, concatenated
        let call = after("NEVER_SHIP_ALWAYS_NAMES = re.compile(");
        let call = &call[..call.find(")\n").expect("the rule's re.compile call ends")];
        let pieces = Regex::new(r#"r"([^"]*)""#).unwrap();
        let names: String = pieces
            .captures_iter(call)
            .map(|c| c[1].to_owned())
            .collect();
        let names = Regex::new(&names).expect("the rule compiles as a Rust regex");
        let set = after("NEVER_SHIP_ALWAYS_DIRS = {");
        let set = &set[..set.find('}').expect("the directory set closes")];
        let dirs: Vec<String> = Regex::new(r#""([^"]*)""#)
            .unwrap()
            .captures_iter(set)
            .map(|c| c[1].to_owned())
            .collect();
        // the rule as read catches what it must (a misread rule would pass every tree)
        for name in [
            "window.env",
            ".env",
            ".env.local",
            "id_ed25519",
            "x.kdbx",
            ".netrc",
        ] {
            assert!(names.is_match(name), "the rule as read misses {name}");
        }
        assert!(!names.is_match("window.vars") && !names.is_match("env.rs"));
        assert!(dirs.iter().any(|d| d == ".ssh") && dirs.iter().any(|d| d == "NOTTRACKED"));
        let (listed, _) = crate::identifiers::listing(&root).unwrap();
        let held: Vec<&str> = listed
            .split('\0')
            .filter(|p| !p.is_empty())
            .filter(|p| {
                let parts: Vec<&str> = p.split('/').collect();
                parts.iter().any(|d| dirs.iter().any(|x| x == d))
                    || parts.last().is_some_and(|n| names.is_match(n))
            })
            .collect();
        assert!(
            held.is_empty(),
            "listed files remote-cargo never ships (the builder's copy lacks them, so release builds are dirty): \
             {held:?}"
        );
    }
}
