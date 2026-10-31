//! `cargo xtask check-secrets [path]` — the `xtask ci` step that scans committed evidence (smudged Git LFS content
//! under `evidence/`) with the M0 §6.2 deny patterns (WP-M0-02 task 3, F40). A hit blocks publication. The scan
//! reports file and line only, never the matched text.

use crate::util::{Findings, rel, walk_all};
use anyhow::Result;
use regex::Regex;
use std::path::Path;

/// The deny patterns live in `nv-stx-testkit::secrets`, shared with the run publisher (WP-M0-03 part C).
pub use nv_stx_testkit::secrets::{PATTERNS, scan, scan_with};

/// Compiles every deny pattern; a pattern that does not compile is an error, never a silently skipped check.
pub fn compiled() -> Result<Vec<(&'static str, Regex)>> {
    Ok(nv_stx_testkit::secrets::compiled()?)
}

/// Entry point: scans `path` (default `evidence/`).
pub fn run(root: &Path, path: Option<&str>) -> Result<bool> {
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
        let ok = run(&root, None).unwrap();
        std::fs::remove_dir_all(&root).ok();
        assert!(!ok, "a key under build/ or target/ must fail the scan");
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
}
