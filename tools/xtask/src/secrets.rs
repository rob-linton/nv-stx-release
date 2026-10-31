//! `cargo xtask check-secrets [path]` — the `xtask ci` step that scans committed evidence (smudged Git LFS content
//! under `evidence/`) with the M0 §6.2 deny patterns (WP-M0-02 task 3, F40). A hit blocks publication. The scan
//! reports file and line only, never the matched text.

use crate::util::{Findings, rel, walk_all};
use anyhow::Result;
use regex::Regex;
use std::path::Path;

/// The deny patterns (name, regex): PEM private keys, kubeconfig `*-data:` and `token:` fields, `client-key-data`,
/// `password=`, `Authorization` headers, AWS access keys and secret keys, enrollment `device_code`/`user_code`, KMS
/// officer shares.
pub const PATTERNS: &[(&str, &str)] = &[
    ("pem-private-key", r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    (
        "kubeconfig-data",
        r"(?i)\b[a-z-]*-data:\s*[A-Za-z0-9+/=]{20,}",
    ),
    ("token-field", r"(?i)\btoken:\s*\S{8,}"),
    ("password-assignment", r"(?i)\bpassword\s*[=:]\s*\S+"),
    ("authorization-header", r"(?i)\bauthorization:\s*\S+"),
    ("aws-access-key", r"\b(AKIA|ASIA)[0-9A-Z]{16}\b"),
    ("aws-secret-key", r"(?i)aws_secret_access_key\s*[=:]"),
    ("device-code", r"(?i)\bdevice_code\b\s*[=:\x22]"),
    ("user-code", r"(?i)\buser_code\b\s*[=:\x22]"),
    ("officer-share", r"(?i)\bofficer[_ -]?share\b\s*[=:\x22]"),
];

/// Compiles every deny pattern; a pattern that does not compile is an error, never a silently skipped check.
pub fn compiled() -> Result<Vec<(&'static str, Regex)>> {
    PATTERNS
        .iter()
        .map(|(n, p)| Ok((*n, Regex::new(p)?)))
        .collect()
}

/// Scans one text; returns (pattern name, line number) hits.
pub fn scan(text: &str) -> Vec<(&'static str, usize)> {
    scan_with(&compiled().unwrap_or_default(), text)
}

fn scan_with(res: &[(&'static str, Regex)], text: &str) -> Vec<(&'static str, usize)> {
    let mut hits = Vec::new();
    for (i, line) in text.lines().enumerate() {
        for (n, r) in res {
            if r.is_match(line) {
                hits.push((*n, i + 1));
            }
        }
    }
    hits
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
