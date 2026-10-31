//! The M0 §6.2 deny patterns for committed evidence (WP-M0-02 task 3, F40), shared by `cargo xtask check-secrets`
//! (the CI gate over `evidence/`) and the run publisher (`publish`), so both enforce one list. A scan reports the
//! pattern name and the line number only, never the matched text.

use regex::Regex;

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
pub fn compiled() -> Result<Vec<(&'static str, Regex)>, regex::Error> {
    PATTERNS
        .iter()
        .map(|(n, p)| Ok((*n, Regex::new(p)?)))
        .collect()
}

/// Scans one text with compiled patterns; returns (pattern name, line number) hits.
pub fn scan_with(res: &[(&'static str, Regex)], text: &str) -> Vec<(&'static str, usize)> {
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

/// Scans one text; a pattern-compile failure is reported as a hit named `deny-pattern-compile-error` on line 0, so
/// a broken list fails closed instead of passing everything.
pub fn scan(text: &str) -> Vec<(&'static str, usize)> {
    match compiled() {
        Ok(res) => scan_with(&res, text),
        Err(_) => vec![("deny-pattern-compile-error", 0)],
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The list as it stood in `tools/xtask/src/secrets.rs` before the move (WP-M0-03 part C): the move changes no
    /// pattern.
    const BEFORE_MOVE: &[(&str, &str)] = &[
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

    #[test]
    fn pattern_list_unchanged_by_the_move() {
        assert_eq!(PATTERNS, BEFORE_MOVE);
        assert_eq!(compiled().unwrap().len(), PATTERNS.len());
    }

    #[test]
    fn hits_and_clean_text() {
        assert_eq!(scan("ok\npassword=x\n"), vec![("password-assignment", 2)]);
        assert!(scan(r#"{"schema": "nv-stx.evidence.run.v1", "outcome": "Pass"}"#).is_empty());
    }
}
