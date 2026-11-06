//! The M0 §6.2 deny patterns for committed evidence (WP-M0-02 task 3, F40), shared by `cargo xtask check-secrets`
//! (the CI gate over `evidence/`) and the run publisher (`publish`), so both enforce one list. A scan reports the
//! pattern name and the line number only, never the matched text. One scan is the publisher's alone:
//! [`scan_hardware_ids`] (a six-octet MAC address), which `check-secrets` does not run over committed evidence.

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

/// Cloud resource identifiers that no committed file and no published run may name (SEAM-01 INV-WS-58, 0.22). Records
/// name machines by role (`x86-builder`, `aarch64-builder`) and instance type. Unlike [`PATTERNS`] these are not
/// secrets: `cargo xtask check-secrets` grandfathers the files that named them before 0.22 by digest, and the
/// publisher refuses them outright. A new pattern is appended here with its existing matches grandfathered or
/// scrubbed in the same change (SEAM-01 §13).
pub const IDENTIFIER_PATTERNS: &[(&str, &str)] = &[
    // EC2 instance IDs: `i-` and 8 (legacy) or 17 hex digits, lower case as AWS prints them.
    ("ec2-instance-id", r"\bi-[0-9a-f]{8,17}\b"),
];

/// Compiles every identifier pattern; a pattern that does not compile is an error, never a silently skipped check.
pub fn identifier_compiled() -> Result<Vec<(&'static str, Regex)>, regex::Error> {
    IDENTIFIER_PATTERNS
        .iter()
        .map(|(n, p)| Ok((*n, Regex::new(p)?)))
        .collect()
}

/// Scans one text for [`IDENTIFIER_PATTERNS`]; returns (pattern name, line number) hits, never the matched text. A
/// pattern-compile failure is a hit named `identifier-pattern-compile-error` on line 0, so it fails closed.
pub fn scan_identifiers(text: &str) -> Vec<(&'static str, usize)> {
    match identifier_compiled() {
        Ok(res) => scan_with(&res, text),
        Err(_) => vec![("identifier-pattern-compile-error", 0)],
    }
}

fn is_hex(b: Option<&u8>) -> bool {
    b.is_some_and(u8::is_ascii_hexdigit)
}

fn is_sep(b: Option<&u8>) -> bool {
    matches!(b, Some(b':' | b'-'))
}

/// A standalone octet (two hex digits with no letter or digit before them) followed by a separator ends at `end`.
fn standalone_octet_before(l: &[u8], end: usize) -> bool {
    // `end` is the index of the separator; the octet is l[end-2..end]
    end >= 2
        && is_hex(l.get(end - 2))
        && is_hex(l.get(end - 1))
        && (end == 2 || !l[end - 3].is_ascii_alphanumeric())
}

/// Scans one text for hardware identifiers that no published run may carry: a MAC address, the XO's redaction ruling
/// of 4 November 2026 (M0 §6.2's deny list, `tests/benchmarks/m0/probe/redact.py` rule `mac-address`, whose
/// boundaries this mirrors): exactly six octets with one consistent `:` or `-` separator, not part of a longer octet
/// run (a 32-octet fingerprint, an eight-octet ID), and not hidden by a label before it (`mac:`) or a suffix after it
/// (`-eth0`). Returns ("mac-address", line number) once per line, never the matched text. EX-D0-02 step 01's
/// platform snapshot (6 November 2026) printed 14 card MACs and published with `secrets_removed: true`.
pub fn scan_hardware_ids(text: &str) -> Vec<(&'static str, usize)> {
    let mut hits = Vec::new();
    for (n, line) in text.lines().enumerate() {
        let l = line.as_bytes();
        let found = (0..l.len().saturating_sub(16)).any(|i| {
            let w = &l[i..i + 17];
            let sep = w[2];
            let shape = (0..6)
                .all(|k| w[3 * k].is_ascii_hexdigit() && w[3 * k + 1].is_ascii_hexdigit())
                && (sep == b':' || sep == b'-')
                && (1..5).all(|k| w[3 * k + 2] == sep);
            if !shape {
                return false;
            }
            // before: no hex digit, and no standalone octet plus separator (the tail of a longer run)
            let before_ok = i == 0
                || (!l[i - 1].is_ascii_hexdigit()
                    && !(is_sep(l.get(i - 1)) && standalone_octet_before(l, i - 1)));
            // after: no hex digit, and no separator plus an octet that ends at a non-alphanumeric or the line end
            let j = i + 17;
            let longer_after = is_sep(l.get(j))
                && is_hex(l.get(j + 1))
                && is_hex(l.get(j + 2))
                && l.get(j + 3).is_none_or(|c| !c.is_ascii_alphanumeric());
            let after_ok = !is_hex(l.get(j)) && !longer_after;
            before_ok && after_ok
        });
        if found {
            hits.push(("mac-address", n + 1));
        }
    }
    hits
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

    /// The 4 November 2026 MAC rule: MACs are found on the right lines (either separator, upper or lower case, behind a
    /// label, before a suffix). Times, fingerprints and package versions are clean. The MAC-derived forms that
    /// redact.py's later rules catch (an EUI-64 IPv6 address, an eight-octet ID, a seven-octet client-id, mixed
    /// separators) are outside this rule, so this scan does not refuse them (a stated gap, not a clean bill).
    #[test]
    fn mac_addresses_hit_and_near_misses_do_not() {
        // RFC 7042 documentation values (00-00-5E-00-53-00..FF), never a capture; built from parts.
        let m = |s: &str| ["00", "00", "5e", "00", "53", "01"].join(s);
        let text = format!(
            "nic p0 {}\nmac:{}\nlink {}-eth0\n{}\nclean 12:34:56\n",
            m(":"),
            m(":"),
            m("-"),
            m(":").to_uppercase()
        );
        assert_eq!(
            scan_hardware_ids(&text),
            vec![
                ("mac-address", 1),
                ("mac-address", 2),
                ("mac-address", 3),
                ("mac-address", 4)
            ]
        );
        let fp32 = ["ab"; 32].join(":");
        let eight = format!("{}:01:02", m(":"));
        let seven = format!("01:{}", m(":"));
        let mixed = "00:00-5e:00:53:01";
        let clean = format!(
            "sha256 Fingerprint={fp32}\n\
             pkg doca-devel 1-3.5.0098-1.26.07.0.7.7.bf.4.16.0.14075\n2026-11-06T17:22:32Z\n"
        );
        assert!(
            scan_hardware_ids(&clean).is_empty(),
            "{:?}",
            scan_hardware_ids(&clean)
        );
        // outside this rule (redact.py's eui64-ipv6, eight-octet-id, mac-in-run, mac-mixed-sep): not refused here
        let outside = format!(
            "inet6 fe80::200:5eff:fe00:5301/64\nguid {eight}\nclient-id {seven}\n{mixed}\n"
        );
        assert!(
            scan_hardware_ids(&outside).is_empty(),
            "{:?}",
            scan_hardware_ids(&outside)
        );
    }

    /// CT-WS-57 (pattern half): instance IDs are found on the right lines, and look-alikes are not.
    #[test]
    fn ct_ws_57_instance_ids_hit_and_near_misses_do_not() {
        // Built from parts so this source file never holds a whole ID.
        let id17 = format!("i-{}", "0123456789abcdef0");
        let id8 = format!("i-{}", "0a1b2c3d");
        let text = format!(
            "role x86-builder\n\"instance_id\": \"{id17}\",\nlegacy {id8} here\n(`{id17}`)\n"
        );
        assert_eq!(
            scan_identifiers(&text),
            vec![
                ("ec2-instance-id", 2),
                ("ec2-instance-id", 3),
                ("ec2-instance-id", 4)
            ]
        );
        // The deny-only scan is unchanged: an instance ID is not a secret.
        assert!(scan(&text).is_empty());
        for clean in [
            "x86-builder aarch64-builder c7i.16xlarge r7g.4xlarge",
            "ami-0123456789abcdef0 eni-0123456789abcdef0 vol-0123456789abcdef0",
            "multi-0123abcd api-deadbeef wifi-0123456789abcdef0",
            "sha256 662a845aaef68dff1f6d80ea386a753fa7563a4d6c8271c9f42713f16b7d8b07",
            "i-1234567 is seven digits",
            "i-0123456789abcdef0g has a trailing letter",
            "I-0123456789ABCDEF0 upper case",
        ] {
            assert!(
                scan_identifiers(clean).is_empty(),
                "false positive: {clean}"
            );
        }
        assert_eq!(
            identifier_compiled().unwrap().len(),
            IDENTIFIER_PATTERNS.len()
        );
    }
}
