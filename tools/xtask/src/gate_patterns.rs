//! Regression tests for the detector patterns of the repo's gate commands (`.claude/commands/*.md`).
//!
//! Those commands are Markdown that the agent executes; nothing in `cargo xtask ci` ran their detectors, so a pattern
//! that could never fire went unnoticed (2 November 2026: `/check-security`'s forbid-drop pattern `^-[^-].*#!\[`
//! could not match a removed `#![forbid(unsafe_code)]`, because `[^-]` consumed the `#`). These tests read the
//! pattern from the command file itself and run it through the same `grep -E` the gate runs, so the gate text and
//! the test cannot drift apart.

#[cfg(test)]
mod tests {
    use std::io::Write;
    use std::process::{Command, Stdio};

    const CHECK_SECURITY: &str = include_str!("../../../.claude/commands/check-security.md");

    /// The single-quoted `grep -nE '…'` pattern on the forbid-drop detector line of `/check-security`.
    fn forbid_drop_pattern() -> String {
        let line = CHECK_SECURITY
            .lines()
            .find(|l| l.contains("git diff") && l.contains("grep -nE") && l.contains("forbid"))
            .expect("check-security.md has the forbid-drop detector line");
        let after = line
            .split("grep -nE '")
            .nth(1)
            .expect("the detector uses grep -nE '<pattern>'");
        after
            .split('\'')
            .next()
            .expect("the pattern is single-quoted")
            .to_owned()
    }

    /// How many lines of `input` match `pattern` under `grep -E`, the gate's own matcher.
    fn grep_count(pattern: &str, input: &str) -> usize {
        let mut child = Command::new("grep")
            .args(["-cE", pattern])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .expect("grep runs (harness)");
        child
            .stdin
            .take()
            .expect("stdin")
            .write_all(input.as_bytes())
            .expect("write to grep");
        let out = child.wait_with_output().expect("grep finishes");
        // grep -c prints the count; exit status 1 only means zero matches
        String::from_utf8_lossy(&out.stdout)
            .trim()
            .parse()
            .expect("grep -c prints a count (harness)")
    }

    /// PRESERVE (the gate fires): every way a crate root's `forbid` can be removed in a diff is matched.
    /// DENY (the gate stays quiet): the file header, an unchanged context line, an added line, a removed `deny` and a
    /// removed comment are not. Falsification: the earlier pattern matches none of the removals.
    #[test]
    fn check_security_forbid_drop_pattern_matches_a_removed_forbid() {
        let p = forbid_drop_pattern();
        for removed in [
            "-#![forbid(unsafe_code)]",
            "-    #![forbid(unsafe_code)]",
            "-#![forbid(missing_docs, unsafe_code)]",
            "-#![ forbid(unsafe_code)]",
        ] {
            assert_eq!(
                grep_count(&p, removed),
                1,
                "not matched: {removed} (pattern {p})"
            );
        }
        for quiet in [
            "--- a/crates/x/src/lib.rs",
            " #![forbid(unsafe_code)]",
            "+#![forbid(unsafe_code)]",
            "-#![deny(unsafe_code)]",
            "-// #![forbid(unsafe_code)] was here",
            "-#![forbid(missing_docs)]",
        ] {
            assert_eq!(
                grep_count(&p, quiet),
                0,
                "false positive: {quiet} (pattern {p})"
            );
        }
        // a whole realistic diff: exactly one finding
        let diff = "--- a/crates/x/src/lib.rs\n+++ b/crates/x/src/lib.rs\n@@ -1,3 +1,3 @@\n //! doc\n-#![forbid(unsafe_code)]\n+#![deny(unsafe_code)]\n";
        assert_eq!(grep_count(&p, diff), 1);

        // Falsification: the pattern this test replaced could never fire on any of the removals.
        let old = r"^-[^-].*#!\[[[:space:]]*forbid\([[:space:]]*unsafe_code";
        assert_eq!(grep_count(old, "-#![forbid(unsafe_code)]"), 0);
        assert_eq!(grep_count(old, diff), 0);
    }
}
