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

    /// Every `$` directly followed by an ASCII digit in `text`, as (1-based line, line).
    fn positional_args(text: &str) -> Vec<(usize, String)> {
        text.lines()
            .enumerate()
            .filter(|(_, l)| {
                l.as_bytes()
                    .windows(2)
                    .any(|w| w[0] == b'$' && w[1].is_ascii_digit())
            })
            .map(|(i, l)| (i + 1, l.to_owned()))
            .collect()
    }

    /// The bodies Claude Code renders with a command's or skill's arguments: every `*.md` under `.claude/commands`
    /// (namespaced subdirectories included) and `.claude/skills/*/SKILL.md`, read at run time so a new file is
    /// covered without editing this test.
    fn rendered_bodies() -> Vec<(String, String)> {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let mut out = Vec::new();
        let mut dirs = vec![root.join(".claude/commands")];
        while let Some(dir) = dirs.pop() {
            for e in std::fs::read_dir(&dir).expect(".claude/commands is readable (harness)") {
                let p = e.expect("dir entry").path();
                if p.is_dir() {
                    dirs.push(p);
                } else if p.extension().is_some_and(|x| x == "md") {
                    let name = p
                        .strip_prefix(&root)
                        .unwrap_or(&p)
                        .to_string_lossy()
                        .into_owned();
                    out.push((
                        name,
                        std::fs::read_to_string(&p).expect("command body is UTF-8"),
                    ));
                }
            }
        }
        let skills = root.join(".claude/skills");
        for e in std::fs::read_dir(&skills).expect(".claude/skills is readable (harness)") {
            let p = e.expect("dir entry").path().join("SKILL.md");
            if p.is_file() {
                let name = p
                    .strip_prefix(&root)
                    .unwrap_or(&p)
                    .to_string_lossy()
                    .into_owned();
                out.push((
                    name,
                    std::fs::read_to_string(&p).expect("SKILL.md is UTF-8"),
                ));
            }
        }
        out
    }

    /// Claude Code substitutes `$0`, `$1`, … (0-based positional arguments) into a command or skill body when it is
    /// invoked with arguments, and leaves them literal without. A `$` directly before a digit in shell or awk text
    /// therefore works only when nobody passes arguments: `/check-security <args>` rendered its Step 0 awk
    /// `substr($0,7)` as `substr(<arg0>,7)`, so every added line came out empty and the secrets, unsafe and FFI
    /// detectors passed vacuously (5 November 2026; `/test <args>` summed `{p+=<arg1>}` to 0 passed). Write awk fields
    /// as `$(0)`, `$(1)` and shell positionals as `${1}`, never `$` then a digit.
    ///
    /// DENY: no rendered body has one. PRESERVE (non-vacuous): the scanner reports a planted `$0` and `$1`, ignores
    /// `${1}`, `$(0)` and `$ARGUMENTS`, and the read covers `/check-security` and at least one `SKILL.md`.
    #[test]
    fn claude_bodies_have_no_bare_positional_args() {
        assert_eq!(
            positional_args("awk '{print $0}'\nd=$(dirname \"$1\")\nok ${1} $(0) $ARGUMENTS\n"),
            vec![
                (1, "awk '{print $0}'".to_owned()),
                (2, "d=$(dirname \"$1\")".to_owned())
            ]
        );
        let bodies = rendered_bodies();
        assert!(
            bodies
                .iter()
                .any(|(n, _)| n == ".claude/commands/check-security.md"),
            "the read covers /check-security: {:?}",
            bodies.iter().map(|(n, _)| n).collect::<Vec<_>>()
        );
        assert!(
            bodies.iter().any(|(n, _)| n.ends_with("/SKILL.md")),
            "the read covers at least one SKILL.md"
        );
        let hits: Vec<String> = bodies
            .iter()
            .flat_map(|(n, t)| {
                positional_args(t)
                    .into_iter()
                    .map(move |(i, l)| format!("{n}:{i}: {l}"))
            })
            .collect();
        assert!(
            hits.is_empty(),
            "{} line(s) put `$` before a digit, which Claude Code replaces with an argument:\n{}",
            hits.len(),
            hits.join("\n")
        );
    }
}
