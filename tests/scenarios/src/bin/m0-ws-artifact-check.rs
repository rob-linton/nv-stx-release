//! `m0-ws-artifact-check`: the off-card half of WP-M0-03 task 8's version run (scenario `m0-ws-artifact-runs`, run
//! plan `m0-ws-agent-version-1`). It checks that the binary that ran on the card is the one its `xtask dist` build
//! record describes, and that the card can run it.
//!
//! `m0-ws-artifact-check --record <build-record.v1.json> --stdout <workload.stdout>` reads the build record and the
//! run's stdout (`nv-stx-agent --version`, then `ldd --version | head -n 1` and `ldd ./nv-stx-agent`). It checks:
//! - **Identity:** the first line is `<record artifact> <record version>`, `source_revision=` equals the record's
//!   `source.revision`, and `build_profile=` equals its `profile`.
//! - **NEEDED:** every library in the record's `binary.needed` resolves on the card (`<name> => /path (0x…)`, or for
//!   the program interpreter, which ldd prints as its absolute path alone, `/…/<name> (0x…)`), and no line says
//!   `not found`.
//! - **glibc:** the card's glibc (`ldd (…) 2.NN`) is at least the record's `binary.glibc_max` (`GLIBC_2.NN`).
//!
//! It prints one JSON object with `"verdict": "match"` or `"mismatch"` and the failed checks. Exit 0 on a match, 1
//! on a mismatch, 2 on a usage or input error. It reads files only; it never reaches a card.
#![forbid(unsafe_code)]
#![allow(clippy::print_stdout, clippy::print_stderr)] // a CLI tool (SEAM-01 §3.11)

use serde_json::{Value, json};
use std::process::ExitCode;

/// `(major, minor)` of a `2.NN` or `GLIBC_2.NN` version.
fn glibc_version(s: &str) -> Option<(u32, u32)> {
    let v = s.strip_prefix("GLIBC_").unwrap_or(s);
    let (a, b) = v.split_once('.')?;
    let b = b.split(|c: char| !c.is_ascii_digit()).next()?;
    Some((a.parse().ok()?, b.parse().ok()?))
}

/// The card's glibc from `ldd --version`'s first line, e.g. `ldd (Ubuntu GLIBC 2.39-0ubuntu8.4) 2.39`.
fn card_glibc(stdout: &str) -> Option<(u32, u32)> {
    let l = stdout.lines().find(|l| l.starts_with("ldd ("))?;
    glibc_version(l.rsplit(' ').next()?)
}

/// Every check that fails, as one line each; empty on a match.
fn check(record: &Value, stdout: &str) -> Vec<String> {
    let mut e = Vec::new();
    let s = |p: &str| record.pointer(p).and_then(Value::as_str).unwrap_or("");
    let (artifact, version, revision, profile) = (
        s("/artifact"),
        s("/version"),
        s("/source/revision"),
        s("/profile"),
    );
    if artifact.is_empty() || version.is_empty() || revision.is_empty() || profile.is_empty() {
        e.push(
            "the build record names no artifact, version, source.revision or profile".to_owned(),
        );
        return e;
    }
    let first = stdout.lines().next().unwrap_or("");
    if first != format!("{artifact} {version}") {
        e.push(format!(
            "first line `{first}` is not `{artifact} {version}`"
        ));
    }
    let field = |k: &str| {
        stdout
            .lines()
            .find_map(|l| l.strip_prefix(&format!("{k}=")))
            .unwrap_or("")
    };
    if field("source_revision") != revision {
        e.push(format!(
            "source_revision `{}` is not the record's `{revision}`",
            field("source_revision")
        ));
    }
    if field("build_profile") != profile {
        e.push(format!(
            "build_profile `{}` is not the record's `{profile}`",
            field("build_profile")
        ));
    }
    let needed: Vec<&str> = record
        .pointer("/binary/needed")
        .and_then(Value::as_array)
        .map(|a| a.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default();
    if needed.is_empty() {
        e.push("the build record lists no binary.needed".to_owned());
    }
    for n in &needed {
        let resolved = stdout.lines().any(|l| {
            let mut w = l.split_whitespace();
            let (a, b, c) = (w.next(), w.next(), w.next());
            // `<name> => /path (0x…)`: a library the loader found
            let mapped = a == Some(n) && b == Some("=>") && c.is_some_and(|p| p.starts_with('/'));
            // `/path/<name> (0x…)`: the program interpreter (aarch64 lists ld-linux-aarch64.so.1 as NEEDED), which ldd
            // prints by its absolute path with its load address and no `=>`
            let interp = a.is_some_and(|p| p.starts_with('/') && p.rsplit('/').next() == Some(n))
                && b.is_some_and(|x| x.starts_with("(0x") && x.ends_with(')'))
                && c.is_none();
            mapped || interp
        });
        if !resolved {
            e.push(format!("NEEDED `{n}` does not resolve on the card"));
        }
    }
    if stdout.lines().any(|l| l.contains("not found")) {
        e.push("ldd reports a library `not found`".to_owned());
    }
    match (glibc_version(s("/binary/glibc_max")), card_glibc(stdout)) {
        (Some(want), Some(have)) if have >= want => {}
        (Some(want), Some(have)) => e.push(format!(
            "card glibc {}.{} is below the record's {}.{}",
            have.0, have.1, want.0, want.1
        )),
        (None, _) => e.push("the build record has no binary.glibc_max".to_owned()),
        (_, None) => e.push("no `ldd (…) 2.NN` line in the run's stdout".to_owned()),
    }
    e
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let get = |k: &str| {
        args.iter()
            .position(|a| a == k)
            .and_then(|i| args.get(i + 1))
    };
    let (Some(rec), Some(out), 4) = (get("--record"), get("--stdout"), args.len()) else {
        eprintln!(
            "usage: m0-ws-artifact-check --record <build-record.v1.json> --stdout <workload.stdout>"
        );
        return ExitCode::from(2);
    };
    let record: Value = match std::fs::read(rec)
        .map_err(|e| e.to_string())
        .and_then(|b| serde_json::from_slice(&b).map_err(|e| e.to_string()))
    {
        Ok(v) => v,
        Err(e) => {
            eprintln!("m0-ws-artifact-check: {rec}: {e}");
            return ExitCode::from(2);
        }
    };
    let stdout = match std::fs::read_to_string(out) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("m0-ws-artifact-check: {out}: {e}");
            return ExitCode::from(2);
        }
    };
    let failed = check(&record, &stdout);
    let v = json!({
        "tool": "m0-ws-artifact-check",
        "verdict": if failed.is_empty() { "match" } else { "mismatch" },
        "artifact": record.pointer("/artifact"),
        "build_id": record.pointer("/binary/build_id"),
        "failed": failed,
    });
    println!("{}", serde_json::to_string_pretty(&v).unwrap_or_default());
    if failed.is_empty() {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record() -> Value {
        json!({"artifact": "nv-stx-agent", "version": "0.1.0", "profile": "release",
               "source": {"revision": "cf78c511f1f1bf13245c74b93456fe7829ad23b4"},
               "binary": {"needed": ["libc.so.6", "libgcc_s.so.1"], "glibc_max": "GLIBC_2.34",
                          "build_id": "84699ba842a0b8a1cce481f2ef718e3df8c9164b"}})
    }

    const OUT: &str = "nv-stx-agent 0.1.0
source_revision=cf78c511f1f1bf13245c74b93456fe7829ad23b4
build_profile=release
lock_sha256=00
toolchain=1.98.1
nv-stx-agent-version-ok
ldd (Ubuntu GLIBC 2.39-0ubuntu8.4) 2.39
\tlinux-vdso.so.1 (0x0000ffff9e1b0000)
\tlibgcc_s.so.1 => /lib/aarch64-linux-gnu/libgcc_s.so.1 (0x0000ffff9df50000)
\tlibc.so.6 => /lib/aarch64-linux-gnu/libc.so.6 (0x0000ffff9dd90000)
\t/lib/ld-linux-aarch64.so.1 (0x0000ffff9e170000)
nv-stx-ldd-ok
";

    #[test]
    fn the_recorded_binary_on_a_card_that_runs_it_matches() {
        assert_eq!(check(&record(), OUT), Vec::<String>::new());
    }

    #[test]
    fn each_disagreement_is_a_mismatch() {
        let r = record();
        let cases = [
            ("other build", OUT.replace("cf78c511f1f1", "000000000000")),
            (
                "dev profile",
                OUT.replace("build_profile=release", "build_profile=dev"),
            ),
            (
                "other version",
                OUT.replace("nv-stx-agent 0.1.0", "nv-stx-agent 0.2.0"),
            ),
            (
                "missing lib",
                OUT.replace(
                    "libgcc_s.so.1 => /lib/aarch64-linux-gnu/libgcc_s.so.1",
                    "libgcc_s.so.1 => not found",
                ),
            ),
            ("old glibc", OUT.replace(") 2.39", ") 2.31")),
            ("no ldd line", OUT.replace("ldd (Ubuntu", "lld (Ubuntu")),
        ];
        for (what, out) in cases {
            assert!(!check(&r, &out).is_empty(), "{what}");
        }
        let mut newer = record();
        newer["binary"]["glibc_max"] = json!("GLIBC_2.40");
        assert!(
            !check(&newer, OUT).is_empty(),
            "record above the card's glibc"
        );
        let mut empty = record();
        empty["binary"]["needed"] = json!([]);
        assert!(
            !check(&empty, OUT).is_empty(),
            "a record without NEEDED never matches"
        );
    }

    /// The aarch64 build record lists the program interpreter in NEEDED (row 14c, fsp01-bf3, 15 Nov 2026).
    fn aarch64_record() -> Value {
        let mut r = record();
        r["binary"]["needed"] = json!(["ld-linux-aarch64.so.1", "libc.so.6", "libgcc_s.so.1"]);
        r
    }

    #[test]
    fn allow_the_interpreter_resolved_by_its_absolute_path() {
        // the card's real ldd shape: the interpreter has no `=>`
        assert_eq!(check(&aarch64_record(), OUT), Vec::<String>::new());
    }

    #[test]
    fn deny_an_interpreter_ldd_did_not_load() {
        let r = aarch64_record();
        let cases = [
            (
                "interpreter line absent",
                OUT.replace("\t/lib/ld-linux-aarch64.so.1 (0x0000ffff9e170000)\n", ""),
            ),
            (
                "another interpreter",
                OUT.replace("ld-linux-aarch64.so.1 (", "ld-linux-x86-64.so.2 ("),
            ),
            (
                "a name that only ends like it",
                OUT.replace("/lib/ld-linux-aarch64.so.1", "/lib/xld-linux-aarch64.so.1"),
            ),
            (
                "a bare name, not a path",
                OUT.replace("/lib/ld-linux-aarch64.so.1", "ld-linux-aarch64.so.1"),
            ),
            ("no load address", OUT.replace(" (0x0000ffff9e170000)", "")),
            (
                "not found",
                OUT.replace(
                    "/lib/ld-linux-aarch64.so.1 (0x0000ffff9e170000)",
                    "/lib/ld-linux-aarch64.so.1 => not found",
                ),
            ),
        ];
        for (what, out) in cases {
            assert!(!check(&r, &out).is_empty(), "{what}");
        }
    }

    #[test]
    fn glibc_versions_compare_numerically() {
        assert_eq!(glibc_version("GLIBC_2.34"), Some((2, 34)));
        assert_eq!(glibc_version("2.39-0ubuntu8"), Some((2, 39)));
        assert!(glibc_version("2.4").unwrap() < glibc_version("2.34").unwrap());
        assert_eq!(card_glibc(OUT), Some((2, 39)));
    }
}
