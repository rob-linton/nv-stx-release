//! No tracked file names an identifier listed in `tests/benchmarks/m0/redacted-identifiers.sha256` (XO, 1 November
//! 2026: the fsp01 BMC read-only account name is kept in SSM, never in the repository). The list holds SHA-256 digests,
//! so the test never needs, and never prints, the identifier itself: every token of every tracked text file is
//! lower-cased and hashed, and a match is reported as `path:line label`.
#![allow(clippy::unwrap_used, clippy::expect_used)] // test code; clippy.toml's allow-in-tests covers only #[test] bodies

use nv_stx_testkit::runner::sha256_hex;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::Command;

const MAX_FILE_BYTES: u64 = 2 << 20;

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .unwrap()
}

/// digest -> label, from the committed list (comments and blank lines skipped).
fn deny_list(root: &Path) -> HashMap<String, String> {
    let text =
        std::fs::read_to_string(root.join("tests/benchmarks/m0/redacted-identifiers.sha256"))
            .expect("HARNESS: tests/benchmarks/m0/redacted-identifiers.sha256 is missing");
    text.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(|l| {
            let (d, label) = l.split_once(char::is_whitespace).expect("digest and label");
            assert!(
                d.len() == 64 && d.bytes().all(|b| b.is_ascii_hexdigit()),
                "HARNESS: bad digest line in the deny list"
            );
            (d.to_owned(), label.trim().to_owned())
        })
        .collect()
}

/// Every hit as (1-based line, label). Tokens split on anything outside `[A-Za-z0-9_-]` and are lower-cased, so
/// `name@host`, `name.domain`, `NAME` and quoted or backticked forms all yield the bare name.
fn scan(text: &str, deny: &HashMap<String, String>) -> Vec<(usize, String)> {
    let mut hits = Vec::new();
    for (i, line) in text.lines().enumerate() {
        for tok in line.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '-')) {
            if (3..=64).contains(&tok.len())
                && let Some(label) = deny.get(&sha256_hex(tok.to_ascii_lowercase().as_bytes()))
            {
                hits.push((i + 1, label.clone()));
            }
        }
    }
    hits
}

#[test]
fn the_scanner_finds_a_listed_token_in_every_form_and_nothing_in_clean_text() {
    let deny = deny_list(&repo_root());
    assert!(
        deny.values().any(|l| l == "canary"),
        "the canary entry must stay in the list (it proves the scanner works)"
    );
    // DENY: the canary is found as a bare word, after an @, in upper case and in backticks, on the right lines.
    let text = "first line\nuser nvstx-redaction-canary-7f3a here\nnvstx-redaction-canary-7f3a@10.9.2.2\n\
                NVSTX-REDACTION-CANARY-7F3A\n`nvstx-redaction-canary-7f3a`, done\n";
    let lines: Vec<usize> = scan(text, &deny).into_iter().map(|(l, _)| l).collect();
    assert_eq!(lines, [2, 3, 4, 5]);
    // PRESERVE: similar but different text is not flagged.
    assert!(
        scan(
            "nvstx-redaction-canary-7f3b nvstx redaction canary\n",
            &deny
        )
        .is_empty()
    );
}

#[test]
fn no_tracked_file_names_a_redacted_identifier() {
    let root = repo_root();
    let deny = deny_list(&root);
    assert!(
        deny.len() >= 2,
        "HARNESS: the deny list parsed {} entries",
        deny.len()
    );
    let out = Command::new("git")
        .arg("-C")
        .arg(&root)
        .args(["ls-files", "-z"])
        .output()
        .expect("HARNESS: git must be installed and the tree a git checkout (never skipped)");
    assert!(out.status.success(), "HARNESS: git ls-files failed");
    let files: Vec<&[u8]> = out
        .stdout
        .split(|b| *b == 0)
        .filter(|p| !p.is_empty())
        .collect();
    assert!(
        files.len() >= 100,
        "HARNESS: git ls-files listed only {} files",
        files.len()
    );
    // every tracked file is scanned exactly as before, split over worker threads (plan §7d item 2: one thread hashed
    // every token of the tree in 55 s on the x86 builder)
    let check = |f: &[u8]| -> Vec<String> {
        let rel = String::from_utf8_lossy(f).into_owned();
        let path = root.join(&rel);
        let Ok(meta) = std::fs::metadata(&path) else {
            return Vec::new(); // deleted in the working tree
        };
        if !meta.is_file() || meta.len() > MAX_FILE_BYTES {
            return Vec::new();
        }
        let bytes = std::fs::read(&path).unwrap();
        if bytes.contains(&0) {
            return Vec::new(); // binary content
        }
        scan(&String::from_utf8_lossy(&bytes), &deny)
            .into_iter()
            .filter(|(_, label)| {
                label != "canary" || rel != "tests/scenarios/tests/no_redacted_identifiers.rs"
            })
            .map(|(line, label)| format!("{rel}:{line} {label}"))
            .collect()
    };
    let workers = std::thread::available_parallelism().map_or(4, |n| n.get().min(16));
    let per = files.len().div_ceil(workers);
    let mut found: Vec<String> = std::thread::scope(|s| {
        let handles: Vec<_> = files
            .chunks(per)
            .map(|chunk| s.spawn(|| chunk.iter().flat_map(|f| check(f)).collect::<Vec<_>>()))
            .collect();
        handles
            .into_iter()
            .flat_map(|h| h.join().unwrap())
            .collect()
    });
    found.sort();
    assert!(
        found.is_empty(),
        "tracked files name a redacted identifier (replace it with a placeholder; the name lives in SSM): {found:?}"
    );
}
