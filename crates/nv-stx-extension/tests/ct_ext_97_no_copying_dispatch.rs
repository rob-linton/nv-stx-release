//! CT-EXT-97 (static; §3.19.4, the XO's ruling of 4 November 2026): the D36 data path (compression, encryption, EC)
//! dispatches only through the lending `CAbiModule::run_batch_lent`. The copying `run_batch`, with its module-owned
//! staging, is only for callers that cannot move their buffers in (borrowed or non-owned buffers, off the data path)
//! and for the measurement prototype.
//!
//! The check reads every product source of the workspace (`crates/*/src`, `services/*/src`, `providers/*/src`,
//! `plugins/*/src`, `tools/*/src`), comments removed, and refuses any use of the identifier `run_batch` (a call, a
//! method path or a function pointer) except its definition in `providers/cabi.rs` and the callers that
//! [`ALLOWED_CALLERS`] names. Tests, benches, examples and the `tests/scenarios` package (test tooling, which holds the
//! measurement prototype) are outside the product sources. It runs with or without the `cabi-prototype` feature.
#![allow(clippy::expect_used, clippy::panic)] // an integration-test file; SEAM-01 §3.11 allows these in tests

use std::fs;
use std::path::{Path, PathBuf};

/// Product callers of the copying `run_batch` that review accepted as off the data path: `(workspace-relative file,
/// reason)`. Empty: no product code calls it. An entry is added only under SEAM-16 owner review, never for a data-path
/// dispatch site.
const ALLOWED_CALLERS: &[(&str, &str)] = &[];

/// The definition's file, the only place the identifier may appear without an allowlist entry.
const DEFINITION: &str = "crates/nv-stx-extension/src/providers/cabi.rs";

/// The product source roots: `<root>/*/src`.
const ROOTS: &[&str] = &["crates", "services", "providers", "plugins", "tools"];

/// Fewer product sources than this in all is NO DATA, never a pass (411 when the check was written).
const MIN_FILES: usize = 300;

fn workspace() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .nth(2)
        .expect("the workspace root")
        .to_path_buf()
}

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries {
        let path = entry.expect("dir entry").path();
        if path.is_dir() {
            rust_files(&path, out);
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
}

/// `text` with `//` comments and `/* */` blocks blanked (string literals are kept, so a quoted name still counts).
fn strip_comments(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    let (mut in_str, mut line, mut block) = (false, false, 0usize);
    while let Some(c) = chars.next() {
        if line {
            if c == '\n' {
                line = false;
                out.push('\n');
            }
            continue;
        }
        if block > 0 {
            if c == '*' && chars.peek() == Some(&'/') {
                chars.next();
                block -= 1;
            } else if c == '/' && chars.peek() == Some(&'*') {
                chars.next();
                block += 1;
            } else if c == '\n' {
                out.push('\n');
            }
            continue;
        }
        if in_str {
            out.push(c);
            if c == '\\' {
                if let Some(n) = chars.next() {
                    out.push(n);
                }
            } else if c == '"' {
                in_str = false;
            }
            continue;
        }
        match (c, chars.peek()) {
            // the char literal '"' opens no string
            ('\'', Some('"')) => {
                out.push(c);
                out.push(chars.next().unwrap_or('"'));
            }
            ('/', Some('/')) => line = true,
            ('/', Some('*')) => {
                chars.next();
                block = 1;
            }
            ('"', _) => {
                in_str = true;
                out.push(c);
            }
            _ => out.push(c),
        }
    }
    out
}

/// The 1-based lines of `text` (comments already removed) that use the identifier `run_batch` as a whole word, each
/// with whether it is the definition `fn run_batch`.
fn uses(text: &str) -> Vec<(usize, bool)> {
    const TOK: &str = "run_batch";
    let ident = |c: Option<char>| c.is_some_and(|c| c.is_alphanumeric() || c == '_');
    text.match_indices(TOK)
        .filter(|(i, _)| {
            !ident(text[..*i].chars().next_back()) && !ident(text[i + TOK.len()..].chars().next())
        })
        .map(|(i, _)| {
            let line = text[..i].matches('\n').count() + 1;
            let def = text[..i].trim_end().ends_with("fn");
            (line, def)
        })
        .collect()
}

#[test]
fn ct_ext_97_the_scanner_finds_what_it_forbids() {
    // positive controls: a call, a method path (function pointer) and a spaced call are found
    assert_eq!(uses("m.run_batch(&ins, &mut outs, t)"), vec![(1, false)]);
    assert_eq!(uses("let f = CAbiModule::run_batch;"), vec![(1, false)]);
    assert_eq!(uses("x\nm.run_batch (a, b, c)"), vec![(2, false)]);
    assert_eq!(uses("pub fn run_batch(\n"), vec![(1, true)]);
    // and the lending path, longer identifiers and comments are not
    assert!(uses("m.run_batch_lent(b, t); my_run_batch(x)").is_empty());
    assert!(
        uses(&strip_comments(
            "// m.run_batch(a)\n/* run_batch( */ let a = 1;\n/// [`run_batch`]"
        ))
        .is_empty()
    );
    // stripping keeps code and line numbers, and keeps a quoted name
    assert_eq!(
        uses(&strip_comments(
            "// one\nlet s = \"// not a comment\"; m.run_batch(a)"
        )),
        vec![(2, false)]
    );
    assert_eq!(
        uses(&strip_comments("let s = \"run_batch\";")),
        vec![(1, false)]
    );
    // a '"' char literal opens no string, so the comment after it is still removed
    assert!(uses(&strip_comments("let q = '\"';\n// m.run_batch(a)\n")).is_empty());
}

#[test]
fn ct_ext_97_no_data_path_dispatch_site_calls_the_copying_run_batch() {
    let root = workspace();
    let mut files = Vec::new();
    for r in ROOTS {
        let mut per_root = Vec::new();
        let dir = root.join(r);
        let entries = fs::read_dir(&dir)
            .unwrap_or_else(|e| panic!("NO DATA: {} is not readable: {e}", dir.display()));
        for entry in entries {
            rust_files(&entry.expect("dir entry").path().join("src"), &mut per_root);
        }
        assert!(
            !per_root.is_empty(),
            "NO DATA: no product source under {r}/*/src"
        );
        files.extend(per_root);
    }
    assert!(
        files.len() >= MIN_FILES,
        "NO DATA: only {} product sources found (at least {MIN_FILES} expected)",
        files.len()
    );
    let mut definitions = 0usize;
    let mut refused = Vec::new();
    for f in &files {
        let rel = f
            .strip_prefix(&root)
            .expect("under the workspace")
            .to_string_lossy()
            .replace('\\', "/");
        let text = strip_comments(&fs::read_to_string(f).expect("readable source"));
        for (line, def) in uses(&text) {
            if def && rel == DEFINITION {
                definitions += 1;
            } else if !ALLOWED_CALLERS.iter().any(|(file, _)| *file == rel) {
                refused.push(format!("{rel}:{line}"));
            }
        }
    }
    assert_eq!(
        definitions, 1,
        "NO DATA: the definition `fn run_batch` was not found exactly once in {DEFINITION}"
    );
    assert!(
        refused.is_empty(),
        "the copying run_batch is used outside its definition and the allowlist (the data path must lend): {refused:?}"
    );
}
