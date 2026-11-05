//! Shared helpers: findings, hashing, file walking, subprocesses, Cargo.lock parsing.

use anyhow::{Context, Result, bail};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::process::Command;

/// Errors fail a gate; warnings are reported and never fail it. Each message starts with its rule ID.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Findings {
    /// Gate-failing violations.
    pub errors: Vec<String>,
    /// Reported, non-failing notes.
    pub warnings: Vec<String>,
}

impl Findings {
    /// Records a violation.
    pub fn err(&mut self, msg: impl Into<String>) {
        self.errors.push(msg.into());
    }
    /// Records a warning.
    pub fn warn(&mut self, msg: impl Into<String>) {
        self.warnings.push(msg.into());
    }
    /// Appends another set of findings.
    pub fn extend(&mut self, other: Findings) {
        self.errors.extend(other.errors);
        self.warnings.extend(other.warnings);
    }
    /// True when no error was recorded.
    pub fn ok(&self) -> bool {
        self.errors.is_empty()
    }
    /// True when some error contains `needle` (test helper).
    pub fn has(&self, needle: &str) -> bool {
        self.errors.iter().any(|e| e.contains(needle))
    }
    /// Prints the findings under a gate name and returns whether the gate passed.
    #[allow(clippy::print_stdout)] // CLI report
    pub fn report(&self, gate: &str) -> bool {
        for w in &self.warnings {
            println!("  warning: {w}");
        }
        for e in &self.errors {
            println!("  error: {e}");
        }
        let verdict = if self.ok() { "pass" } else { "FAIL" };
        println!(
            "{gate}: {verdict} ({} errors, {} warnings)",
            self.errors.len(),
            self.warnings.len()
        );
        self.ok()
    }
}

/// Lower-case hex SHA-256 of `bytes`.
pub fn sha256_hex(bytes: &[u8]) -> String {
    let d = Sha256::digest(bytes);
    d.iter().map(|b| format!("{b:02x}")).collect()
}

/// Lower-case hex SHA-256 of a file.
pub fn sha256_file(path: &Path) -> Result<String> {
    Ok(sha256_hex(
        &std::fs::read(path).with_context(|| format!("reading {}", path.display()))?,
    ))
}

/// Reads a UTF-8 file.
pub fn read(path: &Path) -> Result<String> {
    std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))
}

/// Directory names never walked (build output, VCS, nested build dirs, local captures).
const SKIP_DIRS: &[&str] = &["target", ".git", ".nv-stx-dev", "node_modules", "build"];

/// Every file under `dir` (sorted), skipping build output and VCS directories.
pub fn walk(dir: &Path) -> Vec<PathBuf> {
    walk_skipping(dir, SKIP_DIRS)
}

/// Every file under `dir` (sorted), skipping only `.git`; for scans that must not miss a directory whatever its
/// name (the secret scan of `evidence/`).
pub fn walk_all(dir: &Path) -> Vec<PathBuf> {
    walk_skipping(dir, &[".git"])
}

/// Every symlink under `dir` (sorted), never followed, skipping only `.git`. `walk` and `walk_all` leave symlinks out;
/// a gate that must not skip anything silently reports these instead.
pub fn symlinks_under(dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        let Ok(rd) = std::fs::read_dir(&d) else {
            continue;
        };
        for e in rd.flatten() {
            match e.file_type() {
                Ok(t) if t.is_symlink() => out.push(e.path()),
                Ok(t) if t.is_dir() && e.file_name() != ".git" => stack.push(e.path()),
                _ => {}
            }
        }
    }
    out.sort();
    out
}

fn walk_skipping(dir: &Path, skip: &[&str]) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        let Ok(rd) = std::fs::read_dir(&d) else {
            continue;
        };
        for e in rd.flatten() {
            let p = e.path();
            let name = e.file_name().to_string_lossy().into_owned();
            match e.file_type() {
                Ok(t) if t.is_dir() => {
                    if !skip.contains(&name.as_str()) {
                        stack.push(p);
                    }
                }
                Ok(t) if t.is_file() => out.push(p),
                _ => {}
            }
        }
    }
    out.sort();
    out
}

/// `path` relative to `root`, with `/` separators.
pub fn rel(root: &Path, path: &Path) -> String {
    path.strip_prefix(root)
        .unwrap_or(path)
        .to_string_lossy()
        .replace('\\', "/")
}

/// Runs a command and returns its stdout; fails with stderr on a non-zero exit.
pub fn run_capture(cmd: &mut Command) -> Result<String> {
    let out = cmd.output().with_context(|| format!("spawning {cmd:?}"))?;
    if !out.status.success() {
        bail!(
            "{cmd:?} failed ({}): {}",
            out.status,
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

/// Runs a command with inherited stdio and reports success.
pub fn run_status(cmd: &mut Command) -> Result<bool> {
    Ok(cmd
        .status()
        .with_context(|| format!("spawning {cmd:?}"))?
        .success())
}

/// One `[[package]]` of a Cargo.lock.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct LockEntry {
    /// Package name.
    pub name: String,
    /// Exact version.
    pub version: String,
    /// `registry+...` for third-party crates; `None` for path (first-party) packages.
    pub source: Option<String>,
    /// Registry checksum.
    pub checksum: Option<String>,
}

impl LockEntry {
    /// True for crates.io (registry) packages.
    pub fn is_registry(&self) -> bool {
        self.source
            .as_deref()
            .is_some_and(|s| s.starts_with("registry+"))
    }
}

/// Parses the `[[package]]` entries of a Cargo.lock.
pub fn parse_lock(text: &str) -> Result<Vec<LockEntry>> {
    let v: toml::Value = toml::from_str(text).context("parsing Cargo.lock")?;
    let mut out = Vec::new();
    for p in v
        .get("package")
        .and_then(|p| p.as_array())
        .into_iter()
        .flatten()
    {
        let s = |k: &str| p.get(k).and_then(|x| x.as_str()).map(str::to_owned);
        out.push(LockEntry {
            name: s("name").unwrap_or_default(),
            version: s("version").unwrap_or_default(),
            source: s("source"),
            checksum: s("checksum"),
        });
    }
    Ok(out)
}

/// Names of the third-party packages in a lockfile.
pub fn registry_names(lock: &[LockEntry]) -> BTreeSet<String> {
    lock.iter()
        .filter(|e| e.is_registry())
        .map(|e| e.name.clone())
        .collect()
}

/// Whether rustc lexes `c` as whitespace (Unicode `Pattern_White_Space`, the set `rustc_lexer::is_whitespace`
/// accepts) although neither `u8::is_ascii_whitespace` nor, for U+200E/U+200F, the regex `\s` does: U+000B, U+0085,
/// U+200E, U+200F, U+2028, U+2029 (SEAM-01 0.53, /check-security MED-1 P4).
pub fn is_unlisted_rust_whitespace(c: char) -> bool {
    matches!(
        c,
        '\u{000B}' | '\u{0085}' | '\u{200E}' | '\u{200F}' | '\u{2028}' | '\u{2029}'
    )
}

/// `src` with each [`is_unlisted_rust_whitespace`] character replaced by as many ASCII spaces as it has UTF-8 bytes,
/// so byte offsets are kept: `ids::\u{200E}mint` compiles as `ids::mint` and must read as it (SEAM-01 0.53,
/// /check-security MED-1 P4). A pre-pass, run before [`strip_rust_noncode`] by the seal scans (`layers::scan_code`);
/// inside a literal or a comment the change is invisible, since those are blanked anyway.
pub fn map_rust_whitespace(src: &str) -> String {
    if !src.chars().any(is_unlisted_rust_whitespace) {
        return src.to_owned();
    }
    let mut out = String::with_capacity(src.len());
    for c in src.chars() {
        if is_unlisted_rust_whitespace(c) {
            out.extend(std::iter::repeat_n(' ', c.len_utf8()));
        } else {
            out.push(c);
        }
    }
    out
}

/// Strips `//` and `/* */` comments, string and char literals from Rust source, keeping line structure, so that
/// keyword scans (`unsafe`, crate paths) do not match text in comments or strings.
pub fn strip_rust_noncode(src: &str) -> String {
    let b = src.as_bytes();
    let mut out = String::with_capacity(src.len());
    let mut i = 0;
    let n = b.len();
    let push_blank = |out: &mut String, c: u8| out.push(if c == b'\n' { '\n' } else { ' ' });
    while i < n {
        let c = b[i];
        if c == b'/' && i + 1 < n && b[i + 1] == b'/' {
            while i < n && b[i] != b'\n' {
                out.push(' ');
                i += 1;
            }
        } else if c == b'/' && i + 1 < n && b[i + 1] == b'*' {
            let mut depth = 0usize;
            while i < n {
                if b[i] == b'/' && i + 1 < n && b[i + 1] == b'*' {
                    depth += 1;
                    out.push_str("  ");
                    i += 2;
                } else if b[i] == b'*' && i + 1 < n && b[i + 1] == b'/' {
                    depth = depth.saturating_sub(1);
                    out.push_str("  ");
                    i += 2;
                    if depth == 0 {
                        break;
                    }
                } else {
                    push_blank(&mut out, b[i]);
                    i += 1;
                }
            }
        } else if c == b'r'
            && i + 1 < n
            && (b[i + 1] == b'"' || b[i + 1] == b'#')
            && (!prev_ident(b, i)
                || (i >= 1 && (b[i - 1] == b'b' || b[i - 1] == b'c') && !prev_ident(b, i - 1)))
        {
            // raw string r"..." or r#"..."#, also with a `b` (byte) or `c` (C string) prefix: `br"\"`, `cr#"..."#`.
            // Without the prefix case, `br"\"` read as a plain string whose `\"` escapes the quote, and the code up to
            // the next quote was blanked: a sealed call could hide there (X5-c1 /check-security M1, SEAM-01 0.56)
            let mut j = i + 1;
            let mut hashes = 0;
            while j < n && b[j] == b'#' {
                hashes += 1;
                j += 1;
            }
            if j < n && b[j] == b'"' {
                let end: Vec<u8> = std::iter::once(b'"')
                    .chain(std::iter::repeat_n(b'#', hashes))
                    .collect();
                j += 1;
                while j < n && !b[j..].starts_with(&end) {
                    j += 1;
                }
                let stop = (j + end.len()).min(n);
                for &ch in &b[i..stop] {
                    push_blank(&mut out, ch);
                }
                i = stop;
            } else {
                out.push('r');
                i += 1;
            }
        } else if c == b'"' {
            out.push(' ');
            i += 1;
            while i < n && b[i] != b'"' {
                if b[i] == b'\\' && i + 1 < n {
                    push_blank(&mut out, b[i]);
                    i += 1;
                }
                push_blank(&mut out, b[i]);
                i += 1;
            }
            if i < n {
                out.push(' ');
                i += 1;
            }
        } else if c == b'\'' {
            // char literal ('x', '\n', '\'', '\\', '\x7F', '\u{..}', 'é') versus lifetime ('a). After a backslash the
            // escaped character is at i + 2, so the close is searched from i + 3: from i + 2, `'\''` closed at its
            // escaped quote and the real close opened a phantom literal that hid code (SEAM-01 0.53, #599 review B1)
            let close = if i + 3 < n && b[i + 1] == b'\\' {
                b[i + 3..]
                    .iter()
                    .take(10)
                    .position(|&x| x == b'\'')
                    .map(|p| i + 3 + p)
            } else if i + 2 < n && b[i + 2] == b'\'' {
                Some(i + 2)
            } else if i + 1 < n && b[i + 1] >= 0xc0 {
                // one multi-byte character
                let end = i + 1 + utf8_len(b[i + 1]);
                (b.get(end) == Some(&b'\'')).then_some(end)
            } else {
                None
            };
            match close {
                Some(end) => {
                    for &ch in &b[i..=end] {
                        push_blank(&mut out, ch);
                    }
                    i = end + 1;
                }
                None => {
                    out.push('\'');
                    i += 1;
                }
            }
        } else {
            // copy one UTF-8 character
            let ch_len = utf8_len(c);
            out.push_str(&src[i..(i + ch_len).min(n)]);
            i += ch_len;
        }
    }
    out
}

fn prev_ident(b: &[u8], i: usize) -> bool {
    i > 0 && (b[i - 1].is_ascii_alphanumeric() || b[i - 1] == b'_')
}

fn utf8_len(first: u8) -> usize {
    match first {
        0x00..=0x7f => 1,
        0xc0..=0xdf => 2,
        0xe0..=0xef => 3,
        _ => 4,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strip_removes_comments_strings_keeps_code() {
        let s = "let a = \"unsafe\"; // unsafe\n/* unsafe /* nested */ */ unsafe { x }\nlet c = 'u'; fn f<'a>() {}\nr#\"unsafe\"#";
        let t = strip_rust_noncode(s);
        assert_eq!(t.matches("unsafe").count(), 1, "{t}");
        assert!(t.contains("fn f<'a>()"));
        assert_eq!(t.lines().count(), s.lines().count());
    }

    /// CT-WS-66 (X5-c1 /check-security M1): a `b`/`c`-prefixed raw string is a raw string, so its trailing `\` escapes
    /// nothing and the code after it stays visible to the scans. An identifier that merely ends in `r` before a quote
    /// is not a raw-string prefix.
    #[test]
    fn ct_ws_66_prefixed_raw_strings_do_not_hide_code() {
        let s = "let a = br\"\\\";\nlet v = seal_record;\nlet b = br\"\\\";\nlet c = cr#\"x\"#; let d = seal_record;";
        let t = strip_rust_noncode(s);
        assert_eq!(t.matches("seal_record").count(), 2, "{t}");
        assert_eq!(t.lines().count(), s.lines().count());
        // the raw strings themselves are blanked
        assert!(!t.contains('\\'), "{t}");
        // the paired positive: an identifier ending in `r` before a quoted string is not a raw-string prefix
        let s2 = "let bar = 1; f(bar\"x\"); let w = seal_record;";
        assert_eq!(strip_rust_noncode(s2).matches("seal_record").count(), 1);
    }

    /// SEAM-01 0.53, #599 review B1: an escaped char literal closes after its escaped character. DENY: `'\''` read
    /// with the close searched from the escaped quote made `['\'','"']` open a phantom string that hid the code after
    /// it, up to the next `"`. PRESERVE: every char-literal form is still blanked (`'"'` opens no string), a lifetime
    /// is kept, and offsets and lines are kept.
    #[test]
    fn ct_ws_66_escaped_char_literals_hide_no_code() {
        for s in [
            "let a = ['\\'','\"']; let _ = nv_stx_transport::verify::seal_record; let s = \"\";",
            "let a = ['\\'','\"']; let c = RequestContext::mint(x); let s = \"\";",
            "let a = '\\\\'; let b = '\"'; let c = RequestContext::mint(x); let s = \"\";",
        ] {
            let t = strip_rust_noncode(s);
            assert_eq!(t.len(), s.len(), "{s}");
            assert!(
                t.contains("seal_record") || t.contains("RequestContext::mint(x)"),
                "{s}: {t:?}"
            );
        }
        let forms = "let v = ['\\'', '\\\\', '\\n', '\\x7F', '\\u{10FFFF}', '\u{e9}', '\"', 'x']; fn f<'a>(x: &'a u8) {}";
        let t = strip_rust_noncode(forms);
        assert_eq!(t.len(), forms.len());
        assert!(t.starts_with("let v = ["), "{t:?}");
        assert!(
            !t.contains('\\') && !t.contains('"') && !t.contains("7F") && !t.contains("10FFFF"),
            "{t:?}"
        );
        assert!(!t.contains('\u{e9}'), "{t:?}");
        assert!(t.contains("fn f<'a>(") && t.contains("&'a u8"), "{t:?}");
    }

    /// SEAM-01 0.53, /check-security MED-1 P4: every Pattern_White_Space character rustc accepts that the scans' `\s`
    /// or `is_ascii_whitespace` miss reads as ASCII spaces, byte for byte. PRESERVE: other non-ASCII text (an
    /// identifier, U+00A0, which rustc refuses as whitespace) is kept, a string with the characters is still blanked
    /// by the strip after it, offsets are kept, and text without them is returned unchanged.
    #[test]
    fn ct_ws_65_pattern_white_space_reads_as_ascii_space() {
        for ws in [
            '\u{000B}', '\u{0085}', '\u{200E}', '\u{200F}', '\u{2028}', '\u{2029}',
        ] {
            let s = format!("ids::{ws}mint::<Lb,{ws}K>(e); CommitId::{ws}generate(e);");
            let t = map_rust_whitespace(&s);
            assert_eq!(t.len(), s.len(), "{ws:?}");
            assert!(t.is_ascii(), "{ws:?}: {t:?}");
            assert!(
                t.split_ascii_whitespace().any(|w| w == "mint::<Lb,"),
                "{ws:?}: {t:?}"
            );
            assert!(t.contains("CommitId::"), "{ws:?}: {t:?}");
        }
        let kept = "let \u{00E9}t\u{00E9} = a\u{00A0}b; let s = \"a\u{200E}b\"; // c\u{2028}d\n";
        let t = strip_rust_noncode(&map_rust_whitespace(kept));
        assert_eq!(t.len(), kept.len());
        assert!(
            t.starts_with("let \u{00E9}t\u{00E9} = a\u{00A0}b;"),
            "{t:?}"
        );
        assert!(!t.contains('\u{200E}') && !t.contains('\u{2028}'), "{t:?}");
        assert_eq!(map_rust_whitespace("let x = 1;"), "let x = 1;");
    }

    #[test]
    fn lock_parse_marks_registry() {
        let l = parse_lock(
            "version = 4\n[[package]]\nname = \"a\"\nversion = \"1.0.0\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\nchecksum = \"ab\"\n[[package]]\nname = \"nv-stx-x\"\nversion = \"0.1.0\"\n",
        )
        .unwrap();
        assert!(l[0].is_registry());
        assert!(!l[1].is_registry());
    }
}
