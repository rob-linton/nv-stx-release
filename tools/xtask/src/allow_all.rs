//! `cargo xtask check-allow-all` — the build-time scan for allow-all authorization (WP-D0-17 task 5; SEAM-14
//! INV-AUZ-48, INV-AUZ-53, CT-AUZ-45 build-time half; SEAM-01 INV-WS-15). A `ci` step of the pilot default set.
//!
//! No build of nv-stx may carry an evaluator that allows without deciding. The scan reads the product source
//! (`crates/`, `services/`, `providers/`, `plugins/`) and every manifest there and at the root, and fails on:
//! - **a foreign evaluator:** any `impl … AuthorizationEvaluator for T` outside [`ALLOWED_EVALUATORS`] (the core
//!   `OwnerOnlyEvaluator` and CP-018's `ProductPolicyEvaluator`, each in its own file), in product code;
//! - **an allow-all name:** an identifier whose words (split on `_` and camelCase) contain one of [`ALLOW_ALL_WORDS`]
//!   in order, such as `allow_all`, `AllowAll`, `skip_auth` or `NoAuth`. Whole words only: `has_no_authority` and
//!   `allow_allocation` are not allow-all names;
//! - **an escape-hatch feature:** a `[features]` key starting `insecure`, `skip`, `disable-auth`, `allow-all` or
//!   `no-auth` (`-` or `_`; INV-WS-15).
//!
//! Every Rust file is scanned after [`strip_rust_noncode`] (comments, string, raw-string and char literals blanked,
//! lines kept), so a name in a comment or a string is not a symbol, and a brace in a literal cannot move the end of a
//! test module. Test code is not product code and is skipped: files under `tests/`, `benches/`, `examples/` or
//! `fuzz/`, files named `tests.rs`, `*_tests.rs` or `test_doubles.rs`, and inline `#[cfg(test)] mod … { … }` blocks
//! (delimited by brace depth). A `#[cfg(test)]` block whose end cannot be found fails the scan (never a silent skip to
//! the end of the file).
//!
//! The scan is falsified by planted fixtures (`tests/fixtures/allow-all-planted/`, read as text, never compiled): an
//! `AllowAll` evaluator, an `allow_all` function and an `insecure-dev` feature, and an evaluator hidden after a test
//! module holding `br"…"` and `'\''` literals, each of which must be found. It also fails unless it saw both allowed
//! evaluators (a blind scan is never a pass).
//!
//! Not covered here: the artefact `nm` scan and the runtime readiness refusal of the plan. The lb's runtime half is
//! SEAM-14 `choose_evaluator`/`resolve_evaluator` with the exact-release CP-018 admission (#858): a selected provider
//! that is not admitted is 503, never owner-only or allow-all.

use crate::util::{Findings, read, rel, strip_rust_noncode, walk};
use anyhow::Result;
use regex::Regex;
use std::path::Path;

/// The evaluators a product build may contain, as (file, type).
pub const ALLOWED_EVALUATORS: &[(&str, &str)] = &[
    ("crates/nv-stx-auth/src/decision.rs", "OwnerOnlyEvaluator"),
    (
        "providers/cp-018-authz/src/bucket_policy.rs",
        "ProductPolicyEvaluator",
    ),
];

/// The allow-all word sequences, lower case; an identifier is an allow-all name when its words contain one of these
/// in order (or the joined form as one word, `allowall`).
pub const ALLOW_ALL_WORDS: &[&[&str]] = &[
    &["allow", "all"],
    &["permit", "all"],
    &["authenticate", "everything"],
    &["skip", "auth"],
    &["bypass", "auth"],
    &["disable", "auth"],
    &["no", "auth"],
];

/// The product source trees.
const PRODUCT_DIRS: &[&str] = &["crates", "services", "providers", "plugins"];

/// Path components whose files are test, bench, example or fuzz code.
const TEST_DIRS: &[&str] = &["tests", "benches", "examples", "fuzz"];

/// An `impl … AuthorizationEvaluator for <Type>` header (one line, as rustfmt writes it for a plain type).
const IMPL: &str = r"\bimpl\b[^{;]*?\bAuthorizationEvaluator\s+for\s+([A-Za-z_][A-Za-z0-9_]*)";

/// An identifier.
const IDENT: &str = r"[A-Za-z_][A-Za-z0-9_]*";

/// An escape-hatch feature key.
const FEATURE: &str =
    r#"^\s*"?(insecure|skip[-_]|disable[-_]auth|allow[-_]all|no[-_]auth)[A-Za-z0-9_-]*"?\s*="#;

/// The compiled patterns.
pub struct Patterns {
    imp: Regex,
    ident: Regex,
    feature: Regex,
}

impl Patterns {
    /// Compiles the patterns; one that does not compile is an error, never a skipped check.
    ///
    /// # Errors
    /// A pattern that does not compile.
    pub fn new() -> Result<Self> {
        Ok(Self {
            imp: Regex::new(IMPL)?,
            ident: Regex::new(IDENT)?,
            feature: Regex::new(FEATURE)?,
        })
    }
}

/// The lower-case words of an identifier, split on `_` and at each lower-to-upper camelCase boundary.
fn words(ident: &str) -> Vec<String> {
    let mut out = Vec::new();
    for part in ident.split('_').filter(|p| !p.is_empty()) {
        let mut cur = String::new();
        let mut prev_lower = false;
        for c in part.chars() {
            if c.is_ascii_uppercase() && prev_lower && !cur.is_empty() {
                out.push(std::mem::take(&mut cur));
            }
            prev_lower = c.is_ascii_lowercase() || c.is_ascii_digit();
            cur.push(c.to_ascii_lowercase());
        }
        if !cur.is_empty() {
            out.push(cur);
        }
    }
    out
}

/// Whether `ident` is an allow-all name ([`ALLOW_ALL_WORDS`], whole words only).
pub fn allow_all_name(ident: &str) -> bool {
    let w = words(ident);
    ALLOW_ALL_WORDS.iter().any(|seq| {
        w.windows(seq.len())
            .any(|win| win.iter().zip(seq.iter()).all(|(a, b)| a == b))
            || w.iter().any(|x| *x == seq.concat())
    })
}

/// Whether `rel` (a `/`-separated path) is test code by its path.
fn test_path(rel: &str) -> bool {
    let parts: Vec<&str> = rel.split('/').collect();
    let file = parts.last().copied().unwrap_or_default();
    parts
        .iter()
        .take(parts.len().saturating_sub(1))
        .any(|p| TEST_DIRS.contains(p))
        || file == "tests.rs"
        || file == "test_doubles.rs"
        || file.ends_with("_tests.rs")
}

/// The lines of `code` (already [`strip_rust_noncode`]d) that are product code: inline `#[cfg(test)] mod … {` blocks
/// are removed. `Err(line)` when such a block does not end (1-based line of its `#[cfg(test)]`).
fn product_lines(code: &str) -> Result<Vec<(usize, &str)>, usize> {
    let lines: Vec<&str> = code.lines().collect();
    let mut out = Vec::new();
    let mut i = 0;
    while i < lines.len() {
        let line = lines.get(i).copied().unwrap_or_default();
        let opens_test_mod = line.trim() == "#[cfg(test)]"
            && lines
                .iter()
                .skip(i + 1)
                .map(|l| l.trim())
                .find(|l| !l.is_empty() && !l.starts_with("#["))
                .is_some_and(|l| {
                    (l.starts_with("mod ")
                        || l.starts_with("pub mod ")
                        || l.starts_with("pub(crate) mod "))
                        && l.ends_with('{')
                });
        if !opens_test_mod {
            out.push((i + 1, line));
            i += 1;
            continue;
        }
        // literals and comments are blank here, so every brace left is code
        let (mut depth, mut opened, mut j) = (0i64, false, i + 1);
        loop {
            let Some(l) = lines.get(j) else {
                return Err(i + 1);
            };
            for c in l.chars() {
                match c {
                    '{' => (depth, opened) = (depth + 1, true),
                    '}' => depth -= 1,
                    _ => {}
                }
            }
            j += 1;
            if opened && depth <= 0 {
                break;
            }
        }
        i = j;
    }
    Ok(out)
}

/// Scans one Rust file of product code; returns the allowed evaluators it found implemented there.
pub fn scan_rust(p: &Patterns, rel: &str, text: &str, f: &mut Findings) -> Vec<&'static str> {
    let mut allowed = Vec::new();
    if test_path(rel) {
        return allowed;
    }
    let code = strip_rust_noncode(text);
    let lines = match product_lines(&code) {
        Ok(l) => l,
        Err(n) => {
            f.err(format!(
                "INV-AUZ-53: {rel}:{n}: a #[cfg(test)] module whose end the scan cannot find"
            ));
            return allowed;
        }
    };
    for (n, line) in lines {
        if let Some(c) = p.imp.captures(line) {
            let ty = c.get(1).map_or("", |m| m.as_str());
            match ALLOWED_EVALUATORS.iter().find(|a| **a == (rel, ty)) {
                Some((_, t)) => allowed.push(*t),
                None => f.err(format!(
                    "INV-AUZ-48: {rel}:{n}: `{ty}` implements AuthorizationEvaluator; only {ALLOWED_EVALUATORS:?} may"
                )),
            }
        }
        for m in p.ident.find_iter(line) {
            if allow_all_name(m.as_str()) {
                f.err(format!(
                    "INV-AUZ-53: {rel}:{n}: allow-all identifier `{}`",
                    m.as_str()
                ));
            }
        }
    }
    allowed
}

/// Scans one manifest's `[features]` table.
pub fn scan_manifest(p: &Patterns, rel: &str, text: &str, f: &mut Findings) {
    let mut in_features = false;
    for (i, line) in text.lines().enumerate() {
        let t = line.trim();
        if t.starts_with('[') {
            // a header may carry a trailing comment
            in_features = t.split('#').next().unwrap_or(t).trim() == "[features]";
            continue;
        }
        if in_features && p.feature.is_match(line) {
            f.err(format!(
                "INV-WS-15: {rel}:{}: escape-hatch feature `{}`",
                i + 1,
                t.split('=').next().unwrap_or(t).trim()
            ));
        }
    }
}

/// The scan of the tree at `root`.
///
/// # Errors
/// A pattern that does not compile, or a file that cannot be read.
pub fn scan(root: &Path) -> Result<Findings> {
    let p = Patterns::new()?;
    let mut f = Findings::default();
    scan_manifest(&p, "Cargo.toml", &read(&root.join("Cargo.toml"))?, &mut f);
    let mut files = 0usize;
    let mut seen: Vec<&'static str> = Vec::new();
    for dir in PRODUCT_DIRS {
        for path in walk(&root.join(dir)) {
            let r = rel(root, &path);
            let name = path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or_default();
            if name == "Cargo.toml" {
                scan_manifest(&p, &r, &read(&path)?, &mut f);
            } else if path.extension().is_some_and(|e| e == "rs") {
                files += 1;
                seen.extend(scan_rust(&p, &r, &read(&path)?, &mut f));
            }
        }
    }
    // a scan that read no product source, or did not see the evaluators it knows exist, proves nothing
    if files == 0 {
        f.err("check-allow-all: no product source found (wrong root?)");
    }
    for (file, ty) in ALLOWED_EVALUATORS {
        if !seen.contains(ty) {
            f.err(format!(
                "check-allow-all: the scan did not see `{ty}` in {file} (moved, renamed or the scan is blind; update ALLOWED_EVALUATORS)"
            ));
        }
    }
    Ok(f)
}

/// Entry point: [`scan`], reported.
///
/// # Errors
/// As [`scan`].
pub fn run(root: &Path) -> Result<bool> {
    Ok(scan(root)?.report("check-allow-all"))
}

#[cfg(test)]
mod tests {
    use super::*;

    const PLANTED_RS: &str = include_str!("../tests/fixtures/allow-all-planted/planted.rs.in");
    const PLANTED_TOML: &str = include_str!("../tests/fixtures/allow-all-planted/Cargo.toml.in");
    const HIDDEN_RS: &str = include_str!("../tests/fixtures/allow-all-planted/hidden.rs.in");

    fn rust(rel: &str, text: &str) -> Findings {
        let mut f = Findings::default();
        let _ = scan_rust(&Patterns::new().unwrap(), rel, text, &mut f);
        f
    }

    /// CT-AUZ-45 (build-time) DENY: the planted fixture's evaluator, function and feature are each found. A scan that
    /// cannot find them is NO DATA, so this test is the scan's oracle.
    #[test]
    fn the_planted_allow_all_is_found() {
        let f = rust("providers/planted/src/lib.rs", PLANTED_RS);
        assert!(
            f.has("`AllowAll` implements AuthorizationEvaluator"),
            "{:?}",
            f.errors
        );
        assert!(f.has("allow-all identifier `allow_all`"), "{:?}", f.errors);
        let mut m = Findings::default();
        scan_manifest(
            &Patterns::new().unwrap(),
            "providers/planted/Cargo.toml",
            PLANTED_TOML,
            &mut m,
        );
        assert!(
            m.has("escape-hatch feature `insecure-dev`"),
            "{:?}",
            m.errors
        );
        assert!(
            m.has("escape-hatch feature `skip_verify`"),
            "{:?}",
            m.errors
        );
    }

    /// DENY (review M1): a test module holding `br"…"`, `cr"…"` and `'\''` literals, each with a brace inside, cannot
    /// swallow the evaluator after it: the hidden `PermitEverything` impl is found, at its own line.
    #[test]
    fn an_impl_after_a_test_module_with_tricky_literals_is_found() {
        let f = rust("providers/planted/src/hidden.rs", HIDDEN_RS);
        assert!(
            f.has("`PermitEverything` implements AuthorizationEvaluator"),
            "{:?}",
            f.errors
        );
        assert!(
            !f.has("Fake"),
            "the test module's own impl is skipped: {:?}",
            f.errors
        );
    }

    /// PRESERVE: the scan of this tree passes (the two allowed evaluators seen, no allow-all name, no escape-hatch
    /// feature), and it read product source.
    #[test]
    fn the_tree_passes() {
        let f = scan(&crate::root()).unwrap();
        assert!(f.ok(), "{:?}", f.errors);
    }

    /// Review M2: whole words only. DENY: the allow-all names in any spelling. PRESERVE: identifiers that merely
    /// contain the letters (`has_no_authority`, `allow_allocation`, `NoAuthority`, `permit_allocation`, `TokenOAuth`).
    #[test]
    fn names_match_whole_words_only() {
        for bad in [
            "allow_all",
            "AllowAll",
            "ALLOW_ALL",
            "allowall",
            "evaluator_allow_all_v2",
            "PermitAll",
            "authenticate_everything",
            "skip_auth",
            "SkipAuth",
            "bypass_auth",
            "disable_auth",
            "NoAuth",
            "no_auth",
        ] {
            assert!(allow_all_name(bad), "{bad}");
        }
        for good in [
            "has_no_authority",
            "allow_allocation",
            "NoAuthority",
            "permit_allocation",
            "TokenOAuth",
            "allowed",
            "OwnerOnlyEvaluator",
            "skip_authority_check_reason",
            "swallow_all",
        ] {
            assert!(!allow_all_name(good), "{good}");
        }
        assert!(
            rust(
                "crates/a/src/lib.rs",
                "fn has_no_authority() {}\nfn allow_allocation() {}\n"
            )
            .ok()
        );
    }

    /// The allowed evaluators are allowed only in their own file; the same type elsewhere is refused.
    #[test]
    fn an_allowed_evaluator_moved_elsewhere_is_refused() {
        let src = "impl AuthorizationEvaluator for OwnerOnlyEvaluator {\n}\n";
        assert!(rust("crates/nv-stx-auth/src/decision.rs", src).ok());
        assert!(rust("crates/nv-stx-auth/src/other.rs", src).has("OwnerOnlyEvaluator"));
    }

    /// Test code is skipped (by path and by an inline `#[cfg(test)]` module), product code after such a module is
    /// still scanned, comments and strings are not symbols, and a test module that never ends fails the scan.
    #[test]
    fn test_code_and_comments_are_skipped_and_the_rest_is_scanned() {
        let fake = "impl AuthorizationEvaluator for Fake {}\n";
        for rel in [
            "crates/a/tests/x.rs",
            "crates/a/src/x_tests.rs",
            "crates/a/src/tests.rs",
            "crates/a/benches/b.rs",
        ] {
            assert!(rust(rel, fake).ok(), "{rel}");
        }
        let inline = "fn a() {}\n#[cfg(test)]\nmod tests {\n    struct Fake;\n    impl AuthorizationEvaluator for Fake {\n    }\n}\nfn allow_all() {}\n";
        let f = rust("crates/a/src/lib.rs", inline);
        assert!(!f.has("Fake"), "{:?}", f.errors);
        assert!(
            f.has("lib.rs:8: allow-all identifier `allow_all`"),
            "code after the test module is scanned: {:?}",
            f.errors
        );
        assert!(
            rust(
                "crates/a/src/lib.rs",
                "// never allow_all here\nconst S: &str = \"skip_auth\";\n/* AllowAll */\nfn a() {}\n"
            )
            .ok()
        );
        let open = "#[cfg(test)]\nmod tests {\n    fn a() {\n";
        assert!(rust("crates/a/src/lib.rs", open).has("cannot find"));
    }
}
