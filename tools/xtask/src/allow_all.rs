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
//! **The artefact half** (`check-allow-all --artifact BIN…`) reads what was linked, not what was written: `nm -C
//! --defined-only` of each built binary. It fails on any `<T as …AuthorizationEvaluator>` symbol whose `T` is not one of
//! [`ALLOWED_ARTIFACT_EVALUATORS`]. `T` is read back to its matching `<`, and a type that cannot be read is a failure.
//! It also fails on an allow-all name among a symbol's identifiers, and on a listing with no symbols, because a
//! stripped binary proves nothing. A name `nm -C` leaves mangled (binutils 2.38 keeps a v0 name with a `.llvm.<n>`
//! suffix mangled) is demangled through `c++filt`; one still mangled after that fails, because the scan cannot see it. Its oracles are a planted listing (`planted.nm.in`) and a verbatim excerpt of the
//! pilot nv-stx-lb's listing (`lb-pilot.nm.in`).
//!
//! Not covered here: the runtime readiness refusal of the plan. The lb's runtime half is SEAM-14
//! `choose_evaluator`/`resolve_evaluator` with the exact-release CP-018 admission (#858): a selected provider that is
//! not admitted is 503, never owner-only or allow-all.

use crate::util::{Findings, read, rel, strip_rust_noncode, walk};
use anyhow::{Context, Result, anyhow, bail};
use regex::Regex;
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::process::Command;

/// The evaluators a product build may contain, as (file, type).
pub const ALLOWED_EVALUATORS: &[(&str, &str)] = &[
    ("crates/nv-stx-auth/src/decision.rs", "OwnerOnlyEvaluator"),
    (
        "providers/cp-018-authz/src/bucket_policy.rs",
        "ProductPolicyEvaluator",
    ),
];

/// The evaluator types a built artefact may implement `AuthorizationEvaluator` for, as `nm -C` prints them: the same two
/// as [`ALLOWED_EVALUATORS`].
pub const ALLOWED_ARTIFACT_EVALUATORS: &[&str] = &[
    "nv_stx_auth::decision::OwnerOnlyEvaluator",
    "nv_stx_cp_018_authz::bucket_policy::ProductPolicyEvaluator",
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

/// The trait half of an `<T as …AuthorizationEvaluator>` in a demangled symbol.
const SYMBOL_IMPL: &str = r"\s+as\s+[A-Za-z0-9_:]*\bAuthorizationEvaluator>";

/// A symbol name nm did not demangle: Rust legacy (`_ZN…`) or v0 (`_R` and a tag) mangling. None is left in the pilot
/// lb's `nm -C` listing; 5,505 of its 11,562 names are mangled without `-C`.
const MANGLED: &str = r"(?:^|\s)(?:_ZN|_R[0-9A-Z])";

/// The compiled patterns.
pub struct Patterns {
    imp: Regex,
    ident: Regex,
    feature: Regex,
    symbol_impl: Regex,
    mangled: Regex,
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
            symbol_impl: Regex::new(SYMBOL_IMPL)?,
            mangled: Regex::new(MANGLED)?,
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

/// The `Self` type of each `<T as …AuthorizationEvaluator>` in one demangled symbol, read back to its matching `<`
/// (nested generics included); `None` when a match has no matching `<`.
fn evaluator_types<'a>(p: &Patterns, symbol: &'a str) -> Option<Vec<&'a str>> {
    let bytes = symbol.as_bytes();
    let mut out = Vec::new();
    for m in p.symbol_impl.find_iter(symbol) {
        let mut depth = 0usize;
        let mut i = m.start();
        let start = loop {
            i = i.checked_sub(1)?;
            match bytes[i] {
                b'>' => depth += 1,
                b'<' if depth == 0 => break i + 1,
                b'<' => depth -= 1,
                _ => {}
            }
        };
        out.push(symbol[start..m.start()].trim());
    }
    Some(out)
}

/// The first 200 characters of a symbol, for a message.
fn short(symbol: &str) -> &str {
    symbol
        .char_indices()
        .nth(200)
        .map_or(symbol, |(i, _)| &symbol[..i])
}

/// Scans one `nm -C --defined-only` listing of the artefact `name`: a foreign evaluator, an evaluator type that cannot
/// be read, an allow-all name, a symbol nm left mangled (`_ZN…`, `_R…`: the rules above would not see it), or no symbol
/// at all is an error. Each type or name is reported once.
#[allow(clippy::print_stdout)] // CLI report
pub fn scan_listing(p: &Patterns, name: &str, listing: &str, f: &mut Findings) {
    let mut symbols = 0usize;
    let mut reported = BTreeSet::new();
    let mut seen = BTreeSet::new();
    for symbol in listing.lines().filter(|l| !l.trim().is_empty()) {
        symbols += 1;
        match evaluator_types(p, symbol) {
            Some(types) => {
                for ty in types {
                    if ALLOWED_ARTIFACT_EVALUATORS.contains(&ty) {
                        seen.insert(ty);
                    } else if reported.insert(format!("impl {ty}")) {
                        f.err(format!(
                            "{name}: `{ty}` implements AuthorizationEvaluator: not an allowed evaluator (symbol `{}`)",
                            short(symbol)
                        ));
                    }
                }
            }
            None => f.err(format!(
                "{name}: an AuthorizationEvaluator impl whose type cannot be read (symbol `{}`)",
                short(symbol)
            )),
        }
        if p.mangled.is_match(symbol) && reported.insert("mangled".to_string()) {
            f.err(format!(
                "{name}: a symbol is still mangled (`{}`): nm did not demangle it (binutils before 2.36?), so the scan would be blind",
                short(symbol)
            ));
        }
        for m in p.ident.find_iter(symbol) {
            if allow_all_name(m.as_str()) && reported.insert(format!("name {}", m.as_str())) {
                f.err(format!(
                    "{name}: allow-all name `{}` (symbol `{}`)",
                    m.as_str(),
                    short(symbol)
                ));
            }
        }
    }
    if symbols == 0 {
        f.err(format!(
            "{name}: no symbols (stripped?): a stripped artefact proves nothing; scan the unstripped build"
        ));
    } else {
        println!(
            "check-allow-all: {name}: {symbols} symbol(s), allowed evaluators linked: {seen:?}"
        );
    }
}

/// The symbol name of an `nm` line when it is still mangled (`_ZN…` or `_R` and a tag; a mangled name has no space).
fn mangled_name(line: &str) -> Option<&str> {
    let name = line.rsplit(' ').next()?;
    let b = name.as_bytes();
    (name.starts_with("_ZN")
        || (b.len() > 2
            && b[0] == b'_'
            && b[1] == b'R'
            && (b[2].is_ascii_digit() || b[2].is_ascii_uppercase())))
    .then_some(name)
}

/// Demangles the names `nm -C` left mangled. binutils 2.38 (the builder's) does not demangle a Rust v0 name that
/// carries a compiler suffix (`.llvm.<n>`, `.0`): 387 of the pilot lb's 11,562 names. Each such name loses its suffix
/// (compiler-added, never an identifier) and goes through `c++filt` (the same binutils) in one batch. A name still
/// mangled after that is left for [`scan_listing`] to refuse.
///
/// # Errors
/// `c++filt` cannot be run, fails, or answers a different number of lines.
fn demangle_rest(listing: &str) -> Result<String> {
    let names: Vec<&str> = listing.lines().filter_map(mangled_name).collect();
    if names.is_empty() {
        return Ok(listing.to_string());
    }
    let input: String = names
        .iter()
        .map(|n| format!("{}\n", n.split('.').next().unwrap_or(n)))
        .collect();
    let mut child = Command::new("c++filt")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .context("check-allow-all: running c++filt (binutils)")?;
    let mut stdin = child
        .stdin
        .take()
        .ok_or_else(|| anyhow!("check-allow-all: c++filt stdin"))?;
    let writer =
        std::thread::spawn(move || std::io::Write::write_all(&mut stdin, input.as_bytes()));
    let out = child.wait_with_output()?;
    writer
        .join()
        .map_err(|_| anyhow!("check-allow-all: c++filt writer panicked"))??;
    if !out.status.success() {
        bail!("check-allow-all: c++filt failed ({})", out.status);
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let demangled: Vec<&str> = text.lines().collect();
    if demangled.len() != names.len() {
        bail!(
            "check-allow-all: c++filt answered {} line(s) for {} name(s)",
            demangled.len(),
            names.len()
        );
    }
    // c++filt prints a v0 crate's disambiguator (`nv_stx_auth[c891009ccd4a3511]::…`), nm -C does not: drop it, so the
    // paths compare with ALLOWED_ARTIFACT_EVALUATORS (a foreign type still differs; an allowed one is not a false red)
    let hash = Regex::new(r"\[[0-9a-f]{8,16}\]")?;
    let mut next = demangled.into_iter();
    Ok(listing
        .lines()
        .map(|l| match mangled_name(l) {
            Some(n) => format!(
                "{}{}\n",
                &l[..l.len() - n.len()],
                hash.replace_all(next.next().unwrap_or(n), "")
            ),
            None => format!("{l}\n"),
        })
        .collect())
}

/// Scans one built artefact through `nm -C --defined-only` (binutils), with [`demangle_rest`] for what nm left mangled.
///
/// # Errors
/// `nm` or `c++filt` cannot be run.
pub fn scan_artifact(path: &Path) -> Result<Findings> {
    let p = Patterns::new()?;
    let mut f = Findings::default();
    let name = path.display().to_string();
    let out = Command::new("nm")
        .args(["-C", "--defined-only", "--"])
        .arg(path)
        .output()
        .context("check-allow-all: running nm (binutils)")?;
    if out.status.success() {
        let listing = demangle_rest(&String::from_utf8_lossy(&out.stdout))?;
        scan_listing(&p, &name, &listing, &mut f);
    } else {
        f.err(format!(
            "{name}: nm failed ({}): {}",
            out.status,
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    Ok(f)
}

/// `check-allow-all [--artifact BIN]...`: the source scan with no argument, otherwise the artefact scan of each `BIN`.
///
/// # Errors
/// An unknown argument, `--artifact` without a path, or as [`scan`] and [`scan_artifact`].
pub fn run_cli(root: &Path, args: &[String]) -> Result<bool> {
    if args.is_empty() {
        return run(root);
    }
    let mut paths = Vec::new();
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--artifact" => paths
                .push(PathBuf::from(it.next().ok_or_else(|| {
                    anyhow!("check-allow-all: --artifact needs a path")
                })?)),
            other => bail!("check-allow-all: unknown argument {other:?}"),
        }
    }
    let mut f = Findings::default();
    for path in &paths {
        f.extend(scan_artifact(path)?);
    }
    Ok(f.report("check-allow-all (artefacts)"))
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

    const PLANTED_NM: &str = include_str!("../tests/fixtures/allow-all-planted/planted.nm.in");
    const LB_PILOT_NM: &str = include_str!("../tests/fixtures/allow-all-planted/lb-pilot.nm.in");

    /// A fixture listing without its `#` header lines.
    fn listing(fixture: &str) -> String {
        fixture
            .lines()
            .filter(|l| !l.starts_with('#'))
            .map(|l| format!("{l}\n"))
            .collect()
    }

    fn symbols(text: &str) -> Findings {
        let mut f = Findings::default();
        scan_listing(&Patterns::new().unwrap(), "bin", text, &mut f);
        f
    }

    /// CT-AUZ-45 (artefact) DENY: in a planted `nm -C` listing, a foreign evaluator, a foreign evaluator with nested
    /// generics (read back to its matching `<`), and two allow-all names are each found; the allowed `OwnerOnlyEvaluator`
    /// beside them is not reported.
    #[test]
    fn the_planted_symbols_are_found() {
        let f = symbols(&listing(PLANTED_NM));
        for needle in [
            "`nv_stx_lb::dev::Trusting` implements AuthorizationEvaluator",
            "`nv_stx_lb::dev::Wrapped<alloc::vec::Vec<u8>, core::option::Option<u32>>` implements AuthorizationEvaluator",
            "allow-all name `skip_auth`",
            "allow-all name `PermitAll`",
        ] {
            assert!(f.has(needle), "not found: {needle}");
        }
        assert!(!f.has("OwnerOnlyEvaluator` implements"));
    }

    /// CT-AUZ-45 (artefact) PRESERVE: the pilot nv-stx-lb's own evaluator symbols (both allowed evaluators, their
    /// closures, the `dyn` uses of the trait) and a sample of its other symbols pass.
    #[test]
    fn the_pilot_lb_symbols_pass() {
        let f = symbols(&listing(LB_PILOT_NM));
        assert!(f.ok(), "{f:?}");
    }

    /// Fail closed: an impl whose type cannot be read, an empty listing (a stripped binary) and a binary nm cannot
    /// read are failures, never a pass.
    #[test]
    fn what_the_artefact_scan_cannot_read_fails() {
        assert!(
            symbols("0 T  as nv_stx_auth::decision::AuthorizationEvaluator>::evaluate\n")
                .has("cannot be read")
        );
        assert!(symbols("").has("no symbols"));
        // nm that did not demangle (v0 names as the real pilot lb has them without -C, the evaluator renamed to a
        // foreign `Trusting`; and a legacy name): the impl rule cannot see them, so the listing fails as mangled
        let v0 = "000000000022f2d0 T _RNvXs0_NtCshdBQ5hoyKfB_11nv_stx_auth8decisionNtB5_8TrustingNtB5_22AuthorizationEvaluator8evaluate\n";
        let f = symbols(v0);
        assert!(f.has("still mangled"), "{f:?}");
        assert!(
            !f.has("implements"),
            "the mangled impl is invisible to the impl rule itself"
        );
        assert!(
            symbols("0000000000041000 t _ZN6nv_stx2lb4main17h0123456789abcdefE\n")
                .has("still mangled")
        );
        assert!(symbols("\n  \n").has("no symbols"));
        let missing = scan_artifact(Path::new("/nonexistent/nv-stx-lb"));
        assert!(missing.is_err() || !missing.unwrap().ok());
    }

    /// What binutils 2.38's `nm -C` leaves mangled (a v0 name with a `.llvm.<n>` or `.0` suffix, as on the builder) is
    /// demangled through `c++filt`, so a foreign evaluator hidden in such a name is found and nothing stays blind.
    #[test]
    fn suffixed_names_nm_left_mangled_are_demangled_and_scanned() {
        let raw = "0000000000735578 d _RNvNtCs9bwUez1EWZB_12tracing_core8callsite11DISPATCHERS.0\n\
                   000000000022f2d0 T _RNvXs0_NtCshdBQ5hoyKfB_11nv_stx_auth8decisionNtB5_8TrustingNtB5_22AuthorizationEvaluator8evaluate.llvm.123\n\
                   0000000000230180 T _RNvXs0_NtCshdBQ5hoyKfB_11nv_stx_auth8decisionNtB5_18OwnerOnlyEvaluatorNtB5_22AuthorizationEvaluator8identity.llvm.9\n\
                   0000000000001000 T <nv_stx_auth::decision::OwnerOnlyEvaluator as nv_stx_auth::decision::AuthorizationEvaluator>::evaluate\n";
        let listing = demangle_rest(raw).expect("c++filt (binutils) runs where nm does");
        assert!(
            listing.contains("tracing_core::callsite::DISPATCHERS"),
            "{listing}"
        );
        let f = symbols(&listing);
        assert!(
            f.has("`nv_stx_auth::decision::Trusting` implements AuthorizationEvaluator"),
            "{f:?}"
        );
        assert!(!f.has("still mangled"), "{f:?}");
        // the allowed evaluator in a suffixed name reads as its plain path (crate hash dropped): not a false red
        assert!(!f.has("OwnerOnlyEvaluator` implements"), "{f:?}");
        assert!(
            listing.contains("<nv_stx_auth::decision::OwnerOnlyEvaluator as "),
            "{listing}"
        );
    }

    #[test]
    fn the_cli_takes_artifacts_only() {
        let root = Path::new(".");
        let a = |v: &[&str]| run_cli(root, &v.iter().map(|s| s.to_string()).collect::<Vec<_>>());
        assert!(a(&["--artifact"]).is_err());
        assert!(a(&["--bogus"]).is_err());
        assert!(!a(&["--artifact", "/nonexistent/x"]).unwrap_or(false));
    }
}
