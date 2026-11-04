//! `cargo xtask seam-changelog --migrate [--patch <path>] [--verify <sha>]` (SEAM-01 0.57, owner ruling "Migration"):
//! turns each seam document's hand-written Changelog section into one fragment per entry plus the generated block.
//!
//! - Every entry becomes one well-formed row: the bullet dialects of SEAM-03, -17, -19 and -25 become rows, a `|`
//!   inside a code span is escaped as `\|`, SEAM-16's joined row is split and its multi-line row joined with `<br>`.
//! - The slug is `<NN>-<few words>`, `NN` the two-digit ordinal of the entry within its version in document order, so
//!   the canonical order (version, then slug) keeps today's order inside a version.
//! - `--verify <sha>` is the text-preservation check against the pinned pre-migration commit (plan-check A6): each old
//!   entry's whitespace- and escape-normalized tokens equal exactly one fragment's; the block regenerates byte for
//!   byte from the fragments; no document is left unmigrated. A missing commit is NO DATA (exit 4), never a pass.

use crate::seam_stamp::{
    CHANGELOG_DIR, CannotVerify, Fragment, TABLE_HEADER, Version, View, bad, find_block,
    fragment_path, parse_fragment, render_block, sort_canonical,
};
use crate::seams::Catalogue;
use crate::util::{Findings, read};
use anyhow::Result;
use regex::Regex;
use std::collections::BTreeMap;
use std::path::Path;

const DATE: &str = r"\d{1,2} [A-Z][a-z]+ \d{4}";

/// `|` escaped as `\|` wherever it is not already.
pub fn escape_pipes(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut prev = ' ';
    for c in s.chars() {
        if c == '|' && prev != '\\' {
            out.push('\\');
        }
        out.push(c);
        prev = c;
    }
    out
}

/// Whether a line ends with a `|` that is not escaped.
fn ends_with_cell_rule(l: &str) -> bool {
    let t = l.trim_end();
    t.ends_with('|') && !t.ends_with("\\|")
}

/// One entry of an old Changelog section.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OldEntry {
    /// Version cell (inherited from the entry before when the entry has none).
    pub version: String,
    /// Date cell.
    pub date: String,
    /// Change text, one line, `|` escaped.
    pub text: String,
    /// 1-based line in the section body.
    pub line: usize,
    /// What the parser had to do (inferred version, split row, joined lines).
    pub note: Option<String>,
}

/// The byte range of a document's Changelog section body (after the heading line, up to the next `## ` or the end).
pub fn changelog_body(doc: &str) -> Option<(usize, usize)> {
    let head = if doc.starts_with("## Changelog\n") {
        0
    } else {
        doc.find("\n## Changelog\n")? + 1
    };
    let start = head + "## Changelog\n".len();
    let end = doc[start..]
        .find("\n## ")
        .map_or(doc.len(), |i| start + i + 1);
    Some((start, end))
}

/// One raw entry before normalization.
struct Raw {
    e: OldEntry,
    row: bool,
}

/// Parses an old Changelog section body in any of the four dialects; notes name what was normalized.
pub fn parse_changelog(body: &str) -> Result<(Vec<OldEntry>, Vec<String>), String> {
    let re = |s: &str| Regex::new(s).map_err(|e| e.to_string());
    let row_re = re(&format!(r"^\| (\S+) \| ({DATE}) \| (.*)$"))?;
    let bullet_re = re(&format!(r"^- (?:(\S+?)(, | \| | \(| ))?({DATE})(.*)$"))?;
    let joined_re = re(&format!(r"(^|[^\\]) \| (\S+) \| ({DATE}) \| "))?;
    let mut raw: Vec<Raw> = Vec::new();
    let mut notes = Vec::new();
    let mut open_row = false;
    let mut cur: Option<usize> = None;
    for (i, l) in body.split('\n').enumerate() {
        let ln = i + 1;
        if open_row {
            let Some(r) = raw.last_mut() else {
                return Err(format!("line {ln}: an open row with no entry"));
            };
            let closes = ends_with_cell_rule(l);
            let piece = if closes {
                l.trim_end().trim_end_matches('|').trim()
            } else {
                l.trim()
            };
            r.e.text.push_str("<br>");
            r.e.text.push_str(piece);
            if closes {
                open_row = false;
            }
            continue;
        }
        if l.trim().is_empty() {
            continue;
        }
        if l == TABLE_HEADER || l.starts_with("|---") {
            continue;
        }
        if l.starts_with("| ") {
            let c = row_re.captures(l).ok_or(format!(
                "line {ln}: a table row that is not `| <version> | <d Month yyyy> | <text> |`: {l}"
            ))?;
            if Version::parse(&c[1]).is_none() {
                return Err(format!(
                    "line {ln}: version {:?} is not <major>.<minor>",
                    &c[1]
                ));
            }
            let rest = &c[3];
            let text = if ends_with_cell_rule(rest) {
                rest.trim_end().trim_end_matches('|').trim_end().to_owned()
            } else {
                open_row = true;
                notes.push(format!(
                    "line {ln}: a multi-line {} row joined with <br>",
                    &c[1]
                ));
                rest.trim_end().to_owned()
            };
            raw.push(Raw {
                e: OldEntry {
                    version: c[1].to_owned(),
                    date: c[2].to_owned(),
                    text,
                    line: ln,
                    note: None,
                },
                row: true,
            });
            cur = None;
            continue;
        }
        if l.starts_with("- ") {
            let c = bullet_re.captures(l).ok_or(format!(
                "line {ln}: a bullet that is not `- <version>[,| |(]<d Month yyyy>…`: {l}"
            ))?;
            let (version, note) = match c.get(1) {
                Some(v) if Version::parse(v.as_str()).is_some() => (v.as_str().to_owned(), None),
                Some(v) => {
                    return Err(format!(
                        "line {ln}: version {:?} is not <major>.<minor>",
                        v.as_str()
                    ));
                }
                None => {
                    let Some(prev) = raw.last() else {
                        return Err(format!(
                            "line {ln}: an entry with no version and none before it"
                        ));
                    };
                    let n = format!(
                        "line {ln}: no version; inferred {} from the entry before",
                        prev.e.version
                    );
                    notes.push(n.clone());
                    (prev.e.version.clone(), Some(n))
                }
            };
            let sep = c.get(2).map_or("", |m| m.as_str());
            let rest = c.get(4).map_or("", |m| m.as_str());
            let text = if sep == " (" {
                if let Some(t) = rest.strip_prefix("): ") {
                    t.to_owned()
                } else if let Some(t) = rest.strip_prefix("):") {
                    t.trim_start().to_owned()
                } else if let Some(t) = rest.strip_prefix(", ") {
                    format!("({t}")
                } else {
                    return Err(format!(
                        "line {ln}: `(<date>` not closed as `): ` or `, …): `: {l}"
                    ));
                }
            } else if let Some(t) = rest.strip_prefix(": ") {
                t.to_owned()
            } else if rest == ":" || rest.is_empty() {
                String::new()
            } else if let Some(t) = rest.strip_prefix(" | ") {
                let t = t.trim_end();
                t.strip_suffix(" |").unwrap_or(t).to_owned()
            } else if rest.starts_with(" (") {
                rest.trim().to_owned()
            } else {
                return Err(format!("line {ln}: unrecognised text after the date: {l}"));
            };
            raw.push(Raw {
                e: OldEntry {
                    version,
                    date: c[3].to_owned(),
                    text: text.trim_end().to_owned(),
                    line: ln,
                    note,
                },
                row: false,
            });
            cur = Some(raw.len() - 1);
            continue;
        }
        if l.starts_with(' ') || l.starts_with('\t') {
            let Some(ci) = cur else {
                return Err(format!("line {ln}: an indented line outside a bullet: {l}"));
            };
            let t = l.trim();
            let e = &mut raw[ci].e;
            let sep = if t.starts_with("- ") { "<br>" } else { " " };
            if !e.text.is_empty() {
                e.text.push_str(sep);
            }
            e.text.push_str(t);
            continue;
        }
        return Err(format!("line {ln}: unrecognised Changelog line: {l}"));
    }
    if open_row {
        return Err("a multi-line table row is never closed with `|`".into());
    }
    let mut out = Vec::new();
    for r in raw {
        let mut pieces = vec![r.e.clone()];
        if r.row {
            let t = r.e.text.clone();
            let mut cuts: Vec<(usize, usize, String, String)> = Vec::new();
            for c in joined_re.captures_iter(&t) {
                let (Some(all), Some(lead)) = (c.get(0), c.get(1)) else {
                    continue;
                };
                if Version::parse(&c[2]).is_some() {
                    cuts.push((
                        all.start() + lead.len(),
                        all.end(),
                        c[2].to_owned(),
                        c[3].to_owned(),
                    ));
                }
            }
            if !cuts.is_empty() {
                notes.push(format!(
                    "line {}: a row joined to {} more is split",
                    r.e.line,
                    cuts.len()
                ));
                pieces.clear();
                let mut from = 0;
                let (mut v, mut d) = (r.e.version.clone(), r.e.date.clone());
                for (a, z, nv, nd) in cuts {
                    pieces.push(OldEntry {
                        version: v,
                        date: d,
                        text: t[from..a].trim().to_owned(),
                        line: r.e.line,
                        note: Some("split".into()),
                    });
                    from = z;
                    (v, d) = (nv, nd);
                }
                pieces.push(OldEntry {
                    version: v,
                    date: d,
                    text: t[from..].trim().to_owned(),
                    line: r.e.line,
                    note: Some("split".into()),
                });
            }
        }
        for mut p in pieces {
            p.text = escape_pipes(p.text.trim());
            if p.text.is_empty() {
                return Err(format!("line {}: an entry with no text", p.line));
            }
            out.push(p);
        }
    }
    Ok((out, notes))
}

/// `<NN>-<few words>`.
pub fn slug(ordinal: usize, text: &str) -> String {
    let t = text.replace("<br>", " ").to_ascii_lowercase();
    let words: Vec<String> = t
        .split(|c: char| !(c.is_ascii_lowercase() || c.is_ascii_digit()))
        .filter(|w| !w.is_empty())
        .take(4)
        .map(|w| w.chars().take(24).collect())
        .collect();
    let words = if words.is_empty() {
        "entry".to_owned()
    } else {
        words.join("-")
    };
    format!("{ordinal:02}-{words}")
}

/// One document's migration.
#[derive(Debug, Clone, Default)]
pub struct DocMigration {
    /// The rewritten document.
    pub doc: String,
    /// `(path, content)` of each new fragment.
    pub fragments: Vec<(String, String)>,
    /// Notes (normalizations, reordering).
    pub notes: Vec<String>,
    /// Set when the Version row is not the highest entry version (rule C5 would fail; [`migrate`] refuses it).
    pub c5: Option<String>,
}

/// Migrates one document; refuses a document that already has a block.
pub fn migrate_doc(seam: &str, doc: &str) -> Result<DocMigration, String> {
    match find_block(seam, doc) {
        Ok(None) => {}
        Ok(Some(_)) => {
            return Err(format!(
                "{seam}: already migrated (it has a generated block)"
            ));
        }
        Err(e) => return Err(format!("{seam}: {e}")),
    }
    let (s, e) = changelog_body(doc).ok_or(format!("{seam}: no `## Changelog` section"))?;
    let (entries, notes) = parse_changelog(&doc[s..e]).map_err(|x| format!("{seam}: {x}"))?;
    let mut m = DocMigration {
        notes: notes.into_iter().map(|n| format!("{seam}: {n}")).collect(),
        ..DocMigration::default()
    };
    let mut ordinal: BTreeMap<String, usize> = BTreeMap::new();
    let mut frags: Vec<Fragment> = Vec::new();
    for en in &entries {
        let n = ordinal.entry(en.version.clone()).or_default();
        *n += 1;
        if *n > 99 {
            return Err(format!(
                "{seam}: more than 99 entries of version {}",
                en.version
            ));
        }
        let slug = slug(*n, &en.text);
        let path = fragment_path(seam, &en.version, &slug);
        let content = format!("| {} | {} | {} |\n", en.version, en.date, en.text);
        let name = path.rsplit('/').next().unwrap_or_default();
        let f = parse_fragment(seam, name, &content)
            .map_err(|x| format!("{seam}: line {}: {x}", en.line))?;
        if frags.iter().any(|g| g.path == f.path) {
            return Err(format!("{seam}: two entries would both be {}", f.path));
        }
        m.fragments.push((path, content));
        frags.push(f);
    }
    let doc_order: Vec<(Version, String)> =
        frags.iter().map(|f| (f.version, f.slug.clone())).collect();
    sort_canonical(&mut frags);
    let canon: Vec<(Version, String)> = frags.iter().map(|f| (f.version, f.slug.clone())).collect();
    if doc_order != canon {
        let moved: Vec<String> = doc_order
            .windows(2)
            .filter(|w| w[1] < w[0])
            .map(|w| format!("{} after {}", w[1].0, w[0].0))
            .collect();
        m.notes.push(format!(
            "{seam}: the block puts the rows in canonical order (version, then slug); out of order before: {}",
            moved.join(", ")
        ));
    }
    let version_row = doc
        .lines()
        .find_map(|l| l.strip_prefix("| Version | "))
        .and_then(|r| r.split_whitespace().next())
        .and_then(Version::parse);
    let max = frags.iter().map(|f| f.version).max();
    if version_row != max {
        m.c5 = Some(format!(
            "{seam}: the Version row ({}) is not the highest changelog version ({}); C5 would fail after the migration",
            version_row.map_or("none".into(), |v| v.to_string()),
            max.map_or("none".into(), |v| v.to_string())
        ));
    }
    let rows: Vec<String> = frags.iter().map(|f| f.row.clone()).collect();
    let tail = if e < doc.len() { "\n" } else { "" };
    m.doc = format!(
        "{}\n{}\n{tail}{}",
        &doc[..s],
        render_block(seam, &rows).join("\n"),
        &doc[e..]
    );
    Ok(m)
}

/// The whole migration, in memory.
#[derive(Debug, Clone, Default)]
pub struct Migration {
    /// path → text (rewritten documents and new fragments).
    pub changes: BTreeMap<String, String>,
    /// Notes per seam.
    pub notes: Vec<String>,
    /// Entries per seam.
    pub counts: BTreeMap<String, usize>,
}

/// Migrates the selected seams (empty = all); bad input when one is migrated already or cannot be parsed.
pub fn migrate(root: &Path, select: &[String]) -> Result<Migration> {
    let cat = Catalogue::load(root)?;
    let mut m = Migration::default();
    let mut errs = Vec::new();
    for s in &cat.seam {
        if !(select.is_empty() || select.contains(&s.id)) {
            continue;
        }
        let doc = read(&root.join(&s.doc))?;
        match migrate_doc(&s.id, &doc) {
            Ok(d) => {
                if let Some(c5) = &d.c5 {
                    errs.push(format!("INV-WS-63: {c5}"));
                }
                for (p, _) in &d.fragments {
                    if root.join(p).exists() {
                        errs.push(format!("{p}: exists already"));
                    }
                }
                m.counts.insert(s.id.clone(), d.fragments.len());
                m.notes.extend(d.notes);
                m.changes.insert(s.doc.clone(), d.doc);
                m.changes.extend(d.fragments);
            }
            Err(e) => errs.push(format!("INV-WS-63: {e}")),
        }
    }
    if !errs.is_empty() {
        return Err(bad(errs));
    }
    Ok(m)
}

/// The verifier's own entry splitter (independent of [`parse_changelog`]): an entry starts at a column-0 `| <digit>` or
/// `- ` line, unless a table row is still open (no closing `|`); every other non-blank line continues it.
pub fn oracle_entries(body: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut open = false;
    for l in body.split('\n') {
        if l.trim().is_empty() || l == TABLE_HEADER || l.starts_with("|---") {
            continue;
        }
        let row = l.starts_with("| ") && l[2..].starts_with(|c: char| c.is_ascii_digit());
        if !open && (row || l.starts_with("- ")) || out.is_empty() {
            out.push(l.to_owned());
            open = row && !ends_with_cell_rule(l);
        } else {
            if let Some(last) = out.last_mut() {
                last.push('\n');
                last.push_str(l);
            }
            if open && ends_with_cell_rule(l) {
                open = false;
            }
        }
    }
    out
}

/// Whitespace- and escape-normalized tokens: `<br>` is a space, `\|` a `|`, and `|`, `,`, `:`, `(`, `)`, `-` separate.
pub fn tokens(s: &str) -> Vec<String> {
    s.replace("<br>", " ")
        .replace("\\|", "|")
        .split(|c: char| c.is_whitespace() || "|,:()-".contains(c))
        .filter(|t| !t.is_empty())
        .map(str::to_owned)
        .collect()
}

/// Text preservation for one seam: each old entry equals exactly one fragment row (or, for a row the oracle sees
/// joined, consecutive rows), and every row is used exactly once.
pub fn verify_seam(seam: &str, old_body: &str, rows: &[String], f: &mut Findings) {
    verify_seam_allowing(seam, old_body, rows, &vec![None; rows.len()], f);
}

/// [`verify_seam`] where `allowed[i]` names row `i`'s fragment when `--allow-extra` lets it exist without an old
/// entry (a post-migration fragment). Such a row that matches no old entry is reported as an allowed extra (a
/// warning); every other unmatched row is still an error. Returns the names of the allowed rows that were extras.
pub fn verify_seam_allowing(
    seam: &str,
    old_body: &str,
    rows: &[String],
    allowed: &[Option<String>],
    f: &mut Findings,
) -> Vec<String> {
    let mut extras = Vec::new();
    let (Ok(ver), Ok(joined)) = (
        Regex::new(r"^\d+\.\d+$"),
        Regex::new(&format!(r" \| \d+\.\d+ \| {DATE} \| ")),
    ) else {
        f.err("verify: regex");
        return extras;
    };
    let old = oracle_entries(old_body);
    let frs: Vec<Vec<String>> = rows.iter().map(|r| tokens(r)).collect();
    let mut used = vec![false; rows.len()];
    let (mut inferred_n, mut split_n) = (0, 0);
    for (k, e) in old.iter().enumerate() {
        let t = tokens(e);
        let inferred = t.first().is_some_and(|x| !ver.is_match(x));
        let fits = |fr: &[String]| {
            if inferred {
                fr.get(1..) == Some(&t[..])
            } else {
                fr == &t[..]
            }
        };
        if let Some(i) = (0..rows.len()).find(|&i| !used[i] && fits(&frs[i])) {
            used[i] = true;
            inferred_n += usize::from(inferred);
            continue;
        }
        if e.starts_with("| ") && joined.is_match(e) {
            let mut hit = None;
            'outer: for i in 0..rows.len() {
                for n in 2..=4 {
                    if i + n > rows.len() || used[i..i + n].iter().any(|u| *u) {
                        continue;
                    }
                    let cat: Vec<String> = frs[i..i + n].concat();
                    if cat == t {
                        hit = Some((i, n));
                        break 'outer;
                    }
                }
            }
            if let Some((i, n)) = hit {
                used[i..i + n].iter_mut().for_each(|u| *u = true);
                split_n += 1;
                continue;
            }
        }
        f.err(format!(
            "{seam}: old entry {} equals no unused fragment row (a word lost or changed, entries merged): {}",
            k + 1,
            e.chars().take(100).collect::<String>()
        ));
    }
    for (i, u) in used.iter().enumerate() {
        if *u {
            continue;
        }
        match allowed.get(i).cloned().flatten() {
            Some(p) => {
                f.warn(format!(
                    "verify: {seam}: allowed extra {p} (a post-migration fragment named by --allow-extra; it matches no old entry)"
                ));
                extras.push(p);
            }
            None => f.err(format!(
                "{seam}: fragment row {} matches no old entry (duplicated or invented; a post-migration fragment needs --allow-extra <path>): {}",
                i + 1,
                rows[i].chars().take(100).collect::<String>()
            )),
        }
    }
    f.warn(format!(
        "verify: {seam}: {} old entr(y/ies), {} fragment row(s), {inferred_n} with an inferred version, {split_n} joined row(s) split",
        old.len(),
        rows.len()
    ));
    extras
}

/// `--verify <sha>` on a tree (migrated, or migrated in memory first).
pub fn verify(root: &Path, sha: &str) -> Result<Findings> {
    verify_with(root, sha, &[])
}

/// [`verify`], letting each fragment named in `allow_extra` (a repository path, `--allow-extra`, repeatable) exist
/// without an old entry. A name that is no fragment of the tree is an error, so a typo never widens the check.
pub fn verify_with(root: &Path, sha: &str, allow_extra: &[String]) -> Result<Findings> {
    let git = |args: &[&str]| {
        std::process::Command::new("git")
            .current_dir(root)
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .args(args)
            .output()
    };
    let present = git(&["rev-parse", "--verify", "-q", &format!("{sha}^{{commit}}")])
        .map(|o| o.status.success())
        .unwrap_or(false);
    if !present {
        return Err(anyhow::Error::new(CannotVerify(format!(
            "commit {sha} is not in this repository (fetch the pinned pre-migration commit)"
        ))));
    }
    let cat = Catalogue::load(root)?;
    let mut f = Findings::default();
    let mut view = View::new(root);
    let unmigrated: Vec<&str> = cat
        .seam
        .iter()
        .filter(|s| {
            read(&root.join(&s.doc))
                .ok()
                .is_some_and(|d| matches!(find_block(&s.id, &d), Ok(None)))
        })
        .map(|s| s.id.as_str())
        .collect();
    if unmigrated.len() == cat.seam.len() {
        let m = migrate(root, &[])?;
        f.warn(format!(
            "verify: the tree is not migrated; verifying the in-memory migration ({} files)",
            m.changes.len()
        ));
        for (k, t) in m.changes {
            view.set(&k, t);
        }
    } else if !unmigrated.is_empty() {
        f.err(format!(
            "verify: partly migrated; not migrated: {}",
            unmigrated.join(", ")
        ));
    }
    let (mut olds, mut frags_n) = (0, 0);
    let mut seen_allowed: Vec<String> = Vec::new();
    let mut extras: Vec<String> = Vec::new();
    for s in &cat.seam {
        let out = git(&["show", &format!("{sha}:{}", s.doc)])?;
        if !out.status.success() {
            f.err(format!("verify: {} is not in {sha}", s.doc));
            continue;
        }
        let old_doc = String::from_utf8_lossy(&out.stdout).into_owned();
        let Some((a, z)) = changelog_body(&old_doc) else {
            f.err(format!(
                "verify: {} at {sha} has no Changelog section",
                s.doc
            ));
            continue;
        };
        let new_doc = view.read(&s.doc)?;
        let block = match find_block(&s.id, &new_doc) {
            Ok(Some(b)) => b,
            Ok(None) => {
                f.err(format!("verify: {}: not migrated", s.id));
                continue;
            }
            Err(e) => {
                f.err(format!("verify: {}: {e}", s.id));
                continue;
            }
        };
        let mut frags: Vec<Fragment> = Vec::new();
        for p in view.files_under(&format!("{CHANGELOG_DIR}/{}", s.id)) {
            let name = p.rsplit('/').next().unwrap_or_default();
            match view
                .read(&p)
                .map_err(|e| e.to_string())
                .and_then(|t| parse_fragment(&s.id, name, &t))
            {
                Ok(fr) => frags.push(fr),
                Err(e) => f.err(format!("verify: {e}")),
            }
        }
        sort_canonical(&mut frags);
        let rows: Vec<String> = frags.iter().map(|x| x.row.clone()).collect();
        if block.rows != rows {
            f.err(format!(
                "verify: {}: the block does not regenerate byte for byte from its {} fragment(s)",
                s.id,
                rows.len()
            ));
        }
        let allowed: Vec<Option<String>> = frags
            .iter()
            .map(|x| allow_extra.iter().find(|p| **p == x.path).cloned())
            .collect();
        seen_allowed.extend(allowed.iter().flatten().cloned());
        olds += oracle_entries(&old_doc[a..z]).len();
        frags_n += rows.len();
        extras.extend(verify_seam_allowing(
            &s.id,
            &old_doc[a..z],
            &rows,
            &allowed,
            &mut f,
        ));
    }
    for p in allow_extra {
        if !seen_allowed.contains(p) {
            f.err(format!(
                "verify: --allow-extra {p}: no such fragment in the tree"
            ));
        } else if !extras.contains(p) {
            f.warn(format!(
                "verify: --allow-extra {p} matched an old entry, so it was not needed"
            ));
        }
    }
    f.warn(format!(
        "verify: {} seam(s) against {sha}: {olds} old entr(y/ies), {frags_n} fragment(s), {} allowed extra(s){}",
        cat.seam.len(),
        extras.len(),
        if extras.is_empty() {
            String::new()
        } else {
            format!(": {}", extras.join(", "))
        }
    ));
    Ok(f)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::seam_stamp::testutil::Scratch;
    use crate::seam_stamp::{exit_code, parse_fragment};

    fn texts(body: &str) -> Vec<(String, String, String)> {
        parse_changelog(body)
            .unwrap()
            .0
            .into_iter()
            .map(|e| (e.version, e.date, e.text))
            .collect()
    }

    const TABLE: &str = "\n| Version | Date | Change |\n|---|---|---|\n| 0.1 | 31 October 2026 | Initial draft |\n| 0.1 | 31 October 2026 | Uses `a|b` and `c \\| d` |\n| 0.48 | 4 November 2026 | Later |\n| 0.46 | 4 November 2026 | Earlier |\n";

    /// The 22 table seams, the code-span pipes of SEAM-13/-14/-15/-22, and SEAM-01's 0.46 after 0.48.
    #[test]
    fn table_dialect() {
        let t = texts(TABLE);
        assert_eq!(t.len(), 4);
        assert_eq!(
            t[0],
            (
                "0.1".into(),
                "31 October 2026".into(),
                "Initial draft".into()
            )
        );
        assert_eq!(
            t[1].2, "Uses `a\\|b` and `c \\| d`",
            "a code-span pipe is escaped, an escaped one kept"
        );
        let doc = format!("# x\n\n| Version | 0.48 (draft) |\n\n## Changelog\n{TABLE}");
        let m = migrate_doc("SEAM-01", &doc).unwrap();
        let names: Vec<&str> = m
            .fragments
            .iter()
            .map(|(p, _)| p.rsplit('/').next().unwrap())
            .collect();
        assert_eq!(
            names,
            [
                "0.1-01-initial-draft.md",
                "0.1-02-uses-a-b-and.md",
                "0.48-01-later.md",
                "0.46-01-earlier.md"
            ]
        );
        for (p, c) in &m.fragments {
            let name = p.rsplit('/').next().unwrap();
            parse_fragment("SEAM-01", name, c).unwrap();
        }
        let b = find_block("SEAM-01", &m.doc).unwrap().unwrap();
        let vs: Vec<&str> = b
            .rows
            .iter()
            .map(|r| r.split(" | ").next().unwrap())
            .collect();
        assert_eq!(
            vs,
            ["| 0.1", "| 0.1", "| 0.46", "| 0.48"],
            "canonical order"
        );
        assert!(m.notes.iter().any(|n| n.contains("order")), "{:?}", m.notes);
        assert!(m.doc.starts_with(
            "# x\n\n| Version | 0.48 (draft) |\n\n## Changelog\n\n<!-- nv-stx:seam-changelog begin"
        ));
        assert!(m.doc.ends_with("<!-- nv-stx:seam-changelog end -->\n"));
    }

    const BULLETS: &str = "\n- 0.1, 31 October 2026: initial draft for the M0 freeze.\n- 0.1, 31 October 2026 (verification pass, same version): citations re-checked\n  against the architecture.\n- 0.1 31 October 2026: cross-seam audit fixes.\n- 0.1 | 31 October 2026 | Cross-seam adjudication. Changes:\n  - No same-layer edge.\n  - `LookupCredential` takes plain\n    `date`/`region`.\n- 0.1 (31 October 2026): initial.\n- 0.1 (31 October 2026, ArtifactDigest text form): inventory.\n- 31 October 2026: operator decisions D1-D23 recorded.\n- 0.2 (1 November 2026, lane nv-stx3, from (D34)): x.\n- 0.13, 3 November 2026 (lane nv-stx4; with SEAM-19 0.25): y.\n- 0.16, 2 November 2026 (lane nv-stx2, R7/R-J):\n  item one; item\n  two.\n- 0.1 | 31 October 2026: operator decision D24 recorded.\n";

    /// The bullet dialects of SEAM-03, -17, -19 and -25 (plan-check M4).
    #[test]
    fn bullet_dialects() {
        let (e, notes) = parse_changelog(BULLETS).unwrap();
        let t: Vec<&str> = e.iter().map(|e| e.text.as_str()).collect();
        assert_eq!(
            t,
            [
                "initial draft for the M0 freeze.",
                "(verification pass, same version): citations re-checked against the architecture.",
                "cross-seam audit fixes.",
                "Cross-seam adjudication. Changes:<br>- No same-layer edge.<br>- `LookupCredential` takes plain `date`/`region`.",
                "initial.",
                "(ArtifactDigest text form): inventory.",
                "operator decisions D1-D23 recorded.",
                "(lane nv-stx3, from (D34)): x.",
                "(lane nv-stx4; with SEAM-19 0.25): y.",
                "(lane nv-stx2, R7/R-J): item one; item two.",
                "operator decision D24 recorded.",
            ]
        );
        assert_eq!(
            (e[6].version.as_str(), e[6].date.as_str()),
            ("0.1", "31 October 2026")
        );
        assert!(e[6].note.as_deref().is_some_and(|n| n.contains("inferred")));
        assert!(notes.iter().any(|n| n.contains("inferred")), "{notes:?}");
        let v: Vec<&str> = e.iter().map(|e| e.version.as_str()).collect();
        assert_eq!(
            v,
            [
                "0.1", "0.1", "0.1", "0.1", "0.1", "0.1", "0.1", "0.2", "0.13", "0.16", "0.1"
            ]
        );
    }

    const SEAM16: &str = "\n| Version | Date | Change |\n|---|---|---|\n| 0.3 | 1 November 2026 | First part (§3.12.1 \"Encoding\"). | 0.3 | 1 November 2026 | Second part. |\n| 0.18 | 3 November 2026 | Attestation providers. (8) Rebased.\n- OD-EXT-38 is closed (a).\n- A schedule row is split.<br>No ID renumbered or retired |\n| 0.19 | 3 November 2026 | After. |\n";

    /// SEAM-16's joined row (L3688) is split; its multi-line 0.18 row (L3709-3711) is joined with `<br>`.
    #[test]
    fn seam16_joined_and_multiline_rows() {
        let (e, notes) = parse_changelog(SEAM16).unwrap();
        let t: Vec<(&str, &str)> = e
            .iter()
            .map(|e| (e.version.as_str(), e.text.as_str()))
            .collect();
        assert_eq!(
            t,
            [
                ("0.3", "First part (§3.12.1 \"Encoding\")."),
                ("0.3", "Second part."),
                (
                    "0.18",
                    "Attestation providers. (8) Rebased.<br>- OD-EXT-38 is closed (a).<br>- A schedule row is split.<br>No ID renumbered or retired"
                ),
                ("0.19", "After."),
            ]
        );
        assert!(notes.iter().any(|n| n.contains("split")), "{notes:?}");
        assert!(notes.iter().any(|n| n.contains("multi-line")), "{notes:?}");
        assert_eq!(
            oracle_entries(SEAM16).len(),
            3,
            "the oracle sees the joined row as one entry"
        );
    }

    /// An unrecognised line is refused, never dropped.
    #[test]
    fn unknown_lines_refused() {
        assert!(parse_changelog("\n| 0.1 | 31 October 2026 | a |\nstray prose\n").is_err());
        assert!(parse_changelog("\n- 0.x, 31 October 2026: a\n").is_err());
        assert!(parse_changelog("\n| 0.1 | someday | a |\n").is_err());
    }

    /// The migration refuses a migrated document, and its output satisfies C5 (the Version row is the block max).
    #[test]
    fn migrate_doc_refuses_migrated_and_keeps_c5() {
        let doc = format!("# x\n\n| Version | 0.16 (draft) |\n\n## Changelog\n{BULLETS}");
        let m = migrate_doc("SEAM-03", &doc).unwrap();
        assert_eq!(m.fragments.len(), 11);
        let b = find_block("SEAM-03", &m.doc).unwrap().unwrap();
        let mut frags: Vec<Fragment> = m
            .fragments
            .iter()
            .map(|(p, c)| parse_fragment("SEAM-03", p.rsplit('/').next().unwrap(), c).unwrap())
            .collect();
        crate::seam_stamp::sort_canonical(&mut frags);
        let rows: Vec<String> = frags.iter().map(|f| f.row.clone()).collect();
        assert_eq!(
            b.rows, rows,
            "the block is the fragments' rows in canonical order"
        );
        assert_eq!(
            frags.last().map(|f| f.version.to_string()),
            Some("0.16".into())
        );
        assert!(
            migrate_doc("SEAM-03", &m.doc).is_err(),
            "DENY: a migrated document"
        );
        assert!(
            m.fragments
                .iter()
                .all(|(p, _)| p.starts_with(&format!("{CHANGELOG_DIR}/SEAM-03/")))
        );
    }

    fn rows_of(doc_body: &str, seam: &str) -> Vec<String> {
        let doc = format!("# x\n\n| Version | 0.19 (draft) |\n\n## Changelog\n{doc_body}");
        find_block(seam, &migrate_doc(seam, &doc).unwrap().doc)
            .unwrap()
            .unwrap()
            .rows
    }

    /// A6 text preservation: PRESERVE the migrated rows; falsifications: a dropped word, two entries merged, an entry
    /// duplicated, each red.
    #[test]
    fn verify_text_preservation_and_falsifications() {
        for body in [TABLE, BULLETS, SEAM16] {
            let rows = rows_of(body, "SEAM-16");
            let mut f = Findings::default();
            verify_seam("SEAM-16", body, &rows, &mut f);
            assert!(f.ok(), "PRESERVE {body:?}: {f:?}");
            let mut dropped = rows.clone();
            let i = dropped.len() - 1;
            let words: Vec<&str> = dropped[i].split(' ').collect();
            dropped[i] = words
                .iter()
                .enumerate()
                .filter(|(j, _)| *j != words.len() - 2)
                .map(|(_, w)| *w)
                .collect::<Vec<_>>()
                .join(" ");
            let mut f = Findings::default();
            verify_seam("SEAM-16", body, &dropped, &mut f);
            assert!(!f.ok(), "DENY dropped word: {dropped:?}");
            let mut merged = rows.clone();
            let last = merged.pop().unwrap();
            let tail = last
                .splitn(3, " | ")
                .nth(2)
                .unwrap()
                .trim_end_matches(" |")
                .to_owned();
            let n = merged.len() - 1;
            merged[n] = format!("{} {tail} |", merged[n].trim_end_matches(" |"));
            let mut f = Findings::default();
            verify_seam("SEAM-16", body, &merged, &mut f);
            assert!(!f.ok(), "DENY merged");
            let mut dup = rows.clone();
            dup.push(rows[0].clone());
            let mut f = Findings::default();
            verify_seam("SEAM-16", body, &dup, &mut f);
            assert!(!f.ok(), "DENY duplicated");
        }
    }

    fn git(dir: &Path, args: &[&str]) -> std::process::Output {
        std::process::Command::new("git")
            .current_dir(dir)
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .args([
                "-c",
                "user.name=ct",
                "-c",
                "user.email=ct@example.invalid",
                "-c",
                "commit.gpgsign=false",
            ])
            .args(args)
            .output()
            .unwrap()
    }

    /// End to end on a scratch git repository: `--migrate --patch` (new files included) applies with
    /// `git apply -p1`, the result is a consistent stamped tree with no `not migrated` warning, and `--verify` against
    /// the pinned pre-migration commit passes. Falsification: one word dropped from one fragment is red.
    #[test]
    fn migrate_patch_apply_verify_end_to_end() {
        let s = crate::seam_stamp::testutil::synth("seam-migrate-e2e-src");
        let u = Scratch::new("seam-migrate-e2e");
        // both seams at 0.48, the highest version of TABLE, so the migrated tree needs no stamp
        for p in [crate::seam_stamp::CATALOGUE, crate::seam_stamp::SPEC] {
            let t = s
                .r(p)
                .replace("version = \"0.2\"", "version = \"0.48\"")
                .replace("version = \"0.10\"", "version = \"0.48\"")
                .replace(
                    "x-nv-stx-seam-version: 0.2\n",
                    "x-nv-stx-seam-version: 0.48\n",
                );
            u.w(p, &t);
        }
        for name in ["SEAM-01-workspace-crates.md", "SEAM-07-s3-api.md"] {
            u.w(
                &format!("PLANS/architecture/seams/{name}"),
                &format!(
                    "# x\n\n| Version | 0.48 (draft for M0 freeze) |\n\n## Changelog\n{TABLE}"
                ),
            );
        }
        assert!(git(&u.0, &["init", "-q", "-b", "main"]).status.success());
        assert!(git(&u.0, &["add", "-A"]).status.success());
        assert!(
            git(&u.0, &["commit", "-q", "-m", "pre-migration"])
                .status
                .success()
        );
        let sha = String::from_utf8(git(&u.0, &["rev-parse", "HEAD"]).stdout).unwrap();
        let sha = sha.trim();
        let f = verify(&u.0, sha).unwrap();
        assert!(
            f.ok(),
            "the in-memory migration verifies before it is applied: {f:?}"
        );
        let m = migrate(&u.0, &[]).unwrap();
        let patch = crate::seam_stamp::render_patch(&u.0, &m.changes).unwrap();
        let heads: Vec<&str> = patch
            .lines()
            .filter(|l| l.starts_with("diff --git "))
            .collect();
        assert_eq!(heads.len(), 10);
        assert!(
            heads.iter().all(|h| h.starts_with("diff --git a/")),
            "{heads:?}"
        );
        let pf = u.0.join("../nvstx-seam-migrate-e2e.patch");
        std::fs::write(&pf, &patch).unwrap();
        let pfs = pf.to_str().unwrap();
        assert!(
            git(&u.0, &["apply", "-p1", "--check", pfs])
                .status
                .success()
        );
        assert!(git(&u.0, &["apply", "-p1", pfs]).status.success());
        std::fs::remove_file(&pf).ok();
        let cat = Catalogue::load(&u.0).unwrap();
        let spec = crate::seam_stamp::Spec::load(&u.0).unwrap();
        let c = crate::seam_stamp::consistency(&View::new(&u.0), &cat, &spec);
        assert!(
            c.bad.is_empty() && c.drift.is_empty() && c.warnings.is_empty(),
            "{c:?}"
        );
        assert!(
            crate::seam_stamp::plan(&u.0, &[])
                .unwrap()
                .changes
                .is_empty()
        );
        let f = verify(&u.0, sha).unwrap();
        assert!(f.ok(), "PRESERVE: {f:?}");
        assert!(
            f.warnings
                .iter()
                .any(|w| w.contains("8 old entr(y/ies), 8 fragment(s)")),
            "{f:?}"
        );
        // a post-migration fragment (the migration PR's own 0.57 fragment, here SEAM-07 0.49), stamped into the block
        let post = fragment_path("SEAM-07", "0.49", "01-post-migration");
        u.w(
            &post,
            "| 0.49 | 4 November 2026 | Post-migration change |\n",
        );
        let p = crate::seam_stamp::plan(&u.0, &[]).unwrap();
        crate::seam_stamp::apply(&u.0, &p).unwrap();
        let f = verify(&u.0, sha).unwrap();
        assert!(
            !f.ok() && f.has("--allow-extra"),
            "DENY: an unnamed extra fragment: {f:?}"
        );
        let f = verify_with(&u.0, sha, std::slice::from_ref(&post)).unwrap();
        assert!(f.ok(), "PRESERVE: the named extra: {f:?}");
        assert!(
            f.warnings
                .iter()
                .any(|w| w.contains(&format!("allowed extra {post}"))),
            "listed as an allowed extra: {f:?}"
        );
        let typo = fragment_path("SEAM-07", "0.49", "01-post-migratoin");
        let f = verify_with(&u.0, sha, std::slice::from_ref(&typo)).unwrap();
        assert!(
            !f.ok() && f.has("no such fragment"),
            "falsification: a misnamed --allow-extra widens nothing: {f:?}"
        );
        let second = fragment_path("SEAM-01", "0.49", "01-another");
        u.w(&second, "| 0.49 | 4 November 2026 | Another one |\n");
        let p = crate::seam_stamp::plan(&u.0, &[]).unwrap();
        crate::seam_stamp::apply(&u.0, &p).unwrap();
        let f = verify_with(&u.0, sha, std::slice::from_ref(&post)).unwrap();
        assert!(
            !f.ok(),
            "DENY: a second, unnamed extra beside a named one: {f:?}"
        );
        let f = verify_with(&u.0, sha, &[post.clone(), second.clone()]).unwrap();
        assert!(f.ok(), "PRESERVE: both named: {f:?}");
        let a = |v: &[&str]| v.iter().map(|x| (*x).to_owned()).collect::<Vec<_>>();
        let e = crate::seam_stamp::run_changelog(&u.0, &a(&["--allow-extra", &post])).unwrap_err();
        assert_eq!(
            crate::seam_stamp::exit_code(&e),
            2,
            "--allow-extra needs --migrate --verify"
        );
        assert!(
            crate::seam_stamp::run_changelog(
                &u.0,
                &a(&[
                    "--migrate",
                    "--verify",
                    sha,
                    "--allow-extra",
                    &post,
                    "--allow-extra",
                    &second
                ])
            )
            .unwrap(),
            "the CLI passes with both named"
        );
        let frag = fragment_path("SEAM-07", "0.48", "01-later");
        u.w(&frag, "| 0.48 | 4 November 2026 | Lat |\n");
        let f = verify_with(&u.0, sha, &[post, second]).unwrap();
        assert!(!f.ok(), "DENY: a changed word: {f:?}");
    }

    /// `migrate` writes nothing itself, refuses a migrated tree with exit 3, and `--verify` of a missing commit is NO
    /// DATA (exit 4), never a pass.
    #[test]
    fn migrate_tree_and_verify_cannot_verify() {
        let s = crate::seam_stamp::testutil::synth("seam-migrate-tree");
        let e = migrate(&s.0, &[]).unwrap_err();
        assert_eq!(exit_code(&e), 3, "the synthetic tree is migrated: {e:#}");
        let e = verify(&s.0, "0123456789abcdef0123456789abcdef01234567").unwrap_err();
        assert_eq!(exit_code(&e), 4, "{e:#}");
        let u = Scratch::new("seam-migrate-unmigrated");
        u.w(
            crate::seam_stamp::CATALOGUE,
            &s.r(crate::seam_stamp::CATALOGUE),
        );
        for (seam, name) in [
            ("SEAM-01", "SEAM-01-workspace-crates.md"),
            ("SEAM-07", "SEAM-07-s3-api.md"),
        ] {
            let _ = seam;
            u.w(
                &format!("PLANS/architecture/seams/{name}"),
                &format!("# x\n\n| Version | 0.48 (draft) |\n\n## Changelog\n{TABLE}"),
            );
        }
        let m = migrate(&u.0, &[]).unwrap();
        assert_eq!(m.counts.values().sum::<usize>(), 8);
        assert_eq!(m.changes.len(), 2 + 8);
        assert!(
            !u.0.join(CHANGELOG_DIR).exists(),
            "migrate computes, the caller writes"
        );
    }
}
