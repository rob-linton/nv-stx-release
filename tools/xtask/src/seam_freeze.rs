//! `cargo xtask seam-freeze [--patch PATH]` (WP-M0-23, the M0 freeze: operator decision 7b.2, 6 November 2026;
//! `PLANS/implementation/M0-FREEZE-D20-BATCH.md`; XO tool-route ruling, 6 November 2026): the one-shot writer that
//! records the freeze in the documents, so that the daily docs PR's `seam-stamp` can then read all 26 seams as 1.0.
//!
//! It writes, mechanically and only by prefixing or moving existing text:
//! - in each seam document's §12, every OD that is open with a decide-by naming M0 or the freeze (the D20 batch) gets
//!   [`INTERIM`] before its "Recommended default" cell; the default text itself is never rewritten (MVP plan F51);
//! - the same prefix on that OD's row in `PLANS/implementation/OPEN-DECISION-SCHEDULE.md` §3, and the registry
//!   README §9 row's state cell `open` becomes [`INTERIM_STATE`];
//! - each header "Machine-readable schemas" row keeps the items whose `schemas/` paths exist; the items naming a path
//!   that does not exist move to a new [`PLANNED_ROW`] row right below it, which CT-WS-39 does not read. The check is
//!   unchanged: from 1.0 a missing path left in the first row still fails `check-schemas`. [`RENAMES`] first fixes the
//!   stale names (a file that exists under another extension);
//! - one changelog fragment `1.0-01-m0-freeze.md` per seam, which `seam-stamp` turns into the 1.0 Version row, the
//!   catalogue entry, the `SEAM_VERSION` constants and the schema headers.
//!
//! Running it twice changes nothing the second time (a prefixed row is no longer open; a split row is not re-split).

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use anyhow::{Result, bail};
use regex::Regex;

use crate::schemas::{expand_braces, header_paths};
use crate::seams::{Catalogue, OdState, SeamDoc};
use crate::util::read;

/// The F51 interim prefix of a §12 "Recommended default" cell (OdState::Interim reads it).
pub const INTERIM: &str = "Interim (M0 freeze, 6 November 2026): ";
/// The registry README §9 state of a confirmed default.
pub const INTERIM_STATE: &str = "interim (M0 freeze, 6 November 2026)";
/// The header row of the schema paths not created yet.
pub const PLANNED_ROW: &str = "| Planned schemas (created with the code that first needs them) |";
const SCHEMAS_ROW: &str = "| Machine-readable schemas |";
/// Stale names: the file exists under the second name (scoping report, 6 November 2026).
pub const RENAMES: &[(&str, &str)] = &[(
    "schemas/telemetry/audit-kinds.v1.yaml",
    "schemas/telemetry/audit-kinds.v1.toml",
)];
const SCHEDULE: &str = "PLANS/implementation/OPEN-DECISION-SCHEDULE.md";
const REGISTRY: &str = "PLANS/architecture/seams/README.md";
const DATE: &str = "6 November 2026";

/// Inserts `prefix` at the start of cell `idx` (0-based) of a markdown table row, keeping every other byte.
pub fn prefix_cell(line: &str, idx: usize, prefix: &str) -> Option<String> {
    let mut pipes = 0;
    let mut prev = ' ';
    for (i, ch) in line.char_indices() {
        if ch == '|' && prev != '\\' {
            pipes += 1;
            if pipes == idx + 1 {
                let rest = &line[i + 1..];
                let ws = rest.len() - rest.trim_start().len();
                let at = i + 1 + ws;
                return Some(format!("{}{prefix}{}", &line[..at], &line[at..]));
            }
        }
        prev = ch;
    }
    None
}

/// The OD IDs of the D20 batch in one document: open, decide-by naming M0 or the freeze (seam-status's rule).
pub fn batch_ids(doc: &SeamDoc) -> BTreeSet<String> {
    let m0 = Regex::new(r"M0|freeze").ok();
    doc.ods
        .iter()
        .filter(|(id, (st, _))| {
            *st == OdState::Open
                && m0.as_ref().is_some_and(|r| {
                    r.is_match(doc.od_decide_by.get(*id).map_or("", String::as_str))
                })
        })
        .map(|(id, _)| id.clone())
        .collect()
}

/// Splits a cell's text at top-level `, ` and `; ` (outside backticks, parentheses and braces).
fn items(cell: &str) -> Vec<String> {
    let (mut out, mut cur) = (Vec::new(), String::new());
    let (mut tick, mut depth) = (false, 0i32);
    let b: Vec<char> = cell.chars().collect();
    let mut i = 0;
    while i < b.len() {
        let c = b[i];
        match c {
            '`' => tick = !tick,
            '(' | '{' if !tick => depth += 1,
            ')' | '}' if !tick => depth -= 1,
            _ => {}
        }
        // a sentence boundary ends an item too, so a trailing note never carries an existing path across rows
        let sentence = c == '.'
            && b.get(i + 1) == Some(&' ')
            && b.get(i + 2).is_some_and(|n| n.is_uppercase() || *n == '`');
        if !tick && depth == 0 && (c == ',' || c == ';' || sentence) && b.get(i + 1) == Some(&' ') {
            out.push(cur.trim().to_owned());
            cur.clear();
            i += 2;
            continue;
        }
        cur.push(c);
        i += 1;
    }
    if !cur.trim().is_empty() {
        out.push(cur.trim().to_owned());
    }
    out
}

/// Whether the item belongs in the existing row: it names at least one `schemas/` path, every one of them (braces
/// expanded; a `*` or `<name>` pattern must match at least one file) is `present`, and it names no bare file name
/// (a name without `schemas/…`, which no check could resolve). Anything else, prose with no path included, is planned.
fn item_exists(item: &str, present: &dyn Fn(&str) -> bool) -> bool {
    let paths = header_paths(&format!("{SCHEMAS_ROW} {item} |"));
    let bare = Regex::new(r"`[^`/\s]+\.(?:json|toml|proto|cddl|md|yaml|abnf|h|txt)`")
        .is_ok_and(|r| r.is_match(item));
    !bare
        && !paths.is_empty()
        && paths
            .iter()
            .flat_map(|p| expand_braces(p))
            .all(|q| present(&q))
}

/// `present` over the files under `schemas/`: a path or pattern (`*` one name segment part, `<name>` one segment)
/// matches a file, or the directory of one.
pub fn present_in(files: &BTreeSet<String>, p: &str) -> bool {
    let mut re = String::from("^");
    let mut chars = p.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '*' => re.push_str("[^/]*"),
            '<' => {
                for n in chars.by_ref() {
                    if n == '>' {
                        break;
                    }
                }
                re.push_str("[^/]+");
            }
            _ => re.push_str(&regex::escape(&c.to_string())),
        }
    }
    re.push_str(if p.ends_with('/') { ".*" } else { "(?:/.*)?$" });
    Regex::new(&re).is_ok_and(|r| files.iter().any(|f| r.is_match(f)))
}

/// The header rows after the split, or `None` when there is nothing to move (or it was split already).
pub fn split_header(text: &str, exists: &dyn Fn(&str) -> bool) -> Option<(String, String)> {
    if text.lines().any(|l| l.starts_with(PLANNED_ROW)) {
        return None;
    }
    let line = text.lines().find(|l| l.starts_with(SCHEMAS_ROW))?;
    let mut cell = line[SCHEMAS_ROW.len()..]
        .trim()
        .trim_end_matches('|')
        .trim()
        .to_owned();
    for (from, to) in RENAMES {
        cell = cell.replace(from, to);
    }
    // a closing "(all to be created ...)" note describes the planned set: it moves with it
    let note = Regex::new(r"\s*\((?:all )?to be created[^()]*(?:\([^()]*\)[^()]*)*\)\s*$").ok()?;
    let mut note_text = None;
    if let Some(m) = note.find(&cell) {
        note_text = Some(cell[m.start()..].trim().to_owned());
        cell.truncate(m.start());
    }
    let (mut have, mut planned) = (Vec::new(), Vec::new());
    for it in items(&cell) {
        if item_exists(&it, exists) {
            have.push(it);
        } else {
            planned.push(it);
        }
    }
    let renamed = RENAMES.iter().any(|(from, _)| line.contains(from));
    if planned.is_empty() {
        return renamed.then(|| {
            (
                format!("{SCHEMAS_ROW} {} |", have.join(", ")),
                String::new(),
            )
        });
    }
    let first = if have.is_empty() {
        "none yet".to_owned()
    } else {
        have.join(", ")
    };
    let mut second = planned.join(", ");
    if let Some(n) = note_text {
        second = format!("{second} {n}");
    }
    Some((
        format!("{SCHEMAS_ROW} {first} |"),
        format!("{PLANNED_ROW} {second} |"),
    ))
}

/// The header Version row's text after its number (seam-derived.toml derives only the number, which seam-stamp
/// then moves to 1.0).
pub const VERSION_NOTE: &str = "(frozen at M0, 6 November 2026, D20 batch)";
/// The header Status row of a frozen seam (XO, 6 November 2026: neither row may say draft or "needs M0 review").
pub const STATUS_ROW: &str = "| Status | Frozen at 1.0 (M0, 6 November 2026, D20 batch): [ARCH] items are architecture \
decisions; [PROPOSED] items are the frozen contract; a decision not yet taken carries its Interim default (§12) |";

/// The header Version row with [`VERSION_NOTE`] after its number, or `None` for any other line (the Changelog's
/// `| Version | Date | Change |` header included).
fn frozen_version_row(body: &str) -> Option<String> {
    let rest = body.strip_prefix("| Version | ")?;
    let num = rest.split_whitespace().next()?;
    let ok = num.split_once('.').is_some_and(|(a, b)| {
        !a.is_empty()
            && !b.is_empty()
            && a.bytes().all(|c| c.is_ascii_digit())
            && b.bytes().all(|c| c.is_ascii_digit())
    });
    ok.then(|| format!("| Version | {num} {VERSION_NOTE} |"))
}

/// One seam document frozen: the header Version and Status rows, the §12 prefixes and the header split. Returns the
/// new text and the batch IDs.
pub fn freeze_doc(text: &str, exists: &dyn Fn(&str) -> bool) -> (String, BTreeSet<String>) {
    let ids = batch_ids(&SeamDoc::parse(text));
    let od = Regex::new(r"^\| (OD-[A-Z0-9]+-\d{2,}) \|").ok();
    let header = split_header(text, exists);
    let (mut out, mut in12) = (String::with_capacity(text.len() + 4096), false);
    // the header table is everything before the first `## ` section
    let mut in_header = true;
    for line in text.split_inclusive('\n') {
        let body = line.trim_end_matches('\n');
        let nl = &line[body.len()..];
        if body.starts_with("## ") {
            in12 = body.starts_with("## 12 ");
            in_header = false;
        }
        if in_header {
            let row = frozen_version_row(body).or_else(|| {
                body.starts_with("| Status |")
                    .then(|| STATUS_ROW.to_owned())
            });
            if let Some(row) = row {
                out.push_str(&row);
                out.push_str(nl);
                continue;
            }
        }
        if let (Some((first, second)), true) = (&header, body.starts_with(SCHEMAS_ROW)) {
            out.push_str(first);
            out.push_str(nl);
            if !second.is_empty() {
                out.push_str(second);
                out.push_str(nl);
            }
            continue;
        }
        if in12
            && let Some(c) = od.as_ref().and_then(|r| r.captures(body))
            && ids.contains(&c[1])
            && let Some(p) = prefix_cell(body, 3, INTERIM)
        {
            out.push_str(&p);
            out.push_str(nl);
            continue;
        }
        out.push_str(line);
    }
    (out, ids)
}

/// The schedule's §3 rows of `ids`: [`INTERIM`] before the "Recommended default" cell (column 4).
pub fn freeze_schedule(text: &str, ids: &BTreeSet<String>) -> String {
    let od = Regex::new(r"^\| (OD-[A-Z0-9]+-\d{2,}) \|").ok();
    let (mut out, mut in3) = (String::with_capacity(text.len() + 16384), false);
    for line in text.split_inclusive('\n') {
        let body = line.trim_end_matches('\n');
        if body.starts_with("## ") {
            in3 = body.starts_with("## 3 ");
        }
        if in3
            && let Some(c) = od.as_ref().and_then(|r| r.captures(body))
            && ids.contains(&c[1])
            && !body.contains(INTERIM)
            && let Some(p) = prefix_cell(body, 3, INTERIM)
        {
            out.push_str(&p);
            out.push_str(&line[body.len()..]);
            continue;
        }
        out.push_str(line);
    }
    out
}

/// The registry README §9 rows of `ids`: the last cell `open` becomes [`INTERIM_STATE`].
pub fn freeze_registry(text: &str, ids: &BTreeSet<String>) -> String {
    let od = Regex::new(r"^\| (OD-[A-Z0-9]+-\d{2,}) \|").ok();
    let (mut out, mut in9) = (String::with_capacity(text.len() + 16384), false);
    for line in text.split_inclusive('\n') {
        let body = line.trim_end_matches('\n');
        if body.starts_with("## ") {
            in9 = body.starts_with("## 9 ");
        }
        if in9
            && let Some(c) = od.as_ref().and_then(|r| r.captures(body))
            && ids.contains(&c[1])
            && let Some(head) = body.strip_suffix("| open |")
        {
            out.push_str(&format!("{head}| {INTERIM_STATE} |"));
            out.push_str(&line[body.len()..]);
            continue;
        }
        out.push_str(line);
    }
    out
}

/// The 1.0 changelog fragment of one seam.
pub fn fragment(n: usize) -> String {
    format!(
        "| 1.0 | {DATE} | M0 freeze (operator decision 7b.2, 6 November 2026; WP-M0-23; \
         `PLANS/implementation/M0-FREEZE-D20-BATCH.md`): the document as on main is the frozen 1.0 contract. The {n} \
         open decide-by-M0 ODs of §12 take their recorded default as the interim contract (D20 batch, F51 form \
         \"Interim (M0 freeze, 6 November 2026): …\"; the default text is unchanged). Header: schema paths not yet \
         created move to the \"Planned schemas\" row; the Version and Status rows say frozen, no longer draft. No \
         section, ID, code or default changed |\n"
    )
}

/// Every file the freeze writes, path → new content.
pub fn plan(root: &Path) -> Result<BTreeMap<String, String>> {
    let cat = Catalogue::load(root)?;
    let files: BTreeSet<String> = crate::util::walk_all(&root.join("schemas"))
        .iter()
        .map(|p| crate::util::rel(root, p))
        .collect();
    let exists = |p: &str| present_in(&files, p);
    let (mut changes, mut all) = (BTreeMap::new(), BTreeSet::new());
    for s in &cat.seam {
        let text = read(&root.join(&s.doc))?;
        let (new, ids) = freeze_doc(&text, &exists);
        let frag = format!(
            "PLANS/architecture/seams/changelog/{}/1.0-01-m0-freeze.md",
            s.id
        );
        if !root.join(&frag).exists() {
            changes.insert(frag, fragment(ids.len()));
        }
        if new != text {
            changes.insert(s.doc.clone(), new);
        }
        all.extend(ids);
    }
    for (path, f) in [
        (
            SCHEDULE,
            freeze_schedule as fn(&str, &BTreeSet<String>) -> String,
        ),
        (REGISTRY, freeze_registry),
    ] {
        let text = read(&root.join(path))?;
        let new = f(&text, &all);
        if new != text {
            changes.insert(path.to_owned(), new);
        }
    }
    Ok(changes)
}

/// `cargo xtask seam-freeze [--patch PATH]`: writes the files, or a `git apply -p1` patch of them.
#[allow(clippy::print_stdout)] // CLI report
pub fn run(root: &Path, args: &[String]) -> Result<bool> {
    let patch = match args {
        [] => None,
        [flag, path] if flag == "--patch" => Some(path.clone()),
        _ => bail!("usage: cargo xtask seam-freeze [--patch PATH]"),
    };
    let changes = plan(root)?;
    if let Some(path) = patch {
        let text = crate::seam_stamp::render_patch(root, &changes)?;
        if let Some(d) = Path::new(&path)
            .parent()
            .filter(|d| !d.as_os_str().is_empty())
        {
            std::fs::create_dir_all(d)?;
        }
        std::fs::write(&path, &text)?;
        println!("seam-freeze: wrote {path} ({} file(s))", changes.len());
        return Ok(true);
    }
    for (p, t) in &changes {
        std::fs::write(root.join(p), t)?;
    }
    println!("seam-freeze: wrote {} file(s)", changes.len());
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    const DOC: &str = "# SEAM-99 fixture\n\n| Field | Value |\n|---|---|\n| Seam ID / slug / code | SEAM-99 / x / XX |\n\
| Version | 0.3 (draft for the M0 freeze) |\n\
| Machine-readable schemas | `schemas/a.v1.toml` (here), `schemas/b.v1.toml`, `schemas/telemetry/audit-kinds.v1.yaml` rows; `schemas/c/{d,e}.v1.json` (all to be created) |\n\n\
## 12 Open decisions\n\n| ID | Question | Options | Recommended default | Decide by |\n|---|---|---|---|---|\n\
| OD-XX-01 | q1 | (a) (b) | (a): because | M0 freeze |\n\
| OD-XX-02 | q2 | (a) (b) | **Closed (WP)**: (a) | M0 |\n\
| OD-XX-03 | q3 | (a) (b) | (b) | M1 |\n\n## 13 Next\n";

    fn exists(p: &str) -> bool {
        let files: BTreeSet<String> = [
            "schemas/a.v1.toml",
            "schemas/telemetry/audit-kinds.v1.toml",
            "schemas/c/d.v1.json",
            "schemas/g/one.v1.json",
            "schemas/r/x.v1.json",
        ]
        .into_iter()
        .map(str::to_owned)
        .collect();
        present_in(&files, p)
    }

    /// #PR-A review HIGH: an item is existing only when it names a resolvable `schemas/` path and nothing else; bare
    /// names, globs matching nothing and prose go to the planned row, and a sentence boundary splits items.
    #[test]
    fn bare_names_unmatched_globs_and_prose_are_planned() {
        let doc = "| Machine-readable schemas | `schemas/g/*.v1.json`, `schemas/x/*.json`, `schemas/r/` (`realm.v1.json`, \
`owner.v1.json`), `schemas/r/x.v1.json` (the record). The `schemas/q.v1.toml` file comes later, `schemas/r/<n>.v1.json`, \
both with `owner_seam = X` |\n";
        let (first, second) = split_header(doc, &exists).unwrap();
        assert_eq!(
            first,
            "| Machine-readable schemas | `schemas/g/*.v1.json`, `schemas/r/x.v1.json` (the record), `schemas/r/<n>.v1.json` |"
        );
        assert_eq!(
            second,
            "| Planned schemas (created with the code that first needs them) | `schemas/x/*.json`, `schemas/r/` \
(`realm.v1.json`, `owner.v1.json`), The `schemas/q.v1.toml` file comes later, both with `owner_seam = X` |"
        );
    }

    #[test]
    fn freezes_only_the_open_m0_rows_by_prefix() {
        let (out, ids) = freeze_doc(DOC, &exists);
        assert_eq!(ids.into_iter().collect::<Vec<_>>(), ["OD-XX-01"]);
        assert!(out.contains("| OD-XX-01 | q1 | (a) (b) | Interim (M0 freeze, 6 November 2026): (a): because | M0 freeze |"));
        assert!(out.contains("| OD-XX-02 | q2 | (a) (b) | **Closed (WP)**: (a) | M0 |"));
        assert!(out.contains("| OD-XX-03 | q3 | (a) (b) | (b) | M1 |"));
        // the prefixed row reads as interim, so a second run changes nothing
        let d = SeamDoc::parse(&out);
        assert_eq!(d.ods["OD-XX-01"].0, OdState::Interim);
        assert_eq!(freeze_doc(&out, &exists).0, out);
    }

    /// The header says frozen, never draft (XO, 6 November 2026); the Changelog's own `| Version |` header and a
    /// `| Status |` row after the header are left alone (seam-derived.toml derives only the number).
    #[test]
    fn the_version_and_status_rows_say_frozen() {
        let doc = DOC.replace(
            "| Version | 0.3 (draft for the M0 freeze) |\n",
            "| Version | 0.3 (draft for the M0 freeze) |\n\
| Status | Draft: [ARCH] items are architecture decisions; [PROPOSED] items need M0 review |\n",
        ) + "\n## Changelog\n\n| Version | Date | Change |\n|---|---|---|\n| Status | kept |\n";
        let (out, _) = freeze_doc(&doc, &exists);
        assert!(
            out.contains("| Version | 0.3 (frozen at M0, 6 November 2026, D20 batch) |\n"),
            "{out}"
        );
        assert!(out.contains(&format!("{STATUS_ROW}\n")), "{out}");
        assert!(
            out.contains("| Version | Date | Change |\n") && out.contains("| Status | kept |\n")
        );
        let header = out.split("\n## ").next().unwrap_or_default();
        assert!(
            !header.contains("draft")
                && !header.contains("Draft")
                && !header.contains("need M0 review")
        );
        assert_eq!(freeze_doc(&out, &exists).0, out);
    }

    #[test]
    fn splits_the_header_into_existing_and_planned_with_the_renames() {
        let (out, _) = freeze_doc(DOC, &exists);
        assert!(out.contains(
            "| Machine-readable schemas | `schemas/a.v1.toml` (here), `schemas/telemetry/audit-kinds.v1.toml` rows |\n\
| Planned schemas (created with the code that first needs them) | `schemas/b.v1.toml`, `schemas/c/{d,e}.v1.json` (all to be created) |\n"
        ), "{out}");
        // CT-WS-39 reads only the first row: every path left there exists
        assert!(
            header_paths(&out)
                .iter()
                .flat_map(|p| expand_braces(p))
                .all(|p| exists(&p))
        );
    }

    /// The check is moved, not weakened: a missing path left in the first row still fails CT-WS-39 at 1.0.
    #[test]
    fn a_missing_path_in_the_existing_row_still_fails_ct_ws_39() {
        let (out, _) = freeze_doc(DOC, &exists);
        let broken = out
            .replace("`schemas/a.v1.toml` (here)", "`schemas/zz.v1.toml` (here)")
            .replace(
                "| Version | 0.3 (frozen at M0, 6 November 2026, D20 batch) |",
                "| Version | 1.0 |",
            );
        assert!(broken.contains("| Version | 1.0 |"));
        let tmp = std::env::temp_dir().join(format!("seam-freeze-{}", std::process::id()));
        std::fs::create_dir_all(tmp.join("schemas/telemetry")).unwrap();
        std::fs::write(tmp.join("schemas/telemetry/audit-kinds.v1.toml"), "").unwrap();
        let doc = SeamDoc::parse(&broken);
        let mut docs = BTreeMap::new();
        docs.insert("SEAM-99".to_owned(), (doc, broken.clone()));
        let cat = Catalogue {
            seam: vec![],
            version_const: vec![],
        };
        let f = crate::schemas::check(&tmp, &[], &cat, &docs);
        let _ = std::fs::remove_dir_all(&tmp);
        assert!(
            f.errors
                .iter()
                .any(|e| e.contains("CT-WS-39") && e.contains("schemas/zz.v1.toml")),
            "{:?}",
            f.errors
        );
        assert!(
            !f.errors.iter().any(|e| e.contains("schemas/b.v1.toml")),
            "the planned row is not read"
        );
    }

    #[test]
    fn schedule_and_registry_rows_of_the_batch_only() {
        let ids: BTreeSet<String> = ["OD-XX-01".to_owned()].into();
        let sch = "## 3 M0\n\n| OD ID | Seam | Q | Recommended default | WP |\n|---|---|---|---|---|\n\
| OD-XX-01 | SEAM-99 XX | q1 | (a) because | WP-M0-23 |\n| OD-XX-03 | SEAM-99 XX | q3 | (b) | M1 |\n## 4 DEV-0\n\
| OD-XX-01 | SEAM-99 XX | q1 | (a) because | WP-M0-23 |\n";
        let out = freeze_schedule(sch, &ids);
        assert!(out.contains("| OD-XX-01 | SEAM-99 XX | q1 | Interim (M0 freeze, 6 November 2026): (a) because | WP-M0-23 |\n| OD-XX-03"));
        assert!(
            out.ends_with("## 4 DEV-0\n| OD-XX-01 | SEAM-99 XX | q1 | (a) because | WP-M0-23 |\n")
        );
        let reg = "## 9 Open\n\n| OD-XX-01 | q1 | (a) | M0 freeze | open |\n| OD-XX-03 | q3 | (b) | M1 | open |\n";
        assert_eq!(
            freeze_registry(reg, &ids),
            "## 9 Open\n\n| OD-XX-01 | q1 | (a) | M0 freeze | interim (M0 freeze, 6 November 2026) |\n| OD-XX-03 | q3 | (b) | M1 | open |\n"
        );
    }

    #[test]
    fn prefix_cell_keeps_escaped_pipes() {
        assert_eq!(
            prefix_cell("| a | b \\| c | d | e |", 3, "P: ").as_deref(),
            Some("| a | b \\| c | d | P: e |")
        );
    }
}
