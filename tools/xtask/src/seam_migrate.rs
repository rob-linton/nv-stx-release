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
    BadInput, CHANGELOG_DIR, CannotVerify, Fragment, View, find_block, fragment_path, render_block,
};
use crate::seams::Catalogue;
use crate::util::Findings;
use anyhow::Result;
use std::collections::BTreeMap;
use std::path::Path;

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
    let _ = doc;
    None
}

/// Parses an old Changelog section body in any of the four dialects; notes name what was normalized.
pub fn parse_changelog(body: &str) -> Result<(Vec<OldEntry>, Vec<String>), String> {
    let _ = body;
    Ok((vec![], vec![]))
}

/// `<NN>-<few words>`.
pub fn slug(ordinal: usize, text: &str) -> String {
    let _ = text;
    format!("{ordinal:02}")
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
}

/// Migrates one document; refuses a document that already has a block.
pub fn migrate_doc(seam: &str, doc: &str) -> Result<DocMigration, String> {
    let _ = (seam, doc);
    Ok(DocMigration::default())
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
    let _ = (root, select);
    Ok(Migration::default())
}

/// The verifier's own entry splitter (independent of [`parse_changelog`]): an entry starts at a column-0 `| <digit>` or
/// `- ` line, unless a table row is still open (no closing `|`); every other non-blank line continues it.
pub fn oracle_entries(body: &str) -> Vec<String> {
    let _ = body;
    vec![]
}

/// Whitespace- and escape-normalized tokens: `<br>` is a space, `\|` a `|`, and `|`, `,`, `:`, `(`, `)`, `-` separate.
pub fn tokens(s: &str) -> Vec<String> {
    s.split_whitespace().map(str::to_owned).collect()
}

/// Text preservation for one seam: each old entry equals exactly one fragment row (or, for a row the oracle sees
/// joined, consecutive rows), and every row is used exactly once.
pub fn verify_seam(seam: &str, old_body: &str, rows: &[String], f: &mut Findings) {
    let _ = (seam, old_body, rows, f);
}

/// `--verify <sha>` on a tree (migrated, or migrated in memory first).
pub fn verify(root: &Path, sha: &str) -> Result<Findings> {
    let _ = (root, sha);
    Ok(Findings::default())
}

/// Silences the stub phase's unused imports.
pub fn _stub_uses(c: &Catalogue, v: &View, fr: &Fragment) -> String {
    let _ = (
        c,
        v,
        fr,
        BadInput(vec![]),
        CannotVerify(String::new()),
        find_block("", ""),
    );
    format!(
        "{CHANGELOG_DIR}{}{}",
        fragment_path("", "", ""),
        render_block("", &[]).len()
    )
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
                .splitn(4, " | ")
                .nth(3)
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
