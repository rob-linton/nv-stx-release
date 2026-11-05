//! The identifier half of `cargo xtask check-secrets` (SEAM-01 §3.21, INV-WS-58, 0.22). No committed evidence file
//! may name a cloud resource identifier from `nv-stx-testkit::secrets::IDENTIFIER_PATTERNS` (today the EC2 instance
//! ID); records name machines by role. The evidence files that did before 0.22 are grandfathered by exact digest in
//! `schemas/workspace/identifier-exemptions.toml`, and that list is bounded by [`INITIAL_IDENTIFIER_EXEMPTIONS`]
//! baked in here, so it can only shrink without a reviewed change to this file. Reports path, line and pattern name,
//! never the match.

use crate::util::{Findings, read, run_capture, sha256_hex};
use anyhow::{Context, Result, bail};
use nv_stx_build::pipeline::{TRACKED_FILES_HEADER, TRACKED_FILES_MANIFEST};
use nv_stx_testkit::secrets::{identifier_compiled, scan_with};
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::process::Command;

/// The grandfather list, relative to the repository root.
pub const EXEMPTIONS_PATH: &str = "schemas/workspace/identifier-exemptions.toml";

/// What the scan covers by default: committed records and manifests (XO ruling, 3 November 2026).
pub const DEFAULT_SCOPE: &str = "evidence";

/// The ceiling of the grandfather list: (path, sha256) of every evidence file that named an identifier when SEAM-01
/// 0.22 landed, generated from main after #414. A toml entry must equal one of these rows. Rows are only ever
/// deleted: adding one, or changing a digest, grows the list and needs the SEAM-01 owner's review (§13).
pub const INITIAL_IDENTIFIER_EXEMPTIONS: &[(&str, &str)] = &[
    (
        "evidence/builds/builder-bootstrap/README.md",
        "28525c0e9834c8daaecc10193c56c8740578592dfee1bd30527c9856757f236d",
    ),
    (
        "evidence/builds/builder-bootstrap/start-stop.txt",
        "81ab9359b898924704d370cc224b052394d3c41850148f61c9b64785c53ef157",
    ),
    (
        "evidence/builds/d35/x86-on-aarch64-builder-dist.txt",
        "a464b74c78997ea879ab571318e15a7f6f1a20531eea431f0c2ebf45d35e57e2",
    ),
    (
        "evidence/builds/d35/x86-std-first-use.txt",
        "8983568500c2b29bdf11d3e264aba058ed654427bb0a1e99f29e96621741c3c0",
    ),
    (
        "evidence/builds/wp-d1-05/README.md",
        "25b40f23584164ee53f01840123b7eb7b917e2e40984f235416303fb45de1efe",
    ),
    (
        "evidence/builds/wp-d1-05/builder-start-stop.txt",
        "3bae79ad31ca95db6e464e0af5a82e355cabf918cac830f2d4da40249beaf6e7",
    ),
    (
        "evidence/builds/wp-m0-02/aarch64-ci/README.md",
        "113cf408f0d07b669af82012ea8d9c5725ed6e975fdf025bbaf22dad60abafd1",
    ),
    (
        "evidence/builds/wp-m0-02/builder-start-stop.txt",
        "e3df41990ba7736a2bd09c274cd041b8fcb381fda80e9d4a94cd58d50536ba86",
    ),
    (
        "evidence/builds/wp-m0-08-ct-ext-07/builder-start-stop.txt",
        "ff3cf232d39553c149957951c4ac9ba60b3c9acb65c05d0b9323cc1b415e8638",
    ),
    (
        "evidence/builds/wp-m0-09/README.md",
        "8e12fcbcb9720c48379fffe50347c93d6469d627a89f7520343a944eb5086130",
    ),
    (
        "evidence/builds/wp-m0-10-d35-generic-host/host-facts.txt",
        "112005b6569156c06a0ba034cfda56eef2ff01cf41e4b2a810a9f0ca20933d2e",
    ),
    (
        "evidence/builds/wp-m0-10-d35-generic-host/start-stop.txt",
        "2c6a80cb1d630376facb8e0870efed56d5d736fefd809d5f0719aa89ce0cee6e",
    ),
    (
        "evidence/builds/wp-m0-10/builder-start-stop.txt",
        "21d6458457da6a78d53c88a1b19ffbf5d7a43f075f7932ecc42bc61a57485b91",
    ),
    (
        "evidence/builds/wp-m0-16/builder-start-stop.txt",
        "2c8ffb7dcc85565a261a3bc55b51a9aa9938b98aa047bc1b38cb2a2c609da52a",
    ),
    (
        "evidence/runs/wp-m0-03-cg-qual-20261101/README.md",
        "8c074d8fe7a3f4250f22ce51b5074cc68dac42e7eb4ab47d94edd5e47879d5e8",
    ),
    (
        "evidence/runs/wp-m0-03-cg-qual-20261101/build-provenance.json.raw",
        "5c82c70e659fe8a6a7346b1ffd984dce4f0ea74f47fcc909601f94ce994b25ea",
    ),
    (
        "evidence/runs/wp-m0-03-cg-qual-20261101/builder-start-stop.txt",
        "0884dffbcf17bcc1c11529c3c5a3a5aa5e754fcef52a6905302bc92024ca07fa",
    ),
    (
        "evidence/runs/wp-m0-03-window-2-20261101/build-provenance.json.raw",
        "5c82c70e659fe8a6a7346b1ffd984dce4f0ea74f47fcc909601f94ce994b25ea",
    ),
    (
        "evidence/runs/wp-m0-03-window-3-20261101/build-provenance.json.raw",
        "0e1b039f7ab7548e3178d6775f07ad6e8fed0fecd86c27092a1e78b1765ca362",
    ),
    (
        "evidence/runs/wp-m0-03-window-3-20261101/builder-start-stop.txt",
        "5f652981f58983bd555bba600080444d4256329a129b2394028b8be07c6b23ee",
    ),
    (
        "evidence/runs/wp-m0-03-window-4-20261101/build-provenance.json.raw",
        "bad116d68cbbfdf3f0e677a1cf415d321e43058e59580908b8c87cfea27c9cbe",
    ),
    (
        "evidence/runs/wp-m0-03-window-4-20261101/builder-start-stop.txt",
        "39305f02794258cf80a7dd5b4268390cc3fafb51dcd6c3c3d88054c669ca42ee",
    ),
    (
        "evidence/runs/wp-m0-03-window-4-20261101/fit-build-provenance.json.raw",
        "8914502f094e5483b2585f7c57a83e8905956094b135092cb5afbc267ff47c9a",
    ),
    (
        "evidence/runs/wp-m0-03-window-4-20261101/version-build-provenance.json.raw",
        "d1ea3465117fbba58248f62321240cb7cc9914144a5217764044bda647b40e9d",
    ),
    (
        "evidence/runs/wp-m0-03-window-5-20261101/build-provenance.json.raw",
        "121045209ff0535834b96068cafe871c2eafa48272d10b7229c63e76e4f0d48d",
    ),
    (
        "evidence/runs/wp-m0-03-window-5-20261101/builder-start-stop.txt",
        "2c5c5ee216db00dd5a1619a0ea879e2c8ec135dd07d1a042328bf14f37864ebf",
    ),
    (
        "evidence/runs/wp-m0-03-window-5-20261101/fit-build-provenance.json.raw",
        "121045209ff0535834b96068cafe871c2eafa48272d10b7229c63e76e4f0d48d",
    ),
    (
        "evidence/runs/wp-m0-03-window-6-20261101/build-provenance.json.raw",
        "e430fef55c6b5db8bf36af8a49215c61c29550e2bcc0406ed37bcffc6794a40f",
    ),
    (
        "evidence/runs/wp-m0-03-window-6-20261101/builder-start-stop.txt",
        "76d2f7c42ff49e7cb6baa84e2affdb0833c62a51a2eb6628d238d35db075636e",
    ),
    (
        "evidence/runs/wp-m0-12-ct-pf-02-md-06-aarch64-20261101/builder-start-stop.txt",
        "37d8344e906b4ae1878e742f23721575490ed84efa3807036b9764f45e18eaa9",
    ),
    (
        "evidence/runs/wp-m0-20-g2a-aa2-20261102/aa2-meta.json.raw",
        "cd17ac6079179b64f58b259579bed78fdf8ca048f244bf582db3325edf8b5f0c",
    ),
    (
        "evidence/runs/wp-m0-20-g2a-arms-20261101/aa1-meta.json.raw",
        "a99fc8f65c6fb844234efae3dbf8dfaa5c704cd4cad912479d7cd29b1346595b",
    ),
    (
        "evidence/runs/wp-m0-20-g2a-arms-20261101/ab-driver.log",
        "c70377593745a5282fe877a38fe777fef94c2858585127d56b7205b1fc05b793",
    ),
    (
        "evidence/runs/wp-m0-20-g2a-arms-20261101/ab-meta.json.raw",
        "ad1a66fac88a37bdd9f1d7277f39d4f1b6e85d3f49a819e60d3127a74d691510",
    ),
    (
        "evidence/verification/2026/ops-remote-cargo.json",
        "5bd9be4867d35de75af3da00be9e5a097d7ebfebe49bb71fe027710f6770c72d",
    ),
    (
        "evidence/verification/2026/wp-m0-14-claim-class.json",
        "4f618ee03510a2ee4e02da3af1d6443c9d50e1ccaba94d91ab4bdbb85bac8677",
    ),
    (
        "evidence/verification/2026/wp-m0-14-inventory-report.json",
        "21c8bc0acaa82fe359bf2ed9d383064fbb00d0c593506f3f8183129fcc705c9a",
    ),
    (
        "evidence/verification/2026/wp-m0-14-p31-run-definition.json",
        "94befd55a2d436be45f71ee9f904aa6b378a6055c1b52ebd6965257b3dc39f98",
    ),
    (
        "evidence/verification/2026/wp-m0-14-publisher-prototype.json",
        "3f918595fcadfaed22321b3ee878f6fd07f193cea465a18f76d3d62d99ea3ff5",
    ),
    (
        "evidence/verification/2026/wp-m0-14-quic-stack-pin.json",
        "bd6e8e4d5232e694c8c1612ccd0543c70183caaaaf3655d45e3b1491041d23c1",
    ),
    (
        "evidence/verification/2026/wp-m0-14-telemetry-codecs.json",
        "1590c9f65d69bbe5eb18bc765c4a6b35ad237fa69091bc90b920c8599a087dcf",
    ),
];

/// One grandfathered file.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Entry {
    /// Repository-relative path.
    pub path: String,
    /// SHA-256 of the file's bytes when it was grandfathered.
    pub sha256: String,
    /// Number of (pattern, line) hits in those bytes.
    pub count: usize,
    /// Why the file names an identifier.
    pub reason: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ExemptionsFile {
    #[serde(default)]
    grandfathered: Vec<Entry>,
}

/// Parses the grandfather list; a malformed file is an error, never an empty list.
pub fn parse_exemptions(text: &str) -> Result<Vec<Entry>> {
    let f: ExemptionsFile =
        toml::from_str(text).with_context(|| format!("parsing {EXEMPTIONS_PATH}"))?;
    Ok(f.grandfathered)
}

/// Git's binary heuristic: a NUL byte in the first 8000 bytes.
fn is_binary(bytes: &[u8]) -> bool {
    bytes.iter().take(8000).any(|&b| b == 0)
}

/// True when `path` is `scope` or lies under it.
fn in_scope(path: &str, scope: &str) -> bool {
    let s = scope.trim_end_matches('/');
    s.is_empty() || s == "." || path == s || path.starts_with(&format!("{s}/"))
}

const FIX: &str = "name the machine by role (for example `x86-builder`) and instance type";

/// Checks `files` (repository-relative path, bytes) under `scope` against the grandfather list and the ceiling
/// `initial`; the ceiling is checked for every entry. A pattern list that does not compile, or is empty, is an
/// error, never a pass.
pub fn check(
    files: &[(String, Vec<u8>)],
    entries: &[Entry],
    initial: &[(&str, &str)],
    scope: &str,
) -> Result<Findings> {
    let res = identifier_compiled().context("compiling IDENTIFIER_PATTERNS")?;
    if res.is_empty() {
        bail!("IDENTIFIER_PATTERNS is empty: the identifier scan would pass everything");
    }
    let mut f = Findings::default();
    let mut by_path: BTreeMap<&str, &Entry> = BTreeMap::new();
    for e in entries {
        if by_path.insert(e.path.as_str(), e).is_some() {
            f.err(format!(
                "INV-WS-58: {EXEMPTIONS_PATH}: `{}` is listed twice",
                e.path
            ));
        }
        if !initial.iter().any(|(p, d)| *p == e.path && *d == e.sha256) {
            f.err(format!(
                "INV-WS-58: {EXEMPTIONS_PATH}: the entry for `{}` is not a row of xtask's baked \
                 INITIAL_IDENTIFIER_EXEMPTIONS (a new path or a changed sha256): the list only shrinks; {FIX} instead",
                e.path
            ));
        }
    }
    let mut seen = BTreeSet::new();
    for (path, bytes) in files {
        if !in_scope(path, scope) {
            continue;
        }
        seen.insert(path.as_str());
        if is_binary(bytes) {
            continue;
        }
        let hits = scan_with(&res, &String::from_utf8_lossy(bytes));
        let Some(e) = by_path.get(path.as_str()) else {
            for (name, line) in &hits {
                f.err(format!(
                    "INV-WS-58: {path}:{line}: identifier pattern `{name}`; {FIX}"
                ));
            }
            continue;
        };
        if sha256_hex(bytes) == e.sha256 {
            if hits.len() == e.count {
                f.warn(format!(
                    "INV-WS-58: {path}: grandfathered ({} matches)",
                    hits.len()
                ));
            } else {
                f.err(format!(
                    "INV-WS-58: {EXEMPTIONS_PATH}: `{path}` has {} matches, its entry says {}",
                    hits.len(),
                    e.count
                ));
            }
        } else if hits.is_empty() {
            f.err(format!(
                "INV-WS-58: {path} no longer names an identifier: delete its entry from {EXEMPTIONS_PATH}"
            ));
        } else {
            for (name, line) in &hits {
                f.err(format!(
                    "INV-WS-58: {path}:{line}: identifier pattern `{name}` in a grandfathered file that has changed \
                     since it was listed, so it must be clean; {FIX}, then delete its entry from {EXEMPTIONS_PATH}"
                ));
            }
        }
    }
    for e in entries {
        if in_scope(&e.path, scope) && !seen.contains(e.path.as_str()) {
            f.err(format!(
                "INV-WS-58: {} no longer exists: delete its entry from {EXEMPTIONS_PATH}",
                e.path
            ));
        }
    }
    Ok(f)
}

/// The tree's listing. A checkout (`.git` present, a directory or a worktree file) is listed with
/// `git ls-files -c -o --exclude-standard`, as remote-cargo syncs it; a failed `git` there is an error, never a fall
/// back to the manifest. A tree without `.git` (the off-card runner's `git archive`) is listed by its
/// [`TRACKED_FILES_MANIFEST`]: the committed paths of the archived revision. Without either, NO DATA. The compile
/// oracle's probe runner copies the tree from the same listing (SEAM-01 0.75 §5.4; /check-your-plan LOW-3).
pub(crate) fn listing(root: &Path) -> Result<(String, &'static str)> {
    if std::fs::symlink_metadata(root.join(".git")).is_ok() {
        let out = run_capture(Command::new("git").current_dir(root).args([
            "ls-files",
            "-z",
            "-c",
            "-o",
            "--exclude-standard",
        ]))
        .context("NO DATA: `git ls-files` failed, so the identifier scan cannot run")?;
        return Ok((out, "`git ls-files`"));
    }
    let path = root.join(TRACKED_FILES_MANIFEST);
    let bytes = match std::fs::read(&path) {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => bail!(
            "NO DATA: {} has no .git and no {TRACKED_FILES_MANIFEST} (the off-card runner's tracked-file manifest), \
             so the identifier scan cannot list the tree",
            root.display()
        ),
        Err(e) => {
            return Err(e).with_context(|| format!("NO DATA: reading {TRACKED_FILES_MANIFEST}"));
        }
    };
    let text = String::from_utf8(bytes)
        .map_err(|_| anyhow::anyhow!("NO DATA: {TRACKED_FILES_MANIFEST} is not UTF-8"))?;
    let Some(body) = text.strip_prefix(&format!("{TRACKED_FILES_HEADER}\0")) else {
        bail!("NO DATA: {TRACKED_FILES_MANIFEST} does not start with `{TRACKED_FILES_HEADER}`");
    };
    Ok((body.to_owned(), TRACKED_FILES_MANIFEST))
}

/// The files under `scope` of the tree's [`listing`], read from disk; files outside `scope` are never read. The whole
/// listing must contain `Cargo.toml` and the grandfather list, so a missing listing, a failed `git` or a malformed
/// manifest is an error (NO DATA), never an empty pass. A manifest path that is missing on disk is an error too: the
/// tree is not the archive the manifest describes.
pub fn tracked_files(root: &Path, scope: &str) -> Result<Vec<(String, Vec<u8>)>> {
    let (out, source) = listing(root)?;
    let manifest = source == TRACKED_FILES_MANIFEST;
    let paths: BTreeSet<&str> = out.split('\0').filter(|p| !p.is_empty()).collect();
    for needed in ["Cargo.toml", EXEMPTIONS_PATH] {
        if !paths.contains(needed) {
            bail!(
                "NO DATA: {source} in {} does not list {needed}; refusing an empty scan",
                root.display()
            );
        }
    }
    let mut files = Vec::new();
    for p in paths.into_iter().filter(|p| in_scope(p, scope)) {
        let full = root.join(p);
        // A path deleted from the work tree but still in the index, a submodule or a symlink is not file content.
        // SEAM-01 INV-WS-58: without git, a listed path that is absent means the tree is not the listed archive.
        match std::fs::symlink_metadata(&full) {
            Ok(m) if m.is_file() => {}
            Ok(_) => continue,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound && !manifest => continue,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => bail!(
                "NO DATA: {TRACKED_FILES_MANIFEST} lists {p}, which is not in the tree; refusing a partial scan"
            ),
            Err(e) => return Err(e).with_context(|| format!("reading {p}")),
        }
        files.push((
            p.to_owned(),
            std::fs::read(&full).with_context(|| format!("reading {p}"))?,
        ));
    }
    Ok(files)
}

/// Entry point: scans `scope` (default `evidence/`) against the committed list and the baked ceiling.
pub fn run(root: &Path, scope: Option<&str>) -> Result<bool> {
    let scope = scope.unwrap_or(DEFAULT_SCOPE);
    let files = tracked_files(root, scope)?;
    let entries = parse_exemptions(&read(&root.join(EXEMPTIONS_PATH))?)?;
    let f = check(&files, &entries, INITIAL_IDENTIFIER_EXEMPTIONS, scope)?;
    Ok(f.report("check-secrets (identifiers)"))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A 17-hex instance ID, built from parts so this source file never holds a whole one.
    fn id(n: u8) -> String {
        format!("i-{}{:x}", "0123456789abcdef", n % 16)
    }

    fn file(path: &str, text: &str) -> (String, Vec<u8>) {
        (path.to_owned(), text.as_bytes().to_vec())
    }

    fn entry(path: &str, text: &str, count: usize) -> Entry {
        Entry {
            path: path.to_owned(),
            sha256: sha256_hex(text.as_bytes()),
            count,
            reason: "test".into(),
        }
    }

    const OLD: &str = "evidence/runs/old/host.json.raw";
    const NEW: &str = "evidence/runs/new/host.json.raw";

    fn old_text() -> String {
        format!(
            "{{\n\"host\": \"{}\",\n\"peer\": \"{}\"\n}}\n",
            id(0),
            id(1)
        )
    }

    /// (path, bytes) of each file in a test tree.
    type Files = Vec<(String, Vec<u8>)>;
    /// (path, sha256) rows of a test ceiling.
    type CeilingRows = Vec<(String, String)>;

    /// A grandfathered run record, a clean one, and a tool outside the scope that starts a builder by ID; the
    /// ceiling holds exactly the grandfathered record.
    fn fixture() -> (Files, Vec<Entry>, CeilingRows) {
        let files = vec![
            file("Cargo.toml", "[workspace]\n"),
            file(OLD, &old_text()),
            file(
                "evidence/runs/new/README.md",
                "Ran on the x86-builder (c7i.16xlarge).\n",
            ),
            file(
                "tools/build-train/remote_cargo.py",
                &format!("BUILDER = {{\"instance_id\": \"{}\"}}\n", id(2)),
            ),
        ];
        let entries = vec![entry(OLD, &old_text(), 2)];
        let ceiling = entries
            .iter()
            .map(|e| (e.path.clone(), e.sha256.clone()))
            .collect();
        (files, entries, ceiling)
    }

    fn checked_in(
        files: &[(String, Vec<u8>)],
        entries: &[Entry],
        ceiling: &[(String, String)],
        scope: &str,
    ) -> Findings {
        let initial: Vec<(&str, &str)> = ceiling
            .iter()
            .map(|(p, d)| (p.as_str(), d.as_str()))
            .collect();
        check(files, entries, &initial, scope).unwrap()
    }

    fn checked(
        files: &[(String, Vec<u8>)],
        entries: &[Entry],
        ceiling: &[(String, String)],
    ) -> Findings {
        checked_in(files, entries, ceiling, DEFAULT_SCOPE)
    }

    fn replace(files: &mut [(String, Vec<u8>)], path: &str, text: &str) {
        files.iter_mut().find(|(p, _)| p == path).unwrap().1 = text.as_bytes().to_vec();
    }

    #[test]
    fn ct_ws_57_grandfathered_files_pass_role_labels_are_clean_and_tools_are_out_of_scope() {
        let (files, entries, ceiling) = fixture();
        let f = checked(&files, &entries, &ceiling);
        assert!(f.ok(), "PRESERVE: {:?}", f.errors);
        assert!(
            f.warnings
                .iter()
                .any(|w| w.contains(OLD) && w.contains("grandfathered (2 matches)"))
        );
        assert!(
            f.errors
                .iter()
                .chain(&f.warnings)
                .all(|m| !m.contains("i-0123")),
            "never the match"
        );
        // The tool is outside the default scope; the same scan with the whole tree in scope finds it.
        assert!(
            checked_in(&files, &entries, &ceiling, ".")
                .has("tools/build-train/remote_cargo.py:1: identifier pattern")
        );
    }

    #[test]
    fn ct_ws_57_a_new_or_unlisted_evidence_file_with_an_id_fails() {
        let (mut files, entries, ceiling) = fixture();
        files.push(file(NEW, &format!("{{\"host\": \"{}\"}}\n", id(3))));
        files.push(file(
            "evidence/verification/2026/x.json",
            &format!("{{\n\"run_id\": \"builder `{}`\"\n}}\n", id(4)),
        ));
        let f = checked(&files, &entries, &ceiling);
        assert!(
            f.has(&format!("{NEW}:1: identifier pattern `ec2-instance-id`")),
            "{:?}",
            f.errors
        );
        assert!(
            f.has("evidence/verification/2026/x.json:2: identifier pattern `ec2-instance-id`"),
            "{:?}",
            f.errors
        );
        assert_eq!(f.errors.len(), 2, "{:?}", f.errors);
    }

    #[test]
    fn ct_ws_57_an_edited_grandfathered_file_must_be_clean_and_then_its_entry_goes() {
        let (mut files, entries, ceiling) = fixture();
        // DENY: edited, the ID still in it.
        replace(&mut files, OLD, &format!("{}note\n", old_text()));
        let f = checked(&files, &entries, &ceiling);
        assert!(
            f.has(&format!("{OLD}:2: identifier pattern")) && f.has("must be clean"),
            "{:?}",
            f.errors
        );
        // STALE: scrubbed, still listed.
        replace(&mut files, OLD, "{\n\"host\": \"x86-builder\"\n}\n");
        let f = checked(&files, &entries, &ceiling);
        assert!(
            f.has(&format!(
                "{OLD} no longer names an identifier: delete its entry"
            )),
            "{:?}",
            f.errors
        );
        assert_eq!(f.errors.len(), 1);
        // PRESERVE: scrubbed and the entry deleted (the ceiling keeps its row; deleting needs no xtask change).
        assert!(checked(&files, &[], &ceiling).ok());
        // STALE: the listed file deleted.
        let gone: Vec<_> = files.iter().filter(|(p, _)| p != OLD).cloned().collect();
        assert!(checked(&gone, &entries, &ceiling).has(&format!("{OLD} no longer exists")));
    }

    #[test]
    fn ct_ws_57_the_list_cannot_grow_past_the_baked_ceiling() {
        let (mut files, mut entries, ceiling) = fixture();
        // DENY: a new file added to the toml only.
        let text = format!("{{\"host\": \"{}\"}}\n", id(5));
        files.push(file(NEW, &text));
        entries.push(entry(NEW, &text, 1));
        let f = checked(&files, &entries, &ceiling);
        assert!(
            f.has(&format!(
                "the entry for `{NEW}` is not a row of xtask's baked"
            )),
            "{:?}",
            f.errors
        );
        // DENY: an edited grandfathered file re-listed under its new digest.
        let (mut files, mut entries, ceiling) = fixture();
        let edited = format!("{}more {}\n", old_text(), id(6));
        replace(&mut files, OLD, &edited);
        entries[0] = entry(OLD, &edited, 3);
        let f = checked(&files, &entries, &ceiling);
        assert!(
            f.has(&format!("the entry for `{OLD}` is not a row")),
            "{:?}",
            f.errors
        );
        // DENY: a duplicate entry and a wrong count.
        let (files, mut entries, ceiling) = fixture();
        entries[0].count = 1;
        entries.push(entries[0].clone());
        let f = checked(&files, &entries, &ceiling);
        assert!(f.has(&format!("`{OLD}` is listed twice")), "{:?}", f.errors);
        assert!(
            f.has(&format!("`{OLD}` has 2 matches, its entry says 1")),
            "{:?}",
            f.errors
        );
    }

    #[test]
    fn ct_ws_57_binary_content_near_misses_and_a_path_argument() {
        let (mut files, entries, ceiling) = fixture();
        files.push(file("evidence/x.bin", &format!("\0{}", id(8))));
        files.push(file(
            "evidence/runs/new/near.txt",
            "ami-0123456789abcdef0 eni-0123456789abcdef0 multi-0123abcd api-deadbeef i-1234567\n",
        ));
        assert!(
            checked(&files, &entries, &ceiling).ok(),
            "binary content and near-misses are not matches"
        );
        // `check-secrets evidence/runs/new` scans that subtree and skips the stale check of entries outside it,
        // while the ceiling is still checked for every entry.
        files.push(file(NEW, &format!("{}\n", id(9))));
        let f = checked_in(&files, &entries, &ceiling, "evidence/runs/new/");
        assert!(
            f.has(&format!("{NEW}:1: identifier pattern")),
            "{:?}",
            f.errors
        );
        assert_eq!(f.errors.len(), 1, "{:?}", f.errors);
        let mut grown = entries.clone();
        grown.push(entry("evidence/runs/other/y.txt", "x", 0));
        assert!(
            checked_in(&files, &grown, &ceiling, "evidence/runs/new")
                .has("is not a row of xtask's baked")
        );
    }

    #[test]
    fn ct_ws_57_no_git_listing_is_no_data_not_a_pass() {
        let d = std::env::temp_dir().join(format!("nvstx-iid-nogit-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(d.join("Cargo.toml"), "[workspace]\n").unwrap();
        // No .git and no tracked-file manifest: nothing lists the tree, so the scan refuses.
        let r = tracked_files(&d, DEFAULT_SCOPE);
        std::fs::remove_dir_all(&d).ok();
        let e = r.expect_err("an unlisted tree must be NO DATA");
        assert!(
            format!("{e:#}").contains(TRACKED_FILES_MANIFEST),
            "the error names the missing manifest: {e:#}"
        );
    }

    /// A temp tree without `.git`, laid out like the off-card runner's `git archive`: `Cargo.toml`, the exemption
    /// list, a clean and a dirty evidence file and an out-of-scope tool that names an ID.
    fn archive_tree(tag: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("nvstx-iid-{tag}-{}", std::process::id()));
        std::fs::remove_dir_all(&d).ok();
        for dir in ["schemas/workspace", "evidence/runs", "tools"] {
            std::fs::create_dir_all(d.join(dir)).unwrap();
        }
        std::fs::write(d.join("Cargo.toml"), "[workspace]\n").unwrap();
        std::fs::write(d.join(EXEMPTIONS_PATH), "").unwrap();
        std::fs::write(d.join("evidence/runs/a.md"), "x86-builder\n").unwrap();
        std::fs::write(d.join("evidence/runs/b.md"), format!("on {}\n", id(1))).unwrap();
        std::fs::write(d.join("tools/t.py"), format!("START = \"{}\"\n", id(2))).unwrap();
        d
    }

    const ARCHIVE_PATHS: &[&str] = &[
        "Cargo.toml",
        EXEMPTIONS_PATH,
        "evidence/runs/a.md",
        "evidence/runs/b.md",
        "tools/t.py",
    ];

    fn write_manifest(d: &Path, header: &str, paths: &[&str]) {
        let mut m = format!("{header}\0");
        for p in paths {
            m.push_str(p);
            m.push('\0');
        }
        std::fs::write(d.join(TRACKED_FILES_MANIFEST), m).unwrap();
    }

    /// CT-WS-57 PRESERVE (SEAM-01 0.36): without `.git` the runner's manifest lists the tree, and the scan reads and
    /// judges the listed evidence files, so a dirty one still fails.
    #[test]
    fn ct_ws_57_without_git_the_archive_manifest_lists_the_tree() {
        let d = archive_tree("manifest");
        write_manifest(&d, TRACKED_FILES_HEADER, ARCHIVE_PATHS);
        let files = tracked_files(&d, DEFAULT_SCOPE);
        let out_of_scope = tracked_files(&d, "tools");
        std::fs::remove_dir_all(&d).ok();
        let files = files.expect("the manifest lists the archive tree");
        let names: Vec<&str> = files.iter().map(|(p, _)| p.as_str()).collect();
        assert_eq!(names, ["evidence/runs/a.md", "evidence/runs/b.md"]);
        assert_eq!(files[1].1, format!("on {}\n", id(1)).into_bytes());
        let f = check(&files, &[], INITIAL_IDENTIFIER_EXEMPTIONS, DEFAULT_SCOPE).unwrap();
        assert!(
            !f.ok() && f.has("evidence/runs/b.md"),
            "the listed dirty file fails: {:?}",
            f.errors
        );
        assert_eq!(f.errors.len(), 1, "a.md is clean: {:?}", f.errors);
        let tools = out_of_scope.unwrap();
        assert_eq!(tools.len(), 1, "a path argument scans its own scope");
    }

    /// CT-WS-57 DENY (SEAM-01 0.36): a manifest that cannot be trusted to describe the tree is NO DATA, and a `.git`
    /// that git cannot read never falls back to a manifest.
    #[test]
    fn ct_ws_57_a_bad_manifest_or_a_broken_git_is_no_data() {
        let cases: &[(&str, &str, &[&str], &str)] = &[
            (
                "header",
                "nv-stx-tracked-files/0",
                ARCHIVE_PATHS,
                "does not start with",
            ),
            (
                "empty",
                TRACKED_FILES_HEADER,
                &[],
                "does not list Cargo.toml",
            ),
            (
                "floor",
                TRACKED_FILES_HEADER,
                &["Cargo.toml", "evidence/runs/a.md", "evidence/runs/b.md"],
                "does not list schemas/workspace/identifier-exemptions.toml",
            ),
            (
                "missing",
                TRACKED_FILES_HEADER,
                &[
                    "Cargo.toml",
                    EXEMPTIONS_PATH,
                    "evidence/runs/a.md",
                    "evidence/runs/b.md",
                    "evidence/runs/gone.md",
                ],
                "lists evidence/runs/gone.md, which is not in the tree",
            ),
        ];
        for (tag, header, paths, want) in cases {
            let d = archive_tree(tag);
            write_manifest(&d, header, paths);
            let r = tracked_files(&d, DEFAULT_SCOPE);
            std::fs::remove_dir_all(&d).ok();
            let e = r.expect_err(tag);
            assert!(format!("{e:#}").contains(want), "{tag}: {e:#}");
        }
        // A .git that is not a repository, beside a valid manifest: git fails and nothing falls back.
        let d = archive_tree("badgit");
        write_manifest(&d, TRACKED_FILES_HEADER, ARCHIVE_PATHS);
        std::fs::write(d.join(".git"), "gitdir: /nonexistent/nv-stx-ct-ws-57\n").unwrap();
        let r = tracked_files(&d, DEFAULT_SCOPE);
        std::fs::remove_dir_all(&d).ok();
        let e = r.expect_err("a broken .git is NO DATA");
        assert!(format!("{e:#}").contains("`git ls-files` failed"), "{e:#}");
        // Not UTF-8
        let d = archive_tree("utf8");
        std::fs::write(d.join(TRACKED_FILES_MANIFEST), [0xff, 0xfe, 0]).unwrap();
        let r = tracked_files(&d, DEFAULT_SCOPE);
        std::fs::remove_dir_all(&d).ok();
        assert!(format!("{:#}", r.expect_err("utf8")).contains("not UTF-8"));
    }

    #[test]
    fn ct_ws_57_the_committed_list_is_inside_the_ceiling_and_the_tree_passes() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let entries = parse_exemptions(&read(&root.join(EXEMPTIONS_PATH)).unwrap()).unwrap();
        assert!(
            !entries.is_empty(),
            "the pre-0.22 evidence files are listed"
        );
        for e in &entries {
            assert!(
                in_scope(&e.path, DEFAULT_SCOPE),
                "{} is outside evidence/",
                e.path
            );
            assert!(
                INITIAL_IDENTIFIER_EXEMPTIONS
                    .iter()
                    .any(|(p, d)| *p == e.path && *d == e.sha256),
                "{} is outside the ceiling",
                e.path
            );
        }
        let files =
            tracked_files(&root, DEFAULT_SCOPE).expect(
                "HARNESS: the repository listing (`git ls-files`, or the runner's tracked-file manifest)",
            );
        // Only the scope is read: nothing outside evidence/ is returned.
        assert!(!files.is_empty() && files.iter().all(|(p, _)| in_scope(p, DEFAULT_SCOPE)));
        let f = check(
            &files,
            &entries,
            INITIAL_IDENTIFIER_EXEMPTIONS,
            DEFAULT_SCOPE,
        )
        .unwrap();
        assert!(f.ok(), "the real tree: {:?}", f.errors);
        assert_eq!(
            f.warnings.len(),
            entries.len(),
            "each listed file is reported as grandfathered"
        );
    }
}
