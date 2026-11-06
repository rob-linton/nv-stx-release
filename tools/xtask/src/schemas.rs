//! `cargo xtask check-schemas` (SEAM-01 §3.18, §3.21; INV-WS-20; CT-WS-27, CT-WS-39).

use crate::seams::{Catalogue, SeamDoc, load_docs};
use crate::util::{Findings, read, rel, walk};
use anyhow::Result;
use regex::Regex;
use std::collections::BTreeMap;
use std::path::Path;

/// Owning seam and version declared by one schema file, if any.
pub fn header(path: &str, text: &str) -> Option<(String, String)> {
    if path.ends_with(".json") {
        let v: serde_json::Value = serde_json::from_str(text).ok()?;
        let s = v.get("x-nv-stx-seam")?.as_str()?.to_owned();
        let ver = v.get("x-nv-stx-seam-version")?.as_str()?.to_owned();
        return Some((s, ver));
    }
    let head: String = text.lines().take(15).collect::<Vec<_>>().join("\n");
    if path.ends_with(".toml") {
        // TOML key form (SEAM-20 §3.4 fragments): top-level `x-nv-stx-seam = "SEAM-NN"` keys.
        let seam = Regex::new(r#"(?m)^x-nv-stx-seam\s*=\s*"(SEAM-\d{2})"\s*$"#).ok()?;
        let ver = Regex::new(r#"(?m)^x-nv-stx-seam-version\s*=\s*"([0-9][0-9.]*)"\s*$"#).ok()?;
        if let (Some(s), Some(v)) = (seam.captures(&head), ver.captures(&head)) {
            return Some((s[1].to_owned(), v[1].to_owned()));
        }
    }
    // Header comment forms (§3.18 "header comment otherwise"): `#`, `//`, `<!--`, `*`, `--`, and CDDL's `;`.
    let seam = Regex::new(r"(?m)^\s*(#|//|<!--|\*|--|;)?\s*x-nv-stx-seam:\s*(SEAM-\d{2})").ok()?;
    let ver = Regex::new(r"(?m)^\s*(#|//|<!--|\*|--|;)?\s*x-nv-stx-seam-version:\s*([0-9][0-9.]*)")
        .ok()?;
    Some((
        seam.captures(&head)?[2].to_owned(),
        ver.captures(&head)?[2].to_owned(),
    ))
}

/// Whether a path under `schemas/` follows one of the three §3.18 naming cases (or sits in a fixtures directory).
pub fn naming_ok(path: &str) -> Result<(), String> {
    let p = path.strip_prefix("schemas/").ok_or("not under schemas/")?;
    let parts: Vec<&str> = p.split('/').collect();
    let file = parts.last().copied().unwrap_or_default();
    if parts.len() < 2 {
        return Err("files sit in an area directory (schemas/<area>/...)".into());
    }
    if let Some(i) = parts.iter().position(|x| *x == "fixtures") {
        if i == 0 {
            return Err(
                "fixtures/ must sit under an area (schemas/<area>/fixtures/ or beside its schemas)"
                    .into(),
            );
        }
        return Ok(()); // <case>.<ext> and <case>.expect.json
    }
    // (c) unversioned append-only registries
    if (parts[0] == "workspace" && file.ends_with(".toml"))
        || (parts[0] == "rpc"
            && ["features.toml", "frame-types.toml", "peer-features.toml"].contains(&file))
    {
        return Ok(());
    }
    // the release instance of `coverage-manifest.v1.schema.json`, at the path SEAM-17 §3.26 and coverage-check name
    if p == "openapi/coverage-manifest.json" {
        return Ok(());
    }
    // (b) protobuf/CDDL packages versioned by directory
    if parts[0] == "rpc"
        && (file.ends_with(".proto") || file.ends_with(".cddl"))
        && parts[..parts.len() - 1]
            .iter()
            .any(|d| Regex::new(r"^v\d+$").is_ok_and(|r| r.is_match(d)))
    {
        return Ok(());
    }
    // (a) <name>.v<major>.<ext>
    if Regex::new(r"^[a-z0-9][a-z0-9_.-]*\.v\d+\.[a-z0-9.]+$").is_ok_and(|r| r.is_match(file)) {
        return Ok(());
    }
    Err(format!("`{file}` follows none of the §3.18 naming cases"))
}

/// `schemas/` paths named in a seam document's header "Machine-readable schemas" row.
pub fn header_paths(doc_text: &str) -> Vec<String> {
    let Some(line) = doc_text
        .lines()
        .find(|l| l.starts_with("| Machine-readable schemas |"))
    else {
        return vec![];
    };
    let Ok(re) = Regex::new(r"`(schemas/[^`]+)`") else {
        return vec![];
    };
    re.captures_iter(line).map(|c| c[1].to_owned()).collect()
}

pub(crate) fn expand_braces(p: &str) -> Vec<String> {
    match (p.find('{'), p.find('}')) {
        (Some(a), Some(b)) if a < b => p[a + 1..b]
            .split(',')
            .flat_map(|alt| expand_braces(&format!("{}{}{}", &p[..a], alt.trim(), &p[b + 1..])))
            .collect(),
        _ => vec![p.to_owned()],
    }
}

/// Checks every file under `schemas/` and every header-row path.
pub fn check(
    root: &Path,
    files: &[(String, String)],
    cat: &Catalogue,
    docs: &BTreeMap<String, (SeamDoc, String)>,
) -> Findings {
    let mut f = Findings::default();
    for (path, text) in files {
        if let Err(e) = naming_ok(path) {
            f.err(format!("INV-WS-20: {path}: {e}"));
        }
        if path.contains("/fixtures/") {
            continue;
        }
        match header(path, text) {
            None => f.err(format!(
                "INV-WS-20: {path} does not declare x-nv-stx-seam and x-nv-stx-seam-version"
            )),
            Some((seam, ver)) => match cat.get(&seam) {
                None => f.err(format!(
                    "INV-WS-20: {path}: {seam} is not in seam-catalogue.toml"
                )),
                Some(e) if e.version != ver => f.err(format!(
                    "INV-WS-20: {path}: x-nv-stx-seam-version {ver} != {seam} catalogue version {}",
                    e.version
                )),
                Some(_) => {}
            },
        }
        if path.starts_with("schemas/formats/") {
            let dir = path.rsplit_once('/').map_or("", |(d, _)| d);
            let has = files.iter().any(|(p, _)| {
                p.starts_with(&format!("{dir}/fixtures/"))
                    || p.starts_with("schemas/formats/fixtures/")
            });
            if !has {
                f.err(format!(
                    "INV-WS-20: binary format {path} has no golden fixtures"
                ));
            }
        }
    }
    for (seam, (doc, text)) in docs {
        let major = doc
            .version
            .split('.')
            .next()
            .and_then(|m| m.parse::<u32>().ok())
            .unwrap_or(0);
        for p in header_paths(text) {
            if p.contains('<') || p.contains('*') {
                continue;
            }
            for q in expand_braces(&p) {
                if !root.join(&q).exists() {
                    let msg =
                        format!("CT-WS-39: {seam} header row names {q}, which does not exist");
                    if major >= 1 { f.err(msg) } else { f.warn(msg) }
                }
            }
        }
    }
    f
}

/// Entry point.
pub fn run(root: &Path, verbose: bool) -> Result<bool> {
    let cat = Catalogue::load(root)?;
    let parsed = load_docs(root, &cat);
    let docs: BTreeMap<String, (SeamDoc, String)> = parsed
        .into_iter()
        .filter_map(|(k, d)| Some((k.clone(), (d, read(&root.join(&cat.get(&k)?.doc)).ok()?))))
        .collect();
    let files: Vec<(String, String)> = walk(&root.join("schemas"))
        .into_iter()
        .map(|p| {
            (
                rel(root, &p),
                std::fs::read_to_string(&p).unwrap_or_default(),
            )
        })
        .collect();
    let mut f = check(root, &files, &cat, &docs);
    let missing = f.warnings.len();
    if !verbose {
        f.warnings.clear();
    }
    let ok = f.report("check-schemas");
    if !verbose && missing > 0 {
        #[allow(clippy::print_stdout)]
        {
            println!(
                "  ({missing} header-row schema paths of 0.x seam documents not created yet; --verbose lists them)"
            );
        }
    }
    Ok(ok)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cat() -> Catalogue {
        Catalogue::parse("[[seam]]\nid=\"SEAM-01\"\nslug=\"w\"\ncode=\"WS\"\nversion=\"0.1\"\ndoc=\"d\"\nskill=\"s\"\n").unwrap()
    }
    fn json(seam: &str, ver: &str) -> String {
        format!("{{\"x-nv-stx-seam\":\"{seam}\",\"x-nv-stx-seam-version\":\"{ver}\"}}")
    }

    #[test]
    fn ct_ws_27_header_required() {
        let files = vec![(
            "schemas/workspace/build-record.v1.schema.json".to_owned(),
            "{}".to_owned(),
        )];
        assert!(check(Path::new("/x"), &files, &cat(), &BTreeMap::new()).has("does not declare"));
        let files = vec![(
            "schemas/workspace/build-record.v1.schema.json".to_owned(),
            json("SEAM-01", "0.1"),
        )];
        assert!(check(Path::new("/x"), &files, &cat(), &BTreeMap::new()).ok());
    }

    #[test]
    fn ct_ws_39_version_and_header_rows() {
        let bad = vec![(
            "schemas/workspace/a.v1.schema.json".to_owned(),
            json("SEAM-01", "0.2"),
        )];
        assert!(
            check(Path::new("/x"), &bad, &cat(), &BTreeMap::new())
                .has("!= SEAM-01 catalogue version 0.1")
        );
        let unknown = vec![(
            "schemas/workspace/a.v1.schema.json".to_owned(),
            json("SEAM-99", "0.1"),
        )];
        assert!(check(Path::new("/x"), &unknown, &cat(), &BTreeMap::new()).has("SEAM-99"));
        let row = "| Machine-readable schemas | `schemas/workspace/missing.v1.schema.json` |";
        let mk = |v: &str| {
            let d = SeamDoc {
                version: v.into(),
                ..SeamDoc::default()
            };
            [("SEAM-01".to_owned(), (d, row.to_owned()))]
                .into_iter()
                .collect::<BTreeMap<_, _>>()
        };
        let f = check(Path::new("/nonexistent"), &[], &cat(), &mk("1.0"));
        assert!(
            f.has("missing.v1.schema.json"),
            "1.0 document: missing path fails"
        );
        let f = check(Path::new("/nonexistent"), &[], &cat(), &mk("0.1"));
        assert!(
            f.ok() && f.warnings.len() == 1,
            "0.x document: warning only"
        );
    }

    #[test]
    fn naming_cases() {
        assert!(naming_ok("schemas/workspace/layers.toml").is_ok());
        assert!(naming_ok("schemas/rpc/kms/v1/admin.proto").is_ok());
        assert!(naming_ok("schemas/rpc/v1/exec.proto").is_ok());
        assert!(naming_ok("schemas/evidence/verification-manifest.v1.schema.json").is_ok());
        assert!(naming_ok("schemas/evidence/fixtures/x.json").is_ok());
        assert!(naming_ok("schemas/evidence/manifest.schema.json").is_err());
        assert!(naming_ok("schemas/fixtures/x.json").is_err());
        assert!(naming_ok("schemas/x.v1.json").is_err());
        assert!(naming_ok("schemas/openapi/coverage-manifest.json").is_ok());
        assert!(naming_ok("schemas/openapi/other-manifest.json").is_err());
        assert!(naming_ok("schemas/records/coverage-manifest.json").is_err());
    }

    #[test]
    fn toml_header_parse_and_braces() {
        assert_eq!(
            header(
                "schemas/workspace/layers.toml",
                "# x-nv-stx-seam: SEAM-01\n# x-nv-stx-seam-version: 0.2\n"
            ),
            Some(("SEAM-01".into(), "0.2".into()))
        );
        // TOML key form (SEAM-20 §3.4 fragments) is accepted for .toml files ...
        assert_eq!(
            header(
                "schemas/errors/err.v1.toml",
                "x-nv-stx-seam = \"SEAM-20\"\nx-nv-stx-seam-version = \"0.2\"\n\ndomain = 0x14\n"
            ),
            Some(("SEAM-20".into(), "0.2".into()))
        );
        // ... but needs both keys, and is not read from non-TOML files.
        assert_eq!(
            header(
                "schemas/errors/err.v1.toml",
                "x-nv-stx-seam = \"SEAM-20\"\ndomain = 0x14\n"
            ),
            None
        );
        assert_eq!(
            header(
                "schemas/errors/x.v1.yaml",
                "x-nv-stx-seam = \"SEAM-20\"\nx-nv-stx-seam-version = \"0.2\"\n"
            ),
            None
        );
        assert_eq!(
            header("schemas/errors/err.v1.toml", "domain = 0x14\n"),
            None
        );
        // CDDL comments start with `;` (RFC 8610 §3.1): the header is read from them ...
        assert_eq!(
            header(
                "schemas/records/dep/host-journal-dep.v1.cddl",
                "; x-nv-stx-seam: SEAM-19\n; x-nv-stx-seam-version: 0.23\n\nrecord = {}\n"
            ),
            Some(("SEAM-19".into(), "0.23".into()))
        );
        // ... and a CDDL file without them still declares nothing.
        assert_eq!(
            header(
                "schemas/records/dep/host-journal-dep.v1.cddl",
                "; SEAM-19 host journal\nrecord = {}\n"
            ),
            None
        );
        assert_eq!(
            expand_braces("schemas/x/{a,b}.v1.json"),
            vec!["schemas/x/a.v1.json", "schemas/x/b.v1.json"]
        );
    }
}
