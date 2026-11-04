//! Generator `dm-registry` (SEAM-02 §3.2; CT-DM-26 xtask half): `schemas/records/dm/id-kinds.v1.json` →
//! `crates/nv-stx-types/src/generated/id_kinds.rs`.
//!
//! The JSON is validated before anything is rendered: every code is non-zero, unique and inside exactly one block of
//! its allocating seam; every prefix is two lowercase letters and unique; every Rust name is an identifier ending in
//! `Id` and unique; a retired kind keeps its code, prefix and name and emits no Rust type (SEAM-02 INV-DM-40). A
//! violation fails `cargo xtask codegen` and `--check`.

use crate::codegen::header_for;
use crate::util::{read, sha256_hex};
use anyhow::{Result, bail};
use serde::Deserialize;
use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::path::Path;

/// Generator name in the header.
pub const NAME: &str = "dm-registry";
/// Generator version in the header.
pub const VERSION: &str = "1";
/// Output directory.
pub const OUT_DIR: &str = "crates/nv-stx-types/src/generated";
/// Source schema.
pub const SOURCE: &str = "schemas/records/dm/id-kinds.v1.json";

/// The registry document.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Registry {
    #[serde(rename = "x-nv-stx-seam")]
    seam: String,
    #[serde(rename = "x-nv-stx-seam-version")]
    seam_version: String,
    description: String,
    /// Code blocks, one per allocating seam.
    pub blocks: Vec<Block>,
    /// Every kind, retired ones included.
    pub kinds: Vec<Kind>,
}

/// A code block of one allocating seam.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Block {
    /// First code (hex string).
    pub from: String,
    /// Last code (hex string), inclusive.
    pub to: String,
    /// Allocating seam number.
    pub owner_seam: u8,
    /// Free text.
    pub note: String,
}

/// One ID kind.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Kind {
    /// Code (hex string, `0x` and four hex digits).
    pub code: String,
    /// Text prefix.
    pub prefix: String,
    /// Rust type name.
    pub name: String,
    /// `active` or `retired`.
    pub state: String,
    /// Semantics owner(s), as SEAM-02 §3.2's last column.
    pub semantics: String,
}

fn hex(s: &str) -> Option<u16> {
    let h = s.strip_prefix("0x")?;
    (h.len() == 4 && h.bytes().all(|b| b.is_ascii_hexdigit()))
        .then(|| u16::from_str_radix(h, 16).ok())
        .flatten()
}

/// Every rule violation in `r`, each prefixed `CT-DM-26:`; empty when the registry is valid.
pub fn validate(r: &Registry) -> Vec<String> {
    let mut e = vec![];
    if r.seam != "SEAM-02" {
        e.push(format!(
            "CT-DM-26: {SOURCE}: x-nv-stx-seam is {}, not SEAM-02",
            r.seam
        ));
    }
    let mut blocks = vec![];
    for b in &r.blocks {
        match (hex(&b.from), hex(&b.to)) {
            (Some(f), Some(t)) if f != 0 && f <= t => blocks.push((f, t, b.owner_seam)),
            _ => e.push(format!(
                "CT-DM-26: block {}-{} is malformed or empty",
                b.from, b.to
            )),
        }
    }
    for (i, a) in blocks.iter().enumerate() {
        for b in &blocks[i + 1..] {
            if a.0 <= b.1 && b.0 <= a.1 {
                e.push(format!(
                    "CT-DM-26: blocks {:#06x}-{:#06x} and {:#06x}-{:#06x} overlap",
                    a.0, a.1, b.0, b.1
                ));
            }
        }
    }
    let (mut codes, mut prefixes, mut names) = (BTreeSet::new(), BTreeSet::new(), BTreeSet::new());
    for k in &r.kinds {
        let Some(code) = hex(&k.code) else {
            e.push(format!(
                "CT-DM-26: {}: code {} is malformed",
                k.name, k.code
            ));
            continue;
        };
        // SEAM-02 INV-DM-40: every code is non-zero, unique and inside its allocating seam's block.
        if code == 0 {
            e.push(format!("CT-DM-26: {}: code 0x0000 is invalid", k.name));
        }
        if !blocks.iter().any(|(f, t, _)| (*f..=*t).contains(&code)) {
            e.push(format!(
                "CT-DM-26: {}: code {} is outside every allocating block",
                k.name, k.code
            ));
        }
        if !codes.insert(code) {
            e.push(format!("CT-DM-26: duplicate code {}", k.code));
        }
        if !(k.prefix.len() == 2 && k.prefix.bytes().all(|b| b.is_ascii_lowercase())) {
            e.push(format!(
                "CT-DM-26: {}: prefix `{}` is not two lowercase letters",
                k.name, k.prefix
            ));
        }
        if !prefixes.insert(k.prefix.clone()) {
            e.push(format!("CT-DM-26: duplicate prefix `{}`", k.prefix));
        }
        let ident = k.name.len() > 2
            && k.name.ends_with("Id")
            && k.name.starts_with(|c: char| c.is_ascii_uppercase())
            && k.name.bytes().all(|b| b.is_ascii_alphanumeric());
        if !ident {
            e.push(format!(
                "CT-DM-26: name `{}` is not a type name ending in Id",
                k.name
            ));
        }
        if !names.insert(k.name.clone()) {
            e.push(format!("CT-DM-26: duplicate Rust type name `{}`", k.name));
        }
        if k.state != "active" && k.state != "retired" {
            e.push(format!(
                "CT-DM-26: {}: state `{}` is neither active nor retired",
                k.name, k.state
            ));
        }
        // rendered into a `///` comment of the generated file: one printable line, so it cannot end the comment
        if !doc_safe(&k.semantics) {
            e.push(format!(
                "CT-DM-26: {}: semantics is not one printable line (control character, or `*/`)",
                k.name
            ));
        }
    }
    // the seam version is rendered into the generated header the same way
    if !doc_safe(&r.seam_version) {
        e.push(format!(
            "CT-DM-26: {SOURCE}: x-nv-stx-seam-version is not one printable line"
        ));
    }
    e
}

/// Text that is safe to render inside a generated `///` line comment: no control character (a newline would start a
/// line of code) and no `*/`. A `#173` retro-gate hardening: the input is committed data, but the generator must not
/// trust it to stay comment text.
fn doc_safe(s: &str) -> bool {
    !s.chars().any(char::is_control) && !s.contains("*/")
}

/// The kind marker name of an ID type (`TenantId` → `TenantKind`); also how `check-layers` resolves a kind marker at
/// a mint call site (SEAM-01 0.53).
pub(crate) fn kind_marker(name: &str) -> String {
    format!("{}Kind", name.strip_suffix("Id").unwrap_or(name))
}

/// Renders `id_kinds.rs` from a valid registry.
pub fn render(r: &Registry, source_sha: &str) -> Result<String> {
    let mut b = String::new();
    writeln!(
        b,
        "// The ID-kind registry of SEAM-02 §3.2, generated from {SOURCE} (SEAM-02 {}). Included by `id.rs`",
        r.seam_version
    )?;
    writeln!(
        b,
        "// after `define_id!`. Retired kinds keep their row in `ID_REGISTRY` and emit no type (INV-DM-40)."
    )?;
    let mut kinds: Vec<&Kind> = r.kinds.iter().collect();
    kinds.sort_by_key(|k| hex(&k.code));
    for k in &kinds {
        if k.state != "active" {
            continue;
        }
        writeln!(b)?;
        writeln!(
            b,
            "define_id!(/// SEAM-02 §3.2 kind {}, prefix `{}`; semantics {}.",
            k.code, k.prefix, k.semantics
        )?;
        writeln!(
            b,
            "    {}, {}, \"{}\", {});",
            k.name,
            kind_marker(&k.name),
            k.prefix,
            k.code
        )?;
    }
    writeln!(b)?;
    writeln!(
        b,
        "/// `(code, prefix, name)` of every declared kind in code order, read from each kind's `IdKind` constants."
    )?;
    writeln!(b, "pub const DECLARED_KINDS: &[(u16, &str, &str)] = &[")?;
    for k in kinds.iter().filter(|k| k.state == "active") {
        let m = kind_marker(&k.name);
        writeln!(b, "    ({m}::KIND_CODE, {m}::PREFIX, {m}::NAME),")?;
    }
    writeln!(b, "];")?;
    writeln!(b)?;
    writeln!(
        b,
        "/// Every §3.2 row in code order, retired rows included: `(code, prefix, name, active)`."
    )?;
    writeln!(b, "pub const ID_REGISTRY: &[(u16, &str, &str, bool)] = &[")?;
    for k in &kinds {
        writeln!(
            b,
            "    ({}, \"{}\", \"{}\", {}),",
            k.code,
            k.prefix,
            k.name,
            k.state == "active"
        )?;
    }
    writeln!(b, "];")?;
    let h = header_for(NAME, VERSION, SOURCE, source_sha, &b);
    Ok(format!("{h}\n{b}"))
}

/// Validates the text and renders the output.
///
/// # Errors
/// A parse failure or any [`validate`] finding.
pub fn generate_from(text: &str) -> Result<Vec<(String, String)>> {
    let r: Registry = serde_json::from_str(text)?;
    let e = validate(&r);
    if !e.is_empty() {
        bail!("{}", e.join("\n"));
    }
    let _ = &r.description;
    Ok(vec![(
        format!("{OUT_DIR}/id_kinds.rs"),
        render(&r, &sha256_hex(text.as_bytes()))?,
    )])
}

/// Reads the registry from the workspace and renders the output.
///
/// # Errors
/// As [`generate_from`], plus a read failure.
pub fn generate(root: &Path) -> Result<Vec<(String, String)>> {
    generate_from(&read(&root.join(SOURCE))?)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reg(kinds: &str) -> String {
        format!(
            r#"{{"x-nv-stx-seam":"SEAM-02","x-nv-stx-seam-version":"0.3","description":"t",
            "blocks":[{{"from":"0x0001","to":"0x003F","owner_seam":2,"note":"DM"}},
                      {{"from":"0x0040","to":"0x005F","owner_seam":16,"note":"EXT"}}],
            "kinds":[{kinds}]}}"#
        )
    }
    const GOOD: &str = r#"{"code":"0x0001","prefix":"tn","name":"TenantId","state":"active","semantics":"DM"},
        {"code":"0x001C","prefix":"ug","name":"UpgradeId","state":"retired","semantics":"MGT"},
        {"code":"0x0040","prefix":"pk","name":"PackageId","state":"active","semantics":"EXT"}"#;

    fn errs(kinds: &str) -> String {
        match generate_from(&reg(kinds)) {
            Ok(_) => String::new(),
            Err(e) => format!("{e:#}"),
        }
    }

    /// CT-DM-26 PRESERVE: a valid registry renders, a retired kind emits no type but keeps its registry row.
    #[test]
    fn ct_dm_26_valid_registry_renders() {
        let out = generate_from(&reg(GOOD)).unwrap();
        let text = &out[0].1;
        assert!(text.starts_with(
            "// @generated by dm-registry 1; source: schemas/records/dm/id-kinds.v1.json"
        ));
        assert!(text.contains("TenantId, TenantKind, \"tn\", 0x0001);"));
        assert!(text.contains("PackageId, PackageKind, \"pk\", 0x0040);"));
        assert!(!text.contains("UpgradeId, UpgradeKind"), "retired: no type");
        assert!(text.contains("(0x001C, \"ug\", \"UpgradeId\", false),"));
    }

    /// CT-DM-26 DENY: each registry rule fails on its own violation.
    #[test]
    fn ct_dm_26_each_rule_is_enforced() {
        let dup_prefix = GOOD.replace("\"pk\"", "\"tn\"");
        assert!(errs(&dup_prefix).contains("duplicate prefix `tn`"));
        let dup_name = GOOD.replace("PackageId", "TenantId");
        assert!(errs(&dup_name).contains("duplicate Rust type name `TenantId`"));
        let dup_code = GOOD.replace("\"0x0040\"", "\"0x0001\"");
        assert!(errs(&dup_code).contains("duplicate code 0x0001"));
        let outside = GOOD.replace("\"0x0040\"", "\"0x0100\"");
        assert!(errs(&outside).contains("outside every allocating block"));
        let zero = GOOD.replace("\"0x0001\"", "\"0x0000\"");
        assert!(errs(&zero).contains("code 0x0000 is invalid"));
        let bad_prefix = GOOD.replace("\"pk\"", "\"P1\"");
        assert!(errs(&bad_prefix).contains("is not two lowercase letters"));
        let bad_name = GOOD.replace("PackageId", "Package");
        assert!(errs(&bad_name).contains("is not a type name ending in Id"));
        let bad_state = GOOD.replace("\"retired\"", "\"gone\"");
        assert!(errs(&bad_state).contains("neither active nor retired"));
        assert!(errs(&GOOD.replace("\"0x0040\"", "\"0x40\"")).contains("is malformed"));
        let unknown_field =
            GOOD.replace("\"semantics\":\"DM\"", "\"semantics\":\"DM\",\"extra\":1");
        assert!(
            !errs(&unknown_field).is_empty(),
            "unknown fields are refused"
        );
        // #173 retro gate: text rendered into a `///` comment must stay one printable line
        let newline = GOOD.replace(
            "\"semantics\":\"EXT\"",
            "\"semantics\":\"EXT\\npub fn injected() {}\"",
        );
        assert!(errs(&newline).contains("semantics is not one printable line"));
        let close = GOOD.replace("\"semantics\":\"EXT\"", "\"semantics\":\"EXT */\"");
        assert!(errs(&close).contains("semantics is not one printable line"));
        // paired positive: ordinary owner text with spaces, commas and parentheses is accepted
        let ok = GOOD.replace(
            "\"semantics\":\"EXT\"",
            "\"semantics\":\"EXT (SEAM-16 §3.3), with DM\"",
        );
        assert!(errs(&ok).is_empty(), "{}", errs(&ok));
    }

    /// CT-DM-26: overlapping blocks are refused.
    #[test]
    fn ct_dm_26_overlapping_blocks() {
        let text = reg(GOOD).replace(
            r#""to":"0x003F","owner_seam":2"#,
            r#""to":"0x0040","owner_seam":2"#,
        );
        let e = generate_from(&text)
            .err()
            .map(|e| format!("{e:#}"))
            .unwrap_or_default();
        assert!(e.contains("overlap"), "{e}");
    }

    /// The committed registry is valid (the real input, not a fixture).
    #[test]
    fn committed_registry_is_valid() {
        let text = read(&crate::root().join(SOURCE)).unwrap();
        assert!(generate_from(&text).is_ok());
    }
}
