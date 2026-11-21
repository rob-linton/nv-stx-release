//! Generator `audit-kinds` (SEAM-18 §3.6, INV-TEL-54; CT-TEL-60 registry half): `schemas/telemetry/audit-kinds.v1.toml`
//! → `crates/nv-stx-telemetry/src/generated/audit_kinds.rs` and `.../generated/audit_details.rs` (the `AuditDetails`
//! message with its oneof tag list, so no hand-kept tag line is rewritten by every audit-kind PR).
//!
//! The registry is validated before anything is rendered: every domain code is 1..=0x1FFF and unique; every kind code
//! is `0xDDDDNNNN` with a declared domain DDDD and NNNN ≠ 0, unique, and so a valid protobuf field number for its
//! `details` member; every name is `<domain>.<entity>.<action>` whose first segment is a prefix of the code's domain,
//! and unique; `stream`, `requirement`, `details_schema` and `owner_seam` come from closed forms; a `[[reserved]]`
//! (withdrawn) code or name is never registered again. A violation fails `cargo xtask codegen` and `--check`.

use crate::codegen::header_for;
use crate::util::read;
use anyhow::{Result, bail};
use regex::Regex;
use serde::Deserialize;
use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::path::Path;

/// Generator name in the header.
pub const NAME: &str = "audit-kinds";
/// Generator version in the header.
pub const VERSION: &str = "1";
/// Output directory.
pub const OUT_DIR: &str = "crates/nv-stx-telemetry/src/generated";
/// Source schema.
pub const SOURCE: &str = "schemas/telemetry/audit-kinds.v1.toml";

/// SEAM-18 §3.6/§3.7 stream classes, as written in the registry, with the Rust variant each renders to.
const STREAMS: [(&str, &str); 8] = [
    ("namespace", "Namespace"),
    ("infrastructure", "Infrastructure"),
    ("administrative", "Administrative"),
    ("node", "Node"),
    ("kms", "Kms"),
    ("verifier", "Verifier"),
    ("console", "Console"),
    ("per-scope", "PerScope"),
];
/// SEAM-18 §3.7 requirement classes (`policy` = per the namespace audit policy).
const REQUIREMENTS: [(&str, &str); 3] = [("A1", "A1"), ("A2", "A2"), ("policy", "Policy")];

/// The registry document.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Registry {
    #[serde(rename = "x-nv-stx-seam")]
    seam: String,
    #[serde(rename = "x-nv-stx-seam-version")]
    seam_version: String,
    /// Code ranges.
    #[serde(default)]
    pub domain: Vec<Domain>,
    /// Registered kinds.
    #[serde(default)]
    pub kind: Vec<Kind>,
    /// Withdrawn kinds: never registered again.
    #[serde(default)]
    pub reserved: Vec<Reserved>,
}

/// One code range `0xDDDD0000-0xDDDDFFFF`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Domain {
    /// DDDD.
    pub code: i64,
    /// The name domains allowed in the range.
    pub prefixes: Vec<String>,
}

/// One registered kind.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Kind {
    /// `0xDDDDNNNN`.
    pub code: i64,
    /// `<domain>.<entity>.<action>`.
    pub name: String,
    /// Stream class, or the set of classes the kind may be admitted on (SEAM-18 §3.6; owner ruling of 8 November
    /// 2026: `mgt.session.*` on the node and the console).
    pub stream: StreamSpec,
    /// Requirement class.
    pub requirement: String,
    /// `none` or `<file>#<Message>[ (owed)]`.
    pub details_schema: String,
    /// `SEAM-NN`.
    pub owner_seam: String,
    /// Architecture or seam citation.
    pub arch_source: String,
    /// When `action` (field 10) may be 0 for this kind: absent (never), or `pre-parse-denial` (a denial before the
    /// operation could be classified: a request-head parse or endpoint-resolution refusal, or a head naming no
    /// operation the producer can classify; a SigV4 or credential denial carries its operation code, SEAM-18 §3.5).
    #[serde(default)]
    pub action_zero: Option<String>,
}

/// A `stream` value: one class, or a non-empty set of classes without repeats.
#[derive(Debug, Deserialize)]
#[serde(untagged)]
pub enum StreamSpec {
    /// `stream = "node"`.
    One(String),
    /// `stream = ["node", "console"]`.
    Set(Vec<String>),
}

impl StreamSpec {
    /// The classes, in the order written.
    #[must_use]
    pub fn classes(&self) -> Vec<&str> {
        match self {
            Self::One(s) => vec![s.as_str()],
            Self::Set(v) => v.iter().map(String::as_str).collect(),
        }
    }
}

/// One withdrawn kind.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Reserved {
    /// The withdrawn code.
    pub code: i64,
    /// The withdrawn name.
    pub name: String,
    /// Why.
    pub note: String,
}

/// Text rendered into a generated string literal or `///` comment: printable, no `"`, `\` or `*/`.
fn literal_safe(s: &str) -> bool {
    !s.chars().any(char::is_control) && !s.contains(['"', '\\']) && !s.contains("*/")
}

/// Checks a code against the declared domains; returns the problems.
fn code_problems(code: i64, domains: &BTreeSet<i64>) -> Vec<String> {
    let mut e = vec![];
    let Ok(c) = u32::try_from(code) else {
        return vec![format!("{code:#x} is not a u32")];
    };
    let (dom, low) = (i64::from(c >> 16), c & 0xFFFF);
    if !domains.contains(&dom) {
        e.push(format!(
            "{c:#010x}: domain {dom:#06x} is not a declared [[domain]] range"
        ));
    }
    if low == 0 {
        e.push(format!("{c:#010x}: the low half (NNNN) is 0"));
    }
    // a code numbers its `details` member (§3.5): protobuf field numbers are < 2^29 and 19000-19999 is reserved
    if c > 0x1FFF_FFFF || (19_000..=19_999).contains(&c) {
        e.push(format!("{c:#010x}: not a usable protobuf field number"));
    }
    e
}

/// Every rule violation in `r`, each prefixed `CT-TEL-60:`; empty when the registry is valid.
pub fn validate(r: &Registry) -> Vec<String> {
    let mut e = vec![];
    let mut err = |s: String| e.push(format!("CT-TEL-60: {SOURCE}: {s}"));
    if r.seam != "SEAM-18" {
        err(format!("x-nv-stx-seam is {}, not SEAM-18", r.seam));
    }
    if !literal_safe(&r.seam_version) {
        err("x-nv-stx-seam-version is not one printable line".into());
    }
    let (Ok(seg), Ok(seam_re), Ok(schema_re)) = (
        Regex::new(r"^[a-z][a-z0-9_]*$"),
        Regex::new(r"^SEAM-\d{2}$"),
        Regex::new(r"^[a-z0-9][a-z0-9_.-]*\.v\d+\.[a-z]+#[A-Z][A-Za-z0-9]*( \(owed\))?$"),
    ) else {
        err("internal: a validation pattern does not compile".into());
        return e;
    };
    let mut domains = BTreeSet::new();
    let mut domain_prefixes: Vec<(i64, &Vec<String>)> = vec![];
    for d in &r.domain {
        if !(1..=0x1FFF).contains(&d.code) {
            err(format!("domain {:#x} is outside 1..=0x1FFF", d.code));
        }
        if !domains.insert(d.code) {
            err(format!("duplicate domain {:#06x}", d.code));
        }
        if d.prefixes.is_empty() {
            err(format!("domain {:#06x} has no prefixes", d.code));
        }
        let mut seen = BTreeSet::new();
        for p in &d.prefixes {
            if !seg.is_match(p) {
                err(format!("domain {:#06x}: prefix `{p}` is malformed", d.code));
            }
            if !seen.insert(p) {
                err(format!("domain {:#06x}: prefix `{p}` listed twice", d.code));
            }
        }
        domain_prefixes.push((d.code, &d.prefixes));
    }
    let name_ok = |name: &str| {
        let parts: Vec<&str> = name.split('.').collect();
        parts.len() == 3 && parts.iter().all(|p| seg.is_match(p))
    };
    let prefix_ok = |code: i64, name: &str| {
        let dom = code >> 16;
        let first = name.split('.').next().unwrap_or_default();
        domain_prefixes
            .iter()
            .any(|(d, ps)| *d == dom && ps.iter().any(|p| p == first))
    };
    let (mut codes, mut names) = (BTreeSet::new(), BTreeSet::new());
    for k in &r.kind {
        let what = format!("kind `{}`", k.name);
        for p in code_problems(k.code, &domains) {
            err(format!("{what}: code {p}"));
        }
        if !codes.insert(k.code) {
            err(format!("duplicate code {:#010x}", k.code));
        }
        if !name_ok(&k.name) {
            err(format!(
                "{what}: name is not <domain>.<entity>.<action> ([a-z][a-z0-9_]* segments)"
            ));
        } else if !prefix_ok(k.code, &k.name) {
            err(format!(
                "{what}: the name's domain is not a prefix of range {:#06x}",
                k.code >> 16
            ));
        }
        if !names.insert(k.name.clone()) {
            err(format!("duplicate name `{}`", k.name));
        }
        let classes = k.stream.classes();
        if classes.is_empty() {
            err(format!("{what}: the stream set is empty"));
        }
        for (i, c) in classes.iter().enumerate() {
            if !STREAMS.iter().any(|(s, _)| s == c) {
                err(format!("{what}: stream `{c}` is not a §3.6 stream"));
            }
            if classes[..i].contains(c) {
                err(format!("{what}: stream `{c}` is repeated"));
            }
        }
        if !REQUIREMENTS.iter().any(|(s, _)| *s == k.requirement) {
            err(format!(
                "{what}: requirement `{}` is not A1, A2 or policy",
                k.requirement
            ));
        }
        if k.details_schema != "none" && !schema_re.is_match(&k.details_schema) {
            err(format!(
                "{what}: details_schema `{}` is not `none` or `<file>#<Message>[ (owed)]`",
                k.details_schema
            ));
        }
        if !seam_re.is_match(&k.owner_seam) {
            err(format!(
                "{what}: owner_seam `{}` is not SEAM-NN",
                k.owner_seam
            ));
        }
        if k.arch_source.trim().is_empty() {
            err(format!("{what}: arch_source is empty"));
        }
        // SEAM-18 INV-TEL-54: action 0 is a per-row exception, only for a denial before the operation is known
        if let Some(z) = &k.action_zero
            && (z != "pre-parse-denial" || !k.name.ends_with(".denied"))
        {
            err(format!(
                "{what}: action_zero `{z}` is not `pre-parse-denial` on a `.denied` kind"
            ));
        }
        for t in [&k.name, &k.details_schema, &k.owner_seam, &k.arch_source] {
            if !literal_safe(t) {
                err(format!(
                    "{what}: a field is not one printable line without `\"`, `\\` or `*/`"
                ));
            }
        }
    }
    let mut withdrawn = BTreeSet::new();
    for w in &r.reserved {
        let what = format!("reserved `{}`", w.name);
        for p in code_problems(w.code, &domains) {
            err(format!("{what}: code {p}"));
        }
        if !name_ok(&w.name) || !prefix_ok(w.code, &w.name) {
            err(format!("{what}: name is malformed or outside its range"));
        }
        if !withdrawn.insert(w.code) {
            err(format!("reserved code {:#010x} listed twice", w.code));
        }
        // SEAM-18 INV-TEL-54: a withdrawn code or name is never registered again.
        if codes.contains(&w.code) {
            err(format!(
                "code {:#010x} is reserved and never reused",
                w.code
            ));
        }
        if names.contains(&w.name) {
            err(format!("name `{}` is reserved and never reused", w.name));
        }
        if w.note.trim().is_empty() || !literal_safe(&w.name) || !literal_safe(&w.note) {
            err(format!("{what}: note is empty or not one printable line"));
        }
    }
    e
}

/// The SCREAMING_SNAKE constant name of a kind (`mgt.claim.renewed` → `MGT_CLAIM_RENEWED`).
fn const_name(name: &str) -> String {
    name.replace('.', "_").to_ascii_uppercase()
}

/// `0x0007_0001` form of a code.
fn code_lit(code: i64) -> String {
    format!("0x{:04X}_{:04X}", code >> 16, code & 0xFFFF)
}

fn variant(table: &[(&str, &'static str)], key: &str) -> &'static str {
    table
        .iter()
        .find(|(k, _)| *k == key)
        .map_or("Unknown", |(_, v)| v)
}

/// Renders `audit_kinds.rs` from a valid registry.
pub fn render(r: &Registry) -> Result<String> {
    let mut b = String::new();
    // No seam version in the body: a body line naming the version would be a derived line seam-derived.toml does not
    // list, and would stop the stamp (since SEAM-01 0.57 the stamp rewrites only the listed lines).
    writeln!(
        b,
        "// The audit event-kind registry of SEAM-18 §3.6, generated from {SOURCE}."
    )?;
    writeln!(
        b,
        "// Declared as `crate::generated::audit_kinds`; read through `crate::audit::kinds`."
    )?;
    writeln!(b)?;
    writeln!(
        b,
        "use crate::audit::kinds::{{KindRow, Requirement, Stream}};"
    )?;
    let mut kinds: Vec<&Kind> = r.kind.iter().collect();
    kinds.sort_by_key(|k| k.code);
    for k in &kinds {
        writeln!(b)?;
        writeln!(b, "/// `{}` (owner {}).", k.name, k.owner_seam)?;
        writeln!(
            b,
            "pub const {}: u32 = {};",
            const_name(&k.name),
            code_lit(k.code)
        )?;
    }
    writeln!(b)?;
    writeln!(
        b,
        "/// Every domain range, `(DDDD, name prefixes)`, in code order."
    )?;
    writeln!(b, "pub const DOMAINS: &[(u16, &[&str])] = &[")?;
    let mut domains: Vec<&Domain> = r.domain.iter().collect();
    domains.sort_by_key(|d| d.code);
    for d in domains {
        let ps: Vec<String> = d.prefixes.iter().map(|p| format!("\"{p}\"")).collect();
        writeln!(b, "    (0x{:04X}, &[{}]),", d.code, ps.join(", "))?;
    }
    writeln!(b, "];")?;
    writeln!(b)?;
    writeln!(b, "/// Every registered kind, in code order.")?;
    writeln!(b, "pub const KINDS: &[KindRow] = &[")?;
    for k in &kinds {
        writeln!(b, "    KindRow {{")?;
        writeln!(b, "        code: {},", const_name(&k.name))?;
        writeln!(b, "        name: \"{}\",", k.name)?;
        let streams: Vec<String> = k
            .stream
            .classes()
            .iter()
            .map(|c| format!("Stream::{}", variant(&STREAMS, c)))
            .collect();
        writeln!(b, "        streams: &[{}],", streams.join(", "))?;
        writeln!(
            b,
            "        requirement: Requirement::{},",
            variant(&REQUIREMENTS, &k.requirement)
        )?;
        writeln!(b, "        details_schema: \"{}\",", k.details_schema)?;
        writeln!(
            b,
            "        action_zero_pre_parse_denial: {},",
            k.action_zero.is_some()
        )?;
        writeln!(b, "        owner_seam: \"{}\",", k.owner_seam)?;
        writeln!(b, "    }},")?;
    }
    writeln!(b, "];")?;
    writeln!(b)?;
    writeln!(
        b,
        "/// Withdrawn kinds `(code, name)`: never registered again (INV-TEL-54)."
    )?;
    writeln!(b, "pub const RESERVED: &[(u32, &str)] = &[")?;
    let mut withdrawn: Vec<&Reserved> = r.reserved.iter().collect();
    withdrawn.sort_by_key(|w| w.code);
    for w in withdrawn {
        writeln!(b, "    ({}, \"{}\"),", code_lit(w.code), w.name)?;
    }
    writeln!(b, "];")?;
    let h = header_for(NAME, VERSION, SOURCE);
    Ok(format!("{h}\n{b}"))
}

/// The `audit-event.v1.proto` file whose messages are the `AuditDetails` members (SEAM-18 §3.5).
const ENVELOPE_PROTO: &str = "audit-event.v1.proto#";

/// Whether a kind's `details` member is an `AuditDetails` oneof member: its schema is a message of
/// `audit-event.v1.proto` and is not owed. The rule of `KindRow::details_in_envelope` in nv-stx-telemetry.
fn details_in_envelope(k: &Kind) -> bool {
    k.details_schema.starts_with(ENVELOPE_PROTO) && !k.details_schema.ends_with(" (owed)")
}

/// Renders `audit_details.rs`: the `AuditDetails` message, whose oneof tag list is generated so that a PR adding a
/// kind changes a registry row and not a hand-kept line every such PR rewrites.
pub fn render_details(r: &Registry) -> Result<String> {
    // SEAM-18 INV-TEL-54: a `details` member's field number is its kind code; the oneof tags are those codes.
    let mut tags: Vec<i64> = r
        .kind
        .iter()
        .filter(|k| details_in_envelope(k))
        .map(|k| k.code)
        .collect();
    tags.sort_unstable();
    let tags: Vec<String> = tags.iter().map(i64::to_string).collect();
    let mut b = String::new();
    writeln!(
        b,
        "// The `AuditDetails` message of SEAM-18 §3.5, its oneof tags generated from {SOURCE}: the code of every kind"
    )?;
    writeln!(
        b,
        "// whose details member is a message of audit-event.v1.proto and is not owed. The members themselves are the"
    )?;
    writeln!(
        b,
        "// hand-written `crate::audit::proto::audit_details::Details`. Declared as `crate::generated::audit_details`;"
    )?;
    writeln!(b, "// read through `crate::audit::proto::AuditDetails`.")?;
    writeln!(b)?;
    writeln!(b, "/// `AuditDetails`: member field number = kind code.")?;
    writeln!(b, "#[derive(Clone, PartialEq, ::prost::Message)]")?;
    writeln!(b, "pub struct AuditDetails {{")?;
    writeln!(b, "    /// The member.")?;
    writeln!(b, "    #[prost(")?;
    writeln!(
        b,
        "        oneof = \"crate::audit::proto::audit_details::Details\","
    )?;
    writeln!(b, "        tags = \"{}\"", tags.join(", "))?;
    writeln!(b, "    )]")?;
    writeln!(
        b,
        "    pub details: Option<crate::audit::proto::audit_details::Details>,"
    )?;
    writeln!(b, "}}")?;
    let h = header_for(NAME, VERSION, SOURCE);
    Ok(format!("{h}\n{b}"))
}

/// Validates the text and renders the outputs.
///
/// # Errors
/// A parse failure or any [`validate`] finding.
pub fn generate_from(text: &str) -> Result<Vec<(String, String)>> {
    let r: Registry = toml::from_str(text)?;
    let e = validate(&r);
    if !e.is_empty() {
        bail!("{}", e.join("\n"));
    }
    Ok(vec![
        (format!("{OUT_DIR}/audit_kinds.rs"), render(&r)?),
        (format!("{OUT_DIR}/audit_details.rs"), render_details(&r)?),
    ])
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

    const HEAD: &str = "x-nv-stx-seam = \"SEAM-18\"\nx-nv-stx-seam-version = \"0.10\"\n\
        [[domain]]\ncode = 0x0007\nprefixes = [\"mgt\", \"adm\"]\n\
        [[domain]]\ncode = 0x000C\nprefixes = [\"tel\"]\n";

    fn kind(code: &str, name: &str) -> String {
        format!(
            "[[kind]]\ncode = {code}\nname = \"{name}\"\nstream = \"node\"\nrequirement = \"A1\"\n\
             details_schema = \"audit-event.v1.proto#MgtClaimRenewed\"\nowner_seam = \"SEAM-17\"\n\
             arch_source = \"ADMIN §3 L106\"\n"
        )
    }

    fn reg(rows: &[String]) -> String {
        format!("{HEAD}{}", rows.concat())
    }

    fn errs(text: &str) -> String {
        match generate_from(text) {
            Ok(_) => String::new(),
            Err(e) => format!("{e:#}"),
        }
    }

    fn valid() -> Vec<String> {
        vec![
            kind("0x00070001", "mgt.session.bootstrap_consumed"),
            kind("0x00070002", "mgt.claim.renewed"),
            kind("0x000C0001", "tel.audit.reserve_tier_changed"),
        ]
    }

    /// CT-TEL-60 PRESERVE: a valid registry renders constants, domains and rows in code order.
    #[test]
    fn ct_tel_60_valid_registry_renders() {
        let out = generate_from(&reg(&valid())).unwrap();
        let text = &out[0].1;
        assert!(text.starts_with(
            "// @generated by audit-kinds 1; source: schemas/telemetry/audit-kinds.v1.toml"
        ));
        assert!(text.contains("pub const MGT_CLAIM_RENEWED: u32 = 0x0007_0002;"));
        assert!(text.contains("pub const TEL_AUDIT_RESERVE_TIER_CHANGED: u32 = 0x000C_0001;"));
        assert!(text.contains("(0x0007, &[\"mgt\", \"adm\"]),"));
        assert!(text.contains("streams: &[Stream::Node],"));
        assert!(text.contains("requirement: Requirement::A1,"));
    }

    /// INV-TEL-54: the `AuditDetails` oneof tags are the codes of the published envelope members, sorted ascending; a
    /// `none` and an owed `details_schema` give no tag.
    #[test]
    fn audit_details_tags_are_published_codes_sorted() {
        let schema = "details_schema = \"audit-event.v1.proto#MgtClaimRenewed\"";
        let rows = vec![
            kind("0x000C0001", "tel.audit.reserve_tier_changed"),
            kind("0x00070003", "mgt.local_only.refused").replacen(
                schema,
                "details_schema = \"audit-event.v1.proto#MgtLocalOnlyRefused (owed)\"",
                1,
            ),
            kind("0x00070001", "mgt.session.bootstrap_consumed").replacen(
                schema,
                "details_schema = \"none\"",
                1,
            ),
            kind("0x00070002", "mgt.claim.renewed"),
        ];
        let out = generate_from(&reg(&rows)).unwrap();
        assert_eq!(out.len(), 2);
        let (path, text) = &out[1];
        assert_eq!(
            path,
            "crates/nv-stx-telemetry/src/generated/audit_details.rs"
        );
        assert!(text.starts_with(
            "// @generated by audit-kinds 1; source: schemas/telemetry/audit-kinds.v1.toml\n"
        ));
        assert!(
            text.contains("        tags = \"458754, 786433\"\n"),
            "{text}"
        );
        assert!(text.contains("oneof = \"crate::audit::proto::audit_details::Details\","));
        assert!(text.contains("pub struct AuditDetails {"));
    }

    /// CT-TEL-60 DENY, each with its paired valid row: a duplicate code.
    #[test]
    fn ct_tel_60_duplicate_code_refused() {
        let mut rows = valid();
        rows.push(kind("0x00070003", "mgt.local_only.refused"));
        assert_eq!(errs(&reg(&rows)), "", "paired valid row");
        rows.pop();
        rows.push(kind("0x00070002", "mgt.local_only.refused"));
        assert!(errs(&reg(&rows)).contains("duplicate code 0x00070002"));
    }

    /// CT-TEL-60 DENY: a code outside every declared range, a zero low half, and a name outside its code's range.
    #[test]
    fn ct_tel_60_out_of_range_code_refused() {
        let mut rows = valid();
        rows.push(kind("0x00070004", "adm.limits.changed"));
        assert_eq!(errs(&reg(&rows)), "", "paired valid row");
        rows.pop();
        rows.push(kind("0x00090001", "adm.limits.changed"));
        assert!(errs(&reg(&rows)).contains("domain 0x0009 is not a declared [[domain]] range"));
        rows.pop();
        rows.push(kind("0x00070000", "adm.limits.changed"));
        assert!(errs(&reg(&rows)).contains("the low half (NNNN) is 0"));
        rows.pop();
        rows.push(kind("0x000C0002", "adm.limits.changed"));
        assert!(errs(&reg(&rows)).contains("the name's domain is not a prefix of range 0x000c"));
        // a declared domain above 0x1FFF could not number a details member
        let big = reg(&valid()).replace("code = 0x000C\n", "code = 0x2000\n");
        assert!(errs(&big).contains("outside 1..=0x1FFF"));
    }

    /// CT-TEL-60 DENY: a name off the `<domain>.<entity>.<action>` grammar, and a duplicate name.
    #[test]
    fn ct_tel_60_bad_name_refused() {
        let mut rows = valid();
        rows.push(kind("0x00070005", "mgt.config.committed"));
        assert_eq!(errs(&reg(&rows)), "", "paired valid row");
        for bad in [
            "mgt.Config.committed",
            "mgt.config",
            "mgt.config.committed.x",
            "mgt..x",
        ] {
            rows.pop();
            rows.push(kind("0x00070005", bad));
            assert!(
                errs(&reg(&rows)).contains("name is not <domain>.<entity>.<action>"),
                "{bad}"
            );
        }
        rows.pop();
        rows.push(kind("0x00070005", "mgt.claim.renewed"));
        assert!(errs(&reg(&rows)).contains("duplicate name `mgt.claim.renewed`"));
    }

    /// CT-TEL-60 DENY: a withdrawn code or name is never registered again; the paired withdrawal alone is valid.
    #[test]
    fn ct_tel_60_reserved_never_reused() {
        let withdraw =
            "[[reserved]]\ncode = 0x00070009\nname = \"mgt.old.kind\"\nnote = \"withdrawn\"\n";
        let ok = format!("{}{withdraw}", reg(&valid()));
        assert_eq!(errs(&ok), "", "paired valid withdrawal");
        let mut rows = valid();
        rows.push(kind("0x00070009", "mgt.new.kind"));
        assert!(
            errs(&format!("{}{withdraw}", reg(&rows))).contains("is reserved and never reused")
        );
        rows.pop();
        rows.push(kind("0x0007000A", "mgt.old.kind"));
        assert!(
            errs(&format!("{}{withdraw}", reg(&rows)))
                .contains("name `mgt.old.kind` is reserved and never reused")
        );
    }

    /// CT-TEL-60 DENY/PRESERVE: `action_zero` is only `pre-parse-denial`, only on a `.denied` kind.
    #[test]
    fn ct_tel_60_action_zero_only_pre_parse_denial() {
        let denied = kind("0x00070004", "mgt.access.denied");
        let ok = reg(&[denied.replace(
            "[[kind]]\n",
            "[[kind]]\naction_zero = \"pre-parse-denial\"\n",
        )]);
        assert_eq!(errs(&ok), "", "paired valid row");
        let other = reg(&[denied.replace("[[kind]]\n", "[[kind]]\naction_zero = \"always\"\n")]);
        assert!(errs(&other).contains("is not `pre-parse-denial` on a `.denied` kind"));
        let allowed = reg(&[kind("0x00070004", "mgt.access.allowed").replace(
            "[[kind]]\n",
            "[[kind]]\naction_zero = \"pre-parse-denial\"\n",
        )]);
        assert!(errs(&allowed).contains("is not `pre-parse-denial` on a `.denied` kind"));
        let out = generate_from(&ok).unwrap();
        assert!(out[0].1.contains("action_zero_pre_parse_denial: true,"));
    }

    /// CT-TEL-60 DENY: closed column values and text that could escape a generated literal.
    #[test]
    fn ct_tel_60_closed_columns() {
        let base = reg(&valid());
        assert!(
            errs(&base.replacen("stream = \"node\"", "stream = \"global\"", 1))
                .contains("is not a §3.6 stream")
        );
        // a set: every class closed, none repeated, never empty; a valid set renders in the order written
        assert!(
            errs(&base.replacen("stream = \"node\"", "stream = [\"node\", \"global\"]", 1))
                .contains("is not a §3.6 stream")
        );
        assert!(
            errs(&base.replacen("stream = \"node\"", "stream = [\"node\", \"node\"]", 1))
                .contains("is repeated")
        );
        assert!(
            errs(&base.replacen("stream = \"node\"", "stream = []", 1))
                .contains("the stream set is empty")
        );
        let set = base.replacen("stream = \"node\"", "stream = [\"node\", \"console\"]", 1);
        assert_eq!(errs(&set), "", "paired valid set");
        assert!(
            generate_from(&set).unwrap()[0]
                .1
                .contains("streams: &[Stream::Node, Stream::Console],")
        );
        assert!(
            errs(&base.replacen("requirement = \"A1\"", "requirement = \"A9\"", 1))
                .contains("is not A1, A2 or policy")
        );
        assert!(
            errs(&base.replacen(
                "details_schema = \"audit-event.v1.proto#MgtClaimRenewed\"",
                "details_schema = \"somewhere\"",
                1
            ))
            .contains("details_schema")
        );
        assert!(
            errs(&base.replacen("owner_seam = \"SEAM-17\"", "owner_seam = \"MGT\"", 1))
                .contains("is not SEAM-NN")
        );
        assert!(
            errs(&base.replacen(
                "arch_source = \"ADMIN §3 L106\"",
                "arch_source = \"x\\\" ; pub fn injected() {} //\"",
                1
            ))
            .contains("not one printable line")
        );
        assert!(!errs(&base.replacen("[[kind]]\n", "[[kind]]\nextra = 1\n", 1)).is_empty());
        assert!(errs(&base.replace("SEAM-18", "SEAM-17")).contains("not SEAM-18"));
        // paired positive: `none` and an owed schema are accepted
        let owed = base.replacen(
            "audit-event.v1.proto#MgtClaimRenewed",
            "auz-audit-details.v1.proto#MgtBootstrapConsumed (owed)",
            1,
        );
        assert_eq!(errs(&owed), "");
        assert_eq!(
            errs(&base.replacen("audit-event.v1.proto#MgtClaimRenewed", "none", 1)),
            ""
        );
    }

    /// The committed registry is valid (the real input, not a fixture).
    #[test]
    fn committed_registry_is_valid() {
        let text = read(&crate::root().join(SOURCE)).unwrap();
        let out = generate_from(&text);
        assert!(out.is_ok(), "{out:?}");
    }
}
