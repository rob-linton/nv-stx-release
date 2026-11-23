//! The build record `xtask dist` writes (`nv-stx.workspace.build-record.v1`, SEAM-01 §3.16,
//! `schemas/workspace/build-record.v1.schema.json`) and its field checks.
//!
//! The types moved from `tools/xtask` to `nv-stx-testkit` in SEAM-01 0.6, so that the card-run runner can bind a
//! run-plan artifact to the record it was built by (INV-WS-49) without depending on xtask. In 0.15 they moved here,
//! into the one build pipeline (INV-WS-56), so that the shipped `nv-stx-plugin` can write records too.
//! `nv-stx-testkit::build_record` re-exports this module unchanged; xtask re-exports the types and wraps
//! [`build_record_errors`] into its findings.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Schema ID of the build record.
pub const BUILD_RECORD: &str = "nv-stx.workspace.build-record.v1";

/// `source` of a build record.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Source {
    /// Git commit.
    pub revision: String,
    /// Uncommitted changes present (rejected for release).
    pub dirty: bool,
    /// SHA-256 of the tracked source tree.
    pub tree_sha256: String,
}

/// `toolchain` of a build record.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Toolchain {
    /// Full `rustc -vV`.
    pub rustc: String,
    /// `cargo -V`.
    pub cargo: String,
    /// Host triple.
    pub host: String,
    /// First line of the linker's `--version`.
    pub linker: String,
}

/// `builder` of a build record.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Builder {
    /// Builder image identity (AMI, OS release and package-list digest for the EC2 builders).
    pub image: String,
    /// `offline` (network namespace without interfaces plus `cargo --offline`) or `cargo-offline` (cargo only).
    pub network: String,
    /// `native-aarch64`, `x86_64-cross` or `x86_64-native`.
    pub kind: String,
}

/// `binary` of a build record.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Binary {
    /// SHA-256 of the stripped executable.
    pub sha256: String,
    /// Size in bytes.
    pub size_bytes: u64,
    /// GNU build-id (hex).
    pub build_id: String,
    /// ELF machine.
    pub elf_machine: String,
    /// Highest GLIBC_x.y version needed.
    pub glibc_max: String,
    /// DT_NEEDED entries.
    pub needed: Vec<String>,
}

/// `debug` of a build record.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Debug {
    /// `.build-id/<2>/<38>.debug`.
    pub path: String,
    /// SHA-256 of the debug file.
    pub sha256: String,
}

/// A digest reference.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Digest {
    /// SHA-256 (hex).
    pub sha256: String,
}

/// What a build record describes (SEAM-01 0.6, §3.16; INV-WS-50).
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum ArtifactKind {
    /// A package binary (`dist --bin`), the only kind SEAM-19 packages.
    Bin,
    /// Test tooling built with `dist --example`: never a product artifact, never packaged.
    Example,
    /// An in-process provider library built with `dist --cdylib` (a `link-mode = "cdylib"` crate, its declared
    /// `cdylib-features`): the CP-012 EC coder that nv-stx-storage loads by path and pinned sha256. SEAM-19 packages
    /// it as a native-dependency (XO slice S4.32 S7g prerequisite, 23 November 2026).
    Cdylib,
}

/// `nv-stx.workspace.build-record.v1` (SEAM-01 §3.16).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct BuildRecord {
    /// Schema ID.
    pub schema: String,
    /// Binary or example name.
    pub artifact: String,
    /// `bin` when absent (records written before SEAM-01 0.6) or `example` (SEAM-01 0.6, INV-WS-50).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub artifact_kind: Option<ArtifactKind>,
    /// Cargo package.
    pub package: String,
    /// Package version.
    pub version: String,
    /// `card` or `ws` (SEAM-01 §3.2 runs-on class the artifact was built for; `card` means a node in either
    /// deployment profile).
    pub artifact_class: String,
    /// `bluefield` or `generic-host` (SEAM-01 0.14 §3.22, D35.1); `card` artifacts only. Absent means
    /// `bluefield`, the only profile any record written before 0.14 was built for.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deployment_profile: Option<String>,
    /// `release` or `dev`.
    pub profile: String,
    /// Target triple.
    pub target: String,
    /// `target_feature` set from `rustc --print cfg`.
    pub cpu_baseline: String,
    /// Resolved features of the artifact package.
    pub features: Vec<String>,
    /// Source identity.
    pub source: Source,
    /// SHA-256 of Cargo.lock.
    pub lockfile_sha256: String,
    /// SHA-256 of the sorted `name version source` lines of the artifact's dependency closure (CT-WS-29).
    pub dependency_closure_sha256: String,
    /// Toolchain identity.
    pub toolchain: Toolchain,
    /// Builder identity.
    pub builder: Builder,
    /// Shim artifacts only (SEAM-10); `null` for Rust artifacts.
    pub native_sdk: Option<serde_json::Value>,
    /// Executable identity and ELF checks.
    pub binary: Binary,
    /// Debug file.
    pub debug: Debug,
    /// CycloneDX SBOM digest.
    pub sbom: Digest,
    /// Unsafe/FFI inventory digest.
    pub unsafe_inventory: Digest,
    /// Result of every gate run by dist.
    pub checks: BTreeMap<String, String>,
}

impl BuildRecord {
    /// The record's kind; `Bin` when the field is absent.
    pub fn kind(&self) -> ArtifactKind {
        self.artifact_kind.unwrap_or(ArtifactKind::Bin)
    }
}

/// Lower-case hex digits only.
fn hex_lower(s: &str) -> bool {
    s.bytes()
        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Lower-case 64-digit hex.
pub fn hex64(s: &str) -> bool {
    s.len() == 64 && hex_lower(s)
}

/// The deployment profiles a build record may name (SEAM-01 §3.22; SEAM-19 §3.28.1).
pub const DEPLOYMENT_PROFILES: &[&str] = &["bluefield", "generic-host"];

/// The (profile, triple) pairs SEAM-19 §3.28.2 allows for `card` artifacts.
const PROFILE_TARGETS: &[(&str, &str)] = &[
    ("bluefield", "aarch64-unknown-linux-gnu"),
    ("generic-host", "aarch64-unknown-linux-gnu"),
    ("generic-host", "x86_64-unknown-linux-gnu"),
];

/// SEAM-01 INV-WS-55: a `card` artifact's profile and target triple form an allowed pair (an absent profile is
/// `bluefield`), and a `ws` artifact names no profile.
fn deployment_profile_errors(r: &BuildRecord) -> Vec<String> {
    let mut e = Vec::new();
    match (r.artifact_class.as_str(), r.deployment_profile.as_deref()) {
        ("ws", Some(p)) => e.push(format!(
            "deployment_profile {p} on a ws artifact: only card artifacts name a profile"
        )),
        ("card", p) => {
            let p = p.unwrap_or("bluefield");
            if !DEPLOYMENT_PROFILES.contains(&p) {
                e.push(format!("deployment_profile {p}"));
            } else if !PROFILE_TARGETS.contains(&(p, r.target.as_str())) {
                e.push(format!(
                    "a {p} card artifact cannot target {} (SEAM-19 §3.28.2)",
                    r.target
                ));
            }
        }
        _ => {}
    }
    e
}

/// Semantic checks on a parsed build record; empty when the record is valid.
pub fn build_record_errors(r: &BuildRecord) -> Vec<String> {
    let mut e = Vec::new();
    if r.schema != BUILD_RECORD {
        e.push(format!("schema {} is not {BUILD_RECORD}", r.schema));
    }
    if !["release", "dev"].contains(&r.profile.as_str()) {
        e.push(format!("profile {}", r.profile));
    }
    if !["card", "ws"].contains(&r.artifact_class.as_str()) {
        e.push(format!("artifact_class {}", r.artifact_class));
    }
    for m in deployment_profile_errors(r) {
        e.push(m);
    }
    if r.profile == "release" && r.source.dirty {
        e.push("a release record from a dirty tree is rejected (SEAM-01 §3.16)".to_owned());
    }
    if !["offline", "cargo-offline"].contains(&r.builder.network.as_str()) {
        e.push(format!("builder.network {}", r.builder.network));
    }
    if r.profile == "release" && r.builder.network != "offline" {
        e.push("release builds need network isolation (INV-WS-29, CT-WS-17)".to_owned());
    }
    if !["native-aarch64", "x86_64-cross", "x86_64-native"].contains(&r.builder.kind.as_str()) {
        e.push(format!("builder.kind {}", r.builder.kind));
    }
    for (k, v) in [
        ("source.tree_sha256", &r.source.tree_sha256),
        ("lockfile_sha256", &r.lockfile_sha256),
        ("dependency_closure_sha256", &r.dependency_closure_sha256),
        ("binary.sha256", &r.binary.sha256),
        ("debug.sha256", &r.debug.sha256),
        ("sbom.sha256", &r.sbom.sha256),
        ("unsafe_inventory.sha256", &r.unsafe_inventory.sha256),
    ] {
        if !hex64(v) {
            e.push(format!("{k} is not a lower-case SHA-256"));
        }
    }
    // `get` rather than a byte slice: a record read from disk may carry a non-ASCII build_id, which must be a
    // finding, never a panic on a char boundary.
    let tail = r.binary.build_id.get(2..).unwrap_or("");
    if r.binary.build_id.len() < 4 || !hex_lower(&r.binary.build_id) || !r.debug.path.contains(tail)
    {
        e.push("debug.path must be the .build-id path of binary.build_id (INV-WS-32)".to_owned());
    }
    for (k, v) in &r.checks {
        if v != "pass" {
            e.push(format!(
                "check {k} = {v}; dist never writes a record after a failed gate"
            ));
        }
    }
    e
}

#[cfg(test)]
mod tests {
    use super::*;

    fn valid() -> BuildRecord {
        serde_json::from_str(include_str!(
            "../../../schemas/workspace/fixtures/build-record.valid.json"
        ))
        .unwrap()
    }

    #[test]
    fn the_fixture_is_valid_and_a_bad_build_id_is_a_finding_not_a_panic() {
        assert!(build_record_errors(&valid()).is_empty());
        // "aé…": byte 2 falls inside "é", which the old byte slice `build_id[2..]` panicked on.
        for id in ["", "ab", "aé123456", "ABCDEF0123"] {
            let mut r = valid();
            r.binary.build_id = id.into();
            assert!(
                build_record_errors(&r)
                    .iter()
                    .any(|e| e.contains("INV-WS-32")),
                "{id:?}"
            );
        }
    }

    #[test]
    fn ct_ws_52_deployment_profile_and_triple() {
        let base = valid();
        assert_eq!(base.artifact_class, "card", "the fixture is a card build");
        // PRESERVE: the existing record (no profile = bluefield, aarch64) and every allowed pair.
        assert!(build_record_errors(&base).is_empty());
        for (p, t) in PROFILE_TARGETS {
            let mut r = base.clone();
            r.deployment_profile = Some((*p).into());
            r.target = (*t).into();
            assert!(build_record_errors(&r).is_empty(), "{p} {t}");
        }
        // DENY: a bluefield (explicit or absent) card build for x86_64; an unknown profile; a profile on ws.
        for p in [None, Some("bluefield")] {
            let mut r = base.clone();
            r.deployment_profile = p.map(Into::into);
            r.target = "x86_64-unknown-linux-gnu".into();
            assert!(
                build_record_errors(&r)
                    .iter()
                    .any(|e| e.contains("cannot target")),
                "{p:?}"
            );
        }
        let mut r = base.clone();
        r.deployment_profile = Some("generic".into());
        assert!(
            build_record_errors(&r)
                .iter()
                .any(|e| e == "deployment_profile generic")
        );
        let mut r = base.clone();
        r.artifact_class = "ws".into();
        r.deployment_profile = Some("generic-host".into());
        assert!(
            build_record_errors(&r)
                .iter()
                .any(|e| e.contains("only card artifacts"))
        );
        // The field is omitted when absent, so records written before 0.14 keep their bytes.
        let json = serde_json::to_string(&base).unwrap();
        assert!(!json.contains("deployment_profile"));
    }
}
