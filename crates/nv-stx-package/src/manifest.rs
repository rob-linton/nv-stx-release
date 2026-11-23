//! The manifest core (SEAM-19 §3.14; `schemas/formats/artifact-manifest.v1.schema.json`). SEAM-16 owns the
//! `extension` object and the schema of `privileges`, which stay `serde_json` objects here.
//!
//! Every pattern of the JSON schema is checked by hand-written code (the `regex` crate is tool-class, SEAM-01 §3.14),
//! with the same accept/refuse sets; `tests/ct_dep_11_nvx_golden.rs` holds the two to the same fixtures.

use crate::digest::{parse_artifact_digest, parse_hex64};
use crate::json::MAX_SAFE_INTEGER;
use crate::tar::path_ok;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::collections::BTreeMap;

/// Manifest schema tag (SEAM-19 §5).
pub const MANIFEST_SCHEMA: &str = "nv-stx.artifact.v1";
/// Largest file and total size (2 GiB, SEAM-19 §3.14).
pub const MAX_ARTIFACT_BYTES: u64 = 2_147_483_648;
/// Largest number of listed files.
pub const MAX_FILES: usize = 4096;

/// `artifact_kind` (OD-DEP-09, closed in draft): declared in `nv-stx-types` (SEAM-02 §3.7c, 0.15) so L1 crates can
/// carry it, with the same nine kebab-case values (`debug-tool` retired by operator ruling q78); re-exported here so
/// every `manifest::ArtifactKind` path is unchanged.
pub use nv_stx_types::ArtifactKind;

/// `execution_class` (privilege class of the same native target).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ExecutionClass {
    Core,
    DataService,
    KmsService,
    ManagementService,
    ProductServiceProvider,
    DataPathProvider,
    ProcessingWorker,
    AuthProvider,
    IntegrationAdapter,
    ThirdPartyRuntime,
    // `debug-tool`: retired by operator ruling q78; never reuse
    Profile,
}

/// `execution_class` text forms that were once valid and are retired (operator ruling q78; never reused). A manifest
/// naming one is refused; a trust policy naming one skips it ([`crate::trust::TrustPolicy::from_json`]).
pub const RETIRED_EXECUTION_CLASSES: [&str; 1] = ["debug-tool"];

/// File mode, taken only from the manifest.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum FileMode {
    #[serde(rename = "0444")]
    ReadOnly,
    #[serde(rename = "0555")]
    Executable,
}

/// Per-file encoding.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Encoding {
    None,
    Zstd,
}

/// Entrypoint kind.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum EntrypointKind {
    Service,
    Worker,
    Tool,
}

/// Inventory format.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum InventoryFormat {
    CyclonedxJson,
    SpdxJson,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Publisher {
    pub id: String,
    pub display: String,
}

/// `target.deployment_profile` and the node's profile (SEAM-19 §3.28; absent in a manifest = `bluefield`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum DeploymentProfile {
    #[default]
    Bluefield,
    GenericHost,
}

impl DeploymentProfile {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Bluefield => "bluefield",
            Self::GenericHost => "generic-host",
        }
    }
}

/// The closed list of `target.triple` values (SEAM-19 0.16 §3.14, §3.28.2) and the facts keyed by each.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TargetTriple {
    Aarch64,
    X86_64,
}

impl TargetTriple {
    /// `None` for any triple outside the closed list (step 3 refuses it).
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "aarch64-unknown-linux-gnu" => Some(Self::Aarch64),
            "x86_64-unknown-linux-gnu" => Some(Self::X86_64),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Aarch64 => "aarch64-unknown-linux-gnu",
            Self::X86_64 => "x86_64-unknown-linux-gnu",
        }
    }

    /// ELF `e_machine` an entrypoint for this triple must carry (step 5).
    pub fn elf_machine(self) -> u16 {
        match self {
            Self::Aarch64 => 183,
            Self::X86_64 => 62,
        }
    }

    /// The one glibc loader an entrypoint for this triple may name in `PT_INTERP` (step 9).
    pub fn elf_loader(self) -> &'static [u8] {
        match self {
            Self::Aarch64 => b"/lib/ld-linux-aarch64.so.1",
            Self::X86_64 => b"/lib64/ld-linux-x86-64.so.2",
        }
    }

    /// Human name of the architecture in refusal details.
    pub fn arch_name(self) -> &'static str {
        match self {
            Self::Aarch64 => "AArch64",
            Self::X86_64 => "x86-64",
        }
    }

    /// The `generic-host` host class of a node with this triple (SEAM-19 §3.28.1).
    pub fn generic_host_class(self) -> &'static str {
        match self {
            Self::Aarch64 => "generic-aarch64-nvme",
            Self::X86_64 => "generic-x86_64-nvme",
        }
    }

    /// Whether (profile, triple) is one of the three allowed pairs (SEAM-19 §3.28.2).
    pub fn pair_allowed(self, profile: DeploymentProfile) -> bool {
        matches!(
            (profile, self),
            (DeploymentProfile::Bluefield, Self::Aarch64)
                | (DeploymentProfile::GenericHost, Self::Aarch64)
                | (DeploymentProfile::GenericHost, Self::X86_64)
        )
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TargetSpec {
    pub triple: String,
    /// SEAM-19 0.16: absent = `bluefield`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deployment_profile: Option<DeploymentProfile>,
    pub cpu_features: Vec<String>,
    pub glibc_max: String,
    pub kernel_min: String,
    pub os: Vec<String>,
    pub bsp: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub doca: Option<String>,
    pub cards: Vec<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AbiSpec {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sdk: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub worker_rpc: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider_abi: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mgmt_api: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub supervisor: Option<String>,
}

impl AbiSpec {
    /// `(name, version)` pairs that are declared.
    pub fn declared(&self) -> Vec<(&'static str, &str)> {
        [
            ("sdk", &self.sdk),
            ("worker_rpc", &self.worker_rpc),
            ("provider_abi", &self.provider_abi),
            ("mgmt_api", &self.mgmt_api),
            ("supervisor", &self.supervisor),
        ]
        .into_iter()
        .filter_map(|(k, v)| v.as_deref().map(|v| (k, v)))
        .collect()
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Entrypoint {
    pub name: String,
    pub path: String,
    pub kind: EntrypointKind,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UnitFile {
    pub unit: String,
    pub path: String,
    pub sha256: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileEntry {
    pub path: String,
    pub size: u64,
    pub sha256: String,
    pub mode: FileMode,
    pub encoding: Encoding,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stored_size: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stored_sha256: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Dependency {
    pub name: String,
    pub artifact_kind: ArtifactKind,
    pub artifact_digest: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResourceRequest {
    pub memory_bytes: u64,
    pub memlock_bytes: u64,
    pub cpu_milli: u64,
    pub hugepages_2m: u64,
    pub disk_bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workers: Option<u64>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConfigRef {
    pub descriptor_path: String,
    pub schema_sha256: String,
}

/// One build record named by the manifest (INV-DEP-51).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BuildRecordRef {
    pub entrypoint: String,
    pub path: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BuildRef {
    pub source_revision: String,
    pub source_tree_sha256: String,
    pub lockfile_sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub toolchain_rustc: Option<String>,
    pub records: Vec<BuildRecordRef>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InventoryRef {
    pub path: String,
    pub format: InventoryFormat,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum QualificationKind {
    Test,
    Qualification,
    Benchmark,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QualificationRef {
    pub kind: QualificationKind,
    #[serde(rename = "ref")]
    pub reference: String,
    pub digest: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LicenseInfo {
    pub spdx: String,
    pub redistribution: bool,
}

/// One `extensions` entry (same shape as SEAM-16's, INV-EXT-75).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManifestExtension {
    pub critical: bool,
    pub value: Value,
}

/// The manifest core, `deny_unknown_fields` (SEAM-19 §3.14 sketch).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ArtifactManifest {
    pub schema: String,
    pub artifact_kind: ArtifactKind,
    pub name: String,
    pub version: String,
    pub release_id: String,
    pub publisher: Publisher,
    pub execution_class: ExecutionClass,
    pub target: TargetSpec,
    pub abi: AbiSpec,
    #[serde(default)]
    pub entrypoints: Vec<Entrypoint>,
    #[serde(default)]
    pub units: Vec<UnitFile>,
    pub files: Vec<FileEntry>,
    pub dependencies: Vec<Dependency>,
    pub privileges: Map<String, Value>,
    pub resources: ResourceRequest,
    pub config: ConfigRef,
    pub build: BuildRef,
    pub sbom: InventoryRef,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vex: Option<InventoryRef>,
    #[serde(default)]
    pub qualification_refs: Vec<QualificationRef>,
    pub license: LicenseInfo,
    pub development_only: bool,
    pub security_version: u32,
    pub total_size_bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub extension: Option<Map<String, Value>>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub extensions: BTreeMap<String, ManifestExtension>,
}

// ---------------------------------------------------------------------------------------------------- pattern checks

fn ascii_set(s: &str, extra: &[u8]) -> bool {
    s.bytes()
        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || extra.contains(&c))
}

/// `^[a-z0-9-]{1,64}$`
pub(crate) fn name_ok(s: &str) -> bool {
    (1..=64).contains(&s.len()) && ascii_set(s, b"-")
}

/// `^[a-z0-9][a-z0-9.-]{0,63}$` (publisher id)
pub(crate) fn publisher_id_ok(s: &str) -> bool {
    (1..=64).contains(&s.len())
        && s.bytes()
            .next()
            .is_some_and(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
        && ascii_set(s, b".-")
}

/// `^[a-z0-9][a-z0-9._-]{0,63}$` (key IDs, extension names)
pub(crate) fn key_id_ok(s: &str) -> bool {
    (1..=64).contains(&s.len())
        && s.bytes()
            .next()
            .is_some_and(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
        && ascii_set(s, b"._-")
}

/// `^[A-Za-z0-9._:+-]{1,128}$`
fn release_id_ok(s: &str) -> bool {
    (1..=128).contains(&s.len())
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"._:+-".contains(&c))
}

fn numeric_ident(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|c| c.is_ascii_digit()) && (s == "0" || !s.starts_with('0'))
}

/// SemVer 2.0 (the schema's pattern), at most 128 bytes.
pub(crate) fn semver_ok(s: &str) -> bool {
    if s.len() > 128 {
        return false;
    }
    let (core_pre, build) = match s.split_once('+') {
        Some((a, b)) => (a, Some(b)),
        None => (s, None),
    };
    let (core, pre) = match core_pre.split_once('-') {
        Some((a, b)) => (a, Some(b)),
        None => (core_pre, None),
    };
    let parts: Vec<&str> = core.split('.').collect();
    if parts.len() != 3 || !parts.iter().all(|p| numeric_ident(p)) {
        return false;
    }
    let alnum_ident =
        |p: &str| !p.is_empty() && p.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-');
    let pre_ok = pre.is_none_or(|pre| {
        pre.split('.')
            .all(|p| alnum_ident(p) && (numeric_ident(p) || !p.bytes().all(|c| c.is_ascii_digit())))
    });
    let build_ok = build.is_none_or(|b| b.split('.').all(alnum_ident));
    pre_ok && build_ok
}

fn dotted(s: &str, parts: usize, max_digits: usize, first: Option<&str>) -> bool {
    let p: Vec<&str> = s.split('.').collect();
    p.len() == parts
        && p.iter()
            .all(|x| (1..=max_digits).contains(&x.len()) && x.bytes().all(|c| c.is_ascii_digit()))
        && first.is_none_or(|f| p.first() == Some(&f))
}

/// `^[a-z0-9_+.-]{1,32}$`
fn cpu_feature_ok(s: &str) -> bool {
    (1..=32).contains(&s.len()) && ascii_set(s, b"_+.-")
}

/// Whether `s` is a valid manifest `target.os` value (`^[a-z0-9][a-z0-9.+-]{0,63}$`, e.g. `ubuntu-24.04`). The one
/// validator of that form: the agent's probe builds `PlatformFacts.os` and checks it here (SEAM-19 §3.27, 0.29), so
/// a probed value and a manifest value obey the same grammar.
#[must_use]
pub fn valid_target_os(s: &str) -> bool {
    os_ok(s)
}

/// `^[a-z0-9][a-z0-9.+-]{0,63}$`
fn os_ok(s: &str) -> bool {
    (1..=64).contains(&s.len())
        && s.bytes()
            .next()
            .is_some_and(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
        && ascii_set(s, b".+-")
}

/// `^[A-Za-z0-9][A-Za-z0-9.+-]{0,63}$`
fn label_ok(s: &str) -> bool {
    (1..=64).contains(&s.len())
        && s.bytes().next().is_some_and(|c| c.is_ascii_alphanumeric())
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || b".+-".contains(&c))
}

/// `^[A-Za-z0-9@._-]{1,128}\.(service|socket|slice|path)$`
fn unit_ok(s: &str) -> bool {
    let Some((stem, ext)) = s.rsplit_once('.') else {
        return false;
    };
    ["service", "socket", "slice", "path"].contains(&ext)
        && (1..=128).contains(&stem.len())
        && stem
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"@._-".contains(&c))
}

fn check(ok: bool, what: &str) -> Result<(), String> {
    if ok {
        Ok(())
    } else {
        Err(format!("{what} does not match the schema"))
    }
}

fn items<T>(v: &[T], max: usize, what: &str, f: impl Fn(&T) -> bool) -> Result<(), String> {
    check(v.len() <= max, what)?;
    v.iter().try_for_each(|x| check(f(x), what))
}

impl ArtifactManifest {
    /// The schema's pattern, range and bound checks that serde types do not express (step 3).
    pub fn validate_schema(&self) -> Result<(), String> {
        check(self.schema == MANIFEST_SCHEMA, "schema")?;
        check(name_ok(&self.name), "name")?;
        check(semver_ok(&self.version), "version")?;
        check(release_id_ok(&self.release_id), "release_id")?;
        check(publisher_id_ok(&self.publisher.id), "publisher.id")?;
        check(
            (1..=128).contains(&self.publisher.display.chars().count()),
            "publisher.display",
        )?;
        let t = &self.target;
        check(TargetTriple::parse(&t.triple).is_some(), "target.triple")?;
        items(&t.cpu_features, 64, "target.cpu_features", |s| {
            cpu_feature_ok(s)
        })?;
        check(dotted(&t.glibc_max, 2, 3, Some("2")), "target.glibc_max")?;
        check(dotted(&t.kernel_min, 2, 3, None), "target.kernel_min")?;
        items(&t.os, 16, "target.os", |s| os_ok(s))?;
        items(&t.bsp, 16, "target.bsp", |s| label_ok(s))?;
        items(&t.cards, 16, "target.cards", |s| label_ok(s))?;
        if let Some(d) = &t.doca {
            check(
                d.split('.').count() == 3
                    && d.split('.')
                        .all(|x| !x.is_empty() && x.bytes().all(|c| c.is_ascii_digit())),
                "target.doca",
            )?;
        }
        for (k, v) in self.abi.declared() {
            check(dotted(v, 2, 5, None), &format!("abi.{k}"))?;
        }
        items(&self.entrypoints, 64, "entrypoints", |e| {
            name_ok(&e.name) && path_ok(&e.path)
        })?;
        items(&self.units, 64, "units", |u| {
            unit_ok(&u.unit) && path_ok(&u.path) && parse_hex64(&u.sha256).is_some()
        })?;
        check(
            !self.files.is_empty() && self.files.len() <= MAX_FILES,
            "files",
        )?;
        for f in &self.files {
            check(path_ok(&f.path), "files[].path")?;
            check(f.size <= MAX_ARTIFACT_BYTES, "files[].size")?;
            check(parse_hex64(&f.sha256).is_some(), "files[].sha256")?;
            check(
                f.stored_size.is_none_or(|s| s <= MAX_ARTIFACT_BYTES),
                "files[].stored_size",
            )?;
            check(
                f.stored_sha256
                    .as_deref()
                    .is_none_or(|s| parse_hex64(s).is_some()),
                "files[].stored_sha256",
            )?;
        }
        items(&self.dependencies, 256, "dependencies", |d| {
            name_ok(&d.name) && parse_artifact_digest(&d.artifact_digest).is_some()
        })?;
        let r = &self.resources;
        for v in [
            r.memory_bytes,
            r.memlock_bytes,
            r.cpu_milli,
            r.hugepages_2m,
            r.disk_bytes,
            r.workers.unwrap_or(0),
        ] {
            check(v <= MAX_SAFE_INTEGER, "resources")?;
        }
        check(
            path_ok(&self.config.descriptor_path)
                && parse_hex64(&self.config.schema_sha256).is_some(),
            "config",
        )?;
        let b = &self.build;
        check(
            b.source_revision.len() == 40
                && b.source_revision
                    .bytes()
                    .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c)),
            "build.source_revision",
        )?;
        check(
            parse_hex64(&b.source_tree_sha256).is_some()
                && parse_hex64(&b.lockfile_sha256).is_some(),
            "build digests",
        )?;
        check(
            b.toolchain_rustc
                .as_deref()
                .is_none_or(|s| (1..=1024).contains(&s.chars().count())),
            "build.toolchain_rustc",
        )?;
        items(&b.records, 64, "build.records", |r| {
            name_ok(&r.entrypoint) && path_ok(&r.path)
        })?;
        check(path_ok(&self.sbom.path), "sbom.path")?;
        check(
            self.vex.as_ref().is_none_or(|v| path_ok(&v.path)),
            "vex.path",
        )?;
        items(&self.qualification_refs, 64, "qualification_refs", |q| {
            (1..=512).contains(&q.reference.chars().count())
                && parse_artifact_digest(&q.digest).is_some()
        })?;
        check(
            (1..=256).contains(&self.license.spdx.chars().count()),
            "license.spdx",
        )?;
        check(
            self.total_size_bytes <= MAX_ARTIFACT_BYTES,
            "total_size_bytes",
        )?;
        check(
            self.extensions.len() <= 64 && self.extensions.keys().all(|k| key_id_ok(k)),
            "extensions",
        )?;
        Ok(())
    }

    /// The step 3 cross-references (shared by the verifier and the writer, so the writer never produces an artifact
    /// its own verifier refuses): no unknown critical extension, `extension` only on `plugin`/`provider`, every
    /// referenced path listed in `files`, entrypoints `0555`, `toolchain_rustc` when records exist, and every record
    /// naming an existing entrypoint.
    pub fn validate_references(&self) -> Result<(), String> {
        if let Some((name, _)) = self.extensions.iter().find(|(_, x)| x.critical) {
            return Err(format!("unknown critical extension {name}"));
        }
        if self.extension.is_some()
            && !matches!(
                self.artifact_kind,
                ArtifactKind::Plugin | ArtifactKind::Provider
            )
        {
            return Err("extension object on a non-extension artifact".into());
        }
        let listed: BTreeMap<&str, &FileEntry> =
            self.files.iter().map(|f| (f.path.as_str(), f)).collect();
        let mut refs: Vec<&str> = self.entrypoints.iter().map(|e| e.path.as_str()).collect();
        refs.extend(self.build.records.iter().map(|r| r.path.as_str()));
        refs.extend([
            self.sbom.path.as_str(),
            self.config.descriptor_path.as_str(),
        ]);
        refs.extend(self.units.iter().map(|u| u.path.as_str()));
        refs.extend(self.vex.iter().map(|v| v.path.as_str()));
        if let Some(r) = refs.iter().find(|r| !listed.contains_key(**r)) {
            return Err(format!("{r} is not listed in files"));
        }
        if let Some(e) = self.entrypoints.iter().find(|e| {
            listed
                .get(e.path.as_str())
                .is_some_and(|f| f.mode != FileMode::Executable)
        }) {
            return Err(format!("entrypoint {} is not 0555", e.path));
        }
        if !self.build.records.is_empty() && self.build.toolchain_rustc.is_none() {
            return Err("build.toolchain_rustc missing".into());
        }
        if let Some(r) = self.build.records.iter().find(|r| {
            !self.entrypoints.iter().any(|e| e.name == r.entrypoint)
                    // the SEAM-19 owner's ruling (A) (nv-stx, 23 November 2026): a native-dependency has no entrypoint, so
                    // its one (cdylib) record names the artifact; the verifier binds it to the one `lib/*.so`
                    && !(self.artifact_kind == ArtifactKind::NativeDependency
                        && self.entrypoints.is_empty()
                        && r.entrypoint == self.name)
        }) {
            return Err(format!("record for unknown entrypoint {}", r.entrypoint));
        }
        Ok(())
    }
}

/// The shape of `files[]` that step 2 needs before the full schema (container spec §3).
#[derive(Clone, Debug)]
pub(crate) struct FileShape {
    pub(crate) path: String,
    pub(crate) size: u64,
    pub(crate) zstd: bool,
    pub(crate) stored_size: u64,
}

/// Extracts the file shapes from the raw manifest value, or `None` if the table is malformed (step 2).
pub(crate) fn file_shapes(m: &Value) -> Option<Vec<FileShape>> {
    let files = m.get("files")?.as_array()?;
    if files.is_empty() || files.len() > MAX_FILES {
        return None;
    }
    files
        .iter()
        .map(|f| {
            let path = f.get("path")?.as_str()?.to_owned();
            let size = f.get("size")?.as_u64()?;
            let zstd = match f.get("encoding")?.as_str()? {
                "none" => false,
                "zstd" => true,
                _ => return None,
            };
            let stored_size = if zstd {
                f.get("stored_size")?.as_u64()?
            } else {
                size
            };
            Some(FileShape {
                path,
                size,
                zstd,
                stored_size,
            })
        })
        .collect()
}

/// Paths that the verifier buffers in full while streaming (build records) or in part (entrypoint ELF headers),
/// read from the raw value before the typed parse (a malformed manifest fails step 3 later anyway).
pub(crate) fn buffered_paths(m: &Value) -> (Vec<String>, Vec<String>) {
    let strs = |arr: Option<&Value>, key: &str| -> Vec<String> {
        arr.and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(|x| x.get(key).and_then(Value::as_str).map(str::to_owned))
                    .collect()
            })
            .unwrap_or_default()
    };
    (
        strs(m.get("build").and_then(|b| b.get("records")), "path"),
        strs(m.get("entrypoints"), "path"),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn semver_patterns() {
        for good in [
            "0.3.0",
            "1.2.3-rc.1",
            "1.0.0-alpha.beta+exp.sha.5114f85",
            "10.20.30",
            "1.0.0-0A",
        ] {
            assert!(semver_ok(good), "{good}");
        }
        for bad in [
            "1.2",
            "01.2.3",
            "1.2.3-",
            "1.2.3-01",
            "1.2.3+",
            "1.2.3-a..b",
            "v1.2.3",
        ] {
            assert!(!semver_ok(bad), "{bad}");
        }
    }

    #[test]
    fn id_patterns() {
        assert!(name_ok("nv-stx-fixture") && !name_ok("Nv") && !name_ok(""));
        assert!(key_id_ok("fixture-publisher-1") && !key_id_ok("-x") && !key_id_ok("A"));
        assert!(publisher_id_ok("dev-local") && !publisher_id_ok("dev_local"));
        assert!(unit_ok("nv-stx-provider@cp-005.service") && !unit_ok("x.timer"));
        assert!(
            dotted("2.35", 2, 3, Some("2"))
                && !dotted("3.1", 2, 3, Some("2"))
                && !dotted("2.1000", 2, 3, Some("2"))
        );
    }

    /// SEAM-19 0.16 §3.28.2: the closed triple list and the three allowed (profile, triple) pairs.
    #[test]
    fn triples_and_pairs() {
        use DeploymentProfile::{Bluefield, GenericHost};
        let a = TargetTriple::parse("aarch64-unknown-linux-gnu").unwrap();
        let x = TargetTriple::parse("x86_64-unknown-linux-gnu").unwrap();
        assert_eq!((a.elf_machine(), x.elf_machine()), (183, 62));
        assert_eq!(x.elf_loader(), b"/lib64/ld-linux-x86-64.so.2");
        assert_eq!(a.as_str(), "aarch64-unknown-linux-gnu");
        for bad in [
            "riscv64gc-unknown-linux-gnu",
            "aarch64-unknown-linux-musl",
            "",
        ] {
            assert!(TargetTriple::parse(bad).is_none(), "{bad}");
        }
        assert!(
            a.pair_allowed(Bluefield) && a.pair_allowed(GenericHost) && x.pair_allowed(GenericHost)
        );
        assert!(!x.pair_allowed(Bluefield));
    }

    /// The profile is a closed enum: an unknown value fails to parse (step 3), absent means `bluefield`.
    #[test]
    fn profile_closed_enum() {
        let base = r#""triple":"x86_64-unknown-linux-gnu","cpu_features":[],"glibc_max":"2.35","kernel_min":"6.8","os":[],"bsp":[],"cards":[]"#;
        let t: TargetSpec = serde_json::from_str(&format!(
            r#"{{{base},"deployment_profile":"generic-host"}}"#
        ))
        .unwrap();
        assert_eq!(t.deployment_profile, Some(DeploymentProfile::GenericHost));
        let t: TargetSpec = serde_json::from_str(&format!("{{{base}}}")).unwrap();
        assert_eq!(
            t.deployment_profile.unwrap_or_default(),
            DeploymentProfile::Bluefield
        );
        assert!(
            serde_json::from_str::<TargetSpec>(&format!(
                r#"{{{base},"deployment_profile":"dpu"}}"#
            ))
            .is_err()
        );
    }
}
