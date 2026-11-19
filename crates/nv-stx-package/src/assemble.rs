//! Unsigned development packages from `cargo xtask dist` outputs (WP-D1-05 task 3; SEAM-19 §3.14).
//!
//! [`dev_package_from_dist`] turns one dist output directory's bytes (binary, build record, SBOM, unsafe/FFI
//! inventory) into an unsigned manifest plus its file list, for [`crate::ArtifactWriter`]. It never signs and never
//! reads the filesystem. The publisher is the reserved `dev-local` (SEAM-19 §3.14). Every manifest value comes from
//! the build record or from the caller's explicit options; nothing is guessed (`kernel_min`, `resources` and
//! `security_version` have no SEAM-19 default).

use crate::digest::{hex, sha256};
use crate::json::parse_strict;
use crate::manifest::{ArtifactManifest, FileMode};
use serde_json::{Value, json};
use std::fmt;

/// The reserved publisher of unsigned development builds (SEAM-19 §3.14).
pub const DEV_PUBLISHER: &str = "dev-local";

/// The configless descriptor: an empty object schema that admits no key (the SEAM-16 INV-EXT-45 form).
pub const CONFIGLESS_SCHEMA: &[u8] = br#"{"additionalProperties":false,"type":"object"}"#;

/// The packed configless `ReleaseDescriptor` (SEAM-17 §3.16.2 packed form, D1) of `package_id` with one scope, and its
/// 32-byte `schema_digest`: SHA-256 over JCS(`scopes`). The manifest's `config.schema_sha256` is that digest as bare
/// lowercase hex (SEAM-19 §3.14 `config`, D2), and SEAM-16 V9 checks both.
pub fn configless_release_descriptor(
    package_id: &str,
    scope: &str,
) -> Result<(Vec<u8>, crate::digest::Sha256Bytes), String> {
    let schema: Value = serde_json::from_slice(CONFIGLESS_SCHEMA).map_err(|e| e.to_string())?;
    // D1: sorted by ConfigScope declaration order, duplicates refused; one scope here, so the order is trivially kept
    let scopes = json!([{"scope": scope, "schema": schema}]);
    let digest = sha256(&crate::json::jcs(&scopes)?);
    // the packed form never carries release_id or artifact_digest; the installer fills them (SEAM-17 §3.16.2)
    let d = json!({
        "descriptor_version": "1",
        "schema_version": "1",
        "schema_digest": format!("sha256:{}", hex(&digest)),
        "package_id": package_id,
        "required_features": [],
        "scopes": scopes,
        "fields": [],
        "callbacks": [],
        "configless": true,
    });
    Ok((crate::json::jcs(&d)?, digest))
}

/// Package paths inside the `.nvx`.
pub const BUILD_RECORD_PATH: &str = "share/build-record.v1.json";
/// SBOM path inside the `.nvx`.
pub const SBOM_PATH: &str = "share/sbom.cdx.json";
/// Unsafe/FFI inventory path inside the `.nvx`.
pub const UNSAFE_INVENTORY_PATH: &str = "share/unsafe-inventory.json";
/// Configuration descriptor path inside the `.nvx`.
pub const CONFIG_PATH: &str = "share/config.schema.json";

/// The files of one `cargo xtask dist` output directory.
pub struct DistInputs<'a> {
    /// Artifact (binary) name: the directory name and the binary's file name.
    pub artifact: &'a str,
    pub binary: &'a [u8],
    pub build_record: &'a [u8],
    pub sbom: &'a [u8],
    pub unsafe_inventory: &'a [u8],
}

/// The caller's declarations: values the build record cannot supply.
#[derive(Clone, Debug)]
pub struct DevPackOptions {
    pub artifact_kind: String,
    pub execution_class: String,
    /// `tool`, `service` or `worker`.
    pub entry_kind: String,
    /// Minimum kernel, `major.minor`.
    pub kernel_min: String,
    pub memory_bytes: u64,
    pub cpu_milli: u64,
    pub security_version: u32,
    pub license_spdx: String,
    /// Mark the package development-only even for a release build.
    pub force_development_only: bool,
}

/// An assembled, unsigned development package: the manifest template and the files in their `.nvx` order.
pub struct DevPackage {
    pub manifest: ArtifactManifest,
    pub files: Vec<(String, FileMode, Vec<u8>)>,
    pub development_only: bool,
}

/// Why a dist output cannot become a development package.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AssembleError {
    /// The build record is unreadable or lacks a field.
    Record(String),
    /// The build record does not describe this binary, describes a dirty release, or is an example record
    /// (SEAM-01 INV-WS-50: test tooling is never packaged).
    Binding(String),
    /// The resulting manifest does not satisfy the manifest schema or its cross-references.
    Manifest(String),
}

impl fmt::Display for AssembleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AssembleError::Record(m) => write!(f, "build record: {m}"),
            AssembleError::Binding(m) => {
                write!(f, "build record does not bind this binary: {m}")
            }
            AssembleError::Manifest(m) => write!(f, "manifest: {m}"),
        }
    }
}

impl std::error::Error for AssembleError {}

fn text<'v>(v: &'v Value, path: &[&str]) -> Result<&'v str, AssembleError> {
    path.iter()
        .try_fold(v, |acc, k| acc.get(*k))
        .and_then(Value::as_str)
        .ok_or_else(|| AssembleError::Record(format!("missing string {}", path.join("."))))
}

/// Whether a build is development-only: a `dev` profile, any `failpoint*` feature or `dev-failpoints` (the agent's
/// feature, per SEAM-17 §3.18.6; WP-D1-11), or the caller's choice (MASTER_PLAN §9.5.13 task 3: "`development_only =
/// true` for debug and failpoint builds").
pub fn is_development_only(profile: &str, features: &[String], force: bool) -> bool {
    force
        || profile == "dev"
        || features
            .iter()
            .any(|f| f.starts_with("failpoint") || f == "dev-failpoints")
}

/// Builds the unsigned manifest and the file list for one dist output (see the module doc).
pub fn dev_package_from_dist(
    d: &DistInputs<'_>,
    o: &DevPackOptions,
) -> Result<DevPackage, AssembleError> {
    // the same strict I-JSON parse the verifier applies at step 4 (null allowed: records carry `native_sdk: null`), so
    // `pack` refuses a duplicate key, a float or a noncharacter here rather than at its self-verify
    let rec: Value = parse_strict(d.build_record, true)
        .map_err(|e| AssembleError::Record(format!("not I-JSON: {e}")))?;
    let package = text(&rec, &["package"])?;
    let version = text(&rec, &["version"])?;
    let profile = text(&rec, &["profile"])?;
    let revision = text(&rec, &["source", "revision"])?;
    let artifact = text(&rec, &["artifact"])?;
    if artifact != d.artifact {
        return Err(AssembleError::Binding(format!(
            "record names artifact {artifact:?}, the dist directory holds {:?}",
            d.artifact
        )));
    }
    // SEAM-01 INV-WS-50: an `xtask dist --example` record is test tooling and is never packaged. This is the
    // build record's own `artifact_kind` (bin | example, `bin` when absent), not the manifest's
    // `DevPackOptions::artifact_kind` (core, plugin, ...); a value outside the enum is a malformed record, never `bin`.
    let record_kind = match rec.get("artifact_kind") {
        None => "bin",
        Some(v) => v
            .as_str()
            .ok_or_else(|| AssembleError::Record("artifact_kind is not a string".into()))?,
    };
    match record_kind {
        "bin" => {}
        "example" => {
            return Err(AssembleError::Binding(
                "an example build record (artifact_kind = \"example\") is test tooling and is never \
                 packaged (SEAM-01 INV-WS-50)"
                    .into(),
            ));
        }
        other => {
            return Err(AssembleError::Record(format!(
                "artifact_kind {other:?} is neither \"bin\" nor \"example\""
            )));
        }
    }
    // SEAM-19 INV-DEP-51: the record must describe exactly this binary (the writer checks only the manifest's own
    // cross-references, so the content binding is checked here; the self-verify repeats it at step 4)
    let want = text(&rec, &["binary", "sha256"])?;
    let got = hex(&sha256(d.binary));
    if want != got {
        return Err(AssembleError::Binding(format!(
            "binary.sha256 {want} != {got}"
        )));
    }
    let dirty = rec
        .get("source")
        .and_then(|s| s.get("dirty"))
        .and_then(Value::as_bool)
        .ok_or_else(|| AssembleError::Record("missing bool source.dirty".into()))?;
    if profile == "release" && dirty {
        // the same rule xtask applies to its own records
        return Err(AssembleError::Binding(
            "a release build from a dirty tree".into(),
        ));
    }
    let features: Vec<String> = rec
        .get("features")
        .and_then(Value::as_array)
        .ok_or_else(|| AssembleError::Record("missing array features".into()))?
        .iter()
        .map(|f| f.as_str().map(str::to_owned))
        .collect::<Option<_>>()
        .ok_or_else(|| AssembleError::Record("non-string feature".into()))?;
    let development_only = is_development_only(profile, &features, o.force_development_only);
    let glibc = text(&rec, &["binary", "glibc_max"])?;
    let glibc_max = glibc.strip_prefix("GLIBC_").unwrap_or(glibc);
    let short_rev = revision
        .get(..12)
        .ok_or_else(|| AssembleError::Record("source.revision shorter than 12".into()))?;
    let entry_path = format!("bin/{artifact}");
    // the record's baseline is one comma-joined list (x86_64: `fxsr,sse,sse2`); the manifest lists each feature, as
    // xtask's core packager does (`tools/xtask/src/core_nvx.rs`)
    let cpu_features: Vec<&str> = text(&rec, &["cpu_baseline"])?
        .split(',')
        .filter(|s| !s.is_empty())
        .collect();
    let mut manifest_value = json!({
        "schema": "nv-stx.artifact.v1",
        "artifact_kind": o.artifact_kind,
        "name": package,
        "version": version,
        "release_id": format!("{package}-{version}-dev-{short_rev}"),
        "publisher": {"id": DEV_PUBLISHER, "display": "local development build"},
        "execution_class": o.execution_class,
        "target": {
            "triple": text(&rec, &["target"])?,
            "cpu_features": cpu_features,
            "glibc_max": glibc_max,
            "kernel_min": o.kernel_min,
            "os": [], "bsp": [], "cards": []
        },
        "abi": {},
        "entrypoints": [{"name": artifact, "path": entry_path, "kind": o.entry_kind}],
        "files": [],
        "dependencies": [],
        "privileges": {},
        "resources": {
            "memory_bytes": o.memory_bytes, "memlock_bytes": 0, "cpu_milli": o.cpu_milli,
            "hugepages_2m": 0, "disk_bytes": 0
        },
        "config": {"descriptor_path": CONFIG_PATH, "schema_sha256": hex(&sha256(CONFIGLESS_SCHEMA))},
        "build": {
            "source_revision": revision,
            "source_tree_sha256": text(&rec, &["source", "tree_sha256"])?,
            "lockfile_sha256": text(&rec, &["lockfile_sha256"])?,
            "toolchain_rustc": text(&rec, &["toolchain", "rustc"])?,
            "records": [{"entrypoint": artifact, "path": BUILD_RECORD_PATH}]
        },
        "sbom": {"path": SBOM_PATH, "format": "cyclonedx-json"},
        "license": {"spdx": o.license_spdx, "redistribution": false},
        "development_only": development_only,
        "security_version": o.security_version,
        "total_size_bytes": 0
    });
    // Per SEAM-19 §3.28, the manifest's `target.deployment_profile` is the build record's (absent in both = `bluefield`),
    // which the verifier requires equal at step 4 (`build record deployment_profile differs from the manifest`); a
    // generic-host record therefore packs a generic-host artifact, as `xtask package-core` does for the core
    match rec.get("deployment_profile") {
        None => {}
        Some(Value::String(p)) => {
            if let Some(t) = manifest_value
                .get_mut("target")
                .and_then(Value::as_object_mut)
            {
                t.insert("deployment_profile".to_owned(), json!(p));
            }
        }
        Some(_) => {
            return Err(AssembleError::Record(
                "deployment_profile is not a string".into(),
            ));
        }
    }
    let manifest: ArtifactManifest = serde_json::from_value(manifest_value)
        .map_err(|e| AssembleError::Manifest(e.to_string()))?;
    let files = vec![
        (entry_path, FileMode::Executable, d.binary.to_vec()),
        (
            BUILD_RECORD_PATH.into(),
            FileMode::ReadOnly,
            d.build_record.to_vec(),
        ),
        (SBOM_PATH.into(), FileMode::ReadOnly, d.sbom.to_vec()),
        (
            UNSAFE_INVENTORY_PATH.into(),
            FileMode::ReadOnly,
            d.unsafe_inventory.to_vec(),
        ),
        (
            CONFIG_PATH.into(),
            FileMode::ReadOnly,
            CONFIGLESS_SCHEMA.to_vec(),
        ),
    ];
    Ok(DevPackage {
        manifest,
        files,
        development_only,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn development_only_rule() {
        assert!(is_development_only("dev", &[], false));
        assert!(is_development_only(
            "release",
            &["failpoints".into()],
            false
        ));
        assert!(is_development_only("release", &[], true));
        assert!(!is_development_only("release", &["tls".into()], false));
        // WP-D1-11: the agent's `dev-failpoints` marks the build; a name that only contains the word does not
        assert!(is_development_only(
            "release",
            &["dev-failpoints".into()],
            false
        ));
        assert!(!is_development_only(
            "release",
            &["no-dev-failpoints-here".into()],
            false
        ));
    }
}
