//! Unsigned development packages from `cargo xtask dist` outputs (WP-D1-05 task 3; SEAM-19 §3.14).
//!
//! [`dev_package_from_dist`] turns one dist output directory's bytes (binary, build record, SBOM, unsafe/FFI
//! inventory) into an unsigned manifest plus its file list, for [`crate::ArtifactWriter`]. It never signs and never
//! reads the filesystem. The publisher is the reserved `dev-local` (SEAM-19 §3.14). Every manifest value comes from
//! the build record or from the caller's explicit options; nothing is guessed (`kernel_min`, `resources` and
//! `security_version` have no SEAM-19 default).
//!
//! [`dev_package_from_debug_tool`] (WP-D1-05 task 5; SEAM-19 0.11) does the same for the GDB `gdbserver` built by
//! `offcard_build.py debug-tool`: its build note and recipe stand where a Rust build record would, and the `build`
//! block takes the 0.11 `debug-tool` meanings.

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

/// Why a dist or debug-tool output cannot become a development package.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AssembleError {
    /// The build record (or, for a debug-tool, the build note or recipe) is unreadable or lacks a field.
    Record(String),
    /// The build record does not describe this binary, describes a dirty release, or is an example record
    /// (SEAM-01 INV-WS-50: test tooling is never packaged); for a debug-tool, the note, recipe and binary disagree,
    /// or the build failed its checks.
    Binding(String),
    /// The resulting manifest does not satisfy the manifest schema or its cross-references.
    Manifest(String),
}

impl fmt::Display for AssembleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AssembleError::Record(m) => write!(f, "build record or note: {m}"),
            AssembleError::Binding(m) => {
                write!(f, "build record or note does not bind this binary: {m}")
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

/// Whether a build is development-only: a `dev` profile, any `failpoint*` feature, or the caller's choice
/// (MASTER_PLAN §9.5.13 task 3: "`development_only = true` for debug and failpoint builds").
pub fn is_development_only(profile: &str, features: &[String], force: bool) -> bool {
    force || profile == "dev" || features.iter().any(|f| f.starts_with("failpoint"))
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
    let manifest_value = json!({
        "schema": "nv-stx.artifact.v1",
        "artifact_kind": o.artifact_kind,
        "name": package,
        "version": version,
        "release_id": format!("{package}-{version}-dev-{short_rev}"),
        "publisher": {"id": DEV_PUBLISHER, "display": "local development build"},
        "execution_class": o.execution_class,
        "target": {
            "triple": text(&rec, &["target"])?,
            "cpu_features": [text(&rec, &["cpu_baseline"])?],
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

/// Where a `debug-tool` package carries its build recipe (SEAM-19 0.11 §3.14 content rule).
pub const DEBUG_RECIPE_PATH: &str = "share/debug-tool-recipe.json";
/// Where a `debug-tool` package carries the projection of its off-card build note.
pub const DEBUG_NOTE_PATH: &str = "share/debug-tool-build-note.json";
/// The build-note schema `offcard_build.py debug-tool` writes since SEAM-19 0.11 (recipe revision and digest recorded).
pub const DEBUG_NOTE_SCHEMA: &str = "nv-stx.pdk.debug-tool-build-note.v1";
/// The only `debug-tool` entrypoint the §3.14 content rule admits.
pub const DEBUG_TOOL_NAME: &str = "gdbserver";

/// The bytes of one `offcard_build.py debug-tool` output: the binary, its build note and the recipe it was built from.
pub struct DebugToolInputs<'a> {
    pub binary: &'a [u8],
    pub build_note: &'a [u8],
    pub recipe: &'a [u8],
}

/// Caller-chosen manifest values for a `debug-tool` (no SEAM-19 default exists for them).
pub struct DebugToolOptions {
    pub kernel_min: String,
    pub memory_bytes: u64,
    pub cpu_milli: u64,
    pub security_version: u32,
}

fn is_hex(s: &str, len: usize) -> bool {
    s.len() == len && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// `18.1` → `18.1.0`, `18.1.2` unchanged; anything else is refused (SEAM-19 0.11 §3.14: version padded to SemVer).
fn semver_of(upstream: &str) -> Option<String> {
    let parts: Vec<&str> = upstream.split('.').collect();
    let num = |p: &&str| {
        !p.is_empty()
            && p.bytes().all(|b| b.is_ascii_digit())
            && (p.len() == 1 || !p.starts_with('0'))
    };
    match parts.len() {
        2 if parts.iter().all(num) => Some(format!("{upstream}.0")),
        3 if parts.iter().all(num) => Some(upstream.to_owned()),
        _ => None,
    }
}

/// The highest `GLIBC_2.<n>` symbol version in the build note's facts, as the manifest's `2.<n>`.
fn glibc_max_of(versions: &[Value]) -> Result<String, AssembleError> {
    let mut best: Option<u32> = None;
    for v in versions {
        let s = v
            .as_str()
            .ok_or_else(|| AssembleError::Record("facts.glibc holds a non-string".into()))?;
        let Some(minor) = s.strip_prefix("GLIBC_2.") else {
            continue; // GLIBC_PRIVATE and similar carry no floor
        };
        let n: u32 = minor
            .parse()
            .map_err(|_| AssembleError::Record(format!("facts.glibc entry {s:?}")))?;
        best = Some(best.map_or(n, |b| b.max(n)));
    }
    best.map(|n| format!("2.{n}"))
        .ok_or_else(|| AssembleError::Record("facts.glibc names no GLIBC_2.x version".into()))
}

/// Builds the unsigned `debug-tool` manifest and file list for one `offcard_build.py debug-tool` output.
///
/// The binding is checked here before anything is assembled (SEAM-19 0.11 §3.14): the binary is the one the note
/// describes, the recipe is the one the note recorded, the note's upstream digest is the recipe's, the build passed
/// its checks and stdio qualification, and the recipe is GDB `gdbserver`. The `build` block takes the 0.11 `debug-tool`
/// meanings (`records = []`, no `toolchain_rustc`). The package carries the recipe and a projection of the note without
/// builder infrastructure facts. It never signs and never reads the filesystem.
pub fn dev_package_from_debug_tool(
    d: &DebugToolInputs<'_>,
    o: &DebugToolOptions,
) -> Result<DevPackage, AssembleError> {
    let note: Value = parse_strict(d.build_note, false)
        .map_err(|e| AssembleError::Record(format!("build note is not I-JSON: {e}")))?;
    let recipe: Value = parse_strict(d.recipe, false)
        .map_err(|e| AssembleError::Record(format!("recipe is not I-JSON: {e}")))?;
    let schema = text(&note, &["schema"])?;
    if schema != DEBUG_NOTE_SCHEMA {
        return Err(AssembleError::Record(format!(
            "build note schema {schema:?} is not {DEBUG_NOTE_SCHEMA:?} (rebuild with the current offcard_build.py)"
        )));
    }
    if text(&note, &["artifact_kind"])? != "debug-tool"
        || note.get("development_only") != Some(&Value::Bool(true))
    {
        return Err(AssembleError::Binding(
            "the build note is not a development-only debug-tool build".into(),
        ));
    }
    // a build whose own checks or stdio qualification failed is never packaged
    match note.get("problems").and_then(Value::as_array) {
        Some(p) if p.is_empty() => {}
        Some(p) => {
            return Err(AssembleError::Binding(format!(
                "the build recorded {} problem(s)",
                p.len()
            )));
        }
        None => return Err(AssembleError::Record("missing array problems".into())),
    }
    if note.get("qualification").and_then(|q| q.get("pass")) != Some(&Value::Bool(true)) {
        return Err(AssembleError::Binding(
            "the stdio qualification probe did not pass".into(),
        ));
    }
    // SEAM-19 INV-DEP-51: the note describes exactly this binary (the 0.11 debug-tool binding, as for a Rust record)
    let want = text(&note, &["facts", "sha256"])?;
    let got = hex(&sha256(d.binary));
    if want != got {
        return Err(AssembleError::Binding(format!(
            "facts.sha256 {want} != binary {got}"
        )));
    }
    let recipe_sha = hex(&sha256(d.recipe));
    if text(&note, &["recipe_sha256"])? != recipe_sha {
        return Err(AssembleError::Binding(format!(
            "recipe_sha256 differs from the recipe's {recipe_sha}"
        )));
    }
    let revision = text(&note, &["recipe_revision"])?;
    if !is_hex(revision, 40) {
        return Err(AssembleError::Record(format!(
            "recipe_revision {revision:?} is not a 40-hex commit"
        )));
    }
    if text(&recipe, &["name"])? != DEBUG_TOOL_NAME
        || text(&recipe, &["artifact_kind"])? != "debug-tool"
    {
        return Err(AssembleError::Binding(format!(
            "the recipe is not the {DEBUG_TOOL_NAME} debug-tool (SEAM-19 §3.14 content rule)"
        )));
    }
    let upstream_sha = text(&recipe, &["upstream", "sha256"])?;
    if !is_hex(upstream_sha, 64) || text(&note, &["upstream", "sha256"])? != upstream_sha {
        return Err(AssembleError::Binding(
            "the note's upstream.sha256 differs from the recipe's".into(),
        ));
    }
    let upstream_version = text(&recipe, &["upstream", "version"])?;
    let version = semver_of(upstream_version).ok_or_else(|| {
        AssembleError::Record(format!(
            "upstream version {upstream_version:?} is neither N.N nor N.N.N"
        ))
    })?;
    let glibc_max = glibc_max_of(
        note.get("facts")
            .and_then(|f| f.get("glibc"))
            .and_then(Value::as_array)
            .ok_or_else(|| AssembleError::Record("missing array facts.glibc".into()))?,
    )?;
    let short_rev = revision.get(..12).unwrap_or(revision);
    let upstream_url = text(&recipe, &["upstream", "tarball_url"])?;
    let sbom = crate::json::jcs(&json!({
        "bomFormat": "CycloneDX", "specVersion": "1.6",
        "components": [{
            "type": "application", "name": "GNU GDB gdbserver", "version": upstream_version,
            "hashes": [{"alg": "SHA-256", "content": upstream_sha}],
            "externalReferences": [{"type": "distribution", "url": upstream_url}]
        }]
    }))
    .map_err(AssembleError::Manifest)?;
    // the packaged note: build facts only, never the builder's instance, region, user or key name
    let keep = [
        "schema",
        "build_id",
        "recipe",
        "recipe_revision",
        "recipe_sha256",
        "upstream",
        "configure_flags",
        "ldflags",
        "artifact_kind",
        "development_only",
        "facts",
        "qualification",
    ];
    let mut projection = serde_json::Map::new();
    for k in keep {
        if let Some(v) = note.get(k) {
            projection.insert(k.to_owned(), v.clone());
        }
    }
    let builder = note.get("builder");
    projection.insert(
        "builder".into(),
        json!({"kind": builder.and_then(|b| b.get("kind")), "image": builder.and_then(|b| b.get("image"))}),
    );
    let note_bytes =
        crate::json::jcs(&Value::Object(projection)).map_err(AssembleError::Manifest)?;
    let entry_path = format!("bin/{DEBUG_TOOL_NAME}");
    let manifest_value = json!({
        "schema": "nv-stx.artifact.v1",
        "artifact_kind": "debug-tool",
        "name": DEBUG_TOOL_NAME,
        "version": version,
        "release_id": format!("{DEBUG_TOOL_NAME}-{version}-dev-{short_rev}"),
        "publisher": {"id": DEV_PUBLISHER, "display": "local development build"},
        "execution_class": "debug-tool",
        "target": {
            "triple": "aarch64-unknown-linux-gnu",
            "cpu_features": [], // the recipe sets no -march, so no feature beyond the triple's baseline is required
            "glibc_max": glibc_max,
            "kernel_min": o.kernel_min,
            "os": [], "bsp": [], "cards": []
        },
        "abi": {},
        "entrypoints": [{"name": DEBUG_TOOL_NAME, "path": entry_path, "kind": "tool"}],
        "files": [],
        "dependencies": [],
        "privileges": {},
        "resources": {
            "memory_bytes": o.memory_bytes, "memlock_bytes": 0, "cpu_milli": o.cpu_milli,
            "hugepages_2m": 0, "disk_bytes": 0
        },
        "config": {"descriptor_path": CONFIG_PATH, "schema_sha256": hex(&sha256(CONFIGLESS_SCHEMA))},
        // SEAM-19 OD-DEP-30: the 0.11 §3.14 debug-tool meanings, interim until SEAM-01's sibling upstream-build record
        "build": {
            "source_revision": revision,
            "source_tree_sha256": upstream_sha,
            "lockfile_sha256": recipe_sha,
            "records": []
        },
        "sbom": {"path": SBOM_PATH, "format": "cyclonedx-json"},
        "license": {"spdx": "GPL-3.0-or-later", "redistribution": false},
        "development_only": true,
        "security_version": o.security_version,
        "total_size_bytes": 0
    });
    let manifest: ArtifactManifest = serde_json::from_value(manifest_value)
        .map_err(|e| AssembleError::Manifest(e.to_string()))?;
    let files = vec![
        (entry_path, FileMode::Executable, d.binary.to_vec()),
        (
            DEBUG_RECIPE_PATH.into(),
            FileMode::ReadOnly,
            d.recipe.to_vec(),
        ),
        (DEBUG_NOTE_PATH.into(), FileMode::ReadOnly, note_bytes),
        (SBOM_PATH.into(), FileMode::ReadOnly, sbom),
        (
            CONFIG_PATH.into(),
            FileMode::ReadOnly,
            CONFIGLESS_SCHEMA.to_vec(),
        ),
    ];
    Ok(DevPackage {
        manifest,
        files,
        development_only: true,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::writer::{ArtifactWriter, WriterFile};

    const BIN: &[u8] = b"\x7fELF stand-in gdbserver bytes";

    fn recipe(name: &str, upstream_sha: &str, version: &str) -> Vec<u8> {
        serde_json::to_vec(&json!({
            "schema": "nv-stx.pdk.debug-tool-recipe.v0", "name": name, "artifact_kind": "debug-tool",
            "upstream": {"version": version, "sha256": upstream_sha,
                         "tarball_url": "https://ftp.gnu.org/gnu/gdb/gdb-18.1.tar.xz"}
        }))
        .unwrap()
    }

    fn note(recipe: &[u8], edit: impl FnOnce(&mut Value)) -> Vec<u8> {
        let mut n = json!({
            "schema": DEBUG_NOTE_SCHEMA, "build_id": "b1", "recipe": "gdbserver",
            "recipe_revision": "f1f4125b909290109c2728aae457ca3b77bcd61e",
            "recipe_sha256": hex(&sha256(recipe)), "upstream": {"version": "18.1", "sha256": "cd".repeat(32)},
            "configure_flags": ["--without-python"], "ldflags": "-static-libstdc++", "artifact_kind": "debug-tool",
            "development_only": true,
            "builder": {"name": "securedrop3-warm-build", "instance_id": "i-0", "region": "r", "user": "u",
                        "ssm_key": "/nottracked/x", "kind": "native-aarch64", "image": "img"},
            "facts": {"sha256": hex(&sha256(BIN)), "glibc": ["GLIBC_2.17", "GLIBC_2.34", "GLIBC_PRIVATE"]},
            "qualification": {"pass": true}, "problems": []
        });
        edit(&mut n);
        serde_json::to_vec(&n).unwrap()
    }

    fn opts() -> DebugToolOptions {
        DebugToolOptions {
            kernel_min: "5.15".into(),
            memory_bytes: 64 << 20,
            cpu_milli: 500,
            security_version: 1,
        }
    }

    fn pack(binary: &[u8], note: &[u8], recipe: &[u8]) -> Result<DevPackage, AssembleError> {
        dev_package_from_debug_tool(
            &DebugToolInputs {
                binary,
                build_note: note,
                recipe,
            },
            &opts(),
        )
    }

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
    }

    #[test]
    fn debug_tool_build_note_assembles_with_the_0_11_build_mapping() {
        let r = recipe("gdbserver", &"cd".repeat(32), "18.1");
        let pkg = pack(BIN, &note(&r, |_| {}), &r).expect("the passing fixture assembles");
        let m = &pkg.manifest;
        assert_eq!(m.artifact_kind, crate::manifest::ArtifactKind::DebugTool);
        assert!(pkg.development_only && m.development_only);
        assert_eq!(m.version, "18.1.0");
        assert_eq!(m.target.glibc_max, "2.34");
        assert!(m.build.records.is_empty() && m.build.toolchain_rustc.is_none());
        assert_eq!(
            m.build.source_revision,
            "f1f4125b909290109c2728aae457ca3b77bcd61e"
        );
        assert_eq!(m.build.source_tree_sha256, "cd".repeat(32));
        assert_eq!(m.build.lockfile_sha256, hex(&sha256(&r)));
        // the packaged note carries no builder infrastructure facts
        let (_, _, packed_note) = pkg
            .files
            .iter()
            .find(|(p, ..)| p == DEBUG_NOTE_PATH)
            .unwrap();
        let s = String::from_utf8(packed_note.clone()).unwrap();
        for leak in [
            "instance_id",
            "region",
            "ssm_key",
            "securedrop3",
            "\"user\"",
        ] {
            assert!(!s.contains(leak), "{leak} leaked into the package");
        }
        assert!(s.contains("native-aarch64"));
        // and the writer accepts it as a well-formed manifest
        let files: Vec<WriterFile<'_>> = pkg
            .files
            .iter()
            .map(|(path, mode, bytes)| WriterFile {
                path: path.clone(),
                mode: *mode,
                source: bytes,
            })
            .collect();
        ArtifactWriter::new(pkg.manifest.clone(), files)
            .expect("writer accepts the debug-tool manifest");
    }

    #[test]
    fn debug_tool_refusals_each_differ_from_the_passing_fixture_in_one_input() {
        let r = recipe("gdbserver", &"cd".repeat(32), "18.1");
        let ok = note(&r, |_| {});
        assert!(pack(BIN, &ok, &r).is_ok());
        // the note and the recipe are strict I-JSON: a duplicate key or a float is refused at parse
        let dup = |b: &[u8]| {
            let s = String::from_utf8(b.to_vec()).unwrap();
            s.replacen('{', "{\"dup\":1,\"dup\":1,", 1).into_bytes()
        };
        let float = |b: &[u8]| {
            let s = String::from_utf8(b.to_vec()).unwrap();
            s.replacen('{', "{\"f\":1.5,", 1).into_bytes()
        };
        for (n, rr) in [
            (dup(&ok), r.clone()),
            (float(&ok), r.clone()),
            (ok.clone(), dup(&r)),
            (ok.clone(), float(&r)),
        ] {
            assert!(
                matches!(pack(BIN, &n, &rr), Err(AssembleError::Record(m)) if m.contains("not I-JSON"))
            );
        }
        // a different binary, recipe byte or upstream digest
        assert!(matches!(
            pack(b"other", &ok, &r),
            Err(AssembleError::Binding(_))
        ));
        let mut r2 = r.clone();
        r2.push(b' ');
        assert!(matches!(
            pack(BIN, &ok, &r2),
            Err(AssembleError::Binding(_))
        ));
        let r_up = recipe("gdbserver", &"ee".repeat(32), "18.1");
        let n_up = note(&r_up, |_| {});
        assert!(matches!(
            pack(BIN, &n_up, &r_up),
            Err(AssembleError::Binding(_))
        ));
        // not gdbserver
        let r_other = recipe("lldb-server", &"cd".repeat(32), "18.1");
        assert!(pack(BIN, &note(&r_other, |_| {}), &r_other).is_err());
        // note-side refusals
        // (what, JSON pointer into the note, the one changed value)
        let cases = [
            (
                "old schema",
                "/schema",
                json!("nv-stx.pdk.debug-tool-build-note.v0"),
            ),
            ("not dev-only", "/development_only", json!(false)),
            ("wrong kind", "/artifact_kind", json!("core")),
            (
                "problems",
                "/problems",
                json!(["libpython strings present"]),
            ),
            ("probe failed", "/qualification/pass", json!(false)),
            ("short revision", "/recipe_revision", json!("f1f4125")),
            ("no glibc floor", "/facts/glibc", json!(["GLIBC_PRIVATE"])),
        ];
        for (what, ptr, value) in cases {
            let bad = note(&r, |n| *n.pointer_mut(ptr).expect("fixture field") = value);
            assert!(pack(BIN, &bad, &r).is_err(), "{what} must be refused");
        }
        // a version that is not N.N or N.N.N
        let r_v = recipe("gdbserver", &"cd".repeat(32), "18");
        assert!(pack(BIN, &note(&r_v, |_| {}), &r_v).is_err());
        assert_eq!(semver_of("18.1.2").as_deref(), Some("18.1.2"));
        assert_eq!(semver_of("18.01"), None);
    }
}
