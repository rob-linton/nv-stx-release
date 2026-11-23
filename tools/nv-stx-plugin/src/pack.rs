//! `pack --dir <project> --target <t>` without `--build-only` (WP-D1-06 task 4 slice 3): the author manifest
//! (slice 1), the build (slice 2b), then one unsigned development `.nvx` in SEAM-16 §3.5's payload layout, written only
//! after the development-mode self-verify passes (`main::write_package`).
//!
//! The self-verify runs SEAM-19 steps 2-14 in development mode, with SEAM-16 V8-V12 at step 8 under node authority and
//! the interim node ceilings (the capability registry and SEAM-16 §3.30's sandbox maxima, `Ceilings::interim_node`;
//! `main::write_package`). A package any check refuses is never written.
//!
//! `--release --dist <dir> --trust-policy <f>` (S4.23 T2 P4; [`run_release`]) packs a prebuilt dist output of the
//! project (the aarch64 builder's, so the card never compiles) as the unsigned release `.nvx` and its
//! `signing-request.json`. This is `pack`'s form rather than a `cargo xtask package-plugin`: the plugin's `extension`
//! is derived here from the author manifest ([`assemble_plugin`], `check.rs`), and xtask may link only nv-stx-testkit,
//! nv-stx-build and nv-stx-package (`check-layers`, SEAM-01 INV-WS-56), so the request writer moved to
//! `nv_stx_package::signing_request` instead and both packagers share it.

use crate::build::{BuildArgs, parse_build, run_build};
use crate::check::DeclaredCallback;
use crate::failure::Failure;
use nv_stx_errors::ErrorKind;
use nv_stx_package::assemble::{
    AssembleError, CONFIGLESS_SCHEMA, DevPackOptions, DevPackage, DistInputs,
    configless_release_descriptor, dev_package_from_dist,
};
use nv_stx_package::digest::hex;
use nv_stx_package::extension::manifest::{CallbackBudget, CallbackDecl, CallbackKind, SchemaRef};
use nv_stx_package::manifest::FileMode;
use nv_stx_package::signing_request::{UnsignedRelease, identities, unsigned_release};
use nv_stx_package::{
    AbiBasis, AdmissionMode, ArtifactManifest, Ceilings, DepCode, InstallAuthority, TrustPolicy,
    VerificationPolicy, verify_slice,
};
use serde_json::{Value, json};
use std::path::{Path, PathBuf};

/// SEAM-16 §3.5 payload paths (D1-D3 owner rulings of 2 Nov 2026).
pub(crate) const DESCRIPTOR_PATH: &str = "config/descriptor.json";
pub(crate) const RECORD_PATH: &str = "provenance/build-record.v1.json";
/// The one scope a configless bucket plugin supports (SEAM-17 `ConfigScope`, snake_case wire value, D1).
pub(crate) const SCOPE: &str = "bucket_binding";

/// Rulings this slice applies that the seam text does not carry yet; listed in the output beside slice 1's.
pub(crate) const PROVISIONAL: [&str; 4] = [
    "D1 packed ReleaseDescriptor spelling, snake_case ConfigScope, schema_digest over JCS(sorted scopes): owner \
     ruling 2 Nov 2026 (nv-stx), SEAM-17 §3.16.2 text pending",
    "D2 config.schema_sha256 = the descriptor's schema_digest bytes (equality checked by SEAM-16 V9 at step 8): \
     owner ruling 2 Nov 2026 (nv-stx), SEAM-19 0.19 §3.14 text pending",
    "D3 provenance/build-record.v1.json and unsafe-inventory.json carried by extension.unsafe_inventory: owner \
     ruling 2 Nov 2026 (nv-stx6)",
    "D4 abi.worker_rpc = sdk-abi major + \".0\" (the manifest's abi_version is major.minor; sdk-abi holds a major): \
     owner ruling 2 Nov 2026 (nv-stx6), SEAM-16 0.11 §3.4.2 abi row pending",
];

/// The package half of the `pack --dir` flags (the `pack --dist` resource flags, same meanings).
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct PackOpts {
    pub(crate) kernel_min: String,
    pub(crate) memory_bytes: u64,
    pub(crate) cpu_milli: u64,
    pub(crate) security_version: u32,
    pub(crate) license: String,
    pub(crate) out: Option<PathBuf>,
    pub(crate) force: bool,
    /// `--release` (S4.23 T2 P4): the release form, [`run_release`]; `None` is the development package.
    pub(crate) release: Option<ReleaseOpts>,
}

/// The `--release` flags: the trust policy whose identities the release names, and the prebuilt dist output it packs.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct ReleaseOpts {
    pub(crate) trust_policy: PathBuf,
    pub(crate) dist: PathBuf,
}

/// The build flags that only steer a build: the release form packs a prebuilt dist output, so it refuses them.
const BUILD_ONLY_FLAGS: [&str; 4] = [
    "--builder-kind",
    "--builder-image",
    "-j",
    "--allow-cargo-offline",
];

/// Parses `pack --dir …`: the build flags (build.rs) plus, without `--build-only`, the package flags.
pub(crate) fn parse_pack(args: &[String]) -> Result<(BuildArgs, Option<PackOpts>), String> {
    let mut rest = Vec::new();
    let mut m = std::collections::BTreeMap::new();
    let (mut force, mut release) = (false, false);
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--force" => force = true,
            "--release" => release = true,
            flag @ ("--kernel-min" | "--memory-bytes" | "--cpu-milli" | "--security-version"
            | "--license" | "--out" | "--trust-policy" | "--dist") => {
                let v = it.next().ok_or_else(|| format!("{flag} needs a value"))?;
                if m.insert(flag, v.clone()).is_some() {
                    return Err(format!("{flag} given twice"));
                }
            }
            _ => rest.push(a.clone()),
        }
    }
    if release && let Some(f) = rest.iter().find(|a| BUILD_ONLY_FLAGS.contains(&a.as_str())) {
        return Err(format!(
            "--release packs the prebuilt --dist output and runs no build: {f} has no effect there"
        ));
    }
    let build = parse_build(&rest)?;
    if build.build_only {
        if force || release || !m.is_empty() {
            return Err("--build-only writes no package: --kernel-min, --memory-bytes, --cpu-milli, \
                        --security-version, --license, --out, --force, --release, --trust-policy and --dist \
                        belong to the full pack form"
                .to_owned());
        }
        return Ok((build, None));
    }
    let release = if release {
        // a release-signed artifact takes these explicitly; there is no default (as `cargo xtask package-provider --nvx`)
        let need = |k: &str| {
            m.get(k)
                .map(PathBuf::from)
                .ok_or_else(|| format!("--release needs {k}"))
        };
        for k in ["--out", "--security-version", "--license"] {
            need(k)?;
        }
        Some(ReleaseOpts {
            trust_policy: need("--trust-policy")?,
            dist: need("--dist")?,
        })
    } else {
        if let Some(k) = ["--trust-policy", "--dist"]
            .into_iter()
            .find(|k| m.contains_key(k))
        {
            return Err(format!("{k} belongs to the --release form"));
        }
        None
    };
    let req = |k: &str| m.get(k).cloned().ok_or_else(|| format!("{k} is required"));
    let num = |k: &str| -> Result<u64, String> {
        req(k)?
            .parse::<u64>()
            .map_err(|_| format!("{k} must be a non-negative integer"))
    };
    let kernel_min = req("--kernel-min")?;
    if !crate::kernel_ok(&kernel_min) {
        return Err("--kernel-min must be major.minor, e.g. 6.8".into());
    }
    let security_version = match m.get("--security-version") {
        Some(s) => s
            .parse::<u32>()
            .map_err(|_| "--security-version must be a u32".to_string())?,
        None => 0,
    };
    let opts = PackOpts {
        kernel_min,
        memory_bytes: num("--memory-bytes")?,
        cpu_milli: num("--cpu-milli")?,
        security_version,
        license: m
            .get("--license")
            .cloned()
            .unwrap_or_else(|| "LicenseRef-nv-stx-development".into()),
        out: m.get("--out").map(PathBuf::from),
        force,
        release,
    };
    Ok((build, Some(opts)))
}

/// The marker before a `#[config]` schema in a built worker (`nv-stx-plugin-sdk-macros` `config::MAGIC`): then the
/// schema's length (u32 little-endian) and the schema. Found in the bytes, so the aarch64 worker is never run here.
pub(crate) const CONFIG_MAGIC: &[u8] = b"\0nv-stx-plugin-config-schema/v1\0";
/// The largest embedded schema read (the descriptor bound, `nv_stx_mgmt_api::pcfg::MAX_DESCRIPTOR_BYTES`).
const MAX_EMBEDDED_SCHEMA: usize = 256 * 1024;

/// The `#[config]` schema embedded in `binary`: `None` when the worker declares no settings (configless), the strictly
/// parsed schema when exactly one is present. Two markers, a truncated one or a schema that is not I-JSON refuse: the
/// package is never guessed configless (SEAM-16 INV-EXT-45).
pub(crate) fn embedded_schema(binary: &[u8]) -> Result<Option<Value>, Failure> {
    let mut found = None;
    let mut from = 0;
    while let Some(at) = find(&binary[from..], CONFIG_MAGIC) {
        let start = from + at;
        if found.is_some() {
            return Err(Failure::invalid(
                "the worker embeds more than one #[config] schema: one plugin! names one config type",
            ));
        }
        found = Some(start);
        from = start + CONFIG_MAGIC.len();
    }
    let Some(start) = found else {
        return Ok(None);
    };
    let at = start + CONFIG_MAGIC.len();
    let len = binary
        .get(at..at + 4)
        .and_then(|b| <[u8; 4]>::try_from(b).ok())
        .map(u32::from_le_bytes)
        .and_then(|n| usize::try_from(n).ok())
        .filter(|n| (2..=MAX_EMBEDDED_SCHEMA).contains(n))
        .ok_or_else(|| Failure::invalid("the embedded #[config] schema has no valid length"))?;
    let bytes = binary
        .get(at + 4..at + 4 + len)
        .ok_or_else(|| Failure::invalid("the embedded #[config] schema is truncated"))?;
    let schema = nv_stx_package::json::parse_strict(bytes, false).map_err(|e| {
        Failure::invalid(format!("the embedded #[config] schema is not I-JSON: {e}"))
    })?;
    Ok(Some(schema))
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

/// The packed descriptor's bytes, its 32-byte schema digest and the scope schema file's bytes.
pub(crate) type Described = (Vec<u8>, [u8; 32], Vec<u8>);

/// The packed `ReleaseDescriptor` (SEAM-17 §3.16.2 packed form, D1) with its 32-byte schema digest and the scope schema
/// file's bytes: configless when `schema` is `None`, otherwise one `bucket_binding` scope with that schema. The
/// self-verify then runs the agent's V9 on it (`main::write_package`).
///
/// (S2.9b) Each declared callback is one `callbacks[]` entry for that scope, of exactly the members the agent's lint
/// takes: its name and kind, `input_schema_digest` over the scope schema file's bytes and `output_schema_digest` over
/// its kind's output schema file's bytes ([`callback_output_schema`]), both the files `assemble_plugin` lists, and no
/// dependencies. A configless worker declares none: the lint refuses callbacks on a configless descriptor.
pub(crate) fn descriptor(
    package: &str,
    schema: Option<&Value>,
    callbacks: &[DeclaredCallback],
) -> Result<Described, Failure> {
    use nv_stx_package::json::jcs;
    let Some(schema) = schema else {
        if !callbacks.is_empty() {
            return Err(Failure::invalid(
                "nv-stx-plugin.toml declares [callbacks] but the worker declares no settings (no #[config] type in \
                 plugin!): a configuration callback needs the settings it checks or offers",
            ));
        }
        // Q5 packed form (SEAM-17 §3.16.2): never carries release_id or artifact_digest; the installer fills them
        let (d, digest) = configless_release_descriptor(package, SCOPE)
            .map_err(|e| Failure::internal(format!("configless descriptor: {e}")))?;
        return Ok((d, digest, CONFIGLESS_SCHEMA.to_vec()));
    };
    let internal = |e: String| Failure::internal(format!("descriptor: {e}"));
    let scopes = json!([{"scope": SCOPE, "schema": schema}]);
    let digest = nv_stx_package::sha256(&jcs(&scopes).map_err(internal)?);
    let scope_schema = jcs(schema).map_err(internal)?;
    let input = format!("sha256:{}", hex(&nv_stx_package::sha256(&scope_schema)));
    let mut entries = Vec::with_capacity(callbacks.len());
    for c in callbacks {
        let output = callback_output_schema(c.kind)?;
        entries.push(json!({
            "name": c.name,
            "kind": c.kind,
            "scope": SCOPE,
            "input_schema_digest": input,
            "output_schema_digest": format!("sha256:{}", hex(&nv_stx_package::sha256(&output))),
            "dependencies": [],
        }));
    }
    let d = json!({
        "descriptor_version": "1",
        "schema_version": "1",
        "schema_digest": format!("sha256:{}", hex(&digest)),
        "package_id": package,
        "required_features": [],
        "scopes": scopes,
        "fields": [],
        "callbacks": entries,
        "configless": false,
    });
    Ok((jcs(&d).map_err(internal)?, digest, scope_schema))
}

fn schema_path() -> String {
    format!("config/schemas/{SCOPE}.schema.json")
}

/// (S2.9b) SEAM-17 §3.16.7's default per-invocation budget, which every packed callback declares: the author manifest
/// has no key for it (provisional `callbacks[].budget`).
pub(crate) const CALLBACK_BUDGET: CallbackBudget = CallbackBudget {
    cpu_ms: 200,
    wall_ms: 2_000,
    memory_bytes: 64 * 1024 * 1024,
    output_bytes: 256 * 1024,
};

/// (S2.9b) The package path of a callback kind's output schema file.
pub(crate) fn callback_output_path(kind: CallbackKind) -> &'static str {
    match kind {
        CallbackKind::Validate => "config/callbacks/validate.output.schema.json",
        CallbackKind::Options => "config/callbacks/options.output.schema.json",
    }
}

/// (S2.9b) The JCS bytes of a callback kind's output schema: the answer the broker accepts under SEAM-17 §3.16.7's
/// interim bounds, as `nv-stx-plugin dev --callback` prints it. A verdict is `valid` with no findings, or not valid
/// with 1-64 field findings; a page is at most 200 options, an optional next cursor and an optional revision.
pub(crate) fn callback_output_schema(kind: CallbackKind) -> Result<Vec<u8>, Failure> {
    let text = |min: u64, max: u64| json!({"type": "string", "minLength": min, "maxLength": max});
    let schema = match kind {
        CallbackKind::Validate => json!({
            "type": "object",
            "additionalProperties": false,
            "required": ["valid", "field_errors"],
            "properties": {
                "valid": {"type": "boolean"},
                "field_errors": {"type": "array", "maxItems": 64, "items": {
                    "type": "object",
                    "additionalProperties": false,
                    "required": ["field_id", "code", "message"],
                    "properties": {
                        "field_id": text(1, 128),
                        "code": {"type": "string", "minLength": 1, "maxLength": 64,
                                 "pattern": "^[A-Za-z0-9_.-]+$"},
                        "message": text(1, 256),
                    },
                }},
            },
        }),
        CallbackKind::Options => json!({
            "type": "object",
            "additionalProperties": false,
            "required": ["options"],
            "properties": {
                "options": {"type": "array", "maxItems": 200, "items": {
                    "type": "object",
                    "additionalProperties": false,
                    "required": ["value", "label", "available"],
                    "properties": {
                        "value": text(1, 256),
                        "label": text(1, 256),
                        "available": {"type": "boolean"},
                        "reason": {"type": ["string", "null"], "maxLength": 256},
                    },
                }},
                "next_cursor": {"type": ["string", "null"], "minLength": 1, "maxLength": 512},
                "options_revision": {"type": ["integer", "null"], "minimum": 1},
            },
        }),
    };
    nv_stx_package::json::jcs(&schema)
        .map_err(|e| Failure::internal(format!("callback output schema: {e}")))
}

/// Builds the unsigned plugin package from one dist output and slice 1's `extension`/`privileges` (pure; no I/O).
pub(crate) fn assemble_plugin(
    d: &DistInputs<'_>,
    checked: &Value,
    sdk_abi: &str,
    o: &PackOpts,
) -> Result<DevPackage, Failure> {
    // SEAM-16 INV-EXT-10: (V10, D3) a plugin carries no unsafe or native code, so the build's inventory must be empty
    // and the crate must forbid unsafe; anything else is an unsafe exception tenant authority cannot admit
    let inv: Value = serde_json::from_slice(d.unsafe_inventory)
        .map_err(|e| Failure::invalid(format!("unsafe-inventory.json: {e}")))?;
    let empty = |k: &str| {
        inv.get(k)
            .and_then(Value::as_array)
            .is_some_and(Vec::is_empty)
    };
    if !(empty("first_party_unsafe") && empty("third_party_native")) {
        return Err(Failure::invalid(
            "the build's unsafe/FFI inventory is not empty: a plugin with unsafe or native code is an unsafe \
             exception and is not packaged (SEAM-16 INV-EXT-10, V10)",
        ));
    }
    let ext = checked
        .get("extension")
        .cloned()
        .ok_or_else(|| Failure::internal("check output has no extension"))?;
    if ext["unsafe_inventory"]["forbid_unsafe"] != json!(true) {
        return Err(Failure::invalid(
            "the crate root does not #![forbid(unsafe_code)]: a plugin is never an unsafe exception (SEAM-16 \
             INV-EXT-11, V10)",
        ));
    }
    let entry = format!("bin/{}", d.artifact);
    // P6: `hosting.entry` is the file name of the author's `entry`; it must name the binary the build produced
    let declared = ext["hosting"]["entry"].as_str();
    if declared != Some(d.artifact) {
        return Err(Failure::invalid(format!(
            "the author manifest's entry {declared:?} is not the built binary {entry}"
        )));
    }
    // the record binding, dirty-tree, example-record and development-only rules stay in one place
    let opts = DevPackOptions {
        artifact_kind: "plugin".into(),
        // §3.4.2 (SEAM-16): bucket-plugin = (plugin, processing-worker); V10 in the self-verify proves the pair
        execution_class: "processing-worker".into(),
        entry_kind: "worker".into(),
        kernel_min: o.kernel_min.clone(),
        memory_bytes: o.memory_bytes,
        cpu_milli: o.cpu_milli,
        security_version: o.security_version,
        license_spdx: o.license.clone(),
        force_development_only: false,
    };
    let core = dev_package_from_dist(d, &opts).map_err(|e| match e {
        AssembleError::Manifest(m) => Failure::internal(format!("manifest: {m}")),
        other => Failure::invalid(other.to_string()),
    })?;
    // §3.16.2 packed form: a present package_id must equal the manifest's name, which V9 checks
    // WP-D1-08 task 2 (C1): a worker built with plugin!(.., config = T, ..) carries its bucket_binding schema
    let embedded = embedded_schema(d.binary)?;
    // S2.9b: the callbacks `[callbacks]` declares, written into the descriptor and the extension from the same files
    let callbacks: Vec<DeclaredCallback> = checked
        .get("callbacks")
        .cloned()
        .ok_or_else(|| Failure::internal("check output has no callbacks"))
        .and_then(|c| {
            serde_json::from_value(c)
                .map_err(|e| Failure::internal(format!("check output callbacks: {e}")))
        })?;
    let (desc, digest, scope_schema) =
        descriptor(&core.manifest.name, embedded.as_ref(), &callbacks)?;
    let mut ext = ext;
    let mut callback_files = Vec::with_capacity(callbacks.len());
    let mut decls = Vec::with_capacity(callbacks.len());
    let input_schema = SchemaRef {
        path: schema_path(),
        sha256: hex(&nv_stx_package::sha256(&scope_schema)),
    };
    for c in &callbacks {
        let output = callback_output_schema(c.kind)?;
        let path = callback_output_path(c.kind).to_owned();
        decls.push(CallbackDecl {
            name: c.name.clone(),
            kind: c.kind,
            input_schema: input_schema.clone(),
            output_schema: SchemaRef {
                path: path.clone(),
                sha256: hex(&nv_stx_package::sha256(&output)),
            },
            budget: CALLBACK_BUDGET,
        });
        callback_files.push((path, FileMode::ReadOnly, output));
    }
    ext["callbacks"] = serde_json::to_value(&decls)
        .map_err(|e| Failure::internal(format!("extension callbacks: {e}")))?;
    let sbom_path = format!("sbom/{}.cdx.json", d.artifact);
    let mut m = serde_json::to_value(&core.manifest)
        .map_err(|e| Failure::internal(format!("manifest: {e}")))?;
    // D4 (nv-stx6 ruling, 2 Nov 2026): the manifest's abi_version is major.minor and sdk-abi a bare major (slice 1 admits only "1")
    m["abi"] = json!({"worker_rpc": worker_rpc_abi(sdk_abi)});
    // D2: the manifest pins the same 32 bytes the descriptor names, as bare lowercase hex
    m["config"] = json!({"descriptor_path": DESCRIPTOR_PATH, "schema_sha256": hex(&digest)});
    m["sbom"]["path"] = json!(sbom_path);
    m["build"]["records"] = json!([{"entrypoint": d.artifact, "path": RECORD_PATH}]);
    m["extension"] = ext;
    m["privileges"] = checked
        .get("privileges")
        .cloned()
        .ok_or_else(|| Failure::internal("check output has no privileges"))?;
    let manifest: ArtifactManifest = serde_json::from_value(m)
        .map_err(|e| Failure::internal(format!("plugin manifest: {e}")))?;
    let mut files = vec![
        (entry, FileMode::Executable, d.binary.to_vec()),
        (DESCRIPTOR_PATH.into(), FileMode::ReadOnly, desc),
        (schema_path(), FileMode::ReadOnly, scope_schema),
    ];
    files.extend(callback_files);
    files.extend([
        (sbom_path, FileMode::ReadOnly, d.sbom.to_vec()),
        (
            RECORD_PATH.into(),
            FileMode::ReadOnly,
            d.build_record.to_vec(),
        ),
    ]);
    Ok(DevPackage {
        manifest,
        files,
        development_only: core.development_only,
    })
}

fn read(dir: &Path, f: &str) -> Result<Vec<u8>, Failure> {
    let p = dir.join(f);
    std::fs::read(&p).map_err(|e| Failure::io(&p, &e))
}

/// SEAM-16 §3.4.2 (D4): `abi.worker_rpc` is the author's `sdk-abi` major plus `".0"`. `check` admits only the one
/// `nvwk` version, and the tests hold both to `nv-stx-extension-api::nvwk`, the version the node's agent stages
/// against (ruling R2).
fn worker_rpc_abi(sdk_abi: &str) -> String {
    format!("{sdk_abi}.0")
}

fn sdk_abi(text: &str) -> Result<String, Failure> {
    let v: toml::Value =
        toml::from_str(text).map_err(|e| Failure::invalid(format!("nv-stx-plugin.toml: {e}")))?;
    v.get("package")
        .and_then(|p| p.get("sdk-abi"))
        .and_then(toml::Value::as_str)
        .map(str::to_owned)
        .ok_or_else(|| Failure::invalid("nv-stx-plugin.toml: [package] sdk-abi is missing"))
}

/// Runs the full `pack --dir` form: check, build, assemble, self-verify, write.
pub(crate) fn run_pack(b: &BuildArgs, o: &PackOpts) -> Result<Value, Failure> {
    if let Some(r) = &o.release {
        return run_release(b, o, r);
    }
    crate::build::check_target(&b.target, b.deployment_profile.as_deref())?; // Q6, before anything is read or built
    let dir = std::fs::canonicalize(&b.dir).map_err(|e| Failure::io(&b.dir, &e))?;
    let (name, _) = crate::build::identity(&dir)?; // Q4
    let text = String::from_utf8(read(&dir, "nv-stx-plugin.toml")?)
        .map_err(|_| Failure::invalid("nv-stx-plugin.toml is not UTF-8"))?;
    let main_rs = String::from_utf8(read(&dir, "src/main.rs")?)
        .map_err(|_| Failure::invalid("src/main.rs is not UTF-8"))?;
    // slice 1 first: every author-manifest failure stops before a build starts
    let checked = crate::check::check_text(&text, crate::check::root_forbids_unsafe(&main_rs))?;
    let abi = sdk_abi(&text)?;
    let built = run_build(b)?;
    let dist = PathBuf::from(
        built["dist"]
            .as_str()
            .ok_or_else(|| Failure::internal("build summary has no dist"))?,
    );
    let (binary, record, sbom, inventory) = (
        read(&dist, &name)?,
        read(&dist, "build-record.v1.json")?,
        read(&dist, "sbom.cdx.json")?,
        read(&dist, "unsafe-inventory.json")?,
    );
    let inputs = DistInputs {
        artifact: &name,
        binary: &binary,
        build_record: &record,
        sbom: &sbom,
        unsafe_inventory: &inventory,
    };
    let pkg = assemble_plugin(&inputs, &checked, &abi, o)?;
    let out = o
        .out
        .clone()
        .unwrap_or_else(|| dist.with_file_name(format!("{name}.nvx")));
    let (_, mut summary) = crate::write_package(pkg, out, o.force)?;
    let mut prov: Vec<Value> = checked["provisional"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    prov.extend(PROVISIONAL.iter().map(|p| json!(p)));
    summary["provisional"] = json!(prov);
    summary["build"] = built;
    Ok(summary)
}

// ------------------------------------------------------------------------------------------------ --release

/// What the release form packs: the project's identity (`nv-stx-plugin.toml`, Q4) and the build `pack --dir` would
/// have run (Q6), which the prebuilt dist output's record must describe.
pub(crate) struct ReleaseWant<'a> {
    pub(crate) name: &'a str,
    pub(crate) version: &'a str,
    pub(crate) target: &'a str,
    /// `None` is `bluefield` (the record's absent form).
    pub(crate) deployment_profile: Option<&'a str>,
}

/// The release form's output: the `.nvx` file name `<name>_<version>_<debian arch>.nvx` (as `cargo xtask
/// package-provider`), the unsigned release with its signing request, and the manifest.
pub(crate) struct Release {
    pub(crate) file_name: String,
    pub(crate) unsigned: UnsignedRelease,
    pub(crate) manifest: ArtifactManifest,
}

/// SEAM-19 INV-DEP-11 and INV-DEP-51: a release-signed plugin is a clean, non-development `card` release build of
/// exactly this project, and its record binds the binary, the SBOM and the unsafe/FFI inventory (the rules `cargo
/// xtask package-provider` applies to a provider's dist output). Every reason, in one refusal.
fn check_release_record(d: &DistInputs<'_>, want: &ReleaseWant<'_>) -> Result<(), Failure> {
    let rec = nv_stx_package::json::parse_strict(d.build_record, true)
        .map_err(|e| Failure::invalid(format!("build record: not I-JSON: {e}")))?;
    let s = |path: &[&str]| {
        path.iter()
            .try_fold(&rec, |acc, k| acc.get(*k))
            .and_then(Value::as_str)
    };
    let mut why = Vec::new();
    if s(&["package"]) != Some(want.name) || s(&["version"]) != Some(want.version) {
        why.push(format!(
            "the record describes {:?} {:?}, the project is {} {}",
            s(&["package"]),
            s(&["version"]),
            want.name,
            want.version
        ));
    }
    let profile = s(&["profile"]).unwrap_or_default();
    let dirty = rec
        .get("source")
        .and_then(|x| x.get("dirty"))
        .and_then(Value::as_bool);
    if profile != "release" || dirty != Some(false) {
        why.push(format!(
            "a release takes clean release builds only (profile {profile:?}, dirty {dirty:?})"
        ));
    }
    let features: Vec<String> = rec
        .get("features")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(|f| f.as_str().map(str::to_owned))
                .collect()
        })
        .unwrap_or_default();
    if nv_stx_package::assemble::is_development_only(profile, &features, false) {
        why.push(
            "a failpoint or development build is development_only and is never release-signed"
                .to_owned(),
        );
    }
    if s(&["artifact_class"]) != Some("card") {
        why.push(format!(
            "artifact_class {:?} is not card",
            s(&["artifact_class"])
        ));
    }
    if s(&["target"]) != Some(want.target) {
        why.push(format!(
            "the record's target {:?} is not --target {}",
            s(&["target"]),
            want.target
        ));
    }
    let rec_profile = s(&["deployment_profile"]).unwrap_or("bluefield");
    let want_profile = want.deployment_profile.unwrap_or("bluefield");
    if rec_profile != want_profile {
        why.push(format!(
            "the record's deployment profile {rec_profile} is not --deployment-profile {want_profile}"
        ));
    }
    for (path, bytes, file) in [
        (["sbom", "sha256"], d.sbom, "sbom.cdx.json"),
        (
            ["unsafe_inventory", "sha256"],
            d.unsafe_inventory,
            "unsafe-inventory.json",
        ),
    ] {
        if s(&path) != Some(hex(&nv_stx_package::sha256(bytes)).as_str()) {
            why.push(format!("{} does not match {file}", path.join(".")));
        }
    }
    if why.is_empty() {
        Ok(())
    } else {
        Err(Failure::invalid(format!(
            "{} cannot be release-signed: {}",
            d.artifact,
            why.join("; ")
        )))
    }
}

/// The release form (pure; no I/O): the plugin package `pack --dir` builds from `d` ([`assemble_plugin`], the one
/// place its manifest, `extension`, `privileges`, descriptor and callbacks are derived), released: the publisher is
/// `policy`'s one publisher, `development_only` is false and `release_id` drops the `-dev-` infix. The `.nvx` and its
/// `signing-request.json` come from the one request writer (`nv_stx_package::signing_request`, as `cargo xtask
/// package-provider --nvx`), so `tools/signing/nvx-sign.py` signs it unchanged. Nothing here signs.
///
/// Self-check before anything is returned: the unsigned release verifies in production under `policy`, node
/// authority and the interim node ceilings, through steps 2-9 (V8-V12 at step 8), and stops at step 10 with
/// `DEP_SIGNATURE_REQUIRED` and nothing else; any other refusal means the signed release would be refused too.
pub(crate) fn release_package(
    d: &DistInputs<'_>,
    checked: &Value,
    sdk_abi: &str,
    o: &PackOpts,
    policy: &TrustPolicy,
    want: &ReleaseWant<'_>,
) -> Result<Release, Failure> {
    check_release_record(d, want)?;
    let ids = identities(policy).map_err(|e| Failure::invalid(format!("trust policy: {e}")))?;
    let pkg = assemble_plugin(d, checked, sdk_abi, o)?;
    if pkg.development_only {
        return Err(Failure::invalid(
            "the package is development_only and is never release-signed (SEAM-19 INV-DEP-11)",
        ));
    }
    let mut m = serde_json::to_value(&pkg.manifest)
        .map_err(|e| Failure::internal(format!("manifest: {e}")))?;
    let rev = m["build"]["source_revision"]
        .as_str()
        .and_then(|r| r.get(..12))
        .ok_or_else(|| Failure::invalid("build record: source.revision shorter than 12"))?
        .to_owned();
    m["publisher"] = json!({"id": ids.publisher_id, "display": "nv-stx pre-release"});
    m["release_id"] = json!(format!("{}-{}-{rev}", want.name, want.version));
    // SEAM-19 INV-DEP-11: a clean release build (check_release_record) under a production policy
    m["development_only"] = json!(false);
    let manifest: ArtifactManifest = serde_json::from_value(m)
        .map_err(|e| Failure::internal(format!("release manifest: {e}")))?;
    let arch =
        nv_stx_build::deb::debian_arch(manifest.target.triple.as_str()).ok_or_else(|| {
            Failure::invalid(format!(
                "target {} is not a server triple",
                manifest.target.triple.as_str()
            ))
        })?;
    let file_name = format!("{}_{}_{arch}.nvx", manifest.name, manifest.version);
    let unsigned = unsigned_release(
        &file_name,
        manifest.clone(),
        &pkg.files,
        &ids,
        nv_stx_package::BUILD_TYPE_XTASK_DIST,
        None,
    )
    .map_err(Failure::invalid)?;
    release_self_check(&unsigned.nvx, &manifest, policy)?;
    Ok(Release {
        file_name,
        unsigned,
        manifest,
    })
}

/// The self-check of [`release_package`]: production under `policy` refuses the unsigned release at step 10 with
/// `DEP_SIGNATURE_REQUIRED`, so steps 2-9 passed.
fn release_self_check(
    nvx: &[u8],
    m: &ArtifactManifest,
    policy: &TrustPolicy,
) -> Result<(), Failure> {
    let pf = crate::declared_platform(m);
    let ceilings = Ceilings::interim_node()
        .map_err(|e| Failure::internal(format!("capability registry: {e}")))?;
    let vp = VerificationPolicy {
        mode: AdmissionMode::Production,
        trust: Some(policy),
        platform: &pf,
        abi_basis: AbiBasis::InstalledHost,
        staging_budget_bytes: u64::MAX,
        expected_digest: None,
        now_unix_s: None,
        install_authority: InstallAuthority::Node,
        ceilings: Some(&ceilings),
    };
    match verify_slice(nvx, &vp) {
        Err(e)
            if e.rejection()
                .is_some_and(|j| j.code == DepCode::SignatureRequired) =>
        {
            Ok(())
        }
        Err(e) => Err(Failure::self_verify(&e)),
        Ok(_) => Err(Failure::internal(
            "the unsigned release was admitted in production: the verifier skipped step 10",
        )),
    }
}

/// Runs `pack --dir … --release`: check (slice 1), the prebuilt dist output, [`release_package`], then the `.nvx`
/// and `signing-request.json` into the `--out` directory, each by atomic rename. Builds nothing.
pub(crate) fn run_release(b: &BuildArgs, o: &PackOpts, r: &ReleaseOpts) -> Result<Value, Failure> {
    crate::build::check_target(&b.target, b.deployment_profile.as_deref())?; // Q6
    let dir = std::fs::canonicalize(&b.dir).map_err(|e| Failure::io(&b.dir, &e))?;
    let (name, version) = crate::build::identity(&dir)?; // Q4
    // Q3: the author manifest read here is the revision the dist output was built from
    let head = crate::build::check_git(&dir)?;
    let text = String::from_utf8(read(&dir, "nv-stx-plugin.toml")?)
        .map_err(|_| Failure::invalid("nv-stx-plugin.toml is not UTF-8"))?;
    let main_rs = String::from_utf8(read(&dir, "src/main.rs")?)
        .map_err(|_| Failure::invalid("src/main.rs is not UTF-8"))?;
    let checked = crate::check::check_text(&text, crate::check::root_forbids_unsafe(&main_rs))?;
    let abi = sdk_abi(&text)?;
    let policy_bytes =
        std::fs::read(&r.trust_policy).map_err(|e| Failure::io(&r.trust_policy, &e))?;
    let policy = TrustPolicy::from_json(&policy_bytes).map_err(|e| {
        Failure::invalid(format!("trust policy {}: {e:?}", r.trust_policy.display()))
    })?;
    let (binary, record, sbom, inventory) = (
        read(&r.dist, &name)?,
        read(&r.dist, "build-record.v1.json")?,
        read(&r.dist, "sbom.cdx.json")?,
        read(&r.dist, "unsafe-inventory.json")?,
    );
    let rev = nv_stx_package::json::parse_strict(&record, true)
        .ok()
        .and_then(|v| v["source"]["revision"].as_str().map(str::to_owned));
    if rev.as_deref() != Some(head.as_str()) {
        return Err(Failure::invalid(format!(
            "the dist output was built from revision {rev:?}, the project at {} is at {head}: the release's \
             extension must come from the author manifest of the revision built",
            dir.display()
        )));
    }
    let inputs = DistInputs {
        artifact: &name,
        binary: &binary,
        build_record: &record,
        sbom: &sbom,
        unsafe_inventory: &inventory,
    };
    let want = ReleaseWant {
        name: &name,
        version: &version,
        target: &b.target,
        deployment_profile: b.deployment_profile.as_deref(),
    };
    let rel = release_package(&inputs, &checked, &abi, o, &policy, &want)?;
    let out = o
        .out
        .clone()
        .ok_or_else(|| Failure::usage("--release needs --out <dir>"))?;
    let nvx_path = out.join(&rel.file_name);
    if nvx_path.exists() && !o.force {
        return Err(Failure::new(
            ErrorKind::AlreadyExists,
            format!("{} exists (pass --force to replace it)", nvx_path.display()),
        ));
    }
    let req_path = out.join("signing-request.json");
    for (p, bytes) in [
        (&nvx_path, &rel.unsigned.nvx),
        (&req_path, &rel.unsigned.request),
    ] {
        let tmp = PathBuf::from(format!("{}.tmp", p.display()));
        // a missing `--out` directory surfaces here as NotFound
        std::fs::write(&tmp, bytes).map_err(|e| Failure::io(&tmp, &e))?;
        std::fs::rename(&tmp, p).map_err(|e| Failure::io(p, &e))?;
    }
    let m = &rel.manifest;
    let mut prov: Vec<Value> = checked["provisional"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    prov.extend(PROVISIONAL.iter().map(|p| json!(p)));
    Ok(json!({
        "nvx": nvx_path.display().to_string(),
        "signing_request": req_path.display().to_string(),
        "artifact_digest": rel.unsigned.artifact_digest,
        "name": m.name, "version": m.version, "release_id": m.release_id,
        "publisher": m.publisher.id,
        "development_only": false,
        "signature_status": "unsigned",
        "self_check": "production steps 2-9 pass under the trust policy; step 10 DEP_SIGNATURE_REQUIRED (unsigned)",
        "size_bytes": rel.unsigned.nvx.len(),
        "next": "sign on the signing host: tools/signing/nvx-sign.py sign --request <signing-request.json> --nvx \
                 <the .nvx> --policy <the trust policy> --out <signed.nvx>",
        "provisional": prov,
    }))
}

#[cfg(test)]
mod release_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use nv_stx_errors::ErrorKind;
    use nv_stx_package::extension::{check_class_consistency, check_error_declarations};
    use nv_stx_package::{
        ArtifactWriter, Ceilings, DepCode, InstallAuthority, PlatformFacts, WriterFile, sha256,
        verify_slice,
    };

    pub(super) const REV: &str = "0123456789abcdef0123456789abcdef01234567";

    /// The `abi.worker_rpc` pack writes for the one `sdk-abi` check admits is the platform release's `nvwk` version
    /// (`nv-stx-extension-api::nvwk`, the value the node's agent stages against; ruling R2).
    #[test]
    fn worker_rpc_is_the_one_nvwk_version() {
        use nv_stx_extension_api::nvwk;
        assert_eq!(
            worker_rpc_abi(&nvwk::RPC_VERSION.to_string()),
            nvwk::MANIFEST_ABI_VERSION
        );
        assert_eq!(nvwk::MANIFEST_ABI_KEY, "worker_rpc");
    }

    pub(super) fn elf() -> Vec<u8> {
        // a minimal AArch64 ELF header (as tests/exit_codes.rs and crates/nv-stx-package/tests/dev_pack.rs)
        let mut h = vec![0u8; 64];
        h[..4].copy_from_slice(b"\x7fELF");
        h[4] = 2;
        h[5] = 1;
        h[6] = 1;
        h[16..18].copy_from_slice(&2u16.to_le_bytes());
        h[18..20].copy_from_slice(&183u16.to_le_bytes()); // EM_AARCH64
        h.extend_from_slice(b"slice 3 test worker\n");
        h
    }

    pub(super) fn record(name: &str, bin: &[u8]) -> Vec<u8> {
        serde_json::to_vec(&json!({
            "schema": "nv-stx.workspace.build-record.v1", "artifact": name, "package": name,
            "version": "0.1.0", "artifact_class": "card", "profile": "release",
            "target": "aarch64-unknown-linux-gnu", "cpu_baseline": "neon", "features": [],
            "source": {"revision": REV, "dirty": false, "tree_sha256": "11".repeat(32)},
            "lockfile_sha256": "22".repeat(32), "dependency_closure_sha256": "33".repeat(32),
            "toolchain": {"rustc": "rustc 1.98.1 (48a229cea 2026-09-01)", "cargo": "cargo 1.98.1",
                          "host": "aarch64-unknown-linux-gnu", "linker": "cc"},
            "builder": {"image": "test", "network": "offline", "kind": "native-aarch64"}, "native_sdk": null,
            "binary": {"sha256": hex(&sha256(bin)), "size_bytes": bin.len(),
                       "build_id": "44".repeat(20), "elf_machine": "AArch64", "glibc_max": "GLIBC_2.34",
                       "needed": ["libc.so.6", "libgcc_s.so.1"]},
            "debug": {"path": format!(".build-id/44/{}.debug", "44".repeat(19)), "sha256": "55".repeat(32)},
            "sbom": {"sha256": "66".repeat(32)}, "unsafe_inventory": {"sha256": "77".repeat(32)},
            "checks": {"elf": "pass"}
        }))
        .unwrap()
    }

    const EMPTY_INV: &[u8] = br#"{"artifact":"demo","first_party_unsafe":[],"third_party_native":[],"third_party_vendored":[]}"#;

    pub(super) fn opts() -> PackOpts {
        PackOpts {
            kernel_min: "6.8".into(),
            memory_bytes: 67_108_864,
            cpu_milli: 100,
            security_version: 0,
            license: "LicenseRef-nv-stx-development".into(),
            out: None,
            force: false,
            release: None,
        }
    }

    fn checked(name: &str) -> Value {
        let files = crate::scaffold::render(name, "rust-multi-hook", None).unwrap();
        let toml = files
            .iter()
            .find(|(p, _)| p.to_str() == Some("nv-stx-plugin.toml"))
            .unwrap();
        crate::check::check_text(std::str::from_utf8(&toml.1).unwrap(), true).unwrap()
    }

    fn assemble(
        name: &str,
        bin: &[u8],
        rec: &[u8],
        inv: &[u8],
        c: &Value,
    ) -> Result<DevPackage, Failure> {
        let d = DistInputs {
            artifact: name,
            binary: bin,
            build_record: rec,
            sbom: b"{\"bomFormat\":\"CycloneDX\"}",
            unsafe_inventory: inv,
        };
        assemble_plugin(&d, c, "1", &opts())
    }

    fn bytes_of(pkg: DevPackage) -> (Vec<u8>, nv_stx_package::ArtifactDigest, ArtifactManifest) {
        let files: Vec<WriterFile<'_>> = pkg
            .files
            .iter()
            .map(|(p, mode, b)| WriterFile {
                path: p.clone(),
                mode: *mode,
                source: b,
            })
            .collect();
        let w =
            ArtifactWriter::new(pkg.manifest.clone(), files).expect("writer accepts the layout");
        let mut out = Vec::new();
        w.write_to(&mut out, &[]).unwrap();
        (out, w.artifact_digest(), w.manifest().clone())
    }

    /// The self-verify's policy (main::write_package): development mode, node authority, the interim node ceilings.
    fn verify(
        bytes: &[u8],
        digest: nv_stx_package::ArtifactDigest,
        m: &ArtifactManifest,
    ) -> Result<(), DepCode> {
        verify_as(bytes, digest, m, InstallAuthority::Node)
    }

    fn verify_as(
        bytes: &[u8],
        digest: nv_stx_package::ArtifactDigest,
        m: &ArtifactManifest,
        install_authority: InstallAuthority,
    ) -> Result<(), DepCode> {
        let pf = crate::declared_platform(m);
        let mut ceilings = Ceilings::interim_node().unwrap();
        ceilings.tenant = Some(ceilings.node.clone());
        let policy = nv_stx_package::VerificationPolicy {
            mode: nv_stx_package::AdmissionMode::Development {
                epoch: std::num::NonZeroU64::MIN,
            },
            trust: None,
            platform: &pf,
            abi_basis: nv_stx_package::AbiBasis::InstalledHost,
            staging_budget_bytes: u64::MAX,
            expected_digest: Some(digest),
            now_unix_s: None,
            install_authority,
            ceilings: Some(&ceilings),
        };
        match verify_slice(bytes, &policy) {
            Ok(_) => Ok(()),
            Err(e) => Err(e.rejection().expect("a refusal, not a harness error").code),
        }
    }

    #[test]
    fn assembles_the_section_3_5_layout() {
        let bin = elf();
        let c = checked("demo");
        let pkg = assemble("demo", &bin, &record("demo", &bin), EMPTY_INV, &c).unwrap();
        let paths: Vec<(&str, FileMode)> =
            pkg.files.iter().map(|(p, m, _)| (p.as_str(), *m)).collect();
        assert_eq!(
            paths,
            vec![
                ("bin/demo", FileMode::Executable),
                ("config/descriptor.json", FileMode::ReadOnly),
                (
                    "config/schemas/bucket_binding.schema.json",
                    FileMode::ReadOnly
                ),
                ("sbom/demo.cdx.json", FileMode::ReadOnly),
                ("provenance/build-record.v1.json", FileMode::ReadOnly),
            ]
        );
        assert!(pkg.files.iter().all(|(p, _, _)| !p.starts_with("share/")));
        let m = &pkg.manifest;
        let ext = m.extension.as_ref().unwrap();
        check_class_consistency(m.artifact_kind, m.execution_class, &m.privileges, Some(ext))
            .unwrap();
        check_error_declarations(ext).unwrap();
        assert_eq!(Value::Object(m.privileges.clone()), c["privileges"]);
        assert_eq!(m.abi.worker_rpc.as_deref(), Some("1.0"));
        assert_eq!(m.build.records[0].path, RECORD_PATH);
        assert_eq!(m.sbom.path, "sbom/demo.cdx.json");
        // M2: the writer's cross-references hold for the rewritten manifest and the file vector together
        bytes_of(pkg);
    }

    /// A generic-host build record packs a generic-host plugin (DCR-01 off-card dry-run, 13 Nov 2026: `pack` wrote no
    /// `target.deployment_profile`, so every plugin was `bluefield` and a generic host refused it at step 5). The
    /// manifest takes the record's value, which step 4 requires equal; the default record still packs the absent form.
    #[test]
    fn a_generic_host_record_packs_a_generic_host_plugin() {
        let bin = elf();
        let c = checked("demo");
        let with = |p: Value| {
            let mut r: Value = serde_json::from_slice(&record("demo", &bin)).unwrap();
            r["deployment_profile"] = p;
            serde_json::to_vec(&r).unwrap()
        };
        let pkg = assemble("demo", &bin, &with(json!("generic-host")), EMPTY_INV, &c).unwrap();
        assert_eq!(
            pkg.manifest.target.deployment_profile,
            Some(nv_stx_package::DeploymentProfile::GenericHost)
        );
        let (bytes, digest, m) = bytes_of(pkg);
        // the written manifest carries the field, as the literal the verifier reads
        assert_eq!(
            serde_json::to_value(&m).unwrap()["target"]["deployment_profile"],
            "generic-host"
        );
        // ALLOW: a generic host (the declared platform) admits it, steps 2-14 with step 4's record/manifest check
        assert_eq!(verify(&bytes, digest, &m), Ok(()));
        // DENY: a BlueField node refuses it at step 5
        let blue = assemble("demo", &bin, &record("demo", &bin), EMPTY_INV, &c).unwrap();
        assert_eq!(blue.manifest.target.deployment_profile, None);
        let bf = crate::declared_platform(&blue.manifest);
        assert_eq!(verify_on(&bytes, digest, &bf), Err(DepCode::TargetMismatch));
        // a record profile outside the enum, or not a string, never packs
        assert!(assemble("demo", &bin, &with(json!("dpu")), EMPTY_INV, &c).is_err());
        assert!(assemble("demo", &bin, &with(json!(1)), EMPTY_INV, &c).is_err());
    }

    /// An x86_64 generic-host plugin (D35 item 2, generic x86 production): the record of an x86_64-native build packs
    /// a package that an x86_64 generic host's verifier admits (the loader and `e_machine` keyed by the triple, SEAM-19
    /// 0.16 §3.28.2), and an aarch64 package is still refused on that host at step 5.
    #[test]
    fn an_x86_64_generic_host_record_packs_a_plugin_an_x86_64_host_admits() {
        let mut bin = elf();
        bin[18..20].copy_from_slice(&62u16.to_le_bytes()); // EM_X86_64
        let c = checked("demo");
        let mut r: Value = serde_json::from_slice(&record("demo", &bin)).unwrap();
        r["target"] = json!(crate::build::GENERIC_X86_TARGET);
        r["deployment_profile"] = json!("generic-host");
        r["cpu_baseline"] = json!("fxsr,sse,sse2");
        r["toolchain"]["host"] = json!("x86_64-unknown-linux-gnu");
        r["builder"]["kind"] = json!("x86_64-native");
        r["binary"]["elf_machine"] = json!("X86_64");
        let pkg = assemble(
            "demo",
            &bin,
            &serde_json::to_vec(&r).unwrap(),
            EMPTY_INV,
            &c,
        )
        .unwrap();
        assert_eq!(pkg.manifest.target.triple, "x86_64-unknown-linux-gnu");
        // the record's comma-joined baseline (`rustc --print cfg` on x86_64) is one manifest feature each
        assert_eq!(pkg.manifest.target.cpu_features, ["fxsr", "sse", "sse2"]);
        let (bytes, digest, m) = bytes_of(pkg);
        let x86 = crate::declared_platform(&m);
        assert_eq!(x86.triple, "x86_64-unknown-linux-gnu");
        assert_eq!(x86.host_class.as_deref(), Some("generic-x86_64-nvme"));
        // ALLOW: the x86_64 generic host admits the x86_64 package, steps 2-14
        assert_eq!(verify_on(&bytes, digest, &x86), Ok(()));
        // DENY: an aarch64 generic-host package is refused on the same x86_64 host (verify.rs step 5: triple)
        let mut a: Value = serde_json::from_slice(&record("demo", &elf())).unwrap();
        a["deployment_profile"] = json!("generic-host");
        let arm = assemble(
            "demo",
            &elf(),
            &serde_json::to_vec(&a).unwrap(),
            EMPTY_INV,
            &c,
        )
        .unwrap();
        let (abytes, adigest, am) = bytes_of(arm);
        assert_eq!(verify(&abytes, adigest, &am), Ok(())); // admissible on its own aarch64 host
        assert_eq!(
            verify_on(&abytes, adigest, &x86),
            Err(DepCode::TargetMismatch)
        );
    }

    /// `verify` against a given node platform instead of the manifest's own.
    fn verify_on(
        bytes: &[u8],
        digest: nv_stx_package::ArtifactDigest,
        pf: &PlatformFacts,
    ) -> Result<(), DepCode> {
        let mut ceilings = Ceilings::interim_node().unwrap();
        ceilings.tenant = Some(ceilings.node.clone());
        let policy = nv_stx_package::VerificationPolicy {
            mode: nv_stx_package::AdmissionMode::Development {
                epoch: std::num::NonZeroU64::MIN,
            },
            trust: None,
            platform: pf,
            abi_basis: nv_stx_package::AbiBasis::InstalledHost,
            staging_budget_bytes: u64::MAX,
            expected_digest: Some(digest),
            now_unix_s: None,
            install_authority: InstallAuthority::Node,
            ceilings: Some(&ceilings),
        };
        match verify_slice(bytes, &policy) {
            Ok(_) => Ok(()),
            Err(e) => Err(e.rejection().expect("a refusal, not a harness error").code),
        }
    }

    #[test]
    fn self_verify_admits_the_package_and_refuses_each_defect() {
        let bin = elf();
        let c = checked("demo");
        let pkg = assemble("demo", &bin, &record("demo", &bin), EMPTY_INV, &c).unwrap();
        let (bytes, digest, m) = bytes_of(pkg);
        // steps 2-14 pass, with every step-8 check (V8, V9, V10, V11, V12) under node authority
        assert_eq!(verify(&bytes, digest, &m), Ok(()));
        // a configless bucket plugin without privileged code is admissible under a tenant ceiling equal to the node's
        assert_eq!(
            verify_as(&bytes, digest, &m, InstallAuthority::Tenant),
            Ok(())
        );
        // falsification 1: a privileges value other than the projection is V10's refusal
        let mut bad = c.clone();
        bad["privileges"]["unsafe_exception"] = json!(true);
        let pkg = assemble("demo", &bin, &record("demo", &bin), EMPTY_INV, &bad).unwrap();
        let (bytes, digest, m) = bytes_of(pkg);
        assert_eq!(verify(&bytes, digest, &m), Err(DepCode::ExtPackageRejected));
        // falsification 2: a file whose bytes differ from its files[] digest is refused at step 4
        let pkg = assemble("demo", &bin, &record("demo", &bin), EMPTY_INV, &c).unwrap();
        let (mut bytes, digest, m) = bytes_of(pkg);
        let at = bytes
            .windows(b"slice 3 test worker".len())
            .position(|w| w == b"slice 3 test worker")
            .unwrap();
        bytes[at] ^= 0x20;
        assert_eq!(
            verify(&bytes, digest, &m),
            Err(DepCode::ArtifactDigestMismatch)
        );
    }

    /// The accepting case end to end through `pack`'s writer: the scaffolded `dev0-noop`, publisher `dev-local`,
    /// assembled from its dist output, self-verified (`main::write_package`: steps 2-14, V8-V12 at step 8 under node
    /// authority and the interim node ceilings) and written; the written bytes verify again.
    #[test]
    fn dev0_noop_packs_with_publisher_dev_local() {
        let bin = elf();
        let c = checked("dev0-noop");
        let pkg = assemble("dev0-noop", &bin, &record("dev0-noop", &bin), EMPTY_INV, &c).unwrap();
        assert_eq!(
            pkg.manifest.publisher.id,
            nv_stx_package::assemble::DEV_PUBLISHER
        );
        assert_eq!(pkg.manifest.publisher.id, "dev-local"); // the literal, independent of the constant
        let manifest = pkg.manifest.clone();
        let dir = std::env::temp_dir().join(format!("nvstx-dev0-noop-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let out = dir.join("dev0-noop.nvx");
        let (path, summary) = crate::write_package(pkg, out.clone(), false)
            .unwrap_or_else(|e| panic!("pack refused dev0-noop: {e}"));
        assert_eq!(path, out);
        assert_eq!(summary["publisher"], "dev-local");
        assert_eq!(summary["name"], "dev0-noop");
        assert_eq!(summary["signature_status"], "not_required_development");
        let bytes = std::fs::read(&out).unwrap();
        let digest: nv_stx_package::ArtifactDigest = summary["artifact_digest"]
            .as_str()
            .unwrap()
            .parse()
            .unwrap();
        // the written bytes verify again under the self-verify's policy
        let m = manifest; // declared_platform reads only target and abi, which the writer keeps
        assert_eq!(verify(&bytes, digest, &m), Ok(()));
        // DENY on the same bytes: without ceilings step 8 refuses (fail closed), with V11's subcode
        let pf = crate::declared_platform(&m);
        let none = nv_stx_package::VerificationPolicy {
            mode: nv_stx_package::AdmissionMode::Development {
                epoch: std::num::NonZeroU64::MIN,
            },
            trust: None,
            platform: &pf,
            abi_basis: nv_stx_package::AbiBasis::InstalledHost,
            staging_budget_bytes: u64::MAX,
            expected_digest: Some(digest),
            now_unix_s: None,
            install_authority: InstallAuthority::Node,
            ceilings: None,
        };
        let e = verify_slice(&bytes, &none).err().unwrap();
        let r = e.rejection().unwrap();
        assert_eq!(r.code, DepCode::ExtPackageRejected);
        assert!(r.detail.starts_with("capability_ceiling: "), "{}", r.detail);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// `bin` with a `#[config]` schema embedded as `plugin!(.., config = T, ..)` leaves it (the macro's byte layout).
    fn with_schema(bin: &[u8], schema: &[u8]) -> Vec<u8> {
        let mut b = bin.to_vec();
        b.extend_from_slice(CONFIG_MAGIC);
        b.extend_from_slice(&u32::try_from(schema.len()).unwrap().to_le_bytes());
        b.extend_from_slice(schema);
        b.extend_from_slice(b"\0trailing code\0");
        b
    }

    /// pdk-probe's schema as `#[config]` generates it (plugins/pdk-probe `unit_settings_schema`).
    const PROBE_SCHEMA: &[u8] = br#"{"additionalProperties":false,"properties":{"max_id_len":{"maximum":256,"minimum":1,"type":"integer"},"mode":{"enum":["enforce","observe"],"maxLength":7,"type":"string"},"probe_key":{"maxLength":64,"type":"string"}},"required":["max_id_len","mode"],"type":"object"}"#;

    /// WP-D1-08 task 2 (C1), ALLOW: a worker with an embedded `#[config]` schema packs into a configured descriptor
    /// (`configless: false`, the schema as the bucket_binding scope and its file), and the self-verify's V9 (the agent's
    /// own `pcfg::admit_packed_descriptor`) admits it under node and tenant authority.
    #[test]
    fn c1_a_configured_worker_packs_and_v9_admits_it() {
        let bin = with_schema(&elf(), PROBE_SCHEMA);
        let c = checked("demo");
        let pkg = assemble("demo", &bin, &record("demo", &bin), EMPTY_INV, &c).unwrap();
        let file = |p: &str| pkg.files.iter().find(|(f, _, _)| f == p).unwrap().2.clone();
        let d: Value = serde_json::from_slice(&file(DESCRIPTOR_PATH)).unwrap();
        assert_eq!(d["configless"], false);
        assert_eq!(
            d["scopes"],
            json!([{"scope": "bucket_binding", "schema": serde_json::from_slice::<Value>(PROBE_SCHEMA).unwrap()}])
        );
        // the macro writes canonical text, so the scope file is the same bytes
        assert_eq!(file(&schema_path()), PROBE_SCHEMA);
        // the digest over JCS(scopes), spelled out independently of `descriptor`
        let mut canon = br#"[{"schema":"#.to_vec();
        canon.extend_from_slice(PROBE_SCHEMA);
        canon.extend_from_slice(br#","scope":"bucket_binding"}]"#);
        assert_eq!(pkg.manifest.config.schema_sha256, hex(&sha256(&canon)));
        let (bytes, digest, m) = bytes_of(pkg);
        assert_eq!(verify(&bytes, digest, &m), Ok(()));
        assert_eq!(
            verify_as(&bytes, digest, &m, InstallAuthority::Tenant),
            Ok(())
        );
    }

    /// WP-D1-08 task 2 (C1), DENY: two embedded schemas, a truncated one and a non-JSON one refuse at pack, and a schema
    /// outside the admitted subset (a `pattern`) is refused by the self-verify's V9; none is ever packed configless.
    #[test]
    fn c1_a_bad_embedded_schema_never_packs() {
        let c = checked("demo");
        let refused =
            |bin: &[u8]| assemble("demo", bin, &record("demo", bin), EMPTY_INV, &c).is_err();
        let twice = with_schema(&with_schema(&elf(), PROBE_SCHEMA), PROBE_SCHEMA);
        assert!(refused(&twice), "two schemas");
        let mut cut = with_schema(&elf(), PROBE_SCHEMA);
        cut.truncate(elf().len() + CONFIG_MAGIC.len() + 4 + 10);
        assert!(refused(&cut), "truncated");
        assert!(refused(&with_schema(&elf(), b"{not json")), "not JSON");
        let outside = br#"{"additionalProperties":false,"properties":{"k":{"maxLength":4,"pattern":"^a","type":"string"}},"type":"object"}"#;
        let bin = with_schema(&elf(), outside);
        let pkg = assemble("demo", &bin, &record("demo", &bin), EMPTY_INV, &c).unwrap();
        let (bytes, digest, m) = bytes_of(pkg);
        assert_eq!(verify(&bytes, digest, &m), Err(DepCode::ExtPackageRejected));
        // control: the same worker without a marker is the configless package
        assert_eq!(embedded_schema(&elf()).unwrap(), None);
    }

    /// The template's author manifest with `extra` appended, through `check` (pack's first step).
    fn checked_with(name: &str, extra: &str) -> Result<Value, Failure> {
        let files = crate::scaffold::render(name, "rust-multi-hook", None).unwrap();
        let toml = files
            .iter()
            .find(|(p, _)| p.to_str() == Some("nv-stx-plugin.toml"))
            .unwrap();
        let text = format!("{}\n{extra}", std::str::from_utf8(&toml.1).unwrap());
        crate::check::check_text(&text, true)
    }

    const BOTH_CALLBACKS: &str = "[callbacks.probe_validate]\nkind = \"validate\"\n[callbacks.probe_options]\nkind = \"options\"\n";

    /// S2.9b, ALLOW: a configured worker whose author manifest declares a validate and an options callback packs both,
    /// as `extension.callbacks[]` entries whose schema references resolve to listed files with those files' SHA-256,
    /// and as descriptor `callbacks[]` entries whose digests are the same files' (spelled here as `sha256:` + hex of the
    /// bytes, independently of `descriptor`). The self-verify (V8-V12, with the agent's own descriptor lint at V9)
    /// admits the package.
    #[test]
    fn s29b_declared_callbacks_pack_into_the_extension_and_the_descriptor() {
        let bin = with_schema(&elf(), PROBE_SCHEMA);
        let c = checked_with("demo", BOTH_CALLBACKS).unwrap();
        let pkg = assemble("demo", &bin, &record("demo", &bin), EMPTY_INV, &c).unwrap();
        let paths: Vec<&str> = pkg.files.iter().map(|(p, _, _)| p.as_str()).collect();
        assert_eq!(
            paths,
            [
                "bin/demo",
                "config/descriptor.json",
                "config/schemas/bucket_binding.schema.json",
                "config/callbacks/options.output.schema.json",
                "config/callbacks/validate.output.schema.json",
                "sbom/demo.cdx.json",
                "provenance/build-record.v1.json",
            ]
        );
        let file = |p: &str| {
            pkg.files
                .iter()
                .find(|(f, _, _)| f == p)
                .unwrap_or_else(|| panic!("{p} is not packed"))
                .2
                .clone()
        };
        let sha = |p: &str| hex(&sha256(&file(p)));
        // the output schemas are JSON objects
        for p in [
            "config/callbacks/options.output.schema.json",
            "config/callbacks/validate.output.schema.json",
        ] {
            let v: Value = serde_json::from_slice(&file(p)).unwrap();
            assert_eq!(v["type"], "object", "{p}");
        }
        let ext = pkg.manifest.extension.as_ref().unwrap();
        let budget = json!({"cpu_ms": 200, "wall_ms": 2000, "memory_bytes": 67_108_864, "output_bytes": 262_144});
        let input = "config/schemas/bucket_binding.schema.json";
        let (vout, oout) = (
            "config/callbacks/validate.output.schema.json",
            "config/callbacks/options.output.schema.json",
        );
        assert_eq!(
            ext["callbacks"],
            json!([
                {"name": "probe_options", "kind": "options",
                 "input_schema": {"path": input, "sha256": sha(input)},
                 "output_schema": {"path": oout, "sha256": sha(oout)}, "budget": budget},
                {"name": "probe_validate", "kind": "validate",
                 "input_schema": {"path": input, "sha256": sha(input)},
                 "output_schema": {"path": vout, "sha256": sha(vout)}, "budget": budget},
            ])
        );
        let d: Value = serde_json::from_slice(&file(DESCRIPTOR_PATH)).unwrap();
        let digest = |p: &str| format!("sha256:{}", sha(p));
        assert_eq!(
            d["callbacks"],
            json!([
                {"name": "probe_options", "kind": "options", "scope": "bucket_binding",
                 "input_schema_digest": digest(input), "output_schema_digest": digest(oout),
                 "dependencies": []},
                {"name": "probe_validate", "kind": "validate", "scope": "bucket_binding",
                 "input_schema_digest": digest(input), "output_schema_digest": digest(vout),
                 "dependencies": []},
            ])
        );
        // the scope schema file is still the embedded schema's bytes
        assert_eq!(file(input), PROBE_SCHEMA);
        let (bytes, digest, m) = bytes_of(pkg);
        // the writer's files[] holds the same digests the references name
        for f in &m.files {
            if f.path.starts_with("config/") && f.path != DESCRIPTOR_PATH {
                assert!(
                    ext_refs(&m).contains(&(f.path.clone(), f.sha256.clone())),
                    "{}",
                    f.path
                );
            }
        }
        assert_eq!(verify(&bytes, digest, &m), Ok(()));
    }

    /// Every (path, sha256) an `extension.callbacks[]` schema reference names.
    fn ext_refs(m: &ArtifactManifest) -> Vec<(String, String)> {
        let ext = m.extension.as_ref().unwrap();
        ext["callbacks"]
            .as_array()
            .unwrap()
            .iter()
            .flat_map(|c| [&c["input_schema"], &c["output_schema"]])
            .map(|r| {
                (
                    r["path"].as_str().unwrap().to_owned(),
                    r["sha256"].as_str().unwrap().to_owned(),
                )
            })
            .collect()
    }

    /// S2.9b, DENY: a callback on a configless worker (no `#[config]`) never packs, since the descriptor lint refuses
    /// callbacks on a configless descriptor; an unknown key or kind in `[callbacks.x]`, or a second callback of one
    /// kind, stops `pack` at its first step. PRESERVE: the same configless worker without callbacks packs.
    #[test]
    fn s29b_a_callback_pack_cannot_write_is_refused() {
        let bin = elf();
        let c = checked_with("demo", "[callbacks.probe_validate]\nkind = \"validate\"\n").unwrap();
        let e = assemble("demo", &bin, &record("demo", &bin), EMPTY_INV, &c)
            .err()
            .expect("a configless worker with a callback is refused");
        assert_eq!(e.kind, ErrorKind::ValidationFailed, "{e}");
        assert!(e.to_string().contains("no settings"), "{e}");
        assert!(
            descriptor(
                "demo",
                None,
                &serde_json::from_value::<Vec<DeclaredCallback>>(c["callbacks"].clone()).unwrap()
            )
            .is_err()
        );
        for bad in [
            "[callbacks.x]\nkind = \"validate\"\nbudget = 1\n",
            "[callbacks.x]\nkind = \"preview\"\n",
            "[callbacks.x]\nkind = \"validate\"\n[callbacks.y]\nkind = \"validate\"\n",
        ] {
            assert_eq!(
                checked_with("demo", bad).err().map(|e| e.kind),
                Some(ErrorKind::ValidationFailed),
                "{bad}"
            );
        }
        let c = checked_with("demo", "").unwrap();
        assert!(assemble("demo", &bin, &record("demo", &bin), EMPTY_INV, &c).is_ok());
    }

    #[test]
    fn descriptor_is_the_packed_form() {
        let (bytes, digest, schema) = descriptor("demo", None, &[]).unwrap();
        assert_eq!(schema, CONFIGLESS_SCHEMA);
        let d: Value = serde_json::from_slice(&bytes).unwrap();
        assert!(d.get("release_id").is_none() && d.get("artifact_digest").is_none());
        assert_eq!(d["package_id"], "demo");
        assert_eq!(d["configless"], true);
        assert_eq!(
            d["scopes"],
            json!([{"scope": "bucket_binding", "schema": {"additionalProperties": false, "type": "object"}}])
        );
        // the digest is over JCS(scopes), recomputed here from the literal canonical text (an independent spelling)
        let canon = br#"[{"schema":{"additionalProperties":false,"type":"object"},"scope":"bucket_binding"}]"#;
        assert_eq!(digest, sha256(canon));
        assert_eq!(d["schema_digest"], format!("sha256:{}", hex(&digest)));
        // D2: the manifest pins the same bytes, bare hex
        let bin = elf();
        let pkg = assemble(
            "demo",
            &bin,
            &record("demo", &bin),
            EMPTY_INV,
            &checked("demo"),
        )
        .unwrap();
        assert_eq!(pkg.manifest.config.descriptor_path, DESCRIPTOR_PATH);
        assert_eq!(pkg.manifest.config.schema_sha256, hex(&digest));
        let packed = pkg
            .files
            .iter()
            .find(|(p, _, _)| p == DESCRIPTOR_PATH)
            .unwrap();
        assert_eq!(packed.2, bytes);
    }

    #[test]
    fn a_record_for_another_binary_is_refused() {
        let bin = elf();
        let c = checked("demo");
        let mut other = bin.clone();
        other.push(0);
        let e = assemble("demo", &bin, &record("demo", &other), EMPTY_INV, &c)
            .err()
            .expect("a record for another binary is refused");
        assert_eq!(e.kind, ErrorKind::ValidationFailed, "{e}");
        assert!(e.to_string().contains("binary.sha256"), "{e}");
        // and an inventory that lists unsafe code is never packaged (D3, V10)
        // a serde_json value, not a byte raw string: xtask check-unsafe does not strip `br#"…"#` literals
        let inv = serde_json::to_vec(&json!({"artifact": "demo",
            "first_party_unsafe": [{"crate": "demo", "policy": "unsafe-allowed"}],
            "third_party_native": [], "third_party_vendored": []}))
        .unwrap();
        assert!(assemble("demo", &bin, &record("demo", &bin), &inv, &c).is_err());
        let mut no_forbid = c.clone();
        no_forbid["extension"]["unsafe_inventory"]["forbid_unsafe"] = json!(false);
        assert!(assemble("demo", &bin, &record("demo", &bin), EMPTY_INV, &no_forbid).is_err());
    }

    #[test]
    fn package_flags_belong_to_the_full_form() {
        let v = |s: &[&str]| s.iter().map(|x| (*x).to_owned()).collect::<Vec<_>>();
        let base = ["--dir", "/p", "--target", crate::build::PLUGIN_TARGET];
        let e = parse_pack(&v(
            &[&base[..], &["--build-only", "--out", "/x.nvx"]].concat()
        ))
        .unwrap_err();
        assert!(e.contains("--build-only writes no package"), "{e}");
        assert!(parse_pack(&v(&base)).unwrap_err().contains("--kernel-min"));
        let full = [
            &base[..],
            &[
                "--kernel-min",
                "6.8",
                "--memory-bytes",
                "1",
                "--cpu-milli",
                "2",
                "--force",
            ],
        ]
        .concat();
        let (b, o) = parse_pack(&v(&full)).unwrap();
        assert!(!b.build_only);
        let o = o.unwrap();
        assert!(o.force && o.memory_bytes == 1 && o.cpu_milli == 2 && o.out.is_none());
        let (b, o) = parse_pack(&v(&[&base[..], &["--build-only"]].concat())).unwrap();
        assert!(b.build_only && o.is_none());
    }
}
