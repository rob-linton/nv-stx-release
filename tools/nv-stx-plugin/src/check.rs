//! `pack --dir <project> --check` (WP-D1-06 task 4 slice 1): reads the author manifest `nv-stx-plugin.toml`
//! (SEAM-16 0.9 §3.4.1), derives the `extension` object and the core `privileges` field (§3.4.2) through the typed
//! [`ExtensionManifest`], and runs every check the PDK can run before a build: the schema's shape, the V10
//! projection and cross-field rules, and the V12 author-text and error-declaration rules (§3.6). It writes nothing.
//! It never claims "verified": only the full `pack` self-verify (SEAM-19 steps 2-14, with V8-V12 at step 8) does.
//!
//! Fields §3.4.1 gives no author key for take a **provisional** default, listed in the output (plan P1-P6, sent to
//! the SEAM-16 owner as questions on 2 November 2026); nothing is filled in silently.

use crate::failure::Failure;
use nv_stx_errors::ErrorKind;
use nv_stx_package::extension::manifest::{
    Bundle, CallbackKind, CapabilityRequest, CompatibleProfiles, ExtensionClass, ExtensionManifest,
    FailureModeDecl, HookDeclaration, Hosting, HostingModeKind, MetricDecl, Privileges,
    ProcessingProfile, ProcessingProperties, ProfileRef, UnsafeInventory, WorkerResources,
};
use nv_stx_package::extension::{
    ByteAccess, FailurePolicy, HookCatalogue, HookMode, PluginErrorDecl, check_error_declarations,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// The `extension` fields `--check` fills with a provisional default (plan P1-P6), in the output's `provisional`.
pub(crate) const PROVISIONAL: [&str; 13] = [
    "bundles[].required",
    "bundles[].valid_with",
    "worker_resources",
    "unsafe_inventory.unsafe_crates",
    "unsafe_inventory.ffi",
    "processing_profiles",
    "egress",
    "callbacks[].budget",
    "output_schemas",
    "provides",
    "native_dependencies",
    "state_schemas",
    "hosting",
];

/// P3 (SEAM-16 owner ruling, 2 November 2026): §3.30's worker defaults (pids 32, fds 64, scratch 64 MiB) and its
/// output ratio 8 (8000 permille) when the package requests `derived.create`, else 0 (it writes no output; 0 for a
/// writer would refuse its own outputs at run time).
fn worker_defaults(capabilities: &[CapabilityRequest]) -> WorkerResources {
    WorkerResources {
        pids: 32,
        fds: 64,
        scratch_bytes: 64 * 1024 * 1024,
        output_ratio: if capabilities.iter().any(|c| c.name == "derived.create") {
            8000
        } else {
            0
        },
    }
}

/// P4 (owner ruling): `forbid_unsafe` is the crate root's `#![forbid(unsafe_code)]` attribute, in code (comments and
/// strings stripped); a lint setting alone does not prove it. One implementation with `pack --build-only`'s gate.
pub(crate) fn root_forbids_unsafe(main_rs: &str) -> bool {
    crate::build::root_attribute_forbids_unsafe(main_rs)
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
struct PackageToml {
    name: String,
    version: String,
    publisher: String,
    class: ExtensionClass,
    sdk_abi: String,
    entry: String,
}

/// `[hooks."<hook>"]`: SEAM-16 §3.4.1 spells these keys with underscores (`failure_mode`), unlike `[package]`
/// `sdk-abi`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct HookToml {
    bundle: String,
    required: bool,
    #[serde(default)]
    mode: Option<HookMode>,
    #[serde(default)]
    failure_mode: Option<FailurePolicy>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct PropertiesToml {
    #[serde(default)]
    deterministic: bool,
    #[serde(default)]
    range_independent: bool,
    #[serde(default)]
    streaming: bool,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct ProfilesToml {
    #[serde(default)]
    security: Vec<ProfileRef>,
    #[serde(default)]
    transport: Vec<String>,
}

/// `nv-stx-plugin.toml` (SEAM-16 0.9 §3.4.1). Every level refuses an unknown key: an author's typo is an error,
/// never a silently ignored setting.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct AuthorManifest {
    package: PackageToml,
    #[serde(default)]
    hooks: BTreeMap<String, HookToml>,
    /// `request = [...]` beside `[capabilities."<name>"]` tables: parsed by hand ([`capabilities`]).
    #[serde(default)]
    capabilities: BTreeMap<String, toml::Value>,
    #[serde(default)]
    properties: PropertiesToml,
    #[serde(default)]
    errors: Vec<PluginErrorDecl>,
    /// `[[metrics]]` (WP-D2-02 slice 7): `name`, `kind` and `help`, written unchanged as `extension.metrics[]`.
    #[serde(default)]
    metrics: Vec<MetricDecl>,
    #[serde(default)]
    compatible_profiles: ProfilesToml,
    /// `[callbacks.<name>]` (S2.9b): the configuration callbacks the worker implements; `pack` writes them
    /// ([`declared_callbacks`]).
    #[serde(default)]
    callbacks: BTreeMap<String, CallbackToml>,
}

/// `[callbacks.<name>]`: the callback's kind only. Its scope is `pack`'s one scope (`bucket_binding`), its input schema
/// that scope's schema, its output schema the PDK's fixed one for the kind, and its budget SEAM-17 §3.16.7's defaults.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct CallbackToml {
    kind: CallbackKind,
}

/// One declared callback as `--check` reports it under `callbacks` and `pack` reads it back: `extension.callbacks[]`
/// needs the scope schema's file digest, which only the built worker carries, so `pack` writes the entries.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct DeclaredCallback {
    pub(crate) name: String,
    pub(crate) kind: CallbackKind,
}

/// The descriptor's callback name rule (SEAM-17 `CallbackDecl.name`, `[a-z][a-z0-9_]{0,63}`), stricter than the
/// manifest's, so a name both admit.
fn callback_name_ok(name: &str) -> bool {
    let mut b = name.bytes();
    b.next().is_some_and(|c| c.is_ascii_lowercase())
        && name.len() <= 64
        && b.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'_')
}

/// The `[callbacks]` table, by name: each name within the descriptor rule, and at most one callback of each kind (the
/// broker runs the first of a kind for the scope, so a second could never run).
fn declared_callbacks(
    table: &BTreeMap<String, CallbackToml>,
) -> Result<Vec<DeclaredCallback>, Failure> {
    let mut out: Vec<DeclaredCallback> = Vec::with_capacity(table.len());
    for (name, c) in table {
        if !callback_name_ok(name) {
            return Err(Failure::invalid(format!(
                "[callbacks.{name:?}]: a callback name is [a-z][a-z0-9_]{{0,63}}"
            )));
        }
        if let Some(first) = out.iter().find(|d| d.kind == c.kind) {
            return Err(Failure::invalid(format!(
                "[callbacks.{name:?}]: {:?} is declared by [callbacks.{:?}] already; one callback per kind",
                c.kind, first.name
            )));
        }
        out.push(DeclaredCallback {
            name: name.clone(),
            kind: c.kind,
        });
    }
    Ok(out)
}

/// Parsed `pack --dir … --check`.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct CheckArgs {
    pub(crate) dir: PathBuf,
}

pub(crate) fn parse_check(args: &[String]) -> Result<CheckArgs, String> {
    let mut dir = None;
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--dir" => {
                let v = it.next().ok_or("--dir needs a value")?;
                if dir.replace(PathBuf::from(v)).is_some() {
                    return Err("--dir given twice".to_owned());
                }
            }
            "--check" => {}
            other => return Err(format!("unknown pack --check argument {other:?}")),
        }
    }
    Ok(CheckArgs {
        dir: dir.ok_or("pack --check needs --dir <project>")?,
    })
}

/// `[capabilities]`: the short form `request = [...]` (version "1", reason "") and long-form tables
/// `[capabilities."<name>"]` with exactly `version` and `reason`; a name in both forms, or twice, is refused. `dev`
/// reads the request through it too (WP-D2-02 slice 5), so a run grants only what `pack` would write.
pub(crate) fn capabilities(
    table: &BTreeMap<String, toml::Value>,
) -> Result<Vec<CapabilityRequest>, Failure> {
    let mut out: BTreeMap<String, CapabilityRequest> = BTreeMap::new();
    let mut add = |c: CapabilityRequest| -> Result<(), Failure> {
        if out.contains_key(&c.name) {
            return Err(Failure::invalid(format!(
                "capability {} is requested twice (short and long form, or listed twice); state it once",
                c.name
            )));
        }
        out.insert(c.name.clone(), c);
        Ok(())
    };
    for (key, value) in table {
        if key == "request" {
            let list = value.as_array().ok_or_else(|| {
                Failure::invalid("[capabilities] request must be an array of capability names")
            })?;
            for v in list {
                let name = v.as_str().ok_or_else(|| {
                    Failure::invalid("[capabilities] request must hold only strings")
                })?;
                add(CapabilityRequest {
                    name: name.to_owned(),
                    version: "1".to_owned(),
                    reason: String::new(),
                })?;
            }
            continue;
        }
        let t = value.as_table().ok_or_else(|| {
            Failure::invalid(format!(
                "[capabilities] {key:?} must be a table with version and reason"
            ))
        })?;
        if let Some(extra) = t.keys().find(|k| *k != "version" && *k != "reason") {
            return Err(Failure::invalid(format!(
                "[capabilities.\"{key}\"] has unknown key {extra:?} (only version and reason)"
            )));
        }
        let field = |f: &str| {
            t.get(f)
                .and_then(|x| x.as_str())
                .map(str::to_owned)
                .ok_or_else(|| {
                    Failure::invalid(format!("[capabilities.\"{key}\"] needs a string {f}"))
                })
        };
        add(CapabilityRequest {
            name: key.clone(),
            version: field("version")?,
            reason: field("reason")?,
        })?;
    }
    Ok(out.into_values().collect())
}

/// Derives the `extension` object from an author manifest (§3.4.1 → §3.4.2). `forbid_unsafe` comes from the crate.
fn derive(
    author: &AuthorManifest,
    catalogue: &HookCatalogue,
    forbid_unsafe: bool,
) -> Result<ExtensionManifest, Failure> {
    let p = &author.package;
    // the core identity fields (SEAM-19 §3.14), shape only here; the core manifest itself is slice 3
    let name_ok = !p.name.is_empty()
        && p.name.len() <= 64
        && p.name
            .bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-');
    if !name_ok || p.version.is_empty() || p.publisher.is_empty() {
        return Err(Failure::invalid(format!(
            "[package] name {:?} must be [a-z0-9-]{{1,64}}, and version and publisher must not be empty",
            p.name
        )));
    }
    // P6: only bucket plugins until product_service_kind and hosting.service have author keys
    if p.class != ExtensionClass::BucketPlugin {
        return Err(Failure::new(
            ErrorKind::UnsupportedFeature,
            "pack --check supports class = \"bucket-plugin\" only so far (a provider needs \
             product_service_kind and hosting.service, which nv-stx-plugin.toml has no keys for yet)",
        ));
    }
    if p.sdk_abi != "1" {
        return Err(Failure::new(
            ErrorKind::UnsupportedFeature,
            format!("sdk-abi {:?}: this PDK speaks nvwk/1 only", p.sdk_abi),
        ));
    }
    let entry = p
        .entry
        .strip_prefix("bin/")
        .filter(|e| !e.is_empty() && !e.contains('/'))
        .ok_or_else(|| {
            Failure::invalid(format!("[package] entry {:?} must be bin/<name>", p.entry))
        })?;
    let mut hooks = Vec::new();
    let mut failure_modes = Vec::new();
    // P5 (owner ruling): metadata-only when every declared hook's catalogue byte access is none, else streaming
    let mut metadata_only = true;
    let mut bundles: BTreeMap<&str, (bool, Vec<String>)> = BTreeMap::new();
    for (name, h) in &author.hooks {
        let known = catalogue
            .hook(name)
            .filter(|c| c.subscribable)
            .ok_or_else(|| {
                Failure::invalid(format!(
                    "hook {name:?} is not a subscribable hook of the SEAM-16 §3.9.1 catalogue"
                ))
            })?;
        let mode = match (h.mode, known.modes.as_slice()) {
            (Some(m), _) => m,
            (None, [only]) => only.mode,
            (None, offered) => {
                return Err(Failure::invalid(format!(
                    "hook {name:?} needs mode = one of {:?}: the catalogue offers more than one",
                    offered.iter().map(|m| m.mode).collect::<Vec<_>>()
                )));
            }
        };
        // SEAM-16 INV-EXT-18: a required gate never fails open; a failure mode outside the class's set is refused
        let set = catalogue.policies(name, mode, h.required).ok_or_else(|| {
            Failure::invalid(format!(
                "hook {name:?} in mode {mode:?} cannot be declared required = {} (SEAM-16 §3.10.4)",
                h.required
            ))
        })?;
        let policy = h.failure_mode.unwrap_or(set.default);
        if !set.allowed.contains(&policy) {
            return Err(Failure::invalid(format!(
                "hook {name:?}: failure_mode {policy:?} is outside the allowed set {:?} for a {} declaration",
                set.allowed,
                if h.required { "required" } else { "optional" }
            )));
        }
        hooks.push(HookDeclaration {
            hook: name.clone(),
            bundle: h.bundle.clone(),
            required: h.required,
            mode,
        });
        failure_modes.push(FailureModeDecl {
            hook: name.clone(),
            on_timeout: policy,
            on_error: policy,
            on_crash: policy,
        });
        metadata_only &= known.byte_access == ByteAccess::None;
        let b = bundles.entry(h.bundle.as_str()).or_default();
        b.0 |= h.required; // P1
        b.1.push(name.clone());
    }
    let capabilities = capabilities(&author.capabilities)?;
    let worker_resources = worker_defaults(&capabilities);
    Ok(ExtensionManifest {
        extension_version: 1,
        required_features: vec![],
        class: p.class,
        product_service_kind: None,
        hosting: Hosting {
            modes: vec![HostingModeKind::SandboxedWorker],
            service: None,
            entry: entry.to_owned(),
        },
        native_dependencies: vec![],
        hooks,
        bundles: bundles
            .into_iter()
            .map(|(id, (required, hooks))| Bundle {
                id: id.to_owned(),
                required,
                hooks,
                valid_with: vec![], // P2
            })
            .collect(),
        provides: vec![],
        capabilities,
        egress: vec![],
        callbacks: vec![],
        output_schemas: vec![],
        worker_resources: Some(worker_resources), // P3
        properties: ProcessingProperties {
            deterministic: author.properties.deterministic,
            range_independent: author.properties.range_independent,
            streaming: author.properties.streaming,
        },
        processing_profiles: vec![if metadata_only {
            ProcessingProfile::MetadataOnly
        } else {
            ProcessingProfile::Streaming
        }],
        state_schemas: vec![],
        failure_modes,
        errors: author.errors.clone(),
        // WP-D2-02 slice 7: written only when declared, so a package without metrics keeps its manifest bytes
        metrics: (!author.metrics.is_empty()).then(|| author.metrics.clone()),
        compatible_profiles: CompatibleProfiles {
            security: author.compatible_profiles.security.clone(),
            transport: author.compatible_profiles.transport.clone(),
        },
        unsafe_inventory: UnsafeInventory {
            forbid_unsafe,
            unsafe_crates: vec![], // P4: a build product (slice 3)
            ffi: vec![],
        },
        integration: None,
        upgrade_guidance: None,
        // S4.20 P1b-2b: a bucket plugin is never ticked by the host (V10 refuses tick_s on one)
        tick_s: None,
        tick_capabilities: None,
        extensions: None,
    })
}

/// Every pre-build check on a derived `extension`; returns (extension JSON, privileges JSON).
fn checks(ext: &ExtensionManifest, catalogue: &HookCatalogue) -> Result<(Value, Value), Failure> {
    let shape = |e: &dyn std::fmt::Display| Failure::invalid(format!("extension shape: {e}"));
    let v = ext.to_value().map_err(|e| shape(&e))?;
    // the schema's verdict, through #292's typed reading of what is written
    let back = ExtensionManifest::from_value(&v).map_err(|e| shape(&e))?;
    if &back != ext {
        return Err(Failure::internal(
            "the extension did not read back unchanged",
        ));
    }
    // V10 projection, re-validated from what is written (agreed with the SEAM-16 owner, 2 November 2026)
    let projection = ext.privileges();
    let pv = serde_json::to_value(&projection)
        .map_err(|e| Failure::internal(format!("privileges: {e}")))?;
    let read = Privileges::from_value(&pv).map_err(|e| shape(&e))?;
    if read != projection {
        return Err(Failure::invalid(
            "privileges: the written value differs from the V10 projection",
        ));
    }
    ext.check_consistency(catalogue)
        .map_err(|e| Failure::invalid(format!("V10: {e}")))?;
    ext.check_declared_text()
        .map_err(|e| Failure::invalid(format!("V12: {e}")))?;
    let obj = v
        .as_object()
        .ok_or_else(|| Failure::internal("extension is not an object"))?;
    check_error_declarations(obj).map_err(|e| Failure::invalid(format!("V12 errors: {e}")))?;
    Ok((v, pv))
}

fn read(dir: &Path, f: &str) -> Result<String, Failure> {
    let p = dir.join(f);
    std::fs::read_to_string(&p).map_err(|e| Failure::io(&p, &e))
}

/// Checks the author manifest text with the crate's `forbid_unsafe`; returns the output JSON. (S2.9b) Its `callbacks`
/// lists the declared callbacks ([`DeclaredCallback`]); `extension.callbacks` stays empty here because each entry
/// names the scope schema's file digest, so `pack` writes the entries once the built worker gives that schema.
pub(crate) fn check_text(text: &str, forbid_unsafe: bool) -> Result<Value, Failure> {
    let author: AuthorManifest =
        toml::from_str(text).map_err(|e| Failure::invalid(format!("nv-stx-plugin.toml: {e}")))?;
    let catalogue =
        HookCatalogue::v1().map_err(|e| Failure::internal(format!("hook catalogue: {e}")))?;
    let ext = derive(&author, &catalogue, forbid_unsafe)?;
    let callbacks = declared_callbacks(&author.callbacks)?;
    let (extension, privileges) = checks(&ext, &catalogue)?;
    Ok(
        json!({"extension": extension, "privileges": privileges, "callbacks": callbacks,
              "provisional": PROVISIONAL}),
    )
}

/// Runs `pack --dir … --check`.
pub(crate) fn run_check(a: &CheckArgs) -> Result<Value, Failure> {
    let dir = std::fs::canonicalize(&a.dir).map_err(|e| Failure::io(&a.dir, &e))?;
    crate::build::identity(&dir)?; // Q4
    let forbid = root_forbids_unsafe(&read(&dir, "src/main.rs")?);
    check_text(&read(&dir, "nv-stx-plugin.toml")?, forbid)
}

#[cfg(test)]
mod tests {
    use super::*;

    const HEAD: &str = "[package]\nname = \"metadata-check\"\nversion = \"0.3.1\"\npublisher = \"dev-local\"\n\
                        class = \"bucket-plugin\"\nsdk-abi = \"1\"\nentry = \"bin/metadata-check\"\n";

    /// Every 0.9 optional key (SEAM-16 §3.4.1's second example, plus a short-form capability).
    const FULL: &str = r#"
[hooks]
"put.admit"        = { bundle = "core", required = true }
"object.validate"  = { bundle = "scan", required = true, mode = "job", failure_mode = "queue" }
"object.committed" = { bundle = "describe", required = false }

[capabilities]
request = ["metric.emit"]

[capabilities."source.read"]
version = "1"
reason  = "read the candidate being validated"

[properties]
deterministic = true
streaming     = true

[[errors]]
code    = "dataset.missing"
kind    = "validation_failed"
retry   = "no"
message = "dataset-id is required"

[[metrics]]
name = "rows_seen"
kind = "counter"
help = "rows the validator read"

[compatible_profiles]
security  = [{ id = "trusted-infrastructure", version = 1 }]
transport = ["accelerated-strict"]
"#;

    /// One declared counter (WP-D2-02 slice 7), which V10 requires with `metric.emit`.
    const METRIC: &str =
        "\n[[metrics]]\nname = \"rows_seen\"\nkind = \"counter\"\nhelp = \"rows read\"\n";

    fn ok(text: &str) -> Value {
        check_text(&format!("{HEAD}{text}"), true).unwrap()
    }
    fn refused(text: &str) -> Failure {
        check_text(&format!("{HEAD}{text}"), true).unwrap_err()
    }

    /// PRESERVE against an independent oracle: the expected `extension` and `privileges` are written by hand from
    /// SEAM-16 0.9 §3.4.1/§3.4.2, the §3.9.1 catalogue (put.admit sync gate, object.validate job → quarantine,
    /// object.committed async) and §3.10.4 (gate required → deny, quarantine required → queue, async optional →
    /// retry-then-dead-letter), not computed by the code under test.
    #[test]
    fn the_full_author_manifest_maps_to_the_hand_written_extension() {
        let out = ok(FULL);
        let expected_extension = json!({
            "extension_version": 1,
            "required_features": [],
            "class": "bucket-plugin",
            "hosting": {"modes": ["sandboxed-worker"], "entry": "metadata-check"},
            "native_dependencies": [],
            "hooks": [
                {"hook": "object.committed", "bundle": "describe", "required": false, "mode": "async"},
                {"hook": "object.validate", "bundle": "scan", "required": true, "mode": "job"},
                {"hook": "put.admit", "bundle": "core", "required": true, "mode": "sync"}
            ],
            "bundles": [
                {"id": "core", "required": true, "hooks": ["put.admit"], "valid_with": []},
                {"id": "describe", "required": false, "hooks": ["object.committed"], "valid_with": []},
                {"id": "scan", "required": true, "hooks": ["object.validate"], "valid_with": []}
            ],
            "provides": [],
            "capabilities": [
                {"name": "metric.emit", "version": "1", "reason": ""},
                {"name": "source.read", "version": "1", "reason": "read the candidate being validated"}
            ],
            "egress": [],
            "callbacks": [],
            "output_schemas": [],
            "worker_resources": {"pids": 32, "fds": 64, "scratch_bytes": 67108864, "output_ratio": 0},
            "properties": {"deterministic": true, "range_independent": false, "streaming": true},
            // object.validate reads the full candidate and object.committed reads the source (§3.9.1), so not
            // metadata-only (P5 owner ruling)
            "processing_profiles": ["streaming"],
            "state_schemas": [],
            "failure_modes": [
                {"hook": "object.committed", "on_timeout": "retry-then-dead-letter",
                 "on_error": "retry-then-dead-letter", "on_crash": "retry-then-dead-letter"},
                {"hook": "object.validate", "on_timeout": "queue", "on_error": "queue", "on_crash": "queue"},
                {"hook": "put.admit", "on_timeout": "deny", "on_error": "deny", "on_crash": "deny"}
            ],
            "errors": [{"code": "dataset.missing", "kind": "validation_failed", "retry": "no",
                        "message": "dataset-id is required"}],
            // WP-D2-02 slice 7: written unchanged; the privileges projection below does not change
            "metrics": [{"name": "rows_seen", "kind": "counter", "help": "rows the validator read"}],
            "compatible_profiles": {"security": [{"id": "trusted-infrastructure", "version": 1}],
                                    "transport": ["accelerated-strict"]},
            "unsafe_inventory": {"forbid_unsafe": true, "unsafe_crates": [], "ffi": []}
        });
        assert_eq!(out["extension"], expected_extension);
        assert_eq!(
            out["privileges"],
            json!({"class": "bucket-plugin", "capabilities": ["metric.emit", "source.read"],
                   "egress_profiles": [], "native_operations": [], "unsafe_exception": false})
        );
        assert_eq!(
            out["provisional"].as_array().unwrap().len(),
            PROVISIONAL.len()
        );
    }

    #[test]
    fn the_template_author_manifest_passes() {
        let files = crate::scaffold::render("demo-check", "rust-multi-hook", None).unwrap();
        let toml = files
            .iter()
            .find(|(p, _)| p.to_str() == Some("nv-stx-plugin.toml"))
            .unwrap();
        let out = check_text(std::str::from_utf8(&toml.1).unwrap(), true).unwrap();
        assert_eq!(out["extension"]["hooks"].as_array().unwrap().len(), 2);
        // put.admit and head.admit have byte access none (§3.9.1): metadata-only; no derived.create: ratio 0
        assert_eq!(
            out["extension"]["processing_profiles"],
            json!(["metadata-only"])
        );
        assert_eq!(out["extension"]["worker_resources"]["output_ratio"], 0);
    }

    #[test]
    fn a_writer_of_derived_output_gets_the_default_ratio() {
        let out = ok("\n[capabilities]\nrequest = [\"derived.create\"]\n");
        assert_eq!(out["extension"]["worker_resources"]["output_ratio"], 8000);
        let out = ok(&format!(
            "\n[capabilities]\nrequest = [\"metric.emit\"]\n{METRIC}"
        ));
        assert_eq!(out["extension"]["worker_resources"]["output_ratio"], 0);
    }

    /// WP-D2-02 slice 7. ALLOW: `metric.emit` with one declared metric. DENY, as V10: `metric.emit` without metrics,
    /// metrics without `metric.emit`, a duplicate name, the reserved prefix; as V12: help that is not plain text; as the
    /// schema: a bad name and an unknown key. A package without metrics writes no `metrics` member.
    #[test]
    fn metrics_are_written_only_when_declared_and_checked_by_v10_and_v12() {
        let emit = "\n[capabilities]\nrequest = [\"metric.emit\"]\n";
        let out = ok(&format!("{emit}{METRIC}"));
        assert_eq!(
            out["extension"]["metrics"],
            json!([{"name": "rows_seen", "kind": "counter", "help": "rows read"}])
        );
        assert_eq!(out["privileges"]["capabilities"], json!(["metric.emit"]));
        assert!(ok("").get("extension").unwrap().get("metrics").is_none());
        let metric = |name: &str, help: &str| {
            format!("\n[[metrics]]\nname = \"{name}\"\nkind = \"gauge\"\nhelp = \"{help}\"\n")
        };
        for (what, text, mention) in [
            ("metric.emit without metrics", emit.to_owned(), "V10"),
            ("metrics without metric.emit", METRIC.to_owned(), "V10"),
            (
                "a duplicate name",
                format!("{emit}{METRIC}{}", metric("rows_seen", "x")),
                "V10",
            ),
            (
                "the reserved prefix",
                format!("{emit}{}", metric("nvstx_rows", "x")),
                "V10",
            ),
            (
                "help with a placeholder",
                format!("{emit}{}", metric("rows", "rows {n}")),
                "V12",
            ),
            (
                "help with U+202E",
                format!("{emit}{}", metric("rows", "a\u{202E}b")),
                "V12",
            ),
            (
                "a bad name",
                format!("{emit}{}", metric("Rows", "x")),
                "shape",
            ),
            (
                "an unknown key",
                format!("{emit}{METRIC}unit = \"rows\"\n"),
                "nv-stx-plugin.toml",
            ),
        ] {
            let f = refused(&text);
            assert!(f.to_string().contains(mention), "{what}: {f}");
        }
    }

    #[test]
    fn forbid_unsafe_is_the_crate_root_attribute() {
        assert!(root_forbids_unsafe(
            "//! doc\n#![forbid(unsafe_code)]\nfn main() {}\n"
        ));
        // a lint table alone, or a mention in a comment, proves nothing (P4 owner ruling)
        assert!(!root_forbids_unsafe("fn main() {}\n"));
        assert!(!root_forbids_unsafe(
            "// we use #![forbid(unsafe_code)] elsewhere\nfn main() {}\n"
        ));
    }

    #[test]
    fn unknown_keys_are_refused_at_every_level() {
        assert!(refused("\n[hookz]\n").detail.contains("unknown field"));
        assert!(
            refused("\n[hooks]\n\"put.admit\" = { bundle = \"core\", required = true, bunlde = \"x\" }\n")
                .detail
                .contains("unknown field")
        );
        assert!(
            refused(
                "\n[capabilities.\"source.read\"]\nversion = \"1\"\nreason = \"r\"\nscope = \"x\"\n"
            )
            .detail
            .contains("unknown key")
        );
    }

    #[test]
    fn a_capability_in_both_forms_is_refused() {
        let e = refused(
            "\n[capabilities]\nrequest = [\"source.read\"]\n[capabilities.\"source.read\"]\nversion = \"1\"\nreason = \"r\"\n",
        );
        assert!(e.detail.contains("requested twice"), "{e}");
    }

    #[test]
    fn a_required_gate_never_fails_open() {
        // PRESERVE: the default for a required gate is deny
        let out = ok("\n[hooks]\n\"put.admit\" = { bundle = \"core\", required = true }\n");
        assert_eq!(out["extension"]["failure_modes"][0]["on_timeout"], "deny");
        // DENY: skip-on-timeout or best-effort on a required gate
        for p in ["skip-on-timeout", "best-effort"] {
            let e = refused(&format!(
                "\n[hooks]\n\"put.admit\" = {{ bundle = \"core\", required = true, failure_mode = \"{p}\" }}\n"
            ));
            assert!(e.detail.contains("outside the allowed set"), "{p}: {e}");
        }
        // DENY: a required best-effort declaration
        let e = refused(
            "\n[hooks]\n\"get.completed\" = { bundle = \"d\", required = true, mode = \"best-effort\" }\n",
        );
        assert!(e.detail.contains("cannot be declared required"), "{e}");
    }

    #[test]
    fn hook_modes_and_names_follow_the_catalogue() {
        let e = refused("\n[hooks]\n\"object.validate\" = { bundle = \"s\", required = true }\n");
        assert!(e.detail.contains("needs mode"), "{e}");
        let e = refused("\n[hooks]\n\"put.admti\" = { bundle = \"s\", required = true }\n");
        assert!(e.detail.contains("not a subscribable hook"), "{e}");
    }

    #[test]
    fn author_text_and_error_declarations_are_checked() {
        let e = refused(
            "\n[capabilities.\"source.read\"]\nversion = \"1\"\nreason = \"bad\\u0007bell\"\n",
        );
        assert!(
            e.detail.starts_with("V12") || e.detail.contains("shape"),
            "{e}"
        );
        let e = refused(
            "\n[[errors]]\ncode = \"Bad Code\"\nkind = \"validation_failed\"\nretry = \"no\"\nmessage = \"m\"\n",
        );
        assert_eq!(e.kind, ErrorKind::ValidationFailed, "{e}");
    }

    #[test]
    fn providers_and_other_abis_are_unsupported_so_far() {
        let base = HEAD.replace("bucket-plugin", "product-service");
        assert_eq!(
            check_text(&base, true).unwrap_err().kind,
            ErrorKind::UnsupportedFeature
        );
        let abi = HEAD.replace("sdk-abi = \"1\"", "sdk-abi = \"2\"");
        assert_eq!(
            check_text(&abi, true).unwrap_err().kind,
            ErrorKind::UnsupportedFeature
        );
    }

    /// The one `sdk-abi` check admits is the platform's `nvwk` version (`nv-stx-extension-api::nvwk`); the next one is
    /// refused.
    #[test]
    fn the_admitted_sdk_abi_is_the_one_nvwk_version() {
        let v = nv_stx_extension_api::nvwk::RPC_VERSION;
        let at = HEAD.replace("sdk-abi = \"1\"", &format!("sdk-abi = \"{v}\""));
        assert!(check_text(&at, true).is_ok());
        let next = HEAD.replace("sdk-abi = \"1\"", &format!("sdk-abi = \"{}\"", v + 1));
        assert_eq!(
            check_text(&next, true).unwrap_err().kind,
            ErrorKind::UnsupportedFeature
        );
    }

    /// S2.9b, ALLOW: `[callbacks.<name>]` with a kind is reported under `callbacks`, by name, and leaves the derived
    /// `extension` unchanged (`pack` writes its entries); none declared is the empty list.
    #[test]
    fn declared_callbacks_are_reported_for_pack() {
        let out = ok(
            "\n[callbacks.check_mode]\nkind = \"validate\"\n[callbacks.mode_choices]\nkind = \"options\"\n",
        );
        assert_eq!(
            out["callbacks"],
            json!([{"name": "check_mode", "kind": "validate"}, {"name": "mode_choices", "kind": "options"}])
        );
        assert_eq!(out["extension"]["callbacks"], json!([]));
        assert_eq!(out["extension"], ok("")["extension"]);
        assert_eq!(ok("")["callbacks"], json!([]));
    }

    /// S2.9b, DENY: an unknown key or kind, a missing kind, a name outside the descriptor rule (a dash, a dot, an upper
    /// case or leading digit, 65 bytes) and a second callback of one kind are refused.
    #[test]
    fn a_bad_callback_declaration_is_refused() {
        for (what, text, mention) in [
            (
                "an unknown key",
                "[callbacks.check]\nkind = \"validate\"\nscope = \"bucket_binding\"\n".to_owned(),
                "unknown field",
            ),
            (
                "an unknown kind",
                "[callbacks.check]\nkind = \"preview\"\n".to_owned(),
                "unknown variant",
            ),
            ("no kind", "[callbacks.check]\n".to_owned(), "missing field"),
            (
                "a dash",
                "[callbacks.check-mode]\nkind = \"validate\"\n".to_owned(),
                "a callback name is",
            ),
            (
                "a dot",
                "[callbacks.\"check.mode\"]\nkind = \"validate\"\n".to_owned(),
                "a callback name is",
            ),
            (
                "upper case",
                "[callbacks.Check]\nkind = \"validate\"\n".to_owned(),
                "a callback name is",
            ),
            (
                "a leading digit",
                "[callbacks.1check]\nkind = \"validate\"\n".to_owned(),
                "a callback name is",
            ),
            (
                "65 bytes",
                format!("[callbacks.{}]\nkind = \"validate\"\n", "c".repeat(65)),
                "a callback name is",
            ),
            (
                "two of one kind",
                "[callbacks.a]\nkind = \"options\"\n[callbacks.b]\nkind = \"options\"\n".to_owned(),
                "one callback per kind",
            ),
        ] {
            let f = refused(&format!("\n{text}"));
            assert!(f.to_string().contains(mention), "{what}: {f}");
        }
        // the longest admitted name is 64 bytes
        let longest = format!("\n[callbacks.{}]\nkind = \"validate\"\n", "c".repeat(64));
        assert_eq!(ok(&longest)["callbacks"][0]["kind"], "validate");
    }

    #[test]
    fn unsafe_exception_follows_the_crate() {
        let out = check_text(HEAD, false).unwrap();
        assert_eq!(out["privileges"]["unsafe_exception"], true);
        assert_eq!(out["extension"]["unsafe_inventory"]["forbid_unsafe"], false);
    }
}
