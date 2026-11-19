//! The typed `extension` object of `manifest.json` (`ExtensionManifest`, SEAM-16 0.9 §3.4.2) and the typed core
//! `privileges` field, with the shape of `schemas/records/ext-package-manifest.v1.schema.json`.
//!
//! - [`ExtensionManifest::from_value`] and [`Privileges::from_value`] accept exactly what the schema accepts: serde
//!   with `deny_unknown_fields` and closed enums for keys, types and enums, then hand-written checks of every schema
//!   `pattern`, length, bound and array rule (the `regex` crate is tool-class, SEAM-01 §3.14, as for the manifest
//!   core). String lengths count code points, as JSON Schema does. One deliberate difference: `null` is refused
//!   everywhere, also inside `extensions[*].value`, because the manifest is I-JSON (SEAM-19, `json.rs`).
//!   `tests/ct_ext_82_manifest_fixtures.rs` holds the two to the schema fixtures and to a mutation corpus whose
//!   verdicts come from an independent JSON Schema validator.
//! - Serialising a parsed manifest gives back the same JSON value, so `nv-stx-plugin pack` can build the struct,
//!   check it and write it.
//! - [`ExtensionManifest::privileges`] is the V10 projection (§3.4.2), [`ExtensionManifest::check_consistency`] the
//!   0.9 V10 cross-field rules and [`ExtensionManifest::check_declared_text`] the 0.9 V12 rule for author text.
//! - WP-D2-02 slice 7: the optional `metrics[]` (the approved set host method 0x000A emits from), with V10's
//!   [`check_metric_declarations`] and V12's plain-text rule for `help`.
//!
//! Not here: V3's registry checks (an unknown `required_features` entry, critical `extensions` entry, capability or
//! profile) and the wiring of these checks into `verify.rs` steps 3 and 8. V3's capability-name and profile checks
//! stay unimplemented at step 3; an unregistered capability is refused at step 8 by V11 (`capability_ceiling`,
//! [`super::ceilings`]).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::{FailurePolicy, HookCatalogue, HookMode, PluginErrorDecl, code_ok, is_format_char};
use crate::json::MAX_SAFE_INTEGER;
use crate::tar::path_ok;

// ------------------------------------------------------------------------------------------------ types

/// `extension.class` (SEAM-16 §3.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ExtensionClass {
    BucketPlugin,
    ProductService,
    DataPathProvider,
}

/// `extension.product_service_kind` (SEAM-16 §3.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ProductServiceKind {
    General,
    AuthenticationProvider,
    IntegrationAdapter,
    ManagementHandler,
}

/// A `HostingMode` kind (SEAM-16 §3.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum HostingModeKind {
    StaticLinked,
    CAbiModule,
    ProviderProcess,
    SandboxedWorker,
    RemoteWorker,
}

/// The data service that links or loads a `static-linked` or `c-abi-module` provider.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum DataService {
    Lb,
    Storage,
    Kms,
}

/// `extension.hosting`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Hosting {
    pub modes: Vec<HostingModeKind>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service: Option<DataService>,
    pub entry: String,
}

/// `extension.native_dependencies[]`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NativeDependency {
    pub name: String,
    /// The `DT_NEEDED` name an entrypoint uses for this library; V8 matches it exactly (§3.6.1, OD-EXT-33 (a)).
    pub soname: String,
    pub version: String,
    pub sha256: String,
    pub qualification_ref: String,
}

/// `extension.hooks[]` (SEAM-16 0.9 §3.4.2).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HookDeclaration {
    pub hook: String,
    pub bundle: String,
    pub required: bool,
    pub mode: HookMode,
}

/// `extension.bundles[]`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Bundle {
    pub id: String,
    pub required: bool,
    pub hooks: Vec<String>,
    pub valid_with: Vec<String>,
}

/// A contract-family major and the highest minor implemented.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FamilyVersion {
    pub major: u64,
    pub minor: u64,
}

/// `extension.provides[]`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProvidedContract {
    pub family: String,
    pub versions: Vec<FamilyVersion>,
    pub descriptor: SchemaRef,
}

/// `extension.capabilities[]`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CapabilityRequest {
    pub name: String,
    pub version: String,
    pub reason: String,
}

/// `extension.egress[]`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EgressRequest {
    pub destination_profile: String,
    pub operations: Vec<String>,
    pub max_bytes_per_invocation: u64,
}

/// `callbacks[].kind`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CallbackKind {
    Validate,
    Options,
}

/// `callbacks[].budget`, each value capped by SEAM-17 §3.16.7 at verification and binding.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CallbackBudget {
    pub cpu_ms: u64,
    pub wall_ms: u64,
    pub memory_bytes: u64,
    pub output_bytes: u64,
}

/// `extension.callbacks[]`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CallbackDecl {
    pub name: String,
    pub kind: CallbackKind,
    pub input_schema: SchemaRef,
    pub output_schema: SchemaRef,
    pub budget: CallbackBudget,
}

/// A package file listed in the core `files[]`, with that entry's digest.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SchemaRef {
    pub path: String,
    pub sha256: String,
}

/// `extension.worker_resources` (`output_ratio` in permille).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkerResources {
    pub pids: u64,
    pub fds: u64,
    pub scratch_bytes: u64,
    pub output_ratio: u64,
}

/// `extension.properties`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProcessingProperties {
    pub deterministic: bool,
    pub range_independent: bool,
    pub streaming: bool,
}

/// A `ProcessingProfile` (SEAM-16 §3.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ProcessingProfile {
    MetadataOnly,
    Streaming,
    BrokeredNative,
    NativeMapped,
    Remote,
}

/// `extension.state_schemas[]`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StateSchemaId {
    pub name: String,
    pub version: u64,
}

/// `extension.failure_modes[]`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FailureModeDecl {
    pub hook: String,
    pub on_timeout: FailurePolicy,
    pub on_error: FailurePolicy,
    pub on_crash: FailurePolicy,
}

/// A SEAM-02 §3.12 `ProfileRef`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProfileRef {
    pub id: String,
    pub version: u64,
}

/// `extension.compatible_profiles` (empty lists place no restriction).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CompatibleProfiles {
    pub security: Vec<ProfileRef>,
    pub transport: Vec<String>,
}

/// `unsafe_inventory.unsafe_crates[]`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UnsafeCrate {
    pub name: String,
    pub version: String,
}

/// `unsafe_inventory.ffi[]`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FfiDecl {
    pub library: String,
    pub reason: String,
}

/// `extension.unsafe_inventory`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UnsafeInventory {
    pub forbid_unsafe: bool,
    pub unsafe_crates: Vec<UnsafeCrate>,
    pub ffi: Vec<FfiDecl>,
}

/// `metrics[].kind` (WP-D2-02 slice 7): what an `emit_metric` value means.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum MetricKind {
    /// A monotonic count: each call adds a delta ≥ 0.
    Counter,
    /// A level: each call sets any i64.
    Gauge,
}

/// `extension.metrics[]` (WP-D2-02 slice 7; SEAM-16 owner's ruling of 10 November 2026): one metric the package may
/// emit through host method 0x000A. The declared set is the "approved set" of §3.12.4: operator admission approves it
/// with the rest of the manifest, and there is no other registry.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MetricDecl {
    /// `^[a-z][a-z0-9_]{0,47}$`, unique in the package, never starting with [`METRIC_RESERVED_PREFIX`] (V10).
    pub name: String,
    /// Counter or gauge.
    pub kind: MetricKind,
    /// Plain text of at most [`MAX_METRIC_HELP_BYTES`] bytes (V12, the `errors[].message` rule); never emitted.
    pub help: String,
}

/// The most `metrics[]` entries a package may declare (SEAM-16 §3.12.4: ≤ 64 series per binding).
pub const MAX_METRICS: usize = 64;
/// The longest metric name in bytes (`^[a-z][a-z0-9_]{0,47}$`).
pub const MAX_METRIC_NAME_BYTES: usize = 48;
/// The longest `metrics[].help` in UTF-8 bytes (V12).
pub const MAX_METRIC_HELP_BYTES: usize = 256;
/// The prefix a declared metric name may not take (SEAM-18 owner's condition, 10 November 2026): `nvstx_` names are
/// the platform's own series.
pub const METRIC_RESERVED_PREFIX: &str = "nvstx_";
/// The capability that host method 0x000A needs, requested exactly when `metrics` is non-empty (V10).
pub const METRIC_EMIT: &str = "metric.emit";

/// The least `tick_s` a provider may declare (S4.20 P1b-2b; SEAM-17 co-owner nv-stx's condition 4, SEAM-16 owner
/// nv-stx6's (1)d): below it the manifest is refused at verify, never clamped.
pub const TICK_S_MIN: u32 = 5;
/// The largest `tick_s` a provider may declare (S4.20 P1b-2b; condition 4): above it the manifest is refused, never
/// clamped.
pub const TICK_S_MAX: u32 = 3600;
/// The closed set of host-tick capability names (S4.20 P1b-2b; SEAM-16 owner nv-stx6's (A)): the nested `0x0101`
/// `metadata.dispatch` operations a provider may name inside a host-driven tick. `tick_capabilities[].name` is one of
/// these; the agent's relay grants at most the declared ones, capped per installation. These are not §3.14.1 registry
/// capabilities (those are `nvwk/1` broker calls of bucket plugins), so they are declared in their own array.
/// (S4.20 P1b-3b) `records.read` joins the set: the tick reads its own cursor rows before it commits (SEAM-03 owner
/// nv-stx5's C1; storage's (provider, caller) table stays the outer ceiling of which families it reads).
pub const TICK_CAPABILITIES: [&str; 5] = [
    "outbox.consumer_read",
    "outbox.consumer_ack",
    "records.commit",
    "outbox.consumer_namespaces",
    "records.read",
];

/// Whether `name` matches `^[a-z][a-z0-9_]{0,47}$` (the schema's `metric_decl.name` pattern).
pub fn metric_name_ok(name: &str) -> bool {
    pat(
        name,
        |c| c.is_ascii_lowercase(),
        |c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'_',
        MAX_METRIC_NAME_BYTES - 1,
    )
}

/// One `extensions` entry (INV-EXT-75).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManifestExtension {
    pub critical: bool,
    pub value: Value,
}

/// The `extension` object (`ExtensionManifest`, SEAM-16 0.9 §3.4.2). Every array is present, empty when unused, except
/// `metrics` (WP-D2-02 slice 7), which is optional so that a package declaring no metric keeps its manifest bytes.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExtensionManifest {
    pub extension_version: u64,
    pub required_features: Vec<String>,
    pub class: ExtensionClass,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub product_service_kind: Option<ProductServiceKind>,
    pub hosting: Hosting,
    pub native_dependencies: Vec<NativeDependency>,
    pub hooks: Vec<HookDeclaration>,
    pub bundles: Vec<Bundle>,
    pub provides: Vec<ProvidedContract>,
    pub capabilities: Vec<CapabilityRequest>,
    pub egress: Vec<EgressRequest>,
    pub callbacks: Vec<CallbackDecl>,
    pub output_schemas: Vec<SchemaRef>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub worker_resources: Option<WorkerResources>,
    pub properties: ProcessingProperties,
    pub processing_profiles: Vec<ProcessingProfile>,
    pub state_schemas: Vec<StateSchemaId>,
    pub failure_modes: Vec<FailureModeDecl>,
    pub errors: Vec<PluginErrorDecl>,
    /// The metrics the package may emit (WP-D2-02 slice 7); absent and `[]` both declare none, and each reads back as
    /// it was written.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metrics: Option<Vec<MetricDecl>>,
    pub compatible_profiles: CompatibleProfiles,
    pub unsafe_inventory: UnsafeInventory,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub integration: Option<SchemaRef>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upgrade_guidance: Option<String>,
    /// (S4.20 P1b-2b) A trusted provider process's host-driven tick period in seconds, [`TICK_S_MIN`]..=[`TICK_S_MAX`]
    /// (step 3); V10 refuses it on a bucket plugin, on a class not hosted as a `provider-process`, and without
    /// `tick_capabilities`. Absent: the host never ticks the provider.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tick_s: Option<u32>,
    /// (S4.20 P1b-2b) The nested operations the provider calls inside a tick, in the `capabilities[]` entry shape, each
    /// name one of [`TICK_CAPABILITIES`] at version `1`; present exactly with `tick_s` (V10).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tick_capabilities: Option<Vec<CapabilityRequest>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub extensions: Option<BTreeMap<String, ManifestExtension>>,
}

/// The core `privileges` field (SEAM-16 §3.4.2, `$defs/privileges`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Privileges {
    pub class: ExtensionClass,
    pub capabilities: Vec<String>,
    pub egress_profiles: Vec<String>,
    pub native_operations: Vec<String>,
    pub unsafe_exception: bool,
}

/// The subscribable hooks of SEAM-16 §3.9 (the schema's `hook_name` enum; `object.commit-check` is core only).
pub const SUBSCRIBABLE_HOOKS: [&str; 26] = [
    "put.admit",
    "put.inspect",
    "multipart.initiated",
    "multipart.part-ready",
    "object.validate",
    "object.pre-publish",
    "object.committed",
    "get.admit",
    "get.prepare",
    "get.represent",
    "get.inspect",
    "get.completed",
    "object.metadata-changed",
    "object.acl-changed",
    "object.deleted",
    "object.retention-changed",
    "mutation.admit",
    "upload.aborted",
    "request.failed",
    "job.cancelled",
    "job.requested",
    "schedule.tick",
    "head.admit",
    "list.admit",
    "head.completed",
    "list.completed",
];

// ------------------------------------------------------------------------------------------------ shape errors

/// Why a value is not a schema-valid `extension` object or `privileges` field. Operator-facing: names a JSON pointer
/// and a schema keyword, never the offending text.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ShapeError {
    /// A `null` at `pointer` (the manifest is I-JSON).
    Null { pointer: String },
    /// Keys, types or enums (serde with `deny_unknown_fields`): the decoder's message.
    Serde(String),
    /// The schema keyword (`pattern`, `maxLength`, `maximum`, `uniqueItems`, ...) the value at `pointer` breaks.
    Field {
        pointer: String,
        keyword: &'static str,
    },
}

impl fmt::Display for ShapeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ShapeError::Null { pointer } => write!(f, "{pointer}: null is not I-JSON"),
            ShapeError::Serde(m) => write!(f, "shape: {m}"),
            ShapeError::Field { pointer, keyword } => write!(f, "{pointer}: {keyword}"),
        }
    }
}

impl std::error::Error for ShapeError {}

fn field(pointer: impl Into<String>, keyword: &'static str) -> ShapeError {
    ShapeError::Field {
        pointer: pointer.into(),
        keyword,
    }
}

fn no_null(v: &Value, at: &str) -> Result<(), ShapeError> {
    match v {
        Value::Null => Err(ShapeError::Null {
            pointer: at.to_owned(),
        }),
        Value::Array(a) => a
            .iter()
            .enumerate()
            .try_for_each(|(i, x)| no_null(x, &format!("{at}/{i}"))),
        Value::Object(o) => o.iter().try_for_each(|(k, x)| {
            no_null(
                x,
                &format!("{at}/{}", k.replace('~', "~0").replace('/', "~1")),
            )
        }),
        _ => Ok(()),
    }
}

// ------------------------------------------------------------------------------------------------ pattern helpers

/// `^[first][rest]{min_rest,max_rest}$` over ASCII classes.
fn pat(s: &str, first: fn(u8) -> bool, rest: fn(u8) -> bool, max_rest: usize) -> bool {
    let b = s.as_bytes();
    match b.split_first() {
        Some((f, r)) => first(*f) && r.len() <= max_rest && r.iter().all(|c| rest(*c)),
        None => false,
    }
}

/// `^[class]{min,max}$`.
fn all_of(s: &str, class: fn(u8) -> bool, min: usize, max: usize) -> bool {
    (min..=max).contains(&s.len()) && s.bytes().all(class)
}

fn lower_digit(c: u8) -> bool {
    c.is_ascii_lowercase() || c.is_ascii_digit()
}
fn lower_digit_dash(c: u8) -> bool {
    lower_digit(c) || c == b'-'
}
fn lower_digit_dot_dash(c: u8) -> bool {
    lower_digit(c) || matches!(c, b'.' | b'-')
}
fn lower_digit_dot_us_dash(c: u8) -> bool {
    lower_digit(c) || matches!(c, b'.' | b'_' | b'-')
}

fn sha256_ok(s: &str) -> bool {
    all_of(
        s,
        |c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c),
        64,
        64,
    )
}

/// `^[a-z][a-z0-9.-]{0,63}(:[a-z0-9][a-z0-9._-]{0,63})?$`
pub fn capability_name_ok(s: &str) -> bool {
    let (head, tail) = match s.split_once(':') {
        Some((h, t)) => (h, Some(t)),
        None => (s, None),
    };
    pat(head, |c| c.is_ascii_lowercase(), lower_digit_dot_dash, 63)
        && tail.is_none_or(|t| pat(t, lower_digit, lower_digit_dot_us_dash, 63))
}

/// `^nv-stx\.[a-z0-9-]+(\.[a-z0-9-]+)*\.v[1-9][0-9]{0,3}$`
fn family_ok(s: &str) -> bool {
    let Some(rest) = s.strip_prefix("nv-stx.") else {
        return false;
    };
    let segs: Vec<&str> = rest.split('.').collect();
    let Some((last, middle)) = segs.split_last() else {
        return false;
    };
    let version_ok = last
        .strip_prefix('v')
        .is_some_and(|d| pat(d, |c| (b'1'..=b'9').contains(&c), |c| c.is_ascii_digit(), 3));
    version_ok
        && !middle.is_empty()
        && middle
            .iter()
            .all(|m| !m.is_empty() && m.bytes().all(lower_digit_dash))
}

fn chars_le(s: &str, max: usize) -> bool {
    s.chars().count() <= max
}

fn u53(v: u64) -> bool {
    v <= MAX_SAFE_INTEGER
}

fn unique<T: PartialEq>(items: &[T]) -> bool {
    let mut rest = items;
    while let Some((a, tail)) = rest.split_first() {
        if tail.contains(a) {
            return false;
        }
        rest = tail;
    }
    true
}

/// `maxItems`/`minItems` and `uniqueItems` of one array.
fn array<T: PartialEq>(
    items: &[T],
    at: &str,
    min: usize,
    max: usize,
    uniq: bool,
) -> Result<(), ShapeError> {
    if items.len() > max {
        return Err(field(at, "maxItems"));
    }
    if items.len() < min {
        return Err(field(at, "minItems"));
    }
    if uniq && !unique(items) {
        return Err(field(at, "uniqueItems"));
    }
    Ok(())
}

fn check(ok: bool, at: impl Into<String>, keyword: &'static str) -> Result<(), ShapeError> {
    if ok { Ok(()) } else { Err(field(at, keyword)) }
}

fn range(v: u64, min: u64, max: u64, at: impl Into<String>) -> Result<(), ShapeError> {
    let at = at.into();
    check(v >= min, at.clone(), "minimum")?;
    check(v <= max, at, "maximum")
}

fn schema_ref(r: &SchemaRef, at: &str) -> Result<(), ShapeError> {
    // the SEAM-19 §3.14 path rule, the same accept set as the schema's `$defs/path` pattern
    check(path_ok(&r.path), format!("{at}/path"), "pattern")?;
    check(sha256_ok(&r.sha256), format!("{at}/sha256"), "pattern")
}

// ------------------------------------------------------------------------------------------------ parsing

impl ExtensionManifest {
    /// Parses and shape-checks an `extension` object (SEAM-16 §3.6 V3's schema half). Nothing is stripped, defaulted
    /// or repaired: the first broken rule refuses.
    pub fn from_value(v: &Value) -> Result<Self, ShapeError> {
        no_null(v, "")?;
        // SEAM-16 INV-EXT-05: unknown fields and enum values are refused (deny_unknown_fields, closed enums)
        let m: Self =
            serde_json::from_value(v.clone()).map_err(|e| ShapeError::Serde(e.to_string()))?;
        m.check_shape()?;
        Ok(m)
    }

    /// This manifest as the JSON value [`ExtensionManifest::from_value`] accepts back.
    pub fn to_value(&self) -> Result<Value, ShapeError> {
        serde_json::to_value(self).map_err(|e| ShapeError::Serde(e.to_string()))
    }

    fn check_shape(&self) -> Result<(), ShapeError> {
        check(self.extension_version == 1, "/extension_version", "const")?;
        array(&self.required_features, "/required_features", 0, 64, true)?;
        for (i, f) in self.required_features.iter().enumerate() {
            check(
                all_of(f, lower_digit_dot_dash, 1, 64),
                format!("/required_features/{i}"),
                "pattern",
            )?;
        }
        array(&self.hosting.modes, "/hosting/modes", 1, 5, true)?;
        check(
            pat(
                &self.hosting.entry,
                |c| c.is_ascii_alphanumeric() || c == b'_',
                |c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'.' | b'-'),
                127,
            ),
            "/hosting/entry",
            "pattern",
        )?;
        array(
            &self.native_dependencies,
            "/native_dependencies",
            0,
            64,
            false,
        )?;
        for (i, d) in self.native_dependencies.iter().enumerate() {
            let at = format!("/native_dependencies/{i}");
            check(
                pat(
                    &d.name,
                    lower_digit,
                    |c| lower_digit_dot_us_dash(c) || c == b'+',
                    63,
                ),
                format!("{at}/name"),
                "pattern",
            )?;
            check(
                all_of(
                    &d.soname,
                    |b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'+' | b'-'),
                    1,
                    128,
                ),
                format!("{at}/soname"),
                "pattern",
            )?;
            check(!d.version.is_empty(), format!("{at}/version"), "minLength")?;
            check(
                chars_le(&d.version, 64),
                format!("{at}/version"),
                "maxLength",
            )?;
            check(sha256_ok(&d.sha256), format!("{at}/sha256"), "pattern")?;
            check(
                !d.qualification_ref.is_empty(),
                format!("{at}/qualification_ref"),
                "minLength",
            )?;
            check(
                chars_le(&d.qualification_ref, 256),
                format!("{at}/qualification_ref"),
                "maxLength",
            )?;
        }
        array(&self.hooks, "/hooks", 0, 26, false)?;
        for (i, h) in self.hooks.iter().enumerate() {
            let at = format!("/hooks/{i}");
            check(
                SUBSCRIBABLE_HOOKS.contains(&h.hook.as_str()),
                format!("{at}/hook"),
                "enum",
            )?;
            check(bundle_id_ok(&h.bundle), format!("{at}/bundle"), "pattern")?;
        }
        array(&self.bundles, "/bundles", 0, 32, false)?;
        for (i, b) in self.bundles.iter().enumerate() {
            let at = format!("/bundles/{i}");
            check(bundle_id_ok(&b.id), format!("{at}/id"), "pattern")?;
            array(&b.hooks, &format!("{at}/hooks"), 1, 26, true)?;
            for (j, h) in b.hooks.iter().enumerate() {
                check(
                    SUBSCRIBABLE_HOOKS.contains(&h.as_str()),
                    format!("{at}/hooks/{j}"),
                    "enum",
                )?;
            }
            array(&b.valid_with, &format!("{at}/valid_with"), 0, 32, true)?;
            for (j, w) in b.valid_with.iter().enumerate() {
                check(bundle_id_ok(w), format!("{at}/valid_with/{j}"), "pattern")?;
            }
        }
        array(&self.provides, "/provides", 0, 32, false)?;
        for (i, p) in self.provides.iter().enumerate() {
            let at = format!("/provides/{i}");
            check(family_ok(&p.family), format!("{at}/family"), "pattern")?;
            array(&p.versions, &format!("{at}/versions"), 1, 8, true)?;
            for (j, v) in p.versions.iter().enumerate() {
                range(v.major, 1, 65535, format!("{at}/versions/{j}/major"))?;
                range(v.minor, 0, 65535, format!("{at}/versions/{j}/minor"))?;
            }
            schema_ref(&p.descriptor, &format!("{at}/descriptor"))?;
        }
        array(&self.capabilities, "/capabilities", 0, 64, false)?;
        for (i, c) in self.capabilities.iter().enumerate() {
            let at = format!("/capabilities/{i}");
            check(capability_name_ok(&c.name), format!("{at}/name"), "pattern")?;
            check(
                pat(
                    &c.version,
                    |b| (b'1'..=b'9').contains(&b),
                    |b| b.is_ascii_digit(),
                    4,
                ),
                format!("{at}/version"),
                "pattern",
            )?;
            check(
                chars_le(&c.reason, 256),
                format!("{at}/reason"),
                "maxLength",
            )?;
        }
        array(&self.egress, "/egress", 0, 32, false)?;
        for (i, e) in self.egress.iter().enumerate() {
            let at = format!("/egress/{i}");
            check(
                egress_profile_ok(&e.destination_profile),
                format!("{at}/destination_profile"),
                "pattern",
            )?;
            array(&e.operations, &format!("{at}/operations"), 1, 16, true)?;
            for (j, o) in e.operations.iter().enumerate() {
                check(
                    pat(o, |c| c.is_ascii_lowercase(), lower_digit_dash, 31),
                    format!("{at}/operations/{j}"),
                    "pattern",
                )?;
            }
            range(
                e.max_bytes_per_invocation,
                1,
                MAX_SAFE_INTEGER,
                format!("{at}/max_bytes_per_invocation"),
            )?;
        }
        array(&self.callbacks, "/callbacks", 0, 32, false)?;
        for (i, c) in self.callbacks.iter().enumerate() {
            let at = format!("/callbacks/{i}");
            check(
                pat(
                    &c.name,
                    |b| b.is_ascii_lowercase(),
                    lower_digit_dot_us_dash,
                    63,
                ),
                format!("{at}/name"),
                "pattern",
            )?;
            schema_ref(&c.input_schema, &format!("{at}/input_schema"))?;
            schema_ref(&c.output_schema, &format!("{at}/output_schema"))?;
            range(
                c.budget.cpu_ms,
                1,
                u64::from(u32::MAX),
                format!("{at}/budget/cpu_ms"),
            )?;
            range(
                c.budget.wall_ms,
                1,
                u64::from(u32::MAX),
                format!("{at}/budget/wall_ms"),
            )?;
            check(
                u53(c.budget.memory_bytes),
                format!("{at}/budget/memory_bytes"),
                "maximum",
            )?;
            check(
                u53(c.budget.output_bytes),
                format!("{at}/budget/output_bytes"),
                "maximum",
            )?;
        }
        array(&self.output_schemas, "/output_schemas", 0, 64, false)?;
        for (i, r) in self.output_schemas.iter().enumerate() {
            schema_ref(r, &format!("/output_schemas/{i}"))?;
        }
        if let Some(w) = &self.worker_resources {
            range(w.pids, 1, 65535, "/worker_resources/pids")?;
            range(w.fds, 1, 1_048_576, "/worker_resources/fds")?;
            check(
                u53(w.scratch_bytes),
                "/worker_resources/scratch_bytes",
                "maximum",
            )?;
            range(
                w.output_ratio,
                0,
                1_000_000,
                "/worker_resources/output_ratio",
            )?;
        }
        array(
            &self.processing_profiles,
            "/processing_profiles",
            0,
            5,
            true,
        )?;
        array(&self.state_schemas, "/state_schemas", 0, 32, false)?;
        for (i, s) in self.state_schemas.iter().enumerate() {
            let at = format!("/state_schemas/{i}");
            check(
                pat(&s.name, lower_digit, lower_digit_dot_us_dash, 63),
                format!("{at}/name"),
                "pattern",
            )?;
            range(s.version, 1, 65535, format!("{at}/version"))?;
        }
        array(&self.failure_modes, "/failure_modes", 0, 26, false)?;
        for (i, f) in self.failure_modes.iter().enumerate() {
            check(
                SUBSCRIBABLE_HOOKS.contains(&f.hook.as_str()),
                format!("/failure_modes/{i}/hook"),
                "enum",
            )?;
        }
        array(&self.errors, "/errors", 0, 256, false)?;
        for (i, e) in self.errors.iter().enumerate() {
            let at = format!("/errors/{i}");
            check(code_ok(&e.code), format!("{at}/code"), "pattern")?;
            check(
                super::PLUGIN_ERROR_KINDS.contains(&e.kind.as_str()),
                format!("{at}/kind"),
                "enum",
            )?;
            check(
                super::RETRY_CLASSES.contains(&e.retry.as_str()),
                format!("{at}/retry"),
                "enum",
            )?;
            check(
                chars_le(&e.message, 256),
                format!("{at}/message"),
                "maxLength",
            )?;
        }
        if let Some(metrics) = &self.metrics {
            array(metrics, "/metrics", 0, MAX_METRICS, false)?;
            for (i, m) in metrics.iter().enumerate() {
                let at = format!("/metrics/{i}");
                check(metric_name_ok(&m.name), format!("{at}/name"), "pattern")?;
                check(
                    chars_le(&m.help, MAX_METRIC_HELP_BYTES),
                    format!("{at}/help"),
                    "maxLength",
                )?;
            }
        }
        let cp = &self.compatible_profiles;
        array(&cp.security, "/compatible_profiles/security", 0, 32, true)?;
        for (i, p) in cp.security.iter().enumerate() {
            let at = format!("/compatible_profiles/security/{i}");
            check(
                all_of(&p.id, lower_digit_dash, 1, 63),
                format!("{at}/id"),
                "pattern",
            )?;
            range(p.version, 0, 65535, format!("{at}/version"))?;
        }
        array(&cp.transport, "/compatible_profiles/transport", 0, 32, true)?;
        for (i, t) in cp.transport.iter().enumerate() {
            check(
                pat(t, lower_digit, lower_digit_dash, 62),
                format!("/compatible_profiles/transport/{i}"),
                "pattern",
            )?;
        }
        let inv = &self.unsafe_inventory;
        array(
            &inv.unsafe_crates,
            "/unsafe_inventory/unsafe_crates",
            0,
            1024,
            false,
        )?;
        for (i, c) in inv.unsafe_crates.iter().enumerate() {
            let at = format!("/unsafe_inventory/unsafe_crates/{i}");
            check(
                all_of(
                    &c.name,
                    |b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'),
                    1,
                    64,
                ),
                format!("{at}/name"),
                "pattern",
            )?;
            check(!c.version.is_empty(), format!("{at}/version"), "minLength")?;
            check(
                chars_le(&c.version, 128),
                format!("{at}/version"),
                "maxLength",
            )?;
        }
        array(&inv.ffi, "/unsafe_inventory/ffi", 0, 256, false)?;
        for (i, f) in inv.ffi.iter().enumerate() {
            let at = format!("/unsafe_inventory/ffi/{i}");
            check(
                all_of(
                    &f.library,
                    |b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'+' | b'-'),
                    1,
                    128,
                ),
                format!("{at}/library"),
                "pattern",
            )?;
            check(
                chars_le(&f.reason, 256),
                format!("{at}/reason"),
                "maxLength",
            )?;
        }
        if let Some(r) = &self.integration {
            schema_ref(r, "/integration")?;
        }
        if let Some(g) = &self.upgrade_guidance {
            check(chars_le(g, 4096), "/upgrade_guidance", "maxLength")?;
        }
        // S4.20 P1b-2b (condition 4): out of bounds is refused, never clamped
        if let Some(t) = self.tick_s {
            range(
                u64::from(t),
                u64::from(TICK_S_MIN),
                u64::from(TICK_S_MAX),
                "/tick_s",
            )?;
        }
        if let Some(caps) = &self.tick_capabilities {
            array(caps, "/tick_capabilities", 1, TICK_CAPABILITIES.len(), true)?;
            for (i, c) in caps.iter().enumerate() {
                let at = format!("/tick_capabilities/{i}");
                check(
                    TICK_CAPABILITIES.contains(&c.name.as_str()),
                    format!("{at}/name"),
                    "enum",
                )?;
                check(c.version == "1", format!("{at}/version"), "const")?;
                check(
                    chars_le(&c.reason, 256),
                    format!("{at}/reason"),
                    "maxLength",
                )?;
            }
        }
        if let Some(x) = &self.extensions {
            check(x.len() <= 64, "/extensions", "maxProperties")?;
            for k in x.keys() {
                check(
                    pat(k, lower_digit, lower_digit_dot_us_dash, 63),
                    format!("/extensions/{k}"),
                    "propertyNames",
                )?;
            }
        }
        Ok(())
    }

    /// The core `privileges` this `extension` projects to (SEAM-16 0.4 §3.4.2): lists in code-point order without
    /// duplicates (interim fold, OD-EXT-30), `unsafe_exception` = not `forbid_unsafe`.
    pub fn privileges(&self) -> Privileges {
        // SEAM-16 INV-EXT-08: privileges are derived from the declaration, never taken from elsewhere
        let caps: BTreeSet<String> = self.capabilities.iter().map(|c| c.name.clone()).collect();
        let native: BTreeSet<String> = caps
            .iter()
            .filter_map(|c| c.strip_prefix("native.op:").map(str::to_owned))
            .collect();
        let egress: BTreeSet<String> = self
            .egress
            .iter()
            .map(|e| e.destination_profile.clone())
            .collect();
        Privileges {
            class: self.class,
            capabilities: caps.into_iter().collect(),
            egress_profiles: egress.into_iter().collect(),
            native_operations: native.into_iter().collect(),
            unsafe_exception: !self.unsafe_inventory.forbid_unsafe,
        }
    }
}

fn bundle_id_ok(s: &str) -> bool {
    pat(s, lower_digit, lower_digit_dash, 63)
}

fn egress_profile_ok(s: &str) -> bool {
    pat(s, lower_digit, lower_digit_dot_dash, 63)
}

impl Privileges {
    /// Parses and shape-checks a core `privileges` field (`$defs/privileges`).
    pub fn from_value(v: &Value) -> Result<Self, ShapeError> {
        no_null(v, "")?;
        let p: Self =
            serde_json::from_value(v.clone()).map_err(|e| ShapeError::Serde(e.to_string()))?;
        array(&p.capabilities, "/capabilities", 0, 64, true)?;
        for (i, c) in p.capabilities.iter().enumerate() {
            check(
                capability_name_ok(c),
                format!("/capabilities/{i}"),
                "pattern",
            )?;
        }
        array(&p.egress_profiles, "/egress_profiles", 0, 32, true)?;
        for (i, e) in p.egress_profiles.iter().enumerate() {
            check(
                egress_profile_ok(e),
                format!("/egress_profiles/{i}"),
                "pattern",
            )?;
        }
        array(&p.native_operations, "/native_operations", 0, 64, true)?;
        for (i, o) in p.native_operations.iter().enumerate() {
            check(
                pat(o, lower_digit, lower_digit_dot_us_dash, 63),
                format!("/native_operations/{i}"),
                "pattern",
            )?;
        }
        Ok(p)
    }
}

// ------------------------------------------------------------------------------------------------ V10 consistency

/// Why V10's 0.9 cross-field consistency refused the `extension` object (SEAM-16 §3.6 subcode
/// `manifest_inconsistent`). Names fields, hooks and bundles only.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ConsistencyProblem {
    /// `product_service_kind` is present on a class other than `product-service`, or missing on it.
    ProductServiceKind,
    /// `worker_resources` is present on a class other than `bucket-plugin`, or missing on it.
    WorkerResources,
    /// A hosting mode the class may not use (§3.2 class × hosting table).
    HostingMode(HostingModeKind),
    /// `hosting.service` present without a `static-linked`/`c-abi-module` mode, or missing with one.
    HostingService,
    /// A field that must be empty for this class is not (`hooks`, `bundles`, `processing_profiles`, `provides`).
    NotEmptyForClass(&'static str),
    /// A bucket plugin with no `processing_profiles`.
    NoProcessingProfile,
    /// A hook declared more than once.
    HookDeclaredTwice(String),
    /// A hook declared in a mode the catalogue does not offer, or required in a mode whose class refuses required
    /// declarations.
    HookNotDeclarable(String),
    /// A bundle id used twice in `bundles`.
    BundleDeclaredTwice(String),
    /// A declaration names a bundle that `bundles` does not define.
    UnknownBundle(String),
    /// A bundle's `hooks` differ from the declarations that name it.
    BundleHooks(String),
    /// A declared hook without exactly one `failure_modes` entry, or an entry for an undeclared hook.
    FailureModes(String),
    /// A failure policy outside the allowed set of the hook's class for its `required` flag (§3.10.4).
    FailurePolicyNotAllowed(String),
    /// A metric name declared more than once (WP-D2-02 slice 7).
    MetricDeclaredTwice(String),
    /// A metric name with the platform's reserved prefix `nvstx_` (WP-D2-02 slice 7).
    MetricReservedPrefix(String),
    /// `metric.emit` requested without a declared metric, or metrics declared without `metric.emit` (WP-D2-02 slice 7).
    MetricEmitMismatch,
    /// (S4.20 P1b-2b) `tick_s`/`tick_capabilities` on a package that may not be ticked, or one without the other, or a
    /// tick capability named twice; the text names the rule.
    Tick(&'static str),
}

impl fmt::Display for ConsistencyProblem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ConsistencyProblem::ProductServiceKind => {
                f.write_str("product_service_kind: required exactly for product-service")
            }
            ConsistencyProblem::WorkerResources => {
                f.write_str("worker_resources: required exactly for bucket-plugin")
            }
            ConsistencyProblem::HostingMode(m) => {
                write!(f, "hosting.modes: {m:?} not allowed for the class")
            }
            ConsistencyProblem::HostingService => f.write_str(
                "hosting.service: required exactly with a static-linked or c-abi-module mode",
            ),
            ConsistencyProblem::NotEmptyForClass(field) => {
                write!(f, "{field}: must be empty for the class")
            }
            ConsistencyProblem::NoProcessingProfile => {
                f.write_str("processing_profiles: a bucket plugin needs at least one")
            }
            ConsistencyProblem::HookDeclaredTwice(h) => write!(f, "hooks: {h} declared twice"),
            ConsistencyProblem::HookNotDeclarable(h) => {
                write!(
                    f,
                    "hooks: {h} not declarable in that mode with that required flag"
                )
            }
            ConsistencyProblem::BundleDeclaredTwice(b) => write!(f, "bundles: {b} defined twice"),
            ConsistencyProblem::UnknownBundle(b) => write!(f, "hooks: bundle {b} is not defined"),
            ConsistencyProblem::BundleHooks(b) => {
                write!(
                    f,
                    "bundles: {b}.hooks differ from the declarations naming it"
                )
            }
            ConsistencyProblem::FailureModes(h) => {
                write!(
                    f,
                    "failure_modes: {h} needs exactly one entry, and only a declared hook may have one"
                )
            }
            ConsistencyProblem::FailurePolicyNotAllowed(h) => {
                write!(
                    f,
                    "failure_modes: a {h} policy is outside its class's allowed set"
                )
            }
            ConsistencyProblem::MetricDeclaredTwice(m) => {
                write!(f, "metrics: {m} declared twice")
            }
            ConsistencyProblem::MetricReservedPrefix(m) => {
                write!(f, "metrics: {m} takes the reserved prefix nvstx_")
            }
            ConsistencyProblem::MetricEmitMismatch => f.write_str(
                "metrics: declared exactly when the capability metric.emit is requested",
            ),
            ConsistencyProblem::Tick(why) => write!(f, "tick_s: {why}"),
        }
    }
}

impl std::error::Error for ConsistencyProblem {}

impl ExtensionManifest {
    /// V10's cross-field consistency (SEAM-16 0.9 §3.6). The class/core-kind agreement and the `privileges`
    /// equality are [`super::check_class_consistency`]'s. The first problem refuses.
    pub fn check_consistency(&self, catalogue: &HookCatalogue) -> Result<(), ConsistencyProblem> {
        use ConsistencyProblem as P;
        let bucket = self.class == ExtensionClass::BucketPlugin;
        if (self.class == ExtensionClass::ProductService) != self.product_service_kind.is_some() {
            return Err(P::ProductServiceKind);
        }
        if bucket != self.worker_resources.is_some() {
            return Err(P::WorkerResources);
        }
        for m in &self.hosting.modes {
            let worker = matches!(
                m,
                HostingModeKind::SandboxedWorker | HostingModeKind::RemoteWorker
            );
            // SEAM-16 INV-EXT-01: a bucket plugin runs only as a confined worker; nothing else runs as one
            if bucket != worker {
                return Err(P::HostingMode(*m));
            }
        }
        let linked = self.hosting.modes.iter().any(|m| {
            matches!(
                m,
                HostingModeKind::StaticLinked | HostingModeKind::CAbiModule
            )
        });
        if linked != self.hosting.service.is_some() {
            return Err(P::HostingService);
        }
        self.check_tick()?;
        check_metric_declarations(
            self.metrics.as_deref().unwrap_or_default(),
            self.capabilities.iter().map(|c| c.name.as_str()),
        )?;
        if !bucket {
            for (name, empty) in [
                ("hooks", self.hooks.is_empty()),
                ("bundles", self.bundles.is_empty()),
                ("processing_profiles", self.processing_profiles.is_empty()),
            ] {
                if !empty {
                    return Err(P::NotEmptyForClass(name));
                }
            }
        } else {
            if !self.provides.is_empty() {
                return Err(P::NotEmptyForClass("provides"));
            }
            if self.processing_profiles.is_empty() {
                return Err(P::NoProcessingProfile);
            }
        }
        let mut declared = BTreeMap::new();
        for h in &self.hooks {
            if declared.insert(h.hook.as_str(), h).is_some() {
                return Err(P::HookDeclaredTwice(h.hook.clone()));
            }
            if catalogue.policies(&h.hook, h.mode, h.required).is_none() {
                return Err(P::HookNotDeclarable(h.hook.clone()));
            }
        }
        let mut bundles = BTreeMap::new();
        for b in &self.bundles {
            if bundles.insert(b.id.as_str(), b).is_some() {
                return Err(P::BundleDeclaredTwice(b.id.clone()));
            }
        }
        for h in &self.hooks {
            if !bundles.contains_key(h.bundle.as_str()) {
                return Err(P::UnknownBundle(h.bundle.clone()));
            }
        }
        for b in &self.bundles {
            let named: BTreeSet<&str> = self
                .hooks
                .iter()
                .filter(|h| h.bundle == b.id)
                .map(|h| h.hook.as_str())
                .collect();
            let listed: BTreeSet<&str> = b.hooks.iter().map(String::as_str).collect();
            if named != listed {
                return Err(P::BundleHooks(b.id.clone()));
            }
        }
        let mut seen = BTreeSet::new();
        for fm in &self.failure_modes {
            let Some(h) = declared.get(fm.hook.as_str()) else {
                return Err(P::FailureModes(fm.hook.clone()));
            };
            if !seen.insert(fm.hook.as_str()) {
                return Err(P::FailureModes(fm.hook.clone()));
            }
            let Some(set) = catalogue.policies(&h.hook, h.mode, h.required) else {
                return Err(P::HookNotDeclarable(h.hook.clone()));
            };
            // SEAM-16 INV-EXT-18: a required gate never fails open; every policy must be in its class's allowed set
            for p in [fm.on_timeout, fm.on_error, fm.on_crash] {
                if !set.allowed.contains(&p) {
                    return Err(P::FailurePolicyNotAllowed(fm.hook.clone()));
                }
            }
        }
        if let Some(h) = self.hooks.iter().find(|h| !seen.contains(h.hook.as_str())) {
            return Err(P::FailureModes(h.hook.clone()));
        }
        Ok(())
    }

    /// V10's tick rules (S4.20 P1b-2b; SEAM-16 owner nv-stx6's (1)a-c): only a trusted provider hosted as a
    /// `provider-process` (`nvpv/1`, operator-installed) may declare `tick_s`, never a bucket plugin (`nvwk/1`); `tick_s`
    /// and `tick_capabilities` come together; no tick capability is named twice. The bounds and the closed name set
    /// are step 3's ([`TICK_S_MIN`], [`TICK_S_MAX`], [`TICK_CAPABILITIES`]).
    fn check_tick(&self) -> Result<(), ConsistencyProblem> {
        use ConsistencyProblem as P;
        if self.tick_s.is_none() && self.tick_capabilities.is_none() {
            return Ok(());
        }
        // SEAM-16 INV-EXT-01: a tenant plugin worker is never ticked by the host; a plugin manifest with tick_s is refused
        if self.class == ExtensionClass::BucketPlugin {
            return Err(P::Tick("a bucket plugin may not declare a host tick"));
        }
        if !self
            .hosting
            .modes
            .contains(&HostingModeKind::ProviderProcess)
        {
            return Err(P::Tick(
                "only a provider-process provider may declare a host tick",
            ));
        }
        let Some(caps) = &self.tick_capabilities else {
            return Err(P::Tick("tick_s without a tick capability"));
        };
        if self.tick_s.is_none() {
            return Err(P::Tick("tick_capabilities without tick_s"));
        }
        let names: BTreeSet<&str> = caps.iter().map(|c| c.name.as_str()).collect();
        if names.len() != caps.len() {
            return Err(P::Tick("a tick capability named twice"));
        }
        Ok(())
    }

    /// The declared host-tick capability names (S4.20 P1b-2b), empty without a tick.
    pub fn tick_capability_names(&self) -> BTreeSet<&str> {
        self.tick_capabilities
            .iter()
            .flatten()
            .map(|c| c.name.as_str())
            .collect()
    }
}

/// V10's metric rules (WP-D2-02 slice 7; SEAM-16 owner's ruling and SEAM-18 owner's conditions, 10 November 2026):
/// every declared name is unique and does not start with [`METRIC_RESERVED_PREFIX`], and [`METRIC_EMIT`] is among
/// `capabilities` exactly when `metrics` is non-empty, both directions. The names' syntax and the count are the
/// schema's (step 3). `nv-stx-plugin dev` reads the author manifest's metrics through this too.
pub fn check_metric_declarations<'a>(
    metrics: &[MetricDecl],
    mut capabilities: impl Iterator<Item = &'a str>,
) -> Result<(), ConsistencyProblem> {
    let mut seen = BTreeSet::new();
    for m in metrics {
        if !seen.insert(m.name.as_str()) {
            return Err(ConsistencyProblem::MetricDeclaredTwice(m.name.clone()));
        }
        // SEAM-18 INV-TEL-47: a plugin never emits under a platform series name
        if m.name.starts_with(METRIC_RESERVED_PREFIX) {
            return Err(ConsistencyProblem::MetricReservedPrefix(m.name.clone()));
        }
    }
    // SEAM-16 INV-EXT-14: the capability and the approved set come together; neither grants without the other
    if capabilities.any(|c| c == METRIC_EMIT) == metrics.is_empty() {
        return Err(ConsistencyProblem::MetricEmitMismatch);
    }
    Ok(())
}

// ------------------------------------------------------------------------------------------------ V12 author text

/// Why V12's 0.9 author-text rule refused the manifest (SEAM-16 §3.6 subcode `declared_text_invalid`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DeclaredTextProblem {
    /// `capabilities[index].reason` is longer than 256 bytes or has a Cc or Cf character.
    CapabilityReason { index: usize },
    /// `upgrade_guidance` is longer than 4096 bytes or has a Cf character or a Cc character other than LF.
    UpgradeGuidance,
    /// `metrics[index].help` is not plain text by the `errors[].message` rule: longer than 256 bytes, or a Cc or Cf
    /// character, or `{`/`}` (WP-D2-02 slice 7).
    MetricHelp { index: usize },
    /// (S4.20 P1b-2b) `tick_capabilities[index].reason`, by the `capabilities[].reason` rule.
    TickCapabilityReason { index: usize },
}

impl fmt::Display for DeclaredTextProblem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DeclaredTextProblem::CapabilityReason { index } => write!(
                f,
                "capabilities[{index}].reason: not plain text of at most 256 bytes"
            ),
            DeclaredTextProblem::UpgradeGuidance => {
                f.write_str("upgrade_guidance: not plain text of at most 4096 bytes")
            }
            DeclaredTextProblem::MetricHelp { index } => write!(
                f,
                "metrics[{index}].help: not plain text of at most 256 bytes"
            ),
            DeclaredTextProblem::TickCapabilityReason { index } => write!(
                f,
                "tick_capabilities[{index}].reason: not plain text of at most 256 bytes"
            ),
        }
    }
}

impl std::error::Error for DeclaredTextProblem {}

/// Maximum `capabilities[].reason` length in bytes (SEAM-16 0.9 §3.4.2).
pub const MAX_REASON_BYTES: usize = 256;
/// Maximum `upgrade_guidance` length in bytes (SEAM-16 0.9 §3.4.2).
pub const MAX_UPGRADE_GUIDANCE_BYTES: usize = 4096;

impl ExtensionManifest {
    /// V12's rule for declared author text other than `errors[]` (SEAM-16 0.9 §3.6): administrators read it when they
    /// approve the package, so it must display as its bytes read.
    pub fn check_declared_text(&self) -> Result<(), DeclaredTextProblem> {
        for (index, c) in self.capabilities.iter().enumerate() {
            if c.reason.len() > MAX_REASON_BYTES
                || c.reason
                    .chars()
                    .any(|ch| ch.is_control() || is_format_char(ch))
            {
                return Err(DeclaredTextProblem::CapabilityReason { index });
            }
        }
        for (index, c) in self.tick_capabilities.iter().flatten().enumerate() {
            if c.reason.len() > MAX_REASON_BYTES
                || c.reason
                    .chars()
                    .any(|ch| ch.is_control() || is_format_char(ch))
            {
                return Err(DeclaredTextProblem::TickCapabilityReason { index });
            }
        }
        if let Some(g) = &self.upgrade_guidance
            && (g.len() > MAX_UPGRADE_GUIDANCE_BYTES
                || g.chars()
                    .any(|ch| (ch.is_control() && ch != '\n') || is_format_char(ch)))
        {
            return Err(DeclaredTextProblem::UpgradeGuidance);
        }
        check_metric_help(self.metrics.as_deref().unwrap_or_default())
    }
}

/// V12's rule for `metrics[].help` (WP-D2-02 slice 7): a metric's help is shown to the administrator who approves the
/// set, so it takes the `errors[].message` rule (no Cc, no Cf, no `{`/`}`, at most 256 bytes); it never reaches a
/// telemetry event. `nv-stx-plugin dev` reads the author manifest's metrics through this too.
pub fn check_metric_help(metrics: &[MetricDecl]) -> Result<(), DeclaredTextProblem> {
    match metrics.iter().position(|m| !super::message_ok(&m.help)) {
        Some(index) => Err(DeclaredTextProblem::MetricHelp { index }),
        None => Ok(()),
    }
}
