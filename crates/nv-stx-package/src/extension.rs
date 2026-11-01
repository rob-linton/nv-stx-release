//! SEAM-16's part of the manifest: the `extension` object (SEAM-16 0.3 §3.4.2) and the extension checks V8-V12 that
//! run inside SEAM-19 verification step 8 (SEAM-16 §3.6). SEAM-16 owns this module; the step order, the container
//! and the other checks are SEAM-19's (`verify.rs`).
//!
//! Implemented, in §3.6 order:
//! - **V10, class consistency**: `extension.class` (and `product_service_kind`) agrees with the core
//!   `artifact_kind`/`execution_class`, `privileges.class` equals it, and a `plugin`/`provider` artifact carries an
//!   `extension` object (`manifest_inconsistent`). V10's authority half (`class_not_permitted`) needs the installing
//!   authority, which no verifier input carries yet.
//! - **V12**, the package-local error declarations (`extension.errors[]`): code syntax and uniqueness, `kind` within
//!   the SEAM-20 §3.24 plugin set, `retry` a SEAM-20 §3.10 class, `message` at most 256 bytes of plain text (no
//!   control or format character) with no `{param}` placeholder.
//!
//! - The hook catalogue (SEAM-16 0.9 §3.9.1, [`HookCatalogue`]): each hook's declarable modes, their classes and each
//!   class's failure policies, loaded from `schemas/records/ext-hook-catalogue.v1.json` for `pack` and V10.
//!
//! Not yet: V8, V9, V11 and V10's authority half, so step 8 still refuses every `plugin`/`provider` artifact after
//! these pass (fail closed). Also not yet, though SEAM-16 0.9 states them: step-3 validation of `extension` and
//! `privileges` against `schemas/records/ext-package-manifest.v1.schema.json`, V10's cross-field consistency rules
//! (class × hosting, `hooks` against the catalogue, `failure_modes` against the class policies, bundles) and V12's
//! plain-text rule for `capabilities[].reason` and `upgrade_guidance`. The `extension` object stays a `serde_json`
//! map until the typed `ExtensionManifest` exists.

use std::collections::BTreeSet;
use std::fmt;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

pub mod manifest;

use crate::manifest::{ArtifactKind, ExecutionClass};

/// The kinds a plugin may declare (SEAM-20 §3.24 "Plugin-declared errors"). The kernel-only kinds
/// (`quorum_unavailable`, `key_unavailable`, `fenced`, `outcome_unknown`, `permission_denied`) and every other kind
/// are refused.
pub const PLUGIN_ERROR_KINDS: [&str; 9] = [
    "invalid_argument",
    "validation_failed",
    "limit_exceeded",
    "not_found",
    "state_conflict",
    "dependency_unavailable",
    "overloaded",
    "deadline_exceeded",
    "internal",
];

/// The retry classes (SEAM-20 §3.10 `RetryClass`, wire names as in `schemas/errors/kinds.v1.toml`).
pub const RETRY_CLASSES: [&str; 7] = [
    "no",
    "after_change",
    "backoff",
    "reselect",
    "refresh",
    "reconcile",
    "client_restart",
];

/// Upper bound of a declared message in bytes (SEAM-16 §3.4.2).
pub const MAX_MESSAGE_BYTES: usize = 256;

/// One package-local error declaration (SEAM-16 §3.4.2 `errors[]`; registered as a domain `0x7F` code at
/// installation, which is not this crate's step).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PluginErrorDecl {
    /// `^[a-z][a-z0-9_.-]{1,63}$`, unique within the package.
    pub code: String,
    /// One of [`PLUGIN_ERROR_KINDS`].
    pub kind: String,
    /// One of [`RETRY_CLASSES`].
    pub retry: String,
    /// Plain text, at most [`MAX_MESSAGE_BYTES`] bytes, no `{param}` placeholder.
    pub message: String,
}

/// Why V12 refused the declarations. `Display` names fields and indexes only, never the declared text beyond the
/// code (operator-facing detail; the message is author-supplied and is not echoed).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ErrorDeclProblem {
    /// `errors` is present but not an array.
    NotAnArray,
    /// Entry `index` is not a `{code, kind, retry, message}` object of strings (missing, extra or mistyped field).
    Shape {
        /// The entry's position.
        index: usize,
    },
    /// Entry `index` has a code outside `^[a-z][a-z0-9_.-]{1,63}$`.
    CodeSyntax {
        /// The entry's position.
        index: usize,
    },
    /// The code at `index` repeats an earlier one.
    DuplicateCode {
        /// The entry's position.
        index: usize,
    },
    /// The kind at `index` is not a plugin kind.
    Kind {
        /// The entry's position.
        index: usize,
    },
    /// The retry class at `index` is not a SEAM-20 class.
    Retry {
        /// The entry's position.
        index: usize,
    },
    /// The message at `index` is too long, has a control character or has a `{`/`}` placeholder character.
    Message {
        /// The entry's position.
        index: usize,
    },
}

impl fmt::Display for ErrorDeclProblem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ErrorDeclProblem::NotAnArray => f.write_str("errors is not an array"),
            ErrorDeclProblem::Shape { index } => write!(
                f,
                "errors[{index}]: not a {{code, kind, retry, message}} object"
            ),
            ErrorDeclProblem::CodeSyntax { index } => {
                write!(f, "errors[{index}].code: invalid syntax")
            }
            ErrorDeclProblem::DuplicateCode { index } => {
                write!(f, "errors[{index}].code: duplicate")
            }
            ErrorDeclProblem::Kind { index } => {
                write!(f, "errors[{index}].kind: not a plugin kind")
            }
            ErrorDeclProblem::Retry { index } => {
                write!(f, "errors[{index}].retry: not a retry class")
            }
            ErrorDeclProblem::Message { index } => write!(
                f,
                "errors[{index}].message: not plain text of at most 256 bytes"
            ),
        }
    }
}

/// `^[a-z][a-z0-9_.-]{1,63}$` (2..=64 bytes).
fn code_ok(code: &str) -> bool {
    let mut bytes = code.bytes();
    let first_ok = bytes.next().is_some_and(|b| b.is_ascii_lowercase());
    first_ok
        && (2..=64).contains(&code.len())
        && bytes.all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'.' | b'-')
        })
}

/// Unicode General_Category=Cf (format characters: bidi controls, joiners, soft hyphen, tags, ...), all 170 code
/// points in 21 ranges, generated from Python `unicodedata` (Unicode 16.0.0), not typed by hand.
fn is_format_char(c: char) -> bool {
    matches!(
        c,
        '\u{00AD}'
            | '\u{0600}'..='\u{0605}'
            | '\u{061C}'
            | '\u{06DD}'
            | '\u{070F}'
            | '\u{0890}'..='\u{0891}'
            | '\u{08E2}'
            | '\u{180E}'
            | '\u{200B}'..='\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2060}'..='\u{2064}'
            | '\u{2066}'..='\u{206F}'
            | '\u{FEFF}'
            | '\u{FFF9}'..='\u{FFFB}'
            | '\u{110BD}'
            | '\u{110CD}'
            | '\u{13430}'..='\u{1343F}'
            | '\u{1BCA0}'..='\u{1BCA3}'
            | '\u{1D173}'..='\u{1D17A}'
            | '\u{E0001}'
            | '\u{E0020}'..='\u{E007F}'
    )
}

/// Plain text of at most 256 bytes: no control character (Cc), no format character (Cf: bidi overrides, isolates,
/// zero-width and other invisible characters, so the message displays as its bytes read), and no `{`/`}` (no
/// `{param}` placeholder).
fn message_ok(message: &str) -> bool {
    message.len() <= MAX_MESSAGE_BYTES
        && !message
            .chars()
            .any(|c| c.is_control() || is_format_char(c) || c == '{' || c == '}')
}

/// Why V10's class consistency refused the manifest (SEAM-16 §3.6 subcode `manifest_inconsistent`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ClassProblem {
    /// A `plugin`/`provider` artifact without an `extension` object.
    MissingExtension,
    /// `extension.class` is missing or not one of `bucket-plugin`, `product-service`, `data-path-provider`.
    UnknownClass,
    /// `product_service_kind` is missing on a product service, present on another class, or unknown.
    ProductServiceKind,
    /// The class maps to another core `artifact_kind`/`execution_class` than the manifest declares.
    KindMismatch,
    /// The core `privileges` is not exactly the projection of `extension` (SEAM-16 0.4 §3.4.2): a missing, extra or
    /// different key, or a list not in canonical form.
    PrivilegesMismatch,
    /// An `extension` field the projection reads is malformed (a non-string name or profile, a non-boolean
    /// `forbid_unsafe`, an empty `native.op:` operation); the field is named.
    MalformedSource(&'static str),
}

impl fmt::Display for ClassProblem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ClassProblem::MissingExtension => {
                f.write_str("a plugin or provider artifact has no extension object")
            }
            ClassProblem::UnknownClass => f.write_str("extension.class: missing or unknown"),
            ClassProblem::ProductServiceKind => f.write_str(
                "extension.product_service_kind: required exactly for product-service, one of the four kinds",
            ),
            ClassProblem::KindMismatch => {
                f.write_str("extension.class does not match artifact_kind/execution_class")
            }
            ClassProblem::PrivilegesMismatch => {
                f.write_str("privileges: not the canonical projection of extension (SEAM-16 §3.4.2)")
            }
            ClassProblem::MalformedSource(field) => write!(f, "extension.{field}: malformed"),
        }
    }
}

/// `items` as a canonical list: sorted by code point (UTF-8 byte order), no duplicates.
fn canonical(items: impl IntoIterator<Item = String>) -> Value {
    // SEAM-16 OD-EXT-30: interim, duplicate source entries fold here; the recommended default (b) refuses them at V10
    let set: BTreeSet<String> = items.into_iter().collect();
    Value::Array(set.into_iter().map(Value::String).collect())
}

/// The string `key` of every object in the array `ext[field]` (absent array: none); anything else is malformed.
fn strings_of(
    ext: &Map<String, Value>,
    field: &'static str,
    key: &str,
) -> Result<Vec<String>, ClassProblem> {
    let Some(v) = ext.get(field) else {
        return Ok(Vec::new());
    };
    let arr = v.as_array().ok_or(ClassProblem::MalformedSource(field))?;
    arr.iter()
        .map(|e| {
            e.get(key)
                .and_then(Value::as_str)
                .map(str::to_owned)
                .ok_or(ClassProblem::MalformedSource(field))
        })
        .collect()
}

/// The core `privileges` object projected from `extension` (SEAM-16 0.4 §3.4.2): `class`; the `capabilities[]`
/// names; the `egress[]` destination profiles; the operations of `native.op:<op>` capabilities; `unsafe_exception`
/// = not `unsafe_inventory.forbid_unsafe`. Lists are canonical; absent arrays project to `[]`. `unsafe_inventory`
/// is required (§3.4.2 field table): an absent one is refused, never read as "no exception" (nv-stx's #187 ruling).
pub fn privileges_projection(
    ext: &Map<String, Value>,
    class: &str,
) -> Result<Map<String, Value>, ClassProblem> {
    let capabilities = strings_of(ext, "capabilities", "name")?;
    let egress = strings_of(ext, "egress", "destination_profile")?;
    let mut native = Vec::new();
    for name in &capabilities {
        if let Some(op) = name.strip_prefix("native.op:") {
            if op.is_empty() {
                return Err(ClassProblem::MalformedSource("capabilities"));
            }
            native.push(op.to_owned());
        }
    }
    // SEAM-16 INV-EXT-08: a missing inventory fails closed; it never counts as "no unsafe exception"
    let unsafe_exception = !ext
        .get("unsafe_inventory")
        .and_then(|inv| inv.get("forbid_unsafe"))
        .and_then(Value::as_bool)
        .ok_or(ClassProblem::MalformedSource("unsafe_inventory"))?;
    let mut p = Map::new();
    p.insert("class".to_owned(), Value::String(class.to_owned()));
    p.insert("capabilities".to_owned(), canonical(capabilities));
    p.insert("egress_profiles".to_owned(), canonical(egress));
    p.insert("native_operations".to_owned(), canonical(native));
    p.insert("unsafe_exception".to_owned(), Value::Bool(unsafe_exception));
    Ok(p)
}

/// The core `(artifact_kind, execution_class)` an extension class (and product-service kind) maps to (SEAM-16
/// §3.4.2 table); `None` for an unknown class or kind combination.
fn class_mapping(class: &str, kind: Option<&str>) -> Option<(ArtifactKind, ExecutionClass)> {
    match (class, kind) {
        ("bucket-plugin", None) => Some((ArtifactKind::Plugin, ExecutionClass::ProcessingWorker)),
        ("product-service", Some("general" | "management-handler")) => Some((
            ArtifactKind::Provider,
            ExecutionClass::ProductServiceProvider,
        )),
        ("product-service", Some("authentication-provider")) => {
            Some((ArtifactKind::Provider, ExecutionClass::AuthProvider))
        }
        ("product-service", Some("integration-adapter")) => {
            Some((ArtifactKind::Provider, ExecutionClass::IntegrationAdapter))
        }
        ("data-path-provider", None) => {
            Some((ArtifactKind::Provider, ExecutionClass::DataPathProvider))
        }
        _ => None,
    }
}

/// V10, class consistency (SEAM-16 §3.6): `extension.class` (with `product_service_kind`) agrees with the core
/// `artifact_kind`/`execution_class`, and the core `privileges` is exactly its projection of `extension` (SEAM-16 0.4
/// §3.4.2, [`privileges_projection`]). Not decided here: the installing authority's admissibility (no authority input
/// reaches the verifier), so step 8 still refuses after this passes.
pub fn check_class_consistency(
    kind: ArtifactKind,
    exec: ExecutionClass,
    privileges: &Map<String, Value>,
    extension: Option<&Map<String, Value>>,
) -> Result<(), ClassProblem> {
    let Some(ext) = extension else {
        return Err(ClassProblem::MissingExtension);
    };
    let Some(class) = ext.get("class").and_then(Value::as_str) else {
        return Err(ClassProblem::UnknownClass);
    };
    if !matches!(
        class,
        "bucket-plugin" | "product-service" | "data-path-provider"
    ) {
        return Err(ClassProblem::UnknownClass);
    }
    let psk = match ext.get("product_service_kind") {
        None => None,
        Some(v) => Some(v.as_str().ok_or(ClassProblem::ProductServiceKind)?),
    };
    let Some(mapped) = class_mapping(class, psk) else {
        return Err(ClassProblem::ProductServiceKind);
    };
    if mapped != (kind, exec) {
        return Err(ClassProblem::KindMismatch);
    }
    // SEAM-16 INV-EXT-08: the manifest's privilege request must be exactly what its extension object declares
    if *privileges != privileges_projection(ext, class)? {
        return Err(ClassProblem::PrivilegesMismatch);
    }
    Ok(())
}

/// V12 (SEAM-16 §3.6): checks `extension.errors[]` and returns the declarations. An absent `errors` member is an
/// empty list (the field is optional). The first problem rejects.
pub fn check_error_declarations(
    extension: &Map<String, Value>,
) -> Result<Vec<PluginErrorDecl>, ErrorDeclProblem> {
    let Some(errors) = extension.get("errors") else {
        return Ok(Vec::new());
    };
    let Some(entries) = errors.as_array() else {
        return Err(ErrorDeclProblem::NotAnArray);
    };
    let mut seen = BTreeSet::new();
    let mut out = Vec::with_capacity(entries.len());
    // SEAM-16 INV-EXT-08: the first failed declaration rejects the artifact; nothing is stripped or repaired.
    for (index, entry) in entries.iter().enumerate() {
        let d =
            PluginErrorDecl::deserialize(entry).map_err(|_| ErrorDeclProblem::Shape { index })?;
        if !code_ok(&d.code) {
            return Err(ErrorDeclProblem::CodeSyntax { index });
        }
        if !seen.insert(d.code.clone()) {
            return Err(ErrorDeclProblem::DuplicateCode { index });
        }
        if !PLUGIN_ERROR_KINDS.contains(&d.kind.as_str()) {
            return Err(ErrorDeclProblem::Kind { index });
        }
        if !RETRY_CLASSES.contains(&d.retry.as_str()) {
            return Err(ErrorDeclProblem::Retry { index });
        }
        if !message_ok(&d.message) {
            return Err(ErrorDeclProblem::Message { index });
        }
        out.push(d);
    }
    Ok(out)
}

/// The SEAM-16 hook catalogue (0.9 §3.9.1, `schemas/records/ext-hook-catalogue.v1.json`), as committed.
pub const HOOK_CATALOGUE_V1_JSON: &str =
    include_str!("../../../schemas/records/ext-hook-catalogue.v1.json");

/// A hook's declarable mode (`HookDeclaration.mode`, SEAM-16 0.9 §3.4.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum HookMode {
    Sync,
    Streaming,
    Async,
    Job,
    BestEffort,
}

/// The class of a (hook, mode) pair, which fixes its failure policies (SEAM-16 0.9 §3.9.1, §3.10.4).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum HookClass {
    Gate,
    Quarantine,
    Async,
    BestEffort,
}

/// `FailurePolicy` (SEAM-16 §3.10.4).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum FailurePolicy {
    Deny,
    Queue,
    SkipOnTimeout,
    RetryThenDeadLetter,
    BestEffort,
}

/// What a hook may touch of object bytes (SEAM-16 §3.9 "Byte access").
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ByteAccess {
    None,
    Windows,
    PartWindows,
    FullCandidate,
    SourceRead,
    PerCapability,
}

/// The default and allowed policies for one kind of declaration.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicySet {
    pub default: FailurePolicy,
    pub allowed: Vec<FailurePolicy>,
}

/// A class's policies for required and optional declarations. `required` is `None` for a class that refuses a
/// required declaration (`best-effort`: only optional observation may be lossy, SEAM-16 0.9 §3.10.4).
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClassPolicies {
    #[serde(default)]
    pub required: Option<PolicySet>,
    pub optional: PolicySet,
}

/// One declarable mode of a hook and its class.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModeClass {
    pub mode: HookMode,
    pub class: HookClass,
}

/// One catalogue hook (SEAM-16 §3.9 code and name).
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CatalogueHook {
    pub code: u16,
    pub name: String,
    pub subscribable: bool,
    pub byte_access: ByteAccess,
    pub modes: Vec<ModeClass>,
}

/// The machine-readable hook catalogue `nv-stx-plugin pack` and V10 read (SEAM-16 0.9 §3.9.1). Every enum is closed
/// and every object `deny_unknown_fields`, so a catalogue this code does not understand fails to load.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HookCatalogue {
    #[serde(rename = "x-nv-stx-seam")]
    pub seam: String,
    #[serde(rename = "x-nv-stx-seam-version")]
    pub seam_version: String,
    pub schema: String,
    pub description: String,
    pub classes: std::collections::BTreeMap<HookClass, ClassPolicies>,
    pub hooks: Vec<CatalogueHook>,
}

/// The catalogue's `schema` tag.
pub const HOOK_CATALOGUE_SCHEMA: &str = "nv-stx.ext.hook-catalogue.v1";

impl HookCatalogue {
    /// The committed catalogue ([`HOOK_CATALOGUE_V1_JSON`]); an unknown `schema` tag is an error.
    pub fn v1() -> Result<Self, String> {
        let c: Self = serde_json::from_str(HOOK_CATALOGUE_V1_JSON).map_err(|e| e.to_string())?;
        if c.schema != HOOK_CATALOGUE_SCHEMA {
            return Err(format!("unknown hook catalogue schema {}", c.schema));
        }
        Ok(c)
    }

    /// The hook named `name`, if the catalogue lists it.
    pub fn hook(&self, name: &str) -> Option<&CatalogueHook> {
        self.hooks.iter().find(|h| h.name == name)
    }

    /// The failure policies a declaration of `hook` in `mode` may choose, given its `required` flag. `None` when the
    /// hook is unknown or not subscribable, the mode is not offered for it, or the class refuses a required
    /// declaration: every such declaration is refused (SEAM-16 0.9 §3.6 V10), never given a default.
    pub fn policies(&self, hook: &str, mode: HookMode, required: bool) -> Option<&PolicySet> {
        let h = self.hook(hook).filter(|h| h.subscribable)?;
        let class = h.modes.iter().find(|m| m.mode == mode)?.class;
        let p = self.classes.get(&class)?;
        // SEAM-16 INV-EXT-18: a required gate never fails open, so a class without a required set refuses it
        if required {
            p.required.as_ref()
        } else {
            Some(&p.optional)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn ext(errors: Value) -> Map<String, Value> {
        let mut m = Map::new();
        m.insert("errors".to_owned(), errors);
        m
    }

    fn decl(code: &str, kind: &str, retry: &str, message: &str) -> Value {
        json!({ "code": code, "kind": kind, "retry": retry, "message": message })
    }

    fn good() -> Value {
        json!([
            decl(
                "dataset.missing",
                "validation_failed",
                "no",
                "dataset-id metadata is required"
            ),
            decl(
                "sink_down",
                "dependency_unavailable",
                "backoff",
                "the external sink is not reachable"
            ),
        ])
    }

    fn check(v: Value) -> Result<usize, ErrorDeclProblem> {
        check_error_declarations(&ext(v)).map(|d| d.len())
    }

    #[test]
    fn valid_declarations_pass_and_absent_errors_is_empty() {
        // the positive half every refusal below is paired with
        assert_eq!(check(good()), Ok(2));
        assert_eq!(check(json!([])), Ok(0));
        assert_eq!(check_error_declarations(&Map::new()), Ok(Vec::new()));
        // every plugin kind and every retry class is accepted
        for k in PLUGIN_ERROR_KINDS {
            assert_eq!(check(json!([decl("a1", k, "no", "m")])), Ok(1), "{k}");
        }
        for r in RETRY_CLASSES {
            assert_eq!(check(json!([decl("a1", "internal", r, "m")])), Ok(1), "{r}");
        }
    }

    #[test]
    fn ct_ext_79_invalid_code_syntax_is_refused() {
        for bad in [
            "A1",
            "1abc",
            "a",
            "-ab",
            "ab cd",
            "ab/cd",
            "dataset.Missing",
            "",
        ] {
            assert_eq!(
                check(json!([decl(bad, "internal", "no", "m")])),
                Err(ErrorDeclProblem::CodeSyntax { index: 0 }),
                "{bad:?}"
            );
        }
        let max = format!("a{}", "b".repeat(63));
        assert_eq!(check(json!([decl(&max, "internal", "no", "m")])), Ok(1));
        let over = format!("a{}", "b".repeat(64));
        assert_eq!(
            check(json!([decl(&over, "internal", "no", "m")])),
            Err(ErrorDeclProblem::CodeSyntax { index: 0 })
        );
    }

    #[test]
    fn ct_ext_79_duplicate_code_is_refused() {
        let v = json!([
            decl("dup", "internal", "no", "first"),
            decl("other", "internal", "no", "m"),
            decl("dup", "not_found", "no", "second"),
        ]);
        assert_eq!(check(v), Err(ErrorDeclProblem::DuplicateCode { index: 2 }));
    }

    #[test]
    fn ct_ext_79_kernel_only_and_unknown_kinds_are_refused() {
        for k in [
            "fenced",
            "quorum_unavailable",
            "key_unavailable",
            "outcome_unknown",
            "permission_denied",
            "nope",
            "",
        ] {
            assert_eq!(
                check(json!([decl("a1", k, "no", "m")])),
                Err(ErrorDeclProblem::Kind { index: 0 }),
                "{k}"
            );
        }
    }

    #[test]
    fn ct_ext_79_unknown_retry_class_is_refused() {
        for r in ["retry", "always", "Backoff", ""] {
            assert_eq!(
                check(json!([decl("a1", "internal", r, "m")])),
                Err(ErrorDeclProblem::Retry { index: 0 }),
                "{r}"
            );
        }
    }

    #[test]
    fn message_bounds_and_plain_text() {
        let at = "m".repeat(MAX_MESSAGE_BYTES);
        assert_eq!(check(json!([decl("a1", "internal", "no", &at)])), Ok(1));
        let over = "m".repeat(MAX_MESSAGE_BYTES + 1);
        // a multi-byte character counts by bytes: 129 two-byte characters are 258 bytes
        let wide = "é".repeat(129);
        // ordinary non-ASCII text is plain text
        assert_eq!(
            check(json!([decl("a1", "internal", "no", "fichier introuvable")])),
            Ok(1)
        );
        for bad in [
            "right-to-left \u{202E}override",
            "isolate \u{2066}x\u{2069}",
            "zero\u{200B}width",
            "\u{FEFF}bom",
            over.as_str(),
            wide.as_str(),
            "bad\nline",
            "tab\there",
            "has {param}",
            "brace }",
        ] {
            assert_eq!(
                check(json!([decl("a1", "internal", "no", bad)])),
                Err(ErrorDeclProblem::Message { index: 0 }),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn shapes_are_refused() {
        assert_eq!(
            check(json!({"code": "a1"})),
            Err(ErrorDeclProblem::NotAnArray)
        );
        assert_eq!(check(json!("errors")), Err(ErrorDeclProblem::NotAnArray));
        // an unknown field (deny_unknown_fields), a missing field, a mistyped field, a non-object entry
        let extra = json!([{ "code": "a1", "kind": "internal", "retry": "no", "message": "m", "http": 500 }]);
        let missing = json!([{ "code": "a1", "kind": "internal", "retry": "no" }]);
        let typed = json!([{ "code": "a1", "kind": "internal", "retry": "no", "message": 7 }]);
        for v in [extra, missing, typed, json!(["a1"])] {
            assert_eq!(check(v), Err(ErrorDeclProblem::Shape { index: 0 }));
        }
        // the problem names the index, never the declared text
        let shown = ErrorDeclProblem::Message { index: 3 }.to_string();
        assert_eq!(
            shown,
            "errors[3].message: not plain text of at most 256 bytes"
        );
    }
}

#[cfg(test)]
mod class_tests {
    use super::*;
    use serde_json::json;

    fn obj(v: Value) -> Map<String, Value> {
        match v {
            Value::Object(m) => m,
            _ => unreachable!("test input is an object"),
        }
    }

    fn check(
        kind: ArtifactKind,
        exec: ExecutionClass,
        class: &str,
        psk: Option<&str>,
    ) -> Result<(), ClassProblem> {
        let mut ext = minimal_extension(class);
        if let Some(k) = psk {
            ext.insert("product_service_kind".to_owned(), json!(k));
        }
        check_class_consistency(kind, exec, &minimal(class), Some(&ext))
    }

    /// An extension with its class and the required `unsafe_inventory` (no unsafe code), nothing else.
    fn minimal_extension(class: &str) -> Map<String, Value> {
        obj(json!({ "class": class,
                    "unsafe_inventory": {"forbid_unsafe": true, "unsafe_crates": [], "ffi": []} }))
    }

    /// The canonical projection of `minimal_extension`, written out (not computed).
    fn minimal(class: &str) -> Map<String, Value> {
        obj(
            json!({ "class": class, "capabilities": [], "egress_profiles": [],
                    "native_operations": [], "unsafe_exception": false }),
        )
    }

    /// Every row of the SEAM-16 §3.4.2 mapping table.
    const ROWS: [(&str, Option<&str>, ArtifactKind, ExecutionClass); 6] = [
        (
            "bucket-plugin",
            None,
            ArtifactKind::Plugin,
            ExecutionClass::ProcessingWorker,
        ),
        (
            "product-service",
            Some("general"),
            ArtifactKind::Provider,
            ExecutionClass::ProductServiceProvider,
        ),
        (
            "product-service",
            Some("management-handler"),
            ArtifactKind::Provider,
            ExecutionClass::ProductServiceProvider,
        ),
        (
            "product-service",
            Some("authentication-provider"),
            ArtifactKind::Provider,
            ExecutionClass::AuthProvider,
        ),
        (
            "product-service",
            Some("integration-adapter"),
            ArtifactKind::Provider,
            ExecutionClass::IntegrationAdapter,
        ),
        (
            "data-path-provider",
            None,
            ArtifactKind::Provider,
            ExecutionClass::DataPathProvider,
        ),
    ];

    #[test]
    fn every_mapping_row_passes() {
        for (class, psk, kind, exec) in ROWS {
            assert_eq!(check(kind, exec, class, psk), Ok(()), "{class} {psk:?}");
        }
    }

    #[test]
    fn v10_kind_or_execution_class_mismatch_is_refused() {
        // every row against every other row's core pair: only its own pair passes
        for (class, psk, kind, exec) in ROWS {
            for (_, _, k2, e2) in ROWS {
                if (k2, e2) != (kind, exec) {
                    assert_eq!(
                        check(k2, e2, class, psk),
                        Err(ClassProblem::KindMismatch),
                        "{class} {psk:?}"
                    );
                }
            }
        }
        // a bucket plugin declared as a provider of either kind
        assert_eq!(
            check(
                ArtifactKind::Provider,
                ExecutionClass::ProcessingWorker,
                "bucket-plugin",
                None
            ),
            Err(ClassProblem::KindMismatch)
        );
    }

    #[test]
    fn v10_unknown_or_missing_class_is_refused() {
        let (k, e) = (ArtifactKind::Plugin, ExecutionClass::ProcessingWorker);
        for bad in ["", "plugin", "Bucket-Plugin", "tenant-service"] {
            assert_eq!(
                check(k, e, bad, None),
                Err(ClassProblem::UnknownClass),
                "{bad:?}"
            );
        }
        let no_class = obj(json!({ "errors": [] }));
        assert_eq!(
            check_class_consistency(k, e, &obj(json!({})), Some(&no_class)),
            Err(ClassProblem::UnknownClass)
        );
        let numeric = obj(json!({ "class": 1 }));
        assert_eq!(
            check_class_consistency(k, e, &obj(json!({ "class": 1 })), Some(&numeric)),
            Err(ClassProblem::UnknownClass)
        );
    }

    #[test]
    fn v10_product_service_kind_rules() {
        let p = (
            ArtifactKind::Provider,
            ExecutionClass::ProductServiceProvider,
        );
        // required for a product service, refused elsewhere, and only the four kinds
        assert_eq!(
            check(p.0, p.1, "product-service", None),
            Err(ClassProblem::ProductServiceKind)
        );
        assert_eq!(
            check(p.0, p.1, "product-service", Some("other")),
            Err(ClassProblem::ProductServiceKind)
        );
        assert_eq!(
            check(
                ArtifactKind::Plugin,
                ExecutionClass::ProcessingWorker,
                "bucket-plugin",
                Some("general")
            ),
            Err(ClassProblem::ProductServiceKind)
        );
        let mistyped = obj(json!({ "class": "product-service", "product_service_kind": 3 }));
        assert_eq!(
            check_class_consistency(
                p.0,
                p.1,
                &obj(json!({ "class": "product-service" })),
                Some(&mistyped)
            ),
            Err(ClassProblem::ProductServiceKind)
        );
    }

    /// A full extension: two plain capabilities (one repeated), a native operation, two egress profiles and an
    /// unsafe exception, deliberately out of order.
    fn full_extension() -> Map<String, Value> {
        obj(json!({
            "class": "bucket-plugin",
            "capabilities": [
                {"name": "source.read", "version": 1, "reason": "r"},
                {"name": "native.op:decompress", "version": 1, "reason": "r"},
                {"name": "derived.create", "version": 1, "reason": "r"},
                {"name": "source.read", "version": 1, "reason": "again"}
            ],
            "egress": [
                {"destination_profile": "sink-b", "operations": ["put"], "max_bytes_per_invocation": 1},
                {"destination_profile": "sink-a", "operations": ["put"], "max_bytes_per_invocation": 1}
            ],
            "unsafe_inventory": {"forbid_unsafe": false, "unsafe_crates": [], "ffi": []}
        }))
    }

    /// Its canonical projection, written out by hand from SEAM-16 0.4 §3.4.2 (not computed by the code under test).
    fn full_privileges() -> Map<String, Value> {
        obj(json!({
            "class": "bucket-plugin",
            "capabilities": ["derived.create", "native.op:decompress", "source.read"],
            "egress_profiles": ["sink-a", "sink-b"],
            "native_operations": ["decompress"],
            "unsafe_exception": true
        }))
    }

    /// One deviation from the projection: its name and the edit applied to a correct `privileges`.
    type PrivilegesEdit = (&'static str, fn(&mut Map<String, Value>));

    #[test]
    fn v10_privileges_must_be_the_canonical_projection() {
        let (k, e) = (ArtifactKind::Plugin, ExecutionClass::ProcessingWorker);
        let ext = full_extension();
        // the paired positive: the hand-written projection is what the code computes, and it passes
        assert_eq!(
            privileges_projection(&ext, "bucket-plugin"),
            Ok(full_privileges())
        );
        assert_eq!(
            check_class_consistency(k, e, &full_privileges(), Some(&ext)),
            Ok(())
        );
        // an extension with only its class and an inventory projects to empty lists and no exception
        let bare = minimal_extension("bucket-plugin");
        assert_eq!(
            check_class_consistency(k, e, &minimal("bucket-plugin"), Some(&bare)),
            Ok(())
        );
        // every deviation from the projection is refused
        let edits: [PrivilegesEdit; 9] = [
            ("missing key", |p| {
                p.remove("egress_profiles");
            }),
            ("extra key", |p| {
                p.insert("hosting".to_owned(), json!("in-process"));
            }),
            ("other class", |p| {
                p.insert("class".to_owned(), json!("data-path-provider"));
            }),
            ("extra capability", |p| {
                p.insert(
                    "capabilities".to_owned(),
                    json!([
                        "derived.create",
                        "egress:x",
                        "native.op:decompress",
                        "source.read"
                    ]),
                );
            }),
            ("unsorted list", |p| {
                p.insert("egress_profiles".to_owned(), json!(["sink-b", "sink-a"]));
            }),
            ("duplicate", |p| {
                p.insert(
                    "native_operations".to_owned(),
                    json!(["decompress", "decompress"]),
                );
            }),
            ("unsafe flag", |p| {
                p.insert("unsafe_exception".to_owned(), json!(false));
            }),
            ("only the class (the 0.3 form)", |p| {
                p.retain(|k, _| k == "class");
            }),
            ("a string flag", |p| {
                p.insert("unsafe_exception".to_owned(), json!("true"));
            }),
        ];
        for (what, edit) in edits {
            let mut p = full_privileges();
            edit(&mut p);
            assert_eq!(
                check_class_consistency(k, e, &p, Some(&ext)),
                Err(ClassProblem::PrivilegesMismatch),
                "{what}"
            );
        }
    }

    #[test]
    fn v10_malformed_projection_sources_are_refused() {
        let (k, e) = (ArtifactKind::Plugin, ExecutionClass::ProcessingWorker);
        let cases = [
            (
                json!({ "class": "bucket-plugin", "capabilities": [{"name": 7}] }),
                "capabilities",
            ),
            (
                json!({ "class": "bucket-plugin", "capabilities": {"name": "x"} }),
                "capabilities",
            ),
            (
                json!({ "class": "bucket-plugin", "capabilities": [{"name": "native.op:"}] }),
                "capabilities",
            ),
            (
                json!({ "class": "bucket-plugin", "egress": [{"operations": []}] }),
                "egress",
            ),
            (
                json!({ "class": "bucket-plugin", "unsafe_inventory": {"forbid_unsafe": "no"} }),
                "unsafe_inventory",
            ),
            (
                json!({ "class": "bucket-plugin", "unsafe_inventory": {} }),
                "unsafe_inventory",
            ),
            // nv-stx's #187 ruling: an absent inventory fails closed, never "no exception"
            (json!({ "class": "bucket-plugin" }), "unsafe_inventory"),
            (
                json!({ "class": "bucket-plugin", "unsafe_inventory": true }),
                "unsafe_inventory",
            ),
        ];
        for (ext, field) in cases {
            assert_eq!(
                check_class_consistency(k, e, &minimal("bucket-plugin"), Some(&obj(ext.clone()))),
                Err(ClassProblem::MalformedSource(field)),
                "{ext}"
            );
        }
    }

    #[test]
    fn v10_missing_extension_is_manifest_inconsistent() {
        assert_eq!(
            check_class_consistency(
                ArtifactKind::Plugin,
                ExecutionClass::ProcessingWorker,
                &obj(json!({ "class": "bucket-plugin" })),
                None
            ),
            Err(ClassProblem::MissingExtension)
        );
    }

    #[test]
    fn v12_message_refuses_every_format_character() {
        // nv-stx3's #164 review: these Cf characters passed the earlier bidi/zero-width list
        for c in [
            '\u{061C}',
            '\u{2060}',
            '\u{2064}',
            '\u{00AD}',
            '\u{180E}',
            '\u{E0001}',
            '\u{110BD}',
            '\u{FFF9}',
        ] {
            assert!(is_format_char(c), "{c:?}");
            assert!(!message_ok(&format!("a{c}b")), "{c:?}");
        }
        // the range edges, and ordinary text including non-ASCII letters and symbols, pass
        for c in [
            '\u{00AC}',
            '\u{00AE}',
            '\u{2065}',
            '\u{E0080}',
            'é',
            'ü',
            '中',
            '€',
        ] {
            assert!(!is_format_char(c), "{c:?}");
        }
        assert!(message_ok("fichier introuvable: données ≥ 5 € (中文)"));
    }
}
