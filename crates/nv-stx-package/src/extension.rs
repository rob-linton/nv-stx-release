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
//! Not yet: V8, V9, V11 and V10's authority half, so step 8 still refuses every `plugin`/`provider` artifact after
//! these pass (fail closed). The `extension` object stays a `serde_json` map until the typed `ExtensionManifest`
//! exists.

use std::collections::BTreeSet;
use std::fmt;

use serde::Deserialize;
use serde_json::{Map, Value};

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
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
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
    /// The core `privileges.class` is missing or differs from `extension.class` (its projection, §3.4.2).
    PrivilegesClassMismatch,
}

impl fmt::Display for ClassProblem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            ClassProblem::MissingExtension => "a plugin or provider artifact has no extension object",
            ClassProblem::UnknownClass => "extension.class: missing or unknown",
            ClassProblem::ProductServiceKind => {
                "extension.product_service_kind: required exactly for product-service, one of the four kinds"
            }
            ClassProblem::KindMismatch => "extension.class does not match artifact_kind/execution_class",
            ClassProblem::PrivilegesClassMismatch => "privileges.class: missing or not extension.class",
        })
    }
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
/// `artifact_kind`/`execution_class`, and the core `privileges.class` equals it. Not decided here: the installing
/// authority's admissibility (no authority input reaches the verifier) and the projection of the other
/// `privileges` fields (not specified field by field), so step 8 still refuses after this passes.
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
    if privileges.get("class").and_then(Value::as_str) != Some(class) {
        return Err(ClassProblem::PrivilegesClassMismatch);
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
        let mut ext = obj(json!({ "class": class }));
        if let Some(k) = psk {
            ext.insert("product_service_kind".to_owned(), json!(k));
        }
        check_class_consistency(kind, exec, &obj(json!({ "class": class })), Some(&ext))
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

    #[test]
    fn v10_privileges_class_must_be_the_projection() {
        let (k, e) = (ArtifactKind::Plugin, ExecutionClass::ProcessingWorker);
        let ext = obj(json!({ "class": "bucket-plugin" }));
        assert_eq!(
            check_class_consistency(k, e, &obj(json!({ "class": "bucket-plugin" })), Some(&ext)),
            Ok(())
        );
        for privileges in [
            json!({}),
            json!({ "class": "data-path-provider" }),
            json!({ "class": true }),
        ] {
            assert_eq!(
                check_class_consistency(k, e, &obj(privileges.clone()), Some(&ext)),
                Err(ClassProblem::PrivilegesClassMismatch),
                "{privileges}"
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
