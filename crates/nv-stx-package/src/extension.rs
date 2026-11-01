//! SEAM-16's part of the manifest: the `extension` object (SEAM-16 0.3 §3.4.2) and the extension checks V8-V12 that
//! run inside SEAM-19 verification step 8 (SEAM-16 §3.6). SEAM-16 owns this module; the step order, the container
//! and the other checks are SEAM-19's (`verify.rs`).
//!
//! Implemented: **V12**, the package-local error declarations (`extension.errors[]`): code syntax and uniqueness,
//! `kind` within the SEAM-20 §3.24 plugin set, `retry` a SEAM-20 §3.10 class, `message` at most 256 bytes of plain
//! text with no `{param}` placeholder. Not yet: V8-V11, so step 8 still refuses every `plugin`/`provider` artifact
//! after V12 passes (fail closed).
//!
//! The `extension` object stays a `serde_json` map until the typed `ExtensionManifest` exists; V12 reads only its
//! `errors` member.

use std::collections::BTreeSet;
use std::fmt;

use serde::Deserialize;
use serde_json::{Map, Value};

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

/// Plain text of at most 256 bytes: no control character, no bidi override, isolate or zero-width character (so
/// the message displays as its bytes read), and no `{`/`}` (no `{param}` placeholder).
fn message_ok(message: &str) -> bool {
    message.len() <= MAX_MESSAGE_BYTES
        && !message.chars().any(|c| {
            c.is_control()
                || c == '{'
                || c == '}'
                || matches!(
                    c,
                    '\u{200B}'..='\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}' | '\u{FEFF}'
                )
        })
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
