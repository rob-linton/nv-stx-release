//! What a `config.validate` configuration callback sees and returns (SEAM-16 §3.22.5, SEAM-17 §3.16.6 step 8 and
//! §3.16.7; WP-D2-02 task 3).
//!
//! A validation callback judges a candidate configuration semantically, after the schema has accepted it: for example
//! that a compression level fits the chosen family. It is side-effect free: it sees the broker's query and nothing
//! else, holds no host handle, and cannot mutate configuration, grant a permission or reach the network (SEAM-16
//! INV-EXT-47). It answers with an explicit verdict: [`ValidateVerdict::Valid`], or [`ValidateVerdict::Invalid`] with
//! the field-scoped findings the management route reports as `validation_failed` (`MGT_FIELD_INVALID`).
//!
//! ```text
//! use nv_stx_plugin_sdk::prelude::*;
//!
//! #[callback("config.validate")]
//! fn check(q: &ValidateQuery) -> Result<ValidateVerdict, Reason> {
//!     match q.value("level").map(str::parse::<u32>) {
//!         Some(Ok(1..=9)) => Ok(ValidateVerdict::Valid),
//!         Some(_) => Ok(ValidateVerdict::invalid([Finding::new("level", "OUT_OF_RANGE", "level is 1-9")])),
//!         None => Err(Reason::new("the candidate has no level")),
//!     }
//! }
//! ```
//!
//! [DESIGN] interim (WP-D2-02 task 3): the bounds below are checked when the verdict is converted for the wire, so a
//! verdict outside them never leaves the worker as a verdict: it becomes a typed author error, which the broker reads as
//! an unavailable validator, never as valid. The broker checks the same bounds again (`nv-stx-extension`
//! `rpc::callback`). Values are JSON text, one per field; typed values arrive with the PCFG engine.

use std::collections::BTreeSet;

use nv_stx_plugin_sdk_rt::proto;

use crate::decision::Reason;

/// An invalid verdict names 1 to this many findings.
pub const MAX_FIELD_ERRORS: usize = 64;
/// A finding's field ID is 1 to this many bytes, without control characters.
pub const MAX_FIELD_ID_BYTES: usize = 128;
/// A finding's code is 1 to this many bytes of `[A-Za-z0-9_.-]`.
pub const MAX_FINDING_CODE_BYTES: usize = 64;
/// A finding's message is 1 to this many bytes, without control characters.
pub const MAX_FINDING_MESSAGE_BYTES: usize = 256;

/// The broker's query: the candidate's field values and the declared dependency values, each as JSON text.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ValidateQuery {
    values: Vec<(String, String)>,
    dependencies: Vec<(String, String)>,
}

impl ValidateQuery {
    /// An empty query. The runtime builds queries from `INVOKE`; authors' unit tests build them here.
    pub fn new() -> ValidateQuery {
        ValidateQuery::default()
    }

    /// The same query with a candidate field and its value as JSON text.
    pub fn with_value(mut self, field_id: &str, value_json: &str) -> ValidateQuery {
        self.values
            .push((field_id.to_owned(), value_json.to_owned()));
        self
    }

    /// The same query with a declared dependency field and its draft value as JSON text.
    pub fn with_dependency(mut self, field_id: &str, value_json: &str) -> ValidateQuery {
        self.dependencies
            .push((field_id.to_owned(), value_json.to_owned()));
        self
    }

    pub(crate) fn from_wire(r: &proto::ConfigCallbackRequest) -> ValidateQuery {
        let pairs = |v: &[proto::Dependency]| {
            v.iter()
                .map(|d| (d.field_id.clone(), d.value_json.clone()))
                .collect()
        };
        ValidateQuery {
            values: pairs(&r.candidate_values),
            dependencies: pairs(&r.dependencies),
        }
    }

    /// The candidate value of `field_id`, as JSON text; `None` if the candidate does not carry it.
    pub fn value(&self, field_id: &str) -> Option<&str> {
        find(&self.values, field_id)
    }

    /// Every candidate field and its value as JSON text, in the broker's order.
    pub fn values(&self) -> impl Iterator<Item = (&str, &str)> {
        self.values.iter().map(|(f, v)| (f.as_str(), v.as_str()))
    }

    /// The draft value of a declared dependency field, as JSON text; `None` if the query does not carry it.
    pub fn dependency(&self, field_id: &str) -> Option<&str> {
        find(&self.dependencies, field_id)
    }
}

fn find<'a>(pairs: &'a [(String, String)], field_id: &str) -> Option<&'a str> {
    pairs
        .iter()
        .find(|(f, _)| f == field_id)
        .map(|(_, v)| v.as_str())
}

/// One field-scoped finding: the field, a stable code and a message for the administrator.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Finding {
    field_id: String,
    code: String,
    message: String,
}

impl Finding {
    /// A finding about `field_id`.
    pub fn new(
        field_id: impl Into<String>,
        code: impl Into<String>,
        message: impl Into<String>,
    ) -> Finding {
        Finding {
            field_id: field_id.into(),
            code: code.into(),
            message: message.into(),
        }
    }

    /// The field the finding is about.
    pub fn field_id(&self) -> &str {
        &self.field_id
    }

    /// The stable code.
    pub fn code(&self) -> &str {
        &self.code
    }

    /// The message.
    pub fn message(&self) -> &str {
        &self.message
    }
}

/// A validation callback's verdict on the candidate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ValidateVerdict {
    /// The candidate passes.
    Valid,
    /// The candidate fails, for these reasons (1 to [`MAX_FIELD_ERRORS`]).
    Invalid(Vec<Finding>),
}

impl ValidateVerdict {
    /// An invalid verdict with these findings, in order.
    pub fn invalid(findings: impl IntoIterator<Item = Finding>) -> ValidateVerdict {
        ValidateVerdict::Invalid(findings.into_iter().collect())
    }

    /// Checks the verdict against the SDK's bounds. Authors' unit tests may call it; the runtime calls it before
    /// anything is sent.
    pub fn check(&self) -> Result<(), Reason> {
        let ValidateVerdict::Invalid(findings) = self else {
            return Ok(());
        };
        if findings.is_empty() {
            return Err(Reason::new("an invalid verdict names at least one finding"));
        }
        if findings.len() > MAX_FIELD_ERRORS {
            return Err(Reason::new(&format!(
                "{} findings, at most {MAX_FIELD_ERRORS}",
                findings.len()
            )));
        }
        let mut seen = BTreeSet::new();
        for f in findings {
            if !bounded_text(&f.field_id, MAX_FIELD_ID_BYTES) {
                return Err(Reason::new(
                    "a finding's field is 1-128 bytes without control characters",
                ));
            }
            if !code_ok(&f.code) {
                return Err(Reason::new(&format!(
                    "the code of a finding on {:?} is not 1-64 bytes of [A-Za-z0-9_.-]",
                    f.field_id
                )));
            }
            if !bounded_text(&f.message, MAX_FINDING_MESSAGE_BYTES) {
                return Err(Reason::new(&format!(
                    "the message of {:?} on {:?} is not 1-256 bytes without control characters",
                    f.code, f.field_id
                )));
            }
            if !seen.insert((f.field_id.as_str(), f.code.as_str())) {
                return Err(Reason::new(&format!(
                    "the code {:?} is reported twice on {:?}",
                    f.code, f.field_id
                )));
            }
        }
        Ok(())
    }

    /// The wire form (`HookResult.config_callback`): a checked verdict, stated explicitly, or a typed author error for a
    /// verdict outside the bounds.
    pub(crate) fn to_wire(&self) -> proto::hook_result::Result {
        use proto::hook_result::Result as R;
        if let Err(why) = self.check() {
            return R::Error(proto::WorkerError {
                code: String::new(),
                detail: Reason::new(&format!("validation verdict refused: {}", why.as_str()))
                    .as_str()
                    .to_owned(),
            });
        }
        let (verdict, field_errors) = match self {
            ValidateVerdict::Valid => (proto::Verdict::Valid, Vec::new()),
            ValidateVerdict::Invalid(findings) => (
                proto::Verdict::Invalid,
                findings
                    .iter()
                    .map(|f| proto::FieldError {
                        field_id: f.field_id.clone(),
                        code: f.code.clone(),
                        message: f.message.clone(),
                    })
                    .collect(),
            ),
        };
        R::ConfigCallback(proto::ConfigCallbackResponse {
            field_errors,
            verdict: verdict as i32,
            ..Default::default()
        })
    }
}

/// 1 to `max` bytes with no control character (the text is shown to an administrator, never interpreted).
fn bounded_text(s: &str, max: usize) -> bool {
    (1..=max).contains(&s.len()) && !s.chars().any(char::is_control)
}

fn code_ok(s: &str) -> bool {
    (1..=MAX_FINDING_CODE_BYTES).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn finding(field: &str) -> Finding {
        Finding::new(field, "OUT_OF_RANGE", "level is 1-9")
    }

    #[test]
    fn a_verdict_within_the_bounds_goes_out_stated() {
        use proto::hook_result::Result as R;
        let R::ConfigCallback(v) = ValidateVerdict::Valid.to_wire() else {
            panic!("a verdict");
        };
        assert_eq!(v.verdict, proto::Verdict::Valid as i32);
        assert!(v.field_errors.is_empty() && v.options.is_empty());
        let verdict = ValidateVerdict::invalid([
            finding("level"),
            Finding::new("mode", "UNKNOWN_MODE", "mode is fast or small"),
        ]);
        assert_eq!(verdict.check(), Ok(()));
        let R::ConfigCallback(v) = verdict.to_wire() else {
            panic!("a verdict");
        };
        assert_eq!(v.verdict, proto::Verdict::Invalid as i32);
        let got: Vec<_> = v
            .field_errors
            .iter()
            .map(|e| (e.field_id.as_str(), e.code.as_str(), e.message.as_str()))
            .collect();
        assert_eq!(
            got,
            [
                ("level", "OUT_OF_RANGE", "level is 1-9"),
                ("mode", "UNKNOWN_MODE", "mode is fast or small")
            ]
        );
        // the bounds themselves are accepted
        let at_bounds = ValidateVerdict::invalid((0..MAX_FIELD_ERRORS).map(|i| {
            Finding::new(
                format!("{i:0>128}"),
                "C".repeat(MAX_FINDING_CODE_BYTES),
                "m".repeat(MAX_FINDING_MESSAGE_BYTES),
            )
        }));
        assert_eq!(at_bounds.check(), Ok(()));
    }

    #[test]
    fn a_verdict_outside_the_bounds_never_leaves_as_a_verdict() {
        let refused = [
            ValidateVerdict::Invalid(Vec::new()),
            ValidateVerdict::invalid((0..=MAX_FIELD_ERRORS).map(|i| finding(&format!("f{i}")))),
            ValidateVerdict::invalid([Finding::new("", "C", "m")]),
            ValidateVerdict::invalid([Finding::new("f".repeat(129), "C", "m")]),
            ValidateVerdict::invalid([Finding::new("a\nb", "C", "m")]),
            ValidateVerdict::invalid([Finding::new("f", "", "m")]),
            ValidateVerdict::invalid([Finding::new("f", "C".repeat(65), "m")]),
            ValidateVerdict::invalid([Finding::new("f", "HAS SPACE", "m")]),
            ValidateVerdict::invalid([Finding::new("f", "C", "")]),
            ValidateVerdict::invalid([Finding::new("f", "C", "m".repeat(257))]),
            ValidateVerdict::invalid([Finding::new("f", "C", "bell\u{7}")]),
            ValidateVerdict::invalid([finding("level"), finding("level")]),
        ];
        for v in refused {
            assert!(v.check().is_err(), "{v:?}");
            assert!(
                matches!(v.to_wire(), proto::hook_result::Result::Error(e)
                    if e.detail.starts_with("validation verdict refused") && e.detail.len() <= 256),
                "{v:?}"
            );
        }
    }

    #[test]
    fn a_query_from_the_wire_keeps_values_and_dependencies_apart() {
        let pair = |f: &str, v: &str| proto::Dependency {
            field_id: f.to_owned(),
            value_json: v.to_owned(),
        };
        let q = ValidateQuery::from_wire(&proto::ConfigCallbackRequest {
            kind: proto::CallbackKind::Validate as i32,
            candidate_values: vec![pair("level", "5"), pair("mode", "\"fast\"")],
            dependencies: vec![pair("family", "\"lossless\"")],
            ..Default::default()
        });
        assert_eq!(
            (q.value("level"), q.value("mode"), q.value("family")),
            (Some("5"), Some("\"fast\""), None)
        );
        assert_eq!(
            (q.dependency("family"), q.dependency("level")),
            (Some("\"lossless\""), None)
        );
        assert_eq!(
            q.values().collect::<Vec<_>>(),
            [("level", "5"), ("mode", "\"fast\"")]
        );
        assert_eq!(
            ValidateQuery::new()
                .with_value("level", "5")
                .with_dependency("family", "1"),
            ValidateQuery {
                values: vec![("level".into(), "5".into())],
                dependencies: vec![("family".into(), "1".into())],
            }
        );
    }
}
