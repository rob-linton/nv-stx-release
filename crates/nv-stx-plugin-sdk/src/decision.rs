//! What a metadata gate returns (SEAM-16 §3.9, §3.13).

use nv_stx_plugin_sdk_rt::proto;

/// Upper bound of a reason in bytes (SEAM-16 §3.12.5).
pub const MAX_REASON_BYTES: usize = 256;

/// Upper bound of a declared error code in bytes (SEAM-16 §3.4.2 `errors[]`).
pub const MAX_CODE_BYTES: usize = 64;

/// A bounded reason: at most 256 bytes, cut on a character boundary. It is built only from text, never from
/// object bytes, so content cannot leak through it (§3.12.5 "no content excerpts").
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Reason(String);

impl Reason {
    /// Builds a reason, truncating on a character boundary.
    pub fn new(text: &str) -> Reason {
        let mut end = text.len().min(MAX_REASON_BYTES);
        while !text.is_char_boundary(end) {
            end -= 1;
        }
        Reason(text[..end].to_owned())
    }

    /// The text.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// An error code a denial names (WP-D2-02 slice 6): one the package declares in `nv-stx-plugin.toml`'s `[[errors]]`
/// (SEAM-16 §3.4.2), with V12's syntax `^[a-z][a-z0-9_.-]{1,63}$`. It is kept as written and checked when the answer
/// is converted for the wire: a code without that syntax becomes a typed author error, never a denial without its code.
/// The host reports a code the package does not declare as `ERR_PLUGIN_CODE_UNDECLARED`; S3 clients see the same
/// denial either way.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Code(String);

impl Code {
    /// The code as written; [`Code::is_valid`] says whether it has V12's syntax.
    pub fn new(code: &str) -> Code {
        Code(code.to_owned())
    }

    /// The text.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Whether the code has V12's syntax.
    pub fn is_valid(&self) -> bool {
        code_syntax_ok(&self.0)
    }
}

/// V12's code syntax, `^[a-z][a-z0-9_.-]{1,63}$` (2 to 64 bytes, a lowercase ASCII letter first). The SDK links no
/// first-party crate, so this is a copy of the verifier's rule, held to the same vectors
/// (`schemas/records/fixtures/ext/plugin-code-syntax.v1.txt`).
pub fn code_syntax_ok(code: &str) -> bool {
    let mut bytes = code.bytes();
    bytes.next().is_some_and(|b| b.is_ascii_lowercase())
        && (2..=MAX_CODE_BYTES).contains(&code.len())
        && bytes.all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'.' | b'-')
        })
}

/// The typed author error a code without V12's syntax becomes.
pub(crate) fn code_refused() -> proto::hook_result::Result {
    proto::hook_result::Result::Error(proto::WorkerError {
        code: String::new(),
        detail: Reason::new(
            "decision code refused: a code is 2-64 bytes of ^[a-z][a-z0-9_.-]{1,63}$, declared in [[errors]]",
        )
        .as_str()
        .to_owned(),
    })
}

/// A gate decision.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Decision {
    /// No additional veto. This is never a permission grant.
    Continue,
    /// Veto.
    Deny(Reason),
    /// Veto naming a declared error code (WP-D2-02 slice 6).
    DenyWithCode(Code, Reason),
    /// Narrow the operation.
    Restrict(Reason),
    /// Require a processing profile.
    RequireProfile(Reason),
    /// Cannot decide.
    Indeterminate(Reason),
}

impl Decision {
    /// Shorthand for a denial with a reason.
    pub fn deny(text: &str) -> Decision {
        Decision::Deny(Reason::new(text))
    }

    /// A denial naming `code`, one of the package's declared `[[errors]]` codes, with a reason:
    /// `Decision::deny_with_code("missing-dataset-id", "dataset-id metadata is required")`. A code without V12's
    /// syntax makes the answer a typed author error (the gate then fails under its failure policy).
    pub fn deny_with_code(code: &str, text: &str) -> Decision {
        Decision::DenyWithCode(Code::new(code), Reason::new(text))
    }

    /// Shorthand for an indeterminate outcome with a reason.
    pub fn indeterminate(text: &str) -> Decision {
        Decision::Indeterminate(Reason::new(text))
    }

    /// The wire form (`hook.proto` `HookResult.result`): a `Decision`, or a typed author error for a code without
    /// V12's syntax.
    pub(crate) fn to_wire(&self) -> proto::hook_result::Result {
        use proto::decision::Kind;
        let (kind, reason, code) = match self {
            Decision::Continue => (Kind::Continue, "", ""),
            Decision::Deny(r) => (Kind::Deny, r.as_str(), ""),
            Decision::DenyWithCode(c, _) if !c.is_valid() => return code_refused(),
            Decision::DenyWithCode(c, r) => (Kind::Deny, r.as_str(), c.as_str()),
            Decision::Restrict(r) => (Kind::Restrict, r.as_str(), ""),
            Decision::RequireProfile(r) => (Kind::RequireProfile, r.as_str(), ""),
            Decision::Indeterminate(r) => (Kind::Indeterminate, r.as_str(), ""),
        };
        proto::hook_result::Result::Decision(proto::Decision {
            kind: kind as i32,
            reason: reason.to_owned(),
            code: code.to_owned(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proto::hook_result::Result as R;

    #[test]
    fn reason_is_bounded_on_char_boundary() {
        assert_eq!(
            Decision::deny("dataset-id metadata is required"),
            Decision::Deny(Reason::new("dataset-id metadata is required"))
        );
        let r = Reason::new(&"ü".repeat(300));
        assert_eq!(r.as_str().len(), 256);
        let r = Reason::new(&format!("x{}", "ü".repeat(300)));
        assert_eq!(r.as_str().len(), 255);
        assert!(r.as_str().is_char_boundary(r.as_str().len()));
    }

    #[test]
    fn wire_kinds() {
        use proto::decision::Kind;
        let kind = |d: Decision| match d.to_wire() {
            R::Decision(w) => w,
            other => panic!("a decision, got {other:?}"),
        };
        assert_eq!(kind(Decision::Continue).kind, Kind::Continue as i32);
        let d = kind(Decision::deny("no"));
        assert_eq!(
            (d.kind, d.reason.as_str(), d.code.as_str()),
            (Kind::Deny as i32, "no", "")
        );
        assert_ne!(kind(Decision::Continue).kind, Kind::Unspecified as i32);
    }

    /// WP-D2-02 slice 6. ALLOW: `deny_with_code` puts the code on the wire beside the reason, and the 64-byte edge
    /// passes. DENY: a code without V12's syntax is a typed author error, never a denial without its code.
    #[test]
    fn deny_with_code_encodes_the_code_or_is_an_author_error() {
        use proto::decision::Kind;
        let d = Decision::deny_with_code("missing-dataset-id", "dataset-id metadata is required");
        assert!(
            matches!(d.to_wire(), R::Decision(w) if w.kind == Kind::Deny as i32
                && w.reason == "dataset-id metadata is required" && w.code == "missing-dataset-id"),
            "{d:?}"
        );
        let edge = format!("a{}", "b".repeat(MAX_CODE_BYTES - 1));
        assert!(matches!(Decision::deny_with_code(&edge, "r").to_wire(),
            R::Decision(w) if w.code == edge));
        for bad in [
            "",
            "a",
            "Missing",
            "1-code",
            "a b",
            "ERR_PLUGIN_CODE_UNDECLARED",
            &format!("a{}", "b".repeat(MAX_CODE_BYTES)),
        ] {
            assert!(
                matches!(Decision::deny_with_code(bad, "r").to_wire(),
                    R::Error(e) if e.code.is_empty() && e.detail.starts_with("decision code refused")),
                "{bad:?}"
            );
        }
    }
}
