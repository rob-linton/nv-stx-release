//! What a metadata gate returns (SEAM-16 §3.9, §3.13).
//!
//! SDK-side types: the SDK depends on no internal crate (SEAM-01 OD-WS-06 (a), closed), so the wire mapping to the
//! broker's gate outcome arrives with the generated `nvwk/1` bodies.

/// Upper bound of a reason in bytes (SEAM-16 §3.12.5).
pub const MAX_REASON_BYTES: usize = 256;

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

/// A gate decision.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Decision {
    /// No additional veto. This is never a permission grant.
    Continue,
    /// Veto.
    Deny(Reason),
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

    /// Shorthand for an indeterminate outcome with a reason.
    pub fn indeterminate(text: &str) -> Decision {
        Decision::Indeterminate(Reason::new(text))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
}
