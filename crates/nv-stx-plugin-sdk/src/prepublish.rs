//! What an `object.pre-publish` gate returns (SEAM-16 §3.9 0x0006 "Bounded check; proposed custom metadata",
//! §3.12.5 `PrePublish`, §3.14.1 `metadata.propose`).
//!
//! [DESIGN] interim (WP-D2-02 slice 1): the bounds below are the SDK's, checked when the answer is converted for the
//! wire, so an out-of-bounds proposal never leaves the worker as a proposal: it becomes a typed author error, which the
//! broker never reads as success. The kernel's recheck and the `x-nvstx-plugin-<binding>-` prefix (§3.10 merge rule)
//! arrive with the broker's dispatch of this hook (WP-D2-03); this SDK never writes metadata itself.

use std::collections::BTreeSet;

use nv_stx_plugin_sdk_rt::proto;

use crate::decision::{Code, REFUSED_CODE, Reason};

/// At most this many proposed entries.
pub const MAX_PROPOSED_ENTRIES: usize = 16;
/// A proposed name is 1 to this many bytes of `[a-z0-9][a-z0-9-]*`: the author's suffix, never a full header name,
/// so a name that begins with one of [`RESERVED_NAME_PREFIXES`] is refused.
pub const MAX_PROPOSED_NAME_BYTES: usize = 64;
/// Header namespaces a proposed name may not begin with: the kernel adds the `x-nvstx-plugin-<binding>-` prefix
/// itself (SEAM-16 §3.10 merge rule), and S3's own headers are never a plugin's to set.
pub const RESERVED_NAME_PREFIXES: [&str; 2] = ["x-amz-", "x-nvstx-"];
/// A proposed value is at most this many bytes of printable ASCII (0x20-0x7E).
pub const MAX_PROPOSED_VALUE_BYTES: usize = 256;
/// Names and values together are at most this many bytes, the S3 user-metadata bound (SEAM-07 INV-S3-36).
pub const MAX_PROPOSED_TOTAL_BYTES: usize = 2048;

/// An `object.pre-publish` gate's answer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PrePublish {
    /// No veto: publish, proposing these custom metadata entries, in order (possibly none). A proposal is never a
    /// grant; the kernel rechecks it before the commit.
    Publish(Vec<(String, String)>),
    /// Veto the publication.
    Deny(Reason),
    /// Veto the publication, naming a declared error code (WP-D2-02 slice 6; see [`Code`]).
    DenyWithCode(Code, Reason),
    /// Cannot decide (a required gate then fails closed).
    Indeterminate(Reason),
}

impl PrePublish {
    /// Publish without proposing metadata.
    pub fn publish() -> PrePublish {
        PrePublish::Publish(Vec::new())
    }

    /// Publish, proposing these entries: `PrePublish::metadata([("schema-version", "3")])`.
    pub fn metadata<I, K, V>(entries: I) -> PrePublish
    where
        I: IntoIterator<Item = (K, V)>,
        K: Into<String>,
        V: Into<String>,
    {
        PrePublish::Publish(
            entries
                .into_iter()
                .map(|(k, v)| (k.into(), v.into()))
                .collect(),
        )
    }

    /// Shorthand for a denial with a reason.
    pub fn deny(text: &str) -> PrePublish {
        PrePublish::Deny(Reason::new(text))
    }

    /// A veto naming `code`, one of the package's declared `[[errors]]` codes, with a reason (as
    /// [`crate::decision::Decision::deny_with_code`]). A code without V12's syntax still vetoes; the host reports its
    /// code as `ERR_PLUGIN_CODE_UNDECLARED`.
    pub fn deny_with_code(code: &str, text: &str) -> PrePublish {
        PrePublish::DenyWithCode(Code::new(code), Reason::new(text))
    }

    /// Shorthand for an indeterminate answer with a reason.
    pub fn indeterminate(text: &str) -> PrePublish {
        PrePublish::Indeterminate(Reason::new(text))
    }

    /// Checks a proposal against the SDK's bounds. A veto (`Deny`, `DenyWithCode` whatever its code) or an
    /// `Indeterminate` always passes: SEAM-16 INV-EXT-18, a veto is never refused into an author error. Authors' unit
    /// tests may call it; the runtime calls it before anything is sent.
    pub fn check(&self) -> Result<(), Reason> {
        let entries = match self {
            PrePublish::Publish(entries) => entries,
            PrePublish::Deny(_) | PrePublish::DenyWithCode(..) | PrePublish::Indeterminate(_) => {
                return Ok(());
            }
        };
        if entries.len() > MAX_PROPOSED_ENTRIES {
            return Err(Reason::new(&format!(
                "{} entries, at most {MAX_PROPOSED_ENTRIES}",
                entries.len()
            )));
        }
        let mut names = BTreeSet::new();
        let mut total = 0usize;
        for (name, value) in entries {
            if !valid_name(name) {
                return Err(Reason::new(
                    "a name is 1-64 bytes of [a-z0-9][a-z0-9-]*, not starting x-amz- or x-nvstx- (the suffix, not a header name)",
                ));
            }
            if !names.insert(name.as_str()) {
                return Err(Reason::new(&format!("the name {name:?} is proposed twice")));
            }
            if value.len() > MAX_PROPOSED_VALUE_BYTES
                || !value.bytes().all(|b| (0x20..=0x7E).contains(&b))
            {
                return Err(Reason::new(&format!(
                    "the value of {name:?} is not at most {MAX_PROPOSED_VALUE_BYTES} bytes of printable ASCII"
                )));
            }
            total += name.len() + value.len();
        }
        if total > MAX_PROPOSED_TOTAL_BYTES {
            return Err(Reason::new(&format!(
                "{total} bytes of names and values, at most {MAX_PROPOSED_TOTAL_BYTES}"
            )));
        }
        Ok(())
    }

    /// The wire form (`hook.proto` `HookResult.result`): a checked proposal is `prepublish`, a veto or an
    /// indeterminate answer is a `decision`, and a proposal outside the bounds is a typed author error.
    pub(crate) fn to_wire(&self) -> proto::hook_result::Result {
        use proto::decision::Kind;
        use proto::hook_result::Result as R;
        let decision = |kind: Kind, r: &Reason, code: &str| {
            R::Decision(proto::Decision {
                kind: kind as i32,
                reason: r.as_str().to_owned(),
                code: code.to_owned(),
            })
        };
        match self {
            PrePublish::Deny(r) => decision(Kind::Deny, r, ""),
            // SEAM-16 INV-EXT-18: a malformed code never turns the veto into an author error a policy could skip
            PrePublish::DenyWithCode(c, r) if !c.is_valid() => {
                decision(Kind::Deny, r, REFUSED_CODE)
            }
            PrePublish::DenyWithCode(c, r) => decision(Kind::Deny, r, c.as_str()),
            PrePublish::Indeterminate(r) => decision(Kind::Indeterminate, r, ""),
            PrePublish::Publish(entries) => match self.check() {
                Ok(()) => R::Prepublish(proto::PrePublish {
                    metadata: entries
                        .iter()
                        .map(|(name, value)| proto::MetadataProposal {
                            name: name.clone(),
                            value: value.clone(),
                        })
                        .collect(),
                }),
                Err(why) => R::Error(proto::WorkerError {
                    code: String::new(),
                    detail: Reason::new(&format!("proposed metadata refused: {}", why.as_str()))
                        .as_str()
                        .to_owned(),
                }),
            },
        }
    }
}

fn valid_name(name: &str) -> bool {
    let b = name.as_bytes();
    let alnum = |c: &u8| c.is_ascii_lowercase() || c.is_ascii_digit();
    (1..=MAX_PROPOSED_NAME_BYTES).contains(&b.len())
        && b.first().is_some_and(alnum)
        && b.iter().all(|c| alnum(c) || *c == b'-')
        && !RESERVED_NAME_PREFIXES.iter().any(|p| name.starts_with(p))
}

#[cfg(test)]
mod tests {
    use super::*;
    use proto::hook_result::Result as R;

    #[test]
    fn a_bounded_proposal_goes_out_in_order() {
        let p = PrePublish::metadata([("schema-version", "3"), ("dataset", "ds-42")]);
        let R::Prepublish(w) = p.to_wire() else {
            panic!("a proposal")
        };
        let got: Vec<_> = w
            .metadata
            .iter()
            .map(|m| (m.name.as_str(), m.value.as_str()))
            .collect();
        assert_eq!(got, [("schema-version", "3"), ("dataset", "ds-42")]);
        assert!(
            matches!(PrePublish::publish().to_wire(), R::Prepublish(w) if w.metadata.is_empty())
        );
    }

    #[test]
    fn veto_and_indeterminate_are_decisions() {
        use proto::decision::Kind;
        assert!(matches!(PrePublish::deny("no").to_wire(),
            R::Decision(d) if d.kind == Kind::Deny as i32 && d.reason == "no"));
        assert!(matches!(PrePublish::indeterminate("?").to_wire(),
            R::Decision(d) if d.kind == Kind::Indeterminate as i32));
    }

    /// WP-D2-02 slice 6. ALLOW: `deny_with_code` is a DENY decision carrying the code. DENY: a code without V12's
    /// syntax passes `check` and still goes out as a DENY with its reason and the refused-code marker (never an author
    /// error, which a failure policy could skip).
    #[test]
    fn deny_with_code_carries_the_code_or_the_refused_marker() {
        use proto::decision::Kind;
        let p = PrePublish::deny_with_code("missing-dataset-id", "dataset-id metadata is required");
        assert_eq!(p.check(), Ok(()));
        assert!(matches!(p.to_wire(),
            R::Decision(d) if d.kind == Kind::Deny as i32 && d.code == "missing-dataset-id"
                && d.reason == "dataset-id metadata is required"));
        for bad in ["", "Missing", "a", "a b"] {
            let p = PrePublish::deny_with_code(bad, "r");
            assert_eq!(p.check(), Ok(()), "{bad:?}");
            assert!(
                matches!(p.to_wire(), R::Decision(d) if d.kind == Kind::Deny as i32 && d.reason == "r"
                    && d.code == REFUSED_CODE),
                "{bad:?}"
            );
        }
        assert!(matches!(PrePublish::deny("no").to_wire(), R::Decision(d) if d.code.is_empty()));
    }

    #[test]
    fn a_proposal_outside_the_bounds_is_an_author_error_never_a_proposal() {
        let long_value = "v".repeat(MAX_PROPOSED_VALUE_BYTES + 1);
        let too_many: Vec<_> = (0..=MAX_PROPOSED_ENTRIES)
            .map(|i| (format!("k{i}"), "v".to_owned()))
            .collect();
        let big: Vec<_> = (0..MAX_PROPOSED_ENTRIES)
            .map(|i| (format!("k{i}"), "v".repeat(200)))
            .collect();
        let refused = [
            PrePublish::metadata([("", "v")]),
            PrePublish::metadata([("-lead", "v")]),
            PrePublish::metadata([("Upper", "v")]),
            PrePublish::metadata([("x-amz-meta-k", "v")]),
            PrePublish::metadata([("x-nvstx-plugin-b-k", "v")]),
            PrePublish::metadata([("k_1", "v")]),
            PrePublish::metadata([("k".repeat(MAX_PROPOSED_NAME_BYTES + 1), "v".to_owned())]),
            PrePublish::metadata([("k", "a\nb")]),
            PrePublish::metadata([("k", "é")]),
            PrePublish::metadata([("k", long_value.as_str())]),
            PrePublish::metadata([("k", "1"), ("k", "2")]),
            PrePublish::Publish(too_many),
            PrePublish::Publish(big),
        ];
        for p in refused {
            assert!(p.check().is_err(), "{p:?}");
            assert!(
                matches!(p.to_wire(), R::Error(e) if e.detail.starts_with("proposed metadata refused")),
                "{p:?}"
            );
        }
        // the edges themselves pass
        let edge = PrePublish::metadata([
            (
                "k".repeat(MAX_PROPOSED_NAME_BYTES),
                "~ ".repeat(MAX_PROPOSED_VALUE_BYTES / 2),
            ),
            ("0-a".to_owned(), String::new()),
        ]);
        assert_eq!(edge.check(), Ok(()));
        let at_cap: Vec<_> = (0..MAX_PROPOSED_ENTRIES)
            .map(|i| {
                (
                    format!("k{i:02}"),
                    "v".repeat(MAX_PROPOSED_TOTAL_BYTES / MAX_PROPOSED_ENTRIES - 3),
                )
            })
            .collect();
        assert_eq!(PrePublish::Publish(at_cap).check(), Ok(()));
    }
}
