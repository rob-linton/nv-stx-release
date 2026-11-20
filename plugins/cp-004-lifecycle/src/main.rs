//! `nv-stx-cp-004-lifecycle`: the CP-004 lifecycle-rules bucket plugin (S4.25, WP-D3-25 slice 1: task 1, rule
//! evaluation and candidate discovery under the current rule generation). It depends only on the public SDK (SEAM-16
//! INV-EXT-58).
//!
//! The binding's settings are one expiry rule: an optional `rule_id`, an optional key `prefix` and `expire_after_days`.
//! On each PUT's `object.pre-publish` (a hook the product route runs) the rule is evaluated against the object's key
//! under the binding's current settings, the rule generation (their `config_digest`). A matched object is published
//! with three proposals the kernel stores behind the binding's prefix (`x-nvstx-plugin-<binding>-*`, SEAM-16 §3.10, which
//! a client cannot write itself):
//!
//! - `lifecycle-rule`: the rule's ID;
//! - `lifecycle-expire-days`: the days after the object's `Last-Modified` at which it becomes an expiry candidate;
//! - `lifecycle-generation`: the first 16 hex digits of the rule generation it was judged under.
//!
//! The user reads the verdict with an S3 HEAD or GET of the object: it is an expiry candidate from `Last-Modified` plus
//! `lifecycle-expire-days`, under that generation. An object no rule matches carries none of them.
//!
//! **Failure delays, never deletes early** (CPD §3; SEAM-06 §9 DEV-3). The hook never vetoes a PUT: a key the rule
//! does not match, no rule, and settings it cannot read or use (a rule ID that is not a plain token) all publish with
//! no proposal, so the object is never made a candidate by a fault. Slice 1 deletes nothing: actions (task 2's rechecks
//! of eligibility, trusted time, hold, retention, writer fence and identity) need the core-validated deletion path
//! (WP-D3-02), and a bucket-wide candidate report needs the product binding-state store (SEAM-03 family 0x85).
//! `plugin!` generates `main`, which speaks `nvwk/1` to the broker on fd 3.
#![forbid(unsafe_code)]

use nv_stx_plugin_sdk::prelude::*;

/// The binding's settings: one expiry rule. All are optional; a binding without `expire_after_days` has no rule, and
/// every PUT publishes with no proposal.
#[config]
pub struct Settings {
    /// The rule's ID, carried on every object it matches: 1 to 64 of `A-Z a-z 0-9 . _ -` (absent: `rule-1`).
    #[config(max_len = 64)]
    pub rule_id: Option<String>,
    /// Only keys starting with this match (absent: every key).
    #[config(max_len = 1024)]
    pub prefix: Option<String>,
    /// The days after an object's `Last-Modified` at which it becomes an expiry candidate (absent: no rule).
    #[config(min = 1, max = 36500)]
    pub expire_after_days: Option<u32>,
}

/// The rule ID of a rule that names none.
const DEFAULT_RULE_ID: &str = "rule-1";

/// The proposal names (author suffixes; the kernel stores them behind the binding's prefix).
const RULE: &str = "lifecycle-rule";
const EXPIRE_DAYS: &str = "lifecycle-expire-days";
const GENERATION: &str = "lifecycle-generation";

/// What the rule says of one object: the rule that matched it, its expiry days and the rule generation.
#[derive(Debug, PartialEq, Eq)]
struct Verdict {
    rule_id: String,
    expire_after_days: u32,
    generation: String,
}

impl Verdict {
    /// The proposals the object is published with.
    fn proposals(&self) -> [(&'static str, String); 3] {
        [
            (RULE, self.rule_id.clone()),
            (EXPIRE_DAYS, self.expire_after_days.to_string()),
            (GENERATION, self.generation.clone()),
        ]
    }
}

/// Why no rule applies to an object. Every one publishes with no proposal.
#[derive(Debug, PartialEq, Eq)]
enum NoMatch {
    /// The binding has no rule (`expire_after_days` absent).
    NoRule,
    /// The key does not start with the rule's prefix.
    Prefix,
    /// The settings could not be read or used; the object is never made a candidate by a fault.
    Unusable,
}

/// A rule ID is a plain token, so a stored proposal is a valid header value.
fn plain_token(s: &str) -> bool {
    (1..=64).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// The rule generation's short form: the first 16 hex digits of the settings' digest.
fn generation(digest: &[u8; 32]) -> String {
    digest[..8].iter().map(|b| format!("{b:02x}")).collect()
}

/// Evaluates the binding's rule (`settings`, canonical JSON, whose digest is `digest`) against `key`.
fn evaluate(settings: &str, digest: &[u8; 32], key: &str) -> Result<Verdict, NoMatch> {
    let s = Settings::from_config_json(settings).map_err(|_| NoMatch::Unusable)?;
    let Some(days) = s.expire_after_days else {
        return Err(NoMatch::NoRule);
    };
    let rule_id = s.rule_id.unwrap_or_else(|| DEFAULT_RULE_ID.to_owned());
    if !plain_token(&rule_id) {
        return Err(NoMatch::Unusable);
    }
    if !key.starts_with(s.prefix.as_deref().unwrap_or("")) {
        return Err(NoMatch::Prefix);
    }
    Ok(Verdict {
        rule_id,
        expire_after_days: days,
        generation: generation(digest),
    })
}

/// Stamps a matched object with the rule's verdict; publishes every other object as it is. Never vetoes.
#[hook("object.pre-publish")]
fn stamp_rule(ctx: &CandidateContext) -> Result<PrePublish, Reason> {
    Ok(
        match evaluate(ctx.config_json(), &ctx.config_digest(), ctx.key()) {
            Ok(v) => PrePublish::metadata(v.proposals()),
            Err(_) => PrePublish::publish(),
        },
    )
}

nv_stx_plugin_sdk::plugin!("nv-stx-cp-004-lifecycle", config = Settings, stamp_rule);

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    const D: [u8; 32] = [0xab; 32];

    fn judged(settings: &str, key: &str) -> Result<Verdict, NoMatch> {
        evaluate(settings, &D, key)
    }

    /// S4.25 task 1, ALLOW: a key under the rule's prefix is a candidate after `expire_after_days`, under the rule's
    /// ID and generation; a rule with no prefix matches every key; a rule with no ID is `rule-1`.
    #[test]
    fn s425_a_key_the_rule_matches_is_stamped_with_its_rule_days_and_generation() {
        let v = judged(
            r#"{"expire_after_days":30,"prefix":"logs/","rule_id":"logs-30d"}"#,
            "logs/2026/11/20.json",
        )
        .unwrap();
        assert_eq!(
            v,
            Verdict {
                rule_id: "logs-30d".into(),
                expire_after_days: 30,
                generation: "abababababababab".into(),
            }
        );
        assert_eq!(
            v.proposals(),
            [
                (RULE, "logs-30d".to_owned()),
                (EXPIRE_DAYS, "30".to_owned()),
                (GENERATION, "abababababababab".to_owned()),
            ]
        );
        let v = judged(r#"{"expire_after_days":1}"#, "any/key").unwrap();
        assert_eq!((v.rule_id.as_str(), v.expire_after_days), ("rule-1", 1));
    }

    /// S4.25 task 1, DENY (never a candidate): a key outside the prefix, a binding with no rule, and settings the
    /// worker cannot read or use (unknown member, out-of-range days, a rule ID that is not a plain token) stamp
    /// nothing: failure delays, never deletes early.
    #[test]
    fn s425_no_rule_another_prefix_or_unusable_settings_stamp_nothing() {
        let rule = r#"{"expire_after_days":30,"prefix":"logs/"}"#;
        assert_eq!(judged(rule, "data/logs/x"), Err(NoMatch::Prefix));
        assert_eq!(judged(rule, "logs"), Err(NoMatch::Prefix));
        assert_eq!(judged("{}", "logs/x"), Err(NoMatch::NoRule));
        assert_eq!(
            judged(r#"{"prefix":"logs/"}"#, "logs/x"),
            Err(NoMatch::NoRule)
        );
        for bad in [
            r#"{"expire_after_days":0}"#,
            r#"{"expire_after_days":36501}"#,
            r#"{"expire_after_days":"30"}"#,
            r#"{"expire_after_days":30,"noncurrent_days":1}"#,
            r#"{"expire_after_days":30,"rule_id":"a b"}"#,
            r#"{"expire_after_days":30,"rule_id":"r\r\nx-evil: 1"}"#,
            "not json",
        ] {
            assert_eq!(judged(bad, "logs/x"), Err(NoMatch::Unusable), "{bad}");
        }
    }

    /// The rule generation follows the settings: another digest is another generation.
    #[test]
    fn s425_the_generation_is_the_settings_digest() {
        let rule = r#"{"expire_after_days":7}"#;
        let a = evaluate(rule, &[0x01; 32], "k").unwrap();
        let b = evaluate(rule, &[0x02; 32], "k").unwrap();
        assert_eq!(a.generation, "0101010101010101");
        assert_ne!(a.generation, b.generation);
    }

    /// The hook never vetoes: a context with `{}` settings (no rule) publishes with no proposal.
    #[test]
    fn s425_the_hook_publishes_every_object_and_never_denies() {
        let c = CandidateContext::new("b", "logs/x", 3, BTreeMap::new(), "text/plain");
        assert_eq!(stamp_rule(&c), Ok(PrePublish::publish()));
    }

    /// The package's settings schema, as `pack` writes it for the `bucket_binding` scope.
    #[test]
    fn s425_the_settings_schema_is_three_optional_bounded_fields() {
        assert_eq!(
            <Settings as nv_stx_plugin_sdk::Config>::SCHEMA,
            r#"{"additionalProperties":false,"properties":{"expire_after_days":{"maximum":36500,"minimum":1,"type":"integer"},"prefix":{"maxLength":1024,"type":"string"},"rule_id":{"maxLength":64,"type":"string"}},"type":"object"}"#
        );
    }
}
