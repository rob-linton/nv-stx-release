//! `GET /v1/system/trust` (SEAM-19 §3.15 package trust policy; S1.6 S6-R20 trimmed v1): the trust policy the node's
//! package verifier runs under, as a read-only view. Public key bytes are never returned: a key is named by its ID,
//! algorithm and the lowercase hex SHA-256 fingerprint. The policy holds only public material, so the view has no
//! secret.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::meta::{AuthorityScopeWire, Rfc3339Millis};

/// `GET /v1/system/trust` (`system.trust.get`).
pub const TRUST_PATH: &str = "/v1/system/trust";

/// `unavailable_reason` when the node has no admissible policy (none provisioned, or an operator file that is
/// unreadable, unparseable or inadmissible: verification fails closed and so does the view).
pub const NO_ADMISSIBLE_POLICY: &str = "no_admissible_policy";

/// `unavailable_reason` when the latest host-journal `0x8011` record does not decode (S1.6 S6i C5); the view names
/// that record by [`TrustView::latest_record_seq`].
pub const LATEST_RECORD_UNREADABLE: &str = "latest_record_unreadable";

/// `unavailable_reason` when the latest host-journal `0x8011` record decodes but this build may not verify under its
/// policy (a fixture-class policy outside a bed build; S1.6 S6i C5); named by [`TrustView::latest_record_seq`].
pub const LATEST_RECORD_INADMISSIBLE: &str = "latest_record_inadmissible";

/// Where the policy the verifier uses came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TrustSourceWire {
    /// The latest host-journal `0x8011` record (S6-R23); when one exists, it alone decides.
    Journal,
    /// The operator-provisioned policy file.
    Operator,
    /// The installed core's built-in anchors (read only while no operator file exists).
    Builtin,
    /// No admissible policy.
    None,
}

/// A trust key without its public key bytes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeyView {
    pub key_id: String,
    /// The schema string (`ed25519`, `ecdsa-p256-sha256`, `ml-dsa-65`).
    pub alg: String,
    /// Lowercase hex SHA-256 of the public key (64 characters).
    pub fingerprint: String,
}

/// A publisher rule.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PublisherView {
    pub publisher_id: String,
    pub keys: Vec<KeyView>,
    pub allowed_kinds: Vec<String>,
    pub allowed_classes: Vec<String>,
}

/// A builder rule.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BuilderView {
    pub builder_id: String,
    pub keys: Vec<KeyView>,
    pub allowed_source_repos: Vec<String>,
}

/// The last accepted trust timestamp.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FreshnessView {
    pub sequence: u64,
    pub issued_at: Rfc3339Millis,
    pub expires_at: Rfc3339Millis,
    /// Artifact digests in their text form (`sha256:` + 64 lowercase hex).
    pub revoked_digests: Vec<String>,
    pub revoked_keys: Vec<String>,
    pub min_security_version: BTreeMap<String, u32>,
}

/// `GET /v1/system/trust` (S1.6 S6-R20). With `source` `none` every policy field is null or empty and
/// `unavailable_reason` is [`NO_ADMISSIBLE_POLICY`], or (S6i C5) [`LATEST_RECORD_UNREADABLE`] or
/// [`LATEST_RECORD_INADMISSIBLE`] with `latest_record_seq`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrustView {
    pub authority_scope: AuthorityScopeWire,
    pub source: TrustSourceWire,
    /// The decimal `generation` (the If-Match anchor of the later PUT), or null without a policy.
    pub revision: Option<String>,
    /// `production`, `pre-release` or `fixture` (a bed build only).
    pub policy_class: Option<String>,
    /// The policy generation as a decimal string.
    pub generation: Option<String>,
    pub roots: Vec<KeyView>,
    pub publishers: Vec<PublisherView>,
    pub builders: Vec<BuilderView>,
    pub freshness: Option<FreshnessView>,
    pub freshness_max_age_s: Option<u32>,
    pub anti_rollback: BTreeMap<String, u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unavailable_reason: Option<String>,
    /// The host-journal seq of the latest `0x8011` record, only when that record is why no policy is in force
    /// (`unavailable_reason` [`LATEST_RECORD_UNREADABLE`] or [`LATEST_RECORD_INADMISSIBLE`]; S1.6 S6i C5).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latest_record_seq: Option<u64>,
}

impl TrustView {
    /// The view without an admissible policy: `source` `none`, every policy field null or empty.
    #[must_use]
    pub fn unavailable() -> Self {
        Self {
            authority_scope: AuthorityScopeWire::Node,
            source: TrustSourceWire::None,
            revision: None,
            policy_class: None,
            generation: None,
            roots: Vec::new(),
            publishers: Vec::new(),
            builders: Vec::new(),
            freshness: None,
            freshness_max_age_s: None,
            anti_rollback: BTreeMap::new(),
            unavailable_reason: Some(NO_ADMISSIBLE_POLICY.to_owned()),
            latest_record_seq: None,
        }
    }

    /// The view without a policy because the latest `0x8011` record (journal seq `seq`) gives none: `reason` is
    /// [`LATEST_RECORD_UNREADABLE`] or [`LATEST_RECORD_INADMISSIBLE`] (S1.6 S6i C5).
    #[must_use]
    pub fn latest_record_failed(reason: &str, seq: u64) -> Self {
        Self {
            unavailable_reason: Some(reason.to_owned()),
            latest_record_seq: Some(seq),
            ..Self::unavailable()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The `none` view's wire form: every policy field null or empty, the reason named; an unknown field is refused.
    #[test]
    fn the_unavailable_trust_view_wire_form() {
        let v = serde_json::to_value(TrustView::unavailable()).unwrap();
        assert_eq!(
            v,
            serde_json::json!({
                "authority_scope": "node", "source": "none", "revision": null, "policy_class": null,
                "generation": null, "roots": [], "publishers": [], "builders": [], "freshness": null,
                "freshness_max_age_s": null, "anti_rollback": {}, "unavailable_reason": "no_admissible_policy"
            })
        );
        let mut extra = v.clone();
        if let Some(map) = extra.as_object_mut() {
            map.insert("public_key".to_owned(), serde_json::json!("AA=="));
        }
        assert!(serde_json::from_value::<TrustView>(extra).is_err());
        assert_eq!(
            serde_json::from_value::<TrustView>(v).unwrap(),
            TrustView::unavailable()
        );
    }

    /// S6i C5: a failed latest `0x8011` record names its reason and its journal seq and stays a `none` view; the plain
    /// `none` view has no `latest_record_seq` member.
    #[test]
    fn the_latest_record_failure_names_the_reason_and_the_seq() {
        for reason in [LATEST_RECORD_UNREADABLE, LATEST_RECORD_INADMISSIBLE] {
            let view = TrustView::latest_record_failed(reason, 42);
            let v = serde_json::to_value(&view).unwrap();
            assert_eq!(
                v,
                serde_json::json!({
                    "authority_scope": "node", "source": "none", "revision": null, "policy_class": null,
                    "generation": null, "roots": [], "publishers": [], "builders": [], "freshness": null,
                    "freshness_max_age_s": null, "anti_rollback": {}, "unavailable_reason": reason,
                    "latest_record_seq": 42
                })
            );
            assert_eq!(serde_json::from_value::<TrustView>(v).unwrap(), view);
        }
        let plain = serde_json::to_value(TrustView::unavailable()).unwrap();
        assert!(plain.get("latest_record_seq").is_none());
    }
}
