//! `GET /v1/system/trust` (SEAM-19 §3.15 package trust policy; S1.6 S6-R20 trimmed v1): the trust policy the node's
//! package verifier runs under, as a read-only view. Public key bytes are never returned: a key is named by its ID,
//! algorithm and the lowercase hex SHA-256 fingerprint. The policy holds only public material, so the view has no
//! secret.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::meta::{AuthorityScopeWire, Rfc3339Millis};

/// `GET /v1/system/trust` (`system.trust.get`).
pub const TRUST_PATH: &str = "/v1/system/trust";

/// The `PUT /v1/system/trust` request header carrying the trust-root-signed timestamp envelope
/// (`application/vnd.nv-stx.trust-timestamp.v1+json`) as unpadded base64url of its JSON bytes (finding F3 of #2150):
/// required whenever the body's `freshness` block differs from the stored policy's. The body stays the bare policy.
pub const TRUST_TIMESTAMP_HEADER: &str = "X-Nv-Stx-Trust-Timestamp";

/// The largest [`TRUST_TIMESTAMP_HEADER`] value taken, in bytes, before any base64 or JSON work.
pub const MAX_TRUST_TIMESTAMP_HEADER_BYTES: usize = 16 * 1024;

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

/// The exact v1 members of [`TrustView`], in their wire order. A response view: a reader tolerates members it does
/// not know (XO ruling, 8 November 2026), so the view and its parts do not deny unknown fields; these lists pin what
/// v1 emits.
pub const MEMBERS: [&str; 13] = [
    "authority_scope",
    "source",
    "revision",
    "policy_class",
    "generation",
    "roots",
    "publishers",
    "builders",
    "freshness",
    "freshness_max_age_s",
    "anti_rollback",
    "unavailable_reason",
    "latest_record_seq",
];
/// The members of [`MEMBERS`] emitted only when set: `unavailable_reason` without a policy, `latest_record_seq` only
/// when the latest `0x8011` record is why.
pub const OPTIONAL_MEMBERS: [&str; 2] = ["unavailable_reason", "latest_record_seq"];
/// The exact members of a [`KeyView`] (`roots[]`, `publishers[].keys[]`, `builders[].keys[]`), in wire order.
pub const KEY_MEMBERS: [&str; 3] = ["key_id", "alg", "fingerprint"];
/// The exact members of a [`PublisherView`], in wire order.
pub const PUBLISHER_MEMBERS: [&str; 4] =
    ["publisher_id", "keys", "allowed_kinds", "allowed_classes"];
/// The exact members of a [`BuilderView`], in wire order.
pub const BUILDER_MEMBERS: [&str; 3] = ["builder_id", "keys", "allowed_source_repos"];
/// The exact members of a [`FreshnessView`], in wire order.
pub const FRESHNESS_MEMBERS: [&str; 6] = [
    "sequence",
    "issued_at",
    "expires_at",
    "revoked_digests",
    "revoked_keys",
    "min_security_version",
];

/// A trust key without its public key bytes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyView {
    pub key_id: String,
    /// The schema string (`ed25519`, `ecdsa-p256-sha256`, `ml-dsa-65`).
    pub alg: String,
    /// Lowercase hex SHA-256 of the public key (64 characters).
    pub fingerprint: String,
}

/// A publisher rule.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublisherView {
    pub publisher_id: String,
    pub keys: Vec<KeyView>,
    pub allowed_kinds: Vec<String>,
    pub allowed_classes: Vec<String>,
}

/// A builder rule.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BuilderView {
    pub builder_id: String,
    pub keys: Vec<KeyView>,
    pub allowed_source_repos: Vec<String>,
}

/// The last accepted trust timestamp.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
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
#[allow(clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn key(id: &str) -> KeyView {
        KeyView {
            key_id: id.to_owned(),
            alg: "ed25519".to_owned(),
            fingerprint: "ab".repeat(32),
        }
    }

    /// A view with every part filled: a root, a publisher, a builder and the freshness.
    fn full() -> TrustView {
        TrustView {
            authority_scope: AuthorityScopeWire::Node,
            source: TrustSourceWire::Operator,
            revision: Some("7".to_owned()),
            policy_class: Some("pre-release".to_owned()),
            generation: Some("7".to_owned()),
            roots: vec![key("root-1")],
            publishers: vec![PublisherView {
                publisher_id: "pub-1".to_owned(),
                keys: vec![key("pub-key-1")],
                allowed_kinds: vec!["core".to_owned()],
                allowed_classes: vec!["core".to_owned()],
            }],
            builders: vec![BuilderView {
                builder_id: "bld-1".to_owned(),
                keys: vec![key("bld-key-1")],
                allowed_source_repos: vec!["nv-stx".to_owned()],
            }],
            freshness: Some(FreshnessView {
                sequence: 1,
                issued_at: Rfc3339Millis::parse("2026-11-08T00:00:00.000Z").unwrap(),
                expires_at: Rfc3339Millis::parse("2026-11-09T00:00:00.000Z").unwrap(),
                revoked_digests: Vec::new(),
                revoked_keys: Vec::new(),
                min_security_version: BTreeMap::new(),
            }),
            freshness_max_age_s: Some(86_400),
            anti_rollback: BTreeMap::new(),
            unavailable_reason: None,
            latest_record_seq: None,
        }
    }

    fn keys(v: &serde_json::Value) -> Vec<String> {
        let mut k: Vec<String> = v.as_object().unwrap().keys().cloned().collect();
        k.sort_unstable();
        k
    }

    fn sorted(m: &[&str]) -> Vec<String> {
        let mut k: Vec<String> = m.iter().map(|s| (*s).to_owned()).collect();
        k.sort_unstable();
        k
    }

    /// The member lists are pinned (a rename fails here) and are exactly what a full view emits, at every level; the
    /// optional members appear only when set.
    #[test]
    fn the_trust_view_members_are_pinned_and_exact() {
        assert_eq!(
            MEMBERS,
            [
                "authority_scope",
                "source",
                "revision",
                "policy_class",
                "generation",
                "roots",
                "publishers",
                "builders",
                "freshness",
                "freshness_max_age_s",
                "anti_rollback",
                "unavailable_reason",
                "latest_record_seq"
            ]
        );
        let v = serde_json::to_value(full()).unwrap();
        let required: Vec<&str> = MEMBERS
            .into_iter()
            .filter(|m| !OPTIONAL_MEMBERS.contains(m))
            .collect();
        assert_eq!(keys(&v), sorted(&required));
        assert_eq!(keys(&v["roots"][0]), sorted(&KEY_MEMBERS));
        assert_eq!(keys(&v["publishers"][0]), sorted(&PUBLISHER_MEMBERS));
        assert_eq!(keys(&v["publishers"][0]["keys"][0]), sorted(&KEY_MEMBERS));
        assert_eq!(keys(&v["builders"][0]), sorted(&BUILDER_MEMBERS));
        assert_eq!(keys(&v["builders"][0]["keys"][0]), sorted(&KEY_MEMBERS));
        assert_eq!(keys(&v["freshness"]), sorted(&FRESHNESS_MEMBERS));
        let failed =
            serde_json::to_value(TrustView::latest_record_failed(LATEST_RECORD_UNREADABLE, 3))
                .unwrap();
        assert_eq!(keys(&failed), sorted(&MEMBERS));
    }

    /// A response view tolerates unknown members (XO ruling, 8 November 2026): a body with an extra member at the top
    /// level and inside every part still deserialises, to the same view. A wrong type is still refused.
    #[test]
    fn the_trust_view_tolerates_extra_members_at_every_level() {
        let v = serde_json::to_value(full()).unwrap();
        let mut extra = v.clone();
        for path in [
            "",
            "/roots/0",
            "/publishers/0",
            "/publishers/0/keys/0",
            "/builders/0",
            "/builders/0/keys/0",
            "/freshness",
        ] {
            extra
                .pointer_mut(path)
                .unwrap()
                .as_object_mut()
                .unwrap()
                .insert("future_member".to_owned(), serde_json::json!({"a": [1]}));
        }
        assert_ne!(extra, v);
        assert_eq!(serde_json::from_value::<TrustView>(extra).unwrap(), full());
        let mut wrong = v;
        wrong["roots"] = serde_json::json!("x");
        assert!(serde_json::from_value::<TrustView>(wrong).is_err());
    }

    /// The `none` view's wire form: every policy field null or empty, the reason named; an extra member is tolerated
    /// (a response view).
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
        assert_eq!(
            serde_json::from_value::<TrustView>(extra).unwrap(),
            TrustView::unavailable()
        );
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
