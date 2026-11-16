//! The node's configuration state (SEAM-17 §3.22, first slice S5c): `GET /v1/system/config`, view `NodeConfigView` v1.
//!
//! What a node administrator sees as this node's configuration before any desired document has been applied:
//! - `node_id` and `authority_scope` (`node`);
//! - `generation`, the `ConfigGeneration` of the applied desired document as a canonical decimal string, `"0"` while
//!   none has been applied ([`NO_DESIRED_GENERATION`]);
//! - `desired`, always present and always JSON `null` in v1 ([`NoDesiredDocument`]): no document has been applied, so
//!   `null` is the honest value, never `{}`; the typed document arrives with the apply slice;
//! - `development`, the same projection `/v1/readiness` carries;
//! - `verification_policy`, the policy the package verifier runs under (SEAM-17 §3.11): `production_signed`, or
//!   `development_unsigned_allowed` with its development epoch;
//! - `footprint`, exactly the body `GET /v1/system/footprint` answers (SEAM-17 §3.11.1).
//!
//! §3.22's `sections[]` and `provider_view[]` are not sent in v1. Decoding is strict: unknown members, a non-null
//! `desired`, a non-canonical `generation` and a `development_epoch` outside `development_unsigned_allowed` are
//! refused by deserialization itself.
//!
//! `POST /v1/system/config/export` (§3.22 "Redacted document (secret references only)") answers [`NodeConfigExport`]
//! v1: `node_id`, `authority_scope`, `generation` and `document`, which is JSON `null` while no desired document has
//! been applied (nothing can be applied before the apply slice). An export never carries a secret value: once the
//! apply slice adds the typed document, certificates stay references and every secret field is replaced by its
//! reference (SEAM-17 INV-MGT-13). It takes no body and has no side effect.
//!
//! S1.6 part 3 adds `POST /v1/system/config/apply` ([`APPLY_PATH`], `system.config.apply`): the node administrator's
//! [`DesiredDocumentView`] (SEAM-17 §3.22 interim: the `services` section only, every other §3.22 section refused as
//! planned), under `If-Match` on the current generation (`"<generation>"`, `"0"` before the first apply) and an
//! `Idempotency-Key`, persisted as the `0x8081` `NodeDesiredConfig` record; it answers [`ConfigApplied`]. From then on
//! `GET /v1/system/config` reports the applied generation and `desired` is the applied document, and the export's
//! `document` is the same document (it holds no secret: apply refuses one). An unreadable journal is 503, never `"0"`.
//!
//! S1.6 task 5 adds `POST /v1/system/config/validate` ([`VALIDATE_PATH`], `system.config.validate`): the same candidate
//! bytes apply takes, checked by apply's own document check, with no side effect (no `If-Match`, no `Idempotency-Key`,
//! no journal record, no audit). A valid candidate answers [`ConfigValidation`]: the current generation and the
//! candidate's redacted diff against the applied document, field paths and change kinds only, never a value; an
//! invalid one is the problem apply answers for it.

use std::fmt;
use std::num::NonZeroU64;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::discovery::DevelopmentSummary;
use crate::meta::AuthorityScopeWire;

/// `GET /v1/system/config` (SEAM-17 §3.22).
pub const CONFIG_PATH: &str = "/v1/system/config";

/// `POST /v1/system/config/export` (SEAM-17 §3.22).
pub const CONFIG_EXPORT_PATH: &str = "/v1/system/config/export";

/// `POST /v1/system/config/apply` (SEAM-17 §3.22).
pub const APPLY_PATH: &str = "/v1/system/config/apply";
/// The apply's operation name (SEAM-17 §3.2).
pub const APPLY_OPERATION: &str = "system.config.apply";
/// The apply's body bound: the registry row's `max_bytes`, equal to the `0x8081` record's document ceiling
/// (`nv_stx_config::desired_config::MAX_DOCUMENT`), so an accepted document always fits one journal frame.
pub const MAX_APPLY_BYTES: usize = 61_440;

/// One `services` entry of the desired document (SEAM-17 §3.22 interim): a role the helper launches and its values.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServiceDesiredView {
    /// The role: `kms`, `storage` or `lb`.
    pub service: String,
    /// The role's desired values (the role's own schema checks them at its start).
    pub values: serde_json::Map<String, serde_json::Value>,
}

/// The node's desired document (SEAM-17 §3.22 interim, apply slice 1): the `services` section only.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DesiredDocumentView {
    /// The `services` entries, in document order.
    pub services: Vec<ServiceDesiredView>,
}

/// `desired` and `document`: JSON `null` while no document has been applied, else the applied document. The member is
/// always present: a missing one is refused (never read as `null`).
fn present_or_null<'de, D: Deserializer<'de>>(
    d: D,
) -> Result<Option<DesiredDocumentView>, D::Error> {
    Option::<DesiredDocumentView>::deserialize(d)
}

/// `POST /v1/system/config/apply`'s answer: the generation now in force and the roles the document names.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConfigApplied {
    /// The applied document's generation (from 1).
    pub generation: DesiredGeneration,
    /// The roles the document has a `services` entry for, in document order.
    pub services: Vec<String>,
}

/// `POST /v1/system/config/validate` (SEAM-17 §3.22).
pub const VALIDATE_PATH: &str = "/v1/system/config/validate";
/// The validate's operation name (SEAM-17 §3.2).
pub const VALIDATE_OPERATION: &str = "system.config.validate";
/// The most `changes` a validation answer lists; a longer diff sets `truncated`.
pub const MAX_CHANGES: usize = 256;

/// What a candidate does to one field of the applied desired document.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChangeKind {
    /// The candidate has the field and the applied document does not (every field before the first apply).
    Added,
    /// The applied document has the field and the candidate does not.
    Removed,
    /// Both have the field, with different values.
    Changed,
}

/// One entry of a validation's redacted diff: a field's dotted path and what changes there, never a value (SEAM-17
/// INV-MGT-13).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConfigChange {
    /// `services.<role>.values[.<key>...]`.
    pub path: String,
    /// What the candidate does there.
    pub change: ChangeKind,
}

/// `POST /v1/system/config/validate`'s answer for a valid candidate (S1.6 task 5): the current generation and the
/// redacted diff of the candidate against the applied document, sorted by path. A refused candidate is the problem
/// `config apply` answers for the same document, never this body.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConfigValidation {
    /// Always `true`: an invalid candidate is answered by a problem.
    #[serde(deserialize_with = "only_true")]
    pub valid: bool,
    /// The applied document's generation, [`NO_DESIRED_GENERATION`] before the first apply.
    pub generation: DesiredGeneration,
    /// At most [`MAX_CHANGES`] field changes, sorted by path.
    pub changes: Vec<ConfigChange>,
    /// The diff had more than [`MAX_CHANGES`] entries; `changes` holds the first of them.
    pub truncated: bool,
}

/// `valid` decodes from `true` only.
fn only_true<'de, D: Deserializer<'de>>(d: D) -> Result<bool, D::Error> {
    if bool::deserialize(d)? {
        Ok(true)
    } else {
        Err(serde::de::Error::custom(
            "valid is true: a refusal is a problem",
        ))
    }
}

/// The request `nv-stxctl config export` sends: `POST` [`CONFIG_EXPORT_PATH`] with an empty body.
///
/// # Errors
/// [`crate::health::RequestError`] for a token or host that could inject a header.
pub fn export_request(
    host_header: &str,
    bearer: Option<&str>,
    user_agent: &str,
) -> Result<String, crate::health::RequestError> {
    crate::health::request_head(
        "POST",
        CONFIG_EXPORT_PATH,
        host_header,
        bearer,
        user_agent,
        &[("Content-Length", "0")],
    )
}

/// The generation reported while no desired document has been applied (no `NodeDesiredConfig` 0x8081 record); an
/// unreadable journal answers 503 dependency_unavailable, never this value (SEAM-17 INV-MGT-04).
pub const NO_DESIRED_GENERATION: DesiredGeneration = DesiredGeneration(0);

/// A refused wire value of this module.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConfigWireError {
    /// Not a canonical decimal string (no sign, no leading zero, within `u64`).
    Decimal,
    /// A development epoch of `0`.
    ZeroEpoch,
}

impl fmt::Display for ConfigWireError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Decimal => "not a canonical decimal string",
            Self::ZeroEpoch => "a development epoch starts at 1",
        })
    }
}

impl std::error::Error for ConfigWireError {}

/// A canonical decimal: `0`, or digits with no leading zero, within `u64`.
fn canonical_decimal(s: &str) -> Result<u64, ConfigWireError> {
    let ok =
        !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()) && (s == "0" || !s.starts_with('0'));
    if ok {
        s.parse::<u64>().map_err(|_| ConfigWireError::Decimal)
    } else {
        Err(ConfigWireError::Decimal)
    }
}

/// The `ConfigGeneration` of the applied desired document; `0` while none has been applied. On the wire a canonical
/// decimal string (`"05"`, `"-1"` and a JSON number are refused).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct DesiredGeneration(u64);

impl DesiredGeneration {
    /// The generation `g`; `0` is "no desired document applied yet".
    pub const fn new(g: u64) -> Self {
        Self(g)
    }

    /// The numeric value.
    pub const fn get(self) -> u64 {
        self.0
    }
}

impl TryFrom<String> for DesiredGeneration {
    type Error = ConfigWireError;
    fn try_from(s: String) -> Result<Self, ConfigWireError> {
        canonical_decimal(&s).map(Self)
    }
}

impl From<DesiredGeneration> for String {
    fn from(g: DesiredGeneration) -> String {
        g.0.to_string()
    }
}

/// A development epoch on the wire: a canonical decimal string, at least 1.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct EpochText(NonZeroU64);

impl EpochText {
    /// Wraps an epoch.
    pub const fn new(epoch: NonZeroU64) -> Self {
        Self(epoch)
    }

    /// The numeric value.
    pub const fn get(self) -> u64 {
        self.0.get()
    }
}

impl TryFrom<String> for EpochText {
    type Error = ConfigWireError;
    fn try_from(s: String) -> Result<Self, ConfigWireError> {
        NonZeroU64::new(canonical_decimal(&s)?)
            .map(Self)
            .ok_or(ConfigWireError::ZeroEpoch)
    }
}

impl From<EpochText> for String {
    fn from(e: EpochText) -> String {
        e.0.to_string()
    }
}

/// The `null` of a desired document that has not been applied. It has one value, [`NoDesiredDocument::NONE`], which
/// encodes as JSON `null`; decoding accepts `null` only (a missing member, `{}` or any document is refused). Since
/// apply, the views carry `Option<DesiredDocumentView>` instead.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NoDesiredDocument(());

impl NoDesiredDocument {
    /// The only v1 value.
    pub const NONE: Self = Self(());
}

impl Serialize for NoDesiredDocument {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_unit()
    }
}

impl<'de> Deserialize<'de> for NoDesiredDocument {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        <()>::deserialize(deserializer).map(|()| Self::NONE)
    }
}

/// `verification_policy` (SEAM-17 §3.11): the policy the package verifier admits artifacts under.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case", deny_unknown_fields)]
pub enum VerificationPolicyView {
    /// Only signed, verified artifacts are admitted: `{"mode":"production_signed"}`.
    ProductionSigned {},
    /// Development mode admits unsigned artifacts for this epoch only:
    /// `{"mode":"development_unsigned_allowed","development_epoch":"<decimal>"}`.
    DevelopmentUnsignedAllowed {
        /// The development epoch the admission is bound to.
        development_epoch: EpochText,
    },
}

/// `GET /v1/system/config`, view v1 (S5c).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NodeConfigView {
    /// This node's SEAM-02 ID text.
    pub node_id: String,
    /// `node`: the route has node authority only.
    pub authority_scope: AuthorityScopeWire,
    /// The applied desired document's generation; [`NO_DESIRED_GENERATION`] while none has been applied.
    pub generation: DesiredGeneration,
    /// The applied desired document; `null` while none has been applied. Always present.
    #[serde(deserialize_with = "present_or_null")]
    pub desired: Option<DesiredDocumentView>,
    /// The read-only development-mode projection, as `/v1/readiness` carries it.
    pub development: DevelopmentSummary,
    /// The package verification policy in force.
    pub verification_policy: VerificationPolicyView,
    /// The footprint report, exactly as `GET /v1/system/footprint` answers it.
    pub footprint: serde_json::Map<String, serde_json::Value>,
}

/// `POST /v1/system/config/export`, body v1: the redacted desired document (SEAM-17 §3.22). It never carries a secret
/// value (SEAM-17 INV-MGT-13): the interim document's `services` values never hold one (apply refuses a secret-looking
/// key or value); a later section's certificates stay references and every secret field is replaced by its reference.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NodeConfigExport {
    /// This node's SEAM-02 ID text.
    pub node_id: String,
    /// `node`: the route has node authority only.
    pub authority_scope: AuthorityScopeWire,
    /// The exported document's generation; [`NO_DESIRED_GENERATION`] while none has been applied.
    pub generation: DesiredGeneration,
    /// The exported document; `null` while none has been applied. Always present.
    #[serde(deserialize_with = "present_or_null")]
    pub document: Option<DesiredDocumentView>,
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]
mod tests {
    use super::*;

    const PRODUCTION: &str = r#"{"node_id":"nd_0000000000000000000000000r","authority_scope":"node","generation":"0","desired":null,"development":{"mode":"production","development_epoch":"1"},"verification_policy":{"mode":"production_signed"},"footprint":{"schema":"footprint-report.v1"}}"#;

    fn view(policy: VerificationPolicyView) -> NodeConfigView {
        let mut footprint = serde_json::Map::new();
        footprint.insert(
            "schema".to_owned(),
            serde_json::Value::String("footprint-report.v1".to_owned()),
        );
        NodeConfigView {
            node_id: "nd_0000000000000000000000000r".to_owned(),
            authority_scope: AuthorityScopeWire::Node,
            generation: NO_DESIRED_GENERATION,
            desired: None,
            development: DevelopmentSummary {
                mode: "production".to_owned(),
                development_epoch: "1".to_owned(),
            },
            verification_policy: policy,
            footprint,
        }
    }

    fn decode(s: &str) -> Result<NodeConfigView, serde_json::Error> {
        serde_json::from_str(s)
    }

    /// The wire form round-trips byte for byte; `desired` is present and `null`, `generation` is `"0"`.
    #[test]
    fn the_config_view_round_trips_in_its_wire_form() {
        let v = view(VerificationPolicyView::ProductionSigned {});
        assert_eq!(serde_json::to_string(&v).unwrap(), PRODUCTION);
        assert_eq!(decode(PRODUCTION).unwrap(), v);
        assert_eq!(NO_DESIRED_GENERATION.get(), 0);
    }

    /// Unknown members are refused at the top level and inside `verification_policy`; a missing `desired` is refused.
    #[test]
    fn the_config_view_refuses_unknown_and_missing_members() {
        let extra = PRODUCTION.replacen(r#""generation""#, r#""x":1,"generation""#, 1);
        assert_ne!(extra, PRODUCTION);
        assert!(decode(&extra).is_err());
        let sections = PRODUCTION.replacen(r#""generation""#, r#""sections":[],"generation""#, 1);
        assert!(decode(&sections).is_err());
        let inner = PRODUCTION.replacen(
            r#"{"mode":"production_signed"}"#,
            r#"{"mode":"production_signed","x":1}"#,
            1,
        );
        assert_ne!(inner, PRODUCTION);
        assert!(decode(&inner).is_err());
        let missing = PRODUCTION.replacen(r#""desired":null,"#, "", 1);
        assert_ne!(missing, PRODUCTION);
        assert!(decode(&missing).is_err(), "desired is always present");
    }

    /// `desired` decodes from `null` or a strict interim document only (S1.6 part 3): an applied document round-trips;
    /// `{}`, a non-object, an unknown member at either level and a planned section are refused.
    #[test]
    fn desired_is_null_or_a_strict_document() {
        for bad in [
            "{}",
            "[]",
            "0",
            "false",
            r#""none""#,
            r#"{"sections":[]}"#,
            r#"{"services":[],"network":{}}"#,
            r#"{"services":[{"service":"kms"}]}"#,
            r#"{"services":[{"service":"kms","values":{},"x":1}]}"#,
            r#"{"services":[{"service":"kms","values":[]}]}"#,
        ] {
            let s = PRODUCTION.replacen(r#""desired":null"#, &format!(r#""desired":{bad}"#), 1);
            assert_ne!(s, PRODUCTION);
            assert!(decode(&s).is_err(), "{bad}");
        }
        assert_eq!(
            serde_json::to_string(&NoDesiredDocument::NONE).unwrap(),
            "null"
        );
        let doc =
            r#"{"services":[{"service":"kms","values":{"client_uids":[7],"state_dir":"/s"}}]}"#;
        let applied = PRODUCTION
            .replacen(r#""generation":"0""#, r#""generation":"2""#, 1)
            .replacen(r#""desired":null"#, &format!(r#""desired":{doc}"#), 1);
        let v = decode(&applied).unwrap();
        assert_eq!(v.generation.get(), 2);
        let d = v.desired.as_ref().unwrap();
        assert_eq!(d.services[0].service, "kms");
        assert_eq!(serde_json::to_string(&v).unwrap(), applied);
    }

    /// S1.6 part 3: the apply path resolves to its registry row (a node.admin, If-Match-guarded, idempotent, audited
    /// POST bounded by the record's ceiling, not channel-delegable), and its answer's wire form is pinned and strict.
    #[test]
    fn the_apply_route_and_answer_are_pinned() {
        use crate::route::{ActionName, ActionSelector, BodyKind, IdempotencyRule, RevisionRule};
        assert_eq!(APPLY_PATH, "/v1/system/config/apply");
        assert_eq!(APPLY_OPERATION, "system.config.apply");
        assert_eq!(MAX_APPLY_BYTES, 61_440);
        let (row, params) = crate::route::resolve("POST", APPLY_PATH).unwrap();
        assert!(params.is_empty());
        assert_eq!(row.operation.0, APPLY_OPERATION);
        assert_eq!(
            row.action,
            ActionSelector::Fixed(ActionName("mgmt:system.config.apply"))
        );
        assert_eq!(row.roles, ["node.admin"].as_slice());
        assert!(row.authorities.node && !row.authorities.cluster);
        assert_eq!(
            row.body,
            BodyKind::Json {
                max_bytes: u32::try_from(MAX_APPLY_BYTES).unwrap()
            }
        );
        assert_eq!(row.idempotency, IdempotencyRule::Required);
        assert_eq!(row.revision, RevisionRule::IfMatchRequired);
        assert_eq!(row.audit_code, Some(97));
        assert!(!row.channel_delegable);
        for m in ["GET", "PUT", "DELETE", "PATCH"] {
            assert!(crate::route::resolve(m, APPLY_PATH).is_none(), "{m}");
        }
        let a = ConfigApplied {
            generation: DesiredGeneration::new(1),
            services: vec!["kms".to_owned()],
        };
        let text = r#"{"generation":"1","services":["kms"]}"#;
        assert_eq!(serde_json::to_string(&a).unwrap(), text);
        assert_eq!(serde_json::from_str::<ConfigApplied>(text).unwrap(), a);
        assert!(
            serde_json::from_str::<ConfigApplied>(r#"{"generation":"1","services":[],"x":1}"#)
                .is_err()
        );
        assert!(
            serde_json::from_str::<ConfigApplied>(r#"{"generation":1,"services":[]}"#).is_err()
        );
    }

    /// S1.6 task 5: the validate path resolves to its registry row (a node.admin POST of the apply's document within
    /// the apply's bound, with no Idempotency-Key, no If-Match and no audit, not channel-delegable), and its answer's
    /// wire form is pinned and strict: `valid` is `true` only, a change kind is one of three words, no unknown member.
    #[test]
    fn the_validate_route_and_answer_are_pinned() {
        use crate::route::{ActionName, ActionSelector, BodyKind, IdempotencyRule, RevisionRule};
        assert_eq!(VALIDATE_PATH, "/v1/system/config/validate");
        assert_eq!(VALIDATE_OPERATION, "system.config.validate");
        let (row, params) = crate::route::resolve("POST", VALIDATE_PATH).unwrap();
        assert!(params.is_empty());
        assert_eq!(row.operation.0, VALIDATE_OPERATION);
        assert_eq!(
            row.action,
            ActionSelector::Fixed(ActionName("mgmt:system.config.validate"))
        );
        assert_eq!(row.roles, ["node.admin"].as_slice());
        assert!(row.authorities.node && !row.authorities.cluster);
        assert_eq!(
            row.body,
            BodyKind::Json {
                max_bytes: u32::try_from(MAX_APPLY_BYTES).unwrap()
            }
        );
        assert_eq!(row.idempotency, IdempotencyRule::NotApplicable);
        assert_eq!(row.revision, RevisionRule::None);
        assert_eq!(row.audit_code, None);
        assert!(!row.channel_delegable);
        for m in ["GET", "PUT", "DELETE", "PATCH"] {
            assert!(crate::route::resolve(m, VALIDATE_PATH).is_none(), "{m}");
        }
        let v = ConfigValidation {
            valid: true,
            generation: DesiredGeneration::new(3),
            changes: vec![
                ConfigChange {
                    path: "services.kms.values.a".to_owned(),
                    change: ChangeKind::Added,
                },
                ConfigChange {
                    path: "services.kms.values.b".to_owned(),
                    change: ChangeKind::Removed,
                },
                ConfigChange {
                    path: "services.lb.values.c".to_owned(),
                    change: ChangeKind::Changed,
                },
            ],
            truncated: false,
        };
        let text = r#"{"valid":true,"generation":"3","changes":[{"path":"services.kms.values.a","change":"added"},{"path":"services.kms.values.b","change":"removed"},{"path":"services.lb.values.c","change":"changed"}],"truncated":false}"#;
        assert_eq!(serde_json::to_string(&v).unwrap(), text);
        assert_eq!(serde_json::from_str::<ConfigValidation>(text).unwrap(), v);
        for bad in [
            r#"{"valid":false,"generation":"3","changes":[],"truncated":false}"#,
            r#"{"valid":true,"generation":3,"changes":[],"truncated":false}"#,
            r#"{"valid":true,"generation":"3","changes":[]}"#,
            r#"{"valid":true,"generation":"3","changes":[],"truncated":false,"x":1}"#,
            r#"{"valid":true,"generation":"3","changes":[{"path":"p","change":"moved"}],"truncated":false}"#,
            r#"{"valid":true,"generation":"3","changes":[{"path":"p","change":"added","value":1}],"truncated":false}"#,
        ] {
            assert!(
                serde_json::from_str::<ConfigValidation>(bad).is_err(),
                "{bad}"
            );
        }
    }

    /// `generation` is a canonical decimal string: `"0"` and `"12"` pass; `"05"`, `"-1"`, `""`, `"+1"`, `"1.0"`, a
    /// value above `u64` and a JSON number are refused.
    #[test]
    fn the_generation_is_a_canonical_decimal_string() {
        for (text, want) in [("0", 0), ("12", 12), ("18446744073709551615", u64::MAX)] {
            let s = PRODUCTION.replacen(
                r#""generation":"0""#,
                &format!(r#""generation":"{text}""#),
                1,
            );
            assert_eq!(decode(&s).unwrap().generation.get(), want, "{text}");
        }
        for bad in [
            r#""05""#,
            r#""-1""#,
            r#""""#,
            r#""+1""#,
            r#""1.0""#,
            r#""18446744073709551616""#,
            "0",
            "5",
            "null",
        ] {
            let s =
                PRODUCTION.replacen(r#""generation":"0""#, &format!(r#""generation":{bad}"#), 1);
            assert_ne!(s, PRODUCTION);
            assert!(decode(&s).is_err(), "{bad}");
        }
    }

    /// Both `verification_policy` forms round-trip; `development_epoch` belongs to `development_unsigned_allowed`
    /// only, is required there and is a canonical decimal of at least 1.
    #[test]
    fn the_verification_policy_forms() {
        let dev = VerificationPolicyView::DevelopmentUnsignedAllowed {
            development_epoch: EpochText::new(NonZeroU64::new(3).unwrap()),
        };
        let wire = r#"{"mode":"development_unsigned_allowed","development_epoch":"3"}"#;
        assert_eq!(serde_json::to_string(&dev).unwrap(), wire);
        assert_eq!(
            serde_json::from_str::<VerificationPolicyView>(wire).unwrap(),
            dev
        );
        let prod = VerificationPolicyView::ProductionSigned {};
        assert_eq!(
            serde_json::to_string(&prod).unwrap(),
            r#"{"mode":"production_signed"}"#
        );
        let full = view(dev);
        assert_eq!(
            decode(&serde_json::to_string(&full).unwrap()).unwrap(),
            full
        );

        let refused = |s: &str| serde_json::from_str::<VerificationPolicyView>(s).is_err();
        // the epoch only with development_unsigned_allowed
        assert!(refused(
            r#"{"mode":"production_signed","development_epoch":"3"}"#
        ));
        assert!(refused(r#"{"mode":"development_unsigned_allowed"}"#));
        for bad in [r#""0""#, r#""03""#, r#""-3""#, "3"] {
            assert!(
                refused(&format!(
                    r#"{{"mode":"development_unsigned_allowed","development_epoch":{bad}}}"#
                )),
                "{bad}"
            );
        }
        assert!(refused(r#"{"mode":"development"}"#));
        assert!(refused(r#"{}"#));
        assert!(refused(r#""production_signed""#));
    }

    const EXPORT: &str = r#"{"node_id":"nd_0000000000000000000000000r","authority_scope":"node","generation":"0","document":null}"#;

    /// The export body v1 round-trips byte for byte with `document` present and `null`; an unknown member, a missing
    /// or non-null `document` and a non-canonical `generation` are refused.
    #[test]
    fn the_config_export_round_trips_and_decodes_strictly() {
        let e = NodeConfigExport {
            node_id: "nd_0000000000000000000000000r".to_owned(),
            authority_scope: AuthorityScopeWire::Node,
            generation: NO_DESIRED_GENERATION,
            document: None,
        };
        assert_eq!(serde_json::to_string(&e).unwrap(), EXPORT);
        assert_eq!(serde_json::from_str::<NodeConfigExport>(EXPORT).unwrap(), e);
        // S1.6 part 3: an applied document is exported as it was applied
        let applied = EXPORT.replacen(
            r#""document":null"#,
            r#""document":{"services":[{"service":"lb","values":{}}]}"#,
            1,
        );
        assert_eq!(
            serde_json::from_str::<NodeConfigExport>(&applied)
                .unwrap()
                .document
                .unwrap()
                .services[0]
                .service,
            "lb"
        );
        for bad in [
            EXPORT.replacen(r#""generation""#, r#""x":1,"generation""#, 1),
            EXPORT.replacen(r#""generation""#, r#""secrets":[],"generation""#, 1),
            EXPORT.replacen(r#","document":null"#, "", 1),
            EXPORT.replacen(r#""document":null"#, r#""document":{}"#, 1),
            EXPORT.replacen(r#""document":null"#, r#""document":{"sections":[]}"#, 1),
            EXPORT.replacen(r#""generation":"0""#, r#""generation":"00""#, 1),
            EXPORT.replacen(r#""generation":"0""#, r#""generation":0"#, 1),
            EXPORT.replacen(r#""node""#, r#""cluster_admin""#, 1),
        ] {
            assert_ne!(bad, EXPORT);
            assert!(
                serde_json::from_str::<NodeConfigExport>(&bad).is_err(),
                "{bad}"
            );
        }
    }

    /// `nv-stxctl config export`'s request: `POST` the export path with an empty body and the session token; a token
    /// that could end the header is refused.
    #[test]
    fn the_config_export_request() {
        let r = export_request("node:7443", Some("nvx1a_abc"), "t/1").unwrap();
        assert!(r.starts_with("POST /v1/system/config/export HTTP/1.1\r\n"));
        assert!(r.contains("\r\nAuthorization: Bearer nvx1a_abc\r\n"));
        assert!(r.contains("\r\nContent-Length: 0\r\n"));
        assert!(r.ends_with("\r\n\r\n"));
        assert_eq!(
            export_request("node", Some("a\r\nX: y"), "t"),
            Err(crate::health::RequestError::Token)
        );
    }
}
