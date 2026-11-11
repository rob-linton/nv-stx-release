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

use std::fmt;
use std::num::NonZeroU64;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::discovery::DevelopmentSummary;
use crate::meta::AuthorityScopeWire;

/// `GET /v1/system/config` (SEAM-17 §3.22).
pub const CONFIG_PATH: &str = "/v1/system/config";

/// `POST /v1/system/config/export` (SEAM-17 §3.22).
pub const CONFIG_EXPORT_PATH: &str = "/v1/system/config/export";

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

/// The generation reported while no desired document has been applied. Until the apply slice persists
/// `NodeDesiredConfig` (journal type 0x8081) nothing can have been applied, so this constant is the only value the
/// route sends; once apply exists, an unreadable journal must answer 503 dependency_unavailable, never this value
/// (SEAM-17 INV-MGT-04).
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

/// `desired` in v1: no desired document has been applied. It has one value, [`NoDesiredDocument::NONE`], which
/// encodes as JSON `null`; decoding accepts `null` only (a missing member, `{}` or any document is refused).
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
    /// The applied desired document: always `null` in v1.
    pub desired: NoDesiredDocument,
    /// The read-only development-mode projection, as `/v1/readiness` carries it.
    pub development: DevelopmentSummary,
    /// The package verification policy in force.
    pub verification_policy: VerificationPolicyView,
    /// The footprint report, exactly as `GET /v1/system/footprint` answers it.
    pub footprint: serde_json::Map<String, serde_json::Value>,
}

/// `POST /v1/system/config/export`, body v1: the redacted desired document (SEAM-17 §3.22). It never carries a secret
/// value (SEAM-17 INV-MGT-13): with the apply slice's typed document, certificates stay references and every secret
/// field is replaced by its reference.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NodeConfigExport {
    /// This node's SEAM-02 ID text.
    pub node_id: String,
    /// `node`: the route has node authority only.
    pub authority_scope: AuthorityScopeWire,
    /// The exported document's generation; [`NO_DESIRED_GENERATION`] while none has been applied.
    pub generation: DesiredGeneration,
    /// The exported document: always `null` in v1, since nothing can have been applied.
    pub document: NoDesiredDocument,
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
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
            desired: NoDesiredDocument::NONE,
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

    /// `desired` decodes from `null` only.
    #[test]
    fn a_non_null_desired_is_refused() {
        for bad in ["{}", "[]", "0", "false", r#""none""#, r#"{"sections":[]}"#] {
            let s = PRODUCTION.replacen(r#""desired":null"#, &format!(r#""desired":{bad}"#), 1);
            assert_ne!(s, PRODUCTION);
            assert!(decode(&s).is_err(), "{bad}");
        }
        assert_eq!(
            serde_json::to_string(&NoDesiredDocument::NONE).unwrap(),
            "null"
        );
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
            document: NoDesiredDocument::NONE,
        };
        assert_eq!(serde_json::to_string(&e).unwrap(), EXPORT);
        assert_eq!(serde_json::from_str::<NodeConfigExport>(EXPORT).unwrap(), e);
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
