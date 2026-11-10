//! The node's observability configuration (SEAM-17 §3.12 Observability row, the `S/observability/config` subresource;
//! SEAM-18 §3.29, §3.32): `POST /v1/system/observability/config/validate`, `system.observability.config.validate`
//! (WP-D3-22 task 3).
//!
//! The request body is a candidate `nv-stx.telemetry-sinks.v1` document, checked by the SEAM-18 owner crate's
//! `nv_stx_telemetry::export::sink::SinkSet::configure` for the system scope. The route has no side effects: nothing
//! is stored, built, connected or audited. A valid document answers [`SinksValidationView`]: each sink's name, kind and
//! planes, never its endpoint (class S3, SEAM-18 §3.2). The view is a response and tolerates unknown members when
//! read, so a newer agent's additions never break an older `nv-stxctl`.

use serde::{Deserialize, Serialize};

/// `POST /v1/system/observability/config/validate`.
pub const VALIDATE_PATH: &str = "/v1/system/observability/config/validate";
/// The operation name (SEAM-17 §3.2).
pub const OPERATION: &str = "system.observability.config.validate";
/// The route's body bound: the registry row's `max_bytes` (16 sinks of at most 2048-byte endpoints fit).
pub const MAX_BODY_BYTES: usize = 65_536;
/// The document's `schema` (SEAM-18 owner ruling S4; the owner crate's `export::sink::SCHEMA`).
pub const SINKS_SCHEMA: &str = "nv-stx.telemetry-sinks.v1";

/// Whether an audit sink's independent copy is available (SEAM-18 §3.7). A validated document never makes it
/// available (ruling S8: acceptance is not qualification evidence).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditCopy {
    /// No qualified independent copy exists yet.
    Unavailable,
}

/// One sink of a valid document.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SinkValidationView {
    /// The sink's name.
    pub name: String,
    /// The kind (`otlp`, `vendor_export`, `nvstx_cluster`, `worm_s3` or `siem`).
    pub kind: String,
    /// The planes, in canonical order (`logs`, `metrics`, `traces`, `audit`).
    pub planes: Vec<String>,
    /// [`AuditCopy::Unavailable`] for a sink carrying audit; `null` for any other.
    pub audit_copy: Option<AuditCopy>,
}

/// The answer to a valid document.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SinksValidationView {
    /// Always [`SINKS_SCHEMA`].
    pub schema: String,
    /// The sinks, in document order.
    pub sinks: Vec<SinkValidationView>,
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The path resolves to its registry row, with the bound and the documented names.
    #[test]
    fn the_validate_path_resolves_to_its_registry_row() {
        let (row, params) = crate::route::resolve("POST", VALIDATE_PATH).unwrap();
        assert!(params.is_empty());
        assert_eq!(row.operation.0, OPERATION);
        assert_eq!(
            row.action,
            crate::route::ActionSelector::Fixed(crate::route::ActionName(
                "mgmt:system.observability.config.validate"
            ))
        );
        assert_eq!(
            row.body,
            crate::route::BodyKind::Json {
                max_bytes: u32::try_from(MAX_BODY_BYTES).unwrap()
            }
        );
        assert_eq!(
            row.idempotency,
            crate::route::IdempotencyRule::NotApplicable
        );
        assert!(!row.channel_delegable);
        assert_eq!(row.audit_code, None);
        assert!(crate::route::resolve("GET", VALIDATE_PATH).is_none());
    }

    /// The words, written out.
    #[test]
    fn the_observability_words_are_pinned() {
        assert_eq!(VALIDATE_PATH, "/v1/system/observability/config/validate");
        assert_eq!(OPERATION, "system.observability.config.validate");
        assert_eq!(SINKS_SCHEMA, "nv-stx.telemetry-sinks.v1");
        let v = SinksValidationView {
            schema: SINKS_SCHEMA.to_owned(),
            sinks: vec![
                SinkValidationView {
                    name: "worm".to_owned(),
                    kind: "worm_s3".to_owned(),
                    planes: vec!["audit".to_owned()],
                    audit_copy: Some(AuditCopy::Unavailable),
                },
                SinkValidationView {
                    name: "otel".to_owned(),
                    kind: "otlp".to_owned(),
                    planes: vec!["metrics".to_owned()],
                    audit_copy: None,
                },
            ],
        };
        assert_eq!(
            serde_json::to_string(&v).unwrap(),
            r#"{"schema":"nv-stx.telemetry-sinks.v1","sinks":[{"name":"worm","kind":"worm_s3","planes":["audit"],"audit_copy":"unavailable"},{"name":"otel","kind":"otlp","planes":["metrics"],"audit_copy":null}]}"#
        );
    }
}
