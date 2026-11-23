//! The node's observability configuration (SEAM-17 §3.12 Observability row, the `S/observability/config` subresource;
//! SEAM-18 §3.29, §3.32): `POST /v1/system/observability/config/validate`, `system.observability.config.validate`
//! (WP-D3-22 task 3).
//!
//! The request body is a candidate `nv-stx.telemetry-sinks.v1` document, checked by the SEAM-18 owner crate's
//! `nv_stx_telemetry::export::sink::SinkSet::configure` for the system scope. The route has no side effects: nothing
//! is stored, built, connected or audited. A valid document answers [`SinksValidationView`]: each sink's name, kind and
//! planes, never its endpoint (class S3, SEAM-18 §3.2). The view is a response and tolerates unknown members when
//! read, so a newer agent's additions never break an older `nv-stxctl`.
//!
//! S4.22 S1 stores the document: `PUT /v1/system/observability/config` (`system.observability.config.update`) takes
//! the same document, checked by the same `SinkSet::configure`, and journals it as the node's one `0x80B0`
//! `ObservabilityConfig` record with its `tel.observability.config_changed` audit record in one batch, under a decimal
//! `generation` that starts at 1 (the entity tag is `"<generation>"`; `If-Match` is required once a configuration
//! exists). `GET /v1/system/observability/config` (`system.observability.config.get`) answers
//! [`ObservabilityConfigView`]; with no configuration yet it is generation `"0"` and no sinks, never a 404. Sinks are
//! keyed by name: no `ExportSinkId` exists before S2b.
//!
//! S4.22 S2a adds the additive member `provider` ([`ProviderView`]): the export provider process this node hosts,
//! instance [`PROVIDER_INSTANCE`], in the state its services-list entry `nv-stx-provider@cp-006` reports
//! (`crate::node::CP006_PROVIDER_SERVICE`): `not_installed`, `unavailable` or `running`.
//!
//! S4.22 S2b-2 adds the optional sink member `export` ([`SinkExportView`]) to `GET`'s answer: the provider's last
//! report for that sink at the stored generation (`exported_batches`, `failed_batches`, `last_success`). `PUT`'s
//! answer never carries it, so an export outcome never changes a mutation's answer (SEAM-18 INV-TEL-36). S4.22 S3 adds
//! the outage and backlog members `state`, `backlog_bytes`, `dropped` (per plane) and `next_retry`.
//!
//! S4.22 S6 lists the built-in alerts: `GET /v1/system/observability/alerts` (`system.observability.alerts.list`)
//! answers [`AlertsView`]. `AuditReserveLow` is evaluated from the host journal's audit-share tier; `AuditExportLag`
//! and `TelemetryCoverageIncomplete` are `not_evaluated`, never `ok`. No rule configuration and no delivery (ruling Q7).
//! q134 adds `CoreUpgradeArtifactMissing`, evaluated from the host journal's core-upgrade records.

use serde::{Deserialize, Serialize};

/// `POST /v1/system/observability/config/validate`.
pub const VALIDATE_PATH: &str = "/v1/system/observability/config/validate";
/// The operation name (SEAM-17 §3.2).
pub const OPERATION: &str = "system.observability.config.validate";
/// The route's body bound: the registry row's `max_bytes` (16 sinks of at most 2048-byte endpoints fit).
pub const MAX_BODY_BYTES: usize = 65_536;
/// The document's `schema` (SEAM-18 owner ruling S4; the owner crate's `export::sink::SCHEMA`).
pub const SINKS_SCHEMA: &str = "nv-stx.telemetry-sinks.v1";
/// `GET` and `PUT /v1/system/observability/config` (S4.22 S1).
pub const CONFIG_PATH: &str = "/v1/system/observability/config";
/// The read's operation name.
pub const GET_OPERATION: &str = "system.observability.config.get";
/// The replace's operation name.
pub const UPDATE_OPERATION: &str = "system.observability.config.update";
/// The replace's body bound: the registry row's `max_bytes`, equal to the `0x80B0` record's document ceiling
/// (`nv_stx_config::observability_record::MAX_DOCUMENT`), so a stored document always fits one journal frame.
pub const MAX_CONFIG_BYTES: usize = 61_440;
/// A sink member the v1 document reserves for a secret reference (SEAM-18 §3.29: secrets are references only). It is
/// refused as `ERR_FEATURE_PLANNED` at validate and apply (owner ruling Q5), and nothing is stored.
pub const CREDENTIAL_REF: &str = "credential_ref";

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

/// One sink of the stored configuration (S4.22 S1). Never its endpoint: class S3 (SEAM-18 §3.2), as the validate
/// route omits it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SinkConfigView {
    /// The sink's name, its key until S2b's `ExportSinkId`.
    pub name: String,
    /// The kind (`otlp`, `vendor_export`, `nvstx_cluster`, `worm_s3` or `siem`).
    pub kind: String,
    /// The planes, in canonical order (`logs`, `metrics`, `traces`, `audit`).
    pub planes: Vec<String>,
    /// `durable` or `none`.
    pub audit_ack: String,
    /// [`AuditCopy::Unavailable`] for a sink carrying audit; `null` for any other.
    pub audit_copy: Option<AuditCopy>,
    /// What the export provider last reported for this sink at the stored generation (S4.22 S2b-2): absent while it
    /// reported nothing for it (no `otlp` metrics sink, no provider session, or the generation not applied yet). A
    /// report is display data only: it never changes the configuration or its revision.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub export: Option<SinkExportView>,
    /// S4.22 S4, `GET` only, on an R2 audit sink: its R2 cursor for the host journal's audit stream (J1), the last
    /// batch the sink acknowledged durably for that batch's exact digest. Absent on every other sink and in a `PUT`
    /// answer. Display data: `audit_copy` stays `unavailable` (acceptance is not qualification, SEAM-18 §3.8).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub r2: Option<R2CursorView>,
}

/// One R2 sink's cursor (S4.22 S4; SEAM-18 §3.8 "Audit acknowledgment contract"), journalled by the host as its
/// `AuditExportCursor` record.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct R2CursorView {
    /// The last durable `batch_seq`, as a decimal string; `"0"` while none.
    pub batch_seq: String,
    /// Its `batch_digest`, 64 lowercase hex characters; `null` while none.
    pub batch_digest: Option<String>,
    /// When the host journalled that ack (its clock; display only); `null` while none.
    pub last_success: Option<crate::meta::Rfc3339Millis>,
}

/// One export sink's status, as the export provider reported it (S4.22 S2b-2; SEAM-18 §3.29).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SinkExportView {
    /// Batches the collector accepted since the generation was applied, as a decimal string.
    pub exported_batches: String,
    /// Batches given up (rejected or refused by the egress grant), as a decimal string.
    pub failed_batches: String,
    /// When the last batch was accepted (the provider's clock; display only); `null` while none was.
    pub last_success: Option<crate::meta::Rfc3339Millis>,
    /// S4.22 S3: [`EXPORT_STATE_OK`], or [`EXPORT_STATE_BACKING_OFF`] while the last attempt failed retryably.
    pub state: String,
    /// S4.22 S3: the bytes of this sink's batches waiting in the provider's spool, as a decimal string.
    pub backlog_bytes: String,
    /// S4.22 S3: batches the full spool dropped (oldest first), per plane, as decimal strings. The spool holds only the
    /// metrics plane, so the one key is `metrics`.
    pub dropped: std::collections::BTreeMap<String, String>,
    /// S4.22 S3: while backing off, when the next attempt is due (the provider's clock; display only); `null`
    /// otherwise.
    pub next_retry: Option<crate::meta::Rfc3339Millis>,
}

/// [`SinkExportView::state`]: the sink is delivering, or nothing failed yet.
pub const EXPORT_STATE_OK: &str = "ok";
/// [`SinkExportView::state`]: the last attempt failed retryably; the batch stays queued until `next_retry`.
pub const EXPORT_STATE_BACKING_OFF: &str = "backing_off";

/// The export provider process's instance name (S4.22 S2a; SEAM-19 `nv-stx-provider@<instance>`).
pub const PROVIDER_INSTANCE: &str = "cp-006";

/// The export provider process, as the services list reports it (S4.22 S2a).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProviderView {
    /// Always [`PROVIDER_INSTANCE`].
    pub instance: String,
    /// The state of its `nv-stx-provider@cp-006` services-list entry: `not_installed`, `unavailable` or `running`.
    pub state: String,
}

/// `GET` and `PUT /v1/system/observability/config`'s answer: the node's stored export-sink configuration.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObservabilityConfigView {
    /// The configuration's generation as a decimal string (SEAM-17 §3.6): `"0"` while none is stored, then from `"1"`.
    /// The entity tag is the same number in quotes.
    pub generation: String,
    /// The sinks, in document order; empty while none is stored.
    pub sinks: Vec<SinkConfigView>,
    /// The export provider process and its state (S4.22 S2a), whether or not a configuration is stored.
    pub provider: ProviderView,
}

/// `GET /v1/system/observability/alerts` (S4.22 S6; SEAM-17 §3.12 Observability row, the system `/alerts`; SEAM-18
/// §3.29 Alerts row, ruling Q7: in DEV-3 alerts are readable here only, with no delivery and no rule configuration).
pub const ALERTS_PATH: &str = "/v1/system/observability/alerts";
/// The alerts read's operation name.
pub const ALERTS_OPERATION: &str = "system.observability.alerts.list";
/// The built-in alert on the host journal's audit share (SEAM-18 §3.9 `warn` row): firing at `warn` or below.
pub const AUDIT_RESERVE_LOW: &str = "AuditReserveLow";
/// The built-in alert on R2 audit delivery lag (SEAM-18 §3.29); not evaluated before R2 delivery exists.
pub const AUDIT_EXPORT_LAG: &str = "AuditExportLag";
/// The built-in alert on telemetry coverage (SEAM-18 §3.29); not evaluated before coverage is reported.
pub const TELEMETRY_COVERAGE_INCOMPLETE: &str = "TelemetryCoverageIncomplete";
/// The built-in alert on a core upgrade whose `from_digest` artifact is missing (q134, XO 22 November 2026: settled
/// by the product, no operator step): firing while the newest core upgrade settled `superseded_by_loaded`, or while an
/// `activation_uncertain` or `failed_after_boundary` upgrade cannot be reverted; the detail names the digest only.
pub const CORE_UPGRADE_ARTIFACT_MISSING: &str = "CoreUpgradeArtifactMissing";
/// The built-in alerts this node lists, in this order (S6-min, then q134's).
pub const BUILTIN_ALERTS: [&str; 4] = [
    AUDIT_RESERVE_LOW,
    AUDIT_EXPORT_LAG,
    TELEMETRY_COVERAGE_INCOMPLETE,
    CORE_UPGRADE_ARTIFACT_MISSING,
];

/// An alert's state. `not_evaluated` is a rule this node does not evaluate yet: it is never reported as `ok`, so a
/// later-stage feature never reads as a silent ok (SEAM-17 INV-MGT-34).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AlertState {
    /// The rule's condition holds.
    Firing,
    /// The rule was evaluated and its condition does not hold.
    Ok,
    /// The rule is not evaluated on this node (its input does not exist yet, or could not be read).
    NotEvaluated,
}

/// One built-in alert.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AlertView {
    /// The rule's name, one of [`BUILTIN_ALERTS`].
    pub name: String,
    /// The state.
    pub state: AlertState,
    /// RFC 3339 (milliseconds, UTC) of the first evaluation this agent process made in the current state, so at the
    /// latest the agent's start; `null` when the rule is `not_evaluated`. Display time only (no trusted time, SEAM-06).
    pub since: Option<String>,
    /// A short reason in words: the tier and its threshold, or why the rule is not evaluated. Never a secret, an
    /// endpoint or a tenant value.
    pub detail: String,
}

/// `GET /v1/system/observability/alerts`'s answer.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AlertsView {
    /// Every built-in alert, in [`BUILTIN_ALERTS`] order.
    pub alerts: Vec<AlertView>,
}

#[cfg(test)]
mod tests {
    use super::*;

    /// S4.22 S6: the alerts path resolves to a node.admin read with no body, no audit and no channel delegation; the
    /// view's wire form is pinned, `not_evaluated` with a null `since` included.
    #[test]
    fn the_alerts_path_and_view_are_pinned() {
        use crate::route::{ActionName, ActionSelector, BodyKind, IdempotencyRule, RevisionRule};
        assert_eq!(ALERTS_PATH, "/v1/system/observability/alerts");
        assert_eq!(ALERTS_OPERATION, "system.observability.alerts.list");
        let (row, params) = crate::route::resolve("GET", ALERTS_PATH).unwrap();
        assert!(params.is_empty());
        assert_eq!(row.operation.0, ALERTS_OPERATION);
        assert_eq!(
            row.action,
            ActionSelector::Fixed(ActionName("mgmt:system.observability.alerts.list"))
        );
        assert_eq!(row.roles, ["node.admin"].as_slice());
        assert!(row.authorities.node && !row.authorities.cluster);
        assert_eq!(row.body, BodyKind::None);
        assert_eq!(row.idempotency, IdempotencyRule::NotApplicable);
        assert_eq!(row.revision, RevisionRule::None);
        assert_eq!(row.audit_code, None);
        assert!(!row.channel_delegable);
        for m in ["POST", "PUT", "DELETE", "PATCH"] {
            assert!(crate::route::resolve(m, ALERTS_PATH).is_none(), "{m}");
        }
        assert_eq!(
            BUILTIN_ALERTS,
            [
                "AuditReserveLow",
                "AuditExportLag",
                "TelemetryCoverageIncomplete",
                "CoreUpgradeArtifactMissing"
            ]
        );
        let v = AlertsView {
            alerts: vec![
                AlertView {
                    name: AUDIT_RESERVE_LOW.to_owned(),
                    state: AlertState::Firing,
                    since: Some("2026-11-10T20:00:00.000Z".to_owned()),
                    detail: "warn".to_owned(),
                },
                AlertView {
                    name: AUDIT_EXPORT_LAG.to_owned(),
                    state: AlertState::NotEvaluated,
                    since: None,
                    detail: "planned".to_owned(),
                },
                AlertView {
                    name: TELEMETRY_COVERAGE_INCOMPLETE.to_owned(),
                    state: AlertState::Ok,
                    since: None,
                    detail: String::new(),
                },
            ],
        };
        let text = serde_json::to_string(&v).unwrap();
        assert_eq!(
            text,
            r#"{"alerts":[{"name":"AuditReserveLow","state":"firing","since":"2026-11-10T20:00:00.000Z","detail":"warn"},{"name":"AuditExportLag","state":"not_evaluated","since":null,"detail":"planned"},{"name":"TelemetryCoverageIncomplete","state":"ok","since":null,"detail":""}]}"#
        );
        assert_eq!(serde_json::from_str::<AlertsView>(&text).unwrap(), v);
    }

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

    /// S4.22 S1: the config path resolves to two rows, GET a read and PUT a revision-guarded, idempotent, audited
    /// replace bounded by the record's ceiling; neither is channel-delegable and the validate subresource stays its own.
    #[test]
    fn the_config_path_resolves_to_its_registry_rows() {
        use crate::route::{ActionName, ActionSelector, BodyKind, IdempotencyRule, RevisionRule};
        let (get, params) = crate::route::resolve("GET", CONFIG_PATH).unwrap();
        assert!(params.is_empty());
        assert_eq!(get.operation.0, GET_OPERATION);
        assert_eq!(
            get.action,
            ActionSelector::Fixed(ActionName("mgmt:system.observability.config.get"))
        );
        assert_eq!(get.body, BodyKind::None);
        assert_eq!(get.idempotency, IdempotencyRule::NotApplicable);
        assert_eq!(get.revision, RevisionRule::None);
        assert_eq!(get.audit_code, None);
        assert!(!get.channel_delegable);
        let (put, _) = crate::route::resolve("PUT", CONFIG_PATH).unwrap();
        assert_eq!(put.operation.0, UPDATE_OPERATION);
        assert_eq!(
            put.action,
            ActionSelector::Fixed(ActionName("mgmt:system.observability.config.update"))
        );
        assert_eq!(
            put.body,
            BodyKind::Json {
                max_bytes: u32::try_from(MAX_CONFIG_BYTES).unwrap()
            }
        );
        assert_eq!(put.idempotency, IdempotencyRule::Required);
        assert_eq!(put.revision, RevisionRule::IfMatchRequired);
        // the next free MGT audit_code on this base (SEAM-17 §3.2; provisional until the register row lands)
        assert_eq!(put.audit_code, Some(81));
        assert!(!put.channel_delegable);
        for m in ["POST", "DELETE", "PATCH"] {
            assert!(crate::route::resolve(m, CONFIG_PATH).is_none(), "{m}");
        }
        assert_eq!(
            crate::route::resolve("POST", VALIDATE_PATH)
                .unwrap()
                .0
                .operation
                .0,
            OPERATION
        );
    }

    /// S4.22 S1: the config view's wire form, with and without a stored configuration; never an endpoint member.
    #[test]
    fn the_config_view_is_pinned() {
        assert_eq!(CONFIG_PATH, "/v1/system/observability/config");
        assert_eq!(GET_OPERATION, "system.observability.config.get");
        assert_eq!(UPDATE_OPERATION, "system.observability.config.update");
        assert_eq!(MAX_CONFIG_BYTES, 61_440);
        assert_eq!(CREDENTIAL_REF, "credential_ref");
        assert_eq!(PROVIDER_INSTANCE, "cp-006");
        let provider = |state: &str| ProviderView {
            instance: PROVIDER_INSTANCE.to_owned(),
            state: state.to_owned(),
        };
        let none = ObservabilityConfigView {
            generation: "0".to_owned(),
            sinks: Vec::new(),
            provider: provider("not_installed"),
        };
        assert_eq!(
            serde_json::to_string(&none).unwrap(),
            r#"{"generation":"0","sinks":[],"provider":{"instance":"cp-006","state":"not_installed"}}"#
        );
        let v = ObservabilityConfigView {
            generation: "2".to_owned(),
            sinks: vec![
                SinkConfigView {
                    name: "worm".to_owned(),
                    kind: "worm_s3".to_owned(),
                    planes: vec!["audit".to_owned()],
                    audit_ack: "durable".to_owned(),
                    audit_copy: Some(AuditCopy::Unavailable),
                    export: None,
                    r2: None,
                },
                SinkConfigView {
                    name: "otel".to_owned(),
                    kind: "otlp".to_owned(),
                    planes: vec!["metrics".to_owned()],
                    audit_ack: "none".to_owned(),
                    audit_copy: None,
                    export: None,
                    r2: None,
                },
            ],
            provider: provider("running"),
        };
        let text = serde_json::to_string(&v).unwrap();
        assert_eq!(
            text,
            r#"{"generation":"2","sinks":[{"name":"worm","kind":"worm_s3","planes":["audit"],"audit_ack":"durable","audit_copy":"unavailable"},{"name":"otel","kind":"otlp","planes":["metrics"],"audit_ack":"none","audit_copy":null}],"provider":{"instance":"cp-006","state":"running"}}"#
        );
        // S4.22 S2b-2: an export sink with a report carries `export`; counts are decimal strings, a time RFC 3339
        let mut reported = v.clone();
        reported.sinks.get_mut(1).unwrap().export = Some(SinkExportView {
            exported_batches: "3".to_owned(),
            failed_batches: "0".to_owned(),
            last_success: crate::meta::Rfc3339Millis::from_unix_millis(1_762_604_800_000),
            state: EXPORT_STATE_BACKING_OFF.to_owned(),
            backlog_bytes: "4096".to_owned(),
            dropped: std::collections::BTreeMap::from([("metrics".to_owned(), "2".to_owned())]),
            next_retry: crate::meta::Rfc3339Millis::from_unix_millis(1_762_604_860_000),
        });
        let with = serde_json::to_string(&reported).unwrap();
        // S4.22 S3: the outage and backlog members, written out
        assert!(
            with.contains(r#""audit_copy":null,"export":{"exported_batches":"3","failed_batches":"0","last_success":"2025-11-08T12:26:40.000Z","state":"backing_off","backlog_bytes":"4096","dropped":{"metrics":"2"},"next_retry":"2025-11-08T12:27:40.000Z"}}"#),
            "{with}"
        );
        assert_eq!(
            (EXPORT_STATE_OK, EXPORT_STATE_BACKING_OFF),
            ("ok", "backing_off")
        );
        assert_eq!(
            serde_json::from_str::<ObservabilityConfigView>(&with).unwrap(),
            reported
        );
        // S4.22 S4: an R2 sink's cursor, written out; audit_copy stays unavailable beside it
        let mut cursor = v.clone();
        cursor.sinks.get_mut(0).unwrap().r2 = Some(R2CursorView {
            batch_seq: "7".to_owned(),
            batch_digest: Some("ab".repeat(32)),
            last_success: crate::meta::Rfc3339Millis::from_unix_millis(1_762_604_800_000),
        });
        let r2_text = serde_json::to_string(&cursor).unwrap();
        assert!(
            r2_text.contains(&format!(
                r#""audit_copy":"unavailable","r2":{{"batch_seq":"7","batch_digest":"{}","last_success":"2025-11-08T12:26:40.000Z"}}}}"#,
                "ab".repeat(32)
            )),
            "{r2_text}"
        );
        assert_eq!(
            serde_json::from_str::<ObservabilityConfigView>(&r2_text).unwrap(),
            cursor
        );
        // the instance is the services list's: `nv-stx-provider@<instance>`
        assert_eq!(
            format!("nv-stx-provider@{PROVIDER_INSTANCE}"),
            crate::node::CP006_PROVIDER_SERVICE
        );
        assert!(!text.contains("endpoint"));
        assert_eq!(
            serde_json::from_str::<ObservabilityConfigView>(&text).unwrap(),
            v
        );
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
