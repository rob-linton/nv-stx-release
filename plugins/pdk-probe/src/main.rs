//! `nv-stx-pdk-probe`: the small PDK probe plugin (WP-D1-08, DEV-1 plan §WP-D1-08). It is the PDK's permanent
//! conformance consumer: a real plugin built, served and invoked by the tools during construction (MVP §21 L1561),
//! kept apart from CP-007 (OQ-D1-06). It depends only on the public SDK (SEAM-16 INV-EXT-58).
//!
//! Two hooks:
//! - `put.admit` admits a PUT only when it carries non-empty `probe-id` user metadata. `Continue` means "no
//!   additional veto" and never grants anything (SEAM-16 INV-EXT-16).
//! - `object.committed` acknowledges a committed object that carries `probe-id`, after adding 1 to its one approved
//!   counter and logging one bounded line (WP-D1-08 task 3), and answers a typed author error for one that does not.
//!   Neither answer changes the acknowledged PUT (SEAM-16 INV-EXT-24), and a host that refuses the telemetry calls
//!   never turns the acknowledgement into an error.
//!
//! The worker sees request metadata only, never object bytes (SEAM-16 INV-EXT-32). `plugin!` generates `main`, which
//! speaks `nvwk/1` to the broker on fd 3.
#![forbid(unsafe_code)]

use nv_stx_plugin_sdk::prelude::*;

/// The user metadata key the probe requires.
const PROBE_KEY: &str = "probe-id";

/// The probe's bucket-binding settings (WP-D1-08 task 2): one enum, one bounded integer and one optional string, in
/// the subset the agent admits today. A stepped integer and a dynamic-choice callback wait for that subset to widen
/// (SEAM-17). [DESIGN] interim (slice C1): declared and packed; the worker receives the values in slice C2.
#[config]
#[allow(
    dead_code,
    reason = "slice C1 declares and packs the settings; the worker reads them from slice C2"
)]
pub struct Settings {
    /// `enforce` vetoes a PUT without the key; `observe` only reports it.
    #[config(one_of = ["enforce", "observe"])]
    pub mode: String,
    /// The longest admitted `probe-id` value, in bytes.
    #[config(min = 1, max = 256)]
    pub max_id_len: u32,
    /// The user metadata key to require instead of `probe-id`.
    #[config(max_len = 64)]
    pub probe_key: Option<String>,
}

// WP-D1-08 task 4: the known-bad revision exists for the repair loop only, never in a release
#[cfg(all(feature = "known-bad", not(debug_assertions)))]
compile_error!(
    "pdk-probe's known-bad feature is the WP-D1-16 repair-loop exercise; never build it for release"
);

/// Whether the `put.admit` gate admits a `probe-id` value: any non-empty one.
#[cfg(not(feature = "known-bad"))]
fn admits(id: &str) -> bool {
    !id.is_empty()
}

/// The tagged known-bad revision (WP-D1-08 task 4, feature `known-bad`): a deliberately inverted comparison that
/// admits only an EMPTY `probe-id`, for the WP-D1-16 repair loop to find with the tools and fix. The author unit
/// tests below fail under it (`cargo test --features known-bad`).
#[cfg(feature = "known-bad")]
fn admits(id: &str) -> bool {
    id.is_empty()
}

/// Admits a PUT only when it carries non-empty `probe-id` user metadata.
#[hook("put.admit")]
fn require_probe_id(ctx: &MetadataContext) -> Decision {
    match ctx.user_metadata(PROBE_KEY) {
        Some(id) if admits(id) => Decision::Continue,
        _ => Decision::deny("probe-id metadata is required"),
    }
}

/// The probe's one approved metric: the counter `nv-stx-plugin.toml` declares in `[[metrics]]` (WP-D1-08 task 3).
const OBJECTS_COMMITTED: &str = "objects_committed";

/// The message of the probe's one log line per observed object: fixed text, never built from request data.
const COMMITTED_LOG: &str = "pdk-probe observed a committed object";

/// Reports one observed object: adds 1 to the declared counter and logs one bounded line, whose one field is the
/// object's length in decimal (at most 20 bytes). It carries no key, bucket or metadata value. Telemetry is
/// observability only and never fails the observer (SEAM-18 INV-TEL-36): a host that does not grant `metric.emit` or
/// `log.emit`, or refuses either call, is answered by acknowledging the event anyway.
fn report_committed(ev: &CommittedEvent) {
    let size = ev.size().to_string();
    // a refusal is the host's to count and report (it counts refused metric calls into its next accepted event); the
    // probe has no second channel to report it on, so each answer is dropped here
    let _ = ev.emit_counter(OBJECTS_COMMITTED, 1);
    let _ = ev.log_fields(Level::Info, COMMITTED_LOG, &[("size", size.as_str())]);
}

/// Acknowledges a committed object that carries `probe-id`, after reporting it ([`report_committed`]); any other is
/// an author error.
#[hook("object.committed")]
fn observe_committed(ev: &CommittedEvent) -> Result<(), Reason> {
    match ev.user_metadata(PROBE_KEY) {
        Some(id) if !id.is_empty() => {
            report_committed(ev);
            Ok(())
        }
        _ => Err(Reason::new("committed without probe-id metadata")),
    }
}

nv_stx_plugin_sdk::plugin!(
    "pdk-probe",
    config = Settings,
    require_probe_id,
    observe_committed
);

/// Unit tests of the probe's own decision logic, built with the SDK's contexts only (SEAM-16 INV-EXT-58). Never host
/// or integration evidence (INV-EXT-68): no broker, sandbox or card is involved.
#[cfg(test)]
mod author_unit_tests {
    use super::*;
    use std::collections::BTreeMap;

    fn md(metadata: &[(&str, &str)]) -> BTreeMap<String, String> {
        metadata
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect()
    }

    fn admit(metadata: &[(&str, &str)]) -> Decision {
        require_probe_id(&MetadataContext::new(
            "put.admit",
            md(metadata),
            "application/octet-stream",
        ))
    }

    fn committed(metadata: &[(&str, &str)]) -> Result<(), Reason> {
        observe_committed(&CommittedEvent::new(
            "b1",
            "k/1",
            4096,
            md(metadata),
            "application/octet-stream",
        ))
    }

    /// The settings schema `#[config]` generates, which `pack` writes as the `bucket_binding` scope.
    #[test]
    fn unit_settings_schema() {
        assert_eq!(
            <Settings as Config>::SCHEMA,
            concat!(
                r#"{"additionalProperties":false,"properties":{"#,
                r#""max_id_len":{"maximum":256,"minimum":1,"type":"integer"},"#,
                r#""mode":{"enum":["enforce","observe"],"maxLength":7,"type":"string"},"#,
                r#""probe_key":{"maxLength":64,"type":"string"}},"#,
                r#""required":["max_id_len","mode"],"type":"object"}"#
            )
        );
    }

    #[test]
    fn unit_put_admit_continue_with_probe_id() {
        assert_eq!(admit(&[("probe-id", "p-1")]), Decision::Continue);
    }

    #[test]
    fn unit_put_admit_deny_without_probe_id() {
        assert_eq!(
            admit(&[("dataset-id", "ds-7")]),
            Decision::deny("probe-id metadata is required")
        );
    }

    #[test]
    fn unit_put_admit_deny_with_empty_probe_id() {
        assert_eq!(
            admit(&[("probe-id", "")]),
            Decision::deny("probe-id metadata is required")
        );
    }

    #[test]
    fn unit_object_committed_ack_with_probe_id() {
        assert_eq!(committed(&[("probe-id", "p-1")]), Ok(()));
    }

    /// A fixture event has no running handler, so the host refuses both telemetry calls (`no_invocation`); the
    /// observer still acknowledges, as it must on a host that grants neither `metric.emit` nor `log.emit`.
    #[test]
    fn unit_object_committed_acks_when_the_host_refuses_telemetry() {
        let ev = CommittedEvent::new("b1", "k/1", 4096, md(&[("probe-id", "p-1")]), "text/csv");
        assert_eq!(
            ev.emit_counter(OBJECTS_COMMITTED, 1)
                .map_err(|e| e.code().to_owned()),
            Err("no_invocation".to_owned())
        );
        assert!(ev.log_fields(Level::Info, COMMITTED_LOG, &[]).is_err());
        assert_eq!(observe_committed(&ev), Ok(()));
    }

    #[test]
    fn unit_object_committed_author_error_without_probe_id() {
        assert_eq!(
            committed(&[("owner", "team-a")]),
            Err(Reason::new("committed without probe-id metadata"))
        );
    }
}
