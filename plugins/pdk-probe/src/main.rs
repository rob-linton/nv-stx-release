//! `nv-stx-pdk-probe`: the small PDK probe plugin (WP-D1-08, DEV-1 plan §WP-D1-08). It is the PDK's permanent
//! conformance consumer: a real plugin built, served and invoked by the tools during construction (MVP §21 L1561),
//! kept apart from CP-007 (OQ-D1-06). It depends only on the public SDK (SEAM-16 INV-EXT-58).
//!
//! Two hooks:
//! - `put.admit` admits a PUT only when it carries non-empty `probe-id` user metadata. `Continue` means "no
//!   additional veto" and never grants anything (SEAM-16 INV-EXT-16).
//! - `object.committed` acknowledges a committed object that carries `probe-id`, and answers a typed author error for
//!   one that does not. Neither answer changes the acknowledged PUT (SEAM-16 INV-EXT-24).
//!
//! The worker sees request metadata only, never object bytes (SEAM-16 INV-EXT-32). `plugin!` generates `main`, which
//! speaks `nvwk/1` to the broker on fd 3.
#![forbid(unsafe_code)]

use nv_stx_plugin_sdk::prelude::*;

/// The user metadata key the probe requires.
const PROBE_KEY: &str = "probe-id";

/// Admits a PUT only when it carries non-empty `probe-id` user metadata.
#[hook("put.admit")]
fn require_probe_id(ctx: &MetadataContext) -> Decision {
    match ctx.user_metadata(PROBE_KEY) {
        Some(id) if !id.is_empty() => Decision::Continue,
        _ => Decision::deny("probe-id metadata is required"),
    }
}

/// Acknowledges a committed object that carries `probe-id`; any other is an author error.
#[hook("object.committed")]
fn observe_committed(ev: &CommittedEvent) -> Result<(), Reason> {
    match ev.user_metadata(PROBE_KEY) {
        Some(id) if !id.is_empty() => Ok(()),
        _ => Err(Reason::new("committed without probe-id metadata")),
    }
}

nv_stx_plugin_sdk::plugin!("pdk-probe", require_probe_id, observe_committed);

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

    #[test]
    fn unit_object_committed_author_error_without_probe_id() {
        assert_eq!(
            committed(&[("owner", "team-a")]),
            Err(Reason::new("committed without probe-id metadata"))
        );
    }
}
