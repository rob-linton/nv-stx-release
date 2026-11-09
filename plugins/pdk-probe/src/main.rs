//! `nv-stx-pdk-probe`: the small plugin that exercises the PDK tools during construction (MVP §21 L1561; DEV-1
//! WP-D1-08), kept as a permanent PDK conformance consumer and separate from CP-007 (OQ-D1-06). It depends only on the
//! public SDK (SEAM-16 INV-EXT-58, SEAM-01 INV-WS-17) and sees request metadata only, never object bytes.
//!
//! Generated from the `rust-multi-hook` template's shape (`nv-stx-plugin new pdk-probe --template rust-multi-hook`)
//! and adapted to the nested `plugins/` workspace (path dependency on the SDK, workspace lints and profile).
//!
//! [DESIGN] interim, owed to the SDK (WP-D1-06/-07): WP-D1-08 task 2 asks for configuration (one enum, one bounded
//! integer with a step, one optional string and one dynamic-choice callback) and task 3 for one
//! approved metric and one bounded log line. The SDK has no settings (`MetadataContext<Settings>`, PCFG), callback,
//! metric or log surface yet, so the required key is a constant and the observer only acknowledges. Both arrive here
//! when the SDK grows them; nothing in this crate stands in for them.
#![forbid(unsafe_code)]

use nv_stx_plugin_sdk::prelude::*;

/// The user metadata key a PUT must carry (`x-amz-meta-pdk-probe-id`). A configured key replaces it with task 2.
pub const REQUIRED_KEY: &str = "pdk-probe-id";

/// Admits a PUT only when it carries a non-empty `pdk-probe-id` user metadata value; `Continue` means "no additional
/// veto", never a grant (SEAM-16 INV-EXT-16).
#[hook("put.admit")]
fn require_probe_id(ctx: &MetadataContext) -> Decision {
    match ctx.user_metadata(REQUIRED_KEY) {
        Some(v) if !v.is_empty() => Decision::Continue,
        _ => Decision::deny("pdk-probe-id metadata is required"),
    }
}

/// Acknowledges every committed object. It runs after the PUT is acknowledged and never changes it (SEAM-16
/// INV-EXT-24). It returns no error: a worker error is retried by the job runtime until it dead-letters, which a probe
/// must not cause. Its metric and log line arrive with the SDK surface (module note).
#[hook("object.committed")]
fn observe_committed(_event: &CommittedEvent) -> Result<(), Reason> {
    Ok(())
}

nv_stx_plugin_sdk::plugin!("nv-stx-pdk-probe", require_probe_id, observe_committed);

/// Unit tests of this worker's own decision logic, built with the SDK's public constructors only (SEAM-16
/// INV-EXT-58). They are never host or integration evidence (INV-EXT-68): no broker, sandbox or card is involved.
#[cfg(test)]
mod author_unit_tests {
    use super::*;
    use std::collections::BTreeMap;

    fn md(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
        pairs
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect()
    }

    fn put(pairs: &[(&str, &str)]) -> MetadataContext {
        MetadataContext::new("put.admit", md(pairs), "application/octet-stream")
    }

    #[test]
    fn unit_put_admit_continues_with_the_probe_id() {
        assert_eq!(
            require_probe_id(&put(&[("pdk-probe-id", "p-1")])),
            Decision::Continue
        );
    }

    #[test]
    fn unit_put_admit_denies_without_the_probe_id() {
        assert_eq!(
            require_probe_id(&put(&[("dataset-id", "p-1")])),
            Decision::deny("pdk-probe-id metadata is required")
        );
    }

    #[test]
    fn unit_put_admit_denies_an_empty_probe_id() {
        assert_eq!(
            require_probe_id(&put(&[("pdk-probe-id", "")])),
            Decision::deny("pdk-probe-id metadata is required")
        );
    }

    #[test]
    fn unit_put_admit_key_match_is_exact() {
        // a near-miss key (case or suffix) is not the required key
        assert_eq!(
            require_probe_id(&put(&[("PDK-PROBE-ID", "p-1"), ("pdk-probe-id-x", "p")])),
            Decision::deny("pdk-probe-id metadata is required")
        );
    }

    #[test]
    fn unit_object_committed_acknowledges_with_or_without_the_key() {
        let with = CommittedEvent::new("b", "k", 3, md(&[("pdk-probe-id", "p-1")]), "text/plain");
        let without = CommittedEvent::new("b", "k", 0, BTreeMap::new(), "");
        assert_eq!(observe_committed(&with), Ok(()));
        assert_eq!(observe_committed(&without), Ok(()));
    }
}
