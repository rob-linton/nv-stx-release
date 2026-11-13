//! `nv-stx-m0-sample-validator`: the WP-M0-15 first sample plugin (design note `WP-M0-15-sdk-prototype-design.md`
//! §2.5, EX-M0-18), created from the `rust-multi-hook` template. One configless `put.admit` gate: a PUT without
//! `dataset-id` user metadata is denied. `Continue` means "no additional veto" and never grants anything (SEAM-16
//! INV-EXT-16). It declares no `#[config]`, so pack ships the empty schema (INV-EXT-45). It is the plugin WP-M0-15
//! task 4 runs in the sandbox against the overhead harness's metadata-gate invocation (design §5.4).
//!
//! The worker sees request metadata only, never object bytes (SEAM-16 INV-EXT-32), and depends only on the public SDK
//! (INV-EXT-58). `plugin!` generates `main`, which speaks `nvwk/1` to the broker on fd 3.
#![forbid(unsafe_code)]

use nv_stx_plugin_sdk::prelude::*;

/// The user metadata key the gate requires.
const DATASET_KEY: &str = "dataset-id";

/// Admits a PUT only when it carries non-empty `dataset-id` user metadata.
#[hook("put.admit")]
fn require_dataset_id(ctx: &MetadataContext) -> Decision {
    match ctx.user_metadata(DATASET_KEY) {
        Some(id) if !id.is_empty() => Decision::Continue,
        _ => Decision::deny("dataset-id metadata is required"),
    }
}

nv_stx_plugin_sdk::plugin!("m0-sample-validator", require_dataset_id);

/// Unit tests of the gate's own decision logic, built with the SDK's contexts only (SEAM-16 INV-EXT-58). Never host or
/// integration evidence (INV-EXT-68): no broker, sandbox or card is involved.
#[cfg(test)]
mod author_unit_tests {
    use super::*;
    use std::collections::BTreeMap;

    fn admit(metadata: &[(&str, &str)]) -> Decision {
        let md: BTreeMap<String, String> = metadata
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect();
        require_dataset_id(&MetadataContext::new(
            "put.admit",
            md,
            "application/octet-stream",
        ))
    }

    #[test]
    fn unit_put_admit_continues_with_a_dataset_id() {
        assert_eq!(admit(&[("dataset-id", "ds-7")]), Decision::Continue);
    }

    #[test]
    fn unit_put_admit_denies_without_a_dataset_id() {
        let deny = Decision::deny("dataset-id metadata is required");
        assert_eq!(admit(&[("owner", "team-a")]), deny);
        assert_eq!(admit(&[("dataset-id", "")]), deny);
    }
}
