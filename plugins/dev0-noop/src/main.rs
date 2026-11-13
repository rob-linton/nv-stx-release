//! `nv-stx-dev0-noop`: the unsigned valid development plugin of DEV-0 (`DEV-0-REAL-FOUNDATION.md` WP-D0-02 step 5),
//! built with the SDK prototype (EX-M0-18; WP-M0-15 design §2.5). WP-D0-12 steps 8, 9 and 9a upload it, see it refused
//! in production mode, install it in development mode and remove it. It does nothing: its one optional
//! `object.committed` observer acknowledges every event, calls no host method and never vetoes (SEAM-16 INV-EXT-24).
//! It declares no `#[config]`, so pack ships the empty schema (INV-EXT-45).
//!
//! The worker sees event metadata only, never object bytes (SEAM-16 INV-EXT-32), and depends only on the public SDK
//! (INV-EXT-58). `plugin!` generates `main`, which speaks `nvwk/1` to the broker on fd 3.
#![forbid(unsafe_code)]

use nv_stx_plugin_sdk::prelude::*;

/// Acknowledges every committed object and does nothing else.
#[hook("object.committed")]
fn acknowledge(_ev: &CommittedEvent) -> Result<(), Reason> {
    Ok(())
}

nv_stx_plugin_sdk::plugin!("dev0-noop", acknowledge);

/// Unit test of the observer's own logic, built with the SDK's contexts only (SEAM-16 INV-EXT-58). Never host or
/// integration evidence (INV-EXT-68).
#[cfg(test)]
mod author_unit_tests {
    use super::*;
    use std::collections::BTreeMap;

    #[test]
    fn unit_object_committed_is_acknowledged_with_or_without_metadata() {
        for md in [
            BTreeMap::new(),
            BTreeMap::from([("dataset-id".to_owned(), "ds-7".to_owned())]),
        ] {
            let ev = CommittedEvent::new("b1", "k/1", 4096, md, "application/octet-stream");
            assert_eq!(acknowledge(&ev), Ok(()));
        }
    }
}
