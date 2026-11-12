//! An async processing worker from the `async-worker` template (SEAM-16 §3.13; CP-008's starting point, WP-D2-01).
//!
//! Its one `#[hook("object.committed")]` function observes an object after its PUT was acknowledged. `Ok(())`
//! acknowledges the event; an `Err` is an author error the host retries and then dead-letters. Neither answer changes
//! the acknowledged PUT (SEAM-16 INV-EXT-24), and the observer never gates. The worker sees the object's metadata here;
//! reading its bytes needs the `source.read` capability, requested in `nv-stx-plugin.toml` only when the code reads
//! them. `plugin!` generates `main`, which speaks `nvwk/1` to the broker on fd 3.
#![forbid(unsafe_code)]

use nv_stx_plugin_sdk::prelude::*;

/// The user metadata key that asks for a derived output, and the one derivation this worker knows.
const DERIVE_KEY: &str = "derive";
const SUMMARY: &str = "summary";

/// Acknowledges a committed object: one that asks for no derivation, or for `summary` (the derivation itself is author
/// code). An object that asks for an unknown derivation, or for one of an empty object, is an author error.
#[hook("object.committed")]
fn derive_on_commit(ev: &CommittedEvent) -> Result<(), Reason> {
    match ev.user_metadata(DERIVE_KEY) {
        None => Ok(()),
        Some(SUMMARY) if ev.size() > 0 => Ok(()),
        Some(SUMMARY) => Err(Reason::new("nothing to summarise in an empty object")),
        Some(_) => Err(Reason::new("unknown derivation")),
    }
}

nv_stx_plugin_sdk::plugin!("nv-stx-cp-008-derived-output", derive_on_commit);

/// Unit tests of this worker's own logic: the hook has cases that acknowledge and cases that do not, built with
/// `CommittedEvent::new` and nothing beyond the SDK (SEAM-16 INV-EXT-58). They are never host or integration evidence
/// (INV-EXT-68): no broker, sandbox or card is involved. The `unit_` prefix keeps them apart from the fixture-driven
/// cases a future `nv-stx-plugin test` runs.
#[cfg(test)]
mod author_unit_tests {
    use super::*;
    use std::collections::BTreeMap;

    fn ev(size: u64, metadata: &[(&str, &str)]) -> CommittedEvent {
        let md: BTreeMap<String, String> = metadata
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect();
        CommittedEvent::new("b1", "k/1", size, md, "application/octet-stream")
    }

    #[test]
    fn unit_object_committed_ack_without_a_derivation() {
        assert_eq!(derive_on_commit(&ev(4096, &[("owner", "team-a")])), Ok(()));
    }

    #[test]
    fn unit_object_committed_ack_for_a_summary() {
        assert_eq!(
            derive_on_commit(&ev(4096, &[("derive", "summary")])),
            Ok(())
        );
    }

    #[test]
    fn unit_object_committed_err_for_a_summary_of_an_empty_object() {
        assert_eq!(
            derive_on_commit(&ev(0, &[("derive", "summary")])),
            Err(Reason::new("nothing to summarise in an empty object"))
        );
    }

    #[test]
    fn unit_object_committed_err_for_an_unknown_derivation() {
        assert_eq!(
            derive_on_commit(&ev(4096, &[("derive", "thumbnail")])),
            Err(Reason::new("unknown derivation"))
        );
    }
}
