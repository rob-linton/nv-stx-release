//! CP-007, the multi-hook metadata validator (WP-D2-08; generated from the `rust-multi-hook` template, SEAM-16
//! §3.13).
//!
//! Each `#[hook("…")]` function handles one catalogued metadata gate and returns a `Decision`. `Continue` means "no
//! additional veto"; it never grants anything. The worker sees request metadata only, never object bytes.
//! `plugin!` generates `main`, which speaks `nvwk/1` to the broker on fd 3.
#![forbid(unsafe_code)]

mod schema;

use nv_stx_plugin_sdk::prelude::*;

/// Admits a PUT only when its user metadata matches CP-007's schema ([`schema::DEFAULT`]: required keys, their
/// types and an enum). A mismatch is a veto whose reason names the key and the constraint, never the value.
#[hook("put.admit")]
fn validate_metadata(ctx: &MetadataContext) -> Decision {
    match schema::check(schema::DEFAULT, |key| ctx.user_metadata(key)) {
        Ok(()) => Decision::Continue,
        Err(violation) => Decision::deny(&violation.to_string()),
    }
}

/// Restricts a HEAD of a version whose `embargo` user metadata is `"true"`; any other HEAD continues.
/// `head.admit` returns Continue or a restriction, never a deny (SEAM-16 §3.9 hook catalogue).
#[hook("head.admit")]
fn hide_embargoed(ctx: &MetadataContext) -> Decision {
    match ctx.user_metadata("embargo") {
        Some("true") => Decision::Restrict(Reason::new("the version is embargoed")),
        _ => Decision::Continue,
    }
}

/// The counters `audit` adds to, declared in `nv-stx-plugin.toml`'s `[[metrics]]`.
const OBJECTS_CONFORMING: &str = "objects_conforming";
const OBJECTS_NONCONFORMING: &str = "objects_nonconforming";

/// The message of the one log line per nonconforming object: fixed text, never built from request data.
const NONCONFORMING_LOG: &str = "cp-007: a committed object's metadata does not match the schema";

/// The `observe-committed` feature (WP-D2-08): checks a committed object's user metadata against the same schema as
/// `put.admit`, which catches objects that reached the bucket without that gate (written before the binding, or by a
/// path it does not cover). It counts each object as conforming or not, and logs the violated key and constraint of a
/// nonconforming one, never the object's key, bucket or a metadata value. An observer never vetoes (SEAM-16
/// INV-EXT-24): it always acknowledges, and a refused metric or log call is the host's to count, never a failure of
/// the observer (SEAM-18 INV-TEL-36).
#[hook("object.committed")]
fn audit(ev: &CommittedEvent) -> Result<(), Reason> {
    match conformance(ev) {
        Ok(()) => {
            let _ = ev.emit_counter(OBJECTS_CONFORMING, 1);
        }
        Err(violation) => {
            let _ = ev.emit_counter(OBJECTS_NONCONFORMING, 1);
            let said = violation.to_string();
            let _ = ev.log_fields(
                Level::Warn,
                NONCONFORMING_LOG,
                &[("violation", said.as_str())],
            );
        }
    }
    Ok(())
}

/// Whether a committed object's user metadata matches [`schema::DEFAULT`]: the verdict `audit` counts.
fn conformance(ev: &CommittedEvent) -> Result<(), schema::Violation> {
    schema::check(schema::DEFAULT, |key| ev.user_metadata(key))
}

nv_stx_plugin_sdk::plugin!(
    "nv-stx-cp-007-validator",
    validate_metadata,
    hide_embargoed,
    audit
);

/// Unit tests of this worker's own decision logic: each declared hook has at least one case that continues and one
/// that does not, built with `MetadataContext::new` and nothing beyond the SDK (SEAM-16 INV-EXT-58). They are never
/// host or integration evidence (INV-EXT-68): no broker, sandbox or card is involved. The `unit_` prefix keeps them
/// apart from the fixture-driven cases a future `nv-stx-plugin test` runs.
#[cfg(test)]
mod author_unit_tests {
    use super::*;
    use std::collections::BTreeMap;

    fn ctx(hook: &str, metadata: &[(&str, &str)]) -> MetadataContext {
        let md: BTreeMap<String, String> = metadata
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect();
        MetadataContext::new(hook, md, "application/octet-stream")
    }

    #[test]
    fn unit_put_admit_continue_with_valid_metadata() {
        let c = ctx(
            "put.admit",
            &[
                ("dataset-id", "ds-7"),
                ("classification", "internal"),
                ("record-count", "42"),
            ],
        );
        assert_eq!(validate_metadata(&c), Decision::Continue);
    }

    #[test]
    fn unit_put_admit_deny_without_a_required_key() {
        let c = ctx("put.admit", &[("classification", "public")]);
        assert_eq!(
            validate_metadata(&c),
            Decision::deny("dataset-id: required")
        );
    }

    #[test]
    fn unit_put_admit_deny_with_a_wrong_type() {
        let c = ctx(
            "put.admit",
            &[
                ("dataset-id", "ds-7"),
                ("classification", "public"),
                ("record-count", "many"),
            ],
        );
        assert_eq!(
            validate_metadata(&c),
            Decision::deny("record-count: must be a non-negative decimal integer")
        );
    }

    #[test]
    fn unit_put_admit_deny_outside_the_enum() {
        let c = ctx(
            "put.admit",
            &[("dataset-id", "ds-7"), ("classification", "secret")],
        );
        assert_eq!(
            validate_metadata(&c),
            Decision::deny("classification: must be one of public, internal, restricted")
        );
    }

    #[test]
    fn unit_head_admit_continue_without_embargo() {
        assert_eq!(hide_embargoed(&ctx("head.admit", &[])), Decision::Continue);
    }

    #[test]
    fn unit_head_admit_continue_when_embargo_false() {
        let c = ctx("head.admit", &[("embargo", "false")]);
        assert_eq!(hide_embargoed(&c), Decision::Continue);
    }

    fn event(metadata: &[(&str, &str)]) -> CommittedEvent {
        let md: BTreeMap<String, String> = metadata
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect();
        CommittedEvent::new("datasets", "in/a.csv", 4096, md, "text/csv")
    }

    /// ALLOW: a committed object whose metadata matches the schema is conforming, and the observer acknowledges it.
    #[test]
    fn unit_object_committed_counts_a_conforming_object_and_acks() {
        let e = event(&[("dataset-id", "ds-7"), ("classification", "internal")]);
        assert_eq!(conformance(&e), Ok(()));
        assert_eq!(audit(&e).map_err(|r| r.as_str().to_owned()), Ok(()));
    }

    /// DENY half: a committed object without a required key is nonconforming, with the key and the constraint and no
    /// value; the observer still acknowledges it, because an observer never vetoes (INV-EXT-24).
    #[test]
    fn unit_object_committed_flags_a_nonconforming_object_and_never_vetoes() {
        let e = event(&[("classification", "secret")]);
        assert_eq!(
            conformance(&e).map_err(|v| v.to_string()),
            Err("dataset-id: required".to_owned())
        );
        assert_eq!(audit(&e).map_err(|r| r.as_str().to_owned()), Ok(()));
    }

    #[test]
    fn unit_head_admit_restrict_when_embargoed() {
        let c = ctx("head.admit", &[("embargo", "true")]);
        assert_eq!(
            hide_embargoed(&c),
            Decision::Restrict(Reason::new("the version is embargoed"))
        );
    }
}
