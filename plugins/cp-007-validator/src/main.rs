//! CP-007, the multi-hook metadata validator (WP-D2-08; generated from the `rust-multi-hook` template, SEAM-16
//! §3.13).
//!
//! Each `#[hook("…")]` function handles one catalogued metadata gate and returns a `Decision`. `Continue` means "no
//! additional veto"; it never grants anything. The worker sees request metadata only, never object bytes.
//! The required `core` bundle is `put.admit` (before the body) and `object.pre-publish` (the exact candidate, which
//! publishes with a proposed `schema-version`); `head.admit` restricts embargoed versions. The optional `deny-read`
//! bundle is `get.admit`, which refuses reads of a version published without that `schema-version`.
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

/// The final gate on the exact candidate (WP-D2-08 slice 2; required, in the `core` bundle with `put.admit`): its user
/// metadata is checked again against the same schema, statelessly (no binding state, no correlation with the
/// `put.admit` answer). A match publishes, proposing `schema-version` = [`schema::SCHEMA_VERSION`], which the kernel
/// rechecks and stores behind the binding's `x-nvstx-plugin-<binding>-` prefix; a mismatch is a veto naming the key and
/// the constraint, never the value.
#[hook("object.pre-publish")]
fn confirm_and_version(ctx: &CandidateContext) -> Result<PrePublish, Reason> {
    Ok(
        match schema::check(schema::DEFAULT, |key| ctx.user_metadata(key)) {
            Ok(()) => PrePublish::metadata([(schema::SCHEMA_VERSION_NAME, schema::SCHEMA_VERSION)]),
            Err(violation) => PrePublish::deny(&violation.to_string()),
        },
    )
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

/// The optional `deny-read` feature (WP-D2-08 slice 4): a GET is admitted only when the version's stored metadata
/// carries the `schema-version` that `object.pre-publish` proposed, exactly [`schema::SCHEMA_VERSION`]. A version
/// without it (published before the binding, or by a binding without pre-publish) is refused, and so is any other
/// value: that version was not checked against this schema. The reason names the key and the constraint, never the
/// stored value.
#[hook("get.admit")]
fn deny_unversioned_read(ctx: &MetadataContext) -> Decision {
    let constraint = match ctx.user_metadata(schema::STORED_SCHEMA_VERSION_NAME) {
        Some(schema::SCHEMA_VERSION) => return Decision::Continue,
        Some(_) => format!("must be {}", schema::SCHEMA_VERSION),
        None => "required".to_owned(),
    };
    Decision::deny(&format!(
        "{}: {constraint}",
        schema::STORED_SCHEMA_VERSION_NAME
    ))
}

nv_stx_plugin_sdk::plugin!(
    "nv-stx-cp-007-validator",
    validate_metadata,
    confirm_and_version,
    hide_embargoed,
    deny_unversioned_read,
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

    fn candidate(metadata: &[(&str, &str)]) -> CandidateContext {
        let md: BTreeMap<String, String> = metadata
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect();
        CandidateContext::new("b", "k", 3, md, "text/csv")
    }

    #[test]
    fn unit_pre_publish_publishes_with_the_schema_version_proposal() {
        let c = candidate(&[
            ("dataset-id", "ds-7"),
            ("classification", "internal"),
            ("record-count", "42"),
        ]);
        let answer = confirm_and_version(&c);
        assert_eq!(answer, Ok(PrePublish::metadata([("schema-version", "1")])));
        // the proposal is within the SDK's bounds, so it leaves the worker as a proposal, not an author error
        assert_eq!(answer.map(|p| p.check()), Ok(Ok(())));
    }

    #[test]
    fn unit_pre_publish_deny_without_a_required_key() {
        let c = candidate(&[("classification", "public")]);
        assert_eq!(
            confirm_and_version(&c),
            Ok(PrePublish::deny("dataset-id: required"))
        );
    }

    #[test]
    fn unit_pre_publish_deny_with_a_wrong_type() {
        let c = candidate(&[
            ("dataset-id", "ds-7"),
            ("classification", "public"),
            ("record-count", "many"),
        ]);
        assert_eq!(
            confirm_and_version(&c),
            Ok(PrePublish::deny(
                "record-count: must be a non-negative decimal integer"
            ))
        );
    }

    #[test]
    fn unit_pre_publish_deny_outside_the_enum() {
        let c = candidate(&[("dataset-id", "ds-7"), ("classification", "secret")]);
        assert_eq!(
            confirm_and_version(&c),
            Ok(PrePublish::deny(
                "classification: must be one of public, internal, restricted"
            ))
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

    #[test]
    fn unit_get_admit_continue_with_the_schema_version() {
        let c = ctx(
            "get.admit",
            &[
                ("dataset-id", "ds-7"),
                ("x-nvstx-plugin-dev-schema-version", "1"),
            ],
        );
        assert_eq!(deny_unversioned_read(&c), Decision::Continue);
    }

    #[test]
    fn unit_get_admit_deny_without_the_schema_version() {
        // the unprefixed name is the client's own metadata, not the binding's annotation
        let c = ctx(
            "get.admit",
            &[("dataset-id", "ds-7"), ("schema-version", "1")],
        );
        assert_eq!(
            deny_unversioned_read(&c),
            Decision::deny("x-nvstx-plugin-dev-schema-version: required")
        );
    }

    #[test]
    fn unit_get_admit_deny_with_another_schema_version() {
        let c = ctx("get.admit", &[("x-nvstx-plugin-dev-schema-version", "2")]);
        assert_eq!(
            deny_unversioned_read(&c),
            Decision::deny("x-nvstx-plugin-dev-schema-version: must be 1")
        );
    }
}
