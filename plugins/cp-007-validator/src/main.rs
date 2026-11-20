//! CP-007, the multi-hook metadata validator (WP-D2-08; generated from the `rust-multi-hook` template, SEAM-16
//! §3.13).
//!
//! Each `#[hook("…")]` function handles one catalogued metadata gate and returns a `Decision`. `Continue` means "no
//! additional veto"; it never grants anything. The worker sees request metadata only, never object bytes.
//! The required `core` bundle is `put.admit` (before the body) and `object.pre-publish` (the exact candidate, which
//! publishes with a proposed `schema-version`); `head.admit` restricts embargoed versions. The optional `deny-read`
//! bundle is `get.admit`, which refuses reads of a version published without that `schema-version`.
//! Every veto names one of the package's declared `[[errors]]` codes ([`codes`]).
//! `plugin!` generates `main`, which speaks `nvwk/1` to the broker on fd 3.
#![forbid(unsafe_code)]

mod records;
mod schema;
mod state;

use nv_stx_plugin_sdk::prelude::*;

/// The binding's settings (WP-D2-08 task 1; the package configuration schema `pack` writes, which the agent validates
/// when the binding is written). All are optional, so a binding with `{}` keeps CP-007's defaults.
#[config]
pub struct Settings {
    /// `strict`: user metadata under a key the schema does not declare is unsupported content, so the gates answer
    /// Indeterminate (which blocks publication as a Deny does). `lenient` (the default): such keys are ignored.
    #[config(one_of = ["strict", "lenient"])]
    pub mode: Option<String>,
    /// The most user metadata fields an object may carry; more is invalid content (Deny). Absent: no bound beyond S3's.
    #[config(min = 1, max = 64)]
    pub max_fields: Option<u32>,
    /// The least share of an object's user metadata fields the schema must declare, an exact decimal from `"0"` to
    /// `"1"` in steps of `"0.05"` (PCFG §7's golden quantum). Below it the object is invalid content (Deny): mostly
    /// undeclared metadata is not the record the schema describes, even in `lenient` mode. Absent: no share required.
    #[config(min = "0", max = "1", step = "0.05")]
    pub min_valid_ratio: Option<Decimal>,
    /// The longest body record `inspect-body` accepts, in bytes; a longer one is invalid content (Deny). At most
    /// 16 KiB (WP-D2-08 §2.2), which is also the default.
    #[config(min = 1, max = 16384)]
    pub max_record_bytes: Option<u32>,
    /// The most body bytes `inspect-body` inspects; a body longer than this is never judged clean (Indeterminate, in
    /// both modes). At most 1 MiB, one window's worth. Absent: the whole window.
    #[config(min = 1, max = 1048576)]
    pub max_inspect_bytes: Option<u32>,
}

/// The package's declared error codes (`nv-stx-plugin.toml` `[[errors]]`, V12). A veto names one; it reaches the
/// operator's own-scope results only, never the S3 wire (OD-ERR-14), where the client sees `EXT_HOOK_DENIED`.
mod codes {
    /// The user metadata misses a required key, or a value has the wrong type or is outside its enum.
    pub const METADATA_SCHEMA: &str = "metadata.schema";
    /// More user metadata fields than the binding's `max_fields`.
    pub const METADATA_FIELDS: &str = "metadata.fields";
    /// A smaller share of the user metadata fields declared by the schema than the binding's `min_valid_ratio`.
    pub const METADATA_SHARE: &str = "metadata.share";
    /// A body record is not a flat JSON object matching the schema.
    pub const RECORD_SCHEMA: &str = "record.schema";
    /// A body record is longer than the binding's `max_record_bytes`.
    pub const RECORD_LENGTH: &str = "record.length";
    /// The body holds another number of records than its declared `record-count`.
    pub const RECORD_COUNT: &str = "record.count";
    /// A read of a version published without CP-007's `schema-version`.
    pub const OBJECT_UNVERSIONED: &str = "object.unversioned";
}

/// `declared / total ≥ ratio`, exactly (`declared * 10^scale ≥ mantissa * total`): never a binary float, so `0.85`
/// of 20 fields is exactly 17. No fields meet any share.
fn meets(ratio: &Decimal, declared: usize, total: usize) -> bool {
    if total == 0 {
        return true;
    }
    let lhs = i128::try_from(declared)
        .ok()
        .and_then(|d| d.checked_mul(10i128.checked_pow(ratio.scale())?));
    let rhs = i128::try_from(total)
        .ok()
        .and_then(|t| t.checked_mul(ratio.mantissa()));
    // a share the arithmetic cannot place fails closed: not met
    matches!((lhs, rhs), (Some(l), Some(r)) if l >= r)
}

/// What CP-007 makes of one object's user metadata under its binding's settings.
#[derive(Debug, PartialEq, Eq)]
enum Verdict {
    /// It matches the schema.
    Conforms,
    /// Invalid content: a Deny with its declared code ([`codes`]) and a reason naming the constraint (a schema key, a
    /// bound), never a value or a client's key.
    Invalid(&'static str, String),
    /// Unsupported content, or settings the worker cannot read: Indeterminate. Both block publication (the required
    /// gates' failure policy is `deny`).
    Unsupported(String),
}

/// The verdict on the user metadata `keys`/`get` under the binding's `settings` (canonical JSON): first the settings
/// (unreadable ones fail closed), then the field bound, the schema ([`schema::DEFAULT`]), in `strict` mode keys the
/// schema does not declare, then the share of declared fields (`min_valid_ratio`).
fn judge<'a>(
    settings: &str,
    keys: impl Iterator<Item = &'a str>,
    get: impl Fn(&str) -> Option<&'a str>,
) -> Verdict {
    let Ok(s) = Settings::from_config_json(settings) else {
        return Verdict::Unsupported("the binding's settings cannot be read".to_owned());
    };
    let keys: Vec<&str> = keys.collect();
    if let Some(max) = s.max_fields
        && keys.len() > max as usize
    {
        return Verdict::Invalid(
            codes::METADATA_FIELDS,
            format!("user metadata: at most {max} fields"),
        );
    }
    if let Err(violation) = schema::check(schema::DEFAULT, get) {
        return Verdict::Invalid(codes::METADATA_SCHEMA, violation.to_string());
    }
    let declared = keys
        .iter()
        .filter(|k| schema::DEFAULT.iter().any(|f| f.key == **k))
        .count();
    if s.mode.as_deref() == Some("strict") && declared < keys.len() {
        return Verdict::Unsupported(
            "user metadata: a key the schema does not declare (strict mode)".to_owned(),
        );
    }
    if let Some(r) = &s.min_valid_ratio
        && !meets(r, declared, keys.len())
    {
        return Verdict::Invalid(
            codes::METADATA_SHARE,
            format!("user metadata: fewer than {r} of the fields are declared by the schema"),
        );
    }
    Verdict::Conforms
}

/// Admits a PUT only when its user metadata matches CP-007's schema ([`schema::DEFAULT`]: required keys, their
/// types and an enum) under the binding's settings ([`Settings`]). A mismatch is a veto whose reason names the key and
/// the constraint, never the value; unsupported content is Indeterminate.
///
/// An admitted PUT's user metadata is recorded in the request's context (correlated state, [`state`]) for the same
/// request's `object.pre-publish`. A host that keeps no request context records nothing; one that refuses the record
/// fails the gate closed (Indeterminate), since the pre-publish gate would then miss it.
#[hook("put.admit")]
fn validate_metadata(ctx: &MetadataContext) -> Decision {
    match judge(ctx.config_json(), ctx.user_metadata_keys(), |key| {
        ctx.user_metadata(key)
    }) {
        Verdict::Conforms => record_admission(ctx),
        Verdict::Invalid(code, why) => Decision::deny_with_code(code, &why),
        Verdict::Unsupported(why) => Decision::indeterminate(&why),
    }
}

/// Stores the admitted user metadata's checkpoint under the request's correlation key (S3.8 correlated state). A
/// retried `put.admit` of the same request replaces its own record.
fn record_admission(ctx: &MetadataContext) -> Decision {
    let Some(key) = ctx.correlation_key().filter(|_| !state::known_absent()) else {
        return Decision::Continue;
    };
    let pairs = ctx
        .user_metadata_keys()
        .filter_map(|k| ctx.user_metadata(k).map(|v| (k, v)));
    let Some(checkpoint) = state::encode(pairs) else {
        return Decision::indeterminate("user metadata: a field is too long to record");
    };
    let stored = match ctx.state_compare_exchange(&key, None, &checkpoint) {
        Err(e) if e.code() == nv_stx_plugin_sdk::host::STATE_VERSION_MISMATCH => ctx
            .state_compare_exchange(&key, e.current_version(), &checkpoint)
            .map(|_| ()),
        other => other.map(|_| ()),
    };
    match stored {
        Ok(()) => Decision::Continue,
        Err(e) if state::absent(e.code()) => Decision::Continue,
        Err(_) => {
            Decision::indeterminate("the admission could not be recorded for the pre-publish gate")
        }
    }
}

/// What the request's context says about the candidate `ctx` (S3.8 correlated state).
fn admitted(ctx: &CandidateContext) -> Result<state::Admitted, Reason> {
    let pairs = ctx
        .user_metadata_keys()
        .filter_map(|k| ctx.user_metadata(k).map(|v| (k, v)));
    let Some(candidate) = state::encode(pairs) else {
        return Err(Reason::new("user metadata: a field is too long to compare"));
    };
    let Some(key) = ctx.correlation_key().filter(|_| !state::known_absent()) else {
        return Ok(state::Admitted::Unrecorded);
    };
    match ctx.state_get(&key) {
        Ok(found) => Ok(state::compare(
            found.as_ref().map(|(_, v)| v.as_slice()),
            &candidate,
        )),
        Err(e) if state::absent(e.code()) => Ok(state::Admitted::Unrecorded),
        Err(_) => Err(Reason::new(
            "the request's admission record could not be read",
        )),
    }
}

/// The final gate on the exact candidate (WP-D2-08 slice 2; required, in the `core` bundle with `put.admit`): its user
/// metadata is checked again against the same schema. A match publishes, proposing `schema-version` =
/// [`schema::SCHEMA_VERSION`], which the kernel rechecks and stores behind the binding's `x-nvstx-plugin-<binding>-`
/// prefix; a mismatch is a veto naming the key and the constraint, never the value.
///
/// Correlated state (S3.8): when this request's `put.admit` recorded what it admitted, the candidate must carry exactly
/// that user metadata, else it is not what was admitted (Indeterminate, which blocks publication). A record of an
/// unknown format, or one that cannot be read, is Indeterminate too; no record (another host, a multipart completion)
/// leaves the candidate judged on its own.
#[hook("object.pre-publish")]
fn confirm_and_version(ctx: &CandidateContext) -> Result<PrePublish, Reason> {
    match admitted(ctx) {
        Ok(state::Admitted::Same | state::Admitted::Unrecorded) => {}
        Ok(state::Admitted::Differs) => {
            return Ok(PrePublish::indeterminate(
                "user metadata: the candidate is not what put.admit admitted",
            ));
        }
        Ok(state::Admitted::UnknownFormat) => {
            return Ok(PrePublish::indeterminate(
                "the request's admission record is of an unknown format",
            ));
        }
        Err(why) => return Ok(PrePublish::indeterminate(why.as_str())),
    }
    Ok(
        match judge(ctx.config_json(), ctx.user_metadata_keys(), |key| {
            ctx.user_metadata(key)
        }) {
            Verdict::Conforms => {
                PrePublish::metadata([(schema::SCHEMA_VERSION_NAME, schema::SCHEMA_VERSION)])
            }
            Verdict::Invalid(code, why) => PrePublish::deny_with_code(code, &why),
            Verdict::Unsupported(why) => PrePublish::indeterminate(&why),
        },
    )
}

/// The optional `inspect-body` feature (WP-D2-08 slice 8): checks the PUT body's records, one flat JSON object per
/// line, against the same schema, on the first window ([`records`]; M1 bounded inspection). A mismatch is a veto
/// naming the record's line, the field and the constraint; a record longer than `max_record_bytes` is a veto too. A
/// body longer than the window or than `max_inspect_bytes`, a field the schema does not declare in `strict` mode, or
/// settings the worker cannot read are Indeterminate. Never a verdict over bytes it was not shown.
#[hook("put.inspect")]
fn inspect_records(ctx: &WindowContext<'_>) -> Decision {
    let Ok(s) = ctx.config::<Settings>() else {
        return Decision::indeterminate("the binding's settings cannot be read");
    };
    match records::judge(
        ctx.bytes(),
        ctx.offset(),
        ctx.eos(),
        s.mode.as_deref() == Some("strict"),
        records::Limits {
            max_record_bytes: s.max_record_bytes.unwrap_or(records::MAX_RECORD_BYTES),
            // the schema bounds it at 1 MiB already; never inspect more than one frame's worth
            max_inspect_bytes: s
                .max_inspect_bytes
                .map(|m| m.min(records::MAX_INSPECT_BYTES)),
        },
        ctx.user_metadata("record-count"),
    ) {
        Verdict::Conforms => Decision::Continue,
        Verdict::Invalid(code, why) => Decision::deny_with_code(code, &why),
        Verdict::Unsupported(why) => Decision::indeterminate(&why),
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
    Decision::deny_with_code(
        codes::OBJECT_UNVERSIONED,
        &format!("{}: {constraint}", schema::STORED_SCHEMA_VERSION_NAME),
    )
}

nv_stx_plugin_sdk::plugin!(
    "nv-stx-cp-007-validator",
    config = Settings,
    validate_metadata,
    confirm_and_version,
    inspect_records,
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
            Decision::deny_with_code(codes::METADATA_SCHEMA, "dataset-id: required")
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
            Decision::deny_with_code(
                codes::METADATA_SCHEMA,
                "record-count: must be a non-negative decimal integer"
            )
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
            Decision::deny_with_code(
                codes::METADATA_SCHEMA,
                "classification: must be one of public, internal, restricted"
            )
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
            Ok(PrePublish::deny_with_code(
                codes::METADATA_SCHEMA,
                "dataset-id: required"
            ))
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
            Ok(PrePublish::deny_with_code(
                codes::METADATA_SCHEMA,
                "record-count: must be a non-negative decimal integer"
            ))
        );
    }

    #[test]
    fn unit_pre_publish_deny_outside_the_enum() {
        let c = candidate(&[("dataset-id", "ds-7"), ("classification", "secret")]);
        assert_eq!(
            confirm_and_version(&c),
            Ok(PrePublish::deny_with_code(
                codes::METADATA_SCHEMA,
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
            Decision::deny_with_code(
                codes::OBJECT_UNVERSIONED,
                "x-nvstx-plugin-dev-schema-version: required"
            )
        );
    }

    #[test]
    fn unit_get_admit_deny_with_another_schema_version() {
        let c = ctx("get.admit", &[("x-nvstx-plugin-dev-schema-version", "2")]);
        assert_eq!(
            deny_unversioned_read(&c),
            Decision::deny_with_code(
                codes::OBJECT_UNVERSIONED,
                "x-nvstx-plugin-dev-schema-version: must be 1"
            )
        );
    }

    /// The verdict on `metadata` under `settings`, as both required gates take it.
    fn judged(settings: &str, metadata: &[(&str, &str)]) -> Verdict {
        let md: BTreeMap<&str, &str> = metadata.iter().copied().collect();
        judge(settings, md.keys().copied(), |k| md.get(k).copied())
    }

    const VALID: [(&str, &str); 2] = [("dataset-id", "ds-7"), ("classification", "public")];

    /// WP-D2-08 task 1: the binding's settings. `{}` keeps the defaults (lenient, no field bound); `strict` makes a key
    /// the schema does not declare unsupported (Indeterminate); `max_fields` makes more fields invalid (Deny); settings
    /// the worker cannot read fail closed (Indeterminate). No reason carries a client's key or value.
    #[test]
    fn unit_settings_choose_the_mode_and_the_field_bound() {
        let extra = [VALID[0], VALID[1], ("zz-client-key", "zz-value")];
        // ALLOW: the defaults and lenient ignore an undeclared key; strict admits declared keys only
        assert_eq!(judged("{}", &extra), Verdict::Conforms);
        assert_eq!(judged(r#"{"mode":"lenient"}"#, &extra), Verdict::Conforms);
        assert_eq!(judged(r#"{"mode":"strict"}"#, &VALID), Verdict::Conforms);
        assert_eq!(judged(r#"{"max_fields":2}"#, &VALID), Verdict::Conforms);
        // DENY: strict refuses the undeclared key as unsupported; the bound refuses a third field as invalid
        let strict = judged(r#"{"max_fields":3,"mode":"strict"}"#, &extra);
        assert!(
            matches!(&strict, Verdict::Unsupported(w) if w.contains("strict")),
            "{strict:?}"
        );
        assert_eq!(
            judged(r#"{"max_fields":2}"#, &extra),
            Verdict::Invalid(
                codes::METADATA_FIELDS,
                "user metadata: at most 2 fields".to_owned()
            )
        );
        // the schema still applies under any settings
        assert_eq!(
            judged(r#"{"mode":"lenient"}"#, &[VALID[0]]),
            Verdict::Invalid(
                codes::METADATA_SCHEMA,
                "classification: required".to_owned()
            )
        );
        // settings the worker cannot read (outside the enum, below the bound, an undeclared setting) fail closed
        for bad in [
            r#"{"mode":"loose"}"#,
            r#"{"max_fields":0}"#,
            r#"{"other":1}"#,
        ] {
            assert_eq!(
                judged(bad, &VALID),
                Verdict::Unsupported("the binding's settings cannot be read".to_owned()),
                "{bad}"
            );
        }
        for v in [strict, judged(r#"{"max_fields":2}"#, &extra)] {
            assert!(
                !format!("{v:?}").contains("zz-"),
                "no client key or value: {v:?}"
            );
        }
    }

    /// S3.8 limits. ALLOW: the bounds themselves are accepted, and absent limits keep the defaults (16 KiB records,
    /// the whole window). DENY: zero, or one more than 16 KiB records or 1 MiB inspected, is refused when the binding
    /// is written, never clamped (the body checks are in `records`).
    #[test]
    fn unit_settings_bound_the_inspection_limits() {
        let s =
            Settings::from_config_json(r#"{"max_record_bytes":16384,"max_inspect_bytes":1048576}"#)
                .unwrap();
        assert_eq!(
            (s.max_record_bytes, s.max_inspect_bytes),
            (
                Some(records::MAX_RECORD_BYTES),
                Some(records::MAX_INSPECT_BYTES)
            )
        );
        let s = Settings::from_config_json("{}").unwrap();
        assert_eq!((s.max_record_bytes, s.max_inspect_bytes), (None, None));
        for bad in [
            r#"{"max_record_bytes":0}"#,
            r#"{"max_record_bytes":16385}"#,
            r#"{"max_inspect_bytes":0}"#,
            r#"{"max_inspect_bytes":1048577}"#,
        ] {
            assert!(Settings::from_config_json(bad).is_err(), "{bad}");
        }
    }

    /// The `#[config]` schema `pack` ships for CP-007's settings.
    #[test]
    fn unit_settings_schema_is_the_declared_subset() {
        assert_eq!(
            Settings::SCHEMA,
            r#"{"additionalProperties":false,"properties":{"max_fields":{"maximum":64,"minimum":1,"type":"integer"},"max_inspect_bytes":{"maximum":1048576,"minimum":1,"type":"integer"},"max_record_bytes":{"maximum":16384,"minimum":1,"type":"integer"},"min_valid_ratio":{"maxLength":4,"type":"string","x-nv-stx-exact-number":{"kind":"decimal","maximum":"1","minimum":"0","step":"0.05","step_base":"0"}},"mode":{"enum":["strict","lenient"],"maxLength":7,"type":"string"}},"type":"object"}"#
        );
    }

    /// WP-D2-08 task 1, the decimal step field: `min_valid_ratio` is read exactly (PCFG §7's golden `0.85` on a `0.05`
    /// quantum) and bounds the share of declared user metadata fields. ALLOW at and above the share, DENY below it;
    /// a value off the step, non-canonical or a JSON number is unreadable settings (Indeterminate, fail closed).
    #[test]
    fn unit_settings_min_valid_ratio_is_an_exact_share() {
        let extra = |n: usize| -> Vec<(String, String)> {
            (0..n)
                .map(|i| (format!("zz-k{i}"), "zz-v".to_owned()))
                .collect()
        };
        let judged_n = |settings: &str, undeclared: usize| {
            let mut md: Vec<(String, String)> = VALID
                .iter()
                .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                .collect();
            md.extend(extra(undeclared));
            let pairs: Vec<(&str, &str)> =
                md.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
            judged(settings, &pairs)
        };
        // ALLOW: 2 declared of 2; exactly 0.5 (2 of 4) at a share of 0.5; 2 of 3 at 0.65
        assert_eq!(
            judged_n(r#"{"min_valid_ratio":"0.85"}"#, 0),
            Verdict::Conforms
        );
        assert_eq!(
            judged_n(r#"{"min_valid_ratio":"0.5"}"#, 2),
            Verdict::Conforms
        );
        assert_eq!(
            judged_n(r#"{"min_valid_ratio":"0.65"}"#, 1),
            Verdict::Conforms
        );
        assert_eq!(
            judged_n(r#"{"min_valid_ratio":"0"}"#, 30),
            Verdict::Conforms
        );
        // DENY: 2 of 3 is below 0.85; 2 of 5 below 0.5; the reason names the share, never a key or value
        let below = judged_n(r#"{"min_valid_ratio":"0.85"}"#, 1);
        assert_eq!(
            below,
            Verdict::Invalid(
                codes::METADATA_SHARE,
                "user metadata: fewer than 0.85 of the fields are declared by the schema"
                    .to_owned()
            )
        );
        assert!(!format!("{below:?}").contains("zz-"), "{below:?}");
        assert!(matches!(
            judged_n(r#"{"min_valid_ratio":"0.5"}"#, 3),
            Verdict::Invalid(codes::METADATA_SHARE, _)
        ));
        // exact: 17 of 20 meets 0.85, 16 of 20 does not
        let r = Decimal::parse("0.85").unwrap();
        assert!(meets(&r, 17, 20));
        assert!(!meets(&r, 16, 20));
        assert!(meets(&r, 0, 0));
        // unreadable settings fail closed
        for bad in [
            r#"{"min_valid_ratio":"0.84"}"#,
            r#"{"min_valid_ratio":"0.850"}"#,
            r#"{"min_valid_ratio":"1.05"}"#,
            r#"{"min_valid_ratio":0.85}"#,
        ] {
            assert_eq!(
                judged_n(bad, 0),
                Verdict::Unsupported("the binding's settings cannot be read".to_owned()),
                "{bad}"
            );
        }
    }
}
