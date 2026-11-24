//! `scenario.toml` v1 (WP-D1-09 task 1; `src/scenario/mod.rs`): the shipped scenario parses, and every table refuses
//! what v1 does not define. Each DENY edits the shipped text, so the PRESERVE (it parses) is the same fixture.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use nv_stx_scenarios::scenario::{
    BodyExpect, InflightOp, Method, Op, Probe, Scenario, fill, object_index, object_index_for,
};
use std::path::Path;

const SHIPPED: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/s3/put-get-head-delete/scenario.toml"
);
const KEY: &str = "scenarios/s3/put-get-head-delete/object-1";

fn shipped() -> String {
    std::fs::read_to_string(SHIPPED).unwrap()
}

/// The shipped text with `from` replaced once by `to`; the edit must land.
fn edited(from: &str, to: &str) -> String {
    let t = shipped();
    assert!(
        t.contains(from),
        "fixture drift: `{from}` is not in the shipped scenario"
    );
    t.replacen(from, to, 1)
}

fn refused(text: &str, why: &str) {
    match Scenario::parse(text) {
        Ok(_) => panic!("accepted, expected a refusal mentioning `{why}`"),
        Err(e) => assert!(e.contains(why), "refused for `{e}`, expected `{why}`"),
    }
}

#[test]
fn the_shipped_scenario_parses() {
    let sc = Scenario::load(Path::new(SHIPPED)).unwrap();
    assert_eq!(
        (sc.code.as_str(), sc.name.as_str(), sc.seed),
        ("s3", "put-get-head-delete", 20261109)
    );
    assert_eq!(sc.health.probes, [Probe::S3EndpointReachable]);
    let ops: Vec<Op> = sc.steps.iter().map(|s| s.op).collect();
    assert_eq!(
        ops,
        [Op::Put, Op::Get, Op::Head, Op::List, Op::Delete, Op::Head]
    );
    assert_eq!(sc.steps[0].size, Some(1 << 20), "a 1 MiB put");
    assert_eq!(sc.steps[1].expected_body(), Some(BodyExpect::SameAsPut));
    assert_eq!(sc.put_size_before(1, KEY), Some(1 << 20));
    let statuses: Vec<u16> = sc.steps.iter().map(|s| s.expected_status()).collect();
    assert_eq!(
        statuses,
        [200, 200, 200, 200, 204, 404],
        "defaults and explicit expects"
    );
}

#[test]
fn an_unknown_field_is_refused() {
    // PRESERVE: the unedited fixture parses
    Scenario::parse(&shipped()).unwrap();
    refused(
        &edited("seed    =", "colour = \"red\"\nseed    ="),
        "unknown field `colour`",
    );
    refused(
        &edited("probes = [", "pre = []\nprobes = ["),
        "unknown field `pre`",
    );
    refused(
        &edited("size = 1048576", "size = 1048576\ntimeout_s = 3"),
        "unknown field `timeout_s`",
    );
    refused(
        &edited(
            "expect = { status = 204 }",
            "expect = { status = 204, etag = \"x\" }",
        ),
        "unknown field `etag`",
    );
}

#[test]
fn a_missing_or_wrong_schema_is_refused() {
    refused(
        &edited("schema  = \"nv-stx.scenario.v1\"\n", ""),
        "no `schema`",
    );
    refused(
        &edited("\"nv-stx.scenario.v1\"", "\"nv-stx.scenario.v2\""),
        "is not \"nv-stx.scenario.v1\"",
    );
    refused(
        &edited("\"nv-stx.scenario.v1\"", "1"),
        "schema is a integer, not \"nv-stx.scenario.v1\"",
    );
    // a later version is refused for its schema, never half-read: its new field is not what is reported
    let v2 = edited("\"nv-stx.scenario.v1\"", "\"nv-stx.scenario.v2\"").replacen(
        "seed    =",
        "repeat = 3\nseed    =",
        1,
    );
    refused(&v2, "is not \"nv-stx.scenario.v1\"");
}

#[test]
fn an_unknown_op_is_refused() {
    refused(
        &edited("op     = \"delete\"", "op     = \"copy\""),
        "unknown variant `copy`",
    );
    refused(
        &edited(
            "probes = [\"s3-endpoint-reachable\"]",
            "probes = [\"card-ssh\"]",
        ),
        "unknown variant `card-ssh`",
    );
    refused(
        &edited("body = \"same-as-put\"", "body = \"empty\""),
        "unknown variant `empty`",
    );
}

#[test]
fn the_rules_serde_cannot_express_are_enforced() {
    refused(&edited("size = 1048576", ""), "a put needs `size`");
    refused(
        &edited("op  = \"list\"", "op  = \"list\"\nsize = 1"),
        "`size` is for put and mpu-part only",
    );
    refused(
        &edited("probes = [\"s3-endpoint-reachable\"]", "probes = []"),
        "probes is empty",
    );
    refused(
        &edited("code    = \"s3\"", "code    = \"S3\""),
        "code `S3` is not a seam code",
    );
    // the pre-layout family name: a seam code has no hyphen (per SEAM-01 §3.19)
    refused(
        &edited("code    = \"s3\"", "code    = \"s3-basic\""),
        "code `s3-basic` is not a seam code",
    );
    refused(
        &edited(
            "key  = \"scenarios/s3/put-get-head-delete/object-1\"",
            "key  = \"../escape\"",
        ),
        "step 1: key `../escape`",
    );
    refused(
        &edited(
            "key    = \"scenarios/s3/put-get-head-delete/object-1\"\nexpect = { status = 200",
            "key    = \"/abs\"\nexpect = { status = 200",
        ),
        "key `/abs`",
    );
    refused(
        &edited(
            "expect = { status = 204 }",
            "expect = { status = 204, body = \"same-as-put\" }",
        ),
        "is for get only",
    );
    // a get that expects the PUT's bytes needs an earlier put of the same key
    let other = edited(
        "key    = \"scenarios/s3/put-get-head-delete/object-1\"\nexpect = { status = 200",
        "key    = \"scenarios/other\"\nexpect = { status = 200",
    );
    refused(&other, "no earlier put of `scenarios/other`");
    refused(
        &edited("expect = { status = 404 }", "expect = { status = 999 }"),
        "not an HTTP status",
    );
}

#[test]
fn object_bytes_follow_seed_and_key_only() {
    assert_eq!(object_index(KEY), object_index(KEY));
    assert_ne!(object_index(KEY), object_index("scenarios/other"));
}

/// A scratch copy of the shipped text at `<root>/<code_dir>/<name_dir>/scenario.toml`.
fn placed(tag: &str, code_dir: &str, name_dir: &str) -> (std::path::PathBuf, std::path::PathBuf) {
    let root = std::env::temp_dir().join(format!(
        "nvstx-scenario-format-{}-{tag}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&root);
    let dir = root.join(code_dir).join(name_dir);
    std::fs::create_dir_all(&dir).unwrap();
    let file = dir.join("scenario.toml");
    std::fs::write(&file, shipped()).unwrap();
    (root, file)
}

#[test]
fn a_scenario_must_sit_in_its_seam_directory() {
    // PRESERVE: the same text at <code>/<name>/scenario.toml loads
    let (root, ok) = placed("ok", "s3", "put-get-head-delete");
    Scenario::load(&ok).unwrap();
    let _ = std::fs::remove_dir_all(&root);
    // DENY: another seam directory, the pre-layout `scenarios/s3-basic/` family directory, another scenario directory
    for (tag, code_dir, name_dir, why) in [
        (
            "ws",
            "ws",
            "put-get-head-delete",
            "code `s3` is not its seam directory `ws`",
        ),
        (
            "family",
            "s3-basic",
            "put-get-head-delete",
            "code `s3` is not its seam directory `s3-basic`",
        ),
        (
            "name",
            "s3",
            "other",
            "name `put-get-head-delete` is not its directory `other`",
        ),
    ] {
        let (root, file) = placed(tag, code_dir, name_dir);
        match Scenario::load(&file) {
            Ok(_) => panic!("{tag}: accepted, expected `{why}`"),
            Err(e) => assert!(
                e.contains(why),
                "{tag}: refused for `{e}`, expected `{why}`"
            ),
        }
        let _ = std::fs::remove_dir_all(&root);
    }
    // DENY: a file not named scenario.toml
    let (root, file) = placed("file", "s3", "put-get-head-delete");
    let renamed = file.with_file_name("other.toml");
    std::fs::rename(&file, &renamed).unwrap();
    let e = Scenario::load(&renamed).unwrap_err();
    assert!(e.contains("not named scenario.toml"), "{e}");
    let _ = std::fs::remove_dir_all(&root);
}

/// The seam codes, lower case, read from the seam registry (`PLANS/architecture/seams/README.md`, rows
/// `| [SEAM-NN](...) (CODE) |`): an oracle independent of the scenario files and of the parser.
fn registry_codes() -> std::collections::BTreeMap<String, String> {
    let text = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../PLANS/architecture/seams/README.md"
    ))
    .unwrap();
    let mut codes = std::collections::BTreeMap::new();
    for line in text.lines() {
        let Some(rest) = line.strip_prefix("| [SEAM-") else {
            continue;
        };
        let (Some(num), Some(code)) = (
            rest.get(..2),
            rest.split_once(") (")
                .and_then(|(_, r)| r.split_once(')'))
                .map(|(c, _)| c),
        ) else {
            continue;
        };
        codes.insert(format!("SEAM-{num}"), code.to_ascii_lowercase());
    }
    codes
}

#[test]
fn every_shipped_scenario_sits_under_a_registered_seam_code() {
    let codes = registry_codes();
    assert_eq!(
        codes.len(),
        26,
        "the registry lists SEAM-01..SEAM-26: {codes:?}"
    );
    assert_eq!(codes["SEAM-07"], "s3", "SEAM-07's code");
    assert_eq!(codes["SEAM-01"], "ws");
    // no seam directory can shadow what cargo or this crate treat specially under tests/scenarios/
    for reserved in [
        "src", "tests", "examples", "benches", "fixtures", "target", "build",
    ] {
        assert!(
            !codes.values().any(|c| c == reserved),
            "seam code `{reserved}` collides with a cargo or crate directory"
        );
    }
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut found = Vec::new();
    for seam_dir in std::fs::read_dir(root).unwrap() {
        let seam_dir = seam_dir.unwrap().path();
        if !seam_dir.is_dir() {
            continue;
        }
        for sc_dir in std::fs::read_dir(&seam_dir).unwrap() {
            let file = sc_dir.unwrap().path().join("scenario.toml");
            if !file.is_file() {
                continue;
            }
            let sc = Scenario::load(&file).unwrap();
            assert!(
                codes.values().any(|c| *c == sc.code),
                "{}: code `{}` is no seam's code",
                file.display(),
                sc.code
            );
            found.push(format!("{}/{}", sc.code, sc.name));
        }
    }
    assert!(
        found.contains(&"s3/put-get-head-delete".to_owned()),
        "the shipped scenario was not discovered: {found:?}"
    );
    assert!(
        found.contains(&"s3/two-namespace-isolation".to_owned()),
        "the isolation scenario was not discovered: {found:?}"
    );
    assert!(
        found.contains(&"s3/two-namespace-upload-id-replay".to_owned()),
        "the S5.11 upload-ID replay scenario was not discovered: {found:?}"
    );
    assert!(
        found.contains(&"lk/single-member-race".to_owned()),
        "the writer-lock race scenario was not discovered: {found:?}"
    );
    assert!(
        found.contains(&"lk/single-member-mpu".to_owned()),
        "the writer-lock multipart scenario was not discovered: {found:?}"
    );
    assert!(
        found.contains(&"io/storage-restart-read-back".to_owned()),
        "the tier-B example was not discovered: {found:?}"
    );
    assert!(
        found.contains(&"ext/plugin-binding-lifecycle".to_owned()),
        "the plugin-binding configuration scenario was not discovered: {found:?}"
    );
    assert!(
        found.contains(&"ext/receipts-required-gates".to_owned()),
        "the S3.3 required-gate scenario was not discovered: {found:?}"
    );
    assert!(
        found.contains(&"s3/ctl-s3-verbs".to_owned()),
        "the S2.19 slice 15 S3-verbs scenario was not discovered: {found:?}"
    );
}

/// S2.19 slice 15 (iii), XO ruling (D): the shipped `s3/ctl-s3-verbs` is tier-B and, for each of the nine S3-served
/// verbs (every allowlisted `grant`/`s3` command, `ctl::is_s3_command`, an oracle independent of this file), has an
/// ALLOW row (exit 0, the owner `a`) and the DENY rows (a) unknown key and bad signature (403 InvalidAccessKeyId /
/// SignatureDoesNotMatch, exit 4), (b) the non-owner (403 AccessDenied, exit 4) and (c) B's key on A's endpoint (403
/// InvalidAccessKeyId, exit 4); every verb that names an existing record or bucket (all but `identity-mappings list`
/// and `set`) has (c2) B on its own endpoint concealed and (d) an absent one concealed (exit 5), and
/// `identity-mappings set` has (e) (exit 6). Every DENY
/// is a negative assertion with an explicit exit and guard; every ALLOW's actor is `a`.
#[test]
fn the_s3_verbs_scenario_has_allow_and_deny_rows_per_verb() {
    use nv_stx_scenarios::scenario::ctl;
    let sc = Scenario::load(Path::new(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/s3/ctl-s3-verbs/scenario.toml"
    )))
    .unwrap();
    assert_eq!(
        (sc.code.as_str(), sc.class),
        ("s3", Some(nv_stx_scenarios::scenario::Class::TierB))
    );
    let verbs: Vec<&[&str]> = ctl::ALLOWED
        .iter()
        .copied()
        .filter(|w| ctl::is_s3_command(w))
        .collect();
    assert_eq!(verbs.len(), 9);
    /// (verb words, actor, via, exit, guard) of one ctl step.
    type Row<'a> = (Vec<&'a str>, &'a str, Option<&'a str>, i32, Option<&'a str>);
    let rows: Vec<Row<'_>> = sc
        .steps
        .iter()
        .filter(|s| s.op == Op::Ctl)
        .map(|s| {
            let (w, _) = ctl::command(s.ctl.as_deref().unwrap()).unwrap();
            assert!(ctl::is_s3_command(w), "{w:?} is not an S3 verb");
            let actor = s.actor.as_deref().expect("every ctl step names its actor");
            (
                w.to_vec(),
                actor,
                s.via.as_deref(),
                ctl::expected_exit(s),
                s.negative.as_ref().map(|n| n.guard.as_str()),
            )
        })
        .collect();
    for (w, actor, _, exit, guard) in &rows {
        assert_eq!(
            *exit == 0,
            guard.is_none(),
            "{w:?}: a DENY row (exit {exit}) is a negative step with a guard, an ALLOW one is not"
        );
        if guard.is_none() {
            assert_eq!(*actor, "a", "{w:?}: an ALLOW row is the owner's");
        }
    }
    let has = |w: &[&str], actor: &str, via: Option<&str>, exit: i32, guard: Option<&str>| {
        rows.iter()
            .any(|r| r.0 == w && r.1 == actor && r.2 == via && r.3 == exit && r.4 == guard)
    };
    for w in verbs {
        let name = w.join(" ");
        assert!(has(w, "a", None, 0, None), "{name}: ALLOW");
        assert!(
            has(w, "x", None, 4, Some("InvalidAccessKeyId")),
            "{name}: (a) unknown key"
        );
        assert!(
            has(w, "s", None, 4, Some("SignatureDoesNotMatch")),
            "{name}: (a) bad signature"
        );
        assert!(
            has(w, "n", None, 4, Some("AccessDenied")),
            "{name}: (b) non-owner"
        );
        assert!(
            has(w, "b", Some("a"), 4, Some("InvalidAccessKeyId")),
            "{name}: (c) B on A"
        );
        // `list` names no record, and `set` creates one in the endpoint's own namespace: neither has a concealed row
        if !matches!(
            name.as_str(),
            "s3 identity-mappings list" | "s3 identity-mappings set"
        ) {
            let concealed = |actor: &str| {
                has(w, actor, None, 5, Some("NoSuchKey"))
                    || has(w, actor, None, 5, Some("NoSuchBucket"))
            };
            assert!(
                concealed("b"),
                "{name}: (c2) B on its own endpoint, concealed"
            );
            assert!(
                concealed("a"),
                "{name}: (d) absent record or bucket, concealed"
            );
        }
    }
    assert!(has(
        &["s3", "identity-mappings", "set"],
        "a",
        None,
        6,
        Some("BucketAlreadyOwnedByYou")
    ));
}

/// The shipped S3.3 required-gate scenario (SEAM-16 code `ext`): an install, a bind with a required sync `put.admit`
/// subscription, the allowed PUT with CP-007's metadata, its read-back, the denied PUT without `dataset-id` paired with
/// the allowed one and guarded by `AccessDenied` (403), a HEAD that finds nothing, and the delete.
#[test]
fn the_required_gate_scenario_parses() {
    let sc = Scenario::load(Path::new(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/ext/receipts-required-gates/scenario.toml"
    )))
    .unwrap();
    assert_eq!((sc.code.as_str(), sc.class), ("ext", None));
    let ops: Vec<(&str, Op)> = sc
        .steps
        .iter()
        .map(|s| (s.id.as_deref().unwrap(), s.op))
        .collect();
    assert_eq!(
        ops,
        [
            ("install", Op::Mgmt),
            ("bind", Op::Mgmt),
            ("put-allowed", Op::Put),
            ("get-allowed", Op::Get),
            ("put-denied", Op::Put),
            ("head-denied", Op::Head),
            ("delete-allowed", Op::Delete),
        ]
    );
    let s = &sc.steps;
    assert_eq!(
        s[0].path.as_deref(),
        Some("/v1/tenants/{tenant_id}/plugin-installations")
    );
    assert_eq!(
        s[0].save.get("installation_id").map(String::as_str),
        Some("/installation_id")
    );
    assert_eq!(
        s[1].path.as_deref(),
        Some("/v1/namespaces/{namespace_id}/buckets/{bucket_id}/plugin-bindings")
    );
    assert!(s[0].idempotency_key.is_some() && s[1].idempotency_key.is_some());
    assert!(s[0].if_match.is_none() && s[1].if_match.is_none());
    let sub = &s[1].body.as_ref().unwrap()["subscriptions"][0];
    assert_eq!(
        sub,
        &serde_json::json!({ "hook": "put.admit", "mode": "sync", "required": true, "deadline_ms": 2000 })
    );
    assert_eq!(
        s[1].body.as_ref().unwrap()["installation_id"],
        "{installation_id}"
    );
    assert_eq!(
        s[2].meta.get("dataset-id").map(String::as_str),
        Some("ds-7")
    );
    assert_eq!(s[2].expected_status(), 200);
    assert!(!s[4].meta.contains_key("dataset-id") && !s[4].meta.is_empty());
    let neg = s[4].negative.as_ref().unwrap();
    assert_eq!(
        (
            neg.paired_positive.as_str(),
            neg.guard.as_str(),
            s[4].expected_status()
        ),
        ("put-allowed", "AccessDenied", 403)
    );
    assert_eq!(
        neg.falsified_by,
        nv_stx_scenarios::scenario::NegativeFalsification::DeliberateOmission
    );
    assert_eq!(
        (s[5].key.as_deref(), s[5].expected_status()),
        (s[4].key.as_deref(), 404)
    );
    assert_eq!(s[6].key, s[2].key);
    // the bind alone carries the precondition: the binding is active, with its own absent reason
    let pre = s[1].precondition.as_ref().unwrap();
    assert_eq!(
        pre.json.get("/effective_state").map(String::as_str),
        Some("active")
    );
    assert_eq!(pre.json.len(), 1);
    assert_eq!(
        pre.reason,
        "binding not active (pending: staged release != CP-007 digest)"
    );
    assert!(pre.absent.as_deref().unwrap().contains("#2919"));
    assert!(s.iter().filter(|x| x.precondition.is_some()).count() == 1);
}

/// The tier-B class's failpoint rule names a failpoint by its owning seam's code (SEAM-17 §3.18.6): its code list is
/// exactly the registry's, read independently of it.
#[test]
fn the_failpoint_seam_codes_are_the_registry_codes() {
    let registry: std::collections::BTreeSet<String> = registry_codes().into_values().collect();
    let ours: std::collections::BTreeSet<String> = nv_stx_scenarios::scenario::SEAM_CODES
        .iter()
        .map(|c| (*c).to_owned())
        .collect();
    assert_eq!(ours, registry);
}

/// The shipped tier-B example: class tier-b, two os-service faults on one target that restore what they change, each
/// with a precheck naming the passing GET before them, and only public `/v1` management routes.
#[test]
fn the_tier_b_example_parses() {
    use nv_stx_scenarios::scenario::{Class, FaultAction, FaultController};
    let sc = Scenario::load(Path::new(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/io/storage-restart-read-back/scenario.toml"
    )))
    .unwrap();
    assert_eq!(sc.class, Some(Class::TierB));
    let faults: Vec<_> = sc.steps.iter().filter(|s| s.op == Op::Fault).collect();
    assert_eq!(
        faults
            .iter()
            .map(|s| (s.controller, s.action))
            .collect::<Vec<_>>(),
        [
            (Some(FaultController::OsService), Some(FaultAction::Stop)),
            (Some(FaultController::OsService), Some(FaultAction::Start))
        ]
    );
    for f in &faults {
        let pre = f.positive_precheck.as_ref().unwrap();
        assert_eq!(pre.step, "get-before");
    }
    assert!(sc.tier_b_errors().is_empty());
    for s in sc.steps.iter().filter(|s| s.op == Op::Mgmt) {
        assert!(s.path.as_deref().unwrap().starts_with("/v1/"));
    }
}

// Actors, `via`, `id` and `negative` (WP-D3-01 task 3). Each DENY edits the shipped isolation scenario, so the PRESERVE
// (it parses) is the same fixture.

const ISOLATION: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/s3/two-namespace-isolation/scenario.toml"
);
const ISO_KEY: &str = "scenarios/s3/two-namespace-isolation/object-1";

/// The isolation scenario's text with `from` replaced once by `to`; the edit must land.
fn iso_edited(from: &str, to: &str) -> String {
    let t = std::fs::read_to_string(ISOLATION).unwrap();
    assert!(
        t.contains(from),
        "fixture drift: `{from}` is not in the isolation scenario"
    );
    t.replacen(from, to, 1)
}

#[test]
fn the_isolation_scenario_parses() {
    let sc = Scenario::load(Path::new(ISOLATION)).unwrap();
    let actors: Vec<&str> = sc.actors.iter().map(|a| a.name.as_str()).collect();
    assert_eq!(actors, ["a", "b"]);
    let who: Vec<(Option<&str>, Option<&str>)> = sc
        .steps
        .iter()
        .map(|s| (s.actor.as_deref(), s.endpoint_actor()))
        .collect();
    assert_eq!(
        who[5],
        (Some("a"), Some("b")),
        "a's credential, b's endpoint"
    );
    assert_eq!(who[6], (Some("b"), Some("a")));
    assert_eq!(who[0], (Some("a"), Some("a")), "via defaults to the actor");
    let negatives: Vec<(usize, &str, &str)> = sc
        .steps
        .iter()
        .enumerate()
        .filter_map(|(i, s)| {
            s.negative
                .as_ref()
                .map(|n| (i + 1, n.paired_positive.as_str(), n.guard.as_str()))
        })
        .collect();
    assert_eq!(
        negatives,
        [
            (6, "a-own", "InvalidAccessKeyId"),
            (7, "b-own", "InvalidAccessKeyId"),
            (10, "b-own", "NoSuchKey")
        ]
    );
    let statuses: Vec<u16> = sc.steps.iter().map(|s| s.expected_status()).collect();
    assert_eq!(
        statuses,
        [200, 200, 200, 200, 200, 403, 403, 204, 200, 404, 204]
    );
    // `same-as-put` is the latest earlier put of the key by the same actor
    assert_eq!(sc.put_size_before(2, ISO_KEY), Some(65536));
    assert_eq!(sc.steps[2].assertion_id(3), "a-own");
    assert_eq!(sc.steps[4].assertion_id(5), "step-5-list");
}

#[test]
fn actor_via_id_and_negative_rules_are_enforced() {
    // PRESERVE: the unedited fixture parses
    Scenario::parse(&std::fs::read_to_string(ISOLATION).unwrap()).unwrap();
    refused(
        &iso_edited(
            "actor  = \"a\"\nid     = \"a-own\"",
            "actor  = \"c\"\nid     = \"a-own\"",
        ),
        "step 3: actor `c` is not a declared [[actor]]",
    );
    refused(
        &iso_edited("via      = \"b\"", "via      = \"z\""),
        "step 6: via `z` is not a declared [[actor]]",
    );
    refused(
        &iso_edited(
            "[[step]]\nactor = \"a\"\nop    = \"put\"",
            "[[step]]\nop    = \"put\"",
        ),
        "step 1: [[actor]] is declared, so the step names its `actor`",
    );
    refused(
        &iso_edited("[[actor]]\nname = \"b\"", "[[actor]]\nname = \"a\""),
        "actor `a` is declared twice",
    );
    refused(
        &iso_edited("id     = \"b-own\"", "id     = \"a-own\""),
        "step 4: id `a-own` is used twice",
    );
    refused(
        &iso_edited("id     = \"a-own\"", "id     = \"step-3-get\""),
        "starts with `step-`",
    );
    // a negative needs an earlier positive pair
    refused(
        &iso_edited(
            "paired_positive = \"a-own\"",
            "paired_positive = \"a-after\"",
        ),
        "step 6: paired_positive `a-after` is no earlier step's id",
    );
    refused(
        &iso_edited(
            "paired_positive = \"b-own\", pairing = \"denied-vs-permitted-same-fixture\", guard = \"NoSuchKey\"",
            "paired_positive = \"a-cred-on-b\", pairing = \"denied-vs-permitted-same-fixture\", guard = \"NoSuchKey\"",
        ),
        "step 10: paired_positive `a-cred-on-b` is a negative step, not a positive one",
    );
    // a negative step expects a refusal: an explicit non-2xx status
    refused(
        &iso_edited(
            "expect   = { status = 403 }\nnegative = { paired_positive = \"a-own\"",
            "expect   = { status = 200 }\nnegative = { paired_positive = \"a-own\"",
        ),
        "step 6: a negative step needs an explicit expect.status that is not 2xx",
    );
    refused(
        &iso_edited(
            "expect   = { status = 403 }\nnegative = { paired_positive = \"a-own\"",
            "negative = { paired_positive = \"a-own\"",
        ),
        "step 6: a negative step needs an explicit expect.status that is not 2xx",
    );
    refused(
        &iso_edited("guard = \"InvalidAccessKeyId\"", "guard = \"ACCEPTED\""),
        "step 6: guard `ACCEPTED` is not an error code",
    );
    refused(
        &iso_edited(
            "pairing = \"denied-vs-permitted-same-fixture\"",
            "pairing = \"injected-failure-vs-intact-round-trip\"",
        ),
        "unknown variant `injected-failure-vs-intact-round-trip`",
    );
    // no [[actor]] declared: a step cannot name one
    refused(
        &edited("op   = \"put\"", "actor = \"a\"\nop   = \"put\""),
        "step 1: `actor` names `a` but no [[actor]] is declared",
    );
}

#[test]
fn object_bytes_differ_per_actor_and_stay_unchanged_without_actors() {
    let (a, b) = (
        object_index_for(Some("a"), ISO_KEY),
        object_index_for(Some("b"), ISO_KEY),
    );
    assert_ne!(
        a, b,
        "the same key in two actors' namespaces has different bytes"
    );
    assert_eq!(
        a,
        object_index_for(Some("a"), ISO_KEY),
        "and is deterministic"
    );
    assert_ne!(a, object_index(ISO_KEY));
    // without actors, the index is the pre-actor one (the shipped scenario's bytes are unchanged)
    assert_eq!(object_index_for(None, KEY), object_index(KEY));
    // the documented derivation, recomputed independently of `object_index_for`
    let d = aws_lc_rs::digest::digest(
        &aws_lc_rs::digest::SHA256,
        b"a\0scenarios/s3/two-namespace-isolation/object-1",
    );
    assert_eq!(a, u64::from_le_bytes(d.as_ref()[..8].try_into().unwrap()));
}

// `mgmt` steps (S2.9 part A). Each DENY edits this fixture, so the PRESERVE (it parses) is the same text.

const MGMT: &str = r#"schema  = "nv-stx.scenario.v1"
code    = "mgt"
name    = "plugin-installation"
seed    = 1
purpose = "a plugin installation is created and read back"

[health]
probes = ["s3-endpoint-reachable"]

[[step]]
id              = "install"
op              = "mgmt"
method          = "POST"
path            = "/v1/tenants/{tenant}/plugin-installations"
body            = { plugin = "{plugin}", settings = { level = 3, tags = ["a-{plugin}"] } }
idempotency_key = "install-{plugin}"
expect          = { status = 201, json = { "/plugin" = "{plugin}" } }
save            = { installation = "/id" }

[[step]]
op       = "mgmt"
method   = "PATCH"
path     = "/v1/tenants/{tenant}/plugin-installations/{installation}"
if_match = '"1"'
body     = { settings = {} }
expect   = { status = 422, code = "validation_failed", pointer = "/settings" }

[[step]]
op  = "head"
key = "scenarios/mgt/object-1"
expect = { status = 404 }
"#;

/// The mgmt fixture with `from` replaced once by `to`; the edit must land.
fn mgmt_edited(from: &str, to: &str) -> String {
    assert!(
        MGMT.contains(from),
        "fixture drift: `{from}` is not in the mgmt fixture"
    );
    MGMT.replacen(from, to, 1)
}

#[test]
fn a_mgmt_step_parses() {
    let sc = Scenario::parse(MGMT).unwrap();
    let s = &sc.steps[0];
    assert_eq!(
        (s.op, s.method, s.path.as_deref(), s.key.as_deref()),
        (
            Op::Mgmt,
            Some(Method::Post),
            Some("/v1/tenants/{tenant}/plugin-installations"),
            None
        )
    );
    assert_eq!(
        s.body,
        Some(
            serde_json::json!({ "plugin": "{plugin}", "settings": { "level": 3, "tags": ["a-{plugin}"] } })
        )
    );
    assert_eq!(s.idempotency_key.as_deref(), Some("install-{plugin}"));
    assert_eq!(s.save.get("installation").map(String::as_str), Some("/id"));
    assert_eq!(s.expected_status(), 201);
    assert_eq!(s.assertion_id(1), "install");
    let x = sc.steps[1].expect.as_ref().unwrap();
    assert_eq!(
        (x.code.as_deref(), x.pointer.as_deref()),
        (Some("validation_failed"), Some("/settings"))
    );
    assert_eq!(sc.steps[1].if_match.as_deref(), Some("\"1\""));
    assert_eq!(sc.steps[1].assertion_id(2), "step-2-mgmt");
    // an S3 step beside them is unchanged
    assert_eq!(
        (sc.steps[2].op, sc.steps[2].key.as_deref()),
        (Op::Head, Some("scenarios/mgt/object-1"))
    );
    // placeholders fill from the values given, and an unfilled one is named, never a value
    let vars = |n: &str| (n == "tenant").then(|| "t1".to_owned());
    assert_eq!(
        fill("/v1/tenants/{tenant}/x", vars).unwrap(),
        "/v1/tenants/t1/x"
    );
    assert_eq!(
        fill("/v1/{plugin}", vars).unwrap_err(),
        "placeholder `{plugin}` has no value"
    );
}

#[test]
fn mgmt_step_rules_are_enforced() {
    // PRESERVE: the unedited fixture parses
    Scenario::parse(MGMT).unwrap();
    refused(
        &mgmt_edited(
            "op              = \"mgmt\"",
            "op              = \"mgmt\"\nkey = \"k\"",
        ),
        "step 1: `key` is for S3 steps, not mgmt",
    );
    refused(
        &mgmt_edited("method          = \"POST\"\n", ""),
        "step 1: a mgmt step needs `method`",
    );
    refused(
        &mgmt_edited(
            "path            = \"/v1/tenants/{tenant}/plugin-installations\"\n",
            "",
        ),
        "step 1: a mgmt step needs `path`",
    );
    refused(
        &mgmt_edited("method          = \"POST\"", "method          = \"TRACE\""),
        "unknown variant `TRACE`",
    );
    refused(
        &mgmt_edited("method          = \"POST\"", "method          = \"post\""),
        "unknown variant `post`",
    );
    for not_v1 in [
        "/v2/tenants",
        "v1/tenants",
        "/dev/v2/x",
        "/dev/x",
        "/devv1/x",
        "dev/v1/x",
        "/dev/v1/a b",
        "/v1/a b",
    ] {
        refused(
            &mgmt_edited(
                "\"/v1/tenants/{tenant}/plugin-installations\"",
                &format!("\"{not_v1}\""),
            ),
            "is not a `/v1/` route of visible ASCII",
        );
    }
    // ALLOW (S3.11): the development class may name a route of the PDK console's `/dev/v1` API, placeholders included
    // (tier B still refuses it: `tier_b_refuses_dev_v1_local_and_failpoints`)
    let dev = Scenario::parse(&mgmt_edited(
        "\"/v1/tenants/{tenant}/plugin-installations\"",
        "\"/dev/v1/sessions/{tenant}/runs\"",
    ))
    .unwrap();
    assert_eq!(
        dev.steps[0].path.as_deref(),
        Some("/dev/v1/sessions/{tenant}/runs")
    );
    refused(
        &mgmt_edited(
            "expect          = { status = 201, json",
            "expect          = { json",
        ),
        "step 1: a mgmt step needs an explicit expect.status",
    );
    refused(
        &mgmt_edited(
            "expect          = { status = 201, json = { \"/plugin\" = \"{plugin}\" } }\n",
            "",
        ),
        "step 1: a mgmt step needs an explicit expect.status",
    );
    for (from, to, why) in [
        (
            "/v1/tenants/{tenant}/plugin-installations\"",
            "/v1/tenants/{Tenant-Id}/plugin-installations\"",
            "step 1: path: placeholder `{Tenant-Id}` is not 1-64 of [a-z0-9_]",
        ),
        (
            "/v1/tenants/{tenant}/plugin-installations\"",
            "/v1/tenants/{tenant/plugin-installations\"",
            "step 1: path: a `{` opens no closed placeholder",
        ),
        (
            "\"install-{plugin}\"",
            "\"install-}\"",
            "step 1: idempotency_key: a `}` closes no placeholder",
        ),
        (
            "tags = [\"a-{plugin}\"]",
            "tags = [\"a-{}\"]",
            "step 1: body: placeholder `{}`",
        ),
        (
            "\"/plugin\" = \"{plugin}\"",
            "\"/plugin\" = \"{plug in}\"",
            "step 1: expect.json: placeholder `{plug in}`",
        ),
        (
            "installation = \"/id\"",
            "Installation = \"/id\"",
            "step 1: save `Installation` is not a placeholder name",
        ),
    ] {
        refused(&mgmt_edited(from, to), why);
    }
    // a JSON Pointer has a leading `/`
    refused(
        &mgmt_edited("pointer = \"/settings\"", "pointer = \"settings\""),
        "step 2: expect.pointer `settings` is not a JSON Pointer",
    );
    refused(
        &mgmt_edited("installation = \"/id\"", "installation = \"id\""),
        "step 1: save installation: `id` is not a JSON Pointer",
    );
    refused(
        &mgmt_edited("\"/plugin\" = \"{plugin}\"", "\"plugin\" = \"{plugin}\""),
        "step 1: expect.json `plugin` is not a JSON Pointer",
    );
    // the S3 fields are refused on mgmt, and the mgmt fields on an S3 step
    refused(
        &mgmt_edited(
            "op              = \"mgmt\"",
            "op              = \"mgmt\"\nsize = 1",
        ),
        "`size` is for put and mpu-part only, not mgmt",
    );
    refused(
        &mgmt_edited(
            "key = \"scenarios/mgt/object-1\"",
            "key = \"scenarios/mgt/object-1\"\nmethod = \"GET\"",
        ),
        "step 3: `method` is for mgmt steps only, not head",
    );
    refused(
        &mgmt_edited(
            "expect = { status = 404 }",
            "expect = { status = 404, code = \"not_found\" }",
        ),
        "step 3: `expect.code` is for mgmt steps only, not head",
    );
    refused(
        &mgmt_edited("key = \"scenarios/mgt/object-1\"\n", ""),
        "step 3: a head needs `key`",
    );
    refused(
        &mgmt_edited(
            "body            = { plugin = \"{plugin}\", settings = { level = 3, tags = [\"a-{plugin}\"] } }",
            "body            = [1, 2]",
        ),
        "step 1: `body` is not a table",
    );
    refused(
        &mgmt_edited("code = \"validation_failed\"", "code = \"bad-code\""),
        "step 2: expect.code `bad-code` is not an error code",
    );
}

// The plugin-binding configuration scenario (S2.9 part A; S2.7 task 3 slice 1's routes). Its routes and codes are
// checked against the management API's generated route registry and the error registry, both read as text and
// independently of the scenario crate, so a renamed route or code turns this red before a bed run would.

const BINDING: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/ext/plugin-binding-lifecycle/scenario.toml"
);

/// A path with each `{placeholder}` segment replaced by `{}`, so a scenario path and a route template compare.
fn shape(path: &str) -> String {
    path.split('/')
        .map(|seg| {
            if seg.starts_with('{') && seg.ends_with('}') {
                "{}"
            } else {
                seg
            }
        })
        .collect::<Vec<_>>()
        .join("/")
}

#[test]
fn the_plugin_binding_scenario_uses_registered_post_routes_and_codes() {
    let sc = Scenario::load(Path::new(BINDING)).unwrap();
    assert_eq!(sc.code, "ext");
    let routes = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../crates/nv-stx-mgmt-api/src/generated/routes.rs"
    ))
    .unwrap();
    // every registered POST template, by shape
    let lines: Vec<&str> = routes.lines().collect();
    let posts: std::collections::BTreeSet<String> = lines
        .windows(2)
        .filter(|w| w[0].trim() == "method: crate::route::Method::Post,")
        .filter_map(|w| {
            w[1].trim()
                .strip_prefix("path_template: \"")
                .and_then(|r| r.strip_suffix("\","))
                .map(shape)
        })
        .collect();
    assert!(
        posts.len() > 10,
        "the registry parse found too few POST routes: {posts:?}"
    );
    // the problem document's `code` is the error kind and `detail_code` the registered name (SEAM-20 INV-ERR-06)
    let (mut kinds, mut names) = (
        std::collections::BTreeSet::new(),
        std::collections::BTreeSet::new(),
    );
    for f in ["err.v1.toml", "mgt.v1.toml", "ext.v1.toml"] {
        let text = std::fs::read_to_string(format!(
            "{}/../../schemas/errors/{f}",
            env!("CARGO_MANIFEST_DIR")
        ))
        .unwrap();
        for l in text.lines() {
            let mut kv = l.splitn(2, '=').map(str::trim);
            match (kv.next(), kv.next()) {
                (Some("kind"), Some(v)) => kinds.insert(v.trim_matches('"').to_owned()),
                (Some("name"), Some(v)) => names.insert(v.trim_matches('"').to_owned()),
                _ => false,
            };
        }
    }
    let mgmt: Vec<_> = sc.steps.iter().filter(|s| s.op == Op::Mgmt).collect();
    assert_eq!(
        mgmt.len(),
        sc.steps.len(),
        "every step is a management step"
    );
    for (i, s) in mgmt.iter().enumerate() {
        assert_eq!(s.method, Some(Method::Post), "step {}", i + 1);
        let path = s.path.as_deref().unwrap();
        assert!(
            posts.contains(&shape(path)),
            "step {}: {path} is no registered POST route",
            i + 1
        );
        let e = s.expect.as_ref().unwrap();
        let code = s
            .negative
            .as_ref()
            .map(|n| n.guard.clone())
            .or_else(|| e.code.clone());
        let detail = e.json.get("/detail_code");
        if e.status.unwrap() == 201 {
            assert!(
                code.is_none() && detail.is_none() && s.idempotency_key.is_some(),
                "step {}",
                i + 1
            );
            continue;
        }
        let code = code.unwrap_or_else(|| panic!("step {}: a refusal names its kind", i + 1));
        assert!(
            kinds.contains(&code),
            "step {}: {code} is not a registered error kind",
            i + 1
        );
        match (&s.negative, detail) {
            // a concealed refusal names no detail code
            (Some(_), d) => assert!(d.is_none(), "step {}", i + 1),
            (None, Some(d)) => assert!(
                names.contains(d),
                "step {}: {d} is not a registered code",
                i + 1
            ),
            (None, None) => panic!("step {}: a refusal names its detail_code", i + 1),
        }
        if path.ends_with("/plugin-bindings") {
            for sub in s.body.as_ref().unwrap()["subscriptions"]
                .as_array()
                .unwrap()
            {
                let ms = sub["deadline_ms"].as_u64().unwrap_or(0);
                assert!(
                    (1..=30_000).contains(&ms),
                    "step {}: a sync subscription's deadline_ms",
                    i + 1
                );
            }
        }
    }
    // both creates commit once (id + save), replay to the saved ID, and are refused to the other tenant
    let saved: Vec<(&str, &str)> = mgmt
        .iter()
        .filter_map(|s| Some((s.id.as_deref()?, s.save.values().next()?.as_str())))
        .collect();
    assert_eq!(
        saved,
        [("install", "/installation_id"), ("bind", "/binding_id")]
    );
    let denied: Vec<(&str, &str, &str)> = mgmt
        .iter()
        .filter_map(|s| {
            let n = s.negative.as_ref()?;
            Some((
                s.actor.as_deref()?,
                n.paired_positive.as_str(),
                n.guard.as_str(),
            ))
        })
        .collect();
    assert_eq!(
        denied,
        [("b", "install", "not_found"), ("b", "bind", "not_found")]
    );
}

// A fault step's `inflight` (S5.10; `io/storage-restart-mid-io`): the shipped scenario parses; `inflight` is refused
// off a fault step, with an unknown field or op, without a put's size or with a get's, with fire_after_bytes 0 or not
// inside the body, for a get with no earlier put, with an invalid key or a taken assertion id, and with [[actor]].

const MID_IO: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/io/storage-restart-mid-io/scenario.toml"
);

fn mid_io_edited(from: &str, to: &str) -> String {
    let t = std::fs::read_to_string(MID_IO).unwrap();
    assert!(
        t.contains(from),
        "fixture drift: `{from}` is not in {MID_IO}"
    );
    t.replacen(from, to, 1)
}

const MID_PUT_LINE: &str = r#"inflight          = { op = "put", key = "scenarios/io/storage-restart-mid-io/inflight", size = 268435456, fire_after_bytes = 33554432 }"#;
const MID_GET_LINE: &str = r#"inflight          = { op = "get", key = "scenarios/io/storage-restart-mid-io/large", fire_after_bytes = 16777216 }"#;

// CP-001 / S4.23 T2 (b) P2 (`io/storage-relaunch-on-config-apply`): a mgmt step takes an `inflight` put. ALLOW: the
// shipped scenario parses, its apply step holds the put and fills its body from `{json:services_changed}`. DENY: a
// mgmt step's inflight get, an inflight on a get step (the old message), and a `{json:<name>}` with an invalid name.

const RELAUNCH: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/io/storage-relaunch-on-config-apply/scenario.toml"
);

#[test]
fn p2_the_relaunch_on_apply_scenario_parses_with_a_mgmt_inflight_put() {
    let sc = Scenario::load(Path::new(RELAUNCH)).unwrap();
    assert_eq!(
        (sc.code.as_str(), sc.name.as_str()),
        ("io", "storage-relaunch-on-config-apply")
    );
    assert!(sc.has_s3_step());
    let held: Vec<_> = sc.steps.iter().filter(|s| s.inflight.is_some()).collect();
    assert_eq!(held.len(), 1);
    let s = held[0];
    assert_eq!(s.id.as_deref(), Some("apply-mid-put"));
    assert_eq!(s.op, Op::Mgmt);
    assert_eq!(s.path.as_deref(), Some("/v1/system/config/apply"));
    let f = s.inflight.as_ref().unwrap();
    assert_eq!(
        (f.op, f.size, f.fire_after_bytes),
        (InflightOp::Put, Some(256 << 20), 32 << 20)
    );
    // the body's `services` is the bound JSON, whole
    let body = s.body.as_ref().unwrap();
    let filled = nv_stx_scenarios::scenario::fill_json(body, &|n| {
        (n == "services_changed").then(|| r#"[{"service":"storage","values":{"a":1}}]"#.to_owned())
    })
    .unwrap();
    assert_eq!(
        filled,
        serde_json::json!({"services": [{"service": "storage", "values": {"a": 1}}]})
    );
    // no fault step: the relaunch is the apply's own
    assert!(sc.steps.iter().all(|s| s.op != Op::Fault));
    // the XO's item 4 (ii): the put is held until the relaunch's audit event, after the mark taken before the apply
    let h = f.hold.as_ref().unwrap();
    assert_eq!(
        (
            h.kind.as_str(),
            h.result.as_deref(),
            h.after.as_deref(),
            h.within_ms
        ),
        (
            "dep.storage.relaunched",
            Some("succeeded"),
            Some("{audit_before_apply}"),
            180_000
        )
    );
    // (i): the mark before each apply, and the proof after each, in that order around it
    let audits: Vec<_> = sc
        .steps
        .iter()
        .filter_map(|s| {
            let a = s.audit.as_ref()?;
            Some((
                s.id.as_deref().unwrap(),
                a.mark.as_deref(),
                a.kind.as_deref(),
                a.after.as_deref(),
            ))
        })
        .collect();
    assert_eq!(
        audits,
        [
            ("audit-before-apply", Some("audit_before_apply"), None, None),
            (
                "relaunched",
                None,
                Some("dep.storage.relaunched"),
                Some("{audit_before_apply}")
            ),
            (
                "audit-before-restore",
                Some("audit_before_restore"),
                None,
                None
            ),
            (
                "relaunched-on-restore",
                None,
                Some("dep.storage.relaunched"),
                Some("{audit_before_restore}")
            ),
        ]
    );
    let at = |id: &str| {
        sc.steps
            .iter()
            .position(|s| s.id.as_deref() == Some(id))
            .unwrap()
    };
    assert!(
        at("audit-before-apply") < at("apply-mid-put") && at("apply-mid-put") < at("relaunched")
    );
    assert!(
        at("audit-before-restore") < at("apply-restore")
            && at("apply-restore") < at("relaunched-on-restore")
    );
}

/// The XO's item 4: the `audit` scan and the in-flight `hold` rules. DENY each misuse; the fixture itself parses (the
/// test above).
#[test]
fn p2_xo_audit_scan_and_hold_rules_are_enforced() {
    let t = std::fs::read_to_string(RELAUNCH).unwrap();
    let mark = r#"audit  = { mark = "audit_before_apply" }"#;
    let proof = r#"audit  = { kind = "dep.storage.relaunched", result = "succeeded", after = "{audit_before_apply}" }"#;
    let hold = r#"hold = { kind = "dep.storage.relaunched", result = "succeeded", after = "{audit_before_apply}", within_ms = 180000 }"#;
    for x in [mark, proof, hold] {
        assert!(t.contains(x), "fixture drift: {x}");
    }
    for (from, to, why) in [
        (
            mark,
            "audit  = {}",
            "`audit` needs a `mark`, a `kind` or both",
        ),
        (
            mark,
            r#"audit  = { mark = "Bad" }"#,
            "audit mark `Bad` is not a placeholder name",
        ),
        (
            mark,
            r#"audit  = { mark = "m", result = "succeeded" }"#,
            "audit `result` and `after` qualify a `kind`",
        ),
        (
            proof,
            r#"audit  = { kind = "Dep.Storage", after = "{audit_before_apply}" }"#,
            "audit kind `Dep.Storage` is not an audit kind name",
        ),
        (
            proof,
            r#"audit  = { kind = "dep.storage.relaunched", result = "fine" }"#,
            "audit result `fine` is not one of",
        ),
        (
            proof,
            r#"audit  = { kind = "dep.storage.relaunched", after = "{Bad}" }"#,
            "audit after:",
        ),
        (
            hold,
            r#"hold = { kind = "dep.storage.relaunched", within_ms = 0 }"#,
            "inflight hold within_ms 0 is not 1..=600000",
        ),
        (
            hold,
            r#"hold = { kind = "dep.storage.relaunched", within_ms = 600001 }"#,
            "inflight hold within_ms 600001 is not 1..=600000",
        ),
        (
            hold,
            r#"hold = { kind = "x y", within_ms = 1 }"#,
            "inflight hold kind `x y` is not an audit kind name",
        ),
    ] {
        refused(&t.replacen(from, to, 1), why);
    }
    // the scan reads exactly GET /v1/system/audit, expecting 200
    let mark_step = "id     = \"audit-before-apply\"\nop     = \"mgmt\"\nmethod = \"GET\"\npath   = \"/v1/system/audit\"\nexpect = { status = 200 }";
    assert!(t.contains(mark_step), "fixture drift: the mark step");
    for (to, why) in [
        (
            mark_step.replace("/v1/system/audit", "/v1/system/audit?page_size=1"),
            "`audit` scans `GET /v1/system/audit` only",
        ),
        (
            mark_step.replace("method = \"GET\"", "method = \"POST\""),
            "`audit` scans `GET /v1/system/audit` only",
        ),
        (
            mark_step.replace("status = 200", "status = 404"),
            "an `audit` step expects status 200",
        ),
    ] {
        refused(&t.replacen(mark_step, &to, 1), why);
    }
    // `audit` on a non-mgmt step
    refused(
        &t.replacen(
            "id     = \"get-control\"\n",
            "id     = \"get-control\"\naudit = { mark = \"m\" }\n",
            1,
        ),
        "`audit` is for mgmt steps only, not get",
    );
}

#[test]
fn p2_mgmt_inflight_rules_are_enforced() {
    let t = std::fs::read_to_string(RELAUNCH).unwrap();
    let put = r#"inflight        = { op = "put", key = "scenarios/io/storage-relaunch-on-config-apply/inflight", size = 268435456, fire_after_bytes = 33554432, hold = { kind = "dep.storage.relaunched", result = "succeeded", after = "{audit_before_apply}", within_ms = 180000 } }"#;
    assert!(t.contains(put), "fixture drift");
    refused(
        &t.replacen(
            put,
            r#"inflight        = { op = "get", key = "scenarios/io/storage-relaunch-on-config-apply/large", fire_after_bytes = 1 }"#,
            1,
        ),
        "a mgmt step's inflight is a put, not get",
    );
    refused(
        &t.replacen(
            "id     = \"get-control\"\n",
            "id     = \"get-control\"\ninflight = { op = \"put\", key = \"k\", size = 2, fire_after_bytes = 1 }\n",
            1,
        ),
        "`inflight` is for fault steps only, not get",
    );
    refused(
        &t.replacen("{json:services_changed}", "{json:Bad-Name}", 1),
        "placeholder `{json:Bad-Name}` is not 1-64 of [a-z0-9_]",
    );
    // a `{json:...}` only as the whole value: inside other text it is a plain placeholder, refused as before
    refused(
        &t.replacen("{json:services_changed}", "x{json:services_changed}", 1),
        "is not 1-64 of [a-z0-9_]",
    );
}

#[test]
fn the_mid_io_scenario_parses() {
    let sc = Scenario::load(Path::new(MID_IO)).unwrap();
    assert_eq!(
        (sc.code.as_str(), sc.name.as_str()),
        ("io", "storage-restart-mid-io")
    );
    assert!(sc.has_s3_step());
    let inflight: Vec<_> = sc
        .steps
        .iter()
        .filter_map(|s| {
            s.inflight
                .as_ref()
                .map(|f| (s.id.clone().unwrap(), f.clone()))
        })
        .collect();
    assert_eq!(inflight.len(), 2);
    let (id, put) = &inflight[0];
    assert_eq!(id, "stop-mid-put");
    assert_eq!(
        (put.op, put.size, put.fire_after_bytes),
        (InflightOp::Put, Some(256 << 20), 32 << 20)
    );
    let (id, get) = &inflight[1];
    assert_eq!(id, "stop-mid-get");
    assert_eq!(
        (get.op, get.size, get.fire_after_bytes),
        (InflightOp::Get, None, 16 << 20)
    );
    // the get's size is the earlier put's
    let i = sc
        .steps
        .iter()
        .position(|s| s.id.as_deref() == Some("stop-mid-get"))
        .unwrap();
    assert_eq!(sc.put_size_before(i, &get.key), Some(64 << 20));
    // the existing tier-B example names no inflight and parses as before
    let before = Scenario::load(Path::new(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/io/storage-restart-read-back/scenario.toml"
    )))
    .unwrap();
    assert!(before.steps.iter().all(|s| s.inflight.is_none()));
}

#[test]
fn inflight_rules_are_enforced() {
    // PRESERVE: the fixture the denials edit loads
    Scenario::parse(&mid_io_edited(MID_PUT_LINE, MID_PUT_LINE)).unwrap();
    // off a fault step
    refused(
        &mid_io_edited(
            "id     = \"get-control\"\n",
            "id     = \"get-control\"\ninflight = { op = \"put\", key = \"k\", size = 2, fire_after_bytes = 1 }\n",
        ),
        "`inflight` is for fault steps only, not get",
    );
    refused(
        &mid_io_edited(
            "id     = \"readiness-after\"\n",
            "id     = \"readiness-after\"\ninflight = { op = \"put\", key = \"k\", size = 2, fire_after_bytes = 1 }\n",
        ),
        "`inflight` is for fault steps only, not ctl",
    );
    // an unknown field, an unknown op
    refused(
        &mid_io_edited(
            "fire_after_bytes = 33554432 }",
            "fire_after_bytes = 33554432, pace = 1 }",
        ),
        "unknown field `pace`",
    );
    refused(
        &mid_io_edited(
            MID_PUT_LINE,
            &MID_PUT_LINE.replace("op = \"put\"", "op = \"head\""),
        ),
        "unknown variant `head`",
    );
    // a put without size; a get with one
    refused(
        &mid_io_edited(
            MID_PUT_LINE,
            r#"inflight = { op = "put", key = "k", fire_after_bytes = 1 }"#,
        ),
        "an inflight put needs `size`",
    );
    refused(
        &mid_io_edited(
            MID_GET_LINE,
            &MID_GET_LINE.replace("fire_after_bytes", "size = 67108864, fire_after_bytes"),
        ),
        "an inflight get names no `size`",
    );
    // fire_after_bytes 0, or not inside the body (a put's size; a get's earlier put's)
    for (line, from, to) in [
        (
            MID_PUT_LINE,
            "fire_after_bytes = 33554432",
            "fire_after_bytes = 0",
        ),
        (
            MID_PUT_LINE,
            "fire_after_bytes = 33554432",
            "fire_after_bytes = 268435456",
        ),
        (
            MID_GET_LINE,
            "fire_after_bytes = 16777216",
            "fire_after_bytes = 0",
        ),
        (
            MID_GET_LINE,
            "fire_after_bytes = 16777216",
            "fire_after_bytes = 67108864",
        ),
    ] {
        refused(&mid_io_edited(line, &line.replace(from, to)), "is not 1..");
    }
    // a size outside 2..=5 GiB
    refused(
        &mid_io_edited(
            MID_PUT_LINE,
            &MID_PUT_LINE.replace("size = 268435456", "size = 1"),
        ),
        "inflight size 1 is not 2..=",
    );
    // a get of a key no earlier positive put put
    refused(
        &mid_io_edited(
            MID_GET_LINE,
            &MID_GET_LINE.replace("/large\"", "/never-put\""),
        ),
        "needs an earlier positive put of that key",
    );
    // an invalid key
    refused(
        &mid_io_edited(
            MID_PUT_LINE,
            &MID_PUT_LINE.replace("key = \"scenarios/", "key = \"/scenarios/"),
        ),
        "inflight key `/scenarios/",
    );
    // the in-flight assertion's id taken by another step
    refused(
        &mid_io_edited(
            "id     = \"get-control-after\"",
            "id     = \"stop-mid-put-inflight\"",
        ),
        "its inflight assertion `stop-mid-put-inflight` is another step's id",
    );
    // with [[actor]] declared (the in-flight request runs as the implicit actor)
    refused(
        &mid_io_edited("[health]", "[[actor]]\nname = \"a\"\n\n[health]"),
        "not with [[actor]] declared",
    );
}

// S5.11 (WP-D4-11 single-card subset): the isolation steps. A small base scenario with one of each new step; each DENY
// edits it once, so the PRESERVE (it parses) is the same fixture.

const S511_BASE: &str = r#"schema = "nv-stx.scenario.v1"
code = "s3"
name = "s511-base"
seed = 1
purpose = "p"

[health]
probes = ["s3-endpoint-reachable"]

[[actor]]
name = "a"

[[actor]]
name = "b"

[[not_available]]
case = "presigned-url-replay"
missing = "providers/cp-021-s3/src/sigv4/mod.rs:248"
deny = "a-presigned"

[[step]]
actor = "a"
id = "a-own"
op = "put"
key = "k"
size = 10

[[step]]
actor = "b"
id = "b-host"
op = "get"
key = "k"
host_of = "a"
expect = { status = 421, message = "m" }
negative = { paired_positive = "a-own", pairing = "denied-vs-permitted-same-fixture", guard = "MisdirectedRequest", falsified_by = "known-invalid" }

[[step]]
actor = "a"
id = "a-presigned"
op = "get"
key = "k"
presigned = true
expect = { status = 501 }
negative = { paired_positive = "a-own", pairing = "denied-vs-permitted-same-fixture", guard = "NotImplemented", falsified_by = "known-invalid" }

[[step]]
actor = "a"
id = "a-page"
op = "list"
key = "p/"
max_keys = 1
save = { a_next = "NextContinuationToken" }

[[step]]
actor = "a"
op = "list"
key = "p/"
continuation_token = "{a_next}"

[[step]]
actor = "a"
id = "a-limit"
op = "limits"
body = { set = [{ dimension = "logical_total_bytes", ceiling = { mode = "max", value = "100" }, guaranteed = "0", burst = { mode = "none" } }] }
if_match = '"lim-0"'
save = { a_lim = "ETag" }

[[step]]
actor = "a"
id = "a-race"
op = "put"
key = "r"
size = 60
concurrent = 2
expect = { status = 403, admitted = 1 }
negative = { paired_positive = "a-own", pairing = "denied-vs-permitted-same-fixture", guard = "QuotaExceeded", falsified_by = "known-invalid" }
"#;

fn s511_edited(from: &str, to: &str) -> String {
    assert!(S511_BASE.contains(from), "fixture drift: `{from}`");
    S511_BASE.replacen(from, to, 1)
}

/// S5.11 PRESERVE: the base and every shipped isolation scenario parse; the shipped ones each name a guard and a
/// positive pair on every negative step, and the three with a case the product cannot be asked yet name it.
#[test]
fn s511_the_isolation_steps_and_scenarios_parse() {
    let sc = Scenario::parse(S511_BASE).unwrap();
    assert_eq!(sc.steps[5].op, Op::Limits);
    assert_eq!(sc.steps[5].expected_status(), 200);
    assert_eq!(sc.not_available[0].deny, "a-presigned");
    for (name, not_available) in [
        ("s3/two-namespace-forged-scope", 0),
        ("s3/two-namespace-presigned-replay", 2),
        ("s3/two-namespace-continuation-replay", 0),
        ("lk/two-namespace-lock-token-replay", 0),
        ("adm/two-namespace-quota", 2),
        ("tr/two-namespace-buffer-reuse", 1),
    ] {
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join(format!("{name}/scenario.toml"));
        let sc = Scenario::load(&path).unwrap();
        assert_eq!(sc.not_available.len(), not_available, "{name}");
        let negatives: Vec<_> = sc.steps.iter().filter(|s| s.negative.is_some()).collect();
        assert!(negatives.len() >= 2, "{name}");
        // every refusal is pinned to its registered code by its <Message>
        assert!(
            negatives
                .iter()
                .all(|s| s.expect.as_ref().is_some_and(|x| x.message.is_some())),
            "{name}"
        );
    }
}

/// S5.11 DENY: each isolation field outside its rule is refused.
#[test]
fn s511_isolation_step_rules_are_enforced() {
    for (from, to, why) in [
        (
            "host_of = \"a\"",
            "host_of = \"c\"",
            "host_of `c` is not a declared [[actor]]",
        ),
        (
            "host_of = \"a\"",
            "host_of = \"b\"",
            "Host would equal the SNI",
        ),
        (
            "op = \"get\"\nkey = \"k\"\npresigned",
            "op = \"head\"\nkey = \"k\"\nhost_of = \"a\"\npresigned",
            "Host would equal the SNI",
        ),
        (
            "op = \"get\"\nkey = \"k\"\npresigned",
            "op = \"delete\"\nkey = \"k\"\npresigned",
            "`presigned` is for get and head only",
        ),
        (
            "presigned = true",
            "presigned = true\nlock_token = \"t\"",
            "`lock_token` is for lock, put and mpu-* steps only",
        ),
        ("max_keys = 1", "max_keys = 0", "max_keys 0 is not 1..=1000"),
        (
            "max_keys = 1",
            "max_keys = 1001",
            "max_keys 1001 is not 1..=1000",
        ),
        (
            "a_next = \"NextContinuationToken\"",
            "a_next = \"Contents\"",
            "a list saves `NextContinuationToken` only",
        ),
        (
            "continuation_token = \"{a_next}\"",
            "continuation_token = \"{a_next\"",
            "continuation_token",
        ),
        (
            "op = \"put\"\nkey = \"k\"\nsize = 10",
            "op = \"put\"\nkey = \"k\"\nsize = 10\nmax_keys = 1",
            "`max_keys` is for list steps only",
        ),
        (
            "op = \"limits\"",
            "op = \"limits\"\nkey = \"k\"",
            "a limits step names no `key`",
        ),
        (
            "if_match = '\"lim-0\"'",
            "",
            "a limits step needs `if_match`",
        ),
        (
            "a_lim = \"ETag\"",
            "a_lim = \"Generation\"",
            "a limits step saves `ETag`",
        ),
        (
            "concurrent = 2",
            "concurrent = 1",
            "concurrent 1 is not 2..=16",
        ),
        (
            "concurrent = 2",
            "concurrent = 17",
            "concurrent 17 is not 2..=16",
        ),
        (
            "admitted = 1",
            "admitted = 2",
            "expect.admitted 2 is not below concurrent 2",
        ),
        (
            "expect = { status = 403, admitted = 1 }",
            "expect = { status = 403 }",
            "a concurrent put needs expect.admitted",
        ),
        (
            "size = 10\n",
            "size = 10\nconcurrent = 2\n",
            "a concurrent put is a negative step",
        ),
        (
            "expect = { status = 501 }",
            "expect = { status = 501, admitted = 1 }",
            "`expect.admitted` is for a concurrent put only",
        ),
        (
            "size = 10\n",
            "size = 10\nexpect = { status = 200, message = \"m\" }\n",
            "`expect.message` is for negative S3 steps only",
        ),
        (
            "deny = \"a-presigned\"",
            "deny = \"a-own\"",
            "is a positive step",
        ),
        (
            "deny = \"a-presigned\"",
            "deny = \"nobody\"",
            "is no step's id",
        ),
        (
            "case = \"presigned-url-replay\"",
            "case = \"Presigned\"",
            "is not 1-64 of [a-z0-9-]",
        ),
    ] {
        refused(&s511_edited(from, to), why);
    }
    // a limits step without a body
    let no_body = S511_BASE.replace(
        "body = { set = [{ dimension = \"logical_total_bytes\", ceiling = { mode = \"max\", value = \"100\" }, guaranteed = \"0\", burst = { mode = \"none\" } }] }\n",
        "",
    );
    assert_ne!(no_body, S511_BASE);
    refused(&no_body, "a limits step needs `body`");
}
