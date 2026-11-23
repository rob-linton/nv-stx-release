//! The S3.11 agent-loop scenario set (WP-D2-11 tasks 4-5; `ext/dev2-agent-loop/`): `variants.toml` and the scenarios
//! it names. Every route, guard, error code and failpoint they name is checked against the source that defines it, read
//! as text independently of the scenario crate: the management route registry and the PDK console's OpenAPI document
//! for the paths, the SEAM-20 kind table, the error registries and the S3 mapping for the guards and codes, and the
//! failpoint registry. A renamed route or code, a guard that no registry knows, a variant arming an unregistered
//! failpoint, or a stale-mode-epoch variant that is not last turns this red before a card run would.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use nv_stx_scenarios::scenario::{Op, Scenario};
use std::collections::BTreeSet;
use std::path::Path;

fn root_file(rel: &str) -> String {
    std::fs::read_to_string(format!("{}/../../{rel}", env!("CARGO_MANIFEST_DIR"))).unwrap()
}

fn variants() -> Vec<toml::Value> {
    let text = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/ext/dev2-agent-loop/variants.toml"
    ))
    .unwrap();
    let doc: toml::Value = toml::from_str(&text).unwrap();
    doc["variant"].as_array().unwrap().clone()
}

fn s(v: &toml::Value, k: &str) -> Option<String> {
    v.get(k).and_then(toml::Value::as_str).map(str::to_owned)
}

fn list(v: &toml::Value, k: &str) -> Vec<String> {
    v.get(k)
        .and_then(toml::Value::as_array)
        .map(|a| a.iter().map(|x| x.as_str().unwrap().to_owned()).collect())
        .unwrap_or_default()
}

fn load(scenario: &str) -> Scenario {
    Scenario::load(Path::new(&format!(
        "{}/{scenario}/scenario.toml",
        env!("CARGO_MANIFEST_DIR")
    )))
    .unwrap()
}

/// Every `name = "…"` of the SEAM-20 error registry fragments.
fn error_codes() -> BTreeSet<String> {
    let dir = format!("{}/../../schemas/errors", env!("CARGO_MANIFEST_DIR"));
    let mut out = BTreeSet::new();
    for e in std::fs::read_dir(dir).unwrap() {
        let p = e.unwrap().path();
        if p.extension().and_then(|x| x.to_str()) != Some("toml") {
            continue;
        }
        let doc: toml::Value = toml::from_str(&std::fs::read_to_string(&p).unwrap()).unwrap();
        for c in doc
            .get("code")
            .and_then(toml::Value::as_array)
            .into_iter()
            .flatten()
        {
            if let Some(n) = c.get("name").and_then(toml::Value::as_str) {
                out.insert(n.to_owned());
            }
        }
    }
    out
}

/// The public management `code` of every SEAM-20 kind (`kinds.v1.toml`).
fn kind_codes() -> BTreeSet<String> {
    let doc: toml::Value = toml::from_str(&root_file("schemas/errors/kinds.v1.toml")).unwrap();
    doc["kind"]
        .as_array()
        .unwrap()
        .iter()
        .map(|k| k["code"].as_str().unwrap().to_owned())
        .collect()
}

/// Every S3 error `<Code>` the S3 mapping renders (`s3 = "…"` and the `[not_found]` table).
fn s3_codes() -> BTreeSet<String> {
    fn walk(v: &toml::Value, key: Option<&str>, out: &mut BTreeSet<String>) {
        match v {
            toml::Value::String(x) if matches!(key, Some("s3")) => {
                out.insert(x.clone());
            }
            toml::Value::Table(t) => {
                for (k, x) in t {
                    walk(x, Some(k), out);
                }
            }
            toml::Value::Array(a) => a.iter().for_each(|x| walk(x, key, out)),
            _ => {}
        }
    }
    let doc: toml::Value = toml::from_str(&root_file("schemas/errors/s3-mapping.v1.toml")).unwrap();
    let mut out = BTreeSet::new();
    walk(&doc, None, &mut out);
    for x in doc["not_found"].as_table().unwrap().values() {
        out.insert(x.as_str().unwrap().to_owned());
    }
    out
}

fn failpoints() -> BTreeSet<String> {
    let doc: serde_json::Value =
        serde_json::from_str(&root_file("schemas/records/mgmt/failpoints.v1.json")).unwrap();
    doc["failpoints"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["name"].as_str().unwrap().to_owned())
        .collect()
}

/// A path with each `{placeholder}` segment replaced by `{}`.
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

/// Whether `method path` is a built (not planned) operation of the PDK console's `/dev/v1` OpenAPI document.
fn dev_route_built(method: &str, path: &str) -> bool {
    let doc: serde_json::Value =
        serde_json::from_str(&root_file("schemas/openapi/nv-stx-dev.v1.openapi.json")).unwrap();
    doc["paths"].as_object().unwrap().iter().any(|(p, ops)| {
        shape(p) == shape(path)
            && ops
                .get(method.to_ascii_lowercase())
                .is_some_and(|op| op.get("x-nv-stx-stage").is_none())
    })
}

/// The set's order and status rules: unique IDs, every task-5 variant present, stale-mode-epoch last; a built entry
/// names a scenario that loads, a not-built one names none and states its finding.
#[test]
fn the_variant_list_is_ordered_and_complete() {
    let vs = variants();
    let ids: Vec<String> = vs.iter().map(|v| s(v, "id").unwrap()).collect();
    assert_eq!(
        ids,
        [
            "specification",
            "wrong-card",
            "missing-fixture",
            "expired-session",
            "partial-upload",
            "capture-scope",
            "stale-mode-epoch",
        ]
    );
    assert_eq!(ids.last().map(String::as_str), Some("stale-mode-epoch"));
    for v in &vs {
        let id = s(v, "id").unwrap();
        match s(v, "status").as_deref() {
            Some("built") => {
                let sc = load(&s(v, "scenario").unwrap());
                assert_eq!(sc.code, "ext", "{id}");
                assert!(s(v, "run_condition").is_some(), "{id}: no run condition");
            }
            Some("not-built") => {
                assert!(
                    s(v, "scenario").is_none(),
                    "{id}: a not-built entry names a scenario"
                );
                assert!(
                    s(v, "finding").is_some_and(|f| f.contains("grep")),
                    "{id}: a not-built entry states its finding with the grep that shows it"
                );
            }
            other => panic!("{id}: status {other:?}"),
        }
        let outcome = s(v, "expected_outcome").unwrap();
        assert!(
            ["Pass", "HarnessFailure", "Unsupported"].contains(&outcome.as_str()),
            "{id}: {outcome}"
        );
    }
    // the missing-fixture entry is the specification scenario whose bind precondition classifies the run
    let mf = vs
        .iter()
        .find(|v| s(v, "id").as_deref() == Some("missing-fixture"))
        .unwrap();
    assert_eq!(s(mf, "expected_outcome").as_deref(), Some("HarnessFailure"));
    let sc = load(&s(mf, "scenario").unwrap());
    let guard = list(mf, "guards");
    let step = guard[0].strip_prefix("precondition:").unwrap();
    let bind = sc
        .steps
        .iter()
        .find(|x| x.id.as_deref() == Some(step))
        .unwrap();
    assert!(
        bind.precondition.is_some(),
        "{step} carries no precondition"
    );
    // the release missing on the node is a refusal, never the 201 `expect` names: the precondition must judge it before
    // `expect` with a registered code (tests/scenarios/tests/scenario_run.rs runs the classification end to end)
    let missing = bind.precondition.as_ref().unwrap().missing.as_ref();
    assert!(
        missing.is_some_and(|m| m.status == 503 && m.detail_code == "EXT_PROVIDER_MISSING"),
        "{step}: no precondition.missing for the 503 EXT_PROVIDER_MISSING bind refusal: {missing:?}"
    );
    assert!(error_codes().contains("EXT_PROVIDER_MISSING"));
    // no S3 request precedes the precondition, so a missing fixture is never a product claim
    let at = sc
        .steps
        .iter()
        .position(|x| x.id.as_deref() == Some(step))
        .unwrap();
    assert!(sc.steps[..at].iter().all(|x| x.op == Op::Mgmt));
}

/// Each built scenario's negative guards are exactly the entry's `guards`, each one a public kind code (a mgmt step) or
/// an S3 code the mapping renders (an S3 step); every `detail_code` the entry or a step names is a registered error code.
#[test]
fn every_guard_and_code_is_registered() {
    let (codes, kinds, s3) = (error_codes(), kind_codes(), s3_codes());
    assert!(codes.contains("CON_TARGET_MISMATCH") && kinds.contains("not_found"));
    assert!(s3.contains("AccessDenied") && s3.contains("NoSuchKey"));
    for v in variants() {
        let id = s(&v, "id").unwrap();
        for c in list(&v, "detail_codes") {
            assert!(
                codes.contains(&c),
                "{id}: {c} is not a registered error code"
            );
        }
        if s(&v, "status").as_deref() != Some("built") || id == "missing-fixture" {
            continue;
        }
        let sc = load(&s(&v, "scenario").unwrap());
        let mut seen = BTreeSet::new();
        for st in &sc.steps {
            let Some(neg) = &st.negative else { continue };
            let known = if st.op == Op::Mgmt {
                kinds.contains(&neg.guard)
            } else {
                s3.contains(&neg.guard)
            };
            assert!(known, "{id}: guard {} is in no registry", neg.guard);
            seen.insert(neg.guard.clone());
            if let Some(dc) = st.expect.as_ref().and_then(|e| e.json.get("/detail_code")) {
                assert!(codes.contains(dc), "{id}: {dc}");
                assert!(
                    list(&v, "detail_codes").contains(dc),
                    "{id}: {dc} not listed"
                );
            }
        }
        assert_eq!(
            seen,
            list(&v, "guards").into_iter().collect::<BTreeSet<_>>(),
            "{id}"
        );
    }
}

/// Every route a scenario of the set names exists: `/v1` paths in the generated management route registry, `/dev/v1`
/// paths as built (not planned) operations of the PDK console's OpenAPI document with the step's method.
#[test]
fn every_route_exists() {
    let routes = root_file("crates/nv-stx-mgmt-api/src/generated/routes.rs");
    let registered: BTreeSet<String> = routes
        .split('"')
        .filter(|t| t.starts_with("/v1/"))
        .map(shape)
        .collect();
    for v in variants() {
        let Some(scenario) = s(&v, "scenario") else {
            continue;
        };
        for st in load(&scenario).steps.iter().filter(|x| x.op == Op::Mgmt) {
            let path = st.path.as_deref().unwrap();
            let method = format!("{:?}", st.method.unwrap()).to_ascii_uppercase();
            if path.starts_with("/dev/v1/") {
                assert!(
                    dev_route_built(&method, path),
                    "{scenario}: {method} {path}"
                );
            } else {
                assert!(registered.contains(&shape(path)), "{scenario}: {path}");
            }
        }
    }
}

/// Failpoints: a built entry arms only registered ones; a not-built entry that names one is not-built because the
/// point is unregistered, so registering it turns this red until the variant is built.
#[test]
fn failpoints_are_registered_or_the_entry_is_not_built() {
    let fps = failpoints();
    assert!(
        fps.contains("io.w6.before_commit"),
        "registry read: {fps:?}"
    );
    for v in variants() {
        let Some(fp) = s(&v, "failpoint") else {
            continue;
        };
        let id = s(&v, "id").unwrap();
        match s(&v, "status").as_deref() {
            Some("built") => assert!(fps.contains(&fp), "{id}: {fp} is not registered"),
            _ => assert!(
                !fps.contains(&fp),
                "{id}: {fp} is registered now: build the variant (WP-D2-11 task 5)"
            ),
        }
    }
}

/// The stale-mode-epoch variant pairs each refusal under the fenced session with the same request under the new one
/// (`expired-or-revoked-vs-valid`), and first shows the fence itself (the old session reads `invalidated`).
#[test]
fn the_stale_epoch_variant_pairs_fenced_with_valid() {
    let sc = load("ext/dev2-agent-loop-stale-mode-epoch");
    assert_eq!(
        sc.steps[0]
            .expect
            .as_ref()
            .unwrap()
            .json
            .get("/state")
            .map(String::as_str),
        Some("invalidated")
    );
    let negs: Vec<_> = sc.steps.iter().filter(|x| x.negative.is_some()).collect();
    assert_eq!(negs.len(), 2);
    for st in negs {
        let neg = st.negative.as_ref().unwrap();
        assert_eq!(
            neg.pairing,
            nv_stx_scenarios::scenario::NegativePairing::ExpiredOrRevokedVsValid
        );
        assert!(st.path.as_deref().unwrap().contains("{old_ds}"));
        let pos = sc
            .steps
            .iter()
            .find(|x| x.id.as_deref() == Some(neg.paired_positive.as_str()))
            .unwrap();
        assert!(pos.path.as_deref().unwrap().contains("{new_ds}"));
        assert_eq!(
            shape(&pos.path.as_deref().unwrap().replace("{new_ds}", "{old_ds}")),
            shape(st.path.as_deref().unwrap()),
            "the pair differs only in the session"
        );
    }
}
