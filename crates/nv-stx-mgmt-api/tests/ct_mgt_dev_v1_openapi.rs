//! `schemas/openapi/nv-stx-dev.v1.openapi.json`, the `/dev/v1` extension schema document (SEAM-17 §3.18.5, §3.26
//! "/dev/v1" row; OD-MGT-16 (a)), against the seam text. The independent source is the hand-written route list below,
//! taken from SEAM-17 §3.18.5 (cited by line on main at 61d385cfa), never from the document. The served-route side
//! (that every non-planned operation is what nv-stx-console routes) is the console's own test,
//! `services/nv-stx-console/src/tests/dev_openapi.rs`.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::collections::BTreeSet;

use serde_json::Value;

const DOC: &str = include_str!("../../../schemas/openapi/nv-stx-dev.v1.openapi.json");
const D: &str = "/dev/v1/sessions/{session_id}";

fn doc() -> Value {
    serde_json::from_str(DOC).expect("the document is JSON")
}

/// Every `(METHOD, path)` the document lists.
fn operations(v: &Value) -> BTreeSet<(String, String)> {
    let mut out = BTreeSet::new();
    for (path, item) in v["paths"].as_object().unwrap() {
        for (m, _) in item.as_object().unwrap() {
            if m != "parameters" {
                assert!(
                    out.insert((m.to_uppercase(), path.clone())),
                    "{m} {path} twice"
                );
            }
        }
    }
    out
}

/// SEAM-17 §3.18.5's routes. The family table (L2586-L2594) names the verbs; their methods follow the as-built
/// D/builds forms (create POST collection, list GET collection, detail GET item, cancel/attach/stop/restore/export
/// POST item/<verb>, remove DELETE item). `served` is what the as-built text (L2596-L2614) says the console serves,
/// or `None` where the text does not say.
fn seam_text() -> Vec<(&'static str, String, Option<bool>)> {
    let d = |s: &str| format!("{D}{s}");
    let mut v = vec![
        // L2586 session lifecycle: `POST`/`GET /dev/v1/sessions`, `GET D`, `POST D/start`, `D/stop`, `D/reset`, `D/reseed`
        ("POST", "/dev/v1/sessions".to_owned(), None),
        ("GET", "/dev/v1/sessions".to_owned(), None),
        ("GET", D.to_owned(), None),
        // L2598: `POST D/start` answers 200 with the session view (as built)
        ("POST", d("/start"), Some(true)),
        ("POST", d("/stop"), None),
        ("POST", d("/reset"), None),
        ("POST", d("/reseed"), None),
        // L2587 build/artifacts: `D/builds` create/list/detail/cancel, `D/artifacts`
        ("POST", d("/builds"), None),
        ("GET", d("/builds"), None),
        ("GET", d("/builds/{seq}"), None),
        ("POST", d("/builds/{seq}/cancel"), None),
        ("POST", d("/artifacts"), None),
        ("GET", d("/artifacts"), None),
        ("GET", d("/artifacts/{artifact_digest}"), None),
        // L2588 deployment/configuration: `D/deployments`
        ("POST", d("/deployments"), None),
        ("GET", d("/deployments"), None),
        ("GET", d("/deployments/{deployment_id}"), None),
        // L2589 workloads/tests: `D/runs` submit/list/detail/cancel; as built (WP-D1-09) a run is keyed by its `{seq}`
        // in the session, as a build is
        ("POST", d("/runs"), None),
        ("GET", d("/runs"), None),
        ("GET", d("/runs/{seq}"), None),
        ("POST", d("/runs/{seq}/cancel"), None),
        // L2590 causal inspection: the two explanations and trace/log/event queries
        ("GET", d("/requests/{request_id}/explanation"), None),
        ("GET", d("/jobs/{job_id}/explanation"), None),
        ("GET", d("/traces"), None),
        ("GET", d("/logs"), None),
        ("GET", d("/events"), None),
        // L2591 debug sessions: none. The whole `D/debug-sessions` family is retired by operator ruling q78, which
        // removed the live debugger (SEAM-17 owner ruling, 10 November 2026; #1637 marks the row "Retired (q78)")
        // L2592 failure control: `D/faults` create/list/detail/remove; as built (S2.13 WP-D1-13) a fault is keyed by its
        // `{seq}` in the session, as a run is, and the four are served (relayed to the card's dev.faults.*)
        ("POST", d("/faults"), Some(true)),
        ("GET", d("/faults"), Some(true)),
        ("GET", d("/faults/{seq}"), Some(true)),
        ("DELETE", d("/faults/{seq}"), Some(true)),
        // L2594 core bootstrap records: `POST D/core-bootstraps`, `GET D/core-bootstraps`, `GET D/core-bootstraps/{seq}`
        ("POST", d("/core-bootstraps"), None),
        ("GET", d("/core-bootstraps"), None),
        ("GET", d("/core-bootstraps/{seq}"), None),
        // L2600: `GET D/cards/{node_id}/capabilities` and `GET D/cards/{node_id}/state` (as built)
        ("GET", d("/cards/{node_id}/capabilities"), Some(true)),
        ("GET", d("/cards/{node_id}/state"), Some(true)),
    ];
    // L2593 reproduction/export: `D/checkpoints`, `D/bundles` create/list/detail/restore/export
    for (c, item) in [("/checkpoints", "{checkpoint_id}"), ("/bundles", "{seq}")] {
        v.push(("POST", d(c), None));
        v.push(("GET", d(c), None));
        v.push(("GET", d(&format!("{c}/{item}")), None));
        v.push(("POST", d(&format!("{c}/{item}/restore")), None));
        v.push(("POST", d(&format!("{c}/{item}/export")), None));
    }
    v
}

/// Routes the console serves that SEAM-17 §3.18.5 does not list: the SSH/OS action records of SEAM-23 §3.20.4
/// (`services/nv-stx-console/src/api/dev.rs` module doc). A disagreement between text and code, reported to the
/// SEAM-17 owner; the document follows the code.
const CODE_ONLY: [(&str, &str); 10] = [
    ("POST", "/os-actions"),
    ("GET", "/os-actions"),
    // WP-D1-04 task 3: the readiness projection (SEAM-17 §3.18.5's session family names "readiness")
    ("GET", "/readiness"),
    // S2.11 WP-D1-11: the third card read, relaying §3.18.4's `dev.processes.list` (the dev-ops table lists the op as
    // planned; §3.18.5 has no route for it yet)
    ("GET", "/cards/{node_id}/processes"),
    // S2.11 slice 2, WP-D1-11: the card's controlled dumps, relaying §3.18.4's `dev.dumps.list` and `dev.dumps.capture`
    // (§3.18.5 has no route for them yet)
    ("GET", "/cards/{node_id}/dumps"),
    ("POST", "/cards/{node_id}/dumps"),
    // S2.11 slice 2b: one chunk of a capture's core file, relaying `dev.dumps.fetch`
    ("GET", "/cards/{node_id}/dumps/{capture_id}/core"),
    // S2.11 slice 3: a CPU profile of the same process, relaying `dev.profiles.start`
    ("POST", "/cards/{node_id}/profiles"),
    // Test-clock slice (c) of SEAM-06 (nv-stx3's ruling (i), 20 November 2026): the card's development test-clock
    // script, relaying `dev.test_clock.get` and `dev.test_clock.set` (§3.18.5 has no route for them yet; a docs-PR line)
    ("GET", "/cards/{node_id}/test-clock"),
    ("PUT", "/cards/{node_id}/test-clock"),
];

fn is_planned(op: &Value) -> bool {
    op.get("x-nv-stx-stage").is_some()
}

/// The document's operations are exactly SEAM-17 §3.18.5's routes plus the code-only ones; the as-built rows are
/// served (no planned marker).
#[test]
fn the_operations_are_seam_17_s_3_18_5_routes() {
    let v = doc();
    let text = seam_text();
    let mut want: BTreeSet<(String, String)> = BTreeSet::new();
    for (m, p, _) in &text {
        assert!(
            want.insert(((*m).to_owned(), p.clone())),
            "{m} {p} twice in the list"
        );
    }
    for (m, s) in CODE_ONLY {
        assert!(want.insert((m.to_owned(), format!("{D}{s}"))));
    }
    assert_eq!(operations(&v), want);
    for (m, p, served) in &text {
        let op = &v["paths"][p.as_str()][m.to_lowercase()];
        if *served == Some(true) {
            assert!(
                !is_planned(op),
                "{m} {p}: the as-built text says it is served"
            );
        }
    }
    // operationIds are unique
    let ids: Vec<&str> = v["paths"]
        .as_object()
        .unwrap()
        .values()
        .flat_map(|i| i.as_object().unwrap().iter())
        .filter(|(k, _)| *k != "parameters")
        .map(|(_, op)| op["operationId"].as_str().unwrap())
        .collect();
    assert_eq!(ids.iter().collect::<BTreeSet<_>>().len(), ids.len());
}

/// SEAM-17 §3.26: OpenAPI 3.1, owned by SEAM-17 at the crate's seam version (the same stamp as the management
/// document).
#[test]
fn the_header_is_seam_17_openapi_3_1() {
    let v = doc();
    assert_eq!(v["openapi"], "3.1.0");
    assert_eq!(v["x-nv-stx-seam"], "SEAM-17");
    assert_eq!(v["x-nv-stx-seam-version"], nv_stx_mgmt_api::SEAM_VERSION);
    assert!(v["info"]["version"].as_str().is_some_and(|s| !s.is_empty()));
    let p = &v["components"]["schemas"]["Problem"]["required"];
    assert_eq!(p, &serde_json::json!(["type", "title", "status", "code"]));
}

/// A planned operation carries the management document's marker, read by the crate's own reader
/// ([`nv_stx_mgmt_api::discovery::served_document_of`] drops it), its stage is DEV-1 (SEAM-17 §9 DEV-1 row: "`/dev/v1`
/// sessions, deployments, runs, causal inspection, debug sessions, faults, bundles"), and it claims no body. Every
/// operation, planned or not, documents the problem responses of the console's session gate and concealed 404.
#[test]
fn planned_operations_carry_the_management_marker_and_no_body() {
    let v = doc();
    let served =
        nv_stx_mgmt_api::discovery::served_document_of(DOC, &BTreeSet::new()).expect("served");
    let mut planned = 0;
    for (path, item) in v["paths"].as_object().unwrap() {
        for (m, op) in item.as_object().unwrap() {
            if m == "parameters" {
                continue;
            }
            let kept = served["paths"].get(path).and_then(|i| i.get(m)).is_some();
            assert_eq!(kept, !is_planned(op), "{m} {path}");
            for code in ["401", "403", "404", "503"] {
                assert_eq!(
                    op["responses"][code]["$ref"], "#/components/responses/Problem",
                    "{m} {path} {code}"
                );
            }
            assert_eq!(op["x-nv-stx-feature"], "API-P06", "{m} {path}");
            if is_planned(op) {
                planned += 1;
                assert_eq!(op["x-nv-stx-stage"], "DEV-1", "{m} {path}");
                assert!(op.get("requestBody").is_none(), "{m} {path}");
                assert!(op.get("x-nv-stx-action").is_none(), "{m} {path}");
                for (code, r) in op["responses"].as_object().unwrap() {
                    if !code.starts_with('4') && !code.starts_with('5') {
                        assert!(r.get("content").is_none(), "{m} {path} {code}");
                    }
                }
            } else {
                let ok = op["responses"]
                    .as_object()
                    .unwrap()
                    .iter()
                    .filter(|(c, _)| c.starts_with('2'))
                    .count();
                assert!(
                    ok >= 1,
                    "{m} {path}: a served operation has its success body"
                );
            }
        }
    }
    // 11: the whole D/debug-sessions family (5 operations) retired by q78 (SEAM-17 owner ruling, 10 November 2026),
    // the four D/runs operations served since WP-D1-09, D/reset and D/reseed since WP-D1-04 task 5, the four
    // D/faults operations since S2.13 WP-D1-13, the three D/deployments operations since S2.6 (WP-D1-06 task 6), and
    // D/bundles/{seq}/export since S2.13 EX-D1-15
    assert_eq!(planned, 11);
    // the reader drops a planned feature's operations too, the same as the management document's
    let none = nv_stx_mgmt_api::discovery::served_document_of(
        DOC,
        &BTreeSet::from(["API-P06".to_owned()]),
    )
    .unwrap();
    assert!(none["paths"].as_object().unwrap().is_empty());
}

/// SEAM-17 §3.18.5 L2611-L2614: `/capabilities` is `{ops, debug, faults}`; `/state` is the eight members, every u64 a
/// decimal string, `mode` the SEAM-19 `NodeMode` name and `loaded_core` `sha256:<hex>` or `null`.
#[test]
fn the_card_views_are_the_seam_text_s() {
    let v = doc();
    let s = &v["components"]["schemas"];
    let props = |n: &str| -> BTreeSet<String> {
        s[n]["properties"]
            .as_object()
            .unwrap()
            .keys()
            .cloned()
            .collect()
    };
    let set = |xs: &[&str]| xs.iter().map(|x| (*x).to_owned()).collect::<BTreeSet<_>>();
    assert_eq!(props("CapabilitiesView"), set(&["ops", "debug", "faults"]));
    let u64s = [
        "binding_generation",
        "credential_generation",
        "delegation_revision",
        "key_epoch",
        "development_epoch",
        "journal_high_seq",
    ];
    let mut all = u64s.to_vec();
    all.extend(["mode", "loaded_core"]);
    assert_eq!(props("StateView"), set(&all));
    for f in u64s {
        assert_eq!(s["StateView"]["properties"][f]["type"], "string", "{f}");
    }
    let core = &s["StateView"]["properties"]["loaded_core"];
    assert_eq!(core["type"], serde_json::json!(["string", "null"]));
    assert_eq!(core["pattern"], "^sha256:[0-9a-f]{64}$");
    // the five snake_case NodeMode names of SEAM-19 §3.21
    let modes = s["StateView"]["properties"]["mode"]["enum"]
        .as_array()
        .unwrap();
    assert_eq!(modes.len(), 5);
    let paths = &v["paths"];
    let schema_of = |p: &str| {
        paths[format!("{D}{p}").as_str()]["get"]["responses"]["200"]["content"]["application/json"]
            ["schema"]["$ref"]
            .clone()
    };
    assert_eq!(
        schema_of("/cards/{node_id}/capabilities"),
        "#/components/schemas/CapabilitiesView"
    );
    assert_eq!(
        schema_of("/cards/{node_id}/state"),
        "#/components/schemas/StateView"
    );
    // S2.11 (code only, see CODE_ONLY): `/processes` is `{processes: [{instance, state, running_release, up_for_s}]}`,
    // the release `sha256:<hex>` or `null`, the uptime a u64 decimal string or `null`
    assert_eq!(
        schema_of("/cards/{node_id}/processes"),
        "#/components/schemas/ProcessesView"
    );
    assert_eq!(props("ProcessesView"), set(&["processes"]));
    assert_eq!(
        props("ProcessView"),
        set(&["instance", "state", "running_release", "up_for_s"])
    );
    let p = &s["ProcessView"]["properties"];
    assert_eq!(
        p["running_release"]["type"],
        serde_json::json!(["string", "null"])
    );
    assert_eq!(p["running_release"]["pattern"], "^sha256:[0-9a-f]{64}$");
    assert_eq!(p["up_for_s"]["type"], serde_json::json!(["string", "null"]));
    // S2.11 slice 2 (code only, see CODE_ONLY): `/dumps` GET is `{dumps: [{capture_id, installation_id, instance, size,
    // truncated_bytes, unreadable_segments, development_epoch}], omitted}`, every u64 a decimal string; its POST takes
    // `{installation_id}` and answers `{capture_id, size, sha256, truncated_bytes}`, the digest bare lowercase hex
    assert_eq!(
        schema_of("/cards/{node_id}/dumps"),
        "#/components/schemas/DumpsView"
    );
    assert_eq!(props("DumpsView"), set(&["dumps", "omitted"]));
    let dump_u64s = [
        "size",
        "truncated_bytes",
        "unreadable_segments",
        "development_epoch",
    ];
    let mut dump_all = dump_u64s.to_vec();
    dump_all.extend(["capture_id", "installation_id", "instance", "kind"]);
    assert_eq!(props("DumpView"), set(&dump_all));
    for f in dump_u64s {
        assert_eq!(s["DumpView"]["properties"][f]["type"], "string", "{f}");
    }
    assert_eq!(s["DumpsView"]["properties"]["omitted"]["type"], "string");
    let id = |n: &str, f: &str| s[n]["properties"][f]["pattern"].clone();
    assert_eq!(id("DumpView", "capture_id"), "^cp_[0-9a-hjkmnp-tv-z]{26}$");
    assert_eq!(
        id("DumpView", "installation_id"),
        "^in_[0-9a-hjkmnp-tv-z]{26}$"
    );
    let post = &paths[format!("{D}/cards/{{node_id}}/dumps").as_str()]["post"];
    assert_eq!(
        post["requestBody"]["content"]["application/json"]["schema"]["$ref"],
        "#/components/schemas/DumpCaptureRequest"
    );
    assert_eq!(
        post["responses"]["200"]["content"]["application/json"]["schema"]["$ref"],
        "#/components/schemas/DumpCapturedView"
    );
    assert_eq!(props("DumpCaptureRequest"), set(&["installation_id"]));
    assert_eq!(
        id("DumpCaptureRequest", "installation_id"),
        "^in_[0-9a-hjkmnp-tv-z]{26}$"
    );
    assert_eq!(
        props("DumpCapturedView"),
        set(&["capture_id", "size", "sha256", "truncated_bytes"])
    );
    assert_eq!(id("DumpCapturedView", "sha256"), "^[0-9a-f]{64}$");
    assert_eq!(
        id("DumpCapturedView", "capture_id"),
        "^cp_[0-9a-hjkmnp-tv-z]{26}$"
    );
    assert_eq!(
        s["DumpView"]["properties"]["kind"]["enum"],
        serde_json::json!(["core", "profile"])
    );
    // S2.11 slice 3: `/profiles` POST takes `{installation_id, seconds, hz?}` (1..=5 and 1..=999) and answers
    // `{capture_id, size, sha256, seconds, hz}`
    let post = &paths[format!("{D}/cards/{{node_id}}/profiles").as_str()]["post"];
    assert_eq!(
        post["requestBody"]["content"]["application/json"]["schema"]["$ref"],
        "#/components/schemas/ProfileStartRequest"
    );
    assert_eq!(
        post["responses"]["200"]["content"]["application/json"]["schema"]["$ref"],
        "#/components/schemas/ProfileStartedView"
    );
    assert_eq!(
        props("ProfileStartRequest"),
        set(&["installation_id", "seconds", "hz"])
    );
    let r = &s["ProfileStartRequest"]["properties"];
    assert_eq!(
        (
            r["seconds"]["minimum"].clone(),
            r["seconds"]["maximum"].clone()
        ),
        (1.into(), 5.into())
    );
    assert_eq!(
        (r["hz"]["minimum"].clone(), r["hz"]["maximum"].clone()),
        (1.into(), 999.into())
    );
    assert_eq!(
        props("ProfileStartedView"),
        set(&["capture_id", "size", "sha256", "seconds", "hz"])
    );
    assert_eq!(id("ProfileStartedView", "sha256"), "^[0-9a-f]{64}$");
    for n in [
        "ProfileStartRequest",
        "ProfileStartedView",
        "DumpsView",
        "DumpView",
        "DumpCaptureRequest",
        "DumpCapturedView",
    ] {
        assert_eq!(s[n]["additionalProperties"], false, "{n}");
    }
    // Test-clock slice (c) of SEAM-06 (code only, see CODE_ONLY): `/test-clock` GET and PUT answer, and PUT
    // takes, `{offset_ms, uncertainty_ms, steps: [{at_ms, jump_ms}]}`: the 64-bit members decimal strings (signed for
    // the i64s), `uncertainty_ms` a JSON integer (u32)
    assert_eq!(
        schema_of("/cards/{node_id}/test-clock"),
        "#/components/schemas/TestClockView"
    );
    let put = &paths[format!("{D}/cards/{{node_id}}/test-clock").as_str()]["put"];
    for r in [
        &put["requestBody"]["content"]["application/json"]["schema"]["$ref"],
        &put["responses"]["200"]["content"]["application/json"]["schema"]["$ref"],
    ] {
        assert_eq!(r, "#/components/schemas/TestClockView");
    }
    assert_eq!(
        props("TestClockView"),
        set(&["offset_ms", "uncertainty_ms", "steps"])
    );
    assert_eq!(props("TestClockStepView"), set(&["at_ms", "jump_ms"]));
    let i64_form = "^(0|-?[1-9][0-9]{0,18})$";
    assert_eq!(id("TestClockView", "offset_ms"), i64_form);
    assert_eq!(id("TestClockStepView", "jump_ms"), i64_form);
    assert_eq!(id("TestClockStepView", "at_ms"), "^(0|[1-9][0-9]{0,19})$");
    let unc = &s["TestClockView"]["properties"]["uncertainty_ms"];
    assert_eq!(
        (unc["type"].clone(), unc["maximum"].clone()),
        ("integer".into(), u32::MAX.into())
    );
    for n in ["TestClockView", "TestClockStepView"] {
        assert_eq!(s[n]["additionalProperties"], false, "{n}");
    }
}

/// Every `$ref` names a component that exists, and every `{name}` of a path is declared as a path parameter there.
#[test]
fn every_reference_resolves_and_every_path_parameter_is_declared() {
    let v = doc();
    fn walk(x: &Value, root: &Value) {
        match x {
            Value::Object(m) => {
                if let Some(Value::String(r)) = m.get("$ref") {
                    let ptr = r.strip_prefix('#').expect("a local reference");
                    assert!(root.pointer(ptr).is_some(), "{r} does not resolve");
                }
                m.values().for_each(|y| walk(y, root));
            }
            Value::Array(a) => a.iter().for_each(|y| walk(y, root)),
            _ => {}
        }
    }
    walk(&v, &v);
    for (path, item) in v["paths"].as_object().unwrap() {
        let names: BTreeSet<&str> = path
            .split('/')
            .filter_map(|s| s.strip_prefix('{').and_then(|s| s.strip_suffix('}')))
            .collect();
        let declared: BTreeSet<&str> = item
            .get("parameters")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .map(|p| {
                let ptr = p["$ref"].as_str().unwrap().strip_prefix('#').unwrap();
                let param = v.pointer(ptr).unwrap();
                assert_eq!(param["in"], "path");
                assert_eq!(param["required"], true);
                param["name"].as_str().unwrap()
            })
            .collect();
        assert_eq!(names, declared, "{path}");
    }
}
