//! The plugin-binding state scenario (S2.9 part A; `ext/plugin-binding-state/scenario.toml`). Its expectations are
//! checked against the sources that define them, read as text and independently of the scenario crate: the route
//! registry for every path, and storage's 201 renderer for the `effective_state` field and the two values the
//! scenario documents, so a renamed route, field or state turns this red before a bed run would.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use nv_stx_scenarios::scenario::{Method, Op, Scenario};
use std::path::Path;

const STATE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/ext/plugin-binding-state/scenario.toml"
);

fn source(rel: &str) -> String {
    std::fs::read_to_string(format!("{}/../../{rel}", env!("CARGO_MANIFEST_DIR"))).unwrap()
}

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
fn the_binding_state_scenario_reads_the_state_storage_renders() {
    let sc = Scenario::load(Path::new(STATE)).unwrap();
    assert_eq!(
        (sc.code.as_str(), sc.name.as_str()),
        ("ext", "plugin-binding-state")
    );

    // every path is a registered POST route
    let routes = source("crates/nv-stx-mgmt-api/src/generated/routes.rs");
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
    for s in &sc.steps {
        assert_eq!((s.op, s.method), (Op::Mgmt, Some(Method::Post)));
        let path = s.path.as_deref().unwrap();
        assert!(
            posts.contains(&shape(path)),
            "{path} is no registered POST route"
        );
    }

    // storage's 201 names the field and renders both documented values (S3.3 `created_body`)
    let storage = source("services/nv-stx-storage/src/scc_metadata/plugin_binding.rs");
    assert!(
        storage.contains("\\\"effective_state\\\":\\\"{state}\\\""),
        "the 201 field"
    );
    for v in ["pending", "active"] {
        assert!(
            storage.contains(&format!("EffectiveState::{} => \"{v}\"", capitalised(v))),
            "storage renders {v}"
        );
    }
    let header = std::fs::read_to_string(STATE).unwrap();
    for v in ["#   active ", "#   pending "] {
        assert!(header.contains(v), "the header documents `{}`", v.trim());
    }

    // the create and its replay both expect the run's `{effective_state}`, and the replay names the saved binding
    let bind: Vec<_> = sc
        .steps
        .iter()
        .filter(|s| {
            s.path.as_deref().unwrap().ends_with("/plugin-bindings") && s.negative.is_none()
        })
        .collect();
    assert_eq!(bind.len(), 2);
    for s in &bind {
        let e = s.expect.as_ref().unwrap();
        assert_eq!(e.status, Some(201));
        assert_eq!(
            e.json.get("/effective_state").map(String::as_str),
            Some("{effective_state}")
        );
        assert_eq!(s.idempotency_key.as_deref(), Some("ext-state-bind-{run}"));
    }
    assert_eq!(
        bind[0].save.get("binding").map(String::as_str),
        Some("/binding_id")
    );
    assert_eq!(
        bind[1]
            .expect
            .as_ref()
            .unwrap()
            .json
            .get("/binding_id")
            .map(String::as_str),
        Some("{binding}")
    );

    // DENY beside the ALLOW: tenant B's admin on the same bucket is the concealed not-found (the kind; no detail code)
    let denied: Vec<_> = sc
        .steps
        .iter()
        .filter_map(|s| Some((s, s.negative.as_ref()?)))
        .collect();
    assert_eq!(denied.len(), 1);
    let (s, n) = denied[0];
    assert_eq!(s.actor.as_deref(), Some("b"));
    assert_eq!(
        (n.paired_positive.as_str(), n.guard.as_str()),
        ("bind", "not_found")
    );
    assert_eq!(s.expect.as_ref().unwrap().status, Some(404));
}

fn capitalised(v: &str) -> String {
    let mut c = v.chars();
    c.next()
        .map(|f| f.to_ascii_uppercase().to_string() + c.as_str())
        .unwrap_or_default()
}
