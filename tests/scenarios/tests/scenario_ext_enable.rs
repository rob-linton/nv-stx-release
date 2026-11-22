//! The plugin enable/disable scenario (S2.9 part A; `ext/plugin-enable-disable/scenario.toml`). Its expectations are
//! checked against the sources that define them, read as text and independently of the scenario crate: the route
//! registry for every path, storage's answer renderers for the 200 bodies and the binding disable body's field, so a
//! renamed route, field or body turns this red before a bed run would.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use nv_stx_scenarios::scenario::{Method, Op, Scenario};
use std::path::Path;

const SCENARIO: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/ext/plugin-enable-disable/scenario.toml"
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
fn the_enable_disable_scenario_matches_the_routes_and_answers() {
    let sc = Scenario::load(Path::new(SCENARIO)).unwrap();
    assert_eq!(
        (sc.code.as_str(), sc.name.as_str()),
        ("ext", "plugin-enable-disable")
    );

    // every path is a registered POST route, and all four change routes are exercised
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
    let mut used = std::collections::BTreeSet::new();
    for s in &sc.steps {
        assert_eq!((s.op, s.method), (Op::Mgmt, Some(Method::Post)));
        let path = shape(s.path.as_deref().unwrap());
        assert!(posts.contains(&path), "{path} is no registered POST route");
        used.insert(path);
    }
    for tail in [
        "/plugin-bindings/{}/enable",
        "/plugin-bindings/{}/disable",
        "/plugin-installations/{}/enable",
        "/plugin-installations/{}/disable",
    ] {
        assert!(
            used.iter().any(|p| p.ends_with(tail)),
            "{tail} is not exercised"
        );
    }

    // storage renders both 200 bodies with these fields, and reads the binding disable's `teardown`
    let binding = source("services/nv-stx-storage/src/scc_metadata/plugin_binding.rs");
    let install = source("services/nv-stx-storage/src/scc_metadata/tenant_installation.rs");
    assert!(
        binding.contains("\"{{\\\"binding_id\\\":\\\"{}\\\",\\\"generation\\\":\\\"{}\\\"}}\"")
    );
    assert!(
        install
            .contains("\"{{\\\"installation_id\\\":\\\"{}\\\",\\\"generation\\\":\\\"{}\\\"}}\"")
    );
    assert!(binding.contains("struct DisableBody {\n    teardown: String,"));

    // each resource's generations: create 1, change 2, the repeated state still 2, change back 3
    for (field, verb_order) in [
        ("/binding_id", ["/disable", "/disable", "/enable"]),
        ("/installation_id", ["/disable", "/disable", "/enable"]),
    ] {
        let changes: Vec<_> = sc
            .steps
            .iter()
            .filter(|s| s.negative.is_none() && s.idempotency_key.is_some())
            .filter_map(|s| {
                let e = s.expect.as_ref()?;
                (e.status == Some(200) && e.json.contains_key(field)).then_some(s)
            })
            .collect();
        let got: Vec<(&str, &str)> = changes
            .iter()
            .map(|s| {
                let p = s.path.as_deref().unwrap();
                let verb = &p[p.rfind('/').unwrap()..];
                let g = s.expect.as_ref().unwrap().json["/generation"].as_str();
                (verb, g)
            })
            .collect();
        let want: Vec<(&str, &str)> = verb_order.into_iter().zip(["2", "2", "3"]).collect();
        assert_eq!(got, want, "{field}");
    }

    // DENY beside each ALLOW: tenant B's admin is the concealed not-found on both resources
    let denied: Vec<(&str, &str)> = sc
        .steps
        .iter()
        .filter_map(|s| {
            let n = s.negative.as_ref()?;
            assert_eq!(s.actor.as_deref(), Some("b"));
            assert_eq!(s.expect.as_ref().unwrap().status, Some(404));
            Some((n.paired_positive.as_str(), n.guard.as_str()))
        })
        .collect();
    assert_eq!(
        denied,
        [
            ("bind-disable", "not_found"),
            ("install-disable", "not_found")
        ]
    );
}
