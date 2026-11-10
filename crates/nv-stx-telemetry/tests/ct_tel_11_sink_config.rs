//! CT-TEL-11, unit half (SEAM-18 §10; INV-TEL-06; WP-D3-22 task 3): an OTLP metrics sink or a vendor export configured
//! for audit is refused (`TEL_AUDIT_SINK_UNQUALIFIED`), an ill-formed sink document is refused (`MGT_FIELD_INVALID`)
//! with the exact field path, and a refused document builds nothing.
//!
//! - **Oracle.** The golden cases in `schemas/telemetry/fixtures/sinks/`: `<case>.json` is the document, and
//!   `<case>.expect.json` the outcome written from the seam text and the SEAM-18 owner's rulings S1-S8 (never
//!   generated). Each case is decoded here with `serde_json`, independently of the agent's decoder.
//! - **Construction.** A counting [`SinkFactory`] is run over whatever `configure` returns: every refusal yields no
//!   set, so the factory counts zero `build` and zero `build_audit` calls; every valid case counts exactly its export
//!   sinks and audit grants.
//! - **Bounds** too large for a readable fixture (the 2048- and 2049-byte endpoints) are built in code below.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::cell::Cell;
use std::path::PathBuf;

use nv_stx_telemetry::audit::proto::ScopeKind;
use nv_stx_telemetry::export::sink::{
    AuditSinkGrant, ConfiguredSink, MAX_ENDPOINT_BYTES, MAX_SINKS, Plane, SinkFactory, SinkRefusal,
    SinkSet, SinkSpec, check_schema,
};
use serde_json::Value;

/// Counts what it is asked to build.
#[derive(Default)]
struct Counting {
    builds: Cell<u32>,
    audit_builds: Cell<u32>,
}

impl SinkFactory for Counting {
    type Sink = ();
    type Error = ();
    fn build(&self, sink: &ConfiguredSink) -> Result<(), ()> {
        assert!(
            !sink.planes().contains(Plane::Audit),
            "build never sees an audit sink"
        );
        self.builds.set(self.builds.get() + 1);
        Ok(())
    }
    fn build_audit(&self, grant: AuditSinkGrant<'_>) -> Result<(), ()> {
        assert!(grant.kind().is_r2(), "a grant is always an R2 kind");
        self.audit_builds.set(self.audit_builds.get() + 1);
        Ok(())
    }
}

/// Configures `specs` for `scope` and builds whatever the result allows: the outcome and the (builds, audit builds)
/// the factory counted.
fn configure_and_build(
    scope: ScopeKind,
    specs: &[SinkSpec<'_>],
) -> (Result<SinkSet, SinkRefusal>, (u32, u32)) {
    let f = Counting::default();
    let r = SinkSet::configure(scope, specs);
    if let Ok(set) = &r {
        for s in set.export_sinks() {
            f.build(s).unwrap();
        }
        for g in set.audit_grants() {
            f.build_audit(g).unwrap();
        }
    }
    (r, (f.builds.get(), f.audit_builds.get()))
}

fn fixtures() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../schemas/telemetry/fixtures/sinks")
}

fn scope(s: &str) -> ScopeKind {
    match s {
        "system" => ScopeKind::System,
        "namespace" => ScopeKind::Namespace,
        "node" => ScopeKind::Node,
        "tenant" => ScopeKind::Tenant,
        "unspecified" => ScopeKind::Unspecified,
        other => panic!("fixture scope {other}"),
    }
}

/// One fixture through `check_schema` and `configure`, compared with its `.expect.json`.
fn run_case(case: &str) {
    let dir = fixtures();
    let doc: Value =
        serde_json::from_str(&std::fs::read_to_string(dir.join(format!("{case}.json"))).unwrap())
            .unwrap_or_else(|e| panic!("{case}: {e}"));
    let expect: Value = serde_json::from_str(
        &std::fs::read_to_string(dir.join(format!("{case}.expect.json"))).unwrap(),
    )
    .unwrap_or_else(|e| panic!("{case}.expect: {e}"));
    let text = |v: &Value| {
        v.as_str()
            .unwrap_or_else(|| panic!("{case}: {v}"))
            .to_owned()
    };
    let sinks: Vec<(String, String, String, Vec<String>, String)> = doc["sinks"]
        .as_array()
        .unwrap_or_else(|| panic!("{case}: sinks"))
        .iter()
        .map(|s| {
            (
                text(&s["name"]),
                text(&s["kind"]),
                text(&s["endpoint"]),
                s["planes"].as_array().unwrap().iter().map(text).collect(),
                text(&s["audit_ack"]),
            )
        })
        .collect();
    let planes: Vec<Vec<&str>> = sinks
        .iter()
        .map(|s| s.3.iter().map(String::as_str).collect())
        .collect();
    let specs: Vec<SinkSpec<'_>> = sinks
        .iter()
        .zip(&planes)
        .map(|(s, p)| SinkSpec {
            name: &s.0,
            kind: &s.1,
            endpoint: &s.2,
            planes: p,
            audit_ack: &s.4,
        })
        .collect();
    let (got, built) = match check_schema(&text(&doc["schema"])) {
        Err(r) => (Err(r), (0, 0)),
        Ok(()) => configure_and_build(scope(&text(&expect["scope"])), &specs),
    };
    match text(&expect["outcome"]).as_str() {
        "refused" => {
            let r = got
                .err()
                .unwrap_or_else(|| panic!("{case}: want a refusal"));
            assert_eq!(r.code(), text(&expect["code"]), "{case}");
            assert_eq!(r.path(), text(&expect["path"]), "{case}");
            assert_eq!(built, (0, 0), "{case}: a refusal builds nothing");
            // SEAM-18 INV-TEL-10: neither form prints an endpoint
            for s in &sinks {
                assert!(
                    !format!("{r}").contains(&s.2) && !format!("{r:?}").contains(&s.2),
                    "{case}"
                );
            }
        }
        "valid" => {
            let set = got.unwrap_or_else(|r| panic!("{case}: refused {r}"));
            let want = (
                u32::try_from(expect["exports"].as_u64().unwrap()).unwrap(),
                u32::try_from(expect["grants"].as_u64().unwrap()).unwrap(),
            );
            assert_eq!(built, want, "{case}: (builds, audit builds)");
            assert_eq!(set.len(), sinks.len(), "{case}");
            let names: Vec<&str> = set.views().map(|v| v.name()).collect();
            let want_names: Vec<&str> = sinks.iter().map(|s| s.0.as_str()).collect();
            assert_eq!(names, want_names, "{case}: document order");
            assert!(!format!("{set:?}").contains("https://"), "{case}");
        }
        other => panic!("{case}: outcome {other}"),
    }
}

/// Every fixture pair in the directory, so a case added there runs here.
#[test]
fn ct_tel_11_every_fixture_case() {
    let mut cases: Vec<String> = std::fs::read_dir(fixtures())
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .filter_map(|n| {
            n.strip_suffix(".json")
                .filter(|c| !c.ends_with(".expect"))
                .map(str::to_owned)
        })
        .collect();
    cases.sort();
    // the §4 cases of the plan with a fixture: D1-D6, I1-I4, I6-I14, A1-A5
    assert_eq!(cases.len(), 24, "{cases:?}");
    for c in &cases {
        assert!(
            fixtures().join(format!("{c}.expect.json")).is_file(),
            "{c} has no expectation"
        );
        run_case(c);
    }
}

/// The CT-TEL-11 case by name: an OTLP metrics sink configured for audit is refused, builds nothing, and the same
/// sink without audit is configured (PRESERVE).
#[test]
fn ct_tel_11_otlp_metrics_with_audit_is_unqualified() {
    let url = "https://otel.example/v1";
    let deny = [SinkSpec {
        name: "otel",
        kind: "otlp",
        endpoint: url,
        planes: &["metrics", "audit"],
        audit_ack: "none",
    }];
    let (r, built) = configure_and_build(ScopeKind::System, &deny);
    assert_eq!(r.unwrap_err(), SinkRefusal::Unqualified { index: 0 });
    assert_eq!(built, (0, 0));
    let allow = [SinkSpec {
        planes: &["metrics"],
        ..deny[0]
    }];
    let (r, built) = configure_and_build(ScopeKind::System, &allow);
    assert!(r.is_ok());
    assert_eq!(built, (1, 0));
}

/// I5 and A5's byte bound: a 2049-byte endpoint is `sinks[0].endpoint` and builds nothing; 2048 bytes is valid, in a
/// namespace scope, beside 15 more sinks (the 16-sink bound).
#[test]
fn ct_tel_11_the_endpoint_and_sink_bounds() {
    let max = format!(
        "https://h/{}",
        "a".repeat(MAX_ENDPOINT_BYTES - "https://h/".len())
    );
    assert_eq!(max.len(), 2048);
    let over = format!("{max}a");
    let names: Vec<String> = (0..MAX_SINKS).map(|i| format!("s{i}")).collect();
    let specs: Vec<SinkSpec<'_>> = names
        .iter()
        .map(|n| SinkSpec {
            name: n,
            kind: "otlp",
            endpoint: &max,
            planes: &["metrics"],
            audit_ack: "none",
        })
        .collect();
    let (r, built) = configure_and_build(ScopeKind::Namespace, &specs);
    assert_eq!(r.unwrap().len(), 16);
    assert_eq!(built, (16, 0));
    let mut bad = specs.clone();
    bad[0].endpoint = &over;
    let (r, built) = configure_and_build(ScopeKind::Namespace, &bad);
    assert_eq!(
        r.unwrap_err(),
        SinkRefusal::FieldInvalid {
            path: "sinks[0].endpoint"
        }
    );
    assert_eq!(built, (0, 0));
}

/// The variants of I4, I8, I9 and I13 that have no fixture of their own.
#[test]
fn ct_tel_11_more_ill_formed_variants() {
    let one = |name: &'static str, endpoint: &'static str, planes: &'static [&'static str]| {
        [SinkSpec {
            name,
            kind: "otlp",
            endpoint,
            planes,
            audit_ack: "none",
        }]
    };
    let long_name = "a".repeat(64);
    let long = [SinkSpec {
        name: &long_name,
        ..one("x", "https://h", &["metrics"])[0]
    }];
    for (case, specs, path) in [
        (
            "fragment",
            one("a", "https://h/x#f", &["metrics"]).to_vec(),
            "sinks[0].endpoint",
        ),
        ("64-byte name", long.to_vec(), "sinks[0].name"),
        (
            "empty planes",
            one("a", "https://h", &[]).to_vec(),
            "sinks[0].planes",
        ),
        (
            "unknown plane",
            one("a", "https://h", &["profiles"]).to_vec(),
            "sinks[0].planes",
        ),
    ] {
        let (r, built) = configure_and_build(ScopeKind::System, &specs);
        assert_eq!(r.unwrap_err(), SinkRefusal::FieldInvalid { path }, "{case}");
        assert_eq!(built, (0, 0), "{case}");
    }
    let ok = one("a", "https://h", &["metrics"]);
    for s in [ScopeKind::Unspecified, ScopeKind::Tenant, ScopeKind::Node] {
        let (r, built) = configure_and_build(s, &ok);
        assert_eq!(
            r.unwrap_err(),
            SinkRefusal::FieldInvalid { path: "scope" },
            "{s:?}"
        );
        assert_eq!(built, (0, 0));
    }
    for s in [ScopeKind::System, ScopeKind::Namespace] {
        assert_eq!(configure_and_build(s, &ok).1, (1, 0), "{s:?}");
    }
}

/// Registry: both refusal names are registered in their fragments (SEAM-20 §3.4), the TEL code at ordinal 3 with the
/// S1 values.
#[test]
fn ct_tel_11_the_codes_are_registered() {
    let tel = include_str!("../../../schemas/errors/tel.v1.toml");
    let mgt = include_str!("../../../schemas/errors/mgt.v1.toml");
    let entry = tel
        .split("[[code]]")
        .find(|e| e.contains("\"TEL_AUDIT_SINK_UNQUALIFIED\""))
        .expect("registered");
    for line in [
        "ordinal        = 3",
        "kind           = \"validation_failed\"",
        "retry          = \"no\"",
        "effect         = \"none\"",
    ] {
        assert!(entry.contains(line), "{line}");
    }
    assert!(mgt.contains("name           = \"MGT_FIELD_INVALID\""));
    assert_eq!(
        SinkRefusal::Unqualified { index: 0 }.code(),
        "TEL_AUDIT_SINK_UNQUALIFIED"
    );
}
