//! WP-D0-04 task 9 (T6): `schemas/telemetry/footprint-report.v1.schema.json` against the serialized `FootprintReport`
//! (SEAM-19 0.36 §3.23), over the fake sources of `tests.rs`: (a) a report with every field `Measured` and a known core
//! artifact on BlueField facts, (b) a report with every source failing on generic-host facts.
//!
//! The workspace has no JSON Schema validator crate, so this module carries a small structural checker (the pattern of
//! `nv-stx-testkit`'s `schema_file_matches_types`, taken further): it follows local `$ref`s and evaluates `oneOf`,
//! `type`, `const`, `enum`, `required`, `properties`, `additionalProperties`, `items`, `minLength`, `minimum`,
//! `maximum` and `pattern`. Each `pattern` is matched by a hand-written matcher keyed by its exact text, and a keyword
//! or pattern the checker does not know fails the test, so a schema edit can never be skipped silently. The checker is
//! falsified by a mutation table: each mutation of a valid report must be refused.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // test module; SEAM-01 §3.11

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use nv_stx_config::readiness::{FootprintState, RunningState};
use nv_stx_mgmt_api::footprint::Measured;
use nv_stx_package::{DeploymentProfile, PlatformFacts, TargetTriple};
use nv_stx_types::ArtifactDigest;
use serde_json::{Value, json};

use super::tests::{failing_report, fields, good_report};
use super::{CoreArtifact, FootprintReport, ReportContext, WallQuality};

/// The report's members in the SEAM-19 §3.23 sketch order.
const SKETCH_ORDER: [&str; 19] = [
    "core_version",
    "core_artifact",
    "platform",
    "state",
    "interval",
    "installed_delta_bytes",
    "rss_bytes",
    "pss_bytes",
    "cgroup_memory_bytes",
    "cgroup_memory_peak_bytes",
    "cpu_usec",
    "wakeups",
    "write_bytes",
    "network_bytes",
    "ip_egress_packets",
    "ip_ingress_packets",
    "state_bytes",
    "log_bytes",
    "package_cache_bytes",
];

fn schema() -> Value {
    let p = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../schemas/telemetry/footprint-report.v1.schema.json");
    serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap()
}

// ---- the structural checker ----

const P_U64: &str = "^(0|[1-9][0-9]{0,19})$";
const P_RFC3339_MILLIS: &str =
    r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3}Z$";
const P_DIGEST: &str = "^sha256:[0-9a-f]{64}$";

/// The schema's patterns, each by a hand matcher. An unknown pattern fails the test.
fn pattern_matches(pattern: &str, s: &str) -> bool {
    match pattern {
        P_U64 => {
            !s.is_empty()
                && s.len() <= 20
                && s.bytes().all(|b| b.is_ascii_digit())
                && (s == "0" || !s.starts_with('0'))
        }
        P_RFC3339_MILLIS => {
            let shape = b"dddd-dd-ddTdd:dd:dd.dddZ";
            s.len() == shape.len()
                && s.bytes().zip(shape.iter()).all(|(c, t)| {
                    if *t == b'd' {
                        c.is_ascii_digit()
                    } else {
                        c == *t
                    }
                })
        }
        P_DIGEST => s.strip_prefix("sha256:").is_some_and(|h| {
            h.len() == 64 && h.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        }),
        _ => panic!("pattern {pattern} has no hand matcher in this test"),
    }
}

/// Keywords the checker evaluates (or, for `description`, ignores on purpose).
const KEYWORDS: [&str; 14] = [
    "$ref",
    "oneOf",
    "type",
    "const",
    "enum",
    "required",
    "properties",
    "additionalProperties",
    "items",
    "minLength",
    "minimum",
    "maximum",
    "pattern",
    "description",
];
/// Header and container members only the root carries.
const ROOT_ONLY: [&str; 6] = [
    "$schema",
    "$id",
    "x-nv-stx-seam",
    "x-nv-stx-seam-version",
    "title",
    "$defs",
];

/// Follows a local `#/$defs/<name>` reference; any other reference, or a missing target, fails the test.
fn deref<'a>(root: &'a Value, node: &'a Value) -> &'a Value {
    match node.get("$ref") {
        Some(Value::String(r)) => {
            let name = r
                .strip_prefix("#/$defs/")
                .unwrap_or_else(|| panic!("unsupported $ref {r}"));
            let target = root["$defs"]
                .get(name)
                .unwrap_or_else(|| panic!("$ref {r} has no target"));
            assert_eq!(
                node.as_object().unwrap().len(),
                1,
                "a $ref node has siblings: {node}"
            );
            deref(root, target)
        }
        Some(other) => panic!("$ref is not a string: {other}"),
        None => node,
    }
}

fn type_ok(t: &str, v: &Value) -> bool {
    match t {
        "string" => v.is_string(),
        "object" => v.is_object(),
        "array" => v.is_array(),
        "integer" => v.is_u64() || v.is_i64(),
        "null" => v.is_null(),
        _ => panic!("type {t} is not handled by this test"),
    }
}

/// Checks `v` against `schema` (a node of `root`). `Err` names the first failure.
fn check(root: &Value, schema: &Value, v: &Value, at: &str) -> Result<(), String> {
    let schema = deref(root, schema);
    let obj = schema
        .as_object()
        .unwrap_or_else(|| panic!("{at}: schema node is not an object"));
    for k in obj.keys() {
        let root_only = std::ptr::eq(schema, root) && ROOT_ONLY.contains(&k.as_str());
        assert!(
            root_only || KEYWORDS.contains(&k.as_str()),
            "{at}: keyword {k} is not handled by this test"
        );
    }
    if let Some(branches) = obj.get("oneOf") {
        let ok = branches
            .as_array()
            .unwrap()
            .iter()
            .filter(|b| check(root, b, v, at).is_ok())
            .count();
        if ok != 1 {
            return Err(format!("{at}: {ok} oneOf branches match {v}"));
        }
    }
    if let Some(t) = obj.get("type") {
        let ok = match t {
            Value::String(t) => type_ok(t, v),
            Value::Array(ts) => ts.iter().any(|t| type_ok(t.as_str().unwrap(), v)),
            _ => panic!("{at}: bad type keyword"),
        };
        if !ok {
            return Err(format!("{at}: {v} is not of type {t}"));
        }
    }
    if let Some(c) = obj.get("const")
        && v != c
    {
        return Err(format!("{at}: {v} != const {c}"));
    }
    if let Some(e) = obj.get("enum")
        && !e.as_array().unwrap().contains(v)
    {
        return Err(format!("{at}: {v} not in enum {e}"));
    }
    if let (Some(n), Some(s)) = (obj.get("minLength"), v.as_str())
        && u64::try_from(s.chars().count()).unwrap() < n.as_u64().unwrap()
    {
        return Err(format!("{at}: {s:?} shorter than {n}"));
    }
    if let (Some(p), Some(s)) = (obj.get("pattern"), v.as_str())
        && !pattern_matches(p.as_str().unwrap(), s)
    {
        return Err(format!("{at}: {s:?} does not match {p}"));
    }
    if v.is_number() {
        let n = v.as_u64();
        if let Some(min) = obj.get("minimum").and_then(Value::as_u64)
            && n.is_none_or(|n| n < min)
        {
            return Err(format!("{at}: {v} below {min}"));
        }
        if let Some(max) = obj.get("maximum").and_then(Value::as_u64)
            && n.is_none_or(|n| n > max)
        {
            return Err(format!("{at}: {v} above {max}"));
        }
    }
    if let Some(o) = v.as_object() {
        for r in obj
            .get("required")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            if !o.contains_key(r.as_str().unwrap()) {
                return Err(format!("{at}: required member {r} missing"));
            }
        }
        let props = obj.get("properties").and_then(Value::as_object);
        let extra = obj.get("additionalProperties");
        // Only a node that describes members checks them (a `oneOf` container leaves that to its branches).
        let members = if props.is_some() || extra.is_some() {
            o.iter().collect()
        } else {
            Vec::new()
        };
        for (k, val) in members {
            let here = format!("{at}.{k}");
            match props.and_then(|p| p.get(k)) {
                Some(sub) => check(root, sub, val, &here)?,
                None => match extra {
                    Some(Value::Bool(false)) => {
                        return Err(format!("{at}: unknown member {k}"));
                    }
                    Some(sub @ Value::Object(_)) => check(root, sub, val, &here)?,
                    None => panic!("{at}: an object schema without additionalProperties"),
                    Some(other) => panic!("{at}: additionalProperties {other} not handled"),
                },
            }
        }
    }
    if let (Some(items), Some(a)) = (obj.get("items"), v.as_array()) {
        for (i, x) in a.iter().enumerate() {
            check(root, items, x, &format!("{at}[{i}]"))?;
        }
    }
    Ok(())
}

fn validate(root: &Value, v: &Value) -> Result<(), String> {
    check(root, root, v, "$")
}

/// Whether `key` is a member name anywhere in `v`.
fn has_key(v: &Value, key: &str) -> bool {
    match v {
        Value::Object(m) => m.contains_key(key) || m.values().any(|x| has_key(x, key)),
        Value::Array(a) => a.iter().any(|x| has_key(x, key)),
        _ => false,
    }
}

fn keys(v: &Value) -> BTreeSet<String> {
    v.as_object().unwrap().keys().cloned().collect()
}

fn strings(v: &Value) -> Vec<String> {
    v.as_array()
        .unwrap()
        .iter()
        .map(|x| x.as_str().unwrap().to_owned())
        .collect()
}

// ---- the two reports ----

fn bluefield_facts() -> PlatformFacts {
    PlatformFacts {
        deployment_profile: DeploymentProfile::Bluefield,
        host_class: None,
        triple: "aarch64-unknown-linux-gnu".into(),
        cpu_features: vec!["neon".into()],
        glibc: "2.39".into(),
        kernel: "6.8.0-1030-bluefield".into(),
        os: "ubuntu-24.04".into(),
        bsp: "4.16.0".into(),
        doca: Some("3.5.0098".into()),
        card: "bf3-b3220".into(),
        installed_abis: BTreeMap::from([("mgmt_api".into(), vec!["1.0".into()])]),
        installed_dependencies: vec![ArtifactDigest([9; 32])],
        // verification input only: never in the footprint report's closed platform object (asserted below)
        vendor_linked_dependencies: vec![ArtifactDigest([7; 32])],
    }
}

fn generic_facts() -> PlatformFacts {
    PlatformFacts {
        deployment_profile: DeploymentProfile::GenericHost,
        host_class: Some(TargetTriple::X86_64.generic_host_class().into()),
        triple: "x86_64-unknown-linux-gnu".into(),
        cpu_features: Vec::new(),
        glibc: "2.35".into(),
        kernel: "6.8.0-1030-aws".into(),
        os: "ubuntu-22.04".into(),
        bsp: String::new(),
        doca: None,
        card: String::new(),
        installed_abis: BTreeMap::new(),
        installed_dependencies: Vec::new(),
        vendor_linked_dependencies: Vec::new(),
    }
}

/// (a): every field `Measured`. The three fields with no host source yet are set by hand, at the edges of the `u64`
/// string form (`0` and `u64::MAX`).
fn all_measured() -> FootprintReport {
    let mut ctx = ReportContext::new(bluefield_facts(), RunningState::ActiveManagement);
    ctx.core_artifact = CoreArtifact::Known {
        digest: ArtifactDigest([7; 32]),
    };
    let mut r = good_report(&ctx);
    let as_of = r.interval.end_wall.clone();
    let reading = |v: u64| Measured::reading(v, 30, "test: set by hand", as_of.clone()).unwrap();
    r.installed_delta_bytes = reading(u64::MAX);
    r.wakeups = reading(0);
    r.package_cache_bytes = reading(12_345);
    assert!(
        fields(&r).iter().all(|(_, m)| m.is_measured()),
        "(a) is all Measured"
    );
    r
}

/// (b): every source failing; every measured field `Unavailable`.
fn all_unavailable() -> FootprintReport {
    let r = failing_report(&ReportContext::new(
        generic_facts(),
        RunningState::EnabledEmpty,
    ));
    assert!(
        fields(&r).iter().all(|(_, m)| !m.is_measured()),
        "(b) is all Unavailable"
    );
    r
}

/// The checks both reports share: member set, order, validity, and each measured field's branch.
fn agrees(root: &Value, r: &FootprintReport) -> Value {
    let v = serde_json::to_value(r).unwrap();
    let props = keys(&root["properties"]);
    let required: BTreeSet<String> = strings(&root["required"]).into_iter().collect();
    assert_eq!(
        keys(&v),
        props,
        "the schema's properties are the serialized members"
    );
    assert_eq!(required, props, "every member is required");
    assert_eq!(
        props,
        SKETCH_ORDER.iter().map(|s| (*s).to_owned()).collect(),
        "the sketch's members"
    );
    // Order: serde_json's `Value` sorts members, so read the serialized text. Every top-level name is unique in it.
    let text = serde_json::to_string(r).unwrap();
    let pos: Vec<usize> = SKETCH_ORDER
        .iter()
        .map(|k| {
            text.find(&format!("\"{k}\":"))
                .unwrap_or_else(|| panic!("{k}"))
        })
        .collect();
    assert!(
        pos.windows(2).all(|w| w[0] < w[1]),
        "members in the sketch order: {text}"
    );
    validate(root, &v).unwrap_or_else(|e| panic!("the report does not validate: {e}\n{v:#}"));
    // Each measured field: the schema names measured_u64, and the value's status and member set are one branch's.
    let branches = root["$defs"]["measured_u64"]["oneOf"].as_array().unwrap();
    for (name, measured) in fields(r) {
        assert_eq!(
            root["properties"][name]["$ref"], "#/$defs/measured_u64",
            "{name}"
        );
        let field = &v[name];
        // An independent oracle (check-your-work A6): SEAM-17 0.17's own decoder reads the member back unchanged.
        let decoded: Measured<u64> = serde_json::from_value(field.clone())
            .unwrap_or_else(|e| panic!("{name}: SEAM-17's decoder refuses {field}: {e}"));
        assert_eq!(&decoded, measured, "{name}");
        let matching: Vec<&Value> = branches
            .iter()
            .filter(|b| {
                b["properties"]["status"]["const"] == field["status"]
                    && keys(&b["properties"]) == keys(field)
            })
            .collect();
        assert_eq!(matching.len(), 1, "{name}: {field}");
    }
    // The monotonic times are JSON strings, the decimal text of the u64s.
    for (k, n) in [
        ("start_monotonic_ms", r.interval.start_monotonic_ms),
        ("end_monotonic_ms", r.interval.end_monotonic_ms),
    ] {
        assert_eq!(v["interval"][k], Value::String(n.to_string()), "{k}");
    }
    v
}

#[test]
fn the_schema_and_an_all_measured_report_agree() {
    let root = schema();
    let r = all_measured();
    let v = agrees(&root, &r);
    assert!(has_key(&v, "value"), "a measured report carries values");
    assert_eq!(
        v["installed_delta_bytes"]["value"],
        json!("18446744073709551615")
    );
    assert_eq!(v["wakeups"]["value"], json!("0"));
    assert_eq!(v["cpu_usec"]["value"], json!("250000"));
    assert_eq!(v["state"], json!("active_management"));
    assert_eq!(
        serde_json::to_string(&r.core_artifact).unwrap(),
        format!(
            r#"{{"status":"known","digest":"sha256:{}"}}"#,
            "07".repeat(32)
        )
    );
    assert_eq!(
        serde_json::to_string(&r.interval).unwrap(),
        r#"{"start_monotonic_ms":"1000","end_monotonic_ms":"31000","start_wall":"2025-11-04T23:46:40.000Z","end_wall":"2025-11-04T23:47:10.000Z","wall_quality":"synchronized"}"#
    );
    assert_eq!(v["platform"]["host_class"], Value::Null);
    assert_eq!(
        v["platform"]["installed_abis"],
        json!({"mgmt_api": ["1.0"]})
    );
    assert_eq!(
        v["platform"]["installed_dependencies"],
        json!([format!("sha256:{}", "09".repeat(32))])
    );
    // the step-7 vendor-linked set is verification input, never a reported fact (the schema's platform is closed)
    assert!(
        v["platform"].get("vendor_linked_dependencies").is_none(),
        "{}",
        v["platform"]
    );
}

#[test]
fn the_schema_and_an_all_unavailable_report_agree() {
    let root = schema();
    let r = all_unavailable();
    let v = agrees(&root, &r);
    assert!(
        !has_key(&v, "value"),
        "an unavailable report carries no value member anywhere: {v}"
    );
    assert_eq!(
        serde_json::to_string(&r.core_artifact).unwrap(),
        r#"{"status":"unavailable","reason":"no-install-record"}"#
    );
    assert_eq!(
        serde_json::to_string(&r.interval).unwrap(),
        r#"{"start_monotonic_ms":"1000","end_monotonic_ms":"31000","start_wall":"2025-11-04T23:46:40.000Z","end_wall":"2025-11-04T23:47:10.000Z","wall_quality":"unknown"}"#
    );
    assert_eq!(
        serde_json::to_string(&r.rss_bytes).unwrap(),
        r#"{"status":"unavailable","reason":"missing"}"#
    );
    assert_eq!(
        serde_json::to_string(&r.platform).unwrap(),
        r#"{"deployment_profile":"generic-host","host_class":"generic-x86_64-nvme","triple":"x86_64-unknown-linux-gnu","cpu_features":[],"glibc":"2.35","kernel":"6.8.0-1030-aws","os":"ubuntu-22.04","bsp":"","doca":null,"card":"","installed_abis":{},"installed_dependencies":[]}"#
    );
    assert_eq!(v["state"], json!("enabled_empty"));
}

#[test]
fn the_schemas_enums_and_consts_are_the_types_strings() {
    let root = schema();
    let d = &root["$defs"];
    let states: Vec<String> = [
        FootprintState::Absent,
        FootprintState::Dormant,
        FootprintState::EnabledEmpty,
        FootprintState::ActiveManagement,
        FootprintState::EnrolledMaintenance,
    ]
    .iter()
    .map(ser)
    .collect();
    assert_eq!(strings(&d["state"]["enum"]), states);
    let quality: Vec<String> = [WallQuality::Synchronized, WallQuality::Unknown]
        .iter()
        .map(ser)
        .collect();
    assert_eq!(strings(&d["wall_quality"]["enum"]), quality);
    let profiles: Vec<String> = [DeploymentProfile::Bluefield, DeploymentProfile::GenericHost]
        .iter()
        .map(ser)
        .collect();
    assert_eq!(
        strings(&d["platform"]["properties"]["deployment_profile"]["enum"]),
        profiles
    );
    let classes: Vec<Value> = d["platform"]["properties"]["host_class"]["enum"]
        .as_array()
        .unwrap()
        .clone();
    assert_eq!(
        classes,
        vec![
            json!(TargetTriple::X86_64.generic_host_class()),
            json!(TargetTriple::Aarch64.generic_host_class()),
            Value::Null
        ]
    );
    let consts = |def: &str| -> Vec<Value> {
        d[def]["oneOf"]
            .as_array()
            .unwrap()
            .iter()
            .map(|b| b["properties"]["status"]["const"].clone())
            .collect()
    };
    let artifact = [
        CoreArtifact::Known {
            digest: ArtifactDigest([1; 32]),
        },
        CoreArtifact::Unavailable { reason: "x".into() },
    ]
    .map(|c| serde_json::to_value(c).unwrap()["status"].clone());
    assert_eq!(consts("core_artifact"), artifact.to_vec());
    let as_of = nv_stx_mgmt_api::meta::Rfc3339Millis::from_unix_millis(0).unwrap();
    let measured = [
        Measured::reading(1_u64, 1, "m", as_of).unwrap(),
        Measured::<u64>::unavailable("r").unwrap(),
    ]
    .map(|m| serde_json::to_value(m).unwrap()["status"].clone());
    assert_eq!(consts("measured_u64"), measured.to_vec());
}

/// A unit enum's serialized string.
fn ser<T: serde::Serialize>(x: &T) -> String {
    serde_json::to_value(x)
        .unwrap()
        .as_str()
        .unwrap()
        .to_owned()
}

#[test]
fn every_closed_object_in_the_schema_requires_all_its_members() {
    fn walk(v: &Value, at: &str) {
        match v {
            Value::Object(m) => {
                if let Some(props) = m.get("properties").and_then(Value::as_object) {
                    assert_eq!(
                        m.get("additionalProperties"),
                        Some(&Value::Bool(false)),
                        "{at}: an object with properties is closed"
                    );
                    let req: BTreeSet<String> = strings(&m["required"]).into_iter().collect();
                    let names: BTreeSet<String> = props.keys().cloned().collect();
                    assert_eq!(req, names, "{at}: required = every member");
                }
                for (k, x) in m {
                    walk(x, &format!("{at}.{k}"));
                }
            }
            Value::Array(a) => {
                for (i, x) in a.iter().enumerate() {
                    walk(x, &format!("{at}[{i}]"));
                }
            }
            _ => {}
        }
    }
    let root = schema();
    walk(&root, "$");
    assert_eq!(root["x-nv-stx-seam"], json!("SEAM-19"));
}

/// The checker can fail: each mutation of a valid report is refused (the unmutated reports pass, above).
#[test]
fn the_checker_refuses_each_mutation_of_a_valid_report() {
    let root = schema();
    let good = serde_json::to_value(all_measured()).unwrap();
    let bad = serde_json::to_value(all_unavailable()).unwrap();
    assert!(validate(&root, &good).is_ok() && validate(&root, &bad).is_ok());
    type Mutation = (&'static str, fn(&mut Value));
    let on_good: [Mutation; 11] = [
        ("missing member", |v| {
            v.as_object_mut().unwrap().remove("wakeups");
        }),
        ("unknown top-level member (v2's limits)", |v| {
            v["limits"] = json!({});
        }),
        ("monotonic ms as a number", |v| {
            v["interval"]["start_monotonic_ms"] = json!(1000);
        }),
        ("leading zero in a u64 string", |v| {
            v["rss_bytes"]["value"] = json!("01");
        }),
        ("u64 value as a number", |v| {
            v["rss_bytes"]["value"] = json!(5)
        }),
        ("interval_s 0", |v| v["rss_bytes"]["interval_s"] = json!(0)),
        ("empty method", |v| v["rss_bytes"]["method"] = json!("")),
        ("as_of without milliseconds", |v| {
            v["rss_bytes"]["as_of"] = json!("2025-11-04T23:47:10Z");
        }),
        ("unknown state", |v| v["state"] = json!("running")),
        ("upper-case digest", |v| {
            v["core_artifact"]["digest"] = json!(format!("sha256:{}", "AB".repeat(32)));
        }),
        ("unknown platform member", |v| {
            v["platform"]["extra"] = json!("x");
        }),
    ];
    let on_bad: [Mutation; 5] = [
        ("a value on an unavailable reading", |v| {
            v["rss_bytes"]["value"] = json!("0");
        }),
        ("empty reason", |v| v["rss_bytes"]["reason"] = json!("")),
        ("unknown status", |v| {
            v["rss_bytes"]["status"] = json!("zero")
        }),
        ("unknown wall quality", |v| {
            v["interval"]["wall_quality"] = json!("unsynchronized");
        }),
        ("unknown host class", |v| {
            v["platform"]["host_class"] = json!("generic-riscv64-nvme");
        }),
    ];
    for (base, table) in [(&good, &on_good[..]), (&bad, &on_bad[..])] {
        for (name, mutate) in table {
            let mut v = base.clone();
            mutate(&mut v);
            assert!(
                validate(&root, &v).is_err(),
                "mutation `{name}` was accepted"
            );
        }
    }
}

#[test]
fn an_unavailable_core_artifact_needs_a_reason() {
    // DENY: an empty reason does not serialize (check-your-work A9).
    let empty = CoreArtifact::Unavailable {
        reason: String::new(),
    };
    assert!(serde_json::to_value(&empty).is_err());
    // PRESERVE: a reason serializes in the tagged form.
    let named = CoreArtifact::Unavailable {
        reason: "no-install-record".into(),
    };
    assert_eq!(
        serde_json::to_value(&named).unwrap(),
        json!({"status": "unavailable", "reason": "no-install-record"})
    );
}
