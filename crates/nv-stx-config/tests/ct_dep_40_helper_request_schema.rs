//! CT-DEP-40 (schema half, S1.18 slice 2a): `schemas/config/helper-request.v1.schema.json` against the parser
//! `nv_stx_config::helper::HelperRequest::parse`, with a small structural validator over the schema's own keywords
//! (`type`, `const`, `enum`, `required`, `properties`, `additionalProperties: false`, `oneOf`, `$ref`, `minimum`,
//! `minLength`, `maxLength`, `maximum`). Of `pattern`, only the digest's is evaluated (by hand); for the others the
//! parser's canonical-text rules are the oracle. ALLOW: the allow fixtures (`unit_control`, and since S1.7
//! `install_release` and `activate_generation`) validate and parse. DENY: an unknown member (top level and in
//! `action`), another schema string, an unknown verb, a `staged_dir`, an uppercase digest, a negative or oversize
//! generation and a target other than a hostable installation or the `kms`, `storage` or `lb` role (every other role reserved, a role
//! beside an installation, a `null` role) are refused by both.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)] // test crate; SEAM-01 §3.11

use nv_stx_config::bootstrap::HOSTABLE_PROVIDERS;
use nv_stx_config::helper::{HelperRequest, MAX_GENERATION, REQUEST_SCHEMA, role_target_name};
use nv_stx_config::role_activation::ACTIVATED_ROLES;
use serde_json::{Value, json};

/// The schema's digest pattern, the only `pattern` this validator evaluates.
const DIGEST_PATTERN: &str = "^sha256:[0-9a-f]{64}$";

fn schema() -> Value {
    let p = format!(
        "{}/../../schemas/config/helper-request.v1.schema.json",
        env!("CARGO_MANIFEST_DIR")
    );
    let text = std::fs::read_to_string(&p)
        .unwrap_or_else(|e| panic!("harness: {p} is not readable (NO DATA): {e}"));
    serde_json::from_str(&text).expect("harness: the schema is not JSON (NO DATA)")
}

fn resolve<'a>(root: &'a Value, s: &'a Value) -> &'a Value {
    match s.get("$ref").and_then(Value::as_str) {
        Some(r) => {
            let name = r.strip_prefix("#/$defs/").expect("only local $defs refs");
            &root["$defs"][name]
        }
        None => s,
    }
}

/// `Err(path)` names the first rule the instance breaks.
fn validate(root: &Value, s: &Value, v: &Value, path: &str) -> Result<(), String> {
    let s = resolve(root, s);
    if let Some(c) = s.get("const")
        && c != v
    {
        return Err(format!("{path}: const"));
    }
    if let Some(e) = s.get("enum").and_then(Value::as_array)
        && !e.contains(v)
    {
        return Err(format!("{path}: enum"));
    }
    if let Some(alts) = s.get("oneOf").and_then(Value::as_array) {
        let n = alts
            .iter()
            .filter(|a| validate(root, a, v, path).is_ok())
            .count();
        if n != 1 {
            return Err(format!("{path}: oneOf matched {n}"));
        }
    }
    match s.get("type").and_then(Value::as_str) {
        Some("object") => {
            let o = v.as_object().ok_or(format!("{path}: not an object"))?;
            for r in s
                .get("required")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
            {
                if !o.contains_key(r.as_str().unwrap()) {
                    return Err(format!("{path}: missing {r}"));
                }
            }
            let props = s.get("properties").and_then(Value::as_object);
            for (k, val) in o {
                match props.and_then(|p| p.get(k)) {
                    Some(ps) => validate(root, ps, val, &format!("{path}/{k}"))?,
                    None if s.get("additionalProperties") == Some(&Value::Bool(false)) => {
                        return Err(format!("{path}: unknown member {k}"));
                    }
                    None => {}
                }
            }
        }
        Some("string") => {
            let t = v.as_str().ok_or(format!("{path}: not a string"))?;
            if let Some(m) = s.get("minLength").and_then(Value::as_u64)
                && (t.len() as u64) < m
            {
                return Err(format!("{path}: minLength"));
            }
            if let Some(m) = s.get("maxLength").and_then(Value::as_u64)
                && (t.len() as u64) > m
            {
                return Err(format!("{path}: maxLength"));
            }
            // the one pattern evaluated here, by hand: the digest's (every other pattern's oracle is the parser)
            if s.get("pattern").and_then(Value::as_str) == Some(DIGEST_PATTERN) {
                let ok = t.strip_prefix("sha256:").is_some_and(|h| {
                    h.len() == 64
                        && h.bytes()
                            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
                });
                if !ok {
                    return Err(format!("{path}: pattern"));
                }
            }
        }
        Some("integer") => {
            let n = v.as_u64().ok_or(format!("{path}: not an integer"))?;
            if let Some(m) = s.get("minimum").and_then(Value::as_u64)
                && n < m
            {
                return Err(format!("{path}: minimum"));
            }
            if let Some(m) = s.get("maximum").and_then(Value::as_u64)
                && n > m
            {
                return Err(format!("{path}: maximum"));
            }
        }
        Some(t) => panic!("harness: the validator does not know type {t}"),
        None => {}
    }
    Ok(())
}

fn allow_fixture() -> Value {
    json!({"schema": REQUEST_SCHEMA, "request_id": "op_01h00000000000000000000000",
           "node_id": "nd_01h00000000000000000000000", "journal_seq": 7, "expected_development_epoch": 1,
           "action": {"verb": "unit_control", "unit": "nv-stx-provider@cp-023.socket", "op": "start",
                      "expected_release": format!("sha256:{}", "ab".repeat(32))}})
}

fn both(v: &Value) -> (Result<(), String>, bool) {
    let s = schema();
    (
        validate(&s, &s, v, ""),
        HelperRequest::parse(&serde_json::to_vec(v).unwrap()).is_ok(),
    )
}

#[test]
fn ct_dep_40_the_schema_validates_the_allow_fixture_like_the_parser() {
    let (schema_ok, parsed) = both(&allow_fixture());
    assert_eq!(schema_ok, Ok(()));
    assert!(parsed);
    // the optional instance_token is declared by both, as the 64 lowercase hex InstanceToken (SEAM-19 §3.7)
    let mut t = allow_fixture();
    t["action"]["instance_token"] = json!("5e".repeat(32));
    assert_eq!(both(&t), (Ok(()), true));
    // ... and a token of another length is refused by both
    for bad in ["tok".to_owned(), "5e".repeat(31), "5e".repeat(33)] {
        let mut t = allow_fixture();
        t["action"]["instance_token"] = json!(bad);
        let (schema_ok, parsed) = both(&t);
        assert!(schema_ok.is_err(), "{bad}: the schema accepted it");
        assert!(!parsed, "{bad}: the parser accepted it");
    }
}

#[test]
fn ct_dep_40_the_schema_refuses_an_unknown_member_like_the_parser() {
    let mut top = allow_fixture();
    top["extra"] = json!(1);
    let mut inner = allow_fixture();
    inner["action"]["skip_check"] = json!(true);
    let mut schema_tag = allow_fixture();
    schema_tag["schema"] = json!("nv-stx.helper-request.v2");
    let mut verb = allow_fixture();
    verb["action"]["verb"] = json!("remove_release");
    let mut epoch = allow_fixture();
    epoch["expected_development_epoch"] = json!(0);
    for (name, v) in [
        ("top", top),
        ("action", inner),
        ("schema", schema_tag),
        ("verb", verb),
        ("epoch", epoch),
    ] {
        let (schema_ok, parsed) = both(&v);
        assert!(schema_ok.is_err(), "{name}: the schema accepted it");
        assert!(!parsed, "{name}: the parser accepted it");
    }
}

#[test]
fn ct_dep_40_the_schema_declares_exactly_the_parsers_members() {
    let s = schema();
    let keys = |o: &Value| -> Vec<String> {
        let mut k: Vec<String> = o.as_object().unwrap().keys().cloned().collect();
        k.sort();
        k
    };
    assert_eq!(
        keys(&s["properties"]),
        [
            "action",
            "expected_development_epoch",
            "journal_seq",
            "node_id",
            "request_id",
            "schema"
        ]
    );
    assert_eq!(
        keys(&s["$defs"]["unit_control"]["properties"]),
        ["expected_release", "instance_token", "op", "unit", "verb"]
    );
    assert_eq!(
        keys(&s["$defs"]["install_release"]["properties"]),
        ["artifact", "verb"]
    );
    assert_eq!(
        keys(&s["$defs"]["activate_generation"]["properties"]),
        ["artifact", "generation", "target", "verb"]
    );
    let alts = s["$defs"]["activation_target"]["oneOf"].as_array().unwrap();
    assert_eq!(alts.len(), 2);
    assert_eq!(keys(&alts[0]["properties"]), ["installation"]);
    assert_eq!(keys(&alts[1]["properties"]), ["role"]);
    // the target enums are the parser's closed lists, in order; the generation bound is the parser's
    let names = |v: &Value| -> Vec<String> {
        v.as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap().to_owned())
            .collect()
    };
    assert_eq!(
        names(&alts[0]["properties"]["installation"]["enum"]),
        HOSTABLE_PROVIDERS
    );
    assert_eq!(
        keys(&s["$defs"]["install_unit"]["properties"]),
        ["dropin", "unit", "verb"]
    );
    assert_eq!(
        keys(&s["$defs"]["preset_dropin"]["properties"]),
        [
            "allowed_cpus",
            "cpu_quota_milli",
            "cpu_weight",
            "io_weight",
            "memlock_bytes",
            "memory_high_bytes",
            "memory_max_bytes",
            "nofile_max",
            "preset",
            "tasks_max"
        ]
    );
    let roles: Vec<String> = ACTIVATED_ROLES
        .iter()
        .map(|r| role_target_name(*r).to_owned())
        .collect();
    assert_eq!(names(&alts[1]["properties"]["role"]["enum"]), roles);
    assert_eq!(
        s["$defs"]["activate_generation"]["properties"]["generation"]["maximum"].as_u64(),
        Some(MAX_GENERATION)
    );
    assert_eq!(s["$defs"]["digest"]["pattern"], DIGEST_PATTERN);
}

fn with_action(a: Value) -> Value {
    let mut v = allow_fixture();
    v["action"] = a;
    v
}

fn install_fixture() -> Value {
    with_action(
        json!({"verb": "install_release", "artifact": format!("sha256:{}", "ab".repeat(32))}),
    )
}

fn activate_fixture() -> Value {
    with_action(
        json!({"verb": "activate_generation", "target": {"installation": "cp-023"},
                       "artifact": format!("sha256:{}", "ab".repeat(32)), "generation": 0}),
    )
}

#[test]
fn ct_dep_40_both_new_verbs_validate_and_parse() {
    assert_eq!(both(&install_fixture()), (Ok(()), true));
    assert_eq!(both(&activate_fixture()), (Ok(()), true));
    for inst in HOSTABLE_PROVIDERS {
        let mut v = activate_fixture();
        v["action"]["target"]["installation"] = json!(inst);
        v["action"]["generation"] = json!(MAX_GENERATION);
        assert_eq!(both(&v), (Ok(()), true), "{inst}");
    }
    // the activated role targets: kms (the co-owners' Q2 lift), storage (the XO's q134), lb (S4.22), and the TiKV and
    // PD members (OQ-D0-17 (B) slice 2)
    for role in ["kms", "storage", "lb", "metadata-tikv", "metadata-pd"] {
        let mut v = activate_fixture();
        v["action"]["target"] = json!({ "role": role });
        assert_eq!(both(&v), (Ok(()), true), "{role}");
    }
}

fn install_unit_fixture() -> Value {
    with_action(
        json!({"verb": "install_unit", "unit": "nv-stx-provider@cp-023.service",
                       "dropin": {"preset": "dev-combined-bf3-b3220@2", "allowed_cpus": "5-6", "cpu_weight": 100,
                                  "cpu_quota_milli": 1500, "memory_high_bytes": 1, "memory_max_bytes": 2,
                                  "memlock_bytes": 0, "tasks_max": 64, "nofile_max": 1024, "io_weight": 100}}),
    )
}

/// S1.4 (a): `install_unit` validates and parses, with and without its optional members; the shapes the schema can
/// state it refuses like the parser (an unknown member, the unit-text half's `artifact`, a socket, a zero or
/// oversize value, a `null`, a missing required member).
#[test]
fn s14a_install_unit_validates_and_parses_and_refuses_like_the_parser() {
    assert_eq!(both(&install_unit_fixture()), (Ok(()), true));
    let mut v = install_unit_fixture();
    let d = v["action"]["dropin"].as_object_mut().unwrap();
    d.remove("allowed_cpus");
    d.remove("cpu_quota_milli");
    assert_eq!(both(&v), (Ok(()), true));
    let mut cases: Vec<(&str, Value)> = Vec::new();
    let mut v = install_unit_fixture();
    v["action"]["artifact"] = json!(format!("sha256:{}", "ab".repeat(32)));
    cases.push(("artifact", v));
    let mut v = install_unit_fixture();
    v["action"]["path"] = json!("/etc/systemd/system");
    cases.push(("path", v));
    let mut v = install_unit_fixture();
    v["action"]["dropin"]["text"] = json!("[Service]");
    cases.push(("dropin text", v));
    for (k, bad) in [
        ("cpu_weight", json!(0)),
        ("io_weight", json!(10_001)),
        ("memory_max_bytes", json!(0)),
        ("memory_max_bytes", json!(MAX_GENERATION + 1)),
        ("tasks_max", json!(0)),
        ("nofile_max", json!(0)),
        ("cpu_quota_milli", json!(0)),
        ("cpu_quota_milli", json!(null)),
        ("memlock_bytes", json!(-1)),
        ("allowed_cpus", json!("")),
    ] {
        let mut v = install_unit_fixture();
        v["action"]["dropin"][k] = bad;
        cases.push((k, v));
    }
    let mut v = install_unit_fixture();
    v["action"]["dropin"]
        .as_object_mut()
        .unwrap()
        .remove("tasks_max");
    cases.push(("missing tasks_max", v));
    for (name, v) in cases {
        let (schema_ok, parsed) = both(&v);
        assert!(schema_ok.is_err(), "{name}: the schema accepted it");
        assert!(!parsed, "{name}: the parser accepted it");
    }
    // the unit's .service suffix and the CPU list's order are the parser's rules (patterns this validator skips)
    let mut v = install_unit_fixture();
    v["action"]["unit"] = json!("nv-stx-provider@cp-023.socket");
    assert!(!both(&v).1, "a socket unit was accepted");
    let mut v = install_unit_fixture();
    v["action"]["dropin"]["allowed_cpus"] = json!("6-5");
    assert!(!both(&v).1, "a descending CPU list was accepted");
}

#[test]
fn ct_dep_40_both_new_verbs_refuse_the_same_shapes_as_the_parser() {
    let mut cases: Vec<(&str, Value)> = Vec::new();
    let mut v = install_fixture();
    v["action"]["staged_dir"] = json!("/var/lib/nv-stx/packages/staged/x");
    cases.push(("install staged_dir", v));
    let mut v = activate_fixture();
    v["action"]["staged_dir"] = json!("x");
    cases.push(("activate staged_dir", v));
    let mut v = install_fixture();
    v["action"]["artifact"] = json!(format!("sha256:{}", "AB".repeat(32)));
    cases.push(("install uppercase digest", v));
    let mut v = activate_fixture();
    v["action"]["artifact"] = json!(format!("sha256:{}", "AB".repeat(32)));
    cases.push(("activate uppercase digest", v));
    let mut v = activate_fixture();
    v["action"]["generation"] = json!(-1);
    cases.push(("negative generation", v));
    let mut v = activate_fixture();
    v["action"]["generation"] = json!(MAX_GENERATION + 1);
    cases.push(("oversize generation", v));
    let mut v = activate_fixture();
    v["action"]["target"] = json!({"role": "nv-stx-lb"});
    cases.push(("role target", v));
    let mut v = activate_fixture();
    // lb is activated since S4.22; the verifier is still a reserved role
    v["action"]["target"] = json!({"role": "verifier"});
    cases.push(("reserved role", v));
    let mut v = activate_fixture();
    v["action"]["target"] = json!({"role": "kms", "installation": "cp-023"});
    cases.push(("role and installation", v));
    let mut v = activate_fixture();
    v["action"]["target"] = json!({"role": null});
    cases.push(("null role", v));
    let mut v = activate_fixture();
    v["action"]["target"] = json!({"installation": "cp-099"});
    cases.push(("off-list installation", v));
    let mut v = activate_fixture();
    v["action"]["target"] = json!({"installation": "../x"});
    cases.push(("path-like installation", v));
    for (name, v) in cases {
        let (schema_ok, parsed) = both(&v);
        assert!(schema_ok.is_err(), "{name}: the schema accepted it");
        assert!(!parsed, "{name}: the parser accepted it");
    }
}

fn dev_dump_fixture() -> Value {
    with_action(
        json!({"verb": "dev_dump", "installation_id": "in_01h00000000000000000000000", "instance": "cp-023",
               "capture_id": "cp_01h00000000000000000000000", "session": "ds_01h00000000000000000000000"}),
    )
}

/// S2.11 slice 2: `dev_dump` declares exactly the parser's members, its instance enum is the closed hostable list in
/// order, it validates and parses for every hostable instance, and the shapes the schema can state it refuses like the
/// parser (a unit, pid or path member, an off-list instance, a missing member, a `null`).
#[test]
fn s211_dev_dump_validates_and_parses_and_refuses_like_the_parser() {
    let s = schema();
    let mut keys: Vec<String> = s["$defs"]["dev_dump"]["properties"]
        .as_object()
        .unwrap()
        .keys()
        .cloned()
        .collect();
    keys.sort();
    assert_eq!(
        keys,
        [
            "capture_id",
            "installation_id",
            "instance",
            "session",
            "verb"
        ]
    );
    let instances: Vec<&str> = s["$defs"]["dev_dump"]["properties"]["instance"]["enum"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert_eq!(instances, HOSTABLE_PROVIDERS);
    for inst in HOSTABLE_PROVIDERS {
        let mut v = dev_dump_fixture();
        v["action"]["instance"] = json!(inst);
        assert_eq!(both(&v), (Ok(()), true), "{inst}");
    }
    let mut cases: Vec<(&str, Value)> = Vec::new();
    for (k, val) in [
        ("unit", json!("nv-stx-kms.service")),
        ("pid", json!(1234)),
        ("path", json!("/proc/1")),
    ] {
        let mut v = dev_dump_fixture();
        v["action"][k] = val;
        cases.push((k, v));
    }
    for (k, val) in [
        ("instance", json!("kms")),
        ("instance", json!("nv-stx-storage")),
        ("session", json!(null)),
    ] {
        let mut v = dev_dump_fixture();
        v["action"][k] = val;
        cases.push((k, v));
    }
    let mut v = dev_dump_fixture();
    v["action"].as_object_mut().unwrap().remove("capture_id");
    cases.push(("missing capture_id", v));
    for (name, v) in cases {
        let (schema_ok, parsed) = both(&v);
        assert!(schema_ok.is_err(), "{name}: the schema accepted it");
        assert!(!parsed, "{name}: the parser accepted it");
    }
}

fn dev_profile_fixture() -> Value {
    with_action(
        json!({"verb": "dev_profile", "installation_id": "in_01h00000000000000000000000", "instance": "cp-023",
               "capture_id": "cp_01h00000000000000000000000", "session": "ds_01h00000000000000000000000",
               "seconds": 5, "hz": 99}),
    )
}

/// S2.11 slice 3: `dev_profile` declares exactly the parser's members and the closed instance list, validates and
/// parses at its bounds, and refuses like the parser seconds or hz out of range, an off-list instance, a pid member and
/// a missing member.
#[test]
fn s211_dev_profile_validates_and_parses_and_refuses_like_the_parser() {
    let s = schema();
    let mut keys: Vec<String> = s["$defs"]["dev_profile"]["properties"]
        .as_object()
        .unwrap()
        .keys()
        .cloned()
        .collect();
    keys.sort();
    assert_eq!(
        keys,
        [
            "capture_id",
            "hz",
            "installation_id",
            "instance",
            "seconds",
            "session",
            "verb"
        ]
    );
    let instances: Vec<&str> = s["$defs"]["dev_profile"]["properties"]["instance"]["enum"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert_eq!(instances, HOSTABLE_PROVIDERS);
    for (sec, hz) in [(1, 1), (5, 999)] {
        let mut v = dev_profile_fixture();
        v["action"]["seconds"] = json!(sec);
        v["action"]["hz"] = json!(hz);
        assert_eq!(both(&v), (Ok(()), true), "{sec} {hz}");
    }
    let mut cases: Vec<(String, Value)> = Vec::new();
    for (k, val) in [
        ("seconds", json!(0)),
        ("seconds", json!(6)),
        ("hz", json!(0)),
        ("hz", json!(1000)),
        ("instance", json!("kms")),
        ("pid", json!(1234)),
    ] {
        let mut v = dev_profile_fixture();
        v["action"][k] = val.clone();
        cases.push((format!("{k}={val}"), v));
    }
    let mut v = dev_profile_fixture();
    v["action"].as_object_mut().unwrap().remove("hz");
    cases.push(("missing hz".to_owned(), v));
    for (name, v) in cases {
        let (schema_ok, parsed) = both(&v);
        assert!(schema_ok.is_err(), "{name}: the schema accepted it");
        assert!(!parsed, "{name}: the parser accepted it");
    }
}

fn withdraw_fixture() -> Value {
    with_action(
        json!({"verb": "withdraw_release", "artifact": format!("sha256:{}", "ab".repeat(32))}),
    )
}

/// `withdraw_release` in the schema: the parser's members, validates and parses, refuses what the parser refuses.
#[test]
fn s16_withdraw_release_schema_validates_and_refuses_like_the_parser() {
    let s = schema();
    let mut keys: Vec<String> = s["$defs"]["withdraw_release"]["properties"]
        .as_object()
        .unwrap()
        .keys()
        .cloned()
        .collect();
    keys.sort();
    assert_eq!(keys, ["artifact", "verb"]);
    assert_eq!(both(&withdraw_fixture()), (Ok(()), true));
    let mut cases: Vec<(&str, Value)> = Vec::new();
    let mut v = withdraw_fixture();
    v["action"]["path"] = json!("/var/lib/nv-stx/releases-withdrawn");
    cases.push(("path", v));
    let mut v = withdraw_fixture();
    v["action"]["artifact"] = json!(format!("sha256:{}", "AB".repeat(32)));
    cases.push(("uppercase digest", v));
    let mut v = withdraw_fixture();
    v["action"].as_object_mut().unwrap().remove("artifact");
    cases.push(("missing artifact", v));
    for (name, v) in cases {
        let (schema_ok, parsed) = both(&v);
        assert!(schema_ok.is_err(), "{name}: the schema accepted it");
        assert!(!parsed, "{name}: the parser accepted it");
    }
}

fn webhook_fixture() -> Value {
    with_action(
        json!({"verb": "install_webhook_file", "service": "storage", "name": "hooks",
                       "kind": "key", "sha256": "ab".repeat(32)}),
    )
}

/// CP-001 / S4.23 T2 (b) P1: `install_webhook_file` in the schema: the parser's members, validates and parses, and
/// refuses what the parser refuses among the rules the schema states (the const service, the kind's two words, closed
/// members, every member required; the name's and the digest's patterns are the parser's own unit test).
#[test]
fn p1_install_webhook_file_schema_validates_and_refuses_like_the_parser() {
    let s = schema();
    let mut keys: Vec<String> = s["$defs"]["install_webhook_file"]["properties"]
        .as_object()
        .unwrap()
        .keys()
        .cloned()
        .collect();
    keys.sort();
    assert_eq!(keys, ["kind", "name", "service", "sha256", "verb"]);
    assert_eq!(both(&webhook_fixture()), (Ok(()), true));
    let mut v = webhook_fixture();
    v["action"]["kind"] = json!("trust_anchor");
    assert_eq!(both(&v), (Ok(()), true));
    let mut cases: Vec<(String, Value)> = Vec::new();
    for (k, val) in [
        ("service", json!("lb")),
        ("service", json!("kms")),
        ("kind", json!("cert")),
        ("kind", json!("ca")),
        (
            "path",
            json!("/var/lib/nv-stx/services/storage/webhook/hooks.key"),
        ),
        ("content_b64", json!("AAAA")),
    ] {
        let mut v = webhook_fixture();
        v["action"][k] = val.clone();
        cases.push((format!("{k}={val}"), v));
    }
    for k in ["service", "name", "kind", "sha256"] {
        let mut v = webhook_fixture();
        v["action"].as_object_mut().unwrap().remove(k);
        cases.push((format!("missing {k}"), v));
    }
    for (name, v) in cases {
        let (schema_ok, parsed) = both(&v);
        assert!(schema_ok.is_err(), "{name}: the schema accepted it");
        assert!(!parsed, "{name}: the parser accepted it");
    }
}
