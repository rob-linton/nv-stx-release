//! CT-DEP-31, the off-card half (SEAM-19 §3.22, 0.38; INV-DEP-37): the shipped supervision profile is true.
//! - PRESERVE: `packaging/core/share/supervision-profile.json` parses and equals the §3.22 block of the seam document.
//! - Agreement, each against a second source: the shipped agent unit (`User=`, `ExecStart=`, the start limit,
//!   `Documentation=`, `RuntimeDirectory=`), `sysusers.d`, `tmpfiles.d`, package-core's install directories and the §3.2
//!   process catalogue.
//! - The JSON schema declares exactly the parser's members, every object closed and fully required.
//! - DENY: each rule R1-R9 and the strict-JSON rules refuse a one-member change of the shipped profile, which is the
//!   paired positive.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // an integration-test file; SEAM-01 §3.11

use std::collections::{BTreeMap, BTreeSet};

use nv_stx_config::supervision::{DECLARED_KEYS, ProfileError, SupervisionProfile};
use serde_json::{Value, json};

fn root() -> String {
    format!("{}/../..", env!("CARGO_MANIFEST_DIR"))
}

fn read(rel: &str) -> String {
    std::fs::read_to_string(format!("{}/{rel}", root()))
        .unwrap_or_else(|e| panic!("harness: {rel} is not readable (NO DATA): {e}"))
}

fn shipped_text() -> String {
    read("packaging/core/share/supervision-profile.json")
}

fn shipped() -> Value {
    serde_json::from_str(&shipped_text()).unwrap()
}

fn seam() -> String {
    read("PLANS/architecture/seams/SEAM-19-deployment-runtime.md")
}

/// The JSON block of §3.22, taken from the document (the independent source of the profile).
fn document_block() -> Value {
    let doc = seam();
    let start = doc
        .find("```json\n{\n  \"schema\": \"nv-stx.supervision-profile.v1\",")
        .unwrap_or_else(|| panic!("harness: the §3.22 profile block is not in SEAM-19 (NO DATA)"));
    let body = &doc[start + "```json\n".len()..];
    let end = body
        .find("\n```")
        .expect("harness: unterminated profile block");
    serde_json::from_str(&body[..end]).expect("harness: the §3.22 block is not JSON")
}

/// The section of the document from `from` up to `to` (both headings).
fn section(from: &str, to: &str) -> String {
    let doc = seam();
    let a = doc
        .find(from)
        .unwrap_or_else(|| panic!("harness: {from} not in SEAM-19 (NO DATA)"));
    let b = doc[a..]
        .find(to)
        .unwrap_or_else(|| panic!("harness: {to} not in SEAM-19 (NO DATA)"));
    doc[a..a + b].to_owned()
}

/// The value of an exact `Key=` line of a unit file (never a prefix match: `ExecStartPre=` is not `ExecStart=`).
fn unit_key(unit: &str, key: &str) -> String {
    let want = format!("{key}=");
    unit.lines()
        .find_map(|l| l.strip_prefix(want.as_str()))
        .unwrap_or_else(|| panic!("harness: no {key}= line in the unit (NO DATA)"))
        .trim()
        .to_owned()
}

/// A `pub const NAME: &str = "...";` value of package-core, read line-anchored from its source.
fn package_core_const(name: &str) -> String {
    let src = read("tools/xtask/src/package_core.rs");
    let prefix = format!("pub const {name}: &str = \"");
    let line = src
        .lines()
        .find(|l| l.starts_with(prefix.as_str()))
        .unwrap_or_else(|| panic!("harness: no {name} in package_core.rs (NO DATA)"));
    line[prefix.len()..]
        .strip_suffix("\";")
        .expect("harness: unexpected const form")
        .to_owned()
}

/// The `d <path> <mode> <user> <group>` lines of the core tmpfiles.d, by path.
fn tmpfiles_dirs() -> BTreeMap<String, (String, String, String)> {
    read("packaging/core/tmpfiles.d/nv-stx.conf")
        .lines()
        .filter_map(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            (f.first() == Some(&"d") && f.len() >= 5).then(|| {
                (
                    f[1].to_owned(),
                    (f[2].to_owned(), f[3].to_owned(), f[4].to_owned()),
                )
            })
        })
        .collect()
}

fn s<'a>(v: &'a Value, path: &[&str]) -> &'a str {
    let mut cur = v;
    for p in path {
        cur = &cur[*p];
    }
    cur.as_str()
        .unwrap_or_else(|| panic!("{path:?} is not a string"))
}

#[test]
fn ct_dep_31_the_shipped_profile_parses_and_equals_the_seam_block() {
    let p = SupervisionProfile::parse(&shipped_text()).unwrap();
    assert_eq!(p.core.unit, "nv-stx-agent.service");
    assert_eq!(
        shipped(),
        document_block(),
        "the shipped profile drifted from §3.22"
    );
}

#[test]
fn ct_dep_31_the_profile_agrees_with_the_shipped_unit_users_and_layout() {
    let v = shipped();
    let unit_name = s(&v, &["core", "unit"]);
    let unit = read(&format!("packaging/core/systemd/{unit_name}"));
    let user = s(&v, &["core", "user"]);
    assert_eq!(unit_key(&unit, "User"), user);
    let exec = unit_key(&unit, "ExecStart");
    assert_eq!(
        exec.split_whitespace().next(),
        Some(s(&v, &["core", "executable"]))
    );
    assert_eq!(
        unit_key(&unit, "StartLimitIntervalSec"),
        v["core"]["start_limit"]["interval_s"].to_string()
    );
    assert_eq!(
        unit_key(&unit, "StartLimitBurst"),
        v["core"]["start_limit"]["burst"].to_string()
    );
    let share = package_core_const("SHARE_DIR");
    assert_eq!(
        unit_key(&unit, "Documentation"),
        format!("file:{share}/supervision-profile.json")
    );
    assert_eq!(
        s(&v, &["core", "executable"]),
        format!("{}/nv-stx-agent", package_core_const("BIN_DIR"))
    );
    // the socket lives in the unit's RuntimeDirectory
    let runtime = format!("/run/{}/", unit_key(&unit, "RuntimeDirectory"));
    assert!(s(&v, &["core", "readiness", "local_socket"]).starts_with(&runtime));

    let sysusers = read("packaging/core/sysusers.d/nv-stx.conf");
    assert!(
        sysusers
            .lines()
            .any(|l| l.split_whitespace().take(2).eq(["u", user])),
        "sysusers.d declares no `u {user}`"
    );

    let dirs = tmpfiles_dirs();
    let logs = s(&v, &["core", "logs", "dir"]);
    let (_, owner, _) = dirs
        .get(logs)
        .unwrap_or_else(|| panic!("tmpfiles.d has no `d {logs}` line"));
    assert_eq!(owner, user);
    // 0.38: the state file's directory is a tmpfiles.d line owned by the agent, outside the RuntimeDirectory (which
    // systemd removes on every stop)
    let state = s(&v, &["state_file"]);
    let parent = &state[..state.rfind('/').unwrap()];
    let (mode, owner, group) = dirs
        .get(parent)
        .unwrap_or_else(|| panic!("tmpfiles.d has no `d {parent}` line"));
    assert_eq!(
        (mode.as_str(), owner.as_str(), group.as_str()),
        ("0755", user, user)
    );
    assert!(
        !state.starts_with(&runtime),
        "the state file is in the RuntimeDirectory"
    );
}

#[test]
fn ct_dep_31_every_role_unit_is_a_catalogued_unit() {
    let catalogue = section("### 3.2 Process catalogue", "### 3.6 ");
    for u in shipped()["role_units"].as_array().unwrap() {
        let u = u.as_str().unwrap();
        let found = if let Some((stem, suffix)) = u.split_once("@.") {
            // a template: some `stem@<instance>.suffix` is catalogued
            catalogue.match_indices(&format!("`{stem}@")).any(|(i, _)| {
                catalogue[i + 1..]
                    .split('`')
                    .next()
                    .is_some_and(|t| t.ends_with(&format!(".{suffix}")))
            })
        } else {
            catalogue.contains(&format!("`{u}`"))
        };
        assert!(found, "{u} is not a unit of SEAM-19 §3.2-§3.5");
    }
}

/// Every object node of the schema, by dotted path, with (members, required, additionalProperties).
fn schema_objects(
    node: &Value,
    path: &str,
    out: &mut BTreeMap<String, (BTreeSet<String>, BTreeSet<String>, Value)>,
) {
    let Some(props) = node.get("properties").and_then(Value::as_object) else {
        return;
    };
    let members: BTreeSet<String> = props.keys().cloned().collect();
    let required: BTreeSet<String> = node["required"]
        .as_array()
        .map(|a| a.iter().map(|x| x.as_str().unwrap().to_owned()).collect())
        .unwrap_or_default();
    out.insert(
        path.to_owned(),
        (members, required, node["additionalProperties"].clone()),
    );
    for (k, child) in props {
        let p = if path.is_empty() {
            k.clone()
        } else {
            format!("{path}.{k}")
        };
        schema_objects(child, &p, out);
    }
}

#[test]
fn ct_dep_31_the_schema_declares_exactly_the_parsers_members() {
    let schema: Value =
        serde_json::from_str(&read("schemas/config/supervision-profile.v1.schema.json")).unwrap();
    let mut objects = BTreeMap::new();
    schema_objects(&schema, "", &mut objects);
    let declared: BTreeMap<String, BTreeSet<String>> = DECLARED_KEYS
        .iter()
        .map(|(p, k)| ((*p).to_owned(), k.iter().map(|x| (*x).to_owned()).collect()))
        .collect();
    let schema_members: BTreeMap<String, BTreeSet<String>> = objects
        .iter()
        .map(|(p, (m, _, _))| (p.clone(), m.clone()))
        .collect();
    assert_eq!(schema_members, declared);
    for (p, (m, r, ap)) in &objects {
        assert_eq!(m, r, "{p}: every member is required");
        assert_eq!(ap, &Value::Bool(false), "{p}: the object is closed");
    }
    // the schema and the document agree on the schema ID
    assert_eq!(
        schema["properties"]["schema"]["const"],
        document_block()["schema"]
    );
}

/// The `| Rn | … |` row of the §3.22 rule table.
fn rule_row(rule: &str) -> String {
    let table = section("| Rule | A profile must |", "Recovery tooling rules:");
    let want = format!("| {rule} | ");
    table
        .lines()
        .find(|l| l.starts_with(want.as_str()))
        .unwrap_or_else(|| panic!("harness: no {rule} row in §3.22 (NO DATA)"))
        .to_owned()
}

/// The schema's `pattern` at a JSON pointer.
fn schema_pattern(schema: &Value, pointer: &str) -> String {
    schema
        .pointer(pointer)
        .and_then(Value::as_str)
        .unwrap_or_else(|| panic!("harness: no schema pattern at {pointer} (NO DATA)"))
        .to_owned()
}

#[test]
fn ct_dep_31_the_schema_patterns_follow_the_rule_table() {
    // The expected patterns are built from the §3.22 rule rows (the document, a source independent of the schema):
    // each row must state the name class or prefix, and `[!-~]` encodes R4's "no whitespace or control byte".
    let schema: Value =
        serde_json::from_str(&read("schemas/config/supervision-profile.v1.schema.json")).unwrap();
    let class = "[a-z0-9-]";
    let r2 = rule_row("R2");
    assert!(
        r2.contains(&format!(
            "`nv-stx-` plus `{class}`, an optional `@` template marker, then `.service` or `.socket`"
        )),
        "R2 row: {r2}"
    );
    let core_unit = format!("^nv-stx-{class}+\\.service$");
    let any_unit = format!("^nv-stx-{class}+@?\\.(service|socket)$");
    let r5 = rule_row("R5");
    assert!(
        r5.contains(&format!("`nvstx-` plus `{class}`")),
        "R5 row: {r5}"
    );
    let r4 = rule_row("R4");
    assert!(r4.contains("no whitespace or control byte"), "R4 row: {r4}");
    let under = |member: &str, prefix: &str| {
        assert!(
            r4.contains(&format!("`{member}`")) && r4.contains(&format!("under `{prefix}`")),
            "R4 row does not put {member} under {prefix}: {r4}"
        );
        format!("^{prefix}[!-~]+$")
    };
    let r9 = rule_row("R9");
    assert!(r9.contains("a `GET /…` route"), "R9 row: {r9}");
    let p = "/properties/core/properties";
    let cases = [
        (format!("{p}/unit/pattern"), core_unit.clone()),
        (
            format!("{p}/logs/properties/journald_unit/pattern"),
            core_unit.clone(),
        ),
        (format!("{p}/restart/prefixItems/2/pattern"), core_unit),
        ("/properties/role_units/items/pattern".to_owned(), any_unit),
        (format!("{p}/user/pattern"), format!("^nvstx-{class}+$")),
        (
            format!("{p}/executable/pattern"),
            under("core.executable", "/usr/lib/nv-stx/core/bin/"),
        ),
        (
            format!("{p}/readiness/properties/local_socket/pattern"),
            under("core.readiness.local_socket", "/run/nv-stx/"),
        ),
        (
            "/properties/state_file/pattern".to_owned(),
            under("state_file", "/run/nv-stx/"),
        ),
        (
            format!("{p}/logs/properties/dir/pattern"),
            under("core.logs.dir", "/var/lib/nv-stx/"),
        ),
        (
            format!("{p}/readiness/properties/route/pattern"),
            "^GET /[!-~]*$".to_owned(),
        ),
    ];
    for (pointer, want) in &cases {
        assert_eq!(&schema_pattern(&schema, pointer), want, "{pointer}");
    }
}

#[test]
fn ct_dep_31_r8_blank_is_unicode_white_space() {
    // R8's "empty" is `str::trim` (Unicode White_Space); recovery_profile.py's `_blank` mirrors it, and its
    // test_forbidden_blank_is_rusts_white_space asserts the same boundary on the Python side
    for blank in ["\u{2003}\t", "\u{3000}", "\u{85}"] {
        assert_eq!(
            refused(&with("/forbidden/0", Some(json!(blank)))),
            ProfileError::Forbidden,
            "{blank:?}"
        );
    }
    for sep in ['\u{1c}', '\u{1d}', '\u{1e}', '\u{1f}'] {
        SupervisionProfile::parse(&with("/forbidden/0", Some(json!(sep.to_string()))))
            .unwrap_or_else(|e| panic!("{sep:?}: {e}"));
    }
}

/// The shipped profile with one change at `path` (a JSON pointer); `None` removes the member.
fn with(path: &str, value: Option<Value>) -> String {
    let mut v = shipped();
    let (parent, last) = path.rsplit_once('/').unwrap();
    let obj = v.pointer_mut(parent).unwrap();
    match value {
        Some(x) => match obj {
            Value::Array(a) => a[last.parse::<usize>().unwrap()] = x,
            _ => {
                obj[last] = x;
            }
        },
        None => {
            obj.as_object_mut().unwrap().remove(last);
        }
    }
    serde_json::to_string(&v).unwrap()
}

fn refused(text: &str) -> ProfileError {
    SupervisionProfile::parse(text).expect_err("must be refused")
}

#[test]
fn ct_dep_31_the_strict_rules_refuse() {
    // the paired positive: the shipped profile, re-serialized, parses
    SupervisionProfile::parse(&serde_json::to_string(&shipped()).unwrap()).unwrap();
    assert_eq!(refused("not json").rule(), "strict");
    let dup = shipped_text().replacen(
        "\"schema\": \"nv-stx.supervision-profile.v1\",",
        "\"schema\": \"nv-stx.supervision-profile.v1\", \"schema\": \"nv-stx.supervision-profile.v1\",",
        1,
    );
    assert!(
        matches!(refused(&dup), ProfileError::NotJson(_)),
        "a duplicate key"
    );
    for at in [
        "",
        "/core",
        "/core/readiness",
        "/core/logs",
        "/core/start_limit",
    ] {
        assert!(
            matches!(
                refused(&with(&format!("{at}/extra"), Some(json!(1)))),
                ProfileError::Shape(_)
            ),
            "an unknown member at `{at}`"
        );
    }
    for gone in [
        "/state_file",
        "/core/user",
        "/core/logs/dir",
        "/core/start_limit/burst",
    ] {
        assert!(
            matches!(refused(&with(gone, None)), ProfileError::Shape(_)),
            "missing {gone}"
        );
    }
}

#[test]
fn ct_dep_31_each_rule_refuses_a_one_member_change() {
    let cases: &[(&str, Value, &str)] = &[
        ("/schema", json!("nv-stx.supervision-profile.v2"), "R1"),
        ("/core/unit", json!("nv-stx-agent;rm.service"), "R2"),
        ("/core/unit", json!("nv-stx-agent@.service"), "R2"),
        ("/core/unit", json!("sshd.service"), "R2"),
        ("/role_units/0", json!("nv-stx-lb/../x.service"), "R2"),
        ("/role_units/0", json!("nvstx-worker@.service"), "R2"),
        ("/core/logs/journald_unit", json!("nv-stx-lb.service"), "R2"),
        (
            "/core/restart",
            json!(["systemctl", "restart", "nv-stx-lb.service"]),
            "R3",
        ),
        (
            "/core/restart",
            json!(["systemctl", "restart", "nv-stx-agent.service", "--no-block"]),
            "R3",
        ),
        (
            "/core/restart",
            json!(["systemctl", "stop", "nv-stx-agent.service"]),
            "R3",
        ),
        ("/core/executable", json!("/usr/bin/nv-stx-agent"), "R4"),
        (
            "/core/executable",
            json!("/usr/lib/nv-stx/core/bin/../../../bin/sh"),
            "R4",
        ),
        (
            "/core/executable",
            json!("usr/lib/nv-stx/core/bin/nv-stx-agent"),
            "R4",
        ),
        (
            "/core/readiness/local_socket",
            json!("/run/nv-stx/agent/mgmt sock"),
            "R4",
        ),
        ("/core/logs/dir", json!("/var/log/nv-stx"), "R4"),
        (
            "/state_file",
            json!("/run/nv-stx//supervision-state.json"),
            "R4",
        ),
        ("/state_file", json!("/tmp/supervision-state.json"), "R4"),
        ("/core/user", json!("root"), "R5"),
        ("/core/start_limit/burst", json!(0), "R6"),
        ("/core/start_limit/interval_s", json!(0), "R6"),
        ("/role_units", json!([]), "R7"),
        ("/role_units/1", json!("nv-stx-lb.service"), "R7"),
        ("/role_units/0", json!("nv-stx-agent.service"), "R7"),
        ("/forbidden", json!([]), "R8"),
        ("/forbidden/0", json!("  "), "R8"),
        ("/core/readiness/route", json!("POST /v1/readiness"), "R9"),
        ("/core/readiness/route", json!("GET v1/readiness"), "R9"),
    ];
    for (path, value, rule) in cases {
        let e = refused(&with(path, Some(value.clone())));
        assert_eq!(e.rule(), *rule, "{path} = {value}: {e}");
    }
    // R2's name form on its own: the core unit renamed consistently (unit, journald_unit and restart's third element),
    // so no other R2 or R3 check can be what refuses it; the paired positive is a consistent rename to a good name
    let renamed = |name: &str| {
        let mut v = shipped();
        v["core"]["unit"] = json!(name);
        v["core"]["logs"]["journald_unit"] = json!(name);
        v["core"]["restart"][2] = json!(name);
        serde_json::to_string(&v).unwrap()
    };
    SupervisionProfile::parse(&renamed("nv-stx-agent2.service")).unwrap();
    for bad in [
        "nv-stx-agent;rm.service",
        "nv-stx-a/b.service",
        "nv-stx-agent@.service",
        "nv-stx-Agent.service",
        "nv-stx-.service",
        "nv-stx-agent.socket",
        "sshd.service",
    ] {
        assert_eq!(
            refused(&renamed(bad)),
            ProfileError::UnitName("core.unit".to_owned()),
            "{bad}"
        );
    }
    for bad in [
        "nv-stx-lb;rm.service",
        "nv-stx-a/b.service",
        "nv-stx-lb.timer",
    ] {
        assert_eq!(
            refused(&with("/role_units/0", Some(json!(bad)))),
            ProfileError::UnitName("role_units[0]".to_owned()),
            "{bad}"
        );
    }
    // each refused member has a paired positive: the shipped value at that path parses (checked once, above, and here
    // for the two template forms R2 must keep accepting)
    for (path, value) in [
        ("/role_units/6", json!("nv-stx-provider@.service")),
        ("/role_units/8", json!("nv-stx-provider-mgmt@.socket")),
    ] {
        SupervisionProfile::parse(&with(path, Some(value))).unwrap();
    }
}
