//! CT-DEP-33 (unknown-key rejection) and CT-DEP-43 (BOM preflight): each refusal reports its registered SEAM-20 code
//! (#531, SEAM-20 0.20): `DEP_CONFIG_UNKNOWN_KEY` (DEP 20) for an unknown key in `node.toml`, a configuration layer or
//! an effective-config file, and `DEP_PLATFORM_UNSUPPORTED` (DEP 25) for a BOM mismatch. Every other refusal is SEAM-19
//! §6 `DEP_CONFIG_INVALID`, still unregistered, and reports no code.
//!
//! The oracle for each code's ordinal, kind and retry is the SEAM-20 document's §3.6 row, parsed here, not the
//! generated registry. The unknown-key refusals come from the real parsers; the effective-config cases are the golden
//! files of the independent writer `tools/fixture-ref/effective_config_ref.py`.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)] // an integration-test file; SEAM-01 §3.11

use nv_stx_config::bom::{Dimension, Mismatch, PlatformUnsupported};
use nv_stx_config::bootstrap::{BootstrapError, NodeBootstrap};
use nv_stx_config::effective::{ConfigError, EffectiveConfig, canonical, digest_of};
use nv_stx_config::layering::{
    Apply, ConfigValue, KeyDecl, KeyPath, Layer, LayerInput, LayeringError, Registry, Scope,
    ValueKind, merge,
};
use nv_stx_errors::ErrorCode;
use nv_stx_errors::registry::lookup;
use serde::Deserialize;
use serde_json::Value;

const SEAM20: &str = include_str!("../../../PLANS/architecture/seams/SEAM-20-errors-retries.md");
const CASES: &str = include_str!("fixtures/effective-config.v1.tsv");
/// The error domain of SEAM-19's DEP codes (SEAM-20 §3.4).
const DEP_DOMAIN: u8 = 0x13;

/// `(kind, retry, ordinal)` of a code's §3.6 row: "| `NAME` | `kind` | `retry` | (0.20, ordinal N) ...".
fn row(name: &str) -> (String, String, u16) {
    let line = SEAM20
        .lines()
        .find(|l| l.starts_with(&format!("| `{name}` |")))
        .unwrap_or_else(|| panic!("NO DATA: SEAM-20 has no §3.6 row for {name}"));
    let cells: Vec<&str> = line.split('|').collect();
    let tick = |c: &str| c.trim().trim_matches('`').to_owned();
    let ord = cells[4]
        .split("ordinal ")
        .nth(1)
        .and_then(|s| s.split(')').next())
        .unwrap_or_else(|| panic!("NO DATA: {name}: no ordinal in {line}"))
        .trim()
        .parse()
        .unwrap();
    (tick(cells[2]), tick(cells[3]), ord)
}

/// The registry entry of `code` matches the document row for `name`.
fn assert_registered_as(code: ErrorCode, name: &str) {
    let (kind, retry, ordinal) = row(name);
    let e = lookup(code).unwrap_or_else(|| panic!("{name} is not in the registry"));
    assert_eq!(e.name(), name);
    assert_eq!(
        (code.domain(), code.ordinal()),
        (DEP_DOMAIN, ordinal),
        "{name}"
    );
    assert_eq!(e.kind().public_code(), kind, "{name}");
    assert_eq!(e.retry().name(), retry, "{name}");
}

const MINIMAL: &str = r#"
schema = "nv-stx.node-bootstrap.v1"
instance_id = "bf-1"
[management]
bind = ["10.9.1.2:7443"]
interface = "oob_net0"
"#;

fn boot_err(text: &str) -> BootstrapError {
    NodeBootstrap::parse(text).expect_err("must be refused")
}

#[test]
fn ct_dep_33_an_unknown_node_toml_key_is_dep_config_unknown_key_and_nothing_else_is() {
    // PRESERVE: the real parser's unknown-key refusal carries DEP 20
    let e = boot_err(&format!("colour = \"blue\"\n{MINIMAL}"));
    assert!(matches!(e, BootstrapError::UnknownKey { .. }), "{e:?}");
    assert_registered_as(e.code().unwrap(), "DEP_CONFIG_UNKNOWN_KEY");
    // DENY: every other refusal reports no code (DEP_CONFIG_INVALID is unregistered), never 20 or 25
    let others = [
        boot_err("schema = [unclosed"),
        boot_err("schema = \"nv-stx.node-bootstrap.v2\"\ninstance_id = \"x\""),
        boot_err(&MINIMAL.replace("instance_id = \"bf-1\"\n", "")),
        boot_err(&MINIMAL.replace("10.9.1.2:7443", "not-an-address")),
    ];
    let kinds: Vec<&str> = others
        .iter()
        .map(|e| match e {
            BootstrapError::Syntax { .. } => "syntax",
            BootstrapError::UnsupportedSchema { .. } => "schema",
            BootstrapError::Missing { .. } => "missing",
            BootstrapError::Invalid { .. } => "invalid",
            BootstrapError::UnknownKey { .. } => "unknown",
        })
        .collect();
    assert_eq!(kinds, ["syntax", "schema", "missing", "invalid"]);
    for e in &others {
        assert_eq!(e.code(), None, "{e:?}");
    }
}

#[test]
fn ct_dep_33_an_unknown_layer_key_is_dep_config_unknown_key_and_nothing_else_is() {
    let k = |p: &str| KeyPath::new(p).unwrap();
    let decl = KeyDecl {
        path: k("plain.b_name"),
        kind: ValueKind::String,
        default: None,
        scope: Scope::NodeBootstrap,
        release_may_set: false,
        resource: false,
        local_override: false,
        apply: Apply::HotReload,
        floor: None,
    };
    let reg = Registry::new([decl.clone()]).unwrap();
    let boot = |values: &[(&str, ConfigValue)]| LayerInput {
        layer: Layer::Bootstrap,
        values: values.iter().map(|(p, v)| (k(p), v.clone())).collect(),
    };
    // PRESERVE: the real merge's unknown-key refusal carries DEP 20
    let e = merge(
        &reg,
        &[boot(&[
            ("plain.b_name", ConfigValue::String("x".into())),
            ("plain.nope", ConfigValue::Integer(1)),
        ])],
    )
    .unwrap_err();
    assert!(matches!(e, LayeringError::UnknownKey { .. }), "{e:?}");
    assert_registered_as(e.code().unwrap(), "DEP_CONFIG_UNKNOWN_KEY");
    // and the same merge without the unknown key succeeds (the fixture is sound)
    assert!(
        merge(
            &reg,
            &[boot(&[("plain.b_name", ConfigValue::String("x".into()))])]
        )
        .is_ok()
    );
    // DENY: every other refusal reports no code
    let wrong_kind =
        merge(&reg, &[boot(&[("plain.b_name", ConfigValue::Integer(1))])]).unwrap_err();
    let missing = merge(&reg, &[boot(&[])]).unwrap_err();
    let bad_path = KeyPath::new("Not A Path").unwrap_err();
    assert!(
        matches!(wrong_kind, LayeringError::WrongKind { .. }),
        "{wrong_kind:?}"
    );
    assert!(
        matches!(missing, LayeringError::Missing { .. }),
        "{missing:?}"
    );
    assert!(
        matches!(bad_path, LayeringError::BadKeyPath { .. }),
        "{bad_path:?}"
    );
    let constructed = [
        LayeringError::BadDeclaration {
            path: k("plain.b_name"),
            reason: "x",
        },
        LayeringError::LayerOrder {
            layer: Layer::Preset,
        },
        LayeringError::NotPermitted {
            path: k("plain.b_name"),
            layer: Layer::Preset,
        },
        LayeringError::FloorViolation {
            path: k("plain.b_name"),
            layer: Layer::Preset,
        },
    ];
    for e in [wrong_kind, missing, bad_path].iter().chain(&constructed) {
        assert_eq!(e.code(), None, "{e:?}");
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
#[allow(dead_code)] // read only through serde
struct Values {
    a: u64,
    net: Net,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
#[allow(dead_code)] // read only through serde
struct Net {
    name: String,
}

fn hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn case(name: &str) -> Vec<u8> {
    CASES
        .lines()
        .find(|l| l.split('\t').next() == Some(name))
        .map(|l| hex(l.split('\t').nth(1).unwrap()))
        .unwrap_or_else(|| panic!("NO DATA: golden case {name} missing"))
}

fn parse(bytes: &[u8]) -> ConfigError {
    EffectiveConfig::<Values>::parse(bytes, "lb").expect_err("must be refused")
}

#[test]
fn ct_dep_33_an_unknown_effective_config_key_is_dep_config_unknown_key_and_nothing_else_is() {
    // PRESERVE: the writer's three unknown-key files (envelope, values, nested) each carry DEP 20
    for name in [
        "unknown-envelope-key",
        "unknown-values-key",
        "unknown-nested-key",
    ] {
        let e = parse(&case(name));
        assert_registered_as(
            e.code().unwrap_or_else(|| panic!("{name}: {e:?}")),
            "DEP_CONFIG_UNKNOWN_KEY",
        );
        // the rule text is the registry's name, not a second definition
        assert_eq!(Some(e.rule()), e.code().unwrap().name(), "{name}");
    }
    // DENY: every other golden refusal reports no code and stays DEP_CONFIG_INVALID
    let mut denied = 0;
    for line in CASES
        .lines()
        .filter(|l| !l.starts_with('#') && !l.is_empty())
    {
        let (name, body) = (
            line.split('\t').next().unwrap(),
            line.split('\t').nth(1).unwrap(),
        );
        if name.starts_with("ok") || name.starts_with("unknown-") {
            continue;
        }
        let e = parse(&hex(body));
        assert_eq!(
            (e.code(), e.rule()),
            (None, "DEP_CONFIG_INVALID"),
            "{name}: {e:?}"
        );
        denied += 1;
    }
    // the writer's 16 refusals (src/effective/tests.rs asserts 2 ok + 16 refused) minus its 3 unknown-key files
    assert_eq!(denied, 13, "NO DATA: the golden file changed");
    // DENY: a value of the wrong type whose text is "unknown field `a`" is a type failure, not an unknown key (the
    // serde message echoes it: `invalid type: string "unknown field `a`", expected u64`)
    let mut env: serde_json::Map<String, Value> = serde_json::from_slice(&case("ok")).unwrap();
    env["values"]["a"] = Value::String("unknown field `a`".into());
    let digest = digest_of(&env).unwrap();
    env.insert("digest".into(), Value::String(digest));
    let e = parse(&canonical(&Value::Object(env)).unwrap());
    assert!(
        matches!(&e, ConfigError::Values(m) if m.contains("unknown field")),
        "{e:?}"
    );
    assert_eq!((e.code(), e.rule()), (None, "DEP_CONFIG_INVALID"), "{e:?}");
    // the constructed refusals with no golden file report no code either
    assert_eq!(ConfigError::TooLarge.code(), None);
}

#[test]
fn ct_dep_43_a_bom_mismatch_is_dep_platform_unsupported() {
    // built from public fields #544 leaves unchanged, with r1's real firmware value read from the record
    let r1: Value = serde_json::from_str(
        &std::fs::read_to_string(format!(
            "{}/../../evidence/bom/bf3-b3220-fsp01-dev/bom.json.raw",
            env!("CARGO_MANIFEST_DIR")
        ))
        .unwrap(),
    )
    .unwrap();
    let e = PlatformUnsupported {
        mismatches: vec![Mismatch {
            dimension: Dimension::Firmware,
            expected: Some(r1["firmware"].as_str().unwrap().to_owned()),
            found: Some("0.0.0".into()),
        }],
    };
    assert_registered_as(e.code(), "DEP_PLATFORM_UNSUPPORTED");
    // DENY: it is not the configuration code (the two refusals exit differently: 69, not 78)
    assert_ne!(e.code().name(), Some("DEP_CONFIG_UNKNOWN_KEY"));
}
