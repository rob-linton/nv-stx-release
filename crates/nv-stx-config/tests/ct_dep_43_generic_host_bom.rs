//! CT-DEP-43 for a `generic-host` BOM (SEAM-19 §3.27 with OD-DEP-32 default (a): a `host` object in place of `card`).
//! Oracles: the committed b1 BOM `evidence/bom/generic-x86_64-c7i.16xlarge-dev/bom.json.raw` (host facts read on the
//! host, digest from `bom-digest.py`) and its preset file, plus the fsp01 card BOM r2; facts are copied from the
//! records by path, independently of the parser.
//! - PRESERVE: the generic BOM parses, binds by digest through its preset, and the host's own facts pass.
//! - DENY: card facts are refused by the generic BOM, generic facts are refused by the card BOM, each host dimension
//!   changed alone is refused with its name, and a malformed host BOM is refused.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // an integration-test file; SEAM-01 §3.11

use nv_stx_config::bom::{
    BomError, BomExpectation, Dimension, HOST_DIMENSIONS, NodeFacts, load_bound, preflight,
};
use nv_stx_config::preset::PresetBinding;
use serde_json::{Value, json};

const GENERIC_DIR: &str = "generic-x86_64-c7i.16xlarge-dev";
const PRESET: &str = "dev-generic-c7i-16xlarge@1";

fn evidence(rel: &str) -> String {
    std::fs::read_to_string(format!(
        "{}/../../evidence/bom/{rel}",
        env!("CARGO_MANIFEST_DIR")
    ))
    .unwrap_or_else(|e| {
        panic!("harness: the committed evidence {rel} is unreadable (NO DATA): {e}")
    })
}

fn generic_text() -> String {
    evidence(&format!("{GENERIC_DIR}/bom.json.raw"))
}

fn card_text() -> String {
    evidence("bf3-b3220-fsp01-dev-r2/bom.json.raw")
}

fn path_str(v: &Value, p: &str) -> String {
    p.split('.')
        .fold(v, |c, k| &c[k])
        .as_str()
        .unwrap_or_else(|| panic!("harness: `{p}` is not a string in the record (NO DATA)"))
        .to_owned()
}

/// The b1 host's facts, copied from the record by path: no card, no BSP, no firmware, no DOCA.
fn b1_facts() -> NodeFacts {
    let v: Value = serde_json::from_str(&generic_text()).unwrap();
    NodeFacts {
        part_number: String::new(),
        psid: String::new(),
        generation: String::new(),
        execution_mode: String::new(),
        firmware: String::new(),
        bsp: String::new(),
        doca: None,
        kernel: path_str(&v, "os.kernel"),
        glibc: path_str(&v, "os.glibc"),
        systemd: path_str(&v, "os.systemd"),
        cgroup_mode: path_str(&v, "os.cgroup_mode"),
        host_class: Some(path_str(&v, "host.host_class")),
        instance_type: Some(path_str(&v, "host.instance_type")),
        cpu_model: Some(path_str(&v, "host.cpu_model")),
    }
}

/// The fsp01 card's facts, copied from the r2 record by path.
fn fsp01_facts() -> NodeFacts {
    let v: Value = serde_json::from_str(&card_text()).unwrap();
    NodeFacts {
        part_number: path_str(&v, "card.part_number"),
        psid: path_str(&v, "card.psid"),
        generation: path_str(&v, "card.generation"),
        execution_mode: path_str(&v, "card.execution_mode"),
        firmware: path_str(&v, "firmware"),
        bsp: path_str(&v, "os.bsp"),
        doca: Some(path_str(&v, "doca.release")),
        kernel: path_str(&v, "os.kernel"),
        glibc: path_str(&v, "os.glibc"),
        systemd: path_str(&v, "os.systemd"),
        cgroup_mode: path_str(&v, "os.cgroup_mode"),
        host_class: None,
        instance_type: None,
        cpu_model: None,
    }
}

fn dims(e: &nv_stx_config::bom::PlatformUnsupported) -> Vec<Dimension> {
    e.mismatches.iter().map(|m| m.dimension).collect()
}

/// PRESERVE: the record parses to the host's facts with an empty card slug, the preset binds it by digest, and the
/// host's own facts pass.
#[test]
fn ct_dep_43_the_generic_bom_binds_through_its_preset_and_its_host_passes() {
    let preset =
        PresetBinding::from_json(&evidence(&format!("{GENERIC_DIR}/{PRESET}.json.raw"))).unwrap();
    assert_eq!(preset.id, PRESET);
    let bom = load_bound(&generic_text(), &preset.bom).unwrap();
    assert_eq!(bom.facts, b1_facts());
    assert_eq!(bom.card_slug, "", "a generic host has no card slug");
    assert_eq!(bom.facts.host_class.as_deref(), Some("generic-x86_64-nvme"));
    preflight(&bom, &b1_facts()).unwrap();
}

/// DENY both ways: the card's facts against the generic BOM, and the generic host's facts against the card BOM.
#[test]
fn ct_dep_43_a_card_and_a_generic_host_never_match_each_others_bom() {
    let generic = BomExpectation::from_json(&generic_text()).unwrap();
    let card = BomExpectation::from_json(&card_text()).unwrap();
    // PRESERVE halves: each BOM admits its own node
    preflight(&card, &fsp01_facts()).unwrap();
    preflight(&generic, &b1_facts()).unwrap();

    let e = preflight(&generic, &fsp01_facts()).unwrap_err();
    for d in [
        Dimension::CardPart,
        Dimension::CardPsid,
        Dimension::Firmware,
        Dimension::Bsp,
        Dimension::Doca,
        Dimension::HostClass,
        Dimension::InstanceType,
        Dimension::CpuModel,
    ] {
        assert!(dims(&e).contains(&d), "{d:?} missing from {e}");
    }
    let e = preflight(&card, &b1_facts()).unwrap_err();
    for d in [
        Dimension::CardPart,
        Dimension::CardGeneration,
        Dimension::Mode,
        Dimension::Doca,
        Dimension::HostClass,
    ] {
        assert!(dims(&e).contains(&d), "{d:?} missing from {e}");
    }
    let shown = e.to_string();
    assert!(
        shown.contains("card.part_number expected") && shown.contains("found none"),
        "{shown}"
    );
}

/// DENY: each host dimension changed alone (or absent where the BOM names one) is refused with exactly that one.
#[test]
fn ct_dep_43_each_host_dimension_alone_is_refused_with_its_name() {
    let bom = BomExpectation::from_json(&generic_text()).unwrap();
    for d in HOST_DIMENSIONS {
        let mut f = b1_facts();
        match d {
            Dimension::HostClass => f.host_class = Some("generic-aarch64-nvme".into()),
            Dimension::InstanceType => f.instance_type = Some("c7i.8xlarge".into()),
            Dimension::CpuModel => f.cpu_model = None,
            _ => unreachable!(),
        }
        let e = preflight(&bom, &f).unwrap_err();
        assert_eq!(dims(&e), [d], "{e}");
        assert!(e.to_string().contains(d.bom_path()), "{e}");
    }
    // a host that is not an EC2 instance has no instance type: not this BOM's host
    let mut f = b1_facts();
    f.instance_type = None;
    assert_eq!(
        dims(&preflight(&bom, &f).unwrap_err()),
        [Dimension::InstanceType]
    );
}

/// DENY: malformed host BOMs are refused, never read as a card or as "none".
#[test]
fn ct_dep_43_a_malformed_host_bom_is_refused() {
    let base: Value = serde_json::from_str(&generic_text()).unwrap();
    let with = |edit: &dyn Fn(&mut Value)| -> Result<BomExpectation, BomError> {
        let mut v = base.clone();
        edit(&mut v);
        BomExpectation::from_json(&v.to_string())
    };
    type Case<'a> = (&'a str, &'a dyn Fn(&mut Value), BomError);
    let cases: [Case<'_>; 8] = [
        (
            "card beside host",
            &|v| v["card"] = json!({"part_number": "x"}),
            BomError::Invalid { path: "card" },
        ),
        (
            "host not an object",
            &|v| v["host"] = json!("generic-x86_64-nvme"),
            BomError::Invalid { path: "host" },
        ),
        (
            "firmware on a host",
            &|v| v["firmware"] = json!("32.50.1002"),
            BomError::Invalid { path: "firmware" },
        ),
        (
            "a BSP on a host",
            &|v| v["os"]["bsp"] = json!("4.16.0"),
            BomError::Invalid { path: "os.bsp" },
        ),
        (
            "DOCA on a host",
            &|v| v["doca"] = json!({"release": "3.5.0098"}),
            BomError::Invalid {
                path: "doca.release",
            },
        ),
        (
            "instance type key absent",
            &|v| {
                v["host"].as_object_mut().unwrap().remove("instance_type");
            },
            BomError::Missing {
                path: "host.instance_type",
            },
        ),
        (
            "empty host class",
            &|v| v["host"]["host_class"] = json!(""),
            BomError::Invalid {
                path: "host.host_class",
            },
        ),
        (
            "kernel absent",
            &|v| {
                v["os"].as_object_mut().unwrap().remove("kernel");
            },
            BomError::Missing { path: "os.kernel" },
        ),
    ];
    for (name, edit, want) in cases {
        assert_eq!(with(edit).unwrap_err(), want, "{name}");
    }
    // PRESERVE: an explicit null instance type and CPU model read as none (a non-EC2 host)
    let none = with(&|v| {
        v["host"]["instance_type"] = Value::Null;
        v["host"]["cpu_model"] = Value::Null;
    })
    .unwrap();
    assert_eq!(
        (none.facts.instance_type, none.facts.cpu_model),
        (None, None)
    );
    // a card BOM with a `host` member is refused too (exactly one of the two)
    let mut card: Value = serde_json::from_str(&card_text()).unwrap();
    card["host"] = json!({"host_class": "generic-x86_64-nvme"});
    assert_eq!(
        BomExpectation::from_json(&card.to_string()).unwrap_err(),
        BomError::Invalid { path: "card" }
    );
}
