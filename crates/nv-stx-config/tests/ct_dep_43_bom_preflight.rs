//! CT-DEP-43 (the preflight decision; the agent's call before any role starts comes with the agent wiring) and the
//! CT-DEP-64 preflight half (SEAM-19 §3.27, INV-DEP-54). The oracle is the committed fsp01 BOM, revision 2
//! (`evidence/bom/bf3-b3220-fsp01-dev-r2/bom.json.raw`): r1's record, written from real card probes by another lane,
//! plus the `card.slug` binding (nv-stx's SEAM-19 ruling). r1 stays frozen for its benchmark pins, and a DENY test
//! proves the slug rule on it.
//! - PRESERVE: the record parses, and facts equal to its values pass.
//! - DENY: each dimension changed alone is refused with exactly that dimension; several changed are all reported;
//!   DOCA present vs absent mismatches both ways.
//! - BOM limits are never a start condition: limits far below any temperature, or a non-null `abort`, do not refuse.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // an integration-test file; SEAM-01 §3.11

use nv_stx_config::bom::{
    BomError, BomExpectation, DIMENSIONS, Dimension, Mismatch, NodeFacts, preflight,
};
use serde_json::{Value, json};

fn bom_at(dir: &str) -> String {
    std::fs::read_to_string(format!(
        "{}/../../evidence/bom/{dir}/bom.json.raw",
        env!("CARGO_MANIFEST_DIR")
    ))
    .unwrap_or_else(|e| {
        panic!("harness: the committed fsp01 BOM {dir} is unreadable (NO DATA): {e}")
    })
}

/// Revision 2, the one the preflight uses.
fn bom_text() -> String {
    bom_at("bf3-b3220-fsp01-dev-r2")
}

fn bom_value() -> Value {
    serde_json::from_str(&bom_text()).unwrap()
}

/// The facts the fsp01 card reported, copied from the record by path (independently of the parser).
fn fsp01_facts() -> NodeFacts {
    let v = bom_value();
    let s = |p: &str| -> String {
        p.split('.')
            .fold(&v, |c, k| &c[k])
            .as_str()
            .unwrap()
            .to_owned()
    };
    NodeFacts {
        part_number: s("card.part_number"),
        psid: s("card.psid"),
        generation: s("card.generation"),
        execution_mode: s("card.execution_mode"),
        firmware: s("firmware"),
        bsp: s("os.bsp"),
        doca: Some(s("doca.release")),
        kernel: s("os.kernel"),
        glibc: s("os.glibc"),
        systemd: s("os.systemd"),
        cgroup_mode: s("os.cgroup_mode"),
        host_class: None,
        instance_type: None,
        cpu_model: None,
    }
}

/// The JSON object holding a dimension's leaf: the top level, or the named child object.
fn obj<'a>(v: &'a mut Value, parent: Option<&str>) -> &'a mut serde_json::Map<String, Value> {
    match parent {
        Some(p) => v[p].as_object_mut().unwrap(),
        None => v.as_object_mut().unwrap(),
    }
}

/// `facts` with one dimension changed.
fn changed(mut f: NodeFacts, d: Dimension) -> NodeFacts {
    let x = "something-else".to_owned();
    match d {
        Dimension::CardPart => f.part_number = x,
        Dimension::CardPsid => f.psid = x,
        Dimension::CardGeneration => f.generation = x,
        Dimension::Mode => f.execution_mode = x,
        Dimension::Firmware => f.firmware = x,
        Dimension::Bsp => f.bsp = x,
        Dimension::Doca => f.doca = Some(x),
        Dimension::Kernel => f.kernel = x,
        Dimension::Glibc => f.glibc = x,
        Dimension::Systemd => f.systemd = x,
        Dimension::CgroupMode => f.cgroup_mode = x,
        Dimension::HostClass => f.host_class = Some(x),
        Dimension::InstanceType => f.instance_type = Some(x),
        Dimension::CpuModel => f.cpu_model = Some(x),
    }
    f
}

#[test]
fn ct_dep_43_the_fsp01_bom_parses_and_its_own_facts_pass() {
    let bom = BomExpectation::from_json(&bom_text()).unwrap();
    // the parser reads the same values the record holds (spot-checked against the D26 OS row: kernel, glibc, DOCA)
    assert_eq!(bom.facts, fsp01_facts());
    assert_eq!(bom.facts.kernel, "6.8.0-1030-bluefield");
    assert_eq!(bom.facts.glibc, "2.39");
    assert_eq!(bom.facts.doca.as_deref(), Some("3.5.0098"));
    // r2's card slug binding, as the record states it
    assert_eq!(bom.card_slug, "bf3-b3220");
    assert_eq!(preflight(&bom, &fsp01_facts()), Ok(()));
}

#[test]
fn ct_dep_43_each_dimension_alone_is_refused_with_its_name() {
    let bom = BomExpectation::from_json(&bom_text()).unwrap();
    assert_eq!(DIMENSIONS.len(), 11);
    for d in DIMENSIONS {
        let node = changed(fsp01_facts(), d);
        let err = preflight(&bom, &node).expect_err("a changed dimension must be refused");
        assert_eq!(err.mismatches.len(), 1, "{d:?}: {err:?}");
        let m = &err.mismatches[0];
        assert_eq!(m.dimension, d);
        assert_eq!(m.found.as_deref(), Some("something-else"));
        assert!(err.to_string().contains(d.bom_path()), "{err}");
    }
}

#[test]
fn ct_dep_43_every_mismatch_is_reported_in_order() {
    let bom = BomExpectation::from_json(&bom_text()).unwrap();
    let node = changed(
        changed(fsp01_facts(), Dimension::CgroupMode),
        Dimension::Kernel,
    );
    let err = preflight(&bom, &node).unwrap_err();
    let dims: Vec<Dimension> = err.mismatches.iter().map(|m| m.dimension).collect();
    assert_eq!(dims, [Dimension::Kernel, Dimension::CgroupMode]);
    assert_eq!(
        err.mismatches[0].expected.as_deref(),
        Some("6.8.0-1030-bluefield")
    );
}

#[test]
fn ct_dep_43_doca_present_vs_absent_mismatch_both_ways() {
    let bom = BomExpectation::from_json(&bom_text()).unwrap();
    let mut no_doca = fsp01_facts();
    no_doca.doca = None;
    let err = preflight(&bom, &no_doca).unwrap_err();
    assert_eq!(
        err.mismatches,
        [Mismatch {
            dimension: Dimension::Doca,
            expected: Some("3.5.0098".into()),
            found: None
        }]
    );
    // a BOM without DOCA refuses a node that has it, and accepts one that has none
    let mut v = bom_value();
    v["doca"] = Value::Null;
    let bom_none = BomExpectation::from_json(&v.to_string()).unwrap();
    assert_eq!(bom_none.facts.doca, None);
    assert!(preflight(&bom_none, &fsp01_facts()).is_err());
    assert_eq!(preflight(&bom_none, &no_doca), Ok(()));
}

/// nv-stx's review of #527: "no DOCA" is only ever explicit. A `doca` object without `release` (`{}` or a misspelt
/// key) is a malformed BOM, refused, never read as none, so it cannot pass a node that lacks DOCA (a missing value is
/// not a none). PRESERVE: absent `doca`, `doca: null` and `doca.release: null` still mean no DOCA.
#[test]
fn ct_dep_43_a_doca_object_without_release_is_refused_never_none() {
    // DENY
    for (doca, err) in [
        (
            json!({}),
            BomError::Missing {
                path: "doca.release",
            },
        ),
        (
            json!({ "relaese": "3.5.0098" }),
            BomError::Missing {
                path: "doca.release",
            },
        ),
        (
            json!({ "runtime_package": "doca-runtime 1-3.5.0098" }),
            BomError::Missing {
                path: "doca.release",
            },
        ),
        (json!("3.5.0098"), BomError::Invalid { path: "doca" }),
        (json!(true), BomError::Invalid { path: "doca" }),
    ] {
        let mut v = bom_value();
        v["doca"] = doca.clone();
        assert_eq!(
            BomExpectation::from_json(&v.to_string()),
            Err(err),
            "doca = {doca}"
        );
    }
    // PRESERVE: the three explicit spellings of "no DOCA"
    let mut absent = bom_value();
    absent.as_object_mut().unwrap().remove("doca");
    let mut null = bom_value();
    null["doca"] = Value::Null;
    let mut release_null = bom_value();
    release_null["doca"]["release"] = Value::Null;
    for v in [absent, null, release_null] {
        assert_eq!(
            BomExpectation::from_json(&v.to_string())
                .unwrap()
                .facts
                .doca,
            None,
            "{}",
            v["doca"]
        );
    }
}

/// nv-stx's SEAM-19 slug ruling: a BOM must bind the manifest card slug (`card.slug`), and a BOM without it is
/// refused, never read as "no slug". DENY on the real record: r1, the frozen original, has no `card.slug`. DENY on
/// shapes: null, empty, non-string. PRESERVE: r2 binds `bf3-b3220`.
#[test]
fn ct_dep_43_a_bom_without_the_card_slug_is_refused() {
    // the real r1 record, unmodified
    assert_eq!(
        BomExpectation::from_json(&bom_at("bf3-b3220-fsp01-dev")),
        Err(BomError::Missing { path: "card.slug" })
    );
    for (slug, err) in [
        (Value::Null, BomError::Missing { path: "card.slug" }),
        (json!(""), BomError::Invalid { path: "card.slug" }),
        (json!(5), BomError::Invalid { path: "card.slug" }),
        (
            json!(["bf3-b3220"]),
            BomError::Invalid { path: "card.slug" },
        ),
    ] {
        let mut v = bom_value();
        v["card"]["slug"] = slug.clone();
        assert_eq!(
            BomExpectation::from_json(&v.to_string()),
            Err(err),
            "card.slug = {slug}"
        );
    }
    let mut v = bom_value();
    v["card"].as_object_mut().unwrap().remove("slug");
    assert_eq!(
        BomExpectation::from_json(&v.to_string()),
        Err(BomError::Missing { path: "card.slug" })
    );
    // PRESERVE
    assert_eq!(
        BomExpectation::from_json(&bom_text()).unwrap().card_slug,
        "bf3-b3220"
    );
}

#[test]
fn ct_dep_64_bom_limits_are_never_a_start_condition() {
    // published limits far below any temperature, and even a non-null abort, are not read by the preflight
    let mut v = bom_value();
    v["limits"] = json!({ "abort": { "asic_c": 1 }, "published": [{ "part": "BF3 B3220 ASIC", "value": 1, "observed": 91 }] });
    let bom = BomExpectation::from_json(&v.to_string()).unwrap();
    assert_eq!(preflight(&bom, &fsp01_facts()), Ok(()));
}

#[test]
fn ct_dep_43_unreadable_boms_are_refused() {
    assert_eq!(BomExpectation::from_json("not json"), Err(BomError::Syntax));
    let mut v = bom_value();
    v["schema"] = json!("nv-stx.platform-bom.v2");
    assert!(matches!(
        BomExpectation::from_json(&v.to_string()),
        Err(BomError::UnsupportedSchema { found: Some(_) })
    ));
    let mut v = bom_value();
    v.as_object_mut().unwrap().remove("schema");
    assert_eq!(
        BomExpectation::from_json(&v.to_string()),
        Err(BomError::UnsupportedSchema { found: None })
    );
    for d in DIMENSIONS.into_iter().filter(|d| *d != Dimension::Doca) {
        let path = d.bom_path();
        let (parent, leaf) = path
            .rsplit_once('.')
            .map_or((None, path), |(p, l)| (Some(p), l));
        let mut v = bom_value();
        obj(&mut v, parent).remove(leaf);
        assert_eq!(
            BomExpectation::from_json(&v.to_string()),
            Err(BomError::Missing { path }),
            "{path}"
        );
        for bad in [json!(""), json!(5), json!(["x"])] {
            let mut v = bom_value();
            obj(&mut v, parent).insert(leaf.to_owned(), bad.clone());
            assert_eq!(
                BomExpectation::from_json(&v.to_string()),
                Err(BomError::Invalid { path }),
                "{path} = {bad}"
            );
        }
    }
    let mut v = bom_value();
    v["doca"]["release"] = json!(3);
    assert_eq!(
        BomExpectation::from_json(&v.to_string()),
        Err(BomError::Invalid {
            path: "doca.release"
        })
    );
}
