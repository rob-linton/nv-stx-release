//! CT-ADM-02 (SEAM-21 §10): effective-ceiling and remaining-admissible fixtures over bucket/namespace/tenant chains
//! with owner and actor constraints.
//!
//! The golden fixture `schemas/records/adm/fixtures/effective-ceiling/v1/cases.json` comes from the independent
//! reference `tools/fixture-ref/adm/ceiling_ref.py`, written from the §3.5 formulas alone (M0 rule F24). For each
//! case the test walks every constraint's ancestors-or-self through the fixture's `parent` links, checks that the
//! walk follows [`ChainScope::ancestors_or_self`] for the node's kind, computes `eff` and `remaining_admissible` with
//! the crate and compares both with the fixture. `null` is `+inf`.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

use nv_stx_admission::{
    Ceiling, ChainScope, Constraint, LimitValue, effective_ceiling, remaining_admissible,
};
use serde_json::Value;

const CASES: &str =
    include_str!("../../../schemas/records/adm/fixtures/effective-ceiling/v1/cases.json");

fn kind(s: &str) -> ChainScope {
    match s {
        "bucket" => ChainScope::Bucket,
        "namespace" => ChainScope::Namespace,
        "tenant" => ChainScope::Tenant,
        "principal_in_namespace" => ChainScope::PrincipalInNamespace,
        "principal" => ChainScope::Principal,
        k => panic!("fixture kind {k}"),
    }
}

fn ceiling(v: &Value) -> Ceiling {
    match v {
        Value::Null => Ceiling::Unbounded,
        Value::String(s) => Ceiling::At(s.parse().unwrap()),
        v => panic!("fixture ceiling {v}"),
    }
}

fn int(v: &Value) -> u64 {
    v.as_str().unwrap().parse().unwrap()
}

#[test]
fn ct_adm_02_effective_ceilings_and_remaining_match_the_reference() {
    let doc: Value = serde_json::from_str(CASES).unwrap();
    let cases = doc["cases"].as_array().unwrap();
    assert!(cases.len() >= 14);
    for c in cases {
        let name = c["case"].as_str().unwrap();
        let nodes = &c["nodes"];
        let mut chain = Vec::new();
        for cons in c["constraints"].as_array().unwrap() {
            let cons = cons.as_str().unwrap();
            // ancestors_or_self through the fixture's parent links, checked against the crate's §3.5 shape
            let mut limits = Vec::new();
            let mut kinds = Vec::new();
            let mut at = Some(cons.to_owned());
            while let Some(n) = at {
                let node = &nodes[n.as_str()];
                limits.push(serde_json::from_value::<LimitValue>(node["limit"].clone()).unwrap());
                kinds.push(kind(node["kind"].as_str().unwrap()));
                at = node["parent"].as_str().map(str::to_owned);
            }
            assert_eq!(
                kinds.as_slice(),
                kinds[0].ancestors_or_self(),
                "{name}/{cons}: chain shape"
            );
            let eff = effective_ceiling(&limits);
            assert_eq!(
                eff,
                ceiling(&c["expect"]["eff"][cons]),
                "{name}/{cons}: eff"
            );
            chain.push(Constraint {
                effective: eff,
                committed: int(&nodes[cons]["committed"]),
                reserved: int(&nodes[cons]["reserved"]),
            });
        }
        assert_eq!(
            remaining_admissible(&chain),
            ceiling(&c["expect"]["remaining"]),
            "{name}: remaining"
        );
    }
}

#[test]
fn ct_adm_02_disabled_and_unlimited_defer_and_max_zero_admits_nothing() {
    use LimitValue::{Disabled, Max, UnlimitedWithinParent};
    assert_eq!(effective_ceiling(&[]), Ceiling::Unbounded);
    assert_eq!(
        effective_ceiling(&[Disabled, UnlimitedWithinParent]),
        Ceiling::Unbounded
    );
    assert_eq!(
        effective_ceiling(&[Disabled, Max(9), Max(4)]),
        Ceiling::At(4)
    );
    assert_eq!(
        effective_ceiling(&[Max(0), UnlimitedWithinParent]),
        Ceiling::At(0)
    );
    let over = Constraint {
        effective: Ceiling::At(10),
        committed: 25,
        reserved: u64::MAX,
    };
    assert_eq!(
        remaining_admissible(&[over]),
        Ceiling::At(0),
        "never negative or wrapped"
    );
}
