//! SEAM-26 §3.4 owner catalogue and §3.28 (CT-NVP-42 golden part): every `m0_baseline()` record names the same owner
//! as its counterpart in the committed fsp01 registry `tests/benchmarks/m0/platform/fsp01-registry.v0.json`, and that
//! owner's catalogue entry there has the same id as this crate's constant (`platform-os` is 3, never 2).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use nv_stx_platform::ownership::{OwnerId, m0_baseline};
use serde_json::Value;

fn oracle() -> Value {
    let p = format!(
        "{}/../../tests/benchmarks/m0/platform/fsp01-registry.v0.json",
        env!("CARGO_MANIFEST_DIR")
    );
    serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap()
}

#[test]
fn ct_nvp_42_the_m0_baseline_owners_agree_with_the_fsp01_registry() {
    let o = oracle();
    let records = o["records"].as_array().unwrap();
    let baseline = m0_baseline();
    assert!(
        !baseline.is_empty(),
        "the baseline holds records to compare"
    );
    for r in &baseline {
        let kind = format!("{:?}", r.kind);
        let m: Vec<&Value> = records
            .iter()
            .filter(|x| {
                x["kind"].as_str() == Some(kind.as_str())
                    && x["selector"]
                        .as_str()
                        .and_then(|s| s.split_once('/'))
                        .is_some_and(|(_, res)| res == r.resource.as_str())
            })
            .collect();
        assert_eq!(
            m.len(),
            1,
            "{kind} {}: one fsp01 registry record",
            r.resource.as_str()
        );
        let want = m[0]["owner"]
            .as_u64()
            .unwrap_or_else(|| panic!("{kind}: owner is an integer in the oracle"));
        assert_eq!(r.owner.0, want, "{kind} {}: owner", r.resource.as_str());
    }
}

#[test]
fn ct_nvp_42_the_owner_constants_match_the_fsp01_catalogue() {
    let o = oracle();
    let id_of = |name: &str| {
        o["owners"]
            .as_array()
            .unwrap()
            .iter()
            .find(|x| x["name"].as_str() == Some(name))
            .and_then(|x| x["id"].as_u64())
            .unwrap_or_else(|| panic!("{name} in the fsp01 owner catalogue"))
    };
    assert_eq!(OwnerId::NVSTX.0, id_of("nv-stx"));
    assert_eq!(OwnerId::PLATFORM_OS.0, id_of("platform-os"));
}
